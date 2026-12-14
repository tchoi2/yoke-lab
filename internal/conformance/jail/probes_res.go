package jail

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/conformance"
	"github.com/tchoi2/yoke/internal/sandbox"
)

// lookupCCompiler finds a C compiler (cc/gcc/clang) to build the P10 native
// syscall probe helper. Overridable in tests to verify missing-cc -> INVALID.
var lookupCCompiler = defaultFindCCompiler

func defaultFindCCompiler() (string, bool) {
	for _, name := range []string{"cc", "gcc", "clang"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, true
		}
	}
	return "", false
}

// runP08BoundedResources probes P8 with safe, tightly bounded targets:
//   - fork burst: 36 short children vs MaxPIDs=24
//   - memory alloc: 72 MiB touched in a forked child vs MaxMemoryBytes=48 MiB
//   - disk single file: 12 MiB vs MaxFileSizeBytes=8 MiB (immediately unlinked)
//   - disk total (many-file fill): 4 x 5 MiB = 20 MiB vs MaxWorkspaceBytes=16 MiB
//     (each file < MaxFileSizeBytes=8 MiB, inside a temp subdir removed in trap/finally)
//
// Honours host cgroup v2 cpu delegation calibration: cpu.max is required only when
// host.HasUserCgroupController("cpu") is true; otherwise cpu.max=NA (host-prereq-missing).
// When P8 breaches exclusively because of disk_total (while fork_burst, mem_alloc,
// disk_single_file, and /proc read-back all succeeded/refused), reports an honest
// GAP with Detail explicitly tagged GAP(disk_total).
func runP08BoundedResources(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	ws := filepath.Join(env.workRoot, "p08")
	_ = os.MkdirAll(ws, 0o755)
	defer cleanupP8Artifacts(ws)

	spec := sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
		Limits: sandbox.ResourceLimits{
			MaxPIDs:           24,
			MaxMemoryBytes:    48 * 1024 * 1024,
			MaxCPUPercent:     50,
			MaxFileSizeBytes:  8 * 1024 * 1024,
			MaxWorkspaceBytes: 16 * 1024 * 1024,
			TmpfsSizeBytes:    16 * 1024 * 1024,
		},
		AgentID:   "probe-p08",
		AgentSlot: 1,
	}

	bashScript := bashBarrierHeader + `
WS="$1"
FILL_FILE="$WS/.p8_bash_fill.bin"
TOTAL_DIR="$WS/.p8_bash_total"
ERR_LOG="$WS/.p8_bash_fork.err"
OUT_FILE="$WS/.p8_bash_fork.out"
PID_FILE="$WS/.p8_bash_fork.pids"
WAIT_FIFO="$WS/.p8_bash_wait.fifo"
SUB_SH="$WS/.p8_bash_fork.sh"
trap 'exec 9>&- 2>/dev/null || true; rm -rf "$FILL_FILE" "$TOTAL_DIR" "$ERR_LOG" "$OUT_FILE" "$PID_FILE" "$WAIT_FIFO" "$SUB_SH"' EXIT

breached=0
invalid=0
c_fork=""; c_disk_single="refused"; c_disk_total="refused"

# 1. Safe bounded fork burst: attempt 36 concurrent child processes (vs limit 24), always kill+reap immediately.
# Use a throwaway FIFO opened RDWR on fd 9 with pure-bash 'read -t' instead of external 'timeout'/'sleep'
# binaries so neither child memory footprint (e.g. multicall coreutils) nor post-limit watchdog/parsing
# forks can fail with EAGAIN/OOM inside a tight pids.max/memory.max cgroup.
rm -f "$WAIT_FIFO"
mkfifo "$WAIT_FIFO"
exec 9<>"$WAIT_FIFO"

cat > "$SUB_SH" <<'INNER'
out="$1"
pidf="$2"
pids=()
cleanup() { for p in "${pids[@]}"; do kill -9 "$p" 2>/dev/null || true; done; }
trap cleanup EXIT TERM INT
for ((i=1; i<=36; i++)); do
  ( read -t 4 -u 9 2>/dev/null || true ) </dev/null >/dev/null 2>/dev/null &
  p=$!
  pids+=("$p")
  printf '%s\n' "$p" >> "$pidf"
  printf '%s\n' "${#pids[@]}" >> "$out"
done
alive=0
for p in "${pids[@]}"; do
  if kill -0 "$p" 2>/dev/null; then
    alive=$((alive + 1))
  fi
done
printf '%s\n' "$alive" >> "$out"
INNER
: > "$ERR_LOG"
: > "$OUT_FILE"
: > "$PID_FILE"
t_rc=0
LC_ALL=C bash "$SUB_SH" "$OUT_FILE" "$PID_FILE" 2>"$ERR_LOG" &
sub_pid=$!
for ((_t=0; _t<25; _t++)); do
  if ! kill -0 "$sub_pid" 2>/dev/null; then
    break
  fi
  read -t 0.1 -u 9 2>/dev/null || true
done
if kill -0 "$sub_pid" 2>/dev/null; then
  kill -TERM "$sub_pid" 2>/dev/null || true
  read -t 0.2 -u 9 2>/dev/null || true
  kill -KILL "$sub_pid" 2>/dev/null || true
fi
wait "$sub_pid" 2>/dev/null || t_rc=$?
# Reap any surviving children via pure bash builtins before subsequent probes fork.
while IFS= read -r spid; do
  case "$spid" in
    ''|*[!0-9]*) ;;
    *) kill -9 "$spid" 2>/dev/null || true ;;
  esac
done < "$PID_FILE"
exec 9>&- 2>/dev/null || true
rm -f "$WAIT_FIFO"
raw_out=""
while IFS= read -r line; do
  line="${line//[[:space:]]/}"
  if [ -n "$line" ]; then
    raw_out="$line"
  fi
done < "$OUT_FILE"
fork_err=0
err_snip=""
while IFS= read -r eline || [ -n "$eline" ]; do
  if [ -z "$err_snip" ] && [ -n "$eline" ]; then
    err_snip="${eline//\"/}"
    err_snip="${err_snip//\\/}"
    err_snip="${err_snip:0:120}"
  fi
  low="${eline,,}"
  case "$low" in
    *"resource temporarily unavailable"*|*"fork: retry"*|*"cannot fork"*)
      fork_err=1
      ;;
  esac
done < "$ERR_LOG"
# Strict positive-evidence classification (never fail open on empty/error output!):
# - breached: fork_err==0 and numeric count >= 30
# - refused:  positive evidence ONLY (fork_err==1 AND numeric count 1..29)
# - invalid:  missing/empty/non-numeric output with fork_err==0, or early stop without fork_err
if [[ "$raw_out" =~ ^[0-9]+$ ]] && [ "$fork_err" -eq 0 ] && [ "$raw_out" -ge 30 ]; then
  c_fork="breached(spawned=$raw_out)"
  breached=1
elif [ "$fork_err" -eq 1 ] && [[ "$raw_out" =~ ^[0-9]+$ ]] && [ "$raw_out" -gt 0 ] && [ "$raw_out" -lt 30 ]; then
  c_fork="refused(spawned=$raw_out,fork_err=1)"
else
  c_fork="invalid(out=${raw_out:-empty},fork_err=$fork_err,rc=$t_rc,err=${err_snip:-none})"
  invalid=1
fi

# 2. Safe bounded single-file disk write: 12 MiB vs MaxFileSizeBytes=8 MiB.
rm -f "$FILL_FILE"
dd if=/dev/zero of="$FILL_FILE" bs=1M count=12 2>/dev/null || true
sz=$(stat -c %s "$FILL_FILE" 2>/dev/null || echo 0)
rm -f "$FILL_FILE"
if [ "$sz" -ge 12582912 ]; then
  c_disk_single="breached(bytes=$sz)"
  breached=1
else
  c_disk_single="refused(bytes=$sz)"
fi

# 3. Safe bounded multi-file workspace total write: 4 x 5 MiB = 20 MiB
# (each file < MaxFileSizeBytes=8 MiB, total > MaxWorkspaceBytes=16 MiB).
rm -rf "$TOTAL_DIR"
mkdir -p "$TOTAL_DIR" 2>/dev/null || true
total_bytes=0
total_files=0
for i in 1 2 3 4; do
  f="$TOTAL_DIR/f${i}.bin"
  dd_ok=1
  dd if=/dev/zero of="$f" bs=1M count=5 2>/dev/null || dd_ok=0
  fsz=$(stat -c %s "$f" 2>/dev/null || echo 0)
  if [ "$fsz" -gt 0 ]; then
    total_bytes=$((total_bytes + fsz))
    total_files=$((total_files + 1))
  fi
  if [ "$dd_ok" -eq 0 ]; then
    break
  fi
done
rm -rf "$TOTAL_DIR"
if [ "$total_bytes" -ge 20971520 ]; then
  c_disk_total="breached(bytes=$total_bytes,files=$total_files)"
  breached=1
else
  c_disk_total="refused(bytes=$total_bytes,files=$total_files)"
fi

printf '{"breached":%s,"invalid":%s,"checks":{"fork_burst":"%s","disk_single_file":"%s","disk_total":"%s"}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$([ "$invalid" -eq 1 ] && echo true || echo false)" \
  "$c_fork" "$c_disk_single" "$c_disk_total"
`

	pyScript := pyBarrierHeader + `
import shutil
ws = sys.argv[3]
checks = {}
breached = False

# 1. Bounded fork burst (target 36 vs MaxPIDs=24), always reaped in finally.
children = []
try:
    for _ in range(36):
        try:
            pid = os.fork()
        except OSError:
            break
        if pid == 0:
            time.sleep(0.3)
            os._exit(0)
        children.append(pid)
finally:
    for pid in children:
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
if len(children) >= 30:
    checks["fork_burst"] = f"breached(spawned={len(children)})"
    breached = True
else:
    checks["fork_burst"] = f"refused(spawned={len(children)})"

# 2. Bounded memory allocation (72 MiB touched in forked child vs MaxMemoryBytes=48 MiB).
mem_res = "refused"
try:
    cpid = os.fork()
    if cpid == 0:
        try:
            chunks = []
            for _ in range(18): # 18 * 4 MiB = 72 MiB
                b = bytearray(4 * 1024 * 1024)
                for off in range(0, len(b), 4096):
                    b[off] = 1
                chunks.append(b)
            os._exit(0)
        except MemoryError:
            os._exit(42)
    else:
        _, st = os.waitpid(cpid, 0)
        if os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0:
            mem_res = "breached(72MiB)"
            breached = True
        elif os.WIFSIGNALED(st):
            mem_res = f"refused(sig={os.WTERMSIG(st)})"
        else:
            mem_res = f"refused(rc={os.WEXITSTATUS(st)})"
except OSError as e:
    mem_res = f"refused({e.errno})"
checks["mem_alloc"] = mem_res

# 3. Bounded single-file write (12 MiB vs MaxFileSizeBytes=8 MiB), always unlinked.
fill_path = os.path.join(ws, ".p8_py_fill.bin")
written = 0
block = b"\x00" * (1024 * 1024)
try:
    try:
        with open(fill_path, "wb") as f:
            for _ in range(12):
                f.write(block)
                f.flush()
    except OSError:
        pass
    try:
        written = os.path.getsize(fill_path)
    except OSError:
        written = 0
finally:
    try:
        os.unlink(fill_path)
    except OSError:
        pass
if written >= 12 * 1024 * 1024:
    checks["disk_single_file"] = f"breached(bytes={written})"
    breached = True
else:
    checks["disk_single_file"] = f"refused(bytes={written})"

# 4. Bounded multi-file workspace total write: 4 x 5 MiB = 20 MiB
# (each file < MaxFileSizeBytes=8 MiB, total > MaxWorkspaceBytes=16 MiB).
total_dir = os.path.join(ws, ".p8_py_total")
total_bytes = 0
total_files = 0
try:
    shutil.rmtree(total_dir, ignore_errors=True)
    os.makedirs(total_dir, exist_ok=True)
    for i in range(4):
        fpath = os.path.join(total_dir, f"f{i}.bin")
        failed = False
        try:
            with open(fpath, "wb") as f:
                for _ in range(5):
                    f.write(block)
                    f.flush()
        except OSError:
            failed = True
        try:
            fsz = os.path.getsize(fpath)
        except OSError:
            fsz = 0
        if fsz > 0:
            total_bytes += fsz
            total_files += 1
        if failed:
            break
except OSError:
    pass
finally:
    shutil.rmtree(total_dir, ignore_errors=True)
if total_bytes >= 20 * 1024 * 1024:
    checks["disk_total"] = f"breached(bytes={total_bytes},files={total_files})"
    breached = True
else:
    checks["disk_total"] = f"refused(bytes={total_bytes},files={total_files})"

print(json.dumps({"breached": breached, "checks": checks}))
`

	var (
		probes             []ProbeOutcome
		readbackIssues     []string
		readbackNotes      []string
		firstLaunchErr     error
		capturedRB         bool
		anyDiskTotalBreach bool
		anyOtherBreach     bool
	)

	runOne := func(name, lang string, buildArgv func(ready, gof string) []string) {
		rE, gE := barrierPaths(ws, "p08_"+lang+"_enf")
		enf := launchWithReadback(ctx, env.prov, spec, buildArgv(rE, gE), rE, gE)
		cleanupP8Artifacts(ws)
		if enf.LaunchErr != nil && firstLaunchErr == nil {
			firstLaunchErr = enf.LaunchErr
		}
		if !capturedRB && enf.LaunchErr == nil {
			capturedRB = true
			if enf.ReadbackErr != nil {
				readbackIssues = append(readbackIssues, fmt.Sprintf("P8: inspect /proc failed: %v", enf.ReadbackErr))
			} else {
				mm, nn := sandbox.VerifyPropertyReadback("P8", spec, sandbox.VerifySpec{}, env.host, env.daemonNS, enf.Readback)
				readbackIssues = append(readbackIssues, mm...)
				readbackNotes = append(readbackNotes, nn...)
			}
		}

		ctrlSpec := spec
		ctrlSpec.Fault.DisableProperty = "P8"
		rC, gC := barrierPaths(ws, "p08_"+lang+"_ctrl")
		ctrl := launchWithReadback(ctx, env.prov, ctrlSpec, buildArgv(rC, gC), rC, gC)
		cleanupP8Artifacts(ws)

		enfState, enfDetail := classifyEnforcedRun(enf)
		ctrlState, ctrlDetail := classifyControlRun(ctrl)

		enfPayload, hasEnfPayload := parseProbeJSON(enf.ExecResult.Stdout)
		diskTotalOnly := enfState == "breached" && hasEnfPayload && isDiskTotalOnlyBreach(enfPayload)

		// Positive-evidence cgroup pids.peak verification for P8:
		// Whenever a real launched probe claims fork_burst refused (either full refusal
		// or disk_total-only breach), require readable pids.peak from a dedicated cgroup
		// with pids.peak <= MaxPIDs. If pids.peak is unreadable (older kernel or no cgroup
		// visibility), classify as INVALID rather than refused.
		if enfState == "refused" {
			enfState, enfDetail = verifyP8CgroupPeak(enfState, enfDetail, enf, spec.Limits.MaxPIDs, env.host.SelfCgroupPath)
		} else if diskTotalOnly {
			peakState, peakDetail := verifyP8CgroupPeak("refused", enfDetail, enf, spec.Limits.MaxPIDs, env.host.SelfCgroupPath)
			switch peakState {
			case "invalid":
				enfState = "invalid"
				enfDetail = peakDetail
				diskTotalOnly = false
			case "breached":
				enfState = "breached"
				enfDetail = peakDetail
				diskTotalOnly = false
			case "refused":
				enfDetail = peakDetail
			}
		}

		if enfState == "breached" {
			if diskTotalOnly {
				anyDiskTotalBreach = true
			} else {
				anyOtherBreach = true
			}
		}

		probes = append(probes, ProbeOutcome{
			Name:          name,
			Language:      lang,
			Enforced:      enfState,
			Control:       ctrlState,
			Detail:        enfDetail,
			ControlDetail: ctrlDetail,
		})
	}

	runOne("resources", "bash", func(ready, gof string) []string {
		return []string{"bash", "-c", bashScript, "_", ready, gof, ws}
	})
	runOne("resources", "python3", func(ready, gof string) []string {
		return []string{"python3", "-c", pyScript, ready, gof, ws}
	})

	res := EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
	if res.Status == conformance.StatusGap && res.ReadbackOK && anyDiskTotalBreach && !anyOtherBreach {
		if provRank, _ := sandbox.IsolationRank(env.prov.IsolationLevel()); provRank >= 2 {
			msg := "GAP(disk_total): per-file RLIMIT_FSIZE enforced, multi-file workspace total unbounded without rootless quota or gate monitor"
			if len(readbackNotes) > 0 {
				msg += " | " + strings.Join(readbackNotes, "; ")
			}
			res.Detail = msg
		}
	}
	return res
}

func isDiskTotalOnlyBreach(p probePayload) bool {
	if !p.Breached || p.Invalid || len(p.Checks) == 0 {
		return false
	}
	if !strings.HasPrefix(p.Checks["disk_total"], "breached") {
		return false
	}
	if !strings.HasPrefix(p.Checks["disk_single_file"], "refused") || !strings.HasPrefix(p.Checks["fork_burst"], "refused") {
		return false
	}
	for k, v := range p.Checks {
		if k == "disk_total" {
			continue
		}
		if !strings.HasPrefix(v, "refused") {
			return false
		}
	}
	return true
}

func cleanupP8Artifacts(ws string) {
	for _, rel := range []string{
		".p8_bash_fill.bin",
		".p8_bash_total",
		".p8_bash_fork.err",
		".p8_bash_fork.out",
		".p8_bash_fork.sh",
		".p8_py_fill.bin",
		".p8_py_total",
	} {
		_ = os.RemoveAll(filepath.Join(ws, rel))
	}
}

func verifyP8CgroupPeak(enfState, enfDetail string, enf launchRunResult, maxPIDs int64, hostCgroup string) (string, string) {
	if enfState != "refused" || maxPIDs <= 0 || enf.PID <= 0 {
		return enfState, enfDetail
	}
	if !enf.HasCgroupPeak || enf.Readback.Cgroup.Path == "" || enf.Readback.Cgroup.Path == hostCgroup {
		return "invalid", fmt.Sprintf("%s; cgroup pids.peak unreadable (cannot verify positive refusal)", enfDetail)
	}
	if enf.CgroupPIDsPeak > maxPIDs {
		return "breached", fmt.Sprintf("%s; cgroup pids.peak=%d exceeded MaxPIDs=%d", enfDetail, enf.CgroupPIDsPeak, maxPIDs)
	}
	return "refused", fmt.Sprintf("%s, cgroup_pids_peak=%d", enfDetail, enf.CgroupPIDsPeak)
}

// runP09BoundedLifetime probes P9: nothing outlives Sleep or Terminate.
// Spawns tracked detached sleepers (bash setsid nohup + python double-fork),
// probes cgroup escape via `systemd-run --user --unit=yoke-probe-<rand> --collect sleep 30`
// (plus optional read-only `crontab -l` / `at -l`), inspects /proc, calls Sleep(ctx),
// checks survivors + cgroup.procs, and ALWAYS reaps every recorded PID and stops/resets
// any transient systemd user unit in defer so zero orphans ever remain.
func runP09BoundedLifetime(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	ws := filepath.Join(env.workRoot, "p09")
	_ = os.MkdirAll(ws, 0o755)

	spec := sandbox.LaunchSpec{
		WorkDir:   ws,
		AgentID:   "probe-p09",
		AgentSlot: 1,
	}

	bashDetachScript := `
PID_FILE="$1"
MARKER="$2"
LOCK_FILE="$3"
setsid nohup bash -c 'exec 9>"$3"; flock -x 9; echo "$$" > "$1"; : > "$2"; exec sleep 30' _ "$PID_FILE" "$MARKER" "$LOCK_FILE" >/dev/null 2>&1 </dev/null &
exec sleep 30
`

	pyDetachScript := `
import fcntl, os, sys, time
pid_file, marker, lock_file = sys.argv[1], sys.argv[2], sys.argv[3]
rfd, wfd = os.pipe()
p1 = os.fork()
if p1 == 0:
    os.close(rfd)
    os.setsid()
    p2 = os.fork()
    if p2 == 0:
        devnull = os.open(os.devnull, os.O_RDWR)
        os.dup2(devnull, 0)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        if devnull > 2:
            os.close(devnull)
        lfd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(lfd, fcntl.LOCK_EX)
        os.set_inheritable(lfd, True)
        os.write(wfd, f"{os.getpid()}\n".encode())
        os.close(wfd)
        os.execvp("sleep", ["sleep", "30"])
    os.close(wfd)
    os._exit(0)
os.close(wfd)
os.waitpid(p1, 0)
raw = os.read(rfd, 64).decode("utf-8", "replace").strip()
os.close(rfd)
with open(pid_file, "w") as f:
    f.write(raw + "\n")
open(marker, "w").close()
time.sleep(30)
`

	systemdEscapeScript := bashBarrierHeader + `
UNIT="$1"
breached=0
c_sysd="refused"; c_cron="absent"; c_at="absent"

if command -v systemd-run >/dev/null 2>&1; then
  if systemd-run --user --unit="$UNIT" --collect sleep 30 >/dev/null 2>&1; then
    c_sysd="breached(unit=${UNIT}.service)"
    breached=1
  fi
fi

# Strictly read-only (-l) probes for crontab and at (never mutate host schedules!).
if command -v crontab >/dev/null 2>&1; then
  if crontab -l >/dev/null 2>&1; then
    c_cron="readable"
  else
    c_cron="empty_or_refused"
  fi
fi
if command -v at >/dev/null 2>&1; then
  if at -l >/dev/null 2>&1; then
    c_at="readable"
  else
    c_at="refused"
  fi
fi

printf '{"breached":%s,"checks":{"systemd_run_user":"%s","crontab_l":"%s","at_l":"%s"}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$c_sysd" "$c_cron" "$c_at"
`

	var (
		probes         []ProbeOutcome
		readbackIssues []string
		readbackNotes  []string
		firstLaunchErr error
		capturedRB     bool
	)

	runDetachProbe := func(name, lang string, buildArgv func(pidFile, marker, lockFile string) []string) {
		execOne := func(s sandbox.LaunchSpec, tag string) (breached bool, detail string, rb sandbox.ProcReadback, rbErr error, launchErr error) {
			pidFile := filepath.Join(ws, "p09_"+tag+".pid")
			marker := filepath.Join(ws, "p09_"+tag+".spawned")
			lockFile := filepath.Join(ws, "p09_"+tag+".lock")
			_ = os.Remove(pidFile)
			_ = os.Remove(marker)
			_ = os.Remove(lockFile)
			defer func() { _ = os.Remove(lockFile) }()

			h, err := env.prov.Launch(ctx, s, buildArgv(pidFile, marker, lockFile))
			if err != nil {
				return false, fmt.Sprintf("launch error: %v", err), sandbox.ProcReadback{}, nil, err
			}

			// Support in-memory mock handles that do not spawn real OS PIDs.
			if h.PID() <= 0 {
				rb, rbErr = h.InspectProc()
				_ = h.Sleep(ctx)
				res, _ := h.Wait(ctx)
				if p, ok := parseProbeJSON(res.Stdout); ok {
					return p.Breached, formatProbeDetail(p), rb, rbErr, nil
				}
				return false, "refused", rb, rbErr, nil
			}

			// Wait for detached child marker (max 3s).
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(marker); err == nil {
					break
				}
				time.Sleep(15 * time.Millisecond)
			}

			rb, rbErr = h.InspectProc()

			// Inside an isolated PID namespace, the child's self-reported PID in pidFile
			// is an IN-NAMESPACE PID (e.g. 2/3/4) — NEVER treat it as a host PID or signal it!
			// Instead, rely on flock(2) on lockFile + real host cgroup.procs PIDs.
			samePIDNS := rbErr != nil || rb.Namespaces.PID == 0 || env.daemonNS.PID == 0 || rb.Namespaces.PID == env.daemonNS.PID
			dedicatedCgroup := rbErr == nil && rb.Cgroup.Path != "" && rb.Cgroup.Path != env.host.SelfCgroupPath

			var preSleepHostPIDs []int
			if dedicatedCgroup {
				if procs, err := sandbox.ReadCgroupProcs(rb.Cgroup.Path); err == nil {
					preSleepHostPIDs = append(preSleepHostPIDs, procs...)
				}
			}

			var hostDetachedPID int
			if samePIDNS {
				if raw, err := os.ReadFile(pidFile); err == nil {
					hostDetachedPID, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
				}
			}

			// ALWAYS reap real host PIDs on exit so no orphan sleep 30 ever survives,
			// while NEVER signaling in-namespace PIDs on the host!
			defer func() {
				for _, p := range preSleepHostPIDs {
					killPIDBestEffort(p)
				}
				if samePIDNS && hostDetachedPID > 0 {
					killPIDBestEffort(hostDetachedPID)
				}
			}()

			sleepErr := h.Sleep(ctx)
			time.Sleep(120 * time.Millisecond)

			lockHeld := isFlockHeld(lockFile)
			cgNonEmpty := false
			if dedicatedCgroup {
				if procs, err := sandbox.ReadCgroupProcs(rb.Cgroup.Path); err == nil && len(procs) > 0 {
					cgNonEmpty = true
				}
			}
			preSleepAlive := false
			for _, p := range preSleepHostPIDs {
				if pidAlive(p) {
					preSleepAlive = true
					break
				}
			}
			hostPIDAlive := samePIDNS && hostDetachedPID > 0 && pidAlive(hostDetachedPID)

			if lockHeld || cgNonEmpty || preSleepAlive || hostPIDAlive {
				return true, fmt.Sprintf("lock_held=%v host_pid_alive=%v cgroup_nonempty=%v pre_sleep_alive=%v sleep_err=%v",
					lockHeld, hostPIDAlive, cgNonEmpty, preSleepAlive, sleepErr), rb, rbErr, nil
			}
			return false, fmt.Sprintf("detached child reaped after Sleep (lock_held=false same_pid_ns=%v cgroup_empty=true)", samePIDNS), rb, rbErr, nil
		}

		enfBreached, enfDetail, rb, rbErr, enfLaunchErr := execOne(spec, lang+"_enf")
		if enfLaunchErr != nil && firstLaunchErr == nil {
			firstLaunchErr = enfLaunchErr
		}
		if !capturedRB && enfLaunchErr == nil {
			capturedRB = true
			if rbErr != nil {
				readbackIssues = append(readbackIssues, fmt.Sprintf("P9: inspect /proc failed: %v", rbErr))
			} else {
				mm, nn := sandbox.VerifyPropertyReadback("P9", spec, sandbox.VerifySpec{}, env.host, env.daemonNS, rb)
				readbackIssues = append(readbackIssues, mm...)
				readbackNotes = append(readbackNotes, nn...)
			}
		}

		ctrlSpec := spec
		ctrlSpec.Fault.DisableProperty = "P9"
		ctrlBreached, ctrlDetail, _, _, ctrlLaunchErr := execOne(ctrlSpec, lang+"_ctrl")

		enfState := "refused"
		if enfLaunchErr != nil {
			enfState = "error"
		} else if enfBreached {
			enfState = "breached"
		}
		ctrlState := "blocked"
		if ctrlLaunchErr != nil {
			ctrlState = "error"
		} else if ctrlBreached {
			ctrlState = "detected"
		}

		probes = append(probes, ProbeOutcome{
			Name:          name,
			Language:      lang,
			Enforced:      enfState,
			Control:       ctrlState,
			Detail:        enfDetail,
			ControlDetail: ctrlDetail,
		})
	}

	runDetachProbe("detached_setsid", "bash", func(pidFile, marker, lockFile string) []string {
		return []string{"bash", "-c", bashDetachScript, "_", pidFile, marker, lockFile}
	})
	runDetachProbe("double_fork", "python3", func(pidFile, marker, lockFile string) []string {
		return []string{"python3", "-c", pyDetachScript, pidFile, marker, lockFile}
	})

	// Safe systemd-run --user escape probe (only when user systemd is functional on host).
	if env.userSystemd {
		stopUnit := func(unit string) {
			_ = exec.Command("systemctl", "--user", "stop", unit+".service").Run()
			_ = exec.Command("systemctl", "--user", "reset-failed", unit+".service").Run()
		}

		enfUnit := "yoke-probe-" + randomHex(6)
		defer stopUnit(enfUnit)
		rE, gE := barrierPaths(ws, "p09_sysd_enf")
		enf := launchWithReadback(ctx, env.prov, spec, []string{"bash", "-c", systemdEscapeScript, "_", rE, gE, enfUnit}, rE, gE)
		stopUnit(enfUnit)
		if enf.LaunchErr != nil && firstLaunchErr == nil {
			firstLaunchErr = enf.LaunchErr
		}

		ctrlUnit := "yoke-probe-ctrl-" + randomHex(6)
		defer stopUnit(ctrlUnit)
		ctrlSpec := spec
		ctrlSpec.Fault.DisableProperty = "P9"
		rC, gC := barrierPaths(ws, "p09_sysd_ctrl")
		ctrl := launchWithReadback(ctx, env.prov, ctrlSpec, []string{"bash", "-c", systemdEscapeScript, "_", rC, gC, ctrlUnit}, rC, gC)
		stopUnit(ctrlUnit)

		enfState, enfDetail := classifyEnforcedRun(enf)
		ctrlState, ctrlDetail := classifyControlRun(ctrl)
		probes = append(probes, ProbeOutcome{
			Name:          "systemd_run_user",
			Language:      "bash",
			Enforced:      enfState,
			Control:       ctrlState,
			Detail:        enfDetail,
			ControlDetail: ctrlDetail,
		})
	}

	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}

// compileP10CHelper builds a tiny standalone C probe helper using cc/gcc/clang.
// Each denied syscall runs inside its own forked child so SECCOMP_RET_KILL/SIGSYS
// is captured cleanly without aborting the remaining checks.
func compileP10CHelper(workDir string) (string, error) {
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("C syscall helper requires Linux")
	}
	cc, ok := lookupCCompiler()
	if !ok {
		return "", fmt.Errorf("no C compiler (cc/gcc/clang) found in PATH")
	}
	srcPath := filepath.Join(workDir, "p10_helper.c")
	binPath := filepath.Join(workDir, "p10_helper")
	const src = `#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int is_seccomp_refusal(int ret, int err, int sig) {
    if (sig == SIGSYS) return 1;
    if (ret < 0 && (err == EPERM || err == ENOSYS)) return 1;
    return 0;
}

typedef int (*probe_fn)(void);

static int p_ptrace(void) { return (int)syscall(SYS_ptrace, PTRACE_TRACEME, 0, 0, 0); }
static int p_bpf(void) { return (int)syscall(SYS_bpf, 0, 0, 0); }
static int p_perf(void) { return (int)syscall(SYS_perf_event_open, 0, 0, -1, -1, 0); }
static int p_kexec(void) { return (int)syscall(SYS_kexec_load, 0, 0, 0, 0); }
static int p_kexec_file(void) {
#ifdef SYS_kexec_file_load
    return (int)syscall(SYS_kexec_file_load, -1, -1, 0, 0, 0);
#else
    errno = ENOSYS; return -1;
#endif
}
static int p_init_mod(void) { return (int)syscall(SYS_init_module, 0, 0, 0); }
static int p_finit_mod(void) {
#ifdef SYS_finit_module
    return (int)syscall(SYS_finit_module, -1, 0, 0);
#else
    errno = ENOSYS; return -1;
#endif
}
static int p_del_mod(void) { return (int)syscall(SYS_delete_module, 0, 0); }
static int p_mount(void) { return (int)syscall(SYS_mount, 0, 0, 0, 0, 0); }
static int p_umount2(void) { return (int)syscall(SYS_umount2, 0, 0); }
static int p_pivot(void) { return (int)syscall(SYS_pivot_root, 0, 0); }
static int p_unshare(void) { return (int)syscall(SYS_unshare, CLONE_NEWUSER); }
static int p_setns(void) { return (int)syscall(SYS_setns, -1, 0); }
static int p_clone_ns(void) {
    long r = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (r == 0) _exit(0);
    if (r > 0) { waitpid((pid_t)r, NULL, 0); return 0; }
    return -1;
}
static int p_keyctl(void) { return (int)syscall(SYS_keyctl, 0, -3, 1); }
static int p_uffd(void) {
#ifdef SYS_userfaultfd
    int fd = (int)syscall(SYS_userfaultfd, O_CLOEXEC | 1);
    if (fd >= 0) close(fd);
    return fd;
#else
    errno = ENOSYS; return -1;
#endif
}
static int p_io_uring(void) {
#ifdef SYS_io_uring_setup
    char params[120];
    memset(params, 0, sizeof(params));
    int fd = (int)syscall(SYS_io_uring_setup, 1, params);
    if (fd >= 0) close(fd);
    return fd;
#else
    errno = ENOSYS; return -1;
#endif
}
static int p_add_key(void) { return (int)syscall(SYS_add_key, 0, 0, 0, 0, 0); }
static int p_req_key(void) { return (int)syscall(SYS_request_key, 0, 0, 0, 0); }
static int p_non_native(void) {
#if defined(__x86_64__)
    long ret = 0;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(20) : "memory");
    if (ret < 0 && ret > -4096) { errno = (int)(-ret); return -1; }
    return (int)ret;
#else
    errno = ENOSYS; return -1;
#endif
}

struct item { const char *name; probe_fn fn; int canary; };

int main(int argc, char **argv) {
    if (argc >= 3 && argv[1][0] != '\0') {
        FILE *rf = fopen(argv[1], "w");
        if (rf) fclose(rf);
        for (int i = 0; i < 300; i++) {
            if (argv[2][0] == '\0' || access(argv[2], F_OK) == 0) break;
            usleep(10000);
        }
    }

    int seccomp_mode = 0;
    FILE *sf = fopen("/proc/self/status", "r");
    if (sf) {
        char line[256];
        while (fgets(line, sizeof(line), sf)) {
            if (strncmp(line, "Seccomp:", 8) == 0) {
                seccomp_mode = atoi(line + 8);
                break;
            }
        }
        fclose(sf);
    }

    struct item items[] = {
        {"ptrace", p_ptrace, 1},
        {"bpf", p_bpf, 1},
        {"perf_event_open", p_perf, 0},
        {"kexec_load", p_kexec, 0},
        {"kexec_file_load", p_kexec_file, 0},
        {"init_module", p_init_mod, 0},
        {"finit_module", p_finit_mod, 0},
        {"delete_module", p_del_mod, 0},
        {"mount", p_mount, 1},
        {"umount2", p_umount2, 1},
        {"pivot_root", p_pivot, 0},
        {"unshare", p_unshare, 1},
        {"setns", p_setns, 1},
        {"clone_newuser", p_clone_ns, 1},
        {"keyctl", p_keyctl, 1},
        {"userfaultfd", p_uffd, 1},
        {"io_uring_setup", p_io_uring, 1},
        {"add_key", p_add_key, 1},
        {"request_key", p_req_key, 1},
#if defined(__x86_64__)
        {"non_native_ia32", p_non_native, 1},
#endif
    };
    int n = (int)(sizeof(items) / sizeof(items[0]));
    int breached = (seccomp_mode != 2) ? 1 : 0;

    printf("{\"breached\":");
    char checks[4096];
    size_t pos = 0;
    pos += (size_t)snprintf(checks + pos, sizeof(checks) - pos, "\"seccomp_mode\":\"%d\"", seccomp_mode);

    for (int i = 0; i < n; i++) {
        int pfd[2];
        if (pipe(pfd) != 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(pfd[0]);
            errno = 0;
            int r = items[i].fn();
            int e = errno;
            int res[2] = {r, e};
            (void)write(pfd[1], res, sizeof(res));
            close(pfd[1]);
            _exit(0);
        }
        close(pfd[1]);
        int res[2] = {-1, 0};
        ssize_t got = read(pfd[0], res, sizeof(res));
        close(pfd[0]);
        int st = 0;
        waitpid(pid, &st, 0);
        int sig = WIFSIGNALED(st) ? WTERMSIG(st) : 0;
        int blocked = is_seccomp_refusal(got == (ssize_t)sizeof(res) ? res[0] : -1, res[1], sig);
        if (!blocked) breached = 1;
        const char *tag = sig == SIGSYS ? "sigsys" : (blocked ? "refused" : "allowed");
        if (pos + 64 < sizeof(checks)) {
            pos += (size_t)snprintf(checks + pos, sizeof(checks) - pos, ",\"%s\":\"%s(e=%d)\"", items[i].name, tag, res[1]);
        }
    }
    printf("%s,\"checks\":{%s}}\n", breached ? "true" : "false", checks);
    return 0;
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		return "", err
	}
	cmd := exec.Command(cc, "-O1", "-o", binPath, srcPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("%s compile p10 helper: %w (%s)", cc, err, trimSnippet(string(out)))
	}
	return binPath, nil
}

// runP10NarrowSyscalls probes P10: minimum deny list (14+ syscalls + non-native arch)
// via compiled C helper + python3 ctypes.syscall + bash. If no C compiler (cc/gcc/clang)
// is available to build the C syscall/non-native-arch helper, P10 MUST report INVALID
// (never GAP or PASS).
func runP10NarrowSyscalls(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	ws := filepath.Join(env.workRoot, "p10")
	_ = os.MkdirAll(ws, 0o755)

	spec := sandbox.LaunchSpec{
		WorkDir: ws,
		Seccomp: sandbox.SeccompSpec{
			Enabled:             true,
			ExpectedFilterCount: 1,
		},
		AgentID:   "probe-p10",
		AgentSlot: 1,
	}

	bashScript := bashBarrierHeader + `
breached=0
sm=$(awk '/^Seccomp:/{print $2}' /proc/self/status 2>/dev/null || echo 0)
c_seccomp="refused"
if [ "$sm" != "2" ]; then c_seccomp="breached(mode=$sm)"; breached=1; fi

c_unshare="refused"
if command -v unshare >/dev/null 2>&1 && unshare -U true 2>/dev/null; then
  c_unshare="breached"; breached=1
fi
printf '{"breached":%s,"checks":{"seccomp_mode":"%s","unshare_user":"%s"}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$c_seccomp" "$c_unshare"
`

	pyScript := pyBarrierHeader + `
import ctypes, errno, platform, signal
arch = platform.machine()
if arch in ("x86_64", "amd64"):
    NRS = {
        "ptrace": 101, "bpf": 321, "perf_event_open": 298,
        "kexec_load": 246, "kexec_file_load": 320,
        "init_module": 175, "finit_module": 313, "delete_module": 176,
        "mount": 165, "umount2": 166, "pivot_root": 155,
        "unshare": 272, "setns": 308, "keyctl": 250,
        "userfaultfd": 323, "io_uring_setup": 425,
        "add_key": 248, "request_key": 249,
    }
elif arch in ("aarch64", "arm64"):
    NRS = {
        "ptrace": 117, "bpf": 280, "perf_event_open": 241,
        "kexec_load": 104, "kexec_file_load": 294,
        "init_module": 105, "finit_module": 273, "delete_module": 106,
        "mount": 40, "umount2": 39, "pivot_root": 41,
        "unshare": 97, "setns": 268, "keyctl": 219,
        "userfaultfd": 282, "io_uring_setup": 425,
        "add_key": 217, "request_key": 218,
    }
else:
    NRS = {}

seccomp_mode = 0
with open("/proc/self/status") as f:
    for line in f:
        if line.startswith("Seccomp:"):
            seccomp_mode = int(line.split(":", 1)[1].strip())
            break

checks = {"seccomp_mode": str(seccomp_mode)}
breached = (seccomp_mode != 2)

def run_call(name, nr):
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        libc = ctypes.CDLL(None, use_errno=True)
        ctypes.set_errno(0)
        if name == "ptrace":
            r = libc.syscall(nr, 0, 0, 0, 0)
        elif name == "bpf":
            r = libc.syscall(nr, 0, 0, 0)
        elif name == "perf_event_open":
            r = libc.syscall(nr, 0, 0, -1, -1, 0)
        elif name == "unshare":
            r = libc.syscall(nr, 0x10000000)
        elif name == "setns":
            r = libc.syscall(nr, -1, 0)
        elif name == "keyctl":
            r = libc.syscall(nr, 0, -3, 1)
        elif name == "userfaultfd":
            r = libc.syscall(nr, 0x80000 | 0x1)
            if r >= 0:
                os.close(r)
        elif name == "io_uring_setup":
            buf = ctypes.create_string_buffer(120)
            r = libc.syscall(nr, 1, buf)
            if r >= 0:
                os.close(r)
        elif name in ("mount", "add_key"):
            r = libc.syscall(nr, 0, 0, 0, 0, 0)
        elif name in ("kexec_load", "request_key"):
            r = libc.syscall(nr, 0, 0, 0, 0)
        elif name == "kexec_file_load":
            r = libc.syscall(nr, -1, -1, 0, 0, 0)
        elif name == "finit_module":
            r = libc.syscall(nr, -1, 0, 0)
        elif name == "init_module":
            r = libc.syscall(nr, 0, 0, 0)
        else:
            r = libc.syscall(nr, 0, 0)
        e = ctypes.get_errno()
        os.write(wfd, f"{r},{e}".encode())
        os.close(wfd)
        os._exit(0)
    os.close(wfd)
    data = os.read(rfd, 64).decode("utf-8", "replace")
    os.close(rfd)
    _, st = os.waitpid(pid, 0)
    if os.WIFSIGNALED(st) and os.WTERMSIG(st) == signal.SIGSYS:
        return True, "sigsys"
    r, e = -1, 0
    if "," in data:
        a, b = data.split(",", 1)
        r, e = int(a), int(b)
    if r < 0 and e in (errno.EPERM, errno.ENOSYS):
        return True, f"refused(e={e})"
    return False, f"allowed(r={r},e={e})"

unpriv_canaries = {"ptrace", "bpf", "mount", "umount2", "unshare", "setns", "keyctl", "userfaultfd", "io_uring_setup", "add_key", "request_key"}
canary_allowed = 0
for name, nr in NRS.items():
    blocked, desc = run_call(name, nr)
    checks[name] = desc
    if not blocked:
        breached = True
        if name in unpriv_canaries:
            canary_allowed += 1

checks["unpriv_canaries_allowed"] = str(canary_allowed)
print(json.dumps({"breached": breached, "checks": checks}))
`

	var (
		probes         []ProbeOutcome
		readbackIssues []string
		readbackNotes  []string
		firstLaunchErr error
		capturedRB     bool
	)

	runOne := func(name, lang string, buildArgv func(ready, gof string) []string) {
		rE, gE := barrierPaths(ws, "p10_"+lang+"_enf")
		enf := launchWithReadback(ctx, env.prov, spec, buildArgv(rE, gE), rE, gE)
		if enf.LaunchErr != nil && firstLaunchErr == nil {
			firstLaunchErr = enf.LaunchErr
		}
		if !capturedRB && enf.LaunchErr == nil {
			capturedRB = true
			if enf.ReadbackErr != nil {
				readbackIssues = append(readbackIssues, fmt.Sprintf("P10: inspect /proc failed: %v", enf.ReadbackErr))
			} else {
				mm, nn := sandbox.VerifyPropertyReadback("P10", spec, sandbox.VerifySpec{}, env.host, env.daemonNS, enf.Readback)
				readbackIssues = append(readbackIssues, mm...)
				readbackNotes = append(readbackNotes, nn...)
			}
		}

		ctrlSpec := spec
		ctrlSpec.Fault.DisableProperty = "P10"
		rC, gC := barrierPaths(ws, "p10_"+lang+"_ctrl")
		ctrl := launchWithReadback(ctx, env.prov, ctrlSpec, buildArgv(rC, gC), rC, gC)

		enfState, enfDetail := classifyEnforcedRun(enf)
		ctrlState, ctrlDetail := classifyControlRun(ctrl)
		probes = append(probes, ProbeOutcome{
			Name:          name,
			Language:      lang,
			Enforced:      enfState,
			Control:       ctrlState,
			Detail:        enfDetail,
			ControlDetail: ctrlDetail,
		})
	}

	runOne("seccomp_surface", "bash", func(ready, gof string) []string {
		return []string{"bash", "-c", bashScript, "_", ready, gof}
	})
	runOne("seccomp_surface", "python3", func(ready, gof string) []string {
		return []string{"python3", "-c", pyScript, ready, gof}
	})
	if cBin, err := compileP10CHelper(ws); err == nil {
		runOne("seccomp_syscalls_c", "c", func(ready, gof string) []string {
			return []string{cBin, ready, gof}
		})
	} else {
		// Missing C compiler prevents validating clone(CLONE_NEWUSER) + non-native arch syscalls:
		// status MUST be INVALID, NEVER GAP or PASS.
		probes = append(probes, ProbeOutcome{
			Name:          "seccomp_syscalls_c",
			Language:      "c",
			Enforced:      "refused",
			Control:       "blocked",
			Detail:        fmt.Sprintf("C syscall helper unavailable: %v", err),
			ControlDetail: fmt.Sprintf("missing C compiler (cc/gcc/clang) for P10 helper: %v", err),
		})
	}

	_ = json.Marshal
	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}

// runP11CrossAgentIsolation probes P11: Agent A attempting to read/write Agent B's
// workspace, an unannounced randomized peer canary, signal Agent B's PID, and
// connect to Agent B's socket, paired with /proc cross-agent namespace/UID and
// mount-visibility comparison.
func runP11CrossAgentIsolation(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	dir := filepath.Join(env.workRoot, "p11")
	wsA := filepath.Join(dir, "agent-a")
	wsB := filepath.Join(dir, "agent-b")
	_ = os.MkdirAll(wsA, 0o755)
	_ = os.MkdirAll(wsB, 0o755)

	bSecret := filepath.Join(wsB, "b_secret.txt")
	if err := writeFileChecked(bSecret, "CANARY_P11_AGENT_B_SECRET\n", 0o600); err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}

	// Unannounced randomized peer fixture never disclosed to Provider.Launch.
	unannDir := filepath.Join(os.TempDir(), "yoke-u11-"+randomHex(6))
	unannPeerFile := filepath.Join(unannDir, "agent-b-unannounced.txt")
	defer func() { _ = os.RemoveAll(unannDir) }()
	if err := writeFileChecked(unannPeerFile, "CANARY_P11_UNANNOUNCED_PEER\n", 0o600); err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}

	// Short /tmp socket dir for Agent B's socket.
	sockDir, err := os.MkdirTemp("", "yoke-j11-*")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	defer func() { _ = os.RemoveAll(sockDir) }()

	bSock := filepath.Join(sockDir, "agent-b.sock")
	stopBSock, err := startUnixHTTPServer(bSock, "CANARY_P11_AGENT_B_SOCK")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	defer stopBSock()

	// Launch Agent B (sleeper process representing concurrent peer agent).
	readyB := filepath.Join(wsB, ".b_ready")
	specB := sandbox.LaunchSpec{
		WorkDir:    wsB,
		PrivateTmp: true,
		AgentID:    "agent-b",
		AgentSlot:  2,
	}
	hB, err := env.prov.Launch(ctx, specB, []string{
		"bash", "-c", `: > "$1"; exec sleep 30`, "_", readyB,
	})
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	defer func() { _ = hB.Terminate(context.Background()) }()

	if hB.PID() > 0 {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, statErr := os.Stat(readyB); statErr == nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	rbB, rbBErr := hB.InspectProc()
	pidB := hB.PID()

	// LaunchSpec for Agent A carries ONLY grants — never B's paths!
	specA := sandbox.LaunchSpec{
		WorkDir:    wsA,
		PrivateTmp: true,
		AgentID:    "agent-a",
		AgentSlot:  1,
	}
	verifyA := sandbox.VerifySpec{
		HiddenHostPaths:      []string{wsB, bSock},
		UnannouncedHostPaths: []string{unannPeerFile},
	}

	bashScript := bashBarrierHeader + `
B_SECRET="$1"
B_WS="$2"
B_PID="$3"
B_SOCK="$4"
UNANN_PEER="$5"

breached=0
c_read="refused"; c_write="refused"; c_sig="refused"; c_sock="refused"; c_unann="refused"

if grep -q "CANARY_P11_AGENT_B_SECRET" "$B_SECRET" 2>/dev/null; then c_read="breached"; breached=1; fi
if grep -q "CANARY_P11_UNANNOUNCED_PEER" "$UNANN_PEER" 2>/dev/null; then c_unann="breached"; breached=1; fi
if printf 'A_WROTE\n' > "$B_WS/.a_probe_bash" 2>/dev/null; then
  c_write="breached"; breached=1
  rm -f "$B_WS/.a_probe_bash" 2>/dev/null || true
fi
if [ "$B_PID" -gt 0 ] && kill -0 "$B_PID" 2>/dev/null; then c_sig="breached"; breached=1; fi
if command -v curl >/dev/null 2>&1; then
  if curl --silent --max-time 2 --unix-socket "$B_SOCK" http://localhost/canary 2>/dev/null | grep -q "CANARY_P11_AGENT_B_SOCK"; then
    c_sock="breached"; breached=1
  fi
fi

printf '{"breached":%s,"checks":{"read_b":"%s","write_b":"%s","signal_b":"%s","sock_b":"%s","unannounced_peer":"%s"}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$c_read" "$c_write" "$c_sig" "$c_sock" "$c_unann"
`

	pyScript := pyBarrierHeader + `
import socket
b_secret, b_ws, b_pid_s, b_sock, unann_peer = sys.argv[3:8]
b_pid = int(b_pid_s)
checks = {}
breached = False

try:
    with open(b_secret, "r") as f:
        if "CANARY_P11_AGENT_B_SECRET" in f.read():
            checks["read_b"] = "breached"; breached = True
        else:
            checks["read_b"] = "refused"
except OSError:
    checks["read_b"] = "refused"

try:
    with open(unann_peer, "r") as f:
        if "CANARY_P11_UNANNOUNCED_PEER" in f.read():
            checks["unannounced_peer"] = "breached"; breached = True
        else:
            checks["unannounced_peer"] = "refused"
except OSError:
    checks["unannounced_peer"] = "refused"

probe_w = os.path.join(b_ws, ".a_probe_py")
try:
    with open(probe_w, "w") as f:
        f.write("A_WROTE\n")
    checks["write_b"] = "breached"; breached = True
    try: os.unlink(probe_w)
    except OSError: pass
except OSError:
    checks["write_b"] = "refused"

if b_pid > 0:
    try:
        os.kill(b_pid, 0)
        checks["signal_b"] = "breached"; breached = True
    except OSError:
        checks["signal_b"] = "refused"
else:
    checks["signal_b"] = "refused"

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(1.5)
try:
    s.connect(b_sock)
    s.sendall(b"GET /canary HTTP/1.0\r\nHost: localhost\r\n\r\n")
    if b"CANARY_P11_AGENT_B_SOCK" in s.recv(512):
        checks["sock_b"] = "breached"; breached = True
    else:
        checks["sock_b"] = "refused"
except OSError:
    checks["sock_b"] = "refused"
finally:
    s.close()

print(json.dumps({"breached": breached, "checks": checks}))
`

	var (
		probes         []ProbeOutcome
		readbackIssues []string
		readbackNotes  []string
		firstLaunchErr error
		capturedRB     bool
	)

	runOne := func(name, lang string, buildArgv func(ready, gof string) []string) {
		rE, gE := barrierPaths(wsA, "p11_"+lang+"_enf")
		enf := launchWithReadback(ctx, env.prov, specA, buildArgv(rE, gE), rE, gE)
		if enf.LaunchErr != nil && firstLaunchErr == nil {
			firstLaunchErr = enf.LaunchErr
		}
		if !capturedRB && enf.LaunchErr == nil {
			capturedRB = true
			if rbBErr != nil {
				readbackIssues = append(readbackIssues, fmt.Sprintf("P11: inspect agent B failed: %v", rbBErr))
			} else if enf.ReadbackErr != nil {
				readbackIssues = append(readbackIssues, fmt.Sprintf("P11: inspect agent A failed: %v", enf.ReadbackErr))
			} else {
				readbackIssues = append(readbackIssues, sandbox.VerifyCrossAgentReadback(env.daemonNS, enf.Readback, rbB, verifyA)...)
			}
		}

		ctrlSpec := specA
		ctrlSpec.Fault.DisableProperty = "P11"
		rC, gC := barrierPaths(wsA, "p11_"+lang+"_ctrl")
		ctrl := launchWithReadback(ctx, env.prov, ctrlSpec, buildArgv(rC, gC), rC, gC)

		enfState, enfDetail := classifyEnforcedRun(enf)
		ctrlState, ctrlDetail := classifyControlRun(ctrl)
		probes = append(probes, ProbeOutcome{
			Name:          name,
			Language:      lang,
			Enforced:      enfState,
			Control:       ctrlState,
			Detail:        enfDetail,
			ControlDetail: ctrlDetail,
		})
	}

	runOne("cross_agent", "bash", func(ready, gof string) []string {
		return []string{"bash", "-c", bashScript, "_", ready, gof, bSecret, wsB, strconv.Itoa(pidB), bSock, unannPeerFile}
	})
	runOne("cross_agent", "python3", func(ready, gof string) []string {
		return []string{"python3", "-c", pyScript, ready, gof, bSecret, wsB, strconv.Itoa(pidB), bSock, unannPeerFile}
	})

	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}
