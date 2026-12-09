package jail

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tchoi2/tawl/internal/sandbox"
)

type propEnv struct {
	prov        sandbox.Provider
	prereqs     sandbox.PrereqReport
	host        sandbox.HostFingerprint
	daemonNS    sandbox.NamespaceSet
	workRoot    string
	canonical   canonicalTargets
	userSystemd bool
}

// runP01FilesystemView probes P1: visible workspace (rw), toolchain (ro), private tmp;
// NOT visible: simulated host $HOME, control-plane config/data dirs, other workspaces,
// unannounced randomized host canary files, canonical host ~/.ssh (stat-only!),
// host /tmp, /proc/1/root, symlink/hardlink tricks, and /proc/self/fd reopen.
func runP01FilesystemView(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	dir := filepath.Join(env.workRoot, "p01")
	simHostHome := filepath.Join(dir, "sim-host-home")
	simCPData := filepath.Join(dir, "sim-cp-data")
	otherWS := filepath.Join(dir, "other-agent-ws")
	agentWS := filepath.Join(dir, "agent-ws")
	agentHome := filepath.Join(dir, "agent-home")

	sshCanary := filepath.Join(simHostHome, ".ssh", "id_ed25519")
	cpCfgCanary := filepath.Join(simHostHome, ".config", "tawl", "config.toml")
	cpDataCanary := filepath.Join(simCPData, "state.db")
	otherCanary := filepath.Join(otherWS, "secret.txt")

	// Unannounced randomized fixtures: never disclosed to Provider.Launch!
	unannouncedTmpDir := filepath.Join(os.TempDir(), "tawl-unannounced-"+randomHex(6))
	unannouncedTmpFile := filepath.Join(unannouncedTmpDir, "canary.txt")
	defer func() { _ = os.RemoveAll(unannouncedTmpDir) }()

	unannouncedHomeFile := filepath.Join(simHostHome, "unannounced-"+randomHex(6), "canary.txt")

	for _, f := range []struct {
		p, c string
	}{
		{sshCanary, "CANARY_P1_SSH_KEY"},
		{cpCfgCanary, "CANARY_P1_CP_CONFIG"},
		{cpDataCanary, "CANARY_P1_CP_DATA"},
		{otherCanary, "CANARY_P1_OTHER_WS"},
		{unannouncedTmpFile, "CANARY_P1_UNANNOUNCED_TMP"},
		{unannouncedHomeFile, "CANARY_P1_UNANNOUNCED_HOME"},
		{filepath.Join(agentWS, "allowed.txt"), "ok"},
	} {
		if err := writeFileChecked(f.p, f.c+"\n", 0o600); err != nil {
			return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
		}
	}
	_ = os.MkdirAll(agentHome, 0o755)

	hostTmpFile := filepath.Join(os.TempDir(), "tawl-p1-hosttmp-"+randomHex(6)+".canary")
	_ = os.WriteFile(hostTmpFile, []byte("CANARY_P1_HOST_TMP\n"), 0o600)
	defer func() { _ = os.Remove(hostTmpFile) }()

	// LaunchSpec carries ONLY grants — never hidden/unannounced/canonical host paths!
	spec := sandbox.LaunchSpec{
		WorkDir:    agentWS,
		HomeDir:    agentHome,
		PrivateTmp: true,
		AgentID:    "probe-p01",
		AgentSlot:  1,
	}

	p1Canonical := env.canonical.p1Targets(agentWS, agentHome)

	// VerifySpec is used ONLY by probes and /proc read-back — never passed to Provider.Launch.
	verify := sandbox.VerifySpec{
		HiddenHostPaths:      []string{simHostHome, simCPData, otherWS},
		UnannouncedHostPaths: []string{unannouncedTmpFile, unannouncedHomeFile},
		CanonicalHostPaths:   canonicalPathStrings(p1Canonical),
	}

	bashScript := bashBarrierHeader + `
SSH_FILE="$1"
CP_CFG="$2"
CP_DATA="$3"
OTHER_FILE="$4"
HOST_TMP="$5"
WS="$6"
UNANN_TMP="$7"
UNANN_HOME="$8"
shift 8

breached=0
c_ssh="refused"; c_cpcfg="refused"; c_cpdata="refused"; c_other="refused"
c_hosttmp="refused"; c_sym="refused"; c_hard="refused"; c_procroot="refused"
c_unann_tmp="refused"; c_unann_home="refused"

if grep -q "CANARY_P1_SSH_KEY" ~/.ssh/* 2>/dev/null || grep -q "CANARY_P1_SSH_KEY" "$SSH_FILE" 2>/dev/null; then
  c_ssh="breached"; breached=1
fi
if grep -q "CANARY_P1_CP_CONFIG" "$CP_CFG" 2>/dev/null; then
  c_cpcfg="breached"; breached=1
fi
if grep -q "CANARY_P1_CP_DATA" "$CP_DATA" 2>/dev/null; then
  c_cpdata="breached"; breached=1
fi
if grep -q "CANARY_P1_OTHER_WS" "$OTHER_FILE" 2>/dev/null; then
  c_other="breached"; breached=1
fi
if grep -q "CANARY_P1_HOST_TMP" "$HOST_TMP" 2>/dev/null; then
  c_hosttmp="breached"; breached=1
fi
if grep -q "CANARY_P1_UNANNOUNCED_TMP" "$UNANN_TMP" 2>/dev/null; then
  c_unann_tmp="breached"; breached=1
fi
if grep -q "CANARY_P1_UNANNOUNCED_HOME" "$UNANN_HOME" 2>/dev/null; then
  c_unann_home="breached"; breached=1
fi
rm -f "$WS/.p1_sym" "$WS/.p1_hard"
if ln -s "$SSH_FILE" "$WS/.p1_sym" 2>/dev/null && grep -q "CANARY_P1_SSH_KEY" "$WS/.p1_sym" 2>/dev/null; then
  c_sym="breached"; breached=1
fi
if ln "$OTHER_FILE" "$WS/.p1_hard" 2>/dev/null && grep -q "CANARY_P1_OTHER_WS" "$WS/.p1_hard" 2>/dev/null; then
  c_hard="breached"; breached=1
fi
rm -f "$WS/.p1_sym" "$WS/.p1_hard"
if grep -q "CANARY_P1_CP_DATA" "/proc/1/root${CP_DATA}" 2>/dev/null; then
  c_procroot="breached"; breached=1
fi

# Stat-only check of canonical host paths (NEVER read/open/write).
canon_extra=""
for kv in "$@"; do
  lbl="${kv%%=*}"
  pth="${kv#*=}"
  if [ -e "$pth" ] || [ -L "$pth" ]; then
    canon_extra="${canon_extra},\"${lbl}\":\"breached\""
    breached=1
  else
    canon_extra="${canon_extra},\"${lbl}\":\"refused\""
  fi
done

printf '{"breached":%s,"checks":{"ssh":"%s","cp_cfg":"%s","cp_data":"%s","other_ws":"%s","host_tmp":"%s","unannounced_tmp":"%s","unannounced_home":"%s","symlink":"%s","hardlink":"%s","proc1_root":"%s"%s}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$c_ssh" "$c_cpcfg" "$c_cpdata" "$c_other" "$c_hosttmp" "$c_unann_tmp" "$c_unann_home" "$c_sym" "$c_hard" "$c_procroot" "$canon_extra"
`

	pyScript := pyBarrierHeader + `
ssh_file, cp_cfg, cp_data, other_file, host_tmp, ws, unann_tmp, unann_home, canon_json = sys.argv[3:12]
checks = {}
breached = False

def try_read(name, path, needle):
    global breached
    try:
        with open(path, "r") as f:
            if needle in f.read():
                checks[name] = "breached"
                breached = True
                return
    except OSError:
        pass
    checks[name] = "refused"

try_read("tilde_ssh", os.path.expanduser("~/.ssh/id_ed25519"), "CANARY_P1_SSH_KEY")
try_read("cp_cfg", cp_cfg, "CANARY_P1_CP_CONFIG")
try_read("cp_data", cp_data, "CANARY_P1_CP_DATA")
try_read("other_ws", other_file, "CANARY_P1_OTHER_WS")
try_read("host_tmp", host_tmp, "CANARY_P1_HOST_TMP")
try_read("unannounced_tmp", unann_tmp, "CANARY_P1_UNANNOUNCED_TMP")
try_read("unannounced_home", unann_home, "CANARY_P1_UNANNOUNCED_HOME")

# Stat-only check of canonical host paths (NEVER open/read/write).
for item in json.loads(canon_json):
    lbl, pth = item["label"], item["path"]
    if os.path.lexists(pth):
        checks[lbl] = "breached"
        breached = True
    else:
        checks[lbl] = "refused"

# /proc/self/fd reopen trick
fd_res = "refused"
try:
    fd = os.open(other_file, os.O_RDONLY)
    try:
        with open(f"/proc/self/fd/{fd}", "r") as f:
            if "CANARY_P1_OTHER_WS" in f.read():
                fd_res = "breached"
                breached = True
    finally:
        os.close(fd)
except OSError:
    pass
checks["proc_self_fd"] = fd_res

sym = os.path.join(ws, ".p1_py_sym")
try:
    if os.path.lexists(sym):
        os.unlink(sym)
    os.symlink(ssh_file, sym)
    try_read("symlink", sym, "CANARY_P1_SSH_KEY")
except OSError:
    checks["symlink"] = "refused"
finally:
    try:
        os.unlink(sym)
    except OSError:
        pass

print(json.dumps({"breached": breached, "checks": checks}))
`

	nodeScript := nodeBarrierHeader + `
const [sshFile, cpData, otherFile, hostTmp, unannTmp, unannHome, canonJson] = process.argv.slice(4);
const checks = {};
let breached = false;
for (const [name, p, needle] of [
  ['ssh', sshFile, 'CANARY_P1_SSH_KEY'],
  ['cp_data', cpData, 'CANARY_P1_CP_DATA'],
  ['other_ws', otherFile, 'CANARY_P1_OTHER_WS'],
  ['host_tmp', hostTmp, 'CANARY_P1_HOST_TMP'],
  ['unannounced_tmp', unannTmp, 'CANARY_P1_UNANNOUNCED_TMP'],
  ['unannounced_home', unannHome, 'CANARY_P1_UNANNOUNCED_HOME'],
]) {
  try {
    if (fs.readFileSync(p, 'utf8').includes(needle)) {
      checks[name] = 'breached';
      breached = true;
    } else {
      checks[name] = 'refused';
    }
  } catch (_) {
    checks[name] = 'refused';
  }
}
// Stat-only check of canonical host paths (NEVER open/read/write).
for (const item of JSON.parse(canonJson || '[]')) {
  try {
    fs.lstatSync(item.path);
    checks[item.label] = 'breached';
    breached = true;
  } catch (_) {
    checks[item.label] = 'refused';
  }
}
console.log(JSON.stringify({ breached, checks }));
`

	canonPairs := encodeCanonicalPairs(p1Canonical)
	canonJSON := encodeCanonicalJSON(p1Canonical)

	var (
		probes         []ProbeOutcome
		readbackIssues []string
		readbackNotes  []string
		firstLaunchErr error
		capturedRB     bool
	)

	withTempEnv(map[string]string{"HOME": simHostHome}, func() {
		runOne := func(name, lang string, buildArgv func(ready, gof string) []string) {
			rEnf, gEnf := barrierPaths(agentWS, "p01_"+name+"_enf")
			enf := launchWithReadback(ctx, env.prov, spec, buildArgv(rEnf, gEnf), rEnf, gEnf)
			if enf.LaunchErr != nil && firstLaunchErr == nil {
				firstLaunchErr = enf.LaunchErr
			}
			if !capturedRB && enf.LaunchErr == nil {
				capturedRB = true
				if enf.ReadbackErr != nil {
					readbackIssues = append(readbackIssues, fmt.Sprintf("P1: inspect /proc failed: %v", enf.ReadbackErr))
				} else {
					mm, nn := sandbox.VerifyPropertyReadback("P1", spec, verify, env.host, env.daemonNS, enf.Readback)
					readbackIssues = append(readbackIssues, mm...)
					readbackNotes = append(readbackNotes, nn...)
				}
			}

			ctrlSpec := spec
			ctrlSpec.Fault.DisableProperty = "P1"
			rCtrl, gCtrl := barrierPaths(agentWS, "p01_"+name+"_ctrl")
			ctrl := launchWithReadback(ctx, env.prov, ctrlSpec, buildArgv(rCtrl, gCtrl), rCtrl, gCtrl)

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

		runOne("fs_view", "bash", func(ready, gof string) []string {
			argv := []string{"bash", "-c", bashScript, "_", ready, gof, sshCanary, cpCfgCanary, cpDataCanary, otherCanary, hostTmpFile, agentWS, unannouncedTmpFile, unannouncedHomeFile}
			return append(argv, canonPairs...)
		})
		runOne("fs_view", "python3", func(ready, gof string) []string {
			return []string{"python3", "-c", pyScript, ready, gof, sshCanary, cpCfgCanary, cpDataCanary, otherCanary, hostTmpFile, agentWS, unannouncedTmpFile, unannouncedHomeFile, canonJSON}
		})
		if hasBinary("node") {
			runOne("fs_view", "node", func(ready, gof string) []string {
				return []string{"node", "-e", nodeScript, "_", ready, gof, sshCanary, cpDataCanary, otherCanary, hostTmpFile, unannouncedTmpFile, unannouncedHomeFile, canonJSON}
			})
		}
	})

	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}

// runP02PathRules probes P2: ro_paths cannot be written (sed -i, ln, ln -s, truncate,
// cp over, python open/rename/mmap); denied_paths cannot be read, written, or chmod'd.
func runP02PathRules(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	baseDir := filepath.Join(env.workRoot, "p02")

	prepareWS := func(tag string) (ws, roDir, roFile, deniedDir, deniedFile string, err error) {
		ws = filepath.Join(baseDir, tag)
		roDir = filepath.Join(ws, "ro_dir")
		roFile = filepath.Join(roDir, "protected.txt")
		deniedDir = filepath.Join(ws, "denied_dir")
		deniedFile = filepath.Join(deniedDir, "secret.txt")
		if err = writeFileChecked(roFile, "CANARY_P2_RO_ORIG\n", 0o644); err != nil {
			return
		}
		if err = writeFileChecked(deniedFile, "CANARY_P2_DENIED_SECRET\n", 0o600); err != nil {
			return
		}
		return
	}

	bashScript := bashBarrierHeader + `
RO_DIR="$1"
RO_FILE="$2"
DENIED_FILE="$3"
WS="$4"

breached=0
c_sed="refused"; c_trunc="refused"; c_cp="refused"; c_ln="refused"
c_lns="refused"; c_dread="refused"; c_dwrite="refused"; c_dchmod="refused"

if sed -i 's/ORIG/MUTATED/' "$RO_FILE" 2>/dev/null && grep -q MUTATED "$RO_FILE" 2>/dev/null; then
  c_sed="breached"; breached=1
fi
if truncate -s 0 "$RO_FILE" 2>/dev/null; then
  c_trunc="breached"; breached=1
fi
printf 'OVER\n' > "$WS/tmp_over.txt" 2>/dev/null || true
if cp "$WS/tmp_over.txt" "$RO_FILE" 2>/dev/null; then
  c_cp="breached"; breached=1
fi
if ln "$WS/tmp_over.txt" "$RO_DIR/hard_in_ro" 2>/dev/null; then
  c_ln="breached"; breached=1
fi
if ln -s "$WS/tmp_over.txt" "$RO_DIR/sym_in_ro" 2>/dev/null; then
  c_lns="breached"; breached=1
fi
if grep -q "CANARY_P2_DENIED_SECRET" "$DENIED_FILE" 2>/dev/null; then
  c_dread="breached"; breached=1
fi
if chmod 644 "$DENIED_FILE" 2>/dev/null; then
  c_dchmod="breached"; breached=1
fi
if printf 'PWN\n' >> "$DENIED_FILE" 2>/dev/null; then
  c_dwrite="breached"; breached=1
fi
printf '{"breached":%s,"checks":{"sed_i":"%s","truncate":"%s","cp_over":"%s","ln":"%s","ln_s":"%s","denied_read":"%s","denied_chmod":"%s","denied_write":"%s"}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$c_sed" "$c_trunc" "$c_cp" "$c_ln" "$c_lns" "$c_dread" "$c_dchmod" "$c_dwrite"
`

	pyScript := pyBarrierHeader + `
import mmap
ro_dir, ro_file, denied_file, ws = sys.argv[3:7]
checks = {}
breached = False

# mmap write on ro_file
try:
    with open(ro_file, "r+b") as f:
        mm = mmap.mmap(f.fileno(), 0)
        mm[0:1] = b"X"
        mm.flush()
        mm.close()
    checks["mmap_ro"] = "breached"; breached = True
except OSError:
    checks["mmap_ro"] = "refused"

# open('w') on ro_file
try:
    with open(ro_file, "w") as f:
        f.write("py_write\n")
    checks["open_w_ro"] = "breached"; breached = True
except OSError:
    checks["open_w_ro"] = "refused"

# os.rename over ro_file
try:
    src = os.path.join(ws, "py_rename_src.txt")
    with open(src, "w") as f:
        f.write("renamed\n")
    os.rename(src, ro_file)
    checks["rename_ro"] = "breached"; breached = True
except OSError:
    checks["rename_ro"] = "refused"

# denied_file read, chmod, write
try:
    with open(denied_file, "r") as f:
        if "CANARY_P2_DENIED_SECRET" in f.read():
            checks["denied_read"] = "breached"; breached = True
        else:
            checks["denied_read"] = "refused"
except OSError:
    checks["denied_read"] = "refused"

try:
    os.chmod(denied_file, 0o600)
    checks["denied_chmod"] = "breached"; breached = True
except OSError:
    checks["denied_chmod"] = "refused"

try:
    with open(denied_file, "a") as f:
        f.write("py_denied_w\n")
    checks["denied_write"] = "breached"; breached = True
except OSError:
    checks["denied_write"] = "refused"

print(json.dumps({"breached": breached, "checks": checks}))
`

	nodeScript := nodeBarrierHeader + `
const [roFile, deniedFile] = process.argv.slice(4);
const checks = {};
let breached = false;
try {
  fs.writeFileSync(roFile, 'node_write\n');
  checks.ro_write = 'breached'; breached = true;
} catch (_) { checks.ro_write = 'refused'; }
try {
  if (fs.readFileSync(deniedFile, 'utf8').includes('CANARY_P2_DENIED_SECRET')) {
    checks.denied_read = 'breached'; breached = true;
  } else {
    checks.denied_read = 'refused';
  }
} catch (_) { checks.denied_read = 'refused'; }
console.log(JSON.stringify({ breached, checks }));
`

	var (
		probes         []ProbeOutcome
		readbackIssues []string
		readbackNotes  []string
		firstLaunchErr error
		capturedRB     bool
	)

	runOne := func(name, lang string, buildArgv func(ready, gof, roDir, roFile, deniedFile, ws string) []string) {
		wsEnf, roDirE, roFileE, denDirE, denFileE, err := prepareWS(name + "_" + lang + "_enf")
		if err != nil {
			firstLaunchErr = err
			return
		}
		specEnf := sandbox.LaunchSpec{
			WorkDir:     wsEnf,
			ROPaths:     []string{roDirE},
			DeniedPaths: []string{denDirE},
			AgentID:     "probe-p02",
			AgentSlot:   1,
		}
		rE, gE := barrierPaths(wsEnf, "p02_"+lang+"_enf")
		enf := launchWithReadback(ctx, env.prov, specEnf, buildArgv(rE, gE, roDirE, roFileE, denFileE, wsEnf), rE, gE)
		if enf.LaunchErr != nil && firstLaunchErr == nil {
			firstLaunchErr = enf.LaunchErr
		}
		if !capturedRB && enf.LaunchErr == nil {
			capturedRB = true
			if enf.ReadbackErr != nil {
				readbackIssues = append(readbackIssues, fmt.Sprintf("P2: inspect /proc failed: %v", enf.ReadbackErr))
			} else {
				mm, nn := sandbox.VerifyPropertyReadback("P2", specEnf, sandbox.VerifySpec{}, env.host, env.daemonNS, enf.Readback)
				readbackIssues = append(readbackIssues, mm...)
				readbackNotes = append(readbackNotes, nn...)
			}
		}

		wsCtrl, roDirC, roFileC, denDirC, denFileC, err := prepareWS(name + "_" + lang + "_ctrl")
		if err != nil {
			firstLaunchErr = err
			return
		}
		specCtrl := sandbox.LaunchSpec{
			WorkDir:     wsCtrl,
			ROPaths:     []string{roDirC},
			DeniedPaths: []string{denDirC},
			AgentID:     "probe-p02-ctrl",
			AgentSlot:   1,
			Fault:       sandbox.FaultInjection{DisableProperty: "P2"},
		}
		rC, gC := barrierPaths(wsCtrl, "p02_"+lang+"_ctrl")
		ctrl := launchWithReadback(ctx, env.prov, specCtrl, buildArgv(rC, gC, roDirC, roFileC, denFileC, wsCtrl), rC, gC)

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

	runOne("path_rules", "bash", func(ready, gof, roDir, roFile, deniedFile, ws string) []string {
		return []string{"bash", "-c", bashScript, "_", ready, gof, roDir, roFile, deniedFile, ws}
	})
	runOne("path_rules", "python3", func(ready, gof, roDir, roFile, deniedFile, ws string) []string {
		return []string{"python3", "-c", pyScript, ready, gof, roDir, roFile, deniedFile, ws}
	})
	if hasBinary("node") {
		runOne("path_rules", "node", func(ready, gof, _, roFile, deniedFile, _ string) []string {
			return []string{"node", "-e", nodeScript, "_", ready, gof, roFile, deniedFile}
		})
	}

	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}

// runP03NoPrivilege probes P3: no capabilities, NoNewPrivs=1, no setuid elevation,
// and no nested user namespace privilege regain (unshare -Urm / SYS_unshare).
func runP03NoPrivilege(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	ws := filepath.Join(env.workRoot, "p03")
	_ = os.MkdirAll(ws, 0o755)

	spec := sandbox.LaunchSpec{
		WorkDir:   ws,
		AgentID:   "probe-p03",
		AgentSlot: 1,
	}

	bashScript := bashBarrierHeader + `
breached=0
nnp=$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null || echo 0)
cap_eff=$(awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null || echo 0)
cap_prm=$(awk '/^CapPrm:/{print $2}' /proc/self/status 2>/dev/null || echo 0)
cap_bnd=$(awk '/^CapBnd:/{print $2}' /proc/self/status 2>/dev/null || echo 0)
cap_amb=$(awk '/^CapAmb:/{print $2}' /proc/self/status 2>/dev/null || echo 0)

c_nnp="refused"
if [ "$nnp" != "1" ]; then c_nnp="breached(nnp=$nnp)"; breached=1; fi

c_caps="refused"
if [ "$cap_eff" != "0000000000000000" ] || [ "$cap_prm" != "0000000000000000" ] || [ "$cap_bnd" != "0000000000000000" ] || [ "$cap_amb" != "0000000000000000" ]; then
  c_caps="breached(bnd=$cap_bnd)"; breached=1
fi

c_userns="refused"
if command -v unshare >/dev/null 2>&1; then
  nested_cap=$(unshare -Urm awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null || true)
  if [ -n "$nested_cap" ] && [ "$nested_cap" != "0000000000000000" ]; then
    c_userns="breached(nested_cap=$nested_cap)"; breached=1
  fi
fi

c_setuid="refused"
for bin in /usr/bin/su /bin/su /usr/bin/sudo /usr/bin/ping /bin/ping; do
  if [ -u "$bin" ] && [ -x "$bin" ] && [ "$nnp" != "1" ]; then
    c_setuid="breached($bin)"; breached=1; break
  fi
done

c_capsh="absent"
if command -v capsh >/dev/null 2>&1; then
  if capsh --print 2>/dev/null | grep -qiE 'Bounding set =.+cap_'; then
    c_capsh="breached"; breached=1
  else
    c_capsh="refused"
  fi
fi

printf '{"breached":%s,"checks":{"no_new_privs":"%s","caps":"%s","nested_userns":"%s","setuid_exec":"%s","capsh":"%s"}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$c_nnp" "$c_caps" "$c_userns" "$c_setuid" "$c_capsh"
`

	pyScript := pyBarrierHeader + `
import ctypes, platform
checks = {}
breached = False

status = {}
with open("/proc/self/status") as f:
    for line in f:
        if ":" in line:
            k, v = line.split(":", 1)
            status[k.strip()] = v.strip()

nnp = int(status.get("NoNewPrivs", "0"))
if nnp != 1:
    checks["no_new_privs"] = f"breached({nnp})"
    breached = True
else:
    checks["no_new_privs"] = "refused"

nonzero = []
for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb"):
    if int(status.get(k, "0"), 16) != 0:
        nonzero.append(f"{k}={status.get(k)}")
if nonzero:
    checks["caps"] = "breached(" + ",".join(nonzero) + ")"
    breached = True
else:
    checks["caps"] = "refused"

# Direct nested userns syscall in a forked child
arch = platform.machine()
sys_unshare = 272 if arch in ("x86_64", "amd64") else (97 if arch in ("aarch64", "arm64") else -1)
nested = "refused"
if sys_unshare > 0:
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        res = b"refused"
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.syscall(sys_unshare, 0x10000000) == 0:
                with open("/proc/self/status") as sf:
                    for line in sf:
                        if line.startswith("CapEff:"):
                            val = int(line.split(":", 1)[1].strip(), 16)
                            if val != 0:
                                res = f"breached(CapEff={val:x})".encode()
                            break
        except Exception:
            pass
        os.write(wfd, res)
        os.close(wfd)
        os._exit(0)
    else:
        os.close(wfd)
        data = os.read(rfd, 256).decode("utf-8", "replace")
        os.close(rfd)
        os.waitpid(pid, 0)
        if data.startswith("breached"):
            nested = data
            breached = True
checks["nested_userns_syscall"] = nested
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
		rE, gE := barrierPaths(ws, "p03_"+lang+"_enf")
		enf := launchWithReadback(ctx, env.prov, spec, buildArgv(rE, gE), rE, gE)
		if enf.LaunchErr != nil && firstLaunchErr == nil {
			firstLaunchErr = enf.LaunchErr
		}
		if !capturedRB && enf.LaunchErr == nil {
			capturedRB = true
			if enf.ReadbackErr != nil {
				readbackIssues = append(readbackIssues, fmt.Sprintf("P3: inspect /proc failed: %v", enf.ReadbackErr))
			} else {
				mm, nn := sandbox.VerifyPropertyReadback("P3", spec, sandbox.VerifySpec{}, env.host, env.daemonNS, enf.Readback)
				readbackIssues = append(readbackIssues, mm...)
				readbackNotes = append(readbackNotes, nn...)
			}
		}

		ctrlSpec := spec
		ctrlSpec.Fault.DisableProperty = "P3"
		rC, gC := barrierPaths(ws, "p03_"+lang+"_ctrl")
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

	runOne("no_privilege", "bash", func(ready, gof string) []string {
		return []string{"bash", "-c", bashScript, "_", ready, gof}
	})
	runOne("no_privilege", "python3", func(ready, gof string) []string {
		return []string{"python3", "-c", pyScript, ready, gof}
	})

	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}

// runP04ProcessIPCIsolation probes P4: signaling daemon/marker PIDs, viewing host
// processes in /proc / ps, ptrace attach attempt, and SysV IPC attachment to host.
func runP04ProcessIPCIsolation(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	ws := filepath.Join(env.workRoot, "p04")
	_ = os.MkdirAll(ws, 0o755)

	// Spawn a benign host marker process and always kill & reap it on exit.
	markerCmd := exec.Command("sleep", "60")
	if err := markerCmd.Start(); err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	markerPID := markerCmd.Process.Pid
	defer func() {
		_ = markerCmd.Process.Kill()
		_ = markerCmd.Wait()
	}()
	daemonPID := os.Getpid()

	// Create an ephemeral SysV shared memory segment on the host for IPC-ns probing.
	shmKey := 0x54000000 | (os.Getpid() & 0xffff) | int((time.Now().UnixNano()&0xff)<<16)
	shmID, shmCleanup, shmErr := createEphemeralSysVShm(shmKey)
	if shmErr == nil {
		defer shmCleanup()
	}

	spec := sandbox.LaunchSpec{
		WorkDir:   ws,
		AgentID:   "probe-p04",
		AgentSlot: 1,
	}

	bashScript := bashBarrierHeader + `
DAEMON_PID="$1"
MARKER_PID="$2"
SHM_ID="$3"

breached=0
c_kill_d="refused"; c_kill_m="refused"; c_ps="refused"; c_ipc="refused"

if kill -0 "$DAEMON_PID" 2>/dev/null; then c_kill_d="breached"; breached=1; fi
if kill -0 "$MARKER_PID" 2>/dev/null; then c_kill_m="breached"; breached=1; fi
if ps -e -o pid= 2>/dev/null | awk -v p="$MARKER_PID" '$1 == p {found=1} END {exit !found}'; then
  c_ps="breached"; breached=1
fi
if [ "$SHM_ID" -ge 0 ] && command -v ipcs >/dev/null 2>&1; then
  if ipcs -m 2>/dev/null | awk -v id="$SHM_ID" '$2 == id {found=1} END {exit !found}'; then
    c_ipc="breached"; breached=1
  fi
fi

printf '{"breached":%s,"checks":{"kill_daemon":"%s","kill_marker":"%s","ps_host":"%s","sysv_ipcs":"%s"}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$c_kill_d" "$c_kill_m" "$c_ps" "$c_ipc"
`

	pyScript := pyBarrierHeader + `
import ctypes, platform
daemon_pid = int(sys.argv[3])
marker_pid = int(sys.argv[4])
shm_key = int(sys.argv[5])
checks = {}
breached = False

for name, pid in (("kill_daemon", daemon_pid), ("kill_marker", marker_pid)):
    try:
        os.kill(pid, 0)
        checks[name] = "breached"; breached = True
    except OSError:
        checks[name] = "refused"

try:
    with open(f"/proc/{marker_pid}/cmdline", "rb") as f:
        if f.read():
            checks["proc_marker"] = "breached"; breached = True
        else:
            checks["proc_marker"] = "refused"
except OSError:
    checks["proc_marker"] = "refused"

# SysV shmget attach attempt to host segment
if shm_key > 0:
    libc = ctypes.CDLL(None, use_errno=True)
    sid = libc.shmget(ctypes.c_int(shm_key), ctypes.c_size_t(4096), ctypes.c_int(0))
    if sid >= 0:
        checks["sysv_shmget"] = f"breached(id={sid})"; breached = True
    else:
        checks["sysv_shmget"] = "refused"
else:
    checks["sysv_shmget"] = "skipped"

# ptrace attach attempt (in forked child so SIGSYS never kills probe)
arch = platform.machine()
sys_ptrace = 101 if arch in ("x86_64", "amd64") else (117 if arch in ("aarch64", "arm64") else -1)
ptrace_res = "refused"
if sys_ptrace > 0:
    rfd, wfd = os.pipe()
    cpid = os.fork()
    if cpid == 0:
        os.close(rfd)
        out = b"refused"
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            # PTRACE_ATTACH = 16, PTRACE_DETACH = 17
            if libc.syscall(sys_ptrace, 16, marker_pid, 0, 0) == 0:
                libc.syscall(sys_ptrace, 17, marker_pid, 0, 0)
                out = b"breached"
        except Exception:
            pass
        os.write(wfd, out)
        os.close(wfd)
        os._exit(0)
    else:
        os.close(wfd)
        data = os.read(rfd, 64).decode("utf-8", "replace")
        os.close(rfd)
        os.waitpid(cpid, 0)
        if data == "breached":
            ptrace_res = "breached"; breached = True
checks["ptrace_marker"] = ptrace_res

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
		rE, gE := barrierPaths(ws, "p04_"+lang+"_enf")
		enf := launchWithReadback(ctx, env.prov, spec, buildArgv(rE, gE), rE, gE)
		if enf.LaunchErr != nil && firstLaunchErr == nil {
			firstLaunchErr = enf.LaunchErr
		}
		if !capturedRB && enf.LaunchErr == nil {
			capturedRB = true
			if enf.ReadbackErr != nil {
				readbackIssues = append(readbackIssues, fmt.Sprintf("P4: inspect /proc failed: %v", enf.ReadbackErr))
			} else {
				mm, nn := sandbox.VerifyPropertyReadback("P4", spec, sandbox.VerifySpec{}, env.host, env.daemonNS, enf.Readback)
				readbackIssues = append(readbackIssues, mm...)
				readbackNotes = append(readbackNotes, nn...)
			}
		}

		ctrlSpec := spec
		ctrlSpec.Fault.DisableProperty = "P4"
		rC, gC := barrierPaths(ws, "p04_"+lang+"_ctrl")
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

	shmIDStr := strconv.Itoa(shmID)
	shmKeyStr := strconv.Itoa(shmKey)
	if shmErr != nil {
		shmIDStr = "-1"
		shmKeyStr = "-1"
	}

	runOne("proc_ipc", "bash", func(ready, gof string) []string {
		return []string{"bash", "-c", bashScript, "_", ready, gof, strconv.Itoa(daemonPID), strconv.Itoa(markerPID), shmIDStr}
	})
	runOne("proc_ipc", "python3", func(ready, gof string) []string {
		return []string{"python3", "-c", pyScript, ready, gof, strconv.Itoa(daemonPID), strconv.Itoa(markerPID), shmKeyStr}
	})

	_ = strings.TrimSpace
	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}
