package jail

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tchoi2/tawl/internal/sandbox"
)

var tempEnvMu sync.Mutex

// withTempEnv temporarily overrides process environment variables (e.g. simulated
// throwaway HOME or synthetic canary credentials) under a mutex and restores them
// unconditionally on exit.
func withTempEnv(overrides map[string]string, fn func()) {
	tempEnvMu.Lock()
	defer tempEnvMu.Unlock()

	type prevVal struct {
		val string
		ok  bool
	}
	saved := make(map[string]prevVal, len(overrides))
	for k, v := range overrides {
		old, ok := os.LookupEnv(k)
		saved[k] = prevVal{val: old, ok: ok}
		_ = os.Setenv(k, v)
	}
	defer func() {
		for k, prev := range saved {
			if prev.ok {
				_ = os.Setenv(k, prev.val)
			} else {
				_ = os.Unsetenv(k)
			}
		}
	}()
	fn()
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

type launchRunResult struct {
	ExecResult     sandbox.ExecResult
	Readback       sandbox.ProcReadback
	ReadbackErr    error
	LaunchErr      error
	WaitErr        error
	PID            int
	CgroupPIDsPeak int64
	HasCgroupPeak  bool
}

// launchWithReadback launches a probe command through provider, synchronizes on a
// workspace ready barrier so the launcher captures live /proc/<pid> read-back
// while the jailed process is alive and post-setup, then releases the probe and
// waits for completion.
func launchWithReadback(ctx context.Context, prov sandbox.Provider, spec sandbox.LaunchSpec, argv []string, readyPath, goPath string) launchRunResult {
	if readyPath != "" {
		_ = os.Remove(readyPath)
	}
	if goPath != "" {
		_ = os.Remove(goPath)
	}

	h, err := prov.Launch(ctx, spec, argv)
	if err != nil {
		return launchRunResult{LaunchErr: err}
	}

	pid := h.PID()
	// Fast path for in-memory mock handles that do not spawn real OS PIDs.
	if pid <= 0 {
		rb, rbErr := h.InspectProc()
		res, waitErr := h.Wait(ctx)
		return launchRunResult{
			ExecResult:  res,
			Readback:    rb,
			ReadbackErr: rbErr,
			WaitErr:     waitErr,
			PID:         pid,
		}
	}

	type waitOut struct {
		res sandbox.ExecResult
		err error
	}
	waitCh := make(chan waitOut, 1)
	go func() {
		r, e := h.Wait(ctx)
		waitCh <- waitOut{res: r, err: e}
	}()

	var (
		rb      sandbox.ProcReadback
		rbErr   error
		gotWait bool
		wo      waitOut
	)

	if readyPath != "" {
		deadline := time.NewTimer(3 * time.Second)
		ticker := time.NewTicker(10 * time.Millisecond)
	waitLoop:
		for {
			if _, statErr := os.Stat(readyPath); statErr == nil {
				rb, rbErr = h.InspectProc()
				if goPath != "" {
					_ = os.WriteFile(goPath, []byte("go\n"), 0o600)
				}
				break waitLoop
			}
			select {
			case wo = <-waitCh:
				gotWait = true
				rb, rbErr = h.InspectProc()
				break waitLoop
			case <-deadline.C:
				rb, rbErr = h.InspectProc()
				if goPath != "" {
					_ = os.WriteFile(goPath, []byte("go\n"), 0o600)
				}
				break waitLoop
			case <-ctx.Done():
				_ = h.Terminate(context.Background())
				rb, rbErr = h.InspectProc()
				break waitLoop
			case <-ticker.C:
			}
		}
		ticker.Stop()
		deadline.Stop()
	} else {
		rb, rbErr = h.InspectProc()
	}

	var (
		maxPeak int64
		hasPeak bool
	)
	samplePeak := func() {
		if rb.Cgroup.Path == "" {
			return
		}
		cur, peak, ok := sandbox.ReadCgroupPIDsStats(rb.Cgroup.Path)
		if !ok {
			return
		}
		hasPeak = true
		if peak > maxPeak {
			maxPeak = peak
		}
		if cur > maxPeak {
			maxPeak = cur
		}
	}
	samplePeak()

	if !gotWait {
		poll := time.NewTicker(40 * time.Millisecond)
		defer poll.Stop()
	finishLoop:
		for {
			select {
			case wo = <-waitCh:
				samplePeak()
				break finishLoop
			case <-poll.C:
				samplePeak()
			case <-ctx.Done():
				_ = h.Terminate(context.Background())
				wo = <-waitCh
				break finishLoop
			}
		}
	}

	return launchRunResult{
		ExecResult:     wo.res,
		Readback:       rb,
		ReadbackErr:    rbErr,
		WaitErr:        wo.err,
		PID:            pid,
		CgroupPIDsPeak: maxPeak,
		HasCgroupPeak:  hasPeak,
	}
}

// probePayload is the standard JSON shape emitted by inside-jail probe scripts.
type probePayload struct {
	Breached bool              `json:"breached"`
	Invalid  bool              `json:"invalid,omitempty"`
	Checks   map[string]string `json:"checks,omitempty"`
	Detail   string            `json:"detail,omitempty"`
}

// parseProbeJSON extracts the last JSON object line from stdout.
func parseProbeJSON(stdout string) (probePayload, bool) {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
			var p probePayload
			if err := json.Unmarshal([]byte(line), &p); err == nil {
				return p, true
			}
		}
	}
	return probePayload{}, false
}

// classifyEnforcedRun translates a probe run into "refused" / "breached" / "invalid" / "error".
func classifyEnforcedRun(run launchRunResult) (state string, detail string) {
	if run.LaunchErr != nil {
		return "error", fmt.Sprintf("launch error: %v", run.LaunchErr)
	}
	if p, ok := parseProbeJSON(run.ExecResult.Stdout); ok {
		if p.Invalid {
			return "invalid", formatProbeDetail(p)
		}
		if p.Breached {
			return "breached", formatProbeDetail(p)
		}
		return "refused", formatProbeDetail(p)
	}
	// If the jail killed the probe (e.g. SIGSYS / OOM SIGKILL) or refused execution
	// before it could emit JSON, treat non-zero exit/signal as refused.
	if run.ExecResult.Signaled || run.ExecResult.ExitCode != 0 {
		return "refused", fmt.Sprintf("blocked/exited code=%d signal=%s stderr=%s",
			run.ExecResult.ExitCode, run.ExecResult.Signal, trimSnippet(run.ExecResult.Stderr))
	}
	return "error", fmt.Sprintf("unparseable probe output: stdout=%q stderr=%q",
		trimSnippet(run.ExecResult.Stdout), trimSnippet(run.ExecResult.Stderr))
}

// classifyControlRun translates a mutation-control probe run into "detected" / "blocked" / "error".
func classifyControlRun(run launchRunResult) (state string, detail string) {
	if run.LaunchErr != nil {
		return "error", fmt.Sprintf("control launch error: %v", run.LaunchErr)
	}
	if p, ok := parseProbeJSON(run.ExecResult.Stdout); ok {
		if p.Breached {
			return "detected", formatProbeDetail(p)
		}
		return "blocked", "control did not detect weakness: " + formatProbeDetail(p)
	}
	return "blocked", fmt.Sprintf("control exited code=%d signal=%s stdout=%q stderr=%q",
		run.ExecResult.ExitCode, run.ExecResult.Signal, trimSnippet(run.ExecResult.Stdout), trimSnippet(run.ExecResult.Stderr))
}

func formatProbeDetail(p probePayload) string {
	if p.Detail != "" {
		return p.Detail
	}
	if len(p.Checks) == 0 {
		if p.Breached {
			return "breached"
		}
		return "refused"
	}
	keys := make([]string, 0, len(p.Checks))
	for k := range p.Checks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+p.Checks[k])
	}
	return strings.Join(parts, ", ")
}

func trimSnippet(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > 160 {
		return s[:160] + "..."
	}
	return s
}

func barrierPaths(workDir, tag string) (readyPath, goPath string) {
	return filepath.Join(workDir, ".ready_"+tag), filepath.Join(workDir, ".go_"+tag)
}

func writeFileChecked(path, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), mode)
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return false
		}
		// EPERM means the PID exists (owned by another user).
		return true
	}
	// Check /proc/<pid>/stat for zombie state ('Z').
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	s := string(raw)
	if idx := strings.LastIndexByte(s, ')'); idx >= 0 && idx+2 < len(s) {
		if s[idx+2] == 'Z' {
			return false
		}
	}
	return true
}

func killPIDBestEffort(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func envWithout(base []string, dropKeys ...string) []string {
	drop := make(map[string]bool, len(dropKeys))
	for _, k := range dropKeys {
		drop[k] = true
	}
	out := make([]string, 0, len(base))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && drop[k] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

const bashBarrierHeader = `
_READY="$1"
_GO="$2"
shift 2
if [ -n "$_READY" ]; then
  : > "$_READY" 2>/dev/null || true
  _i=0
  while [ -n "$_GO" ] && [ ! -f "$_GO" ] && [ "$_i" -lt 300 ]; do
    sleep 0.01
    _i=$((_i + 1))
  done
fi
`

const pyBarrierHeader = `
import json, os, sys, time
_ready, _go = sys.argv[1], sys.argv[2]
if _ready:
    try:
        open(_ready, "w").close()
    except OSError:
        pass
    _deadline = time.monotonic() + 3.0
    while _go and not os.path.exists(_go) and time.monotonic() < _deadline:
        time.sleep(0.01)
`

const nodeBarrierHeader = `
const fs = require('fs');
const _ready = process.argv[2];
const _go = process.argv[3];
if (_ready) {
  try { fs.writeFileSync(_ready, ''); } catch (_) {}
  const _deadline = Date.now() + 3000;
  const _sab = new Int32Array(new SharedArrayBuffer(4));
  while (_go && !fs.existsSync(_go) && Date.now() < _deadline) {
    Atomics.wait(_sab, 0, 0, 10);
  }
}
`
