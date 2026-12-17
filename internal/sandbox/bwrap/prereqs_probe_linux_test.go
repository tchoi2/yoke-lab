//go:build linux

package bwrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

// writeFakeBwrap writes an executable shell stub. body runs for every invocation;
// $1 is the first bwrap argument and $COUNT_DIR/<name> records invocations.
func writeFakeBwrap(t *testing.T, body string) (path, countDir string) {
	t.Helper()
	dir := t.TempDir()
	countDir = filepath.Join(dir, "counts")
	if err := os.MkdirAll(countDir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\nCOUNT_DIR=%q\n%s\n", countDir, body)
	path = filepath.Join(dir, "bwrap")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, countDir
}

func invocations(t *testing.T, countDir, name string) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(countDir, name))
	if err != nil {
		return 0
	}
	return strings.Count(string(b), "\n")
}

func checkByName(checks []PrereqCheck, name string) PrereqCheck {
	for _, c := range checks {
		if c.Name == name {
			return c
		}
	}
	return PrereqCheck{}
}

// Fast path: a host whose probes complete is probed exactly once per check, with no
// retry (and therefore no retry delay).
func TestProbeFastPathRunsEachCheckOnce(t *testing.T) {
	bw, counts := writeFakeBwrap(t, `
case "$1" in
  --version) echo x >> "$COUNT_DIR/version"; echo "bubblewrap 0.9.0"; exit 0 ;;
  *) echo x >> "$COUNT_DIR/smoke"; exit 0 ;;
esac`)
	checks, _, _, _ := probePrerequisitesOpts(context.Background(), bw, ProbeOptions{})
	if c := checkByName(checks, "bwrap_binary"); !c.Present || c.Transient {
		t.Fatalf("bwrap_binary = %+v, want present", c)
	}
	if c := checkByName(checks, "userns_smoke"); !c.Present || c.Transient {
		t.Fatalf("userns_smoke = %+v, want present", c)
	}
	if v, s := invocations(t, counts, "version"), invocations(t, counts, "smoke"); v != 1 || s != 1 {
		t.Fatalf("invocations version=%d smoke=%d, want 1 each (no retries on the fast path)", v, s)
	}
}

// A check that times out is TRANSIENT (unverified), not deterministically missing, and
// the dependent smoke check inherits the transient classification.
func TestProbeTimeoutIsTransientNotUnsupported(t *testing.T) {
	bw, counts := writeFakeBwrap(t, `
case "$1" in
  --version) echo x >> "$COUNT_DIR/version"; exec sleep 30 ;;
  *) exit 0 ;;
esac`)
	opts := ProbeOptions{CheckTimeout: time.Second, Attempts: 2, RetryBackoff: time.Millisecond}
	checks, rep, _, _ := probePrerequisitesOpts(context.Background(), bw, opts)
	bin := checkByName(checks, "bwrap_binary")
	if bin.Present || !bin.Transient || !strings.Contains(bin.Detail, "timed out") {
		t.Fatalf("bwrap_binary = %+v, want transient timeout", bin)
	}
	if smoke := checkByName(checks, "userns_smoke"); smoke.Present || !smoke.Transient {
		t.Fatalf("userns_smoke = %+v, want transient (dependency unverified)", smoke)
	}
	if rep.Supported {
		t.Fatal("report Supported despite a timed-out probe")
	}
	if got := invocations(t, counts, "version"); got != 2 {
		t.Fatalf("version attempts = %d, want 2 (bounded retry)", got)
	}
}

// Each check has its OWN budget: a slow --version does not consume the smoke test's
// budget, so the smoke test still completes and is reported present.
func TestProbeChecksHaveIndependentBudgets(t *testing.T) {
	bw, _ := writeFakeBwrap(t, `
case "$1" in
  --version) exec sleep 30 ;;
  *) exit 0 ;;
esac`)
	// Resolve the binary ourselves (as a prior successful version check would have) and
	// probe the smoke test with its own fresh budget.
	slow := ProbeOptions{CheckTimeout: 100 * time.Millisecond, Attempts: 1}
	if r := runProbeCmd(context.Background(), slow, bw, "--version"); !r.timedOut {
		t.Fatalf("--version should time out, got %+v", r)
	}
	opts := ProbeOptions{CheckTimeout: 10 * time.Second, Attempts: 1}
	transient, err := smokeCheckBwrapUserNSOpts(context.Background(), bw, opts)
	if err != nil || transient {
		t.Fatalf("smoke check = (transient=%v, err=%v), want ok with its own budget", transient, err)
	}
}

// A timeout on the first attempt followed by a healthy second attempt verifies.
func TestProbeTimeoutThenSuccessOnRetry(t *testing.T) {
	bw, counts := writeFakeBwrap(t, `
case "$1" in
  --version)
    echo x >> "$COUNT_DIR/version"
    if [ "$(wc -l < "$COUNT_DIR/version")" -lt 2 ]; then exec sleep 30; fi
    echo "bubblewrap 0.9.0"; exit 0 ;;
  *) exit 0 ;;
esac`)
	opts := ProbeOptions{CheckTimeout: time.Second, Attempts: 2, RetryBackoff: time.Millisecond}
	checks, _, _, _ := probePrerequisitesOpts(context.Background(), bw, opts)
	if c := checkByName(checks, "bwrap_binary"); !c.Present || c.Transient {
		t.Fatalf("bwrap_binary after retry = %+v, want present", c)
	}
	if got := invocations(t, counts, "version"); got != 2 {
		t.Fatalf("version attempts = %d, want 2", got)
	}
}

// A completed non-zero exit is deterministic and is never retried.
func TestProbeNonZeroExitIsDeterministicNoRetry(t *testing.T) {
	bw, counts := writeFakeBwrap(t, `
case "$1" in
  --version) echo x >> "$COUNT_DIR/version"; echo "bubblewrap 0.9.0"; exit 0 ;;
  *) echo x >> "$COUNT_DIR/smoke"; echo "setting up uid map: Permission denied" >&2; exit 1 ;;
esac`)
	opts := ProbeOptions{CheckTimeout: 5 * time.Second, Attempts: 3, RetryBackoff: time.Millisecond}
	checks, _, _, _ := probePrerequisitesOpts(context.Background(), bw, opts)
	smoke := checkByName(checks, "userns_smoke")
	if smoke.Present || smoke.Transient || !strings.Contains(smoke.Detail, "blocked") {
		t.Fatalf("userns_smoke = %+v, want deterministic blocked", smoke)
	}
	if got := invocations(t, counts, "smoke"); got != 1 {
		t.Fatalf("smoke attempts = %d, want 1 (no retry on a completed failure)", got)
	}
}

func TestProbeMissingBinaryIsDeterministic(t *testing.T) {
	checks, rep, _, _ := probePrerequisitesOpts(context.Background(), filepath.Join(t.TempDir(), "no-such-bwrap"), ProbeOptions{})
	bin := checkByName(checks, "bwrap_binary")
	if bin.Present || bin.Transient {
		t.Fatalf("bwrap_binary = %+v, want deterministic missing", bin)
	}
	if rep.Supported || rep.Transient {
		t.Fatalf("report = %+v, want deterministic unsupported", rep)
	}
}

// A cancelled parent context (daemon shutdown / overall bound) is transient.
func TestProbeCancelledContextIsTransient(t *testing.T) {
	bw, _ := writeFakeBwrap(t, `exec sleep 30`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	checks, _, _, _ := probePrerequisitesOpts(ctx, bw, ProbeOptions{CheckTimeout: time.Second, Attempts: 3})
	if c := checkByName(checks, "bwrap_binary"); c.Present || !c.Transient {
		t.Fatalf("bwrap_binary under cancelled ctx = %+v, want transient", c)
	}
}

func TestEnforceFailClosedTransientMessage(t *testing.T) {
	rep := transientReport()
	err := enforceFailClosed("bwrap", "I2", rep, sandboxLaunchSpec())
	if err == nil || !strings.Contains(err.Error(), "could not be verified") {
		t.Fatalf("transient prerequisites must refuse with an unverified message, got %v", err)
	}
	if !errors.Is(err, sandbox.ErrIsolationUnverified) || !errors.Is(err, sandbox.ErrInsufficientIsolation) {
		t.Fatalf("transient per-launch refusal must wrap ErrIsolationUnverified and ErrInsufficientIsolation: %v", err)
	}
	// A deterministic per-launch failure is NOT retryable.
	det := enforceFailClosed("bwrap", "I2", deterministicReport(), sandboxLaunchSpec())
	if det == nil || errors.Is(det, sandbox.ErrIsolationUnverified) || !errors.Is(det, sandbox.ErrInsufficientIsolation) {
		t.Fatalf("deterministic refusal must not be retryable: %v", det)
	}
}

// Provider.Launch itself (per-launch re-probe) surfaces the retryable error when the
// re-probe is transient.
func TestProviderLaunchTransientReprobeIsRetryable(t *testing.T) {
	p := NewProvider(WithPrereqFunc(func(context.Context) sandbox.PrereqReport { return transientReport() }))
	_, err := p.Launch(context.Background(), sandbox.LaunchSpec{}, []string{"/bin/true"})
	if !errors.Is(err, sandbox.ErrIsolationUnverified) {
		t.Fatalf("Launch = %v, want ErrIsolationUnverified", err)
	}
}

const goodVersionCase = `--version) echo "bubblewrap 0.9.0"; exit 0 ;;`

// realProbeGuard runs the REAL prerequisite probe (stub bwrap, real host checks)
// inside a RequireAuto Guard. It skips when the rest of the host would itself be
// unsupported, so the userns classification is what decides the outcome.
func realProbeGuard(t *testing.T, smokeBody string, maxUserNS int64) *Guard {
	t.Helper()
	old := readMaxUserNamespaces
	readMaxUserNamespaces = func() (int64, bool) { return maxUserNS, true }
	t.Cleanup(func() { readMaxUserNamespaces = old })

	good, _ := writeFakeBwrap(t, "case \"$1\" in\n  "+goodVersionCase+"\n  *) exit 0 ;;\nesac")
	if rep := NewProvider(WithBwrapPath(good)).Prerequisites(context.Background()); !rep.Supported {
		t.Skipf("rest of host is not I2-capable, cannot isolate userns classification: %s", rep.Detail)
	}
	stub, _ := writeFakeBwrap(t, "case \"$1\" in\n  "+goodVersionCase+"\n  *) "+smokeBody+" ;;\nesac")
	g, err := NewGuard(GuardConfig{
		Require:        RequireAuto,
		Inner:          NewProvider(WithBwrapPath(stub)),
		BackoffInitial: time.Millisecond, BackoffMax: 2 * time.Millisecond,
		Logf: func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.Start(context.Background())
	return g
}

// Resource-exhaustion and unknown userns smoke failures are TRANSIENT: auto must stay
// fail-closed and keep re-probing, never downgrade to I1.
func TestRealProbeThroughGuardTransientMessagesNeverDowngrade(t *testing.T) {
	for name, msg := range map[string]string{
		"eagain":        "bwrap: Creating new namespace failed: Resource temporarily unavailable",
		"enospc":        "bwrap: Creating new namespace failed: No space left on device",
		"enomem":        "bwrap: Can not fork: Cannot allocate memory",
		"uidmap_enomem": "bwrap: setting up uid map: Cannot allocate memory",
		"fork_failed":   "bwrap: fork: retry: Resource temporarily unavailable",
		"unknown":       "bwrap: something entirely unexpected happened",
		"empty":         "",
	} {
		t.Run(name, func(t *testing.T) {
			g := realProbeGuard(t, "echo '"+msg+"' >&2; exit 1", 65536)
			st := g.IsolationStatus()
			if g.Sandbox() == nil || st.State != sandbox.IsolationStateUnverified || !st.FailClosed || st.Level != "I2" {
				t.Fatalf("%s: status=%+v sandboxNil=%v, want unverified fail-closed I2", name, st, g.Sandbox() == nil)
			}
			if st.LastProbe == nil || st.LastProbe.Outcome != sandbox.ProbeOutcomeTransient {
				t.Fatalf("%s: last probe = %+v, want transient", name, st.LastProbe)
			}
			if _, err := g.Launch(context.Background(), sandbox.LaunchSpec{}, []string{"/bin/true"}); !errors.Is(err, sandbox.ErrIsolationUnverified) {
				t.Fatalf("%s: launch = %v, want retryable refusal", name, err)
			}
			deadline := time.Now().Add(30 * time.Second)
			for g.IsolationStatus().Probes < 2 {
				if time.Now().After(deadline) {
					t.Fatalf("%s: background re-probe not running", name)
				}
				time.Sleep(time.Millisecond)
			}
			if g.Sandbox() == nil || g.IsolationStatus().State == sandbox.IsolationStateAdvisory {
				t.Fatalf("%s: re-probe downgraded to I1", name)
			}
		})
	}
}

// ENOSPC with max_user_namespaces=0 is a permanent denial.
func TestRealProbeThroughGuardPermanentDenialsDowngradeUnderAuto(t *testing.T) {
	for name, tc := range map[string]struct {
		msg   string
		maxNS int64
	}{
		"eperm":         {"bwrap: Creating new namespace failed: Operation not permitted", 65536},
		"permission":    {"bwrap: setting up uid map: Permission denied", 65536},
		"apparmor":      {"bwrap: apparmor=DENIED operation=capable", 65536},
		"kernel_policy": {"bwrap: No permissions to create new namespace, likely because the kernel does not allow non-privileged user namespaces.", 65536},
		"max_userns_0":  {"bwrap: Creating new namespace failed: No space left on device", 0},
	} {
		t.Run(name, func(t *testing.T) {
			g := realProbeGuard(t, "echo '"+tc.msg+"' >&2; exit 1", tc.maxNS)
			st := g.IsolationStatus()
			if g.Sandbox() != nil || st.State != sandbox.IsolationStateAdvisory || st.Level != "I1" {
				t.Fatalf("%s: status=%+v sandboxNil=%v, want deterministic downgrade to I1", name, st, g.Sandbox() == nil)
			}
			if st.LastProbe == nil || st.LastProbe.Outcome != sandbox.ProbeOutcomeDeterministic {
				t.Fatalf("%s: last probe = %+v, want deterministic", name, st.LastProbe)
			}
		})
	}
}

func TestRealProbeThroughGuardMissingBinaryDowngradesUnderAuto(t *testing.T) {
	g, err := NewGuard(GuardConfig{
		Require: RequireAuto,
		Inner:   NewProvider(WithBwrapPath(filepath.Join(t.TempDir(), "no-such-bwrap"))),
		Logf:    func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.Start(context.Background())
	if st := g.IsolationStatus(); g.Sandbox() != nil || st.State != sandbox.IsolationStateAdvisory {
		t.Fatalf("missing binary: %+v, want advisory I1", st)
	}
}

func TestIsPermanentUserNSDenialTable(t *testing.T) {
	zero, big := int64(0), int64(1000)
	for _, tc := range []struct {
		out  string
		max  *int64
		want bool
	}{
		{"Operation not permitted", &big, true},
		{"Permission denied", nil, true},
		{"AppArmor says no", nil, true},
		{"No space left on device", &zero, true},
		{"No space left on device", &big, false},
		{"No space left on device", nil, false},
		{"Resource temporarily unavailable", &zero, false},
		{"Cannot allocate memory", &zero, false},
		{"bwrap: setting up uid map: Cannot allocate memory", &big, false},
		{"bwrap: setting up uid map: Permission denied", &big, true},
		{"", &zero, false},
	} {
		if got := isPermanentUserNSDenial(tc.out, tc.max); got != tc.want {
			t.Errorf("isPermanentUserNSDenial(%q, %v) = %v, want %v", tc.out, tc.max, got, tc.want)
		}
	}
}

func TestIsPermanentSystemdFailureTable(t *testing.T) {
	for out, want := range map[string]bool{
		"Failed to connect to bus: No medium found":           true,
		"Failed to connect to bus: No such file or directory": true,
		"Access denied":                                                true,
		"Interactive authentication required.":                         true,
		"Failed to connect to bus: Connection refused":                 false,
		"fork: Resource temporarily unavailable":                       false,
		"Failed to start transient scope unit: Cannot allocate memory": false,
		"": false,
	} {
		if got := isPermanentSystemdFailure(out); got != want {
			t.Errorf("isPermanentSystemdFailure(%q) = %v, want %v", out, got, want)
		}
	}
}
