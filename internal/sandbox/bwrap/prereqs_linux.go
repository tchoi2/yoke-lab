//go:build linux

package bwrap

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

// runResult is the outcome of one budgeted probe subprocess.
type runResult struct {
	out []byte
	err error
	// timedOut is true when the probe could not complete: its per-attempt budget
	// expired on every attempt, or the parent context (overall bound / daemon
	// shutdown) ended. It marks a TRANSIENT failure, never an "unsupported" verdict.
	timedOut bool
}

// runProbeCmd runs one prerequisite subprocess with its OWN per-attempt budget
// (opts.CheckTimeout) and retries it with backoff only when an attempt times out.
// A command that completes (success or non-zero exit) returns immediately, so the
// fast path has zero added delay.
func runProbeCmd(ctx context.Context, opts ProbeOptions, name string, args ...string) runResult {
	opts = opts.normalized()
	var last runResult
	for attempt := 0; attempt < opts.Attempts; attempt++ {
		if attempt > 0 {
			t := time.NewTimer(opts.RetryBackoff * time.Duration(1<<(attempt-1)))
			select {
			case <-ctx.Done():
				t.Stop()
				last.timedOut = true
				return last
			case <-t.C:
			}
		}
		actx, cancel := context.WithTimeout(ctx, opts.CheckTimeout)
		cmd := exec.CommandContext(actx, name, args...)
		// Do not wait forever on pipes inherited by grandchildren once the child is killed.
		cmd.WaitDelay = 2 * time.Second
		out, err := cmd.CombinedOutput()
		expired := actx.Err() != nil
		cancel()
		last = runResult{out: out, err: err, timedOut: err != nil && expired}
		if !last.timedOut || ctx.Err() != nil {
			return last
		}
	}
	return last
}

// isTransientProbeOutput reports whether a failed probe's output describes a
// timeout inside systemd/D-Bus rather than a definitive refusal.
func isTransientProbeOutput(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "timeout was reached") ||
		strings.Contains(m, "connection timed out") ||
		strings.Contains(m, "method call timed out")
}

// smokeCheckBwrapUserNS probes whether bubblewrap can actually create an
// unprivileged user namespace on this host. On Ubuntu 24.04+, the sysctl
// apparmor_restrict_unprivileged_userns=1 is enabled by default while a stock
// AppArmor profile permits /usr/bin/bwrap; a live smoke test distinguishes
// working AppArmor-profiled hosts from hosts where userns or AppArmor actually
// blocks bwrap.
func smokeCheckBwrapUserNS(ctx context.Context, bwrapPath string) error {
	_, err := smokeCheckBwrapUserNSOpts(ctx, bwrapPath, defaultProbeOptions())
	return err
}

// smokeCheckBwrapUserNSOpts is smokeCheckBwrapUserNS with an explicit probe budget.
// transient is true unless the failure matches the permanent user-namespace denial
// allowlist (EPERM, AppArmor, kernel policy, max_user_namespaces=0): timeouts,
// EAGAIN, ENOSPC from an exhausted limit, ENOMEM, fork failures and unknown errors
// all leave the jail unverified rather than unsupported.
func smokeCheckBwrapUserNSOpts(ctx context.Context, bwrapPath string, opts ProbeOptions) (transient bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	r := runProbeCmd(ctx, opts, bwrapPath, "--unshare-user", "--ro-bind", "/", "/", "--", "/bin/true")
	if r.err == nil {
		return false, nil
	}
	if r.timedOut {
		return true, fmt.Errorf("timed out (%v)", r.err)
	}
	msg := strings.TrimSpace(string(r.out))
	werr := r.err
	if msg != "" {
		werr = fmt.Errorf("%v (%s)", r.err, msg)
	}
	var exitErr *exec.ExitError
	if !errors.As(r.err, &exitErr) {
		// bwrap never ran (fork/exec failure): permanent only if the file is gone or
		// not executable.
		return !(errors.Is(r.err, fs.ErrNotExist) || errors.Is(r.err, fs.ErrPermission)), werr
	}
	var maxNS *int64
	if v, ok := readMaxUserNamespaces(); ok {
		maxNS = &v
	}
	return !isPermanentUserNSDenial(msg, maxNS), werr
}

// readMaxUserNamespaces is overridable in tests.
var readMaxUserNamespaces = func() (int64, bool) {
	b, err := os.ReadFile("/proc/sys/user/max_user_namespaces")
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return v, err == nil
}

func checkSystemdUser(ctx context.Context, opts ProbeOptions) PrereqCheck {
	check := PrereqCheck{
		Name:     "systemd_user",
		Required: true,
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		check.Detail = "systemd-run binary not found in PATH"
		return check
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		check.Detail = "systemctl binary not found in PATH"
		return check
	}

	state := runProbeCmd(ctx, opts, "systemctl", "--user", "is-system-running")
	mgrState := strings.TrimSpace(string(state.out))
	mgrActive := mgrState == "running" || mgrState == "degraded"
	envTimedOut := false
	var env runResult
	if !mgrActive {
		env = runProbeCmd(ctx, opts, "systemctl", "--user", "show-environment")
		envTimedOut = env.timedOut
		if env.err == nil {
			mgrActive = true
			if mgrState == "" {
				mgrState = "active"
			}
		}
	}
	if !mgrActive {
		combined := string(state.out) + " " + string(env.out)
		switch {
		case state.timedOut || envTimedOut:
			check.Transient = true
			check.Detail = "user manager probe timed out (unverified)"
		case mgrState == "offline" || isPermanentSystemdFailure(combined):
			check.Detail = fmt.Sprintf("user manager unavailable (%s)", strings.TrimSpace(combined))
		default:
			// Anything else (starting, stopping, bus refused, unknown) may clear on its own.
			check.Transient = true
			check.Detail = fmt.Sprintf("user manager not active yet (state=%q err=%v): unverified", mgrState, state.err)
		}
		return check
	}

	scope := runProbeCmd(ctx, opts, "systemd-run", "--user", "--scope", "--quiet", "--collect", "--", "/bin/true")
	if scope.err != nil {
		msg := strings.TrimSpace(string(scope.out))
		switch {
		case scope.timedOut:
			check.Transient = true
			check.Detail = fmt.Sprintf("transient scope probe timed out (unverified): %v", scope.err)
		case isTransientProbeOutput(msg):
			check.Transient = true
			check.Detail = fmt.Sprintf("transient scope probe timed out in systemd (unverified): %v (%s)", scope.err, msg)
		case isPermanentSystemdFailure(msg):
			check.Detail = fmt.Sprintf("transient scope failed: %v (%s)", scope.err, msg)
		default:
			// Unknown or resource-exhaustion failure (EAGAIN, ENOMEM, fork failure): unverified.
			check.Transient = true
			check.Detail = fmt.Sprintf("transient scope probe failed (unverified): %v (%s)", scope.err, msg)
		}
		return check
	}

	check.Present = true
	check.Detail = fmt.Sprintf("manager=%s, scope=ok", mgrState)
	return check
}

func checkPrerequisites(ctx context.Context, bwrapPath string) ([]PrereqCheck, sandbox.PrereqReport) {
	checks, rep, _, _ := probePrerequisites(ctx, bwrapPath)
	return checks, rep
}

func probePrerequisites(ctx context.Context, bwrapPath string) ([]PrereqCheck, sandbox.PrereqReport, string, BwrapVersion) {
	return probePrerequisitesOpts(ctx, bwrapPath, defaultProbeOptions())
}

// probePrerequisitesOpts probes every I2 prerequisite. Each subprocess check gets its
// own budget and bounded timeout retry (opts); a check that never completes is
// reported Transient (unverified), never as deterministically unsupported.
func probePrerequisitesOpts(ctx context.Context, bwrapPath string, opts ProbeOptions) ([]PrereqCheck, sandbox.PrereqReport, string, BwrapVersion) {
	if ctx == nil {
		ctx = context.Background()
	}
	host := sandbox.CollectHostFingerprint()

	// 1. bwrap_binary
	binCheck := PrereqCheck{
		Name:     "bwrap_binary",
		Required: true,
	}
	resolved := strings.TrimSpace(bwrapPath)
	var (
		ver    BwrapVersion
		binErr error
	)
	if resolved == "" {
		resolved, binErr = exec.LookPath("bwrap")
	} else {
		if _, statErr := os.Stat(resolved); statErr != nil {
			binErr = statErr
		}
	}
	if binErr != nil {
		// Only a binary that is absent or unusable is permanent; other stat errors
		// (EIO, EAGAIN, ...) leave the check unverified.
		binCheck.Transient = !(errors.Is(binErr, fs.ErrNotExist) || errors.Is(binErr, exec.ErrNotFound) || errors.Is(binErr, fs.ErrPermission))
		binCheck.Detail = fmt.Sprintf("not found (%v)", binErr)
	} else {
		vr := runProbeCmd(ctx, opts, resolved, "--version")
		var (
			v    BwrapVersion
			vErr error
		)
		if vr.err != nil {
			vErr = fmt.Errorf("run %s --version: %w (%s)", resolved, vr.err, strings.TrimSpace(string(vr.out)))
		} else {
			v, vErr = ParseBwrapVersion(string(vr.out))
		}
		if vr.timedOut {
			binCheck.Transient = true
			binCheck.Detail = fmt.Sprintf("version probe timed out (unverified): %v", vr.err)
		} else if vErr != nil {
			// Only a missing / non-executable binary is permanent; any other failure
			// (EAGAIN, fork failure, unparsable output) stays unverified.
			binCheck.Transient = !(errors.Is(vr.err, fs.ErrNotExist) || errors.Is(vr.err, fs.ErrPermission))
			binCheck.Detail = fmt.Sprintf("version check failed (%v)", vErr)
		} else {
			ver = v
			binCheck.Present = true
			binCheck.Detail = fmt.Sprintf("%s v%s tmpfs_size=%v", resolved, ver.String(), ver.SupportsTmpfsSize())
		}
	}

	// 2. userns_smoke
	usernsCheck := PrereqCheck{
		Name:     "userns_smoke",
		Required: true,
	}
	if !binCheck.Present {
		usernsCheck.Transient = binCheck.Transient
		if binCheck.Transient {
			usernsCheck.Detail = "skipped (bwrap_binary unverified)"
		} else {
			usernsCheck.Detail = "skipped (bwrap_binary unavailable)"
		}
	} else if uTransient, uErr := smokeCheckBwrapUserNSOpts(ctx, resolved, opts); uErr != nil {
		if uTransient {
			usernsCheck.Transient = true
			usernsCheck.Detail = fmt.Sprintf("unverified (%v)", uErr)
		} else {
			usernsCheck.Detail = fmt.Sprintf("blocked (%v)", uErr)
		}
	} else {
		usernsCheck.Present = true
		usernsCheck.Detail = "ok"
	}

	// 3. landlock_abi
	llCheck := PrereqCheck{
		Name:     "landlock_abi",
		Required: true,
		Present:  host.LandlockABI >= DefaultLandlockMinABI,
		Detail:   fmt.Sprintf("abi=%d min=%d", host.LandlockABI, DefaultLandlockMinABI),
	}

	// 4. systemd_user
	sysdCheck := checkSystemdUser(ctx, opts)

	// 5. cgroupv2_unified, 6. cgroupv2_delegation, 7. cgroupv2_cpu_delegation (informational)
	cgUnified, cgDeleg, cgCPU := evalHostCgroupChecks(host)

	checks := []PrereqCheck{
		binCheck,
		usernsCheck,
		llCheck,
		sysdCheck,
		cgUnified,
		cgDeleg,
		cgCPU,
	}
	return checks, formatPrereqReport(host, checks), resolved, ver
}
