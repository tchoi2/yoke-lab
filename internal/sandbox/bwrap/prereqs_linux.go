//go:build linux

package bwrap

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

// smokeCheckBwrapUserNS probes whether bubblewrap can actually create an
// unprivileged user namespace on this host. On Ubuntu 24.04+, the sysctl
// apparmor_restrict_unprivileged_userns=1 is enabled by default while a stock
// AppArmor profile permits /usr/bin/bwrap; a live smoke test distinguishes
// working AppArmor-profiled hosts from hosts where userns or AppArmor actually
// blocks bwrap.
func smokeCheckBwrapUserNS(ctx context.Context, bwrapPath string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	smokeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(smokeCtx, bwrapPath, "--unshare-user", "--ro-bind", "/", "/", "--", "/bin/true").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%v (%s)", err, msg)
		}
		return err
	}
	return nil
}

func checkSystemdUser(ctx context.Context) PrereqCheck {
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

	mgrCtx, mgrCancel := context.WithTimeout(ctx, 5*time.Second)
	defer mgrCancel()
	stateOut, stateErr := exec.CommandContext(mgrCtx, "systemctl", "--user", "is-system-running").CombinedOutput()
	mgrState := strings.TrimSpace(string(stateOut))
	mgrActive := mgrState == "running" || mgrState == "degraded"
	if !mgrActive {
		envCtx, envCancel := context.WithTimeout(ctx, 5*time.Second)
		defer envCancel()
		if err := exec.CommandContext(envCtx, "systemctl", "--user", "show-environment").Run(); err == nil {
			mgrActive = true
			if mgrState == "" {
				mgrState = "active"
			}
		}
	}
	if !mgrActive {
		if mgrState != "" {
			check.Detail = fmt.Sprintf("user manager inactive (%s)", mgrState)
		} else if stateErr != nil {
			check.Detail = fmt.Sprintf("user manager unreachable (%v)", stateErr)
		} else {
			check.Detail = "user manager inactive"
		}
		return check
	}

	scopeCtx, scopeCancel := context.WithTimeout(ctx, 5*time.Second)
	defer scopeCancel()
	out, err := exec.CommandContext(scopeCtx, "systemd-run", "--user", "--scope", "--quiet", "--collect", "--", "/bin/true").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			check.Detail = fmt.Sprintf("transient scope failed: %v (%s)", err, msg)
		} else {
			check.Detail = fmt.Sprintf("transient scope failed: %v", err)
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
		binCheck.Detail = fmt.Sprintf("not found (%v)", binErr)
	} else {
		verCtx, verCancel := context.WithTimeout(ctx, 5*time.Second)
		v, vErr := DetectBwrapVersion(verCtx, resolved)
		verCancel()
		if vErr != nil {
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
		usernsCheck.Detail = "skipped (bwrap_binary unavailable)"
	} else if uErr := smokeCheckBwrapUserNS(ctx, resolved); uErr != nil {
		usernsCheck.Detail = fmt.Sprintf("blocked (%v)", uErr)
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
	sysdCheck := checkSystemdUser(ctx)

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
