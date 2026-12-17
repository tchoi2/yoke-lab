package bwrap

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

// Default per-check probe budget. Every subprocess prerequisite check (bwrap
// --version, userns smoke test, systemctl user manager, systemd-run transient scope)
// gets its own CheckTimeout instead of sharing one deadline, so a host-load stall in
// one check cannot starve the others.
const (
	DefaultProbeCheckTimeout = 15 * time.Second
	DefaultProbeAttempts     = 2
	DefaultProbeRetryBackoff = 500 * time.Millisecond
)

// ProbeOptions bounds how long each individual prerequisite subprocess may run and
// how often a timed-out probe is retried. Zero values select the defaults.
type ProbeOptions struct {
	// CheckTimeout is the budget for one attempt of one subprocess check.
	CheckTimeout time.Duration
	// Attempts is the maximum number of tries per check; only a TIMEOUT triggers a
	// retry (a check that completes, pass or fail, is never re-run).
	Attempts int
	// RetryBackoff is the delay before the second attempt; it doubles per retry.
	RetryBackoff time.Duration
}

func defaultProbeOptions() ProbeOptions { return ProbeOptions{}.normalized() }

func (o ProbeOptions) normalized() ProbeOptions {
	if o.CheckTimeout <= 0 {
		o.CheckTimeout = DefaultProbeCheckTimeout
	}
	if o.Attempts <= 0 {
		o.Attempts = DefaultProbeAttempts
	}
	if o.RetryBackoff <= 0 {
		o.RetryBackoff = DefaultProbeRetryBackoff
	}
	return o
}

// PrereqCheck describes the result of a single host I2 prerequisite probe.
type PrereqCheck struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Present  bool   `json:"present"`
	Detail   string `json:"detail,omitempty"`
	// Transient marks a not-Present check whose probe could not complete (timeout or
	// cancelled context) so the prerequisite is unverified rather than unsupported.
	Transient bool `json:"transient,omitempty"`
}

// CheckPrerequisites probes all Linux I2 prerequisites required by the bwrap
// sandbox provider and returns both the individual check results and the
// aggregated sandbox.PrereqReport. It never installs packages or modifies host
// configuration.
func CheckPrerequisites(ctx context.Context, bwrapPath string) ([]PrereqCheck, sandbox.PrereqReport) {
	return checkPrerequisites(ctx, bwrapPath)
}

func evalHostCgroupChecks(host sandbox.HostFingerprint) (unified, delegation, cpuDelegation PrereqCheck) {
	unified = PrereqCheck{
		Name:     "cgroupv2_unified",
		Required: true,
		Present:  host.CgroupV2,
	}
	if host.CgroupV2 {
		unified.Detail = "active"
	} else {
		unified.Detail = "unified cgroup v2 hierarchy not mounted"
	}

	hasMem := host.HasUserCgroupController("memory")
	hasPIDs := host.HasUserCgroupController("pids")
	delegatedList := host.UserCgroupDelegated
	if len(delegatedList) == 0 {
		delegatedList = host.UserCgroupControllers
	}
	delegation = PrereqCheck{
		Name:     "cgroupv2_delegation",
		Required: true,
		Present:  host.CgroupV2 && hasMem && hasPIDs,
	}
	if delegation.Present {
		delegation.Detail = fmt.Sprintf("memory,pids (delegated=[%s])", strings.Join(delegatedList, ","))
	} else {
		var miss []string
		if !hasMem {
			miss = append(miss, "memory")
		}
		if !hasPIDs {
			miss = append(miss, "pids")
		}
		delegation.Detail = fmt.Sprintf("missing=%s (delegated=[%s])", strings.Join(miss, ","), strings.Join(delegatedList, ","))
	}

	hasCPU := host.HasUserCgroupController("cpu")
	cpuDelegation = PrereqCheck{
		Name:     "cgroupv2_cpu_delegation",
		Required: false,
		Present:  hasCPU,
	}
	if hasCPU {
		cpuDelegation.Detail = "cpu delegated (cpu.max enforceable)"
	} else {
		cpuDelegation.Detail = "NA (host-prereq-missing)"
	}

	return unified, delegation, cpuDelegation
}

func formatPrereqReport(host sandbox.HostFingerprint, checks []PrereqCheck) sandbox.PrereqReport {
	var (
		missing       []string
		parts         []string
		anyTransient  bool
		anyDetermMiss bool
	)
	for _, c := range checks {
		if c.Required && !c.Present {
			missing = append(missing, c.Name)
			if c.Transient {
				anyTransient = true
			} else {
				anyDetermMiss = true
			}
		}
		state := "present"
		if !c.Present {
			switch {
			case c.Transient:
				state = "unverified"
			case c.Required:
				state = "missing"
			default:
				state = "absent"
			}
		}
		if c.Detail != "" {
			parts = append(parts, fmt.Sprintf("%s=%s(%s)", c.Name, state, c.Detail))
		} else {
			parts = append(parts, fmt.Sprintf("%s=%s", c.Name, state))
		}
	}
	return sandbox.PrereqReport{
		Supported: len(missing) == 0,
		Missing:   missing,
		// Any deterministic miss makes the host definitively unsupported; transient
		// only when every failure was an incomplete probe.
		Transient: anyTransient && !anyDetermMiss,
		Host:      host,
		Detail:    strings.Join(parts, "; "),
	}
}

// Failure classification. Auto mode may downgrade to advisory I1 ONLY for failures on a
// short allowlist of PERMANENT causes. Everything else (EAGAIN, ENOSPC from a
// transiently exhausted namespace limit, ENOMEM, fork/exec failures, timeouts, unknown
// errors) is transient: the jail stays unverified and fail-closed and is re-probed.

// userNSDenialPhrases are bwrap/kernel messages meaning unprivileged user namespaces
// are permanently refused on this host (EPERM, kernel policy, AppArmor).
var userNSDenialPhrases = []string{
	"operation not permitted",
	"permission denied",
	"eperm",
	"no permissions to create new namespace",
	"does not allow non-privileged user namespaces",
	"apparmor",
}

// isPermanentUserNSDenial reports whether a failed bwrap userns smoke test's output
// is a permanent denial. maxUserNS is /proc/sys/user/max_user_namespaces when known:
// ENOSPC is permanent only when that limit is 0 (it is transient when the limit is
// merely exhausted, for example by jails left from before a restart).
func isPermanentUserNSDenial(out string, maxUserNS *int64) bool {
	m := strings.ToLower(out)
	for _, p := range userNSDenialPhrases {
		if strings.Contains(m, p) {
			return true
		}
	}
	return strings.Contains(m, "no space left on device") && maxUserNS != nil && *maxUserNS == 0
}

// systemdPermanentPhrases are systemctl/systemd-run messages meaning no usable systemd
// user manager can ever be reached from this process environment or policy.
var systemdPermanentPhrases = []string{
	"access denied",
	"interactive authentication required",
	"no medium found", // no XDG_RUNTIME_DIR / user bus
	"failed to connect to bus: no such file or directory",
}

func isPermanentSystemdFailure(out string) bool {
	m := strings.ToLower(out)
	for _, p := range systemdPermanentPhrases {
		if strings.Contains(m, p) {
			return true
		}
	}
	return false
}
