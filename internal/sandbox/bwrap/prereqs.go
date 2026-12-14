package bwrap

import (
	"context"
	"fmt"
	"strings"

	"github.com/tchoi2/yoke/internal/sandbox"
)

// PrereqCheck describes the result of a single host I2 prerequisite probe.
type PrereqCheck struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Present  bool   `json:"present"`
	Detail   string `json:"detail,omitempty"`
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
		missing []string
		parts   []string
	)
	for _, c := range checks {
		if c.Required && !c.Present {
			missing = append(missing, c.Name)
		}
		state := "present"
		if !c.Present {
			if c.Required {
				state = "missing"
			} else {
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
		Host:      host,
		Detail:    strings.Join(parts, "; "),
	}
}
