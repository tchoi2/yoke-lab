package sandbox

import (
	"fmt"
	"slices"
	"strings"
)

// HostFingerprint records host kernel, distribution, namespace sysctls, LSMs,
// Landlock ABI, and cgroup v2 delegation state so every conformance run is
// reproducible and auditable.
type HostFingerprint struct {
	OS                                 string   `json:"os"`
	Arch                               string   `json:"arch"`
	KernelRelease                      string   `json:"kernel_release"`
	Distro                             string   `json:"distro"`
	UnprivilegedUsernsClone            *int     `json:"unprivileged_userns_clone,omitempty"`
	AppArmorRestrictUnprivilegedUserns *int     `json:"apparmor_restrict_unprivileged_userns,omitempty"`
	MaxUserNamespaces                  *int64   `json:"max_user_namespaces,omitempty"`
	ActiveLSMs                         []string `json:"active_lsms,omitempty"`
	LandlockABI                        int      `json:"landlock_abi"`
	CgroupV2                           bool     `json:"cgroup_v2"`
	SelfCgroupPath                     string   `json:"self_cgroup_path,omitempty"`
	UserCgroupPath                     string   `json:"user_cgroup_path,omitempty"`
	UserCgroupControllers              []string `json:"user_cgroup_controllers,omitempty"`
	UserCgroupDelegated                []string `json:"user_cgroup_delegated,omitempty"`
}

// HasUserCgroupController reports whether the host's user cgroup v2 slice
// delegates the named controller (e.g. "pids", "memory", "cpu").
// When UserCgroupDelegated is populated, delegation is checked directly against
// it; otherwise it falls back to UserCgroupControllers.
func (h HostFingerprint) HasUserCgroupController(ctrl string) bool {
	if !h.CgroupV2 {
		return false
	}
	target := strings.TrimSpace(ctrl)
	if target == "" {
		return false
	}
	if len(h.UserCgroupDelegated) > 0 {
		return slices.Contains(h.UserCgroupDelegated, target)
	}
	return slices.Contains(h.UserCgroupControllers, target)
}

// SummaryLines returns concise human-readable lines describing the host fingerprint
// suitable for conformance table and markdown report headers.
func (h HostFingerprint) SummaryLines() []string {
	userns := "unknown"
	if h.UnprivilegedUsernsClone != nil {
		userns = fmt.Sprintf("%d", *h.UnprivilegedUsernsClone)
	}
	aaUserns := "absent"
	if h.AppArmorRestrictUnprivilegedUserns != nil {
		aaUserns = fmt.Sprintf("%d", *h.AppArmorRestrictUnprivilegedUserns)
	}
	maxUserns := "unknown"
	if h.MaxUserNamespaces != nil {
		maxUserns = fmt.Sprintf("%d", *h.MaxUserNamespaces)
	}
	lsms := "none"
	if len(h.ActiveLSMs) > 0 {
		lsms = strings.Join(h.ActiveLSMs, ",")
	}
	ctrls := "none"
	if len(h.UserCgroupControllers) > 0 {
		ctrls = strings.Join(h.UserCgroupControllers, ",")
	}
	delegated := "none"
	if len(h.UserCgroupDelegated) > 0 {
		delegated = strings.Join(h.UserCgroupDelegated, ",")
	}
	distro := h.Distro
	if distro == "" {
		distro = "unknown"
	}
	kernel := h.KernelRelease
	if kernel == "" {
		kernel = "unknown"
	}
	return []string{
		fmt.Sprintf("Host: %s/%s | kernel=%s | distro=%s", h.OS, h.Arch, kernel, distro),
		fmt.Sprintf("UserNS: unprivileged_userns_clone=%s | apparmor_restrict_unprivileged_userns=%s | max_user_namespaces=%s", userns, aaUserns, maxUserns),
		fmt.Sprintf("Security: lsm=[%s] | landlock_abi=%d", lsms, h.LandlockABI),
		fmt.Sprintf("CgroupV2: active=%v | user_controllers=[%s] | user_delegated=[%s]", h.CgroupV2, ctrls, delegated),
	}
}
