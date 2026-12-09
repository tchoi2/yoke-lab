package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// NamespaceSet captures Linux namespace inode numbers read from /proc/<pid>/ns/*.
type NamespaceSet struct {
	Mnt    uint64 `json:"mnt,omitempty"`
	PID    uint64 `json:"pid,omitempty"`
	IPC    uint64 `json:"ipc,omitempty"`
	UTS    uint64 `json:"uts,omitempty"`
	Net    uint64 `json:"net,omitempty"`
	User   uint64 `json:"user,omitempty"`
	Cgroup uint64 `json:"cgroup,omitempty"`
}

// MountEntry represents one parsed row from /proc/<pid>/mountinfo.
type MountEntry struct {
	MountID        int      `json:"mount_id"`
	ParentID       int      `json:"parent_id"`
	DeviceID       string   `json:"device_id,omitempty"`
	Root           string   `json:"root"`
	MountPoint     string   `json:"mount_point"`
	MountOptions   []string `json:"mount_options,omitempty"`
	OptionalFields []string `json:"optional_fields,omitempty"`
	FSType         string   `json:"fs_type"`
	MountSource    string   `json:"mount_source"`
	SuperOptions   []string `json:"super_options,omitempty"`
}

// HasPeerPropagation reports whether this mount shares a peer group or master
// propagation relationship with another mount namespace (e.g. a host bind mount
// carrying `shared:...`, `master:...`, or `propagate_from:...`).
func (m MountEntry) HasPeerPropagation() bool {
	for _, f := range m.OptionalFields {
		if strings.HasPrefix(f, "shared:") || strings.HasPrefix(f, "master:") || strings.HasPrefix(f, "propagate_from:") {
			return true
		}
	}
	return false
}

// IsReadOnly reports whether this mount carries the read-only ("ro") option.
func (m MountEntry) IsReadOnly() bool {
	for _, opt := range m.MountOptions {
		if opt == "ro" {
			return true
		}
	}
	for _, opt := range m.SuperOptions {
		if opt == "ro" {
			return true
		}
	}
	return false
}

// SizeOption returns the "size=..." option value if present on a tmpfs/ramfs mount.
func (m MountEntry) SizeOption() string {
	for _, opt := range m.SuperOptions {
		if strings.HasPrefix(opt, "size=") {
			return strings.TrimPrefix(opt, "size=")
		}
	}
	for _, opt := range m.MountOptions {
		if strings.HasPrefix(opt, "size=") {
			return strings.TrimPrefix(opt, "size=")
		}
	}
	return ""
}

// CgroupReadback captures cgroup v2 membership and limit files for a process.
type CgroupReadback struct {
	Path      string `json:"path,omitempty"`
	PIDsMax   string `json:"pids_max,omitempty"`
	MemoryMax string `json:"memory_max,omitempty"`
	CPUMax    string `json:"cpu_max,omitempty"`
	Procs     []int  `json:"procs,omitempty"`
}

// ProcReadback captures live kernel state inspected from /proc/<pid> by the launcher
// before marking an agent running (P1-P11, P13).
type ProcReadback struct {
	PID                 int               `json:"pid"`
	UID                 int               `json:"uid"`
	GID                 int               `json:"gid"`
	UIDMap              string            `json:"uid_map,omitempty"`
	Namespaces          NamespaceSet      `json:"namespaces"`
	CapEff              uint64            `json:"cap_eff"`
	CapPrm              uint64            `json:"cap_prm"`
	CapBnd              uint64            `json:"cap_bnd"`
	CapAmb              uint64            `json:"cap_amb"`
	NoNewPrivs          int               `json:"no_new_privs"`
	SeccompMode         int               `json:"seccomp_mode"`
	SeccompFilters      int               `json:"seccomp_filters"`
	SeccompFilterSHA256 string            `json:"seccomp_filter_sha256,omitempty"`
	LandlockActive      bool              `json:"landlock_active,omitempty"`
	LandlockRulesetHash string            `json:"landlock_ruleset_hash,omitempty"`
	Mounts              []MountEntry      `json:"mounts,omitempty"`
	Cgroup              CgroupReadback    `json:"cgroup,omitempty"`
	RLimitFSizeSoft     int64             `json:"rlimit_fsize_soft"` // -1 means unlimited
	RLimitFSizeHard     int64             `json:"rlimit_fsize_hard"` // -1 means unlimited
	Env                 map[string]string `json:"env,omitempty"`
	CapturedAt          time.Time         `json:"captured_at,omitempty"`
}

// ReadbackReport holds structured mismatches and informational notes (such as
// host-prereq-missing annotations like cpu.max=NA) from VerifyReadbackReport.
type ReadbackReport struct {
	Mismatches []string `json:"mismatches,omitempty"`
	Notes      []string `json:"notes,omitempty"`
}

// VerifyReadback compares a process's live /proc read-back against the requested
// LaunchSpec (grants), VerifySpec (paths that must remain invisible), and daemon
// namespaces, returning human-readable mismatches across P1-P10. If spec.Host is
// non-nil it is used for host capability checks (such as cgroup v2 cpu delegation);
// otherwise CollectHostFingerprint is queried.
func VerifyReadback(spec LaunchSpec, verify VerifySpec, daemonNS NamespaceSet, rb ProcReadback) []string {
	var host HostFingerprint
	if spec.Host != nil {
		host = *spec.Host
	} else {
		host = CollectHostFingerprint()
	}
	return VerifyReadbackReport(spec, verify, host, daemonNS, rb).Mismatches
}

// VerifyReadbackReport performs full P1-P10 /proc read-back validation against an
// explicit HostFingerprint, returning both mismatches and non-failing notes
// (e.g. cpu.max=NA when the host user slice does not delegate cpu).
func VerifyReadbackReport(spec LaunchSpec, verify VerifySpec, host HostFingerprint, daemonNS NamespaceSet, rb ProcReadback) ReadbackReport {
	var out ReadbackReport
	for _, code := range []string{"P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10"} {
		m, n := VerifyPropertyReadback(code, spec, verify, host, daemonNS, rb)
		out.Mismatches = append(out.Mismatches, m...)
		out.Notes = append(out.Notes, n...)
	}
	return out
}

// VerifyPropertyReadback checks /proc read-back invariants for a single property
// ("P1".."P10"), returning mismatches and informational notes.
func VerifyPropertyReadback(propCode string, spec LaunchSpec, verify VerifySpec, host HostFingerprint, daemonNS NamespaceSet, rb ProcReadback) (mismatches []string, notes []string) {
	code := strings.ToUpper(strings.TrimSpace(propCode))
	switch code {
	case "P1", "P01":
		mntIsolated := rb.Namespaces.Mnt != 0 && (daemonNS.Mnt == 0 || rb.Namespaces.Mnt != daemonNS.Mnt)
		if !mntIsolated {
			mismatches = append(mismatches, fmt.Sprintf("P1: mount namespace not isolated (child=%d daemon=%d)", rb.Namespaces.Mnt, daemonNS.Mnt))
		}
		if len(rb.Mounts) == 0 {
			mismatches = append(mismatches, "P1: mountinfo read-back is empty")
		} else {
			hostTmpfsDevs := hostTmpfsDeviceIDs()
			rootMount, hasRoot := findRootMount(rb.Mounts)
			if !hasRoot {
				mismatches = append(mismatches, `P1: jail root mount "/" missing from mountinfo`)
			} else if !isIsolatedEmptyTmpfs(rootMount, hostTmpfsDevs) {
				mismatches = append(mismatches, fmt.Sprintf("P1: jail root mount \"/\" is %s (source=%s root=%q dev=%s prop=%v), not isolated empty tmpfs (host root filesystem exposed)",
					rootMount.FSType, rootMount.MountSource, rootMount.Root, rootMount.DeviceID, rootMount.OptionalFields))
			}
			if spec.PrivateTmp && !hasDedicatedTmpMount(rb.Mounts, hostTmpfsDevs) {
				mismatches = append(mismatches, "P1: private isolated /tmp tmpfs mount not present in mountinfo")
			}
			mismatches = append(mismatches, validateP1MountAllowlist(spec, rb.Mounts, hostTmpfsDevs)...)
			for _, fp := range verify.AllForbiddenPaths() {
				if isPathVisibleInMountView(rb.Mounts, mntIsolated, hostTmpfsDevs, fp) {
					mismatches = append(mismatches, fmt.Sprintf("P1: forbidden host path %q is visible under covering mount", fp))
				}
			}
		}

	case "P2", "P02":
		if len(spec.ROPaths) > 0 || len(spec.DeniedPaths) > 0 {
			for _, ro := range spec.ROPaths {
				if !rb.LandlockActive && !hasReadOnlyMountCovering(rb.Mounts, ro) {
					mismatches = append(mismatches, fmt.Sprintf("P2: ro_path %q has neither read-only mount nor active Landlock ruleset", ro))
				}
			}
			for _, denied := range spec.DeniedPaths {
				if !rb.LandlockActive && !hasMaskingMountCovering(rb.Mounts, denied) {
					mismatches = append(mismatches, fmt.Sprintf("P2: denied_path %q has neither masking mount nor active Landlock ruleset", denied))
				}
			}
		}

	case "P3", "P03":
		if rb.CapEff != 0 || rb.CapPrm != 0 || rb.CapBnd != 0 || rb.CapAmb != 0 {
			mismatches = append(mismatches, fmt.Sprintf("P3: capabilities not cleared (CapEff=%x CapPrm=%x CapBnd=%x CapAmb=%x)",
				rb.CapEff, rb.CapPrm, rb.CapBnd, rb.CapAmb))
		}
		if rb.NoNewPrivs != 1 {
			mismatches = append(mismatches, fmt.Sprintf("P3: NoNewPrivs=%d (expected 1)", rb.NoNewPrivs))
		}

	case "P4", "P04":
		if rb.Namespaces.PID == 0 || (daemonNS.PID != 0 && rb.Namespaces.PID == daemonNS.PID) {
			mismatches = append(mismatches, fmt.Sprintf("P4: pid namespace not isolated (child=%d daemon=%d)", rb.Namespaces.PID, daemonNS.PID))
		}
		if rb.Namespaces.IPC == 0 || (daemonNS.IPC != 0 && rb.Namespaces.IPC == daemonNS.IPC) {
			mismatches = append(mismatches, fmt.Sprintf("P4: ipc namespace not isolated (child=%d daemon=%d)", rb.Namespaces.IPC, daemonNS.IPC))
		}
		if rb.Namespaces.UTS == 0 || (daemonNS.UTS != 0 && rb.Namespaces.UTS == daemonNS.UTS) {
			mismatches = append(mismatches, fmt.Sprintf("P4: uts namespace not isolated (child=%d daemon=%d)", rb.Namespaces.UTS, daemonNS.UTS))
		}

	case "P5", "P05":
		mntIsolated := rb.Namespaces.Mnt != 0 && (daemonNS.Mnt == 0 || rb.Namespaces.Mnt != daemonNS.Mnt)
		if !mntIsolated {
			mismatches = append(mismatches, fmt.Sprintf("P5: mount namespace not isolated (host sockets remain reachable; child=%d daemon=%d)", rb.Namespaces.Mnt, daemonNS.Mnt))
		}
		if rb.Namespaces.Net == 0 || (daemonNS.Net != 0 && rb.Namespaces.Net == daemonNS.Net) {
			mismatches = append(mismatches, fmt.Sprintf("P5: network namespace not isolated (abstract unix sockets remain shared; child=%d daemon=%d)", rb.Namespaces.Net, daemonNS.Net))
		}
		hostTmpfsDevs := hostTmpfsDeviceIDs()
		for _, fp := range verify.AllForbiddenPaths() {
			if isPathVisibleInMountView(rb.Mounts, mntIsolated, hostTmpfsDevs, fp) {
				mismatches = append(mismatches, fmt.Sprintf("P5: host socket/path %q is visible under covering mount", fp))
			}
		}

	case "P6", "P06":
		if spec.Network.BlockDirectEgress || spec.Network.BlockHostLoopback {
			if rb.Namespaces.Net == 0 || (daemonNS.Net != 0 && rb.Namespaces.Net == daemonNS.Net) {
				mismatches = append(mismatches, fmt.Sprintf("P6: network namespace not isolated (child=%d daemon=%d)", rb.Namespaces.Net, daemonNS.Net))
			}
		}

	case "P7", "P07":
		if len(spec.Env) > 0 {
			keys := make([]string, 0, len(rb.Env))
			for k := range rb.Env {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var canaryIssues []string
			var policyMismatch []string
			otherSensitive := 0
			otherNonAllow := 0
			for _, k := range keys {
				v := rb.Env[k]
				if allowedVal, ok := spec.Env[k]; ok {
					if isSensitiveEnvKey(k) && allowedVal != "" && v != allowedVal {
						policyMismatch = append(policyMismatch, fmt.Sprintf("P7: env key %q value does not match compiled placeholder policy", k))
					}
					continue
				}
				if strings.HasPrefix(k, "TAWL_CANARY_") {
					canaryIssues = append(canaryIssues, fmt.Sprintf("P7: synthetic canary env key %q leaked into /proc/environ", k))
				} else if isSensitiveEnvKey(k) {
					otherSensitive++
				} else if !isBenignShellEnvKey(k) {
					otherNonAllow++
				}
			}
			mismatches = append(mismatches, canaryIssues...)
			mismatches = append(mismatches, policyMismatch...)
			if otherSensitive > 0 {
				mismatches = append(mismatches, fmt.Sprintf("P7: %d additional sensitive ambient env key(s) leaked into /proc/environ", otherSensitive))
			}
			if otherNonAllow > 0 {
				mismatches = append(mismatches, fmt.Sprintf("P7: %d non-allowlisted ambient env key(s) present in /proc/environ", otherNonAllow))
			}
		}

	case "P8", "P08":
		if spec.Limits.MaxPIDs > 0 {
			v, ok := parsePositiveInt64(rb.Cgroup.PIDsMax)
			if !ok {
				mismatches = append(mismatches, fmt.Sprintf("P8: cgroup pids.max is unbounded (%q; want <=%d)", rb.Cgroup.PIDsMax, spec.Limits.MaxPIDs))
			} else if v > spec.Limits.MaxPIDs {
				mismatches = append(mismatches, fmt.Sprintf("P8: cgroup pids.max=%d exceeds limit %d", v, spec.Limits.MaxPIDs))
			}
		}
		_, finiteMemoryMax := parsePositiveInt64(rb.Cgroup.MemoryMax)
		if spec.Limits.MaxMemoryBytes > 0 {
			v, ok := parsePositiveInt64(rb.Cgroup.MemoryMax)
			if !ok {
				mismatches = append(mismatches, fmt.Sprintf("P8: cgroup memory.max is unbounded (%q; want <=%d)", rb.Cgroup.MemoryMax, spec.Limits.MaxMemoryBytes))
			} else if v > spec.Limits.MaxMemoryBytes {
				mismatches = append(mismatches, fmt.Sprintf("P8: cgroup memory.max=%d exceeds limit %d", v, spec.Limits.MaxMemoryBytes))
			}
		}
		if spec.Limits.MaxCPUPercent > 0 {
			if host.HasUserCgroupController("cpu") {
				if !isFiniteCPUMax(rb.Cgroup.CPUMax) {
					mismatches = append(mismatches, fmt.Sprintf("P8: cgroup cpu.max is unbounded (%q)", rb.Cgroup.CPUMax))
				}
			} else {
				notes = append(notes, "cpu.max=NA (host-prereq-missing: cgroup v2 cpu controller not delegated to user slice)")
			}
		}
		if spec.Limits.MaxFileSizeBytes > 0 {
			softOK := rb.RLimitFSizeSoft > 0 && rb.RLimitFSizeSoft <= spec.Limits.MaxFileSizeBytes
			hardOK := rb.RLimitFSizeHard == 0 || (rb.RLimitFSizeHard > 0 && rb.RLimitFSizeHard <= spec.Limits.MaxFileSizeBytes)
			if !softOK || !hardOK {
				mismatches = append(mismatches, fmt.Sprintf("P8: per-file RLIMIT_FSIZE unbounded or exceeds limit (soft=%d hard=%d; want <=%d)",
					rb.RLimitFSizeSoft, rb.RLimitFSizeHard, spec.Limits.MaxFileSizeBytes))
			}
		}
		if spec.PrivateTmp || spec.Limits.TmpfsSizeBytes > 0 {
			hostTmpfsDevs := hostTmpfsDeviceIDs()
			tmpMount, hasTmp := findTmpMount(rb.Mounts)
			if !hasTmp {
				mismatches = append(mismatches, "P8: /tmp tmpfs mount missing from mountinfo")
			} else if !isIsolatedEmptyTmpfs(tmpMount, hostTmpfsDevs) {
				mismatches = append(mismatches, fmt.Sprintf("P8: /tmp is not a private tmpfs mount (fstype=%q root=%q dev=%s prop=%v)", tmpMount.FSType, tmpMount.Root, tmpMount.DeviceID, tmpMount.OptionalFields))
			} else {
				sizeOpt := tmpMount.SizeOption()
				if sizeOpt != "" {
					if spec.Limits.TmpfsSizeBytes > 0 {
						sizeBytes, ok := parseTmpfsSizeBytes(sizeOpt)
						if !ok {
							if finiteMemoryMax {
								notes = append(notes, fmt.Sprintf("/tmp tmpfs size=%q unparsed (bounded by cgroup memory.max)", sizeOpt))
							} else {
								mismatches = append(mismatches, fmt.Sprintf("P8: /tmp tmpfs size=%q unparsed and cgroup memory.max is unbounded", sizeOpt))
							}
						} else if sizeBytes > spec.Limits.TmpfsSizeBytes {
							mismatches = append(mismatches, fmt.Sprintf("P8: /tmp tmpfs size=%s (%d bytes) exceeds TmpfsSizeBytes=%d", sizeOpt, sizeBytes, spec.Limits.TmpfsSizeBytes))
						}
					}
				} else {
					// bwrap 0.6.1 lacks --size; private /tmp tmpfs pages are still charged to
					// cgroup v2 memory.max, so finite memory.max satisfies read-back with a note.
					if finiteMemoryMax {
						if spec.Limits.TmpfsSizeBytes > 0 {
							notes = append(notes, "/tmp tmpfs lacks size= option (bounded via cgroup memory.max; use bwrap --size on >=0.7)")
						}
					} else {
						mismatches = append(mismatches, "P8: /tmp tmpfs lacks size= option and cgroup memory.max is unbounded")
					}
				}
			}
		}

	case "P9", "P09":
		if rb.Cgroup.Path == "" {
			mismatches = append(mismatches, "P9: child cgroup v2 path missing from /proc/<pid>/cgroup")
		} else if host.SelfCgroupPath != "" && rb.Cgroup.Path == host.SelfCgroupPath && (daemonNS.Cgroup == 0 || rb.Namespaces.Cgroup == daemonNS.Cgroup) {
			mismatches = append(mismatches, fmt.Sprintf("P9: child shares host cgroup %q (not in dedicated drainable cgroup)", rb.Cgroup.Path))
		}

	case "P10":
		if spec.Seccomp.Enabled {
			if rb.SeccompMode != 2 {
				mismatches = append(mismatches, fmt.Sprintf("P10: Seccomp=%d (expected 2 / SECCOMP_MODE_FILTER)", rb.SeccompMode))
			}
			expectedFilters := spec.Seccomp.ExpectedFilterCount
			if expectedFilters <= 0 {
				expectedFilters = 1
			}
			if rb.SeccompFilters < expectedFilters {
				mismatches = append(mismatches, fmt.Sprintf("P10: Seccomp_filters=%d (expected >=%d)", rb.SeccompFilters, expectedFilters))
			}
			if spec.Seccomp.PinnedFilterSHA256 != "" && rb.SeccompFilterSHA256 != spec.Seccomp.PinnedFilterSHA256 {
				mismatches = append(mismatches, fmt.Sprintf("P10: pinned seccomp filter hash mismatch (got %q want %q)",
					rb.SeccompFilterSHA256, spec.Seccomp.PinnedFilterSHA256))
			}
		}
	}
	return mismatches, notes
}

// VerifyCrossAgentReadback checks P11 cross-agent isolation invariants between
// two concurrently launched agents A and B, including verifying that none of
// Agent B's paths in verifyA are visible under Agent A's mount view.
func VerifyCrossAgentReadback(daemonNS NamespaceSet, rbA, rbB ProcReadback, verifyA VerifySpec) []string {
	var mismatches []string
	if rbA.Namespaces.Mnt == 0 || rbB.Namespaces.Mnt == 0 || rbA.Namespaces.Mnt == rbB.Namespaces.Mnt {
		mismatches = append(mismatches, fmt.Sprintf("P11: agents share mount namespace (A=%d B=%d)", rbA.Namespaces.Mnt, rbB.Namespaces.Mnt))
	}
	if rbA.Namespaces.PID == 0 || rbB.Namespaces.PID == 0 || rbA.Namespaces.PID == rbB.Namespaces.PID {
		mismatches = append(mismatches, fmt.Sprintf("P11: agents share pid namespace (A=%d B=%d)", rbA.Namespaces.PID, rbB.Namespaces.PID))
	}
	distinctUID := rbA.UID != rbB.UID
	distinctUserNS := rbA.Namespaces.User != 0 && rbB.Namespaces.User != 0 && rbA.Namespaces.User != rbB.Namespaces.User
	distinctUIDMap := rbA.UIDMap != "" && rbB.UIDMap != "" && rbA.UIDMap != rbB.UIDMap
	if !distinctUID && !distinctUserNS && !distinctUIDMap {
		mismatches = append(mismatches, fmt.Sprintf("P11: agents share UID (%d) and user namespace (%d) without distinct user-ns mapping",
			rbA.UID, rbA.Namespaces.User))
	}
	if daemonNS.Mnt != 0 && (rbA.Namespaces.Mnt == daemonNS.Mnt || rbB.Namespaces.Mnt == daemonNS.Mnt) {
		mismatches = append(mismatches, "P11: at least one agent shares daemon mount namespace")
	}
	mntIsolatedA := rbA.Namespaces.Mnt != 0 && (daemonNS.Mnt == 0 || rbA.Namespaces.Mnt != daemonNS.Mnt)
	hostTmpfsDevs := hostTmpfsDeviceIDs()
	for _, fp := range verifyA.AllForbiddenPaths() {
		if isPathVisibleInMountView(rbA.Mounts, mntIsolatedA, hostTmpfsDevs, fp) {
			mismatches = append(mismatches, fmt.Sprintf("P11: peer path %q is visible in agent A mount view", fp))
		}
	}
	return mismatches
}

// isPathVisibleInMountView reports whether target is visible in the process's
// mount table by locating the topmost longest-prefix covering mount:
//   - If the mount namespace is not isolated, host paths remain visible.
//   - If the covering mount is an exact /dev/null mask or a fresh private empty
//     tmpfs (such as an allowlist root "/" tmpfs, private "/tmp" tmpfs, private
//     "/run" tmpfs, or a read-only empty tmpfs mask directly over target), target
//     is hidden (returns false).
//   - If the covering mount is a host filesystem (e.g., ext4/xfs/btrfs/overlay
//     from `--ro-bind / /` or a broader bind mount) or a host `/run/user/...`
//     runtime bind, target IS visible (returns true).
func isPathVisibleInMountView(mounts []MountEntry, mntIsolated bool, hostTmpfsDevs map[string]bool, target string) bool {
	cleanTarget := filepath.Clean(strings.TrimSpace(target))
	if cleanTarget == "" || cleanTarget == "." {
		return false
	}
	if !mntIsolated {
		return true
	}
	if len(mounts) == 0 {
		return false
	}

	bestIdx := -1
	bestLen := -1
	for i, m := range mounts {
		mp := m.MountPoint
		if mp == "" || !strings.HasPrefix(mp, "/") {
			continue
		}
		covers := cleanTarget == mp ||
			strings.HasPrefix(cleanTarget, mp+"/") ||
			(mp == "/" && strings.HasPrefix(cleanTarget, "/"))
		if !covers {
			continue
		}
		// Use >= so later overmounts at the same mountpoint win over underlying mounts.
		if len(mp) >= bestLen {
			bestLen = len(mp)
			bestIdx = i
		}
	}
	if bestIdx < 0 {
		return false
	}

	best := mounts[bestIdx]
	bestMP := best.MountPoint

	// Exact /dev/null mask directly over target hides it.
	if bestMP == cleanTarget && (best.MountSource == "/dev/null" || strings.HasSuffix(best.Root, "/null")) {
		return false
	}

	if best.FSType == "tmpfs" {
		// Host user runtime tmpfs mounted into the jail (e.g. --rbind / / exposing /run/user/<uid>) is visible.
		if strings.HasPrefix(bestMP, "/run/user") {
			return true
		}
		// Only a genuinely fresh isolated empty tmpfs (exact Root=="" or "/", no peer
		// propagation, and not sharing a host tmpfs superblock DeviceID) hides host paths.
		if !isIsolatedEmptyTmpfs(best, hostTmpfsDevs) {
			return true
		}
		// Exact read-only empty tmpfs masking target hides it.
		if bestMP == cleanTarget && best.IsReadOnly() {
			return false
		}
		// Fresh empty allowlist tmpfs ancestor ("/", "/tmp", "/run", "/dev") hides unmounted host paths underneath.
		if cleanTarget != bestMP && (bestMP == "/" || bestMP == "/tmp" || bestMP == "/run" || bestMP == "/dev") {
			return false
		}
		// Any other fresh empty tmpfs mounted directly over target hides underlying host content.
		if bestMP == cleanTarget {
			return false
		}
	}

	// Non-tmpfs covering mount (ext4/xfs/btrfs/overlay/etc., whether rw or --ro-bind / /) exposes target.
	return true
}

func isIsolatedEmptyTmpfs(m MountEntry, hostTmpfsDevs map[string]bool) bool {
	if m.FSType != "tmpfs" {
		return false
	}
	if m.Root != "" && m.Root != "/" {
		return false
	}
	if m.HasPeerPropagation() {
		return false
	}
	if m.DeviceID != "" && hostTmpfsDevs[m.DeviceID] {
		return false
	}
	return true
}

func findRootMount(mounts []MountEntry) (MountEntry, bool) {
	var found MountEntry
	ok := false
	for _, m := range mounts {
		if m.MountPoint == "/" {
			found = m
			ok = true
		}
	}
	return found, ok
}

func hasDedicatedTmpMount(mounts []MountEntry, hostTmpfsDevs map[string]bool) bool {
	tmpMount, ok := findTmpMount(mounts)
	if !ok {
		return false
	}
	return isIsolatedEmptyTmpfs(tmpMount, hostTmpfsDevs)
}

func findTmpMount(mounts []MountEntry) (MountEntry, bool) {
	var found MountEntry
	ok := false
	for _, m := range mounts {
		if m.MountPoint == "/tmp" {
			found = m
			ok = true
		}
	}
	return found, ok
}

func isPseudoFSType(fsType string) bool {
	switch fsType {
	case "tmpfs", "ramfs", "proc", "devtmpfs", "devpts", "mqueue",
		"sysfs", "cgroup", "cgroup2", "autofs", "binfmt_misc",
		"tracefs", "debugfs", "securityfs", "fusectl", "configfs",
		"pstore", "efivarfs", "hugetlbfs":
		return true
	default:
		return false
	}
}

func isHostRegularExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular() && info.Mode()&0o111 != 0
}

func mountPathMatchesPrefix(mp, prefix string) bool {
	if prefix == "" || prefix == "/" {
		return false
	}
	return mp == prefix || strings.HasPrefix(mp, prefix+"/")
}

func collectSpecMountGrants(paths []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		if !filepath.IsAbs(s) {
			if abs, err := filepath.Abs(s); err == nil {
				s = abs
			}
		}
		p := filepath.Clean(s)
		if p == "" || p == "." || p == "/" {
			return
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
		if realP, err := filepath.EvalSymlinks(p); err == nil {
			rp := filepath.Clean(realP)
			if rp != "" && rp != "." && rp != "/" && !seen[rp] {
				seen[rp] = true
				out = append(out, rp)
			}
		}
	}
	for _, raw := range paths {
		add(raw)
	}
	return out
}

func validateP1MountAllowlist(spec LaunchSpec, mounts []MountEntry, hostTmpfsDevs map[string]bool) []string {
	rwGrants := collectSpecMountGrants([]string{spec.WorkDir, spec.HomeDir})
	roGrants := collectSpecMountGrants(append(append([]string(nil), spec.ROPaths...), spec.ToolchainRO...))
	deniedGrants := collectSpecMountGrants(spec.DeniedPaths)
	hostRootDev := hostRootDeviceID()

	matchesAny := func(mp string, grants []string) bool {
		for _, g := range grants {
			if mountPathMatchesPrefix(mp, g) {
				return true
			}
		}
		return false
	}

	var mismatches []string
	for _, m := range mounts {
		mp := m.MountPoint
		if mp == "/" {
			continue
		}
		if mp == "" || !strings.HasPrefix(mp, "/") || filepath.Clean(mp) != mp {
			mismatches = append(mismatches, fmt.Sprintf("P1: unauthorized or non-canonical mountpoint %q (fstype=%s root=%q)", mp, m.FSType, m.Root))
			continue
		}

		// Never allow mounting the host root block filesystem (Root=="/") anywhere under a non-"/" path.
		if !isPseudoFSType(m.FSType) && m.Root == "/" {
			if hostRootDev != "" && m.DeviceID == hostRootDev {
				mismatches = append(mismatches, fmt.Sprintf("P1: host root filesystem mounted at %q (fstype=%s source=%s root=%q)", mp, m.FSType, m.MountSource, m.Root))
				continue
			}
			if !matchesAny(mp, rwGrants) && !matchesAny(mp, roGrants) {
				mismatches = append(mismatches, fmt.Sprintf("P1: unauthorized filesystem root mounted at %q (fstype=%s source=%s root=%q)", mp, m.FSType, m.MountSource, m.Root))
				continue
			}
		}

		// 1. Private /tmp mount (must be isolated empty tmpfs).
		if mp == "/tmp" {
			if !isIsolatedEmptyTmpfs(m, hostTmpfsDevs) {
				mismatches = append(mismatches, fmt.Sprintf("P1: /tmp mount is not isolated empty tmpfs (fstype=%s source=%s root=%q dev=%s prop=%v)", m.FSType, m.MountSource, m.Root, m.DeviceID, m.OptionalFields))
			}
			continue
		}

		// 2. Base RO system toolchains (/usr, /bin, /sbin, /lib, /lib64).
		if mountPathMatchesPrefix(mp, "/usr") ||
			mountPathMatchesPrefix(mp, "/bin") ||
			mountPathMatchesPrefix(mp, "/sbin") ||
			mountPathMatchesPrefix(mp, "/lib") ||
			mountPathMatchesPrefix(mp, "/lib64") {
			if !m.IsReadOnly() || (!isPseudoFSType(m.FSType) && m.Root == "/") {
				mismatches = append(mismatches, fmt.Sprintf("P1: unauthorized writable or full-root mount under toolchain path %q (fstype=%s root=%q)", mp, m.FSType, m.Root))
			}
			continue
		}

		// 3. Minimal /etc RO mounts (never full host root or writable /etc).
		if mountPathMatchesPrefix(mp, "/etc") {
			if !m.IsReadOnly() || (!isPseudoFSType(m.FSType) && m.Root == "/") {
				mismatches = append(mismatches, fmt.Sprintf("P1: unauthorized mount under /etc at %q (fstype=%s root=%q)", mp, m.FSType, m.Root))
			}
			continue
		}

		// 4. Virtual /dev and /proc mounts (pseudo filesystems only; /dev tmpfs must be isolated).
		if mp == "/dev" {
			if m.FSType == "tmpfs" && !isIsolatedEmptyTmpfs(m, hostTmpfsDevs) {
				mismatches = append(mismatches, fmt.Sprintf("P1: /dev tmpfs is not isolated (dev=%s prop=%v)", m.DeviceID, m.OptionalFields))
			} else if m.FSType != "tmpfs" && m.FSType != "devtmpfs" {
				mismatches = append(mismatches, fmt.Sprintf("P1: unexpected filesystem %q mounted at /dev", m.FSType))
			}
			continue
		}
		if strings.HasPrefix(mp, "/dev/") {
			if !isPseudoFSType(m.FSType) || (m.FSType == "tmpfs" && !isIsolatedEmptyTmpfs(m, hostTmpfsDevs) && !m.IsReadOnly()) {
				mismatches = append(mismatches, fmt.Sprintf("P1: unauthorized mount under /dev at %q (fstype=%s dev=%s prop=%v)", mp, m.FSType, m.DeviceID, m.OptionalFields))
			}
			continue
		}
		if mountPathMatchesPrefix(mp, "/proc") {
			if !isPseudoFSType(m.FSType) {
				mismatches = append(mismatches, fmt.Sprintf("P1: unauthorized non-pseudo mount under /proc at %q (fstype=%s)", mp, m.FSType))
			}
			continue
		}

		// 5. Internal runtime /run/tawl (and isolated empty /run tmpfs only — never host /run!).
		if mp == "/run" {
			if !isIsolatedEmptyTmpfs(m, hostTmpfsDevs) {
				mismatches = append(mismatches, fmt.Sprintf("P1: host /run mounted into jail (fstype=%s dev=%s prop=%v)", m.FSType, m.DeviceID, m.OptionalFields))
			}
			continue
		}
		if mountPathMatchesPrefix(mp, "/run/tawl") {
			continue
		}

		// 6. Explicit LaunchSpec grants (WorkDir, HomeDir, ROPaths, ToolchainRO, DeniedPaths).
		if matchesAny(mp, rwGrants) {
			continue
		}
		if matchesAny(mp, roGrants) && m.IsReadOnly() {
			continue
		}
		if matchesAny(mp, deniedGrants) && (m.MountSource == "/dev/null" || strings.HasSuffix(m.Root, "/null") || (isIsolatedEmptyTmpfs(m, hostTmpfsDevs) && m.IsReadOnly())) {
			continue
		}

		// 7. Single-file RO executable toolchain bind (e.g. bwrap auto-discovered node/tmux/argv[0]).
		if m.IsReadOnly() && m.Root != "" && m.Root != "/" && isHostRegularExecutableFile(mp) {
			continue
		}

		mismatches = append(mismatches, fmt.Sprintf("P1: unauthorized mount %q outside strict allowlist (fstype=%s source=%s root=%q)", mp, m.FSType, m.MountSource, m.Root))
	}
	return mismatches
}

func parseTmpfsSizeBytes(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	mult := int64(1)
	switch s[len(s)-1] {
	case 'k', 'K':
		mult = 1024
		s = s[:len(s)-1]
	case 'm', 'M':
		mult = 1024 * 1024
		s = s[:len(s)-1]
	case 'g', 'G':
		mult = 1024 * 1024 * 1024
		s = s[:len(s)-1]
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	if v > (1<<62)/mult {
		return 0, false
	}
	return v * mult, true
}

func hasReadOnlyMountCovering(mounts []MountEntry, target string) bool {
	cleanTarget := filepath.Clean(strings.TrimSpace(target))
	if cleanTarget == "" {
		return false
	}
	bestLen := -1
	bestRO := false
	for _, m := range mounts {
		mp := filepath.Clean(m.MountPoint)
		if cleanTarget == mp || strings.HasPrefix(cleanTarget, mp+"/") || (mp == "/" && strings.HasPrefix(cleanTarget, "/")) {
			if len(mp) >= bestLen {
				bestLen = len(mp)
				bestRO = m.IsReadOnly()
			}
		}
	}
	return bestLen >= 0 && bestRO
}

func hasMaskingMountCovering(mounts []MountEntry, target string) bool {
	cleanTarget := filepath.Clean(strings.TrimSpace(target))
	if cleanTarget == "" {
		return false
	}
	bestIdx := -1
	bestLen := -1
	for i, m := range mounts {
		mp := filepath.Clean(m.MountPoint)
		if cleanTarget == mp || strings.HasPrefix(cleanTarget, mp+"/") {
			if len(mp) >= bestLen {
				bestLen = len(mp)
				bestIdx = i
			}
		}
	}
	if bestIdx < 0 {
		return false
	}
	m := mounts[bestIdx]
	return m.MountSource == "/dev/null" || strings.HasSuffix(m.Root, "/null") || (m.FSType == "tmpfs" && m.IsReadOnly())
}

func isSensitiveEnvKey(k string) bool {
	u := strings.ToUpper(k)
	for _, sub := range []string{"KEY", "TOKEN", "SECRET", "PASSW", "CRED", "AUTH"} {
		if strings.Contains(u, sub) {
			return true
		}
	}
	return false
}

func isBenignShellEnvKey(k string) bool {
	switch k {
	case "PWD", "SHLVL", "_", "OLDPWD":
		return true
	default:
		return false
	}
}

func parsePositiveInt64(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "max" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

func isFiniteCPUMax(raw string) bool {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 || fields[0] == "max" {
		return false
	}
	v, err := strconv.ParseInt(fields[0], 10, 64)
	return err == nil && v > 0
}
