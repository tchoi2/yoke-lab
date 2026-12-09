//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// InspectSelfNS reads the current process's Linux namespace inodes from /proc/self/ns.
func InspectSelfNS() (NamespaceSet, error) {
	return inspectNamespaces("/proc/self/ns")
}

// InspectPID reads live kernel isolation state from /proc/<pid> (namespaces,
// capabilities, NoNewPrivs, seccomp mode/filters, mountinfo, cgroup v2 limits,
// RLIMIT_FSIZE, uid_map, and environ).
func InspectPID(pid int) (ProcReadback, error) {
	if pid <= 0 {
		return ProcReadback{}, fmt.Errorf("invalid pid %d", pid)
	}
	procDir := fmt.Sprintf("/proc/%d", pid)
	if _, err := os.Stat(procDir); err != nil {
		return ProcReadback{}, fmt.Errorf("inspect %s: %w", procDir, err)
	}

	rb := ProcReadback{
		PID:             pid,
		RLimitFSizeSoft: -1,
		RLimitFSizeHard: -1,
		CapturedAt:      time.Now().UTC(),
	}

	ns, err := inspectNamespaces(filepath.Join(procDir, "ns"))
	if err != nil {
		return ProcReadback{}, err
	}
	rb.Namespaces = ns

	if err := parseProcStatus(filepath.Join(procDir, "status"), &rb); err != nil {
		return ProcReadback{}, err
	}

	if raw, err := os.ReadFile(filepath.Join(procDir, "uid_map")); err == nil {
		rb.UIDMap = strings.TrimSpace(string(raw))
	}

	if mounts, err := parseMountInfo(filepath.Join(procDir, "mountinfo")); err == nil {
		rb.Mounts = mounts
	}

	if soft, hard, ok := parseRLimitFSize(filepath.Join(procDir, "limits")); ok {
		rb.RLimitFSizeSoft = soft
		rb.RLimitFSizeHard = hard
	}

	if cgPath := readCgroupV2Path(filepath.Join(procDir, "cgroup")); cgPath != "" {
		rb.Cgroup = inspectCgroupV2(cgPath)
	}

	if envMap, err := parseProcEnviron(filepath.Join(procDir, "environ")); err == nil {
		rb.Env = envMap
	}

	return rb, nil
}

// ReadCgroupProcs reads the active PID list from /sys/fs/cgroup<cgroupPath>/cgroup.procs.
func ReadCgroupProcs(cgroupPath string) ([]int, error) {
	if strings.TrimSpace(cgroupPath) == "" {
		return nil, fmt.Errorf("empty cgroup path")
	}
	p := filepath.Join("/sys/fs/cgroup", cgroupPath, "cgroup.procs")
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, line := range strings.Fields(string(raw)) {
		if id, err := strconv.Atoi(line); err == nil && id > 0 {
			pids = append(pids, id)
		}
	}
	return pids, nil
}

func inspectNamespaces(nsDir string) (NamespaceSet, error) {
	var ns NamespaceSet
	entries := []struct {
		name string
		dst  *uint64
	}{
		{"mnt", &ns.Mnt},
		{"pid", &ns.PID},
		{"ipc", &ns.IPC},
		{"uts", &ns.UTS},
		{"net", &ns.Net},
		{"user", &ns.User},
		{"cgroup", &ns.Cgroup},
	}
	for _, e := range entries {
		link, err := os.Readlink(filepath.Join(nsDir, e.name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return NamespaceSet{}, fmt.Errorf("readlink %s/%s: %w", nsDir, e.name, err)
		}
		if ino, ok := parseNSInode(link); ok {
			*e.dst = ino
		}
	}
	return ns, nil
}

func parseNSInode(link string) (uint64, bool) {
	start := strings.IndexByte(link, '[')
	end := strings.IndexByte(link, ']')
	if start < 0 || end <= start+1 {
		return 0, false
	}
	v, err := strconv.ParseUint(link[start+1:end], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseProcStatus(path string, rb *ProcReadback) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Uid":
			if f := strings.Fields(v); len(f) > 0 {
				rb.UID, _ = strconv.Atoi(f[0])
			}
		case "Gid":
			if f := strings.Fields(v); len(f) > 0 {
				rb.GID, _ = strconv.Atoi(f[0])
			}
		case "CapEff":
			rb.CapEff, _ = strconv.ParseUint(v, 16, 64)
		case "CapPrm":
			rb.CapPrm, _ = strconv.ParseUint(v, 16, 64)
		case "CapBnd":
			rb.CapBnd, _ = strconv.ParseUint(v, 16, 64)
		case "CapAmb":
			rb.CapAmb, _ = strconv.ParseUint(v, 16, 64)
		case "NoNewPrivs":
			rb.NoNewPrivs, _ = strconv.Atoi(v)
		case "Seccomp":
			rb.SeccompMode, _ = strconv.Atoi(v)
		case "Seccomp_filters":
			rb.SeccompFilters, _ = strconv.Atoi(v)
		}
	}
	return nil
}

func parseMountInfo(path string) ([]MountEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []MountEntry
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		sep := -1
		for i, f := range fields {
			if f == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || sep+3 >= len(fields) {
			continue
		}
		mid, _ := strconv.Atoi(fields[0])
		pid, _ := strconv.Atoi(fields[1])
		var optFields []string
		if sep > 6 {
			optFields = append(optFields, fields[6:sep]...)
		}
		entry := MountEntry{
			MountID:        mid,
			ParentID:       pid,
			DeviceID:       fields[2],
			Root:           unescapeMountPath(fields[3]),
			MountPoint:     unescapeMountPath(fields[4]),
			MountOptions:   splitNonEmpty(fields[5], ","),
			OptionalFields: optFields,
			FSType:         fields[sep+1],
			MountSource:    unescapeMountPath(fields[sep+2]),
			SuperOptions:   splitNonEmpty(fields[sep+3], ","),
		}
		out = append(out, entry)
	}
	return out, nil
}

func unescapeMountPath(s string) string {
	r := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return r.Replace(s)
}

func splitNonEmpty(s, sep string) []string {
	var out []string
	for _, part := range strings.Split(s, sep) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseRLimitFSize(path string) (int64, int64, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return -1, -1, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "Max file size") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "Max file size"))
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			return -1, -1, false
		}
		soft := parseLimitField(fields[0])
		hard := parseLimitField(fields[1])
		return soft, hard, true
	}
	return -1, -1, false
}

func parseLimitField(s string) int64 {
	if s == "unlimited" {
		return -1
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return -1
	}
	return v
}

func inspectCgroupV2(cgPath string) CgroupReadback {
	cg := CgroupReadback{Path: cgPath}
	dir := filepath.Join("/sys/fs/cgroup", cgPath)
	if b, err := os.ReadFile(filepath.Join(dir, "pids.max")); err == nil {
		cg.PIDsMax = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(dir, "memory.max")); err == nil {
		cg.MemoryMax = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(dir, "cpu.max")); err == nil {
		cg.CPUMax = strings.TrimSpace(string(b))
	}
	if procs, err := ReadCgroupProcs(cgPath); err == nil {
		cg.Procs = procs
	}
	return cg
}

// ReadCgroupPIDsStats reads pids.current and pids.peak from a cgroup v2 directory.
// hasPeak is true ONLY when the kernel's pids.peak file itself is readable and numeric.
func ReadCgroupPIDsStats(cgPath string) (current int64, peak int64, hasPeak bool) {
	if strings.TrimSpace(cgPath) == "" {
		return 0, 0, false
	}
	dir := filepath.Join("/sys/fs/cgroup", cgPath)
	if b, err := os.ReadFile(filepath.Join(dir, "pids.current")); err == nil {
		if v, perr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); perr == nil {
			current = v
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "pids.peak")); err == nil {
		if v, perr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); perr == nil {
			peak = v
			hasPeak = true
		}
	}
	return current, peak, hasPeak
}

func parseProcEnviron(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	env := make(map[string]string)
	for _, entry := range strings.Split(string(raw), "\x00") {
		if entry == "" {
			continue
		}
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			env[k] = v
		}
	}
	return env, nil
}

// hostTmpfsDeviceIDs returns the major:minor superblock device IDs backing host
// tmpfs mounts visible in /proc/self/mountinfo so P1/P5/P8 read-back can reject
// bind mounts of existing host tmpfs instances (e.g. /run, /dev/shm, tmpfs /tmp).
func hostTmpfsDeviceIDs() map[string]bool {
	mounts, err := parseMountInfo("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	out := make(map[string]bool)
	for _, m := range mounts {
		if m.FSType == "tmpfs" && m.DeviceID != "" {
			out[m.DeviceID] = true
		}
	}
	return out
}

// hostRootDeviceID returns the major:minor device ID of the host's root mount "/".
func hostRootDeviceID() string {
	mounts, err := parseMountInfo("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	if root, ok := findRootMount(mounts); ok {
		return root.DeviceID
	}
	return ""
}
