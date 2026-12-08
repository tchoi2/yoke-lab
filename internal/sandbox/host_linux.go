//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

const (
	// SYS_landlock_create_ruleset is 444 on Linux amd64 and arm64 (asm-generic).
	sysLandlockCreateRuleset     = 444
	landlockCreateRulesetVersion = 1 << 0
)

// CollectHostFingerprint probes host kernel, distribution, namespace sysctls,
// LSMs, Landlock ABI, and cgroup v2 delegation state without requiring root.
func CollectHostFingerprint() HostFingerprint {
	fp := HostFingerprint{
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		KernelRelease: unameRelease(),
		Distro:        readOSReleasePrettyName(),
		LandlockABI:   detectLandlockABI(),
	}

	if v, ok := readIntFile("/proc/sys/kernel/unprivileged_userns_clone"); ok {
		fp.UnprivilegedUsernsClone = &v
	}
	if v, ok := readIntFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); ok {
		fp.AppArmorRestrictUnprivilegedUserns = &v
	}
	if v, ok := readInt64File("/proc/sys/user/max_user_namespaces"); ok {
		fp.MaxUserNamespaces = &v
	}
	if raw, err := os.ReadFile("/sys/kernel/security/lsm"); err == nil {
		for _, tok := range strings.Split(strings.TrimSpace(string(raw)), ",") {
			if t := strings.TrimSpace(tok); t != "" {
				fp.ActiveLSMs = append(fp.ActiveLSMs, t)
			}
		}
	}

	// Detect cgroup v2 unified hierarchy.
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		fp.CgroupV2 = true
	}
	if selfCG := readCgroupV2Path("/proc/self/cgroup"); selfCG != "" {
		fp.SelfCgroupPath = selfCG
	}

	if fp.CgroupV2 {
		uid := os.Getuid()
		userServicePath := fmt.Sprintf("/user.slice/user-%d.slice/user@%d.service", uid, uid)
		userServiceDir := filepath.Join("/sys/fs/cgroup", userServicePath)
		if info, err := os.Stat(userServiceDir); err == nil && info.IsDir() {
			fp.UserCgroupPath = userServicePath
			fp.UserCgroupControllers = readSpaceTokens(filepath.Join(userServiceDir, "cgroup.controllers"))
			fp.UserCgroupDelegated = readSpaceTokens(filepath.Join(userServiceDir, "cgroup.subtree_control"))
		} else if fp.SelfCgroupPath != "" {
			selfDir := filepath.Join("/sys/fs/cgroup", fp.SelfCgroupPath)
			fp.UserCgroupPath = fp.SelfCgroupPath
			fp.UserCgroupControllers = readSpaceTokens(filepath.Join(selfDir, "cgroup.controllers"))
			fp.UserCgroupDelegated = readSpaceTokens(filepath.Join(selfDir, "cgroup.subtree_control"))
		}
	}

	return fp
}

func unameRelease() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return ""
	}
	buf := make([]byte, 0, len(uts.Release))
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		buf = append(buf, byte(c))
	}
	return string(buf)
}

func readOSReleasePrettyName() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	var fallback string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"'")
		}
		if strings.HasPrefix(line, "NAME=") && fallback == "" {
			fallback = strings.Trim(strings.TrimPrefix(line, "NAME="), "\"'")
		}
	}
	return fallback
}

func detectLandlockABI() int {
	switch runtime.GOARCH {
	case "amd64", "arm64":
	default:
		return 0
	}
	r1, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0
	}
	return int(r1)
}

func readIntFile(path string) (int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, false
	}
	return v, true
}

func readInt64File(path string) (int64, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func readSpaceTokens(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	fields := strings.Fields(strings.TrimSpace(string(raw)))
	if len(fields) == 0 {
		return nil
	}
	return fields
}

func readCgroupV2Path(procCgroupFile string) string {
	raw, err := os.ReadFile(procCgroupFile)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "0::") {
			p := strings.TrimSpace(strings.TrimPrefix(line, "0::"))
			if p == "" {
				return "/"
			}
			return p
		}
	}
	return ""
}
