package bwrap

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

func newScopeUnitName() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("yoke-jail-%d-%d", os.Getpid(), time.Now().UnixNano())
	}
	return "yoke-jail-" + hex.EncodeToString(b[:])
}

// buildSystemdScopePrefix returns the `systemd-run --user --scope` prefix
// placing a jailed process in a dedicated transient cgroup v2 user scope with
// memory, tasks, and optional CPU quota enforcement.
func buildSystemdScopePrefix(unitName string, limits sandbox.ResourceLimits, host sandbox.HostFingerprint, applyLimits bool) []string {
	args := []string{
		"systemd-run", "--user", "--scope", "--quiet",
		"--unit=" + unitName,
		"--collect",
	}
	if applyLimits {
		if limits.MaxMemoryBytes > 0 {
			args = append(args, fmt.Sprintf("-pMemoryMax=%d", limits.MaxMemoryBytes))
			args = append(args, "-pMemorySwapMax=0")
		}
		if limits.MaxPIDs > 0 {
			args = append(args, fmt.Sprintf("-pTasksMax=%d", limits.MaxPIDs))
		}
		if limits.MaxCPUPercent > 0 && host.HasUserCgroupController("cpu") {
			args = append(args, fmt.Sprintf("-pCPUQuota=%d%%", limits.MaxCPUPercent))
		}
	}
	args = append(args, "--")
	return args
}
