package bwrap

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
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

// launcherEnvAllowlist is the ONLY set of daemon variables the systemd-run / bwrap
// launcher process inherits: PATH to resolve helpers, and the two variables
// `systemd-run --user` needs to find the user manager's bus. The launcher (and the
// in-jail init that stays PID 1 of the jail) therefore never holds daemon secrets
// in /proc/<pid>/environ. The target's own environment is delivered separately
// (bwrap --clearenv plus LaunchSpec.Env), not through this variable set.
var launcherEnvAllowlist = []string{"PATH", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"}

// minimalLauncherEnv filters hostEnv (normally os.Environ()) down to
// launcherEnvAllowlist, in allowlist order. It never returns an unset-nil slice, so
// assigning it to exec.Cmd.Env can not fall back to inheriting the daemon env.
func minimalLauncherEnv(hostEnv []string) []string {
	out := make([]string, 0, len(launcherEnvAllowlist))
	for _, name := range launcherEnvAllowlist {
		val, found := "", false
		for _, kv := range hostEnv {
			if k, v, ok := strings.Cut(kv, "="); ok && k == name {
				val, found = v, true
			}
		}
		if found {
			out = append(out, name+"="+val)
		}
	}
	return out
}
