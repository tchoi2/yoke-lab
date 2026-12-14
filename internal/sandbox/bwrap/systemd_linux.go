//go:build linux

package bwrap

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

// stopSystemdScope atomically drains a transient systemd user scope via cgroup.kill
// (when available), stops and resets the scope unit, and sweeps any straggler PIDs
// reported in cgroup.procs up to 2 seconds until empty.
func stopSystemdScope(unitName, cgPath string) error {
	unitName = strings.TrimSpace(unitName)
	if unitName == "" {
		return nil
	}
	scopeUnit := unitName + ".scope"
	safeCG := strings.TrimSpace(cgPath) != "" && strings.Contains(cgPath, scopeUnit)

	// 1. Fast atomic kernel kill for all tasks in the transient scope (Linux >= 5.14).
	if safeCG {
		killFile := filepath.Join("/sys/fs/cgroup", cgPath, "cgroup.kill")
		_ = os.WriteFile(killFile, []byte("1"), 0o200)
	}

	// 2. Stop and reset the transient systemd user scope with a bounded timeout.
	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = exec.CommandContext(stopCtx, "systemctl", "--user", "stop", scopeUnit).Run()
	_ = exec.CommandContext(stopCtx, "systemctl", "--user", "reset-failed", scopeUnit).Run()

	// 3. Sweep any straggler PIDs in cgroup.procs until empty (up to 2s).
	if safeCG {
		selfPID := os.Getpid()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			procs, err := sandbox.ReadCgroupProcs(cgPath)
			if err != nil || len(procs) == 0 {
				return nil
			}
			for _, pid := range procs {
				if pid > 0 && pid != selfPID {
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	return nil
}
