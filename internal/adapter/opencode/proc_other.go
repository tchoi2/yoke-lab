//go:build !linux

package opencode

import (
	"errors"
	"os/exec"
	"syscall"
)

func configureCmdProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func isSameOrDescendantPID(pid, rootPID int) bool {
	return pid > 0 && rootPID > 0 && pid == rootPID
}

// verifyLoopbackSocketOwner is a Linux-only /proc/net/tcp + /proc/<pid>/fd
// kernel socket-inode check. On non-Linux hosts we rely on fail-closed
// GET /api/info PID verification.
func verifyLoopbackSocketOwner(_ int, _ int) error {
	return nil
}

func signalProcessGroup(pid int, sig syscall.Signal) error {
	if pid <= 0 {
		return nil
	}
	if err := syscall.Kill(-pid, sig); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			if err2 := syscall.Kill(pid, sig); err2 != nil && !errors.Is(err2, syscall.ESRCH) {
				return err2
			}
			return nil
		}
		return err
	}
	return nil
}
