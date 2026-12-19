//go:build unix

package fakedriver

import (
	"os/exec"
	"syscall"
)

func setProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
	_ = cmd.Process.Kill()
}

func signalProcGroup(cmd *exec.Cmd, sigName string) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	sig := syscall.SIGTERM
	switch sigName {
	case "SIGKILL":
		sig = syscall.SIGKILL
	case "SIGINT":
		sig = syscall.SIGINT
	}
	pid := cmd.Process.Pid
	if pid > 0 {
		_ = syscall.Kill(-pid, sig)
	}
	if sig == syscall.SIGKILL {
		_ = cmd.Process.Kill()
	}
}

// signalPGID sends sig to every process in group pgid. It reports whether the
// group still had members (false once the group is gone).
func signalPGID(pgid int, sig syscall.Signal) bool {
	if pgid <= 1 {
		return false
	}
	err := syscall.Kill(-pgid, sig)
	return err == nil || err == syscall.EPERM
}

func stopPGID(pgid int) bool { return signalPGID(pgid, syscall.SIGSTOP) }
func contPGID(pgid int) bool { return signalPGID(pgid, syscall.SIGCONT) }
func killPGID(pgid int) bool { return signalPGID(pgid, syscall.SIGKILL) }

// pgidAlive reports whether group pgid still has at least one member.
func pgidAlive(pgid int) bool { return signalPGID(pgid, 0) }
