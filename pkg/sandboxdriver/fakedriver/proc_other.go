//go:build !unix

package fakedriver

import "os/exec"

func setProcGroup(_ *exec.Cmd) {}

func killProcGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}

func signalProcGroup(cmd *exec.Cmd, _ string) {
	killProcGroup(cmd)
}

func stopPGID(_ int) bool  { return false }
func contPGID(_ int) bool  { return false }
func killPGID(_ int) bool  { return false }
func pgidAlive(_ int) bool { return false }
