//go:build !unix

package fakedriver

import "os/exec"

func setProcGroup(_ *exec.Cmd) {}

func isETXTBSY(_ error) bool { return false }

func killProcGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}

func signalProcGroup(cmd *exec.Cmd, _ string) {
	killProcGroup(cmd)
}
