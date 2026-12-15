//go:build !unix

package sandboxdriver

import "os/exec"

func configureSubprocessAttr(_ *exec.Cmd) {}

func isETXTBSY(_ error) bool { return false }

func killSubprocessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
