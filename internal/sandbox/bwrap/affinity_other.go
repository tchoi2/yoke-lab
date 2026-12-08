//go:build !linux

package bwrap

import "os/exec"

func currentAffinityHex() string {
	return ""
}

func startCmdSingleCPU(cmd *exec.Cmd) error {
	return cmd.Start()
}
