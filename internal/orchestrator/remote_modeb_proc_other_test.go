//go:build !unix

package orchestrator_test

import (
	"os"
	"time"
)

func killDetachedTestPID(pid int, _ string) {
	if pid <= 1 || pid == os.Getpid() || pid == os.Getppid() {
		return
	}
	if proc, err := os.FindProcess(pid); err == nil {
		_ = proc.Kill()
	}
}

func waitDetachedTestPIDGone(_ int, _ time.Duration) bool {
	return true
}
