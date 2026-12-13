//go:build !linux

package orchestrator

import (
	"errors"
	"syscall"
)

// ReadProcStartTime is a no-op on non-Linux platforms where /proc/<pid>/stat is absent.
func ReadProcStartTime(_ int) (uint64, error) {
	return 0, nil
}

// CurrentPIDNamespace returns "" on non-Linux platforms without Linux PID namespaces.
func CurrentPIDNamespace() string {
	return ""
}

func defaultHoldProcAlive(pid int, _ uint64) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func defaultClaudeSessionProcAlive(_ string) bool {
	return false
}
