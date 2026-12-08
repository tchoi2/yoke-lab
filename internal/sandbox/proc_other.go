//go:build !linux

package sandbox

import (
	"errors"
	"fmt"
)

var errProcUnsupported = errors.New("/proc inspection is only supported on Linux")

// InspectSelfNS is unavailable on non-Linux systems.
func InspectSelfNS() (NamespaceSet, error) {
	return NamespaceSet{}, errProcUnsupported
}

// InspectPID is unavailable on non-Linux systems.
func InspectPID(pid int) (ProcReadback, error) {
	return ProcReadback{PID: pid}, fmt.Errorf("inspect pid %d: %w", pid, errProcUnsupported)
}

// ReadCgroupProcs is unavailable on non-Linux systems.
func ReadCgroupProcs(cgroupPath string) ([]int, error) {
	return nil, errProcUnsupported
}
