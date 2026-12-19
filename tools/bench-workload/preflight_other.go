//go:build !linux

package main

import (
	"runtime"
)

type otherHostProbe struct{}

// NewDefaultHostProbe returns a fail-closed host probe on non-Linux systems.
func NewDefaultHostProbe() HostProbe {
	return &otherHostProbe{}
}

func (p *otherHostProbe) Sample() (HostMetricsSnapshot, error) {
	return HostMetricsSnapshot{
		Kernel:       runtime.GOOS,
		CPUModel:     runtime.GOARCH,
		NProc:        runtime.NumCPU(),
		PSIAvailable: false,
		Governor:     "unavailable",
	}, nil
}
