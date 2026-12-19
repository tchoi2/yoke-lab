//go:build linux

package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

type linuxHostProbe struct {
	procRoot string
	sysRoot  string
	nprocFn  func() int
}

// NewDefaultHostProbe returns the Linux /proc and /sys quiet-host probe.
func NewDefaultHostProbe() HostProbe {
	return &linuxHostProbe{
		procRoot: "/proc",
		sysRoot:  "/sys",
		nprocFn:  runtime.NumCPU,
	}
}

func (p *linuxHostProbe) Sample() (HostMetricsSnapshot, error) {
	nproc := runtime.NumCPU()
	if p.nprocFn != nil {
		nproc = p.nprocFn()
	}
	snap := HostMetricsSnapshot{
		NProc:    nproc,
		Kernel:   "linux",
		CPUModel: "unknown",
		Governor: "unavailable",
	}

	if raw, err := os.ReadFile(p.procRoot + "/sys/kernel/osrelease"); err == nil {
		snap.Kernel = strings.TrimSpace(string(raw))
	}
	if raw, err := os.ReadFile(p.procRoot + "/cpuinfo"); err == nil {
		snap.CPUModel = ParseCPUModel(string(raw))
	}
	if raw, err := os.ReadFile(p.procRoot + "/meminfo"); err == nil {
		snap.MemBytes = ParseMemTotalBytes(string(raw))
	}

	loadRaw, err := os.ReadFile(p.procRoot + "/loadavg")
	if err != nil {
		return snap, fmt.Errorf("read %s/loadavg: %w", p.procRoot, err)
	}
	load1, err := ParseLoadAvg1(string(loadRaw))
	if err != nil {
		return snap, err
	}
	snap.LoadAvg1 = load1

	cpuRaw, cpuErr := os.ReadFile(p.procRoot + "/pressure/cpu")
	ioRaw, ioErr := os.ReadFile(p.procRoot + "/pressure/io")
	memRaw, memErr := os.ReadFile(p.procRoot + "/pressure/memory")
	if cpuErr == nil && ioErr == nil && memErr == nil {
		cAvg, cPErr := ParsePSIAvg10(string(cpuRaw))
		iAvg, iPErr := ParsePSIAvg10(string(ioRaw))
		mAvg, mPErr := ParsePSIAvg10(string(memRaw))
		if cPErr == nil && iPErr == nil && mPErr == nil {
			snap.PSICPUAvg10 = cAvg
			snap.PSIIOAvg10 = iAvg
			snap.PSIMemAvg10 = mAvg
			snap.PSIAvailable = true
		}
	}

	if raw, err := os.ReadFile(p.sysRoot + "/devices/system/cpu/cpu0/cpufreq/scaling_governor"); err == nil {
		if g := strings.TrimSpace(string(raw)); g != "" {
			snap.Governor = g
			snap.GovernorKnown = true
		}
	}

	return snap, nil
}
