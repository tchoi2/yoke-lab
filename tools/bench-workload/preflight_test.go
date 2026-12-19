package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseHostProcMetrics(t *testing.T) {
	load1, err := ParseLoadAvg1("12.34 10.22 9.11 2/450 9999\n")
	if err != nil || load1 != 12.34 {
		t.Fatalf("ParseLoadAvg1 = (%v, %v), want (12.34, nil)", load1, err)
	}
	if _, err := ParseLoadAvg1(""); err == nil {
		t.Fatalf("expected error on empty loadavg")
	}
	if _, err := ParseLoadAvg1("-1.5 0 0"); err == nil {
		t.Fatalf("expected error on negative loadavg")
	}

	psi := "some avg10=0.42 avg60=0.11 avg300=0.05 total=12345\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
	avg10, err := ParsePSIAvg10(psi)
	if err != nil || avg10 != 0.42 {
		t.Fatalf("ParsePSIAvg10 = (%v, %v), want (0.42, nil)", avg10, err)
	}
	if _, err := ParsePSIAvg10("full avg10=0.10\n"); err == nil {
		t.Fatalf("expected error when 'some' line missing")
	}

	mem := ParseMemTotalBytes("MemTotal:       16384000 kB\nMemFree: 1000 kB\n")
	if mem != 16384000*1024 {
		t.Fatalf("ParseMemTotalBytes = %d, want %d", mem, 16384000*1024)
	}

	cpu := ParseCPUModel("processor\t: 0\nmodel name\t: AMD EPYC 9654\n")
	if cpu != "AMD EPYC 9654" {
		t.Fatalf("ParseCPUModel = %q, want AMD EPYC 9654", cpu)
	}
}

func TestEvaluatePreflightFailClosed(t *testing.T) {
	quiet := HostMetricsSnapshot{
		Kernel:        "6.8.0",
		CPUModel:      "Test CPU",
		NProc:         16,
		MemBytes:      32 << 30,
		LoadAvg1:      0.80, // 0.05 per CPU < 0.10
		PSICPUAvg10:   0.10,
		PSIIOAvg10:    0.05,
		PSIMemAvg10:   0.00,
		PSIAvailable:  true,
		Governor:      "performance",
		GovernorKnown: true,
	}
	cfg := DefaultPreflightConfig()
	hi := EvaluatePreflight(quiet, cfg)
	if !hi.Preflight.Passed {
		t.Fatalf("expected quiet host to pass preflight, got reasons=%v", hi.Preflight.Reasons)
	}

	// High load fails closed.
	loaded := quiet
	loaded.LoadAvg1 = 4.0 // 0.25 per CPU >= 0.10
	if res := EvaluatePreflight(loaded, cfg); res.Preflight.Passed {
		t.Fatalf("expected loaded host to fail preflight")
	}

	// High PSI fails closed.
	highPSI := quiet
	highPSI.PSICPUAvg10 = 1.5
	if res := EvaluatePreflight(highPSI, cfg); res.Preflight.Passed {
		t.Fatalf("expected high PSI CPU to fail preflight")
	}

	// Missing PSI fails closed.
	noPSI := quiet
	noPSI.PSIAvailable = false
	if res := EvaluatePreflight(noPSI, cfg); res.Preflight.Passed {
		t.Fatalf("expected unavailable PSI to fail closed")
	}

	// Dynamic governor fails closed unless AllowDynamicGovernor is set.
	dynGov := quiet
	dynGov.Governor = "schedutil"
	if res := EvaluatePreflight(dynGov, cfg); res.Preflight.Passed {
		t.Fatalf("expected dynamic governor to fail without override")
	}
	cfgAllow := cfg
	cfgAllow.AllowDynamicGovernor = true
	if res := EvaluatePreflight(dynGov, cfgAllow); !res.Preflight.Passed {
		t.Fatalf("expected dynamic governor override to pass, reasons=%v", res.Preflight.Reasons)
	}

	// Unavailable governor (e.g. virtualized/containerized host) is reported without failing.
	unavailGov := quiet
	unavailGov.Governor = "unavailable"
	unavailGov.GovernorKnown = false
	if res := EvaluatePreflight(unavailGov, cfg); !res.Preflight.Passed {
		t.Fatalf("expected unavailable governor to pass when other metrics are quiet, reasons=%v", res.Preflight.Reasons)
	}
}

func TestCheckExecutionModeFailClosed(t *testing.T) {
	failedPF := PreflightResult{
		LoadAvg1PerCPU: 2.5,
		PSICPUAvg10:    30.0,
		Passed:         false,
		Reasons:        []string{"loadavg1_per_cpu=2.5000 >= threshold 0.10"},
	}
	passedPF := PreflightResult{Passed: true}

	// Matrix run on loaded host without --dedicated-host MUST fail closed.
	err := CheckExecutionMode(failedPF, false, false, 2, 5)
	if err == nil || !strings.Contains(err.Error(), "refusing matrix run fail-closed") {
		t.Fatalf("expected fail-closed matrix refusal, got: %v", err)
	}

	// Smoke run (1 repo x 1 rep) on loaded host MUST be allowed.
	if err := CheckExecutionMode(failedPF, true, false, 1, 1); err != nil {
		t.Fatalf("expected single smoke cell to be allowed on loaded host, got: %v", err)
	}

	// Smoke run with >1 repo or >1 rep MUST be refused.
	if err := CheckExecutionMode(failedPF, true, false, 2, 1); err == nil {
		t.Fatalf("expected smoke mode with 2 repos to be rejected")
	}
	if err := CheckExecutionMode(failedPF, true, false, 1, 3); err == nil {
		t.Fatalf("expected smoke mode with 3 reps to be rejected")
	}

	// Matrix run on loaded host WITH --dedicated-host is explicitly authorized.
	if err := CheckExecutionMode(failedPF, false, true, 2, 5); err != nil {
		t.Fatalf("expected --dedicated-host to authorize matrix run, got: %v", err)
	}

	// Matrix run on quiet host passes without --dedicated-host.
	if err := CheckExecutionMode(passedPF, false, false, 2, 5); err != nil {
		t.Fatalf("expected quiet host to authorize matrix run, got: %v", err)
	}
}

type mockHostProbe struct {
	calls atomic.Int32
	snaps []HostMetricsSnapshot
}

func (m *mockHostProbe) Sample() (HostMetricsSnapshot, error) {
	idx := int(m.calls.Add(1)) - 1
	if idx >= len(m.snaps) {
		idx = len(m.snaps) - 1
	}
	return m.snaps[idx], nil
}

func TestWaitForQuietHostBackoffAndAbort(t *testing.T) {
	busy := HostMetricsSnapshot{
		NProc: 8, LoadAvg1: 4.0, PSIAvailable: true, PSICPUAvg10: 5.0, Governor: "unavailable",
	}
	quiet := HostMetricsSnapshot{
		NProc: 8, LoadAvg1: 0.2, PSIAvailable: true, PSICPUAvg10: 0.1, Governor: "unavailable",
	}

	cfg := DefaultPreflightConfig()
	cfg.BackoffBase = 5 * time.Millisecond
	cfg.MaxWait = 80 * time.Millisecond

	// Recovers on second sample.
	recoverProbe := &mockHostProbe{snaps: []HostMetricsSnapshot{busy, quiet}}
	hi, err := WaitForQuietHost(context.Background(), recoverProbe, cfg)
	if err != nil {
		t.Fatalf("expected WaitForQuietHost to recover, got err=%v", err)
	}
	if !hi.Preflight.Passed {
		t.Fatalf("expected passed preflight after recovery")
	}

	// Stays overloaded -> aborts after MaxWait.
	stuckProbe := &mockHostProbe{snaps: []HostMetricsSnapshot{busy}}
	if _, err := WaitForQuietHost(context.Background(), stuckProbe, cfg); err == nil {
		t.Fatalf("expected abort error when host remains overloaded")
	}
}

func TestLinuxHostProbeWithSyntheticProcfs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only synthetic /proc test")
	}
	root := t.TempDir()
	procDir := filepath.Join(root, "proc")
	sysDir := filepath.Join(root, "sys")
	for _, d := range []string{
		filepath.Join(procDir, "sys", "kernel"),
		filepath.Join(procDir, "pressure"),
		filepath.Join(sysDir, "devices", "system", "cpu", "cpu0", "cpufreq"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(procDir, "sys", "kernel", "osrelease"), "6.8.0-bench\n")
	write(filepath.Join(procDir, "cpuinfo"), "model name\t: Synthetic Xeon\n")
	write(filepath.Join(procDir, "meminfo"), "MemTotal:       8388608 kB\n")
	write(filepath.Join(procDir, "loadavg"), "0.40 0.30 0.20 1/100 42\n")
	write(filepath.Join(procDir, "pressure", "cpu"), "some avg10=0.10 avg60=0.05 avg300=0.01 total=10\n")
	write(filepath.Join(procDir, "pressure", "io"), "some avg10=0.02 avg60=0.01 avg300=0.00 total=1\n")
	write(filepath.Join(procDir, "pressure", "memory"), "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
	write(filepath.Join(sysDir, "devices", "system", "cpu", "cpu0", "cpufreq", "scaling_governor"), "performance\n")

	probe := &linuxHostProbe{
		procRoot: procDir,
		sysRoot:  sysDir,
		nprocFn:  func() int { return 8 },
	}
	snap, err := probe.Sample()
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	hi := EvaluatePreflight(snap, DefaultPreflightConfig())
	if !hi.Preflight.Passed {
		t.Fatalf("expected synthetic quiet procfs to pass, reasons=%v", hi.Preflight.Reasons)
	}
	if hi.Kernel != "6.8.0-bench" || hi.CPUModel != "Synthetic Xeon" || hi.MemBytes != 8388608*1024 {
		t.Fatalf("unexpected HostInfo: %+v", hi)
	}
}
