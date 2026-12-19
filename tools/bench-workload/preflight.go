package main

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultMaxLoadPerCPU is the strict default 1-minute loadavg / nproc ceiling (Section 6.5, Q5).
	DefaultMaxLoadPerCPU = 0.10

	// DefaultMaxPSIAvg10 is the strict default Linux PSI avg10 ceiling for cpu/io/memory (Section 6.5, Q5).
	DefaultMaxPSIAvg10 = 1.0
)

// PreflightConfig controls quiet-host preflight thresholds and overrides.
type PreflightConfig struct {
	MaxLoadPerCPU        float64
	MaxPSICPUAvg10       float64
	MaxPSIIOAvg10        float64
	MaxPSIMemAvg10       float64
	AllowDynamicGovernor bool
	BackoffBase          time.Duration
	MaxWait              time.Duration
}

// DefaultPreflightConfig returns the strict proposal defaults (Section 6.5, Q5).
func DefaultPreflightConfig() PreflightConfig {
	return PreflightConfig{
		MaxLoadPerCPU:  DefaultMaxLoadPerCPU,
		MaxPSICPUAvg10: DefaultMaxPSIAvg10,
		MaxPSIIOAvg10:  DefaultMaxPSIAvg10,
		MaxPSIMemAvg10: DefaultMaxPSIAvg10,
		BackoffBase:    2 * time.Second,
		MaxWait:        15 * time.Second,
	}
}

// HostMetricsSnapshot is the raw host telemetry collected by a HostProbe.
type HostMetricsSnapshot struct {
	Kernel        string
	CPUModel      string
	NProc         int
	MemBytes      int64
	LoadAvg1      float64
	PSICPUAvg10   float64
	PSIIOAvg10    float64
	PSIMemAvg10   float64
	PSIAvailable  bool
	Governor      string // e.g. "performance", "schedutil", "unavailable"
	GovernorKnown bool
}

// HostProbe reads host telemetry (real /proc and /sys on Linux, mockable in unit tests).
type HostProbe interface {
	Sample() (HostMetricsSnapshot, error)
}

// EvaluatePreflight applies the quiet-host thresholds to a HostMetricsSnapshot.
// Fails closed on invalid/unreadable metrics or any threshold violation.
func EvaluatePreflight(snap HostMetricsSnapshot, cfg PreflightConfig) HostInfo {
	if cfg.MaxLoadPerCPU <= 0 {
		cfg.MaxLoadPerCPU = DefaultMaxLoadPerCPU
	}
	if cfg.MaxPSICPUAvg10 <= 0 {
		cfg.MaxPSICPUAvg10 = DefaultMaxPSIAvg10
	}
	if cfg.MaxPSIIOAvg10 <= 0 {
		cfg.MaxPSIIOAvg10 = DefaultMaxPSIAvg10
	}
	if cfg.MaxPSIMemAvg10 <= 0 {
		cfg.MaxPSIMemAvg10 = DefaultMaxPSIAvg10
	}

	nproc := snap.NProc
	var loadPerCPU float64
	var reasons []string
	if nproc <= 0 {
		reasons = append(reasons, fmt.Sprintf("invalid cpu count nproc=%d", nproc))
	} else {
		loadPerCPU = roundTo(snap.LoadAvg1/float64(nproc), 4)
		if loadPerCPU >= cfg.MaxLoadPerCPU {
			reasons = append(reasons, fmt.Sprintf("loadavg1_per_cpu=%.4f >= threshold %.2f (load1=%.2f, nproc=%d)",
				loadPerCPU, cfg.MaxLoadPerCPU, snap.LoadAvg1, nproc))
		}
	}

	if !snap.PSIAvailable {
		reasons = append(reasons, "linux PSI (/proc/pressure/{cpu,io,memory}) unavailable; failing closed")
	} else {
		if snap.PSICPUAvg10 >= cfg.MaxPSICPUAvg10 {
			reasons = append(reasons, fmt.Sprintf("psi_cpu_avg10=%.2f >= threshold %.2f",
				snap.PSICPUAvg10, cfg.MaxPSICPUAvg10))
		}
		if snap.PSIIOAvg10 >= cfg.MaxPSIIOAvg10 {
			reasons = append(reasons, fmt.Sprintf("psi_io_avg10=%.2f >= threshold %.2f",
				snap.PSIIOAvg10, cfg.MaxPSIIOAvg10))
		}
		if snap.PSIMemAvg10 >= cfg.MaxPSIMemAvg10 {
			reasons = append(reasons, fmt.Sprintf("psi_mem_avg10=%.2f >= threshold %.2f",
				snap.PSIMemAvg10, cfg.MaxPSIMemAvg10))
		}
	}

	gov := strings.TrimSpace(snap.Governor)
	if gov == "" {
		gov = "unavailable"
	}
	if snap.GovernorKnown && !isFixedGovernor(gov) && !cfg.AllowDynamicGovernor {
		reasons = append(reasons, fmt.Sprintf("cpu scaling_governor=%q is not fixed (want performance/userspace; override with --allow-dynamic-governor)", gov))
	}

	pf := PreflightResult{
		LoadAvg1PerCPU: loadPerCPU,
		PSICPUAvg10:    roundTo(snap.PSICPUAvg10, 4),
		PSIIOAvg10:     roundTo(snap.PSIIOAvg10, 4),
		PSIMemAvg10:    roundTo(snap.PSIMemAvg10, 4),
		Governor:       gov,
		Passed:         len(reasons) == 0,
		Reasons:        reasons,
	}

	return HostInfo{
		Kernel:    snap.Kernel,
		CPUModel:  snap.CPUModel,
		NProc:     snap.NProc,
		MemBytes:  snap.MemBytes,
		Governor:  gov,
		Preflight: pf,
	}
}

func isFixedGovernor(g string) bool {
	switch strings.ToLower(strings.TrimSpace(g)) {
	case "performance", "userspace":
		return true
	default:
		return false
	}
}

// MaxSmokeConcurrency caps --concurrency in --smoke mode on a loaded host so
// smoke toggle checks cannot turn into a heavy load burst without --dedicated-host.
const MaxSmokeConcurrency = 4

// CheckExecutionMode enforces Section 6.5 item 3 fail-closed:
//   - Smoke mode (--smoke) allows at most a single smoke cell (1 repo, 1 repetition),
//     even when preflight does not pass.
//   - Matrix mode requires either a passing preflight or an explicit --dedicated-host flag;
//     otherwise it refuses fail-closed before running any cell.
func CheckExecutionMode(pf PreflightResult, isSmoke, dedicatedHost bool, repoCount, reps int) error {
	return CheckExecutionModeWithConcurrency(pf, isSmoke, dedicatedHost, repoCount, reps, 1)
}

// CheckExecutionModeWithConcurrency extends CheckExecutionMode to also bound
// concurrency in --smoke mode on loaded hosts while refusing heavy concurrency
// sweeps fail-closed unless preflight passes or --dedicated-host is set.
func CheckExecutionModeWithConcurrency(pf PreflightResult, isSmoke, dedicatedHost bool, repoCount, reps, concurrency int) error {
	if repoCount <= 0 {
		return fmt.Errorf("no corpus repos selected")
	}
	if reps <= 0 {
		return fmt.Errorf("reps must be >= 1, got %d", reps)
	}
	if concurrency <= 0 {
		return fmt.Errorf("concurrency must be >= 1, got %d", concurrency)
	}
	if isSmoke {
		if repoCount > 1 || reps > 1 {
			return fmt.Errorf("quiet-host rule: --smoke mode executes at most a single smoke cell (1 repo, 1 repetition); got repos=%d reps=%d",
				repoCount, reps)
		}
		if !pf.Passed && !dedicatedHost && concurrency > MaxSmokeConcurrency {
			return fmt.Errorf("quiet-host rule: --smoke mode on a loaded host caps --concurrency at %d (got %d); pass --dedicated-host on a reserved node",
				MaxSmokeConcurrency, concurrency)
		}
		return nil
	}
	if !pf.Passed && !dedicatedHost {
		return fmt.Errorf("quiet-host preflight FAILED (refusing matrix run fail-closed): %s. "+
			"Run on a quiet host, pass --dedicated-host if you have reserved the node, or pass --smoke to execute a single smoke cell",
			strings.Join(pf.Reasons, "; "))
	}
	return nil
}

// WaitForQuietHost implements Section 6.5 item 2 mid-run re-check with bounded backoff.
// Returns the latest HostInfo and nil if the host returns below thresholds within cfg.MaxWait;
// otherwise returns an error indicating the run must abort.
func WaitForQuietHost(ctx context.Context, probe HostProbe, cfg PreflightConfig) (HostInfo, error) {
	snap, err := probe.Sample()
	if err != nil {
		return HostInfo{}, fmt.Errorf("sample host preflight: %w", err)
	}
	info := EvaluatePreflight(snap, cfg)
	if info.Preflight.Passed {
		return info, nil
	}

	backoff := cfg.BackoffBase
	if backoff <= 0 {
		backoff = 2 * time.Second
	}
	maxWait := cfg.MaxWait
	if maxWait <= 0 {
		return info, fmt.Errorf("mid-run quiet-host preflight failed: %s", strings.Join(info.Preflight.Reasons, "; "))
	}

	deadline := time.Now().Add(maxWait)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return info, fmt.Errorf("mid-run quiet-host preflight remained overloaded after %s: %s",
				maxWait, strings.Join(info.Preflight.Reasons, "; "))
		}
		sleepDur := backoff
		if sleepDur > remaining {
			sleepDur = remaining
		}
		timer := time.NewTimer(sleepDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return info, ctx.Err()
		case <-timer.C:
		}
		backoff *= 2

		snap, err = probe.Sample()
		if err != nil {
			return info, fmt.Errorf("sample host preflight during backoff: %w", err)
		}
		info = EvaluatePreflight(snap, cfg)
		if info.Preflight.Passed {
			return info, nil
		}
	}
}

// ParseLoadAvg1 parses the 1-minute load average from /proc/loadavg content.
func ParseLoadAvg1(raw string) (float64, error) {
	fields := strings.Fields(raw)
	if len(fields) < 1 {
		return 0, fmt.Errorf("empty /proc/loadavg")
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, fmt.Errorf("invalid loadavg1 %q", fields[0])
	}
	return v, nil
}

// ParsePSIAvg10 parses the "some avg10=<val>" value from /proc/pressure/{cpu,io,memory}.
func ParsePSIAvg10(raw string) (float64, error) {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "some ") {
			continue
		}
		for _, tok := range strings.Fields(line)[1:] {
			if k, v, ok := strings.Cut(tok, "="); ok && k == "avg10" {
				f, err := strconv.ParseFloat(v, 64)
				if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
					return 0, fmt.Errorf("invalid PSI avg10 %q", v)
				}
				return f, nil
			}
		}
	}
	return 0, fmt.Errorf("missing 'some avg10=' entry in PSI output")
}

// ParseMemTotalBytes parses MemTotal (in bytes) from /proc/meminfo content.
func ParseMemTotalBytes(raw string) int64 {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil && kb > 0 {
				return kb * 1024
			}
		}
	}
	return 0
}

// ParseCPUModel parses the first "model name" line from /proc/cpuinfo content.
func ParseCPUModel(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "model name") {
			if _, v, ok := strings.Cut(line, ":"); ok {
				return strings.TrimSpace(v)
			}
		}
	}
	return "unknown"
}

func roundTo(v float64, decimals int) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	pow := math.Pow(10, float64(decimals))
	return math.Round(v*pow) / pow
}
