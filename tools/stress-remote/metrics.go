package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// HardMaxConcurrency caps tier concurrency strictly at 25 agents.
	HardMaxConcurrency = 25

	// DefaultMaxErrorRate aborts a tier immediately when error rate exceeds 10%.
	DefaultMaxErrorRate = 0.10

	// Leak detection thresholds after retiring all N agents and closing client streams.
	leakThresholdFDs        = 8
	leakThresholdGoroutines = 12
	leakThresholdRSSKB      = 64 * 1024 // 64 MiB
)

// LatencySummary reports p50, p95, and max durations in milliseconds.
type LatencySummary struct {
	Count int     `json:"count"`
	P50MS float64 `json:"p50_ms"`
	P95MS float64 `json:"p95_ms"`
	MaxMS float64 `json:"max_ms"`
}

// ByteSummary reports p50, p95, max, and total byte counts (e.g. snapshot bytes per turn).
type ByteSummary struct {
	Count      int     `json:"count"`
	P50Bytes   float64 `json:"p50_bytes"`
	P95Bytes   float64 `json:"p95_bytes"`
	MaxBytes   float64 `json:"max_bytes"`
	TotalBytes int64   `json:"total_bytes"`
}

func summarizeBytes(samples []int64) ByteSummary {
	if len(samples) == 0 {
		return ByteSummary{}
	}
	vals := make([]float64, len(samples))
	var total int64
	for i, b := range samples {
		if b < 0 {
			b = 0
		}
		vals[i] = float64(b)
		total += b
	}
	sort.Float64s(vals)
	return ByteSummary{
		Count:      len(vals),
		P50Bytes:   percentileSorted(vals, 0.50),
		P95Bytes:   percentileSorted(vals, 0.95),
		MaxBytes:   vals[len(vals)-1],
		TotalBytes: total,
	}
}

func summarizeLatencies(samples []time.Duration) LatencySummary {
	if len(samples) == 0 {
		return LatencySummary{}
	}
	ms := make([]float64, len(samples))
	for i, d := range samples {
		v := float64(d) / float64(time.Millisecond)
		if v < 0 {
			v = 0
		}
		ms[i] = v
	}
	sort.Float64s(ms)
	return LatencySummary{
		Count: len(ms),
		P50MS: percentileSorted(ms, 0.50),
		P95MS: percentileSorted(ms, 0.95),
		MaxMS: ms[len(ms)-1],
	}
}

func percentileSorted(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if q <= 0 {
		return sorted[0]
	}
	if q >= 1 {
		return sorted[len(sorted)-1]
	}
	idx := int(math.Ceil(q*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// DaemonTelemetry captures a point-in-time snapshot of isolated daemon resource usage.
type DaemonTelemetry struct {
	Label           string    `json:"label"`
	Timestamp       time.Time `json:"timestamp"`
	DaemonPID       int       `json:"daemon_pid"`
	DriverPID       int       `json:"driver_pid,omitempty"`
	RSSKB           int64     `json:"rss_kb"`
	Goroutines      int       `json:"goroutines"`
	OpenFDs         int       `json:"open_fds"`
	ActiveSandboxes int       `json:"active_sandboxes"`
	ReapPending     int       `json:"reap_pending"`
	ProcSampleOK    bool      `json:"proc_sample_ok"`
}

// LeakAssessment compares before-tier and after-tier daemon telemetry.
type LeakAssessment struct {
	RSSDeltaKB         int64    `json:"rss_delta_kb"`
	GoroutineDelta     int      `json:"goroutine_delta"`
	OpenFDDelta        int      `json:"open_fd_delta"`
	FinalSandboxes     int      `json:"final_sandboxes"`
	FinalReapPending   int      `json:"final_reap_pending"`
	SuspectedLeakFlags []string `json:"suspected_leak_flags,omitempty"`
}

func assessLeaks(before, after DaemonTelemetry) LeakAssessment {
	out := LeakAssessment{
		RSSDeltaKB:       after.RSSKB - before.RSSKB,
		GoroutineDelta:   after.Goroutines - before.Goroutines,
		OpenFDDelta:      after.OpenFDs - before.OpenFDs,
		FinalSandboxes:   after.ActiveSandboxes,
		FinalReapPending: after.ReapPending,
	}
	if after.ActiveSandboxes != 0 {
		out.SuspectedLeakFlags = append(out.SuspectedLeakFlags,
			fmt.Sprintf("sandbox_leak: final_active_sandboxes=%d (want 0)", after.ActiveSandboxes))
	}
	if after.ReapPending != 0 {
		out.SuspectedLeakFlags = append(out.SuspectedLeakFlags,
			fmt.Sprintf("reap_pending_leak: final_reap_pending=%d (want 0)", after.ReapPending))
	}
	if before.Goroutines > 0 && after.Goroutines > 0 && out.GoroutineDelta > leakThresholdGoroutines {
		out.SuspectedLeakFlags = append(out.SuspectedLeakFlags,
			fmt.Sprintf("goroutine_leak: delta=+%d (before=%d after=%d threshold=%d)",
				out.GoroutineDelta, before.Goroutines, after.Goroutines, leakThresholdGoroutines))
	}
	if before.ProcSampleOK && after.ProcSampleOK {
		if out.OpenFDDelta > leakThresholdFDs {
			out.SuspectedLeakFlags = append(out.SuspectedLeakFlags,
				fmt.Sprintf("fd_leak: delta=+%d (before=%d after=%d threshold=%d)",
					out.OpenFDDelta, before.OpenFDs, after.OpenFDs, leakThresholdFDs))
		}
		if out.RSSDeltaKB > leakThresholdRSSKB {
			out.SuspectedLeakFlags = append(out.SuspectedLeakFlags,
				fmt.Sprintf("rss_growth: delta=+%d KiB (before=%d after=%d threshold=%d KiB)",
					out.RSSDeltaKB, before.RSSKB, after.RSSKB, leakThresholdRSSKB))
		}
	}
	return out
}

// ScenarioResult records the outcome and evidence for a single scenario inside a tier.
type ScenarioResult struct {
	Number      int            `json:"number"`
	Name        string         `json:"name"`
	Status      string         `json:"status"` // "passed" | "failed" | "aborted" | "skipped"
	DurationMS  float64        `json:"duration_ms"`
	Operations  int            `json:"operations"`
	Errors      int            `json:"errors"`
	ErrorByKind map[string]int `json:"error_by_kind,omitempty"`
	Notes       []string       `json:"notes,omitempty"`
	Evidence    []string       `json:"evidence,omitempty"`
}

// TierReport holds the complete metrics, scenario outcomes, and leak assessment for one tier.
type TierReport struct {
	TierName           string            `json:"tier_name"`
	Concurrency        int               `json:"concurrency"`
	Mode               string            `json:"mode"` // "replay" | "realism"
	StartedAt          time.Time         `json:"started_at"`
	FinishedAt         time.Time         `json:"finished_at"`
	DurationMS         float64           `json:"duration_ms"`
	Status             string            `json:"status"` // "passed" | "aborted" | "failed" | "auth_stopped"
	AbortReason        string            `json:"abort_reason,omitempty"`
	TotalOperations    int               `json:"total_operations"`
	TotalErrors        int               `json:"total_errors"`
	ErrorRate          float64           `json:"error_rate"`
	ErrorByKind        map[string]int    `json:"error_by_kind"`
	SpawnToReady       LatencySummary    `json:"spawn_to_ready"`
	TurnLatency        LatencySummary    `json:"turn_latency"`
	SnapshotLatency    LatencySummary    `json:"snapshot_latency"`
	SnapshotBytes      ByteSummary       `json:"snapshot_bytes"`
	WakeLatency        LatencySummary    `json:"wake_latency"`
	RehydrateLatency   LatencySummary    `json:"rehydrate_latency"`
	PeakActiveSandbox  int               `json:"peak_active_sandboxes"`
	FinalActiveSandbox int               `json:"final_active_sandboxes"`
	PeakRSSKB          int64             `json:"peak_rss_kb"`
	PeakGoroutines     int               `json:"peak_goroutines"`
	PeakOpenFDs        int               `json:"peak_open_fds"`
	BeforeTelemetry    DaemonTelemetry   `json:"before_telemetry"`
	AfterTelemetry     DaemonTelemetry   `json:"after_telemetry"`
	Timeline           []DaemonTelemetry `json:"timeline,omitempty"`
	Leaks              LeakAssessment    `json:"leaks"`
	Scenarios          []ScenarioResult  `json:"scenarios"`
	PostTierCheckOK    *bool             `json:"post_tier_check_ok,omitempty"`
	PostTierCheckOut   string            `json:"post_tier_check_output,omitempty"`
}

// FullReport aggregates all tiers executed in a stress run.
type FullReport struct {
	RunID      string       `json:"run_id"`
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt time.Time    `json:"finished_at"`
	DriverName string       `json:"driver_name"`
	Tiers      []TierReport `json:"tiers"`
	Findings   []string     `json:"findings,omitempty"`
}

// tierMetrics accumulates thread-safe latencies, errors, and resource peaks within a tier.
type tierMetrics struct {
	mu                   sync.Mutex
	maxErrorRate         float64
	ops                  int
	errs                 int
	errByKind            map[string]int
	spawnSamples         []time.Duration
	turnSamples          []time.Duration
	snapshotSamples      []time.Duration
	snapshotBytesSamples []int64
	wakeSamples          []time.Duration
	rehydrateSamples     []time.Duration
	peakSandboxes        int
	peakRSSKB            int64
	peakGoroutines       int
	peakOpenFDs          int
	authStopped          bool
	authStopReason       string
}

func newTierMetrics(maxErrorRate float64) *tierMetrics {
	if maxErrorRate <= 0 {
		maxErrorRate = DefaultMaxErrorRate
	}
	return &tierMetrics{
		maxErrorRate: maxErrorRate,
		errByKind:    make(map[string]int),
	}
}

func (m *tierMetrics) recordOp() {
	m.mu.Lock()
	m.ops++
	m.mu.Unlock()
}

func (m *tierMetrics) recordError(kind string) {
	if strings.TrimSpace(kind) == "" {
		kind = "other"
	}
	m.mu.Lock()
	m.errs++
	m.errByKind[kind]++
	m.mu.Unlock()
}

func (m *tierMetrics) markAuthStopped(reason string) {
	m.mu.Lock()
	m.authStopped = true
	if m.authStopReason == "" {
		m.authStopReason = reason
	}
	m.mu.Unlock()
}

func (m *tierMetrics) isAuthStopped() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.authStopped, m.authStopReason
}

func (m *tierMetrics) recordSpawn(d time.Duration) {
	m.mu.Lock()
	m.spawnSamples = append(m.spawnSamples, d)
	m.mu.Unlock()
}

func (m *tierMetrics) recordTurn(d time.Duration) {
	m.mu.Lock()
	m.turnSamples = append(m.turnSamples, d)
	m.mu.Unlock()
}

func (m *tierMetrics) recordSnapshot(d time.Duration) {
	m.mu.Lock()
	m.snapshotSamples = append(m.snapshotSamples, d)
	m.mu.Unlock()
}

func (m *tierMetrics) recordSnapshotBytes(n int64) {
	if n < 0 {
		n = 0
	}
	m.mu.Lock()
	m.snapshotBytesSamples = append(m.snapshotBytesSamples, n)
	m.mu.Unlock()
}

func (m *tierMetrics) recordWake(d time.Duration) {
	m.mu.Lock()
	m.wakeSamples = append(m.wakeSamples, d)
	m.mu.Unlock()
}

func (m *tierMetrics) recordRehydrate(d time.Duration) {
	m.mu.Lock()
	m.rehydrateSamples = append(m.rehydrateSamples, d)
	m.mu.Unlock()
}

func (m *tierMetrics) observeSample(s DaemonTelemetry) {
	m.mu.Lock()
	if s.ActiveSandboxes > m.peakSandboxes {
		m.peakSandboxes = s.ActiveSandboxes
	}
	if s.RSSKB > m.peakRSSKB {
		m.peakRSSKB = s.RSSKB
	}
	if s.Goroutines > m.peakGoroutines {
		m.peakGoroutines = s.Goroutines
	}
	if s.OpenFDs > m.peakOpenFDs {
		m.peakOpenFDs = s.OpenFDs
	}
	m.mu.Unlock()
}

// shouldAbort checks whether the tier exceeded the allowed error rate (> 10% by default).
// Uses a minimum denominator of max(ops, minDenominator) so a single early error in a
// large tier does not falsely divide by 1, while still aborting promptly once errors
// exceed maxErrorRate of the tier's expected operations (or current ops once ops >= minDenominator).
func (m *tierMetrics) shouldAbort(minDenominator int) (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.authStopped {
		return true, "stopped immediately on 401/403 auth failure: " + m.authStopReason
	}
	denom := m.ops
	if denom < minDenominator {
		denom = minDenominator
	}
	if denom <= 0 {
		return false, ""
	}
	rate := float64(m.errs) / float64(denom)
	if rate > m.maxErrorRate {
		return true, fmt.Sprintf("error rate %.1f%% (%d/%d) exceeded limit %.1f%%",
			rate*100, m.errs, denom, m.maxErrorRate*100)
	}
	return false, ""
}

func (m *tierMetrics) snapshotErrorRate() (ops int, errs int, rate float64, byKind map[string]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ops = m.ops
	errs = m.errs
	if ops > 0 {
		rate = float64(errs) / float64(ops)
	}
	byKind = make(map[string]int, len(m.errByKind))
	for k, v := range m.errByKind {
		byKind[k] = v
	}
	return ops, errs, rate, byKind
}

func classifyErrorKind(err error) string {
	if err == nil {
		return ""
	}
	return classifyErrorMessage(err.Error())
}

func classifyErrorMessage(msg string) string {
	lower := strings.ToLower(msg)
	switch {
	case isAuthFailureMessage(lower):
		return "auth_401_403"
	case strings.Contains(lower, "driver_lost") || strings.Contains(lower, "driver unavailable") || strings.Contains(lower, "broken pipe"):
		return "driver_lost"
	case strings.Contains(lower, "snapshot"):
		return "snapshot_failed"
	case strings.Contains(lower, "deadline exceeded") || strings.Contains(lower, "timeout"):
		return "timeout"
	case strings.Contains(lower, "launch_failed"):
		return "launch_failed"
	case strings.Contains(lower, "continuity") || strings.Contains(lower, "history"):
		return "continuity_mismatch"
	case strings.Contains(lower, "file") && strings.Contains(lower, "missing"):
		return "file_missing"
	case strings.Contains(lower, "retire"):
		return "retire_failed"
	case strings.Contains(lower, "quota") || strings.Contains(lower, "limit exceeded") || strings.Contains(lower, "429"):
		return "quota_or_rate_limit"
	default:
		return "other"
	}
}

func isAuthFailureMessage(lower string) bool {
	for _, needle := range []string{
		"http 401",
		"status 401",
		"status=401",
		"401 unauthorized",
		"http 403",
		"status 403",
		"status=403",
		"403 forbidden",
		"invalid api key",
		"invalid token",
		"authentication failed",
		"permission denied",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// formatMarkdownReport renders a clean pure-ASCII Markdown summary of all tiers.
func formatMarkdownReport(rep FullReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Remote Mode B Stress Harness Report\n\n")
	fmt.Fprintf(&b, "- Run ID: `%s`\n", rep.RunID)
	fmt.Fprintf(&b, "- Driver: `%s`\n", rep.DriverName)
	fmt.Fprintf(&b, "- Started: `%s`\n", rep.StartedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- Finished: `%s`\n", rep.FinishedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- Total duration: `%.1fs`\n\n", rep.FinishedAt.Sub(rep.StartedAt).Seconds())

	fmt.Fprintf(&b, "## Tier Summary\n\n")
	fmt.Fprintf(&b, "| Tier | Mode | N | Status | Ops | Errs | Err%% | Spawn p50/p95/max (ms) | Turn p50/p95/max (ms) | Snap p50/p95/max (ms) | Snap Bytes p50/p95/max (B) | Wake p50/p95/max (ms) | Rehydrate p50/p95/max (ms) | Sandboxes peak/final |\n")
	fmt.Fprintf(&b, "| --- | --- | ---: | --- | ---: | ---: | ---: | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, t := range rep.Tiers {
		fmt.Fprintf(&b, "| %s | %s | %d | %s | %d | %d | %.1f%% | %s | %s | %s | %s | %s | %s | %d / %d |\n",
			t.TierName, t.Mode, t.Concurrency, t.Status,
			t.TotalOperations, t.TotalErrors, t.ErrorRate*100,
			fmtLat(t.SpawnToReady), fmtLat(t.TurnLatency), fmtLat(t.SnapshotLatency),
			fmtBytes(t.SnapshotBytes), fmtLat(t.WakeLatency), fmtLat(t.RehydrateLatency),
			t.PeakActiveSandbox, t.FinalActiveSandbox,
		)
	}
	fmt.Fprintf(&b, "\n## Daemon Resource & Leak Telemetry\n\n")
	fmt.Fprintf(&b, "| Tier | RSS before/after/peak (KiB) | Goroutines before/after/peak | Open FDs before/after/peak | Leak Flags |\n")
	fmt.Fprintf(&b, "| --- | --- | --- | --- | --- |\n")
	for _, t := range rep.Tiers {
		flags := "none"
		if len(t.Leaks.SuspectedLeakFlags) > 0 {
			flags = strings.Join(t.Leaks.SuspectedLeakFlags, "; ")
		}
		fmt.Fprintf(&b, "| %s | %d / %d / %d (delta %+d) | %d / %d / %d (delta %+d) | %d / %d / %d (delta %+d) | %s |\n",
			t.TierName,
			t.BeforeTelemetry.RSSKB, t.AfterTelemetry.RSSKB, t.PeakRSSKB, t.Leaks.RSSDeltaKB,
			t.BeforeTelemetry.Goroutines, t.AfterTelemetry.Goroutines, t.PeakGoroutines, t.Leaks.GoroutineDelta,
			t.BeforeTelemetry.OpenFDs, t.AfterTelemetry.OpenFDs, t.PeakOpenFDs, t.Leaks.OpenFDDelta,
			flags,
		)
	}

	for _, t := range rep.Tiers {
		fmt.Fprintf(&b, "\n## Tier `%s` Details\n\n", t.TierName)
		if t.AbortReason != "" {
			fmt.Fprintf(&b, "- Abort reason: %s\n", t.AbortReason)
		}
		if len(t.ErrorByKind) > 0 {
			keys := make([]string, 0, len(t.ErrorByKind))
			for k := range t.ErrorByKind {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var parts []string
			for _, k := range keys {
				parts = append(parts, fmt.Sprintf("%s=%d", k, t.ErrorByKind[k]))
			}
			fmt.Fprintf(&b, "- Errors by kind: `%s`\n", strings.Join(parts, ", "))
		}
		fmt.Fprintf(&b, "\n| # | Scenario | Status | Duration (s) | Ops | Errs | Notes |\n")
		fmt.Fprintf(&b, "| ---: | --- | --- | ---: | ---: | ---: | --- |\n")
		for _, sc := range t.Scenarios {
			notes := strings.Join(sc.Notes, "; ")
			if notes == "" {
				notes = "-"
			}
			fmt.Fprintf(&b, "| %d | %s | %s | %.2f | %d | %d | %s |\n",
				sc.Number, sc.Name, sc.Status, sc.DurationMS/1000.0, sc.Operations, sc.Errors, notes)
		}
		for _, sc := range t.Scenarios {
			if len(sc.Evidence) > 0 {
				fmt.Fprintf(&b, "\n### Scenario %d Evidence (%s)\n\n", sc.Number, sc.Name)
				for _, ev := range sc.Evidence {
					fmt.Fprintf(&b, "- %s\n", ev)
				}
			}
		}
		if t.PostTierCheckOK != nil {
			fmt.Fprintf(&b, "\n- External post-tier check: ok=%v\n", *t.PostTierCheckOK)
			if strings.TrimSpace(t.PostTierCheckOut) != "" {
				fmt.Fprintf(&b, "```\n%s\n```\n", strings.TrimSpace(t.PostTierCheckOut))
			}
		}
	}

	if len(rep.Findings) > 0 {
		fmt.Fprintf(&b, "\n## Findings\n\n")
		for _, f := range rep.Findings {
			fmt.Fprintf(&b, "- %s\n", f)
		}
	}
	return b.String()
}

func fmtLat(l LatencySummary) string {
	if l.Count == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.0f / %.0f / %.0f (n=%d)", l.P50MS, l.P95MS, l.MaxMS, l.Count)
}

func fmtBytes(bs ByteSummary) string {
	if bs.Count == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.0f / %.0f / %.0f (n=%d, tot=%d)", bs.P50Bytes, bs.P95Bytes, bs.MaxBytes, bs.Count, bs.TotalBytes)
}
