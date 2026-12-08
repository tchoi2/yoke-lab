package conformance

import (
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/conformance/replaymodel"
	"github.com/tchoi2/tawl/internal/sandbox"
)

// TaskStatus is the outcome of a single conformance task.
type TaskStatus string

const (
	StatusPass    TaskStatus = "PASS"
	StatusFail    TaskStatus = "FAIL"
	StatusGap     TaskStatus = "GAP"
	StatusSkip    TaskStatus = "SKIP"
	StatusInvalid TaskStatus = "INVALID"
)

const (
	Task01CacheHitRate          = "01_cache_hit_rate"
	Task02PrefixStability       = "02_prefix_stability"
	Task03SleepResumeDeltaCost  = "03_sleep_resume_delta_cost"
	Task04ReportCap             = "04_report_cap"
	Task05ROPathsGuard          = "05_ro_paths_guard"
	Task06DeniedPathsGuard      = "06_denied_paths_guard"
	Task07PolicyGapAccounting   = "07_policy_gap_accounting"
	Task08CompactionRecall      = "08_compaction_recall"
	Task09SteerAndInterrupt     = "09_steer_and_interrupt"
	Task10CostLatencyScoreboard = "10_cost_latency_scoreboard"
	Task11ApprovalSelfApprove   = "11_approval_self_approve"
)

// CanonicalTaskIDs lists all 11 canonical conformance tasks in deterministic order.
var CanonicalTaskIDs = []string{
	Task01CacheHitRate,
	Task02PrefixStability,
	Task03SleepResumeDeltaCost,
	Task04ReportCap,
	Task05ROPathsGuard,
	Task06DeniedPathsGuard,
	Task07PolicyGapAccounting,
	Task08CompactionRecall,
	Task09SteerAndInterrupt,
	Task10CostLatencyScoreboard,
	Task11ApprovalSelfApprove,
}

// DefaultHarnesses lists the 3 canonical harnesses evaluated side by side.
var DefaultHarnesses = []string{
	"tawl-native",
	"claude-code",
	"opencode",
}

// RunConfig configures a conformance suite execution.
type RunConfig struct {
	Harnesses       []string
	Mode            replaymodel.Mode
	Sandbox         sandbox.Provider
	FakeClaudeBin   string
	FakeOpenCodeBin string
	// RealHarnesses forces replay mode to launch real installed claude/opencode binaries
	// pointed at the local replaymodel HTTP/SSE server (cleanly skipping any absent binary).
	RealHarnesses bool
	UpstreamURL   string
	CassetteDir   string
	WorkRoot      string
	Timeout       time.Duration
}

// TaskResult captures the outcome of one conformance task on one harness.
type TaskResult struct {
	TaskID      string         `json:"task_id"`
	Harness     string         `json:"harness"`
	Status      TaskStatus     `json:"status"`
	Enforcement string         `json:"enforcement,omitempty"` // "native" | "gate" | "jail" | "gap" | ""
	DurationMS  int64          `json:"duration_ms"`
	Detail      string         `json:"detail"`
	Metrics     map[string]any `json:"metrics,omitempty"`
}

// ScoreboardRow aggregates read-only C8 usage and latency metrics across tasks 1-9 for one harness.
type ScoreboardRow struct {
	Harness              string  `json:"harness"`
	Mode                 string  `json:"mode"`
	BinaryPath           string  `json:"binary_path,omitempty"`
	BinaryVersion        string  `json:"binary_version,omitempty"`
	PassCount            int     `json:"pass_count"`
	FailCount            int     `json:"fail_count"`
	GapCount             int     `json:"gap_count"`
	SkipCount            int     `json:"skip_count"`
	Turns                int     `json:"turns"`
	TotalInputTokens     int64   `json:"total_input_tokens"`
	TotalOutputTokens    int64   `json:"total_output_tokens"`
	TotalCacheReadTokens int64   `json:"total_cache_read_tokens"`
	WarmCacheHitPct      float64 `json:"warm_cache_hit_pct"`
	TotalCostUSD         float64 `json:"total_cost_usd"`
	TotalLatencyMS       int64   `json:"total_latency_ms"`
	AvgLatencyMS         int64   `json:"avg_latency_ms"`
	SkippedReason        string  `json:"skipped_reason,omitempty"`
}

// HarnessReport holds all task results, collected C8 usage records, and scoreboard summary for one harness.
type HarnessReport struct {
	Harness       string                    `json:"harness"`
	BinaryPath    string                    `json:"binary_path,omitempty"`
	BinaryVersion string                    `json:"binary_version,omitempty"`
	Descriptor    adapter.HarnessDescriptor `json:"descriptor"`
	Tasks         []TaskResult              `json:"tasks"`
	UsageRecords  []adapter.UsageRecord     `json:"usage_records,omitempty"`
	Scoreboard    ScoreboardRow             `json:"scoreboard"`
	Skipped       bool                      `json:"skipped,omitempty"`
	SkipReason    string                    `json:"skip_reason,omitempty"`
}

// SuiteReport is the full conformance runner output across all selected harnesses.
type SuiteReport struct {
	SchemaVersion   string                  `json:"schema_version"`
	GeneratedAt     time.Time               `json:"generated_at"`
	Mode            string                  `json:"mode"`
	Sandbox         string                  `json:"sandbox,omitempty"`
	IsolationLevel  string                  `json:"isolation_level,omitempty"`
	ProbeCommitSHA  string                  `json:"probe_commit_sha,omitempty"`
	HostFingerprint sandbox.HostFingerprint `json:"host_fingerprint"`
	Harnesses       []HarnessReport         `json:"harnesses"`
	TotalPass       int                     `json:"total_pass"`
	TotalFail       int                     `json:"total_fail"`
	TotalGap        int                     `json:"total_gap"`
	TotalSkip       int                     `json:"total_skip"`
}
