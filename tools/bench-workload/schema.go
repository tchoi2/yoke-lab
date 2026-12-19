package main

// ResultsSchemaVersion is the versioned JSON results schema identifier (Section 6.4).
const ResultsSchemaVersion = "yoke.bench.results/v1"

// ResultsReport is the top-level JSON document produced by bench-workload run.
type ResultsReport struct {
	Schema               string        `json:"schema"`
	RunID                string        `json:"run_id"`
	StartedAt            string        `json:"started_at"`
	Seed                 int64         `json:"seed"`
	YokeCommit           string        `json:"yoke_commit"`
	Host                 HostInfo      `json:"host"`
	Driver               DriverInfo    `json:"driver"`
	CorpusManifestSHA256 string        `json:"corpus_manifest_sha256"`
	SmokeOnly            bool          `json:"smoke_only,omitempty"`
	DedicatedHost        bool          `json:"dedicated_host,omitempty"`
	HostCacheState       string        `json:"host_cache_state,omitempty"`
	TraceSummaries       []TraceRunSum `json:"trace_summaries,omitempty"`
	Cells                []CellResult  `json:"cells"`
}

// HostInfo describes the benchmark host hardware and quiet-host preflight snapshot.
type HostInfo struct {
	Kernel    string          `json:"kernel"`
	CPUModel  string          `json:"cpu_model"`
	NProc     int             `json:"nproc"`
	MemBytes  int64           `json:"mem_bytes"`
	Governor  string          `json:"governor"`
	Preflight PreflightResult `json:"preflight"`
}

// PreflightResult records the quiet-host gate measurements and verdict.
type PreflightResult struct {
	LoadAvg1PerCPU float64  `json:"loadavg1_per_cpu"`
	PSICPUAvg10    float64  `json:"psi_cpu_avg10"`
	PSIIOAvg10     float64  `json:"psi_io_avg10"`
	PSIMemAvg10    float64  `json:"psi_mem_avg10"`
	Governor       string   `json:"governor,omitempty"`
	Passed         bool     `json:"passed"`
	Reasons        []string `json:"reasons,omitempty"`
}

// DriverInfo records target driver identity, protocol, isolation tier, and capabilities.
type DriverInfo struct {
	Name         string             `json:"name"`
	Version      string             `json:"version"`
	Protocol     string             `json:"protocol"`
	Isolation    string             `json:"isolation"`
	Capabilities DriverCapabilities `json:"capabilities"`
}

// DriverCapabilities records benchmark-relevant driver capability flags.
type DriverCapabilities struct {
	SuspendResume             bool     `json:"suspend_resume,omitempty"`
	EgressCredentialInjection bool     `json:"egress_credential_injection,omitempty"`
	SleepTiers                []string `json:"sleep_tiers,omitempty"`
}

// ToggleSet defines the orthogonal toggle axes for a benchmark cell (Section 5).
type ToggleSet struct {
	Image       string `json:"image"`
	DepCache    string `json:"depcache"`
	Git         string `json:"git"`
	BuildCache  string `json:"buildcache"`
	Cred        string `json:"cred"`
	Size        string `json:"size"`
	Concurrency int    `json:"concurrency"`
}

// DefaultToggleSet returns the Phase P0 baseline toggle settings.
func DefaultToggleSet() ToggleSet {
	return ToggleSet{
		Image:       "toolchain",
		DepCache:    "none",
		Git:         "full",
		BuildCache:  "none",
		Cred:        "header-swap",
		Size:        "M",
		Concurrency: 1,
	}
}

// CellResult is the per-(repo, phase, toggles) result entry in yoke.bench.results/v1.
type CellResult struct {
	CellID           string              `json:"cell_id"`
	Repo             string              `json:"repo"`
	SHA              string              `json:"sha"`
	TraceSHA256      string              `json:"trace_sha256,omitempty"`
	Toolchain        map[string]string   `json:"toolchain,omitempty"`
	Phase            string              `json:"phase"`
	Toggles          ToggleSet           `json:"toggles"`
	Status           string              `json:"status"` // "ok" | "invalid" | "skipped" | "aborted"
	SamplesMS        SampleBuckets       `json:"samples_ms"`
	Summary          LatencyStatsSummary `json:"summary"`
	Bytes            ByteMetrics         `json:"bytes"`
	RSS              RSSMetrics          `json:"rss"`
	RPCOverheadMSP50 float64             `json:"rpc_overhead_ms_p50"`
	GatewayStream    *GatewayStreamStats `json:"gateway_stream,omitempty"`
	InvalidReason    string              `json:"invalid_reason"`
}

// SampleBuckets separates repetition 1 (cold) from repetitions 2..N (warm).
type SampleBuckets struct {
	Cold []float64 `json:"cold"`
	Warm []float64 `json:"warm"`
}

// AllSamples returns all cold and warm latency samples combined in order.
func (s SampleBuckets) AllSamples() []float64 {
	out := make([]float64, 0, len(s.Cold)+len(s.Warm))
	out = append(out, s.Cold...)
	out = append(out, s.Warm...)
	return out
}

// LatencyStatsSummary holds nearest-rank percentiles, spread, and bootstrap 95% CIs.
type LatencyStatsSummary struct {
	P50MS     float64    `json:"p50_ms"`
	P95MS     float64    `json:"p95_ms"`
	MaxMS     float64    `json:"max_ms"`
	MeanMS    float64    `json:"mean_ms,omitempty"`
	StdDevMS  float64    `json:"stddev_ms,omitempty"`
	IQRMS     float64    `json:"iqr_ms"`
	CV        float64    `json:"cv"`
	P50CI95MS [2]float64 `json:"p50_ci95_ms"`
	P95CI95MS [2]float64 `json:"p95_ci95_ms,omitempty"`
}

// ByteMetrics holds network and disk byte totals for a phase cell.
type ByteMetrics struct {
	NetIn  int64 `json:"net_in"`
	NetOut int64 `json:"net_out"`
	Disk   int64 `json:"disk"`
}

// RSSMetrics records guest and host peak resident memory in bytes.
type RSSMetrics struct {
	GuestPeakBytes int64 `json:"guest_peak_bytes"`
	HostPeakBytes  int64 `json:"host_peak_bytes"`
}

// GatewayStreamStats summarizes PH9 streaming metrics across repetitions.
type GatewayStreamStats struct {
	TTFBMSP50          float64 `json:"ttfb_ms_p50"`
	InterChunkGapP50MS float64 `json:"inter_chunk_gap_p50_ms"`
	InterChunkGapP95MS float64 `json:"inter_chunk_gap_p95_ms"`
	ThroughputBPSP50   float64 `json:"throughput_bps_p50"`
	BytesTransferred   int64   `json:"bytes_transferred"`
}

// TraceRunSum records end-to-end trace timings and runner overhead (Section 6.1).
type TraceRunSum struct {
	Repo                string  `json:"repo"`
	Rep                 int     `json:"rep"`
	TotalTraceMS        float64 `json:"total_trace_ms"`
	SumPhasesMS         float64 `json:"sum_phases_ms"`
	RunnerOverheadMS    float64 `json:"runner_overhead_ms"`
	TimeToFirstUsefulMS float64 `json:"time_to_first_useful_ms"`
}
