package adapter

import (
	"encoding/json"
	"time"
)

const (
	SchemaVersionC6        = "c6/v1"
	SchemaVersionC8        = "c8/v1"
	CostSourceAdapter      = "adapter"
	CostSourceControlPlane = "control_plane"
)

// EventLayer classifies normalized C6 trajectory events.
type EventLayer string

const (
	LayerLifecycle  EventLayer = "lifecycle"
	LayerTrajectory EventLayer = "trajectory"
	LayerHarness    EventLayer = "harness"
	LayerWorkspace  EventLayer = "workspace"
)

// Event is a normalized Contract C6 trajectory/lifecycle/harness envelope.
type Event struct {
	SchemaVersion string          `json:"schema_version"`
	Timestamp     time.Time       `json:"timestamp"`
	Layer         EventLayer      `json:"layer"`
	Type          string          `json:"type"`
	AgentID       string          `json:"agent_id,omitempty"`
	TaskID        string          `json:"task_id,omitempty"`
	SessionID     string          `json:"session_id,omitempty"`
	TurnSeq       int             `json:"turn_seq,omitempty"`
	Harness       string          `json:"harness,omitempty"`
	NativeRef     string          `json:"native_ref,omitempty"`
	Trusted       bool            `json:"trusted"`
	Payload       map[string]any  `json:"payload,omitempty"`
	RawPayload    json.RawMessage `json:"raw_payload,omitempty"`
}

// UsageRecord is a normalized Contract C8 delta usage record emitted by an adapter.
type UsageRecord struct {
	SchemaVersion       string  `json:"schema_version"`
	CostSource          string  `json:"cost_source"`
	AgentID             string  `json:"agent_id,omitempty"`
	TaskID              string  `json:"task_id,omitempty"`
	SessionID           string  `json:"session_id,omitempty"`
	TurnSeq             int     `json:"turn_seq,omitempty"`
	InputTokens         int64   `json:"input_tokens"`
	OutputTokens        int64   `json:"output_tokens"`
	CacheReadTokens     int64   `json:"cache_read_tokens"`
	CacheWrite5mTokens  int64   `json:"cache_write_5m_tokens"`
	CacheWrite1hTokens  int64   `json:"cache_write_1h_tokens"`
	CostUSD             float64 `json:"cost_usd"`
	CostCapacityBilled  bool    `json:"cost_capacity_billed,omitempty"`
	CostUntracked       bool    `json:"cost_untracked,omitempty"`
	CostUntrackedReason string  `json:"cost_untracked_reason,omitempty"`
	LatencyMS           int64   `json:"latency_ms"`
	Harness             string  `json:"harness,omitempty"`
	Model               string  `json:"model,omitempty"`
	Provider            string  `json:"provider,omitempty"`
}

// PermissionRequest describes a host-mediated tool approval prompt (e.g. can_use_tool).
type PermissionRequest struct {
	RequestID string          `json:"request_id"`
	ToolName  string          `json:"tool_name"`
	InputJSON json.RawMessage `json:"input_json,omitempty"`
	Summary   string          `json:"summary,omitempty"`
}

// TaskStatus is the terminal status of a RunTask invocation.
type TaskStatus string

const (
	TaskCompleted TaskStatus = "completed"
	TaskFailed    TaskStatus = "failed"
	TaskRejected  TaskStatus = "rejected"
	TaskCanceled  TaskStatus = "canceled"
)

// TaskOutcome is the structured result returned by RunTask.
type TaskOutcome struct {
	Status          TaskStatus  `json:"status"`
	Report          string      `json:"report"`
	ReportTruncated bool        `json:"report_truncated"`
	UsageDelta      UsageRecord `json:"usage_delta"`
	Artifacts       []string    `json:"artifacts,omitempty"`
	TurnSeq         int         `json:"turn_seq"`
	NativeSessionID string      `json:"native_session_id,omitempty"`
	Error           string      `json:"error,omitempty"`
}
