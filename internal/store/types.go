package store

import "encoding/json"

type SessionKind string

const (
	KindStandard  SessionKind = "standard"
	KindWorker    SessionKind = "worker"
	KindHeartbeat SessionKind = "heartbeat"
	KindBot       SessionKind = "bot"
)

type DeliveryMode string

const (
	DeliveryFollowUp DeliveryMode = "follow_up"
	DeliverySteer    DeliveryMode = "steer"
	DeliveryPark     DeliveryMode = "park"
)

type RunStatus string

const (
	RunRunning     RunStatus = "running"
	RunCompleted   RunStatus = "completed"
	RunFailed      RunStatus = "failed"
	RunCancelled   RunStatus = "cancelled"
	RunInterrupted RunStatus = "interrupted"
)

type StepPhase string

const (
	PhaseModelInFlight  StepPhase = "MODEL_IN_FLIGHT"
	PhaseModelCommitted StepPhase = "MODEL_COMMITTED"
	PhaseToolsInFlight  StepPhase = "TOOLS_IN_FLIGHT"
	PhaseStepDone       StepPhase = "STEP_DONE"
)

type ToolStatus string

const (
	ToolInFlight             ToolStatus = "IN_FLIGHT"
	ToolCompleted            ToolStatus = "COMPLETED"
	ToolError                ToolStatus = "ERROR"
	ToolInterruptedByRestart ToolStatus = "INTERRUPTED_BY_RESTART"
)

type SessionMeta struct {
	ID              string      `json:"id"`
	Title           string      `json:"title"`
	Kind            SessionKind `json:"kind"`
	ParentSessionID string      `json:"parent_session_id,omitempty"`
	Template        string      `json:"template,omitempty"`
	Cwd             string      `json:"cwd"`
	WorktreePath    string      `json:"worktree_path,omitempty"`
	WorktreeBranch  string      `json:"worktree_branch,omitempty"`
	Model           string      `json:"model"`
	Archived        bool        `json:"archived"`
	CreatedAt       string      `json:"created_at"`
	UpdatedAt       string      `json:"updated_at"`
}

type SessionIndexRow struct {
	SessionMeta
	ActiveStatus string  `json:"active_status"` // "idle" | "running" | "interrupted"
	TotalRuns    int     `json:"total_runs"`
	TotalCostUSD float64 `json:"total_cost_usd"`
}

type Lease struct {
	HolderID    string `json:"holder_id"`
	Mode        string `json:"mode"`
	PID         int    `json:"pid"`
	Hostname    string `json:"hostname"`
	AcquiredAt  string `json:"acquired_at"`
	HeartbeatAt string `json:"heartbeat_at"`
	ExpiresAt   string `json:"expires_at"`
}

type Agent struct {
	ID            string `json:"id"`
	ParentAgentID string `json:"parent_agent_id,omitempty"`
	Role          string `json:"role"`
	TaskPrompt    string `json:"task_prompt,omitempty"`
	Status        string `json:"status"`
	FinalResult   string `json:"final_result,omitempty"`
	CreatedAt     string `json:"created_at"`
	CompletedAt   string `json:"completed_at,omitempty"`
}

type ConfigSnapshot struct {
	ID                 string `json:"id"`
	Model              string `json:"model"`
	Cwd                string `json:"cwd"`
	SystemPromptSHA256 string `json:"system_prompt_sha256"`
	MemoryFilePath     string `json:"memory_file_path,omitempty"`
	MemorySHA256       string `json:"memory_sha256,omitempty"`
	ReloadPrompt       bool   `json:"reload_prompt"`
	CompactMode        string `json:"compact_mode"`
	CompactPercent     int    `json:"compact_percent"`
	CompactTokens      int    `json:"compact_tokens"`
	CreatedAt          string `json:"created_at"`
}

type Submission struct {
	ID           int64        `json:"id"`
	DeliveryMode DeliveryMode `json:"delivery_mode"`
	Source       string       `json:"source"`
	Content      string       `json:"content"`
	Attachments  []string     `json:"attachments,omitempty"` // blob sha256s
	Status       string       `json:"status"`
	ConsumedRun  string       `json:"consumed_run,omitempty"`
	CreatedAt    string       `json:"created_at"`
	ConsumedAt   string       `json:"consumed_at,omitempty"`
}

type Run struct {
	ID               string    `json:"id"`
	AgentID          string    `json:"agent_id"`
	ConfigSnapshotID string    `json:"config_snapshot_id"`
	TriggerSource    string    `json:"trigger_source"`
	Status           RunStatus `json:"status"`
	OutputSchema     string    `json:"output_schema,omitempty"`
	InputTokens      int       `json:"input_tokens"`
	CachedTokens     int       `json:"cached_tokens"`
	OutputTokens     int       `json:"output_tokens"`
	CostUSD          float64   `json:"cost_usd"`
	ErrorMessage     string    `json:"error_message,omitempty"`
	StartedAt        string    `json:"started_at"`
	EndedAt          string    `json:"ended_at,omitempty"`
}

// FunctionCall represents a Gemini/LLM tool invocation part.
type FunctionCall struct {
	ID   string          `json:"id,omitempty"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

// FunctionResponse represents a Gemini/LLM tool result part.
type FunctionResponse struct {
	ID       string         `json:"id,omitempty"`
	Name     string         `json:"name"`
	Response map[string]any `json:"response"`
}

// InlineBlobRef references a content-addressed blob (e.g. image) stored in blobs table.
type InlineBlobRef struct {
	MimeType string `json:"mimeType"`
	SHA256   string `json:"sha256"`
}

// MessagePart preserves Gemini Content parts losslessly, including thoughtSignature!
type MessagePart struct {
	Text             string            `json:"text,omitempty"`
	Thought          bool              `json:"thought,omitempty"`
	ThoughtSignature string            `json:"thoughtSignature,omitempty"`
	FunctionCall     *FunctionCall     `json:"functionCall,omitempty"`
	FunctionResponse *FunctionResponse `json:"functionResponse,omitempty"`
	BlobRef          *InlineBlobRef    `json:"blobRef,omitempty"`
}

type Message struct {
	ID            int64         `json:"id"`
	AgentID       string        `json:"agent_id"`
	RunID         string        `json:"run_id,omitempty"`
	StepIndex     int           `json:"step_index"`
	TurnGroupID   int64         `json:"turn_group_id"`
	Role          string        `json:"role"` // "user" | "model" | "compaction_summary"
	Parts         []MessagePart `json:"parts"`
	CompactedByID int64         `json:"compacted_by_id,omitempty"`
	CreatedAt     string        `json:"created_at"`
}

type ToolExecution struct {
	CallID      string     `json:"call_id"`
	RunID       string     `json:"run_id"`
	AgentID     string     `json:"agent_id"`
	StepIndex   int        `json:"step_index"`
	ToolName    string     `json:"tool_name"`
	ArgsJSON    string     `json:"args_json"`
	Status      ToolStatus `json:"status"`
	OutputText  string     `json:"output_text"`
	SpillPath   string     `json:"spill_path,omitempty"`
	IsTruncated bool       `json:"is_truncated"`
	DurationMs  int64      `json:"duration_ms"`
	StartedAt   string     `json:"started_at"`
	EndedAt     string     `json:"ended_at,omitempty"`
}

type Schedule struct {
	ID              string `json:"id"`
	SessionID       string `json:"session_id"`
	Name            string `json:"name"`
	EverySec        int    `json:"every_sec"` // >= 300 (5m)
	HoursWindow     string `json:"hours_window,omitempty"`
	CheckCmd        string `json:"check_cmd,omitempty"`
	TargetMode      string `json:"target_mode"` // "main" | "fresh"
	Prompt          string `json:"prompt,omitempty"`
	Enabled         bool   `json:"enabled"`
	ActiveSessionID string `json:"active_session_id,omitempty"`
	LastRunAt       string `json:"last_run_at,omitempty"`
	LastStatus      string `json:"last_status,omitempty"`
	CreatedAt       string `json:"created_at"`
}

type UsageRecord struct {
	Day             string      `json:"day"`
	Timestamp       string      `json:"timestamp"`
	SessionID       string      `json:"session_id"`
	ParentSessionID string      `json:"parent_session_id,omitempty"`
	Kind            SessionKind `json:"kind"`
	Model           string      `json:"model"`
	InputTokens     int         `json:"input_tokens"`
	CachedTokens    int         `json:"cached_tokens"`
	OutputTokens    int         `json:"output_tokens"`
	CostUSD         float64     `json:"cost_usd"`
}
