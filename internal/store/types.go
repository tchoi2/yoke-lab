package store

import "encoding/json"

type SessionKind string

const (
	KindStandard  SessionKind = "standard"
	KindWorker    SessionKind = "worker"
	KindHeartbeat SessionKind = "heartbeat"
	KindBot       SessionKind = "bot"
)

type SubmissionKind string

const (
	SubKindRequest SubmissionKind = "request"
	SubKindCompact SubmissionKind = "compact"
	SubKindMessage SubmissionKind = "message"
	SubKindReport  SubmissionKind = "report"
)

type SubmissionState string

const (
	SubStateQueued    SubmissionState = "queued"
	SubStateRunning   SubmissionState = "running"
	SubStateAnswered  SubmissionState = "answered"
	SubStateFailed    SubmissionState = "failed"
	SubStateCancelled SubmissionState = "cancelled"
	SubStateWithdrawn SubmissionState = "withdrawn"
	SubStateDelivered SubmissionState = "delivered"
	SubStateStaled    SubmissionState = "staled"
)

type DeliveryMode string

const (
	DeliveryFollowUp DeliveryMode = "follow_up"
	DeliverySteer    DeliveryMode = "steer"
	DeliveryPark     DeliveryMode = "park"
	DeliveryReport   DeliveryMode = "report"
)

type RunState string

const (
	RunStateActive    RunState = "active"
	RunStateSettling  RunState = "settling"
	RunStateSucceeded RunState = "succeeded"
	RunStateFailed    RunState = "failed"
	RunStateCancelled RunState = "cancelled"
)

// Legacy aliases kept for ergonomic callers
type RunStatus = RunState

const (
	RunRunning   = RunStateActive
	RunCompleted = RunStateSucceeded
	RunFailed    = RunStateFailed
	RunCancelled = RunStateCancelled
)

type StepKind string

const (
	StepKindModel        StepKind = "model"
	StepKindTool         StepKind = "tool"
	StepKindSpawn        StepKind = "spawn"
	StepKindWait         StepKind = "wait"
	StepKindCompaction   StepKind = "compaction"
	StepKindFinalization StepKind = "finalization"
)

type StepState string

const (
	StepStatePending    StepState = "pending"
	StepStateStarted    StepState = "started"
	StepStateCompleting StepState = "completing"
	StepStateSettled    StepState = "settled"
)

type RepairPolicy string

const (
	RepairSafe  RepairPolicy = "safe"
	RepairNever RepairPolicy = "never"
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
	OwnerPrincipal  string      `json:"owner_principal,omitempty"`
	Visibility      string      `json:"visibility,omitempty"`
	Origin          string      `json:"origin,omitempty"`
	Pinned          bool        `json:"pinned"`
	Unread          bool        `json:"unread"`
	Archived        bool        `json:"archived"`
	CreatedAt       string      `json:"created_at"`
	UpdatedAt       string      `json:"updated_at"`
}

// SessionConfig holds per-session settings & concurrency/depth limits stored in each session's SQLite DB.
type SessionConfig struct {
	Model              string `json:"model"`
	Effort             string `json:"effort"`
	CompactMode        string `json:"compact_mode"`
	CompactTokens      int    `json:"compact_tokens"`
	CompactPercent     int    `json:"compact_percent"`
	ReloadPrompt       bool   `json:"reload_prompt"`
	MemoryFile         string `json:"memory_file"`
	CompactPromptPath  string `json:"compact_prompt_path"`
	MaxToolRounds      int    `json:"max_tool_rounds"`      // default 1024
	ProviderTimeoutSec int    `json:"provider_timeout_sec"` // default 600
	MaxOutputTokens    int    `json:"max_output_tokens"`    // default 65536
	MaxDepth           int      `json:"max_depth"`            // depth: max nesting depth for subagents (root = 0)
	MaxAgents          int      `json:"max_agents"`           // agents: max concurrently running agents in session
	MaxLeafTools       int      `json:"max_leaf_tools"`       // leaf: max concurrent leaf OS tool calls in session
	VaultIDs           []string `json:"vault_ids,omitempty"`  // immutable session-bound TrueNAS vault IDs
	EngineClass        string   `json:"engine_class,omitempty"` // immutable: local_only_airlock | local_default | cloud_agy
	UpdatedAt          string   `json:"updated_at,omitempty"`
}

func DefaultSessionConfig(model string) SessionConfig {
	if model == "" {
		model = "gemini-4-neon"
	}
	return SessionConfig{
		Model:              model,
		Effort:             "high",
		CompactMode:        "harness",
		CompactTokens:      900_000,
		CompactPercent:     90,
		ReloadPrompt:       true,
		MemoryFile:         "MEMORY.md",
		CompactPromptPath:  ".yoke/COMPACT.md",
		MaxToolRounds:      1024,
		ProviderTimeoutSec: 600,
		MaxOutputTokens:    65_536,
		MaxDepth:           3,
		MaxAgents:          4,
		MaxLeafTools:       8,
	}
}

func (c *SessionConfig) Normalize() {
	if c.Model == "" {
		c.Model = "gemini-4-neon"
	}
	if c.Effort == "" {
		c.Effort = "high"
	}
	if c.CompactMode != "native" {
		c.CompactMode = "harness"
	}
	if c.CompactTokens < 4096 {
		c.CompactTokens = 900_000
	}
	if c.CompactPercent < 10 || c.CompactPercent > 100 {
		c.CompactPercent = 90
	}
	if c.MemoryFile == "" {
		c.MemoryFile = "MEMORY.md"
	}
	if c.CompactPromptPath == "" {
		c.CompactPromptPath = ".yoke/COMPACT.md"
	}
	if c.MaxToolRounds < 1 {
		c.MaxToolRounds = 1024
	}
	if c.ProviderTimeoutSec < 5 {
		c.ProviderTimeoutSec = 600
	}
	if c.MaxOutputTokens < 256 {
		c.MaxOutputTokens = 65_536
	}
	if c.MaxDepth < 0 {
		c.MaxDepth = 3
	}
	if c.MaxAgents < 1 {
		c.MaxAgents = 4
	}
	if c.MaxLeafTools < 1 {
		c.MaxLeafTools = 8
	}
}

// DerivedSessionState is computed strictly from runs_live, steps_open, and sub_queued partial indices.
type DerivedSessionState struct {
	UIState           string `json:"ui_state"` // "running" | "paused" | "idle"
	IsSettled         bool   `json:"is_settled"`
	LiveRuns          int    `json:"live_runs"`
	OpenSteps         int    `json:"open_steps"`
	QueuedSubmissions int    `json:"queued_submissions"`
	LeaseDirty        bool   `json:"lease_dirty"`
	NeedsRepair       bool   `json:"needs_repair"`
}

type SessionUsage struct {
	TotalRuns    int     `json:"total_runs"`
	InputTokens  int     `json:"input_tokens"`
	CachedTokens int     `json:"cached_tokens"`
	OutputTokens int     `json:"output_tokens"`
	TotalCostUSD float64 `json:"total_cost_usd"`
}

type ActiveToolStep struct {
	CallID     string `json:"call_id"`
	AgentID    string `json:"agent_id"`
	AgentRole  string `json:"agent_role"`
	ToolName   string `json:"tool_name"`
	ArgsJSON   string `json:"args_json"`
	Status     string `json:"status"` // "IN_FLIGHT" | "COMPLETED" | "ERROR"
	OutputText string `json:"output_text,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
	StartedAt  string `json:"started_at"`
}

type SessionIndexRow struct {
	SessionMeta
	Model         string  `json:"model"`
	Effort        string  `json:"effort"`
	ActiveStatus  string  `json:"active_status"` // "running" | "paused" | "idle"
	IsSettled     bool    `json:"is_settled"`
	LastRunFailed bool    `json:"last_run_failed"`
	TotalRuns     int     `json:"total_runs"`
	InputTokens   int     `json:"input_tokens"`
	CachedTokens  int     `json:"cached_tokens"`
	OutputTokens  int     `json:"output_tokens"`
	TotalCostUSD  float64 `json:"total_cost_usd"`
}

// NeedsAttention returns true when an unpinned session requires user intervention or review.
func (r SessionIndexRow) NeedsAttention() bool {
	return r.ActiveStatus == "paused" || r.Unread || r.LastRunFailed
}

type SidebarGroups struct {
	Pinned         []SessionIndexRow `json:"pinned"`
	NeedsAttention []SessionIndexRow `json:"needs_attention"`
	Running        []SessionIndexRow `json:"running"`
	Recent         []SessionIndexRow `json:"recent"`
}

// GroupSessionsForSidebar partitions non-archived sessions into Pinned, Needs Attention, Running, and Recent.
func GroupSessionsForSidebar(rows []SessionIndexRow) SidebarGroups {
	var g SidebarGroups
	for _, r := range rows {
		if r.Archived {
			continue
		}
		switch {
		case r.Pinned:
			g.Pinned = append(g.Pinned, r)
		case r.NeedsAttention():
			g.NeedsAttention = append(g.NeedsAttention, r)
		case r.ActiveStatus == "running":
			g.Running = append(g.Running, r)
		default:
			g.Recent = append(g.Recent, r)
		}
	}
	return g
}

type Lease struct {
	HolderID    string `json:"holder_id"`
	Mode        string `json:"mode"`
	PID         int    `json:"pid"`
	Hostname    string `json:"hostname"`
	Active      bool   `json:"active"`
	Dirty       bool   `json:"dirty"`
	AcquiredAt  string `json:"acquired_at"`
	HeartbeatAt string `json:"heartbeat_at"`
	ExpiresAt   string `json:"expires_at"`
}

// SessionAgent represents a row in a per-session session.db agents table (in-session subagent).
type SessionAgent struct {
	ID            string `json:"id"`
	ParentAgentID string `json:"parent_agent_id,omitempty"`
	Depth         int    `json:"depth"`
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
	Effort             string `json:"effort"`
	Cwd                string `json:"cwd"`
	SystemPromptSHA256 string `json:"system_prompt_sha256"`
	MemoryFilePath     string `json:"memory_file_path,omitempty"`
	MemorySHA256       string `json:"memory_sha256,omitempty"`
	ReloadPrompt       bool   `json:"reload_prompt"`
	CompactMode        string `json:"compact_mode"`
	CompactPercent     int    `json:"compact_percent"`
	CompactTokens      int    `json:"compact_tokens"`
	MaxToolRounds      int    `json:"max_tool_rounds"`
	MaxDepth           int    `json:"max_depth"`
	MaxAgents          int    `json:"max_agents"`
	MaxLeafTools       int    `json:"max_leaf_tools"`
	CreatedAt          string `json:"created_at"`
}

type Submission struct {
	ID              int64           `json:"id"`
	AgentID         string          `json:"agent_id"`
	Kind            SubmissionKind  `json:"kind"`
	DeliveryMode    DeliveryMode    `json:"delivery_mode"`
	State           SubmissionState `json:"state"`
	Source          string          `json:"source"`
	Content         string          `json:"content"`
	Attachments     []string        `json:"attachments,omitempty"`
	ConsumedRun     string          `json:"consumed_run,omitempty"`
	ResponseSummary string          `json:"response_summary,omitempty"`
	InboxItemID     int64           `json:"inbox_item_id,omitempty"`
	CreatedSeq      int64           `json:"created_seq"`
	SettledSeq      *int64          `json:"settled_seq,omitempty"`
	CreatedAt       string          `json:"created_at"`
	SettledAt       string          `json:"settled_at,omitempty"`
}

type Run struct {
	ID                 string   `json:"id"`
	AgentID            string   `json:"agent_id"`
	ConfigSnapshotID   string   `json:"config_snapshot_id"`
	TriggerSource      string   `json:"trigger_source"`
	State              RunState `json:"state"`
	OutputSchema       string   `json:"output_schema,omitempty"`
	InputTokens        int      `json:"input_tokens"`
	CachedTokens       int      `json:"cached_tokens"`
	OutputTokens       int      `json:"output_tokens"`
	CostUSD            float64  `json:"cost_usd"`
	ErrorMessage       string   `json:"error_message,omitempty"`
	CreatedSeq         int64    `json:"created_seq"`
	CancelRequestedSeq *int64   `json:"cancel_requested_seq,omitempty"`
	SettledSeq         *int64   `json:"settled_seq,omitempty"`
	StartedAt          string   `json:"started_at"`
	EndedAt            string   `json:"ended_at,omitempty"`
}

type Step struct {
	ID           int64        `json:"id"`
	RunID        string       `json:"run_id"`
	AgentID      string       `json:"agent_id"`
	StepIndex    int          `json:"step_index"`
	StepKind     StepKind     `json:"step_kind"`
	State        StepState    `json:"state"`
	RepairPolicy RepairPolicy `json:"repair_policy"`
	CallID       string       `json:"call_id,omitempty"`
	ToolName     string       `json:"tool_name,omitempty"`
	DetailJSON   string       `json:"detail_json,omitempty"`
	InputTokens  int          `json:"input_tokens"`
	CachedTokens int          `json:"cached_tokens"`
	OutputTokens int          `json:"output_tokens"`
	CostUSD      float64      `json:"cost_usd"`
	ErrorMessage string       `json:"error_message,omitempty"`
	CreatedSeq   int64        `json:"created_seq"`
	SettledSeq   *int64       `json:"settled_seq,omitempty"`
	CreatedAt    string       `json:"created_at"`
	SettledAt    string       `json:"settled_at,omitempty"`
}

type SessionInbox struct {
	Queued            []Submission `json:"queued"`
	AnsweredRequests  []Submission `json:"answered_requests"`
	DeliveredMessages []Submission `json:"delivered_messages"`
}

type FunctionCall struct {
	ID   string          `json:"id,omitempty"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

type FunctionResponse struct {
	ID       string         `json:"id,omitempty"`
	Name     string         `json:"name"`
	Response map[string]any `json:"response"`
}

type InlineBlobRef struct {
	MimeType string `json:"mimeType"`
	SHA256   string `json:"sha256"`
}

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
	Role          string        `json:"role"`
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
	OwnerPrincipal  string `json:"owner_principal,omitempty"`
	Name            string `json:"name"`
	EverySec        int    `json:"every_sec"`
	HoursWindow     string `json:"hours_window,omitempty"`
	CheckCmd        string `json:"check_cmd,omitempty"`
	TargetMode      string `json:"target_mode"`
	Prompt          string `json:"prompt,omitempty"`
	Enabled         bool   `json:"enabled"`
	ActiveSessionID string `json:"active_session_id,omitempty"`
	LastRunAt       string `json:"last_run_at,omitempty"`
	LastStatus      string `json:"last_status,omitempty"`
	CreatedAt       string `json:"created_at"`
}

type UsageRecord struct {
	Day                 string      `json:"day"`
	Timestamp           string      `json:"timestamp"`
	SessionID           string      `json:"session_id"`
	ParentSessionID     string      `json:"parent_session_id,omitempty"`
	Principal           string      `json:"principal,omitempty"`
	Kind                SessionKind `json:"kind"`
	Model               string      `json:"model"`
	InputTokens         int         `json:"input_tokens"`
	CachedTokens        int         `json:"cached_tokens"`
	OutputTokens        int         `json:"output_tokens"`
	CostUSD             float64     `json:"cost_usd"`
	CostCapacityBilled  bool        `json:"cost_capacity_billed,omitempty"`
	CostUntracked       bool        `json:"cost_untracked,omitempty"`
	CostUntrackedReason string      `json:"cost_untracked_reason,omitempty"`
}
