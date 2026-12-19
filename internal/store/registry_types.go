package store

import "errors"

var (
	ErrNotFound                    = errors.New("not found")
	ErrAmbiguousRef                = errors.New("ambiguous reference")
	ErrExactTargetRequired         = errors.New("exact agent ID or exact agent name required")
	ErrInvalidAgentName            = errors.New("invalid agent name")
	ErrHoldTokenRequired           = errors.New("hold_id is required")
	ErrAmbiguousSpecHash           = errors.New("ambiguous spec hash prefix")
	ErrConflict                    = errors.New("conflict")
	ErrAgentBusy                   = errors.New("agent busy, retry")
	ErrAgentAlreadyHeld            = errors.New("agent is already held")
	ErrAgentHeld                   = errors.New("agent is held by user; quit the claude TUI first")
	ErrManagedAgent                = errors.New("managed agent cannot be mutated via external agent patch")
	ErrActiveChildren              = errors.New("agent has active children")
	ErrSpawnForbidden              = errors.New("parent is not allowed to spawn children")
	ErrMaxDepthExceeded            = errors.New("max agent spawn depth exceeded")
	ErrFanoutExceeded              = errors.New("max agent fanout exceeded")
	ErrBudgetExceeded              = errors.New("agent budget exceeded")
	ErrUntrackedModelBudgetBlocked = errors.New("untracked model blocked by configured budget")
	ErrSpawnRateLimited            = errors.New("subtree spawn rate limit exceeded")
	ErrApprovalNotFound            = errors.New("approval not found")
	ErrApprovalConsumed            = errors.New("approval already resolved")
	ErrApprovalExpired             = errors.New("approval expired")
	ErrApprovalForbidden           = errors.New("approval forbidden: approver does not own agent")
)

type AgentState string

const (
	AgentStateIdle         AgentState = "idle"
	AgentStateActive       AgentState = "active"
	AgentStateIdleWarm     AgentState = "idle_warm"
	AgentStateSleeping     AgentState = "sleeping"
	AgentStateHeld         AgentState = "held"
	AgentStateRescheduling AgentState = "rescheduling"
	AgentStatePaused       AgentState = "paused"
	AgentStateUnknown      AgentState = "unknown"
	AgentStateRetired      AgentState = "retired"
)

// ResolveAgentTargetOpts controls how server-side agent target resolution matches references.
type ResolveAgentTargetOpts struct {
	// RequireExact disables ID-prefix and owning-session (`ses_...`) fallbacks so
	// destructive/exclusive operations only accept an exact agent ID or exact agent name.
	RequireExact bool
}

// AgentHold represents an exclusive, persisted daemon-owned hold for interactive local handoff.
type AgentHold struct {
	AgentID          string `json:"agent_id"`
	HoldID           string `json:"hold_id,omitempty"`
	WrapperPID       int    `json:"wrapper_pid,omitempty"`
	WrapperStartTime uint64 `json:"wrapper_start_time,omitempty"`
	ChildPID         int    `json:"child_pid,omitempty"`
	ChildStartTime   uint64 `json:"child_start_time,omitempty"`
	PIDNSInode       string `json:"pid_ns_inode,omitempty"`
	NativeSessionID  string `json:"native_session_id,omitempty"`
	WorkDir          string `json:"workdir,omitempty"`
	TTLSeconds       int    `json:"ttl_seconds"`
	HeldAt           string `json:"held_at"`
	HeartbeatAt      string `json:"heartbeat_at"`
}

// AgentEvent represents a durable control-plane audit/lifecycle event recorded on an agent.
type AgentEvent struct {
	ID             int64  `json:"id"`
	AgentID        string `json:"agent_id"`
	Kind           string `json:"kind"`
	Summary        string `json:"summary"`
	ActorPrincipal string `json:"actor_principal,omitempty"`
	CreatedAt      string `json:"created_at"`
}

// AgentNotice is a control-plane notice (sandbox wake, session rollover) recorded as its own
// structured entry. It is never part of a user message.
type AgentNotice struct {
	ID               int64    `json:"id"`
	AgentID          string   `json:"agent_id"`
	NoticeKey        string   `json:"notice_key,omitempty"`
	Kind             string   `json:"kind"`
	Subkind          string   `json:"subkind,omitempty"`
	Sender           string   `json:"sender"`
	SessionID        string   `json:"session_id,omitempty"`
	TaskID           string   `json:"task_id,omitempty"`
	Text             string   `json:"text"`
	Tier             string   `json:"tier,omitempty"`
	WakePath         string   `json:"wake_path,omitempty"`
	FallbackReason   string   `json:"fallback_reason,omitempty"`
	SnapshotRestored bool     `json:"snapshot_restored"`
	SetupRan         bool     `json:"setup_ran"`
	IgnoredDirs      []string `json:"ignored_dirs"`
	CreatedAt        string   `json:"created_at"`
}

const (
	AgentOriginManaged  = "managed"
	AgentOriginExternal = "external"

	StateSourceSupervised = "supervised"
	StateSourceReported   = "reported"
)

type RetireChildPolicy string

const (
	RetireRejectIfActive      RetireChildPolicy = "reject_if_active"
	RetireCascade             RetireChildPolicy = "cascade_retire"
	RetireReparentGrandparent RetireChildPolicy = "reparent_to_grandparent"
)

type EdgeType string

const (
	EdgeReportsTo     EdgeType = "reports_to"
	EdgeSpawnedBy     EdgeType = "spawned_by"
	EdgeForkedFrom    EdgeType = "forked_from"
	EdgeHandedOffTo   EdgeType = "handed_off_to"
	EdgeFeedsInto     EdgeType = "feeds_into"
	EdgeDependsOn     EdgeType = "depends_on"
	EdgeConvergedInto EdgeType = "converged_into"
)

type TaskStatus string

const (
	TaskStatusQueued    TaskStatus = "queued"
	TaskStatusRunning   TaskStatus = "running"
	TaskStatusCompleted TaskStatus = "completed"
	TaskStatusFailed    TaskStatus = "failed"
	TaskStatusRejected  TaskStatus = "rejected"
	TaskStatusCanceled  TaskStatus = "canceled"
)

type Agent struct {
	ID                      string       `json:"id"`
	Name                    string       `json:"name"`
	Kind                    string       `json:"kind"`
	SpecRef                 string       `json:"spec_ref,omitempty"`
	SpecPin                 string       `json:"spec_pin,omitempty"`
	Charter                 string       `json:"charter,omitempty"`
	FoundingTaskID          string       `json:"founding_task_id,omitempty"`
	ActiveSessionID         string       `json:"active_session_id,omitempty"`
	Harness                 string       `json:"harness"`
	Origin                  string       `json:"origin"`
	OwnerPrincipal          string       `json:"owner_principal,omitempty"`
	Visibility              string       `json:"visibility,omitempty"`
	StateSource             string       `json:"state_source"`
	State                   AgentState   `json:"state"`
	Blocked                 bool         `json:"blocked"`
	BlockedKind             string       `json:"blocked_kind,omitempty"`
	BlockedPayloadJSON      string       `json:"blocked_payload_json,omitempty"`
	BlockedAt               string       `json:"blocked_at,omitempty"`
	IdleWarmUntil           string       `json:"idle_warm_until,omitempty"`
	Depth                   int          `json:"depth,omitempty"`
	BudgetUSD               float64      `json:"budget_usd,omitempty"`
	AllocatedChildBudgetUSD float64      `json:"allocated_child_budget_usd,omitempty"`
	TotalCostUSD            float64      `json:"total_cost_usd"`
	CostCapacityBilled      bool         `json:"cost_capacity_billed,omitempty"`
	CostCapacityModels      []string     `json:"cost_capacity_models,omitempty"`
	CostUntracked           bool         `json:"cost_untracked,omitempty"`
	CostUntrackedModels     []string     `json:"cost_untracked_models,omitempty"`
	PendingRolloverMode     string       `json:"pending_rollover_mode,omitempty"`
	PendingRolloverHarness  string       `json:"pending_rollover_harness,omitempty"`
	PendingRolloverReason   string       `json:"pending_rollover_reason,omitempty"`
	CreatedAt               string       `json:"created_at"`
	UpdatedAt               string       `json:"updated_at"`
	RetiredAt               string       `json:"retired_at,omitempty"`
	Environment             *Environment `json:"environment,omitempty"`
}

type AgentFilter struct {
	State          string
	Tag            string
	Origin         string
	Harness        string
	IncludeRetired bool
}

type Process struct {
	ID              string `json:"id"`
	AgentID         string `json:"agent_id"`
	SessionID       string `json:"session_id,omitempty"`
	Harness         string `json:"harness"`
	NativeSessionID string `json:"native_session_id,omitempty"`
	Host            string `json:"host,omitempty"`
	PID             int    `json:"pid,omitempty"`
	TmuxTarget      string `json:"tmux_target,omitempty"`
	StartedAt       string `json:"started_at"`
	LastSeenAt      string `json:"last_seen_at"`
	EndedAt         string `json:"ended_at,omitempty"`
}

type ExternalProcessView struct {
	AgentID         string     `json:"agent_id"`
	Name            string     `json:"name"`
	Kind            string     `json:"kind"`
	Harness         string     `json:"harness"`
	State           AgentState `json:"state"`
	StateSource     string     `json:"state_source"`
	Blocked         bool       `json:"blocked"`
	NativeSessionID string     `json:"native_session_id,omitempty"`
	Host            string     `json:"host,omitempty"`
	PID             int        `json:"pid,omitempty"`
	TmuxTarget      string     `json:"tmux_target,omitempty"`
	Cwd             string     `json:"cwd,omitempty"`
	WorktreeBranch  string     `json:"worktree_branch,omitempty"`
	StartedAt       string     `json:"started_at"`
	LastSeenAt      string     `json:"last_seen_at"`
	UpdatedAt       string     `json:"updated_at"`
}

type RegisterExternalAgentReq struct {
	ID              string   `json:"id,omitempty"`
	Name            string   `json:"name,omitempty"`
	Harness         string   `json:"harness"`
	Kind            string   `json:"kind,omitempty"`
	ParentID        string   `json:"parent_id,omitempty"`
	Charter         string   `json:"charter,omitempty"`
	State           string   `json:"state,omitempty"`
	Cwd             string   `json:"cwd,omitempty"`
	WorktreePath    string   `json:"worktree_path,omitempty"`
	WorktreeBranch  string   `json:"worktree_branch,omitempty"`
	Host            string   `json:"host,omitempty"`
	PID             int      `json:"pid,omitempty"`
	TmuxTarget      string   `json:"tmux_target,omitempty"`
	NativeSessionID string   `json:"native_session_id,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	OwnerPrincipal  string   `json:"-"` // server-derived only; never accepted from JSON body
	Visibility      string   `json:"visibility,omitempty"`
}

type ExternalAgentPatch struct {
	Name            *string `json:"name,omitempty"`
	State           *string `json:"state,omitempty"`
	Blocked         *bool   `json:"blocked,omitempty"`
	Charter         *string `json:"charter,omitempty"`
	Host            *string `json:"host,omitempty"`
	PID             *int    `json:"pid,omitempty"`
	TmuxTarget      *string `json:"tmux_target,omitempty"`
	NativeSessionID *string `json:"native_session_id,omitempty"`
}

// Task is a thin execution record; planning fields live in the external tracker (Layer A).
// Created only for (a) a spawned/worker session's founding task or (b) an explicit work-item request.
type Task struct {
	ID                 string     `json:"id"`
	AgentID            string     `json:"agent_id"`
	SessionID          string     `json:"session_id,omitempty"`
	RequesterID        string     `json:"requester_id,omitempty"`
	RequesterPrincipal string     `json:"requester_principal,omitempty"`
	ExternalLinkID     *string    `json:"external_link_id,omitempty"`
	IdempotencyKey     string     `json:"idempotency_key,omitempty"`
	Prompt             string     `json:"prompt,omitempty"`
	Status             TaskStatus `json:"status"`
	Outcome            string     `json:"outcome,omitempty"`
	Report             string     `json:"report,omitempty"`
	SnapshotID         string     `json:"snapshot_id,omitempty"`
	CreatedAt          string     `json:"created_at"`
	UpdatedAt          string     `json:"updated_at"`
	CompletedAt        string     `json:"completed_at,omitempty"`
}

// TurnCheckpoint records one completed turn boundary on an agent session for /rewind.
type TurnCheckpoint struct {
	ID              int64  `json:"id"`
	AgentID         string `json:"agent_id"`
	SessionID       string `json:"session_id"`
	NativeSessionID string `json:"native_session_id,omitempty"`
	TaskID          string `json:"task_id,omitempty"`
	TurnNumber      int    `json:"turn_number"`
	Prompt          string `json:"prompt"`
	SnapshotID      string `json:"snapshot_id,omitempty"`
	WorkspaceID     string `json:"workspace_id,omitempty"`
	CreatedAt       string `json:"created_at"`
}

// RewindCheckpoint records a durable rewind operation so Undo survives restarts.
type RewindCheckpoint struct {
	ID                string `json:"id"`
	AgentID           string `json:"agent_id"`
	Mode              string `json:"mode"` // "code" | "conversation" | "both"
	TargetTurn        int    `json:"target_turn,omitempty"`
	TargetSnapshotID  string `json:"target_snapshot_id,omitempty"`
	FromSnapshotID    string `json:"from_snapshot_id,omitempty"`
	ToSnapshotID      string `json:"to_snapshot_id,omitempty"`
	FromSessionID     string `json:"from_session_id,omitempty"`
	ToSessionID       string `json:"to_session_id,omitempty"`
	FromNativeSession string `json:"from_native_session,omitempty"`
	ToNativeSession   string `json:"to_native_session,omitempty"`
	DiscardedUnsnap   bool   `json:"discarded_unsnapshotted,omitempty"`
	PreUndoSnapshotID string `json:"pre_undo_snapshot_id,omitempty"`
	CreatedAt         string `json:"created_at"`
	UndoneAt          string `json:"undone_at,omitempty"`
}

// SwitchSessionReq atomically switches an agent's active session (used by Conversation rewind and Undo).
type SwitchSessionReq struct {
	AgentID                 string
	FromSessionID           string
	NewSessionID            string
	NativeSessionID         string
	ReactivateExisting      bool
	CopyTurnCheckpointsUpTo int
}

type TaskFilter struct {
	AgentID string
	Status  string
	Limit   int
}

type AgentEdge struct {
	ID          int64    `json:"id"`
	FromAgentID string   `json:"from_agent_id"`
	ToAgentID   string   `json:"to_agent_id"`
	EdgeType    EdgeType `json:"edge_type"`
	ValidFrom   string   `json:"valid_from"`
	ValidTo     string   `json:"valid_to,omitempty"`
	Metadata    string   `json:"metadata_json,omitempty"`
}

type Tag struct {
	Name      string `json:"name"`
	ContextMD string `json:"context_md,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type InboxItem struct {
	ID              int64  `json:"id"`
	AgentID         string `json:"agent_id"`
	SenderID        string `json:"sender_id,omitempty"`
	SenderPrincipal string `json:"sender_principal,omitempty"`
	Mode            string `json:"mode"`
	Urgency         string `json:"urgency"`
	IdempotencyKey  string `json:"idempotency_key,omitempty"`
	DedupeKey       string `json:"dedupe_key,omitempty"`
	Body            string `json:"body"`
	State           string `json:"state"`
	FailReason      string `json:"fail_reason,omitempty"`
	TaskID          string `json:"task_id,omitempty"`
	AvailableAt     string `json:"available_at,omitempty"`
	CreatedAt       string `json:"created_at"`
	DeliveredAt     string `json:"delivered_at,omitempty"`
}

type Workspace struct {
	ID             string `json:"id"`
	Name           string `json:"name,omitempty"`
	Description    string `json:"description,omitempty"`
	OwnerPrincipal string `json:"owner_principal,omitempty"`
	RootPath       string `json:"root_path,omitempty"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

type RepoBinding struct {
	ID          int64  `json:"id"`
	WorkspaceID string `json:"workspace_id"`
	RepoURL     string `json:"repo_url,omitempty"`
	MountPath   string `json:"mount_path"`
	Ref         string `json:"ref,omitempty"`
	Mode        string `json:"mode"`
	CreatedAt   string `json:"created_at"`
}

const (
	EnvKindLocalDir      = "local_dir"
	EnvKindRemoteSandbox = "remote_sandbox"
)

type Environment struct {
	ID                     string `json:"id"`
	WorkspaceID            string `json:"workspace_id"`
	Kind                   string `json:"kind"`
	RootPath               string `json:"root_path,omitempty"`
	RootDev                uint64 `json:"root_dev,omitempty"`
	OwnerPrincipal         string `json:"owner_principal,omitempty"`
	RemotePrincipal        string `json:"remote_principal,omitempty"`
	DriverName             string `json:"driver_name,omitempty"`
	SandboxID              string `json:"sandbox_id,omitempty"`
	RemoteRef              string `json:"remote_ref,omitempty"`
	EgressProfile          string `json:"egress_profile,omitempty"`
	RepoRef                string `json:"repo_ref,omitempty"`
	LastSnapshotID         string `json:"last_snapshot_id,omitempty"`
	LastPromotedSnapshotID string `json:"last_promoted_snapshot_id,omitempty"`
	SnapshotPending        bool   `json:"snapshot_pending,omitempty"`
	State                  string `json:"state"`
	DegradedSince          string `json:"degraded_since,omitempty"`
	LastError              string `json:"last_error,omitempty"`
	WorkLost               bool   `json:"work_lost,omitempty"`
	WorkLostKind           string `json:"work_lost_kind,omitempty"`
	WorkLostSummary        string `json:"work_lost_summary,omitempty"`
	WorkLostAt             string `json:"work_lost_at,omitempty"`
	CreatedAt              string `json:"created_at"`
	UpdatedAt              string `json:"updated_at"`

	// Sleep-tier state (all empty or zero unless [sandbox.sleep].tiers is set).
	// FilesystemGenerationID mirrors the active sleep_generations row; the row,
	// never this column or any driver-side file, is the single-use authority.
	SleepTier              string `json:"sleep_tier,omitempty"`
	FilesystemGenerationID string `json:"filesystem_generation_id,omitempty"`
	SuspendedSnapshotID    string `json:"suspended_snapshot_id,omitempty"`
	SuspendedAt            string `json:"suspended_at,omitempty"`
	TierEnteredAt          string `json:"tier_entered_at,omitempty"`
	HeldMemoryBytes        int64  `json:"held_memory_bytes,omitempty"`
	HeldDiskBytes          int64  `json:"held_disk_bytes,omitempty"`
	PlacementKey           string `json:"placement_key,omitempty"`
	SleepSeq               int64  `json:"sleep_seq,omitempty"`
	LastWakePath           string `json:"last_wake_path,omitempty"`
	DemotionReason         string `json:"demotion_reason,omitempty"`
	// DemotionState is "in_progress" while a demotion (yoke- or provider-initiated)
	// is moving data; the recorded tier and generation stay unchanged until the
	// commit. It only counts while DemotionGenerationID equals
	// FilesystemGenerationID (generations are never reused, so a leftover marker
	// from an earlier generation never reads as live); see Demoting.
	DemotionState            string               `json:"demotion_state,omitempty"`
	DemotionTargetTier       string               `json:"demotion_target_tier,omitempty"`
	DemotionStartedAt        string               `json:"demotion_started_at,omitempty"`
	DemotionGenerationID     string               `json:"demotion_generation_id,omitempty"`
	DemotionInProgressReason string               `json:"demotion_in_progress_reason,omitempty"`
	Demotion                 *EnvironmentDemotion `json:"demotion,omitempty"`
	SleepFallbackReason      string               `json:"sleep_fallback_reason,omitempty"`
}

// EnvironmentDemotion is the read-only API projection of an in-progress sleep
// demotion on Environment (present only while Environment.Demoting() is true).
type EnvironmentDemotion struct {
	State      string `json:"state"`
	TargetTier string `json:"target_tier"`
	Reason     string `json:"reason,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
}

// RemoteAgentEnvironment pairs a non-retired remote-placed Agent with its active Environment.
type RemoteAgentEnvironment struct {
	Agent       Agent       `json:"agent"`
	Environment Environment `json:"environment"`
}

type WorkspaceMount struct {
	ID                   int64  `json:"id"`
	AgentID              string `json:"agent_id"`
	WorkspaceID          string `json:"workspace_id"`
	EnvironmentID        string `json:"environment_id,omitempty"`
	RootPath             string `json:"root_path,omitempty"`
	IsolationLevel       string `json:"isolation_level"`
	AccessMode           string `json:"access_mode"`
	RWPathsJSON          string `json:"rw_paths_json,omitempty"`
	ROPathsJSON          string `json:"ro_paths_json,omitempty"`
	DeniedPathsJSON      string `json:"denied_paths_json,omitempty"`
	ForkedFromSnapshotID string `json:"forked_from_snapshot_id,omitempty"`
	Active               bool   `json:"active"`
	CreatedAt            string `json:"created_at"`
	UpdatedAt            string `json:"updated_at"`
}

type ExternalLink struct {
	ID         string `json:"id"`
	AgentID    string `json:"agent_id,omitempty"`
	TaskID     string `json:"task_id,omitempty"`
	Provider   string `json:"provider"`
	EntityType string `json:"entity_type"`
	ExternalID string `json:"external_id"`
	URL        string `json:"url,omitempty"`
	Relation   string `json:"relation,omitempty"`
	CreatedAt  string `json:"created_at"`
}

// WorkLostNotice records an unsnapshotted remote work-loss event persisted in outbox/environment metadata.
type WorkLostNotice struct {
	AgentID     string `json:"agent_id"`
	Kind        string `json:"kind"`
	WorkspaceID string `json:"workspace_id,omitempty"`
	SandboxID   string `json:"sandbox_id,omitempty"`
	Error       string `json:"error,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
}

// AgentAutoRetry describes the current per-agent auto-retry backoff state for a
// transient/driver-unavailable launch_failed blocked episode.
type AgentAutoRetry struct {
	Attempts    int    `json:"attempts"`
	MaxAttempts int    `json:"max_attempts"`
	NextRetryAt string `json:"next_retry_at,omitempty"`
	Cause       string `json:"cause,omitempty"`
	DriverName  string `json:"driver_name,omitempty"`
}

type AgentDetail struct {
	Agent           Agent            `json:"agent"`
	Session         *SessionIndexRow `json:"session,omitempty"`
	Process         *Process         `json:"process,omitempty"`
	Hold            *AgentHold       `json:"hold,omitempty"`
	Tags            []Tag            `json:"tags"`
	ExternalLinks   []ExternalLink   `json:"external_links"`
	Edges           []AgentEdge      `json:"edges"`
	Mount           *WorkspaceMount  `json:"mount,omitempty"`
	Environment     *Environment     `json:"environment,omitempty"`
	AutoRetry       *AgentAutoRetry  `json:"auto_retry,omitempty"`
	WorkLost        bool             `json:"work_lost,omitempty"`
	WorkLostSummary string           `json:"work_lost_summary,omitempty"`
	CurrentTurnSeq  int              `json:"current_turn_seq,omitempty"`
	Tasks           []Task           `json:"tasks"`
}

type AgentTreeNode struct {
	Agent    Agent            `json:"agent"`
	Tags     []string         `json:"tags,omitempty"`
	Depth    int              `json:"depth"`
	Children []*AgentTreeNode `json:"children,omitempty"`
}

type AgentSummary struct {
	ID    string     `json:"id"`
	Name  string     `json:"name"`
	State AgentState `json:"state"`
}

type ExternalLinkMatch struct {
	Link  ExternalLink `json:"link"`
	Agent *Agent       `json:"agent,omitempty"`
}

type SpecSummary struct {
	Ref          string   `json:"ref"`
	Name         string   `json:"name"`
	Hash         string   `json:"hash"`
	Description  string   `json:"description,omitempty"`
	Dirty        bool     `json:"dirty"`
	Harnesses    []string `json:"harnesses,omitempty"`
	MinIsolation string   `json:"min_isolation,omitempty"`
	MaySpawn     bool     `json:"may_spawn"`
}

type ResolvedRef struct {
	Ref       string              `json:"ref"`
	Kind      string              `json:"kind"` // agent | task | session | workspace | tag | link | spec
	ID        string              `json:"id"`
	Canonical string              `json:"canonical"`
	Agent     *Agent              `json:"agent,omitempty"`
	Agents    []AgentSummary      `json:"agents,omitempty"`
	Task      *Task               `json:"task,omitempty"`
	Session   *SessionIndexRow    `json:"session,omitempty"`
	Workspace *Workspace          `json:"workspace,omitempty"`
	Tag       *Tag                `json:"tag,omitempty"`
	Link      *ExternalLink       `json:"link,omitempty"`
	Spec      *SpecSummary        `json:"spec,omitempty"`
	Matches   []ExternalLinkMatch `json:"matches,omitempty"`
}
