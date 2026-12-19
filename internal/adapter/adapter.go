package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/tchoi2/yoke/internal/executor"
)

var (
	// ErrTurnActive is returned when a non-steer delivery arrives while a turn is active.
	ErrTurnActive = errors.New("agent turn is currently active")
	// ErrNotAwake is returned when an operation requires a live awake worker process.
	ErrNotAwake = errors.New("agent worker is not awake")
	// ErrUnsupportedCapability is returned when a harness does not support the requested capability.
	ErrUnsupportedCapability = errors.New("harness does not support requested capability")
	// ErrPermissionNotFound is returned when responding to an unknown or already-resolved permission request.
	ErrPermissionNotFound = errors.New("permission request not found")
)

// EventSink receives normalized C6 events and C8 delta usage records during RunTask.
type EventSink interface {
	EmitEvent(ev Event)
	EmitUsage(u UsageRecord)
}

// CallbackSink adapts plain functions to EventSink.
type CallbackSink struct {
	OnEvent func(ev Event)
	OnUsage func(u UsageRecord)
}

func (s CallbackSink) EmitEvent(ev Event) {
	if s.OnEvent != nil {
		s.OnEvent(ev)
	}
}

func (s CallbackSink) EmitUsage(u UsageRecord) {
	if s.OnUsage != nil {
		s.OnUsage(u)
	}
}

// DeliveryMode controls how an inbound message relates to an active turn (D6.4).
type DeliveryMode string

const (
	ModeSteer    DeliveryMode = "steer"
	ModeFollowUp DeliveryMode = "follow_up"
	ModePark     DeliveryMode = "park"
)

// DeliveryUrgency controls whether a message wakes a non-active agent (D6.4).
type DeliveryUrgency string

const (
	UrgencyImmediate DeliveryUrgency = "immediate"
	UrgencyBatch     DeliveryUrgency = "batch"
	UrgencyPassive   DeliveryUrgency = "passive"
)

// WakeMode controls how StartOrWake hydrates a session.
type WakeMode string

const (
	WakeModeAuto   WakeMode = "auto"
	WakeModeFresh  WakeMode = "fresh"
	WakeModeResume WakeMode = "resume"
)

// StartOrWakeReq configures spawning or waking a harness worker process.
type StartOrWakeReq struct {
	AgentID         string                     `json:"agent_id"`
	SessionID       string                     `json:"session_id"`
	NativeSessionID string                     `json:"native_session_id,omitempty"`
	SessionKey      string                     `json:"session_key,omitempty"`
	Title           string                     `json:"title,omitempty"`
	WorkDir         string                     `json:"work_dir"`
	WakeMode        WakeMode                   `json:"wake_mode,omitempty"`
	Policy          PolicyProfile              `json:"policy"`
	BlockedEnv      []string                   `json:"blocked_env,omitempty"`
	HolderID        string                     `json:"holder_id,omitempty"`
	Role            string                     `json:"role,omitempty"`
	Executor        executor.WorkspaceExecutor `json:"-"`
	Transport       HarnessTransport           `json:"-"`
	MemoryDir       string                     `json:"-"`
}

// StartOrWakeResp describes the live worker acquired by StartOrWake.
type StartOrWakeResp struct {
	NativeSessionID string `json:"native_session_id"`
	SessionKey      string `json:"session_key"`
	LeaseToken      int64  `json:"lease_token"`
	PID             int    `json:"pid"`
	Resumed         bool   `json:"resumed"`
}

// InboxMessage represents one queued item coalesced into a RunTask batch.
type InboxMessage struct {
	ID             string          `json:"id,omitempty"`
	SenderID       string          `json:"sender_id,omitempty"`
	Mode           DeliveryMode    `json:"mode,omitempty"`
	Urgency        DeliveryUrgency `json:"urgency,omitempty"`
	Body           string          `json:"body"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	DedupeKey      string          `json:"dedupe_key,omitempty"`
	// Kind is empty for user/peer messages and MessageKind* for control-plane notices.
	Kind string `json:"kind,omitempty"`
	// Notice carries the structured fields of a control-plane notice (Kind != "").
	Notice *NoticeMeta `json:"notice,omitempty"`
}

// RunTaskReq starts one turn on an awake agent worker.
type RunTaskReq struct {
	AgentID        string         `json:"agent_id"`
	TaskID         string         `json:"task_id"`
	SessionID      string         `json:"session_id,omitempty"`
	IdempotencyKey string         `json:"idempotency_key,omitempty"`
	Prompt         string         `json:"prompt,omitempty"`
	InboxBatch     []InboxMessage `json:"inbox_batch,omitempty"`
}

// DeliverReq delivers an inbound message to an agent using orthogonal (Mode, Urgency).
type DeliverReq struct {
	AgentID        string          `json:"agent_id"`
	Mode           DeliveryMode    `json:"mode"`
	Urgency        DeliveryUrgency `json:"urgency"`
	Body           string          `json:"body"`
	InboxItemID    int64           `json:"inbox_item_id,omitempty"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	DedupeKey      string          `json:"dedupe_key,omitempty"`
}

// PermissionBehavior is the decision returned for a host-mediated tool permission prompt.
type PermissionBehavior string

const (
	PermissionAllow PermissionBehavior = "allow"
	PermissionDeny  PermissionBehavior = "deny"
)

// PermissionDecision answers a pending PermissionRequest.
type PermissionDecision struct {
	AgentID      string             `json:"agent_id"`
	RequestID    string             `json:"request_id"`
	Behavior     PermissionBehavior `json:"behavior"`
	Reason       string             `json:"reason,omitempty"`
	UpdatedInput json.RawMessage    `json:"updated_input,omitempty"`
}

// AttachPTYReq requests an interactive PTY handoff for a session.
type AttachPTYReq struct {
	AgentID         string        `json:"agent_id"`
	SessionID       string        `json:"session_id,omitempty"`
	NativeSessionID string        `json:"native_session_id"`
	SessionKey      string        `json:"session_key,omitempty"`
	WorkDir         string        `json:"work_dir"`
	Policy          PolicyProfile `json:"policy"`
	HolderID        string        `json:"holder_id,omitempty"`
	Stdin           io.Reader     `json:"-"`
	Stdout          io.Writer     `json:"-"`
	Stderr          io.Writer     `json:"-"`
}

// ForkReq creates an isolated conversation branch under a caller-chosen deterministic UUID.
type ForkReq struct {
	AgentID        string           `json:"agent_id,omitempty"`
	SourceNativeID string           `json:"source_native_id"`
	TargetNativeID string           `json:"target_native_id"`
	WorkDir        string           `json:"work_dir"`
	Policy         PolicyProfile    `json:"policy"`
	Prompt         string           `json:"prompt,omitempty"`
	AtTurn         int              `json:"at_turn,omitempty"`
	Transport      HarnessTransport `json:"-"`
}

// ForkResp returns the created native session ID.
type ForkResp struct {
	NativeSessionID string `json:"native_session_id"`
}

// HarnessAdapter is the canonical Contract C1 seam for Mode B external harness workers.
type HarnessAdapter interface {
	Descriptor() HarnessDescriptor
	StartOrWake(ctx context.Context, req StartOrWakeReq) (StartOrWakeResp, error)
	RunTask(ctx context.Context, req RunTaskReq, sink EventSink) (TaskOutcome, error)
	Deliver(ctx context.Context, req DeliverReq) error
	Interrupt(ctx context.Context, agentID string, expectedTurn int) error
	CancelTask(ctx context.Context, agentID, taskID string) error
	Terminate(ctx context.Context, agentID string) error
	RespondPermission(ctx context.Context, dec PermissionDecision) error
	Sleep(ctx context.Context, agentID string) error
	AttachPTY(ctx context.Context, req AttachPTYReq) error
	Fork(ctx context.Context, req ForkReq) (ForkResp, error)
}
