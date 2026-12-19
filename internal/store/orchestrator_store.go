package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/authz"
)

// LeaderLeaseKey is the singleton session_leases key elected by the active orchestrator.
const LeaderLeaseKey = "orchestrator:leader"

// LeaderFence binds leader-owned store mutations to a valid (holder_id, fence_token) lease row.
type LeaderFence struct {
	LeaseKey   string
	HolderID   string
	FenceToken int64
}

// SpecBlob is a content-addressed AgentSpec raw payload persisted across daemon restarts.
type SpecBlob struct {
	Hash      string `json:"hash"` // full 64-hex SHA-256
	Name      string `json:"name"`
	Raw       []byte `json:"raw"`
	Source    string `json:"source,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
}

// WakeTimer represents a durable scheduled wake/flush/sleep/timeout event.
type WakeTimer struct {
	ID          int64  `json:"id"`
	AgentID     string `json:"agent_id"`
	Kind        string `json:"kind"` // wake | batch_flush | idle_sleep | blocked_timeout
	WakeAt      string `json:"wake_at"`
	DedupeKey   string `json:"dedupe_key,omitempty"`
	PayloadJSON string `json:"payload_json,omitempty"`
	FiredAt     string `json:"fired_at,omitempty"`
	CreatedAt   string `json:"created_at"`
}

// OutboxItem represents a transactional side-effect row dispatched idempotently after commit.
type OutboxItem struct {
	ID          int64  `json:"id"`
	Kind        string `json:"kind"` // tracker_event | parent_report | blocked_notice
	DedupeKey   string `json:"dedupe_key,omitempty"`
	PayloadJSON string `json:"payload_json"`
	Attempts    int    `json:"attempts"`
	NextRetryAt string `json:"next_retry_at"`
	SentAt      string `json:"sent_at,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	CreatedAt   string `json:"created_at"`
}

// Approval represents a single-use Zone 1 approval/input nonce bound to (agent_id, adapter_request_id, fence_token).
type Approval struct {
	Nonce             string `json:"nonce"`
	AgentID           string `json:"agent_id"`
	OwnerPrincipal    string `json:"owner_principal,omitempty"`
	SessionID         string `json:"session_id,omitempty"`
	TurnSeq           int    `json:"turn_seq,omitempty"`
	FenceToken        int64  `json:"fence_token,omitempty"`
	AdapterRequestID  string `json:"adapter_request_id"`
	Kind              string `json:"kind"` // approval | input
	Summary           string `json:"summary,omitempty"`
	ExpiresAt         string `json:"expires_at"`
	ResolvedAt        string `json:"resolved_at,omitempty"`
	Decision          string `json:"decision,omitempty"`
	ApproverID        string `json:"approver_id,omitempty"`
	ApproverPrincipal string `json:"approver_principal,omitempty"`
	ApproverTransport string `json:"approver_transport,omitempty"`
	ApproverUID       int    `json:"approver_uid"`
	ApproverPID       int    `json:"approver_pid,omitempty"`
	ApproverSurface   string `json:"approver_surface,omitempty"`
	CreatedAt         string `json:"created_at"`
}

// ApprovalResolutionMeta records server-derived provenance for an approval resolution.
type ApprovalResolutionMeta struct {
	ApproverID        string
	ApproverPrincipal string
	Transport         string // unix | tcp
	PeerUID           int    // SO_PEERCRED UID on unix (-1 on tcp/unknown)
	PeerPID           int    // SO_PEERCRED PID on unix (0 on tcp/unknown)
	Surface           string // cli | web | tui
}

// HardMaxSpawnDepth is the non-overridable Zone 1 maximum agent spawn nesting depth.
const HardMaxSpawnDepth = 4

// SpawnGuardrailLimits defines Zone 1 spawn ceilings enforced atomically in SpawnManagedAgent.
type SpawnGuardrailLimits struct {
	ParentMaySpawn  bool
	MaxDepth        int
	MaxFanoutActive int
	MaxFanoutTotal  int
	MaxSpawnsPerMin int
	CarveFromParent bool
	DailyBudgetUSD  float64
}

// SpawnManagedAgentReq configures an atomic fenced managed agent spawn.
type SpawnManagedAgentReq struct {
	Agent                  Agent
	ParentID               string
	WorkDir                string
	EnvironmentKind        string // "" / "local_dir" | "remote_sandbox"
	DriverName             string
	WorkspaceID            string
	RemoteRef              string
	RemotePrincipal        string
	EgressProfile          string
	RepoRef                string
	IsolationLevel         string
	AccessMode             string
	RWPaths                []string
	ROPaths                []string
	DeniedPaths            []string
	FoundingTask           *Task
	InitialPrompt          string
	InitialSenderID        string
	InitialSenderPrincipal string
	InitialIdempotencyKey  string
	Guardrails             SpawnGuardrailLimits
}

// RecordBlockedReq commits an agent's blocked state, optional single-use approval nonce,
// optional blocked_timeout timer, optional parent inbox wake, and outbox rows in one fenced tx.
type RecordBlockedReq struct {
	Nonce            string
	AgentID          string
	SessionID        string
	AdapterRequestID string
	Kind             string
	Summary          string
	PayloadJSON      string
	TurnSeq          int
	ApprovalTTL      time.Duration
	MintApproval     bool
	BlockedTimeoutAt time.Time
	ParentInboxReq   *EnqueueInboxReq
	OutboxItems      []OutboxItem
}

// EnqueueInboxReq configures atomic inbox enqueue + wake timer scheduling.
type EnqueueInboxReq struct {
	AgentID         string
	SenderID        string
	SenderPrincipal string
	Mode            string // steer | follow_up | park | report
	Urgency         string // immediate | batch | passive
	IdempotencyKey  string
	DedupeKey       string
	Body            string
	TaskID          string        // optional pre-created task ID for this inbox item
	Debounce        time.Duration // 0ms for direct human input
	BatchWindow     time.Duration
	BatchQuorum     int
}

// CommitTurnOutcomeReq commits an agent's post-turn state, cost delta, optional task,
// idle_sleep timer, and outbound outbox items in one atomic transaction.
type CommitTurnOutcomeReq struct {
	AgentID             string
	State               AgentState
	IdleWarmUntil       time.Time
	DeltaCostUSD        float64
	DeltaTokens         int64
	CostCapacityBilled  bool
	CostCapacityModel   string
	CostUntracked       bool
	CostUntrackedModel  string
	CostUntrackedReason string
	UsageModel          string
	UsageSessionID      string
	UsagePrincipal      string
	UsageInputTokens    int
	UsageCachedTokens   int
	UsageOutputTokens   int
	UsageDedupeKey      string
	Blocked             bool
	BlockedKind         string
	BlockedPayloadJSON  string
	BlockedAt           time.Time
	Task                *Task
	ExtraTasks          []Task
	ScheduleIdleSleep   bool
	OutboxItems         []OutboxItem
}

// AgentSession represents one durable session episode under a durable Agent and sticky spec_pin.
type AgentSession struct {
	ID              string `json:"id"`
	AgentID         string `json:"agent_id"`
	Harness         string `json:"harness"`
	NativeSessionID string `json:"native_session_id,omitempty"`
	SpecPin         string `json:"spec_pin,omitempty"`
	Status          string `json:"status"` // active | rolled_over | closed
	RecordedTokens  int64  `json:"recorded_tokens"`
	RolloverSummary string `json:"rollover_summary,omitempty"`
	ParentSessionID string `json:"parent_session_id,omitempty"`
	IdempotencyKey  string `json:"idempotency_key,omitempty"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
	EndedAt         string `json:"ended_at,omitempty"`
}

// CommitRolloverReq atomically rolls over an agent's active session to a single new session episode.
type CommitRolloverReq struct {
	AgentID                string
	OldSessionID           string
	NewSessionID           string
	TargetHarness          string
	Summary                string
	SummaryModel           string
	SummaryInputTokens     int64
	SummaryOutputTokens    int64
	SummaryCachedTokens    int64
	SummaryCostUSD         float64
	CostAlreadyRecorded    bool
	IdempotencyKey         string
	MatchPending           bool
	ExpectedPendingMode    string
	ExpectedPendingHarness string
	ExpectedPendingReason  string
}

// ControlPlaneUsageReq records control-plane provider spend (e.g. C4 rollover summary) idempotently.
type ControlPlaneUsageReq struct {
	AgentID         string
	SessionID       string
	ParentSessionID string
	Principal       string
	Kind            string
	Model           string
	InputTokens     int64
	CachedTokens    int64
	OutputTokens    int64
	CostUSD         float64
	DedupeKey       string
}

const orchestratorSchemaSQL = `
CREATE TABLE IF NOT EXISTS wake_timers (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id     TEXT NOT NULL REFERENCES agents(id),
    kind         TEXT NOT NULL CHECK (kind IN ('wake','batch_flush','idle_sleep','blocked_timeout')),
    wake_at      TEXT NOT NULL,
    dedupe_key   TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    fired_at     TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wake_timers_due ON wake_timers(fired_at, wake_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_wake_timers_active_dedupe
    ON wake_timers(agent_id, kind, dedupe_key) WHERE fired_at = '' AND dedupe_key <> '';

CREATE TABLE IF NOT EXISTS approvals (
    nonce              TEXT PRIMARY KEY,
    agent_id           TEXT NOT NULL REFERENCES agents(id),
    session_id         TEXT NOT NULL DEFAULT '',
    turn_seq           INTEGER NOT NULL DEFAULT 0,
    fence_token        INTEGER NOT NULL DEFAULT 0,
    adapter_request_id TEXT NOT NULL,
    kind               TEXT NOT NULL CHECK (kind IN ('approval','input')),
    summary            TEXT NOT NULL DEFAULT '',
    expires_at         TEXT NOT NULL,
    resolved_at        TEXT NOT NULL DEFAULT '',
    decision           TEXT NOT NULL DEFAULT '',
    approver_id        TEXT NOT NULL DEFAULT '',
    approver_transport TEXT NOT NULL DEFAULT '',
    approver_uid       INTEGER NOT NULL DEFAULT -1,
    approver_pid       INTEGER NOT NULL DEFAULT 0,
    approver_surface   TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_agent_open ON approvals(agent_id, resolved_at);

CREATE TABLE IF NOT EXISTS outbox (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind          TEXT NOT NULL CHECK (kind IN ('tracker_event','parent_report','blocked_notice')),
    dedupe_key    TEXT NOT NULL DEFAULT '',
    payload_json  TEXT NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0,
    next_retry_at TEXT NOT NULL,
    sent_at       TEXT NOT NULL DEFAULT '',
    last_error    TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox(sent_at, next_retry_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_dedupe ON outbox(kind, dedupe_key) WHERE dedupe_key <> '';

CREATE TABLE IF NOT EXISTS spawn_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    subtree_root_id TEXT NOT NULL,
    parent_agent_id TEXT NOT NULL,
    child_agent_id  TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_spawn_events_root_time ON spawn_events(subtree_root_id, created_at);

CREATE TABLE IF NOT EXISTS spec_blobs (
    hash       TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    raw        BLOB NOT NULL,
    source     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_spec_blobs_name ON spec_blobs(name);

CREATE TABLE IF NOT EXISTS agent_sessions (
    id                TEXT PRIMARY KEY,
    agent_id          TEXT NOT NULL REFERENCES agents(id),
    harness           TEXT NOT NULL,
    native_session_id TEXT NOT NULL DEFAULT '',
    spec_pin          TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','rolled_over','closed')),
    recorded_tokens   INTEGER NOT NULL DEFAULT 0,
    rollover_summary  TEXT NOT NULL DEFAULT '',
    parent_session_id TEXT NOT NULL DEFAULT '',
    idempotency_key   TEXT NOT NULL DEFAULT '',
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    ended_at          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_agent ON agent_sessions(agent_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_sessions_idem
    ON agent_sessions(agent_id, idempotency_key) WHERE idempotency_key <> '';

CREATE INDEX IF NOT EXISTS idx_inbox_agent_dedupe
    ON inbox(agent_id, state, dedupe_key) WHERE state = 'queued' AND dedupe_key <> '';

CREATE TABLE IF NOT EXISTS agent_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id   TEXT NOT NULL REFERENCES agents(id),
    kind       TEXT NOT NULL,
    summary    TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_events_agent ON agent_events(agent_id, id DESC);

-- agent_notices records control-plane notices (wake/environment, rollover) as their own
-- structured entries, never as user text. notice_key makes a re-dispatched notice idempotent.
CREATE TABLE IF NOT EXISTS agent_notices (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id          TEXT NOT NULL REFERENCES agents(id),
    notice_key        TEXT NOT NULL,
    kind              TEXT NOT NULL,
    subkind           TEXT NOT NULL DEFAULT '',
    sender            TEXT NOT NULL DEFAULT 'control_plane',
    session_id        TEXT NOT NULL DEFAULT '',
    task_id           TEXT NOT NULL DEFAULT '',
    text              TEXT NOT NULL,
    tier              TEXT NOT NULL DEFAULT '',
    wake_path         TEXT NOT NULL DEFAULT '',
    fallback_reason   TEXT NOT NULL DEFAULT '',
    snapshot_restored INTEGER NOT NULL DEFAULT 0,
    setup_ran         INTEGER NOT NULL DEFAULT 0,
    ignored_dirs_json TEXT NOT NULL DEFAULT '[]',
    created_at        TEXT NOT NULL,
    UNIQUE(agent_id, notice_key)
);
CREATE INDEX IF NOT EXISTS idx_agent_notices_agent ON agent_notices(agent_id, id DESC);

CREATE TABLE IF NOT EXISTS agy_conversation_guards (
    conversation_id     TEXT PRIMARY KEY,
    agent_id            TEXT NOT NULL DEFAULT '',
    custom_agent_name   TEXT NOT NULL,
    tool_whitelist_json TEXT NOT NULL,
    main_blob_sha256    TEXT NOT NULL DEFAULT '',
    agy_version         TEXT NOT NULL DEFAULT '',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_holds (
    agent_id           TEXT PRIMARY KEY REFERENCES agents(id),
    hold_id            TEXT NOT NULL,
    wrapper_pid        INTEGER NOT NULL DEFAULT 0,
    wrapper_start_time INTEGER NOT NULL DEFAULT 0,
    child_pid          INTEGER NOT NULL DEFAULT 0,
    child_start_time   INTEGER NOT NULL DEFAULT 0,
    pid_ns_inode       TEXT NOT NULL DEFAULT '',
    native_session_id  TEXT NOT NULL DEFAULT '',
    workdir            TEXT NOT NULL DEFAULT '',
    ttl_seconds        INTEGER NOT NULL DEFAULT 30,
    held_at            TEXT NOT NULL,
    heartbeat_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_turn_checkpoints (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id          TEXT NOT NULL REFERENCES agents(id),
    session_id        TEXT NOT NULL DEFAULT '',
    native_session_id TEXT NOT NULL DEFAULT '',
    task_id           TEXT NOT NULL DEFAULT '',
    turn_number       INTEGER NOT NULL,
    prompt            TEXT NOT NULL DEFAULT '',
    snapshot_id       TEXT NOT NULL DEFAULT '',
    workspace_id      TEXT NOT NULL DEFAULT '',
    created_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_turn_checkpoints_agent_sess ON agent_turn_checkpoints(agent_id, session_id, turn_number DESC);

CREATE TABLE IF NOT EXISTS agent_rewinds (
    id                  TEXT PRIMARY KEY,
    agent_id            TEXT NOT NULL REFERENCES agents(id),
    mode                TEXT NOT NULL CHECK (mode IN ('code','conversation','both')),
    target_turn         INTEGER NOT NULL DEFAULT 0,
    target_snapshot_id  TEXT NOT NULL DEFAULT '',
    from_snapshot_id    TEXT NOT NULL DEFAULT '',
    to_snapshot_id      TEXT NOT NULL DEFAULT '',
    from_session_id     TEXT NOT NULL DEFAULT '',
    to_session_id       TEXT NOT NULL DEFAULT '',
    from_native_session TEXT NOT NULL DEFAULT '',
    to_native_session   TEXT NOT NULL DEFAULT '',
    discarded_unsnap     INTEGER NOT NULL DEFAULT 0,
    pre_undo_snapshot_id TEXT NOT NULL DEFAULT '',
    created_at           TEXT NOT NULL,
    undone_at            TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agent_rewinds_agent ON agent_rewinds(agent_id, created_at DESC);

-- driver_runs is append-only and intentionally unpruned (tiny row footprint)
-- so long-lived daemons never forget prior own-generated run IDs across restarts.
CREATE TABLE IF NOT EXISTS driver_runs (
    driver_name TEXT NOT NULL,
    run_id      TEXT NOT NULL,
    origin      TEXT NOT NULL DEFAULT 'configured',
    created_at  TEXT NOT NULL,
    PRIMARY KEY (driver_name, run_id)
);
`

func migrateOrchestratorSchema(db *sql.DB) error {
	alterStmts := []string{
		`ALTER TABLE agents ADD COLUMN spec_pin TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agents ADD COLUMN depth INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE agents ADD COLUMN allocated_child_budget_usd REAL NOT NULL DEFAULT 0.0`,
		`ALTER TABLE agents ADD COLUMN blocked_kind TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agents ADD COLUMN blocked_payload_json TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agents ADD COLUMN blocked_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agents ADD COLUMN idle_warm_until TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agents ADD COLUMN pending_rollover_mode TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agents ADD COLUMN pending_rollover_harness TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agents ADD COLUMN pending_rollover_reason TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agents ADD COLUMN cost_capacity_billed INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE agents ADD COLUMN cost_capacity_models TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agents ADD COLUMN cost_untracked INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE agents ADD COLUMN cost_untracked_models TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE inbox ADD COLUMN available_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE inbox ADD COLUMN fail_reason TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alterStmts {
		if _, err := db.Exec(stmt); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return fmt.Errorf("orchestrator alter (%s): %w", stmt, err)
			}
		}
	}
	if err := migrateInboxStateCheckAllowFailed(db); err != nil {
		return fmt.Errorf("migrate inbox state check: %w", err)
	}
	if _, err := db.Exec(orchestratorSchemaSQL); err != nil {
		return fmt.Errorf("create orchestrator schema: %w", err)
	}
	postAlterStmts := []string{
		`ALTER TABLE approvals ADD COLUMN fence_token INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE approvals ADD COLUMN approver_transport TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE approvals ADD COLUMN approver_uid INTEGER NOT NULL DEFAULT -1`,
		`ALTER TABLE approvals ADD COLUMN approver_pid INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE approvals ADD COLUMN approver_surface TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agent_sessions ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE usage_ledger ADD COLUMN dedupe_key TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN driver_name TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN sandbox_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN egress_profile TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN repo_ref TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN last_snapshot_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN last_promoted_snapshot_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN snapshot_pending INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE environments ADD COLUMN last_error TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN work_lost INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE environments ADD COLUMN work_lost_kind TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN work_lost_summary TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN work_lost_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN root_dev INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE environments ADD COLUMN degraded_reason TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN sleep_tier TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN filesystem_generation_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN suspended_snapshot_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN suspended_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN tier_entered_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN held_memory_bytes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE environments ADD COLUMN held_disk_bytes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE environments ADD COLUMN placement_key TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN sleep_seq INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE environments ADD COLUMN last_wake_path TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN demotion_reason TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN demotion_state TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN demotion_target_tier TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN demotion_started_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN demotion_generation_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN demotion_in_progress_reason TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environments ADD COLUMN sleep_fallback_reason TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE inbox ADD COLUMN task_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agent_holds ADD COLUMN wrapper_start_time INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE agent_holds ADD COLUMN child_start_time INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE agent_holds ADD COLUMN pid_ns_inode TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tasks ADD COLUMN snapshot_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agent_rewinds ADD COLUMN pre_undo_snapshot_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE driver_runs ADD COLUMN origin TEXT NOT NULL DEFAULT 'configured'`,
		`ALTER TABLE agy_conversation_guards ADD COLUMN main_blob_sha256 TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agy_conversation_guards ADD COLUMN agy_version TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agent_notices ADD COLUMN wake_path TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE agent_notices ADD COLUMN fallback_reason TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range postAlterStmts {
		if _, err := db.Exec(stmt); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return fmt.Errorf("orchestrator post-alter (%s): %w", stmt, err)
			}
		}
	}
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_usage_ledger_dedupe ON usage_ledger(dedupe_key) WHERE dedupe_key <> ''`); err != nil {
		return fmt.Errorf("create usage_ledger dedupe index: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environments_kind_remote ON environments(kind, remote_ref)`); err != nil {
		return fmt.Errorf("create environments kind/remote index: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environments_work_lost ON environments(work_lost) WHERE work_lost <> 0`); err != nil {
		return fmt.Errorf("create environments work_lost index: %w", err)
	}
	if _, err := db.Exec(sleepGenerationsSchemaSQL); err != nil {
		return fmt.Errorf("create sleep_generations schema: %w", err)
	}
	if err := migrateSleepGenerationsSchema(db); err != nil {
		return fmt.Errorf("migrate sleep_generations schema: %w", err)
	}
	return nil
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return len(s) > 0
}

// assertLeaderFenceTx verifies inside the active SQL transaction that the singleton orchestrator
// lease still matches (holder_id, fence_token) and has not expired. Using a no-op UPDATE acquires
// the row/writer lock immediately in both SQLite and Postgres using standard ANSI SQL.
func assertLeaderFenceTx(tx *sql.Tx, fence LeaderFence, nowStr string) error {
	if strings.TrimSpace(fence.HolderID) == "" || fence.FenceToken <= 0 {
		return ErrLeaseLost
	}
	key := strings.TrimSpace(fence.LeaseKey)
	if key == "" {
		key = LeaderLeaseKey
	}
	res, err := tx.Exec(`
		UPDATE session_leases
		SET expires_at = expires_at
		WHERE session_key = ? AND holder_id = ? AND fence_token = ? AND expires_at >= ?`,
		key, fence.HolderID, fence.FenceToken, nowStr,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLeaseLost
	}
	return nil
}

// PutSpecBlob persists content-addressed AgentSpec raw bytes idempotently by full 64-hex SHA-256.
func (d *DaemonStore) PutSpecBlob(blob SpecBlob, now time.Time) error {
	hash := strings.ToLower(strings.TrimSpace(blob.Hash))
	if len(hash) != 64 || !isLowerHex(hash) {
		return fmt.Errorf("put spec blob: invalid 64-hex hash %q", blob.Hash)
	}
	name := strings.TrimSpace(blob.Name)
	if name == "" {
		return fmt.Errorf("put spec blob: empty name")
	}
	if len(blob.Raw) == 0 {
		return fmt.Errorf("put spec blob: empty raw bytes")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	createdAt := blob.CreatedAt
	if createdAt == "" {
		createdAt = formatLeaseTime(now)
	}
	_, err := d.db.Exec(`
		INSERT INTO spec_blobs (hash, name, raw, source, created_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(hash) DO UPDATE SET
			source = CASE WHEN excluded.source NOT LIKE '%:dirty' AND excluded.source <> '' THEN excluded.source ELSE spec_blobs.source END`,
		hash, name, blob.Raw, strings.TrimSpace(blob.Source), createdAt,
	)
	return err
}

// DeleteSpecBlob deletes a content-addressed spec blob by exact 64-hex hash (used for import rollback).
func (d *DaemonStore) DeleteSpecBlob(hash string) error {
	h := strings.ToLower(strings.TrimSpace(hash))
	if len(h) != 64 || !isLowerHex(h) {
		return nil
	}
	_, err := d.db.Exec(`DELETE FROM spec_blobs WHERE hash = ?`, h)
	return err
}

// GetSpecBlobByHash looks up a spec blob by full 64-hex hash or unambiguous >=12-hex prefix.
// Returns ErrAmbiguousSpecHash if a prefix matches more than one blob, or ErrNotFound if absent.
func (d *DaemonStore) GetSpecBlobByHash(hashOrPrefix string) (SpecBlob, error) {
	q := strings.ToLower(strings.TrimSpace(hashOrPrefix))
	if len(q) < 12 || len(q) > 64 || !isLowerHex(q) {
		return SpecBlob{}, fmt.Errorf("spec blob %q: %w", hashOrPrefix, ErrNotFound)
	}
	if len(q) == 64 {
		var b SpecBlob
		err := d.db.QueryRow(`
			SELECT hash, name, raw, source, created_at
			FROM spec_blobs
			WHERE hash = ?`, q,
		).Scan(&b.Hash, &b.Name, &b.Raw, &b.Source, &b.CreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return SpecBlob{}, fmt.Errorf("spec blob %q: %w", hashOrPrefix, ErrNotFound)
		}
		return b, err
	}

	rows, err := d.db.Query(`
		SELECT hash, name, raw, source, created_at
		FROM spec_blobs
		WHERE hash LIKE ?
		ORDER BY hash ASC
		LIMIT 2`, q+"%",
	)
	if err != nil {
		return SpecBlob{}, err
	}
	defer rows.Close()

	var matches []SpecBlob
	for rows.Next() {
		var b SpecBlob
		if err := rows.Scan(&b.Hash, &b.Name, &b.Raw, &b.Source, &b.CreatedAt); err != nil {
			return SpecBlob{}, err
		}
		matches = append(matches, b)
	}
	if err := rows.Err(); err != nil {
		return SpecBlob{}, err
	}
	if len(matches) == 0 {
		return SpecBlob{}, fmt.Errorf("spec blob %q: %w", hashOrPrefix, ErrNotFound)
	}
	if len(matches) > 1 {
		return SpecBlob{}, fmt.Errorf("spec blob prefix %q: %w", hashOrPrefix, ErrAmbiguousSpecHash)
	}
	return matches[0], nil
}

func migrateInboxStateCheckAllowFailed(db *sql.DB) error {
	var ddl string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'inbox'`).Scan(&ddl); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if strings.Contains(ddl, "'failed'") {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmts := []string{
		`CREATE TABLE inbox_v2 (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			agent_id        TEXT NOT NULL REFERENCES agents(id),
			sender_id       TEXT NOT NULL DEFAULT '',
			mode            TEXT NOT NULL DEFAULT 'follow_up' CHECK (mode IN ('steer','follow_up','park','report')),
			urgency         TEXT NOT NULL DEFAULT 'batch' CHECK (urgency IN ('immediate','batch','passive')),
			idempotency_key TEXT NOT NULL DEFAULT '',
			dedupe_key      TEXT NOT NULL DEFAULT '',
			body            TEXT NOT NULL,
			state           TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','delivered','dropped','expired','failed')),
			fail_reason     TEXT NOT NULL DEFAULT '',
			available_at    TEXT NOT NULL DEFAULT '',
			created_at      TEXT NOT NULL,
			delivered_at    TEXT NOT NULL DEFAULT ''
		)`,
		`INSERT INTO inbox_v2 (id, agent_id, sender_id, mode, urgency, idempotency_key, dedupe_key, body, state, fail_reason, available_at, created_at, delivered_at)
		 SELECT id, agent_id, sender_id, mode, urgency, idempotency_key, dedupe_key, body, state, fail_reason, available_at, created_at, delivered_at FROM inbox`,
		`DROP TABLE inbox`,
		`ALTER TABLE inbox_v2 RENAME TO inbox`,
		`CREATE INDEX IF NOT EXISTS idx_inbox_agent_state ON inbox(agent_id, state, id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_inbox_idempotency ON inbox(agent_id, idempotency_key) WHERE idempotency_key <> ''`,
		`CREATE INDEX IF NOT EXISTS idx_inbox_agent_dedupe ON inbox(agent_id, state, dedupe_key) WHERE state = 'queued' AND dedupe_key <> ''`,
	}
	for _, s := range stmts {
		if _, err := tx.Exec(s); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanInboxItem(scanner interface{ Scan(...any) error }) (InboxItem, error) {
	var it InboxItem
	err := scanner.Scan(
		&it.ID, &it.AgentID, &it.SenderID, &it.SenderPrincipal, &it.Mode, &it.Urgency,
		&it.IdempotencyKey, &it.DedupeKey, &it.Body, &it.State,
		&it.FailReason, &it.TaskID, &it.AvailableAt, &it.CreatedAt, &it.DeliveredAt,
	)
	return it, err
}

const inboxSelectCols = `id, agent_id, sender_id, sender_principal, mode, urgency, idempotency_key, dedupe_key, body, state, fail_reason, task_id, available_at, created_at, delivered_at`

func upsertWakeTimerTx(tx *sql.Tx, agentID, kind, dedupeKey, payloadJSON, wakeAtStr, nowStr string, keepEarliest bool) error {
	if strings.TrimSpace(payloadJSON) == "" {
		payloadJSON = "{}"
	}
	if dedupeKey == "" {
		_, err := tx.Exec(`
			INSERT INTO wake_timers (agent_id, kind, wake_at, dedupe_key, payload_json, fired_at, created_at)
			VALUES (?, ?, ?, '', ?, '', ?)`,
			agentID, kind, wakeAtStr, payloadJSON, nowStr,
		)
		return err
	}
	if keepEarliest {
		_, err := tx.Exec(`
			INSERT INTO wake_timers (agent_id, kind, wake_at, dedupe_key, payload_json, fired_at, created_at)
			VALUES (?, ?, ?, ?, ?, '', ?)
			ON CONFLICT(agent_id, kind, dedupe_key) WHERE fired_at = '' AND dedupe_key <> '' DO UPDATE SET
				wake_at = CASE WHEN excluded.wake_at < wake_timers.wake_at THEN excluded.wake_at ELSE wake_timers.wake_at END,
				payload_json = excluded.payload_json`,
			agentID, kind, wakeAtStr, dedupeKey, payloadJSON, nowStr,
		)
		return err
	}
	_, err := tx.Exec(`
		INSERT INTO wake_timers (agent_id, kind, wake_at, dedupe_key, payload_json, fired_at, created_at)
		VALUES (?, ?, ?, ?, ?, '', ?)
		ON CONFLICT(agent_id, kind, dedupe_key) WHERE fired_at = '' AND dedupe_key <> '' DO UPDATE SET
			wake_at = excluded.wake_at,
			payload_json = excluded.payload_json`,
		agentID, kind, wakeAtStr, dedupeKey, payloadJSON, nowStr,
	)
	return err
}

func insertOutboxItemsTx(tx *sql.Tx, items []OutboxItem, nowStr string) error {
	for _, it := range items {
		kind := strings.TrimSpace(it.Kind)
		if kind != "tracker_event" && kind != "parent_report" && kind != "blocked_notice" {
			return fmt.Errorf("invalid outbox kind %q", it.Kind)
		}
		payload := it.PayloadJSON
		if strings.TrimSpace(payload) == "" {
			payload = "{}"
		}
		nextRetry := it.NextRetryAt
		if nextRetry == "" {
			nextRetry = nowStr
		}
		created := it.CreatedAt
		if created == "" {
			created = nowStr
		}
		dedupe := strings.TrimSpace(it.DedupeKey)
		if dedupe != "" {
			if _, err := tx.Exec(`
				INSERT INTO outbox (kind, dedupe_key, payload_json, attempts, next_retry_at, sent_at, last_error, created_at)
				VALUES (?, ?, ?, 0, ?, '', '', ?)
				ON CONFLICT(kind, dedupe_key) WHERE dedupe_key <> '' DO NOTHING`,
				kind, dedupe, payload, nextRetry, created,
			); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(`
				INSERT INTO outbox (kind, dedupe_key, payload_json, attempts, next_retry_at, sent_at, last_error, created_at)
				VALUES (?, '', ?, 0, ?, '', '', ?)`,
				kind, payload, nextRetry, created,
			); err != nil {
				return err
			}
		}
	}
	return nil
}

func enqueueInboxTx(tx *sql.Tx, req EnqueueInboxReq, now time.Time) (InboxItem, error) {
	agentID := strings.TrimSpace(req.AgentID)
	if agentID == "" {
		return InboxItem{}, fmt.Errorf("enqueue inbox: agent_id is required")
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = "follow_up"
	}
	switch mode {
	case "steer", "follow_up", "park", "report":
	default:
		return InboxItem{}, fmt.Errorf("enqueue inbox: invalid mode %q", req.Mode)
	}
	urgency := strings.TrimSpace(req.Urgency)
	if urgency == "" {
		urgency = "batch"
	}
	switch urgency {
	case "immediate", "batch", "passive":
	default:
		return InboxItem{}, fmt.Errorf("enqueue inbox: invalid urgency %q", req.Urgency)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	debounce := req.Debounce
	if debounce < 0 {
		debounce = 0
	}
	nowStr := formatLeaseTime(now)
	availAt := now.Add(debounce)
	availStr := formatLeaseTime(availAt)
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	dedupeKey := strings.TrimSpace(req.DedupeKey)

	// Lock/validate agent row upfront (serializes concurrent enqueues per agent in Postgres and acquires
	// the SQLite writer lock before reads to avoid WAL read->write upgrade conflicts).
	res, err := tx.Exec(`UPDATE agents SET updated_at = updated_at WHERE id = ?`, agentID)
	if err != nil {
		return InboxItem{}, err
	}
	if n, rerr := res.RowsAffected(); rerr != nil {
		return InboxItem{}, rerr
	} else if n == 0 {
		return InboxItem{}, fmt.Errorf("agent %q: %w", agentID, ErrNotFound)
	}

	// 1. Idempotency check: return existing item without creating a duplicate timer.
	if idemKey != "" {
		existing, gerr := scanInboxItem(tx.QueryRow(`
			SELECT `+inboxSelectCols+`
			FROM inbox
			WHERE agent_id = ? AND idempotency_key = ?`,
			agentID, idemKey,
		))
		if gerr == nil {
			return existing, nil
		}
		if !errors.Is(gerr, sql.ErrNoRows) {
			return InboxItem{}, gerr
		}
	}

	var item InboxItem
	debounced := false

	senderPrincipal := strings.TrimSpace(req.SenderPrincipal)
	if senderPrincipal == "" {
		senderPrincipal = authz.DaemonOwner()
	}

	// 2. Dedupe / debounce window: coalesce queued items sharing (agent_id, dedupe_key).
	if dedupeKey != "" {
		existing, gerr := scanInboxItem(tx.QueryRow(`
			SELECT `+inboxSelectCols+`
			FROM inbox
			WHERE agent_id = ? AND state = 'queued' AND dedupe_key = ?
			ORDER BY id DESC
			LIMIT 1`,
			agentID, dedupeKey,
		))
		if gerr == nil {
			updated, uerr := scanInboxItem(tx.QueryRow(`
				UPDATE inbox
				SET sender_id = ?, sender_principal = ?, mode = ?, urgency = ?, body = ?, available_at = ?
				WHERE id = ?
				RETURNING `+inboxSelectCols,
				strings.TrimSpace(req.SenderID), senderPrincipal, mode, urgency, req.Body, availStr, existing.ID,
			))
			if uerr != nil {
				return InboxItem{}, uerr
			}
			item = updated
			debounced = true
		} else if !errors.Is(gerr, sql.ErrNoRows) {
			return InboxItem{}, gerr
		}
	}

	// 3. Insert new inbox item when not coalesced.
	taskID := strings.TrimSpace(req.TaskID)
	if !debounced {
		inserted, ierr := scanInboxItem(tx.QueryRow(`
			INSERT INTO inbox (agent_id, sender_id, sender_principal, mode, urgency, idempotency_key, dedupe_key, body, state, task_id, available_at, created_at, delivered_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, '')
			RETURNING `+inboxSelectCols,
			agentID, strings.TrimSpace(req.SenderID), senderPrincipal, mode, urgency, idemKey, dedupeKey, req.Body, taskID, availStr, nowStr,
		))
		if ierr != nil {
			return InboxItem{}, ierr
		}
		item = inserted
		if taskID != "" {
			if err := upsertTaskTxAt(tx, Task{
				ID:                 taskID,
				AgentID:            agentID,
				RequesterID:        strings.TrimSpace(req.SenderID),
				RequesterPrincipal: senderPrincipal,
				Prompt:             req.Body,
				Status:             TaskStatusQueued,
			}, nowStr); err != nil {
				return InboxItem{}, err
			}
		}
	}

	// 4. Schedule wake_timers row atomically per urgency policy.
	switch urgency {
	case "immediate":
		if dedupeKey != "" {
			// Debounced immediate item: slide wake_at forward to now + debounce.
			if err := upsertWakeTimerTx(tx, agentID, "wake", "dedupe:"+dedupeKey, "{}", availStr, nowStr, false); err != nil {
				return InboxItem{}, err
			}
		} else {
			if err := upsertWakeTimerTx(tx, agentID, "wake", "immediate", "{}", availStr, nowStr, true); err != nil {
				return InboxItem{}, err
			}
		}
	case "batch":
		batchWin := req.BatchWindow
		if batchWin <= 0 {
			batchWin = 5 * time.Second
		}
		wakeAt := now.Add(batchWin)
		if req.BatchQuorum > 0 {
			var queuedCnt int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM inbox WHERE agent_id = ? AND state = 'queued'`, agentID).Scan(&queuedCnt); err != nil {
				return InboxItem{}, err
			}
			if queuedCnt >= req.BatchQuorum {
				wakeAt = now
			}
		}
		if availAt.After(wakeAt) {
			wakeAt = availAt
		}
		if err := upsertWakeTimerTx(tx, agentID, "batch_flush", "batch", "{}", formatLeaseTime(wakeAt), nowStr, true); err != nil {
			return InboxItem{}, err
		}
	case "passive":
		// Enqueued without waking the agent.
	}

	return item, nil
}

// EnqueueInboxAndScheduleWake atomically records an inbox item (enforcing idempotency_key and
// dedupe_key debounce) and schedules/accelerates its wake_timers row in one transaction.
func (d *DaemonStore) EnqueueInboxAndScheduleWake(req EnqueueInboxReq, now time.Time) (InboxItem, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return InboxItem{}, err
	}
	defer func() { _ = tx.Rollback() }()

	item, err := enqueueInboxTx(tx, req, now)
	if err != nil {
		return InboxItem{}, err
	}
	if err := tx.Commit(); err != nil {
		return InboxItem{}, err
	}
	return item, nil
}

// DemoteInboxItemToFollowUp updates a queued inbox row's mode to 'follow_up' (e.g. when a concurrent steer falls back).
func (d *DaemonStore) DemoteInboxItemToFollowUp(id int64, _ time.Time) error {
	_, err := d.db.Exec(`UPDATE inbox SET mode = 'follow_up' WHERE id = ? AND state = 'queued'`, id)
	return err
}

// MarkInboxItemDelivered atomically transitions a single queued inbox item to 'delivered'.
// Returns claimed=true iff this call performed the queued->delivered transition.
func (d *DaemonStore) MarkInboxItemDelivered(id int64, now time.Time) (bool, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res, err := d.db.Exec(`
		UPDATE inbox
		SET state = 'delivered', delivered_at = ?
		WHERE id = ? AND state = 'queued'`,
		formatLeaseTime(now), id,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ClaimDueTimers atomically marks due unfired wake_timers with fired_at = now under the leader fence.
func (d *DaemonStore) ClaimDueTimers(fence LeaderFence, limit int, now time.Time) ([]WakeTimer, error) {
	return d.ClaimDueTimersFiltered(fence, limit, nil, nil, now)
}

// ClaimDueTimersExcludingWakeAgents atomically marks due unfired wake_timers with fired_at = now
// under the leader fence, skipping wake-triggering timers ('wake', 'batch_flush') for agents in
// excludeWakeAgentIDs so those timers stay due until the exclusion lifts.
func (d *DaemonStore) ClaimDueTimersExcludingWakeAgents(fence LeaderFence, limit int, now time.Time, excludeWakeAgentIDs []string) ([]WakeTimer, error) {
	return d.ClaimDueTimersFiltered(fence, limit, nil, excludeWakeAgentIDs, now)
}

// ClaimDueTimersExcluding atomically marks due unfired wake_timers with fired_at = now under
// the leader fence while leaving timers for any agent in excludeAgentIDs unclaimed so pending
// background crash recovery never loses due wake/reschedule timers.
func (d *DaemonStore) ClaimDueTimersExcluding(fence LeaderFence, limit int, excludeAgentIDs []string, now time.Time) ([]WakeTimer, error) {
	return d.ClaimDueTimersFiltered(fence, limit, excludeAgentIDs, nil, now)
}

// ClaimDueTimersFiltered atomically marks due unfired wake_timers with fired_at = now under
// the leader fence while skipping all timers for agents in excludeAllAgentIDs and skipping
// wake-triggering timers ('wake', 'batch_flush') for agents in excludeWakeAgentIDs.
func (d *DaemonStore) ClaimDueTimersFiltered(fence LeaderFence, limit int, excludeAllAgentIDs, excludeWakeAgentIDs []string, now time.Time) ([]WakeTimer, error) {
	if limit <= 0 {
		limit = 64
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	dedupeIDs := func(in []string) []string {
		if len(in) == 0 {
			return nil
		}
		out := make([]string, 0, len(in))
		seen := make(map[string]struct{}, len(in))
		for _, raw := range in {
			id := strings.TrimSpace(raw)
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
		return out
	}
	cleanExcludeAll := dedupeIDs(excludeAllAgentIDs)
	cleanExcludeWake := dedupeIDs(excludeWakeAgentIDs)

	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return nil, err
	}

	query := `
		SELECT id
		FROM wake_timers
		WHERE fired_at = '' AND wake_at <= ?`
	args := make([]any, 0, len(cleanExcludeAll)+len(cleanExcludeWake)+2)
	args = append(args, nowStr)
	if len(cleanExcludeAll) > 0 {
		placeholders := strings.Repeat("?,", len(cleanExcludeAll))
		placeholders = placeholders[:len(placeholders)-1]
		for _, id := range cleanExcludeAll {
			args = append(args, id)
		}
		query += ` AND agent_id NOT IN (` + placeholders + `)`
	}
	if len(cleanExcludeWake) > 0 {
		placeholders := strings.Repeat("?,", len(cleanExcludeWake))
		placeholders = placeholders[:len(placeholders)-1]
		for _, id := range cleanExcludeWake {
			args = append(args, id)
		}
		query += ` AND NOT (agent_id IN (` + placeholders + `) AND kind IN ('wake', 'batch_flush'))`
	}
	query += `
		ORDER BY wake_at ASC, id ASC
		LIMIT ?`
	args = append(args, limit)

	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	claimed := make([]WakeTimer, 0, len(ids))
	for _, id := range ids {
		var wt WakeTimer
		err := tx.QueryRow(`
			UPDATE wake_timers
			SET fired_at = ?
			WHERE id = ? AND fired_at = ''
			RETURNING id, agent_id, kind, wake_at, dedupe_key, payload_json, fired_at, created_at`,
			nowStr, id,
		).Scan(&wt.ID, &wt.AgentID, &wt.Kind, &wt.WakeAt, &wt.DedupeKey, &wt.PayloadJSON, &wt.FiredAt, &wt.CreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		claimed = append(claimed, wt)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return claimed, nil
}

// ScheduleWakeTimer upserts an unfired wake_timers row under the leader fence.
func (d *DaemonStore) ScheduleWakeTimer(fence LeaderFence, agentID, kind, dedupeKey, payloadJSON string, wakeAt, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if wakeAt.IsZero() {
		wakeAt = now
	}
	nowStr := formatLeaseTime(now)
	wakeStr := formatLeaseTime(wakeAt)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if err := upsertWakeTimerTx(tx, strings.TrimSpace(agentID), strings.TrimSpace(kind), strings.TrimSpace(dedupeKey), payloadJSON, wakeStr, nowStr, false); err != nil {
		return err
	}
	return tx.Commit()
}

// CancelAgentTimers marks unfired timers for agentID (optionally filtered by kind) as fired under the leader fence.
func (d *DaemonStore) CancelAgentTimers(fence LeaderFence, agentID, kind string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if strings.TrimSpace(kind) == "" {
		if _, err := tx.Exec(`UPDATE wake_timers SET fired_at = ? WHERE agent_id = ? AND fired_at = ''`, nowStr, agentID); err != nil {
			return err
		}
	} else {
		if _, err := tx.Exec(`UPDATE wake_timers SET fired_at = ? WHERE agent_id = ? AND kind = ? AND fired_at = ''`, nowStr, agentID, kind); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DrainAgentInbox atomically marks all eligible queued inbox items for agentID as 'delivered'
// under the leader fence and returns them ordered by id ASC.
func (d *DaemonStore) DrainAgentInbox(fence LeaderFence, agentID string, now time.Time) ([]InboxItem, error) {
	return d.DrainAgentInboxUpTo(fence, agentID, 0, now)
}

// DrainAgentInboxUpTo atomically marks eligible queued inbox items for agentID (bounded to
// id <= maxID when maxID > 0) as 'delivered' under the leader fence and returns them ordered by id ASC.
func (d *DaemonStore) DrainAgentInboxUpTo(fence LeaderFence, agentID string, maxID int64, now time.Time) ([]InboxItem, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return nil, err
	}

	var (
		rows *sql.Rows
		qerr error
	)
	if maxID > 0 {
		rows, qerr = tx.Query(`
		UPDATE inbox
		SET state = 'delivered', delivered_at = ?
		WHERE agent_id = ? AND state = 'queued' AND id <= ? AND (available_at = '' OR available_at <= ?)
		RETURNING `+inboxSelectCols,
			nowStr, agentID, maxID, nowStr,
		)
	} else {
		rows, qerr = tx.Query(`
		UPDATE inbox
		SET state = 'delivered', delivered_at = ?
		WHERE agent_id = ? AND state = 'queued' AND (available_at = '' OR available_at <= ?)
		RETURNING `+inboxSelectCols,
			nowStr, agentID, nowStr,
		)
	}
	if qerr != nil {
		return nil, qerr
	}
	var out []InboxItem
	for rows.Next() {
		it, serr := scanInboxItem(rows)
		if serr != nil {
			_ = rows.Close()
			return nil, serr
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// FailAgentQueuedInbox atomically marks all queued inbox items for agentID as 'failed'
// with reason and cancels any pending wake/batch_flush timers under the leader fence so
// an agent that has failed permanently or exhausted retries never loops forever.
func (d *DaemonStore) FailAgentQueuedInbox(fence LeaderFence, agentID, reason string, now time.Time) ([]InboxItem, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	reason = strings.TrimSpace(reason)

	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return nil, err
	}

	rows, err := tx.Query(`
		UPDATE inbox
		SET state = 'failed', fail_reason = ?, delivered_at = ?
		WHERE agent_id = ? AND state = 'queued'
		RETURNING `+inboxSelectCols,
		reason, nowStr, agentID,
	)
	if err != nil {
		return nil, err
	}
	var out []InboxItem
	for rows.Next() {
		it, serr := scanInboxItem(rows)
		if serr != nil {
			_ = rows.Close()
			return nil, serr
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	if _, err := tx.Exec(`
		UPDATE wake_timers
		SET fired_at = ?
		WHERE agent_id = ? AND kind IN ('wake', 'batch_flush') AND fired_at = ''`,
		nowStr, agentID,
	); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ListAgentInbox lists inbox rows for agentID (optionally filtered by state) ordered by id ASC.
func (d *DaemonStore) ListAgentInbox(agentID, state string, limit int) ([]InboxItem, error) {
	if limit <= 0 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(state) != "" {
		rows, err = d.db.Query(`SELECT `+inboxSelectCols+` FROM inbox WHERE agent_id = ? AND state = ? ORDER BY id ASC LIMIT ?`, agentID, state, limit)
	} else {
		rows, err = d.db.Query(`SELECT `+inboxSelectCols+` FROM inbox WHERE agent_id = ? ORDER BY id ASC LIMIT ?`, agentID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InboxItem{}
	for rows.Next() {
		it, serr := scanInboxItem(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// CountQueuedInbox returns the count of undelivered queued inbox items for agentID.
func (d *DaemonStore) CountQueuedInbox(agentID string) (int, error) {
	var cnt int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM inbox WHERE agent_id = ? AND state = 'queued'`, agentID).Scan(&cnt)
	return cnt, err
}

// ListAgentsWithDueWork returns distinct non-retired agent IDs that have eligible immediate
// queued inbox items (available_at <= now) or expired idle_warm grace windows.
func (d *DaemonStore) ListAgentsWithDueWork(now time.Time) ([]string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	rows, err := d.db.Query(`
		SELECT DISTINCT id FROM (
			SELECT a.id AS id
			FROM agents a
			JOIN inbox i ON i.agent_id = a.id
			WHERE a.state NOT IN ('retired', 'active', 'rescheduling')
			  AND NOT (a.blocked = 1 AND a.blocked_kind IN ('rollover_failed', 'crash_recovery_stalled'))
			  AND i.state = 'queued'
			  AND i.urgency = 'immediate'
			  AND (i.available_at = '' OR i.available_at <= ?)
			UNION
			SELECT a.id AS id
			FROM agents a
			WHERE a.state = 'idle_warm'
			  AND a.idle_warm_until <> ''
			  AND a.idle_warm_until <= ?
		) due
		ORDER BY id ASC`,
		nowStr, nowStr,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func upsertTaskTxAt(tx *sql.Tx, t Task, nowStr string) error {
	if t.ID == "" {
		t.ID = "tsk_" + uuid.NewString()
	}
	if t.CreatedAt == "" {
		t.CreatedAt = nowStr
	}
	if t.UpdatedAt == "" {
		t.UpdatedAt = nowStr
	}
	if t.Status == "" {
		t.Status = TaskStatusQueued
	}
	reqPrincipal := strings.TrimSpace(t.RequesterPrincipal)
	if reqPrincipal == "" {
		reqPrincipal = authz.DaemonOwner()
	}
	res, err := tx.Exec(`
		INSERT INTO tasks (
			id, agent_id, session_id, requester_id, requester_principal, external_link_id, idempotency_key,
			prompt, status, outcome, report, snapshot_id, created_at, updated_at, completed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			external_link_id = COALESCE(excluded.external_link_id, tasks.external_link_id),
			status = excluded.status,
			outcome = excluded.outcome,
			report = excluded.report,
			snapshot_id = CASE WHEN excluded.snapshot_id <> '' THEN excluded.snapshot_id ELSE tasks.snapshot_id END,
			updated_at = excluded.updated_at,
			completed_at = excluded.completed_at
		WHERE tasks.agent_id = excluded.agent_id`,
		t.ID, t.AgentID, t.SessionID, t.RequesterID, reqPrincipal, nullStringPtr(t.ExternalLinkID), t.IdempotencyKey,
		t.Prompt, string(t.Status), t.Outcome, t.Report, strings.TrimSpace(t.SnapshotID), t.CreatedAt, t.UpdatedAt, t.CompletedAt,
	)
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		return fmt.Errorf("task %q belongs to another agent", t.ID)
	}
	return nil
}

// CommitTurnOutcome atomically updates agent state/cost/blocked fields, upserts an optional Task,
// schedules idle_sleep timer, and inserts outbound outbox rows in ONE transaction under the leader fence.
func (d *DaemonStore) CommitTurnOutcome(fence LeaderFence, req CommitTurnOutcomeReq, now time.Time) error {
	agentID := strings.TrimSpace(req.AgentID)
	if agentID == "" {
		return fmt.Errorf("commit turn outcome: empty agent_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	idleWarmUntil := ""
	if !req.IdleWarmUntil.IsZero() {
		idleWarmUntil = formatLeaseTime(req.IdleWarmUntil)
	}
	blockedAt := ""
	if !req.BlockedAt.IsZero() {
		blockedAt = formatLeaseTime(req.BlockedAt)
	}
	deltaCost := req.DeltaCostUSD
	if deltaCost < 0 {
		deltaCost = 0
	}

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}

	res, err := tx.Exec(`
		UPDATE agents
		SET state = ?,
		    idle_warm_until = ?,
		    total_cost_usd = total_cost_usd + ?,
		    blocked = ?,
		    blocked_kind = ?,
		    blocked_payload_json = ?,
		    blocked_at = ?,
		    updated_at = ?
		WHERE id = ? AND state <> 'retired' AND state <> 'held'`,
		string(req.State), idleWarmUntil, deltaCost,
		boolInt(req.Blocked), strings.TrimSpace(req.BlockedKind), req.BlockedPayloadJSON, blockedAt,
		nowStr, agentID,
	)
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr != nil {
		return rerr
	} else if n == 0 {
		var curState string
		if qerr := tx.QueryRow(`SELECT state FROM agents WHERE id = ?`, agentID).Scan(&curState); errors.Is(qerr, sql.ErrNoRows) {
			return fmt.Errorf("agent %q: %w", agentID, ErrNotFound)
		} else if qerr != nil {
			return qerr
		}
		// Agent was concurrently retired while turn ran; do not resurrect it.
		return tx.Commit()
	}

	if req.CostCapacityBilled {
		var existingCapModels string
		_ = tx.QueryRow(`SELECT cost_capacity_models FROM agents WHERE id = ?`, agentID).Scan(&existingCapModels)
		modelName := strings.TrimSpace(req.CostCapacityModel)
		if modelName == "" {
			modelName = strings.TrimSpace(req.UsageModel)
		}
		merged := mergeUntrackedModels(existingCapModels, modelName)
		if _, err := tx.Exec(`UPDATE agents SET cost_capacity_billed = 1, cost_capacity_models = ?, updated_at = ? WHERE id = ?`, merged, nowStr, agentID); err != nil {
			return err
		}
	}
	if req.CostUntracked {
		var existingModels string
		_ = tx.QueryRow(`SELECT cost_untracked_models FROM agents WHERE id = ?`, agentID).Scan(&existingModels)
		modelName := strings.TrimSpace(req.CostUntrackedModel)
		if modelName == "" {
			modelName = strings.TrimSpace(req.UsageModel)
		}
		merged := mergeUntrackedModels(existingModels, modelName)
		if _, err := tx.Exec(`UPDATE agents SET cost_untracked = 1, cost_untracked_models = ?, updated_at = ? WHERE id = ?`, merged, nowStr, agentID); err != nil {
			return err
		}
	}

	if dk := strings.TrimSpace(req.UsageDedupeKey); dk != "" && (req.CostCapacityBilled || req.CostUntracked || deltaCost > 0 || req.UsageInputTokens > 0 || req.UsageOutputTokens > 0) {
		day := now.UTC().Format("2006-01-02")
		sessID := strings.TrimSpace(req.UsageSessionID)
		if sessID == "" {
			sessID = agentID
		}
		modelName := strings.TrimSpace(req.UsageModel)
		if modelName == "" {
			modelName = strings.TrimSpace(req.CostCapacityModel)
		}
		if modelName == "" {
			modelName = strings.TrimSpace(req.CostUntrackedModel)
		}
		usagePrincipal := strings.TrimSpace(req.UsagePrincipal)
		if usagePrincipal == "" {
			_ = tx.QueryRow(`SELECT owner_principal FROM agents WHERE id = ?`, agentID).Scan(&usagePrincipal)
		}
		if strings.TrimSpace(usagePrincipal) == "" {
			usagePrincipal = authz.DaemonOwner()
		}
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO usage_ledger (
				day, timestamp, session_id, parent_session_id, principal, kind, model,
				input_tokens, cached_tokens, output_tokens, cost_usd,
				cost_capacity_billed, cost_untracked, cost_untracked_reason, dedupe_key
			) VALUES (?, ?, ?, '', ?, 'worker', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			day, nowStr, sessID, usagePrincipal, modelName,
			req.UsageInputTokens, req.UsageCachedTokens, req.UsageOutputTokens, deltaCost,
			boolInt(req.CostCapacityBilled), boolInt(req.CostUntracked), strings.TrimSpace(req.CostUntrackedReason), dk,
		); err != nil {
			return err
		}
	}

	if req.DeltaTokens > 0 {
		var activeSessID string
		qerr := tx.QueryRow(`
			SELECT id FROM agent_sessions
			WHERE agent_id = ? AND status = 'active'
			ORDER BY created_at DESC, id DESC
			LIMIT 1`, agentID,
		).Scan(&activeSessID)
		if qerr == nil && activeSessID != "" {
			if _, err := tx.Exec(`
				UPDATE agent_sessions
				SET recorded_tokens = recorded_tokens + ?, updated_at = ?
				WHERE id = ?`,
				req.DeltaTokens, nowStr, activeSessID,
			); err != nil {
				return err
			}
		} else if errors.Is(qerr, sql.ErrNoRows) {
			var curActiveSID, curHarness, curSpecPin string
			if err := tx.QueryRow(`SELECT active_session_id, harness, spec_pin FROM agents WHERE id = ?`, agentID).
				Scan(&curActiveSID, &curHarness, &curSpecPin); err != nil {
				return err
			}
			sid := strings.TrimSpace(curActiveSID)
			if sid == "" {
				sid = "ses_" + uuid.NewString()
				if _, err := tx.Exec(`UPDATE agents SET active_session_id = ?, updated_at = ? WHERE id = ?`, sid, nowStr, agentID); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(`
				INSERT INTO agent_sessions (
					id, agent_id, harness, native_session_id, spec_pin, status, recorded_tokens,
					rollover_summary, parent_session_id, idempotency_key, created_at, updated_at, ended_at
				) VALUES (?, ?, ?, '', ?, 'active', ?, '', '', '', ?, ?, '')
				ON CONFLICT(id) DO UPDATE SET
					recorded_tokens = agent_sessions.recorded_tokens + excluded.recorded_tokens,
					updated_at = excluded.updated_at`,
				sid, agentID, curHarness, curSpecPin, req.DeltaTokens, nowStr, nowStr,
			); err != nil {
				return err
			}
		} else {
			return qerr
		}
	}

	if req.Task != nil {
		t := *req.Task
		if t.AgentID == "" {
			t.AgentID = agentID
		}
		if err := upsertTaskTxAt(tx, t, nowStr); err != nil {
			return err
		}
	}
	for _, et := range req.ExtraTasks {
		if et.AgentID == "" {
			et.AgentID = agentID
		}
		if err := upsertTaskTxAt(tx, et, nowStr); err != nil {
			return err
		}
	}

	if req.ScheduleIdleSleep && idleWarmUntil != "" {
		if err := upsertWakeTimerTx(tx, agentID, "idle_sleep", "idle_sleep", "{}", idleWarmUntil, nowStr, false); err != nil {
			return err
		}
	}

	if err := insertOutboxItemsTx(tx, req.OutboxItems, nowStr); err != nil {
		return err
	}

	return tx.Commit()
}

// TransitionAgentState atomically updates agent state/idle_warm_until and inserts any outbox items
// in ONE transaction under the leader fence.
func (d *DaemonStore) TransitionAgentState(fence LeaderFence, agentID string, state AgentState, idleWarmUntil string, outboxItems []OutboxItem, now time.Time) error {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return fmt.Errorf("transition agent state: empty agent_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}

	res, err := tx.Exec(`
		UPDATE agents
		SET state = ?, idle_warm_until = ?, updated_at = ?
		WHERE id = ? AND state <> 'held' AND (state <> 'retired' OR ? = 'retired')`,
		string(state), idleWarmUntil, nowStr, agentID, string(state),
	)
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr != nil {
		return rerr
	} else if n == 0 {
		var curState string
		if qerr := tx.QueryRow(`SELECT state FROM agents WHERE id = ?`, agentID).Scan(&curState); errors.Is(qerr, sql.ErrNoRows) {
			return fmt.Errorf("agent %q: %w", agentID, ErrNotFound)
		} else if qerr != nil {
			return qerr
		}
		if AgentState(curState) == AgentStateHeld {
			return fmt.Errorf("agent %q: %w", agentID, ErrAgentHeld)
		}
		if AgentState(curState) == AgentStateRetired {
			return fmt.Errorf("agent %q is retired and cannot transition to %q: %w", agentID, state, ErrConflict)
		}
		return fmt.Errorf("agent %q: %w", agentID, ErrNotFound)
	}

	if err := insertOutboxItemsTx(tx, outboxItems, nowStr); err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimPendingOutbox returns unsent outbox rows due at or before now under the leader fence.
func (d *DaemonStore) ClaimPendingOutbox(fence LeaderFence, limit int, now time.Time) ([]OutboxItem, error) {
	if limit <= 0 {
		limit = 32
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return nil, err
	}

	rows, err := tx.Query(`
		SELECT id, kind, dedupe_key, payload_json, attempts, next_retry_at, sent_at, last_error, created_at
		FROM outbox
		WHERE sent_at = '' AND next_retry_at <= ?
		ORDER BY next_retry_at ASC, id ASC
		LIMIT ?`,
		nowStr, limit,
	)
	if err != nil {
		return nil, err
	}
	var out []OutboxItem
	for rows.Next() {
		var it OutboxItem
		if err := rows.Scan(&it.ID, &it.Kind, &it.DedupeKey, &it.PayloadJSON, &it.Attempts, &it.NextRetryAt, &it.SentAt, &it.LastError, &it.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// MarkOutboxSent marks an outbox row delivered under the leader fence.
func (d *DaemonStore) MarkOutboxSent(fence LeaderFence, id int64, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE outbox SET sent_at = ?, last_error = '' WHERE id = ? AND sent_at = ''`, nowStr, id); err != nil {
		return err
	}
	return tx.Commit()
}

// RescheduleOutboxRetry increments attempts and pushes next_retry_at forward under the leader fence.
func (d *DaemonStore) RescheduleOutboxRetry(fence LeaderFence, id int64, nextRetryAt time.Time, lastErr string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if nextRetryAt.IsZero() {
		nextRetryAt = now
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE outbox
		SET attempts = attempts + 1, next_retry_at = ?, last_error = ?
		WHERE id = ? AND sent_at = ''`,
		formatLeaseTime(nextRetryAt), lastErr, id,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// UpsertManagedAgent inserts or updates a managed agent row (with optional parent reports_to edge
// and local workspace binding) using Postgres-portable SQL.
func (d *DaemonStore) UpsertManagedAgent(a Agent, parentID, workDir string, now time.Time) error {
	if strings.TrimSpace(a.ID) == "" {
		return fmt.Errorf("upsert managed agent: empty id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	if a.Name == "" {
		a.Name = a.ID
	}
	if a.Kind == "" {
		a.Kind = "worker"
	}
	if a.Harness == "" {
		a.Harness = "yoke-native"
	}
	if a.Origin == "" {
		a.Origin = AgentOriginManaged
	}
	if a.State == "" {
		a.State = AgentStateSleeping
	}
	if a.CreatedAt == "" {
		a.CreatedAt = nowStr
	}
	a.UpdatedAt = nowStr

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	owner := strings.TrimSpace(a.OwnerPrincipal)
	parentID = strings.TrimSpace(parentID)
	if parentID != "" && parentID != a.ID {
		var parentOwner string
		if err := tx.QueryRow(`SELECT owner_principal FROM agents WHERE id = ?`, parentID).Scan(&parentOwner); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("parent agent %q: %w", parentID, ErrNotFound)
			}
			return err
		}
		if strings.TrimSpace(parentOwner) != "" {
			owner = strings.TrimSpace(parentOwner)
		}
	}
	if owner == "" {
		owner = authz.DaemonOwner()
	}
	vis := authz.NormalizeVisibility(a.Visibility)

	if _, err := tx.Exec(`
		INSERT INTO agents (
			id, name, kind, spec_ref, spec_pin, charter, founding_task_id, active_session_id,
			harness, origin, owner_principal, visibility, state, blocked, blocked_kind, blocked_payload_json, blocked_at, idle_warm_until,
			depth, budget_usd, allocated_child_budget_usd, total_cost_usd, created_at, updated_at, retired_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			kind = excluded.kind,
			spec_ref = excluded.spec_ref,
			spec_pin = excluded.spec_pin,
			charter = excluded.charter,
			harness = excluded.harness,
			owner_principal = CASE WHEN agents.owner_principal = '' THEN excluded.owner_principal ELSE agents.owner_principal END,
			visibility = CASE WHEN agents.visibility = '' THEN excluded.visibility ELSE agents.visibility END,
			state = excluded.state,
			depth = excluded.depth,
			budget_usd = excluded.budget_usd,
			updated_at = excluded.updated_at`,
		a.ID, a.Name, a.Kind, a.SpecRef, a.SpecPin, a.Charter, a.FoundingTaskID, a.ActiveSessionID,
		a.Harness, a.Origin, owner, vis, string(a.State), boolInt(a.Blocked), a.BlockedKind, a.BlockedPayloadJSON, a.BlockedAt, a.IdleWarmUntil,
		a.Depth, a.BudgetUSD, a.AllocatedChildBudgetUSD, a.TotalCostUSD, a.CreatedAt, a.UpdatedAt, a.RetiredAt,
	); err != nil {
		return err
	}

	if parentID != "" && parentID != a.ID {
		for _, et := range []EdgeType{EdgeSpawnedBy, EdgeReportsTo} {
			var edgeExists int
			if err := tx.QueryRow(`
				SELECT COUNT(1) FROM agent_edges
				WHERE from_agent_id = ? AND to_agent_id = ? AND edge_type = ? AND valid_to = ''`,
				a.ID, parentID, string(et),
			).Scan(&edgeExists); err != nil {
				return err
			}
			if edgeExists == 0 {
				if _, err := tx.Exec(`
					INSERT INTO agent_edges (from_agent_id, to_agent_id, edge_type, valid_from, valid_to)
					VALUES (?, ?, ?, ?, '')`,
					a.ID, parentID, string(et), nowStr,
				); err != nil {
					return err
				}
			}
		}
	}

	if strings.TrimSpace(workDir) != "" {
		var mountExists int
		if err := tx.QueryRow(`SELECT COUNT(1) FROM workspace_mounts WHERE agent_id = ? AND active = 1`, a.ID).Scan(&mountExists); err != nil {
			return err
		}
		if mountExists == 0 {
			if err := ensureWorkspacePortableTx(tx, a.ID, a.Name, workDir, "", "", owner, nowStr); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

// GetAgentParentID returns the active reports_to parent agent ID, or "" if root.
func (d *DaemonStore) GetAgentParentID(agentID string) (string, error) {
	var parentID string
	err := d.db.QueryRow(`
		SELECT to_agent_id
		FROM agent_edges
		WHERE from_agent_id = ? AND edge_type = ? AND valid_to = ''
		LIMIT 1`,
		agentID, string(EdgeReportsTo),
	).Scan(&parentID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return parentID, err
}

// GetAgentWorkDir resolves the active local workspace directory for agentID, if any.
func (d *DaemonStore) GetAgentWorkDir(agentID string) (string, error) {
	var rootPath string
	err := d.db.QueryRow(`
		SELECT e.root_path
		FROM workspace_mounts wm
		JOIN environments e ON e.id = wm.environment_id
		WHERE wm.agent_id = ? AND wm.active = 1
		LIMIT 1`, agentID,
	).Scan(&rootPath)
	if err == nil && strings.TrimSpace(rootPath) != "" {
		return rootPath, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	var wtPath, cwd string
	serr := d.db.QueryRow(`SELECT worktree_path, cwd FROM sessions_index WHERE id = ?`, agentID).Scan(&wtPath, &cwd)
	if errors.Is(serr, sql.ErrNoRows) {
		return "", nil
	}
	if serr != nil {
		return "", serr
	}
	if strings.TrimSpace(wtPath) != "" {
		return wtPath, nil
	}
	return cwd, nil
}

// HasOpenApprovals reports whether agentID has any unresolved, non-expired approval nonces.
func (d *DaemonStore) HasOpenApprovals(agentID string, now time.Time) (bool, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var cnt int
	err := d.db.QueryRow(`
		SELECT COUNT(1)
		FROM approvals
		WHERE agent_id = ? AND resolved_at = '' AND expires_at >= ?`,
		agentID, formatLeaseTime(now),
	).Scan(&cnt)
	return cnt > 0, err
}

func marshalStringSliceJSON(in []string) string {
	if len(in) == 0 {
		return "[]"
	}
	b, err := json.Marshal(in)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func generateRandomHexNonce() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate approval nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func ensureManagedWorkspaceTx(
	tx *sql.Tx,
	agentID, name, workDir, envKind, driverName, workspaceID, remoteRef, remotePrincipal, egressProfile, repoRef, iso, accessMode, ownerPrincipal string,
	rwPaths, roPaths, deniedPaths []string,
	nowStr string,
) error {
	rootPath := strings.TrimSpace(workDir)
	if rootPath == "" {
		return nil
	}
	owner := strings.TrimSpace(ownerPrincipal)
	if owner == "" {
		owner = authz.DaemonOwner()
	}
	kind := strings.TrimSpace(envKind)
	if kind == "" {
		kind = EnvKindLocalDir
	}
	wsID := strings.TrimSpace(workspaceID)
	if wsID == "" {
		wsID = "ws_" + agentID
	}
	envID := "env_" + agentID
	repoMode := "rw"
	if accessMode == "ro" {
		repoMode = "ro"
	}
	if _, err := tx.Exec(`
		INSERT INTO workspaces (id, name, owner_principal, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(id) DO NOTHING`,
		wsID, name, owner, nowStr, nowStr,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO repo_bindings (workspace_id, mount_path, ref, mode, created_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(workspace_id, mount_path) DO NOTHING`,
		wsID, rootPath, strings.TrimSpace(repoRef), repoMode, nowStr,
	); err != nil {
		return err
	}
	envState := "ready"
	if kind == EnvKindRemoteSandbox && strings.TrimSpace(remoteRef) == "" {
		envState = "sleeping"
	}
	var rootDev int64
	if kind == EnvKindLocalDir && strings.TrimSpace(rootPath) != "" {
		if dev, ok := StatPathDev(rootPath); ok {
			rootDev = int64(dev)
		}
	}
	if _, err := tx.Exec(`
		INSERT INTO environments (
			id, workspace_id, kind, root_path, root_dev, owner_principal, remote_principal, driver_name, remote_ref,
			egress_profile, repo_ref, last_snapshot_id, state, last_error, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, '', ?, ?)
		ON CONFLICT(id) DO NOTHING`,
		envID, wsID, kind, rootPath, rootDev, owner, strings.TrimSpace(remotePrincipal), strings.TrimSpace(driverName), strings.TrimSpace(remoteRef),
		strings.TrimSpace(egressProfile), strings.TrimSpace(repoRef), envState, nowStr, nowStr,
	); err != nil {
		return err
	}
	_, err := tx.Exec(`
		INSERT INTO workspace_mounts (
			agent_id, workspace_id, environment_id, isolation_level, access_mode,
			rw_paths_json, ro_paths_json, denied_paths_json, active, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		agentID, wsID, envID, iso, accessMode,
		marshalStringSliceJSON(rwPaths), marshalStringSliceJSON(roPaths), marshalStringSliceJSON(deniedPaths),
		nowStr, nowStr,
	)
	return err
}

// SpawnManagedAgent atomically verifies the leader fence, enforces Zone 1 spawn guardrails
// (may_spawn, depth<=4, fanout, 60s subtree spawn rate, carved sub-budget, daily USD breaker),
// carves child budget from parent, inserts the child agent/edges/mount/task/initial prompt,
// and commits in ONE transaction.
func (d *DaemonStore) SpawnManagedAgent(fence LeaderFence, req SpawnManagedAgentReq, now time.Time) (AgentDetail, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	a := req.Agent
	a.ID = strings.TrimSpace(a.ID)
	if a.ID == "" {
		a.ID = "agt_" + uuid.NewString()
	} else if strings.ContainsAny(a.ID, "/ \t\r\n") {
		return AgentDetail{}, fmt.Errorf("invalid agent id %q (must not contain '/' or whitespace)", a.ID)
	}
	parentID := strings.TrimSpace(req.ParentID)
	if parentID == a.ID {
		return AgentDetail{}, fmt.Errorf("agent %q cannot be its own parent", a.ID)
	}
	if a.BudgetUSD < 0 {
		return AgentDetail{}, fmt.Errorf("budget_usd must be non-negative")
	}
	a.Origin = AgentOriginManaged
	if err := ValidateAgentName(a.Name, a.ID); err != nil {
		return AgentDetail{}, err
	}
	if strings.TrimSpace(a.Name) == "" {
		a.Name = a.ID
	}
	if strings.TrimSpace(a.Kind) == "" {
		a.Kind = "worker"
	}
	if strings.TrimSpace(a.Harness) == "" {
		a.Harness = "yoke-native"
	}
	if a.State == "" {
		a.State = AgentStateSleeping
	} else if a.State == AgentStateRetired {
		return AgentDetail{}, fmt.Errorf("cannot spawn managed agent in retired state")
	}
	a.AllocatedChildBudgetUSD = 0

	iso := strings.TrimSpace(req.IsolationLevel)
	if iso == "" {
		iso = "I1"
	}
	switch iso {
	case "I0", "I1", "I2", "I3", "I4":
	default:
		return AgentDetail{}, fmt.Errorf("invalid isolation_level %q (expected I0..I4)", req.IsolationLevel)
	}
	envKind := strings.TrimSpace(req.EnvironmentKind)
	if envKind == "" {
		envKind = EnvKindLocalDir
	}
	switch envKind {
	case EnvKindLocalDir, EnvKindRemoteSandbox:
	default:
		return AgentDetail{}, fmt.Errorf("invalid environment_kind %q (expected %s|%s)", req.EnvironmentKind, EnvKindLocalDir, EnvKindRemoteSandbox)
	}

	accessMode := strings.TrimSpace(req.AccessMode)
	if accessMode == "" {
		accessMode = "rw"
	}
	switch accessMode {
	case "ro", "confined_rw", "rw":
	default:
		return AgentDetail{}, fmt.Errorf("invalid access_mode %q (expected ro|confined_rw|rw)", req.AccessMode)
	}

	maxDepth := req.Guardrails.MaxDepth
	if maxDepth <= 0 || maxDepth > HardMaxSpawnDepth {
		maxDepth = HardMaxSpawnDepth
	}
	maxFanoutActive := req.Guardrails.MaxFanoutActive
	if maxFanoutActive <= 0 {
		maxFanoutActive = 10
	}
	maxFanoutTotal := req.Guardrails.MaxFanoutTotal
	if maxFanoutTotal <= 0 {
		maxFanoutTotal = 30
	}
	maxSpawnsPerMin := req.Guardrails.MaxSpawnsPerMin
	if maxSpawnsPerMin <= 0 {
		maxSpawnsPerMin = 5
	}

	tx, err := d.db.Begin()
	if err != nil {
		return AgentDetail{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// Verify leader fence FIRST (also acquires write lock upfront before guardrail reads).
	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return AgentDetail{}, err
	}

	var existing int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM agents WHERE id = ?`, a.ID).Scan(&existing); err != nil {
		return AgentDetail{}, err
	}
	if existing > 0 {
		return AgentDetail{}, fmt.Errorf("agent %q already exists: %w", a.ID, ErrConflict)
	}

	owner := strings.TrimSpace(a.OwnerPrincipal)
	subtreeRootID := ""
	if parentID != "" {
		res, err := tx.Exec(`UPDATE agents SET updated_at = updated_at WHERE id = ?`, parentID)
		if err != nil {
			return AgentDetail{}, err
		}
		if n, rerr := res.RowsAffected(); rerr != nil {
			return AgentDetail{}, rerr
		} else if n == 0 {
			return AgentDetail{}, fmt.Errorf("parent agent %q: %w", parentID, ErrNotFound)
		}

		var pState, pOwner string
		var pDepth int
		var pBudget, pCost, pAllocated float64
		if err := tx.QueryRow(`
			SELECT state, owner_principal, depth, budget_usd, total_cost_usd, allocated_child_budget_usd
			FROM agents
			WHERE id = ?`, parentID,
		).Scan(&pState, &pOwner, &pDepth, &pBudget, &pCost, &pAllocated); err != nil {
			return AgentDetail{}, err
		}
		// Children always inherit their parent's owner_principal; a spawner can never pick a different owner.
		if strings.TrimSpace(pOwner) != "" {
			owner = strings.TrimSpace(pOwner)
		}
		if AgentState(pState) == AgentStateRetired {
			return AgentDetail{}, fmt.Errorf("parent agent %q is retired: %w", parentID, ErrSpawnForbidden)
		}
		if !req.Guardrails.ParentMaySpawn {
			return AgentDetail{}, fmt.Errorf("parent agent %q may_spawn is false: %w", parentID, ErrSpawnForbidden)
		}

		childDepth := pDepth + 1
		if childDepth > maxDepth {
			return AgentDetail{}, fmt.Errorf("child depth %d exceeds max_depth %d: %w", childDepth, maxDepth, ErrMaxDepthExceeded)
		}
		a.Depth = childDepth

		// Walk reports_to edges upward to locate subtree root and lock it for rate-limit serialization.
		subtreeRootID = parentID
		seen := map[string]bool{parentID: true}
		for {
			var up string
			uerr := tx.QueryRow(`
				SELECT to_agent_id
				FROM agent_edges
				WHERE from_agent_id = ? AND edge_type = ? AND valid_to = ''
				LIMIT 1`, subtreeRootID, string(EdgeReportsTo),
			).Scan(&up)
			if errors.Is(uerr, sql.ErrNoRows) || up == "" || seen[up] {
				break
			}
			if uerr != nil {
				return AgentDetail{}, uerr
			}
			seen[up] = true
			subtreeRootID = up
		}
		if subtreeRootID != parentID {
			if _, err := tx.Exec(`UPDATE agents SET updated_at = updated_at WHERE id = ?`, subtreeRootID); err != nil {
				return AgentDetail{}, err
			}
		}

		var activeChildren int
		if err := tx.QueryRow(`
			SELECT COUNT(1)
			FROM agent_edges e
			JOIN agents c ON c.id = e.from_agent_id
			WHERE e.to_agent_id = ?
			  AND e.edge_type = ?
			  AND e.valid_to = ''
			  AND c.state <> ?`,
			parentID, string(EdgeReportsTo), string(AgentStateRetired),
		).Scan(&activeChildren); err != nil {
			return AgentDetail{}, err
		}
		if activeChildren >= maxFanoutActive {
			return AgentDetail{}, fmt.Errorf("active children %d reached max_fanout_active %d: %w", activeChildren, maxFanoutActive, ErrFanoutExceeded)
		}

		var totalChildren int
		if err := tx.QueryRow(`
			SELECT COUNT(1)
			FROM agent_edges
			WHERE to_agent_id = ? AND edge_type = ?`,
			parentID, string(EdgeSpawnedBy),
		).Scan(&totalChildren); err != nil {
			return AgentDetail{}, err
		}
		if totalChildren >= maxFanoutTotal {
			return AgentDetail{}, fmt.Errorf("total children %d reached max_fanout_total %d: %w", totalChildren, maxFanoutTotal, ErrFanoutExceeded)
		}

		cutoffStr := formatLeaseTime(now.Add(-60 * time.Second))
		var recentSpawns int
		if err := tx.QueryRow(`
			SELECT COUNT(1)
			FROM spawn_events
			WHERE subtree_root_id = ? AND created_at >= ?`,
			subtreeRootID, cutoffStr,
		).Scan(&recentSpawns); err != nil {
			return AgentDetail{}, err
		}
		if recentSpawns >= maxSpawnsPerMin {
			return AgentDetail{}, fmt.Errorf("subtree %q spawned %d/%d agents in trailing 60s: %w", subtreeRootID, recentSpawns, maxSpawnsPerMin, ErrSpawnRateLimited)
		}

		if req.Guardrails.CarveFromParent && a.BudgetUSD > 0 {
			parentRemaining := pBudget - pCost - pAllocated
			if parentRemaining+1e-9 < a.BudgetUSD {
				return AgentDetail{}, fmt.Errorf("parent remaining budget $%.4f < requested $%.4f: %w", parentRemaining, a.BudgetUSD, ErrBudgetExceeded)
			}
			if _, err := tx.Exec(`
				UPDATE agents
				SET allocated_child_budget_usd = allocated_child_budget_usd + ?, updated_at = ?
				WHERE id = ?`,
				a.BudgetUSD, nowStr, parentID,
			); err != nil {
				return AgentDetail{}, err
			}
		}
	}

	if req.Guardrails.DailyBudgetUSD > 0 {
		day := now.UTC().Format("2006-01-02")
		var todaySpend float64
		if err := tx.QueryRow(`SELECT COALESCE(SUM(cost_usd), 0) FROM usage_ledger WHERE day = ?`, day).Scan(&todaySpend); err != nil {
			return AgentDetail{}, err
		}
		if todaySpend+a.BudgetUSD > req.Guardrails.DailyBudgetUSD+1e-9 {
			return AgentDetail{}, fmt.Errorf("daily spend $%.4f + requested $%.4f exceeds daily budget $%.4f: %w",
				todaySpend, a.BudgetUSD, req.Guardrails.DailyBudgetUSD, ErrBudgetExceeded)
		}
	}

	if strings.TrimSpace(a.ActiveSessionID) == "" {
		a.ActiveSessionID = "ses_" + uuid.NewString()
	}

	var foundingTask *Task
	if req.FoundingTask != nil {
		ft := *req.FoundingTask
		if strings.TrimSpace(ft.ID) == "" {
			ft.ID = "tsk_" + uuid.NewString()
		}
		ft.AgentID = a.ID
		if strings.TrimSpace(ft.SessionID) == "" {
			ft.SessionID = a.ActiveSessionID
		}
		a.FoundingTaskID = ft.ID
		foundingTask = &ft
	}

	if owner == "" {
		owner = authz.DaemonOwner()
	}
	a.OwnerPrincipal = owner
	a.Visibility = authz.NormalizeVisibility(a.Visibility)

	if _, err := tx.Exec(`
		INSERT INTO agents (
			id, name, kind, spec_ref, spec_pin, charter, founding_task_id, active_session_id,
			harness, origin, owner_principal, visibility, state, blocked, blocked_kind, blocked_payload_json, blocked_at, idle_warm_until,
			depth, budget_usd, allocated_child_budget_usd, total_cost_usd, created_at, updated_at, retired_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', '', '', '', ?, ?, 0.0, 0.0, ?, ?, '')`,
		a.ID, a.Name, a.Kind, strings.TrimSpace(a.SpecRef), strings.TrimSpace(a.SpecPin), a.Charter,
		a.FoundingTaskID, a.ActiveSessionID, a.Harness, AgentOriginManaged, a.OwnerPrincipal, a.Visibility, string(a.State),
		a.Depth, a.BudgetUSD, nowStr, nowStr,
	); err != nil {
		return AgentDetail{}, err
	}

	if _, err := tx.Exec(`
		INSERT INTO agent_sessions (
			id, agent_id, harness, native_session_id, spec_pin, status, recorded_tokens,
			rollover_summary, parent_session_id, idempotency_key, created_at, updated_at, ended_at
		) VALUES (?, ?, ?, '', ?, 'active', 0, '', '', '', ?, ?, '')`,
		a.ActiveSessionID, a.ID, a.Harness, strings.TrimSpace(a.SpecPin), nowStr, nowStr,
	); err != nil {
		return AgentDetail{}, err
	}

	if parentID != "" {
		for _, et := range []EdgeType{EdgeSpawnedBy, EdgeReportsTo} {
			if _, err := tx.Exec(`
				INSERT INTO agent_edges (from_agent_id, to_agent_id, edge_type, valid_from, valid_to)
				VALUES (?, ?, ?, ?, '')`,
				a.ID, parentID, string(et), nowStr,
			); err != nil {
				return AgentDetail{}, err
			}
		}
		if _, err := tx.Exec(`
			INSERT INTO spawn_events (subtree_root_id, parent_agent_id, child_agent_id, created_at)
			VALUES (?, ?, ?, ?)`,
			subtreeRootID, parentID, a.ID, nowStr,
		); err != nil {
			return AgentDetail{}, err
		}
	}

	if strings.TrimSpace(req.WorkDir) != "" {
		if err := ensureManagedWorkspaceTx(
			tx, a.ID, a.Name, req.WorkDir, envKind, req.DriverName, req.WorkspaceID,
			req.RemoteRef, req.RemotePrincipal, req.EgressProfile, req.RepoRef, iso, accessMode, a.OwnerPrincipal,
			req.RWPaths, req.ROPaths, req.DeniedPaths, nowStr,
		); err != nil {
			return AgentDetail{}, err
		}
	}

	if foundingTask != nil {
		if strings.TrimSpace(foundingTask.RequesterPrincipal) == "" {
			if sp := strings.TrimSpace(req.InitialSenderPrincipal); sp != "" {
				foundingTask.RequesterPrincipal = sp
			} else {
				foundingTask.RequesterPrincipal = a.OwnerPrincipal
			}
		}
		if err := upsertTaskTxAt(tx, *foundingTask, nowStr); err != nil {
			return AgentDetail{}, err
		}
	}

	if strings.TrimSpace(req.InitialPrompt) != "" {
		senderPrincipal := strings.TrimSpace(req.InitialSenderPrincipal)
		if senderPrincipal == "" {
			senderPrincipal = a.OwnerPrincipal
		}
		if _, err := enqueueInboxTx(tx, EnqueueInboxReq{
			AgentID:         a.ID,
			SenderID:        strings.TrimSpace(req.InitialSenderID),
			SenderPrincipal: senderPrincipal,
			Mode:            "follow_up",
			Urgency:         "immediate",
			IdempotencyKey:  strings.TrimSpace(req.InitialIdempotencyKey),
			Body:            req.InitialPrompt,
			Debounce:        0,
		}, now); err != nil {
			return AgentDetail{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return AgentDetail{}, err
	}
	return d.GetAgentDetail(a.ID)
}

const approvalSelectCols = `nonce, agent_id, owner_principal, session_id, turn_seq, fence_token, adapter_request_id, kind, summary, expires_at, resolved_at, decision, approver_id, approver_principal, approver_transport, approver_uid, approver_pid, approver_surface, created_at`

func scanApproval(scanner interface{ Scan(...any) error }) (Approval, error) {
	var a Approval
	err := scanner.Scan(
		&a.Nonce, &a.AgentID, &a.OwnerPrincipal, &a.SessionID, &a.TurnSeq, &a.FenceToken, &a.AdapterRequestID,
		&a.Kind, &a.Summary, &a.ExpiresAt, &a.ResolvedAt, &a.Decision, &a.ApproverID, &a.ApproverPrincipal,
		&a.ApproverTransport, &a.ApproverUID, &a.ApproverPID, &a.ApproverSurface, &a.CreatedAt,
	)
	return a, err
}

// RecordAgentBlocked atomically records blocked status, optional single-use approval nonce bound
// to (agent_id, adapter_request_id, fence_token), optional blocked_timeout timer, optional parent
// inbox wake, and transactional outbox items under the leader fence.
func (d *DaemonStore) RecordAgentBlocked(fence LeaderFence, req RecordBlockedReq, now time.Time) (Approval, error) {
	agentID := strings.TrimSpace(req.AgentID)
	if agentID == "" {
		return Approval{}, fmt.Errorf("record agent blocked: agent_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = "approval"
	}
	payloadJSON := strings.TrimSpace(req.PayloadJSON)
	if payloadJSON == "" {
		payloadJSON = "{}"
	}

	tx, err := d.db.Begin()
	if err != nil {
		return Approval{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return Approval{}, err
	}

	res, err := tx.Exec(`
		UPDATE agents
		SET blocked = 1,
		    blocked_kind = ?,
		    blocked_payload_json = ?,
		    blocked_at = ?,
		    updated_at = ?
		WHERE id = ?`,
		kind, payloadJSON, nowStr, nowStr, agentID,
	)
	if err != nil {
		return Approval{}, err
	}
	if n, rerr := res.RowsAffected(); rerr != nil {
		return Approval{}, rerr
	} else if n == 0 {
		return Approval{}, fmt.Errorf("agent %q: %w", agentID, ErrNotFound)
	}

	var agentOwner string
	_ = tx.QueryRow(`SELECT owner_principal FROM agents WHERE id = ?`, agentID).Scan(&agentOwner)
	if strings.TrimSpace(agentOwner) == "" {
		agentOwner = authz.DaemonOwner()
	}

	var minted Approval
	if req.MintApproval {
		nonce := strings.TrimSpace(req.Nonce)
		if nonce == "" {
			var nerr error
			nonce, nerr = generateRandomHexNonce()
			if nerr != nil {
				return Approval{}, nerr
			}
		}
		ttl := req.ApprovalTTL
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
		appKind := kind
		if appKind != "input" {
			appKind = "approval"
		}
		expiresAt := formatLeaseTime(now.Add(ttl))
		minted = Approval{
			Nonce:            nonce,
			AgentID:          agentID,
			OwnerPrincipal:   agentOwner,
			SessionID:        strings.TrimSpace(req.SessionID),
			TurnSeq:          req.TurnSeq,
			FenceToken:       fence.FenceToken,
			AdapterRequestID: strings.TrimSpace(req.AdapterRequestID),
			Kind:             appKind,
			Summary:          strings.TrimSpace(req.Summary),
			ExpiresAt:        expiresAt,
			ApproverUID:      -1,
			CreatedAt:        nowStr,
		}
		if _, err := tx.Exec(`
			INSERT INTO approvals (
				nonce, agent_id, owner_principal, session_id, turn_seq, fence_token, adapter_request_id,
				kind, summary, expires_at, resolved_at, decision, approver_id, approver_principal,
				approver_transport, approver_uid, approver_pid, approver_surface, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', '', '', -1, 0, '', ?)`,
			minted.Nonce, minted.AgentID, minted.OwnerPrincipal, minted.SessionID, minted.TurnSeq, minted.FenceToken,
			minted.AdapterRequestID, minted.Kind, minted.Summary, minted.ExpiresAt, minted.CreatedAt,
		); err != nil {
			return Approval{}, err
		}
	}

	if !req.BlockedTimeoutAt.IsZero() {
		dedupeKey := "blocked:" + agentID
		if minted.Nonce != "" {
			dedupeKey += ":" + minted.Nonce
		}
		tmPayload, _ := json.Marshal(map[string]any{
			"nonce":    minted.Nonce,
			"agent_id": agentID,
			"kind":     kind,
			"summary":  strings.TrimSpace(req.Summary),
		})
		if err := upsertWakeTimerTx(tx, agentID, "blocked_timeout", dedupeKey, string(tmPayload), formatLeaseTime(req.BlockedTimeoutAt), nowStr, false); err != nil {
			return Approval{}, err
		}
	}

	if req.ParentInboxReq != nil {
		if _, err := enqueueInboxTx(tx, *req.ParentInboxReq, now); err != nil {
			return Approval{}, err
		}
	}

	if err := insertOutboxItemsTx(tx, req.OutboxItems, nowStr); err != nil {
		return Approval{}, err
	}

	if err := tx.Commit(); err != nil {
		return Approval{}, err
	}
	return minted, nil
}

// ListApprovals lists approval nonces, optionally filtered by agent_id and unresolved status.
func (d *DaemonStore) ListApprovals(agentID string, openOnly bool, limit int) ([]Approval, error) {
	if limit <= 0 {
		limit = 100
	}
	var where []string
	var args []any
	if aid := strings.TrimSpace(agentID); aid != "" {
		where = append(where, `agent_id = ?`)
		args = append(args, aid)
	}
	if openOnly {
		where = append(where, `resolved_at = ''`)
	}
	q := `SELECT ` + approvalSelectCols + ` FROM approvals`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` ORDER BY created_at DESC, nonce ASC LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Approval{}
	for rows.Next() {
		a, serr := scanApproval(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetApproval fetches a single approval record by its cryptographic nonce.
func (d *DaemonStore) GetApproval(nonce string) (Approval, error) {
	n := strings.TrimSpace(nonce)
	if n == "" {
		return Approval{}, ErrApprovalNotFound
	}
	a, err := scanApproval(d.db.QueryRow(`SELECT `+approvalSelectCols+` FROM approvals WHERE nonce = ?`, n))
	if errors.Is(err, sql.ErrNoRows) {
		return Approval{}, fmt.Errorf("approval %q: %w", n, ErrApprovalNotFound)
	}
	return a, err
}

// ResolveApproval atomically consumes a single-use approval nonce once, cancels its blocked_timeout
// timer, and clears agents.blocked if no other open approvals remain for that agent.
func (d *DaemonStore) ResolveApproval(nonce, decision, approverID string, now time.Time) (Approval, error) {
	return d.ResolveApprovalWithMeta(nonce, decision, ApprovalResolutionMeta{
		ApproverID: approverID,
		PeerUID:    -1,
	}, now)
}

// ResolveApprovalWithMeta atomically consumes a single-use approval nonce once with full
// server-derived approver provenance persisted on the approvals row.
func (d *DaemonStore) ResolveApprovalWithMeta(nonce, decision string, meta ApprovalResolutionMeta, now time.Time) (Approval, error) {
	n := strings.TrimSpace(nonce)
	if n == "" {
		return Approval{}, ErrApprovalNotFound
	}
	dec := strings.ToLower(strings.TrimSpace(decision))
	switch dec {
	case "allow", "deny", "reply":
	default:
		return Approval{}, fmt.Errorf("invalid approval decision %q (expected allow|deny|reply)", decision)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	approver := strings.TrimSpace(meta.ApproverID)
	approverPrincipal := strings.TrimSpace(meta.ApproverPrincipal)
	transport := strings.TrimSpace(meta.Transport)
	surface := strings.TrimSpace(meta.Surface)
	peerUID := meta.PeerUID
	peerPID := meta.PeerPID
	if peerPID < 0 {
		peerPID = 0
	}

	tx, err := d.db.Begin()
	if err != nil {
		return Approval{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// Acquire write lock upfront before reading so concurrent resolves serialize cleanly.
	lockRes, err := tx.Exec(`UPDATE approvals SET nonce = nonce WHERE nonce = ?`, n)
	if err != nil {
		return Approval{}, err
	}
	if rows, rerr := lockRes.RowsAffected(); rerr != nil {
		return Approval{}, rerr
	} else if rows == 0 {
		return Approval{}, fmt.Errorf("approval %q: %w", n, ErrApprovalNotFound)
	}

	app, err := scanApproval(tx.QueryRow(`SELECT `+approvalSelectCols+` FROM approvals WHERE nonce = ?`, n))
	if errors.Is(err, sql.ErrNoRows) {
		return Approval{}, fmt.Errorf("approval %q: %w", n, ErrApprovalNotFound)
	}
	if err != nil {
		return Approval{}, err
	}
	if app.ResolvedAt != "" {
		return Approval{}, fmt.Errorf("approval %q: %w", n, ErrApprovalConsumed)
	}
	if app.ExpiresAt != "" && app.ExpiresAt < nowStr {
		return Approval{}, fmt.Errorf("approval %q: %w", n, ErrApprovalExpired)
	}
	// Approvals resolve ONLY when approver_principal matches the approval's owner_principal.
	if approverPrincipal != "" && strings.TrimSpace(app.OwnerPrincipal) != "" && approverPrincipal != strings.TrimSpace(app.OwnerPrincipal) {
		return Approval{}, fmt.Errorf("approval %q (owner=%s, approver=%s): %w", n, app.OwnerPrincipal, approverPrincipal, ErrApprovalForbidden)
	}
	storedApproverPrincipal := approverPrincipal
	if storedApproverPrincipal == "" {
		storedApproverPrincipal = app.OwnerPrincipal
	}

	res, err := tx.Exec(`
		UPDATE approvals
		SET resolved_at = ?, decision = ?, approver_id = ?, approver_principal = ?,
		    approver_transport = ?, approver_uid = ?, approver_pid = ?, approver_surface = ?
		WHERE nonce = ? AND resolved_at = ''`,
		nowStr, dec, approver, storedApproverPrincipal, transport, peerUID, peerPID, surface, n,
	)
	if err != nil {
		return Approval{}, err
	}
	if rows, rerr := res.RowsAffected(); rerr != nil {
		return Approval{}, rerr
	} else if rows != 1 {
		return Approval{}, fmt.Errorf("approval %q: %w", n, ErrApprovalConsumed)
	}

	app.ResolvedAt = nowStr
	app.Decision = dec
	app.ApproverID = approver
	app.ApproverPrincipal = storedApproverPrincipal
	app.ApproverTransport = transport
	app.ApproverUID = peerUID
	app.ApproverPID = peerPID
	app.ApproverSurface = surface

	if _, err := tx.Exec(`
		UPDATE wake_timers
		SET fired_at = ?
		WHERE agent_id = ? AND kind = 'blocked_timeout' AND dedupe_key = ? AND fired_at = ''`,
		nowStr, app.AgentID, "blocked:"+app.AgentID+":"+app.Nonce,
	); err != nil {
		return Approval{}, err
	}

	var remaining int
	if err := tx.QueryRow(`
		SELECT COUNT(1)
		FROM approvals
		WHERE agent_id = ? AND resolved_at = '' AND expires_at >= ?`,
		app.AgentID, nowStr,
	).Scan(&remaining); err != nil {
		return Approval{}, err
	}
	if remaining == 0 {
		if _, err := tx.Exec(`
			UPDATE agents
			SET blocked = 0, blocked_kind = '', blocked_payload_json = '', blocked_at = '', updated_at = ?
			WHERE id = ?`,
			nowStr, app.AgentID,
		); err != nil {
			return Approval{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return Approval{}, err
	}
	return app, nil
}

// ListActiveProcessPIDs returns active local OS PIDs registered in the processes table for
// non-retired agents (both managed and external).
func (d *DaemonStore) ListActiveProcessPIDs(localHost string) (map[int]string, error) {
	host := strings.TrimSpace(localHost)
	rows, err := d.db.Query(`
		SELECT p.pid, p.agent_id
		FROM processes p
		JOIN agents a ON a.id = p.agent_id
		WHERE a.state <> 'retired' AND p.ended_at = '' AND p.pid > 0
		  AND (? = '' OR p.host = '' OR p.host = ?)`,
		host, host,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int]string)
	for rows.Next() {
		var pid int
		var agentID string
		if err := rows.Scan(&pid, &agentID); err != nil {
			return nil, err
		}
		if pid > 0 {
			out[pid] = agentID
		}
	}
	return out, rows.Err()
}

// CancelTask marks a queued or running task canceled in one atomic transaction.
func (d *DaemonStore) CancelTask(taskID string, now time.Time) (Task, error) {
	id := strings.TrimSpace(taskID)
	if id == "" {
		return Task{}, fmt.Errorf("cancel task: task_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return Task{}, err
	}
	defer func() { _ = tx.Rollback() }()

	lockRes, err := tx.Exec(`UPDATE tasks SET updated_at = updated_at WHERE id = ?`, id)
	if err != nil {
		return Task{}, err
	}
	if rows, rerr := lockRes.RowsAffected(); rerr != nil {
		return Task{}, rerr
	} else if rows == 0 {
		return Task{}, fmt.Errorf("task %q: %w", id, ErrNotFound)
	}

	t, err := scanTask(tx.QueryRow(`
		SELECT id, agent_id, session_id, requester_id, requester_principal, external_link_id, idempotency_key,
		       prompt, status, outcome, report, snapshot_id, created_at, updated_at, completed_at
		FROM tasks WHERE id = ?`, id))
	if err != nil {
		return Task{}, err
	}
	switch t.Status {
	case TaskStatusCanceled:
		if err := tx.Commit(); err != nil {
			return Task{}, err
		}
		return t, nil
	case TaskStatusCompleted, TaskStatusFailed, TaskStatusRejected:
		return Task{}, fmt.Errorf("task %q is already %s: %w", id, t.Status, ErrConflict)
	}

	if _, err := tx.Exec(`
		UPDATE tasks
		SET status = ?, outcome = 'canceled', updated_at = ?, completed_at = ?
		WHERE id = ?`,
		string(TaskStatusCanceled), nowStr, nowStr, id,
	); err != nil {
		return Task{}, err
	}
	t.Status = TaskStatusCanceled
	t.Outcome = "canceled"
	t.UpdatedAt = nowStr
	t.CompletedAt = nowStr

	if err := tx.Commit(); err != nil {
		return Task{}, err
	}
	return t, nil
}

const agentSessionSelectCols = `id, agent_id, harness, native_session_id, spec_pin, status, recorded_tokens, rollover_summary, parent_session_id, idempotency_key, created_at, updated_at, ended_at`

func scanAgentSession(scanner interface{ Scan(...any) error }) (AgentSession, error) {
	var s AgentSession
	err := scanner.Scan(
		&s.ID, &s.AgentID, &s.Harness, &s.NativeSessionID, &s.SpecPin, &s.Status,
		&s.RecordedTokens, &s.RolloverSummary, &s.ParentSessionID, &s.IdempotencyKey,
		&s.CreatedAt, &s.UpdatedAt, &s.EndedAt,
	)
	return s, err
}

// RequestAgentRollover lazily flags an agent for rollover at its next wake without modifying
// any session rows or invoking any model provider.
func (d *DaemonStore) RequestAgentRollover(agentID, mode, targetHarness, reason string, now time.Time) (Agent, error) {
	id := strings.TrimSpace(agentID)
	if id == "" {
		return Agent{}, fmt.Errorf("request rollover: agent_id is required")
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = "rollover:summary"
	}
	switch m {
	case "rollover:summary", "fresh":
	default:
		return Agent{}, fmt.Errorf("request rollover: invalid mode %q (expected rollover:summary|fresh)", mode)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return Agent{}, err
	}
	defer func() { _ = tx.Rollback() }()

	lockRes, err := tx.Exec(`UPDATE agents SET updated_at = updated_at WHERE id = ?`, id)
	if err != nil {
		return Agent{}, err
	}
	if rows, rerr := lockRes.RowsAffected(); rerr != nil {
		return Agent{}, rerr
	} else if rows == 0 {
		return Agent{}, fmt.Errorf("agent %q: %w", id, ErrNotFound)
	}

	var curState string
	if err := tx.QueryRow(`SELECT state FROM agents WHERE id = ?`, id).Scan(&curState); err != nil {
		return Agent{}, err
	}
	if AgentState(curState) == AgentStateRetired {
		return Agent{}, fmt.Errorf("agent %q is retired: %w", id, ErrConflict)
	}

	if _, err := tx.Exec(`
		UPDATE agents
		SET pending_rollover_mode = ?,
		    pending_rollover_harness = ?,
		    pending_rollover_reason = ?,
		    updated_at = ?
		WHERE id = ?`,
		m, strings.TrimSpace(targetHarness), strings.TrimSpace(reason), nowStr, id,
	); err != nil {
		return Agent{}, err
	}

	agt, err := scanAgent(tx.QueryRow(`SELECT `+agentSelectCols+` FROM agents WHERE id = ?`, id))
	if err != nil {
		return Agent{}, err
	}
	if err := tx.Commit(); err != nil {
		return Agent{}, err
	}
	return agt, nil
}

// CommitAgentRollover atomically closes the active session (status='rolled_over', never deleted),
// creates ONE new active session under the same Agent and sticky spec_pin, updates agents + charges
// rollover cost + records usage_ledger, and clears pending_rollover_* under the leader fence.
// Strictly idempotent on (agent_id, idempotency_key), (agent_id, parent_session_id = OldSessionID),
// and NewSessionID inside the fenced transaction.
func (d *DaemonStore) CommitAgentRollover(fence LeaderFence, req CommitRolloverReq, now time.Time) (AgentSession, error) {
	agentID := strings.TrimSpace(req.AgentID)
	if agentID == "" {
		return AgentSession{}, fmt.Errorf("commit rollover: agent_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	oldSessID := strings.TrimSpace(req.OldSessionID)
	newSessID := strings.TrimSpace(req.NewSessionID)
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	summaryCost := req.SummaryCostUSD
	if summaryCost < 0 {
		summaryCost = 0
	}

	tx, err := d.db.Begin()
	if err != nil {
		return AgentSession{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return AgentSession{}, err
	}

	lockRes, err := tx.Exec(`UPDATE agents SET updated_at = updated_at WHERE id = ?`, agentID)
	if err != nil {
		return AgentSession{}, err
	}
	if rows, rerr := lockRes.RowsAffected(); rerr != nil {
		return AgentSession{}, rerr
	} else if rows == 0 {
		return AgentSession{}, fmt.Errorf("agent %q: %w", agentID, ErrNotFound)
	}

	var curState, curActiveSID, curHarness, curSpecPin string
	if err := tx.QueryRow(`
		SELECT state, active_session_id, harness, spec_pin
		FROM agents
		WHERE id = ?`, agentID,
	).Scan(&curState, &curActiveSID, &curHarness, &curSpecPin); err != nil {
		return AgentSession{}, err
	}
	if AgentState(curState) == AgentStateRetired {
		return AgentSession{}, fmt.Errorf("agent %q is retired: %w", agentID, ErrConflict)
	}

	// Idempotency checks BEFORE closing sessions, inserting rows, or charging spend.
	if idemKey != "" {
		existing, gerr := scanAgentSession(tx.QueryRow(`
			SELECT `+agentSessionSelectCols+`
			FROM agent_sessions
			WHERE agent_id = ? AND idempotency_key = ?
			LIMIT 1`, agentID, idemKey,
		))
		if gerr == nil {
			if err := tx.Commit(); err != nil {
				return AgentSession{}, err
			}
			return existing, nil
		}
		if !errors.Is(gerr, sql.ErrNoRows) {
			return AgentSession{}, gerr
		}
	}
	if oldSessID != "" {
		existing, gerr := scanAgentSession(tx.QueryRow(`
			SELECT `+agentSessionSelectCols+`
			FROM agent_sessions
			WHERE agent_id = ? AND parent_session_id = ?
			ORDER BY created_at DESC, id DESC
			LIMIT 1`, agentID, oldSessID,
		))
		if gerr == nil {
			if err := tx.Commit(); err != nil {
				return AgentSession{}, err
			}
			return existing, nil
		}
		if !errors.Is(gerr, sql.ErrNoRows) {
			return AgentSession{}, gerr
		}
	}
	if newSessID != "" {
		existing, gerr := scanAgentSession(tx.QueryRow(`
			SELECT `+agentSessionSelectCols+`
			FROM agent_sessions
			WHERE id = ?`, newSessID,
		))
		if gerr == nil {
			if existing.AgentID != agentID {
				return AgentSession{}, fmt.Errorf("session %q belongs to another agent: %w", newSessID, ErrConflict)
			}
			if err := tx.Commit(); err != nil {
				return AgentSession{}, err
			}
			return existing, nil
		}
		if !errors.Is(gerr, sql.ErrNoRows) {
			return AgentSession{}, gerr
		}
	}

	if oldSessID == "" {
		var foundActive string
		if qerr := tx.QueryRow(`
			SELECT id FROM agent_sessions
			WHERE agent_id = ? AND status = 'active'
			ORDER BY created_at DESC, id DESC
			LIMIT 1`, agentID,
		).Scan(&foundActive); qerr == nil && foundActive != "" {
			oldSessID = foundActive
		} else {
			oldSessID = strings.TrimSpace(curActiveSID)
		}
	}
	if newSessID == "" {
		newSessID = "ses_" + uuid.NewString()
	}
	targetHarness := strings.TrimSpace(req.TargetHarness)
	if targetHarness == "" {
		targetHarness = curHarness
	}

	// Close all currently active sessions as rolled_over (NEVER DELETE).
	if _, err := tx.Exec(`
		UPDATE agent_sessions
		SET status = 'rolled_over', ended_at = ?, updated_at = ?
		WHERE agent_id = ? AND status = 'active'`,
		nowStr, nowStr, agentID,
	); err != nil {
		return AgentSession{}, err
	}

	sess := AgentSession{
		ID:              newSessID,
		AgentID:         agentID,
		Harness:         targetHarness,
		SpecPin:         curSpecPin,
		Status:          "active",
		RecordedTokens:  0,
		RolloverSummary: req.Summary,
		ParentSessionID: oldSessID,
		IdempotencyKey:  idemKey,
		CreatedAt:       nowStr,
		UpdatedAt:       nowStr,
	}
	if _, err := tx.Exec(`
		INSERT INTO agent_sessions (
			id, agent_id, harness, native_session_id, spec_pin, status, recorded_tokens,
			rollover_summary, parent_session_id, idempotency_key, created_at, updated_at, ended_at
		) VALUES (?, ?, ?, '', ?, 'active', 0, ?, ?, ?, ?, ?, '')`,
		sess.ID, sess.AgentID, sess.Harness, sess.SpecPin, sess.RolloverSummary,
		sess.ParentSessionID, sess.IdempotencyKey, sess.CreatedAt, sess.UpdatedAt,
	); err != nil {
		return AgentSession{}, err
	}

	chargeCost := summaryCost
	if req.CostAlreadyRecorded {
		chargeCost = 0
	}
	if req.MatchPending {
		// Only clear pending_rollover_* if no newer concurrent rollover request replaced them
		// while the summary provider call or pre-commit work was running.
		if _, err := tx.Exec(`
		UPDATE agents
		SET active_session_id = ?,
		    harness = ?,
		    total_cost_usd = total_cost_usd + ?,
		    pending_rollover_mode = CASE
		        WHEN pending_rollover_mode = ? AND pending_rollover_harness = ? AND pending_rollover_reason = ? THEN ''
		        ELSE pending_rollover_mode
		    END,
		    pending_rollover_harness = CASE
		        WHEN pending_rollover_mode = ? AND pending_rollover_harness = ? AND pending_rollover_reason = ? THEN ''
		        ELSE pending_rollover_harness
		    END,
		    pending_rollover_reason = CASE
		        WHEN pending_rollover_mode = ? AND pending_rollover_harness = ? AND pending_rollover_reason = ? THEN ''
		        ELSE pending_rollover_reason
		    END,
		    updated_at = ?
		WHERE id = ?`,
			sess.ID, targetHarness, chargeCost,
			req.ExpectedPendingMode, req.ExpectedPendingHarness, req.ExpectedPendingReason,
			req.ExpectedPendingMode, req.ExpectedPendingHarness, req.ExpectedPendingReason,
			req.ExpectedPendingMode, req.ExpectedPendingHarness, req.ExpectedPendingReason,
			nowStr, agentID,
		); err != nil {
			return AgentSession{}, err
		}
	} else {
		if _, err := tx.Exec(`
		UPDATE agents
		SET active_session_id = ?,
		    harness = ?,
		    total_cost_usd = total_cost_usd + ?,
		    pending_rollover_mode = '',
		    pending_rollover_harness = '',
		    pending_rollover_reason = '',
		    updated_at = ?
		WHERE id = ?`,
			sess.ID, targetHarness, chargeCost, nowStr, agentID,
		); err != nil {
			return AgentSession{}, err
		}
	}

	if !req.CostAlreadyRecorded && (summaryCost > 0 || req.SummaryInputTokens > 0 || req.SummaryOutputTokens > 0 || req.SummaryCachedTokens > 0) {
		day := now.UTC().Format("2006-01-02")
		if _, err := tx.Exec(`
			INSERT INTO usage_ledger (
				day, timestamp, session_id, parent_session_id, kind, model,
				input_tokens, cached_tokens, output_tokens, cost_usd, dedupe_key
			) VALUES (?, ?, ?, ?, 'rollover', ?, ?, ?, ?, ?, '')`,
			day, nowStr, sess.ID, oldSessID, strings.TrimSpace(req.SummaryModel),
			req.SummaryInputTokens, req.SummaryCachedTokens, req.SummaryOutputTokens, summaryCost,
		); err != nil {
			return AgentSession{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return AgentSession{}, err
	}
	return sess, nil
}

// RecordControlPlaneUsage durably and idempotently records control-plane provider spend (e.g., a
// C4 rollover summary call) into usage_ledger and agents.total_cost_usd keyed by dedupe_key.
// Calling it right after a real provider call ensures spend is never lost even if a subsequent
// session rollover commit fails (ErrLeaseLost, failover duplicate, etc.).
func (d *DaemonStore) RecordControlPlaneUsage(req ControlPlaneUsageReq, now time.Time) (bool, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	cost := req.CostUSD
	if cost < 0 {
		cost = 0
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "rollover"
	}
	dedupe := strings.TrimSpace(req.DedupeKey)
	day := now.UTC().Format("2006-01-02")

	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	usagePrincipal := strings.TrimSpace(req.Principal)
	if usagePrincipal == "" && strings.TrimSpace(req.AgentID) != "" {
		_ = tx.QueryRow(`SELECT owner_principal FROM agents WHERE id = ?`, strings.TrimSpace(req.AgentID)).Scan(&usagePrincipal)
	}
	if strings.TrimSpace(usagePrincipal) == "" {
		usagePrincipal = authz.DaemonOwner()
	}

	if dedupe != "" {
		var id int64
		err = tx.QueryRow(`
			INSERT INTO usage_ledger (
				day, timestamp, session_id, parent_session_id, principal, kind, model,
				input_tokens, cached_tokens, output_tokens, cost_usd, dedupe_key
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(dedupe_key) WHERE dedupe_key <> '' DO NOTHING
			RETURNING id`,
			day, nowStr, strings.TrimSpace(req.SessionID), strings.TrimSpace(req.ParentSessionID),
			usagePrincipal, kind, strings.TrimSpace(req.Model), req.InputTokens, req.CachedTokens, req.OutputTokens, cost, dedupe,
		).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			if cerr := tx.Commit(); cerr != nil {
				return false, cerr
			}
			return false, nil
		}
		if err != nil {
			return false, err
		}
	} else {
		if _, err := tx.Exec(`
			INSERT INTO usage_ledger (
				day, timestamp, session_id, parent_session_id, principal, kind, model,
				input_tokens, cached_tokens, output_tokens, cost_usd, dedupe_key
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '')`,
			day, nowStr, strings.TrimSpace(req.SessionID), strings.TrimSpace(req.ParentSessionID),
			usagePrincipal, kind, strings.TrimSpace(req.Model), req.InputTokens, req.CachedTokens, req.OutputTokens, cost,
		); err != nil {
			return false, err
		}
	}

	if aid := strings.TrimSpace(req.AgentID); aid != "" && cost > 0 {
		if _, err := tx.Exec(`
			UPDATE agents
			SET total_cost_usd = total_cost_usd + ?, updated_at = ?
			WHERE id = ?`,
			cost, nowStr, aid,
		); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// ListAgentSessions lists durable session episodes for agentID ordered newest-first.
func (d *DaemonStore) ListAgentSessions(agentID string, limit int) ([]AgentSession, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.db.Query(`
		SELECT `+agentSessionSelectCols+`
		FROM agent_sessions
		WHERE agent_id = ?
		ORDER BY created_at DESC, id DESC
		LIMIT ?`,
		strings.TrimSpace(agentID), limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentSession{}
	for rows.Next() {
		s, serr := scanAgentSession(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetActiveAgentSession returns the currently active AgentSession for agentID, if any.
func (d *DaemonStore) GetActiveAgentSession(agentID string) (AgentSession, bool, error) {
	s, err := scanAgentSession(d.db.QueryRow(`
		SELECT `+agentSessionSelectCols+`
		FROM agent_sessions
		WHERE agent_id = ? AND status = 'active'
		ORDER BY created_at DESC, id DESC
		LIMIT 1`,
		strings.TrimSpace(agentID),
	))
	if errors.Is(err, sql.ErrNoRows) {
		return AgentSession{}, false, nil
	}
	if err != nil {
		return AgentSession{}, false, err
	}
	return s, true, nil
}

// UpdateSessionNativeRef records the harness native_session_id on an agent_sessions row under the leader fence.
func (d *DaemonStore) UpdateSessionNativeRef(fence LeaderFence, sessionID, nativeSessionID string, now time.Time) error {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE agent_sessions
		SET native_session_id = ?, updated_at = ?
		WHERE id = ?`,
		strings.TrimSpace(nativeSessionID), nowStr, sid,
	); err != nil {
		return err
	}
	return tx.Commit()
}

const environmentSelectCols = `
	id, workspace_id, kind, root_path, root_dev, owner_principal, remote_principal, driver_name, sandbox_id, remote_ref,
	egress_profile, repo_ref, last_snapshot_id, last_promoted_snapshot_id, snapshot_pending, state, last_error,
	work_lost, work_lost_kind, work_lost_summary, work_lost_at, created_at, updated_at,
	sleep_tier, filesystem_generation_id, suspended_snapshot_id, suspended_at, tier_entered_at,
	held_memory_bytes, held_disk_bytes, placement_key, sleep_seq, last_wake_path, demotion_reason,
	demotion_state, demotion_target_tier, demotion_started_at, demotion_generation_id, demotion_in_progress_reason, sleep_fallback_reason`

func scanEnvironment(scanner interface{ Scan(...any) error }) (Environment, error) {
	var e Environment
	var rootDevInt int64
	var snapshotPendingInt, workLostInt int
	err := scanner.Scan(
		&e.ID, &e.WorkspaceID, &e.Kind, &e.RootPath, &rootDevInt, &e.OwnerPrincipal, &e.RemotePrincipal, &e.DriverName, &e.SandboxID, &e.RemoteRef,
		&e.EgressProfile, &e.RepoRef, &e.LastSnapshotID, &e.LastPromotedSnapshotID, &snapshotPendingInt, &e.State, &e.LastError,
		&workLostInt, &e.WorkLostKind, &e.WorkLostSummary, &e.WorkLostAt, &e.CreatedAt, &e.UpdatedAt,
		&e.SleepTier, &e.FilesystemGenerationID, &e.SuspendedSnapshotID, &e.SuspendedAt, &e.TierEnteredAt,
		&e.HeldMemoryBytes, &e.HeldDiskBytes, &e.PlacementKey, &e.SleepSeq, &e.LastWakePath, &e.DemotionReason,
		&e.DemotionState, &e.DemotionTargetTier, &e.DemotionStartedAt, &e.DemotionGenerationID, &e.DemotionInProgressReason, &e.SleepFallbackReason,
	)
	if rootDevInt > 0 {
		e.RootDev = uint64(rootDevInt)
	}
	e.SnapshotPending = snapshotPendingInt != 0
	e.WorkLost = workLostInt != 0
	return e, err
}

func (d *DaemonStore) getEnvironmentByID(envID string) (Environment, error) {
	row := d.db.QueryRow(`SELECT `+environmentSelectCols+` FROM environments WHERE id = ?`, strings.TrimSpace(envID))
	e, err := scanEnvironment(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Environment{}, fmt.Errorf("environment %q: %w", envID, ErrNotFound)
	}
	return e, err
}

// GetAgentEnvironment returns the active Environment row bound to agentID.
func (d *DaemonStore) GetAgentEnvironment(agentID string) (Environment, error) {
	row := d.db.QueryRow(`
		SELECT e.id, e.workspace_id, e.kind, e.root_path, e.root_dev, e.owner_principal, e.remote_principal, e.driver_name, e.sandbox_id, e.remote_ref,
		       e.egress_profile, e.repo_ref, e.last_snapshot_id, e.last_promoted_snapshot_id, e.snapshot_pending, e.state, e.last_error,
		       e.work_lost, e.work_lost_kind, e.work_lost_summary, e.work_lost_at, e.created_at, e.updated_at,
		       e.sleep_tier, e.filesystem_generation_id, e.suspended_snapshot_id, e.suspended_at, e.tier_entered_at,
		       e.held_memory_bytes, e.held_disk_bytes, e.placement_key, e.sleep_seq, e.last_wake_path, e.demotion_reason,
		       e.demotion_state, e.demotion_target_tier, e.demotion_started_at, e.demotion_generation_id, e.demotion_in_progress_reason, e.sleep_fallback_reason
		FROM workspace_mounts wm
		JOIN environments e ON e.id = wm.environment_id
		WHERE wm.agent_id = ? AND wm.active = 1
		LIMIT 1`,
		strings.TrimSpace(agentID),
	)
	e, err := scanEnvironment(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Environment{}, fmt.Errorf("environment for agent %q: %w", agentID, ErrNotFound)
	}
	return e, err
}

// UpdateEnvironmentRemoteRef persists remote sandbox binding, lifecycle state, and optional error detail.
func (d *DaemonStore) UpdateEnvironmentRemoteRef(envID, remoteRef, state, lastErr string, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" {
		return fmt.Errorf("update environment remote_ref: empty env_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	state = strings.TrimSpace(state)
	var res sql.Result
	var err error
	if state != "" {
		if state == "retired" {
			res, err = d.db.Exec(`
				UPDATE environments
				SET sandbox_id = '', remote_ref = ?, state = ?, last_error = ?, degraded_reason = '', updated_at = ?
				WHERE id = ?`,
				strings.TrimSpace(remoteRef), state, strings.TrimSpace(lastErr), nowStr, id,
			)
		} else {
			res, err = d.db.Exec(`
				UPDATE environments
				SET sandbox_id = CASE WHEN ? = '' THEN '' ELSE sandbox_id END,
				    remote_ref = ?, state = ?, last_error = ?, degraded_reason = '', updated_at = ?
				WHERE id = ? AND state <> 'retired'`,
				strings.TrimSpace(remoteRef), strings.TrimSpace(remoteRef), state, strings.TrimSpace(lastErr), nowStr, id,
			)
		}
	} else {
		res, err = d.db.Exec(`
			UPDATE environments
			SET sandbox_id = CASE WHEN ? = '' THEN '' ELSE sandbox_id END,
			    remote_ref = ?, last_error = ?, degraded_reason = '', updated_at = ?
			WHERE id = ? AND state <> 'retired'`,
			strings.TrimSpace(remoteRef), strings.TrimSpace(remoteRef), strings.TrimSpace(lastErr), nowStr, id,
		)
	}
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		var exists int
		if qerr := d.db.QueryRow(`SELECT COUNT(1) FROM environments WHERE id = ?`, id).Scan(&exists); qerr == nil && exists > 0 {
			return nil
		}
		return fmt.Errorf("environment %q: %w", id, ErrNotFound)
	}
	return nil
}

// UpdateEnvironmentBindingFenced atomically verifies the leader fence and updates
// sandbox_id, remote_ref, state, and last_error on envID (ignoring non-retired writes
// on an already-retired environment).
func (d *DaemonStore) UpdateEnvironmentBindingFenced(fence LeaderFence, envID, sandboxID, remoteRef, state, lastErr string, now time.Time) error {
	return d.UpdateEnvironmentBindingReasonFenced(fence, envID, sandboxID, remoteRef, state, lastErr, "", now)
}

// UpdateEnvironmentBindingReasonFenced is UpdateEnvironmentBindingFenced that also records a
// typed degraded reason in the SAME transaction (kept only when state is "degraded"), so no
// reader can observe a degraded environment without its reason.
func (d *DaemonStore) UpdateEnvironmentBindingReasonFenced(fence LeaderFence, envID, sandboxID, remoteRef, state, lastErr, degradedReason string, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" {
		return fmt.Errorf("update environment binding: empty env_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	state = strings.TrimSpace(state)
	reasonVal := ""
	if state == "degraded" {
		reasonVal = strings.TrimSpace(degradedReason)
	}

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	var res sql.Result
	if state != "" {
		if state == "retired" {
			res, err = tx.Exec(`
				UPDATE environments
				SET sandbox_id = ?, remote_ref = ?, state = ?, last_error = ?, degraded_reason = ?, updated_at = ?
				WHERE id = ?`,
				strings.TrimSpace(sandboxID), strings.TrimSpace(remoteRef), state, strings.TrimSpace(lastErr), reasonVal, nowStr, id,
			)
		} else {
			res, err = tx.Exec(`
				UPDATE environments
				SET sandbox_id = ?, remote_ref = ?, state = ?, last_error = ?, degraded_reason = ?, updated_at = ?
				WHERE id = ? AND state <> 'retired'`,
				strings.TrimSpace(sandboxID), strings.TrimSpace(remoteRef), state, strings.TrimSpace(lastErr), reasonVal, nowStr, id,
			)
		}
	} else {
		res, err = tx.Exec(`
			UPDATE environments
			SET sandbox_id = ?, remote_ref = ?, last_error = ?, degraded_reason = ?, updated_at = ?
			WHERE id = ? AND state <> 'retired'`,
			strings.TrimSpace(sandboxID), strings.TrimSpace(remoteRef), strings.TrimSpace(lastErr), reasonVal, nowStr, id,
		)
	}
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		var exists int
		if qerr := tx.QueryRow(`SELECT COUNT(1) FROM environments WHERE id = ?`, id).Scan(&exists); qerr == nil && exists > 0 {
			return tx.Commit()
		}
		return fmt.Errorf("environment %q: %w", id, ErrNotFound)
	}
	return tx.Commit()
}

// UpdateEnvironmentLastSnapshot atomically verifies the leader fence, persists the
// latest verified Zone 1 snapshot ID for envID, clears work_lost (since a fresh
// verified snapshot succeeded), and clears any degraded posture back to "running".
func (d *DaemonStore) UpdateEnvironmentLastSnapshot(fence LeaderFence, envID, snapshotID string, now time.Time) error {
	return d.updateEnvironmentLastSnapshot(fence, envID, snapshotID, false, now)
}

// UpdateEnvironmentLastSnapshotPreserveWorkLost atomically verifies the leader fence and
// updates last_snapshot_id WITHOUT clearing any recorded work_lost flag or metadata.
// Used by rewind restores and rollback compensation paths so destroying unsnapshotted
// work can never have its durable work_lost record erased.
func (d *DaemonStore) UpdateEnvironmentLastSnapshotPreserveWorkLost(fence LeaderFence, envID, snapshotID string, now time.Time) error {
	return d.updateEnvironmentLastSnapshot(fence, envID, snapshotID, true, now)
}

func (d *DaemonStore) updateEnvironmentLastSnapshot(fence LeaderFence, envID, snapshotID string, preserveWorkLost bool, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" {
		return fmt.Errorf("update environment last_snapshot_id: empty env_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	query := `
		UPDATE environments
		SET last_snapshot_id = ?,
		    last_error = '',
		    work_lost = 0,
		    work_lost_kind = '',
		    work_lost_summary = '',
		    work_lost_at = '',
		    state = CASE WHEN state = 'degraded' THEN 'running' ELSE state END,
		    updated_at = ?
		WHERE id = ? AND state <> 'retired'`
	if preserveWorkLost {
		query = `
		UPDATE environments
		SET last_snapshot_id = ?,
		    state = CASE WHEN state = 'degraded' THEN 'running' ELSE state END,
		    updated_at = ?
		WHERE id = ? AND state <> 'retired'`
	}
	res, err := tx.Exec(query, strings.TrimSpace(snapshotID), nowStr, id)
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		var exists int
		if qerr := tx.QueryRow(`SELECT COUNT(1) FROM environments WHERE id = ?`, id).Scan(&exists); qerr == nil && exists > 0 {
			return tx.Commit()
		}
		return fmt.Errorf("environment %q: %w", id, ErrNotFound)
	}
	return tx.Commit()
}

// SetEnvironmentLastPromotedSnapshotFenced atomically verifies the leader fence and records
// snapshotID as the most recent snapshot successfully exported (promoted) from envID's
// workspace. It never touches last_snapshot_id or work_lost state.
func (d *DaemonStore) SetEnvironmentLastPromotedSnapshotFenced(fence LeaderFence, envID, snapshotID string, now time.Time) error {
	id := strings.TrimSpace(envID)
	snap := strings.TrimSpace(snapshotID)
	if id == "" || snap == "" {
		return fmt.Errorf("set environment last_promoted_snapshot_id: empty env_id or snapshot_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	res, err := tx.Exec(`
		UPDATE environments
		SET last_promoted_snapshot_id = ?, updated_at = ?
		WHERE id = ? AND state <> 'retired'`, snap, nowStr, id)
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		var exists int
		if qerr := tx.QueryRow(`SELECT COUNT(1) FROM environments WHERE id = ?`, id).Scan(&exists); qerr != nil || exists == 0 {
			return fmt.Errorf("environment %q: %w", id, ErrNotFound)
		}
	}
	return tx.Commit()
}

// SetEnvironmentSnapshotPendingFenced atomically verifies the leader fence and updates
// the durable snapshot_pending marker on envID so daemon crashes or leadership failovers
// while an asynchronous snapshot is queued/in-flight never destroy unsnapshotted work.
func (d *DaemonStore) SetEnvironmentSnapshotPendingFenced(fence LeaderFence, envID string, pending bool, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" {
		return fmt.Errorf("set environment snapshot_pending: empty env_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	val := 0
	if pending {
		val = 1
	}

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	res, err := tx.Exec(`
		UPDATE environments
		SET snapshot_pending = ?, updated_at = ?
		WHERE id = ? AND state <> 'retired'`,
		val, nowStr, id,
	)
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		var exists int
		if qerr := tx.QueryRow(`SELECT COUNT(1) FROM environments WHERE id = ?`, id).Scan(&exists); qerr == nil && exists > 0 {
			return tx.Commit()
		}
		return fmt.Errorf("environment %q: %w", id, ErrNotFound)
	}
	return tx.Commit()
}

// ListRemoteAgentsForReconcile returns all non-retired remote-placed agents whose active
// environment still holds a non-empty sandbox_id/remote_ref, is in reap_pending state,
// or whose agent state is active/idle_warm/rescheduling, PLUS any retired remote-placed
// agents whose environment is still reap_pending with a non-empty sandbox_id/remote_ref
// awaiting teardown (N2(b)).
func (d *DaemonStore) ListRemoteAgentsForReconcile() ([]RemoteAgentEnvironment, error) {
	rows, err := d.db.Query(`
		SELECT a.id, a.name, a.kind, a.spec_ref, a.spec_pin, a.charter, a.founding_task_id, a.active_session_id,
		       a.harness, a.origin, a.owner_principal, a.visibility, a.state, a.blocked, a.blocked_kind, a.blocked_payload_json, a.blocked_at, a.idle_warm_until,
		       a.depth, a.budget_usd, a.allocated_child_budget_usd, a.total_cost_usd, a.cost_capacity_billed, a.cost_capacity_models, a.cost_untracked, a.cost_untracked_models,
		       a.pending_rollover_mode, a.pending_rollover_harness, a.pending_rollover_reason,
		       a.created_at, a.updated_at, a.retired_at,
		       e.id, e.workspace_id, e.kind, e.root_path, e.root_dev, e.owner_principal, e.remote_principal, e.driver_name, e.sandbox_id, e.remote_ref,
		       e.egress_profile, e.repo_ref, e.last_snapshot_id, e.last_promoted_snapshot_id, e.snapshot_pending, e.state, e.last_error,
		       e.work_lost, e.work_lost_kind, e.work_lost_summary, e.work_lost_at, e.created_at, e.updated_at,
		       e.sleep_tier, e.filesystem_generation_id, e.suspended_snapshot_id, e.suspended_at, e.tier_entered_at,
		       e.held_memory_bytes, e.held_disk_bytes, e.placement_key, e.sleep_seq, e.last_wake_path, e.demotion_reason,
		       e.demotion_state, e.demotion_target_tier, e.demotion_started_at, e.demotion_generation_id, e.demotion_in_progress_reason, e.sleep_fallback_reason
		FROM agents a
		JOIN workspace_mounts wm ON wm.agent_id = a.id AND wm.active = 1
		JOIN environments e ON e.id = wm.environment_id
		WHERE e.kind = ?
		  AND (
		        (a.state <> 'retired' AND (e.remote_ref <> '' OR e.sandbox_id <> '' OR e.snapshot_pending <> 0 OR e.state = 'reap_pending' OR a.state IN ('active', 'idle_warm', 'rescheduling')))
		        OR
		        (a.state = 'retired' AND e.state = 'reap_pending' AND (e.sandbox_id <> '' OR e.remote_ref <> ''))
		      )
		ORDER BY a.created_at ASC, a.id ASC`,
		EnvKindRemoteSandbox,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRemoteAgentEnvironments(rows)
}

// ListRemoteEnvironmentsWithErrors returns all non-retired remote-placed agents whose active
// environment is not reap_pending and has a non-empty last_error (including sleeping/blocked
// fail-fast agents with no sandbox_id/remote_ref), strictly for GET /v1/status diagnostics.
func (d *DaemonStore) ListRemoteEnvironmentsWithErrors() ([]RemoteAgentEnvironment, error) {
	rows, err := d.db.Query(`
		SELECT a.id, a.name, a.kind, a.spec_ref, a.spec_pin, a.charter, a.founding_task_id, a.active_session_id,
		       a.harness, a.origin, a.owner_principal, a.visibility, a.state, a.blocked, a.blocked_kind, a.blocked_payload_json, a.blocked_at, a.idle_warm_until,
		       a.depth, a.budget_usd, a.allocated_child_budget_usd, a.total_cost_usd, a.cost_capacity_billed, a.cost_capacity_models, a.cost_untracked, a.cost_untracked_models,
		       a.pending_rollover_mode, a.pending_rollover_harness, a.pending_rollover_reason,
		       a.created_at, a.updated_at, a.retired_at,
		       e.id, e.workspace_id, e.kind, e.root_path, e.root_dev, e.owner_principal, e.remote_principal, e.driver_name, e.sandbox_id, e.remote_ref,
		       e.egress_profile, e.repo_ref, e.last_snapshot_id, e.last_promoted_snapshot_id, e.snapshot_pending, e.state, e.last_error,
		       e.work_lost, e.work_lost_kind, e.work_lost_summary, e.work_lost_at, e.created_at, e.updated_at,
		       e.sleep_tier, e.filesystem_generation_id, e.suspended_snapshot_id, e.suspended_at, e.tier_entered_at,
		       e.held_memory_bytes, e.held_disk_bytes, e.placement_key, e.sleep_seq, e.last_wake_path, e.demotion_reason,
		       e.demotion_state, e.demotion_target_tier, e.demotion_started_at, e.demotion_generation_id, e.demotion_in_progress_reason, e.sleep_fallback_reason
		FROM agents a
		JOIN workspace_mounts wm ON wm.agent_id = a.id AND wm.active = 1
		JOIN environments e ON e.id = wm.environment_id
		WHERE e.kind = ?
		  AND a.state <> 'retired'
		  AND e.state <> 'reap_pending'
		  AND e.last_error <> ''
		ORDER BY e.updated_at DESC, a.id ASC`,
		EnvKindRemoteSandbox,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRemoteAgentEnvironments(rows)
}

// ListAllRemoteEnvironments returns EVERY remote_sandbox row from the environments table
// regardless of state (including retired, reap_pending, degraded, snapshot_pending, and
// unmounted rows) so leftover-sandbox scans NEVER reap any sandbox referenced by any row.
func (d *DaemonStore) ListAllRemoteEnvironments() ([]Environment, error) {
	rows, err := d.db.Query(`
		SELECT `+environmentSelectCols+`
		FROM environments
		WHERE kind = ?
		ORDER BY created_at ASC, id ASC`,
		EnvKindRemoteSandbox,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Environment{}
	for rows.Next() {
		e, serr := scanEnvironment(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecordDriverRun idempotently persists a driver run ID (yoke-driver-run) and its origin
// ("generated" vs "configured") used by this daemon so restarts and failover preserve
// ownership. Unknown/empty origin defaults fail-closed to "configured" (never auto-reaped).
func (d *DaemonStore) RecordDriverRun(driverName, runID, origin string, now time.Time) error {
	driverName = strings.TrimSpace(driverName)
	runID = strings.TrimSpace(runID)
	if driverName == "" || runID == "" {
		return nil
	}
	normOrigin := strings.ToLower(strings.TrimSpace(origin))
	if normOrigin != "generated" {
		normOrigin = "configured"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, err := d.db.Exec(
		`INSERT OR IGNORE INTO driver_runs (driver_name, run_id, origin, created_at) VALUES (?, ?, ?, ?)`,
		driverName, runID, normOrigin, formatLeaseTime(now),
	)
	return err
}

// ListDriverRuns returns all persisted run IDs recorded for driverName (or across all
// drivers when driverName is empty), ordered deterministically.
func (d *DaemonStore) ListDriverRuns(driverName string) ([]string, error) {
	driverName = strings.TrimSpace(driverName)
	var (
		rows *sql.Rows
		err  error
	)
	if driverName == "" {
		rows, err = d.db.Query(`SELECT DISTINCT run_id FROM driver_runs ORDER BY run_id ASC`)
	} else {
		rows, err = d.db.Query(`SELECT run_id FROM driver_runs WHERE driver_name = ? ORDER BY run_id ASC`, driverName)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var rid string
		if err := rows.Scan(&rid); err != nil {
			return nil, err
		}
		if rid != "" {
			out = append(out, rid)
		}
	}
	return out, rows.Err()
}

// ListReapableDriverRuns returns only randomly generated ("generated" origin) run IDs
// recorded by this daemon for driverName (or across all drivers when driverName is empty).
// Operator-configured run IDs are excluded so copied configs/env vars can never cause two
// daemons to reap each other's sandboxes.
func (d *DaemonStore) ListReapableDriverRuns(driverName string) ([]string, error) {
	driverName = strings.TrimSpace(driverName)
	var (
		rows *sql.Rows
		err  error
	)
	if driverName == "" {
		rows, err = d.db.Query(`SELECT DISTINCT run_id FROM driver_runs WHERE origin = 'generated' ORDER BY run_id ASC`)
	} else {
		rows, err = d.db.Query(`SELECT run_id FROM driver_runs WHERE driver_name = ? AND origin = 'generated' ORDER BY run_id ASC`, driverName)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var rid string
		if err := rows.Scan(&rid); err != nil {
			return nil, err
		}
		if rid != "" {
			out = append(out, rid)
		}
	}
	return out, rows.Err()
}

func scanRemoteAgentEnvironments(rows *sql.Rows) ([]RemoteAgentEnvironment, error) {
	out := []RemoteAgentEnvironment{}
	for rows.Next() {
		var a Agent
		var stateStr string
		var blocked, costCapacity, costUntracked int
		var capacityModelsRaw, untrackedModelsRaw string
		var rootDevInt int64
		var snapshotPendingInt, workLostInt int
		var e Environment
		if err := rows.Scan(
			&a.ID, &a.Name, &a.Kind, &a.SpecRef, &a.SpecPin, &a.Charter, &a.FoundingTaskID, &a.ActiveSessionID,
			&a.Harness, &a.Origin, &a.OwnerPrincipal, &a.Visibility, &stateStr, &blocked, &a.BlockedKind, &a.BlockedPayloadJSON, &a.BlockedAt, &a.IdleWarmUntil,
			&a.Depth, &a.BudgetUSD, &a.AllocatedChildBudgetUSD, &a.TotalCostUSD, &costCapacity, &capacityModelsRaw, &costUntracked, &untrackedModelsRaw,
			&a.PendingRolloverMode, &a.PendingRolloverHarness, &a.PendingRolloverReason,
			&a.CreatedAt, &a.UpdatedAt, &a.RetiredAt,
			&e.ID, &e.WorkspaceID, &e.Kind, &e.RootPath, &rootDevInt, &e.OwnerPrincipal, &e.RemotePrincipal, &e.DriverName, &e.SandboxID, &e.RemoteRef,
			&e.EgressProfile, &e.RepoRef, &e.LastSnapshotID, &e.LastPromotedSnapshotID, &snapshotPendingInt, &e.State, &e.LastError,
			&workLostInt, &e.WorkLostKind, &e.WorkLostSummary, &e.WorkLostAt, &e.CreatedAt, &e.UpdatedAt,
			&e.SleepTier, &e.FilesystemGenerationID, &e.SuspendedSnapshotID, &e.SuspendedAt, &e.TierEnteredAt,
			&e.HeldMemoryBytes, &e.HeldDiskBytes, &e.PlacementKey, &e.SleepSeq, &e.LastWakePath, &e.DemotionReason,
			&e.DemotionState, &e.DemotionTargetTier, &e.DemotionStartedAt, &e.DemotionGenerationID, &e.DemotionInProgressReason, &e.SleepFallbackReason,
		); err != nil {
			return nil, err
		}
		if rootDevInt > 0 {
			e.RootDev = uint64(rootDevInt)
		}
		a.Visibility = authz.NormalizeVisibility(a.Visibility)
		a.CostCapacityBilled = costCapacity != 0
		a.CostCapacityModels = parseUntrackedModels(capacityModelsRaw)
		a.CostUntracked = costUntracked != 0
		a.CostUntrackedModels = parseUntrackedModels(untrackedModelsRaw)
		e.SnapshotPending = snapshotPendingInt != 0
		e.WorkLost = workLostInt != 0
		if a.Origin == "" {
			a.Origin = AgentOriginManaged
		}
		a.StateSource = stateSourceForOrigin(a.Origin)
		a.State = AgentState(stateStr)
		a.Blocked = blocked != 0
		out = append(out, RemoteAgentEnvironment{Agent: a, Environment: e})
	}
	return out, rows.Err()
}

// ReconcileRemoteAgentOnStartup atomically verifies the leader fence, clears stale
// sandbox_id/remote_ref bindings, and transitions a non-retired remote-placed agent to
// sleeping so a restarted daemon never resumes a stale remote_ref without re-attestation.
func (d *DaemonStore) ReconcileRemoteAgentOnStartup(fence LeaderFence, agentID, envID string, now time.Time) error {
	aid := strings.TrimSpace(agentID)
	eid := strings.TrimSpace(envID)
	if aid == "" || eid == "" {
		return fmt.Errorf("reconcile remote agent startup: agent_id and env_id are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE environments
		SET sandbox_id = '',
		    remote_ref = '',
		    snapshot_pending = 0,
		    state = CASE WHEN EXISTS (SELECT 1 FROM agents WHERE id = ? AND state = 'retired') THEN 'retired' ELSE 'sleeping' END,
		    last_error = '',
		    updated_at = ?
		WHERE id = ? AND kind = ? AND state <> 'retired'`,
		aid, nowStr, eid, EnvKindRemoteSandbox,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE agents
		SET state = ?, idle_warm_until = '', updated_at = ?
		WHERE id = ? AND state <> ?`,
		string(AgentStateSleeping), nowStr, aid, string(AgentStateRetired),
	); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkRemoteEnvironmentReapPending atomically verifies the leader fence, keeps the stale
// sandbox_id/remote_ref intact, marks the environment state='reap_pending' with last_error,
// and transitions the agent to sleeping so a subsequent reconcile pass retries destroying it.
func (d *DaemonStore) MarkRemoteEnvironmentReapPending(fence LeaderFence, agentID, envID, lastErr string, now time.Time) error {
	aid := strings.TrimSpace(agentID)
	eid := strings.TrimSpace(envID)
	if aid == "" || eid == "" {
		return fmt.Errorf("mark remote env reap_pending: agent_id and env_id are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE environments
		SET state = 'reap_pending', last_error = ?, updated_at = ?
		WHERE id = ? AND kind = ? AND state <> 'retired'`,
		strings.TrimSpace(lastErr), nowStr, eid, EnvKindRemoteSandbox,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE agents
		SET state = ?, idle_warm_until = '', updated_at = ?
		WHERE id = ? AND state <> ?`,
		string(AgentStateSleeping), nowStr, aid, string(AgentStateRetired),
	); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkEnvironmentWorkLost atomically records an unsnapshotted remote work-loss event
// directly on the indexed environments row under the active leader fence.
// Cleared automatically by UpdateEnvironmentLastSnapshot on the next verified snapshot.
func (d *DaemonStore) MarkEnvironmentWorkLost(fence LeaderFence, envID, kind, summary string, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" {
		return fmt.Errorf("mark environment work_lost: empty env_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	k := strings.TrimSpace(kind)
	if k == "" {
		k = "work_lost"
	}
	s := strings.TrimSpace(summary)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	res, err := tx.Exec(`
		UPDATE environments
		SET work_lost = 1,
		    work_lost_kind = ?,
		    work_lost_summary = ?,
		    work_lost_at = ?,
		    updated_at = ?
		WHERE id = ?`,
		k, s, nowStr, nowStr, id,
	)
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		return fmt.Errorf("environment %q: %w", id, ErrNotFound)
	}
	return tx.Commit()
}

// ListWorkLostNotices returns environments flagged with work_lost=1 using the
// partial index idx_environments_work_lost (newest first).
// When agentID is non-empty, only notices for that agent are returned.
func (d *DaemonStore) ListWorkLostNotices(agentID string, limit int) ([]WorkLostNotice, error) {
	aid := strings.TrimSpace(agentID)
	query := `
		SELECT COALESCE(wm.agent_id, ''), e.work_lost_kind, e.workspace_id, e.sandbox_id, e.work_lost_summary, e.work_lost_at
		FROM environments e
		LEFT JOIN workspace_mounts wm ON wm.environment_id = e.id AND wm.active = 1
		WHERE e.work_lost <> 0`
	var args []any
	if aid != "" {
		query += ` AND wm.agent_id = ?`
		args = append(args, aid)
	}
	query += ` ORDER BY e.work_lost_at DESC, e.id ASC`
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []WorkLostNotice
	for rows.Next() {
		var n WorkLostNotice
		if err := rows.Scan(&n.AgentID, &n.Kind, &n.WorkspaceID, &n.SandboxID, &n.Error, &n.CreatedAt); err != nil {
			return nil, err
		}
		if n.Kind == "" {
			n.Kind = "work_lost"
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// RecordAgentEvent persists a durable control-plane audit/lifecycle event for agentID
// attributed to the internal "system" principal.
func (d *DaemonStore) RecordAgentEvent(agentID, kind, summary string, now time.Time) (AgentEvent, error) {
	return d.RecordAgentEventWithActor(agentID, kind, summary, authz.System().String(), now)
}

// RecordAgentEventWithActor persists a durable control-plane audit/lifecycle event for agentID
// with an explicit server-derived actor_principal.
func (d *DaemonStore) RecordAgentEventWithActor(agentID, kind, summary, actorPrincipal string, now time.Time) (AgentEvent, error) {
	aid := strings.TrimSpace(agentID)
	k := strings.TrimSpace(kind)
	s := strings.TrimSpace(summary)
	if aid == "" || k == "" || s == "" {
		return AgentEvent{}, fmt.Errorf("agent_id, kind, and summary are required")
	}
	actor := strings.TrimSpace(actorPrincipal)
	if actor == "" {
		actor = authz.System().String()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	var ev AgentEvent
	err := d.db.QueryRow(`
		INSERT INTO agent_events (agent_id, kind, summary, actor_principal, created_at)
		VALUES (?, ?, ?, ?, ?)
		RETURNING id, agent_id, kind, summary, actor_principal, created_at`,
		aid, k, s, actor, nowStr,
	).Scan(&ev.ID, &ev.AgentID, &ev.Kind, &ev.Summary, &ev.ActorPrincipal, &ev.CreatedAt)
	return ev, err
}

// ListAgentEvents returns the most recent durable control-plane events for agentID (newest first).
func (d *DaemonStore) ListAgentEvents(agentID string, limit int) ([]AgentEvent, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.db.Query(`
		SELECT id, agent_id, kind, summary, actor_principal, created_at
		FROM agent_events
		WHERE agent_id = ?
		ORDER BY id DESC
		LIMIT ?`,
		aid, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentEvent{}
	for rows.Next() {
		var ev AgentEvent
		if err := rows.Scan(&ev.ID, &ev.AgentID, &ev.Kind, &ev.Summary, &ev.ActorPrincipal, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// RecordAgentNotice persists a control-plane notice for n.AgentID. It is idempotent on
// (agent_id, notice_key): a repeat returns the existing row with created=false.
func (d *DaemonStore) RecordAgentNotice(n AgentNotice, now time.Time) (AgentNotice, bool, error) {
	n.AgentID = strings.TrimSpace(n.AgentID)
	n.Kind = strings.TrimSpace(n.Kind)
	n.NoticeKey = strings.TrimSpace(n.NoticeKey)
	if n.AgentID == "" || n.Kind == "" || strings.TrimSpace(n.Text) == "" {
		return AgentNotice{}, false, fmt.Errorf("agent_id, kind, and text are required")
	}
	if n.NoticeKey == "" {
		n.NoticeKey = n.Kind + ":" + n.SessionID + ":" + n.TaskID
	}
	if strings.TrimSpace(n.Sender) == "" {
		n.Sender = "control_plane"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dirs := n.IgnoredDirs
	if dirs == nil {
		dirs = []string{}
	}
	dirsJSON, err := json.Marshal(dirs)
	if err != nil {
		return AgentNotice{}, false, err
	}
	res, err := d.db.Exec(`
		INSERT OR IGNORE INTO agent_notices
		  (agent_id, notice_key, kind, subkind, sender, session_id, task_id, text, tier,
		   wake_path, fallback_reason, snapshot_restored, setup_ran, ignored_dirs_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		n.AgentID, n.NoticeKey, n.Kind, n.Subkind, n.Sender, n.SessionID, n.TaskID, n.Text, n.Tier,
		n.WakePath, n.FallbackReason, boolToInt(n.SnapshotRestored), boolToInt(n.SetupRan), string(dirsJSON), formatLeaseTime(now))
	if err != nil {
		return AgentNotice{}, false, err
	}
	affected, _ := res.RowsAffected()
	row := d.db.QueryRow(agentNoticeSelect+` WHERE agent_id = ? AND notice_key = ?`, n.AgentID, n.NoticeKey)
	out, err := scanAgentNotice(row)
	return out, affected > 0, err
}

// ListAgentNotices returns the most recent control-plane notices for agentID (newest first).
func (d *DaemonStore) ListAgentNotices(agentID string, limit int) ([]AgentNotice, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.db.Query(agentNoticeSelect+` WHERE agent_id = ? ORDER BY id DESC LIMIT ?`, aid, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentNotice{}
	for rows.Next() {
		n, err := scanAgentNotice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

const agentNoticeSelect = `SELECT id, agent_id, notice_key, kind, subkind, sender, session_id, task_id, text, tier,
	wake_path, fallback_reason, snapshot_restored, setup_ran, ignored_dirs_json, created_at FROM agent_notices`

func scanAgentNotice(sc interface{ Scan(...any) error }) (AgentNotice, error) {
	var n AgentNotice
	var snap, setup int
	var dirsJSON string
	if err := sc.Scan(&n.ID, &n.AgentID, &n.NoticeKey, &n.Kind, &n.Subkind, &n.Sender, &n.SessionID, &n.TaskID,
		&n.Text, &n.Tier, &n.WakePath, &n.FallbackReason, &snap, &setup, &dirsJSON, &n.CreatedAt); err != nil {
		return AgentNotice{}, err
	}
	n.SnapshotRestored, n.SetupRan = snap != 0, setup != 0
	n.IgnoredDirs = []string{}
	_ = json.Unmarshal([]byte(dirsJSON), &n.IgnoredDirs)
	return n, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

const agentHoldSelectCols = `agent_id, hold_id, wrapper_pid, wrapper_start_time, child_pid, child_start_time, pid_ns_inode, native_session_id, workdir, ttl_seconds, held_at, heartbeat_at`

func scanAgentHold(scanner interface{ Scan(...any) error }) (AgentHold, error) {
	var h AgentHold
	err := scanner.Scan(
		&h.AgentID, &h.HoldID, &h.WrapperPID, &h.WrapperStartTime,
		&h.ChildPID, &h.ChildStartTime, &h.PIDNSInode,
		&h.NativeSessionID, &h.WorkDir, &h.TTLSeconds, &h.HeldAt, &h.HeartbeatAt,
	)
	return h, err
}

// AcquireAgentHold atomically acquires an exclusive persisted hold on agentID under the
// active leader fence, transitions agents.state to "held", and cancels any pending idle_sleep timers.
func (d *DaemonStore) AcquireAgentHold(fence LeaderFence, hold AgentHold, now time.Time) (AgentHold, error) {
	aid := strings.TrimSpace(hold.AgentID)
	if aid == "" {
		return AgentHold{}, fmt.Errorf("agent_id is required")
	}
	if strings.TrimSpace(hold.HoldID) == "" {
		hold.HoldID = "hld_" + uuid.NewString()
	}
	if hold.TTLSeconds <= 0 {
		hold.TTLSeconds = 30
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	hold.AgentID = aid
	hold.HeldAt = nowStr
	hold.HeartbeatAt = nowStr

	tx, err := d.db.Begin()
	if err != nil {
		return AgentHold{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return AgentHold{}, err
	}
	var stateStr string
	if err := tx.QueryRow(`SELECT state FROM agents WHERE id = ?`, aid).Scan(&stateStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AgentHold{}, fmt.Errorf("agent %q: %w", aid, ErrNotFound)
		}
		return AgentHold{}, err
	}
	switch AgentState(stateStr) {
	case AgentStateRetired:
		return AgentHold{}, fmt.Errorf("agent %q is retired: %w", aid, ErrConflict)
	case AgentStateHeld:
		return AgentHold{}, fmt.Errorf("agent %q: %w", aid, ErrAgentAlreadyHeld)
	case AgentStateActive:
		return AgentHold{}, fmt.Errorf("agent %q: %w", aid, ErrAgentBusy)
	}
	var existing int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM agent_holds WHERE agent_id = ?`, aid).Scan(&existing); err != nil {
		return AgentHold{}, err
	}
	if existing > 0 {
		return AgentHold{}, fmt.Errorf("agent %q: %w", aid, ErrAgentAlreadyHeld)
	}
	if _, err := tx.Exec(`
		INSERT INTO agent_holds (agent_id, hold_id, wrapper_pid, wrapper_start_time, child_pid, child_start_time, pid_ns_inode, native_session_id, workdir, ttl_seconds, held_at, heartbeat_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		hold.AgentID, hold.HoldID, hold.WrapperPID, hold.WrapperStartTime,
		hold.ChildPID, hold.ChildStartTime, hold.PIDNSInode,
		hold.NativeSessionID, hold.WorkDir, hold.TTLSeconds, hold.HeldAt, hold.HeartbeatAt,
	); err != nil {
		return AgentHold{}, err
	}
	if _, err := tx.Exec(`UPDATE agents SET state = ?, idle_warm_until = '', updated_at = ? WHERE id = ?`,
		string(AgentStateHeld), nowStr, aid,
	); err != nil {
		return AgentHold{}, err
	}
	if _, err := tx.Exec(`UPDATE wake_timers SET fired_at = ? WHERE agent_id = ? AND kind = 'idle_sleep' AND fired_at = ''`,
		nowStr, aid,
	); err != nil {
		return AgentHold{}, err
	}
	if err := tx.Commit(); err != nil {
		return AgentHold{}, err
	}
	return hold, nil
}

// HeartbeatAgentHold renews heartbeat_at (and records child_pid/child_start_time when childPID > 0)
// for an active hold under the active leader fence. hold_id is strictly required and must match.
func (d *DaemonStore) HeartbeatAgentHold(fence LeaderFence, agentID, holdID string, childPID int, childStartTime uint64, now time.Time) (AgentHold, error) {
	aid := strings.TrimSpace(agentID)
	hid := strings.TrimSpace(holdID)
	if aid == "" {
		return AgentHold{}, fmt.Errorf("agent_id is required")
	}
	if hid == "" {
		return AgentHold{}, fmt.Errorf("heartbeat agent %q: %w", aid, ErrHoldTokenRequired)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return AgentHold{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return AgentHold{}, err
	}
	cur, err := scanAgentHold(tx.QueryRow(`SELECT `+agentHoldSelectCols+` FROM agent_holds WHERE agent_id = ?`, aid))
	if errors.Is(err, sql.ErrNoRows) {
		return AgentHold{}, fmt.Errorf("hold %q on agent %q: %w", hid, aid, ErrNotFound)
	}
	if err != nil {
		return AgentHold{}, err
	}
	if cur.HoldID != hid {
		return AgentHold{}, fmt.Errorf("hold_id mismatch for agent %q: %w", aid, ErrConflict)
	}
	var h AgentHold
	if childPID > 0 {
		h, err = scanAgentHold(tx.QueryRow(`
			UPDATE agent_holds
			SET child_pid = ?, child_start_time = ?, heartbeat_at = ?
			WHERE agent_id = ? AND hold_id = ?
			RETURNING `+agentHoldSelectCols,
			childPID, childStartTime, nowStr, aid, hid,
		))
	} else {
		h, err = scanAgentHold(tx.QueryRow(`
			UPDATE agent_holds
			SET heartbeat_at = ?
			WHERE agent_id = ? AND hold_id = ?
			RETURNING `+agentHoldSelectCols,
			nowStr, aid, hid,
		))
	}
	if err != nil {
		return AgentHold{}, err
	}
	if err := tx.Commit(); err != nil {
		return AgentHold{}, err
	}
	return h, nil
}

// ReleaseAgentHold atomically deletes the persisted hold under the active leader fence,
// transitions agents.state back to "sleeping", records a single "held by user from T1 to T2"
// event in agent_events, and schedules an immediate wake timer if queued inbox work exists.
// holdID is strictly required and must match the persisted hold_id.
func (d *DaemonStore) ReleaseAgentHold(fence LeaderFence, agentID, holdID string, now time.Time) (AgentHold, bool, error) {
	aid := strings.TrimSpace(agentID)
	hid := strings.TrimSpace(holdID)
	if aid == "" {
		return AgentHold{}, false, fmt.Errorf("agent_id is required")
	}
	if hid == "" {
		return AgentHold{}, false, fmt.Errorf("release hold for agent %q: %w", aid, ErrHoldTokenRequired)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return AgentHold{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return AgentHold{}, false, err
	}
	hold, err := scanAgentHold(tx.QueryRow(`
		SELECT `+agentHoldSelectCols+`
		FROM agent_holds
		WHERE agent_id = ?`, aid,
	))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AgentHold{}, false, fmt.Errorf("hold for agent %q: %w", aid, ErrNotFound)
		}
		return AgentHold{}, false, err
	}
	if hold.HoldID != hid {
		return AgentHold{}, false, fmt.Errorf("hold_id mismatch for agent %q: %w", aid, ErrConflict)
	}
	if _, err := tx.Exec(`DELETE FROM agent_holds WHERE agent_id = ?`, aid); err != nil {
		return AgentHold{}, false, err
	}
	if _, err := tx.Exec(`
		UPDATE agents
		SET state = CASE WHEN state = 'held' THEN ? ELSE state END,
		    idle_warm_until = '',
		    updated_at = ?
		WHERE id = ?`,
		string(AgentStateSleeping), nowStr, aid,
	); err != nil {
		return AgentHold{}, false, err
	}
	summary := fmt.Sprintf("held by user from %s to %s", hold.HeldAt, nowStr)
	if _, err := tx.Exec(`
		INSERT INTO agent_events (agent_id, kind, summary, created_at)
		VALUES (?, 'hold', ?, ?)`,
		aid, summary, nowStr,
	); err != nil {
		return AgentHold{}, false, err
	}
	var queuedCnt int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM inbox WHERE agent_id = ? AND state = 'queued'`, aid).Scan(&queuedCnt); err != nil {
		return AgentHold{}, false, err
	}
	if queuedCnt > 0 {
		if err := upsertWakeTimerTx(tx, aid, "wake", "hold_release", "{}", nowStr, nowStr, true); err != nil {
			return AgentHold{}, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return AgentHold{}, false, err
	}
	return hold, queuedCnt > 0, nil
}

// GetAgentHold returns the active persisted hold for agentID, or ErrNotFound.
func (d *DaemonStore) GetAgentHold(agentID string) (AgentHold, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return AgentHold{}, fmt.Errorf("agent %q: %w", agentID, ErrNotFound)
	}
	h, err := scanAgentHold(d.db.QueryRow(`
		SELECT `+agentHoldSelectCols+`
		FROM agent_holds
		WHERE agent_id = ?`, aid,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return AgentHold{}, fmt.Errorf("hold for agent %q: %w", aid, ErrNotFound)
	}
	return h, err
}

// ListAgentHolds returns all currently persisted agent holds ordered by held_at ASC.
func (d *DaemonStore) ListAgentHolds() ([]AgentHold, error) {
	rows, err := d.db.Query(`
		SELECT ` + agentHoldSelectCols + `
		FROM agent_holds
		ORDER BY held_at ASC, agent_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentHold{}
	for rows.Next() {
		h, serr := scanAgentHold(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// EnsureAgentSessionNativeRef guarantees an active agent_sessions row carrying nativeSessionID
// exists for agentID (used when opening an agent before its first headless turn).
func (d *DaemonStore) EnsureAgentSessionNativeRef(fence LeaderFence, agentID, harness, nativeSessionID string, now time.Time) (AgentSession, error) {
	aid := strings.TrimSpace(agentID)
	nsid := strings.TrimSpace(nativeSessionID)
	if aid == "" || nsid == "" {
		return AgentSession{}, fmt.Errorf("agent_id and native_session_id are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return AgentSession{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return AgentSession{}, err
	}
	var existingID, existingSpecPin string
	err = tx.QueryRow(`
		SELECT id FROM agent_sessions
		WHERE agent_id = ? AND status = 'active'
		ORDER BY created_at DESC
		LIMIT 1`, aid,
	).Scan(&existingID)
	if err == nil && existingID != "" {
		if _, uerr := tx.Exec(`UPDATE agent_sessions SET native_session_id = ?, updated_at = ? WHERE id = ?`, nsid, nowStr, existingID); uerr != nil {
			return AgentSession{}, uerr
		}
		if cerr := tx.Commit(); cerr != nil {
			return AgentSession{}, cerr
		}
		sess, _, _ := d.GetActiveAgentSession(aid)
		return sess, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return AgentSession{}, err
	}
	_ = tx.QueryRow(`SELECT spec_pin FROM agents WHERE id = ?`, aid).Scan(&existingSpecPin)
	newSID := "ses_" + uuid.NewString()
	if _, err := tx.Exec(`
		INSERT INTO agent_sessions (id, agent_id, harness, native_session_id, spec_pin, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'active', ?, ?)`,
		newSID, aid, strings.TrimSpace(harness), nsid, existingSpecPin, nowStr, nowStr,
	); err != nil {
		return AgentSession{}, err
	}
	if _, err := tx.Exec(`UPDATE agents SET active_session_id = ?, updated_at = ? WHERE id = ?`, newSID, nowStr, aid); err != nil {
		return AgentSession{}, err
	}
	if err := tx.Commit(); err != nil {
		return AgentSession{}, err
	}
	return AgentSession{
		ID:              newSID,
		AgentID:         aid,
		Harness:         strings.TrimSpace(harness),
		NativeSessionID: nsid,
		SpecPin:         existingSpecPin,
		Status:          "active",
		CreatedAt:       nowStr,
		UpdatedAt:       nowStr,
	}, nil
}

// ReconcileLocalAgentStartupReq describes an atomic fenced startup crash-recovery
// reconciliation for a local managed agent left in a non-sleeping/in-flight state
// after an abrupt daemon termination (e.g., SIGKILL).
type ReconcileLocalAgentStartupReq struct {
	AgentID            string
	EnvID              string
	InterruptedReason  string
	RecoverySnapshotID string
	WorkLost           bool
	WorkLostKind       string
	WorkLostSummary    string
	EventKind          string
	EventSummary       string
	ActorPrincipal     string
	RootDev            uint64
	SessionLeaseKeys   []string
}

// ReconcileLocalAgentStartupResult summarizes the durable state mutations committed
// by ReconcileLocalAgentOnStartup.
type ReconcileLocalAgentStartupResult struct {
	InterruptedTaskIDs []string
	Transitioned       bool
	Skipped            bool
}

// StartTurnTasksFenced atomically upserts one or more tasks as status='running' under
// the active leader fence right before a turn executes so a mid-turn daemon crash leaves
// durable running-task provenance for startup crash recovery.
func (d *DaemonStore) StartTurnTasksFenced(fence LeaderFence, tasks []Task, now time.Time) error {
	if len(tasks) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}

	for _, t := range tasks {
		t.ID = strings.TrimSpace(t.ID)
		t.AgentID = strings.TrimSpace(t.AgentID)
		if t.ID == "" || t.AgentID == "" {
			continue
		}
		if t.CreatedAt == "" {
			t.CreatedAt = nowStr
		}
		t.UpdatedAt = nowStr
		t.Status = TaskStatusRunning
		reqPrincipal := strings.TrimSpace(t.RequesterPrincipal)
		if reqPrincipal == "" {
			reqPrincipal = authz.DaemonOwner()
		}
		if _, err := tx.Exec(`
			INSERT INTO tasks (
				id, agent_id, session_id, requester_id, requester_principal, external_link_id, idempotency_key,
				prompt, status, outcome, report, snapshot_id, created_at, updated_at, completed_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', ?, ?, '')
			ON CONFLICT(id) DO UPDATE SET
				session_id = CASE WHEN excluded.session_id <> '' THEN excluded.session_id ELSE tasks.session_id END,
				status = 'running',
				updated_at = excluded.updated_at
			WHERE tasks.agent_id = excluded.agent_id AND tasks.status IN ('queued', 'running')`,
			t.ID, t.AgentID, t.SessionID, t.RequesterID, reqPrincipal, nullStringPtr(t.ExternalLinkID),
			t.IdempotencyKey, t.Prompt, string(TaskStatusRunning), t.CreatedAt, t.UpdatedAt,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ReconcileLocalAgentOnStartup atomically verifies the leader fence, marks any in-flight
// running/interrupted tasks failed with InterruptedReason, updates the local environment's
// recovery snapshot (or durable work_lost flag), releases stale headless session leases,
// transitions the agent to sleeping, schedules a wake timer if queued inbox work exists,
// and records a durable agent event in ONE transaction.
func (d *DaemonStore) ReconcileLocalAgentOnStartup(
	fence LeaderFence,
	req ReconcileLocalAgentStartupReq,
	now time.Time,
) (ReconcileLocalAgentStartupResult, error) {
	aid := strings.TrimSpace(req.AgentID)
	if aid == "" {
		return ReconcileLocalAgentStartupResult{}, fmt.Errorf("reconcile local agent startup: agent_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return ReconcileLocalAgentStartupResult{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return ReconcileLocalAgentStartupResult{}, err
	}

	var curState, foundingTaskID string
	if err := tx.QueryRow(`SELECT state, founding_task_id FROM agents WHERE id = ?`, aid).Scan(&curState, &foundingTaskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ReconcileLocalAgentStartupResult{}, fmt.Errorf("agent %q: %w", aid, ErrNotFound)
		}
		return ReconcileLocalAgentStartupResult{}, err
	}
	if AgentState(curState) == AgentStateRetired || AgentState(curState) == AgentStateHeld {
		if err := tx.Commit(); err != nil {
			return ReconcileLocalAgentStartupResult{}, err
		}
		return ReconcileLocalAgentStartupResult{Skipped: true}, nil
	}

	var res ReconcileLocalAgentStartupResult
	reason := strings.TrimSpace(req.InterruptedReason)
	snapID := strings.TrimSpace(req.RecoverySnapshotID)
	if reason != "" {
		seen := make(map[string]bool)
		var interruptedIDs []string
		addTaskID := func(id string) {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				return
			}
			seen[id] = true
			interruptedIDs = append(interruptedIDs, id)
		}

		// 1. All explicitly running tasks for this agent.
		rows, qerr := tx.Query(`SELECT id FROM tasks WHERE agent_id = ? AND status = 'running' ORDER BY created_at ASC, id ASC`, aid)
		if qerr != nil {
			return ReconcileLocalAgentStartupResult{}, qerr
		}
		for rows.Next() {
			var tid string
			if serr := rows.Scan(&tid); serr != nil {
				_ = rows.Close()
				return ReconcileLocalAgentStartupResult{}, serr
			}
			addTaskID(tid)
		}
		if rerr := rows.Err(); rerr != nil {
			_ = rows.Close()
			return ReconcileLocalAgentStartupResult{}, rerr
		}
		_ = rows.Close()

		// 2. Queued tasks whose inbox item was already drained ('delivered') before the crash
		//    and have no remaining 'queued' inbox item (handles crashes between DrainAgentInbox
		//    and StartTurnTasksFenced or legacy pre-crash DB rows).
		rows2, qerr := tx.Query(`
			SELECT DISTINCT t.id
			FROM tasks t
			JOIN inbox i ON i.agent_id = t.agent_id AND i.task_id = t.id
			WHERE t.agent_id = ?
			  AND t.status = 'queued'
			  AND i.state = 'delivered'
			  AND NOT EXISTS (
			      SELECT 1 FROM inbox q
			      WHERE q.agent_id = t.agent_id AND q.task_id = t.id AND q.state = 'queued'
			  )
			ORDER BY t.created_at ASC, t.id ASC`, aid)
		if qerr != nil {
			return ReconcileLocalAgentStartupResult{}, qerr
		}
		for rows2.Next() {
			var tid string
			if serr := rows2.Scan(&tid); serr != nil {
				_ = rows2.Close()
				return ReconcileLocalAgentStartupResult{}, serr
			}
			addTaskID(tid)
		}
		if rerr := rows2.Err(); rerr != nil {
			_ = rows2.Close()
			return ReconcileLocalAgentStartupResult{}, rerr
		}
		_ = rows2.Close()

		// 3. Founding task still in 'queued' when initial inbox work was already drained.
		if ftID := strings.TrimSpace(foundingTaskID); ftID != "" && !seen[ftID] {
			var ftStatus string
			if ferr := tx.QueryRow(`SELECT status FROM tasks WHERE id = ? AND agent_id = ?`, ftID, aid).Scan(&ftStatus); ferr == nil && TaskStatus(ftStatus) == TaskStatusQueued {
				var deliveredCnt int
				_ = tx.QueryRow(`SELECT COUNT(1) FROM inbox WHERE agent_id = ? AND state = 'delivered'`, aid).Scan(&deliveredCnt)
				var queuedRefCnt int
				_ = tx.QueryRow(`SELECT COUNT(1) FROM inbox WHERE agent_id = ? AND task_id = ? AND state = 'queued'`, aid, ftID).Scan(&queuedRefCnt)
				if deliveredCnt > 0 && queuedRefCnt == 0 {
					addTaskID(ftID)
				}
			}
		}

		for _, tid := range interruptedIDs {
			if _, uerr := tx.Exec(`
				UPDATE tasks
				SET status = ?,
				    outcome = 'interrupted',
				    report = CASE WHEN report <> '' THEN report || char(10) || ? ELSE ? END,
				    snapshot_id = CASE WHEN ? <> '' THEN ? ELSE snapshot_id END,
				    updated_at = ?,
				    completed_at = ?
				WHERE id = ? AND agent_id = ? AND status IN ('running', 'queued')`,
				string(TaskStatusFailed), reason, reason, snapID, snapID, nowStr, nowStr, tid, aid,
			); uerr != nil {
				return ReconcileLocalAgentStartupResult{}, uerr
			}
		}
		res.InterruptedTaskIDs = interruptedIDs
	}

	envID := strings.TrimSpace(req.EnvID)
	if envID != "" {
		if req.WorkLost {
			wk := strings.TrimSpace(req.WorkLostKind)
			if wk == "" {
				wk = "work_lost"
			}
			ws := strings.TrimSpace(req.WorkLostSummary)
			if _, uerr := tx.Exec(`
				UPDATE environments
				SET work_lost = 1,
				    work_lost_kind = ?,
				    work_lost_summary = ?,
				    work_lost_at = ?,
				    last_error = ?,
				    updated_at = ?
				WHERE id = ? AND kind = ? AND state <> 'retired'`,
				wk, ws, nowStr, ws, nowStr, envID, EnvKindLocalDir,
			); uerr != nil {
				return ReconcileLocalAgentStartupResult{}, uerr
			}
		} else if snapID != "" {
			if _, uerr := tx.Exec(`
				UPDATE environments
				SET last_snapshot_id = ?,
				    root_dev = CASE WHEN ? > 0 THEN ? ELSE root_dev END,
				    snapshot_pending = 0,
				    work_lost = 0,
				    work_lost_kind = '',
				    work_lost_summary = '',
				    work_lost_at = '',
				    last_error = '',
				    updated_at = ?
				WHERE id = ? AND kind = ? AND state <> 'retired'`,
				snapID, int64(req.RootDev), int64(req.RootDev), nowStr, envID, EnvKindLocalDir,
			); uerr != nil {
				return ReconcileLocalAgentStartupResult{}, uerr
			}
		} else if req.RootDev > 0 {
			if _, uerr := tx.Exec(`
				UPDATE environments
				SET root_dev = ?, updated_at = ?
				WHERE id = ? AND kind = ? AND state <> 'retired'`,
				int64(req.RootDev), nowStr, envID, EnvKindLocalDir,
			); uerr != nil {
				return ReconcileLocalAgentStartupResult{}, uerr
			}
		}
	}

	// Release stale headless session leases held by the crashed daemon for this agent
	// (strictly mode='headless'; never touches orchestrator or interactive pty leases).
	seenLease := make(map[string]bool, len(req.SessionLeaseKeys))
	for _, lk := range req.SessionLeaseKeys {
		lk = strings.TrimSpace(lk)
		if lk == "" || seenLease[lk] {
			continue
		}
		seenLease[lk] = true
		if _, derr := tx.Exec(`DELETE FROM session_leases WHERE session_key = ? AND mode = 'headless'`, lk); derr != nil {
			return ReconcileLocalAgentStartupResult{}, derr
		}
	}

	if AgentState(curState) != AgentStateSleeping {
		if _, uerr := tx.Exec(`
			UPDATE agents
			SET state = ?,
			    idle_warm_until = '',
			    blocked = CASE WHEN blocked_kind = 'crash_recovery_stalled' THEN 0 ELSE blocked END,
			    blocked_kind = CASE WHEN blocked_kind = 'crash_recovery_stalled' THEN '' ELSE blocked_kind END,
			    blocked_payload_json = CASE WHEN blocked_kind = 'crash_recovery_stalled' THEN '' ELSE blocked_payload_json END,
			    blocked_at = CASE WHEN blocked_kind = 'crash_recovery_stalled' THEN '' ELSE blocked_at END,
			    updated_at = ?
			WHERE id = ? AND state NOT IN (?, ?)`,
			string(AgentStateSleeping), nowStr, aid, string(AgentStateRetired), string(AgentStateHeld),
		); uerr != nil {
			return ReconcileLocalAgentStartupResult{}, uerr
		}
		res.Transitioned = true
	} else {
		if _, uerr := tx.Exec(`
			UPDATE agents
			SET blocked = 0,
			    blocked_kind = '',
			    blocked_payload_json = '',
			    blocked_at = '',
			    updated_at = ?
			WHERE id = ? AND blocked = 1 AND blocked_kind = 'crash_recovery_stalled' AND state NOT IN (?, ?)`,
			nowStr, aid, string(AgentStateRetired), string(AgentStateHeld),
		); uerr != nil {
			return ReconcileLocalAgentStartupResult{}, uerr
		}
	}

	// Ensure any non-passive queued inbox items trigger an immediate wake after recovery
	// even if their original wake timer was claimed while the agent was active before the crash.
	var queuedNonPassive int
	if qerr := tx.QueryRow(`
		SELECT COUNT(1)
		FROM inbox
		WHERE agent_id = ? AND state = 'queued' AND urgency <> 'passive'`, aid,
	).Scan(&queuedNonPassive); qerr != nil {
		return ReconcileLocalAgentStartupResult{}, qerr
	}
	if queuedNonPassive > 0 {
		if terr := upsertWakeTimerTx(tx, aid, "wake", "crash_recovery:"+aid, "{}", nowStr, nowStr, true); terr != nil {
			return ReconcileLocalAgentStartupResult{}, terr
		}
	}

	if ek := strings.TrimSpace(req.EventKind); ek != "" && strings.TrimSpace(req.EventSummary) != "" {
		actor := strings.TrimSpace(req.ActorPrincipal)
		if actor == "" {
			actor = authz.System().String()
		}
		if _, eerr := tx.Exec(`
			INSERT INTO agent_events (agent_id, kind, summary, actor_principal, created_at)
			VALUES (?, ?, ?, ?, ?)`,
			aid, ek, strings.TrimSpace(req.EventSummary), actor, nowStr,
		); eerr != nil {
			return ReconcileLocalAgentStartupResult{}, eerr
		}
	}

	if err := tx.Commit(); err != nil {
		return ReconcileLocalAgentStartupResult{}, err
	}
	return res, nil
}

// MarkLocalAgentCrashRecoveryStalledFenced atomically verifies the leader fence, holds the
// agent with blocked=1 and blocked_kind="crash_recovery_stalled" (without setting work_lost
// or mutating its workspace), and emits a durable crash_recovery_stalled agent event.
func (d *DaemonStore) MarkLocalAgentCrashRecoveryStalledFenced(
	fence LeaderFence,
	agentID, summary, payloadJSON string,
	now time.Time,
) error {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return fmt.Errorf("mark crash recovery stalled: agent_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	payloadJSON = strings.TrimSpace(payloadJSON)
	if payloadJSON == "" {
		payloadJSON = "{}"
	}
	summary = strings.TrimSpace(summary)
	if summary == "" {
		summary = "local crash recovery stalled after repeated timeouts; worktree preserved"
	}

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}

	res, err := tx.Exec(`
		UPDATE agents
		SET blocked = 1,
		    blocked_kind = 'crash_recovery_stalled',
		    blocked_payload_json = ?,
		    blocked_at = ?,
		    updated_at = ?
		WHERE id = ? AND state NOT IN (?, ?)`,
		payloadJSON, nowStr, nowStr, aid, string(AgentStateRetired), string(AgentStateHeld),
	)
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr != nil {
		return rerr
	} else if n == 0 {
		var curState string
		if qerr := tx.QueryRow(`SELECT state FROM agents WHERE id = ?`, aid).Scan(&curState); errors.Is(qerr, sql.ErrNoRows) {
			return fmt.Errorf("agent %q: %w", aid, ErrNotFound)
		} else if qerr != nil {
			return qerr
		}
		return tx.Commit()
	}

	if _, eerr := tx.Exec(`
		INSERT INTO agent_events (agent_id, kind, summary, actor_principal, created_at)
		VALUES (?, 'crash_recovery_stalled', ?, ?, ?)`,
		aid, summary, authz.System().String(), nowStr,
	); eerr != nil {
		return eerr
	}
	return tx.Commit()
}

// ClearLocalAgentCrashRecoveryStalledFenced atomically verifies the leader fence and clears
// a crash_recovery_stalled block on agentID so a fresh recovery pass can run.
func (d *DaemonStore) ClearLocalAgentCrashRecoveryStalledFenced(
	fence LeaderFence,
	agentID, summary, actorPrincipal string,
	now time.Time,
) (bool, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return false, fmt.Errorf("clear crash recovery stalled: agent_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	actor := strings.TrimSpace(actorPrincipal)
	if actor == "" {
		actor = authz.System().String()
	}

	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return false, err
	}

	res, err := tx.Exec(`
		UPDATE agents
		SET blocked = 0,
		    blocked_kind = '',
		    blocked_payload_json = '',
		    blocked_at = '',
		    updated_at = ?
		WHERE id = ? AND blocked = 1 AND blocked_kind = 'crash_recovery_stalled' AND state NOT IN (?, ?)`,
		nowStr, aid, string(AgentStateRetired), string(AgentStateHeld),
	)
	if err != nil {
		return false, err
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return false, rerr
	}
	if n > 0 && strings.TrimSpace(summary) != "" {
		if _, eerr := tx.Exec(`
			INSERT INTO agent_events (agent_id, kind, summary, actor_principal, created_at)
			VALUES (?, 'crash_recovery_force_retry', ?, ?, ?)`,
			aid, strings.TrimSpace(summary), actor, nowStr,
		); eerr != nil {
			return false, eerr
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// UpdateEnvironmentRootDevFenced backfills the recorded st_dev (root_dev) for a local_dir
// environment under the active leader fence.
func (d *DaemonStore) UpdateEnvironmentRootDevFenced(
	fence LeaderFence,
	envID string,
	rootDev uint64,
	now time.Time,
) error {
	id := strings.TrimSpace(envID)
	if id == "" || rootDev == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE environments
		SET root_dev = ?, updated_at = ?
		WHERE id = ? AND kind = ? AND state <> 'retired'`,
		int64(rootDev), nowStr, id, EnvKindLocalDir,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// AgyConversationGuard records the Zone 1-authoritative custom main agent name
// and compiled tool whitelist bound to an agy conversation ID. Because agy
// persists the agent definition inside conversations/<id>.db and ignores
// --agent on resume, yoke verifies conversations/<id>.db against this Zone 1
// record before every resume and starts a fresh conversation on policy change.
type AgyConversationGuard struct {
	ConversationID    string
	AgentID           string
	CustomAgentName   string
	ToolWhitelistJSON string
	MainBlobSHA256    string
	AgyVersion        string
	CreatedAt         string
	UpdatedAt         string
}

// UpsertAgyConversationGuard persists (or updates) the Zone 1 custom main-agent
// name, canonical tool-whitelist JSON, optional main-blob SHA-256 byte-pin, and
// pinned agy version bound to convID.
func (d *DaemonStore) UpsertAgyConversationGuard(guard AgyConversationGuard, now time.Time) error {
	cid := strings.TrimSpace(guard.ConversationID)
	name := strings.TrimSpace(guard.CustomAgentName)
	wl := strings.TrimSpace(guard.ToolWhitelistJSON)
	if cid == "" || name == "" || wl == "" {
		return fmt.Errorf("upsert agy conversation guard: conversation_id, custom_agent_name, and tool_whitelist_json are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	blobSHA := strings.ToLower(strings.TrimSpace(guard.MainBlobSHA256))
	agyVer := strings.TrimSpace(guard.AgyVersion)
	_, err := d.db.Exec(`
		INSERT INTO agy_conversation_guards (conversation_id, agent_id, custom_agent_name, tool_whitelist_json, main_blob_sha256, agy_version, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(conversation_id) DO UPDATE SET
			agent_id = excluded.agent_id,
			custom_agent_name = excluded.custom_agent_name,
			tool_whitelist_json = excluded.tool_whitelist_json,
			main_blob_sha256 = CASE WHEN excluded.main_blob_sha256 <> '' THEN excluded.main_blob_sha256 ELSE agy_conversation_guards.main_blob_sha256 END,
			agy_version = CASE WHEN excluded.agy_version <> '' THEN excluded.agy_version ELSE agy_conversation_guards.agy_version END,
			updated_at = excluded.updated_at`,
		cid, strings.TrimSpace(guard.AgentID), name, wl, blobSHA, agyVer, nowStr, nowStr,
	)
	return err
}

// GetAgyConversationGuard retrieves the Zone 1 custom main-agent guard bound to convID.
func (d *DaemonStore) GetAgyConversationGuard(convID string) (AgyConversationGuard, bool, error) {
	cid := strings.TrimSpace(convID)
	if cid == "" {
		return AgyConversationGuard{}, false, nil
	}
	var g AgyConversationGuard
	err := d.db.QueryRow(`
		SELECT conversation_id, agent_id, custom_agent_name, tool_whitelist_json, main_blob_sha256, agy_version, created_at, updated_at
		FROM agy_conversation_guards
		WHERE conversation_id = ?`, cid,
	).Scan(&g.ConversationID, &g.AgentID, &g.CustomAgentName, &g.ToolWhitelistJSON, &g.MainBlobSHA256, &g.AgyVersion, &g.CreatedAt, &g.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AgyConversationGuard{}, false, nil
	}
	if err != nil {
		return AgyConversationGuard{}, false, err
	}
	return g, true, nil
}

// ClearAgentBlockedKindFenced atomically verifies the leader fence and clears the agent's
// blocked state ONLY when its current blocked_kind equals kind (compare-and-swap). It
// reports whether a row was cleared. Callers must have independently established the
// condition that justifies clearing (for example a verified snapshot).
func (d *DaemonStore) ClearAgentBlockedKindFenced(
	fence LeaderFence,
	agentID, kind string,
	now time.Time,
) (bool, error) {
	aid := strings.TrimSpace(agentID)
	k := strings.TrimSpace(kind)
	if aid == "" || k == "" {
		return false, fmt.Errorf("clear blocked kind: agent_id and kind are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return false, err
	}
	res, err := tx.Exec(`
		UPDATE agents
		SET blocked = 0,
		    blocked_kind = '',
		    blocked_payload_json = '',
		    blocked_at = '',
		    updated_at = ?
		WHERE id = ? AND blocked = 1 AND blocked_kind = ? AND state NOT IN (?, ?)`,
		nowStr, aid, k, string(AgentStateRetired), string(AgentStateHeld),
	)
	if err != nil {
		return false, err
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return false, rerr
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// EnvDegradedReasonDriverLost marks an environment as degraded specifically because the
// driver process was lost. It is a typed code, never derived from error text.
const EnvDegradedReasonDriverLost = "driver_lost"

// SetEnvironmentDegradedReasonFenced records a typed degraded reason for envID under the
// leader fence, only while the environment is still degraded. Every later binding update
// resets the reason, so a reason never outlives the degradation it describes.
func (d *DaemonStore) SetEnvironmentDegradedReasonFenced(fence LeaderFence, envID, reason string, now time.Time) error {
	id := strings.TrimSpace(envID)
	if id == "" {
		return fmt.Errorf("set environment degraded reason: empty env_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE environments SET degraded_reason = ? WHERE id = ? AND state = 'degraded'`, strings.TrimSpace(reason), id); err != nil {
		return err
	}
	return tx.Commit()
}

// GetEnvironmentDegradedReason returns the typed degraded reason recorded for envID ("" if none).
func (d *DaemonStore) GetEnvironmentDegradedReason(envID string) (string, error) {
	var r string
	err := d.db.QueryRow(`SELECT degraded_reason FROM environments WHERE id = ?`, strings.TrimSpace(envID)).Scan(&r)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("environment %q: %w", envID, ErrNotFound)
	}
	return r, err
}

// CountPendingWakeTimers returns the number of unfired wake_timers rows for agentID.
func (d *DaemonStore) CountPendingWakeTimers(agentID string) (int, error) {
	var cnt int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM wake_timers WHERE agent_id = ? AND fired_at = ''`, agentID).Scan(&cnt)
	return cnt, err
}
