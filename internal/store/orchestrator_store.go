package store

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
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

// Approval represents a single-use Zone 1 approval/input nonce (schema landed for P2-2).
type Approval struct {
	Nonce            string `json:"nonce"`
	AgentID          string `json:"agent_id"`
	SessionID        string `json:"session_id,omitempty"`
	TurnSeq          int    `json:"turn_seq,omitempty"`
	AdapterRequestID string `json:"adapter_request_id"`
	Kind             string `json:"kind"` // approval | input
	Summary          string `json:"summary,omitempty"`
	ExpiresAt        string `json:"expires_at"`
	ResolvedAt       string `json:"resolved_at,omitempty"`
	Decision         string `json:"decision,omitempty"`
	ApproverID       string `json:"approver_id,omitempty"`
	CreatedAt        string `json:"created_at"`
}

// EnqueueInboxReq configures atomic inbox enqueue + wake timer scheduling.
type EnqueueInboxReq struct {
	AgentID        string
	SenderID       string
	Mode           string // steer | follow_up | park | report
	Urgency        string // immediate | batch | passive
	IdempotencyKey string
	DedupeKey      string
	Body           string
	Debounce       time.Duration // 0ms for direct human input
	BatchWindow    time.Duration
	BatchQuorum    int
}

// CommitTurnOutcomeReq commits an agent's post-turn state, cost delta, optional task,
// idle_sleep timer, and outbound outbox items in one atomic transaction.
type CommitTurnOutcomeReq struct {
	AgentID            string
	State              AgentState
	IdleWarmUntil      time.Time
	DeltaCostUSD       float64
	Blocked            bool
	BlockedKind        string
	BlockedPayloadJSON string
	BlockedAt          time.Time
	Task               *Task
	ScheduleIdleSleep  bool
	OutboxItems        []OutboxItem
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
    adapter_request_id TEXT NOT NULL,
    kind               TEXT NOT NULL CHECK (kind IN ('approval','input')),
    summary            TEXT NOT NULL DEFAULT '',
    expires_at         TEXT NOT NULL,
    resolved_at        TEXT NOT NULL DEFAULT '',
    decision           TEXT NOT NULL DEFAULT '',
    approver_id        TEXT NOT NULL DEFAULT '',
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

CREATE INDEX IF NOT EXISTS idx_inbox_agent_dedupe
    ON inbox(agent_id, state, dedupe_key) WHERE state = 'queued' AND dedupe_key <> '';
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
		`ALTER TABLE inbox ADD COLUMN available_at TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alterStmts {
		if _, err := db.Exec(stmt); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return fmt.Errorf("orchestrator alter (%s): %w", stmt, err)
			}
		}
	}
	if _, err := db.Exec(orchestratorSchemaSQL); err != nil {
		return fmt.Errorf("create orchestrator schema: %w", err)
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

func scanInboxItem(scanner interface{ Scan(...any) error }) (InboxItem, error) {
	var it InboxItem
	err := scanner.Scan(
		&it.ID, &it.AgentID, &it.SenderID, &it.Mode, &it.Urgency,
		&it.IdempotencyKey, &it.DedupeKey, &it.Body, &it.State,
		&it.AvailableAt, &it.CreatedAt, &it.DeliveredAt,
	)
	return it, err
}

const inboxSelectCols = `id, agent_id, sender_id, mode, urgency, idempotency_key, dedupe_key, body, state, available_at, created_at, delivered_at`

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

// EnqueueInboxAndScheduleWake atomically records an inbox item (enforcing idempotency_key and
// dedupe_key debounce) and schedules/accelerates its wake_timers row in one transaction.
func (d *DaemonStore) EnqueueInboxAndScheduleWake(req EnqueueInboxReq, now time.Time) (InboxItem, error) {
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

	tx, err := d.db.Begin()
	if err != nil {
		return InboxItem{}, err
	}
	defer func() { _ = tx.Rollback() }()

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
			if err := tx.Commit(); err != nil {
				return InboxItem{}, err
			}
			return existing, nil
		}
		if !errors.Is(gerr, sql.ErrNoRows) {
			return InboxItem{}, gerr
		}
	}

	var item InboxItem
	debounced := false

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
				SET sender_id = ?, mode = ?, urgency = ?, body = ?, available_at = ?
				WHERE id = ?
				RETURNING `+inboxSelectCols,
				strings.TrimSpace(req.SenderID), mode, urgency, req.Body, availStr, existing.ID,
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
	if !debounced {
		inserted, ierr := scanInboxItem(tx.QueryRow(`
			INSERT INTO inbox (agent_id, sender_id, mode, urgency, idempotency_key, dedupe_key, body, state, available_at, created_at, delivered_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, '')
			RETURNING `+inboxSelectCols,
			agentID, strings.TrimSpace(req.SenderID), mode, urgency, idemKey, dedupeKey, req.Body, availStr, nowStr,
		))
		if ierr != nil {
			return InboxItem{}, ierr
		}
		item = inserted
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

	if err := tx.Commit(); err != nil {
		return InboxItem{}, err
	}
	return item, nil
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
	if limit <= 0 {
		limit = 64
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
		SELECT id
		FROM wake_timers
		WHERE fired_at = '' AND wake_at <= ?
		ORDER BY wake_at ASC, id ASC
		LIMIT ?`,
		nowStr, limit,
	)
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
		UPDATE inbox
		SET state = 'delivered', delivered_at = ?
		WHERE agent_id = ? AND state = 'queued' AND (available_at = '' OR available_at <= ?)
		RETURNING `+inboxSelectCols,
		nowStr, agentID, nowStr,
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
	res, err := tx.Exec(`
		INSERT INTO tasks (
			id, agent_id, session_id, requester_id, external_link_id, idempotency_key,
			prompt, status, outcome, report, created_at, updated_at, completed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			external_link_id = COALESCE(excluded.external_link_id, tasks.external_link_id),
			status = excluded.status,
			outcome = excluded.outcome,
			report = excluded.report,
			updated_at = excluded.updated_at,
			completed_at = excluded.completed_at
		WHERE tasks.agent_id = excluded.agent_id`,
		t.ID, t.AgentID, t.SessionID, t.RequesterID, nullStringPtr(t.ExternalLinkID), t.IdempotencyKey,
		t.Prompt, string(t.Status), t.Outcome, t.Report, t.CreatedAt, t.UpdatedAt, t.CompletedAt,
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
		WHERE id = ?`,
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
		return fmt.Errorf("agent %q: %w", agentID, ErrNotFound)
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
		WHERE id = ?`,
		string(state), idleWarmUntil, nowStr, agentID,
	)
	if err != nil {
		return err
	}
	if n, rerr := res.RowsAffected(); rerr != nil {
		return rerr
	} else if n == 0 {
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
		a.Harness = "tawl-native"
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

	if _, err := tx.Exec(`
		INSERT INTO agents (
			id, name, kind, spec_ref, spec_pin, charter, founding_task_id, active_session_id,
			harness, origin, state, blocked, blocked_kind, blocked_payload_json, blocked_at, idle_warm_until,
			depth, budget_usd, allocated_child_budget_usd, total_cost_usd, created_at, updated_at, retired_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			kind = excluded.kind,
			spec_ref = excluded.spec_ref,
			spec_pin = excluded.spec_pin,
			charter = excluded.charter,
			harness = excluded.harness,
			state = excluded.state,
			depth = excluded.depth,
			budget_usd = excluded.budget_usd,
			updated_at = excluded.updated_at`,
		a.ID, a.Name, a.Kind, a.SpecRef, a.SpecPin, a.Charter, a.FoundingTaskID, a.ActiveSessionID,
		a.Harness, a.Origin, string(a.State), boolInt(a.Blocked), a.BlockedKind, a.BlockedPayloadJSON, a.BlockedAt, a.IdleWarmUntil,
		a.Depth, a.BudgetUSD, a.AllocatedChildBudgetUSD, a.TotalCostUSD, a.CreatedAt, a.UpdatedAt, a.RetiredAt,
	); err != nil {
		return err
	}

	parentID = strings.TrimSpace(parentID)
	if parentID != "" && parentID != a.ID {
		var parentExists int
		if err := tx.QueryRow(`SELECT COUNT(1) FROM agents WHERE id = ?`, parentID).Scan(&parentExists); err != nil {
			return err
		}
		if parentExists == 0 {
			return fmt.Errorf("parent agent %q: %w", parentID, ErrNotFound)
		}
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
			if err := ensureWorkspacePortableTx(tx, a.ID, a.Name, workDir, "", "", nowStr); err != nil {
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
