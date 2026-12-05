package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var ErrLeaseHeld = errors.New("session lease is currently held by another active process")

const sessionSchemaSQL = `
CREATE TABLE IF NOT EXISTS session_meta (
    id                TEXT PRIMARY KEY,
    title             TEXT NOT NULL DEFAULT '',
    kind              TEXT NOT NULL DEFAULT 'standard',
    parent_session_id TEXT NOT NULL DEFAULT '',
    template          TEXT NOT NULL DEFAULT '',
    cwd               TEXT NOT NULL,
    worktree_path     TEXT NOT NULL DEFAULT '',
    worktree_branch   TEXT NOT NULL DEFAULT '',
    model             TEXT NOT NULL,
    archived          INTEGER NOT NULL DEFAULT 0,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS session_lease (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    holder_id    TEXT NOT NULL,
    mode         TEXT NOT NULL,
    pid          INTEGER NOT NULL,
    hostname     TEXT NOT NULL,
    acquired_at  TEXT NOT NULL,
    heartbeat_at TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blobs (
    sha256     TEXT PRIMARY KEY,
    mime_type  TEXT NOT NULL,
    bytes      BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    id              TEXT PRIMARY KEY,
    parent_agent_id TEXT,
    role            TEXT NOT NULL DEFAULT 'root',
    task_prompt     TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL,
    final_result    TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    completed_at    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS config_snapshots (
    id                   TEXT PRIMARY KEY,
    model                TEXT NOT NULL,
    cwd                  TEXT NOT NULL,
    system_prompt_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
    memory_file_path     TEXT NOT NULL DEFAULT '',
    memory_sha256        TEXT NOT NULL DEFAULT '',
    reload_prompt        INTEGER NOT NULL,
    compact_mode         TEXT NOT NULL,
    compact_percent      INTEGER NOT NULL,
    compact_tokens       INTEGER NOT NULL,
    created_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS submissions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_mode TEXT NOT NULL,
    source        TEXT NOT NULL,
    content       TEXT NOT NULL,
    attachments   TEXT NOT NULL DEFAULT '[]',
    status        TEXT NOT NULL DEFAULT 'pending',
    consumed_run  TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    consumed_at   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS runs (
    id                 TEXT PRIMARY KEY,
    agent_id           TEXT NOT NULL REFERENCES agents(id),
    config_snapshot_id TEXT NOT NULL REFERENCES config_snapshots(id),
    trigger_source     TEXT NOT NULL,
    status             TEXT NOT NULL,
    output_schema      TEXT NOT NULL DEFAULT '',
    input_tokens       INTEGER NOT NULL DEFAULT 0,
    cached_tokens      INTEGER NOT NULL DEFAULT 0,
    output_tokens      INTEGER NOT NULL DEFAULT 0,
    cost_usd           REAL NOT NULL DEFAULT 0.0,
    error_message      TEXT NOT NULL DEFAULT '',
    started_at         TEXT NOT NULL,
    ended_at           TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS step_checkpoints (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id        TEXT NOT NULL REFERENCES runs(id),
    step_index    INTEGER NOT NULL,
    phase         TEXT NOT NULL,
    input_tokens  INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd      REAL NOT NULL DEFAULT 0.0,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE(run_id, step_index)
);

CREATE TABLE IF NOT EXISTS messages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id        TEXT NOT NULL REFERENCES agents(id),
    run_id          TEXT NOT NULL DEFAULT '',
    step_index      INTEGER NOT NULL DEFAULT 0,
    turn_group_id   INTEGER NOT NULL,
    role            TEXT NOT NULL,
    parts_json      TEXT NOT NULL,
    compacted_by_id INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_agent_id ON messages(agent_id, id);

CREATE TABLE IF NOT EXISTS tool_executions (
    call_id       TEXT PRIMARY KEY,
    run_id        TEXT NOT NULL REFERENCES runs(id),
    agent_id      TEXT NOT NULL REFERENCES agents(id),
    step_index    INTEGER NOT NULL,
    tool_name     TEXT NOT NULL,
    args_json     TEXT NOT NULL,
    status        TEXT NOT NULL,
    output_text   TEXT NOT NULL DEFAULT '',
    spill_path    TEXT NOT NULL DEFAULT '',
    is_truncated  INTEGER NOT NULL DEFAULT 0,
    duration_ms   INTEGER NOT NULL DEFAULT 0,
    started_at    TEXT NOT NULL,
    ended_at      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_tools_run ON tool_executions(run_id, step_index);

CREATE TABLE IF NOT EXISTS compactions (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id           TEXT NOT NULL REFERENCES agents(id),
    run_id             TEXT NOT NULL DEFAULT '',
    mode               TEXT NOT NULL,
    up_to_message_id   INTEGER NOT NULL REFERENCES messages(id),
    summary_message_id INTEGER NOT NULL REFERENCES messages(id),
    tokens_before      INTEGER NOT NULL,
    tokens_after       INTEGER NOT NULL,
    memory_flushed     INTEGER NOT NULL DEFAULT 0,
    created_at         TEXT NOT NULL
);
`

// SessionStore manages a single session's isolated SQLite database (session.db).
type SessionStore struct {
	path string
	db   *sql.DB
}

func nowUTC() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

// OpenSessionStore opens (or creates) <dbPath> in WAL mode with single-writer serialization.
func OpenSessionStore(dbPath string) (*SessionStore, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir session dir: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open session sqlite: %w", err)
	}
	// Single writer connection guarantees zero intra-process SQLITE_BUSY races.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(sessionSchemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate session schema: %w", err)
	}
	s := &SessionStore{path: dbPath, db: db}
	if err := s.EnsureAgent("root", "", "root", ""); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *SessionStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *SessionStore) Path() string { return s.path }

// InitOrLoadMeta initializes session_meta if absent, or returns the existing row.
func (s *SessionStore) InitOrLoadMeta(meta SessionMeta) (SessionMeta, error) {
	existing, err := s.GetMeta()
	if err == nil {
		return existing, nil
	}
	now := nowUTC()
	if meta.CreatedAt == "" {
		meta.CreatedAt = now
	}
	meta.UpdatedAt = now
	if meta.Kind == "" {
		meta.Kind = KindStandard
	}
	arch := 0
	if meta.Archived {
		arch = 1
	}
	_, err = s.db.Exec(`
		INSERT INTO session_meta (id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch, model, archived, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		meta.ID, meta.Title, string(meta.Kind), meta.ParentSessionID, meta.Template,
		meta.Cwd, meta.WorktreePath, meta.WorktreeBranch, meta.Model, arch, meta.CreatedAt, meta.UpdatedAt,
	)
	if err != nil {
		return SessionMeta{}, fmt.Errorf("insert session_meta: %w", err)
	}
	return meta, nil
}

func (s *SessionStore) GetMeta() (SessionMeta, error) {
	var m SessionMeta
	var kindStr string
	var arch int
	err := s.db.QueryRow(`
		SELECT id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch, model, archived, created_at, updated_at
		FROM session_meta LIMIT 1`).Scan(
		&m.ID, &m.Title, &kindStr, &m.ParentSessionID, &m.Template,
		&m.Cwd, &m.WorktreePath, &m.WorktreeBranch, &m.Model, &arch, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil {
		return SessionMeta{}, err
	}
	m.Kind = SessionKind(kindStr)
	m.Archived = arch != 0
	return m, nil
}

func (s *SessionStore) SetArchived(archived bool) error {
	arch := 0
	if archived {
		arch = 1
	}
	_, err := s.db.Exec(`UPDATE session_meta SET archived = ?, updated_at = ?`, arch, nowUTC())
	return err
}

func (s *SessionStore) TouchUpdated() {
	_, _ = s.db.Exec(`UPDATE session_meta SET updated_at = ?`, nowUTC())
}

// AcquireLease acquires or renews the singleton lease if unheld, held by holderID, or expired.
func (s *SessionStore) AcquireLease(holderID, mode string, ttl time.Duration) error {
	now := time.Now().UTC()
	exp := now.Add(ttl).Format(time.RFC3339Nano)
	nowStr := now.Format(time.RFC3339Nano)
	host, _ := os.Hostname()
	pid := os.Getpid()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var curHolder, curExp string
	err = tx.QueryRow(`SELECT holder_id, expires_at FROM session_lease WHERE singleton_id = 1`).Scan(&curHolder, &curExp)
	if err == nil && curHolder != holderID {
		if expTime, perr := time.Parse(time.RFC3339Nano, curExp); perr == nil && expTime.After(now) {
			return ErrLeaseHeld
		}
	}

	_, err = tx.Exec(`
		INSERT INTO session_lease (singleton_id, holder_id, mode, pid, hostname, acquired_at, heartbeat_at, expires_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(singleton_id) DO UPDATE SET
			holder_id = excluded.holder_id,
			mode = excluded.mode,
			pid = excluded.pid,
			hostname = excluded.hostname,
			heartbeat_at = excluded.heartbeat_at,
			expires_at = excluded.expires_at`,
		holderID, mode, pid, host, nowStr, nowStr, exp,
	)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SessionStore) ReleaseLease(holderID string) error {
	_, err := s.db.Exec(`DELETE FROM session_lease WHERE singleton_id = 1 AND holder_id = ?`, holderID)
	return err
}

// PutBlob stores content-addressed bytes once and returns their hex SHA-256.
func (s *SessionStore) PutBlob(mimeType string, data []byte) (string, error) {
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO blobs (sha256, mime_type, bytes, created_at)
		VALUES (?, ?, ?, ?)`, hash, mimeType, data, nowUTC(),
	)
	if err != nil {
		return "", err
	}
	return hash, nil
}

func (s *SessionStore) GetBlob(hash string) (string, []byte, error) {
	var mime string
	var b []byte
	err := s.db.QueryRow(`SELECT mime_type, bytes FROM blobs WHERE sha256 = ?`, hash).Scan(&mime, &b)
	return mime, b, err
}

func (s *SessionStore) EnsureAgent(id, parentID, role, taskPrompt string) error {
	var p any
	if parentID != "" {
		p = parentID
	}
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO agents (id, parent_agent_id, role, task_prompt, status, created_at)
		VALUES (?, ?, ?, ?, 'idle', ?)`, id, p, role, taskPrompt, nowUTC(),
	)
	return err
}

func (s *SessionStore) UpdateAgentStatus(id, status, finalResult string) error {
	compAt := ""
	if status == "completed" || status == "failed" || status == "interrupted" {
		compAt = nowUTC()
	}
	_, err := s.db.Exec(`UPDATE agents SET status = ?, final_result = ?, completed_at = ? WHERE id = ?`, status, finalResult, compAt, id)
	return err
}

func (s *SessionStore) CreateConfigSnapshot(snap ConfigSnapshot, systemPromptBytes, memoryBytes []byte) (string, error) {
	sysHash, err := s.PutBlob("text/markdown", systemPromptBytes)
	if err != nil {
		return "", err
	}
	snap.SystemPromptSHA256 = sysHash
	if len(memoryBytes) > 0 {
		memHash, err := s.PutBlob("text/markdown", memoryBytes)
		if err != nil {
			return "", err
		}
		snap.MemorySHA256 = memHash
	}
	reload := 0
	if snap.ReloadPrompt {
		reload = 1
	}
	_, err = s.db.Exec(`
		INSERT INTO config_snapshots (id, model, cwd, system_prompt_sha256, memory_file_path, memory_sha256, reload_prompt, compact_mode, compact_percent, compact_tokens, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snap.ID, snap.Model, snap.Cwd, snap.SystemPromptSHA256, snap.MemoryFilePath, snap.MemorySHA256,
		reload, snap.CompactMode, snap.CompactPercent, snap.CompactTokens, nowUTC(),
	)
	return snap.ID, err
}

func (s *SessionStore) EnqueueSubmission(mode DeliveryMode, source, content string, attachments []string) (int64, error) {
	attJSON, _ := json.Marshal(attachments)
	res, err := s.db.Exec(`
		INSERT INTO submissions (delivery_mode, source, content, attachments, status, created_at)
		VALUES (?, ?, ?, ?, 'pending', ?)`,
		string(mode), source, content, string(attJSON), nowUTC(),
	)
	if err != nil {
		return 0, err
	}
	s.TouchUpdated()
	return res.LastInsertId()
}

func (s *SessionStore) DrainSubmissions(runID string, modes ...DeliveryMode) ([]Submission, error) {
	if len(modes) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(modes))
	args := make([]any, len(modes))
	for i, m := range modes {
		placeholders[i] = "?"
		args[i] = string(m)
	}
	q := fmt.Sprintf(`
		SELECT id, delivery_mode, source, content, attachments, created_at
		FROM submissions
		WHERE status = 'pending' AND delivery_mode IN (%s)
		ORDER BY id ASC`, strings.Join(placeholders, ","))

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	var out []Submission
	var ids []int64
	for rows.Next() {
		var sub Submission
		var modeStr, attStr string
		if err := rows.Scan(&sub.ID, &modeStr, &sub.Source, &sub.Content, &attStr, &sub.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		sub.DeliveryMode = DeliveryMode(modeStr)
		_ = json.Unmarshal([]byte(attStr), &sub.Attachments)
		sub.Status = "injected"
		sub.ConsumedRun = runID
		out = append(out, sub)
		ids = append(ids, sub.ID)
	}
	_ = rows.Close()

	now := nowUTC()
	for _, id := range ids {
		_, _ = s.db.Exec(`UPDATE submissions SET status = 'injected', consumed_run = ?, consumed_at = ? WHERE id = ?`, runID, now, id)
	}
	return out, nil
}

func (s *SessionStore) HasPendingFollowUp() bool {
	var cnt int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM submissions WHERE status = 'pending' AND delivery_mode = 'follow_up'`).Scan(&cnt)
	return cnt > 0
}

func (s *SessionStore) ListPendingSubmissions() ([]Submission, error) {
	rows, err := s.db.Query(`
		SELECT id, delivery_mode, source, content, attachments, created_at
		FROM submissions
		WHERE status = 'pending'
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Submission
	for rows.Next() {
		var sub Submission
		var modeStr, attStr string
		if err := rows.Scan(&sub.ID, &modeStr, &sub.Source, &sub.Content, &attStr, &sub.CreatedAt); err != nil {
			return nil, err
		}
		sub.DeliveryMode = DeliveryMode(modeStr)
		_ = json.Unmarshal([]byte(attStr), &sub.Attachments)
		sub.Status = "pending"
		out = append(out, sub)
	}
	return out, rows.Err()
}

func (s *SessionStore) StartRun(r Run) error {
	r.StartedAt = nowUTC()
	_, err := s.db.Exec(`
		INSERT INTO runs (id, agent_id, config_snapshot_id, trigger_source, status, output_schema, started_at)
		VALUES (?, ?, ?, ?, 'running', ?, ?)`,
		r.ID, r.AgentID, r.ConfigSnapshotID, r.TriggerSource, r.OutputSchema, r.StartedAt,
	)
	s.TouchUpdated()
	return err
}

func (s *SessionStore) AddRunUsage(runID string, inTok, cachedTok, outTok int, cost float64) error {
	_, err := s.db.Exec(`
		UPDATE runs
		SET input_tokens = input_tokens + ?, cached_tokens = cached_tokens + ?, output_tokens = output_tokens + ?, cost_usd = cost_usd + ?
		WHERE id = ?`, inTok, cachedTok, outTok, cost, runID)
	return err
}

func (s *SessionStore) FinishRun(runID string, status RunStatus, errMsg string) error {
	_, err := s.db.Exec(`UPDATE runs SET status = ?, error_message = ?, ended_at = ? WHERE id = ?`, string(status), errMsg, nowUTC(), runID)
	s.TouchUpdated()
	return err
}

func (s *SessionStore) GetRun(runID string) (Run, error) {
	var r Run
	var st string
	err := s.db.QueryRow(`
		SELECT id, agent_id, config_snapshot_id, trigger_source, status, output_schema, input_tokens, cached_tokens, output_tokens, cost_usd, error_message, started_at, ended_at
		FROM runs WHERE id = ?`, runID).Scan(
		&r.ID, &r.AgentID, &r.ConfigSnapshotID, &r.TriggerSource, &st, &r.OutputSchema,
		&r.InputTokens, &r.CachedTokens, &r.OutputTokens, &r.CostUSD, &r.ErrorMessage, &r.StartedAt, &r.EndedAt,
	)
	r.Status = RunStatus(st)
	return r, err
}

func (s *SessionStore) SessionTotals() (runs int, cost float64) {
	_ = s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(cost_usd), 0) FROM runs`).Scan(&runs, &cost)
	return runs, cost
}

func (s *SessionStore) UpsertStepCheckpoint(runID string, stepIdx int, phase StepPhase, inTok, cachedTok, outTok int, cost float64) error {
	now := nowUTC()
	_, err := s.db.Exec(`
		INSERT INTO step_checkpoints (run_id, step_index, phase, input_tokens, cached_tokens, output_tokens, cost_usd, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(run_id, step_index) DO UPDATE SET
			phase = excluded.phase,
			input_tokens = CASE WHEN excluded.input_tokens > 0 THEN excluded.input_tokens ELSE step_checkpoints.input_tokens END,
			cached_tokens = CASE WHEN excluded.cached_tokens > 0 THEN excluded.cached_tokens ELSE step_checkpoints.cached_tokens END,
			output_tokens = CASE WHEN excluded.output_tokens > 0 THEN excluded.output_tokens ELSE step_checkpoints.output_tokens END,
			cost_usd = CASE WHEN excluded.cost_usd > 0 THEN excluded.cost_usd ELSE step_checkpoints.cost_usd END,
			updated_at = excluded.updated_at`,
		runID, stepIdx, string(phase), inTok, cachedTok, outTok, cost, now, now,
	)
	return err
}

func (s *SessionStore) NextTurnGroupID(agentID string) int64 {
	var maxGroup sql.NullInt64
	_ = s.db.QueryRow(`SELECT MAX(turn_group_id) FROM messages WHERE agent_id = ?`, agentID).Scan(&maxGroup)
	if !maxGroup.Valid {
		return 1
	}
	return maxGroup.Int64 + 1
}

func (s *SessionStore) CurrentTurnGroupID(agentID string) int64 {
	var maxGroup sql.NullInt64
	_ = s.db.QueryRow(`SELECT MAX(turn_group_id) FROM messages WHERE agent_id = ?`, agentID).Scan(&maxGroup)
	if !maxGroup.Valid || maxGroup.Int64 == 0 {
		return 1
	}
	return maxGroup.Int64
}

func (s *SessionStore) AppendMessage(agentID, runID string, stepIdx int, turnGroupID int64, role string, parts []MessagePart) (int64, error) {
	b, err := json.Marshal(parts)
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`
		INSERT INTO messages (agent_id, run_id, step_index, turn_group_id, role, parts_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		agentID, runID, stepIdx, turnGroupID, role, string(b), nowUTC(),
	)
	if err != nil {
		return 0, err
	}
	s.TouchUpdated()
	return res.LastInsertId()
}

// ListActiveMessages returns the post-compaction active window for LLM prompt assembly.
func (s *SessionStore) ListActiveMessages(agentID string) ([]Message, error) {
	var summaryMsgID sql.NullInt64
	_ = s.db.QueryRow(`SELECT summary_message_id FROM compactions WHERE agent_id = ? ORDER BY id DESC LIMIT 1`, agentID).Scan(&summaryMsgID)

	var rows *sql.Rows
	var err error
	if summaryMsgID.Valid && summaryMsgID.Int64 > 0 {
		// Include the summary message itself plus any uncompacted messages kept or added after compaction!
		rows, err = s.db.Query(`
			SELECT id, agent_id, run_id, step_index, turn_group_id, role, parts_json, compacted_by_id, created_at
			FROM messages
			WHERE agent_id = ? AND (id = ? OR compacted_by_id = 0)
			ORDER BY CASE WHEN id = ? THEN 0 ELSE 1 END, id ASC`,
			agentID, summaryMsgID.Int64, summaryMsgID.Int64,
		)
	} else {
		rows, err = s.db.Query(`
			SELECT id, agent_id, run_id, step_index, turn_group_id, role, parts_json, compacted_by_id, created_at
			FROM messages
			WHERE agent_id = ? AND compacted_by_id = 0
			ORDER BY id ASC`, agentID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMessages(rows)
}

// ListRecentMessages returns full scrollback (including compacted messages) for Web UI / inspect.
func (s *SessionStore) ListRecentMessages(agentID string, limit int) ([]Message, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.Query(`
		SELECT id, agent_id, run_id, step_index, turn_group_id, role, parts_json, compacted_by_id, created_at
		FROM (
			SELECT * FROM messages WHERE agent_id = ? ORDER BY id DESC LIMIT ?
		) ORDER BY id ASC`, agentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMessages(rows)
}

func scanMessages(rows *sql.Rows) ([]Message, error) {
	var out []Message
	for rows.Next() {
		var m Message
		var pjson string
		if err := rows.Scan(&m.ID, &m.AgentID, &m.RunID, &m.StepIndex, &m.TurnGroupID, &m.Role, &pjson, &m.CompactedByID, &m.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(pjson), &m.Parts)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SessionStore) RecordCompaction(agentID, runID, mode string, compactMsgIDs []int64, summaryText string, tokBefore, tokAfter int, memFlushed bool) error {
	if len(compactMsgIDs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	partsBytes, _ := json.Marshal([]MessagePart{{Text: summaryText}})
	res, err := tx.Exec(`
		INSERT INTO messages (agent_id, run_id, step_index, turn_group_id, role, parts_json, compacted_by_id, created_at)
		VALUES (?, ?, 0, 0, 'compaction_summary', ?, 0, ?)`,
		agentID, runID, string(partsBytes), nowUTC(),
	)
	if err != nil {
		return err
	}
	sumMsgID, _ := res.LastInsertId()
	upToID := compactMsgIDs[len(compactMsgIDs)-1]
	flushedInt := 0
	if memFlushed {
		flushedInt = 1
	}

	compRes, err := tx.Exec(`
		INSERT INTO compactions (agent_id, run_id, mode, up_to_message_id, summary_message_id, tokens_before, tokens_after, memory_flushed, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		agentID, runID, mode, upToID, sumMsgID, tokBefore, tokAfter, flushedInt, nowUTC(),
	)
	if err != nil {
		return err
	}
	compID, _ := compRes.LastInsertId()

	// Mark compacted messages (leaving summaryMsgID and kept recent turns with compacted_by_id = 0)
	for _, mid := range compactMsgIDs {
		if _, err := tx.Exec(`UPDATE messages SET compacted_by_id = ? WHERE id = ?`, compID, mid); err != nil {
			return err
		}
	}
	// Supersede any earlier compaction_summary rows so only the latest summary stays active
	if _, err := tx.Exec(`UPDATE messages SET compacted_by_id = ? WHERE agent_id = ? AND role = 'compaction_summary' AND id < ? AND compacted_by_id = 0`, compID, agentID, sumMsgID); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordToolInFlight commits IN_FLIGHT BEFORE executing any tool (core Passive Crash Recovery invariant).
func (s *SessionStore) RecordToolInFlight(callID, runID, agentID string, stepIdx int, toolName, argsJSON string) error {
	_, err := s.db.Exec(`
		INSERT INTO tool_executions (call_id, run_id, agent_id, step_index, tool_name, args_json, status, started_at)
		VALUES (?, ?, ?, ?, ?, ?, 'IN_FLIGHT', ?)`,
		callID, runID, agentID, stepIdx, toolName, argsJSON, nowUTC(),
	)
	return err
}

func (s *SessionStore) RecordToolDone(callID string, status ToolStatus, output, spillPath string, truncated bool, durationMs int64) error {
	truncInt := 0
	if truncated {
		truncInt = 1
	}
	_, err := s.db.Exec(`
		UPDATE tool_executions
		SET status = ?, output_text = ?, spill_path = ?, is_truncated = ?, duration_ms = ?, ended_at = ?
		WHERE call_id = ?`,
		string(status), output, spillPath, truncInt, durationMs, nowUTC(), callID,
	)
	return err
}

func (s *SessionStore) ListToolExecutions(limit int) ([]ToolExecution, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`
		SELECT call_id, run_id, agent_id, step_index, tool_name, args_json, status, output_text, spill_path, is_truncated, duration_ms, started_at, ended_at
		FROM (SELECT * FROM tool_executions ORDER BY started_at DESC LIMIT ?)
		ORDER BY started_at ASC`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolExecution
	for rows.Next() {
		var te ToolExecution
		var st string
		var trunc int
		if err := rows.Scan(&te.CallID, &te.RunID, &te.AgentID, &te.StepIndex, &te.ToolName, &te.ArgsJSON, &st, &te.OutputText, &te.SpillPath, &trunc, &te.DurationMs, &te.StartedAt, &te.EndedAt); err != nil {
			return nil, err
		}
		te.Status = ToolStatus(st)
		te.IsTruncated = trunc != 0
		out = append(out, te)
	}
	return out, rows.Err()
}

// RecoverInterruptedRuns performs Passive Crash Recovery:
// Any run left in 'running' state after a restart has its IN_FLIGHT tool calls marked
// INTERRUPTED_BY_RESTART (with synthetic FunctionResponse messages so Gemini turn structure stays valid)
// and transitions passively to 'interrupted' — NEVER replaying side-effecting tool calls!
func (s *SessionStore) RecoverInterruptedRuns() (int, error) {
	rows, err := s.db.Query(`SELECT id, agent_id FROM runs WHERE status = 'running'`)
	if err != nil {
		return 0, err
	}
	type orphanedRun struct {
		id      string
		agentID string
	}
	var orphaned []orphanedRun
	for rows.Next() {
		var o orphanedRun
		if err := rows.Scan(&o.id, &o.agentID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		orphaned = append(orphaned, o)
	}
	_ = rows.Close()

	if len(orphaned) == 0 {
		return 0, nil
	}

	now := nowUTC()
	for _, o := range orphaned {
		// Find any IN_FLIGHT tool calls OR dangling FunctionCalls in the last model message of this run
		trows, err := s.db.Query(`SELECT call_id, step_index, tool_name FROM tool_executions WHERE run_id = ? AND status = 'IN_FLIGHT' ORDER BY rowid ASC`, o.id)
		if err != nil {
			return 0, err
		}
		type inFlightCall struct {
			id      string
			stepIdx int
			name    string
		}
		var inFlight []inFlightCall
		for trows.Next() {
			var c inFlightCall
			if err := trows.Scan(&c.id, &c.stepIdx, &c.name); err != nil {
				_ = trows.Close()
				return 0, err
			}
			inFlight = append(inFlight, c)
		}
		_ = trows.Close()

		var respParts []MessagePart
		stepIdx := 0
		for _, c := range inFlight {
			stepIdx = c.stepIdx
			msg := "[PASSIVE_CRASH_RECOVERY] TAWL restarted while tool '" + c.name + "' was IN_FLIGHT. Side-effecting call was NOT re-executed automatically; inspect filesystem/process state before retrying."
			_, _ = s.db.Exec(`UPDATE tool_executions SET status = 'INTERRUPTED_BY_RESTART', output_text = ?, ended_at = ? WHERE call_id = ?`, msg, now, c.id)
			respParts = append(respParts, MessagePart{
				FunctionResponse: &FunctionResponse{
					ID:   c.id,
					Name: c.name,
					Response: map[string]any{
						"error":  msg,
						"status": "INTERRUPTED_BY_RESTART",
					},
				},
			})
		}

		// Also check if the last message on this agent is a 'model' turn with FunctionCall(s) that hadn't even reached RecordToolInFlight yet
		msgs, _ := s.ListRecentMessages(o.agentID, 1)
		if len(msgs) == 1 && msgs[0].Role == "model" {
			covered := make(map[string]bool)
			for _, rp := range respParts {
				if rp.FunctionResponse != nil {
					covered[rp.FunctionResponse.ID] = true
				}
			}
			for _, p := range msgs[0].Parts {
				if p.FunctionCall != nil && !covered[p.FunctionCall.ID] {
					msg := "[PASSIVE_CRASH_RECOVERY] TAWL restarted before tool '" + p.FunctionCall.Name + "' dispatched. Not executed."
					respParts = append(respParts, MessagePart{
						FunctionResponse: &FunctionResponse{
							ID:   p.FunctionCall.ID,
							Name: p.FunctionCall.Name,
							Response: map[string]any{
								"error":  msg,
								"status": "INTERRUPTED_BY_RESTART",
							},
						},
					})
				}
			}
		}

		if len(respParts) > 0 {
			tg := s.CurrentTurnGroupID(o.agentID)
			_, _ = s.AppendMessage(o.agentID, o.id, stepIdx, tg, "user", respParts)
		}
		_ = s.FinishRun(o.id, RunInterrupted, "passive crash recovery: process restarted mid-run")
		_ = s.UpdateAgentStatus(o.agentID, "interrupted", "")
	}
	return len(orphaned), nil
}
