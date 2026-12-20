package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/authz"
	_ "modernc.org/sqlite"
)

var (
	ErrLeaseHeld              = errors.New("session lease is currently held by another active process")
	ErrArchiveRequiresSettled = errors.New("Archive needs a settled session. Stop or finish its work first")
)

const sessionSchemaSQL = `
CREATE TABLE IF NOT EXISTS events_seq (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_events_seq_no_delete
BEFORE DELETE ON events_seq
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on events_seq');
END;

CREATE TRIGGER IF NOT EXISTS trg_events_seq_no_update
BEFORE UPDATE ON events_seq
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: UPDATE forbidden on events_seq');
END;

-- session_meta intentionally has NO independent 'state' column:
-- session state is strictly derived from runs_live, steps_open, and sub_queued!
CREATE TABLE IF NOT EXISTS session_meta (
    id                TEXT PRIMARY KEY,
    title             TEXT NOT NULL DEFAULT '',
    kind              TEXT NOT NULL DEFAULT 'standard' CHECK (kind IN ('standard', 'worker', 'heartbeat', 'bot')),
    parent_session_id TEXT NOT NULL DEFAULT '',
    template          TEXT NOT NULL DEFAULT '',
    cwd               TEXT NOT NULL,
    worktree_path     TEXT NOT NULL DEFAULT '',
    worktree_branch   TEXT NOT NULL DEFAULT '',
    pinned            INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    unread            INTEGER NOT NULL DEFAULT 0 CHECK (unread IN (0, 1)),
    archived          INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_session_meta_no_delete
BEFORE DELETE ON session_meta
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on session_meta');
END;

CREATE TABLE IF NOT EXISTS session_config (
    singleton_id         INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    model                TEXT NOT NULL DEFAULT 'gemini-4-neon',
    effort               TEXT NOT NULL DEFAULT 'high',
    compact_mode         TEXT NOT NULL DEFAULT 'harness' CHECK (compact_mode IN ('harness', 'native')),
    compact_tokens       INTEGER NOT NULL DEFAULT 900000 CHECK (compact_tokens >= 4096),
    compact_percent      INTEGER NOT NULL DEFAULT 90 CHECK (compact_percent BETWEEN 10 AND 100),
    reload_prompt        INTEGER NOT NULL DEFAULT 1 CHECK (reload_prompt IN (0, 1)),
    memory_file          TEXT NOT NULL DEFAULT 'MEMORY.md',
    compact_prompt_path  TEXT NOT NULL DEFAULT '.yoke/COMPACT.md',
    max_tool_rounds      INTEGER NOT NULL DEFAULT 1024 CHECK (max_tool_rounds >= 1),
    provider_timeout_sec INTEGER NOT NULL DEFAULT 600 CHECK (provider_timeout_sec >= 5),
    max_output_tokens    INTEGER NOT NULL DEFAULT 65536 CHECK (max_output_tokens >= 256),
    max_depth            INTEGER NOT NULL DEFAULT 3 CHECK (max_depth >= 0),
    max_agents           INTEGER NOT NULL DEFAULT 4 CHECK (max_agents >= 1),
    max_leaf_tools       INTEGER NOT NULL DEFAULT 8 CHECK (max_leaf_tools >= 1),
    vault_ids_json       TEXT NOT NULL DEFAULT '[]',
    engine_class         TEXT NOT NULL DEFAULT '',
    updated_at           TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_session_config_no_delete
BEFORE DELETE ON session_config
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on session_config');
END;

CREATE TABLE IF NOT EXISTS session_lease (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    holder_id    TEXT NOT NULL,
    mode         TEXT NOT NULL,
    pid          INTEGER NOT NULL,
    hostname     TEXT NOT NULL,
    active       INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    dirty        INTEGER NOT NULL DEFAULT 0 CHECK (dirty IN (0, 1)),
    acquired_at  TEXT NOT NULL,
    heartbeat_at TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_session_lease_no_delete
BEFORE DELETE ON session_lease
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on session_lease');
END;

CREATE TABLE IF NOT EXISTS blobs (
    sha256     TEXT PRIMARY KEY,
    mime_type  TEXT NOT NULL,
    bytes      BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_blobs_no_delete
BEFORE DELETE ON blobs
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on blobs');
END;

CREATE TABLE IF NOT EXISTS agents (
    id              TEXT PRIMARY KEY,
    parent_agent_id TEXT,
    depth           INTEGER NOT NULL DEFAULT 0 CHECK (depth >= 0),
    role            TEXT NOT NULL DEFAULT 'root',
    task_prompt     TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL,
    final_result    TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    completed_at    TEXT NOT NULL DEFAULT ''
);

CREATE TRIGGER IF NOT EXISTS trg_agents_no_delete
BEFORE DELETE ON agents
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on agents');
END;

CREATE TABLE IF NOT EXISTS config_snapshots (
    id                   TEXT PRIMARY KEY,
    model                TEXT NOT NULL,
    effort               TEXT NOT NULL DEFAULT 'high',
    cwd                  TEXT NOT NULL,
    system_prompt_sha256 TEXT NOT NULL REFERENCES blobs(sha256),
    memory_file_path     TEXT NOT NULL DEFAULT '',
    memory_sha256        TEXT NOT NULL DEFAULT '',
    reload_prompt        INTEGER NOT NULL,
    compact_mode         TEXT NOT NULL,
    compact_percent      INTEGER NOT NULL,
    compact_tokens       INTEGER NOT NULL,
    max_tool_rounds      INTEGER NOT NULL DEFAULT 1024,
    max_depth            INTEGER NOT NULL DEFAULT 3,
    max_agents           INTEGER NOT NULL DEFAULT 4,
    max_leaf_tools       INTEGER NOT NULL DEFAULT 8,
    created_at           TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_config_snapshots_no_delete
BEFORE DELETE ON config_snapshots
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on config_snapshots');
END;

-- TIER 1: SUBMISSIONS (Agent Inbox — unsettled while settled_seq IS NULL)
CREATE TABLE IF NOT EXISTS submissions (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id         TEXT NOT NULL DEFAULT 'root' REFERENCES agents(id),
    kind             TEXT NOT NULL CHECK (kind IN ('request', 'compact', 'message', 'report')),
    delivery_mode    TEXT NOT NULL CHECK (delivery_mode IN ('follow_up', 'steer', 'park', 'report')),
    state            TEXT NOT NULL,
    source           TEXT NOT NULL,
    content          TEXT NOT NULL,
    attachments      TEXT NOT NULL DEFAULT '[]',
    consumed_run     TEXT NOT NULL DEFAULT '',
    response_summary TEXT NOT NULL DEFAULT '',
    inbox_item_id    INTEGER NOT NULL DEFAULT 0,
    created_seq      INTEGER NOT NULL,
    settled_seq      INTEGER,
    created_at       TEXT NOT NULL,
    settled_at       TEXT NOT NULL DEFAULT '',
    CHECK (
        (kind IN ('request', 'compact') AND state IN ('queued', 'running', 'answered', 'failed', 'cancelled', 'withdrawn')) OR
        (kind = 'message' AND state IN ('queued', 'delivered', 'staled', 'withdrawn')) OR
        (kind = 'report'  AND state IN ('queued', 'delivered', 'withdrawn'))
    ),
    CHECK ((state IN ('answered', 'failed', 'cancelled', 'withdrawn', 'delivered', 'staled')) = (settled_seq IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS sub_queued ON submissions(agent_id, id) WHERE state IN ('queued', 'running');

CREATE TRIGGER IF NOT EXISTS trg_submissions_no_delete
BEFORE DELETE ON submissions
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on submissions');
END;

CREATE TRIGGER IF NOT EXISTS trg_submissions_immutable_settled
BEFORE UPDATE ON submissions
WHEN OLD.settled_seq IS NOT NULL OR NEW.id <> OLD.id OR NEW.agent_id <> OLD.agent_id OR NEW.created_seq <> OLD.created_seq
BEGIN
    SELECT RAISE(ABORT, 'state-machine violation: cannot mutate settled submission or immutable identity columns');
END;

-- TIER 2: RUNS (One turn of an agent — partial unique index enforces max 1 live run per agent!)
CREATE TABLE IF NOT EXISTS runs (
    id                   TEXT PRIMARY KEY,
    agent_id             TEXT NOT NULL REFERENCES agents(id),
    config_snapshot_id   TEXT NOT NULL REFERENCES config_snapshots(id),
    trigger_source       TEXT NOT NULL,
    state                TEXT NOT NULL CHECK (state IN ('active', 'settling', 'succeeded', 'failed', 'cancelled')),
    output_schema        TEXT NOT NULL DEFAULT '',
    input_tokens         INTEGER NOT NULL DEFAULT 0,
    cached_tokens        INTEGER NOT NULL DEFAULT 0,
    output_tokens        INTEGER NOT NULL DEFAULT 0,
    cost_usd             REAL NOT NULL DEFAULT 0.0,
    error_message        TEXT NOT NULL DEFAULT '',
    created_seq          INTEGER NOT NULL,
    cancel_requested_seq INTEGER,
    settled_seq          INTEGER,
    started_at           TEXT NOT NULL,
    ended_at             TEXT NOT NULL DEFAULT '',
    CHECK ((state IN ('succeeded', 'failed', 'cancelled')) = (settled_seq IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS runs_live ON runs(agent_id) WHERE state IN ('active', 'settling');

CREATE TRIGGER IF NOT EXISTS trg_runs_no_delete
BEFORE DELETE ON runs
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on runs');
END;

CREATE TRIGGER IF NOT EXISTS trg_runs_immutable_settled
BEFORE UPDATE ON runs
WHEN OLD.settled_seq IS NOT NULL OR NEW.id <> OLD.id OR NEW.agent_id <> OLD.agent_id OR NEW.created_seq <> OLD.created_seq
BEGIN
    SELECT RAISE(ABORT, 'state-machine violation: cannot mutate settled run or immutable identity columns');
END;

-- TIER 3: STEPS (Individual model, tool, spawn, wait, compaction, finalization steps inside a run)
CREATE TABLE IF NOT EXISTS steps (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id        TEXT NOT NULL REFERENCES runs(id),
    agent_id      TEXT NOT NULL REFERENCES agents(id),
    step_index    INTEGER NOT NULL,
    step_kind     TEXT NOT NULL CHECK (step_kind IN ('model', 'tool', 'spawn', 'wait', 'compaction', 'finalization')),
    state         TEXT NOT NULL CHECK (state IN ('pending', 'started', 'completing', 'settled')),
    repair_policy TEXT NOT NULL CHECK (repair_policy IN ('safe', 'never')),
    call_id       TEXT NOT NULL DEFAULT '',
    tool_name     TEXT NOT NULL DEFAULT '',
    detail_json   TEXT NOT NULL DEFAULT '{}',
    input_tokens  INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd      REAL NOT NULL DEFAULT 0.0,
    error_message TEXT NOT NULL DEFAULT '',
    created_seq   INTEGER NOT NULL,
    settled_seq   INTEGER,
    created_at    TEXT NOT NULL,
    settled_at    TEXT NOT NULL DEFAULT '',
    CHECK ((state = 'settled') = (settled_seq IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS steps_open ON steps(run_id, id) WHERE state <> 'settled';

CREATE TRIGGER IF NOT EXISTS trg_steps_no_delete
BEFORE DELETE ON steps
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on steps');
END;

CREATE TRIGGER IF NOT EXISTS trg_steps_immutable_settled
BEFORE UPDATE ON steps
WHEN OLD.settled_seq IS NOT NULL OR NEW.id <> OLD.id OR NEW.run_id <> OLD.run_id OR NEW.agent_id <> OLD.agent_id OR NEW.created_seq <> OLD.created_seq
BEGIN
    SELECT RAISE(ABORT, 'state-machine violation: cannot mutate settled step or immutable identity columns');
END;

-- SQLite-enforced Archive Invariant: archiving is strictly forbidden unless the session is 100% settled!
CREATE TRIGGER IF NOT EXISTS trg_archive_requires_settled
BEFORE UPDATE OF archived ON session_meta
WHEN NEW.archived = 1 AND OLD.archived = 0
BEGIN
    SELECT CASE
        WHEN EXISTS (SELECT 1 FROM runs WHERE state IN ('active', 'settling'))
          OR EXISTS (SELECT 1 FROM steps WHERE state <> 'settled')
          OR EXISTS (SELECT 1 FROM submissions WHERE state IN ('queued', 'running'))
        THEN RAISE(ABORT, 'Archive needs a settled session. Stop or finish its work first')
    END;
END;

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

CREATE TRIGGER IF NOT EXISTS trg_messages_no_delete
BEFORE DELETE ON messages
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on messages');
END;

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

CREATE TRIGGER IF NOT EXISTS trg_tool_executions_no_delete
BEFORE DELETE ON tool_executions
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on tool_executions');
END;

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

CREATE TRIGGER IF NOT EXISTS trg_compactions_no_delete
BEFORE DELETE ON compactions
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on compactions');
END;

CREATE TABLE IF NOT EXISTS trajectory_events (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id       TEXT NOT NULL UNIQUE,
    schema_version TEXT NOT NULL DEFAULT 'c6/v1',
    timestamp      TEXT NOT NULL,
    layer          TEXT NOT NULL CHECK (layer IN ('lifecycle','trajectory','harness')),
    type           TEXT NOT NULL,
    agent_id       TEXT NOT NULL,
    task_id        TEXT NOT NULL DEFAULT '',
    session_id     TEXT NOT NULL,
    turn_seq       INTEGER NOT NULL DEFAULT 0,
    harness        TEXT NOT NULL DEFAULT 'yoke',
    native_ref     TEXT NOT NULL DEFAULT '',
    trusted        INTEGER NOT NULL DEFAULT 1,
    payload_json   TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_trajectory_layer_seq ON trajectory_events(layer, seq);
CREATE INDEX IF NOT EXISTS idx_trajectory_type_seq ON trajectory_events(type, seq);

CREATE TRIGGER IF NOT EXISTS trg_trajectory_events_no_delete
BEFORE DELETE ON trajectory_events
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on trajectory_events');
END;

CREATE TRIGGER IF NOT EXISTS trg_trajectory_events_no_update
BEFORE UPDATE ON trajectory_events
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: UPDATE forbidden on trajectory_events');
END;
`

type SessionStore struct {
	path string
	db   *sql.DB
}

func nowUTC() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func OpenSessionStore(dbPath string) (*SessionStore, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir session dir: %w", err)
	}
	if err := tightenSessionDirs(dbPath); err != nil {
		return nil, fmt.Errorf("tighten session dir perms: %w", err)
	}
	if err := precreatePrivateFile(dbPath); err != nil {
		return nil, fmt.Errorf("precreate session db: %w", err)
	}
	// recursive_triggers(ON) ensures INSERT OR REPLACE / REPLACE INTO fires BEFORE DELETE triggers and is blocked!
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=recursive_triggers(ON)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open session sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(sessionSchemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate session schema: %w", err)
	}
	if _, err := db.Exec(`ALTER TABLE submissions ADD COLUMN inbox_item_id INTEGER NOT NULL DEFAULT 0`); err != nil {
		if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			_ = db.Close()
			return nil, fmt.Errorf("migrate submissions inbox_item_id: %w", err)
		}
	}
	for _, stmt := range []string{
		`ALTER TABLE session_meta ADD COLUMN owner_principal TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE session_meta ADD COLUMN origin TEXT NOT NULL DEFAULT 'native'`,
		`ALTER TABLE session_config ADD COLUMN vault_ids_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE session_config ADD COLUMN engine_class TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				_ = db.Close()
				return nil, fmt.Errorf("migrate session schema (%s): %w", stmt, err)
			}
		}
	}
	if _, err := db.Exec(`UPDATE session_meta SET owner_principal = ? WHERE owner_principal = ''`, authz.DaemonOwner()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("backfill session_meta owner_principal: %w", err)
	}
	if _, err := db.Exec(`UPDATE session_meta SET origin = 'native' WHERE origin = ''`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("backfill session_meta origin: %w", err)
	}
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_submissions_inbox_item_id ON submissions(inbox_item_id) WHERE inbox_item_id > 0`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create submissions inbox_item_id index: %w", err)
	}
	s := &SessionStore{path: dbPath, db: db}
	if err := s.EnsureAgentAtDepth("root", "", 0, "root", ""); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := tightenSQLiteFiles(dbPath); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("tighten session db perms: %w", err)
	}
	return s, nil
}

// OpenSessionStoreReadOnly opens an existing session.db strictly read-only without creating
// directories, files, or running schema DDL/migrations.
func OpenSessionStoreReadOnly(dbPath string) (*SessionStore, error) {
	info, err := os.Stat(dbPath)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("session db path %q is a directory", dbPath)
	}
	u := &url.URL{
		Scheme:   "file",
		Path:     dbPath,
		RawQuery: "mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)",
	}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open session sqlite read-only: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping session sqlite read-only: %w", err)
	}
	return &SessionStore{path: dbPath, db: db}, nil
}

func (s *SessionStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *SessionStore) DB() *sql.DB  { return s.db }
func (s *SessionStore) Path() string { return s.path }

func (s *SessionStore) NextSeq(eventType string) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO events_seq (event_type, created_at) VALUES (?, ?)`, eventType, nowUTC())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func nextSeqTx(tx *sql.Tx, eventType string) (int64, error) {
	res, err := tx.Exec(`INSERT INTO events_seq (event_type, created_at) VALUES (?, ?)`, eventType, nowUTC())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// InitOrLoadMeta initializes session_meta & session_config if absent, or returns existing metadata.
func (s *SessionStore) InitOrLoadMeta(meta SessionMeta, initCfg ...SessionConfig) (SessionMeta, error) {
	existing, err := s.GetMeta()
	if err == nil {
		if _, cerr := s.GetSessionConfig(); cerr != nil {
			sc := DefaultSessionConfig("")
			if len(initCfg) > 0 {
				sc = initCfg[0]
			}
			_ = s.SaveSessionConfig(sc)
		}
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
	if strings.TrimSpace(meta.OwnerPrincipal) == "" {
		meta.OwnerPrincipal = authz.DaemonOwner()
	}
	if strings.TrimSpace(meta.Origin) == "" {
		meta.Origin = "native"
	}
	pinnedInt, unreadInt, archInt := boolInt(meta.Pinned), boolInt(meta.Unread), boolInt(meta.Archived)
	_, err = s.db.Exec(`
		INSERT INTO session_meta (id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch, owner_principal, origin, pinned, unread, archived, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		meta.ID, meta.Title, string(meta.Kind), meta.ParentSessionID, meta.Template,
		meta.Cwd, meta.WorktreePath, meta.WorktreeBranch, meta.OwnerPrincipal, meta.Origin, pinnedInt, unreadInt, archInt, meta.CreatedAt, meta.UpdatedAt,
	)
	if err != nil {
		return SessionMeta{}, fmt.Errorf("insert session_meta: %w", err)
	}
	sc := DefaultSessionConfig("")
	if len(initCfg) > 0 {
		sc = initCfg[0]
	}
	if err := s.SaveSessionConfig(sc); err != nil {
		return SessionMeta{}, err
	}
	return meta, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *SessionStore) GetMeta() (SessionMeta, error) {
	var m SessionMeta
	var kindStr string
	var pinned, unread, arch int
	err := s.db.QueryRow(`
		SELECT id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch, owner_principal, origin, pinned, unread, archived, created_at, updated_at
		FROM session_meta LIMIT 1`).Scan(
		&m.ID, &m.Title, &kindStr, &m.ParentSessionID, &m.Template,
		&m.Cwd, &m.WorktreePath, &m.WorktreeBranch, &m.OwnerPrincipal, &m.Origin, &pinned, &unread, &arch, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "no such column") {
		// Graceful fallback for pre-W10 session.db opened via OpenSessionStoreReadOnly.
		err = s.db.QueryRow(`
			SELECT id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch, pinned, unread, archived, created_at, updated_at
			FROM session_meta LIMIT 1`).Scan(
			&m.ID, &m.Title, &kindStr, &m.ParentSessionID, &m.Template,
			&m.Cwd, &m.WorktreePath, &m.WorktreeBranch, &pinned, &unread, &arch, &m.CreatedAt, &m.UpdatedAt,
		)
	}
	if err != nil {
		return SessionMeta{}, err
	}
	m.Kind = SessionKind(kindStr)
	if strings.TrimSpace(m.Origin) == "" {
		m.Origin = "native"
	}
	m.Pinned = pinned != 0
	m.Unread = unread != 0
	m.Archived = arch != 0
	return m, nil
}

func (s *SessionStore) UpdateMetaFields(title *string, pinned *bool, unread *bool) (SessionMeta, error) {
	cur, err := s.GetMeta()
	if err != nil {
		return SessionMeta{}, err
	}
	if title != nil {
		cur.Title = strings.TrimSpace(*title)
	}
	if pinned != nil {
		cur.Pinned = *pinned
	}
	if unread != nil {
		cur.Unread = *unread
	}
	_, err = s.db.Exec(`
		UPDATE session_meta SET title = ?, pinned = ?, unread = ? WHERE id = ?`,
		cur.Title, boolInt(cur.Pinned), boolInt(cur.Unread), cur.ID,
	)
	return cur, err
}

func (s *SessionStore) GetSessionConfig() (SessionConfig, error) {
	var c SessionConfig
	var reload int
	var vaultsJSON string
	err := s.db.QueryRow(`
		SELECT model, effort, compact_mode, compact_tokens, compact_percent, reload_prompt,
		       memory_file, compact_prompt_path, max_tool_rounds, provider_timeout_sec,
		       max_output_tokens, max_depth, max_agents, max_leaf_tools,
		       vault_ids_json, engine_class, updated_at
		FROM session_config WHERE singleton_id = 1`).Scan(
		&c.Model, &c.Effort, &c.CompactMode, &c.CompactTokens, &c.CompactPercent, &reload,
		&c.MemoryFile, &c.CompactPromptPath, &c.MaxToolRounds, &c.ProviderTimeoutSec,
		&c.MaxOutputTokens, &c.MaxDepth, &c.MaxAgents, &c.MaxLeafTools,
		&vaultsJSON, &c.EngineClass, &c.UpdatedAt,
	)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "no such column") {
		err = s.db.QueryRow(`
			SELECT model, effort, compact_mode, compact_tokens, compact_percent, reload_prompt,
			       memory_file, compact_prompt_path, max_tool_rounds, provider_timeout_sec,
			       max_output_tokens, max_depth, max_agents, max_leaf_tools, updated_at
			FROM session_config WHERE singleton_id = 1`).Scan(
			&c.Model, &c.Effort, &c.CompactMode, &c.CompactTokens, &c.CompactPercent, &reload,
			&c.MemoryFile, &c.CompactPromptPath, &c.MaxToolRounds, &c.ProviderTimeoutSec,
			&c.MaxOutputTokens, &c.MaxDepth, &c.MaxAgents, &c.MaxLeafTools, &c.UpdatedAt,
		)
	}
	if err != nil {
		return DefaultSessionConfig(""), err
	}
	if strings.TrimSpace(vaultsJSON) != "" {
		var ids []string
		if jerr := json.Unmarshal([]byte(vaultsJSON), &ids); jerr == nil {
			c.VaultIDs = NormalizeVaultIDs(ids)
		}
	}
	c.EngineClass = strings.TrimSpace(c.EngineClass)
	c.ReloadPrompt = reload != 0
	c.Normalize()
	return c, nil
}

func (s *SessionStore) SaveSessionConfig(c SessionConfig) error {
	c.Normalize()
	c.UpdatedAt = nowUTC()
	c.VaultIDs = NormalizeVaultIDs(c.VaultIDs)
	vaultsBytes, _ := json.Marshal(c.VaultIDs)
	if len(c.VaultIDs) == 0 {
		vaultsBytes = []byte("[]")
	}
	_, err := s.db.Exec(`
		INSERT INTO session_config (
			singleton_id, model, effort, compact_mode, compact_tokens, compact_percent,
			reload_prompt, memory_file, compact_prompt_path, max_tool_rounds,
			provider_timeout_sec, max_output_tokens, max_depth, max_agents, max_leaf_tools,
			vault_ids_json, engine_class, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(singleton_id) DO UPDATE SET
			model = excluded.model,
			effort = excluded.effort,
			compact_mode = excluded.compact_mode,
			compact_tokens = excluded.compact_tokens,
			compact_percent = excluded.compact_percent,
			reload_prompt = excluded.reload_prompt,
			memory_file = excluded.memory_file,
			compact_prompt_path = excluded.compact_prompt_path,
			max_tool_rounds = excluded.max_tool_rounds,
			provider_timeout_sec = excluded.provider_timeout_sec,
			max_output_tokens = excluded.max_output_tokens,
			max_depth = excluded.max_depth,
			max_agents = excluded.max_agents,
			max_leaf_tools = excluded.max_leaf_tools,
			vault_ids_json = excluded.vault_ids_json,
			engine_class = excluded.engine_class,
			updated_at = excluded.updated_at`,
		c.Model, c.Effort, c.CompactMode, c.CompactTokens, c.CompactPercent,
		boolInt(c.ReloadPrompt), c.MemoryFile, c.CompactPromptPath, c.MaxToolRounds,
		c.ProviderTimeoutSec, c.MaxOutputTokens, c.MaxDepth, c.MaxAgents, c.MaxLeafTools,
		string(vaultsBytes), strings.TrimSpace(c.EngineClass), c.UpdatedAt,
	)
	return err
}

// DeriveState computes session UI state ("running" | "paused" | "idle") and Settled predicate
// directly from runs_live, steps_open, and sub_queued partial indices.
func (s *SessionStore) DeriveState(hasLiveRunner bool) DerivedSessionState {
	var liveRuns, openSteps, queuedSubs, dirtyInt, unsafeSteps int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM runs WHERE state IN ('active', 'settling')`).Scan(&liveRuns)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM steps WHERE state <> 'settled'`).Scan(&openSteps)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM submissions WHERE state IN ('queued', 'running')`).Scan(&queuedSubs)
	_ = s.db.QueryRow(`SELECT COALESCE(dirty, 0) FROM session_lease WHERE singleton_id = 1`).Scan(&dirtyInt)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM steps WHERE state <> 'settled' AND repair_policy = 'never'`).Scan(&unsafeSteps)

	uiState := "idle"
	if liveRuns > 0 || openSteps > 0 {
		if hasLiveRunner {
			uiState = "running"
		} else {
			uiState = "paused"
		}
	}
	settled := liveRuns == 0 && openSteps == 0 && queuedSubs == 0 && uiState == "idle"
	return DerivedSessionState{
		UIState:           uiState,
		IsSettled:         settled,
		LiveRuns:          liveRuns,
		OpenSteps:         openSteps,
		QueuedSubmissions: queuedSubs,
		LeaseDirty:        dirtyInt != 0,
		NeedsRepair:       unsafeSteps > 0 || (dirtyInt != 0 && (liveRuns > 0 || openSteps > 0)),
	}
}

func (s *SessionStore) SetArchived(archived bool) error {
	if archived {
		ds := s.DeriveState(false)
		if !ds.IsSettled {
			return ErrArchiveRequiresSettled
		}
	}
	_, err := s.db.Exec(`UPDATE session_meta SET archived = ?, updated_at = ?`, boolInt(archived), nowUTC())
	if err != nil && strings.Contains(err.Error(), "Archive needs a settled session") {
		return ErrArchiveRequiresSettled
	}
	return err
}

func (s *SessionStore) TouchUpdated() {
	_, _ = s.db.Exec(`UPDATE session_meta SET updated_at = ?`, nowUTC())
}

// AcquireLease acquires or renews singleton_id=1 without ever issuing DELETE/REPLACE.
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
	var curActive int
	err = tx.QueryRow(`SELECT holder_id, expires_at, active FROM session_lease WHERE singleton_id = 1`).Scan(&curHolder, &curExp, &curActive)
	if err == nil && curActive == 1 && curHolder != "" && curHolder != holderID {
		if expTime, perr := time.Parse(time.RFC3339Nano, curExp); perr == nil && expTime.After(now) {
			return ErrLeaseHeld
		}
	}

	_, err = tx.Exec(`
		INSERT INTO session_lease (singleton_id, holder_id, mode, pid, hostname, active, dirty, acquired_at, heartbeat_at, expires_at)
		VALUES (1, ?, ?, ?, ?, 1, 0, ?, ?, ?)
		ON CONFLICT(singleton_id) DO UPDATE SET
			holder_id = excluded.holder_id,
			mode = excluded.mode,
			pid = excluded.pid,
			hostname = excluded.hostname,
			active = 1,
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
	_, err := s.db.Exec(`UPDATE session_lease SET active = 0, holder_id = '' WHERE singleton_id = 1 AND holder_id = ?`, holderID)
	return err
}

func (s *SessionStore) SetLeaseDirty(dirty bool) error {
	_, err := s.db.Exec(`UPDATE session_lease SET dirty = ?, heartbeat_at = ? WHERE singleton_id = 1`, boolInt(dirty), nowUTC())
	return err
}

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
	return s.EnsureAgentAtDepth(id, parentID, 0, role, taskPrompt)
}

func (s *SessionStore) EnsureAgentAtDepth(id, parentID string, depth int, role, taskPrompt string) error {
	var p any
	if parentID != "" {
		p = parentID
	}
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO agents (id, parent_agent_id, depth, role, task_prompt, status, created_at)
		VALUES (?, ?, ?, ?, ?, 'idle', ?)`, id, p, depth, role, taskPrompt, nowUTC(),
	)
	return err
}

func (s *SessionStore) UpdateAgentStatus(id, status, finalResult string) error {
	compAt := ""
	if status == "completed" || status == "succeeded" || status == "failed" || status == "cancelled" || status == "paused" {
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
	if snap.MaxToolRounds <= 0 {
		snap.MaxToolRounds = 1024
	}
	if snap.MaxDepth < 0 {
		snap.MaxDepth = 3
	}
	if snap.MaxAgents <= 0 {
		snap.MaxAgents = 4
	}
	if snap.MaxLeafTools <= 0 {
		snap.MaxLeafTools = 8
	}
	_, err = s.db.Exec(`
		INSERT INTO config_snapshots (
			id, model, effort, cwd, system_prompt_sha256, memory_file_path, memory_sha256,
			reload_prompt, compact_mode, compact_percent, compact_tokens,
			max_tool_rounds, max_depth, max_agents, max_leaf_tools, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snap.ID, snap.Model, snap.Effort, snap.Cwd, snap.SystemPromptSHA256, snap.MemoryFilePath, snap.MemorySHA256,
		boolInt(snap.ReloadPrompt), snap.CompactMode, snap.CompactPercent, snap.CompactTokens,
		snap.MaxToolRounds, snap.MaxDepth, snap.MaxAgents, snap.MaxLeafTools, nowUTC(),
	)
	return snap.ID, err
}

// --- TIER 1: SUBMISSIONS ---

func submissionKindForMode(mode DeliveryMode, explicitKind SubmissionKind) SubmissionKind {
	if explicitKind != "" {
		return explicitKind
	}
	switch mode {
	case DeliverySteer, DeliveryPark:
		return SubKindMessage
	case DeliveryReport:
		return SubKindReport
	default:
		return SubKindRequest
	}
}

func (s *SessionStore) EnqueueSubmission(mode DeliveryMode, source, content string, attachments []string) (int64, error) {
	return s.EnqueueTypedSubmission("root", submissionKindForMode(mode, ""), mode, source, content, attachments)
}

func (s *SessionStore) EnqueueTypedSubmission(agentID string, kind SubmissionKind, mode DeliveryMode, source, content string, attachments []string) (int64, error) {
	id, _, err := s.EnqueueTypedSubmissionWithInboxID(agentID, kind, mode, source, content, attachments, 0)
	return id, err
}

// EnqueueTypedSubmissionWithInboxID inserts a submission into session.db. When inboxItemID > 0,
// the partial unique index idx_submissions_inbox_item_id absorbs duplicates via ON CONFLICT DO NOTHING,
// making cross-DB handoffs from daemon.db inbox at-least-once and idempotent.
func (s *SessionStore) EnqueueTypedSubmissionWithInboxID(agentID string, kind SubmissionKind, mode DeliveryMode, source, content string, attachments []string, inboxItemID int64) (int64, bool, error) {
	if agentID == "" {
		agentID = "root"
	}
	if mode == "" {
		mode = DeliveryFollowUp
	}
	kind = submissionKindForMode(mode, kind)
	if inboxItemID > 0 {
		if existingID, found, gerr := s.GetSubmissionIDByInboxItemID(inboxItemID); gerr != nil {
			return 0, false, gerr
		} else if found {
			return existingID, false, nil
		}
	}
	seq, err := s.NextSeq("sub_queued")
	if err != nil {
		return 0, false, err
	}
	attJSON, _ := json.Marshal(attachments)
	if inboxItemID > 0 {
		var id int64
		err = s.db.QueryRow(`
			INSERT INTO submissions (agent_id, kind, delivery_mode, state, source, content, attachments, inbox_item_id, created_seq, created_at)
			VALUES (?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?)
			ON CONFLICT(inbox_item_id) WHERE inbox_item_id > 0 DO NOTHING
			RETURNING id`,
			agentID, string(kind), string(mode), source, content, string(attJSON), inboxItemID, seq, nowUTC(),
		).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			existingID, found, gerr := s.GetSubmissionIDByInboxItemID(inboxItemID)
			if gerr != nil {
				return 0, false, gerr
			}
			if !found {
				return 0, false, fmt.Errorf("submission conflict for inbox_item_id=%d not found", inboxItemID)
			}
			return existingID, false, nil
		}
		if err != nil {
			return 0, false, err
		}
		s.TouchUpdated()
		return id, true, nil
	}
	res, err := s.db.Exec(`
		INSERT INTO submissions (agent_id, kind, delivery_mode, state, source, content, attachments, inbox_item_id, created_seq, created_at)
		VALUES (?, ?, ?, 'queued', ?, ?, ?, 0, ?, ?)`,
		agentID, string(kind), string(mode), source, content, string(attJSON), seq, nowUTC(),
	)
	if err != nil {
		return 0, false, err
	}
	s.TouchUpdated()
	id, err := res.LastInsertId()
	return id, err == nil, err
}

// GetSubmissionIDByInboxItemID looks up an existing session.db submission keyed by daemon.db inbox_item_id.
func (s *SessionStore) GetSubmissionIDByInboxItemID(inboxItemID int64) (int64, bool, error) {
	if inboxItemID <= 0 {
		return 0, false, nil
	}
	var id int64
	err := s.db.QueryRow(`SELECT id FROM submissions WHERE inbox_item_id = ?`, inboxItemID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// CountSubmissions returns the total number of submission rows recorded in this session store.
func (s *SessionStore) CountSubmissions() (int, error) {
	var cnt int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM submissions`).Scan(&cnt)
	return cnt, err
}

// PromoteSubmissionToSteer converts a queued request/message into an immediate mid-turn steer
// (invoked when user clicks the "Steer" button after sending a message while session is already working!).
func (s *SessionStore) PromoteSubmissionToSteer(subID int64) error {
	res, err := s.db.Exec(`
		UPDATE submissions
		SET kind = 'message', delivery_mode = 'steer'
		WHERE id = ? AND state = 'queued' AND settled_seq IS NULL`, subID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("submission is already running or settled")
	}
	return nil
}

// WithdrawSubmission settles a queued item as 'withdrawn'.
func (s *SessionStore) WithdrawSubmission(subID int64) error {
	seq, err := s.NextSeq("sub_withdrawn")
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		UPDATE submissions
		SET state = 'withdrawn', settled_seq = ?, settled_at = ?
		WHERE id = ? AND state = 'queued' AND settled_seq IS NULL`,
		seq, nowUTC(), subID,
	)
	return err
}

// ClaimTurnSubmissions claims queued requests/compacts (-> 'running') and settles queued messages/reports (-> 'delivered') for runID!
func (s *SessionStore) ClaimTurnSubmissions(runID string, modes ...DeliveryMode) ([]Submission, error) {
	if len(modes) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(modes))
	args := make([]any, 0, len(modes)+1)
	args = append(args, "root")
	for i, m := range modes {
		placeholders[i] = "?"
		args = append(args, string(m))
	}
	q := fmt.Sprintf(`
		SELECT id, agent_id, kind, delivery_mode, state, source, content, attachments, created_seq, created_at
		FROM submissions
		WHERE agent_id = ? AND state = 'queued' AND delivery_mode IN (%s)
		ORDER BY id ASC`, strings.Join(placeholders, ","))

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	var out []Submission
	for rows.Next() {
		var sub Submission
		var kindStr, modeStr, stStr, attStr string
		if err := rows.Scan(&sub.ID, &sub.AgentID, &kindStr, &modeStr, &stStr, &sub.Source, &sub.Content, &attStr, &sub.CreatedSeq, &sub.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		sub.Kind = SubmissionKind(kindStr)
		sub.DeliveryMode = DeliveryMode(modeStr)
		sub.State = SubmissionState(stStr)
		_ = json.Unmarshal([]byte(attStr), &sub.Attachments)
		out = append(out, sub)
	}
	_ = rows.Close()

	now := nowUTC()
	for i := range out {
		sub := &out[i]
		sub.ConsumedRun = runID
		if sub.Kind == SubKindRequest || sub.Kind == SubKindCompact {
			_, _ = s.db.Exec(`UPDATE submissions SET state = 'running', consumed_run = ? WHERE id = ?`, runID, sub.ID)
			sub.State = SubStateRunning
		} else {
			seq, serr := s.NextSeq("sub_delivered")
			if serr == nil {
				_, _ = s.db.Exec(`UPDATE submissions SET state = 'delivered', consumed_run = ?, settled_seq = ?, settled_at = ? WHERE id = ?`, runID, seq, now, sub.ID)
				sub.State = SubStateDelivered
				sub.SettledSeq = &seq
				sub.SettledAt = now
			}
		}
	}
	return out, nil
}

// DrainSubmissions aliases ClaimTurnSubmissions for mid-run steer/park delivery.
func (s *SessionStore) DrainSubmissions(runID string, modes ...DeliveryMode) ([]Submission, error) {
	return s.ClaimTurnSubmissions(runID, modes...)
}

// SettleRunSubmissions settles all 'running' request/compact submissions attached to runID into answered/failed/cancelled.
func (s *SessionStore) SettleRunSubmissions(runID string, terminalState SubmissionState, summary string) error {
	rows, err := s.db.Query(`SELECT id FROM submissions WHERE consumed_run = ? AND state = 'running' AND settled_seq IS NULL`, runID)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	_ = rows.Close()

	if len(summary) > 280 {
		summary = summary[:280] + "..."
	}
	now := nowUTC()
	for _, id := range ids {
		seq, serr := s.NextSeq("sub_" + string(terminalState))
		if serr != nil {
			return serr
		}
		if _, err := s.db.Exec(`
			UPDATE submissions
			SET state = ?, response_summary = ?, settled_seq = ?, settled_at = ?
			WHERE id = ?`, string(terminalState), summary, seq, now, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *SessionStore) HasPendingFollowUp() bool {
	var cnt int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM submissions WHERE agent_id = 'root' AND state = 'queued' AND delivery_mode IN ('follow_up', 'report')`).Scan(&cnt)
	return cnt > 0
}

func (s *SessionStore) ListPendingSubmissions() ([]Submission, error) {
	rows, err := s.db.Query(`
		SELECT id, agent_id, kind, delivery_mode, state, source, content, attachments, consumed_run, created_seq, created_at
		FROM submissions
		WHERE state IN ('queued', 'running')
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Submission
	for rows.Next() {
		var sub Submission
		var kindStr, modeStr, stStr, attStr string
		if err := rows.Scan(&sub.ID, &sub.AgentID, &kindStr, &modeStr, &stStr, &sub.Source, &sub.Content, &attStr, &sub.ConsumedRun, &sub.CreatedSeq, &sub.CreatedAt); err != nil {
			return nil, err
		}
		sub.Kind = SubmissionKind(kindStr)
		sub.DeliveryMode = DeliveryMode(modeStr)
		sub.State = SubmissionState(stStr)
		_ = json.Unmarshal([]byte(attStr), &sub.Attachments)
		out = append(out, sub)
	}
	return out, rows.Err()
}

func (s *SessionStore) GetInbox(limit int) SessionInbox {
	if limit <= 0 {
		limit = 20
	}
	queued, _ := s.ListPendingSubmissions()

	var answered []Submission
	r1, err := s.db.Query(`
		SELECT id, agent_id, kind, delivery_mode, state, source, content, response_summary, consumed_run, created_seq, settled_seq, created_at, settled_at
		FROM submissions
		WHERE kind IN ('request', 'compact') AND state IN ('answered', 'failed', 'cancelled')
		ORDER BY id DESC LIMIT ?`, limit)
	if err == nil {
		for r1.Next() {
			var sub Submission
			var k, m, st string
			var sseq sql.NullInt64
			if r1.Scan(&sub.ID, &sub.AgentID, &k, &m, &st, &sub.Source, &sub.Content, &sub.ResponseSummary, &sub.ConsumedRun, &sub.CreatedSeq, &sseq, &sub.CreatedAt, &sub.SettledAt) == nil {
				sub.Kind = SubmissionKind(k)
				sub.DeliveryMode = DeliveryMode(m)
				sub.State = SubmissionState(st)
				if sseq.Valid {
					v := sseq.Int64
					sub.SettledSeq = &v
				}
				answered = append(answered, sub)
			}
		}
		_ = r1.Close()
	}

	var delivered []Submission
	r2, err := s.db.Query(`
		SELECT id, agent_id, kind, delivery_mode, state, source, content, response_summary, consumed_run, created_seq, settled_seq, created_at, settled_at
		FROM submissions
		WHERE (kind IN ('message', 'report') OR source LIKE 'session%' OR source LIKE '%notice%')
		  AND state = 'delivered'
		ORDER BY id DESC LIMIT ?`, limit)
	if err == nil {
		for r2.Next() {
			var sub Submission
			var k, m, st string
			var sseq sql.NullInt64
			if r2.Scan(&sub.ID, &sub.AgentID, &k, &m, &st, &sub.Source, &sub.Content, &sub.ResponseSummary, &sub.ConsumedRun, &sub.CreatedSeq, &sseq, &sub.CreatedAt, &sub.SettledAt) == nil {
				sub.Kind = SubmissionKind(k)
				sub.DeliveryMode = DeliveryMode(m)
				sub.State = SubmissionState(st)
				if sseq.Valid {
					v := sseq.Int64
					sub.SettledSeq = &v
				}
				delivered = append(delivered, sub)
			}
		}
		_ = r2.Close()
	}

	return SessionInbox{
		Queued:            queued,
		AnsweredRequests:  answered,
		DeliveredMessages: delivered,
	}
}

// --- TIER 2: RUNS ---

func (s *SessionStore) StartRun(r Run) error {
	seq, err := s.NextSeq("run_active")
	if err != nil {
		return err
	}
	r.StartedAt = nowUTC()
	_, err = s.db.Exec(`
		INSERT INTO runs (id, agent_id, config_snapshot_id, trigger_source, state, output_schema, created_seq, started_at)
		VALUES (?, ?, ?, ?, 'active', ?, ?, ?)`,
		r.ID, r.AgentID, r.ConfigSnapshotID, r.TriggerSource, r.OutputSchema, seq, r.StartedAt,
	)
	if err != nil {
		return err
	}
	_ = s.SetLeaseDirty(true)
	s.TouchUpdated()
	return nil
}

// MarkRunSettling transitions active -> settling and records cancel_requested_seq when cancelling or draining.
func (s *SessionStore) MarkRunSettling(runID string, isCancel bool) error {
	var cancelSeq any
	if isCancel {
		seq, err := s.NextSeq("run_cancel_req")
		if err != nil {
			return err
		}
		cancelSeq = seq
		_, err = s.db.Exec(`
			UPDATE runs
			SET state = 'settling', cancel_requested_seq = COALESCE(cancel_requested_seq, ?)
			WHERE id = ? AND state = 'active' AND settled_seq IS NULL`,
			cancelSeq, runID,
		)
		return err
	}
	_, err := s.db.Exec(`
		UPDATE runs SET state = 'settling' WHERE id = ? AND state = 'active' AND settled_seq IS NULL`, runID,
	)
	return err
}

func (s *SessionStore) AddRunUsage(runID string, inTok, cachedTok, outTok int, cost float64) error {
	_, err := s.db.Exec(`
		UPDATE runs
		SET input_tokens = input_tokens + ?, cached_tokens = cached_tokens + ?, output_tokens = output_tokens + ?, cost_usd = cost_usd + ?
		WHERE id = ? AND settled_seq IS NULL`, inTok, cachedTok, outTok, cost, runID)
	return err
}

func (s *SessionStore) FinishRun(runID string, terminalState RunState, errMsg string) error {
	if terminalState != RunStateSucceeded && terminalState != RunStateFailed && terminalState != RunStateCancelled {
		terminalState = RunStateFailed
	}
	seq, err := s.NextSeq("run_" + string(terminalState))
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		UPDATE runs
		SET state = ?, error_message = ?, settled_seq = ?, ended_at = ?
		WHERE id = ? AND settled_seq IS NULL`,
		string(terminalState), errMsg, seq, nowUTC(), runID,
	)
	if err != nil {
		return err
	}
	ds := s.DeriveState(true)
	if ds.LiveRuns == 0 && ds.OpenSteps == 0 {
		_ = s.SetLeaseDirty(false)
	}
	s.TouchUpdated()
	return nil
}

func (s *SessionStore) GetRun(runID string) (Run, error) {
	var r Run
	var st string
	var cseq, sseq sql.NullInt64
	err := s.db.QueryRow(`
		SELECT id, agent_id, config_snapshot_id, trigger_source, state, output_schema,
		       input_tokens, cached_tokens, output_tokens, cost_usd, error_message,
		       created_seq, cancel_requested_seq, settled_seq, started_at, ended_at
		FROM runs WHERE id = ?`, runID).Scan(
		&r.ID, &r.AgentID, &r.ConfigSnapshotID, &r.TriggerSource, &st, &r.OutputSchema,
		&r.InputTokens, &r.CachedTokens, &r.OutputTokens, &r.CostUSD, &r.ErrorMessage,
		&r.CreatedSeq, &cseq, &sseq, &r.StartedAt, &r.EndedAt,
	)
	r.State = RunState(st)
	if cseq.Valid {
		v := cseq.Int64
		r.CancelRequestedSeq = &v
	}
	if sseq.Valid {
		v := sseq.Int64
		r.SettledSeq = &v
	}
	return r, err
}

func (s *SessionStore) UsageTotals() SessionUsage {
	var u SessionUsage
	_ = s.db.QueryRow(`
		SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(cached_tokens), 0),
		       COALESCE(SUM(output_tokens), 0), COALESCE(SUM(cost_usd), 0)
		FROM runs`).Scan(&u.TotalRuns, &u.InputTokens, &u.CachedTokens, &u.OutputTokens, &u.TotalCostUSD)
	return u
}

func (s *SessionStore) SessionTotals() (runs int, cost float64) {
	u := s.UsageTotals()
	return u.TotalRuns, u.TotalCostUSD
}

func (s *SessionStore) LastRunFailed() bool {
	var st string
	err := s.db.QueryRow(`SELECT state FROM runs WHERE agent_id = 'root' ORDER BY rowid DESC LIMIT 1`).Scan(&st)
	return err == nil && st == string(RunStateFailed)
}

func (s *SessionStore) FailedRunErrors() map[string]string {
	out := make(map[string]string)
	rows, err := s.db.Query(`SELECT id, error_message FROM runs WHERE agent_id = 'root' AND state = 'failed' AND error_message <> ''`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, msg string
		if rows.Scan(&id, &msg) == nil && id != "" {
			out[id] = msg
		}
	}
	return out
}

// --- TIER 3: STEPS (pending -> started -> completing -> settled) ---

func (s *SessionStore) CreateStep(runID, agentID string, stepIdx int, kind StepKind, policy RepairPolicy, callID, toolName, detailJSON string) (int64, error) {
	if policy != RepairSafe {
		policy = RepairNever
	}
	if detailJSON == "" {
		detailJSON = "{}"
	}
	seq, err := s.NextSeq("step_pending")
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`
		INSERT INTO steps (run_id, agent_id, step_index, step_kind, state, repair_policy, call_id, tool_name, detail_json, created_seq, created_at)
		VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)`,
		runID, agentID, stepIdx, string(kind), string(policy), callID, toolName, detailJSON, seq, nowUTC(),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *SessionStore) TransitionStep(stepID int64, nextState StepState, inTok, cachedTok, outTok int, cost float64, errMsg string) error {
	if nextState == StepStateSettled {
		seq, err := s.NextSeq("step_settled")
		if err != nil {
			return err
		}
		_, err = s.db.Exec(`
			UPDATE steps
			SET state = 'settled',
			    input_tokens = CASE WHEN ? > 0 THEN ? ELSE input_tokens END,
			    cached_tokens = CASE WHEN ? > 0 THEN ? ELSE cached_tokens END,
			    output_tokens = CASE WHEN ? > 0 THEN ? ELSE output_tokens END,
			    cost_usd = CASE WHEN ? > 0 THEN ? ELSE cost_usd END,
			    error_message = ?,
			    settled_seq = ?,
			    settled_at = ?
			WHERE id = ? AND settled_seq IS NULL`,
			inTok, inTok, cachedTok, cachedTok, outTok, outTok, cost, cost, errMsg, seq, nowUTC(), stepID,
		)
		return err
	}
	if nextState == StepStateStarted {
		_ = s.SetLeaseDirty(true)
	}
	_, err := s.db.Exec(`
		UPDATE steps
		SET state = ?,
		    input_tokens = CASE WHEN ? > 0 THEN ? ELSE input_tokens END,
		    cached_tokens = CASE WHEN ? > 0 THEN ? ELSE cached_tokens END,
		    output_tokens = CASE WHEN ? > 0 THEN ? ELSE output_tokens END,
		    cost_usd = CASE WHEN ? > 0 THEN ? ELSE cost_usd END,
		    error_message = ?
		WHERE id = ? AND settled_seq IS NULL`,
		string(nextState), inTok, inTok, cachedTok, cachedTok, outTok, outTok, cost, cost, errMsg, stepID,
	)
	return err
}

// --- MESSAGES, COMPACTIONS & TOOL EXECUTIONS ---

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

func (s *SessionStore) ListActiveMessages(agentID string) ([]Message, error) {
	var summaryMsgID sql.NullInt64
	_ = s.db.QueryRow(`SELECT summary_message_id FROM compactions WHERE agent_id = ? ORDER BY id DESC LIMIT 1`, agentID).Scan(&summaryMsgID)

	var rows *sql.Rows
	var err error
	if summaryMsgID.Valid && summaryMsgID.Int64 > 0 {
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

	compRes, err := tx.Exec(`
		INSERT INTO compactions (agent_id, run_id, mode, up_to_message_id, summary_message_id, tokens_before, tokens_after, memory_flushed, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		agentID, runID, mode, upToID, sumMsgID, tokBefore, tokAfter, boolInt(memFlushed), nowUTC(),
	)
	if err != nil {
		return err
	}
	compID, _ := compRes.LastInsertId()

	for _, mid := range compactMsgIDs {
		if _, err := tx.Exec(`UPDATE messages SET compacted_by_id = ? WHERE id = ?`, compID, mid); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE messages SET compacted_by_id = ? WHERE agent_id = ? AND role = 'compaction_summary' AND id < ? AND compacted_by_id = 0`, compID, agentID, sumMsgID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SessionStore) RecordToolInFlight(callID, runID, agentID string, stepIdx int, toolName, argsJSON string) error {
	_, err := s.db.Exec(`
		INSERT INTO tool_executions (call_id, run_id, agent_id, step_index, tool_name, args_json, status, started_at)
		VALUES (?, ?, ?, ?, ?, ?, 'IN_FLIGHT', ?)`,
		callID, runID, agentID, stepIdx, toolName, argsJSON, nowUTC(),
	)
	return err
}

func (s *SessionStore) RecordToolDone(callID string, status ToolStatus, output, spillPath string, truncated bool, durationMs int64) error {
	_, err := s.db.Exec(`
		UPDATE tool_executions
		SET status = ?, output_text = ?, spill_path = ?, is_truncated = ?, duration_ms = ?, ended_at = ?
		WHERE call_id = ?`,
		string(status), output, spillPath, boolInt(truncated), durationMs, nowUTC(), callID,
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

// SettlePausedOrInterrupted repairs 'safe' open steps and fences 'never' side-effecting steps
// with INTERRUPTED_BY_RESTART synthetic FunctionResponses (invoked on explicit Resume or Stop/Settle).
// When queueContinuation is true (Resume), it re-queues a continuation request so the agent immediately resumes!
func (s *SessionStore) SettlePausedOrInterrupted(queueContinuation bool) (int, error) {
	// 1. Collect all open steps first (respecting MaxOpenConns(1)!)
	srows, err := s.db.Query(`SELECT id, run_id, agent_id, step_index, step_kind, repair_policy, call_id, tool_name FROM steps WHERE state <> 'settled' ORDER BY id ASC`)
	if err != nil {
		return 0, err
	}
	type openStepRow struct {
		id     int64
		runID  string
		agent  string
		idx    int
		kind   StepKind
		policy RepairPolicy
		callID string
		tool   string
	}
	var openSteps []openStepRow
	for srows.Next() {
		var r openStepRow
		var k, p string
		if err := srows.Scan(&r.id, &r.runID, &r.agent, &r.idx, &k, &p, &r.callID, &r.tool); err == nil {
			r.kind = StepKind(k)
			r.policy = RepairPolicy(p)
			openSteps = append(openSteps, r)
		}
	}
	_ = srows.Close()

	// 2. Collect all live runs
	rrows, err := s.db.Query(`SELECT id, agent_id FROM runs WHERE state IN ('active', 'settling')`)
	if err != nil {
		return 0, err
	}
	type liveRunRow struct {
		id    string
		agent string
	}
	var liveRuns []liveRunRow
	for rrows.Next() {
		var lr liveRunRow
		if err := rrows.Scan(&lr.id, &lr.agent); err == nil {
			liveRuns = append(liveRuns, lr)
		}
	}
	_ = rrows.Close()

	if len(openSteps) == 0 && len(liveRuns) == 0 {
		_ = s.SetLeaseDirty(false)
		return 0, nil
	}

	now := nowUTC()
	for _, stp := range openSteps {
		errNote := "repaired after restart (repair_policy=safe)"
		if stp.policy == RepairNever {
			errNote = "fenced after restart (repair_policy=never: side-effecting step NOT replayed)"
		}
		_ = s.TransitionStep(stp.id, StepStateSettled, 0, 0, 0, 0, errNote)
	}

	for _, lr := range liveRuns {
		trows, err := s.db.Query(`SELECT call_id, step_index, tool_name FROM tool_executions WHERE run_id = ? AND status = 'IN_FLIGHT' ORDER BY rowid ASC`, lr.id)
		var inFlight []struct {
			id   string
			idx  int
			name string
		}
		if err == nil {
			for trows.Next() {
				var item struct {
					id   string
					idx  int
					name string
				}
				if trows.Scan(&item.id, &item.idx, &item.name) == nil {
					inFlight = append(inFlight, item)
				}
			}
			_ = trows.Close()
		}

		var respParts []MessagePart
		stepIdx := 0
		for _, c := range inFlight {
			stepIdx = c.idx
			msg := "[PASSIVE_CRASH_RECOVERY] YOKE paused/restarted while '" + c.name + "' (repair_policy=never) was IN_FLIGHT. Side-effecting call was NOT re-executed; inspect workspace state before retrying."
			_, _ = s.db.Exec(`UPDATE tool_executions SET status = 'INTERRUPTED_BY_RESTART', output_text = ?, ended_at = ? WHERE call_id = ?`, msg, now, c.id)
			respParts = append(respParts, MessagePart{
				FunctionResponse: &FunctionResponse{
					ID:       c.id,
					Name:     c.name,
					Response: map[string]any{"error": msg, "status": "INTERRUPTED_BY_RESTART"},
				},
			})
		}

		msgs, _ := s.ListRecentMessages(lr.agent, 1)
		if len(msgs) == 1 && msgs[0].Role == "model" {
			covered := make(map[string]bool)
			for _, rp := range respParts {
				if rp.FunctionResponse != nil {
					covered[rp.FunctionResponse.ID] = true
				}
			}
			for _, p := range msgs[0].Parts {
				if p.FunctionCall != nil && !covered[p.FunctionCall.ID] {
					msg := "[PASSIVE_CRASH_RECOVERY] YOKE restarted before '" + p.FunctionCall.Name + "' dispatched. Not executed."
					respParts = append(respParts, MessagePart{
						FunctionResponse: &FunctionResponse{
							ID:       p.FunctionCall.ID,
							Name:     p.FunctionCall.Name,
							Response: map[string]any{"error": msg, "status": "INTERRUPTED_BY_RESTART"},
						},
					})
				}
			}
		}

		if len(respParts) > 0 {
			tg := s.CurrentTurnGroupID(lr.agent)
			_, _ = s.AppendMessage(lr.agent, lr.id, stepIdx, tg, "user", respParts)
		}

		_ = s.MarkRunSettling(lr.id, true)
		_ = s.FinishRun(lr.id, RunStateCancelled, "settled interrupted run after restart")
		_ = s.SettleRunSubmissions(lr.id, SubStateCancelled, "interrupted by restart")
		_ = s.UpdateAgentStatus(lr.agent, "idle", "")
	}

	_ = s.SetLeaseDirty(false)
	if queueContinuation {
		_, _ = s.EnqueueTypedSubmission("root", SubKindRequest, DeliveryFollowUp, "resume",
			"Resume the interrupted turn carefully. Note any [PASSIVE_CRASH_RECOVERY] tool messages above and verify workspace state before re-running side-effecting commands.", nil)
	}
	return len(liveRuns), nil
}

// RecoverInterruptedRuns settles interrupted runs passively without queuing auto-continuation (for CLI/ACP).
func (s *SessionStore) RecoverInterruptedRuns() (int, error) {
	return s.SettlePausedOrInterrupted(false)
}

// ActiveToolSteps returns all root & subagent tool executions started during any currently active run,
// plus the start timestamp of the active root run so mid-turn UI loads have full context.
func (s *SessionStore) ActiveToolSteps() ([]ActiveToolStep, string) {
	var runStartedAt string
	_ = s.db.QueryRow(`SELECT COALESCE(MIN(started_at), '') FROM runs WHERE state IN ('active', 'settling')`).Scan(&runStartedAt)
	if runStartedAt == "" {
		return nil, ""
	}
	rows, err := s.db.Query(`
		SELECT t.call_id, t.agent_id, a.role, t.tool_name, t.args_json, t.status, t.output_text, t.duration_ms, t.started_at
		FROM tool_executions t
		JOIN agents a ON a.id = t.agent_id
		WHERE t.started_at >= ?
		ORDER BY t.rowid ASC`, runStartedAt)
	if err != nil {
		return nil, runStartedAt
	}
	defer rows.Close()
	var out []ActiveToolStep
	for rows.Next() {
		var st ActiveToolStep
		if rows.Scan(&st.CallID, &st.AgentID, &st.AgentRole, &st.ToolName, &st.ArgsJSON, &st.Status, &st.OutputText, &st.DurationMs, &st.StartedAt) == nil {
			if len(st.OutputText) > 4096 {
				st.OutputText = st.OutputText[:4096] + "\n...[truncated]..."
			}
			out = append(out, st)
		}
	}
	return out, runStartedAt
}

type TrajectoryLayer string

const (
	LayerLifecycle  TrajectoryLayer = "lifecycle"
	LayerTrajectory TrajectoryLayer = "trajectory"
	LayerHarness    TrajectoryLayer = "harness"

	TrajectorySchemaVersion = "c6/v1"
)

type TrajectoryEvent struct {
	Seq           int64           `json:"seq"`
	EventID       string          `json:"event_id"`
	SchemaVersion string          `json:"schema_version"`
	Timestamp     string          `json:"timestamp"`
	Layer         TrajectoryLayer `json:"layer"`
	Type          string          `json:"type"`
	AgentID       string          `json:"agent_id"`
	TaskID        string          `json:"task_id,omitempty"`
	SessionID     string          `json:"session_id"`
	TurnSeq       int             `json:"turn_seq"`
	Harness       string          `json:"harness"`
	NativeRef     string          `json:"native_ref,omitempty"`
	Trusted       bool            `json:"trusted"`
	PayloadJSON   string          `json:"payload_json"`
}

func (s *SessionStore) AppendTrajectoryEvent(ev TrajectoryEvent) (int64, error) {
	if ev.EventID == "" {
		ev.EventID = "evt_" + uuid.NewString()
	}
	if ev.SchemaVersion == "" {
		ev.SchemaVersion = TrajectorySchemaVersion
	}
	if ev.Timestamp == "" {
		ev.Timestamp = nowUTC()
	}
	if ev.Harness == "" {
		ev.Harness = "yoke"
	}
	if ev.PayloadJSON == "" {
		ev.PayloadJSON = "{}"
	}
	trusted := ev.Trusted
	if ev.Layer != LayerHarness {
		trusted = true
	}
	res, err := s.db.Exec(`
		INSERT INTO trajectory_events (
			event_id, schema_version, timestamp, layer, type, agent_id, task_id,
			session_id, turn_seq, harness, native_ref, trusted, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.EventID, ev.SchemaVersion, ev.Timestamp, string(ev.Layer), ev.Type,
		ev.AgentID, ev.TaskID, ev.SessionID, ev.TurnSeq, ev.Harness, ev.NativeRef,
		boolInt(trusted), ev.PayloadJSON,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *SessionStore) ListTrajectoryEvents(layer string, afterSeq int64, limit int) ([]TrajectoryEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	var rows *sql.Rows
	var err error
	if layer != "" {
		rows, err = s.db.Query(`
			SELECT seq, event_id, schema_version, timestamp, layer, type, agent_id, task_id,
			       session_id, turn_seq, harness, native_ref, trusted, payload_json
			FROM trajectory_events
			WHERE layer = ? AND seq > ?
			ORDER BY seq ASC LIMIT ?`, layer, afterSeq, limit)
	} else {
		rows, err = s.db.Query(`
			SELECT seq, event_id, schema_version, timestamp, layer, type, agent_id, task_id,
			       session_id, turn_seq, harness, native_ref, trusted, payload_json
			FROM trajectory_events
			WHERE seq > ?
			ORDER BY seq ASC LIMIT ?`, afterSeq, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []TrajectoryEvent{}
	for rows.Next() {
		var ev TrajectoryEvent
		var layerStr string
		var trustedInt int
		if err := rows.Scan(
			&ev.Seq, &ev.EventID, &ev.SchemaVersion, &ev.Timestamp, &layerStr, &ev.Type,
			&ev.AgentID, &ev.TaskID, &ev.SessionID, &ev.TurnSeq, &ev.Harness, &ev.NativeRef,
			&trustedInt, &ev.PayloadJSON,
		); err != nil {
			return nil, err
		}
		ev.Layer = TrajectoryLayer(layerStr)
		ev.Trusted = trustedInt != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}

// ListRecentTrajectoryEvents returns the latest limit trajectory events (ordered by seq ASC)
// directly via ORDER BY seq DESC LIMIT ?, avoiding full-table scan truncation after 500 rows.
func (s *SessionStore) ListRecentTrajectoryEvents(layer string, limit int) ([]TrajectoryEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	var rows *sql.Rows
	var err error
	if layer != "" {
		rows, err = s.db.Query(`
			SELECT seq, event_id, schema_version, timestamp, layer, type, agent_id, task_id,
			       session_id, turn_seq, harness, native_ref, trusted, payload_json
			FROM trajectory_events
			WHERE layer = ?
			ORDER BY seq DESC LIMIT ?`, layer, limit)
	} else {
		rows, err = s.db.Query(`
			SELECT seq, event_id, schema_version, timestamp, layer, type, agent_id, task_id,
			       session_id, turn_seq, harness, native_ref, trusted, payload_json
			FROM trajectory_events
			ORDER BY seq DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []TrajectoryEvent{}
	for rows.Next() {
		var ev TrajectoryEvent
		var layerStr string
		var trustedInt int
		if err := rows.Scan(
			&ev.Seq, &ev.EventID, &ev.SchemaVersion, &ev.Timestamp, &layerStr, &ev.Type,
			&ev.AgentID, &ev.TaskID, &ev.SessionID, &ev.TurnSeq, &ev.Harness, &ev.NativeRef,
			&trustedInt, &ev.PayloadJSON,
		); err != nil {
			return nil, err
		}
		ev.Layer = TrajectoryLayer(layerStr)
		ev.Trusted = trustedInt != 0
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}
