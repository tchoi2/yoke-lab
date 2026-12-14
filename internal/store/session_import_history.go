package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// BlobRecord represents one content-addressed blob row in session.db.
type BlobRecord struct {
	SHA256    string
	MimeType  string
	Bytes     []byte
	CreatedAt string
}

// CompactionRecord represents one compaction row in session.db.
type CompactionRecord struct {
	ID               int64
	AgentID          string
	RunID            string
	Mode             string
	UpToMessageID    int64
	SummaryMessageID int64
	TokensBefore     int
	TokensAfter      int
	MemoryFlushed    bool
	CreatedAt        string
}

// ImportedHistory holds validated, scrubbed session history ready to insert
// into a freshly created SessionStore via ImportHistory.
type ImportedHistory struct {
	SessionID        string
	Config           *SessionConfig
	Blobs            []BlobRecord
	Agents           []SessionAgent
	ConfigSnapshots  []ConfigSnapshot
	Runs             []Run
	Steps            []Step
	Submissions      []Submission
	Messages         []Message
	Compactions      []CompactionRecord
	ToolExecutions   []ToolExecution
	TrajectoryEvents []TrajectoryEvent
}

// SessionBundleSchemaDDL returns the exact current session.db table and index DDL
// (excluding triggers) used to build a fresh, clean exported session.db inside a bundle.
// Imported bundles are validated strictly against this allow-listed schema with NO triggers,
// views, or virtual tables permitted.
func SessionBundleSchemaDDL() string {
	return `
CREATE TABLE events_seq (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE session_meta (
    id                TEXT PRIMARY KEY,
    title             TEXT NOT NULL DEFAULT '',
    kind              TEXT NOT NULL DEFAULT 'standard' CHECK (kind IN ('standard', 'worker', 'heartbeat', 'bot')),
    parent_session_id TEXT NOT NULL DEFAULT '',
    template          TEXT NOT NULL DEFAULT '',
    cwd               TEXT NOT NULL,
    worktree_path     TEXT NOT NULL DEFAULT '',
    worktree_branch   TEXT NOT NULL DEFAULT '',
    owner_principal   TEXT NOT NULL DEFAULT '',
    origin            TEXT NOT NULL DEFAULT 'native',
    pinned            INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    unread            INTEGER NOT NULL DEFAULT 0 CHECK (unread IN (0, 1)),
    archived          INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE session_config (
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
    updated_at           TEXT NOT NULL
);

CREATE TABLE session_lease (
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

CREATE TABLE blobs (
    sha256     TEXT PRIMARY KEY,
    mime_type  TEXT NOT NULL,
    bytes      BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE agents (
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

CREATE TABLE config_snapshots (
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

CREATE TABLE submissions (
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
CREATE INDEX sub_queued ON submissions(agent_id, id) WHERE state IN ('queued', 'running');
CREATE UNIQUE INDEX idx_submissions_inbox_item_id ON submissions(inbox_item_id) WHERE inbox_item_id > 0;

CREATE TABLE runs (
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
CREATE UNIQUE INDEX runs_live ON runs(agent_id) WHERE state IN ('active', 'settling');

CREATE TABLE steps (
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
CREATE INDEX steps_open ON steps(run_id, id) WHERE state <> 'settled';

CREATE TABLE messages (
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
CREATE INDEX idx_messages_agent_id ON messages(agent_id, id);

CREATE TABLE tool_executions (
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
CREATE INDEX idx_tools_run ON tool_executions(run_id, step_index);

CREATE TABLE compactions (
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

CREATE TABLE trajectory_events (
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
CREATE INDEX idx_trajectory_layer_seq ON trajectory_events(layer, seq);
CREATE INDEX idx_trajectory_type_seq ON trajectory_events(type, seq);
`
}

// SanitizeImportedSessionConfig builds a safe SessionConfig for an imported session:
// it keeps ONLY model and allowlisted effort, resets all path fields (memory_file,
// compact_prompt_path) and prompt/compaction modes to importer defaults, and clamps
// max_* / timeout / compaction fields to safe importer bounds.
func SanitizeImportedSessionConfig(raw SessionConfig) SessionConfig {
	model := strings.TrimSpace(raw.Model)
	if len(model) > 128 || strings.ContainsAny(model, "\x00\r\n") {
		model = ""
	}
	def := DefaultSessionConfig(model)
	switch strings.ToLower(strings.TrimSpace(raw.Effort)) {
	case "low", "medium", "high", "xhigh", "max":
		def.Effort = strings.ToLower(strings.TrimSpace(raw.Effort))
	}
	clamp := func(v, lo, hi, fallback int) int {
		if v < lo {
			return fallback
		}
		if v > hi {
			return hi
		}
		return v
	}
	def.CompactTokens = clamp(raw.CompactTokens, 4096, def.CompactTokens, def.CompactTokens)
	def.CompactPercent = clamp(raw.CompactPercent, 10, 100, def.CompactPercent)
	def.MaxToolRounds = clamp(raw.MaxToolRounds, 1, def.MaxToolRounds, def.MaxToolRounds)
	def.ProviderTimeoutSec = clamp(raw.ProviderTimeoutSec, 5, def.ProviderTimeoutSec, def.ProviderTimeoutSec)
	def.MaxOutputTokens = clamp(raw.MaxOutputTokens, 256, def.MaxOutputTokens, def.MaxOutputTokens)
	def.MaxDepth = clamp(raw.MaxDepth, 0, def.MaxDepth, def.MaxDepth)
	def.MaxAgents = clamp(raw.MaxAgents, 1, def.MaxAgents, def.MaxAgents)
	def.MaxLeafTools = clamp(raw.MaxLeafTools, 1, def.MaxLeafTools, def.MaxLeafTools)
	// Path fields and prompt reload mode ALWAYS remain at importer defaults.
	def.MemoryFile = DefaultSessionConfig("").MemoryFile
	def.CompactPromptPath = DefaultSessionConfig("").CompactPromptPath
	def.ReloadPrompt = true
	def.CompactMode = "harness"
	return def
}

// ImportHistory inserts validated history into a freshly created SessionStore inside a single
// transaction using append-only inserts (never bypassing append-only triggers). All local integer
// IDs (messages, compactions, steps, submissions, trajectory_events) and events_seq values are
// remapped in order using the importer's own sequence.
func (s *SessionStore) ImportHistory(h ImportedHistory) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("import history: nil session store")
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("import history begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	metaSessionID := strings.TrimSpace(h.SessionID)
	if metaSessionID == "" {
		_ = tx.QueryRow(`SELECT id FROM session_meta LIMIT 1`).Scan(&metaSessionID)
	}
	var currentCwd string
	_ = tx.QueryRow(`SELECT cwd FROM session_meta LIMIT 1`).Scan(&currentCwd)

	// 1. Optional session_config merge (strictly sanitized: only model & effort kept, path fields reset to importer defaults, max_* clamped).
	if h.Config != nil {
		c := SanitizeImportedSessionConfig(*h.Config)
		c.UpdatedAt = nowUTC()
		if _, err := tx.Exec(`
			INSERT INTO session_config (
				singleton_id, model, effort, compact_mode, compact_tokens, compact_percent,
				reload_prompt, memory_file, compact_prompt_path, max_tool_rounds,
				provider_timeout_sec, max_output_tokens, max_depth, max_agents, max_leaf_tools, updated_at
			) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
				updated_at = excluded.updated_at`,
			c.Model, c.Effort, c.CompactMode, c.CompactTokens, c.CompactPercent,
			boolInt(c.ReloadPrompt), c.MemoryFile, c.CompactPromptPath, c.MaxToolRounds,
			c.ProviderTimeoutSec, c.MaxOutputTokens, c.MaxDepth, c.MaxAgents, c.MaxLeafTools, c.UpdatedAt,
		); err != nil {
			return fmt.Errorf("import session_config: %w", err)
		}
	}

	// 2. Blobs (verify sha256 matches content bytes).
	for _, b := range h.Blobs {
		sum := sha256.Sum256(b.Bytes)
		actual := hex.EncodeToString(sum[:])
		if strings.ToLower(strings.TrimSpace(b.SHA256)) != actual {
			return fmt.Errorf("import blob: sha256 mismatch (claimed %q, actual %q)", b.SHA256, actual)
		}
		createdAt := b.CreatedAt
		if createdAt == "" {
			createdAt = nowUTC()
		}
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO blobs (sha256, mime_type, bytes, created_at)
			VALUES (?, ?, ?, ?)`,
			actual, b.MimeType, b.Bytes, createdAt,
		); err != nil {
			return fmt.Errorf("import blob %s: %w", actual, err)
		}
	}

	// 3. Agents (root already exists; insert sub-agents in order).
	for _, agt := range h.Agents {
		if strings.TrimSpace(agt.ID) == "" {
			continue
		}
		var parent any
		if strings.TrimSpace(agt.ParentAgentID) != "" {
			parent = strings.TrimSpace(agt.ParentAgentID)
		}
		status := strings.TrimSpace(agt.Status)
		if status == "" || status == "running" || status == "active" {
			status = "idle"
		}
		createdAt := agt.CreatedAt
		if createdAt == "" {
			createdAt = nowUTC()
		}
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO agents (id, parent_agent_id, depth, role, task_prompt, status, final_result, created_at, completed_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			agt.ID, parent, agt.Depth, agt.Role, agt.TaskPrompt, status, agt.FinalResult, createdAt, agt.CompletedAt,
		); err != nil {
			return fmt.Errorf("import agent %q: %w", agt.ID, err)
		}
	}

	// 4. Config snapshots (stamp importer's workspace cwd and clear any exporter memory_file_path).
	for _, snap := range h.ConfigSnapshots {
		cwd := currentCwd
		if cwd == "" {
			cwd = snap.Cwd
		}
		createdAt := snap.CreatedAt
		if createdAt == "" {
			createdAt = nowUTC()
		}
		if _, err := tx.Exec(`
			INSERT INTO config_snapshots (
				id, model, effort, cwd, system_prompt_sha256, memory_file_path, memory_sha256,
				reload_prompt, compact_mode, compact_percent, compact_tokens,
				max_tool_rounds, max_depth, max_agents, max_leaf_tools, created_at
			) VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			snap.ID, snap.Model, snap.Effort, cwd, snap.SystemPromptSHA256, snap.MemorySHA256,
			boolInt(snap.ReloadPrompt), snap.CompactMode, snap.CompactPercent, snap.CompactTokens,
			snap.MaxToolRounds, snap.MaxDepth, snap.MaxAgents, snap.MaxLeafTools, createdAt,
		); err != nil {
			return fmt.Errorf("import config_snapshot %q: %w", snap.ID, err)
		}
	}

	// 5. Runs (settled only; remap created_seq, cancel_requested_seq, settled_seq from importer's events_seq).
	for _, r := range h.Runs {
		if r.State != RunStateSucceeded && r.State != RunStateFailed && r.State != RunStateCancelled {
			return fmt.Errorf("import run %q: unsettled run state %q is forbidden", r.ID, r.State)
		}
		createdSeq, err := nextSeqTx(tx, "import_run_created")
		if err != nil {
			return fmt.Errorf("import run %q created_seq: %w", r.ID, err)
		}
		var cancelSeq any
		if r.CancelRequestedSeq != nil {
			cseq, err := nextSeqTx(tx, "import_run_cancel_req")
			if err != nil {
				return fmt.Errorf("import run %q cancel_seq: %w", r.ID, err)
			}
			cancelSeq = cseq
		}
		settledSeq, err := nextSeqTx(tx, "import_run_"+string(r.State))
		if err != nil {
			return fmt.Errorf("import run %q settled_seq: %w", r.ID, err)
		}
		startedAt := r.StartedAt
		if startedAt == "" {
			startedAt = nowUTC()
		}
		if _, err := tx.Exec(`
			INSERT INTO runs (
				id, agent_id, config_snapshot_id, trigger_source, state, output_schema,
				input_tokens, cached_tokens, output_tokens, cost_usd, error_message,
				created_seq, cancel_requested_seq, settled_seq, started_at, ended_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.AgentID, r.ConfigSnapshotID, r.TriggerSource, string(r.State), r.OutputSchema,
			r.InputTokens, r.CachedTokens, r.OutputTokens, r.CostUSD, r.ErrorMessage,
			createdSeq, cancelSeq, settledSeq, startedAt, r.EndedAt,
		); err != nil {
			return fmt.Errorf("import run %q: %w", r.ID, err)
		}
	}

	// 6. Steps (settled only; remap integer ID and created_seq/settled_seq).
	for _, stp := range h.Steps {
		if stp.State != StepStateSettled {
			return fmt.Errorf("import step (run=%q idx=%d): unsettled step state %q is forbidden", stp.RunID, stp.StepIndex, stp.State)
		}
		createdSeq, err := nextSeqTx(tx, "import_step_created")
		if err != nil {
			return fmt.Errorf("import step created_seq: %w", err)
		}
		settledSeq, err := nextSeqTx(tx, "import_step_settled")
		if err != nil {
			return fmt.Errorf("import step settled_seq: %w", err)
		}
		detailJSON := stp.DetailJSON
		if strings.TrimSpace(detailJSON) == "" {
			detailJSON = "{}"
		}
		createdAt := stp.CreatedAt
		if createdAt == "" {
			createdAt = nowUTC()
		}
		if _, err := tx.Exec(`
			INSERT INTO steps (
				run_id, agent_id, step_index, step_kind, state, repair_policy,
				call_id, tool_name, detail_json, input_tokens, cached_tokens, output_tokens,
				cost_usd, error_message, created_seq, settled_seq, created_at, settled_at
			) VALUES (?, ?, ?, ?, 'settled', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			stp.RunID, stp.AgentID, stp.StepIndex, string(stp.StepKind), string(stp.RepairPolicy),
			stp.CallID, stp.ToolName, detailJSON, stp.InputTokens, stp.CachedTokens, stp.OutputTokens,
			stp.CostUSD, stp.ErrorMessage, createdSeq, settledSeq, createdAt, stp.SettledAt,
		); err != nil {
			return fmt.Errorf("import step (run=%q idx=%d): %w", stp.RunID, stp.StepIndex, err)
		}
	}

	// 7. Settled submissions (optional historical consumed submissions; unrun submissions are never imported).
	for _, sub := range h.Submissions {
		switch sub.State {
		case SubStateAnswered, SubStateFailed, SubStateCancelled, SubStateWithdrawn, SubStateDelivered, SubStateStaled:
		default:
			return fmt.Errorf("import submission: unsettled state %q is forbidden", sub.State)
		}
		createdSeq, err := nextSeqTx(tx, "import_sub_created")
		if err != nil {
			return fmt.Errorf("import submission created_seq: %w", err)
		}
		settledSeq, err := nextSeqTx(tx, "import_sub_"+string(sub.State))
		if err != nil {
			return fmt.Errorf("import submission settled_seq: %w", err)
		}
		attBytes, err := json.Marshal(sub.Attachments)
		if err != nil || string(attBytes) == "null" {
			attBytes = []byte("[]")
		}
		createdAt := sub.CreatedAt
		if createdAt == "" {
			createdAt = nowUTC()
		}
		if _, err := tx.Exec(`
			INSERT INTO submissions (
				agent_id, kind, delivery_mode, state, source, content, attachments,
				consumed_run, response_summary, inbox_item_id, created_seq, settled_seq, created_at, settled_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
			sub.AgentID, string(sub.Kind), string(sub.DeliveryMode), string(sub.State),
			sub.Source, sub.Content, string(attBytes), sub.ConsumedRun, sub.ResponseSummary,
			createdSeq, settledSeq, createdAt, sub.SettledAt,
		); err != nil {
			return fmt.Errorf("import submission: %w", err)
		}
	}

	// 8. Messages (remap integer IDs in order; defer compacted_by_id until compactions get new IDs).
	msgIDMap := make(map[int64]int64, len(h.Messages))
	type pendingCompacted struct {
		newMsgID  int64
		oldCompID int64
	}
	var compactedUpdates []pendingCompacted

	for _, m := range h.Messages {
		partsBytes, err := json.Marshal(m.Parts)
		if err != nil {
			return fmt.Errorf("import message %d marshal parts: %w", m.ID, err)
		}
		createdAt := m.CreatedAt
		if createdAt == "" {
			createdAt = nowUTC()
		}
		res, err := tx.Exec(`
			INSERT INTO messages (agent_id, run_id, step_index, turn_group_id, role, parts_json, compacted_by_id, created_at)
			VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
			m.AgentID, m.RunID, m.StepIndex, m.TurnGroupID, m.Role, string(partsBytes), createdAt,
		)
		if err != nil {
			return fmt.Errorf("import message %d: %w", m.ID, err)
		}
		newID, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("import message %d last insert id: %w", m.ID, err)
		}
		msgIDMap[m.ID] = newID
		if m.CompactedByID > 0 {
			compactedUpdates = append(compactedUpdates, pendingCompacted{newMsgID: newID, oldCompID: m.CompactedByID})
		}
	}

	// 9. Compactions (remap integer ID and up_to_message_id / summary_message_id).
	compIDMap := make(map[int64]int64, len(h.Compactions))
	for _, c := range h.Compactions {
		newUpTo, ok1 := msgIDMap[c.UpToMessageID]
		newSummary, ok2 := msgIDMap[c.SummaryMessageID]
		if !ok1 || !ok2 {
			return fmt.Errorf("import compaction %d: references missing message (up_to=%d summary=%d)", c.ID, c.UpToMessageID, c.SummaryMessageID)
		}
		createdAt := c.CreatedAt
		if createdAt == "" {
			createdAt = nowUTC()
		}
		res, err := tx.Exec(`
			INSERT INTO compactions (
				agent_id, run_id, mode, up_to_message_id, summary_message_id,
				tokens_before, tokens_after, memory_flushed, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.AgentID, c.RunID, c.Mode, newUpTo, newSummary,
			c.TokensBefore, c.TokensAfter, boolInt(c.MemoryFlushed), createdAt,
		)
		if err != nil {
			return fmt.Errorf("import compaction %d: %w", c.ID, err)
		}
		newCompID, err := res.LastInsertId()
		if err != nil {
			return fmt.Errorf("import compaction %d last insert id: %w", c.ID, err)
		}
		compIDMap[c.ID] = newCompID
	}
	for _, upd := range compactedUpdates {
		if newCompID, ok := compIDMap[upd.oldCompID]; ok {
			if _, err := tx.Exec(`UPDATE messages SET compacted_by_id = ? WHERE id = ?`, newCompID, upd.newMsgID); err != nil {
				return fmt.Errorf("import message %d compacted_by_id: %w", upd.newMsgID, err)
			}
		}
	}

	// 10. Tool executions (spill_path is always empty on import).
	for _, te := range h.ToolExecutions {
		startedAt := te.StartedAt
		if startedAt == "" {
			startedAt = nowUTC()
		}
		if _, err := tx.Exec(`
			INSERT INTO tool_executions (
				call_id, run_id, agent_id, step_index, tool_name, args_json, status,
				output_text, spill_path, is_truncated, duration_ms, started_at, ended_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?)`,
			te.CallID, te.RunID, te.AgentID, te.StepIndex, te.ToolName, te.ArgsJSON, string(te.Status),
			te.OutputText, boolInt(te.IsTruncated), te.DurationMs, startedAt, te.EndedAt,
		); err != nil {
			return fmt.Errorf("import tool_execution %q: %w", te.CallID, err)
		}
	}

	// 11. Trajectory events (remap seq via AUTOINCREMENT, stamp new session_id, guarantee unique event_id).
	seenEventIDs := make(map[string]bool, len(h.TrajectoryEvents))
	for _, ev := range h.TrajectoryEvents {
		evID := strings.TrimSpace(ev.EventID)
		if evID == "" || seenEventIDs[evID] {
			evID = "evt_" + uuid.NewString()
		}
		seenEventIDs[evID] = true
		schemaVer := ev.SchemaVersion
		if schemaVer == "" {
			schemaVer = TrajectorySchemaVersion
		}
		ts := ev.Timestamp
		if ts == "" {
			ts = nowUTC()
		}
		harness := ev.Harness
		if harness == "" {
			harness = "yoke"
		}
		payload := ev.PayloadJSON
		if strings.TrimSpace(payload) == "" {
			payload = "{}"
		}
		sid := metaSessionID
		if sid == "" {
			sid = ev.SessionID
		}
		// Imported events originate from an external bundle and MUST NOT be marked trusted Zone 1 events.
		trusted := false
		if _, err := tx.Exec(`
			INSERT INTO trajectory_events (
				event_id, schema_version, timestamp, layer, type, agent_id, task_id,
				session_id, turn_seq, harness, native_ref, trusted, payload_json
			) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?)`,
			evID, schemaVer, ts, string(ev.Layer), ev.Type, ev.AgentID,
			sid, ev.TurnSeq, harness, ev.NativeRef, boolInt(trusted), payload,
		); err != nil {
			return fmt.Errorf("import trajectory_event %q: %w", evID, err)
		}
	}

	if _, err := tx.Exec(`UPDATE session_meta SET updated_at = ?`, nowUTC()); err != nil {
		return fmt.Errorf("import touch session_meta: %w", err)
	}

	return tx.Commit()
}
