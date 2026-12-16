package store

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/authz"
)

const registrySchemaSQL = `
CREATE TABLE IF NOT EXISTS agents (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL DEFAULT '',
    kind              TEXT NOT NULL DEFAULT 'standard',
    spec_ref          TEXT NOT NULL DEFAULT '',
    charter           TEXT NOT NULL DEFAULT '',
    founding_task_id  TEXT NOT NULL DEFAULT '',
    active_session_id TEXT NOT NULL DEFAULT '',
    harness           TEXT NOT NULL DEFAULT 'yoke',
    origin            TEXT NOT NULL DEFAULT 'managed',
    state             TEXT NOT NULL DEFAULT 'idle',
    blocked           INTEGER NOT NULL DEFAULT 0,
    budget_usd        REAL NOT NULL DEFAULT 0.0,
    total_cost_usd    REAL NOT NULL DEFAULT 0.0,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    retired_at        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agents_state ON agents(state, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_agents_name ON agents(name);

CREATE TABLE IF NOT EXISTS processes (
    id                TEXT PRIMARY KEY,
    agent_id          TEXT NOT NULL REFERENCES agents(id),
    session_id        TEXT DEFAULT NULL,
    harness           TEXT NOT NULL,
    native_session_id TEXT NOT NULL DEFAULT '',
    host              TEXT NOT NULL DEFAULT '',
    pid               INTEGER NOT NULL DEFAULT 0,
    tmux_target       TEXT NOT NULL DEFAULT '',
    started_at        TEXT NOT NULL,
    last_seen_at      TEXT NOT NULL,
    ended_at          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_processes_agent ON processes(agent_id, ended_at);
CREATE INDEX IF NOT EXISTS idx_processes_harness_native ON processes(harness, native_session_id);

CREATE TABLE IF NOT EXISTS external_links (
    id          TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL DEFAULT '',
    task_id     TEXT NOT NULL DEFAULT '',
    provider    TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    external_id TEXT NOT NULL,
    url         TEXT NOT NULL DEFAULT '',
    relation    TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    CHECK (agent_id <> '' OR task_id <> '')
);
CREATE INDEX IF NOT EXISTS idx_external_links_agent ON external_links(agent_id);
CREATE INDEX IF NOT EXISTS idx_external_links_task ON external_links(task_id);
CREATE INDEX IF NOT EXISTS idx_external_links_lookup ON external_links(provider, entity_type, external_id);
CREATE INDEX IF NOT EXISTS idx_external_links_ext_id ON external_links(external_id);

CREATE TABLE IF NOT EXISTS tasks (
    id               TEXT PRIMARY KEY,
    agent_id         TEXT NOT NULL REFERENCES agents(id),
    session_id       TEXT NOT NULL DEFAULT '',
    requester_id     TEXT NOT NULL DEFAULT '',
    external_link_id TEXT DEFAULT NULL REFERENCES external_links(id) ON DELETE SET NULL,
    idempotency_key  TEXT NOT NULL DEFAULT '',
    prompt           TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT 'queued',
    outcome          TEXT NOT NULL DEFAULT '',
    report           TEXT NOT NULL DEFAULT '',
    snapshot_id      TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    completed_at     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_tasks_agent_created ON tasks(agent_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status, updated_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_idempotency ON tasks(agent_id, idempotency_key) WHERE idempotency_key <> '';

CREATE TABLE IF NOT EXISTS agent_edges (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    from_agent_id TEXT NOT NULL REFERENCES agents(id),
    to_agent_id   TEXT NOT NULL REFERENCES agents(id),
    edge_type     TEXT NOT NULL CHECK (edge_type IN (
        'reports_to','spawned_by','forked_from','handed_off_to','feeds_into','depends_on','converged_into'
    )),
    valid_from    TEXT NOT NULL,
    valid_to      TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_agent_edges_from ON agent_edges(from_agent_id, edge_type, valid_to);
CREATE INDEX IF NOT EXISTS idx_agent_edges_to ON agent_edges(to_agent_id, edge_type, valid_to);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_edges_single_current_parent
    ON agent_edges(from_agent_id)
    WHERE edge_type = 'reports_to' AND valid_to = '';

CREATE TABLE IF NOT EXISTS tags (
    name       TEXT PRIMARY KEY,
    context_md TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_tags (
    agent_id   TEXT NOT NULL REFERENCES agents(id),
    tag_name   TEXT NOT NULL REFERENCES tags(name),
    created_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, tag_name)
);
CREATE INDEX IF NOT EXISTS idx_agent_tags_tag ON agent_tags(tag_name, agent_id);

CREATE TABLE IF NOT EXISTS inbox (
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
    created_at      TEXT NOT NULL,
    delivered_at    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_inbox_agent_state ON inbox(agent_id, state, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_inbox_idempotency ON inbox(agent_id, idempotency_key) WHERE idempotency_key <> '';

CREATE TABLE IF NOT EXISTS workspaces (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_bindings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    repo_url     TEXT NOT NULL DEFAULT '',
    mount_path   TEXT NOT NULL,
    ref          TEXT NOT NULL DEFAULT '',
    mode         TEXT NOT NULL DEFAULT 'rw' CHECK (mode IN ('rw','ro')),
    created_at   TEXT NOT NULL,
    UNIQUE(workspace_id, mount_path)
);

CREATE TABLE IF NOT EXISTS environments (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    kind         TEXT NOT NULL DEFAULT 'local_dir',
    root_path    TEXT NOT NULL DEFAULT '',
    remote_ref   TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL DEFAULT 'ready',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_environments_workspace ON environments(workspace_id);

CREATE TABLE IF NOT EXISTS workspace_mounts (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id                TEXT NOT NULL REFERENCES agents(id),
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id),
    environment_id          TEXT NOT NULL DEFAULT '',
    isolation_level         TEXT NOT NULL DEFAULT 'I1' CHECK (isolation_level IN ('I0','I1','I2','I3','I4')),
    access_mode             TEXT NOT NULL DEFAULT 'rw' CHECK (access_mode IN ('ro','confined_rw','rw')),
    rw_paths_json           TEXT NOT NULL DEFAULT '[]',
    ro_paths_json           TEXT NOT NULL DEFAULT '[]',
    denied_paths_json       TEXT NOT NULL DEFAULT '[]',
    forked_from_snapshot_id TEXT NOT NULL DEFAULT '',
    active                  INTEGER NOT NULL DEFAULT 1,
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_workspace_mounts_agent_active
    ON workspace_mounts(agent_id)
    WHERE active = 1;
`

func nullStringPtr(p *string) any {
	if p == nil || strings.TrimSpace(*p) == "" {
		return nil
	}
	return *p
}

func migrateRegistrySchema(db *sql.DB) error {
	if _, err := db.Exec(registrySchemaSQL); err != nil {
		return fmt.Errorf("create registry schema: %w", err)
	}
	// Idempotently add origin column for pre-M2 daemon.db files.
	if _, err := db.Exec(`ALTER TABLE agents ADD COLUMN origin TEXT NOT NULL DEFAULT 'managed'`); err != nil {
		if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return fmt.Errorf("alter agents add origin: %w", err)
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_agents_origin_harness ON agents(origin, harness)`); err != nil {
		return fmt.Errorf("create agents origin/harness index: %w", err)
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.Query(`
		SELECT id, title, kind, parent_session_id, cwd, worktree_path, worktree_branch,
		       archived, active_status, total_cost_usd, created_at, updated_at
		FROM sessions_index
		ORDER BY created_at ASC`)
	if err != nil {
		return fmt.Errorf("read sessions_index for backfill: %w", err)
	}
	type legacyRow struct {
		id, title, kind, parentID, cwd, wtPath, wtBranch, activeStatus, createdAt, updatedAt string
		archived                                                                             int
		totalCost                                                                            float64
	}
	var existing []legacyRow
	for rows.Next() {
		var r legacyRow
		if err := rows.Scan(
			&r.id, &r.title, &r.kind, &r.parentID, &r.cwd, &r.wtPath, &r.wtBranch,
			&r.archived, &r.activeStatus, &r.totalCost, &r.createdAt, &r.updatedAt,
		); err != nil {
			_ = rows.Close()
			return err
		}
		existing = append(existing, r)
	}
	_ = rows.Close()

	for _, r := range existing {
		state := mapSessionStateToAgentState(r.archived != 0, r.activeStatus)
		retiredAt := ""
		if state == AgentStateRetired {
			retiredAt = r.updatedAt
		}
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO agents (
				id, name, kind, charter, active_session_id, harness, state, total_cost_usd, created_at, updated_at, retired_at
			) VALUES (?, ?, ?, ?, ?, 'yoke', ?, ?, ?, ?, ?)`,
			r.id, r.title, r.kind, r.title, r.id, string(state), r.totalCost, r.createdAt, r.updatedAt, retiredAt,
		); err != nil {
			return fmt.Errorf("backfill agent %s: %w", r.id, err)
		}
		if _, err := tx.Exec(`UPDATE sessions_index SET agent_id = ? WHERE id = ? AND agent_id = ''`, r.id, r.id); err != nil {
			return err
		}
		if err := ensureDefaultWorkspaceTx(tx, r.id, r.title, r.cwd, r.wtPath, r.wtBranch, r.createdAt, r.updatedAt); err != nil {
			return fmt.Errorf("backfill workspace %s: %w", r.id, err)
		}
	}

	for _, r := range existing {
		if r.parentID == "" || r.parentID == r.id {
			continue
		}
		if err := ensureParentEdgesTx(tx, r.id, r.parentID, r.createdAt); err != nil {
			return fmt.Errorf("backfill edges %s->%s: %w", r.id, r.parentID, err)
		}
	}

	return tx.Commit()
}

func mapSessionStateToAgentState(archived bool, activeStatus string) AgentState {
	if archived {
		return AgentStateRetired
	}
	switch activeStatus {
	case "running":
		return AgentStateActive
	case "paused":
		return AgentStatePaused
	default:
		return AgentStateIdle
	}
}

func ensureDefaultWorkspaceTx(tx *sql.Tx, agentID, name, cwd, wtPath, wtBranch, createdAt, updatedAt string) error {
	if cwd == "" {
		return nil
	}
	wsID := "ws_" + agentID
	envID := "env_" + agentID
	iso := "I1"
	if wtPath != "" {
		iso = "I2"
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO workspaces (id, name, created_at, updated_at)
		VALUES (?, ?, ?, ?)`,
		wsID, name, createdAt, updatedAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO repo_bindings (workspace_id, mount_path, ref, mode, created_at)
		VALUES (?, ?, ?, 'rw', ?)`,
		wsID, cwd, wtBranch, createdAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO environments (id, workspace_id, kind, root_path, state, created_at, updated_at)
		VALUES (?, ?, 'local_dir', ?, 'ready', ?, ?)`,
		envID, wsID, cwd, createdAt, updatedAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO workspace_mounts (
			agent_id, workspace_id, environment_id, isolation_level, access_mode, active, created_at, updated_at
		) VALUES (?, ?, ?, ?, 'rw', 1, ?, ?)`,
		agentID, wsID, envID, iso, createdAt, updatedAt,
	); err != nil {
		return err
	}
	return nil
}

func ensureDefaultWorkspaceWithOwnerTx(tx *sql.Tx, agentID, name, cwd, wtPath, wtBranch, ownerPrincipal, createdAt, updatedAt string) error {
	if cwd == "" {
		return nil
	}
	owner := strings.TrimSpace(ownerPrincipal)
	if owner == "" {
		owner = authz.DaemonOwner()
	}
	wsID := "ws_" + agentID
	envID := "env_" + agentID
	iso := "I1"
	if wtPath != "" {
		iso = "I2"
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO workspaces (id, name, owner_principal, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)`,
		wsID, name, owner, createdAt, updatedAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO repo_bindings (workspace_id, mount_path, ref, mode, created_at)
		VALUES (?, ?, ?, 'rw', ?)`,
		wsID, cwd, wtBranch, createdAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO environments (id, workspace_id, kind, root_path, owner_principal, state, created_at, updated_at)
		VALUES (?, ?, 'local_dir', ?, ?, 'ready', ?, ?)`,
		envID, wsID, cwd, owner, createdAt, updatedAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO workspace_mounts (
			agent_id, workspace_id, environment_id, isolation_level, access_mode, active, created_at, updated_at
		) VALUES (?, ?, ?, ?, 'rw', 1, ?, ?)`,
		agentID, wsID, envID, iso, createdAt, updatedAt,
	); err != nil {
		return err
	}
	return nil
}

func ensureParentEdgesTx(tx *sql.Tx, childID, parentID, validFrom string) error {
	var parentExists int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM agents WHERE id = ?`, parentID).Scan(&parentExists); err != nil {
		return err
	}
	if parentExists == 0 {
		return nil
	}
	for _, edgeType := range []EdgeType{EdgeSpawnedBy, EdgeReportsTo} {
		var exists int
		if err := tx.QueryRow(`
			SELECT COUNT(1) FROM agent_edges
			WHERE from_agent_id = ? AND to_agent_id = ? AND edge_type = ? AND valid_to = ''`,
			childID, parentID, string(edgeType),
		).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO agent_edges (from_agent_id, to_agent_id, edge_type, valid_from, valid_to)
			VALUES (?, ?, ?, ?, '')`,
			childID, parentID, string(edgeType), validFrom,
		); err != nil {
			return err
		}
	}
	return nil
}

func upsertTaskTx(tx *sql.Tx, t Task) error {
	if t.ID == "" {
		t.ID = "tsk_" + uuid.NewString()
	}
	now := nowUTC()
	if t.CreatedAt == "" {
		t.CreatedAt = now
	}
	if t.UpdatedAt == "" {
		t.UpdatedAt = now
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

// SyncSessionCreated upserts sessions_index + agents + workspace records + parent edges,
// and optionally attaches a founding Task (used for spawned/worker sessions only).
func (d *DaemonStore) SyncSessionCreated(row SessionIndexRow, foundingTask *Task) error {
	if row.ActiveStatus == "" {
		row.ActiveStatus = "idle"
	}
	if row.Model == "" {
		row.Model = "gemini-4-neon"
	}
	if row.Effort == "" {
		row.Effort = "high"
	}
	if row.UpdatedAt == "" {
		row.UpdatedAt = nowUTC()
	}
	if row.CreatedAt == "" {
		row.CreatedAt = row.UpdatedAt
	}
	state := mapSessionStateToAgentState(row.Archived, row.ActiveStatus)
	foundingID := ""
	if foundingTask != nil {
		if foundingTask.ID == "" {
			foundingTask.ID = "tsk_" + uuid.NewString()
		}
		foundingID = foundingTask.ID
	}

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Children inherit their parent's owner_principal; a spawner can never pick a different owner.
	owner := strings.TrimSpace(row.OwnerPrincipal)
	if row.ParentSessionID != "" && row.ParentSessionID != row.ID {
		var parentOwner string
		_ = tx.QueryRow(`SELECT owner_principal FROM sessions_index WHERE id = ?`, row.ParentSessionID).Scan(&parentOwner)
		if strings.TrimSpace(parentOwner) == "" {
			_ = tx.QueryRow(`SELECT owner_principal FROM agents WHERE id = ?`, row.ParentSessionID).Scan(&parentOwner)
		}
		if strings.TrimSpace(parentOwner) != "" {
			owner = strings.TrimSpace(parentOwner)
		}
	}
	if owner == "" {
		owner = authz.DaemonOwner()
	}
	vis := authz.NormalizeVisibility(row.Visibility)

	if _, err := tx.Exec(`
		INSERT INTO sessions_index (
			id, agent_id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch,
			owner_principal, visibility,
			model, effort, pinned, unread, archived, active_status, is_settled, last_run_failed,
			total_runs, input_tokens, cached_tokens, output_tokens, total_cost_usd, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			agent_id = CASE WHEN sessions_index.agent_id = '' THEN excluded.agent_id ELSE sessions_index.agent_id END,
			owner_principal = CASE WHEN sessions_index.owner_principal = '' THEN excluded.owner_principal ELSE sessions_index.owner_principal END,
			visibility = CASE WHEN sessions_index.visibility = '' THEN excluded.visibility ELSE sessions_index.visibility END,
			title = excluded.title,
			active_status = excluded.active_status,
			total_cost_usd = excluded.total_cost_usd,
			updated_at = excluded.updated_at`,
		row.ID, row.ID, row.Title, string(row.Kind), row.ParentSessionID, row.Template, row.Cwd,
		row.WorktreePath, row.WorktreeBranch, owner, vis, row.Model, row.Effort,
		boolInt(row.Pinned), boolInt(row.Unread), boolInt(row.Archived),
		row.ActiveStatus, boolInt(row.IsSettled), boolInt(row.LastRunFailed),
		row.TotalRuns, row.InputTokens, row.CachedTokens, row.OutputTokens, row.TotalCostUSD,
		row.CreatedAt, row.UpdatedAt,
	); err != nil {
		return err
	}
	var existingFoundingID string
	_ = tx.QueryRow(`SELECT founding_task_id FROM agents WHERE id = ?`, row.ID).Scan(&existingFoundingID)
	attachFounding := foundingTask != nil && existingFoundingID == ""
	if !attachFounding {
		foundingID = existingFoundingID
	}

	if _, err := tx.Exec(`
		INSERT INTO agents (
			id, name, kind, charter, founding_task_id, active_session_id, harness, owner_principal, visibility, state, total_cost_usd, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, 'yoke', ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			charter = CASE WHEN excluded.charter <> '' THEN excluded.charter ELSE agents.charter END,
			founding_task_id = CASE WHEN agents.founding_task_id = '' THEN excluded.founding_task_id ELSE agents.founding_task_id END,
			active_session_id = excluded.active_session_id,
			owner_principal = CASE WHEN agents.owner_principal = '' THEN excluded.owner_principal ELSE agents.owner_principal END,
			visibility = CASE WHEN agents.visibility = '' THEN excluded.visibility ELSE agents.visibility END,
			state = excluded.state,
			total_cost_usd = excluded.total_cost_usd,
			updated_at = excluded.updated_at,
			retired_at = CASE WHEN excluded.state = 'retired' THEN CASE WHEN agents.retired_at <> '' THEN agents.retired_at ELSE excluded.updated_at END ELSE '' END`,
		row.ID, row.Title, string(row.Kind), row.Title, foundingID, row.ID, owner, vis, string(state), row.TotalCostUSD, row.CreatedAt, row.UpdatedAt,
	); err != nil {
		return err
	}
	if attachFounding {
		ft := *foundingTask
		if ft.AgentID == "" {
			ft.AgentID = row.ID
		}
		if ft.SessionID == "" {
			ft.SessionID = row.ID
		}
		if err := upsertTaskTx(tx, ft); err != nil {
			return err
		}
	}
	if err := ensureDefaultWorkspaceWithOwnerTx(tx, row.ID, row.Title, row.Cwd, row.WorktreePath, row.WorktreeBranch, owner, row.CreatedAt, row.UpdatedAt); err != nil {
		return err
	}
	if row.ParentSessionID != "" && row.ParentSessionID != row.ID {
		if err := ensureParentEdgesTx(tx, row.ID, row.ParentSessionID, row.CreatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DaemonStore) SyncSessionState(row SessionIndexRow) error {
	now := row.UpdatedAt
	if now == "" {
		now = nowUTC()
	}
	state := mapSessionStateToAgentState(row.Archived, row.ActiveStatus)
	_, err := d.db.Exec(`
		UPDATE agents
		SET name = ?, state = ?, total_cost_usd = ?, updated_at = ?,
		    retired_at = CASE WHEN ? = 'retired' THEN CASE WHEN retired_at <> '' THEN retired_at ELSE ? END ELSE '' END
		WHERE id = ?`,
		row.Title, string(state), row.TotalCostUSD, now, string(state), now, row.ID,
	)
	return err
}

func (d *DaemonStore) SyncSessionArchived(id string) error {
	now := nowUTC()
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`UPDATE sessions_index SET archived = 1, updated_at = ? WHERE id = ?`, now, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE agents SET state = ?, retired_at = CASE WHEN retired_at <> '' THEN retired_at ELSE ? END, updated_at = ? WHERE id = ?`, string(AgentStateRetired), now, now, id); err != nil {
		return err
	}
	return tx.Commit()
}

func stateSourceForOrigin(origin string) string {
	if origin == AgentOriginExternal {
		return StateSourceReported
	}
	return StateSourceSupervised
}

const agentSelectCols = `
	id, name, kind, spec_ref, spec_pin, charter, founding_task_id, active_session_id,
	harness, origin, owner_principal, visibility, state, blocked, blocked_kind, blocked_payload_json, blocked_at, idle_warm_until,
	depth, budget_usd, allocated_child_budget_usd, total_cost_usd, cost_capacity_billed, cost_capacity_models, cost_untracked, cost_untracked_models,
	pending_rollover_mode, pending_rollover_harness, pending_rollover_reason,
	created_at, updated_at, retired_at`

func parseUntrackedModels(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, part := range strings.Split(raw, ",") {
		m := strings.TrimSpace(part)
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

func mergeUntrackedModels(existing string, add ...string) string {
	seen := make(map[string]bool)
	var out []string
	for _, m := range parseUntrackedModels(existing) {
		seen[m] = true
		out = append(out, m)
	}
	for _, raw := range add {
		m := strings.TrimSpace(raw)
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func scanAgent(scanner interface{ Scan(...any) error }) (Agent, error) {
	var a Agent
	var stateStr string
	var blocked, costCapacity, costUntracked int
	var capacityModelsRaw, untrackedModelsRaw string
	err := scanner.Scan(
		&a.ID, &a.Name, &a.Kind, &a.SpecRef, &a.SpecPin, &a.Charter, &a.FoundingTaskID, &a.ActiveSessionID,
		&a.Harness, &a.Origin, &a.OwnerPrincipal, &a.Visibility, &stateStr, &blocked, &a.BlockedKind, &a.BlockedPayloadJSON, &a.BlockedAt, &a.IdleWarmUntil,
		&a.Depth, &a.BudgetUSD, &a.AllocatedChildBudgetUSD, &a.TotalCostUSD, &costCapacity, &capacityModelsRaw, &costUntracked, &untrackedModelsRaw,
		&a.PendingRolloverMode, &a.PendingRolloverHarness, &a.PendingRolloverReason,
		&a.CreatedAt, &a.UpdatedAt, &a.RetiredAt,
	)
	if a.Origin == "" {
		a.Origin = AgentOriginManaged
	}
	a.Visibility = authz.NormalizeVisibility(a.Visibility)
	a.StateSource = stateSourceForOrigin(a.Origin)
	a.State = AgentState(stateStr)
	a.Blocked = blocked != 0
	a.CostCapacityBilled = costCapacity != 0
	a.CostCapacityModels = parseUntrackedModels(capacityModelsRaw)
	a.CostUntracked = costUntracked != 0
	a.CostUntrackedModels = parseUntrackedModels(untrackedModelsRaw)
	return a, err
}

func (d *DaemonStore) ListAgents(f AgentFilter) ([]Agent, error) {
	var args []any
	q := `SELECT a.id, a.name, a.kind, a.spec_ref, a.spec_pin, a.charter, a.founding_task_id, a.active_session_id,
	             a.harness, a.origin, a.owner_principal, a.visibility, a.state, a.blocked, a.blocked_kind, a.blocked_payload_json, a.blocked_at, a.idle_warm_until,
	             a.depth, a.budget_usd, a.allocated_child_budget_usd, a.total_cost_usd, a.cost_capacity_billed, a.cost_capacity_models, a.cost_untracked, a.cost_untracked_models,
	             a.pending_rollover_mode, a.pending_rollover_harness, a.pending_rollover_reason,
	             a.created_at, a.updated_at, a.retired_at
	      FROM agents a`
	var where []string
	if f.Tag != "" {
		q += ` JOIN agent_tags at ON at.agent_id = a.id`
		where = append(where, `at.tag_name = ?`)
		args = append(args, f.Tag)
	}
	if f.Origin != "" {
		where = append(where, `a.origin = ?`)
		args = append(args, f.Origin)
	}
	if f.Harness != "" {
		where = append(where, `a.harness = ?`)
		args = append(args, f.Harness)
	}
	if f.State != "" {
		where = append(where, `a.state = ?`)
		args = append(args, f.State)
	} else if !f.IncludeRetired {
		where = append(where, `a.state <> 'retired'`)
	}
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` ORDER BY a.updated_at DESC`

	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Agent{}
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DaemonStore) GetAgent(id string) (Agent, error) {
	row := d.db.QueryRow(`SELECT `+agentSelectCols+` FROM agents WHERE id = ?`, id)
	a, err := scanAgent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Agent{}, fmt.Errorf("agent %q: %w", id, ErrNotFound)
	}
	return a, err
}

func (d *DaemonStore) GetAgentDetail(id string) (AgentDetail, error) {
	a, err := d.GetAgent(id)
	if err != nil {
		return AgentDetail{}, err
	}
	detail := AgentDetail{
		Agent:         a,
		Tags:          []Tag{},
		ExternalLinks: []ExternalLink{},
		Edges:         []AgentEdge{},
		Tasks:         []Task{},
	}

	if a.ActiveSessionID != "" {
		ses, serr := d.GetSessionIndex(a.ActiveSessionID)
		if serr != nil && !errors.Is(serr, sql.ErrNoRows) {
			return AgentDetail{}, fmt.Errorf("load active session %q: %w", a.ActiveSessionID, serr)
		}
		if serr == nil {
			detail.Session = &ses
		}
	}

	var proc Process
	var procSessionID sql.NullString
	perr := d.db.QueryRow(`
		SELECT id, agent_id, session_id, harness, native_session_id, host, pid, tmux_target, started_at, last_seen_at, ended_at
		FROM processes
		WHERE agent_id = ?
		ORDER BY CASE WHEN ended_at = '' THEN 0 ELSE 1 END, started_at DESC, id DESC
		LIMIT 1`, id).Scan(
		&proc.ID, &proc.AgentID, &procSessionID, &proc.Harness, &proc.NativeSessionID,
		&proc.Host, &proc.PID, &proc.TmuxTarget, &proc.StartedAt, &proc.LastSeenAt, &proc.EndedAt,
	)
	if perr != nil && !errors.Is(perr, sql.ErrNoRows) {
		return AgentDetail{}, fmt.Errorf("query process for agent %q: %w", id, perr)
	}
	if perr == nil {
		if procSessionID.Valid {
			proc.SessionID = procSessionID.String
		}
		detail.Process = &proc
	}

	if hold, herr := d.GetAgentHold(id); herr == nil {
		detail.Hold = &hold
	} else if !errors.Is(herr, ErrNotFound) {
		return AgentDetail{}, fmt.Errorf("query hold for agent %q: %w", id, herr)
	}

	tagRows, err := d.db.Query(`
		SELECT t.name, t.context_md, t.created_at, t.updated_at
		FROM tags t JOIN agent_tags at ON at.tag_name = t.name
		WHERE at.agent_id = ? ORDER BY t.name ASC`, id)
	if err != nil {
		return AgentDetail{}, fmt.Errorf("query tags for agent %q: %w", id, err)
	}
	defer tagRows.Close()
	for tagRows.Next() {
		var tg Tag
		if err := tagRows.Scan(&tg.Name, &tg.ContextMD, &tg.CreatedAt, &tg.UpdatedAt); err != nil {
			return AgentDetail{}, fmt.Errorf("scan tag for agent %q: %w", id, err)
		}
		detail.Tags = append(detail.Tags, tg)
	}
	if err := tagRows.Err(); err != nil {
		return AgentDetail{}, fmt.Errorf("iterate tags for agent %q: %w", id, err)
	}

	linkRows, err := d.db.Query(`
		SELECT id, agent_id, task_id, provider, entity_type, external_id, url, relation, created_at
		FROM external_links WHERE agent_id = ? ORDER BY created_at DESC`, id)
	if err != nil {
		return AgentDetail{}, fmt.Errorf("query external links for agent %q: %w", id, err)
	}
	defer linkRows.Close()
	for linkRows.Next() {
		var l ExternalLink
		if err := linkRows.Scan(&l.ID, &l.AgentID, &l.TaskID, &l.Provider, &l.EntityType, &l.ExternalID, &l.URL, &l.Relation, &l.CreatedAt); err != nil {
			return AgentDetail{}, fmt.Errorf("scan external link for agent %q: %w", id, err)
		}
		detail.ExternalLinks = append(detail.ExternalLinks, l)
	}
	if err := linkRows.Err(); err != nil {
		return AgentDetail{}, fmt.Errorf("iterate external links for agent %q: %w", id, err)
	}

	edgeRows, err := d.db.Query(`
		SELECT id, from_agent_id, to_agent_id, edge_type, valid_from, valid_to, metadata_json
		FROM agent_edges
		WHERE (from_agent_id = ? OR to_agent_id = ?)
		ORDER BY id ASC`, id, id)
	if err != nil {
		return AgentDetail{}, fmt.Errorf("query edges for agent %q: %w", id, err)
	}
	defer edgeRows.Close()
	for edgeRows.Next() {
		var e AgentEdge
		var et string
		if err := edgeRows.Scan(&e.ID, &e.FromAgentID, &e.ToAgentID, &et, &e.ValidFrom, &e.ValidTo, &e.Metadata); err != nil {
			return AgentDetail{}, fmt.Errorf("scan edge for agent %q: %w", id, err)
		}
		e.EdgeType = EdgeType(et)
		detail.Edges = append(detail.Edges, e)
	}
	if err := edgeRows.Err(); err != nil {
		return AgentDetail{}, fmt.Errorf("iterate edges for agent %q: %w", id, err)
	}

	var m WorkspaceMount
	var active int
	err = d.db.QueryRow(`
		SELECT wm.id, wm.agent_id, wm.workspace_id, wm.environment_id, COALESCE(e.root_path, ''),
		       wm.isolation_level, wm.access_mode,
		       wm.rw_paths_json, wm.ro_paths_json, wm.denied_paths_json, wm.forked_from_snapshot_id, wm.active, wm.created_at, wm.updated_at
		FROM workspace_mounts wm
		LEFT JOIN environments e ON e.id = wm.environment_id
		WHERE wm.agent_id = ? AND wm.active = 1`, id).Scan(
		&m.ID, &m.AgentID, &m.WorkspaceID, &m.EnvironmentID, &m.RootPath,
		&m.IsolationLevel, &m.AccessMode,
		&m.RWPathsJSON, &m.ROPathsJSON, &m.DeniedPathsJSON, &m.ForkedFromSnapshotID, &active, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return AgentDetail{}, fmt.Errorf("query workspace mount for agent %q: %w", id, err)
	}
	if err == nil {
		m.Active = active != 0
		detail.Mount = &m
		if m.EnvironmentID != "" {
			if env, eerr := d.getEnvironmentByID(m.EnvironmentID); eerr == nil {
				detail.Environment = &env
				if env.WorkLost {
					detail.WorkLost = true
					detail.WorkLostSummary = env.WorkLostSummary
				}
			} else if !errors.Is(eerr, ErrNotFound) {
				return AgentDetail{}, fmt.Errorf("query environment %q for agent %q: %w", m.EnvironmentID, id, eerr)
			}
		}
	}

	tasks, terr := d.ListTasks(TaskFilter{AgentID: id, Limit: 25})
	if terr != nil {
		return AgentDetail{}, fmt.Errorf("list tasks for agent %q: %w", id, terr)
	}
	detail.Tasks = tasks

	return detail, nil
}

func (d *DaemonStore) GetAgentTree(rootID string, maxDepth int) (*AgentTreeNode, error) {
	if maxDepth <= 0 {
		maxDepth = 10
	}
	rootAgent, err := d.GetAgent(rootID)
	if err != nil {
		return nil, err
	}

	rows, err := d.db.Query(`
		WITH RECURSIVE tree(agent_id, parent_id, depth, path) AS (
			SELECT ?, '', 0, ',' || ? || ','
			UNION ALL
			SELECT e.from_agent_id, e.to_agent_id, t.depth + 1, t.path || e.from_agent_id || ','
			FROM agent_edges e
			JOIN tree t ON e.to_agent_id = t.agent_id
			WHERE e.edge_type = 'reports_to'
			  AND e.valid_to = ''
			  AND t.depth < ?
			  AND instr(t.path, ',' || e.from_agent_id || ',') = 0
		)
		SELECT t.agent_id, t.parent_id, t.depth,
		       a.id, a.name, a.kind, a.spec_ref, a.spec_pin, a.charter, a.founding_task_id, a.active_session_id,
		       a.harness, a.origin, a.owner_principal, a.visibility, a.state, a.blocked, a.blocked_kind, a.blocked_payload_json, a.blocked_at, a.idle_warm_until,
		       a.depth, a.budget_usd, a.allocated_child_budget_usd, a.total_cost_usd, a.cost_capacity_billed, a.cost_capacity_models, a.cost_untracked, a.cost_untracked_models,
		       a.pending_rollover_mode, a.pending_rollover_harness, a.pending_rollover_reason,
		       a.created_at, a.updated_at, a.retired_at
		FROM tree t
		JOIN agents a ON a.id = t.agent_id
		ORDER BY t.depth ASC, a.created_at ASC`,
		rootID, rootID, maxDepth,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	nodes := map[string]*AgentTreeNode{
		rootID: {Agent: rootAgent, Depth: 0},
	}
	type link struct {
		parentID string
		childID  string
	}
	var links []link

	for rows.Next() {
		var agentID, parentID string
		var depth int
		var a Agent
		var stateStr string
		var blocked, costCapacity, costUntracked int
		var capacityModelsRaw, untrackedModelsRaw string
		if err := rows.Scan(
			&agentID, &parentID, &depth,
			&a.ID, &a.Name, &a.Kind, &a.SpecRef, &a.SpecPin, &a.Charter, &a.FoundingTaskID, &a.ActiveSessionID,
			&a.Harness, &a.Origin, &a.OwnerPrincipal, &a.Visibility, &stateStr, &blocked, &a.BlockedKind, &a.BlockedPayloadJSON, &a.BlockedAt, &a.IdleWarmUntil,
			&a.Depth, &a.BudgetUSD, &a.AllocatedChildBudgetUSD, &a.TotalCostUSD, &costCapacity, &capacityModelsRaw, &costUntracked, &untrackedModelsRaw,
			&a.PendingRolloverMode, &a.PendingRolloverHarness, &a.PendingRolloverReason,
			&a.CreatedAt, &a.UpdatedAt, &a.RetiredAt,
		); err != nil {
			return nil, err
		}
		a.Visibility = authz.NormalizeVisibility(a.Visibility)
		a.CostCapacityBilled = costCapacity != 0
		a.CostCapacityModels = parseUntrackedModels(capacityModelsRaw)
		a.CostUntracked = costUntracked != 0
		a.CostUntrackedModels = parseUntrackedModels(untrackedModelsRaw)
		if a.Origin == "" {
			a.Origin = AgentOriginManaged
		}
		a.StateSource = stateSourceForOrigin(a.Origin)
		a.State = AgentState(stateStr)
		a.Blocked = blocked != 0
		if _, exists := nodes[agentID]; !exists {
			nodes[agentID] = &AgentTreeNode{Agent: a, Depth: depth}
		}
		if parentID != "" {
			links = append(links, link{parentID: parentID, childID: agentID})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for id, node := range nodes {
		trows, terr := d.db.Query(`SELECT tag_name FROM agent_tags WHERE agent_id = ? ORDER BY tag_name ASC`, id)
		if terr != nil {
			return nil, fmt.Errorf("query tags for agent %q: %w", id, terr)
		}
		for trows.Next() {
			var tn string
			if serr := trows.Scan(&tn); serr != nil {
				_ = trows.Close()
				return nil, fmt.Errorf("scan tag for agent %q: %w", id, serr)
			}
			node.Tags = append(node.Tags, tn)
		}
		if rerr := trows.Err(); rerr != nil {
			_ = trows.Close()
			return nil, fmt.Errorf("iterate tags for agent %q: %w", id, rerr)
		}
		_ = trows.Close()
	}

	for _, l := range links {
		if parent, ok := nodes[l.parentID]; ok {
			if child, ok := nodes[l.childID]; ok {
				parent.Children = append(parent.Children, child)
			}
		}
	}
	return nodes[rootID], nil
}

func (d *DaemonStore) UpsertTask(t Task) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := upsertTaskTx(tx, t); err != nil {
		return err
	}
	return tx.Commit()
}

func scanTask(scanner interface{ Scan(...any) error }) (Task, error) {
	var t Task
	var statusStr string
	var extLink sql.NullString
	err := scanner.Scan(
		&t.ID, &t.AgentID, &t.SessionID, &t.RequesterID, &t.RequesterPrincipal, &extLink, &t.IdempotencyKey,
		&t.Prompt, &statusStr, &t.Outcome, &t.Report, &t.SnapshotID, &t.CreatedAt, &t.UpdatedAt, &t.CompletedAt,
	)
	t.Status = TaskStatus(statusStr)
	if extLink.Valid && extLink.String != "" {
		v := extLink.String
		t.ExternalLinkID = &v
	}
	return t, err
}

func (d *DaemonStore) ListTasks(f TaskFilter) ([]Task, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	var where []string
	var args []any
	if f.AgentID != "" {
		where = append(where, `agent_id = ?`)
		args = append(args, f.AgentID)
	}
	if f.Status != "" {
		where = append(where, `status = ?`)
		args = append(args, f.Status)
	}
	q := `SELECT id, agent_id, session_id, requester_id, requester_principal, external_link_id, idempotency_key,
	             prompt, status, outcome, report, snapshot_id, created_at, updated_at, completed_at FROM tasks`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` ORDER BY created_at DESC, rowid DESC LIMIT ?`
	args = append(args, f.Limit)

	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Task{}
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DaemonStore) GetTask(id string) (Task, error) {
	row := d.db.QueryRow(`
		SELECT id, agent_id, session_id, requester_id, requester_principal, external_link_id, idempotency_key,
		       prompt, status, outcome, report, snapshot_id, created_at, updated_at, completed_at
		FROM tasks WHERE id = ?`, id)
	t, err := scanTask(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, fmt.Errorf("task %q: %w", id, ErrNotFound)
	}
	return t, err
}

func (d *DaemonStore) AddAgentTag(agentID, tagName, contextMD string) error {
	tagName = strings.TrimSpace(tagName)
	if tagName == "" {
		return fmt.Errorf("tag name is required")
	}
	if _, err := d.GetAgent(agentID); err != nil {
		return err
	}
	now := nowUTC()
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`
		INSERT INTO tags (name, context_md, created_at, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			context_md = CASE WHEN excluded.context_md <> '' THEN excluded.context_md ELSE tags.context_md END,
			updated_at = excluded.updated_at`,
		tagName, contextMD, now, now,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO agent_tags (agent_id, tag_name, created_at) VALUES (?, ?, ?)`, agentID, tagName, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DaemonStore) RemoveAgentTag(agentID, tagName string) error {
	res, err := d.db.Exec(`DELETE FROM agent_tags WHERE agent_id = ? AND tag_name = ?`, agentID, tagName)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("tag %q on agent %q: %w", tagName, agentID, ErrNotFound)
	}
	return nil
}

func (d *DaemonStore) AddExternalLink(l ExternalLink) (ExternalLink, error) {
	if l.AgentID == "" && l.TaskID == "" {
		return ExternalLink{}, fmt.Errorf("agent_id or task_id is required")
	}
	if strings.TrimSpace(l.Provider) == "" || strings.TrimSpace(l.EntityType) == "" || strings.TrimSpace(l.ExternalID) == "" {
		return ExternalLink{}, fmt.Errorf("provider, entity_type, and external_id are required")
	}
	if l.AgentID != "" {
		if _, err := d.GetAgent(l.AgentID); err != nil {
			return ExternalLink{}, err
		}
	}
	if l.ID == "" {
		l.ID = "lnk_" + uuid.NewString()
	}
	if l.CreatedAt == "" {
		l.CreatedAt = nowUTC()
	}
	_, err := d.db.Exec(`
		INSERT INTO external_links (id, agent_id, task_id, provider, entity_type, external_id, url, relation, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.ID, l.AgentID, l.TaskID, l.Provider, l.EntityType, l.ExternalID, l.URL, l.Relation, l.CreatedAt,
	)
	return l, err
}

func (d *DaemonStore) RemoveExternalLink(agentID, linkID string) error {
	res, err := d.db.Exec(`DELETE FROM external_links WHERE id = ? AND agent_id = ?`, linkID, agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("external link %q on agent %q: %w", linkID, agentID, ErrNotFound)
	}
	return nil
}

func escapeSQLLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func formatAmbiguousAgentCandidates(matches []Agent) string {
	parts := make([]string, 0, len(matches))
	for _, a := range matches {
		name := strings.TrimSpace(a.Name)
		if name != "" && name != a.ID {
			parts = append(parts, fmt.Sprintf("%s (%s)", a.ID, name))
		} else {
			parts = append(parts, a.ID)
		}
	}
	return strings.Join(parts, ", ")
}

func pickUniqueAgentMatch(ref, matchKind string, matches []Agent) (Agent, error) {
	if len(matches) == 0 {
		return Agent{}, fmt.Errorf("agent %q: %w", ref, ErrNotFound)
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	nonRetired := make([]Agent, 0, len(matches))
	for _, a := range matches {
		if a.State != AgentStateRetired {
			nonRetired = append(nonRetired, a)
		}
	}
	if len(nonRetired) == 1 {
		return nonRetired[0], nil
	}
	if len(nonRetired) > 1 {
		return Agent{}, fmt.Errorf("agent %s %q is ambiguous (%d matches: %s): %w",
			matchKind, ref, len(nonRetired), formatAmbiguousAgentCandidates(nonRetired), ErrAmbiguousRef)
	}
	return Agent{}, fmt.Errorf("agent %s %q is ambiguous (%d retired matches: %s): %w",
		matchKind, ref, len(matches), formatAmbiguousAgentCandidates(matches), ErrAmbiguousRef)
}

func scanAgentRows(rows *sql.Rows) ([]Agent, error) {
	var out []Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ValidateAgentName rejects human/LLM-supplied agent names shaped like reserved internal IDs
// (`agt_`, `ses_`, `tsk_`, `hld_`, case-insensitive) so a name cannot hijack prefix/exact resolution.
// Empty names (which default to the agent's own ID) and names identical to selfID are allowed.
func ValidateAgentName(name, selfID string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || (strings.TrimSpace(selfID) != "" && trimmed == strings.TrimSpace(selfID)) {
		return nil
	}
	low := strings.ToLower(trimmed)
	for _, prefix := range []string{"agt_", "ses_", "tsk_", "hld_"} {
		if strings.HasPrefix(low, prefix) {
			return fmt.Errorf("%w: agent name %q must not start with reserved ID prefix %q", ErrInvalidAgentName, trimmed, prefix)
		}
	}
	return nil
}

// ResolveAgentTarget resolves a user-supplied target string to one canonical Agent in priority order:
//  1. Exact agent ID
//  2. Exact agent name (preferring non-retired if retired duplicates exist)
//  3. Unique agent ID prefix (preferring non-retired; forbidden when opts.RequireExact is true)
//  4. Owning session ID (`ses_...` via active_session_id, agent_sessions, or sessions_index;
//     forbidden when opts.RequireExact is true)
//
// Ambiguous names or prefixes return ErrAmbiguousRef listing all candidates as "id (name)".
// When opts.RequireExact is true, any prefix or session-ID match fails closed with ErrExactTargetRequired.
func (d *DaemonStore) ResolveAgentTarget(ref string, opts ResolveAgentTargetOpts) (Agent, error) {
	key := strings.TrimSpace(ref)
	if key == "" {
		return Agent{}, fmt.Errorf("agent %q: %w", ref, ErrNotFound)
	}

	// 1. Exact ID.
	if a, err := d.GetAgent(key); err == nil {
		return a, nil
	} else if !errors.Is(err, ErrNotFound) {
		return Agent{}, err
	}

	// 2. Exact name.
	nameRows, err := d.db.Query(`SELECT `+agentSelectCols+` FROM agents WHERE name = ? ORDER BY created_at ASC, id ASC`, key)
	if err != nil {
		return Agent{}, err
	}
	nameMatches, err := scanAgentRows(nameRows)
	_ = nameRows.Close()
	if err != nil {
		return Agent{}, err
	}
	if len(nameMatches) > 0 {
		winner, err := pickUniqueAgentMatch(key, "name", nameMatches)
		if err != nil {
			return Agent{}, err
		}
		if opts.RequireExact {
			// Guard against name/ID-prefix or name/session-ID hijacking on destructive/exclusive ops:
			// if key also matches a DIFFERENT agent by ID prefix or owning session ID, fail closed with ErrAmbiguousRef.
			conflicts, cerr := d.findConflictingPrefixOrSessionMatches(key, winner.ID)
			if cerr != nil {
				return Agent{}, cerr
			}
			if len(conflicts) > 0 {
				all := append([]Agent{winner}, conflicts...)
				return Agent{}, fmt.Errorf("ambiguous target %q matches agent name %s and other agent(s) by ID prefix/session (%s): %w",
					key, winner.ID, formatAmbiguousAgentCandidates(all), ErrAmbiguousRef)
			}
		}
		return winner, nil
	}

	// 3. Unique ID prefix.
	prefixRows, err := d.db.Query(
		`SELECT `+agentSelectCols+` FROM agents WHERE id LIKE ? ESCAPE '\' ORDER BY created_at ASC, id ASC`,
		escapeSQLLike(key)+"%",
	)
	if err != nil {
		return Agent{}, err
	}
	prefixMatches, err := scanAgentRows(prefixRows)
	_ = prefixRows.Close()
	if err != nil {
		return Agent{}, err
	}
	if len(prefixMatches) > 0 {
		if opts.RequireExact {
			return Agent{}, fmt.Errorf("target %q matches by ID prefix (%s); this operation requires an exact agent ID or exact agent name: %w",
				key, formatAmbiguousAgentCandidates(prefixMatches), ErrExactTargetRequired)
		}
		return pickUniqueAgentMatch(key, "ID prefix", prefixMatches)
	}

	// 4. Owning session ID (e.g. ses_...).
	sesRows, err := d.db.Query(`
		SELECT DISTINCT a.id, a.name, a.kind, a.spec_ref, a.spec_pin, a.charter, a.founding_task_id, a.active_session_id,
		       a.harness, a.origin, a.owner_principal, a.visibility, a.state, a.blocked, a.blocked_kind, a.blocked_payload_json, a.blocked_at, a.idle_warm_until,
		       a.depth, a.budget_usd, a.allocated_child_budget_usd, a.total_cost_usd, a.cost_capacity_billed, a.cost_capacity_models, a.cost_untracked, a.cost_untracked_models,
		       a.pending_rollover_mode, a.pending_rollover_harness, a.pending_rollover_reason,
		       a.created_at, a.updated_at, a.retired_at
		FROM agents a
		WHERE a.active_session_id = ?
		   OR a.id IN (SELECT agent_id FROM agent_sessions WHERE id = ?)
		   OR a.id IN (SELECT agent_id FROM sessions_index WHERE id = ? AND agent_id <> '')
		ORDER BY a.created_at ASC, a.id ASC`,
		key, key, key,
	)
	if err != nil {
		return Agent{}, err
	}
	sesMatches, err := scanAgentRows(sesRows)
	_ = sesRows.Close()
	if err != nil {
		return Agent{}, err
	}
	if len(sesMatches) > 0 {
		if opts.RequireExact {
			return Agent{}, fmt.Errorf("target %q matches by session ID (%s); this operation requires an exact agent ID or exact agent name: %w",
				key, formatAmbiguousAgentCandidates(sesMatches), ErrExactTargetRequired)
		}
		return pickUniqueAgentMatch(key, "session", sesMatches)
	}

	return Agent{}, fmt.Errorf("agent %q: %w", key, ErrNotFound)
}

func (d *DaemonStore) findConflictingPrefixOrSessionMatches(key, excludeID string) ([]Agent, error) {
	seen := map[string]bool{excludeID: true}
	var out []Agent

	pRows, err := d.db.Query(
		`SELECT `+agentSelectCols+` FROM agents WHERE id LIKE ? ESCAPE '\' AND id <> ? ORDER BY created_at ASC, id ASC`,
		escapeSQLLike(key)+"%", excludeID,
	)
	if err != nil {
		return nil, err
	}
	pMatches, err := scanAgentRows(pRows)
	_ = pRows.Close()
	if err != nil {
		return nil, err
	}
	for _, a := range pMatches {
		if !seen[a.ID] {
			seen[a.ID] = true
			out = append(out, a)
		}
	}

	sRows, err := d.db.Query(`
		SELECT DISTINCT a.id, a.name, a.kind, a.spec_ref, a.spec_pin, a.charter, a.founding_task_id, a.active_session_id,
		       a.harness, a.origin, a.owner_principal, a.visibility, a.state, a.blocked, a.blocked_kind, a.blocked_payload_json, a.blocked_at, a.idle_warm_until,
		       a.depth, a.budget_usd, a.allocated_child_budget_usd, a.total_cost_usd, a.cost_capacity_billed, a.cost_capacity_models, a.cost_untracked, a.cost_untracked_models,
		       a.pending_rollover_mode, a.pending_rollover_harness, a.pending_rollover_reason,
		       a.created_at, a.updated_at, a.retired_at
		FROM agents a
		WHERE a.id <> ?
		  AND (a.active_session_id = ?
		    OR a.id IN (SELECT agent_id FROM agent_sessions WHERE id = ?)
		    OR a.id IN (SELECT agent_id FROM sessions_index WHERE id = ? AND agent_id <> ''))
		ORDER BY a.created_at ASC, a.id ASC`,
		excludeID, key, key, key,
	)
	if err != nil {
		return nil, err
	}
	sMatches, err := scanAgentRows(sRows)
	_ = sRows.Close()
	if err != nil {
		return nil, err
	}
	for _, a := range sMatches {
		if !seen[a.ID] {
			seen[a.ID] = true
			out = append(out, a)
		}
	}
	return out, nil
}

func (d *DaemonStore) resolveAgentKey(key string) (ResolvedRef, error) {
	a, err := d.ResolveAgentTarget(key, ResolveAgentTargetOpts{})
	if err != nil {
		return ResolvedRef{}, err
	}
	return ResolvedRef{Ref: "agent:" + key, Kind: "agent", ID: a.ID, Canonical: "agent:" + a.ID, Agent: &a}, nil
}

// resolveExternalLink resolves link:<provider>/<entity_type>/<external_id> (where external_id may contain '/')
// or shorthand link:<external_id> (no '/') to all matching external_links rows and their agents.
func (d *DaemonStore) resolveExternalLink(ref, body string) (ResolvedRef, error) {
	body = strings.TrimSpace(body)
	if body == "" {
		return ResolvedRef{}, fmt.Errorf("external link %q: %w", ref, ErrNotFound)
	}
	var rows *sql.Rows
	var err error
	if strings.Contains(body, "/") {
		parts := strings.SplitN(body, "/", 3)
		if len(parts) != 3 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" || strings.TrimSpace(parts[2]) == "" {
			return ResolvedRef{}, fmt.Errorf("external link %q (expected link:<provider>/<entity_type>/<external_id>): %w", ref, ErrNotFound)
		}
		rows, err = d.db.Query(`
			SELECT id, agent_id, task_id, provider, entity_type, external_id, url, relation, created_at
			FROM external_links
			WHERE provider = ? AND entity_type = ? AND external_id = ?
			ORDER BY created_at ASC, id ASC`,
			parts[0], parts[1], parts[2],
		)
	} else {
		rows, err = d.db.Query(`
			SELECT id, agent_id, task_id, provider, entity_type, external_id, url, relation, created_at
			FROM external_links
			WHERE external_id = ?
			ORDER BY created_at ASC, id ASC`,
			body,
		)
	}
	if err != nil {
		return ResolvedRef{}, err
	}
	defer rows.Close()

	var links []ExternalLink
	for rows.Next() {
		var l ExternalLink
		if err := rows.Scan(&l.ID, &l.AgentID, &l.TaskID, &l.Provider, &l.EntityType, &l.ExternalID, &l.URL, &l.Relation, &l.CreatedAt); err != nil {
			return ResolvedRef{}, err
		}
		links = append(links, l)
	}
	if err := rows.Err(); err != nil {
		return ResolvedRef{}, err
	}
	if len(links) == 0 {
		return ResolvedRef{}, fmt.Errorf("external link %q: %w", body, ErrNotFound)
	}

	matches := make([]ExternalLinkMatch, 0, len(links))
	for _, l := range links {
		m := ExternalLinkMatch{Link: l}
		if l.AgentID != "" {
			a, aerr := d.GetAgent(l.AgentID)
			if aerr != nil && !errors.Is(aerr, ErrNotFound) {
				return ResolvedRef{}, aerr
			}
			if aerr == nil {
				m.Agent = &a
			}
		}
		matches = append(matches, m)
	}

	if len(matches) == 1 {
		l := matches[0].Link
		canonical := fmt.Sprintf("link:%s/%s/%s", l.Provider, l.EntityType, l.ExternalID)
		return ResolvedRef{
			Ref:       ref,
			Kind:      "link",
			ID:        l.ID,
			Canonical: canonical,
			Agent:     matches[0].Agent,
			Link:      &l,
			Matches:   matches,
		}, nil
	}
	return ResolvedRef{
		Ref:       ref,
		Kind:      "link",
		Canonical: ref,
		Matches:   matches,
	}, nil
}

func (d *DaemonStore) taggedAgents(tagName string) ([]AgentSummary, error) {
	rows, err := d.db.Query(`
		SELECT a.id, a.name, a.state
		FROM agents a
		JOIN agent_tags at ON at.agent_id = a.id
		WHERE at.tag_name = ?
		ORDER BY a.created_at ASC, a.id ASC`,
		tagName,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentSummary{}
	for rows.Next() {
		var a AgentSummary
		var stateStr string
		if err := rows.Scan(&a.ID, &a.Name, &stateStr); err != nil {
			return nil, err
		}
		a.State = AgentState(stateStr)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DaemonStore) workspaceAgents(wsID string) ([]AgentSummary, error) {
	rows, err := d.db.Query(`
		SELECT a.id, a.name, a.state
		FROM agents a
		JOIN workspace_mounts wm ON wm.agent_id = a.id
		WHERE wm.workspace_id = ? AND wm.active = 1
		ORDER BY a.created_at ASC, a.id ASC`,
		wsID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentSummary{}
	for rows.Next() {
		var a AgentSummary
		var stateStr string
		if err := rows.Scan(&a.ID, &a.Name, &stateStr); err != nil {
			return nil, err
		}
		a.State = AgentState(stateStr)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DaemonStore) resolveWorkspaceKey(ref, key string) (ResolvedRef, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return ResolvedRef{}, fmt.Errorf("workspace %q: %w", key, ErrNotFound)
	}
	var ws Workspace
	err := d.db.QueryRow(`
		SELECT w.id, w.name, w.description, w.owner_principal,
		       COALESCE(
		         (SELECT e.root_path FROM environments e WHERE e.workspace_id = w.id AND e.root_path <> '' ORDER BY e.created_at ASC LIMIT 1),
		         (SELECT rb.mount_path FROM repo_bindings rb WHERE rb.workspace_id = w.id AND rb.mount_path <> '' ORDER BY rb.created_at ASC LIMIT 1),
		         ''
		       ),
		       w.created_at, w.updated_at
		FROM workspaces w
		WHERE w.id = ?`, key).
		Scan(&ws.ID, &ws.Name, &ws.Description, &ws.OwnerPrincipal, &ws.RootPath, &ws.CreatedAt, &ws.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		// Fall back to matching workspace by registered root_path or repo_bindings.mount_path.
		rows, qerr := d.db.Query(`
			SELECT DISTINCT w.id, w.name, w.description, w.owner_principal,
			       COALESCE(
			         (SELECT e.root_path FROM environments e WHERE e.workspace_id = w.id AND e.root_path <> '' ORDER BY e.created_at ASC LIMIT 1),
			         (SELECT rb.mount_path FROM repo_bindings rb WHERE rb.workspace_id = w.id AND rb.mount_path <> '' ORDER BY rb.created_at ASC LIMIT 1),
			         ''
			       ),
			       w.created_at, w.updated_at
			FROM workspaces w
			LEFT JOIN environments e ON e.workspace_id = w.id
			LEFT JOIN repo_bindings rb ON rb.workspace_id = w.id
			WHERE (e.root_path <> '' AND e.root_path = ?) OR (rb.mount_path <> '' AND rb.mount_path = ?)
			ORDER BY w.created_at ASC, w.id ASC`, key, key)
		if qerr != nil {
			return ResolvedRef{}, qerr
		}
		defer rows.Close()
		var matches []Workspace
		for rows.Next() {
			var m Workspace
			if serr := rows.Scan(&m.ID, &m.Name, &m.Description, &m.OwnerPrincipal, &m.RootPath, &m.CreatedAt, &m.UpdatedAt); serr != nil {
				return ResolvedRef{}, serr
			}
			matches = append(matches, m)
		}
		if rerr := rows.Err(); rerr != nil {
			return ResolvedRef{}, rerr
		}
		if len(matches) == 0 {
			return ResolvedRef{}, fmt.Errorf("workspace %q: %w", key, ErrNotFound)
		}
		ws = matches[0]
	} else if err != nil {
		return ResolvedRef{}, err
	}
	agents, err := d.workspaceAgents(ws.ID)
	if err != nil {
		return ResolvedRef{}, err
	}
	return ResolvedRef{Ref: ref, Kind: "workspace", ID: ws.ID, Canonical: "ws:" + ws.ID, Workspace: &ws, Agents: agents}, nil
}

// ResolveRef resolves C5 addresses (agent:, task:, ses:, ws:, tag:, link:<provider>/<entity_type>/<external_id> or link:<external_id>, spec:) and bare shorthand names.
func (d *DaemonStore) ResolveRef(ref string) (ResolvedRef, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ResolvedRef{}, fmt.Errorf("empty ref: %w", ErrNotFound)
	}
	if prefix, body, hasColon := strings.Cut(ref, ":"); hasColon {
		switch prefix {
		case "agent":
			return d.resolveAgentKey(body)
		case "task":
			t, err := d.GetTask(body)
			if err != nil {
				return ResolvedRef{}, err
			}
			return ResolvedRef{Ref: ref, Kind: "task", ID: t.ID, Canonical: "task:" + t.ID, Task: &t}, nil
		case "ses":
			s, err := d.GetSessionIndex(body)
			if errors.Is(err, sql.ErrNoRows) {
				return ResolvedRef{}, fmt.Errorf("session %q: %w", body, ErrNotFound)
			}
			if err != nil {
				return ResolvedRef{}, err
			}
			return ResolvedRef{Ref: ref, Kind: "session", ID: s.ID, Canonical: "ses:" + s.ID, Session: &s}, nil
		case "ws":
			return d.resolveWorkspaceKey(ref, body)
		case "tag":
			var tg Tag
			err := d.db.QueryRow(`SELECT name, context_md, created_at, updated_at FROM tags WHERE name = ?`, body).
				Scan(&tg.Name, &tg.ContextMD, &tg.CreatedAt, &tg.UpdatedAt)
			if errors.Is(err, sql.ErrNoRows) {
				return ResolvedRef{}, fmt.Errorf("tag %q: %w", body, ErrNotFound)
			}
			if err != nil {
				return ResolvedRef{}, err
			}
			agents, err := d.taggedAgents(tg.Name)
			if err != nil {
				return ResolvedRef{}, err
			}
			return ResolvedRef{Ref: ref, Kind: "tag", ID: tg.Name, Canonical: "tag:" + tg.Name, Tag: &tg, Agents: agents}, nil
		case "link":
			return d.resolveExternalLink(ref, body)
		case "spec":
			return ResolvedRef{}, fmt.Errorf("spec registry not yet implemented (%s): %w", ref, ErrNotFound)
		}
	}

	var found []ResolvedRef
	if agt, err := d.ResolveAgentTarget(ref, ResolveAgentTargetOpts{RequireExact: true}); err == nil {
		found = append(found, ResolvedRef{Ref: ref, Kind: "agent", ID: agt.ID, Canonical: "agent:" + agt.ID, Agent: &agt})
	} else if errors.Is(err, ErrAmbiguousRef) {
		return ResolvedRef{}, err
	}
	if len(found) == 0 {
		if s, err := d.GetSessionIndex(ref); err == nil {
			found = append(found, ResolvedRef{Ref: ref, Kind: "session", ID: s.ID, Canonical: "ses:" + s.ID, Session: &s})
		}
	}
	if wsRes, err := d.resolveWorkspaceKey(ref, ref); err == nil {
		found = append(found, wsRes)
	}
	var tg Tag
	if err := d.db.QueryRow(`SELECT name, context_md, created_at, updated_at FROM tags WHERE name = ?`, ref).
		Scan(&tg.Name, &tg.ContextMD, &tg.CreatedAt, &tg.UpdatedAt); err == nil {
		agents, aerr := d.taggedAgents(tg.Name)
		if aerr != nil {
			return ResolvedRef{}, aerr
		}
		found = append(found, ResolvedRef{Ref: ref, Kind: "tag", ID: tg.Name, Canonical: "tag:" + tg.Name, Tag: &tg, Agents: agents})
	}

	if len(found) == 0 {
		if agt, err := d.ResolveAgentTarget(ref, ResolveAgentTargetOpts{}); err == nil {
			return ResolvedRef{Ref: ref, Kind: "agent", ID: agt.ID, Canonical: "agent:" + agt.ID, Agent: &agt}, nil
		} else if errors.Is(err, ErrAmbiguousRef) {
			return ResolvedRef{}, err
		}
		return ResolvedRef{}, fmt.Errorf("ref %q: %w", ref, ErrNotFound)
	}
	if len(found) > 1 {
		return ResolvedRef{}, fmt.Errorf("ref %q matches %d entities: %w", ref, len(found), ErrAmbiguousRef)
	}
	return found[0], nil
}

func parseChronologicalTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts, true
	}
	if ts, err := time.Parse(time.RFC3339, s); err == nil {
		return ts, true
	}
	return time.Time{}, false
}

func compareOptionalTimestamps(a, b string) int {
	ta, oka := parseChronologicalTimestamp(a)
	tb, okb := parseChronologicalTimestamp(b)
	if oka && okb {
		if ta.Before(tb) {
			return -1
		}
		if tb.Before(ta) {
			return 1
		}
		return 0
	}
	if oka != okb {
		if oka {
			return -1
		}
		return 1
	}
	sa := strings.TrimSpace(a)
	sb := strings.TrimSpace(b)
	if sa == sb {
		return 0
	}
	if sa == "" {
		return 1
	}
	if sb == "" {
		return -1
	}
	if sa < sb {
		return -1
	}
	return 1
}

// SortTasksChronological returns a new slice with tasks ordered oldest-first
// (created_at ascending) using deterministic tie-breaking (updated_at,
// completed_at, id ascending) and stable ordering for exact ties.
// It never mutates the input slice.
func SortTasksChronological(tasks []Task) []Task {
	if tasks == nil {
		return nil
	}
	out := make([]Task, len(tasks))
	copy(out, tasks)
	if len(out) < 2 {
		return out
	}
	sort.SliceStable(out, func(i, j int) bool {
		if cmp := compareOptionalTimestamps(out[i].CreatedAt, out[j].CreatedAt); cmp != 0 {
			return cmp < 0
		}
		if cmp := compareOptionalTimestamps(out[i].UpdatedAt, out[j].UpdatedAt); cmp != 0 {
			return cmp < 0
		}
		if cmp := compareOptionalTimestamps(out[i].CompletedAt, out[j].CompletedAt); cmp != 0 {
			return cmp < 0
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return false
	})
	return out
}

// SortAgentEventsChronological returns a new slice with agent events ordered
// oldest-first (created_at ascending, then id ascending) without mutating the
// input slice.
func SortAgentEventsChronological(events []AgentEvent) []AgentEvent {
	if events == nil {
		return nil
	}
	out := make([]AgentEvent, len(events))
	copy(out, events)
	if len(out) < 2 {
		return out
	}
	sort.SliceStable(out, func(i, j int) bool {
		if cmp := compareOptionalTimestamps(out[i].CreatedAt, out[j].CreatedAt); cmp != 0 {
			return cmp < 0
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return false
	})
	return out
}
