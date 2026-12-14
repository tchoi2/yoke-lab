package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/authz"
)

const storeTimeLayout = "2006-01-02T15:04:05.000000000Z"

func formatStoreTime(now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return now.UTC().Format(storeTimeLayout)
}

func validateExternalAgentState(raw string) (AgentState, error) {
	s := AgentState(strings.ToLower(strings.TrimSpace(raw)))
	switch s {
	case AgentStateActive, AgentStateIdle, AgentStatePaused, AgentStateUnknown:
		return s, nil
	case AgentStateRetired:
		return "", fmt.Errorf("state %q cannot be set directly; use retire endpoint", raw)
	default:
		return "", fmt.Errorf("invalid agent state %q (expected active|idle|paused|unknown)", raw)
	}
}

func ValidateRetireChildPolicy(policy RetireChildPolicy) (RetireChildPolicy, error) {
	p := RetireChildPolicy(strings.ToLower(strings.TrimSpace(string(policy))))
	if p == "" {
		return RetireRejectIfActive, nil
	}
	switch p {
	case RetireRejectIfActive, RetireCascade, RetireReparentGrandparent:
		return p, nil
	default:
		return "", fmt.Errorf("invalid child_policy %q (expected reject_if_active|cascade_retire|reparent_to_grandparent)", policy)
	}
}

func ensureWorkspacePortableTx(tx *sql.Tx, agentID, name, cwd, wtPath, wtBranch, ownerPrincipal, nowStr string) error {
	rootPath := strings.TrimSpace(cwd)
	wtPath = strings.TrimSpace(wtPath)
	wtBranch = strings.TrimSpace(wtBranch)
	if wtPath != "" {
		rootPath = wtPath
	}
	if rootPath == "" {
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
		INSERT INTO workspaces (id, name, owner_principal, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(id) DO NOTHING`,
		wsID, name, owner, nowStr, nowStr,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO repo_bindings (workspace_id, mount_path, ref, mode, created_at)
		VALUES (?, ?, ?, 'rw', ?)
		ON CONFLICT(workspace_id, mount_path) DO NOTHING`,
		wsID, rootPath, wtBranch, nowStr,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO environments (id, workspace_id, kind, root_path, owner_principal, state, created_at, updated_at)
		VALUES (?, ?, 'local_dir', ?, ?, 'ready', ?, ?)
		ON CONFLICT(id) DO NOTHING`,
		envID, wsID, rootPath, owner, nowStr, nowStr,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO workspace_mounts (
			agent_id, workspace_id, environment_id, isolation_level, access_mode, active, created_at, updated_at
		) VALUES (?, ?, ?, ?, 'rw', 1, ?, ?)`,
		agentID, wsID, envID, iso, nowStr, nowStr,
	); err != nil {
		return err
	}
	return nil
}

// RegisterExternalAgent registers an externally-run harness process in the control-plane registry.
func (d *DaemonStore) RegisterExternalAgent(req RegisterExternalAgentReq, now time.Time) (AgentDetail, error) {
	harness := strings.TrimSpace(req.Harness)
	if harness == "" {
		return AgentDetail{}, fmt.Errorf("harness is required")
	}
	if req.PID < 0 {
		return AgentDetail{}, fmt.Errorf("pid must be non-negative")
	}

	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = uuid.NewString()
	} else if strings.ContainsAny(id, "/ \t\r\n") {
		return AgentDetail{}, fmt.Errorf("invalid agent id %q (must not contain '/' or whitespace)", id)
	}
	parentID := strings.TrimSpace(req.ParentID)
	if parentID == id {
		return AgentDetail{}, fmt.Errorf("agent %q cannot be its own parent", id)
	}

	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "external"
	}
	state := AgentStateActive
	if strings.TrimSpace(req.State) != "" {
		var err error
		state, err = validateExternalAgentState(req.State)
		if err != nil {
			return AgentDetail{}, err
		}
	}
	name := strings.TrimSpace(req.Name)
	if err := ValidateAgentName(name, id); err != nil {
		return AgentDetail{}, err
	}
	if name == "" {
		name = id
	}
	charter := strings.TrimSpace(req.Charter)
	if charter == "" {
		charter = name
	}

	nowStr := formatStoreTime(now)
	procID := "proc_" + uuid.NewString()

	tx, err := d.db.Begin()
	if err != nil {
		return AgentDetail{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var existing int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM agents WHERE id = ?`, id).Scan(&existing); err != nil {
		return AgentDetail{}, err
	}
	if existing > 0 {
		return AgentDetail{}, fmt.Errorf("agent %q already exists: %w", id, ErrConflict)
	}

	owner := strings.TrimSpace(req.OwnerPrincipal)
	if parentID != "" {
		var parentOwner string
		if err := tx.QueryRow(`SELECT owner_principal FROM agents WHERE id = ?`, parentID).Scan(&parentOwner); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return AgentDetail{}, fmt.Errorf("parent agent %q: %w", parentID, ErrNotFound)
			}
			return AgentDetail{}, err
		}
		// Children always inherit their parent's owner_principal.
		if strings.TrimSpace(parentOwner) != "" {
			owner = strings.TrimSpace(parentOwner)
		}
	}
	if owner == "" {
		owner = authz.DaemonOwner()
	}
	vis := authz.NormalizeVisibility(req.Visibility)

	if _, err := tx.Exec(`
		INSERT INTO agents (
			id, name, kind, charter, active_session_id, harness, origin, owner_principal, visibility, state, blocked, created_at, updated_at, retired_at
		) VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, ?, 0, ?, ?, '')`,
		id, name, kind, charter, harness, AgentOriginExternal, owner, vis, string(state), nowStr, nowStr,
	); err != nil {
		return AgentDetail{}, err
	}

	if _, err := tx.Exec(`
		INSERT INTO processes (
			id, agent_id, session_id, harness, native_session_id, host, pid, tmux_target, started_at, last_seen_at, ended_at
		) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, '')`,
		procID, id, harness, strings.TrimSpace(req.NativeSessionID), strings.TrimSpace(req.Host),
		req.PID, strings.TrimSpace(req.TmuxTarget), nowStr, nowStr,
	); err != nil {
		return AgentDetail{}, err
	}

	if parentID != "" {
		for _, et := range []EdgeType{EdgeSpawnedBy, EdgeReportsTo} {
			if _, err := tx.Exec(`
				INSERT INTO agent_edges (from_agent_id, to_agent_id, edge_type, valid_from, valid_to)
				VALUES (?, ?, ?, ?, '')`,
				id, parentID, string(et), nowStr,
			); err != nil {
				return AgentDetail{}, err
			}
		}
	}

	if strings.TrimSpace(req.Cwd) != "" || strings.TrimSpace(req.WorktreePath) != "" {
		if err := ensureWorkspacePortableTx(tx, id, name, req.Cwd, req.WorktreePath, req.WorktreeBranch, owner, nowStr); err != nil {
			return AgentDetail{}, err
		}
	}

	for _, rawTag := range req.Tags {
		tg := strings.TrimSpace(rawTag)
		if tg == "" {
			continue
		}
		if _, err := tx.Exec(`
			INSERT INTO tags (name, context_md, created_at, updated_at)
			VALUES (?, '', ?, ?)
			ON CONFLICT(name) DO NOTHING`,
			tg, nowStr, nowStr,
		); err != nil {
			return AgentDetail{}, err
		}
		if _, err := tx.Exec(`
			INSERT INTO agent_tags (agent_id, tag_name, created_at)
			VALUES (?, ?, ?)
			ON CONFLICT(agent_id, tag_name) DO NOTHING`,
			id, tg, nowStr,
		); err != nil {
			return AgentDetail{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return AgentDetail{}, err
	}
	return d.GetAgentDetail(id)
}

// UpdateExternalAgent applies heartbeat and metadata updates to an externally-registered agent.
func (d *DaemonStore) UpdateExternalAgent(id string, patch ExternalAgentPatch, now time.Time) (AgentDetail, error) {
	if patch.PID != nil && *patch.PID < 0 {
		return AgentDetail{}, fmt.Errorf("pid must be non-negative")
	}
	var parsedState *AgentState
	if patch.State != nil {
		st, err := validateExternalAgentState(*patch.State)
		if err != nil {
			return AgentDetail{}, err
		}
		parsedState = &st
	}

	nowStr := formatStoreTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return AgentDetail{}, err
	}
	defer func() { _ = tx.Rollback() }()

	a, err := scanAgent(tx.QueryRow(`SELECT `+agentSelectCols+` FROM agents WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return AgentDetail{}, fmt.Errorf("agent %q: %w", id, ErrNotFound)
	}
	if err != nil {
		return AgentDetail{}, err
	}
	if a.Origin != AgentOriginExternal {
		return AgentDetail{}, fmt.Errorf("agent %q: %w", id, ErrManagedAgent)
	}
	if a.State == AgentStateRetired {
		return AgentDetail{}, fmt.Errorf("agent %q is retired and cannot be updated", id)
	}

	if patch.Name != nil {
		if trimmed := strings.TrimSpace(*patch.Name); trimmed != "" {
			if err := ValidateAgentName(trimmed, id); err != nil {
				return AgentDetail{}, err
			}
			a.Name = trimmed
		}
	}
	if parsedState != nil {
		a.State = *parsedState
	}
	if patch.Blocked != nil {
		a.Blocked = *patch.Blocked
	}
	if patch.Charter != nil {
		a.Charter = strings.TrimSpace(*patch.Charter)
	}

	var procID, procHost, procTmux, procNative string
	var procPID int
	perr := tx.QueryRow(`
		SELECT id, host, pid, tmux_target, native_session_id
		FROM processes
		WHERE agent_id = ? AND ended_at = ''
		ORDER BY started_at DESC, id DESC
		LIMIT 1`, id).Scan(&procID, &procHost, &procPID, &procTmux, &procNative)

	if perr != nil && !errors.Is(perr, sql.ErrNoRows) {
		return AgentDetail{}, perr
	}
	if perr == nil {
		if patch.Host != nil {
			procHost = strings.TrimSpace(*patch.Host)
		}
		if patch.PID != nil {
			procPID = *patch.PID
		}
		if patch.TmuxTarget != nil {
			procTmux = strings.TrimSpace(*patch.TmuxTarget)
		}
		if patch.NativeSessionID != nil {
			procNative = strings.TrimSpace(*patch.NativeSessionID)
		}
		if _, err := tx.Exec(`
			UPDATE processes
			SET host = ?, pid = ?, tmux_target = ?, native_session_id = ?, last_seen_at = ?
			WHERE id = ?`,
			procHost, procPID, procTmux, procNative, nowStr, procID,
		); err != nil {
			return AgentDetail{}, err
		}
	} else {
		hasProcInfo := patch.Host != nil || patch.PID != nil || patch.TmuxTarget != nil || patch.NativeSessionID != nil
		setsLiveState := parsedState != nil && (*parsedState == AgentStateActive || *parsedState == AgentStateIdle)
		if hasProcInfo || setsLiveState {
			if parsedState == nil && a.State == AgentStateUnknown {
				a.State = AgentStateActive
			}
			newProcID := "proc_" + uuid.NewString()
			var host, tmuxTarget, nativeID string
			var pid int
			prevErr := tx.QueryRow(`
				SELECT host, pid, tmux_target, native_session_id
				FROM processes
				WHERE agent_id = ?
				ORDER BY started_at DESC, id DESC
				LIMIT 1`, id).Scan(&host, &pid, &tmuxTarget, &nativeID)
			if prevErr != nil && !errors.Is(prevErr, sql.ErrNoRows) {
				return AgentDetail{}, prevErr
			}
			if patch.Host != nil {
				host = strings.TrimSpace(*patch.Host)
			}
			if patch.PID != nil {
				pid = *patch.PID
			}
			if patch.TmuxTarget != nil {
				tmuxTarget = strings.TrimSpace(*patch.TmuxTarget)
			}
			if patch.NativeSessionID != nil {
				nativeID = strings.TrimSpace(*patch.NativeSessionID)
			}
			if _, err := tx.Exec(`
				INSERT INTO processes (
					id, agent_id, session_id, harness, native_session_id, host, pid, tmux_target, started_at, last_seen_at, ended_at
				) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, '')`,
				newProcID, id, a.Harness, nativeID, host, pid, tmuxTarget, nowStr, nowStr,
			); err != nil {
				return AgentDetail{}, err
			}
		}
	}

	if _, err := tx.Exec(`
		UPDATE agents
		SET name = ?, state = ?, blocked = ?, charter = ?, updated_at = ?
		WHERE id = ?`,
		a.Name, string(a.State), boolInt(a.Blocked), a.Charter, nowStr, id,
	); err != nil {
		return AgentDetail{}, err
	}

	if err := tx.Commit(); err != nil {
		return AgentDetail{}, err
	}
	return d.GetAgentDetail(id)
}

// SweepStaleExternalProcesses marks expired or dead local external processes ended and their agents 'unknown'.
// It never probes pidAlive for remote hosts (host != "" && host != localHost).
func (d *DaemonStore) SweepStaleExternalProcesses(localHost string, heartbeatTTL time.Duration, pidAlive func(int) bool, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatStoreTime(now)
	localHost = strings.TrimSpace(localHost)

	rows, err := d.db.Query(`
		SELECT p.id, p.agent_id, p.host, p.pid, p.last_seen_at
		FROM processes p
		JOIN agents a ON a.id = p.agent_id
		WHERE a.origin = ?
		  AND a.state <> ?
		  AND p.ended_at = ''`,
		AgentOriginExternal, string(AgentStateRetired),
	)
	if err != nil {
		return 0, err
	}

	type candidate struct {
		procID     string
		agentID    string
		host       string
		pid        int
		lastSeenAt string
	}
	var openProcs []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.procID, &c.agentID, &c.host, &c.pid, &c.lastSeenAt); err != nil {
			_ = rows.Close()
			return 0, err
		}
		openProcs = append(openProcs, c)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()

	var stale []candidate
	for _, c := range openProcs {
		isStale := false
		if heartbeatTTL > 0 {
			if ts, perr := time.Parse(time.RFC3339Nano, c.lastSeenAt); perr == nil {
				if now.Sub(ts) > heartbeatTTL {
					isStale = true
				}
			}
		}
		if !isStale && pidAlive != nil && c.pid > 0 {
			h := strings.TrimSpace(c.host)
			isLocal := h == "" || (localHost != "" && h == localHost)
			if isLocal && !pidAlive(c.pid) {
				isStale = true
			}
		}
		if isStale {
			stale = append(stale, c)
		}
	}

	if len(stale) == 0 {
		return 0, nil
	}

	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	swept := 0
	affectedAgents := map[string]struct{}{}
	for _, c := range stale {
		// Optimistic concurrency guard: skip if a heartbeat updated last_seen_at after our read.
		res, err := tx.Exec(`
			UPDATE processes
			SET ended_at = ?
			WHERE id = ? AND ended_at = '' AND last_seen_at = ?`,
			nowStr, c.procID, c.lastSeenAt,
		)
		if err != nil {
			return 0, err
		}
		if n, rerr := res.RowsAffected(); rerr == nil && n > 0 {
			swept++
			affectedAgents[c.agentID] = struct{}{}
		}
	}

	for agentID := range affectedAgents {
		if _, err := tx.Exec(`
			UPDATE agents
			SET state = ?, updated_at = ?
			WHERE id = ?
			  AND origin = ?
			  AND state <> ?
			  AND NOT EXISTS (
				SELECT 1 FROM processes WHERE agent_id = ? AND ended_at = ''
			  )`,
			string(AgentStateUnknown), nowStr, agentID, AgentOriginExternal, string(AgentStateRetired), agentID,
		); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return swept, nil
}

// RetireAgent permanently retires an agent enforcing D1.5 child_policy semantics in a single transaction.
func (d *DaemonStore) RetireAgent(id string, childPolicy RetireChildPolicy, now time.Time) (Agent, error) {
	policy, err := ValidateRetireChildPolicy(childPolicy)
	if err != nil {
		return Agent{}, err
	}
	nowStr := formatStoreTime(now)

	tx, err := d.db.Begin()
	if err != nil {
		return Agent{}, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec(`UPDATE agents SET updated_at = updated_at WHERE id = ?`, id)
	if err != nil {
		return Agent{}, err
	}
	if n, rerr := res.RowsAffected(); rerr != nil {
		return Agent{}, rerr
	} else if n == 0 {
		return Agent{}, fmt.Errorf("agent %q: %w", id, ErrNotFound)
	}

	type activeChildEdge struct {
		edgeID  int64
		childID string
	}
	queryActiveChildren := func(parentID string) ([]activeChildEdge, error) {
		rows, err := tx.Query(`
			SELECT e.id, e.from_agent_id
			FROM agent_edges e
			JOIN agents c ON c.id = e.from_agent_id
			WHERE e.to_agent_id = ?
			  AND e.edge_type = ?
			  AND e.valid_to = ''
			  AND c.state <> ?
			ORDER BY e.id ASC`,
			parentID, string(EdgeReportsTo), string(AgentStateRetired),
		)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []activeChildEdge
		for rows.Next() {
			var ce activeChildEdge
			if err := rows.Scan(&ce.edgeID, &ce.childID); err != nil {
				return nil, err
			}
			out = append(out, ce)
		}
		return out, rows.Err()
	}

	retireOne := func(agentID string) error {
		var curState string
		var budgetUSD, totalCostUSD, allocatedChildUSD float64
		if err := tx.QueryRow(`
			SELECT state, budget_usd, total_cost_usd, allocated_child_budget_usd
			FROM agents
			WHERE id = ?`, agentID,
		).Scan(&curState, &budgetUSD, &totalCostUSD, &allocatedChildUSD); err != nil {
			return err
		}
		if AgentState(curState) == AgentStateRetired {
			// Idempotent: never return carved budget twice for an already-retired agent.
			return nil
		}
		if AgentState(curState) == AgentStateHeld {
			return fmt.Errorf("agent %q: %w", agentID, ErrAgentHeld)
		}
		var holdCount int
		if herr := tx.QueryRow(`SELECT COUNT(1) FROM agent_holds WHERE agent_id = ?`, agentID).Scan(&holdCount); herr != nil {
			return herr
		}
		if holdCount > 0 {
			return fmt.Errorf("agent %q: %w", agentID, ErrAgentHeld)
		}

		unspent := budgetUSD - totalCostUSD - allocatedChildUSD
		if unspent < 0 {
			unspent = 0
		}
		if unspent > 0 {
			var parentID string
			perr := tx.QueryRow(`
				SELECT to_agent_id
				FROM agent_edges
				WHERE from_agent_id = ? AND edge_type = ? AND valid_to = ''
				LIMIT 1`, agentID, string(EdgeReportsTo),
			).Scan(&parentID)
			if errors.Is(perr, sql.ErrNoRows) {
				perr = tx.QueryRow(`
					SELECT to_agent_id
					FROM agent_edges
					WHERE from_agent_id = ? AND edge_type = ?
					ORDER BY id DESC
					LIMIT 1`, agentID, string(EdgeSpawnedBy),
				).Scan(&parentID)
			}
			if perr != nil && !errors.Is(perr, sql.ErrNoRows) {
				return perr
			}
			if parentID != "" {
				if _, err := tx.Exec(`
					UPDATE agents
					SET allocated_child_budget_usd = CASE
					        WHEN allocated_child_budget_usd > ? THEN allocated_child_budget_usd - ?
					        ELSE 0.0
					    END,
					    updated_at = ?
					WHERE id = ?`,
					unspent, unspent, nowStr, parentID,
				); err != nil {
					return err
				}
			}
		}

		if _, err := tx.Exec(`
			UPDATE agents
			SET state = ?,
			    retired_at = CASE WHEN retired_at <> '' THEN retired_at ELSE ? END,
			    blocked = 0,
			    blocked_kind = '',
			    blocked_payload_json = '',
			    blocked_at = '',
			    idle_warm_until = '',
			    updated_at = ?
			WHERE id = ?`,
			string(AgentStateRetired), nowStr, nowStr, agentID,
		); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM agent_holds WHERE agent_id = ?`, agentID); err != nil {
			return err
		}
		if _, err := tx.Exec(`
			UPDATE processes
			SET ended_at = ?
			WHERE agent_id = ? AND ended_at = ''`,
			nowStr, agentID,
		); err != nil {
			return err
		}
		if _, err := tx.Exec(`
			UPDATE sessions_index
			SET archived = 1, updated_at = ?
			WHERE id = ? AND archived = 0`,
			nowStr, agentID,
		); err != nil {
			return err
		}
		if _, err := tx.Exec(`
			UPDATE wake_timers
			SET fired_at = ?
			WHERE agent_id = ? AND fired_at = ''`,
			nowStr, agentID,
		); err != nil {
			return err
		}
		if _, err := tx.Exec(`
			UPDATE approvals
			SET resolved_at = ?, decision = 'canceled'
			WHERE agent_id = ? AND resolved_at = ''`,
			nowStr, agentID,
		); err != nil {
			return err
		}
		if _, err := tx.Exec(`
			UPDATE agent_sessions
			SET status = 'closed', ended_at = ?, updated_at = ?
			WHERE agent_id = ? AND status = 'active'`,
			nowStr, nowStr, agentID,
		); err != nil {
			return err
		}
		return nil
	}

	switch policy {
	case RetireRejectIfActive:
		children, err := queryActiveChildren(id)
		if err != nil {
			return Agent{}, err
		}
		if len(children) > 0 {
			return Agent{}, fmt.Errorf("agent %q has %d active children: %w", id, len(children), ErrActiveChildren)
		}
		if err := retireOne(id); err != nil {
			return Agent{}, err
		}

	case RetireCascade:
		visited := map[string]bool{id: true}
		queue := []string{id}
		order := []string{id}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			// Walk all open reports_to children (even if an intermediate node was already retired) so no active descendant is missed.
			rows, err := tx.Query(`
				SELECT e.from_agent_id
				FROM agent_edges e
				WHERE e.to_agent_id = ?
				  AND e.edge_type = ?
				  AND e.valid_to = ''
				ORDER BY e.id ASC`,
				cur, string(EdgeReportsTo),
			)
			if err != nil {
				return Agent{}, err
			}
			var next []string
			for rows.Next() {
				var cid string
				if err := rows.Scan(&cid); err != nil {
					_ = rows.Close()
					return Agent{}, err
				}
				if !visited[cid] {
					visited[cid] = true
					next = append(next, cid)
				}
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return Agent{}, err
			}
			_ = rows.Close()
			queue = append(queue, next...)
			order = append(order, next...)
		}
		// Retire bottom-up (leaves first) so child unspent carved budget returns to parent
		// before parent computes its own unspent budget to return to grandparent.
		for i := len(order) - 1; i >= 0; i-- {
			if err := retireOne(order[i]); err != nil {
				return Agent{}, err
			}
		}

	case RetireReparentGrandparent:
		var grandparentID string
		gerr := tx.QueryRow(`
			SELECT to_agent_id
			FROM agent_edges
			WHERE from_agent_id = ?
			  AND edge_type = ?
			  AND valid_to = ''
			LIMIT 1`,
			id, string(EdgeReportsTo),
		).Scan(&grandparentID)
		if gerr != nil && !errors.Is(gerr, sql.ErrNoRows) {
			return Agent{}, gerr
		}

		children, err := queryActiveChildren(id)
		if err != nil {
			return Agent{}, err
		}
		for _, ch := range children {
			// Close the existing edge to preserve immutable edge history (D1.3); never update to_agent_id in place.
			if _, err := tx.Exec(`UPDATE agent_edges SET valid_to = ? WHERE id = ?`, nowStr, ch.edgeID); err != nil {
				return Agent{}, err
			}
			if grandparentID != "" && grandparentID != ch.childID {
				if _, err := tx.Exec(`
					INSERT INTO agent_edges (from_agent_id, to_agent_id, edge_type, valid_from, valid_to)
					VALUES (?, ?, ?, ?, '')`,
					ch.childID, grandparentID, string(EdgeReportsTo), nowStr,
				); err != nil {
					return Agent{}, err
				}
			}
		}
		if err := retireOne(id); err != nil {
			return Agent{}, err
		}
	}

	retired, err := scanAgent(tx.QueryRow(`SELECT `+agentSelectCols+` FROM agents WHERE id = ?`, id))
	if err != nil {
		return Agent{}, err
	}
	if err := tx.Commit(); err != nil {
		return Agent{}, err
	}
	return retired, nil
}

// ListActiveExternalProcesses lists all open processes belonging to non-retired external agents.
func (d *DaemonStore) ListActiveExternalProcesses() ([]ExternalProcessView, error) {
	rows, err := d.db.Query(`
		SELECT a.id, a.name, a.kind, a.harness, a.state, a.origin, a.blocked, a.updated_at,
		       p.native_session_id, p.host, p.pid, p.tmux_target, p.started_at, p.last_seen_at,
		       COALESCE(e.root_path, ''),
		       COALESCE((SELECT rb.ref FROM repo_bindings rb WHERE rb.workspace_id = wm.workspace_id ORDER BY rb.id ASC LIMIT 1), '')
		FROM processes p
		JOIN agents a ON a.id = p.agent_id
		LEFT JOIN workspace_mounts wm ON wm.agent_id = a.id AND wm.active = 1
		LEFT JOIN environments e ON e.id = wm.environment_id
		WHERE a.origin = ?
		  AND a.state <> ?
		  AND p.ended_at = ''
		ORDER BY p.last_seen_at DESC, a.updated_at DESC`,
		AgentOriginExternal, string(AgentStateRetired),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []ExternalProcessView{}
	for rows.Next() {
		var v ExternalProcessView
		var stateStr, origin string
		var blocked int
		if err := rows.Scan(
			&v.AgentID, &v.Name, &v.Kind, &v.Harness, &stateStr, &origin, &blocked, &v.UpdatedAt,
			&v.NativeSessionID, &v.Host, &v.PID, &v.TmuxTarget, &v.StartedAt, &v.LastSeenAt,
			&v.Cwd, &v.WorktreeBranch,
		); err != nil {
			return nil, err
		}
		v.State = AgentState(stateStr)
		v.StateSource = stateSourceForOrigin(origin)
		v.Blocked = blocked != 0
		out = append(out, v)
	}
	return out, rows.Err()
}
