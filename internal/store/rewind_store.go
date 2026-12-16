package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// RecordTurnCheckpoint records one completed turn boundary for an agent session under the leader fence.
// When cp.TurnNumber <= 0, the next monotonic 1-based turn number for (agent_id, session_id) is assigned.
func (d *DaemonStore) RecordTurnCheckpoint(fence LeaderFence, cp TurnCheckpoint, now time.Time) (TurnCheckpoint, error) {
	cp.AgentID = strings.TrimSpace(cp.AgentID)
	if cp.AgentID == "" {
		return TurnCheckpoint{}, fmt.Errorf("record turn checkpoint: agent_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	if strings.TrimSpace(cp.CreatedAt) == "" {
		cp.CreatedAt = nowStr
	}

	tx, err := d.db.Begin()
	if err != nil {
		return TurnCheckpoint{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return TurnCheckpoint{}, err
	}

	cp.SessionID = strings.TrimSpace(cp.SessionID)
	if cp.SessionID == "" {
		_ = tx.QueryRow(`SELECT active_session_id FROM agents WHERE id = ?`, cp.AgentID).Scan(&cp.SessionID)
	}
	if cp.TurnNumber <= 0 {
		var maxTurn int
		if err := tx.QueryRow(`
			SELECT COALESCE(MAX(turn_number), 0)
			FROM agent_turn_checkpoints
			WHERE agent_id = ? AND session_id = ?`,
			cp.AgentID, cp.SessionID,
		).Scan(&maxTurn); err != nil {
			return TurnCheckpoint{}, err
		}
		cp.TurnNumber = maxTurn + 1
	}

	res, err := tx.Exec(`
		INSERT INTO agent_turn_checkpoints (
			agent_id, session_id, native_session_id, task_id, turn_number,
			prompt, snapshot_id, workspace_id, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cp.AgentID, cp.SessionID, strings.TrimSpace(cp.NativeSessionID),
		strings.TrimSpace(cp.TaskID), cp.TurnNumber, cp.Prompt,
		strings.TrimSpace(cp.SnapshotID), strings.TrimSpace(cp.WorkspaceID), cp.CreatedAt,
	)
	if err != nil {
		return TurnCheckpoint{}, err
	}
	cp.ID, _ = res.LastInsertId()

	if err := tx.Commit(); err != nil {
		return TurnCheckpoint{}, err
	}
	return cp, nil
}

// ListTurnCheckpoints returns recorded turn checkpoints newest-first for agentID.
// When sessionID is empty, it defaults to the agent's current active_session_id.
func (d *DaemonStore) ListTurnCheckpoints(agentID, sessionID string, limit int) ([]TurnCheckpoint, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return nil, fmt.Errorf("list turn checkpoints: agent_id is required")
	}
	if limit <= 0 {
		limit = 100
	}
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		_ = d.db.QueryRow(`SELECT active_session_id FROM agents WHERE id = ?`, aid).Scan(&sid)
	}

	var (
		rows *sql.Rows
		err  error
	)
	if sid != "" {
		rows, err = d.db.Query(`
			SELECT id, agent_id, session_id, native_session_id, task_id, turn_number,
			       prompt, snapshot_id, workspace_id, created_at
			FROM agent_turn_checkpoints
			WHERE agent_id = ? AND session_id = ?
			ORDER BY turn_number DESC, id DESC
			LIMIT ?`, aid, sid, limit)
	} else {
		rows, err = d.db.Query(`
			SELECT id, agent_id, session_id, native_session_id, task_id, turn_number,
			       prompt, snapshot_id, workspace_id, created_at
			FROM agent_turn_checkpoints
			WHERE agent_id = ?
			ORDER BY turn_number DESC, id DESC
			LIMIT ?`, aid, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []TurnCheckpoint{}
	for rows.Next() {
		var cp TurnCheckpoint
		if err := rows.Scan(
			&cp.ID, &cp.AgentID, &cp.SessionID, &cp.NativeSessionID, &cp.TaskID,
			&cp.TurnNumber, &cp.Prompt, &cp.SnapshotID, &cp.WorkspaceID, &cp.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, cp)
	}
	return out, rows.Err()
}

// SwitchAgentSessionFenced atomically switches an agent's active session under the leader fence.
// When ReactivateExisting is true, NewSessionID is reactivated (used for Undo); otherwise a new
// session row is inserted with parent_session_id=FromSessionID (used for Conversation rewind).
// When CopyTurnCheckpointsUpTo > 0, turn checkpoints 1..N from FromSessionID are copied to NewSessionID.
func (d *DaemonStore) SwitchAgentSessionFenced(fence LeaderFence, req SwitchSessionReq, now time.Time) (AgentSession, error) {
	aid := strings.TrimSpace(req.AgentID)
	newSID := strings.TrimSpace(req.NewSessionID)
	if aid == "" || newSID == "" {
		return AgentSession{}, fmt.Errorf("switch agent session: agent_id and new_session_id are required")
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

	var harness, specPin, curActiveSID, curState string
	if err := tx.QueryRow(`SELECT harness, spec_pin, active_session_id, state FROM agents WHERE id = ?`, aid).
		Scan(&harness, &specPin, &curActiveSID, &curState); errors.Is(err, sql.ErrNoRows) {
		return AgentSession{}, fmt.Errorf("agent %q: %w", aid, ErrNotFound)
	} else if err != nil {
		return AgentSession{}, err
	}
	if AgentState(curState) == AgentStateRetired {
		return AgentSession{}, fmt.Errorf("agent %q is retired: %w", aid, ErrConflict)
	}
	if AgentState(curState) == AgentStateHeld {
		return AgentSession{}, fmt.Errorf("agent %q: %w", aid, ErrAgentHeld)
	}

	fromSID := strings.TrimSpace(req.FromSessionID)
	if fromSID == "" {
		fromSID = strings.TrimSpace(curActiveSID)
	}

	// Close any currently active session rows for this agent (keeping all their data intact).
	if _, err := tx.Exec(`
		UPDATE agent_sessions
		SET status = 'closed', ended_at = CASE WHEN ended_at = '' THEN ? ELSE ended_at END, updated_at = ?
		WHERE agent_id = ? AND status = 'active' AND id <> ?`,
		nowStr, nowStr, aid, newSID,
	); err != nil {
		return AgentSession{}, err
	}

	var result AgentSession
	if req.ReactivateExisting {
		res, err := tx.Exec(`
			UPDATE agent_sessions
			SET status = 'active', ended_at = '', updated_at = ?
			WHERE id = ? AND agent_id = ?`,
			nowStr, newSID, aid,
		)
		if err != nil {
			return AgentSession{}, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			// Fallback: if the original session row wasn't yet in agent_sessions, create it cleanly.
			nativeID := strings.TrimSpace(req.NativeSessionID)
			if _, err := tx.Exec(`
				INSERT INTO agent_sessions (
					id, agent_id, harness, native_session_id, spec_pin, status, recorded_tokens,
					rollover_summary, parent_session_id, idempotency_key, created_at, updated_at, ended_at
				) VALUES (?, ?, ?, ?, ?, 'active', 0, '', '', '', ?, ?, '')`,
				newSID, aid, harness, nativeID, specPin, nowStr, nowStr,
			); err != nil {
				return AgentSession{}, err
			}
		}
	} else {
		nativeID := strings.TrimSpace(req.NativeSessionID)
		if _, err := tx.Exec(`
			INSERT INTO agent_sessions (
				id, agent_id, harness, native_session_id, spec_pin, status, recorded_tokens,
				rollover_summary, parent_session_id, idempotency_key, created_at, updated_at, ended_at
			) VALUES (?, ?, ?, ?, ?, 'active', 0, '', ?, '', ?, ?, '')
			ON CONFLICT(id) DO UPDATE SET
				native_session_id = CASE WHEN excluded.native_session_id <> '' THEN excluded.native_session_id ELSE agent_sessions.native_session_id END,
				status = 'active',
				ended_at = '',
				updated_at = excluded.updated_at`,
			newSID, aid, harness, nativeID, specPin, fromSID, nowStr, nowStr,
		); err != nil {
			return AgentSession{}, err
		}
	}

	if _, err := tx.Exec(`UPDATE agents SET active_session_id = ?, updated_at = ? WHERE id = ?`, newSID, nowStr, aid); err != nil {
		return AgentSession{}, err
	}

	if req.CopyTurnCheckpointsUpTo > 0 && fromSID != "" && fromSID != newSID {
		nativeID := strings.TrimSpace(req.NativeSessionID)
		if _, err := tx.Exec(`
			INSERT INTO agent_turn_checkpoints (
				agent_id, session_id, native_session_id, task_id, turn_number,
				prompt, snapshot_id, workspace_id, created_at
			)
			SELECT agent_id, ?, ?, task_id, turn_number, prompt, snapshot_id, workspace_id, created_at
			FROM agent_turn_checkpoints
			WHERE agent_id = ? AND session_id = ? AND turn_number <= ?
			ORDER BY turn_number ASC, id ASC`,
			newSID, nativeID, aid, fromSID, req.CopyTurnCheckpointsUpTo,
		); err != nil {
			return AgentSession{}, err
		}
	}

	if err := tx.QueryRow(`
		SELECT id, agent_id, harness, native_session_id, spec_pin, status, recorded_tokens,
		       rollover_summary, parent_session_id, idempotency_key, created_at, updated_at, ended_at
		FROM agent_sessions WHERE id = ?`, newSID,
	).Scan(
		&result.ID, &result.AgentID, &result.Harness, &result.NativeSessionID, &result.SpecPin,
		&result.Status, &result.RecordedTokens, &result.RolloverSummary, &result.ParentSessionID,
		&result.IdempotencyKey, &result.CreatedAt, &result.UpdatedAt, &result.EndedAt,
	); err != nil {
		return AgentSession{}, err
	}

	if err := tx.Commit(); err != nil {
		return AgentSession{}, err
	}
	return result, nil
}

// RecordRewindCheckpoint durably persists a rewind checkpoint under the leader fence.
func (d *DaemonStore) RecordRewindCheckpoint(fence LeaderFence, cp RewindCheckpoint, now time.Time) (RewindCheckpoint, error) {
	cp.AgentID = strings.TrimSpace(cp.AgentID)
	if cp.AgentID == "" {
		return RewindCheckpoint{}, fmt.Errorf("record rewind checkpoint: agent_id is required")
	}
	cp.Mode = strings.ToLower(strings.TrimSpace(cp.Mode))
	if cp.Mode != "code" && cp.Mode != "conversation" && cp.Mode != "both" {
		return RewindCheckpoint{}, fmt.Errorf("record rewind checkpoint: invalid mode %q", cp.Mode)
	}
	if strings.TrimSpace(cp.ID) == "" {
		cp.ID = "rwd_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	if strings.TrimSpace(cp.CreatedAt) == "" {
		cp.CreatedAt = nowStr
	}

	tx, err := d.db.Begin()
	if err != nil {
		return RewindCheckpoint{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return RewindCheckpoint{}, err
	}

	if _, err := tx.Exec(`
		INSERT INTO agent_rewinds (
			id, agent_id, mode, target_turn, target_snapshot_id,
			from_snapshot_id, to_snapshot_id,
			from_session_id, to_session_id,
			from_native_session, to_native_session,
			discarded_unsnap, pre_undo_snapshot_id, created_at, undone_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cp.ID, cp.AgentID, cp.Mode, cp.TargetTurn, strings.TrimSpace(cp.TargetSnapshotID),
		strings.TrimSpace(cp.FromSnapshotID), strings.TrimSpace(cp.ToSnapshotID),
		strings.TrimSpace(cp.FromSessionID), strings.TrimSpace(cp.ToSessionID),
		strings.TrimSpace(cp.FromNativeSession), strings.TrimSpace(cp.ToNativeSession),
		boolInt(cp.DiscardedUnsnap), strings.TrimSpace(cp.PreUndoSnapshotID), cp.CreatedAt, strings.TrimSpace(cp.UndoneAt),
	); err != nil {
		return RewindCheckpoint{}, err
	}

	if err := tx.Commit(); err != nil {
		return RewindCheckpoint{}, err
	}
	return cp, nil
}

func scanRewindCheckpoint(scanner interface{ Scan(...any) error }) (RewindCheckpoint, error) {
	var cp RewindCheckpoint
	var disc int
	err := scanner.Scan(
		&cp.ID, &cp.AgentID, &cp.Mode, &cp.TargetTurn, &cp.TargetSnapshotID,
		&cp.FromSnapshotID, &cp.ToSnapshotID,
		&cp.FromSessionID, &cp.ToSessionID,
		&cp.FromNativeSession, &cp.ToNativeSession,
		&disc, &cp.PreUndoSnapshotID, &cp.CreatedAt, &cp.UndoneAt,
	)
	cp.DiscardedUnsnap = disc != 0
	return cp, err
}

const rewindSelectCols = `id, agent_id, mode, target_turn, target_snapshot_id,
	from_snapshot_id, to_snapshot_id,
	from_session_id, to_session_id,
	from_native_session, to_native_session,
	discarded_unsnap, pre_undo_snapshot_id, created_at, undone_at`

// GetLatestUndoableRewind returns the newest non-undone rewind checkpoint for agentID.
func (d *DaemonStore) GetLatestUndoableRewind(agentID string) (RewindCheckpoint, bool, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return RewindCheckpoint{}, false, fmt.Errorf("get latest undoable rewind: agent_id is required")
	}
	row := d.db.QueryRow(`
		SELECT `+rewindSelectCols+`
		FROM agent_rewinds
		WHERE agent_id = ? AND undone_at = ''
		ORDER BY created_at DESC, rowid DESC
		LIMIT 1`, aid)
	cp, err := scanRewindCheckpoint(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RewindCheckpoint{}, false, nil
	}
	if err != nil {
		return RewindCheckpoint{}, false, err
	}
	return cp, true, nil
}

// ListRewindCheckpoints returns rewind checkpoints for agentID newest-first.
func (d *DaemonStore) ListRewindCheckpoints(agentID string, limit int) ([]RewindCheckpoint, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return nil, fmt.Errorf("list rewind checkpoints: agent_id is required")
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.db.Query(`
		SELECT `+rewindSelectCols+`
		FROM agent_rewinds
		WHERE agent_id = ?
		ORDER BY created_at DESC, rowid DESC
		LIMIT ?`, aid, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RewindCheckpoint{}
	for rows.Next() {
		cp, serr := scanRewindCheckpoint(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, cp)
	}
	return out, rows.Err()
}

// GetLatestUndoneRewind returns the most recently undone rewind checkpoint for agentID
// (so the user can redo/restore back to its pre_undo_snapshot_id or to_session_id).
func (d *DaemonStore) GetLatestUndoneRewind(agentID string) (RewindCheckpoint, bool, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return RewindCheckpoint{}, false, fmt.Errorf("get latest undone rewind: agent_id is required")
	}
	row := d.db.QueryRow(`
		SELECT `+rewindSelectCols+`
		FROM agent_rewinds
		WHERE agent_id = ? AND undone_at <> ''
		ORDER BY undone_at DESC, rowid DESC
		LIMIT 1`, aid)
	cp, err := scanRewindCheckpoint(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RewindCheckpoint{}, false, nil
	}
	if err != nil {
		return RewindCheckpoint{}, false, err
	}
	return cp, true, nil
}

// MarkRewindUndone marks a rewind checkpoint as undone under the leader fence and
// durably records preUndoSnapshotID so the undo itself can be reversed/redone.
func (d *DaemonStore) MarkRewindUndone(fence LeaderFence, rewindID, preUndoSnapshotID string, now time.Time) error {
	rid := strings.TrimSpace(rewindID)
	if rid == "" {
		return fmt.Errorf("mark rewind undone: rewind_id is required")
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
	res, err := tx.Exec(
		`UPDATE agent_rewinds SET undone_at = ?, pre_undo_snapshot_id = ? WHERE id = ? AND undone_at = ''`,
		nowStr, strings.TrimSpace(preUndoSnapshotID), rid,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("rewind %q not found or already undone: %w", rid, ErrNotFound)
	}
	return tx.Commit()
}

// TruncateForkedSessionDBAtTurn prepares a freshly VACUUM-ed isolated session.db copy at dstPath
// so it represents a clean fork at the end of turn atTurn (keeping turns 1..atTurn and preserving
// all append-only triggers on the finished DB). The source session.db is NEVER modified.
func TruncateForkedSessionDBAtTurn(dstPath, dstSessionID string, atTurn int) error {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dstPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open forked session db: %w", err)
	}
	db.SetMaxOpenConns(1)

	runTruncate := func() error {
		defer db.Close()

		if atTurn <= 0 {
			_, err := db.Exec(`UPDATE session_meta SET id = ?`, dstSessionID)
			return err
		}

		// Enumerate distinct positive turn_group_ids for root in ascending order.
		rows, err := db.Query(`
			SELECT DISTINCT turn_group_id
			FROM messages
			WHERE agent_id = 'root' AND turn_group_id > 0
			ORDER BY turn_group_id ASC`)
		if err != nil {
			return fmt.Errorf("list turn groups in forked session: %w", err)
		}
		var groups []int64
		for rows.Next() {
			var g int64
			if serr := rows.Scan(&g); serr != nil {
				_ = rows.Close()
				return serr
			}
			groups = append(groups, g)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()

		if len(groups) < atTurn {
			return fmt.Errorf("turn %d not found in session (has %d turns): %w", atTurn, len(groups), ErrNotFound)
		}
		cutTurnGroup := groups[atTurn-1]

		var maxPreservedMsgID int64
		if err := db.QueryRow(`
			SELECT COALESCE(MAX(id), 0)
			FROM messages
			WHERE agent_id = 'root' AND turn_group_id > 0 AND turn_group_id <= ?`, cutTurnGroup,
		).Scan(&maxPreservedMsgID); err != nil {
			return err
		}

		var lastPreservedRunSeq int64
		_ = db.QueryRow(`
			SELECT COALESCE(MAX(r.created_seq), 0)
			FROM runs r
			WHERE r.id IN (SELECT DISTINCT run_id FROM messages WHERE id <= ? AND run_id <> '')`,
			maxPreservedMsgID,
		).Scan(&lastPreservedRunSeq)

		dropRunsSet := make(map[string]bool)
		if rRows, rerr := db.Query(`SELECT DISTINCT run_id FROM messages WHERE id > ? AND run_id <> ''`, maxPreservedMsgID); rerr == nil {
			for rRows.Next() {
				var rid string
				if rRows.Scan(&rid) == nil && rid != "" {
					dropRunsSet[rid] = true
				}
			}
			_ = rRows.Close()
		}
		if lastPreservedRunSeq > 0 {
			if rRows, rerr := db.Query(`SELECT id FROM runs WHERE created_seq > ?`, lastPreservedRunSeq); rerr == nil {
				for rRows.Next() {
					var rid string
					if rRows.Scan(&rid) == nil && rid != "" {
						dropRunsSet[rid] = true
					}
				}
				_ = rRows.Close()
			}
		}
		dropRunIDs := make([]string, 0, len(dropRunsSet))
		for rid := range dropRunsSet {
			dropRunIDs = append(dropRunIDs, rid)
		}

		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		// Temporarily drop append-only triggers strictly on this newly created isolated fork DB.
		dropTriggers := []string{
			`DROP TRIGGER IF EXISTS trg_messages_no_delete`,
			`DROP TRIGGER IF EXISTS trg_compactions_no_delete`,
			`DROP TRIGGER IF EXISTS trg_tool_executions_no_delete`,
			`DROP TRIGGER IF EXISTS trg_steps_no_delete`,
			`DROP TRIGGER IF EXISTS trg_runs_no_delete`,
			`DROP TRIGGER IF EXISTS trg_submissions_no_delete`,
			`DROP TRIGGER IF EXISTS trg_trajectory_events_no_delete`,
			`DROP TRIGGER IF EXISTS trg_steps_immutable_settled`,
			`DROP TRIGGER IF EXISTS trg_runs_immutable_settled`,
			`DROP TRIGGER IF EXISTS trg_submissions_immutable_settled`,
			`DROP TRIGGER IF EXISTS trg_trajectory_events_no_update`,
		}
		for _, stmt := range dropTriggers {
			if _, err := tx.Exec(stmt); err != nil {
				return err
			}
		}

		// Reset compacted_by_id on preserved messages if their compaction is being removed.
		if _, err := tx.Exec(`
			UPDATE messages
			SET compacted_by_id = 0
			WHERE id <= ? AND compacted_by_id IN (
				SELECT id FROM compactions
				WHERE up_to_message_id > ? OR summary_message_id > ?
			)`, maxPreservedMsgID, maxPreservedMsgID, maxPreservedMsgID); err != nil {
			return err
		}
		if _, err := tx.Exec(`
			DELETE FROM compactions
			WHERE up_to_message_id > ? OR summary_message_id > ?`,
			maxPreservedMsgID, maxPreservedMsgID); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM messages WHERE id > ?`, maxPreservedMsgID); err != nil {
			return err
		}

		if len(dropRunIDs) > 0 {
			ph := make([]string, len(dropRunIDs))
			args := make([]any, len(dropRunIDs))
			for i, rid := range dropRunIDs {
				ph[i] = "?"
				args[i] = rid
			}
			inClause := strings.Join(ph, ",")
			if _, err := tx.Exec(`DELETE FROM compactions WHERE run_id IN (`+inClause+`)`, args...); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM tool_executions WHERE run_id IN (`+inClause+`)`, args...); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM steps WHERE run_id IN (`+inClause+`)`, args...); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM runs WHERE id IN (`+inClause+`)`, args...); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM submissions WHERE consumed_run IN (`+inClause+`)`, args...); err != nil {
				return err
			}
		}

		if _, err := tx.Exec(`DELETE FROM submissions WHERE state IN ('queued', 'running')`); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM trajectory_events WHERE turn_seq > ?`, atTurn); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE session_meta SET id = ?`, dstSessionID); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE session_lease SET active = 0, dirty = 0`); err != nil {
			return err
		}

		return tx.Commit()
	}

	if err := runTruncate(); err != nil {
		return err
	}

	// Re-open via OpenSessionStore to restore all append-only triggers and 0600 permissions,
	// and verify zero foreign-key violations on the forked database.
	reopened, err := OpenSessionStore(dstPath)
	if err != nil {
		return fmt.Errorf("reopen forked session db: %w", err)
	}
	defer reopened.Close()

	fkRows, err := reopened.DB().Query(`PRAGMA foreign_key_check`)
	if err != nil {
		return fmt.Errorf("foreign_key_check on forked session db: %w", err)
	}
	hasFKViolation := fkRows.Next()
	_ = fkRows.Close()
	if hasFKViolation {
		return fmt.Errorf("forked session db failed foreign_key_check")
	}
	return nil
}

// ListReferencedSnapshotIDs returns every workspace snapshot ID still referenced by durable
// control-plane state for agentID: the environment's last snapshot, every turn checkpoint,
// every rewind checkpoint (target, from, to, and pre-undo), and every task snapshot.
// Snapshot retention must never prune an ID returned here.
func (d *DaemonStore) ListReferencedSnapshotIDs(agentID string) ([]string, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return nil, fmt.Errorf("list referenced snapshots: agent_id is required")
	}
	queries := []string{
		`SELECT e.last_snapshot_id FROM environments e
		   JOIN workspace_mounts m ON m.environment_id = e.id WHERE m.agent_id = ?1`,
		`SELECT e.last_promoted_snapshot_id FROM environments e
		   JOIN workspace_mounts m ON m.environment_id = e.id WHERE m.agent_id = ?1`,
		`SELECT snapshot_id FROM agent_turn_checkpoints WHERE agent_id = ?1`,
		`SELECT target_snapshot_id FROM agent_rewinds WHERE agent_id = ?1`,
		`SELECT from_snapshot_id FROM agent_rewinds WHERE agent_id = ?1`,
		`SELECT to_snapshot_id FROM agent_rewinds WHERE agent_id = ?1`,
		`SELECT pre_undo_snapshot_id FROM agent_rewinds WHERE agent_id = ?1`,
		`SELECT snapshot_id FROM tasks WHERE agent_id = ?1`,
	}
	seen := map[string]bool{}
	var out []string
	for _, q := range queries {
		rows, err := d.db.Query(q, aid)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if serr := rows.Scan(&id); serr != nil {
				_ = rows.Close()
				return nil, serr
			}
			id = strings.TrimSpace(id)
			if id != "" && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
		if rerr := rows.Err(); rerr != nil {
			_ = rows.Close()
			return nil, rerr
		}
		_ = rows.Close()
	}
	return out, nil
}

// BackfillTurnSnapshotFenced records a late-verified snapshot on the turn checkpoint and task
// row of taskID that were committed without one (a turn whose boundary snapshot was
// deferred by a transient driver loss), so /rewind can target that turn. It only fills
// rows whose snapshot_id is still empty and reports how many checkpoints were updated.
func (d *DaemonStore) BackfillTurnSnapshotFenced(fence LeaderFence, agentID, taskID, snapshotID, workspaceID string, now time.Time) (int64, error) {
	aid, tid, sid := strings.TrimSpace(agentID), strings.TrimSpace(taskID), strings.TrimSpace(snapshotID)
	if aid == "" || tid == "" || sid == "" {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := assertLeaderFenceTx(tx, fence, nowStr); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`
		UPDATE agent_turn_checkpoints
		SET snapshot_id = ?, workspace_id = CASE WHEN workspace_id = '' THEN ? ELSE workspace_id END
		WHERE agent_id = ? AND task_id = ? AND snapshot_id = ''`,
		sid, strings.TrimSpace(workspaceID), aid, tid)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if _, err := tx.Exec(`UPDATE tasks SET snapshot_id = ? WHERE id = ? AND agent_id = ? AND snapshot_id = ''`, sid, tid, aid); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}
