package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/authz"
)

// TODO(W10/team-mode): include owner_principal in the deterministic workspace ID hash
// (e.g. sha256(ownerPrincipal + "\x00" + canonicalPath)) before enabling multi-user shared
// daemons so two owners binding the same path do not collide on a single workspace row.
func deterministicWorktreeWorkspaceID(canonicalPath string) string {
	sum := sha256.Sum256([]byte(canonicalPath))
	return "ws_wt_" + hex.EncodeToString(sum[:8])
}

// EnsureWorktreeWorkspace idempotently registers a canonical git worktree path as a
// yoke workspace owned by the daemon's local UID principal.
func (d *DaemonStore) EnsureWorktreeWorkspace(canonicalPath, name, branch string, now time.Time) (Workspace, bool, error) {
	return d.EnsureWorktreeWorkspaceForOwner(canonicalPath, name, branch, authz.DaemonOwner(), now)
}

// EnsureWorktreeWorkspaceForOwner idempotently registers a canonical git worktree path as a
// yoke workspace (reusing any existing workspace already bound to canonicalPath via
// repo_bindings.mount_path or environments.root_path).
func (d *DaemonStore) EnsureWorktreeWorkspaceForOwner(canonicalPath, name, branch, ownerPrincipal string, now time.Time) (Workspace, bool, error) {
	canon := strings.TrimSpace(canonicalPath)
	if canon == "" {
		return Workspace{}, false, fmt.Errorf("canonical worktree path is required")
	}
	owner := strings.TrimSpace(ownerPrincipal)
	if owner == "" {
		owner = authz.DaemonOwner()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := formatLeaseTime(now)
	wsName := strings.TrimSpace(name)
	if wsName == "" {
		wsName = filepath.Base(canon)
	}
	br := strings.TrimSpace(branch)

	tx, err := d.db.Begin()
	if err != nil {
		return Workspace{}, false, err
	}
	defer func() { _ = tx.Rollback() }()

	// Reuse any existing workspace already bound to canonicalPath.
	var ws Workspace
	err = tx.QueryRow(`
		SELECT w.id, w.name, w.description, w.owner_principal, w.created_at, w.updated_at
		FROM workspaces w
		LEFT JOIN repo_bindings rb ON rb.workspace_id = w.id
		LEFT JOIN environments e ON e.workspace_id = w.id
		WHERE (rb.mount_path <> '' AND rb.mount_path = ?)
		   OR (e.root_path <> '' AND e.root_path = ?)
		ORDER BY w.created_at ASC, w.id ASC
		LIMIT 1`, canon, canon,
	).Scan(&ws.ID, &ws.Name, &ws.Description, &ws.OwnerPrincipal, &ws.CreatedAt, &ws.UpdatedAt)
	if err == nil {
		ws.RootPath = canon
		if _, err := tx.Exec(`
			INSERT INTO repo_bindings (workspace_id, mount_path, ref, mode, created_at)
			VALUES (?, ?, ?, 'rw', ?)
			ON CONFLICT(workspace_id, mount_path) DO UPDATE SET
				ref = CASE WHEN excluded.ref <> '' THEN excluded.ref ELSE repo_bindings.ref END`,
			ws.ID, canon, br, nowStr,
		); err != nil {
			return Workspace{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return Workspace{}, false, err
		}
		return ws, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Workspace{}, false, err
	}

	wsID := deterministicWorktreeWorkspaceID(canon)
	res, err := tx.Exec(`
		INSERT INTO workspaces (id, name, description, owner_principal, created_at, updated_at)
		VALUES (?, ?, 'git worktree', ?, ?, ?)
		ON CONFLICT(id) DO NOTHING`,
		wsID, wsName, owner, nowStr, nowStr,
	)
	if err != nil {
		return Workspace{}, false, err
	}
	rowsAffected, _ := res.RowsAffected()
	created := rowsAffected > 0

	if _, err := tx.Exec(`
		INSERT INTO repo_bindings (workspace_id, mount_path, ref, mode, created_at)
		VALUES (?, ?, ?, 'rw', ?)
		ON CONFLICT(workspace_id, mount_path) DO UPDATE SET
			ref = CASE WHEN excluded.ref <> '' THEN excluded.ref ELSE repo_bindings.ref END`,
		wsID, canon, br, nowStr,
	); err != nil {
		return Workspace{}, false, err
	}

	if err := tx.QueryRow(`
		SELECT id, name, description, owner_principal, created_at, updated_at
		FROM workspaces WHERE id = ?`, wsID,
	).Scan(&ws.ID, &ws.Name, &ws.Description, &ws.OwnerPrincipal, &ws.CreatedAt, &ws.UpdatedAt); err != nil {
		return Workspace{}, false, err
	}
	ws.RootPath = canon

	if err := tx.Commit(); err != nil {
		return Workspace{}, false, err
	}
	return ws, created, nil
}

// ListAgentsByWorktreePath returns detailed records for all agents bound to canonicalPath
// via active workspace mounts (environments.root_path or repo_bindings.mount_path) or
// legacy sessions_index.worktree_path, ordered oldest-first for deterministic reuse.
func (d *DaemonStore) ListAgentsByWorktreePath(canonicalPath string, includeRetired bool) ([]AgentDetail, error) {
	canon := strings.TrimSpace(canonicalPath)
	if canon == "" {
		return nil, nil
	}
	query := `
		SELECT DISTINCT a.id, a.created_at
		FROM agents a
		LEFT JOIN workspace_mounts wm ON wm.agent_id = a.id AND wm.active = 1
		LEFT JOIN environments e ON e.id = wm.environment_id
		LEFT JOIN repo_bindings rb ON rb.workspace_id = wm.workspace_id
		LEFT JOIN sessions_index s ON s.agent_id = a.id
		WHERE (
			(e.root_path <> '' AND e.root_path = ?)
			OR (rb.mount_path <> '' AND rb.mount_path = ?)
			OR (s.worktree_path <> '' AND s.worktree_path = ?)
		)`
	if !includeRetired {
		query += ` AND a.state <> 'retired'`
	}
	query += ` ORDER BY a.created_at ASC, a.id ASC`

	rows, err := d.db.Query(query, canon, canon, canon)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id, createdAt string
		if serr := rows.Scan(&id, &createdAt); serr != nil {
			_ = rows.Close()
			return nil, serr
		}
		ids = append(ids, id)
	}
	if rerr := rows.Err(); rerr != nil {
		_ = rows.Close()
		return nil, rerr
	}
	_ = rows.Close()

	out := make([]AgentDetail, 0, len(ids))
	for _, id := range ids {
		det, derr := d.GetAgentDetail(id)
		if derr != nil {
			return nil, derr
		}
		out = append(out, det)
	}
	return out, nil
}
