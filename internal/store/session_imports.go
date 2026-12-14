package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const sessionImportsSchemaSQL = `
CREATE TABLE IF NOT EXISTS session_imports (
    id                 TEXT PRIMARY KEY,
    session_id         TEXT NOT NULL,
    bundle_sha256      TEXT NOT NULL,
    exporter_name      TEXT NOT NULL DEFAULT '',
    source_title       TEXT NOT NULL DEFAULT '',
    cut_turn_seq       INTEGER NOT NULL DEFAULT 0,
    cut_run_id         TEXT NOT NULL DEFAULT '',
    spec_pin           TEXT NOT NULL DEFAULT '',
    workspace_ref      TEXT NOT NULL DEFAULT '',
    importer_principal TEXT NOT NULL,
    imported_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_imports_session ON session_imports(session_id);
`

// SessionImport records immutable provenance for a session imported from a .tawlsession bundle.
type SessionImport struct {
	ID                string `json:"id"`
	SessionID         string `json:"session_id"`
	BundleSHA256      string `json:"bundle_sha256"`
	ExporterName      string `json:"exporter_name,omitempty"`
	SourceTitle       string `json:"source_title,omitempty"`
	CutTurnSeq        int    `json:"cut_turn_seq"`
	CutRunID          string `json:"cut_run_id,omitempty"`
	SpecPin           string `json:"spec_pin,omitempty"`
	WorkspaceRef      string `json:"workspace_ref,omitempty"`
	ImporterPrincipal string `json:"importer_principal"`
	ImportedAt        string `json:"imported_at"`
}

func migrateSessionImportsSchema(db *sql.DB) error {
	if _, err := db.Exec(sessionImportsSchemaSQL); err != nil {
		return fmt.Errorf("create session_imports schema: %w", err)
	}
	return nil
}

// RecordSessionImport persists provenance metadata for an imported session.
func (d *DaemonStore) RecordSessionImport(rec SessionImport) error {
	rec.SessionID = strings.TrimSpace(rec.SessionID)
	rec.BundleSHA256 = strings.ToLower(strings.TrimSpace(rec.BundleSHA256))
	rec.ImporterPrincipal = strings.TrimSpace(rec.ImporterPrincipal)
	if rec.SessionID == "" {
		return fmt.Errorf("record session import: session_id is required")
	}
	if rec.BundleSHA256 == "" {
		return fmt.Errorf("record session import: bundle_sha256 is required")
	}
	if rec.ImporterPrincipal == "" {
		return fmt.Errorf("record session import: importer_principal is required")
	}
	if strings.TrimSpace(rec.ID) == "" {
		rec.ID = "imp_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	}
	if strings.TrimSpace(rec.ImportedAt) == "" {
		rec.ImportedAt = nowUTC()
	}
	_, err := d.db.Exec(`
		INSERT INTO session_imports (
			id, session_id, bundle_sha256, exporter_name, source_title,
			cut_turn_seq, cut_run_id, spec_pin, workspace_ref, importer_principal, imported_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.SessionID, rec.BundleSHA256, rec.ExporterName, rec.SourceTitle,
		rec.CutTurnSeq, rec.CutRunID, rec.SpecPin, rec.WorkspaceRef, rec.ImporterPrincipal, rec.ImportedAt,
	)
	return err
}

// GetSessionImport returns the provenance record for an imported session.
func (d *DaemonStore) GetSessionImport(sessionID string) (SessionImport, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return SessionImport{}, fmt.Errorf("session import %q: %w", sessionID, ErrNotFound)
	}
	var rec SessionImport
	err := d.db.QueryRow(`
		SELECT id, session_id, bundle_sha256, exporter_name, source_title,
		       cut_turn_seq, cut_run_id, spec_pin, workspace_ref, importer_principal, imported_at
		FROM session_imports
		WHERE session_id = ?
		ORDER BY imported_at DESC
		LIMIT 1`, sid,
	).Scan(
		&rec.ID, &rec.SessionID, &rec.BundleSHA256, &rec.ExporterName, &rec.SourceTitle,
		&rec.CutTurnSeq, &rec.CutRunID, &rec.SpecPin, &rec.WorkspaceRef, &rec.ImporterPrincipal, &rec.ImportedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionImport{}, fmt.Errorf("session import %q: %w", sessionID, ErrNotFound)
	}
	return rec, err
}

// UpdateAgentSpecPin updates an agent's spec_ref and spec_pin in daemon.db.
func (d *DaemonStore) UpdateAgentSpecPin(agentID, specRef, specPin string, now time.Time) error {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return fmt.Errorf("update agent spec pin: agent_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, err := d.db.Exec(`
		UPDATE agents
		SET spec_ref = ?, spec_pin = ?, updated_at = ?
		WHERE id = ?`,
		strings.TrimSpace(specRef), strings.TrimSpace(specPin), formatLeaseTime(now), aid,
	)
	return err
}

// DeleteSessionRollback removes daemon.db rows created for a freshly created session
// when a multi-step import transaction fails before completion, leaving zero leftovers.
func (d *DaemonStore) DeleteSessionRollback(sessionID string) error {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return nil
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	wsID := "ws_" + sid
	envID := "env_" + sid
	stmts := []struct {
		query string
		arg   string
	}{
		{`DELETE FROM session_imports WHERE session_id = ?`, sid},
		{`DELETE FROM agent_events WHERE agent_id = ?`, sid},
		{`DELETE FROM workspace_mounts WHERE agent_id = ?`, sid},
		{`DELETE FROM environments WHERE id = ?`, envID},
		{`DELETE FROM repo_bindings WHERE workspace_id = ?`, wsID},
		{`DELETE FROM workspaces WHERE id = ?`, wsID},
		{`DELETE FROM agent_sessions WHERE agent_id = ?`, sid},
		{`DELETE FROM agents WHERE id = ?`, sid},
		{`DELETE FROM sessions_index WHERE id = ?`, sid},
	}
	for _, st := range stmts {
		if _, err := tx.Exec(st.query, st.arg); err != nil {
			return err
		}
	}
	return tx.Commit()
}
