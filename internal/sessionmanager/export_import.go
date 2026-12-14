package sessionmanager

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tchoi2/tawl/internal/authz"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/sessionbundle"
	"github.com/tchoi2/tawl/internal/store"
)

// Config returns a copy of the manager's active daemon configuration.
func (m *Manager) Config() config.Config {
	return m.cfg
}

// IsSessionRunning reports whether session id currently has an active in-flight turn.
func (m *Manager) IsSessionRunning(id string) bool {
	m.mu.Lock()
	act, ok := m.actors[strings.TrimSpace(id)]
	m.mu.Unlock()
	if !ok || act == nil {
		return false
	}
	return act.isRunning()
}

// CheckpointSessionDB runs a best-effort passive WAL checkpoint when session id is loaded
// and idle so a subsequent read-only export sees all committed pages cleanly.
func (m *Manager) CheckpointSessionDB(id string) error {
	m.mu.Lock()
	act, ok := m.actors[strings.TrimSpace(id)]
	m.mu.Unlock()
	if !ok || act == nil || act.isClosing() {
		return nil
	}
	if act.isRunning() {
		return sessionbundle.ErrSessionNotSettled
	}
	if !act.pinTrajectoryAccess(false) {
		return nil
	}
	defer act.trajWG.Done()
	_, _ = act.store.DB().Exec(`PRAGMA wal_checkpoint(PASSIVE);`)
	return nil
}

// CreateImportedSession creates a fresh private imported session through the normal
// Manager.CreateSession path with server-derived importer ownership and origin="import".
func (m *Manager) CreateImportedSession(params sessionbundle.CreateImportedSessionParams) (store.SessionMeta, error) {
	owner := strings.TrimSpace(params.OwnerPrincipal)
	if owner == "" {
		return store.SessionMeta{}, fmt.Errorf("%w: importer owner_principal is required", authz.ErrForbidden)
	}
	return m.CreateSession(CreateSessionReq{
		ID:                     params.ID,
		Title:                  params.Title,
		Kind:                   params.Kind,
		Cwd:                    params.Cwd,
		Model:                  params.Model,
		Effort:                 params.Effort,
		OwnerPrincipal:         owner,
		Visibility:             authz.VisibilityPrivate,
		SenderPrincipal:        owner,
		Origin:                 "import",
		ExistingWorktreePath:   params.WorktreePath,
		ExistingWorktreeBranch: params.WorktreeBranch,
	}, false)
}

// ImportSessionHistory inserts validated imported history into sessionID using
// SessionStore.ImportHistory and refreshes the daemon's sessions_index and agent state.
func (m *Manager) ImportSessionHistory(sessionID string, h store.ImportedHistory) error {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return err
	}
	if act.isRunning() {
		return sessionbundle.ErrSessionNotSettled
	}
	if !act.pinTrajectoryAccess(true) {
		return fmt.Errorf("session %q is closing", sessionID)
	}
	defer act.trajWG.Done()

	if err := act.store.ImportHistory(h); err != nil {
		return err
	}
	m.syncActorIndex(act)
	return nil
}

// RollbackImportedSession tears down a freshly created session and removes its session.db
// and daemon.db rows when an import fails mid-flight, leaving zero leftovers.
func (m *Manager) RollbackImportedSession(sessionID string) error {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return nil
	}
	m.mu.Lock()
	act, ok := m.actors[sid]
	if ok {
		act.mu.Lock()
		act.closing = true
		act.mu.Unlock()
	}
	m.mu.Unlock()

	if ok && act != nil {
		act.stop()
		act.trajWG.Wait()
		<-act.doneCh
		_ = act.store.ReleaseLease(m.holderID)
		_ = act.store.Close()
		m.mu.Lock()
		if cur, exists := m.actors[sid]; exists && cur == act {
			delete(m.actors, sid)
		}
		m.mu.Unlock()
		act.markClosed()
	}

	sessDir := filepath.Dir(m.cfg.SessionDBPath(sid))
	if sessDir != "" && sessDir != "." && sessDir != "/" {
		_ = os.RemoveAll(sessDir)
	}
	if m.daemon != nil {
		return m.daemon.DeleteSessionRollback(sid)
	}
	return nil
}

var _ sessionbundle.SessionCreator = (*Manager)(nil)
