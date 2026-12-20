package sessionmanager

import (
	"fmt"
	"strings"

	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/store"
)

// GetSessionConfig returns the persisted SessionConfig for sessionID (using the live
// actor when loaded, or opening session.db read-only otherwise).
func (m *Manager) GetSessionConfig(sessionID string) (store.SessionConfig, error) {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return store.SessionConfig{}, fmt.Errorf("session id is required")
	}
	m.mu.Lock()
	act, ok := m.actors[id]
	m.mu.Unlock()
	if ok && act != nil && act.store != nil {
		return act.store.GetSessionConfig()
	}
	st, err := store.OpenSessionStoreReadOnly(m.cfg.SessionDBPath(id))
	if err != nil {
		return store.SessionConfig{}, err
	}
	defer st.Close()
	return st.GetSessionConfig()
}

// PutSessionBlob stores an immutable binary blob (e.g., uploaded image attachment)
// inside the session's SQLite blobs table and returns its SHA-256 hex digest.
func (m *Manager) PutSessionBlob(sessionID, mimeType string, data []byte) (string, error) {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return "", err
	}
	return act.store.PutBlob(mimeType, data)
}

// CheckSessionEnclaveAccess enforces the two-way local-only enclave seal across
// inter-session tools (`session_send`, `session_message`, `session_followup`,
// `session_inspect`, `session_read`):
//   1. Non-enclave sessions (e.g. `cloud_agy` or `local_default`) CANNOT read or message
//      a `local_only_airlock` target session (prevents cloud exfiltration of vault transcripts).
//   2. A `local_only_airlock` session CANNOT read or message a `cloud_agy` target session
//      (prevents sensitive enclave data from being pushed into a cloud session).
func (m *Manager) CheckSessionEnclaveAccess(callerSessionID, callerEgress, targetSessionID string) error {
	targetID := strings.TrimSpace(targetSessionID)
	if targetID == "" || targetID == strings.TrimSpace(callerSessionID) {
		return nil
	}
	targetCfg, err := m.GetSessionConfig(targetID)
	if err != nil {
		// If target doesn't exist yet or isn't a session DB, let downstream resolver handle it.
		return nil
	}
	callerClass := strings.ToLower(strings.TrimSpace(callerEgress))
	targetClass := strings.ToLower(strings.TrimSpace(targetCfg.EngineClass))

	if targetClass == store.EngineClassLocalOnlyAirlock && callerClass != store.EngineClassLocalOnlyAirlock {
		return fmt.Errorf(
			"%w: session %q (%s) is blocked from reading or messaging local_only_airlock enclave session %q",
			store.ErrPolicyViolation, callerSessionID, callerClass, targetID,
		)
	}
	if callerClass == store.EngineClassLocalOnlyAirlock && targetClass == store.EngineClassCloudAgy {
		return fmt.Errorf(
			"%w: local_only_airlock enclave session %q is blocked from interacting with cloud_agy session %q (use ask_cloud_counsel for scrubbed lookups)",
			store.ErrPolicyViolation, callerSessionID, targetID,
		)
	}
	return nil
}

func (m *Manager) validateAllowedVaults(requested []string) error {
	allowed := store.NormalizeVaultIDs(m.cfg.AILab.AllowedVaults)
	if len(allowed) == 0 {
		if m.cfg.AILab.LocalOnly {
			return fmt.Errorf("%w: this account has no vaults configured (cannot attach %v)", store.ErrPolicyViolation, requested)
		}
		return nil
	}
	allowSet := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		allowSet[a] = struct{}{}
	}
	for _, vid := range requested {
		if _, ok := allowSet[vid]; !ok {
			return fmt.Errorf("%w: vault %q is not authorized for account %q (allowed: %v)", store.ErrPolicyViolation, vid, m.cfg.AILab.Owner, allowed)
		}
	}
	return nil
}

func (m *Manager) preferredLocalModel(catalog []provider.ModelSpec) string {
	for _, spec := range catalog {
		if store.IsLocalModelID(spec.ID) && spec.Available {
			return spec.ID
		}
	}
	for _, spec := range catalog {
		if store.IsLocalModelID(spec.ID) {
			return spec.ID
		}
	}
	return "local/qwen3-moe"
}
