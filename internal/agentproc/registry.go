package agentproc

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
)

const (
	// EnvAgentProcess is injected into every managed harness and Mode A bash subprocess as a secondary marker.
	EnvAgentProcess = "YOKE_AGENT_PROCESS"
	// EnvAgentToken holds a per-worker/per-shell random hex token registered in agentproc while active.
	EnvAgentToken = "YOKE_AGENT_TOKEN"
	// EnvAgentID records the owning agent/session identifier inside the harness subprocess environment.
	EnvAgentID = "YOKE_AGENT_ID"
)

// PeerCred describes OS kernel peer credentials obtained from a Unix domain socket
// (SO_PEERCRED on Linux; LOCAL_PEERCRED/LOCAL_PEERPID on macOS).
type PeerCred struct {
	UID       uint32
	GID       uint32
	PID       int
	StartTime uint64 // Linux /proc/<pid>/stat field 22 captured at accept to pin against PID reuse
	Valid     bool
}

// BlockedHarnessEnvVars lists API discovery, credential, and nested-session environment variables
// stripped from every managed harness and Mode A bash subprocess environment.
var BlockedHarnessEnvVars = []string{
	"YOKE_SOCKET",
	"YOKE_INGEST_SOCKET",
	"YOKE_TOKEN",
	"YOKE_AUTH_TOKEN",
	"YOKE_CONFIG",
	"YOKE_HOME",
	"YOKE_DATA_DIR",
	"YOKE_SERVER",
	"YOKE_WSD_TOKEN",
	"YOKE_WSD_INGEST_SOCKET",
	"OPENCODE_SERVER_PASSWORD",
	"TMUX",
	"TMUX_PANE",
	"CLAUDECODE",
	EnvAgentProcess,
	EnvAgentToken,
	EnvAgentID,
}

// CrossHarnessCredEnvVars lists provider API keys, harness server passwords, and daemon API
// credentials that MUST NEVER cross between harnesses during cross-harness delegation or rollover.
var CrossHarnessCredEnvVars = []string{
	"OPENCODE_SERVER_PASSWORD",
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
	"GEMINI_API_KEY",
	"GOOGLE_API_KEY",
	"LOCAL_API_KEY",
	"AGY_LLM_GATEWAY_API_KEY",
	"YOKE_TOKEN",
	"YOKE_AUTH_TOKEN",
	"YOKE_SOCKET",
	"YOKE_INGEST_SOCKET",
	"YOKE_AGENT_TOKEN",
	"YOKE_AGENT_PROCESS",
	"YOKE_AGENT_ID",
	"YOKE_CONFIG",
	"YOKE_HOME",
	"YOKE_DATA_DIR",
	"YOKE_SERVER",
	"YOKE_WSD_TOKEN",
	"YOKE_WSD_INGEST_SOCKET",
}

// StripCrossHarnessCreds returns a cloned env map with all cross-harness provider keys,
// server passwords, and daemon API tokens removed.
func StripCrossHarnessCreds(env map[string]string) map[string]string {
	if len(env) == 0 {
		return nil
	}
	blocked := make(map[string]bool, len(CrossHarnessCredEnvVars)+len(BlockedHarnessEnvVars))
	for _, k := range CrossHarnessCredEnvVars {
		blocked[k] = true
	}
	for _, k := range BlockedHarnessEnvVars {
		blocked[k] = true
	}
	out := make(map[string]string, len(env))
	for k, v := range env {
		if blocked[k] {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

var (
	regMu  sync.RWMutex
	pids   = make(map[int]string)
	tokens = make(map[string]string)
)

// RegisterPID tracks a live managed harness or Mode A bash subprocess PID for agent ancestry detection.
func RegisterPID(pid int, agentID string) {
	if pid <= 0 {
		return
	}
	regMu.Lock()
	pids[pid] = strings.TrimSpace(agentID)
	regMu.Unlock()
}

// UnregisterPID removes an exited subprocess PID from the live agent process registry.
func UnregisterPID(pid int) {
	if pid <= 0 {
		return
	}
	regMu.Lock()
	delete(pids, pid)
	regMu.Unlock()
}

// SnapshotPIDs returns a copy of all currently tracked live agent/harness PIDs.
func SnapshotPIDs() map[int]string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make(map[int]string, len(pids))
	for pid, aid := range pids {
		out[pid] = aid
	}
	return out
}

// GenerateToken returns a fresh 32-byte cryptographically random hex token for a harness/bash subprocess.
func GenerateToken() string {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(raw[:])
}

// RegisterToken binds a per-worker/per-shell random marker token to agentID while active.
func RegisterToken(tok, agentID string) {
	t := strings.TrimSpace(tok)
	if t == "" {
		return
	}
	regMu.Lock()
	tokens[t] = strings.TrimSpace(agentID)
	regMu.Unlock()
}

// UnregisterToken revokes a per-worker/per-shell marker token on subprocess exit.
func UnregisterToken(tok string) {
	t := strings.TrimSpace(tok)
	if t == "" {
		return
	}
	regMu.Lock()
	delete(tokens, t)
	regMu.Unlock()
}

// LookupToken checks whether tok is a currently active registered agent process token.
func LookupToken(tok string) (string, bool) {
	t := strings.TrimSpace(tok)
	if t == "" {
		return "", false
	}
	regMu.RLock()
	aid, ok := tokens[t]
	regMu.RUnlock()
	return aid, ok
}

// SnapshotTokens returns a copy of all currently registered active agent token values
// for in-process secret scrubbing (never logged or persisted).
func SnapshotTokens() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	if len(tokens) == 0 {
		return nil
	}
	out := make([]string, 0, len(tokens))
	for tok := range tokens {
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

// SanitizeHarnessEnv constructs a clean subprocess environment that:
//  1. Strips all BlockedHarnessEnvVars (YOKE_SOCKET, YOKE_TOKEN, YOKE_AUTH_TOKEN, YOKE_CONFIG,
//     YOKE_HOME, YOKE_DATA_DIR, YOKE_SERVER, TMUX, TMUX_PANE, CLAUDECODE) and extraBlocked from
//     both baseEnv and extra.
//  2. Injects YOKE_AGENT_PROCESS=1, YOKE_AGENT_TOKEN, and YOKE_AGENT_ID AFTER extra so Policy.Env
//     cannot strip or spoof the marker env vars.
func SanitizeHarnessEnv(baseEnv []string, extra map[string]string, extraBlocked []string, agentID, agentToken string) []string {
	blocked := make(map[string]bool, len(BlockedHarnessEnvVars)+len(extraBlocked))
	for _, k := range BlockedHarnessEnvVars {
		blocked[k] = true
	}
	for _, k := range extraBlocked {
		if tk := strings.TrimSpace(k); tk != "" {
			blocked[tk] = true
		}
	}

	merged := make(map[string]string, len(baseEnv)+len(extra)+3)
	for _, kv := range baseEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || blocked[k] {
			continue
		}
		merged[k] = v
	}
	for k, v := range extra {
		if blocked[k] {
			continue
		}
		merged[k] = v
	}

	merged[EnvAgentProcess] = "1"
	if tok := strings.TrimSpace(agentToken); tok != "" {
		merged[EnvAgentToken] = tok
	}
	if aid := strings.TrimSpace(agentID); aid != "" {
		merged[EnvAgentID] = aid
	}

	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}
