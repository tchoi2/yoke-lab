package agentproc

import (
	"sort"
	"strings"
)

// jailHostEnvAllowlist is the ONLY set of daemon (host) environment variables a
// jailed harness inherits, besides names matching jailHostEnvPrefixAllowlist.
// Everything else the daemon happens to hold (cloud credentials, provider keys,
// custom gateway keys, FOO_SECRET-style variables, ...) is dropped.
var jailHostEnvAllowlist = []string{
	"PATH", "LANG", "TERM", "COLORTERM", "TZ", "USER", "LOGNAME", "SHELL", "NO_COLOR",
}

// jailHostEnvPrefixAllowlist lists prefixes of inherited host variables (locale).
var jailHostEnvPrefixAllowlist = []string{"LC_"}

// JailEnvSpec describes the inputs of JailHarnessEnv.
type JailEnvSpec struct {
	// HostEnv is the daemon environment (normally os.Environ()). Only the strict
	// allowlist plus HostPassthrough is read from it.
	HostEnv []string
	// HostPassthrough names additional host variables an adapter deliberately
	// forwards (a documented Zone 1 gap, never a default). They are still subject
	// to the blocked list.
	HostPassthrough []string
	// PolicyEnv is the spec's Policy.Env (explicit operator intent). It layers over
	// the host allowlist and is subject to the blocked list.
	PolicyEnv map[string]string
	// SealedEnv are adapter-set variables (HOME, CLAUDE_CONFIG_DIR, base URL,
	// placeholder key, proxy and CA vars, ...). They are applied after PolicyEnv and
	// are not blocked, so Policy.Env can neither override nor strip them.
	SealedEnv map[string]string
	// ExtraBlocked is merged with BlockedHarnessEnvVars and the configured
	// provider api_key_env names.
	ExtraBlocked []string
	// AgentID and AgentToken populate the YOKE_AGENT_* markers, applied last.
	AgentID    string
	AgentToken string
}

// JailHarnessEnv builds the child environment for a jailed (isolation >= I2) harness
// launch. It never inherits the daemon environment wholesale. Layers, later wins:
//
//  1. host variables on the strict allowlist (PATH, LANG, LC_*, TERM, COLORTERM, TZ,
//     USER, LOGNAME, SHELL, NO_COLOR) and the adapter's HostPassthrough names;
//  2. PolicyEnv;
//  3. SealedEnv (adapter-controlled isolation variables);
//  4. the YOKE_AGENT_PROCESS / YOKE_AGENT_TOKEN / YOKE_AGENT_ID markers.
//
// Blocked keys (BlockedHarnessEnvVars, ExtraBlocked, configured provider api_key_env
// names) are removed from layers 1 and 2. The result is sorted KEY=VALUE pairs.
func JailHarnessEnv(s JailEnvSpec) []string {
	blocked := blockedSet(s.ExtraBlocked)

	allow := make(map[string]bool, len(jailHostEnvAllowlist)+len(s.HostPassthrough))
	for _, k := range jailHostEnvAllowlist {
		allow[k] = true
	}
	for _, k := range s.HostPassthrough {
		if tk := strings.TrimSpace(k); tk != "" {
			allow[tk] = true
		}
	}

	merged := make(map[string]string, len(allow)+len(s.PolicyEnv)+len(s.SealedEnv)+3)
	for _, kv := range s.HostEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || blocked[k] {
			continue
		}
		if allow[k] || hasAnyPrefix(k, jailHostEnvPrefixAllowlist) {
			merged[k] = v
		}
	}
	for k, v := range s.PolicyEnv {
		if blocked[k] {
			continue
		}
		merged[k] = v
	}
	for k, v := range s.SealedEnv {
		merged[k] = v
	}
	merged[EnvAgentProcess] = "1"
	if tok := strings.TrimSpace(s.AgentToken); tok != "" {
		merged[EnvAgentToken] = tok
	}
	if aid := strings.TrimSpace(s.AgentID); aid != "" {
		merged[EnvAgentID] = aid
	}

	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

func hasAnyPrefix(k string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// blockedSet merges BlockedHarnessEnvVars, the configured provider api_key_env
// names and extra into one lookup set.
func blockedSet(extra []string) map[string]bool {
	cur := CurrentDaemonSecrets().EnvNames
	blocked := make(map[string]bool, len(BlockedHarnessEnvVars)+len(extra)+len(cur))
	for _, k := range BlockedHarnessEnvVars {
		blocked[k] = true
	}
	for _, k := range cur {
		if tk := strings.TrimSpace(k); tk != "" {
			blocked[tk] = true
		}
	}
	for _, k := range extra {
		if tk := strings.TrimSpace(k); tk != "" {
			blocked[tk] = true
		}
	}
	return blocked
}
