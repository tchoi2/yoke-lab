package yokedriver

import (
	"fmt"
	"sort"
	"strings"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// arpHostEnvKeys lists ARP-driver-specific host backend configuration keys that
// must never be forwarded into a remote sandbox. Generic secret key/value
// patterns and control-plane authority keys are enforced by pkg/sandboxdriver.
var arpHostEnvKeys = map[string]bool{
	"SANDBOX_AUTH_HEADER":           true,
	"SANDBOX_ACCOUNT_ID":            true,
	"SANDBOX_TENANT_ID":             true,
	"SANDBOX_BASE_URL":              true,
	"SANDBOXD_CA_BUNDLE":            true,
	"YOKE_ARP_EGRESS_PROFILES":      true,
	"YOKE_ARP_EGRESS_PROFILES_FILE": true,
}

// IsForbiddenEnvKey reports whether key names a credential, control-plane
// authority key, or ARP host backend configuration key that must never enter a
// sandbox.
func IsForbiddenEnvKey(key string) bool {
	if sandboxdriver.IsForbiddenSandboxEnvKey(key) || sandboxdriver.IsControlPlaneAuthorityEnvKey(key) {
		return true
	}
	return arpHostEnvKeys[strings.ToUpper(strings.TrimSpace(key))]
}

// ScrubSandboxEnv delegates generic secret key/value scrubbing to
// pkg/sandboxdriver.SanitizeSandboxEnv and additionally strips control-plane
// authority keys and ARP host backend configuration keys.
func ScrubSandboxEnv(env map[string]string) (clean map[string]string, stripped []string) {
	if len(env) == 0 {
		return nil, nil
	}
	clean, stripped = sandboxdriver.SanitizeSandboxEnv(env)
	for k := range clean {
		if sandboxdriver.IsControlPlaneAuthorityEnvKey(k) || arpHostEnvKeys[strings.ToUpper(strings.TrimSpace(k))] {
			delete(clean, k)
			stripped = append(stripped, k)
		}
	}
	if len(stripped) > 1 {
		sort.Strings(stripped)
	}
	if len(clean) == 0 {
		return nil, stripped
	}
	return clean, stripped
}

// PrepareSandboxEnv either rejects forbidden env entries with
// sandboxdriver.ErrSecretRejected (never echoing secret values) or strips them
// defensively.
func PrepareSandboxEnv(env map[string]string, strictReject bool) (map[string]string, error) {
	clean, stripped := ScrubSandboxEnv(env)
	if strictReject && len(stripped) > 0 {
		return nil, fmt.Errorf("%w: forbidden keys rejected (%s)", sandboxdriver.ErrSecretRejected, strings.Join(stripped, ", "))
	}
	return clean, nil
}

// ensureGitTerminalPromptDisabled guarantees GIT_TERMINAL_PROMPT=0 is present in
// the sandbox environment so git fails fast on missing gateway routes instead of
// hanging waiting for interactive credentials. Never sets any credential helper.
func ensureGitTerminalPromptDisabled(env map[string]string) map[string]string {
	out := make(map[string]string, len(env)+1)
	for k, v := range env {
		out[k] = v
	}
	if _, ok := out["GIT_TERMINAL_PROMPT"]; !ok {
		out["GIT_TERMINAL_PROMPT"] = "0"
	}
	return out
}
