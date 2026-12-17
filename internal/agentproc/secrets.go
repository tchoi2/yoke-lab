package agentproc

import (
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
)

// MinSecretLen is the minimum byte length for a daemon secret to take part in the
// value-based zero-secret check. Anything shorter (for example a two-character
// dummy) would substring-match unrelated env values and refuse every launch, so it
// is ignored. Real provider credentials are far longer.
const MinSecretLen = 8

// DaemonSecrets describes the secrets the daemon holds on behalf of the operator.
type DaemonSecrets struct {
	// EnvNames are the configured [[providers]].api_key_env variable names. They are
	// stripped from every harness launch (jailed or not) by SanitizeHarnessEnv.
	EnvNames []string
	// Values are every resolved secret value (provider keys, top-level provider
	// keys, daemon auth token). They feed VerifyZeroSecretEnv. Never log them.
	Values []string
}

var secretSource atomic.Pointer[func() DaemonSecrets]

// SetDaemonSecretSource installs the function the harness launchers call (once per
// launch) to learn the daemon's secrets. The daemon wires it from its config so a
// settings change applies to the next launch. Passing nil clears it.
func SetDaemonSecretSource(fn func() DaemonSecrets) {
	if fn == nil {
		secretSource.Store(nil)
		return
	}
	secretSource.Store(&fn)
}

// CurrentDaemonSecrets returns the secrets from the installed source, or the zero
// value when none is installed.
func CurrentDaemonSecrets() DaemonSecrets {
	p := secretSource.Load()
	if p == nil || *p == nil {
		return DaemonSecrets{}
	}
	return (*p)()
}

// VerifyZeroSecretEnv fails closed when any value in env contains any of secrets,
// whatever the variable is called. Rules:
//   - empty secrets and secrets shorter than MinSecretLen are ignored (a trivial
//     value would false-positive on ordinary env values); callers drop known
//     dummy defaults before passing secrets in;
//   - matching is a substring check, so a secret embedded in a larger value
//     (a URL, a header, a JSON blob) is caught too;
//   - exempt maps a variable name to the one secret value that variable is
//     explicitly allowed to carry (a documented, deliberately injected key). The
//     expected value must come from a source independent of env (the host
//     environment the adapter forwards), never from env itself. The exemption
//     applies only while the variable's whole value equals that expected value and
//     only for that one secret: any other value in the variable (for example a
//     different daemon secret stuffed in through Policy.Env) gets the full check,
//     every other secret is still checked there, and the exempt secret is still
//     refused everywhere else.
//
// The returned error names the offending variable but never contains any secret
// value. adapterName prefixes the error (for example "claude").
func VerifyZeroSecretEnv(adapterName string, env map[string]string, secrets []string, exempt map[string]string) error {
	var active []string
	seen := make(map[string]bool, len(secrets))
	for _, s := range secrets {
		if len(s) < MinSecretLen || seen[s] {
			continue
		}
		seen[s] = true
		active = append(active, s)
	}
	if len(active) == 0 {
		return nil
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := env[k]
		if len(v) < MinSecretLen {
			continue
		}
		for _, s := range active {
			if ex, ok := exempt[k]; ok && ex == s && v == ex {
				continue
			}
			if strings.Contains(v, s) {
				return fmt.Errorf("%s jail refused: a daemon secret would reach jail env var %s", adapterName, k)
			}
		}
	}
	return nil
}
