package tawldriver

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Explicit safe keys exempt from key-name heuristics (still checked against value patterns!).
var safeEnvKeys = map[string]bool{
	"PATH":                  true,
	"HOME":                  true,
	"TMPDIR":                true,
	"TEMP":                  true,
	"TMP":                   true,
	"PWD":                   true,
	"OLDPWD":                true,
	"LANG":                  true,
	"TERM":                  true,
	"USER":                  true,
	"LOGNAME":               true,
	"SHELL":                 true,
	"TZ":                    true,
	"TOKENIZER_PARALLELISM": true,
}

// Explicit forbidden env key names (upper-cased).
var exactForbiddenKeys = map[string]bool{
	"TAWL_AUTH_TOKEN":     true,
	"TAWL_TOKEN":          true,
	"TAWL_API_KEY":        true,
	"TAWL_SECRET":         true,
	"TAWL_SOCKET":         true,
	"TAWL_INGEST_SOCKET":  true,
	"TAWL_CONFIG":         true,
	"TAWL_HOME":           true,
	"TAWL_DATA_DIR":       true,
	"TAWL_SERVER":         true,
	"SANDBOX_API_TOKEN":   true,
	"SANDBOX_AUTH_HEADER": true,
	"SANDBOX_ACCOUNT_ID":  true,
	"SANDBOX_TENANT_ID":   true,
	"SANDBOX_BASE_URL":    true,
	"SANDBOXD_CA_BUNDLE":  true,
	"ANTHROPIC_API_KEY":   true,
	"OPENAI_API_KEY":      true,
	"GEMINI_API_KEY":      true,
	"GOOGLE_API_KEY":      true,
	"GITHUB_TOKEN":        true,
	"GH_TOKEN":            true,
	"GITLAB_TOKEN":        true,
	"NPM_TOKEN":           true,
	"PYPI_TOKEN":          true,
	"KUBECONFIG":          true,
	"SSH_AUTH_SOCK":       true,
	"SSH_PRIVATE_KEY":     true,
	"AUTHORIZATION":       true,
	"PROXY_AUTHORIZATION": true,
	"COOKIE":              true,
	"SET_COOKIE":          true,
	"DATABASE_URL":        false, // Checked via credentialed URI value rule
}

var forbiddenKeyPrefixes = []string{
	"TAWL_AUTH_",
	"AWS_",
}

// Word-level sensitive tokens matched across underscore/hyphen/dot segments (ignoring trailing digits).
var forbiddenKeyTokens = map[string]bool{
	"SECRET":        true,
	"SECRETS":       true,
	"PASSWORD":      true,
	"PASSWD":        true,
	"PASSPHRASE":    true,
	"TOKEN":         true,
	"TOKENS":        true,
	"APIKEY":        true,
	"APIKEYS":       true,
	"PRIVATEKEY":    true,
	"ACCESSKEY":     true,
	"AUTHTOKEN":     true,
	"ACCESSTOKEN":   true,
	"REFRESHTOKEN":  true,
	"SESSIONTOKEN":  true,
	"BEARERTOKEN":   true,
	"CREDENTIAL":    true,
	"CREDENTIALS":   true,
	"AUTHORIZATION": true,
}

// Concatenated suffix patterns matched after stripping separators and trailing digits.
var forbiddenConcatSuffixes = []string{
	"SECRET",
	"PASSWORD",
	"PASSWD",
	"PASSPHRASE",
	"PRIVATEKEY",
	"ACCESSKEY",
	"APIKEY",
	"AUTHTOKEN",
	"ACCESSTOKEN",
	"REFRESHTOKEN",
	"SESSIONTOKEN",
	"BEARERTOKEN",
	"SIGNINGKEY",
	"ENCRYPTIONKEY",
	"MASTERKEY",
	"CLIENTSECRET",
	"TOKEN",
}

// Value patterns detecting embedded credentials even under benign key names.
var secretValuePatterns = []*regexp.Regexp{
	// OpenAI / Anthropic / Stripe secret keys (sk-...)
	regexp.MustCompile(`(?i)\bsk-(?:ant-|proj-|live-|test-)?[a-z0-9_-]{8,}`),
	// GitHub classic & fine-grained PATs
	regexp.MustCompile(`\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9_]{8,}`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{8,}`),
	// GitLab PATs
	regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{8,}`),
	// AWS access key IDs (AKIA / ASIA + 16 upper alnum)
	regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`),
	// Google API keys (AIza...)
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}`),
	// Slack tokens (xoxb-, xoxp-, xoxa-, xoxr-, xoxs-)
	regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{8,}`),
	// PEM private keys
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	// Case-insensitive HTTP Bearer token
	regexp.MustCompile(`(?i)(?:^|[\s,;])bearer\s+[A-Za-z0-9._~+/=-]{6,}`),
	// Credentialed URI (scheme://user:pass@host)
	regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@[^\s/]+`),
}

func stripTrailingDigits(s string) string {
	return strings.TrimRight(s, "0123456789")
}

// IsForbiddenEnvKey reports whether key names a credential, host authority,
// or ARP driver control-plane variable that must never enter a sandbox.
func IsForbiddenEnvKey(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || strings.ContainsAny(trimmed, "=\x00\r\n") {
		return true
	}
	upper := strings.ToUpper(trimmed)

	// Explicitly allow safe runtime keys and TAWL_WSD_* / LC_* runtime vars.
	if safeEnvKeys[upper] || strings.HasPrefix(upper, "LC_") || strings.HasPrefix(upper, "TAWL_WSD_") {
		return false
	}
	if forbidden, ok := exactForbiddenKeys[upper]; ok && forbidden {
		return true
	}
	for _, pref := range forbiddenKeyPrefixes {
		if strings.HasPrefix(upper, pref) {
			return true
		}
	}

	// Tokenize on _, -, . and check each token (with trailing digits stripped).
	parts := strings.FieldsFunc(upper, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
	if len(parts) == 0 {
		return true
	}

	// Check *_PWD (excluding PWD and OLDPWD already allowlisted above).
	lastClean := stripTrailingDigits(parts[len(parts)-1])
	if lastClean == "PWD" {
		return true
	}

	// Check adjacent two-word pairs like API_KEY, PRIVATE_KEY, ACCESS_KEY, AUTH_TOKEN.
	for i, part := range parts {
		clean := stripTrailingDigits(part)
		if forbiddenKeyTokens[clean] {
			return true
		}
		if i+1 < len(parts) {
			pair := clean + stripTrailingDigits(parts[i+1])
			if forbiddenKeyTokens[pair] {
				return true
			}
		}
	}

	// Check concatenated form (catches MYSECRET, MYTOKEN, MYAPIKEY1, etc.).
	var concat strings.Builder
	for _, p := range parts {
		concat.WriteString(p)
	}
	norm := stripTrailingDigits(concat.String())
	for _, suf := range forbiddenConcatSuffixes {
		if strings.HasSuffix(norm, suf) {
			return true
		}
	}
	return false
}

// IsForbiddenEnvValue reports whether val matches a known credential pattern.
func IsForbiddenEnvValue(val string) bool {
	if val == "" {
		return false
	}
	if strings.ContainsRune(val, 0) {
		return true
	}
	for _, re := range secretValuePatterns {
		if re.MatchString(val) {
			return true
		}
	}
	return false
}

// ScrubSandboxEnv returns a copy of env with all forbidden keys and secret value
// patterns removed, along with the sorted list of stripped key names (never values).
func ScrubSandboxEnv(env map[string]string) (clean map[string]string, stripped []string) {
	if len(env) == 0 {
		return nil, nil
	}
	clean = make(map[string]string, len(env))
	for k, v := range env {
		if IsForbiddenEnvKey(k) || IsForbiddenEnvValue(v) {
			stripped = append(stripped, k)
			continue
		}
		clean[k] = v
	}
	sort.Strings(stripped)
	if len(clean) == 0 {
		return nil, stripped
	}
	return clean, stripped
}

// PrepareSandboxEnv either rejects forbidden env entries with ErrSecretRejected
// (never echoing secret values!) or strips them defensively.
func PrepareSandboxEnv(env map[string]string, strictReject bool) (map[string]string, error) {
	clean, stripped := ScrubSandboxEnv(env)
	if strictReject && len(stripped) > 0 {
		return nil, fmt.Errorf("%w: forbidden keys rejected (%s)", ErrSecretRejected, strings.Join(stripped, ", "))
	}
	return clean, nil
}
