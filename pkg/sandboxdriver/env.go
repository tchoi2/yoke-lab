package sandboxdriver

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var forbiddenExactEnvKeys = map[string]bool{
	"YOKE_AUTH_TOKEN":                true,
	"YOKE_TOKEN":                     true,
	"ANTHROPIC_API_KEY":              true,
	"CLAUDE_CODE_OAUTH_TOKEN":        true,
	"OPENAI_API_KEY":                 true,
	"GEMINI_API_KEY":                 true,
	"GOOGLE_API_KEY":                 true,
	"GOOGLE_APPLICATION_CREDENTIALS": true,
	"GITHUB_TOKEN":                   true,
	"GH_TOKEN":                       true,
	"GITLAB_TOKEN":                   true,
	"KUBECONFIG":                     true,
	"SSH_AUTH_SOCK":                  true,
	"SSH_AGENT_PID":                  true,
	"DOCKER_AUTH_CONFIG":             true,
	"DOCKER_CONFIG":                  true,
	"NPM_TOKEN":                      true,
	"PYPI_TOKEN":                     true,
	"CARGO_REGISTRY_TOKEN":           true,
	"HF_TOKEN":                       true,
	"HUGGING_FACE_HUB_TOKEN":         true,
	"NETRC":                          true,
	"PGPASSFILE":                     true,
	"PGPASSWORD":                     true,
	"AUTHORIZATION":                  true,
	"APIKEY":                         true,
	"SECRETKEY":                      true,
	"PRIVATEKEY":                     true,
	"ACCESSKEY":                      true,
	"AUTHTOKEN":                      true,
	"PASSPHRASE":                     true,
	"MYSQL_PWD":                      true,
	"AGY_LLM_GATEWAY_URL":            true,
}

var forbiddenEnvPrefixes = []string{
	"YOKE_AUTH_",
	"AWS_",
	"VAULT_",
	"KUBERNETES_",
	"GH_",
	"GITHUB_",
	"GITLAB_",
	"OPENAI_",
	"ANTHROPIC_",
	"GEMINI_",
	"DOCKER_AUTH_",
	"AUTHORIZATION_",
}

var forbiddenEnvSuffixes = []string{
	"_SECRET",
	"_SECRET_KEY",
	"_ACCESS_KEY",
	"_API_KEY",
	"_AUTH_TOKEN",
	"_TOKEN",
	"_PASSWORD",
	"_PASSWD",
	"_PASSPHRASE",
	"_PRIVATE_KEY",
	"_CREDENTIAL",
	"_CREDENTIALS",
	"_COOKIE",
	"_SESSION_KEY",
	"_SIGNING_KEY",
	"_BEARER",
	"_PAT",
	"_DSN",
	"_PEM",
	"_AUTHORIZATION",
	"_APIKEY",
	"_SECRETKEY",
	"_PRIVATEKEY",
	"_ACCESSKEY",
	"_AUTHTOKEN",
}

// secretValuePatterns detects well-known real credential value formats regardless
// of the environment variable key name.
var secretValuePatterns = []*regexp.Regexp{
	// Model/service API secret keys (sk-..., sk-ant-..., sk-proj-..., etc.).
	regexp.MustCompile(`\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{8,}`),
	// Source-hosting personal/app/fine-grained tokens.
	regexp.MustCompile(`\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{10,}`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{10,}`),
	regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{10,}`),
	// Cloud access key IDs (AKIA/ASIA + 16 uppercase alphanumeric chars).
	regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`),
	// API key prefix AIza...
	regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{16,}`),
	// Chat bot/app tokens (xoxb-, xoxa-, xoxp-, xoxr-, xoxs-).
	regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
	// PEM-encoded private key blocks.
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	// HTTP Bearer authorization tokens (case-insensitive).
	regexp.MustCompile(`(?i)\bBearer\s+\S{6,}`),
	// Credentialed URIs containing user:password@host.
	regexp.MustCompile(`://[^/\s:@]+:[^/\s@]+@`),
}

// IsForbiddenSandboxEnvKey reports whether key identifies a credential or host
// auth variable that MUST NEVER be forwarded into a remote sandbox environment.
func IsForbiddenSandboxEnvKey(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || strings.ContainsAny(trimmed, "=\x00\r\n") {
		return true
	}
	u := strings.ToUpper(trimmed)
	if forbiddenExactEnvKeys[u] {
		return true
	}
	for _, p := range forbiddenEnvPrefixes {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	for _, s := range forbiddenEnvSuffixes {
		if strings.HasSuffix(u, s) {
			return true
		}
	}
	if strings.HasSuffix(u, "_PWD") && u != "OLDPWD" {
		return true
	}

	rawSegs := strings.FieldsFunc(u, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	})
	normSegs := make([]string, 0, len(rawSegs))
	for _, seg := range rawSegs {
		alpha := strings.TrimRight(seg, "0123456789")
		if alpha == "" {
			alpha = seg
		}
		normSegs = append(normSegs, alpha)
	}

	for i, seg := range normSegs {
		switch seg {
		case "SECRET", "SECRETS", "PASSWORD", "PASSWD", "PASSPHRASE",
			"CREDENTIAL", "CREDENTIALS", "OAUTH", "BEARER",
			"TOKEN", "TOKENS", "APIKEY", "SECRETKEY", "PRIVATEKEY",
			"ACCESSKEY", "AUTHTOKEN", "AUTHORIZATION":
			return true
		}
		if strings.Contains(seg, "SECRET") ||
			strings.Contains(seg, "PASSWORD") ||
			strings.Contains(seg, "PASSWD") ||
			strings.Contains(seg, "PASSPHRASE") ||
			strings.Contains(seg, "APIKEY") ||
			strings.Contains(seg, "PRIVATEKEY") ||
			strings.Contains(seg, "ACCESSKEY") ||
			strings.Contains(seg, "CREDENTIAL") ||
			(strings.Contains(seg, "TOKEN") && !strings.Contains(seg, "TOKENIZER")) {
			return true
		}
		if i+1 < len(normSegs) {
			pair := seg + "_" + normSegs[i+1]
			switch pair {
			case "API_KEY", "PRIVATE_KEY", "ACCESS_KEY", "AUTH_TOKEN", "CLIENT_SECRET", "SIGNING_KEY", "SESSION_KEY":
				return true
			}
		}
	}
	return false
}

// IsForbiddenSandboxEnvValue reports whether val contains a NUL byte or matches
// a real credential value pattern (API key prefixes, PEM private keys, Bearer
// tokens, or credentialed URIs).
func IsForbiddenSandboxEnvValue(val string) bool {
	if strings.ContainsRune(val, 0) {
		return true
	}
	if val == "" {
		return false
	}
	for _, pat := range secretValuePatterns {
		if pat.MatchString(val) {
			return true
		}
	}
	return false
}

// RemotePlaceholderAPIKey is the exact non-secret placeholder credential permitted
// for remote Mode B harnesses (both API key and OAuth placeholder env vars) whose
// real credentials are injected by the egress gateway.
const RemotePlaceholderAPIKey = "yoke-placeholder"

func isAllowedRemoteModeBEnv(key, val string) bool {
	if strings.ContainsAny(key, "=\x00\r\n") || strings.ContainsRune(val, 0) {
		return false
	}
	u := strings.ToUpper(strings.TrimSpace(key))
	switch u {
	case "ANTHROPIC_API_KEY",
		"CLAUDE_CODE_OAUTH_TOKEN",
		"OPENAI_API_KEY",
		"GEMINI_API_KEY",
		"GOOGLE_GENERATIVE_AI_API_KEY",
		"OPENROUTER_API_KEY",
		"GROQ_API_KEY",
		"MISTRAL_API_KEY",
		"XAI_API_KEY",
		"DEEPSEEK_API_KEY",
		"TOGETHER_API_KEY",
		"FIREWORKS_API_KEY",
		"AGY_LLM_GATEWAY_API_KEY":
		// Strictly ONLY the exact non-secret placeholder is permitted; every other value
		// (real keys, empty strings, arbitrary tokens) remains forbidden.
		return val == RemotePlaceholderAPIKey
	case "ANTHROPIC_BASE_URL",
		"OPENAI_BASE_URL",
		"GOOGLE_GENERATIVE_AI_BASE_URL",
		"OPENROUTER_BASE_URL",
		"AGY_LLM_GATEWAY_URL":
		if val == "" || IsForbiddenSandboxEnvValue(val) {
			return false
		}
		lower := strings.ToLower(strings.TrimSpace(val))
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			return false
		}
		// Never permit embedded userinfo (user:pass@host or user@host).
		rest := lower[strings.Index(lower, "://")+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			rest = rest[:slash]
		}
		return rest != "" && !strings.Contains(rest, "@")
	default:
		return false
	}
}

// SanitizeSandboxEnv removes all forbidden credential and host-auth environment
// variables (checking both key names and value patterns) before transmitting env
// to a remote sandbox. It returns a new clean map and a deterministically sorted
// list of stripped key names (never values).
func SanitizeSandboxEnv(env map[string]string) (clean map[string]string, stripped []string) {
	if len(env) == 0 {
		return nil, nil
	}
	for k, v := range env {
		if !isAllowedRemoteModeBEnv(k, v) && (IsForbiddenSandboxEnvKey(k) || IsForbiddenSandboxEnvValue(v)) {
			stripped = append(stripped, k)
			continue
		}
		if clean == nil {
			clean = make(map[string]string, len(env))
		}
		clean[k] = v
	}
	if len(stripped) > 1 {
		sort.Strings(stripped)
	}
	return clean, stripped
}

// ValidateSandboxEnv fails closed with ErrSecretRejected if env contains any
// forbidden credential key or secret value pattern. Secret values are never
// included in the returned error message.
func ValidateSandboxEnv(env map[string]string) error {
	_, stripped := SanitizeSandboxEnv(env)
	if len(stripped) > 0 {
		return fmt.Errorf("%w: %s", ErrSecretRejected, strings.Join(stripped, ", "))
	}
	return nil
}

var controlPlaneAuthorityEnvKeys = map[string]bool{
	"YOKE_AUTH_TOKEN":        true,
	"YOKE_TOKEN":             true,
	"YOKE_SOCKET":            true,
	"YOKE_INGEST_SOCKET":     true,
	"YOKE_CONFIG":            true,
	"YOKE_HOME":              true,
	"YOKE_DATA_DIR":          true,
	"YOKE_SERVER":            true,
	"YOKE_WSD_TOKEN":         true,
	"YOKE_WSD_INGEST_SOCKET": true,
	"YOKE_API_KEY":           true,
	"YOKE_SECRET":            true,
}

// IsControlPlaneAuthorityEnvKey reports whether key identifies control-plane
// daemon authority (tokens, sockets, config/data directories, server endpoints)
// that MUST NEVER be passed into an out-of-process driver subprocess, even when
// explicitly supplied in DriverEnv.
func IsControlPlaneAuthorityEnvKey(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || strings.ContainsAny(trimmed, "=\x00\r\n") {
		return true
	}
	u := strings.ToUpper(trimmed)
	if controlPlaneAuthorityEnvKeys[u] {
		return true
	}
	return strings.HasPrefix(u, "YOKE_AUTH_")
}

func isDriverAllowlistedParentEnvKey(upperKey string) bool {
	switch upperKey {
	case "PATH", "HOME", "TMPDIR", "LANG":
		return true
	}
	return strings.HasPrefix(upperKey, "LC_")
}

// BuildDriverSubprocessEnv constructs a non-nil environment slice for spawning
// an out-of-process sandbox driver binary:
//  1. Copies ONLY a minimal safe runtime allowlist (PATH, HOME, TMPDIR, LANG,
//     and LC_*) from parentEnv so parent daemon secrets and control-plane
//     credentials are never implicitly inherited.
//  2. Merges explicitDriverEnv on top (allowing explicit backend/provider
//     credentials for the driver subprocess and overriding allowlisted keys).
//  3. Strips control-plane authority keys (YOKE_AUTH_TOKEN, YOKE_TOKEN,
//     YOKE_SOCKET, YOKE_INGEST_SOCKET, YOKE_CONFIG, YOKE_HOME, YOKE_DATA_DIR,
//     YOKE_SERVER, YOKE_WSD_TOKEN, YOKE_WSD_INGEST_SOCKET, YOKE_AUTH_*, etc.)
//     case-insensitively even when present in explicitDriverEnv.
//
// The returned slice is guaranteed to be non-nil so assigning it to exec.Cmd.Env
// never falls back to inheriting the full parent process environment.
func BuildDriverSubprocessEnv(parentEnv, explicitDriverEnv []string) []string {
	type envEntry struct {
		key string
		val string
	}
	order := make([]string, 0, len(explicitDriverEnv)+8)
	byUpper := make(map[string]envEntry, len(explicitDriverEnv)+8)

	put := func(raw string, parentOnly bool) {
		idx := strings.IndexByte(raw, '=')
		if idx <= 0 {
			return
		}
		k := raw[:idx]
		v := raw[idx+1:]
		if strings.ContainsAny(k, "\x00\r\n") || strings.ContainsRune(v, 0) {
			return
		}
		u := strings.ToUpper(strings.TrimSpace(k))
		if u == "" {
			return
		}
		if IsControlPlaneAuthorityEnvKey(k) {
			delete(byUpper, u)
			return
		}
		if parentOnly && !isDriverAllowlistedParentEnvKey(u) {
			return
		}
		if _, exists := byUpper[u]; !exists {
			order = append(order, u)
		}
		byUpper[u] = envEntry{key: k, val: v}
	}

	for _, entry := range parentEnv {
		put(entry, true)
	}
	for _, entry := range explicitDriverEnv {
		put(entry, false)
	}

	out := make([]string, 0, len(byUpper))
	for _, u := range order {
		if e, ok := byUpper[u]; ok {
			out = append(out, e.key+"="+e.val)
		}
	}
	return out
}
