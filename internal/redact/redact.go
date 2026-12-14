package redact

import (
	"encoding/json"
	"regexp"
	"strings"
)

var (
	logSecretTokenRE    = regexp.MustCompile(`(?i)(Bearer\s+[A-Za-z0-9._~+/=-]{6,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{6,}|AIza[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})`)
	logSecretPEMRE      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	logSecretEnvRE      = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:API_KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s"',;]+)`)
	logSecretURLUserRE  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@"'` + "`" + `]+@)`)
	logSecretLongFlagRE = regexp.MustCompile(`(?i)(--(?:password|passwd|token|api[-_]?key|secret|auth(?:[-_]?token)?|access[-_]?token|private[-_]?key))(=|\s+)(?:'[^']*'|"[^"]*"|[^\s"';]+)`)
	logSecretUserFlagRE = regexp.MustCompile(`(?i)(^|[\s;|&])(-u|--user)(=|\s+)(?:'[^']*:[^']*'|"[^"]*:[^"]*"|[^\s"';:]+:[^\s"';]+)`)
	logSecretUserAttRE  = regexp.MustCompile(`(^|[\s;|&])-u([^\s"';:]+:[^\s"';]+)`)
	logSecretShortPasRE = regexp.MustCompile(`(^|[\s;|&])-p([^\s"';-]+)`)
	logSecretHoldIDRE   = regexp.MustCompile(`\bhld_[A-Za-z0-9-]{8,}\b`)
	logHostBundlePathRE = regexp.MustCompile(`(?:/[^\s"',;)]*(?:remote-workspace-objects|workspace-objects|\.bundle|session\.db)[^\s"',;)]*)`)
)

// ScrubLogSecrets redacts tokens, API keys, PEM private keys, sensitive env assignments,
// URL userinfo credentials, CLI secret flags, hold IDs, and host workspace bundle/DB paths
// using the canonical control-plane redactor.
func ScrubLogSecrets(s string) string {
	if s == "" {
		return s
	}
	out := logSecretPEMRE.ReplaceAllString(s, "[redacted]")
	out = logSecretURLUserRE.ReplaceAllString(out, "$1[redacted]@")
	out = logSecretTokenRE.ReplaceAllString(out, "[redacted]")
	out = logSecretEnvRE.ReplaceAllString(out, "$1=[redacted]")
	out = logSecretLongFlagRE.ReplaceAllString(out, "$1$2[redacted]")
	out = logSecretUserFlagRE.ReplaceAllString(out, "$1$2$3[redacted]")
	out = logSecretUserAttRE.ReplaceAllString(out, "$1-u[redacted]")
	out = logSecretShortPasRE.ReplaceAllString(out, "$1-p[redacted]")
	out = logSecretHoldIDRE.ReplaceAllString(out, "[redacted]")
	out = logHostBundlePathRE.ReplaceAllString(out, "[redacted-path]")
	return out
}

func isSensitiveValueFlag(flag string) bool {
	switch strings.ToLower(strings.TrimSpace(flag)) {
	case "--password", "--passwd", "--token", "--api-key", "--apikey", "--api_key",
		"--secret", "--auth", "--auth-token", "--access-token", "--private-key",
		"--user", "-u", "-p":
		return true
	default:
		return false
	}
}

func scrubAttachedFlag(arg string) (string, bool) {
	if strings.HasPrefix(arg, "--") {
		if k, _, ok := strings.Cut(arg, "="); ok && isSensitiveValueFlag(k) {
			return k + "=[redacted]", true
		}
		return "", false
	}
	// Attached short flags: -pSECRET or -uuser:pass
	if len(arg) > 2 && (strings.HasPrefix(arg, "-p") || strings.HasPrefix(arg, "-u")) {
		return arg[:2] + "[redacted]", true
	}
	return "", false
}

// ScrubArgv returns a copy of argv with secret flag-value pairs (--password val,
// --token val, --api-key val, -p val, -u user:pass), attached short/long flags
// (-pSECRET, -uuser:pass, --token=SECRET), URL userinfo, env assignments, and
// known token patterns redacted.
func ScrubArgv(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	out := make([]string, len(argv))
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if isSensitiveValueFlag(arg) {
			out[i] = arg
			if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				out[i+1] = "[redacted]"
				i++
			}
			continue
		}
		if scrubbed, ok := scrubAttachedFlag(arg); ok {
			out[i] = scrubbed
			continue
		}
		out[i] = ScrubLogSecrets(arg)
	}
	return out
}

// IsSensitiveKey reports whether a JSON object key name holds secret or host-sensitive data.
func IsSensitiveKey(k string) bool {
	low := strings.ToLower(strings.TrimSpace(k))
	for _, needle := range []string{
		"token", "secret", "password", "api_key", "apikey", "authorization",
		"credential", "private_key", "bundle_path", "session_db_path", "driver_env", "env", "hold_id",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

// RedactValue recursively redacts sensitive keys and secret string values inside decoded JSON structures.
func RedactValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			if IsSensitiveKey(k) {
				out[k] = "[redacted]"
			} else {
				out[k] = RedactValue(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = RedactValue(item)
		}
		return out
	case string:
		return ScrubLogSecrets(tv)
	default:
		return v
	}
}

// RedactPayloadJSON redacts sensitive keys and secret patterns in a JSON payload string,
// falling back to ScrubLogSecrets when raw is not valid JSON.
func RedactPayloadJSON(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return trimmed
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return ScrubLogSecrets(trimmed)
	}
	redacted := RedactValue(parsed)
	b, err := json.Marshal(redacted)
	if err != nil {
		return ScrubLogSecrets(trimmed)
	}
	return string(b)
}
