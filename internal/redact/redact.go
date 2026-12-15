package redact

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Single source of truth for sensitive keywords, environment/key substrings,
// and CLI flags shared between ScrubLogSecrets regexes and streaming hold rules.
//
// Streaming carry-window contract:
//   - Single-token secrets (sk-ant-..., sk-proj-..., AIza..., gh[pousr]_...,
//     github_pat_..., AKIA..., xox[baprs]-..., URL userinfo, hld_..., host
//     bundle/session.db paths, attached -p/-u flags) are covered by the fixed
//     128-byte carry window in streamSecretRedactor.
//   - Multi-token constructs with potentially unbounded whitespace gaps, quoted
//     values, or multi-line bodies (auth keywords, sensitive CLI flags,
//     sensitive key=value assignments, PEM private key blocks) are covered by
//     O(1) streaming hold rules driven directly from these shared slices.
var (
	// SensitiveAuthKeywords lists auth scheme keywords redacted by logSecretTokenRE
	// when followed by a token across whitespace.
	SensitiveAuthKeywords = []string{
		"Bearer",
	}

	// SensitiveEnvKeySubstrings lists uppercase substrings identifying sensitive
	// environment variable / key assignment names redacted by ScrubLogSecrets.
	SensitiveEnvKeySubstrings = []string{
		"API_KEY",
		"APIKEY",
		"SECRET",
		"TOKEN",
		"PASSWORD",
		"PASSWD",
		"CREDENTIAL",
		"PRIVATE_KEY",
	}

	// SensitiveLongFlags lists long CLI flag names (without leading "--") whose
	// following argument (via "=" or whitespace, quoted or unquoted) is redacted.
	// Longer variants appear before shorter prefixes so RE2 leftmost-first
	// alternation matches the full flag name (e.g. "auth-token" before "auth").
	SensitiveLongFlags = []string{
		"password",
		"passwd",
		"token",
		"api-key",
		"api_key",
		"apikey",
		"secret",
		"auth-token",
		"auth_token",
		"authtoken",
		"auth",
		"access-token",
		"access_token",
		"accesstoken",
		"private-key",
		"private_key",
		"privatekey",
	}

	// SensitiveUserFlags lists user:password CLI flags redacted by ScrubLogSecrets.
	SensitiveUserFlags = []string{
		"-u",
		"--user",
	}

	// SensitiveShortValueFlags lists short argv flags whose following argument is redacted by ScrubArgv.
	SensitiveShortValueFlags = []string{
		"-u",
		"-p",
	}
)

func joinRegexAlternation(items []string) string {
	escaped := make([]string, len(items))
	for i, s := range items {
		escaped[i] = regexp.QuoteMeta(s)
	}
	return strings.Join(escaped, "|")
}

func buildLogSecretTokenPattern() string {
	return `(?i)((?:` + joinRegexAlternation(SensitiveAuthKeywords) + `)\s+[A-Za-z0-9._~+/=-]{6,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{6,}|AIza[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})`
}

func buildLogSecretEnvPattern() string {
	return `(?i)\b([A-Z0-9_]*(?:` + joinRegexAlternation(SensitiveEnvKeySubstrings) + `)[A-Z0-9_]*)\s*=\s*([^\s"',;]+)`
}

func buildLogSecretLongFlagPattern() string {
	return `(?i)(--(?:` + joinRegexAlternation(SensitiveLongFlags) + `))(=|\s+)(?:'[^']*'|"[^"]*"|[^\s"';]+)`
}

func buildLogSecretUserFlagPattern() string {
	return `(?i)(^|[\s;|&])(` + joinRegexAlternation(SensitiveUserFlags) + `)(=|\s+)(?:'[^']*:[^']*'|"[^"]*:[^"]*"|[^\s"';:]+:[^\s"';]+)`
}

var (
	logSecretTokenRE    = regexp.MustCompile(buildLogSecretTokenPattern())
	logSecretPEMRE      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	logSecretEnvRE      = regexp.MustCompile(buildLogSecretEnvPattern())
	logSecretURLUserRE  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@"'` + "`" + `]+@)`)
	logSecretLongFlagRE = regexp.MustCompile(buildLogSecretLongFlagPattern())
	logSecretUserFlagRE = regexp.MustCompile(buildLogSecretUserFlagPattern())
	logSecretUserAttRE  = regexp.MustCompile(`(^|[\s;|&])-u([^\s"';:]+:[^\s"';]+)`)
	logSecretShortPasRE = regexp.MustCompile(`(^|[\s;|&])-p([^\s"';-]+)`)
	logSecretHoldIDRE   = regexp.MustCompile(`\bhld_[A-Za-z0-9-]{8,}\b`)
	logHostBundlePathRE = regexp.MustCompile(`(?:/[^\s"',;)]*(?:remote-workspace-objects|workspace-objects|\.bundle|session\.db)[^\s"',;)]*)`)
)

func containsASCIIFold(s, lowerSub string) bool {
	n := len(lowerSub)
	if n == 0 || len(s) < n {
		return false
	}
	first := lowerSub[0]
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		if (s[i] | 0x20) != first {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			b := s[i+j]
			c := lowerSub[j]
			if c >= 'a' && c <= 'z' {
				if (b | 0x20) != c {
					match = false
					break
				}
			} else if b != c {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

func maybeContainsLogSecretToken(s string) bool {
	for _, kw := range SensitiveAuthKeywords {
		if containsASCIIFold(s, strings.ToLower(kw)) {
			return true
		}
	}
	if strings.IndexByte(s, '-') >= 0 {
		if containsASCIIFold(s, "sk-") || containsASCIIFold(s, "xox") || hasNonASCII(s) {
			return true
		}
	}
	if strings.IndexByte(s, '_') >= 0 && (containsASCIIFold(s, "gh") || containsASCIIFold(s, "github_pat_")) {
		return true
	}
	if containsASCIIFold(s, "aiza") || containsASCIIFold(s, "akia") {
		return true
	}
	if hasNonASCII(s) {
		// Conservative fallback for Unicode SimpleFold characters (e.g. U+212A Kelvin 'K' in AKIA).
		return true
	}
	return false
}

func hasDelimitedPrefix(s, prefix string) bool {
	for off := 0; off < len(s); {
		idx := strings.Index(s[off:], prefix)
		if idx < 0 {
			return false
		}
		pos := off + idx
		if pos == 0 {
			return true
		}
		prev := s[pos-1]
		if prev == ' ' || prev == '\t' || prev == '\n' || prev == '\r' || prev == '\f' || prev == '\v' ||
			prev == ';' || prev == '|' || prev == '&' {
			return true
		}
		off = pos + 1
	}
	return false
}

// ScrubLogSecrets redacts tokens, API keys, PEM private keys, sensitive env assignments,
// URL userinfo credentials, CLI secret flags, hold IDs, and host workspace bundle/DB paths
// using the canonical control-plane redactor.
func ScrubLogSecrets(s string) string {
	if s == "" {
		return s
	}
	out := s
	if strings.Contains(out, "-----BEGIN ") {
		out = logSecretPEMRE.ReplaceAllString(out, "[redacted]")
	}
	if strings.IndexByte(out, '@') >= 0 && strings.Contains(out, "://") {
		out = logSecretURLUserRE.ReplaceAllString(out, "$1[redacted]@")
	}
	if maybeContainsLogSecretToken(out) {
		out = logSecretTokenRE.ReplaceAllString(out, "[redacted]")
	}
	if strings.IndexByte(out, '=') >= 0 {
		out = logSecretEnvRE.ReplaceAllString(out, "$1=[redacted]")
	}
	if strings.Contains(out, "--") {
		out = logSecretLongFlagRE.ReplaceAllString(out, "$1$2[redacted]")
	}
	if strings.IndexByte(out, ':') >= 0 && strings.IndexByte(out, '-') >= 0 {
		out = logSecretUserFlagRE.ReplaceAllString(out, "$1$2$3[redacted]")
		if strings.Contains(out, "-u") {
			out = logSecretUserAttRE.ReplaceAllString(out, "$1-u[redacted]")
		}
	}
	if hasDelimitedPrefix(out, "-p") {
		out = logSecretShortPasRE.ReplaceAllString(out, "$1-p[redacted]")
	}
	if strings.Contains(out, "hld_") {
		out = logSecretHoldIDRE.ReplaceAllString(out, "[redacted]")
	}
	if strings.IndexByte(out, '/') >= 0 {
		out = logHostBundlePathRE.ReplaceAllString(out, "[redacted-path]")
	}
	return out
}

// FindBoundaryCrossingSecretSpan inspects a bounded window of b around cut
// (at most windowBytes on each side) against all single-token secret patterns
// redacted by ScrubLogSecrets. If any match crosses cut (start < cut && end > cut),
// it returns (start, end, true) in b's byte coordinates (using the earliest start
// among crossing matches). Otherwise it returns (0, 0, false).
func FindBoundaryCrossingSecretSpan(b []byte, cut, windowBytes int) (start, end int, found bool) {
	if cut <= 0 || cut >= len(b) || windowBytes <= 0 {
		return 0, 0, false
	}
	winStart := cut - windowBytes
	if winStart < 0 {
		winStart = 0
	}
	winEnd := cut + windowBytes
	if winEnd > len(b) {
		winEnd = len(b)
	}
	win := string(b[winStart:winEnd])
	relCut := cut - winStart

	checkRE := func(re *regexp.Regexp) {
		for _, loc := range re.FindAllStringIndex(win, -1) {
			if loc[0] < relCut && loc[1] > relCut {
				absStart := winStart + loc[0]
				absEnd := winStart + loc[1]
				if !found || absStart < start {
					start = absStart
					end = absEnd
					found = true
				}
			}
		}
	}

	if maybeContainsLogSecretToken(win) {
		checkRE(logSecretTokenRE)
	}
	if strings.Contains(win, "://") {
		if strings.IndexByte(win, '@') >= 0 {
			checkRE(logSecretURLUserRE)
		} else if idx := strings.Index(win, "://"); idx >= 0 && idx < relCut+16 {
			// Incomplete URL userinfo (scheme:// arrived before '@'): keep the
			// window prefix joined with its trailing userinfo bytes.
			if !found || winStart < start {
				start = winStart
				end = winEnd
				found = true
			}
		}
	}
	if strings.Contains(win, "hld_") {
		checkRE(logSecretHoldIDRE)
	}
	if strings.IndexByte(win, '/') >= 0 {
		checkRE(logHostBundlePathRE)
	}
	return start, end, found
}

// IsSensitiveCLIFlag reports whether raw (case-insensitive) is one of the canonical
// sensitive long or user CLI flags redacted by ScrubLogSecrets.
func IsSensitiveCLIFlag(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(low, "--") {
		name := low[2:]
		for _, f := range SensitiveLongFlags {
			if name == f {
				return true
			}
		}
	}
	for _, f := range SensitiveUserFlags {
		if low == f {
			return true
		}
	}
	return false
}

// ContainsSensitiveEnvKey reports whether ident (case-insensitive) contains any
// canonical sensitive environment variable / key substring redacted by ScrubLogSecrets.
func ContainsSensitiveEnvKey(ident string) bool {
	if ident == "" {
		return false
	}
	up := strings.ToUpper(ident)
	for _, sub := range SensitiveEnvKeySubstrings {
		if strings.Contains(up, sub) {
			return true
		}
	}
	return false
}

func isSensitiveValueFlag(flag string) bool {
	if IsSensitiveCLIFlag(flag) {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(flag))
	for _, f := range SensitiveShortValueFlags {
		if low == f {
			return true
		}
	}
	return false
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
