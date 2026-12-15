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
	// environment variable / JSON / YAML key names redacted by ScrubLogSecrets.
	// Underscores match '_', '-', or no separator (snake_case, kebab-case, camelCase).
	SensitiveEnvKeySubstrings = []string{
		"API_KEY",
		"APIKEY",
		"SECRET",
		"TOKEN",
		"PASSWORD",
		"PASSWD",
		"PASSPHRASE",
		"CREDENTIAL",
		"PRIVATE_KEY",
		"AUTHORIZATION",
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

func joinNormalizedEnvKeyAlternation(items []string) string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, s := range items {
		pat := strings.ReplaceAll(regexp.QuoteMeta(s), "_", "[_-]?")
		if _, dup := seen[pat]; dup {
			continue
		}
		seen[pat] = struct{}{}
		out = append(out, pat)
	}
	return strings.Join(out, "|")
}

func buildLogSecretTokenPattern() string {
	return `(?i)((?:` + joinRegexAlternation(SensitiveAuthKeywords) + `)\s+[A-Za-z0-9._~+/=-]{6,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{6,}|AIza[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})`
}

func buildLogSecretEnvPattern() string {
	envSubs := joinNormalizedEnvKeyAlternation(SensitiveEnvKeySubstrings)
	return `(?i)\b([A-Z0-9_]*(?:` + envSubs + `)[A-Z0-9_]*)\s*=\s*(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^\s"',;]+)`
}

func buildLogSecretEnvDQPattern() string {
	envSubs := joinNormalizedEnvKeyAlternation(SensitiveEnvKeySubstrings)
	return `(?i)("[A-Z0-9_-]*(?:` + envSubs + `)[A-Z0-9_-]*")\s*=\s*(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^\s"',;]+)`
}

func buildLogSecretEnvSQPattern() string {
	envSubs := joinNormalizedEnvKeyAlternation(SensitiveEnvKeySubstrings)
	return `(?i)('[A-Z0-9_-]*(?:` + envSubs + `)[A-Z0-9_-]*')\s*=\s*(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^\s"',;]+)`
}

func buildLogSecretJSONKeyDQPattern() string {
	envSubs := joinNormalizedEnvKeyAlternation(SensitiveEnvKeySubstrings)
	return `(?i)("[A-Z0-9_-]*(?:` + envSubs + `)[A-Z0-9_-]*"\s*:\s*)(?:"(?:\\[\s\S]|[^"\\])+"|'[^']+')`
}

func buildLogSecretJSONKeySQPattern() string {
	envSubs := joinNormalizedEnvKeyAlternation(SensitiveEnvKeySubstrings)
	return `(?i)('[A-Z0-9_-]*(?:` + envSubs + `)[A-Z0-9_-]*'\s*:\s*)(?:"(?:\\[\s\S]|[^"\\])+"|'[^']+')`
}

func buildLogSecretAuthHeaderPattern() string {
	return `(?im)^([ \t]*(?:(?:-[ \t]+)|(?:[><][ \t]+))?(?:proxy-)?authorization:[ \t]+)([^\r\n]+)`
}

func buildLogSecretYAMLEOLPattern() string {
	return `(?im)^([ \t]*(?:(?:-[ \t]+)|(?:[><][ \t]+))?[A-Z0-9_-]*(?:PASSWORD|PASSPHRASE)[A-Z0-9_-]*:[ \t]+)(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^\r\n]+)`
}

func buildLogSecretYAMLKeyPattern() string {
	envSubs := joinNormalizedEnvKeyAlternation(SensitiveEnvKeySubstrings)
	return `(?im)^([ \t]*(?:(?:-[ \t]+)|(?:[><][ \t]+))?[A-Z0-9_-]*(?:` + envSubs + `)[A-Z0-9_-]*:[ \t]+)(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|(?:basic|digest|token)[ \t]+[^\s"',;{}\[\]]+|[^\s"',;{}\[\]]+)`
}

func buildLogSecretHeaderFlagDQPattern() string {
	return `(?i)((?:^|[\s;|&])(?:(?-i:-H)|--header)(?:=|\s+)"(?:(?:proxy-)?authorization|x-api-key):[ \t]*)((?:\\[^\r\n]|[^"\\\r\n])+)(")`
}

func buildLogSecretHeaderFlagSQPattern() string {
	return `(?i)((?:^|[\s;|&])(?:(?-i:-H)|--header)(?:=|\s+)'(?:(?:proxy-)?authorization|x-api-key):[ \t]*)([^'\r\n]+)(')`
}

func buildLogSecretLongFlagPattern() string {
	return `(?i)(--(?:` + joinRegexAlternation(SensitiveLongFlags) + `))(=|\s+)(?:'[^']*'|"(?:\\[\s\S]|[^"\\])*"|[^\s"';]+)`
}

func buildLogSecretUserFlagPattern() string {
	return `(?i)(^|[\s;|&])(` + joinRegexAlternation(SensitiveUserFlags) + `)(=|\s+)(?:'[^']*:[^']*'|"(?:\\[\s\S]|[^"\\])*:(?:\\[\s\S]|[^"\\])*"|[^\s"';:]+:[^\s"';]+)`
}

var (
	logSecretTokenRE        = regexp.MustCompile(buildLogSecretTokenPattern())
	logSecretPEMRE          = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	logSecretEnvRE          = regexp.MustCompile(buildLogSecretEnvPattern())
	logSecretEnvDQRE        = regexp.MustCompile(buildLogSecretEnvDQPattern())
	logSecretEnvSQRE        = regexp.MustCompile(buildLogSecretEnvSQPattern())
	logSecretJSONKeyDQRE    = regexp.MustCompile(buildLogSecretJSONKeyDQPattern())
	logSecretJSONKeySQRE    = regexp.MustCompile(buildLogSecretJSONKeySQPattern())
	logSecretAuthHeaderRE   = regexp.MustCompile(buildLogSecretAuthHeaderPattern())
	logSecretYAMLEOLRE      = regexp.MustCompile(buildLogSecretYAMLEOLPattern())
	logSecretYAMLKeyRE      = regexp.MustCompile(buildLogSecretYAMLKeyPattern())
	logSecretHeaderFlagDQRE = regexp.MustCompile(buildLogSecretHeaderFlagDQPattern())
	logSecretHeaderFlagSQRE = regexp.MustCompile(buildLogSecretHeaderFlagSQPattern())
	logSecretURLUserRE      = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@"'` + "`" + `]+@)`)
	logSecretLongFlagRE     = regexp.MustCompile(buildLogSecretLongFlagPattern())
	logSecretUserFlagRE     = regexp.MustCompile(buildLogSecretUserFlagPattern())
	logSecretUserAttRE      = regexp.MustCompile(`(^|[\s;|&])-u([^\s"';:]+:[^\s"';]+)`)
	logSecretShortPasRE     = regexp.MustCompile(`(^|[\s;|&])-p([^\s"';-]+)`)
	logSecretHoldIDRE       = regexp.MustCompile(`\bhld_[A-Za-z0-9-]{8,}\b`)
	logHostBundlePathRE     = regexp.MustCompile(`(?:/[^\s"',;)]*(?:remote-workspace-objects|workspace-objects|\.bundle|session\.db)[^\s"',;)]*)`)
)

func containsASCIIFold(s, sub string) bool {
	n := len(sub)
	if n == 0 || len(s) < n {
		return false
	}
	first := sub[0]
	if first >= 'A' && first <= 'Z' {
		first += 'a' - 'A'
	}
	firstIsAlpha := first >= 'a' && first <= 'z'
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		if firstIsAlpha {
			if (s[i] | 0x20) != first {
				continue
			}
		} else if s[i] != first {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			b := s[i+j]
			c := sub[j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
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

func containsNormalizedASCIIFold(s, sub string) bool {
	if len(sub) == 0 || len(s) == 0 {
		return false
	}
	first := sub[0]
	if first >= 'A' && first <= 'Z' {
		first += 'a' - 'A'
	}
	firstIsAlpha := first >= 'a' && first <= 'z'
	for i := 0; i < len(s); i++ {
		if firstIsAlpha {
			if (s[i] | 0x20) != first {
				continue
			}
		} else if s[i] != first {
			continue
		}
		si := i + 1
		match := true
		for j := 1; j < len(sub); j++ {
			c := sub[j]
			if c == '_' {
				if si < len(s) && (s[si] == '_' || s[si] == '-') {
					si++
				}
				continue
			}
			if si >= len(s) {
				match = false
				break
			}
			b := s[si]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c >= 'a' && c <= 'z' {
				if (b | 0x20) != c {
					match = false
					break
				}
			} else if b != c {
				match = false
				break
			}
			si++
		}
		if match {
			return true
		}
	}
	return false
}

func containsNormalizedASCIIFoldBytes(b []byte, sub string) bool {
	if len(sub) == 0 || len(b) == 0 {
		return false
	}
	first := sub[0]
	if first >= 'A' && first <= 'Z' {
		first += 'a' - 'A'
	}
	firstIsAlpha := first >= 'a' && first <= 'z'
	for i := 0; i < len(b); i++ {
		if firstIsAlpha {
			if (b[i] | 0x20) != first {
				continue
			}
		} else if b[i] != first {
			continue
		}
		si := i + 1
		match := true
		for j := 1; j < len(sub); j++ {
			c := sub[j]
			if c == '_' {
				if si < len(b) && (b[si] == '_' || b[si] == '-') {
					si++
				}
				continue
			}
			if si >= len(b) {
				match = false
				break
			}
			bv := b[si]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c >= 'a' && c <= 'z' {
				if (bv | 0x20) != c {
					match = false
					break
				}
			} else if bv != c {
				match = false
				break
			}
			si++
		}
		if match {
			return true
		}
	}
	return false
}

func maybeContainsSensitiveEnvKey(s string) bool {
	if hasNonASCII(s) {
		// Conservative fallback for Unicode SimpleFold characters (e.g. U+212A Kelvin 'K', U+017F long 's').
		return true
	}
	for _, sub := range SensitiveEnvKeySubstrings {
		if containsNormalizedASCIIFold(s, sub) {
			return true
		}
	}
	return false
}

// IsSafeYAMLNonSecretScalar reports whether an unquoted YAML/colon-space value
// is a non-secret numeric, boolean, null, empty container, or already-redacted
// placeholder scalar (such as "input_tokens: 42" or "has_password: true").
func IsSafeYAMLNonSecretScalar(val string) bool {
	if val == "" || val == "[redacted]" || val == "{}" || val == "[]" {
		return true
	}
	switch strings.ToLower(val) {
	case "true", "false", "null", "none", "nil", "yes", "no":
		return true
	}
	// Pure ASCII integer or decimal number (e.g. 0, 42, -1, 3.14).
	i := 0
	if val[0] == '-' || val[0] == '+' {
		i = 1
		if i == len(val) {
			return false
		}
	}
	sawDigit := false
	sawDot := false
	for ; i < len(val); i++ {
		c := val[i]
		if c >= '0' && c <= '9' {
			sawDigit = true
		} else if c == '.' && !sawDot {
			sawDot = true
		} else {
			return false
		}
	}
	return sawDigit
}

// IsAuthHeaderKeyBytes reports whether key is "Authorization" or "Proxy-Authorization"
// (ASCII case-insensitive), whose line-start header values redact to end-of-line.
func IsAuthHeaderKeyBytes(key []byte) bool {
	if len(key) == len("authorization") {
		return containsNormalizedASCIIFoldBytes(key, "AUTHORIZATION")
	}
	if len(key) == len("proxy-authorization") {
		return containsNormalizedASCIIFoldBytes(key, "PROXY_AUTHORIZATION")
	}
	return false
}

// IsHeaderFlagSensitiveNameBytes reports whether name is a sensitive HTTP header
// name redacted inside -H / --header flags ("Authorization", "Proxy-Authorization",
// or "X-Api-Key", ASCII case-insensitive).
func IsHeaderFlagSensitiveNameBytes(name []byte) bool {
	return equalASCIIFoldBytes(name, "authorization") ||
		equalASCIIFoldBytes(name, "proxy-authorization") ||
		equalASCIIFoldBytes(name, "x-api-key")
}

func equalASCIIFoldBytes(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// IsYAMLEOLPasswordKeyBytes reports whether a line-start YAML key name contains
// PASSWORD or PASSPHRASE (ASCII case-insensitive), whose unquoted values redact to EOL.
func IsYAMLEOLPasswordKeyBytes(key []byte) bool {
	return containsNormalizedASCIIFoldBytes(key, "PASSWORD") ||
		containsNormalizedASCIIFoldBytes(key, "PASSPHRASE")
}

func replaceLogSecretAuthHeaders(s string) string {
	return logSecretAuthHeaderRE.ReplaceAllStringFunc(s, func(match string) string {
		colon := strings.IndexByte(match, ':')
		if colon < 0 {
			return match
		}
		valStart := colon + 1
		for valStart < len(match) && (match[valStart] == ' ' || match[valStart] == '\t') {
			valStart++
		}
		if strings.TrimSpace(match[valStart:]) == "[redacted]" {
			return match
		}
		return match[:valStart] + "[redacted]"
	})
}

func replaceLogSecretYAMLEOL(s string) string {
	return logSecretYAMLEOLRE.ReplaceAllStringFunc(s, func(match string) string {
		colon := strings.IndexByte(match, ':')
		if colon < 0 {
			return match
		}
		valStart := colon + 1
		for valStart < len(match) && (match[valStart] == ' ' || match[valStart] == '\t') {
			valStart++
		}
		val := match[valStart:]
		if len(val) > 0 && val[0] != '"' && val[0] != '\'' && IsSafeYAMLNonSecretScalar(strings.TrimSpace(val)) {
			return match
		}
		return match[:valStart] + "[redacted]"
	})
}

func replaceLogSecretYAMLKeys(s string) string {
	return logSecretYAMLKeyRE.ReplaceAllStringFunc(s, func(match string) string {
		colon := strings.IndexByte(match, ':')
		if colon < 0 {
			return match
		}
		valStart := colon + 1
		for valStart < len(match) && (match[valStart] == ' ' || match[valStart] == '\t') {
			valStart++
		}
		val := match[valStart:]
		if len(val) > 0 && val[0] != '"' && val[0] != '\'' && IsSafeYAMLNonSecretScalar(val) {
			return match
		}
		return match[:valStart] + "[redacted]"
	})
}

func maybeContainsLogSecretToken(s string) bool {
	for _, kw := range SensitiveAuthKeywords {
		if containsASCIIFold(s, kw) {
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
	if strings.Contains(out, "--") {
		out = logSecretLongFlagRE.ReplaceAllString(out, "$1$2[redacted]")
	}
	hasEq := strings.IndexByte(out, '=') >= 0
	hasColon := strings.IndexByte(out, ':') >= 0
	if (hasEq || hasColon) && maybeContainsSensitiveEnvKey(out) {
		hasDQ := strings.IndexByte(out, '"') >= 0
		hasSQ := strings.IndexByte(out, '\'') >= 0
		if hasEq {
			out = logSecretEnvRE.ReplaceAllString(out, "$1=[redacted]")
			if hasDQ {
				out = logSecretEnvDQRE.ReplaceAllString(out, "$1=[redacted]")
			}
			if hasSQ {
				out = logSecretEnvSQRE.ReplaceAllString(out, "$1=[redacted]")
			}
		}
		if hasColon {
			if strings.IndexByte(out, '-') >= 0 {
				if hasDQ {
					out = logSecretHeaderFlagDQRE.ReplaceAllString(out, "$1[redacted]$3")
				}
				if hasSQ {
					out = logSecretHeaderFlagSQRE.ReplaceAllString(out, "$1[redacted]$3")
				}
			}
			if hasDQ {
				out = logSecretJSONKeyDQRE.ReplaceAllString(out, `$1"[redacted]"`)
			}
			if hasSQ {
				out = logSecretJSONKeySQRE.ReplaceAllString(out, `$1"[redacted]"`)
			}
			if strings.Contains(out, ": ") || strings.Contains(out, ":\t") {
				out = replaceLogSecretAuthHeaders(out)
				out = replaceLogSecretYAMLEOL(out)
				out = replaceLogSecretYAMLKeys(out)
			}
		}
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

// ContainsSensitiveEnvKey reports whether ident (case-insensitive, normalizing
// '-', '_', and camelCase/no-separator) contains any canonical sensitive key
// substring redacted by ScrubLogSecrets.
func ContainsSensitiveEnvKey(ident string) bool {
	if len(ident) < 5 {
		return false
	}
	for _, sub := range SensitiveEnvKeySubstrings {
		if containsNormalizedASCIIFold(ident, sub) {
			return true
		}
	}
	return false
}

// ContainsSensitiveEnvKeyBytes is the zero-allocation byte-slice equivalent of
// ContainsSensitiveEnvKey used by streaming hold rules.
func ContainsSensitiveEnvKeyBytes(ident []byte) bool {
	if len(ident) < 5 {
		return false
	}
	for _, sub := range SensitiveEnvKeySubstrings {
		if containsNormalizedASCIIFoldBytes(ident, sub) {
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
