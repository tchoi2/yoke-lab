package sessionbundle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/tchoi2/tawl/internal/c9ingest"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/redact"
)

// KnownSecret pairs a secret category with its exact raw value held in-process.
// Values are matched in-process only and are NEVER written to reports, manifests, or logs.
type KnownSecret struct {
	Category string
	Value    string
}

// HostIdentity holds host-identifying values rewritten during export.
type HostIdentity struct {
	HomeDir  string
	DataDir  string
	WorkDir  string
	Hostname string
}

// ScrubberConfig configures deterministic secret and host-identity redaction.
type ScrubberConfig struct {
	HostIdentity        HostIdentity
	KnownSecrets        []KnownSecret
	SkipKnownValueScrub bool // test-only mutation hook
	SkipAllScrub        bool // test-only mutation hook
}

// Scrubber performs deterministic, stateful redaction with audit recording.
type Scrubber struct {
	cfg           ScrubberConfig
	knownSecrets  []KnownSecret // sorted longest-first
	placeholderOf map[string]string
	categorySeq   map[string]int

	countsByCategory map[string]int
	redactions       []ScrubRedaction
	riskyCarriers    []RiskyCarrier
}

type patternRule struct {
	category string
	re       *regexp.Regexp
	// submatchIdx > 0 means replace only that capture group (preserving surrounding syntax like KEY= or --token=).
	submatchIdx int
}

var (
	// High-confidence secret patterns checked in both transcript scrubbing and spec.toml refusal.
	// Note: PEM regex matches both literal newlines and JSON-escaped `\n` blocks.
	rePEMBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\\n|\r?\n|.)*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reAWSKey   = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	reAnthKey  = regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{6,}`)
	reOpenAI   = regexp.MustCompile(`sk-(?:proj-)?[A-Za-z0-9_-]{6,}`)
	reGoogle   = regexp.MustCompile(`AIza[A-Za-z0-9_-]{10,}`)
	reGitHub   = regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})`)
	reSlack    = regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)
	reC9Token  = regexp.MustCompile(regexp.QuoteMeta(c9ingest.TokenPrefix) + `[A-Za-z0-9_-]{8,}`)
	reURLCred  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@"'` + "`" + `]+)@`)
	reBearer   = regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{6,})`)
	reEnvSec   = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:API_KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s"',;\]})]+)`)
	reLongFlag = regexp.MustCompile(`(?i)(--(?:password|passwd|token|api[-_]?key|secret|auth(?:[-_]?token)?|access[-_]?token|private[-_]?key))(=|\s+)('[^']*'|"[^"]*"|[^\s"';]+)`)
	reUserFlag = regexp.MustCompile(`(?i)(^|[\s;|&])(-u|--user)(=|\s+)('[^']*:[^']*'|"[^"]*:[^']*"|[^\s"';:]+:[^\s"';]+)`)
	reUserAtt  = regexp.MustCompile(`(^|[\s;|&])-u([^\s"';:]+:[^\s"';]+)`)
	reShortPas = regexp.MustCompile(`(^|[\s;|&])-p([^\s"';-]+)`)
	reHoldID   = regexp.MustCompile(`\bhld_[A-Za-z0-9-]{8,}\b`)
	reHostPath = regexp.MustCompile(`(?:/[^\s"',;)]*(?:remote-workspace-objects|workspace-objects|\.bundle|session\.db)[^\s"',;)]*)`)
	reLocalUID = regexp.MustCompile(`\blocal:uid=\d+\b`)

	reEnvLine = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,}=.+`)
	reCredRef = regexp.MustCompile(`(?i)(?:^|[\s/"'=])(\.env(?:\.[a-z0-9_.-]+)?|\.npmrc|\.netrc|\.pypirc|\.pgpass|id_rsa|id_ed25519|id_ecdsa|\.aws/credentials|\.kube/config|\.docker/config\.json|credentials\.json|auth\.json|\.ssh/|\.config/tawl/env)(?:$|[\s"'/:,;])`)
)

var secretPatternRules = []patternRule{
	{category: "pem_private_key", re: rePEMBlock},
	{category: "url_credential", re: reURLCred, submatchIdx: 2},
	{category: "aws_access_key", re: reAWSKey},
	{category: "anthropic_key", re: reAnthKey},
	{category: "api_key", re: reOpenAI},
	{category: "google_api_key", re: reGoogle},
	{category: "github_token", re: reGitHub},
	{category: "slack_token", re: reSlack},
	{category: "agent_token", re: reC9Token},
	{category: "bearer_token", re: reBearer, submatchIdx: 1},
	{category: "env_secret", re: reEnvSec, submatchIdx: 2},
	{category: "cli_secret", re: reLongFlag, submatchIdx: 3},
	{category: "cli_secret", re: reUserFlag, submatchIdx: 4},
	{category: "cli_secret", re: reUserAtt, submatchIdx: 2},
	{category: "cli_secret", re: reShortPas, submatchIdx: 2},
	{category: "hold_id", re: reHoldID},
	{category: "host_path", re: reHostPath},
}

var highConfidenceSpecRules = []patternRule{
	{category: "pem_private_key", re: rePEMBlock},
	{category: "url_credential", re: reURLCred, submatchIdx: 2},
	{category: "aws_access_key", re: reAWSKey},
	{category: "anthropic_key", re: reAnthKey},
	{category: "api_key", re: reOpenAI},
	{category: "google_api_key", re: reGoogle},
	{category: "github_token", re: reGitHub},
	{category: "slack_token", re: reSlack},
	{category: "agent_token", re: reC9Token},
	{category: "bearer_token", re: reBearer, submatchIdx: 1},
	{category: "env_secret", re: reEnvSec, submatchIdx: 2},
	{category: "hold_id", re: reHoldID},
}

// NewScrubber constructs a deterministic scrubber with known-value and host-identity rules.
func NewScrubber(cfg ScrubberConfig) *Scrubber {
	var dedup []KnownSecret
	seen := make(map[string]bool)
	for _, ks := range cfg.KnownSecrets {
		v := strings.TrimSpace(ks.Value)
		if len(v) < 6 || isTrivialNonSecret(v) || seen[v] {
			continue
		}
		seen[v] = true
		cat := strings.TrimSpace(ks.Category)
		if cat == "" {
			cat = "known_secret"
		}
		dedup = append(dedup, KnownSecret{Category: cat, Value: v})
	}
	// Longest-first so shorter secrets never break matches on longer secrets containing them.
	sort.Slice(dedup, func(i, j int) bool {
		if len(dedup[i].Value) != len(dedup[j].Value) {
			return len(dedup[i].Value) > len(dedup[j].Value)
		}
		return dedup[i].Value < dedup[j].Value
	})

	cfg.HostIdentity.DataDir = strings.TrimRight(filepath.Clean(strings.TrimSpace(cfg.HostIdentity.DataDir)), string(filepath.Separator))
	if cfg.HostIdentity.DataDir == "." || cfg.HostIdentity.DataDir == "/" {
		cfg.HostIdentity.DataDir = ""
	}
	cfg.HostIdentity.HomeDir = strings.TrimRight(filepath.Clean(strings.TrimSpace(cfg.HostIdentity.HomeDir)), string(filepath.Separator))
	if cfg.HostIdentity.HomeDir == "." || cfg.HostIdentity.HomeDir == "/" {
		cfg.HostIdentity.HomeDir = ""
	}
	cfg.HostIdentity.WorkDir = strings.TrimRight(filepath.Clean(strings.TrimSpace(cfg.HostIdentity.WorkDir)), string(filepath.Separator))
	if cfg.HostIdentity.WorkDir == "." || cfg.HostIdentity.WorkDir == "/" {
		cfg.HostIdentity.WorkDir = ""
	}
	cfg.HostIdentity.Hostname = strings.TrimSpace(cfg.HostIdentity.Hostname)

	return &Scrubber{
		cfg:              cfg,
		knownSecrets:     dedup,
		placeholderOf:    make(map[string]string),
		categorySeq:      make(map[string]int),
		countsByCategory: make(map[string]int),
	}
}

func isTrivialNonSecret(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	switch low {
	case "true", "false", "127.0.0.1", "localhost", "0.0.0.0", "none", "null", "default":
		return true
	}
	return false
}

// CollectDaemonKnownSecrets gathers all exact secret values known to the daemon in-process:
// auth_token, provider keys from config/env/env-file, every value from the daemon env file
// (catching shapeless secrets), active agent tokens, C9 ingest tokens, and active hold IDs.
func CollectDaemonKnownSecrets(cfg config.Config, envFilePath string, activeAgentTokens, activeIngestTokens, activeHoldIDs []string) []KnownSecret {
	var out []KnownSecret
	add := func(cat, val string) {
		val = strings.TrimSpace(val)
		if len(val) < 6 || isTrivialNonSecret(val) {
			return
		}
		out = append(out, KnownSecret{Category: cat, Value: val})
	}

	add("auth_token", cfg.AuthToken)
	add("auth_token", os.Getenv("TAWL_AUTH_TOKEN"))
	add("auth_token", os.Getenv("TAWL_TOKEN"))

	add("provider_key", cfg.GeminiAPIKey)
	add("provider_key", cfg.OpenAIAPIKey)
	add("provider_key", cfg.AnthropicAPIKey)
	if cfg.LocalAPIKey != "" && cfg.LocalAPIKey != "local-ai-lab" {
		add("provider_key", cfg.LocalAPIKey)
	}
	for _, p := range cfg.Providers {
		add("provider_key", p.APIKey)
		if p.APIKeyEnv != "" {
			add("provider_key", os.Getenv(p.APIKeyEnv))
		}
	}

	// Read every non-empty value from the daemon's env file (catching shapeless secrets too).
	if strings.TrimSpace(envFilePath) != "" {
		for k, v := range config.ReadEnvFile(envFilePath) {
			cat := "env_file_secret"
			upper := strings.ToUpper(k)
			if strings.Contains(upper, "GEMINI") || strings.Contains(upper, "OPENAI") ||
				strings.Contains(upper, "ANTHROPIC") || strings.Contains(upper, "GOOGLE") ||
				strings.Contains(upper, "LOCAL_API") {
				cat = "provider_key"
			} else if strings.Contains(upper, "AUTH_TOKEN") || upper == "TAWL_TOKEN" {
				cat = "auth_token"
			}
			add(cat, v)
		}
	}

	// Scan process environment for secret-like keys.
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		upper := strings.ToUpper(k)
		if upper == "GEMINI_API_KEY" || upper == "GOOGLE_API_KEY" ||
			upper == "OPENAI_API_KEY" || upper == "ANTHROPIC_API_KEY" ||
			upper == "LOCAL_API_KEY" || upper == "OPENCODE_SERVER_PASSWORD" ||
			strings.HasSuffix(upper, "_API_KEY") || strings.HasSuffix(upper, "_APIKEY") ||
			strings.HasSuffix(upper, "_SECRET") || strings.HasSuffix(upper, "_TOKEN") ||
			strings.HasSuffix(upper, "_PASSWORD") || strings.HasSuffix(upper, "_PRIVATE_KEY") {
			cat := "daemon_secret"
			if strings.Contains(upper, "API_KEY") || strings.Contains(upper, "APIKEY") {
				cat = "provider_key"
			}
			add(cat, v)
		}
	}

	for _, tok := range activeAgentTokens {
		add("agent_token", tok)
	}
	for _, tok := range activeIngestTokens {
		add("agent_token", tok)
	}
	for _, h := range activeHoldIDs {
		add("hold_id", h)
	}
	return out
}

func (s *Scrubber) placeholder(category, raw string) string {
	key := category + "\x00" + raw
	if p, ok := s.placeholderOf[key]; ok {
		return p
	}
	s.categorySeq[category]++
	p := fmt.Sprintf("[REDACTED:%s:%d]", category, s.categorySeq[category])
	s.placeholderOf[key] = p
	return p
}

func (s *Scrubber) record(member, location, category, placeholder, surrounding string) {
	s.countsByCategory[category]++
	s.redactions = append(s.redactions, ScrubRedaction{
		Member:      member,
		Location:    location,
		Category:    category,
		Placeholder: placeholder,
		Context:     surrounding,
	})
}

func contextAroundPlaceholder(scrubbedText, placeholder string) string {
	idx := strings.Index(scrubbedText, placeholder)
	if idx < 0 {
		return placeholder
	}
	const pad = 20
	lo := idx - pad
	if lo < 0 {
		lo = 0
	}
	hi := idx + len(placeholder) + pad
	if hi > len(scrubbedText) {
		hi = len(scrubbedText)
	}
	snippet := scrubbedText[lo:hi]
	snippet = strings.ReplaceAll(snippet, "\r", " ")
	snippet = strings.ReplaceAll(snippet, "\n", "\\n")
	if len(snippet) > 120 {
		snippet = snippet[:117] + "..."
	}
	return snippet
}

func isAlreadyRedacted(val string) bool {
	trimmed := strings.TrimSpace(val)
	if strings.HasPrefix(trimmed, "[REDACTED:") && strings.HasSuffix(trimmed, "]") {
		return true
	}
	return trimmed == "[redacted]" || trimmed == "[redacted-path]" || trimmed == OmittedToolOutputMarker
}

// ScrubText applies known-value scrub, pattern scrub, redact.ScrubLogSecrets safety net,
// and host-identity rewriting to a plain text string.
func (s *Scrubber) ScrubText(member, location, in string) string {
	if s == nil || s.cfg.SkipAllScrub || in == "" {
		return in
	}
	startRedactions := len(s.redactions)
	out := in

	// 1. Exact known-value scrub (catches shapeless secrets, daemon auth_token, env-file keys, tokens, hold IDs).
	if !s.cfg.SkipKnownValueScrub {
		for _, ks := range s.knownSecrets {
			out = s.replaceExactSecret(member, location, out, ks.Category, ks.Value)
			// Also check JSON-escaped representation (e.g. multi-line or quoted secrets inside JSON strings).
			if jb, err := json.Marshal(ks.Value); err == nil && len(jb) >= 2 {
				escaped := string(jb[1 : len(jb)-1])
				if escaped != ks.Value && len(escaped) >= 6 {
					out = s.replaceExactSecret(member, location, out, ks.Category, escaped)
				}
			}
		}
	}

	// 2. Pattern-based secret rules with deterministic placeholders.
	for _, rule := range secretPatternRules {
		out = s.applyPatternRule(member, location, out, rule)
	}

	// 3. Final safety net via canonical redact.ScrubLogSecrets so we are strictly a superset.
	out = s.applyCanonicalSafetyNet(member, location, out)

	// 4. Host-identity rewriting (DataDir BEFORE HomeDir since DataDir often lives inside HomeDir).
	out = s.rewriteHostIdentity(member, location, out)

	// Populate masked context strictly from the final fully-scrubbed output so no
	// adjacent or partial secret bytes can ever leak into scrub-report.json.
	for i := startRedactions; i < len(s.redactions); i++ {
		if s.redactions[i].Context == "" {
			s.redactions[i].Context = contextAroundPlaceholder(out, s.redactions[i].Placeholder)
		}
	}

	// 5. Risky carrier detection (inspect original size & structural cues without storing raw secrets).
	s.inspectRiskyCarrier(member, location, in, len(s.redactions)-startRedactions)

	return out
}

func (s *Scrubber) replaceExactSecret(member, location, text, category, needle string) string {
	if needle == "" || !strings.Contains(text, needle) {
		return text
	}
	ph := s.placeholder(category, needle)
	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	for {
		idx := strings.Index(text[pos:], needle)
		if idx < 0 {
			b.WriteString(text[pos:])
			break
		}
		absStart := pos + idx
		absEnd := absStart + len(needle)
		b.WriteString(text[pos:absStart])
		b.WriteString(ph)
		s.record(member, location, category, ph, "")
		pos = absEnd
	}
	return b.String()
}

func (s *Scrubber) applyPatternRule(member, location, text string, rule patternRule) string {
	matches := rule.re.FindAllStringSubmatchIndex(text, -1)
	if len(matches) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, loc := range matches {
		mStart, mEnd := loc[0], loc[1]
		if rule.submatchIdx > 0 {
			si := rule.submatchIdx * 2
			if si+1 >= len(loc) || loc[si] < 0 || loc[si+1] < 0 {
				continue
			}
			mStart, mEnd = loc[si], loc[si+1]
		}
		if mStart < last || mEnd <= mStart {
			continue
		}
		rawVal := text[mStart:mEnd]
		if isAlreadyRedacted(rawVal) {
			continue
		}
		ph := s.placeholder(rule.category, rawVal)
		b.WriteString(text[last:mStart])
		b.WriteString(ph)
		s.record(member, location, rule.category, ph, "")
		last = mEnd
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

func (s *Scrubber) applyCanonicalSafetyNet(member, location, text string) string {
	scrubbed := redact.ScrubLogSecrets(text)
	if scrubbed == text {
		return text
	}
	// Replace any literal `[redacted]` / `[redacted-path]` introduced by ScrubLogSecrets
	// with deterministic `[REDACTED:secret:<n>]` placeholders.
	out := scrubbed
	for _, marker := range []struct {
		tok string
		cat string
	}{
		{"[redacted-path]", "host_path"},
		{"[redacted]", "secret"},
	} {
		for strings.Contains(out, marker.tok) {
			idx := strings.Index(out, marker.tok)
			ph := s.placeholder(marker.cat, fmt.Sprintf("%s@%s:%d", marker.tok, location, idx))
			out = out[:idx] + ph + out[idx+len(marker.tok):]
			s.record(member, location, marker.cat, ph, "")
		}
	}
	return out
}

func (s *Scrubber) rewriteHostIdentity(member, location, text string) string {
	out := text
	replaceHost := func(needle, repl string) {
		if needle == "" || !strings.Contains(out, needle) {
			return
		}
		count := strings.Count(out, needle)
		out = strings.ReplaceAll(out, needle, repl)
		for i := 0; i < count; i++ {
			s.record(member, location, "host_identity", repl, repl)
		}
	}
	if s.cfg.HostIdentity.DataDir != "" {
		replaceHost(s.cfg.HostIdentity.DataDir, "<tawl-data>")
	}
	if s.cfg.HostIdentity.WorkDir != "" {
		replaceHost(s.cfg.HostIdentity.WorkDir, "<workspace>")
	}
	if s.cfg.HostIdentity.HomeDir != "" {
		replaceHost(s.cfg.HostIdentity.HomeDir, "~")
	}
	if s.cfg.HostIdentity.Hostname != "" {
		replaceHost(s.cfg.HostIdentity.Hostname, "<host>")
	}
	if reLocalUID.MatchString(out) {
		matches := reLocalUID.FindAllStringIndex(out, -1)
		out = reLocalUID.ReplaceAllString(out, "local:exporter")
		for range matches {
			s.record(member, location, "host_identity", "local:exporter", "local:exporter")
		}
	}
	return out
}

// ScrubJSONValue recursively scrubs decoded JSON values using sensitive-key detection
// (matching redact.IsSensitiveKey) plus ScrubText on every string leaf.
func (s *Scrubber) ScrubJSONValue(member, location string, v any) any {
	if s == nil || s.cfg.SkipAllScrub {
		return v
	}
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := tv[k]
			childLoc := location + "." + k
			if redact.IsSensitiveKey(k) {
				rawStr := fmt.Sprintf("%v", val)
				if !isAlreadyRedacted(rawStr) && strings.TrimSpace(rawStr) != "" {
					ph := s.placeholder("sensitive_key", k+"\x00"+rawStr)
					s.record(member, childLoc, "sensitive_key", ph, k+"="+ph)
					out[k] = ph
				} else {
					out[k] = val
				}
			} else {
				out[k] = s.ScrubJSONValue(member, childLoc, val)
			}
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = s.ScrubJSONValue(member, fmt.Sprintf("%s[%d]", location, i), item)
		}
		return out
	case string:
		return s.ScrubText(member, location, tv)
	default:
		return v
	}
}

// ScrubJSONString scrubs a JSON payload string (like tool args_json or trajectory payload_json),
// falling back to ScrubText when raw is not valid JSON.
func (s *Scrubber) ScrubJSONString(member, location, raw string) string {
	if s == nil || s.cfg.SkipAllScrub {
		return raw
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "[]" {
		return trimmed
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return s.ScrubText(member, location, trimmed)
	}
	redacted := s.ScrubJSONValue(member, location, parsed)
	b, err := json.Marshal(redacted)
	if err != nil {
		return s.ScrubText(member, location, trimmed)
	}
	return string(b)
}

func (s *Scrubber) inspectRiskyCarrier(member, location, origText string, redactionCount int) {
	if len(origText) == 0 {
		return
	}
	var reasons []string
	// Detect env dump (>= 3 KEY=VALUE lines).
	envLines := 0
	for _, ln := range strings.Split(origText, "\n") {
		if reEnvLine.MatchString(strings.TrimSpace(ln)) {
			envLines++
			if envLines >= 3 {
				reasons = append(reasons, "env_dump")
				break
			}
		}
	}
	// Detect dotfile / credentials file references.
	if reCredRef.MatchString(origText) {
		reasons = append(reasons, "credential_or_dotfile_reference")
	}
	// Detect large outputs (>= 16 KiB).
	if len(origText) >= 16*1024 {
		reasons = append(reasons, "large_output")
	}
	if redactionCount >= 2 {
		reasons = append(reasons, "multiple_redactions")
	}
	if len(reasons) == 0 {
		return
	}
	s.riskyCarriers = append(s.riskyCarriers, RiskyCarrier{
		Member:     member,
		Location:   location,
		Reasons:    reasons,
		SizeBytes:  len(origText),
		Redactions: redactionCount,
	})
}

// ScanSpecRaw inspects raw spec.toml bytes for high-confidence secrets without mutating
// the spec (specs are content-addressed). Returns ErrSpecContainsSecret if any is found.
func (s *Scrubber) ScanSpecRaw(raw []byte) error {
	if s == nil || s.cfg.SkipAllScrub || len(raw) == 0 {
		return nil
	}
	text := string(raw)
	if !s.cfg.SkipKnownValueScrub {
		for _, ks := range s.knownSecrets {
			if strings.Contains(text, ks.Value) {
				return fmt.Errorf("%w: spec.toml contains known secret (%s)", ErrSpecContainsSecret, ks.Category)
			}
		}
	}
	for _, rule := range highConfidenceSpecRules {
		if rule.re.MatchString(text) {
			return fmt.Errorf("%w: spec.toml matches high-confidence secret pattern (%s)", ErrSpecContainsSecret, rule.category)
		}
	}
	return nil
}

// ScanWorkspaceBlob inspects a single exported workspace file's raw bytes for known
// in-process secrets and high-confidence secret patterns without mutating workspace files.
// Raw secret bytes are NEVER included in the returned hits.
func (s *Scrubber) ScanWorkspaceBlob(relPath string, raw []byte) []WorkspaceSecretHit {
	if s == nil || s.cfg.SkipAllScrub || len(raw) == 0 {
		return nil
	}
	seenCat := make(map[string]bool)
	var hits []WorkspaceSecretHit
	addHit := func(cat string) {
		if seenCat[cat] {
			return
		}
		seenCat[cat] = true
		hits = append(hits, WorkspaceSecretHit{
			Path:     relPath,
			Category: cat,
		})
	}
	if !s.cfg.SkipKnownValueScrub {
		for _, ks := range s.knownSecrets {
			if bytes.Contains(raw, []byte(ks.Value)) {
				addHit(ks.Category)
			}
		}
	}
	for _, rule := range highConfidenceSpecRules {
		if rule.re.Match(raw) {
			addHit(rule.category)
		}
	}
	return hits
}

// SelfScanRawBytes scans the raw bytes of an exported member (including SQLite free pages)
// for any remaining known secrets, high-confidence secret patterns, or host-identity strings.
func (s *Scrubber) SelfScanRawBytes(member string, raw []byte) error {
	if s == nil || len(raw) == 0 {
		return nil
	}
	if !s.cfg.SkipKnownValueScrub {
		for _, ks := range s.knownSecrets {
			if bytes.Contains(raw, []byte(ks.Value)) {
				return fmt.Errorf("%w: member %q contains unredacted known secret (%s)", ErrRawScanLeak, member, ks.Category)
			}
		}
	}
	for _, rule := range []struct {
		cat string
		re  *regexp.Regexp
	}{
		{"pem_private_key", rePEMBlock},
		{"aws_access_key", reAWSKey},
		{"anthropic_key", reAnthKey},
		{"github_token", reGitHub},
		{"google_api_key", reGoogle},
		{"slack_token", reSlack},
		{"agent_token", reC9Token},
	} {
		if rule.re.Match(raw) {
			return fmt.Errorf("%w: member %q contains unredacted %s pattern", ErrRawScanLeak, member, rule.cat)
		}
	}
	if s.cfg.HostIdentity.DataDir != "" && bytes.Contains(raw, []byte(s.cfg.HostIdentity.DataDir)) {
		return fmt.Errorf("%w: member %q contains host data dir", ErrRawScanLeak, member)
	}
	if s.cfg.HostIdentity.HomeDir != "" && bytes.Contains(raw, []byte(s.cfg.HostIdentity.HomeDir)) {
		return fmt.Errorf("%w: member %q contains host HOME path", ErrRawScanLeak, member)
	}
	if s.cfg.HostIdentity.Hostname != "" && bytes.Contains(raw, []byte(s.cfg.HostIdentity.Hostname)) {
		return fmt.Errorf("%w: member %q contains host hostname", ErrRawScanLeak, member)
	}
	if reLocalUID.Match(raw) {
		return fmt.Errorf("%w: member %q contains raw local:uid principal", ErrRawScanLeak, member)
	}
	return nil
}

// Report returns the immutable ScrubReport snapshot (containing zero raw secret values).
func (s *Scrubber) Report() ScrubReport {
	counts := make(map[string]int, len(s.countsByCategory))
	for k, v := range s.countsByCategory {
		counts[k] = v
	}
	// Sort risky carriers by redactions DESC, then size DESC; cap top 20 for summary readability.
	carriers := append([]RiskyCarrier(nil), s.riskyCarriers...)
	sort.Slice(carriers, func(i, j int) bool {
		if carriers[i].Redactions != carriers[j].Redactions {
			return carriers[i].Redactions > carriers[j].Redactions
		}
		if carriers[i].SizeBytes != carriers[j].SizeBytes {
			return carriers[i].SizeBytes > carriers[j].SizeBytes
		}
		return carriers[i].Location < carriers[j].Location
	})
	if len(carriers) > 20 {
		carriers = carriers[:20]
	}
	reds := append([]ScrubRedaction(nil), s.redactions...)
	if reds == nil {
		reds = []ScrubRedaction{}
	}
	return ScrubReport{
		TotalRedactions:  len(reds),
		CountsByCategory: counts,
		Redactions:       reds,
		RiskyCarriers:    carriers,
	}
}
