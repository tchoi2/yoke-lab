package yokedriver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	scalesandbox "github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	httpStatusBadRequest = 400
	httpStatusForbidden  = 403

	maxARPPolicyNameLen = 128
	maxARPReasonLen     = 300
	truncatedSuffix     = "... (truncated)"
)

var (
	// secretTokenPattern scrubs common credential/token shapes if an upstream error
	// message ever echoes part of a secret or authorization header.
	secretTokenPattern = regexp.MustCompile(`(?i)((authorization|token|secret|password|api[_-]?key)\s*[:=]\s*(bearer\s+|basic\s+)?\S+|bearer\s+[a-z0-9._~+/=-]{6,}|(sk|pk|ghp|gho|ghu|ghs|ghr|glpat|xox[baprs]|akia|asia)[-_a-z0-9]{8,})`)

	// urlPattern scrubs embedded internal or upstream URLs from surfaced ARP error messages.
	urlPattern = regexp.MustCompile(`(?i)\b(?:https?|grpcs?)://\S+`)

	// bareHexSecretPattern scrubs standalone 32+ hex digit sentinels/keys.
	bareHexSecretPattern = regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`)

	// bareTokenCandidatePattern locates long token-like runs for high-entropy screening.
	bareTokenCandidatePattern = regexp.MustCompile(`\b[A-Za-z0-9+/=_-]{32,}\b`)
)

// ValidateARPPolicyRef validates an ARP outbound policy reference in either
// floating ("name") or pinned ("name@rev") form, returning its components.
func ValidateARPPolicyRef(ref string) (name, rev string, pinned bool, err error) {
	if ref == "" {
		return "", "", false, errors.New("empty policy reference")
	}
	if strings.TrimSpace(ref) != ref {
		return "", "", false, fmt.Errorf("policy reference %q contains leading or trailing whitespace", ref)
	}
	for _, r := range ref {
		if r > unicode.MaxASCII || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", "", false, fmt.Errorf("policy reference %q contains forbidden character", ref)
		}
	}

	atIdx := strings.IndexByte(ref, '@')
	if atIdx < 0 {
		if err := validateARPPolicyName(ref); err != nil {
			return "", "", false, fmt.Errorf("policy reference %q: %w", ref, err)
		}
		return ref, "", false, nil
	}

	name = ref[:atIdx]
	rev = ref[atIdx+1:]
	if strings.ContainsRune(rev, '@') {
		return "", "", false, fmt.Errorf("policy reference %q: multiple '@' separators", ref)
	}
	if err := validateARPPolicyName(name); err != nil {
		return "", "", false, fmt.Errorf("policy reference %q: %w", ref, err)
	}
	if rev == "" {
		return "", "", false, fmt.Errorf("policy reference %q: missing revision after '@'", ref)
	}
	if rev[0] < '1' || rev[0] > '9' {
		return "", "", false, fmt.Errorf("policy reference %q: revision %q must be a positive integer", ref, rev)
	}
	for i := 1; i < len(rev); i++ {
		if rev[i] < '0' || rev[i] > '9' {
			return "", "", false, fmt.Errorf("policy reference %q: revision %q must be a positive integer", ref, rev)
		}
	}
	n, convErr := strconv.Atoi(rev)
	if convErr != nil || n <= 0 {
		return "", "", false, fmt.Errorf("policy reference %q: invalid revision %q", ref, rev)
	}
	return name, rev, true, nil
}

func validateARPPolicyName(name string) error {
	if name == "" {
		return errors.New("empty policy name")
	}
	if len(name) > maxARPPolicyNameLen {
		return fmt.Errorf("policy name length %d exceeds max %d", len(name), maxARPPolicyNameLen)
	}
	if !isASCIIAlphaNum(name[0]) {
		return fmt.Errorf("policy name %q must start with an ASCII letter or digit", name)
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isASCIIAlphaNum(c) && c != '-' && c != '_' && c != '.' {
			return fmt.Errorf("policy name %q contains invalid character %q", name, c)
		}
	}
	return nil
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func validateProfileName(name string) error {
	if name == "" {
		return errors.New("empty profile name")
	}
	if err := sandboxdriver.ValidateEgressProfile(name); err != nil {
		return err
	}
	if strings.ContainsAny(name, ";=,") {
		return fmt.Errorf("profile name %q must not contain ';', '=', or ','", name)
	}
	return nil
}

func validateProfileRefs(profile string, refs []string) ([]string, error) {
	if refs == nil {
		return nil, fmt.Errorf("egress profile %q: refs list must not be null (use [] for deny-all)", profile)
	}
	out := make([]string, 0, len(refs))
	seenPolicyNames := make(map[string]string, len(refs))
	for _, rawRef := range refs {
		ref := strings.TrimSpace(rawRef)
		if ref != rawRef || ref == "" {
			return nil, fmt.Errorf("egress profile %q: invalid empty or padded policy ref %q", profile, rawRef)
		}
		pName, _, _, err := ValidateARPPolicyRef(ref)
		if err != nil {
			return nil, fmt.Errorf("egress profile %q: %w", profile, err)
		}
		if prev, dup := seenPolicyNames[pName]; dup {
			return nil, fmt.Errorf("egress profile %q: duplicate policy name %q (%q and %q)", profile, pName, prev, ref)
		}
		seenPolicyNames[pName] = ref
		out = append(out, ref)
	}
	return out, nil
}

// ParseEgressProfiles parses YOKE_ARP_EGRESS_PROFILES / --egress-profiles
// ("profile=ref[,ref...];other="). An empty right-hand side defines an explicit
// deny-all profile (external_access=[]).
func ParseEgressProfiles(raw string) (map[string][]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	entries := strings.Split(trimmed, ";")
	out := make(map[string][]string, len(entries))
	for _, rawEntry := range entries {
		entry := strings.TrimSpace(rawEntry)
		if entry == "" {
			return nil, fmt.Errorf("malformed YOKE_ARP_EGRESS_PROFILES: empty entry in %q", raw)
		}
		rawName, rawRHS, hasEq := strings.Cut(entry, "=")
		if !hasEq {
			return nil, fmt.Errorf("malformed YOKE_ARP_EGRESS_PROFILES entry %q: expected profile=ref[,ref...]", entry)
		}
		name := strings.TrimSpace(rawName)
		if err := validateProfileName(name); err != nil {
			return nil, fmt.Errorf("malformed YOKE_ARP_EGRESS_PROFILES entry %q: %w", entry, err)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("malformed YOKE_ARP_EGRESS_PROFILES: duplicate profile %q", name)
		}
		rhs := strings.TrimSpace(rawRHS)
		if rhs == "" {
			out[name] = []string{}
			continue
		}
		rawRefs := strings.Split(rhs, ",")
		refs := make([]string, 0, len(rawRefs))
		for _, r := range rawRefs {
			rt := strings.TrimSpace(r)
			if rt == "" {
				return nil, fmt.Errorf("malformed YOKE_ARP_EGRESS_PROFILES entry %q: empty policy ref", entry)
			}
			refs = append(refs, rt)
		}
		validRefs, err := validateProfileRefs(name, refs)
		if err != nil {
			return nil, fmt.Errorf("malformed YOKE_ARP_EGRESS_PROFILES: %w", err)
		}
		out[name] = validRefs
	}
	return out, nil
}

// LoadEgressProfilesFile loads and strictly validates a JSON object mapping
// profile names to lists of ARP policy refs ({profile: [refs]}).
func LoadEgressProfilesFile(path string) (map[string][]string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil, nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("read YOKE_ARP_EGRESS_PROFILES_FILE %q: %w", p, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: %w", p, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: top-level JSON value must be an object {profile: [refs]}", p)
	}
	out := make(map[string][]string)
	for dec.More() {
		keyTok, kerr := dec.Token()
		if kerr != nil {
			return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: %w", p, kerr)
		}
		name, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: expected string profile key", p)
		}
		if err := validateProfileName(name); err != nil {
			return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: invalid profile %q: %w", p, name, err)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: duplicate profile %q", p, name)
		}
		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: profile %q: %w", p, name, err)
		}
		trimmedVal := bytes.TrimSpace(rawVal)
		if len(trimmedVal) == 0 || trimmedVal[0] != '[' {
			return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: profile %q value must be a JSON array of strings", p, name)
		}
		var refs []string
		if err := json.Unmarshal(trimmedVal, &refs); err != nil {
			return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: profile %q: %w", p, name, err)
		}
		validRefs, err := validateProfileRefs(name, refs)
		if err != nil {
			return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: %w", p, err)
		}
		out[name] = validRefs
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: %w", p, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse YOKE_ARP_EGRESS_PROFILES_FILE %q: unexpected trailing JSON data", p)
	}
	return out, nil
}

func resolveConfigEgressProfiles(cfg Config) (map[string][]string, error) {
	merged := make(map[string][]string)

	if len(cfg.EgressProfiles) > 0 {
		for name, refs := range cfg.EgressProfiles {
			if err := validateProfileName(name); err != nil {
				return nil, fmt.Errorf("invalid egress profile %q: %w", name, err)
			}
			validRefs, err := validateProfileRefs(name, refs)
			if err != nil {
				return nil, err
			}
			merged[name] = validRefs
		}
	}

	if filePath := strings.TrimSpace(cfg.EgressProfilesFile); filePath != "" {
		fromFile, err := LoadEgressProfilesFile(filePath)
		if err != nil {
			return nil, err
		}
		for name, refs := range fromFile {
			if _, dup := merged[name]; dup {
				return nil, fmt.Errorf("duplicate egress profile %q across config and file %q", name, filePath)
			}
			merged[name] = refs
		}
	}

	if raw := strings.TrimSpace(cfg.EgressProfilesRaw); raw != "" {
		fromRaw, err := ParseEgressProfiles(raw)
		if err != nil {
			return nil, err
		}
		for name, refs := range fromRaw {
			if _, dup := merged[name]; dup {
				return nil, fmt.Errorf("duplicate egress profile %q across YOKE_ARP_EGRESS_PROFILES and file/config", name)
			}
			merged[name] = refs
		}
	}

	if len(merged) == 0 {
		return nil, nil
	}
	return merged, nil
}

// verifyEgressReadback compares the live sandbox's control-plane readback
// (external_access and, for containers, egress_mode == "node_gateway") against
// the requested profile policy refs.
//
// Real ARP SandboxResponse.external_access returns qualified policy names
// ("<namespace>/<name>") without a revision suffix. Comparison is therefore
// order-insensitive and matches on the policy name after the last '/'. When a
// readback entry does include "@rev", pinned wanted refs ("name@rev") require an
// exact revision match; when readback omits "@rev" (real ARP behaviour), pinned
// refs match on policy name. Missing, extra, duplicate, empty-against-nonempty,
// or malformed readback entries always fail closed.
func verifyEgressReadback(
	profile string,
	targetType scalesandbox.SandboxType,
	wantRefs []string,
	gotMode string,
	gotRefsPtr *[]string,
) ([]string, error) {
	gotRefs := []string{}
	if gotRefsPtr != nil && len(*gotRefsPtr) > 0 {
		gotRefs = make([]string, len(*gotRefsPtr))
		copy(gotRefs, *gotRefsPtr)
	}

	if targetType == scalesandbox.SandboxTypeContainer {
		if strings.ToLower(strings.TrimSpace(gotMode)) != "node_gateway" {
			return gotRefs, fmt.Errorf("egress profile %q requires container egress_mode=%q, read back %q",
				profile, "node_gateway", gotMode)
		}
	}

	if len(gotRefs) != len(wantRefs) {
		return gotRefs, fmt.Errorf("egress profile %q expects external_access=%v, read back %v",
			profile, wantRefs, gotRefs)
	}
	if len(wantRefs) == 0 {
		return gotRefs, nil
	}

	type parsedGot struct {
		raw    string
		rev    string
		pinned bool
	}
	gotByName := make(map[string]parsedGot, len(gotRefs))
	for _, rawGot := range gotRefs {
		_, gName, gRev, gPinned, perr := parseReadbackPolicyRef(rawGot)
		if perr != nil {
			return gotRefs, fmt.Errorf("egress profile %q read back malformed external_access entry %q: %w", profile, rawGot, perr)
		}
		if _, dup := gotByName[gName]; dup {
			return gotRefs, fmt.Errorf("egress profile %q read back duplicate policy %q in %v", profile, gName, gotRefs)
		}
		gotByName[gName] = parsedGot{raw: strings.TrimSpace(rawGot), rev: gRev, pinned: gPinned}
	}

	for _, w := range wantRefs {
		wName, wRev, wPinned, err := ValidateARPPolicyRef(w)
		if err != nil {
			return gotRefs, fmt.Errorf("egress profile %q invalid expected ref %q: %w", profile, w, err)
		}
		g, ok := gotByName[wName]
		if !ok {
			return gotRefs, fmt.Errorf("egress profile %q expects external_access=%v, read back %v (missing %q)",
				profile, wantRefs, gotRefs, w)
		}
		if wPinned && g.pinned && g.rev != wRev {
			return gotRefs, fmt.Errorf("egress profile %q expects pinned ref %q, read back %q",
				profile, w, g.raw)
		}
	}
	return gotRefs, nil
}

// parseReadbackPolicyRef parses a control-plane external_access readback entry in
// either qualified ("<namespace>/<name>" or "<namespace>/<name>@<rev>") or bare
// ("<name>" or "<name>@<rev>") form, validating both namespace and policy name.
func parseReadbackPolicyRef(raw string) (namespace, name, rev string, pinned bool, err error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", "", "", false, errors.New("empty or whitespace-padded entry")
	}
	for _, r := range raw {
		if r > unicode.MaxASCII || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", "", "", false, errors.New("contains forbidden character")
		}
	}
	rest := raw
	if slashIdx := strings.LastIndexByte(raw, '/'); slashIdx >= 0 {
		namespace = raw[:slashIdx]
		rest = raw[slashIdx+1:]
		if namespace == "" {
			return "", "", "", false, errors.New("empty namespace prefix before '/'")
		}
		for _, seg := range strings.Split(namespace, "/") {
			if err := validateARPPolicyName(seg); err != nil {
				return "", "", "", false, fmt.Errorf("invalid namespace segment %q: %w", seg, err)
			}
		}
	}
	name, rev, pinned, err = ValidateARPPolicyRef(rest)
	if err != nil {
		return "", "", "", false, err
	}
	return namespace, name, rev, pinned, nil
}

func (d *ARPDriver) sortedEgressProfileNames() []string {
	if len(d.egressProfiles) == 0 {
		return nil
	}
	names := make([]string, 0, len(d.egressProfiles))
	for k := range d.egressProfiles {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

type arpCreateError struct {
	sentinel error
	apiErr   *scalesandbox.APIError
	msg      string
}

func (e *arpCreateError) Error() string { return e.msg }

func (e *arpCreateError) Unwrap() []error {
	out := make([]error, 0, 2)
	if e.sentinel != nil {
		out = append(out, e.sentinel)
	}
	if e.apiErr != nil {
		out = append(out, e.apiErr)
	}
	return out
}

// formatARPCreateError surfaces ARP 400/403 create errors with scrubbed code and
// reason so callers see actionable diagnostics (e.g. outbound_policy_host_conflict,
// no gateway pool, secret-read denied) without leaking credentials or internal URLs,
// while classifying them as definite/non-retryable errors.
func formatARPCreateError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *scalesandbox.APIError
	if !errors.As(err, &apiErr) || (apiErr.StatusCode != httpStatusBadRequest && apiErr.StatusCode != httpStatusForbidden) {
		return fmt.Errorf("arp create sandbox: %w", err)
	}

	code, reason := extractARPCodeAndReason(apiErr)
	cause := scrubARPErrorText(apiErr.FailureCause)

	var b strings.Builder
	fmt.Fprintf(&b, "arp create sandbox: HTTP %d", apiErr.StatusCode)
	if code != "" {
		fmt.Fprintf(&b, " (%s)", code)
	}
	if cause != "" {
		fmt.Fprintf(&b, " [cause=%s]", cause)
	}
	if reason != "" {
		fmt.Fprintf(&b, ": %s", reason)
	}

	var sentinel error
	if apiErr.StatusCode == httpStatusBadRequest {
		sentinel = sandboxdriver.ErrInvalidParams
	}
	return &arpCreateError{
		sentinel: sentinel,
		apiErr:   apiErr,
		msg:      b.String(),
	}
}

func extractARPCodeAndReason(apiErr *scalesandbox.APIError) (code, reason string) {
	code = strings.TrimSpace(apiErr.Code)
	rawDetail := strings.TrimSpace(apiErr.Detail)
	if strings.HasPrefix(rawDetail, "{") {
		var obj struct {
			Code    string `json:"code"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
			Detail  string `json:"detail"`
		}
		if json.Unmarshal([]byte(rawDetail), &obj) == nil {
			if code == "" && strings.TrimSpace(obj.Code) != "" {
				code = strings.TrimSpace(obj.Code)
			}
			for _, candidate := range []string{obj.Reason, obj.Message, obj.Detail} {
				if c := strings.TrimSpace(candidate); c != "" {
					reason = c
					break
				}
			}
		}
	}
	if reason == "" {
		reason = rawDetail
	}
	return scrubARPErrorText(code), scrubARPErrorText(reason)
}

func scrubARPErrorText(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Replace control characters / newlines with single spaces.
	var b strings.Builder
	b.Grow(len(s))
	prevSpace := false
	for _, r := range s {
		if unicode.IsControl(r) || r == '\r' || r == '\n' || r == '\t' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		prevSpace = r == ' '
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	cleaned = urlPattern.ReplaceAllString(cleaned, "[REDACTED_URL]")
	cleaned = secretTokenPattern.ReplaceAllString(cleaned, "[REDACTED]")
	cleaned = bareHexSecretPattern.ReplaceAllString(cleaned, "[REDACTED]")
	cleaned = bareTokenCandidatePattern.ReplaceAllStringFunc(cleaned, func(tok string) string {
		if looksLikeBareHighEntropySecret(tok) {
			return "[REDACTED]"
		}
		return tok
	})
	if sandboxdriver.IsForbiddenSandboxEnvValue(cleaned) {
		return "[REDACTED]"
	}
	return truncateUTF8Bytes(cleaned, maxARPReasonLen)
}

func looksLikeBareHighEntropySecret(tok string) bool {
	if len(tok) < 32 {
		return false
	}
	var hasUpper, hasLower, hasDigit, hasB64Sym bool
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '+' || c == '/' || c == '=':
			hasB64Sym = true
		}
	}
	return hasDigit && ((hasUpper && hasLower) || hasB64Sym)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(truncatedSuffix) {
		limit := maxBytes
		for limit > 0 && !utf8.RuneStart(s[limit]) {
			limit--
		}
		return s[:limit]
	}
	limit := maxBytes - len(truncatedSuffix)
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + truncatedSuffix
}
