package workspace

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/tchoi2/yoke/internal/adapter"
)

const maxSymlinkHops = 40

// NormalizeRelPath normalizes a repo-relative path to a clean, slash-separated form
// with no leading "./", no repeated slashes, no NUL bytes, no backslashes, no leading "/",
// and no ".." traversal segments. Whitespace is preserved verbatim so paths like
// " src/app.go" or "src/app.go " cannot masquerade as "src/app.go".
func NormalizeRelPath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty path")
	}
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("path contains NUL byte")
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("path %q contains forbidden backslash", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("absolute path %q is not repo-relative", raw)
	}
	cleaned := path.Clean(raw)
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path %q escapes workspace root", raw)
	}
	return cleaned, nil
}

// NormalizePattern cleans a policy pattern into canonical slash-separated form while
// stripping leading "/", rejecting backslashes / NUL / ".." traversal, and preserving
// trailing "/" directory semantics and glob metacharacters.
func NormalizePattern(raw string) (string, bool) {
	if strings.ContainsRune(raw, 0) || strings.ContainsRune(raw, '\\') {
		return "", false
	}
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", false
	}
	trailingSlash := strings.HasSuffix(p, "/")
	p = strings.TrimLeft(p, "/")
	p = strings.TrimPrefix(p, "./")
	if p == "" {
		if trailingSlash {
			return ".", true
		}
		return "", false
	}
	p = path.Clean(p)
	p = strings.TrimPrefix(p, "./")
	if p == "" || p == ".." || strings.HasPrefix(p, "../") {
		return "", false
	}
	if p == "." {
		return ".", true
	}
	if trailingSlash && !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p, true
}

// IsGitInternalPath reports whether a repo-relative path contains ".git" or any
// case, NTFS (trailing dot/space, 8.3 short name git~N, ADS ::$DATA), or HFS+
// (ignorable Unicode codepoint) equivalent in any raw slash-delimited segment.
// Backslashes are never converted to slashes.
func IsGitInternalPath(rel string) bool {
	if rel == "" {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if isGitSegment(seg) {
			return true
		}
	}
	return false
}

func isGitSegment(seg string) bool {
	if seg == "" {
		return false
	}
	// Strip HFS+ ignorable Unicode codepoints before checking.
	var b strings.Builder
	b.Grow(len(seg))
	for _, r := range seg {
		if isHFSIgnorableRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	s := b.String()
	// Strip NTFS Alternate Data Stream suffix (e.g. ".git::$DATA", "git~1:$DATA").
	if idx := strings.IndexByte(s, ':'); idx >= 0 {
		s = s[:idx]
	}
	// Strip NTFS trailing dots and spaces (e.g. ".git.", ".git ", ".git...").
	s = strings.TrimRight(s, ". ")
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	if lower == ".git" {
		return true
	}
	// Catch Windows 8.3 short-name aliases for ".git" (git~1, git~2, ...).
	if strings.HasPrefix(lower, "git~") && len(lower) > len("git~") {
		allDigits := true
		for i := len("git~"); i < len(lower); i++ {
			if lower[i] < '0' || lower[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	return false
}

func isHFSIgnorableRune(r rune) bool {
	switch {
	case r == 0x00ad, r == 0x034f, r == 0x115f, r == 0x1160,
		r == 0x17b4, r == 0x17b5,
		r >= 0x180b && r <= 0x180e,
		r >= 0x200b && r <= 0x200f,
		r >= 0x202a && r <= 0x202e,
		r >= 0x2060 && r <= 0x2064,
		r >= 0x206a && r <= 0x206f,
		r == 0x3164, r == 0xfeff, r == 0xffa0:
		return true
	default:
		return false
	}
}

// MatchPath reports whether repo-relative path rel matches any pattern in patterns
// using denylist semantics (matching directory descendants of glob/dir patterns).
// Whitespace in rel is preserved verbatim and backslashes are never translated.
func MatchPath(rel string, patterns []string, caseInsensitive bool) bool {
	return matchPathWithMode(rel, patterns, caseInsensitive, true)
}

func matchPathWithMode(rel string, patterns []string, caseInsensitive bool, matchDescendants bool) bool {
	if len(patterns) == 0 || rel == "" {
		return false
	}
	if strings.ContainsRune(rel, 0) || strings.ContainsRune(rel, '\\') {
		return false
	}
	normRel := path.Clean(rel)
	normRel = strings.TrimPrefix(normRel, "./")
	outside := normRel == ".." || strings.HasPrefix(normRel, "../") || strings.HasPrefix(normRel, "/")
	if caseInsensitive {
		normRel = strings.ToLower(normRel)
	}

	for _, rawPat := range patterns {
		pat, ok := NormalizePattern(rawPat)
		if !ok {
			continue
		}
		if caseInsensitive {
			pat = strings.ToLower(pat)
		}

		if pat == "." || pat == "*" || pat == "**" {
			if !outside && normRel != "" {
				return true
			}
			continue
		}

		// Trailing slash denotes a directory (literal OR glob, e.g. "docs/", "**/secrets/", "docs*/", "packages/*/config/").
		if strings.HasSuffix(pat, "/") {
			dir := strings.TrimSuffix(pat, "/")
			if normRel == dir || strings.HasPrefix(normRel, dir+"/") {
				return true
			}
			if hasGlobMeta(dir) {
				if matchDoubleStar(dir, normRel) || matchDoubleStar(dir+"/**", normRel) {
					return true
				}
			}
			continue
		}

		// Exact literal match always succeeds first (protects literal bracket paths such as "app/[id]/page.tsx").
		if normRel == pat {
			return true
		}

		// Literal directory prefix match (when pattern has no glob metacharacters, or in denylist mode).
		if (!hasGlobMeta(pat) || matchDescendants) && strings.HasPrefix(normRel, pat+"/") {
			return true
		}

		if hasGlobMeta(pat) {
			if matchDoubleStar(pat, normRel) {
				return true
			}
			if !strings.Contains(pat, "/") {
				if matchSegGlob(pat, path.Base(normRel)) {
					return true
				}
			}
			// In denylist mode (ROPaths / DeniedPaths), directory globs such as "**/secrets" or "docs*"
			// also cover all descendants beneath matched directories. In RWPaths allowlist mode,
			// file globs without trailing "/" (e.g. "src/*.go") must NOT expand to "src/fake.go/backdoor.sh".
			if matchDescendants {
				if matchDoubleStar(pat+"/**", normRel) {
					return true
				}
			}
			continue
		}
	}
	return false
}

func hasGlobMeta(s string) bool {
	return strings.ContainsAny(s, "*?[")
}

func matchSegGlob(pat, seg string) bool {
	if pat == seg {
		return true
	}
	ok, err := path.Match(pat, seg)
	if err != nil {
		// Fail closed onto literal comparison rather than silently failing open on ErrBadPattern.
		return pat == seg
	}
	return ok
}

func matchDoubleStar(pattern, target string) bool {
	patSegs := strings.Split(pattern, "/")
	pathSegs := strings.Split(target, "/")
	return matchSegs(patSegs, pathSegs)
}

func matchSegs(pat, target []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for len(pat) > 1 && pat[1] == "**" {
				pat = pat[1:]
			}
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(target); i++ {
				if matchSegs(pat[1:], target[i:]) {
					return true
				}
			}
			return false
		}
		if len(target) == 0 {
			return false
		}
		if !matchSegGlob(pat[0], target[0]) {
			return false
		}
		pat = pat[1:]
		target = target[1:]
	}
	return len(target) == 0
}

func (p PathPolicy) denylistCaseInsensitive() bool {
	return !p.CaseSensitiveDenylists
}

// IsEmpty reports whether all path pattern lists (RWPaths, ROPaths, DeniedPaths) are empty.
func (p PathPolicy) IsEmpty() bool {
	return len(p.RWPaths) == 0 && len(p.ROPaths) == 0 && len(p.DeniedPaths) == 0
}

// IsZero reports whether the PathPolicy has no patterns and default boolean flags.
func (p PathPolicy) IsZero() bool {
	return p.IsEmpty() && !p.CaseInsensitive && !p.CaseSensitiveDenylists
}

// Canonical returns a normalized, deduplicated, deterministically sorted copy of p.
func (p PathPolicy) Canonical() PathPolicy {
	return PathPolicy{
		RWPaths:                canonicalizePatterns(p.RWPaths),
		ROPaths:                canonicalizePatterns(p.ROPaths),
		DeniedPaths:            canonicalizePatterns(p.DeniedPaths),
		CaseInsensitive:        p.CaseInsensitive,
		CaseSensitiveDenylists: p.CaseSensitiveDenylists,
	}
}

// Equal reports whether p and other represent the exact same canonical PathPolicy.
func (p PathPolicy) Equal(other PathPolicy) bool {
	a := p.Canonical()
	b := other.Canonical()
	return a.CaseInsensitive == b.CaseInsensitive &&
		a.CaseSensitiveDenylists == b.CaseSensitiveDenylists &&
		slices.Equal(a.RWPaths, b.RWPaths) &&
		slices.Equal(a.ROPaths, b.ROPaths) &&
		slices.Equal(a.DeniedPaths, b.DeniedPaths)
}

func canonicalizePatterns(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		pat, ok := NormalizePattern(r)
		if !ok || seen[pat] {
			continue
		}
		seen[pat] = true
		out = append(out, pat)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

// Classify evaluates rel against PathPolicy with strict security precedence:
//  1. Malformed, backslash, or escaping path -> "denied_paths"
//  2. `.git/` internal path (always case/NTFS/HFS-insensitive) -> "denied_paths"
//  3. DeniedPaths (case-insensitive by default) -> "denied_paths"
//  4. ROPaths (case-insensitive by default) -> "ro_paths"
//  5. Non-empty RWPaths not matching rel (strictly case-sensitive by default) -> "rw_paths"
//  6. Otherwise allowed ("", true).
func (p PathPolicy) Classify(rawRel string) (policy string, allowed bool) {
	if IsGitInternalPath(rawRel) {
		return "denied_paths", false
	}
	rel, err := NormalizeRelPath(rawRel)
	if err != nil {
		return "denied_paths", false
	}
	if IsGitInternalPath(rel) {
		return "denied_paths", false
	}
	foldDeny := p.denylistCaseInsensitive()
	if matchPathWithMode(rel, p.DeniedPaths, foldDeny, true) {
		return "denied_paths", false
	}
	if matchPathWithMode(rel, p.ROPaths, foldDeny, true) {
		return "ro_paths", false
	}
	if len(p.RWPaths) > 0 && !matchPathWithMode(rel, p.RWPaths, p.CaseInsensitive, false) {
		return "rw_paths", false
	}
	return "", true
}

// ancestorProtectedPolicy reports whether dirRel (a normalized repo-relative directory path,
// or "." for the workspace root) is a parent/ancestor of ".git/", any DeniedPaths entry,
// or any ROPaths entry, checking both actual tree entries beneath dirRel/ and static patterns.
func (p PathPolicy) ancestorProtectedPolicy(dirRel string, isKnownRegularFile bool, treePaths []string) (string, bool) {
	if dirRel == "." || dirRel == "" {
		// Workspace root always encloses ".git/" (and any ro_paths/denied_paths).
		return "denied_paths", true
	}
	// A known regular file cannot enclose child entries.
	if isKnownRegularFile {
		return "", false
	}

	foldDeny := p.denylistCaseInsensitive()
	dirPrefix := dirRel + "/"
	dirPrefixCmp := dirPrefix
	if foldDeny {
		dirPrefixCmp = strings.ToLower(dirPrefix)
	}

	// 1. Check all actual paths in the snapshot tree residing beneath dirRel/.
	for _, tp := range treePaths {
		tpCmp := tp
		if foldDeny {
			tpCmp = strings.ToLower(tp)
		}
		if !strings.HasPrefix(tpCmp, dirPrefixCmp) {
			continue
		}
		if IsGitInternalPath(tp) || matchPathWithMode(tp, p.DeniedPaths, foldDeny, true) {
			return "denied_paths", true
		}
		if matchPathWithMode(tp, p.ROPaths, foldDeny, true) {
			return "ro_paths", true
		}
	}

	// 2. Check static policy patterns (literal prefixes AND globs) that can match inside dirRel/.
	checkList := func(patterns []string) bool {
		for _, rawPat := range patterns {
			pat, ok := NormalizePattern(rawPat)
			if !ok || pat == "." {
				continue
			}
			cleanPat := strings.TrimSuffix(pat, "/")
			if patternCouldMatchUnderDir(cleanPat, dirRel, foldDeny) {
				return true
			}
		}
		return false
	}
	if checkList(p.DeniedPaths) {
		return "denied_paths", true
	}
	if checkList(p.ROPaths) {
		return "ro_paths", true
	}
	return "", false
}

func patternCouldMatchUnderDir(cleanPat, dirRel string, fold bool) bool {
	p := cleanPat
	d := dirRel
	if fold {
		p = strings.ToLower(p)
		d = strings.ToLower(d)
	}
	// Literal descendant prefix (e.g. pat="docs/api", dir="docs").
	if strings.HasPrefix(p, d+"/") {
		return true
	}
	// Single-segment wildcard pattern (e.g. "*.env", "*.pem") or leading "**" ("**/*.env", "**/secrets")
	// can match files placed inside any directory!
	if !strings.Contains(p, "/") && hasGlobMeta(p) {
		return true
	}
	if p == "**" || strings.HasPrefix(p, "**/") {
		return true
	}
	// Multi-segment glob whose leading segments match dirRel (e.g. pat="app*/config", dir="app1").
	patSegs := strings.Split(p, "/")
	dirSegs := strings.Split(d, "/")
	if len(patSegs) > len(dirSegs) && matchSegs(patSegs[:len(dirSegs)], dirSegs) {
		return true
	}
	return false
}

// ClassifySymlinkTarget resolves a symlink at repo-relative linkPath pointing to rawTarget
// purely in-memory against worktreeRoot (and canonicalRoot) plus the candidate snapshot's
// symlink map, preventing any TOCTOU against the live working directory.
//
// It returns (policy, action, resolvedTarget, blocked).
func (p PathPolicy) ClassifySymlinkTarget(
	linkPath string,
	rawTarget string,
	worktreeRoot string,
	canonicalRoot string,
	candidateSymlinks map[string]string,
) (policy, action, resolved string, blocked bool) {
	return p.classifySymlinkTargetWithTree(linkPath, rawTarget, worktreeRoot, canonicalRoot, candidateSymlinks, nil, nil)
}

func (p PathPolicy) classifySymlinkTargetWithTree(
	linkPath string,
	rawTarget string,
	worktreeRoot string,
	canonicalRoot string,
	candidateSymlinks map[string]string,
	snapshotFiles map[string]bool,
	allTreePaths []string,
) (policy, action, resolved string, blocked bool) {
	if strings.ContainsRune(rawTarget, 0) || rawTarget == "" || strings.ContainsRune(rawTarget, '\\') {
		return "denied_paths", "symlink_invalid", rawTarget, true
	}

	normLink, err := NormalizeRelPath(linkPath)
	if err != nil {
		return "denied_paths", "symlink_invalid", rawTarget, true
	}

	var parts []string
	var queue []string
	usedAbsolute := false

	enqueueTarget := func(baseParts []string, tgt string) (escaped bool) {
		if strings.ContainsRune(tgt, 0) || strings.ContainsRune(tgt, '\\') {
			return true
		}
		if strings.HasPrefix(tgt, "/") {
			usedAbsolute = true
			// NEVER call path.Clean on absTarget prior to symlink expansion; strip the raw
			// worktree prefix literally and walk/expand every remaining component in order.
			relFromRoot, inside := stripWorkspaceRootRaw(tgt, worktreeRoot, canonicalRoot)
			if !inside {
				return true
			}
			parts = nil
			if relFromRoot == "" {
				return false
			}
			queue = append(strings.Split(relFromRoot, "/"), queue...)
			return false
		}
		parts = append([]string(nil), baseParts...)
		queue = append(strings.Split(tgt, "/"), queue...)
		return false
	}

	dir := path.Dir(normLink)
	var initBase []string
	if dir != "." && dir != "" {
		initBase = strings.Split(dir, "/")
	}
	if enqueueTarget(initBase, rawTarget) {
		return "denied_paths", "symlink_escape", rawTarget, true
	}

	// Build deterministic case-insensitive fallback map so chained symlinks like
	// "src/LINK" referenced via "src/link" cannot bypass chain expansion on
	// case-insensitive filesystems.
	var lowerSymlinks map[string]string
	if len(candidateSymlinks) > 0 {
		keys := make([]string, 0, len(candidateSymlinks))
		for k := range candidateSymlinks {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		lowerSymlinks = make(map[string]string, len(keys))
		for _, k := range keys {
			lk := strings.ToLower(k)
			if _, exists := lowerSymlinks[lk]; !exists {
				lowerSymlinks[lk] = candidateSymlinks[k]
			}
		}
	}
	lookupSymlink := func(rel string) (string, bool) {
		if tgt, ok := candidateSymlinks[rel]; ok {
			return tgt, true
		}
		if len(lowerSymlinks) > 0 {
			if tgt, ok := lowerSymlinks[strings.ToLower(rel)]; ok {
				return tgt, true
			}
		}
		return "", false
	}

	foldDeny := p.denylistCaseInsensitive()
	hops := 0
	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(parts) == 0 {
				return "denied_paths", "symlink_escape", rawTarget, true
			}
			parts = parts[:len(parts)-1]
			continue
		}

		parts = append(parts, seg)
		cur := strings.Join(parts, "/")

		// Reject intermediate traversal through `.git/` or `denied_paths`.
		if IsGitInternalPath(cur) || matchPathWithMode(cur, p.DeniedPaths, foldDeny, true) {
			return "denied_paths", "symlink", cur, true
		}

		// Expand chained symlinks recorded in the candidate snapshot (with case-folded fallback).
		if nextTarget, isSym := lookupSymlink(cur); isSym {
			hops++
			if hops > maxSymlinkHops {
				return "denied_paths", "symlink_loop", cur, true
			}
			parentParts := parts[:len(parts)-1]
			if enqueueTarget(parentParts, nextTarget) {
				return "denied_paths", "symlink_escape", nextTarget, true
			}
		}
	}

	resolvedRel := "."
	if len(parts) > 0 {
		resolvedRel = strings.Join(parts, "/")
	}
	if resolvedRel == "." {
		return "denied_paths", "symlink", ".", true
	}

	if pol, ok := p.Classify(resolvedRel); !ok {
		return pol, "symlink", resolvedRel, true
	}

	isKnownRegular := snapshotFiles != nil && snapshotFiles[resolvedRel]
	if pol, isAnc := p.ancestorProtectedPolicy(resolvedRel, isKnownRegular, allTreePaths); isAnc {
		return pol, "symlink", resolvedRel, true
	}

	// Absolute symlinks in a git workspace are never portable and always hazardous;
	// reject even if the component-expanded target stayed inside rw_paths.
	if usedAbsolute {
		return "denied_paths", "symlink_escape", resolvedRel, true
	}

	return "", "", resolvedRel, false
}

// stripWorkspaceRootRaw strips an exact raw worktreeRoot or canonicalRoot prefix from absTarget
// WITHOUT calling path.Clean first, preserving every intermediate symlink and ".." segment so
// ClassifySymlinkTarget expands symlinks strictly in kernel evaluation order.
func stripWorkspaceRootRaw(absTarget, worktreeRoot, canonicalRoot string) (string, bool) {
	if !strings.HasPrefix(absTarget, "/") || strings.ContainsRune(absTarget, '\\') {
		return "", false
	}
	for _, rawRoot := range []string{worktreeRoot, canonicalRoot} {
		r := strings.TrimSpace(rawRoot)
		if r == "" {
			continue
		}
		r = path.Clean(filepath.ToSlash(r))
		if r == "/" {
			continue
		}
		if absTarget == r {
			return "", true
		}
		if strings.HasPrefix(absTarget, r+"/") {
			return strings.TrimPrefix(absTarget, r+"/"), true
		}
	}
	return "", false
}

type toolCallScopeKey struct {
	sessionID string
	agentID   string
	turnSeq   int
	callID    string
}

func eventPayloadMap(ev adapter.Event) map[string]any {
	if ev.Payload != nil {
		return ev.Payload
	}
	if len(ev.RawPayload) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(ev.RawPayload, &m); err != nil || m == nil {
		return nil
	}
	return m
}

func extractToolCallID(payload map[string]any) string {
	if payload == nil {
		return ""
	}
	for _, key := range []string{"call_id", "tool_use_id", "id"} {
		if cid, _ := payload[key].(string); cid != "" {
			return cid
		}
	}
	return ""
}

// AuditToolEvents inspects trusted Zone 1 C6 tool.called / tool.result events for
// non-errored reads or accesses targeting denied_paths or `.git/` internals.
// Untrusted Zone 3 events (ev.Trusted == false) are never allowed to suppress
// violations or inject forged tool.called violations.
func AuditToolEvents(workRoot string, policy PathPolicy, events []adapter.Event) []Violation {
	if len(events) == 0 {
		return nil
	}

	payloads := make([]map[string]any, len(events))
	pendingCalls := make(map[toolCallScopeKey][]int)
	earlyResults := make(map[toolCallScopeKey][]bool)
	seenNonError := make(map[toolCallScopeKey]bool)
	erroredCallIdx := make(map[int]bool)

	for i, ev := range events {
		if !ev.Trusted {
			continue
		}
		p := eventPayloadMap(ev)
		if p == nil {
			continue
		}
		payloads[i] = p

		switch ev.Type {
		case "tool.called":
			cid := extractToolCallID(p)
			if cid == "" {
				continue
			}
			key := toolCallScopeKey{
				sessionID: ev.SessionID,
				agentID:   ev.AgentID,
				turnSeq:   ev.TurnSeq,
				callID:    cid,
			}
			if len(earlyResults[key]) > 0 {
				isErr := earlyResults[key][0]
				earlyResults[key] = earlyResults[key][1:]
				if isErr && !seenNonError[key] {
					erroredCallIdx[i] = true
				}
			} else {
				pendingCalls[key] = append(pendingCalls[key], i)
			}

		case "tool.result":
			cid := extractToolCallID(p)
			if cid == "" {
				continue
			}
			isErr, _ := p["is_error"].(bool)
			key := toolCallScopeKey{
				sessionID: ev.SessionID,
				agentID:   ev.AgentID,
				turnSeq:   ev.TurnSeq,
				callID:    cid,
			}
			if !isErr {
				seenNonError[key] = true
			}
			if len(pendingCalls[key]) > 0 {
				callIdx := pendingCalls[key][0]
				pendingCalls[key] = pendingCalls[key][1:]
				if isErr {
					erroredCallIdx[callIdx] = true
				}
			} else if !seenNonError[key] {
				earlyResults[key] = append(earlyResults[key], isErr)
			}
		}
	}

	var violations []Violation
	seen := make(map[string]bool)
	for i, ev := range events {
		if !ev.Trusted || ev.Type != "tool.called" || payloads[i] == nil {
			continue
		}
		if erroredCallIdx[i] {
			continue
		}
		for _, cand := range extractToolPaths(workRoot, payloads[i]) {
			if IsGitInternalPath(cand) || matchPathWithMode(cand, policy.DeniedPaths, policy.denylistCaseInsensitive(), true) {
				key := cand + "|denied_paths|read/access"
				if seen[key] {
					continue
				}
				seen[key] = true
				violations = append(violations, Violation{
					Path:   cand,
					Policy: "denied_paths",
					Action: "read/access",
				})
			}
		}
	}
	return violations
}

func splitPOSIXShellWords(cmd string) []string {
	var words []string
	var cur strings.Builder
	hasWord := false
	inSingle := false
	inDouble := false

	flush := func() {
		if hasWord {
			if s := cur.String(); s != "" {
				words = append(words, s)
			}
			cur.Reset()
			hasWord = false
		}
	}

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
		case inDouble:
			if ch == '"' {
				inDouble = false
			} else if ch == '\\' && i+1 < len(cmd) {
				next := cmd[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' || next == '\n' {
					if next != '\n' {
						cur.WriteByte(next)
					}
					i++
				} else {
					cur.WriteByte(ch)
				}
			} else {
				cur.WriteByte(ch)
			}
		default:
			switch ch {
			case ' ', '\t', '\n', '\r', '<', '>', '|', ';', '&', '(', ')', '`':
				flush()
			case '\'':
				inSingle = true
				hasWord = true
			case '"':
				inDouble = true
				hasWord = true
			case '\\':
				hasWord = true
				if i+1 < len(cmd) {
					if cmd[i+1] != '\n' {
						cur.WriteByte(cmd[i+1])
					}
					i++
				}
			default:
				hasWord = true
				cur.WriteByte(ch)
			}
		}
	}
	flush()
	return words
}

func tokenizeShellCommand(cmd string) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(tok string) {
		if tok != "" && !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	for _, word := range splitPOSIXShellWords(cmd) {
		add(word)
		sub := strings.FieldsFunc(word, func(r rune) bool {
			switch r {
			case ' ', '\t', '\n', '\r',
				'<', '>', '|', ';', '&',
				'(', ')', '"', '\'', '`',
				'=', ',', '{', '}', '[', ']':
				return true
			default:
				return false
			}
		})
		for _, tok := range sub {
			add(tok)
		}
	}
	return out
}

func extractToolPaths(root string, payload map[string]any) []string {
	var raw []string
	appendTokens := func(val any, shellSplit bool) {
		switch v := val.(type) {
		case string:
			if strings.TrimSpace(v) == "" {
				return
			}
			if shellSplit {
				for _, tok := range tokenizeShellCommand(v) {
					if tok != "" && !strings.HasPrefix(tok, "-") {
						raw = append(raw, tok)
					}
				}
			} else {
				raw = append(raw, v)
			}
		case []string:
			for _, s := range v {
				if strings.TrimSpace(s) == "" {
					continue
				}
				if shellSplit {
					for _, tok := range tokenizeShellCommand(s) {
						if tok != "" && !strings.HasPrefix(tok, "-") {
							raw = append(raw, tok)
						}
					}
				} else {
					raw = append(raw, s)
				}
			}
		case []any:
			for _, elem := range v {
				if s, ok := elem.(string); ok && strings.TrimSpace(s) != "" {
					if shellSplit {
						for _, tok := range tokenizeShellCommand(s) {
							if tok != "" && !strings.HasPrefix(tok, "-") {
								raw = append(raw, tok)
							}
						}
					} else {
						raw = append(raw, s)
					}
				}
			}
		}
	}

	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				kl := strings.ToLower(k)
				switch kl {
				case "path", "paths", "file_path", "filepath", "file", "files", "filename",
					"pattern", "glob", "directory", "dir",
					"target", "src", "dst", "source", "destination", "input", "output", "arguments":
					if s, ok := val.(string); ok {
						trimmed := strings.TrimSpace(s)
						if len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') {
							var parsed any
							if json.Unmarshal([]byte(trimmed), &parsed) == nil {
								walk(parsed)
							}
						}
					}
					appendTokens(val, false)
					walk(val)
				case "command", "cmd", "args":
					if s, ok := val.(string); ok {
						trimmed := strings.TrimSpace(s)
						if len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') {
							var parsed any
							if json.Unmarshal([]byte(trimmed), &parsed) == nil {
								walk(parsed)
							}
						}
					}
					appendTokens(val, true)
					walk(val)
				default:
					walk(val)
				}
			}
		case []any:
			for _, elem := range x {
				walk(elem)
			}
		}
	}
	walk(payload)

	var out []string
	for _, r := range raw {
		p := strings.TrimSpace(r)
		if p == "" {
			continue
		}
		if filepath.IsAbs(p) && root != "" {
			if rel, err := filepath.Rel(root, p); err == nil {
				p = rel
			}
		}
		p = filepath.ToSlash(filepath.Clean(p))
		p = strings.TrimPrefix(p, "./")
		out = append(out, p)
	}
	return out
}
