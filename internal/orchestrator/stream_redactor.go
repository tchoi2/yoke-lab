package orchestrator

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tchoi2/yoke/internal/redact"
)

const (
	streamCarryWindowBytes   = 128
	streamCutScanWindowBytes = 512
	streamFlushBatchBytes    = 4 * 1024
	streamMaxBufferedBytes   = 16 * 1024
	streamPEMCapTailBytes    = 32
	maxOpenStreamBuffers     = 64
	maxAgentHeldBytes        = 256 * 1024
	maxStreamTombstones      = 4096
	maxCarryTombstoneBytes   = 512
)

// scrubEventMetadata scrubs free-text metadata fields carried on both delta and
// non-delta AgentStreamEvents before they enter hub history or SSE delivery.
func scrubEventMetadata(ev AgentStreamEvent) AgentStreamEvent {
	if strings.TrimSpace(ev.ToolArgs) != "" {
		ev.ToolArgs = redact.RedactPayloadJSON(ev.ToolArgs)
	}
	if ev.Source != "" {
		ev.Source = redact.ScrubLogSecrets(ev.Source)
	}
	if ev.Reason != "" {
		ev.Reason = redact.ScrubLogSecrets(ev.Reason)
	}
	if ev.ToolName != "" {
		ev.ToolName = redact.ScrubLogSecrets(ev.ToolName)
	}
	return ev
}

// RedactAgentStreamEvent applies the canonical control-plane secret/env/hold_id/bundle-path
// redaction to a single non-delta AgentStreamEvent before it enters hub history or SSE.
func RedactAgentStreamEvent(ev AgentStreamEvent) AgentStreamEvent {
	ev = scrubEventMetadata(ev)
	ev.Text = redact.ScrubLogSecrets(ev.Text)
	return ev
}

type streamDeltaKey struct {
	evType AgentStreamEventType
	callID string
}

type holdKind int

const (
	holdNone holdKind = iota
	holdAwaitSep
	holdAwaitVal
	holdInVal
	holdInQuote
	holdInPEM
)

type holdSource int

const (
	holdSrcNone holdSource = iota
	holdSrcAuth
	holdSrcLongFlag
	holdSrcUserFlag
	holdSrcHeaderFlag
	holdSrcEnvKey
	holdSrcJSONKey
	holdSrcYAMLKey
	holdSrcLineEOL
	holdSrcPEM
)

type lineStartState uint8

const (
	lineLeadWS      lineStartState = iota // at start of stream or after '\n', only [ \t]* seen
	lineAfterDash                         // saw '-' at lineLeadWS; next [ \t] moves to lineAfterDashWS
	lineAfterDashWS                       // saw '-[ \t]+' at lineLeadWS; next token is still at line start
	lineInFirstTok                        // currently scanning the first token on this line (atLineStart == true)
	lineMid                               // past the first token on this line (not eligible for line-start YAML/EOL)
)

type protectedSpan struct {
	start int
	end   int
}

// holdTombstone is a bounded continuation record retained when a stream buffer is
// evicted under maxOpenStreamBuffers or maxAgentHeldBytes:
//   - For an active hold (hold != holdNone): zero byte buffers; continues absorbing/
//     redacting the secret tail on subsequent deltas.
//   - For a no-hold buffer (hold == holdNone): preserves the undecided trailing carry
//     bytes verbatim (<= maxCarryTombstoneBytes, accounted in maxAgentHeldBytes) plus
//     lineStartState/bufAtLineStart so subsequent deltas match whole-string ScrubLogSecrets
//     exactly without over-redacting benign streams.
type holdTombstone struct {
	hold               holdKind
	holdSrc            holdSource
	holdKeyQuoted      bool
	holdRedacted       bool
	holdForceRedact    bool
	holdIsAuthHeader   bool
	yamlSchemeConsumed bool
	yamlSawSpace       bool
	headerSawColon     bool
	quoteChar          byte
	quoteEscaped       bool
	pemSawEnd          bool
	lineState          lineStartState
	bufAtLineStart     bool
	authTail           [16]byte
	authTailLen        uint8
	carry              []byte
	last               AgentStreamEvent
}

const (
	tombstoneTierLineState  = 0 // holdNone with zero-byte carry (pure line-start state)
	tombstoneTierCarry      = 1 // holdNone with non-empty carry bytes
	tombstoneTierSingleLine = 2 // single-line active holds (env/flag/auth/yaml/non-auth EOL)
	tombstoneTierMultiLine  = 3 // multi-line non-PEM active holds (quoted values, Authorization headers)
	tombstoneTierPEM        = 4 // active PEM private key blocks
	numTombstoneTiers       = 5
)

func tombstoneEvictTier(ts holdTombstone) int {
	switch {
	case ts.hold == holdNone && len(ts.carry) == 0:
		return tombstoneTierLineState
	case ts.hold == holdNone:
		return tombstoneTierCarry
	case ts.hold == holdInPEM:
		return tombstoneTierPEM
	case ts.hold == holdInQuote || ts.holdIsAuthHeader:
		return tombstoneTierMultiLine
	default:
		return tombstoneTierSingleLine
	}
}

type tombstoneQueue struct {
	keys []streamDeltaKey
	head int
}

func (q *tombstoneQueue) len() int {
	return len(q.keys) - q.head
}

func (q *tombstoneQueue) push(k streamDeltaKey) {
	q.keys = append(q.keys, k)
}

func (q *tombstoneQueue) pop() (streamDeltaKey, bool) {
	if q.head >= len(q.keys) {
		return streamDeltaKey{}, false
	}
	k := q.keys[q.head]
	q.keys[q.head] = streamDeltaKey{}
	q.head++
	if q.head == len(q.keys) {
		q.keys = q.keys[:0]
		q.head = 0
	} else if q.head >= 256 && q.head*2 >= len(q.keys) {
		n := copy(q.keys, q.keys[q.head:])
		clear(q.keys[n:])
		q.keys = q.keys[:n]
		q.head = 0
	}
	return k, true
}

func (q *tombstoneQueue) remove(target streamDeltaKey) {
	for i := q.head; i < len(q.keys); i++ {
		if q.keys[i] == target {
			copy(q.keys[i:], q.keys[i+1:])
			q.keys[len(q.keys)-1] = streamDeltaKey{}
			q.keys = q.keys[:len(q.keys)-1]
			if q.head == len(q.keys) {
				q.keys = q.keys[:0]
				q.head = 0
			}
			return
		}
	}
}

func (q *tombstoneQueue) clear() {
	clear(q.keys)
	q.keys = q.keys[:0]
	q.head = 0
}

type streamDeltaBuf struct {
	buf                []byte
	spans              []protectedSpan
	partial            [utf8.UTFMax]byte
	partialLen         int
	last               AgentStreamEvent
	lastIngestSeq      int64
	tokStart           int
	lastWS             int // byte offset right after the most recent safe ASCII whitespace in buf (0 = none)
	noWSBefore         int // buf[0:noWSBefore] is known to contain no safe ASCII whitespace split
	bufAtLineStart     bool
	lineState          lineStartState
	hold               holdKind
	holdSrc            holdSource
	holdStart          int
	valStart           int
	holdKeyQuoted      bool
	holdRedacted       bool
	holdForceRedact    bool
	holdIsAuthHeader   bool
	yamlSchemeConsumed bool
	yamlSawSpace       bool
	headerSawColon     bool
	quoteChar          byte
	quoteEscaped       bool
	pemSawEnd          bool
	pemEndPos          int
	authTail           [16]byte
	authTailLen        uint8
}

func newStreamDeltaBuf() *streamDeltaBuf {
	return &streamDeltaBuf{
		bufAtLineStart: true,
		lineState:      lineLeadWS,
	}
}

// streamSecretRedactor redacts secrets (tokens, API keys, PEM blocks, env vars,
// JSON-quoted keys, line-start YAML / Authorization headers, CLI secret flags,
// hold IDs, host bundle paths) even when split across consecutive or interleaved
// streaming deltas (text_delta, thought_delta, tool_chunk).
//
// It runs once at publish time inside agentEventHub (per agentEventChannel), so
// hub history and all live/reconnecting subscribers observe identical, already-
// redacted, uniquely sequence-numbered frames.
//
// It combines:
//  1. A fixed 128-byte carry-over window (streamCarryWindowBytes) covering
//     single-token secrets (sk-..., AKIA..., ghp_..., URL userinfo, etc.).
//  2. Strictly linear O(N) incremental HOLD rules driven by the shared lists in
//     internal/redact for unbounded multi-token constructs (auth keywords,
//     sensitive CLI flags, sensitive KEY = val, JSON-quoted key, line-start YAML
//     and EOL Authorization/*PASSWORD*/*PASSPHRASE* assignments, open quoted
//     values including \" escapes, and PEM private key blocks).
//  3. Bounded memory + fail-closed eviction: open stream buffers are capped at
//     maxOpenStreamBuffers (64), evicting holdNone buffers first and retaining a
//     tiny fixed-size holdTombstone (capped at 4096) for evicted active holds so
//     subsequent deltas on an evicted stream never leak the remaining secret tail.
type streamSecretRedactor struct {
	order                   []streamDeltaKey
	pending                 map[streamDeltaKey]*streamDeltaBuf
	lastKey                 streamDeltaKey
	lastBuf                 *streamDeltaBuf
	ingestSeq               int64
	tombstones              map[streamDeltaKey]holdTombstone
	tombstoneTiers          [numTombstoneTiers]tombstoneQueue
	tombstoneCarryBytes     int
	tombstoneOverflowed     bool
	multiLineHoldOverflowed bool
}

func newStreamSecretRedactor() *streamSecretRedactor {
	return &streamSecretRedactor{
		pending:    make(map[streamDeltaKey]*streamDeltaBuf),
		tombstones: make(map[streamDeltaKey]holdTombstone),
	}
}

func isDeltaStreamEvent(t AgentStreamEventType) bool {
	return t == StreamEventTextDelta ||
		t == StreamEventThoughtDelta ||
		t == StreamEventToolChunk
}

func isASCIIWhitespace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\f' || r == '\v'
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isBearerValueRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
		r == '.' || r == '_' || r == '~' || r == '+' || r == '/' || r == '=' || r == '-'
}

func isHoldValEnd(src holdSource, r rune) bool {
	if src == holdSrcLineEOL {
		return r == '\n' || r == '\r'
	}
	if isASCIIWhitespace(r) {
		return true
	}
	switch src {
	case holdSrcLongFlag, holdSrcUserFlag:
		// logSecretLongFlagRE ([^\s"';]+) and logSecretUserFlagRE ([^\s"';:]+:[^\s"';]+)
		// continue across commas; only ASCII whitespace, quotes, and semicolons end them.
		return r == '"' || r == '\'' || r == ';'
	case holdSrcEnvKey:
		// logSecretEnvRE uses [^\s"',;]+.
		return r == '"' || r == '\'' || r == ';' || r == ','
	case holdSrcYAMLKey:
		// logSecretYAMLKeyRE uses [^\s"',;{}\[\]]+.
		return r == '"' || r == '\'' || r == ';' || r == ',' || r == '{' || r == '}' || r == '[' || r == ']'
	case holdSrcAuth:
		// logSecretTokenRE uses [A-Za-z0-9._~+/=-]{6,}.
		return !isBearerValueRune(r)
	default:
		return false
	}
}

func equalFoldASCIIBytes(b []byte, target string) bool {
	if len(b) != len(target) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c1 := b[i]
		c2 := target[i]
		if c1 == c2 {
			continue
		}
		if c1 >= 'A' && c1 <= 'Z' {
			c1 += 'a' - 'A'
		}
		if c2 >= 'A' && c2 <= 'Z' {
			c2 += 'a' - 'A'
		}
		if c1 != c2 {
			return false
		}
	}
	return true
}

func containsSensitiveEnvKeyBytes(ident []byte) bool {
	return redact.ContainsSensitiveEnvKeyBytes(ident)
}

func isSensitiveAuthKeywordBytes(tok []byte) bool {
	for _, kw := range redact.SensitiveAuthKeywords {
		if equalFoldASCIIBytes(tok, kw) {
			return true
		}
	}
	return false
}

func endsWithSensitiveAuthKeywordBytes(line []byte) bool {
	trimmed := bytes.TrimRight(line, " \t")
	for _, kw := range redact.SensitiveAuthKeywords {
		if hasSuffixFoldBytes(trimmed, kw) {
			return true
		}
	}
	return false
}

func endsWithAuthKeywordPrefixBytes(line []byte) bool {
	trimmed := bytes.TrimRight(line, " \t")
	if len(trimmed) == 0 {
		return false
	}
	for _, kw := range redact.SensitiveAuthKeywords {
		maxLen := len(kw)
		if len(trimmed) < maxLen {
			maxLen = len(trimmed)
		}
		for n := 1; n <= maxLen; n++ {
			if equalFoldASCIIBytes(trimmed[len(trimmed)-n:], kw[:n]) {
				return true
			}
		}
	}
	return false
}

func captureAuthTail(prev, line []byte) ([16]byte, uint8) {
	var out [16]byte
	if nl := bytes.LastIndexAny(line, "\r\n"); nl >= 0 {
		prev = nil
		line = line[nl+1:]
	}
	trimmed := bytes.TrimRight(line, " \t")
	hasTrailSpace := len(trimmed) < len(line)
	if len(trimmed) == 0 {
		if len(prev) == 0 {
			return out, 0
		}
		prevTrim := bytes.TrimRight(prev, " \t")
		if len(prevTrim) == 0 {
			return out, 0
		}
		hasTrailSpace = hasTrailSpace || len(prevTrim) < len(prev)
		maxKeep := len(out)
		if hasTrailSpace {
			maxKeep--
		}
		if len(prevTrim) > maxKeep {
			prevTrim = prevTrim[len(prevTrim)-maxKeep:]
		}
		n := copy(out[:], prevTrim)
		if hasTrailSpace {
			out[n] = ' '
			n++
		}
		return out, uint8(n)
	}
	maxKeep := len(out)
	if hasTrailSpace {
		maxKeep--
	}
	if len(trimmed) >= maxKeep {
		n := copy(out[:], trimmed[len(trimmed)-maxKeep:])
		if hasTrailSpace {
			out[n] = ' '
			n++
		}
		return out, uint8(n)
	}
	needPrev := maxKeep - len(trimmed)
	if len(prev) > needPrev {
		prev = prev[len(prev)-needPrev:]
	}
	n := copy(out[:], prev)
	n += copy(out[n:], trimmed)
	if hasTrailSpace {
		out[n] = ' '
		n++
	}
	return out, uint8(n)
}

func endsWithAuthKeywordWithTail(tail, curLine []byte) bool {
	trimmed := bytes.TrimRight(curLine, " \t")
	if len(tail) == 0 {
		return endsWithSensitiveAuthKeywordBytes(trimmed)
	}
	if len(trimmed) == 0 {
		return endsWithSensitiveAuthKeywordBytes(tail)
	}
	var combined [32]byte
	if len(trimmed) > len(combined)-len(tail) {
		return endsWithSensitiveAuthKeywordBytes(trimmed)
	}
	n := copy(combined[:], tail)
	n += copy(combined[n:], trimmed)
	return endsWithSensitiveAuthKeywordBytes(combined[:n])
}

func isYAMLAuthSchemeBytes(tok []byte) bool {
	return equalFoldASCIIBytes(tok, "basic") ||
		equalFoldASCIIBytes(tok, "digest") ||
		equalFoldASCIIBytes(tok, "token")
}

func hasSuffixFoldBytes(b []byte, suffix string) bool {
	if len(b) < len(suffix) {
		return false
	}
	return equalFoldASCIIBytes(b[len(b)-len(suffix):], suffix)
}

func isLeadingFlagPunct(b byte) bool {
	switch b {
	case '`', '"', '\'', '(', '[', '{', ';', '|', '&', ',':
		return true
	default:
		return false
	}
}

func classifySensitiveCLIFlagBytes(clean []byte) holdSource {
	clean = bytes.TrimSpace(clean)
	if len(clean) == 0 {
		return holdSrcNone
	}
	for _, f := range redact.SensitiveUserFlags {
		if equalFoldASCIIBytes(clean, f) {
			return holdSrcUserFlag
		}
	}
	if len(clean) == 2 && clean[0] == '-' && clean[1] == 'H' {
		return holdSrcHeaderFlag
	}
	if equalFoldASCIIBytes(clean, "--header") {
		return holdSrcHeaderFlag
	}
	if len(clean) > 2 && clean[0] == '-' && clean[1] == '-' {
		name := clean[2:]
		for _, f := range redact.SensitiveLongFlags {
			if equalFoldASCIIBytes(name, f) {
				return holdSrcLongFlag
			}
		}
	}
	return holdSrcNone
}

var doubleDashBytes = []byte("--")

// matchHoldTrigger inspects buf[tokStart:tokEnd] immediately before a delimiter
// (sep == 0 for whitespace, '=' or ':' for separators) and returns any hold rule
// opened by that token along with whether the matched key was quoted and whether
// it is an HTTP Authorization / Proxy-Authorization header key.
func matchHoldTrigger(buf []byte, tokStart, tokEnd int, sep byte, atLineStart bool) (holdKind, holdSource, int, bool, bool) {
	if tokEnd <= tokStart {
		return holdNone, holdSrcNone, 0, false, false
	}
	tok := buf[tokStart:tokEnd]
	isSep := sep != 0

	if !isSep {
		// 1. Open PEM block: "-----BEGIN "
		if hasSuffixFoldBytes(tok, "-----BEGIN") {
			return holdInPEM, holdSrcPEM, tokEnd - len("-----BEGIN"), false, false
		}
	}

	// 2. Sensitive CLI flag (--<flag>, -u, --user, -H, --header) followed by whitespace or '='.
	flagOff := tokStart
	for flagOff < tokEnd && isLeadingFlagPunct(buf[flagOff]) {
		flagOff++
	}
	if sep != ':' && flagOff < tokEnd {
		clean := buf[flagOff:tokEnd]
		if src := classifySensitiveCLIFlagBytes(clean); src != holdSrcNone {
			return holdAwaitVal, src, flagOff, false, false
		}
		if idx := bytes.LastIndex(clean, doubleDashBytes); idx > 0 {
			if src := classifySensitiveCLIFlagBytes(clean[idx:]); src != holdSrcNone {
				return holdAwaitVal, src, flagOff + idx, false, false
			}
		}
	}

	if !isSep {
		// 3. Auth scheme keyword followed by whitespace (driven by redact.SensitiveAuthKeywords).
		var clean []byte
		if flagOff < tokEnd {
			clean = buf[flagOff:tokEnd]
		}
		for _, kw := range redact.SensitiveAuthKeywords {
			if strings.EqualFold(kw, "bearer") {
				// logSecretTokenRE has no \b before Bearer, so e.g. xBearer matches too.
				if hasSuffixFoldBytes(tok, kw) {
					return holdAwaitVal, holdSrcAuth, tokEnd - len(kw), false, false
				}
			} else if equalFoldASCIIBytes(clean, kw) {
				return holdAwaitVal, holdSrcAuth, flagOff, false, false
			}
		}
	}

	// 4. Sensitive environment variable / JSON-quoted / line-start YAML key name.
	if buf[tokEnd-1] == '"' || buf[tokEnd-1] == '\'' {
		q := buf[tokEnd-1]
		identEnd := tokEnd - 1
		identStart := identEnd
		for identStart > tokStart && (isIdentByte(buf[identStart-1]) || buf[identStart-1] == '-') {
			identStart--
		}
		if identStart < identEnd && identStart > tokStart && buf[identStart-1] == q && containsSensitiveEnvKeyBytes(buf[identStart:identEnd]) {
			switch sep {
			case ':':
				return holdAwaitVal, holdSrcJSONKey, identStart - 1, true, false
			case '=':
				return holdAwaitVal, holdSrcEnvKey, identStart - 1, true, false
			default:
				return holdAwaitSep, holdSrcJSONKey, identStart - 1, true, false
			}
		}
	} else if isIdentByte(buf[tokEnd-1]) {
		identEnd := tokEnd
		identStart := identEnd
		for identStart > tokStart && (isIdentByte(buf[identStart-1]) || buf[identStart-1] == '-') {
			identStart--
		}
		for identStart < identEnd && buf[identStart] == '-' {
			identStart++
		}
		if identStart < identEnd {
			ident := buf[identStart:identEnd]
			switch sep {
			case '=':
				if containsSensitiveEnvKeyBytes(ident) {
					return holdAwaitVal, holdSrcEnvKey, identStart, false, false
				}
			case ':':
				// Line-start-only YAML colon-space & HTTP Authorization headers (S3 + S4).
				if atLineStart && identStart == tokStart {
					if redact.IsAuthHeaderKeyBytes(ident) {
						return holdAwaitVal, holdSrcLineEOL, identStart, false, true
					}
					if redact.IsYAMLEOLPasswordKeyBytes(ident) {
						return holdAwaitVal, holdSrcLineEOL, identStart, false, false
					}
					if containsSensitiveEnvKeyBytes(ident) {
						return holdAwaitVal, holdSrcYAMLKey, identStart, false, false
					}
				}
			default:
				if containsSensitiveEnvKeyBytes(ident) {
					return holdAwaitSep, holdSrcEnvKey, identStart, false, false
				}
			}
		}
	}

	return holdNone, holdSrcNone, 0, false, false
}

// scrubChunk invokes redact.ScrubLogSecrets while honoring whether chunk begins at
// a real line start (so mid-line flushes never falsely trigger ^ line-start YAML rules).
func scrubChunk(chunk []byte, atLineStart bool) string {
	if len(chunk) == 0 {
		return ""
	}
	if atLineStart {
		return redact.ScrubLogSecrets(string(chunk))
	}
	// Prefix ". " prevents (?m)^ from matching byte 0 while preserving \b and [\s;|&]
	// before chunk[0], and leaves any internal \n line starts intact.
	out := redact.ScrubLogSecrets(". " + string(chunk))
	if len(out) >= 2 && out[0] == '.' && out[1] == ' ' {
		return out[2:]
	}
	return out
}

func (st *streamDeltaBuf) hasBufferedBytes() bool {
	return len(st.buf) > 0 || st.partialLen > 0
}

// isLineStartAfterPrefix reports whether a byte offset right after flushed is still
// eligible to begin a line-start YAML/Authorization key (i.e. preceded by '\n' or
// start-of-stream plus only optional [ \t]* and optional '-[ \t]+').
func isLineStartAfterPrefix(flushed []byte, prefixAtLineStart bool) bool {
	if len(flushed) == 0 {
		return prefixAtLineStart
	}
	if flushed[len(flushed)-1] == '\n' {
		return true
	}
	nl := bytes.LastIndexByte(flushed, '\n')
	var tail []byte
	if nl >= 0 {
		tail = flushed[nl+1:]
	} else {
		if !prefixAtLineStart {
			return false
		}
		tail = flushed
	}
	i := 0
	for i < len(tail) && (tail[i] == ' ' || tail[i] == '\t') {
		i++
	}
	if i == len(tail) {
		return true
	}
	if tail[i] == '-' || tail[i] == '>' || tail[i] == '<' {
		i++
		if i < len(tail) && (tail[i] == ' ' || tail[i] == '\t') {
			for i < len(tail) && (tail[i] == ' ' || tail[i] == '\t') {
				i++
			}
			return i == len(tail)
		}
	}
	return false
}

func (st *streamDeltaBuf) trimFront(cut int) {
	if cut <= 0 {
		return
	}
	if cut >= len(st.buf) {
		st.bufAtLineStart = isLineStartAfterPrefix(st.buf, st.bufAtLineStart)
		st.buf = st.buf[:0]
		st.spans = st.spans[:0]
		st.tokStart = 0
		st.lastWS = 0
		st.noWSBefore = 0
		st.holdStart = 0
		st.valStart = 0
		st.pemEndPos = 0
		return
	}
	st.bufAtLineStart = isLineStartAfterPrefix(st.buf[:cut], st.bufAtLineStart)
	rem := copy(st.buf, st.buf[cut:])
	st.buf = st.buf[:rem]

	kept := st.spans[:0]
	for _, sp := range st.spans {
		if sp.end <= cut {
			continue
		}
		ns := sp.start - cut
		if ns < 0 {
			ns = 0
		}
		kept = append(kept, protectedSpan{start: ns, end: sp.end - cut})
	}
	st.spans = kept

	if st.tokStart >= cut {
		st.tokStart -= cut
	} else {
		st.tokStart = 0
	}
	if st.lastWS > cut {
		st.lastWS -= cut
	} else {
		st.lastWS = 0
	}
	if st.noWSBefore > cut {
		st.noWSBefore -= cut
	} else {
		st.noWSBefore = 0
	}
	if st.holdStart >= cut {
		st.holdStart -= cut
	} else {
		st.holdStart = 0
	}
	if st.valStart >= cut {
		st.valStart -= cut
	} else {
		st.valStart = 0
	}
	if st.pemEndPos >= cut {
		st.pemEndPos -= cut
	} else {
		st.pemEndPos = 0
	}
}

func (st *streamDeltaBuf) resetHoldState() {
	st.hold = holdNone
	st.holdSrc = holdSrcNone
	st.holdStart = 0
	st.valStart = 0
	st.holdKeyQuoted = false
	st.holdRedacted = false
	st.holdForceRedact = false
	st.holdIsAuthHeader = false
	st.yamlSchemeConsumed = false
	st.yamlSawSpace = false
	st.headerSawColon = false
	st.quoteChar = 0
	st.quoteEscaped = false
	st.pemSawEnd = false
	st.pemEndPos = 0
	st.authTailLen = 0
}

func (st *streamDeltaBuf) toTombstone() holdTombstone {
	return holdTombstone{
		hold:               st.hold,
		holdSrc:            st.holdSrc,
		holdKeyQuoted:      st.holdKeyQuoted,
		holdRedacted:       st.holdRedacted,
		holdForceRedact:    st.holdForceRedact,
		holdIsAuthHeader:   st.holdIsAuthHeader,
		yamlSchemeConsumed: st.yamlSchemeConsumed,
		yamlSawSpace:       st.yamlSawSpace,
		headerSawColon:     st.headerSawColon,
		quoteChar:          st.quoteChar,
		quoteEscaped:       st.quoteEscaped,
		pemSawEnd:          st.pemSawEnd,
		lineState:          st.lineState,
		bufAtLineStart:     st.bufAtLineStart,
		authTail:           st.authTail,
		authTailLen:        st.authTailLen,
	}
}

func (st *streamDeltaBuf) applyTombstone(ts holdTombstone) {
	st.hold = ts.hold
	st.holdSrc = ts.holdSrc
	st.holdKeyQuoted = ts.holdKeyQuoted
	st.holdRedacted = ts.holdRedacted
	st.holdForceRedact = ts.holdForceRedact
	st.holdIsAuthHeader = ts.holdIsAuthHeader
	st.yamlSchemeConsumed = ts.yamlSchemeConsumed
	st.yamlSawSpace = ts.yamlSawSpace
	st.headerSawColon = ts.headerSawColon
	st.quoteChar = ts.quoteChar
	st.quoteEscaped = ts.quoteEscaped
	st.pemSawEnd = ts.pemSawEnd
	st.lineState = ts.lineState
	st.bufAtLineStart = ts.bufAtLineStart
	st.authTail = ts.authTail
	st.authTailLen = ts.authTailLen
	st.holdStart = 0
	st.valStart = 0
}

func (st *streamDeltaBuf) clampLimitForSpans(limit int) int {
	for i := len(st.spans) - 1; i >= 0; i-- {
		sp := st.spans[i]
		if sp.start < limit && limit < sp.end {
			limit = sp.start
		}
	}
	return limit
}

// completeHold finalizes a completed hold region [st.holdStart:end] at the tail
// of st.buf (so there is never any unscanned suffix to shift).
// Short holds (<= 128B) are recorded as protected spans and scrubbed in bulk on
// the next flush; long holds (> 128B) are scrubbed once in place immediately.
func (st *streamDeltaBuf) completeHold(end int) {
	if end < st.holdStart {
		end = st.holdStart
	}
	if end > len(st.buf) {
		end = len(st.buf)
	}
	if st.holdRedacted {
		st.buf = st.buf[:st.holdStart]
		st.tokStart = st.holdStart
		if st.lastWS > len(st.buf) {
			st.lastWS = len(st.buf)
		}
		if st.noWSBefore > len(st.buf) {
			st.noWSBefore = len(st.buf)
		}
	} else if st.holdForceRedact {
		replacement := "[redacted]"
		if st.holdSrc == holdSrcJSONKey {
			replacement = `"[redacted]"`
		}
		st.buf = append(st.buf[:st.holdStart], replacement...)
		st.tokStart = len(st.buf)
		if st.lastWS > len(st.buf) {
			st.lastWS = len(st.buf)
		}
		if st.noWSBefore > st.holdStart {
			st.noWSBefore = st.holdStart
		}
	} else if end-st.holdStart > streamCarryWindowBytes {
		atLineStart := st.holdSrc == holdSrcYAMLKey || st.holdSrc == holdSrcLineEOL ||
			(st.holdStart == 0 && st.bufAtLineStart) ||
			(st.holdStart > 0 && st.buf[st.holdStart-1] == '\n')
		scrubbed := scrubChunk(st.buf[st.holdStart:end], atLineStart)
		st.buf = append(st.buf[:st.holdStart], scrubbed...)
		st.tokStart = len(st.buf)
		if st.noWSBefore > st.holdStart {
			st.noWSBefore = st.holdStart
		}
	} else {
		st.spans = append(st.spans, protectedSpan{start: st.holdStart, end: end})
		st.tokStart = end
	}
	st.resetHoldState()
}

func (st *streamDeltaBuf) findSafeWindowSplit(limit int) int {
	if limit <= 0 || st.lastWS == 0 || limit <= st.noWSBefore {
		return 0
	}
	if limit > len(st.buf) {
		limit = len(st.buf)
	}
	if st.lastWS <= limit {
		return st.lastWS
	}
	spanIdx := len(st.spans) - 1
	floor := st.noWSBefore
	for i := limit; i > floor; {
		for spanIdx >= 0 && st.spans[spanIdx].start >= i {
			spanIdx--
		}
		if spanIdx >= 0 && st.spans[spanIdx].start < i && i <= st.spans[spanIdx].end {
			// Never split inside (or by walking backwards into) a protected span.
			i = st.spans[spanIdx].start
			spanIdx--
			continue
		}
		r, size := utf8.DecodeLastRune(st.buf[:i])
		if isASCIIWhitespace(r) {
			return i
		}
		i -= size
	}
	if limit > st.noWSBefore {
		st.noWSBefore = limit
	}
	return 0
}

func isFallbackFlushDelim(r rune) bool {
	if r >= utf8.RuneSelf {
		return true
	}
	switch r {
	case '"', '\'', ',', ';', '{', '}', '[', ']', '(', ')', '`', '<', '>':
		return true
	default:
		return false
	}
}

// findFallbackCut finds a safe rune-aligned split when the buffer hits the 16 KiB
// cap without any ASCII whitespace (e.g. minified JSON, space-free CJK, or base64).
// It searches backwards at most streamCarryWindowBytes (128B) for a non-token delimiter,
// then checks a bounded +-streamCutScanWindowBytes (+-512B) window around the candidate
// cut against all single-token secret patterns in internal/redact so a straddling secret
// is kept intact in the next buffer (or redacted fail-closed if it starts at byte 0).
func (st *streamDeltaBuf) findFallbackCut(limit int) (cut int, failClosedEnd int) {
	if limit <= 0 {
		return 0, 0
	}
	if limit > len(st.buf) {
		limit = len(st.buf)
	}
	floor := limit - streamCarryWindowBytes
	if floor < 0 {
		floor = 0
	}
	candidate := 0
	spanIdx := len(st.spans) - 1
	for i := limit; i > floor; {
		for spanIdx >= 0 && st.spans[spanIdx].start >= i {
			spanIdx--
		}
		if spanIdx >= 0 && st.spans[spanIdx].start < i && i <= st.spans[spanIdx].end {
			i = st.spans[spanIdx].start
			spanIdx--
			continue
		}
		r, size := utf8.DecodeLastRune(st.buf[:i])
		if isFallbackFlushDelim(r) {
			candidate = i
			break
		}
		i -= size
	}
	if candidate == 0 {
		candidate = runeAlignedCutBytes(st.buf, limit)
	}
	if candidate <= 0 {
		return 0, 0
	}
	if start, end, crosses := redact.FindBoundaryCrossingSecretSpan(st.buf, candidate, streamCutScanWindowBytes); crosses {
		safeStart := runeAlignedCutBytes(st.buf, st.clampLimitForSpans(start))
		if safeStart > 0 {
			return safeStart, 0
		}
		if end > len(st.buf) {
			end = len(st.buf)
		}
		return 0, runeAlignedCutBytes(st.buf, end)
	}
	return candidate, 0
}

func runeAlignedCutBytes(b []byte, maxCut int) int {
	if maxCut <= 0 {
		return 0
	}
	if maxCut >= len(b) {
		return len(b)
	}
	cut := maxCut
	for cut > 0 && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return cut
}

// maybeFlushOrCap flushes safe prefixes into out and enforces the fail-closed 16 KiB cap.
// When batchOnly is true, normal (holdNone) flushes wait until len(buf) exceeds
// streamFlushBatchBytes + streamCarryWindowBytes so large single deltas scrub in 4 KiB batches.
func (st *streamDeltaBuf) maybeFlushOrCap(out *strings.Builder, batchOnly bool) {
	if st.hold == holdNone {
		if st.lastWS == 0 && len(st.buf) < streamMaxBufferedBytes {
			return
		}
		threshold := streamCarryWindowBytes
		if batchOnly {
			threshold = streamFlushBatchBytes + streamCarryWindowBytes
		}
		if len(st.buf) > threshold {
			limit := st.clampLimitForSpans(len(st.buf) - streamCarryWindowBytes)
			split := st.findSafeWindowSplit(limit)
			if split == 0 && len(st.buf) >= streamMaxBufferedBytes {
				var failClosedEnd int
				split, failClosedEnd = st.findFallbackCut(limit)
				if split == 0 && failClosedEnd > 0 {
					out.WriteString("[redacted]")
					st.trimFront(failClosedEnd)
					return
				}
			}
			if split > 0 {
				out.WriteString(scrubChunk(st.buf[:split], st.bufAtLineStart))
				st.trimFront(split)
			}
		}
		return
	}

	// Open hold: never flush inside [st.holdStart:]. Safe prose before holdStart may flush.
	if st.holdStart > streamCarryWindowBytes {
		limit := st.clampLimitForSpans(st.holdStart - streamCarryWindowBytes)
		if split := st.findSafeWindowSplit(limit); split > 0 {
			out.WriteString(scrubChunk(st.buf[:split], st.bufAtLineStart))
			st.trimFront(split)
		}
	}

	// Fail-closed 16 KiB cap while a hold is still open.
	if len(st.buf) >= streamMaxBufferedBytes {
		if st.holdStart > 0 {
			out.WriteString(scrubChunk(st.buf[:st.holdStart], st.bufAtLineStart))
			st.trimFront(st.holdStart)
		}
		if len(st.buf) >= streamMaxBufferedBytes {
			if !st.holdRedacted {
				out.WriteString("[redacted]")
				st.holdRedacted = true
			}
			if st.hold == holdInPEM && len(st.buf) > streamPEMCapTailBytes {
				cut := runeAlignedCutBytes(st.buf, len(st.buf)-streamPEMCapTailBytes)
				st.trimFront(cut)
				st.holdStart = 0
			} else if st.hold != holdInPEM {
				if st.hold == holdInVal && st.holdSrc == holdSrcLineEOL {
					st.authTail, st.authTailLen = captureAuthTail(st.authTail[:st.authTailLen], st.buf[st.holdStart:])
				}
				if len(st.buf) > 0 {
					st.bufAtLineStart = st.buf[len(st.buf)-1] == '\n'
				}
				st.buf = st.buf[:0]
				st.spans = st.spans[:0]
				st.tokStart = 0
				st.lastWS = 0
				st.noWSBefore = 0
				st.holdStart = 0
				st.valStart = 0
			}
		}
	}
}

func (st *streamDeltaBuf) releaseFalsePositiveHold() {
	if st.holdRedacted {
		st.buf = st.buf[:st.holdStart]
		if st.lastWS > len(st.buf) {
			st.lastWS = len(st.buf)
		}
		if st.noWSBefore > len(st.buf) {
			st.noWSBefore = len(st.buf)
		}
	} else if len(st.buf) > 0 && isASCIIWhitespace(rune(st.buf[len(st.buf)-1])) {
		st.lastWS = len(st.buf)
	}
	st.tokStart = len(st.buf)
	st.resetHoldState()
}

func (st *streamDeltaBuf) advanceLineStateOnNonWS(r rune) {
	switch st.lineState {
	case lineLeadWS:
		if r == '-' || r == '>' || r == '<' {
			st.lineState = lineAfterDash
		} else {
			st.lineState = lineInFirstTok
		}
	case lineAfterDash:
		// Second non-WS char right after '-' (e.g. "--password" or "-u"): not a YAML list bullet.
		st.lineState = lineInFirstTok
	case lineAfterDashWS:
		st.lineState = lineInFirstTok
	}
}

func (st *streamDeltaBuf) advanceLineStateOnWS(r rune) {
	if r == '\n' {
		st.lineState = lineLeadWS
		return
	}
	if r == '\r' {
		// Treat '\r' neutrally before '\n'; if standalone '\r', next token isn't mid-line.
		st.lineState = lineLeadWS
		return
	}
	switch st.lineState {
	case lineLeadWS:
		if r != ' ' && r != '\t' {
			st.lineState = lineMid
		}
	case lineAfterDash:
		if r == ' ' || r == '\t' {
			st.lineState = lineAfterDashWS
		} else {
			st.lineState = lineMid
		}
	case lineAfterDashWS:
		if r != ' ' && r != '\t' {
			st.lineState = lineMid
		}
	case lineInFirstTok:
		st.lineState = lineMid
	}
}

func (st *streamDeltaBuf) feedRune(r rune, raw []byte, out *strings.Builder) {
	for {
		switch st.hold {
		case holdNone:
			if r < utf8.RuneSelf {
				if isASCIIWhitespace(r) {
					pos := len(st.buf)
					atLineStart := st.lineState == lineInFirstTok
					if kind, src, hStart, quoted, isAuthHdr := matchHoldTrigger(st.buf, st.tokStart, pos, 0, atLineStart); kind != holdNone {
						st.hold = kind
						st.holdSrc = src
						st.holdStart = hStart
						st.holdKeyQuoted = quoted
						st.holdIsAuthHeader = isAuthHdr
						st.holdRedacted = false
						st.holdForceRedact = false
						st.yamlSchemeConsumed = false
						st.yamlSawSpace = false
						st.headerSawColon = false
						st.pemSawEnd = false
						st.pemEndPos = 0
					}
					st.buf = append(st.buf, raw...)
					st.tokStart = len(st.buf)
					st.advanceLineStateOnWS(r)
					if st.hold == holdNone {
						st.lastWS = len(st.buf)
					}
					return
				}
				if r == '=' || r == ':' {
					pos := len(st.buf)
					atLineStart := st.lineState == lineInFirstTok
					if kind, src, hStart, quoted, isAuthHdr := matchHoldTrigger(st.buf, st.tokStart, pos, byte(r), atLineStart); kind != holdNone {
						st.hold = kind
						st.holdSrc = src
						st.holdStart = hStart
						st.holdKeyQuoted = quoted
						st.holdIsAuthHeader = isAuthHdr
						st.holdRedacted = false
						st.holdForceRedact = false
						st.yamlSchemeConsumed = false
						st.yamlSawSpace = false
						st.headerSawColon = false
					}
					st.buf = append(st.buf, raw...)
					st.tokStart = len(st.buf)
					st.lineState = lineMid
					return
				}
				st.advanceLineStateOnNonWS(r)
				st.buf = append(st.buf, raw...)
				return
			}
			if unicode.IsSpace(r) {
				pos := len(st.buf)
				atLineStart := st.lineState == lineInFirstTok
				if kind, src, hStart, quoted, isAuthHdr := matchHoldTrigger(st.buf, st.tokStart, pos, 0, atLineStart); kind != holdNone {
					st.hold = kind
					st.holdSrc = src
					st.holdStart = hStart
					st.holdKeyQuoted = quoted
					st.holdIsAuthHeader = isAuthHdr
					st.holdRedacted = false
					st.holdForceRedact = false
					st.yamlSchemeConsumed = false
					st.yamlSawSpace = false
					st.headerSawColon = false
					st.pemSawEnd = false
					st.pemEndPos = 0
				}
				st.buf = append(st.buf, raw...)
				st.tokStart = len(st.buf)
				st.lineState = lineMid
				return
			}
			st.advanceLineStateOnNonWS(r)
			st.buf = append(st.buf, raw...)
			return

		case holdAwaitSep:
			if unicode.IsSpace(r) {
				st.buf = append(st.buf, raw...)
				if r == '\n' || r == '\r' {
					st.lineState = lineLeadWS
				}
				if st.holdForceRedact && !st.holdRedacted {
					st.holdStart = len(st.buf)
				}
				return
			}
			if r == '=' {
				st.hold = holdAwaitVal
				st.holdSrc = holdSrcEnvKey
				st.buf = append(st.buf, raw...)
				st.tokStart = len(st.buf)
				st.lineState = lineMid
				if st.holdForceRedact && !st.holdRedacted {
					st.holdStart = len(st.buf)
				}
				return
			}
			if r == ':' && st.holdKeyQuoted {
				st.hold = holdAwaitVal
				st.holdSrc = holdSrcJSONKey
				st.buf = append(st.buf, raw...)
				st.tokStart = len(st.buf)
				st.lineState = lineMid
				if st.holdForceRedact && !st.holdRedacted {
					st.holdStart = len(st.buf)
				}
				return
			}
			// Not followed by a valid separator -> release false-positive key hold and re-process r in holdNone.
			st.releaseFalsePositiveHold()
			continue

		case holdAwaitVal:
			if st.holdSrc == holdSrcLineEOL {
				if r == ' ' || r == '\t' {
					st.yamlSawSpace = true
					st.buf = append(st.buf, raw...)
					if st.holdForceRedact && !st.holdRedacted {
						st.holdStart = len(st.buf)
					}
					return
				}
				if !st.yamlSawSpace || r == '\n' || r == '\r' {
					st.releaseFalsePositiveHold()
					continue
				}
				if !st.holdIsAuthHeader && (r == '"' || r == '\'') {
					st.hold = holdInQuote
					st.quoteChar = byte(r)
					st.quoteEscaped = false
					st.buf = append(st.buf, raw...)
					st.lineState = lineMid
					return
				}
				st.valStart = len(st.buf)
				st.hold = holdInVal
				st.buf = append(st.buf, raw...)
				st.lineState = lineMid
				return
			}
			if st.holdSrc == holdSrcYAMLKey {
				if r == ' ' || r == '\t' {
					st.yamlSawSpace = true
					st.buf = append(st.buf, raw...)
					if st.holdForceRedact && !st.holdRedacted {
						st.holdStart = len(st.buf)
					}
					return
				}
				if !st.yamlSawSpace || unicode.IsSpace(r) || r == '{' || r == '[' || r == '}' || r == ']' || r == ',' || r == ';' {
					// YAML mapping parent (e.g. "credentials:\n  user: u"), no space after ':', or non-scalar value.
					if st.yamlSchemeConsumed {
						st.completeHold(len(st.buf))
						continue
					}
					st.releaseFalsePositiveHold()
					continue
				}
				if r == '\'' || r == '"' {
					st.hold = holdInQuote
					st.quoteChar = byte(r)
					st.quoteEscaped = false
					st.buf = append(st.buf, raw...)
					st.lineState = lineMid
					return
				}
				st.valStart = len(st.buf)
				st.hold = holdInVal
				st.buf = append(st.buf, raw...)
				st.lineState = lineMid
				return
			}
			if unicode.IsSpace(r) {
				st.buf = append(st.buf, raw...)
				if r == '\n' || r == '\r' {
					st.lineState = lineLeadWS
				}
				if st.holdForceRedact && !st.holdRedacted {
					st.holdStart = len(st.buf)
				}
				return
			}
			if st.holdSrc == holdSrcHeaderFlag {
				if r == '"' || r == '\'' {
					st.hold = holdInQuote
					st.quoteChar = byte(r)
					st.quoteEscaped = false
					st.headerSawColon = false
					st.buf = append(st.buf, raw...)
					st.valStart = len(st.buf)
					st.lineState = lineMid
					return
				}
				st.releaseFalsePositiveHold()
				continue
			}
			if st.holdSrc == holdSrcJSONKey {
				// JSON-quoted keys only redact quoted string values; digits, booleans,
				// null, objects, and arrays (e.g. {"input_tokens":123}) release immediately.
				if r == '"' || r == '\'' {
					st.hold = holdInQuote
					st.quoteChar = byte(r)
					st.quoteEscaped = false
					st.buf = append(st.buf, raw...)
					st.lineState = lineMid
					return
				}
				st.releaseFalsePositiveHold()
				continue
			}
			if st.holdSrc == holdSrcAuth {
				if !isBearerValueRune(r) {
					st.releaseFalsePositiveHold()
					continue
				}
				st.valStart = len(st.buf)
				st.hold = holdInVal
				st.buf = append(st.buf, raw...)
				st.lineState = lineMid
				return
			}
			if r == '\'' || r == '"' {
				st.hold = holdInQuote
				st.quoteChar = byte(r)
				st.quoteEscaped = false
				st.buf = append(st.buf, raw...)
				st.lineState = lineMid
				return
			}
			st.valStart = len(st.buf)
			st.hold = holdInVal
			st.buf = append(st.buf, raw...)
			st.lineState = lineMid
			return

		case holdInVal:
			if isHoldValEnd(st.holdSrc, r) {
				if st.holdSrc == holdSrcLineEOL && st.holdForceRedact && (r == '\n' || r == '\r') && st.holdStart <= len(st.buf) {
					// After tombstone or carry overflow, if the line ends with a PEM header
					// ("...PRIVATE KEY-----"), upgrade to holdInPEM so the entire PEM body is
					// swallowed until -----END ... PRIVATE KEY-----.
					if bytes.Contains(bytes.ToUpper(st.buf[st.holdStart:]), []byte("PRIVATE KEY-----")) {
						st.hold = holdInPEM
						st.holdSrc = holdSrcPEM
						st.pemSawEnd = false
						st.pemEndPos = 0
						st.authTailLen = 0
						st.buf = append(st.buf, raw...)
						st.lineState = lineLeadWS
						return
					}
					// If the line ends with a sensitive auth keyword (e.g. "Authorization: Bearer\n<token>"),
					// continue holding across the newline so the token on the next line is redacted.
					if endsWithAuthKeywordWithTail(st.authTail[:st.authTailLen], st.buf[st.holdStart:]) {
						if !st.holdRedacted {
							if st.holdStart > 0 {
								out.WriteString(scrubChunk(st.buf[:st.holdStart], st.bufAtLineStart))
							}
							out.WriteString("[redacted]")
							st.holdRedacted = true
						}
						st.buf = st.buf[:0]
						st.spans = st.spans[:0]
						st.tokStart = 0
						st.lastWS = 0
						st.noWSBefore = 0
						st.holdStart = 0
						st.valStart = 0
						st.authTailLen = 0
						st.hold = holdAwaitVal
						st.holdSrc = holdSrcAuth
						st.holdIsAuthHeader = true
						st.lineState = lineLeadWS
						st.bufAtLineStart = true
						return
					}
				}
				if st.holdSrc == holdSrcLineEOL && st.holdIsAuthHeader && st.valStart <= len(st.buf) {
					if endsWithAuthKeywordWithTail(st.authTail[:st.authTailLen], st.buf[st.valStart:]) {
						// E.g. "Authorization: Bearer\n<token>" or "Authorization: ... Bearer\n<token>"
						// -> keep holding across newline for the Bearer token (and remainder of that line).
						st.hold = holdAwaitVal
						st.holdSrc = holdSrcAuth
						st.authTailLen = 0
						st.buf = append(st.buf, raw...)
						if r == '\n' || r == '\r' {
							st.lineState = lineLeadWS
						}
						return
					}
				}
				if st.holdSrc == holdSrcAuth && st.holdIsAuthHeader && r != '\n' && r != '\r' {
					// Because logSecretTokenRE collapses "Bearer\n<token>" into "[redacted]" on the
					// Authorization: header line, logSecretAuthHeaderRE then redacts the rest of that
					// merged line up to the next \r/\n. Transition back to holdSrcLineEOL to match!
					st.holdSrc = holdSrcLineEOL
					st.buf = append(st.buf, raw...)
					st.lineState = lineMid
					return
				}
				if st.holdSrc == holdSrcYAMLKey && !st.yamlSchemeConsumed && st.valStart <= len(st.buf) {
					valTok := st.buf[st.valStart:]
					if isASCIIWhitespace(r) && isSensitiveAuthKeywordBytes(valTok) {
						st.hold = holdAwaitVal
						st.holdSrc = holdSrcAuth
						st.buf = append(st.buf, raw...)
						if r == '\n' || r == '\r' {
							st.lineState = lineLeadWS
						}
						return
					}
					if (r == ' ' || r == '\t') && isYAMLAuthSchemeBytes(valTok) {
						st.yamlSchemeConsumed = true
						st.hold = holdAwaitVal
						st.buf = append(st.buf, raw...)
						return
					}
				}
				if isASCIIWhitespace(r) {
					st.completeHold(len(st.buf))
					st.buf = append(st.buf, raw...)
					st.tokStart = len(st.buf)
					st.lastWS = len(st.buf)
					if r == '\n' || r == '\r' {
						st.lineState = lineLeadWS
					} else {
						st.lineState = lineMid
					}
					return
				}
				// Delimiter (", ', ;, ,, or non-token char) ends the value without being consumed;
				// finalize the hold and re-process r in holdNone.
				st.completeHold(len(st.buf))
				continue
			}
			st.buf = append(st.buf, raw...)
			if r == '\n' || r == '\r' {
				st.lineState = lineLeadWS
			}
			return

		case holdInQuote:
			if st.holdSrc == holdSrcHeaderFlag && (r == '\n' || r == '\r') {
				if st.holdRedacted {
					st.completeHold(len(st.buf))
					st.buf = append(st.buf, raw...)
					st.tokStart = len(st.buf)
					st.lastWS = len(st.buf)
					st.lineState = lineLeadWS
					return
				}
				st.releaseFalsePositiveHold()
				continue
			}
			st.buf = append(st.buf, raw...)
			if r == '\n' || r == '\r' {
				st.lineState = lineLeadWS
			} else {
				st.lineState = lineMid
			}
			if st.quoteEscaped {
				st.quoteEscaped = false
				return
			}
			if st.quoteChar == '"' && r == '\\' {
				st.quoteEscaped = true
				return
			}
			if r == rune(st.quoteChar) {
				if st.holdSrc == holdSrcHeaderFlag && !st.headerSawColon && !st.holdRedacted && !st.holdForceRedact {
					st.releaseFalsePositiveHold()
					return
				}
				st.completeHold(len(st.buf))
				return
			}
			if st.holdSrc == holdSrcHeaderFlag && !st.headerSawColon && !st.holdRedacted && !st.holdForceRedact {
				if r == ':' {
					if st.valStart <= len(st.buf)-1 && redact.IsHeaderFlagSensitiveNameBytes(st.buf[st.valStart:len(st.buf)-1]) {
						st.headerSawColon = true
					} else {
						st.releaseFalsePositiveHold()
					}
				} else if len(st.buf)-st.valStart > len("proxy-authorization") {
					st.releaseFalsePositiveHold()
				}
			}
			return

		case holdInPEM:
			before := len(st.buf)
			st.buf = append(st.buf, raw...)
			if r == '\n' || r == '\r' {
				st.lineState = lineLeadWS
			} else {
				st.lineState = lineMid
			}
			end := len(st.buf)
			if !st.pemSawEnd && unicode.IsSpace(r) && hasSuffixFoldBytes(st.buf[st.holdStart:before], "-----END") {
				st.pemSawEnd = true
				st.pemEndPos = end
				return
			}
			if st.pemSawEnd && r == '-' && end-st.pemEndPos >= 5 && bytes.Equal(st.buf[end-5:end], []byte("-----")) {
				st.completeHold(end)
			}
			return
		}
	}
}

func (st *streamDeltaBuf) maybeBatchFlush(out *strings.Builder) {
	if st.hold == holdNone {
		if len(st.buf) >= streamFlushBatchBytes+streamCarryWindowBytes && (st.lastWS != 0 || len(st.buf) >= streamMaxBufferedBytes) {
			st.maybeFlushOrCap(out, true)
		}
		return
	}
	if st.holdStart >= streamFlushBatchBytes+streamCarryWindowBytes || len(st.buf) >= streamMaxBufferedBytes {
		st.maybeFlushOrCap(out, true)
	}
}

func (st *streamDeltaBuf) ingest(text string, out *strings.Builder) {
	if text == "" {
		return
	}
	// Complete any trailing incomplete UTF-8 rune carried over from the previous delta
	// strictly in byte order before scanning the remainder of text.
	for st.partialLen > 0 && len(text) > 0 {
		st.partial[st.partialLen] = text[0]
		st.partialLen++
		text = text[1:]
		for st.partialLen > 0 && utf8.FullRune(st.partial[:st.partialLen]) {
			r, size := utf8.DecodeRune(st.partial[:st.partialLen])
			var raw [utf8.UTFMax]byte
			copy(raw[:size], st.partial[:size])
			st.partialLen = copy(st.partial[:], st.partial[size:st.partialLen])
			st.feedRune(r, raw[:size], out)
			st.maybeBatchFlush(out)
		}
	}
	if text == "" {
		return
	}
	st.ingestString(text, out)
}

func (st *streamDeltaBuf) ingestString(s string, out *strings.Builder) {
	var rawBuf [utf8.UTFMax]byte
	for idx := 0; idx < len(s); {
		if st.hold == holdNone && (st.lineState == lineMid || st.lineState == lineInFirstTok) {
			b := s[idx]
			if b > ' ' && b < utf8.RuneSelf && b != '=' && b != ':' {
				room := streamMaxBufferedBytes - len(st.buf)
				if room < 1 {
					room = 1
				}
				if st.lastWS != 0 {
					batchRoom := (streamFlushBatchBytes + streamCarryWindowBytes) - len(st.buf)
					if batchRoom > 0 && batchRoom < room {
						room = batchRoom
					}
				}
				maxEnd := idx + room
				if maxEnd > len(s) {
					maxEnd = len(s)
				}
				end := idx + 1
				for end < maxEnd {
					c := s[end]
					if c <= ' ' || c >= utf8.RuneSelf || c == '=' || c == ':' {
						break
					}
					end++
				}
				st.buf = append(st.buf, s[idx:end]...)
				idx = end
				st.maybeBatchFlush(out)
				continue
			}
		}
		b := s[idx]
		if b < utf8.RuneSelf {
			rawBuf[0] = b
			st.feedRune(rune(b), rawBuf[:1], out)
			idx++
		} else {
			if !utf8.FullRuneInString(s[idx:]) {
				st.partialLen = copy(st.partial[:], s[idx:])
				break
			}
			r, size := utf8.DecodeRuneInString(s[idx:])
			copy(rawBuf[:size], s[idx:idx+size])
			st.feedRune(r, rawBuf[:size], out)
			idx += size
		}
		st.maybeBatchFlush(out)
	}
}

func (st *streamDeltaBuf) flushRemaining() string {
	if st.partialLen > 0 {
		st.buf = append(st.buf, st.partial[:st.partialLen]...)
		st.partialLen = 0
	}
	if len(st.buf) == 0 {
		st.resetHoldState()
		return ""
	}

	var result string
	switch {
	case st.hold != holdNone && st.holdRedacted:
		// Already emitted "[redacted]" when the 16 KiB cap or mid-turn flush triggered; discard held tail.
		if st.holdStart > 0 {
			result = scrubChunk(st.buf[:st.holdStart], st.bufAtLineStart)
		}
	case (st.hold == holdInQuote && (st.holdSrc != holdSrcHeaderFlag || st.headerSawColon || st.holdForceRedact)) || st.hold == holdInPEM:
		// Fail-closed on unclosed quoted secret or unclosed PEM block at Flush/run_end.
		var b strings.Builder
		if st.holdStart > 0 {
			b.WriteString(scrubChunk(st.buf[:st.holdStart], st.bufAtLineStart))
		}
		if st.holdForceRedact && st.holdSrc == holdSrcJSONKey {
			b.WriteString(`"[redacted]"`)
		} else {
			b.WriteString("[redacted]")
		}
		result = b.String()
	case st.hold == holdInVal:
		// Fail-closed on an in-progress secret value at Flush/run_end: preserve standard
		// ScrubLogSecrets formatting when it matches (and preserve non-secret YAML scalars
		// like "input_tokens: 42" or "has_password: true"), otherwise emit "[redacted]".
		if st.holdForceRedact {
			var b strings.Builder
			if st.holdStart > 0 {
				b.WriteString(scrubChunk(st.buf[:st.holdStart], st.bufAtLineStart))
			}
			b.WriteString("[redacted]")
			result = b.String()
		} else if st.holdSrc == holdSrcYAMLKey && !st.yamlSchemeConsumed && st.valStart <= len(st.buf) && redact.IsSafeYAMLNonSecretScalar(string(st.buf[st.valStart:])) {
			result = scrubChunk(st.buf, st.bufAtLineStart)
		} else if st.holdSrc == holdSrcLineEOL && !st.holdIsAuthHeader && st.valStart <= len(st.buf) && redact.IsSafeYAMLNonSecretScalar(strings.TrimSpace(string(st.buf[st.valStart:]))) {
			result = scrubChunk(st.buf, st.bufAtLineStart)
		} else {
			heldAtLineStart := st.holdSrc == holdSrcYAMLKey || st.holdSrc == holdSrcLineEOL ||
				(st.holdStart == 0 && st.bufAtLineStart) ||
				(st.holdStart > 0 && st.buf[st.holdStart-1] == '\n')
			held := string(st.buf[st.holdStart:])
			scrubbed := scrubChunk(st.buf[st.holdStart:], heldAtLineStart)
			var b strings.Builder
			if st.holdStart > 0 {
				b.WriteString(scrubChunk(st.buf[:st.holdStart], st.bufAtLineStart))
			}
			if scrubbed != held {
				b.WriteString(scrubbed)
			} else {
				b.WriteString("[redacted]")
			}
			result = b.String()
		}
	default:
		// holdNone, or holdAwaitSep / holdAwaitVal with zero value bytes received.
		result = scrubChunk(st.buf, st.bufAtLineStart)
	}

	if len(st.buf) > 0 {
		st.bufAtLineStart = st.buf[len(st.buf)-1] == '\n'
	}
	st.buf = st.buf[:0]
	st.spans = st.spans[:0]
	st.tokStart = 0
	st.lastWS = 0
	st.noWSBefore = 0
	st.resetHoldState()
	return result
}

// flushMidTurn flushes buffered bytes when text_delta or thought_delta is forced to
// emit in chronological order before an intervening event (or when an active-hold
// buffer is evicted under maxOpenStreamBuffers). If a secret hold was open,
// continuation state is preserved on st (with empty buf) so subsequent deltas on
// the same stream cannot leak the remainder of the secret.
func (st *streamDeltaBuf) flushMidTurn() (string, bool) {
	if st.partialLen > 0 {
		st.buf = append(st.buf, st.partial[:st.partialLen]...)
		st.partialLen = 0
	}
	if len(st.buf) == 0 {
		return "", st.hold != holdNone
	}
	switch st.hold {
	case holdNone:
		var contKind holdKind
		var contSrc holdSource
		var contQuoted bool
		var contAuthHdr bool
		if len(st.buf) > st.tokStart {
			atLineStart := st.lineState == lineInFirstTok
			if k, src, _, quoted, isAuthHdr := matchHoldTrigger(st.buf, st.tokStart, len(st.buf), 0, atLineStart); k == holdAwaitSep || k == holdAwaitVal {
				contKind = k
				contSrc = src
				contQuoted = quoted
				contAuthHdr = isAuthHdr
			}
		}
		res := st.flushRemaining()
		if contKind != holdNone {
			st.hold = contKind
			st.holdSrc = contSrc
			st.holdKeyQuoted = contQuoted
			st.holdIsAuthHeader = contAuthHdr
			st.holdForceRedact = true
			return res, true
		}
		return res, false
	case holdAwaitSep, holdAwaitVal:
		res := scrubChunk(st.buf, st.bufAtLineStart)
		st.bufAtLineStart = st.buf[len(st.buf)-1] == '\n'
		st.buf = st.buf[:0]
		st.spans = st.spans[:0]
		st.tokStart = 0
		st.lastWS = 0
		st.noWSBefore = 0
		st.holdStart = 0
		st.valStart = 0
		st.holdForceRedact = true
		return res, true
	default:
		// holdInVal, holdInQuote, holdInPEM: emit fail-closed now and keep holdRedacted=true
		// so trailing bytes of the same secret arriving in a later delta are discarded.
		saved := st.toTombstone()
		if st.hold == holdInVal && st.holdSrc == holdSrcLineEOL {
			saved.authTail, saved.authTailLen = captureAuthTail(st.authTail[:st.authTailLen], st.buf[st.holdStart:])
		}
		res := st.flushRemaining()
		saved.holdRedacted = true
		saved.bufAtLineStart = st.bufAtLineStart
		saved.lineState = st.lineState
		st.applyTombstone(saved)
		return res, true
	}
}

func isPEMPrefixCarry(carry []byte) (int, bool) {
	const pemPrefix = "-----BEGIN"
	lineStart := bytes.LastIndexByte(carry, '\n') + 1
	for i := lineStart; i < len(carry); i++ {
		if carry[i] != '-' {
			continue
		}
		if i > lineStart && carry[i-1] == '-' {
			continue
		}
		suffix := carry[i:]
		if len(suffix) <= len(pemPrefix) {
			if equalFoldASCIIBytes(suffix, pemPrefix[:len(suffix)]) {
				return i, true
			}
		} else if equalFoldASCIIBytes(suffix[:len(pemPrefix)], pemPrefix) {
			return i, true
		}
	}
	return 0, false
}

// failCloseCarry redacts an undecided carry buffer fail-closed (used ONLY when
// the 4096-key tombstone cap, 256 KiB byte budget, or 512B single-key carry cap
// overflows). It NEVER emits any fragment of the carry's trailing incomplete line
// (emitting only complete lines up through the last newline plus "[redacted]"),
// and PEM prefixes switch into holdInPEM to swallow until
// -----END ... PRIVATE KEY----- rather than stopping at EOL.
func failCloseCarry(carry []byte, bufAtLineStart bool, last AgentStreamEvent) (AgentStreamEvent, bool, holdTombstone) {
	if len(carry) == 0 {
		return AgentStreamEvent{}, false, holdTombstone{
			hold:           holdNone,
			lineState:      lineLeadWS,
			bufAtLineStart: bufAtLineStart,
		}
	}
	lastNL := bytes.LastIndexByte(carry, '\n')
	if lastCR := bytes.LastIndexByte(carry, '\r'); lastCR > lastNL {
		lastNL = lastCR
	}
	if _, isPEM := isPEMPrefixCarry(carry); isPEM {
		var b strings.Builder
		if lastNL >= 0 {
			b.WriteString(scrubChunk(carry[:lastNL+1], bufAtLineStart))
		}
		b.WriteString("[redacted]")
		ev := last
		ev.Text = b.String()
		return ev, true, holdTombstone{
			hold:            holdInPEM,
			holdSrc:         holdSrcPEM,
			holdRedacted:    true,
			holdForceRedact: true,
			pemSawEnd:       false,
			lineState:       lineMid,
			bufAtLineStart:  false,
		}
	}
	if lastNL == len(carry)-1 {
		text := scrubChunk(carry, bufAtLineStart)
		ev := last
		ev.Text = text
		return ev, text != "", holdTombstone{
			hold:           holdNone,
			lineState:      lineLeadWS,
			bufAtLineStart: true,
		}
	}
	var b strings.Builder
	if lastNL >= 0 {
		b.WriteString(scrubChunk(carry[:lastNL+1], bufAtLineStart))
	}
	b.WriteString("[redacted]")
	ev := last
	ev.Text = b.String()
	tail, tailLen := captureAuthTail(nil, carry[lastNL+1:])
	isAuthPrefix := endsWithAuthKeywordPrefixBytes(carry[lastNL+1:])
	return ev, true, holdTombstone{
		hold:             holdInVal,
		holdSrc:          holdSrcLineEOL,
		holdRedacted:     true,
		holdForceRedact:  true,
		holdIsAuthHeader: isAuthPrefix,
		lineState:        lineMid,
		bufAtLineStart:   false,
		authTail:         tail,
		authTailLen:      tailLen,
	}
}

func (r *streamSecretRedactor) putTombstone(k streamDeltaKey, ts holdTombstone) []AgentStreamEvent {
	var out []AgentStreamEvent
	if old, exists := r.tombstones[k]; exists {
		oldTier := tombstoneEvictTier(old)
		newTier := tombstoneEvictTier(ts)
		r.tombstoneCarryBytes -= len(old.carry)
		r.tombstones[k] = ts
		r.tombstoneCarryBytes += len(ts.carry)
		if oldTier != newTier {
			r.tombstoneTiers[oldTier].remove(k)
			r.tombstoneTiers[newTier].push(k)
		}
		return nil
	}
	newTier := tombstoneEvictTier(ts)
	for len(r.tombstones) >= maxStreamTombstones {
		victimTier := -1
		for tier := 0; tier < numTombstoneTiers; tier++ {
			if r.tombstoneTiers[tier].len() > 0 {
				victimTier = tier
				break
			}
		}
		if victimTier < 0 {
			break
		}
		if victimTier > newTier {
			// Never evict a higher-priority active hold (e.g. holdInPEM) to store a
			// lower-priority tombstone; fail-close the incoming tombstone instead.
			if ts.hold == holdNone && len(ts.carry) > 0 {
				ev, emit, nextTS := failCloseCarry(ts.carry, ts.bufAtLineStart, ts.last)
				if emit {
					out = append(out, ev)
				}
				if nextTS.hold == holdInPEM || nextTS.holdIsAuthHeader {
					ts = nextTS
					newTier = tombstoneEvictTier(nextTS)
					continue
				}
			}
			r.tombstoneOverflowed = true
			if newTier >= tombstoneTierMultiLine {
				r.multiLineHoldOverflowed = true
			}
			return out
		}
		oldest, ok := r.tombstoneTiers[victimTier].pop()
		if !ok {
			continue
		}
		oldTS, exists := r.tombstones[oldest]
		if !exists {
			continue
		}
		r.tombstoneCarryBytes -= len(oldTS.carry)
		if oldTS.hold == holdNone && len(oldTS.carry) > 0 {
			ev, emit, nextTS := failCloseCarry(oldTS.carry, oldTS.bufAtLineStart, oldTS.last)
			if emit {
				out = append(out, ev)
			}
			if nextTS.hold == holdInPEM || nextTS.holdIsAuthHeader {
				// Promote PEM-prefix or auth-keyword-prefix carry to a zero-byte multi-line hold
				// instead of dropping it, so split PEM headers and Bearer\n<token> never leak.
				r.tombstones[oldest] = nextTS
				r.tombstoneTiers[tombstoneEvictTier(nextTS)].push(oldest)
				continue
			}
		}
		delete(r.tombstones, oldest)
		r.tombstoneOverflowed = true
		if victimTier >= tombstoneTierMultiLine {
			r.multiLineHoldOverflowed = true
		}
	}
	r.tombstones[k] = ts
	r.tombstoneCarryBytes += len(ts.carry)
	r.tombstoneTiers[newTier].push(k)
	return out
}

func (r *streamSecretRedactor) takeTombstone(k streamDeltaKey) (holdTombstone, bool) {
	ts, ok := r.tombstones[k]
	if !ok {
		return holdTombstone{}, false
	}
	r.tombstoneCarryBytes -= len(ts.carry)
	delete(r.tombstones, k)
	r.tombstoneTiers[tombstoneEvictTier(ts)].remove(k)
	return ts, true
}

// failCloseOldestCarryTombstone converts the oldest carry tombstone in-place into
// a zero-byte fail-closed tombstone (with PEM detection) to bring totalHeldBytes
// back within maxAgentHeldBytes.
func (r *streamSecretRedactor) failCloseOldestCarryTombstone() []AgentStreamEvent {
	for {
		tk, ok := r.tombstoneTiers[tombstoneTierCarry].pop()
		if !ok {
			return nil
		}
		ts, exists := r.tombstones[tk]
		if !exists || ts.hold != holdNone || len(ts.carry) == 0 {
			continue
		}
		r.tombstoneCarryBytes -= len(ts.carry)
		ev, emit, nextTS := failCloseCarry(ts.carry, ts.bufAtLineStart, ts.last)
		if nextTS.hold != holdNone || !nextTS.bufAtLineStart || nextTS.lineState != lineLeadWS {
			r.tombstones[tk] = nextTS
			r.tombstoneTiers[tombstoneEvictTier(nextTS)].push(tk)
		} else {
			delete(r.tombstones, tk)
		}
		if emit {
			return []AgentStreamEvent{ev}
		}
		return nil
	}
}

func (r *streamSecretRedactor) sortKeysByIngest(keys []streamDeltaKey) {
	for i := 1; i < len(keys); i++ {
		cur := keys[i]
		curOrd := r.pending[cur].lastIngestSeq
		j := i - 1
		for j >= 0 && r.pending[keys[j]].lastIngestSeq > curOrd {
			keys[j+1] = keys[j]
			j--
		}
		keys[j+1] = cur
	}
}

func (r *streamSecretRedactor) flushAll() []AgentStreamEvent {
	var out []AgentStreamEvent
	// Flush any evicted no-hold carry tombstones cleanly through ScrubLogSecrets.
	carryQ := &r.tombstoneTiers[tombstoneTierCarry]
	for i := carryQ.head; i < len(carryQ.keys); i++ {
		tk := carryQ.keys[i]
		ts, ok := r.tombstones[tk]
		if !ok || ts.hold != holdNone || len(ts.carry) == 0 {
			continue
		}
		if text := scrubChunk(ts.carry, ts.bufAtLineStart); text != "" {
			ev := ts.last
			ev.Text = text
			out = append(out, ev)
		}
	}
	if len(r.order) > 0 {
		keys := r.order
		if len(keys) > 1 {
			sorted := make([]streamDeltaKey, 0, len(keys))
			for _, k := range keys {
				if _, ok := r.pending[k]; ok {
					sorted = append(sorted, k)
				}
			}
			r.sortKeysByIngest(sorted)
			keys = sorted
		}
		for _, k := range keys {
			st, ok := r.pending[k]
			if !ok {
				continue
			}
			if text := st.flushRemaining(); text != "" {
				ev := st.last
				ev.Text = text
				out = append(out, ev)
			}
		}
	}
	r.order = r.order[:0]
	clear(r.pending)
	r.lastBuf = nil
	clear(r.tombstones)
	for i := range r.tombstoneTiers {
		r.tombstoneTiers[i].clear()
	}
	r.tombstoneCarryBytes = 0
	r.tombstoneOverflowed = false
	r.multiLineHoldOverflowed = false
	return out
}

func (r *streamSecretRedactor) removeKey(target streamDeltaKey) {
	delete(r.pending, target)
	for i, k := range r.order {
		if k == target {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
	if r.lastKey == target {
		r.lastBuf = nil
	}
}

func (r *streamSecretRedactor) flushTextAndThoughtMidTurn(exclude AgentStreamEventType) []AgentStreamEvent {
	var out []AgentStreamEvent
	// Flush any evicted text/thought carry tombstones first to preserve chronological order.
	for _, evType := range []AgentStreamEventType{StreamEventTextDelta, StreamEventThoughtDelta} {
		if evType == exclude {
			continue
		}
		k := streamDeltaKey{evType: evType}
		if _, inPending := r.pending[k]; inPending {
			continue
		}
		ts, ok := r.tombstones[k]
		if !ok || ts.hold != holdNone || len(ts.carry) == 0 {
			continue
		}
		_, _ = r.takeTombstone(k)
		st := newStreamDeltaBuf()
		st.bufAtLineStart = ts.bufAtLineStart
		if ts.bufAtLineStart {
			st.lineState = lineLeadWS
		} else {
			st.lineState = lineMid
		}
		var pre strings.Builder
		st.ingest(string(ts.carry), &pre)
		text, keepOpen := st.flushMidTurn()
		combined := pre.String() + text
		if combined != "" {
			ev := ts.last
			ev.Text = combined
			out = append(out, ev)
		}
		if keepOpen && st.hold != holdNone {
			out = append(out, r.putTombstone(k, st.toTombstone())...)
		} else if !st.bufAtLineStart || st.lineState != lineLeadWS {
			out = append(out, r.putTombstone(k, holdTombstone{
				hold:           holdNone,
				bufAtLineStart: st.bufAtLineStart,
				lineState:      st.lineState,
			})...)
		}
	}

	var keys []streamDeltaKey
	for _, k := range r.order {
		if k.evType == exclude {
			continue
		}
		if k.evType == StreamEventTextDelta || k.evType == StreamEventThoughtDelta {
			if st, ok := r.pending[k]; ok && st.hasBufferedBytes() {
				keys = append(keys, k)
			}
		}
	}
	if len(keys) == 0 {
		return out
	}
	if len(keys) > 1 {
		r.sortKeysByIngest(keys)
	}
	for _, k := range keys {
		st, ok := r.pending[k]
		if !ok {
			continue
		}
		text, keepOpen := st.flushMidTurn()
		if text != "" {
			ev := st.last
			ev.Text = text
			out = append(out, ev)
		}
		if !keepOpen {
			r.removeKey(k)
		}
	}
	return out
}

func (r *streamSecretRedactor) flushForToolEnd(callID string) []AgentStreamEvent {
	out := r.flushTextAndThoughtMidTurn("")
	if callID != "" {
		if ts, ok := r.takeTombstone(streamDeltaKey{evType: StreamEventToolChunk, callID: callID}); ok && ts.hold == holdNone && len(ts.carry) > 0 {
			if text := scrubChunk(ts.carry, ts.bufAtLineStart); text != "" {
				ev := ts.last
				ev.Text = text
				out = append(out, ev)
			}
		}
	} else {
		var toFlush []streamDeltaKey
		for tier := 0; tier < numTombstoneTiers; tier++ {
			q := &r.tombstoneTiers[tier]
			for i := q.head; i < len(q.keys); i++ {
				if q.keys[i].evType == StreamEventToolChunk {
					toFlush = append(toFlush, q.keys[i])
				}
			}
		}
		for _, tk := range toFlush {
			if ts, ok := r.takeTombstone(tk); ok && ts.hold == holdNone && len(ts.carry) > 0 {
				if text := scrubChunk(ts.carry, ts.bufAtLineStart); text != "" {
					ev := ts.last
					ev.Text = text
					out = append(out, ev)
				}
			}
		}
	}

	var keys []streamDeltaKey
	for _, k := range r.order {
		if k.evType == StreamEventToolChunk && (callID == "" || k.callID == callID) {
			if _, ok := r.pending[k]; ok {
				keys = append(keys, k)
			}
		}
	}
	if len(keys) == 0 {
		return out
	}
	if len(keys) > 1 {
		r.sortKeysByIngest(keys)
	}
	for _, k := range keys {
		st, ok := r.pending[k]
		if !ok {
			continue
		}
		if text := st.flushRemaining(); text != "" {
			ev := st.last
			ev.Text = text
			out = append(out, ev)
		}
		r.removeKey(k)
	}
	return out
}

// evictHoldNoneToCarry evicts a no-hold buffer without over-redacting: it emits ONLY
// the safe prefix bytes the redactor has already decided are safe, and stores the
// undecided trailing carry bytes (<= maxCarryTombstoneBytes, accounted in
// maxAgentHeldBytes) plus bufAtLineStart/lineState as a carry tombstone so the next
// delta on the same stream key re-ingests them verbatim for exact ScrubLogSecrets parity.
func (r *streamSecretRedactor) evictHoldNoneToCarry(k streamDeltaKey, st *streamDeltaBuf) []AgentStreamEvent {
	var out []AgentStreamEvent
	var emitted strings.Builder
	st.maybeFlushOrCap(&emitted, false)

	// If an unbroken single token exceeds maxCarryTombstoneBytes, attempt a boundary-safe
	// fallback cut before falling back to fail-closed redaction.
	if len(st.buf)+st.partialLen > maxCarryTombstoneBytes {
		limit := st.clampLimitForSpans(len(st.buf) - streamCarryWindowBytes)
		if split, failClosedEnd := st.findFallbackCut(limit); split > 0 {
			emitted.WriteString(scrubChunk(st.buf[:split], st.bufAtLineStart))
			st.trimFront(split)
		} else if failClosedEnd > 0 {
			emitted.WriteString("[redacted]")
			st.trimFront(failClosedEnd)
		}
	}

	if emitted.Len() > 0 {
		ev := st.last
		ev.Text = emitted.String()
		out = append(out, ev)
	}

	carryLen := len(st.buf) + st.partialLen
	lastMeta := st.last
	lastMeta.Text = ""

	if carryLen > maxCarryTombstoneBytes {
		// Still exceeds 512B cap after fallback cut -> fail closed with PEM detection.
		rawCarry := make([]byte, 0, carryLen)
		rawCarry = append(rawCarry, st.buf...)
		if st.partialLen > 0 {
			rawCarry = append(rawCarry, st.partial[:st.partialLen]...)
		}
		ev, emit, nextTS := failCloseCarry(rawCarry, st.bufAtLineStart, lastMeta)
		if emit {
			out = append(out, ev)
		}
		if nextTS.hold != holdNone || !nextTS.bufAtLineStart || nextTS.lineState != lineLeadWS {
			out = append(out, r.putTombstone(k, nextTS)...)
		}
		r.removeKey(k)
		return out
	}

	if carryLen > 0 {
		carry := make([]byte, 0, carryLen)
		carry = append(carry, st.buf...)
		if st.partialLen > 0 {
			carry = append(carry, st.partial[:st.partialLen]...)
		}
		out = append(out, r.putTombstone(k, holdTombstone{
			hold:           holdNone,
			bufAtLineStart: st.bufAtLineStart,
			lineState:      st.lineState,
			carry:          carry,
			last:           lastMeta,
		})...)
	} else if !st.bufAtLineStart || st.lineState != lineLeadWS {
		// Empty carry after a mid-line flush: still retain lineStartState so a
		// subsequent delta starting with "password: y" is not treated as line-start YAML.
		out = append(out, r.putTombstone(k, holdTombstone{
			hold:           holdNone,
			bufAtLineStart: st.bufAtLineStart,
			lineState:      st.lineState,
		})...)
	}
	r.removeKey(k)
	return out
}

func (r *streamSecretRedactor) totalHeldBytes() int {
	total := r.tombstoneCarryBytes
	for _, st := range r.pending {
		total += len(st.buf) + st.partialLen
	}
	return total
}

// evictOne enforces maxOpenStreamBuffers (64) and maxAgentHeldBytes (256 KiB):
//  1. Prefer evicting the oldest holdNone buffer into a bounded carry tombstone
//     (emitting only safe prefix bytes and keeping <= 512B carry + line-start state).
//  2. If every candidate has an active hold, flush the oldest fail-closed via
//     flushMidTurn(), drop its byte buffer, and retain a tiny zero-byte holdTombstone
//     so any future delta on that stream continues absorbing/redacting the secret tail.
func (r *streamSecretRedactor) evictOne() []AgentStreamEvent {
	return r.evictOneExcept(streamDeltaKey{}, false)
}

func (r *streamSecretRedactor) evictOneExcept(exclude streamDeltaKey, hasExclude bool) []AgentStreamEvent {
	if len(r.order) == 0 {
		return nil
	}
	// Pass 1: evict oldest holdNone buffer into a bounded carry tombstone.
	for _, k := range r.order {
		if hasExclude && k == exclude {
			continue
		}
		if st, ok := r.pending[k]; ok && st.hold == holdNone {
			return r.evictHoldNoneToCarry(k, st)
		}
	}
	// Pass 2: all candidate open buffers have active holds -> fail-closed flush + zero-byte tombstone.
	var k streamDeltaKey
	found := false
	for _, cand := range r.order {
		if hasExclude && cand == exclude {
			continue
		}
		k = cand
		found = true
		break
	}
	if !found {
		return nil
	}
	st, ok := r.pending[k]
	if !ok {
		r.removeKey(k)
		return nil
	}
	var out []AgentStreamEvent
	text, keepOpen := st.flushMidTurn()
	if text != "" {
		ev := st.last
		ev.Text = text
		out = append(out, ev)
	}
	if keepOpen && st.hold != holdNone {
		out = append(out, r.putTombstone(k, st.toTombstone())...)
	}
	r.removeKey(k)
	return out
}

// Process ingests one event and returns 0 or more redacted events ready for
// sequence assignment, hub history storage, and SSE delivery.
func (r *streamSecretRedactor) Process(ev AgentStreamEvent) []AgentStreamEvent {
	r.ingestSeq++
	if !isDeltaStreamEvent(ev.Type) {
		var out []AgentStreamEvent
		switch ev.Type {
		case StreamEventToolEnd:
			// Flush held text/thought buffers AND this tool call's chunk buffer in order
			// while keeping other concurrent tool_chunk buffers independent.
			out = r.flushForToolEnd(ev.CallID)
		case StreamEventLifecycle:
			if ev.Phase == PhaseRetired {
				// Terminal agent retirement: flush ALL open delta buffers (including open
				// tool_chunk streams) fail-closed BEFORE PhaseRetired so every frame lands
				// in hub history and subscribers in chronological order ahead of retirement.
				out = r.flushAll()
			} else {
				out = r.flushTextAndThoughtMidTurn("")
			}
		case StreamEventToolStart,
			StreamEventSubmission,
			StreamEventAudit:
			// Preserve chronological order of text/thought before tool_start/submission/audit,
			// while leaving independent per-call tool_chunk buffers open.
			out = r.flushTextAndThoughtMidTurn("")
		default:
			// Terminal / turn boundary events (run_end, run_start, compact, error, blocked, gap, etc.)
			// flush all open delta buffers cleanly before emitting the boundary event.
			out = r.flushAll()
		}
		out = append(out, RedactAgentStreamEvent(ev))
		return out
	}

	ev = scrubEventMetadata(ev)

	var out []AgentStreamEvent
	if ev.Type == StreamEventTextDelta || ev.Type == StreamEventThoughtDelta {
		// Switching between text_delta and thought_delta flushes the other text/thought buffer
		// first to preserve chronological rendering order, without disturbing tool_chunk buffers.
		out = r.flushTextAndThoughtMidTurn(ev.Type)
	}

	var emitted strings.Builder
	if len(ev.Text) > streamFlushBatchBytes {
		emitted.Grow(len(ev.Text))
	}

	key := streamDeltaKey{evType: ev.Type, callID: ev.CallID}
	st := r.lastBuf
	if st == nil || r.lastKey != key {
		var ok bool
		st, ok = r.pending[key]
		if !ok {
			for len(r.pending) >= maxOpenStreamBuffers && len(r.order) > 0 {
				out = append(out, r.evictOne()...)
			}
			st = newStreamDeltaBuf()
			if ts, hasTS := r.takeTombstone(key); hasTS {
				if ts.hold != holdNone {
					st.applyTombstone(ts)
				} else {
					st.bufAtLineStart = ts.bufAtLineStart
					if len(ts.carry) > 0 {
						if ts.bufAtLineStart {
							st.lineState = lineLeadWS
						} else {
							st.lineState = lineMid
						}
						st.ingest(string(ts.carry), &emitted)
					} else {
						st.lineState = ts.lineState
					}
				}
			} else if r.multiLineHoldOverflowed {
				// Fail closed when multi-line or PEM active-hold tombstones overflowed > 4096:
				// absorb/redact until -----END ... PRIVATE KEY----- or stream/turn end.
				st.hold = holdInPEM
				st.holdSrc = holdSrcPEM
				st.holdForceRedact = true
			} else if r.tombstoneOverflowed {
				// Fail closed when tombstones overflowed > 4096 evictions:
				// absorb/redact up to EOL (or full PEM block / Authorization: Bearer\n<token>)
				// on any unknown stream.
				st.hold = holdInVal
				st.holdSrc = holdSrcLineEOL
				st.holdForceRedact = true
			}
			r.pending[key] = st
			r.order = append(r.order, key)
		}
		r.lastKey = key
		r.lastBuf = st
	}
	st.last = ev
	st.lastIngestSeq = r.ingestSeq

	st.ingest(ev.Text, &emitted)
	st.maybeFlushOrCap(&emitted, false)

	if emitted.Len() > 0 {
		emitEv := ev
		emitEv.Text = emitted.String()
		out = append(out, emitEv)
	}
	if len(r.pending) > 1 || r.tombstoneCarryBytes > 0 {
		for r.totalHeldBytes() > maxAgentHeldBytes {
			if len(r.pending) > 1 {
				out = append(out, r.evictOneExcept(key, true)...)
				continue
			}
			if r.tombstoneCarryBytes > 0 {
				out = append(out, r.failCloseOldestCarryTombstone()...)
				continue
			}
			break
		}
	}
	return out
}

// Flush emits any remaining buffered delta text after scrubbing (e.g. on channel teardown).
func (r *streamSecretRedactor) Flush() []AgentStreamEvent {
	return r.flushAll()
}
