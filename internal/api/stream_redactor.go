package api

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/redact"
)

const (
	streamCarryWindowBytes   = 128
	streamCutScanWindowBytes = 512
	streamFlushBatchBytes    = 4 * 1024
	streamMaxBufferedBytes   = 16 * 1024
	streamPEMCapTailBytes    = 32
)

type streamDeltaKey struct {
	evType orchestrator.AgentStreamEventType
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
	holdSrcEnvKey
	holdSrcPEM
)

type protectedSpan struct {
	start int
	end   int
}

type streamDeltaBuf struct {
	buf          []byte
	spans        []protectedSpan
	partial      [utf8.UTFMax]byte
	partialLen   int
	last         orchestrator.AgentStreamEvent
	tokStart     int
	lastWS       int // byte offset right after the most recent safe ASCII whitespace in buf (0 = none)
	noWSBefore   int // buf[0:noWSBefore] is known to contain no safe ASCII whitespace split
	hold         holdKind
	holdSrc      holdSource
	holdStart    int
	holdRedacted bool
	quoteChar    byte
	quoteEscaped bool
	pemSawEnd    bool
	pemEndPos    int
}

// streamSecretRedactor redacts secrets (tokens, API keys, PEM blocks, env vars,
// CLI secret flags, hold IDs, host bundle paths) even when split across consecutive
// streaming deltas (text_delta, thought_delta, tool_chunk).
//
// It combines:
//  1. A fixed 128-byte carry-over window (streamCarryWindowBytes) covering
//     single-token secrets (sk-..., AKIA..., ghp_..., URL userinfo, etc.).
//  2. Strictly linear O(N) incremental HOLD rules driven by the shared lists in
//     internal/redact for unbounded multi-token constructs (auth keywords,
//     sensitive CLI flags, sensitive KEY = val assignments, open quoted values,
//     and PEM private key blocks), with per-hold-kind value-end delimiters.
//  3. Fail-closed redaction: hitting the 16 KiB cap while a hold is open, or
//     reaching Flush/run_end with an unclosed value/quote/PEM hold, emits
//     "[redacted]" rather than raw held bytes. On the 16 KiB delimiter-free
//     fallback cut, a +-512B window (streamCutScanWindowBytes) protects crossing
//     single-token secrets; a single secret longer than 512 bytes glued inside a
//     delimiter-free run exceeding 16 KiB can still be split at the fallback cut.
type streamSecretRedactor struct {
	order   []streamDeltaKey
	pending map[streamDeltaKey]*streamDeltaBuf
	lastKey streamDeltaKey
	lastBuf *streamDeltaBuf
}

func newStreamSecretRedactor() *streamSecretRedactor {
	return &streamSecretRedactor{
		pending: make(map[streamDeltaKey]*streamDeltaBuf),
	}
}

func isDeltaStreamEvent(t orchestrator.AgentStreamEventType) bool {
	return t == orchestrator.StreamEventTextDelta ||
		t == orchestrator.StreamEventThoughtDelta ||
		t == orchestrator.StreamEventToolChunk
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

func containsFoldASCIIBytes(haystack []byte, needle string) bool {
	n := len(needle)
	if n == 0 || len(haystack) < n {
		return false
	}
	limit := len(haystack) - n
	for i := 0; i <= limit; i++ {
		if equalFoldASCIIBytes(haystack[i:i+n], needle) {
			return true
		}
	}
	return false
}

func containsSensitiveEnvKeyBytes(ident []byte) bool {
	if len(ident) == 0 {
		return false
	}
	for _, sub := range redact.SensitiveEnvKeySubstrings {
		if containsFoldASCIIBytes(ident, sub) {
			return true
		}
	}
	return false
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
// (either whitespace or '=' / ':') and returns any hold rule opened by that token.
func matchHoldTrigger(buf []byte, tokStart, tokEnd int, isSep bool) (holdKind, holdSource, int) {
	if tokEnd <= tokStart {
		return holdNone, holdSrcNone, 0
	}
	tok := buf[tokStart:tokEnd]

	if !isSep {
		// 1. Open PEM block: "-----BEGIN "
		if hasSuffixFoldBytes(tok, "-----BEGIN") {
			return holdInPEM, holdSrcPEM, tokEnd - len("-----BEGIN")
		}
	}

	// 2. Sensitive CLI flag (--<flag>, -u, --user) followed by whitespace or '='.
	flagOff := tokStart
	for flagOff < tokEnd && isLeadingFlagPunct(buf[flagOff]) {
		flagOff++
	}
	if flagOff < tokEnd {
		clean := buf[flagOff:tokEnd]
		if src := classifySensitiveCLIFlagBytes(clean); src != holdSrcNone {
			return holdAwaitVal, src, flagOff
		}
		if idx := bytes.LastIndex(clean, doubleDashBytes); idx > 0 {
			if src := classifySensitiveCLIFlagBytes(clean[idx:]); src != holdSrcNone {
				return holdAwaitVal, src, flagOff + idx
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
					return holdAwaitVal, holdSrcAuth, tokEnd - len(kw)
				}
			} else if equalFoldASCIIBytes(clean, kw) {
				return holdAwaitVal, holdSrcAuth, flagOff
			}
		}
	}

	// 4. Sensitive environment variable / key name.
	identEnd := tokEnd
	if identEnd > tokStart && (buf[identEnd-1] == '"' || buf[identEnd-1] == '\'') {
		identEnd--
	}
	if identEnd > tokStart && isIdentByte(buf[identEnd-1]) {
		identStart := identEnd
		for identStart > tokStart && isIdentByte(buf[identStart-1]) {
			identStart--
		}
		if containsSensitiveEnvKeyBytes(buf[identStart:identEnd]) {
			if isSep {
				return holdAwaitVal, holdSrcEnvKey, identStart
			}
			return holdAwaitSep, holdSrcEnvKey, identStart
		}
	}

	return holdNone, holdSrcNone, 0
}

func (st *streamDeltaBuf) trimFront(cut int) {
	if cut <= 0 {
		return
	}
	if cut >= len(st.buf) {
		st.buf = st.buf[:0]
		st.spans = st.spans[:0]
		st.tokStart = 0
		st.lastWS = 0
		st.noWSBefore = 0
		st.holdStart = 0
		st.pemEndPos = 0
		return
	}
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
	st.holdRedacted = false
	st.quoteChar = 0
	st.quoteEscaped = false
	st.pemSawEnd = false
	st.pemEndPos = 0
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
	} else if end-st.holdStart > streamCarryWindowBytes {
		scrubbed := ScrubLogSecrets(string(st.buf[st.holdStart:end]))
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
				out.WriteString(ScrubLogSecrets(string(st.buf[:split])))
				st.trimFront(split)
			}
		}
		return
	}

	// Open hold: never flush inside [st.holdStart:]. Safe prose before holdStart may flush.
	if st.holdStart > streamCarryWindowBytes {
		limit := st.clampLimitForSpans(st.holdStart - streamCarryWindowBytes)
		if split := st.findSafeWindowSplit(limit); split > 0 {
			out.WriteString(ScrubLogSecrets(string(st.buf[:split])))
			st.trimFront(split)
		}
	}

	// Fail-closed 16 KiB cap while a hold is still open.
	if len(st.buf) >= streamMaxBufferedBytes {
		if st.holdStart > 0 {
			out.WriteString(ScrubLogSecrets(string(st.buf[:st.holdStart])))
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
				st.buf = st.buf[:0]
				st.spans = st.spans[:0]
				st.tokStart = 0
				st.lastWS = 0
				st.noWSBefore = 0
				st.holdStart = 0
			}
		}
	}
}

func (st *streamDeltaBuf) feedRune(r rune, raw []byte, out *strings.Builder) {
	for {
		switch st.hold {
		case holdNone:
			if r < utf8.RuneSelf {
				if isASCIIWhitespace(r) {
					pos := len(st.buf)
					if kind, src, hStart := matchHoldTrigger(st.buf, st.tokStart, pos, false); kind != holdNone {
						st.hold = kind
						st.holdSrc = src
						st.holdStart = hStart
						st.holdRedacted = false
						st.pemSawEnd = false
						st.pemEndPos = 0
					}
					st.buf = append(st.buf, raw...)
					st.tokStart = len(st.buf)
					if st.hold == holdNone {
						st.lastWS = len(st.buf)
					}
					return
				}
				if r == '=' || r == ':' {
					pos := len(st.buf)
					if kind, src, hStart := matchHoldTrigger(st.buf, st.tokStart, pos, true); kind != holdNone {
						st.hold = kind
						st.holdSrc = src
						st.holdStart = hStart
						st.holdRedacted = false
					}
					st.buf = append(st.buf, raw...)
					st.tokStart = len(st.buf)
					return
				}
				st.buf = append(st.buf, raw...)
				return
			}
			if unicode.IsSpace(r) {
				pos := len(st.buf)
				if kind, src, hStart := matchHoldTrigger(st.buf, st.tokStart, pos, false); kind != holdNone {
					st.hold = kind
					st.holdSrc = src
					st.holdStart = hStart
					st.holdRedacted = false
					st.pemSawEnd = false
					st.pemEndPos = 0
				}
				st.buf = append(st.buf, raw...)
				st.tokStart = len(st.buf)
				return
			}
			st.buf = append(st.buf, raw...)
			return

		case holdAwaitSep:
			if unicode.IsSpace(r) {
				st.buf = append(st.buf, raw...)
				return
			}
			if r == '=' || r == ':' {
				st.hold = holdAwaitVal
				st.buf = append(st.buf, raw...)
				st.tokStart = len(st.buf)
				return
			}
			// Not followed by '=' or ':' -> release false-positive env key hold and re-process r in holdNone.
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
			continue

		case holdAwaitVal:
			if unicode.IsSpace(r) {
				st.buf = append(st.buf, raw...)
				return
			}
			if st.holdSrc == holdSrcAuth {
				if !isBearerValueRune(r) {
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
					continue
				}
				st.hold = holdInVal
				st.buf = append(st.buf, raw...)
				return
			}
			if r == '\'' || r == '"' {
				st.hold = holdInQuote
				st.quoteChar = byte(r)
				st.quoteEscaped = false
				st.buf = append(st.buf, raw...)
				return
			}
			st.hold = holdInVal
			st.buf = append(st.buf, raw...)
			return

		case holdInVal:
			if isHoldValEnd(st.holdSrc, r) {
				if isASCIIWhitespace(r) {
					st.completeHold(len(st.buf))
					st.buf = append(st.buf, raw...)
					st.tokStart = len(st.buf)
					st.lastWS = len(st.buf)
					return
				}
				// Delimiter (", ', ;, ,, or non-token char) ends the value without being consumed;
				// finalize the hold and re-process r in holdNone.
				st.completeHold(len(st.buf))
				continue
			}
			st.buf = append(st.buf, raw...)
			return

		case holdInQuote:
			st.buf = append(st.buf, raw...)
			if st.quoteEscaped {
				st.quoteEscaped = false
				return
			}
			if r == '\\' {
				st.quoteEscaped = true
				return
			}
			if r == rune(st.quoteChar) {
				st.completeHold(len(st.buf))
			}
			return

		case holdInPEM:
			before := len(st.buf)
			st.buf = append(st.buf, raw...)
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
		if st.hold == holdNone {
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
		// Already emitted "[redacted]" when the 16 KiB cap triggered; discard remaining held tail.
		if st.holdStart > 0 {
			result = ScrubLogSecrets(string(st.buf[:st.holdStart]))
		}
	case st.hold == holdInQuote || st.hold == holdInPEM:
		// Fail-closed on unclosed quoted secret or unclosed PEM block at Flush/run_end.
		var b strings.Builder
		if st.holdStart > 0 {
			b.WriteString(ScrubLogSecrets(string(st.buf[:st.holdStart])))
		}
		b.WriteString("[redacted]")
		result = b.String()
	case st.hold == holdInVal:
		// Fail-closed on an in-progress secret value at Flush/run_end: preserve standard
		// ScrubLogSecrets formatting when it matches, otherwise emit "[redacted]".
		held := string(st.buf[st.holdStart:])
		scrubbed := ScrubLogSecrets(held)
		var b strings.Builder
		if st.holdStart > 0 {
			b.WriteString(ScrubLogSecrets(string(st.buf[:st.holdStart])))
		}
		if scrubbed != held {
			b.WriteString(scrubbed)
		} else {
			b.WriteString("[redacted]")
		}
		result = b.String()
	default:
		// holdNone, or holdAwaitSep / holdAwaitVal with zero value bytes received.
		result = ScrubLogSecrets(string(st.buf))
	}

	st.buf = st.buf[:0]
	st.spans = st.spans[:0]
	st.tokStart = 0
	st.lastWS = 0
	st.noWSBefore = 0
	st.resetHoldState()
	return result
}

func (r *streamSecretRedactor) flushAll() []orchestrator.AgentStreamEvent {
	if len(r.order) == 0 {
		return nil
	}
	var out []orchestrator.AgentStreamEvent
	for _, k := range r.order {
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
	r.order = r.order[:0]
	clear(r.pending)
	r.lastBuf = nil
	return out
}

func (r *streamSecretRedactor) flushExcept(keep streamDeltaKey) []orchestrator.AgentStreamEvent {
	if len(r.order) == 0 || (len(r.order) == 1 && r.order[0] == keep) {
		return nil
	}
	var out []orchestrator.AgentStreamEvent
	var nextOrder []streamDeltaKey
	for _, k := range r.order {
		if k == keep {
			nextOrder = append(nextOrder, k)
			continue
		}
		if st, ok := r.pending[k]; ok {
			if text := st.flushRemaining(); text != "" {
				ev := st.last
				ev.Text = text
				out = append(out, ev)
			}
		}
		delete(r.pending, k)
	}
	r.order = nextOrder
	if r.lastKey != keep {
		r.lastBuf = nil
	}
	return out
}

// Process ingests one event from the agent hub and returns 0 or more redacted events
// safe to emit on the SSE wire.
func (r *streamSecretRedactor) Process(ev orchestrator.AgentStreamEvent) []orchestrator.AgentStreamEvent {
	if !isDeltaStreamEvent(ev.Type) {
		out := r.flushAll()
		out = append(out, redactAgentStreamEvent(ev))
		return out
	}

	key := streamDeltaKey{evType: ev.Type, callID: ev.CallID}
	out := r.flushExcept(key)

	st := r.lastBuf
	if st == nil || r.lastKey != key {
		var ok bool
		st, ok = r.pending[key]
		if !ok {
			st = &streamDeltaBuf{}
			r.pending[key] = st
			r.order = append(r.order, key)
		}
		r.lastKey = key
		r.lastBuf = st
	}
	st.last = ev

	var emitted strings.Builder
	if len(ev.Text) > streamFlushBatchBytes {
		emitted.Grow(len(ev.Text))
	}
	st.ingest(ev.Text, &emitted)
	st.maybeFlushOrCap(&emitted, false)

	if emitted.Len() > 0 {
		emitEv := ev
		emitEv.Text = emitted.String()
		out = append(out, emitEv)
	}
	return out
}

// Flush emits any remaining buffered delta text after scrubbing (e.g. before stream close).
func (r *streamSecretRedactor) Flush() []orchestrator.AgentStreamEvent {
	return r.flushAll()
}
