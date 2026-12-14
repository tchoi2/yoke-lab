package api

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tchoi2/yoke/internal/orchestrator"
)

const (
	streamCarryWindowBytes = 128
	streamMaxBufferedBytes = 16 * 1024
)

type streamDeltaKey struct {
	evType orchestrator.AgentStreamEventType
	callID string
}

type streamDeltaBuf struct {
	buf  string
	last orchestrator.AgentStreamEvent
}

// streamSecretRedactor redacts secrets (tokens, API keys, PEM blocks, env vars,
// hold IDs, host bundle paths) even when split across consecutive streaming deltas
// (text_delta, thought_delta, tool_chunk). It holds back a raw carry-over window
// so partial secret prefixes are never emitted unredacted or prematurely split,
// then flushes and scrubs on stream boundaries (run_end, tool_start/end, error,
// lifecycle, or stream switch).
type streamSecretRedactor struct {
	order   []streamDeltaKey
	pending map[streamDeltaKey]*streamDeltaBuf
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

func hasUnclosedPEMBlock(s string) bool {
	up := strings.ToUpper(s)
	lastBegin := strings.LastIndex(up, "-----BEGIN ")
	if lastBegin < 0 {
		return false
	}
	lastEnd := strings.LastIndex(up, "-----END ")
	if lastEnd < lastBegin {
		return true
	}
	// Check if the closing "-----" after "-----END " is present.
	tail := up[lastEnd+len("-----END "):]
	return !strings.Contains(tail, "-----")
}

// findSafeFlushSplit returns the largest byte offset <= len(s)-streamCarryWindowBytes
// that ends on whitespace (not immediately after "Bearer") so splitting there cannot
// bisect any token, env assignment, hold_id, host path, or PEM block.
func findSafeFlushSplit(s string) int {
	if len(s) <= streamCarryWindowBytes {
		return 0
	}
	if hasUnclosedPEMBlock(s) && len(s) < streamMaxBufferedBytes {
		return 0
	}
	limit := len(s) - streamCarryWindowBytes
	// Walk back from limit to find a rune-aligned whitespace boundary.
	for i := limit; i > 0; {
		r, size := utf8.DecodeLastRuneInString(s[:i])
		if unicode.IsSpace(r) {
			// Never split right after "Bearer " so "Bearer <token>" stays joined across the boundary.
			prefixTrim := strings.TrimRightFunc(s[:i], unicode.IsSpace)
			if len(prefixTrim) >= 6 && strings.EqualFold(prefixTrim[len(prefixTrim)-6:], "bearer") {
				i -= size
				continue
			}
			// Never split inside an unclosed PEM block in the prefix.
			if hasUnclosedPEMBlock(s[:i]) {
				i -= size
				continue
			}
			return i
		}
		i -= size
	}
	// Safety cap against unbounded buffering if a single unbroken non-whitespace blob exceeds 16 KiB.
	if len(s) >= streamMaxBufferedBytes {
		cut := len(s) - streamCarryWindowBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return cut
	}
	return 0
}

func (r *streamSecretRedactor) flushAll() []orchestrator.AgentStreamEvent {
	if len(r.order) == 0 {
		return nil
	}
	var out []orchestrator.AgentStreamEvent
	for _, k := range r.order {
		st, ok := r.pending[k]
		if !ok || st.buf == "" {
			continue
		}
		ev := st.last
		ev.Text = ScrubLogSecrets(st.buf)
		out = append(out, ev)
	}
	r.order = r.order[:0]
	clear(r.pending)
	return out
}

func (r *streamSecretRedactor) flushExcept(keep streamDeltaKey) []orchestrator.AgentStreamEvent {
	if len(r.order) == 0 {
		return nil
	}
	var out []orchestrator.AgentStreamEvent
	var nextOrder []streamDeltaKey
	for _, k := range r.order {
		if k == keep {
			nextOrder = append(nextOrder, k)
			continue
		}
		if st, ok := r.pending[k]; ok && st.buf != "" {
			ev := st.last
			ev.Text = ScrubLogSecrets(st.buf)
			out = append(out, ev)
		}
		delete(r.pending, k)
	}
	r.order = nextOrder
	return out
}

// Process ingests one event from the agent hub and returns 0 or more redacted events
// safe to emit on the SSE wire.
func (r *streamSecretRedactor) Process(ev orchestrator.AgentStreamEvent) []orchestrator.AgentStreamEvent {
	if !isDeltaStreamEvent(ev.Type) {
		var out []orchestrator.AgentStreamEvent
		if ev.Type == orchestrator.StreamEventGap {
			// Clear partial carry-over on gap so fragments are never stitched across missed events.
			out = append(out, r.flushAll()...)
		} else {
			out = append(out, r.flushAll()...)
		}
		out = append(out, redactAgentStreamEvent(ev))
		return out
	}

	key := streamDeltaKey{evType: ev.Type, callID: ev.CallID}
	out := r.flushExcept(key)

	st, ok := r.pending[key]
	if !ok {
		st = &streamDeltaBuf{}
		r.pending[key] = st
		r.order = append(r.order, key)
	}
	st.buf += ev.Text
	st.last = ev

	if split := findSafeFlushSplit(st.buf); split > 0 {
		emitEv := ev
		emitEv.Text = ScrubLogSecrets(st.buf[:split])
		st.buf = st.buf[split:]
		out = append(out, emitEv)
	}
	return out
}

// Flush emits any remaining buffered delta text after scrubbing (e.g. before stream close).
func (r *streamSecretRedactor) Flush() []orchestrator.AgentStreamEvent {
	return r.flushAll()
}
