package adapter

import (
	"fmt"
	"unicode/utf8"
)

const (
	DefaultReportCapBytes = 2048
	MinReportCapBytes     = 2048
	MaxReportCapBytes     = 8192
)

// CapReport enforces a 2-8 KB report cap (default 2048 bytes), preserving 25% head
// and 75% tail with a truncation marker on UTF-8 rune boundaries.
func CapReport(raw string, maxBytes int) (string, bool) {
	limit := maxBytes
	if limit <= 0 {
		limit = DefaultReportCapBytes
	}
	if limit < MinReportCapBytes {
		limit = MinReportCapBytes
	}
	if limit > MaxReportCapBytes {
		limit = MaxReportCapBytes
	}
	if len(raw) <= limit {
		return raw, false
	}

	// Reserve space for the worst-case marker (omitted byte count cannot exceed len(raw)).
	maxMarker := fmt.Sprintf("\n\n[... truncated %d bytes ...]\n\n", len(raw))
	avail := limit - len(maxMarker)
	if avail <= 0 {
		return trimHeadUTF8(raw, limit), true
	}

	headBudget := avail / 4
	tailBudget := avail - headBudget

	head := trimHeadUTF8(raw, headBudget)
	tail := trimTailUTF8(raw, tailBudget)

	omitted := len(raw) - len(head) - len(tail)
	if omitted < 0 {
		omitted = 0
	}
	marker := fmt.Sprintf("\n\n[... truncated %d bytes ...]\n\n", omitted)
	out := head + marker + tail
	if len(out) > limit {
		// Defensive guard (should not happen since len(marker) <= len(maxMarker)).
		return trimHeadUTF8(out, limit), true
	}
	return out, true
}

func trimHeadUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func trimTailUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}
