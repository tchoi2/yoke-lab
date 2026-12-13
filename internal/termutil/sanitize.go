package termutil

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// isBidiOrInvisibleControl reports whether r is a Unicode bidirectional override,
// embedding, isolate, directional mark, line/paragraph separator (U+2028..U+2029),
// zero-width space/joiner (U+200B..U+200D), or BOM (U+FEFF) that can visually reorder
// or obfuscate filenames or terminal text (Trojan Source / RLO / zero-width spoofing).
func isBidiOrInvisibleControl(r rune) bool {
	return (r >= 0x2028 && r <= 0x202e) ||
		(r >= 0x2066 && r <= 0x2069) ||
		(r >= 0x200b && r <= 0x200f) ||
		r == 0x061c ||
		r == 0xfeff
}

// SanitizeForTerminal escapes untrusted C0 (0x00..0x1F except \n and \t), DEL (0x7F),
// C1 (U+0080..U+009F, including 8-bit CSI/OSC), Unicode bidirectional controls and
// invisible format/separator runes (U+2028..U+202E, U+2066..U+2069, U+200B..U+200F,
// U+061C, U+FEFF), and invalid UTF-8 bytes into visible escape sequences (\r, \x1b,
// \x07, \x9b, \u202e, \u2028, \u200b, \ufeff, etc.) so agent- or sandbox-controlled
// text cannot inject ANSI/OSC escape sequences or visually spoof filenames/patches
// in human-readable CLI/TUI output.
// Structured --json output is intentionally left untouched.
func SanitizeForTerminal(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			switch {
			case c == '\n' || c == '\t':
				b.WriteByte(c)
			case c == '\r':
				b.WriteString(`\r`)
			case c < 0x20 || c == 0x7f:
				fmt.Fprintf(&b, `\x%02x`, c)
			default:
				b.WriteByte(c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
			continue
		}
		if r >= 0x80 && r <= 0x9f {
			fmt.Fprintf(&b, `\x%02x`, byte(r))
			i += size
			continue
		}
		if isBidiOrInvisibleControl(r) {
			fmt.Fprintf(&b, `\u%04x`, r)
			i += size
			continue
		}
		b.WriteRune(r)
		i += size
	}
	return b.String()
}
