package main

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// sanitizeForTerminal escapes untrusted C0 (0x00..0x1F except \n and \t), DEL (0x7F),
// C1 (U+0080..U+009F, including 8-bit CSI/OSC), and invalid UTF-8 bytes into visible
// escape sequences (\r, \x1b, \x07, \x9b, etc.) so agent- or sandbox-controlled text
// cannot inject ANSI/OSC escape sequences (e.g. hidden diff lines, carriage-return
// overwrite, or OSC 52 clipboard writes) into human-readable CLI output.
// Structured --json output is intentionally left untouched.
func sanitizeForTerminal(s string) string {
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
		b.WriteRune(r)
		i += size
	}
	return b.String()
}
