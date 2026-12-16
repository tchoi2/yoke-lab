package orchestrator

import (
	"strings"
	"testing"
)

func TestSanitizeUntrustedStripsControlCharacters(t *testing.T) {
	in := "ok\x1b[31mred\x1b[0m\r\nline2\x00\x07\ttab\xff end"
	got := sanitizeUntrusted(in, 1024)
	for _, r := range got {
		if r < 0x20 || r == 0x7f {
			t.Fatalf("control character %q survived in %q", r, got)
		}
	}
	if !strings.Contains(got, "ok") || !strings.Contains(got, "line2") || !strings.Contains(got, "end") {
		t.Fatalf("printable text lost: %q", got)
	}
	if long := sanitizeUntrusted(strings.Repeat("a", 5000), 100); len(long) > 103 {
		t.Fatalf("tail not bounded: %d", len(long))
	}
}
