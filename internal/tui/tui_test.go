package tui

import (
	"bytes"
	"strings"
	"testing"
)

func TestWrapVisualLinesAndCommitViewport(t *testing.T) {
	lines := WrapVisualLines("abcdefghij\n123", 4)
	if len(lines) != 4 || lines[0] != "abcd" || lines[2] != "ij" || lines[3] != "123" {
		t.Fatalf("unexpected wrapped lines: %+v", lines)
	}

	var buf bytes.Buffer
	vp := NewInlineViewport(&buf)
	vp.AppendDelta("hello ")
	vp.AppendDelta("stream")
	vp.FlushAll()
	if !strings.Contains(buf.String(), "hello stream") {
		t.Fatalf("expected non-tty passthrough output, got %q", buf.String())
	}
}
