package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBoundedOutputAndReadEditGuards(t *testing.T) {
	tmp := t.TempDir()
	reg := NewRegistry("ses_test", tmp, nil)

	target := filepath.Join(tmp, "main.go")
	_ = os.WriteFile(target, []byte("package main\r\n\r\nfunc hello() string {\r\n\treturn \"old\"\r\n}\r\n"), 0o644)

	// 1. Blind overwrite without prior read MUST fail!
	res := reg.Execute(context.Background(), "c1", "write", json.RawMessage(`{"path":"main.go","content":"clobbered"}`))
	if !res.IsError || !strings.Contains(res.OutputText, "has not been read") {
		t.Fatalf("expected blind-write rejection, got %+v", res)
	}

	// 2. Read file first
	res = reg.Execute(context.Background(), "c2", "read", json.RawMessage(`{"path":"main.go"}`))
	if res.IsError || !strings.Contains(res.OutputText, "func hello()") {
		t.Fatalf("read failed: %+v", res)
	}

	// 3. Edit with accidental line-number prefixes AND preserve CRLF!
	res = reg.Execute(context.Background(), "c3", "edit", json.RawMessage(`{"path":"main.go","old_text":"   3 | func hello() string {\n   4 | \treturn \"old\"","new_text":"func hello() string {\n\treturn \"new\""}`))
	if res.IsError {
		t.Fatalf("edit failed: %+v", res)
	}
	updated, _ := os.ReadFile(target)
	if !strings.Contains(string(updated), "\r\n") || !strings.Contains(string(updated), `"new"`) {
		t.Fatalf("CRLF or replacement failed: %q", string(updated))
	}

	// 4. Bash background child inheriting stdout MUST NOT hang (200ms drain fix)!
	start := time.Now()
	res = reg.Execute(context.Background(), "c4", "bash", json.RawMessage(`{"command":"sleep 15 & echo started_bg","timeout_sec":10}`))
	elapsed := time.Since(start)
	if res.IsError || !strings.Contains(res.OutputText, "started_bg") || elapsed > 2*time.Second {
		t.Fatalf("background bash hung (%v) or failed: %+v", elapsed, res)
	}

	// 5. Bash 32KB / 2048-line boundedOutput cap + spill file!
	res = reg.Execute(context.Background(), "c5", "bash", json.RawMessage(`{"command":"seq 1 5000"}`))
	if !res.IsTruncated || len(res.OutputText) > MaxOutputBytes || res.SpillPath == "" {
		t.Fatalf("expected truncated bounded output with spill file, got len=%d trunc=%v spill=%q", len(res.OutputText), res.IsTruncated, res.SpillPath)
	}
	_ = os.Remove(res.SpillPath)
}
