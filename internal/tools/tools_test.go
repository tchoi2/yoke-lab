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

func TestRunBashStripsTawlAPIEnvAndMarksAgentProcess(t *testing.T) {
	t.Setenv("TAWL_SOCKET", "/tmp/secret-api.sock")
	t.Setenv("TAWL_TOKEN", "secret-token")
	t.Setenv("TAWL_AUTH_TOKEN", "secret-auth-token")
	t.Setenv("TAWL_CONFIG", "/tmp/secret-config.json")
	t.Setenv("TAWL_HOME", "/tmp/secret-home")
	t.Setenv("TAWL_DATA_DIR", "/tmp/secret-data")
	t.Setenv("TAWL_SERVER", "http://127.0.0.1:7070")

	reg := NewRegistry("ses_env_test", t.TempDir(), nil)
	res := reg.Execute(context.Background(), "c_env", "bash", json.RawMessage(`{"command":"printf 'SOCK=%s|TOK=%s|AUTH=%s|CFG=%s|HOME=%s|DATA=%s|SRV=%s|PROC=%s|ATOK=%s|AID=%s|SID=%s' \"$TAWL_SOCKET\" \"$TAWL_TOKEN\" \"$TAWL_AUTH_TOKEN\" \"$TAWL_CONFIG\" \"$TAWL_HOME\" \"$TAWL_DATA_DIR\" \"$TAWL_SERVER\" \"$TAWL_AGENT_PROCESS\" \"$TAWL_AGENT_TOKEN\" \"$TAWL_AGENT_ID\" \"$TAWL_SESSION_ID\""}`))
	if res.IsError {
		t.Fatalf("bash env check failed: %+v", res)
	}
	out := res.OutputText
	if !strings.Contains(out, "SOCK=|TOK=|AUTH=|CFG=|HOME=|DATA=|SRV=|PROC=1|") {
		t.Fatalf("expected all daemon API env vars stripped and TAWL_AGENT_PROCESS=1, got %q", out)
	}
	if strings.Contains(out, "ATOK=|") {
		t.Fatalf("expected non-empty TAWL_AGENT_TOKEN, got %q", out)
	}
	if !strings.Contains(out, "|AID=ses_env_test|SID=ses_env_test") {
		t.Fatalf("expected TAWL_AGENT_ID and TAWL_SESSION_ID set to session ID, got %q", out)
	}
}
