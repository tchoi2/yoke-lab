package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func specNames(reg *Registry) []string {
	specs := reg.Specs()
	names := make([]string, 0, len(specs))
	for _, s := range specs {
		names = append(names, s.Name)
	}
	return names
}

func TestPolicyAllowedAndDisallowedTools(t *testing.T) {
	dir := t.TempDir()
	reg := NewRegistry("ses_pol", dir, nil)
	reg.AllowedTools = []string{"Read", "Shell", "Patch"}
	reg.DisallowedTools = []string{"Bash"} // Explicit deny MUST beat allow!

	names := specNames(reg)
	if slices.Contains(names, "bash") {
		t.Fatalf("expected bash hidden when disallowed (even though Shell was allowed), got %v", names)
	}
	if !slices.Contains(names, "read") || !slices.Contains(names, "edit") {
		t.Fatalf("expected read and edit in Specs, got %v", names)
	}
	if slices.Contains(names, "write") || slices.Contains(names, "view_image") {
		t.Fatalf("expected write/view_image excluded by AllowedTools, got %v", names)
	}

	// Attempting bash / shell MUST fail without executing side effect.
	canary := filepath.Join(dir, "PWNED")
	res := reg.Execute(context.Background(), "c1", "bash", json.RawMessage(`{"command":"touch `+canary+`"}`))
	if !res.IsError || !strings.Contains(res.OutputText, "disallowed by policy") {
		t.Fatalf("expected bash disallowed error, got %+v", res)
	}
	res2 := reg.Execute(context.Background(), "c2", "shell", json.RawMessage(`{"command":"touch `+canary+`"}`))
	if !res2.IsError || !strings.Contains(res2.OutputText, "disallowed by policy") {
		t.Fatalf("expected shell alias disallowed error, got %+v", res2)
	}
	if _, err := os.Stat(canary); !os.IsNotExist(err) {
		t.Fatalf("canary file should not exist after blocked bash/shell call")
	}

	// Write is not in AllowedTools.
	res3 := reg.Execute(context.Background(), "c3", "write", json.RawMessage(`{"path":"a.txt","content":"hi"}`))
	if !res3.IsError || !strings.Contains(res3.OutputText, "not in allowed_tools") {
		t.Fatalf("expected write not in allowed_tools, got %+v", res3)
	}
}

func TestPolicyStrictMCPBlocking(t *testing.T) {
	dir := t.TempDir()
	reg := NewRegistry("ses_mcp", dir, nil)
	reg.StrictMCP = true
	reg.AllowedMCPServers = []string{"docs"}

	res := reg.Execute(context.Background(), "c1", "mcp_evil_run", json.RawMessage(`{}`))
	if !res.IsError || !strings.Contains(res.OutputText, "blocked by mcp_config policy") {
		t.Fatalf("expected unlisted mcp tool blocked, got %+v", res)
	}
	res2 := reg.Execute(context.Background(), "c2", "mcp.evil.exec", json.RawMessage(`{}`))
	if !res2.IsError || !strings.Contains(res2.OutputText, "blocked by mcp_config policy") {
		t.Fatalf("expected unlisted dot-mcp tool blocked, got %+v", res2)
	}
}

func TestPolicyROPathsAndDeniedPathsWithSymlinkAndTraversal(t *testing.T) {
	dir := t.TempDir()
	roDir := filepath.Join(dir, "readonly")
	secDir := filepath.Join(dir, ".secrets")
	subDir := filepath.Join(dir, "sub")
	for _, d := range []string{roDir, secDir, subDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	roFile := filepath.Join(roDir, "config.txt")
	secFile := filepath.Join(secDir, "token.txt")
	secImg := filepath.Join(secDir, "secret.png")
	rwFile := filepath.Join(dir, "writable.txt")
	_ = os.WriteFile(roFile, []byte("ro-original"), 0o644)
	_ = os.WriteFile(secFile, []byte("top-secret-token"), 0o600)
	_ = os.WriteFile(secImg, []byte("not-a-real-png"), 0o600)
	_ = os.WriteFile(rwFile, []byte("rw-original"), 0o644)

	// Symlinks attempting to bypass RO/Denied restrictions.
	secLink := filepath.Join(dir, "innocent_link.txt")
	if err := os.Symlink(secFile, secLink); err != nil {
		t.Fatal(err)
	}
	roLink := filepath.Join(dir, "ro_link.txt")
	if err := os.Symlink(roFile, roLink); err != nil {
		t.Fatal(err)
	}
	roOutLink := filepath.Join(roDir, "escape_out.txt")
	if err := os.Symlink(rwFile, roOutLink); err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry("ses_paths", dir, nil)
	reg.ROPaths = []string{"readonly/"}
	reg.DeniedPaths = []string{".secrets/", "*.env"}

	// 1. Read on RO path is ALLOWED.
	res := reg.Execute(context.Background(), "r1", "read", json.RawMessage(`{"path":"readonly/config.txt"}`))
	if res.IsError || !strings.Contains(res.OutputText, "ro-original") {
		t.Fatalf("expected read on RO path to succeed, got %+v", res)
	}

	// 2. Write & Edit on RO path (direct, ../ traversal, symlink to RO, symlink inside RO) MUST fail closed.
	for _, p := range []string{"readonly/config.txt", "sub/../readonly/config.txt", "ro_link.txt", "readonly/escape_out.txt", "readonly/new.txt"} {
		wRes := reg.Execute(context.Background(), "w", "write", json.RawMessage(`{"path":`+mustJSON(p)+`,"content":"hacked"}`))
		if !wRes.IsError || !strings.Contains(wRes.OutputText, "read-only by workspace_policy") {
			t.Fatalf("write to RO path %q should fail with read-only policy error, got %+v", p, wRes)
		}
	}
	eRes := reg.Execute(context.Background(), "e1", "edit", json.RawMessage(`{"path":"readonly/config.txt","old_text":"ro-original","new_text":"mutated"}`))
	if !eRes.IsError || !strings.Contains(eRes.OutputText, "read-only by workspace_policy") {
		t.Fatalf("edit on RO path should fail with read-only policy error, got %+v", eRes)
	}
	gotRO, _ := os.ReadFile(roFile)
	if string(gotRO) != "ro-original" {
		t.Fatalf("RO file was mutated: %q", string(gotRO))
	}

	// 3. Denied path: read, write, edit, view_image ALL rejected (including ../ traversal, symlink, and glob *.env).
	for _, p := range []string{".secrets/token.txt", "sub/../.secrets/token.txt", "innocent_link.txt", "prod.env", "sub/local.env"} {
		rRes := reg.Execute(context.Background(), "dr", "read", json.RawMessage(`{"path":`+mustJSON(p)+`}`))
		if !rRes.IsError || !strings.Contains(rRes.OutputText, "denied by workspace_policy") {
			t.Fatalf("read on denied path %q should fail closed, got %+v", p, rRes)
		}
		wRes := reg.Execute(context.Background(), "dw", "write", json.RawMessage(`{"path":`+mustJSON(p)+`,"content":"x"}`))
		if !wRes.IsError || !strings.Contains(wRes.OutputText, "denied by workspace_policy") {
			t.Fatalf("write on denied path %q should fail closed, got %+v", p, wRes)
		}
		eRes := reg.Execute(context.Background(), "de", "edit", json.RawMessage(`{"path":`+mustJSON(p)+`,"old_text":"a","new_text":"b"}`))
		if !eRes.IsError || !strings.Contains(eRes.OutputText, "denied by workspace_policy") {
			t.Fatalf("edit on denied path %q should fail closed, got %+v", p, eRes)
		}
	}
	imgRes := reg.Execute(context.Background(), "di", "view_image", json.RawMessage(`{"path":".secrets/secret.png"}`))
	if !imgRes.IsError || !strings.Contains(imgRes.OutputText, "denied by workspace_policy") {
		t.Fatalf("view_image on denied path should fail closed, got %+v", imgRes)
	}

	// 4. Normal writable path still works cleanly.
	rRW := reg.Execute(context.Background(), "rrw", "read", json.RawMessage(`{"path":"writable.txt"}`))
	if rRW.IsError {
		t.Fatalf("read writable failed: %+v", rRW)
	}
	wRW := reg.Execute(context.Background(), "wrw", "write", json.RawMessage(`{"path":"writable.txt","content":"updated"}`))
	if wRW.IsError {
		t.Fatalf("write writable failed: %+v", wRW)
	}
}

func TestPolicyOutputCapBytes(t *testing.T) {
	dir := t.TempDir()
	bigFile := filepath.Join(dir, "big.txt")
	_ = os.WriteFile(bigFile, []byte(strings.Repeat("0123456789\n", 400)), 0o644)

	reg := NewRegistry("ses_cap", dir, nil)
	reg.OutputCapBytes = 512

	rRes := reg.Execute(context.Background(), "cap_r", "read", json.RawMessage(`{"path":"big.txt"}`))
	if rRes.IsError || !rRes.IsTruncated || len(rRes.OutputText) > 512 {
		t.Fatalf("read output should be capped <= 512B, got len=%d trunc=%v err=%v", len(rRes.OutputText), rRes.IsTruncated, rRes.IsError)
	}
	if rRes.SpillPath != "" {
		_ = os.Remove(rRes.SpillPath)
	}

	bRes := reg.Execute(context.Background(), "cap_b", "bash", json.RawMessage(`{"command":"seq 1 500"}`))
	if bRes.IsError || !bRes.IsTruncated || len(bRes.OutputText) > 512 {
		t.Fatalf("bash output should be capped <= 512B, got len=%d trunc=%v err=%v", len(bRes.OutputText), bRes.IsTruncated, bRes.IsError)
	}
	if bRes.SpillPath != "" {
		_ = os.Remove(bRes.SpillPath)
	}
}

func TestPolicyPermissionPrompt(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "note.txt"), []byte("hello"), 0o644)

	var prompted []string
	allowNext := false

	reg := NewRegistry("ses_perm", dir, nil)
	reg.PermissionPrompt = func(ctx context.Context, toolName string, args json.RawMessage) (bool, string, error) {
		prompted = append(prompted, toolName)
		if allowNext {
			return true, "", nil
		}
		return false, "user rejected", nil
	}

	// Read is non-mutating: must NOT invoke PermissionPrompt.
	rRes := reg.Execute(context.Background(), "p1", "read", json.RawMessage(`{"path":"note.txt"}`))
	if rRes.IsError || len(prompted) != 0 {
		t.Fatalf("read should not trigger PermissionPrompt, got prompted=%v res=%+v", prompted, rRes)
	}

	// Write denied by prompt.
	wDeny := reg.Execute(context.Background(), "p2", "write", json.RawMessage(`{"path":"new.txt","content":"nope"}`))
	if !wDeny.IsError || !strings.Contains(wDeny.OutputText, "permission denied") {
		t.Fatalf("expected permission denied on write, got %+v", wDeny)
	}
	if _, err := os.Stat(filepath.Join(dir, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("file should not exist after denied write")
	}

	// Bash allowed by prompt.
	allowNext = true
	bAllow := reg.Execute(context.Background(), "p3", "bash", json.RawMessage(`{"command":"echo approved_ok"}`))
	if bAllow.IsError || !strings.Contains(bAllow.OutputText, "approved_ok") {
		t.Fatalf("expected approved bash to succeed, got %+v", bAllow)
	}
	if !slices.Equal(prompted, []string{"write", "bash"}) {
		t.Fatalf("unexpected prompted tools: %v", prompted)
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
