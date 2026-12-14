package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/store"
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

func TestRunBashStripsCrossHarnessProviderSecrets(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-canary")
	t.Setenv("OPENAI_API_KEY", "sk-openai-canary")
	t.Setenv("GEMINI_API_KEY", "AIza-canary")
	t.Setenv("OPENCODE_SERVER_PASSWORD", "oc-canary-pw")

	reg := NewRegistry("ses_cred_test", t.TempDir(), nil)
	res := reg.Execute(context.Background(), "c_cred", "bash", json.RawMessage(`{"command":"printf 'A=%s|O=%s|G=%s|P=%s' \"$ANTHROPIC_API_KEY\" \"$OPENAI_API_KEY\" \"$GEMINI_API_KEY\" \"$OPENCODE_SERVER_PASSWORD\""}`))
	if res.IsError {
		t.Fatalf("bash cred probe failed: %+v", res)
	}
	if !strings.Contains(res.OutputText, "A=|O=|G=|P=") {
		t.Fatalf("expected provider & harness secrets stripped from Mode A bash, got %q", res.OutputText)
	}
}

type fakeCrossHarnessSessions struct {
	calledCross bool
	lastReq     CrossHarnessWorkerReq
	calledLocal bool
}

func (f *fakeCrossHarnessSessions) CreateWorkerSession(_ context.Context, _, _, _, _, _, _, _ string, _ bool) (store.SessionMeta, error) {
	f.calledLocal = true
	return store.SessionMeta{ID: "local-w1", Cwd: "/tmp"}, nil
}
func (f *fakeCrossHarnessSessions) AvailableModelsHint() string { return "" }
func (f *fakeCrossHarnessSessions) SendToSession(context.Context, string, string, string, store.DeliveryMode) error {
	return nil
}
func (f *fakeCrossHarnessSessions) ListSessionsSummary(context.Context, string, bool) (string, error) {
	return "", nil
}
func (f *fakeCrossHarnessSessions) InspectSessionSummary(context.Context, string, string, int) (string, error) {
	return "", nil
}
func (f *fakeCrossHarnessSessions) CancelSessionRun(context.Context, string, string) error {
	return nil
}
func (f *fakeCrossHarnessSessions) ArchiveTargetSession(context.Context, string, string) error {
	return nil
}
func (f *fakeCrossHarnessSessions) SpawnManagedWorker(_ context.Context, req CrossHarnessWorkerReq) (CrossHarnessWorkerResp, error) {
	f.calledCross = true
	f.lastReq = req
	return CrossHarnessWorkerResp{
		AgentID:        "agt-oc-1",
		Harness:        req.Harness,
		SpecPin:        "spec:scout@0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		FoundingTaskID: "tsk-1",
	}, nil
}

func TestSessionCreateCrossHarnessDelegation(t *testing.T) {
	fake := &fakeCrossHarnessSessions{}
	reg := NewRegistry("ses-parent", t.TempDir(), nil)
	reg.Sessions = fake

	// Verify schema exposes optional harness, spec_ref, budget_usd.
	foundSchema := false
	for _, sp := range reg.Specs() {
		if sp.Name == "session_create" {
			foundSchema = strings.Contains(string(sp.Parameters), `"harness"`) &&
				strings.Contains(string(sp.Parameters), `"spec_ref"`) &&
				strings.Contains(string(sp.Parameters), `"budget_usd"`)
		}
	}
	if !foundSchema {
		t.Fatal("session_create schema missing harness/spec_ref/budget_usd properties")
	}

	// Cross-harness call routes through CrossHarnessController.SpawnManagedWorker.
	res := reg.Execute(context.Background(), "c_cross", "session_create", json.RawMessage(`{"title":"oc worker","prompt":"check code","harness":"opencode","spec_ref":"scout","budget_usd":1.5}`))
	if res.IsError || !fake.calledCross || fake.calledLocal {
		t.Fatalf("expected cross-harness delegation, res=%+v cross=%v local=%v", res, fake.calledCross, fake.calledLocal)
	}
	if fake.lastReq.ParentID != "ses-parent" || fake.lastReq.Harness != "opencode" || fake.lastReq.SpecRef != "scout" || fake.lastReq.BudgetUSD != 1.5 {
		t.Fatalf("unexpected CrossHarnessWorkerReq: %+v", fake.lastReq)
	}
	if !strings.Contains(res.OutputText, "agt-oc-1") || !strings.Contains(res.OutputText, "harness=opencode") || !strings.Contains(res.OutputText, "spec:scout@") {
		t.Fatalf("unexpected confirmation text: %q", res.OutputText)
	}
}
