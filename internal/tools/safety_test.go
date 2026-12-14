package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/store"
)

type stubSessionController struct {
	hint string
	fp   string
}

func (s *stubSessionController) CreateWorkerSession(ctx context.Context, parentID, title, cwd, prompt, template, model, effort string, worktree bool) (store.SessionMeta, error) {
	return store.SessionMeta{}, nil
}
func (s *stubSessionController) AvailableModelsHint() string    { return s.hint }
func (s *stubSessionController) ProviderKeyFingerprint() string { return s.fp }
func (s *stubSessionController) SendToSession(ctx context.Context, callerSessionID, sessionID, message string, mode store.DeliveryMode) error {
	return nil
}
func (s *stubSessionController) ListSessionsSummary(ctx context.Context, callerSessionID string, includeArchived bool) (string, error) {
	return "", nil
}
func (s *stubSessionController) InspectSessionSummary(ctx context.Context, callerSessionID, sessionID string, tailMessages int) (string, error) {
	return "", nil
}
func (s *stubSessionController) CancelSessionRun(ctx context.Context, callerSessionID, sessionID string) error {
	return nil
}
func (s *stubSessionController) ArchiveTargetSession(ctx context.Context, callerSessionID, sessionID string) error {
	return nil
}

func TestReadOnlyObserverKeepsBashWhileFlushOnlyDisablesBash(t *testing.T) {
	roReg := NewRegistry("ses_ro", t.TempDir(), nil)
	roReg.ReadOnly = true
	roReg.Sessions = &stubSessionController{hint: "gemini-4-neon"}

	sawBash := false
	for _, spec := range roReg.Specs() {
		switch spec.Name {
		case "write", "edit", "spawn_agent", "session_create", "session_stop", "session_archive":
			t.Fatalf("mutating/orchestration tool %q must not be exposed when ReadOnly=true", spec.Name)
		case "bash":
			sawBash = true
		}
	}
	if !sawBash {
		t.Fatalf("expected bash to remain available in ReadOnly observer mode for UNIX inspection (rg, git status, date -Is)")
	}
	roOut := roReg.Execute(context.Background(), "call_ro", "bash", json.RawMessage(`{"command":"echo inspect_ok"}`))
	if roOut.IsError || !strings.Contains(roOut.OutputText, "inspect_ok") {
		t.Fatalf("expected ReadOnly bash inspection to succeed, got %+v", roOut)
	}

	flushReg := NewRegistry("ses_flush", t.TempDir(), nil)
	flushReg.FlushOnly = true
	for _, spec := range flushReg.Specs() {
		if spec.Name == "bash" {
			t.Fatalf("bash must not be exposed when FlushOnly=true")
		}
	}
	flushOut := flushReg.Execute(context.Background(), "call_fl", "bash", json.RawMessage(`{"command":"echo no"}`))
	if !flushOut.IsError || !strings.Contains(flushOut.OutputText, "flush") {
		t.Fatalf("expected FlushOnly bash execution error, got %+v", flushOut)
	}
}

func TestSpecsFreezesAvailableModelsHintForPromptCacheStability(t *testing.T) {
	ctrl := &stubSessionController{hint: "gemini-4-neon, local/qwen3-coder", fp: "gemini=true|openai=false"}
	reg := NewRegistry("ses_cache", t.TempDir(), nil)
	reg.Sessions = ctrl

	first, _ := json.Marshal(reg.Specs())
	// Simulated 15s llama-swap loaded-model swap with unchanged cloud keys -> must stay byte-identical!
	ctrl.hint = "gemini-4-neon, local/qwen3-moe"
	second, _ := json.Marshal(reg.Specs())

	if string(first) != string(second) {
		t.Fatalf("tool specs mutated mid-session when AvailableModelsHint changed:\nfirst:  %s\nsecond: %s", first, second)
	}

	// User configures OPENAI_API_KEY in Web UI Settings -> fingerprint changes -> tool hint updates cleanly!
	ctrl.fp = "gemini=true|openai=true"
	ctrl.hint = "gemini-4-neon, local/qwen3-moe, openai/gpt-6.2-astra"
	third, _ := json.Marshal(reg.Specs())
	if !strings.Contains(string(third), "openai/gpt-6.2-astra") {
		t.Fatalf("expected Specs() to pick up newly configured provider key without daemon restart, got: %s", third)
	}
}
