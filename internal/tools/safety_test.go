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
}

func (s *stubSessionController) CreateWorkerSession(ctx context.Context, parentID, title, cwd, prompt, template, model, effort string, worktree bool) (store.SessionMeta, error) {
	return store.SessionMeta{}, nil
}
func (s *stubSessionController) AvailableModelsHint() string { return s.hint }
func (s *stubSessionController) SendToSession(ctx context.Context, sessionID, message string, mode store.DeliveryMode) error {
	return nil
}
func (s *stubSessionController) ListSessionsSummary(ctx context.Context, includeArchived bool) (string, error) {
	return "", nil
}
func (s *stubSessionController) InspectSessionSummary(ctx context.Context, sessionID string, tailMessages int) (string, error) {
	return "", nil
}
func (s *stubSessionController) CancelSessionRun(ctx context.Context, sessionID string) error {
	return nil
}
func (s *stubSessionController) ArchiveTargetSession(ctx context.Context, sessionID string) error {
	return nil
}

func TestReadOnlyModeDisablesBashInSpecsAndExecute(t *testing.T) {
	reg := NewRegistry("ses_ro", t.TempDir(), nil)
	reg.ReadOnly = true

	for _, spec := range reg.Specs() {
		if spec.Name == "bash" {
			t.Fatalf("bash tool must not be exposed when ReadOnly=true")
		}
	}

	out := reg.Execute(context.Background(), "call_1", "bash", json.RawMessage(`{"command":"echo hi"}`))
	if !out.IsError || !strings.Contains(out.OutputText, "read-only") {
		t.Fatalf("expected read-only error executing bash, got %+v", out)
	}
}

func TestSpecsFreezesAvailableModelsHintForPromptCacheStability(t *testing.T) {
	ctrl := &stubSessionController{hint: "gemini-4-neon, local/qwen3-coder"}
	reg := NewRegistry("ses_cache", t.TempDir(), nil)
	reg.Sessions = ctrl

	first, _ := json.Marshal(reg.Specs())
	ctrl.hint = "gemini-4-neon, local/qwen3-moe"
	second, _ := json.Marshal(reg.Specs())

	if string(first) != string(second) {
		t.Fatalf("tool specs mutated mid-session when AvailableModelsHint changed:\nfirst:  %s\nsecond: %s", first, second)
	}
}
