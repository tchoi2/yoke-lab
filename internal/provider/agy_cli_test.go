package provider

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/store"
)

func TestAgyCLIProviderStreamingAndToolCalls(t *testing.T) {
	hostHome := t.TempDir()
	cliDir := filepath.Join(hostHome, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(cliDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cliDir, "antigravity-oauth-token"), []byte("oauth-tok-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	stubBin := filepath.Join(t.TempDir(), "fake-agy.sh")
	stubScript := `#!/bin/sh
set -eu
# Verify host API keys were stripped and isolated HOME received seeded OAuth token
if [ -n "${GEMINI_API_KEY:-}" ] || [ -n "${OPENAI_API_KEY:-}" ]; then
  echo "leaked API key into agy env" >&2
  exit 1
fi
if [ ! -f "$HOME/.gemini/antigravity-cli/antigravity-oauth-token" ]; then
  echo "missing seeded oauth token" >&2
  exit 1
fi

HAS_SCHEMA=0
for arg in "$@"; do
  if [ "$arg" = "--json-schema" ]; then
    HAS_SCHEMA=1
  fi
done

cat >/dev/null
if [ "$HAS_SCHEMA" = "1" ]; then
  # Simulate token refresh + structured tool call response
  printf 'oauth-tok-refreshed\n' > "$HOME/.gemini/antigravity-cli/antigravity-oauth-token"
  cat <<'JSON'
{"event":"init","conversation_id":"conv-1","init":{"model":"gemini-4-neon-high"}}
{"event":"result","result":{"conversation_id":"conv-1","status":"SUCCESS","response":"{\"text\":\"Checking file\",\"tool_calls\":[{\"name\":\"read\",\"arguments_json\":\"{\\\"path\\\":\\\"MEMORY.md\\\"}\"}]}","structured_output":{"text":"Checking file","tool_calls":[{"name":"read","arguments_json":"{\"path\":\"MEMORY.md\"}"}]},"usage":{"input_tokens":120,"output_tokens":35,"thinking_tokens":10,"cache_read_tokens":40,"total_tokens":165}}}
JSON
else
  cat <<'JSON'
{"event":"init","conversation_id":"conv-2","init":{"model":"gemini-4-neon-high"}}
{"event":"step_update","step_update":{"conversation_id":"conv-2","step_index":1,"state":"ACTIVE","step_type":"agent_response","text_delta":"Hello "}}
{"event":"step_update","step_update":{"conversation_id":"conv-2","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"from AGY!"}}
{"event":"result","result":{"conversation_id":"conv-2","status":"SUCCESS","response":"Hello from AGY!","usage":{"input_tokens":100,"output_tokens":20,"thinking_tokens":5,"cache_read_tokens":0,"total_tokens":125}}}
JSON
fi
`
	if err := os.WriteFile(stubBin, []byte(stubScript), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GEMINI_API_KEY", "AIza-should-not-leak")
	t.Setenv("OPENAI_API_KEY", "sk-should-not-leak")

	p := &AgyCLIProvider{
		BinaryFn:      func() string { return stubBin },
		HostHomeDirFn: func() string { return hostHome },
		EnabledFn:     func() bool { return true },
	}

	kind, reason := p.ClassifyModelPricing(context.Background(), "agy/gemini-4-neon")
	if kind != PricingCapacityBilled || reason != "agy_subscription_quota" {
		t.Fatalf("pricing = (%s, %s), want capacity_billed", kind, reason)
	}

	// 1. Plain streaming mode
	var deltas []string
	res1, err := p.GenerateStream(context.Background(), GenerateRequest{
		Model:        "agy/gemini-4-neon",
		Effort:       "high",
		SystemPrompt: "Be concise.",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "Hi"}}},
		},
	}, StreamCallbacks{
		OnTextDelta: func(d string) { deltas = append(deltas, d) },
	})
	if err != nil {
		t.Fatalf("plain GenerateStream: %v", err)
	}
	if res1.CostUSD != 0 || res1.PricingKind != PricingCapacityBilled {
		t.Fatalf("unexpected cost/pricing: %+v", res1)
	}
	if strings.Join(deltas, "") != "Hello from AGY!" || len(res1.Parts) != 1 || res1.Parts[0].Text != "Hello from AGY!" {
		t.Fatalf("unexpected text output: deltas=%v parts=%+v", deltas, res1.Parts)
	}

	// 2. Structured tool-calling mode + OAuth refresh sync-back
	res2, err := p.GenerateStream(context.Background(), GenerateRequest{
		Model:  "agy/claude-sonnet-5-5",
		Effort: "medium",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "Read MEMORY.md"}}},
		},
		Tools: []ToolSpec{
			{Name: "read", Description: "Read a file", Parameters: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)},
		},
	}, StreamCallbacks{})
	if err != nil {
		t.Fatalf("tool GenerateStream: %v", err)
	}
	if len(res2.Parts) != 2 || res2.Parts[0].Text != "Checking file" || res2.Parts[1].FunctionCall == nil {
		t.Fatalf("unexpected tool parts: %+v", res2.Parts)
	}
	if res2.Parts[1].FunctionCall.Name != "read" || string(res2.Parts[1].FunctionCall.Args) != `{"path":"MEMORY.md"}` {
		t.Fatalf("unexpected function call: %+v", res2.Parts[1].FunctionCall)
	}
	if res2.InputTokens != 120 || res2.CachedTokens != 40 || res2.OutputTokens != 45 {
		t.Fatalf("unexpected usage: %+v", res2)
	}

	refreshed, err := os.ReadFile(filepath.Join(cliDir, "antigravity-oauth-token"))
	if err != nil || string(refreshed) != "oauth-tok-refreshed\n" {
		t.Fatalf("expected refreshed oauth token synced back, got %q (%v)", string(refreshed), err)
	}
}

func TestRouterExposesAgyModelsOnlyWhenEnabled(t *testing.T) {
	t.Setenv("YOKE_CONFIG", filepath.Join(t.TempDir(), "nonexistent-config.toml"))
	t.Setenv("YOKE_AGY_USE_HOST_OAUTH", "")
	cfgOff := config.Default()
	cfgOff.AgyUseHostOAuth = false
	rOff := NewRouter(cfgOff)
	for _, m := range rOff.CatalogModels() {
		if m.Provider == "agy" {
			t.Fatalf("expected no agy models when AgyUseHostOAuth=false, found %s", m.ID)
		}
	}

	cfgOn := config.Default()
	cfgOn.AgyUseHostOAuth = true
	rOn := NewRouter(cfgOn)
	found := 0
	for _, m := range rOn.CatalogModels() {
		if m.Provider == "agy" {
			found++
		}
	}
	if found != len(AgyBuiltinModels) {
		t.Fatalf("expected %d agy models when AgyUseHostOAuth=true, got %d", len(AgyBuiltinModels), found)
	}
}
