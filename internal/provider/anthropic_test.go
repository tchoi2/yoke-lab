package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tchoi2/yoke/internal/store"
)

func TestBuildAnthropicPayloadCacheBreakpoints(t *testing.T) {
	req := GenerateRequest{
		Model:        "anthropic/claude-opus-4-6",
		SystemPrompt: "You are a coding agent.",
		Tools: []ToolSpec{
			{Name: "read", Description: "Read file", Parameters: json.RawMessage(`{"type":"object"}`)},
			{Name: "bash", Description: "Run bash", Parameters: json.RawMessage(`{"type":"object"}`)},
		},
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "hello"}}},
			{Role: "model", Parts: []store.MessagePart{
				{Thought: true, Text: "thinking...", ThoughtSignature: "sig_1"},
				{Text: "hi there"},
			}},
			{Role: "user", Parts: []store.MessagePart{{Text: "run tests"}}},
		},
	}

	wireModel, payload := buildAnthropicPayload(req)
	if wireModel != "claude-opus-4-6" {
		t.Fatalf("expected wireModel claude-opus-4-6, got %q", wireModel)
	}

	sysBlocks, ok := payload["system"].([]map[string]any)
	if !ok || len(sysBlocks) != 1 {
		t.Fatalf("expected structured system blocks, got %#v", payload["system"])
	}
	if cc, _ := sysBlocks[0]["cache_control"].(map[string]string); cc["type"] != "ephemeral" {
		t.Fatalf("expected ephemeral cache_control on system block, got %#v", sysBlocks[0]["cache_control"])
	}

	toolsWire, ok := payload["tools"].([]map[string]any)
	if !ok || len(toolsWire) != 2 {
		t.Fatalf("expected 2 tools, got %#v", payload["tools"])
	}
	if _, has := toolsWire[0]["cache_control"]; has {
		t.Fatalf("only last tool should have cache_control")
	}
	if cc, _ := toolsWire[1]["cache_control"].(map[string]string); cc["type"] != "ephemeral" {
		t.Fatalf("expected ephemeral cache_control on last tool, got %#v", toolsWire[1]["cache_control"])
	}

	msgs, ok := payload["messages"].([]map[string]any)
	if !ok || len(msgs) != 3 {
		t.Fatalf("expected 3 messages, got %#v", payload["messages"])
	}
	lastBlocks := msgs[2]["content"].([]map[string]any)
	if cc, _ := lastBlocks[0]["cache_control"].(map[string]string); cc["type"] != "ephemeral" {
		t.Fatalf("expected ephemeral cache_control on tail message block, got %#v", lastBlocks[0]["cache_control"])
	}
}

func TestBuildAnthropicPayloadSkipsThinkingBlockForCacheBreakpoint(t *testing.T) {
	req := GenerateRequest{
		Model: "anthropic/claude-sonnet-4-6",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "hello"}}},
			{Role: "model", Parts: []store.MessagePart{{Thought: true, Text: "deep thought", ThoughtSignature: "sig_1"}}},
		},
	}
	_, payload := buildAnthropicPayload(req)
	msgs := payload["messages"].([]map[string]any)
	thinkingBlock := msgs[1]["content"].([]map[string]any)[0]
	if _, has := thinkingBlock["cache_control"]; has {
		t.Fatalf("thinking block must not receive cache_control")
	}
	userBlock := msgs[0]["content"].([]map[string]any)[0]
	if cc, _ := userBlock["cache_control"].(map[string]string); cc["type"] != "ephemeral" {
		t.Fatalf("expected cache_control to fall back to previous cacheable block, got %#v", userBlock["cache_control"])
	}
}

func TestMarkLastCacheableMessageBlockSkipsEmptyText(t *testing.T) {
	msgs := []map[string]any{
		{"role": "user", "content": []map[string]any{{"type": "text", "text": "real prompt"}}},
		{"role": "assistant", "content": []map[string]any{{"type": "text", "text": "   \n\t  "}}},
	}
	markLastCacheableMessageBlock(msgs)
	emptyBlock := msgs[1]["content"].([]map[string]any)[0]
	if _, has := emptyBlock["cache_control"]; has {
		t.Fatalf("whitespace-only text block must not receive cache_control (Anthropic HTTP 400)")
	}
	firstBlock := msgs[0]["content"].([]map[string]any)[0]
	if cc, _ := firstBlock["cache_control"].(map[string]string); cc["type"] != "ephemeral" {
		t.Fatalf("expected fallback to preceding non-empty text block, got %#v", firstBlock["cache_control"])
	}
}

func TestAnthropicGenerateStreamCacheAccountingAndOpusPricing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintln(w, `data: {"type":"message_start","message":{"usage":{"input_tokens":1000,"cache_creation_input_tokens":2000,"cache_read_input_tokens":10000,"output_tokens":0}}}`)
		fmt.Fprintln(w, `data: {"type":"content_block_start","index":0,"content_block":{"type":"text"}}`)
		fmt.Fprintln(w, `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`)
		fmt.Fprintln(w, `data: {"type":"message_delta","usage":{"output_tokens":500}}`)
	}))
	defer srv.Close()

	p := NewAnthropicProvider(srv.URL, func() string { return "test-key" })
	res, err := p.GenerateStream(context.Background(), GenerateRequest{
		Model:        "anthropic/claude-opus-4-6",
		SystemPrompt: "sys",
		Messages:     []store.Message{{Role: "user", Parts: []store.MessagePart{{Text: "hi"}}}},
	}, StreamCallbacks{})
	if err != nil {
		t.Fatalf("GenerateStream error: %v", err)
	}
	if res.InputTokens != 13000 {
		t.Fatalf("expected total InputTokens=13000, got %d", res.InputTokens)
	}
	if res.CachedTokens != 10000 {
		t.Fatalf("expected CachedTokens=10000, got %d", res.CachedTokens)
	}
	if res.OutputTokens != 500 {
		t.Fatalf("expected OutputTokens=500, got %d", res.OutputTokens)
	}
	// Opus 4.6 rates: 1k*$5 + 2k*$6.25 + 10k*$0.50 + 0.5k*$25 per 1M = 0.005 + 0.0125 + 0.005 + 0.0125 = 0.035
	expected := 0.035
	if math.Abs(res.CostUSD-expected) > 1e-9 {
		t.Fatalf("expected CostUSD=%.6f, got %.6f", expected, res.CostUSD)
	}
}
