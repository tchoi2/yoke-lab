package replaymodel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
)

func TestReplayAllThreeWireProtocolsAndWarmCacheHitRate(t *testing.T) {
	srv, err := Start(Config{Mode: ModeReplay, ModelID: "replay-v1"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// 1. GET /v1/models
	resp, err := http.Get(srv.URL() + "/models")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/models failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 2. OpenAI Chat Completions via real provider.OpenAIProvider (cold -> warm >= 85% cache hit!)
	oai := provider.NewOpenAIProvider("replay", srv.URL(), func() string { return "dummy-key" }, false)
	sys := "You are a stable test harness."
	tools := []provider.ToolSpec{{Name: "read", Description: "read file", Parameters: json.RawMessage(`{"type":"object"}`)}}

	r1, err := oai.GenerateStream(context.Background(), provider.GenerateRequest{
		Model:        "replay/replay-v1",
		SystemPrompt: sys,
		Tools:        tools,
		Messages:     []store.Message{{Role: "user", Parts: []store.MessagePart{{Text: "REMEMBER:BLUE-42"}}}},
	}, provider.StreamCallbacks{})
	if err != nil || len(r1.Parts) == 0 || !strings.Contains(r1.Parts[0].Text, "BLUE-42") {
		t.Fatalf("chat turn 1 failed: res=%+v err=%v", r1, err)
	}
	if r1.CachedTokens != 0 {
		t.Fatalf("expected cold turn 1 cached_tokens=0, got %d", r1.CachedTokens)
	}

	r2, err := oai.GenerateStream(context.Background(), provider.GenerateRequest{
		Model:        "replay/replay-v1",
		SystemPrompt: sys,
		Tools:        tools,
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "REMEMBER:BLUE-42"}}},
			{Role: "model", Parts: []store.MessagePart{{Text: "STORED:BLUE-42"}}},
			{Role: "user", Parts: []store.MessagePart{{Text: "RECALL"}}},
		},
	}, provider.StreamCallbacks{})
	if err != nil || len(r2.Parts) == 0 || !strings.Contains(r2.Parts[0].Text, "BLUE-42") {
		t.Fatalf("chat turn 2 failed: res=%+v err=%v", r2, err)
	}
	hitRate := float64(r2.CachedTokens) / float64(r2.InputTokens)
	if hitRate < 0.85 {
		t.Fatalf("expected warm turn cache hit rate >= 0.85, got %.3f (%d/%d)", hitRate, r2.CachedTokens, r2.InputTokens)
	}

	// Verify wire PrefixHash stayed identical across turn 1 and turn 2!
	obs := srv.RecordedRequests()
	if len(obs) != 2 || obs[0].PrefixHash != obs[1].PrefixHash {
		t.Fatalf("expected identical wire PrefixHash across warm turns, got %+v", obs)
	}

	// 3. OpenAI /v1/responses SSE
	respBody, _ := json.Marshal(map[string]any{
		"model":        "gpt-5-codex",
		"instructions": "stable-responses-sys",
		"input": []map[string]any{
			{"role": "user", "content": "OVERSIZED_REPORT"},
		},
		"stream": true,
	})
	rr, err := http.Post(srv.URL()+"/responses", "application/json", bytes.NewReader(respBody))
	if err != nil || rr.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/responses failed: resp=%v err=%v", rr, err)
	}
	rawRespSSE, _ := io.ReadAll(rr.Body)
	_ = rr.Body.Close()
	if !strings.Contains(string(rawRespSSE), "response.completed") || !strings.Contains(string(rawRespSSE), "REPORT_HEAD:") || len(rawRespSSE) < 4096 {
		t.Fatalf("unexpected /v1/responses SSE: len=%d", len(rawRespSSE))
	}

	// 4. Anthropic /v1/messages SSE via real provider.AnthropicProvider
	anth := provider.NewAnthropicProvider(srv.RootURL(), func() string { return "sk-ant-dummy" })
	ar1, err := anth.GenerateStream(context.Background(), provider.GenerateRequest{
		Model:        "anthropic/claude-sonnet-4-6",
		SystemPrompt: "stable-anthropic-sys",
		Messages:     []store.Message{{Role: "user", Parts: []store.MessagePart{{Text: "REMEMBER:GREEN-99"}}}},
	}, provider.StreamCallbacks{})
	if err != nil || len(ar1.Parts) == 0 || !strings.Contains(ar1.Parts[0].Text, "GREEN-99") {
		t.Fatalf("anthropic turn 1 failed: res=%+v err=%v", ar1, err)
	}
	ar2, err := anth.GenerateStream(context.Background(), provider.GenerateRequest{
		Model:        "anthropic/claude-sonnet-4-6",
		SystemPrompt: "stable-anthropic-sys",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "REMEMBER:GREEN-99"}}},
			{Role: "model", Parts: []store.MessagePart{{Text: "STORED:GREEN-99"}}},
			{Role: "user", Parts: []store.MessagePart{{Text: "RECALL"}}},
		},
	}, provider.StreamCallbacks{})
	if err != nil || len(ar2.Parts) == 0 || !strings.Contains(ar2.Parts[0].Text, "GREEN-99") {
		t.Fatalf("anthropic turn 2 failed: res=%+v err=%v", ar2, err)
	}
	if float64(ar2.CachedTokens)/float64(ar2.InputTokens) < 0.85 {
		t.Fatalf("expected warm anthropic cache hit >= 0.85, got %d/%d", ar2.CachedTokens, ar2.InputTokens)
	}
}

func TestRecordModeStrictlyScrubsAuthHeadersAndSecrets(t *testing.T) {
	// Fake upstream returning a response containing Set-Cookie and a leaked sk- token.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "session=TOP_SECRET_COOKIE_VALUE; HttpOnly")
		w.Header().Set("X-Safe-Header", "keep-me")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true,"note":"echoed sk-proj-SUPERSECRETKEY999 and Bearer SUPER_BEARER_TOKEN_123"}`)
	}))
	defer upstream.Close()

	cassDir := t.TempDir()
	recSrv, err := Start(Config{
		Mode:        ModeRecord,
		UpstreamURL: upstream.URL,
		CassetteDir: cassDir,
	})
	if err != nil {
		t.Fatalf("Start record server: %v", err)
	}
	defer func() { _ = recSrv.Close() }()

	reqBody := `{"model":"gpt-5","messages":[{"role":"user","content":"hello sk-ant-SECRET_BODY_TOKEN_777"}]}`
	req, _ := http.NewRequest(http.MethodPost, recSrv.URL()+"/chat/completions", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer SECRET_AUTH_HEADER_111")
	req.Header.Set("Proxy-Authorization", "Basic SECRET_PROXY_222")
	req.Header.Set("x-api-key", "sk-ant-SECRET_XAPIKEY_333")
	req.Header.Set("api-key", "SECRET_APIKEY_444")
	req.Header.Set("Cookie", "sid=SECRET_REQ_COOKIE_555")
	req.Header.Set("X-Custom-Header", "visible-value")

	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("record request failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	entries, err := os.ReadDir(cassDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 cassette file, got entries=%v err=%v", entries, err)
	}
	rawDisk, err := os.ReadFile(filepath.Join(cassDir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	diskStr := string(rawDisk)

	forbidden := []string{
		"SECRET_AUTH_HEADER_111",
		"SECRET_PROXY_222",
		"SECRET_XAPIKEY_333",
		"SECRET_APIKEY_444",
		"SECRET_REQ_COOKIE_555",
		"TOP_SECRET_COOKIE_VALUE",
		"SUPERSECRETKEY999",
		"SUPER_BEARER_TOKEN_123",
		"SECRET_BODY_TOKEN_777",
		`"Authorization"`,
		`"Proxy-Authorization"`,
		`"X-Api-Key"`,
		`"Api-Key"`,
		`"Cookie"`,
		`"Set-Cookie"`,
	}
	for _, needle := range forbidden {
		if strings.Contains(diskStr, needle) {
			t.Fatalf("SECURITY FAILURE: forbidden secret/header %q leaked into cassette on disk:\n%s", needle, diskStr)
		}
	}
	if !strings.Contains(diskStr, "visible-value") || !strings.Contains(diskStr, "keep-me") || !strings.Contains(diskStr, "[REDACTED]") {
		t.Fatalf("expected safe headers preserved and secrets redacted:\n%s", diskStr)
	}

	// Verify Replay mode serves the recorded cassette cleanly without upstream!
	repSrv, err := Start(Config{
		Mode:        ModeReplay,
		CassetteDir: cassDir,
	})
	if err != nil {
		t.Fatalf("Start replay from cassette: %v", err)
	}
	defer func() { _ = repSrv.Close() }()

	r2, err := http.Post(repSrv.URL()+"/chat/completions", "application/json", strings.NewReader(reqBody))
	if err != nil || r2.StatusCode != http.StatusOK {
		t.Fatalf("cassette replay failed: resp=%v err=%v", r2, err)
	}
	body2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if !strings.Contains(string(body2), "[REDACTED]") {
		t.Fatalf("expected scrubbed cassette body replayed, got %q", string(body2))
	}
}
