package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/store"
)

func TestGeminiStreamRetryAndThoughtSignature(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "test-key" {
			http.Error(w, "missing key", http.StatusUnauthorized)
			return
		}
		n := attempts.Add(1)
		if n == 1 {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintln(w, `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"thinking...","thought":true}]}}]}`)
		fmt.Fprintln(w)
		fmt.Fprintln(w, `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"Hello "},{"text":"world!"}]}}]}`)
		fmt.Fprintln(w)
		fmt.Fprintln(w, `data: {"candidates":[{"content":{"role":"model","parts":[{"thoughtSignature":"sig_xyz","functionCall":{"name":"bash","args":{"command":"ls"}}}]}}],"usageMetadata":{"promptTokenCount":1000,"cachedContentTokenCount":800,"candidatesTokenCount":50,"thoughtsTokenCount":30}}`)
		fmt.Fprintln(w)
	}))
	defer srv.Close()

	p := NewGeminiProvider("test-key", srv.URL)
	var streamed string
	res, err := p.GenerateStream(context.Background(), GenerateRequest{
		Model:        "gemini-2.5-pro",
		SystemPrompt: "You are TAWL.",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "list files"}}},
		},
	}, StreamCallbacks{
		OnTextDelta: func(d string) { streamed += d },
	})
	if err != nil {
		t.Fatal(err)
	}
	if streamed != "Hello world!" {
		t.Fatalf("expected 'Hello world!', got %q", streamed)
	}
	if len(res.Parts) != 3 {
		t.Fatalf("expected 3 parts (thought, merged text, functionCall), got %d: %+v", len(res.Parts), res.Parts)
	}
	if res.Parts[2].FunctionCall == nil || res.Parts[2].ThoughtSignature != "sig_xyz" {
		t.Fatalf("missing functionCall or thoughtSignature: %+v", res.Parts[2])
	}
	if res.InputTokens != 1000 || res.CachedTokens != 800 || res.OutputTokens != 80 {
		t.Fatalf("unexpected usage: %+v", res)
	}

	// Verify Gemini 4 Neon + xhigh wire payload & EffectiveCompactTokens calculation
	wireBytes, err := buildGeminiPayload(GenerateRequest{
		Model:           "gemini-4-neon",
		Effort:          "xhigh",
		MaxOutputTokens: 65536,
		Messages:        []store.Message{{Role: "user", Parts: []store.MessagePart{{Text: "solve"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	wireStr := string(wireBytes)
	if want := `"thinkingLevel":"xhigh"`; !containsStr(wireStr, want) {
		t.Fatalf("expected %s in wire payload, got %s", want, wireStr)
	}
	if eff := EffectiveCompactTokens(1_048_576, 90, 500_000); eff != 500_000 {
		t.Fatalf("expected effective compact tokens 500000, got %d", eff)
	}
}

func TestOpenAIVLLMRoutingAndDiscovery(t *testing.T) {
	t.Setenv("TAWL_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("GOOGLE_API_KEY", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintln(w, `{"object":"list","data":[{"id":"qwen3.8-27b","context_window":262144,"status":{"value":"loaded"}}]}`)
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintln(w, `data: {"choices":[{"index":0,"delta":{"reasoning":"analyzing..."}}]}`)
			fmt.Fprintln(w)
			fmt.Fprintln(w, `data: {"choices":[{"index":0,"delta":{"content":"Local OK!"}}]}`)
			fmt.Fprintln(w)
			fmt.Fprintln(w, `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read","arguments":"{\"path\":\"a.txt\"}"}}]}}]}`)
			fmt.Fprintln(w)
			fmt.Fprintln(w, `data: {"choices":[],"usage":{"prompt_tokens":120,"completion_tokens":30}}`)
			fmt.Fprintln(w)
			fmt.Fprintln(w, `data: [DONE]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.GeminiAPIKey = ""
	cfg.LocalBase = srv.URL + "/v1"
	cfg.LocalAPIKey = "local-ai-lab"
	cfg.Models = []config.ModelConfig{
		{ID: "custom/my-finetune", Provider: "local", Label: "My Finetune", ContextWindow: 131072, Efforts: []string{"high"}},
	}

	rtr := NewRouter(cfg)
	// When GEMINI_API_KEY is empty and local vLLM is online, PreferredModel must pick local/qwen3.8-27b!
	if got := rtr.PreferredModel("gemini-4-neon"); got != "local/qwen3.8-27b" {
		t.Fatalf("expected PreferredModel fallback to local/qwen3.8-27b, got %q", got)
	}
	models := rtr.CatalogModels()
	foundCustom := false
	for _, m := range models {
		if m.ID == "custom/my-finetune" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected custom [[models]] entry in CatalogModels")
	}

	var thoughts, text string
	res, err := rtr.GenerateStream(context.Background(), GenerateRequest{
		Model:  "local/qwen3.8-27b",
		Effort: "high",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "hello"}}},
		},
	}, StreamCallbacks{
		OnThoughtDelta: func(d string) { thoughts += d },
		OnTextDelta:    func(d string) { text += d },
	})
	if err != nil {
		t.Fatal(err)
	}
	if thoughts != "analyzing..." || text != "Local OK!" || len(res.Parts) != 3 || res.Parts[2].FunctionCall.Name != "read" {
		t.Fatalf("unexpected vLLM router output: thoughts=%q text=%q parts=%+v", thoughts, text, res.Parts)
	}
}

func containsStr(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

func TestRealOpenAIReasoningWireProtocol(t *testing.T) {
	var capturedBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &capturedBody)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintln(w, `data: {"choices":[{"index":0,"delta":{"content":"OpenAI Ready"}}]}`)
		fmt.Fprintln(w)
		fmt.Fprintln(w, `data: {"choices":[],"usage":{"prompt_tokens":200,"completion_tokens":40,"prompt_tokens_details":{"cached_tokens":100}}}`)
		fmt.Fprintln(w)
		fmt.Fprintln(w, `data: [DONE]`)
	}))
	defer srv.Close()

	if got := ResolveModelID("o3"); got != "openai/o3" {
		t.Fatalf("expected shorthand 'o3' to resolve to 'openai/o3', got %q", got)
	}
	if got := ResolveModelID("gpt-5.4"); got != "openai/gpt-5.4" {
		t.Fatalf("expected shorthand 'gpt-5.4' to resolve to 'openai/gpt-5.4', got %q", got)
	}

	oai := NewOpenAIProvider("openai", srv.URL+"/v1", func() string { return "sk-test-123" }, false)
	longCallID := "very_long_provider_tool_call_identifier_exceeding_forty_chars_abcdef123456"

	res, err := oai.GenerateStream(context.Background(), GenerateRequest{
		Model:           "openai/gpt-5.4",
		Effort:          "xhigh",
		MaxOutputTokens: 16384,
		SystemPrompt:    "You are a coding worker.",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "check repo"}}},
			{Role: "model", Parts: []store.MessagePart{{FunctionCall: &store.FunctionCall{ID: longCallID, Name: "read", Args: json.RawMessage(`{"path":"a.go"}`)}}}},
			{Role: "user", Parts: []store.MessagePart{{FunctionResponse: &store.FunctionResponse{ID: longCallID, Name: "read", Response: map[string]any{"output": "package a"}}}}},
		},
	}, StreamCallbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if res.CachedTokens != 100 || res.CostUSD <= 0 {
		t.Fatalf("expected cached token accounting and positive USD cost, got %+v", res)
	}

	// Real OpenAI reasoning models MUST use max_completion_tokens (never max_tokens) and developer role!
	if _, bad := capturedBody["max_tokens"]; bad {
		t.Fatalf("real OpenAI request must NOT send max_tokens (breaks o1/o3/gpt-5): %+v", capturedBody)
	}
	if capturedBody["max_completion_tokens"] != float64(16384) {
		t.Fatalf("expected max_completion_tokens=16384, got %v", capturedBody["max_completion_tokens"])
	}
	if capturedBody["reasoning_effort"] != "xhigh" {
		t.Fatalf("expected reasoning_effort=xhigh on gpt-5.4, got %v", capturedBody["reasoning_effort"])
	}
	msgs, _ := capturedBody["messages"].([]any)
	firstMsg, _ := msgs[0].(map[string]any)
	if firstMsg["role"] != "developer" {
		t.Fatalf("expected role='developer' on OpenAI reasoning model, got %v", firstMsg["role"])
	}
	// Verify >40-char tool_call_id was normalized identically (<=40 chars) on both assistant and tool messages
	asstMsg, _ := msgs[2].(map[string]any)
	tcs, _ := asstMsg["tool_calls"].([]any)
	tc0, _ := tcs[0].(map[string]any)
	toolMsg, _ := msgs[3].(map[string]any)
	id1, _ := tc0["id"].(string)
	id2, _ := toolMsg["tool_call_id"].(string)
	if id1 == "" || id1 != id2 || len(id1) > 40 {
		t.Fatalf("expected matching <=40-char tool_call_id, got %q vs %q", id1, id2)
	}
}

func TestOpenAIResponsesAPIAstraStream(t *testing.T) {
	if got := ResolveModelID("gpt-6.2-astra"); got != "openai/gpt-6.2-astra" {
		t.Fatalf("expected gpt-6.2-astra to resolve to openai/gpt-6.2-astra, got %q", got)
	}
	if got := ResolveModelID("astra"); got != "openai/gpt-6.2-astra" {
		t.Fatalf("expected 'astra' alias to resolve to openai/gpt-6.2-astra, got %q", got)
	}
	if spec := LookupModel("openai/gpt-6.2-astra"); spec.ContextWindow != 1_050_000 || spec.DefaultMaxOutput != 128_000 {
		t.Fatalf("unexpected gpt-6.2-astra spec: %+v", spec)
	}

	var gotPath string
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &captured)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintln(w, `data: {"type":"response.reasoning_summary_text.delta","delta":"Checking repository..."}`)
		fmt.Fprintln(w)
		fmt.Fprintln(w, `data: {"type":"response.output_text.delta","delta":"Astra Ready!"}`)
		fmt.Fprintln(w)
		fmt.Fprintln(w, `data: {"type":"response.output_item.done","item":{"type":"function_call","call_id":"call_astra_1","name":"bash","arguments":"{\"command\":\"pwd\"}"}}`)
		fmt.Fprintln(w)
		fmt.Fprintln(w, `data: {"type":"response.completed","response":{"usage":{"input_tokens":1000,"output_tokens":100,"input_tokens_details":{"cached_tokens":500}}}}`)
		fmt.Fprintln(w)
	}))
	defer srv.Close()

	oai := NewOpenAIProvider("openai", srv.URL+"/v1", func() string { return "sk-test-astra" }, false)
	var thoughts, text string
	res, err := oai.GenerateStream(context.Background(), GenerateRequest{
		Model:           "openai/gpt-6.2-astra",
		Effort:          "xhigh",
		MaxOutputTokens: 65536,
		SystemPrompt:    "You are Astra.",
		Tools: []ToolSpec{
			{Name: "bash", Description: "Run shell", Parameters: json.RawMessage(`{"type":"object"}`)},
		},
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "inspect"}}},
			{Role: "model", Parts: []store.MessagePart{{FunctionCall: &store.FunctionCall{ID: "call_prev", Name: "read", Args: json.RawMessage(`{"path":"go.mod"}`)}}}},
			{Role: "user", Parts: []store.MessagePart{{FunctionResponse: &store.FunctionResponse{ID: "call_prev", Name: "read", Response: map[string]any{"output": "module tawl"}}}}},
		},
	}, StreamCallbacks{
		OnThoughtDelta: func(d string) { thoughts += d },
		OnTextDelta:    func(d string) { text += d },
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/responses" {
		t.Fatalf("expected GPT-6.2 Astra to route to /v1/responses, got %q", gotPath)
	}
	if captured["instructions"] != "You are Astra." || captured["max_output_tokens"] != float64(65536) {
		t.Fatalf("unexpected Responses API payload: %+v", captured)
	}
	rMap, _ := captured["reasoning"].(map[string]any)
	if rMap["effort"] != "xhigh" || rMap["summary"] != "auto" {
		t.Fatalf("expected reasoning effort=xhigh summary=auto, got %+v", rMap)
	}
	if thoughts != "Checking repository..." || text != "Astra Ready!" {
		t.Fatalf("unexpected streamed deltas: thoughts=%q text=%q", thoughts, text)
	}
	if len(res.Parts) != 3 || res.Parts[2].FunctionCall == nil || res.Parts[2].FunctionCall.Name != "bash" {
		t.Fatalf("expected thought + text + functionCall parts, got %+v", res.Parts)
	}
	if res.InputTokens != 1000 || res.CachedTokens != 500 || res.OutputTokens != 100 || res.CostUSD <= 0 {
		t.Fatalf("unexpected usage/cost: %+v", res)
	}
}

func TestGeminiAuthHeaderModes(t *testing.T) {
	cases := []struct {
		name      string
		authMode  string
		wantAuthz string
		wantGoog  string
	}{
		{
			name:      "default x-goog-api-key",
			authMode:  "",
			wantAuthz: "",
			wantGoog:  "k-secret",
		},
		{
			name:      "bearer mode",
			authMode:  "bearer",
			wantAuthz: "Bearer k-secret",
			wantGoog:  "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var streamAuthz, streamGoog string
			var verifyAuthz, verifyGoog string

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					verifyAuthz = r.Header.Get("Authorization")
					verifyGoog = r.Header.Get("x-goog-api-key")
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprintln(w, `{"models":[]}`)
					return
				}
				streamAuthz = r.Header.Get("Authorization")
				streamGoog = r.Header.Get("x-goog-api-key")
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintln(w, `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"pong"}]}}]}`)
				fmt.Fprintln(w)
			}))
			defer srv.Close()

			// 1. Streaming via Router (top-level gemini_auth)
			cfg := config.Default()
			cfg.GeminiAPIKey = "k-secret"
			cfg.GeminiBase = srv.URL
			cfg.GeminiAuth = tc.authMode
			rtr := NewRouter(cfg)
			if _, err := rtr.GenerateStream(context.Background(), GenerateRequest{
				Model:    "gemini-4-neon",
				Messages: []store.Message{{Role: "user", Parts: []store.MessagePart{{Text: "ping"}}}},
			}, StreamCallbacks{}); err != nil {
				t.Fatalf("GenerateStream failed: %v", err)
			}
			if streamAuthz != tc.wantAuthz || streamGoog != tc.wantGoog {
				t.Fatalf("stream headers: Authorization=%q (want %q), x-goog-api-key=%q (want %q)",
					streamAuthz, tc.wantAuthz, streamGoog, tc.wantGoog)
			}

			// 2. Streaming via custom [[providers]] kind=gemini
			streamAuthz, streamGoog = "", ""
			cfgCustom := config.Default()
			cfgCustom.Providers = []config.ProviderConfig{{
				Name:    "gateway-gemini",
				Kind:    "gemini",
				BaseURL: srv.URL,
				APIKey:  "k-secret",
				Auth:    tc.authMode,
			}}
			rtrCustom := NewRouter(cfgCustom)
			if _, err := rtrCustom.GenerateStream(context.Background(), GenerateRequest{
				Model:    "gateway-gemini/gemini-4-neon",
				Messages: []store.Message{{Role: "user", Parts: []store.MessagePart{{Text: "ping"}}}},
			}, StreamCallbacks{}); err != nil {
				t.Fatalf("custom provider GenerateStream failed: %v", err)
			}
			if streamAuthz != tc.wantAuthz || streamGoog != tc.wantGoog {
				t.Fatalf("custom stream headers: Authorization=%q (want %q), x-goog-api-key=%q (want %q)",
					streamAuthz, tc.wantAuthz, streamGoog, tc.wantGoog)
			}

			// 3. VerifyAPIKey
			if err := VerifyAPIKey(context.Background(), "gemini", srv.URL, "k-secret", tc.authMode); err != nil {
				t.Fatalf("VerifyAPIKey failed: %v", err)
			}
			if verifyAuthz != tc.wantAuthz || verifyGoog != tc.wantGoog {
				t.Fatalf("verify headers: Authorization=%q (want %q), x-goog-api-key=%q (want %q)",
					verifyAuthz, tc.wantAuthz, verifyGoog, tc.wantGoog)
			}
		})
	}
}
