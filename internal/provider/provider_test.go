package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

// closedTestBaseURL returns an immediately unreachable loopback URL so tests never
// accidentally hit a local inference server running on 127.0.0.1:8000.
func closedTestBaseURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL + "/v1"
	srv.Close()
	return u
}

func isolatedConfig(t *testing.T) config.Config {
	t.Helper()
	t.Setenv("TAWL_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	t.Setenv("TAWL_MODEL", "")
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("GOOGLE_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("LOCAL_API_KEY", "")

	cfg := config.Default()
	cfg.GeminiAPIKey = ""
	cfg.AnthropicAPIKey = ""
	cfg.OpenAIAPIKey = ""
	cfg.LocalBase = closedTestBaseURL(t)
	return cfg
}

func TestCustomOpenAIProviderDynamicDiscoveryAndRouting(t *testing.T) {
	var modelsHits atomic.Int32
	var gotAuthz atomic.Value
	var gotWireModel atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			modelsHits.Add(1)
			gotAuthz.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintln(w, `{"object":"list","data":[
				{"id":"openai/gpt-4.1","context_window":1047576},
				{"id":"anthropic/claude-sonnet-4-6","context_length":200000},
				{"id":"meta/llama-3.3-70b","max_model_len":131072}
			]}`)
		case "/v1/chat/completions":
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			if m, ok := body["model"].(string); ok {
				gotWireModel.Store(m)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintln(w, `data: {"choices":[{"index":0,"delta":{"content":"Gateway OK"}}]}`)
			fmt.Fprintln(w)
			fmt.Fprintln(w, `data: {"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}`)
			fmt.Fprintln(w)
			fmt.Fprintln(w, `data: [DONE]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Zero manual [[models]] entries: all gateway models must be discovered dynamically.
	cfg := isolatedConfig(t)
	cfg.Providers = []config.ProviderConfig{
		{
			Name:    "mygateway",
			Kind:    "openai",
			BaseURL: srv.URL + "/v1",
			APIKey:  "gw-secret-token",
		},
	}

	rtr := NewRouter(cfg)
	catalog := rtr.CatalogModels()

	if hits := modelsHits.Load(); hits != 1 {
		t.Fatalf("expected 1 GET /v1/models request, got %d", hits)
	}
	if authz, _ := gotAuthz.Load().(string); authz != "Bearer gw-secret-token" {
		t.Fatalf("expected Authorization Bearer header, got %q", authz)
	}

	// Verify all discovered nested vendor/model-name IDs are present, sorted, Available: true, with clean labels.
	var discovered []ModelSpec
	hasBuiltinGemini := false
	hasBuiltinAnthropic := false
	hasBuiltinOpenAI := false
	for _, m := range catalog {
		switch m.Provider {
		case "mygateway":
			discovered = append(discovered, m)
		case "gemini":
			hasBuiltinGemini = true
		case "anthropic":
			hasBuiltinAnthropic = true
		case "openai":
			hasBuiltinOpenAI = true
		}
	}
	if !hasBuiltinGemini || !hasBuiltinAnthropic || !hasBuiltinOpenAI {
		t.Fatalf("built-in models must remain intact (gemini=%v anthropic=%v openai=%v)",
			hasBuiltinGemini, hasBuiltinAnthropic, hasBuiltinOpenAI)
	}
	if len(discovered) != 3 {
		t.Fatalf("expected 3 discovered custom models, got %d: %+v", len(discovered), discovered)
	}
	wantIDs := []string{
		"mygateway/anthropic/claude-sonnet-4-6",
		"mygateway/meta/llama-3.3-70b",
		"mygateway/openai/gpt-4.1",
	}
	wantWindows := []int{200_000, 131_072, 1_047_576}
	for i := range wantIDs {
		if discovered[i].ID != wantIDs[i] {
			t.Fatalf("discovered[%d].ID=%q want %q", i, discovered[i].ID, wantIDs[i])
		}
		if discovered[i].ContextWindow != wantWindows[i] {
			t.Fatalf("discovered[%d].ContextWindow=%d want %d", i, discovered[i].ContextWindow, wantWindows[i])
		}
		if !discovered[i].Available {
			t.Fatalf("discovered[%d] (%s) must have Available=true", i, discovered[i].ID)
		}
		if !strings.HasPrefix(discovered[i].Label, "Mygateway · ") {
			t.Fatalf("unexpected label %q for %s", discovered[i].Label, discovered[i].ID)
		}
	}

	// Verify SplitProviderModel strips only the first "/" so nested vendor/model-name survives on the wire.
	prov, wire := SplitProviderModel("mygateway/anthropic/claude-sonnet-4-6")
	if prov != "mygateway" || wire != "anthropic/claude-sonnet-4-6" {
		t.Fatalf("SplitProviderModel got (%q, %q)", prov, wire)
	}

	// Verify LookupModel and ResolveModelID distinguish built-in "anthropic/claude-sonnet-4-6"
	// from custom "mygateway/anthropic/claude-sonnet-4-6".
	if spec := LookupModel("mygateway/anthropic/claude-sonnet-4-6", catalog); spec.Provider != "mygateway" || spec.ContextWindow != 200_000 {
		t.Fatalf("LookupModel custom nested ID got %+v", spec)
	}
	if spec := LookupModel("anthropic/claude-sonnet-4-6", catalog); spec.Provider != "anthropic" {
		t.Fatalf("LookupModel built-in anthropic/claude-sonnet-4-6 was shadowed: %+v", spec)
	}
	if got := ResolveModelID("anthropic/claude-sonnet-4-6", catalog); got != "anthropic/claude-sonnet-4-6" {
		t.Fatalf("ResolveModelID built-in anthropic/claude-sonnet-4-6 got %q", got)
	}
	if got := ResolveModelID("mygateway/anthropic/claude-sonnet-4-6", catalog); got != "mygateway/anthropic/claude-sonnet-4-6" {
		t.Fatalf("ResolveModelID custom nested ID got %q", got)
	}

	// Verify GenerateStream routes nested custom model to gateway and sends verbatim wire model.
	var text string
	if _, err := rtr.GenerateStream(context.Background(), GenerateRequest{
		Model:    "mygateway/anthropic/claude-sonnet-4-6",
		Messages: []store.Message{{Role: "user", Parts: []store.MessagePart{{Text: "hi"}}}},
	}, StreamCallbacks{OnTextDelta: func(d string) { text += d }}); err != nil {
		t.Fatalf("GenerateStream failed: %v", err)
	}
	if text != "Gateway OK" {
		t.Fatalf("got streamed text %q want %q", text, "Gateway OK")
	}
	if wm, _ := gotWireModel.Load().(string); wm != "anthropic/claude-sonnet-4-6" {
		t.Fatalf("expected wire model %q, got %q", "anthropic/claude-sonnet-4-6", wm)
	}
}

func TestCustomOpenAIProviderExplicitModelsOverrideWithoutDuplicates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"object":"list","data":[
			{"id":"anthropic/claude-sonnet-4-6","context_window":200000},
			{"id":"openai/gpt-4.1","context_window":128000}
		]}`)
	}))
	defer srv.Close()

	cfg := isolatedConfig(t)
	cfg.Providers = []config.ProviderConfig{
		{
			Name:    "gateway",
			Kind:    "", // empty kind defaults to OpenAI-compatible
			BaseURL: srv.URL + "/v1",
			APIKey:  "sk-gw",
		},
	}
	cfg.Models = []config.ModelConfig{
		{
			ID:            "gateway/anthropic/claude-sonnet-4-6",
			Label:         "Custom Sonnet Override",
			ContextWindow: 500_000,
			Efforts:       []string{"low", "xhigh"},
			DefaultEffort: "xhigh",
		},
	}

	rtr := NewRouter(cfg)
	catalog := rtr.CatalogModels()

	// Explicit [[models]] entry must appear first and override discovered metadata without duplicating ID.
	if len(catalog) == 0 || catalog[0].ID != "gateway/anthropic/claude-sonnet-4-6" {
		t.Fatalf("expected explicit [[models]] entry first, got %+v", catalog)
	}
	if catalog[0].Label != "Custom Sonnet Override" || catalog[0].ContextWindow != 500_000 || catalog[0].DefaultEffort != "xhigh" {
		t.Fatalf("expected explicit metadata override, got %+v", catalog[0])
	}

	countSonnet := 0
	foundGPT := false
	for _, m := range catalog {
		if strings.EqualFold(m.ID, "gateway/anthropic/claude-sonnet-4-6") {
			countSonnet++
		}
		if m.ID == "gateway/openai/gpt-4.1" {
			foundGPT = true
		}
	}
	if countSonnet != 1 {
		t.Fatalf("expected exactly 1 entry for gateway/anthropic/claude-sonnet-4-6, got %d", countSonnet)
	}
	if !foundGPT {
		t.Fatalf("expected remaining discovered model gateway/openai/gpt-4.1 in catalog")
	}
}

func TestCustomOpenAIProviderDiscoverOptOutAndKeyEligibility(t *testing.T) {
	var optOutHits, geminiHits, loopbackNoKeyHits atomic.Int32

	optOutSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		optOutHits.Add(1)
		fmt.Fprintln(w, `{"object":"list","data":[{"id":"should-not-discover"}]}`)
	}))
	defer optOutSrv.Close()

	geminiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		geminiHits.Add(1)
		fmt.Fprintln(w, `{"object":"list","data":[{"id":"gemini-should-not-probe"}]}`)
	}))
	defer geminiSrv.Close()

	loopbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loopbackNoKeyHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"object":"list","data":[{"id":"local-llama"}]}`)
	}))
	defer loopbackSrv.Close()

	falseVal := false
	cfg := isolatedConfig(t)
	cfg.Providers = []config.ProviderConfig{
		{
			Name:           "optout",
			Kind:           "openai",
			BaseURL:        optOutSrv.URL + "/v1",
			APIKey:         "sk-optout",
			DiscoverModels: &falseVal,
		},
		{
			Name:    "remote-nokey",
			Kind:    "openai",
			BaseURL: "https://unconfigured.example.invalid/v1",
			APIKey:  "",
		},
		{
			Name:    "custom-gemini",
			Kind:    "gemini",
			BaseURL: geminiSrv.URL,
			APIKey:  "sk-gem",
		},
		{
			Name:    "ollama",
			Kind:    "openai",
			BaseURL: loopbackSrv.URL + "/v1",
			APIKey:  "", // loopback URL with no API key should still be probed
		},
	}

	rtr := NewRouter(cfg)
	catalog := rtr.CatalogModels()

	if optOutHits.Load() != 0 {
		t.Fatalf("discover_models=false must skip probing, got %d requests", optOutHits.Load())
	}
	if geminiHits.Load() != 0 {
		t.Fatalf("kind=gemini must not run OpenAI /models discovery, got %d requests", geminiHits.Load())
	}
	if loopbackNoKeyHits.Load() != 1 {
		t.Fatalf("loopback custom OpenAI provider should be probed once, got %d", loopbackNoKeyHits.Load())
	}
	foundOllama := false
	for _, m := range catalog {
		if m.ID == "ollama/local-llama" && m.Available {
			foundOllama = true
		}
		if strings.HasPrefix(m.ID, "optout/") || strings.HasPrefix(m.ID, "remote-nokey/") {
			t.Fatalf("unexpected model discovered from skipped provider: %+v", m)
		}
	}
	if !foundOllama {
		t.Fatalf("expected ollama/local-llama to be discovered and available")
	}
}

func TestCustomOpenAIProviderDiscoveryCacheStaleAndErrorFallback(t *testing.T) {
	var hits atomic.Int32
	var statusCode atomic.Int32
	statusCode.Store(http.StatusOK)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		code := int(statusCode.Load())
		if code != http.StatusOK {
			http.Error(w, "upstream failure", code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"object":"list","data":[{"id":"vendor/model-a"}]}`)
	}))
	defer srv.Close()

	cfg := isolatedConfig(t)
	cfg.Providers = []config.ProviderConfig{
		{
			Name:    "gw",
			Kind:    "openai",
			BaseURL: srv.URL + "/v1",
			APIKey:  "sk-cache",
		},
	}

	var clockMu sync.Mutex
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	rtr := NewRouter(cfg)
	rtr.nowFn = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	hasModel := func(catalog []ModelSpec, id string) bool {
		for _, m := range catalog {
			if m.ID == id {
				return true
			}
		}
		return false
	}

	// 1. Cold fetch populates cache (1 HTTP hit).
	if !hasModel(rtr.CatalogModels(), "gw/vendor/model-a") {
		t.Fatalf("expected gw/vendor/model-a on initial fetch")
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 hit, got %d", hits.Load())
	}

	// 2. Second call within 60s fresh TTL hits cache with ZERO extra HTTP requests.
	advance(30 * time.Second)
	if !hasModel(rtr.CatalogModels(), "gw/vendor/model-a") {
		t.Fatalf("expected gw/vendor/model-a from fresh cache")
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit with still 1 HTTP request, got %d", hits.Load())
	}

	// 3. After 60s TTL expires and server returns 500, stale-while-error retains last-known models (<5m).
	statusCode.Store(http.StatusInternalServerError)
	advance(35 * time.Second) // total 65s since lastSuccess
	if !hasModel(rtr.CatalogModels(), "gw/vendor/model-a") {
		t.Fatalf("expected stale-while-error fallback to retain gw/vendor/model-a")
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2nd probe after 60s TTL, got %d", hits.Load())
	}

	// Subsequent call 10s later should NOT re-hammer the failing server.
	advance(10 * time.Second)
	if !hasModel(rtr.CatalogModels(), "gw/vendor/model-a") {
		t.Fatalf("expected cached stale model without re-probing")
	}
	if hits.Load() != 2 {
		t.Fatalf("expected no extra hit during backoff window, got %d", hits.Load())
	}

	// 4. After >5m from lastSuccess and another 500, stale entry expires cleanly without breaking CatalogModels.
	advance(5 * time.Minute)
	cat := rtr.CatalogModels()
	if hasModel(cat, "gw/vendor/model-a") {
		t.Fatalf("expected stale entry to expire after 5m stale TTL")
	}
	if len(cat) == 0 {
		t.Fatalf("CatalogModels must still return built-in models on gateway failure")
	}
	if hits.Load() != 3 {
		t.Fatalf("expected 3rd probe after stale TTL, got %d", hits.Load())
	}
}

func TestCustomOpenAIProviderGraceful404AndTimeoutFallback(t *testing.T) {
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv404.Close()

	blockCh := make(chan struct{})
	srvSlow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-blockCh:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(blockCh)
		srvSlow.Close()
	}()

	cfg := isolatedConfig(t)
	cfg.Providers = []config.ProviderConfig{
		{Name: "gw404", Kind: "openai", BaseURL: srv404.URL + "/v1", APIKey: "sk-1"},
		{Name: "gwslow", Kind: "openai", BaseURL: srvSlow.URL + "/v1", APIKey: "sk-2"},
	}
	rtr := NewRouter(cfg)
	// Tighten discover timeout for fast deterministic timeout verification.
	rtr.mu.Lock()
	if oai, ok := rtr.custom["gwslow"].(*OpenAIProvider); ok {
		oai.discoverTimeout = 120 * time.Millisecond
	}
	rtr.mu.Unlock()

	start := time.Now()
	cat := rtr.CatalogModels()
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("expected bounded discovery timeout, took %v", elapsed)
	}
	if len(cat) == 0 {
		t.Fatalf("CatalogModels must return built-ins even when gateways 404 or time out")
	}
	// Verify provider statuses still report configured custom providers cleanly.
	statuses := rtr.ProviderStatuses()
	found404, foundSlow := false, false
	for _, st := range statuses {
		if st.Name == "gw404" && st.Configured {
			found404 = true
		}
		if st.Name == "gwslow" && st.Configured {
			foundSlow = true
		}
	}
	if !found404 || !foundSlow {
		t.Fatalf("expected configured statuses for gw404=%v gwslow=%v", found404, foundSlow)
	}
}

func TestCustomOpenAIProviderParallelProbingAndSingleflight(t *testing.T) {
	var hitsA, hitsB atomic.Int32
	makeSlowGateway := func(counter *atomic.Int32, modelID string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			counter.Add(1)
			time.Sleep(120 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"object":"list","data":[{"id":%q}]}`, modelID)
		}))
	}
	srvA := makeSlowGateway(&hitsA, "alpha-1")
	defer srvA.Close()
	srvB := makeSlowGateway(&hitsB, "beta-1")
	defer srvB.Close()

	cfg := isolatedConfig(t)
	cfg.Providers = []config.ProviderConfig{
		{Name: "gwa", Kind: "openai", BaseURL: srvA.URL + "/v1", APIKey: "sk-a"},
		{Name: "gwb", Kind: "openai", BaseURL: srvB.URL + "/v1", APIKey: "sk-b"},
	}
	rtr := NewRouter(cfg)

	// Launch concurrent callers on cold cache: both gateways must probe in parallel and only once each.
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cat := rtr.CatalogModels()
			foundA, foundB := false, false
			for _, m := range cat {
				if m.ID == "gwa/alpha-1" {
					foundA = true
				}
				if m.ID == "gwb/beta-1" {
					foundB = true
				}
			}
			if !foundA || !foundB {
				t.Errorf("concurrent caller missing discovered models: foundA=%v foundB=%v", foundA, foundB)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	if hitsA.Load() != 1 || hitsB.Load() != 1 {
		t.Fatalf("expected singleflight 1 probe per gateway, got hitsA=%d hitsB=%d", hitsA.Load(), hitsB.Load())
	}
	if elapsed > 230*time.Millisecond {
		t.Logf("parallel probe took %v (expected ~120ms for parallel vs >=240ms sequential)", elapsed)
	}
}

func TestPreferredModelFallsBackToDiscoveredCustomProvider(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"object":"list","data":[
			{"id":"openai/gpt-4.1"},
			{"id":"anthropic/claude-sonnet-4-6"}
		]}`)
	}))
	defer srv.Close()

	cfg := isolatedConfig(t)
	cfg.Providers = []config.ProviderConfig{
		{
			Name:    "mygateway",
			Kind:    "openai",
			BaseURL: srv.URL + "/v1",
			APIKey:  "sk-gw",
		},
		{
			Name:    "unconfigured-gw",
			Kind:    "openai",
			BaseURL: "https://unconfigured.example.invalid/v1",
			APIKey:  "",
		},
	}

	rtr := NewRouter(cfg)

	// 1. Default gemini-4-neon with all built-in keys unset & local offline -> falls back to discovered custom model.
	if got := rtr.PreferredModel("gemini-4-neon"); got != "mygateway/anthropic/claude-sonnet-4-6" {
		t.Fatalf("expected fallback to discovered custom model, got %q", got)
	}

	// 2. Explicit custom provider model on configured gateway is preserved.
	if got := rtr.PreferredModel("mygateway/openai/gpt-4.1"); got != "mygateway/openai/gpt-4.1" {
		t.Fatalf("expected configured custom model preserved, got %q", got)
	}

	// 3. Explicit cfg.Model on custom provider is preserved when PreferredModel("") is called.
	cfg2 := isolatedConfig(t)
	cfg2.Model = "mygateway/openai/gpt-4.1"
	cfg2.Providers = cfg.Providers
	rtr2 := NewRouter(cfg2)
	if got := rtr2.PreferredModel(""); got != "mygateway/openai/gpt-4.1" {
		t.Fatalf("expected cfg.Model custom provider preserved, got %q", got)
	}

	// 4. Model on an unconfigured custom provider falls back to the ready custom provider's discovered model.
	if got := rtr.PreferredModel("unconfigured-gw/some-model"); got != "mygateway/anthropic/claude-sonnet-4-6" {
		t.Fatalf("expected unconfigured custom provider to fall back, got %q", got)
	}
}

func TestFormatProviderLabel(t *testing.T) {
	cases := map[string]string{
		"local":      "Local",
		"mygateway":  "Mygateway",
		"my-gateway": "My-Gateway",
		"my_gateway": "My_Gateway",
		"openrouter": "Openrouter",
		"":           "",
	}
	for in, want := range cases {
		if got := formatProviderLabel(in); got != want {
			t.Errorf("formatProviderLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCustomProviderModelsURLAndItemsCatalog(t *testing.T) {
	var hitPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/cp/v1/models" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"id":"anthropic/claude-sonnet-4-6","max_input_tokens":1000000},{"id":"openai/gpt-5.4"}]}`))
	}))
	defer srv.Close()

	cfg := isolatedConfig(t)
	cfg.Providers = []config.ProviderConfig{
		{
			Name:      "mygw",
			Kind:      "openai",
			BaseURL:   srv.URL + "/v1",
			ModelsURL: srv.URL + "/cp/v1/models",
			APIKey:    "gw-tok-99",
		},
	}
	rtr := NewRouter(cfg)
	models := rtr.CatalogModels()
	if hitPath != "/cp/v1/models" {
		t.Fatalf("expected custom ModelsURL /cp/v1/models to be queried, got %q", hitPath)
	}
	if gotAuth != "Bearer gw-tok-99" {
		t.Fatalf("Authorization=%q, want Bearer gw-tok-99", gotAuth)
	}
	found := map[string]ModelSpec{}
	for _, m := range models {
		found[m.ID] = m
	}
	if m, ok := found["mygw/anthropic/claude-sonnet-4-6"]; !ok || !m.Available || m.ContextWindow != 1000000 {
		t.Fatalf("expected mygw/anthropic/claude-sonnet-4-6 available ctx=1000000, got %+v (ok=%v)", m, ok)
	}
	if m, ok := found["mygw/openai/gpt-5.4"]; !ok || !m.Available {
		t.Fatalf("expected mygw/openai/gpt-5.4 available, got %+v (ok=%v)", m, ok)
	}
}

func TestOpenAIGenerateStreamReadSideDiagnostics(t *testing.T) {
	t.Run("peer_truncated_chunked_eof", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Errorf("ResponseWriter does not support Hijacker")
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Errorf("Hijack: %v", err)
				return
			}
			defer conn.Close()
			frame := "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n"
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(frame), frame)
			_ = rw.Flush()
			// Close TCP connection before writing the terminating 0\r\n\r\n chunk.
		}))
		defer srv.Close()

		p := NewOpenAIProvider("replay", srv.URL+"/v1", func() string { return "sk-test" }, false)
		_, err := p.GenerateStream(context.Background(), GenerateRequest{
			Model: "replay/replay-gpt-5",
			Messages: []store.Message{{
				Role:  "user",
				Parts: []store.MessagePart{{Text: "hello"}},
			}},
		}, StreamCallbacks{})
		if err == nil {
			t.Fatal("expected stream read error on truncated chunked response")
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected errors.Is(err, io.ErrUnexpectedEOF), got: %v", err)
		}
		msg := err.Error()
		for _, want := range []string{
			"status=200",
			"bytes_read=",
			"sse_frames=1",
			"saw_done=false",
			"close_side=peer/upstream closed before stream terminator",
		} {
			if !strings.Contains(msg, want) {
				t.Fatalf("diagnostic error %q missing %q", msg, want)
			}
		}
	})

	t.Run("client_context_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		releaseSrv := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n")
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-releaseSrv:
			}
		}))
		defer func() {
			close(releaseSrv)
			srv.Close()
		}()

		p := NewOpenAIProvider("replay", srv.URL+"/v1", func() string { return "sk-test" }, false)
		_, err := p.GenerateStream(ctx, GenerateRequest{
			Model: "replay/replay-gpt-5",
			Messages: []store.Message{{
				Role:  "user",
				Parts: []store.MessagePart{{Text: "hello"}},
			}},
		}, StreamCallbacks{
			OnTextDelta: func(delta string) {
				cancel()
			},
		})
		if err == nil {
			t.Fatal("expected stream read error when client context is canceled")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected errors.Is(err, context.Canceled), got: %v", err)
		}
		msg := err.Error()
		for _, want := range []string{
			"status=200",
			"sse_frames=1",
			"saw_done=false",
			"close_side=client context closed (context canceled)",
		} {
			if !strings.Contains(msg, want) {
				t.Fatalf("diagnostic error %q missing %q", msg, want)
			}
		}
	})
}
