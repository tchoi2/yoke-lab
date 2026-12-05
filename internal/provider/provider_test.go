package provider

import (
	"context"
	"fmt"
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
