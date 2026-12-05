package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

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

func containsStr(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
