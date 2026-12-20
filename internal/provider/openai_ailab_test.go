package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tchoi2/yoke/internal/store"
)

func TestOpenAIQwenCoderVisionGuardAndSampling(t *testing.T) {
	var seenModels []string
	var seenBodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if m, ok := body["model"].(string); ok {
			seenModels = append(seenModels, m)
		}
		seenBodies = append(seenBodies, body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\ndata: [DONE]\n\n"))
	}))
	defer srv.Close()

	p := NewOpenAIProvider("local", srv.URL, func() string { return "sk-test" }, true)

	// 1. Text-only turn on qwen3-coder stays on qwen3-coder.
	_, err := p.GenerateStream(context.Background(), GenerateRequest{
		Model:  "qwen3-coder",
		Effort: "high",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "write go"}}},
		},
	}, StreamCallbacks{})
	if err != nil {
		t.Fatalf("text turn failed: %v", err)
	}

	// 2. Multimodal image turn on qwen3-coder auto-reroutes to qwen3-moe.
	_, err = p.GenerateStream(context.Background(), GenerateRequest{
		Model:  "qwen3-coder",
		Effort: "high",
		BlobResolver: func(_ string) (string, []byte, error) {
			return "image/png", []byte("fakeimg"), nil
		},
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{
				{Text: "read this receipt"},
				{BlobRef: &store.InlineBlobRef{SHA256: "abc123", MimeType: "image/png"}},
			}},
		},
	}, StreamCallbacks{})
	if err != nil {
		t.Fatalf("vision turn failed: %v", err)
	}

	if len(seenModels) != 2 || seenModels[0] != "qwen3-coder" || seenModels[1] != "qwen3-moe" {
		t.Fatalf("expected models [qwen3-coder, qwen3-moe], got %v", seenModels)
	}
	if _, ok := seenBodies[0]["chat_template_kwargs"]; !ok {
		t.Fatalf("expected Qwen chat_template_kwargs for effort=high, got %+v", seenBodies[0])
	}
}
