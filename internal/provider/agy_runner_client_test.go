package provider

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/store"
)

func TestAgyRunnerSocketProviderStream(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "runner.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var seenModel string
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"ok"}`))
				return
			}
			if r.URL.Path == "/turn" {
				var req map[string]any
				_ = json.NewDecoder(r.Body).Decode(&req)
				seenModel, _ = req["model"].(string)
				w.Header().Set("Content-Type", "application/x-ndjson")
				_, _ = w.Write([]byte("{\"event\":\"step\",\"step_update\":{\"step_type\":\"text\",\"text_delta\":\"Hello \"}}\n"))
				_, _ = w.Write([]byte("{\"event\":\"step\",\"step_update\":{\"step_type\":\"text\",\"text_delta\":\"Ultra!\"}}\n"))
				_, _ = w.Write([]byte("{\"event\":\"result\",\"result\":{\"status\":\"ok\",\"response\":\"Hello Ultra!\",\"usage\":{\"input_tokens\":12,\"output_tokens\":4}}}\n"))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	p := NewAgyCLIProvider(func() bool { return true })
	p.RunnerSocketFn = func() string { return sock }

	ok, detail := p.IsReady()
	if !ok || !strings.Contains(detail, "isolated agy-runner") {
		t.Fatalf("expected runner ready, got ok=%v detail=%q", ok, detail)
	}

	var streamed strings.Builder
	res, err := p.GenerateStream(context.Background(), GenerateRequest{
		Model:  "agy/gemini-4-neon",
		Effort: "high",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "hi"}}},
		},
	}, StreamCallbacks{
		OnTextDelta: func(d string) { streamed.WriteString(d) },
	})
	if err != nil {
		t.Fatalf("GenerateStream via runner failed: %v", err)
	}
	if seenModel != "gemini-4-neon-high" {
		t.Fatalf("expected wire model gemini-4-neon-high, got %q", seenModel)
	}
	if streamed.String() != "Hello Ultra!" || len(res.Parts) != 1 || res.Parts[0].Text != "Hello Ultra!" {
		t.Fatalf("unexpected stream/result: streamed=%q parts=%+v", streamed.String(), res.Parts)
	}
	if res.PricingKind != PricingCapacityBilled {
		t.Fatalf("expected PricingCapacityBilled, got %q", res.PricingKind)
	}
	_ = os.Remove(sock)
}
