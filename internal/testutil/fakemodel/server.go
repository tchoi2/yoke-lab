package fakemodel

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// Server is a deterministic OpenAI-compatible loopback HTTP server for tests and demos.
type Server struct {
	ln   net.Listener
	srv  *http.Server
	base string
}

// NewHandler returns an http.Handler implementing GET /v1/models and streaming POST /v1/chat/completions.
func NewHandler(modelID, reply string) http.Handler {
	if strings.TrimSpace(modelID) == "" {
		modelID = "demo"
	}
	if strings.TrimSpace(reply) == "" {
		reply = "Release notes drafted."
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "list",
			"data": []map[string]any{
				{
					"id":             modelID,
					"object":         "model",
					"context_window": 131072,
					"status":         map[string]string{"value": "loaded"},
				},
			},
		})
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		text := reply
		if strings.Contains(string(rawBody), "[WORKER COMPLETED:") {
			text = "Acknowledged worker report."
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		chunk1, _ := json.Marshal(map[string]any{
			"id":     "chatcmpl-demo",
			"object": "chat.completion.chunk",
			"model":  modelID,
			"choices": []map[string]any{
				{
					"index":         0,
					"delta":         map[string]string{"role": "assistant", "content": text},
					"finish_reason": nil,
				},
			},
		})
		chunk2, _ := json.Marshal(map[string]any{
			"id":     "chatcmpl-demo",
			"object": "chat.completion.chunk",
			"model":  modelID,
			"choices": []map[string]any{
				{
					"index":         0,
					"delta":         map[string]string{},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]int{
				"prompt_tokens":     16,
				"completion_tokens": 6,
			},
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", chunk1, chunk2)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})
	return mux
}

// Start binds addr (e.g. "127.0.0.1:0") and serves the fake model until Close is called.
func Start(addr, modelID, reply string) (*Server, error) {
	if strings.TrimSpace(addr) == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: NewHandler(modelID, reply)}
	go func() {
		_ = srv.Serve(ln)
	}()
	return &Server{
		ln:   ln,
		srv:  srv,
		base: fmt.Sprintf("http://%s/v1", ln.Addr().String()),
	}, nil
}

// URL returns the OpenAI-compatible base URL (e.g. "http://127.0.0.1:<port>/v1").
func (s *Server) URL() string { return s.base }

// Close shuts down the fake model server.
func (s *Server) Close() error {
	if s == nil || s.srv == nil {
		return nil
	}
	return s.srv.Close()
}
