package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/orchestrator"
	"github.com/tchoi2/tawl/internal/store"
)

func TestRunAttachTarget_RoutesOwningSessionIDToManagedAgentAndFailsClosedOnAmbiguity(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/ses_owned_123":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{
					ID:              "agt_owned_1",
					Name:            "owned-agent",
					Origin:          store.AgentOriginManaged,
					State:           store.AgentStateIdleWarm,
					Harness:         "tawl-native",
					ActiveSessionID: "ses_owned_123",
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_owned_1":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{
					ID:              "agt_owned_1",
					Name:            "owned-agent",
					Origin:          store.AgentOriginManaged,
					State:           store.AgentStateIdleWarm,
					Harness:         "tawl-native",
					ActiveSessionID: "ses_owned_123",
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_owned_1/logs":
			_ = json.NewEncoder(w).Encode(api.AgentLogsResponse{
				AgentID:        "agt_owned_1",
				Name:           "owned-agent",
				State:          store.AgentStateIdleWarm,
				LifecyclePhase: orchestrator.PhaseIdleWarm,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_owned_1/events":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			ev, _ := json.Marshal(orchestrator.AgentStreamEvent{
				Seq:     1,
				Type:    orchestrator.StreamEventLifecycle,
				AgentID: "agt_owned_1",
				Phase:   orchestrator.PhaseIdleWarm,
			})
			_, _ = fmt.Fprintf(w, "id: 1\nevent: agent\ndata: %s\n\n", ev)
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/ambig":
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "ambiguous target \"ambig\": matches agt_1, agt_2"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Owning ses_ ID routes automatically to managed-agent attach!
	var out bytes.Buffer
	if err := runAttachTarget(ctx, cli, "ses_owned_123", true, false, bytes.NewBufferString("/detach\n"), &out); err != nil {
		t.Fatalf("runAttachTarget(ses_owned_123): %v", err)
	}
	if !strings.Contains(out.String(), "Detached from owned-agent (agt_owned_1)") {
		t.Fatalf("expected managed-agent detach message, got:\n%s", out.String())
	}

	// Ambiguous ref (409) MUST fail closed and NEVER fall back to legacy sessions!
	err := runAttachTarget(ctx, cli, "ambig", true, false, bytes.NewBufferString(""), &out)
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous error, got %v", err)
	}
}

func TestRunRemoteOpenAndAttach_WarmOnOpenVsPrompt(t *testing.T) {
	var (
		mu           sync.Mutex
		prewarmCalls int
		spawnReqs    []api.CreateAgentRequest
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents":
			var req api.CreateAgentRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			spawnReqs = append(spawnReqs, req)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.SpawnManagedAgentResponse{
				AgentDetail: store.AgentDetail{
					Agent: store.Agent{
						ID:      "agt_rem_1",
						Name:    "rem-1",
						Origin:  store.AgentOriginManaged,
						State:   store.AgentStateSleeping,
						Harness: "tawl-native",
					},
					Environment: &store.Environment{
						Kind:       store.EnvKindRemoteSandbox,
						DriverName: "remote-drv",
					},
				},
				DirtyCheckoutNotice: "local checkout has uncommitted changes; only committed HEAD goes remote",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_rem_1/prewarm":
			mu.Lock()
			prewarmCalls++
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(orchestrator.PrewarmResult{
				AgentID: "agt_rem_1",
				Status:  "prewarming",
				Phase:   orchestrator.PhaseBooting,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_rem_1":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{
					ID:      "agt_rem_1",
					Name:    "rem-1",
					Origin:  store.AgentOriginManaged,
					State:   store.AgentStateSleeping,
					Harness: "tawl-native",
				},
				Environment: &store.Environment{
					Kind:       store.EnvKindRemoteSandbox,
					DriverName: "remote-drv",
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_rem_1/logs":
			_ = json.NewEncoder(w).Encode(api.AgentLogsResponse{
				AgentID:        "agt_rem_1",
				LifecyclePhase: orchestrator.PhaseBooting,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_rem_1/events":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			ev, _ := json.Marshal(orchestrator.AgentStreamEvent{
				Seq:     1,
				Type:    orchestrator.StreamEventLifecycle,
				AgentID: "agt_rem_1",
				Phase:   orchestrator.PhaseBooting,
			})
			_, _ = fmt.Fprintf(w, "id: 1\nevent: agent\ndata: %s\n\n", ev)
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	cli := api.NewRemoteClient(ts.URL, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Without prompt -> MUST call daemon-owned /prewarm and print dirty checkout notice.
	var out1, err1 bytes.Buffer
	if err := runRemoteOpenAndAttach(ctx, cli, remoteOpenOptions{
		WorkDir: "/tmp/repo",
		Inline:  true,
		In:      bytes.NewBufferString("/detach\n"),
		Out:     &out1,
		ErrOut:  &err1,
	}); err != nil {
		t.Fatalf("runRemoteOpenAndAttach(no prompt): %v", err)
	}
	if !strings.Contains(err1.String(), "only committed HEAD goes remote") {
		t.Fatalf("missing dirty checkout notice in stderr: %q", err1.String())
	}

	// With prompt -> MUST NOT call /prewarm separately (founding prompt starts turn directly).
	var out2, err2 bytes.Buffer
	if err := runRemoteOpenAndAttach(ctx, cli, remoteOpenOptions{
		WorkDir: "/tmp/repo",
		Prompt:  "run tests",
		Inline:  true,
		In:      bytes.NewBufferString("/detach\n"),
		Out:     &out2,
		ErrOut:  &err2,
	}); err != nil {
		t.Fatalf("runRemoteOpenAndAttach(with prompt): %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if prewarmCalls != 1 {
		t.Fatalf("prewarmCalls=%d want 1 (only when prompt is empty)", prewarmCalls)
	}
	if len(spawnReqs) != 2 || !spawnReqs[0].Remote || spawnReqs[1].Prompt != "run tests" {
		t.Fatalf("unexpected spawnReqs: %+v", spawnReqs)
	}
}

func TestWriteInspectText_SanitizesTerminalAndBidiControls(t *testing.T) {
	var buf bytes.Buffer
	writeInspectText(&buf, api.InspectResponse{
		Session: store.SessionIndexRow{
			ID:    "ses_1",
			Title: "bad_\u202egnp.exe",
		},
		Messages: []store.Message{
			{
				Role: "model",
				Parts: []store.MessagePart{
					{Text: "hello \x1b]52;c;YQ==\x07 \u2066hidden\u2069 \u202erlo"},
				},
			},
		},
	})
	out := buf.String()
	for _, raw := range []string{"\x1b]52;", "\u202e", "\u2066", "\u2069"} {
		if strings.Contains(out, raw) {
			t.Fatalf("writeInspectText leaked raw control %q:\n%s", raw, out)
		}
	}
	if !strings.Contains(out, `\u202e`) || !strings.Contains(out, `\u2066hidden\u2069`) {
		t.Fatalf("writeInspectText did not escape bidi controls:\n%s", out)
	}
}
