package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/engine"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestRemoteClientSendsBearerAndUsesBaseURL(t *testing.T) {
	var gotAuth, gotPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode([]store.SessionIndexRow{{ID: "abc", Title: "t"}})
	}))
	defer ts.Close()

	cli := NewRemoteClient(ts.URL+"/", "tok123")
	rows, err := cli.ListSessions(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok123" {
		t.Fatalf("Authorization=%q", gotAuth)
	}
	if gotPath != "/v1/sessions" {
		t.Fatalf("path=%q", gotPath)
	}
	if len(rows) != 1 || rows[0].ID != "abc" {
		t.Fatalf("rows=%+v", rows)
	}
	if cli.Target() != ts.URL {
		t.Fatalf("Target=%q", cli.Target())
	}
}

func TestRemoteClientSSEUsesBaseURL(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sessions/s1/events" || r.Header.Get("Authorization") != "Bearer k" {
			http.Error(w, "bad", 400)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"type\":\"x\"}\n\n"))
	}))
	defer ts.Close()

	n := 0
	err := NewRemoteClient(ts.URL, "k").StreamEvents(context.Background(), "s1", func(ev engine.Event) { n++ })
	if err != nil || n != 1 {
		t.Fatalf("err=%v n=%d", err, n)
	}
}

type noopProv struct{}

func (noopProv) ContextWindow(string) int { return 1_048_576 }
func (noopProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}

func TestListExternalSessionsEndpoint(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("YOKE_HOME", filepath.Join(home, "yoke"))

	sessDir := filepath.Join(home, ".claude", "sessions")
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	body := fmt.Sprintf(`{"pid":%d,"sessionId":"cc-live-1","cwd":"/work/myrepo","kind":"interactive","entrypoint":"cli","tmux":"myrepo:@1.%%2","name":"my-cc","status":"waiting","waitingFor":"permission prompt","updatedAt":1796450686961}`, pid)
	if err := os.WriteFile(filepath.Join(sessDir, fmt.Sprintf("%d.json", pid)), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sdkBody := fmt.Sprintf(`{"pid":%d,"sessionId":"cc-sdk-1","cwd":"/work/myrepo","kind":"interactive","entrypoint":"sdk-cli","tmux":"myrepo:@1.%%9","name":"worker-1","status":"idle","updatedAt":1796450686960}`, pid)
	if err := os.WriteFile(filepath.Join(sessDir, fmt.Sprintf("%d-sdk.json", pid)), []byte(sdkBody), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.DataDir = filepath.Join(home, "data")
	cfg.SocketPath = filepath.Join(home, "api.sock")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	srv := NewServer(mgr, cfg.SocketPath)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Verify raw JSON omitempty behavior directly on GET /v1/external-sessions.
	resp, err := http.Get(ts.URL + "/v1/external-sessions")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var raw []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 {
		t.Fatalf("expected 2 raw external sessions, got %d: %+v", len(raw), raw)
	}
	if _, hasHeadless := raw[0]["headless"]; hasHeadless {
		t.Fatalf("expected false headless field to be omitted via omitempty, got %+v", raw[0])
	}
	if raw[0]["waiting_for"] != "permission prompt" || raw[0]["entrypoint"] != "cli" {
		t.Fatalf("unexpected raw[0]: %+v", raw[0])
	}
	if raw[1]["headless"] != true || raw[1]["entrypoint"] != "sdk-cli" {
		t.Fatalf("unexpected raw[1]: %+v", raw[1])
	}
	if _, hasWaiting := raw[1]["waiting_for"]; hasWaiting {
		t.Fatalf("expected empty waiting_for to be omitted via omitempty, got %+v", raw[1])
	}

	cli := NewRemoteClient(ts.URL, "")
	got, err := cli.ListExternalSessions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "cc-live-1" || got[0].PID != pid || got[0].Name != "my-cc" ||
		got[0].Entrypoint != "cli" || got[0].WaitingFor != "permission prompt" || got[0].Headless {
		t.Fatalf("unexpected external sessions[0]: %+v", got)
	}
	if got[1].ID != "cc-sdk-1" || got[1].Entrypoint != "sdk-cli" || !got[1].Headless {
		t.Fatalf("unexpected external sessions[1]: %+v", got[1])
	}
}
