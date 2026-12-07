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

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/engine"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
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
	t.Setenv("TAWL_HOME", filepath.Join(home, "tawl"))

	sessDir := filepath.Join(home, ".claude", "sessions")
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	body := fmt.Sprintf(`{"pid":%d,"sessionId":"cc-live-1","cwd":"/work/repo","kind":"interactive","tmux":"⑂ repo main:@1.%%2","name":"my-cc","status":"idle","updatedAt":1796450686961}`, pid)
	if err := os.WriteFile(filepath.Join(sessDir, fmt.Sprintf("%d.json", pid)), []byte(body), 0o600); err != nil {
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

	cli := NewRemoteClient(ts.URL, "")
	got, err := cli.ListExternalSessions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "cc-live-1" || got[0].PID != pid || got[0].Name != "my-cc" {
		t.Fatalf("unexpected external sessions: %+v", got)
	}
}
