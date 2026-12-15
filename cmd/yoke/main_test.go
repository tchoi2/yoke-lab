package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/discovery"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestExtractGlobalFlags(t *testing.T) {
	cases := []struct {
		in     []string
		server string
		rest   []string
	}{
		{[]string{"--server", "https://h:7070", "sessions", "ls"}, "https://h:7070", []string{"sessions", "ls"}},
		{[]string{"--server=https://h:7070", "sessions"}, "https://h:7070", []string{"sessions"}},
		{[]string{"sessions", "ls"}, "", []string{"sessions", "ls"}},
	}
	for _, c := range cases {
		s, r := extractGlobalFlags(c.in)
		if s != c.server || !reflect.DeepEqual(r, c.rest) {
			t.Errorf("extractGlobalFlags(%v)=%q,%v", c.in, s, r)
		}
	}
}

func TestNewClientRemoteSkipsDaemon(t *testing.T) {
	cfg := config.Default()
	cfg.Server = "https://devbox.example.ts.net:7070"
	cfg.AuthToken = "tok"
	cli, err := newClient(context.Background(), cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cli.Target() != "https://devbox.example.ts.net:7070" {
		t.Fatalf("Target=%q", cli.Target())
	}
}

func TestServerFlagRejectedForLocalOnlyCommands(t *testing.T) {
	for _, cmd := range []string{"serve", "acp", "install", "uninstall", "setup"} {
		err := run([]string{"--server", "https://h:7070", cmd})
		if err == nil || !strings.Contains(err.Error(), "--server is not supported for") {
			t.Errorf("cmd %s: expected unsupported error, got %v", cmd, err)
		}
	}
}

func TestHostLabel(t *testing.T) {
	if got := hostLabel("https://devbox.tail1234.ts.net:7070"); got != "devbox.tail1234.ts.net" {
		t.Fatalf("hostLabel=%q", got)
	}
	if got := hostLabel("http://127.0.0.1:47171"); got != "127.0.0.1" {
		t.Fatalf("hostLabel=%q", got)
	}
	if got := hostLabel(""); got == "" {
		t.Fatalf("expected non-empty local hostname")
	}
}

func TestWriteInspectTextFailedRuns(t *testing.T) {
	base := api.InspectResponse{
		Session: store.SessionIndexRow{ID: "demo", Title: "demo", Kind: store.KindStandard, Cwd: "/tmp"},
		Config:  store.SessionConfig{Model: "gemini-4-neon", Effort: "high"},
		Derived: store.DerivedSessionState{UIState: "idle", IsSettled: true},
		Messages: []store.Message{
			{Role: "user", RunID: "run_b", CreatedAt: "2026-12-07T01:00:00Z", Parts: []store.MessagePart{{Text: "hello"}}},
		},
	}

	var buf bytes.Buffer
	writeInspectText(&buf, base)
	if strings.Contains(buf.String(), "Failed runs") {
		t.Fatalf("did not expect Failed runs section when empty, got:\n%s", buf.String())
	}

	base.FailedRuns = map[string]string{
		"run_b": "gemini HTTP 403: RBAC: access denied",
		"run_a": "context deadline exceeded",
	}
	buf.Reset()
	writeInspectText(&buf, base)
	out := buf.String()
	if !strings.Contains(out, "Failed runs:") {
		t.Fatalf("expected Failed runs header, got:\n%s", out)
	}
	idxA := strings.Index(out, "run_a: context deadline exceeded")
	idxB := strings.Index(out, "run_b: gemini HTTP 403: RBAC: access denied")
	if idxA < 0 || idxB < 0 || idxA > idxB {
		t.Fatalf("expected sorted failed runs in output, got:\n%s", out)
	}
}

func TestWriteSessionsTableHeadless(t *testing.T) {
	rows := []store.SessionIndexRow{
		{ID: "s1", Kind: store.KindStandard, ActiveStatus: "idle", Title: "feature-x"},
	}
	ext := []discovery.ExternalSession{
		{Harness: "claude-code", ID: "c-int", Name: "interactive-1", Status: "idle", Entrypoint: "cli", Headless: false, TmuxTarget: "myrepo:@1.%2"},
		{Harness: "claude-code", ID: "c-sdk", Name: "worker-1", Status: "idle", Entrypoint: "sdk-cli", Headless: true, TmuxTarget: "myrepo:@1.%9"},
	}

	var buf bytes.Buffer
	writeSessionsTable(&buf, "devbox", rows, ext, false)
	out := buf.String()
	if strings.Contains(out, "c-sdk") || strings.Contains(out, "headless") {
		t.Fatalf("did not expect headless rows when includeHeadless=false:\n%s", out)
	}
	if !strings.Contains(out, "feature-x") {
		t.Fatalf("expected yoke session row:\n%s", out)
	}

	buf.Reset()
	writeSessionsTable(&buf, "devbox", rows, ext, true)
	out = buf.String()
	if !strings.Contains(out, "cc:devbox:c-sdk") || !strings.Contains(out, "headless") || !strings.Contains(out, "worker-1") {
		t.Fatalf("expected headless row with cc target and headless status:\n%s", out)
	}
	if strings.Contains(out, "myrepo:@1.%9") || strings.Contains(out, "%9") {
		t.Fatalf("headless row must not render inherited tmux target:\n%s", out)
	}
	if strings.Contains(out, "interactive-1") {
		t.Fatalf("did not expect non-headless external session in table format:\n%s", out)
	}
}

func TestCmdSessionsCreateKindAndParent(t *testing.T) {
	var createdReqs []sessionmanager.CreateSessionReq
	existing := map[string]bool{"lead": true}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/sessions/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/sessions/")
			if !existing[id] {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "session not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(api.InspectResponse{
				Session: store.SessionIndexRow{SessionMeta: store.SessionMeta{ID: id, Title: id, Kind: store.KindStandard}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sessions":
			var req sessionmanager.CreateSessionReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			createdReqs = append(createdReqs, req)
			existing[req.ID] = true
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(store.SessionMeta{
				ID:              req.ID,
				Title:           req.Title,
				Kind:            req.Kind,
				ParentSessionID: req.ParentSessionID,
				Cwd:             req.Cwd,
			})
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer ts.Close()

	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")

	// Invalid --kind rejected.
	if err := run([]string{"sessions", "create", "--kind", "bogus", "--cwd", tmp}); err == nil {
		t.Fatal("expected error for invalid --kind")
	}

	// Worker without --parent rejected.
	if err := run([]string{"sessions", "create", "--kind", "worker", "--id", "w-orphan", "--cwd", tmp}); err == nil {
		t.Fatal("expected error when --kind worker omits --parent")
	}

	// Non-existent --parent rejected.
	if err := run([]string{"sessions", "create", "--kind", "worker", "--parent", "missing-lead", "--id", "w-bad", "--cwd", tmp}); err == nil {
		t.Fatal("expected error when --parent does not exist")
	}

	// Valid worker under existing parent succeeds and forwards kind + parent_session_id.
	if err := run([]string{"sessions", "create", "--kind", "worker", "--parent", "lead", "--id", "worker-1", "--title", "Worker One", "--cwd", tmp}); err != nil {
		t.Fatalf("valid worker create failed: %v", err)
	}
	if len(createdReqs) != 1 {
		t.Fatalf("expected 1 POST /v1/sessions, got %d", len(createdReqs))
	}
	got := createdReqs[0]
	if got.ID != "worker-1" || got.Kind != store.KindWorker || got.ParentSessionID != "lead" {
		t.Fatalf("unexpected CreateSessionReq: %+v", got)
	}
}
