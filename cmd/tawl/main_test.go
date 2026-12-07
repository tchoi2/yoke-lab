package main

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/store"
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
