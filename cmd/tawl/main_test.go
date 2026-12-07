package main

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/config"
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
