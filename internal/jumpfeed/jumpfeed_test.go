package jumpfeed

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/discovery"
	"github.com/tchoi2/tawl/internal/store"
)

func TestLineFormatting(t *testing.T) {
	tl := FromTawl("devbox", []store.SessionIndexRow{{ID: "s1", Title: "fix\tbug", WorktreeBranch: "feat/x", ActiveStatus: "running", UpdatedAt: "2026-12-06T10:00:00Z"}})
	if got := tl[0].String(); got != "◆\tfix bug [feat/x]\ttawl:devbox:s1\trunning\tdevbox" {
		t.Fatalf("tawl line %q", got)
	}
	cl := FromExternal("devbox", []discovery.ExternalSession{
		{Harness: "claude-code", ID: "c1", Name: "cc-one", Status: "idle", TmuxTarget: "myrepo:@1.%2"},
		{Harness: "claude-code", ID: "c2", Name: "cc-win", Status: "idle", TmuxTarget: "myrepo:@42"},
		{Harness: "claude-code", ID: "c3", Name: "cc-sess", Status: "idle", TmuxTarget: "work"},
		{Harness: "claude-code", ID: "c4", Cwd: "/w/myrepo", Status: "busy"},
		{Harness: "claude-code", ID: "c5", Name: "cc-wait", Status: "waiting", WaitingFor: "permission prompt", TmuxTarget: "myrepo:@1.%5"},
		{Harness: "claude-code", ID: "c6", Name: "cc-wait-bare", Status: "waiting", TmuxTarget: "myrepo:@1.%6"},
		{Harness: "claude-code", ID: "c7", Name: "worker-1", Status: "idle", Entrypoint: "sdk-cli", Headless: true, TmuxTarget: "myrepo:@1.%9"},
	})
	if len(cl) != 6 {
		t.Fatalf("expected headless session skipped by default, got %d lines: %+v", len(cl), cl)
	}
	want := []string{
		"✳\tcc-one\ttmux:%2\tidle\tdevbox",
		"✳\tcc-win\ttmux:@42\tidle\tdevbox",
		"✳\tcc-sess\ttmux:work\tidle\tdevbox",
		"✳\tmyrepo\tcc:devbox:c4\tbusy\tdevbox",
		"✳\tcc-wait\ttmux:%5\twaiting:permission prompt\tdevbox",
		"✳\tcc-wait-bare\ttmux:%6\twaiting\tdevbox",
	}
	for i, w := range want {
		if got := cl[i].String(); got != w {
			t.Fatalf("line[%d]=%q want %q", i, got, w)
		}
	}
}

func TestFromExternalFixturesAndHeadlessOption(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".claude", "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fixtures := map[string]string{
		"101.json": `{"pid":101,"sessionId":"s-idle","cwd":"/w/myrepo","kind":"interactive","entrypoint":"cli","tmux":"myrepo:@1.%2","name":"feature-x","status":"idle","updatedAt":1796450686963}`,
		"102.json": `{"pid":102,"sessionId":"s-wait","cwd":"/w/myrepo","kind":"interactive","entrypoint":"cli","tmux":"myrepo:@1.%3","name":"feature-y","status":"waiting","waitingFor":"permission prompt","updatedAt":1796450686962}`,
		"103.json": `{"pid":103,"sessionId":"s-sdk","cwd":"/w/myrepo","kind":"interactive","entrypoint":"sdk-cli","tmux":"myrepo:@1.%9","name":"worker-1","status":"busy","updatedAt":1796450686961}`,
	}
	for name, body := range fixtures {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ext, err := discovery.DiscoverClaudeCode(home, func(int) bool { return true })
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name            string
		includeHeadless bool
		wantLines       []string
	}{
		{
			name:            "default skips sdk-cli headless",
			includeHeadless: false,
			wantLines: []string{
				"✳\tfeature-x\ttmux:%2\tidle\tdevbox",
				"✳\tfeature-y\ttmux:%3\twaiting:permission prompt\tdevbox",
			},
		},
		{
			name:            "includeHeadless renders cc target and headless status",
			includeHeadless: true,
			wantLines: []string{
				"✳\tfeature-x\ttmux:%2\tidle\tdevbox",
				"✳\tfeature-y\ttmux:%3\twaiting:permission prompt\tdevbox",
				"✳\tworker-1\tcc:devbox:s-sdk\theadless\tdevbox",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := FromExternal("devbox", ext, Options{IncludeHeadless: tc.includeHeadless})
			if len(lines) != len(tc.wantLines) {
				t.Fatalf("got %d lines (%+v), want %d", len(lines), lines, len(tc.wantLines))
			}
			for i, w := range tc.wantLines {
				if got := lines[i].String(); got != w {
					t.Fatalf("line[%d]=%q want %q", i, got, w)
				}
			}
		})
	}
}

func TestCollectMergesAndReportsErrors(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sessions":
			_ = json.NewEncoder(w).Encode([]store.SessionIndexRow{{ID: "s1", Title: "a", UpdatedAt: "2026-12-06T10:00:00Z"}})
		case "/v1/external-sessions":
			_ = json.NewEncoder(w).Encode([]discovery.ExternalSession{
				{Harness: "claude-code", ID: "c1", Name: "b", Status: "waiting", WaitingFor: "permission prompt", TmuxTarget: "myrepo:@1.%2", UpdatedAt: time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)},
				{Harness: "claude-code", ID: "c2", Name: "worker-1", Status: "idle", Entrypoint: "sdk-cli", Headless: true, TmuxTarget: "myrepo:@1.%9", UpdatedAt: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)},
			})
		}
	}))
	defer ok.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 401) }))
	defer bad.Close()

	sources := []Source{
		{Host: "devbox", Client: api.NewRemoteClient(ok.URL, "")},
		{Host: "laptop", Client: api.NewRemoteClient(bad.URL, "")},
	}

	// Default Collect skips headless session c2
	lines, errs := Collect(context.Background(), sources, 2*time.Second)
	if len(lines) != 2 || !strings.HasPrefix(lines[0].String(), "✳\tb\ttmux:%2\twaiting:permission prompt\tdevbox") {
		t.Fatalf("want interactive cc (newer) first and headless skipped, got %+v", lines)
	}
	if errs["laptop"] == nil || errs["devbox"] != nil {
		t.Fatalf("errs=%v", errs)
	}

	// Collect with IncludeHeadless includes c2 with cc: target and headless status
	allLines, _ := Collect(context.Background(), sources, 2*time.Second, Options{IncludeHeadless: true})
	if len(allLines) != 3 || allLines[0].String() != "✳\tworker-1\tcc:devbox:c2\theadless\tdevbox" {
		t.Fatalf("want headless worker first with cc target and headless status, got %+v", allLines)
	}
}
