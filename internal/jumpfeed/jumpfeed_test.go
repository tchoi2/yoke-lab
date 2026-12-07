package jumpfeed

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
		{Harness: "claude-code", ID: "c1", Name: "cc-one", Status: "idle", TmuxTarget: "⑂ repo a:@1.%2"},
		{Harness: "claude-code", ID: "c2", Name: "cc-win", Status: "idle", TmuxTarget: "⑂ repo a:@42"},
		{Harness: "claude-code", ID: "c3", Name: "cc-sess", Status: "idle", TmuxTarget: "0-lab"},
		{Harness: "claude-code", ID: "c4", Cwd: "/w/proj", Status: "busy"},
	})
	if got := cl[0].String(); got != "✳\tcc-one\ttmux:%2\tidle\tdevbox" {
		t.Fatalf("cc pane line %q", got)
	}
	if got := cl[1].String(); got != "✳\tcc-win\ttmux:@42\tidle\tdevbox" {
		t.Fatalf("cc window line %q", got)
	}
	if got := cl[2].String(); got != "✳\tcc-sess\ttmux:0-lab\tidle\tdevbox" {
		t.Fatalf("cc session line %q", got)
	}
	if got := cl[3].String(); got != "✳\tproj\tcc:devbox:c4\tbusy\tdevbox" {
		t.Fatalf("cc no-tmux line %q", got)
	}
}

func TestCollectMergesAndReportsErrors(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sessions":
			_ = json.NewEncoder(w).Encode([]store.SessionIndexRow{{ID: "s1", Title: "a", UpdatedAt: "2026-12-06T10:00:00Z"}})
		case "/v1/external-sessions":
			_ = json.NewEncoder(w).Encode([]discovery.ExternalSession{{Harness: "claude-code", ID: "c1", Name: "b", UpdatedAt: time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)}})
		}
	}))
	defer ok.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 401) }))
	defer bad.Close()

	lines, errs := Collect(context.Background(), []Source{
		{Host: "devbox", Client: api.NewRemoteClient(ok.URL, "")},
		{Host: "laptop", Client: api.NewRemoteClient(bad.URL, "")},
	}, 2*time.Second)
	if len(lines) != 2 || !strings.HasPrefix(lines[0].String(), "✳\tb") {
		t.Fatalf("want cc (newer) first, got %+v", lines)
	}
	if errs["laptop"] == nil || errs["devbox"] != nil {
		t.Fatalf("errs=%v", errs)
	}
}
