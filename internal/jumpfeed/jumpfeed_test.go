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
	"github.com/tchoi2/tawl/internal/topology"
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

func TestFromExternalAgentsAndStrictDedup(t *testing.T) {
	t1 := "2026-12-07T12:00:00Z"
	t2 := "2026-12-07T12:01:00Z"
	t3 := "2026-12-07T12:02:00Z"

	lines := FromExternalAgents("devbox", []store.ExternalProcessView{
		// Local host with tmux pane -> tmux:%42
		{AgentID: "a-codex-local", Name: "Codex Local", Harness: "codex", State: store.AgentStateActive, Host: "devbox", TmuxTarget: "%42", WorktreeBranch: "feat/a", LastSeenAt: t3},
		// Empty host (local) with compound tmux target -> tmux:%7
		{AgentID: "a-cc-local", Name: "CC Registered", Harness: "claude-code", State: store.AgentStateIdle, Host: "", TmuxTarget: "repo:@1.%7", NativeSessionID: "cc-dup-1", LastSeenAt: t2},
		// Remote host WITH tmux_target -> MUST NOT emit local tmux target! Must emit <harness>:<host>:<id>
		{AgentID: "a-remote", Name: "OpenCode Remote", Harness: "opencode", State: store.AgentStateActive, Host: "gpu-box", TmuxTarget: "%99", LastSeenAt: t1},
		// Local host WITHOUT tmux_target -> <harness>:<host>:<id>
		{AgentID: "a-notmux", Harness: "codex", Cwd: "/w/proj", State: store.AgentStateActive, Host: "devbox", LastSeenAt: t1},
	})
	want := []string{
		"◇\tCodex Local [feat/a]\ttmux:%42\tactive\tdevbox",
		"✳\tCC Registered\ttmux:%7\tidle\tdevbox",
		"◇\tOpenCode Remote\topencode:gpu-box:a-remote\tactive\tgpu-box",
		"◇\tproj\tcodex:devbox:a-notmux\tactive\tdevbox",
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d lines (%+v), want %d", len(lines), lines, len(want))
	}
	for i, w := range want {
		if got := lines[i].String(); got != w {
			t.Fatalf("line[%d]=%q want %q", i, got, w)
		}
	}

	// Collect deduplicates DiscoverClaudeCode strictly on (harness, native_session_id).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sessions":
			_ = json.NewEncoder(w).Encode([]store.SessionIndexRow{
				{SessionMeta: store.SessionMeta{ID: "lead", Title: "Lead", UpdatedAt: "2026-12-07T11:00:00Z"}, ActiveStatus: "idle"},
			})
		case "/v1/external-agents":
			_ = json.NewEncoder(w).Encode([]store.ExternalProcessView{
				// Registered claude-code matching cc-1 -> MUST dedup discovered cc-1
				{AgentID: "ext-cc", Name: "CC Reg", Harness: "claude-code", State: store.AgentStateActive, Host: "devbox", TmuxTarget: "%10", NativeSessionID: "cc-1", LastSeenAt: "2026-12-07T12:05:00Z"},
				// Registered codex with native_session_id == "cc-2" -> MUST NOT dedup discovered claude-code cc-2!
				{AgentID: "ext-codex", Name: "Codex SameID", Harness: "codex", State: store.AgentStateActive, Host: "devbox", TmuxTarget: "%11", NativeSessionID: "cc-2", LastSeenAt: "2026-12-07T12:04:00Z"},
				// Registered claude-code with EMPTY native_session_id -> MUST NOT dedup any discovered session!
				{AgentID: "ext-cc-nonative", Name: "CC NoNative", Harness: "claude-code", State: store.AgentStateActive, Host: "devbox", NativeSessionID: "", LastSeenAt: "2026-12-07T12:03:00Z"},
			})
		case "/v1/external-sessions":
			_ = json.NewEncoder(w).Encode([]discovery.ExternalSession{
				{Harness: "claude-code", ID: "cc-1", Name: "CC Discovered Dup", Status: "idle", TmuxTarget: "repo:@1.%10", UpdatedAt: time.Date(2026, 12, 7, 12, 2, 0, 0, time.UTC)},
				{Harness: "claude-code", ID: "cc-2", Name: "CC Unregistered SameID", Status: "idle", TmuxTarget: "repo:@1.%20", UpdatedAt: time.Date(2026, 12, 7, 12, 1, 0, 0, time.UTC)},
			})
		}
	}))
	defer srv.Close()

	collected, errs := Collect(context.Background(), []Source{{Host: "devbox", Client: api.NewRemoteClient(srv.URL, "")}}, 2*time.Second)
	if len(errs) != 0 {
		t.Fatalf("unexpected collect errs: %v", errs)
	}
	// Expect 5 lines: lead + ext-cc + ext-codex + ext-cc-nonative + discovered cc-2 (discovered cc-1 deduplicated!)
	if len(collected) != 5 {
		t.Fatalf("expected 5 lines after dedup, got %d:\n%v", len(collected), collected)
	}
	for _, l := range collected {
		if l.Label == "CC Discovered Dup" {
			t.Fatalf("discovered claude-code session cc-1 should have been deduplicated: %+v", collected)
		}
	}
	sawCC2 := false
	for _, l := range collected {
		if l.Label == "CC Unregistered SameID" && l.Target == "tmux:%20" {
			sawCC2 = true
		}
	}
	if !sawCC2 {
		t.Fatalf("expected discovered cc-2 NOT to be deduplicated by codex agent with same native_session_id: %+v", collected)
	}
}

func TestPaneLocationsEnrichmentAndBackwardsCompat(t *testing.T) {
	locs := PaneLocationsFromPanes([]topology.TmuxPane{
		{SessionName: "work - api", WindowIndex: 2, WindowName: "auth-handler", PaneID: "%5"},
		{SessionName: "work - ui", WindowIndex: 0, WindowName: "dashboard", PaneID: "%6"},
		{SessionName: "ops", WindowIndex: 4, WindowName: "deploy-worker", PaneID: "%42"},
	})
	if locs["%5"] != "work - api ▸ #2:auth-handler" {
		t.Fatalf("unexpected formatted location: %q", locs["%5"])
	}

	extRows := []discovery.ExternalSession{
		// Distinct label -> appends " (<loc>)"
		{Harness: "claude-code", ID: "c1", Name: "Auth Fixer", Status: "waiting", WaitingFor: "permission prompt", TmuxTarget: "work - api:@2.%5"},
		// Label identical to window_name -> uses breadcrumb directly without duplicating window_name
		{Harness: "claude-code", ID: "c2", Name: "dashboard", Status: "idle", TmuxTarget: "work - ui:@0.%6"},
		// Unknown pane -> label stays unchanged
		{Harness: "claude-code", ID: "c3", Name: "Unmapped", Status: "idle", TmuxTarget: "other:@1.%99"},
	}

	// 1. Backwards compatibility when PaneLocations is nil/empty
	plain := FromExternal("devbox", extRows)
	if plain[0].String() != "✳\tAuth Fixer\ttmux:%5\twaiting:permission prompt\tdevbox" ||
		plain[1].String() != "✳\tdashboard\ttmux:%6\tidle\tdevbox" {
		t.Fatalf("expected unchanged labels without PaneLocations, got %+v", plain)
	}

	// 2. With PaneLocations populated -> 5-column TSV and tmux:%id target preserved!
	enriched := FromExternal("devbox", extRows, Options{PaneLocations: locs})
	wantExt := []string{
		"✳\tAuth Fixer (work - api ▸ #2:auth-handler)\ttmux:%5\twaiting:permission prompt\tdevbox",
		"✳\twork - ui ▸ #0:dashboard\ttmux:%6\tidle\tdevbox",
		"✳\tUnmapped\ttmux:%99\tidle\tdevbox",
	}
	for i, w := range wantExt {
		if got := enriched[i].String(); got != w {
			t.Fatalf("enriched[%d]=%q want %q", i, got, w)
		}
		if cols := strings.Split(enriched[i].String(), "\t"); len(cols) != 5 {
			t.Fatalf("expected 5 TSV columns, got %d: %q", len(cols), enriched[i].String())
		}
	}

	// 3. FromExternalAgents also enriches local tmux:%id targets
	extAgents := FromExternalAgents("devbox", []store.ExternalProcessView{
		{AgentID: "a1", Name: "deploy-worker", Harness: "codex", State: store.AgentStateActive, Host: "devbox", TmuxTarget: "%42"},
	}, Options{PaneLocations: locs})
	if got := extAgents[0].String(); got != "◇\tops ▸ #4:deploy-worker\ttmux:%42\tactive\tdevbox" {
		t.Fatalf("extAgents[0]=%q want enriched breadcrumb", got)
	}

	// 4. Collect with EnrichPaneLocations=true fetches /v1/topology per host and gracefully tolerates 404/500!
	okHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sessions":
			_ = json.NewEncoder(w).Encode([]store.SessionIndexRow{})
		case "/v1/external-agents":
			_ = json.NewEncoder(w).Encode([]store.ExternalProcessView{})
		case "/v1/external-sessions":
			_ = json.NewEncoder(w).Encode([]discovery.ExternalSession{
				{Harness: "claude-code", ID: "c1", Name: "Fixer", Status: "waiting", WaitingFor: "permission prompt", TmuxTarget: "repo:@2.%5"},
			})
		case "/v1/topology":
			_ = json.NewEncoder(w).Encode(topology.Snapshot{
				TmuxAvailable: true,
				Nodes: []topology.Node{
					{ID: "pane:%5", Kind: topology.KindPane, TmuxSession: "work - api", TmuxWindowIndex: 2, TmuxWindow: "auth-handler", TmuxTarget: "%5"},
				},
			})
		}
	}))
	defer okHost.Close()

	legacyHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sessions":
			_ = json.NewEncoder(w).Encode([]store.SessionIndexRow{})
		case "/v1/external-agents":
			_ = json.NewEncoder(w).Encode([]store.ExternalProcessView{})
		case "/v1/external-sessions":
			_ = json.NewEncoder(w).Encode([]discovery.ExternalSession{
				{Harness: "claude-code", ID: "c2", Name: "Legacy", Status: "idle", TmuxTarget: "old:@1.%7"},
			})
		case "/v1/topology":
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer legacyHost.Close()

	lines, errs := Collect(context.Background(), []Source{
		{Host: "newbox", Client: api.NewRemoteClient(okHost.URL, "")},
		{Host: "oldbox", Client: api.NewRemoteClient(legacyHost.URL, "")},
	}, 2*time.Second, Options{EnrichPaneLocations: true})
	if len(errs) != 0 {
		t.Fatalf("expected no errors even when /v1/topology returns 404 on legacy host, got %v", errs)
	}
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d: %+v", len(lines), lines)
	}
	var sawNew, sawLegacy bool
	for _, l := range lines {
		if l.String() == "✳\tFixer (work - api ▸ #2:auth-handler)\ttmux:%5\twaiting:permission prompt\tnewbox" {
			sawNew = true
		}
		if l.String() == "✳\tLegacy\ttmux:%7\tidle\toldbox" {
			sawLegacy = true
		}
	}
	if !sawNew || !sawLegacy {
		t.Fatalf("expected enriched newbox and unharmed legacy oldbox lines, got %+v", lines)
	}
}

func TestFromManagedAgentsAndCollect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sessions":
			_ = json.NewEncoder(w).Encode([]store.SessionIndexRow{
				{ID: "ses_legacy_1", Title: "local-chat", ActiveStatus: "idle", UpdatedAt: "2026-12-13T10:00:00Z"},
				{ID: "ses_owned_by_remote", Title: "dup-should-hide", ActiveStatus: "idle", UpdatedAt: "2026-12-13T10:05:00Z"},
			})
		case "/v1/agents":
			_ = json.NewEncoder(w).Encode([]store.AgentDetail{
				{
					Agent: store.Agent{
						ID:              "agt_rem_1",
						Name:            "sha256-worker",
						Origin:          store.AgentOriginManaged,
						State:           store.AgentStateIdleWarm,
						ActiveSessionID: "ses_owned_by_remote",
						UpdatedAt:       "2026-12-13T10:10:00Z",
					},
					Environment: &store.Environment{
						Kind:       store.EnvKindRemoteSandbox,
						DriverName: "staging-drv",
						State:      "running",
					},
					Mount: &store.WorkspaceMount{IsolationLevel: "I3"},
				},
				{
					Agent: store.Agent{
						ID:        "agt_local_1",
						Name:      "local-worker",
						Origin:    store.AgentOriginManaged,
						State:     store.AgentStateHeld,
						UpdatedAt: "2026-12-13T10:09:00Z",
					},
					Mount: &store.WorkspaceMount{IsolationLevel: "I2"},
				},
				{
					Agent: store.Agent{
						ID:        "agt_ret_1",
						Name:      "retired-worker",
						Origin:    store.AgentOriginManaged,
						State:     store.AgentStateRetired,
						UpdatedAt: "2026-12-13T10:11:00Z",
					},
				},
			})
		case "/v1/external-agents":
			_ = json.NewEncoder(w).Encode([]store.ExternalProcessView{})
		case "/v1/external-sessions":
			_ = json.NewEncoder(w).Encode([]discovery.ExternalSession{})
		}
	}))
	defer srv.Close()

	lines, errs := Collect(context.Background(), []Source{
		{Host: "devbox", Client: api.NewRemoteClient(srv.URL, "")},
	}, 2*time.Second)
	if len(errs) != 0 {
		t.Fatalf("unexpected errs: %v", errs)
	}
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines (remote agent, local agent, unowned session; retired & owned-dup excluded), got %d: %+v", len(lines), lines)
	}
	want := []string{
		"◆\tsha256-worker [remote:staging-drv I3]\ttawl:devbox:agt_rem_1\tidle_warm\tdevbox",
		"◆\tlocal-worker [local I2]\ttawl:devbox:agt_local_1\theld\tdevbox",
		"◆\tlocal-chat\ttawl:devbox:ses_legacy_1\tidle\tdevbox",
	}
	for i, w := range want {
		if got := lines[i].String(); got != w {
			t.Fatalf("line[%d]=%q want %q", i, got, w)
		}
	}
}
