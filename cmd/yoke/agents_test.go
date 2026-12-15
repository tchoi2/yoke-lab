package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/store"
)

func TestWriteAgentsTableAndTreeRendering(t *testing.T) {
	var buf bytes.Buffer
	writeAgentsTable(&buf, []store.Agent{
		{ID: "lead-1", Kind: "standard", State: store.AgentStateActive, Harness: "yoke", TotalCostUSD: 0.125, Name: "Lead"},
		{ID: "worker-1", Kind: "worker", State: store.AgentStateIdle, Harness: "yoke", TotalCostUSD: 0.01, Name: "Auth Fix"},
	})
	out := buf.String()
	if !strings.Contains(out, "lead-1") || !strings.Contains(out, "worker-1") || !strings.Contains(out, "$0.1250") {
		t.Fatalf("unexpected table output:\n%s", out)
	}

	tree := &store.AgentTreeNode{
		Agent: store.Agent{ID: "lead-1", Name: "Lead", State: store.AgentStateActive},
		Tags:  []string{"platform/core"},
		Depth: 0,
		Children: []*store.AgentTreeNode{
			{Agent: store.Agent{ID: "worker-1", Name: "Worker 1", State: store.AgentStateIdle}, Depth: 1},
			{Agent: store.Agent{ID: "worker-2", Name: "Worker 2", State: store.AgentStateRetired}, Depth: 1},
		},
	}
	buf.Reset()
	writeAgentTree(&buf, tree, "", true, true)
	treeOut := buf.String()
	if !strings.Contains(treeOut, "lead-1 [active]") ||
		!strings.Contains(treeOut, "├── worker-1 [idle]") ||
		!strings.Contains(treeOut, "└── worker-2 [retired]") ||
		!strings.Contains(treeOut, "#platform/core") {
		t.Fatalf("unexpected tree output:\n%s", treeOut)
	}
}

func TestCmdAgentsDispatchesAgainstRemoteServer(t *testing.T) {
	var seen []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents":
			_ = json.NewEncoder(w).Encode([]store.Agent{
				{ID: "lead-1", Name: "Lead", Kind: "standard", Harness: "yoke", State: store.AgentStateIdle},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/lead-1/tree":
			_ = json.NewEncoder(w).Encode(store.AgentTreeNode{
				Agent: store.Agent{ID: "lead-1", Name: "Lead", State: store.AgentStateIdle},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/resolve/agent:lead-1":
			_ = json.NewEncoder(w).Encode(store.ResolvedRef{
				Ref: "agent:lead-1", Kind: "agent", ID: "lead-1", Canonical: "agent:lead-1",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/lead-1":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "lead-1", Name: "Lead", State: store.AgentStateIdle, Harness: "yoke"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/lead-1/tags":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/agents/lead-1/tags/team/core":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		default:
			http.Error(w, "unexpected route "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer ts.Close()

	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")

	for _, argv := range [][]string{
		{"agents", "ls"},
		{"agents", "tree", "lead-1", "--depth", "3"},
		{"agents", "inspect", "agent:lead-1"},
		{"agents", "tag", "add", "lead-1", "team/core"},
		{"agents", "tag", "rm", "lead-1", "team/core"},
	} {
		if err := run(argv); err != nil {
			t.Fatalf("run(%v) failed: %v", argv, err)
		}
	}
	if len(seen) < 6 {
		t.Fatalf("expected >= 6 API calls, saw %v", seen)
	}
}

func TestWriteAgentInspectOriginProcessAndClosedEdges(t *testing.T) {
	var buf bytes.Buffer
	writeAgentInspect(&buf, store.AgentDetail{
		Agent: store.Agent{
			ID:          "ext-1",
			Name:        "Codex Worker",
			Kind:        "external",
			Harness:     "codex",
			Origin:      store.AgentOriginExternal,
			StateSource: store.StateSourceReported,
			State:       store.AgentStateActive,
			Charter:     "Build parser",
		},
		Process: &store.Process{
			ID:              "proc-1",
			AgentID:         "ext-1",
			Harness:         "codex",
			Host:            "devbox",
			PID:             4242,
			TmuxTarget:      "%12",
			NativeSessionID: "cx-1",
			LastSeenAt:      "2026-12-07T12:00:00Z",
		},
		Edges: []store.AgentEdge{
			{FromAgentID: "ext-1", ToAgentID: "mid", EdgeType: store.EdgeReportsTo, ValidFrom: "2026-12-07T11:00:00Z", ValidTo: "2026-12-07T11:30:00Z"},
			{FromAgentID: "ext-1", ToAgentID: "lead", EdgeType: store.EdgeReportsTo, ValidFrom: "2026-12-07T11:30:00Z"},
		},
	})
	out := buf.String()
	for _, want := range []string{
		"Origin: external",
		"Source: reported",
		"Process: proc-1",
		"pid=4242",
		"tmux=%12",
		"ext-1 --[reports_to]--> mid (closed 2026-12-07T11:30:00Z)",
		"ext-1 --[reports_to]--> lead\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected inspect output to contain %q:\n%s", want, out)
		}
	}
}

func TestCmdAgentsRegisterUpdateRetireAndFilter(t *testing.T) {
	var gotRegister store.RegisterExternalAgentReq
	var gotPatch store.ExternalAgentPatch
	var gotRetirePolicy string
	var gotListQuery string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents":
			_ = json.NewDecoder(r.Body).Decode(&gotRegister)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{
					ID:          gotRegister.ID,
					Name:        gotRegister.Name,
					Kind:        gotRegister.Kind,
					Harness:     gotRegister.Harness,
					Origin:      store.AgentOriginExternal,
					StateSource: store.StateSourceReported,
					State:       store.AgentStateActive,
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/agents/ext-cli-1":
			_ = json.NewDecoder(r.Body).Decode(&gotPatch)
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{
					ID:          "ext-cli-1",
					Name:        "Updated",
					Origin:      store.AgentOriginExternal,
					StateSource: store.StateSourceReported,
					State:       store.AgentStateIdle,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/ext-cli-1/retire":
			var body struct {
				ChildPolicy string `json:"child_policy"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotRetirePolicy = body.ChildPolicy
			_ = json.NewEncoder(w).Encode(store.Agent{
				ID:        "ext-cli-1",
				State:     store.AgentStateRetired,
				RetiredAt: "2026-12-07T12:00:00Z",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents":
			gotListQuery = r.URL.RawQuery
			_ = json.NewEncoder(w).Encode([]store.Agent{
				{ID: "ext-cli-1", Origin: store.AgentOriginExternal, StateSource: store.StateSourceReported, Kind: "external", Harness: "codex", State: store.AgentStateActive},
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

	if err := run([]string{
		"agents", "register",
		"--id", "ext-cli-1",
		"--name", "Codex CLI",
		"--harness", "codex",
		"--parent", "lead",
		"--charter", "Audit tests",
		"--cwd", "/repo",
		"--worktree", "/repo-wt",
		"--branch", "feat/x",
		"--tmux", "%77",
		"--pid", "9001",
		"--host", "devbox",
		"--native-session", "cx-native-9",
		"--tag", "team/a",
		"--tag", "team/b",
		"--json",
	}); err != nil {
		t.Fatalf("agents register failed: %v", err)
	}
	if gotRegister.ID != "ext-cli-1" || gotRegister.Harness != "codex" || gotRegister.ParentID != "lead" ||
		gotRegister.WorktreePath != "/repo-wt" || gotRegister.WorktreeBranch != "feat/x" ||
		gotRegister.TmuxTarget != "%77" || gotRegister.PID != 9001 || gotRegister.NativeSessionID != "cx-native-9" ||
		len(gotRegister.Tags) != 2 {
		t.Fatalf("unexpected register payload: %+v", gotRegister)
	}

	if err := run([]string{
		"agents", "update", "ext-cli-1",
		"--state", "idle",
		"--blocked",
		"--pid", "9002",
		"--json",
	}); err != nil {
		t.Fatalf("agents update failed: %v", err)
	}
	if gotPatch.State == nil || *gotPatch.State != "idle" || gotPatch.Blocked == nil || !*gotPatch.Blocked || gotPatch.PID == nil || *gotPatch.PID != 9002 || gotPatch.Name != nil {
		t.Fatalf("unexpected patch payload (unset fields must stay nil): %+v", gotPatch)
	}

	if err := run([]string{"agents", "ls", "--origin", "external", "--harness", "codex"}); err != nil {
		t.Fatalf("agents ls filtered failed: %v", err)
	}
	if !strings.Contains(gotListQuery, "origin=external") || !strings.Contains(gotListQuery, "harness=codex") {
		t.Fatalf("expected origin & harness filters in query, got %q", gotListQuery)
	}

	if err := run([]string{"agents", "retire", "ext-cli-1", "--child-policy", "reparent_to_grandparent", "--json"}); err != nil {
		t.Fatalf("agents retire failed: %v", err)
	}
	if gotRetirePolicy != "reparent_to_grandparent" {
		t.Fatalf("retire child_policy=%q want reparent_to_grandparent", gotRetirePolicy)
	}
}

func TestAgentsRetireHelpDocumentsWorkspaceHistoryPurge(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	defer ts.Close()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")

	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	cmdErr := run([]string{"agents", "retire", "--help"})
	_ = w.Close()
	os.Stderr = oldStderr

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	_ = r.Close()

	if !errors.Is(cmdErr, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp, got %v", cmdErr)
	}
	helpOut := buf.String()
	if !strings.Contains(helpOut, "purges its private workspace snapshot history") || !strings.Contains(helpOut, "--no-workspace") {
		t.Fatalf("expected retire help to document workspace history purge and --no-workspace, got:\n%s", helpOut)
	}
}
