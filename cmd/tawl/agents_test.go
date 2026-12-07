package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/store"
)

func TestWriteAgentsTableAndTreeRendering(t *testing.T) {
	var buf bytes.Buffer
	writeAgentsTable(&buf, []store.Agent{
		{ID: "lead-1", Kind: "standard", State: store.AgentStateActive, Harness: "tawl", TotalCostUSD: 0.125, Name: "Lead"},
		{ID: "worker-1", Kind: "worker", State: store.AgentStateIdle, Harness: "tawl", TotalCostUSD: 0.01, Name: "Auth Fix"},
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
				{ID: "lead-1", Name: "Lead", Kind: "standard", Harness: "tawl", State: store.AgentStateIdle},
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
				Agent: store.Agent{ID: "lead-1", Name: "Lead", State: store.AgentStateIdle, Harness: "tawl"},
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
	t.Setenv("TAWL_HOME", tmp)
	t.Setenv("TAWL_SERVER", ts.URL)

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
