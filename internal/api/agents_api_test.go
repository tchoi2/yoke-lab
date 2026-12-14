package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func newTestAgentsServer(t *testing.T) (*httptest.Server, *Client, *sessionmanager.Manager) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	srv := NewServer(mgr, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	cli := NewRemoteClient(ts.URL, "")
	return ts, cli, mgr
}

func TestC5ReadAndMetadataEndpoints(t *testing.T) {
	ts, cli, mgr := newTestAgentsServer(t)
	ctx := context.Background()
	cwd := t.TempDir()

	p, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "coord",
		Title: "Coordinator",
		Kind:  store.KindStandard,
		Cwd:   cwd,
	}, false)
	if err != nil {
		t.Fatalf("create parent: %v", err)
	}
	c, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:              "worker-a",
		Title:           "Worker A",
		Kind:            store.KindWorker,
		ParentSessionID: p.ID,
		Cwd:             cwd,
		InitialPrompt:   "audit networking",
	}, false)
	if err != nil {
		t.Fatalf("create child: %v", err)
	}

	if err := cli.AddAgentTag(ctx, c.ID, "platform/networking", "Net context"); err != nil {
		t.Fatalf("AddAgentTag: %v", err)
	}
	tagged, err := cli.ListAgents(ctx, store.AgentFilter{Tag: "platform/networking"})
	if err != nil || len(tagged) != 1 || tagged[0].ID != c.ID {
		t.Fatalf("ListAgents(tag): got=%+v err=%v", tagged, err)
	}

	lnk, err := cli.AddExternalLink(ctx, c.ID, store.ExternalLink{
		Provider:   "github",
		EntityType: "pr",
		ExternalID: "org/repo#12",
		URL:        "https://github.com/org/repo/pull/12",
		Relation:   "implements",
	})
	if err != nil || lnk.ID == "" {
		t.Fatalf("AddExternalLink: %+v err=%v", lnk, err)
	}

	detail, err := cli.GetAgent(ctx, c.ID)
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if detail.Agent.ID != c.ID || len(detail.Tags) != 1 || len(detail.ExternalLinks) != 1 {
		t.Fatalf("unexpected AgentDetail: %+v", detail)
	}

	tree, err := cli.GetAgentTree(ctx, p.ID, 2)
	if err != nil {
		t.Fatalf("GetAgentTree: %v", err)
	}
	if tree.Agent.ID != p.ID || len(tree.Children) != 1 || tree.Children[0].Agent.ID != c.ID {
		t.Fatalf("unexpected tree: %+v", tree)
	}

	// Worker child has 1 founding task; standard parent has 0 tasks.
	childTasks, err := cli.ListTasks(ctx, store.TaskFilter{AgentID: c.ID})
	if err != nil || len(childTasks) != 1 {
		t.Fatalf("ListTasks(child): got=%+v err=%v", childTasks, err)
	}
	parentTasks, err := cli.ListTasks(ctx, store.TaskFilter{AgentID: p.ID})
	if err != nil || len(parentTasks) != 0 {
		t.Fatalf("ListTasks(parent): expected 0, got=%+v err=%v", parentTasks, err)
	}

	resTag, err := cli.ResolveRef(ctx, "tag:platform/networking")
	if err != nil || resTag.Kind != "tag" || resTag.ID != "platform/networking" {
		t.Fatalf("ResolveRef(tag:platform/networking): %+v err=%v", resTag, err)
	}
	resAgent, err := cli.ResolveRef(ctx, "agent:coord")
	if err != nil || resAgent.Kind != "agent" || resAgent.ID != "coord" {
		t.Fatalf("ResolveRef(agent:coord): %+v err=%v", resAgent, err)
	}

	resp, err := http.Get(ts.URL + "/v1/resolve/spec:reviewer@abc")
	if err != nil {
		t.Fatalf("GET spec stub: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("spec resolve status=%d, want 404", resp.StatusCode)
	}

	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "coord-dup",
		Title: "Coordinator",
		Kind:  store.KindStandard,
		Cwd:   cwd,
	}, false); err != nil {
		t.Fatalf("create dup: %v", err)
	}
	resp2, err := http.Get(ts.URL + "/v1/resolve/Coordinator")
	if err != nil {
		t.Fatalf("GET ambiguous: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("ambiguous resolve status=%d, want 409", resp2.StatusCode)
	}

	if err := cli.RemoveAgentTag(ctx, c.ID, "platform/networking"); err != nil {
		t.Fatalf("RemoveAgentTag: %v", err)
	}
	if err := cli.RemoveExternalLink(ctx, c.ID, lnk.ID); err != nil {
		t.Fatalf("RemoveExternalLink: %v", err)
	}
	detail2, err := cli.GetAgent(ctx, c.ID)
	if err != nil {
		t.Fatalf("GetAgent after deletes: %v", err)
	}
	if len(detail2.Tags) != 0 || len(detail2.ExternalLinks) != 0 {
		t.Fatalf("expected 0 tags & links after delete, got %+v", detail2)
	}
	if !strings.HasPrefix(cli.Target(), "http://") {
		t.Fatalf("unexpected target %q", cli.Target())
	}
}

func TestRemoveExternalLinkScopedByAgentID(t *testing.T) {
	ts, cli, mgr := newTestAgentsServer(t)
	ctx := context.Background()
	cwd := t.TempDir()

	for _, id := range []string{"agent-a", "agent-b"} {
		if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
			ID:    id,
			Title: id,
			Kind:  store.KindStandard,
			Cwd:   cwd,
		}, false); err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
	}

	lnk, err := cli.AddExternalLink(ctx, "agent-a", store.ExternalLink{
		Provider:   "github",
		EntityType: "issue",
		ExternalID: "org/repo#101",
	})
	if err != nil {
		t.Fatalf("AddExternalLink: %v", err)
	}

	// Deleting agent-a's link via agent-b's URL must return 404 and leave agent-a's link intact.
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, ts.URL+"/v1/agents/agent-b/links/"+lnk.ID, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE cross-agent link: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE /v1/agents/agent-b/links/%s status=%d, want 404", lnk.ID, resp.StatusCode)
	}

	detailA, err := cli.GetAgent(ctx, "agent-a")
	if err != nil {
		t.Fatalf("GetAgent(agent-a): %v", err)
	}
	if len(detailA.ExternalLinks) != 1 || detailA.ExternalLinks[0].ID != lnk.ID {
		t.Fatalf("agent-a link should still exist after cross-agent delete, got %+v", detailA.ExternalLinks)
	}

	// Deleting via the owning agent succeeds.
	if err := cli.RemoveExternalLink(ctx, "agent-a", lnk.ID); err != nil {
		t.Fatalf("RemoveExternalLink(agent-a): %v", err)
	}
}

func TestResolveExternalLinkEndpoint(t *testing.T) {
	_, cli, mgr := newTestAgentsServer(t)
	ctx := context.Background()
	cwd := t.TempDir()

	for _, id := range []string{"worker-1", "worker-2"} {
		if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
			ID:    id,
			Title: id,
			Kind:  store.KindWorker,
			Cwd:   cwd,
		}, false); err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
	}

	lnk1, err := cli.AddExternalLink(ctx, "worker-1", store.ExternalLink{
		Provider:   "tracker",
		EntityType: "issue",
		ExternalID: "ISSUE-42",
		URL:        "https://tracker.example/ISSUE-42",
		Relation:   "implements",
	})
	if err != nil {
		t.Fatalf("AddExternalLink(1): %v", err)
	}

	res, err := cli.ResolveRef(ctx, "link:tracker/issue/ISSUE-42")
	if err != nil {
		t.Fatalf("ResolveRef(link:tracker/issue/ISSUE-42): %v", err)
	}
	if res.Kind != "link" || res.Link == nil || res.Link.ID != lnk1.ID || res.Agent == nil || res.Agent.ID != "worker-1" {
		t.Fatalf("unexpected resolved link: %+v", res)
	}

	// External ID with slash and hash via HTTP client escaping.
	if _, err := cli.AddExternalLink(ctx, "worker-2", store.ExternalLink{
		Provider:   "github",
		EntityType: "pr",
		ExternalID: "org/repo#12",
		Relation:   "implements",
	}); err != nil {
		t.Fatalf("AddExternalLink(gh): %v", err)
	}
	resGH, err := cli.ResolveRef(ctx, "link:github/pr/org/repo#12")
	if err != nil || resGH.Agent == nil || resGH.Agent.ID != "worker-2" {
		t.Fatalf("ResolveRef(link:github/pr/org/repo#12): res=%+v err=%v", resGH, err)
	}

	// Second agent linked to ISSUE-42 -> ambiguous resolve returns all matches.
	if _, err := cli.AddExternalLink(ctx, "worker-2", store.ExternalLink{
		Provider:   "tracker",
		EntityType: "issue",
		ExternalID: "ISSUE-42",
		Relation:   "reviews",
	}); err != nil {
		t.Fatalf("AddExternalLink(2): %v", err)
	}
	amb, err := cli.ResolveRef(ctx, "link:tracker/issue/ISSUE-42")
	if err != nil {
		t.Fatalf("ResolveRef ambiguous: %v", err)
	}
	if len(amb.Matches) != 2 {
		t.Fatalf("expected 2 matches, got %+v", amb.Matches)
	}
}

func TestResolveTagEndpointReturnsAgents(t *testing.T) {
	_, cli, mgr := newTestAgentsServer(t)
	ctx := context.Background()
	cwd := t.TempDir()

	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "worker-tag-1",
		Title: "Tagged Worker",
		Kind:  store.KindWorker,
		Cwd:   cwd,
	}, false); err != nil {
		t.Fatalf("create worker: %v", err)
	}
	if err := cli.AddAgentTag(ctx, "worker-tag-1", "area:registry", "Registry context"); err != nil {
		t.Fatalf("AddAgentTag: %v", err)
	}

	res, err := cli.ResolveRef(ctx, "tag:area:registry")
	if err != nil {
		t.Fatalf("ResolveRef(tag:area:registry): %v", err)
	}
	if res.Kind != "tag" || res.Tag == nil || res.Tag.Name != "area:registry" {
		t.Fatalf("unexpected tag response: %+v", res)
	}
	if len(res.Agents) != 1 || res.Agents[0].ID != "worker-tag-1" || res.Agents[0].Name != "Tagged Worker" || res.Agents[0].State != store.AgentStateIdle {
		t.Fatalf("expected tagged agent summary, got %+v", res.Agents)
	}
}
