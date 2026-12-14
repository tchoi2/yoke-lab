package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestExternalAgentEndpointsAndClient(t *testing.T) {
	ts, cli, mgr := newTestAgentsServer(t)
	ctx := context.Background()
	cwd := t.TempDir()

	// Seed a managed parent lead.
	lead, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "lead",
		Title: "Lead",
		Kind:  store.KindStandard,
		Cwd:   cwd,
	}, false)
	if err != nil {
		t.Fatalf("CreateSession(lead): %v", err)
	}

	// 1. POST /v1/agents with managed: true or origin: "managed" MUST return 400 (not 501).
	for _, body := range []string{
		`{"managed":true,"harness":"yoke"}`,
		`{"origin":"managed","harness":"yoke"}`,
	} {
		resp, err := http.Post(ts.URL+"/v1/agents", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST managed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST %s status=%d want 400", body, resp.StatusCode)
		}
	}

	// 2. Missing harness -> 400; missing parent -> 404.
	respBad, err := http.Post(ts.URL+"/v1/agents", "application/json", strings.NewReader(`{"id":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing harness status=%d want 400", respBad.StatusCode)
	}

	respNoParent, err := http.Post(ts.URL+"/v1/agents", "application/json", strings.NewReader(`{"id":"x","harness":"codex","parent_id":"ghost"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoParent.Body.Close()
	if respNoParent.StatusCode != http.StatusNotFound {
		t.Fatalf("missing parent status=%d want 404", respNoParent.StatusCode)
	}

	// 3. Register external agent via typed Client (201 Created).
	mgr.SetPIDAlive(func(pid int) bool { return pid == 4242 })
	det, err := cli.RegisterAgent(ctx, store.RegisterExternalAgentReq{
		ID:              "ext-codex",
		Name:            "Codex Worker",
		Harness:         "codex",
		ParentID:        lead.ID,
		Charter:         "Implement slice 1",
		Cwd:             cwd,
		PID:             4242,
		TmuxTarget:      "%15",
		NativeSessionID: "codex-native-1",
		Tags:            []string{"m2/slice1"},
	})
	if err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	if det.Agent.Origin != store.AgentOriginExternal || det.Agent.StateSource != store.StateSourceReported {
		t.Fatalf("unexpected origin/source: %+v", det.Agent)
	}
	if det.Process == nil || det.Process.PID != 4242 || det.Process.TmuxTarget != "%15" {
		t.Fatalf("unexpected process: %+v", det.Process)
	}

	// 4. Duplicate ID -> 409 Conflict.
	respDup, err := http.Post(ts.URL+"/v1/agents", "application/json", strings.NewReader(`{"id":"ext-codex","harness":"codex"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respDup.Body.Close()
	if respDup.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate register status=%d want 409", respDup.StatusCode)
	}

	// 5. GET /v1/agents with origin= and harness= filters.
	extAgents, err := cli.ListAgents(ctx, store.AgentFilter{Origin: store.AgentOriginExternal, Harness: "codex"})
	if err != nil || len(extAgents) != 1 || extAgents[0].ID != "ext-codex" || extAgents[0].Origin != store.AgentOriginExternal || extAgents[0].StateSource != store.StateSourceReported {
		t.Fatalf("ListAgents filtered: got=%+v err=%v", extAgents, err)
	}
	managedAgents, err := cli.ListAgents(ctx, store.AgentFilter{Origin: store.AgentOriginManaged})
	if err != nil || len(managedAgents) != 1 || managedAgents[0].ID != "lead" || managedAgents[0].StateSource != store.StateSourceSupervised {
		t.Fatalf("ListAgents(managed): got=%+v err=%v", managedAgents, err)
	}

	// 6. GET /v1/external-agents returns active external processes.
	views, err := cli.ListActiveExternalProcesses(ctx)
	if err != nil || len(views) != 1 || views[0].AgentID != "ext-codex" || views[0].NativeSessionID != "codex-native-1" {
		t.Fatalf("ListActiveExternalProcesses: got=%+v err=%v", views, err)
	}

	// 7. PATCH /v1/agents/{id}: 400 on managed agent, 404 on missing, 200 on external.
	doReq := func(method, path string, body any) *http.Response {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	idle := "idle"
	respManagedPatch := doReq(http.MethodPatch, "/v1/agents/lead", store.ExternalAgentPatch{State: &idle})
	_ = respManagedPatch.Body.Close()
	if respManagedPatch.StatusCode != http.StatusBadRequest {
		t.Fatalf("PATCH managed agent status=%d want 400", respManagedPatch.StatusCode)
	}

	respMissingPatch := doReq(http.MethodPatch, "/v1/agents/does-not-exist", store.ExternalAgentPatch{State: &idle})
	_ = respMissingPatch.Body.Close()
	if respMissingPatch.StatusCode != http.StatusNotFound {
		t.Fatalf("PATCH missing agent status=%d want 404", respMissingPatch.StatusCode)
	}

	updated, err := cli.UpdateAgent(ctx, "ext-codex", store.ExternalAgentPatch{State: &idle})
	if err != nil || updated.Agent.State != store.AgentStateIdle {
		t.Fatalf("UpdateAgent: got=%+v err=%v", updated, err)
	}

	// 8. POST /v1/agents/{id}/retire: 400 invalid policy, 404 missing, 409 active children, 200 reparent/retire.
	if _, err := cli.RegisterAgent(ctx, store.RegisterExternalAgentReq{
		ID:       "ext-child",
		Harness:  "opencode",
		ParentID: "ext-codex",
	}); err != nil {
		t.Fatalf("RegisterAgent(ext-child): %v", err)
	}

	respBadPol := doReq(http.MethodPost, "/v1/agents/ext-codex/retire", map[string]string{"child_policy": "invalid"})
	_ = respBadPol.Body.Close()
	if respBadPol.StatusCode != http.StatusBadRequest {
		t.Fatalf("retire invalid policy status=%d want 400", respBadPol.StatusCode)
	}

	respMissingRetire := doReq(http.MethodPost, "/v1/agents/missing/retire", map[string]string{})
	_ = respMissingRetire.Body.Close()
	if respMissingRetire.StatusCode != http.StatusNotFound {
		t.Fatalf("retire missing agent status=%d want 404", respMissingRetire.StatusCode)
	}

	respConflict := doReq(http.MethodPost, "/v1/agents/ext-codex/retire", map[string]string{"child_policy": "reject_if_active"})
	_ = respConflict.Body.Close()
	if respConflict.StatusCode != http.StatusConflict {
		t.Fatalf("retire with active children status=%d want 409", respConflict.StatusCode)
	}

	retired, err := cli.RetireAgent(ctx, "ext-codex", store.RetireReparentGrandparent)
	if err != nil || retired.State != store.AgentStateRetired {
		t.Fatalf("RetireAgent(reparent_to_grandparent): got=%+v err=%v", retired, err)
	}

	tree, err := cli.GetAgentTree(ctx, "lead", 5)
	if err != nil {
		t.Fatalf("GetAgentTree: %v", err)
	}
	foundReparented := false
	for _, ch := range tree.Children {
		if ch.Agent.ID == "ext-child" {
			foundReparented = true
		}
	}
	if !foundReparented {
		t.Fatalf("expected ext-child reparented under lead, got %+v", tree.Children)
	}
}
