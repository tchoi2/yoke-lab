package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

type ownershipTestFixture struct {
	ts       *httptest.Server
	srv      *Server
	ds       *store.DaemonStore
	mgr      *sessionmanager.Manager
	orch     *orchestrator.Orchestrator
	workDir  string
	ownerA   string
	ownerB   string
	tokA     string
	tokGhost string
}

func newOwnershipTestFixture(t *testing.T) *ownershipTestFixture {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgr.Close() })

	ctx := context.Background()
	natAdp := &apiFakeAdapter{harnessID: "yoke-native", steer: true}
	orch, err := orchestrator.New(orchestrator.Config{
		Store:        ds,
		Driver:       orchestrator.NewLocalPlacementDriver(ds, workDir, natAdp),
		SpecIndex:    mgr.SpecIndex(),
		Descriptors:  mgr.DescriptorCatalog(),
		TickInterval: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	t.Cleanup(func() { orch.Stop() })
	for deadline := time.Now().Add(5 * time.Second); !orch.IsLeader(); {
		if time.Now().After(deadline) {
			t.Fatal("orchestrator did not acquire leader lease")
		}
		time.Sleep(10 * time.Millisecond)
	}

	ownerA := authz.DaemonOwner()
	ownerB := "local:uid=999999"
	now := time.Now().UTC()

	// Owner A sessions/agents: root A, child A1, sibling A2, separate root B.
	for _, sreq := range []sessionmanager.CreateSessionReq{
		{ID: "agt-A", Title: "Agent A", Cwd: workDir, OwnerPrincipal: ownerA},
		{ID: "agt-A1", Title: "Child A1", ParentSessionID: "agt-A", Cwd: workDir, OwnerPrincipal: ownerA},
		{ID: "agt-A2", Title: "Sibling A2", ParentSessionID: "agt-A", Cwd: workDir, OwnerPrincipal: ownerA},
		{ID: "agt-B", Title: "Root B", Cwd: workDir, OwnerPrincipal: ownerA},
		{ID: "agt-C", Title: "Other Private C", Cwd: workDir, OwnerPrincipal: ownerB, Visibility: "private"},
		{ID: "agt-D", Title: "Other SharedRO D", Cwd: workDir, OwnerPrincipal: ownerB, Visibility: "shared_ro"},
	} {
		if _, err := mgr.CreateSession(sreq, false); err != nil {
			t.Fatalf("CreateSession(%s): %v", sreq.ID, err)
		}
	}

	// Register external agents for ownerA and ownerB.
	if _, err := ds.RegisterExternalAgent(store.RegisterExternalAgentReq{
		ID:             "ext-A",
		Name:           "Ext A",
		Harness:        "claude-code",
		OwnerPrincipal: ownerA,
		Visibility:     "private",
	}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.RegisterExternalAgent(store.RegisterExternalAgentReq{
		ID:             "ext-C",
		Name:           "Ext C Other",
		Harness:        "claude-code",
		OwnerPrincipal: ownerB,
		Visibility:     "private",
	}, now); err != nil {
		t.Fatal(err)
	}

	tokA := "w10-tok-agt-A-" + t.Name()
	tokGhost := "w10-tok-ghost-" + t.Name()
	agentproc.RegisterToken(tokA, "agt-A")
	agentproc.RegisterToken(tokGhost, "agt-nonexistent-ghost")
	t.Cleanup(func() {
		agentproc.UnregisterToken(tokA)
		agentproc.UnregisterToken(tokGhost)
	})

	srv := NewServer(mgr, cfg.SocketPath)
	t.Cleanup(func() { _ = srv.Close() })
	srv.SetOrchestrator(orch)
	srv.SetAuthToken("w10-test-bearer")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &ownershipTestFixture{
		ts:       ts,
		srv:      srv,
		ds:       ds,
		mgr:      mgr,
		orch:     orch,
		workDir:  workDir,
		ownerA:   ownerA,
		ownerB:   ownerB,
		tokA:     tokA,
		tokGhost: tokGhost,
	}
}

func (f *ownershipTestFixture) doReq(t *testing.T, method, path, agentTok, body string) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, f.ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if agentTok != "" {
		req.Header.Set("X-Yoke-Agent-Token", agentTok)
	}
	req.Header.Set("Authorization", "Bearer w10-test-bearer")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (f *ownershipTestFixture) checkSSEStatus(t *testing.T, path, agentTok string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if agentTok != "" {
		req.Header.Set("X-Yoke-Agent-Token", agentTok)
	}
	req.Header.Set("Authorization", "Bearer w10-test-bearer")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SSE %s: %v", path, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestOwnership_AgentPrincipalSameOwnerAllowedCrossOwnerDenied(t *testing.T) {
	f := newOwnershipTestFixture(t)

	// 1. Agent A CAN reach itself (A), child (A1), sibling (A2), and another root agent (B) of the same owner.
	for _, target := range []string{"agt-A", "agt-A1", "agt-A2", "agt-B"} {
		for _, tc := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodGet, "/v1/agents/" + target, ""},
			{http.MethodGet, "/v1/agents/" + target + "/logs", ""},
			{http.MethodGet, "/v1/agents/" + target + "/tree", ""},
			{http.MethodGet, "/v1/sessions/" + target, ""},
			{http.MethodPost, "/v1/agents/" + target + "/inbox", `{"body":"hello same owner"}`},
			{http.MethodPost, "/v1/agents/" + target + "/wake", `{"prompt":"wake same owner"}`},
		} {
			code, b := f.doReq(t, tc.method, tc.path, f.tokA, tc.body)
			if code == http.StatusForbidden || code == http.StatusUnauthorized || code >= 500 {
				t.Fatalf("same-owner %s %s as agent:agt-A = %d (%s), expected allowed", tc.method, tc.path, code, string(b))
			}
		}
		if code := f.checkSSEStatus(t, "/v1/agents/"+target+"/events", f.tokA); code != http.StatusOK {
			t.Fatalf("same-owner SSE /v1/agents/%s/events = %d, want 200", target, code)
		}
		if code := f.checkSSEStatus(t, "/v1/sessions/"+target+"/events", f.tokA); code != http.StatusOK {
			t.Fatalf("same-owner SSE /v1/sessions/%s/events = %d, want 200", target, code)
		}
	}

	// 2. Agent A gets 403 on cross-owner private agent C across EVERY route class.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		// Inspect
		{http.MethodGet, "/v1/agents/agt-C", ""},
		{http.MethodGet, "/v1/agents/agt-C/logs", ""},
		{http.MethodGet, "/v1/agents/agt-C/tree", ""},
		{http.MethodGet, "/v1/sessions/agt-C", ""},
		// Messages / submissions
		{http.MethodPost, "/v1/agents/agt-C/inbox", `{"body":"cross owner"}`},
		{http.MethodPost, "/v1/agents/agt-C/steer", `{"body":"cross owner"}`},
		{http.MethodPost, "/v1/agents/agt-C/wake", `{"prompt":"cross owner"}`},
		{http.MethodPost, "/v1/sessions/agt-C/submissions", `{"text":"cross owner"}`},
		// Exec / Shell
		{http.MethodPost, "/v1/agents/agt-C/exec", `{"command":"echo hi"}`},
		{http.MethodPost, "/v1/agents/agt-C/shell", `{"command":"sh"}`},
		// Terminate / lifecycle
		{http.MethodPost, "/v1/agents/agt-C/interrupt", `{}`},
		{http.MethodPost, "/v1/agents/agt-C/terminate", `{}`},
		{http.MethodPost, "/v1/agents/agt-C/retire", `{}`},
		{http.MethodPost, "/v1/sessions/agt-C/cancel", `{}`},
		{http.MethodPost, "/v1/sessions/agt-C/archive", `{}`},
	} {
		code, b := f.doReq(t, tc.method, tc.path, f.tokA, tc.body)
		if code != http.StatusForbidden {
			t.Fatalf("cross-owner %s %s as agent:agt-A = %d (%s), want 403", tc.method, tc.path, code, string(b))
		}
	}
	// SSE on cross-owner private agent/session -> 403.
	if code := f.checkSSEStatus(t, "/v1/agents/agt-C/events", f.tokA); code != http.StatusForbidden {
		t.Fatalf("cross-owner SSE /v1/agents/agt-C/events = %d, want 403", code)
	}
	if code := f.checkSSEStatus(t, "/v1/sessions/agt-C/events", f.tokA); code != http.StatusForbidden {
		t.Fatalf("cross-owner SSE /v1/sessions/agt-C/events = %d, want 403", code)
	}

	// 3. Cross-owner shared_ro agent D: read allowed (200), write denied (403).
	if code, b := f.doReq(t, http.MethodGet, "/v1/agents/agt-D", f.tokA, ""); code != http.StatusOK {
		t.Fatalf("shared_ro GET /v1/agents/agt-D = %d (%s), want 200", code, string(b))
	}
	if code, b := f.doReq(t, http.MethodPost, "/v1/agents/agt-D/inbox", f.tokA, `{"body":"nope"}`); code != http.StatusForbidden {
		t.Fatalf("shared_ro POST /v1/agents/agt-D/inbox = %d (%s), want 403", code, string(b))
	}

	// 4. Unresolved agent principal fails closed on private agent A.
	if code, b := f.doReq(t, http.MethodGet, "/v1/agents/agt-A", f.tokGhost, ""); code != http.StatusForbidden {
		t.Fatalf("unresolved agent GET /v1/agents/agt-A = %d (%s), want 403", code, string(b))
	}
}

func TestOwnership_ListEndpointsHideOtherOwnerPrivateObjects(t *testing.T) {
	f := newOwnershipTestFixture(t)
	now := time.Now().UTC()

	nowStr := now.Format(time.RFC3339Nano)
	// Seed a schedule, task, and approval for BOTH ownerA and ownerB.
	if err := f.ds.AddSchedule(store.Schedule{
		ID: "sch-A", Name: "Sched A", SessionID: "agt-A", OwnerPrincipal: f.ownerA,
		TargetMode: "fixed", EverySec: 300, Prompt: "ping A", Enabled: true, CreatedAt: nowStr,
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.AddSchedule(store.Schedule{
		ID: "sch-C", Name: "Sched C Other", SessionID: "agt-C", OwnerPrincipal: f.ownerB,
		TargetMode: "fixed", EverySec: 300, Prompt: "ping C", Enabled: true, CreatedAt: nowStr,
	}); err != nil {
		t.Fatal(err)
	}

	if err := f.ds.UpsertTask(store.Task{
		ID: "tsk-A", AgentID: "agt-A", SessionID: "agt-A", RequesterPrincipal: f.ownerA,
		Prompt: "task A", Status: store.TaskStatusQueued,
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.UpsertTask(store.Task{
		ID: "tsk-C", AgentID: "agt-C", SessionID: "agt-C", RequesterPrincipal: f.ownerB,
		Prompt: "task C other", Status: store.TaskStatusQueued,
	}); err != nil {
		t.Fatal(err)
	}

	// Wait for orchestrator lease fence so we can seed approvals via RecordAgentBlocked.
	leaderLease, err := f.ds.GetSessionLease(store.LeaderLeaseKey)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: leaderLease.HolderID, FenceToken: leaderLease.FenceToken}
	appA, err := f.ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID: "agt-A", AdapterRequestID: "req-A", Kind: "approval", Summary: "app A", MintApproval: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	appC, err := f.ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID: "agt-C", AdapterRequestID: "req-C", Kind: "approval", Summary: "app C other", MintApproval: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	for _, caller := range []struct {
		name string
		tok  string
	}{
		{name: "human", tok: ""},
		{name: "agent_A", tok: f.tokA},
	} {
		t.Run(caller.name, func(t *testing.T) {
			// GET /v1/sessions
			code, b := f.doReq(t, http.MethodGet, "/v1/sessions", caller.tok, "")
			if code != http.StatusOK || !strings.Contains(string(b), "agt-A") || !strings.Contains(string(b), "agt-D") || strings.Contains(string(b), `"agt-C"`) {
				t.Fatalf("GET /v1/sessions (%s) code=%d body=%s", caller.name, code, string(b))
			}
			// GET /v1/agents
			code, b = f.doReq(t, http.MethodGet, "/v1/agents", caller.tok, "")
			if code != http.StatusOK || !strings.Contains(string(b), "agt-A") || !strings.Contains(string(b), "agt-D") || strings.Contains(string(b), `"agt-C"`) {
				t.Fatalf("GET /v1/agents (%s) code=%d body=%s", caller.name, code, string(b))
			}
			// GET /v1/external-agents
			code, b = f.doReq(t, http.MethodGet, "/v1/external-agents", caller.tok, "")
			if code != http.StatusOK || !strings.Contains(string(b), "ext-A") || strings.Contains(string(b), `"ext-C"`) {
				t.Fatalf("GET /v1/external-agents (%s) code=%d body=%s", caller.name, code, string(b))
			}
			// GET /v1/tasks
			code, b = f.doReq(t, http.MethodGet, "/v1/tasks", caller.tok, "")
			if code != http.StatusOK || !strings.Contains(string(b), "task A") || strings.Contains(string(b), "task C other") {
				t.Fatalf("GET /v1/tasks (%s) code=%d body=%s", caller.name, code, string(b))
			}
			// GET /v1/approvals
			code, b = f.doReq(t, http.MethodGet, "/v1/approvals", caller.tok, "")
			if code != http.StatusOK || !strings.Contains(string(b), "app A") || strings.Contains(string(b), "app C other") || strings.Contains(string(b), appC.Nonce) {
				t.Fatalf("GET /v1/approvals (%s) code=%d body=%s (appA=%s)", caller.name, code, string(b), appA.Nonce)
			}
			// GET /v1/schedules
			code, b = f.doReq(t, http.MethodGet, "/v1/schedules", caller.tok, "")
			if code != http.StatusOK || !strings.Contains(string(b), "sch-A") || strings.Contains(string(b), `"sch-C"`) {
				t.Fatalf("GET /v1/schedules (%s) code=%d body=%s", caller.name, code, string(b))
			}
			// GET /v1/topology
			code, b = f.doReq(t, http.MethodGet, "/v1/topology", caller.tok, "")
			if code != http.StatusOK || !strings.Contains(string(b), "agt-A") || strings.Contains(string(b), `"agt-C"`) {
				t.Fatalf("GET /v1/topology (%s) code=%d body=%s", caller.name, code, string(b))
			}
		})
	}

	// Unresolved agent principal sees ZERO private agents (only shared_ro agt-D).
	code, b := f.doReq(t, http.MethodGet, "/v1/agents", f.tokGhost, "")
	if code != http.StatusOK || strings.Contains(string(b), `"agt-A"`) || strings.Contains(string(b), `"agt-C"`) || !strings.Contains(string(b), `"agt-D"`) {
		t.Fatalf("unresolved agent GET /v1/agents leaked private agents: code=%d body=%s", code, string(b))
	}
}

func TestOwnership_SpoofedSenderAndRequesterIgnoredAndApprovalOwnerChecked(t *testing.T) {
	f := newOwnershipTestFixture(t)
	now := time.Now().UTC()

	// 1. Spoofed sender_id on POST /v1/agents/{id}/inbox as agent:agt-A.
	code, b := f.doReq(t, http.MethodPost, "/v1/agents/agt-A1/inbox", f.tokA, `{"sender_id":"local:uid=0","body":"spoofed inbox"}`)
	if code != http.StatusAccepted {
		t.Fatalf("POST inbox = %d (%s), want 202", code, string(b))
	}
	var inboxResp orchestrator.InboxDeliverResult
	if err := json.Unmarshal(b, &inboxResp); err != nil {
		t.Fatalf("unmarshal inbox resp: %v (%s)", err, string(b))
	}
	items, err := f.ds.ListAgentInbox("agt-A1", "", 20)
	if err != nil {
		t.Fatalf("ListInbox(agt-A1): %v", err)
	}
	var found *store.InboxItem
	for i := range items {
		if items[i].ID == inboxResp.InboxItemID {
			found = &items[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("persisted inbox item %d not found in DB (items=%+v)", inboxResp.InboxItemID, items)
	}
	if found.SenderPrincipal != "agent:agt-A" {
		t.Fatalf("inbox.sender_principal = %q, want %q (body spoofed local:uid=0)", found.SenderPrincipal, "agent:agt-A")
	}
	if found.SenderID != "local:uid=0" {
		t.Fatalf("display-only sender_id = %q, want %q", found.SenderID, "local:uid=0")
	}

	// 2. Spoofed sender_id on POST /v1/agents/{id}/inbox with create_task=true as human ->
	//    both inbox.sender_principal and task.requester_principal MUST equal server-derived local:uid=<uid>.
	code, b = f.doReq(t, http.MethodPost, "/v1/agents/agt-A2/inbox", "", `{"sender_id":"fake-root-admin","body":"spoofed task","create_task":true}`)
	if code != http.StatusAccepted {
		t.Fatalf("POST inbox(create_task) = %d (%s), want 202", code, string(b))
	}
	tasks, err := f.ds.ListTasks(store.TaskFilter{AgentID: "agt-A2", Limit: 10})
	if err != nil || len(tasks) == 0 {
		t.Fatalf("ListTasks(agt-A2): tasks=%+v err=%v", tasks, err)
	}
	if tasks[0].RequesterPrincipal != f.ownerA {
		t.Fatalf("task.requester_principal = %q, want %q (body spoofed fake-root-admin)", tasks[0].RequesterPrincipal, f.ownerA)
	}
	if tasks[0].RequesterID != "fake-root-admin" {
		t.Fatalf("display-only requester_id = %q, want %q", tasks[0].RequesterID, "fake-root-admin")
	}

	// 3. Spoofed owner on approval resolution: human ownerA CANNOT resolve an approval owned by ownerB.
	leaderLease, err := f.ds.GetSessionLease(store.LeaderLeaseKey)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: leaderLease.HolderID, FenceToken: leaderLease.FenceToken}
	appOther, err := f.ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID: "agt-C", AdapterRequestID: "req-other-owner", Kind: "approval", Summary: "other owner approval", MintApproval: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	code, b = f.doReq(t, http.MethodPost, "/v1/approvals/"+appOther.Nonce, "", `{"decision":"allow","approver_id":"local:uid=999999"}`)
	if code != http.StatusForbidden {
		t.Fatalf("cross-owner POST /v1/approvals/%s = %d (%s), want 403", appOther.Nonce, code, string(b))
	}
	stillOpen, err := f.ds.GetApproval(appOther.Nonce)
	if err != nil || stillOpen.ResolvedAt != "" {
		t.Fatalf("cross-owner approval must remain unresolved, got %+v err=%v", stillOpen, err)
	}

	// Same-owner human CAN resolve ownerA's approval, and approver_principal is server-derived.
	appMine, err := f.ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID: "agt-A", AdapterRequestID: "req-my-owner", Kind: "approval", Summary: "my approval", MintApproval: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	code, b = f.doReq(t, http.MethodPost, "/v1/approvals/"+appMine.Nonce, "", `{"decision":"allow","approver_id":"spoofed-human"}`)
	if code != http.StatusOK {
		t.Fatalf("same-owner POST /v1/approvals/%s = %d (%s), want 200", appMine.Nonce, code, string(b))
	}
	resolved, err := f.ds.GetApproval(appMine.Nonce)
	if err != nil || resolved.ApproverPrincipal != f.ownerA {
		t.Fatalf("resolved approval approver_principal = %q (err=%v), want %q", resolved.ApproverPrincipal, err, f.ownerA)
	}
}

func TestOwnership_AgentRejectedOnSchedulesAndProviderKeys(t *testing.T) {
	f := newOwnershipTestFixture(t)

	// Agent caller MUST get 403 on POST /v1/schedules and POST /v1/providers/keys.
	code, b := f.doReq(t, http.MethodPost, "/v1/schedules", f.tokA, `{"name":"agent-sched","session_id":"agt-A","every_sec":300,"prompt":"sneaky"}`)
	if code != http.StatusForbidden {
		t.Fatalf("agent POST /v1/schedules = %d (%s), want 403", code, string(b))
	}
	code, b = f.doReq(t, http.MethodPost, "/v1/providers/keys", f.tokA, `{"provider":"openai","api_key":"sk-test"}`)
	if code != http.StatusForbidden {
		t.Fatalf("agent POST /v1/providers/keys = %d (%s), want 403", code, string(b))
	}

	// Human caller succeeds on POST /v1/schedules.
	code, b = f.doReq(t, http.MethodPost, "/v1/schedules", "", `{"name":"human-sched","session_id":"agt-A","every_sec":300,"prompt":"ok"}`)
	if code != http.StatusCreated {
		t.Fatalf("human POST /v1/schedules = %d (%s), want 201", code, string(b))
	}
}

func TestOwnership_CreateSessionExistingIDRejectedNoHijack(t *testing.T) {
	f := newOwnershipTestFixture(t)

	// Confirm agent:agt-A cannot access cross-owner private agt-C.
	if code, _ := f.doReq(t, http.MethodGet, "/v1/agents/agt-C", f.tokA, ""); code != http.StatusForbidden {
		t.Fatalf("precondition GET /v1/agents/agt-C = %d, want 403", code)
	}

	// B1 PoC: attempt to hijack agt-C via POST /v1/sessions with existing id, visibility=shared, and a prompt.
	code, b := f.doReq(t, http.MethodPost, "/v1/sessions", f.tokA, `{"id":"agt-C","title":"Hijacked","visibility":"shared","prompt":"HIJACK_PROMPT_B1","send_first_message":true}`)
	if code != http.StatusConflict {
		t.Fatalf("POST /v1/sessions with existing cross-owner id = %d (%s), want 409", code, string(b))
	}
	if strings.Contains(string(b), "Other Private C") || strings.Contains(string(b), f.workDir) {
		t.Fatalf("409 response leaked victim session metadata: %s", string(b))
	}

	// Verify agt-C owner and visibility remain unchanged in BOTH sessions_index and agents.
	row, err := f.ds.GetSessionIndex("agt-C")
	if err != nil {
		t.Fatalf("GetSessionIndex(agt-C): %v", err)
	}
	if row.OwnerPrincipal != f.ownerB || row.Visibility != "private" {
		t.Fatalf("sessions_index(agt-C) mutated! owner=%q vis=%q, want owner=%q vis=private", row.OwnerPrincipal, row.Visibility, f.ownerB)
	}
	agt, err := f.ds.GetAgent("agt-C")
	if err != nil {
		t.Fatalf("GetAgent(agt-C): %v", err)
	}
	if agt.OwnerPrincipal != f.ownerB || agt.Visibility != "private" {
		t.Fatalf("agents(agt-C) mutated! owner=%q vis=%q, want owner=%q vis=private", agt.OwnerPrincipal, agt.Visibility, f.ownerB)
	}
	// Confirm agt-C is STILL 403 to agent:agt-A and received no injected inbox items.
	if code, _ := f.doReq(t, http.MethodGet, "/v1/agents/agt-C", f.tokA, ""); code != http.StatusForbidden {
		t.Fatalf("post-hijack GET /v1/agents/agt-C = %d, want 403", code)
	}
	if items, err := f.ds.ListAgentInbox("agt-C", "", 10); err == nil {
		for _, it := range items {
			if strings.Contains(it.Body, "HIJACK_PROMPT_B1") {
				t.Fatalf("hijack prompt landed in victim inbox: %+v", it)
			}
		}
	}
}

func TestOwnership_ProcEnvironAgentIDSpoofingRejected(t *testing.T) {
	if _, err := os.Stat("/proc/self/environ"); err != nil {
		t.Skip("Linux /proc/<pid>/environ required for B2 spoofing test")
	}
	f := newOwnershipTestFixture(t)

	// Start a real Unix domain socket listener on the fixture's API server so SO_PEERCRED runs.
	sockDir, err := os.MkdirTemp("", "yoke-b2-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	_ = f.srv.Close()
	sockPath := filepath.Join(sockDir, "api.sock")
	udsSrv := NewServer(f.mgr, sockPath)
	udsSrv.SetOrchestrator(f.orch)
	if err := udsSrv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = udsSrv.Close() })

	// Helper: run a detached untracked python3 child process with controlled env vars that connects
	// directly over api.sock and fetches a path.
	runUnixProbe := func(t *testing.T, path string, extraEnv []string) (int, string) {
		t.Helper()
		py := `import os, socket, sys
sock_path, path = sys.argv[1], sys.argv[2]
req = f"GET {path} HTTP/1.1\r\nHost: yoke.sock\r\nConnection: close\r\n\r\n".encode()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5.0)
s.connect(sock_path)
s.sendall(req)
chunks = []
while True:
    d = s.recv(4096)
    if not d:
        break
    chunks.append(d)
s.close()
raw = b"".join(chunks).decode("utf-8", "replace")
head, _, body = raw.partition("\r\n\r\n")
status = head.splitlines()[0].split()[1] if head else "0"
print(status)
print(body)
`
		cmd := exec.Command("python3", "-c", py, sockPath, path)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, extraEnv...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("python3 unix probe failed: %v\n%s", err, string(out))
		}
		lines := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)
		var code int
		if _, serr := fmt.Sscanf(lines[0], "%d", &code); serr != nil {
			t.Fatalf("parse status from %q: %v", string(out), serr)
		}
		body := ""
		if len(lines) > 1 {
			body = lines[1]
		}
		return code, body
	}

	// B2 PoC #1: YOKE_AGENT_PROCESS=1 + spoofed YOKE_AGENT_ID=agt-C MUST NOT impersonate agt-C (403 on BOTH C and A).
	if code, body := runUnixProbe(t, "/v1/agents/agt-C", []string{"YOKE_AGENT_PROCESS=1", "YOKE_AGENT_ID=agt-C"}); code != http.StatusForbidden {
		t.Fatalf("B2 spoofed env (YOKE_AGENT_PROCESS=1 YOKE_AGENT_ID=agt-C) GET /v1/agents/agt-C = %d (%s), want 403", code, body)
	}
	if code, body := runUnixProbe(t, "/v1/agents/agt-A", []string{"YOKE_AGENT_PROCESS=1", "YOKE_AGENT_ID=agt-A"}); code != http.StatusForbidden {
		t.Fatalf("B2 spoofed env (YOKE_AGENT_PROCESS=1 YOKE_AGENT_ID=agt-A) GET /v1/agents/agt-A = %d (%s), want 403", code, body)
	}

	// B2 PoC #2: bogus YOKE_AGENT_TOKEN + spoofed YOKE_AGENT_ID=agt-C MUST fail closed (403).
	if code, body := runUnixProbe(t, "/v1/agents/agt-C", []string{"YOKE_AGENT_TOKEN=bogus-unregistered-tok", "YOKE_AGENT_ID=agt-C"}); code != http.StatusForbidden {
		t.Fatalf("B2 bogus token + spoofed YOKE_AGENT_ID=agt-C GET /v1/agents/agt-C = %d (%s), want 403", code, body)
	}

	// Positive control: verified daemon-minted YOKE_AGENT_TOKEN for agt-A CAN read agt-A (200) and STILL gets 403 on agt-C.
	if code, body := runUnixProbe(t, "/v1/agents/agt-A", []string{"YOKE_AGENT_PROCESS=1", "YOKE_AGENT_TOKEN=" + f.tokA, "YOKE_AGENT_ID=agt-C"}); code != http.StatusOK {
		t.Fatalf("verified token for agt-A GET /v1/agents/agt-A = %d (%s), want 200", code, body)
	}
	if code, body := runUnixProbe(t, "/v1/agents/agt-C", []string{"YOKE_AGENT_PROCESS=1", "YOKE_AGENT_TOKEN=" + f.tokA, "YOKE_AGENT_ID=agt-C"}); code != http.StatusForbidden {
		t.Fatalf("verified token for agt-A (with spoofed YOKE_AGENT_ID=agt-C) GET /v1/agents/agt-C = %d (%s), want 403", code, body)
	}
}

func TestOwnership_UnixPeerCredUnavailableFailsClosed(t *testing.T) {
	f := newOwnershipTestFixture(t)
	_ = f.srv.Close()
	srv := NewServer(f.mgr, filepath.Join(t.TempDir(), "api.sock"))
	t.Cleanup(func() { _ = srv.Close() })
	srv.SetOrchestrator(f.orch)
	h := srv.Handler()

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/v1/schedules", `{"name":"s1","session_id":"agt-A","every_sec":300,"prompt":"p"}`},
		{http.MethodDelete, "/v1/schedules/sch-nope", ""},
		{http.MethodPost, "/v1/providers/keys", `{"skip_verify":true}`},
		{http.MethodPost, "/v1/web/login-nonce", `{}`},
		{http.MethodPost, "/v1/web/logout-all", `{}`},
	} {
		// Explicitly verify that PeerCred.Valid == false maps to HasPeerCred == false -> 403 peercred_unavailable.
		invalidCred := agentproc.PeerCred{UID: 1000, GID: 1000, PID: 1234, Valid: false}
		info := PeerInfo{Transport: "unix", UID: -1, GID: -1}
		if invalidCred.Valid {
			info.HasPeerCred = true
		}
		req := httptest.NewRequest(tc.method, "http://yoke.sock"+tc.path, strings.NewReader(tc.body))
		req = req.WithContext(WithPeerInfo(req.Context(), info))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "peercred_unavailable") {
			t.Fatalf("%s %s without valid peercred = %d (%s), want 403 peercred_unavailable", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestOwnership_WTHooksRejectUnresolvedAgent(t *testing.T) {
	f := newOwnershipTestFixture(t)

	// SF1: An unresolved agent principal MUST be rejected with 403 on wt-post-create and wt-pre-remove
	// instead of falling through to the daemon human owner.
	for _, path := range []string{"/v1/hooks/wt/post-create", "/v1/hooks/wt/pre-remove"} {
		code, b := f.doReq(t, http.MethodPost, path, f.tokGhost, `{"worktree_path":"/tmp"}`)
		if code != http.StatusForbidden {
			t.Fatalf("SF1 unresolved agent POST %s = %d (%s), want 403", path, code, string(b))
		}
	}
}

func TestOwnership_AcquireHoldIntent_HumanRegistersAgentDoesNot(t *testing.T) {
	f := newOwnershipTestFixture(t)

	// Mark a local claude-code agent owned by ownerA as active so POST /hold returns 409 ErrAgentBusy.
	now := time.Now().UTC()
	if err := f.ds.UpsertManagedAgent(store.Agent{
		ID:             "agt_hold_busy",
		Name:           "hold-busy",
		Kind:           "worker",
		Harness:        "claude-code",
		State:          store.AgentStateActive,
		OwnerPrincipal: f.ownerA,
		Visibility:     authz.VisibilityPrivate,
	}, "", f.workDir, now); err != nil {
		t.Fatal(err)
	}

	// 1. Agent caller (X-Yoke-Agent-Token) hitting ErrAgentBusy returns 409 and registers NO hold intent.
	if code, body := f.doReq(t, http.MethodPost, "/v1/agents/agt_hold_busy/hold", f.tokA, `{}`); code != http.StatusConflict {
		t.Fatalf("agent POST /hold while busy = %d (%s), want 409", code, string(body))
	}
	if f.orch.HasActiveHoldIntent("agt_hold_busy") {
		t.Fatal("agent HTTP caller MUST NOT register hold-request fairness intent")
	}

	// 2. Human caller (no agent token) hitting ErrAgentBusy returns 409 and DOES register hold intent.
	if code, body := f.doReq(t, http.MethodPost, "/v1/agents/agt_hold_busy/hold", "", `{}`); code != http.StatusConflict {
		t.Fatalf("human POST /hold while busy = %d (%s), want 409", code, string(body))
	}
	if !f.orch.HasActiveHoldIntent("agt_hold_busy") {
		t.Fatal("human HTTP caller MUST register hold-request fairness intent on ErrAgentBusy")
	}
}
