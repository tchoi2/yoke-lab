package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func initAPITestGitRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("v0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")
	return repo
}

func TestAgentRewindHTTPEndpointsAndExactTargetEnforcement(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repo := initAPITestGitRepo(t)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Normalize()

	dstore, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer dstore.Close()

	mgr, err := sessionmanager.New(cfg, dstore, nil)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	defer mgr.Close()

	wsStore := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		RootDir:         filepath.Join(tmp, "worktrees"),
		PrivateStoreDir: filepath.Join(tmp, "ws-obj"),
		FenceValidator:  workspace.NewStoreFenceValidator(dstore),
	})
	defer func() { _ = wsStore.Close(context.Background()) }()

	turnCount := 0
	adp := &apiFakeAdapter{
		harnessID: "yoke-native",
		steer:     true,
		onRun: func(_ context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
			turnCount++
			content := "turn-1-api\n"
			if turnCount >= 2 {
				content = "turn-2-api\n"
			}
			_ = os.WriteFile(filepath.Join(repo, "a.txt"), []byte(content), 0o644)
			return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
		},
	}

	drv := orchestrator.NewLocalPlacementDriver(dstore, repo, adp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:          dstore,
		Driver:         drv,
		WorkspaceStore: wsStore,
		TickInterval:   20 * time.Millisecond,
		Leader: orchestrator.LeaderConfig{
			InstanceID:    "api-rewind-leader",
			LeaseTTL:      10 * time.Second,
			RenewInterval: 2 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	orch.Start(runCtx)
	defer func() {
		cancel()
		orch.Stop()
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !orch.IsLeader() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !orch.IsLeader() {
		t.Fatalf("orchestrator did not acquire leadership")
	}

	fence, _ := orch.Leader().Fence()
	det, err := dstore.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_api_rewind_1234",
			Name:    "api-rewind-worker",
			Kind:    "worker",
			Harness: "yoke-native",
			State:   store.AgentStateSleeping,
		},
		WorkDir: repo,
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agentID := det.Agent.ID

	// Execute 2 turns.
	for _, body := range []string{"turn 1 with sk-ant-api03-secretvalue1234567890", "turn 2 edit"} {
		if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: agentID, Body: body}); err != nil {
			t.Fatal(err)
		}
		want := 1
		if strings.Contains(body, "turn 2") {
			want = 2
		}
		waitUntil := time.Now().Add(5 * time.Second)
		for time.Now().Before(waitUntil) {
			pts, _ := orch.ListRewindPoints(ctx, agentID, 10)
			if len(pts.Points) >= want {
				if agt, _ := dstore.GetAgent(agentID); agt.State != store.AgentStateActive {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	srv := NewServer(mgr, filepath.Join(tmp, "s", "api.sock"))
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// S6(a): Unauthenticated TCP POST /rewind and /rewind/undo MUST fail with 401 even when
	// no auth_token is configured on the server (same strict policy as /exec and /shell)!
	unauthCli := NewRemoteClient(ts.URL, "")
	var apiErr *APIError
	if _, err := unauthCli.RewindAgent(ctx, agentID, orchestrator.RewindRequest{
		Target: "turn:1",
		Mode:   orchestrator.RewindModeCode,
	}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("S6: expected 401 on unauthenticated TCP /rewind (unset token), got %v", err)
	}
	if _, err := unauthCli.UndoRewindAgent(ctx, agentID, orchestrator.UndoRewindRequest{}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("S6: expected 401 on unauthenticated TCP /rewind/undo (unset token), got %v", err)
	}

	// Configure Bearer token on server; wrong/missing token still returns 401.
	srv.SetAuthToken("rewind-secret-bearer")
	wrongCli := NewRemoteClient(ts.URL, "wrong-token")
	if _, err := wrongCli.RewindAgent(ctx, agentID, orchestrator.RewindRequest{
		Target: "turn:1",
		Mode:   orchestrator.RewindModeCode,
	}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("S6: expected 401 on wrong Bearer TCP /rewind, got %v", err)
	}

	cli := NewRemoteClient(ts.URL, "rewind-secret-bearer")

	// 1. GET /v1/agents/{id}/rewind-points lists turns newest-first and scrubs secrets!
	pts, err := cli.ListRewindPoints(ctx, agentID, 10)
	if err != nil {
		t.Fatalf("ListRewindPoints: %v", err)
	}
	if len(pts.Points) != 2 || pts.Points[0].TurnNumber != 2 || pts.Points[1].TurnNumber != 1 {
		t.Fatalf("unexpected points: %+v", pts.Points)
	}
	if strings.Contains(pts.Points[1].PromptPreview, "sk-ant-api03-secretvalue") {
		t.Fatalf("secret leaked in rewind prompt preview: %q", pts.Points[1].PromptPreview)
	}

	// 2. Prefix target MUST be rejected on mutating POST /rewind and /rewind/undo (requireExact: true)!
	_, err = cli.RewindAgent(ctx, "agt_api_rewind", orchestrator.RewindRequest{
		Target: "turn:1",
		Mode:   orchestrator.RewindModeCode,
	})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 exact target error on prefix rewind, got %v", err)
	}
	_, err = cli.UndoRewindAgent(ctx, "agt_api_rewind", orchestrator.UndoRewindRequest{})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 exact target error on prefix undo, got %v", err)
	}

	// 3. Authenticated TCP exact ID succeeds for Code rewind and ignores spoofed Actor -> "bearer-token"!
	res, err := cli.RewindAgent(ctx, agentID, orchestrator.RewindRequest{
		Target: "turn:1",
		Mode:   orchestrator.RewindModeCode,
		Actor:  "spoofed-tcp-admin",
	})
	if err != nil {
		t.Fatalf("RewindAgent: %v", err)
	}
	if res.RestoredSnapshotID != pts.Points[1].SnapshotID {
		t.Fatalf("restored snapshot = %q, want %q", res.RestoredSnapshotID, pts.Points[1].SnapshotID)
	}
	if raw, _ := os.ReadFile(filepath.Join(repo, "a.txt")); string(raw) != "turn-1-api\n" {
		t.Fatalf("a.txt after API rewind = %q, want turn-1-api", string(raw))
	}

	// S6(b): Verify audit event recorded server-derived "bearer-token", NOT spoofed actor!
	events, err := dstore.ListAgentEvents(agentID, 20)
	if err != nil {
		t.Fatalf("ListAgentEvents: %v", err)
	}
	foundBearerAudit := false
	for _, ev := range events {
		if ev.Kind == "agent.rewind" {
			if strings.Contains(ev.Summary, "spoofed-tcp-admin") {
				t.Fatalf("S6: spoofed actor leaked into TCP rewind audit event: %+v", ev)
			}
			if strings.Contains(ev.Summary, `"actor":"bearer-token"`) && strings.Contains(ev.Summary, `"actor_principal":"local:uid=`) {
				foundBearerAudit = true
			}
		}
	}
	if !foundBearerAudit {
		t.Fatalf("S6: expected server-derived actor=bearer-token in agent.rewind audit events: %+v", events)
	}

	// S6(c): Unix socket (SO_PEERCRED) succeeds WITHOUT Bearer token and derives actor="unix:<uid>"!
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	defer func() { _ = srv.Close() }()
	udsCli := NewClient(filepath.Join(tmp, "s", "api.sock"))

	undoRes, err := udsCli.UndoRewindAgent(ctx, agentID, orchestrator.UndoRewindRequest{
		Actor: "spoofed-uds-admin",
	})
	if err != nil {
		t.Fatalf("UDS UndoRewindAgent: %v", err)
	}
	if !undoRes.Undone || undoRes.PreUndoSnapshotID == "" {
		t.Fatalf("expected Undone=true and PreUndoSnapshotID populated, got %+v", undoRes)
	}
	if raw, _ := os.ReadFile(filepath.Join(repo, "a.txt")); string(raw) != "turn-2-api\n" {
		t.Fatalf("a.txt after UDS API undo = %q, want turn-2-api", string(raw))
	}
	eventsAfter, err := dstore.ListAgentEvents(agentID, 20)
	if err != nil {
		t.Fatalf("ListAgentEvents after UDS undo: %v", err)
	}
	foundUDSAudit := false
	for _, ev := range eventsAfter {
		if ev.Kind == "agent.rewind_undo" {
			if strings.Contains(ev.Summary, "spoofed-uds-admin") {
				t.Fatalf("S6: spoofed actor leaked into UDS undo audit event: %+v", ev)
			}
			if strings.Contains(ev.Summary, `"actor":"unix:`) && strings.Contains(ev.Summary, `"actor_principal":"local:uid=`) {
				foundUDSAudit = true
			}
		}
	}
	if !foundUDSAudit {
		t.Fatalf("S6: expected server-derived actor=unix:<uid> in agent.rewind_undo audit events: %+v", eventsAfter)
	}

	// Ensure response JSON round-trips cleanly including S5 pre_undo_snapshot_id.
	b, _ := json.Marshal(undoRes)
	if !strings.Contains(string(b), `"undone":true`) || !strings.Contains(string(b), `"pre_undo_snapshot_id"`) {
		t.Fatalf("unexpected undo JSON: %s", string(b))
	}
}

// TestRewindEndpointsEnforceW10OwnershipAuthz verifies W10 owner scoping across all 3
// rewind routes (/rewind-points, /rewind, /rewind/undo):
//   - Cross-owner agent: principal gets 403 Forbidden on another owner's private agent
//     (and 403 on write routes /rewind and /rewind/undo even on shared_ro!).
//   - Unresolved ghost agent: principal gets 403 Forbidden on all 3 routes.
//   - Same-owner agent: principal and same-owner human principal are authorized (not 403).
func TestRewindEndpointsEnforceW10OwnershipAuthz(t *testing.T) {
	f := newOwnershipTestFixture(t)

	// 1. Cross-owner agent (tokA -> ownerA) targeting ownerB's private agent (agt-C) MUST get 403 on all 3 routes!
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/agents/agt-C/rewind-points", ""},
		{http.MethodPost, "/v1/agents/agt-C/rewind", `{"target":"turn:1","mode":"code"}`},
		{http.MethodPost, "/v1/agents/agt-C/rewind/undo", `{}`},
	} {
		code, body := f.doReq(t, tc.method, tc.path, f.tokA, tc.body)
		if code != http.StatusForbidden {
			t.Fatalf("W10 VIOLATION: cross-owner agent %s %s -> status %d (want 403), body=%s", tc.method, tc.path, code, string(body))
		}
	}

	// 2. Cross-owner agent targeting ownerB's shared_ro agent (agt-D):
	//    GET /rewind-points is allowed (VerbRead on shared_ro -> 200),
	//    POST /rewind and POST /rewind/undo MUST return 403 (VerbWrite denied!).
	if code, body := f.doReq(t, http.MethodGet, "/v1/agents/agt-D/rewind-points", f.tokA, ""); code != http.StatusOK {
		t.Fatalf("shared_ro GET /rewind-points -> status %d (want 200), body=%s", code, string(body))
	}
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/v1/agents/agt-D/rewind", `{"target":"turn:1","mode":"code"}`},
		{"/v1/agents/agt-D/rewind/undo", `{}`},
	} {
		code, body := f.doReq(t, http.MethodPost, tc.path, f.tokA, tc.body)
		if code != http.StatusForbidden {
			t.Fatalf("W10 VIOLATION: cross-owner agent write on shared_ro POST %s -> status %d (want 403), body=%s", tc.path, code, string(body))
		}
	}

	// 3. Unresolved ghost agent MUST get 403 on all 3 routes!
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/agents/agt-A/rewind-points", ""},
		{http.MethodPost, "/v1/agents/agt-A/rewind", `{"target":"turn:1","mode":"code"}`},
		{http.MethodPost, "/v1/agents/agt-A/rewind/undo", `{}`},
	} {
		code, body := f.doReq(t, tc.method, tc.path, f.tokGhost, tc.body)
		if code != http.StatusForbidden {
			t.Fatalf("W10 VIOLATION: unresolved ghost agent %s %s -> status %d (want 403), body=%s", tc.method, tc.path, code, string(body))
		}
	}

	// 4. Same-owner agent (tokA -> agt-A1) AND same-owner human (no agent token -> agt-A1) are authorized!
	for _, tok := range []string{f.tokA, ""} {
		if code, body := f.doReq(t, http.MethodGet, "/v1/agents/agt-A1/rewind-points", tok, ""); code != http.StatusOK {
			t.Fatalf("same-owner (tok=%v) GET /rewind-points -> status %d (want 200), body=%s", tok != "", code, string(body))
		}
		// POST /rewind with missing turn returns 404 (passed authz!) rather than 403.
		if code, body := f.doReq(t, http.MethodPost, "/v1/agents/agt-A1/rewind", tok, `{"target":"turn:1","mode":"code"}`); code == http.StatusForbidden || code == http.StatusUnauthorized {
			t.Fatalf("same-owner (tok=%v) POST /rewind rejected by authz: status=%d body=%s", tok != "", code, string(body))
		}
		// POST /rewind/undo with no checkpoint returns 404 (passed authz!) rather than 403.
		if code, body := f.doReq(t, http.MethodPost, "/v1/agents/agt-A1/rewind/undo", tok, `{}`); code == http.StatusForbidden || code == http.StatusUnauthorized {
			t.Fatalf("same-owner (tok=%v) POST /rewind/undo rejected by authz: status=%d body=%s", tok != "", code, string(body))
		}
	}
}
