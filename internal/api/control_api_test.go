package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

type apiFakeAdapter struct {
	harnessID string
	steer     bool

	mu         sync.Mutex
	deliveries []adapter.DeliverReq
	interrupts []string
	cancels    []string
	terminates []string
	sleeps     []string
	perms      []adapter.PermissionDecision
	onRun      func(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error)
}

func (f *apiFakeAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID: f.harnessID, LoopLocation: adapter.LoopLocationWorkspace,
		Slots: map[string]adapter.PolicySlotLevel{
			"compact_at": adapter.SlotNative, "output_cap": adapter.SlotNative,
			"report_cap": adapter.SlotNative, "tool_allowlist": adapter.SlotNative, "model_override": adapter.SlotNative,
		},
		Capabilities: adapter.Capabilities{Steer: f.steer, Interrupt: true, PermissionSTDIO: true},
	}
}
func (f *apiFakeAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	return adapter.StartOrWakeResp{NativeSessionID: "ns_" + req.AgentID, SessionKey: f.harnessID + ":" + req.AgentID}, nil
}
func (f *apiFakeAdapter) RunTask(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	f.mu.Lock()
	fn := f.onRun
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, sink)
	}
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
}
func (f *apiFakeAdapter) Deliver(_ context.Context, req adapter.DeliverReq) error {
	f.mu.Lock()
	f.deliveries = append(f.deliveries, req)
	f.mu.Unlock()
	return nil
}
func (f *apiFakeAdapter) Interrupt(_ context.Context, agentID string, _ int) error {
	f.mu.Lock()
	f.interrupts = append(f.interrupts, agentID)
	f.mu.Unlock()
	return nil
}
func (f *apiFakeAdapter) CancelTask(_ context.Context, agentID, taskID string) error {
	f.mu.Lock()
	f.cancels = append(f.cancels, agentID+":"+taskID)
	f.mu.Unlock()
	return nil
}
func (f *apiFakeAdapter) Terminate(_ context.Context, agentID string) error {
	f.mu.Lock()
	f.terminates = append(f.terminates, agentID)
	f.mu.Unlock()
	return nil
}
func (f *apiFakeAdapter) RespondPermission(_ context.Context, dec adapter.PermissionDecision) error {
	f.mu.Lock()
	f.perms = append(f.perms, dec)
	f.mu.Unlock()
	return nil
}
func (f *apiFakeAdapter) Sleep(_ context.Context, agentID string) error {
	f.mu.Lock()
	f.sleeps = append(f.sleeps, agentID)
	f.mu.Unlock()
	return nil
}
func (f *apiFakeAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error { return nil }
func (f *apiFakeAdapter) Fork(context.Context, adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, nil
}

func doJSONReq(t *testing.T, method, url string, body any) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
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

func newControlTestEnv(t *testing.T, specsDir string, maxSpawnsPerMin int, adps ...adapter.HarnessAdapter) (*httptest.Server, *Client, *orchestrator.Orchestrator, *store.DaemonStore) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specsDir

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	for _, a := range adps {
		_ = mgr.DescriptorCatalog().Register(a.Descriptor())
	}
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, adps...)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           drv,
		SpecIndex:        mgr.SpecIndex(),
		Descriptors:      mgr.DescriptorCatalog(),
		RuntimeIsolation: "I2",
		MaxSpawnsPerMin:  maxSpawnsPerMin,
		TickInterval:     20 * time.Millisecond,
		Leader:           orchestrator.LeaderConfig{InstanceID: "api-ctrl", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	orch.Start(context.Background())
	t.Cleanup(orch.Stop)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !orch.IsLeader() {
		time.Sleep(15 * time.Millisecond)
	}
	if !orch.IsLeader() {
		t.Fatal("orchestrator did not acquire leadership")
	}

	srv := NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return ts, NewRemoteClient(ts.URL, ""), orch, ds
}

func TestManagedSpawnGuardrailHTTPCodesAndBudgetReturn(t *testing.T) {
	specsDir := t.TempDir()
	// Custom spec with tight fanout=2 and max_depth=2 for clean guardrail HTTP code testing.
	customLead := `api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "tight-lead"
[execution]
harnesses = ["yoke-native"]
min_isolation = "I0"
may_spawn = true
max_depth = 2
[execution.max_fanout]
active = 2
total = 3
[execution.budget]
usd_per_task = 10.0
carve_from_parent = true
`
	if err := os.WriteFile(filepath.Join(specsDir, "tight-lead.toml"), []byte(customLead), 0o600); err != nil {
		t.Fatal(err)
	}

	adp := &apiFakeAdapter{harnessID: "yoke-native", steer: true}
	ts, cli, _, ds := newControlTestEnv(t, specsDir, 3, adp)
	ctx := context.Background()

	// 1. Missing spec_ref -> 400 Bad Request.
	resp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents", map[string]any{"managed": true, "id": "bad-no-spec"})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing spec_ref status=%d want 400", resp.StatusCode)
	}

	// 2. Spawn root managed lead (201 Created) with canonical 64-hex spec_pin.
	lead, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "tight-lead",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			ID: "lead-1", Name: "Lead 1", Harness: "yoke-native",
		},
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(lead): %v", err)
	}
	if !strings.HasPrefix(lead.SpecPin, "spec:tight-lead@") || len(strings.TrimPrefix(lead.SpecPin, "spec:tight-lead@")) != 64 {
		t.Fatalf("expected canonical 64-hex spec_pin, got %q", lead.SpecPin)
	}
	if lead.Agent.SpecPin != lead.SpecPin {
		t.Fatalf("agent.spec_pin=%q != response.spec_pin=%q", lead.Agent.SpecPin, lead.SpecPin)
	}

	// 3. Spawn child scout (carves $2 from lead-1's $10).
	sc1, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "scout", BudgetUSD: 2.0,
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "scout-1", Harness: "yoke-native", ParentID: "lead-1"},
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(scout-1): %v", err)
	}
	if sc1.Agent.Depth != 1 {
		t.Fatalf("expected depth=1, got %d", sc1.Agent.Depth)
	}

	// 4. scout has may_spawn=false -> spawning under scout-1 MUST return 403 Forbidden!
	respForb := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents", map[string]any{
		"managed": true, "id": "illegal-grandchild", "spec_ref": "scout", "parent_id": "scout-1", "harness": "yoke-native",
	})
	_ = respForb.Body.Close()
	if respForb.StatusCode != http.StatusForbidden {
		t.Fatalf("may_spawn=false status=%d want 403", respForb.StatusCode)
	}

	// 5. Over-budget child ($9 > $8 remaining) -> 422 Unprocessable Entity!
	respBud := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents", map[string]any{
		"managed": true, "id": "over-budget", "spec_ref": "scout", "parent_id": "lead-1", "harness": "yoke-native", "budget_usd": 9.0,
	})
	_ = respBud.Body.Close()
	if respBud.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("over-budget status=%d want 422", respBud.StatusCode)
	}

	// 6. Spawn 2nd child (reaches active fanout=2) -> 3rd active child returns 422 Unprocessable Entity!
	if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "scout", BudgetUSD: 2.0,
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "scout-2", Harness: "yoke-native", ParentID: "lead-1"},
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(scout-2): %v", err)
	}
	respFan := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents", map[string]any{
		"managed": true, "id": "scout-3-fanout", "spec_ref": "scout", "parent_id": "lead-1", "harness": "yoke-native", "budget_usd": 1.0,
	})
	_ = respFan.Body.Close()
	if respFan.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("fanout exceeded status=%d want 422", respFan.StatusCode)
	}

	// 7. Retire scout-1 via POST /v1/agents/scout-1/retire -> returns $2 unspent to lead-1 (allocated 4 -> 2)!
	if _, err := cli.RetireAgent(ctx, "scout-1", store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent(scout-1): %v", err)
	}
	leadAfter, _ := ds.GetAgent("lead-1")
	if math.Abs(leadAfter.AllocatedChildBudgetUSD-2.0) > 1e-6 {
		t.Fatalf("expected lead-1 allocated=2.0 after retiring scout-1, got %v", leadAfter.AllocatedChildBudgetUSD)
	}

	// 8. Spawn 3rd child (ok, hits MaxSpawnsPerMin=3), retire scout-2, then 4th spawn in same minute -> 429 Too Many Requests!
	if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "scout", BudgetUSD: 1.0,
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "scout-3", Harness: "yoke-native", ParentID: "lead-1"},
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(scout-3): %v", err)
	}
	if _, err := cli.RetireAgent(ctx, "scout-2", store.RetireRejectIfActive); err != nil {
		t.Fatal(err)
	}
	// Spawn a separate parent under rate-limited subtree to test 429 (lead-1 has total=3, so use another root for clean 429).
	if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef:                  "coordinator",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "rate-coord", Harness: "yoke-native"},
	}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
			SpecRef: "scout", BudgetUSD: 1.0,
			RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: fmt.Sprintf("rc-%d", i), Harness: "yoke-native", ParentID: "rate-coord"},
		}); err != nil {
			t.Fatalf("rate child %d: %v", i, err)
		}
	}
	respRate := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents", map[string]any{
		"managed": true, "id": "rc-4", "spec_ref": "scout", "parent_id": "rate-coord", "harness": "yoke-native", "budget_usd": 1.0,
	})
	_ = respRate.Body.Close()
	if respRate.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rate limit status=%d want 429", respRate.StatusCode)
	}

	// 9. Standby / unconfigured orchestrator -> 503 Service Unavailable for managed spawn with spec_ref.
	tsStandby, _, _ := newTestAgentsServer(t)
	respNoOrch := doJSONReq(t, http.MethodPost, tsStandby.URL+"/v1/agents", map[string]any{
		"managed": true, "id": "no-orch", "spec_ref": "coordinator",
	})
	_ = respNoOrch.Body.Close()
	if respNoOrch.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("no orchestrator managed spawn status=%d want 503", respNoOrch.StatusCode)
	}
}

func TestC5ControlVerbsAndSingleApprovalRoute(t *testing.T) {
	steerAdp := &apiFakeAdapter{harnessID: "yoke-native", steer: true}
	noSteerAdp := &apiFakeAdapter{harnessID: "opencode", steer: false}
	startedCh := make(chan string, 4)
	releaseCh := make(chan struct{})
	runFn := func(ctx context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
		startedCh <- req.AgentID
		select {
		case <-releaseCh:
		case <-ctx.Done():
			return adapter.TaskOutcome{Status: adapter.TaskCanceled}, ctx.Err()
		}
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "done"}, nil
	}
	steerAdp.onRun = runFn
	noSteerAdp.onRun = runFn

	ts, cli, orch, ds := newControlTestEnv(t, "", 20, steerAdp, noSteerAdp)
	ctx := context.Background()

	// Spawn two managed agents: one on steer-capable yoke-native, one on non-steer opencode.
	if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "coordinator", Prompt: "initial work",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "agt-nat", Harness: "yoke-native"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "coordinator", Prompt: "initial work",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{ID: "agt-oc", Harness: "opencode"},
	}); err != nil {
		t.Fatal(err)
	}

	// Wait for both active turns to start.
	started := map[string]bool{}
	for len(started) < 2 {
		started[<-startedCh] = true
	}

	// 1. POST /v1/agents/{id}/steer on steer-capable active turn -> effective_mode="steer", delivered_mid_turn=true.
	stOK, err := cli.SteerAgent(ctx, "agt-nat", "human", "adjust course", "k-steer-1")
	if err != nil || stOK.EffectiveMode != "steer" || !stOK.DeliveredMidTurn {
		t.Fatalf("SteerAgent(nat): got=%+v err=%v", stOK, err)
	}

	// 2. POST /v1/agents/{id}/steer on Capabilities.Steer==false -> effective_mode="follow_up" in HTTP response AND DB!
	stFB, err := cli.SteerAgent(ctx, "agt-oc", "human", "fallback steer", "k-steer-2")
	if err != nil || stFB.EffectiveMode != "follow_up" || stFB.DeliveredMidTurn {
		t.Fatalf("SteerAgent(opencode fallback): got=%+v err=%v", stFB, err)
	}

	// 3. POST /v1/agents/{id}/inbox (park mode) & POST /v1/agents/{id}/wake.
	inbRes, err := cli.DeliverAgentInbox(ctx, "agt-nat", orchestrator.InboxDeliverRequest{Mode: "park", Body: "parked note"})
	if err != nil || inbRes.EffectiveMode != "park" {
		t.Fatalf("DeliverAgentInbox(park): got=%+v err=%v", inbRes, err)
	}
	wakeRes, err := cli.WakeAgent(ctx, "agt-nat", orchestrator.WakeRequest{TriggerSource: "webhook", WakeMode: "auto"})
	if err != nil || wakeRes.Status != "accepted" {
		t.Fatalf("WakeAgent: got=%+v err=%v", wakeRes, err)
	}

	// 4. POST /v1/agents/{id}/interrupt.
	if err := cli.InterruptAgent(ctx, "agt-nat", 1); err != nil {
		t.Fatalf("InterruptAgent: %v", err)
	}

	// 5. POST /v1/tasks/{id}/cancel.
	if err := ds.UpsertTask(store.Task{ID: "tsk-cancel-1", AgentID: "agt-nat", Status: store.TaskStatusRunning, Prompt: "long"}); err != nil {
		t.Fatal(err)
	}
	canceledTask, err := cli.CancelTask(ctx, "tsk-cancel-1")
	if err != nil || canceledTask.Status != store.TaskStatusCanceled {
		t.Fatalf("CancelTask: got=%+v err=%v", canceledTask, err)
	}

	// 6. Single approval route: GET /v1/approvals & POST /v1/approvals/{nonce}; ZERO /v1/permissions/... route!
	fence, _ := orch.Leader().Fence()
	app, err := orch.HandleBlocked(ctx, fence, adapter.Event{
		Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "agt-nat",
		Payload: map[string]any{"kind": "approval", "request_id": "req-api-1", "summary": "run migration"},
	})
	if err != nil {
		t.Fatal(err)
	}
	openApps, err := cli.ListApprovals(ctx, "agt-nat", false)
	if err != nil || len(openApps) != 1 || openApps[0].Nonce != app.Nonce {
		t.Fatalf("ListApprovals: got=%+v err=%v", openApps, err)
	}
	resolved, err := cli.ResolveApproval(ctx, app.Nonce, ResolveApprovalRequest{Decision: "allow", Text: "ok"})
	if err != nil || resolved.Decision != "allow" || !strings.HasPrefix(resolved.ApproverID, "tcp:bearer:remote=") || resolved.ApproverTransport != "tcp" || resolved.ApproverSurface != "cli" {
		t.Fatalf("ResolveApproval: got=%+v err=%v", resolved, err)
	}
	// Replay MUST return 409 Conflict!
	respReplay := doJSONReq(t, http.MethodPost, ts.URL+"/v1/approvals/"+app.Nonce, ResolveApprovalRequest{Decision: "allow"})
	_ = respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusConflict {
		t.Fatalf("approval replay status=%d want 409", respReplay.StatusCode)
	}
	// Unknown nonce MUST return 404 Not Found!
	respUnknown := doJSONReq(t, http.MethodPost, ts.URL+"/v1/approvals/unknown-nonce", ResolveApprovalRequest{Decision: "allow"})
	_ = respUnknown.Body.Close()
	if respUnknown.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown approval status=%d want 404", respUnknown.StatusCode)
	}
	// Expired approval MUST return 410 Gone!
	expApp, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID: "agt-nat", AdapterRequestID: "req-exp", Kind: "approval", Summary: "old",
		ApprovalTTL: time.Millisecond, MintApproval: true,
	}, time.Now().UTC().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	respExp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/approvals/"+expApp.Nonce, ResolveApprovalRequest{Decision: "allow"})
	_ = respExp.Body.Close()
	if respExp.StatusCode != http.StatusGone {
		t.Fatalf("expired approval status=%d want 410", respExp.StatusCode)
	}
	// /v1/permissions/... MUST NOT exist (404 Not Found)!
	respPerm := doJSONReq(t, http.MethodPost, ts.URL+"/v1/permissions/req-api-1", map[string]string{"decision": "allow"})
	_ = respPerm.Body.Close()
	if respPerm.StatusCode != http.StatusNotFound {
		t.Fatalf("/v1/permissions/ route must NOT exist: status=%d want 404", respPerm.StatusCode)
	}

	// 7. POST /v1/agents/{id}/terminate.
	close(releaseCh)
	if err := cli.TerminateAgent(ctx, "agt-nat"); err != nil {
		t.Fatalf("TerminateAgent: %v", err)
	}
}

func TestLateInterruptExpectedTurnReturns409Conflict(t *testing.T) {
	adp := &apiFakeAdapter{harnessID: "yoke-native", steer: true}
	var (
		mu          sync.Mutex
		turnNum     int
		turnCancels = make(map[int]context.CancelFunc)
	)
	turnStarted := make(chan int, 4)
	releaseTurn1 := make(chan struct{})
	releaseTurn2 := make(chan struct{})

	adp.onRun = func(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
		turnCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		mu.Lock()
		turnNum++
		seq := turnNum
		turnCancels[seq] = cancel
		mu.Unlock()
		if sink != nil {
			sink.EmitEvent(adapter.Event{
				Layer:   adapter.LayerLifecycle,
				Type:    "turn.started",
				AgentID: req.AgentID,
				TaskID:  req.TaskID,
				TurnSeq: seq,
				Trusted: true,
			})
		}
		turnStarted <- seq
		var rel <-chan struct{}
		if seq == 1 {
			rel = releaseTurn1
		} else {
			rel = releaseTurn2
		}
		select {
		case <-rel:
			return adapter.TaskOutcome{Status: adapter.TaskCompleted, TurnSeq: seq, Report: fmt.Sprintf("turn-%d-ok", seq)}, nil
		case <-turnCtx.Done():
			return adapter.TaskOutcome{Status: adapter.TaskCanceled, TurnSeq: seq, Error: "interrupted"}, nil
		}
	}

	ts, cli, _, ds := newControlTestEnv(t, "", 20, adp)
	ctx := context.Background()

	spawned, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "coordinator",
		Prompt:  "turn 1",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			ID:      "agt-late-int",
			Name:    "late-int",
			Harness: "yoke-native",
		},
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	// Wait for Turn 1, then let Turn 1 complete.
	if seq := <-turnStarted; seq != 1 {
		t.Fatalf("expected turn 1, got %d", seq)
	}
	close(releaseTurn1)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tk, terr := ds.GetTask(spawned.FoundingTaskID)
		agt, aerr := ds.GetAgent("agt-late-int")
		if terr == nil && tk.Status == store.TaskStatusCompleted && aerr == nil && agt.State == store.AgentStateIdleWarm {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Late Ctrl-C for Turn 1 while idle_warm (no active turn) -> HTTP 409 Conflict!
	respIdle := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents/agt-late-int/interrupt", InterruptAgentRequest{ExpectedTurn: 1})
	_ = respIdle.Body.Close()
	if respIdle.StatusCode != http.StatusConflict {
		t.Fatalf("late interrupt while idle_warm status = %d, want 409", respIdle.StatusCode)
	}

	// Start Turn 2.
	del2, err := cli.DeliverAgentInbox(ctx, "agt-late-int", orchestrator.InboxDeliverRequest{
		SenderID:   "human",
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "turn 2",
		CreateTask: true,
	})
	if err != nil {
		t.Fatalf("DeliverAgentInbox turn 2: %v", err)
	}
	if seq := <-turnStarted; seq != 2 {
		t.Fatalf("expected turn 2, got %d", seq)
	}

	// Negative expected_turn -> HTTP 400 Bad Request!
	respNeg := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents/agt-late-int/interrupt", InterruptAgentRequest{ExpectedTurn: -1})
	_ = respNeg.Body.Close()
	if respNeg.StatusCode != http.StatusBadRequest {
		t.Fatalf("negative expected_turn status = %d, want 400", respNeg.StatusCode)
	}

	// Stale Ctrl-C with expected_turn=1 while Turn 2 is active -> HTTP 409 Conflict!
	respStale := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents/agt-late-int/interrupt", InterruptAgentRequest{ExpectedTurn: 1})
	_ = respStale.Body.Close()
	if respStale.StatusCode != http.StatusConflict {
		t.Fatalf("stale expected_turn=1 during turn 2 status = %d, want 409", respStale.StatusCode)
	}
	adp.mu.Lock()
	staleCalls := len(adp.interrupts)
	adp.mu.Unlock()
	if staleCalls != 0 {
		t.Fatalf("stale 409 interrupt must not reach adapter, got %d calls", staleCalls)
	}

	// Matching expected_turn=2 -> HTTP 200 OK!
	respMatch := doJSONReq(t, http.MethodPost, ts.URL+"/v1/agents/agt-late-int/interrupt", InterruptAgentRequest{ExpectedTurn: 2})
	_ = respMatch.Body.Close()
	if respMatch.StatusCode != http.StatusOK {
		t.Fatalf("matching expected_turn=2 status = %d, want 200", respMatch.StatusCode)
	}
	adp.mu.Lock()
	matchCalls := len(adp.interrupts)
	adp.mu.Unlock()
	if matchCalls != 1 {
		t.Fatalf("expected 1 adapter interrupt call after matching expected_turn=2, got %d", matchCalls)
	}

	// Release Turn 2 cleanly so test teardown does not hang.
	mu.Lock()
	if c := turnCancels[2]; c != nil {
		c()
	}
	mu.Unlock()
	close(releaseTurn2)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tk, terr := ds.GetTask(del2.TaskID)
		if terr == nil && tk.Status == store.TaskStatusFailed && tk.Outcome == "interrupted" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for turn 2 task %s to settle as interrupted", del2.TaskID)
}
