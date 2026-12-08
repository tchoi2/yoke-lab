package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
)

type controlFakeAdapter struct {
	harnessID string
	caps      adapter.Capabilities

	mu            sync.Mutex
	policies      map[string][]adapter.PolicyProfile
	deliveries    []adapter.DeliverReq
	permDecisions []adapter.PermissionDecision
	interrupts    []string
	cancels       []string
	terminates    []string
	sleeps        []string
	runs          map[string]int

	onRun func(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error)
}

func newControlFakeAdapter(harnessID string, steerCap bool) *controlFakeAdapter {
	return &controlFakeAdapter{
		harnessID: harnessID,
		caps:      adapter.Capabilities{Steer: steerCap, Interrupt: true, PermissionSTDIO: true},
		policies:  make(map[string][]adapter.PolicyProfile),
		runs:      make(map[string]int),
	}
}

func (f *controlFakeAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID:    f.harnessID,
		LoopLocation: adapter.LoopLocationWorkspace,
		Slots: map[string]adapter.PolicySlotLevel{
			"compact_at":     adapter.SlotNative,
			"output_cap":     adapter.SlotNative,
			"report_cap":     adapter.SlotNative,
			"tool_allowlist": adapter.SlotNative,
			"model_override": adapter.SlotNative,
		},
		Capabilities: f.caps,
	}
}

func (f *controlFakeAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	f.mu.Lock()
	f.policies[req.AgentID] = append(f.policies[req.AgentID], req.Policy)
	f.mu.Unlock()
	return adapter.StartOrWakeResp{NativeSessionID: "ns_" + req.AgentID, SessionKey: f.harnessID + ":" + req.AgentID}, nil
}

func (f *controlFakeAdapter) RunTask(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	f.mu.Lock()
	f.runs[req.AgentID]++
	fn := f.onRun
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, sink)
	}
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
}

func (f *controlFakeAdapter) Deliver(_ context.Context, req adapter.DeliverReq) error {
	f.mu.Lock()
	f.deliveries = append(f.deliveries, req)
	f.mu.Unlock()
	return nil
}

func (f *controlFakeAdapter) Interrupt(_ context.Context, agentID string, _ int) error {
	f.mu.Lock()
	f.interrupts = append(f.interrupts, agentID)
	f.mu.Unlock()
	return nil
}

func (f *controlFakeAdapter) CancelTask(_ context.Context, agentID, taskID string) error {
	f.mu.Lock()
	f.cancels = append(f.cancels, agentID+":"+taskID)
	f.mu.Unlock()
	return nil
}

func (f *controlFakeAdapter) Terminate(_ context.Context, agentID string) error {
	f.mu.Lock()
	f.terminates = append(f.terminates, agentID)
	f.mu.Unlock()
	return nil
}

func (f *controlFakeAdapter) RespondPermission(_ context.Context, dec adapter.PermissionDecision) error {
	f.mu.Lock()
	f.permDecisions = append(f.permDecisions, dec)
	f.mu.Unlock()
	return nil
}

func (f *controlFakeAdapter) Sleep(_ context.Context, agentID string) error {
	f.mu.Lock()
	f.sleeps = append(f.sleeps, agentID)
	f.mu.Unlock()
	return nil
}

func (f *controlFakeAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error { return nil }
func (f *controlFakeAdapter) Fork(context.Context, adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, nil
}

func waitCond(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestStickySpecPinSurvivesDiskEditAndIndexRestart(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")
	specsDir := filepath.Join(tmp, "specs")
	if err := os.MkdirAll(specsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	specFile := filepath.Join(specsDir, "auditor.toml")
	v1Doc := `api_version = "fabric.tawl/v1"
kind = "AgentSpec"
[metadata]
name = "auditor"
description = "Auditor v1"
[execution]
harnesses = ["tawl-native"]
default_model = "model-v1"
min_isolation = "I0"
may_spawn = false
[payload]
instructions = "v1 instructions"
permission_mode = "plan"
[payload.tools]
allow = ["read", "grep"]
deny = ["bash"]
`
	if err := os.WriteFile(specFile, []byte(v1Doc), 0o600); err != nil {
		t.Fatal(err)
	}

	ds1, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	idx1, err := spec.NewIndexWithBlobStore(specsDir, ds1)
	if err != nil {
		t.Fatal(err)
	}
	adp1 := newControlFakeAdapter("tawl-native", true)
	o1, err := New(Config{
		Store: ds1, Driver: NewLocalPlacementDriver(ds1, tmp, adp1),
		SpecIndex: idx1, RuntimeIsolation: "I1",
		Leader: LeaderConfig{InstanceID: "pin-1", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := o1.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("acquire leader: ok=%v err=%v", ok, err)
	}

	// Spawn managed agent using plain name "auditor" — resolved ONCE and pinned canonically!
	spawned, err := o1.SpawnManagedAgent(context.Background(), SpawnRequest{
		ID: "agt-auditor", SpecRef: "auditor", Harness: "tawl-native", WorkDir: tmp,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if !strings.HasPrefix(spawned.SpecPin, "spec:auditor@") || len(strings.TrimPrefix(spawned.SpecPin, "spec:auditor@")) != 64 {
		t.Fatalf("expected canonical 64-hex spec_pin, got %q", spawned.SpecPin)
	}
	if spawned.Detail.Agent.SpecPin != spawned.SpecPin {
		t.Fatalf("stored spec_pin %q != returned %q", spawned.Detail.Agent.SpecPin, spawned.SpecPin)
	}
	o1.Stop()
	_ = ds1.Close()

	// Overwrite auditor.toml on disk to v2 (different model, bash allowed) and reopen a brand-new Index + Orchestrator!
	v2Doc := strings.ReplaceAll(strings.ReplaceAll(v1Doc, "model-v1", "model-v2"), `deny = ["bash"]`, `deny = []`)
	if err := os.WriteFile(specFile, []byte(v2Doc), 0o600); err != nil {
		t.Fatal(err)
	}

	ds2, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ds2.Close()
	idx2, err := spec.NewIndexWithBlobStore(specsDir, ds2)
	if err != nil {
		t.Fatal(err)
	}
	if curV2, err := idx2.Resolve("auditor", false); err != nil || curV2.Spec.Execution.DefaultModel != "model-v2" {
		t.Fatalf("expected disk reload to see v2 by name, got %+v err=%v", curV2, err)
	}

	adp2 := newControlFakeAdapter("tawl-native", true)
	o2, err := New(Config{
		Store: ds2, Driver: NewLocalPlacementDriver(ds2, tmp, adp2),
		SpecIndex: idx2, RuntimeIsolation: "I1", TickInterval: 20 * time.Millisecond,
		Leader: LeaderConfig{InstanceID: "pin-2", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	o2.Start(context.Background())
	defer o2.Stop()
	waitCond(t, 2*time.Second, "o2 leader", o2.IsLeader)

	if _, err := o2.Wake(context.Background(), WakeRequest{AgentID: "agt-auditor", Body: "resume check"}); err != nil {
		t.Fatalf("Wake: %v", err)
	}
	waitCond(t, 2*time.Second, "resumed run", func() bool {
		adp2.mu.Lock()
		defer adp2.mu.Unlock()
		return adp2.runs["agt-auditor"] == 1
	})

	adp2.mu.Lock()
	pol := adp2.policies["agt-auditor"][0]
	adp2.mu.Unlock()
	if pol.Model != "model-v1" || !slices.Contains(pol.DisallowedTools, "bash") {
		t.Fatalf("resume MUST compile exact pinned v1 policy (not v2!): got model=%q deny=%v", pol.Model, pol.DisallowedTools)
	}
}

func TestSpawnManagedAgentStandbyAndIsolationFailClosed(t *testing.T) {
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	idx, err := spec.NewIndexWithBlobStore("", ds)
	if err != nil {
		t.Fatal(err)
	}
	adp := newControlFakeAdapter("tawl-native", true)
	o, err := New(Config{
		Store: ds, Driver: NewLocalPlacementDriver(ds, tmp, adp),
		SpecIndex: idx, RuntimeIsolation: "I1",
		Leader: LeaderConfig{InstanceID: "standby-test", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Stop()

	// Standby orchestrator without leader fence MUST reject SpawnManagedAgent with ErrLeaseLost.
	if _, err := o.SpawnManagedAgent(context.Background(), SpawnRequest{SpecRef: "coordinator"}); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("standby spawn err=%v, want ErrLeaseLost", err)
	}

	if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("acquire leader: ok=%v err=%v", ok, err)
	}
	// Built-in "worker" spec requires min_isolation="I2" -> MUST fail closed on I1 placement!
	if _, err := o.SpawnManagedAgent(context.Background(), SpawnRequest{SpecRef: "worker"}); !errors.Is(err, spec.ErrInsufficientIsolation) {
		t.Fatalf("I2 worker on I1 placement err=%v, want ErrInsufficientIsolation", err)
	}
	// Empty spec_ref -> ErrInvalidSpec.
	if _, err := o.SpawnManagedAgent(context.Background(), SpawnRequest{}); !errors.Is(err, spec.ErrInvalidSpec) {
		t.Fatalf("empty spec_ref err=%v, want ErrInvalidSpec", err)
	}
}

func TestSteerMidTurnAndFallbackToFollowUp(t *testing.T) {
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	idx, err := spec.NewIndexWithBlobStore("", ds)
	if err != nil {
		t.Fatal(err)
	}

	steerAdp := newControlFakeAdapter("steer-cap", true)
	noSteerAdp := newControlFakeAdapter("nosteer-cap", false)
	turnStarted := make(chan string, 4)
	releaseTurn := make(chan struct{})
	blockRun := func(ctx context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
		turnStarted <- req.AgentID
		select {
		case <-releaseTurn:
		case <-ctx.Done():
			return adapter.TaskOutcome{Status: adapter.TaskCanceled}, ctx.Err()
		}
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "done"}, nil
	}
	steerAdp.onRun = blockRun
	noSteerAdp.onRun = blockRun

	cats := spec.DefaultDescriptorCatalog()
	_ = cats.Register(steerAdp.Descriptor())
	_ = cats.Register(noSteerAdp.Descriptor())

	o, err := New(Config{
		Store: ds, Driver: NewLocalPlacementDriver(ds, tmp, steerAdp, noSteerAdp),
		SpecIndex: idx, Descriptors: cats, TickInterval: 20 * time.Millisecond,
		Leader: LeaderConfig{InstanceID: "steer-test", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	o.Start(context.Background())
	defer o.Stop()
	waitCond(t, 2*time.Second, "leader", o.IsLeader)

	now := time.Now().UTC()
	_ = ds.UpsertManagedAgent(store.Agent{ID: "agt-steer", Name: "steer", Kind: "owner", Harness: "steer-cap", State: store.AgentStateSleeping}, "", tmp, now)
	_ = ds.UpsertManagedAgent(store.Agent{ID: "agt-nosteer", Name: "nosteer", Kind: "owner", Harness: "nosteer-cap", State: store.AgentStateSleeping}, "", tmp, now)
	_ = ds.UpsertManagedAgent(store.Agent{ID: "agt-idle", Name: "idle", Kind: "owner", Harness: "steer-cap", State: store.AgentStateSleeping}, "", tmp, now)

	// 1. Idle agent with Steer capability -> degrades to follow_up (both response and DB row!).
	idleRes, err := o.Steer(context.Background(), "agt-idle", "human", "hello idle", "idem-idle")
	if err != nil {
		t.Fatalf("Steer(idle): %v", err)
	}
	if idleRes.EffectiveMode != "follow_up" || idleRes.DeliveredMidTurn {
		t.Fatalf("expected idle steer fallback to follow_up, got %+v", idleRes)
	}
	idleItems, _ := ds.ListAgentInbox("agt-idle", "", 10)
	if len(idleItems) == 0 || idleItems[0].Mode != "follow_up" {
		t.Fatalf("expected DB inbox mode=follow_up for idle steer fallback, got %+v", idleItems)
	}

	// Start active turns on agt-steer and agt-nosteer.
	_, _ = o.DeliverInbox(context.Background(), InboxDeliverRequest{AgentID: "agt-steer", Body: "turn1"})
	_, _ = o.DeliverInbox(context.Background(), InboxDeliverRequest{AgentID: "agt-nosteer", Body: "turn1"})
	started := map[string]bool{}
	for len(started) < 2 {
		id := <-turnStarted
		if id == "agt-steer" || id == "agt-nosteer" {
			started[id] = true
		}
	}

	// 2. Active turn + Capabilities.Steer==true -> mid-turn steer!
	midRes, err := o.Steer(context.Background(), "agt-steer", "human", "pivot now", "idem-mid")
	if err != nil {
		t.Fatalf("Steer(mid-turn): %v", err)
	}
	if midRes.EffectiveMode != "steer" || !midRes.DeliveredMidTurn {
		t.Fatalf("expected mid-turn steer delivery, got %+v", midRes)
	}
	steerAdp.mu.Lock()
	delCount := len(steerAdp.deliveries)
	steerAdp.mu.Unlock()
	if delCount != 1 {
		t.Fatalf("expected 1 adapter Deliver(ModeSteer) call, got %d", delCount)
	}

	// 3. Active turn + Capabilities.Steer==false -> clean fallback to follow_up in response AND DB row!
	fbRes, err := o.Steer(context.Background(), "agt-nosteer", "human", "cannot steer", "idem-fb")
	if err != nil {
		t.Fatalf("Steer(nosteer): %v", err)
	}
	if fbRes.EffectiveMode != "follow_up" || fbRes.DeliveredMidTurn {
		t.Fatalf("expected Capabilities.Steer==false fallback to follow_up, got %+v", fbRes)
	}
	fbItems, _ := ds.ListAgentInbox("agt-nosteer", "queued", 10)
	if len(fbItems) != 1 || fbItems[0].Mode != "follow_up" {
		t.Fatalf("expected queued inbox mode=follow_up on steer fallback, got %+v", fbItems)
	}
	noSteerAdp.mu.Lock()
	nsDel := len(noSteerAdp.deliveries)
	noSteerAdp.mu.Unlock()
	if nsDel != 0 {
		t.Fatalf("expected 0 Deliver calls on non-steer harness, got %d", nsDel)
	}

	close(releaseTurn)
}

func TestBlockedRoutingD26ApprovalFenceAndTimeout(t *testing.T) {
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	var mu sync.Mutex
	var curNow = time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { mu.Lock(); defer mu.Unlock(); return curNow }

	var notices []map[string]any
	var resolvedEvents []adapter.Event
	var brokerErr error
	var brokerCalls int

	adp := newControlFakeAdapter("tawl-native", true)
	o, err := New(Config{
		Store: ds, Driver: NewLocalPlacementDriver(ds, tmp, adp),
		Now: nowFn, BlockedTimeout: 30 * time.Second,
		Leader: LeaderConfig{InstanceID: "blk-1", LeaseTTL: time.Hour, Now: nowFn},
		OnBlockedNotice: func(_ context.Context, payload json.RawMessage) error {
			var m map[string]any
			_ = json.Unmarshal(payload, &m)
			mu.Lock()
			notices = append(notices, m)
			mu.Unlock()
			return nil
		},
		EventSink: adapter.CallbackSink{OnEvent: func(ev adapter.Event) {
			if ev.Type == "approval.resolved" {
				mu.Lock()
				resolvedEvents = append(resolvedEvents, ev)
				mu.Unlock()
			}
		}},
		CredentialBroker: func(_ context.Context, _ string, _ json.RawMessage) error {
			mu.Lock()
			defer mu.Unlock()
			brokerCalls++
			return brokerErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Stop()

	ok, err := o.Leader().TryAcquire(nowFn())
	if err != nil || !ok {
		t.Fatalf("acquire leader: %v", err)
	}
	fence, _ := o.Leader().Fence()

	// Seed warm parent, sleeping parent, and child workers.
	_ = ds.UpsertManagedAgent(store.Agent{ID: "warm-parent", Name: "warm", Kind: "owner", State: store.AgentStateIdleWarm}, "", tmp, nowFn())
	_ = ds.UpsertManagedAgent(store.Agent{ID: "sleep-parent", Name: "sleep", Kind: "owner", State: store.AgentStateSleeping}, "", tmp, nowFn())
	_ = ds.UpsertManagedAgent(store.Agent{ID: "child-a", Name: "ca", Kind: "worker", State: store.AgentStateActive}, "warm-parent", tmp, nowFn())
	_ = ds.UpsertManagedAgent(store.Agent{ID: "child-b", Name: "cb", Kind: "worker", State: store.AgentStateActive}, "sleep-parent", tmp, nowFn())

	// Mark child-a awake locally for live RespondPermission test.
	o.mu.Lock()
	o.awake["child-a"] = awakeHandle{harness: "tawl-native", nativeSessionID: "ns_a"}
	o.mu.Unlock()

	// 1. kind="approval": ALWAYS routes to human via transactional outbox (never parent inbox), mints nonce bound to fence!
	appLive, err := o.HandleBlocked(context.Background(), fence, adapter.Event{
		Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "child-a", SessionID: "s1", TurnSeq: 2,
		Payload: map[string]any{"kind": "approval", "request_id": "req-live-1", "tool_name": "bash", "summary": "deploy"},
	})
	if err != nil {
		t.Fatalf("HandleBlocked(approval): %v", err)
	}
	if appLive.FenceToken != fence.FenceToken || appLive.AdapterRequestID != "req-live-1" {
		t.Fatalf("approval not bound to fence/request: %+v", appLive)
	}
	if pInb, _ := ds.ListAgentInbox("warm-parent", "", 10); len(pInb) != 0 {
		t.Fatalf("approval must NEVER route to parent inbox, got %+v", pInb)
	}
	if _, err := o.ProcessOutboxOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Resolve live approval on matching fence -> calls adp.RespondPermission + emits C6 approval.resolved!
	if _, err := o.ResolveApproval(context.Background(), appLive.Nonce, "allow", "human-1", "looks good"); err != nil {
		t.Fatalf("ResolveApproval(live): %v", err)
	}
	adp.mu.Lock()
	if len(adp.permDecisions) != 1 || adp.permDecisions[0].RequestID != "req-live-1" || adp.permDecisions[0].Behavior != adapter.PermissionAllow {
		t.Fatalf("expected live RespondPermission, got %+v", adp.permDecisions)
	}
	adp.mu.Unlock()
	// Replay MUST fail with ErrApprovalConsumed.
	if _, err := o.ResolveApproval(context.Background(), appLive.Nonce, "allow", "human-1", ""); !errors.Is(err, store.ErrApprovalConsumed) {
		t.Fatalf("replay err=%v, want ErrApprovalConsumed", err)
	}

	// 2. Nonce survives fence rotation (fence_token 1->2) -> does NOT call stale RespondPermission, wakes via immediate inbox!
	appSleep, err := o.HandleBlocked(context.Background(), fence, adapter.Event{
		Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "child-a", SessionID: "s1", TurnSeq: 3,
		Payload: map[string]any{"kind": "approval", "request_id": "req-stale-fence", "summary": "after fence rotation"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Re-acquire leader lease (bumps fence_token 1 -> 2); even while child-a is still marked awake locally,
	// fence_token mismatch MUST skip stale RespondPermission and fall through to immediate inbox wake!
	if _, err := o.Leader().TryAcquire(nowFn().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	newFence, _ := o.Leader().Fence()
	if newFence.FenceToken == appSleep.FenceToken {
		t.Fatalf("expected rotated fence_token > %d, got %d", appSleep.FenceToken, newFence.FenceToken)
	}
	if _, err := o.ResolveApproval(context.Background(), appSleep.Nonce, "deny", "human-2", "nope"); err != nil {
		t.Fatalf("ResolveApproval(fence rotated): %v", err)
	}
	adp.mu.Lock()
	if len(adp.permDecisions) != 1 {
		t.Fatalf("stale fence_token must NOT call live RespondPermission, got %+v", adp.permDecisions)
	}
	adp.mu.Unlock()
	wakeItems, _ := ds.ListAgentInbox("child-a", "queued", 10)
	if len(wakeItems) != 1 || wakeItems[0].IdempotencyKey != "approval:"+appSleep.Nonce {
		t.Fatalf("expected immediate wake inbox item after sleep/fence rotation, got %+v", wakeItems)
	}

	// Refresh fence after re-acquire for subsequent HandleBlocked calls.
	fence = newFence

	// 3. kind="input" with warm parent -> routes to parent inbox + schedules blocked_timeout -> timeout escalates via outbox!
	appInpWarm, err := o.HandleBlocked(context.Background(), fence, adapter.Event{
		Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "child-a",
		Payload: map[string]any{"kind": "input", "summary": "which region?"},
	})
	if err != nil {
		t.Fatalf("HandleBlocked(input warm): %v", err)
	}
	if pInb, _ := ds.ListAgentInbox("warm-parent", "", 10); len(pInb) != 1 || !strings.Contains(pInb[0].Body, appInpWarm.Nonce) {
		t.Fatalf("expected warm parent inbox to receive input question with nonce, got %+v", pInb)
	}
	// Advance clock past BlockedTimeout (30s) -> ReconcileOnce fires blocked_timeout and writes blocked_notice to outbox!
	mu.Lock()
	curNow = curNow.Add(35 * time.Second)
	mu.Unlock()
	if err := o.ReconcileOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := o.ProcessOutboxOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	// 4. kind="input" with Sleeping cold-cache parent -> bypasses parent directly to human outbox!
	_, err = o.HandleBlocked(context.Background(), fence, adapter.Event{
		Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "child-b",
		Payload: map[string]any{"kind": "input", "summary": "need schema"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sInb, _ := ds.ListAgentInbox("sleep-parent", "", 10); len(sInb) != 0 {
		t.Fatalf("sleeping parent must be bypassed, got inbox %+v", sInb)
	}

	// 5. kind="auth" -> CredentialBroker succeeds (no outbox), then fails (escalates via outbox)!
	brokerErr = nil
	if _, err := o.HandleBlocked(context.Background(), fence, adapter.Event{
		Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "child-a",
		Payload: map[string]any{"kind": "auth", "summary": "refresh oauth"},
	}); err != nil {
		t.Fatal(err)
	}
	brokerErr = errors.New("token revoked")
	if _, err := o.HandleBlocked(context.Background(), fence, adapter.Event{
		Layer: adapter.LayerLifecycle, Type: "agent.blocked", AgentID: "child-a",
		Payload: map[string]any{"kind": "auth", "summary": "refresh oauth"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := o.ProcessOutboxOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if brokerCalls != 2 {
		t.Fatalf("expected 2 credential broker calls, got %d", brokerCalls)
	}
	if len(resolvedEvents) != 2 {
		t.Fatalf("expected 2 C6 approval.resolved events, got %d", len(resolvedEvents))
	}
	reasons := map[string]bool{}
	for _, n := range notices {
		if r, ok := n["reason"].(string); ok {
			reasons[r] = true
		}
	}
	for _, want := range []string{"human_approval_required", "blocked_timeout", "parent_sleeping_bypass", "credential_refresh_failed"} {
		if !reasons[want] {
			t.Fatalf("missing expected transactional outbox blocked_notice reason %q; got notices=%+v", want, notices)
		}
	}
}

func TestLiveRetireAgentTeardownAndChildPolicies(t *testing.T) {
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	adp := newControlFakeAdapter("tawl-native", true)
	o, err := New(Config{
		Store: ds, Driver: NewLocalPlacementDriver(ds, tmp, adp),
		Leader: LeaderConfig{InstanceID: "retire-live", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Stop()
	if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("acquire leader: %v", err)
	}
	fence, _ := o.Leader().Fence()
	now := time.Now().UTC()
	limits := store.SpawnGuardrailLimits{ParentMaySpawn: true, MaxSpawnsPerMin: 20, CarveFromParent: true}

	_, _ = ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{Agent: store.Agent{ID: "gp", BudgetUSD: 50}}, now)
	_, _ = ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{Agent: store.Agent{ID: "par", BudgetUSD: 20}, ParentID: "gp", Guardrails: limits}, now)
	_, _ = ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{Agent: store.Agent{ID: "ch", BudgetUSD: 10}, ParentID: "par", Guardrails: limits}, now)

	// Mark both par and ch awake with active tasks.
	o.mu.Lock()
	o.awake["par"] = awakeHandle{harness: "tawl-native", activeTaskID: "tsk-par"}
	o.awake["ch"] = awakeHandle{harness: "tawl-native", activeTaskID: "tsk-ch"}
	o.mu.Unlock()

	// 1. reject_if_active MUST fail closed WITHOUT canceling/sleeping live handles!
	if _, err := o.RetireAgent(context.Background(), "par", store.RetireRejectIfActive); !errors.Is(err, store.ErrActiveChildren) {
		t.Fatalf("reject_if_active err=%v, want ErrActiveChildren", err)
	}
	adp.mu.Lock()
	if len(adp.cancels) != 0 || len(adp.sleeps) != 0 {
		t.Fatalf("reject_if_active must not tear down handles: cancels=%v sleeps=%v", adp.cancels, adp.sleeps)
	}
	adp.mu.Unlock()

	// 2. cascade_retire cancels active tasks & calls Sleep on child+parent AND returns carved budget to gp!
	ret, err := o.RetireAgent(context.Background(), "par", store.RetireCascade)
	if err != nil || ret.State != store.AgentStateRetired {
		t.Fatalf("RetireAgent(cascade): got=%+v err=%v", ret, err)
	}
	adp.mu.Lock()
	cancels := append([]string(nil), adp.cancels...)
	sleeps := append([]string(nil), adp.sleeps...)
	adp.mu.Unlock()
	if !slices.Contains(cancels, "ch:tsk-ch") || !slices.Contains(cancels, "par:tsk-par") {
		t.Fatalf("expected active tasks canceled for ch & par, got %v", cancels)
	}
	if !slices.Contains(sleeps, "ch") || !slices.Contains(sleeps, "par") {
		t.Fatalf("expected Sleep called for ch & par, got %v", sleeps)
	}
	gpAfter, _ := ds.GetAgent("gp")
	if math.Abs(gpAfter.AllocatedChildBudgetUSD) > 1e-6 {
		t.Fatalf("expected all unspent carved budget returned to gp (allocated=0), got %v", gpAfter.AllocatedChildBudgetUSD)
	}
}
