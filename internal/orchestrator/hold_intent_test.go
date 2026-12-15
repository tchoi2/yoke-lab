package orchestrator

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/store"
)

type holdIntentTestAdapter struct {
	harness string
	runs    atomic.Int32
}

func (a *holdIntentTestAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{HarnessID: a.harness}
}

func (a *holdIntentTestAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	return adapter.StartOrWakeResp{NativeSessionID: req.NativeSessionID}, nil
}

func (a *holdIntentTestAdapter) RunTask(_ context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
	a.runs.Add(1)
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
}

func (a *holdIntentTestAdapter) Deliver(_ context.Context, _ adapter.DeliverReq) error {
	return nil
}

func (a *holdIntentTestAdapter) Interrupt(_ context.Context, _ string, _ int) error {
	return nil
}

func (a *holdIntentTestAdapter) CancelTask(_ context.Context, _, _ string) error {
	return nil
}

func (a *holdIntentTestAdapter) Terminate(_ context.Context, _ string) error {
	return nil
}

func (a *holdIntentTestAdapter) RespondPermission(_ context.Context, _ adapter.PermissionDecision) error {
	return nil
}

func (a *holdIntentTestAdapter) Sleep(_ context.Context, _ string) error {
	return nil
}

func (a *holdIntentTestAdapter) AttachPTY(_ context.Context, _ adapter.AttachPTYReq) error {
	return nil
}

func (a *holdIntentTestAdapter) Fork(_ context.Context, _ adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, nil
}

// TestHoldIntent_TOCTOUTurnAdmissionAndRetireCleanup proves:
//  1. markInFlight refuses admission when an unexpired hold intent exists under o.mu.
//  2. Even if executeTurn is entered directly while an unexpired hold intent is set
//     under o.mu (simulating a TOCTOU window), executeTurn refuses to admit the turn
//     and leaves queued inbox items untouched.
//  3. RetireAgent deletes the holdIntents map entry cleanly.
func TestHoldIntent_TOCTOUTurnAdmissionAndRetireCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	workDir := t.TempDir()
	adp := &holdIntentTestAdapter{harness: "claude-code"}
	orch, err := New(Config{
		Store:               ds,
		Driver:              NewLocalPlacementDriver(ds, workDir, adp),
		TickInterval:        10 * time.Minute,
		HoldIntentTTL:       5 * time.Second,
		WorkerIdleWarmGrace: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()

	deadline := time.Now().Add(5 * time.Second)
	leaderReady := false
	for time.Now().Before(deadline) {
		if orch.leader.IsReady() {
			leaderReady = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !leaderReady {
		t.Fatalf("timed out waiting for orchestrator leader readiness (isLeader=%v isReady=%v)", orch.IsLeader(), orch.leader.IsReady())
	}
	fence, ok := orch.leader.Fence()
	if !ok {
		t.Fatal("orchestrator did not become leader")
	}

	agt := store.Agent{
		ID:      "agt_toctou_cc",
		Name:    "toctou-cc",
		Kind:    "worker",
		Harness: "claude-code",
		State:   store.AgentStateSleeping,
	}
	if err := ds.UpsertManagedAgent(agt, "", workDir, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
		AgentID:  agt.ID,
		SenderID: "human",
		Mode:     "follow_up",
		Urgency:  "immediate",
		Body:     "must stay queued",
	}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	// Set an unexpired hold intent directly under o.mu.
	orch.mu.Lock()
	orch.setHoldIntentLocked(agt.ID, orch.now())
	orch.mu.Unlock()

	// 1. markInFlight must refuse admission.
	if orch.markInFlight(agt.ID) {
		t.Fatal("markInFlight admitted turn while hold intent was active")
	}

	// 2. Simulate TOCTOU: mark inFlight manually and enter executeTurn directly while
	// hold intent is active. executeTurn MUST refuse admission and leave inbox queued.
	orch.mu.Lock()
	orch.inFlight[agt.ID] = struct{}{}
	orch.mu.Unlock()
	orch.executeTurn(fence, agt)

	if adp.runs.Load() != 0 {
		t.Fatalf("executeTurn ran %d turns despite active hold intent", adp.runs.Load())
	}
	if orch.isInFlight(agt.ID) {
		t.Fatal("executeTurn left agent inFlight after refusing admission")
	}
	if cnt, err := ds.CountQueuedInbox(agt.ID); err != nil || cnt != 1 {
		t.Fatalf("queued inbox item was consumed despite hold intent guard: cnt=%d err=%v", cnt, err)
	}

	// 3. RetireAgent must delete the raw holdIntents map entry cleanly.
	if _, err := orch.RetireAgent(ctx, agt.ID, store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	orch.mu.Lock()
	_, exists := orch.holdIntents[agt.ID]
	orch.mu.Unlock()
	if exists {
		t.Fatal("RetireAgent did not delete holdIntents entry")
	}

	// 4. Retired agent and ErrRewindActive MUST NOT register a hold intent even with a human principal.
	humanCtx := authz.WithPrincipal(ctx, authz.LocalUID(1000))
	if _, err := orch.AcquireAgentHold(humanCtx, AcquireHoldRequest{AgentID: agt.ID}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("AcquireAgentHold on retired agent: err=%v, want ErrConflict", err)
	}
	if orch.HasActiveHoldIntent(agt.ID) {
		t.Fatal("retired agent error must not register hold intent")
	}

	agtRw := store.Agent{
		ID:      "agt_toctou_rw",
		Name:    "toctou-rw",
		Kind:    "worker",
		Harness: "claude-code",
		State:   store.AgentStateSleeping,
	}
	if err := ds.UpsertManagedAgent(agtRw, "", workDir, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	orch.mu.Lock()
	orch.rewinding[agtRw.ID] = struct{}{}
	orch.mu.Unlock()
	if _, err := orch.AcquireAgentHold(humanCtx, AcquireHoldRequest{AgentID: agtRw.ID}); !errors.Is(err, ErrRewindActive) {
		t.Fatalf("AcquireAgentHold while rewinding: err=%v, want ErrRewindActive", err)
	}
	orch.mu.Lock()
	delete(orch.rewinding, agtRw.ID)
	_, rwIntent := orch.holdIntents[agtRw.ID]
	orch.mu.Unlock()
	if rwIntent {
		t.Fatal("ErrRewindActive must not register hold intent")
	}
}

func TestCanRegisterHoldIntent(t *testing.T) {
	cases := []struct {
		name string
		ctx  context.Context
		want bool
	}{
		{name: "missing_principal_defaults_false", ctx: context.Background(), want: false},
		{name: "agent_principal_rejected", ctx: authz.WithPrincipal(context.Background(), authz.Agent("agt_1", "local:1000", "tok")), want: false},
		{name: "unknown_kind_rejected", ctx: authz.WithPrincipal(context.Background(), authz.Principal{Kind: "other", ID: "x"}), want: false},
		{name: "local_human_allowed", ctx: authz.WithPrincipal(context.Background(), authz.LocalUID(1000)), want: true},
		{name: "system_allowed", ctx: authz.WithPrincipal(context.Background(), authz.System()), want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := canRegisterHoldIntent(tc.ctx); got != tc.want {
				t.Fatalf("canRegisterHoldIntent(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
