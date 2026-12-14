package orchestrator

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
)

type earlyReturnTurnAdapter struct {
	mu             sync.Mutex
	calls          int
	adapterTurnSeq int
	turnStarted    chan int
	turnCancel     context.CancelFunc
	turnRelease    chan struct{}
	interruptSeqs  []int
}

func newEarlyReturnTurnAdapter() *earlyReturnTurnAdapter {
	return &earlyReturnTurnAdapter{
		turnStarted: make(chan int, 4),
		turnRelease: make(chan struct{}),
	}
}

func (a *earlyReturnTurnAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID:    "yoke-native",
		LoopLocation: adapter.LoopLocationWorkspace,
		Slots: map[string]adapter.PolicySlotLevel{
			"compact_at": adapter.SlotNative, "output_cap": adapter.SlotNative,
			"report_cap": adapter.SlotNative, "tool_allowlist": adapter.SlotNative,
			"model_override": adapter.SlotNative,
		},
		Capabilities: adapter.Capabilities{Steer: true, Interrupt: true},
	}
}

func (a *earlyReturnTurnAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	return adapter.StartOrWakeResp{NativeSessionID: "ns_" + req.AgentID, SessionKey: "yoke-native:" + req.AgentID}, nil
}

func (a *earlyReturnTurnAdapter) RunTask(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	a.mu.Lock()
	a.calls++
	callNum := a.calls
	if callNum == 1 {
		// Early return BEFORE incrementing adapterTurnSeq (simulates ErrTurnActive / empty prompt / early return).
		a.mu.Unlock()
		return adapter.TaskOutcome{Status: adapter.TaskFailed, Error: adapter.ErrTurnActive.Error()}, adapter.ErrTurnActive
	}
	a.adapterTurnSeq++
	seq := a.adapterTurnSeq
	turnCtx, cancel := context.WithCancel(ctx)
	a.turnCancel = cancel
	rel := a.turnRelease
	a.mu.Unlock()
	defer cancel()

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
	a.turnStarted <- seq

	select {
	case <-rel:
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, TurnSeq: seq, Report: "done"}, nil
	case <-turnCtx.Done():
		return adapter.TaskOutcome{Status: adapter.TaskCanceled, TurnSeq: seq, Error: "interrupted"}, nil
	}
}

func (a *earlyReturnTurnAdapter) Deliver(context.Context, adapter.DeliverReq) error { return nil }

func (a *earlyReturnTurnAdapter) Interrupt(_ context.Context, _ string, expectedTurn int) error {
	a.mu.Lock()
	a.interruptSeqs = append(a.interruptSeqs, expectedTurn)
	curSeq := a.adapterTurnSeq
	cancel := a.turnCancel
	a.mu.Unlock()
	if expectedTurn != 0 && expectedTurn != curSeq {
		return nil
	}
	if cancel != nil {
		cancel()
	}
	return nil
}

func (a *earlyReturnTurnAdapter) CancelTask(context.Context, string, string) error { return nil }
func (a *earlyReturnTurnAdapter) Terminate(context.Context, string) error          { return nil }
func (a *earlyReturnTurnAdapter) RespondPermission(context.Context, adapter.PermissionDecision) error {
	return nil
}
func (a *earlyReturnTurnAdapter) Sleep(context.Context, string) error { return nil }
func (a *earlyReturnTurnAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error {
	return nil
}
func (a *earlyReturnTurnAdapter) Fork(context.Context, adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, nil
}

func runEarlyReturnTurnSyncScenario(t *testing.T, maxOnlyMutant bool) (interruptErr error, observedSeq int, orchSeq int) {
	t.Helper()
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	idx, err := spec.NewIndexWithBlobStore("", ds)
	if err != nil {
		t.Fatalf("NewIndexWithBlobStore: %v", err)
	}
	adp := newEarlyReturnTurnAdapter()
	orch, err := New(Config{
		Store:               ds,
		Driver:              NewLocalPlacementDriver(ds, tmp, adp),
		SpecIndex:           idx,
		TickInterval:        25 * time.Millisecond,
		OwnerIdleWarmGrace:  5 * time.Minute,
		WorkerIdleWarmGrace: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	orch.testMutantMaxOnlyTurnSeq = maxOnlyMutant

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	orch.Start(ctx)
	defer orch.Stop()

	waitCond(t, 5*time.Second, "leader elected", func() bool {
		return orch.Leader().IsLeader()
	})

	// 1. First turn: beginAwakeTurn increments h.turnSeq to 1, but adapter RunTask returns ErrTurnActive
	//    BEFORE incrementing its own adapterTurnSeq (stays 0). Agent stays awake (idle_warm).
	spawnRes, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID:      "agt_t1_drift",
		Name:    "t1-drift",
		SpecRef: "coordinator",
		Harness: "yoke-native",
		WorkDir: filepath.Join(tmp, "ws"),
		Prompt:  "first turn early-returns",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	waitCond(t, 5*time.Second, "first turn settled failed", func() bool {
		tk, terr := ds.GetTask(spawnRes.FoundingTaskID)
		if terr != nil || tk.Status != store.TaskStatusFailed {
			return false
		}
		agt, aerr := ds.GetAgent("agt_t1_drift")
		return aerr == nil && agt.State == store.AgentStateIdleWarm
	})

	// 2. Second turn on the same wake: beginAwakeTurn bumps h.turnSeq to 2, while adapter increments
	//    adapterTurnSeq to 1 and emits Trusted TurnSeq=1.
	del2, err := orch.DeliverInbox(ctx, InboxDeliverRequest{
		AgentID:    "agt_t1_drift",
		SenderID:   "human",
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "second turn active",
		CreateTask: true,
	})
	if err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	select {
	case observedSeq = <-adp.turnStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for second turn to start")
	}
	if observedSeq != 1 {
		t.Fatalf("expected adapter-reported TurnSeq=1 on second turn, got %d", observedSeq)
	}
	orchSeq = orch.CurrentTurnSeq("agt_t1_drift")

	// 3. Interrupt with the adapter-reported TurnSeq (exactly what the TUI observes and sends).
	interruptErr = orch.Interrupt(ctx, "agt_t1_drift", observedSeq)
	if interruptErr != nil {
		close(adp.turnRelease)
		waitCond(t, 5*time.Second, "turn 2 completed after rejected interrupt", func() bool {
			tk, terr := ds.GetTask(del2.TaskID)
			return terr == nil && tk.Status == store.TaskStatusCompleted
		})
		return interruptErr, observedSeq, orchSeq
	}

	waitCond(t, 5*time.Second, "turn 2 interrupted cleanly", func() bool {
		tk, terr := ds.GetTask(del2.TaskID)
		return terr == nil && tk.Status == store.TaskStatusFailed && tk.Outcome == "interrupted"
	})
	return nil, observedSeq, orchSeq
}

// TestOrchestratorInterrupt_EarlyReturnRealignsToAdapterTurnSeq verifies that when an adapter
// returns early (e.g. ErrTurnActive) before incrementing its turn counter, the next trusted
// adapter TurnSeq overwrites h.turnSeq so Interrupt with the adapter-reported seq succeeds.
// Run with YOKE_TEST_T1_MUTANT=1 to prove the max-only mutant makes this test go RED.
func TestOrchestratorInterrupt_EarlyReturnRealignsToAdapterTurnSeq(t *testing.T) {
	mutant := os.Getenv("YOKE_TEST_T1_MUTANT") == "1"
	err, observedSeq, orchSeq := runEarlyReturnTurnSyncScenario(t, mutant)
	if err != nil {
		t.Fatalf("Interrupt(expected_turn=%d) failed with %v (orchSeq=%d, mutant=%v)", observedSeq, err, orchSeq, mutant)
	}
	if orchSeq != observedSeq {
		t.Fatalf("orchestrator CurrentTurnSeq=%d != adapter TurnSeq=%d (mutant=%v)", orchSeq, observedSeq, mutant)
	}
}

// TestOrchestratorInterrupt_T1MutantMaxOnlyCauses409Drift directly proves the max-only mutant
// causes persistent turn-counter divergence and ErrTurnMismatch (HTTP 409).
func TestOrchestratorInterrupt_T1MutantMaxOnlyCauses409Drift(t *testing.T) {
	err, observedSeq, orchSeq := runEarlyReturnTurnSyncScenario(t, true)
	if !errors.Is(err, ErrTurnMismatch) {
		t.Fatalf("expected max-only mutant to fail with ErrTurnMismatch (409), got err=%v (observedSeq=%d orchSeq=%d)", err, observedSeq, orchSeq)
	}
	if orchSeq <= observedSeq {
		t.Fatalf("expected max-only mutant orchSeq (%d) > adapter observedSeq (%d)", orchSeq, observedSeq)
	}
}
