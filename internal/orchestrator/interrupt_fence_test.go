package orchestrator_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
)

type turnFenceAdapter struct {
	mu              sync.Mutex
	turnCount       int
	turnStarted     chan int
	turnRelease     map[int]chan struct{}
	interruptCalls  []int
	interruptCancel map[int]context.CancelFunc
}

func newTurnFenceAdapter() *turnFenceAdapter {
	return &turnFenceAdapter{
		turnStarted:     make(chan int, 8),
		turnRelease:     make(map[int]chan struct{}),
		interruptCancel: make(map[int]context.CancelFunc),
	}
}

func (a *turnFenceAdapter) Descriptor() adapter.HarnessDescriptor {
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

func (a *turnFenceAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	return adapter.StartOrWakeResp{NativeSessionID: "ns_" + req.AgentID, SessionKey: "yoke-native:" + req.AgentID}, nil
}

func (a *turnFenceAdapter) RunTask(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	turnCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	a.mu.Lock()
	a.turnCount++
	seq := a.turnCount
	rel := a.turnRelease[seq]
	if rel == nil {
		rel = make(chan struct{})
		a.turnRelease[seq] = rel
	}
	a.interruptCancel[seq] = cancel
	a.mu.Unlock()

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
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, TurnSeq: seq, Report: "turn done"}, nil
	case <-turnCtx.Done():
		return adapter.TaskOutcome{Status: adapter.TaskCanceled, TurnSeq: seq, Error: "interrupted"}, nil
	}
}

func (a *turnFenceAdapter) Deliver(context.Context, adapter.DeliverReq) error { return nil }

func (a *turnFenceAdapter) Interrupt(_ context.Context, _ string, expectedTurn int) error {
	a.mu.Lock()
	a.interruptCalls = append(a.interruptCalls, expectedTurn)
	cancel := a.interruptCancel[a.turnCount]
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

func (a *turnFenceAdapter) CancelTask(context.Context, string, string) error { return nil }
func (a *turnFenceAdapter) Terminate(context.Context, string) error          { return nil }
func (a *turnFenceAdapter) RespondPermission(context.Context, adapter.PermissionDecision) error {
	return nil
}
func (a *turnFenceAdapter) Sleep(context.Context, string) error { return nil }
func (a *turnFenceAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error {
	return nil
}
func (a *turnFenceAdapter) Fork(context.Context, adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, nil
}

func TestOrchestratorInterruptExpectedTurnFencing(t *testing.T) {
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	adp := newTurnFenceAdapter()
	adp.turnRelease[1] = make(chan struct{})
	adp.turnRelease[2] = make(chan struct{})
	adp.turnRelease[3] = make(chan struct{})

	idx, err := spec.NewIndexWithBlobStore("", ds)
	if err != nil {
		t.Fatalf("spec.NewIndexWithBlobStore: %v", err)
	}
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              orchestrator.NewLocalPlacementDriver(ds, tmp, adp),
		SpecIndex:           idx,
		TickInterval:        25 * time.Millisecond,
		OwnerIdleWarmGrace:  5 * time.Minute,
		WorkerIdleWarmGrace: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	orch.Start(ctx)
	defer orch.Stop()

	waitForCondition(t, 5*time.Second, "leader elected", func() bool {
		return orch.Leader().IsLeader()
	})

	workDir := filepath.Join(tmp, "ws")
	spawnRes, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt_fence_1",
		Name:    "fence-worker",
		SpecRef: "coordinator",
		Harness: "yoke-native",
		WorkDir: workDir,
		Prompt:  "turn 1 work",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	// Wait for Turn 1 to start and finish cleanly.
	select {
	case seq := <-adp.turnStarted:
		if seq != 1 {
			t.Fatalf("first turn seq = %d, want 1", seq)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for turn 1")
	}
	if got := orch.CurrentTurnSeq("agt_fence_1"); got != 1 {
		t.Fatalf("CurrentTurnSeq during turn 1 = %d, want 1", got)
	}
	close(adp.turnRelease[1])
	waitForCondition(t, 5*time.Second, "turn 1 settled", func() bool {
		tk, terr := ds.GetTask(spawnRes.FoundingTaskID)
		if terr != nil || tk.Status != store.TaskStatusCompleted {
			return false
		}
		agt, aerr := ds.GetAgent("agt_fence_1")
		return aerr == nil && agt.State == store.AgentStateIdleWarm
	})

	// 1. Late interrupt for turn 1 after turn 1 already ended (idle_warm) MUST fail with ErrTurnMismatch.
	if err := orch.Interrupt(ctx, "agt_fence_1", 1); !errors.Is(err, orchestrator.ErrTurnMismatch) {
		t.Fatalf("late Interrupt after turn 1 ended = %v, want ErrTurnMismatch", err)
	}

	// 2. Start Turn 2.
	del2, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{
		AgentID:    "agt_fence_1",
		SenderID:   "human",
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "turn 2 work",
		CreateTask: true,
	})
	if err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	select {
	case seq := <-adp.turnStarted:
		if seq != 2 {
			t.Fatalf("second turn seq = %d, want 2", seq)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for turn 2")
	}
	if got := orch.CurrentTurnSeq("agt_fence_1"); got != 2 {
		t.Fatalf("CurrentTurnSeq during turn 2 = %d, want 2", got)
	}

	// 3. Stale Ctrl-C with expected_turn=1 while Turn 2 is active MUST fail with ErrTurnMismatch
	//    and MUST NOT call adapter.Interrupt or poison Turn 2!
	if err := orch.Interrupt(ctx, "agt_fence_1", 1); !errors.Is(err, orchestrator.ErrTurnMismatch) {
		t.Fatalf("stale Interrupt(expected_turn=1) during turn 2 = %v, want ErrTurnMismatch", err)
	}
	adp.mu.Lock()
	callsAfterStale := len(adp.interruptCalls)
	adp.mu.Unlock()
	if callsAfterStale != 0 {
		t.Fatalf("stale Interrupt must NOT reach adapter; got %d adapter calls", callsAfterStale)
	}

	// Turn 2 completes cleanly (verifying interruptedAgents flag was NOT poisoned by stale Interrupt).
	close(adp.turnRelease[2])
	waitForCondition(t, 5*time.Second, "turn 2 completed cleanly", func() bool {
		tk, terr := ds.GetTask(del2.TaskID)
		return terr == nil && tk.Status == store.TaskStatusCompleted
	})

	// 4. Start Turn 3 and verify matching expected_turn=3 interrupts it cleanly.
	del3, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{
		AgentID:    "agt_fence_1",
		SenderID:   "human",
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "turn 3 work",
		CreateTask: true,
	})
	if err != nil {
		t.Fatalf("DeliverInbox turn 3: %v", err)
	}
	select {
	case seq := <-adp.turnStarted:
		if seq != 3 {
			t.Fatalf("third turn seq = %d, want 3", seq)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for turn 3")
	}
	if err := orch.Interrupt(ctx, "agt_fence_1", 3); err != nil {
		t.Fatalf("matching Interrupt(expected_turn=3) failed: %v", err)
	}
	waitForCondition(t, 5*time.Second, "turn 3 interrupted", func() bool {
		tk, terr := ds.GetTask(del3.TaskID)
		return terr == nil && tk.Status == store.TaskStatusFailed && tk.Outcome == "interrupted"
	})
	adp.mu.Lock()
	gotCalls := append([]int(nil), adp.interruptCalls...)
	adp.mu.Unlock()
	if len(gotCalls) != 1 || gotCalls[0] != 3 {
		t.Fatalf("adapter Interrupt calls = %v, want [3]", gotCalls)
	}
}
