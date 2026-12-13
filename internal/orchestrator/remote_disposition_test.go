package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/sandbox/remote"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

// TestDecideDispositionTable exhaustively pins the centralized decideDisposition matrix
// across every (env.State x pollResult.State x pollErr x snapshotVerified) combination.
func TestDecideDispositionTable(t *testing.T) {
	if isTypedSandboxNotFound(nil) {
		t.Fatalf("isTypedSandboxNotFound(nil) MUST be false")
	}
	for _, untyped := range []error{
		errors.New("not found"),
		errors.New("404 not found"),
		errors.New("403 forbidden"),
		errors.New("already destroyed"),
		ErrRemoteDriverNotFound,
		remote.ErrDriverLost,
		&sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInternal, Message: "403 forbidden not found"},
		&sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeTimeout, Message: "timeout"},
	} {
		if isTypedSandboxNotFound(untyped) {
			t.Fatalf("isTypedSandboxNotFound(%v) MUST be false (no substring matching)", untyped)
		}
	}
	for _, typed := range []error{
		sandboxdriver.ErrNotFound,
		fmt.Errorf("wrapped: %w", sandboxdriver.ErrNotFound),
		remote.ErrSandboxNotFound,
		&sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeNotFound, Message: "gone"},
	} {
		if !isTypedSandboxNotFound(typed) {
			t.Fatalf("isTypedSandboxNotFound(%v) MUST be true", typed)
		}
	}

	envStates := []string{"running", "degraded", "reap_pending", "sleeping", "suspended", ""}
	pollStates := []string{
		sandboxdriver.StateRunning,
		sandboxdriver.StateSuspended,
		sandboxdriver.StateStopped,
		sandboxdriver.StateCrashed,
		sandboxdriver.StateUnknown,
		"",
	}
	pollErrCases := []struct {
		name      string
		err       error
		typedGone bool
	}{
		{name: "nil", err: nil},
		{name: "typed_driver_ErrNotFound", err: sandboxdriver.ErrNotFound, typedGone: true},
		{name: "typed_remote_ErrSandboxNotFound", err: remote.ErrSandboxNotFound, typedGone: true},
		{name: "typed_rpc_ErrCodeNotFound", err: &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeNotFound, Message: "missing"}, typedGone: true},
		{name: "missing_driver", err: ErrRemoteDriverNotFound},
		{name: "auth_failure", err: &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInternal, Message: "403 unauthorized / forbidden"}},
		{name: "rpc_timeout", err: &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeTimeout, Message: "timed out"}},
		{name: "driver_lost", err: remote.ErrDriverLost},
		{name: "untyped_404_string", err: errors.New("http 404 not found")},
		{name: "untyped_403_string", err: errors.New("403 forbidden")},
	}

	total := 0
	for _, envState := range envStates {
		for _, snapPending := range []bool{false, true} {
			for _, pollState := range pollStates {
				for _, pec := range pollErrCases {
					for _, snapVerified := range []bool{false, true} {
						total++
						env := store.Environment{State: envState, SnapshotPending: snapPending}
						ev := remote.StateEvent{State: pollState}
						got := decideDisposition(env, ev, pec.err, snapVerified)

						var want remoteDisposition
						switch {
						case pec.err != nil && pec.typedGone:
							want = dispositionDestroy
						case pec.err != nil:
							want = dispositionReapPending
						case pollState == sandboxdriver.StateStopped || pollState == sandboxdriver.StateCrashed:
							want = dispositionDestroy
						case pollState == sandboxdriver.StateRunning:
							if envState == "degraded" || snapPending || !snapVerified {
								want = dispositionSnapshotThenDestroy
							} else {
								want = dispositionDestroy
							}
						case pollState == sandboxdriver.StateSuspended:
							if envState == "reap_pending" && snapVerified && !snapPending {
								want = dispositionDestroy
							} else {
								want = dispositionKeep
							}
						default: // StateUnknown or empty with pollErr == nil
							if envState == "reap_pending" {
								want = dispositionReapPending
							} else {
								want = dispositionKeep
							}
						}

						if got != want {
							t.Fatalf("decideDisposition(env=%q, pending=%v, poll=%q, err=%s, verified=%v) = %s, want %s",
								envState, snapPending, pollState, pec.name, snapVerified, got, want)
						}
					}
				}
			}
		}
	}
	if total != len(envStates)*2*len(pollStates)*len(pollErrCases)*2 {
		t.Fatalf("unexpected matrix count %d", total)
	}
}

// TestDeliberateReapNotLeakedWhenIdle pins Nit 1:
// reaping a remote sandbox when the agent is NOT in flight must not leave stale entries
// in o.deliberateReap (preventing unbounded map growth).
func TestDeliberateReapNotLeakedWhenIdle(t *testing.T) {
	ds, err := store.OpenDaemonStore(t.TempDir() + "/daemon.db")
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	drv := NewLocalPlacementDriver(ds, t.TempDir())
	o, err := New(Config{Store: ds, Driver: drv})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Simulate an idle agent (not in o.inFlight) holding a liveRemoteSandbox entry.
	o.mu.Lock()
	o.remoteSandboxes["agt_idle"] = &liveRemoteSandbox{
		driverName:  "cloud",
		envID:       "env_idle",
		workspaceID: "ws_idle",
		sandboxID:   "sb_idle_1",
	}
	o.sandboxToAgent["cloud:sb_idle_1"] = "agt_idle"
	o.mu.Unlock()

	o.reapRemoteSandbox(context.Background(), "agt_idle", false, "retire")

	o.mu.Lock()
	leakedIdle := len(o.deliberateReap)
	o.mu.Unlock()
	if leakedIdle != 0 {
		t.Fatalf("expected 0 deliberateReap entries when agent not in flight, got %d", leakedIdle)
	}

	// Contrast: when the agent IS in flight, deliberateReap MUST be recorded so executeTurn skips cleanly.
	o.mu.Lock()
	o.inFlight["agt_busy"] = struct{}{}
	o.remoteSandboxes["agt_busy"] = &liveRemoteSandbox{
		driverName:  "cloud",
		envID:       "env_busy",
		workspaceID: "ws_busy",
		sandboxID:   "sb_busy_1",
	}
	o.sandboxToAgent["cloud:sb_busy_1"] = "agt_busy"
	o.mu.Unlock()

	o.reapRemoteSandbox(context.Background(), "agt_busy", false, "terminate")

	if got := o.consumeDeliberateReap("sb_busy_1"); got != "terminate" {
		t.Fatalf("expected deliberateReap='terminate' for in-flight agent, got %q", got)
	}
	o.mu.Lock()
	afterConsume := len(o.deliberateReap)
	o.mu.Unlock()
	if afterConsume != 0 {
		t.Fatalf("expected 0 deliberateReap entries after consume, got %d", afterConsume)
	}
}

// TestRemoteS1_DefenseInDepthAndReapPendingBudgetPreserved pins S1(b) + optional nit:
//  1. An agent marked inFlight or creatingRemote is strictly protected from reconcile teardown.
//  2. ErrRemoteReapPending in handlePreTurnFailure does NOT increment rescheduleAttempts or
//     exhaust MaxRescheduleAttempts while awaiting ProcessPendingRemoteReapsOnce.
func TestRemoteS1_DefenseInDepthAndReapPendingBudgetPreserved(t *testing.T) {
	ds, err := store.OpenDaemonStore(t.TempDir() + "/daemon.db")
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	drv := NewLocalPlacementDriver(ds, t.TempDir())
	o, err := New(Config{Store: ds, Driver: drv, MaxRescheduleAttempts: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if ok, err := o.Leader().TryAcquire(o.now()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	fence, _ := o.Leader().Fence()

	const aid = "agt_s1_nit"
	if err := ds.UpsertManagedAgent(store.Agent{ID: aid, Name: aid, Harness: "tawl-native", State: store.AgentStateSleeping}, "", t.TempDir(), o.now()); err != nil {
		t.Fatalf("UpsertManagedAgent: %v", err)
	}

	// Defense in depth: inFlight protects agent even if sandbox_id/reap_pending is present.
	o.mu.Lock()
	o.inFlight[aid] = struct{}{}
	o.mu.Unlock()
	if !o.isAgentActivelyRunningOrCreating(aid, "sb_1", "ref_1", "reap_pending") {
		t.Fatalf("expected inFlight agent protected from reconcile")
	}
	o.mu.Lock()
	delete(o.inFlight, aid)
	o.mu.Unlock()

	// Optional nit: repeated ErrRemoteReapPending pre-turn failures MUST NOT burn rescheduleAttempts!
	agt, _ := ds.GetAgent(aid)
	for i := 0; i < 5; i++ {
		o.handlePreTurnFailure(fence, agt, fmt.Errorf("awaiting reap: %w", ErrRemoteReapPending))
	}
	o.mu.Lock()
	attempts := o.rescheduleAttempts[aid]
	o.mu.Unlock()
	if attempts != 0 {
		t.Fatalf("expected 0 rescheduleAttempts burned on ErrRemoteReapPending, got %d", attempts)
	}
	agtAfter, _ := ds.GetAgent(aid)
	if agtAfter.State != store.AgentStateRescheduling {
		t.Fatalf("expected agent still in rescheduling (not permanently failed to sleeping), got %s", agtAfter.State)
	}
}

type countingRemoteQueryStore struct {
	store.Store
	listRemoteCalls atomic.Int64
	getEnvCalls     atomic.Int64
}

func (c *countingRemoteQueryStore) ListRemoteAgentsForReconcile() ([]store.RemoteAgentEnvironment, error) {
	c.listRemoteCalls.Add(1)
	return c.Store.ListRemoteAgentsForReconcile()
}

func (c *countingRemoteQueryStore) GetAgentEnvironment(agentID string) (store.Environment, error) {
	c.getEnvCalls.Add(1)
	return c.Store.GetAgentEnvironment(agentID)
}

// TestReconcilerIdleReapLoopDoesNotHammerStoreOnTickInterval pins the #43 tick-stall fix:
// when zero reap_pending remote environments exist, runReapLoop does not poll SQLite on
// TickInterval and ReconcileOnce does not execute per-candidate GetAgentEnvironment JOINs.
func TestReconcilerIdleReapLoopDoesNotHammerStoreOnTickInterval(t *testing.T) {
	ds, err := store.OpenDaemonStore(t.TempDir() + "/daemon.db")
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	cs := &countingRemoteQueryStore{Store: ds}
	drv := NewLocalPlacementDriver(cs, t.TempDir())
	o, err := New(Config{
		Store:                 cs,
		Driver:                drv,
		TickInterval:          10 * time.Millisecond,
		RemoteReapBaseBackoff: 5 * time.Second,
		WakeQueue: WakeQueueConfig{
			ColdBootsPerSec:     1,
			Burst:               1,
			MaxActive:           1,
			ReservedInteractive: 1, // non-interactive cap = 0 so queued workers stay throttled across ticks
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	now := time.Now().UTC()
	for i := 0; i < 12; i++ {
		id := fmt.Sprintf("w-%02d", i)
		if err := ds.UpsertManagedAgent(store.Agent{
			ID: id, Name: id, Kind: "worker", Harness: "tawl-native", State: store.AgentStateSleeping,
		}, "", "", now); err != nil {
			t.Fatal(err)
		}
		if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
			AgentID: id, Mode: "follow_up", Urgency: "immediate", Body: "work",
		}, now); err != nil {
			t.Fatal(err)
		}
	}

	o.Start(context.Background())
	defer o.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if o.ReconcileTicks() >= 10 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if o.ReconcileTicks() < 10 {
		t.Fatalf("expected >= 10 reconcile ticks, got %d", o.ReconcileTicks())
	}

	// Startup OnAcquire runs ListRemoteAgentsForReconcile once and clears reapPendingDirty.
	// Across >=10 ReconcileOnce ticks with 12 queued workers each, we must NOT hammer SQLite
	// with ListRemoteAgentsForReconcile on TickInterval or per-candidate GetAgentEnvironment JOINs.
	if got := cs.listRemoteCalls.Load(); got > 2 {
		t.Fatalf("expected <= 2 ListRemoteAgentsForReconcile calls when idle, got %d (ticks=%d)", got, o.ReconcileTicks())
	}
	if got := cs.getEnvCalls.Load(); got != 0 {
		t.Fatalf("expected 0 GetAgentEnvironment calls in ReconcileOnce for throttled local workers, got %d", got)
	}

	// Verify notifyReap() still wakes runReapLoop immediately when a reap_pending event arrives.
	before := cs.listRemoteCalls.Load()
	o.notifyReap()
	notifyDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(notifyDeadline) {
		if cs.listRemoteCalls.Load() > before {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cs.listRemoteCalls.Load() <= before {
		t.Fatalf("expected notifyReap() to wake runReapLoop immediately")
	}
}
