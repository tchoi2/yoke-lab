package orchestrator_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
)

func TestAsyncSnapshotCoord_BurstCoalescingAtMostTwoSnapshots(t *testing.T) {
	orchestrator.ParallelTest(t)
	var snapCount atomic.Int32
	firstSnapEntered := make(chan struct{}, 1)
	releaseFirstSnap := make(chan struct{})

	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.RemoteSnapshotHook = func(ctx context.Context, _, _ string) error {
			n := snapCount.Add(1)
			if n == 1 {
				select {
				case firstSnapEntered <- struct{}{}:
				default:
				}
				select {
				case <-releaseFirstSnap:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		}
	}, nil)
	defer func() {
		select {
		case <-releaseFirstSnap:
		default:
			close(releaseFirstSnap)
		}
		h.cleanup()
	}()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-coalesce")

	// 1. First exec triggers snapshot #1 (which blocks in hook).
	if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agt.ID,
		Command: "echo v0 > burst.txt",
	}); err != nil {
		t.Fatalf("ExecAgent #0: %v", err)
	}
	select {
	case <-firstSnapEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first async snapshot to enter hook")
	}

	// Verify async-snapshot keep-awake lease is held while snapshot #1 is in flight!
	if !h.orch.HasPendingRemoteSnapshot(agt.ID) || !h.orch.HasActiveKeepAlive(agt.ID, time.Now().UTC()) {
		t.Fatalf("expected pending snapshot and active keep-awake lease while snapshot #1 is in flight")
	}

	// 2. Fire a rapid burst of 10 more execs while snapshot #1 is in flight.
	const burstN = 10
	for i := 1; i <= burstN; i++ {
		if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
			AgentID: agt.ID,
			Command: fmt.Sprintf("printf 'v%d\\n' > burst.txt", i),
		}); err != nil {
			t.Fatalf("ExecAgent #%d: %v", i, err)
		}
	}

	// Release snapshot #1; all 10 queued execs must coalesce into at most ONE follow-up snapshot.
	close(releaseFirstSnap)

	// DiffAgentWorkspace waits for coveredSeq >= mutationSeq!
	diffRep, err := h.orch.DiffAgentWorkspaceWithOptions(ctx, agt.ID, orchestrator.DiffWorkspaceOptions{IncludePatch: true})
	if err != nil {
		t.Fatalf("DiffAgentWorkspaceWithOptions: %v", err)
	}
	if !strings.Contains(diffRep.Patch, "+v10") {
		t.Fatalf("expected final burst write v10 in verified diff patch, got:\n%s", diffRep.Patch)
	}

	gotSnaps := snapCount.Load()
	if gotSnaps > 2 {
		t.Fatalf("coalescing invariant violated: burst of %d execs produced %d snapshots (want <= 2)", burstN+1, gotSnaps)
	}
	st := h.orch.RemoteSnapshotState(agt.ID)
	// Each exec advances MutationSeq once pre-exec (R2 durable pending) and once post-exec (schedule).
	if st.CoveredSeq != st.MutationSeq || st.MutationSeq != uint64(2*(burstN+1)) {
		t.Fatalf("unexpected coord seq state after burst: %+v", st)
	}
	if st.HasLease || h.orch.HasPendingRemoteSnapshot(agt.ID) {
		t.Fatalf("expected lease released and no pending snapshot after coverage: %+v", st)
	}
}

func TestAsyncSnapshotCoord_TurnBoundarySupersedesBurstOfExecsInExactOneSnapshot(t *testing.T) {
	orchestrator.ParallelTest(t)
	var snapCount atomic.Int32
	blk := &blockingRemoteAdapter{
		startedCh: make(chan struct{}, 2),
		releaseCh: make(chan struct{}),
	}
	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			snapCount.Add(1)
			return nil
		}
	}, blk)
	defer func() {
		select {
		case <-blk.releaseCh:
		default:
			close(blk.releaseCh)
		}
		h.cleanup()
	}()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-a5-supersede")

	// Start a turn and wait until it is actively running inside the remote sandbox.
	if _, err := h.orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{
		AgentID: agt.ID,
		Body:    "active turn for A5",
	}); err != nil {
		t.Fatalf("DeliverInbox: %v", err)
	}
	select {
	case <-blk.startedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for active turn to start")
	}

	// Run a burst of 6 execs during the active turn!
	for i := 1; i <= 6; i++ {
		if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
			AgentID: agt.ID,
			Command: fmt.Sprintf("printf 'exec-%d\\n' > a5_file_%d.txt", i, i),
		}); err != nil {
			t.Fatalf("ExecAgent #%d during turn: %v", i, err)
		}
	}

	// Complete the turn -> synchronous turn-boundary snapshot MUST supersede all queued execs
	// and cover both the burst of execs and the turn in EXACTLY ONE snapshot (Amendment A5)!
	close(blk.releaseCh)

	waitForCondition(t, 10*time.Second, "turn completes and settles to idle_warm", func() bool {
		a, err := h.ds.GetAgent(agt.ID)
		return err == nil && a.State == store.AgentStateIdleWarm
	})

	if got := snapCount.Load(); got != 1 {
		t.Fatalf("Amendment A5 violation: burst of 6 execs during turn + turn end produced %d snapshots, want exact 1", got)
	}
	st := h.orch.RemoteSnapshotState(agt.ID)
	// 6 execs + 1 turn, each advancing MutationSeq pre-mutation (R2) and post-mutation = 14.
	if st.CoveredSeq != st.MutationSeq || st.MutationSeq != 14 {
		t.Fatalf("expected coveredSeq==mutationSeq==14 (6 execs + 1 turn, pre+post), got %+v", st)
	}
	diffRep, err := h.orch.DiffAgentWorkspace(ctx, agt.ID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace: %v", err)
	}
	seen := make(map[string]bool)
	for _, ch := range diffRep.Changes {
		seen[ch.Path] = true
	}
	for i := 1; i <= 6; i++ {
		p := fmt.Sprintf("a5_file_%d.txt", i)
		if !seen[p] {
			t.Fatalf("expected %s covered by turn-boundary snapshot, changes=%+v", p, diffRep.Changes)
		}
	}
}

func TestAsyncSnapshotCoord_DegradedBackoffLeaseHeldAndDiscardUnsnapshottedRetire(t *testing.T) {
	orchestrator.ParallelTest(t)
	var failSnap atomic.Bool
	var attempts atomic.Int32
	failSnap.Store(true)

	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.RemoteIdleTimeout = 50 * time.Millisecond
		cfg.AsyncSnapshotRetryBase = 40 * time.Millisecond
		cfg.AsyncSnapshotRetryMax = 120 * time.Millisecond
		cfg.SnapshotCoverageWaitTimeout = 400 * time.Millisecond
		cfg.AsyncSnapshotLeaseTTL = 200 * time.Millisecond
		cfg.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			attempts.Add(1)
			if failSnap.Load() {
				return errors.New("simulated storage outage")
			}
			return nil
		}
	}, nil)
	defer h.cleanup()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-degraded-a4")

	// 1. Exec writes a file -> async snapshot fails -> env becomes degraded, lease stays held, no destroy!
	if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agt.ID,
		Command: "echo 'unsaved-work' > precious.txt",
	}); err != nil {
		t.Fatalf("ExecAgent: %v", err)
	}

	waitForCondition(t, 5*time.Second, "env becomes degraded and retries with backoff", func() bool {
		st := h.orch.RemoteSnapshotState(agt.ID)
		return !st.DegradedSince.IsZero() && st.RetryCount >= 2
	})

	// Keep-awake lease MUST still be held even past RemoteIdleTimeout & LeaseTTL (heartbeat renewing it)!
	time.Sleep(250 * time.Millisecond)
	_ = h.orch.ReconcileOnce(ctx)
	if h.orch.LiveRemoteSandboxID(agt.ID) == "" {
		t.Fatal("Constraint #4 violation: degraded sandbox was destroyed while async snapshot failed!")
	}
	if !h.orch.HasActiveKeepAlive(agt.ID, time.Now().UTC()) {
		t.Fatal("Constraint #4 violation: async-snapshot keep-awake lease was dropped while degraded!")
	}
	det, err := h.ds.GetAgentDetail(agt.ID)
	if err != nil || det.Environment == nil || det.Environment.State != "degraded" {
		t.Fatalf("expected persisted degraded environment, got %+v err=%v", det.Environment, err)
	}
	if h.orch.RemoteSnapshotDegradedSince(agt.ID).IsZero() {
		t.Fatal("expected non-zero RemoteSnapshotDegradedSince")
	}

	// 2. DiffAgentWorkspace fails clearly with ErrSnapshotDegraded.
	if _, err := h.orch.DiffAgentWorkspace(ctx, agt.ID); !errors.Is(err, orchestrator.ErrSnapshotDegraded) {
		t.Fatalf("DiffAgentWorkspace while degraded err=%v, want ErrSnapshotDegraded", err)
	}

	// 3. Retire WITHOUT --discard-unsnapshotted MUST fail naming --discard-unsnapshotted and keep sandbox alive!
	_, rerr := h.orch.RetireAgent(ctx, agt.ID, store.RetireRejectIfActive)
	if !errors.Is(rerr, orchestrator.ErrUnsnapshottedWork) || !strings.Contains(rerr.Error(), "--discard-unsnapshotted") {
		t.Fatalf("Retire without discard flag err=%v, want ErrUnsnapshottedWork naming --discard-unsnapshotted", rerr)
	}
	if h.orch.LiveRemoteSandboxID(agt.ID) == "" {
		t.Fatal("refused Retire destroyed live unsnapshotted sandbox!")
	}

	// 4. Retire WITH DiscardUnsnapshotted=true succeeds, destroys sandbox, and explicitly records work_lost!
	retired, err := h.orch.RetireAgentWithOptions(ctx, agt.ID, store.RetireRejectIfActive, orchestrator.RetireOptions{
		DiscardUnsnapshotted: true,
	}, nil)
	if err != nil || retired.State != store.AgentStateRetired {
		t.Fatalf("Retire with DiscardUnsnapshotted: got=%+v err=%v", retired, err)
	}
	if h.orch.LiveRemoteSandboxID(agt.ID) != "" {
		t.Fatal("expected sandbox destroyed after DiscardUnsnapshotted retire")
	}
	detAfter, err := h.ds.GetAgentDetail(agt.ID)
	if err != nil || !detAfter.WorkLost || detAfter.Environment == nil || !detAfter.Environment.WorkLost || detAfter.Environment.WorkLostKind != "discard_unsnapshotted" {
		t.Fatalf("expected work_lost=true kind=discard_unsnapshotted after forced retire, got detail.WorkLost=%v env=%+v err=%v",
			detAfter.WorkLost, detAfter.Environment, err)
	}
	notices, err := h.ds.ListWorkLostNotices(agt.ID, 10)
	if err != nil || len(notices) != 1 || notices[0].Kind != "discard_unsnapshotted" {
		t.Fatalf("expected discard_unsnapshotted work_lost notice, got %+v err=%v", notices, err)
	}
}

func TestAsyncSnapshotCoord_DegradedRecoversOnBackoffRetryAndAllowsCleanSleep(t *testing.T) {
	orchestrator.ParallelTest(t)
	var failSnap atomic.Bool
	failSnap.Store(true)

	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.RemoteIdleTimeout = 100 * time.Millisecond
		cfg.AsyncSnapshotRetryBase = 40 * time.Millisecond
		cfg.AsyncSnapshotRetryMax = 100 * time.Millisecond
		cfg.TickInterval = 25 * time.Millisecond
		cfg.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			if failSnap.Load() {
				return errors.New("temporary blip")
			}
			return nil
		}
	}, nil)
	defer h.cleanup()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-recover-backoff")
	if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agt.ID,
		Command: "echo 'recovered-edit' > recovered.txt",
	}); err != nil {
		t.Fatalf("ExecAgent: %v", err)
	}

	waitForCondition(t, 5*time.Second, "enters degraded state", func() bool {
		return !h.orch.RemoteSnapshotDegradedSince(agt.ID).IsZero()
	})

	// Clear the outage -> backoff retry succeeds, clears degraded, releases lease, and idle sleep destroys pod!
	failSnap.Store(false)

	waitForCondition(t, 5*time.Second, "recovers from degraded and sleeps cleanly", func() bool {
		st := h.orch.RemoteSnapshotState(agt.ID)
		a, err := h.ds.GetAgent(agt.ID)
		return err == nil && st.DegradedSince.IsZero() && st.CoveredSeq == st.MutationSeq && !st.HasLease && a.State == store.AgentStateSleeping
	})

	// Verify edit survived idle sleep in Zone 1!
	diffRep, err := h.orch.DiffAgentWorkspaceWithOptions(ctx, agt.ID, orchestrator.DiffWorkspaceOptions{IncludePatch: true})
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after recovery+sleep: %v", err)
	}
	if !strings.Contains(diffRep.Patch, "+recovered-edit") {
		t.Fatalf("expected recovered-edit to survive sleep, got patch:\n%s", diffRep.Patch)
	}
}

func TestAsyncSnapshotCoord_ConcurrentRaceLoopExecSleepDiffPromote(t *testing.T) {
	orchestrator.ParallelTest(t)
	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.RemoteIdleTimeout = 60 * time.Millisecond
		cfg.TickInterval = 15 * time.Millisecond
		cfg.SnapshotCoverageWaitTimeout = 15 * time.Second
	}, nil)
	defer h.cleanup()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-race-loop")

	// Warm sandbox with an initial file so Diff/Promote always have a valid baseline + snapshot once first exec finishes.
	if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agt.ID,
		Command: "echo init > race_0.txt",
	}); err != nil {
		t.Fatalf("warm ExecAgent: %v", err)
	}
	if _, err := h.orch.DiffAgentWorkspace(ctx, agt.ID); err != nil {
		t.Fatalf("initial DiffAgentWorkspace: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, 64)

	// Goroutine 1: rapid exec writes.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= 8; i++ {
			if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
				AgentID: agt.ID,
				Command: fmt.Sprintf("printf 'iter-%d\\n' > race_%d.txt", i, i),
			}); err != nil {
				errCh <- fmt.Errorf("exec %d: %w", i, err)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		close(stop)
	}()

	// Goroutine 2: aggressive idle-sleep / reconciler ticks.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = h.orch.ReconcileOnce(ctx)
				time.Sleep(8 * time.Millisecond)
			}
		}
	}()

	// Goroutine 3: concurrent DiffAgentWorkspace calls (each waits for coverage).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if _, err := h.orch.DiffAgentWorkspace(ctx, agt.ID); err != nil {
					errCh <- fmt.Errorf("diff: %w", err)
					return
				}
				time.Sleep(12 * time.Millisecond)
			}
		}
	}()

	// Goroutine 4: concurrent PromoteAgentWorkspace calls.
	wg.Add(1)
	go func() {
		defer wg.Done()
		n := 0
		for {
			select {
			case <-stop:
				return
			default:
				n++
				if _, err := h.orch.PromoteAgentWorkspace(ctx, agt.ID, orchestrator.PromoteWorkspaceReq{
					TargetRef: fmt.Sprintf("yoke/race-%d", n),
				}); err != nil {
					errCh <- fmt.Errorf("promote %d: %w", n, err)
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent race loop error: %v", err)
	}

	// Final diff MUST contain ALL 8 race_*.txt files — zero lost mutations!
	finalDiff, err := h.orch.DiffAgentWorkspace(ctx, agt.ID)
	if err != nil {
		t.Fatalf("final DiffAgentWorkspace: %v", err)
	}
	seen := make(map[string]bool)
	for _, ch := range finalDiff.Changes {
		seen[ch.Path] = true
	}
	for i := 0; i <= 8; i++ {
		p := fmt.Sprintf("race_%d.txt", i)
		if !seen[p] {
			t.Fatalf("lost mutation %s during concurrent exec+sleep+diff+promote race loop! changes=%+v", p, finalDiff.Changes)
		}
	}
	// Ensure adapter type unused warning doesn't occur.
	var _ adapter.Event
}

// A snapshot that is genuinely in flight but slower than SnapshotCoverageWaitTimeout (the
// normal case under host load) must not make the coverage wait fail: the wait is a stall
// limit, and an in-flight worker is bounded by its own snapshot timeout.
func TestAsyncSnapshotCoord_SlowInFlightSnapshotOutlastsCoverageWaitTimeout(t *testing.T) {
	orchestrator.ParallelTest(t)
	var slow atomic.Bool
	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.SnapshotCoverageWaitTimeout = 150 * time.Millisecond
		cfg.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			if slow.Load() {
				time.Sleep(700 * time.Millisecond)
			}
			return nil
		}
	}, nil)
	defer h.cleanup()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-slow-inflight")
	slow.Store(true)
	if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agt.ID,
		Command: "echo slow > slow.txt",
	}); err != nil {
		t.Fatalf("ExecAgent: %v", err)
	}
	start := time.Now()
	if _, err := h.orch.DiffAgentWorkspace(ctx, agt.ID); err != nil {
		t.Fatalf("DiffAgentWorkspace with slow in-flight snapshot: %v (after %v)", err, time.Since(start))
	}
	if time.Since(start) < 150*time.Millisecond {
		t.Logf("snapshot finished before the stall limit (%v); test did not exercise the slow path", time.Since(start))
	}
}
