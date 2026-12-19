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
	startEvCh, unsubStart := h.orch.SubscribeAgentEvents(agt.ID, 0)
	defer unsubStart()
	if _, err := h.orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{
		AgentID: agt.ID,
		Body:    "active turn for A5",
	}); err != nil {
		t.Fatalf("DeliverInbox: %v", err)
	}
	baseTick := h.orch.ReconcileTicks()
	if err := waitForActiveTurnStart(h, agt.ID, blk.startedCh, startEvCh, baseTick); err != nil {
		t.Fatal(err)
	}
	unsubStart()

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
	settleEvCh, unsubSettle := h.orch.SubscribeAgentEvents(agt.ID, 0)
	defer unsubSettle()
	close(blk.releaseCh)

	if err := waitForTurnSettlesIdleWarm(h, agt.ID, settleEvCh); err != nil {
		t.Fatal(err)
	}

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
	const blipErr = "temporary blip"
	const idleTimeout = 100 * time.Millisecond
	var failSnap atomic.Bool
	var postClearAttempts atomic.Int32
	failSnap.Store(true)

	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.RemoteIdleTimeout = idleTimeout
		cfg.AsyncSnapshotRetryBase = 40 * time.Millisecond
		cfg.AsyncSnapshotRetryMax = 100 * time.Millisecond
		cfg.TickInterval = 25 * time.Millisecond
		cfg.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			if failSnap.Load() {
				return errors.New(blipErr)
			}
			postClearAttempts.Add(1)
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

	if err := waitForSnapshotDegraded(h, agt.ID); err != nil {
		t.Fatal(err)
	}

	// Clear the outage -> backoff retry succeeds, clears degraded, releases lease, and idle sleep destroys pod!
	failSnap.Store(false)

	if err := waitForDegradedRecoveryAndCleanSleep(h, agt.ID, blipErr, &postClearAttempts, idleTimeout); err != nil {
		t.Fatal(err)
	}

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

const (
	// snapshotProgressStallLimit bounds how long a progress waiter tolerates zero
	// observable coordinator/lifecycle change before treating a worker or reconciler
	// as wedged. Exceeds shellExecSnapshotTimeout (30s) so a slow-but-live snapshot
	// under host load is bounded by its own snapshot timeout first.
	snapshotProgressStallLimit = 60 * time.Second
	snapshotProgressHardCap    = 5 * time.Minute
)

func loadInt32OrZero(v *atomic.Int32) int32 {
	if v == nil {
		return 0
	}
	return v.Load()
}

// waitForSnapshotDegraded waits on coordinator state transitions until agentID enters
// degraded snapshot posture. It fails immediately if the coordinator is closed/missing,
// covers its pending mutations without degrading, or goes idle with no worker/retry armed.
func waitForSnapshotDegraded(h *shellExecTestHarness, agentID string) error {
	evCh, unsub := h.orch.SubscribeAgentEvents(agentID, 0)
	defer unsub()

	start := time.Now()
	lastProgress := start
	lastFP := ""
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	for {
		st, ch := h.orch.RemoteSnapshotStateAndChanged(agentID)
		if !st.DegradedSince.IsZero() {
			return nil
		}
		if st.Closed || st.MutationSeq == 0 {
			return fmt.Errorf("snapshot coordinator closed or missing before entering degraded state: state=%+v", st)
		}
		if st.CoveredSeq >= st.MutationSeq {
			return fmt.Errorf("snapshot covered seq %d without entering degraded state: state=%+v", st.MutationSeq, st)
		}
		if !st.InFlight && !st.Queued && !st.TurnPending && !st.HasRetryTimer {
			return fmt.Errorf("snapshot coordinator idle while uncovered without degrading: state=%+v", st)
		}
		if agt, err := h.ds.GetAgent(agentID); err == nil &&
			(agt.State == store.AgentStateSleeping || agt.State == store.AgentStateRetired) {
			if st2 := h.orch.RemoteSnapshotState(agentID); !st2.DegradedSince.IsZero() {
				return nil
			}
			return fmt.Errorf("agent entered %s before snapshot degraded: state=%+v", agt.State, h.orch.RemoteSnapshotState(agentID))
		}

		fp := fmt.Sprintf("mut=%d|cov=%d|inf=%v|q=%v|tp=%v|rt=%v|rc=%d|ev=%d",
			st.MutationSeq, st.CoveredSeq, st.InFlight, st.Queued, st.TurnPending, st.HasRetryTimer, st.RetryCount, h.orch.LastAgentEventSeq(agentID))
		if fp != lastFP {
			lastFP = fp
			lastProgress = time.Now()
		}
		if time.Since(lastProgress) >= snapshotProgressStallLimit {
			return fmt.Errorf("snapshot coordinator made no progress toward degraded state for %v: state=%+v", snapshotProgressStallLimit, st)
		}
		if time.Since(start) >= snapshotProgressHardCap {
			return fmt.Errorf("exceeded hard cap %v waiting for degraded state: state=%+v", snapshotProgressHardCap, st)
		}

		select {
		case <-ch:
		case _, ok := <-evCh:
			if !ok {
				evCh = nil
			}
		case <-ticker.C:
		}
	}
}

// waitForDegradedRecoveryAndCleanSleep waits on coordinator and lifecycle transitions for
// a degraded remote agent to (1) recover via backoff retry (clearing degraded, covering
// all mutations, and releasing its keep-awake lease) and (2) transition idle_warm ->
// sleeping once its idle deadline elapses. It tolerates slow in-flight snapshots and
// pre-sleep verifications under host load, while failing immediately when the coordinator
// is closed/idle without a retry timer, continues failing after the outage cleared, leaves
// degraded/pending/lease state behind, or skips sleeping across eligible reconcile ticks.
func waitForDegradedRecoveryAndCleanSleep(
	h *shellExecTestHarness,
	agentID string,
	expectedBlipErr string,
	postClearAttempts *atomic.Int32,
	idleGrace time.Duration,
) error {
	evCh, unsub := h.orch.SubscribeAgentEvents(agentID, 0)
	defer unsub()

	retryCountAtClear := h.orch.RemoteSnapshotState(agentID).RetryCount
	start := time.Now()
	lastProgress := start
	lastFP := ""
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	// Phase 1: wait for backoff retry to clear degraded posture and cover all mutations.
	for {
		// Read postClearAttempts BEFORE RemoteSnapshotStateAndChanged so observing
		// postClearBefore >= 1 happens-after c.inFlight was set true for that attempt,
		// preventing any torn read with a pre-retry !st.InFlight state.
		postClearBefore := loadInt32OrZero(postClearAttempts)
		st, ch := h.orch.RemoteSnapshotStateAndChanged(agentID)
		if st.DegradedSince.IsZero() && st.MutationSeq > 0 && st.CoveredSeq == st.MutationSeq && !st.HasLease && !st.InFlight {
			break
		}
		if st.Closed || st.MutationSeq == 0 {
			return fmt.Errorf("snapshot coordinator closed or removed before recovery: state=%+v", st)
		}
		if st.CoveredSeq >= st.MutationSeq && !st.InFlight && (!st.DegradedSince.IsZero() || st.HasLease) {
			return fmt.Errorf("snapshot covered seq %d without clearing degraded/lease: state=%+v", st.MutationSeq, st)
		}
		if st.CoveredSeq < st.MutationSeq && !st.InFlight && !st.Queued && !st.TurnPending && !st.HasRetryTimer {
			return fmt.Errorf("degraded snapshot coordinator stuck idle with no retry armed: state=%+v", st)
		}
		if st.LastErr != "" && expectedBlipErr != "" && st.LastErr != expectedBlipErr {
			return fmt.Errorf("snapshot recovery failed with unexpected error %q: state=%+v", st.LastErr, st)
		}
		if postClearBefore >= 2 || (postClearBefore >= 1 && !st.InFlight && !st.DegradedSince.IsZero()) {
			return fmt.Errorf("snapshot recovery attempt after outage cleared remained degraded (post_clear_attempts=%d): state=%+v",
				postClearBefore, st)
		}
		if st.RetryCount >= retryCountAtClear+2 {
			return fmt.Errorf("snapshot kept failing retries after outage cleared (retries=%d, at_clear=%d): state=%+v",
				st.RetryCount, retryCountAtClear, st)
		}
		if agt, err := h.ds.GetAgent(agentID); err == nil {
			if agt.State == store.AgentStateRetired {
				return fmt.Errorf("agent retired before snapshot recovery: state=%+v", st)
			}
			if agt.State == store.AgentStateSleeping || h.orch.LiveRemoteSandboxID(agentID) == "" {
				// Re-read coordinator state after observing sleeping/empty sandbox to avoid a torn read.
				st2 := h.orch.RemoteSnapshotState(agentID)
				if !st2.DegradedSince.IsZero() || st2.CoveredSeq < st2.MutationSeq {
					return fmt.Errorf("sandbox destroyed or agent slept while snapshot still degraded/uncovered: agent_state=%s live_sandbox=%q state=%+v",
						agt.State, h.orch.LiveRemoteSandboxID(agentID), st2)
				}
			}
		}

		fp := fmt.Sprintf("mut=%d|cov=%d|inf=%v|q=%v|tp=%v|rt=%v|rc=%d|deg=%v|lease=%v|hook=%d|ev=%d",
			st.MutationSeq, st.CoveredSeq, st.InFlight, st.Queued, st.TurnPending, st.HasRetryTimer,
			st.RetryCount, !st.DegradedSince.IsZero(), st.HasLease, postClearBefore, h.orch.LastAgentEventSeq(agentID))
		if fp != lastFP {
			lastFP = fp
			lastProgress = time.Now()
		}
		if time.Since(lastProgress) >= snapshotProgressStallLimit {
			return fmt.Errorf("snapshot coordinator made no recovery progress for %v: state=%+v", snapshotProgressStallLimit, st)
		}
		if time.Since(start) >= snapshotProgressHardCap {
			return fmt.Errorf("exceeded hard cap %v waiting for snapshot recovery: state=%+v", snapshotProgressHardCap, st)
		}

		select {
		case <-ch:
		case _, ok := <-evCh:
			if !ok {
				evCh = nil
			}
		case <-ticker.C:
		}
	}

	// Phase 2: coordinator recovered; wait for idle_warm -> sleeping via reconcile.
	var (
		dueRecorded bool
		baseTick    int64
	)
	lastProgress = time.Now()
	lastFP = ""

	for {
		// Read ReconcileTicks BEFORE GetAgentDetail so observing ticksBefore >= baseTick+3
		// proves at least two eligible reconcile passes completed before GetAgentDetail ran.
		ticksBefore := h.orch.ReconcileTicks()
		det, err := h.ds.GetAgentDetail(agentID)
		if err != nil {
			return fmt.Errorf("GetAgentDetail(%s) while waiting for clean sleep: %w", agentID, err)
		}
		st, ch := h.orch.RemoteSnapshotStateAndChanged(agentID)

		if det.Agent.State == store.AgentStateSleeping {
			if !st.DegradedSince.IsZero() || st.CoveredSeq != st.MutationSeq || st.HasLease {
				return fmt.Errorf("agent slept with inconsistent snapshot coordinator state: state=%+v", st)
			}
			return nil
		}

		if det.Agent.Blocked {
			return fmt.Errorf("agent became blocked instead of sleeping cleanly: blocked_kind=%q env=%+v coord=%+v",
				det.Agent.BlockedKind, det.Environment, st)
		}
		if det.Agent.State != store.AgentStateIdleWarm {
			return fmt.Errorf("unexpected agent state %s while waiting for clean sleep (want idle_warm -> sleeping): env=%+v coord=%+v",
				det.Agent.State, det.Environment, st)
		}
		if det.Agent.IdleWarmUntil == "" {
			return fmt.Errorf("idle_warm agent has empty IdleWarmUntil deadline and will never sleep: agent=%+v coord=%+v",
				det.Agent, st)
		}
		if det.Environment == nil {
			return fmt.Errorf("remote agent %s missing environment while waiting for clean sleep: coord=%+v", agentID, st)
		}
		if det.Environment.State == "degraded" || det.Environment.State == "reap_pending" || det.Environment.State == "error" {
			return fmt.Errorf("environment in %q state after recovery prevents clean sleep: env=%+v coord=%+v",
				det.Environment.State, det.Environment, st)
		}
		if det.Environment.SnapshotPending {
			return fmt.Errorf("environment still has snapshot_pending=true after recovery: env=%+v coord=%+v",
				det.Environment, st)
		}
		if !st.DegradedSince.IsZero() || st.HasLease || h.orch.HasPendingRemoteSnapshot(agentID) || h.orch.HasActiveKeepAlive(agentID, time.Now().UTC()) {
			return fmt.Errorf("snapshot pending/degraded/lease remained active after recovery: coord=%+v has_pending=%v has_keepalive=%v",
				st, h.orch.HasPendingRemoteSnapshot(agentID), h.orch.HasActiveKeepAlive(agentID, time.Now().UTC()))
		}

		idleUntil, perr := time.Parse(time.RFC3339Nano, det.Agent.IdleWarmUntil)
		if perr != nil {
			return fmt.Errorf("invalid IdleWarmUntil %q: %w", det.Agent.IdleWarmUntil, perr)
		}
		if idleGrace > 0 && idleUntil.After(start.Add(idleGrace+time.Second)) {
			return fmt.Errorf("IdleWarmUntil %s exceeds configured idle grace %v from recovery start %s",
				det.Agent.IdleWarmUntil, idleGrace, start.UTC().Format(time.RFC3339Nano))
		}
		if !dueRecorded && time.Now().UTC().After(idleUntil) {
			dueRecorded = true
			baseTick = h.orch.ReconcileTicks()
		}
		if dueRecorded && ticksBefore >= baseTick+3 {
			return fmt.Errorf("agent remained %s across %d eligible reconcile ticks after recovery and idle deadline %s: env=%+v coord=%+v",
				det.Agent.State, ticksBefore-baseTick, det.Agent.IdleWarmUntil, det.Environment, st)
		}

		fp := fmt.Sprintf("state=%s|env=%s|sb=%s|due=%v|ev=%d",
			det.Agent.State, det.Environment.State, h.orch.LiveRemoteSandboxID(agentID), dueRecorded, h.orch.LastAgentEventSeq(agentID))
		if fp != lastFP {
			lastFP = fp
			lastProgress = time.Now()
		}
		if time.Since(lastProgress) >= snapshotProgressStallLimit {
			return fmt.Errorf("agent made no progress toward sleeping for %v (reconcile_ticks=%d): state=%s env=%+v coord=%+v",
				snapshotProgressStallLimit, ticksBefore, det.Agent.State, det.Environment, st)
		}
		if time.Since(start) >= snapshotProgressHardCap {
			return fmt.Errorf("exceeded hard cap %v waiting for clean sleep: state=%s env=%+v coord=%+v",
				snapshotProgressHardCap, det.Agent.State, det.Environment, st)
		}

		select {
		case <-ch:
		case _, ok := <-evCh:
			if !ok {
				evCh = nil
			}
		case <-ticker.C:
		}
	}
}

// waitForActiveTurnStart waits for startedCh to signal that the adapter's RunTask has
// started executing inside the remote sandbox. Instead of a fixed wall-clock budget, it
// listens to orchestrator lifecycle events and fails immediately if the agent becomes
// blocked, retired/held, emits a lifecycle error, reaches a terminal task without
// signaling startedCh, settles at rest with no pending work, or stays queued across
// eligible reconcile ticks without being admitted.
func waitForActiveTurnStart(
	h *shellExecTestHarness,
	agentID string,
	startedCh <-chan struct{},
	evCh <-chan orchestrator.AgentStreamEvent,
	baseTick int64,
) error {
	start := time.Now()
	lastProgress := start
	lastFP := ""
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	checkStarted := func() bool {
		select {
		case <-startedCh:
			return true
		default:
			return false
		}
	}

	describe := func(agt store.Agent, queued, timers int, inFlight bool, sb string, phase orchestrator.AgentLifecyclePhase, tasks []store.Task, ticks int64) string {
		var parts []string
		for _, tk := range tasks {
			parts = append(parts, fmt.Sprintf("{id=%s status=%s report=%q}", tk.ID, tk.Status, tk.Report))
		}
		return fmt.Sprintf("agent_state=%s blocked=%v(%q) phase=%s in_flight=%v queued_inbox=%d pending_wake_timers=%d sandbox=%q reconcile_ticks=%d tasks=[%s]",
			agt.State, agt.Blocked, agt.BlockedKind, phase, inFlight, queued, timers, sb, ticks, strings.Join(parts, ", "))
	}

	for {
		if checkStarted() {
			return nil
		}

		// Read ticksBefore and queued BEFORE inFlight so:
		//   - markInFlight happens-before DrainAgentInbox (queued=0 then inFlight=false cannot tear),
		//   - ticksBefore >= baseTick+3 happens-before inFlight=false proves two full passes missed admission.
		ticksBefore := h.orch.ReconcileTicks()
		agt, aerr := h.ds.GetAgent(agentID)
		queued, qerr := h.ds.CountQueuedInbox(agentID)
		timers, werr := h.ds.CountPendingWakeTimers(agentID)
		tasks, terr := h.ds.ListTasks(store.TaskFilter{AgentID: agentID, Limit: 10})
		inFlight := h.orch.AgentInFlight(agentID)
		phase := h.orch.CurrentLifecyclePhase(agentID)
		sb := h.orch.LiveRemoteSandboxID(agentID)
		evSeq := h.orch.LastAgentEventSeq(agentID)

		if aerr == nil && qerr == nil && werr == nil && terr == nil {
			if checkStarted() {
				return nil
			}
			if agt.Blocked {
				return fmt.Errorf("agent became blocked before active turn started: %s",
					describe(agt, queued, timers, inFlight, sb, phase, tasks, ticksBefore))
			}
			if agt.State == store.AgentStateRetired || agt.State == store.AgentStateHeld {
				return fmt.Errorf("agent entered %s before active turn started: %s",
					agt.State, describe(agt, queued, timers, inFlight, sb, phase, tasks, ticksBefore))
			}
			if phase == orchestrator.PhaseError || phase == orchestrator.PhaseDegraded {
				return fmt.Errorf("agent entered lifecycle phase %s before active turn started: %s",
					phase, describe(agt, queued, timers, inFlight, sb, phase, tasks, ticksBefore))
			}
			for _, tk := range tasks {
				if tk.Status == store.TaskStatusCompleted || tk.Status == store.TaskStatusFailed || tk.Status == store.TaskStatusCanceled {
					if checkStarted() {
						return nil
					}
					return fmt.Errorf("task %s reached terminal status %s before active turn signaled startedCh: %s",
						tk.ID, tk.Status, describe(agt, queued, timers, inFlight, sb, phase, tasks, ticksBefore))
				}
			}
			if !inFlight && queued == 0 && timers == 0 {
				if checkStarted() {
					return nil
				}
				queued2, _ := h.ds.CountQueuedInbox(agentID)
				timers2, _ := h.ds.CountPendingWakeTimers(agentID)
				inFlight2 := h.orch.AgentInFlight(agentID)
				if !inFlight2 && queued2 == 0 && timers2 == 0 {
					return fmt.Errorf("agent at rest with no queued inbox, wake timer, or in-flight turn before turn started: %s",
						describe(agt, queued2, timers2, inFlight2, sb, phase, tasks, ticksBefore))
				}
			}
			if !inFlight && queued > 0 && timers == 0 && ticksBefore >= baseTick+3 {
				if checkStarted() {
					return nil
				}
				if !h.orch.AgentInFlight(agentID) {
					return fmt.Errorf("queued inbox item unadmitted across %d reconcile ticks: %s",
						ticksBefore-baseTick, describe(agt, queued, timers, false, sb, phase, tasks, ticksBefore))
				}
			}

			fp := fmt.Sprintf("state=%s|phase=%s|inf=%v|q=%d|tm=%d|sb=%s|tasks=%d|ev=%d",
				agt.State, phase, inFlight, queued, timers, sb, len(tasks), evSeq)
			if fp != lastFP {
				lastFP = fp
				lastProgress = time.Now()
			}
			if time.Since(lastProgress) >= snapshotProgressStallLimit {
				return fmt.Errorf("active turn made no startup progress for %v: %s",
					snapshotProgressStallLimit, describe(agt, queued, timers, inFlight, sb, phase, tasks, ticksBefore))
			}
		}

		if time.Since(start) >= snapshotProgressHardCap {
			return fmt.Errorf("exceeded hard cap %v waiting for active turn to start", snapshotProgressHardCap)
		}

		select {
		case <-startedCh:
			return nil
		case ev, ok := <-evCh:
			if !ok {
				if checkStarted() {
					return nil
				}
				return fmt.Errorf("agent event stream closed before active turn started")
			}
			if checkStarted() {
				return nil
			}
			if ev.Type == orchestrator.StreamEventLifecycle &&
				(ev.Phase == orchestrator.PhaseError || ev.Phase == orchestrator.PhaseDegraded || ev.Phase == orchestrator.PhaseRetired) {
				return fmt.Errorf("agent emitted lifecycle phase %s (%q) before active turn started", ev.Phase, ev.Text)
			}
			lastProgress = time.Now()
		case <-ticker.C:
		}
	}
}

// waitForTurnSettlesIdleWarm waits on coordinator and lifecycle transitions for an
// already-released active turn to finish its synchronous turn-boundary snapshot and
// settle to idle_warm. It fails immediately if the agent blocks, degrades, closes its
// coordinator, enters another terminal/sleeping state, or clears in-flight without
// committing idle_warm.
func waitForTurnSettlesIdleWarm(
	h *shellExecTestHarness,
	agentID string,
	evCh <-chan orchestrator.AgentStreamEvent,
) error {
	start := time.Now()
	lastProgress := start
	lastFP := ""
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	for {
		// Read AgentInFlight BEFORE GetAgent: CommitTurnOutcome commits idle_warm under
		// agentReconcileLock before clearInFlight, so !inFlightBefore happens-after commit.
		inFlightBefore := h.orch.AgentInFlight(agentID)
		agt, aerr := h.ds.GetAgent(agentID)
		st, ch := h.orch.RemoteSnapshotStateAndChanged(agentID)
		phase := h.orch.CurrentLifecyclePhase(agentID)
		evSeq := h.orch.LastAgentEventSeq(agentID)

		if aerr == nil {
			if agt.Blocked {
				return fmt.Errorf("agent became blocked while settling to idle_warm: blocked_kind=%q phase=%s coord=%+v",
					agt.BlockedKind, phase, st)
			}
			if st.Closed {
				return fmt.Errorf("snapshot coordinator closed before turn settled to idle_warm: agent_state=%s coord=%+v",
					agt.State, st)
			}
			if !st.DegradedSince.IsZero() {
				return fmt.Errorf("turn-boundary snapshot degraded before turn settled to idle_warm: agent_state=%s coord=%+v",
					agt.State, st)
			}
			if agt.State == store.AgentStateRetired || agt.State == store.AgentStateSleeping || agt.State == store.AgentStateHeld {
				return fmt.Errorf("agent entered %s instead of settling to idle_warm: phase=%s coord=%+v",
					agt.State, phase, st)
			}
			if agt.State == store.AgentStateIdleWarm && (!inFlightBefore || !h.orch.AgentInFlight(agentID)) {
				return nil
			}
			if !inFlightBefore {
				return fmt.Errorf("turn exited in-flight without settling agent to idle_warm: agent_state=%s phase=%s coord=%+v",
					agt.State, phase, st)
			}

			fp := fmt.Sprintf("state=%s|phase=%s|inf=%v|mut=%d|cov=%d|sinf=%v|tp=%v|q=%v|lease=%v|ev=%d",
				agt.State, phase, inFlightBefore, st.MutationSeq, st.CoveredSeq, st.InFlight, st.TurnPending, st.Queued, st.HasLease, evSeq)
			if fp != lastFP {
				lastFP = fp
				lastProgress = time.Now()
			}
			if time.Since(lastProgress) >= snapshotProgressStallLimit {
				return fmt.Errorf("turn made no progress toward idle_warm for %v: agent_state=%s phase=%s coord=%+v",
					snapshotProgressStallLimit, agt.State, phase, st)
			}
		}

		if time.Since(start) >= snapshotProgressHardCap {
			return fmt.Errorf("exceeded hard cap %v waiting for turn to settle to idle_warm", snapshotProgressHardCap)
		}

		select {
		case <-ch:
		case _, ok := <-evCh:
			if !ok {
				evCh = nil
			}
		case <-ticker.C:
		}
	}
}

// TestAsyncSnapshotCoord_ProgressWaitersFailFast verifies that the progress- and
// event-driven waiters fail immediately on real failure states rather than hanging
// until the stall limit or hard cap.
func TestAsyncSnapshotCoord_ProgressWaitersFailFast(t *testing.T) {
	orchestrator.ParallelTest(t)

	assertFastFail := func(t *testing.T, err error, wantAnySubstr ...string) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected immediate failure matching one of %q, got nil", wantAnySubstr)
		}
		if strings.Contains(err.Error(), "no progress") || strings.Contains(err.Error(), "hard cap") {
			t.Fatalf("waiter hit stall/hard-cap instead of failing fast: %v", err)
		}
		for _, sub := range wantAnySubstr {
			if strings.Contains(err.Error(), sub) {
				return
			}
		}
		t.Fatalf("unexpected fail-fast error %q, want one of %q", err.Error(), wantAnySubstr)
	}

	t.Run("turn_start_and_settle_fail_fast", func(t *testing.T) {
		var failTurnSnap atomic.Bool
		blk := &blockingRemoteAdapter{
			startedCh: make(chan struct{}, 2),
			releaseCh: make(chan struct{}),
		}
		h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
			cfg.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
				if failTurnSnap.Load() {
					return errors.New("injected turn snapshot outage")
				}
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

		// 1. Agent at rest with no queued inbox -> immediate failure.
		agtRest := spawnRemoteTestAgent(t, h, "remote-ff-no-inbox")
		evRest, unsubRest := h.orch.SubscribeAgentEvents(agtRest.ID, 0)
		err := waitForActiveTurnStart(h, agtRest.ID, blk.startedCh, evRest, h.orch.ReconcileTicks())
		unsubRest()
		assertFastFail(t, err, "agent at rest")

		// 2. Turn-boundary snapshot degrades after release -> waitForTurnSettlesIdleWarm fails fast.
		agtSettleErr := spawnRemoteTestAgent(t, h, "remote-ff-settle-degraded")
		evStart, unsubStart := h.orch.SubscribeAgentEvents(agtSettleErr.ID, 0)
		if _, derr := h.orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{
			AgentID: agtSettleErr.ID,
			Body:    "active turn whose boundary snapshot fails",
		}); derr != nil {
			unsubStart()
			t.Fatalf("DeliverInbox: %v", derr)
		}
		if serr := waitForActiveTurnStart(h, agtSettleErr.ID, blk.startedCh, evStart, h.orch.ReconcileTicks()); serr != nil {
			unsubStart()
			t.Fatalf("waitForActiveTurnStart: %v", serr)
		}
		unsubStart()

		failTurnSnap.Store(true)
		evSettle, unsubSettle := h.orch.SubscribeAgentEvents(agtSettleErr.ID, 0)
		close(blk.releaseCh)
		err = waitForTurnSettlesIdleWarm(h, agtSettleErr.ID, evSettle)
		unsubSettle()
		assertFastFail(t, err, "turn-boundary snapshot degraded", "became blocked")

		// 3. Sandbox create fault -> immediate failure via lifecycle error / block.
		h.handler.setFaults(0, 0, errors.New("injected create failure"), nil, nil)
		agtCreateErr := spawnRemoteTestAgent(t, h, "remote-ff-create-err")
		evCreateErr, unsubCreateErr := h.orch.SubscribeAgentEvents(agtCreateErr.ID, 0)
		if _, derr := h.orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{
			AgentID: agtCreateErr.ID,
			Body:    "trigger create error",
		}); derr != nil {
			unsubCreateErr()
			t.Fatalf("DeliverInbox: %v", derr)
		}
		err = waitForActiveTurnStart(h, agtCreateErr.ID, blk.startedCh, evCreateErr, h.orch.ReconcileTicks())
		unsubCreateErr()
		assertFastFail(t, err, "phase error", "became blocked", "reached terminal status")
	})

	t.Run("snapshot_degrade_and_recovery_fail_fast", func(t *testing.T) {
		const blipErr = "persistent blip"
		var hookMu sync.Mutex
		hookByAgent := make(map[string]func() error)
		setHook := func(agentID string, fn func() error) {
			hookMu.Lock()
			hookByAgent[agentID] = fn
			hookMu.Unlock()
		}

		h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
			cfg.RemoteIdleTimeout = 100 * time.Millisecond
			cfg.AsyncSnapshotRetryBase = 30 * time.Millisecond
			cfg.AsyncSnapshotRetryMax = 60 * time.Millisecond
			cfg.TickInterval = 25 * time.Millisecond
			cfg.RemoteSnapshotHook = func(_ context.Context, agentID, _ string) error {
				hookMu.Lock()
				fn := hookByAgent[agentID]
				hookMu.Unlock()
				if fn != nil {
					return fn()
				}
				return nil
			}
		}, nil)
		defer h.cleanup()
		ctx := context.Background()

		// 1. Snapshot succeeds instead of degrading -> waitForSnapshotDegraded fails fast.
		agtOK := spawnRemoteTestAgent(t, h, "remote-ff-no-degrade")
		if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
			AgentID: agtOK.ID,
			Command: "echo ok > ok.txt",
		}); err != nil {
			t.Fatalf("ExecAgent (ok): %v", err)
		}
		assertFastFail(t, waitForSnapshotDegraded(h, agtOK.ID), "without entering degraded state")

		// 2. Outage never clears -> waitForDegradedRecoveryAndCleanSleep fails fast on retry count.
		agtStuck := spawnRemoteTestAgent(t, h, "remote-ff-degraded-stuck")
		setHook(agtStuck.ID, func() error { return errors.New(blipErr) })
		if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
			AgentID: agtStuck.ID,
			Command: "echo stuck > stuck.txt",
		}); err != nil {
			t.Fatalf("ExecAgent (stuck): %v", err)
		}
		if err := waitForSnapshotDegraded(h, agtStuck.ID); err != nil {
			t.Fatalf("waitForSnapshotDegraded (stuck): %v", err)
		}
		assertFastFail(t, waitForDegradedRecoveryAndCleanSleep(h, agtStuck.ID, blipErr, nil, 100*time.Millisecond), "kept failing retries")

		// 3. Recovery fails with a different error after outage clears -> immediate failure.
		var recoveryPhase atomic.Bool
		agtNewErr := spawnRemoteTestAgent(t, h, "remote-ff-recovery-new-err")
		setHook(agtNewErr.ID, func() error {
			if recoveryPhase.Load() {
				return errors.New("storage quota exceeded")
			}
			return errors.New(blipErr)
		})
		if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
			AgentID: agtNewErr.ID,
			Command: "echo err > err.txt",
		}); err != nil {
			t.Fatalf("ExecAgent (new-err): %v", err)
		}
		if err := waitForSnapshotDegraded(h, agtNewErr.ID); err != nil {
			t.Fatalf("waitForSnapshotDegraded (new-err): %v", err)
		}
		recoveryPhase.Store(true)
		assertFastFail(t, waitForDegradedRecoveryAndCleanSleep(h, agtNewErr.ID, blipErr, nil, 100*time.Millisecond),
			"unexpected error", "kept failing retries")
	})

	t.Run("degraded_recovers_but_idle_sleep_disabled", func(t *testing.T) {
		const blipErr = "temporary blip"
		var failSnap atomic.Bool
		var postClear atomic.Int32
		failSnap.Store(true)
		h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
			cfg.DisableRemoteIdleTimeout = true
			cfg.AsyncSnapshotRetryBase = 30 * time.Millisecond
			cfg.AsyncSnapshotRetryMax = 60 * time.Millisecond
			cfg.TickInterval = 25 * time.Millisecond
			cfg.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
				if failSnap.Load() {
					return errors.New(blipErr)
				}
				postClear.Add(1)
				return nil
			}
		}, nil)
		defer h.cleanup()
		agt := spawnRemoteTestAgent(t, h, "remote-ff-no-sleep")
		if _, err := h.orch.ExecAgent(context.Background(), orchestrator.ExecAgentRequest{
			AgentID: agt.ID,
			Command: "echo nosleep > nosleep.txt",
		}); err != nil {
			t.Fatalf("ExecAgent: %v", err)
		}
		if err := waitForSnapshotDegraded(h, agt.ID); err != nil {
			t.Fatalf("waitForSnapshotDegraded: %v", err)
		}
		failSnap.Store(false)
		assertFastFail(t, waitForDegradedRecoveryAndCleanSleep(h, agt.ID, blipErr, &postClear, 0), "empty IdleWarmUntil")
	})
}
