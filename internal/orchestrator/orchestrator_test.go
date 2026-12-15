package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/testutil/fakemodel"
)

type fakeAdapter struct {
	harnessID string

	mu            sync.Mutex
	awake         map[string]bool
	startCalls    map[string]int
	runCalls      map[string]int
	sleepCalls    map[string]int
	batches       map[string][][]adapter.InboxMessage
	activeCount   int
	maxConcurrent int
	startOrder    []string

	onStart func(ctx context.Context, req adapter.StartOrWakeReq, call int) error
	onRun   func(ctx context.Context, req adapter.RunTaskReq, call int) (adapter.TaskOutcome, error)
}

func newFakeAdapter(harnessID string) *fakeAdapter {
	return &fakeAdapter{
		harnessID:  harnessID,
		awake:      make(map[string]bool),
		startCalls: make(map[string]int),
		runCalls:   make(map[string]int),
		sleepCalls: make(map[string]int),
		batches:    make(map[string][][]adapter.InboxMessage),
	}
}

func (f *fakeAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{HarnessID: f.harnessID}
}

func (f *fakeAdapter) StartOrWake(ctx context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	f.mu.Lock()
	f.startCalls[req.AgentID]++
	call := f.startCalls[req.AgentID]
	onStart := f.onStart
	f.mu.Unlock()

	if onStart != nil {
		if err := onStart(ctx, req, call); err != nil {
			return adapter.StartOrWakeResp{}, err
		}
	}

	f.mu.Lock()
	f.awake[req.AgentID] = true
	f.mu.Unlock()
	return adapter.StartOrWakeResp{
		NativeSessionID: "ns_" + req.AgentID,
		SessionKey:      f.harnessID + ":" + req.AgentID,
		LeaseToken:      0, // exercises orchestrator role-lease tracking too
		PID:             1234,
	}, nil
}

func (f *fakeAdapter) RunTask(ctx context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
	f.mu.Lock()
	f.runCalls[req.AgentID]++
	call := f.runCalls[req.AgentID]
	f.batches[req.AgentID] = append(f.batches[req.AgentID], append([]adapter.InboxMessage(nil), req.InboxBatch...))
	f.activeCount++
	if f.activeCount > f.maxConcurrent {
		f.maxConcurrent = f.activeCount
	}
	f.startOrder = append(f.startOrder, req.AgentID)
	onRun := f.onRun
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		f.activeCount--
		f.mu.Unlock()
	}()

	if onRun != nil {
		return onRun(ctx, req, call)
	}
	return adapter.TaskOutcome{
		Status: adapter.TaskCompleted,
		Report: "ok:" + req.AgentID,
		UsageDelta: adapter.UsageRecord{
			CostUSD: 0.01,
		},
	}, nil
}

func (f *fakeAdapter) Deliver(context.Context, adapter.DeliverReq) error { return nil }
func (f *fakeAdapter) Interrupt(context.Context, string, int) error      { return nil }
func (f *fakeAdapter) CancelTask(context.Context, string, string) error  { return nil }
func (f *fakeAdapter) Terminate(context.Context, string) error           { return nil }
func (f *fakeAdapter) RespondPermission(context.Context, adapter.PermissionDecision) error {
	return nil
}
func (f *fakeAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error { return nil }
func (f *fakeAdapter) Fork(context.Context, adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, nil
}

func (f *fakeAdapter) Sleep(_ context.Context, agentID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sleepCalls[agentID]++
	delete(f.awake, agentID)
	return nil
}

func (f *fakeAdapter) awakeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.awake)
}

func (f *fakeAdapter) runsFor(agentID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runCalls[agentID]
}

func (f *fakeAdapter) waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func openSharedStores(t *testing.T) (string, *store.DaemonStore, *store.DaemonStore) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "daemon.db")
	ds1, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore #1: %v", err)
	}
	t.Cleanup(func() { _ = ds1.Close() })
	ds2, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore #2: %v", err)
	}
	t.Cleanup(func() { _ = ds2.Close() })
	return dbPath, ds1, ds2
}

func TestSingletonLeaderFailoverDBDerivedSlotsAndStaleRejection(t *testing.T) {
	_, ds1, ds2 := openSharedStores(t)
	now := time.Now().UTC()

	// Seed active role-tagged leases in DB to verify DB-derived slot initialization on takeover.
	if _, err := ds1.AcquireSessionLeaseWithRole("ses-w1", "ext-1", "headless", "worker", 5*time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ds1.AcquireSessionLeaseWithRole("ses-w2", "ext-2", "headless", "worker", 5*time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ds1.AcquireSessionLeaseWithRole("ses-c1", "ext-3", "pty", "coordinator", 5*time.Minute, now); err != nil {
		t.Fatal(err)
	}

	adp1 := newFakeAdapter("yoke-native")
	adp2 := newFakeAdapter("yoke-native")
	drv1 := NewLocalPlacementDriver(ds1, t.TempDir(), adp1)
	drv2 := NewLocalPlacementDriver(ds2, t.TempDir(), adp2)

	o1, err := New(Config{
		Store:        ds1,
		Driver:       drv1,
		TickInterval: 20 * time.Millisecond,
		Leader: LeaderConfig{
			InstanceID:    "node-1",
			LeaseTTL:      250 * time.Millisecond,
			RenewInterval: 60 * time.Millisecond,
			RetryInterval: 40 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	o2, err := New(Config{
		Store:        ds2,
		Driver:       drv2,
		TickInterval: 20 * time.Millisecond,
		Leader: LeaderConfig{
			InstanceID:    "node-2",
			LeaseTTL:      250 * time.Millisecond,
			RenewInterval: 60 * time.Millisecond,
			RetryInterval: 40 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	o1.Start(ctx)
	defer o1.Stop()

	adp1.waitForCondition(t, 2*time.Second, "o1 to become leader", func() bool {
		return o1.IsLeader() && o1.ReconcileTicks() >= 2
	})

	// Verify DB-derived role slot initialization on o1!
	counts1 := o1.WakeQueue().ActiveCounts()
	if counts1[TierWorker] != 2 || counts1[TierInteractive] != 1 || o1.WakeQueue().TotalActive() != 3 {
		t.Fatalf("o1 did not derive role slots from DB: %+v", counts1)
	}

	// Start standby orchestrator #2 on the SAME daemon.db.
	o2.Start(ctx)
	defer o2.Stop()

	time.Sleep(150 * time.Millisecond)
	if o2.IsLeader() {
		t.Fatalf("standby o2 must not become leader while o1 is healthy")
	}
	if o2.ReconcileTicks() != 0 {
		t.Fatalf("standby o2 ran %d reconciler ticks, want 0", o2.ReconcileTicks())
	}

	// Stop leader #1 -> standby #2 takes over and derives DB role slots!
	o1.Stop()

	adp2.waitForCondition(t, 2*time.Second, "o2 to take over leadership", func() bool {
		return o2.IsLeader() && o2.ReconcileTicks() >= 1
	})
	counts2 := o2.WakeQueue().ActiveCounts()
	if counts2[TierWorker] != 2 || counts2[TierInteractive] != 1 || o2.WakeQueue().TotalActive() != 3 {
		t.Fatalf("o2 did not derive role slots from DB on failover: %+v", counts2)
	}

	// Verify stale leader fence is rejected cleanly when calling ReconcileOnce after losing lease.
	oStale, err := New(Config{
		Store:  ds1,
		Driver: drv1,
		Leader: LeaderConfig{InstanceID: "stale-node", LeaseTTL: 50 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Inject a stale cached fence (holding old token 1 while o2 holds a higher token).
	oStale.leader.mu.Lock()
	oStale.leader.isLeader = true
	oStale.leader.fenceToken = 1
	oStale.leader.mu.Unlock()

	if err := oStale.ReconcileOnce(ctx); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("expected stale orchestrator ReconcileOnce to return ErrLeaseLost, got %v", err)
	}
	if oStale.IsLeader() {
		t.Fatalf("stale orchestrator must drop IsLeader() immediately after ErrLeaseLost")
	}
}

func TestSingleInboxDebounceBatchQuorumIdempotencyAndPassive(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	var mu sync.Mutex
	curTime := time.Date(2026, 12, 8, 5, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		mu.Lock()
		curTime = curTime.Add(d)
		mu.Unlock()
	}

	adp := newFakeAdapter("yoke-native")
	drv := NewLocalPlacementDriver(ds, t.TempDir(), adp)
	orch, err := New(Config{
		Store:               ds,
		Driver:              drv,
		TickInterval:        10 * time.Millisecond,
		WorkerIdleWarmGrace: 10 * time.Second,
		Now:                 nowFn,
		Leader:              LeaderConfig{InstanceID: "inbox-test", LeaseTTL: time.Hour, Now: nowFn},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"agt-idem", "agt-debounce", "agt-batch", "agt-passive"} {
		if err := ds.UpsertManagedAgent(store.Agent{
			ID: id, Name: id, Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping,
		}, "", "", nowFn()); err != nil {
			t.Fatal(err)
		}
	}

	if ok, err := orch.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("acquire leader: ok=%v err=%v", ok, err)
	}
	ctx := context.Background()

	// 1. Idempotency: duplicate key executes once.
	for i := 0; i < 2; i++ {
		if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
			AgentID: "agt-idem", Mode: "follow_up", Urgency: "immediate",
			IdempotencyKey: "k-dup", Body: "once only", Debounce: 0,
		}, nowFn()); err != nil {
			t.Fatal(err)
		}
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	adp.waitForCondition(t, 2*time.Second, "agt-idem run", func() bool { return adp.runsFor("agt-idem") == 1 && !orch.isInFlight("agt-idem") })
	if len(adp.batches["agt-idem"][0]) != 1 {
		t.Fatalf("expected 1 message in idempotent batch, got %d", len(adp.batches["agt-idem"][0]))
	}

	// 2. Debounce: 3 rapid messages sharing dedupe_key coalesce into ONE turn with latest body.
	for i := 1; i <= 3; i++ {
		if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
			AgentID: "agt-debounce", Mode: "follow_up", Urgency: "immediate",
			DedupeKey: "wh-1", Body: fmt.Sprintf("event-%d", i), Debounce: 2 * time.Second,
		}, nowFn()); err != nil {
			t.Fatal(err)
		}
		advance(500 * time.Millisecond)
		if err := orch.ReconcileOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if adp.runsFor("agt-debounce") != 0 {
		t.Fatalf("debounced agent woke early before debounce window elapsed")
	}
	advance(2 * time.Second)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	adp.waitForCondition(t, 2*time.Second, "agt-debounce run", func() bool { return adp.runsFor("agt-debounce") == 1 && !orch.isInFlight("agt-debounce") })
	if got := adp.batches["agt-debounce"][0]; len(got) != 1 || got[0].Body != "event-3" {
		t.Fatalf("expected single coalesced body event-3, got %+v", got)
	}

	// 3. Batch quorum accelerates wake immediately and drains all 3 into ONE coalesced batch.
	for i := 1; i <= 2; i++ {
		if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
			AgentID: "agt-batch", Mode: "report", Urgency: "batch",
			Body: fmt.Sprintf("rep-%d", i), BatchWindow: 60 * time.Second, BatchQuorum: 3,
		}, nowFn()); err != nil {
			t.Fatal(err)
		}
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if adp.runsFor("agt-batch") != 0 {
		t.Fatalf("batch agent woke before quorum")
	}
	if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
		AgentID: "agt-batch", Mode: "report", Urgency: "batch",
		Body: "rep-3", BatchWindow: 60 * time.Second, BatchQuorum: 3,
	}, nowFn()); err != nil {
		t.Fatal(err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	adp.waitForCondition(t, 2*time.Second, "agt-batch run", func() bool { return adp.runsFor("agt-batch") == 1 && !orch.isInFlight("agt-batch") })
	if len(adp.batches["agt-batch"][0]) != 3 {
		t.Fatalf("expected 3 batched reports in one RunTask, got %d", len(adp.batches["agt-batch"][0]))
	}

	// 4. Passive item never wakes sleeping agent.
	if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
		AgentID: "agt-passive", Mode: "park", Urgency: "passive", Body: "background fyi",
	}, nowFn()); err != nil {
		t.Fatal(err)
	}
	advance(5 * time.Minute)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if adp.runsFor("agt-passive") != 0 {
		t.Fatalf("passive message woke sleeping agent")
	}
	orch.Stop()
}

func TestWakeStormSmoothingAndInteractivePriorityReservation(t *testing.T) {
	ParallelTest(t)
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	var (
		mu                        sync.Mutex
		activeWorkers             int
		maxWorkersSeen            int
		completedAgents           = make(map[string]bool)
		coordRanWithActiveWorkers = -1
	)
	releaseWorkers := make(chan struct{})
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() { close(releaseWorkers) })
	}

	adp := newFakeAdapter("yoke-native")
	adp.onRun = func(ctx context.Context, req adapter.RunTaskReq, _ int) (adapter.TaskOutcome, error) {
		isWorker := strings.HasPrefix(req.AgentID, "worker-")
		mu.Lock()
		if isWorker {
			activeWorkers++
			if activeWorkers > maxWorkersSeen {
				maxWorkersSeen = activeWorkers
			}
		} else if req.AgentID == "coord-interactive" {
			coordRanWithActiveWorkers = activeWorkers
		}
		mu.Unlock()

		if isWorker {
			select {
			case <-releaseWorkers:
			case <-ctx.Done():
				mu.Lock()
				activeWorkers--
				mu.Unlock()
				return adapter.TaskOutcome{}, ctx.Err()
			}
		}

		mu.Lock()
		if isWorker {
			activeWorkers--
		}
		completedAgents[req.AgentID] = true
		mu.Unlock()
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "done"}, nil
	}

	drv := NewLocalPlacementDriver(ds, t.TempDir(), adp)
	orch, err := New(Config{
		Store:        ds,
		Driver:       drv,
		TickInterval: 15 * time.Millisecond,
		Leader: LeaderConfig{
			InstanceID:    "storm-leader",
			LeaseTTL:      5 * time.Second,
			RenewInterval: time.Second,
		},
		WakeQueue: WakeQueueConfig{
			ColdBootsPerSec:     40,
			Burst:               4,
			MaxActive:           8,
			ReservedInteractive: 2,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	// (1) Seed 30 workers first; active workers block inside onRun until releaseWorkers closes.
	for i := 0; i < 30; i++ {
		id := fmt.Sprintf("worker-%02d", i)
		if err := ds.UpsertManagedAgent(store.Agent{
			ID: id, Name: id, Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping,
		}, "", "", now); err != nil {
			t.Fatal(err)
		}
		if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
			AgentID: id, Mode: "follow_up", Urgency: "immediate", Body: "storm task",
		}, now); err != nil {
			t.Fatal(err)
		}
	}

	orch.Start(context.Background())
	defer orch.Stop()
	defer release()

	// (2) Wait until 6 workers saturate nonInteractiveCap = MaxActive(8) - ReservedInteractive(2) = 6
	// while 24 workers remain queued, then verify maxWorkersSeen stays <= 6 across a short hold.
	adp.waitForCondition(t, 5*time.Second, "6 workers to saturate non-interactive cap", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return activeWorkers >= 6
	})
	ticksAtSat := orch.ReconcileTicks()
	adp.waitForCondition(t, 5*time.Second, "reconciler ticks while worker cap is saturated", func() bool {
		return orch.ReconcileTicks() >= ticksAtSat+4
	})
	mu.Lock()
	satActive, satMax, satCompleted := activeWorkers, maxWorkersSeen, len(completedAgents)
	mu.Unlock()
	if satActive != 6 || satMax > 6 || satCompleted != 0 {
		t.Fatalf("unexpected worker saturation state: activeWorkers=%d maxWorkersSeen=%d completed=%d", satActive, satMax, satCompleted)
	}
	if got := orch.WakeQueue().ColdBootCount(); got != 6 {
		t.Fatalf("expected 6 cold boots at worker cap saturation, got %d", got)
	}

	// (3) Enqueue coord-interactive while all 6 workers remain blocked inside onRun and 24 workers
	// remain queued; it must start and complete inside a reserved interactive slot before releaseWorkers closes.
	coordNow := time.Now().UTC()
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "coord-interactive", Name: "coord", Kind: "coordinator", Harness: "yoke-native", State: store.AgentStateSleeping,
	}, "", "", coordNow); err != nil {
		t.Fatal(err)
	}
	if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
		AgentID: "coord-interactive", Mode: "follow_up", Urgency: "immediate", Body: "urgent human prompt",
	}, coordNow); err != nil {
		t.Fatal(err)
	}

	adp.waitForCondition(t, 5*time.Second, "coord-interactive to complete in reserved slot while workers are blocked", func() bool {
		mu.Lock()
		done := completedAgents["coord-interactive"]
		mu.Unlock()
		return done && !orch.isInFlight("coord-interactive")
	})
	mu.Lock()
	gotCoordActive := coordRanWithActiveWorkers
	gotActive, gotMax := activeWorkers, maxWorkersSeen
	gotCompletedCount, gotCoordDone := len(completedAgents), completedAgents["coord-interactive"]
	mu.Unlock()
	if gotCoordActive != 6 {
		t.Fatalf("expected coord-interactive to run while 6 workers were active, saw %d", gotCoordActive)
	}
	if gotActive != 6 || gotMax > 6 {
		t.Fatalf("workers violated reserved interactive cap during interactive turn: activeWorkers=%d maxWorkersSeen=%d", gotActive, gotMax)
	}
	if gotCompletedCount != 1 || !gotCoordDone {
		t.Fatalf("expected only coord-interactive completed before releasing workers, got count=%d coordDone=%v", gotCompletedCount, gotCoordDone)
	}
	if got := orch.WakeQueue().ColdBootCount(); got != 7 {
		t.Fatalf("expected 7 cold boots (6 workers + coord-interactive), got %d", got)
	}

	// (4) Release blocked workers and wait for all 31 storm agents to finish.
	release()

	adp.waitForCondition(t, 10*time.Second, "all 31 storm agents to finish", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(completedAgents) == 31
	})

	mu.Lock()
	finalMax, finalCompleted := maxWorkersSeen, len(completedAgents)
	mu.Unlock()
	if finalMax > 6 {
		t.Fatalf("workers violated reserved interactive cap: maxWorkersSeen=%d > 6", finalMax)
	}
	if finalCompleted != 31 {
		t.Fatalf("expected 31 completed agents, got %d", finalCompleted)
	}
	if orch.WakeQueue().ColdBootCount() != 31 {
		t.Fatalf("expected 31 cold boots, got %d", orch.WakeQueue().ColdBootCount())
	}
}

func TestLifecycleSleepingActiveIdleWarmSleepingZeroFDsAndParentReport(t *testing.T) {
	tmp := t.TempDir()
	longReply := strings.Repeat("SUMMARY-DETAIL-", 300) // > 4 KB to prove <= 2 KB report cap!
	fm, err := fakemodel.Start("127.0.0.1:0", "demo", longReply)
	if err != nil {
		t.Fatalf("fakemodel.Start: %v", err)
	}
	defer fm.Close()

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Model = "demo"
	prov := provider.NewOpenAIProvider("local", fm.URL(), func() string { return "fake" }, true)
	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    prov,
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatal(err)
	}

	workDir := filepath.Join(tmp, "work")
	drv := NewLocalPlacementDriver(ds, workDir, natAdp)
	orch, err := New(Config{
		Store:                   ds,
		Driver:                  drv,
		TickInterval:            25 * time.Millisecond,
		WorkerIdleWarmGrace:     80 * time.Millisecond,
		OwnerIdleWarmGrace:      5 * time.Minute,
		ParentReportBatchWindow: 5 * time.Minute,
		ParentReportBatchQuorum: 5,
		Leader: LeaderConfig{
			InstanceID:    "native-lifecycle",
			LeaseTTL:      5 * time.Second,
			RenewInterval: time.Second,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "owner-1", Name: "owner", Kind: "owner", Harness: "yoke-native", State: store.AgentStateSleeping,
	}, "", workDir, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "worker-1", Name: "worker", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping,
	}, "owner-1", workDir, now); err != nil {
		t.Fatal(err)
	}

	if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
		AgentID: "worker-1", SenderID: "owner-1", Mode: "follow_up", Urgency: "immediate",
		Body: "Generate release summary.", Debounce: 0,
	}, now); err != nil {
		t.Fatal(err)
	}

	orch.Start(context.Background())
	defer orch.Stop()

	// Wait for worker-1 to complete Sleeping -> Active -> IdleWarm -> Sleeping with 0 open session.db FDs!
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		agt, _ := ds.GetAgent("worker-1")
		parentInbox, _ := ds.ListAgentInbox("owner-1", "", 10)
		if agt.State == store.AgentStateSleeping && natAdp.OpenStoreCount() == 0 && len(parentInbox) == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	agt, err := ds.GetAgent("worker-1")
	if err != nil {
		t.Fatal(err)
	}
	if agt.State != store.AgentStateSleeping {
		t.Fatalf("expected worker-1 Sleeping after IdleWarm grace, got %s", agt.State)
	}
	if gotFDs := natAdp.OpenStoreCount(); gotFDs != 0 {
		t.Fatalf("expected native OpenStoreCount() == 0 after Sleep, got %d", gotFDs)
	}

	// Verify atomic parent_report delivered to owner-1 inbox capped <= 2048 bytes!
	parentInbox, err := ds.ListAgentInbox("owner-1", "", 10)
	if err != nil || len(parentInbox) != 1 {
		t.Fatalf("expected 1 parent report in owner-1 inbox, got %+v err=%v", parentInbox, err)
	}
	rep := parentInbox[0]
	if rep.Mode != "report" || rep.Urgency != "batch" {
		t.Fatalf("expected mode=report urgency=batch, got mode=%s urgency=%s", rep.Mode, rep.Urgency)
	}
	if len(rep.Body) > adapter.DefaultReportCapBytes {
		t.Fatalf("parent report exceeded 2KB cap: %d bytes", len(rep.Body))
	}
}

func TestNoTurnReplayPreTurnReschedulingVsMidTurnFailure(t *testing.T) {
	ParallelTest(t)
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	var (
		mu             sync.Mutex
		blockedNotices []json.RawMessage
	)
	adp := newFakeAdapter("yoke-native")
	adp.onStart = func(_ context.Context, req adapter.StartOrWakeReq, call int) error {
		if req.AgentID == "agt-preturn" && call == 1 {
			return errors.New("transient spawn failure")
		}
		return nil
	}
	adp.onRun = func(_ context.Context, req adapter.RunTaskReq, _ int) (adapter.TaskOutcome, error) {
		if req.AgentID == "agt-midturn" {
			return adapter.TaskOutcome{Status: adapter.TaskFailed, Error: "subprocess crashed mid-turn"}, errors.New("subprocess crashed mid-turn")
		}
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "recovered after pre-turn reschedule"}, nil
	}

	drv := NewLocalPlacementDriver(ds, t.TempDir(), adp)
	orch, err := New(Config{
		Store:                 ds,
		Driver:                drv,
		TickInterval:          20 * time.Millisecond,
		RescheduleBaseDelay:   40 * time.Millisecond,
		MaxRescheduleAttempts: 3,
		WorkerIdleWarmGrace:   5 * time.Minute,
		OnBlockedNotice: func(_ context.Context, payload json.RawMessage) error {
			mu.Lock()
			blockedNotices = append(blockedNotices, payload)
			mu.Unlock()
			return nil
		},
		Leader: LeaderConfig{InstanceID: "replay-test", LeaseTTL: 5 * time.Second, RenewInterval: time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	for _, id := range []string{"agt-preturn", "agt-midturn"} {
		if err := ds.UpsertManagedAgent(store.Agent{
			ID: id, Name: id, Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping,
		}, "", "", now); err != nil {
			t.Fatal(err)
		}
		if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
			AgentID: id, Mode: "follow_up", Urgency: "immediate", Body: "run once",
		}, now); err != nil {
			t.Fatal(err)
		}
	}

	orch.Start(context.Background())
	defer orch.Stop()

	// 1. Pre-turn failure enters Rescheduling, retries, and succeeds on 2nd StartOrWake attempt.
	adp.waitForCondition(t, 3*time.Second, "agt-preturn to recover", func() bool {
		return adp.runsFor("agt-preturn") == 1 && !orch.isInFlight("agt-preturn")
	})
	adp.mu.Lock()
	preStartCalls := adp.startCalls["agt-preturn"]
	adp.mu.Unlock()
	if preStartCalls != 2 {
		t.Fatalf("expected 2 StartOrWake calls for agt-preturn (1 fail + 1 retry), got %d", preStartCalls)
	}

	// 2. Mid-turn failure MUST NEVER auto-replay and MUST emit atomic blocked_notice via outbox!
	adp.waitForCondition(t, 3*time.Second, "agt-midturn blocked_notice", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(blockedNotices) == 1
	})
	time.Sleep(150 * time.Millisecond)
	if runs := adp.runsFor("agt-midturn"); runs != 1 {
		t.Fatalf("started turn was replayed! RunTask calls=%d, want exactly 1", runs)
	}
	agtMid, _ := ds.GetAgent("agt-midturn")
	if agtMid.State == store.AgentStateRescheduling {
		t.Fatalf("started turn failure must NOT enter Rescheduling")
	}
	tasks, _ := ds.ListTasks(store.TaskFilter{AgentID: "agt-midturn"})
	if len(tasks) != 1 || tasks[0].Status != store.TaskStatusFailed {
		t.Fatalf("expected 1 failed task for agt-midturn, got %+v", tasks)
	}
}

type flakyOutboxDispatcher struct {
	failFirst int
	attempts  atomic.Int32
	delivered atomic.Int32
}

func (f *flakyOutboxDispatcher) Dispatch(_ context.Context, _ store.OutboxItem) error {
	n := int(f.attempts.Add(1))
	if n <= f.failFirst {
		return fmt.Errorf("transient network error attempt %d", n)
	}
	f.delivered.Add(1)
	return nil
}

func TestTransactionalOutboxRetryBackoffAndIdempotency(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	var mu sync.Mutex
	cur := time.Date(2026, 12, 8, 6, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	flaky := &flakyOutboxDispatcher{failFirst: 2}
	adp := newFakeAdapter("yoke-native")
	drv := NewLocalPlacementDriver(ds, t.TempDir(), adp)
	orch, err := New(Config{
		Store:             ds,
		Driver:            drv,
		OutboxDispatcher:  flaky,
		OutboxBaseBackoff: 1 * time.Second,
		OutboxMaxBackoff:  10 * time.Second,
		Now:               nowFn,
		Leader:            LeaderConfig{InstanceID: "outbox-retry", LeaseTTL: time.Hour, Now: nowFn},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := orch.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("acquire leader: ok=%v err=%v", ok, err)
	}
	fence, _ := orch.Leader().Fence()

	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt-outbox", Name: "outbox", Kind: "worker", Harness: "yoke-native", State: store.AgentStateActive,
	}, "", "", nowFn()); err != nil {
		t.Fatal(err)
	}
	// Commit duplicate dedupe_key outbox rows atomically -> only 1 row stored!
	if err := ds.TransitionAgentState(fence, "agt-outbox", store.AgentStateIdleWarm, "", []store.OutboxItem{
		{Kind: "blocked_notice", DedupeKey: "notice-1", PayloadJSON: `{"msg":"hi"}`},
		{Kind: "blocked_notice", DedupeKey: "notice-1", PayloadJSON: `{"msg":"dup"}`},
	}, nowFn()); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// Attempt 1 fails -> backoff 1s (2^0 * 1s).
	if sent, err := orch.ProcessOutboxOnce(ctx); err != nil || sent != 0 {
		t.Fatalf("attempt 1: sent=%d err=%v", sent, err)
	}
	// At +500ms still backed off.
	advance(500 * time.Millisecond)
	if sent, err := orch.ProcessOutboxOnce(ctx); err != nil || sent != 0 || flaky.attempts.Load() != 1 {
		t.Fatalf("should still be backed off at +500ms: sent=%d attempts=%d err=%v", sent, flaky.attempts.Load(), err)
	}
	// At +1s -> attempt 2 fails -> backoff 2s (2^1 * 1s).
	advance(500 * time.Millisecond)
	if sent, err := orch.ProcessOutboxOnce(ctx); err != nil || sent != 0 || flaky.attempts.Load() != 2 {
		t.Fatalf("attempt 2: sent=%d attempts=%d err=%v", sent, flaky.attempts.Load(), err)
	}
	// At +1.5s still backed off (needs 2s).
	advance(1500 * time.Millisecond)
	if sent, err := orch.ProcessOutboxOnce(ctx); err != nil || sent != 0 || flaky.attempts.Load() != 2 {
		t.Fatalf("should still be backed off before 2s exponential window: attempts=%d", flaky.attempts.Load())
	}
	// At +2s -> attempt 3 succeeds and marks sent!
	advance(500 * time.Millisecond)
	if sent, err := orch.ProcessOutboxOnce(ctx); err != nil || sent != 1 || flaky.delivered.Load() != 1 {
		t.Fatalf("attempt 3: sent=%d delivered=%d err=%v", sent, flaky.delivered.Load(), err)
	}
	// Subsequent passes never redeliver.
	advance(time.Minute)
	if sent, err := orch.ProcessOutboxOnce(ctx); err != nil || sent != 0 || flaky.delivered.Load() != 1 {
		t.Fatalf("outbox item redelivered: sent=%d delivered=%d err=%v", sent, flaky.delivered.Load(), err)
	}
}
