package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/adapter/native"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/orchestrator"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/testutil/fakemodel"
)

type demoAdapter struct {
	harnessID string
	mu        sync.Mutex
	startCnt  map[string]int
	runCnt    map[string]int
	batches   map[string][][]adapter.InboxMessage
	onStart   func(req adapter.StartOrWakeReq, call int) error
	onRun     func(req adapter.RunTaskReq, call int) (adapter.TaskOutcome, error)
}

func newDemoAdapter(id string) *demoAdapter {
	return &demoAdapter{
		harnessID: id,
		startCnt:  make(map[string]int),
		runCnt:    make(map[string]int),
		batches:   make(map[string][][]adapter.InboxMessage),
	}
}

func (d *demoAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{HarnessID: d.harnessID}
}
func (d *demoAdapter) Deliver(context.Context, adapter.DeliverReq) error { return nil }
func (d *demoAdapter) Interrupt(context.Context, string, int) error      { return nil }
func (d *demoAdapter) CancelTask(context.Context, string, string) error  { return nil }
func (d *demoAdapter) Terminate(context.Context, string) error           { return nil }
func (d *demoAdapter) RespondPermission(context.Context, adapter.PermissionDecision) error {
	return nil
}
func (d *demoAdapter) Sleep(context.Context, string) error                   { return nil }
func (d *demoAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error { return nil }
func (d *demoAdapter) Fork(context.Context, adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, nil
}

func (d *demoAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	d.mu.Lock()
	d.startCnt[req.AgentID]++
	c := d.startCnt[req.AgentID]
	fn := d.onStart
	d.mu.Unlock()
	if fn != nil {
		if err := fn(req, c); err != nil {
			return adapter.StartOrWakeResp{}, err
		}
	}
	return adapter.StartOrWakeResp{NativeSessionID: "demo_" + req.AgentID, SessionKey: d.harnessID + ":" + req.AgentID}, nil
}

func (d *demoAdapter) RunTask(_ context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
	d.mu.Lock()
	d.runCnt[req.AgentID]++
	c := d.runCnt[req.AgentID]
	d.batches[req.AgentID] = append(d.batches[req.AgentID], append([]adapter.InboxMessage(nil), req.InboxBatch...))
	fn := d.onRun
	d.mu.Unlock()
	if fn != nil {
		return fn(req, c)
	}
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
}

func must(err error, msg string) {
	if err != nil {
		log.Fatalf("%s: %v", msg, err)
	}
}

func waitUntil(timeout time.Duration, desc string, cond func() bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	log.Fatalf("timed out waiting for %s", desc)
}

func runGit(dir string, args ...string) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		log.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
}

func main() {
	root := flag.String("root", "", "isolated temp workspace root")
	flag.Parse()
	if *root == "" {
		log.Fatal("--root is required")
	}

	fmt.Println("=== M2 Phase 2 Slice P2-1: Orchestrator Core Live Demo ===")
	demo1LeaderFailover(filepath.Join(*root, "s1"))
	demo2RestartDurableSpecBlobs(filepath.Join(*root, "s2"))
	demo3InboxDebounceBatchAndImmediate(filepath.Join(*root, "s3"))
	demo4WakeStormAndInteractivePriority(filepath.Join(*root, "s4"))
	demo5ZeroFDSleepAndCappedParentReport(filepath.Join(*root, "s5"))
	demo6NoTurnReplay(filepath.Join(*root, "s6"))
	fmt.Println("=== ALL 6 P2-1 ORCHESTRATOR CORE SCENARIOS PASSED ===")
}

func demo1LeaderFailover(dir string) {
	dbPath := filepath.Join(dir, "daemon.db")
	ds1, err := store.OpenDaemonStore(dbPath)
	must(err, "open ds1")
	defer ds1.Close()
	ds2, err := store.OpenDaemonStore(dbPath)
	must(err, "open ds2")
	defer ds2.Close()

	now := time.Now().UTC()
	_, err = ds1.AcquireSessionLeaseWithRole("ses-w1", "node-ext", "headless", "worker", 5*time.Minute, now)
	must(err, "seed worker lease 1")
	_, err = ds1.AcquireSessionLeaseWithRole("ses-w2", "node-ext", "headless", "worker", 5*time.Minute, now)
	must(err, "seed worker lease 2")
	_, err = ds1.AcquireSessionLeaseWithRole("ses-c1", "node-ext", "pty", "coordinator", 5*time.Minute, now)
	must(err, "seed coord lease")

	o1, err := orchestrator.New(orchestrator.Config{
		Store: ds1, Driver: orchestrator.NewLocalPlacementDriver(ds1, dir, newDemoAdapter("tawl-native")),
		TickInterval: 20 * time.Millisecond,
		Leader:       orchestrator.LeaderConfig{InstanceID: "orch-1", LeaseTTL: 200 * time.Millisecond, RenewInterval: 50 * time.Millisecond, RetryInterval: 40 * time.Millisecond},
	})
	must(err, "new o1")
	o2, err := orchestrator.New(orchestrator.Config{
		Store: ds2, Driver: orchestrator.NewLocalPlacementDriver(ds2, dir, newDemoAdapter("tawl-native")),
		TickInterval: 20 * time.Millisecond,
		Leader:       orchestrator.LeaderConfig{InstanceID: "orch-2", LeaseTTL: 200 * time.Millisecond, RenewInterval: 50 * time.Millisecond, RetryInterval: 40 * time.Millisecond},
	})
	must(err, "new o2")

	ctx := context.Background()
	o1.Start(ctx)
	waitUntil(2*time.Second, "o1 leadership", func() bool { return o1.IsLeader() && o1.ReconcileTicks() >= 2 })

	o2.Start(ctx)
	defer o2.Stop()
	time.Sleep(120 * time.Millisecond)
	if o2.IsLeader() || o2.ReconcileTicks() != 0 {
		log.Fatalf("standby o2 leaked leadership/ticks: leader=%v ticks=%d", o2.IsLeader(), o2.ReconcileTicks())
	}
	o1Ticks := o1.ReconcileTicks()
	o1.Stop()

	waitUntil(2*time.Second, "o2 failover", func() bool { return o2.IsLeader() && o2.ReconcileTicks() >= 1 })
	c := o2.WakeQueue().ActiveCounts()
	if c[orchestrator.TierWorker] != 2 || c[orchestrator.TierInteractive] != 1 {
		log.Fatalf("o2 DB-derived role counts mismatch: %+v", c)
	}
	fmt.Printf("[PASS 1/6] Singleton leader failover: orch-1 ran %d ticks while orch-2 stayed standby (0 ticks); after stop orch-2 took over with DB-derived slots worker=%d interactive=%d\n",
		o1Ticks, c[orchestrator.TierWorker], c[orchestrator.TierInteractive])
}

func demo2RestartDurableSpecBlobs(dir string) {
	dbPath := filepath.Join(dir, "daemon.db")
	repo := filepath.Join(dir, "specs")
	must(os.MkdirAll(repo, 0o755), "mkdir specs")
	specPath := filepath.Join(repo, "auditor.toml")
	v1Doc := "[metadata]\nname = \"auditor\"\ndescription = \"Auditor v1\"\n[execution]\nharnesses = [\"tawl-native\"]\nmin_isolation = \"I0\"\n[payload]\ninstructions = \"Check v1.\"\ntrimmed = true\n"
	must(os.WriteFile(specPath, []byte(v1Doc), 0o600), "write v1")
	runGit(repo, "init")
	runGit(repo, "config", "user.email", "demo@tawl.local")
	runGit(repo, "config", "user.name", "TAWL Demo")
	runGit(repo, "add", "auditor.toml")
	runGit(repo, "commit", "-m", "v1")

	ds1, err := store.OpenDaemonStore(dbPath)
	must(err, "open ds1")
	idx1, err := spec.NewIndexWithBlobStore(repo, ds1)
	must(err, "idx1")
	v1, err := idx1.Resolve("spec:auditor", true)
	must(err, "resolve v1")
	must(ds1.Close(), "close ds1")

	v2Doc := strings.ReplaceAll(v1Doc, "Auditor v1", "Auditor v2")
	must(os.WriteFile(specPath, []byte(v2Doc), 0o600), "write v2")
	runGit(repo, "add", "auditor.toml")
	runGit(repo, "commit", "-m", "v2")

	ds2, err := store.OpenDaemonStore(dbPath)
	must(err, "open ds2")
	defer ds2.Close()
	idx2, err := spec.NewIndexWithBlobStore(repo, ds2)
	must(err, "idx2")
	cur, err := idx2.Resolve("spec:auditor", true)
	must(err, "resolve v2")
	old, err := idx2.Resolve(v1.Ref, true)
	must(err, "resolve old pin from spec_blobs")
	if cur.Spec.Metadata.Description != "Auditor v2" || old.Spec.Metadata.Description != "Auditor v1" {
		log.Fatalf("spec blob resolution mismatch: cur=%q old=%q", cur.Spec.Metadata.Description, old.Spec.Metadata.Description)
	}
	fmt.Printf("[PASS 2/6] Restart-durable spec_blobs: brand-new Index resolved current=%s (v2) AND historical pin=%s (v1) cleanly from daemon.db\n", cur.Ref, old.Ref)
}

func demo3InboxDebounceBatchAndImmediate(dir string) {
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	must(err, "open ds")
	defer ds.Close()

	var mu sync.Mutex
	cur := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { mu.Lock(); defer mu.Unlock(); return cur }
	adp := newDemoAdapter("tawl-native")
	orch, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, dir, adp),
		Now: nowFn, Leader: orchestrator.LeaderConfig{InstanceID: "demo-inbox", LeaseTTL: time.Hour, Now: nowFn},
	})
	must(err, "new orch")
	defer orch.Stop()
	ok, err := orch.Leader().TryAcquire(nowFn())
	must(err, "acquire")
	if !ok {
		log.Fatal("failed to acquire leader")
	}

	for _, id := range []string{"agt-deb", "agt-bat", "agt-imm"} {
		must(ds.UpsertManagedAgent(store.Agent{ID: id, Name: id, Kind: "worker", Harness: "tawl-native", State: store.AgentStateSleeping}, "", dir, nowFn()), "upsert "+id)
	}

	// Debounce 3 webhook events -> 1 coalesced turn.
	for i := 1; i <= 3; i++ {
		_, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
			AgentID: "agt-deb", Mode: "follow_up", Urgency: "immediate", DedupeKey: "hook-1", Body: fmt.Sprintf("v%d", i), Debounce: 2 * time.Second,
		}, nowFn())
		must(err, "enqueue debounce")
	}
	// Batch quorum=3 -> accelerates immediately into 1 batch of 3.
	for i := 1; i <= 3; i++ {
		_, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
			AgentID: "agt-bat", Mode: "report", Urgency: "batch", Body: fmt.Sprintf("rep-%d", i), BatchWindow: time.Minute, BatchQuorum: 3,
		}, nowFn())
		must(err, "enqueue batch")
	}
	// 0ms immediate human submit.
	imm, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
		AgentID: "agt-imm", SenderID: "human", Mode: "follow_up", Urgency: "immediate", IdempotencyKey: "hum-1", Body: "direct human input", Debounce: 0,
	}, nowFn())
	must(err, "enqueue immediate")

	must(orch.ReconcileOnce(context.Background()), "reconcile t0")
	waitUntil(2*time.Second, "batch + immediate", func() bool {
		adp.mu.Lock()
		defer adp.mu.Unlock()
		return adp.runCnt["agt-bat"] == 1 && adp.runCnt["agt-imm"] == 1
	})
	adp.mu.Lock()
	debEarly := adp.runCnt["agt-deb"]
	adp.mu.Unlock()
	if debEarly != 0 {
		log.Fatalf("debounced agent woke early: %d", debEarly)
	}
	mu.Lock()
	cur = cur.Add(2 * time.Second)
	mu.Unlock()
	must(orch.ReconcileOnce(context.Background()), "reconcile t0+2s")
	waitUntil(2*time.Second, "debounced run", func() bool {
		adp.mu.Lock()
		defer adp.mu.Unlock()
		return adp.runCnt["agt-deb"] == 1
	})
	adp.mu.Lock()
	debBody := adp.batches["agt-deb"][0][0].Body
	batLen := len(adp.batches["agt-bat"][0])
	adp.mu.Unlock()
	fmt.Printf("[PASS 3/6] Single inbox policy: debounce coalesced 3->1 (body=%q), batch quorum=3 flushed %d items in 1 turn, human submit debounce=0ms (available_at==created_at=%v)\n",
		debBody, batLen, imm.AvailableAt == imm.CreatedAt)
}

func demo4WakeStormAndInteractivePriority(dir string) {
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	must(err, "open ds")
	defer ds.Close()

	var mu sync.Mutex
	activeWorkers, maxWorkers, done, starts, coordPos := 0, 0, 0, 0, -1
	adp := newDemoAdapter("tawl-native")
	adp.onRun = func(req adapter.RunTaskReq, _ int) (adapter.TaskOutcome, error) {
		isW := strings.HasPrefix(req.AgentID, "w-")
		mu.Lock()
		starts++
		if req.AgentID == "interactive-owner" && coordPos == -1 {
			coordPos = starts
		}
		if isW {
			activeWorkers++
			if activeWorkers > maxWorkers {
				maxWorkers = activeWorkers
			}
		}
		mu.Unlock()
		time.Sleep(25 * time.Millisecond)
		mu.Lock()
		if isW {
			activeWorkers--
		}
		done++
		mu.Unlock()
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
	}

	orch, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, dir, adp),
		TickInterval: 15 * time.Millisecond,
		Leader:       orchestrator.LeaderConfig{InstanceID: "demo-storm", LeaseTTL: 5 * time.Second, RenewInterval: time.Second},
		WakeQueue:    orchestrator.WakeQueueConfig{ColdBootsPerSec: 40, Burst: 4, MaxActive: 8, ReservedInteractive: 2},
	})
	must(err, "new storm orch")

	now := time.Now().UTC()
	for i := 0; i < 30; i++ {
		id := fmt.Sprintf("w-%02d", i)
		must(ds.UpsertManagedAgent(store.Agent{ID: id, Name: id, Kind: "worker", Harness: "tawl-native", State: store.AgentStateSleeping}, "", dir, now), "seed worker")
		_, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{AgentID: id, Mode: "follow_up", Urgency: "immediate", Body: "storm"}, now)
		must(err, "enqueue worker")
	}
	must(ds.UpsertManagedAgent(store.Agent{ID: "interactive-owner", Name: "owner", Kind: "coordinator", Harness: "tawl-native", State: store.AgentStateSleeping}, "", dir, now), "seed coord")
	_, err = ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{AgentID: "interactive-owner", Mode: "follow_up", Urgency: "immediate", Body: "priority human"}, now)
	must(err, "enqueue coord")

	orch.Start(context.Background())
	defer orch.Stop()

	waitUntil(10*time.Second, "31 storm agents", func() bool { mu.Lock(); defer mu.Unlock(); return done == 31 })
	if maxWorkers > 6 || coordPos > 6 {
		log.Fatalf("storm invariant violated: maxWorkers=%d coordPos=%d", maxWorkers, coordPos)
	}
	fmt.Printf("[PASS 4/6] 30-agent wake storm: all 31 completed, max concurrent workers=%d/6 (2 reserved interactive slots), interactive owner started at position #%d/31\n",
		maxWorkers, coordPos)
}

func demo5ZeroFDSleepAndCappedParentReport(dir string) {
	longOut := strings.Repeat("REPORT-LINE-", 300) // > 3.6 KB
	fm, err := fakemodel.Start("127.0.0.1:0", "demo", longOut)
	must(err, "start fakemodel")
	defer fm.Close()

	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	must(err, "open ds")
	defer ds.Close()

	cfg := config.Default()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.Model = "demo"
	prov := provider.NewOpenAIProvider("local", fm.URL(), func() string { return "fake" }, true)
	nat, err := native.New(native.Config{
		Store: ds, Provider: prov, BaseConfig: cfg, SessionsDir: filepath.Join(dir, "sessions"),
	})
	must(err, "new native adapter")

	workDir := filepath.Join(dir, "work")
	must(os.MkdirAll(workDir, 0o755), "mkdir work")
	orch, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, workDir, nat),
		TickInterval: 20 * time.Millisecond, WorkerIdleWarmGrace: 80 * time.Millisecond,
		ParentReportBatchWindow: 5 * time.Minute, ParentReportBatchQuorum: 5,
		Leader: orchestrator.LeaderConfig{InstanceID: "demo-native", LeaseTTL: 5 * time.Second, RenewInterval: time.Second},
	})
	must(err, "new native orch")

	now := time.Now().UTC()
	must(ds.UpsertManagedAgent(store.Agent{ID: "parent-owner", Name: "parent", Kind: "owner", Harness: "tawl-native", State: store.AgentStateSleeping}, "", workDir, now), "seed parent")
	must(ds.UpsertManagedAgent(store.Agent{ID: "child-worker", Name: "child", Kind: "worker", Harness: "tawl-native", State: store.AgentStateSleeping}, "parent-owner", workDir, now), "seed child")
	_, err = ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{AgentID: "child-worker", SenderID: "parent-owner", Mode: "follow_up", Urgency: "immediate", Body: "summarize build"}, now)
	must(err, "enqueue child")

	orch.Start(context.Background())
	defer orch.Stop()

	waitUntil(8*time.Second, "0-FD sleep & parent report", func() bool {
		a, _ := ds.GetAgent("child-worker")
		inb, _ := ds.ListAgentInbox("parent-owner", "", 5)
		return a.State == store.AgentStateSleeping && nat.OpenStoreCount() == 0 && len(inb) == 1
	})
	inb, _ := ds.ListAgentInbox("parent-owner", "", 5)
	if len(inb[0].Body) > adapter.DefaultReportCapBytes {
		log.Fatalf("parent report exceeded 2KB: %d", len(inb[0].Body))
	}
	fmt.Printf("[PASS 5/6] Sleeping->Active->IdleWarm->Sleeping: tawl-native OpenStoreCount()=%d after grace; outbox delivered parent_report (%d bytes <= 2048 cap)\n",
		nat.OpenStoreCount(), len(inb[0].Body))
}

func demo6NoTurnReplay(dir string) {
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	must(err, "open ds")
	defer ds.Close()

	var mu sync.Mutex
	var notices []json.RawMessage
	adp := newDemoAdapter("tawl-native")
	adp.onStart = func(req adapter.StartOrWakeReq, call int) error {
		if req.AgentID == "preturn-agent" && call == 1 {
			return errors.New("pre-turn launch error")
		}
		return nil
	}
	adp.onRun = func(req adapter.RunTaskReq, _ int) (adapter.TaskOutcome, error) {
		if req.AgentID == "midturn-agent" {
			return adapter.TaskOutcome{Status: adapter.TaskFailed, Error: "mid-turn crash"}, errors.New("mid-turn crash")
		}
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "recovered"}, nil
	}

	orch, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, dir, adp),
		TickInterval: 20 * time.Millisecond, RescheduleBaseDelay: 35 * time.Millisecond,
		OnBlockedNotice: func(_ context.Context, p json.RawMessage) error {
			mu.Lock()
			notices = append(notices, p)
			mu.Unlock()
			return nil
		},
		Leader: orchestrator.LeaderConfig{InstanceID: "demo-replay", LeaseTTL: 5 * time.Second, RenewInterval: time.Second},
	})
	must(err, "new replay orch")

	now := time.Now().UTC()
	for _, id := range []string{"preturn-agent", "midturn-agent"} {
		must(ds.UpsertManagedAgent(store.Agent{ID: id, Name: id, Kind: "worker", Harness: "tawl-native", State: store.AgentStateSleeping}, "", dir, now), "seed "+id)
		_, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{AgentID: id, Mode: "follow_up", Urgency: "immediate", Body: "run"}, now)
		must(err, "enqueue "+id)
	}

	orch.Start(context.Background())
	defer orch.Stop()

	waitUntil(4*time.Second, "preturn recovery + midturn notice", func() bool {
		adp.mu.Lock()
		preOK := adp.startCnt["preturn-agent"] == 2 && adp.runCnt["preturn-agent"] == 1
		midRuns := adp.runCnt["midturn-agent"]
		adp.mu.Unlock()
		mu.Lock()
		nCnt := len(notices)
		mu.Unlock()
		return preOK && midRuns == 1 && nCnt == 1
	})
	time.Sleep(120 * time.Millisecond)
	adp.mu.Lock()
	midRuns := adp.runCnt["midturn-agent"]
	preStarts := adp.startCnt["preturn-agent"]
	adp.mu.Unlock()
	if midRuns != 1 {
		log.Fatalf("mid-turn failure was replayed: runs=%d", midRuns)
	}
	fmt.Printf("[PASS 6/6] No-turn-replay: pre-turn error rescheduled & recovered (%d StartOrWake calls); mid-turn crash executed %d time (zero replay) + emitted atomic outbox notice\n",
		preStarts, midRuns)
}
