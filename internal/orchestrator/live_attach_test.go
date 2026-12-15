package orchestrator_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/testutil/fakemodel"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func TestLiveAttach_LifecyclePhaseEnum(t *testing.T) {
	want := map[orchestrator.AgentLifecyclePhase]bool{
		orchestrator.PhaseBooting:      true,
		orchestrator.PhaseHydrating:    true,
		orchestrator.PhaseRehydrating:  true,
		orchestrator.PhaseReady:        true,
		orchestrator.PhaseActive:       true,
		orchestrator.PhaseSnapshotting: true,
		orchestrator.PhaseIdleWarm:     true,
		orchestrator.PhaseSleeping:     true,
		orchestrator.PhaseHeld:         true,
		orchestrator.PhaseDegraded:     true,
		orchestrator.PhaseError:        true,
		orchestrator.PhaseRetired:      true,
	}
	all := orchestrator.AllAgentLifecyclePhases()
	if len(all) != len(want) {
		t.Fatalf("AllAgentLifecyclePhases() count=%d want %d", len(all), len(want))
	}
	for _, p := range all {
		if !p.Valid() {
			t.Fatalf("phase %q should be Valid()", p)
		}
		if p.String() == "" {
			t.Fatalf("phase %q String() is empty", p)
		}
		delete(want, p)
	}
	if len(want) != 0 {
		t.Fatalf("missing phases from AllAgentLifecyclePhases: %v", want)
	}
	for _, bad := range []orchestrator.AgentLifecyclePhase{"", "starting", "warming_up", "READY", "unknown"} {
		if bad.Valid() {
			t.Fatalf("ad-hoc phase %q must not be Valid()", bad)
		}
	}
}

func TestLiveAttach_BoundedNonBlockingSubscriberAndGapMarker(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	drv := orchestrator.NewLocalPlacementDriver(ds, t.TempDir())
	orch, err := orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           drv,
		AgentEventBuffer: 16,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	defer orch.Stop()

	// Completely blocked subscriber: do NOT read from slowCh until all 500 events are published!
	slowCh, slowUnsub := orch.SubscribeAgentEventsWithBuffer("agt_burst", 0, 16)
	defer slowUnsub()

	// Fast concurrent subscriber draining in real time.
	fastCh, fastUnsub := orch.SubscribeAgentEventsWithBuffer("agt_burst", 0, 128)
	defer fastUnsub()
	fastDone := make(chan int, 1)
	go func() {
		n := 0
		for ev := range fastCh {
			if ev.Type == orchestrator.StreamEventAudit {
				n++
			}
			if ev.Seq >= 500 {
				break
			}
		}
		fastDone <- n
	}()

	start := time.Now()
	for i := 1; i <= 500; i++ {
		ev, perr := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
			Type:    orchestrator.StreamEventAudit,
			AgentID: "agt_burst",
			Text:    "delta",
		})
		if perr != nil {
			t.Fatalf("PublishAgentEvent: %v", perr)
		}
		if ev.Seq != int64(i) {
			t.Fatalf("seq=%d want %d", ev.Seq, i)
		}
		if ev.Epoch == "" || ev.Epoch != orch.StreamEpoch() {
			t.Fatalf("epoch=%q want %q", ev.Epoch, orch.StreamEpoch())
		}
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("publishing 500 events with blocked subscriber stalled for %v", elapsed)
	}

	// Now drain slowCh: must receive bounded initial events + a clean gap marker reaching seq 500.
	var (
		gotGap  bool
		gapEv   orchestrator.AgentStreamEvent
		lastSeq int64
		count   int
	)
	deadline := time.After(3 * time.Second)
	for !gotGap {
		select {
		case ev, ok := <-slowCh:
			if !ok {
				t.Fatalf("slowCh closed before gap event")
			}
			count++
			lastSeq = ev.Seq
			if ev.Type == orchestrator.StreamEventGap {
				gotGap = true
				gapEv = ev
			}
		case <-deadline:
			t.Fatalf("timed out waiting for gap marker on slow subscriber (read=%d lastSeq=%d)", count, lastSeq)
		}
	}
	if gapEv.Reason != orchestrator.GapReasonOverflow || gapEv.MissedAfterSeq <= 0 || gapEv.CurrentSeq != 500 || gapEv.MissedAfterSeq >= gapEv.CurrentSeq {
		t.Fatalf("unexpected gap event: %+v", gapEv)
	}

	// Subsequent event after overflow clears MUST arrive cleanly on slowCh.
	if _, err := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
		Type:    orchestrator.StreamEventLifecycle,
		AgentID: "agt_burst",
		Phase:   orchestrator.PhaseIdleWarm,
	}); err != nil {
		t.Fatalf("PublishAgentEvent post-gap: %v", err)
	}
	select {
	case ev := <-slowCh:
		if ev.Seq != 501 || ev.Type != orchestrator.StreamEventLifecycle || ev.Phase != orchestrator.PhaseIdleWarm {
			t.Fatalf("post-gap event=%+v want seq=501 lifecycle idle_warm", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for post-gap event")
	}

	// Subscribe with stale afterSeq=10 (evicted from 256-event history) -> must emit gap(reason=evicted).
	staleCh, staleUnsub := orch.SubscribeAgentEvents("agt_burst", 10)
	defer staleUnsub()
	select {
	case ev := <-staleCh:
		if ev.Type != orchestrator.StreamEventGap || ev.Reason != orchestrator.GapReasonEvicted || ev.MissedAfterSeq != 10 || ev.CurrentSeq != 501 {
			t.Fatalf("stale after_seq event=%+v want gap reason=evicted missed_after=10 current=501", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for stale after_seq gap marker")
	}

	// Subscribe with mismatched epoch or afterSeq > currentSeq -> must emit gap(reason=reset).
	resetCh, resetUnsub := orch.SubscribeAgentEventsWithCursor("agt_burst", "old-epoch-xyz", 500, 16)
	defer resetUnsub()
	select {
	case ev := <-resetCh:
		if ev.Type != orchestrator.StreamEventGap || ev.Reason != orchestrator.GapReasonReset || ev.Epoch != orch.StreamEpoch() || ev.CurrentSeq != 501 {
			t.Fatalf("mismatched epoch event=%+v want gap reason=reset epoch=%s current=501", ev, orch.StreamEpoch())
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for epoch reset gap marker")
	}

	// Subscribe with recent afterSeq=499 -> must replay seq 500 and 501 without gap.
	recCh, recUnsub := orch.SubscribeAgentEvents("agt_burst", 499)
	defer recUnsub()
	var replayed []int64
	for len(replayed) < 2 {
		select {
		case ev := <-recCh:
			if ev.Type == orchestrator.StreamEventGap {
				t.Fatalf("unexpected gap on recent after_seq=499: %+v", ev)
			}
			replayed = append(replayed, ev.Seq)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out replaying recent events, got %v", replayed)
		}
	}
	if replayed[0] != 500 || replayed[1] != 501 {
		t.Fatalf("replayed seqs=%v want [500 501]", replayed)
	}

	select {
	case n := <-fastDone:
		if n == 0 {
			t.Fatalf("fast subscriber received 0 events")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("fast subscriber did not finish")
	}
}

func makeThrowawayGitRepoForLiveAttach(t *testing.T, objFmt string) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com", "GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	initCmd := exec.Command("git", "init", "-q", "--object-format="+objFmt, dir)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init %s: %v (%s)", objFmt, err, string(out))
	}
	runGit("config", "user.name", "test")
	runGit("config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-q", "-m", "initial")
	return dir
}

func TestLiveAttach_PrewarmAndTTLKeepAliveLease(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx := context.Background()
	tmp := t.TempDir()
	repoDir := makeThrowawayGitRepoForLiveAttach(t, "sha256")

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(d)
		return now
	}

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	// Build fake sandbox driver binary via go build or reuse existing fake driver helper?
	// Let's use the in-process fake driver binary via `yoke __fake-sandbox-driver` or `go build` of cmd/yoke-fake-sandbox-driver.
	fakeBin := filepath.Join(tmp, "fake-driver")
	buildCmd := exec.Command("go", "build", "-o", fakeBin, "../../cmd/yoke-fake-sandbox-driver")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver: %v (%s)", err, string(out))
	}

	prov, err := remote.NewProvider(remote.Config{
		Name:         "test-remote",
		DriverBin:    fakeBin,
		MinIsolation: "I3",
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	defer prov.Close()

	fv := workspace.NewStoreFenceValidator(ds)
	fv.Now = nowFn
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		PrivateStoreDir: filepath.Join(tmp, "remote-objects"),
		FenceValidator:  fv,
		Now:             nowFn,
	})
	bs.SetPersistSnapshots(true)
	defer bs.Close(ctx)

	fm, err := fakemodel.Start("127.0.0.1:0", "fake", "prewarmed hello")
	if err != nil {
		t.Fatalf("fakemodel.Start: %v", err)
	}
	defer fm.Close()

	baseCfg := config.Default()
	baseCfg.DataDir = tmp
	baseCfg.Model = "local/fake"
	baseCfg.LocalBase = fm.URL()
	baseCfg.Normalize()

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    provider.NewRouter(baseCfg),
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
		Now:         nowFn,
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	defer natAdp.Close()

	specsDir := writeErgoTestSpecsRepo(t, map[string]string{
		"remote-fake.toml": `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-fake"
[execution]
harnesses = ["yoke-native"]
default_model = "local/fake"
min_isolation = "I3"
[payload]
instructions = "Test remote worker"
permission_mode = "dontAsk"
`,
	})
	idx, err := spec.NewIndexWithBlobStore(specsDir, ds)
	if err != nil {
		t.Fatalf("spec.NewIndexWithBlobStore: %v", err)
	}
	drv := orchestrator.NewLocalPlacementDriver(ds, repoDir, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           idx,
		DefaultRemoteDriver: "test-remote",
		DefaultRemoteSpec:   "remote-fake",
		Leader:              orchestrator.LeaderConfig{LeaseTTL: 30 * time.Minute},
		RemoteIdleTimeout:   20 * time.Second,
		TickInterval:        50 * time.Millisecond,
		MemoryRootDir:       filepath.Join(tmp, "memory"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{{
			Name:                       "test-remote",
			Provider:                   prov,
			MinIsolation:               "I3",
			AllowUnenforcedDeniedPaths: true,
		}},
		Now: nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()

	// Wait for leader readiness.
	waitDeadline := time.Now().Add(5 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(waitDeadline) {
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "warm-agent",
		Remote:  true,
		Harness: "yoke-native",
		WorkDir: repoDir,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := spawned.Detail.Agent.ID

	// Subscribe BEFORE prewarm so we capture every typed lifecycle transition!
	evCh, unsub := orch.SubscribeAgentEvents(aid, 0)
	defer unsub()

	res, err := orch.PrewarmRemoteAgent(ctx, aid)
	if err != nil {
		t.Fatalf("PrewarmRemoteAgent: %v", err)
	}
	if res.Status != "prewarming" {
		t.Fatalf("PrewarmRemoteAgent status=%q want prewarming", res.Status)
	}

	var phases []orchestrator.AgentLifecyclePhase
	seenIdleWarm := false
	dl := time.After(15 * time.Second)
	for !seenIdleWarm {
		select {
		case ev := <-evCh:
			if ev.Type == orchestrator.StreamEventLifecycle {
				if !ev.Phase.Valid() {
					t.Fatalf("emitted invalid phase %q", ev.Phase)
				}
				phases = append(phases, ev.Phase)
				if ev.Phase == orchestrator.PhaseIdleWarm {
					seenIdleWarm = true
				}
			}
		case <-dl:
			t.Fatalf("timed out waiting for prewarm lifecycle phases; got %v", phases)
		}
	}
	wantOrder := []orchestrator.AgentLifecyclePhase{
		orchestrator.PhaseBooting,
		orchestrator.PhaseHydrating,
		orchestrator.PhaseReady,
		orchestrator.PhaseIdleWarm,
	}
	for i, wp := range wantOrder {
		if i >= len(phases) || phases[i] != wp {
			t.Fatalf("lifecycle phases=%v want prefix %v", phases, wantOrder)
		}
	}

	// Acquire a TTL keep-awake lease (30s) and advance clock past the 5m idle_timeout while renewing.
	lease, err := orch.AcquireOrRenewKeepAlive(aid, "", "tui", 30)
	if err != nil {
		t.Fatalf("AcquireOrRenewKeepAlive: %v", err)
	}
	if lease.LeaseID == "" || orch.ActiveKeepAliveCount(aid) != 1 {
		t.Fatalf("expected 1 active keepalive lease, got %+v count=%d", lease, orch.ActiveKeepAliveCount(aid))
	}

	// Advance clock 25s (past 20s RemoteIdleTimeout) AND renew the lease so it stays valid!
	advanceClock(25 * time.Second)
	renewed, err := orch.AcquireOrRenewKeepAlive(aid, lease.LeaseID, "tui", 60)
	if err != nil {
		t.Fatalf("renew keepalive: %v", err)
	}
	if renewed.LeaseID != lease.LeaseID {
		t.Fatalf("renew changed lease_id: %q vs %q", renewed.LeaseID, lease.LeaseID)
	}

	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce while lease active: %v", err)
	}
	det, err := ds.GetAgentDetail(aid)
	if err != nil {
		t.Fatalf("GetAgentDetail: %v", err)
	}
	if det.Agent.State != store.AgentStateIdleWarm {
		t.Fatalf("expected agent to remain idle_warm while keepalive lease is active, got %s", det.Agent.State)
	}
	if orch.LiveRemoteSandboxID(aid) == "" {
		t.Fatalf("expected live remote sandbox while keepalive lease is active")
	}

	// Simulate crashed client: stop heartbeating and advance clock past 60s TTL -> agent MUST sleep cleanly!
	curNow := advanceClock(61 * time.Second)
	if orch.HasActiveKeepAlive(aid, curNow) {
		t.Fatalf("expected expired keepalive lease to prune")
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce after lease expired: %v", err)
	}
	det, err = ds.GetAgentDetail(aid)
	if err != nil {
		t.Fatalf("GetAgentDetail after expiry: %v", err)
	}
	if det.Agent.State != store.AgentStateSleeping {
		t.Fatalf("expected agent to sleep cleanly after keepalive TTL expired, got %s", det.Agent.State)
	}
	if det.Environment == nil || (det.Environment.State != "sleeping" && det.Environment.State != "suspended") {
		t.Fatalf("expected remote environment sleeping or suspended after idle sleep, got %+v", det.Environment)
	}
	// Verify PhaseSleeping emitted on SSE.
	var sawSleeping bool
	dl2 := time.After(2 * time.Second)
	for !sawSleeping {
		select {
		case ev := <-evCh:
			if ev.Type == orchestrator.StreamEventLifecycle && ev.Phase == orchestrator.PhaseSleeping {
				sawSleeping = true
			}
		case <-dl2:
			t.Fatalf("did not observe PhaseSleeping lifecycle event on SSE")
		}
	}

	// Now deliver a real turn from sleeping -> verify live engine.Event text_delta + active -> snapshotting -> idle_warm!
	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid,
		Body:    "say hello",
		Mode:    "follow_up",
	}); err != nil {
		t.Fatalf("DeliverInbox: %v", err)
	}
	var sawText, sawActive, sawSnapshotting, sawPostIdle bool
	dl3 := time.After(15 * time.Second)
	for !(sawText && sawActive && sawSnapshotting && sawPostIdle) {
		select {
		case ev := <-evCh:
			switch ev.Type {
			case orchestrator.StreamEventTextDelta:
				if ev.Text != "" {
					sawText = true
				}
			case orchestrator.StreamEventLifecycle:
				if !ev.Phase.Valid() {
					t.Fatalf("invalid phase %q", ev.Phase)
				}
				switch ev.Phase {
				case orchestrator.PhaseActive:
					sawActive = true
				case orchestrator.PhaseSnapshotting:
					sawSnapshotting = true
				case orchestrator.PhaseIdleWarm:
					if sawSnapshotting {
						sawPostIdle = true
					}
				}
			}
		case <-dl3:
			t.Fatalf("timed out waiting for live turn SSE events (text=%v active=%v snap=%v idle=%v)", sawText, sawActive, sawSnapshotting, sawPostIdle)
		}
	}
}

var _ adapter.EventSink
var _ = sandboxdriver.StateRunning

func TestLiveAttach_PublishOrderMemoryCapRetireCleanupAndNoPanic(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           drv,
		AgentEventBuffer: 256,
		TickInterval:     50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	// S4: invalid AgentLifecyclePhase MUST return an error and NEVER panic.
	if _, err := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
		Type:    orchestrator.StreamEventLifecycle,
		AgentID: "agt_s4",
		Phase:   orchestrator.AgentLifecyclePhase("bogus_ad_hoc"),
	}); err == nil {
		t.Fatalf("expected error on invalid AgentLifecyclePhase, got nil")
	}

	// S1: Concurrent publishers MUST deliver strictly monotonic seq order to subscribers.
	subCh, unsub := orch.SubscribeAgentEventsWithBuffer("agt_order", 0, 256)
	defer unsub()

	const workers = 4
	const perWorker = 40
	var pubWG sync.WaitGroup
	pubWG.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer pubWG.Done()
			for i := 0; i < perWorker; i++ {
				if _, perr := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
					Type:    orchestrator.StreamEventAudit,
					AgentID: "agt_order",
					Text:    "x",
				}); perr != nil {
					t.Errorf("PublishAgentEvent: %v", perr)
				}
			}
		}()
	}
	pubWG.Wait()

	var prev int64
	for i := 0; i < workers*perWorker; i++ {
		select {
		case ev := <-subCh:
			if ev.Seq != prev+1 {
				t.Fatalf("out-of-order seq delivered: got %d after %d", ev.Seq, prev)
			}
			prev = ev.Seq
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out reading ordered events at %d", i)
		}
	}

	// S2: History caps stored event Text at 8 KiB with truncation marker, and Retire deletes hub channel.
	hugeText := strings.Repeat("A", 32*1024)
	evHuge, err := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
		Type:    orchestrator.StreamEventTextDelta,
		AgentID: "agt_cap",
		Text:    hugeText,
	})
	if err != nil {
		t.Fatalf("PublishAgentEvent(huge): %v", err)
	}
	replayCh, replayUnsub := orch.SubscribeAgentEvents("agt_cap", 0)
	replayUnsub()
	// Publish a second event and replay from seq 0+1 -> wait: replay afterSeq = evHuge.Seq - 1 = 0 doesn't replay;
	// publish one before huge so afterSeq=1 replays evHuge from ring history!
	ev1, _ := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{Type: orchestrator.StreamEventRunStart, AgentID: "agt_cap2"})
	_, _ = orch.PublishAgentEvent(orchestrator.AgentStreamEvent{Type: orchestrator.StreamEventTextDelta, AgentID: "agt_cap2", Text: hugeText})
	_, _ = orch.PublishAgentEvent(orchestrator.AgentStreamEvent{Type: orchestrator.StreamEventRunEnd, AgentID: "agt_cap2"})
	capCh, capUnsub := orch.SubscribeAgentEvents("agt_cap2", ev1.Seq)
	defer capUnsub()
	_ = evHuge
	_ = replayCh
	select {
	case replayed := <-capCh:
		if len(replayed.Text) > 8*1024 {
			t.Fatalf("history did not cap Text to 8 KiB: len=%d", len(replayed.Text))
		}
		if !strings.HasSuffix(replayed.Text, "... [truncated]") {
			t.Fatalf("capped history text missing truncation marker: tail=%q", replayed.Text[len(replayed.Text)-24:])
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for capped replay event")
	}

	// Spawn & retire an agent, verifying hub channel is deleted while subscriber still receives PhaseRetired and closes.
	idx, err := spec.NewIndexWithBlobStore(filepath.Join(tmp, "specs"), ds)
	if err != nil {
		t.Fatalf("spec.NewIndexWithBlobStore: %v", err)
	}
	orch2, err := orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           drv,
		SpecIndex:        idx,
		RuntimeIsolation: "I2",
	})
	if err != nil {
		t.Fatalf("orch2: %v", err)
	}
	_ = orch2
	// Use primary orch's store directly to spawn and retire via orch.
	fence, ok := orch.Leader().Fence()
	if !ok {
		t.Fatalf("missing leader fence")
	}
	det, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_retire_hub",
			Name:    "retire-hub",
			Origin:  store.AgentOriginManaged,
			Kind:    "worker",
			State:   store.AgentStateSleeping,
			Harness: "yoke-native",
		},
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	_, _ = orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
		Type:    orchestrator.StreamEventTextDelta,
		AgentID: det.Agent.ID,
		Text:    "hello",
	})
	if !orch.HasAgentEventChannel(det.Agent.ID) {
		t.Fatalf("expected hub channel before retire")
	}
	retCh, retUnsub := orch.SubscribeAgentEvents(det.Agent.ID, 0)
	defer retUnsub()

	if _, err := orch.RetireAgent(ctx, det.Agent.ID, store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	if orch.HasAgentEventChannel(det.Agent.ID) {
		t.Fatalf("expected hub channel deleted after RetireAgent")
	}
	// Subscriber must receive PhaseRetired and then observe channel close.
	sawRetired := false
	dl := time.After(2 * time.Second)
	for {
		select {
		case ev, open := <-retCh:
			if !open {
				if !sawRetired {
					t.Fatalf("retire subscriber closed without PhaseRetired")
				}
				return
			}
			if ev.Type == orchestrator.StreamEventLifecycle && ev.Phase == orchestrator.PhaseRetired {
				sawRetired = true
			}
		case <-dl:
			t.Fatalf("timed out waiting for retire subscriber drain+close (sawRetired=%v)", sawRetired)
		}
	}
}

func TestLiveAttach_PrewarmRefusesLaunchFailedWithZeroCreates(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx := context.Background()
	tmp := t.TempDir()
	repoDir := makeThrowawayGitRepoForLiveAttach(t, "sha256")

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	// Wrap fake driver with a shim script that counts every sandbox.create RPC!
	fakeBin := filepath.Join(tmp, "fake-driver")
	if out, err := exec.Command("go", "build", "-o", fakeBin, "../../cmd/yoke-fake-sandbox-driver").CombinedOutput(); err != nil {
		t.Fatalf("build fake driver: %v (%s)", err, string(out))
	}
	rpcLog := filepath.Join(tmp, "rpc.log")
	shimBin := filepath.Join(tmp, "driver-shim.sh")
	shimScript := "#!/bin/sh\ntee -a " + rpcLog + " | exec " + fakeBin + " \"$@\"\n"
	if err := os.WriteFile(shimBin, []byte(shimScript), 0o755); err != nil {
		t.Fatal(err)
	}

	prov, err := remote.NewProvider(remote.Config{
		Name:         "test-remote",
		DriverBin:    shimBin,
		MinIsolation: "I3",
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	defer prov.Close()

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		PrivateStoreDir: filepath.Join(tmp, "remote-objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	defer bs.Close(ctx)

	specsDir := writeErgoTestSpecsRepo(t, map[string]string{
		"remote-fake.toml": `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-fake"
[execution]
harnesses = ["yoke-native"]
default_model = "local/fake"
min_isolation = "I3"
[payload]
instructions = "Test remote worker"
permission_mode = "dontAsk"
`,
	})
	idx, err := spec.NewIndexWithBlobStore(specsDir, ds)
	if err != nil {
		t.Fatalf("spec.NewIndexWithBlobStore: %v", err)
	}

	fm, err := fakemodel.Start("127.0.0.1:0", "fake", "ok")
	if err != nil {
		t.Fatalf("fakemodel.Start: %v", err)
	}
	defer fm.Close()
	baseCfg := config.Default()
	baseCfg.DataDir = tmp
	baseCfg.Model = "local/fake"
	baseCfg.LocalBase = fm.URL()
	baseCfg.Normalize()

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    provider.NewRouter(baseCfg),
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	defer natAdp.Close()

	drv := orchestrator.NewLocalPlacementDriver(ds, repoDir, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           idx,
		DefaultRemoteDriver: "test-remote",
		DefaultRemoteSpec:   "remote-fake",
		TickInterval:        50 * time.Millisecond,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{{
			Name:                       "test-remote",
			Provider:                   prov,
			MinIsolation:               "I3",
			AllowUnenforcedDeniedPaths: true,
		}},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "blocked-agent",
		Remote:  true,
		Harness: "yoke-native",
		WorkDir: repoDir,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := spawned.Detail.Agent.ID
	fence, _ := orch.Leader().Fence()
	now := time.Now().UTC()
	if err := ds.UpdateEnvironmentBindingFenced(fence, spawned.Detail.Environment.ID, "", "", "error", "permanent repo format error", now); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}
	if err := ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID:            aid,
		State:              store.AgentStateSleeping,
		Blocked:            true,
		BlockedKind:        "launch_failed",
		BlockedPayloadJSON: `{"kind":"launch_failed","error":"permanent repo format error"}`,
		BlockedAt:          now,
	}, now); err != nil {
		t.Fatalf("CommitTurnOutcome(launch_failed): %v", err)
	}

	// Repeated POST /prewarm MUST fail closed with ErrConflict (HTTP 409), include last_error, and perform 0 sandbox.create calls!
	for i := 0; i < 3; i++ {
		_, err := orch.PrewarmRemoteAgent(ctx, aid)
		if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("attempt %d: expected store.ErrConflict, got %v", i, err)
		}
		if !strings.Contains(err.Error(), "permanent repo format error") {
			t.Fatalf("attempt %d: error %q missing last_error detail", i, err.Error())
		}
	}
	if raw, rerr := os.ReadFile(rpcLog); rerr == nil && strings.Contains(string(raw), "sandbox.create") {
		t.Fatalf("expected 0 sandbox.create calls on launch_failed prewarm, got:\n%s", string(raw))
	}
}

func TestLiveAttach_PrewarmVsTurnRaceLoop(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx := context.Background()
	tmp := t.TempDir()
	repoDir := makeThrowawayGitRepoForLiveAttach(t, "sha256")

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	fakeBin := filepath.Join(tmp, "fake-driver")
	if out, err := exec.Command("go", "build", "-o", fakeBin, "../../cmd/yoke-fake-sandbox-driver").CombinedOutput(); err != nil {
		t.Fatalf("build fake driver: %v (%s)", err, string(out))
	}
	prov, err := remote.NewProvider(remote.Config{
		Name:         "test-remote",
		DriverBin:    fakeBin,
		MinIsolation: "I3",
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	defer prov.Close()

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		PrivateStoreDir: filepath.Join(tmp, "remote-objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs.SetPersistSnapshots(true)
	defer bs.Close(ctx)

	specsDir := writeErgoTestSpecsRepo(t, map[string]string{
		"remote-fake.toml": `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-fake"
[execution]
harnesses = ["yoke-native"]
default_model = "local/fake"
min_isolation = "I3"
[payload]
instructions = "Test remote worker"
permission_mode = "dontAsk"
`,
	})
	idx, err := spec.NewIndexWithBlobStore(specsDir, ds)
	if err != nil {
		t.Fatalf("spec.NewIndexWithBlobStore: %v", err)
	}

	fm, err := fakemodel.Start("127.0.0.1:0", "fake", "race-ok")
	if err != nil {
		t.Fatalf("fakemodel.Start: %v", err)
	}
	defer fm.Close()
	baseCfg := config.Default()
	baseCfg.DataDir = tmp
	baseCfg.Model = "local/fake"
	baseCfg.LocalBase = fm.URL()
	baseCfg.Normalize()

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    provider.NewRouter(baseCfg),
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	defer natAdp.Close()

	drv := orchestrator.NewLocalPlacementDriver(ds, repoDir, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           idx,
		DefaultRemoteDriver: "test-remote",
		DefaultRemoteSpec:   "remote-fake",
		TickInterval:        10 * time.Millisecond,
		MemoryRootDir:       filepath.Join(tmp, "memory"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{{
			Name:                       "test-remote",
			Provider:                   prov,
			MinIsolation:               "I3",
			AllowUnenforcedDeniedPaths: true,
		}},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	// Race PrewarmRemoteAgent against concurrent DeliverInbox/executeTurn in a loop.
	// Assert that while a turn is active, PrewarmRemoteAgent NEVER overwrites active -> idle_warm!
	for iter := 0; iter < 5; iter++ {
		spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			Remote:  true,
			Harness: "yoke-native",
			WorkDir: repoDir,
		})
		if err != nil {
			t.Fatalf("iter %d SpawnManagedAgent: %v", iter, err)
		}
		aid := spawned.Detail.Agent.ID

		evCh, unsub := orch.SubscribeAgentEvents(aid, 0)
		var clobbered atomic.Bool
		var turnDone atomic.Bool
		doneObs := make(chan struct{})
		go func() {
			defer close(doneObs)
			inTurn := false
			sawSnap := false
			for ev := range evCh {
				if ev.Type == orchestrator.StreamEventLifecycle {
					switch ev.Phase {
					case orchestrator.PhaseActive:
						inTurn = true
						sawSnap = false
					case orchestrator.PhaseSnapshotting:
						sawSnap = true
					case orchestrator.PhaseIdleWarm:
						if inTurn && !sawSnap {
							// Prewarm clobbered active -> idle_warm mid-turn!
							clobbered.Store(true)
						}
						if sawSnap {
							inTurn = false
							turnDone.Store(true)
							return
						}
					}
				}
			}
		}()

		// Fire PrewarmRemoteAgent and DeliverInbox simultaneously!
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = orch.PrewarmRemoteAgent(ctx, aid)
		}()
		go func() {
			defer wg.Done()
			_, _ = orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{
				AgentID: aid,
				Mode:    "follow_up",
				Urgency: "immediate",
				Body:    "race turn",
			})
		}()
		wg.Wait()

		select {
		case <-doneObs:
		case <-time.After(15 * time.Second):
			unsub()
			t.Fatalf("iter %d timed out waiting for turn completion", iter)
		}
		unsub()
		if clobbered.Load() {
			t.Fatalf("iter %d: PrewarmRemoteAgent clobbered active state to idle_warm mid-turn!", iter)
		}
		if _, err := orch.RetireAgent(ctx, aid, store.RetireCascade); err != nil {
			t.Fatalf("iter %d RetireAgent: %v", iter, err)
		}
	}
}
