package orchestrator

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

// TestAsyncSnapshotStaleQueuedAfterFullCoverage verifies that when a second
// scheduleAsyncSnapshot sets queued=true before the worker captures targetSeq,
// and the single snapshot covers that newer mutationSeq and releases its lease,
// the worker does NOT loop into a second, lease-less snapshot on the stale queued flag.
func TestAsyncSnapshotStaleQueuedAfterFullCoverage(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tmp := t.TempDir()
	repo := initReviewGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	fdrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	conn := connectReviewProvider(t, fdrv)
	t.Cleanup(func() { _ = conn.prov.Close(); conn.closeTransportOnly() })

	var orchP atomic.Pointer[Orchestrator]
	var mu sync.Mutex
	var calls []bool
	var armed atomic.Bool
	failSecond := true
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.DisableOrphanScan = true
		cfg.RemoteSnapshotHook = func(_ context.Context, agentID, _ string) error {
			if armed.Load() {
				o := orchP.Load()
				mu.Lock()
				calls = append(calls, o.HasActiveKeepAlive(agentID, o.now()))
				n := len(calls)
				mu.Unlock()
				if n == 2 && failSecond {
					return errors.New("transient")
				}
			}
			return nil
		}
	})
	orchP.Store(orch)
	t.Cleanup(func() { ocancel(); orch.Stop() })

	sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{Name: "stale-queued-success", SpecRef: "worker", Harness: "yoke-native", WorkDir: repo, Remote: true, DriverName: "fake-remote"})
	if err != nil {
		t.Fatal(err)
	}
	agID := sp.Detail.Agent.ID
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatal(err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatal(err)
	}
	sbID := orch.LiveRemoteSandboxID(agID)
	c := orch.getOrCreateSnapshotCoord(agID)

	// Pretend schedule#1 has set inFlight=true and is about to spawn the worker.
	c.mu.Lock()
	c.inFlight = true
	c.mu.Unlock()
	armed.Store(true)
	s1 := orch.scheduleAsyncSnapshot(agID, sbID, sbID, "s1") // queues (inFlight)
	s2 := orch.scheduleAsyncSnapshot(agID, sbID, sbID, "s2") // queues
	_ = s1
	done := make(chan struct{})
	go func() { orch.runAsyncSnapshotWorker(c, sbID, sbID, "w"); close(done) }()
	<-done
	if err := orch.waitForSnapshotCoverage(ctx, agID, s2); err != nil {
		t.Fatal(err)
	}
	// Let any spurious follow-up finish.
	time.Sleep(200 * time.Millisecond)
	st := orch.RemoteSnapshotState(agID)
	env, _, _ := orch.agentRemoteEnv(agID)
	t.Logf("after: state=%+v envState=%s pending=%v HasPending=%v", st, env.State, env.SnapshotPending, orch.HasPendingRemoteSnapshot(agID))
	if env.State == "degraded" || !st.DegradedSince.IsZero() {
		t.Errorf("agent stranded in degraded state after full coverage: envState=%q coord=%+v", env.State, st)
	}
	if env.SnapshotPending || orch.HasPendingRemoteSnapshot(agID) {
		t.Errorf("expected no pending snapshot after full coverage: envPending=%v HasPending=%v", env.SnapshotPending, orch.HasPendingRemoteSnapshot(agID))
	}
	mu.Lock()
	defer mu.Unlock()
	t.Logf("snapshot calls (leaseActive per call): %v", calls)
	for i, held := range calls {
		if !held {
			t.Errorf("snapshot call %d ran with NO keep-awake lease held", i)
		}
	}
	if len(calls) > 1 {
		t.Errorf("redundant snapshot: %d calls for fully covered seq %d", len(calls), s2)
	}
}

type hookEventSink struct {
	onEvent func(adapter.Event)
}

func (s *hookEventSink) EmitEvent(ev adapter.Event) {
	if s.onEvent != nil {
		s.onEvent(ev)
	}
}

func (s *hookEventSink) EmitUsage(adapter.UsageRecord) {}

// TestAsyncSnapshotErrorPathStaleQueuedDoesNotContinueWithoutLease verifies that
// on the error lease-release path (sandbox_untracked), a stale queued=true set
// before the worker released its lease does NOT launch a second loop iteration
// without a keep-awake lease or double-increment retryCount.
func TestAsyncSnapshotErrorPathStaleQueuedDoesNotContinueWithoutLease(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	repo := initReviewGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	fdrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	conn := connectReviewProvider(t, fdrv)
	t.Cleanup(func() { _ = conn.prov.Close(); conn.closeTransportOnly() })

	var orchP atomic.Pointer[Orchestrator]
	var savedLive *liveRemoteSandbox
	var savedMu sync.Mutex
	var armed atomic.Bool
	var leaseReleaseEvents atomic.Int32
	var callsMu sync.Mutex
	var calls []bool

	sink := &hookEventSink{
		onEvent: func(ev adapter.Event) {
			if ev.Type != "remote.snapshot_lease_released" {
				return
			}
			leaseReleaseEvents.Add(1)
			// Restore live sandbox right as the lease-release event fires so any
			// spurious continuation after lease release would attempt a lease-less snapshot.
			o := orchP.Load()
			savedMu.Lock()
			live := savedLive
			savedMu.Unlock()
			if o != nil && live != nil {
				o.mu.Lock()
				o.remoteSandboxes[ev.AgentID] = live
				o.mu.Unlock()
			}
		},
	}

	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.DisableOrphanScan = true
		cfg.EventSink = sink
		cfg.RemoteSnapshotHook = func(_ context.Context, agentID, _ string) error {
			if armed.Load() {
				o := orchP.Load()
				callsMu.Lock()
				calls = append(calls, o.HasActiveKeepAlive(agentID, o.now()))
				callsMu.Unlock()
			}
			return nil
		}
	})
	orchP.Store(orch)
	t.Cleanup(func() { ocancel(); orch.Stop() })

	sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{Name: "stale-queued-error", SpecRef: "worker", Harness: "yoke-native", WorkDir: repo, Remote: true, DriverName: "fake-remote"})
	if err != nil {
		t.Fatal(err)
	}
	agID := sp.Detail.Agent.ID
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatal(err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatal(err)
	}
	sbID := orch.LiveRemoteSandboxID(agID)
	c := orch.getOrCreateSnapshotCoord(agID)

	// Untrack the sandbox so the worker takes the sandbox_untracked lease-release path.
	orch.mu.Lock()
	live := orch.remoteSandboxes[agID]
	delete(orch.remoteSandboxes, agID)
	orch.mu.Unlock()
	savedMu.Lock()
	savedLive = live
	savedMu.Unlock()

	// Pretend schedule#1 set inFlight=true and schedule#2 coalesced queued=true before
	// the worker started.
	c.mu.Lock()
	c.inFlight = true
	c.mu.Unlock()
	armed.Store(true)
	seq := orch.scheduleAsyncSnapshot(agID, sbID, sbID, "queued-before-untracked")

	done := make(chan struct{})
	go func() { orch.runAsyncSnapshotWorker(c, sbID, sbID, "untracked-worker"); close(done) }()
	<-done

	if werr := orch.waitForSnapshotCoverage(ctx, agID, seq); !errors.Is(werr, ErrSnapshotDegraded) {
		t.Fatalf("expected ErrSnapshotDegraded after untracked lease release, got %v", werr)
	}
	st := orch.RemoteSnapshotState(agID)
	if st.HasLease || st.InFlight || st.Queued {
		t.Fatalf("expected HasLease=false InFlight=false Queued=false after error release, got %+v", st)
	}
	if orch.HasActiveKeepAlive(agID, orch.now()) {
		t.Fatalf("expected no active keep-awake lease after error release")
	}
	if st.RetryCount != 1 {
		t.Fatalf("expected RetryCount=1 (no spurious error-path continuation), got %d", st.RetryCount)
	}
	if got := leaseReleaseEvents.Load(); got != 1 {
		t.Fatalf("expected 1 remote.snapshot_lease_released event, got %d", got)
	}
	callsMu.Lock()
	defer callsMu.Unlock()
	if len(calls) != 0 {
		t.Fatalf("expected 0 lease-less follow-up snapshots after error lease release, got calls=%v", calls)
	}
}
