package orchestrator

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type recordingEventSink struct {
	mu     sync.Mutex
	events []adapter.Event
}

func (s *recordingEventSink) EmitEvent(ev adapter.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *recordingEventSink) EmitUsage(adapter.UsageRecord) {}

func (s *recordingEventSink) byType(typ string) []adapter.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []adapter.Event
	for _, ev := range s.events {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

type refRecordingDriver struct {
	*fakedriver.Driver
	mu           sync.Mutex
	destroyReqs  []sandboxdriver.DestroySandboxReq
	statusStates map[string]string
}

func (d *refRecordingDriver) SandboxStatus(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
	d.mu.Lock()
	st, override := d.statusStates[req.SandboxID]
	d.mu.Unlock()
	if override {
		return sandboxdriver.StatusSandboxResp{
			SandboxID:  req.SandboxID,
			State:      st,
			ObservedAt: time.Now().UTC(),
		}, nil
	}
	return d.Driver.SandboxStatus(ctx, req)
}

func (d *refRecordingDriver) DestroySandbox(ctx context.Context, req sandboxdriver.DestroySandboxReq) (sandboxdriver.DestroySandboxResp, error) {
	d.mu.Lock()
	d.destroyReqs = append(d.destroyReqs, req)
	d.mu.Unlock()
	return d.Driver.DestroySandbox(ctx, req)
}

// TestOrphanScan_ReapsOldOwnRunAndProtectsReferencedYoungForeignAndPending pins all W3
// leftover-sandbox cleanup rules AND verifies persistence of known run IDs across restart,
// read-only inspection, and C6 sandbox.reaped_orphan event emission.
func TestOrphanScan_ReapsOldOwnRunAndProtectsReferencedYoungForeignAndPending(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	baseNow := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	tmp := t.TempDir()
	repo := initReviewGitRepo(t)
	dbPath := filepath.Join(tmp, "daemon.db")

	ds, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	// Pre-record an older generated run ID from a prior daemon run to prove cross-restart persistence.
	if err := ds.RecordDriverRun("fake-remote", "run-prev-daemon", sandboxdriver.DriverRunIDOriginGenerated, baseNow.Add(-2*time.Hour)); err != nil {
		t.Fatalf("RecordDriverRun: %v", err)
	}

	drvCfg := fakedriver.DefaultConfig()
	drvCfg.RunID = "run-current-daemon"
	drvCfg.RunIDOrigin = sandboxdriver.DriverRunIDOriginGenerated
	drvCfg.Now = func() time.Time { return baseNow }
	fdrv, err := fakedriver.New(drvCfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	conn := connectReviewProvider(t, fdrv)
	t.Cleanup(func() {
		_ = conn.prov.Close()
		conn.closeTransportOnly()
	})

	sink := &recordingEventSink{}
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.Now = func() time.Time { return baseNow }
		cfg.OrphanGracePeriod = 15 * time.Minute
		cfg.DisableOrphanScan = true
		cfg.EventSink = sink
	})
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	fence, ok := orch.leader.Fence()
	if !ok {
		t.Fatalf("expected leader fence")
	}

	// Create referenced environments in every protected state:
	// (a) running, (b) retired (still holding ref), (c) reap_pending, (d) snapshot_pending + degraded.
	seedReferenced := func(name, sbID, ref, envState string, snapPending, retire bool) {
		t.Helper()
		sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
			Name:       name,
			SpecRef:    "worker",
			Harness:    "yoke-native",
			WorkDir:    repo,
			Remote:     true,
			DriverName: "fake-remote",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent(%s): %v", name, err)
		}
		if err := ds.UpdateEnvironmentBindingFenced(fence, sp.Detail.Environment.ID, sbID, ref, envState, "", baseNow); err != nil {
			t.Fatalf("UpdateEnvironmentBindingFenced(%s): %v", name, err)
		}
		if snapPending {
			if err := ds.SetEnvironmentSnapshotPendingFenced(fence, sp.Detail.Environment.ID, true, baseNow); err != nil {
				t.Fatalf("SetEnvironmentSnapshotPendingFenced(%s): %v", name, err)
			}
		}
		if retire {
			if _, err := ds.RetireAgent(sp.Detail.Agent.ID, store.RetireCascade, baseNow); err != nil {
				t.Fatalf("RetireAgent(%s): %v", name, err)
			}
		}
		fdrv.SeedSandboxForTest(sbID, ref, sandboxdriver.StateRunning, baseNow.Add(-2*time.Hour), map[string]string{
			"yoke-driver":     "true",
			"yoke-driver-run": "run-current-daemon",
			"yoke-sandbox-id": sbID,
		})
	}

	seedReferenced("env-running", "sb-ref-run", "ref-run", "running", false, false)
	seedReferenced("env-retired", "sb-ref-ret", "ref-ret", "retired", false, true)
	seedReferenced("env-reap", "sb-ref-reap", "ref-reap", "reap_pending", false, false)
	seedReferenced("env-pending", "sb-ref-pend", "ref-pend", "degraded", true, false)

	// Unreferenced sandboxes:
	// 1. Old own-run (current run ID) -> MUST BE REAPED!
	fdrv.SeedSandboxForTest("sb-orphan-old-cur", "ref-orphan-old-cur", sandboxdriver.StateRunning, baseNow.Add(-30*time.Minute), map[string]string{
		"yoke-driver":     "true",
		"yoke-driver-run": "run-current-daemon",
		"yoke-sandbox-id": "sb-orphan-old-cur",
	})
	// 2. Old own-run (persisted previous run ID across restart) -> MUST BE REAPED!
	fdrv.SeedSandboxForTest("sb-orphan-old-prev", "ref-orphan-old-prev", sandboxdriver.StateStopped, baseNow.Add(-45*time.Minute), map[string]string{
		"yoke-driver":     "true",
		"yoke-driver-run": "run-prev-daemon",
		"yoke-sandbox-id": "sb-orphan-old-prev",
	})
	// 3. Young own-run (<15m grace period) -> MUST NOT BE REAPED (reported only)!
	fdrv.SeedSandboxForTest("sb-orphan-young", "ref-orphan-young", sandboxdriver.StateRunning, baseNow.Add(-5*time.Minute), map[string]string{
		"yoke-driver":     "true",
		"yoke-driver-run": "run-current-daemon",
		"yoke-sandbox-id": "sb-orphan-young",
	})
	// 4. Old foreign daemon run ID -> MUST NOT BE REAPED (reported only)!
	fdrv.SeedSandboxForTest("sb-orphan-foreign", "ref-orphan-foreign", sandboxdriver.StateRunning, baseNow.Add(-3*time.Hour), map[string]string{
		"yoke-driver":     "true",
		"yoke-driver-run": "run-another-daemon",
		"yoke-sandbox-id": "sb-orphan-foreign",
	})

	// First verify read-only InspectOrphanSandboxes NEVER destroys anything.
	insp, err := orch.InspectOrphanSandboxes(ctx)
	if err != nil {
		t.Fatalf("InspectOrphanSandboxes: %v", err)
	}
	if len(insp.Reaped) != 0 {
		t.Fatalf("InspectOrphanSandboxes must never reap, got %d reaped", len(insp.Reaped))
	}
	if len(insp.Orphans) != 4 {
		t.Fatalf("InspectOrphanSandboxes found %d orphans, want 4: %+v", len(insp.Orphans), insp.Orphans)
	}

	// Now run the leader-only fenced orphan scan!
	rep, err := orch.ScanOrphanSandboxesOnce(ctx)
	if err != nil {
		t.Fatalf("ScanOrphanSandboxesOnce: %v", err)
	}
	if len(rep.Reaped) != 2 {
		t.Fatalf("expected 2 reaped orphans (cur + prev own runs), got %d: %+v", len(rep.Reaped), rep.Reaped)
	}
	reapedIDs := map[string]bool{}
	for _, r := range rep.Reaped {
		reapedIDs[r.SandboxID] = true
	}
	if !reapedIDs["sb-orphan-old-cur"] || !reapedIDs["sb-orphan-old-prev"] {
		t.Fatalf("unexpected reaped set: %+v", rep.Reaped)
	}

	// Verify C6 sandbox.reaped_orphan events were emitted for both reaped orphans.
	evts := sink.byType("sandbox.reaped_orphan")
	if len(evts) != 2 {
		t.Fatalf("expected 2 sandbox.reaped_orphan C6 events, got %d: %+v", len(evts), evts)
	}

	// Verify young + foreign remain reported and NOT destroyed.
	if len(rep.Orphans) != 2 {
		t.Fatalf("expected 2 remaining reported orphans (young + foreign), got %d: %+v", len(rep.Orphans), rep.Orphans)
	}
	reportedReason := map[string]string{}
	for _, o := range rep.Orphans {
		reportedReason[o.SandboxID] = o.Reason
	}
	if !strings.Contains(reportedReason["sb-orphan-young"], "within_grace_period") {
		t.Fatalf("young orphan reason = %q, want within_grace_period", reportedReason["sb-orphan-young"])
	}
	if !strings.Contains(reportedReason["sb-orphan-foreign"], "unknown_run_id") {
		t.Fatalf("foreign orphan reason = %q, want unknown_run_id", reportedReason["sb-orphan-foreign"])
	}

	// Verify on the driver itself that ALL 4 referenced sandboxes + young + foreign SURVIVED!
	listed, err := fdrv.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	alive := map[string]bool{}
	for _, sb := range listed.Sandboxes {
		alive[sb.SandboxID] = true
	}
	for _, mustSurvive := range []string{
		"sb-ref-run", "sb-ref-ret", "sb-ref-reap", "sb-ref-pend",
		"sb-orphan-young", "sb-orphan-foreign",
	} {
		if !alive[mustSurvive] {
			t.Fatalf("sandbox %q was wrongly destroyed (alive=%+v)", mustSurvive, alive)
		}
	}
	for _, mustBeGone := range []string{"sb-orphan-old-cur", "sb-orphan-old-prev"} {
		if alive[mustBeGone] {
			t.Fatalf("eligible orphan %q survived scan", mustBeGone)
		}
	}
}

// TestOrphanScan_MutantsCatchDroppedRunIDAndGraceChecks proves that both required
// safety guards (run-ID ownership check AND 15m grace period check) are load-bearing:
// dropping either guard causes the invariant check to FAIL.
func TestOrphanScan_MutantsCatchDroppedRunIDAndGraceChecks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	baseNow := time.Date(2026, 12, 13, 16, 0, 0, 0, time.UTC)

	runScenario := func(t *testing.T, skipRunID, skipGrace bool) (foreignReaped, youngReaped bool) {
		t.Helper()
		tmp := t.TempDir()
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		defer ds.Close()

		drvCfg := fakedriver.DefaultConfig()
		drvCfg.RunID = "run-own-1"
		drvCfg.RunIDOrigin = sandboxdriver.DriverRunIDOriginGenerated
		drvCfg.Now = func() time.Time { return baseNow }
		fdrv, err := fakedriver.New(drvCfg)
		if err != nil {
			t.Fatalf("fakedriver.New: %v", err)
		}
		conn := connectReviewProvider(t, fdrv)
		defer func() {
			_ = conn.prov.Close()
			conn.closeTransportOnly()
		}()

		orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
			cfg.Now = func() time.Time { return baseNow }
			cfg.OrphanGracePeriod = 15 * time.Minute
			cfg.DisableOrphanScan = true
		})
		defer func() {
			ocancel()
			orch.Stop()
		}()

		orch.testMutantSkipOrphanRunIDCheck = skipRunID
		orch.testMutantSkipOrphanGraceCheck = skipGrace

		fdrv.SeedSandboxForTest("sb-foreign", "ref-foreign", sandboxdriver.StateRunning, baseNow.Add(-time.Hour), map[string]string{
			"yoke-driver":     "true",
			"yoke-driver-run": "run-other-daemon",
			"yoke-sandbox-id": "sb-foreign",
		})
		fdrv.SeedSandboxForTest("sb-young", "ref-young", sandboxdriver.StateRunning, baseNow.Add(-2*time.Minute), map[string]string{
			"yoke-driver":     "true",
			"yoke-driver-run": "run-own-1",
			"yoke-sandbox-id": "sb-young",
		})

		rep, err := orch.ScanOrphanSandboxesOnce(ctx)
		if err != nil {
			t.Fatalf("ScanOrphanSandboxesOnce: %v", err)
		}
		for _, r := range rep.Reaped {
			if r.SandboxID == "sb-foreign" {
				foreignReaped = true
			}
			if r.SandboxID == "sb-young" {
				youngReaped = true
			}
		}
		return foreignReaped, youngReaped
	}

	// Baseline: BOTH protected.
	fReap, yReap := runScenario(t, false, false)
	if fReap || yReap {
		t.Fatalf("baseline must not reap foreign (%v) or young (%v)", fReap, yReap)
	}
	// Mutant (a): drop run-ID check -> foreign MUST be reaped (proving test catches the mutant).
	fReapM1, _ := runScenario(t, true, false)
	if !fReapM1 {
		t.Fatalf("mutant(a) dropping run-ID check failed to violate foreign-run protection")
	}
	// Mutant (b): drop grace period check -> young MUST be reaped (proving test catches the mutant).
	_, yReapM2 := runScenario(t, false, true)
	if !yReapM2 {
		t.Fatalf("mutant(b) dropping grace period check failed to violate grace-period protection")
	}
}

// TestReconcileTerminalStateSandboxPassesRemoteRefToFreshDriver verifies the #52 destroy fix
// end-to-end in the orchestrator: after restart, reconciling a terminal-state (stopped/crashed)
// sandbox passes its persisted RemoteRef to DestroySandbox so a fresh driver deletes it cleanly.
func TestReconcileTerminalStateSandboxPassesRemoteRefToFreshDriver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	repo := initReviewGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	fdrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	recDrv := &refRecordingDriver{
		Driver:       fdrv,
		statusStates: map[string]string{"sb-terminal-1": sandboxdriver.StateStopped},
	}
	fdrv.SeedSandboxForTest("sb-terminal-1", "remote://cp-ref-terminal-1", sandboxdriver.StateStopped, time.Now().UTC().Add(-time.Hour), map[string]string{
		"yoke-driver":     "true",
		"yoke-driver-run": fdrv.RunID(),
		"yoke-sandbox-id": "sb-terminal-1",
	})

	conn := connectReviewProvider(t, recDrv)
	t.Cleanup(func() {
		_ = conn.prov.Close()
		conn.closeTransportOnly()
	})

	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.DisableOrphanScan = true
	})
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "term-agent",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	fence, _ := orch.leader.Fence()
	if err := ds.UpdateEnvironmentBindingFenced(fence, sp.Detail.Environment.ID, "sb-terminal-1", "remote://cp-ref-terminal-1", "running", "", time.Now().UTC()); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}

	if _, err := orch.ReconcileRemoteAgentsOnStartup(ctx); err != nil {
		t.Fatalf("ReconcileRemoteAgentsOnStartup: %v", err)
	}

	recDrv.mu.Lock()
	reqs := append([]sandboxdriver.DestroySandboxReq(nil), recDrv.destroyReqs...)
	recDrv.mu.Unlock()
	found := false
	for _, r := range reqs {
		if r.SandboxID == "sb-terminal-1" && r.RemoteRef == "remote://cp-ref-terminal-1" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected DestroySandbox with RemoteRef=remote://cp-ref-terminal-1, got %+v", reqs)
	}
}

// TestW3FollowUp1_S3UntrackedReleasesLeaseWithReasonAndEvent verifies that when
// liveID == "" (either immediately in runAsyncSnapshotWorker OR when the degraded retry
// timer fires), the coordinator releases its async-snapshot keep-awake lease and records
// an explicit reason + C6 remote.snapshot_lease_released event instead of holding the
// lease until terminate, while preserving snapshot_pending=1 and coveredSeq < mutationSeq.
func TestW3FollowUp1_S3UntrackedReleasesLeaseWithReasonAndEvent(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	repo := initReviewGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	drv := newReviewControllableDriver(t)
	conn := connectReviewProvider(t, drv)
	t.Cleanup(func() {
		_ = conn.prov.Close()
		conn.closeTransportOnly()
	})
	sink := &recordingEventSink{}
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.AsyncSnapshotRetryBase = 40 * time.Millisecond
		cfg.AsyncSnapshotRetryMax = 100 * time.Millisecond
		cfg.DisableOrphanScan = true
		cfg.EventSink = sink
	})
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "s3-lease",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := sp.Detail.Agent.ID

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}
	origSbID := orch.LiveRemoteSandboxID(agID)

	// Subcase A: liveID == "" right when runAsyncSnapshotWorker executes.
	orch.mu.Lock()
	savedLive := orch.remoteSandboxes[agID]
	delete(orch.remoteSandboxes, agID)
	orch.mu.Unlock()

	seq := orch.scheduleAsyncSnapshot(agID, origSbID, origSbID, "untracked mutation")
	if werr := orch.waitForSnapshotCoverage(ctx, agID, seq); !errors.Is(werr, ErrSnapshotDegraded) {
		t.Fatalf("expected ErrSnapshotDegraded, got %v", werr)
	}
	st := orch.RemoteSnapshotState(agID)
	if st.HasLease {
		t.Fatalf("Subcase A: expected async-snapshot lease to be released on liveID==\"\", got HasLease=true")
	}
	if orch.HasActiveKeepAlive(agID, orch.now()) {
		t.Fatalf("Subcase A: expected no active keep-awake lease held on liveID==\"\"")
	}
	if !orch.HasPendingRemoteSnapshot(agID) {
		t.Fatalf("Subcase A: HasPendingRemoteSnapshot must remain true so sleepIdleAgent never destroys unsnapshotted work")
	}
	if evts := sink.byType("remote.snapshot_lease_released"); len(evts) == 0 {
		t.Fatalf("Subcase A: expected remote.snapshot_lease_released C6 event")
	}

	// Subcase B: snapshot fails transiently while live -> retry timer armed with lease held ->
	// sandbox becomes untracked BEFORE retry fires -> retry releases lease + emits event!
	orch.mu.Lock()
	orch.remoteSandboxes[agID] = savedLive
	orch.mu.Unlock()
	drv.failSnapshots.Store(true)

	seq2 := orch.scheduleAsyncSnapshot(agID, origSbID, origSbID, "transient fail then untracked")
	if werr := orch.waitForSnapshotCoverage(ctx, agID, seq2); !errors.Is(werr, ErrSnapshotDegraded) {
		t.Fatalf("Subcase B: expected ErrSnapshotDegraded, got %v", werr)
	}
	// Now untrack sandbox before the 40ms retry timer fires.
	orch.mu.Lock()
	delete(orch.remoteSandboxes, agID)
	orch.mu.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !orch.RemoteSnapshotState(agID).HasLease &&
			!orch.HasActiveKeepAlive(agID, orch.now()) &&
			len(sink.byType("remote.snapshot_lease_released")) >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if orch.RemoteSnapshotState(agID).HasLease || orch.HasActiveKeepAlive(agID, orch.now()) {
		t.Fatalf("Subcase B: retry timer leaked async-snapshot lease after liveID became empty")
	}
	if evts := sink.byType("remote.snapshot_lease_released"); len(evts) < 2 {
		t.Fatalf("Subcase B: expected >=2 remote.snapshot_lease_released events, got %d", len(evts))
	}
}

// TestAsyncSnapshotSuccessReleasesLeaseAndClearsPendingBeforeWaitReturns pins the
// success-path ordering invariant of runAsyncSnapshotWorker: when waitForSnapshotCoverage
// returns nil, BOTH durable snapshot_pending=0 AND async-snapshot keep-awake lease release
// MUST already be complete (never woken early before releaseAsyncLease finishes).
func TestAsyncSnapshotSuccessReleasesLeaseAndClearsPendingBeforeWaitReturns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	tmp := t.TempDir()
	repo := initReviewGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	fdrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	conn := connectReviewProvider(t, fdrv)
	t.Cleanup(func() {
		_ = conn.prov.Close()
		conn.closeTransportOnly()
	})
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.DisableOrphanScan = true
	})
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "async-success-order",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := sp.Detail.Agent.ID

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}
	sbID := orch.LiveRemoteSandboxID(agID)

	for i := 0; i < 15; i++ {
		seq := orch.scheduleAsyncSnapshot(agID, sbID, sbID, "success ordering check")
		if err := orch.waitForSnapshotCoverage(ctx, agID, seq); err != nil {
			t.Fatalf("iter %d: waitForSnapshotCoverage: %v", i, err)
		}
		if st := orch.RemoteSnapshotState(agID); st.HasLease || st.InFlight {
			t.Fatalf("iter %d: expected HasLease=false InFlight=false right after waitForSnapshotCoverage, got %+v", i, st)
		}
		if orch.HasActiveKeepAlive(agID, orch.now()) {
			t.Fatalf("iter %d: active keep-awake lease still held right after waitForSnapshotCoverage returned", i)
		}
		if orch.HasPendingRemoteSnapshot(agID) {
			t.Fatalf("iter %d: HasPendingRemoteSnapshot still true right after waitForSnapshotCoverage returned", i)
		}
		env, isRemote, eerr := orch.agentRemoteEnv(agID)
		if eerr != nil || !isRemote {
			t.Fatalf("iter %d: agentRemoteEnv: isRemote=%v err=%v", i, isRemote, eerr)
		}
		if env.SnapshotPending {
			t.Fatalf("iter %d: durable snapshot_pending still 1 right after waitForSnapshotCoverage returned", i)
		}
	}
}

// TestW3FollowUp4_ParallelBoundedRetireCoordinatorDrain verifies that retiring a parent
// with multiple child remote agents whose snapshot coordinators are concurrently in-flight
// drains all coordinators in parallel (bounded by errgroup) rather than sequentially.
func TestW3FollowUp4_ParallelBoundedRetireCoordinatorDrain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	repo := initReviewGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	fdrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	conn := connectReviewProvider(t, fdrv)
	t.Cleanup(func() {
		_ = conn.prov.Close()
		conn.closeTransportOnly()
	})
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.DisableOrphanScan = true
	})
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	parent, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:      "retire-parent",
		SpecRef:   "owner",
		Harness:   "yoke-native",
		WorkDir:   repo,
		BudgetUSD: 50,
	})
	if err != nil {
		t.Fatalf("spawn parent: %v", err)
	}

	const numChildren = 4
	const perCoordHold = 250 * time.Millisecond
	childIDs := make([]string, 0, numChildren)
	for i := 0; i < numChildren; i++ {
		ch, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
			Name:       "retire-child",
			SpecRef:    "worker",
			Harness:    "yoke-native",
			WorkDir:    repo,
			ParentID:   parent.Detail.Agent.ID,
			Remote:     true,
			DriverName: "fake-remote",
		})
		if err != nil {
			t.Fatalf("spawn child %d: %v", i, err)
		}
		cid := ch.Detail.Agent.ID
		childIDs = append(childIDs, cid)
		// Install an in-flight coordinator that exits perCoordHold after being closed.
		c := orch.getOrCreateSnapshotCoord(cid)
		c.mu.Lock()
		c.inFlight = true
		c.mutationSeq = 1
		c.coveredSeq = 0
		c.mu.Unlock()
		go func(coord *remoteSnapshotCoord) {
			for {
				coord.mu.Lock()
				closed := coord.closed
				ch := coord.changedCh
				coord.mu.Unlock()
				if closed {
					time.Sleep(perCoordHold)
					coord.mu.Lock()
					coord.inFlight = false
					coord.broadcastLocked()
					coord.mu.Unlock()
					return
				}
				<-ch
			}
		}(c)
	}

	start := time.Now()
	_, err = orch.RetireAgentWithOptions(ctx, parent.Detail.Agent.ID, store.RetireCascade, RetireOptions{DiscardUnsnapshotted: true}, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RetireAgentWithOptions: %v", err)
	}
	// Sequential drain would take >= 4 * 250ms = 1000ms; parallel errgroup finishes near ~250ms.
	if elapsed >= 850*time.Millisecond {
		t.Fatalf("retire drain took %s for %d children (expected parallel drain well below %s)",
			elapsed, numChildren, time.Duration(numChildren)*perCoordHold)
	}
}

// TestW3FollowUp5_SleepIdleAndExecAgentSerialization verifies that ExecAgent and
// sleepIdleAgent are strictly serialized via agentReconcileLock so sleepIdleAgent
// can NEVER destroy a sandbox out from under an admitted ExecAgent under -race.
func TestW3FollowUp5_SleepIdleAndExecAgentSerialization(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	repo := initReviewGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	fdrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	conn := connectReviewProvider(t, fdrv)
	t.Cleanup(func() {
		_ = conn.prov.Close()
		conn.closeTransportOnly()
	})
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.DisableOrphanScan = true
	})
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "sleep-exec-race",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := sp.Detail.Agent.ID

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo warmup"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}

	fence, ok := orch.leader.Fence()
	if !ok {
		t.Fatalf("expected leader fence")
	}

	// Race ExecAgent against concurrent sleepIdleAgent calls repeatedly under -race:
	// every ExecAgent MUST succeed cleanly (never torn down mid-exec by sleepIdleAgent).
	for iter := 0; iter < 5; iter++ {
		var wg sync.WaitGroup
		wg.Add(2)
		var execErr error
		go func() {
			defer wg.Done()
			_, execErr = orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo ok"})
		}()
		go func() {
			defer wg.Done()
			_ = orch.sleepIdleAgent(ctx, fence, agID, orch.now())
		}()
		wg.Wait()
		if execErr != nil {
			t.Fatalf("iter %d: ExecAgent failed during concurrent sleepIdleAgent: %v", iter, execErr)
		}
		if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
			t.Fatalf("iter %d: waitForSnapshotCoverage: %v", iter, err)
		}
	}
}

// TestOrphanScan_B1_DriverLostKeepsBindingAndSurvivesScan_AndMutant verifies Review Blocker B1:
// when driver_lost fires while a remote sandbox is still alive with unsnapshotted work,
// handleRemoteStateEvent MUST keep sandbox_id and remote_ref on the degraded environment row
// so that after >15m the orphan scan does NOT reap the live sandbox, and subsequent reconcile
// snapshots the work before destroying it. Also verifies the B1 mutant (unbinding on driver_lost)
// causes the scan to wrongly reap the sandbox, proving this test catches regressions.
func TestOrphanScan_B1_DriverLostKeepsBindingAndSurvivesScan_AndMutant(t *testing.T) {
	runCase := func(t *testing.T, mutantUnbind bool) (reaped bool, keptSandboxID string, keptState string, recoveredFile bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var clockMu sync.Mutex
		curNow := time.Now().UTC()
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}
		advanceClock := func(d time.Duration) {
			clockMu.Lock()
			curNow = curNow.Add(d)
			clockMu.Unlock()
		}

		tmp := t.TempDir()
		repo := initReviewGitRepo(t)
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		defer ds.Close()

		drvCfg := fakedriver.DefaultConfig()
		drvCfg.RunID = "run-b1-gen"
		drvCfg.RunIDOrigin = sandboxdriver.DriverRunIDOriginGenerated
		drvCfg.Now = nowFn
		fdrv, err := fakedriver.New(drvCfg)
		if err != nil {
			t.Fatalf("fakedriver.New: %v", err)
		}
		conn := connectReviewProvider(t, fdrv)
		defer func() {
			_ = conn.prov.Close()
			conn.closeTransportOnly()
		}()

		orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
			cfg.Now = nowFn
			cfg.Leader.LeaseTTL = time.Hour
			cfg.OrphanGracePeriod = 15 * time.Minute
			cfg.DisableOrphanScan = true
		})
		defer func() {
			ocancel()
			orch.Stop()
		}()
		orch.testMutantUnbindOnDriverLost = mutantUnbind

		sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
			Name:       "b1-agent",
			SpecRef:    "worker",
			Harness:    "yoke-native",
			WorkDir:    repo,
			Remote:     true,
			DriverName: "fake-remote",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		agID := sp.Detail.Agent.ID

		// Warmup exec creates and hydrates the sandbox, then wait for baseline snapshot.
		if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo baseline > base.txt"}); err != nil {
			t.Fatalf("warmup ExecAgent: %v", err)
		}
		if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
			t.Fatalf("warmup coverage: %v", err)
		}
		sbID := orch.LiveRemoteSandboxID(agID)
		if sbID == "" {
			t.Fatalf("expected live remote sandbox ID")
		}

		// Write an unsnapshotted file directly inside the live sandbox and set snapshot_pending=1
		// (simulating an edit whose async snapshot hasn't completed before the driver process dies).
		rawExec, err := conn.prov.Executor(sbID)
		if err != nil {
			t.Fatalf("Executor: %v", err)
		}
		if res, err := rawExec.Exec(ctx, executor.ExecReq{Cwd: ".", Argv: []string{"/bin/sh", "-c", "echo precious-b1-work > unsaved.txt"}}); err != nil || res.ExitCode != 0 {
			t.Fatalf("write unsaved.txt: err=%v exit=%d", err, res.ExitCode)
		}
		fence, _ := orch.leader.Fence()
		if err := ds.SetEnvironmentSnapshotPendingFenced(fence, sp.Detail.Environment.ID, true, nowFn()); err != nil {
			t.Fatalf("SetEnvironmentSnapshotPendingFenced: %v", err)
		}

		// Simulate driver_lost (driver subprocess died while remote sandbox stayed alive on CP).
		// Detach from Provider's in-memory map just as a freshly restarted driver subprocess has
		// an empty in-memory map while the remote sandbox remains alive on the control plane!
		entry := orch.remoteDrivers["fake-remote"]
		orch.handleRemoteStateEvent(entry, remote.StateEvent{
			SandboxID: sbID,
			State:     sandboxdriver.StateUnknown,
			Source:    "driver_lost",
			Detail:    "simulated driver subprocess crash",
		})
		conn.prov.DetachSandbox(sbID)

		envAfterLoss, err := ds.GetAgentEnvironment(agID)
		if err != nil {
			t.Fatalf("GetAgentEnvironment after driver_lost: %v", err)
		}
		keptSandboxID = envAfterLoss.SandboxID
		keptState = envAfterLoss.State

		// Advance clock > 15m grace period (renewing leader lease so S2 DB fence check stays valid).
		advanceClock(20 * time.Minute)
		if renewed, rerr := orch.leader.Renew(nowFn()); rerr != nil || !renewed {
			t.Fatalf("leader.Renew after clock advance: renewed=%v err=%v", renewed, rerr)
		}

		// Run orphan scan: in baseline the sandbox MUST survive; under mutantUnbind it gets reaped!
		rep, err := orch.ScanOrphanSandboxesOnce(ctx)
		if err != nil {
			t.Fatalf("ScanOrphanSandboxesOnce: %v", err)
		}
		for _, r := range rep.Reaped {
			if r.SandboxID == sbID {
				reaped = true
			}
		}
		if mutantUnbind {
			return reaped, keptSandboxID, keptState, false
		}

		// Verify sandbox is STILL ALIVE on the driver.
		listed, err := fdrv.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
		if err != nil {
			t.Fatalf("ListSandboxes: %v", err)
		}
		stillAlive := false
		for _, s := range listed.Sandboxes {
			if s.SandboxID == sbID {
				stillAlive = true
			}
		}
		if !stillAlive {
			t.Fatalf("B1: sandbox %q disappeared after driver_lost + orphan scan", sbID)
		}

		// Now run ReconcileRemoteAgentsOnStartup (simulating driver recovery / daemon restart):
		// it MUST re-attach, capture a recovery snapshot containing unsaved.txt, and destroy the sandbox!
		if _, err := orch.ReconcileRemoteAgentsOnStartup(ctx); err != nil {
			t.Fatalf("ReconcileRemoteAgentsOnStartup: %v", err)
		}
		envAfterRec, err := ds.GetAgentEnvironment(agID)
		if err != nil {
			t.Fatalf("GetAgentEnvironment after reconcile: %v", err)
		}
		if envAfterRec.SnapshotPending {
			t.Fatalf("expected snapshot_pending=false after recovery reconcile")
		}
		if envAfterRec.LastSnapshotID == "" {
			t.Fatalf("expected recovery snapshot ID after reconcile")
		}
		// Verify the recovery snapshot is valid and contains unsaved.txt when rehydrated!
		if err := orch.cfg.BundleStore.VerifySnapshot(ctx, envAfterRec.WorkspaceID, envAfterRec.LastSnapshotID); err != nil {
			t.Fatalf("VerifySnapshot(%s): %v", envAfterRec.LastSnapshotID, err)
		}
		res, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "cat unsaved.txt"})
		if err == nil && strings.Contains(res.Stdout, "precious-b1-work") {
			recoveredFile = true
		}
		_ = orch.waitForSnapshotCoverage(ctx, agID, 0)
		return reaped, keptSandboxID, keptState, recoveredFile
	}

	// Baseline: binding MUST be kept on degraded row, sandbox MUST survive scan, work MUST be recovered.
	reaped, keptID, keptState, recovered := runCase(t, false)
	if reaped {
		t.Fatalf("B1 FAILURE: sandbox was wrongly reaped by orphan scan after driver_lost")
	}
	if keptID == "" || keptState != "degraded" {
		t.Fatalf("B1 FAILURE: after driver_lost env = (sandbox_id=%q state=%q), want non-empty + degraded", keptID, keptState)
	}
	if !recovered {
		t.Fatalf("B1 FAILURE: unsaved.txt was not preserved by reconcile recovery snapshot")
	}

	// Mutant: unbinding on driver_lost MUST cause the orphan scan to wrongly reap the sandbox
	// (proving this test catches any regression of B1).
	mReaped, mKeptID, _, _ := runCase(t, true)
	if !mReaped || mKeptID != "" {
		t.Fatalf("B1 MUTANT FAILED TO TRIGGER: expected unbind mutant to clear binding (%q) and reap sandbox (reaped=%v)", mKeptID, mReaped)
	}
}

// TestOrphanScan_B1_DefenseInDepthDegradedLabelsNeverReaped verifies the B1 defense-in-depth
// invariant: even if a degraded or snapshot_pending environment row has an empty sandbox_id,
// any sandbox whose labels map to that agent, workspace, or env is treated as referenced
// and NEVER reaped.
func TestOrphanScan_B1_DefenseInDepthDegradedLabelsNeverReaped(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	baseNow := time.Date(2026, 12, 13, 17, 30, 0, 0, time.UTC)
	tmp := t.TempDir()
	repo := initReviewGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	drvCfg := fakedriver.DefaultConfig()
	drvCfg.RunID = "run-b1-did"
	drvCfg.RunIDOrigin = sandboxdriver.DriverRunIDOriginGenerated
	drvCfg.Now = func() time.Time { return baseNow }
	fdrv, err := fakedriver.New(drvCfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	conn := connectReviewProvider(t, fdrv)
	t.Cleanup(func() {
		_ = conn.prov.Close()
		conn.closeTransportOnly()
	})
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.Now = func() time.Time { return baseNow }
		cfg.OrphanGracePeriod = 15 * time.Minute
		cfg.DisableOrphanScan = true
	})
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "b1-did",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	fence, _ := orch.leader.Fence()
	if err := ds.UpdateEnvironmentBindingFenced(fence, sp.Detail.Environment.ID, "", "", "degraded", "stuck degraded", baseNow); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}
	if err := ds.SetEnvironmentSnapshotPendingFenced(fence, sp.Detail.Environment.ID, true, baseNow); err != nil {
		t.Fatalf("SetEnvironmentSnapshotPendingFenced: %v", err)
	}

	// Seed an old own-run sandbox whose labels map to the degraded workspace/agent even though DB binding is empty.
	fdrv.SeedSandboxForTest("sb-labeled-degraded", "ref-labeled-degraded", sandboxdriver.StateRunning, baseNow.Add(-2*time.Hour), map[string]string{
		"yoke-driver":       "true",
		"yoke-driver-run":   "run-b1-did",
		"yoke-sandbox-id":   "sb-labeled-degraded",
		"yoke-workspace-id": sp.Detail.Environment.WorkspaceID,
	})

	rep, err := orch.ScanOrphanSandboxesOnce(ctx)
	if err != nil {
		t.Fatalf("ScanOrphanSandboxesOnce: %v", err)
	}
	if len(rep.Reaped) != 0 {
		t.Fatalf("defense-in-depth failed: reaped sandbox mapped to degraded workspace: %+v", rep.Reaped)
	}
}

type blockingHydrateDriver struct {
	*fakedriver.Driver
	entered chan string
	release chan struct{}
	once    sync.Once
}

func (b *blockingHydrateDriver) FSUpload(ctx context.Context, req sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error) {
	b.once.Do(func() {
		b.entered <- req.SandboxID
		select {
		case <-b.release:
		case <-ctx.Done():
		}
	})
	return b.Driver.FSUpload(ctx, req)
}

// TestOrphanScan_S1_MidCreateSlowHydrationNotReaped_AndMutant verifies Review S1:
// a sandbox whose hydration takes longer than OrphanGracePeriod (between CreateSandbox
// and o.remoteSandboxes/DB commit) MUST NOT be reaped mid-create. Also verifies the S1
// mutant (dropping creatingSandboxRefs + Provider.TrackedSandboxRefs) causes the scan to
// wrongly reap the mid-create sandbox.
func TestOrphanScan_S1_MidCreateSlowHydrationNotReaped_AndMutant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	runCase := func(t *testing.T, mutantSkipCreating bool) (reapedMidCreate bool, execErr error) {
		t.Helper()
		var clockMu sync.Mutex
		curNow := time.Now().UTC()
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}
		advanceClock := func(d time.Duration) {
			clockMu.Lock()
			curNow = curNow.Add(d)
			clockMu.Unlock()
		}

		tmp := t.TempDir()
		repo := initReviewGitRepo(t)
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		defer ds.Close()

		drvCfg := fakedriver.DefaultConfig()
		drvCfg.RunID = "run-s1-gen"
		drvCfg.RunIDOrigin = sandboxdriver.DriverRunIDOriginGenerated
		drvCfg.Now = nowFn
		fdrv, err := fakedriver.New(drvCfg)
		if err != nil {
			t.Fatalf("fakedriver.New: %v", err)
		}
		bdrv := &blockingHydrateDriver{
			Driver:  fdrv,
			entered: make(chan string, 1),
			release: make(chan struct{}),
		}
		conn := connectReviewProvider(t, bdrv)
		defer func() {
			_ = conn.prov.Close()
			conn.closeTransportOnly()
		}()

		orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
			cfg.Now = nowFn
			cfg.Leader.LeaseTTL = time.Hour
			cfg.OrphanGracePeriod = 15 * time.Minute
			cfg.DisableOrphanScan = true
		})
		defer func() {
			ocancel()
			orch.Stop()
		}()
		orch.testMutantSkipCreatingRemoteRef = mutantSkipCreating

		sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
			Name:       "s1-slow-hydrate",
			SpecRef:    "worker",
			Harness:    "yoke-native",
			WorkDir:    repo,
			Remote:     true,
			DriverName: "fake-remote",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		agID := sp.Detail.Agent.ID

		execDone := make(chan error, 1)
		go func() {
			_, eerr := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo hydrated"})
			execDone <- eerr
		}()

		// Wait until CreateSandbox has completed and hydration (FSUpload) is blocked.
		var creatingSBID string
		select {
		case creatingSBID = <-bdrv.entered:
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for hydration FSUpload to block")
		}

		// Advance clock past OrphanGracePeriod while hydration is STILL blocked (renewing lease).
		advanceClock(20 * time.Minute)
		if renewed, rerr := orch.leader.Renew(nowFn()); rerr != nil || !renewed {
			t.Fatalf("leader.Renew: renewed=%v err=%v", renewed, rerr)
		}

		// Run orphan scan right in the middle of slow hydration!
		rep, err := orch.ScanOrphanSandboxesOnce(ctx)
		if err != nil {
			close(bdrv.release)
			<-execDone
			t.Fatalf("ScanOrphanSandboxesOnce: %v", err)
		}
		for _, r := range rep.Reaped {
			if r.SandboxID == creatingSBID {
				reapedMidCreate = true
			}
		}

		// Unblock hydration and wait for ExecAgent to finish.
		close(bdrv.release)
		execErr = <-execDone
		if execErr == nil {
			_ = orch.waitForSnapshotCoverage(ctx, agID, 0)
		}
		return reapedMidCreate, execErr
	}

	// Baseline: mid-create sandbox MUST NOT be reaped and ExecAgent MUST succeed!
	reaped, execErr := runCase(t, false)
	if reaped {
		t.Fatalf("S1 FAILURE: mid-create sandbox was wrongly reaped during slow hydration")
	}
	if execErr != nil {
		t.Fatalf("S1 FAILURE: ExecAgent failed after slow hydration scan: %v", execErr)
	}

	// Mutant: skipping creatingSandboxRefs & Provider.TrackedSandboxRefs MUST reap the sandbox!
	mReaped, _ := runCase(t, true)
	if !mReaped {
		t.Fatalf("S1 MUTANT FAILED TO TRIGGER: expected mutant to reap mid-create sandbox")
	}
}

// TestOrphanScan_S2_StaleLeaderLeaseExpiredOrSupersededInDBRefusesReap verifies Review S2:
// before EVERY orphan destroy, the scan re-checks session_leases in SQLite (holder_id,
// fence_token, and non-expired expires_at), so a paused/stale ex-leader whose in-memory
// leader.Fence() still believes it leads NEVER reaps any sandbox.
func TestOrphanScan_S2_StaleLeaderLeaseExpiredOrSupersededInDBRefusesReap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for _, tc := range []struct {
		name      string
		supersede bool // true: another holder took the lease in DB; false: lease expired in DB
	}{
		{name: "superseded_by_new_leader_in_db", supersede: true},
		{name: "expired_in_db_while_paused", supersede: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var clockMu sync.Mutex
			curNow := time.Date(2026, 12, 13, 19, 0, 0, 0, time.UTC)
			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return curNow
			}

			tmp := t.TempDir()
			ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
			if err != nil {
				t.Fatalf("OpenDaemonStore: %v", err)
			}
			defer ds.Close()

			drvCfg := fakedriver.DefaultConfig()
			drvCfg.RunID = "run-s2-gen"
			drvCfg.RunIDOrigin = sandboxdriver.DriverRunIDOriginGenerated
			drvCfg.Now = nowFn
			fdrv, err := fakedriver.New(drvCfg)
			if err != nil {
				t.Fatalf("fakedriver.New: %v", err)
			}
			conn := connectReviewProvider(t, fdrv)
			defer func() {
				_ = conn.prov.Close()
				conn.closeTransportOnly()
			}()

			// Construct the orchestrator WITHOUT starting its background reconciler/outbox/renew
			// loops (which tick every 30ms and would observe ErrLeaseLost and call leader.MarkLost()
			// concurrently). Acquire leadership synchronously so this test deterministically simulates
			// a paused ex-leader whose in-memory leader.Fence() remains true until verifyLeaderFenceInDB.
			orch := newReviewOrchestratorUnstarted(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
				cfg.Now = nowFn
				cfg.OrphanGracePeriod = 15 * time.Minute
				cfg.DisableOrphanScan = true
			})
			defer orch.Stop()

			acquired, err := orch.Leader().TryAcquire(nowFn())
			if err != nil || !acquired {
				t.Fatalf("Leader.TryAcquire: acquired=%v err=%v", acquired, err)
			}

			fdrv.SeedSandboxForTest("sb-s2-target", "ref-s2-target", sandboxdriver.StateRunning, curNow.Add(-time.Hour), map[string]string{
				"yoke-driver":     "true",
				"yoke-driver-run": "run-s2-gen",
				"yoke-sandbox-id": "sb-s2-target",
			})

			// Advance clock past the leader's 15s TTL WITHOUT renewing in memory (simulating a
			// paused ex-leader whose in-memory leader.Fence() is still true!).
			clockMu.Lock()
			curNow = curNow.Add(time.Minute)
			laterNow := curNow
			clockMu.Unlock()

			if tc.supersede {
				// Another daemon acquires the singleton leader lease in SQLite!
				if _, err := ds.AcquireSessionLease(LeaderLeaseKey, "orchestrator:new-leader", "orchestrator", time.Minute, laterNow); err != nil {
					t.Fatalf("new leader AcquireSessionLease: %v", err)
				}
			}

			// Sanity: ex-leader still thinks it leads in memory before calling ScanOrphanSandboxesOnce!
			if !orch.leader.IsLeader() || !orch.leader.IsReady() {
				t.Fatalf("sanity: expected stale ex-leader in-memory IsLeader()=true && IsReady()=true before scan")
			}

			rep, err := orch.ScanOrphanSandboxesOnce(ctx)
			if !errors.Is(err, store.ErrLeaseLost) {
				t.Fatalf("expected store.ErrLeaseLost from stale ex-leader scan, got rep=%+v err=%v", rep, err)
			}
			if len(rep.KnownRunIDs) == 0 {
				t.Fatalf("expected scan to connect/list and fail at verifyLeaderFenceInDB rather than short-circuiting before scan, got rep=%+v", rep)
			}
			if len(rep.Reaped) != 0 {
				t.Fatalf("stale ex-leader MUST reap 0 sandboxes, got %+v", rep.Reaped)
			}
			if orch.leader.IsLeader() {
				t.Fatalf("expected verifyLeaderFenceInDB to call leader.MarkLost()")
			}

			// Confirm sandbox is STILL ALIVE on the driver.
			listed, err := fdrv.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
			if err != nil {
				t.Fatalf("ListSandboxes: %v", err)
			}
			if len(listed.Sandboxes) != 1 || listed.Sandboxes[0].SandboxID != "sb-s2-target" {
				t.Fatalf("sandbox was destroyed by stale ex-leader! listed=%+v", listed.Sandboxes)
			}
		})
	}
}

// TestOrphanScan_S3_ConfiguredRunIDReportedNeverReaped verifies Review S3:
// operator-configured run IDs (origin="configured", e.g. YOKE_ARP_RUN_ID) can collide
// across daemons, so their unreferenced sandboxes are reported with
// "configured_run_id_not_reapable" and NEVER destroyed, while randomly generated run IDs
// (origin="generated") owned by this daemon ARE reaped.
func TestOrphanScan_S3_ConfiguredRunIDReportedNeverReaped(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	baseNow := time.Date(2026, 12, 13, 20, 0, 0, 0, time.UTC)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	// Prior randomly generated run ID persisted in this daemon's DB -> reapable.
	if err := ds.RecordDriverRun("fake-remote", "run-prior-generated", sandboxdriver.DriverRunIDOriginGenerated, baseNow.Add(-2*time.Hour)); err != nil {
		t.Fatalf("RecordDriverRun: %v", err)
	}

	// Current driver uses an operator-configured RunID (default origin="configured" when RunID != "").
	drvCfg := fakedriver.DefaultConfig()
	drvCfg.RunID = "default"
	drvCfg.Now = func() time.Time { return baseNow }
	fdrv, err := fakedriver.New(drvCfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	conn := connectReviewProvider(t, fdrv)
	t.Cleanup(func() {
		_ = conn.prov.Close()
		conn.closeTransportOnly()
	})

	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.Now = func() time.Time { return baseNow }
		cfg.OrphanGracePeriod = 15 * time.Minute
		cfg.DisableOrphanScan = true
	})
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	// 1. Old unreferenced sandbox under operator-configured run ID "default" -> MUST NOT be reaped!
	fdrv.SeedSandboxForTest("sb-configured-run", "ref-configured-run", sandboxdriver.StateRunning, baseNow.Add(-2*time.Hour), map[string]string{
		"yoke-driver":     "true",
		"yoke-driver-run": "default",
		"yoke-sandbox-id": "sb-configured-run",
	})
	// 2. Old unreferenced sandbox under prior randomly generated run ID -> MUST be reaped!
	fdrv.SeedSandboxForTest("sb-generated-run", "ref-generated-run", sandboxdriver.StateRunning, baseNow.Add(-2*time.Hour), map[string]string{
		"yoke-driver":     "true",
		"yoke-driver-run": "run-prior-generated",
		"yoke-sandbox-id": "sb-generated-run",
	})

	rep, err := orch.ScanOrphanSandboxesOnce(ctx)
	if err != nil {
		t.Fatalf("ScanOrphanSandboxesOnce: %v", err)
	}
	if len(rep.Reaped) != 1 || rep.Reaped[0].SandboxID != "sb-generated-run" {
		t.Fatalf("expected only sb-generated-run to be reaped, got %+v", rep.Reaped)
	}
	if len(rep.Orphans) != 1 || rep.Orphans[0].SandboxID != "sb-configured-run" {
		t.Fatalf("expected sb-configured-run reported in Orphans, got %+v", rep.Orphans)
	}
	if rep.Orphans[0].Eligible || !strings.Contains(rep.Orphans[0].Reason, "configured_run_id_not_reapable") {
		t.Fatalf("sb-configured-run = (eligible=%v reason=%q), want eligible=false reason=configured_run_id_not_reapable",
			rep.Orphans[0].Eligible, rep.Orphans[0].Reason)
	}

	listed, err := fdrv.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	if len(listed.Sandboxes) != 1 || listed.Sandboxes[0].SandboxID != "sb-configured-run" {
		t.Fatalf("expected sb-configured-run to survive on driver, listed=%+v", listed.Sandboxes)
	}
}

// TestOrphanScan_T1_TerminateAfterDriverLostNeverDestroysUnsnapshotted_AndMutant ports
// the round-2 review T1 repro: after driver_lost leaves a bound degraded/snapshot_pending
// sandbox with nothing in o.remoteSandboxes, Terminate MUST NEVER destroy it without either
// (a) reattaching via RemoteRef and capturing a verified covering snapshot, OR
// (b) refusing with ErrUnsnapshottedWork while keeping the sandbox alive and bound, OR
// (c) recording durable work_lost if the sandbox is confirmed already dead/gone.
// Also verifies the T1 mutant (testMutantTerminateSkipDetachedRecovery) violates the invariant.
func TestOrphanScan_T1_TerminateAfterDriverLostNeverDestroysUnsnapshotted_AndMutant(t *testing.T) {
	runCase := func(t *testing.T, mutantSkip bool, failReattach bool) (terr error, alive bool, envBefore, envAfter store.Environment, notices int, awakeAfter bool, agtStateAfter store.AgentState) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		tmp := t.TempDir()
		repo := initReviewGitRepo(t)
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		defer ds.Close()

		drv := newReviewControllableDriver(t)
		conn := connectReviewProvider(t, drv)
		defer func() {
			_ = conn.prov.Close()
			conn.closeTransportOnly()
		}()
		orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
			cfg.DisableOrphanScan = true
		})
		defer func() {
			ocancel()
			orch.Stop()
		}()
		orch.testMutantTerminateSkipDetachedRecovery = mutantSkip

		sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
			Name:       "t1-term",
			SpecRef:    "worker",
			Harness:    "yoke-native",
			WorkDir:    repo,
			Remote:     true,
			DriverName: "fake-remote",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		agID := sp.Detail.Agent.ID

		if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo b > b.txt"}); err != nil {
			t.Fatalf("warmup ExecAgent: %v", err)
		}
		if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
			t.Fatalf("warmup coverage: %v", err)
		}
		sbID := orch.LiveRemoteSandboxID(agID)
		rawExec, err := conn.prov.Executor(sbID)
		if err != nil {
			t.Fatalf("Executor: %v", err)
		}
		if res, err := rawExec.Exec(ctx, executor.ExecReq{Cwd: ".", Argv: []string{"/bin/sh", "-c", "echo precious-t1 > u.txt"}}); err != nil || res.ExitCode != 0 {
			t.Fatalf("write u.txt: err=%v exit=%d", err, res.ExitCode)
		}
		if _, err := orch.markRemoteMutationPending(agID); err != nil {
			t.Fatalf("markRemoteMutationPending: %v", err)
		}

		// Trigger driver_lost so env stays degraded+bound while o.remoteSandboxes is empty.
		entry := orch.remoteDrivers["fake-remote"]
		orch.handleRemoteStateEvent(entry, remote.StateEvent{
			SandboxID: sbID,
			State:     sandboxdriver.StateUnknown,
			Source:    "driver_lost",
		})
		conn.prov.DetachSandbox(sbID)

		envBefore, err = ds.GetAgentEnvironment(agID)
		if err != nil {
			t.Fatalf("GetAgentEnvironment(before): %v", err)
		}
		if failReattach {
			drv.failSnapshots.Store(true)
			// Seed agent as awake/idle_warm right before Terminate so we verify post-refuse
			// consistency: o.awake is cleared AND DB agent.State transitions to sleeping even
			// though Terminate refuses to destroy the degraded sandbox.
			orch.mu.Lock()
			orch.awake[agID] = awakeHandle{harness: "yoke-native", nativeSessionID: "sess-refuse"}
			orch.mu.Unlock()
			if f, ok := orch.leader.Fence(); ok {
				_ = ds.TransitionAgentState(f, agID, store.AgentStateIdleWarm, "", nil, time.Now().UTC())
			}
		}

		terr = orch.Terminate(ctx, agID)
		awakeAfter = orch.isLive(agID)
		if agtNow, aerr := ds.GetAgent(agID); aerr == nil {
			agtStateAfter = agtNow.State
		}
		envAfter, err = ds.GetAgentEnvironment(agID)
		if err != nil {
			t.Fatalf("GetAgentEnvironment(after): %v", err)
		}
		listed, err := drv.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
		if err != nil {
			t.Fatalf("ListSandboxes: %v", err)
		}
		for _, s := range listed.Sandboxes {
			if s.SandboxID == sbID {
				alive = true
			}
		}
		nl, _ := ds.ListWorkLostNotices(agID, 10)
		notices = len(nl)

		// If Terminate succeeded via path (a), verify u.txt is actually inside the new snapshot!
		if !mutantSkip && !failReattach && terr == nil {
			res, eerr := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "cat u.txt"})
			if eerr != nil || !strings.Contains(res.Stdout, "precious-t1") {
				t.Fatalf("T1 path (a): expected recovered u.txt in new snapshot, err=%v out=%q", eerr, res.Stdout)
			}
			_ = orch.waitForSnapshotCoverage(ctx, agID, 0)
		}
		return terr, alive, envBefore, envAfter, notices, awakeAfter, agtStateAfter
	}

	// Path (a): driver reachable -> Terminate reattaches, takes verified covering snapshot, then destroys!
	t.Run("reattach_snapshot_then_destroy", func(t *testing.T) {
		terr, alive, env0, env1, _, _, _ := runCase(t, false, false)
		if terr != nil {
			t.Fatalf("T1 path (a) Terminate failed: %v", terr)
		}
		if alive {
			t.Fatalf("T1 path (a): expected sandbox destroyed after verified covering snapshot")
		}
		if env1.LastSnapshotID == env0.LastSnapshotID || env1.LastSnapshotID == "" {
			t.Fatalf("T1 path (a) INVARIANT VIOLATION: sandbox destroyed without new covering snapshot (%q -> %q)", env0.LastSnapshotID, env1.LastSnapshotID)
		}
		if env1.SnapshotPending {
			t.Fatalf("T1 path (a): expected snapshot_pending=false after covering snapshot")
		}
	})

	// Path (b): recovery snapshot fails -> Terminate MUST refuse with ErrUnsnapshottedWork,
	// keep sandbox alive & bound, AND leave o.awake / DB agent.State consistent (sleeping)!
	t.Run("snapshot_fails_refuses_and_preserves_sandbox", func(t *testing.T) {
		terr, alive, env0, env1, _, awakeAfter, agtStateAfter := runCase(t, false, true)
		if !errors.Is(terr, ErrUnsnapshottedWork) {
			t.Fatalf("T1 path (b): expected ErrUnsnapshottedWork refusal, got %v", terr)
		}
		if !alive {
			t.Fatalf("T1 path (b) INVARIANT VIOLATION: sandbox destroyed despite failed recovery snapshot!")
		}
		if env1.SandboxID != env0.SandboxID || env1.State != "degraded" || !env1.SnapshotPending {
			t.Fatalf("T1 path (b): expected preserved degraded binding, got sb=%q state=%q pending=%v", env1.SandboxID, env1.State, env1.SnapshotPending)
		}
		if awakeAfter {
			t.Fatalf("T1 path (b): post-refuse o.awake must be cleared once harness/shells are torn down")
		}
		if agtStateAfter != store.AgentStateSleeping {
			t.Fatalf("T1 path (b): post-refuse DB agent.State = %q, want %q (consistent with cleared o.awake)", agtStateAfter, store.AgentStateSleeping)
		}
	})

	// Path (c): sandbox confirmed already dead/gone after driver_lost -> Terminate records work_lost and cleans up!
	t.Run("confirmed_dead_records_work_lost", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		tmp := t.TempDir()
		repo := initReviewGitRepo(t)
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		defer ds.Close()

		fdrv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatalf("fakedriver.New: %v", err)
		}
		conn := connectReviewProvider(t, fdrv)
		defer func() {
			_ = conn.prov.Close()
			conn.closeTransportOnly()
		}()
		orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
			cfg.DisableOrphanScan = true
		})
		defer func() {
			ocancel()
			orch.Stop()
		}()

		sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
			Name:       "t1-dead",
			SpecRef:    "worker",
			Harness:    "yoke-native",
			WorkDir:    repo,
			Remote:     true,
			DriverName: "fake-remote",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		agID := sp.Detail.Agent.ID
		if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo hi"}); err != nil {
			t.Fatalf("ExecAgent: %v", err)
		}
		_ = orch.waitForSnapshotCoverage(ctx, agID, 0)
		sbID := orch.LiveRemoteSandboxID(agID)
		fence, _ := orch.leader.Fence()
		_ = ds.SetEnvironmentSnapshotPendingFenced(fence, sp.Detail.Environment.ID, true, time.Now().UTC())

		entry := orch.remoteDrivers["fake-remote"]
		orch.handleRemoteStateEvent(entry, remote.StateEvent{
			SandboxID: sbID,
			State:     sandboxdriver.StateUnknown,
			Source:    "driver_lost",
		})
		conn.prov.DetachSandbox(sbID)
		// Destroy directly on driver to simulate pod already gone when Terminate checks status.
		_, _ = fdrv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: sbID})

		if err := orch.Terminate(ctx, agID); err != nil {
			t.Fatalf("Terminate(confirmed dead): %v", err)
		}
		env1, err := ds.GetAgentEnvironment(agID)
		if err != nil {
			t.Fatalf("GetAgentEnvironment: %v", err)
		}
		notices, _ := ds.ListWorkLostNotices(agID, 10)
		if !env1.WorkLost || len(notices) == 0 {
			t.Fatalf("T1 path (c): expected durable work_lost + notice for confirmed-dead unsnapshotted sandbox, got work_lost=%v notices=%d", env1.WorkLost, len(notices))
		}
	})

	// Mutant: skipping detached recovery in snapshotBeforeTerminate MUST reproduce the exact violation!
	t.Run("mutant_violates_invariant", func(t *testing.T) {
		_, alive, env0, env1, _, _, _ := runCase(t, true, false)
		violated := !alive && !env1.WorkLost && env1.LastSnapshotID == env0.LastSnapshotID
		if !violated {
			t.Fatalf("T1 MUTANT FAILED TO TRIGGER: alive=%v work_lost=%v snap=%q->%q", alive, env1.WorkLost, env0.LastSnapshotID, env1.LastSnapshotID)
		}
	})
}

// TestOrphanScan_SF1_CreateStampsOwnershipLabelsForDefenseInDepth verifies SF1:
// ensureRemoteSandboxForTurn stamps yoke-agent-id, yoke-workspace-id, and yoke-env-id
// onto every created sandbox so B1's label defense-in-depth actually fires in production.
func TestOrphanScan_SF1_CreateStampsOwnershipLabelsForDefenseInDepth(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	repo := initReviewGitRepo(t)
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	fdrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	conn := connectReviewProvider(t, fdrv)
	t.Cleanup(func() {
		_ = conn.prov.Close()
		conn.closeTransportOnly()
	})
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.DisableOrphanScan = true
	})
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "sf1-labels",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := sp.Detail.Agent.ID
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("ExecAgent: %v", err)
	}
	_ = orch.waitForSnapshotCoverage(ctx, agID, 0)
	sbID := orch.LiveRemoteSandboxID(agID)

	listed, err := fdrv.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	var found *sandboxdriver.ListedSandbox
	for i := range listed.Sandboxes {
		if listed.Sandboxes[i].SandboxID == sbID {
			found = &listed.Sandboxes[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("created sandbox %q not found in ListSandboxes", sbID)
	}
	if found.Labels["yoke-agent-id"] != agID {
		t.Fatalf("yoke-agent-id = %q, want %q", found.Labels["yoke-agent-id"], agID)
	}
	if found.Labels["yoke-workspace-id"] != sp.Detail.Environment.WorkspaceID {
		t.Fatalf("yoke-workspace-id = %q, want %q", found.Labels["yoke-workspace-id"], sp.Detail.Environment.WorkspaceID)
	}
	if found.Labels["yoke-env-id"] != sp.Detail.Environment.ID {
		t.Fatalf("yoke-env-id = %q, want %q", found.Labels["yoke-env-id"], sp.Detail.Environment.ID)
	}
}

// TestOrphanScan_SF2_InFlightTurnDriverLostKeepsBinding_AndMutant verifies SF2:
// when driver_lost fires DURING an active in-flight turn (executeTurn / consumeLostSandbox),
// the degraded environment MUST retain sandbox_id and remote_ref so a subsequent orphan scan
// after >15m does NOT reap the still-alive sandbox. Also verifies the unbind mutant fails.
func TestOrphanScan_SF2_InFlightTurnDriverLostKeepsBinding_AndMutant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	runCase := func(t *testing.T, mutantUnbind bool) (reaped bool, envAfter store.Environment) {
		t.Helper()
		var clockMu sync.Mutex
		curNow := time.Now().UTC()
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}
		advanceClock := func(d time.Duration) {
			clockMu.Lock()
			curNow = curNow.Add(d)
			clockMu.Unlock()
		}

		tmp := t.TempDir()
		repo := initReviewGitRepo(t)
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		defer ds.Close()

		drvCfg := fakedriver.DefaultConfig()
		drvCfg.RunID = "run-sf2-gen"
		drvCfg.RunIDOrigin = sandboxdriver.DriverRunIDOriginGenerated
		drvCfg.Now = nowFn
		fdrv, err := fakedriver.New(drvCfg)
		if err != nil {
			t.Fatalf("fakedriver.New: %v", err)
		}
		conn := connectReviewProvider(t, fdrv)
		defer func() {
			_ = conn.prov.Close()
			conn.closeTransportOnly()
		}()

		adp := &t1BlockingTurnAdapter{
			startedCh:    make(chan struct{}, 1),
			termCalledCh: make(chan struct{}),
			unwindCh:     make(chan struct{}),
		}
		orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
			cfg.Driver = NewLocalPlacementDriver(ds, tmp, adp)
			cfg.Now = nowFn
			cfg.Leader.LeaseTTL = time.Hour
			cfg.OrphanGracePeriod = 15 * time.Minute
			cfg.DisableOrphanScan = true
		})
		defer func() {
			ocancel()
			orch.Stop()
		}()
		orch.testMutantUnbindOnDriverLost = mutantUnbind

		sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
			Name:       "sf2-inflight",
			SpecRef:    "worker",
			Harness:    "yoke-native",
			WorkDir:    repo,
			Remote:     true,
			DriverName: "fake-remote",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		agID := sp.Detail.Agent.ID

		// Deliver a task so executeTurn starts an actual in-flight turn on the remote sandbox!
		if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{
			AgentID:    agID,
			Body:       "run sf2 turn",
			CreateTask: true,
		}); err != nil {
			t.Fatalf("DeliverInbox: %v", err)
		}

		// Wait for RunTask to enter (o.inFlight[agID] is active and sandbox is live).
		select {
		case <-adp.startedCh:
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for in-flight turn to start")
		}
		sbID := orch.LiveRemoteSandboxID(agID)
		if sbID == "" {
			t.Fatalf("expected live remote sandbox ID during in-flight turn")
		}

		// Fire driver_lost WHILE the turn is actively in flight!
		entry := orch.remoteDrivers["fake-remote"]
		orch.handleRemoteStateEvent(entry, remote.StateEvent{
			SandboxID: sbID,
			State:     sandboxdriver.StateUnknown,
			Source:    "driver_lost",
			Detail:    "mid-turn driver subprocess crash",
		})
		conn.prov.DetachSandbox(sbID)

		// Unblock RunTask so executeTurn proceeds to consumeLostSandbox & CommitTurnOutcome.
		close(adp.termCalledCh)
		close(adp.unwindCh)

		// Wait until executeTurn finishes and clears o.inFlight[agID].
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if !orch.isInFlight(agID) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if orch.isInFlight(agID) {
			t.Fatalf("timed out waiting for executeTurn to unwind after mid-turn driver_lost")
		}

		envAfter, err = ds.GetAgentEnvironment(agID)
		if err != nil {
			t.Fatalf("GetAgentEnvironment: %v", err)
		}

		// Advance clock past grace period (renewing lease) and run orphan scan!
		advanceClock(20 * time.Minute)
		if renewed, rerr := orch.leader.Renew(nowFn()); rerr != nil || !renewed {
			t.Fatalf("leader.Renew: renewed=%v err=%v", renewed, rerr)
		}
		rep, err := orch.ScanOrphanSandboxesOnce(ctx)
		if err != nil {
			t.Fatalf("ScanOrphanSandboxesOnce: %v", err)
		}
		for _, r := range rep.Reaped {
			if r.SandboxID == sbID {
				reaped = true
			}
		}
		if mutantUnbind && !reaped && envAfter.SnapshotPending {
			// SF1 label defense-in-depth protected the unbound sandbox while snapshot_pending=true!
			// Verify that clearing snapshot_pending on the unbound mutant row exposes it to reaping.
			fence, _ := orch.leader.Fence()
			_ = ds.SetEnvironmentSnapshotPendingFenced(fence, envAfter.ID, false, nowFn())
			rep2, rerr := orch.ScanOrphanSandboxesOnce(ctx)
			if rerr != nil {
				t.Fatalf("ScanOrphanSandboxesOnce(2): %v", rerr)
			}
			for _, r := range rep2.Reaped {
				if r.SandboxID == sbID {
					reaped = true
				}
			}
		}
		return reaped, envAfter
	}

	// Baseline: mid-turn driver_lost MUST keep binding on degraded row & sandbox MUST survive scan.
	reaped, envAfter := runCase(t, false)
	if reaped {
		t.Fatalf("SF2 FAILURE: sandbox was reaped after mid-turn driver_lost")
	}
	if envAfter.State != "degraded" || envAfter.SandboxID == "" || envAfter.RemoteRef == "" {
		t.Fatalf("SF2 FAILURE: expected degraded row keeping sandbox_id/remote_ref after mid-turn driver_lost, got %+v", envAfter)
	}

	// Mutant: unbinding on driver_lost clears the binding and causes orphan scan to reap it.
	mReaped, mEnv := runCase(t, true)
	if !mReaped || mEnv.SandboxID != "" {
		t.Fatalf("SF2 MUTANT FAILED TO TRIGGER: reaped=%v env.SandboxID=%q", mReaped, mEnv.SandboxID)
	}
}

// TestOrphanScan_CollectReferencedFailClosedOnStoreErr_AndMutant verifies round-3 pre-merge
// item 2: when ListRemoteAgentsForReconcile returns a store error while degraded/snapshot_pending
// environments exist, collectReferencedSandboxKeys MUST fail closed (abort the orphan scan,
// surface the error, and reap 0 sandboxes). Also verifies that swallowing the error (mutant)
// causes the scan to succeed and wrongly reap the agent-labeled sandbox.
func TestOrphanScan_CollectReferencedFailClosedOnStoreErr_AndMutant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	injectedErr := errors.New("injected sqlite read error on ListRemoteAgentsForReconcile")
	baseNow := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)

	runCase := func(t *testing.T, mutantSwallow bool) (scanErr error, reaped int, alive bool) {
		t.Helper()
		tmp := t.TempDir()
		repo := initReviewGitRepo(t)
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		defer ds.Close()

		drvCfg := fakedriver.DefaultConfig()
		drvCfg.RunID = "run-collect-fc"
		drvCfg.RunIDOrigin = sandboxdriver.DriverRunIDOriginGenerated
		drvCfg.Now = func() time.Time { return baseNow }
		fdrv, err := fakedriver.New(drvCfg)
		if err != nil {
			t.Fatalf("fakedriver.New: %v", err)
		}
		conn := connectReviewProvider(t, fdrv)
		defer func() {
			_ = conn.prov.Close()
			conn.closeTransportOnly()
		}()
		orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
			cfg.Now = func() time.Time { return baseNow }
			cfg.OrphanGracePeriod = 15 * time.Minute
			cfg.DisableOrphanScan = true
		})
		defer func() {
			ocancel()
			orch.Stop()
		}()

		sp, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
			Name:       "fc-agent",
			SpecRef:    "worker",
			Harness:    "yoke-native",
			WorkDir:    repo,
			Remote:     true,
			DriverName: "fake-remote",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		agID := sp.Detail.Agent.ID
		fence, _ := orch.leader.Fence()
		if err := ds.UpdateEnvironmentBindingFenced(fence, sp.Detail.Environment.ID, "", "", "degraded", "degraded", baseNow); err != nil {
			t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
		}
		if err := ds.SetEnvironmentSnapshotPendingFenced(fence, sp.Detail.Environment.ID, true, baseNow); err != nil {
			t.Fatalf("SetEnvironmentSnapshotPendingFenced: %v", err)
		}

		// Seed an old own-generated-run sandbox protected ONLY by its yoke-agent-id label
		// (which depends on ListRemoteAgentsForReconcile populating protectedAgents).
		fdrv.SeedSandboxForTest("sb-fc-protected", "ref-fc-protected", sandboxdriver.StateRunning, baseNow.Add(-2*time.Hour), map[string]string{
			"yoke-driver":     "true",
			"yoke-driver-run": "run-collect-fc",
			"yoke-sandbox-id": "sb-fc-protected",
			"yoke-agent-id":   agID,
		})

		hook := func() error { return injectedErr }
		orch.testListRemoteAgentsForReconcileErrHook.Store(&hook)
		orch.testMutantSwallowCollectRefAgentsErr = mutantSwallow

		rep, serr := orch.ScanOrphanSandboxesOnce(ctx)
		listed, lerr := fdrv.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
		if lerr != nil {
			t.Fatalf("ListSandboxes: %v", lerr)
		}
		for _, s := range listed.Sandboxes {
			if s.SandboxID == "sb-fc-protected" {
				alive = true
			}
		}
		return serr, len(rep.Reaped), alive
	}

	// Baseline: store error MUST abort scan, surface the error, reap 0 sandboxes, and leave sandbox alive!
	serr, reaped, alive := runCase(t, false)
	if !errors.Is(serr, injectedErr) {
		t.Fatalf("fail-closed FAILURE: expected ScanOrphanSandboxesOnce to return %v, got %v", injectedErr, serr)
	}
	if reaped != 0 || !alive {
		t.Fatalf("fail-closed FAILURE: expected 0 reaped and sandbox alive, got reaped=%d alive=%v", reaped, alive)
	}

	// Mutant: swallowing the store error MUST cause the scan to succeed and wrongly reap the sandbox!
	mErr, mReaped, mAlive := runCase(t, true)
	if mErr != nil || mReaped != 1 || mAlive {
		t.Fatalf("fail-closed MUTANT FAILED TO TRIGGER: expected err=nil reaped=1 alive=false, got err=%v reaped=%d alive=%v", mErr, mReaped, mAlive)
	}
}
