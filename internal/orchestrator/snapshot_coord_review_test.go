package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type reviewControllableDriver struct {
	*fakedriver.Driver

	mu             sync.Mutex
	blockManifest  bool
	manifestWaitCh chan struct{}
	manifestHitCh  chan struct{}
	failSnapshots  atomic.Bool
	failPTYOpen    atomic.Bool
	manifestCount  atomic.Int64
	downloadCount  atomic.Int64
	destroyCount   atomic.Int64
	snapBeforeDest atomic.Bool
}

func newReviewControllableDriver(t *testing.T) *reviewControllableDriver {
	t.Helper()
	base, err := fakedriver.New(fakedriver.Config{
		DriverName:      "fake-review-drv",
		IsolationLevels: []string{"I3"},
	})
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	t.Cleanup(func() { _ = base.Close() })
	return &reviewControllableDriver{
		Driver:        base,
		manifestHitCh: make(chan struct{}, 16),
	}
}

// Close is a no-op on the wrapper so severing daemon #1's stdio transport simulates a
// real daemon SIGKILL where the remote cloud sandbox stays alive for daemon #2 to attach.
func (d *reviewControllableDriver) Close() error { return nil }

func (d *reviewControllableDriver) setBlockManifest(block bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if block {
		if !d.blockManifest {
			d.blockManifest = true
			d.manifestWaitCh = make(chan struct{})
		}
		return
	}
	if d.blockManifest {
		d.blockManifest = false
		if d.manifestWaitCh != nil {
			close(d.manifestWaitCh)
			d.manifestWaitCh = nil
		}
	}
}

func (d *reviewControllableDriver) waitIfBlocked(ctx context.Context) error {
	d.mu.Lock()
	blocked := d.blockManifest
	ch := d.manifestWaitCh
	d.mu.Unlock()
	if !blocked || ch == nil {
		return nil
	}
	select {
	case d.manifestHitCh <- struct{}{}:
	default:
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *reviewControllableDriver) FSManifest(ctx context.Context, req sandboxdriver.FSManifestReq) (sandboxdriver.FSManifestResp, error) {
	if err := d.waitIfBlocked(ctx); err != nil {
		return sandboxdriver.FSManifestResp{}, err
	}
	d.manifestCount.Add(1)
	if d.failSnapshots.Load() {
		return sandboxdriver.FSManifestResp{}, errors.New("injected fs.manifest failure")
	}
	return d.Driver.FSManifest(ctx, req)
}

func (d *reviewControllableDriver) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	if err := d.waitIfBlocked(ctx); err != nil {
		return sandboxdriver.FSDownloadResp{}, err
	}
	d.downloadCount.Add(1)
	if d.failSnapshots.Load() {
		return sandboxdriver.FSDownloadResp{}, errors.New("injected fs.download failure")
	}
	return d.Driver.FSDownload(ctx, req)
}

func (d *reviewControllableDriver) PTYOpen(ctx context.Context, req sandboxdriver.PTYOpenReq, n sandboxdriver.Notifier) (sandboxdriver.PTYOpenResp, error) {
	if d.failPTYOpen.Load() {
		return sandboxdriver.PTYOpenResp{}, errors.New("injected pty.open failure")
	}
	return d.Driver.PTYOpen(ctx, req, n)
}

func (d *reviewControllableDriver) DestroySandbox(ctx context.Context, req sandboxdriver.DestroySandboxReq) (sandboxdriver.DestroySandboxResp, error) {
	if d.manifestCount.Load() > 0 {
		d.snapBeforeDest.Store(true)
	}
	d.destroyCount.Add(1)
	return d.Driver.DestroySandbox(ctx, req)
}

func initReviewGitRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "src", "app.go"), []byte("package app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-q", "-m", "initial")
	return repo
}

type connectedReviewProvider struct {
	prov   *remote.Provider
	cli    *sandboxdriver.Client
	cancel context.CancelFunc
	done   chan struct{}
	c2sW   *io.PipeWriter
	s2cR   *io.PipeReader
}

func connectReviewProvider(t *testing.T, handler sandboxdriver.Handler) *connectedReviewProvider {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	drvSrv := sandboxdriver.NewServer(handler)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = drvSrv.Serve(srvCtx, c2sR, s2cW)
	}()
	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		srvCancel()
		_ = c2sW.Close()
		_ = s2cR.Close()
		<-done
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	prov, err := remote.NewProviderWithClient(remote.Config{
		Name:             "fake-remote",
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     200 * time.Millisecond,
	}, cli)
	if err != nil {
		_ = cli.Close()
		srvCancel()
		_ = c2sW.Close()
		_ = s2cR.Close()
		<-done
		t.Fatalf("NewProviderWithClient: %v", err)
	}
	return &connectedReviewProvider{
		prov:   prov,
		cli:    cli,
		cancel: srvCancel,
		done:   done,
		c2sW:   c2sW,
		s2cR:   s2cR,
	}
}

// closeTransportOnly closes the client/server pipes WITHOUT destroying live sandboxes
// on the underlying fakedriver (simulating a hard SIGKILL of daemon #1 while remote pods remain alive!).
func (cp *connectedReviewProvider) closeTransportOnly() {
	cp.cancel()
	_ = cp.c2sW.Close()
	_ = cp.s2cR.Close()
	<-cp.done
}

func newReviewOrchestratorUnstarted(
	t *testing.T,
	ds *store.DaemonStore,
	tmpDir string,
	shadowDir, privDir string,
	remProv *remote.Provider,
	mut func(*Config),
) *Orchestrator {
	t.Helper()
	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bundleStore.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bundleStore.Close(context.Background()) })

	idx, err := spec.NewIndex(filepath.Join(tmpDir, "specs"))
	if err != nil {
		t.Fatalf("spec.NewIndex: %v", err)
	}
	cfg := Config{
		Store:                       ds,
		Driver:                      NewLocalPlacementDriver(ds, tmpDir),
		SpecIndex:                   idx,
		Descriptors:                 spec.DefaultDescriptorCatalog(),
		RuntimeIsolation:            "I2",
		TickInterval:                30 * time.Millisecond,
		BundleStore:                 bundleStore,
		MemoryRootDir:               filepath.Join(tmpDir, "memory"),
		DefaultRemoteDriver:         "fake-remote",
		RemoteIdleTimeout:           10 * time.Minute,
		AsyncSnapshotRetryBase:      5 * time.Second,
		AsyncSnapshotRetryMax:       10 * time.Second,
		SnapshotCoverageWaitTimeout: 15 * time.Second,
		MaxConcurrentShellsPerAgent: 2,
		RemoteDrivers: []RemoteDriverConfig{
			{
				Name:                       "fake-remote",
				Provider:                   remProv,
				MinIsolation:               "I3",
				AllowUnenforcedDeniedPaths: true,
			},
		},
		ProcAlive:        func(pid int, _ uint64) bool { return pid == 999999 },
		SessionProcAlive: func(string) bool { return false },
	}
	if mut != nil {
		mut(&cfg)
	}
	orch, err := New(cfg)
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	return orch
}

func newReviewOrchestrator(
	t *testing.T,
	ds *store.DaemonStore,
	tmpDir string,
	shadowDir, privDir string,
	remProv *remote.Provider,
	mut func(*Config),
) (*Orchestrator, context.CancelFunc) {
	t.Helper()
	orch := newReviewOrchestratorUnstarted(t, ds, tmpDir, shadowDir, privDir, remProv, mut)
	ctx, cancel := context.WithCancel(context.Background())
	orch.Start(ctx)
	dl := time.Now().Add(10 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(dl) {
			cancel()
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return orch, cancel
}

func runB1CrashBeforeVerify(t *testing.T, skipPersistMarker bool, killSandboxBeforeRestart bool) (hasCrashFile bool, workLost bool, workLostKind string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	tmp := t.TempDir()
	shadowDir := filepath.Join(tmp, "shadows")
	privDir := filepath.Join(tmp, "objects")
	repo := initReviewGitRepo(t)

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	sharedDrv := newReviewControllableDriver(t)
	conn1 := connectReviewProvider(t, sharedDrv)

	orch1, cancel1 := newReviewOrchestrator(t, ds, tmp, shadowDir, privDir, conn1.prov, nil)
	orch1.testMutantSkipPersistPending = skipPersistMarker

	spawned, err := orch1.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "b1-crash-agent",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	// Warm up sandbox and verify initial snapshot clears snapshot_pending.
	if _, err := orch1.ExecAgent(ctx, ExecAgentRequest{
		AgentID: agID,
		Command: "true",
	}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if _, err := orch1.DiffAgentWorkspace(ctx, agID); err != nil {
		t.Fatalf("warmup DiffAgentWorkspace: %v", err)
	}
	envAfterWarm, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(after warm): %v", err)
	}
	if envAfterWarm.SnapshotPending {
		t.Fatalf("expected SnapshotPending=false after verified warmup snapshot")
	}

	// Drain any stale hit signals and block fs.manifest on the driver so orch1's async
	// snapshot worker deterministically parks before completing verification.
	for {
		select {
		case <-sharedDrv.manifestHitCh:
		default:
			goto drained
		}
	}
drained:
	sharedDrv.setBlockManifest(true)
	if _, err := orch1.ExecAgent(ctx, ExecAgentRequest{
		AgentID: agID,
		Command: "printf 'survived-daemon-crash\\n' > src/crash_survive.txt",
	}); err != nil {
		t.Fatalf("mutating ExecAgent: %v", err)
	}

	// Verify durable B1 marker in SQLite IMMEDIATELY after ExecAgent returns!
	envPending, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(after exec): %v", err)
	}
	if !skipPersistMarker && !envPending.SnapshotPending {
		t.Fatalf("B1 violated: expected SnapshotPending=true in SQLite before ExecAgent returned")
	}
	if skipPersistMarker && envPending.SnapshotPending {
		t.Fatalf("mutant hook expected SnapshotPending=false")
	}

	// Wait until orch1's async worker actually entered FSManifest (still blocked & unverified).
	select {
	case <-sharedDrv.manifestHitCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for orch1 async worker to start FSManifest")
	}

	// Simulate HARD daemon crash (SIGKILL / failover):
	// Release orch1's SQLite leader lease FIRST so orch1's parked async worker cannot write
	// degraded state or a snapshot once its transport is severed, then cancel orch1 and sever
	// its driver transport WITHOUT calling orch1.Stop() (so shutdownRemoteSandboxes never runs
	// and the remote sandbox stays alive on sharedDrv!).
	sbID := envPending.SandboxID
	if err := orch1.leader.Release(); err != nil {
		t.Fatalf("orch1 leader.Release: %v", err)
	}
	cancel1()
	conn1.closeTransportOnly()
	// Unblock so orch1's dead goroutine exits cleanly without lingering in -race, AFTER
	// its transport & leader lease are already gone (so orch1 CANNOT write any snapshot or state!).
	sharedDrv.setBlockManifest(false)
	orch1.wg.Wait()

	// Verify orch1's dead worker did not mutate persisted environment state after crash.
	envPreRestart, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(pre-restart): %v", err)
	}
	if envPreRestart.State != "running" {
		t.Fatalf("expected pre-restart env.State=%q after hard crash, got %q (last_err=%q)", "running", envPreRestart.State, envPreRestart.LastError)
	}
	if envPreRestart.SnapshotPending != !skipPersistMarker {
		t.Fatalf("expected pre-restart SnapshotPending=%v, got %v", !skipPersistMarker, envPreRestart.SnapshotPending)
	}

	if killSandboxBeforeRestart {
		if _, err := sharedDrv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: sbID}); err != nil {
			t.Fatalf("kill sandbox before restart: %v", err)
		}
	}

	// Reset counters to observe orch2's startup reconciliation cleanly.
	sharedDrv.manifestCount.Store(0)
	sharedDrv.destroyCount.Store(0)
	sharedDrv.snapBeforeDest.Store(false)

	// Start brand-new Orchestrator #2 against the SAME SQLite store & SAME live fakedriver!
	conn2 := connectReviewProvider(t, sharedDrv)
	t.Cleanup(func() {
		_ = conn2.prov.Close()
		conn2.closeTransportOnly()
	})
	orch2, cancel2 := newReviewOrchestrator(t, ds, tmp, shadowDir, privDir, conn2.prov, nil)
	t.Cleanup(func() {
		cancel2()
		orch2.Stop()
	})

	envAfterRestart, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(after restart): %v", err)
	}
	if envAfterRestart.SnapshotPending {
		t.Fatalf("expected SnapshotPending cleared after startup reconcile, got true")
	}

	if !killSandboxBeforeRestart && !skipPersistMarker {
		if sharedDrv.manifestCount.Load() == 0 || sharedDrv.destroyCount.Load() == 0 || !sharedDrv.snapBeforeDest.Load() {
			t.Fatalf("B1 violated: orch2 did not snapshot before destroying live sandbox (manifestCount=%d destroyCount=%d snapBeforeDest=%v)",
				sharedDrv.manifestCount.Load(), sharedDrv.destroyCount.Load(), sharedDrv.snapBeforeDest.Load())
		}
	}
	if !killSandboxBeforeRestart && skipPersistMarker {
		// Mutant check: confirm orch2 actually saw the live sandbox and destroyed it WITHOUT snapshotting!
		if sharedDrv.destroyCount.Load() == 0 || sharedDrv.manifestCount.Load() != 0 {
			t.Fatalf("mutant setup unexpected: expected destroy without snapshot, got manifestCount=%d destroyCount=%d",
				sharedDrv.manifestCount.Load(), sharedDrv.destroyCount.Load())
		}
	}

	diffRep, err := orch2.DiffAgentWorkspace(ctx, agID)
	if err != nil {
		t.Fatalf("orch2.DiffAgentWorkspace: %v", err)
	}
	for _, ch := range diffRep.Changes {
		if ch.Path == "src/crash_survive.txt" {
			hasCrashFile = true
			break
		}
	}
	if hasCrashFile {
		if _, err := orch2.PromoteAgentWorkspace(ctx, agID, PromoteWorkspaceReq{
			TargetRef: "yoke/b1-crash-recovered",
		}); err != nil {
			t.Fatalf("orch2.PromoteAgentWorkspace: %v", err)
		}
	}
	return hasCrashFile, envAfterRestart.WorkLost, envAfterRestart.WorkLostKind
}

// TestAsyncSnapshotCoord_B1_CrashBeforeVerifySnapshotsOnRestart pins B1:
// an exec followed by a hard daemon crash BEFORE the async snapshot worker verifies
// MUST be caught by durable snapshot_pending=1 so the restarted orchestrator snapshots
// the live sandbox BEFORE destroying it, preserving src/crash_survive.txt in diff & promote.
// Set YOKE_TEST_B1_MUTANT=1 to run with the mutant that drops snapshot_pending (MUST FAIL!).
func TestAsyncSnapshotCoord_B1_CrashBeforeVerifySnapshotsOnRestart(t *testing.T) {
	mutant := os.Getenv("YOKE_TEST_B1_MUTANT") == "1"
	hasFile, _, _ := runB1CrashBeforeVerify(t, mutant, false)
	if !hasFile {
		t.Fatalf("B1 FAILURE: src/crash_survive.txt was LOST across daemon crash before async snapshot verified (mutant=%v)", mutant)
	}
}

// TestAsyncSnapshotCoord_B1_CrashBeforeVerifyDeadSandboxRecordsWorkLost pins the B1
// dead-sandbox branch: if the sandbox itself died before startup reconcile could snapshot
// a pending exec, startup reconcile MUST record work_lost=true (kind="crash_unsnapshotted").
func TestAsyncSnapshotCoord_B1_CrashBeforeVerifyDeadSandboxRecordsWorkLost(t *testing.T) {
	_, workLost, kind := runB1CrashBeforeVerify(t, false, true)
	if !workLost || kind != "crash_unsnapshotted" {
		t.Fatalf("expected work_lost=true kind=crash_unsnapshotted when sandbox died with snapshot_pending=1, got workLost=%v kind=%q", workLost, kind)
	}
}

// TestAsyncSnapshotCoord_B1_MutantDropsPendingMarkerLosesWork directly proves the B1
// test is non-vacuous: dropping the durable snapshot_pending marker causes the exact
// crash-before-verify scenario to destroy the sandbox and LOSE src/crash_survive.txt!
func TestAsyncSnapshotCoord_B1_MutantDropsPendingMarkerLosesWork(t *testing.T) {
	hasFile, _, _ := runB1CrashBeforeVerify(t, true, false)
	if hasFile {
		t.Fatalf("expected mutant (without durable snapshot_pending) to lose src/crash_survive.txt on restart, but it unexpectedly survived")
	}
}

const (
	// s1ProgressStallLimit bounds how long waitForS1SnapshotCoverage tolerates zero
	// observable coordinator state or coverage change before treating a worker as wedged.
	// Exceeds shellExecSnapshotTimeout (30s) so a slow-but-live snapshot under host load
	// is bounded by its own production snapshot timeout first.
	s1ProgressStallLimit = 60 * time.Second
	// s1ProgressIterHardCap caps a single S1 wait iteration as a last-resort backstop.
	s1ProgressIterHardCap = 5 * time.Minute
	// s1ProgressTotalHardCap caps the full 40-iteration S1 loop so healthy slow runs
	// under heavy host load are never cut off by a short fixed total budget.
	s1ProgressTotalHardCap = 15 * time.Minute
)

// waitForS1SnapshotCoverage waits on coordinator change broadcasts until agentID's
// CoveredSeq reaches targetSeq. It deliberately does NOT call the production kick
// safety net so a dropped kick is observable rather than masked.
//
// Invariants enforced:
//   - Progress-driven: healthy in-flight snapshots re-arm stallLimit on every observable
//     coordinator state or coverage change, bounded by iterHardCap and totalHardCap.
//   - Lost-wakeup fail-fast: fails immediately when the coordinator is observed
//     idle/stranded with CoveredSeq < targetSeq (no worker, no pending turn, no active
//     turn, not degraded).
//   - Unrecoverable state fail-fast: fails immediately when the coordinator is missing
//     or closed, degraded with no worker/retry timer armed, or remains degraded across
//     a backoff retry without recovering.
func waitForS1SnapshotCoverage(
	orch *Orchestrator,
	agentID string,
	targetSeq uint64,
	iter int,
	stallLimit time.Duration,
	iterHardCap time.Duration,
	loopStart time.Time,
	totalHardCap time.Duration,
) error {
	if targetSeq == 0 {
		return fmt.Errorf("S1 iter %d: invalid targetSeq=0 (scheduleAsyncSnapshot refused or returned 0)", iter)
	}
	start := time.Now()
	lastProgress := start
	lastFP := ""
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	for {
		// Read turnInFlightBefore BEFORE RemoteSnapshotStateAndChanged so observing
		// !turnInFlightBefore && !orch.isInFlight(agentID) cannot tear against a turn
		// clearing inFlight right before kicking.
		turnInFlightBefore := orch.isInFlight(agentID)
		st, ch := orch.RemoteSnapshotStateAndChanged(agentID)
		if st.CoveredSeq >= targetSeq {
			return nil
		}
		if ch == nil {
			return fmt.Errorf("S1 iter %d: snapshot coordinator missing with covered=%d < target=%d (state=%+v)",
				iter, st.CoveredSeq, targetSeq, st)
		}
		if st.Closed {
			return fmt.Errorf("S1 iter %d: snapshot coordinator closed with covered=%d < target=%d (state=%+v)",
				iter, st.CoveredSeq, targetSeq, st)
		}
		// Lost-wakeup invariant: no worker, no pending turn, no turn in flight, no backoff:
		// nothing can ever advance coverage, whether or not a follow-up is still marked queued
		// (a stranded queue). RemoteSnapshotStateAndChanged reads every coordinator field under
		// one lock, so this check cannot observe a torn (inFlight, queued, covered) combination.
		if !st.InFlight && !st.TurnPending && st.DegradedSince.IsZero() && !turnInFlightBefore && !orch.isInFlight(agentID) {
			return fmt.Errorf("S1 lost wakeup on iter %d: coordinator idle/stranded with covered=%d < target=%d (state=%+v)",
				iter, st.CoveredSeq, targetSeq, st)
		}
		// Degraded without recovery: either no worker/retry timer is armed to recover,
		// or a backoff retry already failed without clearing degraded posture.
		if !st.DegradedSince.IsZero() {
			if !st.InFlight && !st.TurnPending && !st.HasRetryTimer && !turnInFlightBefore && !orch.isInFlight(agentID) {
				return fmt.Errorf("S1 iter %d: snapshot coordinator degraded with no retry armed (covered=%d < target=%d, state=%+v)",
					iter, st.CoveredSeq, targetSeq, st)
			}
			if st.RetryCount >= 2 {
				return fmt.Errorf("S1 iter %d: snapshot coordinator remained degraded without recovery (covered=%d < target=%d, state=%+v)",
					iter, st.CoveredSeq, targetSeq, st)
			}
		}

		fp := fmt.Sprintf("mut=%d|cov=%d|inf=%v|q=%v|qseq=%d|tp=%v|rt=%v|rc=%d|deg=%v|lease=%v|closed=%v",
			st.MutationSeq, st.CoveredSeq, st.InFlight, st.Queued, st.QueuedSeq,
			st.TurnPending, st.HasRetryTimer, st.RetryCount, !st.DegradedSince.IsZero(), st.HasLease, st.Closed)
		if fp != lastFP {
			lastFP = fp
			lastProgress = time.Now()
		}
		if time.Since(lastProgress) >= stallLimit {
			return fmt.Errorf("S1 iter %d: snapshot coordinator made no progress for %v (covered=%d < target=%d, state=%+v)",
				iter, stallLimit, st.CoveredSeq, targetSeq, st)
		}
		if time.Since(start) >= iterHardCap {
			return fmt.Errorf("S1 iter %d: exceeded per-iteration hard cap %v (covered=%d < target=%d, state=%+v)",
				iter, iterHardCap, st.CoveredSeq, targetSeq, st)
		}
		if totalHardCap > 0 && !loopStart.IsZero() && time.Since(loopStart) >= totalHardCap {
			return fmt.Errorf("S1 iter %d: exceeded total hard cap %v after %s (covered=%d < target=%d, state=%+v)",
				iter, totalHardCap, time.Since(loopStart).Truncate(time.Millisecond), st.CoveredSeq, targetSeq, st)
		}

		select {
		case <-ch:
		case <-ticker.C:
		}
	}
}

// TestAsyncSnapshotCoord_S1_NoLostWakeupAgainstConcurrentClearInFlight pins S1:
// racing scheduleAsyncSnapshot against clearInFlight + kickQueuedAsyncSnapshotIfAny
// across 40 iterations must NEVER strand a queued snapshot with no worker and a stuck lease.
func TestAsyncSnapshotCoord_S1_NoLostWakeupAgainstConcurrentClearInFlight(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), s1ProgressTotalHardCap+time.Minute)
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "s1-wakeup-agent",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	// Materialize sandbox.
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}
	sbID := orch.LiveRemoteSandboxID(agID)

	// Hammer concurrent (markInFlight -> clearInFlight + kick) vs scheduleAsyncSnapshot!
	loopStart := time.Now()
	for i := 0; i < 40; i++ {
		orch.markInFlight(agID)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			orch.clearInFlight(agID)
			orch.kickQueuedAsyncSnapshotIfAny(agID)
		}()
		var seq uint64
		go func(iter int) {
			defer wg.Done()
			seq = orch.scheduleAsyncSnapshot(agID, sbID, sbID, fmt.Sprintf("s1-iter-%d", iter))
		}(i)
		wg.Wait()

		if err := waitForS1SnapshotCoverage(orch, agID, seq, i, s1ProgressStallLimit, s1ProgressIterHardCap, loopStart, s1ProgressTotalHardCap); err != nil {
			t.Fatal(err)
		}
	}
	st := orch.RemoteSnapshotState(agID)
	if st.HasLease || st.InFlight || st.Queued || st.CoveredSeq < st.MutationSeq {
		t.Fatalf("S1 expected clean idle state with lease released, got %+v", st)
	}
}

// TestAsyncSnapshotCoord_S1ProgressWaiterFailFast verifies that waitForS1SnapshotCoverage
// fails fast on lost-wakeup, closed/missing, and degraded-without-recovery states, and
// bounds genuinely wedged workers at stallLimit rather than hanging until hard cap.
func TestAsyncSnapshotCoord_S1ProgressWaiterFailFast(t *testing.T) {
	ParallelTest(t)

	newTestCoordOrch := func(agID string, initFn func(*remoteSnapshotCoord)) (*Orchestrator, *remoteSnapshotCoord) {
		c := newRemoteSnapshotCoord(agID)
		if initFn != nil {
			initFn(c)
		}
		orch := &Orchestrator{
			inFlight:       make(map[string]struct{}),
			snapshotCoords: map[string]*remoteSnapshotCoord{agID: c},
		}
		return orch, c
	}

	assertFastFail := func(t *testing.T, err error, wantSubstr string) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected immediate failure containing %q, got nil", wantSubstr)
		}
		if strings.Contains(err.Error(), "made no progress") || strings.Contains(err.Error(), "hard cap") {
			t.Fatalf("waiter hit stall/hard-cap instead of failing fast: %v", err)
		}
		if !strings.Contains(err.Error(), wantSubstr) {
			t.Fatalf("unexpected error %q, want substring %q", err.Error(), wantSubstr)
		}
	}

	t.Run("lost_wakeup_stranded_queue", func(t *testing.T) {
		orch, _ := newTestCoordOrch("ag-s1", func(c *remoteSnapshotCoord) {
			c.mutationSeq = 5
			c.coveredSeq = 4
			c.queued = true
			c.queuedSeq = 5
		})
		err := waitForS1SnapshotCoverage(orch, "ag-s1", 5, 3, s1ProgressStallLimit, s1ProgressIterHardCap, time.Now(), s1ProgressTotalHardCap)
		assertFastFail(t, err, "S1 lost wakeup")
	})

	t.Run("lost_wakeup_idle_uncovered", func(t *testing.T) {
		orch, _ := newTestCoordOrch("ag-s1", func(c *remoteSnapshotCoord) {
			c.mutationSeq = 5
			c.coveredSeq = 4
		})
		err := waitForS1SnapshotCoverage(orch, "ag-s1", 5, 3, s1ProgressStallLimit, s1ProgressIterHardCap, time.Now(), s1ProgressTotalHardCap)
		assertFastFail(t, err, "S1 lost wakeup")
	})

	t.Run("closed_coordinator", func(t *testing.T) {
		orch, _ := newTestCoordOrch("ag-s1", func(c *remoteSnapshotCoord) {
			c.mutationSeq = 5
			c.coveredSeq = 4
			c.inFlight = true
			c.closed = true
		})
		err := waitForS1SnapshotCoverage(orch, "ag-s1", 5, 3, s1ProgressStallLimit, s1ProgressIterHardCap, time.Now(), s1ProgressTotalHardCap)
		assertFastFail(t, err, "coordinator closed")
	})

	t.Run("missing_coordinator", func(t *testing.T) {
		orch := &Orchestrator{
			inFlight:       make(map[string]struct{}),
			snapshotCoords: make(map[string]*remoteSnapshotCoord),
		}
		err := waitForS1SnapshotCoverage(orch, "ag-missing", 5, 3, s1ProgressStallLimit, s1ProgressIterHardCap, time.Now(), s1ProgressTotalHardCap)
		assertFastFail(t, err, "coordinator missing")
	})

	t.Run("degraded_no_retry_armed", func(t *testing.T) {
		orch, _ := newTestCoordOrch("ag-s1", func(c *remoteSnapshotCoord) {
			c.mutationSeq = 5
			c.coveredSeq = 4
			c.degradedSince = time.Now()
			c.lastErr = "sandbox untracked"
			c.retryCount = 1
		})
		err := waitForS1SnapshotCoverage(orch, "ag-s1", 5, 3, s1ProgressStallLimit, s1ProgressIterHardCap, time.Now(), s1ProgressTotalHardCap)
		assertFastFail(t, err, "degraded with no retry armed")
	})

	t.Run("degraded_without_recovery", func(t *testing.T) {
		rt := time.NewTimer(time.Hour)
		defer rt.Stop()
		orch, _ := newTestCoordOrch("ag-s1", func(c *remoteSnapshotCoord) {
			c.mutationSeq = 5
			c.coveredSeq = 4
			c.degradedSince = time.Now()
			c.lastErr = "persistent outage"
			c.retryCount = 2
			c.retryTimer = rt
		})
		err := waitForS1SnapshotCoverage(orch, "ag-s1", 5, 3, s1ProgressStallLimit, s1ProgressIterHardCap, time.Now(), s1ProgressTotalHardCap)
		assertFastFail(t, err, "degraded without recovery")
	})

	t.Run("wedged_worker_hits_stall_limit", func(t *testing.T) {
		orch, _ := newTestCoordOrch("ag-s1", func(c *remoteSnapshotCoord) {
			c.mutationSeq = 5
			c.coveredSeq = 4
			c.inFlight = true
		})
		err := waitForS1SnapshotCoverage(orch, "ag-s1", 5, 3, 60*time.Millisecond, 30*time.Second, time.Now(), 30*time.Second)
		if err == nil || !strings.Contains(err.Error(), "made no progress") {
			t.Fatalf("expected stall limit error, got: %v", err)
		}
	})

	t.Run("progress_broadcast_completes_coverage", func(t *testing.T) {
		orch, c := newTestCoordOrch("ag-s1", func(c *remoteSnapshotCoord) {
			c.mutationSeq = 5
			c.coveredSeq = 3
			c.inFlight = true
		})
		done := make(chan error, 1)
		go func() {
			done <- waitForS1SnapshotCoverage(orch, "ag-s1", 5, 3, s1ProgressStallLimit, s1ProgressIterHardCap, time.Now(), s1ProgressTotalHardCap)
		}()
		c.mu.Lock()
		c.coveredSeq = 4
		c.broadcastLocked()
		c.mu.Unlock()

		c.mu.Lock()
		c.coveredSeq = 5
		c.inFlight = false
		c.broadcastLocked()
		c.mu.Unlock()

		if err := <-done; err != nil {
			t.Fatalf("expected coverage completion after progress broadcasts, got: %v", err)
		}
	})
}

// TestAsyncSnapshotCoord_S2_TerminateDrainsAsyncWorkerNoDoubleSnapshotNoDegradedOverwrite pins S2:
// Terminate with an open remote shell and an in-flight failing async snapshot worker MUST:
//  1. Close the shell with skipSnapshot=true (no redundant async snapshot triggered by Terminate).
//  2. Drain/stop the in-flight async snapshot worker BEFORE snapshotBeforeTerminate & reap.
//  3. Never allow the dying async worker to overwrite env.State="sleeping" with "degraded".
func TestAsyncSnapshotCoord_S2_TerminateDrainsAsyncWorkerNoDoubleSnapshotNoDegradedOverwrite(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "s2-terminate-agent",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	// Materialize & open an interactive shell on the agent.
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}
	sh, err := orch.OpenAgentShell(ctx, OpenShellRequest{AgentID: agID, Cols: 80, Rows: 24}, ShellCallbacks{})
	if err != nil {
		t.Fatalf("OpenAgentShell: %v", err)
	}
	defer func() { _, _, _ = sh.Close("test_cleanup") }()

	// Start an in-flight async snapshot that blocks and will FAIL when unblocked!
	drv.setBlockManifest(true)
	drv.failSnapshots.Store(true)
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo s2 > src/s2.txt"}); err != nil {
		t.Fatalf("ExecAgent: %v", err)
	}
	select {
	case <-drv.manifestHitCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for async worker to enter FSManifest")
	}

	// Start Terminate concurrently while the failing async worker is in flight;
	// unblock the driver 30ms later (and clear failSnapshots right after the old worker errors
	// so snapshotBeforeTerminate succeeds cleanly!).
	termDone := make(chan error, 1)
	go func() {
		termDone <- orch.Terminate(ctx, agID)
	}()
	time.Sleep(40 * time.Millisecond)
	// First unblock so the dying async worker gets its injected failure while c.closed==true,
	// then allow Terminate's authoritative snapshotBeforeTerminate to succeed!
	drv.setBlockManifest(false)
	time.Sleep(20 * time.Millisecond)
	drv.failSnapshots.Store(false)

	if err := <-termDone; err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	// Give any stray goroutines a beat to settle; env MUST remain sleeping (NEVER degraded!).
	time.Sleep(50 * time.Millisecond)
	env, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if env.State != "sleeping" || env.SandboxID != "" {
		t.Fatalf("S2 violated: expected env state=sleeping and empty sandbox_id after Terminate, got state=%q sandbox_id=%q last_err=%q",
			env.State, env.SandboxID, env.LastError)
	}
}

// TestAsyncSnapshotCoord_S3_LiveIDMissingAndMismatchExplicitDegradedNoFalseCoverage pins S3:
//  1. When liveID == "" (e.g. driver_lost / StateUnknown untracked a live sandbox), worker MUST NOT
//     advance coveredSeq or clear snapshot_pending; it must mark degraded & wake waiters immediately.
//  2. When liveID != curSbID (sandbox replaced before verify), worker MUST NOT silently return
//     holding the lease and stalling waitForSnapshotCoverage for 30s; it must mark degraded
//     explicitly and wake waiters immediately!
func TestAsyncSnapshotCoord_S3_LiveIDMissingAndMismatchExplicitDegradedNoFalseCoverage(t *testing.T) {
	ParallelTest(t)
	for _, tc := range []string{"liveID_empty", "liveID_mismatch"} {
		t.Run(tc, func(t *testing.T) {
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
			orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
				cfg.SnapshotCoverageWaitTimeout = 10 * time.Second
				cfg.AsyncSnapshotRetryBase = 30 * time.Second
			})
			t.Cleanup(func() {
				ocancel()
				orch.Stop()
			})

			spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
				Name:       "s3-" + tc,
				SpecRef:    "worker",
				Harness:    "yoke-native",
				WorkDir:    repo,
				Remote:     true,
				DriverName: "fake-remote",
			})
			if err != nil {
				t.Fatalf("SpawnManagedAgent: %v", err)
			}
			agID := spawned.Detail.Agent.ID

			if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
				t.Fatalf("warmup ExecAgent: %v", err)
			}
			if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
				t.Fatalf("warmup coverage: %v", err)
			}
			origSbID := orch.LiveRemoteSandboxID(agID)

			// Simulate untracked (driver_lost) or replaced sandbox BEFORE scheduling next mutation.
			orch.mu.Lock()
			if tc == "liveID_empty" {
				delete(orch.remoteSandboxes, agID)
			} else {
				cp := *orch.remoteSandboxes[agID]
				cp.sandboxID = "sb-replaced-999"
				orch.remoteSandboxes[agID] = &cp
			}
			orch.mu.Unlock()

			seq := orch.scheduleAsyncSnapshot(agID, origSbID, origSbID, "s3 test mutation")

			t0 := time.Now()
			werr := orch.waitForSnapshotCoverage(ctx, agID, seq)
			elapsed := time.Since(t0)
			if !errors.Is(werr, ErrSnapshotDegraded) {
				t.Fatalf("S3(%s): expected ErrSnapshotDegraded immediately, got err=%v (elapsed=%s)", tc, werr, elapsed)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("S3(%s): waitForSnapshotCoverage stalled for %s (want immediate wakeup)", tc, elapsed)
			}

			st := orch.RemoteSnapshotState(agID)
			if st.CoveredSeq >= seq {
				t.Fatalf("S3(%s): worker falsely claimed coverage! coveredSeq=%d >= seq=%d", tc, st.CoveredSeq, seq)
			}
			env, err := ds.GetAgentEnvironment(agID)
			if err != nil {
				t.Fatalf("GetAgentEnvironment: %v", err)
			}
			if !env.SnapshotPending {
				t.Fatalf("S3(%s): durable SnapshotPending must remain true when sandbox is untracked/mismatched", tc)
			}
		})
	}
}

// TestAsyncSnapshotCoord_S4_RetryTimerNeverRacesStopWaitGroup pins S4:
// rapid degraded retry timers firing concurrently with Stop()'s o.wg.Wait() must NEVER
// race or panic under -race.
func TestAsyncSnapshotCoord_S4_RetryTimerNeverRacesStopWaitGroup(t *testing.T) {
	ParallelTest(t)
	for iter := 0; iter < 6; iter++ {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		tmp := t.TempDir()
		repo := initReviewGitRepo(t)
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			cancel()
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		drv := newReviewControllableDriver(t)
		conn := connectReviewProvider(t, drv)
		orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
			cfg.AsyncSnapshotRetryBase = 1 * time.Millisecond
			cfg.AsyncSnapshotRetryMax = 2 * time.Millisecond
		})

		spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
			Name:       fmt.Sprintf("s4-stop-race-%d", iter),
			SpecRef:    "worker",
			Harness:    "yoke-native",
			WorkDir:    repo,
			Remote:     true,
			DriverName: "fake-remote",
		})
		if err != nil {
			ocancel()
			orch.Stop()
			_ = conn.prov.Close()
			conn.closeTransportOnly()
			_ = ds.Close()
			cancel()
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		agID := spawned.Detail.Agent.ID
		if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
			t.Fatalf("warmup ExecAgent: %v", err)
		}
		if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
			t.Fatalf("warmup coverage: %v", err)
		}

		// Force failing snapshots with 1ms backoff timers firing continuously while Stop() runs!
		drv.failSnapshots.Store(true)
		if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo fail > src/fail.txt"}); err != nil {
			t.Fatalf("failing ExecAgent: %v", err)
		}
		// Let several 1ms retry timers arm and fire right as Stop() runs.
		time.Sleep(15 * time.Millisecond)

		ocancel()
		orch.Stop()
		_ = conn.prov.Close()
		conn.closeTransportOnly()
		_ = ds.Close()
		cancel()
	}
}

// TestAsyncSnapshotCoord_R1_ClosedCoordDoesNotClearPendingWhileLaterSeqUncovered pins R1:
// when seq1 is snapshotting, seq2 is queued, and the coordinator is closed (e.g. Stop() /
// shutdown) BEFORE seq2 runs, finishing seq1 MUST leave durable snapshot_pending=1 in SQLite!
// Set YOKE_TEST_R1_MUTANT=1 to drop the coveredSeq>=mutationSeq guard (MUST FAIL!).
func TestAsyncSnapshotCoord_R1_ClosedCoordDoesNotClearPendingWhileLaterSeqUncovered(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})
	if os.Getenv("YOKE_TEST_R1_MUTANT") == "1" {
		orch.testMutantDropR1ClosedGuard = true
	}

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "r1-closed-guard",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}

	// Block seq1 in FSManifest.
	drv.setBlockManifest(true)
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo one > src/r1_one.txt"}); err != nil {
		t.Fatalf("exec seq1: %v", err)
	}
	select {
	case <-drv.manifestHitCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for seq1 FSManifest")
	}

	// Queue seq2 while seq1 is still in flight.
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo two > src/r1_two.txt"}); err != nil {
		t.Fatalf("exec seq2: %v", err)
	}

	// Close the coordinator (simulating Stop/shutdown cancelAllSnapshotCoordTimers) BEFORE seq2 runs!
	orch.cancelAllSnapshotCoordTimers()
	// Unblock seq1 so seq1 finishes with coveredSeq < mutationSeq while c.closed == true!
	drv.setBlockManifest(false)

	dl := time.Now().Add(5 * time.Second)
	for orch.RemoteSnapshotState(agID).InFlight {
		if time.Now().After(dl) {
			t.Fatalf("seq1 worker did not exit")
		}
		time.Sleep(15 * time.Millisecond)
	}

	env, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if !env.SnapshotPending {
		t.Fatalf("R1 FAILURE: closed coordinator cleared snapshot_pending=0 even though seq2 was NOT covered (mutant=%v)",
			orch.testMutantDropR1ClosedGuard)
	}
}

// TestAsyncSnapshotCoord_R2_CrashMidExecSnapshotsOnRestart pins R2:
// snapshot_pending=1 MUST be persisted BEFORE ExecRun begins so a SIGKILL *during* a long-running
// exec leaves snapshot_pending=1 in SQLite and a restarted orchestrator snapshots BEFORE destroying,
// preserving the file written mid-exec!
// Set YOKE_TEST_R2_MUTANT=1 to skip pre-ExecRun persistence (MUST FAIL!).
func TestAsyncSnapshotCoord_R2_CrashMidExecSnapshotsOnRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	tmp := t.TempDir()
	shadowDir := filepath.Join(tmp, "shadows")
	privDir := filepath.Join(tmp, "objects")
	repo := initReviewGitRepo(t)

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	sharedDrv := newReviewControllableDriver(t)
	conn1 := connectReviewProvider(t, sharedDrv)
	orch1, cancel1 := newReviewOrchestrator(t, ds, tmp, shadowDir, privDir, conn1.prov, nil)
	mutant := os.Getenv("YOKE_TEST_R2_MUTANT") == "1"
	orch1.testMutantR2PendingAfterExec = mutant

	spawned, err := orch1.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "r2-mid-exec-crash",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	if _, err := orch1.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch1.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}

	// Start a long-running exec that writes src/mid_exec.txt immediately and then sleeps.
	markerFile := filepath.Join(t.TempDir(), "mid_exec_written")
	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		_, _ = orch1.ExecAgent(ctx, ExecAgentRequest{
			AgentID: agID,
			Command: fmt.Sprintf("printf 'mid-exec-survived\\n' > src/mid_exec.txt && touch %s && sleep 20", markerFile),
		})
	}()

	// Wait until the file is definitely written inside the sandbox while ExecRun is STILL running!
	dl := time.Now().Add(10 * time.Second)
	for {
		if _, serr := os.Stat(markerFile); serr == nil {
			break
		}
		if time.Now().After(dl) {
			t.Fatalf("mid-exec command never wrote markerFile")
		}
		time.Sleep(25 * time.Millisecond)
	}

	envMid, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(mid-exec): %v", err)
	}
	if !mutant && !envMid.SnapshotPending {
		t.Fatalf("R2 FAILURE: expected SnapshotPending=true in SQLite WHILE ExecRun is still running")
	}

	// Hard SIGKILL daemon #1 MID-EXEC (without calling Stop and before ExecRun finishes)!
	cancel1()
	_ = orch1.leader.Release()
	conn1.closeTransportOnly()
	orch1.wg.Wait()
	<-execDone

	sharedDrv.manifestCount.Store(0)
	sharedDrv.destroyCount.Store(0)
	sharedDrv.snapBeforeDest.Store(false)

	// Start fresh Daemon #2 on the SAME SQLite DB & SAME live fakedriver!
	conn2 := connectReviewProvider(t, sharedDrv)
	t.Cleanup(func() {
		_ = conn2.prov.Close()
		conn2.closeTransportOnly()
	})
	orch2, cancel2 := newReviewOrchestrator(t, ds, tmp, shadowDir, privDir, conn2.prov, nil)
	t.Cleanup(func() {
		cancel2()
		orch2.Stop()
	})

	diffRep, err := orch2.DiffAgentWorkspace(ctx, agID)
	if err != nil {
		t.Fatalf("orch2.DiffAgentWorkspace: %v", err)
	}
	found := false
	for _, ch := range diffRep.Changes {
		if ch.Path == "src/mid_exec.txt" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("R2 FAILURE: src/mid_exec.txt written during long-running exec was LOST on mid-exec daemon crash (mutant=%v, manifestCount=%d, destroyCount=%d)",
			mutant, sharedDrv.manifestCount.Load(), sharedDrv.destroyCount.Load())
	}
	if !sharedDrv.snapBeforeDest.Load() {
		t.Fatalf("R2 FAILURE: orch2 did not snapshot before destroying sandbox")
	}
}

// TestAsyncSnapshotCoord_R3_FailedPendingWriteFailsClosedBeforeMutation pins R3:
// if persisting snapshot_pending=1 fails, ExecAgent, OpenAgentShell, and turn start MUST
// fail closed BEFORE mutating the remote sandbox!
func TestAsyncSnapshotCoord_R3_FailedPendingWriteFailsClosedBeforeMutation(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "r3-fail-closed",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	// Materialize sandbox cleanly first.
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}

	// Inject persistent store error on snapshot_pending=true writes!
	orch.setTestSetPendingErrHook(func(_ string, pending bool) error {
		if pending {
			return errors.New("injected sqlite disk full on snapshot_pending=1")
		}
		return nil
	})

	// 1. ExecAgent MUST fail closed and NEVER write src/r3_must_not_exist.txt!
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{
		AgentID: agID,
		Command: "echo pwn > src/r3_must_not_exist.txt",
	}); err == nil {
		t.Fatalf("R3: expected ExecAgent to fail closed when snapshot_pending=1 write fails")
	}

	// 2. OpenAgentShell MUST fail closed and NEVER open a PTY!
	if sh, err := orch.OpenAgentShell(ctx, OpenShellRequest{AgentID: agID, Cols: 80, Rows: 24}, ShellCallbacks{}); err == nil {
		_, _, _ = sh.Close("unexpected")
		t.Fatalf("R3: expected OpenAgentShell to fail closed when snapshot_pending=1 write fails")
	}

	// Clear hook and confirm src/r3_must_not_exist.txt was NEVER created in the sandbox!
	orch.setTestSetPendingErrHook(nil)
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "test ! -e src/r3_must_not_exist.txt"}); err != nil {
		t.Fatalf("R3: refused ExecAgent still mutated sandbox! err=%v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("final coverage: %v", err)
	}
}

// TestAsyncSnapshotCoord_R4_ClearPendingIfCoveredNeverClobbersNewerExec pins R4:
// clearPendingIfCovered MUST NOT overwrite snapshot_pending=1 when a newer mutationSeq
// arrived or an exec is still active (as in shutdownRemoteSandboxes / snapshotBeforeTerminate).
func TestAsyncSnapshotCoord_R4_ClearPendingIfCoveredNeverClobbersNewerExec(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "r4-clear-guard",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}
	fence, ok := orch.leader.Fence()
	if !ok {
		t.Fatalf("expected leader fence")
	}
	env, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}

	// 1. Capture preSeq before a simulated late exec marks a newer mutation pending.
	preSeq := orch.captureMutationSeq(agID)
	newerSeq, err := orch.markRemoteMutationPending(agID)
	if err != nil {
		t.Fatalf("markRemoteMutationPending: %v", err)
	}
	if cleared := orch.clearPendingIfCovered(fence, agID, env.ID, preSeq); cleared {
		t.Fatalf("R4: clearPendingIfCovered(preSeq=%d) must NOT clear when newerSeq=%d is pending", preSeq, newerSeq)
	}
	envCheck, _ := ds.GetAgentEnvironment(agID)
	if !envCheck.SnapshotPending {
		t.Fatalf("R4: snapshot_pending was clobbered by stale clearPendingIfCovered")
	}

	// 2. Even with coveredSeq == newerSeq, an active in-flight exec MUST block clearing!
	orch.mu.Lock()
	orch.activeExecs[agID] = 1
	orch.mu.Unlock()
	if cleared := orch.clearPendingIfCovered(fence, agID, env.ID, newerSeq); cleared {
		t.Fatalf("R4: clearPendingIfCovered must NOT clear while activeExecs > 0")
	}
	envCheck, _ = ds.GetAgentEnvironment(agID)
	if !envCheck.SnapshotPending {
		t.Fatalf("R4: snapshot_pending was clobbered while activeExecs > 0")
	}

	// 3. Once activeExecs == 0 AND coveredSeq >= mutationSeq, clear succeeds!
	orch.mu.Lock()
	delete(orch.activeExecs, agID)
	orch.mu.Unlock()
	if cleared := orch.clearPendingIfCovered(fence, agID, env.ID, newerSeq); !cleared {
		t.Fatalf("R4: expected clearPendingIfCovered to succeed once covered and activeExecs==0")
	}
	envCheck, _ = ds.GetAgentEnvironment(agID)
	if envCheck.SnapshotPending {
		t.Fatalf("R4: expected snapshot_pending=false after clean clearPendingIfCovered")
	}
}

// TestAsyncSnapshotCoord_R5_TerminateEarlyReturnPreservesOpenShellAndPending pins R5:
// if Terminate returns early (e.g. agent is held), open shells MUST NOT be closed with
// skipSnapshot=true and durable snapshot_pending MUST remain set!
func TestAsyncSnapshotCoord_R5_TerminateEarlyReturnPreservesOpenShellAndPending(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "r5-term-early-return",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}

	sh, err := orch.OpenAgentShell(ctx, OpenShellRequest{AgentID: agID, Cols: 80, Rows: 24}, ShellCallbacks{})
	if err != nil {
		t.Fatalf("OpenAgentShell: %v", err)
	}
	defer func() { _, _, _ = sh.Close("test_done") }()

	// Hold the agent so Terminate returns early at checkNotHeld!
	orch.mu.Lock()
	orch.held[agID] = struct{}{}
	orch.mu.Unlock()
	defer func() {
		orch.mu.Lock()
		delete(orch.held, agID)
		orch.mu.Unlock()
	}()

	if err := orch.Terminate(ctx, agID); !errors.Is(err, store.ErrAgentHeld) {
		t.Fatalf("expected ErrAgentHeld from Terminate on held agent, got: %v", err)
	}
	orch.mu.Lock()
	activeShellCount := len(orch.activeShells[agID])
	orch.mu.Unlock()
	if activeShellCount == 0 {
		t.Fatalf("R5 violated: Terminate early return closed an active open shell!")
	}
	env, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if !env.SnapshotPending {
		t.Fatalf("R5 violated: expected SnapshotPending=true to remain set while shell is open")
	}
}

// TestAsyncSnapshotCoord_R6_EnsureRecordsWorkLostOnDeadPendingSandboxAndResetsOnReplace pins R6:
// when ensureRemoteSandboxForTurn encounters a dead/not-found sandbox with snapshot_pending=1,
// it MUST record work_lost=true (crash_unsnapshotted) and cleanly reset snapshot_pending=0 on
// the replacement sandbox once bound!
func TestAsyncSnapshotCoord_R6_EnsureRecordsWorkLostOnDeadPendingSandboxAndResetsOnReplace(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "r6-dead-replace",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}

	// Mark snapshot_pending=1, then destroy the remote sandbox out-of-band so it vanishes!
	if _, err := orch.markRemoteMutationPending(agID); err != nil {
		t.Fatalf("markRemoteMutationPending: %v", err)
	}
	oldSbID := orch.LiveRemoteSandboxID(agID)
	if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: oldSbID}); err != nil {
		t.Fatalf("out-of-band DestroySandbox: %v", err)
	}

	// Call ensureRemoteSandboxForTurn directly (as a new turn/exec does) -> must record
	// work_lost=true (crash_unsnapshotted) for the dead sandbox and bind replacement with pending=false!
	fence, _ := orch.leader.Fence()
	agt, _ := ds.GetAgent(agID)
	envBefore, _ := ds.GetAgentEnvironment(agID)
	adp, _ := orch.cfg.Driver.AdapterFor(agt.Harness)
	newLR, err := orch.ensureRemoteSandboxForTurn(ctx, fence, agt, adp, envBefore)
	if err != nil {
		t.Fatalf("ensureRemoteSandboxForTurn(replace dead pending): %v", err)
	}
	if newLR.sandboxID == "" || newLR.sandboxID == oldSbID {
		t.Fatalf("expected fresh replacement sandbox, got %q (old=%q)", newLR.sandboxID, oldSbID)
	}
	envAfter, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(after replace): %v", err)
	}
	if !envAfter.WorkLost || envAfter.WorkLostKind != "crash_unsnapshotted" {
		t.Fatalf("R6 violated: expected work_lost=true kind=crash_unsnapshotted after replacing dead pending sandbox, got workLost=%v kind=%q",
			envAfter.WorkLost, envAfter.WorkLostKind)
	}
	if envAfter.SnapshotPending {
		t.Fatalf("R6 violated: stale snapshot_pending=1 leaked onto brand-new replacement sandbox!")
	}
}

// TestAsyncSnapshotCoord_Q1a_MidTurnDeathReplacementBindRecordsWorkLost pins Q1(a):
// when a sandbox dies mid-turn (binding cleared without recording work_lost while snapshot_pending=1),
// the next ensureRemoteSandboxForTurn binding a fresh replacement sandbox MUST record
// work_lost=true (crash_unsnapshotted) BEFORE clearing snapshot_pending=0!
// Set YOKE_TEST_Q1A_MUTANT=1 to skip recording work_lost at replacement bind (MUST FAIL!).
func TestAsyncSnapshotCoord_Q1a_MidTurnDeathReplacementBindRecordsWorkLost(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})
	mutant := os.Getenv("YOKE_TEST_Q1A_MUTANT") == "1"
	orch.testMutantQ1SkipReplaceWorkLost = mutant

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "q1a-midturn-replace",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}

	// Simulate mid-turn sandbox death:
	//  1. Turn started -> durable snapshot_pending=1 set.
	//  2. Sandbox died mid-turn -> in-memory map cleared & executeTurn cleared env.SandboxID/RemoteRef
	//     to "sleeping" without recording work_lost (exact reconciler.go:1002 state!).
	if _, err := orch.markRemoteMutationPending(agID); err != nil {
		t.Fatalf("markRemoteMutationPending: %v", err)
	}
	oldSbID := orch.LiveRemoteSandboxID(agID)
	orch.mu.Lock()
	delete(orch.remoteSandboxes, agID)
	delete(orch.sandboxToAgent, "fake-remote:"+oldSbID)
	orch.mu.Unlock()
	fence, _ := orch.leader.Fence()
	envMid, _ := ds.GetAgentEnvironment(agID)
	if err := ds.UpdateEnvironmentBindingFenced(fence, envMid.ID, "", "", "sleeping", "sandbox lost mid-turn", orch.now()); err != nil {
		t.Fatalf("clear binding like executeTurn mid-turn loss: %v", err)
	}
	// Confirm precondition: sandbox_id="", snapshot_pending=true, work_lost=false.
	envPre, _ := ds.GetAgentEnvironment(agID)
	if envPre.SandboxID != "" || !envPre.SnapshotPending || envPre.WorkLost {
		t.Fatalf("unexpected Q1a precondition: %+v", envPre)
	}

	// Next ensureRemoteSandboxForTurn binds a brand-new replacement sandbox -> MUST record work_lost
	// BEFORE clearing snapshot_pending=0!
	agt, _ := ds.GetAgent(agID)
	adp, _ := orch.cfg.Driver.AdapterFor(agt.Harness)
	if _, err := orch.ensureRemoteSandboxForTurn(ctx, fence, agt, adp, envPre); err != nil {
		t.Fatalf("ensureRemoteSandboxForTurn: %v", err)
	}

	envPost, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(post): %v", err)
	}
	if !envPost.WorkLost || envPost.WorkLostKind != "crash_unsnapshotted" {
		t.Fatalf("Q1a FAILURE: replacement bind cleared snapshot_pending without recording work_lost! workLost=%v kind=%q (mutant=%v)",
			envPost.WorkLost, envPost.WorkLostKind, mutant)
	}
	if envPost.SnapshotPending {
		t.Fatalf("Q1a: expected snapshot_pending=false after recording work_lost and binding replacement")
	}
}

// TestAsyncSnapshotCoord_Q1b_TerminateWithActiveExecRecordsWorkLost pins Q1(b):
// if Terminate runs while a remote exec is still active (so clearPendingIfCovered returns false),
// Terminate MUST record work_lost=true instead of silently destroying the sandbox!
// Set YOKE_TEST_Q1B_MUTANT=1 to ignore clearPendingIfCovered==false (MUST FAIL!).
func TestAsyncSnapshotCoord_Q1b_TerminateWithActiveExecRecordsWorkLost(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})
	mutant := os.Getenv("YOKE_TEST_Q1B_MUTANT") == "1"
	orch.testMutantQ1IgnoreTerminateUncover = mutant

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "q1b-term-active-exec",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}

	// Simulate an active remote exec in flight during Terminate!
	if _, err := orch.markRemoteMutationPending(agID); err != nil {
		t.Fatalf("markRemoteMutationPending: %v", err)
	}
	orch.mu.Lock()
	orch.activeExecs[agID] = 1
	orch.mu.Unlock()
	defer func() {
		orch.mu.Lock()
		delete(orch.activeExecs, agID)
		orch.mu.Unlock()
	}()

	if err := orch.Terminate(ctx, agID); err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	envAfter, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if !envAfter.WorkLost {
		t.Fatalf("Q1b FAILURE: Terminate destroyed sandbox while exec was active WITHOUT recording work_lost! (mutant=%v)", mutant)
	}
	if envAfter.SnapshotPending {
		t.Fatalf("Q1b: expected snapshot_pending=false after recording work_lost on destroyed sandbox")
	}
}

// TestAsyncSnapshotCoord_Q1c_ExecAndShellRefusedWhenStopping pins Q1(c):
// once orchestrator shutdown sets o.stopping=true, ExecAgent and OpenAgentShell MUST fail closed!
func TestAsyncSnapshotCoord_Q1c_ExecAndShellRefusedWhenStopping(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "q1c-stopping-refuse",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	orch.mu.Lock()
	orch.stopping = true
	orch.mu.Unlock()
	defer func() {
		orch.mu.Lock()
		orch.stopping = false
		orch.mu.Unlock()
	}()

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Q1c: expected ExecAgent to be refused with context.Canceled while stopping, got: %v", err)
	}
	if sh, err := orch.OpenAgentShell(ctx, OpenShellRequest{AgentID: agID, Cols: 80, Rows: 24}, ShellCallbacks{}); !errors.Is(err, context.Canceled) {
		if sh != nil {
			_, _, _ = sh.Close("unexpected")
		}
		t.Fatalf("Q1c: expected OpenAgentShell to be refused with context.Canceled while stopping, got: %v", err)
	}
}

// TestAsyncSnapshotCoord_Q2_FailedPTYOpenAndR3RefusalDoNotPinSleep pins Q2:
//  1. A failed PTYOpen unwinds by scheduling an async snapshot that clears snapshot_pending=0,
//     allowing sleepIdleAgent to sleep the agent cleanly (never stuck at pending=1!).
//  2. An R3-refused exec rolls back mutationSeq without setting degradedSince, so sleep is never pinned!
func TestAsyncSnapshotCoord_Q2_FailedPTYOpenAndR3RefusalDoNotPinSleep(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.RemoteIdleTimeout = 50 * time.Millisecond
		cfg.WorkerIdleWarmGrace = 50 * time.Millisecond
		cfg.TickInterval = 20 * time.Millisecond
	})
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "q2-no-pinned-sleep",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}

	// Part 1: R3-refused ExecAgent MUST roll back mutationSeq and NOT set degradedSince!
	orch.setTestSetPendingErrHook(func(_ string, pending bool) error {
		if pending {
			return errors.New("transient store failure")
		}
		return nil
	})
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo noop"}); err == nil {
		t.Fatalf("expected R3-refused ExecAgent to fail")
	}
	orch.setTestSetPendingErrHook(nil)
	if orch.HasPendingRemoteSnapshot(agID) {
		t.Fatalf("Q2 violated: R3-refused ExecAgent pinned HasPendingRemoteSnapshot=true (state=%+v)", orch.RemoteSnapshotState(agID))
	}

	// Part 2: Failed PTYOpen unwinds -> MUST schedule async snapshot, clear snapshot_pending=0,
	// and allow the agent to sleep cleanly via idle sleep!
	drv.failPTYOpen.Store(true)
	if sh, err := orch.OpenAgentShell(ctx, OpenShellRequest{AgentID: agID, Cols: 80, Rows: 24}, ShellCallbacks{}); err == nil {
		_, _, _ = sh.Close("unexpected")
		t.Fatalf("expected injected PTYOpen failure")
	}
	drv.failPTYOpen.Store(false)

	// Wait for the unwind async snapshot to cover & clear pending, AND for idle sleep to transition to sleeping!
	dl := time.Now().Add(10 * time.Second)
	for {
		agt, _ := ds.GetAgent(agID)
		env, _ := ds.GetAgentEnvironment(agID)
		if agt.State == store.AgentStateSleeping && !env.SnapshotPending && env.SandboxID == "" {
			break
		}
		_ = orch.ReconcileOnce(ctx)
		if time.Now().After(dl) {
			t.Fatalf("Q2 violated: agent failed to clear pending & sleep after failed PTYOpen! agent=%q pending=%v sb=%q coord=%+v",
				agt.State, env.SnapshotPending, env.SandboxID, orch.RemoteSnapshotState(agID))
		}
		time.Sleep(30 * time.Millisecond)
	}
}

type t1BlockingTurnAdapter struct {
	startedCh    chan struct{}
	termCalledCh chan struct{}
	unwindCh     chan struct{}
	termOnce     sync.Once
}

func (a *t1BlockingTurnAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID: "yoke-native",
		Capabilities: adapter.Capabilities{
			RemoteExecutor: true,
			Steer:          true,
		},
	}
}

func (a *t1BlockingTurnAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	return adapter.StartOrWakeResp{NativeSessionID: req.SessionID}, nil
}

func (a *t1BlockingTurnAdapter) RunTask(ctx context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
	select {
	case a.startedCh <- struct{}{}:
	default:
	}
	// Block until Terminate is called, then wait on unwindCh to deterministically exercise the
	// real async executeTurn defer window where o.inFlight[agentID] is still set when
	// snapshotBeforeTerminate runs.
	select {
	case <-a.termCalledCh:
	case <-ctx.Done():
		return adapter.TaskOutcome{Status: adapter.TaskCanceled}, ctx.Err()
	}
	select {
	case <-a.unwindCh:
		return adapter.TaskOutcome{Status: adapter.TaskCanceled}, context.Canceled
	case <-ctx.Done():
		return adapter.TaskOutcome{Status: adapter.TaskCanceled}, ctx.Err()
	}
}

func (a *t1BlockingTurnAdapter) Deliver(context.Context, adapter.DeliverReq) error { return nil }
func (a *t1BlockingTurnAdapter) Interrupt(context.Context, string, int) error      { return nil }
func (a *t1BlockingTurnAdapter) CancelTask(context.Context, string, string) error  { return nil }
func (a *t1BlockingTurnAdapter) Sleep(context.Context, string) error               { return nil }
func (a *t1BlockingTurnAdapter) Terminate(context.Context, string) error {
	a.termOnce.Do(func() { close(a.termCalledCh) })
	return nil
}
func (a *t1BlockingTurnAdapter) RespondPermission(context.Context, adapter.PermissionDecision) error {
	return nil
}
func (a *t1BlockingTurnAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error { return nil }
func (a *t1BlockingTurnAdapter) Fork(context.Context, adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, adapter.ErrUnsupportedCapability
}

// TestAsyncSnapshotCoord_T1_TerminateMidTurnWithOpenShellNoFalseWorkLost pins T1:
// terminating a remote agent mid-turn while an interactive shell is open and the final
// terminate snapshot SUCCEEDS must NOT record a false terminate_snapshot_failed work_lost
// (even though executeTurn's defer has not yet cleared o.inFlight[agentID] or a shell is
// still in closing state when snapshotBeforeTerminate runs).
func TestAsyncSnapshotCoord_T1_TerminateMidTurnWithOpenShellNoFalseWorkLost(t *testing.T) {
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

	adp := &t1BlockingTurnAdapter{
		startedCh:    make(chan struct{}, 2),
		termCalledCh: make(chan struct{}),
		unwindCh:     make(chan struct{}),
	}
	var (
		eventsMu sync.Mutex
		events   []adapter.Event
	)
	sink := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			eventsMu.Lock()
			events = append(events, ev)
			eventsMu.Unlock()
		},
	}

	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, func(cfg *Config) {
		cfg.Driver = NewLocalPlacementDriver(ds, tmp, adp)
		cfg.EventSink = sink
	})
	unwindOnce := sync.Once{}
	releaseUnwind := func() { unwindOnce.Do(func() { close(adp.unwindCh) }) }
	t.Cleanup(func() {
		releaseUnwind()
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "t1-midturn-terminate",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	// Kick off a turn and wait until RunTask is actively executing (o.inFlight[agID] == true).
	if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{
		AgentID:  agID,
		SenderID: "user",
		Mode:     "follow_up",
		Urgency:  "immediate",
		Body:     "long running turn",
	}); err != nil {
		t.Fatalf("DeliverInbox: %v", err)
	}
	select {
	case <-adp.startedCh:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for RunTask to start")
	}
	if !orch.isInFlight(agID) {
		t.Fatalf("expected agent to be in-flight during RunTask")
	}

	// Open an interactive shell concurrently with the running turn.
	sh, err := orch.OpenAgentShell(ctx, OpenShellRequest{AgentID: agID, Cols: 80, Rows: 24}, ShellCallbacks{})
	if err != nil {
		t.Fatalf("OpenAgentShell: %v", err)
	}
	defer func() { _, _, _ = sh.Close("test_cleanup") }()

	// Terminate mid-turn while RunTask's goroutine has not yet unwound inFlight.
	if err := orch.Terminate(ctx, agID); err != nil {
		t.Fatalf("Terminate: %v", err)
	}

	// Release RunTask so executeTurn finishes unwinding cleanly.
	releaseUnwind()
	dl := time.Now().Add(5 * time.Second)
	for orch.isInFlight(agID) {
		if time.Now().After(dl) {
			t.Fatalf("executeTurn did not unwind after Terminate")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Assert: WorkLost == false, pending cleared, no false reap error note.
	envAfter, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if envAfter.WorkLost {
		t.Fatalf("T1 FAILURE: false WorkLost=true (kind=%q summary=%q) on successful mid-turn Terminate snapshot",
			envAfter.WorkLostKind, envAfter.WorkLostSummary)
	}
	if envAfter.SnapshotPending {
		t.Fatalf("T1 FAILURE: SnapshotPending=true remained set after successful mid-turn Terminate snapshot")
	}
	if strings.Contains(envAfter.LastError, "terminate snapshot failed") || strings.Contains(envAfter.LastError, "may be lost") {
		t.Fatalf("T1 FAILURE: unexpected failure note in env.LastError: %q", envAfter.LastError)
	}

	// Assert: no terminate_snapshot_failed event and remote.terminate_snapshot reported ok=true.
	eventsMu.Lock()
	captured := append([]adapter.Event(nil), events...)
	eventsMu.Unlock()
	sawTermSnapOK := false
	for _, ev := range captured {
		if ev.Type == "remote.terminate_snapshot" {
			if ok, _ := ev.Payload["ok"].(bool); !ok {
				t.Fatalf("T1 FAILURE: remote.terminate_snapshot emitted ok=false: %+v", ev.Payload)
			}
			if wl, _ := ev.Payload["work_lost"].(bool); wl {
				t.Fatalf("T1 FAILURE: remote.terminate_snapshot emitted work_lost=true: %+v", ev.Payload)
			}
			sawTermSnapOK = true
		}
		if strings.Contains(ev.Type, "terminate_snapshot_failed") {
			t.Fatalf("T1 FAILURE: unexpected event %q: %+v", ev.Type, ev.Payload)
		}
	}
	if !sawTermSnapOK {
		t.Fatalf("expected remote.terminate_snapshot(ok=true) event, got %d events", len(captured))
	}

	// Assert: no terminate_snapshot_failed outbox notice was enqueued.
	fence, _ := orch.leader.Fence()
	outbox, err := ds.ClaimPendingOutbox(fence, 100, orch.now())
	if err != nil {
		t.Fatalf("ClaimPendingOutbox: %v", err)
	}
	for _, ob := range outbox {
		if strings.Contains(ob.DedupeKey, "terminate_snapshot_failed") || strings.Contains(ob.PayloadJSON, "terminate_snapshot_failed") {
			t.Fatalf("T1 FAILURE: unexpected terminate_snapshot_failed outbox notice: %+v", ob)
		}
	}

	// Also verify directly that clearPendingIfCoveredForTerminate ignores a shell already in
	// shellStateClosing (while still respecting HasActiveExec).
	seq, err := orch.markRemoteMutationPending(agID)
	if err != nil {
		t.Fatalf("markRemoteMutationPending: %v", err)
	}
	closingShell := &AgentShell{ID: "sh-closing-test", state: shellStateClosing, closing: true}
	orch.mu.Lock()
	if orch.activeShells[agID] == nil {
		orch.activeShells[agID] = map[string]*AgentShell{}
	}
	orch.activeShells[agID][closingShell.ID] = closingShell
	orch.mu.Unlock()
	defer func() {
		orch.mu.Lock()
		delete(orch.activeShells[agID], closingShell.ID)
		orch.mu.Unlock()
	}()
	if !orch.clearPendingIfCoveredForTerminate(fence, agID, envAfter.ID, seq) {
		t.Fatalf("T1 FAILURE: clearPendingIfCoveredForTerminate refused to clear with only a closing shell")
	}
	envCleared, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(after closing shell clear): %v", err)
	}
	if envCleared.SnapshotPending {
		t.Fatalf("T1 FAILURE: expected SnapshotPending=false after clearPendingIfCoveredForTerminate")
	}
}

// TestSnapshotCoord_StoppingSkipsQueuedFollowUpCycle verifies that once orchestrator
// shutdown sets o.stopping=true while an async snapshot is in flight, a queued follow-up
// mutation does NOT re-enter another snapshot cycle and preserves durable snapshot_pending=1.
func TestSnapshotCoord_StoppingSkipsQueuedFollowUpCycle(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "snap-stop-followup",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	// Establish a live remote sandbox and let initial snapshot finish.
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "echo init > init.txt"}); err != nil {
		t.Fatalf("initial ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("initial waitForSnapshotCoverage: %v", err)
	}
	sbID := orch.LiveRemoteSandboxID(agID)
	if sbID == "" {
		t.Fatal("expected live remote sandbox ID")
	}

	// Block the next snapshot in FSManifest so we can queue a second mutation and set o.stopping=true.
	drv.setBlockManifest(true)
	t.Cleanup(func() { drv.setBlockManifest(false) })
	beforeManifests := drv.manifestCount.Load()

	seq1 := orch.scheduleAsyncSnapshot(agID, sbID, "", "cycle-1")
	select {
	case <-drv.manifestHitCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cycle-1 snapshot to enter FSManifest")
	}

	// Queue a follow-up mutation while cycle-1 is in flight, then mark orchestrator stopping.
	seq2 := orch.scheduleAsyncSnapshot(agID, sbID, "", "cycle-2-while-stopping")
	if seq2 <= seq1 {
		t.Fatalf("expected seq2 (%d) > seq1 (%d)", seq2, seq1)
	}

	orch.mu.Lock()
	orch.stopping = true
	orch.mu.Unlock()
	defer func() {
		orch.mu.Lock()
		orch.stopping = false
		orch.mu.Unlock()
	}()

	// Release cycle-1 snapshot: worker MUST exit cleanly without entering cycle-2.
	drv.setBlockManifest(false)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !orch.RemoteSnapshotState(agID).InFlight {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := orch.RemoteSnapshotState(agID)
	if st.InFlight {
		t.Fatalf("expected async snapshot worker to exit when stopping, got %+v", st)
	}
	if st.HasLease {
		t.Fatalf("expected async snapshot lease released when stopping, got %+v", st)
	}
	if got := drv.manifestCount.Load() - beforeManifests; got != 1 {
		t.Fatalf("expected exactly 1 FSManifest call (no re-entry while stopping), got %d", got)
	}
	if st.CoveredSeq >= st.MutationSeq {
		t.Fatalf("expected seq2 uncovered after shutdown exit, got covered=%d mut=%d", st.CoveredSeq, st.MutationSeq)
	}
	envAfter, err := ds.GetAgentEnvironment(agID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if !envAfter.SnapshotPending {
		t.Fatal("expected durable snapshot_pending=true preserved when follow-up skipped on shutdown")
	}
}

// TestTerminate_LateAsyncSnapshotBeforeReapReleasesKeepAlive pins the window between
// Terminate's final coordinator drain and the sandbox reap: a cancelled shell open that
// unwinds there schedules an async snapshot whose keep-awake lease must not outlive Terminate.
func TestTerminate_LateAsyncSnapshotBeforeReapReleasesKeepAlive(t *testing.T) {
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, nil)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       "term-late-async-snap",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}

	// Simulate the unwinding shell open scheduling its snapshot while the sandbox is still live.
	orch.testBeforeTerminateReapHook = func(id string) {
		sbID := orch.LiveRemoteSandboxID(id)
		if sbID == "" {
			t.Errorf("expected live sandbox in hook")
			return
		}
		orch.scheduleAsyncSnapshot(id, sbID, "", "clearing pending snapshot after aborted shell open")
	}
	if err := orch.Terminate(ctx, agID); err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	if got := orch.ActiveKeepAliveCount(agID); got != 0 {
		t.Fatalf("leaked keep-alive leases after Terminate: %d", got)
	}
	if c := orch.getSnapshotCoord(agID); c != nil {
		t.Fatalf("leaked snapshot coordinator after Terminate")
	}
}

func newWarmRemoteAgentForSnapRace(t *testing.T, ctx context.Context, name string, mut func(*Config)) (*Orchestrator, string) {
	t.Helper()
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
	orch, ocancel := newReviewOrchestrator(t, ds, tmp, filepath.Join(tmp, "shadows"), filepath.Join(tmp, "objects"), conn.prov, mut)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})
	spawned, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		Name:       name,
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID
	if _, err := orch.ExecAgent(ctx, ExecAgentRequest{AgentID: agID, Command: "true"}); err != nil {
		t.Fatalf("warmup ExecAgent: %v", err)
	}
	if err := orch.waitForSnapshotCoverage(ctx, agID, 0); err != nil {
		t.Fatalf("warmup coverage: %v", err)
	}
	return orch, agID
}

// TestScheduleAsyncSnapshot_RefusedAfterSandboxReaped pins the interleaving where a caller
// read the live sandbox id, was descheduled, and Terminate reaped and drained before the
// caller scheduled: the schedule must be refused with no coordinator and no lease.
func TestScheduleAsyncSnapshot_RefusedAfterSandboxReaped(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	orch, agID := newWarmRemoteAgentForSnapRace(t, ctx, "snap-refused-after-reap", nil)

	staleSbID := orch.LiveRemoteSandboxID(agID) // the caller's liveness read
	if staleSbID == "" {
		t.Fatalf("expected live sandbox before Terminate")
	}
	if err := orch.Terminate(ctx, agID); err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	// The descheduled caller resumes only now.
	if seq := orch.scheduleAsyncSnapshot(agID, staleSbID, "", "clearing pending snapshot after aborted shell open"); seq != 0 {
		t.Fatalf("schedule against reaped sandbox must be refused, got seq=%d", seq)
	}
	if got := orch.ActiveKeepAliveCount(agID); got != 0 {
		t.Fatalf("leaked keep-alive leases: %d", got)
	}
	if c := orch.getSnapshotCoord(agID); c != nil {
		t.Fatalf("leaked snapshot coordinator after refused schedule")
	}
}

// TestScheduleAsyncSnapshot_DrainBetweenLeaseReserveAndAcquire pins the gap between
// ensureAsyncLeaseLocked and startOrRenewAsyncLease: a drain landing there must leave no
// lease or heartbeat behind and must not block.
func TestScheduleAsyncSnapshot_DrainBetweenLeaseReserveAndAcquire(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	orch, agID := newWarmRemoteAgentForSnapRace(t, ctx, "snap-lease-gap", nil)

	sbID := orch.LiveRemoteSandboxID(agID)
	drainDone := make(chan struct{})
	orch.testAfterAsyncLeaseReservedHook = func(id string) {
		c := orch.getSnapshotCoord(id)
		if c == nil {
			t.Errorf("expected coordinator in lease gap")
			close(drainDone)
			return
		}
		// A concurrent drain takes the reserved lease and then waits for its heartbeat, which
		// only the schedule call (resuming after this hook) can finish or abandon.
		go func() {
			defer close(drainDone)
			orch.drainAndStopSnapshotCoord(ctx, id)
		}()
		for i := 0; i < 5000; i++ {
			c.mu.Lock()
			d := c.drained
			c.mu.Unlock()
			if d {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Errorf("drain never took the coordinator")
	}
	done := make(chan uint64, 1)
	go func() { done <- orch.scheduleAsyncSnapshot(agID, sbID, "", "gap") }()
	select {
	case seq := <-done:
		if seq != 0 {
			t.Fatalf("schedule drained mid-flight must report refusal, got seq=%d", seq)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("scheduleAsyncSnapshot/drain deadlocked in lease gap")
	}
	orch.testAfterAsyncLeaseReservedHook = nil
	select {
	case <-drainDone:
	case <-time.After(10 * time.Second):
		t.Fatalf("drain deadlocked waiting for an abandoned heartbeat")
	}
	if got := orch.ActiveKeepAliveCount(agID); got != 0 {
		t.Fatalf("leaked keep-alive leases: %d", got)
	}
	if c := orch.getSnapshotCoord(agID); c != nil {
		t.Fatalf("leaked snapshot coordinator")
	}
}

// TestRetire_LateAsyncSnapshotBeforeReapReleasesKeepAliveAndCoord pins the Retire window: an exec
// or cancelled shell open scheduling a snapshot after Retire's early drain but before its Step C
// reap must not leave a self-renewing keep-awake lease or a coordinator on the retired agent.
func TestRetire_LateAsyncSnapshotBeforeReapReleasesKeepAliveAndCoord(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	const ttl = 200 * time.Millisecond
	orch, agID := newWarmRemoteAgentForSnapRace(t, ctx, "retire-late-async-snap", func(cfg *Config) {
		cfg.AsyncSnapshotLeaseTTL = ttl
	})
	orch.testBeforeRetireReapHook = func(id string) {
		sbID := orch.LiveRemoteSandboxID(id)
		if sbID == "" {
			t.Errorf("expected live sandbox in hook")
			return
		}
		orch.scheduleAsyncSnapshot(id, sbID, "", "capturing post-exec snapshot")
	}
	if _, err := orch.RetireAgent(ctx, agID, store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	time.Sleep(3 * ttl) // a leaked heartbeat would have re-acquired the lease by now
	if got := orch.ActiveKeepAliveCount(agID); got != 0 {
		t.Fatalf("retired agent holds %d keep-alive lease(s)", got)
	}
	if c := orch.getSnapshotCoord(agID); c != nil {
		t.Fatalf("retired agent still has a snapshot coordinator")
	}
}

// TestRetire_QueuedLateAsyncSnapshotBeforeReapReleasesHeartbeatLease covers the queued case: a
// schedule landing while a turn is in flight queues instead of starting a worker, so only the
// heartbeat-renewed lease keeps the retired agent awake. The Retire post-reap drain must stop it.
func TestRetire_QueuedLateAsyncSnapshotBeforeReapReleasesHeartbeatLease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	const ttl = 600 * time.Millisecond
	orch, agID := newWarmRemoteAgentForSnapRace(t, ctx, "retire-queued-late-async-snap", func(cfg *Config) {
		cfg.AsyncSnapshotLeaseTTL = ttl
	})
	orch.testBeforeRetireReapHook = func(id string) {
		sbID := orch.LiveRemoteSandboxID(id)
		if sbID == "" {
			t.Errorf("expected live sandbox in hook")
			return
		}
		orch.mu.Lock()
		orch.inFlight[id] = struct{}{}
		orch.mu.Unlock()
		orch.scheduleAsyncSnapshot(id, sbID, "", "capturing post-exec snapshot")
		orch.mu.Lock()
		delete(orch.inFlight, id)
		orch.mu.Unlock()
	}
	if _, err := orch.RetireAgent(ctx, agID, store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	time.Sleep(5 * ttl) // a leaked heartbeat keeps renewing the lease across several TTLs
	if got := orch.ActiveKeepAliveCount(agID); got != 0 {
		t.Fatalf("retired agent holds %d keep-alive lease(s)", got)
	}
	if c := orch.getSnapshotCoord(agID); c != nil {
		t.Fatalf("retired agent still has a snapshot coordinator")
	}
}
