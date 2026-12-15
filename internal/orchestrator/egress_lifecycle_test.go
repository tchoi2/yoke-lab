package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type egressRecordingDriver struct {
	*fakedriver.Driver

	mu           sync.Mutex
	createReqs   []sandboxdriver.CreateSandboxReq
	createErr    error
	keepaliveErr error
}

func newEgressRecordingDriver(t *testing.T, profiles map[string][]string, supportSuspend bool) *egressRecordingDriver {
	t.Helper()
	cfg := fakedriver.DefaultConfig()
	cfg.DriverName = "fake-egress-drv"
	cfg.IsolationLevels = []string{"I3"}
	cfg.SupportSuspendResume = supportSuspend
	cfg.EnableEgressCredentialInjection = true
	cfg.EgressProfiles = profiles
	base, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	t.Cleanup(func() { _ = base.Close() })
	return &egressRecordingDriver{Driver: base}
}

func (d *egressRecordingDriver) CreateSandbox(ctx context.Context, req sandboxdriver.CreateSandboxReq, n sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	d.mu.Lock()
	d.createReqs = append(d.createReqs, req)
	err := d.createErr
	d.mu.Unlock()
	if err != nil {
		return sandboxdriver.CreateSandboxResp{}, err
	}
	return d.Driver.CreateSandbox(ctx, req, n)
}

func (d *egressRecordingDriver) Keepalive(ctx context.Context, req sandboxdriver.KeepaliveReq) (sandboxdriver.KeepaliveResp, error) {
	d.mu.Lock()
	err := d.keepaliveErr
	d.mu.Unlock()
	if err != nil {
		return sandboxdriver.KeepaliveResp{}, err
	}
	return d.Driver.Keepalive(ctx, req)
}

func (d *egressRecordingDriver) recordedCreateProfiles() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, len(d.createReqs))
	for i, r := range d.createReqs {
		out[i] = r.Network.EgressProfile
	}
	return out
}

type egressFileWritingAdapter struct {
	mu          sync.Mutex
	execByAgent map[string]executor.WorkspaceExecutor
	turnCount   int
}

func newEgressFileWritingAdapter() *egressFileWritingAdapter {
	return &egressFileWritingAdapter{execByAgent: make(map[string]executor.WorkspaceExecutor)}
}

func (a *egressFileWritingAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID:    "yoke-native",
		Capabilities: adapter.Capabilities{RemoteExecutor: true},
	}
}

func (a *egressFileWritingAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	a.mu.Lock()
	a.execByAgent[req.AgentID] = req.Executor
	a.mu.Unlock()
	return adapter.StartOrWakeResp{NativeSessionID: "nat_" + req.SessionID}, nil
}

func (a *egressFileWritingAdapter) Deliver(_ context.Context, _ adapter.DeliverReq) error { return nil }

func (a *egressFileWritingAdapter) RunTask(ctx context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
	a.mu.Lock()
	ex := a.execByAgent[req.AgentID]
	a.turnCount++
	n := a.turnCount
	a.mu.Unlock()
	if ex != nil {
		if _, err := ex.Write(ctx, executor.WriteReq{
			Path: fmt.Sprintf("turn_%d.txt", n),
			Data: []byte(fmt.Sprintf("turn-%d\n", n)),
			Mode: 0o644,
		}); err != nil {
			return adapter.TaskOutcome{Status: adapter.TaskFailed, Error: err.Error()}, err
		}
	}
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: fmt.Sprintf("turn-%d-ok", n)}, nil
}

func (a *egressFileWritingAdapter) Interrupt(_ context.Context, _ string, _ int) error { return nil }
func (a *egressFileWritingAdapter) CancelTask(_ context.Context, _, _ string) error    { return nil }
func (a *egressFileWritingAdapter) Sleep(_ context.Context, _ string) error            { return nil }
func (a *egressFileWritingAdapter) Terminate(_ context.Context, _ string) error        { return nil }
func (a *egressFileWritingAdapter) RespondPermission(_ context.Context, _ adapter.PermissionDecision) error {
	return nil
}
func (a *egressFileWritingAdapter) AttachPTY(_ context.Context, _ adapter.AttachPTYReq) error {
	return adapter.ErrUnsupportedCapability
}
func (a *egressFileWritingAdapter) Fork(_ context.Context, _ adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, adapter.ErrUnsupportedCapability
}

func connectInProcProvider(t *testing.T, h sandboxdriver.Handler) *remote.Provider {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srv := sandboxdriver.NewServer(h)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(srvCtx, c2sR, s2cW)
	}()
	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	prov, err := remote.NewProviderWithClient(remote.Config{
		Name:             "cloud",
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     200 * time.Millisecond,
	}, cli)
	if err != nil {
		t.Fatalf("NewProviderWithClient: %v", err)
	}
	t.Cleanup(func() {
		_ = prov.Close()
		srvCancel()
		_ = c2sW.Close()
		_ = s2cR.Close()
		<-srvDone
	})
	return prov
}

func buildEgressOrch(
	t *testing.T,
	tmp string,
	ds *store.DaemonStore,
	bs *workspace.GitBundleStore,
	prov *remote.Provider,
	adp adapter.HarnessAdapter,
	nowFn func() time.Time,
) *Orchestrator {
	t.Helper()
	specIdx := initAutoRetrySpecIndex(t, autoRetryRemoteSpecTOML)
	placementDrv := NewLocalPlacementDriver(ds, tmp, adp)

	orch, err := New(Config{
		Store:                 ds,
		Driver:                placementDrv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud",
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		MaxRescheduleAttempts: 1,
		RescheduleBaseDelay:   1 * time.Second,
		AutoRetryBaseBackoff:  30 * time.Second,
		AutoRetryMaxBackoff:   15 * time.Minute,
		AutoRetryMaxAttempts:  5,
		Leader:                LeaderConfig{LeaseTTL: 24 * time.Hour, Now: nowFn},
		RemoteDrivers:         []RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		Now:                   nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })
	if ok, err := orch.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	return orch
}

func newTestBundleStore(t *testing.T, tmp string, ds *store.DaemonStore, nowFn func() time.Time) *workspace.GitBundleStore {
	t.Helper()
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		Now:             nowFn,
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })
	return bs
}

func waitForTurnCount(t *testing.T, adp *egressFileWritingAdapter, want int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		adp.mu.Lock()
		got := adp.turnCount
		adp.mu.Unlock()
		if got >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	adp.mu.Lock()
	got := adp.turnCount
	adp.mu.Unlock()
	t.Fatalf("timed out waiting for %d completed turns (got %d)", want, got)
}

func waitForAgentState(t *testing.T, ds *store.DaemonStore, agentID string, want store.AgentState) store.Agent {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		agt, err := ds.GetAgent(agentID)
		if err == nil && agt.State == want {
			return agt
		}
		time.Sleep(20 * time.Millisecond)
	}
	agt, _ := ds.GetAgent(agentID)
	t.Fatalf("timed out waiting for agent %s state=%s (got state=%s blocked=%v kind=%s)",
		agentID, want, agt.State, agt.Blocked, agt.BlockedKind)
	return agt
}

func TestEgressProfile_SpawnUnknownFailsClosed(t *testing.T) {
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	bs := newTestBundleStore(t, tmp, ds, nowFn)
	drv := newEgressRecordingDriver(t, map[string][]string{"git-ro": {"my-git-ro@3"}, "offline": {}}, false)
	prov := connectInProcProvider(t, drv)
	adp := newEgressFileWritingAdapter()
	orch := buildEgressOrch(t, tmp, ds, bs, prov, adp, nowFn)

	hostRepo := initReviewGitRepo(t)
	_, err = orch.SpawnManagedAgent(context.Background(), SpawnRequest{
		ID:            "agt_unknown_egress",
		SpecRef:       "remote-worker",
		WorkDir:       hostRepo,
		Remote:        true,
		DriverName:    "cloud",
		EgressProfile: "nonexistent-profile",
	})
	if !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("SpawnManagedAgent(unknown egress profile): want ErrNotSupported, got %v", err)
	}
	if !strings.Contains(err.Error(), "nonexistent-profile") || !strings.Contains(err.Error(), "git-ro") {
		t.Fatalf("error should name unknown profile and configured profiles, got: %v", err)
	}
	if len(drv.recordedCreateProfiles()) != 0 {
		t.Fatalf("unknown profile must fail at spawn before any sandbox.create, got %v", drv.recordedCreateProfiles())
	}
}

func TestEgressProfile_SurvivesWakeAndRehydrateWithMutant(t *testing.T) {
	runRehydrateCheck := func(t *testing.T, mutant bool) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		tmp := t.TempDir()
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ds.Close() })
		var clockMu sync.Mutex
		now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		bs := newTestBundleStore(t, tmp, ds, nowFn)
		// Disable suspend_resume so idle sleep tears down the sandbox and the next wake
		// rehydrates from the verified Zone 1 snapshot into a brand-new sandbox!
		drv := newEgressRecordingDriver(t, map[string][]string{"git-ro": {"my-git-ro@3", "my-pkgs"}}, false)
		prov := connectInProcProvider(t, drv)
		adp := newEgressFileWritingAdapter()
		orch := buildEgressOrch(t, tmp, ds, bs, prov, adp, nowFn)
		orch.testMutantDropEgressProfileOnRehydrate = mutant

		hostRepo := initReviewGitRepo(t)
		_, err = orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID:            "agt_rehydrate_egress",
			SpecRef:       "remote-worker",
			WorkDir:       hostRepo,
			Remote:        true,
			DriverName:    "cloud",
			EgressProfile: "git-ro",
			Prompt:        "turn 1 write",
		})
		if err != nil {
			return fmt.Errorf("spawn: %w", err)
		}
		if err := orch.ReconcileOnce(ctx); err != nil {
			return fmt.Errorf("ReconcileOnce turn 1: %w", err)
		}
		waitForTurnCount(t, adp, 1)
		agt := waitForAgentState(t, ds, "agt_rehydrate_egress", store.AgentStateIdleWarm)
		if err := orch.waitForSnapshotCoverage(ctx, agt.ID, 0); err != nil {
			return fmt.Errorf("waitForSnapshotCoverage: %w", err)
		}

		// Sleep the agent (destroys sandbox 1 after verifying snapshot).
		fence, ok := orch.leader.Fence()
		if !ok {
			return errors.New("lost leader fence")
		}
		env1, err := ds.GetAgentEnvironment(agt.ID)
		if err != nil {
			return fmt.Errorf("get env before sleep: %w", err)
		}
		clockMu.Lock()
		now = now.Add(time.Minute)
		tSleep := now
		clockMu.Unlock()
		if err := orch.sleepIdleRemoteAgent(ctx, fence, agt, env1, tSleep); err != nil {
			return fmt.Errorf("sleepIdleRemoteAgent: %w", err)
		}

		// Queue turn 2 -> wakes agent and rehydrates from snapshot into a NEW sandbox!
		clockMu.Lock()
		now = now.Add(time.Minute)
		clockMu.Unlock()
		if _, err := orch.DeliverInbox(ctx, InboxDeliverRequest{
			AgentID:  agt.ID,
			SenderID: "user",
			Mode:     "follow_up",
			Urgency:  "immediate",
			Body:     "turn 2 rehydrate",
		}); err != nil {
			return fmt.Errorf("DeliverInbox turn 2: %w", err)
		}
		if err := orch.ReconcileOnce(ctx); err != nil {
			return fmt.Errorf("ReconcileOnce turn 2: %w", err)
		}
		waitForTurnCount(t, adp, 2)
		waitForAgentState(t, ds, agt.ID, store.AgentStateIdleWarm)

		profiles := drv.recordedCreateProfiles()
		if len(profiles) != 2 {
			return fmt.Errorf("expected 2 sandbox.create calls (initial + rehydrate), got %d (%v)", len(profiles), profiles)
		}
		if profiles[0] != "git-ro" {
			return fmt.Errorf("initial sandbox.create egress_profile = %q, want git-ro", profiles[0])
		}
		if profiles[1] != "git-ro" {
			return fmt.Errorf("REHYDRATE MUTATION CAUGHT: rehydrated sandbox.create egress_profile = %q, want git-ro", profiles[1])
		}
		liveID := orch.LiveRemoteSandboxID(agt.ID)
		refs, ok := drv.SandboxEffectivePolicyRefs(liveID)
		if !ok || strings.Join(refs, ",") != "my-git-ro@3,my-pkgs" {
			return fmt.Errorf("rehydrated sandbox %q effective policy refs = (%v, %v), want [my-git-ro@3 my-pkgs]", liveID, refs, ok)
		}
		return nil
	}

	// Required Mutant #2: dropping profile on rehydrate MUST FAIL.
	// Supports both external invocation via YOKE_TEST_W9_REHYDRATE_MUTANT=1 and inline verification.
	if os.Getenv("YOKE_TEST_W9_REHYDRATE_MUTANT") == "1" {
		if err := runRehydrateCheck(t, true); err != nil {
			t.Fatalf("mutant caught as expected: %v", err)
		}
		t.Fatal("rehydrate profile-drop mutant was NOT caught!")
	}
	if err := runRehydrateCheck(t, false); err != nil {
		t.Fatalf("healthy rehydrate check failed: %v", err)
	}
	if err := runRehydrateCheck(t, true); err == nil {
		t.Fatal("expected profile-dropped-on-rehydrate mutant to FAIL check, but it passed!")
	}
}

func TestEgressProfile_SurvivesAutoRetryAndRejectsHTTP400And403(t *testing.T) {
	ParallelTest(t)
	// 1. Classify remote 400 / 403 create errors as definite (permanent=true, never auto-retried).
	for _, tc := range []struct {
		name      string
		err       error
		wantCause string
	}{
		{
			name:      "http_400_invalid_params",
			err:       fmt.Errorf("create remote sandbox: %w: HTTP 400 (outbound_policy_host_conflict): conflict", sandboxdriver.ErrInvalidParams),
			wantCause: LaunchCauseInvalidParams,
		},
		{
			name:      "http_400_raw_text",
			err:       errors.New("remote create sandbox: HTTP 400 (no_gateway_pool): no node gateway pool available"),
			wantCause: LaunchCauseInvalidParams,
		},
		{
			name:      "http_403_secret_read_denied",
			err:       errors.New("remote create sandbox: HTTP 403 (secret_read_denied): caller cannot read secret"),
			wantCause: LaunchCauseAuth,
		},
		{
			name:      "egress_policy_mismatch",
			err:       fmt.Errorf("refusing to adopt: %w", ErrEgressPolicyMismatch),
			wantCause: LaunchCauseBadSpec,
		},
		{
			name:      "egress_readback_mismatch_text",
			err:       errors.New("network egress fail-closed: egress profile \"git-ro\" expects external_access=[a], read back [] (sandbox destroyed)"),
			wantCause: LaunchCauseBadSpec,
		},
		{
			name:      "egress_readback_mismatch_not_supported",
			err:       fmt.Errorf("create remote sandbox: %w: network egress fail-closed", sandboxdriver.ErrNotSupported),
			wantCause: LaunchCauseBadSpec,
		},
	} {
		cause, perm := classifyPreTurnError(tc.err)
		if !perm || cause != tc.wantCause {
			t.Errorf("%s: classifyPreTurnError = (%q, %v), want (%q, true)", tc.name, cause, perm, tc.wantCause)
		}
	}

	// Nit 3: "http 4001" MUST NOT false-match HTTP 400 bad request!
	if cause, perm := classifyPreTurnError(errors.New("transient backend error code http 4001")); perm || cause == LaunchCauseInvalidParams {
		t.Fatalf("http 4001 must not match HTTP 400 bad request, got (%q, %v)", cause, perm)
	}

	// 2. Transient create failure -> driver recovers -> auto-retry reapplies persisted egress_profile!
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	var clockMu sync.Mutex
	cur := time.Date(2026, 12, 14, 2, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}
	bs := newTestBundleStore(t, tmp, ds, nowFn)
	drv := newEgressRecordingDriver(t, map[string][]string{"git-ro": {"my-git-ro@3"}}, false)
	drv.mu.Lock()
	drv.createErr = errors.New("HTTP 503 service unavailable")
	drv.mu.Unlock()
	prov := connectInProcProvider(t, drv)
	adp := newEgressFileWritingAdapter()
	orch := buildEgressOrch(t, tmp, ds, bs, prov, adp, nowFn)

	hostRepo := initReviewGitRepo(t)
	_, err = orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID:            "agt_autoretry_egress",
		SpecRef:       "remote-worker",
		WorkDir:       hostRepo,
		Remote:        true,
		DriverName:    "cloud",
		EgressProfile: "git-ro",
		Prompt:        "retry me with git-ro",
	})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(initial): %v", err)
	}

	// Drive initial transient failure through reschedule -> blocked launch_failed.
	waitAutoRetryCond(t, 15*time.Second, "agent blocked launch_failed", func() bool {
		det, gerr := ds.GetAgentDetail("agt_autoretry_egress")
		if gerr == nil && det.Agent.State == store.AgentStateSleeping && det.Agent.Blocked && det.Agent.BlockedKind == "launch_failed" {
			return true
		}
		if gerr == nil && det.Agent.State == store.AgentStateRescheduling {
			clockMu.Lock()
			cur = cur.Add(5 * time.Second)
			clockMu.Unlock()
			_ = orch.ReconcileOnce(ctx)
		}
		return false
	})

	// Driver recovers; probe health, advance past 30s auto-retry backoff, and reconcile.
	drv.mu.Lock()
	drv.createErr = nil
	drv.mu.Unlock()
	orch.markRemoteDriverUnavailableByName("cloud", "transient 503")
	if _, perr := orch.ProbeRemoteDriversOnce(ctx); perr != nil {
		t.Fatalf("ProbeRemoteDriversOnce: %v", perr)
	}
	clockMu.Lock()
	cur = cur.Add(35 * time.Second)
	clockMu.Unlock()
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(after recovery): %v", err)
	}

	waitForTurnCount(t, adp, 1)
	profiles := drv.recordedCreateProfiles()
	if len(profiles) < 2 {
		t.Fatalf("expected initial failed create + recovered auto-retry create, got %v", profiles)
	}
	for i, p := range profiles {
		if p != "git-ro" {
			t.Fatalf("create[%d] egress_profile = %q, want git-ro (all=%v)", i, p, profiles)
		}
	}
}

func TestEgressProfile_ReattachMismatchMarksDegradedNeverAdoptsOrDestroys(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	now := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	bs := newTestBundleStore(t, tmp, ds, nowFn)

	drv := newEgressRecordingDriver(t, map[string][]string{"git-ro": {"my-git-ro@3", "my-pkgs"}}, false)
	prov1 := connectInProcProvider(t, drv)
	adp1 := newEgressFileWritingAdapter()
	orch1 := buildEgressOrch(t, tmp, ds, bs, prov1, adp1, nowFn)

	hostRepo := initReviewGitRepo(t)
	_, err = orch1.SpawnManagedAgent(ctx, SpawnRequest{
		ID:            "agt_reattach_egress",
		SpecRef:       "remote-worker",
		WorkDir:       hostRepo,
		Remote:        true,
		DriverName:    "cloud",
		EgressProfile: "git-ro",
		Prompt:        "turn 1 before crash",
	})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForTurnCount(t, adp1, 1)
	waitForAgentState(t, ds, "agt_reattach_egress", store.AgentStateIdleWarm)

	envBefore, err := ds.GetAgentEnvironment("agt_reattach_egress")
	if err != nil {
		t.Fatalf("get env before crash: %v", err)
	}
	origSbID := envBefore.SandboxID
	origRef := envBefore.RemoteRef
	if origSbID == "" || origRef == "" {
		t.Fatalf("expected live sandbox_id and remote_ref before crash, got %+v", envBefore)
	}

	// Simulate hard daemon crash: detach sandbox from prov1 without destroying it,
	// stop orch1 (preserving SQLite binding with origSbID/origRef), and mutate the
	// profile's current refs on the driver before daemon 2 starts!
	prov1.DetachSandbox(origSbID)
	orch1.mu.Lock()
	delete(orch1.remoteSandboxes, "agt_reattach_egress")
	delete(orch1.sandboxToAgent, "cloud:"+origSbID)
	orch1.mu.Unlock()
	orch1.Stop()

	// Edit profile refs so the live sandbox's attached external_access no longer matches.
	drv.SetEgressProfileRefs("git-ro", []string{"my-git-ro@4", "my-pkgs"})

	// Start fresh orchestrator 2 pointing at the same SQLite DB & driver.
	prov2 := connectInProcProvider(t, drv)
	adp2 := newEgressFileWritingAdapter()
	orch2 := buildEgressOrch(t, tmp, ds, bs, prov2, adp2, func() time.Time { return now.Add(time.Minute) })

	// 1. Startup reconcile MUST mark env degraded with clear reason and NEVER destroy the live sandbox!
	envAfterRec, err := ds.GetAgentEnvironment("agt_reattach_egress")
	if err != nil {
		t.Fatalf("get env after reconcile: %v", err)
	}
	if envAfterRec.State != "degraded" {
		t.Fatalf("after reattach mismatch reconcile: env.State = %q, want degraded (last_error=%q)", envAfterRec.State, envAfterRec.LastError)
	}
	if !strings.Contains(envAfterRec.LastError, "egress") || !strings.Contains(envAfterRec.LastError, "git-ro") {
		t.Fatalf("expected clear egress mismatch reason in env.LastError, got %q", envAfterRec.LastError)
	}
	if envAfterRec.SandboxID != origSbID || envAfterRec.RemoteRef != origRef {
		t.Fatalf("reattach mismatch must preserve sandbox_id/remote_ref (#52 invariant), got id=%q ref=%q", envAfterRec.SandboxID, envAfterRec.RemoteRef)
	}
	if drv.ActiveSandboxCount() != 1 {
		t.Fatalf("reattach mismatch must NEVER blindly destroy the live sandbox, active=%d", drv.ActiveSandboxCount())
	}

	// 2. Attempting to wake on turn 2 MUST ALSO refuse silent adoption with ErrEgressPolicyMismatch!
	fence2, ok := orch2.leader.Fence()
	if !ok {
		t.Fatal("orch2 lost leader fence")
	}
	agt2, err := ds.GetAgent("agt_reattach_egress")
	if err != nil {
		t.Fatal(err)
	}
	_, wakeErr := orch2.ensureRemoteSandboxForTurn(ctx, fence2, agt2, adp2, envAfterRec)
	if !errors.Is(wakeErr, ErrEgressPolicyMismatch) {
		t.Fatalf("wake on mismatched reattach sandbox: want ErrEgressPolicyMismatch, got %v", wakeErr)
	}
	if orch2.LiveRemoteSandboxID("agt_reattach_egress") != "" {
		t.Fatalf("mismatched sandbox MUST NOT be adopted into live remoteSandboxes")
	}
	if drv.ActiveSandboxCount() != 1 {
		t.Fatalf("wake refusal must NEVER blindly destroy the live sandbox, active=%d", drv.ActiveSandboxCount())
	}
}
