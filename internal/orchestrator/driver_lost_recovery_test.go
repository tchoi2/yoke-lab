package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
)

// TestDriverLostDuringTurnBoundarySnapshot_RecoversAfterReconnect proves that losing
// the driver while the turn-boundary snapshot RPC is in flight is a transient block:
// the sandbox stays preserved and degraded until the driver returns, a fresh snapshot
// is captured AND verified, and only then are the block and degraded posture cleared.
func TestDriverLostDuringTurnBoundarySnapshot_RecoversAfterReconnect(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var hookCalls atomic.Int32
	h := newAutoRetryHarness(t, "", func(c *Config) {
		// Keep the coordinator's own async retry out of the way so only the
		// driver-reconnect recovery can unblock the agent.
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			if hookCalls.Add(1) == 1 {
				return fmt.Errorf("snapshot rpc: %w", remote.ErrDriverLost)
			}
			return nil
		}
	})

	const agentID = "agt_snap_driver_lost"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: h.hostRepo, Prompt: "work then lose driver during snapshot",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitAutoRetryCond(t, 20*time.Second, "agent blocked by driver-lost snapshot", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && d.Agent.Blocked && d.Agent.BlockedKind == "snapshot_failed"
	})

	det, err := h.ds.GetAgentDetail(agentID)
	if err != nil {
		t.Fatal(err)
	}
	p := parseSnapshotFailedPayload(det.Agent.BlockedPayloadJSON)
	if !p.Transient || p.Cause != LaunchCauseDriverUnavailable {
		t.Fatalf("driver-lost snapshot block must be transient driver_unavailable, got %+v", p)
	}
	env, err := h.ds.GetAgentEnvironment(agentID)
	if err != nil {
		t.Fatal(err)
	}
	if env.State != "degraded" || env.SandboxID == "" {
		t.Fatalf("sandbox must stay preserved and degraded, got state=%q sandbox=%q", env.State, env.SandboxID)
	}
	preservedSandbox := env.SandboxID

	// Driver reconnects (health probe) -> verified snapshot -> unblock.
	if rec, perr := h.orch.ProbeRemoteDriversOnce(ctx); perr != nil || rec != 1 {
		t.Fatalf("ProbeRemoteDriversOnce: rec=%d err=%v, want 1,nil", rec, perr)
	}
	waitAutoRetryCond(t, 20*time.Second, "agent auto-recovers with a verified snapshot", func() bool {
		d, derr := h.ds.GetAgentDetail(agentID)
		return derr == nil && !d.Agent.Blocked
	})

	after, err := h.ds.GetAgentEnvironment(agentID)
	if err != nil {
		t.Fatal(err)
	}
	if after.State == "degraded" {
		t.Fatalf("degraded posture must clear after verified snapshot, got %+v", after)
	}
	if strings.TrimSpace(after.LastSnapshotID) == "" {
		t.Fatalf("recovery must record a snapshot id")
	}
	if verr := h.orch.cfg.BundleStore.VerifySnapshot(ctx, after.WorkspaceID, after.LastSnapshotID); verr != nil {
		t.Fatalf("recorded snapshot %q must verify in Zone 1: %v", after.LastSnapshotID, verr)
	}
	cps, cerr := h.ds.ListTurnCheckpoints(agentID, "", 10)
	if cerr != nil || len(cps) == 0 || cps[0].SnapshotID != after.LastSnapshotID {
		t.Fatalf("recovered turn checkpoint must be backfilled for /rewind: err=%v cps=%+v want snapshot %q", cerr, cps, after.LastSnapshotID)
	}
	if hookCalls.Load() < 2 {
		t.Fatalf("snapshot must be re-run during recovery, hook calls=%d", hookCalls.Load())
	}
	if after.SandboxID != "" && after.SandboxID != preservedSandbox {
		t.Fatalf("recovery must not replace the preserved sandbox: %q -> %q", preservedSandbox, after.SandboxID)
	}
}

// TestDriverLostSnapshotRecovery_NeverClearsWithoutVerifiedSnapshot proves the block
// stays in place while the re-run snapshot keeps failing.
func TestDriverLostSnapshotRecovery_NeverClearsWithoutVerifiedSnapshot(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var failAll atomic.Bool
	failAll.Store(true)
	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.AutoRetryBaseBackoff = time.Hour
		c.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			if failAll.Load() {
				return fmt.Errorf("snapshot rpc: %w", remote.ErrDriverLost)
			}
			return nil
		}
	})
	const agentID = "agt_snap_unverified"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: h.hostRepo, Prompt: "p",
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 20*time.Second, "blocked", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && d.Agent.Blocked && d.Agent.BlockedKind == "snapshot_failed"
	})
	if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	d, err := h.ds.GetAgentDetail(agentID)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Agent.Blocked || d.Agent.BlockedKind != "snapshot_failed" {
		t.Fatalf("block must persist while snapshots still fail, got blocked=%v kind=%q", d.Agent.Blocked, d.Agent.BlockedKind)
	}
	env, _ := h.ds.GetAgentEnvironment(agentID)
	if env.State != "degraded" || env.SandboxID == "" {
		t.Fatalf("sandbox must stay degraded+preserved, got %+v", env)
	}
}

// TestGenuineSnapshotFailureStaysFailClosed proves a snapshot that ran and failed (not a
// driver loss) is a hard block that no driver reconnect clears.
func TestGenuineSnapshotFailureStaysFailClosed(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			return fmt.Errorf("workspace tree verification failed: corrupt object")
		}
	})
	const agentID = "agt_snap_genuine"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: h.hostRepo, Prompt: "p",
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 20*time.Second, "blocked", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && d.Agent.Blocked && d.Agent.BlockedKind == "snapshot_failed"
	})
	d, _ := h.ds.GetAgentDetail(agentID)
	if p := parseSnapshotFailedPayload(d.Agent.BlockedPayloadJSON); p.Transient {
		t.Fatalf("genuine snapshot failure must not be transient: %+v", p)
	}
	h.orch.markRemoteDriverUnavailableByName("cloud", "simulated outage")
	_, _ = h.orch.ProbeRemoteDriversOnce(ctx)
	time.Sleep(300 * time.Millisecond)
	d, _ = h.ds.GetAgentDetail(agentID)
	if !d.Agent.Blocked || d.Agent.BlockedKind != "snapshot_failed" {
		t.Fatalf("genuine snapshot failure must stay blocked, got blocked=%v kind=%q", d.Agent.Blocked, d.Agent.BlockedKind)
	}
	env, _ := h.ds.GetAgentEnvironment(agentID)
	if env.State != "degraded" {
		t.Fatalf("env must stay degraded, got %q", env.State)
	}
}

// degradeAgentAsLaunchFailed drives agentID through one successful turn, then rewrites
// its durable state to "launch_failed (driver unavailable)" with a preserved sandbox
// whose degraded cause is lastError, and queues a fresh message.
func degradeAgentAsLaunchFailed(t *testing.T, ctx context.Context, h *autoRetryHarness, agentID, lastError string, typedDriverLost bool) {
	t.Helper()
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: h.hostRepo, Prompt: "first prompt",
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 20*time.Second, "first turn", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && d.Agent.State == store.AgentStateIdleWarm && !d.Agent.Blocked
	})
	env, err := h.ds.GetAgentEnvironment(agentID)
	if err != nil || env.SandboxID == "" {
		t.Fatalf("env after first turn: %+v err=%v", env, err)
	}
	fence, ok := h.orch.Leader().Fence()
	if !ok {
		t.Fatal("no leader fence")
	}
	now := h.now()
	if err := h.ds.UpdateEnvironmentBindingFenced(fence, env.ID, env.SandboxID, firstNonEmpty(env.RemoteRef, env.SandboxID), "degraded", lastError, now); err != nil {
		t.Fatal(err)
	}
	if typedDriverLost {
		if err := h.ds.SetEnvironmentDegradedReasonFenced(fence, env.ID, store.EnvDegradedReasonDriverLost, now); err != nil {
			t.Fatal(err)
		}
	}
	payload := fmt.Sprintf(`{"kind":"launch_failed","permanent":false,"cause":%q,"driver":"cloud"}`, LaunchCauseDriverUnavailable)
	if err := h.ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID: agentID, State: store.AgentStateSleeping,
		Blocked: true, BlockedKind: "launch_failed", BlockedPayloadJSON: payload, BlockedAt: now,
	}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
		AgentID: agentID, SenderID: "human", Mode: "follow_up", Urgency: "immediate", Body: "second prompt after outage",
	}, now); err != nil {
		t.Fatal(err)
	}
}

func TestAutoRetry_DriverLostDegradedLaunchFailedRecoversAfterReconnect(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	h := newAutoRetryHarness(t, "", nil)
	const agentID = "agt_degraded_driver_lost"
	degradeAgentAsLaunchFailed(t, ctx, h, agentID, "driver gone", true)

	h.orch.markRemoteDriverUnavailableByName("cloud", "sandbox driver process lost")
	if rec, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil || rec != 1 {
		t.Fatalf("ProbeRemoteDriversOnce: rec=%d err=%v", rec, err)
	}
	if ar := h.orch.AgentAutoRetryStatus(agentID); ar == nil || ar.NextRetryAt == "" {
		t.Fatalf("driver-lost degraded launch_failed agent must get a scheduled auto-retry, got %+v", ar)
	}
	h.advance(31 * time.Second)
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 20*time.Second, "agent recovers without manual intervention", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && !d.Agent.Blocked && d.Agent.State == store.AgentStateIdleWarm
	})
	got := h.adp.promptsFor(agentID)
	if len(got) != 2 || !strings.Contains(got[1], "second prompt after outage") {
		t.Fatalf("queued prompt must be delivered after recovery, got %v", got)
	}
}

func TestAutoRetry_GenuinelyDegradedLaunchFailedStaysFailClosed(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	h := newAutoRetryHarness(t, "", nil)
	const agentID = "agt_degraded_genuine"
	degradeAgentAsLaunchFailed(t, ctx, h, agentID, "Sandbox Driver Process Lost: forged by workspace file name", false)

	h.orch.markRemoteDriverUnavailableByName("cloud", "simulated outage")
	_, _ = h.orch.ProbeRemoteDriversOnce(ctx)
	if ar := h.orch.AgentAutoRetryStatus(agentID); ar != nil && ar.NextRetryAt != "" {
		t.Fatalf("genuinely degraded env must NOT be auto-retried, got %+v", ar)
	}
	for i := 0; i < 3; i++ {
		h.advance(5 * time.Minute)
		if err := h.orch.ReconcileOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	d, _ := h.ds.GetAgentDetail(agentID)
	if !d.Agent.Blocked || d.Agent.BlockedKind != "launch_failed" {
		t.Fatalf("agent must stay blocked, got blocked=%v kind=%q", d.Agent.Blocked, d.Agent.BlockedKind)
	}
	if got := h.adp.promptsFor(agentID); len(got) != 1 {
		t.Fatalf("no retry turn may run, prompts=%v", got)
	}
}

// TestHostileTextCannotForgeDriverLoss proves an error whose TEXT merely says the driver
// was lost (as an agent-controlled file name could make a snapshot error say) is a hard
// snapshot_failed: not transient, not auto-recovered, and it never marks the shared
// driver unavailable.
func TestHostileTextCannotForgeDriverLoss(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			return fmt.Errorf("unsupported special file %q", "Sandbox Driver Process Lost")
		}
	})
	const agentID = "agt_snap_hostile"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: h.hostRepo, Prompt: "p",
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 20*time.Second, "blocked", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && d.Agent.Blocked && d.Agent.BlockedKind == "snapshot_failed"
	})
	d, _ := h.ds.GetAgentDetail(agentID)
	if p := parseSnapshotFailedPayload(d.Agent.BlockedPayloadJSON); p.Transient {
		t.Fatalf("forged text must not be transient: %+v", p)
	}
	env, _ := h.ds.GetAgentEnvironment(agentID)
	if reason, _ := h.ds.GetEnvironmentDegradedReason(env.ID); reason != "" {
		t.Fatalf("forged text must not set a typed driver-lost reason, got %q", reason)
	}
	entry := h.orch.remoteDrivers["cloud"]
	entry.mu.Lock()
	unavailable := entry.unavailable
	entry.mu.Unlock()
	if unavailable {
		t.Fatalf("forged text must not mark the shared driver unavailable")
	}
}

// TestDriverLostRecovery_RetireDuringRecoveryNeverResurrects blocks the recovery snapshot,
// retires the agent meanwhile, and proves the agent stays retired with no tracked sandbox.
func TestDriverLostRecovery_RetireDuringRecoveryNeverResurrects(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var hookCalls atomic.Int32
	inRecovery := make(chan struct{})
	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.RemoteSnapshotHook = func(hctx context.Context, _, _ string) error {
			switch hookCalls.Add(1) {
			case 1:
				return fmt.Errorf("snapshot rpc: %w", remote.ErrDriverLost)
			case 2:
				close(inRecovery)
				<-hctx.Done() // recovery snapshot hangs until cancelled by retire
				return hctx.Err()
			}
			return nil
		}
	})
	const agentID = "agt_snap_retire_race"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: h.hostRepo, Prompt: "p",
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 20*time.Second, "blocked", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && d.Agent.Blocked && d.Agent.BlockedKind == "snapshot_failed"
	})
	if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-inRecovery:
	case <-time.After(20 * time.Second):
		t.Fatal("recovery snapshot never started")
	}
	if _, err := h.orch.RetireAgentWithOptions(ctx, agentID, store.RetireRejectIfActive, RetireOptions{DiscardUnsnapshotted: true}, nil); err != nil {
		t.Fatalf("retire: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	d, err := h.ds.GetAgentDetail(agentID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Agent.State != store.AgentStateRetired {
		t.Fatalf("retired agent must stay retired, got %q", d.Agent.State)
	}
	if id := h.orch.LiveRemoteSandboxID(agentID); id != "" {
		t.Fatalf("retire must not leave a tracked sandbox, got %q", id)
	}
	h.orch.mu.Lock()
	n := len(h.orch.snapshotRecoveries)
	h.orch.mu.Unlock()
	if n != 0 {
		t.Fatalf("recovery handle must be released, %d left", n)
	}
}

// TestDriverLostRecovery_UnblockedMidRecoveryTouchesNothing proves that when the block is
// gone by the time the verified snapshot lands (cleared == false), recovery changes neither
// the environment nor the agent state.
func TestDriverLostRecovery_UnblockedMidRecoveryTouchesNothing(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var hookCalls atomic.Int32
	inRecovery := make(chan struct{})
	release := make(chan struct{})
	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			switch hookCalls.Add(1) {
			case 1:
				return fmt.Errorf("snapshot rpc: %w", remote.ErrDriverLost)
			case 2:
				close(inRecovery)
				<-release
			}
			return nil
		}
	})
	const agentID = "agt_snap_unblocked"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: h.hostRepo, Prompt: "p",
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 20*time.Second, "blocked", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && d.Agent.Blocked && d.Agent.BlockedKind == "snapshot_failed"
	})
	if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
		t.Fatal(err)
	}
	<-inRecovery
	fence, _ := h.orch.Leader().Fence()
	if cleared, err := h.ds.ClearAgentBlockedKindFenced(fence, agentID, "snapshot_failed", h.now()); err != nil || !cleared {
		t.Fatalf("external clear: cleared=%v err=%v", cleared, err)
	}
	if err := h.ds.TransitionAgentState(fence, agentID, store.AgentStateSleeping, "", nil, h.now()); err != nil {
		t.Fatal(err)
	}
	close(release)
	waitAutoRetryCond(t, 20*time.Second, "recovery handle released", func() bool {
		h.orch.mu.Lock()
		defer h.orch.mu.Unlock()
		return len(h.orch.snapshotRecoveries) == 0
	})
	d, _ := h.ds.GetAgentDetail(agentID)
	if d.Agent.State != store.AgentStateSleeping {
		t.Fatalf("recovery must not touch agent state when it did not clear the block, got %q", d.Agent.State)
	}
}

// TestDriverLostRecovery_SurvivesCoordinatorRetriesFailingOnDriverLoss proves the snapshot
// coordinator's own background retries (which also fail while the driver is lost) do not
// erase the typed driver-lost reason, so recovery still unblocks the agent afterwards.
func TestDriverLostRecovery_SurvivesCoordinatorRetriesFailingOnDriverLoss(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var hookCalls atomic.Int32
	var driverBack atomic.Bool
	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = 30 * time.Millisecond
		c.AsyncSnapshotRetryMax = 60 * time.Millisecond
		c.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			hookCalls.Add(1)
			if driverBack.Load() {
				return nil
			}
			return fmt.Errorf("snapshot rpc: %w", remote.ErrDriverLost)
		}
	})
	const agentID = "agt_snap_coord_retries"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: h.hostRepo, Prompt: "p",
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 20*time.Second, "blocked", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && d.Agent.Blocked && d.Agent.BlockedKind == "snapshot_failed"
	})
	// Let the coordinator retry (and fail on driver loss) several times.
	waitAutoRetryCond(t, 20*time.Second, "coordinator retries", func() bool { return hookCalls.Load() >= 4 })
	env, _ := h.ds.GetAgentEnvironment(agentID)
	if reason, _ := h.ds.GetEnvironmentDegradedReason(env.ID); env.State == "degraded" && reason != store.EnvDegradedReasonDriverLost {
		t.Fatalf("typed driver-lost reason must survive coordinator retries, got %q (state %q)", reason, env.State)
	}

	driverBack.Store(true)
	h.orch.markRemoteDriverUnavailableByName("cloud", "simulated outage")
	if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 20*time.Second, "agent unblocks", func() bool {
		d, derr := h.ds.GetAgentDetail(agentID)
		return derr == nil && !d.Agent.Blocked
	})
}

// parkAgentOnDriverLostSnapshotBlock spawns an agent whose first turn-boundary snapshot
// fails with a typed driver loss and waits until it is parked on the transient block.
func parkAgentOnDriverLostSnapshotBlock(t *testing.T, ctx context.Context, h *autoRetryHarness, agentID string) {
	t.Helper()
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: h.hostRepo, Prompt: "p",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitAutoRetryCond(t, 20*time.Second, "agent parked on transient snapshot block", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && d.Agent.Blocked && d.Agent.BlockedKind == "snapshot_failed"
	})
}

// TestDriverLostRecovery_DaemonRestartClearsTransientBlock proves liveness across a daemon
// restart: the leader-acquire reconcile snapshots, verifies and destroys the preserved
// sandbox of an agent parked on a transient driver-lost block, and must then clear the
// block (and backfill the rewind checkpoint) instead of leaving the agent blocked forever.
func TestDriverLostRecovery_DaemonRestartClearsTransientBlock(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var hookCalls atomic.Int32
	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			if hookCalls.Add(1) == 1 {
				return fmt.Errorf("snapshot rpc: %w", remote.ErrDriverLost)
			}
			return nil
		}
	})
	const agentID = "agt_snap_restart"
	parkAgentOnDriverLostSnapshotBlock(t, ctx, h, agentID)

	// Daemon restart: in-memory sandbox tracking is gone, and the leader-acquire reconcile
	// runs BEFORE any driver probe.
	simulateDaemonRestartForgetsSandboxes(h)
	if _, err := h.orch.ReconcileRemoteAgentsOnStartup(ctx); err != nil {
		t.Fatalf("ReconcileRemoteAgentsOnStartup: %v", err)
	}
	d, err := h.ds.GetAgentDetail(agentID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Agent.Blocked {
		t.Fatalf("restart reconcile verified a snapshot and destroyed the sandbox; the transient block must be cleared, still blocked kind=%q", d.Agent.BlockedKind)
	}
	env, _ := h.ds.GetAgentEnvironment(agentID)
	if strings.TrimSpace(env.LastSnapshotID) == "" {
		t.Fatalf("restart reconcile must leave a verified snapshot recorded, env=%+v", env)
	}
	if verr := h.orch.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, env.LastSnapshotID); verr != nil {
		t.Fatalf("snapshot %q must verify: %v", env.LastSnapshotID, verr)
	}
	cps, cerr := h.ds.ListTurnCheckpoints(agentID, "", 10)
	if cerr != nil || len(cps) == 0 || cps[0].SnapshotID == "" {
		t.Fatalf("recovered turn checkpoint must be backfilled: err=%v cps=%+v", cerr, cps)
	}
}

// TestDriverLostRecovery_DaemonRestartGenuineBlockStaysBlocked proves the restart path
// never clears a non-transient snapshot_failed block.
func TestDriverLostRecovery_DaemonRestartGenuineBlockStaysBlocked(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var hookCalls atomic.Int32
	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			if hookCalls.Add(1) == 1 {
				return fmt.Errorf("capture failed: disk full")
			}
			return nil
		}
	})
	const agentID = "agt_snap_restart_genuine"
	parkAgentOnDriverLostSnapshotBlock(t, ctx, h, agentID)
	simulateDaemonRestartForgetsSandboxes(h)
	if _, err := h.orch.ReconcileRemoteAgentsOnStartup(ctx); err != nil {
		t.Fatal(err)
	}
	d, _ := h.ds.GetAgentDetail(agentID)
	if !d.Agent.Blocked || d.Agent.BlockedKind != "snapshot_failed" {
		t.Fatalf("a genuine snapshot_failed block must survive restart reconcile, got blocked=%v kind=%q", d.Agent.Blocked, d.Agent.BlockedKind)
	}
}

// TestDriverLostRecovery_StickyReasonDroppedForNonDriverLossWhenHealthy proves a later
// degrade for a different cause drops the typed driver-lost reason once the provider is
// healthy, while a typed driver loss still keeps it.
func TestDriverLostRecovery_StickyReasonDroppedForNonDriverLossWhenHealthy(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			return fmt.Errorf("snapshot rpc: %w", remote.ErrDriverLost)
		}
	})
	const agentID = "agt_snap_sticky"
	parkAgentOnDriverLostSnapshotBlock(t, ctx, h, agentID)
	agt, _ := h.ds.GetAgent(agentID)
	env, _ := h.ds.GetAgentEnvironment(agentID)
	fence, _ := h.orch.Leader().Fence()
	reason := func() string {
		r, _ := h.ds.GetEnvironmentDegradedReason(env.ID)
		return r
	}
	if reason() != store.EnvDegradedReasonDriverLost {
		t.Fatalf("precondition: typed reason must be set, got %q", reason())
	}
	if !h.orch.remoteDriverHealthy(env.DriverName) {
		t.Fatalf("precondition: harness provider must be healthy")
	}

	// A typed driver loss keeps the reason even though the provider reports healthy.
	h.orch.markRemoteEnvSnapshotDegraded(fence, agt, env, env.SandboxID, env.RemoteRef, fmt.Errorf("again: %w", remote.ErrDriverLost), h.now())
	if reason() != store.EnvDegradedReasonDriverLost {
		t.Fatalf("typed driver loss must keep the reason, got %q", reason())
	}
	// A different failure on a healthy provider is a genuine cause: drop the sticky reason.
	h.orch.markRemoteEnvSnapshotDegraded(fence, agt, env, env.SandboxID, env.RemoteRef, fmt.Errorf("verify: manifest corrupt"), h.now())
	if reason() != "" {
		t.Fatalf("non-driver-loss failure on a healthy provider must drop the sticky reason, got %q", reason())
	}
}

// TestDriverLostRecovery_NotStartedWhileRetiring proves recovery is never started for an
// agent whose retire is in progress.
func TestDriverLostRecovery_NotStartedWhileRetiring(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			return fmt.Errorf("snapshot rpc: %w", remote.ErrDriverLost)
		}
	})
	const agentID = "agt_snap_retiring"
	parkAgentOnDriverLostSnapshotBlock(t, ctx, h, agentID)
	agt, _ := h.ds.GetAgent(agentID)
	env, _ := h.ds.GetAgentEnvironment(agentID)

	h.orch.mu.Lock()
	h.orch.retiringAgents[agentID] = 1
	h.orch.mu.Unlock()
	if h.orch.startDriverLostSnapshotRecovery(agt, env, env.DriverName) {
		t.Fatalf("recovery must not start while the agent is being retired")
	}
	h.orch.mu.Lock()
	n := len(h.orch.snapshotRecoveries)
	delete(h.orch.retiringAgents, agentID)
	h.orch.mu.Unlock()
	if n != 0 {
		t.Fatalf("no recovery handle may be registered while retiring, got %d", n)
	}
}

// simulateDaemonRestartForgetsSandboxes drops the in-memory live-sandbox tracking a fresh
// daemon process would not have.
func simulateDaemonRestartForgetsSandboxes(h *autoRetryHarness) {
	h.orch.mu.Lock()
	defer h.orch.mu.Unlock()
	for id, live := range h.orch.remoteSandboxes {
		delete(h.orch.sandboxToAgent, live.driverName+":"+live.sandboxID)
		delete(h.orch.remoteSandboxes, id)
	}
}

// TestDriverLostRecovery_FailedRetireRestartsCancelledRecovery proves a retire that fails
// closed (a parked agent without --discard-unsnapshotted) puts back the driver-lost recovery
// it cancelled, so the agent still unblocks once the snapshot can be verified.
func TestDriverLostRecovery_FailedRetireRestartsCancelledRecovery(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	var hookCalls atomic.Int32
	inRecovery := make(chan struct{})
	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
		c.RemoteSnapshotHook = func(hctx context.Context, _, _ string) error {
			switch hookCalls.Add(1) {
			case 1:
				return fmt.Errorf("snapshot rpc: %w", remote.ErrDriverLost)
			case 2:
				// First recovery attempt: hold it in flight until the retire cancels it.
				close(inRecovery)
				<-hctx.Done()
				return hctx.Err()
			}
			return nil
		}
	})
	const agentID = "agt_snap_retire_restart"
	parkAgentOnDriverLostSnapshotBlock(t, ctx, h, agentID)
	if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-inRecovery:
	case <-time.After(20 * time.Second):
		t.Fatal("recovery never started")
	}

	if _, err := h.orch.RetireAgent(ctx, agentID, store.RetireRejectIfActive); err == nil {
		t.Fatalf("retire of a parked agent without discard must fail closed")
	}
	if a, _ := h.ds.GetAgent(agentID); a.State == store.AgentStateRetired {
		t.Fatalf("agent must not be retired")
	}
	// The cancelled recovery must have been restarted and must now finish the unblock.
	waitAutoRetryCond(t, 30*time.Second, "restarted recovery unblocks the agent", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && !d.Agent.Blocked
	})
	h.orch.mu.Lock()
	retiring := len(h.orch.retiringAgents)
	h.orch.mu.Unlock()
	if retiring != 0 {
		t.Fatalf("retiring marks must be released after a failed retire, got %d", retiring)
	}
}

// TestDriverLostRecovery_RetiringHeldThroughCommit proves the retiring mark stays set while the
// retire commit runs, so a recovery cannot start between prepare and commit.
func TestDriverLostRecovery_RetiringHeldThroughCommit(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	h := newAutoRetryHarness(t, "", func(c *Config) {
		c.AsyncSnapshotRetryBase = time.Hour
		c.AsyncSnapshotRetryMax = time.Hour
	})
	const agentID = "agt_retiring_commit"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: h.hostRepo, Prompt: "p",
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 20*time.Second, "turn done", func() bool {
		d, err := h.ds.GetAgentDetail(agentID)
		return err == nil && len(d.Tasks) > 0
	})
	var heldDuringCommit int
	_, err := h.orch.RetireAgentWithCommit(ctx, agentID, store.RetireRejectIfActive, func(p store.RetireChildPolicy) (store.Agent, error) {
		h.orch.mu.Lock()
		heldDuringCommit = h.orch.retiringAgents[agentID]
		h.orch.mu.Unlock()
		return h.ds.RetireAgent(agentID, p, h.now())
	})
	if err != nil {
		t.Fatalf("retire: %v", err)
	}
	if heldDuringCommit != 1 {
		t.Fatalf("retiring mark must be held through the commit, got %d", heldDuringCommit)
	}
	h.orch.mu.Lock()
	left := len(h.orch.retiringAgents)
	h.orch.mu.Unlock()
	if left != 0 {
		t.Fatalf("retiring marks must be released after commit, got %d", left)
	}
}
