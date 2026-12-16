package orchestrator_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
)

// newSleepingModeBAgent returns a sleeping remote Mode B agent. After it sleeps, any further
// remote snapshot attempt fails (simulating no reachable executor), so retire only succeeds
// if it correctly skips the post-quiesce snapshot.
func newSleepingModeBAgent(t *testing.T, suspend bool) (*modeBTestHarness, string) {
	h, aid, _ := newSleepingModeBAgentWT(t, suspend, "")
	return h, aid
}

func newSleepingModeBAgentWT(t *testing.T, suspend bool, worktree string) (*modeBTestHarness, string, *atomic.Bool) {
	t.Helper()
	var clockOffset atomic.Int64
	var failSnapshots atomic.Bool
	args := []string{
		"--isolation", "I3",
		"--egress-profiles", "anthropic-model=pol-anthropic;npm-only=pol-npm",
		"--gateway-ca-path", "/etc/ssl/certs/yoke-test-gateway-ca.pem",
	}
	if !suspend {
		args = append(args, "--no-suspend")
	}
	h := newRemoteModeBHarnessWithDriverArgs(t, map[string]string{"remote-cc.toml": remoteModeBCCSpec}, args,
		func(_ *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config) {
			ocfg.RemoteIdleTimeout = 500 * time.Millisecond
			ocfg.RemoteSnapshotHook = func(context.Context, string, string) error {
				if failSnapshots.Load() {
					return errors.New("no live remote executor available (injected)")
				}
				return nil
			}
			ocfg.Now = func() time.Time { return time.Now().UTC().Add(time.Duration(clockOffset.Load())) }
		})
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_sleep_retire", Name: "sleep-retire", SpecRef: "remote-cc", Harness: "claude-code",
		DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
		WorktreePath: worktree,
		Prompt:       "WRITE:a.txt:turn1",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := sp.Detail.Agent.ID
	waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
	clockOffset.Store(int64(3 * time.Second))
	h.orch.Notify()
	waitForModeB(t, 10*time.Second, func() bool {
		a, gerr := h.ds.GetAgent(aid)
		return gerr == nil && a.State == store.AgentStateSleeping
	}, "agent sleeping")
	failSnapshots.Store(true)
	return h, aid, &failSnapshots
}

// A sleeping remote Mode B agent whose idle-sleep snapshots were verified has nothing newer to
// capture, so retire must succeed even when no executor can reach its (suspended or gone) sandbox.
func TestRemoteModeB_RetireSleepingCleanAgent(t *testing.T) {
	orchestrator.ParallelTest(t)
	for _, suspend := range []bool{false, true} {
		name := "sandbox_destroyed_on_sleep"
		if suspend {
			name = "sandbox_suspended"
		}
		t.Run(name, func(t *testing.T) {
			h, aid := newSleepingModeBAgent(t, suspend)
			if _, err := h.orch.RetireAgent(h.ctx, aid, store.RetireRejectIfActive); err != nil {
				t.Fatalf("retire of clean sleeping agent: %v", err)
			}
			if a, err := h.ds.GetAgent(aid); err != nil || a.State != store.AgentStateRetired {
				t.Fatalf("expected retired, got %+v err=%v", a, err)
			}
		})
	}
}

// Sleeping agents that are not provably clean must still refuse retire (fail closed).
func TestRemoteModeB_RetireSleepingRefusesPendingDegradedUnverified(t *testing.T) {
	orchestrator.ParallelTest(t)
	for _, tc := range []string{"snapshot_pending", "degraded", "unverified"} {
		t.Run(tc, func(t *testing.T) {
			h, aid := newSleepingModeBAgent(t, true)
			env, _ := h.ds.GetAgentEnvironment(aid)
			fence, ok := h.orch.Leader().Fence()
			if !ok {
				t.Fatal("missing leader fence")
			}
			now := time.Now().UTC()
			switch tc {
			case "snapshot_pending":
				if err := h.ds.SetEnvironmentSnapshotPendingFenced(fence, env.ID, true, now); err != nil {
					t.Fatal(err)
				}
			case "degraded":
				if err := h.ds.UpdateEnvironmentBindingFenced(fence, env.ID, env.SandboxID, env.RemoteRef, "degraded", "boom", now); err != nil {
					t.Fatal(err)
				}
			case "unverified":
				if err := h.ds.UpdateEnvironmentLastSnapshot(fence, env.ID, "snap_does_not_exist", now); err != nil {
					t.Fatal(err)
				}
			}
			_, err := h.orch.RetireAgent(h.ctx, aid, store.RetireRejectIfActive)
			if err == nil {
				t.Fatalf("%s: retire must refuse", tc)
			}
			if a, gerr := h.ds.GetAgent(aid); gerr != nil || a.State == store.AgentStateRetired {
				t.Fatalf("%s: agent must not be retired, got %+v err=%v", tc, a, gerr)
			}
		})
	}
}

// wt-pre-remove on a sleeping remote Mode B agent: refuses while changes are unpromoted,
// then (after promote) is allowed and retires the agent without needing a live executor.
func TestRemoteModeB_WTPreRemoveSleepingAgent(t *testing.T) {
	orchestrator.ParallelTest(t)
	for _, suspend := range []bool{false, true} {
		name := "sandbox_destroyed_on_sleep"
		if suspend {
			name = "sandbox_suspended"
		}
		t.Run(name, func(t *testing.T) {
			repo := initTestGitRepo(t)
			h, aid, fail := newSleepingModeBAgentWT(t, suspend, repo)
			fail.Store(false)

			res, err := h.orch.WTPreRemove(h.ctx, orchestrator.WTPreRemoveRequest{WorktreePath: repo}, nil)
			if err != nil || res.Allowed || len(res.Blocking) != 1 || len(res.Retired) != 0 {
				t.Fatalf("unpromoted sleeping agent must refuse without retiring, got res=%+v err=%v", res, err)
			}
			if _, err := h.orch.PromoteAgentWorkspace(h.ctx, aid, orchestrator.PromoteWorkspaceReq{TargetRef: "yoke/sleeping"}); err != nil {
				t.Fatalf("PromoteAgentWorkspace: %v", err)
			}
			fail.Store(true) // any new snapshot attempt now fails: retire must not need one
			res, err = h.orch.WTPreRemove(h.ctx, orchestrator.WTPreRemoveRequest{WorktreePath: repo}, nil)
			if err != nil || !res.Allowed || len(res.Retired) != 1 || res.Retired[0].AgentID != aid || res.Retired[0].WorkLost {
				t.Fatalf("promoted sleeping agent must be allowed and retired, got res=%+v err=%v", res, err)
			}
			if a, gerr := h.ds.GetAgent(aid); gerr != nil || a.State != store.AgentStateRetired {
				t.Fatalf("expected retired, got %+v err=%v", a, gerr)
			}
		})
	}
}

// blockSleepingAgent parks a sleeping agent on a block of the given kind, as a failed launch
// (launch_failed) or a failed snapshot (snapshot_failed) would.
func blockSleepingAgent(t *testing.T, h *modeBTestHarness, aid, kind string) {
	t.Helper()
	fence, ok := h.orch.Leader().Fence()
	if !ok {
		t.Fatal("missing leader fence")
	}
	if err := h.ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID:            aid,
		State:              store.AgentStateSleeping,
		Blocked:            true,
		BlockedKind:        kind,
		BlockedPayloadJSON: `{"kind":"` + kind + `"}`,
		BlockedAt:          time.Now().UTC(),
	}, time.Now().UTC()); err != nil {
		t.Fatalf("CommitTurnOutcome(block %s): %v", kind, err)
	}
}

// An agent whose launch attempts were exhausted (launch_failed) holds nothing trusted that is
// newer than its last verified snapshots: clean retire must succeed without a live executor,
// exactly like the plain sleeping case.
func TestRemoteModeB_RetireLaunchFailedSleepingCleanAgent(t *testing.T) {
	orchestrator.ParallelTest(t)
	h, aid := newSleepingModeBAgent(t, true)
	blockSleepingAgent(t, h, aid, "launch_failed")
	if _, err := h.orch.RetireAgent(h.ctx, aid, store.RetireRejectIfActive); err != nil {
		t.Fatalf("retire of clean launch_failed sleeping agent: %v", err)
	}
	if a, err := h.ds.GetAgent(aid); err != nil || a.State != store.AgentStateRetired {
		t.Fatalf("expected retired, got %+v err=%v", a, err)
	}
}

// Only launch_failed is provably clean; other blocks, and a launch_failed agent whose snapshots
// are degraded or unverified, still fail closed with the discard hint.
func TestRemoteModeB_RetireBlockedSleepingStillFailsClosed(t *testing.T) {
	orchestrator.ParallelTest(t)
	for _, tc := range []string{"snapshot_failed", "launch_failed_degraded", "launch_failed_unverified"} {
		t.Run(tc, func(t *testing.T) {
			h, aid := newSleepingModeBAgent(t, true)
			env, _ := h.ds.GetAgentEnvironment(aid)
			fence, _ := h.orch.Leader().Fence()
			now := time.Now().UTC()
			switch tc {
			case "snapshot_failed":
				blockSleepingAgent(t, h, aid, "snapshot_failed")
			case "launch_failed_degraded":
				blockSleepingAgent(t, h, aid, "launch_failed")
				if err := h.ds.UpdateEnvironmentBindingFenced(fence, env.ID, env.SandboxID, env.RemoteRef, "degraded", "boom", now); err != nil {
					t.Fatal(err)
				}
			case "launch_failed_unverified":
				blockSleepingAgent(t, h, aid, "launch_failed")
				if err := h.ds.UpdateEnvironmentLastSnapshot(fence, env.ID, "snap_does_not_exist", now); err != nil {
					t.Fatal(err)
				}
			}
			_, err := h.orch.RetireAgent(h.ctx, aid, store.RetireRejectIfActive)
			if err == nil {
				t.Fatalf("%s: retire must fail closed", tc)
			}
			if !errors.Is(err, orchestrator.ErrUnsnapshottedWork) {
				t.Fatalf("%s: want ErrUnsnapshottedWork with the discard hint, got %v", tc, err)
			}
			if a, gerr := h.ds.GetAgent(aid); gerr != nil || a.State == store.AgentStateRetired {
				t.Fatalf("%s: agent must not be retired, got %+v err=%v", tc, a, gerr)
			}
		})
	}
}
