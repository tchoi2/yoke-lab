package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/claudecode"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/adapter/opencode"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

type stubRemoteExecutor struct{}

func (stubRemoteExecutor) Read(context.Context, executor.ReadReq) (executor.ReadResp, error) {
	return executor.ReadResp{}, nil
}
func (stubRemoteExecutor) Write(context.Context, executor.WriteReq) (executor.WriteResp, error) {
	return executor.WriteResp{}, nil
}
func (stubRemoteExecutor) Edit(context.Context, executor.EditReq) (executor.EditResp, error) {
	return executor.EditResp{}, nil
}
func (stubRemoteExecutor) Exec(context.Context, executor.ExecReq) (executor.ExecResp, error) {
	return executor.ExecResp{}, nil
}
func (stubRemoteExecutor) Upload(context.Context, executor.UploadReq) (executor.UploadResp, error) {
	return executor.UploadResp{}, nil
}
func (stubRemoteExecutor) Download(context.Context, executor.DownloadReq) (executor.DownloadResp, error) {
	return executor.DownloadResp{}, nil
}
func (stubRemoteExecutor) PTYAttach(context.Context, executor.PTYAttachReq) (executor.PTYStream, error) {
	return nil, errors.New("unsupported")
}

// TestRemoteBlocker1_NonExecutorHarnessRejectedAllLayers pins Blocker 1 across all 4 layers:
//  1. spec.Compile(RemotePlacement: true) rejects claude-code & opencode.
//  2. SpawnManagedAgent rejects specs resolving to claude-code or explicit opencode harness.
//  3. RequestRollover rejects rolling over a remote agent to claude-code / opencode.
//  4. claudecode.Adapter.StartOrWake & opencode.Adapter.StartOrWake reject non-nil Executor.
func TestRemoteBlocker1_NonExecutorHarnessRejectedAllLayers(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Layer 1: spec.Compile(RemotePlacement: true) rejects non-Executor harnesses.
	ccOnlySpecTOML := `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-cc-only"
description = "I3 spec targeting claude-code"

[execution]
harnesses = ["claude-code"]
min_isolation = "I3"

[payload]
permission_mode = "bypassPermissions"
`
	dualHarnessSpecTOML := `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-dual"
description = "I3 spec listing both native and claude-code"

[execution]
harnesses = ["yoke-native", "claude-code", "opencode"]
min_isolation = "I3"

[payload]
permission_mode = "bypassPermissions"
`
	specIdx := initCommittedSpecIndex(t, map[string]string{
		"remote-cc-only.toml": ccOnlySpecTOML,
		"remote-dual.toml":    dualHarnessSpecTOML,
	}, nil)

	resolvedDual, err := specIdx.Resolve("remote-dual", false)
	if err != nil {
		t.Fatalf("Resolve(remote-dual): %v", err)
	}
	if _, err := spec.Compile(resolvedDual, claudecode.Descriptor(), spec.BoundedOverrides{}, spec.CompileOptions{
		RemotePlacement:  true,
		RuntimeIsolation: "I3",
	}); !errors.Is(err, spec.ErrUnsupportedRemoteHarness) {
		t.Fatalf("Layer 1 (claude-code): want ErrUnsupportedRemoteHarness, got %v", err)
	}
	if _, err := spec.Compile(resolvedDual, opencode.Descriptor(), spec.BoundedOverrides{}, spec.CompileOptions{
		RemotePlacement:  true,
		RuntimeIsolation: "I3",
	}); !errors.Is(err, spec.ErrUnsupportedRemoteHarness) {
		t.Fatalf("Layer 1 (opencode): want ErrUnsupportedRemoteHarness, got %v", err)
	}

	// Setup orchestrator for Layers 2 & 3.
	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	ccAdp, err := claudecode.New(claudecode.Config{Store: ds})
	if err != nil {
		t.Fatalf("claudecode.New: %v", err)
	}
	ocAdp, err := opencode.New(opencode.Config{Store: ds})
	if err != nil {
		t.Fatalf("opencode.New: %v", err)
	}
	t.Cleanup(func() { _ = ocAdp.Close() })

	// Layer 4: Direct adapter StartOrWake defense-in-depth rejects non-nil Executor!
	if _, err := ccAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agt_cc_direct",
		WorkDir:  ".",
		Executor: stubRemoteExecutor{},
	}); !errors.Is(err, adapter.ErrUnsupportedCapability) {
		t.Fatalf("Layer 4 (claudecode.StartOrWake with Executor): want ErrUnsupportedCapability, got %v", err)
	}
	if _, err := ocAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agt_oc_direct",
		WorkDir:  ".",
		Executor: stubRemoteExecutor{},
	}); !errors.Is(err, adapter.ErrUnsupportedCapability) {
		t.Fatalf("Layer 4 (opencode.StartOrWake with Executor): want ErrUnsupportedCapability, got %v", err)
	}

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp, ccAdp, ocAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: prov, MinIsolation: "I3"},
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)

	// Layer 2: SpawnManagedAgent rejects remote Mode B specs resolving to claude-code or
	// explicit opencode without an egress profile (remote Mode B requires an egress profile).
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:    "remote-cc-only",
		DriverName: "cloud",
		WorkDir:    hostRepo,
	}); !errors.Is(err, orchestrator.ErrRemoteModeBEgressProfileRequired) {
		t.Fatalf("Layer 2 (spec harnesses[0]=claude-code without egress profile): want ErrRemoteModeBEgressProfileRequired, got %v", err)
	}
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:    "remote-dual",
		Harness:    "opencode",
		DriverName: "cloud",
		WorkDir:    hostRepo,
	}); !errors.Is(err, orchestrator.ErrRemoteModeBEgressProfileRequired) {
		t.Fatalf("Layer 2 (explicit Harness=opencode without egress profile): want ErrRemoteModeBEgressProfileRequired, got %v", err)
	}

	// Spawn a valid remote yoke-native agent, then verify Layer 3 (rollover to claude-code or
	// opencode without an egress profile fails closed with ErrRemoteModeBEgressProfileRequired).
	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:         "agt_remote_native_b1",
		SpecRef:    "remote-dual",
		Harness:    "yoke-native",
		DriverName: "cloud",
		WorkDir:    hostRepo,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(yoke-native): %v", err)
	}
	if _, err := orch.RequestRollover(ctx, orchestrator.RolloverRequest{
		AgentID:       spawned.Detail.Agent.ID,
		Mode:          "fresh",
		TargetHarness: "claude-code",
	}); !errors.Is(err, orchestrator.ErrRemoteModeBEgressProfileRequired) {
		t.Fatalf("Layer 3 (rollover to claude-code without egress profile): want ErrRemoteModeBEgressProfileRequired, got %v", err)
	}
	if _, err := orch.RequestRollover(ctx, orchestrator.RolloverRequest{
		AgentID:       spawned.Detail.Agent.ID,
		Mode:          "fresh",
		TargetHarness: "opencode",
	}); !errors.Is(err, orchestrator.ErrRemoteModeBEgressProfileRequired) {
		t.Fatalf("Layer 3 (rollover to opencode without egress profile): want ErrRemoteModeBEgressProfileRequired, got %v", err)
	}
}

// TestRemoteBlocker2_MidTurnSandboxLossCommitsFailedAndRehydrates pins Blocker 2:
// when a remote sandbox is unexpectedly killed/destroyed mid-turn, executeTurn MUST
// commit the turn as failed/interrupted and transition the agent to sleeping (NEVER
// stuck active forever!), and the next Wake MUST rehydrate from last_snapshot_id.
func TestRemoteBlocker2_MidTurnSandboxLossCommitsFailedAndRehydrates(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var turnNum atomic.Int32
	turn2Entered := make(chan struct{})
	turn2Proceed := make(chan struct{})
	var turn3SawFile atomic.Bool

	llm := &scriptedLLMProvider{
		fn: func(_ context.Context, _ int, req provider.GenerateRequest) (provider.GenerateResult, error) {
			tn := turnNum.Load()
			lastMsg := req.Messages[len(req.Messages)-1]
			for _, part := range lastMsg.Parts {
				if part.FunctionResponse != nil {
					if tn == 3 && strings.Contains(fmt.Sprintf("%v", part.FunctionResponse.Response), "survived-mid-turn-crash") {
						turn3SawFile.Store(true)
					}
					return provider.GenerateResult{Parts: []store.MessagePart{{Text: fmt.Sprintf("turn %d done", tn)}}}, nil
				}
			}
			switch tn {
			case 1:
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_t1_write",
							Name: "write",
							Args: json.RawMessage(`{"path":"src/before_crash.txt","content":"survived-mid-turn-crash\n"}`),
						},
					}},
				}, nil
			case 2:
				// Signal test that Turn 2 is in-flight, wait until test kills the sandbox, then invoke bash on the dead sandbox!
				select {
				case <-turn2Entered:
				default:
					close(turn2Entered)
				}
				<-turn2Proceed
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_t2_bash",
							Name: "bash",
							Args: json.RawMessage(`{"command":"echo on-dead-sandbox"}`),
						},
					}},
				}, nil
			default:
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_t3_read",
							Name: "read",
							Args: json.RawMessage(`{"path":"src/before_crash.txt"}`),
						},
					}},
				}, nil
			}
		},
	}

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    llm,
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{
		"remote-worker.toml": remoteWorkerSpecTOML,
	}, nil)

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: prov, MinIsolation: "I3"},
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_midturn_loss"
	turnNum.Store(1)
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 1 write",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 snapshot", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
	sb1 := orch.LiveRemoteSandboxID(agentID)

	// Start Turn 2; once in-flight inside LLM call, forcibly destroy sb1 on the driver!
	turnNum.Store(2)
	if _, err := orch.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "Turn 2 mid-turn loss"}); err != nil {
		t.Fatalf("Wake(t2): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t2): %v", err)
	}
	select {
	case <-turn2Entered:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for Turn 2 to enter LLM call")
	}

	if err := prov.DestroySandbox(ctx, sb1); err != nil {
		t.Fatalf("force destroy sb1 mid-turn: %v", err)
	}
	// Give SubscribeState a brief moment to deliver the loss event before Turn 2 finishes.
	waitForCondition(t, 5*time.Second, "sandbox untracked by watcher", func() bool {
		return orch.LiveRemoteSandboxID(agentID) == ""
	})
	close(turn2Proceed)

	// Agent MUST NOT stay stuck active; it MUST commit Turn 2 as failed/interrupted and transition to sleeping!
	waitForCondition(t, 15*time.Second, "agent transitions to sleeping after mid-turn loss", func() bool {
		agt, aerr := ds.GetAgent(agentID)
		return aerr == nil && agt.State == store.AgentStateSleeping
	})
	tasks, err := ds.ListTasks(store.TaskFilter{AgentID: agentID, Limit: 10})
	if err != nil {
		t.Fatalf("ListTasks: %v", err)
	}
	foundInterrupted := false
	for _, tsk := range tasks {
		if tsk.Status == store.TaskStatusFailed && tsk.Outcome == "interrupted" {
			foundInterrupted = true
		}
	}
	if !foundInterrupted {
		t.Fatalf("expected failed/interrupted task record for mid-turn sandbox loss, got %+v", tasks)
	}

	// Next Wake (Turn 3) MUST rehydrate cleanly from Turn 1's snapshot and read src/before_crash.txt!
	turnNum.Store(3)
	if _, err := orch.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "Turn 3 verify rehydrate"}); err != nil {
		t.Fatalf("Wake(t3): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t3): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 3 completion after rehydrate", func() bool {
		agt, aerr := ds.GetAgent(agentID)
		return aerr == nil && agt.State == store.AgentStateIdleWarm && turn3SawFile.Load()
	})
}

// TestRemoteFix3_DegradedClearsAfterSuccessfulSnapshot pins Should-fix 3:
// after a snapshot failure puts an environment into "degraded", a later successful
// turn/snapshot resets env.state to "running", clears last_error & snapshot_failed block,
// and enables idle sleep to destroy the sandbox normally.
func TestRemoteFix3_DegradedClearsAfterSuccessfulSnapshot(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	var failSnap atomic.Bool
	failSnap.Store(true)

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
		Now:         nowFn,
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		Now:             nowFn,
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		RemoteIdleTimeout:   time.Minute,
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		Leader:              orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: nowFn},
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			if failSnap.Load() {
				return errors.New("transient snapshot error")
			}
			return nil
		},
		Now: nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_fix3_degraded"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 1 (fails snapshot)",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 degraded", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Environment != nil && det.Environment.State == "degraded" && det.Agent.BlockedKind == "snapshot_failed"
	})
	sbID := orch.LiveRemoteSandboxID(agentID)

	// Idle sleep skips destroy while degraded.
	advance(2 * time.Minute)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(idle while degraded): %v", err)
	}
	if prov.SandboxState(sbID) != sandboxdriver.StateRunning {
		t.Fatalf("degraded sandbox must not be destroyed on idle sleep")
	}

	// Turn 2 succeeds snapshot -> degraded MUST clear to "running", last_error == "", Blocked == false!
	failSnap.Store(false)
	if _, err := orch.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "Turn 2 (succeeds snapshot)"}); err != nil {
		t.Fatalf("Wake(t2): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t2): %v", err)
	}
	waitForCondition(t, 15*time.Second, "degraded cleared to running", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Environment != nil && det.Environment.State == "running" &&
			det.Environment.LastError == "" && det.Environment.LastSnapshotID != "" && !det.Agent.Blocked
	})

	// Now advancing past RemoteIdleTimeout MUST sleep & destroy the sandbox normally!
	advance(2 * time.Minute)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(idle after recovery): %v", err)
	}
	detAfterSleep, err := ds.GetAgentDetail(agentID)
	if err != nil {
		t.Fatalf("GetAgentDetail: %v", err)
	}
	if detAfterSleep.Agent.State != store.AgentStateSleeping || prov.SandboxState(sbID) != sandboxdriver.StateUnknown {
		t.Fatalf("expected sleeping + destroyed after degraded cleared, got state=%s sbState=%s",
			detAfterSleep.Agent.State, prov.SandboxState(sbID))
	}
}

// TestRemoteFix4a_GracefulStopSnapshotsAndPreservesDegradedSandbox pins Should-fix 4(a):
// Stop() snapshots healthy sandboxes before destroying them, and detaches degraded/unsnapshotted
// sandboxes so neither Stop() nor Provider.Close() destroys their unpersisted work.
func TestRemoteFix4a_GracefulStopSnapshotsAndPreservesDegradedSandbox(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	sbRoot := filepath.Join(tmp, "sb-root")
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--root", sbRoot, "--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	sink := &eventCollector{}
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		EventSink:           sink,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, agentID, _ string) error {
			if agentID == "agt_4a_degraded" {
				return errors.New("degraded snapshot storage down")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	for _, id := range []string{"agt_4a_healthy", "agt_4a_degraded"} {
		if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			ID:      id,
			SpecRef: "remote-worker",
			WorkDir: hostRepo,
			Prompt:  "run",
		}); err != nil {
			t.Fatalf("SpawnManagedAgent(%s): %v", id, err)
		}
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, 15*time.Second, "both agents finished turn 1", func() bool {
		d1, e1 := ds.GetAgentDetail("agt_4a_healthy")
		d2, e2 := ds.GetAgentDetail("agt_4a_degraded")
		return e1 == nil && e2 == nil && d1.Agent.State == store.AgentStateIdleWarm && d2.Agent.BlockedKind == "snapshot_failed"
	})

	healthySb := orch.LiveRemoteSandboxID("agt_4a_healthy")
	degradedSb := orch.LiveRemoteSandboxID("agt_4a_degraded")

	// Stop orchestrator FIRST (before closing the local fakedriver subprocess, which cleans its own temp dir on EOF).
	orch.Stop()

	// Healthy sandbox MUST be destroyed by Stop() AFTER verified snapshot;
	// degraded sandbox MUST be detached (NOT destroyed — still running on the driver & dir intact on disk)!
	if _, err := os.Stat(filepath.Join(sbRoot, healthySb)); !os.IsNotExist(err) {
		t.Fatalf("expected healthy sandbox %q dir removed after verified shutdown snapshot, stat err=%v", healthySb, err)
	}
	if _, err := os.Stat(filepath.Join(sbRoot, degradedSb)); err != nil {
		t.Fatalf("expected degraded sandbox %q dir preserved (detached, NOT destroyed) on Stop(), stat err=%v", degradedSb, err)
	}
	if stResp, serr := prov.Client().SandboxStatus(ctx, degradedSb); serr != nil || stResp.State != sandboxdriver.StateRunning {
		t.Fatalf("expected degraded sandbox %q still running on driver after Stop(), got resp=%+v err=%v", degradedSb, stResp, serr)
	}
	envDeg, err := ds.GetAgentEnvironment("agt_4a_degraded")
	if err != nil || envDeg.State != "degraded" || envDeg.SandboxID != degradedSb {
		t.Fatalf("expected degraded env to retain sandbox_id after Stop(), got %+v err=%v", envDeg, err)
	}

	_ = prov.Close()

	foundShutdownWarn := false
	for _, ev := range sink.Events() {
		if ev.Type == "remote.shutdown_unsnapshotted" && ev.AgentID == "agt_4a_degraded" {
			foundShutdownWarn = true
		}
	}
	if !foundShutdownWarn {
		t.Fatalf("expected C6 remote.shutdown_unsnapshotted event for degraded agent, got %+v", sink.Events())
	}
}

// TestRemoteFix4b_TerminateBestEffortSnapshotsBeforeReap pins Should-fix 4(b):
// Terminate attempts a best-effort Zone 1 snapshot before reaping the live remote sandbox
// and emits C6 remote.terminate_snapshot recording success or failure.
func TestRemoteFix4b_TerminateBestEffortSnapshotsBeforeReap(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var failSnap atomic.Bool
	failSnap.Store(true)

	llm := &scriptedLLMProvider{
		fn: func(_ context.Context, callIdx int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			if callIdx == 0 {
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_write_preterm",
							Name: "write",
							Args: json.RawMessage(`{"path":"src/pre_term.txt","content":"captured by terminate\n"}`),
						},
					}},
				}, nil
			}
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "wrote file"}}}, nil
		},
	}

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    llm,
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	sink := &eventCollector{}
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		EventSink:           sink,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			if failSnap.Load() {
				return errors.New("turn1 snap blocked")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_fix4b_term"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "write pre_term.txt",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 finished with failed snapshot", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Environment != nil && det.Environment.State == "degraded" && det.Environment.LastSnapshotID == ""
	})

	// Allow snapshot to succeed during Terminate -> Terminate MUST capture src/pre_term.txt before destroying!
	failSnap.Store(false)
	if err := orch.Terminate(ctx, agentID); err != nil {
		t.Fatalf("Terminate: %v", err)
	}

	env, err := ds.GetAgentEnvironment(agentID)
	if err != nil || env.LastSnapshotID == "" {
		t.Fatalf("expected Terminate to persist best-effort snapshot, got env=%+v err=%v", env, err)
	}
	diffRep, err := orch.DiffAgentWorkspace(ctx, agentID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after Terminate: %v", err)
	}
	found := false
	for _, ch := range diffRep.Changes {
		if ch.Path == "src/pre_term.txt" && ch.Action == "add" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected src/pre_term.txt captured by Terminate snapshot, got %+v", diffRep.Changes)
	}
	foundTermEv := false
	for _, ev := range sink.Events() {
		if ev.Type == "remote.terminate_snapshot" && ev.AgentID == agentID && ev.Payload["ok"] == true {
			foundTermEv = true
		}
	}
	if !foundTermEv {
		t.Fatalf("expected C6 remote.terminate_snapshot(ok=true), got %+v", sink.Events())
	}

	// Part 2 (Round 2 #4b): when Terminate's best-effort snapshot FAILS, record a real C6 agent
	// event (ok=false, work_lost=true, SessionID, Harness), durable outbox blocked_notice, and
	// preserve the warning in env.LastError so the user can see work was lost!
	failSnap.Store(true)
	const agentFailID = "agt_fix4b_term_fail"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentFailID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "write unsaved file before failed terminate snapshot",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(fail): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(fail): %v", err)
	}
	waitForCondition(t, 15*time.Second, "fail-agent turn 1 degraded", func() bool {
		det, derr := ds.GetAgentDetail(agentFailID)
		return derr == nil && det.Environment != nil && det.Environment.State == "degraded" && orch.LiveRemoteSandboxID(agentFailID) != ""
	})

	if err := orch.Terminate(ctx, agentFailID); err != nil {
		t.Fatalf("Terminate(fail): %v", err)
	}

	foundFailEv := false
	for _, ev := range sink.Events() {
		if ev.Type == "remote.terminate_snapshot" && ev.AgentID == agentFailID {
			if ev.Payload["ok"] == false && ev.Payload["work_lost"] == true &&
				ev.Harness == "yoke-native" && strings.TrimSpace(ev.SessionID) != "" &&
				strings.Contains(fmt.Sprint(ev.Payload["error"]), "turn1 snap blocked") {
				foundFailEv = true
			}
		}
	}
	if !foundFailEv {
		t.Fatalf("4(b) expected C6 remote.terminate_snapshot(ok=false, work_lost=true, session+harness), got %+v", sink.Events())
	}
	envFailAfter, err := ds.GetAgentEnvironment(agentFailID)
	if err != nil || !strings.Contains(envFailAfter.LastError, "terminate snapshot failed") {
		t.Fatalf("4(b) expected env.LastError to preserve terminate snapshot failure, got %+v err=%v", envFailAfter, err)
	}
	fence, ok := orch.Leader().Fence()
	if !ok {
		t.Fatalf("expected active leader fence")
	}
	outboxRows, err := ds.ClaimPendingOutbox(fence, 32, time.Now().UTC())
	if err != nil {
		t.Fatalf("ClaimPendingOutbox: %v", err)
	}
	foundNotice := false
	for _, ob := range outboxRows {
		if ob.Kind == "blocked_notice" && strings.Contains(ob.PayloadJSON, `"terminate_snapshot_failed"`) && strings.Contains(ob.PayloadJSON, agentFailID) {
			foundNotice = true
		}
	}
	if !foundNotice {
		t.Fatalf("4(b) expected durable outbox terminate_snapshot_failed notice for %s, got %+v", agentFailID, outboxRows)
	}
}

// TestRemoteFix4c_EnsureSandboxRequeriesStatusAndPreservesDegraded pins Should-fix 4(c):
// ensureRemoteSandboxForTurn re-queries authoritative PollStatus before ever destroying a
// sandbox, reuses a degraded sandbox that is still running, and refuses to destroy a degraded
// sandbox whose status is unreadable/unknown without first capturing a verified snapshot.
func TestRemoteFix4c_EnsureSandboxRequeriesStatusAndPreservesDegraded(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	provFaultStatus, err := remote.NewProvider(remote.Config{
		Name:             "cloud-fault-status",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend", "--fault-status-error"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     10 * time.Second,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = provFaultStatus.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:                 ds,
		Driver:                drv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud-fault-status",
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		MaxRescheduleAttempts: 1,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud-fault-status", Provider: provFaultStatus, MinIsolation: "I3"},
		},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			return errors.New("snapshot unavailable")
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_fix4c"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 degraded", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.State == "degraded"
	})
	sbID := orch.LiveRemoteSandboxID(agentID)

	// Wake for Turn 2: PollStatus returns error (StateUnknown) AND snapshot fails ->
	// ensureRemoteSandboxForTurn MUST fail closed WITHOUT destroying sbID!
	if _, err := orch.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "Turn 2"}); err != nil {
		t.Fatalf("Wake(t2): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t2): %v", err)
	}
	waitForCondition(t, 10*time.Second, "turn 2 pre-turn failure leaves degraded sandbox intact", func() bool {
		agt, aerr := ds.GetAgent(agentID)
		return aerr == nil && agt.State == store.AgentStateRescheduling
	})
	if orch.LiveRemoteSandboxID(agentID) != sbID {
		t.Fatalf("expected degraded sandbox %q NOT destroyed when PollStatus+snapshot fail, live=%q", sbID, orch.LiveRemoteSandboxID(agentID))
	}
}

// TestRemoteFix5_SandboxLostBeforeFirstSnapshotRecoversCleanly pins Should-fix 5:
// losing a remote sandbox during Turn 1 BEFORE its first snapshot is captured MUST NOT
// cause a permanent Materialize collision on Turn 2; Turn 2 re-materializes ws_<id> cleanly.
func TestRemoteFix5_SandboxLostBeforeFirstSnapshotRecoversCleanly(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var turnNum atomic.Int32
	turn1Entered := make(chan struct{})
	turn1Proceed := make(chan struct{})

	llm := &scriptedLLMProvider{
		fn: func(_ context.Context, _ int, req provider.GenerateRequest) (provider.GenerateResult, error) {
			lastMsg := req.Messages[len(req.Messages)-1]
			for _, part := range lastMsg.Parts {
				if part.FunctionResponse != nil {
					return provider.GenerateResult{Parts: []store.MessagePart{{Text: "done"}}}, nil
				}
			}
			if turnNum.Load() == 1 {
				select {
				case <-turn1Entered:
				default:
					close(turn1Entered)
				}
				<-turn1Proceed
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_t1_dead",
							Name: "bash",
							Args: json.RawMessage(`{"command":"echo fail"}`),
						},
					}},
				}, nil
			}
			return provider.GenerateResult{
				Parts: []store.MessagePart{{
					FunctionCall: &store.FunctionCall{
						ID:   "c_t2_write",
						Name: "write",
						Args: json.RawMessage(`{"path":"src/recovered.txt","content":"recovered after pre-snap loss\n"}`),
					},
				}},
			}, nil
		},
	}

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    llm,
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_fix5_presnap"
	turnNum.Store(1)
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 1 dies before snapshot",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t1): %v", err)
	}
	select {
	case <-turn1Entered:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for Turn 1")
	}

	sb1 := orch.LiveRemoteSandboxID(agentID)
	if err := prov.DestroySandbox(ctx, sb1); err != nil {
		t.Fatalf("DestroySandbox(sb1): %v", err)
	}
	waitForCondition(t, 5*time.Second, "sb1 untracked", func() bool {
		return orch.LiveRemoteSandboxID(agentID) == ""
	})
	close(turn1Proceed)

	waitForCondition(t, 15*time.Second, "turn 1 transitions to sleeping with empty last_snapshot_id", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateSleeping && det.Environment != nil && det.Environment.LastSnapshotID == ""
	})

	// Turn 2 wakes with last_snapshot_id == "" -> MUST re-materialize ws_<id> cleanly and succeed!
	turnNum.Store(2)
	if _, err := orch.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "Turn 2 recover"}); err != nil {
		t.Fatalf("Wake(t2): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t2): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 2 recovered and snapshotted", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
}

// TestRemoteFix6_FencedStartupReconcileReapPendingAndNoStandbyWrites pins Should-fix 6(a), 6(b), and 6(c).
func TestRemoteFix6_FencedStartupReconcileReapPendingAndNoStandbyWrites(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")
	ds, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	hostRepo := initTestGitRepo(t)

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	// Pre-create a real live sandbox on prov AND capture a verified Zone 1 snapshot so
	// agentLiveID represents a realistic post-turn stale sandbox (safe to destroy on startup reconcile).
	liveSb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	liveExec, err := prov.Executor(liveSb.SandboxID)
	if err != nil {
		t.Fatalf("prov.Executor: %v", err)
	}

	now := time.Now().UTC()
	seedLease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "dead-orch", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease(seed): %v", err)
	}
	seedFence := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: seedLease.HolderID, FenceToken: seedLease.FenceToken}

	const agentLiveID = "agt_fix6_stale_live"
	const agentBrokenID = "agt_fix6_reap_pending"
	var liveEnvID, liveWsID string
	for _, tc := range []struct{ id, drv, sb, ref string }{
		{agentLiveID, "cloud", liveSb.SandboxID, liveSb.RemoteRef},
		{agentBrokenID, "cloud-broken", "sb_orphan_99", "remote://broken/sb_orphan_99"},
	} {
		det, err := ds.SpawnManagedAgent(seedFence, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: tc.id, Name: tc.id, Harness: "yoke-native", State: store.AgentStateIdleWarm},
			WorkDir:         hostRepo,
			EnvironmentKind: store.EnvKindRemoteSandbox,
			DriverName:      tc.drv,
			IsolationLevel:  "I3",
		}, now)
		if err != nil {
			t.Fatalf("seed SpawnManagedAgent(%s): %v", tc.id, err)
		}
		if err := ds.UpdateEnvironmentBindingFenced(seedFence, det.Environment.ID, tc.sb, tc.ref, "running", "", now); err != nil {
			t.Fatalf("seed binding(%s): %v", tc.id, err)
		}
		if tc.id == agentLiveID {
			liveEnvID = det.Environment.ID
			liveWsID = det.Environment.WorkspaceID
		}
	}
	bs.SetExecutorFactory(func(_ context.Context, _, _ string) (executor.WorkspaceExecutor, error) { return liveExec, nil })
	if _, err := bs.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: liveWsID,
		EnvID:       liveSb.SandboxID,
		RepoPath:    hostRepo,
		Policy:      workspace.PathPolicy{RWPaths: []string{"**"}},
		Fence:       workspace.FromLeaderFence(seedFence),
	}); err != nil {
		t.Fatalf("seed Materialize(live): %v", err)
	}
	liveSnap, err := bs.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: liveWsID,
		Fence:       workspace.FromLeaderFence(seedFence),
	})
	if err != nil {
		t.Fatalf("seed Snapshot(live): %v", err)
	}
	if err := ds.UpdateEnvironmentLastSnapshot(seedFence, liveEnvID, liveSnap.SnapshotID, now); err != nil {
		t.Fatalf("seed UpdateEnvironmentLastSnapshot: %v", err)
	}
	_ = ds.ReleaseSessionLease(store.LeaderLeaseKey, seedLease.HolderID, seedLease.FenceToken)

	brokenProv, err := remote.NewProvider(remote.Config{
		Name:             "cloud-broken",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--fault-protocol-version", "bad/v9"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(broken): %v", err)
	}
	t.Cleanup(func() { _ = brokenProv.Close() })

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:         ds,
		Driver:        drv,
		BundleStore:   bs,
		SpecIndex:     specIdx,
		MemoryRootDir: filepath.Join(tmp, "mem"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: prov, MinIsolation: "I3"},
			{Name: "cloud-broken", Provider: brokenProv, MinIsolation: "I3"},
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	// 6(a): Unfenced ReconcileRemoteAgentsOnStartup MUST fail closed with ErrLeaseLost!
	if _, err := orch.ReconcileRemoteAgentsOnStartup(ctx); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("6(a) unfenced startup reconcile: want ErrLeaseLost, got %v", err)
	}
	if prov.SandboxState(liveSb.SandboxID) != sandboxdriver.StateRunning {
		t.Fatalf("6(a) unfenced reconcile must not destroy live sandbox")
	}

	// Acquire leadership -> OnAcquire runs fenced startup reconcile automatically!
	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	// 6(b) Part 1: liveSb MUST have been destroyed via driver and its remote_ref cleared!
	if prov.SandboxState(liveSb.SandboxID) != sandboxdriver.StateUnknown {
		t.Fatalf("6(b) expected stale live sandbox %q destroyed on startup reconcile, got state=%q", liveSb.SandboxID, prov.SandboxState(liveSb.SandboxID))
	}
	envLive, err := ds.GetAgentEnvironment(agentLiveID)
	if err != nil || envLive.RemoteRef != "" || envLive.SandboxID != "" || envLive.State != "sleeping" {
		t.Fatalf("6(b) expected cleared live env after destroy, got %+v err=%v", envLive, err)
	}

	// 6(b) Part 2: broken driver MUST keep sandbox_id/remote_ref and mark env state='reap_pending'!
	envBroken, err := ds.GetAgentEnvironment(agentBrokenID)
	if err != nil || envBroken.State != "reap_pending" || envBroken.SandboxID != "sb_orphan_99" || envBroken.RemoteRef != "remote://broken/sb_orphan_99" {
		t.Fatalf("6(b) expected reap_pending keeping sandbox_id/remote_ref, got %+v err=%v", envBroken, err)
	}

	// 6(b) Part 3: once driver recovers (new orchestrator with healthy cloud-broken driver returning ErrNotFound/gone),
	// next reconcile clears reap_pending -> sleeping!
	orch.Stop()
	recoveredProv, err := remote.NewProvider(remote.Config{
		Name:             "cloud-broken",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(recovered): %v", err)
	}
	t.Cleanup(func() { _ = recoveredProv.Close() })

	orch2, err := orchestrator.New(orchestrator.Config{
		Store:         ds,
		Driver:        drv,
		BundleStore:   bs,
		SpecIndex:     specIdx,
		MemoryRootDir: filepath.Join(tmp, "mem"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: prov, MinIsolation: "I3"},
			{Name: "cloud-broken", Provider: recoveredProv, MinIsolation: "I3"},
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(2): %v", err)
	}
	t.Cleanup(func() { orch2.Stop() })

	if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(2): ok=%v err=%v", ok, err)
	}
	envBrokenAfter, err := ds.GetAgentEnvironment(agentBrokenID)
	if err != nil || envBrokenAfter.State != "sleeping" || envBrokenAfter.RemoteRef != "" || envBrokenAfter.SandboxID != "" {
		t.Fatalf("6(b) expected reap_pending cleared after driver recovery, got %+v err=%v", envBrokenAfter, err)
	}

	// 6(c): Standby (non-leader) handleRemoteStateEvent MUST NOT write unfenced to SQLite!
	standbyProv, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(standby): %v", err)
	}
	t.Cleanup(func() { _ = standbyProv.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	drvWithAdp := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch3, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drvWithAdp,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: standbyProv, MinIsolation: "I3"}},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(3): %v", err)
	}
	t.Cleanup(func() { orch3.Stop() })

	// Release orch2 leadership so orch3 can run Turn 1, then drop orch3 leadership to become standby!
	orch2.Stop()
	if ok, err := orch3.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(3): ok=%v err=%v", ok, err)
	}
	const standbyAgentID = "agt_fix6c_standby"
	if _, err := orch3.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      standbyAgentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(standby): %v", err)
	}
	if err := orch3.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(standby): %v", err)
	}
	waitForCondition(t, 15*time.Second, "standby agent warm", func() bool {
		agt, aerr := ds.GetAgent(standbyAgentID)
		return aerr == nil && agt.State == store.AgentStateIdleWarm && orch3.LiveRemoteSandboxID(standbyAgentID) != ""
	})
	sbStandby := orch3.LiveRemoteSandboxID(standbyAgentID)

	// Demote orch3 to standby (no leader fence!).
	orch3.Leader().MarkLost()

	// Trigger sandbox loss event on standbyProv -> orch3 MUST drop in-memory handle ONLY, NOT write SQLite!
	if err := standbyProv.DestroySandbox(ctx, sbStandby); err != nil {
		t.Fatalf("DestroySandbox(sbStandby): %v", err)
	}
	waitForCondition(t, 5*time.Second, "standby dropped in-memory sandbox", func() bool {
		return orch3.LiveRemoteSandboxID(standbyAgentID) == ""
	})
	// Allow watcher goroutine to finish processing the event.
	time.Sleep(100 * time.Millisecond)
	detStandby, err := ds.GetAgentDetail(standbyAgentID)
	if err != nil {
		t.Fatalf("GetAgentDetail(standby): %v", err)
	}
	if detStandby.Agent.State != store.AgentStateIdleWarm || detStandby.Environment.RemoteRef == "" {
		t.Fatalf("6(c) standby MUST NOT write unfenced to SQLite; got state=%s ref=%q",
			detStandby.Agent.State, detStandby.Environment.RemoteRef)
	}
}

// TestRemoteFix7_RetireDeletesSnapshotsOnlyAfterCommit pins Should-fix 7:
// PrepareRetire and failed RetireAgent (e.g. ErrActiveChildren) MUST preserve Zone 1
// snapshots; snapshots are cleaned up strictly AFTER store.RetireAgent commits.
func TestRemoteFix7_RetireDeletesSnapshotsOnlyAfterCommit(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	parentSpecTOML := `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-parent"
description = "Parent spec that may spawn"

[execution]
harnesses = ["yoke-native"]
min_isolation = "I3"
may_spawn = true

[payload]
permission_mode = "bypassPermissions"
`
	specIdx := initCommittedSpecIndex(t, map[string]string{
		"remote-parent.toml": parentSpecTOML,
		"remote-worker.toml": remoteWorkerSpecTOML,
	}, nil)

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt_fix7_parent",
		SpecRef: "remote-parent",
		WorkDir: hostRepo,
		Prompt:  "parent turn 1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(parent): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, 15*time.Second, "parent snapshot captured", func() bool {
		env, eerr := ds.GetAgentEnvironment("agt_fix7_parent")
		return eerr == nil && env.LastSnapshotID != ""
	})
	parentEnv, _ := ds.GetAgentEnvironment("agt_fix7_parent")

	// Spawn an active child so RetireRejectIfActive fails!
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:       "agt_fix7_child",
		ParentID: "agt_fix7_parent",
		SpecRef:  "remote-worker",
		WorkDir:  hostRepo,
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(child): %v", err)
	}

	// 1. Failed RetireAgent MUST leave snapshots intact.
	if _, err := orch.RetireAgent(ctx, "agt_fix7_parent", store.RetireRejectIfActive); !errors.Is(err, store.ErrActiveChildren) {
		t.Fatalf("RetireAgent(with active child): want ErrActiveChildren, got %v", err)
	}
	if err := bs.VerifySnapshot(ctx, parentEnv.WorkspaceID, parentEnv.LastSnapshotID); err != nil {
		t.Fatalf("snapshot MUST remain intact when RetireAgent fails: %v", err)
	}

	// Retire child first, then call PrepareRetire alone (without commit) -> snapshot MUST STILL be intact!
	if _, err := orch.RetireAgent(ctx, "agt_fix7_child", store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent(child): %v", err)
	}
	if _, err := orch.PrepareRetire(ctx, "agt_fix7_parent", store.RetireRejectIfActive); err != nil {
		t.Fatalf("PrepareRetire(parent): %v", err)
	}
	if err := bs.VerifySnapshot(ctx, parentEnv.WorkspaceID, parentEnv.LastSnapshotID); err != nil {
		t.Fatalf("PrepareRetire MUST NOT delete snapshots before retire commits: %v", err)
	}

	// 2. Now commit RetireAgent -> snapshots MUST be cleaned up!
	if _, err := orch.RetireAgent(ctx, "agt_fix7_parent", store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent(parent): %v", err)
	}
	if err := bs.VerifySnapshot(ctx, parentEnv.WorkspaceID, parentEnv.LastSnapshotID); err == nil {
		t.Fatalf("expected parent snapshots cleaned up after RetireAgent committed")
	}
}

// TestRemoteFix8_DeniedPathsBlankRejectionAndWakeRecheck pins Should-fix 8(a) and 8(b):
//
//	(a) Blank/whitespace-only denied_paths (e.g. [" "]) are rejected fail-closed at spec & spawn,
//	    never wiping the spec's denied_paths or bypassing the gate.
//	(b) The denied_paths vs path_policy gate is re-checked on EVERY wake / new sandbox creation.
func TestRemoteFix8_DeniedPathsBlankRejectionAndWakeRecheck(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 8(a) + Nit 2 (spec compatibility): specs with blank/whitespace path entries MUST still load
	// and compile without error, dropping blank entries with a warning in CompiledPolicy.Warnings
	// while preserving non-blank denied_paths!
	blankSpecTOML := `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "blank-denied"

[execution]
harnesses = ["yoke-native"]
min_isolation = "I3"

[execution.workspace_policy]
denied_paths = [" ", ".env"]
`
	parsedBlank, err := spec.ParseBytes([]byte(blankSpecTOML), ".toml")
	if err != nil {
		t.Fatalf("Nit 2: spec.ParseBytes with blank denied_paths must load cleanly, got %v", err)
	}
	compBlank, err := spec.Compile(
		spec.IndexedSpec{Name: "blank-denied", Ref: "spec:blank-denied", Spec: parsedBlank},
		spec.YokeNativeDescriptor(),
		spec.BoundedOverrides{},
		spec.CompileOptions{RemotePlacement: true, RuntimeIsolation: "I3"},
	)
	if err != nil {
		t.Fatalf("Nit 2: spec.Compile with blank denied_paths must succeed, got %v", err)
	}
	if len(compBlank.WorkspacePolicy.DeniedPaths) != 1 || compBlank.WorkspacePolicy.DeniedPaths[0] != ".env" {
		t.Fatalf("Nit 2: expected normalized denied_paths=[.env], got %v", compBlank.WorkspacePolicy.DeniedPaths)
	}
	hasBlankWarn := false
	for _, w := range compBlank.Warnings {
		if strings.Contains(w, "blank") {
			hasBlankWarn = true
		}
	}
	if !hasBlankWarn {
		t.Fatalf("Nit 2: expected warning about dropped blank path entry, got warnings=%v", compBlank.Warnings)
	}

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")
	ds, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov1, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--path-policy", "none", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov1.Close() })

	specIdx := initCommittedSpecIndex(t, map[string]string{
		"remote-denied.toml": remoteDeniedPathsSpecTOML,
	}, nil)
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orchStrict, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: prov1, MinIsolation: "I3", AllowUnenforcedDeniedPaths: false},
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(strict): %v", err)
	}
	if ok, err := orchStrict.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(strict): ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)

	// 8(a) + Nit 2: Request DeniedPaths=[" "] / [""] drops blank entries with a warning,
	// NEVER wipes the spec's denied_paths (union semantics!), and STILL fails closed with
	// ErrUnenforcedDeniedPaths when the driver advertises path_policy="none"!
	if _, err := orchStrict.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:     "remote-denied",
		DriverName:  "cloud",
		WorkDir:     hostRepo,
		DeniedPaths: []string{" "},
	}); !errors.Is(err, orchestrator.ErrUnenforcedDeniedPaths) {
		t.Fatalf("8(a) spawn DeniedPaths=[\" \"]: want ErrUnenforcedDeniedPaths (spec denied_paths preserved), got %v", err)
	}
	if _, err := orchStrict.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:     "remote-denied",
		DriverName:  "cloud",
		WorkDir:     hostRepo,
		DeniedPaths: []string{""},
	}); !errors.Is(err, orchestrator.ErrUnenforcedDeniedPaths) {
		t.Fatalf("8(a) spawn DeniedPaths=[\"\"]: want ErrUnenforcedDeniedPaths (spec denied_paths preserved), got %v", err)
	}
	orchStrict.Stop()

	// 8(b): Spawn with AllowUnenforcedDeniedPaths=true (succeeds), then restart orchestrator with
	// AllowUnenforcedDeniedPaths=false -> waking MUST fail closed without creating any sandbox!
	orchOptIn, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: prov1, MinIsolation: "I3", AllowUnenforcedDeniedPaths: true},
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(optin): %v", err)
	}
	if ok, err := orchOptIn.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(optin): ok=%v err=%v", ok, err)
	}
	const agentID = "agt_fix8b_wake"
	if _, err := orchOptIn.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:         agentID,
		SpecRef:    "remote-denied",
		DriverName: "cloud",
		WorkDir:    hostRepo,
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(optin): %v", err)
	}
	orchOptIn.Stop()

	// Restart with AllowUnenforcedDeniedPaths: false.
	orchStrict2, err := orchestrator.New(orchestrator.Config{
		Store:                 ds,
		Driver:                drv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud",
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		MaxRescheduleAttempts: 1,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: prov1, MinIsolation: "I3", AllowUnenforcedDeniedPaths: false},
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(strict2): %v", err)
	}
	t.Cleanup(func() { orchStrict2.Stop() })

	if ok, err := orchStrict2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(strict2): ok=%v err=%v", ok, err)
	}
	if _, err := orchStrict2.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "wake after opt-in revoked"}); err != nil {
		t.Fatalf("Wake: %v", err)
	}
	if err := orchStrict2.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, 10*time.Second, "wake rejected fail-fast by denied_paths gate", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil &&
			det.Agent.State == store.AgentStateSleeping &&
			det.Agent.Blocked &&
			det.Agent.BlockedKind == "launch_failed" &&
			det.Environment != nil &&
			strings.Contains(det.Environment.LastError, "denied_paths")
	})
	if orchStrict2.LiveRemoteSandboxID(agentID) != "" {
		t.Fatalf("8(b) expected NO sandbox created when allow_unenforced_denied_paths revoked on wake")
	}
}

// TestRemoteFix10_CorruptedSnapshotRefRefusesIdleDestroy pins Should-fix 10:
// deleting/corrupting the pinned snapshot ref refs/yoke/snapshots/<id> in Zone 1's
// private git store causes VerifySnapshot to fail, and idle sleep MUST REFUSE to
// destroy the live sandbox (marking degraded instead) when a fresh snapshot cannot be verified.
func TestRemoteFix10_CorruptedSnapshotRefRefusesIdleDestroy(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	privDir := filepath.Join(tmp, "priv")
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	var failSnap atomic.Bool

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
		Now:         nowFn,
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		Now:             nowFn,
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		RemoteIdleTimeout:   time.Minute,
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		Leader:              orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: nowFn},
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			if failSnap.Load() {
				return errors.New("fresh snapshot blocked during idle sleep")
			}
			return nil
		},
		Now: nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_fix10_corrupt"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 snapshot persisted", func() bool {
		env, eerr := ds.GetAgentEnvironment(agentID)
		return eerr == nil && env.LastSnapshotID != ""
	})
	env, _ := ds.GetAgentEnvironment(agentID)
	sbID := orch.LiveRemoteSandboxID(agentID)

	// Delete the pinned snapshot ref refs/yoke/snapshots/<snapID> from Zone 1's private git store!
	matches, err := filepath.Glob(filepath.Join(privDir, env.WorkspaceID+"-*", "refs", "yoke", "snapshots", env.LastSnapshotID))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 pinned snapshot ref file, got %v err=%v", matches, err)
	}
	if err := os.Remove(matches[0]); err != nil {
		t.Fatalf("remove pinned snapshot ref: %v", err)
	}

	// VerifySnapshot MUST now fail!
	if err := bs.VerifySnapshot(ctx, env.WorkspaceID, env.LastSnapshotID); err == nil {
		t.Fatalf("expected VerifySnapshot to fail after pinned ref deleted")
	}

	// Block fresh snapshot fallback and advance past RemoteIdleTimeout -> idle sleep MUST REFUSE to destroy sbID!
	failSnap.Store(true)
	advance(2 * time.Minute)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(idle with corrupted ref): %v", err)
	}
	if prov.SandboxState(sbID) != sandboxdriver.StateRunning {
		t.Fatalf("Fix #10: idle sleep MUST NOT destroy sandbox %q when pinned snapshot ref is missing/corrupt; state=%q",
			sbID, prov.SandboxState(sbID))
	}
	detAfter, err := ds.GetAgentDetail(agentID)
	if err != nil || detAfter.Environment.State != "degraded" || detAfter.Agent.BlockedKind != "snapshot_failed" {
		t.Fatalf("expected degraded posture after corrupted snapshot ref on idle sleep, got env=%+v blocked=%q",
			detAfter.Environment, detAfter.Agent.BlockedKind)
	}
}

// TestRemoteFix9_SuspendResumeConcurrentRaceFree pins Should-fix 9:
// exercises the suspend -> resume path (mutating liveRemoteSandbox.suspended under o.mu)
// concurrently with LiveRemoteSandboxID/DriverStatuses readers under -race.
func TestRemoteFix9_SuspendResumeConcurrentRaceFree(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	// fakedriver defaults to SupportSuspendResume=true when --no-suspend is omitted.
	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud-suspend",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
		Now:         nowFn,
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		Now:             nowFn,
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud-suspend",
		RemoteIdleTimeout:   time.Minute,
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		Leader:              orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: nowFn},
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud-suspend", Provider: prov, MinIsolation: "I3"}},
		Now:                 nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_fix9_suspend"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 idle_warm", func() bool {
		agt, aerr := ds.GetAgent(agentID)
		return aerr == nil && agt.State == store.AgentStateIdleWarm
	})
	sbID := orch.LiveRemoteSandboxID(agentID)

	// Idle sleep suspends the sandbox via SuspendSandbox.
	advance(2 * time.Minute)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(suspend): %v", err)
	}
	if prov.SandboxState(sbID) != sandboxdriver.StateSuspended {
		t.Fatalf("expected suspended sandbox %q, got %q", sbID, prov.SandboxState(sbID))
	}

	// Concurrent reader goroutine hammers orchestrator while Turn 2 resumes the suspended sandbox.
	stopRead := make(chan struct{})
	var readWG sync.WaitGroup
	readWG.Add(1)
	go func() {
		defer readWG.Done()
		for {
			select {
			case <-stopRead:
				return
			default:
				_ = orch.LiveRemoteSandboxID(agentID)
				_ = orch.DriverStatuses()
			}
		}
	}()

	if _, err := orch.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "Turn 2 resume"}); err != nil {
		t.Fatalf("Wake(resume): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(resume): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 2 resumed and completed", func() bool {
		agt, aerr := ds.GetAgent(agentID)
		return aerr == nil && agt.State == store.AgentStateIdleWarm && prov.SandboxState(sbID) == sandboxdriver.StateRunning
	})

	close(stopRead)
	readWG.Wait()
}

type pauseAfterCommitStore struct {
	store.Store
	pause       time.Duration
	onCommitted func()
}

func (s *pauseAfterCommitStore) CommitTurnOutcome(fence store.LeaderFence, req store.CommitTurnOutcomeReq, now time.Time) error {
	err := s.Store.CommitTurnOutcome(fence, req, now)
	if err == nil {
		if s.onCommitted != nil {
			s.onCommitted()
		}
		if s.pause > 0 {
			time.Sleep(s.pause)
		}
	}
	return err
}

// TestRemoteFix9_TurnCompletionSerializesInFlightClearWithIdleSleep pins the
// turn-completion -> idle-sleep ordering invariant: as soon as CommitTurnOutcome
// transitions an agent to AgentStateIdleWarm, an immediate ReconcileOnce after
// idle expiry MUST serialize with executeTurn's inFlight cleanup and suspend the
// sandbox rather than skipping idle sleep on a stale inFlight flag.
func TestRemoteFix9_TurnCompletionSerializesInFlightClearWithIdleSleep(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	rawDS, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = rawDS.Close() })

	committedCh := make(chan struct{}, 16)
	ds := &pauseAfterCommitStore{
		Store: rawDS,
		pause: 25 * time.Millisecond,
		onCommitted: func() {
			select {
			case committedCh <- struct{}{}:
			default:
			}
		},
	}

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud-suspend-order",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
		Now:         nowFn,
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		Now:             nowFn,
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud-suspend-order",
		RemoteIdleTimeout:   time.Minute,
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		Leader:              orchestrator.LeaderConfig{LeaseTTL: time.Hour, Now: nowFn},
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud-suspend-order", Provider: prov, MinIsolation: "I3"}},
		Now:                 nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_fix9_order"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 0",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	var sbID string
	for iter := 0; iter < 5; iter++ {
		if iter > 0 {
			if _, err := orch.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: fmt.Sprintf("Turn %d", iter)}); err != nil {
				t.Fatalf("iter %d: Wake: %v", iter, err)
			}
		}
		if err := orch.ReconcileOnce(ctx); err != nil {
			t.Fatalf("iter %d: ReconcileOnce(turn): %v", iter, err)
		}
		select {
		case <-committedCh:
		case <-time.After(15 * time.Second):
			t.Fatalf("iter %d: timed out waiting for CommitTurnOutcome", iter)
		}
		agt, aerr := rawDS.GetAgent(agentID)
		if aerr != nil || agt.State != store.AgentStateIdleWarm {
			t.Fatalf("iter %d: expected AgentStateIdleWarm right after CommitTurnOutcome, got state=%q err=%v", iter, agt.State, aerr)
		}
		if sbID == "" {
			sbID = orch.LiveRemoteSandboxID(agentID)
		}

		advance(2 * time.Minute)
		if err := orch.ReconcileOnce(ctx); err != nil {
			t.Fatalf("iter %d: ReconcileOnce(suspend): %v", iter, err)
		}
		if got := prov.SandboxState(sbID); got != sandboxdriver.StateSuspended {
			t.Fatalf("iter %d: expected suspended sandbox %q immediately after IdleWarm + ReconcileOnce, got %q", iter, sbID, got)
		}
	}
}

// TestRemoteFix4a_LeaderAcquireReattachesAndSnapshotsDetachedDegradedSandbox pins Round 2 Partial #4a:
// when a live degraded/unsnapshotted sandbox is detached on shutdown, the next leader acquiring
// leadership MUST re-attach (PollStatus), attempt a recovery snapshot, and NEVER destroy the
// sandbox if the snapshot fails; once snapshot succeeds, it persists last_snapshot_id and then
// destroys cleanly with zero lost work.
func TestRemoteFix4a_LeaderAcquireReattachesAndSnapshotsDetachedDegradedSandbox(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")
	ds, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var failSnap atomic.Bool
	failSnap.Store(true)

	llm := &scriptedLLMProvider{
		fn: func(_ context.Context, callIdx int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			if callIdx == 0 {
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_write_detached",
							Name: "write",
							Args: json.RawMessage(`{"path":"src/detached_unsaved.txt","content":"recovered on leader acquire\n"}`),
						},
					}},
				}, nil
			}
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "wrote file"}}}, nil
		},
	}

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    llm,
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	shadowDir := filepath.Join(tmp, "shadow")
	privDir := filepath.Join(tmp, "priv")
	bs1 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs1.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs1.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)

	orch1, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs1,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			if failSnap.Load() {
				return errors.New("storage outage")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(1): %v", err)
	}
	if ok, err := orch1.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(1): ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_4a_leader_recover"
	if _, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "write detached_unsaved.txt",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 degraded without snapshot", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Environment != nil && det.Environment.State == "degraded" && det.Environment.LastSnapshotID == ""
	})
	sbID := orch1.LiveRemoteSandboxID(agentID)

	// Graceful stop detaches sbID without destroying it and releases leadership.
	orch1.Stop()
	_ = bs1.Close(ctx)

	if st, serr := prov.Client().SandboxStatus(ctx, sbID); serr != nil || st.State != sandboxdriver.StateRunning {
		t.Fatalf("expected sbID %q still running after graceful stop detach, got st=%+v err=%v", sbID, st, serr)
	}

	// Leader 2 acquires leadership with a fresh GitBundleStore while snapshot outage persists!
	bs2 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs2.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs2.Close(context.Background()) })

	sink2 := &eventCollector{}
	orch2, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs2,
		SpecIndex:           specIdx,
		EventSink:           sink2,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			if failSnap.Load() {
				return errors.New("storage outage")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(2): %v", err)
	}
	t.Cleanup(func() { orch2.Stop() })

	if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(2): ok=%v err=%v", ok, err)
	}

	// Snapshot failed on leader acquire -> sbID MUST STILL BE RUNNING and env MUST stay degraded with ref!
	if st, serr := prov.Client().SandboxStatus(ctx, sbID); serr != nil || st.State != sandboxdriver.StateRunning {
		t.Fatalf("4(a): leader acquire MUST NOT destroy detached degraded sandbox %q when recovery snapshot fails; got st=%+v err=%v", sbID, st, serr)
	}
	envStillDegraded, err := ds.GetAgentEnvironment(agentID)
	if err != nil || envStillDegraded.State != "degraded" || envStillDegraded.SandboxID != sbID || envStillDegraded.LastSnapshotID != "" {
		t.Fatalf("4(a): expected degraded env preserving sandbox_id=%q, got %+v err=%v", sbID, envStillDegraded, err)
	}
	foundRecEv := false
	for _, ev := range sink2.Events() {
		if ev.Type == "remote.reconcile_unsnapshotted" && ev.AgentID == agentID {
			foundRecEv = true
		}
	}
	if !foundRecEv {
		t.Fatalf("4(a): expected C6 remote.reconcile_unsnapshotted event, got %+v", sink2.Events())
	}

	// Storage recovers -> next reconcile re-attaches sbID, captures src/detached_unsaved.txt into Zone 1,
	// persists last_snapshot_id, and THEN destroys sbID cleanly!
	failSnap.Store(false)
	n, err := orch2.ReconcileRemoteAgentsOnStartup(ctx)
	if err != nil || n != 1 {
		t.Fatalf("4(a): expected recovery reconcile count=1, got n=%d err=%v", n, err)
	}
	envRecovered, err := ds.GetAgentEnvironment(agentID)
	if err != nil || envRecovered.State != "sleeping" || envRecovered.SandboxID != "" || envRecovered.LastSnapshotID == "" {
		t.Fatalf("4(a): expected recovered sleeping env with verified last_snapshot_id, got %+v err=%v", envRecovered, err)
	}
	if st, serr := prov.Client().SandboxStatus(ctx, sbID); serr == nil && st.State == sandboxdriver.StateRunning {
		t.Fatalf("4(a): expected sandbox %q destroyed AFTER recovery snapshot succeeded, still running", sbID)
	}
	diffRep, err := orch2.DiffAgentWorkspace(ctx, agentID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after recovery: %v", err)
	}
	foundRecoveredFile := false
	for _, ch := range diffRep.Changes {
		if ch.Path == "src/detached_unsaved.txt" && ch.Action == "add" {
			foundRecoveredFile = true
		}
	}
	if !foundRecoveredFile {
		t.Fatalf("4(a): expected src/detached_unsaved.txt recovered into Zone 1 snapshot, got %+v", diffRep.Changes)
	}
}

// TestRemoteFix4c_PollSuccessStateUnknownDoesNotDestroySandbox pins Round 2 Partial #4c:
// when PollStatus succeeds (err == nil) and returns StateUnknown, ensureRemoteSandboxForTurn
// MUST NOT treat the sandbox as dead or destroy it.
func TestRemoteFix4c_PollSuccessStateUnknownDoesNotDestroySandbox(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	provUnknown, err := remote.NewProvider(remote.Config{
		Name:             "cloud-unknown",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend", "--fault-status-unknown"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     10 * time.Second,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = provUnknown.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:                 ds,
		Driver:                drv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud-unknown",
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		MaxRescheduleAttempts: 1,
		RemoteDrivers:         []orchestrator.RemoteDriverConfig{{Name: "cloud-unknown", Provider: provUnknown, MinIsolation: "I3"}},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_4c_poll_unknown"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 completed with verified snapshot", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
	sbID := orch.LiveRemoteSandboxID(agentID)

	// Confirm PollStatus actually succeeds with err == nil and State == StateUnknown.
	ev, perr := provUnknown.PollStatus(ctx, sbID)
	if perr != nil || ev.State != sandboxdriver.StateUnknown {
		t.Fatalf("expected PollStatus=(StateUnknown, nil), got (%q, %v)", ev.State, perr)
	}

	// Turn 2 wake -> ensureRemoteSandboxForTurn sees (StateUnknown, nil) -> MUST NOT destroy sbID!
	if _, err := orch.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "Turn 2"}); err != nil {
		t.Fatalf("Wake(t2): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t2): %v", err)
	}
	waitForCondition(t, 10*time.Second, "turn 2 pre-turn failure preserves sandbox", func() bool {
		agt, aerr := ds.GetAgent(agentID)
		return aerr == nil && agt.State == store.AgentStateRescheduling
	})
	if orch.LiveRemoteSandboxID(agentID) != sbID {
		t.Fatalf("4(c): PollStatus returning (StateUnknown, nil) MUST NOT destroy sandbox %q; live=%q", sbID, orch.LiveRemoteSandboxID(agentID))
	}
}

// TestRemoteFix6_RemovedDriverMarksReapPendingAndPreservesRef pins Round 2 Partial #6:
// when a remote agent's driver is removed from config (ErrRemoteDriverNotFound), startup
// reconcile marks env state='reap_pending' and PRESERVES sandbox_id/remote_ref (never clearing).
func TestRemoteFix6_RemovedDriverMarksReapPendingAndPreservesRef(t *testing.T) {
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	now := time.Now().UTC()
	seedLease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "old-orch", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	seedFence := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: seedLease.HolderID, FenceToken: seedLease.FenceToken}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_6_removed_drv"
	det, err := ds.SpawnManagedAgent(seedFence, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: agentID, Name: agentID, Harness: "yoke-native", State: store.AgentStateIdleWarm},
		WorkDir:         hostRepo,
		EnvironmentKind: store.EnvKindRemoteSandbox,
		DriverName:      "removed-cloud",
		IsolationLevel:  "I3",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := ds.UpdateEnvironmentBindingFenced(seedFence, det.Environment.ID, "sb_removed_42", "remote://removed-cloud/sb_removed_42", "running", "", now); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}
	_ = ds.ReleaseSessionLease(store.LeaderLeaseKey, seedLease.HolderID, seedLease.FenceToken)

	// Start new Orchestrator with ZERO remote drivers (driver "removed-cloud" removed from config).
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:         ds,
		Driver:        drv,
		RemoteDrivers: nil,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	envAfter, err := ds.GetAgentEnvironment(agentID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if envAfter.State != "reap_pending" || envAfter.SandboxID != "sb_removed_42" || envAfter.RemoteRef != "remote://removed-cloud/sb_removed_42" {
		t.Fatalf("Fix #6: removed driver MUST mark reap_pending and keep sandbox_id/remote_ref, got %+v", envAfter)
	}
}

// TestRemoteFix10_MissingBlobObjectRefusesIdleDestroy pins Round 2 Partial #10:
// deleting ONLY a loose blob object reachable from the pinned snapshot (while ref, commit,
// and root tree remain intact) MUST fail VerifySnapshot and cause idle sleep to refuse
// destroying the live sandbox.
func TestRemoteFix10_MissingBlobObjectRefusesIdleDestroy(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	privDir := filepath.Join(tmp, "priv")
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	var failSnap atomic.Bool
	llm := &scriptedLLMProvider{
		fn: func(_ context.Context, callIdx int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			if callIdx == 0 {
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "c_write_blob",
							Name: "write",
							Args: json.RawMessage(`{"path":"src/precious_blob.txt","content":"unique precious blob content 98765\n"}`),
						},
					}},
				}, nil
			}
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "done"}}}, nil
		},
	}

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    llm,
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
		Now:         nowFn,
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: privDir,
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		Now:             nowFn,
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		RemoteIdleTimeout:   time.Minute,
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		Leader:              orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: nowFn},
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			if failSnap.Load() {
				return errors.New("fresh snapshot unavailable")
			}
			return nil
		},
		Now: nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initTestGitRepo(t)
	const agentID = "agt_fix10_missing_blob"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "write precious_blob.txt",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 snapshot persisted", func() bool {
		env, eerr := ds.GetAgentEnvironment(agentID)
		return eerr == nil && env.LastSnapshotID != ""
	})
	env, _ := ds.GetAgentEnvironment(agentID)
	sbID := orch.LiveRemoteSandboxID(agentID)

	// Locate the private git store and find the exact blob OID for src/precious_blob.txt.
	privMatches, err := filepath.Glob(filepath.Join(privDir, env.WorkspaceID+"-*"))
	if err != nil || len(privMatches) != 1 {
		t.Fatalf("expected 1 private git dir, got %v err=%v", privMatches, err)
	}
	gitDir := privMatches[0]
	lsCmd := exec.Command("git", "ls-tree", "-r", "refs/yoke/snapshots/"+env.LastSnapshotID, "--", "src/precious_blob.txt")
	lsCmd.Env = append(os.Environ(), "GIT_DIR="+gitDir)
	lsOut, err := lsCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git ls-tree: %v (%s)", err, string(lsOut))
	}
	fields := strings.Fields(string(lsOut))
	if len(fields) < 3 {
		t.Fatalf("unexpected ls-tree output %q", string(lsOut))
	}
	blobOID := fields[2]
	blobPath := filepath.Join(gitDir, "objects", blobOID[:2], blobOID[2:])
	if err := os.Remove(blobPath); err != nil {
		t.Fatalf("remove loose blob object %q: %v", blobPath, err)
	}

	// VerifySnapshot MUST fail because the blob is missing (even though ref, commit, and tree still exist)!
	if err := bs.VerifySnapshot(ctx, env.WorkspaceID, env.LastSnapshotID); err == nil {
		t.Fatalf("Fix #10: expected VerifySnapshot to fail when reachable blob %s is deleted", blobOID)
	}

	// Idle sleep with fresh snapshot blocked MUST REFUSE to destroy sbID!
	failSnap.Store(true)
	advance(2 * time.Minute)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(idle): %v", err)
	}
	if prov.SandboxState(sbID) != sandboxdriver.StateRunning {
		t.Fatalf("Fix #10: idle sleep MUST NOT destroy sandbox %q when reachable blob is missing; state=%q", sbID, prov.SandboxState(sbID))
	}
	detAfter, err := ds.GetAgentDetail(agentID)
	if err != nil || detAfter.Environment.State != "degraded" || detAfter.Agent.BlockedKind != "snapshot_failed" {
		t.Fatalf("Fix #10: expected degraded posture on missing blob, got env=%+v blocked=%q", detAfter.Environment, detAfter.Agent.BlockedKind)
	}
}

// TestRemoteBugD_ReapPendingBackoffAndCreateVsReaperRace pins Round 2 Bug D:
//  1. reap_pending is processed ONLY by the dedicated rate-limited backoff pass
//     (ProcessPendingRemoteReapsOnce), NOT inside every ReconcileOnce tick, and respects
//     exponential backoff intervals before clearing once the driver recovers.
//  2. Concurrent ReconcileRemoteAgentsOnStartup / ProcessPendingRemoteReapsOnce racing
//     with in-flight ensureRemoteSandboxForTurn creates NEVER destroys a newly created
//     sandbox and triggers ZERO data races under -race.
func TestRemoteBugD_ReapPendingBackoffAndCreateVsReaperRace(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	// --- Part 1: Dedicated rate-limited exponential backoff pass ---
	seedLease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "seed-d", "orchestrator", 10*time.Minute, nowFn())
	if err != nil {
		t.Fatalf("AcquireSessionLease(seed): %v", err)
	}
	seedFence := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: seedLease.HolderID, FenceToken: seedLease.FenceToken}
	hostRepo := initTestGitRepo(t)
	const pendingID = "agt_bugD_backoff"
	det, err := ds.SpawnManagedAgent(seedFence, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: pendingID, Name: pendingID, Harness: "yoke-native", State: store.AgentStateSleeping},
		WorkDir:         hostRepo,
		EnvironmentKind: store.EnvKindRemoteSandbox,
		DriverName:      "flaky-drv",
		IsolationLevel:  "I3",
	}, nowFn())
	if err != nil {
		t.Fatalf("SpawnManagedAgent(pending): %v", err)
	}
	if err := ds.UpdateEnvironmentBindingFenced(seedFence, det.Environment.ID, "sb_stuck_1", "remote://flaky/sb_stuck_1", "reap_pending", "initial err", nowFn()); err != nil {
		t.Fatalf("seed reap_pending: %v", err)
	}
	_ = ds.ReleaseSessionLease(store.LeaderLeaseKey, seedLease.HolderID, seedLease.FenceToken)

	// Build a driver whose handshake always fails so each reap attempt updates env.UpdatedAt.
	brokenProv, err := remote.NewProvider(remote.Config{
		Name:             "flaky-drv",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--fault-protocol-version", "bad/v99"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(broken): %v", err)
	}
	t.Cleanup(func() { _ = brokenProv.Close() })

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp)
	orchBO, err := orchestrator.New(orchestrator.Config{
		Store:                 ds,
		Driver:                drv,
		RemoteReapBaseBackoff: 10 * time.Second,
		RemoteReapMaxBackoff:  60 * time.Second,
		Leader:                orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: nowFn},
		RemoteDrivers:         []orchestrator.RemoteDriverConfig{{Name: "flaky-drv", Provider: brokenProv, MinIsolation: "I3"}},
		Now:                   nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New(bo): %v", err)
	}
	if ok, err := orchBO.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire(bo): ok=%v err=%v", ok, err)
	}

	// Attempt 1 via dedicated pass at t=0 -> schedules next retry at t+10s.
	advance(time.Second)
	if _, err := orchBO.ProcessPendingRemoteReapsOnce(ctx); err != nil {
		t.Fatalf("ProcessPendingRemoteReapsOnce(1): %v", err)
	}
	envAfter1, _ := ds.GetAgentEnvironment(pendingID)
	ts1 := envAfter1.UpdatedAt

	// Calling ReconcileOnce AND ProcessPendingRemoteReapsOnce within the 10s backoff window MUST NOT retry!
	advance(4 * time.Second)
	if err := orchBO.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce during backoff: %v", err)
	}
	if _, err := orchBO.ProcessPendingRemoteReapsOnce(ctx); err != nil {
		t.Fatalf("ProcessPendingRemoteReapsOnce(during backoff): %v", err)
	}
	envDuringBO, _ := ds.GetAgentEnvironment(pendingID)
	if envDuringBO.UpdatedAt != ts1 {
		t.Fatalf("Bug D: expected rate-limited backoff to skip retry before +10s (ts1=%s got=%s)", ts1, envDuringBO.UpdatedAt)
	}

	// Advance past +10s (total +11s since attempt 1) -> Attempt 2 runs and backs off to +20s!
	advance(7 * time.Second)
	if _, err := orchBO.ProcessPendingRemoteReapsOnce(ctx); err != nil {
		t.Fatalf("ProcessPendingRemoteReapsOnce(2): %v", err)
	}
	envAfter2, _ := ds.GetAgentEnvironment(pendingID)
	if envAfter2.UpdatedAt == ts1 {
		t.Fatalf("Bug D: expected retry #2 after 10s backoff elapsed")
	}
	ts2 := envAfter2.UpdatedAt

	// Advance +15s (< 20s exponential backoff!) -> MUST still skip!
	advance(15 * time.Second)
	if _, err := orchBO.ProcessPendingRemoteReapsOnce(ctx); err != nil {
		t.Fatalf("ProcessPendingRemoteReapsOnce(during 20s backoff): %v", err)
	}
	envDuringBO2, _ := ds.GetAgentEnvironment(pendingID)
	if envDuringBO2.UpdatedAt != ts2 {
		t.Fatalf("Bug D: expected 20s exponential backoff to skip retry at +15s (ts2=%s got=%s)", ts2, envDuringBO2.UpdatedAt)
	}
	orchBO.Stop()

	// --- Part 2: Concurrent create vs reaper under -race ---
	provGood, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(good): %v", err)
	}
	t.Cleanup(func() { _ = provGood.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "created cleanly"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	drvRace := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orchRace, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drvRace,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		MaxSpawnsPerMin:     20,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: provGood, MinIsolation: "I3"},
			{Name: "flaky-drv", Provider: provGood, MinIsolation: "I3"},
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(race): %v", err)
	}
	t.Cleanup(func() { orchRace.Stop() })

	if ok, err := orchRace.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(race): ok=%v err=%v", ok, err)
	}

	// Hammer ReconcileRemoteAgentsOnStartup & ProcessPendingRemoteReapsOnce concurrently
	// while 4 remote agents spawn and create/persist brand-new sandboxes!
	stopReap := make(chan struct{})
	var reapWG sync.WaitGroup
	for i := 0; i < 2; i++ {
		reapWG.Add(1)
		go func() {
			defer reapWG.Done()
			for {
				select {
				case <-stopReap:
					return
				default:
					_, _ = orchRace.ReconcileRemoteAgentsOnStartup(ctx)
					_, _ = orchRace.ProcessPendingRemoteReapsOnce(ctx)
					time.Sleep(5 * time.Millisecond)
				}
			}
		}()
	}

	const numAgents = 4
	agentIDs := make([]string, 0, numAgents)
	for i := 0; i < numAgents; i++ {
		aid := fmt.Sprintf("agt_bugD_race_%d", i)
		agentIDs = append(agentIDs, aid)
		if _, err := orchRace.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			ID:      aid,
			SpecRef: "remote-worker",
			WorkDir: hostRepo,
			Prompt:  "run turn concurrently with reaper",
		}); err != nil {
			t.Fatalf("SpawnManagedAgent(%s): %v", aid, err)
		}
	}
	if err := orchRace.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(race): %v", err)
	}

	waitForCondition(t, 25*time.Second, "all 4 concurrent remote agents completed turn 1 intact", func() bool {
		for _, aid := range agentIDs {
			det, derr := ds.GetAgentDetail(aid)
			if derr != nil || det.Agent.State != store.AgentStateIdleWarm || det.Environment == nil || det.Environment.LastSnapshotID == "" {
				return false
			}
		}
		return true
	})

	close(stopReap)
	reapWG.Wait()

	for _, aid := range agentIDs {
		sbID := orchRace.LiveRemoteSandboxID(aid)
		if sbID == "" || provGood.SandboxState(sbID) != sandboxdriver.StateRunning {
			t.Fatalf("Bug D: concurrent reaper disrupted newly created sandbox for %s (sbID=%q state=%q)", aid, sbID, provGood.SandboxState(sbID))
		}
	}
}

// TestRemoteN1_KeepThenWakeReusesPreservedSandbox pins Round 3 N1(a):
// when leader-acquire reconcile decides dispositionKeep (e.g., suspended sandbox) leaving
// env.SandboxID persisted with an empty in-memory o.remoteSandboxes map, the next Wake
// MUST consult persisted env.SandboxID, re-attach & reuse the SAME sandbox (never creating
// a fresh sandbox and orphaning unsnapshotted work).
func TestRemoteN1_KeepThenWakeReusesPreservedSandbox(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")
	ds, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	// Suspend-capable driver so leader-acquire hits dispositionKeep on StateSuspended.
	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var turnNum atomic.Int32
	var readMu sync.Mutex
	var turn2Read string
	makeLLM := func() provider.Provider {
		return &scriptedLLMProvider{
			fn: func(_ context.Context, callIdx int, req provider.GenerateRequest) (provider.GenerateResult, error) {
				if turnNum.Load() == 1 {
					return provider.GenerateResult{Parts: []store.MessagePart{{Text: "turn 1 done"}}}, nil
				}
				if callIdx == 0 {
					return provider.GenerateResult{
						Parts: []store.MessagePart{{
							FunctionCall: &store.FunctionCall{
								ID:   "c_read_preserved",
								Name: "read",
								Args: json.RawMessage(`{"path":"src/unsaved_preserved.txt"}`),
							},
						}},
					}, nil
				}
				for _, m := range req.Messages {
					for _, p := range m.Parts {
						if p.FunctionResponse != nil {
							b, _ := json.Marshal(p.FunctionResponse.Response)
							readMu.Lock()
							turn2Read = string(b)
							readMu.Unlock()
						}
					}
				}
				return provider.GenerateResult{Parts: []store.MessagePart{{Text: "turn 2 verified preserved file"}}}, nil
			},
		}
	}

	shadowDir := filepath.Join(tmp, "shadow")
	privDir := filepath.Join(tmp, "priv")
	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	hostRepo := initTestGitRepo(t)

	buildOrch := func() (*orchestrator.Orchestrator, *native.Adapter, *workspace.GitBundleStore) {
		baseCfg := config.Default()
		baseCfg.DataDir = filepath.Join(tmp, "data")
		baseCfg.Model = "test-model"
		adp, aerr := native.New(native.Config{
			Store:       ds,
			Provider:    makeLLM(),
			BaseConfig:  baseCfg,
			SessionsDir: filepath.Join(tmp, "sessions"),
		})
		if aerr != nil {
			t.Fatalf("native.New: %v", aerr)
		}
		bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			ShadowRootDir:   shadowDir,
			PrivateStoreDir: privDir,
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		bs.SetPersistSnapshots(true)
		drv := orchestrator.NewLocalPlacementDriver(ds, tmp, adp)
		o, oerr := orchestrator.New(orchestrator.Config{
			Store:               ds,
			Driver:              drv,
			BundleStore:         bs,
			SpecIndex:           specIdx,
			DefaultRemoteDriver: "cloud",
			MemoryRootDir:       filepath.Join(tmp, "mem"),
			RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		})
		if oerr != nil {
			t.Fatalf("orchestrator.New: %v", oerr)
		}
		return o, adp, bs
	}

	orch1, adp1, bs1 := buildOrch()
	if ok, err := orch1.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(1): ok=%v err=%v", ok, err)
	}

	const agentID = "agt_n1_keep_wake"
	turnNum.Store(1)
	if _, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 completed", func() bool {
		agt, aerr := ds.GetAgent(agentID)
		return aerr == nil && agt.State == store.AgentStateIdleWarm && orch1.LiveRemoteSandboxID(agentID) != ""
	})
	sb1 := orch1.LiveRemoteSandboxID(agentID)

	// Write an UNSNAPSHOTTED file directly into sb1 and suspend sb1 (simulating unsnapshotted
	// state inside a suspended sandbox before daemon restart!).
	ex1, err := prov.Executor(sb1)
	if err != nil {
		t.Fatalf("prov.Executor(sb1): %v", err)
	}
	if _, err := ex1.Write(ctx, executor.WriteReq{
		Path:       "src/unsaved_preserved.txt",
		Data:       []byte("unsaved work survives keep+wake\n"),
		Mode:       0o644,
		CreateDirs: true,
	}); err != nil {
		t.Fatalf("write unsaved file to sb1: %v", err)
	}
	if err := prov.SuspendSandbox(ctx, sb1); err != nil {
		t.Fatalf("SuspendSandbox(sb1): %v", err)
	}

	// Graceful stop of orch1: PollStatus sees StateSuspended -> decideDisposition returns Keep ->
	// detaches sb1 preserving env.SandboxID without destroying sb1!
	orch1.Stop()
	_ = adp1.Close()
	_ = bs1.Close(ctx)

	// Leader 2 starts with an EMPTY in-memory o.remoteSandboxes map.
	orch2, adp2, bs2 := buildOrch()
	t.Cleanup(func() {
		orch2.Stop()
		_ = adp2.Close()
		_ = bs2.Close(context.Background())
	})
	if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(2): ok=%v err=%v", ok, err)
	}

	// Leader-acquire reconcile saw StateSuspended -> dispositionKeep: env.SandboxID == sb1 preserved,
	// in-memory map empty, agent sleeping.
	envAfterKeep, err := ds.GetAgentEnvironment(agentID)
	if err != nil || envAfterKeep.SandboxID != sb1 {
		t.Fatalf("N1(a): expected env.SandboxID=%q preserved after Keep, got %+v err=%v", sb1, envAfterKeep, err)
	}
	if orch2.LiveRemoteSandboxID(agentID) != "" {
		t.Fatalf("N1(a): expected empty in-memory map before wake, got %q", orch2.LiveRemoteSandboxID(agentID))
	}

	// Wake for Turn 2: ensureRemoteSandboxForTurn MUST re-attach & resume sb1 (NOT create sb2!),
	// so src/unsaved_preserved.txt survives!
	turnNum.Store(2)
	if _, err := orch2.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "read unsaved_preserved.txt"}); err != nil {
		t.Fatalf("Wake(t2): %v", err)
	}
	if err := orch2.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t2): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 2 completed reusing preserved sandbox", func() bool {
		agt, aerr := ds.GetAgent(agentID)
		return aerr == nil && agt.State == store.AgentStateIdleWarm
	})

	if gotSb := orch2.LiveRemoteSandboxID(agentID); gotSb != sb1 {
		t.Fatalf("N1(a): expected Wake to reuse preserved sandbox %q, created/bound %q instead!", sb1, gotSb)
	}
	readMu.Lock()
	gotContent := turn2Read
	readMu.Unlock()
	if !strings.Contains(gotContent, "unsaved work survives keep+wake") {
		t.Fatalf("N1(a): preserved sandbox unsnapshotted work was lost! turn 2 read=%q", gotContent)
	}
}

// TestRemoteN1_CrashLeftActiveReconcilesToSleepingAndWakes pins Round 3 N1(b):
// when a prior daemon crashed mid-turn leaving a remote agent row in AgentStateActive
// (even when leader-acquire reconcile decides dispositionKeep on its preserved sandbox),
// leader-acquire reconcile transitions the agent row to AgentStateSleeping so Wake succeeds!
func TestRemoteN1_CrashLeftActiveReconcilesToSleepingAndWakes(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "recovered from crash-active"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	shadowDir := filepath.Join(tmp, "shadow")
	privDir := filepath.Join(tmp, "priv")
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	hostRepo := initTestGitRepo(t)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)

	// Step 1: Run Turn 1 cleanly so workspace manifest exists, then suspend sb1 and force
	// agents.state = 'active' in SQLite (simulating a mid-turn daemon crash!).
	orch1, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(1): %v", err)
	}
	if ok, err := orch1.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(1): ok=%v err=%v", ok, err)
	}
	const agentID = "agt_n1_crash_active"
	if _, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Turn 1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 warm", func() bool {
		agt, aerr := ds.GetAgent(agentID)
		return aerr == nil && agt.State == store.AgentStateIdleWarm && orch1.LiveRemoteSandboxID(agentID) != ""
	})
	sb1 := orch1.LiveRemoteSandboxID(agentID)
	if err := prov.SuspendSandbox(ctx, sb1); err != nil {
		t.Fatalf("SuspendSandbox: %v", err)
	}
	fence1, _ := orch1.Leader().Fence()
	// Simulate crash leaving agent row in AgentStateActive!
	if err := ds.TransitionAgentState(fence1, agentID, store.AgentStateActive, "", nil, time.Now().UTC()); err != nil {
		t.Fatalf("TransitionAgentState(active): %v", err)
	}
	orch1.Stop()

	// Confirm agent is indeed stuck in AgentStateActive before Leader 2 acquires.
	preAgt, err := ds.GetAgent(agentID)
	if err != nil || preAgt.State != store.AgentStateActive {
		t.Fatalf("expected crash-left AgentStateActive, got %+v err=%v", preAgt, err)
	}

	// Step 2: Leader 2 acquires -> OnAcquire runs reconcile (dispositionKeep on suspended sb1)
	// AND MUST transition crash-left AgentStateActive -> AgentStateSleeping!
	orch2, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(2): %v", err)
	}
	t.Cleanup(func() { orch2.Stop() })

	if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(2): ok=%v err=%v", ok, err)
	}

	postRecAgt, err := ds.GetAgent(agentID)
	if err != nil || postRecAgt.State != store.AgentStateSleeping {
		t.Fatalf("N1(b): expected crash-left active agent transitioned to sleeping on leader acquire, got %+v err=%v", postRecAgt, err)
	}

	// Step 3: Wake MUST now admit and complete Turn 2 cleanly!
	if _, err := orch2.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "wake after crash"}); err != nil {
		t.Fatalf("Wake: %v", err)
	}
	if err := orch2.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t2): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 2 completed after crash-active recovery", func() bool {
		agt, aerr := ds.GetAgent(agentID)
		return aerr == nil && agt.State == store.AgentStateIdleWarm
	})
	if orch2.LiveRemoteSandboxID(agentID) != sb1 {
		t.Fatalf("N1(b): expected wake to reuse preserved sb1=%q, got %q", sb1, orch2.LiveRemoteSandboxID(agentID))
	}
}

// TestRemoteN2_NoSilentDestroySandboxInNonTestCode pins Round 3 N2:
// scans all non-test Go files under internal/ to guarantee zero silent
// `_ = ...DestroySandbox` or `_, _ = ...DestroySandbox` calls remain.
func TestRemoteN2_NoSilentDestroySandboxInNonTestCode(t *testing.T) {
	re := regexp.MustCompile(`(?m)^\s*_(?:\s*,\s*_)?\s*=\s*.*DestroySandbox\b`)
	root := filepath.Join("..", "..", "internal")
	var hits []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		for idx, line := range strings.Split(string(raw), "\n") {
			if re.MatchString(line) {
				hits = append(hits, fmt.Sprintf("%s:%d: %s", p, idx+1, strings.TrimSpace(line)))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/: %v", err)
	}
	if len(hits) > 0 {
		t.Fatalf("N2: found silent DestroySandbox error discard(s) in non-test code:\n%s", strings.Join(hits, "\n"))
	}
}

// TestRemoteN2_FailedDestroyRetainsRefAndReapsLater pins Round 3 N2(a), N2(b), N2(c):
// when DestroySandbox returns an error on (1) idle sleep, (2) retire, and (3) replace/error
// teardown, sandbox_id/remote_ref MUST be retained with state='reap_pending' and later
// reaped & cleared by ProcessPendingRemoteReapsOnce once the driver recovers.
func TestRemoteN2_FailedDestroyRetainsRefAndReapsLater(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	provFailDestroy, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend", "--fault-destroy-error"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(fail-destroy): %v", err)
	}
	t.Cleanup(func() { _ = provFailDestroy.Close() })

	provFailUploadAndDestroy, err := remote.NewProvider(remote.Config{
		Name:             "cloud-upload-fail",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend", "--fault-destroy-error", "--fault-upload-error"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(fail-upload-destroy): %v", err)
	}
	t.Cleanup(func() { _ = provFailUploadAndDestroy.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
		Now:         nowFn,
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		Now:             nowFn,
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	hostRepo := initTestGitRepo(t)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)

	orch1, err := orchestrator.New(orchestrator.Config{
		Store:                 ds,
		Driver:                drv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud",
		RemoteIdleTimeout:     time.Minute,
		RemoteReapBaseBackoff: 5 * time.Second,
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		MaxRescheduleAttempts: 1,
		Leader:                orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: nowFn},
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: provFailDestroy, MinIsolation: "I3"},
			{Name: "cloud-upload-fail", Provider: provFailUploadAndDestroy, MinIsolation: "I3"},
		},
		Now: nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New(1): %v", err)
	}
	if ok, err := orch1.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire(1): ok=%v err=%v", ok, err)
	}

	// --- Case (a): Idle sleep with failed DestroySandbox ---
	const idleID = "agt_n2_idle"
	if _, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID: idleID, SpecRef: "remote-worker", WorkDir: hostRepo, Prompt: "Turn 1 idle",
	}); err != nil {
		t.Fatalf("Spawn(idle): %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(idle t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "idle agent warm", func() bool {
		det, derr := ds.GetAgentDetail(idleID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
	idleSb := orch1.LiveRemoteSandboxID(idleID)

	advance(2 * time.Minute)
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(idle sleep): %v", err)
	}
	envIdle, err := ds.GetAgentEnvironment(idleID)
	if err != nil || envIdle.State != "reap_pending" || envIdle.SandboxID != idleSb || envIdle.RemoteRef == "" {
		t.Fatalf("N2(a) idle sleep failed destroy MUST retain ref & mark reap_pending, got %+v err=%v", envIdle, err)
	}

	// --- Case (b): RetireAgent with failed DestroySandbox ---
	const retireID = "agt_n2_retire"
	if _, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID: retireID, SpecRef: "remote-worker", WorkDir: hostRepo, Prompt: "Turn 1 retire",
	}); err != nil {
		t.Fatalf("Spawn(retire): %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(retire t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "retire agent warm", func() bool {
		det, derr := ds.GetAgentDetail(retireID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
	retireSb := orch1.LiveRemoteSandboxID(retireID)

	if _, err := orch1.RetireAgent(ctx, retireID, store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	envRetire, err := ds.GetAgentEnvironment(retireID)
	if err != nil || envRetire.State != "reap_pending" || envRetire.SandboxID != retireSb || envRetire.RemoteRef == "" {
		t.Fatalf("N2(b) retire failed destroy MUST retain ref & stay reap_pending (not cleared to retired), got %+v err=%v", envRetire, err)
	}

	// --- Case (c): Replace / cleanupNewSandbox error path with failed DestroySandbox ---
	// Spawning on a driver that fails remote fs.upload causes local workspace prep and
	// CreateSandbox to succeed, then remote ApplyPreparedMaterialize to fail, driving
	// cleanupNewSandbox -> DestroySandbox fails -> MUST persist sandbox_id & mark reap_pending!
	const replaceID = "agt_n2_replace"
	if _, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID: replaceID, SpecRef: "remote-worker", DriverName: "cloud-upload-fail", WorkDir: hostRepo, Prompt: "Turn 1 fail remote upload",
	}); err != nil {
		t.Fatalf("Spawn(replace): %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(replace): %v", err)
	}
	waitForCondition(t, 15*time.Second, "replace agent marked reap_pending with persisted sandbox_id", func() bool {
		envRep, eerr := ds.GetAgentEnvironment(replaceID)
		return eerr == nil && envRep.State == "reap_pending" && envRep.SandboxID != "" && envRep.RemoteRef != "" && strings.Contains(envRep.LastError, "simulated fs.upload error")
	})
	orch1.Stop()

	// --- Recovery: Healthy drivers + ProcessPendingRemoteReapsOnce reaps & clears ALL 3! ---
	provHealthy, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(healthy): %v", err)
	}
	t.Cleanup(func() { _ = provHealthy.Close() })

	provHealthyUpload, err := remote.NewProvider(remote.Config{
		Name:             "cloud-upload-fail",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(healthy-upload): %v", err)
	}
	t.Cleanup(func() { _ = provHealthyUpload.Close() })

	orch2, err := orchestrator.New(orchestrator.Config{
		Store:                 ds,
		Driver:                drv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud",
		RemoteReapBaseBackoff: 5 * time.Second,
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		Leader:                orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: nowFn},
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: provHealthy, MinIsolation: "I3"},
			{Name: "cloud-upload-fail", Provider: provHealthyUpload, MinIsolation: "I3"},
		},
		Now: nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New(2): %v", err)
	}
	t.Cleanup(func() { orch2.Stop() })

	if ok, err := orch2.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire(2): ok=%v err=%v", ok, err)
	}
	advance(10 * time.Second)
	if _, err := orch2.ProcessPendingRemoteReapsOnce(ctx); err != nil {
		t.Fatalf("ProcessPendingRemoteReapsOnce: %v", err)
	}

	envIdleAfter, _ := ds.GetAgentEnvironment(idleID)
	if envIdleAfter.State != "sleeping" || envIdleAfter.SandboxID != "" || envIdleAfter.RemoteRef != "" {
		t.Fatalf("N2(a) expected idle env reaped & cleared to sleeping, got %+v", envIdleAfter)
	}
	envRetireAfter, _ := ds.GetAgentEnvironment(retireID)
	if envRetireAfter.State != "retired" || envRetireAfter.SandboxID != "" || envRetireAfter.RemoteRef != "" {
		t.Fatalf("N2(b) expected retired reap_pending env reaped & cleared to retired, got %+v", envRetireAfter)
	}
	envReplaceAfter, _ := ds.GetAgentEnvironment(replaceID)
	if envReplaceAfter.State != "sleeping" || envReplaceAfter.SandboxID != "" || envReplaceAfter.RemoteRef != "" {
		t.Fatalf("N2(c) expected replace reap_pending env reaped & cleared to sleeping, got %+v", envReplaceAfter)
	}
}

// TestRemoteH2_ConcurrentReconcileAndReapLoopSerializedPerAgent pins Round 3 H2:
// concurrent calls to ReconcileRemoteAgentsOnStartup and ProcessPendingRemoteReapsOnce
// targeting the same agent are serialized per agent so recovery snapshot & destroy run
// strictly once (no double recovery snapshot and no double destroy) under -race.
func TestRemoteH2_ConcurrentReconcileAndReapLoopSerializedPerAgent(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	shadowDir := filepath.Join(tmp, "shadow")
	privDir := filepath.Join(tmp, "priv")
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   shadowDir,
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	hostRepo := initTestGitRepo(t)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)

	// Step 1: Produce a detached degraded/reap_pending unsnapshotted live sandbox.
	orch1, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bs,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "mem"),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook:  func(_ context.Context, _, _ string) error { return errors.New("block turn 1 snap") },
	})
	if err != nil {
		t.Fatalf("orchestrator.New(1): %v", err)
	}
	if ok, err := orch1.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(1): ok=%v err=%v", ok, err)
	}
	const agentID = "agt_h2_serial"
	if _, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: hostRepo, Prompt: "Turn 1",
	}); err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 degraded", func() bool {
		env, eerr := ds.GetAgentEnvironment(agentID)
		return eerr == nil && env.State == "degraded" && env.LastSnapshotID == ""
	})
	orch1.Stop()

	// Mark env as reap_pending (preserving sandbox_id, still no verified snapshot!) so BOTH
	// ReconcileRemoteAgentsOnStartup AND ProcessPendingRemoteReapsOnce pick up the exact same row!
	tmpLease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "mark-h2", "orchestrator", time.Minute, time.Now().UTC())
	if err != nil {
		t.Fatalf("AcquireSessionLease(mark): %v", err)
	}
	tmpFence := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: tmpLease.HolderID, FenceToken: tmpLease.FenceToken}
	envPre, _ := ds.GetAgentEnvironment(agentID)
	if err := ds.MarkRemoteEnvironmentReapPending(tmpFence, agentID, envPre.ID, "retry", time.Now().UTC()); err != nil {
		t.Fatalf("MarkRemoteEnvironmentReapPending: %v", err)
	}
	_ = ds.ReleaseSessionLease(store.LeaderLeaseKey, tmpLease.HolderID, tmpLease.FenceToken)

	// Step 2: Acquire leadership while recovery snapshot is still gated so OnAcquire leaves
	// the sandbox preserved; then re-mark reap_pending, ungate snapshots, and launch 6 concurrent
	// reconcile + reap goroutines racing on the exact same agent!
	var blockSnap atomic.Bool
	blockSnap.Store(true)
	var snapCount atomic.Int32
	orch2, err := orchestrator.New(orchestrator.Config{
		Store:                 ds,
		Driver:                drv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud",
		RemoteReapBaseBackoff: time.Millisecond,
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		RemoteDrivers:         []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			if blockSnap.Load() {
				return errors.New("still gated during OnAcquire")
			}
			snapCount.Add(1)
			time.Sleep(40 * time.Millisecond)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(2): %v", err)
	}
	t.Cleanup(func() { orch2.Stop() })

	if ok, err := orch2.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(2): ok=%v err=%v", ok, err)
	}
	f2, _ := orch2.Leader().Fence()
	if err := ds.MarkRemoteEnvironmentReapPending(f2, agentID, envPre.ID, "retry storm", time.Now().UTC()); err != nil {
		t.Fatalf("MarkRemoteEnvironmentReapPending(2): %v", err)
	}
	blockSnap.Store(false)

	// Launch 6 concurrent goroutines (3 startup reconcile + 3 reap_pending loop) on the exact same agent!
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			if idx%2 == 0 {
				_, _ = orch2.ReconcileRemoteAgentsOnStartup(ctx)
			} else {
				_, _ = orch2.ProcessPendingRemoteReapsOnce(ctx)
			}
		}(i)
	}
	close(startCh)
	wg.Wait()

	if got := snapCount.Load(); got != 1 {
		t.Fatalf("H2: expected recovery snapshot to run EXACTLY ONCE across 6 concurrent reconcile/reap goroutines, ran %d times!", got)
	}
	envDone, err := ds.GetAgentEnvironment(agentID)
	if err != nil || envDone.State != "sleeping" || envDone.SandboxID != "" || envDone.LastSnapshotID == "" {
		t.Fatalf("H2: expected clean sleeping env with verified snapshot after serialized reconcile, got %+v err=%v", envDone, err)
	}
}

// TestRemoteS1_NoTurnDuringOnAcquireAndInFlightProtected pins Round 4 S1(a) + S1(b):
//  1. While leader-acquire reconcile (OnAcquire) is blocked mid-snapshot, IsLeader() is true
//     (so fenced reconcile writes work), IsReady() is false, and ReconcileOnce MUST NOT start
//     any turn for queued inbox work.
//  2. Once OnAcquire unblocks, IsReady() flips to true and the queued turn starts & completes
//     cleanly with zero interference.
//  3. While a turn is actively in flight, a direct ReconcileRemoteAgentsOnStartup call MUST
//     skip the in-flight agent and NEVER tear down its live sandbox.
func TestRemoteS1_NoTurnDuringOnAcquireAndInFlightProtected(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	var turnStarted atomic.Int32
	turn2Entered := make(chan struct{})
	turn2Release := make(chan struct{})
	var turn2Gate sync.Once
	var enableTurn2Block atomic.Bool

	makeLLM := func() provider.Provider {
		return &scriptedLLMProvider{
			fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
				turnStarted.Add(1)
				if enableTurn2Block.Load() {
					turn2Gate.Do(func() { close(turn2Entered) })
					<-turn2Release
				}
				return provider.GenerateResult{Parts: []store.MessagePart{{Text: "turn complete"}}}, nil
			},
		}
	}

	shadowDir := filepath.Join(tmp, "shadow")
	privDir := filepath.Join(tmp, "priv")
	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	hostRepo := initTestGitRepo(t)

	// Step 1: Produce a detached degraded unsnapshotted sandbox so Leader 2's OnAcquire MUST run a recovery snapshot.
	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	adp1, err := native.New(native.Config{Store: ds, Provider: makeLLM(), BaseConfig: baseCfg, SessionsDir: filepath.Join(tmp, "sessions")})
	if err != nil {
		t.Fatalf("native.New(1): %v", err)
	}
	bs1 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir: shadowDir, PrivateStoreDir: privDir, FenceValidator: workspace.NewStoreFenceValidator(ds),
	})
	bs1.SetPersistSnapshots(true)
	orch1, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, tmp, adp1), BundleStore: bs1, SpecIndex: specIdx,
		DefaultRemoteDriver: "cloud", MemoryRootDir: filepath.Join(tmp, "mem"),
		RemoteDrivers:      []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error { return errors.New("fail turn 1 snap") },
	})
	if err != nil {
		t.Fatalf("orchestrator.New(1): %v", err)
	}
	if ok, err := orch1.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire(1): ok=%v err=%v", ok, err)
	}
	const agentID = "agt_s1_gate"
	if _, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID: agentID, SpecRef: "remote-worker", WorkDir: hostRepo, Prompt: "Turn 1",
	}); err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 degraded", func() bool {
		env, eerr := ds.GetAgentEnvironment(agentID)
		return eerr == nil && env.State == "degraded" && env.LastSnapshotID == ""
	})
	orch1.Stop()
	_ = adp1.Close()
	_ = bs1.Close(ctx)

	// Step 2: Leader 2 blocks inside OnAcquire's recovery snapshot!
	snapEntered := make(chan struct{})
	snapRelease := make(chan struct{})
	var snapOnce sync.Once
	turnStarted.Store(0)

	adp2, err := native.New(native.Config{Store: ds, Provider: makeLLM(), BaseConfig: baseCfg, SessionsDir: filepath.Join(tmp, "sessions")})
	if err != nil {
		t.Fatalf("native.New(2): %v", err)
	}
	t.Cleanup(func() { _ = adp2.Close() })
	bs2 := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir: shadowDir, PrivateStoreDir: privDir, FenceValidator: workspace.NewStoreFenceValidator(ds),
	})
	bs2.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs2.Close(context.Background()) })

	orch2, err := orchestrator.New(orchestrator.Config{
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, tmp, adp2), BundleStore: bs2, SpecIndex: specIdx,
		DefaultRemoteDriver: "cloud", MemoryRootDir: filepath.Join(tmp, "mem"),
		TickInterval:  25 * time.Millisecond,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			snapOnce.Do(func() {
				close(snapEntered)
				<-snapRelease
			})
			return nil
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(2): %v", err)
	}
	t.Cleanup(func() { orch2.Stop() })

	// Start background loops (leader election + ReconcileOnce ticker every 25ms!).
	orch2.Start(ctx)
	select {
	case <-snapEntered:
	case <-time.After(10 * time.Second):
		t.Fatalf("OnAcquire recovery snapshot did not start")
	}

	// While OnAcquire is blocked mid-snapshot: IsLeader()==true, IsReady()==false!
	if !orch2.IsLeader() {
		t.Fatalf("expected IsLeader()==true during OnAcquire")
	}
	if orch2.Leader().IsReady() {
		t.Fatalf("S1(a): expected Leader.IsReady()==false while OnAcquire is blocked!")
	}

	// Enqueue an immediate wake AND hammer ReconcileOnce while OnAcquire is blocked ->
	// ZERO turns MUST start before OnAcquire finishes!
	if _, err := orch2.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "queued during OnAcquire"}); err != nil {
		t.Fatalf("Wake during OnAcquire: %v", err)
	}
	for i := 0; i < 5; i++ {
		if err := orch2.ReconcileOnce(ctx); err != nil {
			t.Fatalf("ReconcileOnce during OnAcquire: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	if got := turnStarted.Load(); got != 0 {
		t.Fatalf("S1(a): expected 0 turns started while OnAcquire blocked, got %d!", got)
	}

	// Enable Turn 2 blocking so we can ALSO verify S1(b) defense-in-depth while Turn 2 is in flight!
	enableTurn2Block.Store(true)
	close(snapRelease)

	// Once OnAcquire unblocks, IsReady() flips true and Turn 2 starts!
	select {
	case <-turn2Entered:
	case <-time.After(15 * time.Second):
		t.Fatalf("S1(a): queued turn did not start after OnAcquire unblocked")
	}
	if !orch2.Leader().IsReady() {
		t.Fatalf("expected Leader.IsReady()==true after OnAcquire completed")
	}

	// S1(b): while Turn 2 is actively in flight, invoke ReconcileRemoteAgentsOnStartup directly ->
	// MUST skip the in-flight agent and keep its live sandbox running!
	liveSbDuringTurn := orch2.LiveRemoteSandboxID(agentID)
	if liveSbDuringTurn == "" {
		t.Fatalf("expected live sandbox during in-flight Turn 2")
	}
	if _, err := orch2.ReconcileRemoteAgentsOnStartup(ctx); err != nil {
		t.Fatalf("ReconcileRemoteAgentsOnStartup while in flight: %v", err)
	}
	if orch2.LiveRemoteSandboxID(agentID) != liveSbDuringTurn || prov.SandboxState(liveSbDuringTurn) != sandboxdriver.StateRunning {
		t.Fatalf("S1(b): reconcile tore down in-flight sandbox %q! live=%q state=%q",
			liveSbDuringTurn, orch2.LiveRemoteSandboxID(agentID), prov.SandboxState(liveSbDuringTurn))
	}

	// Release Turn 2 and confirm clean completion + snapshot!
	close(turn2Release)
	waitForCondition(t, 15*time.Second, "turn 2 completed cleanly", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
}
