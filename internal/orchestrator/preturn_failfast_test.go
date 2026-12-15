package orchestrator_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

// wrapDriverWithCreateCounter builds a tiny shell wrapper around driverBin that
// counts every JSON-RPC `sandbox.create` request sent to the driver by appending
// one line per request to countFile.
func wrapDriverWithCreateCounter(t *testing.T, driverBin, countFile string) string {
	t.Helper()
	wrapper := filepath.Join(t.TempDir(), "counting-driver.sh")
	script := fmt.Sprintf(`#!/bin/sh
# Intercept stdin line-by-line to count sandbox.create RPCs transparently.
while IFS= read -r line; do
  case "$line" in
    *'"method":"sandbox.create"'*)
      echo 1 >> %q
      ;;
  esac
  printf '%%s\n' "$line"
done | exec %q "$@"
`, countFile, driverBin)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatalf("write counting driver wrapper: %v", err)
	}
	return wrapper
}

func readCreateCount(countFile string) int {
	raw, err := os.ReadFile(countFile)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

func initTestSHA256GitRepo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "repo-sha256")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q", "--object-format=sha256")
	runGit("checkout", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello sha256\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "hello.txt")
	runGit("commit", "-q", "-m", "initial sha256")
	return dir
}

// TestPreTurn_LocalFailureCreatesZeroSandboxesAndFailsFast verifies:
//   - Local workspace prep runs strictly BEFORE CreateSandbox, so a missing repo or invalid
//     repo_ref creates ZERO remote sandboxes.
//   - Permanent pre-turn errors fail fast on attempt 1 (0 retries): queued inbox items are
//     marked state='failed' with fail_reason, the founding task is marked failed, parent_report
//     and blocked_notice are emitted, env.LastError is persisted, and subsequent ReconcileOnce
//     ticks NEVER re-wake the agent into an infinite loop.
func TestPreTurn_LocalFailureCreatesZeroSandboxesAndFailsFast(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	countFile := filepath.Join(tmp, "create-count.log")
	countingBin := wrapDriverWithCreateCounter(t, driverBin, countFile)

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        countingBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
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

	var noticesMu sync.Mutex
	var blockedNotices []json.RawMessage

	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-worker.toml": remoteWorkerSpecTOML}, nil)
	hostRepo := initTestGitRepo(t)
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)

	orch, err := orchestrator.New(orchestrator.Config{
		Store:                 ds,
		Driver:                drv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud",
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		MaxRescheduleAttempts: 3,
		RescheduleBaseDelay:   100 * time.Millisecond,
		Leader:                orchestrator.LeaderConfig{LeaseTTL: 2 * time.Hour, Now: nowFn},
		RemoteDrivers:         []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		OnBlockedNotice: func(_ context.Context, payload json.RawMessage) error {
			noticesMu.Lock()
			blockedNotices = append(blockedNotices, payload)
			noticesMu.Unlock()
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

	// Create a parent agent so we verify parent_report notification on fail-fast.
	const parentID = "agt_parent_failfast"
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: parentID, Name: parentID, Kind: "owner", Harness: "yoke-native", State: store.AgentStateSleeping,
	}, "", hostRepo, nowFn()); err != nil {
		t.Fatalf("UpsertManagedAgent(parent): %v", err)
	}

	const childID = "agt_badref_failfast"
	spawnRes, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:       childID,
		ParentID: parentID,
		SpecRef:  "remote-worker",
		WorkDir:  hostRepo,
		RepoRef:  "HEAD",
		Prompt:   "implement feature on missing repo",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	// Remove the host git repository after spawn so PrepareMaterialize hits a permanent
	// local ErrRepoNotFound failure before CreateSandbox is ever invoked.
	if err := os.RemoveAll(hostRepo); err != nil {
		t.Fatalf("remove hostRepo: %v", err)
	}

	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}

	waitForCondition(t, 15*time.Second, "permanent pre-turn failure transitions to sleeping+blocked", func() bool {
		det, derr := ds.GetAgentDetail(childID)
		return derr == nil && det.Agent.State == store.AgentStateSleeping && det.Agent.Blocked && det.Agent.BlockedKind == "launch_failed"
	})

	// 1. ZERO sandboxes created!
	if gotCreates := readCreateCount(countFile); gotCreates != 0 {
		t.Fatalf("local pre-turn failure created %d remote sandboxes, want 0", gotCreates)
	}

	// 2. Environment preserves last_error with error state.
	det, err := ds.GetAgentDetail(childID)
	if err != nil {
		t.Fatalf("GetAgentDetail: %v", err)
	}
	if det.Environment == nil || det.Environment.State != "error" || !strings.Contains(det.Environment.LastError, "git repository not found") {
		t.Fatalf("expected env.State=error and last_error mentioning missing repo, got %+v", det.Environment)
	}

	// 3. Queued inbox items are marked 'failed' with fail_reason; CountQueuedInbox == 0.
	if cnt, err := ds.CountQueuedInbox(childID); err != nil || cnt != 0 {
		t.Fatalf("expected 0 queued inbox items after permanent fail-fast, got cnt=%d err=%v", cnt, err)
	}
	failedInbox, err := ds.ListAgentInbox(childID, "failed", 16)
	if err != nil || len(failedInbox) != 1 || failedInbox[0].FailReason == "" {
		t.Fatalf("expected 1 failed inbox item with fail_reason, got %+v err=%v", failedInbox, err)
	}

	// 4. Founding task is marked failed.
	ft, err := ds.GetTask(spawnRes.FoundingTaskID)
	if err != nil || ft.Status != store.TaskStatusFailed || !strings.Contains(ft.Report, "git repository not found") {
		t.Fatalf("expected founding task failed with reason, got %+v err=%v", ft, err)
	}

	// 5. Outbox dispatches parent_report (EXACTLY 1) + blocked_notice.
	if _, err := orch.ProcessOutboxOnce(ctx); err != nil {
		t.Fatalf("ProcessOutboxOnce: %v", err)
	}
	parentInbox, err := ds.ListAgentInbox(parentID, "queued", 16)
	if err != nil || len(parentInbox) != 1 {
		t.Fatalf("expected exactly 1 parent_report delivered to parent inbox, got %d (%+v) err=%v", len(parentInbox), parentInbox, err)
	}
	noticesMu.Lock()
	noticeCount := len(blockedNotices)
	noticesMu.Unlock()
	if noticeCount == 0 {
		t.Fatalf("expected blocked_notice dispatched on permanent pre-turn failure")
	}

	// 6. Subsequent ReconcileOnce ticks MUST NOT re-wake or create sandboxes!
	for i := 0; i < 5; i++ {
		advance(2 * time.Minute)
		if err := orch.ReconcileOnce(ctx); err != nil {
			t.Fatalf("ReconcileOnce(%d): %v", i, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if gotCreates := readCreateCount(countFile); gotCreates != 0 {
		t.Fatalf("subsequent ticks created %d sandboxes, want 0", gotCreates)
	}
}

// TestPreTurn_RemoteUploadFailurePreservesLastErrorStopsLoopAndRecovers verifies:
//   - Remote Materialize upload failure after CreateSandbox preserves env.LastError
//     in cleanupNewSandbox (never wipes last_error to "").
//   - Transient failures retry with backoff up to MaxRescheduleAttempts, then fail
//     queued inbox items + task and stop looping permanently across subsequent ticks.
//   - When the transient error is resolved and a NEW inbox item arrives, the agent
//     wakes cleanly, succeeds, and clears env.LastError and Blocked.
func TestPreTurn_RemoteUploadFailurePreservesLastErrorStopsLoopAndRecovers(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	countFile := filepath.Join(tmp, "create-count.log")
	countingBin := wrapDriverWithCreateCounter(t, driverBin, countFile)

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	provFailUpload, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        countingBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend", "--fault-upload-error"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(fail-upload): %v", err)
	}
	t.Cleanup(func() { _ = provFailUpload.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	var seenPromptsMu sync.Mutex
	var seenPrompts []string
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, _ int, req provider.GenerateRequest) (provider.GenerateResult, error) {
			seenPromptsMu.Lock()
			for _, m := range req.Messages {
				for _, p := range m.Parts {
					if p.Text != "" {
						seenPrompts = append(seenPrompts, p.Text)
					}
				}
			}
			seenPromptsMu.Unlock()
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "recovered cleanly"}}}, nil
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

	const maxRetries = 2
	orch1, err := orchestrator.New(orchestrator.Config{
		Store:                 ds,
		Driver:                drv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud",
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		MaxRescheduleAttempts: maxRetries,
		RescheduleBaseDelay:   1 * time.Second,
		Leader:                orchestrator.LeaderConfig{LeaseTTL: 2 * time.Hour, Now: nowFn},
		RemoteDrivers:         []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: provFailUpload, MinIsolation: "I3"}},
		Now:                   nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New(1): %v", err)
	}
	if ok, err := orch1.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire(1): ok=%v err=%v", ok, err)
	}

	const parentExhaustID = "agt_parent_exhaust"
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: parentExhaustID, Name: parentExhaustID, Kind: "owner", Harness: "yoke-native", State: store.AgentStateSleeping,
	}, "", hostRepo, nowFn()); err != nil {
		t.Fatalf("UpsertManagedAgent(parent): %v", err)
	}

	const agentID = "agt_retry_exhaust"
	if _, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:       agentID,
		ParentID: parentExhaustID,
		SpecRef:  "remote-worker",
		WorkDir:  hostRepo,
		Prompt:   "turn 1 upload fails transiently",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	// Attempt 1 (initial) -> cleanupNewSandbox preserves last_error, enters Rescheduling.
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "attempt 1 enters rescheduling with preserved last_error", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil &&
			det.Agent.State == store.AgentStateRescheduling &&
			det.Environment != nil &&
			det.Environment.SandboxID == "" &&
			strings.Contains(det.Environment.LastError, "simulated fs.upload error")
	})

	// Drive retries deterministically with virtual clock advancement until retries are exhausted
	// (maxRetries=2 => 1 initial + 2 retries = 3 total attempts).
	waitForCondition(t, 15*time.Second, "retries exhausted -> sleeping+blocked", func() bool {
		advance(5 * time.Second)
		_ = orch1.ReconcileOnce(ctx)
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil &&
			det.Agent.State == store.AgentStateSleeping &&
			det.Agent.Blocked &&
			det.Agent.BlockedKind == "launch_failed"
	})

	// S4: On transient retry exhaustion, inbox MUST remain queued (NOT drained/failed),
	// parent MUST receive EXACTLY 1 notification, last_error is preserved, and NO further loop occurs!
	if cnt, err := ds.CountQueuedInbox(agentID); err != nil || cnt != 1 {
		t.Fatalf("S4: expected 1 queued inbox item preserved after transient retry exhaustion, got cnt=%d err=%v", cnt, err)
	}
	if _, err := orch1.ProcessOutboxOnce(ctx); err != nil {
		t.Fatalf("ProcessOutboxOnce: %v", err)
	}
	parentExhaustInbox, err := ds.ListAgentInbox(parentExhaustID, "queued", 16)
	if err != nil || len(parentExhaustInbox) != 1 {
		t.Fatalf("S4: expected exactly 1 parent_report on transient retry exhaustion, got %d (%+v) err=%v", len(parentExhaustInbox), parentExhaustInbox, err)
	}
	detExhaust, err := ds.GetAgentDetail(agentID)
	if err != nil || detExhaust.Environment == nil || !strings.Contains(detExhaust.Environment.LastError, "simulated fs.upload error") {
		t.Fatalf("expected preserved last_error after exhaustion, got %+v err=%v", detExhaust.Environment, err)
	}
	createsAfterExhaust := readCreateCount(countFile)
	if createsAfterExhaust != maxRetries+1 {
		t.Fatalf("expected exactly %d sandbox creates before stopping, got %d", maxRetries+1, createsAfterExhaust)
	}

	for i := 0; i < 5; i++ {
		advance(10 * time.Minute)
		if err := orch1.ReconcileOnce(ctx); err != nil {
			t.Fatalf("post-exhaust ReconcileOnce(%d): %v", i, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := readCreateCount(countFile); got != createsAfterExhaust {
		t.Fatalf("infinite retry loop detected: sandbox creates grew from %d to %d", createsAfterExhaust, got)
	}
	orch1.Stop()

	// --- Recovery: Healthy driver + new inbox wake succeeds and clears last_error & Blocked ---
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

	orch2, err := orchestrator.New(orchestrator.Config{
		Store:                 ds,
		Driver:                drv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud",
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		MaxRescheduleAttempts: maxRetries,
		Leader:                orchestrator.LeaderConfig{LeaseTTL: 2 * time.Hour, Now: nowFn},
		RemoteDrivers:         []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: provHealthy, MinIsolation: "I3"}},
		Now:                   nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New(2): %v", err)
	}
	t.Cleanup(func() { orch2.Stop() })

	if ok, err := orch2.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire(2): ok=%v err=%v", ok, err)
	}
	if _, err := orch2.Wake(ctx, orchestrator.WakeRequest{
		AgentID: agentID,
		Body:    "try again now that driver is healthy",
	}); err != nil {
		t.Fatalf("Wake(recovery): %v", err)
	}
	if err := orch2.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(recovery): %v", err)
	}

	waitForCondition(t, 15*time.Second, "agent recovers and clears last_error", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil &&
			det.Agent.State == store.AgentStateIdleWarm &&
			!det.Agent.Blocked &&
			det.Environment != nil &&
			det.Environment.State == "running" &&
			det.Environment.LastError == "" &&
			det.Environment.LastSnapshotID != ""
	})
	// S4: Confirm the preserved original queued message was redelivered on recovery!
	seenPromptsMu.Lock()
	allPrompts := strings.Join(seenPrompts, "\n")
	seenPromptsMu.Unlock()
	if !strings.Contains(allPrompts, "turn 1 upload fails transiently") {
		t.Fatalf("S4: expected preserved original user prompt to be delivered on recovery, got prompts:\n%s", allPrompts)
	}
}

// TestRemoteSHA256Repo_FullTurnSleepRehydrateAndPromote verifies end-to-end
// remote orchestrator execution against a real SHA-256 git repository.
func TestRemoteSHA256Repo_FullTurnSleepRehydrateAndPromote(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	baseCfg := config.Default()
	baseCfg.DataDir = filepath.Join(tmp, "data")
	baseCfg.Model = "test-model"
	natAdp, err := native.New(native.Config{
		Store: ds,
		Provider: &scriptedLLMProvider{fn: func(_ context.Context, call int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: fmt.Sprintf("sha256 turn %d ok", call)}}}, nil
		}},
		BaseConfig:  baseCfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
		Now:         nowFn,
	})
	if err != nil {
		t.Fatal(err)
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
	sha256Repo := initTestSHA256GitRepo(t)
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
		Now:                 nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	// N3: Pin full 64-hex SHA-256 commit OID as RepoRef (verifies isHexCommitSHA accepts 64 hex chars).
	headOut, herr := exec.Command("git", "-C", sha256Repo, "rev-parse", "HEAD").Output()
	if herr != nil {
		t.Fatalf("rev-parse HEAD: %v", herr)
	}
	sha256CommitOID := strings.TrimSpace(string(headOut))
	if len(sha256CommitOID) != 64 {
		t.Fatalf("expected 64-hex sha256 commit OID, got %q", sha256CommitOID)
	}

	const agentID = "agt_remote_sha256"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: sha256Repo,
		RepoRef: sha256CommitOID,
		Prompt:  "run turn 1 on sha256 repo",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(sha256 with 64-hex repo_ref): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "sha256 turn 1 completed", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != "" && det.Environment.LastError == ""
	})

	// Idle sleep destroys sandbox 1; Turn 2 wakes and rehydrates into sandbox 2!
	advance(2 * time.Minute)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(sleep): %v", err)
	}
	waitForCondition(t, 15*time.Second, "sha256 agent sleeping", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateSleeping && det.Environment.SandboxID == ""
	})

	if _, err := orch.Wake(ctx, orchestrator.WakeRequest{
		AgentID: agentID,
		Body:    "run turn 2 after sha256 rehydrate",
	}); err != nil {
		t.Fatalf("Wake(t2): %v", err)
	}
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(t2): %v", err)
	}
	waitForCondition(t, 15*time.Second, "sha256 turn 2 completed after rehydrate", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment.State == "running" && det.Environment.LastError == ""
	})
}
