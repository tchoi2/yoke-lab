package orchestrator

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func runGitOrchWT(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"LC_ALL=C",
		"LANG=C",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, string(out))
	}
}

func makeTestGitWorktree(t *testing.T, baseDir, name, branch string) (repoDir, wtDir string) {
	t.Helper()
	repoDir = filepath.Join(baseDir, "repo-"+name)
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitOrchWT(t, repoDir, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitOrchWT(t, repoDir, "add", ".")
	runGitOrchWT(t, repoDir, "commit", "-q", "-m", "init")

	wtDir = filepath.Join(baseDir, "wt-"+name)
	runGitOrchWT(t, repoDir, "worktree", "add", "-q", "-b", branch, wtDir)
	return repoDir, wtDir
}

type wtStaticLLM struct{}

func (wtStaticLLM) Name() string             { return "wt-static-llm" }
func (wtStaticLLM) ContextWindow(string) int { return 64000 }
func (wtStaticLLM) Generate(_ context.Context, _ provider.GenerateRequest) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}
func (s wtStaticLLM) GenerateStream(ctx context.Context, req provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
	return s.Generate(ctx, req)
}

func newTestWTOrch(t *testing.T, withRemote bool) (*Orchestrator, *store.DaemonStore, *workspace.GitBundleStore, string) {
	t.Helper()
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	specIdx, err := spec.NewIndex("")
	if err != nil {
		t.Fatalf("spec.NewIndex: %v", err)
	}
	var adp adapter.HarnessAdapter
	if withRemote {
		baseCfg := config.Default()
		baseCfg.DataDir = filepath.Join(tmp, "data")
		baseCfg.Model = "test-model"
		natAdp, nerr := native.New(native.Config{
			Store:       ds,
			Provider:    wtStaticLLM{},
			BaseConfig:  baseCfg,
			SessionsDir: filepath.Join(tmp, "sessions"),
		})
		if nerr != nil {
			t.Fatalf("native.New: %v", nerr)
		}
		t.Cleanup(func() { _ = natAdp.Close() })
		adp = natAdp
	} else {
		adp = newFakeAdapter("yoke-native")
	}
	drv := NewLocalPlacementDriver(ds, tmp, adp)

	cfg := Config{
		Store:            ds,
		Driver:           drv,
		SpecIndex:        specIdx,
		RuntimeIsolation: "I2",
		MemoryRootDir:    filepath.Join(tmp, "mem"),
	}

	var bs *workspace.GitBundleStore
	if withRemote {
		driverBin := filepath.Join(tmp, "yoke-fake-sandbox-driver")
		buildCmd := exec.Command("go", "build", "-o", driverBin, "../../cmd/yoke-fake-sandbox-driver")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build fake driver: %v\n%s", err, string(out))
		}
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

		bs = workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			ShadowRootDir:   filepath.Join(tmp, "shadow"),
			PrivateStoreDir: filepath.Join(tmp, "priv"),
			FenceValidator:  workspace.NewStoreFenceValidator(ds),
		})
		bs.SetPersistSnapshots(true)
		t.Cleanup(func() { _ = bs.Close(context.Background()) })

		cfg.BundleStore = bs
		cfg.DefaultRemoteDriver = "cloud"
		cfg.DefaultRemoteSpec = "worker"
		cfg.RemoteDrivers = []RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3", AllowUnenforcedDeniedPaths: true}}
	}

	orch, err := New(cfg)
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })
	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	return orch, ds, bs, tmp
}

func TestSpawnManagedAgentWorktreeValidationLocalAndRemote(t *testing.T) {
	ParallelTest(t)
	ctx := context.Background()
	orch, _, _, tmp := newTestWTOrch(t, true)
	_, wtDir := makeTestGitWorktree(t, tmp, "spawn", "feat/spawn")
	canonWT, _ := workspace.CanonicalizeWorktreePath(wtDir)

	// 1. Non-git dir rejected.
	plainDir := filepath.Join(tmp, "not-a-wt")
	if err := os.MkdirAll(plainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		SpecRef:      "worker",
		WorktreePath: plainDir,
	}); !errors.Is(err, workspace.ErrNotGitWorktree) {
		t.Fatalf("expected ErrNotGitWorktree for plain dir, got %v", err)
	}

	// 2. Local placement binds to registered worktree workspace + canonical root_path.
	localRes, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		SpecRef:      "worker",
		Name:         "local-wt-agent",
		WorktreePath: wtDir,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(local --worktree): %v", err)
	}
	if localRes.Detail.Environment == nil || localRes.Detail.Environment.RootPath != canonWT {
		t.Fatalf("expected env.RootPath=%q, got %+v", canonWT, localRes.Detail.Environment)
	}
	if localRes.Detail.Mount == nil || !strings.HasPrefix(localRes.Detail.Mount.WorkspaceID, "ws_wt_") {
		t.Fatalf("expected mount workspace ws_wt_*, got %+v", localRes.Detail.Mount)
	}

	// 3. Remote placement uses worktree as repo source, pins commit OID, keeps isolated ws_<agentID>.
	remoteRes, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		SpecRef:      "worker",
		Name:         "remote-wt-agent",
		Harness:      "yoke-native",
		Remote:       true,
		WorktreePath: wtDir,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(remote --worktree): %v", err)
	}
	if remoteRes.Detail.Environment == nil ||
		remoteRes.Detail.Environment.Kind != store.EnvKindRemoteSandbox ||
		remoteRes.Detail.Environment.RootPath != canonWT ||
		remoteRes.Detail.Environment.RepoRef == "" {
		t.Fatalf("unexpected remote env: %+v", remoteRes.Detail.Environment)
	}
	if remoteRes.Detail.Environment.WorkspaceID != "ws_"+remoteRes.Detail.Agent.ID {
		t.Fatalf("expected isolated remote workspace ID ws_%s, got %q", remoteRes.Detail.Agent.ID, remoteRes.Detail.Environment.WorkspaceID)
	}
}

func TestWTPostCreateIdempotencyAndConcurrentSafety(t *testing.T) {
	ParallelTest(t)
	ctx := context.Background()
	orch, ds, _, tmp := newTestWTOrch(t, false)
	_, wtDir := makeTestGitWorktree(t, tmp, "postcreate", "feat/idem")

	// Reject non-worktree path.
	if _, err := orch.WTPostCreate(ctx, WTPostCreateRequest{WorktreePath: t.TempDir()}); !errors.Is(err, workspace.ErrNotGitWorktree) {
		t.Fatalf("expected ErrNotGitWorktree, got %v", err)
	}

	// Workspace-only registration (no --spawn).
	r0, err := orch.WTPostCreate(ctx, WTPostCreateRequest{WorktreePath: wtDir})
	if err != nil {
		t.Fatalf("WTPostCreate(workspace only): %v", err)
	}
	if !r0.CreatedWorkspace || r0.Agent != nil {
		t.Fatalf("unexpected r0: %+v", r0)
	}

	// First --spawn creates agent.
	r1, err := orch.WTPostCreate(ctx, WTPostCreateRequest{WorktreePath: wtDir, SpawnSpec: "worker"})
	if err != nil {
		t.Fatalf("WTPostCreate(#1 --spawn): %v", err)
	}
	if r1.CreatedWorkspace || !r1.CreatedAgent || r1.Agent == nil {
		t.Fatalf("unexpected r1: %+v", r1)
	}

	// Second --spawn is 100% idempotent (returns same agent ID, 0 duplicates).
	r2, err := orch.WTPostCreate(ctx, WTPostCreateRequest{WorktreePath: wtDir, SpawnSpec: "worker"})
	if err != nil {
		t.Fatalf("WTPostCreate(#2 --spawn): %v", err)
	}
	if r2.CreatedAgent || r2.Agent == nil || r2.Agent.Agent.ID != r1.Agent.Agent.ID {
		t.Fatalf("expected reused agent %s, got %+v", r1.Agent.Agent.ID, r2)
	}

	// Concurrent calls also produce 0 duplicate agents.
	var wg sync.WaitGroup
	ids := make([]string, 4)
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, werr := orch.WTPostCreate(ctx, WTPostCreateRequest{WorktreePath: wtDir, SpawnSpec: "worker"})
			errs[idx] = werr
			if res.Agent != nil {
				ids[idx] = res.Agent.Agent.ID
			}
		}(i)
	}
	wg.Wait()
	for i := range ids {
		if errs[i] != nil || ids[i] != r1.Agent.Agent.ID {
			t.Fatalf("concurrent call %d: id=%q err=%v want %q", i, ids[i], errs[i], r1.Agent.Agent.ID)
		}
	}

	bound, err := ds.ListAgentsByWorktreePath(r1.WorktreePath, false)
	if err != nil || len(bound) != 1 {
		t.Fatalf("expected exactly 1 non-retired agent bound, got %d (err=%v)", len(bound), err)
	}
}

func TestWTPreRemoveRefusalsAndForceRetire(t *testing.T) {
	ctx := context.Background()
	orch, ds, _, tmp := newTestWTOrch(t, false)
	_, wtDir := makeTestGitWorktree(t, tmp, "preremove", "feat/pre")

	post, err := orch.WTPostCreate(ctx, WTPostCreateRequest{WorktreePath: wtDir, SpawnSpec: "worker"})
	if err != nil {
		t.Fatalf("WTPostCreate: %v", err)
	}
	aid := post.Agent.Agent.ID
	fence, ok := orch.Leader().Fence()
	if !ok {
		t.Fatal("missing leader fence")
	}

	// 1. Active turn (inFlight) -> refused.
	orch.mu.Lock()
	orch.inFlight[aid] = struct{}{}
	orch.mu.Unlock()
	res, err := orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || res.Allowed || len(res.Blocking) != 1 || !strings.Contains(strings.Join(res.Blocking[0].Reasons, ","), "active turn") {
		t.Fatalf("expected refusal for active turn, got res=%+v err=%v", res, err)
	}
	orch.clearInFlight(aid)

	// 2. Active exec -> refused.
	orch.mu.Lock()
	orch.activeExecs[aid] = 1
	orch.mu.Unlock()
	res, err = orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || res.Allowed || len(res.Blocking) != 1 || !strings.Contains(strings.Join(res.Blocking[0].Reasons, ","), "active exec") {
		t.Fatalf("expected refusal for active exec, got res=%+v err=%v", res, err)
	}
	orch.mu.Lock()
	delete(orch.activeExecs, aid)
	orch.mu.Unlock()

	// 3. Active shell -> refused.
	orch.mu.Lock()
	orch.activeShells[aid] = map[string]*AgentShell{"sh_1": {ID: "sh_1", AgentID: aid}}
	orch.mu.Unlock()
	res, err = orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || res.Allowed || len(res.Blocking) != 1 || !strings.Contains(strings.Join(res.Blocking[0].Reasons, ","), "active shell") {
		t.Fatalf("expected refusal for active shell, got res=%+v err=%v", res, err)
	}
	orch.mu.Lock()
	delete(orch.activeShells, aid)
	orch.mu.Unlock()

	// 4. Held agent -> refused.
	if _, err := ds.AcquireAgentHold(fence, store.AgentHold{
		AgentID: aid, HoldID: "hld_test_1", WrapperPID: os.Getpid(), TTLSeconds: 60,
	}, time.Now().UTC()); err != nil {
		t.Fatalf("AcquireAgentHold: %v", err)
	}
	res, err = orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || res.Allowed || len(res.Blocking) != 1 || !strings.Contains(strings.Join(res.Blocking[0].Reasons, ","), "held") {
		t.Fatalf("expected refusal for held agent, got res=%+v err=%v", res, err)
	}
	if _, _, err := ds.ReleaseAgentHold(fence, aid, "hld_test_1", time.Now().UTC()); err != nil {
		t.Fatalf("ReleaseAgentHold: %v", err)
	}

	// 5. Persisted AgentStateActive -> refused, then force-retire succeeds!
	if err := ds.TransitionAgentState(fence, aid, store.AgentStateActive, "", nil, time.Now().UTC()); err != nil {
		t.Fatalf("TransitionAgentState(active): %v", err)
	}
	res, err = orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || res.Allowed {
		t.Fatalf("expected refusal for active state, got res=%+v err=%v", res, err)
	}
	if msg := FormatWTPreRemoveBlockingMessage(res); !strings.Contains(msg, aid) || !strings.Contains(msg, "--force-retire") {
		t.Fatalf("unexpected blocking message:\n%s", msg)
	}

	forced, err := orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir, ForceRetire: true}, nil)
	if err != nil || !forced.Allowed || len(forced.Retired) != 1 || forced.Retired[0].AgentID != aid {
		t.Fatalf("expected force-retire success, got res=%+v err=%v", forced, err)
	}
	after, err := ds.GetAgent(aid)
	if err != nil || after.State != store.AgentStateRetired {
		t.Fatalf("expected agent retired after force-retire, got %+v err=%v", after, err)
	}

	// Subsequent pre-remove succeeds with 0 retired/blocking.
	res, err = orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || !res.Allowed || len(res.Blocking) != 0 {
		t.Fatalf("expected allowed after retire, got res=%+v err=%v", res, err)
	}
}

func TestWTPreRemoveRemoteUnpromotedChangesSnapshotPendingAndWorkLost(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	orch, ds, bs, tmp := newTestWTOrch(t, true)
	_, wtDir := makeTestGitWorktree(t, tmp, "remote-pre", "feat/remote-pre")
	fence, ok := orch.Leader().Fence()
	if !ok {
		t.Fatal("missing leader fence")
	}

	post, err := orch.WTPostCreate(ctx, WTPostCreateRequest{
		WorktreePath: wtDir,
		SpawnSpec:    "worker",
		Harness:      "yoke-native",
		Remote:       true,
		Prompt:       "initial turn",
	})
	if err != nil {
		t.Fatalf("WTPostCreate(remote): %v", err)
	}
	aid := post.Agent.Agent.ID
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	ready := false
	var lastDet store.AgentDetail
	var lastDetErr error
	for time.Now().Before(deadline) {
		det, derr := ds.GetAgentDetail(aid)
		lastDet, lastDetErr = det, derr
		if derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != "" && !det.Environment.SnapshotPending && !orch.HasPendingRemoteSnapshot(aid) {
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("timed out waiting for initial verified remote snapshot on %s: agent_state=%s blocked=%v(%q) env=%+v hasPending=%v hasKeepAlive=%v snapCoord=%+v err=%v",
			aid, lastDet.Agent.State, lastDet.Agent.Blocked, lastDet.Agent.BlockedKind, lastDet.Environment,
			orch.HasPendingRemoteSnapshot(aid), orch.HasActiveKeepAlive(aid, time.Now().UTC()), orch.RemoteSnapshotState(aid), lastDetErr)
	}
	env, err := ds.GetAgentEnvironment(aid)
	if err != nil || env.LastSnapshotID == "" {
		t.Fatalf("expected verified remote snapshot after initial turn, got env=%+v err=%v", env, err)
	}

	// 2. Mutate remote sandbox via ExecAgent (writes unpromoted.txt & triggers verified snapshot) -> unpromoted remote changes MUST refuse!
	execRes, err := orch.ExecAgent(ctx, ExecAgentRequest{
		AgentID: aid,
		Argv:    []string{"sh", "-c", "printf 'remote edit\\n' > unpromoted.txt"},
	})
	if err != nil || execRes.ExitCode != 0 {
		t.Fatalf("ExecAgent mutate: res=%+v err=%v", execRes, err)
	}
	prevSnapshotID := env.LastSnapshotID
	deadline = time.Now().Add(30 * time.Second)
	ready = false
	var lastEnv store.Environment
	var lastEnvErr error
	for time.Now().Before(deadline) {
		e, gerr := ds.GetAgentEnvironment(aid)
		lastEnv, lastEnvErr = e, gerr
		if gerr == nil && e.LastSnapshotID != "" && e.LastSnapshotID != prevSnapshotID && !e.SnapshotPending && !orch.HasPendingRemoteSnapshot(aid) {
			env = e
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		agt, _ := ds.GetAgent(aid)
		t.Fatalf("timed out waiting for post-exec verified remote snapshot on %s (prev_snapshot=%q): agent_state=%s blocked=%v(%q) env=%+v hasPending=%v hasKeepAlive=%v snapCoord=%+v err=%v",
			aid, prevSnapshotID, agt.State, agt.Blocked, agt.BlockedKind, lastEnv,
			orch.HasPendingRemoteSnapshot(aid), orch.HasActiveKeepAlive(aid, time.Now().UTC()), orch.RemoteSnapshotState(aid), lastEnvErr)
	}

	res, err := orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || res.Allowed || len(res.Blocking) != 1 || !strings.Contains(strings.Join(res.Blocking[0].Reasons, ","), "unpromoted remote changes") {
		t.Fatalf("expected refusal for unpromoted remote changes, got res=%+v err=%v", res, err)
	}

	// 3. Inject snapshot failure + mark snapshot_pending=true & degraded ->
	// pre-remove MUST refuse with snapshot_pending,
	// normal retire without --discard-unsnapshotted MUST refuse (destroy invariant!),
	// AND --force-retire MUST retire through --discard-unsnapshotted and record work_lost=true!
	orch.cfg.RemoteSnapshotHook = func(context.Context, string, string) error {
		return errors.New("injected snapshot io error")
	}
	orch.drainAndStopSnapshotCoord(ctx, aid)
	if err := ds.UpdateEnvironmentBindingFenced(fence, env.ID, env.SandboxID, env.RemoteRef, "degraded", "snapshot io error", time.Now().UTC()); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}
	if err := ds.SetEnvironmentSnapshotPendingFenced(fence, env.ID, true, time.Now().UTC()); err != nil {
		t.Fatalf("SetEnvironmentSnapshotPendingFenced: %v", err)
	}
	_ = bs

	res, err = orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || res.Allowed || len(res.Blocking) != 1 {
		t.Fatalf("expected refusal for snapshot_pending/degraded, got res=%+v err=%v", res, err)
	}
	joined := strings.Join(res.Blocking[0].Reasons, ",")
	if !strings.Contains(joined, "snapshot_pending") || !strings.Contains(joined, "degraded") {
		t.Fatalf("expected snapshot_pending + degraded reasons, got %q", joined)
	}

	// Verify #52 destroy invariant: normal RetireAgent without DiscardUnsnapshotted refuses!
	if _, rerr := orch.RetireAgent(ctx, aid, store.RetireRejectIfActive); !errors.Is(rerr, ErrUnsnapshottedWork) {
		t.Fatalf("expected ErrUnsnapshottedWork on normal retire with snapshot_pending, got %v", rerr)
	}

	// Now --force-retire goes through normal retire path with DiscardUnsnapshotted=true and records work_lost!
	forced, err := orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir, ForceRetire: true}, nil)
	if err != nil || !forced.Allowed || len(forced.Retired) != 1 {
		t.Fatalf("expected force-retire success, got res=%+v err=%v", forced, err)
	}
	if !forced.Retired[0].WorkLost {
		t.Fatalf("expected WorkLost=true recorded on force-retire of unsnapshotted remote agent, got %+v", forced.Retired[0])
	}
	afterDet, err := ds.GetAgentDetail(aid)
	if err != nil || afterDet.Agent.State != store.AgentStateRetired || !afterDet.WorkLost {
		t.Fatalf("expected retired agent with WorkLost=true, got %+v err=%v", afterDet, err)
	}
	notices, err := ds.ListWorkLostNotices(aid, 10)
	if err != nil || len(notices) == 0 {
		t.Fatalf("expected persisted work_lost notice, got notices=%+v err=%v", notices, err)
	}
}

var _ adapter.HarnessAdapter

func TestWTPreRemoveLocalIdleAgentIsRetired(t *testing.T) {
	ctx := context.Background()
	orch, ds, _, tmp := newTestWTOrch(t, false)
	_, wtDir := makeTestGitWorktree(t, tmp, "local-idle", "feat/local-idle")
	post, err := orch.WTPostCreate(ctx, WTPostCreateRequest{WorktreePath: wtDir, SpawnSpec: "worker"})
	if err != nil {
		t.Fatalf("WTPostCreate: %v", err)
	}
	aid := post.Agent.Agent.ID
	res, err := orch.WTPreRemove(ctx, WTPreRemoveRequest{WorktreePath: wtDir}, nil)
	if err != nil || !res.Allowed || len(res.Retired) != 1 || res.Retired[0].AgentID != aid {
		t.Fatalf("idle local agent should be allowed and retired: res=%+v err=%v", res, err)
	}
	if a, gerr := ds.GetAgent(aid); gerr != nil || a.State != store.AgentStateRetired {
		t.Fatalf("expected retired agent, got %+v err=%v", a, gerr)
	}
}
