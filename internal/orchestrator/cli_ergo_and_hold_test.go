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
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func initGitRepoFormat(t *testing.T, objFmt string) (string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "repo-"+objFmt)
	args := []string{"init", "-q", "-b", "main"}
	if objFmt == workspace.ObjectFormatSHA256 {
		args = append(args, "--object-format=sha256")
	}
	args = append(args, dir)
	if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
		t.Fatalf("git init (%s): %v (%s)", objFmt, err, string(out))
	}
	for _, kv := range [][2]string{{"user.name", "Test"}, {"user.email", "test@example.com"}} {
		if out, err := exec.Command("git", "-C", dir, "config", kv[0], kv[1]).CombinedOutput(); err != nil {
			t.Fatalf("git config: %v (%s)", err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, cmdArgs := range [][]string{{"add", "."}, {"commit", "-q", "-m", "initial"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, cmdArgs...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", cmdArgs, err, string(out))
		}
	}
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("rev-parse HEAD: %v", err)
	}
	return dir, strings.TrimSpace(string(out))
}

func writeErgoTestSpecsRepo(t *testing.T, specs map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "specs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "init", "-q", "-b", "main", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init specs: %v (%s)", err, string(out))
	}
	for _, kv := range [][2]string{{"user.name", "Test"}, {"user.email", "test@example.com"}} {
		if out, err := exec.Command("git", "-C", dir, "config", kv[0], kv[1]).CombinedOutput(); err != nil {
			t.Fatalf("git config specs: %v (%s)", err, string(out))
		}
	}
	for name, body := range specs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.TrimSpace(body)+"\n"), 0o600); err != nil {
			t.Fatalf("write spec %s: %v", name, err)
		}
	}
	for _, cmdArgs := range [][]string{{"add", "."}, {"commit", "-q", "-m", "specs"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, cmdArgs...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v specs: %v (%s)", cmdArgs, err, string(out))
		}
	}
	return dir
}

func waitForOrchLeader(t *testing.T, o *orchestrator.Orchestrator) {
	t.Helper()
	waitForCondition(t, 10*time.Second, "orchestrator leader ready", func() bool {
		return o.IsLeader() && o.Leader().IsReady()
	})
}

func TestRemoteSpawnDefaults_CommitOIDPinning_Isolation_DirtyNotice_AndGates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fakeBin := buildFakeDriverBin(t)
	specsDir := writeErgoTestSpecsRepo(t, map[string]string{
		"default-remote.toml": `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "default-remote"
[execution]
harnesses = ["yoke-native"]
min_isolation = "I1"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`,
		"high-iso.toml": `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "high-iso"
[execution]
harnesses = ["yoke-native"]
min_isolation = "I4"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`,
		"denied-remote.toml": `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "denied-remote"
[execution]
harnesses = ["yoke-native"]
min_isolation = "I3"
[execution.workspace_policy]
rw_paths = ["**"]
denied_paths = ["secrets/**"]
[payload]
permission_mode = "bypassPermissions"
`,
		"cc-only.toml": `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "cc-only"
[execution]
harnesses = ["claude-code"]
min_isolation = "I1"
[payload]
permission_mode = "bypassPermissions"
`,
	})

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	idx, err := spec.NewIndexWithBlobStore(specsDir, ds)
	if err != nil {
		t.Fatalf("NewIndex: %v", err)
	}

	drvI3, err := remote.NewProvider(remote.Config{
		Name: "drv-i3", DriverBin: fakeBin, DriverArgs: []string{"--isolation", "I3,I4", "--path-policy", "none", "--no-suspend"},
		MinIsolation: "I3", DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(drvI3): %v", err)
	}
	defer drvI3.Close()

	drvI4, err := remote.NewProvider(remote.Config{
		Name: "drv-i4", DriverBin: fakeBin, DriverArgs: []string{"--isolation", "I3,I4", "--path-policy", "enforced", "--no-suspend"},
		MinIsolation: "I4", DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(drvI4): %v", err)
	}
	defer drvI4.Close()

	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:           filepath.Join(t.TempDir(), "wt"),
		PrivateStoreDir:         filepath.Join(t.TempDir(), "obj"),
		AllowUnfencedForTesting: true,
	})
	defer bundleStore.Close(ctx)

	adp := &remoteTestAdapter{harness: "yoke-native", remoteCap: true}
	ccAdp := &remoteTestAdapter{harness: "claude-code", remoteCap: false}
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              orchestrator.NewLocalPlacementDriver(ds, t.TempDir(), adp, ccAdp),
		BundleStore:         bundleStore,
		SpecIndex:           idx,
		DefaultRemoteDriver: "drv-i3",
		DefaultRemoteSpec:   "default-remote",
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "drv-i3", Provider: drvI3, MinIsolation: "I3"},
			{Name: "drv-i4", Provider: drvI4, MinIsolation: "I4"},
		},
		TickInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	// 1. SHA-1 repo: --remote defaults (default_driver + default_spec), pins HEAD -> 40-hex OID, dirty checkout notice.
	sha1Repo, sha1OID := initGitRepoFormat(t, workspace.ObjectFormatSHA1)
	if len(sha1OID) != 40 {
		t.Fatalf("expected 40-hex sha1 OID, got %q", sha1OID)
	}
	if err := os.WriteFile(filepath.Join(sha1Repo, "untracked.txt"), []byte("dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res1, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt_remote_sha1",
		Remote:  true,
		WorkDir: sha1Repo,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(remote sha1): %v", err)
	}
	if res1.Detail.Environment == nil || res1.Detail.Environment.DriverName != "drv-i3" {
		t.Fatalf("expected default driver drv-i3, got %+v", res1.Detail.Environment)
	}
	if res1.Detail.Environment.RepoRef != sha1OID {
		t.Fatalf("expected pinned sha1 OID %q, got %q", sha1OID, res1.Detail.Environment.RepoRef)
	}
	if res1.Detail.Mount == nil || res1.Detail.Mount.IsolationLevel != "I3" {
		t.Fatalf("expected isolation max(I1, I3)=I3, got %+v", res1.Detail.Mount)
	}
	if !strings.Contains(res1.DirtyCheckoutNotice, sha1OID[:12]) || !strings.Contains(res1.DirtyCheckoutNotice, "uncommitted changes") {
		t.Fatalf("expected dirty checkout notice referencing short SHA %s, got %q", sha1OID[:12], res1.DirtyCheckoutNotice)
	}

	// 1b. Remote agent MUST be refused by AcquireAgentHold (`yoke agents open`) with pointer to `yoke attach <id>`.
	if _, err := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{AgentID: "agt_remote_sha1"}); !errors.Is(err, orchestrator.ErrHoldUnsupported) || !strings.Contains(err.Error(), "yoke attach agt_remote_sha1") {
		t.Fatalf("expected ErrHoldUnsupported pointing to yoke attach for remote agent, got %v", err)
	}

	// 2. SHA-256 repo: explicit branch ref pins to 64-hex OID, clean repo has no dirty notice, max(spec=I4, driver=I3) -> I4.
	sha256Repo, sha256OID := initGitRepoFormat(t, workspace.ObjectFormatSHA256)
	if len(sha256OID) != 64 {
		t.Fatalf("expected 64-hex sha256 OID, got %q", sha256OID)
	}
	res2, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt_remote_sha256",
		Remote:  true,
		SpecRef: "high-iso",
		WorkDir: sha256Repo,
		RepoRef: "main",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(remote sha256): %v", err)
	}
	if res2.Detail.Environment == nil || res2.Detail.Environment.RepoRef != sha256OID {
		t.Fatalf("expected pinned sha256 OID %q, got %+v", sha256OID, res2.Detail.Environment)
	}
	if res2.Detail.Mount == nil || res2.Detail.Mount.IsolationLevel != "I4" {
		t.Fatalf("expected isolation max(I4, I3)=I4, got %+v", res2.Detail.Mount)
	}
	if res2.DirtyCheckoutNotice != "" {
		t.Fatalf("expected empty dirty notice on clean checkout, got %q", res2.DirtyCheckoutNotice)
	}

	// 3. Driver min_isolation=I4 + spec min_isolation=I1 -> max(I1, I4) = I4.
	res3, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:         "agt_remote_drv_i4",
		Remote:     true,
		DriverName: "drv-i4",
		WorkDir:    sha256Repo,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(drv-i4): %v", err)
	}
	if res3.Detail.Mount == nil || res3.Detail.Mount.IsolationLevel != "I4" {
		t.Fatalf("expected isolation max(I1, I4)=I4, got %+v", res3.Detail.Mount)
	}

	// 4. denied_paths gate remains unchanged (fail closed on path_policy=none driver).
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Remote:  true,
		SpecRef: "denied-remote",
		WorkDir: sha256Repo,
	}); !errors.Is(err, orchestrator.ErrUnenforcedDeniedPaths) {
		t.Fatalf("expected ErrUnenforcedDeniedPaths, got %v", err)
	}

	// 5. RemoteExecutor harness gate remains unchanged (claude-code rejected on remote).
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Remote:  true,
		SpecRef: "cc-only",
		WorkDir: sha256Repo,
	}); !errors.Is(err, spec.ErrUnsupportedRemoteHarness) {
		t.Fatalf("expected ErrUnsupportedRemoteHarness, got %v", err)
	}

	// 6. ErrDirtySpecRemote semantics remain completely intact when spec file itself is dirty!
	if err := os.WriteFile(filepath.Join(specsDir, "default-remote.toml"), []byte(`
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "default-remote"
description = "uncommitted dirty edit"
[execution]
harnesses = ["yoke-native"]
min_isolation = "I1"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Remote:  true,
		WorkDir: sha256Repo,
	}); !errors.Is(err, spec.ErrDirtySpecRemote) {
		t.Fatalf("expected ErrDirtySpecRemote on dirty spec file, got %v", err)
	}
}

func TestRemoteInterrupt_CommitsInterruptedAndSnapshotsTurnBoundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fakeBin := buildFakeDriverBin(t)
	hostRepo, _ := initGitRepoFormat(t, workspace.ObjectFormatSHA256)
	specsDir := writeErgoTestSpecsRepo(t, map[string]string{
		"remote-worker.toml": `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-worker"
[execution]
harnesses = ["yoke-native"]
min_isolation = "I3"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`,
	})

	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	idx, err := spec.NewIndexWithBlobStore(specsDir, ds)
	if err != nil {
		t.Fatalf("NewIndex: %v", err)
	}
	drv, err := remote.NewProvider(remote.Config{
		Name: "drv", DriverBin: fakeBin, DriverArgs: []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation: "I3", DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	defer drv.Close()

	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:           filepath.Join(t.TempDir(), "wt"),
		PrivateStoreDir:         filepath.Join(t.TempDir(), "obj"),
		AllowUnfencedForTesting: true,
	})
	defer bundleStore.Close(ctx)

	turnStarted := make(chan struct{})
	interruptCh := make(chan struct{})
	var snapCount atomic.Int32

	adp := &remoteTestAdapter{
		harness:   "yoke-native",
		remoteCap: true,
		onRun: func(runCtx context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
			// Write a file inside the remote sandbox before getting interrupted!
			if err := adpExecWrite(runCtx, req.AgentID, "partial.txt", "before interrupt\n"); err != nil {
				return adapter.TaskOutcome{Status: adapter.TaskFailed, Error: err.Error()}, err
			}
			close(turnStarted)
			select {
			case <-interruptCh:
				return adapter.TaskOutcome{Status: adapter.TaskCanceled, Report: "interrupted cleanly"}, nil
			case <-runCtx.Done():
				return adapter.TaskOutcome{Status: adapter.TaskCanceled}, runCtx.Err()
			}
		},
		onInterrupt: func(_ context.Context, _ string, _ int) error {
			select {
			case <-interruptCh:
			default:
				close(interruptCh)
			}
			return nil
		},
	}

	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              orchestrator.NewLocalPlacementDriver(ds, t.TempDir(), adp),
		BundleStore:         bundleStore,
		SpecIndex:           idx,
		DefaultRemoteDriver: "drv",
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "drv", Provider: drv, MinIsolation: "I3"}},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			snapCount.Add(1)
			return nil
		},
		TickInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	spawnRes, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt_remote_int",
		Remote:  true,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "start long turn",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	select {
	case <-turnStarted:
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for turn to start")
	}

	if err := orch.Interrupt(ctx, "agt_remote_int", 0); err != nil {
		t.Fatalf("orch.Interrupt: %v", err)
	}

	waitForCondition(t, 15*time.Second, "interrupted remote turn commits and snapshots", func() bool {
		tsk, terr := ds.GetTask(spawnRes.FoundingTaskID)
		return terr == nil && tsk.Status == store.TaskStatusFailed && tsk.Outcome == "interrupted"
	})

	if snapCount.Load() < 1 {
		t.Fatalf("expected turn-boundary snapshot after Interrupt, got count=%d", snapCount.Load())
	}
	det, err := ds.GetAgentDetail("agt_remote_int")
	if err != nil || det.Environment == nil || det.Environment.LastSnapshotID == "" {
		t.Fatalf("expected persisted LastSnapshotID after interrupted remote turn, got %+v err=%v", det.Environment, err)
	}
	diffRep, err := orch.DiffAgentWorkspaceWithOptions(ctx, "agt_remote_int", orchestrator.DiffWorkspaceOptions{IncludePatch: true})
	if err != nil {
		t.Fatalf("DiffAgentWorkspaceWithOptions: %v", err)
	}
	if !strings.Contains(diffRep.Patch, "+before interrupt") {
		t.Fatalf("expected turn-boundary snapshot after Interrupt to contain partial.txt, got patch:\n%s", diffRep.Patch)
	}
}

// Helper map to let remoteTestAdapter's onRun access its bound executor.
var (
	testExecMu sync.Mutex
	testExecs  = map[string]func(ctx context.Context, path, content string) error{}
)

func adpExecWrite(ctx context.Context, agentID, path, content string) error {
	testExecMu.Lock()
	fn := testExecs[agentID]
	testExecMu.Unlock()
	if fn == nil {
		return errors.New("no executor bound for " + agentID)
	}
	return fn(ctx, path, content)
}

type remoteTestAdapter struct {
	harness     string
	remoteCap   bool
	mu          sync.Mutex
	sleepCount  int
	runCount    int
	onRun       func(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error)
	onInterrupt func(ctx context.Context, agentID string, expectedTurn int) error
}

func (a *remoteTestAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID: a.harness,
		Capabilities: adapter.Capabilities{
			RemoteExecutor: a.remoteCap,
			Steer:          true,
		},
	}
}

func (a *remoteTestAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	if req.Executor != nil {
		ex := req.Executor
		testExecMu.Lock()
		testExecs[req.AgentID] = func(ctx context.Context, path, content string) error {
			_, err := ex.Write(ctx, executor.WriteReq{Path: path, Data: []byte(content)})
			return err
		}
		testExecMu.Unlock()
	}
	nsid := req.NativeSessionID
	if nsid == "" {
		nsid = "nat_" + req.AgentID
	}
	return adapter.StartOrWakeResp{NativeSessionID: nsid, SessionKey: "sk:" + req.AgentID, LeaseToken: 1}, nil
}

func (a *remoteTestAdapter) RunTask(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	a.mu.Lock()
	a.runCount++
	fn := a.onRun
	a.mu.Unlock()
	if fn != nil {
		return fn(ctx, req, sink)
	}
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "done"}, nil
}

func (a *remoteTestAdapter) Deliver(context.Context, adapter.DeliverReq) error { return nil }
func (a *remoteTestAdapter) Interrupt(ctx context.Context, agentID string, expectedTurn int) error {
	if a.onInterrupt != nil {
		return a.onInterrupt(ctx, agentID, expectedTurn)
	}
	return nil
}
func (a *remoteTestAdapter) CancelTask(context.Context, string, string) error { return nil }
func (a *remoteTestAdapter) Sleep(_ context.Context, _ string) error {
	a.mu.Lock()
	a.sleepCount++
	a.mu.Unlock()
	return nil
}
func (a *remoteTestAdapter) Terminate(context.Context, string) error { return nil }
func (a *remoteTestAdapter) RespondPermission(context.Context, adapter.PermissionDecision) error {
	return nil
}
func (a *remoteTestAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error { return nil }
func (a *remoteTestAdapter) Fork(context.Context, adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, nil
}
func (a *remoteTestAdapter) Close() error { return nil }

func TestAgentHold_LifecycleRecoveryAndRestartPersistence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dbPath := filepath.Join(t.TempDir(), "daemon.db")
	ds, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	var (
		clockMu sync.Mutex
		now     = time.Now().UTC().Truncate(time.Second)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var pidMu sync.Mutex
	aliveProcs := map[int]uint64{}
	procAlive := func(pid int, expectedStart uint64) bool {
		pidMu.Lock()
		defer pidMu.Unlock()
		st, ok := aliveProcs[pid]
		if !ok {
			return false
		}
		return expectedStart == 0 || st == expectedStart
	}
	setProcAlive := func(pid int, startTime uint64) {
		pidMu.Lock()
		aliveProcs[pid] = startTime
		pidMu.Unlock()
	}
	setProcDead := func(pid int) {
		pidMu.Lock()
		delete(aliveProcs, pid)
		pidMu.Unlock()
	}
	var sessProcAlive atomic.Bool
	daemonNS := "pid:[4026531836]"

	workDir := t.TempDir()
	turnStarted := make(chan struct{})
	releaseTurn := make(chan struct{})
	var blockNextTurn atomic.Bool

	ccAdp := &remoteTestAdapter{
		harness: "claude-code",
		onRun: func(_ context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
			if blockNextTurn.Load() {
				close(turnStarted)
				<-releaseTurn
			}
			return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok:" + req.InboxBatch[0].Body}, nil
		},
	}
	natAdp := &remoteTestAdapter{harness: "yoke-native", remoteCap: true}

	newOrch := func(s *store.DaemonStore) *orchestrator.Orchestrator {
		o, err := orchestrator.New(orchestrator.Config{
			Store:               s,
			Driver:              orchestrator.NewLocalPlacementDriver(s, workDir, ccAdp, natAdp),
			ProcAlive:           procAlive,
			SessionProcAlive:    func(_ string) bool { return sessProcAlive.Load() },
			PIDNamespace:        func() string { return daemonNS },
			HoldChildGrace:      5 * time.Second,
			LeaseTTL:            5 * time.Minute,
			Leader:              orchestrator.LeaderConfig{LeaseTTL: 5 * time.Minute},
			Now:                 nowFn,
			TickInterval:        20 * time.Millisecond,
			WorkerIdleWarmGrace: 10 * time.Second,
		})
		if err != nil {
			t.Fatalf("orchestrator.New: %v", err)
		}
		o.Start(ctx)
		waitForOrchLeader(t, o)
		return o
	}

	orch := newOrch(ds)
	defer orch.Stop()

	// Seed local claude-code agent, local yoke-native agent, and remote agent.
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_cc_local", Name: "cc-local", Kind: "worker", Harness: "claude-code", State: store.AgentStateSleeping,
	}, "", workDir, nowFn()); err != nil {
		t.Fatal(err)
	}
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_nat_local", Name: "nat-local", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping,
	}, "", workDir, nowFn()); err != nil {
		t.Fatal(err)
	}

	// 1. Refuse yoke-native with pointer to `yoke attach <id>`.
	if _, err := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{AgentID: "agt_nat_local"}); !errors.Is(err, orchestrator.ErrHoldUnsupported) || !strings.Contains(err.Error(), "yoke attach agt_nat_local") {
		t.Fatalf("expected ErrHoldUnsupported pointing to yoke attach, got %v", err)
	}

	// 1b. B3: Cross-PID-namespace wrapper MUST be refused!
	if _, err := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{
		AgentID:    "agt_cc_local",
		WrapperPID: 4001,
		PIDNSInode: "pid:[9999999999]",
	}); !errors.Is(err, orchestrator.ErrHoldUnsupported) || !strings.Contains(err.Error(), "PID namespace") {
		t.Fatalf("expected ErrHoldUnsupported on mismatched PID namespace, got %v", err)
	}

	// 2. Run a turn on agt_cc_local; verify busy refusal while turn is active!
	blockNextTurn.Store(true)
	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_cc_local", Body: "turn1"}); err != nil {
		t.Fatalf("DeliverInbox(turn1): %v", err)
	}
	select {
	case <-turnStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for turn1 to start")
	}
	if _, err := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{AgentID: "agt_cc_local"}); !errors.Is(err, store.ErrAgentBusy) {
		t.Fatalf("expected ErrAgentBusy while turn active, got %v", err)
	}
	blockNextTurn.Store(false)
	close(releaseTurn)
	waitForCondition(t, 10*time.Second, "turn1 settles to idle_warm", func() bool {
		a, gerr := ds.GetAgent("agt_cc_local")
		return gerr == nil && a.State == store.AgentStateIdleWarm
	})

	// 3. Acquire hold: stops headless worker, returns native_session_id + workdir, sets state=held.
	ccAdp.mu.Lock()
	sleepsBefore := ccAdp.sleepCount
	runsBefore := ccAdp.runCount
	ccAdp.mu.Unlock()

	setProcAlive(4001, 10001)
	holdResp, err := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{
		AgentID:          "agt_cc_local",
		WrapperPID:       4001,
		WrapperStartTime: 10001,
		PIDNSInode:       daemonNS,
		TTLSeconds:       30,
	})
	if err != nil {
		t.Fatalf("AcquireAgentHold: %v", err)
	}
	if holdResp.WorkDir != workDir || holdResp.NativeSessionID == "" {
		t.Fatalf("unexpected holdResp: %+v", holdResp)
	}
	ccAdp.mu.Lock()
	sleepsAfter := ccAdp.sleepCount
	ccAdp.mu.Unlock()
	if sleepsAfter <= sleepsBefore {
		t.Fatalf("expected AcquireAgentHold to stop headless worker via adp.Sleep")
	}
	if _, err := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{AgentID: "agt_cc_local"}); !errors.Is(err, store.ErrAgentAlreadyHeld) {
		t.Fatalf("expected ErrAgentAlreadyHeld, got %v", err)
	}

	// 4. While held: send inbox message, register child PID + starttime, verify B1/S3 guards, advance past idle grace -> MUST stay held & queued!
	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_cc_local", Body: "queued-while-held"}); err != nil {
		t.Fatalf("DeliverInbox(while held): %v", err)
	}
	setProcAlive(4002, 20002)
	if _, err := orch.HeartbeatAgentHold(ctx, "agt_cc_local", holdResp.HoldID, 4002, 20002); err != nil {
		t.Fatalf("HeartbeatAgentHold: %v", err)
	}
	// B1: Release without hold_id -> refused; force-release while child alive -> refused!
	if _, err := orch.ReleaseAgentHold(ctx, "agt_cc_local", "", false); !errors.Is(err, store.ErrHoldTokenRequired) {
		t.Fatalf("ReleaseAgentHold without hold_id err=%v, want ErrHoldTokenRequired", err)
	}
	if _, err := orch.ReleaseAgentHold(ctx, "agt_cc_local", "", true); !errors.Is(err, store.ErrAgentHeld) {
		t.Fatalf("force ReleaseAgentHold while child alive err=%v, want ErrAgentHeld", err)
	}
	// S3: Interrupt, Terminate, and Retire MUST be refused while held!
	if err := orch.Interrupt(ctx, "agt_cc_local", 0); !errors.Is(err, store.ErrAgentHeld) {
		t.Fatalf("Interrupt while held err=%v, want ErrAgentHeld", err)
	}
	if err := orch.Terminate(ctx, "agt_cc_local"); !errors.Is(err, store.ErrAgentHeld) {
		t.Fatalf("Terminate while held err=%v, want ErrAgentHeld", err)
	}
	if _, err := orch.RetireAgentWithCommit(ctx, "agt_cc_local", store.RetireRejectIfActive, nil); !errors.Is(err, store.ErrAgentHeld) {
		t.Fatalf("Retire while held err=%v, want ErrAgentHeld", err)
	}

	advance(15 * time.Second)
	_ = orch.ReconcileOnce(ctx)
	time.Sleep(100 * time.Millisecond)

	agtNow, _ := ds.GetAgent("agt_cc_local")
	if agtNow.State != store.AgentStateHeld {
		t.Fatalf("expected agent to remain held, got state=%s", agtNow.State)
	}
	ccAdp.mu.Lock()
	runsWhileHeld := ccAdp.runCount
	ccAdp.mu.Unlock()
	if runsWhileHeld != runsBefore {
		t.Fatalf("worker MUST NOT run while held (before=%d after=%d)", runsBefore, runsWhileHeld)
	}

	// 5. Heartbeat TTL expires while wrapper dead (4001) BUT child claude PID alive with matching starttime (4002/20002) -> KEEP HOLD!
	setProcDead(4001)
	advance(45 * time.Second)
	_ = orch.ReconcileOnce(ctx)
	time.Sleep(100 * time.Millisecond)
	agtNow, _ = ds.GetAgent("agt_cc_local")
	if agtNow.State != store.AgentStateHeld {
		t.Fatalf("hold MUST be kept when child PID is still alive past TTL, got state=%s", agtNow.State)
	}

	// 6. Simulate daemon restart while hold is persisted and child is still alive -> hold survives restart!
	orch.Stop()
	orch2 := newOrch(ds)
	defer orch2.Stop()
	agtAfterRestart, _ := ds.GetAgent("agt_cc_local")
	if agtAfterRestart.State != store.AgentStateHeld {
		t.Fatalf("hold MUST survive daemon restart while child alive, got state=%s", agtAfterRestart.State)
	}

	// 7. B3 PID reuse: PID 4002 is reused by a DIFFERENT process (starttime 99999 != 20002) -> treated as DEAD, hold released and queued inbox wakes!
	setProcAlive(4002, 99999)
	_ = orch2.ReconcileOnce(ctx)

	waitForCondition(t, 10*time.Second, "reused child PID releases hold and runs queued inbox", func() bool {
		tasks, terr := ds.ListTasks(store.TaskFilter{AgentID: "agt_cc_local", Limit: 10})
		if terr != nil {
			return false
		}
		for _, tk := range tasks {
			if tk.Status == store.TaskStatusCompleted && strings.Contains(tk.Report, "ok:queued-while-held") {
				return true
			}
		}
		return false
	})

	evs, err := ds.ListAgentEvents("agt_cc_local", 10)
	if err != nil || len(evs) != 1 || !strings.HasPrefix(evs[0].Summary, "held by user from ") {
		t.Fatalf("expected single held-by-user event after TTL recovery, got %+v err=%v", evs, err)
	}

	// 8. B2: Wrapper killed between cmd.Start() and child_pid registration (child_pid == 0, wrapper dead):
	//    While a live claude --resume <sid> session process exists, hold MUST be kept; once it exits, hold releases!
	waitForCondition(t, 5*time.Second, "agt_cc_local settles after queued turn", func() bool {
		a, gerr := ds.GetAgent("agt_cc_local")
		return gerr == nil && a.State == store.AgentStateIdleWarm
	})
	setProcAlive(5001, 55001)
	hold2, err := orch2.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{
		AgentID:          "agt_cc_local",
		WrapperPID:       5001,
		WrapperStartTime: 55001,
		PIDNSInode:       daemonNS,
		TTLSeconds:       30,
	})
	if err != nil {
		t.Fatalf("AcquireAgentHold(2): %v", err)
	}
	// Wrapper dies before calling HeartbeatAgentHold(childPID), while claude session process IS running.
	setProcDead(5001)
	sessProcAlive.Store(true)
	advance(10 * time.Second)
	_ = orch2.ReconcileOnce(ctx)
	if a, _ := ds.GetAgent("agt_cc_local"); a.State != store.AgentStateHeld {
		t.Fatalf("hold with child_pid=0 & dead wrapper MUST be kept while claude session process is alive, got state=%s", a.State)
	}
	// Once that claude process exits, reconcile releases the hold cleanly.
	sessProcAlive.Store(false)
	_ = orch2.ReconcileOnce(ctx)
	if a, _ := ds.GetAgent("agt_cc_local"); a.State != store.AgentStateSleeping {
		t.Fatalf("hold with child_pid=0 & dead wrapper & dead session process should release, got state=%s", a.State)
	}

	// 9. B2: Stuck wrapper that never registers child_pid past HoldChildGrace (5s) -> released!
	setProcAlive(6001, 66001)
	if _, err := orch2.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{
		AgentID:          "agt_cc_local",
		WrapperPID:       6001,
		WrapperStartTime: 66001,
		PIDNSInode:       daemonNS,
		TTLSeconds:       30,
	}); err != nil {
		t.Fatalf("AcquireAgentHold(3): %v", err)
	}
	_ = hold2
	advance(6 * time.Second)
	if err := orch2.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(grace expiry): %v", err)
	}
	if a, _ := ds.GetAgent("agt_cc_local"); a.State != store.AgentStateSleeping {
		t.Fatalf("hold without child_pid past grace should be released, got state=%s", a.State)
	}
}

// TestAgentHoldAcquireVsReconcileWakeConcurrency proves that human hold
// acquisition succeeds promptly without starvation even under 100% inbox
// saturation (3ms delivery/reconcile loop vs 5ms turns) with zero overlapping
// writers.
func TestAgentHoldAcquireVsReconcileWakeConcurrency(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	workDir := t.TempDir()
	var (
		activeWriters atomic.Int32
		overlapFound  atomic.Bool
	)
	ccAdp := &remoteTestAdapter{
		harness: "claude-code",
		onRun: func(_ context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
			if activeWriters.Add(1) > 1 {
				overlapFound.Store(true)
			}
			time.Sleep(5 * time.Millisecond)
			activeWriters.Add(-1)
			return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
		},
	}

	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              orchestrator.NewLocalPlacementDriver(ds, workDir, ccAdp),
		ProcAlive:           func(_ int, _ uint64) bool { return true },
		SessionProcAlive:    func(_ string) bool { return false },
		PIDNamespace:        func() string { return "pid:[1]" },
		TickInterval:        5 * time.Millisecond,
		WorkerIdleWarmGrace: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_race_cc", Name: "race-cc", Kind: "worker", Harness: "claude-code", State: store.AgentStateSleeping,
	}, "", workDir, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	// Goroutine 1: continuously enqueue inbox work and trigger ReconcileOnce at
	// 3ms pacing (100% inbox saturation) until stopLoop closes.
	stopLoop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopLoop:
				return
			default:
			}
			_, _ = orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_race_cc", Body: "msg"})
			_ = orch.ReconcileOnce(ctx)
			select {
			case <-stopLoop:
				return
			case <-time.After(3 * time.Millisecond):
			}
		}
	}()

	// Goroutine 2: repeatedly race AcquireAgentHold against ReconcileOnce until
	// we have acquired at least minAcquires times (proving hold-request fairness
	// intent prevents starvation under 100% saturation) or the deadline expires;
	// whenever hold succeeds, verify zero concurrent headless turn runs while
	// held, then release cleanly.
	const minAcquires = 3
	deadline := time.Now().Add(10 * time.Second)
	acquiredCount := 0
	attempts := 0
	humanCtx := authz.WithPrincipal(ctx, authz.LocalUID(1000))
	for acquiredCount < minAcquires && time.Now().Before(deadline) {
		attempts++
		h, herr := orch.AcquireAgentHold(humanCtx, orchestrator.AcquireHoldRequest{
			AgentID:          "agt_race_cc",
			WrapperPID:       7001,
			WrapperStartTime: 77001,
			PIDNSInode:       "pid:[1]",
			TTLSeconds:       30,
		})
		if herr != nil {
			if !errors.Is(herr, store.ErrAgentBusy) && !errors.Is(herr, store.ErrAgentAlreadyHeld) {
				close(stopLoop)
				wg.Wait()
				t.Fatalf("unexpected AcquireAgentHold error in race loop: %v", herr)
			}
			time.Sleep(4 * time.Millisecond)
			continue
		}
		acquiredCount++
		if activeWriters.Add(1) > 1 {
			overlapFound.Store(true)
		}
		_, _ = orch.HeartbeatAgentHold(ctx, "agt_race_cc", h.HoldID, 7002, 77002)
		_ = orch.ReconcileOnce(ctx)
		time.Sleep(4 * time.Millisecond)
		activeWriters.Add(-1)
		if _, rerr := orch.ReleaseAgentHold(ctx, "agt_race_cc", h.HoldID, false); rerr != nil {
			close(stopLoop)
			wg.Wait()
			t.Fatalf("ReleaseAgentHold in race loop: %v", rerr)
		}
	}
	close(stopLoop)
	wg.Wait()

	if overlapFound.Load() {
		t.Fatal("detected concurrent writer overlap between AcquireAgentHold and ReconcileOnce turn execution!")
	}
	if acquiredCount < minAcquires {
		t.Fatalf("expected at least %d successful AcquireAgentHold calls within 10s under 100%% saturation, got %d after %d attempts", minAcquires, acquiredCount, attempts)
	}
}

func TestAgentHoldIntent_AgentPrincipalRegistersNoIntent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	workDir := t.TempDir()
	turn1Started := make(chan struct{})
	releaseTurn1 := make(chan struct{})
	turn2Done := make(chan struct{})
	var turnCount atomic.Int32
	ccAdp := &remoteTestAdapter{
		harness: "claude-code",
		onRun: func(_ context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
			n := turnCount.Add(1)
			if n == 1 {
				close(turn1Started)
				<-releaseTurn1
			} else if n == 2 {
				close(turn2Done)
			}
			return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
		},
	}

	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              orchestrator.NewLocalPlacementDriver(ds, workDir, ccAdp),
		ProcAlive:           func(_ int, _ uint64) bool { return true },
		SessionProcAlive:    func(_ string) bool { return false },
		PIDNamespace:        func() string { return "pid:[1]" },
		TickInterval:        10 * time.Millisecond,
		HoldIntentTTL:       5 * time.Second,
		WorkerIdleWarmGrace: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_intent_agent_prin", Name: "intent-agent-prin", Kind: "worker", Harness: "claude-code", State: store.AgentStateSleeping,
	}, "", workDir, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_intent_agent_prin", Body: "turn-1"}); err != nil {
		t.Fatal(err)
	}
	<-turn1Started

	// Sibling agent principal hitting ErrAgentBusy MUST return ErrAgentBusy and register NO intent.
	agentCtx := authz.WithPrincipal(ctx, authz.Agent("agt_sibling", authz.LocalUID(1000).String(), "header_agent_token"))
	if _, err := orch.AcquireAgentHold(agentCtx, orchestrator.AcquireHoldRequest{
		AgentID: "agt_intent_agent_prin", WrapperPID: 7001, PIDNSInode: "pid:[1]",
	}); !errors.Is(err, store.ErrAgentBusy) {
		t.Fatalf("agent principal AcquireAgentHold while busy: err=%v, want ErrAgentBusy", err)
	}
	if orch.HasActiveHoldIntent("agt_intent_agent_prin") {
		t.Fatal("agent principal MUST NOT register a hold-request fairness intent")
	}

	// Queue turn 2 and release turn 1: turn 2 must run immediately without waiting for any 5s intent TTL.
	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_intent_agent_prin", Body: "turn-2"}); err != nil {
		t.Fatal(err)
	}
	close(releaseTurn1)

	select {
	case <-turn2Done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected turn 2 to run unimpeded after agent-principal busy reject")
	}
}

func TestAgentHoldIntent_MissingPrincipalRegistersNoIntent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	workDir := t.TempDir()
	turn1Started := make(chan struct{})
	releaseTurn1 := make(chan struct{})
	turn2Done := make(chan struct{})
	var turnCount atomic.Int32
	ccAdp := &remoteTestAdapter{
		harness: "claude-code",
		onRun: func(_ context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
			n := turnCount.Add(1)
			if n == 1 {
				close(turn1Started)
				<-releaseTurn1
			} else if n == 2 {
				close(turn2Done)
			}
			return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
		},
	}

	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              orchestrator.NewLocalPlacementDriver(ds, workDir, ccAdp),
		ProcAlive:           func(_ int, _ uint64) bool { return true },
		SessionProcAlive:    func(_ string) bool { return false },
		PIDNamespace:        func() string { return "pid:[1]" },
		TickInterval:        10 * time.Millisecond,
		HoldIntentTTL:       5 * time.Second,
		WorkerIdleWarmGrace: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_intent_missing_prin", Name: "intent-missing-prin", Kind: "worker", Harness: "claude-code", State: store.AgentStateSleeping,
	}, "", workDir, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_intent_missing_prin", Body: "turn-1"}); err != nil {
		t.Fatal(err)
	}
	<-turn1Started

	// Context with NO authz.Principal hitting ErrAgentBusy MUST fail closed and register NO intent.
	if _, err := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{
		AgentID: "agt_intent_missing_prin", WrapperPID: 7001, PIDNSInode: "pid:[1]",
	}); !errors.Is(err, store.ErrAgentBusy) {
		t.Fatalf("missing principal AcquireAgentHold while busy: err=%v, want ErrAgentBusy", err)
	}
	if orch.HasActiveHoldIntent("agt_intent_missing_prin") {
		t.Fatal("missing principal MUST NOT register a hold-request fairness intent")
	}

	// Queue turn 2 and release turn 1: turn 2 must run immediately without waiting for any 5s intent TTL.
	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_intent_missing_prin", Body: "turn-2"}); err != nil {
		t.Fatal(err)
	}
	close(releaseTurn1)

	select {
	case <-turn2Done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected turn 2 to run unimpeded after missing-principal busy reject")
	}
}

func TestAgentHoldIntent_ExpiryResumesQueuedWorkWithoutLostWake(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	workDir := t.TempDir()
	turn1Started := make(chan struct{})
	releaseTurn1 := make(chan struct{})
	turn2Started := make(chan struct{})
	var turnCount atomic.Int32
	ccAdp := &remoteTestAdapter{
		harness: "claude-code",
		onRun: func(_ context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
			n := turnCount.Add(1)
			if n == 1 {
				close(turn1Started)
				<-releaseTurn1
			} else if n == 2 {
				close(turn2Started)
			}
			return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
		},
	}

	// Very long TickInterval proves the expiry wake fires via Notify() with zero lost wakes.
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              orchestrator.NewLocalPlacementDriver(ds, workDir, ccAdp),
		ProcAlive:           func(_ int, _ uint64) bool { return true },
		SessionProcAlive:    func(_ string) bool { return false },
		PIDNamespace:        func() string { return "pid:[1]" },
		TickInterval:        10 * time.Minute,
		HoldIntentTTL:       80 * time.Millisecond,
		WorkerIdleWarmGrace: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_intent_expiry", Name: "intent-expiry", Kind: "worker", Harness: "claude-code", State: store.AgentStateSleeping,
	}, "", workDir, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_intent_expiry", Body: "turn-1"}); err != nil {
		t.Fatal(err)
	}
	<-turn1Started

	// Human principal registers intent via busy AcquireAgentHold, then never retries.
	humanCtx := authz.WithPrincipal(ctx, authz.LocalUID(1000))
	if _, err := orch.AcquireAgentHold(humanCtx, orchestrator.AcquireHoldRequest{
		AgentID: "agt_intent_expiry", WrapperPID: 7001, PIDNSInode: "pid:[1]",
	}); !errors.Is(err, store.ErrAgentBusy) {
		t.Fatalf("AcquireAgentHold while busy: err=%v, want ErrAgentBusy", err)
	}
	if !orch.HasActiveHoldIntent("agt_intent_expiry") {
		t.Fatal("expected active hold intent after human busy AcquireAgentHold")
	}

	// Queue turn 2 and finish turn 1; turn 2 must NOT start before intent expires.
	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_intent_expiry", Body: "turn-2"}); err != nil {
		t.Fatal(err)
	}
	close(releaseTurn1)

	select {
	case <-turn2Started:
		t.Fatal("turn 2 started while hold intent was still active")
	case <-time.After(30 * time.Millisecond):
	}
	if cnt, err := ds.CountQueuedInbox("agt_intent_expiry"); err != nil || cnt != 1 {
		t.Fatalf("queued inbox item should remain queued during active intent: cnt=%d err=%v", cnt, err)
	}

	// Without any manual ReconcileOnce or retry, expiry timer wakes the reconciler and runs turn 2.
	select {
	case <-turn2Started:
	case <-time.After(2 * time.Second):
		t.Fatal("expected queued inbox item to run automatically after hold intent expiry (lost wake)")
	}
	if orch.HasActiveHoldIntent("agt_intent_expiry") {
		t.Fatal("expected hold intent to be cleared after expiry")
	}
}

func TestAgentHoldIntent_NonBusyErrorsAndCancelAndRetire(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	workDir := t.TempDir()
	turn1Started := make(chan struct{})
	releaseTurn1 := make(chan struct{})
	turn2Started := make(chan struct{})
	var turnCount atomic.Int32
	ccAdp := &remoteTestAdapter{
		harness: "claude-code",
		onRun: func(_ context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
			n := turnCount.Add(1)
			if n == 1 {
				close(turn1Started)
				<-releaseTurn1
			} else if n == 2 {
				close(turn2Started)
			}
			return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
		},
	}
	natAdp := &remoteTestAdapter{harness: "yoke-native"}

	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              orchestrator.NewLocalPlacementDriver(ds, workDir, ccAdp, natAdp),
		ProcAlive:           func(_ int, _ uint64) bool { return true },
		SessionProcAlive:    func(_ string) bool { return false },
		PIDNamespace:        func() string { return "pid:[1]" },
		TickInterval:        10 * time.Minute,
		HoldIntentTTL:       5 * time.Second,
		WorkerIdleWarmGrace: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	now := time.Now().UTC()
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_nonbusy_nat", Name: "nonbusy-nat", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping,
	}, "", workDir, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_nonbusy_cc", Name: "nonbusy-cc", Kind: "worker", Harness: "claude-code", State: store.AgentStateSleeping,
	}, "", workDir, now); err != nil {
		t.Fatal(err)
	}

	// ErrHoldUnsupported must NOT register an intent even for an explicit human principal.
	humanCtx := authz.WithPrincipal(ctx, authz.LocalUID(1000))
	if _, err := orch.AcquireAgentHold(humanCtx, orchestrator.AcquireHoldRequest{
		AgentID: "agt_nonbusy_nat", WrapperPID: 7001, PIDNSInode: "pid:[1]",
	}); !errors.Is(err, orchestrator.ErrHoldUnsupported) {
		t.Fatalf("want ErrHoldUnsupported, got %v", err)
	}
	if orch.HasActiveHoldIntent("agt_nonbusy_nat") {
		t.Fatal("ErrHoldUnsupported must not register hold intent")
	}

	// Acquire hold, then verify ErrAgentAlreadyHeld does NOT register an intent.
	h, err := orch.AcquireAgentHold(humanCtx, orchestrator.AcquireHoldRequest{
		AgentID: "agt_nonbusy_cc", WrapperPID: 7001, PIDNSInode: "pid:[1]",
	})
	if err != nil {
		t.Fatalf("AcquireAgentHold: %v", err)
	}
	if _, err := orch.AcquireAgentHold(humanCtx, orchestrator.AcquireHoldRequest{
		AgentID: "agt_nonbusy_cc", WrapperPID: 7002, PIDNSInode: "pid:[1]",
	}); !errors.Is(err, store.ErrAgentAlreadyHeld) {
		t.Fatalf("want ErrAgentAlreadyHeld, got %v", err)
	}
	if orch.HasActiveHoldIntent("agt_nonbusy_cc") {
		t.Fatal("ErrAgentAlreadyHeld must not register hold intent")
	}
	if _, err := orch.ReleaseAgentHold(ctx, "agt_nonbusy_cc", h.HoldID, false); err != nil {
		t.Fatalf("ReleaseAgentHold: %v", err)
	}

	// System principal registers intent on ErrAgentBusy; CancelAgentHoldIntent clears it and resumes turn 2.
	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_nonbusy_cc", Body: "turn-1"}); err != nil {
		t.Fatal(err)
	}
	<-turn1Started
	sysCtx := authz.WithPrincipal(ctx, authz.System())
	if _, err := orch.AcquireAgentHold(sysCtx, orchestrator.AcquireHoldRequest{
		AgentID: "agt_nonbusy_cc", WrapperPID: 7001, PIDNSInode: "pid:[1]",
	}); !errors.Is(err, store.ErrAgentBusy) {
		t.Fatalf("system principal AcquireAgentHold while busy: err=%v, want ErrAgentBusy", err)
	}
	if !orch.HasActiveHoldIntent("agt_nonbusy_cc") {
		t.Fatal("expected system principal to register hold intent on ErrAgentBusy")
	}
	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_nonbusy_cc", Body: "turn-2"}); err != nil {
		t.Fatal(err)
	}
	close(releaseTurn1)
	time.Sleep(25 * time.Millisecond)
	orch.CancelAgentHoldIntent("agt_nonbusy_cc")
	if orch.HasActiveHoldIntent("agt_nonbusy_cc") {
		t.Fatal("CancelAgentHoldIntent did not clear intent")
	}
	select {
	case <-turn2Started:
	case <-time.After(2 * time.Second):
		t.Fatal("expected turn 2 to run promptly after CancelAgentHoldIntent")
	}
}

func TestAgentHoldIntent_ScheduledTimerDeferredUntilExpiry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curNow = curNow.Add(d)
		clockMu.Unlock()
	}

	workDir := t.TempDir()
	turn1Started := make(chan struct{})
	releaseTurn1 := make(chan struct{})
	turn1Committed := make(chan struct{})
	turn2Done := make(chan struct{})
	var turnCount atomic.Int32
	ccAdp := &remoteTestAdapter{
		harness: "claude-code",
		onRun: func(_ context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
			n := turnCount.Add(1)
			if n == 1 {
				close(turn1Started)
				<-releaseTurn1
			} else if n == 2 {
				defer close(turn2Done)
			}
			return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
		},
	}

	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              orchestrator.NewLocalPlacementDriver(ds, workDir, ccAdp),
		ProcAlive:           func(_ int, _ uint64) bool { return true },
		SessionProcAlive:    func(_ string) bool { return false },
		PIDNamespace:        func() string { return "pid:[1]" },
		TickInterval:        10 * time.Minute,
		HoldIntentTTL:       2 * time.Second,
		WorkerIdleWarmGrace: 10 * time.Minute,
		Now:                 nowFn,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	defer orch.Stop()
	waitForOrchLeader(t, orch)

	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_intent_timer", Name: "intent-timer", Kind: "worker", Harness: "claude-code", State: store.AgentStateSleeping,
	}, "", workDir, nowFn()); err != nil {
		t.Fatal(err)
	}

	// Start turn 1 and trigger busy AcquireAgentHold to register a 2s hold intent at t0.
	if _, err := orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_intent_timer", Body: "turn-1"}); err != nil {
		t.Fatal(err)
	}
	<-turn1Started

	humanCtx := authz.WithPrincipal(ctx, authz.LocalUID(1000))
	if _, err := orch.AcquireAgentHold(humanCtx, orchestrator.AcquireHoldRequest{
		AgentID: "agt_intent_timer", WrapperPID: 7001, PIDNSInode: "pid:[1]",
	}); !errors.Is(err, store.ErrAgentBusy) {
		t.Fatalf("AcquireAgentHold while busy: err=%v, want ErrAgentBusy", err)
	}

	// Enqueue a batch-urgency message whose wake depends strictly on its scheduled batch_flush timer
	// due at t0+500ms (inside the 2s hold intent window).
	if _, err := ds.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
		AgentID:     "agt_intent_timer",
		SenderID:    "worker-child",
		Mode:        "report",
		Urgency:     "batch",
		Body:        "batched report",
		BatchWindow: 500 * time.Millisecond,
		BatchQuorum: 5,
	}, nowFn()); err != nil {
		t.Fatal(err)
	}

	// Finish turn 1 and wait until agent returns to IdleWarm.
	close(releaseTurn1)
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if a, gerr := ds.GetAgent("agt_intent_timer"); gerr == nil && a.State == store.AgentStateIdleWarm {
				close(turn1Committed)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	select {
	case <-turn1Committed:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for turn 1 to commit IdleWarm")
	}

	// Advance fake clock to t0+600ms: batch_flush timer is DUE, hold intent is STILL ACTIVE (expires t0+2s).
	advance(600 * time.Millisecond)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce during active intent: %v", err)
	}
	if turnCount.Load() != 1 {
		t.Fatalf("timer-triggered turn ran during active hold intent: turnCount=%d", turnCount.Load())
	}
	if cnt, err := ds.CountQueuedInbox("agt_intent_timer"); err != nil || cnt != 1 {
		t.Fatalf("batch inbox item should remain queued during active intent: cnt=%d err=%v", cnt, err)
	}

	// Advance fake clock past intent expiry (t0+2.5s): ReconcileOnce MUST now claim the deferred
	// batch_flush timer and execute turn 2 cleanly!
	advance(1900 * time.Millisecond)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce after intent expiry: %v", err)
	}
	select {
	case <-turn2Done:
	case <-time.After(3 * time.Second):
		t.Fatal("expected deferred batch_flush wake timer to fire cleanly after hold intent expired")
	}
}
