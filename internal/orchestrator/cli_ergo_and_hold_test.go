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

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/executor"
	"github.com/tchoi2/tawl/internal/orchestrator"
	"github.com/tchoi2/tawl/internal/sandbox/remote"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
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
api_version = "fabric.tawl/v1"
kind = "AgentSpec"
[metadata]
name = "default-remote"
[execution]
harnesses = ["tawl-native"]
min_isolation = "I1"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`,
		"high-iso.toml": `
api_version = "fabric.tawl/v1"
kind = "AgentSpec"
[metadata]
name = "high-iso"
[execution]
harnesses = ["tawl-native"]
min_isolation = "I4"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`,
		"denied-remote.toml": `
api_version = "fabric.tawl/v1"
kind = "AgentSpec"
[metadata]
name = "denied-remote"
[execution]
harnesses = ["tawl-native"]
min_isolation = "I3"
[execution.workspace_policy]
rw_paths = ["**"]
denied_paths = ["secrets/**"]
[payload]
permission_mode = "bypassPermissions"
`,
		"cc-only.toml": `
api_version = "fabric.tawl/v1"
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

	adp := &remoteTestAdapter{harness: "tawl-native", remoteCap: true}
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

	// 1b. Remote agent MUST be refused by AcquireAgentHold (`tawl agents open`) with pointer to `tawl attach <id>`.
	if _, err := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{AgentID: "agt_remote_sha1"}); !errors.Is(err, orchestrator.ErrHoldUnsupported) || !strings.Contains(err.Error(), "tawl attach agt_remote_sha1") {
		t.Fatalf("expected ErrHoldUnsupported pointing to tawl attach for remote agent, got %v", err)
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
api_version = "fabric.tawl/v1"
kind = "AgentSpec"
[metadata]
name = "default-remote"
description = "uncommitted dirty edit"
[execution]
harnesses = ["tawl-native"]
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
api_version = "fabric.tawl/v1"
kind = "AgentSpec"
[metadata]
name = "remote-worker"
[execution]
harnesses = ["tawl-native"]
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
		harness:   "tawl-native",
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
		now     = time.Date(2026, 12, 13, 7, 0, 0, 0, time.UTC)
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
	natAdp := &remoteTestAdapter{harness: "tawl-native", remoteCap: true}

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

	// Seed local claude-code agent, local tawl-native agent, and remote agent.
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_cc_local", Name: "cc-local", Kind: "worker", Harness: "claude-code", State: store.AgentStateSleeping,
	}, "", workDir, nowFn()); err != nil {
		t.Fatal(err)
	}
	if err := ds.UpsertManagedAgent(store.Agent{
		ID: "agt_nat_local", Name: "nat-local", Kind: "worker", Harness: "tawl-native", State: store.AgentStateSleeping,
	}, "", workDir, nowFn()); err != nil {
		t.Fatal(err)
	}

	// 1. Refuse tawl-native with pointer to `tawl attach <id>`.
	if _, err := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{AgentID: "agt_nat_local"}); !errors.Is(err, orchestrator.ErrHoldUnsupported) || !strings.Contains(err.Error(), "tawl attach agt_nat_local") {
		t.Fatalf("expected ErrHoldUnsupported pointing to tawl attach, got %v", err)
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
	// Goroutine 1: continuously enqueue inbox work and trigger ReconcileOnce.
	stopLoop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			select {
			case <-stopLoop:
				return
			default:
			}
			_, _ = orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{AgentID: "agt_race_cc", Body: "msg"})
			_ = orch.ReconcileOnce(ctx)
			time.Sleep(3 * time.Millisecond)
		}
	}()

	// Goroutine 2: repeatedly race AcquireAgentHold against ReconcileOnce; whenever hold succeeds,
	// verify zero concurrent headless turn runs while held, then release cleanly.
	acquiredCount := 0
	for i := 0; i < 30; i++ {
		h, herr := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{
			AgentID:          "agt_race_cc",
			WrapperPID:       7001,
			WrapperStartTime: 77001,
			PIDNSInode:       "pid:[1]",
			TTLSeconds:       30,
		})
		if herr != nil {
			if !errors.Is(herr, store.ErrAgentBusy) && !errors.Is(herr, store.ErrAgentAlreadyHeld) {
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
			t.Fatalf("ReleaseAgentHold in race loop: %v", rerr)
		}
	}
	close(stopLoop)
	wg.Wait()

	if overlapFound.Load() {
		t.Fatal("detected concurrent writer overlap between AcquireAgentHold and ReconcileOnce turn execution!")
	}
	if acquiredCount == 0 {
		t.Fatal("expected at least one successful AcquireAgentHold during race loop")
	}
}
