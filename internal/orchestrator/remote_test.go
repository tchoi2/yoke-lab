package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

var (
	fakeDriverBuildOnce sync.Once
	fakeDriverBinPath   string
	fakeDriverBuildErr  error
)

func buildFakeDriverBin(t *testing.T) string {
	t.Helper()
	fakeDriverBuildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "yoke-orch-fakedriver-*")
		if err != nil {
			fakeDriverBuildErr = err
			return
		}
		bin := filepath.Join(dir, "yoke-fake-sandbox-driver")
		cmd := exec.Command("go", "build", "-o", bin, "../../cmd/yoke-fake-sandbox-driver")
		if out, err := cmd.CombinedOutput(); err != nil {
			fakeDriverBuildErr = fmt.Errorf("build fake driver: %w\n%s", err, string(out))
			return
		}
		fakeDriverBinPath = bin
	})
	if fakeDriverBuildErr != nil {
		t.Fatalf("%v", fakeDriverBuildErr)
	}
	return fakeDriverBinPath
}

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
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
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "src", "main.txt"), []byte("v0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")
	return repo
}

func initCommittedSpecIndex(t *testing.T, specs map[string]string, dirtySpecs map[string]string) *spec.Index {
	t.Helper()
	specsRepo := filepath.Join(t.TempDir(), "specs")
	if err := os.MkdirAll(specsRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = specsRepo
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
	for name, body := range specs {
		if err := os.WriteFile(filepath.Join(specsRepo, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", ".")
	runGit("commit", "-m", "commit specs")

	for name, body := range dirtySpecs {
		if err := os.WriteFile(filepath.Join(specsRepo, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	idx, err := spec.NewIndex(specsRepo)
	if err != nil {
		t.Fatalf("spec.NewIndex: %v", err)
	}
	return idx
}

const remoteWorkerSpecTOML = `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-worker"
description = "Clean committed remote Mode A worker"

[execution]
harnesses = ["yoke-native"]
min_isolation = "I3"

[execution.workspace_policy]
rw_paths = ["**"]

[payload]
permission_mode = "bypassPermissions"
`

const remoteDeniedPathsSpecTOML = `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-denied"
description = "Remote spec with denied_paths"

[execution]
harnesses = ["yoke-native"]
min_isolation = "I3"

[execution.workspace_policy]
rw_paths = ["src/**"]
denied_paths = ["secrets/**"]

[payload]
permission_mode = "bypassPermissions"
`

type scriptedLLMProvider struct {
	mu    sync.Mutex
	calls int
	fn    func(ctx context.Context, callIdx int, req provider.GenerateRequest) (provider.GenerateResult, error)
}

func (p *scriptedLLMProvider) Name() string             { return "scripted-test" }
func (p *scriptedLLMProvider) ContextWindow(string) int { return 128000 }

func (p *scriptedLLMProvider) GenerateStream(ctx context.Context, req provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
	p.mu.Lock()
	idx := p.calls
	p.calls++
	p.mu.Unlock()
	return p.fn(ctx, idx, req)
}

type eventCollector struct {
	mu     sync.Mutex
	events []adapter.Event
}

func (c *eventCollector) EmitEvent(ev adapter.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *eventCollector) EmitUsage(_ adapter.UsageRecord) {}

func (c *eventCollector) Events() []adapter.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]adapter.Event, len(c.events))
	copy(out, c.events)
	return out
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestRemoteSpawnFailClosedGates(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	provStrict, err := remote.NewProvider(remote.Config{
		Name:             "cloud-strict",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--path-policy", "none", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(strict): %v", err)
	}
	t.Cleanup(func() { _ = provStrict.Close() })

	provOptIn, err := remote.NewProvider(remote.Config{
		Name:             "cloud-optin",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3,I4", "--path-policy", "none", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(optin): %v", err)
	}
	t.Cleanup(func() { _ = provOptIn.Close() })

	provBroken, err := remote.NewProvider(remote.Config{
		Name:             "cloud-broken",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--fault-protocol-version", "wrong/v99"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewProvider(broken): %v", err)
	}
	t.Cleanup(func() { _ = provBroken.Close() })

	specIdx := initCommittedSpecIndex(t,
		map[string]string{
			"remote-worker.toml": remoteWorkerSpecTOML,
			"remote-denied.toml": remoteDeniedPathsSpecTOML,
		},
		map[string]string{
			"dirty-worker.toml": strings.ReplaceAll(remoteWorkerSpecTOML, `name = "remote-worker"`, `name = "dirty-worker"`),
		},
	)

	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: t.TempDir(),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bundleStore.Close(context.Background()) })

	sink := &eventCollector{}
	drv := orchestrator.NewLocalPlacementDriver(ds, t.TempDir())
	orch, err := orchestrator.New(orchestrator.Config{
		Store:         ds,
		Driver:        drv,
		BundleStore:   bundleStore,
		SpecIndex:     specIdx,
		EventSink:     sink,
		MemoryRootDir: filepath.Join(t.TempDir(), "agent-memory"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud-strict", Provider: provStrict, MinIsolation: "I3", AllowUnenforcedDeniedPaths: false},
			{Name: "cloud-optin", Provider: provOptIn, MinIsolation: "I3", AllowUnenforcedDeniedPaths: true},
			{Name: "cloud-broken", Provider: provBroken, MinIsolation: "I3"},
		},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })

	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	// 1. Lazy connect: all drivers MUST report "unconnected" before any remote spawn.
	statuses := orch.DriverStatuses()
	if len(statuses) != 3 {
		t.Fatalf("expected 3 drivers, got %+v", statuses)
	}
	for _, st := range statuses {
		if st.State != "unconnected" {
			t.Fatalf("driver %q state=%q before spawn, want unconnected", st.Name, st.State)
		}
	}

	gitRepo := initTestGitRepo(t)
	nonGitDir := t.TempDir()

	// 2. Q3: non-git work_dir fails closed with ErrGitRepoRequired.
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:    "remote-worker",
		DriverName: "cloud-strict",
		WorkDir:    nonGitDir,
	}); !errors.Is(err, orchestrator.ErrGitRepoRequired) {
		t.Fatalf("non-git spawn: want ErrGitRepoRequired, got %v", err)
	}

	// 3. Unknown driver fails closed with ErrRemoteDriverNotFound.
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:    "remote-worker",
		DriverName: "no-such-driver",
		WorkDir:    gitRepo,
	}); !errors.Is(err, orchestrator.ErrRemoteDriverNotFound) {
		t.Fatalf("unknown driver: want ErrRemoteDriverNotFound, got %v", err)
	}

	// 4. Broken driver lazy connect fails closed and transitions driver status to "error".
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:    "remote-worker",
		DriverName: "cloud-broken",
		WorkDir:    gitRepo,
	}); err == nil {
		t.Fatal("expected broken driver spawn to fail closed")
	}
	for _, st := range orch.DriverStatuses() {
		if st.Name == "cloud-broken" && (st.State != "error" || st.Error == "") {
			t.Fatalf("expected cloud-broken status=error, got %+v", st)
		}
	}

	// 5. Dirty spec rejected fail-closed on remote placement (spec.ErrDirtySpecRemote).
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:    "dirty-worker",
		DriverName: "cloud-strict",
		WorkDir:    gitRepo,
	}); !errors.Is(err, spec.ErrDirtySpecRemote) {
		t.Fatalf("dirty spec remote spawn: want ErrDirtySpecRemote, got %v", err)
	}

	// 6. Insufficient isolation: I4 requested on I3-only driver fails closed.
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:        "remote-worker",
		DriverName:     "cloud-strict",
		IsolationLevel: "I4",
		WorkDir:        gitRepo,
	}); !errors.Is(err, spec.ErrInsufficientIsolation) {
		t.Fatalf("I4 on I3 driver: want ErrInsufficientIsolation, got %v", err)
	}

	// 7. Carry-in (1): denied_paths + path_policy="none" fails closed by default.
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:    "remote-denied",
		DriverName: "cloud-strict",
		WorkDir:    gitRepo,
	}); !errors.Is(err, orchestrator.ErrUnenforcedDeniedPaths) {
		t.Fatalf("denied_paths with path_policy=none: want ErrUnenforcedDeniedPaths, got %v", err)
	}

	// 8. Carry-in (1): allow_unenforced_denied_paths=true opt-in succeeds with warning & audit event.
	res, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		SpecRef:    "remote-denied",
		DriverName: "cloud-optin",
		WorkDir:    gitRepo,
	})
	if err != nil {
		t.Fatalf("opt-in denied_paths spawn failed: %v", err)
	}
	if res.Detail.Environment == nil || res.Detail.Environment.Kind != store.EnvKindRemoteSandbox || res.Detail.Environment.DriverName != "cloud-optin" {
		t.Fatalf("unexpected persisted remote environment: %+v", res.Detail.Environment)
	}
	if len(res.CompiledPolicy.Warnings) == 0 {
		t.Fatalf("expected opt-in warning on CompiledPolicy.Warnings")
	}
	foundAudit := false
	for _, ev := range sink.Events() {
		if ev.Type == "remote.unenforced_denied_paths_opt_in" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected C6 audit event remote.unenforced_denied_paths_opt_in, got %+v", sink.Events())
	}

	// Verify cloud-strict and cloud-optin now report "ok" with capabilities populated.
	for _, st := range orch.DriverStatuses() {
		if (st.Name == "cloud-strict" || st.Name == "cloud-optin") && (st.State != "ok" || st.Capabilities == nil) {
			t.Fatalf("expected driver %q status=ok with capabilities, got %+v", st.Name, st)
		}
	}
}

func TestRemoteModeAEndToEndTurnDiffPromote(t *testing.T) {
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

	remoteProv, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3,I4", "--no-suspend", "--attestation-source", "driver_probe"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = remoteProv.Close() })

	llm := &scriptedLLMProvider{
		fn: func(_ context.Context, callIdx int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			switch callIdx {
			case 0:
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "call_write_1",
							Name: "write",
							Args: json.RawMessage(`{"path":"src/remote_feature.txt","content":"built inside remote sandbox\n"}`),
						},
					}},
					InputTokens: 100, OutputTokens: 20,
				}, nil
			case 1:
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "call_bash_1",
							Name: "bash",
							Args: json.RawMessage(`{"command":"cat src/remote_feature.txt"}`),
						},
					}},
					InputTokens: 120, OutputTokens: 15,
				}, nil
			default:
				return provider.GenerateResult{
					Parts:       []store.MessagePart{{Text: "Remote Mode A turn completed."}},
					InputTokens: 130, OutputTokens: 10,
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

	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "remote-worktrees"),
		PrivateStoreDir: filepath.Join(tmp, "remote-objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	bundleStore.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bundleStore.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{
		"remote-worker.toml": remoteWorkerSpecTOML,
	}, nil)

	memRoot := filepath.Join(tmp, "agent-memory")
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bundleStore,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       memRoot,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: remoteProv, MinIsolation: "I3"},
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
	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt_remote_e2e",
		Name:    "remote-e2e",
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Create src/remote_feature.txt and verify it",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	// Drive reconciler to run Turn 1 inside the remote sandbox.
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, 15*time.Second, "turn 1 completion and snapshot", func() bool {
		det, derr := ds.GetAgentDetail(spawned.Detail.Agent.ID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
	})

	// Host git repo MUST NOT have been mutated before promote!
	if _, err := os.Stat(filepath.Join(hostRepo, "src", "remote_feature.txt")); !os.IsNotExist(err) {
		t.Fatalf("host repo must remain untouched before promote, stat err=%v", err)
	}

	// Zone 1 host MemoryDir must exist on host.
	if info, err := os.Stat(filepath.Join(memRoot, "agt_remote_e2e")); err != nil || !info.IsDir() {
		t.Fatalf("expected Zone 1 host MemoryDir, err=%v", err)
	}

	// DiffAgentWorkspace (read-only) MUST report src/remote_feature.txt.
	diffRep, err := orch.DiffAgentWorkspace(ctx, spawned.Detail.Agent.ID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace: %v", err)
	}
	if diffRep.Blocked {
		t.Fatalf("expected clean diff, got blocked: %+v", diffRep.Violations)
	}
	foundFile := false
	for _, ch := range diffRep.Changes {
		if ch.Path == "src/remote_feature.txt" && ch.Action == "add" {
			foundFile = true
		}
	}
	if !foundFile {
		t.Fatalf("expected src/remote_feature.txt add in DiffAgentWorkspace, got %+v", diffRep.Changes)
	}

	// PromoteAgentWorkspace exports verified commit/branch cleanly back to host repo.
	expRes, err := orch.PromoteAgentWorkspace(ctx, spawned.Detail.Agent.ID, orchestrator.PromoteWorkspaceReq{
		TargetRef:     "promoted/remote-e2e",
		CommitMessage: "promote remote feature",
	})
	if err != nil {
		t.Fatalf("PromoteAgentWorkspace: %v", err)
	}
	if expRes.CommitOID == "" {
		t.Fatalf("expected non-empty CommitOID from promote, got %+v", expRes)
	}

	// Verify promoted file content in host git repo branch!
	showOut, err := exec.Command("git", "-C", hostRepo, "show", "promoted/remote-e2e:src/remote_feature.txt").CombinedOutput()
	if err != nil {
		t.Fatalf("git show promoted branch: %v\n%s", err, string(showOut))
	}
	if string(showOut) != "built inside remote sandbox\n" {
		t.Fatalf("promoted file content = %q, want %q", string(showOut), "built inside remote sandbox\n")
	}
}

func TestRemoteUnifiedRehydrateIdleSleepRestartAndLoss(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")
	shadowDir := filepath.Join(tmp, "remote-worktrees")
	privDir := filepath.Join(tmp, "remote-objects")
	sessionsDir := filepath.Join(tmp, "sessions")
	memRoot := filepath.Join(tmp, "agent-memory")

	hostRepo := initTestGitRepo(t)
	specIdx := initCommittedSpecIndex(t, map[string]string{
		"remote-worker.toml": remoteWorkerSpecTOML,
	}, nil)

	var clockMu sync.Mutex
	curTime := time.Now().UTC()
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advanceTime := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	var currentStep atomic.Int32
	var readResultsMu sync.Mutex
	readResults := map[int]string{}

	makeLLM := func() *scriptedLLMProvider {
		return &scriptedLLMProvider{
			fn: func(_ context.Context, _ int, req provider.GenerateRequest) (provider.GenerateResult, error) {
				// Look at last message to decide if we just received a tool result.
				lastMsg := req.Messages[len(req.Messages)-1]
				for _, part := range lastMsg.Parts {
					if part.FunctionResponse != nil {
						step := int(currentStep.Load())
						if part.FunctionResponse.Name == "bash" {
							readResultsMu.Lock()
							readResults[step] = fmt.Sprintf("%v", part.FunctionResponse.Response)
							readResultsMu.Unlock()
							// Now write this step's marker file!
							filename := fmt.Sprintf("src/step%d.txt", step)
							argsJSON, _ := json.Marshal(map[string]string{
								"path":    filename,
								"content": fmt.Sprintf("step-%d-ok\n", step),
							})
							return provider.GenerateResult{
								Parts: []store.MessagePart{{
									FunctionCall: &store.FunctionCall{
										ID:   fmt.Sprintf("call_write_step_%d", step),
										Name: "write",
										Args: argsJSON,
									},
								}},
							}, nil
						}
						return provider.GenerateResult{
							Parts: []store.MessagePart{{Text: fmt.Sprintf("completed step %d", step)}},
						}, nil
					}
				}
				// First call of a turn: run bash to inspect existing step files!
				step := int(currentStep.Load())
				argsJSON, _ := json.Marshal(map[string]string{
					"command": "ls -1 src/step*.txt 2>/dev/null | sort || true",
				})
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   fmt.Sprintf("call_ls_step_%d", step),
							Name: "bash",
							Args: argsJSON,
						},
					}},
				}, nil
			},
		}
	}

	buildStack := func() (*store.DaemonStore, *remote.Provider, *native.Adapter, *workspace.GitBundleStore, *orchestrator.Orchestrator) {
		ds, err := store.OpenDaemonStore(dbPath)
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		prov, err := remote.NewProvider(remote.Config{
			Name:             "cloud",
			DriverBin:        driverBin,
			DriverArgs:       []string{"--isolation", "I3,I4", "--no-suspend", "--attestation-source", "driver_probe"},
			MinIsolation:     "I3",
			DisableKeepalive: true,
			PollInterval:     200 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("remote.NewProvider: %v", err)
		}
		baseCfg := config.Default()
		baseCfg.DataDir = filepath.Join(tmp, "data")
		baseCfg.Model = "test-model"
		adp, err := native.New(native.Config{
			Store:       ds,
			Provider:    makeLLM(),
			BaseConfig:  baseCfg,
			SessionsDir: sessionsDir,
			Now:         nowFn,
		})
		if err != nil {
			t.Fatalf("native.New: %v", err)
		}
		bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
			ShadowRootDir:   shadowDir,
			PrivateStoreDir: privDir,
			FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
			Now:             nowFn,
		})
		bs.SetPersistSnapshots(true)
		drv := orchestrator.NewLocalPlacementDriver(ds, tmp, adp)
		orch, err := orchestrator.New(orchestrator.Config{
			Store:               ds,
			Driver:              drv,
			BundleStore:         bs,
			SpecIndex:           specIdx,
			DefaultRemoteDriver: "cloud",
			RemoteIdleTimeout:   2 * time.Minute,
			MemoryRootDir:       memRoot,
			Leader:              orchestrator.LeaderConfig{LeaseTTL: 10 * time.Minute, Now: nowFn},
			RemoteDrivers: []orchestrator.RemoteDriverConfig{
				{Name: "cloud", Provider: prov, MinIsolation: "I3"},
			},
			Now: nowFn,
		})
		if err != nil {
			t.Fatalf("orchestrator.New: %v", err)
		}
		return ds, prov, adp, bs, orch
	}

	// === Daemon Instance 1 ===
	ds1, prov1, adp1, bs1, orch1 := buildStack()
	if ok, err := orch1.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire(1): ok=%v err=%v", ok, err)
	}

	const agentID = "agt_rehydrate_1"
	currentStep.Store(1)
	if _, err := orch1.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      agentID,
		Name:    "rehydrate-worker",
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Run step 1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	// Turn 1 -> writes src/step1.txt and snapshots to snap1.
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(step1): %v", err)
	}
	waitForCondition(t, 15*time.Second, "step 1 snapshot", func() bool {
		det, err := ds1.GetAgentDetail(agentID)
		return err == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != ""
	})
	sb1 := orch1.LiveRemoteSandboxID(agentID)
	det1, _ := ds1.GetAgentDetail(agentID)
	snap1 := det1.Environment.LastSnapshotID
	if sb1 == "" || snap1 == "" {
		t.Fatalf("expected live sb1 and snap1, got sb1=%q snap1=%q", sb1, snap1)
	}

	// --- Scenario A: Idle sleep (suspend_resume == false) destroys sandbox AFTER verified snapshot ---
	advanceTime(3 * time.Minute)
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(idle sleep): %v", err)
	}
	detAfterSleep, err := ds1.GetAgentDetail(agentID)
	if err != nil {
		t.Fatalf("GetAgentDetail after sleep: %v", err)
	}
	if detAfterSleep.Agent.State != store.AgentStateSleeping || detAfterSleep.Environment.RemoteRef != "" || orch1.LiveRemoteSandboxID(agentID) != "" {
		t.Fatalf("expected sleeping with cleared remote_ref after idle sleep, got state=%s ref=%q live=%q",
			detAfterSleep.Agent.State, detAfterSleep.Environment.RemoteRef, orch1.LiveRemoteSandboxID(agentID))
	}
	if prov1.SandboxState(sb1) != sandboxdriver.StateUnknown {
		t.Fatalf("expected sb1 destroyed after idle sleep, state=%q", prov1.SandboxState(sb1))
	}

	// Turn 2 wakes from idle sleep -> new sandbox sb2 rehydrated from snap1 -> sees src/step1.txt and writes src/step2.txt!
	currentStep.Store(2)
	if _, err := orch1.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "Run step 2"}); err != nil {
		t.Fatalf("Wake(step2): %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(step2): %v", err)
	}
	waitForCondition(t, 15*time.Second, "step 2 snapshot", func() bool {
		det, err := ds1.GetAgentDetail(agentID)
		return err == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != snap1
	})
	sb2 := orch1.LiveRemoteSandboxID(agentID)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("expected fresh sandbox sb2 != sb1, got sb1=%q sb2=%q", sb1, sb2)
	}
	readResultsMu.Lock()
	step2Seen := readResults[2]
	readResultsMu.Unlock()
	if !strings.Contains(step2Seen, "src/step1.txt") {
		t.Fatalf("turn 2 after idle sleep did not see src/step1.txt from rehydrate; saw %q", step2Seen)
	}
	det2, _ := ds1.GetAgentDetail(agentID)
	snap2 := det2.Environment.LastSnapshotID

	// --- Scenario B: TTL expiry / sandbox loss via Provider.SubscribeState ---
	if err := prov1.DestroySandbox(ctx, sb2); err != nil {
		t.Fatalf("simulate TTL expiry DestroySandbox(sb2): %v", err)
	}
	waitForCondition(t, 5*time.Second, "SubscribeState marks agent sleeping on sandbox loss", func() bool {
		det, err := ds1.GetAgentDetail(agentID)
		return err == nil && det.Agent.State == store.AgentStateSleeping && det.Environment.RemoteRef == "" && orch1.LiveRemoteSandboxID(agentID) == ""
	})

	// Turn 3 wakes after sandbox loss -> new sandbox sb3 rehydrated from snap2 -> sees step1 & step2, writes step3!
	currentStep.Store(3)
	if _, err := orch1.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "Run step 3"}); err != nil {
		t.Fatalf("Wake(step3): %v", err)
	}
	if err := orch1.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(step3): %v", err)
	}
	waitForCondition(t, 15*time.Second, "step 3 snapshot", func() bool {
		det, err := ds1.GetAgentDetail(agentID)
		return err == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != snap2
	})
	sb3 := orch1.LiveRemoteSandboxID(agentID)
	if sb3 == "" || sb3 == sb2 {
		t.Fatalf("expected fresh sandbox sb3 != sb2, got sb2=%q sb3=%q", sb2, sb3)
	}
	readResultsMu.Lock()
	step3Seen := readResults[3]
	readResultsMu.Unlock()
	if !strings.Contains(step3Seen, "src/step1.txt") || !strings.Contains(step3Seen, "src/step2.txt") {
		t.Fatalf("turn 3 after sandbox loss missing prior files; saw %q", step3Seen)
	}
	det3, _ := ds1.GetAgentDetail(agentID)
	if det3.Environment == nil || det3.Environment.LastSnapshotID == "" {
		t.Fatalf("expected non-empty snapshot after step 3, got %+v", det3.Environment)
	}

	// --- Scenario C: Full daemon restart (yoke serve restart + ReconcileRemoteAgentsOnStartup) ---
	orch1.Stop()
	_ = adp1.Close()
	_ = bs1.Close(context.Background())
	_ = prov1.Close()
	_ = ds1.Close()

	// === Daemon Instance 2 (fresh in-memory state, same SQLite DB + Zone 1 PrivateStoreDir) ===
	ds2, prov2, adp2, bs2, orch2 := buildStack()
	t.Cleanup(func() {
		orch2.Stop()
		_ = adp2.Close()
		_ = bs2.Close(context.Background())
		_ = prov2.Close()
		_ = ds2.Close()
	})

	// Unfenced startup reconcile MUST fail closed before leadership is acquired (Fix #6a).
	if _, err := orch2.ReconcileRemoteAgentsOnStartup(ctx); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("ReconcileRemoteAgentsOnStartup(before leader): want ErrLeaseLost, got %v", err)
	}
	if ok, err := orch2.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire(2): ok=%v err=%v", ok, err)
	}
	detAfterRestart, err := ds2.GetAgentDetail(agentID)
	if err != nil {
		t.Fatalf("GetAgentDetail after restart: %v", err)
	}
	snapBeforeTurn4 := detAfterRestart.Environment.LastSnapshotID
	if detAfterRestart.Agent.State != store.AgentStateSleeping || detAfterRestart.Environment.RemoteRef != "" || snapBeforeTurn4 == "" {
		t.Fatalf("unexpected state after restart reconcile: state=%s ref=%q snap=%q",
			detAfterRestart.Agent.State, detAfterRestart.Environment.RemoteRef, snapBeforeTurn4)
	}

	// Read-only DiffAgentWorkspace MUST work immediately after restart even while agent is sleeping!
	diffWhileSleeping, err := orch2.DiffAgentWorkspace(ctx, agentID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after restart while sleeping: %v", err)
	}
	if diffWhileSleeping.Blocked || len(diffWhileSleeping.Changes) != 3 {
		t.Fatalf("expected 3 changes in diff while sleeping after restart, got blocked=%v changes=%+v",
			diffWhileSleeping.Blocked, diffWhileSleeping.Changes)
	}

	// Turn 4 wakes on Daemon Instance 2 -> creates fresh sandbox sb4, rehydrates from snapBeforeTurn4, sees step1..step3, writes step4!
	currentStep.Store(4)
	if _, err := orch2.Wake(ctx, orchestrator.WakeRequest{AgentID: agentID, Body: "Run step 4"}); err != nil {
		t.Fatalf("Wake(step4): %v", err)
	}
	if err := orch2.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(step4): %v", err)
	}
	waitForCondition(t, 15*time.Second, "step 4 snapshot after daemon restart", func() bool {
		det, err := ds2.GetAgentDetail(agentID)
		return err == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != snapBeforeTurn4
	})
	readResultsMu.Lock()
	step4Seen := readResults[4]
	readResultsMu.Unlock()
	for _, want := range []string{"src/step1.txt", "src/step2.txt", "src/step3.txt"} {
		if !strings.Contains(step4Seen, want) {
			t.Fatalf("turn 4 after daemon restart missing %s; saw %q", want, step4Seen)
		}
	}

	// Promote final combined work across all 4 turns back to host git repo!
	expRes, err := orch2.PromoteAgentWorkspace(ctx, agentID, orchestrator.PromoteWorkspaceReq{
		TargetRef: "promoted/all-four-steps",
	})
	if err != nil {
		t.Fatalf("PromoteAgentWorkspace(all 4 steps): %v", err)
	}
	if len(expRes.Diff.Changes) != 4 {
		t.Fatalf("expected 4 promoted changes across all turns, got %+v", expRes.Diff.Changes)
	}
	for i := 1; i <= 4; i++ {
		out, err := exec.Command("git", "-C", hostRepo, "show", fmt.Sprintf("promoted/all-four-steps:src/step%d.txt", i)).CombinedOutput()
		if err != nil || string(out) != fmt.Sprintf("step-%d-ok\n", i) {
			t.Fatalf("promoted step%d mismatch: err=%v out=%q", i, err, string(out))
		}
	}
}

func TestRemoteFailedSnapshotDegradedPosture(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	remoteProv, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = remoteProv.Close() })

	llm := &scriptedLLMProvider{
		fn: func(_ context.Context, callIdx int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			if callIdx == 0 {
				return provider.GenerateResult{
					Parts: []store.MessagePart{{
						FunctionCall: &store.FunctionCall{
							ID:   "call_write_unsaved",
							Name: "write",
							Args: json.RawMessage(`{"path":"src/unsaved.txt","content":"must not be lost\n"}`),
						},
					}},
				}, nil
			}
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "wrote unsaved file"}}}, nil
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

	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "remote-worktrees"),
		PrivateStoreDir: filepath.Join(tmp, "remote-objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bundleStore.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{
		"remote-worker.toml": remoteWorkerSpecTOML,
	}, nil)

	sink := &eventCollector{}
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bundleStore,
		SpecIndex:           specIdx,
		EventSink:           sink,
		DefaultRemoteDriver: "cloud",
		RemoteIdleTimeout:   time.Millisecond,
		MemoryRootDir:       filepath.Join(tmp, "agent-memory"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: remoteProv, MinIsolation: "I3"},
		},
		RemoteSnapshotHook: func(_ context.Context, _, _ string) error {
			return errors.New("injected zone1 snapshot storage failure")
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
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt_degraded_1",
		Name:    "degraded-worker",
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "Write src/unsaved.txt",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, 15*time.Second, "degraded posture recorded", func() bool {
		det, err := ds.GetAgentDetail("agt_degraded_1")
		return err == nil && det.Agent.Blocked && det.Agent.BlockedKind == "snapshot_failed"
	})

	det, err := ds.GetAgentDetail("agt_degraded_1")
	if err != nil {
		t.Fatalf("GetAgentDetail: %v", err)
	}
	if det.Environment == nil || det.Environment.State != "degraded" || det.Environment.LastSnapshotID != "" {
		t.Fatalf("expected degraded environment with empty last_snapshot_id, got %+v", det.Environment)
	}
	sbID := orch.LiveRemoteSandboxID("agt_degraded_1")
	if sbID == "" || remoteProv.SandboxState(sbID) != sandboxdriver.StateRunning {
		t.Fatalf("sandbox MUST NOT be destroyed on snapshot failure! sbID=%q state=%q", sbID, remoteProv.SandboxState(sbID))
	}

	// Even after another reconcile tick (past RemoteIdleTimeout), idle sleep MUST NOT destroy the degraded sandbox!
	time.Sleep(10 * time.Millisecond)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(post-degraded): %v", err)
	}
	if remoteProv.SandboxState(sbID) != sandboxdriver.StateRunning {
		t.Fatalf("idle sleep MUST NOT destroy degraded sandbox %q; state=%q", sbID, remoteProv.SandboxState(sbID))
	}

	foundFailEv := false
	for _, ev := range sink.Events() {
		if ev.Type == "remote.snapshot_failed" {
			foundFailEv = true
		}
	}
	if !foundFailEv {
		t.Fatalf("expected C6 remote.snapshot_failed event, got %+v", sink.Events())
	}
}

func TestRemoteRetireAgentReapsLiveSandbox(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	driverBin := buildFakeDriverBin(t)
	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	remoteProv, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        driverBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("remote.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = remoteProv.Close() })

	llm := &scriptedLLMProvider{
		fn: func(_ context.Context, _ int, _ provider.GenerateRequest) (provider.GenerateResult, error) {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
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

	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "remote-worktrees"),
		PrivateStoreDir: filepath.Join(tmp, "remote-objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bundleStore.Close(context.Background()) })

	specIdx := initCommittedSpecIndex(t, map[string]string{
		"remote-worker.toml": remoteWorkerSpecTOML,
	}, nil)

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              drv,
		BundleStore:         bundleStore,
		SpecIndex:           specIdx,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(tmp, "agent-memory"),
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{Name: "cloud", Provider: remoteProv, MinIsolation: "I3"},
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
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt_retire_live",
		Name:    "retire-live",
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "say ok",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(live): %v", err)
	}

	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	waitForCondition(t, 15*time.Second, "live remote sandbox created", func() bool {
		return orch.LiveRemoteSandboxID("agt_retire_live") != ""
	})
	sbID := orch.LiveRemoteSandboxID("agt_retire_live")
	if remoteProv.SandboxState(sbID) != sandboxdriver.StateRunning {
		t.Fatalf("expected running sandbox %q before retire, got %q", sbID, remoteProv.SandboxState(sbID))
	}

	// RetireAgent MUST destroy live sandbox cleanly and clear remote_ref.
	retired, err := orch.RetireAgent(ctx, "agt_retire_live", store.RetireRejectIfActive)
	if err != nil {
		t.Fatalf("RetireAgent(live): %v", err)
	}
	if retired.State != store.AgentStateRetired {
		t.Fatalf("expected retired state, got %s", retired.State)
	}
	if orch.LiveRemoteSandboxID("agt_retire_live") != "" {
		t.Fatalf("expected live sandbox tracking cleared after retire")
	}
	if remoteProv.SandboxState(sbID) != sandboxdriver.StateUnknown {
		t.Fatalf("expected live sandbox %q destroyed on driver after retire, got state=%q", sbID, remoteProv.SandboxState(sbID))
	}
	envAfter, err := ds.GetAgentEnvironment("agt_retire_live")
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if envAfter.RemoteRef != "" || envAfter.State != "retired" {
		t.Fatalf("expected cleared remote_ref and state=retired, got %+v", envAfter)
	}

	// Retiring an already-sleeping remote agent (never woken) MUST also succeed cleanly.
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt_retire_sleeping",
		Name:    "retire-sleeping",
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(sleeping): %v", err)
	}
	if _, err := orch.RetireAgent(ctx, "agt_retire_sleeping", store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent(sleeping): %v", err)
	}
}
