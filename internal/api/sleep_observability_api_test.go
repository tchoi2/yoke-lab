package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func TestAgentsAPISleepFields(t *testing.T) {
	ts, cli, mgr := newTestAgentsServer(t)
	ctx := context.Background()
	ds := mgr.DaemonStore()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	leader := orchestrator.NewLeaderElector(ds, orchestrator.LeaderConfig{
		InstanceID: "api-sleep-fields",
		LeaseTTL:   time.Hour,
		Now:        func() time.Time { return now },
	})
	if ok, err := leader.TryAcquire(now); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	fence, ok := leader.Fence()
	if !ok {
		t.Fatal("missing leader fence")
	}

	spawnEnv := func(id string, state store.AgentState) store.Environment {
		t.Helper()
		det, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent: store.Agent{
				ID:      id,
				Name:    id,
				Harness: "yoke-native",
				State:   state,
			},
			WorkDir:         filepath.Join(t.TempDir(), id),
			EnvironmentKind: store.EnvKindRemoteSandbox,
			DriverName:      "cloud",
			IsolationLevel:  "I3",
		}, now)
		if err != nil {
			t.Fatalf("SpawnManagedAgent(%s): %v", id, err)
		}
		return *det.Environment
	}

	// 1. Suspended hot agent with full sleep fields (no active demotion).
	envHot := spawnEnv("agt-hot", store.AgentStateSleeping)
	if _, err := ds.RecordSleepGenerationFenced(fence, envHot.ID,
		store.SleepGeneration{GenerationID: "gen-hot-full-1234567890", Tier: sandboxdriver.SleepTierHot, MintedBy: store.SleepMintedBySuspend},
		store.SleepEnvUpdate{
			SuspendedSnapshotID: "snap-hot-1",
			HeldMemoryBytes:     8 << 20,
			HeldDiskBytes:       16 << 20,
			PlacementKey:        "pk-node-0",
			SandboxID:           "sb-hot-1",
			RemoteRef:           "sb-hot-1",
			BindingState:        "suspended",
		}, nil, now); err != nil {
		t.Fatalf("RecordSleepGenerationFenced(hot): %v", err)
	}

	// 2. Suspended cold agent after policy demotion.
	envCold := spawnEnv("agt-cold", store.AgentStateSleeping)
	if _, err := ds.RecordSleepGenerationFenced(fence, envCold.ID,
		store.SleepGeneration{GenerationID: "gen-cold-1", Tier: sandboxdriver.SleepTierHot, MintedBy: store.SleepMintedBySuspend},
		store.SleepEnvUpdate{
			SuspendedSnapshotID: "snap-cold-1",
			HeldMemoryBytes:     8 << 20,
			HeldDiskBytes:       12 << 20,
			PlacementKey:        "pk-node-1",
			SandboxID:           "sb-cold-1",
			RemoteRef:           "sb-cold-1",
			BindingState:        "suspended",
		}, nil, now); err != nil {
		t.Fatalf("RecordSleepGenerationFenced(cold seed): %v", err)
	}
	if _, _, err := ds.CommitSleepDemotionFenced(fence, envCold.ID, "gen-cold-1",
		store.SleepGeneration{GenerationID: "gen-cold-2-full-abcdef", Tier: sandboxdriver.SleepTierCold, MintedBy: store.SleepMintedByDemote},
		store.SleepEnvUpdate{
			HeldMemoryBytes: 0,
			HeldDiskBytes:   12 << 20,
			PlacementKey:    "pk-node-1",
			DemotionReason:  orchestrator.DemotionReasonPolicy,
		}, true, now.Add(time.Minute)); err != nil {
		t.Fatalf("CommitSleepDemotionFenced(cold): %v", err)
	}

	// 3. Running agent woken from cold sleep, still carrying held_disk_bytes > 0 and last_wake_path.
	envRun := spawnEnv("agt-running", store.AgentStateIdleWarm)
	if _, err := ds.RecordSleepGenerationFenced(fence, envRun.ID,
		store.SleepGeneration{GenerationID: "gen-run-1", Tier: sandboxdriver.SleepTierCold, MintedBy: store.SleepMintedBySuspend},
		store.SleepEnvUpdate{
			SuspendedSnapshotID: "snap-run-1",
			HeldMemoryBytes:     0,
			HeldDiskBytes:       24 << 20,
			PlacementKey:        "pk-node-2",
			SandboxID:           "sb-run-1",
			RemoteRef:           "sb-run-1",
			BindingState:        "suspended",
		}, nil, now); err != nil {
		t.Fatalf("RecordSleepGenerationFenced(run): %v", err)
	}
	if _, _, err := ds.ConsumeSleepGenerationFenced(fence, envRun.ID, "gen-run-1", nil, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("ConsumeSleepGenerationFenced(run): %v", err)
	}
	if err := ds.FinishSleepWakeFenced(fence, envRun.ID, orchestrator.WakePathCold,
		store.SleepHeld{
			MemoryBytes:  0,
			DiskBytes:    24 << 20,
			PlacementKey: "pk-node-2",
		}, now.Add(3*time.Minute)); err != nil {
		t.Fatalf("FinishSleepWakeFenced(run): %v", err)
	}
	if err := ds.UpdateEnvironmentBindingFenced(fence, envRun.ID, "sb-run-1", "sb-run-1", "running", "", now.Add(3*time.Minute)); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced(run): %v", err)
	}

	// Check GET /v1/agents (default list projection) returns environment sleep fields for all 3.
	listed, err := cli.ListAgents(ctx, store.AgentFilter{})
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	byID := make(map[string]store.Agent, len(listed))
	for _, a := range listed {
		byID[a.ID] = a
	}

	checkHotEnv := func(where string, env *store.Environment) {
		t.Helper()
		if env == nil {
			t.Fatalf("%s: expected Environment != nil", where)
		}
		if env.SleepTier != "hot" || env.FilesystemGenerationID != "gen-hot-full-1234567890" ||
			env.HeldMemoryBytes != 8<<20 || env.HeldDiskBytes != 16<<20 ||
			env.PlacementKey != "pk-node-0" || env.Demotion != nil {
			t.Fatalf("%s: unexpected hot env: %+v", where, env)
		}
	}
	checkColdEnv := func(where string, env *store.Environment) {
		t.Helper()
		if env == nil {
			t.Fatalf("%s: expected Environment != nil", where)
		}
		if env.SleepTier != "cold" || env.FilesystemGenerationID != "gen-cold-2-full-abcdef" ||
			env.HeldMemoryBytes != 0 || env.HeldDiskBytes != 12<<20 ||
			env.PlacementKey != "pk-node-1" || env.DemotionReason != "policy" || env.Demotion != nil {
			t.Fatalf("%s: unexpected cold env: %+v", where, env)
		}
	}
	checkRunEnv := func(where string, env *store.Environment) {
		t.Helper()
		if env == nil {
			t.Fatalf("%s: expected Environment != nil", where)
		}
		if env.State != "running" || env.SleepTier != "" || env.FilesystemGenerationID != "" ||
			env.HeldDiskBytes != 24<<20 || env.LastWakePath != "cold_wake" ||
			env.PlacementKey != "pk-node-2" || env.Demotion != nil {
			t.Fatalf("%s: unexpected running env: %+v", where, env)
		}
	}

	checkHotEnv("GET /v1/agents hot", byID["agt-hot"].Environment)
	checkColdEnv("GET /v1/agents cold", byID["agt-cold"].Environment)
	checkRunEnv("GET /v1/agents running", byID["agt-running"].Environment)

	// Check GET /v1/agents?details=1.
	resp, err := http.Get(ts.URL + "/v1/agents?details=1")
	if err != nil {
		t.Fatalf("GET /v1/agents?details=1: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/agents?details=1 status=%d", resp.StatusCode)
	}
	var details []store.AgentDetail
	if err := json.NewDecoder(resp.Body).Decode(&details); err != nil {
		t.Fatalf("decode details: %v", err)
	}
	detByID := make(map[string]store.AgentDetail, len(details))
	for _, d := range details {
		if d.Agent.Environment != nil {
			t.Fatalf("AgentDetail.Agent.Environment should be nil (no duplication): %+v", d.Agent.Environment)
		}
		detByID[d.Agent.ID] = d
	}
	checkHotEnv("GET /v1/agents?details=1 hot", detByID["agt-hot"].Environment)
	checkColdEnv("GET /v1/agents?details=1 cold", detByID["agt-cold"].Environment)
	checkRunEnv("GET /v1/agents?details=1 running", detByID["agt-running"].Environment)

	// Check GET /v1/agents/{id}.
	dHot, err := cli.GetAgent(ctx, "agt-hot")
	if err != nil {
		t.Fatalf("GetAgent(agt-hot): %v", err)
	}
	checkHotEnv("GET /v1/agents/agt-hot", dHot.Environment)

	dCold, err := cli.GetAgent(ctx, "agt-cold")
	if err != nil {
		t.Fatalf("GetAgent(agt-cold): %v", err)
	}
	checkColdEnv("GET /v1/agents/agt-cold", dCold.Environment)

	dRun, err := cli.GetAgent(ctx, "agt-running")
	if err != nil {
		t.Fatalf("GetAgent(agt-running): %v", err)
	}
	checkRunEnv("GET /v1/agents/agt-running", dRun.Environment)

	// Check raw JSON on GET /v1/status omits "sleep" when tiered sleep is disabled.
	stResp, err := http.Get(ts.URL + "/v1/status")
	if err != nil {
		t.Fatalf("GET /v1/status: %v", err)
	}
	defer stResp.Body.Close()
	var stMap map[string]any
	if err := json.NewDecoder(stResp.Body).Decode(&stMap); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if _, hasSleep := stMap["sleep"]; hasSleep {
		t.Fatalf("expected /v1/status to omit sleep when tiered sleep is disabled, got %v", stMap["sleep"])
	}
}

// gatingSleepDriver wraps fakedriver.Driver so tests can deterministically pause
// a demotion suspend RPC mid-flight and inspect /v1/agents and /v1/status while
// demotion.state == "in_progress".
type gatingSleepDriver struct {
	*fakedriver.Driver
	mu          sync.Mutex
	gateDemote  bool
	enteredCh   chan struct{}
	releaseCh   chan struct{}
	enteredOnce sync.Once
}

func (g *gatingSleepDriver) SuspendSandbox(ctx context.Context, req sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	g.mu.Lock()
	gate := g.gateDemote && req.ExpectedFilesystemGenerationID != ""
	entered := g.enteredCh
	release := g.releaseCh
	g.mu.Unlock()
	if gate {
		g.enteredOnce.Do(func() {
			if entered != nil {
				close(entered)
			}
		})
		select {
		case <-release:
		case <-ctx.Done():
			return sandboxdriver.SuspendSandboxResp{}, ctx.Err()
		}
	}
	return g.Driver.SuspendSandbox(ctx, req)
}

type apiSleepHarness struct {
	ds       *store.DaemonStore
	mgr      *sessionmanager.Manager
	orch     *orchestrator.Orchestrator
	srv      *Server
	ts       *httptest.Server
	cli      *Client
	drv      *gatingSleepDriver
	faultDir string
	nowMu    sync.Mutex
	nowVal   time.Time
}

func (h *apiSleepHarness) now() time.Time {
	h.nowMu.Lock()
	defer h.nowMu.Unlock()
	return h.nowVal
}

func (h *apiSleepHarness) advance(d time.Duration) {
	h.nowMu.Lock()
	h.nowVal = h.nowVal.Add(d)
	h.nowMu.Unlock()
}

type apiSleepLLM struct{}

func (apiSleepLLM) ContextWindow(string) int { return 1_000_000 }
func (apiSleepLLM) GenerateStream(_ context.Context, req provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
	last := req.Messages[len(req.Messages)-1]
	for _, part := range last.Parts {
		if part.FunctionResponse != nil {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "turn complete"}}}, nil
		}
	}
	args, _ := json.Marshal(map[string]string{"command": "echo ok"})
	return provider.GenerateResult{Parts: []store.MessagePart{{
		FunctionCall: &store.FunctionCall{ID: "call-1", Name: "bash", Args: args},
	}}}, nil
}

func newAPISleepHarness(t *testing.T, coldAfter time.Duration, hotMaxBytes int64) *apiSleepHarness {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	faultDir := filepath.Join(tmp, "faults")
	if err := os.MkdirAll(faultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	specsDir := filepath.Join(tmp, "specs")
	if err := os.MkdirAll(specsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	specTOML := `api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "sleep-worker"
[execution]
harnesses = ["yoke-native"]
min_isolation = "I3"
may_spawn = false
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`
	if err := os.WriteFile(filepath.Join(specsDir, "sleep-worker.toml"), []byte(specTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	initSleepTestGitRepo(t, specsDir)

	h := &apiSleepHarness{
		faultDir: faultDir,
		nowVal:   time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC),
	}

	fcfg := fakedriver.DefaultConfig()
	fcfg.IsolationLevels = []string{"I3", "I4"}
	fcfg.SleepTiers = []string{"hot", "cold"}
	fcfg.SleepDemoteWithoutResume = true
	fcfg.SleepFSCKRecovery = true
	fcfg.SleepMemoryBytes = 8 << 20
	fcfg.SleepPlacementKeys = 2
	fcfg.SleepFaultDir = faultDir
	baseDrv, err := fakedriver.New(fcfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	h.drv = &gatingSleepDriver{Driver: baseDrv}

	srvCtx, srvCancel := context.WithCancel(context.Background())
	rpcSrv := sandboxdriver.NewServer(h.drv)
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = rpcSrv.Serve(srvCtx, c2sR, s2cW)
		_ = s2cW.Close()
	}()
	rpcCli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		srvCancel()
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	remProv, err := remote.NewProviderWithClient(remote.Config{
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     time.Hour,
	}, rpcCli)
	if err != nil {
		_ = rpcCli.Close()
		srvCancel()
		<-srvDone
		t.Fatalf("NewProviderWithClient: %v", err)
	}

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specsDir
	cfg.Model = "test-model"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	h.ds = ds

	mgr, err := sessionmanager.New(cfg, ds, apiSleepLLM{})
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	h.mgr = mgr

	adp, err := native.New(native.Config{
		Store:       ds,
		Provider:    apiSleepLLM{},
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
		Now:         h.now,
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: h.now},
		Now:             h.now,
	})
	bs.SetPersistSnapshots(true)

	specIdx, err := spec.NewIndex(specsDir)
	if err != nil {
		t.Fatalf("spec.NewIndex: %v", err)
	}
	allowFSCK := true
	orch, err := orchestrator.New(orchestrator.Config{
		Store:                  ds,
		Driver:                 orchestrator.NewLocalPlacementDriver(ds, tmp, adp),
		BundleStore:            bs,
		SpecIndex:              specIdx,
		DefaultRemoteDriver:    "cloud",
		RemoteIdleTimeout:      2 * time.Minute,
		MemoryRootDir:          filepath.Join(tmp, "mem"),
		TickInterval:           15 * time.Millisecond,
		Leader:                 orchestrator.LeaderConfig{InstanceID: "api-sleep-test", LeaseTTL: time.Hour, Now: h.now},
		RemoteDrivers:          []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: remProv, MinIsolation: "I3"}},
		SleepTiers:             []string{"hot", "cold"},
		SleepResumeTimeout:     15 * time.Second,
		SleepAllowFSCKRecovery: &allowFSCK,
		SleepColdAfter:         coldAfter,
		SleepHotMaxBytes:       hotMaxBytes,
		SleepDemoteTimeout:     15 * time.Second,
		DisableOrphanScan:      true,
		Now:                    h.now,
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	h.orch = orch
	if ok, err := orch.Leader().TryAcquire(h.now()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	srv := NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	h.srv = srv
	h.ts = httptest.NewServer(srv.Handler())
	h.cli = NewRemoteClient(h.ts.URL, "")

	t.Cleanup(func() {
		h.ts.Close()
		orch.Stop()
		_ = adp.Close()
		_ = bs.Close(context.Background())
		_ = remProv.Close()
		_ = rpcCli.Close()
		srvCancel()
		_ = c2sW.Close()
		_ = s2cW.Close()
		<-srvDone
		mgr.Close()
		_ = ds.Close()
	})
	return h
}

func initSleepTestGitRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("seed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "Test"},
		{"add", "."},
		{"commit", "-m", "init"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
}

func (h *apiSleepHarness) runTurn(t *testing.T, ctx context.Context, agentID string, first bool, body string) {
	t.Helper()
	if first {
		workDir := filepath.Join(t.TempDir(), "src-"+agentID)
		initSleepTestGitRepo(t, workDir)
		if _, err := h.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			ID:         agentID,
			Name:       agentID,
			SpecRef:    "sleep-worker",
			Harness:    "yoke-native",
			WorkDir:    workDir,
			Remote:     true,
			DriverName: "cloud",
			Prompt:     body,
		}); err != nil {
			t.Fatalf("SpawnManagedAgent(%s): %v", agentID, err)
		}
	} else {
		if _, err := h.orch.Wake(ctx, orchestrator.WakeRequest{
			AgentID:  agentID,
			Body:     body,
			SenderID: "test",
		}); err != nil {
			t.Fatalf("Wake(%s): %v", agentID, err)
		}
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		_ = h.orch.ReconcileOnce(ctx)
		agt, err := h.ds.GetAgent(agentID)
		if err == nil && (agt.State == store.AgentStateIdleWarm || agt.State == store.AgentStateIdle) {
			tasks, _ := h.ds.ListTasks(store.TaskFilter{AgentID: agentID, Limit: 20})
			allDone := len(tasks) > 0
			for _, tk := range tasks {
				if tk.Status == store.TaskStatusQueued || tk.Status == store.TaskStatusRunning {
					allDone = false
					break
				}
			}
			if allDone {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	agt, _ := h.ds.GetAgent(agentID)
	t.Fatalf("turn did not finish for %s (state=%s blocked=%v kind=%s)", agentID, agt.State, agt.Blocked, agt.BlockedKind)
}

func (h *apiSleepHarness) sleepAgent(t *testing.T, ctx context.Context, agentID string) store.Environment {
	t.Helper()
	h.advance(5 * time.Minute)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		_ = h.orch.ReconcileOnce(ctx)
		env, err := h.ds.GetAgentEnvironment(agentID)
		if err == nil && env.State == "suspended" && env.SleepTier != "" {
			return env
		}
		time.Sleep(15 * time.Millisecond)
	}
	env, _ := h.ds.GetAgentEnvironment(agentID)
	t.Fatalf("agent %s did not enter suspended sleep tier (env=%+v)", agentID, env)
	return env
}

func (h *apiSleepHarness) injectFault(t *testing.T, sandboxID, kind string) {
	t.Helper()
	if err := h.drv.Driver.InjectSleepFault(sandboxID, fakedriver.SleepFault{Kind: kind}); err != nil {
		t.Fatalf("InjectSleepFault(%s, %s): %v", sandboxID, kind, err)
	}
}

func TestStatusAPISleepBlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	const hotCap = int64(64 << 20)
	h := newAPISleepHarness(t, 0, hotCap)

	// 1. Turn 1 + idle sleep -> hot tier on placement bucket, check /v1/status placements.
	h.runTurn(t, ctx, "agt-metrics", true, "turn 1")
	env1 := h.sleepAgent(t, ctx, "agt-metrics")
	if env1.SleepTier != "hot" {
		t.Fatalf("expected hot sleep tier, got %q", env1.SleepTier)
	}

	st1, err := h.cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status(1): %v", err)
	}
	if st1.Sleep == nil {
		t.Fatal("expected /v1/status sleep block to be present")
	}
	if len(st1.Sleep.TiersEnabled) != 2 || st1.Sleep.TiersEnabled[0] != "hot" || st1.Sleep.TiersEnabled[1] != "cold" {
		t.Fatalf("unexpected tiers_enabled: %+v", st1.Sleep.TiersEnabled)
	}
	if len(st1.Sleep.Placements) != 1 || st1.Sleep.Placements[0].PlacementKey != env1.PlacementKey ||
		st1.Sleep.Placements[0].HotCount != 1 || st1.Sleep.Placements[0].HotHeldMemoryBytes != 8<<20 ||
		st1.Sleep.Placements[0].HotCapBytes != hotCap {
		t.Fatalf("unexpected placements while hot: %+v (env.PlacementKey=%q)", st1.Sleep.Placements, env1.PlacementKey)
	}

	// 2. Wake from hot -> hot_wake counter increments.
	h.runTurn(t, ctx, "agt-metrics", false, "turn 2 hot wake")
	env2 := h.sleepAgent(t, ctx, "agt-metrics")

	// 3. Fault "state_unclean" -> unclean_recovered counter increments.
	h.injectFault(t, env2.SandboxID, fakedriver.SleepFaultStateUnclean)
	h.runTurn(t, ctx, "agt-metrics", false, "turn 3 unclean")
	env3 := h.sleepAgent(t, ctx, "agt-metrics")

	// 4. Fault "state_lost" -> rehydrate_fallback counter increments.
	h.injectFault(t, env3.SandboxID, fakedriver.SleepFaultStateLost)
	h.runTurn(t, ctx, "agt-metrics", false, "turn 4 fallback")
	env4 := h.sleepAgent(t, ctx, "agt-metrics")

	// 5. Demote hot->cold directly on driver and commit via store so next wake is cold_wake.
	fence, ok := h.orch.Leader().Fence()
	if !ok {
		t.Fatal("missing leader fence")
	}
	demResp, err := h.drv.Driver.SuspendSandbox(ctx, sandboxdriver.SuspendSandboxReq{
		SandboxID:                      env4.SandboxID,
		Tier:                           sandboxdriver.SleepTierCold,
		ExpectedFilesystemGenerationID: env4.FilesystemGenerationID,
	})
	if err != nil {
		t.Fatalf("demote to cold: %v", err)
	}
	if _, _, err := h.ds.CommitSleepDemotionFenced(fence, env4.ID, env4.FilesystemGenerationID,
		store.SleepGeneration{GenerationID: demResp.FilesystemGenerationID, Tier: sandboxdriver.SleepTierCold, MintedBy: store.SleepMintedByDemote},
		store.SleepEnvUpdate{
			HeldMemoryBytes: demResp.HeldMemoryBytes,
			HeldDiskBytes:   demResp.HeldDiskBytes,
			PlacementKey:    demResp.PlacementKey,
			DemotionReason:  orchestrator.DemotionReasonPolicy,
		}, true, h.now()); err != nil {
		t.Fatalf("CommitSleepDemotionFenced: %v", err)
	}
	h.runTurn(t, ctx, "agt-metrics", false, "turn 5 cold wake")

	stFinal, err := h.cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status(final): %v", err)
	}
	if stFinal.Sleep == nil {
		t.Fatal("expected sleep block on final status")
	}
	wp := stFinal.Sleep.WakePaths
	if wp.HotWake != 1 || wp.WarmWake != 0 || wp.ColdWake != 1 || wp.RehydrateFallback != 1 || wp.UncleanRecovered != 1 {
		t.Fatalf("unexpected wake_paths counts: %+v (want hot=1 warm=0 cold=1 fallback=1 unclean=1)", wp)
	}
	if len(stFinal.Sleep.Placements) != 0 {
		t.Fatalf("expected 0 hot placements after waking to running, got %+v", stFinal.Sleep.Placements)
	}
}

func TestAgentsAPIDemotionInProgress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	const hotCap = int64(64 << 20)
	h := newAPISleepHarness(t, 10*time.Minute, hotCap)

	h.runTurn(t, ctx, "agt-demote", true, "turn 1")
	envHot := h.sleepAgent(t, ctx, "agt-demote")
	if envHot.SleepTier != "hot" {
		t.Fatalf("expected hot tier, got %q", envHot.SleepTier)
	}
	oldGen := envHot.FilesystemGenerationID

	// Pause the driver's demotion RPC mid-flight so we can observe demotion.state="in_progress".
	h.drv.mu.Lock()
	h.drv.gateDemote = true
	h.drv.enteredCh = make(chan struct{})
	h.drv.releaseCh = make(chan struct{})
	h.drv.mu.Unlock()

	h.advance(15 * time.Minute)
	_ = h.orch.ReconcileOnce(ctx)

	select {
	case <-h.drv.enteredCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for policy demotion RPC to start")
	}

	// While demotion is in progress, BOTH /v1/agents/{id} and /v1/agents must report
	// sleep_tier="hot" and demotion={state:"in_progress", target_tier:"cold", reason:"policy", started_at:...}.
	detMid, err := h.cli.GetAgent(ctx, "agt-demote")
	if err != nil {
		t.Fatalf("GetAgent(mid-demotion): %v", err)
	}
	if detMid.Environment == nil || detMid.Environment.SleepTier != "hot" || detMid.Environment.FilesystemGenerationID != oldGen {
		t.Fatalf("unexpected env during demotion: %+v", detMid.Environment)
	}
	if detMid.Environment.Demotion == nil || detMid.Environment.Demotion.State != "in_progress" ||
		detMid.Environment.Demotion.TargetTier != "cold" || detMid.Environment.Demotion.Reason != "policy" ||
		detMid.Environment.Demotion.StartedAt == "" {
		t.Fatalf("expected in_progress demotion on /v1/agents/{id}, got %+v", detMid.Environment.Demotion)
	}

	listMid, err := h.cli.ListAgents(ctx, store.AgentFilter{})
	if err != nil || len(listMid) != 1 || listMid[0].Environment == nil || listMid[0].Environment.Demotion == nil ||
		listMid[0].Environment.Demotion.State != "in_progress" || listMid[0].Environment.Demotion.TargetTier != "cold" {
		t.Fatalf("expected in_progress demotion on /v1/agents, got %+v err=%v", listMid, err)
	}

	// /v1/status must still count the demoting sandbox at hot until commit (R5).
	stMid, err := h.cli.Status(ctx)
	if err != nil || stMid.Sleep == nil || len(stMid.Sleep.Placements) != 1 || stMid.Sleep.Placements[0].HotCount != 1 {
		t.Fatalf("expected hot_count=1 during in_progress demotion, got %+v err=%v", stMid.Sleep, err)
	}

	// Release demotion RPC and wait for commit.
	close(h.drv.releaseCh)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		detAfter, gerr := h.cli.GetAgent(ctx, "agt-demote")
		if gerr == nil && detAfter.Environment != nil && detAfter.Environment.SleepTier == "cold" {
			if detAfter.Environment.Demotion != nil {
				t.Fatalf("expected demotion cleared after commit, got %+v", detAfter.Environment.Demotion)
			}
			if detAfter.Environment.DemotionReason != "policy" || detAfter.Environment.FilesystemGenerationID == oldGen {
				t.Fatalf("unexpected committed cold env: %+v", detAfter.Environment)
			}
			// Verify raw JSON omits "demotion" once committed.
			resp, rerr := http.Get(h.ts.URL + "/v1/agents/agt-demote")
			if rerr != nil {
				t.Fatalf("GET raw agent: %v", rerr)
			}
			var raw struct {
				Environment map[string]any `json:"environment"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&raw)
			_ = resp.Body.Close()
			if _, present := raw.Environment["demotion"]; present {
				t.Fatalf("expected raw JSON to omit demotion after commit, got %v", raw.Environment["demotion"])
			}
			stAfter, serr := h.cli.Status(ctx)
			if serr != nil || stAfter.Sleep == nil || len(stAfter.Sleep.Placements) != 0 {
				t.Fatalf("expected 0 hot placements after commit to cold, got %+v err=%v", stAfter.Sleep, serr)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	detFinal, _ := h.cli.GetAgent(ctx, "agt-demote")
	t.Fatalf("demotion did not commit in time: env=%+v", detFinal.Environment)
}

var _ = fmt.Sprintf
