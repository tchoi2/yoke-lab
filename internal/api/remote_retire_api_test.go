package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/adapter/native"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/orchestrator"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sandbox/remote"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
)

type staticRetireLLM struct{}

func (staticRetireLLM) Name() string             { return "static-retire-llm" }
func (staticRetireLLM) ContextWindow(string) int { return 64000 }
func (staticRetireLLM) Generate(_ context.Context, _ provider.GenerateRequest) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "done"}}}, nil
}
func (s staticRetireLLM) GenerateStream(ctx context.Context, req provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
	return s.Generate(ctx, req)
}

func runGitAPI(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
}

// TestHTTPRetireRemoteAgentCleansUpSnapshotsStrictlyAfterCommit pins Partial #7:
// the production HTTP endpoint POST /v1/agents/{id}/retire routes through the exact same
// post-commit cleanup path as Orchestrator.RetireAgent:
//   - when retire is rejected (409 ErrActiveChildren), Zone 1 object store, shadow worktree,
//     and manifest remain intact;
//   - once HTTP retire commits (200 OK), Zone 1 object store, shadow worktree, and manifest
//     are all deleted and the remote environment is marked retired.
func TestHTTPRetireRemoteAgentCleansUpSnapshotsStrictlyAfterCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tmp := t.TempDir()
	driverBin := filepath.Join(tmp, "tawl-fake-sandbox-driver")
	buildCmd := exec.Command("go", "build", "-o", driverBin, "../../cmd/tawl-fake-sandbox-driver")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver: %v\n%s", err, string(out))
	}

	// Create a committed spec repo for SpecIndex.
	specRepo := filepath.Join(tmp, "specs-repo")
	specDir := filepath.Join(specRepo, ".tawl", "agents")
	if err := os.MkdirAll(specDir, 0o755); err != nil {
		t.Fatalf("mkdir specs: %v", err)
	}
	specTOML := `api_version = "fabric.tawl/v1"
kind = "AgentSpec"

[metadata]
name = "remote-parent"

[execution]
harnesses = ["tawl-native"]
min_isolation = "I3"
may_spawn = true
max_depth = 2
`
	if err := os.WriteFile(filepath.Join(specDir, "remote-parent.toml"), []byte(specTOML), 0o644); err != nil {
		t.Fatalf("write spec: %v", err)
	}
	runGitAPI(t, specRepo, "init", "-q")
	runGitAPI(t, specRepo, "add", ".")
	runGitAPI(t, specRepo, "commit", "-q", "-m", "add spec")

	t.Setenv("TAWL_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SpecsDir = specDir
	cfg.Model = "test-model"
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, staticRetireLLM{})
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)
	specIdx := mgr.SpecIndex()

	// Host git repo for remote placement.
	hostRepo := filepath.Join(tmp, "host-repo")
	if err := os.MkdirAll(hostRepo, 0o755); err != nil {
		t.Fatalf("mkdir hostRepo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(hostRepo, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGitAPI(t, hostRepo, "init", "-q")
	runGitAPI(t, hostRepo, "add", ".")
	runGitAPI(t, hostRepo, "commit", "-q", "-m", "init")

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

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    staticRetireLLM{},
		BaseConfig:  cfg,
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

	srv := NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cli := NewRemoteClient(ts.URL, "")

	const parentID = "agt_api_retire_parent"
	const childID = "agt_api_retire_child"
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      parentID,
		SpecRef: "remote-parent",
		WorkDir: hostRepo,
		Prompt:  "Turn 1",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(parent): %v", err)
	}
	if _, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:       childID,
		ParentID: parentID,
		SpecRef:  "remote-parent",
		WorkDir:  hostRepo,
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(child): %v", err)
	}

	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		det, derr := ds.GetAgentDetail(parentID)
		if derr == nil && det.Agent.State == store.AgentStateIdleWarm && det.Environment != nil && det.Environment.LastSnapshotID != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	envBefore, err := ds.GetAgentEnvironment(parentID)
	if err != nil || envBefore.LastSnapshotID == "" {
		t.Fatalf("expected verified snapshot before HTTP retire, got env=%+v err=%v", envBefore, err)
	}
	manifestPath := filepath.Join(privDir, envBefore.WorkspaceID+".manifest.json")
	shadowPath := filepath.Join(shadowDir, envBefore.WorkspaceID)
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("expected manifest %q before retire: %v", manifestPath, err)
	}
	privMatches, _ := filepath.Glob(filepath.Join(privDir, envBefore.WorkspaceID+"-*"))
	if len(privMatches) == 0 {
		t.Fatalf("expected Zone 1 private object store dir under %s before retire", privDir)
	}

	// 1. Production HTTP POST /v1/agents/{parent}/retire with reject_if_active MUST fail (409)
	// and MUST NOT delete manifest, shadow worktree, or Zone 1 private object store!
	if _, err := cli.RetireAgent(ctx, parentID, store.RetireRejectIfActive); err == nil || !strings.Contains(err.Error(), "active children") {
		t.Fatalf("expected active-children conflict on reject_if_active, got %v", err)
	}
	if err := bs.VerifySnapshot(ctx, envBefore.WorkspaceID, envBefore.LastSnapshotID); err != nil {
		t.Fatalf("rejected HTTP retire deleted/corrupted Zone 1 snapshot: %v", err)
	}
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("rejected HTTP retire deleted manifest: %v", err)
	}

	// 2. Production HTTP POST /v1/agents/{parent}/retire with cascade MUST succeed (200)
	// AND delete Zone 1 private object store, shadow worktree, and manifest strictly after commit!
	retired, err := cli.RetireAgent(ctx, parentID, store.RetireCascade)
	if err != nil {
		t.Fatalf("HTTP RetireAgent(cascade): %v", err)
	}
	if retired.State != store.AgentStateRetired {
		t.Fatalf("expected retired state, got %+v", retired)
	}

	if _, err := os.Stat(manifestPath); !os.IsNotExist(err) {
		t.Fatalf("expected manifest %q deleted after HTTP retire, stat err=%v", manifestPath, err)
	}
	if _, err := os.Stat(shadowPath); !os.IsNotExist(err) {
		t.Fatalf("expected shadow worktree %q deleted after HTTP retire, stat err=%v", shadowPath, err)
	}
	privAfter, _ := filepath.Glob(filepath.Join(privDir, envBefore.WorkspaceID+"-*"))
	if len(privAfter) != 0 {
		t.Fatalf("expected Zone 1 private object store deleted after HTTP retire, remaining=%v", privAfter)
	}
	if bs.HasSnapshot(envBefore.WorkspaceID, envBefore.LastSnapshotID) {
		t.Fatalf("expected HasSnapshot == false after HTTP retire cleanup")
	}

	envAfter, err := ds.GetAgentEnvironment(parentID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment(after): %v", err)
	}
	if envAfter.State != "retired" || envAfter.RemoteRef != "" || envAfter.SandboxID != "" {
		b, _ := json.Marshal(envAfter)
		t.Fatalf("expected remote env marked retired with cleared refs after HTTP retire, got %s", string(b))
	}
}
