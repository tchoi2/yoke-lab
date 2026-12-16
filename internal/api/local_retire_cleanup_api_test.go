package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sessionbundle"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func TestHTTPRetireLocalAgentCleansUpPersistedWorkspaceStore(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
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

	initLocalRepo := func(name string) string {
		repo := filepath.Join(tmp, name)
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello "+name+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitAPI(t, repo, "init", "-q")
		runGitAPI(t, repo, "add", ".")
		runGitAPI(t, repo, "commit", "-q", "-m", "init")
		return repo
	}

	repoTarget := initLocalRepo("local-target")
	repoSibling := initLocalRepo("local-sibling")
	privDir := filepath.Join(tmp, "workspace-objects")

	// Seed persisted manifests and private object stores from a prior daemon run (cold restart).
	lease1, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "api-local-d1", "orchestrator", time.Minute, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	fence1 := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: lease1.HolderID, FenceToken: lease1.FenceToken}
	now := time.Now().UTC()
	limits := store.SpawnGuardrailLimits{ParentMaySpawn: true, MaxSpawnsPerMin: 20}

	detTarget, err := ds.SpawnManagedAgent(fence1, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: "agt_api_loc_target", Name: "api-loc-target", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
		WorkDir:         repoTarget,
		EnvironmentKind: store.EnvKindLocalDir,
		IsolationLevel:  "I2",
		Guardrails:      limits,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	detChild, err := ds.SpawnManagedAgent(fence1, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: "agt_api_loc_child", Name: "api-loc-child", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
		ParentID:        detTarget.Agent.ID,
		WorkDir:         repoTarget,
		EnvironmentKind: store.EnvKindLocalDir,
		IsolationLevel:  "I2",
		Guardrails:      limits,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	detSibling, err := ds.SpawnManagedAgent(fence1, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: "agt_api_loc_sibling", Name: "api-loc-sibling", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping},
		WorkDir:         repoSibling,
		EnvironmentKind: store.EnvKindLocalDir,
		IsolationLevel:  "I2",
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	ws1 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	ws1.SetPersistSnapshots(true)
	for _, pair := range []struct {
		det  store.AgentDetail
		repo string
	}{{detTarget, repoTarget}, {detChild, repoTarget}, {detSibling, repoSibling}} {
		if _, merr := ws1.Materialize(ctx, workspace.MaterializeReq{
			WorkspaceID:    pair.det.Environment.WorkspaceID,
			EnvID:          pair.det.Environment.ID,
			RepoPath:       pair.repo,
			WorktreePath:   pair.repo,
			AttachExisting: true,
			Policy:         workspace.PathPolicy{RWPaths: []string{"**"}},
			Fence:          workspace.FromLeaderFence(fence1),
		}); merr != nil {
			t.Fatalf("Materialize(%s): %v", pair.det.Agent.ID, merr)
		}
	}
	if err := ws1.Close(ctx); err != nil {
		t.Fatalf("ws1.Close: %v", err)
	}
	_ = ds.ExpireStaleLeaderLease()

	// Daemon 2 starts with a cold GitWorktreeStore.
	ws2 := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	ws2.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = ws2.Close(context.Background()) })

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
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)

	orch, err := orchestrator.New(orchestrator.Config{
		Store:          ds,
		Driver:         drv,
		WorkspaceStore: ws2,
		Leader:         orchestrator.LeaderConfig{InstanceID: "api-local-d2", LeaseTTL: time.Minute},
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

	targetManifest := filepath.Join(privDir, detTarget.Environment.WorkspaceID+".manifest.json")
	childManifest := filepath.Join(privDir, detChild.Environment.WorkspaceID+".manifest.json")
	siblingManifest := filepath.Join(privDir, detSibling.Environment.WorkspaceID+".manifest.json")

	// 1. Rejected HTTP retire (409 active children) MUST leave persisted local stores intact.
	if _, err := cli.RetireAgent(ctx, detTarget.Agent.ID, store.RetireRejectIfActive); err == nil || !strings.Contains(err.Error(), "active children") {
		t.Fatalf("expected active-children conflict on reject_if_active, got %v", err)
	}
	if _, err := os.Stat(targetManifest); err != nil {
		t.Fatalf("rejected HTTP retire deleted target manifest: %v", err)
	}

	// 2. Committed HTTP cascade retire MUST clean target + child stores while preserving sibling and local git repo.
	retired, err := cli.RetireAgent(ctx, detTarget.Agent.ID, store.RetireCascade)
	if err != nil {
		t.Fatalf("HTTP RetireAgent(cascade): %v", err)
	}
	if retired.State != store.AgentStateRetired {
		t.Fatalf("expected retired state, got %+v", retired)
	}
	for _, wsID := range []string{detTarget.Environment.WorkspaceID, detChild.Environment.WorkspaceID} {
		if _, err := os.Stat(filepath.Join(privDir, wsID+".manifest.json")); !os.IsNotExist(err) {
			t.Fatalf("expected manifest for %s removed, stat err=%v", wsID, err)
		}
		if matches, _ := filepath.Glob(filepath.Join(privDir, wsID+"-*")); len(matches) != 0 {
			t.Fatalf("expected private store dir for %s removed, remaining=%v", wsID, matches)
		}
	}
	if _, err := os.Stat(childManifest); !os.IsNotExist(err) {
		t.Fatalf("expected child manifest removed, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(repoTarget, "README.md")); err != nil {
		t.Fatalf("attached local git worktree must remain intact on disk: %v", err)
	}
	if _, err := os.Stat(siblingManifest); err != nil {
		t.Fatalf("sibling manifest must remain intact: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(privDir, detSibling.Environment.WorkspaceID+"-*")); len(matches) != 1 {
		t.Fatalf("sibling private store dir must remain intact, got %v", matches)
	}
}

func TestHTTPExportRetiredLocalAgentClearErrorAndNoWorkspace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	sockDir := filepath.Join(tmp, "s")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.SocketPath = filepath.Join(sockDir, "d.sock")
	cfg.AuthToken = "retired-export-tok-123456"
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

	repo := filepath.Join(tmp, "retired-export-repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello export\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitAPI(t, repo, "init", "-q")
	runGitAPI(t, repo, "add", ".")
	runGitAPI(t, repo, "commit", "-q", "-m", "init")

	privDir := filepath.Join(tmp, "workspace-objects")
	ws := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	ws.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = ws.Close(context.Background()) })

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

	orch, err := orchestrator.New(orchestrator.Config{
		Store:          ds,
		Driver:         orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp),
		WorkspaceStore: ws,
		Leader:         orchestrator.LeaderConfig{InstanceID: "api-retire-export", LeaseTTL: time.Minute},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })
	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	fence, _ := orch.Leader().Fence()

	srv := NewServer(mgr, cfg.SocketPath)
	srv.SetAuthToken(cfg.AuthToken)
	srv.SetOrchestrator(orch)
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	cli := NewClient(cfg.SocketPath)

	// Create a yoke-native session + settled turn 1.
	meta, err := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
		ID:    "agt_retired_export",
		Title: "Retired Export Test",
		Cwd:   repo,
		Model: "test-model",
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := cli.Submit(ctx, meta.ID, store.DeliveryFollowUp, "cli", "hello turn 1"); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	waitSessionSettled(t, cli, meta.ID, 1)

	// Materialize a Zone 1 snapshot and record a turn-1 checkpoint for the agent.
	det, err := ds.GetAgentDetail(meta.ID)
	if err != nil || det.Environment == nil {
		t.Fatalf("GetAgentDetail: det=%+v err=%v", det, err)
	}
	mh, err := ws.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID:    det.Environment.WorkspaceID,
		EnvID:          det.Environment.ID,
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         workspace.PathPolicy{RWPaths: []string{"**"}},
		Fence:          workspace.FromLeaderFence(fence),
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	now := time.Now().UTC()
	if err := ds.UpdateEnvironmentLastSnapshot(fence, det.Environment.ID, mh.BaseSnapshotID, now); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot: %v", err)
	}
	if _, err := ds.RecordTurnCheckpoint(fence, store.TurnCheckpoint{
		AgentID:     meta.ID,
		SessionID:   det.Agent.ActiveSessionID,
		TaskID:      "tsk_ret_exp_1",
		TurnNumber:  1,
		Prompt:      "hello turn 1",
		SnapshotID:  mh.BaseSnapshotID,
		WorkspaceID: det.Environment.WorkspaceID,
	}, now); err != nil {
		t.Fatalf("RecordTurnCheckpoint: %v", err)
	}

	// Retire the agent via HTTP -> purges private workspace store & manifest.
	if _, err := cli.RetireAgent(ctx, meta.ID, store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}

	// 1. Exporting turn 1 WITH workspace MUST fail cleanly with 422 and actionable message.
	_, err = cli.ExportSession(ctx, meta.ID, sessionbundle.ExportRequest{
		AtTurn: 1,
	})
	if err == nil {
		t.Fatalf("expected error exporting retired agent at turn 1 with workspace")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected HTTP 422 APIError, got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "workspace history purged on retire; use --no-workspace") {
		t.Fatalf("expected error to mention 'workspace history purged on retire; use --no-workspace', got: %v", err)
	}

	// 2. Exporting the retired agent WITH --no-workspace MUST succeed!
	staged, err := cli.ExportSession(ctx, meta.ID, sessionbundle.ExportRequest{
		AtTurn:      1,
		NoWorkspace: true,
	})
	if err != nil {
		t.Fatalf("ExportSession(--no-workspace) for retired agent failed: %v", err)
	}
	if staged.StagingID == "" {
		t.Fatalf("expected non-empty staging_id for --no-workspace export")
	}

	// 3. When the local worktree directory is also removed, non---at-turn export without
	//    --no-workspace returns the distinct missing-directory 422 message (not "purged on retire").
	if err := os.RemoveAll(repo); err != nil {
		t.Fatal(err)
	}
	_, err = cli.ExportSession(ctx, meta.ID, sessionbundle.ExportRequest{})
	if err == nil {
		t.Fatalf("expected error exporting retired agent with deleted worktree and without --no-workspace")
	}
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected HTTP 422 APIError, got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "workspace directory no longer exists on disk; use --no-workspace") {
		t.Fatalf("expected error to mention 'workspace directory no longer exists on disk; use --no-workspace', got: %v", err)
	}
	if strings.Contains(err.Error(), "workspace history purged on retire") {
		t.Fatalf("workDirGone error must not misreport 'workspace history purged on retire', got: %v", err)
	}

	// 4. Non-retired agent whose local worktree directory was manually deleted also returns
	//    the distinct missing-directory 422 message (and never claims "purged on retire").
	repoActive := filepath.Join(tmp, "active-deleted-repo")
	if err := os.MkdirAll(repoActive, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoActive, "README.md"), []byte("active export\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitAPI(t, repoActive, "init", "-q")
	runGitAPI(t, repoActive, "add", ".")
	runGitAPI(t, repoActive, "commit", "-q", "-m", "init")

	metaActive, err := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
		ID:    "agt_active_deleted_wd",
		Title: "Active Deleted Workdir Test",
		Cwd:   repoActive,
		Model: "test-model",
	})
	if err != nil {
		t.Fatalf("CreateSession active: %v", err)
	}
	if err := cli.Submit(ctx, metaActive.ID, store.DeliveryFollowUp, "cli", "hello active"); err != nil {
		t.Fatalf("Submit active: %v", err)
	}
	waitSessionSettled(t, cli, metaActive.ID, 1)

	if err := os.RemoveAll(repoActive); err != nil {
		t.Fatal(err)
	}
	_, err = cli.ExportSession(ctx, metaActive.ID, sessionbundle.ExportRequest{})
	if err == nil {
		t.Fatalf("expected error exporting non-retired agent with deleted worktree and without --no-workspace")
	}
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected HTTP 422 APIError for active deleted worktree, got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "workspace directory no longer exists on disk; use --no-workspace") {
		t.Fatalf("expected error to mention 'workspace directory no longer exists on disk; use --no-workspace', got: %v", err)
	}
	if strings.Contains(err.Error(), "workspace history purged on retire") {
		t.Fatalf("non-retired deleted worktree must not claim 'workspace history purged on retire', got: %v", err)
	}
}

type blockingSnapshotInspectorStore struct {
	*workspace.GitWorktreeStore
	inspectEntered chan struct{}
	inspectRelease chan struct{}
	once           sync.Once
}

func (b *blockingSnapshotInspectorStore) InspectVerifiedSnapshot(ctx context.Context, workspaceID, snapshotID string) (string, string, string, string, error) {
	b.once.Do(func() {
		close(b.inspectEntered)
		<-b.inspectRelease
	})
	return b.GitWorktreeStore.InspectVerifiedSnapshot(ctx, workspaceID, snapshotID)
}

func TestHTTPExportSnapshotAndRetireCleanupConcurrentSerialization(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	sockDir := filepath.Join(tmp, "s")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.SocketPath = filepath.Join(sockDir, "d.sock")
	cfg.AuthToken = "concurrent-export-retire-tok"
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

	repo := filepath.Join(tmp, "concurrent-repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello concurrent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitAPI(t, repo, "init", "-q")
	runGitAPI(t, repo, "add", ".")
	runGitAPI(t, repo, "commit", "-q", "-m", "init")

	privDir := filepath.Join(tmp, "workspace-objects")
	rawWS := workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{
		PrivateStoreDir: privDir,
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	rawWS.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = rawWS.Close(context.Background()) })

	ws := &blockingSnapshotInspectorStore{
		GitWorktreeStore: rawWS,
		inspectEntered:   make(chan struct{}),
		inspectRelease:   make(chan struct{}),
	}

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

	orch, err := orchestrator.New(orchestrator.Config{
		Store:          ds,
		Driver:         orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp),
		WorkspaceStore: ws,
		Leader:         orchestrator.LeaderConfig{InstanceID: "api-concurrent-export-retire", LeaseTTL: time.Minute},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })
	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	fence, _ := orch.Leader().Fence()

	srv := NewServer(mgr, cfg.SocketPath)
	srv.SetAuthToken(cfg.AuthToken)
	srv.SetOrchestrator(orch)
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	cli := NewClient(cfg.SocketPath)

	meta, err := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
		ID:    "agt_concurrent_export_retire",
		Title: "Concurrent Export Retire Test",
		Cwd:   repo,
		Model: "test-model",
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := cli.Submit(ctx, meta.ID, store.DeliveryFollowUp, "cli", "hello turn 1"); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	waitSessionSettled(t, cli, meta.ID, 1)

	det, err := ds.GetAgentDetail(meta.ID)
	if err != nil || det.Environment == nil {
		t.Fatalf("GetAgentDetail: det=%+v err=%v", det, err)
	}
	mh, err := rawWS.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID:    det.Environment.WorkspaceID,
		EnvID:          det.Environment.ID,
		RepoPath:       repo,
		WorktreePath:   repo,
		AttachExisting: true,
		Policy:         workspace.PathPolicy{RWPaths: []string{"**"}},
		Fence:          workspace.FromLeaderFence(fence),
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	now := time.Now().UTC()
	if err := ds.UpdateEnvironmentLastSnapshot(fence, det.Environment.ID, mh.BaseSnapshotID, now); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot: %v", err)
	}
	if _, err := ds.RecordTurnCheckpoint(fence, store.TurnCheckpoint{
		AgentID:     meta.ID,
		SessionID:   det.Agent.ActiveSessionID,
		TaskID:      "tsk_conc_exp_1",
		TurnNumber:  1,
		Prompt:      "hello turn 1",
		SnapshotID:  mh.BaseSnapshotID,
		WorkspaceID: det.Environment.WorkspaceID,
	}, now); err != nil {
		t.Fatalf("RecordTurnCheckpoint: %v", err)
	}

	// Start --at-turn 1 export and pause inside InspectVerifiedSnapshot (holding LockLocalWorkspace).
	exportDone := make(chan struct {
		staged sessionbundle.StagedExportMeta
		err    error
	}, 1)
	go func() {
		st, e := cli.ExportSession(ctx, meta.ID, sessionbundle.ExportRequest{AtTurn: 1})
		exportDone <- struct {
			staged sessionbundle.StagedExportMeta
			err    error
		}{staged: st, err: e}
	}()

	select {
	case <-ws.inspectEntered:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for export to enter InspectVerifiedSnapshot")
	}

	// Launch concurrent RetireAgent while export holds LockLocalWorkspace(wsID).
	retireDone := make(chan error, 1)
	go func() {
		_, rerr := cli.RetireAgent(ctx, meta.ID, store.RetireRejectIfActive)
		retireDone <- rerr
	}()

	// Retire MUST block behind export's LockLocalWorkspace and MUST NOT delete PrivateGitDir yet!
	select {
	case rerr := <-retireDone:
		t.Fatalf("serialization violation: RetireAgent completed (err=%v) before export released local workspace lock", rerr)
	case <-time.After(150 * time.Millisecond):
	}
	if _, serr := os.Stat(mh.PrivateGitDir); serr != nil {
		t.Fatalf("serialization violation: PrivateGitDir deleted while export held lock: %v", serr)
	}

	// Release export; export MUST complete cleanly using the intact PrivateGitDir,
	// and THEN retire MUST finish cleanup and purge PrivateGitDir + manifest.
	close(ws.inspectRelease)

	expRes := <-exportDone
	if expRes.err != nil {
		t.Fatalf("expected export holding localWorkspaceLock to succeed cleanly, got: %v", expRes.err)
	}
	if expRes.staged.StagingID == "" {
		t.Fatalf("expected non-empty staging_id from serialized export")
	}

	if rerr := <-retireDone; rerr != nil {
		t.Fatalf("RetireAgent after export failed: %v", rerr)
	}
	if _, serr := os.Stat(mh.PrivateGitDir); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected PrivateGitDir purged after retire completed, stat err=%v", serr)
	}
	if _, serr := os.Stat(filepath.Join(privDir, det.Environment.WorkspaceID+".manifest.json")); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected manifest purged after retire completed, stat err=%v", serr)
	}

	// Subsequent --at-turn 1 export now fails cleanly with 422 "workspace history purged on retire".
	_, err = cli.ExportSession(ctx, meta.ID, sessionbundle.ExportRequest{AtTurn: 1})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected HTTP 422 after retire, got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "workspace history purged on retire; use --no-workspace") {
		t.Fatalf("expected 'workspace history purged on retire; use --no-workspace', got: %v", err)
	}
}
