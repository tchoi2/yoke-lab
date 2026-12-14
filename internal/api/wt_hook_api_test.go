package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestHTTPWTHooksAndSpawnWorktree(t *testing.T) {
	ctx := context.Background()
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
		Store:            ds,
		Driver:           drv,
		SpecIndex:        mgr.SpecIndex(),
		RuntimeIsolation: "I2",
		MemoryRootDir:    filepath.Join(tmp, "mem"),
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

	// Build a throwaway git repo + linked worktree.
	repoDir := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitAPI(t, repoDir, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitAPI(t, repoDir, "add", ".")
	runGitAPI(t, repoDir, "commit", "-q", "-m", "init")
	wtDir := filepath.Join(tmp, "wt-api-demo")
	runGitAPI(t, repoDir, "worktree", "add", "-q", "-b", "feat/api-demo", wtDir)

	// 1. SpawnManagedAgent with non-worktree path returns 400 Bad Request.
	plainDir := filepath.Join(tmp, "plain")
	if err := os.MkdirAll(plainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SpawnManagedAgent(ctx, CreateAgentRequest{
		SpecRef: "worker",
		RegisterExternalAgentReq: store.RegisterExternalAgentReq{
			WorktreePath: plainDir,
		},
	}); err == nil {
		t.Fatal("expected 400 error for non-worktree spawn")
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 APIError, got %v", err)
		}
	}

	// 2. HookWTPostCreate creates workspace + agent, and second call is idempotent.
	post1, err := cli.HookWTPostCreate(ctx, orchestrator.WTPostCreateRequest{
		WorktreePath: wtDir,
		SpawnSpec:    "worker",
	})
	if err != nil {
		t.Fatalf("HookWTPostCreate #1: %v", err)
	}
	if !post1.CreatedWorkspace || !post1.CreatedAgent || post1.Agent == nil {
		t.Fatalf("unexpected post1: %+v", post1)
	}
	post2, err := cli.HookWTPostCreate(ctx, orchestrator.WTPostCreateRequest{
		WorktreePath: wtDir,
		SpawnSpec:    "worker",
	})
	if err != nil {
		t.Fatalf("HookWTPostCreate #2: %v", err)
	}
	if post2.CreatedWorkspace || post2.CreatedAgent || post2.Agent == nil || post2.Agent.Agent.ID != post1.Agent.Agent.ID {
		t.Fatalf("expected idempotent reuse of %s, got %+v", post1.Agent.Agent.ID, post2)
	}

	// 3. Mark agent active -> HookWTPreRemove returns 409 Conflict with structured blocking details.
	fence, _ := orch.Leader().Fence()
	if err := ds.TransitionAgentState(fence, post1.Agent.Agent.ID, store.AgentStateActive, "", nil, time.Now().UTC()); err != nil {
		t.Fatalf("TransitionAgentState: %v", err)
	}
	preRes, err := cli.HookWTPreRemove(ctx, orchestrator.WTPreRemoveRequest{WorktreePath: wtDir})
	if err == nil {
		t.Fatalf("expected 409 conflict while active, got res=%+v", preRes)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || preRes.Allowed || len(preRes.Blocking) != 1 {
		t.Fatalf("expected structured 409 blocking result, got res=%+v err=%v", preRes, err)
	}
	if !strings.Contains(err.Error(), post1.Agent.Agent.ID) {
		t.Fatalf("expected blocking error to name agent %s, got %q", post1.Agent.Agent.ID, err.Error())
	}

	// 4. ForceRetire succeeds (200 OK) and retires the agent cleanly.
	forced, err := cli.HookWTPreRemove(ctx, orchestrator.WTPreRemoveRequest{WorktreePath: wtDir, ForceRetire: true})
	if err != nil || !forced.Allowed || len(forced.Retired) != 1 || forced.Retired[0].AgentID != post1.Agent.Agent.ID {
		t.Fatalf("expected force-retire 200 OK, got res=%+v err=%v", forced, err)
	}
	// 5. Subsequent pre-remove succeeds with 0 blocking.
	okRes, err := cli.HookWTPreRemove(ctx, orchestrator.WTPreRemoveRequest{WorktreePath: wtDir})
	if err != nil || !okRes.Allowed || len(okRes.Blocking) != 0 {
		t.Fatalf("expected clean pre-remove after retire, got res=%+v err=%v", okRes, err)
	}
}
