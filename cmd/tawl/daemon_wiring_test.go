package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
)

func initTestRepo(t *testing.T) string {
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
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")
	return repo
}

func TestProductionWorkspaceStoreEnforcesDaemonLeaseFence(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.Normalize()

	if cfg.IngestSocketPath != filepath.Join(tmp, "ingest.sock") {
		t.Fatalf("IngestSocketPath=%q want %q", cfg.IngestSocketPath, filepath.Join(tmp, "ingest.sock"))
	}

	dstore, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = dstore.Close() })

	wsStore := newProductionWorkspaceStore(cfg, dstore)
	t.Cleanup(func() { _ = wsStore.Close(context.Background()) })

	repo := initTestRepo(t)
	handle, err := wsStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID: "ws-prod-fence",
		RepoPath:    repo,
		Policy: workspace.PathPolicy{
			RWPaths: []string{"**"},
		},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}

	// Unfenced Snapshot MUST fail closed with ErrStaleFence wrapping store.ErrLeaseLost!
	_, err = wsStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: handle.WorkspaceID,
	})
	if !errors.Is(err, workspace.ErrStaleFence) || !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("unfenced Snapshot: expected ErrStaleFence/ErrLeaseLost, got %v", err)
	}

	// Acquire a real Component 2 session lease and pass its FenceToken -> Snapshot succeeds!
	lease, err := dstore.AcquireSessionLease("ses-fence-1", "holder-1", "headless", 30*time.Second, time.Now().UTC())
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	snap, err := wsStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: handle.WorkspaceID,
		Fence: workspace.LeaseFence{
			SessionKey: "ses-fence-1",
			HolderID:   "holder-1",
			FenceToken: lease.FenceToken,
		},
	})
	if err != nil || snap.SnapshotID == "" {
		t.Fatalf("fenced Snapshot failed: snap=%+v err=%v", snap, err)
	}
}

func TestServerFlagRejectedForWSD(t *testing.T) {
	for _, cmd := range []string{"wsd", "__wsd"} {
		err := run([]string{"--server", "https://h:7070", cmd})
		if err == nil || !strings.Contains(err.Error(), "--server is not supported for") {
			t.Errorf("cmd %s: expected unsupported error, got %v", cmd, err)
		}
	}
}

func TestProductionRemoteDriversStaticValidationAndLazyWiring(t *testing.T) {
	tmp := t.TempDir()

	// 1. Missing binary fails statically at startup with zero network calls.
	cfgBadBin := config.Default()
	cfgBadBin.Sandbox = config.SandboxConfig{
		DefaultDriver: "cloud",
		Drivers: []config.SandboxDriverConfig{
			{Name: "cloud", Bin: filepath.Join(tmp, "nonexistent-driver-bin")},
		},
	}
	if _, _, err := newProductionRemoteDrivers(cfgBadBin); err == nil {
		t.Fatal("expected static binary validation error for missing driver bin")
	}

	// 2. Executable script that exits 99 if ever invoked proves lazy startup NEVER spawns it.
	marker := filepath.Join(tmp, "must-not-run")
	drvBin := filepath.Join(tmp, "lazy-driver")
	script := "#!/bin/sh\ntouch " + marker + "\nexit 99\n"
	if err := os.WriteFile(drvBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cfgGood := config.Default()
	cfgGood.DataDir = filepath.Join(tmp, "data")
	cfgGood.Sandbox = config.SandboxConfig{
		DefaultDriver: "cloud",
		IdleTimeout:   "10m",
		Drivers: []config.SandboxDriverConfig{
			{
				Name:                       "cloud",
				Bin:                        drvBin,
				MinIsolation:               "I3",
				AllowUnenforcedDeniedPaths: true,
			},
		},
	}
	drvCfgs, provs, err := newProductionRemoteDrivers(cfgGood)
	if err != nil {
		t.Fatalf("newProductionRemoteDrivers: %v", err)
	}
	t.Cleanup(func() {
		for _, p := range provs {
			_ = p.Close()
		}
	})
	if len(drvCfgs) != 1 || drvCfgs[0].Name != "cloud" || !drvCfgs[0].AllowUnenforcedDeniedPaths {
		t.Fatalf("unexpected remote driver configs: %+v", drvCfgs)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("driver binary MUST NOT be executed during static startup wiring")
	}
}
