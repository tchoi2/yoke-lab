package api

import (
	"context"
	"io"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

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

func TestAPI_ListOrphanSandboxesReadOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tmp := t.TempDir()
	baseNow := time.Date(2026, 12, 13, 17, 0, 0, 0, time.UTC)

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	drvCfg := fakedriver.DefaultConfig()
	drvCfg.RunID = "run-api-own"
	drvCfg.Now = func() time.Time { return baseNow }
	fdrv, err := fakedriver.New(drvCfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	fdrv.SeedSandboxForTest("sb-api-foreign", "ref-api-foreign", sandboxdriver.StateRunning, baseNow.Add(-2*time.Hour), map[string]string{
		"yoke-driver":     "true",
		"yoke-driver-run": "run-someone-else",
		"yoke-sandbox-id": "sb-api-foreign",
	})

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srv := fdrv.NewServer()
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), c2sR, s2cW)
		_ = s2cW.Close()
	}()
	dcli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	prov, err := remote.NewProviderWithClient(remote.Config{Name: "cloud", MinIsolation: "I3", DisableKeepalive: true}, dcli)
	if err != nil {
		t.Fatalf("NewProviderWithClient: %v", err)
	}
	t.Cleanup(func() {
		_ = prov.Close()
		<-srvDone
	})

	rtr := provider.NewRouter(cfg)
	mgr, err := sessionmanager.New(cfg, ds, rtr)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(func() { mgr.Close() })

	bStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadows"),
		PrivateStoreDir: filepath.Join(tmp, "objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bStore.Close(context.Background()) })

	idx, err := spec.NewIndex(filepath.Join(tmp, "specs"))
	if err != nil {
		t.Fatalf("spec.NewIndex: %v", err)
	}
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              orchestrator.NewLocalPlacementDriver(ds, tmp),
		BundleStore:         bStore,
		SpecIndex:           idx,
		Descriptors:         spec.DefaultDescriptorCatalog(),
		RemoteDrivers:       []orchestrator.RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		DefaultRemoteDriver: "cloud",
		DisableOrphanScan:   true,
		Now:                 func() time.Time { return baseNow },
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	orch.Start(ctx)
	t.Cleanup(orch.Stop)

	apiSrv := NewServer(mgr, cfg.SocketPath)
	apiSrv.SetOrchestrator(orch)
	apiSrv.SetAuthToken("test-orphan-token")
	t.Cleanup(func() { _ = apiSrv.Close() })
	ts := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(ts.Close)

	cli := NewRemoteClient(ts.URL, "test-orphan-token")
	rep, err := cli.ListOrphanSandboxes(ctx)
	if err != nil {
		t.Fatalf("ListOrphanSandboxes: %v", err)
	}
	if len(rep.Orphans) != 1 || rep.Orphans[0].SandboxID != "sb-api-foreign" {
		t.Fatalf("unexpected orphans response: %+v", rep)
	}
	if rep.Orphans[0].Reason != "unknown_run_id" {
		t.Fatalf("reason = %q, want unknown_run_id", rep.Orphans[0].Reason)
	}
	// Verify read-only: sandbox still exists on driver.
	listed, err := fdrv.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil || len(listed.Sandboxes) != 1 {
		t.Fatalf("expected foreign orphan untouched on driver, got %+v err=%v", listed, err)
	}
}
