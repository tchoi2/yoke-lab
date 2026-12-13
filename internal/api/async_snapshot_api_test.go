package api_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/orchestrator"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sandbox/remote"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
	"github.com/tchoi2/tawl/pkg/sandboxdriver/fakedriver"
)

type failingManifestFakeDriver struct {
	*fakedriver.Driver
	failSnapshots atomic.Bool
}

func (f *failingManifestFakeDriver) FSManifest(ctx context.Context, req sandboxdriver.FSManifestReq) (sandboxdriver.FSManifestResp, error) {
	if f.failSnapshots.Load() {
		return sandboxdriver.FSManifestResp{}, errors.New("injected fs.manifest outage")
	}
	return f.Driver.FSManifest(ctx, req)
}

func (f *failingManifestFakeDriver) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	if f.failSnapshots.Load() {
		return sandboxdriver.FSDownloadResp{}, errors.New("injected fs.download outage")
	}
	return f.Driver.FSDownload(ctx, req)
}

func TestAPI_DegradedAsyncSnapshotStatusInspectAndDiscardUnsnapshottedRetire(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	repo := initShellExecAPIGitRepo(t)

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	prov := provider.NewRouter(cfg)
	mgr, err := sessionmanager.New(cfg, ds, prov)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	baseDrv, err := fakedriver.New(fakedriver.Config{
		DriverName:      "fake-api-deg-drv",
		IsolationLevels: []string{"I3"},
	})
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	faultDrv := &failingManifestFakeDriver{Driver: baseDrv}

	drvSrv := sandboxdriver.NewServer(faultDrv)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = drvSrv.Serve(srvCtx, c2sR, s2cW)
	}()
	t.Cleanup(func() {
		srvCancel()
		_ = c2sW.Close()
		_ = s2cR.Close()
		<-srvDone
	})

	drvCli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	t.Cleanup(func() { _ = drvCli.Close() })

	remProv, err := remote.NewProviderWithClient(remote.Config{
		Name:             "fake-remote",
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     200 * time.Millisecond,
	}, drvCli)
	if err != nil {
		t.Fatalf("NewProviderWithClient: %v", err)
	}
	t.Cleanup(func() { _ = remProv.Close() })

	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadows"),
		PrivateStoreDir: filepath.Join(tmp, "objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})

	pdrv := orchestrator.NewLocalPlacementDriver(ds, tmp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:                       ds,
		Driver:                      pdrv,
		SpecIndex:                   mgr.SpecIndex(),
		Descriptors:                 spec.DefaultDescriptorCatalog(),
		RuntimeIsolation:            "I2",
		TickInterval:                50 * time.Millisecond,
		BundleStore:                 bundleStore,
		MemoryRootDir:               filepath.Join(tmp, "memory"),
		DefaultRemoteDriver:         "fake-remote",
		RemoteIdleTimeout:           10 * time.Minute,
		AsyncSnapshotRetryBase:      5 * time.Second,
		AsyncSnapshotRetryMax:       10 * time.Second,
		SnapshotCoverageWaitTimeout: 400 * time.Millisecond,
		MaxConcurrentShellsPerAgent: 2,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{
				Name:                       "fake-remote",
				Provider:                   remProv,
				MinIsolation:               "I3",
				AllowUnenforcedDeniedPaths: true,
			},
		},
		ProcAlive:        func(pid int, _ uint64) bool { return pid == 999999 },
		SessionProcAlive: func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	octx, ocancel := context.WithCancel(context.Background())
	orch.Start(octx)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	readyDL := time.Now().Add(5 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(readyDL) {
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	srv := api.NewServer(mgr, cfg.SocketPath)
	srv.SetOrchestrator(orch)
	srv.SetAuthToken("test-deg-bearer")
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	cli := api.NewRemoteClient(ts.URL, "test-deg-bearer")

	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:       "api-deg-agent",
		SpecRef:    "worker",
		Harness:    "tawl-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	ag := spawned.Detail.Agent

	// Warm up / materialize remote sandbox before injecting snapshot outage.
	if _, err := cli.ExecAgent(ctx, ag.ID, orchestrator.ExecAgentRequest{
		Argv: []string{"/bin/sh", "-c", "true"},
	}); err != nil {
		t.Fatalf("ExecAgent(warmup): %v", err)
	}
	if _, err := cli.DiffAgentWorkspace(ctx, ag.ID); err != nil {
		t.Fatalf("DiffAgentWorkspace(warmup): %v", err)
	}

	// Inject snapshot failure, then execute a mutating command via API.
	faultDrv.failSnapshots.Store(true)
	if _, err := cli.ExecAgent(ctx, ag.ID, orchestrator.ExecAgentRequest{
		Argv: []string{"/bin/sh", "-c", "printf 'unsaved\\n' > README.md"},
	}); err != nil {
		t.Fatalf("ExecAgent: %v", err)
	}

	// Wait until GET /v1/agents/{id} and GET /v1/status surface state=degraded with DegradedSince.
	deadline := time.Now().Add(5 * time.Second)
	for {
		det, err := cli.GetAgent(ctx, ag.ID)
		if err == nil && det.Environment != nil && det.Environment.State == "degraded" && det.Environment.DegradedSince != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for degraded environment with DegradedSince (last detail=%+v err=%v)", det, err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	st, err := cli.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	foundDegraded := false
	for _, re := range st.RemoteEnvironmentErrors {
		if re.AgentID == ag.ID {
			if re.EnvState != "degraded" || re.DegradedSince == "" {
				t.Fatalf("Status RemoteEnvironmentError = %+v, want state=degraded and non-empty DegradedSince", re)
			}
			foundDegraded = true
		}
	}
	if !foundDegraded {
		t.Fatalf("Status missing degraded RemoteEnvironmentError for %s: %+v", ag.ID, st.RemoteEnvironmentErrors)
	}

	// Retire WITHOUT discard_unsnapshotted must fail with HTTP 409 naming --discard-unsnapshotted.
	_, retErr := cli.RetireAgent(ctx, ag.ID, store.RetireRejectIfActive)
	if retErr == nil {
		t.Fatalf("expected RetireAgent without discard_unsnapshotted to fail")
	}
	var apiErr *api.APIError
	if !errors.As(retErr, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("RetireAgent error = %v, want HTTP 409 APIError", retErr)
	}
	if !strings.Contains(retErr.Error(), "--discard-unsnapshotted") {
		t.Fatalf("RetireAgent 409 error must name --discard-unsnapshotted, got: %v", retErr)
	}

	// Retire WITH discard_unsnapshotted=true must succeed and record work_lost!
	if _, err := cli.RetireAgentWithOptions(ctx, ag.ID, store.RetireRejectIfActive, true); err != nil {
		t.Fatalf("RetireAgentWithOptions(discardUnsnapshotted=true): %v", err)
	}

	detAfter, err := cli.GetAgent(ctx, ag.ID)
	if err != nil {
		t.Fatalf("GetAgent(after retire): %v", err)
	}
	if detAfter.Agent.State != store.AgentStateRetired {
		t.Fatalf("agent state after discard retire = %q, want retired", detAfter.Agent.State)
	}
	if !detAfter.WorkLost {
		t.Fatalf("expected WorkLost=true after retire --discard-unsnapshotted, got false")
	}
}
