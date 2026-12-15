package orchestrator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type shellExecTestHarness struct {
	orch       *orchestrator.Orchestrator
	ds         *store.DaemonStore
	repoDir    string
	remoteProv *remote.Provider
	fakeDrv    *fakedriver.Driver
	handler    *countingHandler
	creates    *atomic.Int32
	cleanup    func()
}

type countingHandler struct {
	sandboxdriver.Handler
	creates *atomic.Int32

	mu             sync.Mutex
	ptysBySandbox  map[string]map[string]struct{}
	createDelay    time.Duration
	ptyOpenDelay   time.Duration
	createErr      error
	onCreateEnter  func()
	onPTYOpenEnter func()
}

func (c *countingHandler) activePTYCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := 0
	for _, m := range c.ptysBySandbox {
		total += len(m)
	}
	return total
}

func (c *countingHandler) DestroySandbox(ctx context.Context, req sandboxdriver.DestroySandboxReq) (sandboxdriver.DestroySandboxResp, error) {
	resp, err := c.Handler.DestroySandbox(ctx, req)
	if err == nil {
		c.mu.Lock()
		delete(c.ptysBySandbox, req.SandboxID)
		c.mu.Unlock()
	}
	return resp, err
}

func (c *countingHandler) setFaults(createDelay, ptyOpenDelay time.Duration, createErr error, onCreate, onPTYOpen func()) {
	c.mu.Lock()
	c.createDelay = createDelay
	c.ptyOpenDelay = ptyOpenDelay
	c.createErr = createErr
	c.onCreateEnter = onCreate
	c.onPTYOpenEnter = onPTYOpen
	c.mu.Unlock()
}

func (c *countingHandler) CreateSandbox(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	c.creates.Add(1)
	c.mu.Lock()
	delay := c.createDelay
	cerr := c.createErr
	onEnter := c.onCreateEnter
	c.mu.Unlock()
	if onEnter != nil {
		onEnter()
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return sandboxdriver.CreateSandboxResp{}, ctx.Err()
		}
	}
	if cerr != nil {
		return sandboxdriver.CreateSandboxResp{}, cerr
	}
	return c.Handler.CreateSandbox(ctx, req, notify)
}

func (c *countingHandler) PTYOpen(ctx context.Context, req sandboxdriver.PTYOpenReq, notify sandboxdriver.Notifier) (sandboxdriver.PTYOpenResp, error) {
	c.mu.Lock()
	delay := c.ptyOpenDelay
	onEnter := c.onPTYOpenEnter
	c.mu.Unlock()
	if onEnter != nil {
		onEnter()
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return sandboxdriver.PTYOpenResp{}, ctx.Err()
		}
	}
	resp, err := c.Handler.PTYOpen(ctx, req, notify)
	if err == nil {
		c.mu.Lock()
		if c.ptysBySandbox == nil {
			c.ptysBySandbox = make(map[string]map[string]struct{})
		}
		if c.ptysBySandbox[req.SandboxID] == nil {
			c.ptysBySandbox[req.SandboxID] = make(map[string]struct{})
		}
		c.ptysBySandbox[req.SandboxID][resp.PTYID] = struct{}{}
		c.mu.Unlock()
	}
	return resp, err
}

func (c *countingHandler) PTYClose(ctx context.Context, req sandboxdriver.PTYCloseReq) (sandboxdriver.PTYCloseResp, error) {
	resp, err := c.Handler.PTYClose(ctx, req)
	c.mu.Lock()
	if m := c.ptysBySandbox[req.SandboxID]; m != nil {
		delete(m, req.PTYID)
		if len(m) == 0 {
			delete(c.ptysBySandbox, req.SandboxID)
		}
	}
	c.mu.Unlock()
	return resp, err
}

func setupShellExecHarness(t *testing.T, tweakCfg func(*orchestrator.Config), extraAdapter adapter.HarnessAdapter) *shellExecTestHarness {
	t.Helper()
	return setupShellExecHarnessWithDriverCfg(t, fakedriver.Config{
		DriverName:      "fake-shell-drv",
		IsolationLevels: []string{"I3"},
	}, tweakCfg, extraAdapter)
}

func setupShellExecHarnessWithDriverCfg(
	t *testing.T,
	drvCfg fakedriver.Config,
	tweakCfg func(*orchestrator.Config),
	extraAdapter adapter.HarnessAdapter,
) *shellExecTestHarness {
	t.Helper()
	tmp := t.TempDir()
	repo := initTestGitRepo(t)
	specs := initCommittedSpecIndex(t, map[string]string{
		"remote-worker.toml": remoteWorkerSpecTOML,
	}, nil)

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}

	// Wire an in-process fakedriver over io.Pipe for fast, leak-free race testing.
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	var creates atomic.Int32
	fakeDrv, err := fakedriver.New(drvCfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	ch := &countingHandler{Handler: fakeDrv, creates: &creates}
	srv := sandboxdriver.NewServer(ch)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(srvCtx, c2sR, s2cW)
	}()

	drvCli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		srvCancel()
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	remoteProv, err := remote.NewProviderWithClient(remote.Config{
		Name:             "fake-remote",
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     200 * time.Millisecond,
	}, drvCli)
	if err != nil {
		_ = drvCli.Close()
		srvCancel()
		t.Fatalf("NewProviderWithClient: %v", err)
	}

	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadows"),
		PrivateStoreDir: filepath.Join(tmp, "objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})
	t.Cleanup(func() { _ = bundleStore.Close(context.Background()) })

	pdrv := orchestrator.NewLocalPlacementDriver(ds, tmp)
	if extraAdapter != nil {
		pdrv.Register(extraAdapter.Descriptor().HarnessID, extraAdapter)
	}

	cfg := orchestrator.Config{
		Store:               ds,
		Driver:              pdrv,
		SpecIndex:           specs,
		Descriptors:         spec.DefaultDescriptorCatalog(),
		RuntimeIsolation:    "I2",
		TickInterval:        50 * time.Millisecond,
		BundleStore:         bundleStore,
		MemoryRootDir:       filepath.Join(tmp, "memory"),
		DefaultRemoteDriver: "fake-remote",
		RemoteIdleTimeout:   10 * time.Minute,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{
				Name:                       "fake-remote",
				Provider:                   remoteProv,
				MinIsolation:               "I3",
				AllowUnenforcedDeniedPaths: true,
			},
		},
		ProcAlive:        func(pid int, _ uint64) bool { return pid == 999999 },
		SessionProcAlive: func(string) bool { return false },
	}
	if tweakCfg != nil {
		tweakCfg(&cfg)
	}

	orch, err := orchestrator.New(cfg)
	if err != nil {
		_ = remoteProv.Close()
		srvCancel()
		t.Fatalf("orchestrator.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	orch.Start(ctx)

	dl := time.Now().Add(5 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(dl) {
			cancel()
			orch.Stop()
			_ = remoteProv.Close()
			srvCancel()
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cleanup := func() {
		cancel()
		orch.Stop()
		_ = remoteProv.Close()
		srvCancel()
		_ = c2sR.Close()
		_ = c2sW.Close()
		_ = s2cR.Close()
		_ = s2cW.Close()
		<-srvDone
		_ = ds.Close()
	}

	return &shellExecTestHarness{
		orch:       orch,
		ds:         ds,
		repoDir:    repo,
		remoteProv: remoteProv,
		fakeDrv:    fakeDrv,
		handler:    ch,
		creates:    &creates,
		cleanup:    cleanup,
	}
}

func spawnRemoteTestAgent(t *testing.T, h *shellExecTestHarness, name string) store.Agent {
	t.Helper()
	res, err := h.orch.SpawnManagedAgent(context.Background(), orchestrator.SpawnRequest{
		Name:       name,
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    h.repoDir,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(%s): %v", name, err)
	}
	return res.Detail.Agent
}

func TestShellExec_PolicyGates_HeldLocalRetiredAndLaunchFailed(t *testing.T) {
	h := setupShellExecHarness(t, nil, nil)
	defer h.cleanup()
	ctx := context.Background()

	// 1. Spawn a local claude-code agent and acquire hold -> MUST refuse with ErrAgentHeld (409), NOT local unsupported!
	localSpawn, err := h.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "local-cc-agent",
		SpecRef: "coordinator",
		Harness: "claude-code",
		WorkDir: h.repoDir,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent local: %v", err)
	}
	localID := localSpawn.Detail.Agent.ID

	// Unheld local agent -> refused cleanly with ErrShellExecLocalUnsupported and workdir hint.
	_, err = h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: localID,
		Command: "echo hi",
	})
	if !errors.Is(err, orchestrator.ErrShellExecLocalUnsupported) || !strings.Contains(err.Error(), h.repoDir) {
		t.Fatalf("unheld local exec err=%v, want ErrShellExecLocalUnsupported with workdir %q", err, h.repoDir)
	}
	_, err = h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{AgentID: localID}, orchestrator.ShellCallbacks{})
	if !errors.Is(err, orchestrator.ErrShellExecLocalUnsupported) {
		t.Fatalf("unheld local shell err=%v, want ErrShellExecLocalUnsupported", err)
	}

	// Hold the local agent -> BOTH exec and shell MUST fail with store.ErrAgentHeld!
	holdRes, err := h.orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{
		AgentID:    localID,
		WrapperPID: 999999,
		TTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("AcquireAgentHold: %v", err)
	}
	_, err = h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{AgentID: localID, Command: "echo hi"})
	if !errors.Is(err, store.ErrAgentHeld) {
		t.Fatalf("held local exec err=%v, want store.ErrAgentHeld", err)
	}
	_, err = h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{AgentID: localID}, orchestrator.ShellCallbacks{})
	if !errors.Is(err, store.ErrAgentHeld) {
		t.Fatalf("held local shell err=%v, want store.ErrAgentHeld", err)
	}
	_, _ = h.orch.ReleaseAgentHold(ctx, localID, holdRes.HoldID, false)

	// 2. Remote agent in launch_failed -> refused with ErrConflict and ZERO sandbox creates!
	remAgent := spawnRemoteTestAgent(t, h, "remote-launch-fail")
	fence, ok := h.orch.Leader().Fence()
	if !ok {
		t.Fatalf("expected leader fence")
	}
	if err := h.ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID:     remAgent.ID,
		State:       store.AgentStateSleeping,
		Blocked:     true,
		BlockedKind: "launch_failed",
		BlockedAt:   time.Now().UTC(),
	}, time.Now().UTC()); err != nil {
		t.Fatalf("mark launch_failed: %v", err)
	}
	createsBefore := h.creates.Load()
	if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{AgentID: remAgent.ID, Command: "ls"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("launch_failed exec err=%v, want ErrConflict", err)
	}
	if _, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{AgentID: remAgent.ID}, orchestrator.ShellCallbacks{}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("launch_failed shell err=%v, want ErrConflict", err)
	}
	if h.creates.Load() != createsBefore {
		t.Fatalf("launch_failed must trigger 0 sandbox creates, got %d", h.creates.Load()-createsBefore)
	}

	// 3. Retired remote agent -> refused with ErrConflict.
	retAgent := spawnRemoteTestAgent(t, h, "remote-retired")
	if _, err := h.orch.RetireAgent(ctx, retAgent.ID, store.RetireRejectIfActive); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{AgentID: retAgent.ID, Command: "ls"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retired exec err=%v, want ErrConflict", err)
	}
	if _, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{AgentID: retAgent.ID}, orchestrator.ShellCallbacks{}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("retired shell err=%v, want ErrConflict", err)
	}
}

func TestShellExec_HostEnvIsolation_ExecAndPTY(t *testing.T) {
	t.Setenv("YOKE_HOST_SECRET_CANARY", "secret-host-canary-xyz")
	t.Setenv("YOKE_HOST_PLAIN_CANARY", "plain-host-canary-xyz")

	h := setupShellExecHarness(t, nil, nil)
	defer h.cleanup()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-env-check")

	// Exec must NOT see host env vars.
	res, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agt.ID,
		Command: "env",
	})
	if err != nil {
		t.Fatalf("ExecAgent env: %v", err)
	}
	for _, forbidden := range []string{"YOKE_HOST_SECRET_CANARY", "secret-host-canary-xyz", "YOKE_HOST_PLAIN_CANARY", "plain-host-canary-xyz"} {
		if strings.Contains(res.Stdout, forbidden) || strings.Contains(res.Stderr, forbidden) {
			t.Fatalf("host env leaked into exec: found %q in output:\n%s", forbidden, res.Stdout)
		}
	}

	// Interactive PTY shell must NOT see host env vars.
	var outMu sync.Mutex
	var outBuf bytes.Buffer
	exitCh := make(chan struct{}, 1)
	sh, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
		AgentID: agt.ID,
		Argv:    []string{"/bin/sh"},
	}, orchestrator.ShellCallbacks{
		OnOutput: func(data []byte) {
			outMu.Lock()
			outBuf.Write(data)
			outMu.Unlock()
		},
		OnExit: func(int, string, string, error) {
			select {
			case exitCh <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("OpenAgentShell: %v", err)
	}
	if err := sh.Write(ctx, []byte("env\nexit\n")); err != nil {
		t.Fatalf("shell Write: %v", err)
	}
	select {
	case <-exitCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for shell exit")
	}
	outMu.Lock()
	ptyOut := outBuf.String()
	outMu.Unlock()
	for _, forbidden := range []string{"YOKE_HOST_SECRET_CANARY", "secret-host-canary-xyz", "YOKE_HOST_PLAIN_CANARY", "plain-host-canary-xyz"} {
		if strings.Contains(ptyOut, forbidden) {
			t.Fatalf("host env leaked into PTY: found %q in output:\n%s", forbidden, ptyOut)
		}
	}
}

func TestShellExec_ExecSnapshotDiffPromoteTimeoutCapAndAudit(t *testing.T) {
	orchestrator.ParallelTest(t)
	h := setupShellExecHarness(t, nil, nil)
	defer h.cleanup()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-exec-e2e")

	// 1. Exec creates a file and exits non-zero -> STILL snapshots before releasing lease!
	res, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agt.ID,
		Actor:   "tester",
		Command: "printf '%s%s\\n' exec-secret- stdout-999 && echo 'from-exec' > exec_file.txt && exit 7",
	})
	if err != nil {
		t.Fatalf("ExecAgent write+exit7: %v", err)
	}
	if res.ExitCode != 7 {
		t.Fatalf("unexpected exec result: exit=%d", res.ExitCode)
	}
	if !strings.Contains(res.Stdout, "exec-secret-stdout-999") {
		t.Fatalf("expected stdout content, got %q", res.Stdout)
	}

	diffRep, err := h.orch.DiffAgentWorkspace(ctx, agt.ID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after exec: %v", err)
	}
	if diffRep.CandidateSnapshotID == "" {
		t.Fatalf("expected verified candidate snapshot after async post-exec snapshot")
	}
	foundFile := false
	for _, ch := range diffRep.Changes {
		if ch.Path == "exec_file.txt" {
			foundFile = true
		}
	}
	if !foundFile {
		t.Fatalf("expected exec_file.txt in diff changes, got %+v", diffRep.Changes)
	}
	prom, err := h.orch.PromoteAgentWorkspace(ctx, agt.ID, orchestrator.PromoteWorkspaceReq{
		TargetRef: "yoke/exec-promoted",
	})
	if err != nil {
		t.Fatalf("PromoteAgentWorkspace: %v", err)
	}
	if prom.CommitOID == "" {
		t.Fatalf("expected non-empty promote commit OID")
	}

	// 2. Output cap + explicit truncation marker.
	capRes, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID:        agt.ID,
		Command:        "head -c 4096 /dev/zero | tr '\\0' 'A'",
		MaxOutputBytes: 128,
	})
	if err != nil {
		t.Fatalf("ExecAgent output cap: %v", err)
	}
	if !capRes.Truncated || !strings.Contains(capRes.Stdout, "[output truncated at 128 bytes]") {
		t.Fatalf("expected truncation marker, got truncated=%v stdout=%q", capRes.Truncated, capRes.Stdout)
	}

	// 3. Exec timeout enforced.
	_, err = h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID:    agt.ID,
		Command:    "sleep 5",
		TimeoutSec: 1,
	})
	if err == nil {
		t.Fatalf("expected timeout error from sleep 5 with timeout_sec=1")
	}

	// 4. Secret in argv is scrubbed in persisted audit event, and stdout NEVER stored!
	_, err = h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agt.ID,
		Actor:   "op1",
		Argv:    []string{"/bin/sh", "-c", "printf '%s%s\\n' NEVER_STORE _THIS_OUTPUT_12345", "arg", "API_KEY=sk-ant-supersecret99999"},
	})
	if err != nil {
		t.Fatalf("ExecAgent audit test: %v", err)
	}

	events, err := h.ds.ListAgentEvents(agt.ID, 20)
	if err != nil {
		t.Fatalf("ListAgentEvents: %v", err)
	}
	foundExecAudit := false
	for _, ev := range events {
		if ev.Kind != "exec" {
			continue
		}
		if strings.Contains(ev.Summary, "NEVER_STORE_THIS_OUTPUT_12345") || strings.Contains(ev.Summary, "exec-secret-stdout-999") {
			t.Fatalf("audit event leaked command stdout: %s", ev.Summary)
		}
		if strings.Contains(ev.Summary, "sk-ant-supersecret99999") {
			t.Fatalf("audit event leaked secret in argv: %s", ev.Summary)
		}
		if strings.Contains(ev.Summary, `"actor":"op1"`) && strings.Contains(ev.Summary, "[redacted]") {
			foundExecAudit = true
			var parsed map[string]any
			if jerr := json.Unmarshal([]byte(ev.Summary), &parsed); jerr != nil {
				t.Fatalf("audit summary invalid JSON: %v (%s)", jerr, ev.Summary)
			}
			if _, ok := parsed["stdout_bytes"]; !ok {
				t.Fatalf("audit summary missing stdout_bytes: %s", ev.Summary)
			}
			if _, ok := parsed["duration_ms"]; !ok {
				t.Fatalf("audit summary missing duration_ms: %s", ev.Summary)
			}
		}
	}
	if !foundExecAudit {
		t.Fatalf("expected scrubbed exec audit event in %+v", events)
	}
}

func TestShellExec_ShellCloseLeaseExpiryIdleTimeoutBoundsAndAudit(t *testing.T) {
	orchestrator.ParallelTest(t)
	// Short idle timeout & lease TTL for fast deterministic testing of all lifecycle paths.
	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.RemoteIdleTimeout = 250 * time.Millisecond
		cfg.ShellLeaseTTL = 300 * time.Millisecond
		cfg.ShellIdleTimeout = 10 * time.Second
		cfg.MaxConcurrentShellsPerAgent = 2
	}, nil)
	defer h.cleanup()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-shell-lifecycle")

	// --- Part A: Max concurrent shells (2 allowed, 3rd rejected 409) & resize validation ---
	sh1, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
		AgentID:  agt.ID,
		Actor:    "alice",
		Argv:     []string{"/bin/sh"},
		Cols:     100,
		Rows:     30,
		LeaseTTL: 5 * time.Second,
	}, orchestrator.ShellCallbacks{})
	if err != nil {
		t.Fatalf("open shell 1: %v", err)
	}
	sh2, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
		AgentID:  agt.ID,
		Actor:    "bob",
		Argv:     []string{"/bin/sh"},
		LeaseTTL: 5 * time.Second,
	}, orchestrator.ShellCallbacks{})
	if err != nil {
		t.Fatalf("open shell 2: %v", err)
	}
	// 3rd shell MUST be refused with ErrMaxShellsExceeded.
	if _, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
		AgentID:  agt.ID,
		LeaseTTL: 5 * time.Second,
	}, orchestrator.ShellCallbacks{}); !errors.Is(err, orchestrator.ErrMaxShellsExceeded) {
		t.Fatalf("3rd concurrent shell err=%v, want ErrMaxShellsExceeded", err)
	}

	// Resize bounds validation.
	for _, bad := range [][2]int{{0, 24}, {501, 24}, {80, 0}, {80, 201}, {-1, 10}} {
		if err := sh1.Resize(ctx, bad[0], bad[1]); !errors.Is(err, orchestrator.ErrInvalidShellDimensions) {
			t.Fatalf("Resize(%d,%d) err=%v, want ErrInvalidShellDimensions", bad[0], bad[1], err)
		}
	}
	if err := sh1.Resize(ctx, 120, 40); err != nil {
		t.Fatalf("valid Resize(120,40): %v", err)
	}

	// Write a secret keystroke & edit a file in sh1, then close sh1 & sh2 cleanly.
	if err := sh1.Write(ctx, []byte("echo 'shell-normal-edit' > shell_normal.txt\necho SECRET_KEYSTROKE_DO_NOT_LOG\n")); err != nil {
		t.Fatalf("sh1.Write: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	_, _, err = sh1.Close("client_close")
	if err != nil {
		t.Fatalf("sh1.Close err=%v", err)
	}
	_, _, _ = sh2.Close("client_close")

	diff1, err := h.orch.DiffAgentWorkspace(ctx, agt.ID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after shell close: %v", err)
	}
	if diff1.CandidateSnapshotID == "" {
		t.Fatalf("expected verified candidate snapshot after shell close async snapshot")
	}
	hasNormal := false
	for _, ch := range diff1.Changes {
		if ch.Path == "shell_normal.txt" {
			hasNormal = true
		}
	}
	if !hasNormal {
		t.Fatalf("expected shell_normal.txt in diff after shell close, got %+v", diff1.Changes)
	}

	// Verify shell.open and shell.close audit events contain ZERO keystrokes/output!
	events, err := h.ds.ListAgentEvents(agt.ID, 30)
	if err != nil {
		t.Fatalf("ListAgentEvents: %v", err)
	}
	var gotOpen, gotClose bool
	for _, ev := range events {
		if strings.Contains(ev.Summary, "SECRET_KEYSTROKE_DO_NOT_LOG") || strings.Contains(ev.Summary, "shell-normal-edit") {
			t.Fatalf("shell audit event leaked keystrokes/output: %s", ev.Summary)
		}
		if ev.Kind == "shell.open" {
			gotOpen = true
		}
		if ev.Kind == "shell.close" && strings.Contains(ev.Summary, `"reason":"client_close"`) {
			gotClose = true
		}
	}
	if !gotOpen || !gotClose {
		t.Fatalf("expected shell.open and shell.close audit events (open=%v close=%v) in %+v", gotOpen, gotClose, events)
	}

	// --- Part B: Lease expiry (simulated SIGKILL / stalled client) -> snapshot BEFORE lease release -> idle sleep destroys pod -> edit survives! ---
	var echoCh = make(chan struct{}, 1)
	var exitReason atomic.Value
	shSig, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
		AgentID:  agt.ID,
		Actor:    "sigkill-test",
		Argv:     []string{"/bin/sh"},
		LeaseTTL: 250 * time.Millisecond,
	}, orchestrator.ShellCallbacks{
		OnOutput: func(data []byte) {
			if strings.Contains(string(data), "SIGKILL_WRITTEN_OK") {
				select {
				case echoCh <- struct{}{}:
				default:
				}
			}
		},
		OnExit: func(_ int, reason, _ string, _ error) {
			exitReason.Store(reason)
		},
	})
	if err != nil {
		t.Fatalf("open sigkill shell: %v", err)
	}
	if err := shSig.Write(ctx, []byte("echo 'survived-lease-expiry' > sigkill_edit.txt && echo SIGKILL_WRITTEN_OK\n")); err != nil {
		t.Fatalf("shSig.Write: %v", err)
	}
	select {
	case <-echoCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for shell write confirmation")
	}

	// Do NOT send heartbeats and do NOT call Close! Wait for lease expiry + verified snapshot + idle sleep!
	select {
	case <-shSig.Closed():
	case <-time.After(5 * time.Second):
		t.Fatalf("shell did not auto-close on lease expiry")
	}
	if got, _ := exitReason.Load().(string); got != "lease_expired" {
		t.Fatalf("exit reason=%q, want lease_expired", got)
	}

	// Wait for idle sleep to tear down the remote sandbox completely!
	dl := time.Now().Add(5 * time.Second)
	for {
		cur, gerr := h.ds.GetAgent(agt.ID)
		if gerr == nil && cur.State == store.AgentStateSleeping && h.orch.LiveRemoteSandboxID(agt.ID) == "" {
			break
		}
		if time.Now().After(dl) {
			t.Fatalf("agent did not sleep after lease expiry (state=%v live=%q)", cur.State, h.orch.LiveRemoteSandboxID(agt.ID))
		}
		time.Sleep(40 * time.Millisecond)
	}

	// Edit MUST survive idle sleep in Zone 1 verified snapshot and promote cleanly!
	diffSig, err := h.orch.DiffAgentWorkspace(ctx, agt.ID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after lease-expiry sleep: %v", err)
	}
	hasSigEdit := false
	for _, ch := range diffSig.Changes {
		if ch.Path == "sigkill_edit.txt" {
			hasSigEdit = true
		}
	}
	if !hasSigEdit {
		t.Fatalf("sigkill_edit.txt lost across lease-expiry + idle sleep! diff=%+v", diffSig.Changes)
	}
	if _, err := h.orch.PromoteAgentWorkspace(ctx, agt.ID, orchestrator.PromoteWorkspaceReq{
		TargetRef: "yoke/sigkill-promoted",
	}); err != nil {
		t.Fatalf("PromoteAgentWorkspace after sigkill: %v", err)
	}
	cmd := exec.Command("git", "-C", h.repoDir, "show", "yoke/sigkill-promoted:sigkill_edit.txt")
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "survived-lease-expiry" {
		t.Fatalf("promoted git file mismatch: err=%v out=%q", err, string(out))
	}
}

func TestShellExec_IdleTimeoutClosesAndSnapshotsBeforeLeaseRelease(t *testing.T) {
	orchestrator.ParallelTest(t)
	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.ShellIdleTimeout = 400 * time.Millisecond
		cfg.ShellLeaseTTL = 10 * time.Second // lease stays alive; idle timeout must fire first!
	}, nil)
	defer h.cleanup()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-idle-shell")
	writtenCh := make(chan struct{}, 1)
	var gotReason atomic.Value
	var gotSnap atomic.Value
	sh, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
		AgentID:  agt.ID,
		Argv:     []string{"/bin/sh"},
		LeaseTTL: 10 * time.Second,
	}, orchestrator.ShellCallbacks{
		OnOutput: func(data []byte) {
			if strings.Contains(string(data), "IDLE_READY") {
				select {
				case writtenCh <- struct{}{}:
				default:
				}
			}
		},
		OnExit: func(_ int, reason, snapID string, _ error) {
			gotReason.Store(reason)
			gotSnap.Store(snapID)
		},
	})
	if err != nil {
		t.Fatalf("OpenAgentShell: %v", err)
	}
	if err := sh.Write(ctx, []byte("echo 'idle-edit' > idle_edit.txt && echo IDLE_READY\n")); err != nil {
		t.Fatalf("sh.Write: %v", err)
	}
	select {
	case <-writtenCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for idle write echo")
	}

	// Keep heartbeating lease while shell is idle -> must close with reason="idle_timeout" and snapshot!
	select {
	case <-sh.Closed():
	case <-time.After(4 * time.Second):
		t.Fatalf("shell did not close after ShellIdleTimeout")
	}
	if r, _ := gotReason.Load().(string); r != "idle_timeout" {
		t.Fatalf("idle close reason=%q, want idle_timeout", r)
	}
	_ = gotSnap.Load()
	diffRep, err := h.orch.DiffAgentWorkspace(ctx, agt.ID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace: %v", err)
	}
	if diffRep.CandidateSnapshotID == "" {
		t.Fatalf("expected non-empty verified snapshot after idle timeout close")
	}
	found := false
	for _, ch := range diffRep.Changes {
		if ch.Path == "idle_edit.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("idle_edit.txt missing from diff after idle timeout: %+v", diffRep.Changes)
	}
}

type blockingRemoteAdapter struct {
	startedCh chan struct{}
	releaseCh chan struct{}
}

func (b *blockingRemoteAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID: "yoke-native",
		Capabilities: adapter.Capabilities{
			RemoteExecutor: true,
			Steer:          true,
		},
	}
}

func (b *blockingRemoteAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	return adapter.StartOrWakeResp{NativeSessionID: req.SessionID}, nil
}

func (b *blockingRemoteAdapter) RunTask(ctx context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
	select {
	case b.startedCh <- struct{}{}:
	default:
	}
	select {
	case <-b.releaseCh:
		return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "done"}, nil
	case <-ctx.Done():
		return adapter.TaskOutcome{Status: adapter.TaskCanceled}, ctx.Err()
	}
}

func (b *blockingRemoteAdapter) Deliver(context.Context, adapter.DeliverReq) error { return nil }
func (b *blockingRemoteAdapter) Interrupt(context.Context, string, int) error      { return nil }
func (b *blockingRemoteAdapter) CancelTask(context.Context, string, string) error  { return nil }
func (b *blockingRemoteAdapter) Sleep(context.Context, string) error               { return nil }
func (b *blockingRemoteAdapter) Terminate(context.Context, string) error           { return nil }
func (b *blockingRemoteAdapter) RespondPermission(context.Context, adapter.PermissionDecision) error {
	return nil
}
func (b *blockingRemoteAdapter) AttachPTY(context.Context, adapter.AttachPTYReq) error { return nil }
func (b *blockingRemoteAdapter) Fork(context.Context, adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, adapter.ErrUnsupportedCapability
}

func TestShellExec_ConcurrentTurnWarningWithoutBlocking(t *testing.T) {
	orchestrator.ParallelTest(t)
	blk := &blockingRemoteAdapter{
		startedCh: make(chan struct{}, 2),
		releaseCh: make(chan struct{}),
	}
	h := setupShellExecHarness(t, nil, blk)
	defer h.cleanup()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-concurrent")

	// Open shell #1 BEFORE turn starts; verify it receives OnWarning when turn starts!
	warnCh := make(chan string, 4)
	sh1, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
		AgentID:  agt.ID,
		Argv:     []string{"/bin/sh"},
		LeaseTTL: 10 * time.Second,
	}, orchestrator.ShellCallbacks{
		OnWarning: func(msg string) {
			warnCh <- msg
		},
	})
	if err != nil {
		t.Fatalf("open sh1: %v", err)
	}
	defer func() { _, _, _ = sh1.Close("test_done") }()

	// Enqueue a turn and wait for it to become active.
	if _, err := h.orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{
		AgentID: agt.ID,
		Body:    "run slow task",
	}); err != nil {
		t.Fatalf("DeliverInbox: %v", err)
	}
	select {
	case <-blk.startedCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("blocking turn did not start")
	}

	// Shell #1 must receive a warning without blocking!
	select {
	case w := <-warnCh:
		if !strings.Contains(w, "turn") {
			t.Fatalf("unexpected warning: %q", w)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("existing shell did not receive concurrent turn warning")
	}

	// Shell #2 opened WHILE turn is running must NOT block and must carry ActiveTurnWarning!
	sh2, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
		AgentID:  agt.ID,
		Argv:     []string{"/bin/sh"},
		LeaseTTL: 10 * time.Second,
	}, orchestrator.ShellCallbacks{})
	if err != nil {
		t.Fatalf("open sh2 during active turn: %v", err)
	}
	if !strings.Contains(sh2.ActiveTurnWarning, "currently running") {
		t.Fatalf("expected ActiveTurnWarning on sh2, got %q", sh2.ActiveTurnWarning)
	}
	_, _, _ = sh2.Close("test_done")

	// Exec during active turn must ALSO succeed without blocking and report ActiveTurnWarning!
	execRes, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agt.ID,
		Command: "echo concurrent-ok",
	})
	if err != nil {
		t.Fatalf("ExecAgent during active turn: %v", err)
	}
	if !strings.Contains(execRes.Stdout, "concurrent-ok") || !strings.Contains(execRes.ActiveTurnWarning, "currently running") {
		t.Fatalf("unexpected concurrent exec result: %+v", execRes)
	}

	close(blk.releaseCh)
}

func TestShellExec_B1_RaceOpenWithTerminateRetireAndStop(t *testing.T) {
	orchestrator.ParallelTest(t)
	t.Run("Terminate_during_cold_boot_and_PTYOpen", func(t *testing.T) {
		h := setupShellExecHarness(t, nil, nil)
		defer h.cleanup()
		ctx := context.Background()

		// 1. Cold-boot window: Terminate arrives while CreateSandbox is in flight.
		for iter := 0; iter < 3; iter++ {
			agt := spawnRemoteTestAgent(t, h, "race-term-cold-"+string(rune('a'+iter)))
			entered := make(chan struct{}, 1)
			h.handler.setFaults(80*time.Millisecond, 0, nil, func() {
				select {
				case entered <- struct{}{}:
				default:
				}
			}, nil)

			openDone := make(chan struct {
				sh  *orchestrator.AgentShell
				err error
			}, 1)
			go func() {
				sh, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
					AgentID:  agt.ID,
					Argv:     []string{"/bin/sh"},
					LeaseTTL: 5 * time.Second,
				}, orchestrator.ShellCallbacks{})
				openDone <- struct {
					sh  *orchestrator.AgentShell
					err error
				}{sh, err}
			}()

			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatalf("iter %d: CreateSandbox never entered", iter)
			}

			termDone := make(chan error, 1)
			go func() {
				termDone <- h.orch.Terminate(ctx, agt.ID)
			}()

			select {
			case err := <-termDone:
				if err != nil {
					t.Fatalf("iter %d: Terminate failed: %v", iter, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("iter %d: DEADLOCK in Terminate while OpenAgentShell cold-booting", iter)
			}

			select {
			case res := <-openDone:
				if res.sh != nil {
					_, _, _ = res.sh.Close("cleanup")
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("iter %d: OpenAgentShell hung after Terminate", iter)
			}

			h.handler.setFaults(0, 0, nil, nil, nil)
			if got := h.orch.ActiveShellCount(agt.ID); got != 0 {
				t.Fatalf("iter %d: leaked activeShells=%d", iter, got)
			}
			if got := h.orch.ActiveKeepAliveCount(agt.ID); got != 0 {
				t.Fatalf("iter %d: leaked keepalive leases=%d", iter, got)
			}
			if got := h.handler.activePTYCount(); got != 0 {
				t.Fatalf("iter %d: leaked remote PTYs=%d", iter, got)
			}

			// Verify follow-up operation on the same agent still works cleanly (no wedged lock!).
			if res, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
				AgentID: agt.ID,
				Command: "echo post-race-ok",
			}); err != nil || !strings.Contains(res.Stdout, "post-race-ok") {
				t.Fatalf("iter %d: follow-up ExecAgent failed: res=%+v err=%v", iter, res, err)
			}
		}

		// 2. PTYOpen window: sandbox is already warm, Terminate arrives mid-PTYOpen.
		warmAgt := spawnRemoteTestAgent(t, h, "race-term-pty")
		if _, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
			AgentID: warmAgt.ID,
			Command: "echo warm",
		}); err != nil {
			t.Fatalf("warm ExecAgent: %v", err)
		}
		for iter := 0; iter < 3; iter++ {
			entered := make(chan struct{}, 1)
			h.handler.setFaults(0, 80*time.Millisecond, nil, nil, func() {
				select {
				case entered <- struct{}{}:
				default:
				}
			})

			openDone := make(chan struct {
				sh  *orchestrator.AgentShell
				err error
			}, 1)
			go func() {
				sh, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
					AgentID:  warmAgt.ID,
					Argv:     []string{"/bin/sh"},
					LeaseTTL: 5 * time.Second,
				}, orchestrator.ShellCallbacks{})
				openDone <- struct {
					sh  *orchestrator.AgentShell
					err error
				}{sh, err}
			}()

			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatalf("pty iter %d: PTYOpen never entered", iter)
			}

			termDone := make(chan error, 1)
			go func() {
				termDone <- h.orch.Terminate(ctx, warmAgt.ID)
			}()
			select {
			case err := <-termDone:
				if err != nil {
					t.Fatalf("pty iter %d: Terminate failed: %v", iter, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("pty iter %d: DEADLOCK in Terminate during PTYOpen", iter)
			}
			select {
			case res := <-openDone:
				if res.sh != nil {
					_, _, _ = res.sh.Close("cleanup")
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("pty iter %d: OpenAgentShell hung during PTYOpen cancel", iter)
			}
			h.handler.setFaults(0, 0, nil, nil, nil)
			if h.orch.ActiveShellCount(warmAgt.ID) != 0 || h.orch.ActiveKeepAliveCount(warmAgt.ID) != 0 || h.handler.activePTYCount() != 0 {
				t.Fatalf("pty iter %d: leaked state shells=%d ka=%d ptys=%d", iter,
					h.orch.ActiveShellCount(warmAgt.ID), h.orch.ActiveKeepAliveCount(warmAgt.ID), h.handler.activePTYCount())
			}
		}
	})

	t.Run("Retire_during_cold_boot_and_PTYOpen", func(t *testing.T) {
		h := setupShellExecHarness(t, nil, nil)
		defer h.cleanup()
		ctx := context.Background()

		for iter := 0; iter < 3; iter++ {
			agt := spawnRemoteTestAgent(t, h, "race-retire-"+string(rune('a'+iter)))
			entered := make(chan struct{}, 1)
			h.handler.setFaults(80*time.Millisecond, 0, nil, func() {
				select {
				case entered <- struct{}{}:
				default:
				}
			}, nil)

			openDone := make(chan struct {
				sh  *orchestrator.AgentShell
				err error
			}, 1)
			go func() {
				sh, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
					AgentID:  agt.ID,
					Argv:     []string{"/bin/sh"},
					LeaseTTL: 5 * time.Second,
				}, orchestrator.ShellCallbacks{})
				openDone <- struct {
					sh  *orchestrator.AgentShell
					err error
				}{sh, err}
			}()

			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatalf("retire iter %d: CreateSandbox never entered", iter)
			}

			retireDone := make(chan error, 1)
			go func() {
				_, rerr := h.orch.RetireAgent(ctx, agt.ID, store.RetireRejectIfActive)
				retireDone <- rerr
			}()
			select {
			case err := <-retireDone:
				if err != nil {
					t.Fatalf("retire iter %d: RetireAgent failed: %v", iter, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("retire iter %d: DEADLOCK in RetireAgent during OpenAgentShell", iter)
			}
			select {
			case res := <-openDone:
				if res.sh != nil {
					_, _, _ = res.sh.Close("cleanup")
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("retire iter %d: OpenAgentShell hung during RetireAgent", iter)
			}
			h.handler.setFaults(0, 0, nil, nil, nil)
			if h.orch.ActiveShellCount(agt.ID) != 0 || h.orch.ActiveKeepAliveCount(agt.ID) != 0 || h.handler.activePTYCount() != 0 {
				t.Fatalf("retire iter %d: leaked state shells=%d ka=%d ptys=%d", iter,
					h.orch.ActiveShellCount(agt.ID), h.orch.ActiveKeepAliveCount(agt.ID), h.handler.activePTYCount())
			}
		}
	})

	t.Run("Stop_during_cold_boot", func(t *testing.T) {
		h := setupShellExecHarness(t, nil, nil)
		ctx := context.Background()
		agt := spawnRemoteTestAgent(t, h, "race-stop-cold")

		entered := make(chan struct{}, 1)
		h.handler.setFaults(120*time.Millisecond, 0, nil, func() {
			select {
			case entered <- struct{}{}:
			default:
			}
		}, nil)

		openDone := make(chan struct {
			sh  *orchestrator.AgentShell
			err error
		}, 1)
		go func() {
			sh, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
				AgentID:  agt.ID,
				Argv:     []string{"/bin/sh"},
				LeaseTTL: 5 * time.Second,
			}, orchestrator.ShellCallbacks{})
			openDone <- struct {
				sh  *orchestrator.AgentShell
				err error
			}{sh, err}
		}()

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			h.cleanup()
			t.Fatalf("Stop test: CreateSandbox never entered")
		}

		stopDone := make(chan struct{})
		go func() {
			defer close(stopDone)
			h.cleanup()
		}()
		select {
		case <-stopDone:
		case <-time.After(5 * time.Second):
			t.Fatalf("DEADLOCK in Orchestrator.Stop while OpenAgentShell cold-booting")
		}
		select {
		case res := <-openDone:
			if res.sh != nil {
				_, _, _ = res.sh.Close("cleanup")
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("OpenAgentShell hung after Stop")
		}
		if h.orch.ActiveShellCount(agt.ID) != 0 || h.orch.ActiveKeepAliveCount(agt.ID) != 0 || h.handler.activePTYCount() != 0 {
			t.Fatalf("Stop leaked state shells=%d ka=%d ptys=%d",
				h.orch.ActiveShellCount(agt.ID), h.orch.ActiveKeepAliveCount(agt.ID), h.handler.activePTYCount())
		}
	})
}

func TestShellExec_S1_SnapshotFailureDoesNotOverrideActiveTurn(t *testing.T) {
	orchestrator.ParallelTest(t)
	var failSnap atomic.Bool
	blk := &blockingRemoteAdapter{
		startedCh: make(chan struct{}, 2),
		releaseCh: make(chan struct{}),
	}
	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.RemoteSnapshotHook = func(_ context.Context, _, _ string) error {
			if failSnap.Load() {
				return errors.New("injected zone1 snapshot storage outage")
			}
			return nil
		}
	}, blk)
	defer func() {
		select {
		case <-blk.releaseCh:
		default:
			close(blk.releaseCh)
		}
		h.cleanup()
	}()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-s1-active")

	// Start an active turn and wait until it is running.
	if _, err := h.orch.DeliverInbox(ctx, orchestrator.InboxDeliverRequest{
		AgentID: agt.ID,
		Body:    "long running active turn",
	}); err != nil {
		t.Fatalf("DeliverInbox: %v", err)
	}
	select {
	case <-blk.startedCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("blocking turn did not start")
	}

	// Open shell while turn is active, then fail snapshots on shell close.
	sh, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
		AgentID:  agt.ID,
		Argv:     []string{"/bin/sh"},
		LeaseTTL: 10 * time.Second,
	}, orchestrator.ShellCallbacks{})
	if err != nil {
		t.Fatalf("OpenAgentShell during active turn: %v", err)
	}
	failSnap.Store(true)
	if _, _, cerr := sh.Close("client_close"); cerr != nil {
		t.Fatalf("sh.Close should return cleanly while async snapshot is queued: %v", cerr)
	}
	// Triggering DiffAgentWorkspace forces the queued async snapshot to run mid-turn and fail;
	// verify ErrSnapshotDegraded is returned AND S1 invariant holds (agent stays Active & unblocked!).
	if _, derr := h.orch.DiffAgentWorkspace(ctx, agt.ID); !errors.Is(derr, orchestrator.ErrSnapshotDegraded) {
		t.Fatalf("expected ErrSnapshotDegraded when mid-turn async snapshot fails, got %v", derr)
	}

	// S1 invariant (shell close): agent MUST remain Active & unblocked, while environment is degraded!
	detAfterShell, err := h.ds.GetAgentDetail(agt.ID)
	if err != nil {
		t.Fatalf("GetAgentDetail after shell close: %v", err)
	}
	if detAfterShell.Agent.State != store.AgentStateActive || detAfterShell.Agent.Blocked {
		t.Fatalf("S1 violation after shell close: agent state=%s blocked=%v, want active & unblocked",
			detAfterShell.Agent.State, detAfterShell.Agent.Blocked)
	}
	if detAfterShell.Environment == nil || detAfterShell.Environment.State != "degraded" || !strings.Contains(detAfterShell.Environment.LastError, "outage") {
		t.Fatalf("expected environment state=degraded with last_error after shell snapshot failure, got %+v", detAfterShell.Environment)
	}

	// S1 invariant (exec): failed snapshot on exec while turn is active MUST ALSO keep agent Active & unblocked!
	execRes, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: agt.ID,
		Command: "echo still-running",
	})
	if err != nil {
		t.Fatalf("ExecAgent should still return command output even if post-exec snapshot fails: %v", err)
	}
	if !strings.Contains(execRes.Stdout, "still-running") || execRes.SnapshotID != "" {
		t.Fatalf("unexpected exec result on failed snapshot: %+v", execRes)
	}
	if _, derr := h.orch.DiffAgentWorkspace(ctx, agt.ID); !errors.Is(derr, orchestrator.ErrSnapshotDegraded) {
		t.Fatalf("expected ErrSnapshotDegraded after exec mid-turn snapshot failure, got %v", derr)
	}
	detAfterExec, err := h.ds.GetAgentDetail(agt.ID)
	if err != nil {
		t.Fatalf("GetAgentDetail after exec: %v", err)
	}
	if detAfterExec.Agent.State != store.AgentStateActive || detAfterExec.Agent.Blocked {
		t.Fatalf("S1 violation after exec: agent state=%s blocked=%v, want active & unblocked",
			detAfterExec.Agent.State, detAfterExec.Agent.Blocked)
	}
	if detAfterExec.Environment == nil || detAfterExec.Environment.State != "degraded" {
		t.Fatalf("expected environment state=degraded after exec snapshot failure, got %+v", detAfterExec.Environment)
	}

	failSnap.Store(false)
	close(blk.releaseCh)
}

func TestShellExec_S2_ReconcilerReapsExpiredShellAsynchronously(t *testing.T) {
	snapEntered := make(chan struct{}, 2)
	snapRelease := make(chan struct{})
	var blockSnap atomic.Bool
	h := setupShellExecHarness(t, func(cfg *orchestrator.Config) {
		cfg.TickInterval = 10 * time.Second // drive ReconcileOnce explicitly
		cfg.ShellLeaseTTL = 120 * time.Millisecond
		cfg.ShellIdleTimeout = 10 * time.Second
		cfg.RemoteSnapshotHook = func(ctx context.Context, _, _ string) error {
			if blockSnap.Load() {
				select {
				case snapEntered <- struct{}{}:
				default:
				}
				select {
				case <-snapRelease:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		}
	}, nil)
	defer func() {
		select {
		case <-snapRelease:
		default:
			close(snapRelease)
		}
		h.cleanup()
	}()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-s2-async-reap")
	sh, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
		AgentID:  agt.ID,
		Argv:     []string{"/bin/sh"},
		LeaseTTL: 130 * time.Millisecond,
	}, orchestrator.ShellCallbacks{})
	if err != nil {
		t.Fatalf("OpenAgentShell: %v", err)
	}

	// Arm blocking snapshot hook, wait past the 130ms lease TTL (before 2nd watchdog tick at 200ms).
	blockSnap.Store(true)
	time.Sleep(155 * time.Millisecond)

	start := time.Now()
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 120*time.Millisecond {
		t.Fatalf("S2 violation: ReconcileOnce blocked synchronously on shell close for %s", elapsed)
	}

	// Verify the async close actually entered the snapshot hook, then release it and verify clean completion.
	select {
	case <-snapEntered:
	case <-time.After(3 * time.Second):
		t.Fatalf("async shell close never entered snapshot hook")
	}
	close(snapRelease)

	select {
	case <-sh.Closed():
	case <-time.After(5 * time.Second):
		t.Fatalf("async shell close did not complete")
	}
	if h.orch.ActiveShellCount(agt.ID) != 0 {
		t.Fatalf("expected ActiveShellCount=0 after async reap, got %d", h.orch.ActiveShellCount(agt.ID))
	}
}

func TestShellExec_Nit1_PerStreamTruncationAndFailedEnsureAudit(t *testing.T) {
	orchestrator.ParallelTest(t)
	h := setupShellExecHarness(t, nil, nil)
	defer h.cleanup()
	ctx := context.Background()

	agt := spawnRemoteTestAgent(t, h, "remote-nit1")

	// 1. Stderr-only overflow puts the truncation marker ONLY on stderr, NOT stdout!
	res, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID:        agt.ID,
		Command:        "printf 'clean-stdout' && head -c 2048 /dev/zero | tr '\\0' 'E' >&2",
		MaxOutputBytes: 100,
	})
	if err != nil {
		t.Fatalf("ExecAgent stderr overflow: %v", err)
	}
	if !res.Truncated {
		t.Fatalf("expected Truncated=true")
	}
	if strings.Contains(res.Stdout, "[output truncated") || res.Stdout != "clean-stdout" {
		t.Fatalf("stdout should NOT carry truncation marker when only stderr overflowed: %q", res.Stdout)
	}
	if !strings.Contains(res.Stderr, "[output truncated at 100 bytes]") {
		t.Fatalf("stderr missing truncation marker: %q", res.Stderr)
	}

	// 2. Failed ensureRemoteSandboxForTurn still persists a scrubbed exec audit event!
	coldAgt := spawnRemoteTestAgent(t, h, "remote-nit1-fail-ensure")
	h.handler.setFaults(0, 0, errors.New("simulated cold boot failure"), nil, nil)
	_, err = h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
		AgentID: coldAgt.ID,
		Actor:   "unix:1000",
		Argv:    []string{"curl", "-u", "alice:supersecretpass99", "https://example.com"},
	})
	h.handler.setFaults(0, 0, nil, nil, nil)
	if err == nil {
		t.Fatalf("expected error from failed cold boot")
	}

	events, err := h.ds.ListAgentEvents(coldAgt.ID, 10)
	if err != nil {
		t.Fatalf("ListAgentEvents: %v", err)
	}
	foundFailAudit := false
	for _, ev := range events {
		if ev.Kind != "exec" {
			continue
		}
		if strings.Contains(ev.Summary, "supersecretpass99") {
			t.Fatalf("failed-ensure audit event leaked secret: %s", ev.Summary)
		}
		if strings.Contains(ev.Summary, "simulated cold boot failure") && strings.Contains(ev.Summary, "[redacted]") {
			foundFailAudit = true
		}
	}
	if !foundFailAudit {
		t.Fatalf("expected scrubbed exec audit event on failed ensure, got %+v", events)
	}
}

func TestShellExec_F3_GitSSLCAInfoFromEffectiveEgress(t *testing.T) {
	orchestrator.ParallelTest(t)
	ctx := context.Background()

	t.Run("injects_git_ssl_cainfo_when_gateway_ca_path_reported", func(t *testing.T) {
		const caPath = "/run/yoke-test/modea-gateway-ca.pem"
		h := setupShellExecHarnessWithDriverCfg(t, fakedriver.Config{
			DriverName:      "fake-shell-drv",
			IsolationLevels: []string{"I3"},
			EgressProfiles:  map[string][]string{"git-ro": {"pol-git-ro"}},
			GatewayCAPath:   caPath,
		}, nil, nil)
		defer h.cleanup()

		resSpawn, err := h.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			Name:          "remote-f3-ca",
			SpecRef:       "worker",
			Harness:       "yoke-native",
			Remote:        true,
			DriverName:    "fake-remote",
			EgressProfile: "git-ro",
			WorkDir:       h.repoDir,
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		agt := resSpawn.Detail.Agent

		// Mode A remote ExecRun must receive GIT_SSL_CAINFO=<caPath>.
		execRes, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
			AgentID: agt.ID,
			Command: `printf 'EXEC_CA=%s\n' "$GIT_SSL_CAINFO"`,
		})
		if err != nil || execRes.ExitCode != 0 {
			t.Fatalf("ExecAgent: res=%+v err=%v", execRes, err)
		}
		if strings.TrimSpace(execRes.Stdout) != "EXEC_CA="+caPath {
			t.Fatalf("expected ExecAgent GIT_SSL_CAINFO=%q, got %q", caPath, execRes.Stdout)
		}

		// Mode A remote PTYOpen (interactive shell) must receive GIT_SSL_CAINFO=<caPath>.
		var outBuf bytes.Buffer
		var outMu sync.Mutex
		sh, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
			AgentID: agt.ID,
			Argv:    []string{"/bin/sh", "-c", `printf 'PTY_CA=%s\n' "$GIT_SSL_CAINFO"; exit 0`},
		}, orchestrator.ShellCallbacks{
			OnOutput: func(chunk []byte) {
				outMu.Lock()
				outBuf.Write(chunk)
				outMu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("OpenAgentShell: %v", err)
		}
		select {
		case <-sh.Closed():
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for shell exit")
		}
		outMu.Lock()
		gotPTY := outBuf.String()
		outMu.Unlock()
		if !strings.Contains(gotPTY, "PTY_CA="+caPath) {
			t.Fatalf("expected OpenAgentShell GIT_SSL_CAINFO=%q, got %q", caPath, gotPTY)
		}
	})

	t.Run("omits_git_ssl_cainfo_when_gateway_ca_path_empty", func(t *testing.T) {
		h := setupShellExecHarnessWithDriverCfg(t, fakedriver.Config{
			DriverName:      "fake-shell-drv",
			IsolationLevels: []string{"I3"},
			EgressProfiles:  map[string][]string{"git-ro": {"pol-git-ro"}},
			// Intentionally NO GatewayCAPath!
		}, nil, nil)
		defer h.cleanup()

		resSpawn, err := h.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			Name:          "remote-f3-noca",
			SpecRef:       "worker",
			Harness:       "yoke-native",
			Remote:        true,
			DriverName:    "fake-remote",
			EgressProfile: "git-ro",
			WorkDir:       h.repoDir,
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		agt := resSpawn.Detail.Agent

		execRes, err := h.orch.ExecAgent(ctx, orchestrator.ExecAgentRequest{
			AgentID: agt.ID,
			Command: `if [ -z "${GIT_SSL_CAINFO+x}" ]; then printf 'UNSET\n'; else printf 'SET=%s\n' "$GIT_SSL_CAINFO"; fi`,
		})
		if err != nil || execRes.ExitCode != 0 {
			t.Fatalf("ExecAgent: res=%+v err=%v", execRes, err)
		}
		if strings.TrimSpace(execRes.Stdout) != "UNSET" {
			t.Fatalf("expected GIT_SSL_CAINFO unset in ExecAgent when GatewayCAPath is empty, got %q", execRes.Stdout)
		}

		var outBuf bytes.Buffer
		var outMu sync.Mutex
		sh, err := h.orch.OpenAgentShell(ctx, orchestrator.OpenShellRequest{
			AgentID: agt.ID,
			Argv:    []string{"/bin/sh", "-c", `if [ -z "${GIT_SSL_CAINFO+x}" ]; then printf 'PTY_UNSET\n'; else printf 'PTY_SET=%s\n' "$GIT_SSL_CAINFO"; fi; exit 0`},
		}, orchestrator.ShellCallbacks{
			OnOutput: func(chunk []byte) {
				outMu.Lock()
				outBuf.Write(chunk)
				outMu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("OpenAgentShell: %v", err)
		}
		select {
		case <-sh.Closed():
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for shell exit")
		}
		outMu.Lock()
		gotPTY := outBuf.String()
		outMu.Unlock()
		if !strings.Contains(gotPTY, "PTY_UNSET") {
			t.Fatalf("expected GIT_SSL_CAINFO unset in OpenAgentShell when GatewayCAPath is empty, got %q", gotPTY)
		}
	})
}
