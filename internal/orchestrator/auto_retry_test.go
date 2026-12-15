package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type autoRetryControllableDriver struct {
	*fakedriver.Driver

	mu           sync.Mutex
	createErr    error
	keepaliveErr error
	createCalls  atomic.Int64
}

func newAutoRetryControllableDriver(t *testing.T) *autoRetryControllableDriver {
	t.Helper()
	base, err := fakedriver.New(fakedriver.Config{
		DriverName:      "fake-autoretry-drv",
		IsolationLevels: []string{"I3"},
	})
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	t.Cleanup(func() { _ = base.Close() })
	return &autoRetryControllableDriver{Driver: base}
}

func (d *autoRetryControllableDriver) setFaults(createErr, keepaliveErr error) {
	d.mu.Lock()
	d.createErr = createErr
	d.keepaliveErr = keepaliveErr
	d.mu.Unlock()
}

func (d *autoRetryControllableDriver) CreateSandbox(ctx context.Context, req sandboxdriver.CreateSandboxReq, n sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	d.createCalls.Add(1)
	d.mu.Lock()
	err := d.createErr
	d.mu.Unlock()
	if err != nil {
		return sandboxdriver.CreateSandboxResp{}, err
	}
	return d.Driver.CreateSandbox(ctx, req, n)
}

func (d *autoRetryControllableDriver) Keepalive(ctx context.Context, req sandboxdriver.KeepaliveReq) (sandboxdriver.KeepaliveResp, error) {
	d.mu.Lock()
	err := d.keepaliveErr
	d.mu.Unlock()
	if err != nil {
		return sandboxdriver.KeepaliveResp{}, err
	}
	return d.Driver.Keepalive(ctx, req)
}

type autoRetryEventRecorder struct {
	mu     sync.Mutex
	events []adapter.Event
}

func (r *autoRetryEventRecorder) EmitEvent(ev adapter.Event) {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
}

func (r *autoRetryEventRecorder) EmitUsage(_ adapter.UsageRecord) {}

func (r *autoRetryEventRecorder) autoRetryEventsFor(agentID string) []adapter.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []adapter.Event
	for _, ev := range r.events {
		if ev.Type == "agent.auto_retry" && ev.AgentID == agentID {
			out = append(out, ev)
		}
	}
	return out
}

type autoRetryTestAdapter struct {
	mu          sync.Mutex
	seenPrompts map[string][]string
	runs        atomic.Int64
}

func newAutoRetryTestAdapter() *autoRetryTestAdapter {
	return &autoRetryTestAdapter{
		seenPrompts: make(map[string][]string),
	}
}

func (a *autoRetryTestAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID: "yoke-native",
		Capabilities: adapter.Capabilities{
			RemoteExecutor: true,
		},
	}
}

func (a *autoRetryTestAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	return adapter.StartOrWakeResp{NativeSessionID: "nat_" + req.SessionID}, nil
}

func (a *autoRetryTestAdapter) Deliver(_ context.Context, _ adapter.DeliverReq) error { return nil }

func (a *autoRetryTestAdapter) RunTask(_ context.Context, req adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
	var parts []string
	for _, m := range req.InboxBatch {
		parts = append(parts, m.Body)
	}
	a.mu.Lock()
	a.seenPrompts[req.AgentID] = append(a.seenPrompts[req.AgentID], strings.Join(parts, "\n"))
	a.mu.Unlock()
	a.runs.Add(1)
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
}

func (a *autoRetryTestAdapter) Interrupt(_ context.Context, _ string, _ int) error { return nil }
func (a *autoRetryTestAdapter) CancelTask(_ context.Context, _, _ string) error    { return nil }
func (a *autoRetryTestAdapter) Sleep(_ context.Context, _ string) error            { return nil }
func (a *autoRetryTestAdapter) Terminate(_ context.Context, _ string) error        { return nil }
func (a *autoRetryTestAdapter) RespondPermission(_ context.Context, _ adapter.PermissionDecision) error {
	return nil
}
func (a *autoRetryTestAdapter) AttachPTY(_ context.Context, _ adapter.AttachPTYReq) error {
	return adapter.ErrUnsupportedCapability
}
func (a *autoRetryTestAdapter) Fork(_ context.Context, _ adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, adapter.ErrUnsupportedCapability
}

func initAutoRetrySpecIndex(t *testing.T, tomlContent string) *spec.Index {
	t.Helper()
	repoDir := filepath.Join(t.TempDir(), "specs-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "remote-worker.toml"), []byte(tomlContent), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = gitEnvC(
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q", "-b", "main")
	runGit("add", "remote-worker.toml")
	runGit("commit", "-q", "-m", "commit spec")
	idx, err := spec.NewIndex(repoDir)
	if err != nil {
		t.Fatalf("spec.NewIndex: %v", err)
	}
	return idx
}

func (a *autoRetryTestAdapter) promptsFor(agentID string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.seenPrompts[agentID]...)
}

const autoRetryRemoteSpecTOML = `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-worker"
description = "Remote Mode A worker for auto-retry tests"

[execution]
harnesses = ["yoke-native"]
default_model = "claude-sonnet-4-6"
min_isolation = "I3"

[execution.workspace_policy]
rw_paths = ["**"]

[payload]
permission_mode = "bypassPermissions"
`

type autoRetryHarness struct {
	orch     *Orchestrator
	ds       *store.DaemonStore
	drv      *autoRetryControllableDriver
	adp      *autoRetryTestAdapter
	events   *autoRetryEventRecorder
	hostRepo string

	clockMu sync.Mutex
	curTime time.Time
}

func (h *autoRetryHarness) now() time.Time {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	return h.curTime
}

func (h *autoRetryHarness) advance(d time.Duration) {
	h.clockMu.Lock()
	h.curTime = h.curTime.Add(d)
	h.clockMu.Unlock()
}

func newAutoRetryHarness(t *testing.T, customSpecTOML string, mut func(*Config)) *autoRetryHarness {
	t.Helper()
	tmp := t.TempDir()
	h := &autoRetryHarness{
		drv:      newAutoRetryControllableDriver(t),
		adp:      newAutoRetryTestAdapter(),
		events:   &autoRetryEventRecorder{},
		hostRepo: initReviewGitRepo(t),
		curTime:  time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
	}

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	drvSrv := sandboxdriver.NewServer(h.drv)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = drvSrv.Serve(srvCtx, c2sR, s2cW)
	}()
	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	prov, err := remote.NewProviderWithClient(remote.Config{
		Name:             "cloud",
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     200 * time.Millisecond,
	}, cli)
	if err != nil {
		t.Fatalf("NewProviderWithClient: %v", err)
	}
	t.Cleanup(func() {
		_ = prov.Close()
		srvCancel()
		_ = c2sW.Close()
		_ = s2cR.Close()
		<-srvDone
	})

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	h.ds = ds

	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: h.now},
		Now:             h.now,
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specTOML := autoRetryRemoteSpecTOML
	if customSpecTOML != "" {
		specTOML = customSpecTOML
	}
	specIdx := initAutoRetrySpecIndex(t, specTOML)

	placementDrv := NewLocalPlacementDriver(ds, tmp, h.adp)
	cfg := Config{
		Store:                 ds,
		Driver:                placementDrv,
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud",
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		MaxRescheduleAttempts: 1,
		RescheduleBaseDelay:   1 * time.Second,
		AutoRetryBaseBackoff:  30 * time.Second,
		AutoRetryMaxBackoff:   15 * time.Minute,
		AutoRetryMaxAttempts:  5,
		EventSink:             h.events,
		Leader:                LeaderConfig{LeaseTTL: 24 * time.Hour, Now: h.now},
		RemoteDrivers:         []RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		Now:                   h.now,
	}
	if mut != nil {
		mut(&cfg)
	}
	orch, err := New(cfg)
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })
	h.orch = orch

	if ok, err := orch.Leader().TryAcquire(h.now()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	return h
}

func waitAutoRetryCond(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func (h *autoRetryHarness) driveUntilLaunchFailed(t *testing.T, ctx context.Context, agentID string) store.AgentDetail {
	t.Helper()
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(initial): %v", err)
	}
	waitAutoRetryCond(t, 15*time.Second, "agent "+agentID+" reaches launch_failed", func() bool {
		det, err := h.ds.GetAgentDetail(agentID)
		if err == nil && det.Agent.State == store.AgentStateSleeping && det.Agent.Blocked && det.Agent.BlockedKind == "launch_failed" {
			return true
		}
		if err == nil && det.Agent.State == store.AgentStateRescheduling {
			h.advance(5 * time.Second)
			_ = h.orch.ReconcileOnce(ctx)
		}
		return false
	})
	det, err := h.ds.GetAgentDetail(agentID)
	if err != nil {
		t.Fatalf("GetAgentDetail(%s): %v", agentID, err)
	}
	return det
}

func TestAutoRetry_DriverDownThenRecoversViaProbeRunsWithoutNewMessage(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	h := newAutoRetryHarness(t, "", nil)
	h.drv.setFaults(
		errors.New("dial tcp 127.0.0.1:1: connect: connection refused"),
		errors.New("dial tcp 127.0.0.1:1: connect: connection refused"),
	)

	const agentID = "agt_probe_recover"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: h.hostRepo,
		Prompt:  "original prompt before outage",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}

	det := h.driveUntilLaunchFailed(t, ctx, agentID)
	payload := parseLaunchFailedPayload(det.Agent.BlockedPayloadJSON)
	if payload.Permanent || payload.Cause != LaunchCauseDriverUnavailable {
		t.Fatalf("expected non-permanent cause=%q, got %+v", LaunchCauseDriverUnavailable, payload)
	}

	// While driver is still down, ProbeRemoteDriversOnce must NOT recover or schedule auto-retry.
	if rec, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil || rec != 0 {
		t.Fatalf("ProbeRemoteDriversOnce(still down): rec=%d err=%v, want 0,nil", rec, err)
	}
	if ar := h.orch.AgentAutoRetryStatus(agentID); ar == nil || ar.NextRetryAt != "" {
		t.Fatalf("expected no scheduled nextRetryAt while driver still down, got %+v", ar)
	}

	// Driver recovers -> health probe detects recovery and schedules auto-retry #1 at +30s.
	h.drv.setFaults(nil, nil)
	rec, err := h.orch.ProbeRemoteDriversOnce(ctx)
	if err != nil || rec != 1 {
		t.Fatalf("ProbeRemoteDriversOnce(recovered): rec=%d err=%v, want 1,nil", rec, err)
	}
	ar := h.orch.AgentAutoRetryStatus(agentID)
	if ar == nil || ar.Attempts != 0 || ar.MaxAttempts != 5 || ar.NextRetryAt == "" {
		t.Fatalf("expected scheduled auto-retry 0/5 with NextRetryAt, got %+v", ar)
	}

	// Before 30s elapses, ReconcileOnce must NOT fire the retry yet.
	h.advance(29 * time.Second)
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(29s): %v", err)
	}
	if got := h.adp.promptsFor(agentID); len(got) != 0 {
		t.Fatalf("auto-retry fired early at 29s: prompts=%v", got)
	}

	// Advance past 30s -> agent runs AUTOMATICALLY WITHOUT any new user message!
	h.advance(2 * time.Second)
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(31s): %v", err)
	}
	waitAutoRetryCond(t, 15*time.Second, "agent recovers and runs without new message", func() bool {
		d, derr := h.ds.GetAgentDetail(agentID)
		return derr == nil && d.Agent.State == store.AgentStateIdleWarm && !d.Agent.Blocked
	})

	prompts := h.adp.promptsFor(agentID)
	if len(prompts) != 1 || !strings.Contains(prompts[0], "original prompt before outage") {
		t.Fatalf("expected original queued prompt delivered on auto-retry, got %v", prompts)
	}

	// Verify agent.auto_retry C6 event emitted with attempt=1, max_attempts=5, cause=driver_unavailable.
	evs := h.events.autoRetryEventsFor(agentID)
	if len(evs) != 1 {
		t.Fatalf("expected 1 agent.auto_retry event, got %d (%+v)", len(evs), evs)
	}
	if evs[0].SchemaVersion != adapter.SchemaVersionC6 {
		t.Fatalf("event schema = %q, want %q", evs[0].SchemaVersion, adapter.SchemaVersionC6)
	}
	if gotAtt := evs[0].Payload["attempt"]; gotAtt != 1 {
		t.Fatalf("event attempt = %v, want 1", gotAtt)
	}
	if gotMax := evs[0].Payload["max_attempts"]; gotMax != 5 {
		t.Fatalf("event max_attempts = %v, want 5", gotMax)
	}
	if gotCause := evs[0].Payload["cause"]; gotCause != LaunchCauseDriverUnavailable {
		t.Fatalf("event cause = %v, want %q", gotCause, LaunchCauseDriverUnavailable)
	}

	// Counter resets on success.
	if arAfter := h.orch.AgentAutoRetryStatus(agentID); arAfter != nil {
		t.Fatalf("expected auto-retry state cleared after success, got %+v", arAfter)
	}
}

func TestAutoRetry_SubprocessDriverKillAndReconnectRunsWithoutNewMessage(t *testing.T) {
	ParallelTest(t)
	if runtime.GOOS == "windows" {
		t.Skip("SIGKILL subprocess test is Unix-only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	tmp := t.TempDir()
	driverBin := filepath.Join(tmp, "yoke-fake-sandbox-driver")
	buildCmd := exec.Command("go", "build", "-o", driverBin, "../../cmd/yoke-fake-sandbox-driver")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver: %v\n%s", err, strings.TrimSpace(string(out)))
	}

	downFile := filepath.Join(tmp, "driver.down")
	wrapperBin := filepath.Join(tmp, "driver-wrapper.sh")
	wrapperScript := fmt.Sprintf(`#!/bin/sh
if [ -f %q ]; then
  echo "driver temporarily down" >&2
  exit 1
fi
exec %q "$@"
`, downFile, driverBin)
	if err := os.WriteFile(wrapperBin, []byte(wrapperScript), 0o755); err != nil {
		t.Fatal(err)
	}

	prov, err := remote.NewProvider(remote.Config{
		Name:             "cloud",
		DriverBin:        wrapperBin,
		DriverArgs:       []string{"--isolation", "I3", "--no-suspend"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	// Connect once (healthy), spawn the agent, THEN mark down + SIGKILL driver subprocess
	// so the agent's turn hits ErrDriverLost -> launch_failed.
	if _, err := prov.Connect(ctx); err != nil {
		t.Fatalf("initial Connect: %v", err)
	}
	oldPID := prov.Client().PID()

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime }
	advance := func(d time.Duration) { clockMu.Lock(); curTime = curTime.Add(d); clockMu.Unlock() }

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadow"),
		PrivateStoreDir: filepath.Join(tmp, "priv"),
		FenceValidator:  &workspace.StoreFenceValidator{Store: ds, Now: nowFn},
		Now:             nowFn,
	})
	bs.SetPersistSnapshots(true)
	t.Cleanup(func() { _ = bs.Close(context.Background()) })

	specIdx := initAutoRetrySpecIndex(t, autoRetryRemoteSpecTOML)
	adp := newAutoRetryTestAdapter()
	rec := &autoRetryEventRecorder{}
	orch, err := New(Config{
		Store:                 ds,
		Driver:                NewLocalPlacementDriver(ds, tmp, adp),
		BundleStore:           bs,
		SpecIndex:             specIdx,
		DefaultRemoteDriver:   "cloud",
		MemoryRootDir:         filepath.Join(tmp, "mem"),
		MaxRescheduleAttempts: 1,
		RescheduleBaseDelay:   1 * time.Second,
		AutoRetryBaseBackoff:  30 * time.Second,
		AutoRetryMaxBackoff:   15 * time.Minute,
		AutoRetryMaxAttempts:  5,
		EventSink:             rec,
		Leader:                LeaderConfig{LeaseTTL: 24 * time.Hour, Now: nowFn},
		RemoteDrivers:         []RemoteDriverConfig{{Name: "cloud", Provider: prov, MinIsolation: "I3"}},
		Now:                   nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { orch.Stop() })
	if ok, err := orch.Leader().TryAcquire(nowFn()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	hostRepo := initReviewGitRepo(t)
	const agentID = "agt_subproc_recover"
	if _, err := orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: hostRepo,
		Prompt:  "run after subprocess reconnect",
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(downFile, []byte("down"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(oldPID, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL driver pid %d: %v", oldPID, err)
	}
	waitAutoRetryCond(t, 5*time.Second, "provider unhealthy after SIGKILL", func() bool { return !prov.Healthy() })
	_ = orch.ReconcileOnce(ctx)
	waitAutoRetryCond(t, 15*time.Second, "subprocess launch_failed", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		if derr == nil && det.Agent.State == store.AgentStateSleeping && det.Agent.Blocked && det.Agent.BlockedKind == "launch_failed" {
			return true
		}
		if derr == nil && det.Agent.State == store.AgentStateRescheduling {
			advance(5 * time.Second)
			_ = orch.ReconcileOnce(ctx)
		}
		return false
	})

	// Bring driver back up by removing downFile and running health probe.
	_ = os.Remove(downFile)
	recovered, err := orch.ProbeRemoteDriversOnce(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("ProbeRemoteDriversOnce: recovered=%d err=%v, want 1,nil", recovered, err)
	}
	advance(31 * time.Second)
	if err := orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 15*time.Second, "agent recovers after subprocess reconnect", func() bool {
		det, derr := ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && !det.Agent.Blocked
	})
	if got := adp.promptsFor(agentID); len(got) != 1 || !strings.Contains(got[0], "run after subprocess reconnect") {
		t.Fatalf("unexpected prompts after reconnect: %v", got)
	}
}

func TestAutoRetry_RecoveryViaFirstSuccessfulRPC(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	h := newAutoRetryHarness(t, "", nil)
	h.drv.setFaults(errors.New("transient backend 503 service unavailable"), nil)

	const agentA = "agt_rpc_blocked"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID:      agentA,
		SpecRef: "remote-worker",
		WorkDir: h.hostRepo,
		Prompt:  "agent A blocked during outage",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(A): %v", err)
	}
	h.driveUntilLaunchFailed(t, ctx, agentA)

	// Driver stops failing; WITHOUT calling ProbeRemoteDriversOnce, spawn Agent B whose
	// successful RPC triggers recovery for Agent A!
	h.drv.setFaults(nil, nil)
	const agentB = "agt_rpc_canary"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID:      agentB,
		SpecRef: "remote-worker",
		WorkDir: h.hostRepo,
		Prompt:  "agent B succeeds RPC",
	}); err != nil {
		t.Fatalf("SpawnManagedAgent(B): %v", err)
	}
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(B): %v", err)
	}
	waitAutoRetryCond(t, 15*time.Second, "agent B finishes and schedules agent A auto-retry", func() bool {
		detB, errB := h.ds.GetAgentDetail(agentB)
		arA := h.orch.AgentAutoRetryStatus(agentA)
		return errB == nil && detB.Agent.State == store.AgentStateIdleWarm && arA != nil && arA.NextRetryAt != ""
	})

	// Advance fake clock past 30s -> Agent A runs automatically without a new user message!
	h.advance(31 * time.Second)
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(A retry): %v", err)
	}
	waitAutoRetryCond(t, 15*time.Second, "agent A recovers via RPC success trigger", func() bool {
		detA, errA := h.ds.GetAgentDetail(agentA)
		return errA == nil && detA.Agent.State == store.AgentStateIdleWarm && !detA.Agent.Blocked
	})
	if evs := h.events.autoRetryEventsFor(agentA); len(evs) != 1 {
		t.Fatalf("expected 1 agent.auto_retry event for %s, got %d", agentA, len(evs))
	}
}

// checkDefiniteErrorNeverAutoRetried runs one definite-error scenario end-to-end and
// returns a non-nil error if auto-retry ever fired or was scheduled. Used for BOTH
// normal verification (must return nil) and mutant verification (must return non-nil!).
func checkDefiniteErrorNeverAutoRetried(t *testing.T, errLabel string, injectedErr error, enableMutant bool) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	h := newAutoRetryHarness(t, "", nil)
	h.orch.testMutantAutoRetryDefiniteError = enableMutant
	h.drv.setFaults(injectedErr, nil)

	agentID := "agt_def_" + errLabel
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: h.hostRepo,
		Prompt:  "trigger definite error " + errLabel,
	}); err != nil {
		return fmt.Errorf("SpawnManagedAgent: %w", err)
	}
	det := h.driveUntilLaunchFailed(t, ctx, agentID)
	payload := parseLaunchFailedPayload(det.Agent.BlockedPayloadJSON)
	if !payload.Permanent {
		return fmt.Errorf("expected permanent=true for %s, got %+v", errLabel, payload)
	}
	createsAfterFail := h.drv.createCalls.Load()

	// Simulate the driver going down and then recovering via health probe.
	h.orch.markRemoteDriverUnavailableByName("cloud", "simulated outage")
	h.drv.setFaults(nil, nil)
	if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
		return fmt.Errorf("ProbeRemoteDriversOnce: %w", err)
	}

	// Advance fake clock well past backoff and reconcile multiple times.
	for i := 0; i < 3; i++ {
		h.advance(5 * time.Minute)
		if err := h.orch.ReconcileOnce(ctx); err != nil {
			return fmt.Errorf("ReconcileOnce(%d): %w", i, err)
		}
	}

	if ar := h.orch.AgentAutoRetryStatus(agentID); ar != nil {
		return fmt.Errorf("definite error %s unexpectedly scheduled auto-retry: %+v", errLabel, ar)
	}
	if evs := h.events.autoRetryEventsFor(agentID); len(evs) > 0 {
		return fmt.Errorf("definite error %s unexpectedly emitted %d agent.auto_retry events", errLabel, len(evs))
	}
	if got := h.drv.createCalls.Load(); got != createsAfterFail {
		return fmt.Errorf("definite error %s unexpectedly triggered extra CreateSandbox calls (%d -> %d)", errLabel, createsAfterFail, got)
	}
	return nil
}

func TestAutoRetry_DefiniteErrorsNeverAutoRetriedAndMutant(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{name: "bad_spec", err: fmt.Errorf("unsupported profile: %w", sandboxdriver.ErrNotSupported)},
		{name: "invalid_params", err: fmt.Errorf("bad field: %w", sandboxdriver.ErrInvalidParams)},
		{name: "auth_401", err: errors.New("POST /sandboxes returned HTTP 401 Unauthorized")},
		{name: "auth_403", err: errors.New("POST /sandboxes returned HTTP 403 Forbidden")},
		{name: "quota_typed", err: fmt.Errorf("max sandboxes: %w", sandboxdriver.ErrLimitExceeded)},
		{name: "quota_msg", err: errors.New("sandbox quota exceeded for team")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkDefiniteErrorNeverAutoRetried(t, tc.name, tc.err, false); err != nil {
				t.Fatalf("normal check failed: %v", err)
			}
		})
	}

	// Mutant proof: when auto-retry fires for a definite error, the exact same check MUST FAIL!
	t.Run("mutant_definite_error_retry_caught", func(t *testing.T) {
		if err := checkDefiniteErrorNeverAutoRetried(t, "invalid_params_mutant", sandboxdriver.ErrInvalidParams, true); err == nil {
			t.Fatalf("MUTANT SURVIVED: test failed to catch auto-retry firing on a definite error!")
		}
	})
}

func TestAutoRetry_NeverRetriesBudgetBlockedHeldOrRetired(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Budget-blocked agent (ErrUntrackedModelBudgetBlocked) is NEVER auto-retried.
	t.Run("budget_blocked", func(t *testing.T) {
		modelsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"items":[{"id":"truly-unknown-model"}]}`)
		}))
		t.Cleanup(modelsSrv.Close)
		llmProv := provider.NewOpenAIProvider("gw", modelsSrv.URL+"/v1", func() string { return "key" }, false)
		llmProv.SetModelsURL(modelsSrv.URL + "/catalog/models")

		untrackedSpec := strings.Replace(autoRetryRemoteSpecTOML, `default_model = "claude-sonnet-4-6"`, `default_model = "gw/truly-unknown-model"`, 1)
		h := newAutoRetryHarness(t, untrackedSpec, func(cfg *Config) {
			cfg.Provider = llmProv
			cfg.DefaultModel = "gw/truly-unknown-model"
			cfg.DailyBudgetUSD = 0
			cfg.AllowUntrackedCost = false
		})
		const agentID = "agt_budget_blocked"
		if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID:      agentID,
			SpecRef: "remote-worker",
			WorkDir: h.hostRepo,
			Prompt:  "blocked by untracked model budget",
		}); err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		// Enable daily budget before turn so pre-turn gate hits ErrUntrackedModelBudgetBlocked.
		h.orch.cfg.DailyBudgetUSD = 3.0
		det := h.driveUntilLaunchFailed(t, ctx, agentID)
		p := parseLaunchFailedPayload(det.Agent.BlockedPayloadJSON)
		if !p.Permanent || p.Cause != LaunchCauseBudgetBlocked {
			t.Fatalf("expected budget_blocked permanent payload, got %+v", p)
		}

		h.orch.markRemoteDriverUnavailableByName("cloud", "outage")
		if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
			t.Fatal(err)
		}
		h.advance(5 * time.Minute)
		_ = h.orch.ReconcileOnce(ctx)
		if ar := h.orch.AgentAutoRetryStatus(agentID); ar != nil {
			t.Fatalf("budget-blocked agent must never get auto-retry, got %+v", ar)
		}
		if evs := h.events.autoRetryEventsFor(agentID); len(evs) != 0 {
			t.Fatalf("budget-blocked agent must emit 0 agent.auto_retry events, got %d", len(evs))
		}
	})

	// 2. Held agent is NEVER auto-retried.
	t.Run("held_agent", func(t *testing.T) {
		h := newAutoRetryHarness(t, "", nil)
		h.drv.setFaults(errors.New("connection refused"), errors.New("connection refused"))
		const agentID = "agt_held_no_retry"
		if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID:      agentID,
			SpecRef: "remote-worker",
			WorkDir: h.hostRepo,
			Prompt:  "do not retry while held",
		}); err != nil {
			t.Fatal(err)
		}
		h.driveUntilLaunchFailed(t, ctx, agentID)

		// Mark agent held in-memory and in SQLite.
		fence, _ := h.orch.Leader().Fence()
		if err := h.ds.TransitionAgentState(fence, agentID, store.AgentStateHeld, "", nil, h.now()); err != nil {
			t.Fatalf("TransitionAgentState(held): %v", err)
		}
		h.orch.mu.Lock()
		h.orch.held[agentID] = struct{}{}
		h.orch.mu.Unlock()
		h.orch.cancelAutoRetrySchedule(agentID)

		// Recover driver -> held agent MUST NOT be scheduled or run.
		h.drv.setFaults(nil, nil)
		if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
			t.Fatal(err)
		}
		h.advance(5 * time.Minute)
		_ = h.orch.ReconcileOnce(ctx)
		if evs := h.events.autoRetryEventsFor(agentID); len(evs) != 0 {
			t.Fatalf("held agent must emit 0 agent.auto_retry events, got %d", len(evs))
		}
		if got := h.adp.promptsFor(agentID); len(got) != 0 {
			t.Fatalf("held agent must not run, got prompts=%v", got)
		}
	})

	// 3. Retired agent is NEVER auto-retried.
	t.Run("retired_agent", func(t *testing.T) {
		h := newAutoRetryHarness(t, "", nil)
		h.drv.setFaults(errors.New("connection refused"), errors.New("connection refused"))
		const agentID = "agt_retired_no_retry"
		if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
			ID:      agentID,
			SpecRef: "remote-worker",
			WorkDir: h.hostRepo,
			Prompt:  "do not retry after retire",
		}); err != nil {
			t.Fatal(err)
		}
		h.driveUntilLaunchFailed(t, ctx, agentID)

		if _, err := h.orch.RetireAgentWithCommit(ctx, agentID, store.RetireRejectIfActive, func(pol store.RetireChildPolicy) (store.Agent, error) {
			return h.ds.RetireAgent(agentID, pol, h.now())
		}); err != nil {
			t.Fatalf("RetireAgentWithCommit: %v", err)
		}

		// Recover driver -> retired agent MUST NOT be auto-retried.
		h.drv.setFaults(nil, nil)
		if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
			t.Fatal(err)
		}
		h.advance(5 * time.Minute)
		_ = h.orch.ReconcileOnce(ctx)
		if ar := h.orch.AgentAutoRetryStatus(agentID); ar != nil {
			t.Fatalf("retired agent must have nil auto-retry status, got %+v", ar)
		}
		if evs := h.events.autoRetryEventsFor(agentID); len(evs) != 0 {
			t.Fatalf("retired agent must emit 0 agent.auto_retry events, got %d", len(evs))
		}
	})
}

func TestAutoRetry_ExponentialBackoffCapAndResets(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Verify backoff helper directly, including the 15m cap.
	h := newAutoRetryHarness(t, "", nil)
	wantDelays := []time.Duration{
		30 * time.Second,
		60 * time.Second,
		120 * time.Second,
		240 * time.Second,
		480 * time.Second,
		15 * time.Minute, // 960s -> capped at 15m (900s)
		15 * time.Minute,
	}
	for i, want := range wantDelays {
		if got := h.orch.autoRetryBackoff(i); got != want {
			t.Fatalf("autoRetryBackoff(%d) = %s, want %s", i, got, want)
		}
	}

	// End-to-end 5-attempt backoff + cap verification under fake clock!
	// Keepalive succeeds while CreateSandbox still returns transient error so each
	// recovery triggers the next exponential backoff step until cap=5 is exhausted.
	h.drv.setFaults(errors.New("transient backend 503 service unavailable"), nil)

	const agentID = "agt_backoff_cap"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: h.hostRepo,
		Prompt:  "test 5 retries with backoff",
	}); err != nil {
		t.Fatal(err)
	}
	h.driveUntilLaunchFailed(t, ctx, agentID)

	expectedBackoffs := []time.Duration{
		30 * time.Second,
		60 * time.Second,
		120 * time.Second,
		240 * time.Second,
		480 * time.Second,
	}
	for attemptIdx, wantDelay := range expectedBackoffs {
		wantAttempt := attemptIdx + 1
		rec, err := h.orch.ProbeRemoteDriversOnce(ctx)
		if err != nil || rec != 1 {
			t.Fatalf("attempt %d: ProbeRemoteDriversOnce got rec=%d err=%v, want 1,nil", wantAttempt, rec, err)
		}
		ar := h.orch.AgentAutoRetryStatus(agentID)
		if ar == nil || ar.Attempts != attemptIdx || ar.MaxAttempts != 5 || ar.NextRetryAt == "" {
			t.Fatalf("attempt %d: unexpected status before timer: %+v", wantAttempt, ar)
		}
		nextAt, err := time.Parse(time.RFC3339Nano, ar.NextRetryAt)
		if err != nil {
			t.Fatalf("parse NextRetryAt %q: %v", ar.NextRetryAt, err)
		}
		if gotDelay := nextAt.Sub(h.now()); gotDelay != wantDelay {
			t.Fatalf("attempt %d: scheduled delay = %s, want %s", wantAttempt, gotDelay, wantDelay)
		}

		// 1 second before due: must NOT fire yet.
		h.advance(wantDelay - time.Second)
		if err := h.orch.ReconcileOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if gotEvs := len(h.events.autoRetryEventsFor(agentID)); gotEvs != attemptIdx {
			t.Fatalf("attempt %d fired early at %s: events=%d, want %d", wantAttempt, wantDelay-time.Second, gotEvs, attemptIdx)
		}

		// Advance past due: fires attempt #wantAttempt, fails transiently again.
		createsBefore := h.drv.createCalls.Load()
		h.advance(2 * time.Second)
		if err := h.orch.ReconcileOnce(ctx); err != nil {
			t.Fatal(err)
		}
		waitAutoRetryCond(t, 15*time.Second, fmt.Sprintf("auto-retry attempt %d finishes failing", wantAttempt), func() bool {
			return h.drv.createCalls.Load() > createsBefore && !h.orch.isInFlight(agentID)
		})
		evs := h.events.autoRetryEventsFor(agentID)
		if len(evs) != wantAttempt {
			t.Fatalf("after attempt %d: expected %d agent.auto_retry events, got %d", wantAttempt, wantAttempt, len(evs))
		}
		if evs[attemptIdx].Payload["attempt"] != wantAttempt {
			t.Fatalf("event[%d] attempt = %v, want %d", attemptIdx, evs[attemptIdx].Payload["attempt"], wantAttempt)
		}
	}

	// 6th recovery after 5 attempts exhausted MUST NOT schedule a 6th retry!
	createsAtCap := h.drv.createCalls.Load()
	if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
		t.Fatal(err)
	}
	arCap := h.orch.AgentAutoRetryStatus(agentID)
	if arCap == nil || arCap.Attempts != 5 || arCap.NextRetryAt != "" {
		t.Fatalf("at 5/5 cap: expected Attempts=5 and empty NextRetryAt, got %+v", arCap)
	}
	h.advance(30 * time.Minute)
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.events.autoRetryEventsFor(agentID)) != 5 || h.drv.createCalls.Load() != createsAtCap {
		t.Fatalf("cap of 5 auto-retries was exceeded: events=%d creates=%d (was %d)",
			len(h.events.autoRetryEventsFor(agentID)), h.drv.createCalls.Load(), createsAtCap)
	}

	// New user message MUST reset the auto-retry counter!
	if _, err := h.orch.DeliverInbox(ctx, InboxDeliverRequest{
		AgentID:  agentID,
		SenderID: "user",
		Mode:     "follow_up",
		Urgency:  "immediate",
		Body:     "new user message resets retry counter",
	}); err != nil {
		t.Fatalf("DeliverInbox: %v", err)
	}
	if arReset := h.orch.AgentAutoRetryStatus(agentID); arReset != nil {
		t.Fatalf("expected auto-retry counter reset on new user message, got %+v", arReset)
	}

	// Now let driver stay healthy and verify the agent runs cleanly!
	h.drv.setFaults(nil, nil)
	if err := h.orch.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	waitAutoRetryCond(t, 15*time.Second, "agent succeeds after new user message", func() bool {
		det, derr := h.ds.GetAgentDetail(agentID)
		return derr == nil && det.Agent.State == store.AgentStateIdleWarm && !det.Agent.Blocked
	})
}

func TestAutoRetry_MaxBackoffCap15mEnforcedEndToEnd(t *testing.T) {
	ParallelTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Configure base=5m, max=15m to verify 5m -> 10m -> 15m -> 15m end-to-end.
	h := newAutoRetryHarness(t, "", func(cfg *Config) {
		cfg.AutoRetryBaseBackoff = 5 * time.Minute
		cfg.AutoRetryMaxBackoff = 15 * time.Minute
	})
	h.drv.setFaults(errors.New("transient backend 503 service unavailable"), nil)

	const agentID = "agt_cap15m"
	if _, err := h.orch.SpawnManagedAgent(ctx, SpawnRequest{
		ID:      agentID,
		SpecRef: "remote-worker",
		WorkDir: h.hostRepo,
		Prompt:  "verify 15m cap",
	}); err != nil {
		t.Fatal(err)
	}
	h.driveUntilLaunchFailed(t, ctx, agentID)

	want := []time.Duration{5 * time.Minute, 10 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, d := range want {
		if _, err := h.orch.ProbeRemoteDriversOnce(ctx); err != nil {
			t.Fatal(err)
		}
		ar := h.orch.AgentAutoRetryStatus(agentID)
		if ar == nil || ar.NextRetryAt == "" {
			t.Fatalf("step %d: missing NextRetryAt: %+v", i, ar)
		}
		nextAt, _ := time.Parse(time.RFC3339Nano, ar.NextRetryAt)
		if got := nextAt.Sub(h.now()); got != d {
			t.Fatalf("step %d: delay = %s, want %s", i, got, d)
		}
		before := h.drv.createCalls.Load()
		h.advance(d + time.Second)
		if err := h.orch.ReconcileOnce(ctx); err != nil {
			t.Fatal(err)
		}
		waitAutoRetryCond(t, 15*time.Second, fmt.Sprintf("step %d finishes", i), func() bool {
			return h.drv.createCalls.Load() > before && !h.orch.isInFlight(agentID)
		})
	}
}

func TestOrchestratorHostGitLocaleProof(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell git shim test is Unix-only")
	}
	repoDir := initReviewGitRepo(t)
	nonGitDir := t.TempDir()

	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("LookPath(git): %v", err)
	}
	shimDir := t.TempDir()
	shimPath := filepath.Join(shimDir, "git")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$LC_ALL" != "C" ] || [ "$LANG" != "C" ]; then
  echo "fatal: erreur locale non-C (LC_ALL=$LC_ALL LANG=$LANG)" >&2
  exit 128
fi
exec %q "$@"
`, realGit)
	if err := os.WriteFile(shimPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("LC_ALL", "fr_FR.UTF-8")
	t.Setenv("LANG", "de_DE.UTF-8")
	t.Setenv("LANGUAGE", "fr:de")
	t.Setenv("LC_MESSAGES", "fr_FR.UTF-8")

	ctx := context.Background()
	if err := validateGitRepo(ctx, repoDir); err != nil {
		t.Fatalf("validateGitRepo(valid): %v", err)
	}
	if err := validateGitRepo(ctx, nonGitDir); !errors.Is(err, ErrGitRepoRequired) {
		t.Fatalf("validateGitRepo(non-git): want ErrGitRepoRequired, got %v", err)
	}
	if err := validateRepoRef(ctx, "main"); err != nil {
		t.Fatalf("validateRepoRef(main): %v", err)
	}
	if oid, _, err := resolvePinnedRepoRef(ctx, repoDir, "HEAD"); err != nil || oid == "" {
		t.Fatalf("resolvePinnedRepoRef(HEAD): oid=%q err=%v", oid, err)
	}
	if _, _, err := resolvePinnedRepoRef(ctx, repoDir, "refs/heads/no-such-branch"); !errors.Is(err, ErrInvalidRepoRef) {
		t.Fatalf("resolvePinnedRepoRef(missing): want ErrInvalidRepoRef, got %v", err)
	}
	if dirty, err := isGitCheckoutDirty(ctx, repoDir); err != nil || dirty {
		t.Fatalf("isGitCheckoutDirty(clean): dirty=%v err=%v", dirty, err)
	}
}
