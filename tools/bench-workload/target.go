package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const mirrorVirtualHost = "mirror.yoke.internal"

// SessionConfig configures a single sandbox session created for one (repo, rep) execution.
type SessionConfig struct {
	RepoID  string
	Rep     int
	Toggles ToggleSet
	ROPaths []string
}

// Target represents a benchmark execution backend ("fake" or "bwrap").
type Target interface {
	Name() string
	DriverInfo() DriverInfo
	NewSession(ctx context.Context, cfg SessionConfig) (SandboxSession, error)
	Close() error
}

// SandboxSession represents one active sandbox instance and its metrics hooks.
type SandboxSession interface {
	Executor() executor.WorkspaceExecutor
	WorkDir() string
	HomeDir() string
	HostWorkDir() string
	MirrorBaseURL() string
	PH1WallMS() float64
	PH1ExecMS() float64
	ExecModelCall(ctx context.Context, fixture string, timeout time.Duration) (ModelProbeResult, time.Duration, time.Duration, error)
	ResetPhaseMetrics()
	SnapshotPhaseMetrics() (netIn, netOut, guestPeakRSS, hostPeakRSS int64)
	Close(ctx context.Context) error
}

// ---- fake-driver Target (sandboxdriver.Client + executor.RemoteExecutor) ----

type fakeTarget struct {
	driverBin     string
	tempDriverBin string
	client        *sandboxdriver.Client
	driverInfo    DriverInfo
	mirrorServer  *MirrorServer
	fakeModel     *FakeModelServer
	gatewayBroker *broker.EgressBroker
	extraBinPath  string
}

// NewFakeTarget launches the fake sandbox driver over pkg/sandboxdriver.Client
// (building ./cmd/yoke-fake-sandbox-driver into a temp binary if driverBin is empty)
// and completes driver.handshake.
func NewFakeTarget(ctx context.Context, driverBin string, ms *MirrorServer, fm *FakeModelServer, gw *broker.EgressBroker) (Target, error) {
	var tempBin string
	bin := strings.TrimSpace(driverBin)
	if bin == "" {
		built, err := buildFakeDriverBinary(ctx)
		if err != nil {
			return nil, err
		}
		bin = built
		tempBin = built
	}

	// Ensure PATH passed to driver subprocess includes discovered host toolchain dirs
	// (go, uv, ruff) so fake-driver commands find the exact same toolchain as bwrap.
	_, extraBins, _ := DiscoverHostToolchains()
	extraPath := os.Getenv("PATH")
	if len(extraBins) > 0 {
		extraPath = strings.Join(extraBins, ":") + ":" + extraPath
	}

	client, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
		Command:          bin,
		Env:              []string{"PATH=" + extraPath},
		DisableKeepalive: true,
		ClientName:       "yoke-bench-workload",
		ClientVersion:    "p0",
	})
	if err != nil {
		if tempBin != "" {
			_ = os.RemoveAll(filepath.Dir(tempBin))
		}
		return nil, fmt.Errorf("start fake sandbox driver %q: %w", bin, err)
	}

	hs, err := client.Handshake(ctx)
	if err != nil {
		_ = client.Close()
		if tempBin != "" {
			_ = os.RemoveAll(filepath.Dir(tempBin))
		}
		return nil, fmt.Errorf("driver.handshake: %w", err)
	}

	iso, _ := sandboxdriver.MaxIsolationLevel(hs.IsolationLevels)
	if iso == "" {
		iso = "I1"
	}
	var sleepTiers []string
	if hs.Capabilities.SleepTiers != nil {
		for _, st := range hs.Capabilities.SleepTiers.Tiers {
			sleepTiers = append(sleepTiers, st.Tier)
		}
	}

	info := DriverInfo{
		Name:      hs.Name,
		Version:   hs.DriverVersion,
		Protocol:  hs.ProtocolVersion,
		Isolation: iso,
		Capabilities: DriverCapabilities{
			SuspendResume:             hs.Capabilities.SuspendResume,
			EgressCredentialInjection: hs.Capabilities.EgressCredentialInjection,
			SleepTiers:                sleepTiers,
		},
	}

	return &fakeTarget{
		driverBin:     bin,
		tempDriverBin: tempBin,
		client:        client,
		driverInfo:    info,
		mirrorServer:  ms,
		fakeModel:     fm,
		gatewayBroker: gw,
		extraBinPath:  extraPath,
	}, nil
}

func buildFakeDriverBinary(ctx context.Context) (string, error) {
	tmpDir, err := os.MkdirTemp("", "bench-fake-driver-*")
	if err != nil {
		return "", err
	}
	outBin := filepath.Join(tmpDir, "yoke-fake-sandbox-driver")
	cmd := exec.CommandContext(ctx, "go", "build", "-o", outBin, "./cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", fmt.Errorf("build ./cmd/yoke-fake-sandbox-driver: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return outBin, nil
}

func (t *fakeTarget) Name() string           { return "fake" }
func (t *fakeTarget) DriverInfo() DriverInfo { return t.driverInfo }

func (t *fakeTarget) NewSession(ctx context.Context, cfg SessionConfig) (SandboxSession, error) {
	limits, err := ResourceLimitsForSize(cfg.Toggles.Size)
	if err != nil {
		return nil, err
	}

	// PH1: wall time from sandbox.create through first exec.run(["true"]) returning exit 0.
	ph1Start := time.Now()
	createResp, err := t.client.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		SandboxID:    fmt.Sprintf("bench-%s-r%d-%d", cfg.RepoID, cfg.Rep, time.Now().UnixNano()),
		MinIsolation: t.driverInfo.Isolation,
		Limits: sandboxdriver.ResourceLimits{
			MaxPIDs:          limits.MaxPIDs,
			MaxMemoryBytes:   limits.MaxMemoryBytes,
			MaxCPUPercent:    limits.MaxCPUPercent,
			MaxFileSizeBytes: limits.MaxFileSizeBytes,
			TmpfsSizeBytes:   limits.TmpfsSizeBytes,
		},
		Env: map[string]string{
			"PATH":        t.extraBinPath,
			"GOTOOLCHAIN": "local",
			"GOMAXPROCS":  fmt.Sprintf("%d", max(1, limits.MaxCPUPercent/100)),
		},
		Labels: map[string]string{
			"bench_repo": cfg.RepoID,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("sandbox.create: %w", err)
	}

	remExec, err := executor.NewRemoteExecutor(t.client, createResp.SandboxID)
	if err != nil {
		_, _ = t.client.DestroySandbox(context.Background(), createResp.SandboxID)
		return nil, fmt.Errorf("bind RemoteExecutor: %w", err)
	}

	trueResp, err := remExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"true"},
		Timeout: 30 * time.Second,
	})
	ph1Wall := time.Since(ph1Start)
	if err != nil || trueResp.ExitCode != 0 {
		_, _ = t.client.DestroySandbox(context.Background(), createResp.SandboxID)
		return nil, fmt.Errorf("PH1 first exec true failed: exit=%d err=%v stderr=%s", trueResp.ExitCode, err, strings.TrimSpace(trueResp.Stderr))
	}

	// Resolve sandbox-visible WORKDIR and HOME outside PH1 timing.
	workDir := createResp.WorkDir
	homeDir := os.Getenv("HOME")
	probeResp, perr := remExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"/bin/sh", "-c", `pwd; printf '%s\n' "${HOME:-}"`},
		Timeout: 15 * time.Second,
	})
	if perr == nil && probeResp.ExitCode == 0 {
		lines := strings.Split(strings.TrimRight(probeResp.Stdout, "\n"), "\n")
		if len(lines) >= 1 && strings.TrimSpace(lines[0]) != "" {
			workDir = strings.TrimSpace(lines[0])
		}
		if len(lines) >= 2 && strings.TrimSpace(lines[1]) != "" {
			homeDir = strings.TrimSpace(lines[1])
		}
	}
	hostWorkDir := ""
	if workDir != "" {
		if fi, serr := os.Stat(workDir); serr == nil && fi.IsDir() {
			hostWorkDir = workDir
		}
	}

	s := &fakeSession{
		target:      t,
		sandboxID:   createResp.SandboxID,
		exec:        remExec,
		workDir:     workDir,
		homeDir:     homeDir,
		hostWorkDir: hostWorkDir,
		ph1WallMS:   float64(ph1Wall.Microseconds()) / 1000.0,
		ph1ExecMS:   float64(trueResp.Duration.Microseconds()) / 1000.0,
	}
	s.ResetPhaseMetrics()
	return s, nil
}

func (t *fakeTarget) Close() error {
	var err error
	if t.client != nil {
		err = t.client.Close()
	}
	if t.tempDriverBin != "" {
		_ = os.RemoveAll(filepath.Dir(t.tempDriverBin))
	}
	return err
}

type fakeSession struct {
	target      *fakeTarget
	sandboxID   string
	exec        *executor.RemoteExecutor
	workDir     string
	homeDir     string
	hostWorkDir string
	ph1WallMS   float64
	ph1ExecMS   float64

	baseMirrorIn  int64
	baseMirrorOut int64
	baseGWIn      int64
	baseGWOut     int64
	peakRSS       atomic.Int64
}

func (s *fakeSession) Executor() executor.WorkspaceExecutor { return s.exec }
func (s *fakeSession) WorkDir() string                      { return s.workDir }
func (s *fakeSession) HomeDir() string                      { return s.homeDir }
func (s *fakeSession) HostWorkDir() string                  { return s.hostWorkDir }
func (s *fakeSession) MirrorBaseURL() string                { return s.target.mirrorServer.URL() }
func (s *fakeSession) PH1WallMS() float64                   { return s.ph1WallMS }
func (s *fakeSession) PH1ExecMS() float64                   { return s.ph1ExecMS }

func (s *fakeSession) ResetPhaseMetrics() {
	s.baseMirrorIn = s.target.mirrorServer.BytesIn()
	s.baseMirrorOut = s.target.mirrorServer.BytesOut()
	s.baseGWIn = s.target.gatewayBroker.BytesIn()
	s.baseGWOut = s.target.gatewayBroker.BytesOut()
	s.peakRSS.Store(0)
	if pid := s.target.client.PID(); pid > 0 {
		if r := ReadProcessTreeRSSBytes(pid); r > 0 {
			s.peakRSS.Store(r)
		}
	}
}

func (s *fakeSession) SnapshotPhaseMetrics() (netIn, netOut, guestPeakRSS, hostPeakRSS int64) {
	netIn = (s.target.mirrorServer.BytesIn() - s.baseMirrorIn) + (s.target.gatewayBroker.BytesIn() - s.baseGWIn)
	netOut = (s.target.mirrorServer.BytesOut() - s.baseMirrorOut) + (s.target.gatewayBroker.BytesOut() - s.baseGWOut)
	if pid := s.target.client.PID(); pid > 0 {
		if cur := ReadProcessTreeRSSBytes(pid); cur > s.peakRSS.Load() {
			s.peakRSS.Store(cur)
		}
	}
	guestPeakRSS = s.peakRSS.Load()
	_, selfHWM := ReadProcessRSSBytes(os.Getpid())
	hostPeakRSS = selfHWM
	return netIn, netOut, guestPeakRSS, hostPeakRSS
}

func (s *fakeSession) ExecModelCall(ctx context.Context, fixture string, timeout time.Duration) (ModelProbeResult, time.Duration, time.Duration, error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	argv := BuildModelProbeArgv(
		"unix",
		s.target.gatewayBroker.SocketPath(),
		fmt.Sprintf("%s:%d", broker.DefaultVirtualHost, broker.DefaultBridgePort),
		s.target.fakeModel.Placeholder(),
		fixture,
	)
	t0 := time.Now()
	resp, err := s.exec.Exec(ctx, executor.ExecReq{
		Argv:    argv,
		Timeout: timeout,
	})
	wall := time.Since(t0)
	if err != nil {
		return ModelProbeResult{}, wall, 0, err
	}
	if resp.ExitCode != 0 {
		return ModelProbeResult{}, wall, resp.Duration, fmt.Errorf("PH9 probe exited %d: %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))
	}
	var pr ModelProbeResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(resp.Stdout)), &pr); err != nil {
		return ModelProbeResult{}, wall, resp.Duration, fmt.Errorf("parse PH9 probe output %q: %w", strings.TrimSpace(resp.Stdout), err)
	}
	return pr, wall, resp.Duration, nil
}

func (s *fakeSession) Close(ctx context.Context) error {
	if s.hostWorkDir != "" {
		_ = filepath.WalkDir(s.hostWorkDir, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := s.target.client.DestroySandbox(cctx, s.sandboxID)
	return err
}

// ---- bwrap Target (benchmark WorkspaceExecutor over bwrap.Provider, D3) ----

type bwrapTarget struct {
	provider      *bwrap.Provider
	driverInfo    DriverInfo
	mirrorServer  *MirrorServer
	mirrorBroker  *broker.EgressBroker
	fakeModel     *FakeModelServer
	gatewayBroker *broker.EgressBroker
	brokerDir     string
	toolchainRO   []string
	extraBins     []string
	goRoot        string
}

// NewBwrapTarget verifies Linux I2 bwrap prerequisites fail-closed once and starts
// the corpus-mirror EgressBroker for jailed PH3-PH7 traffic.
func NewBwrapTarget(ctx context.Context, ms *MirrorServer, fm *FakeModelServer, gw *broker.EgressBroker) (Target, error) {
	probeProvider := bwrap.NewProvider()
	prereqs := probeProvider.Prerequisites(ctx)
	if !prereqs.Supported {
		return nil, fmt.Errorf("bwrap I2 prerequisites failed closed (missing=%v detail=%q)", prereqs.Missing, prereqs.Detail)
	}

	// Reuse the verified PrereqReport so individual Exec launches inside the
	// benchmark aren't polluted by 4 repeated prerequisite probe subprocesses.
	provider := bwrap.NewProvider(bwrap.WithPrereqFunc(func(context.Context) sandbox.PrereqReport {
		return prereqs
	}))

	brokerDir, err := os.MkdirTemp("", "bench-bwrap-broker-*")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(brokerDir, 0o700); err != nil {
		_ = os.RemoveAll(brokerDir)
		return nil, err
	}
	mirrorURL, err := url.Parse(ms.URL())
	if err != nil {
		_ = os.RemoveAll(brokerDir)
		return nil, err
	}
	mirrorBroker, err := broker.StartEgressBroker(broker.Config{
		SocketPath:  filepath.Join(brokerDir, "mirror.sock"),
		VirtualHost: broker.DefaultVirtualHost,
		VirtualRoutes: map[string]*url.URL{
			mirrorVirtualHost: mirrorURL,
		},
	})
	if err != nil {
		_ = os.RemoveAll(brokerDir)
		return nil, fmt.Errorf("start bwrap mirror egress broker: %w", err)
	}

	tcRO, extraBins, goRoot := DiscoverHostToolchains()

	bwrapVer := "unknown"
	if out, verr := exec.CommandContext(ctx, "bwrap", "--version").Output(); verr == nil {
		bwrapVer = strings.TrimSpace(string(out))
	}

	info := DriverInfo{
		Name:      "bwrap",
		Version:   bwrapVer,
		Protocol:  "internal/sandbox/bwrap",
		Isolation: provider.IsolationLevel(),
		Capabilities: DriverCapabilities{
			SuspendResume:             false,
			EgressCredentialInjection: true,
		},
	}

	return &bwrapTarget{
		provider:      provider,
		driverInfo:    info,
		mirrorServer:  ms,
		mirrorBroker:  mirrorBroker,
		fakeModel:     fm,
		gatewayBroker: gw,
		brokerDir:     brokerDir,
		toolchainRO:   tcRO,
		extraBins:     extraBins,
		goRoot:        goRoot,
	}, nil
}

func (t *bwrapTarget) Name() string           { return "bwrap" }
func (t *bwrapTarget) DriverInfo() DriverInfo { return t.driverInfo }

func (t *bwrapTarget) NewSession(ctx context.Context, cfg SessionConfig) (SandboxSession, error) {
	limits, err := ResourceLimitsForSize(cfg.Toggles.Size)
	if err != nil {
		return nil, err
	}

	ph1Start := time.Now()
	rootDir, err := os.MkdirTemp("", fmt.Sprintf("bench-bwrap-%s-r%d-*", cfg.RepoID, cfg.Rep))
	if err != nil {
		return nil, err
	}
	workDir := filepath.Join(rootDir, "work")
	homeDir := filepath.Join(rootDir, "home")

	mirrorNet := sandbox.NetworkSpec{
		BlockDirectEgress: true,
		BlockHostLoopback: true,
		BrokerSocket:      t.mirrorBroker.SocketPath(),
		BrokerHost:        broker.DefaultVirtualHost,
		BrokerPort:        broker.DefaultBridgePort,
		VirtualHosts:      []string{mirrorVirtualHost},
	}

	bx, err := NewBwrapExecutor(BwrapExecutorConfig{
		Provider:    t.provider,
		WorkDir:     workDir,
		HomeDir:     homeDir,
		ROPaths:     cfg.ROPaths,
		ToolchainRO: t.toolchainRO,
		ExtraBins:   t.extraBins,
		GOROOT:      t.goRoot,
		Limits:      limits,
		Network:     mirrorNet,
	})
	if err != nil {
		_ = os.RemoveAll(rootDir)
		return nil, err
	}

	trueResp, err := bx.Exec(ctx, executor.ExecReq{
		Argv:    []string{"/bin/true"},
		Timeout: 60 * time.Second,
	})
	ph1Wall := time.Since(ph1Start)
	if err != nil || trueResp.ExitCode != 0 {
		_ = os.RemoveAll(rootDir)
		return nil, fmt.Errorf("bwrap PH1 first exec /bin/true failed: exit=%d err=%v stderr=%s",
			trueResp.ExitCode, err, strings.TrimSpace(trueResp.Stderr))
	}

	s := &bwrapSession{
		target:    t,
		rootDir:   rootDir,
		exec:      bx,
		ph1WallMS: float64(ph1Wall.Microseconds()) / 1000.0,
		ph1ExecMS: float64(trueResp.Duration.Microseconds()) / 1000.0,
	}
	s.ResetPhaseMetrics()
	return s, nil
}

func (t *bwrapTarget) Close() error {
	var firstErr error
	if t.mirrorBroker != nil {
		if err := t.mirrorBroker.Close(); err != nil {
			firstErr = err
		}
	}
	if t.brokerDir != "" {
		_ = os.RemoveAll(t.brokerDir)
	}
	return firstErr
}

type bwrapSession struct {
	target    *bwrapTarget
	rootDir   string
	exec      *BwrapExecutor
	ph1WallMS float64
	ph1ExecMS float64

	baseMirrorIn  int64
	baseMirrorOut int64
	baseGWIn      int64
	baseGWOut     int64
}

func (s *bwrapSession) Executor() executor.WorkspaceExecutor { return s.exec }
func (s *bwrapSession) WorkDir() string                      { return s.exec.WorkDir() }
func (s *bwrapSession) HomeDir() string                      { return s.exec.HomeDir() }
func (s *bwrapSession) HostWorkDir() string                  { return s.exec.WorkDir() }
func (s *bwrapSession) MirrorBaseURL() string {
	return fmt.Sprintf("http://%s:%d", mirrorVirtualHost, broker.DefaultBridgePort)
}
func (s *bwrapSession) PH1WallMS() float64 { return s.ph1WallMS }
func (s *bwrapSession) PH1ExecMS() float64 { return s.ph1ExecMS }

func (s *bwrapSession) ResetPhaseMetrics() {
	s.exec.ResetPeakRSS()
	s.baseMirrorIn = s.target.mirrorBroker.BytesIn()
	s.baseMirrorOut = s.target.mirrorBroker.BytesOut()
	s.baseGWIn = s.target.gatewayBroker.BytesIn()
	s.baseGWOut = s.target.gatewayBroker.BytesOut()
}

func (s *bwrapSession) SnapshotPhaseMetrics() (netIn, netOut, guestPeakRSS, hostPeakRSS int64) {
	netIn = (s.target.mirrorBroker.BytesIn() - s.baseMirrorIn) + (s.target.gatewayBroker.BytesIn() - s.baseGWIn)
	netOut = (s.target.mirrorBroker.BytesOut() - s.baseMirrorOut) + (s.target.gatewayBroker.BytesOut() - s.baseGWOut)
	guestPeakRSS = s.exec.PeakRSSBytes()
	_, selfHWM := ReadProcessRSSBytes(os.Getpid())
	hostPeakRSS = selfHWM
	return netIn, netOut, guestPeakRSS, hostPeakRSS
}

func (s *bwrapSession) ExecModelCall(ctx context.Context, fixture string, timeout time.Duration) (ModelProbeResult, time.Duration, time.Duration, error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	gwNet := sandbox.NetworkSpec{
		BlockDirectEgress:         true,
		BlockHostLoopback:         true,
		DelegateEgressCredentials: true,
		BrokerSocket:              s.target.gatewayBroker.SocketPath(),
		BrokerHost:                broker.DefaultVirtualHost,
		BrokerPort:                broker.DefaultBridgePort,
	}
	hostHeader := fmt.Sprintf("%s:%d", broker.DefaultVirtualHost, broker.DefaultBridgePort)
	targetURL := fmt.Sprintf("http://%s/v1/messages", hostHeader)
	argv := BuildModelProbeArgv("http", targetURL, hostHeader, s.target.fakeModel.Placeholder(), fixture)

	t0 := time.Now()
	resp, err := s.exec.ExecWithNetwork(ctx, executor.ExecReq{
		Argv:    argv,
		Timeout: timeout,
	}, gwNet)
	wall := time.Since(t0)
	if err != nil {
		return ModelProbeResult{}, wall, 0, err
	}
	if resp.ExitCode != 0 {
		return ModelProbeResult{}, wall, resp.Duration, fmt.Errorf("bwrap PH9 probe exited %d: %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))
	}
	var pr ModelProbeResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(resp.Stdout)), &pr); err != nil {
		return ModelProbeResult{}, wall, resp.Duration, fmt.Errorf("parse bwrap PH9 probe output %q: %w", strings.TrimSpace(resp.Stdout), err)
	}
	return pr, wall, resp.Duration, nil
}

func (s *bwrapSession) Close(_ context.Context) error {
	if s.rootDir != "" {
		return removeAllWritable(s.rootDir)
	}
	return nil
}

// removeAllWritable makes read-only subdirectories (such as Go's 0555 GOMODCACHE
// trees) writable before calling os.RemoveAll so session teardown leaves zero debris.
func removeAllWritable(root string) error {
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(root)
}
