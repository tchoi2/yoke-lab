package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const mirrorUploadChunkBytes = 4 * 1024 * 1024 // 4 MiB chunks stay well below 64 MiB NDJSON frame limit

// ExternalDriverConfig configures the vendor-neutral external yoke.sandbox.driver/v1 target.
type ExternalDriverConfig struct {
	ProfileName               string
	YokeConfigPath            string
	Bin                       string
	Args                      []string
	Env                       []string // explicit KEY=VAL overrides (never logged or serialized)
	EnvFrom                   []string // allowlisted env var names forwarded from host/env file
	MinIsolation              string
	EgressProfile             string
	DelegateEgressCredentials bool
	RemoteWorkDir             string
	ImageRef                  string
	MirrorURL                 string
	MirrorDir                 string
	GatewayURL                string
	GatewayPlaceholder        string
	CredCallURL               string
	NetBytesCmd               string
	NodeLoadCmd               string
}

type resolvedDriverLaunch struct {
	Bin                       string
	Args                      []string
	Dir                       string
	Env                       []string
	MinIsolation              string
	EgressProfile             string
	DelegateEgressCredentials bool
}

// ResolveExternalDriverLaunch resolves an external driver binary, args, and sanitized
// subprocess environment from an optional [[sandbox.drivers]] profile plus CLI overrides.
// Secrets in resolved env values are never returned in error strings or logged.
func ResolveExternalDriverLaunch(cfg ExternalDriverConfig) (resolvedDriverLaunch, error) {
	var (
		bin          string
		args         []string
		dir          string
		envMap       = make(map[string]string)
		minIso       string
		egressProf   string
		delegateCred bool
	)

	envFilePath := config.DefaultEnvPath()
	if p := strings.TrimSpace(cfg.YokeConfigPath); p != "" {
		envFilePath = filepath.Join(filepath.Dir(p), "env")
	}
	lookup := config.LookupEnvWithFile(envFilePath)

	if name := strings.TrimSpace(cfg.ProfileName); name != "" {
		cfgPath := strings.TrimSpace(cfg.YokeConfigPath)
		if cfgPath == "" {
			cfgPath = config.DefaultConfigPath()
		}
		ycfg, err := config.Load(cfgPath)
		if err != nil {
			return resolvedDriverLaunch{}, fmt.Errorf("load yoke config %q for driver profile %q: %w", cfgPath, name, err)
		}
		var matched *config.SandboxDriverConfig
		for i := range ycfg.Sandbox.Drivers {
			if ycfg.Sandbox.Drivers[i].Name == name {
				matched = &ycfg.Sandbox.Drivers[i]
				break
			}
		}
		if matched == nil {
			return resolvedDriverLaunch{}, fmt.Errorf("driver profile %q not found in [[sandbox.drivers]] of %q", name, cfgPath)
		}
		bin = strings.TrimSpace(matched.Bin)
		args = append([]string(nil), matched.Args...)
		dir = strings.TrimSpace(matched.Dir)
		minIso = strings.TrimSpace(matched.MinIsolation)
		egressProf = strings.TrimSpace(matched.EgressProfile)
		delegateCred = matched.AllowDelegatedEgressCredentials
		for _, kv := range config.ResolveDriverEnv(*matched, lookup) {
			if k, v, ok := strings.Cut(kv, "="); ok {
				envMap[k] = v
			}
		}
	}

	// CLI overrides take precedence over profile defaults.
	if b := strings.TrimSpace(cfg.Bin); b != "" {
		bin = b
	}
	if len(cfg.Args) > 0 {
		args = append(args, cfg.Args...)
	}
	if iso := strings.TrimSpace(cfg.MinIsolation); iso != "" {
		minIso = iso
	}
	if ep := strings.TrimSpace(cfg.EgressProfile); ep != "" {
		egressProf = ep
	}
	if cfg.DelegateEgressCredentials {
		delegateCred = true
	}

	for _, rawKey := range cfg.EnvFrom {
		key := strings.TrimSpace(rawKey)
		if key == "" || sandboxdriver.IsControlPlaneAuthorityEnvKey(key) {
			continue
		}
		if val, ok := lookup(key); ok && !strings.ContainsRune(val, 0) {
			envMap[key] = val
		}
	}
	for _, rawKV := range cfg.Env {
		k, v, ok := strings.Cut(rawKV, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return resolvedDriverLaunch{}, fmt.Errorf("invalid --driver-env entry (want KEY=VALUE)")
		}
		if sandboxdriver.IsControlPlaneAuthorityEnvKey(k) {
			return resolvedDriverLaunch{}, fmt.Errorf("driver env key %q is a forbidden control-plane authority variable", k)
		}
		if strings.ContainsRune(v, 0) {
			return resolvedDriverLaunch{}, fmt.Errorf("driver env key %q contains NUL byte", k)
		}
		envMap[k] = v
	}

	bin = expandHomePrefix(bin)
	if bin == "" {
		return resolvedDriverLaunch{}, fmt.Errorf("external driver target requires --driver-bin or --driver-profile")
	}

	// Always preserve basic PATH if not explicitly set so driver subprocesses can exec helpers.
	if _, hasPath := envMap["PATH"]; !hasPath {
		if p := os.Getenv("PATH"); p != "" {
			envMap["PATH"] = p
		}
	}

	envSlice := make([]string, 0, len(envMap))
	for k, v := range envMap {
		envSlice = append(envSlice, k+"="+v)
	}
	sort.Strings(envSlice)

	return resolvedDriverLaunch{
		Bin:                       bin,
		Args:                      args,
		Dir:                       expandHomePrefix(dir),
		Env:                       envSlice,
		MinIsolation:              strings.ToUpper(strings.TrimSpace(minIso)),
		EgressProfile:             strings.TrimSpace(egressProf),
		DelegateEgressCredentials: delegateCred,
	}, nil
}

func expandHomePrefix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~/"))
}

// ---- external yoke.sandbox.driver/v1 Target ----

type externalDriverTarget struct {
	cfg            ExternalDriverConfig
	launch         resolvedDriverLaunch
	client         *sandboxdriver.Client
	hs             sandboxdriver.HandshakeResp
	mu             sync.RWMutex
	driverInfo     DriverInfo
	egressProfiles map[string]bool
}

// NewExternalDriverTarget launches any external yoke.sandbox.driver/v1 binary via
// pkg/sandboxdriver.Client and completes driver.handshake.
func NewExternalDriverTarget(ctx context.Context, cfg ExternalDriverConfig) (Target, error) {
	launch, err := ResolveExternalDriverLaunch(cfg)
	if err != nil {
		return nil, err
	}

	client, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
		Command:          launch.Bin,
		Args:             launch.Args,
		Dir:              launch.Dir,
		Env:              launch.Env,
		DisableKeepalive: true,
		ClientName:       "yoke-bench-workload",
		ClientVersion:    "p1",
	})
	if err != nil {
		return nil, fmt.Errorf("start external sandbox driver: %w", err)
	}

	hs, err := client.Handshake(ctx)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("external driver.handshake: %w", err)
	}

	nodeContention := "uncontrolled"
	nodeLoadSample := ""
	if cmdStr := strings.TrimSpace(cfg.NodeLoadCmd); cmdStr != "" {
		sample, serr := runReadOnlyHookCmd(ctx, cmdStr, 10*time.Second)
		if serr != nil {
			_ = client.Close()
			return nil, fmt.Errorf("--node-load-cmd failed: %w", serr)
		}
		nodeContention = "sampled"
		nodeLoadSample = sample
	}

	info := driverInfoFromHandshake(hs, cfg.ImageRef, nodeContention, nodeLoadSample)
	if launch.MinIsolation != "" {
		info.Isolation = launch.MinIsolation
	}

	epSet := make(map[string]bool, len(hs.EgressProfiles))
	for _, ep := range hs.EgressProfiles {
		epSet[ep] = true
	}

	return &externalDriverTarget{
		cfg:            cfg,
		launch:         launch,
		client:         client,
		hs:             hs,
		driverInfo:     info,
		egressProfiles: epSet,
	}, nil
}

func (t *externalDriverTarget) Name() string { return "driver" }

func (t *externalDriverTarget) DriverInfo() DriverInfo {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.driverInfo
}

func (t *externalDriverTarget) recordSessionMetadata(resp sandboxdriver.CreateSandboxResp, limits sandboxdriver.ResourceLimits, placementKey string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if resp.RealizedIsolation != "" {
		t.driverInfo.Isolation = resp.RealizedIsolation
	}
	if resp.Attestation != nil {
		// Record only vendor-neutral attestation source/runtime, never internal WorkloadRef IDs.
		if resp.Attestation.Source != "" {
			t.driverInfo.AttestationSource = resp.Attestation.Source
		}
		if resp.Attestation.Runtime != "" {
			t.driverInfo.AttestationRuntime = resp.Attestation.Runtime
		}
	}
	if placementKey != "" && t.driverInfo.PlacementKey == "" {
		t.driverInfo.PlacementKey = placementKey
	}
	if limits.MaxCPUPercent > 0 {
		t.driverInfo.RequestedCPUPct = limits.MaxCPUPercent
	}
	if limits.MaxMemoryBytes > 0 {
		t.driverInfo.RequestedMemBytes = limits.MaxMemoryBytes
	}
}

func (t *externalDriverTarget) NewSession(ctx context.Context, cfg SessionConfig) (SandboxSession, error) {
	fullLimits, err := ResourceLimitsForSize(cfg.Toggles.Size)
	if err != nil {
		return nil, err
	}
	// External drivers (such as container/VM APIs) support CPU and memory limits,
	// whereas Linux rlimit fields (MaxPIDs, MaxFileSizeBytes, TmpfsSizeBytes) are
	// rejected with -32002 ErrNotSupported. Send only portable compute limits.
	portableLimits := sandboxdriver.ResourceLimits{
		MaxCPUPercent:  fullLimits.MaxCPUPercent,
		MaxMemoryBytes: fullLimits.MaxMemoryBytes,
	}

	vcpus := max(1, fullLimits.MaxCPUPercent/100)
	vcpuStr := fmt.Sprintf("%d", vcpus)
	seq := globalSessionSeq.Add(1)

	minIso := t.launch.MinIsolation
	if minIso == "" {
		minIso = t.DriverInfo().Isolation
	}

	var netCfg sandboxdriver.NetworkConfig
	if t.launch.EgressProfile != "" {
		if len(t.egressProfiles) == 0 || t.egressProfiles[t.launch.EgressProfile] {
			netCfg.EgressProfile = t.launch.EgressProfile
		}
	}
	wantDelegate := t.launch.DelegateEgressCredentials || cfg.Toggles.Cred == "short-lived-mint"
	if wantDelegate && t.hs.Capabilities.EgressCredentialInjection && netCfg.EgressProfile != "" {
		netCfg.DelegateEgressCredentials = true
	}

	createReq := sandboxdriver.CreateSandboxReq{
		SandboxID:    fmt.Sprintf("bench-%s-r%d-w%d-%d", cfg.RepoID, cfg.Rep, cfg.WorkerIndex, seq),
		MinIsolation: minIso,
		WorkDir:      strings.TrimSpace(t.cfg.RemoteWorkDir),
		Limits:       portableLimits,
		Network:      netCfg,
		Env: map[string]string{
			"GOTOOLCHAIN":       "local",
			"GOMAXPROCS":        vcpuStr,
			"CARGO_BUILD_JOBS":  vcpuStr,
			"RAYON_NUM_THREADS": vcpuStr,
			"UV_CONCURRENCY":    vcpuStr,
			"TZ":                "UTC",
			"LANG":              "C.UTF-8",
		},
		Labels: map[string]string{
			"bench_repo": cfg.RepoID,
		},
	}

	// PH1: wall time from sandbox.create through first exec.run(["true"]) returning exit 0.
	ph1Start := time.Now()
	createResp, err := t.client.CreateSandbox(ctx, createReq)
	if err != nil {
		return nil, fmt.Errorf("external sandbox.create: %w", err)
	}

	reapOnErr := func() {
		dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if createResp.RemoteRef != "" {
			_, _ = t.client.DestroySandboxWithRef(dctx, createResp.SandboxID, createResp.RemoteRef)
		} else {
			_, _ = t.client.DestroySandbox(dctx, createResp.SandboxID)
		}
	}

	remExec, err := executor.NewRemoteExecutor(t.client, createResp.SandboxID)
	if err != nil {
		reapOnErr()
		return nil, fmt.Errorf("bind external RemoteExecutor: %w", err)
	}

	trueResp, err := remExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"true"},
		Timeout: 60 * time.Second,
	})
	ph1Wall := time.Since(ph1Start)
	if err != nil || trueResp.ExitCode != 0 {
		reapOnErr()
		return nil, fmt.Errorf("external PH1 first exec true failed: exit=%d err=%v stderr=%s",
			trueResp.ExitCode, err, strings.TrimSpace(trueResp.Stderr))
	}

	// Resolve sandbox-visible WORKDIR and HOME outside PH1 timing.
	workDir := createResp.WorkDir
	homeDir := "/root"
	probeResp, perr := remExec.Exec(ctx, executor.ExecReq{
		Argv:    []string{"/bin/sh", "-c", `pwd; printf '%s\n' "${HOME:-}"`},
		Timeout: 30 * time.Second,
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

	t.recordSessionMetadata(createResp, portableLimits, "")

	// Resolve mirror URL: use explicit --mirror-url if set; otherwise stage the
	// repo's prepared mirror archive into the remote sandbox as file:// outside timing.
	mirrorURL := strings.TrimSpace(t.cfg.MirrorURL)
	var stagedDir string
	var stagedGitBare string
	if mirrorURL == "" {
		sDir, barePath, serr := stageRepoMirrorInSandbox(ctx, remExec, t.cfg.MirrorDir, cfg.Repo, workDir, seq)
		if serr != nil {
			reapOnErr()
			return nil, fmt.Errorf("stage repo mirror into remote sandbox: %w", serr)
		}
		stagedDir = sDir
		stagedGitBare = barePath
		mirrorURL = "file://" + sDir
	}

	s := &externalDriverSession{
		target:        t,
		sandboxID:     createResp.SandboxID,
		remoteRef:     createResp.RemoteRef,
		exec:          remExec,
		workDir:       workDir,
		homeDir:       homeDir,
		mirrorBaseURL: mirrorURL,
		stagedDir:     stagedDir,
		stagedGitBare: stagedGitBare,
		ph1WallMS:     float64(ph1Wall.Microseconds()) / 1000.0,
		ph1ExecMS:     float64(trueResp.Duration.Microseconds()) / 1000.0,
	}
	s.ResetPhaseMetrics()
	return s, nil
}

func (t *externalDriverTarget) Close() error {
	if t.client != nil {
		return t.client.Close()
	}
	return nil
}

func stageRepoMirrorInSandbox(ctx context.Context, ex *executor.RemoteExecutor, mirrorDir string, repo RepoEntry, workDir string, seq uint64) (stageDir, barePath string, err error) {
	archive, err := BuildRepoMirrorArchive(mirrorDir, repo)
	if err != nil {
		return "", "", err
	}

	partPrefix := fmt.Sprintf(".bench-mirror-%d.part.", seq)
	var partNames []string
	for off, idx := 0, 0; off < len(archive); off, idx = off+mirrorUploadChunkBytes, idx+1 {
		end := off + mirrorUploadChunkBytes
		if end > len(archive) {
			end = len(archive)
		}
		chunk := archive[off:end]
		sum := sha256.Sum256(chunk)
		dest := fmt.Sprintf("%s%04d", partPrefix, idx)
		if _, uerr := ex.Upload(ctx, executor.UploadReq{
			DestPath: dest,
			Data:     chunk,
			Mode:     0o600,
			SHA256:   hex.EncodeToString(sum[:]),
		}); uerr != nil {
			return "", "", fmt.Errorf("upload mirror chunk %d: %w", idx, uerr)
		}
		partNames = append(partNames, dest)
	}

	stageCandidate := fmt.Sprintf("/tmp/.bench-mirror-%d", seq)
	fallbackDir := strings.TrimRight(workDir, "/") + fmt.Sprintf("/.bench-mirror-%d", seq)
	script := fmt.Sprintf(
		`set -eu
STAGE=%q
if ! mkdir -p "$STAGE" 2>/dev/null; then
  STAGE=%q
  mkdir -p "$STAGE"
fi
cat %s | tar -xzf - -C "$STAGE"
rm -f %s
git -C "$STAGE/git/%s.git" config uploadpack.allowFilter true || true
printf '%%s\n' "$STAGE"
`,
		stageCandidate,
		fallbackDir,
		strings.Join(partNames, " "),
		strings.Join(partNames, " "),
		repo.ID,
	)

	resp, err := ex.Exec(ctx, executor.ExecReq{
		Argv:    []string{"/bin/sh", "-c", script},
		Timeout: 180 * time.Second,
	})
	if err != nil || resp.ExitCode != 0 {
		return "", "", fmt.Errorf("extract staged mirror archive: exit=%d err=%v stderr=%s",
			resp.ExitCode, err, strings.TrimSpace(resp.Stderr))
	}
	lines := strings.Split(strings.TrimSpace(resp.Stdout), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[len(lines)-1]) == "" {
		return "", "", fmt.Errorf("staged mirror extraction returned empty path")
	}
	stageDir = strings.TrimSpace(lines[len(lines)-1])
	barePath = stageDir + "/git/" + repo.ID + ".git"
	return stageDir, barePath, nil
}

type externalDriverSession struct {
	target        *externalDriverTarget
	sandboxID     string
	remoteRef     string
	exec          *executor.RemoteExecutor
	workDir       string
	homeDir       string
	mirrorBaseURL string
	stagedDir     string
	stagedGitBare string
	ph1WallMS     float64
	ph1ExecMS     float64

	baseNetIn  int64
	baseNetOut int64
}

func (s *externalDriverSession) Executor() executor.WorkspaceExecutor { return s.exec }
func (s *externalDriverSession) WorkDir() string                      { return s.workDir }
func (s *externalDriverSession) HomeDir() string                      { return s.homeDir }
func (s *externalDriverSession) HostWorkDir() string                  { return "" }
func (s *externalDriverSession) MirrorBaseURL() string                { return s.mirrorBaseURL }
func (s *externalDriverSession) ReferenceGitBarePath(_ string) string { return s.stagedGitBare }
func (s *externalDriverSession) PH1WallMS() float64                   { return s.ph1WallMS }
func (s *externalDriverSession) PH1ExecMS() float64                   { return s.ph1ExecMS }

func (s *externalDriverSession) SupportsModelCall() (bool, string) {
	if strings.TrimSpace(s.target.cfg.GatewayURL) == "" {
		return false, "external driver has no reachable --gateway-url configured"
	}
	return true, ""
}

func (s *externalDriverSession) SupportsCredCall() (bool, string) {
	if !s.target.hs.Capabilities.EgressCredentialInjection {
		return false, "driver does not advertise egress_credential_injection"
	}
	if strings.TrimSpace(s.target.cfg.CredCallURL) == "" {
		return false, "no --cred-call-url configured"
	}
	return true, ""
}

func (s *externalDriverSession) ResetPhaseMetrics() {
	if cmd := strings.TrimSpace(s.target.cfg.NetBytesCmd); cmd != "" {
		if in, out, err := sampleNetBytesCmd(context.Background(), cmd); err == nil {
			s.baseNetIn = in
			s.baseNetOut = out
		}
	}
}

func (s *externalDriverSession) SnapshotPhaseMetrics(ctx context.Context) (netIn, netOut, guestPeakRSS, hostPeakRSS int64) {
	if cmd := strings.TrimSpace(s.target.cfg.NetBytesCmd); cmd != "" {
		if in, out, err := sampleNetBytesCmd(ctx, cmd); err == nil {
			if in >= s.baseNetIn {
				netIn = in - s.baseNetIn
			}
			if out >= s.baseNetOut {
				netOut = out - s.baseNetOut
			}
		}
	}
	guestPeakRSS = measureRemoteGuestPeakRSS(ctx, s.exec)
	_, selfHWM := ReadProcessRSSBytes(os.Getpid())
	hostPeakRSS = selfHWM
	return netIn, netOut, guestPeakRSS, hostPeakRSS
}

func (s *externalDriverSession) MeasureWorkspaceDiskBytes(ctx context.Context) int64 {
	return measureRemoteDiskBytes(ctx, s.exec, s.workDir)
}

func (s *externalDriverSession) ExecModelCall(ctx context.Context, fixture string, timeout time.Duration) (ModelProbeResult, time.Duration, time.Duration, error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	gwURL := strings.TrimSpace(s.target.cfg.GatewayURL)
	u, err := url.Parse(gwURL)
	if err != nil {
		return ModelProbeResult{}, 0, 0, fmt.Errorf("parse --gateway-url: %w", err)
	}
	placeholder := strings.TrimSpace(s.target.cfg.GatewayPlaceholder)
	if placeholder == "" {
		placeholder = BenchGatewayPlaceholder
	}
	argv := BuildModelProbeArgv("http", gwURL, u.Host, placeholder, fixture)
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
		return ModelProbeResult{}, wall, resp.Duration, fmt.Errorf("external PH9 probe exited %d: %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))
	}
	var pr ModelProbeResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(resp.Stdout)), &pr); err != nil {
		return ModelProbeResult{}, wall, resp.Duration, fmt.Errorf("parse external PH9 probe output %q: %w", strings.TrimSpace(resp.Stdout), err)
	}
	return pr, wall, resp.Duration, nil
}

func (s *externalDriverSession) ExecCredCall(ctx context.Context, _ string, timeout time.Duration) (CredProbeResult, time.Duration, time.Duration, error) {
	placeholder := strings.TrimSpace(s.target.cfg.GatewayPlaceholder)
	if placeholder == "" {
		placeholder = BenchGatewayPlaceholder
	}
	return execHTTPURLCredProbe(ctx, s.exec, s.target.cfg.CredCallURL, placeholder, timeout)
}

func (s *externalDriverSession) ExecSleepWake(ctx context.Context, tier string, timeout time.Duration) (SleepWakeSample, error) {
	sample, err := runDriverSleepWake(ctx, s.target.client, s.sandboxID, s.exec, tier, timeout)
	if err == nil && sample.PlacementKey != "" {
		s.target.recordSessionMetadata(sandboxdriver.CreateSandboxResp{}, sandboxdriver.ResourceLimits{}, sample.PlacementKey)
	}
	return sample, err
}

func (s *externalDriverSession) Close(ctx context.Context) error {
	if s.stagedDir != "" && strings.HasPrefix(s.stagedDir, "/tmp/.bench-mirror-") {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, _ = s.exec.Exec(cctx, executor.ExecReq{
			Argv:    []string{"rm", "-rf", s.stagedDir},
			Timeout: 10 * time.Second,
		})
		cancel()
	}
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if s.remoteRef != "" {
		_, err := s.target.client.DestroySandboxWithRef(dctx, s.sandboxID, s.remoteRef)
		return err
	}
	_, err := s.target.client.DestroySandbox(dctx, s.sandboxID)
	return err
}

// ---- Shared PH2 / PH10 / Remote Metric Helpers ----

func runDriverSleepWake(ctx context.Context, client *sandboxdriver.Client, sandboxID string, ex *executor.RemoteExecutor, tier string, timeout time.Duration) (SleepWakeSample, error) {
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	opCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		suspResp sandboxdriver.SuspendSandboxResp
		err      error
	)
	suspStart := time.Now()
	if tier == "" || tier == "default" {
		suspResp, err = client.SuspendSandbox(opCtx, sandboxID)
	} else {
		suspResp, err = client.SuspendSandboxWith(opCtx, sandboxdriver.SuspendSandboxReq{
			SandboxID: sandboxID,
			Tier:      tier,
		})
	}
	suspMS := float64(time.Since(suspStart).Microseconds()) / 1000.0
	if err != nil {
		return SleepWakeSample{}, fmt.Errorf("PH2 suspend (tier=%q): %w", tier, err)
	}

	var resResp sandboxdriver.ResumeSandboxResp
	resStart := time.Now()
	if tier == "" || tier == "default" {
		resResp, err = client.ResumeSandbox(opCtx, sandboxID)
	} else {
		resResp, err = client.ResumeSandboxWith(opCtx, sandboxdriver.ResumeSandboxReq{
			SandboxID:                      sandboxID,
			ExpectedFilesystemGenerationID: suspResp.FilesystemGenerationID,
		})
	}
	resMS := float64(time.Since(resStart).Microseconds()) / 1000.0
	if err != nil {
		return SleepWakeSample{}, fmt.Errorf("PH2 resume (tier=%q): %w", tier, err)
	}

	execStart := time.Now()
	trueResp, err := ex.Exec(opCtx, executor.ExecReq{
		Argv:    []string{"true"},
		Timeout: 30 * time.Second,
	})
	execMS := float64(time.Since(execStart).Microseconds()) / 1000.0
	if err != nil || trueResp.ExitCode != 0 {
		return SleepWakeSample{}, fmt.Errorf("PH2 post-resume exec true (tier=%q): exit=%d err=%v", tier, trueResp.ExitCode, err)
	}

	genMatched := true
	if suspResp.FilesystemGenerationID != "" && resResp.FilesystemGenerationID != "" {
		genMatched = suspResp.FilesystemGenerationID == resResp.FilesystemGenerationID
	}
	if !genMatched {
		return SleepWakeSample{}, fmt.Errorf("PH2 filesystem generation mismatch: suspended=%q resumed=%q",
			suspResp.FilesystemGenerationID, resResp.FilesystemGenerationID)
	}

	placement := resResp.PlacementKey
	if placement == "" {
		placement = suspResp.PlacementKey
	}
	effTier := tier
	if effTier == "" {
		effTier = suspResp.Tier
	}
	if effTier == "" {
		effTier = "default"
	}

	return SleepWakeSample{
		Tier:              effTier,
		ResumedFromTier:   resResp.ResumedFromTier,
		SuspendMS:         roundTo(suspMS, 3),
		ResumeMS:          roundTo(resMS, 3),
		FirstExecMS:       roundTo(execMS, 3),
		TotalWakeMS:       roundTo(resMS+execMS, 3),
		HeldMemoryBytes:   suspResp.HeldMemoryBytes,
		HeldDiskBytes:     suspResp.HeldDiskBytes,
		PlacementKey:      placement,
		StandbySlotUsed:   resResp.StandbySlotUsed,
		GenerationMatched: genMatched,
	}, nil
}

const credProbePythonScript = `import json
import sys
import time
import urllib.error
import urllib.request

target_url = sys.argv[1]
placeholder = sys.argv[2]
cred_prefix = sys.argv[3]

req = urllib.request.Request(
    target_url,
    method="GET",
    headers={
        "Authorization": "Bearer " + placeholder,
        "X-Api-Key": placeholder,
    },
)
t0 = time.monotonic()
status = 0
body = b""
hdrs = []
try:
    with urllib.request.urlopen(req, timeout=30) as resp:
        status = resp.status
        hdrs = list(resp.getheaders())
        body = resp.read(1024 * 1024)
except urllib.error.HTTPError as e:
    status = e.code
    hdrs = list(e.headers.items()) if e.headers else []
    body = e.read(65536) if e.fp else b""
total_ms = (time.monotonic() - t0) * 1000.0

leaked = False
for k, v in hdrs:
    if cred_prefix in str(k) or cred_prefix in str(v):
        leaked = True
if cred_prefix.encode("ascii") in body:
    leaked = True

print(json.dumps({
    "status": status,
    "bytes": len(body),
    "total_ms": round(total_ms, 3),
    "leaked_credential": leaked,
}))
`

func execHTTPURLCredProbe(ctx context.Context, ex executor.WorkspaceExecutor, targetURL, placeholder string, timeout time.Duration) (CredProbeResult, time.Duration, time.Duration, error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	targetURL = strings.TrimSpace(targetURL)
	if targetURL == "" {
		return CredProbeResult{}, 0, 0, fmt.Errorf("PH10 cred_call requires non-empty URL")
	}
	argv := []string{
		"python3",
		"-c",
		credProbePythonScript,
		targetURL,
		placeholder,
		BenchGatewayCredPrefix,
	}
	t0 := time.Now()
	resp, err := ex.Exec(ctx, executor.ExecReq{
		Argv:    argv,
		Timeout: timeout,
	})
	wall := time.Since(t0)
	if err != nil {
		return CredProbeResult{}, wall, 0, err
	}
	if resp.ExitCode != 0 {
		return CredProbeResult{}, wall, resp.Duration, fmt.Errorf("PH10 cred probe exited %d: %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))
	}
	var pr CredProbeResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(resp.Stdout)), &pr); err != nil {
		return CredProbeResult{}, wall, resp.Duration, fmt.Errorf("parse PH10 cred probe output %q: %w", strings.TrimSpace(resp.Stdout), err)
	}
	return pr, wall, resp.Duration, nil
}

func measureRemoteDiskBytes(ctx context.Context, ex executor.WorkspaceExecutor, workDir string) int64 {
	mctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := ex.Exec(mctx, executor.ExecReq{
		Argv:    []string{"/bin/sh", "-c", fmt.Sprintf(`du -sb %q 2>/dev/null || du -sk %q | awk '{print $1 * 1024}'`, workDir, workDir)},
		Timeout: 15 * time.Second,
	})
	if err != nil || resp.ExitCode != 0 {
		return 0
	}
	fields := strings.Fields(strings.TrimSpace(resp.Stdout))
	if len(fields) == 0 {
		return 0
	}
	n, _ := strconv.ParseInt(fields[0], 10, 64)
	return n
}

func measureRemoteGuestPeakRSS(ctx context.Context, ex executor.WorkspaceExecutor) int64 {
	mctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := ex.Exec(mctx, executor.ExecReq{
		Argv: []string{"/bin/sh", "-c",
			`for p in /sys/fs/cgroup/memory.peak /sys/fs/cgroup/memory/memory.max_usage_in_bytes /sys/fs/cgroup/memory.current; do if [ -r "$p" ]; then cat "$p"; exit 0; fi; done; echo 0`},
		Timeout: 10 * time.Second,
	})
	if err != nil || resp.ExitCode != 0 {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(resp.Stdout), 10, 64)
	return n
}

func runReadOnlyHookCmd(ctx context.Context, cmdStr string, timeout time.Duration) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(cctx, "/bin/sh", "-c", cmdStr).Output()
	if err != nil {
		return "", err
	}
	return trimSnippet(strings.TrimSpace(string(out)), 200), nil
}

func sampleNetBytesCmd(ctx context.Context, cmdStr string) (int64, int64, error) {
	out, err := runReadOnlyHookCmd(ctx, cmdStr, 10*time.Second)
	if err != nil {
		return 0, 0, err
	}
	fields := strings.Fields(out)
	if len(fields) < 2 {
		return 0, 0, fmt.Errorf("expected '<bytes_in> <bytes_out>' from --net-bytes-cmd, got %q", out)
	}
	in, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	outBytes, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	return in, outBytes, nil
}
