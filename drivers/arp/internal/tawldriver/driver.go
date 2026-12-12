package tawldriver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	scalesandbox "github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go"
)

const (
	defaultContainerImage      = "python:3.12"
	defaultWorkDir             = "/workspace"
	defaultVMWorkDir           = "/home/sandbox/workspace"
	defaultTimeoutSeconds      = 1800
	defaultReadyTimeout        = 5 * time.Minute
	defaultPollInterval        = 1 * time.Second
	defaultExecMaxOutput       = 4 * 1024 * 1024
	defaultMaxReadBytes        = 16 * 1024 * 1024
	defaultAttributionProd     = "tawl"
	defaultTeardownTimeout     = 30 * time.Second
	defaultDeleteCallTimeout   = 10 * time.Second
	defaultPTYCloseGrace       = 1500 * time.Millisecond
	ptyTeardownGrace           = 200 * time.Millisecond
	ptyTeardownBudget          = 2 * time.Second
	symlinkCheckTimeout        = 10 * time.Second
	symlinkCheckMaxOutputBytes = 4096

	defaultComputeCPU      = "1000m"
	defaultComputeMemory   = "2Gi"
	cpuPercentToMillicores = 10
	maxComputeMillicores   = 64000
	maxComputeMemoryBytes  = int64(512) << 30
	bytesPerGiB            = int64(1) << 30
	bytesPerMiB            = int64(1) << 20
	bytesPerKiB            = int64(1) << 10
	maxContainerStorageGB  = 700
	containerReplicas      = 1
	defaultFileMode        = 0o644
	filePermMask           = 0o777
	defaultPTYCols         = 80
	defaultPTYRows         = 24
	defaultPTYTerm         = "xterm-256color"

	runIDHexBytes       = 8
	sandboxIDHexBytes   = 8
	sandboxNameHexBytes = 6
	ptyIDHexBytes       = 4

	exitCodeSymlinkEscape     = 42
	exitCodeFinalSymlink      = 43
	exitCodeSymlinkUnresolved = 44

	sdkWarningPrefix = "scalesandbox: "
	arpIDPrefix      = "arp:"
)

var errRangeComplete = errors.New("read range complete")

// Config configures an ARPDriver instance. All ARP backend settings and
// credentials come strictly from host environment/flags and are never forwarded
// into remote sandboxes.
type Config struct {
	ClientConfig scalesandbox.ClientConfig // SDK client configuration when Client is nil
	Client       *scalesandbox.Client      // Optional pre-built SDK client override
	TokenFile    string                    // Optional rotating bearer token file (--token-file / SANDBOX_API_TOKEN_FILE)

	Team              string
	Customer          string
	Product           string
	RunID             string
	SandboxType       string // "", "container", "vm", "auto"
	ContainerImage    string
	VMImage           string
	WorkDir           string
	DefaultEgressMode string // "", "node_gateway"
	TimeoutSeconds    int
	ReadyTimeout      time.Duration
	PollInterval      time.Duration
	PTYCloseGrace     time.Duration
	RejectSecretEnv   bool
	DriverVersion     string

	Now    func() time.Time
	Stderr io.Writer
}

// ConfigFromEnv loads ARP driver configuration strictly from the host driver
// subprocess environment using scalesandbox.ConfigFromEnv for SDK auth and
// transport settings.
func ConfigFromEnv() (Config, error) {
	sdkCfg, err := scalesandbox.ConfigFromEnv()
	if err != nil {
		return Config{}, err
	}

	timeoutSec := parsePositiveEnvInt("TAWL_ARP_TIMEOUT_SECONDS", defaultTimeoutSeconds)
	readyTimeout := time.Duration(parsePositiveEnvInt("TAWL_ARP_READY_TIMEOUT_SECONDS", int(defaultReadyTimeout/time.Second))) * time.Second
	rejectSecret := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("TAWL_ARP_REJECT_SECRET_ENV"))) {
	case "1", "true", "yes":
		rejectSecret = true
	}

	return Config{
		ClientConfig:      sdkCfg,
		TokenFile:         strings.TrimSpace(os.Getenv("SANDBOX_API_TOKEN_FILE")),
		Team:              strings.TrimSpace(os.Getenv("SANDBOX_TEAM")),
		Customer:          strings.TrimSpace(os.Getenv("SANDBOX_CUSTOMER")),
		Product:           strings.TrimSpace(os.Getenv("SANDBOX_PRODUCT")),
		RunID:             strings.TrimSpace(os.Getenv("TAWL_ARP_RUN_ID")),
		SandboxType:       strings.ToLower(strings.TrimSpace(os.Getenv("TAWL_ARP_SANDBOX_TYPE"))),
		ContainerImage:    strings.TrimSpace(os.Getenv("TAWL_ARP_IMAGE")),
		VMImage:           strings.TrimSpace(os.Getenv("TAWL_ARP_VM_IMAGE")),
		WorkDir:           strings.TrimSpace(os.Getenv("TAWL_ARP_WORK_DIR")),
		DefaultEgressMode: strings.ToLower(strings.TrimSpace(os.Getenv("TAWL_ARP_EGRESS_MODE"))),
		TimeoutSeconds:    timeoutSec,
		ReadyTimeout:      readyTimeout,
		RejectSecretEnv:   rejectSecret,
		Stderr:            os.Stderr,
	}, nil
}

type trackedPTY struct {
	id        string
	sandboxID string
	pty       *scalesandbox.PTY
	exited    bool
}

type trackedSandbox struct {
	id          string
	remoteRef   string
	workDir     string
	sandboxType scalesandbox.SandboxType
	attestation *scalesandbox.Attestation
	createEnv   map[string]string
	dp          *scalesandbox.DataPlane

	ptyMu sync.Mutex
	ptys  map[string]*trackedPTY
}

// ARPDriver implements Handler as a thin tawl.sandbox.driver/v1 protocol
// translator strictly on top of *scalesandbox.Client and *scalesandbox.DataPlane.
type ARPDriver struct {
	cfg           Config
	mode          string // "container", "vm", "auto"
	isolationList []string
	client        *scalesandbox.Client
	now           func() time.Time
	stderrMu      sync.Mutex
	stderr        io.Writer
	ptySeq        atomic.Uint64

	mu        sync.Mutex
	sandboxes map[string]*trackedSandbox
	destroyed map[string]bool
	closeOnce sync.Once
}

var _ Handler = (*ARPDriver)(nil)

// NewARPDriver validates cfg and builds a ready-to-serve ARPDriver.
func NewARPDriver(cfg Config) (*ARPDriver, error) {
	cfg.ContainerImage = defaultStr(cfg.ContainerImage, defaultContainerImage)
	if rawWD := strings.TrimSpace(cfg.WorkDir); rawWD != "" {
		normWD, err := ValidateWorkDir(rawWD)
		if err != nil {
			return nil, fmt.Errorf("invalid default work_dir: %w", err)
		}
		cfg.WorkDir = normWD
	} else {
		cfg.WorkDir = ""
	}
	cfg.Team = strings.TrimSpace(cfg.Team)
	if cfg.Team == "" {
		return nil, errors.New("SANDBOX_TEAM is required (set SANDBOX_TEAM or --team)")
	}
	cfg.Customer = strings.TrimSpace(cfg.Customer)
	if cfg.Customer == "" {
		return nil, errors.New("SANDBOX_CUSTOMER is required (set SANDBOX_CUSTOMER or --customer)")
	}
	cfg.Product = defaultStr(strings.TrimSpace(cfg.Product), defaultAttributionProd)
	cfg.DriverVersion = defaultStr(cfg.DriverVersion, DefaultDriverVersion)
	if cfg.RunID == "" {
		cfg.RunID = fmt.Sprintf("run-%s", randomHex(runIDHexBytes))
	}
	if cfg.TimeoutSeconds <= 0 {
		cfg.TimeoutSeconds = defaultTimeoutSeconds
	}
	if cfg.ReadyTimeout <= 0 {
		cfg.ReadyTimeout = defaultReadyTimeout
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollInterval
	}
	if cfg.PTYCloseGrace <= 0 {
		cfg.PTYCloseGrace = defaultPTYCloseGrace
	}
	if cfg.DefaultEgressMode != "" && cfg.DefaultEgressMode != "node_gateway" {
		return nil, fmt.Errorf("unsupported TAWL_ARP_EGRESS_MODE %q (only \"node_gateway\" or empty is supported)", cfg.DefaultEgressMode)
	}

	mode, isoList, err := resolveDriverMode(cfg.SandboxType, cfg.VMImage)
	if err != nil {
		return nil, err
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	d := &ARPDriver{
		cfg:           cfg,
		mode:          mode,
		isolationList: isoList,
		now:           nowFn,
		stderr:        stderr,
		sandboxes:     make(map[string]*trackedSandbox),
		destroyed:     make(map[string]bool),
	}

	if cfg.Client != nil {
		d.client = cfg.Client
	} else {
		sdkCfg := cfg.ClientConfig
		if tf := strings.TrimSpace(cfg.TokenFile); tf != "" {
			sdkCfg.Auth = scalesandbox.TokenFile(tf)
		}
		if sdkCfg.WarningLogger == nil {
			sdkCfg.WarningLogger = func(msg string) {
				d.logf("tawl-arp-driver: %s\n", strings.TrimPrefix(msg, sdkWarningPrefix))
			}
		}
		if sdkCfg.Now == nil {
			sdkCfg.Now = nowFn
		}
		client, err := scalesandbox.NewClient(sdkCfg)
		if err != nil {
			return nil, err
		}
		d.client = client
	}
	return d, nil
}

func resolveDriverMode(rawType, vmImage string) (mode string, isolation []string, err error) {
	hasVM := strings.TrimSpace(vmImage) != ""
	switch strings.ToLower(strings.TrimSpace(rawType)) {
	case "":
		if hasVM {
			return "auto", []string{string(scalesandbox.TierI3), string(scalesandbox.TierI4)}, nil
		}
		return "container", []string{string(scalesandbox.TierI3)}, nil
	case "container":
		return "container", []string{string(scalesandbox.TierI3)}, nil
	case "vm":
		if !hasVM {
			return "", nil, errors.New("TAWL_ARP_SANDBOX_TYPE=vm requires TAWL_ARP_VM_IMAGE to be set")
		}
		return "vm", []string{string(scalesandbox.TierI4)}, nil
	case "auto":
		if !hasVM {
			return "", nil, errors.New("TAWL_ARP_SANDBOX_TYPE=auto requires TAWL_ARP_VM_IMAGE to be set")
		}
		return "auto", []string{string(scalesandbox.TierI3), string(scalesandbox.TierI4)}, nil
	default:
		return "", nil, fmt.Errorf("invalid TAWL_ARP_SANDBOX_TYPE %q (want container, vm, or auto)", rawType)
	}
}

// RunID returns the unique label value attached to all sandboxes created by this driver.
func (d *ARPDriver) RunID() string { return d.cfg.RunID }

// Handshake negotiates tawl.sandbox.driver/v1 compatibility and advertises capabilities.
func (d *ARPDriver) Handshake(_ context.Context, req HandshakeReq) (HandshakeResp, error) {
	if req.ProtocolVersion != ProtocolVersion {
		return HandshakeResp{}, fmt.Errorf("%w: got %q, want %q", ErrUnsupportedVersion, req.ProtocolVersion, ProtocolVersion)
	}
	levels := append([]string(nil), d.isolationList...)
	return HandshakeResp{
		ProtocolVersion: ProtocolVersion,
		Name:            DriverName,
		DriverVersion:   d.cfg.DriverVersion,
		IsolationLevels: levels,
		Capabilities: Capabilities{
			Exec:          true,
			Upload:        true,
			Download:      true,
			PTY:           true,
			SuspendResume: false,
			PushState:     false,
			PathPolicy:    PathPolicyNone,
		},
		KeepaliveIntervalSec: DefaultKeepaliveIntervalSec,
	}, nil
}

// CreateSandbox provisions an ARP container (I3) or VM (I4) sandbox via the
// scalesandbox SDK, waits for readiness, verifies egress readback and
// control-plane isolation attestation fail-closed, initializes work_dir, and
// reaps immediately on any failure.
func (d *ARPDriver) CreateSandbox(ctx context.Context, req CreateSandboxReq) (CreateSandboxResp, error) {
	// 1. Validate isolation floor and unsupported network capabilities BEFORE any CP call.
	targetType, expectedTier, err := d.selectTargetRuntime(req.MinIsolation)
	if err != nil {
		return CreateSandboxResp{}, err
	}
	if len(req.Network.AllowedDomains) > 0 {
		return CreateSandboxResp{}, fmt.Errorf("%w: dynamic allowed_domains cannot be enforced by ARP sandbox create without matching pre-authored outbound policies (fail-closed)", ErrNotSupported)
	}
	if req.Network.EgressProfile != "" {
		return CreateSandboxResp{}, fmt.Errorf("%w: network.egress_profile is not supported (named_egress_profiles capability not advertised)", ErrNotSupported)
	}
	if req.Network.DelegateEgressCredentials {
		return CreateSandboxResp{}, fmt.Errorf("%w: network.delegate_egress_credentials is not supported (egress_credential_injection capability not advertised)", ErrNotSupported)
	}
	wantNodeGateway := req.Network.BlockDirectEgress || d.cfg.DefaultEgressMode == "node_gateway"
	if req.Network.BlockDirectEgress && targetType == scalesandbox.SandboxTypeVM {
		return CreateSandboxResp{}, fmt.Errorf("%w: block_direct_egress cannot be guaranteed fail-closed on ARP VM sandboxes (no node_gateway egress_mode toggle)", ErrNotSupported)
	}

	// 2. Validate compute limits, work_dir, and caller-supplied env; reserve sandbox_id.
	compute, err := buildARPCompute(req.Limits, targetType)
	if err != nil {
		return CreateSandboxResp{}, err
	}
	workDir := d.defaultWorkDirFor(targetType)
	if strings.TrimSpace(req.WorkDir) != "" {
		if workDir, err = ValidateWorkDir(req.WorkDir); err != nil {
			return CreateSandboxResp{}, err
		}
	}
	cleanEnv, err := PrepareSandboxEnv(req.Env, d.cfg.RejectSecretEnv)
	if err != nil {
		return CreateSandboxResp{}, err
	}

	sbID := strings.TrimSpace(req.SandboxID)
	if sbID == "" {
		sbID = "arp-sb-" + randomHex(sandboxIDHexBytes)
	}
	d.mu.Lock()
	_, exists := d.sandboxes[sbID]
	d.mu.Unlock()
	if exists {
		return CreateSandboxResp{}, fmt.Errorf("%w: sandbox_id %q already exists", ErrInvalidParams, sbID)
	}

	// 3. Provision via scalesandbox.Client using the OpenAPI-generated
	//    ContainerSandboxCreate / VMSandboxCreate wire types directly.
	timeoutSec := d.cfg.TimeoutSeconds
	sandboxName := fmt.Sprintf("tawl-%s", randomHex(sandboxNameHexBytes))
	labels := map[string]string{
		"team":            sanitizeK8sLabelValue(d.cfg.Team),
		"customer":        sanitizeK8sLabelValue(d.cfg.Customer),
		"product":         sanitizeK8sLabelValue(d.cfg.Product),
		"tawl-driver":     "true",
		"tawl-driver-run": sanitizeK8sLabelValue(d.cfg.RunID),
		"tawl-sandbox-id": sanitizeK8sLabelValue(sbID),
	}
	var envPtr *map[string]string
	if len(cleanEnv) > 0 {
		envPtr = &cleanEnv
	}
	lifecycle := &scalesandbox.LifecycleConfig{TimeoutSeconds: scalesandbox.Ptr(timeoutSec)}

	var created *scalesandbox.SandboxResponse
	if targetType == scalesandbox.SandboxTypeContainer {
		containerReq := &scalesandbox.ContainerSandboxCreate{
			Name:            sandboxName,
			Image:           d.cfg.ContainerImage,
			Stateful:        scalesandbox.Ptr(true),
			SecurityProfile: scalesandbox.Ptr(scalesandbox.ContainerSecurityProfileUntrusted),
			Scaling: &scalesandbox.ScalingConfig{
				MinReplicas: scalesandbox.Ptr(containerReplicas),
				MaxReplicas: scalesandbox.Ptr(containerReplicas),
			},
			Compute:   compute,
			Lifecycle: lifecycle,
			Env:       envPtr,
			Labels:    scalesandbox.Ptr(labels),
		}
		if wantNodeGateway {
			containerReq.EgressMode = scalesandbox.Ptr(scalesandbox.ContainerEgressModeNodeGateway)
		}
		created, err = d.client.CreateContainerSandbox(ctx, containerReq)
	} else {
		vmReq := &scalesandbox.VMSandboxCreate{
			Name:         sandboxName,
			Image:        d.cfg.VMImage,
			OS:           scalesandbox.Ptr(scalesandbox.VMSandboxOSLinux),
			GuestService: scalesandbox.Ptr(scalesandbox.GuestServiceSandboxd),
			Compute:      compute,
			Lifecycle:    lifecycle,
			Env:          envPtr,
			Labels:       scalesandbox.Ptr(labels),
		}
		created, err = d.client.CreateVMSandbox(ctx, vmReq)
	}
	if err != nil {
		return CreateSandboxResp{}, fmt.Errorf("arp create sandbox: %w", err)
	}
	remoteID := strings.TrimSpace(created.ID)
	if remoteID == "" {
		return CreateSandboxResp{}, errors.New("arp create sandbox returned empty id")
	}

	// 4. Deferred reap via SDK DeleteSandbox (handles own-403 + stderr warning).
	committed := false
	defer func() {
		if !committed {
			delCtx, cancel := context.WithTimeout(context.Background(), defaultDeleteCallTimeout)
			defer cancel()
			if _, derr := d.client.DeleteSandbox(delCtx, remoteID); derr != nil {
				d.logf("tawl-arp-driver: failed to reap unverified sandbox %s: %v\n", remoteID, derr)
			}
		}
	}()

	// 5. Wait for control-plane running + data-plane readiness.
	readyResp, err := d.client.WaitReady(ctx, remoteID, scalesandbox.WaitOptions{
		Timeout:      d.cfg.ReadyTimeout,
		PollInterval: d.cfg.PollInterval,
	})
	if err != nil {
		return CreateSandboxResp{}, err
	}

	// 6. Verify container node-gateway readback fail-closed.
	if targetType == scalesandbox.SandboxTypeContainer && wantNodeGateway {
		gotEgressMode := derefString(readyResp.EgressMode)
		if strings.ToLower(strings.TrimSpace(gotEgressMode)) != "node_gateway" {
			return CreateSandboxResp{}, fmt.Errorf("network egress fail-closed: requested egress_mode=\"node_gateway\", read back %q (sandbox destroyed)", gotEgressMode)
		}
		if req.Network.BlockDirectEgress && readyResp.ExternalAccess != nil && len(*readyResp.ExternalAccess) > 0 {
			return CreateSandboxResp{}, fmt.Errorf("network egress fail-closed: block_direct_egress requested with no allowed domains, but read back external_access=%v (sandbox destroyed)", *readyResp.ExternalAccess)
		}
	}

	// 7. Control-plane isolation attestation (zero guest probes), connect DataPlane,
	//    initialize workDir, and commit.
	minTier := expectedTier
	if reqRank, ok := IsolationRank(req.MinIsolation); ok && reqRank >= scalesandbox.TierI4.Rank() {
		minTier = scalesandbox.TierI4
	}
	sdkAtt, err := scalesandbox.AttestFromControlPlane(readyResp, targetType, minTier, d.now())
	if err != nil {
		return CreateSandboxResp{}, fmt.Errorf("%w: %v", ErrInsufficientIsolation, err)
	}

	dp, err := d.client.DataPlane(readyResp)
	if err != nil {
		return CreateSandboxResp{}, fmt.Errorf("connect sandboxd data plane: %w", err)
	}
	if err := dp.MakeDir(ctx, workDir); err != nil {
		return CreateSandboxResp{}, fmt.Errorf("create workspace dir %q: %w", workDir, mapConnectError(err))
	}

	sb := &trackedSandbox{
		id:          sbID,
		remoteRef:   remoteID,
		workDir:     workDir,
		sandboxType: targetType,
		attestation: sdkAtt,
		createEnv:   maps.Clone(cleanEnv),
		dp:          dp,
		ptys:        make(map[string]*trackedPTY),
	}
	d.mu.Lock()
	if _, dup := d.sandboxes[sbID]; dup {
		d.mu.Unlock()
		return CreateSandboxResp{}, fmt.Errorf("%w: duplicate sandbox_id %q", ErrInvalidParams, sbID)
	}
	d.sandboxes[sbID] = sb
	delete(d.destroyed, sbID)
	d.mu.Unlock()
	committed = true

	return CreateSandboxResp{
		SandboxID:         sbID,
		RealizedIsolation: string(sdkAtt.Tier),
		State:             StateRunning,
		RemoteRef:         remoteID,
		WorkDir:           workDir,
		Attestation:       wireAttestation(sdkAtt),
	}, nil
}

func (d *ARPDriver) defaultWorkDirFor(targetType scalesandbox.SandboxType) string {
	if d.cfg.WorkDir != "" {
		return d.cfg.WorkDir
	}
	if targetType == scalesandbox.SandboxTypeVM {
		return defaultVMWorkDir
	}
	return defaultWorkDir
}

func (d *ARPDriver) selectTargetRuntime(minIso string) (scalesandbox.SandboxType, scalesandbox.IsolationTier, error) {
	reqIso := defaultStr(strings.ToUpper(strings.TrimSpace(minIso)), string(scalesandbox.TierI3))
	reqRank, ok := IsolationRank(reqIso)
	if !ok {
		return "", "", fmt.Errorf("%w: unrecognized min_isolation %q", ErrInsufficientIsolation, minIso)
	}
	switch d.mode {
	case "container":
		if reqRank > scalesandbox.TierI3.Rank() {
			return "", "", fmt.Errorf("%w: requested %s exceeds container-only driver max I3", ErrInsufficientIsolation, reqIso)
		}
		return scalesandbox.SandboxTypeContainer, scalesandbox.TierI3, nil
	case "vm":
		if reqRank > scalesandbox.TierI4.Rank() {
			return "", "", fmt.Errorf("%w: requested %s unsupported", ErrInsufficientIsolation, reqIso)
		}
		return scalesandbox.SandboxTypeVM, scalesandbox.TierI4, nil
	case "auto":
		if reqRank >= scalesandbox.TierI4.Rank() {
			return scalesandbox.SandboxTypeVM, scalesandbox.TierI4, nil
		}
		return scalesandbox.SandboxTypeContainer, scalesandbox.TierI3, nil
	default:
		return "", "", fmt.Errorf("%w: unconfigured driver mode %q", ErrInsufficientIsolation, d.mode)
	}
}

func buildARPCompute(limits ResourceLimits, targetType scalesandbox.SandboxType) (*scalesandbox.ComputeConfig, error) {
	if limits.MaxCPUPercent < 0 || limits.MaxMemoryBytes < 0 || limits.MaxWorkspaceBytes < 0 ||
		limits.MaxPIDs < 0 || limits.MaxFileSizeBytes < 0 || limits.TmpfsSizeBytes < 0 {
		return nil, fmt.Errorf("%w: compute resource limits must be non-negative", ErrInvalidParams)
	}
	if limits.MaxPIDs > 0 {
		return nil, fmt.Errorf("%w: limits.max_pids is not supported by ARP sandbox compute API", ErrNotSupported)
	}
	if limits.MaxFileSizeBytes > 0 {
		return nil, fmt.Errorf("%w: limits.max_file_size_bytes is not supported by ARP sandbox compute API", ErrNotSupported)
	}
	if limits.TmpfsSizeBytes > 0 {
		return nil, fmt.Errorf("%w: limits.tmpfs_size_bytes is not supported by ARP sandbox compute API", ErrNotSupported)
	}

	cpuQty := defaultComputeCPU
	if limits.MaxCPUPercent > 0 {
		millicores := min(int64(limits.MaxCPUPercent)*cpuPercentToMillicores, maxComputeMillicores)
		cpuQty = fmt.Sprintf("%dm", millicores)
	}
	memQty := defaultComputeMemory
	if limits.MaxMemoryBytes > 0 {
		memQty = formatK8sMemoryQuantity(min(limits.MaxMemoryBytes, maxComputeMemoryBytes))
	}

	c := &scalesandbox.ComputeConfig{
		CPU:    scalesandbox.Ptr(cpuQty),
		Memory: scalesandbox.Ptr(memQty),
	}
	if limits.MaxWorkspaceBytes > 0 {
		if limits.MaxWorkspaceBytes < bytesPerGiB {
			return nil, fmt.Errorf("%w: max_workspace_bytes=%d is below ARP minimum 1 GiB storage_gb", ErrNotSupported, limits.MaxWorkspaceBytes)
		}
		storage := int(limits.MaxWorkspaceBytes / bytesPerGiB)
		if targetType == scalesandbox.SandboxTypeContainer && storage > maxContainerStorageGB {
			storage = maxContainerStorageGB
		}
		c.StorageGB = scalesandbox.Ptr(storage)
	}
	return c, nil
}

func formatK8sMemoryQuantity(b int64) string {
	switch {
	case b%bytesPerGiB == 0:
		return fmt.Sprintf("%dGi", b/bytesPerGiB)
	case b%bytesPerMiB == 0:
		return fmt.Sprintf("%dMi", b/bytesPerMiB)
	case b%bytesPerKiB == 0:
		return fmt.Sprintf("%dKi", b/bytesPerKiB)
	default:
		return strconv.FormatInt(b, 10)
	}
}

func wireAttestation(a *scalesandbox.Attestation) *Attestation {
	if a == nil {
		return nil
	}
	return &Attestation{
		Source:      a.Source,
		Tier:        string(a.Tier),
		Runtime:     a.Runtime,
		WorkloadRef: a.WorkloadRef,
		VerifiedAt:  a.VerifiedAt.UTC(),
	}
}

// StatusSandbox queries ARP Control Plane GET /{id}, refreshes control-plane
// isolation attestation via scalesandbox.Reattest, and maps to canonical states.
func (d *ARPDriver) StatusSandbox(ctx context.Context, req StatusSandboxReq) (StatusSandboxResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return StatusSandboxResp{}, err
	}

	resp, err := d.client.GetSandbox(ctx, sb.remoteRef)
	if err != nil {
		if scalesandbox.IsNotFound(err) {
			d.forgetSandbox(sb.id, sb)
			return StatusSandboxResp{}, fmt.Errorf("%w: sandbox %q", ErrNotFound, sb.id)
		}
		return StatusSandboxResp{
			SandboxID:  sb.id,
			State:      StateUnknown,
			Detail:     err.Error(),
			ObservedAt: d.now().UTC(),
		}, nil
	}

	now := d.now().UTC()
	state := mapARPStatus(resp.Status)
	nextAtt, attErr := scalesandbox.Reattest(sb.attestation, resp, now)
	if state == StateRunning && attErr != nil {
		return StatusSandboxResp{
			SandboxID:  sb.id,
			State:      StateUnknown,
			Detail:     attErr.Error(),
			ObservedAt: now,
		}, nil
	}

	out := StatusSandboxResp{
		SandboxID:  sb.id,
		State:      state,
		Detail:     derefString(resp.StatusMessage),
		ObservedAt: now,
	}
	if attErr == nil {
		out.Attestation = wireAttestation(nextAtt)
	}
	return out, nil
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func mapARPStatus(arpStatus scalesandbox.SandboxStatus) string {
	switch scalesandbox.SandboxStatus(strings.ToLower(strings.TrimSpace(string(arpStatus)))) {
	case scalesandbox.SandboxStatusRunning:
		return StateRunning
	case scalesandbox.SandboxStatusCompleted:
		return StateStopped
	case scalesandbox.SandboxStatusFailed:
		return StateCrashed
	default:
		return StateUnknown
	}
}

// DestroySandbox tears down active PTYs and idempotently deletes the remote ARP
// sandbox via scalesandbox.Client.DeleteSandbox (which enforces own-403
// idempotency, warnings, and foreign-403 errors).
func (d *ARPDriver) DestroySandbox(ctx context.Context, req DestroySandboxReq) (DestroySandboxResp, error) {
	sbID := strings.TrimSpace(req.SandboxID)
	if sbID == "" {
		return DestroySandboxResp{}, fmt.Errorf("%w: sandbox_id is required", ErrInvalidParams)
	}

	d.mu.Lock()
	sb, tracked := d.sandboxes[sbID]
	wasDestroyed := d.destroyed[sbID]
	d.mu.Unlock()

	if tracked {
		d.closeAllSandboxPTYs(sb)
		if _, err := d.client.DeleteSandbox(ctx, sb.remoteRef); err != nil {
			return DestroySandboxResp{}, fmt.Errorf("delete sandbox %s: %w", sb.remoteRef, err)
		}
		d.mu.Lock()
		if d.sandboxes[sbID] == sb {
			delete(d.sandboxes, sbID)
			d.destroyed[sbID] = true
		}
		d.mu.Unlock()
		return DestroySandboxResp{SandboxID: sbID, Destroyed: true}, nil
	}
	if wasDestroyed {
		return DestroySandboxResp{SandboxID: sbID, Destroyed: true}, nil
	}

	if strings.HasPrefix(sbID, arpIDPrefix) {
		if _, err := d.client.DeleteSandbox(ctx, sbID); err != nil {
			return DestroySandboxResp{}, fmt.Errorf("delete sandbox %s: %w", sbID, err)
		}
	}
	d.mu.Lock()
	if _, exists := d.sandboxes[sbID]; !exists {
		d.destroyed[sbID] = true
	}
	d.mu.Unlock()
	return DestroySandboxResp{SandboxID: sbID, Destroyed: true}, nil
}

// SuspendSandbox is unsupported and returns ErrNotSupported (-32002).
func (d *ARPDriver) SuspendSandbox(_ context.Context, _ SuspendSandboxReq) (any, error) {
	return nil, fmt.Errorf("%w: sandbox.suspend is not supported by arp driver", ErrNotSupported)
}

// ResumeSandbox is unsupported and returns ErrNotSupported (-32002).
func (d *ARPDriver) ResumeSandbox(_ context.Context, _ ResumeSandboxReq) (any, error) {
	return nil, fmt.Errorf("%w: sandbox.resume is not supported by arp driver", ErrNotSupported)
}

// ExecRun runs a non-PTY command inside the sandbox workspace with scrubbed env,
// bounded O(max_output_bytes) output capture, optional stdin, and timeout.
func (d *ARPDriver) ExecRun(ctx context.Context, req ExecRunReq) (ExecRunResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return ExecRunResp{}, err
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return ExecRunResp{}, fmt.Errorf("%w: argv must be non-empty", ErrInvalidParams)
	}
	if req.TimeoutMS < 0 {
		return ExecRunResp{}, fmt.Errorf("%w: timeout_ms must be non-negative", ErrInvalidParams)
	}

	_, absCwd, err := d.resolveContainedPath(ctx, sb, req.Cwd, true, false)
	if err != nil {
		return ExecRunResp{}, err
	}
	callerEnv, err := PrepareSandboxEnv(req.Env, d.cfg.RejectSecretEnv)
	if err != nil {
		return ExecRunResp{}, err
	}

	var stdinBytes []byte
	if req.StdinB64 != "" {
		if stdinBytes, err = base64.StdEncoding.DecodeString(req.StdinB64); err != nil {
			return ExecRunResp{}, fmt.Errorf("%w: invalid stdin_b64: %v", ErrInvalidParams, err)
		}
	}
	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = defaultExecMaxOutput
	}

	res, err := sb.dp.Exec(ctx, scalesandbox.ExecRequest{
		Argv:           req.Argv,
		Env:            mergeStringMaps(sb.createEnv, callerEnv),
		WorkingDir:     absCwd,
		Stdin:          stdinBytes,
		Timeout:        time.Duration(req.TimeoutMS) * time.Millisecond,
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		return ExecRunResp{}, mapConnectError(err)
	}
	return ExecRunResp{
		ExitCode:   res.ExitCode,
		StdoutB64:  base64.StdEncoding.EncodeToString(res.Stdout),
		StderrB64:  base64.StdEncoding.EncodeToString(res.Stderr),
		Truncated:  res.Truncated,
		DurationMS: res.Duration.Milliseconds(),
	}, nil
}

type rangeSliceWriter struct {
	offset    int64
	limit     int64
	seen      int64
	buf       bytes.Buffer
	truncated bool
}

func (w *rangeSliceWriter) Write(chunk []byte) (int, error) {
	if len(chunk) == 0 {
		return 0, nil
	}
	chunkStart := w.seen
	chunkEnd := w.seen + int64(len(chunk))
	w.seen = chunkEnd
	if chunkEnd <= w.offset {
		return len(chunk), nil
	}
	sliceStart := max(int64(0), w.offset-chunkStart)
	avail := int64(len(chunk)) - sliceStart
	need := w.limit - int64(w.buf.Len())
	if avail > need {
		w.buf.Write(chunk[sliceStart : sliceStart+need])
		w.truncated = true
		return len(chunk), errRangeComplete
	}
	w.buf.Write(chunk[sliceStart:])
	if int64(w.buf.Len()) >= w.limit {
		return len(chunk), errRangeComplete
	}
	return len(chunk), nil
}

// FSRead reads a bounded byte range from a workspace-relative regular file.
func (d *ARPDriver) FSRead(ctx context.Context, req FSReadReq) (FSReadResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return FSReadResp{}, err
	}
	if req.Offset < 0 || req.Limit < 0 {
		return FSReadResp{}, fmt.Errorf("%w: offset and limit must be non-negative", ErrInvalidParams)
	}
	rel, absPath, err := d.resolveContainedPath(ctx, sb, req.Path, false, false)
	if err != nil {
		return FSReadResp{}, err
	}

	fi, err := sb.dp.Stat(ctx, absPath)
	if err != nil {
		return FSReadResp{}, mapConnectError(err)
	}
	if fi.IsDir {
		return FSReadResp{}, fmt.Errorf("%w: path %q is a directory", ErrInvalidParams, rel)
	}

	mode := fi.Permissions & filePermMask
	if req.Offset >= fi.SizeBytes {
		return FSReadResp{Size: fi.SizeBytes, Mode: mode}, nil
	}

	limit := req.Limit
	if limit <= 0 || limit > defaultMaxReadBytes {
		limit = defaultMaxReadBytes
	}
	sw := &rangeSliceWriter{offset: req.Offset, limit: limit}
	if _, err := sb.dp.Download(ctx, absPath, sw, -1); err != nil && !errors.Is(err, errRangeComplete) {
		return FSReadResp{}, mapConnectError(err)
	}
	if req.Offset+int64(sw.buf.Len()) < fi.SizeBytes {
		sw.truncated = true
	}
	return FSReadResp{
		DataB64:   base64.StdEncoding.EncodeToString(sw.buf.Bytes()),
		Size:      fi.SizeBytes,
		Truncated: sw.truncated,
		Mode:      mode,
	}, nil
}

// FSWrite atomically writes a workspace-relative file via DataPlane.WriteFile.
func (d *ARPDriver) FSWrite(ctx context.Context, req FSWriteReq) (FSWriteResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return FSWriteResp{}, err
	}
	_, absPath, err := d.resolveContainedPath(ctx, sb, req.Path, false, false)
	if err != nil {
		return FSWriteResp{}, err
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return FSWriteResp{}, fmt.Errorf("%w: invalid data_b64: %v", ErrInvalidParams, err)
	}

	if parent := parentWorkspaceDir(sb.workDir, absPath); parent != sb.workDir {
		if req.CreateDirs {
			if err := sb.dp.MakeDir(ctx, parent); err != nil {
				return FSWriteResp{}, mapConnectError(err)
			}
		} else {
			fi, serr := sb.dp.Stat(ctx, parent)
			if serr != nil {
				return FSWriteResp{}, mapConnectError(serr)
			}
			if !fi.IsDir {
				return FSWriteResp{}, fmt.Errorf("%w: parent %q is not a directory", ErrInvalidParams, parent)
			}
		}
	}

	if err := sb.dp.WriteFile(ctx, absPath, data, scalesandbox.WriteOptions{Mode: resolveFileMode(req.Mode)}); err != nil {
		return FSWriteResp{}, mapConnectError(err)
	}
	sum := sha256.Sum256(data)
	return FSWriteResp{BytesWritten: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}, nil
}

// FSEdit applies ordered exact text replacements to an existing regular file atomically.
func (d *ARPDriver) FSEdit(ctx context.Context, req FSEditReq) (FSEditResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return FSEditResp{}, err
	}
	if len(req.Edits) == 0 {
		return FSEditResp{}, fmt.Errorf("%w: edits must be non-empty", ErrInvalidParams)
	}
	// Reject escaping ancestor symlinks AND refuse editing through a final symlink.
	rel, absPath, err := d.resolveContainedPath(ctx, sb, req.Path, false, true)
	if err != nil {
		return FSEditResp{}, err
	}

	fi, err := sb.dp.Stat(ctx, absPath)
	if err != nil {
		return FSEditResp{}, mapConnectError(err)
	}
	if fi.IsDir {
		return FSEditResp{}, fmt.Errorf("%w: cannot edit directory %q", ErrInvalidParams, rel)
	}

	raw, truncated, err := downloadFileBounded(ctx, sb.dp, absPath, defaultMaxReadBytes)
	if err != nil {
		return FSEditResp{}, err
	}
	if truncated {
		return FSEditResp{}, fmt.Errorf("%w: file %q exceeds max edit size %d", ErrLimitExceeded, rel, defaultMaxReadBytes)
	}

	content := string(raw)
	totalReplacements := 0
	for i, op := range req.Edits {
		if op.OldText == "" {
			return FSEditResp{}, fmt.Errorf("%w: edit[%d] old_text must be non-empty", ErrInvalidParams, i)
		}
		count := strings.Count(content, op.OldText)
		if count == 0 {
			return FSEditResp{}, fmt.Errorf("edit[%d]: old_text not found in %q", i, rel)
		}
		if count > 1 && !op.ReplaceAll {
			return FSEditResp{}, fmt.Errorf("edit[%d]: old_text matched %d times in %q without replace_all", i, count, rel)
		}
		if op.ReplaceAll {
			content = strings.ReplaceAll(content, op.OldText, op.NewText)
			totalReplacements += count
		} else {
			content = strings.Replace(content, op.OldText, op.NewText, 1)
			totalReplacements++
		}
	}

	updated := []byte(content)
	if err := sb.dp.WriteFile(ctx, absPath, updated, scalesandbox.WriteOptions{Mode: resolveFileMode(fi.Permissions)}); err != nil {
		return FSEditResp{}, mapConnectError(err)
	}
	sum := sha256.Sum256(updated)
	return FSEditResp{
		Replacements: totalReplacements,
		BytesWritten: int64(len(updated)),
		SHA256:       hex.EncodeToString(sum[:]),
	}, nil
}

// FSUpload validates dest_path and optional sha256 digest before uploading to the workspace.
func (d *ARPDriver) FSUpload(ctx context.Context, req FSUploadReq) (FSUploadResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return FSUploadResp{}, err
	}
	rel, absPath, err := d.resolveContainedPath(ctx, sb, req.DestPath, false, false)
	if err != nil {
		return FSUploadResp{}, err
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return FSUploadResp{}, fmt.Errorf("%w: invalid data_b64: %v", ErrInvalidParams, err)
	}

	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if want := strings.TrimSpace(req.SHA256); want != "" && !strings.EqualFold(want, digest) {
		return FSUploadResp{}, fmt.Errorf("fs.upload sha256 mismatch: computed %s, expected %s", digest, want)
	}

	if parent := parentWorkspaceDir(sb.workDir, absPath); parent != sb.workDir {
		if err := sb.dp.MakeDir(ctx, parent); err != nil {
			return FSUploadResp{}, mapConnectError(err)
		}
	}
	if err := sb.dp.WriteFile(ctx, absPath, data, scalesandbox.WriteOptions{Mode: resolveFileMode(req.Mode)}); err != nil {
		return FSUploadResp{}, mapConnectError(err)
	}
	return FSUploadResp{DestPath: rel, BytesWritten: int64(len(data)), SHA256: digest}, nil
}

// FSDownload downloads either a hardened git bundle or a structured non-symlink-following
// workspace entry inventory (with optional .git internals).
func (d *ARPDriver) FSDownload(ctx context.Context, req FSDownloadReq) (FSDownloadResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return FSDownloadResp{}, err
	}
	if req.MaxBytes < 0 {
		return FSDownloadResp{}, fmt.Errorf("%w: max_bytes must be non-negative", ErrInvalidParams)
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxDownloadBytes
	}
	if req.AsGitBundle {
		return d.downloadGitBundle(ctx, sb, req, maxBytes)
	}
	return d.downloadEntries(ctx, sb, req, maxBytes)
}

// PTYOpen starts an interactive PTY process via DataPlane.OpenPTY and forwards
// pty.output and pty.exit notifications.
func (d *ARPDriver) PTYOpen(ctx context.Context, req PTYOpenReq, notify Notifier) (PTYOpenResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return PTYOpenResp{}, err
	}
	if notify == nil {
		return PTYOpenResp{}, errors.New("pty.open requires a notification sink")
	}

	argv := req.Argv
	if len(argv) == 0 {
		argv = []string{"/bin/sh"}
	}
	if strings.TrimSpace(argv[0]) == "" {
		return PTYOpenResp{}, fmt.Errorf("%w: pty argv[0] must be non-empty", ErrInvalidParams)
	}

	_, absCwd, err := d.resolveContainedPath(ctx, sb, req.Cwd, true, false)
	if err != nil {
		return PTYOpenResp{}, err
	}
	callerEnv, err := PrepareSandboxEnv(req.Env, d.cfg.RejectSecretEnv)
	if err != nil {
		return PTYOpenResp{}, err
	}
	mergedEnv := mergeStringMaps(sb.createEnv, callerEnv)
	if mergedEnv == nil {
		mergedEnv = map[string]string{}
	}
	if _, ok := mergedEnv["TERM"]; !ok {
		mergedEnv["TERM"] = defaultPTYTerm
	}

	cols, rows := req.Cols, req.Rows
	if cols <= 0 {
		cols = defaultPTYCols
	}
	if rows <= 0 {
		rows = defaultPTYRows
	}

	ptyID := fmt.Sprintf("pty-%d-%s", d.ptySeq.Add(1), randomHex(ptyIDHexBytes))
	tp := &trackedPTY{id: ptyID, sandboxID: sb.id}

	ptyHandle, err := sb.dp.OpenPTY(ctx, scalesandbox.PTYRequest{
		Argv:       argv,
		Env:        mergedEnv,
		WorkingDir: absCwd,
		Cols:       uint32(cols),
		Rows:       uint32(rows),
		OnOutput: func(data []byte) {
			if len(data) > 0 {
				_ = notify.Notify(NotifyPTYOutput, PTYOutputNotif{
					SandboxID: sb.id,
					PTYID:     ptyID,
					DataB64:   base64.StdEncoding.EncodeToString(data),
				})
			}
		},
		OnExit: func(exitCode int, errMsg string) {
			sb.ptyMu.Lock()
			tp.exited = true
			if sb.ptys[ptyID] == tp {
				delete(sb.ptys, ptyID)
			}
			sb.ptyMu.Unlock()
			_ = notify.Notify(NotifyPTYExit, PTYExitNotif{
				SandboxID: sb.id,
				PTYID:     ptyID,
				ExitCode:  exitCode,
				Error:     errMsg,
			})
		},
	})
	if err != nil {
		return PTYOpenResp{}, mapConnectError(err)
	}

	sb.ptyMu.Lock()
	tp.pty = ptyHandle
	if !tp.exited {
		sb.ptys[ptyID] = tp
	}
	sb.ptyMu.Unlock()
	return PTYOpenResp{PTYID: ptyID}, nil
}

// PTYWrite sends decoded terminal input bytes to an active PTY process.
func (d *ARPDriver) PTYWrite(ctx context.Context, req PTYWriteReq) (PTYWriteResp, error) {
	_, tp, err := d.lookupPTY(req.SandboxID, req.PTYID)
	if err != nil {
		return PTYWriteResp{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return PTYWriteResp{}, fmt.Errorf("%w: invalid data_b64: %v", ErrInvalidParams, err)
	}
	if err := tp.pty.Write(ctx, raw); err != nil {
		return PTYWriteResp{}, mapConnectError(err)
	}
	return PTYWriteResp{BytesWritten: len(raw)}, nil
}

// PTYResize resizes the active PTY terminal window.
func (d *ARPDriver) PTYResize(ctx context.Context, req PTYResizeReq) (PTYResizeResp, error) {
	_, tp, err := d.lookupPTY(req.SandboxID, req.PTYID)
	if err != nil {
		return PTYResizeResp{}, err
	}
	if req.Cols <= 0 || req.Rows <= 0 {
		return PTYResizeResp{}, fmt.Errorf("%w: cols and rows must be positive", ErrInvalidParams)
	}
	if err := tp.pty.Resize(ctx, uint32(req.Cols), uint32(req.Rows)); err != nil {
		return PTYResizeResp{}, mapConnectError(err)
	}
	return PTYResizeResp{}, nil
}

// PTYClose idempotently terminates and closes an interactive PTY stream.
func (d *ARPDriver) PTYClose(ctx context.Context, req PTYCloseReq) (PTYCloseResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return PTYCloseResp{}, err
	}
	sb.ptyMu.Lock()
	tp, ok := sb.ptys[req.PTYID]
	sb.ptyMu.Unlock()
	if !ok {
		return PTYCloseResp{}, nil
	}
	_ = tp.pty.Close(ctx, d.cfg.PTYCloseGrace)

	sb.ptyMu.Lock()
	if sb.ptys[req.PTYID] == tp {
		delete(sb.ptys, req.PTYID)
	}
	sb.ptyMu.Unlock()
	return PTYCloseResp{}, nil
}

// Keepalive responds immediately to application-level stream.keepalive heartbeats.
func (d *ARPDriver) Keepalive(_ context.Context, req KeepaliveReq) (KeepaliveResp, error) {
	return KeepaliveResp{Seq: req.Seq, ReceivedAt: d.now().UTC()}, nil
}

// Close tears down all active PTYs and deletes every active remote ARP sandbox
// provisioned during this driver session so zero sandboxes are leaked.
func (d *ARPDriver) Close() error {
	var firstErr error
	d.closeOnce.Do(func() {
		d.mu.Lock()
		active := make([]*trackedSandbox, 0, len(d.sandboxes))
		for id, sb := range d.sandboxes {
			active = append(active, sb)
			delete(d.sandboxes, id)
			d.destroyed[id] = true
		}
		d.mu.Unlock()
		if len(active) == 0 {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), defaultTeardownTimeout)
		defer cancel()

		var wg sync.WaitGroup
		var errMu sync.Mutex
		for _, sb := range active {
			wg.Add(1)
			go func(s *trackedSandbox) {
				defer wg.Done()
				d.closeAllSandboxPTYs(s)
				if _, err := d.client.DeleteSandbox(ctx, s.remoteRef); err != nil {
					d.logf("tawl-arp-driver: teardown delete %s failed: %v\n", s.remoteRef, err)
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
				}
			}(sb)
		}
		wg.Wait()
	})
	return firstErr
}

func (d *ARPDriver) logf(format string, args ...any) {
	d.stderrMu.Lock()
	defer d.stderrMu.Unlock()
	_, _ = fmt.Fprintf(d.stderr, format, args...)
}

func (d *ARPDriver) closeAllSandboxPTYs(sb *trackedSandbox) {
	sb.ptyMu.Lock()
	ptys := make([]*trackedPTY, 0, len(sb.ptys))
	for id, tp := range sb.ptys {
		ptys = append(ptys, tp)
		delete(sb.ptys, id)
	}
	sb.ptyMu.Unlock()
	if len(ptys) == 0 {
		return
	}

	grace := min(d.cfg.PTYCloseGrace, ptyTeardownGrace)
	ctx, cancel := context.WithTimeout(context.Background(), ptyTeardownBudget)
	defer cancel()

	var wg sync.WaitGroup
	for _, tp := range ptys {
		wg.Add(1)
		go func(p *scalesandbox.PTY) {
			defer wg.Done()
			_ = p.Close(ctx, grace)
		}(tp.pty)
	}
	wg.Wait()
}

// resolveContainedPath validates rawPath as a workspace-relative path and runs
// a pre-flight symlink containment check before issuing FileService RPCs.
// Note: sandbox.v1.FileService currently accepts path strings (no dir_fd or
// O_NOFOLLOW RPC parameters), so resolveContainedPath provides pre-flight
// containment while runtime isolation is bounded by the gVisor/KVM sandbox and
// Zone 1's authoritative host-side diff/promotion gate (path_policy="none").
func (d *ARPDriver) resolveContainedPath(ctx context.Context, sb *trackedSandbox, rawPath string, allowDot, rejectFinalSymlink bool) (rel, abs string, err error) {
	rel, err = ValidateWorkspaceRelPath(rawPath, allowDot)
	if err != nil {
		return "", "", err
	}
	if rel != "." {
		if err := d.verifySymlinkContainment(ctx, sb, rel, rejectFinalSymlink); err != nil {
			return "", "", err
		}
	}
	return rel, JoinWorkspacePath(sb.workDir, rel), nil
}

func (d *ARPDriver) lookupSandbox(id string) (*trackedSandbox, error) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: sandbox_id is required", ErrInvalidParams)
	}
	d.mu.Lock()
	sb, ok := d.sandboxes[trimmed]
	d.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: sandbox %q", ErrNotFound, trimmed)
	}
	return sb, nil
}

func (d *ARPDriver) forgetSandbox(id string, expected *trackedSandbox) {
	d.mu.Lock()
	sb, ok := d.sandboxes[id]
	matched := ok && sb == expected
	if matched {
		delete(d.sandboxes, id)
		d.destroyed[id] = true
	}
	d.mu.Unlock()
	if matched {
		d.closeAllSandboxPTYs(sb)
	}
}

func (d *ARPDriver) lookupPTY(sandboxID, ptyID string) (*trackedSandbox, *trackedPTY, error) {
	sb, err := d.lookupSandbox(sandboxID)
	if err != nil {
		return nil, nil, err
	}
	sb.ptyMu.Lock()
	tp, ok := sb.ptys[ptyID]
	sb.ptyMu.Unlock()
	if !ok {
		return nil, nil, fmt.Errorf("%w: pty %q", ErrNotFound, ptyID)
	}
	return sb, tp, nil
}

// symlinkCheckScript inspects every existing prefix component of rel under workDir
// to guarantee no symlink escapes workDir, and optionally rejects a final symlink.
// Arguments: $1=workDir, $2=relPath, $3="1"|"0" (rejectFinalSymlink).
const symlinkCheckScript = `
if command -v python3 >/dev/null 2>&1; then
  exec python3 -c '
import os, sys
root, rel, rej = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
real_root = os.path.realpath(root)
parts = [p for p in rel.split("/") if p and p != "."]
cur = root
for i, p in enumerate(parts):
    cur = os.path.join(cur, p)
    if not os.path.lexists(cur):
        break
    if os.path.islink(cur):
        if rej and i == len(parts) - 1:
            sys.exit(43)
        resolved = os.path.realpath(cur)
        if resolved != real_root and not resolved.startswith(real_root + "/"):
            sys.exit(42)
' "$1" "$2" "$3"
else
  real_root=$(realpath "$1" 2>/dev/null) || exit 44
  target=$(realpath -m "$1/$2" 2>/dev/null) || exit 44
  case "$target" in
    "$real_root"|"$real_root"/*) ;;
    *) exit 42 ;;
  esac
  if [ "$3" = "1" ] && [ -L "$1/$2" ]; then exit 43; fi
fi
`

func (d *ARPDriver) verifySymlinkContainment(ctx context.Context, sb *trackedSandbox, relPath string, rejectFinalSymlink bool) error {
	rej := "0"
	if rejectFinalSymlink {
		rej = "1"
	}
	argv := []string{"/bin/sh", "-c", symlinkCheckScript, "check", sb.workDir, relPath, rej}
	res, err := sb.dp.Exec(ctx, scalesandbox.ExecRequest{
		Argv:           argv,
		WorkingDir:     sb.workDir,
		Timeout:        symlinkCheckTimeout,
		MaxOutputBytes: symlinkCheckMaxOutputBytes,
	})
	if err != nil {
		return fmt.Errorf("verify path containment: %w", mapConnectError(err))
	}
	switch res.ExitCode {
	case 0:
		return nil
	case exitCodeSymlinkEscape:
		return fmt.Errorf("%w: symlink along %q escapes workspace", ErrPathViolation, relPath)
	case exitCodeFinalSymlink:
		return fmt.Errorf("%w: target %q is a symlink (regular file required)", ErrPathViolation, relPath)
	case exitCodeSymlinkUnresolved:
		return fmt.Errorf("%w: unable to resolve symlink containment safely (python3 or realpath -m required)", ErrPathViolation)
	default:
		return fmt.Errorf("path containment check exited %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
}

func mapConnectError(err error) error {
	if err == nil {
		return nil
	}
	var cerr *connect.Error
	if errors.As(err, &cerr) {
		switch cerr.Code() {
		case connect.CodeNotFound:
			return fmt.Errorf("%w: %s", ErrNotFound, cerr.Message())
		case connect.CodeInvalidArgument:
			return fmt.Errorf("%w: %s", ErrInvalidParams, cerr.Message())
		case connect.CodeUnimplemented:
			return fmt.Errorf("%w: %s", ErrNotSupported, cerr.Message())
		}
	}
	return err
}

func resolveFileMode(mode uint32) uint32 {
	if m := mode & filePermMask; m != 0 {
		return m
	}
	return defaultFileMode
}

func defaultStr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func parsePositiveEnvInt(key string, fallback int) int {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			return v
		}
	}
	return fallback
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func mergeStringMaps(base, overlay map[string]string) map[string]string {
	if len(base) == 0 && len(overlay) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(overlay))
	maps.Copy(out, base)
	maps.Copy(out, overlay)
	return out
}
