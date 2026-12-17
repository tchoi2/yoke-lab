// Package yokedriver implements a thin hosted Agent Resource Plane (ARP)
// sandbox driver implementing github.com/tchoi2/yoke/pkg/sandboxdriver.Handler
// on top of the scalesandbox Go SDK.
package yokedriver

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
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	scalesandbox "github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	// DriverName identifies this driver in driver.handshake responses.
	DriverName = "arp"

	// DefaultDriverVersion is the semantic version reported by this driver.
	DefaultDriverVersion = "0.1.0"

	// DefaultKeepaliveIntervalSec is the recommended keepalive cadence advertised in handshake.
	DefaultKeepaliveIntervalSec = int(sandboxdriver.DefaultKeepaliveInterval / time.Second)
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
	defaultAttributionProd     = "yoke"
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

	Team               string
	Customer           string
	Product            string
	RunID              string
	SandboxType        string // "", "container", "vm", "auto"
	ContainerImage     string
	VMImage            string
	WorkDir            string
	DefaultEgressMode  string              // "", "node_gateway"
	EgressProfilesRaw  string              // Raw YOKE_ARP_EGRESS_PROFILES / --egress-profiles string
	EgressProfilesFile string              // Optional YOKE_ARP_EGRESS_PROFILES_FILE / --egress-profiles-file JSON path
	EgressProfiles     map[string][]string // Optional direct profile->refs map (validated at startup)
	GatewayCAPath      string              // Optional YOKE_ARP_GATEWAY_CA_PATH / --gateway-ca-path reported in EffectiveEgress.GatewayCAPath
	TimeoutSeconds     int
	ReadyTimeout       time.Duration
	PollInterval       time.Duration
	PTYCloseGrace      time.Duration
	RejectSecretEnv    bool
	DriverVersion      string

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

	timeoutSec := parsePositiveEnvInt("YOKE_ARP_TIMEOUT_SECONDS", defaultTimeoutSeconds)
	readyTimeout := time.Duration(parsePositiveEnvInt("YOKE_ARP_READY_TIMEOUT_SECONDS", int(defaultReadyTimeout/time.Second))) * time.Second
	rejectSecret := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("YOKE_ARP_REJECT_SECRET_ENV"))) {
	case "1", "true", "yes":
		rejectSecret = true
	}

	return Config{
		ClientConfig:       sdkCfg,
		TokenFile:          strings.TrimSpace(os.Getenv("SANDBOX_API_TOKEN_FILE")),
		Team:               strings.TrimSpace(os.Getenv("SANDBOX_TEAM")),
		Customer:           strings.TrimSpace(os.Getenv("SANDBOX_CUSTOMER")),
		Product:            strings.TrimSpace(os.Getenv("SANDBOX_PRODUCT")),
		RunID:              strings.TrimSpace(os.Getenv("YOKE_ARP_RUN_ID")),
		SandboxType:        strings.ToLower(strings.TrimSpace(os.Getenv("YOKE_ARP_SANDBOX_TYPE"))),
		ContainerImage:     strings.TrimSpace(os.Getenv("YOKE_ARP_IMAGE")),
		VMImage:            strings.TrimSpace(os.Getenv("YOKE_ARP_VM_IMAGE")),
		WorkDir:            strings.TrimSpace(os.Getenv("YOKE_ARP_WORK_DIR")),
		DefaultEgressMode:  strings.ToLower(strings.TrimSpace(os.Getenv("YOKE_ARP_EGRESS_MODE"))),
		EgressProfilesRaw:  strings.TrimSpace(os.Getenv("YOKE_ARP_EGRESS_PROFILES")),
		EgressProfilesFile: strings.TrimSpace(os.Getenv("YOKE_ARP_EGRESS_PROFILES_FILE")),
		GatewayCAPath:      strings.TrimSpace(os.Getenv("YOKE_ARP_GATEWAY_CA_PATH")),
		TimeoutSeconds:     timeoutSec,
		ReadyTimeout:       readyTimeout,
		RejectSecretEnv:    rejectSecret,
		Stderr:             os.Stderr,
	}, nil
}

type trackedPTY struct {
	id        string
	sandboxID string
	pty       *scalesandbox.PTY
	exited    bool
}

type trackedSandbox struct {
	id            string
	remoteRef     string
	workDir       string
	sandboxType   scalesandbox.SandboxType
	egressProfile string
	gatewayCAPath string
	attestation   *scalesandbox.Attestation
	createEnv     map[string]string
	dp            *scalesandbox.DataPlane

	ptyMu  sync.Mutex
	ptys   map[string]*trackedPTY
	procMu sync.Mutex
	procs  map[string]*trackedProc
}

// ARPDriver implements sandboxdriver.Handler as a thin yoke.sandbox.driver/v1
// protocol translator strictly on top of *scalesandbox.Client and
// *scalesandbox.DataPlane.
type ARPDriver struct {
	cfg            Config
	runIDOrigin    string
	mode           string // "container", "vm", "auto"
	isolationList  []string
	egressProfiles map[string][]string
	client         *scalesandbox.Client
	now            func() time.Time
	stderrMu       sync.Mutex
	stderr         io.Writer
	ptySeq         atomic.Uint64
	procSeq        atomic.Uint64

	mu        sync.Mutex
	sandboxes map[string]*trackedSandbox
	destroyed map[string]bool
	closeOnce sync.Once

	// Unexported test-only mutant seams for security invariant tests.
	testMutantSkipReattachLabels                bool
	testMutantKeepSandboxOnEgressReadbackFailed bool
}

var (
	_ sandboxdriver.Handler            = (*ARPDriver)(nil)
	_ sandboxdriver.ManifestHandler    = (*ARPDriver)(nil)
	_ sandboxdriver.SandboxListHandler = (*ARPDriver)(nil)
	_ sandboxdriver.ProcSpawnHandler   = (*ARPDriver)(nil)
)

// NewARPDriver validates cfg and builds a ready-to-serve ARPDriver.
func NewARPDriver(cfg Config) (*ARPDriver, error) {
	cfg.ContainerImage = defaultStr(cfg.ContainerImage, defaultContainerImage)
	if rawWD := strings.TrimSpace(cfg.WorkDir); rawWD != "" {
		normWD, err := ValidateWorkDir(rawWD)
		if err != nil {
			return nil, fmt.Errorf("invalid default work_dir: %w", err)
		}
		// Q3: fail loudly at config load if work_dir cannot be losslessly persisted in
		// the K8s 63-char yoke-workdir label required for safe cross-restart reattach.
		if _, ok := encodeWorkDirLabel(normWD); !ok {
			return nil, fmt.Errorf("invalid default work_dir %q: path length (%d bytes) exceeds 45-byte K8s label encoding limit for cross-restart reattach", normWD, len(normWD))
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
	runIDOrigin := sandboxdriver.DriverRunIDOriginConfigured
	if strings.TrimSpace(cfg.RunID) == "" {
		cfg.RunID = fmt.Sprintf("run-%s", randomHex(runIDHexBytes))
		runIDOrigin = sandboxdriver.DriverRunIDOriginGenerated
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
	cfg.GatewayCAPath = strings.TrimSpace(cfg.GatewayCAPath)
	if cfg.GatewayCAPath != "" && (!strings.HasPrefix(cfg.GatewayCAPath, "/") || strings.ContainsAny(cfg.GatewayCAPath, "\x00\r\n")) {
		return nil, fmt.Errorf("invalid YOKE_ARP_GATEWAY_CA_PATH %q: must be an absolute path without control characters", cfg.GatewayCAPath)
	}
	if cfg.DefaultEgressMode != "" && cfg.DefaultEgressMode != "node_gateway" {
		return nil, fmt.Errorf("unsupported YOKE_ARP_EGRESS_MODE %q (only \"node_gateway\" or empty is supported)", cfg.DefaultEgressMode)
	}

	egressProfiles, err := resolveConfigEgressProfiles(cfg)
	if err != nil {
		return nil, err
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
		cfg:            cfg,
		runIDOrigin:    runIDOrigin,
		mode:           mode,
		isolationList:  isoList,
		egressProfiles: egressProfiles,
		now:            nowFn,
		stderr:         stderr,
		sandboxes:      make(map[string]*trackedSandbox),
		destroyed:      make(map[string]bool),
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
				d.logf("yoke-arp-driver: %s\n", strings.TrimPrefix(msg, sdkWarningPrefix))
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
			return "", nil, errors.New("YOKE_ARP_SANDBOX_TYPE=vm requires YOKE_ARP_VM_IMAGE to be set")
		}
		return "vm", []string{string(scalesandbox.TierI4)}, nil
	case "auto":
		if !hasVM {
			return "", nil, errors.New("YOKE_ARP_SANDBOX_TYPE=auto requires YOKE_ARP_VM_IMAGE to be set")
		}
		return "auto", []string{string(scalesandbox.TierI3), string(scalesandbox.TierI4)}, nil
	default:
		return "", nil, fmt.Errorf("invalid YOKE_ARP_SANDBOX_TYPE %q (want container, vm, or auto)", rawType)
	}
}

// RunID returns the unique label value attached to all sandboxes created by this driver.
func (d *ARPDriver) RunID() string { return d.cfg.RunID }

// Handshake negotiates yoke.sandbox.driver/v1 compatibility and advertises capabilities.
func (d *ARPDriver) Handshake(_ context.Context, req sandboxdriver.HandshakeReq) (sandboxdriver.HandshakeResp, error) {
	if req.ProtocolVersion != sandboxdriver.ProtocolVersion {
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("%w: got %q, want %q", sandboxdriver.ErrUnsupportedVersion, req.ProtocolVersion, sandboxdriver.ProtocolVersion)
	}
	levels := append([]string(nil), d.isolationList...)
	hasProfiles := len(d.egressProfiles) > 0
	return sandboxdriver.HandshakeResp{
		ProtocolVersion: sandboxdriver.ProtocolVersion,
		Name:            DriverName,
		DriverVersion:   d.cfg.DriverVersion,
		IsolationLevels: levels,
		Capabilities: sandboxdriver.Capabilities{
			Exec:                      true,
			Upload:                    true,
			Download:                  true,
			Manifest:                  true,
			SandboxList:               true,
			PTY:                       true,
			ProcSpawn:                 true,
			SuspendResume:             false,
			PushState:                 false,
			NamedEgressProfiles:       hasProfiles,
			EgressCredentialInjection: hasProfiles,
			PathPolicy:                sandboxdriver.PathPolicyNone,
		},
		KeepaliveIntervalSec: DefaultKeepaliveIntervalSec,
		DriverRunID:          sanitizeK8sLabelValue(d.cfg.RunID),
		DriverRunIDOrigin:    d.runIDOrigin,
		EgressProfiles:       d.sortedEgressProfileNames(),
	}, nil
}

// CreateSandbox provisions an ARP container (I3) or VM (I4) sandbox via the
// scalesandbox SDK, waits for readiness, verifies egress readback and
// control-plane isolation attestation fail-closed, initializes work_dir, and
// reaps immediately on any failure.
func (d *ARPDriver) CreateSandbox(ctx context.Context, req sandboxdriver.CreateSandboxReq, _ sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	// 1. Validate isolation floor and unsupported network capabilities BEFORE any CP call.
	targetType, expectedTier, err := d.selectTargetRuntime(req.MinIsolation)
	if err != nil {
		return sandboxdriver.CreateSandboxResp{}, err
	}
	if len(req.Network.AllowedDomains) > 0 {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: dynamic allowed_domains cannot be enforced by ARP sandbox create without matching pre-authored outbound policies (fail-closed)", sandboxdriver.ErrNotSupported)
	}
	if err := sandboxdriver.ValidateEgressProfile(req.Network.EgressProfile); err != nil {
		return sandboxdriver.CreateSandboxResp{}, err
	}
	hasProfiles := len(d.egressProfiles) > 0
	if req.Network.DelegateEgressCredentials {
		if !hasProfiles {
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: network.delegate_egress_credentials is not supported (egress_credential_injection capability not advertised)", sandboxdriver.ErrNotSupported)
		}
		if req.Network.EgressProfile == "" {
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: network.delegate_egress_credentials requires a non-empty network.egress_profile", sandboxdriver.ErrNotSupported)
		}
	}

	var (
		attachedProfile string
		wantPolicyRefs  []string
		hasProfile      bool
	)
	if req.Network.EgressProfile != "" {
		if !hasProfiles {
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: network.egress_profile is not supported (named_egress_profiles capability not advertised)", sandboxdriver.ErrNotSupported)
		}
		refs, ok := d.egressProfiles[req.Network.EgressProfile]
		if !ok {
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: unknown network.egress_profile %q (configured profiles: %s)",
				sandboxdriver.ErrNotSupported, req.Network.EgressProfile, strings.Join(d.sortedEgressProfileNames(), ", "))
		}
		attachedProfile = req.Network.EgressProfile
		wantPolicyRefs = make([]string, len(refs))
		copy(wantPolicyRefs, refs)
		hasProfile = true
	}

	wantNodeGateway := req.Network.BlockDirectEgress || d.cfg.DefaultEgressMode == "node_gateway" || hasProfile
	if req.Network.BlockDirectEgress && targetType == scalesandbox.SandboxTypeVM {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: block_direct_egress cannot be guaranteed fail-closed on ARP VM sandboxes (no node_gateway egress_mode toggle)", sandboxdriver.ErrNotSupported)
	}
	if hasProfile && len(wantPolicyRefs) == 0 && targetType == scalesandbox.SandboxTypeVM {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: deny-all egress_profile %q (empty policy refs) cannot be guaranteed fail-closed on ARP VM sandboxes (no node_gateway egress_mode toggle)", sandboxdriver.ErrNotSupported, attachedProfile)
	}

	// 2. Validate compute limits, work_dir, and caller-supplied env; reserve sandbox_id.
	compute, err := buildARPCompute(req.Limits, targetType)
	if err != nil {
		return sandboxdriver.CreateSandboxResp{}, err
	}
	workDir := d.defaultWorkDirFor(targetType)
	if strings.TrimSpace(req.WorkDir) != "" {
		if workDir, err = ValidateWorkDir(req.WorkDir); err != nil {
			return sandboxdriver.CreateSandboxResp{}, err
		}
	}
	cleanEnv, err := PrepareSandboxEnv(req.Env, d.cfg.RejectSecretEnv)
	if err != nil {
		return sandboxdriver.CreateSandboxResp{}, err
	}
	cleanEnv = ensureGitTerminalPromptDisabled(cleanEnv)

	sbID := strings.TrimSpace(req.SandboxID)
	if sbID == "" {
		sbID = "arp-sb-" + randomHex(sandboxIDHexBytes)
	}
	d.mu.Lock()
	_, exists := d.sandboxes[sbID]
	d.mu.Unlock()
	if exists {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: sandbox_id %q already exists", sandboxdriver.ErrInvalidParams, sbID)
	}

	// 3. Provision via scalesandbox.Client using the OpenAPI-generated
	//    ContainerSandboxCreate / VMSandboxCreate wire types directly.
	timeoutSec := d.cfg.TimeoutSeconds
	sandboxName := fmt.Sprintf("yoke-%s", randomHex(sandboxNameHexBytes))
	// Q3: fail loudly before provisioning if workDir cannot be encoded into the K8s
	// 63-char yoke-workdir label (prevents silently bricking cross-restart reattach).
	encWD, ok := encodeWorkDirLabel(workDir)
	if !ok {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: work_dir %q (%d bytes) exceeds 45-byte K8s label encoding limit for cross-restart reattach",
			sandboxdriver.ErrInvalidParams, workDir, len(workDir))
	}
	labels := map[string]string{
		"team":            sanitizeK8sLabelValue(d.cfg.Team),
		"customer":        sanitizeK8sLabelValue(d.cfg.Customer),
		"product":         sanitizeK8sLabelValue(d.cfg.Product),
		"yoke-driver":     "true",
		"yoke-driver-run": sanitizeK8sLabelValue(d.cfg.RunID),
		"yoke-sandbox-id": sanitizeK8sLabelValue(sbID),
		"yoke-workdir":    encWD,
	}
	for _, metaKey := range []string{"yoke-agent-id", "yoke-workspace-id", "yoke-env-id"} {
		if v := strings.TrimSpace(req.Labels[metaKey]); v != "" {
			labels[metaKey] = sanitizeK8sLabelValue(v)
		}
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
		if hasProfile {
			containerReq.ExternalAccess = scalesandbox.ContainerExternalAccessRefs(wantPolicyRefs...)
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
		if hasProfile {
			vmReq.ExternalAccess = scalesandbox.VMExternalAccessRefs(wantPolicyRefs...)
		}
		created, err = d.client.CreateVMSandbox(ctx, vmReq)
	}
	if err != nil {
		return sandboxdriver.CreateSandboxResp{}, formatARPCreateError(err)
	}
	remoteID := strings.TrimSpace(created.ID)
	if remoteID == "" {
		return sandboxdriver.CreateSandboxResp{}, errors.New("arp create sandbox returned empty id")
	}

	// 4. Deferred reap via SDK DeleteSandbox (handles own-403 + stderr warning).
	committed := false
	defer func() {
		if !committed {
			delCtx, cancel := context.WithTimeout(context.Background(), defaultDeleteCallTimeout)
			defer cancel()
			if _, derr := d.client.DeleteSandbox(delCtx, remoteID); derr != nil {
				d.logf("yoke-arp-driver: failed to reap unverified sandbox %s: %v\n", remoteID, derr)
			}
		}
	}()

	// 5. Wait for control-plane running + data-plane readiness.
	readyResp, err := d.client.WaitReady(ctx, remoteID, scalesandbox.WaitOptions{
		Timeout:      d.cfg.ReadyTimeout,
		PollInterval: d.cfg.PollInterval,
	})
	if err != nil {
		return sandboxdriver.CreateSandboxResp{}, err
	}

	// 6. Verify egress readback fail-closed (external_access + container node_gateway).
	// Wrap readback mismatches in ErrNotSupported so orchestrator auto-retry treats them
	// as permanent/non-retryable rather than looping create->destroy. Reap explicitly
	// here so the error reports "(sandbox destroyed)" only when DeleteSandbox succeeds.
	reapOnEgressMismatch := func(skipReap bool) string {
		committed = true
		if skipReap {
			return "sandbox kept by test mutant"
		}
		delCtx, cancel := context.WithTimeout(context.Background(), defaultDeleteCallTimeout)
		defer cancel()
		if _, derr := d.client.DeleteSandbox(delCtx, remoteID); derr != nil {
			d.logf("yoke-arp-driver: failed to reap unverified sandbox %s: %v\n", remoteID, derr)
			return fmt.Sprintf("sandbox destroy failed: %v", derr)
		}
		return "sandbox destroyed"
	}

	var effectiveEgress *sandboxdriver.EffectiveEgress
	gotEgressMode := strings.ToLower(strings.TrimSpace(derefString(readyResp.EgressMode)))
	if hasProfile {
		gotRefs, rerr := verifyEgressReadback(attachedProfile, targetType, wantPolicyRefs, gotEgressMode, readyResp.ExternalAccess)
		if rerr != nil {
			reapNote := reapOnEgressMismatch(d.testMutantKeepSandboxOnEgressReadbackFailed)
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: network egress fail-closed: %v (%s)", sandboxdriver.ErrNotSupported, rerr, reapNote)
		}
		effectiveEgress = &sandboxdriver.EffectiveEgress{
			Profile:    attachedProfile,
			Mode:       gotEgressMode,
			PolicyRefs: gotRefs,
		}
	} else if targetType == scalesandbox.SandboxTypeContainer && wantNodeGateway {
		if gotEgressMode != "node_gateway" {
			reapNote := reapOnEgressMismatch(false)
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: network egress fail-closed: requested egress_mode=\"node_gateway\", read back %q (%s)", sandboxdriver.ErrNotSupported, derefString(readyResp.EgressMode), reapNote)
		}
		if req.Network.BlockDirectEgress && readyResp.ExternalAccess != nil && len(*readyResp.ExternalAccess) > 0 {
			reapNote := reapOnEgressMismatch(false)
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: network egress fail-closed: block_direct_egress requested with no allowed domains, but read back external_access=%v (%s)", sandboxdriver.ErrNotSupported, *readyResp.ExternalAccess, reapNote)
		}
	}

	// 7. Control-plane isolation attestation (zero guest probes), connect DataPlane,
	//    initialize workDir, and commit.
	minTier := expectedTier
	if reqRank, ok := sandboxdriver.IsolationRank(req.MinIsolation); ok && reqRank >= scalesandbox.TierI4.Rank() {
		minTier = scalesandbox.TierI4
	}
	sdkAtt, err := scalesandbox.AttestFromControlPlane(readyResp, targetType, minTier, d.now())
	if err != nil {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: %v", sandboxdriver.ErrInsufficientIsolation, err)
	}

	dp, err := d.client.DataPlane(readyResp)
	if err != nil {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("connect sandboxd data plane: %w", err)
	}
	if err := dp.MakeDir(ctx, workDir); err != nil {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("create workspace dir %q: %w%s", workDir, mapConnectError(err), workDirPermissionHint(err, workDir))
	}

	effectiveUID := probeEffectiveUID(ctx, dp)

	gatewayCAPath := d.cfg.GatewayCAPath
	if effectiveEgress != nil {
		if gatewayCAPath == "" && effectiveEgress.Mode == "node_gateway" {
			gatewayCAPath = discoverSandboxGatewayCAPath(ctx, dp)
		}
		effectiveEgress.GatewayCAPath = gatewayCAPath
	}

	sb := &trackedSandbox{
		id:            sbID,
		remoteRef:     remoteID,
		workDir:       workDir,
		sandboxType:   targetType,
		egressProfile: attachedProfile,
		gatewayCAPath: gatewayCAPath,
		attestation:   sdkAtt,
		createEnv:     maps.Clone(cleanEnv),
		dp:            dp,
		ptys:          make(map[string]*trackedPTY),
		procs:         make(map[string]*trackedProc),
	}
	d.mu.Lock()
	if _, dup := d.sandboxes[sbID]; dup {
		d.mu.Unlock()
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: duplicate sandbox_id %q", sandboxdriver.ErrInvalidParams, sbID)
	}
	d.sandboxes[sbID] = sb
	delete(d.destroyed, sbID)
	d.mu.Unlock()
	committed = true

	return sandboxdriver.CreateSandboxResp{
		SandboxID:         sbID,
		RealizedIsolation: string(sdkAtt.Tier),
		State:             sandboxdriver.StateRunning,
		RemoteRef:         remoteID,
		WorkDir:           workDir,
		Attestation:       wireAttestation(sdkAtt),
		EffectiveEgress:   effectiveEgress,
		EffectiveUID:      effectiveUID,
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
	reqRank, ok := sandboxdriver.IsolationRank(reqIso)
	if !ok {
		return "", "", fmt.Errorf("%w: unrecognized min_isolation %q", sandboxdriver.ErrInsufficientIsolation, minIso)
	}
	switch d.mode {
	case "container":
		if reqRank > scalesandbox.TierI3.Rank() {
			return "", "", fmt.Errorf("%w: requested %s exceeds container-only driver max I3", sandboxdriver.ErrInsufficientIsolation, reqIso)
		}
		return scalesandbox.SandboxTypeContainer, scalesandbox.TierI3, nil
	case "vm":
		if reqRank > scalesandbox.TierI4.Rank() {
			return "", "", fmt.Errorf("%w: requested %s unsupported", sandboxdriver.ErrInsufficientIsolation, reqIso)
		}
		return scalesandbox.SandboxTypeVM, scalesandbox.TierI4, nil
	case "auto":
		if reqRank >= scalesandbox.TierI4.Rank() {
			return scalesandbox.SandboxTypeVM, scalesandbox.TierI4, nil
		}
		return scalesandbox.SandboxTypeContainer, scalesandbox.TierI3, nil
	default:
		return "", "", fmt.Errorf("%w: unconfigured driver mode %q", sandboxdriver.ErrInsufficientIsolation, d.mode)
	}
}

func buildARPCompute(limits sandboxdriver.ResourceLimits, targetType scalesandbox.SandboxType) (*scalesandbox.ComputeConfig, error) {
	if limits.MaxCPUPercent < 0 || limits.MaxMemoryBytes < 0 || limits.MaxWorkspaceBytes < 0 ||
		limits.MaxPIDs < 0 || limits.MaxFileSizeBytes < 0 || limits.TmpfsSizeBytes < 0 {
		return nil, fmt.Errorf("%w: compute resource limits must be non-negative", sandboxdriver.ErrInvalidParams)
	}
	if limits.MaxPIDs > 0 {
		return nil, fmt.Errorf("%w: limits.max_pids is not supported by ARP sandbox compute API", sandboxdriver.ErrNotSupported)
	}
	if limits.MaxFileSizeBytes > 0 {
		return nil, fmt.Errorf("%w: limits.max_file_size_bytes is not supported by ARP sandbox compute API", sandboxdriver.ErrNotSupported)
	}
	if limits.TmpfsSizeBytes > 0 {
		return nil, fmt.Errorf("%w: limits.tmpfs_size_bytes is not supported by ARP sandbox compute API", sandboxdriver.ErrNotSupported)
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
			return nil, fmt.Errorf("%w: max_workspace_bytes=%d is below ARP minimum 1 GiB storage_gb", sandboxdriver.ErrNotSupported, limits.MaxWorkspaceBytes)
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

func wireAttestation(a *scalesandbox.Attestation) *sandboxdriver.Attestation {
	if a == nil {
		return nil
	}
	return &sandboxdriver.Attestation{
		Source:      a.Source,
		Tier:        string(a.Tier),
		Runtime:     a.Runtime,
		WorkloadRef: a.WorkloadRef,
		VerifiedAt:  a.VerifiedAt.UTC(),
	}
}

// SandboxStatus queries ARP Control Plane GET /{id}, refreshes control-plane
// isolation attestation via scalesandbox.Reattest, and maps to canonical states.
func (d *ARPDriver) SandboxStatus(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
	if err := sandboxdriver.ValidateEgressProfile(req.EgressProfile); err != nil {
		return sandboxdriver.StatusSandboxResp{}, err
	}
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		if errors.Is(err, sandboxdriver.ErrNotFound) && strings.TrimSpace(req.RemoteRef) != "" {
			return d.reattachSandboxStatus(ctx, strings.TrimSpace(req.SandboxID), strings.TrimSpace(req.RemoteRef), strings.TrimSpace(req.EgressProfile))
		}
		return sandboxdriver.StatusSandboxResp{}, err
	}

	resp, err := d.client.GetSandbox(ctx, sb.remoteRef)
	if err != nil {
		if scalesandbox.IsNotFound(err) {
			d.forgetSandbox(sb.id, sb)
			return sandboxdriver.StatusSandboxResp{}, fmt.Errorf("%w: sandbox %q", sandboxdriver.ErrNotFound, sb.id)
		}
		return sandboxdriver.StatusSandboxResp{
			SandboxID:  sb.id,
			State:      sandboxdriver.StateUnknown,
			Detail:     err.Error(),
			ObservedAt: d.now().UTC(),
		}, nil
	}

	now := d.now().UTC()
	state := mapARPStatus(resp.Status)
	nextAtt, attErr := scalesandbox.Reattest(sb.attestation, resp, now)
	if state == sandboxdriver.StateRunning && attErr != nil {
		return sandboxdriver.StatusSandboxResp{
			SandboxID:  sb.id,
			State:      sandboxdriver.StateUnknown,
			Detail:     attErr.Error(),
			ObservedAt: now,
		}, nil
	}

	checkProfile := strings.TrimSpace(req.EgressProfile)
	if checkProfile == "" {
		checkProfile = sb.egressProfile
	}
	effEgress := d.evaluateStatusEgress(checkProfile, sb.sandboxType, resp)
	if effEgress != nil && effEgress.GatewayCAPath == "" && sb.gatewayCAPath != "" {
		effEgress.GatewayCAPath = sb.gatewayCAPath
	}
	if state == sandboxdriver.StateRunning && effEgress != nil && effEgress.Mismatch {
		return sandboxdriver.StatusSandboxResp{
			SandboxID:       sb.id,
			State:           sandboxdriver.StateUnknown,
			Detail:          effEgress.MismatchReason,
			ObservedAt:      now,
			EffectiveEgress: effEgress,
		}, nil
	}

	out := sandboxdriver.StatusSandboxResp{
		SandboxID:       sb.id,
		State:           state,
		Detail:          derefString(resp.StatusMessage),
		ObservedAt:      now,
		EffectiveEgress: effEgress,
	}
	if attErr == nil {
		out.Attestation = wireAttestation(nextAtt)
	}
	return out, nil
}

// encodeWorkDirLabel encodes a validated absolute workDir into a lossless, K8s-safe label value
// (`w` + raw URL-safe base64 + `0`, guaranteeing alphanumeric start & end and <= 63 chars).
func encodeWorkDirLabel(workDir string) (string, bool) {
	if strings.TrimSpace(workDir) == "" {
		return "", false
	}
	enc := "w" + base64.RawURLEncoding.EncodeToString([]byte(workDir)) + "0"
	if len(enc) > maxK8sLabelValueLen {
		return "", false
	}
	return enc, true
}

// decodeWorkDirLabel decodes and validates a persisted yoke-workdir label value.
func decodeWorkDirLabel(val string) (string, error) {
	v := strings.TrimSpace(val)
	if len(v) < 3 || v[0] != 'w' || v[len(v)-1] != '0' {
		return "", errors.New("missing or malformed yoke-workdir label")
	}
	raw, err := base64.RawURLEncoding.DecodeString(v[1 : len(v)-1])
	if err != nil {
		return "", fmt.Errorf("decode yoke-workdir label: %w", err)
	}
	return ValidateWorkDir(string(raw))
}

func (d *ARPDriver) evaluateStatusEgress(profile string, targetType scalesandbox.SandboxType, resp *scalesandbox.SandboxResponse) *sandboxdriver.EffectiveEgress {
	gotMode := strings.ToLower(strings.TrimSpace(derefString(resp.EgressMode)))
	gotRefs := []string{}
	if resp.ExternalAccess != nil && len(*resp.ExternalAccess) > 0 {
		gotRefs = make([]string, len(*resp.ExternalAccess))
		copy(gotRefs, *resp.ExternalAccess)
	}
	if profile == "" {
		if gotMode == "" && resp.ExternalAccess == nil {
			return nil
		}
		return &sandboxdriver.EffectiveEgress{
			Mode:       gotMode,
			PolicyRefs: gotRefs,
		}
	}
	wantRefs, ok := d.egressProfiles[profile]
	if !ok {
		configured := strings.Join(d.sortedEgressProfileNames(), ", ")
		if configured == "" {
			configured = "none"
		}
		return &sandboxdriver.EffectiveEgress{
			Profile:        profile,
			Mode:           gotMode,
			PolicyRefs:     gotRefs,
			Mismatch:       true,
			MismatchReason: fmt.Sprintf("reattach egress mismatch: profile %q is not configured on driver (configured: %s)", profile, configured),
		}
	}
	if _, err := verifyEgressReadback(profile, targetType, wantRefs, gotMode, resp.ExternalAccess); err != nil {
		return &sandboxdriver.EffectiveEgress{
			Profile:        profile,
			Mode:           gotMode,
			PolicyRefs:     gotRefs,
			Mismatch:       true,
			MismatchReason: fmt.Sprintf("reattach egress mismatch: %v", err),
		}
	}
	return &sandboxdriver.EffectiveEgress{
		Profile:       profile,
		Mode:          gotMode,
		PolicyRefs:    gotRefs,
		GatewayCAPath: d.cfg.GatewayCAPath,
	}
}

// workDirPermissionHint explains the common non-root image failure: the image USER cannot
// create the default absolute work_dir (for example /workspace) at the filesystem root.
func workDirPermissionHint(err error, workDir string) string {
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
		return ""
	}
	return fmt.Sprintf(" (the sandbox image USER cannot create %q; for a non-root image set work_dir / YOKE_ARP_WORK_DIR to a directory that user can write, for example under its home or /tmp)", workDir)
}

// probeEffectiveUID runs `id -u` inside the sandbox after sandboxd connects and returns the
// parsed UID. The control-plane isolation attestation stays zero-guest-probe; this probe is
// separate and runs only after attestation succeeds. Any failure or non-strict output
// (anything other than a non-negative decimal integer) yields nil (unknown), never a guess.
func probeEffectiveUID(ctx context.Context, dp *scalesandbox.DataPlane) *int {
	if dp == nil {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := dp.Exec(pctx, scalesandbox.ExecRequest{
		Argv:           []string{"id", "-u"},
		Timeout:        5 * time.Second,
		MaxOutputBytes: 64,
	})
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	return parseUID(string(res.Stdout))
}

// parseUID strictly parses `id -u` output: optional trailing newline, decimal digits only.
func parseUID(out string) *int {
	v := strings.TrimSuffix(out, "\n")
	if v == "" || len(v) > 10 {
		return nil
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return nil
		}
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return nil
	}
	return &n
}

// discoverSandboxGatewayCAPath inspects only the sandbox's own runtime-injected
// NODE_EXTRA_CA_CERTS or SSL_CERT_FILE environment variables and verifies the
// referenced regular file exists. It never guesses or hardcodes any path.
func discoverSandboxGatewayCAPath(ctx context.Context, dp *scalesandbox.DataPlane) string {
	if dp == nil {
		return ""
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := dp.Exec(pctx, scalesandbox.ExecRequest{
		Argv:           []string{"sh", "-c", `for v in "$NODE_EXTRA_CA_CERTS" "$SSL_CERT_FILE"; do if [ -n "$v" ] && [ -f "$v" ]; then printf '%s' "$v"; exit 0; fi; done`},
		Timeout:        5 * time.Second,
		MaxOutputBytes: 4096,
	})
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	p := strings.TrimSpace(string(res.Stdout))
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n") {
		return ""
	}
	return p
}

// reattachSandboxStatus queries the ARP control plane by persisted RemoteRef when a freshly
// started driver subprocess has no in-memory tracking entry for sbID (e.g. after a hard daemon
// crash or leader failover). It verifies ownership labels (yoke-driver=true and yoke-sandbox-id),
// restores the original persisted workDir from yoke-workdir, checks control-plane attestation,
// verifies live egress readback against expectedProfile's current refs, and connects DataPlane
// strictly when StateRunning (never registering a nil DataPlane or mismatched egress sandbox).
func (d *ARPDriver) reattachSandboxStatus(ctx context.Context, sbID, remoteRef, expectedProfile string) (sandboxdriver.StatusSandboxResp, error) {
	d.mu.Lock()
	wasDestroyed := d.destroyed[sbID]
	d.mu.Unlock()
	if wasDestroyed {
		return sandboxdriver.StatusSandboxResp{}, fmt.Errorf("%w: sandbox %q", sandboxdriver.ErrNotFound, sbID)
	}

	resp, err := d.client.GetSandbox(ctx, remoteRef)
	if err != nil {
		if scalesandbox.IsNotFound(err) {
			return sandboxdriver.StatusSandboxResp{}, fmt.Errorf("%w: sandbox %q (ref %q)", sandboxdriver.ErrNotFound, sbID, remoteRef)
		}
		return sandboxdriver.StatusSandboxResp{
			SandboxID:  sbID,
			State:      sandboxdriver.StateUnknown,
			Detail:     err.Error(),
			ObservedAt: d.now().UTC(),
		}, nil
	}

	now := d.now().UTC()
	// R7: verify ownership labels before trusting, attaching, snapshotting, or destroying!
	if !d.testMutantSkipReattachLabels {
		wantDriver := resp.Labels["yoke-driver"]
		wantSB := sanitizeK8sLabelValue(sbID)
		gotSB := resp.Labels["yoke-sandbox-id"]
		if wantDriver != "true" || gotSB != wantSB {
			return sandboxdriver.StatusSandboxResp{
				SandboxID:  sbID,
				State:      sandboxdriver.StateUnknown,
				Detail:     fmt.Sprintf("reattach refused: ownership label mismatch (yoke-driver=%q yoke-sandbox-id=%q want=%q)", wantDriver, gotSB, wantSB),
				ObservedAt: now,
			}, nil
		}
	}

	// R7: restore original workDir from persisted label; refuse to reattach if missing/invalid!
	workDir, wdErr := decodeWorkDirLabel(resp.Labels["yoke-workdir"])
	if wdErr != nil {
		return sandboxdriver.StatusSandboxResp{
			SandboxID:  sbID,
			State:      sandboxdriver.StateUnknown,
			Detail:     fmt.Sprintf("reattach refused: %v", wdErr),
			ObservedAt: now,
		}, nil
	}

	state := mapARPStatus(resp.Status)
	targetType := scalesandbox.SandboxTypeContainer
	minTier := scalesandbox.TierI3
	if resp.SandboxType != nil && *resp.SandboxType == scalesandbox.SandboxTypeVM {
		targetType = scalesandbox.SandboxTypeVM
		minTier = scalesandbox.TierI4
	} else if d.mode == "vm" {
		targetType = scalesandbox.SandboxTypeVM
		minTier = scalesandbox.TierI4
	}

	sdkAtt, attErr := scalesandbox.AttestFromControlPlane(resp, targetType, minTier, now)
	if state == sandboxdriver.StateRunning && attErr != nil {
		return sandboxdriver.StatusSandboxResp{
			SandboxID:  sbID,
			State:      sandboxdriver.StateUnknown,
			Detail:     attErr.Error(),
			ObservedAt: now,
		}, nil
	}

	// Verify live egress readback against expectedProfile's current refs before adopting!
	effEgress := d.evaluateStatusEgress(expectedProfile, targetType, resp)
	if state == sandboxdriver.StateRunning && effEgress != nil && effEgress.Mismatch {
		return sandboxdriver.StatusSandboxResp{
			SandboxID:       sbID,
			State:           sandboxdriver.StateUnknown,
			Detail:          effEgress.MismatchReason,
			ObservedAt:      now,
			EffectiveEgress: effEgress,
		}, nil
	}

	// R7: ONLY register when StateRunning with a valid non-nil DataPlane client (never register dp=nil).
	if state == sandboxdriver.StateRunning {
		dp, dpErr := d.client.DataPlane(resp)
		if dpErr != nil || dp == nil {
			return sandboxdriver.StatusSandboxResp{
				SandboxID:  sbID,
				State:      sandboxdriver.StateUnknown,
				Detail:     fmt.Sprintf("reattach data plane: %v", dpErr),
				ObservedAt: now,
			}, nil
		}
		gwCA := d.cfg.GatewayCAPath
		if effEgress != nil {
			if gwCA == "" && effEgress.Mode == "node_gateway" {
				gwCA = discoverSandboxGatewayCAPath(ctx, dp)
			}
			effEgress.GatewayCAPath = gwCA
		}
		sb := &trackedSandbox{
			id:            sbID,
			remoteRef:     remoteRef,
			workDir:       workDir,
			sandboxType:   targetType,
			egressProfile: expectedProfile,
			gatewayCAPath: gwCA,
			attestation:   sdkAtt,
			dp:            dp,
			ptys:          make(map[string]*trackedPTY),
			procs:         make(map[string]*trackedProc),
		}
		d.mu.Lock()
		if _, exists := d.sandboxes[sbID]; !exists && !d.destroyed[sbID] {
			d.sandboxes[sbID] = sb
		}
		d.mu.Unlock()
	}

	out := sandboxdriver.StatusSandboxResp{
		SandboxID:       sbID,
		State:           state,
		Detail:          derefString(resp.StatusMessage),
		ObservedAt:      now,
		EffectiveEgress: effEgress,
	}
	if attErr == nil {
		out.Attestation = wireAttestation(sdkAtt)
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
		return sandboxdriver.StateRunning
	case scalesandbox.SandboxStatusCompleted:
		return sandboxdriver.StateStopped
	case scalesandbox.SandboxStatusFailed:
		return sandboxdriver.StateCrashed
	default:
		return sandboxdriver.StateUnknown
	}
}

// matchesDriverScope returns true iff labels prove the sandbox is managed by
// yoke's driver within this driver's configured team/customer/product scope.
func (d *ARPDriver) matchesDriverScope(labels map[string]string) bool {
	if len(labels) == 0 {
		return false
	}
	return labels["yoke-driver"] == "true" &&
		labels["team"] == sanitizeK8sLabelValue(d.cfg.Team) &&
		labels["customer"] == sanitizeK8sLabelValue(d.cfg.Customer) &&
		labels["product"] == sanitizeK8sLabelValue(d.cfg.Product)
}

// ListSandboxes lists ARP sandboxes labelled yoke-driver=true within this driver's
// configured team/customer/product scope.
func (d *ARPDriver) ListSandboxes(ctx context.Context, req sandboxdriver.ListSandboxesReq) (sandboxdriver.ListSandboxesResp, error) {
	items, err := d.client.ListSandboxes(ctx, scalesandbox.ListOptions{})
	if err != nil {
		return sandboxdriver.ListSandboxesResp{}, fmt.Errorf("arp list sandboxes: %w", err)
	}
	out := make([]sandboxdriver.ListedSandbox, 0, len(items))
	for _, sb := range items {
		if !d.matchesDriverScope(sb.Labels) {
			continue
		}
		matched := true
		for k, want := range req.Labels {
			if sb.Labels[k] != want {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		var lbls map[string]string
		if len(sb.Labels) > 0 {
			lbls = maps.Clone(sb.Labels)
		}
		out = append(out, sandboxdriver.ListedSandbox{
			SandboxID: sb.Labels["yoke-sandbox-id"],
			RemoteRef: sb.ID,
			Status:    mapARPStatus(sb.Status),
			CreatedAt: sb.CreatedAt.UTC(),
			Labels:    lbls,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		if out[i].RemoteRef != out[j].RemoteRef {
			return out[i].RemoteRef < out[j].RemoteRef
		}
		return out[i].SandboxID < out[j].SandboxID
	})
	return sandboxdriver.ListSandboxesResp{Sandboxes: out}, nil
}

// DestroySandbox tears down active PTYs and idempotently deletes the remote ARP
// sandbox via scalesandbox.Client.DeleteSandbox (which enforces own-403
// idempotency, warnings, and foreign-403 errors). When the sandbox is not in the
// local in-memory map (e.g. fresh driver after daemon restart, terminal-state
// sandbox, or orphan cleanup), req.RemoteRef is verified against ownership labels
// (yoke-driver=true, matching team/customer/product, and matching yoke-sandbox-id)
// before calling DeleteSandbox.
func (d *ARPDriver) DestroySandbox(ctx context.Context, req sandboxdriver.DestroySandboxReq) (sandboxdriver.DestroySandboxResp, error) {
	sbID := strings.TrimSpace(req.SandboxID)
	remoteRef := strings.TrimSpace(req.RemoteRef)
	if sbID == "" && remoteRef == "" {
		return sandboxdriver.DestroySandboxResp{}, fmt.Errorf("%w: sandbox_id or remote_ref is required", sandboxdriver.ErrInvalidParams)
	}

	d.mu.Lock()
	var (
		sb      *trackedSandbox
		tracked bool
	)
	if sbID != "" {
		sb, tracked = d.sandboxes[sbID]
	}
	if !tracked && remoteRef != "" {
		for _, cand := range d.sandboxes {
			if cand != nil && cand.remoteRef == remoteRef {
				if sbID != "" && cand.id != sbID {
					d.mu.Unlock()
					return sandboxdriver.DestroySandboxResp{}, fmt.Errorf(
						"destroy refused: remote_ref %s is tracked under sandbox_id %q, not %q",
						remoteRef, cand.id, sbID,
					)
				}
				sb = cand
				tracked = true
				sbID = cand.id
				break
			}
		}
	}
	wasDestroyed := (sbID != "" && d.destroyed[sbID]) || (remoteRef != "" && d.destroyed[remoteRef])
	d.mu.Unlock()

	if tracked {
		d.closeAllSandboxPTYs(sb)
		d.closeAllSandboxProcs(sb)
		if _, err := d.client.DeleteSandbox(ctx, sb.remoteRef); err != nil {
			return sandboxdriver.DestroySandboxResp{}, fmt.Errorf("delete sandbox %s: %w", sb.remoteRef, err)
		}
		d.mu.Lock()
		if d.sandboxes[sb.id] == sb {
			delete(d.sandboxes, sb.id)
			d.destroyed[sb.id] = true
			if sb.remoteRef != "" {
				d.destroyed[sb.remoteRef] = true
			}
		}
		d.mu.Unlock()
		return sandboxdriver.DestroySandboxResp{SandboxID: sb.id, Destroyed: true}, nil
	}
	if wasDestroyed {
		return sandboxdriver.DestroySandboxResp{SandboxID: defaultStr(sbID, remoteRef), Destroyed: true}, nil
	}

	targetRemoteRef := remoteRef
	if targetRemoteRef == "" && strings.HasPrefix(sbID, arpIDPrefix) {
		targetRemoteRef = sbID
	}
	if targetRemoteRef != "" {
		resp, err := d.client.GetSandbox(ctx, targetRemoteRef)
		if err != nil {
			if scalesandbox.IsNotFound(err) {
				if remoteRef != "" {
					d.mu.Lock()
					if sbID != "" {
						if _, exists := d.sandboxes[sbID]; !exists {
							d.destroyed[sbID] = true
						}
					}
					d.destroyed[targetRemoteRef] = true
					d.mu.Unlock()
					return sandboxdriver.DestroySandboxResp{SandboxID: defaultStr(sbID, targetRemoteRef), Destroyed: true}, nil
				}
				// Legacy arp: SandboxID path (empty RemoteRef): when GET returns 404, still issue
				// DeleteSandbox so previously-owned 403 warning vs foreign-unowned 403 error semantics
				// remain preserved on control planes where DELETE returns 403 on missing/foreign IDs.
				resp = nil
			} else {
				return sandboxdriver.DestroySandboxResp{}, fmt.Errorf("verify sandbox %s before destroy: %w", targetRemoteRef, err)
			}
		}
		if resp != nil {
			if !d.matchesDriverScope(resp.Labels) {
				return sandboxdriver.DestroySandboxResp{}, fmt.Errorf(
					"destroy refused: ownership label mismatch for %s (yoke-driver=%q team=%q customer=%q product=%q)",
					targetRemoteRef, resp.Labels["yoke-driver"], resp.Labels["team"], resp.Labels["customer"], resp.Labels["product"],
				)
			}
			if sbID != "" && sbID != targetRemoteRef {
				wantSB := sanitizeK8sLabelValue(sbID)
				gotSB := resp.Labels["yoke-sandbox-id"]
				if gotSB != wantSB {
					return sandboxdriver.DestroySandboxResp{}, fmt.Errorf(
						"destroy refused: ownership label mismatch for %s (yoke-sandbox-id=%q want=%q)",
						targetRemoteRef, gotSB, wantSB,
					)
				}
			}
		}
		if _, err := d.client.DeleteSandbox(ctx, targetRemoteRef); err != nil {
			return sandboxdriver.DestroySandboxResp{}, fmt.Errorf("delete sandbox %s: %w", targetRemoteRef, err)
		}
		d.mu.Lock()
		if sbID != "" {
			if _, exists := d.sandboxes[sbID]; !exists {
				d.destroyed[sbID] = true
			}
		}
		d.destroyed[targetRemoteRef] = true
		d.mu.Unlock()
		return sandboxdriver.DestroySandboxResp{SandboxID: defaultStr(sbID, targetRemoteRef), Destroyed: true}, nil
	}

	d.mu.Lock()
	if _, exists := d.sandboxes[sbID]; !exists {
		d.destroyed[sbID] = true
	}
	d.mu.Unlock()
	return sandboxdriver.DestroySandboxResp{SandboxID: sbID, Destroyed: true}, nil
}

// SuspendSandbox is unsupported and returns sandboxdriver.ErrNotSupported (-32002).
func (d *ARPDriver) SuspendSandbox(_ context.Context, _ sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	return sandboxdriver.SuspendSandboxResp{}, fmt.Errorf("%w: sandbox.suspend is not supported by arp driver", sandboxdriver.ErrNotSupported)
}

// ResumeSandbox is unsupported and returns sandboxdriver.ErrNotSupported (-32002).
func (d *ARPDriver) ResumeSandbox(_ context.Context, _ sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
	return sandboxdriver.ResumeSandboxResp{}, fmt.Errorf("%w: sandbox.resume is not supported by arp driver", sandboxdriver.ErrNotSupported)
}

// ExecRun runs a non-PTY command inside the sandbox workspace with scrubbed env,
// bounded O(max_output_bytes) output capture, optional stdin, and timeout.
func (d *ARPDriver) ExecRun(ctx context.Context, req sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.ExecRunResp{}, err
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return sandboxdriver.ExecRunResp{}, fmt.Errorf("%w: argv must be non-empty", sandboxdriver.ErrInvalidParams)
	}
	if req.TimeoutMS < 0 {
		return sandboxdriver.ExecRunResp{}, fmt.Errorf("%w: timeout_ms must be non-negative", sandboxdriver.ErrInvalidParams)
	}

	_, absCwd, err := d.resolveContainedPath(ctx, sb, req.Cwd, true, false)
	if err != nil {
		return sandboxdriver.ExecRunResp{}, err
	}
	callerEnv, err := PrepareSandboxEnv(req.Env, d.cfg.RejectSecretEnv)
	if err != nil {
		return sandboxdriver.ExecRunResp{}, err
	}

	var stdinBytes []byte
	if req.StdinB64 != "" {
		if stdinBytes, err = base64.StdEncoding.DecodeString(req.StdinB64); err != nil {
			return sandboxdriver.ExecRunResp{}, fmt.Errorf("%w: invalid stdin_b64: %v", sandboxdriver.ErrInvalidParams, err)
		}
	}
	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = defaultExecMaxOutput
	}

	res, err := sb.dp.Exec(ctx, scalesandbox.ExecRequest{
		Argv:           req.Argv,
		Env:            ensureGitTerminalPromptDisabled(mergeStringMaps(sb.createEnv, callerEnv)),
		WorkingDir:     absCwd,
		Stdin:          stdinBytes,
		Timeout:        time.Duration(req.TimeoutMS) * time.Millisecond,
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		return sandboxdriver.ExecRunResp{}, mapConnectError(err)
	}
	return sandboxdriver.ExecRunResp{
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
func (d *ARPDriver) FSRead(ctx context.Context, req sandboxdriver.FSReadReq) (sandboxdriver.FSReadResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSReadResp{}, err
	}
	if req.Offset < 0 || req.Limit < 0 {
		return sandboxdriver.FSReadResp{}, fmt.Errorf("%w: offset and limit must be non-negative", sandboxdriver.ErrInvalidParams)
	}
	rel, absPath, err := d.resolveContainedPath(ctx, sb, req.Path, false, false)
	if err != nil {
		return sandboxdriver.FSReadResp{}, err
	}

	fi, err := sb.dp.Stat(ctx, absPath)
	if err != nil {
		return sandboxdriver.FSReadResp{}, mapConnectError(err)
	}
	if fi.IsDir {
		return sandboxdriver.FSReadResp{}, fmt.Errorf("%w: path %q is a directory", sandboxdriver.ErrInvalidParams, rel)
	}

	mode := fi.Permissions & filePermMask
	if req.Offset >= fi.SizeBytes {
		return sandboxdriver.FSReadResp{Size: fi.SizeBytes, Mode: mode}, nil
	}

	limit := req.Limit
	if limit <= 0 || limit > defaultMaxReadBytes {
		limit = defaultMaxReadBytes
	}
	sw := &rangeSliceWriter{offset: req.Offset, limit: limit}
	if _, err := sb.dp.Download(ctx, absPath, sw, -1); err != nil && !errors.Is(err, errRangeComplete) {
		return sandboxdriver.FSReadResp{}, mapConnectError(err)
	}
	if req.Offset+int64(sw.buf.Len()) < fi.SizeBytes {
		sw.truncated = true
	}
	return sandboxdriver.FSReadResp{
		DataB64:   base64.StdEncoding.EncodeToString(sw.buf.Bytes()),
		Size:      fi.SizeBytes,
		Truncated: sw.truncated,
		Mode:      mode,
	}, nil
}

// FSWrite atomically writes a workspace-relative file via DataPlane.WriteFile.
func (d *ARPDriver) FSWrite(ctx context.Context, req sandboxdriver.FSWriteReq) (sandboxdriver.FSWriteResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSWriteResp{}, err
	}
	_, absPath, err := d.resolveContainedPath(ctx, sb, req.Path, false, false)
	if err != nil {
		return sandboxdriver.FSWriteResp{}, err
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return sandboxdriver.FSWriteResp{}, fmt.Errorf("%w: invalid data_b64: %v", sandboxdriver.ErrInvalidParams, err)
	}

	if parent := parentWorkspaceDir(sb.workDir, absPath); parent != sb.workDir {
		if req.CreateDirs {
			if err := sb.dp.MakeDir(ctx, parent); err != nil {
				return sandboxdriver.FSWriteResp{}, mapConnectError(err)
			}
		} else {
			fi, serr := sb.dp.Stat(ctx, parent)
			if serr != nil {
				return sandboxdriver.FSWriteResp{}, mapConnectError(serr)
			}
			if !fi.IsDir {
				return sandboxdriver.FSWriteResp{}, fmt.Errorf("%w: parent %q is not a directory", sandboxdriver.ErrInvalidParams, parent)
			}
		}
	}

	if err := sb.dp.WriteFile(ctx, absPath, data, scalesandbox.WriteOptions{Mode: resolveFileMode(req.Mode)}); err != nil {
		return sandboxdriver.FSWriteResp{}, mapConnectError(err)
	}
	sum := sha256.Sum256(data)
	return sandboxdriver.FSWriteResp{BytesWritten: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}, nil
}

// FSEdit applies ordered exact text replacements to an existing regular file atomically.
func (d *ARPDriver) FSEdit(ctx context.Context, req sandboxdriver.FSEditReq) (sandboxdriver.FSEditResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSEditResp{}, err
	}
	if len(req.Edits) == 0 {
		return sandboxdriver.FSEditResp{}, fmt.Errorf("%w: edits must be non-empty", sandboxdriver.ErrInvalidParams)
	}
	// Reject escaping ancestor symlinks AND refuse editing through a final symlink.
	rel, absPath, err := d.resolveContainedPath(ctx, sb, req.Path, false, true)
	if err != nil {
		return sandboxdriver.FSEditResp{}, err
	}

	fi, err := sb.dp.Stat(ctx, absPath)
	if err != nil {
		return sandboxdriver.FSEditResp{}, mapConnectError(err)
	}
	if fi.IsDir {
		return sandboxdriver.FSEditResp{}, fmt.Errorf("%w: cannot edit directory %q", sandboxdriver.ErrInvalidParams, rel)
	}

	raw, truncated, err := downloadFileBounded(ctx, sb.dp, absPath, defaultMaxReadBytes)
	if err != nil {
		return sandboxdriver.FSEditResp{}, err
	}
	if truncated {
		return sandboxdriver.FSEditResp{}, fmt.Errorf("%w: file %q exceeds max edit size %d", sandboxdriver.ErrLimitExceeded, rel, defaultMaxReadBytes)
	}

	content := string(raw)
	totalReplacements := 0
	for i, op := range req.Edits {
		if op.OldText == "" {
			return sandboxdriver.FSEditResp{}, fmt.Errorf("%w: edit[%d] old_text must be non-empty", sandboxdriver.ErrInvalidParams, i)
		}
		count := strings.Count(content, op.OldText)
		if count == 0 {
			return sandboxdriver.FSEditResp{}, fmt.Errorf("edit[%d]: old_text not found in %q", i, rel)
		}
		if count > 1 && !op.ReplaceAll {
			return sandboxdriver.FSEditResp{}, fmt.Errorf("edit[%d]: old_text matched %d times in %q without replace_all", i, count, rel)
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
		return sandboxdriver.FSEditResp{}, mapConnectError(err)
	}
	sum := sha256.Sum256(updated)
	return sandboxdriver.FSEditResp{
		Replacements: totalReplacements,
		BytesWritten: int64(len(updated)),
		SHA256:       hex.EncodeToString(sum[:]),
	}, nil
}

// FSUpload validates dest_path and optional sha256 digest before uploading to the workspace.
func (d *ARPDriver) FSUpload(ctx context.Context, req sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSUploadResp{}, err
	}
	rel, absPath, err := d.resolveContainedPath(ctx, sb, req.DestPath, false, false)
	if err != nil {
		return sandboxdriver.FSUploadResp{}, err
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return sandboxdriver.FSUploadResp{}, fmt.Errorf("%w: invalid data_b64: %v", sandboxdriver.ErrInvalidParams, err)
	}

	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if want := strings.TrimSpace(req.SHA256); want != "" && !strings.EqualFold(want, digest) {
		return sandboxdriver.FSUploadResp{}, fmt.Errorf("fs.upload sha256 mismatch: computed %s, expected %s", digest, want)
	}

	if parent := parentWorkspaceDir(sb.workDir, absPath); parent != sb.workDir {
		if err := sb.dp.MakeDir(ctx, parent); err != nil {
			return sandboxdriver.FSUploadResp{}, mapConnectError(err)
		}
	}
	if err := sb.dp.WriteFile(ctx, absPath, data, scalesandbox.WriteOptions{Mode: resolveFileMode(req.Mode)}); err != nil {
		return sandboxdriver.FSUploadResp{}, mapConnectError(err)
	}
	return sandboxdriver.FSUploadResp{DestPath: rel, BytesWritten: int64(len(data)), SHA256: digest}, nil
}

// FSDownload downloads either a hardened git bundle or a structured non-symlink-following
// workspace entry inventory (with optional .git internals).
func (d *ARPDriver) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSDownloadResp{}, err
	}
	if req.MaxBytes < 0 {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("%w: max_bytes must be non-negative", sandboxdriver.ErrInvalidParams)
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

// FSManifest walks the sandbox workspace TOCTOU-free without following symlinks and
// returns entry metadata and SHA-256 digests with zero file payload bytes.
func (d *ARPDriver) FSManifest(ctx context.Context, req sandboxdriver.FSManifestReq) (sandboxdriver.FSManifestResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSManifestResp{}, err
	}
	if req.MaxEntries < 0 {
		return sandboxdriver.FSManifestResp{}, fmt.Errorf("%w: max_entries must be non-negative", sandboxdriver.ErrInvalidParams)
	}
	return d.manifestEntries(ctx, sb, req)
}

// PTYOpen starts an interactive PTY process via DataPlane.OpenPTY and forwards
// pty.output and pty.exit notifications.
func (d *ARPDriver) PTYOpen(ctx context.Context, req sandboxdriver.PTYOpenReq, notify sandboxdriver.Notifier) (sandboxdriver.PTYOpenResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.PTYOpenResp{}, err
	}
	if notify == nil {
		return sandboxdriver.PTYOpenResp{}, errors.New("pty.open requires a notification sink")
	}

	argv := req.Argv
	if len(argv) == 0 {
		argv = []string{"/bin/sh"}
	}
	if strings.TrimSpace(argv[0]) == "" {
		return sandboxdriver.PTYOpenResp{}, fmt.Errorf("%w: pty argv[0] must be non-empty", sandboxdriver.ErrInvalidParams)
	}

	_, absCwd, err := d.resolveContainedPath(ctx, sb, req.Cwd, true, false)
	if err != nil {
		return sandboxdriver.PTYOpenResp{}, err
	}
	callerEnv, err := PrepareSandboxEnv(req.Env, d.cfg.RejectSecretEnv)
	if err != nil {
		return sandboxdriver.PTYOpenResp{}, err
	}
	mergedEnv := ensureGitTerminalPromptDisabled(mergeStringMaps(sb.createEnv, callerEnv))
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
				_ = notify.NotifyPTYOutput(sandboxdriver.PTYOutputNotif{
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
			_ = notify.NotifyPTYExit(sandboxdriver.PTYExitNotif{
				SandboxID: sb.id,
				PTYID:     ptyID,
				ExitCode:  exitCode,
				Error:     errMsg,
			})
		},
	})
	if err != nil {
		return sandboxdriver.PTYOpenResp{}, mapConnectError(err)
	}

	sb.ptyMu.Lock()
	tp.pty = ptyHandle
	if !tp.exited {
		sb.ptys[ptyID] = tp
	}
	sb.ptyMu.Unlock()
	return sandboxdriver.PTYOpenResp{PTYID: ptyID}, nil
}

// PTYWrite sends decoded terminal input bytes to an active PTY process.
func (d *ARPDriver) PTYWrite(ctx context.Context, req sandboxdriver.PTYWriteReq) (sandboxdriver.PTYWriteResp, error) {
	_, tp, err := d.lookupPTY(req.SandboxID, req.PTYID)
	if err != nil {
		return sandboxdriver.PTYWriteResp{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return sandboxdriver.PTYWriteResp{}, fmt.Errorf("%w: invalid data_b64: %v", sandboxdriver.ErrInvalidParams, err)
	}
	if err := tp.pty.Write(ctx, raw); err != nil {
		return sandboxdriver.PTYWriteResp{}, mapConnectError(err)
	}
	return sandboxdriver.PTYWriteResp{BytesWritten: len(raw)}, nil
}

// PTYResize resizes the active PTY terminal window.
func (d *ARPDriver) PTYResize(ctx context.Context, req sandboxdriver.PTYResizeReq) (sandboxdriver.PTYResizeResp, error) {
	_, tp, err := d.lookupPTY(req.SandboxID, req.PTYID)
	if err != nil {
		return sandboxdriver.PTYResizeResp{}, err
	}
	if req.Cols <= 0 || req.Rows <= 0 {
		return sandboxdriver.PTYResizeResp{}, fmt.Errorf("%w: cols and rows must be positive", sandboxdriver.ErrInvalidParams)
	}
	if err := tp.pty.Resize(ctx, uint32(req.Cols), uint32(req.Rows)); err != nil {
		return sandboxdriver.PTYResizeResp{}, mapConnectError(err)
	}
	return sandboxdriver.PTYResizeResp{}, nil
}

// PTYClose idempotently terminates and closes an interactive PTY stream.
func (d *ARPDriver) PTYClose(ctx context.Context, req sandboxdriver.PTYCloseReq) (sandboxdriver.PTYCloseResp, error) {
	sb, err := d.lookupSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.PTYCloseResp{}, err
	}
	sb.ptyMu.Lock()
	tp, ok := sb.ptys[req.PTYID]
	sb.ptyMu.Unlock()
	if !ok {
		return sandboxdriver.PTYCloseResp{}, nil
	}
	_ = tp.pty.Close(ctx, d.cfg.PTYCloseGrace)

	sb.ptyMu.Lock()
	if sb.ptys[req.PTYID] == tp {
		delete(sb.ptys, req.PTYID)
	}
	sb.ptyMu.Unlock()
	return sandboxdriver.PTYCloseResp{}, nil
}

// Keepalive responds immediately to application-level stream.keepalive heartbeats.
func (d *ARPDriver) Keepalive(_ context.Context, req sandboxdriver.KeepaliveReq) (sandboxdriver.KeepaliveResp, error) {
	return sandboxdriver.KeepaliveResp{Seq: req.Seq, ReceivedAt: d.now().UTC()}, nil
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
				d.closeAllSandboxProcs(s)
				if _, err := d.client.DeleteSandbox(ctx, s.remoteRef); err != nil {
					d.logf("yoke-arp-driver: teardown delete %s failed: %v\n", s.remoteRef, err)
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
		return nil, fmt.Errorf("%w: sandbox_id is required", sandboxdriver.ErrInvalidParams)
	}
	d.mu.Lock()
	sb, ok := d.sandboxes[trimmed]
	d.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: sandbox %q", sandboxdriver.ErrNotFound, trimmed)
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
		d.closeAllSandboxProcs(sb)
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
		return nil, nil, fmt.Errorf("%w: pty %q", sandboxdriver.ErrNotFound, ptyID)
	}
	return sb, tp, nil
}

// symlinkCheckScript inspects every existing prefix component of rel under workDir
// to guarantee no symlink escapes workDir, and optionally rejects a final symlink.
// Arguments: $1=workDir, $2=relPath, $3="1"|"0" (rejectFinalSymlink).
// Pins cwd to "/", clears PYTHON* env vars, and invokes trusted absolute
// python3 with `-I -S -B` so workspace-planted modules can never hijack the check.
const symlinkCheckScript = `
cd / || exit 44
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT PYTHONWARNINGS PYTHONOPTIMIZE PYTHONNOUSERSITE
export PYTHONDONTWRITEBYTECODE=1
py='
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
'
if [ -x /usr/bin/python3 ]; then
  exec /usr/bin/python3 -I -S -B -c "$py" "$1" "$2" "$3"
elif [ -x /usr/local/bin/python3 ]; then
  exec /usr/local/bin/python3 -I -S -B -c "$py" "$1" "$2" "$3"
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
		WorkingDir:     "/",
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
		return fmt.Errorf("%w: symlink along %q escapes workspace", sandboxdriver.ErrPathViolation, relPath)
	case exitCodeFinalSymlink:
		return fmt.Errorf("%w: target %q is a symlink (regular file required)", sandboxdriver.ErrPathViolation, relPath)
	case exitCodeSymlinkUnresolved:
		return fmt.Errorf("%w: unable to resolve symlink containment safely (python3 or realpath -m required)", sandboxdriver.ErrPathViolation)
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
			return fmt.Errorf("%w: %s", sandboxdriver.ErrNotFound, cerr.Message())
		case connect.CodeInvalidArgument:
			return fmt.Errorf("%w: %s", sandboxdriver.ErrInvalidParams, cerr.Message())
		case connect.CodeUnimplemented:
			return fmt.Errorf("%w: %s", sandboxdriver.ErrNotSupported, cerr.Message())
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
