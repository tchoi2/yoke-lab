// Package remote implements a vendor-neutral remote sandbox.Provider backed by
// an out-of-process driver binary speaking pkg/sandboxdriver (yoke.sandbox.driver/v1).
//
// It enforces fail-closed I3/I4 isolation checks at handshake and sandbox creation,
// acts as the Zone 1 supervisor of record (polling sandbox.status and recording
// StateUnknown on unreadable status or driver loss), and vends C2 RemoteExecutors.
package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	defaultPollInterval  = 5 * time.Second
	defaultStatusTimeout = 5 * time.Second

	EgressCredentialBoundaryLocalBroker = "local_broker"
	EgressCredentialBoundaryDelegated   = "delegated"
)

var (
	// ErrDriverLost indicates the backing out-of-process driver exited or closed stdio.
	ErrDriverLost = sandboxdriver.ErrDriverLost

	// ErrSandboxNotFound indicates a referenced remote sandbox is not tracked or missing.
	ErrSandboxNotFound = sandboxdriver.ErrNotFound

	// ErrNotSupported indicates an optional driver capability is unavailable.
	ErrNotSupported = sandboxdriver.ErrNotSupported

	// ErrInvalidParams indicates invalid or malformed remote sandbox parameters.
	ErrInvalidParams = sandboxdriver.ErrInvalidParams

	// ErrSandboxSuspended is returned fail-closed when an RPC forbidden for a
	// suspended sandbox is attempted (proposal 6.2).
	ErrSandboxSuspended = errors.New("remote sandbox is suspended")
)

// PlacementPolicyRecord records the effective Zone 1 / Zone 2 security posture
// realized for a remote sandbox placement.
type PlacementPolicyRecord struct {
	EgressCredentialBoundary   string `json:"egress_credential_boundary"`
	EgressProfile              string `json:"egress_profile,omitempty"`
	AttestationSource          string `json:"attestation_source,omitempty"`
	DriverPathPolicy           string `json:"driver_path_policy,omitempty"`
	Zone1DiffGateAuthoritative bool   `json:"zone1_diff_gate_authoritative"`
}

// Config configures a remote sandbox.Provider connected to an out-of-process driver.
type Config struct {
	// Name overrides the provider name (default "remote", or "remote:<driver>").
	Name string
	// DriverBin is the executable path of the sandbox driver binary.
	DriverBin string
	// DriverArgs are optional CLI arguments passed to DriverBin.
	DriverArgs []string
	// DriverDir optionally sets the driver subprocess working directory.
	DriverDir string
	// DriverEnv optionally provides explicit environment variables for the driver
	// subprocess, merged on top of a minimal safe parent runtime allowlist (PATH,
	// HOME, TMPDIR, LANG, LC_*). Control-plane authority vars (YOKE_AUTH_TOKEN,
	// YOKE_TOKEN, YOKE_SOCKET, etc.) are always stripped. Backend/provider
	// credentials belong strictly here and are NEVER sent into sandboxes.
	DriverEnv []string

	// MinIsolation sets the placement's minimum required isolation level ("I3" or "I4").
	// Defaults to "I3". Any driver reporting lower or unknown isolation fails closed
	// with sandbox.ErrInsufficientIsolation.
	MinIsolation string

	// RequireAttestationSource enforces a minimum isolation attestation provenance:
	//   ""              -> accept absent, "driver_probe", or "control_plane" (default)
	//   "driver_probe"  -> require "driver_probe" or "control_plane"
	//   "control_plane" -> require exact "control_plane"
	// Invalid values fail closed in NewProvider.
	RequireAttestationSource string

	// AllowDelegatedEgressCredentials explicitly opts this placement into allowing
	// network.delegate_egress_credentials=true when the driver advertises
	// capabilities.egress_credential_injection=true. Defaults to false (local broker).
	AllowDelegatedEgressCredentials bool

	// KeepaliveInterval configures application keepalives (default 60s; must be
	// within [60s, 120s] unless AllowShortKeepaliveForTesting is true).
	KeepaliveInterval             time.Duration
	KeepaliveTimeout              time.Duration
	MaxMissedKeepalives           int
	AllowShortKeepaliveForTesting bool
	DisableKeepalive              bool

	// PollInterval controls Zone 1 status polling cadence for supervised sandboxes
	// when push state events are not arriving (default 5s).
	PollInterval time.Duration
	// StatusTimeout bounds each sandbox.status poll RPC (default 5s).
	StatusTimeout time.Duration

	// RejectSecretEnv fails closed with ErrSecretRejected if callers attempt to pass
	// forbidden credential env vars into sandboxes (otherwise they are stripped).
	RejectSecretEnv bool

	// OnStderr optionally receives diagnostic stderr lines from the driver process.
	OnStderr func(line string)
}

// StateEvent represents an authoritative Zone 1 observation of a remote sandbox's state.
type StateEvent struct {
	SandboxID       string                         `json:"sandbox_id"`
	State           string                         `json:"state"`
	ExitCode        *int                           `json:"exit_code,omitempty"`
	Detail          string                         `json:"detail,omitempty"`
	Source          string                         `json:"source"` // "poll" | "push" | "driver_lost" | "lifecycle"
	ObservedAt      time.Time                      `json:"observed_at"`
	EffectiveEgress *sandboxdriver.EffectiveEgress `json:"effective_egress,omitempty"`

	// Optional sleep-tier observations reported by sandbox.status or a
	// sandbox.state notification. They are driver assertions: Zone 1 reconciles
	// them against its own generation record and never adopts them as-is.
	SleepTier              string `json:"sleep_tier,omitempty"`
	FilesystemGenerationID string `json:"filesystem_generation_id,omitempty"`
	HeldMemoryBytes        int64  `json:"held_memory_bytes,omitempty"`
	HeldDiskBytes          int64  `json:"held_disk_bytes,omitempty"`
	PlacementKey           string `json:"placement_key,omitempty"`

	// Provider-initiated demotion progress (sandbox.state / sandbox.status): Reason
	// is memory_pressure or node_drain; DemotionState is in_progress (tier and
	// generation unchanged) or committed (new tier and generation).
	Reason             string    `json:"reason,omitempty"`
	DemotionState      string    `json:"demotion_state,omitempty"`
	DemotionTargetTier string    `json:"demotion_target_tier,omitempty"`
	DemotionStartedAt  time.Time `json:"demotion_started_at,omitempty,omitzero"`
}

// SandboxInstance summarizes a provisioned remote sandbox supervised by Provider.
type SandboxInstance struct {
	SandboxID         string                         `json:"sandbox_id"`
	RemoteRef         string                         `json:"remote_ref,omitempty"`
	RealizedIsolation string                         `json:"realized_isolation"`
	WorkDir           string                         `json:"work_dir,omitempty"`
	State             string                         `json:"state"`
	SleepTier         string                         `json:"sleep_tier,omitempty"`
	CreatedAt         time.Time                      `json:"created_at"`
	Attestation       *sandboxdriver.Attestation     `json:"attestation,omitempty"`
	EffectiveEgress   *sandboxdriver.EffectiveEgress `json:"effective_egress,omitempty"`
	// EffectiveUID is the guest UID reported by the driver at create (nil = not reported).
	EffectiveUID *int                  `json:"effective_uid,omitempty"`
	PolicyRecord PlacementPolicyRecord `json:"policy_record"`
}

type trackedSandbox struct {
	instance          SandboxInstance
	suspended         bool // sticky suspended flag (proposal 6.2a); cleared ONLY by positive running observation or destroy
	requiredMinRank   int
	realizedRank      int
	attestationFailed bool
	lastPushAt        time.Time
	pollCancel        context.CancelFunc
	pollDone          chan struct{}
	lastEmitted       string
}

type stateSub struct {
	sandboxID string
	ch        chan StateEvent
}

// Provider implements sandbox.Provider plus Zone 1 remote sandbox lifecycle
// supervision over a pkg/sandboxdriver.Client.
type Provider struct {
	cfg Config

	connectMu sync.Mutex

	mu           sync.RWMutex
	client       *sandboxdriver.Client
	handshake    *sandboxdriver.HandshakeResp
	maxIsolation string
	connected    bool
	unhealthy    bool
	lostErr      error
	closed       bool
	unsubState   func()
	unsubLost    func()
	sandboxes    map[string]*trackedSandbox
	nextSubID    uint64
	subs         map[uint64]*stateSub
	closeOnce    sync.Once
}

var _ sandbox.Provider = (*Provider)(nil)

// NewProvider validates cfg and constructs a remote sandbox.Provider.
func NewProvider(cfg Config) (*Provider, error) {
	if strings.TrimSpace(cfg.DriverBin) == "" {
		return nil, fmt.Errorf("remote sandbox provider requires DriverBin: %w", sandbox.ErrInvalidSpec)
	}
	return newProviderCore(cfg, nil)
}

// NewProviderWithClient wraps an already-started sandboxdriver.Client in a remote Provider.
func NewProviderWithClient(cfg Config, client *sandboxdriver.Client) (*Provider, error) {
	if client == nil {
		return nil, fmt.Errorf("remote sandbox provider requires non-nil client: %w", sandbox.ErrInvalidSpec)
	}
	return newProviderCore(cfg, client)
}

func newProviderCore(cfg Config, client *sandboxdriver.Client) (*Provider, error) {
	minIso := strings.ToUpper(strings.TrimSpace(cfg.MinIsolation))
	if minIso == "" {
		minIso = "I3"
	}
	minRank, ok := sandbox.IsolationRank(minIso)
	if !ok {
		return nil, fmt.Errorf("invalid remote min_isolation %q: %w", cfg.MinIsolation, sandbox.ErrInvalidSpec)
	}
	if minRank < 3 {
		return nil, fmt.Errorf("remote sandbox provider requires min_isolation >= I3 (got %q): %w", minIso, sandbox.ErrInsufficientIsolation)
	}
	cfg.MinIsolation = minIso

	switch cfg.RequireAttestationSource {
	case "", sandboxdriver.AttestationSourceDriverProbe, sandboxdriver.AttestationSourceControlPlane:
	default:
		return nil, fmt.Errorf("invalid require_attestation_source %q (expected \"\", %q, or %q): %w",
			cfg.RequireAttestationSource,
			sandboxdriver.AttestationSourceDriverProbe,
			sandboxdriver.AttestationSourceControlPlane,
			sandbox.ErrInvalidSpec)
	}

	if !cfg.DisableKeepalive {
		if cfg.KeepaliveInterval == 0 {
			cfg.KeepaliveInterval = sandboxdriver.DefaultKeepaliveInterval
		}
		if !cfg.AllowShortKeepaliveForTesting {
			if err := sandboxdriver.ValidateKeepaliveInterval(cfg.KeepaliveInterval); err != nil {
				return nil, err
			}
		}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollInterval
	}
	if cfg.StatusTimeout <= 0 {
		cfg.StatusTimeout = defaultStatusTimeout
	}

	return &Provider{
		cfg:       cfg,
		client:    client,
		sandboxes: make(map[string]*trackedSandbox),
		subs:      make(map[uint64]*stateSub),
	}, nil
}

// Name returns the canonical provider name.
func (p *Provider) Name() string {
	if strings.TrimSpace(p.cfg.Name) != "" {
		return strings.TrimSpace(p.cfg.Name)
	}
	p.mu.RLock()
	hs := p.handshake
	p.mu.RUnlock()
	if hs != nil && strings.TrimSpace(hs.Name) != "" {
		return "remote:" + strings.TrimSpace(hs.Name)
	}
	return "remote"
}

// IsolationLevel returns the negotiated isolation level once connected and healthy,
// or "I0" before handshake completion or whenever the provider is unhealthy/closed.
func (p *Provider) IsolationLevel() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.connected || p.unhealthy || p.closed || p.maxIsolation == "" {
		return "I0"
	}
	return p.maxIsolation
}

// Healthy reports whether the backing driver subprocess is connected and alive.
func (p *Provider) Healthy() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.connected && !p.unhealthy && !p.closed && p.client != nil && p.client.Alive()
}

// Err returns the terminal health error if the provider has failed closed.
func (p *Provider) Err() error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.lostErr
}

// Client returns the underlying sandboxdriver.Client once connected (or nil).
func (p *Provider) Client() *sandboxdriver.Client {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.client
}

// Handshake returns the negotiated driver.handshake response if connected.
func (p *Provider) Handshake() (sandboxdriver.HandshakeResp, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.handshake == nil {
		return sandboxdriver.HandshakeResp{}, false
	}
	return cloneHandshakeResp(*p.handshake), true
}

// SupportsGitWorkspace reports whether the connected driver supports git workspace
// operations (as_git_bundle and include_git_internals). It returns false before
// Connect/handshake completes, matching IsolationLevel and Healthy fail-closed
// pre-connect semantics.
func (p *Provider) SupportsGitWorkspace() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.handshake == nil {
		return false
	}
	return p.handshake.Capabilities.SupportsGitWorkspace()
}

// SupportsManifest reports whether the connected driver advertises the optional
// two-phase fs.manifest capability. Returns false before Connect/handshake completes.
func (p *Provider) SupportsManifest() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.handshake == nil {
		return false
	}
	return p.handshake.Capabilities.Manifest
}

// SupportsProcSpawn reports whether the connected driver advertises the optional
// proc_spawn capability. Returns false before Connect/handshake completes.
func (p *Provider) SupportsProcSpawn() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.handshake == nil {
		return false
	}
	return p.handshake.Capabilities.ProcSpawn
}

// PolicyRecord returns the recorded Zone 1 / Zone 2 PlacementPolicyRecord for sandboxID.
func (p *Provider) PolicyRecord(sandboxID string) (PlacementPolicyRecord, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ts, ok := p.sandboxes[strings.TrimSpace(sandboxID)]
	if !ok {
		return PlacementPolicyRecord{}, false
	}
	return ts.instance.PolicyRecord, true
}

// SandboxInstance returns a snapshot copy of the tracked SandboxInstance for sandboxID.
func (p *Provider) SandboxInstance(sandboxID string) (SandboxInstance, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ts, ok := p.sandboxes[strings.TrimSpace(sandboxID)]
	if !ok {
		return SandboxInstance{}, false
	}
	inst := ts.instance
	inst.Attestation = cloneAttestation(ts.instance.Attestation)
	return inst, true
}

func cloneHandshakeResp(h sandboxdriver.HandshakeResp) sandboxdriver.HandshakeResp {
	cp := h
	cp.IsolationLevels = append([]string(nil), h.IsolationLevels...)
	if h.Capabilities.GitWorkspace != nil {
		cp.Capabilities.GitWorkspace = sandboxdriver.BoolPtr(*h.Capabilities.GitWorkspace)
	}
	return cp
}

func cloneAttestation(a *sandboxdriver.Attestation) *sandboxdriver.Attestation {
	if a == nil {
		return nil
	}
	cp := *a
	return &cp
}

func attestationSatisfies(att *sandboxdriver.Attestation, required string) bool {
	if required == "" {
		return att == nil || sandboxdriver.IsValidAttestationSource(att.Source)
	}
	if att == nil || !sandboxdriver.IsValidAttestationSource(att.Source) {
		return false
	}
	switch required {
	case sandboxdriver.AttestationSourceDriverProbe:
		return att.Source == sandboxdriver.AttestationSourceDriverProbe ||
			att.Source == sandboxdriver.AttestationSourceControlPlane
	case sandboxdriver.AttestationSourceControlPlane:
		return att.Source == sandboxdriver.AttestationSourceControlPlane
	default:
		return false
	}
}

func validateAttestationTier(att *sandboxdriver.Attestation, requiredMinRank, realizedRank int) error {
	if att == nil || att.Tier == "" {
		return nil
	}
	if !sandboxdriver.IsValidIsolationLevel(att.Tier) {
		return fmt.Errorf("invalid attestation.tier %q: %w", att.Tier, sandbox.ErrInsufficientIsolation)
	}
	tierRank, ok := sandbox.IsolationRank(att.Tier)
	if !ok || tierRank < requiredMinRank || tierRank < realizedRank {
		return fmt.Errorf("attestation.tier %q below required/realized isolation: %w", att.Tier, sandbox.ErrInsufficientIsolation)
	}
	return nil
}

func hasMalformedAttestation(att *sandboxdriver.Attestation) bool {
	if att == nil {
		return false
	}
	if !sandboxdriver.IsValidAttestationSource(att.Source) {
		return true
	}
	if att.Tier != "" && !sandboxdriver.IsValidIsolationLevel(att.Tier) {
		return true
	}
	return false
}

// Connect starts the driver subprocess (if not already started), negotiates
// driver.handshake, verifies that the driver's advertised isolation levels meet
// Config.MinIsolation fail-closed, and attaches Zone 1 liveness supervision.
func (p *Provider) Connect(ctx context.Context) (sandboxdriver.HandshakeResp, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	p.connectMu.Lock()
	defer p.connectMu.Unlock()

	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("%w: provider closed", ErrDriverLost)
	}
	if p.unhealthy {
		err := p.lostErr
		p.mu.RUnlock()
		if err == nil {
			err = ErrDriverLost
		}
		return sandboxdriver.HandshakeResp{}, err
	}
	if p.connected && p.client != nil && p.client.Alive() && p.handshake != nil {
		hs := cloneHandshakeResp(*p.handshake)
		p.mu.RUnlock()
		return hs, nil
	}
	cli := p.client
	p.mu.RUnlock()

	ownedClient := false
	if cli == nil {
		var err error
		cli, err = sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
			Command:                       p.cfg.DriverBin,
			Args:                          p.cfg.DriverArgs,
			Dir:                           p.cfg.DriverDir,
			Env:                           p.cfg.DriverEnv,
			KeepaliveInterval:             p.cfg.KeepaliveInterval,
			KeepaliveTimeout:              p.cfg.KeepaliveTimeout,
			MaxMissedKeepalives:           p.cfg.MaxMissedKeepalives,
			AllowShortKeepaliveForTesting: p.cfg.AllowShortKeepaliveForTesting,
			DisableKeepalive:              p.cfg.DisableKeepalive,
			RejectSecretEnv:               p.cfg.RejectSecretEnv,
			OnStderr:                      p.cfg.OnStderr,
		})
		if err != nil {
			return sandboxdriver.HandshakeResp{}, fmt.Errorf("connect remote sandbox driver: %w", err)
		}
		ownedClient = true
	}

	hs, err := cli.Handshake(ctx)
	if err != nil {
		if ownedClient {
			_ = cli.Close()
		}
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("remote driver handshake: %w", err)
	}

	maxIso, ok := sandboxdriver.MaxIsolationLevel(hs.IsolationLevels)
	if !ok {
		if ownedClient {
			_ = cli.Close()
		}
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("remote driver %q reported no valid isolation levels (%v): %w",
			hs.Name, hs.IsolationLevels, sandbox.ErrInsufficientIsolation)
	}
	maxRank, ok := sandbox.IsolationRank(maxIso)
	minRank, _ := sandbox.IsolationRank(p.cfg.MinIsolation)
	if !ok || maxRank < minRank {
		if ownedClient {
			_ = cli.Close()
		}
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("remote driver %q max isolation %s is below required %s: %w",
			hs.Name, maxIso, p.cfg.MinIsolation, sandbox.ErrInsufficientIsolation)
	}

	unsubState := cli.SubscribeState(p.handlePushState)
	unsubLost := cli.SubscribeLost(func(err error) { p.handleDriverLostForClient(cli, err) })

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		unsubState()
		unsubLost()
		if ownedClient {
			_ = cli.Close()
		}
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("%w: provider closed", ErrDriverLost)
	}
	p.client = cli
	hsCopy := cloneHandshakeResp(hs)
	p.handshake = &hsCopy
	p.maxIsolation = maxIso
	p.connected = true
	p.unsubState = unsubState
	p.unsubLost = unsubLost
	p.mu.Unlock()

	return cloneHandshakeResp(hsCopy), nil
}

// CanReconnect reports whether this provider owns a DriverBin subprocess that
// can be cleanly respawned after a driver loss without closing the provider.
func (p *Provider) CanReconnect() bool {
	p.mu.RLock()
	closed := p.closed
	p.mu.RUnlock()
	return !closed && strings.TrimSpace(p.cfg.DriverBin) != ""
}

// Reconnect respawns the backing out-of-process driver binary after a driver loss
// (or before initial connect), renegotiates driver.handshake, and re-enforces
// MinIsolation fail-closed. Existing state subscribers on Provider remain attached,
// and previously tracked sandboxes are detached locally without invoking sandbox.destroy.
func (p *Provider) Reconnect(ctx context.Context) (sandboxdriver.HandshakeResp, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	p.connectMu.Lock()
	defer p.connectMu.Unlock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("%w: provider closed", ErrDriverLost)
	}
	if p.connected && !p.unhealthy && p.client != nil && p.client.Alive() && p.handshake != nil {
		hs := cloneHandshakeResp(*p.handshake)
		p.mu.Unlock()
		return hs, nil
	}
	if strings.TrimSpace(p.cfg.DriverBin) == "" {
		err := p.lostErr
		p.mu.Unlock()
		if err == nil {
			err = ErrDriverLost
		}
		return sandboxdriver.HandshakeResp{}, err
	}
	oldCli := p.client
	oldUnsubState := p.unsubState
	oldUnsubLost := p.unsubLost
	tracked := make([]*trackedSandbox, 0, len(p.sandboxes))
	for _, ts := range p.sandboxes {
		tracked = append(tracked, ts)
	}
	p.sandboxes = make(map[string]*trackedSandbox)
	p.client = nil
	p.unsubState = nil
	p.unsubLost = nil
	p.connected = false
	p.mu.Unlock()

	for _, ts := range tracked {
		if ts.pollCancel != nil {
			ts.pollCancel()
		}
	}
	for _, ts := range tracked {
		if ts.pollDone != nil {
			<-ts.pollDone
		}
	}
	if oldUnsubState != nil {
		oldUnsubState()
	}
	if oldUnsubLost != nil {
		oldUnsubLost()
	}
	if oldCli != nil {
		_ = oldCli.Close()
	}

	cli, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
		Command:                       p.cfg.DriverBin,
		Args:                          p.cfg.DriverArgs,
		Dir:                           p.cfg.DriverDir,
		Env:                           p.cfg.DriverEnv,
		KeepaliveInterval:             p.cfg.KeepaliveInterval,
		KeepaliveTimeout:              p.cfg.KeepaliveTimeout,
		MaxMissedKeepalives:           p.cfg.MaxMissedKeepalives,
		AllowShortKeepaliveForTesting: p.cfg.AllowShortKeepaliveForTesting,
		DisableKeepalive:              p.cfg.DisableKeepalive,
		RejectSecretEnv:               p.cfg.RejectSecretEnv,
		OnStderr:                      p.cfg.OnStderr,
	})
	if err != nil {
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("reconnect remote sandbox driver: %w", err)
	}

	hs, err := cli.Handshake(ctx)
	if err != nil {
		_ = cli.Close()
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("remote driver handshake: %w", err)
	}

	maxIso, ok := sandboxdriver.MaxIsolationLevel(hs.IsolationLevels)
	if !ok {
		_ = cli.Close()
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("remote driver %q reported no valid isolation levels (%v): %w",
			hs.Name, hs.IsolationLevels, sandbox.ErrInsufficientIsolation)
	}
	maxRank, ok := sandbox.IsolationRank(maxIso)
	minRank, _ := sandbox.IsolationRank(p.cfg.MinIsolation)
	if !ok || maxRank < minRank {
		_ = cli.Close()
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("remote driver %q max isolation %s is below required %s: %w",
			hs.Name, maxIso, p.cfg.MinIsolation, sandbox.ErrInsufficientIsolation)
	}

	unsubState := cli.SubscribeState(p.handlePushState)
	unsubLost := cli.SubscribeLost(func(lerr error) { p.handleDriverLostForClient(cli, lerr) })

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		unsubState()
		unsubLost()
		_ = cli.Close()
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("%w: provider closed", ErrDriverLost)
	}
	p.client = cli
	hsCopy := cloneHandshakeResp(hs)
	p.handshake = &hsCopy
	p.maxIsolation = maxIso
	p.connected = true
	p.unhealthy = false
	p.lostErr = nil
	p.unsubState = unsubState
	p.unsubLost = unsubLost
	p.mu.Unlock()

	return cloneHandshakeResp(hsCopy), nil
}

// ProbeHealth actively checks whether the backing driver is healthy. If the
// provider lost its subprocess and owns a DriverBin, ProbeHealth attempts to
// reconnect it; otherwise it verifies liveness with a stream.keepalive RPC.
func (p *Provider) ProbeHealth(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	p.mu.RLock()
	closed := p.closed
	connected := p.connected
	unhealthy := p.unhealthy
	cli := p.client
	p.mu.RUnlock()

	if closed {
		return fmt.Errorf("%w: provider closed", ErrDriverLost)
	}
	if unhealthy || !connected || cli == nil || !cli.Alive() {
		if p.CanReconnect() {
			_, err := p.Reconnect(ctx)
			return err
		}
		if !connected && !unhealthy {
			_, err := p.Connect(ctx)
			return err
		}
		return p.driverLostErr()
	}
	if _, err := cli.Keepalive(ctx); err != nil {
		return err
	}
	return nil
}

// Prerequisites verifies driver reachability, protocol handshake, and required
// isolation level without degrading silently.
func (p *Provider) Prerequisites(ctx context.Context) sandbox.PrereqReport {
	host := sandbox.CollectHostFingerprint()
	p.mu.RLock()
	unhealthy := p.unhealthy || p.closed
	lerr := p.lostErr
	p.mu.RUnlock()
	if unhealthy {
		msg := "remote sandbox driver lost"
		if lerr != nil {
			msg = lerr.Error()
		}
		return sandbox.PrereqReport{
			Supported: false,
			Missing:   []string{"remote_driver_alive"},
			Host:      host,
			Detail:    msg,
		}
	}

	hs, err := p.Connect(ctx)
	if err != nil {
		missing := []string{"remote_driver_reachable"}
		if errors.Is(err, sandbox.ErrInsufficientIsolation) {
			missing = []string{"driver_isolation>=" + p.cfg.MinIsolation}
		}
		return sandbox.PrereqReport{
			Supported: false,
			Missing:   missing,
			Host:      host,
			Detail:    err.Error(),
		}
	}
	return sandbox.PrereqReport{
		Supported: true,
		Host:      host,
		Detail:    fmt.Sprintf("remote driver %s@%s ready (isolation=%v, min=%s)", hs.Name, hs.DriverVersion, hs.IsolationLevels, p.cfg.MinIsolation),
	}
}

// CreateSandbox provisions a remote sandbox while enforcing fail-closed isolation
// verification on BOTH advertised and realized isolation levels. If the driver
// reports a lower or unknown realized isolation level, the sandbox is immediately
// destroyed and sandbox.ErrInsufficientIsolation is returned.
func (p *Provider) CreateSandbox(ctx context.Context, req sandboxdriver.CreateSandboxReq) (SandboxInstance, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := sandboxdriver.ValidateEgressProfile(req.Network.EgressProfile); err != nil {
		return SandboxInstance{}, fmt.Errorf("%w (%w)", err, sandbox.ErrInvalidSpec)
	}
	if err := p.checkHealthyIfConnected(); err != nil {
		return SandboxInstance{}, err
	}
	if _, err := p.Connect(ctx); err != nil {
		return SandboxInstance{}, err
	}

	requiredMin, err := p.effectiveMinIsolation(req.MinIsolation)
	if err != nil {
		return SandboxInstance{}, err
	}
	reqRank, _ := sandbox.IsolationRank(requiredMin)

	p.mu.RLock()
	cli := p.client
	maxIso := p.maxIsolation
	var hsCaps sandboxdriver.Capabilities
	var driverName string
	if p.handshake != nil {
		hsCaps = p.handshake.Capabilities
		driverName = p.handshake.Name
	}
	p.mu.RUnlock()

	if cli == nil || !cli.Alive() {
		return SandboxInstance{}, p.driverLostErr()
	}
	maxRank, ok := sandbox.IsolationRank(maxIso)
	if !ok || maxRank < reqRank {
		return SandboxInstance{}, fmt.Errorf("remote driver max isolation %s is below required %s: %w",
			maxIso, requiredMin, sandbox.ErrInsufficientIsolation)
	}

	// Capability-gate named egress profiles BEFORE invoking sandbox.create.
	if req.Network.EgressProfile != "" && !hsCaps.NamedEgressProfiles {
		return SandboxInstance{}, fmt.Errorf("remote driver %q does not advertise named_egress_profiles capability (egress_profile=%q): %w",
			driverName, req.Network.EgressProfile, ErrNotSupported)
	}

	// Enforce explicit operator opt-in and driver capability for delegated Zone 2 egress credentials.
	egressBoundary := EgressCredentialBoundaryLocalBroker
	if req.Network.DelegateEgressCredentials {
		if !p.cfg.AllowDelegatedEgressCredentials {
			return SandboxInstance{}, fmt.Errorf("delegated egress credential injection requires AllowDelegatedEgressCredentials opt-in: %w",
				ErrNotSupported)
		}
		if !hsCaps.EgressCredentialInjection {
			return SandboxInstance{}, fmt.Errorf("remote driver %q does not advertise egress_credential_injection capability: %w",
				driverName, ErrNotSupported)
		}
		egressBoundary = EgressCredentialBoundaryDelegated
	}

	reapSandbox := func(sbID string) {
		if strings.TrimSpace(sbID) == "" {
			return
		}
		destroyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, derr := cli.DestroySandbox(destroyCtx, sbID); derr != nil && !errors.Is(derr, sandboxdriver.ErrNotFound) {
			fmt.Fprintf(os.Stderr, "yoke: WARNING: failed to reap rejected remote sandbox %q: %v\n", sbID, derr)
		}
		cancel()
	}

	req.MinIsolation = requiredMin
	resp, err := cli.CreateSandbox(ctx, req)
	if err != nil {
		reapSandbox(resp.SandboxID)
		if errors.Is(err, sandboxdriver.ErrInsufficientIsolation) {
			return SandboxInstance{}, fmt.Errorf("%v: %w", err, sandbox.ErrInsufficientIsolation)
		}
		if hasMalformedAttestation(resp.Attestation) {
			return SandboxInstance{}, fmt.Errorf("%v: %w", err, sandbox.ErrInsufficientIsolation)
		}
		return SandboxInstance{}, err
	}

	// Fail closed on empty or under-isolated realized_isolation; immediately tear down any partially created sandbox.
	realizedRaw := strings.TrimSpace(resp.RealizedIsolation)
	realizedRank, ok := sandbox.IsolationRank(realizedRaw)
	if realizedRaw == "" || !ok || realizedRank < reqRank {
		reapSandbox(resp.SandboxID)
		return SandboxInstance{}, fmt.Errorf("remote sandbox %q realized isolation %q below required %s: %w",
			resp.SandboxID, resp.RealizedIsolation, requiredMin, sandbox.ErrInsufficientIsolation)
	}
	if strings.TrimSpace(resp.SandboxID) == "" {
		return SandboxInstance{}, errors.New("remote driver returned empty sandbox_id")
	}
	if !sandboxdriver.IsValidState(resp.State) {
		reapSandbox(resp.SandboxID)
		return SandboxInstance{}, fmt.Errorf("remote sandbox %q returned invalid initial state %q", resp.SandboxID, resp.State)
	}
	if !attestationSatisfies(resp.Attestation, p.cfg.RequireAttestationSource) {
		reapSandbox(resp.SandboxID)
		gotSrc := "<absent>"
		if resp.Attestation != nil {
			gotSrc = resp.Attestation.Source
		}
		return SandboxInstance{}, fmt.Errorf("remote sandbox %q attestation source %q does not satisfy required %q: %w",
			resp.SandboxID, gotSrc, p.cfg.RequireAttestationSource, sandbox.ErrInsufficientIsolation)
	}
	if err := validateAttestationTier(resp.Attestation, reqRank, realizedRank); err != nil {
		reapSandbox(resp.SandboxID)
		return SandboxInstance{}, fmt.Errorf("remote sandbox %q %w", resp.SandboxID, err)
	}

	attSource := ""
	if resp.Attestation != nil {
		attSource = resp.Attestation.Source
	}
	inst := SandboxInstance{
		SandboxID:         resp.SandboxID,
		RemoteRef:         resp.RemoteRef,
		RealizedIsolation: strings.ToUpper(realizedRaw),
		WorkDir:           resp.WorkDir,
		State:             resp.State,
		CreatedAt:         time.Now().UTC(),
		Attestation:       cloneAttestation(resp.Attestation),
		EffectiveEgress:   cloneEffectiveEgress(resp.EffectiveEgress),
		PolicyRecord: PlacementPolicyRecord{
			EgressCredentialBoundary:   egressBoundary,
			EgressProfile:              req.Network.EgressProfile,
			AttestationSource:          attSource,
			DriverPathPolicy:           hsCaps.PathPolicy,
			Zone1DiffGateAuthoritative: true,
		},
	}
	ret := inst
	ret.Attestation = cloneAttestation(resp.Attestation)
	ret.EffectiveEgress = cloneEffectiveEgress(resp.EffectiveEgress)
	if resp.EffectiveUID != nil {
		uid := *resp.EffectiveUID
		ret.EffectiveUID = &uid
	}

	pollCtx, pollCancel := context.WithCancel(context.Background())
	ts := &trackedSandbox{
		instance:        inst,
		suspended:       inst.State == sandboxdriver.StateSuspended,
		requiredMinRank: reqRank,
		realizedRank:    realizedRank,
		pollCancel:      pollCancel,
		pollDone:        make(chan struct{}),
		lastEmitted:     inst.State,
	}

	p.mu.Lock()
	if p.unhealthy || p.closed {
		p.mu.Unlock()
		pollCancel()
		close(ts.pollDone)
		destroyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, derr := cli.DestroySandboxWithRef(destroyCtx, resp.SandboxID, resp.RemoteRef); derr != nil && !errors.Is(derr, sandboxdriver.ErrNotFound) {
			fmt.Fprintf(os.Stderr, "yoke: WARNING: failed to reap remote sandbox %q after provider close: %v\n", resp.SandboxID, derr)
		}
		cancel()
		return SandboxInstance{}, p.driverLostErr()
	}
	if _, exists := p.sandboxes[inst.SandboxID]; exists {
		p.mu.Unlock()
		pollCancel()
		close(ts.pollDone)
		return SandboxInstance{}, fmt.Errorf("remote driver returned duplicate sandbox_id %q", inst.SandboxID)
	}
	p.sandboxes[inst.SandboxID] = ts
	p.mu.Unlock()

	p.emitState(StateEvent{
		SandboxID:  inst.SandboxID,
		State:      inst.State,
		Source:     "lifecycle",
		ObservedAt: inst.CreatedAt,
	})

	go p.pollLoop(pollCtx, inst.SandboxID, ts.pollDone)
	return ret, nil
}

// DestroySandbox tears down a remote sandbox cleanly and stops its Zone 1 poller.
func (p *Provider) DestroySandbox(ctx context.Context, sandboxID string) error {
	return p.DestroySandboxWithRef(ctx, sandboxID, "")
}

// DestroySandboxWithRef tears down a remote sandbox cleanly, supplying an optional
// persisted RemoteRef so a freshly restarted driver process can delete a remote sandbox
// (including terminal-state or orphaned sandboxes) after daemon restart.
func (p *Provider) DestroySandboxWithRef(ctx context.Context, sandboxID, remoteRef string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	sandboxID = strings.TrimSpace(sandboxID)
	remoteRef = strings.TrimSpace(remoteRef)
	if sandboxID == "" && remoteRef == "" {
		return nil
	}

	p.mu.Lock()
	var (
		ts      *trackedSandbox
		existed bool
	)
	if sandboxID != "" {
		ts, existed = p.sandboxes[sandboxID]
		if existed {
			delete(p.sandboxes, sandboxID)
		}
	}
	if !existed && remoteRef != "" {
		for candID, cand := range p.sandboxes {
			if cand != nil && cand.instance.RemoteRef == remoteRef {
				ts = cand
				existed = true
				delete(p.sandboxes, candID)
				if sandboxID == "" {
					sandboxID = candID
				}
				break
			}
		}
	}
	if existed && remoteRef == "" {
		remoteRef = strings.TrimSpace(ts.instance.RemoteRef)
	}
	cli := p.client
	unhealthy := p.unhealthy
	lerr := p.lostErr
	p.mu.Unlock()

	if existed && ts.pollCancel != nil {
		ts.pollCancel()
		<-ts.pollDone
	}

	if unhealthy || cli == nil || !cli.Alive() {
		if lerr != nil {
			return lerr
		}
		return ErrDriverLost
	}
	_, err := cli.DestroySandboxWithRef(ctx, sandboxID, remoteRef)
	if err != nil {
		return err
	}
	emittedID := sandboxID
	if emittedID == "" {
		emittedID = remoteRef
	}
	p.emitState(StateEvent{
		SandboxID:  emittedID,
		State:      sandboxdriver.StateStopped,
		Detail:     "destroyed",
		Source:     "lifecycle",
		ObservedAt: time.Now().UTC(),
	})
	return nil
}

// TrackedSandboxRefs returns a snapshot of every sandbox_id and remote_ref currently
// tracked in memory by this Provider (including newly created sandboxes whose workspace
// hydration has not yet committed to SQLite).
func (p *Provider) TrackedSandboxRefs() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.sandboxes) == 0 {
		return nil
	}
	out := make([]string, 0, len(p.sandboxes)*2)
	for id, ts := range p.sandboxes {
		if id := strings.TrimSpace(id); id != "" {
			out = append(out, id)
		}
		if ts != nil {
			if sid := strings.TrimSpace(ts.instance.SandboxID); sid != "" {
				out = append(out, sid)
			}
			if ref := strings.TrimSpace(ts.instance.RemoteRef); ref != "" {
				out = append(out, ref)
			}
		}
	}
	return out
}

// ListSandboxes lists remote sandboxes managed by the backing driver (capability-gated
// by Capabilities.SandboxList; returns ErrNotSupported when unsupported).
func (p *Provider) ListSandboxes(ctx context.Context, req sandboxdriver.ListSandboxesReq) (sandboxdriver.ListSandboxesResp, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := p.checkHealthy(); err != nil {
		return sandboxdriver.ListSandboxesResp{}, err
	}
	p.mu.RLock()
	cli := p.client
	p.mu.RUnlock()
	if cli == nil || !cli.Alive() {
		return sandboxdriver.ListSandboxesResp{}, p.driverLostErr()
	}
	return cli.ListSandboxes(ctx, req)
}

// DetachSandbox stops Zone 1 status polling and untracks sandboxID WITHOUT calling
// sandbox.destroy on the backing driver. Used during graceful shutdown for degraded
// or unsnapshotted sandboxes so Provider.Close() does not destroy unpersisted work.
func (p *Provider) DetachSandbox(sandboxID string) bool {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return false
	}
	p.mu.Lock()
	ts, existed := p.sandboxes[sandboxID]
	if existed {
		delete(p.sandboxes, sandboxID)
	}
	p.mu.Unlock()
	if existed && ts.pollCancel != nil {
		ts.pollCancel()
		<-ts.pollDone
	}
	return existed
}

// AttachOptions configures how AttachSandboxWithOptions seeds a tracked sandbox
// entry from Zone 1's own persisted environment state.
type AttachOptions struct {
	EgressProfile string
	// PersistedSuspended reports Zone 1's persisted knowledge that the
	// environment is suspended (for example env.State == "suspended" or an
	// active sleep record). When true, Attach seeds the sticky suspended flag
	// to true even if the driver reports StateUnknown or a stale StateRunning
	// on the initial status poll, so a stale or misbehaving driver cannot
	// bypass suspended-RPC protection on Attach.
	PersistedSuspended bool
	// PersistedSleepTier optionally seeds SleepTier when PersistedSuspended is
	// true and the driver omits sleep_tier on the initial status poll.
	PersistedSleepTier string
}

// AttachSandbox queries authoritative sandbox.status for an existing/detached sandboxID
// and, if the sandbox is alive (running, suspended, or creating), registers it for Zone 1
// tracking and C2 Executor vending so a newly elected leader can snapshot or supervise it.
func (p *Provider) AttachSandbox(ctx context.Context, sandboxID, remoteRef string) (StateEvent, error) {
	return p.AttachSandboxWithProfile(ctx, sandboxID, remoteRef, "")
}

// AttachSandboxWithProfile queries authoritative sandbox.status for an existing/detached
// sandboxID, verifying live egress readback against egressProfile when non-empty. If an
// egress mismatch is reported, it does NOT register the sandbox for reuse.
func (p *Provider) AttachSandboxWithProfile(ctx context.Context, sandboxID, remoteRef, egressProfile string) (StateEvent, error) {
	return p.AttachSandboxWithOptions(ctx, sandboxID, remoteRef, AttachOptions{
		EgressProfile: egressProfile,
	})
}

// AttachSandboxWithOptions queries authoritative sandbox.status for an existing/detached
// sandboxID and seeds the tracked entry's sticky suspended flag from both the driver's
// observed state and Zone 1's persisted environment state (opts.PersistedSuspended).
// If an egress mismatch is reported, it does NOT register the sandbox for reuse.
func (p *Provider) AttachSandboxWithOptions(ctx context.Context, sandboxID, remoteRef string, opts AttachOptions) (StateEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return StateEvent{}, fmt.Errorf("sandbox_id is required: %w", ErrInvalidParams)
	}
	if _, err := p.Connect(ctx); err != nil {
		return StateEvent{}, err
	}
	ev, err := p.pollStatus(ctx, sandboxID, remoteRef, opts.EgressProfile)
	if err != nil {
		return ev, err
	}
	if ev.EffectiveEgress != nil && ev.EffectiveEgress.Mismatch {
		return ev, nil
	}
	switch ev.State {
	case sandboxdriver.StateRunning, sandboxdriver.StateSuspended:
	case sandboxdriver.StateUnknown:
		if !opts.PersistedSuspended {
			return ev, nil
		}
	default:
		return ev, nil
	}

	persistedTier := strings.TrimSpace(opts.PersistedSleepTier)
	p.mu.Lock()
	if p.unhealthy || p.closed {
		p.mu.Unlock()
		return ev, p.driverLostErr()
	}
	if existing, exists := p.sandboxes[sandboxID]; exists {
		if ev.EffectiveEgress != nil {
			existing.instance.EffectiveEgress = cloneEffectiveEgress(ev.EffectiveEgress)
		}
		if ev.State == sandboxdriver.StateSuspended || opts.PersistedSuspended {
			existing.suspended = true
			if ev.SleepTier != "" {
				existing.instance.SleepTier = ev.SleepTier
			} else if existing.instance.SleepTier == "" && persistedTier != "" {
				existing.instance.SleepTier = persistedTier
			}
		} else if ev.State == sandboxdriver.StateRunning && (ev.EffectiveEgress == nil || !ev.EffectiveEgress.Mismatch) {
			existing.suspended = false
			existing.instance.SleepTier = ""
		}
		p.mu.Unlock()
		return ev, nil
	}
	minRank, _ := sandbox.IsolationRank(p.cfg.MinIsolation)
	realizedRank, _ := sandbox.IsolationRank(p.maxIsolation)
	if realizedRank < minRank {
		realizedRank = minRank
	}
	seededSuspended := ev.State == sandboxdriver.StateSuspended || opts.PersistedSuspended
	sleepTier := ev.SleepTier
	if seededSuspended && sleepTier == "" {
		sleepTier = persistedTier
	}
	pollCtx, pollCancel := context.WithCancel(context.Background())
	ts := &trackedSandbox{
		instance: SandboxInstance{
			SandboxID:         sandboxID,
			RemoteRef:         strings.TrimSpace(remoteRef),
			RealizedIsolation: p.maxIsolation,
			State:             ev.State,
			SleepTier:         sleepTier,
			CreatedAt:         time.Now().UTC(),
			EffectiveEgress:   cloneEffectiveEgress(ev.EffectiveEgress),
		},
		suspended:       seededSuspended,
		requiredMinRank: minRank,
		realizedRank:    realizedRank,
		pollCancel:      pollCancel,
		pollDone:        make(chan struct{}),
		lastEmitted:     ev.State,
	}
	p.sandboxes[sandboxID] = ts
	p.mu.Unlock()

	go p.pollLoop(pollCtx, sandboxID, ts.pollDone)
	return ev, nil
}

// CheckRPCAllowed enforces proposal 6.2(a) for callers dispatching raw client
// RPCs (such as orchestrator shell/exec helpers): while a sandbox is suspended
// (tracked via a sticky flag that is never cleared by StateUnknown), ONLY
// sandbox.status, sandbox.list, sandbox.destroy, demotion sandbox.suspend, and
// sandbox.resume are permitted. Untracked sandbox IDs fail closed with
// ErrSandboxNotFound.
func (p *Provider) CheckRPCAllowed(sandboxID, method string) error {
	return p.checkSuspendedRPCAllowed(sandboxID, method, "", false)
}

// checkSuspendedRPCAllowed enforces proposal 6.2(a): while a sandbox is
// suspended, ONLY sandbox.status, sandbox.list, sandbox.destroy, demotion
// sandbox.suspend (strictly lower tier rank), and sandbox.resume may be sent
// for it. Every other RPC fails closed with ErrSandboxSuspended before any
// bytes are put on the wire. Untracked sandbox IDs fail closed with
// ErrSandboxNotFound (except allowlisted lifecycle RPCs and fenced demotions
// carrying expected_filesystem_generation_id on detached suspended sandboxes).
func (p *Provider) checkSuspendedRPCAllowed(sandboxID, method, targetTier string, allowUntrackedDemotion bool) error {
	sandboxID = strings.TrimSpace(sandboxID)
	switch method {
	case sandboxdriver.MethodSandboxStatus,
		sandboxdriver.MethodSandboxList,
		sandboxdriver.MethodSandboxDestroy,
		sandboxdriver.MethodSandboxResume:
		return nil
	}
	p.mu.RLock()
	ts, ok := p.sandboxes[sandboxID]
	suspended := ok && ts != nil && ts.suspended
	currentTier := ""
	if ok && ts != nil {
		currentTier = ts.instance.SleepTier
	}
	p.mu.RUnlock()
	if !ok || ts == nil {
		if allowUntrackedDemotion && method == sandboxdriver.MethodSandboxSuspend &&
			targetTier != "" && sandboxdriver.IsValidSleepTier(targetTier) {
			return nil
		}
		return fmt.Errorf("%w: sandbox %q", ErrSandboxNotFound, sandboxID)
	}
	if !suspended {
		return nil
	}
	if method == sandboxdriver.MethodSandboxSuspend {
		if targetTier != "" && currentTier != "" &&
			sandboxdriver.IsValidSleepTier(targetTier) &&
			sandboxdriver.IsValidSleepTier(currentTier) &&
			sandboxdriver.SleepTierRank(targetTier) < sandboxdriver.SleepTierRank(currentTier) {
			return nil
		}
		return fmt.Errorf("%w: non-demotion %s (current tier %q, requested %q) refused for sandbox %q",
			ErrSandboxSuspended, method, currentTier, targetTier, sandboxID)
	}
	return fmt.Errorf("%w: RPC %q is forbidden while sandbox %q is suspended",
		ErrSandboxSuspended, method, sandboxID)
}

// SuspendSandbox requests suspending a remote sandbox (returns ErrNotSupported if unsupported).
func (p *Provider) SuspendSandbox(ctx context.Context, sandboxID string) error {
	if err := p.checkHealthy(); err != nil {
		return err
	}
	if err := p.checkSuspendedRPCAllowed(sandboxID, sandboxdriver.MethodSandboxSuspend, "", false); err != nil {
		return err
	}
	p.mu.RLock()
	cli := p.client
	p.mu.RUnlock()
	resp, err := cli.SuspendSandbox(ctx, sandboxID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if resp.State != sandboxdriver.StateSuspended {
		errMsg := fmt.Sprintf("malformed suspend state %q for sandbox %q (expected %q)", resp.State, sandboxID, sandboxdriver.StateSuspended)
		p.recordObservedState(sandboxID, sandboxdriver.StateUnknown, nil, errMsg, "lifecycle", now, true)
		return errors.New(errMsg)
	}
	p.recordObservedState(sandboxID, resp.State, nil, "", "lifecycle", now, true)
	return nil
}

// ResumeSandbox requests resuming a suspended remote sandbox (returns ErrNotSupported if unsupported).
func (p *Provider) ResumeSandbox(ctx context.Context, sandboxID string) error {
	if err := p.checkHealthy(); err != nil {
		return err
	}
	p.mu.RLock()
	cli := p.client
	p.mu.RUnlock()
	resp, err := cli.ResumeSandbox(ctx, sandboxID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if resp.State != sandboxdriver.StateRunning {
		errMsg := fmt.Sprintf("malformed resume state %q for sandbox %q (expected %q)", resp.State, sandboxID, sandboxdriver.StateRunning)
		p.recordObservedState(sandboxID, sandboxdriver.StateUnknown, nil, errMsg, "lifecycle", now, true)
		return errors.New(errMsg)
	}
	p.setTrackedSleepTier(sandboxID, "")
	p.recordObservedState(sandboxID, resp.State, nil, "", "lifecycle", now, true)
	return nil
}

// SupportsFSCKRecovery reports whether the connected driver advertised
// capabilities.sleep_tiers.fsck_recovery in its handshake (proposal I4).
func (p *Provider) SupportsFSCKRecovery() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.handshake != nil && p.handshake.Capabilities.SleepTiers != nil && p.handshake.Capabilities.SleepTiers.FSCKRecovery
}

func (p *Provider) setTrackedSleepTier(sandboxID, tier string) {
	p.mu.Lock()
	if ts, ok := p.sandboxes[sandboxID]; ok && ts != nil {
		ts.instance.SleepTier = tier
	}
	p.mu.Unlock()
}

// EffectiveSleepTiers returns the sleep tiers the connected driver advertised in
// its handshake that Zone 1 may use: every advertised tier, except that "hot" and
// "warm" are dropped when the driver does not advertise clock_resync (proposal
// 3.2). It returns nil before a handshake or when the driver advertises none.
func (p *Provider) EffectiveSleepTiers() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.handshake == nil || p.handshake.Capabilities.SleepTiers == nil {
		return nil
	}
	c := p.handshake.Capabilities.SleepTiers
	var out []string
	for _, adv := range c.Tiers {
		t := adv.Tier
		if !sandboxdriver.IsValidSleepTier(t) {
			continue
		}
		if (t == sandboxdriver.SleepTierHot || t == sandboxdriver.SleepTierWarm) && !c.ClockResync {
			continue
		}
		dup := false
		for _, o := range out {
			if o == t {
				dup = true
			}
		}
		if !dup {
			out = append(out, t)
		}
	}
	return out
}

// AdvertisesSleepTier reports whether the cached handshake advertises tier and
// Zone 1 may use it (see EffectiveSleepTiers).
func (p *Provider) AdvertisesSleepTier(tier string) bool {
	if tier == "" {
		return false
	}
	for _, t := range p.EffectiveSleepTiers() {
		if t == tier {
			return true
		}
	}
	return false
}

// SuspendSandboxTier suspends a sandbox into an explicit sleep tier. The request
// tier must be non-empty, and the response is validated by the client (the tier
// equals the request, the generation is non-empty, held values are non-negative).
// A driver that does not serve the tier returns ErrNotSupported.
func (p *Provider) SuspendSandboxTier(ctx context.Context, sandboxID, tier string) (sandboxdriver.SuspendSandboxResp, error) {
	if tier == "" || !sandboxdriver.IsValidSleepTier(tier) {
		return sandboxdriver.SuspendSandboxResp{}, fmt.Errorf("suspend sandbox %q: invalid sleep tier %q: %w", sandboxID, tier, ErrInvalidParams)
	}
	return p.suspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: sandboxID, Tier: tier})
}

// DemoteSandboxTier demotes an already-suspended sandbox into a lower sleep tier,
// pinning expectedGen as expected_filesystem_generation_id so a late demotion
// arriving after a wake resumed the sandbox is refused with ErrStateLost instead
// of suspending the running sandbox.
func (p *Provider) DemoteSandboxTier(ctx context.Context, sandboxID, tier, expectedGen string) (sandboxdriver.SuspendSandboxResp, error) {
	if tier == "" || !sandboxdriver.IsValidSleepTier(tier) {
		return sandboxdriver.SuspendSandboxResp{}, fmt.Errorf("demote sandbox %q: invalid sleep tier %q: %w", sandboxID, tier, ErrInvalidParams)
	}
	if strings.TrimSpace(expectedGen) == "" {
		return sandboxdriver.SuspendSandboxResp{}, fmt.Errorf("demote sandbox %q: expected_filesystem_generation_id is required: %w", sandboxID, ErrInvalidParams)
	}
	return p.suspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{
		SandboxID:                      sandboxID,
		Tier:                           tier,
		ExpectedFilesystemGenerationID: expectedGen,
	})
}

func (p *Provider) suspendSandboxWith(ctx context.Context, req sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	if err := p.checkHealthy(); err != nil {
		return sandboxdriver.SuspendSandboxResp{}, err
	}
	allowUntrackedDemotion := strings.TrimSpace(req.ExpectedFilesystemGenerationID) != ""
	if err := p.checkSuspendedRPCAllowed(req.SandboxID, sandboxdriver.MethodSandboxSuspend, req.Tier, allowUntrackedDemotion); err != nil {
		return sandboxdriver.SuspendSandboxResp{}, err
	}
	p.mu.RLock()
	cli := p.client
	p.mu.RUnlock()
	resp, err := cli.SuspendSandboxWith(ctx, req)
	if err != nil {
		return sandboxdriver.SuspendSandboxResp{}, err
	}
	now := time.Now().UTC()
	if resp.State != sandboxdriver.StateSuspended {
		errMsg := fmt.Sprintf("malformed suspend state %q for sandbox %q (expected %q)", resp.State, req.SandboxID, sandboxdriver.StateSuspended)
		p.recordObservedState(req.SandboxID, sandboxdriver.StateUnknown, nil, errMsg, "lifecycle", now, true)
		return sandboxdriver.SuspendSandboxResp{}, errors.New(errMsg)
	}
	p.setTrackedSleepTier(req.SandboxID, resp.Tier)
	p.recordObservedState(req.SandboxID, resp.State, nil, "", "lifecycle", now, true)
	return resp, nil
}

// ResumeSandboxVerified resumes a sandbox pinning the expected filesystem
// generation. The response is returned for Zone 1 to classify (the client checks
// shape only); a non-running response is an error. Typed STATE_LOST,
// STATE_CORRUPT, and STATE_UNCLEAN errors are returned unchanged.
func (p *Provider) ResumeSandboxVerified(ctx context.Context, req sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
	if err := p.checkHealthy(); err != nil {
		return sandboxdriver.ResumeSandboxResp{}, err
	}
	p.mu.RLock()
	cli := p.client
	p.mu.RUnlock()
	resp, err := cli.ResumeSandboxWith(ctx, req)
	if err != nil {
		return sandboxdriver.ResumeSandboxResp{}, err
	}
	now := time.Now().UTC()
	if resp.State != sandboxdriver.StateRunning {
		errMsg := fmt.Sprintf("malformed resume state %q for sandbox %q (expected %q)", resp.State, req.SandboxID, sandboxdriver.StateRunning)
		p.recordObservedState(req.SandboxID, sandboxdriver.StateUnknown, nil, errMsg, "lifecycle", now, true)
		return sandboxdriver.ResumeSandboxResp{}, errors.New(errMsg)
	}
	p.setTrackedSleepTier(req.SandboxID, "")
	p.recordObservedState(req.SandboxID, resp.State, nil, "", "lifecycle", now, true)
	return resp, nil
}

// PollStatus queries sandbox.status as the Zone 1 supervisor of record.
// Whenever status cannot be read (RPC error, timeout, malformed state, or driver loss),
// it records and emits StateUnknown ("unknown") — NEVER "running".
func (p *Provider) PollStatus(ctx context.Context, sandboxID string) (StateEvent, error) {
	return p.pollStatus(ctx, sandboxID, "", "")
}

// PollStatusWithProfile queries sandbox.status while verifying live egress policy
// readback against egressProfile when non-empty.
func (p *Provider) PollStatusWithProfile(ctx context.Context, sandboxID, egressProfile string) (StateEvent, error) {
	return p.pollStatus(ctx, sandboxID, "", egressProfile)
}

func (p *Provider) pollStatus(ctx context.Context, sandboxID, remoteRef, egressProfile string) (StateEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC()

	p.mu.RLock()
	unhealthy := p.unhealthy || p.closed
	lerr := p.lostErr
	cli := p.client
	p.mu.RUnlock()

	if unhealthy || cli == nil || !cli.Alive() {
		if lerr == nil {
			lerr = ErrDriverLost
		}
		ev := StateEvent{
			SandboxID:  sandboxID,
			State:      sandboxdriver.StateUnknown,
			Detail:     lerr.Error(),
			Source:     "driver_lost",
			ObservedAt: now,
		}
		p.recordObservedState(sandboxID, sandboxdriver.StateUnknown, nil, ev.Detail, "driver_lost", now, true)
		return ev, lerr
	}

	pollCtx, cancel := context.WithTimeout(ctx, p.cfg.StatusTimeout)
	defer cancel()

	resp, err := cli.SandboxStatusWithProfile(pollCtx, sandboxID, remoteRef, egressProfile)
	if err != nil {
		isAttErr := hasMalformedAttestation(resp.Attestation)
		if isAttErr {
			err = fmt.Errorf("%v: %w", err, sandbox.ErrInsufficientIsolation)
		}
		ev := StateEvent{
			SandboxID:  sandboxID,
			State:      sandboxdriver.StateUnknown,
			Detail:     err.Error(),
			Source:     "poll",
			ObservedAt: time.Now().UTC(),
		}
		if isAttErr {
			p.recordAttestationFailure(sandboxID, ev.Detail, ev.ObservedAt)
		} else {
			p.recordObservedState(sandboxID, sandboxdriver.StateUnknown, nil, ev.Detail, "poll", ev.ObservedAt, true)
		}
		return ev, err
	}

	if !sandboxdriver.IsValidState(resp.State) {
		malErr := fmt.Errorf("malformed remote sandbox state %q for %q", resp.State, sandboxID)
		ev := StateEvent{
			SandboxID:  sandboxID,
			State:      sandboxdriver.StateUnknown,
			Detail:     malErr.Error(),
			Source:     "poll",
			ObservedAt: time.Now().UTC(),
		}
		p.recordObservedState(sandboxID, sandboxdriver.StateUnknown, nil, ev.Detail, "poll", ev.ObservedAt, true)
		return ev, malErr
	}

	obsAt := resp.ObservedAt
	if obsAt.IsZero() {
		obsAt = time.Now().UTC()
	}

	reqMinRank, _ := sandbox.IsolationRank(p.cfg.MinIsolation)
	realizedRank := reqMinRank
	p.mu.RLock()
	if ts, ok := p.sandboxes[sandboxID]; ok {
		if ts.requiredMinRank > reqMinRank {
			reqMinRank = ts.requiredMinRank
		}
		if ts.realizedRank > realizedRank {
			realizedRank = ts.realizedRank
		}
	}
	p.mu.RUnlock()

	if p.cfg.RequireAttestationSource != "" && resp.State == sandboxdriver.StateRunning && resp.Attestation == nil {
		attErr := fmt.Errorf("remote sandbox %q running status omitted required attestation (%q): %w",
			sandboxID, p.cfg.RequireAttestationSource, sandbox.ErrInsufficientIsolation)
		ev := StateEvent{
			SandboxID:  sandboxID,
			State:      sandboxdriver.StateUnknown,
			Detail:     attErr.Error(),
			Source:     "poll",
			ObservedAt: obsAt,
		}
		p.recordAttestationFailure(sandboxID, ev.Detail, obsAt)
		return ev, attErr
	}

	if resp.Attestation != nil {
		if !attestationSatisfies(resp.Attestation, p.cfg.RequireAttestationSource) {
			attErr := fmt.Errorf("remote sandbox %q status attestation source %q does not satisfy required %q: %w",
				sandboxID, resp.Attestation.Source, p.cfg.RequireAttestationSource, sandbox.ErrInsufficientIsolation)
			ev := StateEvent{
				SandboxID:  sandboxID,
				State:      sandboxdriver.StateUnknown,
				Detail:     attErr.Error(),
				Source:     "poll",
				ObservedAt: obsAt,
			}
			p.recordAttestationFailure(sandboxID, ev.Detail, obsAt)
			return ev, attErr
		}
		if err := validateAttestationTier(resp.Attestation, reqMinRank, realizedRank); err != nil {
			attErr := fmt.Errorf("remote sandbox %q status %w", sandboxID, err)
			ev := StateEvent{
				SandboxID:  sandboxID,
				State:      sandboxdriver.StateUnknown,
				Detail:     attErr.Error(),
				Source:     "poll",
				ObservedAt: obsAt,
			}
			p.recordAttestationFailure(sandboxID, ev.Detail, obsAt)
			return ev, attErr
		}
	}

	egressMismatch := resp.EffectiveEgress != nil && resp.EffectiveEgress.Mismatch
	p.mu.Lock()
	if ts, ok := p.sandboxes[sandboxID]; ok {
		if resp.Attestation != nil {
			ts.instance.Attestation = cloneAttestation(resp.Attestation)
			ts.instance.PolicyRecord.AttestationSource = resp.Attestation.Source
			ts.attestationFailed = false
		} else if p.cfg.RequireAttestationSource == "" {
			ts.attestationFailed = false
		}
		if resp.EffectiveEgress != nil {
			ts.instance.EffectiveEgress = cloneEffectiveEgress(resp.EffectiveEgress)
		}
		if resp.State == sandboxdriver.StateSuspended {
			ts.suspended = true
			if resp.SleepTier != "" {
				ts.instance.SleepTier = resp.SleepTier
			}
		} else if resp.State == sandboxdriver.StateRunning && !egressMismatch {
			ts.suspended = false
			ts.instance.SleepTier = ""
		}
	}
	p.mu.Unlock()

	ev := StateEvent{
		SandboxID:       sandboxID,
		State:           resp.State,
		ExitCode:        resp.ExitCode,
		Detail:          resp.Detail,
		Source:          "poll",
		ObservedAt:      obsAt,
		EffectiveEgress: cloneEffectiveEgress(resp.EffectiveEgress),

		SleepTier:              resp.SleepTier,
		FilesystemGenerationID: resp.FilesystemGenerationID,
		HeldMemoryBytes:        resp.HeldMemoryBytes,
		HeldDiskBytes:          resp.HeldDiskBytes,
		PlacementKey:           resp.PlacementKey,

		DemotionState:      resp.DemotionState,
		DemotionTargetTier: resp.DemotionTargetTier,
		DemotionStartedAt:  resp.DemotionStartedAt,
	}
	obsState := resp.State
	if egressMismatch && obsState == sandboxdriver.StateRunning {
		obsState = sandboxdriver.StateUnknown
	}
	p.recordObservedState(sandboxID, obsState, resp.ExitCode, resp.Detail, "poll", obsAt, false)
	return ev, nil
}

func cloneEffectiveEgress(e *sandboxdriver.EffectiveEgress) *sandboxdriver.EffectiveEgress {
	if e == nil {
		return nil
	}
	cp := *e
	if e.PolicyRefs != nil {
		cp.PolicyRefs = make([]string, len(e.PolicyRefs))
		copy(cp.PolicyRefs, e.PolicyRefs)
	}
	return &cp
}

// SandboxState returns the Zone 1 supervisor's latest authoritative state for sandboxID.
// Returns StateUnknown if the provider is unhealthy or the sandbox is not known.
func (p *Provider) SandboxState(sandboxID string) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.unhealthy || p.closed {
		return sandboxdriver.StateUnknown
	}
	ts, ok := p.sandboxes[sandboxID]
	if !ok {
		return sandboxdriver.StateUnknown
	}
	return ts.instance.State
}

// SubscribeState subscribes to authoritative Zone 1 state observations for sandboxID
// (or all sandboxes when sandboxID is empty).
func (p *Provider) SubscribeState(sandboxID string) (<-chan StateEvent, func()) {
	ch := make(chan StateEvent, 64)
	sub := &stateSub{
		sandboxID: strings.TrimSpace(sandboxID),
		ch:        ch,
	}
	p.mu.Lock()
	p.nextSubID++
	id := p.nextSubID
	p.subs[id] = sub
	p.mu.Unlock()

	unsub := func() {
		p.mu.Lock()
		delete(p.subs, id)
		p.mu.Unlock()
	}
	return ch, unsub
}

// Executor returns a Contract C2 RemoteExecutor bound to sandboxID.
func (p *Provider) Executor(sandboxID string) (*executor.RemoteExecutor, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if err := p.checkHealthy(); err != nil {
		return nil, err
	}
	if err := p.checkSuspendedRPCAllowed(sandboxID, "executor", "", false); err != nil {
		return nil, err
	}
	p.mu.RLock()
	cli := p.client
	ts, exists := p.sandboxes[sandboxID]
	var gatewayCAPath string
	if exists && ts != nil && ts.instance.EffectiveEgress != nil {
		gatewayCAPath = strings.TrimSpace(ts.instance.EffectiveEgress.GatewayCAPath)
	}
	p.mu.RUnlock()
	if !exists {
		return nil, fmt.Errorf("%w: sandbox %q", ErrSandboxNotFound, sandboxID)
	}
	opts := []executor.RemoteExecutorOption{
		executor.WithBeforeRPCCheck(func(method string) error {
			return p.checkSuspendedRPCAllowed(sandboxID, method, "", false)
		}),
	}
	if gatewayCAPath != "" {
		opts = append(opts, executor.WithGatewayCAPath(gatewayCAPath))
	}
	return executor.NewRemoteExecutor(cli, sandboxID, opts...)
}

// Launch implements sandbox.Provider.Launch by provisioning a remote sandbox that
// meets spec.MinIsolation fail-closed and running argv inside it via C2 Exec.
func (p *Provider) Launch(ctx context.Context, spec sandbox.LaunchSpec, argv []string) (sandbox.Handle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, fmt.Errorf("remote sandbox launch requires non-empty argv: %w", sandbox.ErrInvalidSpec)
	}

	reqMin, err := p.effectiveMinIsolation(spec.MinIsolation)
	if err != nil {
		return nil, err
	}

	sb, err := p.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: reqMin,
		WorkDir:      spec.WorkDir,
		ROPaths:      append([]string(nil), spec.ROPaths...),
		DeniedPaths:  append([]string(nil), spec.DeniedPaths...),
		Limits: sandboxdriver.ResourceLimits{
			MaxPIDs:           spec.Limits.MaxPIDs,
			MaxMemoryBytes:    spec.Limits.MaxMemoryBytes,
			MaxCPUPercent:     spec.Limits.MaxCPUPercent,
			MaxFileSizeBytes:  spec.Limits.MaxFileSizeBytes,
			MaxWorkspaceBytes: spec.Limits.MaxWorkspaceBytes,
			TmpfsSizeBytes:    spec.Limits.TmpfsSizeBytes,
		},
		Network: sandboxdriver.NetworkConfig{
			BlockDirectEgress:         spec.Network.BlockDirectEgress,
			BlockHostLoopback:         spec.Network.BlockHostLoopback,
			EgressProfile:             spec.Network.EgressProfile,
			AllowedDomains:            append([]string(nil), spec.Network.VirtualHosts...),
			DelegateEgressCredentials: spec.Network.DelegateEgressCredentials,
		},
		Env: spec.Env,
	})
	if err != nil {
		return nil, err
	}

	ex, err := p.Executor(sb.SandboxID)
	if err != nil {
		if derr := p.DestroySandbox(context.Background(), sb.SandboxID); derr != nil && !errors.Is(derr, ErrSandboxNotFound) {
			return nil, fmt.Errorf("%w (cleanup destroy sandbox %q failed: %v)", err, sb.SandboxID, derr)
		}
		return nil, err
	}

	var stdinBytes []byte
	if spec.Stdin != nil {
		stdinBytes, err = io.ReadAll(spec.Stdin)
		if err != nil {
			if derr := p.DestroySandbox(context.Background(), sb.SandboxID); derr != nil && !errors.Is(derr, ErrSandboxNotFound) {
				return nil, fmt.Errorf("read launch stdin: %w (cleanup destroy sandbox %q failed: %v)", err, sb.SandboxID, derr)
			}
			return nil, fmt.Errorf("read launch stdin: %w", err)
		}
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	h := &remoteHandle{
		provider:  p,
		sandboxID: sb.SandboxID,
		startedAt: time.Now(),
		runCancel: runCancel,
		done:      make(chan struct{}),
	}

	go func() {
		defer close(h.done)
		execResp, eerr := ex.Exec(runCtx, executor.ExecReq{
			Argv:  append([]string(nil), argv...),
			Env:   spec.Env,
			Stdin: stdinBytes,
		})
		res := sandbox.ExecResult{
			ExitCode: execResp.ExitCode,
			Stdout:   execResp.Stdout,
			Stderr:   execResp.Stderr,
			Duration: execResp.Duration,
		}
		if res.Duration == 0 {
			res.Duration = time.Since(h.startedAt)
		}
		if spec.Stdout != nil && execResp.Stdout != "" {
			_, _ = io.Copy(spec.Stdout, bytes.NewBufferString(execResp.Stdout))
			res.Stdout = ""
		}
		if spec.Stderr != nil && execResp.Stderr != "" {
			_, _ = io.Copy(spec.Stderr, bytes.NewBufferString(execResp.Stderr))
			res.Stderr = ""
		}
		h.mu.Lock()
		h.result = res
		h.waitErr = eerr
		h.mu.Unlock()
		// Automatically tear down the ephemeral remote sandbox on command exit
		// so standard Launch -> Wait callers never leak live sandboxes or pollers.
		destroyCtx, destroyCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = h.destroyOnce(destroyCtx)
		destroyCancel()
	}()

	return h, nil
}

// Close tears down all active sandboxes, stops all Zone 1 pollers, and closes
// the backing driver subprocess cleanly.
func (p *Provider) Close() error {
	var retErr error
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		unsubState := p.unsubState
		unsubLost := p.unsubLost
		cli := p.client
		tracked := make([]*trackedSandbox, 0, len(p.sandboxes))
		for _, ts := range p.sandboxes {
			tracked = append(tracked, ts)
		}
		p.sandboxes = make(map[string]*trackedSandbox)
		p.mu.Unlock()

		for _, ts := range tracked {
			if ts.pollCancel != nil {
				ts.pollCancel()
			}
		}
		for _, ts := range tracked {
			if ts.pollDone != nil {
				<-ts.pollDone
			}
		}
		if cli != nil && cli.Alive() {
			dCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			for _, ts := range tracked {
				if ts == nil {
					continue
				}
				id := ts.instance.SandboxID
				ref := ts.instance.RemoteRef
				if _, derr := cli.DestroySandboxWithRef(dCtx, id, ref); derr != nil && !errors.Is(derr, sandboxdriver.ErrNotFound) {
					fmt.Fprintf(os.Stderr, "yoke: WARNING: provider close failed to destroy remote sandbox %q: %v\n", id, derr)
				}
			}
			cancel()
		}
		if unsubState != nil {
			unsubState()
		}
		if unsubLost != nil {
			unsubLost()
		}
		if cli != nil {
			retErr = cli.Close()
		}
	})
	return retErr
}

func (p *Provider) effectiveMinIsolation(requested string) (string, error) {
	baseRank, _ := sandbox.IsolationRank(p.cfg.MinIsolation)
	reqIso := strings.ToUpper(strings.TrimSpace(requested))
	if reqIso == "" {
		return p.cfg.MinIsolation, nil
	}
	reqRank, ok := sandbox.IsolationRank(reqIso)
	if !ok {
		return "", fmt.Errorf("invalid min_isolation %q: %w", requested, sandbox.ErrInvalidSpec)
	}
	if reqRank > baseRank {
		return reqIso, nil
	}
	return p.cfg.MinIsolation, nil
}

func (p *Provider) checkHealthyIfConnected() error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return fmt.Errorf("%w: provider closed", ErrDriverLost)
	}
	if p.unhealthy {
		if p.lostErr != nil {
			return p.lostErr
		}
		return ErrDriverLost
	}
	if p.connected && (p.client == nil || !p.client.Alive()) {
		if p.client != nil && p.client.Err() != nil {
			return p.client.Err()
		}
		return ErrDriverLost
	}
	return nil
}

func (p *Provider) checkHealthy() error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return fmt.Errorf("%w: provider closed", ErrDriverLost)
	}
	if p.unhealthy {
		if p.lostErr != nil {
			return p.lostErr
		}
		return ErrDriverLost
	}
	if !p.connected || p.client == nil || !p.client.Alive() {
		if p.client != nil && p.client.Err() != nil {
			return p.client.Err()
		}
		return ErrDriverLost
	}
	return nil
}

func (p *Provider) driverLostErr() error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.lostErr != nil {
		return p.lostErr
	}
	if p.client != nil && p.client.Err() != nil {
		return p.client.Err()
	}
	return ErrDriverLost
}

func (p *Provider) pollLoop(ctx context.Context, sandboxID string, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(p.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.mu.RLock()
			ts, ok := p.sandboxes[sandboxID]
			unhealthy := p.unhealthy || p.closed
			var recentPush bool
			if ok && p.cfg.RequireAttestationSource == "" && !ts.attestationFailed &&
				!ts.lastPushAt.IsZero() && time.Since(ts.lastPushAt) < p.cfg.PollInterval {
				recentPush = true
			}
			p.mu.RUnlock()
			if !ok || unhealthy {
				return
			}
			if recentPush {
				continue
			}
			_, _ = p.PollStatus(ctx, sandboxID)
		}
	}
}

func (p *Provider) handlePushState(n sandboxdriver.SandboxStateNotif) {
	obsAt := n.ObservedAt
	if obsAt.IsZero() {
		obsAt = time.Now().UTC()
	}
	state := n.State
	detail := n.Detail
	if !sandboxdriver.IsValidState(state) {
		detail = fmt.Sprintf("malformed push state %q", n.State)
		state = sandboxdriver.StateUnknown
	}
	p.mu.Lock()
	ts, ok := p.sandboxes[n.SandboxID]
	if !ok {
		p.mu.Unlock()
		return
	}
	if ts.attestationFailed && (state == sandboxdriver.StateRunning || state == sandboxdriver.StateSuspended) {
		p.mu.Unlock()
		return
	}
	if !ts.attestationFailed {
		ts.lastPushAt = time.Now()
	}
	shouldEmit := state == sandboxdriver.StateUnknown
	// A demotion announcement carries the same state (suspended) as the suspend it
	// follows; it must still reach subscribers (in_progress, then committed).
	if state == sandboxdriver.StateSuspended && (n.DemotionState != "" || n.Reason != "") {
		shouldEmit = true
	}
	ts.instance.State = state
	if state == sandboxdriver.StateSuspended {
		ts.suspended = true
		if n.SleepTier != "" {
			ts.instance.SleepTier = n.SleepTier
		}
	} else if state == sandboxdriver.StateRunning {
		ts.suspended = false
		ts.instance.SleepTier = ""
	}
	if ts.lastEmitted != state {
		ts.lastEmitted = state
		shouldEmit = true
	}
	p.mu.Unlock()
	if shouldEmit {
		p.emitState(StateEvent{
			SandboxID:  n.SandboxID,
			State:      state,
			ExitCode:   n.ExitCode,
			Detail:     detail,
			Source:     "push",
			ObservedAt: obsAt,

			SleepTier:              n.SleepTier,
			FilesystemGenerationID: n.FilesystemGenerationID,
			HeldMemoryBytes:        n.HeldMemoryBytes,
			HeldDiskBytes:          n.HeldDiskBytes,
			PlacementKey:           n.PlacementKey,

			Reason:             n.Reason,
			DemotionState:      n.DemotionState,
			DemotionTargetTier: n.DemotionTargetTier,
			DemotionStartedAt:  n.DemotionStartedAt,
		})
	}
}

func (p *Provider) recordAttestationFailure(sandboxID, detail string, obsAt time.Time) {
	p.mu.Lock()
	if ts, ok := p.sandboxes[sandboxID]; ok {
		ts.attestationFailed = true
		ts.instance.State = sandboxdriver.StateUnknown
		ts.lastEmitted = sandboxdriver.StateUnknown
	}
	p.mu.Unlock()

	p.emitState(StateEvent{
		SandboxID:  sandboxID,
		State:      sandboxdriver.StateUnknown,
		Detail:     detail,
		Source:     "poll",
		ObservedAt: obsAt,
	})
}

func (p *Provider) handleDriverLostForClient(lostCli *sandboxdriver.Client, err error) {
	now := time.Now().UTC()
	if err == nil {
		err = ErrDriverLost
	}
	p.mu.Lock()
	if p.closed || (lostCli != nil && p.client != lostCli) {
		p.mu.Unlock()
		return
	}
	p.unhealthy = true
	p.lostErr = err
	ids := make([]string, 0, len(p.sandboxes))
	for id, ts := range p.sandboxes {
		ts.instance.State = sandboxdriver.StateUnknown
		ts.lastEmitted = sandboxdriver.StateUnknown
		ids = append(ids, id)
	}
	p.mu.Unlock()

	if len(ids) == 0 {
		p.emitState(StateEvent{
			SandboxID:  "",
			State:      sandboxdriver.StateUnknown,
			Detail:     err.Error(),
			Source:     "driver_lost",
			ObservedAt: now,
		})
		return
	}
	for _, id := range ids {
		p.emitState(StateEvent{
			SandboxID:  id,
			State:      sandboxdriver.StateUnknown,
			Detail:     err.Error(),
			Source:     "driver_lost",
			ObservedAt: now,
		})
	}
}

func (p *Provider) recordObservedState(sandboxID, state string, exitCode *int, detail, source string, obsAt time.Time, forceEmit bool) {
	p.mu.Lock()
	shouldEmit := forceEmit
	if ts, ok := p.sandboxes[sandboxID]; ok {
		ts.instance.State = state
		switch state {
		case sandboxdriver.StateSuspended:
			ts.suspended = true
		case sandboxdriver.StateRunning:
			ts.suspended = false
		}
		if ts.lastEmitted != state {
			ts.lastEmitted = state
			shouldEmit = true
		}
	}
	p.mu.Unlock()

	if shouldEmit {
		p.emitState(StateEvent{
			SandboxID:  sandboxID,
			State:      state,
			ExitCode:   exitCode,
			Detail:     detail,
			Source:     source,
			ObservedAt: obsAt,
		})
	}
}

func (p *Provider) emitState(ev StateEvent) {
	p.mu.RLock()
	targets := make([]chan StateEvent, 0, len(p.subs))
	for _, s := range p.subs {
		if s.sandboxID == "" || s.sandboxID == ev.SandboxID {
			targets = append(targets, s.ch)
		}
	}
	p.mu.RUnlock()

	for _, ch := range targets {
		select {
		case ch <- ev:
		default:
		}
	}
}

type remoteHandle struct {
	provider  *Provider
	sandboxID string
	startedAt time.Time
	runCancel context.CancelFunc
	done      chan struct{}

	cleanupOnce sync.Once
	cleanupErr  error

	mu      sync.Mutex
	result  sandbox.ExecResult
	waitErr error
}

func (h *remoteHandle) destroyOnce(ctx context.Context) error {
	h.cleanupOnce.Do(func() {
		h.cleanupErr = h.provider.DestroySandbox(ctx, h.sandboxID)
	})
	return h.cleanupErr
}

func (h *remoteHandle) PID() int { return 0 }

func (h *remoteHandle) InspectProc() (sandbox.ProcReadback, error) {
	return sandbox.ProcReadback{}, fmt.Errorf("remote sandbox %q has no local /proc entry: %w", h.sandboxID, ErrNotSupported)
}

func (h *remoteHandle) Wait(ctx context.Context) (sandbox.ExecResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-h.done:
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.result, h.waitErr
	case <-ctx.Done():
		_ = h.Terminate(context.Background())
		return sandbox.ExecResult{Duration: time.Since(h.startedAt)}, ctx.Err()
	}
}

func (h *remoteHandle) Sleep(ctx context.Context) error {
	if err := h.provider.SuspendSandbox(ctx, h.sandboxID); err == nil {
		return nil
	} else if !errors.Is(err, ErrNotSupported) {
		return err
	}
	return h.Terminate(ctx)
}

func (h *remoteHandle) Terminate(ctx context.Context) error {
	h.runCancel()
	err := h.destroyOnce(ctx)
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
	}
	return err
}
