// Package fakedriver provides a self-contained, vendor-neutral fake sandbox
// driver implementing yoke.sandbox.driver/v1 over stdio JSON-RPC 2.0.
//
// Each sandbox is backed by an isolated temporary workspace directory with real
// os/exec command execution, real file/bundle upload and download, pipe-backed
// PTY streaming, keepalive support, secret environment scrubbing, and
// deterministic fault-injection flags for CI and conformance testing.
package fakedriver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	defaultReadLimitBytes       = 16 * 1024 * 1024
	defaultMaxEditBytes         = 32 * 1024 * 1024
	defaultExecMaxOutBytes      = 1 * 1024 * 1024
	defaultDownloadMaxBytes     = 64 * 1024 * 1024
	defaultStreamReplayCapacity = 256
)

// Config configures a fake sandbox driver instance.
type Config struct {
	RootDir                         string
	DriverName                      string
	DriverVersion                   string
	IsolationLevels                 []string
	ReportedIsolation               string // Optional override for sandbox.create realized_isolation (fault testing).
	EffectiveUID                    *int   // Optional guest UID reported in sandbox.create effective_uid (nil = not reported).
	KeepaliveIntervalSec            int
	SupportSuspendResume            bool
	SupportPushState                bool
	AttestationSource               string              // Optional attestation source ("", "driver_probe", "control_plane", or fault value).
	FaultStatusAttestationSource    string              // Optional override for sandbox.status attestation source (fault/downgrade testing).
	PathPolicy                      string              // Informational capabilities.path_policy ("none", "ro_mounts", "enforced", or fault value).
	DisableStreamResume             bool                // Disable stream_resume capability (omits stream_id/seq; rejects stream.attach with -32002).
	StreamReplayCapacity            int                 // Bounded per-PTY monotonic-seq replay ring buffer capacity (default 256).
	DisableNamedEgressProfiles      bool                // Disable named_egress_profiles capability (rejects non-empty egress_profile with -32002).
	DisableGitWorkspace             bool                // Advertise git_workspace=false and reject as_git_bundle/include_git_internals with -32002).
	OmitGitWorkspaceCapability      bool                // Omit capabilities.git_workspace (nil) to simulate legacy v1 drivers.
	DisableManifest                 bool                // Disable manifest capability (rejects fs.manifest with -32002; exercises fallback to full fs.download).
	DisableSandboxList              bool                // Disable sandbox_list capability (rejects sandbox.list with -32002).
	DisableProcSpawn                bool                // Disable proc_spawn capability (rejects proc.* with -32002).
	EnableEgressCredentialInjection bool                // Advertise egress_credential_injection=true and accept delegate_egress_credentials=true.
	EgressProfiles                  map[string][]string // Optional named egress profile -> policy refs map.
	GatewayCAPath                   string              // Optional gateway CA bundle path reported in EffectiveEgress.GatewayCAPath.
	RunID                           string              // Optional driver run ID attached as yoke-driver-run label and reported in handshake.
	RunIDOrigin                     string              // Optional override for DriverRunIDOrigin ("generated" or "configured"); defaults from whether RunID was empty.
	Now                             func() time.Time

	// Fault injection controls for testing fail-closed Zone 1 supervision.
	FaultStatusError            bool
	FaultStatusMalformed        bool
	FaultStatusUnknown          bool
	FaultDestroyError           bool
	FaultDestroyErrorCount      int
	FaultUploadError            bool
	FaultEgressReadbackMismatch bool
	FaultEgressReadbackRefs     []string
	FaultStatusEgressMismatch   bool
	FaultResumeEgressMismatch   bool
	FaultCrashAfterCalls        int
	FaultCrashOnMethod          string
	FaultProtocolVersion        string
	FaultExecDelayMS            int
	CrashFunc                   func() // Defaults to os.Exit(137).

	// Sleep tiers (opt-in; see sleep.go). With SleepTiers empty the fake keeps its
	// original tier-less suspend and resume, and every field below must be zero
	// (SleepClockResync and SleepDemotionFence are ignored).
	SleepTiers               []string                 // Tiers advertised and served: "hot", "warm" and/or "cold".
	SleepPlacementKeys       int                      // Simulated placements, assigned round-robin; 0 reports none.
	SleepMemoryBytes         int64                    // Simulated guest memory; hot reports it as held_memory_bytes, warm adds it to held_disk_bytes.
	SleepResumeLatency       map[string]time.Duration // Per-tier deterministic sleep inside resume.
	SleepSuspendLatency      map[string]time.Duration // Per-tier deterministic sleep inside suspend and demotion.
	SleepDemoteWithoutResume bool                     // Advertise and accept demotion of a suspended sandbox.
	SleepDemotionFence       bool                     // Advertise demotion_fence (DefaultConfig sets true).
	SleepFSCKRecovery        bool                     // Advertise and honour allow_fsck_recovery.
	SleepClockResync         bool                     // Advertise clock_resync (DefaultConfig sets true).
	SleepFaultDir            string                   // One-shot fault files: <dir>/<sandbox_id>.json.
	SleepStateDir            string                   // Sleep journal directory; defaults to the root dir.
	SleepDemoteResumePolicy  string                   // Resume during an in-progress demotion: "wait" (default) or "lost".
	SleepWarmNodeLoss        string                   // Behaviour of warm_node_power_off: "lost" (default) or "announce-cold".
	SleepSimulatedElapsed    time.Duration            // Simulated elapsed wall time added to each suspend for virtual guest clock testing.
	SleepHotLimit            int                      // A hot suspend is refused with LimitExceeded while this many sandboxes are held hot (0 = no limit).

	// Negative mutations for conformance: each breaks one sleep rule on purpose.
	FaultSubstituteTier                  bool // Suspend enters and reports a tier other than the one requested.
	FaultReuseGeneration                 bool // A mint answers the previous generation again.
	FaultSilentFreshSandbox              bool // Resume of lost state answers running with an empty sandbox.
	FaultRepairWithoutOptIn              bool // An unclean resume repairs without allow_fsck_recovery.
	FaultDestroyKeepsGeneration          bool // Destroy leaves the sleep journal and durable disk behind.
	FaultDemoteIgnoresExpectedGeneration bool // Suspend ignores expected_filesystem_generation_id and suspends even if running or mismatched.
	FaultWarmMultiRestore                bool // Allow a consumed warm generation to be restored more than once.
	FaultSkipClockStep                   bool // Skip stepping the virtual guest clock on resume while still answering clock_resynced=true.

	// RequestLogPath, when set, appends one JSON line per sandbox RPC request
	// received ({"method":..., "params":...}, with bulk file/stream payloads
	// elided) before the request is handled. Test helper for asserting exactly
	// what Zone 1 sent.
	RequestLogPath string
}

func defaultEgressProfiles() map[string][]string {
	return map[string][]string{
		"offline":         {},
		"restricted":      {"policy-restricted@1"},
		"git-pr":          {"policy-git-pr@1"},
		"github-pr":       {"policy-github-pr@1"},
		"dev-cluster":     {"policy-dev-cluster@1"},
		"package-install": {"policy-package-install@1"},
	}
}

// DefaultConfig returns standard defaults for a conformant I3/I4 fake driver.
func DefaultConfig() Config {
	return Config{
		DriverName:           "fakedriver",
		DriverVersion:        "1.0.0",
		IsolationLevels:      []string{"I3", "I4"},
		KeepaliveIntervalSec: 60,
		SupportSuspendResume: true,
		SupportPushState:     true,
		PathPolicy:           sandboxdriver.PathPolicyNone,
		StreamReplayCapacity: defaultStreamReplayCapacity,
		EgressProfiles:       defaultEgressProfiles(),
		SleepClockResync:     true,
		SleepDemotionFence:   true,
	}
}

type streamEvent struct {
	seq    uint64
	output *sandboxdriver.PTYOutputNotif
	exit   *sandboxdriver.PTYExitNotif
}

type fakePTY struct {
	id        string
	streamID  string
	sandboxID string
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	mu        sync.Mutex
	cols      int
	rows      int
	closed    bool
	done      chan struct{}

	streamMu      sync.Mutex
	streamEnabled bool
	streamNotify  sandboxdriver.Notifier
	replayCap     int
	replayBuf     []streamEvent
	lastSeq       uint64
	earliestSeq   uint64
	exited        bool
	exitCode      int
}

type fakeSandbox struct {
	id                        string
	remoteRef                 string
	realizedIsolation         string
	egressProfile             string
	effectivePolicyRefs       []string
	delegateEgressCredentials bool
	baseDir                   string
	workDir                   string
	homeDir                   string
	tmpDir                    string
	env                       map[string]string
	labels                    map[string]string
	createdAt                 time.Time
	notify                    sandboxdriver.Notifier

	mu                 sync.Mutex
	state              string
	omitEgressOnStatus bool
	ptys               map[string]*fakePTY
	streams            map[string]*fakePTY
	procs              map[string]*fakeProc
	sleep              sleepState
}

// Driver implements sandboxdriver.Handler using isolated local temp directories.
type Driver struct {
	cfg            Config
	rootDir        string
	ownedRootDir   bool
	callCount      atomic.Int64
	mu             sync.Mutex
	egressProfiles map[string][]string
	sandboxes      map[string]*fakeSandbox
	destroyed      map[string]bool
	closed         bool
	closeOnce      sync.Once

	// Sleep-tier state (sleep.go).
	baseCtx       context.Context
	baseCancel    context.CancelFunc
	wg            sync.WaitGroup
	faultMu       sync.Mutex
	placementNext int                    // guarded by mu
	lastNotify    sandboxdriver.Notifier // guarded by mu

	requestLogMu          sync.Mutex
	faultDestroyRemaining atomic.Int32
}

// logRequest appends one request to cfg.RequestLogPath (best effort).
func (d *Driver) logRequest(method string, params any) {
	p := strings.TrimSpace(d.cfg.RequestLogPath)
	if p == "" {
		return
	}
	line, err := json.Marshal(struct {
		Method string `json:"method"`
		Params any    `json:"params"`
	}{method, params})
	if err != nil {
		return
	}
	d.requestLogMu.Lock()
	defer d.requestLogMu.Unlock()
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
	_ = f.Sync()
	_ = f.Close()
}

var (
	_ sandboxdriver.Handler             = (*Driver)(nil)
	_ sandboxdriver.StreamResumeHandler = (*Driver)(nil)
	_ sandboxdriver.ManifestHandler     = (*Driver)(nil)
	_ sandboxdriver.SandboxListHandler  = (*Driver)(nil)
	_ sandboxdriver.ProcSpawnHandler    = (*Driver)(nil)
)

// New creates a new fake sandbox driver instance.
func New(cfg Config) (*Driver, error) {
	if cfg.DriverName == "" {
		cfg.DriverName = "fakedriver"
	}
	if cfg.DriverVersion == "" {
		cfg.DriverVersion = "1.0.0"
	}
	if len(cfg.IsolationLevels) == 0 {
		cfg.IsolationLevels = []string{"I3", "I4"}
	}
	if cfg.KeepaliveIntervalSec <= 0 {
		cfg.KeepaliveIntervalSec = 60
	}
	if cfg.StreamReplayCapacity <= 0 {
		cfg.StreamReplayCapacity = defaultStreamReplayCapacity
	}
	if strings.TrimSpace(cfg.RunID) == "" {
		cfg.RunID = "run-" + randomHex(8)
		if strings.TrimSpace(cfg.RunIDOrigin) == "" {
			cfg.RunIDOrigin = sandboxdriver.DriverRunIDOriginGenerated
		}
	} else if strings.TrimSpace(cfg.RunIDOrigin) == "" {
		cfg.RunIDOrigin = sandboxdriver.DriverRunIDOriginConfigured
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.EgressProfiles == nil && !cfg.DisableNamedEgressProfiles {
		cfg.EgressProfiles = defaultEgressProfiles()
	}
	if err := validateSleepConfig(&cfg); err != nil {
		return nil, err
	}
	root := strings.TrimSpace(cfg.RootDir)
	owned := false
	if root == "" {
		tmp, err := os.MkdirTemp("", "yoke-fakedriver-*")
		if err != nil {
			return nil, fmt.Errorf("create fakedriver root: %w", err)
		}
		root = tmp
		owned = true
	} else {
		abs, err := filepath.Abs(root)
		if err != nil {
			return nil, fmt.Errorf("resolve fakedriver root: %w", err)
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return nil, fmt.Errorf("mkdir fakedriver root: %w", err)
		}
		root = abs
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = filepath.Clean(resolved)
	}
	profiles := cloneProfileMap(cfg.EgressProfiles)
	baseCtx, baseCancel := context.WithCancel(context.Background())
	d := &Driver{
		cfg:            cfg,
		rootDir:        root,
		ownedRootDir:   owned,
		egressProfiles: profiles,
		sandboxes:      make(map[string]*fakeSandbox),
		destroyed:      make(map[string]bool),
		baseCtx:        baseCtx,
		baseCancel:     baseCancel,
	}
	if cfg.FaultDestroyErrorCount > 0 {
		d.faultDestroyRemaining.Store(int32(cfg.FaultDestroyErrorCount))
	}
	if d.sleepEnabled() {
		if err := d.loadSleepJournals(); err != nil {
			baseCancel()
			if owned {
				_ = os.RemoveAll(root)
			}
			return nil, fmt.Errorf("load sleep journals: %w", err)
		}
	}
	return d, nil
}

// NewServer wraps this Driver in a configured sandboxdriver.Server including any
// fault-injection dispatch hooks.
func (d *Driver) NewServer(opts ...sandboxdriver.ServerOption) *sandboxdriver.Server {
	allOpts := make([]sandboxdriver.ServerOption, 0, len(opts)+1)
	if d.cfg.FaultCrashAfterCalls > 0 || strings.TrimSpace(d.cfg.FaultCrashOnMethod) != "" {
		crashFn := d.cfg.CrashFunc
		if crashFn == nil {
			crashFn = func() { os.Exit(137) }
		}
		allOpts = append(allOpts, sandboxdriver.WithBeforeDispatch(func(method string) {
			n := d.callCount.Add(1)
			if d.cfg.FaultCrashOnMethod != "" && method == d.cfg.FaultCrashOnMethod {
				crashFn()
			}
			if d.cfg.FaultCrashAfterCalls > 0 && int(n) >= d.cfg.FaultCrashAfterCalls {
				crashFn()
			}
		}))
	}
	allOpts = append(allOpts, opts...)
	return sandboxdriver.NewServer(d, allOpts...)
}

// RunCLI parses fake-driver CLI flags and serves NDJSON JSON-RPC 2.0 on in/out.
func RunCLI(args []string, in io.Reader, out io.Writer, errOut io.Writer) error {
	cfg := DefaultConfig()
	fs := flag.NewFlagSet("yoke-fake-sandbox-driver", flag.ContinueOnError)
	if errOut != nil {
		fs.SetOutput(errOut)
	}
	isolationCSV := fs.String("isolation", "I3,I4", "Comma-separated supported isolation levels")
	reportedIso := fs.String("reported-isolation", "", "Override realized_isolation reported by sandbox.create")
	rootDir := fs.String("root", "", "Base directory for isolated sandbox temp dirs")
	name := fs.String("name", cfg.DriverName, "Reported driver name")
	version := fs.String("version", cfg.DriverVersion, "Reported driver version")
	keepaliveSec := fs.Int("keepalive-sec", cfg.KeepaliveIntervalSec, "Advertised keepalive interval seconds")
	noSuspend := fs.Bool("no-suspend", false, "Disable suspend/resume capability")
	noPushState := fs.Bool("no-push-state", false, "Disable sandbox.state push notifications")
	attestationSource := fs.String("attestation-source", "", "Attestation source reported on sandbox.create and sandbox.status (empty, driver_probe, control_plane, or fault value)")
	faultStatusAttestation := fs.String("fault-status-attestation-source", "", "Fault injection: override attestation source returned by sandbox.status")
	pathPolicy := fs.String("path-policy", sandboxdriver.PathPolicyNone, "Informational capabilities.path_policy value (none, ro_mounts, enforced)")
	disableStreamResume := fs.Bool("disable-stream-resume", false, "Disable stream_resume capability (omits stream_id/seq and rejects stream.attach with -32002)")
	streamReplayCap := fs.Int("stream-replay-capacity", defaultStreamReplayCapacity, "Bounded per-PTY replay buffer capacity for stream.attach")
	disableNamedEgress := fs.Bool("disable-named-egress-profiles", false, "Disable named_egress_profiles capability (rejects non-empty egress_profile with -32002)")
	disableGitWorkspace := fs.Bool("disable-git-workspace", false, "Advertise git_workspace=false and reject as_git_bundle/include_git_internals with -32002")
	omitGitWorkspace := fs.Bool("omit-git-workspace", false, "Omit capabilities.git_workspace (nil) to simulate legacy v1 drivers")
	disableManifest := fs.Bool("disable-manifest", false, "Disable manifest capability (rejects fs.manifest with -32002)")
	disableSandboxList := fs.Bool("disable-sandbox-list", false, "Disable sandbox_list capability (rejects sandbox.list with -32002)")
	disableProcSpawn := fs.Bool("disable-proc-spawn", false, "Disable proc_spawn capability (rejects proc.* with -32002)")
	runID := fs.String("run-id", "", "Optional driver run ID reported in handshake and attached as yoke-driver-run label")
	enableEgressCreds := fs.Bool("enable-egress-credential-injection", false, "Advertise egress_credential_injection=true and accept delegate_egress_credentials=true")
	egressProfilesRaw := fs.String("egress-profiles", "", "Optional named egress profile map (profile=ref[,ref...];...)")
	gatewayCAPath := fs.String("gateway-ca-path", "", "Optional gateway CA certificate bundle path reported in EffectiveEgress.GatewayCAPath")
	effectiveUID := fs.Int("effective-uid", -1, "Guest UID reported as effective_uid on sandbox.create (negative = not reported)")
	faultStatusErr := fs.Bool("fault-status-error", false, "Fault injection: return RPC error on sandbox.status")
	faultStatusMalformed := fs.Bool("fault-status-malformed", false, "Fault injection: return invalid state on sandbox.status")
	faultStatusUnknown := fs.Bool("fault-status-unknown", false, "Fault injection: return valid RPC success with state=unknown on sandbox.status")
	faultDestroyErr := fs.Bool("fault-destroy-error", false, "Fault injection: return RPC error on sandbox.destroy")
	faultDestroyCount := fs.Int("fault-destroy-count", 0, "Fault injection: fail the first N sandbox.destroy RPCs, then succeed")
	faultUploadErr := fs.Bool("fault-upload-error", false, "Fault injection: return RPC error on fs.upload")
	faultEgressReadback := fs.Bool("fault-egress-readback-mismatch", false, "Fault injection: simulate egress readback mismatch on sandbox.create")
	faultStatusEgress := fs.Bool("fault-status-egress-mismatch", false, "Fault injection: simulate egress policy mismatch on sandbox.status")
	faultResumeEgress := fs.Bool("fault-resume-egress-mismatch", false, "Fault injection: mutate effective egress policy refs on tier-less sandbox.resume")
	faultCrashAfter := fs.Int("fault-crash-after", 0, "Fault injection: exit abruptly after N RPC requests")
	faultCrashMethod := fs.String("fault-crash-on-method", "", "Fault injection: exit abruptly when receiving method")
	faultProtoVer := fs.String("fault-protocol-version", "", "Fault injection: return mismatched protocol_version in handshake")
	faultExecDelay := fs.Int("fault-exec-delay-ms", 0, "Fault injection: artificial delay in ms on exec.run")
	dumpEnvFile := fs.String("dump-env-file", "", "Test helper: write the driver process environment (os.Environ) to path on startup")
	sleepTiersCSV := fs.String("sleep-tiers", "", "Sleep tiers to advertise and serve (comma-separated hot,warm,cold); empty keeps the tier-less suspend")
	sleepPlacementKeys := fs.Int("sleep-placement-keys", 0, "Number of simulated placements assigned round-robin (0 reports no placement)")
	sleepMemoryBytes := fs.Int64("sleep-memory-bytes", 0, "Simulated guest memory per sandbox, reported by hot as held_memory_bytes and added by warm to held_disk_bytes")
	sleepResumeLatency := fs.String("sleep-resume-latency", "", "Per-tier simulated resume latency (for example hot=2ms,warm=50ms,cold=300ms)")
	sleepSuspendLatency := fs.String("sleep-suspend-latency", "", "Per-tier simulated suspend and demotion latency (for example hot=2ms,warm=50ms,cold=300ms)")
	sleepDemoteWithoutResume := fs.Bool("sleep-demote-without-resume", false, "Advertise and accept demotion of a suspended sandbox")
	sleepNoDemotionFence := fs.Bool("sleep-no-demotion-fence", false, "Do not advertise demotion_fence (simulates a pre-fence driver)")
	sleepFSCKRecovery := fs.Bool("sleep-fsck-recovery", false, "Advertise and honour allow_fsck_recovery")
	sleepNoClockResync := fs.Bool("sleep-no-clock-resync", false, "Do not advertise clock_resync")
	sleepFaultDir := fs.String("sleep-fault-dir", "", "Directory of one-shot sleep fault files (<sandbox_id>.json)")
	sleepStateDir := fs.String("sleep-state-dir", "", "Sleep journal directory (default: the --root directory)")
	sleepDemoteResumePolicy := fs.String("sleep-demote-resume-policy", "", "Resume during an in-progress demotion: wait (default) or lost")
	sleepWarmNodeLoss := fs.String("sleep-warm-node-loss", "", "Behaviour of warm_node_power_off: lost (default) or announce-cold")
	sleepSimulatedElapsed := fs.Duration("sleep-simulated-elapsed", 0, "Simulated elapsed wall time added to each suspend for virtual guest clock testing (for example 60s)")
	sleepHotLimit := fs.Int("sleep-hot-limit", 0, "Refuse a hot suspend with LimitExceeded while this many sandboxes are held hot (0 = no limit)")
	faultSubstituteTier := fs.Bool("fault-substitute-tier", false, "Fault injection: suspend enters and reports a tier other than the one requested")
	faultReuseGeneration := fs.Bool("fault-reuse-generation", false, "Fault injection: a new generation reuses the previous generation ID")
	faultSilentFresh := fs.Bool("fault-silent-fresh-sandbox", false, "Fault injection: resume of lost state answers running with an empty sandbox")
	faultRepairNoOptIn := fs.Bool("fault-repair-without-optin", false, "Fault injection: an unclean resume repairs without allow_fsck_recovery")
	faultDestroyKeepsGen := fs.Bool("fault-destroy-keeps-generation", false, "Fault injection: destroy leaves the sleep journal behind")
	faultDemoteIgnoresGen := fs.Bool("fault-demote-ignores-expected-generation", false, "Fault injection: sandbox.suspend ignores expected_filesystem_generation_id")
	faultWarmMultiRestore := fs.Bool("fault-warm-multi-restore", false, "Fault injection: allow a consumed warm generation to be restored more than once")
	faultSkipClockStep := fs.Bool("fault-skip-clock-step", false, "Fault injection: skip stepping the virtual guest clock on resume")
	requestLog := fs.String("request-log", "", "Test helper: append every sandbox RPC request as a JSON line to this file")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if dumpPath := strings.TrimSpace(*dumpEnvFile); dumpPath != "" {
		envLines := append([]string(nil), os.Environ()...)
		sort.Strings(envLines)
		content := strings.Join(envLines, "\n")
		if content != "" {
			content += "\n"
		}
		if err := os.WriteFile(dumpPath, []byte(content), 0o600); err != nil {
			return fmt.Errorf("write dump-env-file %q: %w", dumpPath, err)
		}
	}

	var levels []string
	for _, tok := range strings.Split(*isolationCSV, ",") {
		if t := strings.TrimSpace(tok); t != "" {
			levels = append(levels, t)
		}
	}
	if len(levels) > 0 {
		cfg.IsolationLevels = levels
	}
	cfg.ReportedIsolation = strings.TrimSpace(*reportedIso)
	cfg.RootDir = strings.TrimSpace(*rootDir)
	cfg.DriverName = strings.TrimSpace(*name)
	cfg.DriverVersion = strings.TrimSpace(*version)
	cfg.KeepaliveIntervalSec = *keepaliveSec
	cfg.SupportSuspendResume = !*noSuspend
	cfg.SupportPushState = !*noPushState
	cfg.AttestationSource = *attestationSource
	cfg.FaultStatusAttestationSource = *faultStatusAttestation
	cfg.PathPolicy = *pathPolicy
	cfg.DisableStreamResume = *disableStreamResume
	cfg.StreamReplayCapacity = *streamReplayCap
	cfg.DisableNamedEgressProfiles = *disableNamedEgress
	cfg.DisableGitWorkspace = *disableGitWorkspace
	cfg.OmitGitWorkspaceCapability = *omitGitWorkspace
	cfg.DisableManifest = *disableManifest
	cfg.DisableSandboxList = *disableSandboxList
	cfg.DisableProcSpawn = *disableProcSpawn
	cfg.RunID = strings.TrimSpace(*runID)
	cfg.EnableEgressCredentialInjection = *enableEgressCreds
	cfg.GatewayCAPath = strings.TrimSpace(*gatewayCAPath)
	if *effectiveUID >= 0 {
		uid := *effectiveUID
		cfg.EffectiveUID = &uid
	}
	if raw := strings.TrimSpace(*egressProfilesRaw); raw != "" {
		parsed, perr := parseFakeEgressProfiles(raw)
		if perr != nil {
			return perr
		}
		cfg.EgressProfiles = parsed
	}
	cfg.FaultStatusError = *faultStatusErr
	cfg.FaultStatusMalformed = *faultStatusMalformed
	cfg.FaultStatusUnknown = *faultStatusUnknown
	cfg.FaultDestroyError = *faultDestroyErr
	cfg.FaultDestroyErrorCount = *faultDestroyCount
	cfg.FaultUploadError = *faultUploadErr
	cfg.FaultEgressReadbackMismatch = *faultEgressReadback
	cfg.FaultStatusEgressMismatch = *faultStatusEgress
	cfg.FaultResumeEgressMismatch = *faultResumeEgress
	cfg.FaultCrashAfterCalls = *faultCrashAfter
	cfg.FaultCrashOnMethod = strings.TrimSpace(*faultCrashMethod)
	cfg.FaultProtocolVersion = strings.TrimSpace(*faultProtoVer)
	cfg.FaultExecDelayMS = *faultExecDelay
	for _, tok := range strings.Split(*sleepTiersCSV, ",") {
		if t := strings.TrimSpace(tok); t != "" {
			cfg.SleepTiers = append(cfg.SleepTiers, t)
		}
	}
	cfg.SleepPlacementKeys = *sleepPlacementKeys
	cfg.SleepMemoryBytes = *sleepMemoryBytes
	var latErr error
	if cfg.SleepResumeLatency, latErr = parseSleepLatencies(*sleepResumeLatency); latErr != nil {
		return fmt.Errorf("--sleep-resume-latency: %w", latErr)
	}
	if cfg.SleepSuspendLatency, latErr = parseSleepLatencies(*sleepSuspendLatency); latErr != nil {
		return fmt.Errorf("--sleep-suspend-latency: %w", latErr)
	}
	cfg.SleepDemoteWithoutResume = *sleepDemoteWithoutResume
	cfg.SleepDemotionFence = !*sleepNoDemotionFence
	cfg.SleepFSCKRecovery = *sleepFSCKRecovery
	cfg.SleepClockResync = !*sleepNoClockResync
	cfg.SleepFaultDir = strings.TrimSpace(*sleepFaultDir)
	cfg.SleepStateDir = strings.TrimSpace(*sleepStateDir)
	cfg.SleepDemoteResumePolicy = strings.TrimSpace(*sleepDemoteResumePolicy)
	cfg.SleepWarmNodeLoss = strings.TrimSpace(*sleepWarmNodeLoss)
	cfg.SleepSimulatedElapsed = *sleepSimulatedElapsed
	cfg.SleepHotLimit = *sleepHotLimit
	cfg.FaultSubstituteTier = *faultSubstituteTier
	cfg.FaultReuseGeneration = *faultReuseGeneration
	cfg.FaultSilentFreshSandbox = *faultSilentFresh
	cfg.FaultRepairWithoutOptIn = *faultRepairNoOptIn
	cfg.FaultDestroyKeepsGeneration = *faultDestroyKeepsGen
	cfg.FaultDemoteIgnoresExpectedGeneration = *faultDemoteIgnoresGen
	cfg.FaultWarmMultiRestore = *faultWarmMultiRestore
	cfg.FaultSkipClockStep = *faultSkipClockStep
	cfg.RequestLogPath = strings.TrimSpace(*requestLog)

	drv, err := New(cfg)
	if err != nil {
		return err
	}
	srv := drv.NewServer()
	return srv.Serve(context.Background(), in, out)
}

func (d *Driver) Handshake(_ context.Context, req sandboxdriver.HandshakeReq) (sandboxdriver.HandshakeResp, error) {
	if strings.TrimSpace(req.ProtocolVersion) != sandboxdriver.ProtocolVersion {
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("%w: client requested %q, driver supports %q",
			sandboxdriver.ErrUnsupportedVersion, req.ProtocolVersion, sandboxdriver.ProtocolVersion)
	}
	protoVer := sandboxdriver.ProtocolVersion
	if d.cfg.FaultProtocolVersion != "" {
		protoVer = d.cfg.FaultProtocolVersion
	}
	var gitWorkspace *bool
	if !d.cfg.OmitGitWorkspaceCapability {
		gitWorkspace = sandboxdriver.BoolPtr(!d.cfg.DisableGitWorkspace)
	}
	var profileNames []string
	if !d.cfg.DisableNamedEgressProfiles {
		profileNames = d.sortedEgressProfileNames()
	}
	return sandboxdriver.HandshakeResp{
		ProtocolVersion: protoVer,
		Name:            d.cfg.DriverName,
		DriverVersion:   d.cfg.DriverVersion,
		IsolationLevels: append([]string(nil), d.cfg.IsolationLevels...),
		Capabilities: sandboxdriver.Capabilities{
			Exec:                      true,
			Upload:                    true,
			Download:                  true,
			Manifest:                  !d.cfg.DisableManifest,
			SandboxList:               !d.cfg.DisableSandboxList,
			PTY:                       true,
			ProcSpawn:                 !d.cfg.DisableProcSpawn,
			SuspendResume:             d.cfg.SupportSuspendResume,
			PushState:                 d.cfg.SupportPushState,
			StreamResume:              !d.cfg.DisableStreamResume,
			NamedEgressProfiles:       !d.cfg.DisableNamedEgressProfiles,
			PathPolicy:                d.cfg.PathPolicy,
			GitWorkspace:              gitWorkspace,
			EgressCredentialInjection: d.cfg.EnableEgressCredentialInjection,
			SleepTiers:                d.sleepCapability(),
		},
		KeepaliveIntervalSec: d.cfg.KeepaliveIntervalSec,
		DriverRunID:          d.cfg.RunID,
		DriverRunIDOrigin:    d.cfg.RunIDOrigin,
		EgressProfiles:       profileNames,
	}, nil
}

func (d *Driver) CreateSandbox(_ context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	if err := sandboxdriver.ValidateEgressProfile(req.Network.EgressProfile); err != nil {
		return sandboxdriver.CreateSandboxResp{}, err
	}
	if req.Network.EgressProfile != "" && d.cfg.DisableNamedEgressProfiles {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: named_egress_profiles capability is disabled", sandboxdriver.ErrNotSupported)
	}
	if req.Network.DelegateEgressCredentials && !d.cfg.EnableEgressCredentialInjection {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: egress_credential_injection capability is disabled", sandboxdriver.ErrNotSupported)
	}
	if req.Network.DelegateEgressCredentials && req.Network.EgressProfile == "" {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: network.delegate_egress_credentials requires a non-empty network.egress_profile", sandboxdriver.ErrNotSupported)
	}

	var (
		hasProfile   bool
		wantRefs     []string
		readbackRefs []string
	)
	if req.Network.EgressProfile != "" {
		refs, ok, configured := d.resolveEgressProfile(req.Network.EgressProfile)
		if !ok {
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: unknown network.egress_profile %q (configured profiles: %s)",
				sandboxdriver.ErrNotSupported, req.Network.EgressProfile, strings.Join(configured, ", "))
		}
		hasProfile = true
		wantRefs = refs
		readbackRefs = cloneNonNilStrings(refs)
	}

	realized := strings.TrimSpace(d.cfg.ReportedIsolation)
	if realized == "" {
		maxIso, ok := sandboxdriver.MaxIsolationLevel(d.cfg.IsolationLevels)
		if !ok {
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: driver has no valid isolation levels", sandboxdriver.ErrInsufficientIsolation)
		}
		if reqMin := strings.TrimSpace(req.MinIsolation); reqMin != "" {
			reqRank, ok := sandboxdriver.IsolationRank(reqMin)
			if !ok {
				return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("invalid min_isolation %q", reqMin)
			}
			maxRank, _ := sandboxdriver.IsolationRank(maxIso)
			if maxRank < reqRank {
				return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: driver supports max %s, below requested %s",
					sandboxdriver.ErrInsufficientIsolation, maxIso, reqMin)
			}
		}
		realized = maxIso
	}

	sbID := strings.TrimSpace(req.SandboxID)
	if sbID == "" {
		sbID = "sb_" + randomHex(8)
	}
	if strings.ContainsAny(sbID, `/\`) || strings.Contains(sbID, "..") || strings.ContainsRune(sbID, 0) {
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("%w: invalid sandbox_id %q", sandboxdriver.ErrPathViolation, sbID)
	}

	d.mu.Lock()
	if _, exists := d.sandboxes[sbID]; exists {
		d.mu.Unlock()
		return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("sandbox %q already exists", sbID)
	}
	baseDir := filepath.Join(d.rootDir, sbID)
	workDir := filepath.Join(baseDir, "workspace")
	homeDir := filepath.Join(baseDir, "home")
	tmpDir := filepath.Join(baseDir, "tmp")
	for _, dir := range []string{workDir, homeDir, tmpDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			d.mu.Unlock()
			_ = os.RemoveAll(baseDir)
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("create sandbox dir: %w", err)
		}
	}

	if hasProfile {
		if d.cfg.FaultEgressReadbackMismatch {
			readbackRefs = []string{"tampered-policy@999"}
		} else if d.cfg.FaultEgressReadbackRefs != nil {
			readbackRefs = cloneNonNilStrings(d.cfg.FaultEgressReadbackRefs)
		}
		if !policyRefsMatch(wantRefs, readbackRefs) {
			d.mu.Unlock()
			_ = os.RemoveAll(baseDir)
			return sandboxdriver.CreateSandboxResp{}, fmt.Errorf("network egress fail-closed: profile %q requested external_access=%v, read back %v (sandbox destroyed)",
				req.Network.EgressProfile, wantRefs, readbackRefs)
		}
	}

	cleanEnv, _ := sandboxdriver.SanitizeSandboxEnv(req.Env)
	createdAt := d.cfg.Now().UTC()
	sbLabels := map[string]string{
		"yoke-driver":     "true",
		"yoke-driver-run": d.cfg.RunID,
		"yoke-sandbox-id": sbID,
	}
	for _, metaKey := range []string{"yoke-agent-id", "yoke-workspace-id", "yoke-env-id"} {
		if v := strings.TrimSpace(req.Labels[metaKey]); v != "" {
			sbLabels[metaKey] = v
		}
	}
	sb := &fakeSandbox{
		id:                        sbID,
		remoteRef:                 "remote://" + d.cfg.DriverName + "/" + sbID,
		realizedIsolation:         realized,
		egressProfile:             req.Network.EgressProfile,
		effectivePolicyRefs:       cloneNonNilStrings(readbackRefs),
		delegateEgressCredentials: req.Network.DelegateEgressCredentials,
		baseDir:                   baseDir,
		workDir:                   workDir,
		homeDir:                   homeDir,
		tmpDir:                    tmpDir,
		env:                       cleanEnv,
		labels:                    sbLabels,
		createdAt:                 createdAt,
		notify:                    notify,
		state:                     sandboxdriver.StateRunning,
		ptys:                      make(map[string]*fakePTY),
		streams:                   make(map[string]*fakePTY),
		procs:                     make(map[string]*fakeProc),
	}
	d.initSleep(sb)
	d.sandboxes[sbID] = sb
	d.lastNotify = notify
	delete(d.destroyed, sbID)
	d.mu.Unlock()

	if d.cfg.SupportPushState && notify != nil {
		_ = notify.NotifySandboxState(sandboxdriver.SandboxStateNotif{
			SandboxID:  sb.id,
			State:      sandboxdriver.StateRunning,
			ObservedAt: time.Now().UTC(),
		})
	}

	var att *sandboxdriver.Attestation
	if d.cfg.AttestationSource != "" {
		att = &sandboxdriver.Attestation{
			Source:      d.cfg.AttestationSource,
			Tier:        sb.realizedIsolation,
			Runtime:     d.cfg.DriverName,
			WorkloadRef: sb.remoteRef,
			VerifiedAt:  time.Now().UTC(),
		}
	}

	var effEgress *sandboxdriver.EffectiveEgress
	if hasProfile {
		effEgress = &sandboxdriver.EffectiveEgress{
			Profile:       sb.egressProfile,
			Mode:          "node_gateway",
			PolicyRefs:    cloneNonNilStrings(sb.effectivePolicyRefs),
			GatewayCAPath: strings.TrimSpace(d.cfg.GatewayCAPath),
		}
	}

	return sandboxdriver.CreateSandboxResp{
		SandboxID:         sb.id,
		RealizedIsolation: sb.realizedIsolation,
		State:             sandboxdriver.StateRunning,
		RemoteRef:         sb.remoteRef,
		WorkDir:           ".",
		Attestation:       att,
		EffectiveEgress:   effEgress,
		EffectiveUID:      cloneIntPtr(d.cfg.EffectiveUID),
	}, nil
}

// SandboxEgressProfile returns the recorded network.egress_profile for sandboxID.
func (d *Driver) SandboxEgressProfile(sandboxID string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	sb, ok := d.sandboxes[strings.TrimSpace(sandboxID)]
	if !ok {
		return "", false
	}
	return sb.egressProfile, true
}

// SandboxEffectivePolicyRefs returns the recorded effective egress policy refs for sandboxID.
func (d *Driver) SandboxEffectivePolicyRefs(sandboxID string) ([]string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	sb, ok := d.sandboxes[strings.TrimSpace(sandboxID)]
	if !ok {
		return nil, false
	}
	return cloneNonNilStrings(sb.effectivePolicyRefs), true
}

// SetEgressProfileRefs updates or removes a named egress profile mapping on the fake driver
// (primarily for testing reattach mismatch when a profile's refs change across daemon restart).
func (d *Driver) SetEgressProfileRefs(profile string, refs []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.egressProfiles == nil {
		d.egressProfiles = make(map[string][]string)
	}
	if refs == nil {
		delete(d.egressProfiles, profile)
		return
	}
	d.egressProfiles[profile] = cloneNonNilStrings(refs)
}

// ActiveSandboxCount returns the number of currently tracked sandboxes.
func (d *Driver) ActiveSandboxCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.sandboxes)
}

// SandboxDelegateEgressCredentials returns whether sandboxID requested delegated egress credentials.
func (d *Driver) SandboxDelegateEgressCredentials(sandboxID string) (bool, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	sb, ok := d.sandboxes[strings.TrimSpace(sandboxID)]
	if !ok {
		return false, false
	}
	return sb.delegateEgressCredentials, true
}

func (d *Driver) getSandbox(id string) (*fakeSandbox, bool, error) {
	id = strings.TrimSpace(id)
	d.mu.Lock()
	defer d.mu.Unlock()
	if sb, ok := d.sandboxes[id]; ok {
		return sb, false, nil
	}
	if d.destroyed[id] {
		return nil, true, nil
	}
	return nil, false, fmt.Errorf("%w: sandbox %q", sandboxdriver.ErrNotFound, id)
}

func (d *Driver) SandboxStatus(_ context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
	d.logRequest(sandboxdriver.MethodSandboxStatus, req)
	if d.cfg.FaultStatusError {
		return sandboxdriver.StatusSandboxResp{}, errors.New("simulated sandbox status read error")
	}
	if d.cfg.FaultStatusMalformed {
		return sandboxdriver.StatusSandboxResp{
			SandboxID:  req.SandboxID,
			State:      "corrupt-state-value",
			ObservedAt: time.Now().UTC(),
		}, nil
	}
	if d.cfg.FaultStatusUnknown {
		return sandboxdriver.StatusSandboxResp{
			SandboxID:  req.SandboxID,
			State:      sandboxdriver.StateUnknown,
			Detail:     "simulated unknown sandbox status",
			ObservedAt: time.Now().UTC(),
		}, nil
	}
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.StatusSandboxResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.StatusSandboxResp{
			SandboxID:  req.SandboxID,
			State:      sandboxdriver.StateStopped,
			Detail:     "sandbox destroyed",
			ObservedAt: time.Now().UTC(),
		}, nil
	}
	sb.mu.Lock()
	st := sb.state
	omitEgress := sb.omitEgressOnStatus
	policyRefs := cloneNonNilStrings(sb.effectivePolicyRefs)
	sb.mu.Unlock()
	var att *sandboxdriver.Attestation
	attSrc := d.cfg.AttestationSource
	if d.cfg.FaultStatusAttestationSource != "" {
		attSrc = d.cfg.FaultStatusAttestationSource
	}
	if attSrc != "" {
		att = &sandboxdriver.Attestation{
			Source:      attSrc,
			Tier:        sb.realizedIsolation,
			Runtime:     d.cfg.DriverName,
			WorkloadRef: sb.remoteRef,
			VerifiedAt:  time.Now().UTC(),
		}
	}
	var effEgress *sandboxdriver.EffectiveEgress
	checkProfile := strings.TrimSpace(req.EgressProfile)
	if checkProfile == "" {
		checkProfile = sb.egressProfile
	}
	if !omitEgress && (checkProfile != "" || d.cfg.FaultStatusEgressMismatch) {
		gotRefs := policyRefs
		effEgress = &sandboxdriver.EffectiveEgress{
			Profile:       checkProfile,
			Mode:          "node_gateway",
			PolicyRefs:    gotRefs,
			GatewayCAPath: strings.TrimSpace(d.cfg.GatewayCAPath),
		}
		if d.cfg.FaultStatusEgressMismatch {
			reason := fmt.Sprintf("reattach egress mismatch: simulated readback drift for profile %q", checkProfile)
			effEgress.Mismatch = true
			effEgress.MismatchReason = reason
			return sandboxdriver.StatusSandboxResp{
				SandboxID:       sb.id,
				State:           sandboxdriver.StateUnknown,
				Detail:          reason,
				ObservedAt:      time.Now().UTC(),
				EffectiveEgress: effEgress,
			}, nil
		}
		if req.EgressProfile != "" && len(d.egressProfiles) > 0 {
			wantRefs, ok, configured := d.resolveEgressProfile(req.EgressProfile)
			if !ok {
				reason := fmt.Sprintf("reattach egress mismatch: profile %q is not configured (configured: %s)", req.EgressProfile, strings.Join(configured, ", "))
				effEgress.Mismatch = true
				effEgress.MismatchReason = reason
				return sandboxdriver.StatusSandboxResp{
					SandboxID:       sb.id,
					State:           sandboxdriver.StateUnknown,
					Detail:          reason,
					ObservedAt:      time.Now().UTC(),
					EffectiveEgress: effEgress,
				}, nil
			}
			if !policyRefsMatch(wantRefs, gotRefs) {
				reason := fmt.Sprintf("reattach egress mismatch: profile %q expects external_access=%v, live sandbox has %v", req.EgressProfile, wantRefs, gotRefs)
				effEgress.Mismatch = true
				effEgress.MismatchReason = reason
				return sandboxdriver.StatusSandboxResp{
					SandboxID:       sb.id,
					State:           sandboxdriver.StateUnknown,
					Detail:          reason,
					ObservedAt:      time.Now().UTC(),
					EffectiveEgress: effEgress,
				}, nil
			}
		}
	}
	sv := d.sleepViewOf(sb)
	return sandboxdriver.StatusSandboxResp{
		SandboxID:              sb.id,
		State:                  st,
		ObservedAt:             time.Now().UTC(),
		Attestation:            att,
		EffectiveEgress:        effEgress,
		SleepTier:              sv.tier,
		FilesystemGenerationID: sv.generation,
		HeldMemoryBytes:        sv.mem,
		HeldDiskBytes:          sv.disk,
		PlacementKey:           sv.placement,
		DemotionState:          sv.demoState,
		DemotionTargetTier:     sv.demoTarget,
		DemotionStartedAt:      sv.demoStarted,
	}, nil
}

func (d *Driver) DestroySandbox(_ context.Context, req sandboxdriver.DestroySandboxReq) (sandboxdriver.DestroySandboxResp, error) {
	d.logRequest(sandboxdriver.MethodSandboxDestroy, req)
	if d.cfg.FaultDestroyError || (d.cfg.FaultDestroyErrorCount > 0 && d.faultDestroyRemaining.Add(-1) >= 0) {
		return sandboxdriver.DestroySandboxResp{}, errors.New("simulated sandbox destroy error")
	}
	id := strings.TrimSpace(req.SandboxID)
	ref := strings.TrimSpace(req.RemoteRef)
	d.mu.Lock()
	sb, ok := d.sandboxes[id]
	if !ok && ref != "" {
		for candID, cand := range d.sandboxes {
			if cand != nil && cand.remoteRef == ref {
				if id != "" && candID != id {
					d.mu.Unlock()
					return sandboxdriver.DestroySandboxResp{}, fmt.Errorf(
						"destroy refused: remote_ref %s is tracked under sandbox_id %q, not %q",
						ref, candID, id,
					)
				}
				sb = cand
				id = candID
				ok = true
				break
			}
		}
	}
	if ok {
		delete(d.sandboxes, id)
		d.destroyed[id] = true
		if sb.remoteRef != "" {
			d.destroyed[sb.remoteRef] = true
		}
	}
	d.mu.Unlock()

	if !ok {
		return sandboxdriver.DestroySandboxResp{SandboxID: id, Destroyed: true}, nil
	}
	d.cleanupSandbox(sb)
	if d.cfg.SupportPushState && sb.notify != nil {
		_ = sb.notify.NotifySandboxState(sandboxdriver.SandboxStateNotif{
			SandboxID:  sb.id,
			State:      sandboxdriver.StateStopped,
			Detail:     "destroyed",
			ObservedAt: d.cfg.Now().UTC(),
		})
	}
	return sandboxdriver.DestroySandboxResp{SandboxID: sb.id, Destroyed: true}, nil
}

// RunID returns the driver's configured yoke-driver-run identifier.
func (d *Driver) RunID() string {
	return d.cfg.RunID
}

// SeedSandboxForTest inserts a synthetic sandbox record directly into the fake driver
// (for testing orphan scanning across run IDs, grace periods, and remote_ref teardown).
func (d *Driver) SeedSandboxForTest(sbID, remoteRef, state string, createdAt time.Time, labels map[string]string) {
	if strings.TrimSpace(state) == "" {
		state = sandboxdriver.StateRunning
	}
	if strings.TrimSpace(remoteRef) == "" {
		remoteRef = "remote://" + d.cfg.DriverName + "/" + sbID
	}
	lblCopy := make(map[string]string, len(labels))
	for k, v := range labels {
		lblCopy[k] = v
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sandboxes[sbID] = &fakeSandbox{
		id:        sbID,
		remoteRef: remoteRef,
		state:     state,
		createdAt: createdAt.UTC(),
		labels:    lblCopy,
		ptys:      make(map[string]*fakePTY),
		streams:   make(map[string]*fakePTY),
	}
	delete(d.destroyed, sbID)
	delete(d.destroyed, remoteRef)
}

// ListSandboxes returns all currently tracked sandboxes in the fake driver matching req.Labels.
func (d *Driver) ListSandboxes(_ context.Context, req sandboxdriver.ListSandboxesReq) (sandboxdriver.ListSandboxesResp, error) {
	d.logRequest(sandboxdriver.MethodSandboxList, req)
	if d.cfg.DisableSandboxList {
		return sandboxdriver.ListSandboxesResp{}, sandboxdriver.ErrNotSupported
	}
	d.mu.Lock()
	out := make([]sandboxdriver.ListedSandbox, 0, len(d.sandboxes))
	for _, sb := range d.sandboxes {
		if sb == nil {
			continue
		}
		matched := true
		for k, want := range req.Labels {
			if sb.labels[k] != want {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		sb.mu.Lock()
		st := sb.state
		sb.mu.Unlock()
		lbls := make(map[string]string, len(sb.labels))
		for k, v := range sb.labels {
			lbls[k] = v
		}
		sv := d.sleepViewOf(sb)
		out = append(out, sandboxdriver.ListedSandbox{
			SandboxID:              sb.id,
			RemoteRef:              sb.remoteRef,
			Status:                 st,
			CreatedAt:              sb.createdAt,
			Labels:                 lbls,
			SleepTier:              sv.tier,
			FilesystemGenerationID: sv.generation,
			HeldMemoryBytes:        sv.mem,
			HeldDiskBytes:          sv.disk,
			PlacementKey:           sv.placement,
			DemotionState:          sv.demoState,
			DemotionTargetTier:     sv.demoTarget,
			DemotionStartedAt:      sv.demoStarted,
		})
	}
	d.mu.Unlock()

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

func (d *Driver) cleanupSandbox(sb *fakeSandbox) {
	sb.mu.Lock()
	sb.state = sandboxdriver.StateStopped
	ptys := make([]*fakePTY, 0, len(sb.ptys))
	for _, p := range sb.ptys {
		ptys = append(ptys, p)
	}
	procs := make([]*fakeProc, 0, len(sb.procs))
	for _, p := range sb.procs {
		procs = append(procs, p)
	}
	sb.ptys = make(map[string]*fakePTY)
	sb.streams = make(map[string]*fakePTY)
	sb.procs = make(map[string]*fakeProc)
	sb.mu.Unlock()

	for _, p := range ptys {
		closeFakePTY(p)
	}
	for _, p := range procs {
		closeFakeProc(p)
	}
	if d.sleepEnabled() {
		sb.sleep.closeStop()
		d.killStopped(sb)
	}
	killSandboxProcesses(sb.baseDir)
	if d.sleepEnabled() {
		if d.cfg.FaultDestroyKeepsGeneration {
			// Mutation: leave the sleep journal, warm snapshot, and durable disk
			// behind, so a restarted driver resurrects the destroyed sandbox as
			// suspended.
			return
		}
		sb.mu.Lock()
		sb.sleep.runningHeldDisk = 0
		sb.sleep.runningSnapFile = ""
		sb.mu.Unlock()
		d.removeJournalFiles(sb.id)
		d.removeWarmSnapshotFiles(sb.id)
	}
	_ = os.RemoveAll(sb.baseDir)
}

func (d *Driver) SuspendSandbox(ctx context.Context, req sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	d.logRequest(sandboxdriver.MethodSandboxSuspend, req)
	if !d.cfg.SupportSuspendResume {
		return sandboxdriver.SuspendSandboxResp{}, sandboxdriver.ErrNotSupported
	}
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.SuspendSandboxResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.SuspendSandboxResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}
	if d.sleepEnabled() {
		return d.sleepSuspend(ctx, sb, req)
	}
	if req.Tier != "" {
		return sandboxdriver.SuspendSandboxResp{}, fmt.Errorf("%w: sleep tier %q is not served", sandboxdriver.ErrNotSupported, req.Tier)
	}
	sb.mu.Lock()
	sb.state = sandboxdriver.StateSuspended
	procs := make([]*fakeProc, 0, len(sb.procs))
	for _, p := range sb.procs {
		procs = append(procs, p)
	}
	sb.procs = make(map[string]*fakeProc)
	sb.mu.Unlock()
	for _, p := range procs {
		closeFakeProc(p)
	}
	if d.cfg.SupportPushState && sb.notify != nil {
		_ = sb.notify.NotifySandboxState(sandboxdriver.SandboxStateNotif{
			SandboxID:  sb.id,
			State:      sandboxdriver.StateSuspended,
			ObservedAt: time.Now().UTC(),
		})
	}
	return sandboxdriver.SuspendSandboxResp{SandboxID: sb.id, State: sandboxdriver.StateSuspended}, nil
}

func (d *Driver) ResumeSandbox(ctx context.Context, req sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
	d.logRequest(sandboxdriver.MethodSandboxResume, req)
	if !d.cfg.SupportSuspendResume {
		return sandboxdriver.ResumeSandboxResp{}, sandboxdriver.ErrNotSupported
	}
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		if d.sleepEnabled() && errors.Is(err, sandboxdriver.ErrNotFound) {
			// A driver that never sealed this sandbox (for example a restart that
			// lost it mid-suspend) must say so, not claim it does not exist.
			return sandboxdriver.ResumeSandboxResp{}, stateErr(sandboxdriver.ErrStateLost, "", "", "no sealed state for sandbox")
		}
		return sandboxdriver.ResumeSandboxResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.ResumeSandboxResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}
	if d.sleepEnabled() {
		return d.sleepResume(ctx, sb, req)
	}
	sb.mu.Lock()
	sb.state = sandboxdriver.StateRunning
	if d.cfg.FaultResumeEgressMismatch {
		sb.effectivePolicyRefs = []string{"tampered-policy@999"}
	}
	sb.mu.Unlock()
	if d.cfg.SupportPushState && sb.notify != nil {
		_ = sb.notify.NotifySandboxState(sandboxdriver.SandboxStateNotif{
			SandboxID:  sb.id,
			State:      sandboxdriver.StateRunning,
			ObservedAt: time.Now().UTC(),
		})
	}
	return sandboxdriver.ResumeSandboxResp{SandboxID: sb.id, State: sandboxdriver.StateRunning}, nil
}

func (d *Driver) buildCleanSandboxEnv(sb *fakeSandbox, extra map[string]string) []string {
	merged := map[string]string{
		"PATH":                os.Getenv("PATH"),
		"HOME":                sb.homeDir,
		"TMPDIR":              sb.tmpDir,
		"LANG":                "C",
		"LC_ALL":              "C",
		"TERM":                "xterm-256color",
		"GIT_TERMINAL_PROMPT": "0",
	}
	for k, v := range sb.env {
		if !sandboxdriver.IsForbiddenSandboxEnvKey(k) && !sandboxdriver.IsForbiddenSandboxEnvValue(v) {
			merged[k] = v
		}
	}
	cleanExtra, _ := sandboxdriver.SanitizeSandboxEnv(extra)
	for k, v := range cleanExtra {
		merged[k] = v
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

func (d *Driver) ExecRun(ctx context.Context, req sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) {
	d.logRequest(sandboxdriver.MethodExecRun, map[string]any{"sandbox_id": req.SandboxID, "argv": req.Argv})
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.ExecRunResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.ExecRunResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return sandboxdriver.ExecRunResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "argv is required"}
	}

	execCtx := ctx
	var cancel context.CancelFunc
	if req.TimeoutMS > 0 {
		execCtx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond)
		defer cancel()
	}

	if d.cfg.FaultExecDelayMS > 0 {
		select {
		case <-time.After(time.Duration(d.cfg.FaultExecDelayMS) * time.Millisecond):
		case <-execCtx.Done():
			return sandboxdriver.ExecRunResp{}, execCtx.Err()
		}
	}

	runDir := sb.workDir
	if strings.TrimSpace(req.Cwd) != "" && strings.TrimSpace(req.Cwd) != "." {
		resolved, rerr := resolveWithinWorkspace(sb.workDir, req.Cwd, false)
		if rerr != nil {
			return sandboxdriver.ExecRunResp{}, rerr
		}
		runDir = resolved
	}

	var stdinBytes []byte
	if req.StdinB64 != "" {
		var derr error
		stdinBytes, derr = base64.StdEncoding.DecodeString(req.StdinB64)
		if derr != nil {
			return sandboxdriver.ExecRunResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "invalid stdin_b64"}
		}
	}

	maxOut := req.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = defaultExecMaxOutBytes
	}

	started := time.Now()
	if d.sleepEnabled() && isGuestClockProbe(req.Argv) {
		return d.execGuestClockProbe(sb, started), nil
	}

	var (
		cmd       *exec.Cmd
		stdoutBuf *boundedHeadTailWriter
		stderrBuf *boundedHeadTailWriter
	)
	env := d.buildCleanSandboxEnv(sb, req.Env)
	err = sandboxdriver.RetryStartOnETXTBSY(execCtx, func() error {
		c := exec.Command(req.Argv[0], req.Argv[1:]...)
		c.Dir = runDir
		c.Env = env
		setProcGroup(c)
		if len(stdinBytes) > 0 {
			c.Stdin = bytes.NewReader(stdinBytes)
		}
		outB := newBoundedHeadTailWriter(maxOut)
		errB := newBoundedHeadTailWriter(maxOut)
		c.Stdout = outB
		c.Stderr = errB
		if serr := c.Start(); serr != nil {
			return serr
		}
		cmd = c
		stdoutBuf = outB
		stderrBuf = errB
		return nil
	})
	if err != nil {
		return sandboxdriver.ExecRunResp{}, fmt.Errorf("exec start %q: %w", req.Argv[0], err)
	}

	d.trackExecGroup(sb, cmd.Process.Pid)

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-execCtx.Done():
		killProcGroup(cmd)
		<-waitCh
		return sandboxdriver.ExecRunResp{}, execCtx.Err()
	}

	dur := time.Since(started)
	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return sandboxdriver.ExecRunResp{}, fmt.Errorf("exec wait: %w", waitErr)
		}
	}

	outBytes, outTrunc := stdoutBuf.Bytes()
	errBytes, errTrunc := stderrBuf.Bytes()

	return sandboxdriver.ExecRunResp{
		ExitCode:   exitCode,
		StdoutB64:  base64.StdEncoding.EncodeToString(outBytes),
		StderrB64:  base64.StdEncoding.EncodeToString(errBytes),
		Truncated:  outTrunc || errTrunc,
		DurationMS: dur.Milliseconds(),
	}, nil
}

// boundedHeadTailWriter bounds captured command output in O(limit) memory while
// retaining 25% head and 75% tail on overflow.
type boundedHeadTailWriter struct {
	limit     int
	marker    []byte
	headCap   int
	tailCap   int
	raw       []byte
	truncated bool
	head      []byte
	tail      []byte
	tailPos   int
	tailFull  bool
}

func newBoundedHeadTailWriter(limit int) *boundedHeadTailWriter {
	if limit <= 0 {
		limit = defaultExecMaxOutBytes
	}
	marker := []byte("\n...[truncated]...\n")
	headCap := 0
	tailCap := 0
	if limit > len(marker)+4 {
		avail := limit - len(marker)
		headCap = avail / 4
		tailCap = avail - headCap
	} else {
		headCap = limit
	}
	return &boundedHeadTailWriter{
		limit:   limit,
		marker:  marker,
		headCap: headCap,
		tailCap: tailCap,
	}
}

func (w *boundedHeadTailWriter) Write(p []byte) (int, error) {
	n := len(p)
	if n == 0 {
		return 0, nil
	}
	if !w.truncated {
		if len(w.raw)+n <= w.limit {
			w.raw = append(w.raw, p...)
			return n, nil
		}
		// Transition to bounded head + circular tail mode.
		w.truncated = true
		combined := make([]byte, 0, len(w.raw)+n)
		combined = append(combined, w.raw...)
		combined = append(combined, p...)
		w.raw = nil
		if w.headCap > 0 {
			hc := w.headCap
			if hc > len(combined) {
				hc = len(combined)
			}
			w.head = append([]byte(nil), combined[:hc]...)
		}
		if w.tailCap > 0 {
			w.tail = make([]byte, w.tailCap)
			w.writeTail(combined)
		}
		return n, nil
	}
	if w.tailCap > 0 {
		w.writeTail(p)
	}
	return n, nil
}

func (w *boundedHeadTailWriter) writeTail(p []byte) {
	if len(p) >= w.tailCap {
		copy(w.tail, p[len(p)-w.tailCap:])
		w.tailPos = 0
		w.tailFull = true
		return
	}
	first := w.tailCap - w.tailPos
	if len(p) <= first {
		copy(w.tail[w.tailPos:], p)
		w.tailPos += len(p)
		if w.tailPos == w.tailCap {
			w.tailPos = 0
			w.tailFull = true
		}
		return
	}
	copy(w.tail[w.tailPos:], p[:first])
	rem := len(p) - first
	copy(w.tail, p[first:])
	w.tailPos = rem
	w.tailFull = true
}

func (w *boundedHeadTailWriter) Bytes() ([]byte, bool) {
	if !w.truncated {
		return w.raw, false
	}
	if w.tailCap == 0 {
		return append([]byte(nil), w.head...), true
	}
	out := make([]byte, 0, w.limit)
	out = append(out, w.head...)
	out = append(out, w.marker...)
	if w.tailFull {
		out = append(out, w.tail[w.tailPos:]...)
		out = append(out, w.tail[:w.tailPos]...)
	} else {
		out = append(out, w.tail[:w.tailPos]...)
	}
	return out, true
}

func (d *Driver) FSRead(_ context.Context, req sandboxdriver.FSReadReq) (sandboxdriver.FSReadResp, error) {
	d.logRequest(sandboxdriver.MethodFSRead, map[string]any{"sandbox_id": req.SandboxID, "path": req.Path})
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSReadResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.FSReadResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}
	target, err := resolveWithinWorkspace(sb.workDir, req.Path, false)
	if err != nil {
		return sandboxdriver.FSReadResp{}, err
	}
	info, err := os.Stat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sandboxdriver.FSReadResp{}, fmt.Errorf("%w: %s", sandboxdriver.ErrNotFound, req.Path)
		}
		return sandboxdriver.FSReadResp{}, err
	}
	if !info.Mode().IsRegular() {
		return sandboxdriver.FSReadResp{}, fmt.Errorf("%w: %q is not a regular file", sandboxdriver.ErrPathViolation, req.Path)
	}
	totalSize := info.Size()
	offset := req.Offset
	if offset < 0 {
		offset = 0
	}
	if offset > totalSize {
		offset = totalSize
	}
	limit := req.Limit
	if limit <= 0 {
		limit = defaultReadLimitBytes
	}

	f, err := os.Open(target)
	if err != nil {
		return sandboxdriver.FSReadResp{}, err
	}
	defer func() { _ = f.Close() }()
	finfo, err := f.Stat()
	if err != nil {
		return sandboxdriver.FSReadResp{}, err
	}
	if !finfo.Mode().IsRegular() {
		return sandboxdriver.FSReadResp{}, fmt.Errorf("%w: %q is not a regular file", sandboxdriver.ErrPathViolation, req.Path)
	}
	totalSize = finfo.Size()
	if offset > totalSize {
		offset = totalSize
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return sandboxdriver.FSReadResp{}, err
		}
	}
	slice, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return sandboxdriver.FSReadResp{}, err
	}
	truncated := offset+int64(len(slice)) < totalSize
	return sandboxdriver.FSReadResp{
		DataB64:   base64.StdEncoding.EncodeToString(slice),
		Size:      totalSize,
		Truncated: truncated,
		Mode:      uint32(finfo.Mode().Perm()),
	}, nil
}

func (d *Driver) FSWrite(_ context.Context, req sandboxdriver.FSWriteReq) (sandboxdriver.FSWriteResp, error) {
	d.logRequest(sandboxdriver.MethodFSWrite, map[string]any{"sandbox_id": req.SandboxID, "path": req.Path})
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSWriteResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.FSWriteResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return sandboxdriver.FSWriteResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "invalid data_b64"}
	}
	target, err := resolveWithinWorkspace(sb.workDir, req.Path, true)
	if err != nil {
		return sandboxdriver.FSWriteResp{}, err
	}
	if req.CreateDirs {
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return sandboxdriver.FSWriteResp{}, err
		}
	}
	perm := fs.FileMode(req.Mode).Perm()
	if perm == 0 {
		perm = 0o644
	}
	if err := atomicWriteFile(target, data, perm); err != nil {
		return sandboxdriver.FSWriteResp{}, err
	}
	sum := sha256.Sum256(data)
	return sandboxdriver.FSWriteResp{
		BytesWritten: int64(len(data)),
		SHA256:       hex.EncodeToString(sum[:]),
	}, nil
}

func (d *Driver) FSEdit(_ context.Context, req sandboxdriver.FSEditReq) (sandboxdriver.FSEditResp, error) {
	d.logRequest(sandboxdriver.MethodFSEdit, map[string]any{"sandbox_id": req.SandboxID, "path": req.Path})
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSEditResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.FSEditResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}
	if len(req.Edits) == 0 {
		return sandboxdriver.FSEditResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "edits list must be non-empty"}
	}
	target, err := resolveWithinWorkspace(sb.workDir, req.Path, false)
	if err != nil {
		return sandboxdriver.FSEditResp{}, err
	}
	info, err := os.Stat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sandboxdriver.FSEditResp{}, fmt.Errorf("%w: %s", sandboxdriver.ErrNotFound, req.Path)
		}
		return sandboxdriver.FSEditResp{}, err
	}
	if !info.Mode().IsRegular() {
		return sandboxdriver.FSEditResp{}, fmt.Errorf("%w: %q is not a regular file", sandboxdriver.ErrPathViolation, req.Path)
	}
	if info.Size() > defaultMaxEditBytes {
		return sandboxdriver.FSEditResp{}, fmt.Errorf("%w: file %q exceeds edit limit %d bytes", sandboxdriver.ErrLimitExceeded, req.Path, defaultMaxEditBytes)
	}
	f, err := os.Open(target)
	if err != nil {
		return sandboxdriver.FSEditResp{}, err
	}
	finfo, serr := f.Stat()
	if serr != nil {
		_ = f.Close()
		return sandboxdriver.FSEditResp{}, serr
	}
	if !finfo.Mode().IsRegular() {
		_ = f.Close()
		return sandboxdriver.FSEditResp{}, fmt.Errorf("%w: %q is not a regular file", sandboxdriver.ErrPathViolation, req.Path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, defaultMaxEditBytes+1))
	_ = f.Close()
	if err != nil {
		return sandboxdriver.FSEditResp{}, err
	}
	if int64(len(raw)) > defaultMaxEditBytes {
		return sandboxdriver.FSEditResp{}, fmt.Errorf("%w: file %q exceeds edit limit %d bytes", sandboxdriver.ErrLimitExceeded, req.Path, defaultMaxEditBytes)
	}
	content := string(raw)
	totalRep := 0
	for i, op := range req.Edits {
		if op.OldText == "" {
			return sandboxdriver.FSEditResp{}, &sandboxdriver.RPCError{
				Code:    sandboxdriver.ErrCodeInvalidParams,
				Message: fmt.Sprintf("edit[%d]: old_text must be non-empty", i),
			}
		}
		count := strings.Count(content, op.OldText)
		if count == 0 {
			return sandboxdriver.FSEditResp{}, &sandboxdriver.RPCError{
				Code:    sandboxdriver.ErrCodeInvalidParams,
				Message: fmt.Sprintf("edit[%d]: old_text not found", i),
			}
		}
		if count > 1 && !op.ReplaceAll {
			return sandboxdriver.FSEditResp{}, &sandboxdriver.RPCError{
				Code:    sandboxdriver.ErrCodeInvalidParams,
				Message: fmt.Sprintf("edit[%d]: ambiguous old_text matched %d times (set replace_all to replace all)", i, count),
			}
		}
		if op.ReplaceAll {
			content = strings.ReplaceAll(content, op.OldText, op.NewText)
			totalRep += count
		} else {
			content = strings.Replace(content, op.OldText, op.NewText, 1)
			totalRep++
		}
	}
	updated := []byte(content)
	if err := atomicWriteFile(target, updated, info.Mode().Perm()); err != nil {
		return sandboxdriver.FSEditResp{}, err
	}
	sum := sha256.Sum256(updated)
	return sandboxdriver.FSEditResp{
		Replacements: totalRep,
		BytesWritten: int64(len(updated)),
		SHA256:       hex.EncodeToString(sum[:]),
	}, nil
}

func (d *Driver) FSUpload(_ context.Context, req sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error) {
	d.logRequest(sandboxdriver.MethodFSUpload, map[string]any{"sandbox_id": req.SandboxID, "dest_path": req.DestPath})
	if d.cfg.FaultUploadError {
		return sandboxdriver.FSUploadResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInternal, Message: "simulated fs.upload error"}
	}
	if d.cfg.DisableGitWorkspace && req.IsBundle {
		return sandboxdriver.FSUploadResp{}, fmt.Errorf("%w: git_workspace capability is disabled", sandboxdriver.ErrNotSupported)
	}
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSUploadResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.FSUploadResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}
	target, err := resolveWithinWorkspace(sb.workDir, req.DestPath, true)
	if err != nil {
		return sandboxdriver.FSUploadResp{}, err
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return sandboxdriver.FSUploadResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "invalid data_b64"}
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if want := strings.ToLower(strings.TrimSpace(req.SHA256)); want != "" && want != digest {
		return sandboxdriver.FSUploadResp{}, &sandboxdriver.RPCError{
			Code:    sandboxdriver.ErrCodeInvalidParams,
			Message: fmt.Sprintf("upload sha256 mismatch: got %s, want %s", digest, want),
		}
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return sandboxdriver.FSUploadResp{}, err
	}
	// Re-verify parent resolution after MkdirAll to guard against symlinked parents.
	if _, err := resolveWithinWorkspace(sb.workDir, req.DestPath, true); err != nil {
		return sandboxdriver.FSUploadResp{}, err
	}
	perm := fs.FileMode(req.Mode).Perm()
	if perm == 0 {
		perm = 0o644
	}
	if err := atomicWriteFile(target, data, perm); err != nil {
		return sandboxdriver.FSUploadResp{}, err
	}
	rel, _ := filepath.Rel(sb.workDir, target)
	return sandboxdriver.FSUploadResp{
		DestPath:     filepath.ToSlash(rel),
		BytesWritten: int64(len(data)),
		SHA256:       digest,
	}, nil
}

func (d *Driver) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	d.logRequest(sandboxdriver.MethodFSDownload, map[string]any{"sandbox_id": req.SandboxID, "paths": req.Paths})
	if d.cfg.DisableGitWorkspace && (req.AsGitBundle || req.IncludeGitInternals) {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("%w: git_workspace capability is disabled", sandboxdriver.ErrNotSupported)
	}
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSDownloadResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.FSDownloadResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultDownloadMaxBytes
	}

	if req.AsGitBundle {
		ref := strings.TrimSpace(req.BaseRef)
		if ref == "" {
			ref = "HEAD"
		}
		if err := validateBundleRefArg(ref); err != nil {
			return sandboxdriver.FSDownloadResp{}, &sandboxdriver.RPCError{
				Code:    sandboxdriver.ErrCodeInvalidParams,
				Message: err.Error(),
			}
		}

		gitEnv := append(d.buildCleanSandboxEnv(sb, nil),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_NO_REPLACE_OBJECTS=1",
			"GIT_GRAFT_FILE=/dev/null",
			"GIT_TERMINAL_PROMPT=0",
			"LC_ALL=C",
			"LANG=C",
			"LANGUAGE=C",
		)
		// Validate that ref resolves to a commit without accepting CLI option flags.
		verifyCmd := exec.CommandContext(ctx, "git",
			"-c", "core.hooksPath=/dev/null",
			"-c", "core.fsmonitor=false",
			"-c", "submodule.recurse=false",
			"rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
		verifyCmd.Dir = sb.workDir
		verifyCmd.Env = gitEnv
		if out, verr := verifyCmd.CombinedOutput(); verr != nil {
			return sandboxdriver.FSDownloadResp{}, &sandboxdriver.RPCError{
				Code:    sandboxdriver.ErrCodeInvalidParams,
				Message: fmt.Sprintf("invalid base_ref %q: %s", ref, strings.TrimSpace(string(out))),
			}
		}

		tmpFile, err := os.CreateTemp(sb.tmpDir, "download-*.bundle")
		if err != nil {
			return sandboxdriver.FSDownloadResp{}, err
		}
		bundlePath := tmpFile.Name()
		_ = tmpFile.Close()
		defer func() { _ = os.Remove(bundlePath) }()

		cmd := exec.CommandContext(ctx, "git",
			"-c", "core.hooksPath=/dev/null",
			"-c", "core.fsmonitor=false",
			"-c", "submodule.recurse=false",
			"bundle", "create", bundlePath, ref)
		cmd.Dir = sb.workDir
		cmd.Env = gitEnv
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			return sandboxdriver.FSDownloadResp{}, fmt.Errorf("git bundle create %q: %w: %s", ref, cerr, strings.TrimSpace(string(out)))
		}
		f, err := os.Open(bundlePath)
		if err != nil {
			return sandboxdriver.FSDownloadResp{}, err
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		_ = f.Close()
		if err != nil {
			return sandboxdriver.FSDownloadResp{}, err
		}
		if int64(len(raw)) > maxBytes {
			return sandboxdriver.FSDownloadResp{}, fmt.Errorf("%w: git bundle exceeds max_bytes %d",
				sandboxdriver.ErrLimitExceeded, maxBytes)
		}
		sum := sha256.Sum256(raw)
		return sandboxdriver.FSDownloadResp{
			DataB64: base64.StdEncoding.EncodeToString(raw),
			SHA256:  hex.EncodeToString(sum[:]),
		}, nil
	}

	ignoreSet := normalizeIgnoreList(req.IgnoreDirs)
	var entries []sandboxdriver.DownloadEntry
	var totalBytes int64
	truncated := false

	remaining := func() int64 {
		rem := maxBytes - totalBytes
		if rem < 0 {
			return 0
		}
		return rem
	}

	appendEntry := func(e sandboxdriver.DownloadEntry, rawLen int64) bool {
		if totalBytes+rawLen > maxBytes {
			truncated = true
			return false
		}
		totalBytes += rawLen
		entries = append(entries, e)
		return true
	}

	fullWalk := len(req.Paths) == 0
	if len(req.Paths) == 1 && (strings.TrimSpace(req.Paths[0]) == "" || strings.TrimSpace(req.Paths[0]) == ".") {
		fullWalk = true
	}

	if fullWalk {
		if err := walkWorkspaceSnapshot(sb.workDir, ignoreSet, false, remaining, appendEntry); err != nil {
			return sandboxdriver.FSDownloadResp{}, err
		}
		if req.IncludeGitInternals && !truncated {
			if err := captureRemoteGitInternals(sb.workDir, "", false, remaining, appendEntry); err != nil {
				return sandboxdriver.FSDownloadResp{}, err
			}
		}
	} else {
		seen := make(map[string]bool)
		for _, p := range req.Paths {
			target, rerr := resolveWithinWorkspaceAllowSymlinkLeaf(sb.workDir, p)
			if rerr != nil {
				return sandboxdriver.FSDownloadResp{}, rerr
			}
			relFS, _ := filepath.Rel(sb.workDir, target)
			rel := filepath.ToSlash(relFS)
			if seen[rel] {
				continue
			}
			seen[rel] = true
			info, serr := os.Lstat(target)
			if serr != nil {
				if errors.Is(serr, os.ErrNotExist) {
					return sandboxdriver.FSDownloadResp{}, fmt.Errorf("%w: %s", sandboxdriver.ErrNotFound, p)
				}
				return sandboxdriver.FSDownloadResp{}, serr
			}
			if info.IsDir() {
				skipDotGit := path.Join(rel, ".git")
				if err := walkSubtree(sb.workDir, target, rel, skipDotGit, ignoreSet, false, remaining, appendEntry); err != nil {
					return sandboxdriver.FSDownloadResp{}, err
				}
				if req.IncludeGitInternals && !truncated {
					if err := captureRemoteGitInternals(target, rel, false, remaining, appendEntry); err != nil {
						return sandboxdriver.FSDownloadResp{}, err
					}
				}
				continue
			}
			ent, rawLen, berr := buildDownloadEntry(target, rel, info, false, remaining())
			if berr != nil {
				return sandboxdriver.FSDownloadResp{}, berr
			}
			if !appendEntry(ent, rawLen) {
				break
			}
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	return sandboxdriver.FSDownloadResp{
		Entries:   entries,
		SHA256:    digestDownloadEntries(entries),
		Truncated: truncated,
	}, nil
}

// FSManifest performs a non-symlink-following workspace walk returning metadata and
// SHA-256 digests with zero file payload bytes.
func (d *Driver) FSManifest(_ context.Context, req sandboxdriver.FSManifestReq) (sandboxdriver.FSManifestResp, error) {
	d.logRequest(sandboxdriver.MethodFSManifest, map[string]any{"sandbox_id": req.SandboxID, "paths": req.Paths})
	if d.cfg.DisableManifest {
		return sandboxdriver.FSManifestResp{}, fmt.Errorf("%w: manifest capability is disabled", sandboxdriver.ErrNotSupported)
	}
	if d.cfg.DisableGitWorkspace && req.IncludeGitInternals {
		return sandboxdriver.FSManifestResp{}, fmt.Errorf("%w: git_workspace capability is disabled", sandboxdriver.ErrNotSupported)
	}
	if req.MaxEntries < 0 {
		return sandboxdriver.FSManifestResp{}, fmt.Errorf("%w: max_entries must be non-negative", sandboxdriver.ErrInvalidParams)
	}
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.FSManifestResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.FSManifestResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}

	ignoreSet := normalizeIgnoreList(req.IgnoreDirs)
	var entries []sandboxdriver.ManifestEntry
	truncated := false

	unlimited := func() int64 { return 1<<62 - 1 }
	appendEntry := func(e sandboxdriver.DownloadEntry, rawLen int64) bool {
		if req.MaxEntries > 0 && len(entries) >= req.MaxEntries {
			truncated = true
			return false
		}
		entries = append(entries, sandboxdriver.ManifestEntry{
			Path:          e.Path,
			Kind:          e.Kind,
			Mode:          e.Mode,
			Size:          rawLen,
			SHA256:        e.SHA256,
			SymlinkTarget: e.SymlinkTarget,
		})
		return true
	}

	fullWalk := len(req.Paths) == 0
	if len(req.Paths) == 1 && (strings.TrimSpace(req.Paths[0]) == "" || strings.TrimSpace(req.Paths[0]) == ".") {
		fullWalk = true
	}

	if fullWalk {
		if err := walkWorkspaceSnapshot(sb.workDir, ignoreSet, true, unlimited, appendEntry); err != nil {
			return sandboxdriver.FSManifestResp{}, err
		}
		if req.IncludeGitInternals && !truncated {
			if err := captureRemoteGitInternals(sb.workDir, "", true, unlimited, appendEntry); err != nil {
				return sandboxdriver.FSManifestResp{}, err
			}
		}
	} else {
		seen := make(map[string]bool)
		for _, p := range req.Paths {
			target, rerr := resolveWithinWorkspaceAllowSymlinkLeaf(sb.workDir, p)
			if rerr != nil {
				return sandboxdriver.FSManifestResp{}, rerr
			}
			relFS, _ := filepath.Rel(sb.workDir, target)
			rel := filepath.ToSlash(relFS)
			if seen[rel] {
				continue
			}
			seen[rel] = true
			info, serr := os.Lstat(target)
			if serr != nil {
				if errors.Is(serr, os.ErrNotExist) {
					return sandboxdriver.FSManifestResp{}, fmt.Errorf("%w: %s", sandboxdriver.ErrNotFound, p)
				}
				return sandboxdriver.FSManifestResp{}, serr
			}
			if info.IsDir() {
				skipDotGit := path.Join(rel, ".git")
				if err := walkSubtree(sb.workDir, target, rel, skipDotGit, ignoreSet, true, unlimited, appendEntry); err != nil {
					return sandboxdriver.FSManifestResp{}, err
				}
				if req.IncludeGitInternals && !truncated {
					if err := captureRemoteGitInternals(target, rel, true, unlimited, appendEntry); err != nil {
						return sandboxdriver.FSManifestResp{}, err
					}
				}
				continue
			}
			ent, rawLen, berr := buildDownloadEntry(target, rel, info, true, unlimited())
			if berr != nil {
				return sandboxdriver.FSManifestResp{}, berr
			}
			if !appendEntry(ent, rawLen) {
				break
			}
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})
	return sandboxdriver.FSManifestResp{
		Entries:   entries,
		Truncated: truncated,
	}, nil
}

func validateBundleRefArg(ref string) error {
	if ref == "" {
		return errors.New("base_ref must be non-empty")
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("base_ref %q must not start with '-'", ref)
	}
	for _, r := range ref {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("base_ref %q contains forbidden whitespace or control character", ref)
		}
	}
	return nil
}

func walkWorkspaceSnapshot(workDir string, ignoreSet map[string]bool, manifestOnly bool, remaining func() int64, emit func(sandboxdriver.DownloadEntry, int64) bool) error {
	return walkSubtree(workDir, workDir, "", ".git", ignoreSet, manifestOnly, remaining, emit)
}

func walkSubtree(workDir, curDir, relPrefix, skipDotGit string, ignoreSet map[string]bool, manifestOnly bool, remaining func() int64, emit func(sandboxdriver.DownloadEntry, int64) bool) error {
	des, err := os.ReadDir(curDir)
	if err != nil {
		return err
	}
	sort.Slice(des, func(i, j int) bool { return des[i].Name() < des[j].Name() })
	for _, de := range des {
		name := de.Name()
		rel := name
		if relPrefix != "" {
			rel = relPrefix + "/" + name
		}
		// Root `.git` is handled strictly by captureRemoteGitInternals.
		if rel == skipDotGit {
			continue
		}
		full := filepath.Join(curDir, name)
		info, lerr := os.Lstat(full)
		if lerr != nil {
			return lerr
		}
		if info.IsDir() {
			if shouldIgnore(rel, ignoreSet) && !looksLikeGitVariant(rel) && !strings.ContainsRune(rel, '\\') {
				continue
			}
			beforeCount := 0
			emitWrap := func(e sandboxdriver.DownloadEntry, rawLen int64) bool {
				beforeCount++
				return emit(e, rawLen)
			}
			if err := walkSubtree(workDir, full, rel, skipDotGit, ignoreSet, manifestOnly, remaining, emitWrap); err != nil {
				return err
			}
			if beforeCount == 0 && (looksLikeGitVariant(rel) || strings.ContainsRune(rel, '\\')) {
				if !emit(sandboxdriver.DownloadEntry{
					Path: rel,
					Kind: "dir",
					Mode: uint32(info.Mode().Perm()),
				}, 0) {
					return nil
				}
			}
			continue
		}
		ent, rawLen, berr := buildDownloadEntry(full, rel, info, manifestOnly, remaining())
		if berr != nil {
			return berr
		}
		if !emit(ent, rawLen) {
			return nil
		}
	}
	return nil
}

// captureRemoteGitInternals traverses `.git/` strictly through os.OpenRoot handles
// without following any intermediate or leaf symlinks, preventing compromised
// sandboxes from reading files outside the workspace via symlinked `.git/` subdirs.
func captureRemoteGitInternals(workDir, logicalBase string, manifestOnly bool, remaining func() int64, emit func(sandboxdriver.DownloadEntry, int64) bool) error {
	dotGit := filepath.Join(workDir, ".git")
	info, err := os.Lstat(dotGit)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	dotGitLogical := ".git"
	if logicalBase != "" && logicalBase != "." {
		dotGitLogical = path.Join(logicalBase, ".git")
	}
	rootEnt, rawLen, err := buildDownloadEntry(dotGit, dotGitLogical, info, manifestOnly, remaining())
	if err != nil {
		return err
	}
	if !emit(rootEnt, rawLen) {
		return nil
	}
	if !info.IsDir() {
		return nil
	}

	dotGitRoot, err := os.OpenRoot(dotGit)
	if err != nil {
		return err
	}
	defer func() { _ = dotGitRoot.Close() }()

	fixedTargets := []string{
		"HEAD",
		"packed-refs",
		"shallow",
		"config",
		"config.worktree",
		"commondir",
		"gitdir",
		"objects",
		"objects/info",
		"objects/info/alternates",
		"objects/info/http-alternates",
		"worktrees",
	}
	for _, rel := range fixedTargets {
		ok, ierr := inspectFixedGitInternal(dotGitRoot, rel, dotGitLogical, manifestOnly, remaining, emit)
		if ierr != nil {
			return ierr
		}
		if !ok {
			return nil
		}
	}

	recursiveSubdirs := []string{"hooks", "info", "refs", "reftable", "modules"}
	for _, sub := range recursiveSubdirs {
		subLogical := path.Join(dotGitLogical, sub)
		fi, lerr := dotGitRoot.Lstat(sub)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			return lerr
		}
		ent, rl, berr := buildDownloadEntryFromRoot(dotGitRoot, sub, subLogical, fi, manifestOnly, remaining())
		if berr != nil {
			return berr
		}
		if !emit(ent, rl) {
			return nil
		}
		if fi.IsDir() {
			subRoot, oerr := dotGitRoot.OpenRoot(sub)
			if oerr != nil {
				return oerr
			}
			werr := walkGitInternalSubdirRoot(subRoot, subLogical, manifestOnly, remaining, emit)
			_ = subRoot.Close()
			if werr != nil {
				return werr
			}
		}
	}
	return nil
}

func inspectFixedGitInternal(
	root *os.Root,
	rel string,
	dotGitLogical string,
	manifestOnly bool,
	remaining func() int64,
	emit func(sandboxdriver.DownloadEntry, int64) bool,
) (bool, error) {
	segs := strings.Split(rel, "/")
	cur := root
	var opened []*os.Root
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = opened[i].Close()
		}
	}()

	for i := 0; i < len(segs)-1; i++ {
		seg := segs[i]
		fi, err := cur.Lstat(seg)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return true, nil
			}
			return false, err
		}
		// Never descend through intermediate symlinks or non-directory entries.
		if !fi.IsDir() {
			return true, nil
		}
		next, err := cur.OpenRoot(seg)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return true, nil
			}
			return false, err
		}
		opened = append(opened, next)
		cur = next
	}

	leaf := segs[len(segs)-1]
	fi, err := cur.Lstat(leaf)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, err
	}
	ent, rl, err := buildDownloadEntryFromRoot(cur, leaf, path.Join(dotGitLogical, rel), fi, manifestOnly, remaining())
	if err != nil {
		return false, err
	}
	return emit(ent, rl), nil
}

func walkGitInternalSubdirRoot(
	dirRoot *os.Root,
	logicalPrefix string,
	manifestOnly bool,
	remaining func() int64,
	emit func(sandboxdriver.DownloadEntry, int64) bool,
) error {
	f, err := dirRoot.Open(".")
	if err != nil {
		return err
	}
	des, rerr := f.ReadDir(-1)
	_ = f.Close()
	if rerr != nil {
		return rerr
	}
	sort.Slice(des, func(i, j int) bool { return des[i].Name() < des[j].Name() })
	for _, de := range des {
		name := de.Name()
		logical := path.Join(logicalPrefix, name)
		fi, lerr := dirRoot.Lstat(name)
		if lerr != nil {
			return lerr
		}
		ent, rl, berr := buildDownloadEntryFromRoot(dirRoot, name, logical, fi, manifestOnly, remaining())
		if berr != nil {
			return berr
		}
		if !emit(ent, rl) {
			return nil
		}
		if fi.IsDir() {
			subRoot, oerr := dirRoot.OpenRoot(name)
			if oerr != nil {
				return oerr
			}
			werr := walkGitInternalSubdirRoot(subRoot, logical, manifestOnly, remaining, emit)
			_ = subRoot.Close()
			if werr != nil {
				return werr
			}
		}
	}
	return nil
}

func buildDownloadEntryFromRoot(root *os.Root, name, logicalPath string, info fs.FileInfo, manifestOnly bool, maxRead int64) (sandboxdriver.DownloadEntry, int64, error) {
	ent := sandboxdriver.DownloadEntry{
		Path: logicalPath,
		Mode: uint32(info.Mode().Perm()),
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		tgt, err := root.Readlink(name)
		if err != nil {
			return sandboxdriver.DownloadEntry{}, 0, err
		}
		ent.Kind = "symlink"
		ent.SymlinkTarget = tgt
		return ent, int64(len(tgt)), nil
	case info.IsDir():
		ent.Kind = "dir"
		return ent, 0, nil
	case info.Mode().IsRegular():
		if !manifestOnly && info.Size() > maxRead {
			return ent, maxRead + 1, nil
		}
		f, err := root.Open(name)
		if err != nil {
			return sandboxdriver.DownloadEntry{}, 0, err
		}
		finfo, serr := f.Stat()
		if serr != nil {
			_ = f.Close()
			return sandboxdriver.DownloadEntry{}, 0, serr
		}
		if !finfo.Mode().IsRegular() || !os.SameFile(info, finfo) {
			_ = f.Close()
			return sandboxdriver.DownloadEntry{}, 0, fmt.Errorf("file changed during capture: %s", logicalPath)
		}
		if manifestOnly {
			h := sha256.New()
			n, cerr := io.Copy(h, f)
			_ = f.Close()
			if cerr != nil {
				return sandboxdriver.DownloadEntry{}, 0, cerr
			}
			ent.Kind = "file"
			ent.SHA256 = hex.EncodeToString(h.Sum(nil))
			return ent, n, nil
		}
		data, rerr := io.ReadAll(io.LimitReader(f, maxRead+1))
		_ = f.Close()
		if rerr != nil {
			return sandboxdriver.DownloadEntry{}, 0, rerr
		}
		if int64(len(data)) > maxRead {
			return ent, int64(len(data)), nil
		}
		sum := sha256.Sum256(data)
		ent.Kind = "file"
		ent.DataB64 = base64.StdEncoding.EncodeToString(data)
		ent.SHA256 = hex.EncodeToString(sum[:])
		return ent, int64(len(data)), nil
	default:
		ent.Kind = "other"
		return ent, 0, nil
	}
}

func buildDownloadEntry(fullPath, logicalPath string, info fs.FileInfo, manifestOnly bool, maxRead int64) (sandboxdriver.DownloadEntry, int64, error) {
	ent := sandboxdriver.DownloadEntry{
		Path: logicalPath,
		Mode: uint32(info.Mode().Perm()),
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		tgt, err := os.Readlink(fullPath)
		if err != nil {
			return sandboxdriver.DownloadEntry{}, 0, err
		}
		ent.Kind = "symlink"
		ent.SymlinkTarget = tgt
		return ent, int64(len(tgt)), nil
	case info.IsDir():
		ent.Kind = "dir"
		return ent, 0, nil
	case info.Mode().IsRegular():
		if !manifestOnly && info.Size() > maxRead {
			return ent, maxRead + 1, nil
		}
		f, err := os.Open(fullPath)
		if err != nil {
			return sandboxdriver.DownloadEntry{}, 0, err
		}
		finfo, serr := f.Stat()
		if serr != nil {
			_ = f.Close()
			return sandboxdriver.DownloadEntry{}, 0, serr
		}
		if !finfo.Mode().IsRegular() || !os.SameFile(info, finfo) {
			_ = f.Close()
			return sandboxdriver.DownloadEntry{}, 0, fmt.Errorf("file changed during capture: %s", logicalPath)
		}
		if manifestOnly {
			h := sha256.New()
			n, cerr := io.Copy(h, f)
			_ = f.Close()
			if cerr != nil {
				return sandboxdriver.DownloadEntry{}, 0, cerr
			}
			ent.Kind = "file"
			ent.SHA256 = hex.EncodeToString(h.Sum(nil))
			return ent, n, nil
		}
		data, rerr := io.ReadAll(io.LimitReader(f, maxRead+1))
		_ = f.Close()
		if rerr != nil {
			return sandboxdriver.DownloadEntry{}, 0, rerr
		}
		if int64(len(data)) > maxRead {
			return ent, int64(len(data)), nil
		}
		sum := sha256.Sum256(data)
		ent.Kind = "file"
		ent.DataB64 = base64.StdEncoding.EncodeToString(data)
		ent.SHA256 = hex.EncodeToString(sum[:])
		return ent, int64(len(data)), nil
	default:
		ent.Kind = "other"
		return ent, 0, nil
	}
}

func digestDownloadEntries(entries []sandboxdriver.DownloadEntry) string {
	h := sha256.New()
	for _, e := range entries {
		_, _ = fmt.Fprintf(h, "%s|%s|%04o|%s|%s\n", e.Path, e.Kind, e.Mode, e.SHA256, e.SymlinkTarget)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (d *Driver) PTYOpen(_ context.Context, req sandboxdriver.PTYOpenReq, notify sandboxdriver.Notifier) (sandboxdriver.PTYOpenResp, error) {
	d.logRequest(sandboxdriver.MethodPTYOpen, map[string]any{"sandbox_id": req.SandboxID})
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.PTYOpenResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.PTYOpenResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}

	argv := req.Argv
	if len(argv) == 0 {
		argv = []string{"/bin/sh"}
	}
	runDir := sb.workDir
	if strings.TrimSpace(req.Cwd) != "" && strings.TrimSpace(req.Cwd) != "." {
		resolved, rerr := resolveWithinWorkspace(sb.workDir, req.Cwd, false)
		if rerr != nil {
			return sandboxdriver.PTYOpenResp{}, rerr
		}
		runDir = resolved
	}

	cols := req.Cols
	if cols <= 0 {
		cols = 80
	}
	rows := req.Rows
	if rows <= 0 {
		rows = 24
	}
	envOverlay := make(map[string]string, len(req.Env)+2)
	for k, v := range req.Env {
		envOverlay[k] = v
	}
	envOverlay["COLUMNS"] = strconv.Itoa(cols)
	envOverlay["LINES"] = strconv.Itoa(rows)

	var (
		cmd       *exec.Cmd
		stdinPipe io.WriteCloser
		stdoutR   *os.File
		stdoutW   *os.File
	)
	env := d.buildCleanSandboxEnv(sb, envOverlay)
	err = sandboxdriver.RetryStartOnETXTBSY(context.Background(), func() error {
		c := exec.Command(argv[0], argv[1:]...)
		c.Dir = runDir
		c.Env = env
		setProcGroup(c)

		inP, perr := c.StdinPipe()
		if perr != nil {
			return perr
		}
		outR, outW, perr := os.Pipe()
		if perr != nil {
			_ = inP.Close()
			return perr
		}
		c.Stdout = outW
		c.Stderr = outW

		if serr := c.Start(); serr != nil {
			_ = inP.Close()
			_ = outR.Close()
			_ = outW.Close()
			return serr
		}
		cmd = c
		stdinPipe = inP
		stdoutR = outR
		stdoutW = outW
		return nil
	})
	if err != nil {
		return sandboxdriver.PTYOpenResp{}, fmt.Errorf("pty start %q: %w", argv[0], err)
	}
	_ = stdoutW.Close()

	ptyID := "pty_" + randomHex(8)
	streamEnabled := !d.cfg.DisableStreamResume
	streamID := ""
	if streamEnabled {
		streamID = "str_" + randomHex(8)
	}
	p := &fakePTY{
		id:            ptyID,
		streamID:      streamID,
		sandboxID:     sb.id,
		cmd:           cmd,
		stdin:         stdinPipe,
		cols:          cols,
		rows:          rows,
		done:          make(chan struct{}),
		streamEnabled: streamEnabled,
		streamNotify:  notify,
		replayCap:     d.cfg.StreamReplayCapacity,
	}

	sb.mu.Lock()
	sb.ptys[ptyID] = p
	if streamEnabled {
		sb.streams[streamID] = p
	}
	sb.mu.Unlock()

	go func() {
		defer close(p.done)
		defer func() { _ = stdoutR.Close() }()
		buf := make([]byte, 4096)
		for {
			n, rerr := stdoutR.Read(buf)
			if n > 0 {
				notif := sandboxdriver.PTYOutputNotif{
					SandboxID: sb.id,
					PTYID:     ptyID,
					DataB64:   base64.StdEncoding.EncodeToString(buf[:n]),
				}
				p.streamMu.Lock()
				if p.streamEnabled {
					p.lastSeq++
					notif.StreamID = p.streamID
					notif.Seq = p.lastSeq
					cp := notif
					p.appendStreamEventLocked(streamEvent{seq: notif.Seq, output: &cp})
				}
				nfy := p.streamNotify
				if nfy != nil {
					_ = nfy.NotifyPTYOutput(notif)
				}
				p.streamMu.Unlock()
			}
			if rerr != nil {
				break
			}
		}
		waitErr := cmd.Wait()
		exitCode := 0
		errMsg := ""
		if waitErr != nil {
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = 1
				errMsg = waitErr.Error()
			}
		}
		exitNotif := sandboxdriver.PTYExitNotif{
			SandboxID: sb.id,
			PTYID:     ptyID,
			ExitCode:  exitCode,
			Error:     errMsg,
		}
		p.streamMu.Lock()
		p.exited = true
		p.exitCode = exitCode
		if p.streamEnabled {
			p.lastSeq++
			exitNotif.StreamID = p.streamID
			exitNotif.Seq = p.lastSeq
			cp := exitNotif
			p.appendStreamEventLocked(streamEvent{seq: exitNotif.Seq, exit: &cp})
		}
		nfy := p.streamNotify
		if nfy != nil {
			_ = nfy.NotifyPTYExit(exitNotif)
		}
		p.streamMu.Unlock()

		sb.mu.Lock()
		delete(sb.ptys, ptyID)
		sb.mu.Unlock()
	}()

	return sandboxdriver.PTYOpenResp{PTYID: ptyID, StreamID: streamID}, nil
}

func (p *fakePTY) appendStreamEventLocked(ev streamEvent) {
	if p.replayCap <= 0 {
		p.replayBuf = nil
		p.earliestSeq = ev.seq + 1
		return
	}
	p.replayBuf = append(p.replayBuf, ev)
	if len(p.replayBuf) > p.replayCap {
		drop := len(p.replayBuf) - p.replayCap
		copy(p.replayBuf, p.replayBuf[drop:])
		for i := p.replayCap; i < len(p.replayBuf); i++ {
			p.replayBuf[i] = streamEvent{}
		}
		p.replayBuf = p.replayBuf[:p.replayCap]
	}
	p.earliestSeq = p.replayBuf[0].seq
}

// StreamAttach implements sandboxdriver.StreamResumeHandler, replaying buffered
// PTY notifications strictly after req.AfterSeq and signaling explicit truncation
// when older events have been evicted from the bounded ring buffer.
func (d *Driver) StreamAttach(_ context.Context, req sandboxdriver.StreamAttachReq, notify sandboxdriver.Notifier) (sandboxdriver.StreamAttachResp, error) {
	if d.cfg.DisableStreamResume {
		return sandboxdriver.StreamAttachResp{}, fmt.Errorf("%w: stream_resume capability is disabled", sandboxdriver.ErrNotSupported)
	}
	sbID := strings.TrimSpace(req.SandboxID)
	streamID := strings.TrimSpace(req.StreamID)
	if sbID == "" || streamID == "" {
		return sandboxdriver.StreamAttachResp{}, fmt.Errorf("%w: sandbox_id and stream_id are required", sandboxdriver.ErrInvalidParams)
	}
	sb, wasDestroyed, err := d.getSandbox(sbID)
	if err != nil {
		return sandboxdriver.StreamAttachResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.StreamAttachResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, sbID)
	}
	sb.mu.Lock()
	p, ok := sb.streams[streamID]
	sb.mu.Unlock()
	if !ok {
		return sandboxdriver.StreamAttachResp{}, fmt.Errorf("%w: stream %q", sandboxdriver.ErrNotFound, streamID)
	}

	p.streamMu.Lock()
	defer p.streamMu.Unlock()

	if notify != nil {
		p.streamNotify = notify
	}
	truncated := p.earliestSeq > 1 && req.AfterSeq < p.earliestSeq-1

	if notify != nil {
		for _, ev := range p.replayBuf {
			if ev.seq <= req.AfterSeq {
				continue
			}
			if ev.output != nil {
				_ = notify.NotifyPTYOutput(*ev.output)
			} else if ev.exit != nil {
				_ = notify.NotifyPTYExit(*ev.exit)
			}
		}
	}

	resp := sandboxdriver.StreamAttachResp{
		SandboxID:   sb.id,
		StreamID:    p.streamID,
		PTYID:       p.id,
		NextSeq:     p.lastSeq + 1,
		Truncated:   truncated,
		EarliestSeq: p.earliestSeq,
		Exited:      p.exited,
	}
	if p.exited {
		code := p.exitCode
		resp.ExitCode = &code
	}
	return resp, nil
}

func (d *Driver) PTYWrite(_ context.Context, req sandboxdriver.PTYWriteReq) (sandboxdriver.PTYWriteResp, error) {
	d.logRequest(sandboxdriver.MethodPTYWrite, map[string]any{"sandbox_id": req.SandboxID, "pty_id": req.PTYID})
	p, err := d.getPTY(req.SandboxID, req.PTYID)
	if err != nil {
		return sandboxdriver.PTYWriteResp{}, err
	}
	data, derr := base64.StdEncoding.DecodeString(req.DataB64)
	if derr != nil {
		return sandboxdriver.PTYWriteResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "invalid data_b64"}
	}
	n, werr := p.stdin.Write(data)
	if werr != nil {
		return sandboxdriver.PTYWriteResp{}, werr
	}
	return sandboxdriver.PTYWriteResp{BytesWritten: n}, nil
}

func (d *Driver) PTYResize(_ context.Context, req sandboxdriver.PTYResizeReq) (sandboxdriver.PTYResizeResp, error) {
	d.logRequest(sandboxdriver.MethodPTYResize, map[string]any{"sandbox_id": req.SandboxID, "pty_id": req.PTYID})
	p, err := d.getPTY(req.SandboxID, req.PTYID)
	if err != nil {
		return sandboxdriver.PTYResizeResp{}, err
	}
	if req.Cols <= 0 || req.Rows <= 0 {
		return sandboxdriver.PTYResizeResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "cols and rows must be positive"}
	}
	p.mu.Lock()
	p.cols = req.Cols
	p.rows = req.Rows
	p.mu.Unlock()
	return sandboxdriver.PTYResizeResp{}, nil
}

func (d *Driver) PTYClose(_ context.Context, req sandboxdriver.PTYCloseReq) (sandboxdriver.PTYCloseResp, error) {
	d.logRequest(sandboxdriver.MethodPTYClose, map[string]any{"sandbox_id": req.SandboxID, "pty_id": req.PTYID})
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil || wasDestroyed {
		return sandboxdriver.PTYCloseResp{}, nil
	}
	sb.mu.Lock()
	p, ok := sb.ptys[req.PTYID]
	delete(sb.ptys, req.PTYID)
	sb.mu.Unlock()
	if ok {
		closeFakePTY(p)
	}
	return sandboxdriver.PTYCloseResp{}, nil
}

func (d *Driver) getPTY(sandboxID, ptyID string) (*fakePTY, error) {
	sb, wasDestroyed, err := d.getSandbox(sandboxID)
	if err != nil {
		return nil, err
	}
	if wasDestroyed {
		return nil, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, sandboxID)
	}
	sb.mu.Lock()
	p, ok := sb.ptys[ptyID]
	sb.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: pty %q", sandboxdriver.ErrNotFound, ptyID)
	}
	return p, nil
}

func closeFakePTY(p *fakePTY) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()

	_ = p.stdin.Close()
	select {
	case <-p.done:
	case <-time.After(250 * time.Millisecond):
		killProcGroup(p.cmd)
		<-p.done
	}
}

func (d *Driver) Keepalive(_ context.Context, req sandboxdriver.KeepaliveReq) (sandboxdriver.KeepaliveResp, error) {
	return sandboxdriver.KeepaliveResp{
		Seq:        req.Seq,
		ReceivedAt: time.Now().UTC(),
	}, nil
}

func (d *Driver) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		sbs := make([]*fakeSandbox, 0, len(d.sandboxes))
		for _, sb := range d.sandboxes {
			sbs = append(sbs, sb)
		}
		d.sandboxes = make(map[string]*fakeSandbox)
		d.mu.Unlock()

		d.baseCancel()
		d.wg.Wait()
		for _, sb := range sbs {
			sb.mu.Lock()
			suspended := sb.state == sandboxdriver.StateSuspended
			sb.mu.Unlock()
			if suspended && !d.ownedRootDir && d.sleepEnabled() {
				// Clean driver exit/restart with persistent --root and sleep tiers:
				// preserve durable suspended disk + journal on disk (only sandbox.destroy
				// deletes them), while tearing down any live process handles.
				d.detachSuspendedSandboxOnClose(sb)
				continue
			}
			d.cleanupSandbox(sb)
		}
		if d.ownedRootDir && d.rootDir != "" {
			_ = os.RemoveAll(d.rootDir)
		}
	})
	return nil
}

func (d *Driver) detachSuspendedSandboxOnClose(sb *fakeSandbox) {
	sb.mu.Lock()
	ptys := make([]*fakePTY, 0, len(sb.ptys))
	for _, p := range sb.ptys {
		ptys = append(ptys, p)
	}
	procs := make([]*fakeProc, 0, len(sb.procs))
	for _, p := range sb.procs {
		procs = append(procs, p)
	}
	sb.ptys = make(map[string]*fakePTY)
	sb.streams = make(map[string]*fakePTY)
	sb.procs = make(map[string]*fakeProc)
	sb.mu.Unlock()

	for _, p := range ptys {
		closeFakePTY(p)
	}
	for _, p := range procs {
		closeFakeProc(p)
	}
	sb.sleep.closeStop()
	d.killStopped(sb)
}

// --- Path validation and filesystem helpers ---

func resolveWithinWorkspace(workDir, rawPath string, allowMissingLeaf bool) (string, error) {
	if rawPath == "" || strings.ContainsRune(rawPath, 0) || strings.ContainsRune(rawPath, '\\') {
		return "", fmt.Errorf("%w: invalid path %q", sandboxdriver.ErrPathViolation, rawPath)
	}
	if filepath.IsAbs(rawPath) || strings.HasPrefix(rawPath, "/") {
		return "", fmt.Errorf("%w: absolute path %q not allowed", sandboxdriver.ErrPathViolation, rawPath)
	}
	cleaned := path.Clean(rawPath)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: path %q escapes workspace", sandboxdriver.ErrPathViolation, rawPath)
	}
	candidate := filepath.Join(workDir, filepath.FromSlash(cleaned))
	if !withinDir(candidate, workDir) {
		return "", fmt.Errorf("%w: path %q escapes workspace", sandboxdriver.ErrPathViolation, rawPath)
	}

	// Refuse symlink traversal outside workspace (check target if exists, or deepest existing ancestor).
	if allowMissingLeaf {
		if info, err := os.Lstat(candidate); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: refusing write through symlink %q", sandboxdriver.ErrPathViolation, rawPath)
		}
		ancestor := resolveDeepestExisting(filepath.Dir(candidate))
		if ancestor != "" && !withinDir(ancestor, workDir) {
			return "", fmt.Errorf("%w: parent of %q escapes workspace via symlink", sandboxdriver.ErrPathViolation, rawPath)
		}
		return candidate, nil
	}

	if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
		if !withinDir(resolved, workDir) {
			return "", fmt.Errorf("%w: symlink %q escapes workspace", sandboxdriver.ErrPathViolation, rawPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	} else {
		ancestor := resolveDeepestExisting(filepath.Dir(candidate))
		if ancestor != "" && !withinDir(ancestor, workDir) {
			return "", fmt.Errorf("%w: parent of %q escapes workspace via symlink", sandboxdriver.ErrPathViolation, rawPath)
		}
	}
	return candidate, nil
}

func resolveWithinWorkspaceAllowSymlinkLeaf(workDir, rawPath string) (string, error) {
	if rawPath == "" || strings.ContainsRune(rawPath, 0) || strings.ContainsRune(rawPath, '\\') {
		return "", fmt.Errorf("%w: invalid path %q", sandboxdriver.ErrPathViolation, rawPath)
	}
	if filepath.IsAbs(rawPath) || strings.HasPrefix(rawPath, "/") {
		return "", fmt.Errorf("%w: absolute path %q not allowed", sandboxdriver.ErrPathViolation, rawPath)
	}
	cleaned := path.Clean(rawPath)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: path %q escapes workspace", sandboxdriver.ErrPathViolation, rawPath)
	}
	candidate := filepath.Join(workDir, filepath.FromSlash(cleaned))
	if !withinDir(candidate, workDir) {
		return "", fmt.Errorf("%w: path %q escapes workspace", sandboxdriver.ErrPathViolation, rawPath)
	}
	parent := resolveDeepestExisting(filepath.Dir(candidate))
	if parent != "" && !withinDir(parent, workDir) {
		return "", fmt.Errorf("%w: parent of %q escapes workspace via symlink", sandboxdriver.ErrPathViolation, rawPath)
	}
	return candidate, nil
}

func resolveDeepestExisting(p string) string {
	cur := filepath.Clean(p)
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Clean(resolved)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func withinDir(candidate, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(candidate))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func atomicWriteFile(target string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".yoke-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func normalizeIgnoreList(raw []string) map[string]bool {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]bool, len(raw))
	for _, r := range raw {
		p := strings.TrimSpace(r)
		if p == "" {
			continue
		}
		p = path.Clean(strings.ReplaceAll(p, "\\", "/"))
		p = strings.TrimPrefix(p, "./")
		p = strings.TrimSuffix(p, "/")
		if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") {
			continue
		}
		if looksLikeGitVariant(p) {
			continue
		}
		out[p] = true
	}
	return out
}

func shouldIgnore(rel string, ignoreSet map[string]bool) bool {
	for ig := range ignoreSet {
		if rel == ig || strings.HasPrefix(rel, ig+"/") {
			return true
		}
	}
	return false
}

func looksLikeGitVariant(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		var b strings.Builder
		b.Grow(len(seg))
		for _, r := range seg {
			if isHFSIgnorableRune(r) {
				continue
			}
			b.WriteRune(r)
		}
		s := b.String()
		if idx := strings.IndexByte(s, ':'); idx >= 0 {
			s = s[:idx]
		}
		s = strings.ToLower(strings.TrimRight(s, ". "))
		if s == ".git" {
			return true
		}
		if strings.HasPrefix(s, "git~") && len(s) > len("git~") {
			allDigits := true
			for i := len("git~"); i < len(s); i++ {
				if s[i] < '0' || s[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return true
			}
		}
	}
	return false
}

func isHFSIgnorableRune(r rune) bool {
	switch {
	case r == 0x00ad, r == 0x034f, r == 0x115f, r == 0x1160,
		r == 0x17b4, r == 0x17b5,
		r >= 0x180b && r <= 0x180e,
		r >= 0x200b && r <= 0x200f,
		r >= 0x202a && r <= 0x202e,
		r >= 0x2060 && r <= 0x2064,
		r >= 0x206a && r <= 0x206f,
		r == 0x3164, r == 0xfeff, r == 0xffa0:
		return true
	default:
		return false
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func cloneNonNilStrings(src []string) []string {
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func cloneProfileMap(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string][]string, len(src))
	for k, v := range src {
		out[k] = cloneNonNilStrings(v)
	}
	return out
}

func (d *Driver) sortedEgressProfileNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.egressProfiles) == 0 {
		return nil
	}
	names := make([]string, 0, len(d.egressProfiles))
	for k := range d.egressProfiles {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func (d *Driver) resolveEgressProfile(profile string) (refs []string, ok bool, configured []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.egressProfiles) == 0 {
		return nil, false, nil
	}
	configured = make([]string, 0, len(d.egressProfiles))
	for k := range d.egressProfiles {
		configured = append(configured, k)
	}
	sort.Strings(configured)
	r, exists := d.egressProfiles[profile]
	if !exists {
		return nil, false, configured
	}
	return cloneNonNilStrings(r), true, configured
}

func parseFakeEgressProfiles(raw string) (map[string][]string, error) {
	out := make(map[string][]string)
	for _, entry := range strings.Split(raw, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, fmt.Errorf("invalid --egress-profiles: empty entry in %q", raw)
		}
		name, rhs, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("invalid --egress-profiles entry %q: expected profile=ref[,ref...]", entry)
		}
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("invalid --egress-profiles entry %q: empty profile name", entry)
		}
		if err := sandboxdriver.ValidateEgressProfile(name); err != nil {
			return nil, fmt.Errorf("invalid --egress-profiles profile %q: %w", name, err)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("invalid --egress-profiles: duplicate profile %q", name)
		}
		rhs = strings.TrimSpace(rhs)
		if rhs == "" {
			out[name] = []string{}
			continue
		}
		parts := strings.Split(rhs, ",")
		refs := make([]string, 0, len(parts))
		for _, p := range parts {
			ref := strings.TrimSpace(p)
			if ref == "" {
				return nil, fmt.Errorf("invalid --egress-profiles entry %q: empty policy ref", entry)
			}
			refs = append(refs, ref)
		}
		out[name] = refs
	}
	return out, nil
}

func splitFakePolicyRef(ref string) (name, rev string, pinned bool) {
	if idx := strings.IndexByte(ref, '@'); idx >= 0 {
		return ref[:idx], ref[idx+1:], true
	}
	return ref, "", false
}

func policyRefsMatch(want, got []string) bool {
	if len(want) != len(got) {
		return false
	}
	if len(want) == 0 {
		return true
	}
	type parsed struct {
		rev    string
		pinned bool
	}
	gotByName := make(map[string]parsed, len(got))
	for _, g := range got {
		gName, gRev, gPinned := splitFakePolicyRef(strings.TrimSpace(g))
		if gName == "" {
			return false
		}
		if _, dup := gotByName[gName]; dup {
			return false
		}
		gotByName[gName] = parsed{rev: gRev, pinned: gPinned}
	}
	for _, w := range want {
		wName, wRev, wPinned := splitFakePolicyRef(strings.TrimSpace(w))
		g, ok := gotByName[wName]
		if !ok {
			return false
		}
		if wPinned && (!g.pinned || g.rev != wRev) {
			return false
		}
	}
	return true
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
