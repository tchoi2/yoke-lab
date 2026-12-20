package agy

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

const (
	defaultBinary         = "agy"
	defaultLeaseTTL       = 30 * time.Second
	defaultInterruptGrace = 300 * time.Millisecond
	defaultTermGrace      = 250 * time.Millisecond
	defaultExitWait       = 2 * time.Second
	maxStderrBytes        = 64 * 1024

	// EventTypeConversationReset is emitted when an agy turn starts a fresh
	// conversation because policy changed the compiled tool whitelist.
	EventTypeConversationReset = "harness.conversation_reset"

	// EventTypeConversationDBVerifyFailed is recorded when post-turn Zone 1
	// conversation DB verification or guard persistence fails instead of being
	// silently dropped.
	EventTypeConversationDBVerifyFailed = "harness.conversation_db_verify_failed"
)

// ErrConversationIDMismatch is returned when agy emits a conversation_id that
// differs from the pinned conversation ID for the session.
var ErrConversationIDMismatch = errors.New("agy conversation_id mismatch")

// BeforeStartReq is passed to a HarnessTransport that optionally implements
// BeforeStartHook (for example, remote Mode B transports preparing isolated HOME
// and session settings inside a remote sandbox before each turn).
type BeforeStartReq struct {
	AgentID              string
	PinnedConversationID string
	SettingsJSON         string
	AgentName            string
	ToolWhitelist        []string
	ExpectedGuard        *ConversationGuardExpectation
	WorkDir              string
	Policy               adapter.PolicyProfile
}

// BeforeStartResp returns the settings path, agent name, remote agy version,
// and optional verified trajectory_metadata_blob SHA-256 materialized/verified
// by BeforeStartHook.
type BeforeStartResp struct {
	SettingsPath           string
	AgentName              string
	AgyVersion             string
	VerifiedMainBlobSHA256 string
	Cleanup                func()
}

// BeforeStartHook is an optional interface that a HarnessTransport may implement
// to run per-turn HOME wipe and settings materialization inside a remote sandbox.
type BeforeStartHook interface {
	BeforeStart(ctx context.Context, req BeforeStartReq) (BeforeStartResp, error)
}

// PostTurnDBVerifyHook is an optional interface that a remote HarnessTransport
// may implement to pull and verify the newly created conversation SQLite DB
// after Turn 1 completes cleanly so Zone 1 pins MainBlobSHA256 for remote
// conversations identically to local Mode A.
type PostTurnDBVerifyHook interface {
	VerifyConversationDB(ctx context.Context, convID string, guard *ConversationGuardExpectation) (string, error)
}

// Config configures the Antigravity CLI (agy) HarnessAdapter.
type Config struct {
	Binary         string
	Store          store.Store
	LeaseTTL       time.Duration
	InterruptGrace time.Duration
	TermGrace      time.Duration
	Sandbox        sandbox.Provider
	AllowDomains   []string
	// HomeRootDir stores persistent per-agent isolated HOME directories across
	// per-turn agy respawns (wiped to allowlisted conversation DB files before
	// every turn). When empty, temporary per-agent dirs are created and cleaned
	// up on Terminate/Close.
	HomeRootDir string
	// PlaceholderLedger persists temporary bwrap extension-mask mountpoint
	// placeholders under DataDir so daemon startup and pre-turn scans safely
	// clean up unchanged leftovers after a hard crash.
	PlaceholderLedger *workspace.PlaceholderLedger
	// UseHostOAuth enables seeding the host user's Antigravity CLI OAuth token
	// (`~/.gemini/antigravity-cli/antigravity-oauth-token`) into each agent's
	// isolated HOME on local runs when no AGY_LLM_GATEWAY_URL is configured, and
	// syncing refreshed tokens back after each turn.
	UseHostOAuth bool
	// HostHomeDir optionally overrides os.UserHomeDir() when UseHostOAuth is true.
	HostHomeDir string
	Now         func() time.Time

	// GatewayCredential resolves the Zone 1 model key that the local egress broker
	// gateway swaps in for the in-jail placeholder, from the [[providers]] entry
	// whose kind ("openai" or "gemini", from the wire protocol) and normalized
	// base_url match the upstream. matched reports that such an entry exists even
	// when it resolved no key (the launch then fails closed). It is read per
	// launch and handed only to the broker, never to the jail. When nil no
	// credential is available; AGY_LLM_GATEWAY_API_KEY is never used as one.
	GatewayCredential func(upstream, kind string) (key, providerName string, matched bool)

	// GatewayRootCAs optionally replaces the roots used by the broker gateway to
	// verify the upstream TLS certificate (test CA injection only).
	GatewayRootCAs *x509.CertPool

	// GatewayAllowInsecureCredential is an explicit opt-in that lets the broker
	// gateway send the real Zone 1 key to a loopback upstream (tests only).
	// Without it a loopback upstream receives only the placeholder.
	GatewayAllowInsecureCredential bool
}

// Adapter implements adapter.HarnessAdapter for the Antigravity CLI (agy).
// Because agy hot-reloads workspace hooks.json and mcp_config.json mid-session
// on subsequent turns of a long-lived process, Adapter spawns one agy process
// per turn and resumes across turns with --conversation <pinned-id>, running
// HOME isolation wipe and compiled --settings creation before every turn.
type Adapter struct {
	cfg Config

	mu         sync.Mutex
	workers    map[string]*worker
	agentHomes map[string]ephemeralHome
	agentLocks map[string]*sync.Mutex

	verifiedBinPath string
	verifiedBinSize int64
	verifiedBinMod  int64
	verifiedVersion string
}

type ephemeralHome struct {
	path      string
	ephemeral bool
}

var _ adapter.HarnessAdapter = (*Adapter)(nil)

// New constructs an agy HarnessAdapter with safe defaults.
func New(cfg Config) (*Adapter, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("agy adapter: store is required")
	}
	if strings.TrimSpace(cfg.Binary) == "" {
		cfg.Binary = defaultBinary
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = defaultLeaseTTL
	}
	if cfg.InterruptGrace <= 0 {
		cfg.InterruptGrace = defaultInterruptGrace
	}
	if cfg.TermGrace <= 0 {
		cfg.TermGrace = defaultTermGrace
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Adapter{
		cfg:        cfg,
		workers:    make(map[string]*worker),
		agentHomes: make(map[string]ephemeralHome),
		agentLocks: make(map[string]*sync.Mutex),
	}, nil
}

func (a *Adapter) Descriptor() adapter.HarnessDescriptor {
	return Descriptor()
}

func (a *Adapter) now() time.Time {
	return a.cfg.Now().UTC()
}

func (a *Adapter) agentLock(agentID string) *sync.Mutex {
	a.mu.Lock()
	defer a.mu.Unlock()
	m, ok := a.agentLocks[agentID]
	if !ok {
		m = &sync.Mutex{}
		a.agentLocks[agentID] = m
	}
	return m
}

func (a *Adapter) verifyLocalAgyVersion(ctx context.Context) (string, error) {
	resolved, err := exec.LookPath(a.cfg.Binary)
	if err != nil {
		return "", &AgyVersionUnsupportedError{
			Binary:    a.cfg.Binary,
			Supported: SupportedAgyVersionsString(),
			Cause:     err,
		}
	}
	info, statErr := os.Stat(resolved)
	if statErr == nil {
		a.mu.Lock()
		if a.verifiedBinPath == resolved &&
			a.verifiedBinSize == info.Size() &&
			a.verifiedBinMod == info.ModTime().UnixNano() &&
			IsSupportedAgyVersion(a.verifiedVersion) {
			v := a.verifiedVersion
			a.mu.Unlock()
			return v, nil
		}
		a.mu.Unlock()
	}
	ver, derr := DetectAndVerifyAgyVersion(ctx, resolved)
	if derr != nil {
		return "", derr
	}
	if statErr == nil {
		a.mu.Lock()
		a.verifiedBinPath = resolved
		a.verifiedBinSize = info.Size()
		a.verifiedBinMod = info.ModTime().UnixNano()
		a.verifiedVersion = ver
		a.mu.Unlock()
	}
	return ver, nil
}

// Close stops all active workers and removes any ephemeral per-agent home dirs.
func (a *Adapter) Close() error {
	a.mu.Lock()
	ids := make([]string, 0, len(a.workers))
	for id := range a.workers {
		ids = append(ids, id)
	}
	homes := make([]ephemeralHome, 0, len(a.agentHomes))
	for k, h := range a.agentHomes {
		if h.ephemeral {
			homes = append(homes, h)
		}
		delete(a.agentHomes, k)
	}
	a.mu.Unlock()

	for _, id := range ids {
		_ = a.Terminate(context.Background(), id)
	}
	for _, h := range homes {
		if h.path != "" {
			_ = os.RemoveAll(h.path)
		}
	}
	return nil
}

// OwnedPIDs returns a sorted snapshot of OS PIDs currently running under this adapter.
func (a *Adapter) OwnedPIDs() []int {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []int
	for _, w := range a.workers {
		w.mu.Lock()
		if w.activeProc != nil && w.activePID > 0 {
			out = append(out, w.activePID)
		}
		w.mu.Unlock()
	}
	sort.Ints(out)
	return out
}

func (a *Adapter) resolveIsolatedHome(agentID string, policyEnv map[string]string) (string, error) {
	if explicit := strings.TrimSpace(policyEnv["HOME"]); explicit != "" {
		return cleanAbsPath(explicit), nil
	}
	a.mu.Lock()
	if existing, ok := a.agentHomes[agentID]; ok && existing.path != "" {
		a.mu.Unlock()
		return existing.path, nil
	}
	a.mu.Unlock()

	if root := strings.TrimSpace(a.cfg.HomeRootDir); root != "" {
		dir := filepath.Join(cleanAbsPath(root), sanitizeAgentDirName(agentID))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", fmt.Errorf("create persistent agy home %q: %w", dir, err)
		}
		a.mu.Lock()
		a.agentHomes[agentID] = ephemeralHome{path: dir, ephemeral: false}
		a.mu.Unlock()
		return dir, nil
	}

	dir, err := os.MkdirTemp("", "yoke-agy-home-"+sanitizeAgentDirName(agentID)+"-")
	if err != nil {
		return "", fmt.Errorf("create ephemeral agy home: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	dir = cleanAbsPath(dir)
	a.mu.Lock()
	a.agentHomes[agentID] = ephemeralHome{path: dir, ephemeral: true}
	a.mu.Unlock()
	return dir, nil
}

type cappedBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	origLen := len(p)
	if c.buf.Len() < c.max {
		rem := c.max - c.buf.Len()
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = c.buf.Write(p)
	}
	return origLen, nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.TrimSpace(c.buf.String())
}

type activeTurn struct {
	taskID      string
	sessionID   string
	turnSeq     int
	interrupted bool
	canceled    bool
	startCancel context.CancelFunc
	exitedCh    chan struct{}
}

type worker struct {
	adapter *Adapter

	agentID      string
	sessionID    string
	sessionKey   string
	holderID     string
	fenceToken   int64
	workDir      string
	isolatedHome string
	policy       adapter.PolicyProfile
	blockedEnv   []string
	transport    adapter.HarnessTransport

	mu              sync.Mutex
	nativeSessionID string
	turnActive      bool
	turnSeq         int
	currentTurn     *activeTurn
	activeProc      adapter.TransportProcess
	activePID       int
	closed          bool

	renewStopOnce sync.Once
	renewStopCh   chan struct{}
	renewDoneCh   chan struct{}

	releaseOnce sync.Once
}

func (w *worker) stopRenewer() {
	w.renewStopOnce.Do(func() {
		close(w.renewStopCh)
	})
	<-w.renewDoneCh
}

func (w *worker) releaseLease() {
	w.releaseOnce.Do(func() {
		_ = w.adapter.cfg.Store.ReleaseSessionLease(w.sessionKey, w.holderID, w.fenceToken)
	})
}

func (w *worker) runRenewer() {
	defer close(w.renewDoneCh)
	interval := w.adapter.cfg.LeaseTTL / 3
	if interval < 25*time.Millisecond {
		interval = 25 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-w.renewStopCh:
			return
		case <-ticker.C:
			_, err := w.adapter.cfg.Store.RenewSessionLease(
				w.sessionKey, w.holderID, w.fenceToken,
				w.adapter.cfg.LeaseTTL, w.adapter.now(),
			)
			if errors.Is(err, store.ErrLeaseLost) {
				w.mu.Lock()
				proc := w.activeProc
				w.closed = true
				w.mu.Unlock()
				if proc != nil {
					_ = proc.Kill()
				}
				return
			}
		}
	}
}

func (a *Adapter) getWorker(agentID string) *worker {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.workers[agentID]
}

func (a *Adapter) removeWorker(w *worker) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.workers[w.agentID] == w {
		delete(a.workers, w.agentID)
	}
}

// StartOrWake acquires the single-writer headless session lease and prepares
// the worker handle for per-turn agy launches.
func (a *Adapter) StartOrWake(ctx context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	if strings.TrimSpace(req.AgentID) == "" {
		return adapter.StartOrWakeResp{}, fmt.Errorf("agy start or wake: agent_id is required")
	}
	transport := req.Transport
	if transport == nil {
		if req.Executor != nil {
			return adapter.StartOrWakeResp{}, fmt.Errorf("agy StartOrWake: remote WorkspaceExecutor is not supported (requires HarnessTransport): %w", adapter.ErrUnsupportedCapability)
		}
		transport = a.NewLocalTransport()
	}
	if err := ctx.Err(); err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	lock := a.agentLock(req.AgentID)
	lock.Lock()
	defer lock.Unlock()

	if existing := a.getWorker(req.AgentID); existing != nil {
		existing.mu.Lock()
		closed := existing.closed
		nsid := existing.nativeSessionID
		if !closed {
			if req.WorkDir != "" {
				existing.workDir = req.WorkDir
			}
			existing.policy = req.Policy
			existing.blockedEnv = append([]string(nil), req.BlockedEnv...)
			if req.Transport != nil {
				existing.transport = req.Transport
			}
			if req.WakeMode == adapter.WakeModeFresh {
				existing.nativeSessionID = ""
				if req.SessionID != "" {
					existing.sessionID = req.SessionID
				}
				nsid = ""
			} else if nsid == "" && req.NativeSessionID != "" {
				if ValidateConversationID(req.NativeSessionID) == nil {
					existing.nativeSessionID = req.NativeSessionID
					nsid = req.NativeSessionID
				}
			}
		}
		existing.mu.Unlock()
		if !closed {
			return adapter.StartOrWakeResp{
				NativeSessionID: nsid,
				SessionKey:      existing.sessionKey,
				LeaseToken:      existing.fenceToken,
				PID:             0,
				Resumed:         nsid != "",
			}, nil
		}
	}

	nativeSID := strings.TrimSpace(req.NativeSessionID)
	resume := false
	switch req.WakeMode {
	case adapter.WakeModeResume:
		if nativeSID == "" {
			return adapter.StartOrWakeResp{}, fmt.Errorf("agy start or wake: native_session_id required for wake_mode=resume")
		}
		if err := ValidateConversationID(nativeSID); err != nil {
			return adapter.StartOrWakeResp{}, fmt.Errorf("agy start or wake: %w", err)
		}
		resume = true
	case adapter.WakeModeFresh:
		nativeSID = ""
		resume = false
	default:
		if nativeSID != "" {
			if err := ValidateConversationID(nativeSID); err != nil {
				return adapter.StartOrWakeResp{}, fmt.Errorf("agy start or wake: %w", err)
			}
			resume = true
		}
	}

	var isoHome string
	if !transport.IsRemote() {
		var herr error
		isoHome, herr = a.resolveIsolatedHome(req.AgentID, req.Policy.Env)
		if herr != nil {
			return adapter.StartOrWakeResp{}, herr
		}
	}

	sessionKey := resolveSessionKey(req.SessionKey, nativeSID, req.SessionID, req.AgentID)
	holderID := req.HolderID
	if holderID == "" {
		holderID = "headless:" + req.AgentID + ":" + uuid.NewString()
	}

	lease, err := a.cfg.Store.AcquireSessionLeaseWithRole(sessionKey, holderID, "headless", req.Role, a.cfg.LeaseTTL, a.now())
	if err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	w := &worker{
		adapter:         a,
		agentID:         req.AgentID,
		sessionID:       req.SessionID,
		sessionKey:      sessionKey,
		holderID:        holderID,
		fenceToken:      lease.FenceToken,
		workDir:         req.WorkDir,
		isolatedHome:    isoHome,
		policy:          req.Policy,
		blockedEnv:      append([]string(nil), req.BlockedEnv...),
		transport:       transport,
		nativeSessionID: nativeSID,
		renewStopCh:     make(chan struct{}),
		renewDoneCh:     make(chan struct{}),
	}

	a.mu.Lock()
	a.workers[req.AgentID] = w
	a.mu.Unlock()

	go w.runRenewer()

	return adapter.StartOrWakeResp{
		NativeSessionID: nativeSID,
		SessionKey:      sessionKey,
		LeaseToken:      lease.FenceToken,
		PID:             0,
		Resumed:         resume,
	}, nil
}

// RunTask executes one turn by running BeforeStart (HOME allowlist wipe + compiled
// --settings file outside HOME and workspace), launching a dedicated agy process,
// streaming NDJSON with strict conversation-ID pinning and bounded accumulators,
// summing per-step usage, and terminating the process cleanly at turn end.
func (a *Adapter) RunTask(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	w := a.getWorker(req.AgentID)
	if w == nil {
		return adapter.TaskOutcome{}, adapter.ErrNotAwake
	}
	prompt := coalescePrompt(req)
	if strings.TrimSpace(prompt) == "" {
		return adapter.TaskOutcome{}, fmt.Errorf("agy run task: empty prompt and inbox_batch")
	}

	sessionID := req.SessionID
	if sessionID == "" {
		sessionID = w.sessionID
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return adapter.TaskOutcome{}, adapter.ErrNotAwake
	}
	if w.turnActive {
		w.mu.Unlock()
		return adapter.TaskOutcome{}, adapter.ErrTurnActive
	}
	w.turnSeq++
	turnSeq := w.turnSeq
	pinnedConvID := w.nativeSessionID
	pol := w.policy
	workDir := w.workDir
	isoHome := w.isolatedHome
	transport := w.transport
	blockedEnv := append([]string(nil), w.blockedEnv...)
	startCtx, startCancel := context.WithCancel(ctx)
	defer startCancel()

	turn := &activeTurn{
		taskID:      req.TaskID,
		sessionID:   sessionID,
		turnSeq:     turnSeq,
		startCancel: startCancel,
		exitedCh:    make(chan struct{}),
	}
	w.turnActive = true
	w.currentTurn = turn
	w.mu.Unlock()

	defer func() {
		w.mu.Lock()
		if w.currentTurn == turn {
			w.turnActive = false
			w.currentTurn = nil
			w.activeProc = nil
			w.activePID = 0
		}
		w.mu.Unlock()
		close(turn.exitedCh)
	}()

	turnStart := a.now()
	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     turnStart,
			Layer:         adapter.LayerLifecycle,
			Type:          "turn.started",
			AgentID:       req.AgentID,
			TaskID:        req.TaskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     pinnedConvID,
			Trusted:       true,
			Payload: map[string]any{
				"idempotency_key": req.IdempotencyKey,
			},
		})
	}

	// Require the local agy binary version to be in SupportedAgyVersions before preparing or launching
	// a turn so SQLite DDL and protobuf schema drift fails closed immediately.
	verifiedVersion := ""
	if _, isLocal := transport.(*LocalTransport); isLocal {
		var verr error
		verifiedVersion, verr = a.verifyLocalAgyVersion(ctx)
		if verr != nil {
			return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: verr.Error()}, verr
		}
	}

	// Compile strictly validated agy --settings JSON (including literal-dir denies on <HOME>/.gemini)
	// and policy-compiled main-agent tool whitelist.
	settingsHome := isoHome
	if transport.IsRemote() {
		settingsHome = ""
	}
	agySettingsJSON, err := CompileSettingsJSONForHome(pol, settingsHome)
	if err != nil {
		return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: err.Error()}, err
	}
	toolWhitelist := CompileToolWhitelist(pol, ToolWhitelistOptions{
		AllowWebSearch: len(a.cfg.AllowDomains) > 0,
		Interactive:    false,
	})
	wantWhitelistJSON, err := canonicalToolWhitelistJSON(toolWhitelist)
	if err != nil {
		return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: err.Error()}, err
	}

	// Resolve per-conversation Zone 1 guard (custom agent name + tool whitelist +
	// optional main-blob SHA-256 byte-pin). Because agy persists the agent
	// definition in conversations/<id>.db and ignores --agent on resume:
	//   - If policy changed the compiled whitelist, start a fresh conversation and
	//     emit an explicit harness.conversation_reset event.
	//   - If Zone 1 has no guard record for pinnedConvID (for example after an
	//     import, rehydrate, or crash between writes), start a fresh conversation
	//     safely and emit harness.conversation_reset with reason "guard_missing".
	//   - If resuming with the same whitelist, verify AgentID ownership and pinned
	//     agy version, reuse the recorded agent name, and verify
	//     trajectory_metadata_blob row 'main' before launching agy.
	const danglingExportsNote = "existing session exports referencing previous_conversation_id now dangle after conversation reset"
	emitConversationReset := func(reason, prevConvID string, prevTools []string, summary string) {
		_, _ = a.cfg.Store.RecordAgentEvent(req.AgentID, EventTypeConversationReset, summary+"; "+danglingExportsNote, a.now())
		if sink != nil {
			payload := map[string]any{
				"reason":                   reason,
				"previous_conversation_id": prevConvID,
				"new_tools":                toolWhitelist,
				"exports_note":             danglingExportsNote,
			}
			if len(prevTools) > 0 {
				payload["previous_tools"] = prevTools
			}
			sink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     a.now(),
				Layer:         adapter.LayerHarness,
				Type:          EventTypeConversationReset,
				AgentID:       req.AgentID,
				TaskID:        req.TaskID,
				SessionID:     sessionID,
				TurnSeq:       turnSeq,
				Harness:       HarnessID,
				NativeRef:     prevConvID,
				Trusted:       true,
				Payload:       payload,
			})
		}
	}

	var (
		agentName        string
		expectedGuard    *ConversationGuardExpectation
		savedMainBlobSHA string
		needSaveGuard    = true
	)
	if pinnedConvID != "" {
		recGuard, found, gerr := a.cfg.Store.GetAgyConversationGuard(pinnedConvID)
		if gerr != nil {
			return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: gerr.Error()}, gerr
		}
		if found {
			if strings.TrimSpace(recGuard.AgentID) == "" || recGuard.AgentID != req.AgentID {
				terr := &ConversationTamperError{
					ConversationID: pinnedConvID,
					Reason:         fmt.Sprintf("Zone 1 guard agent_id mismatch: recorded %q, requested %q", recGuard.AgentID, req.AgentID),
				}
				return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: terr.Error()}, terr
			}
			if recGuard.AgyVersion != "" && !IsSupportedAgyVersion(recGuard.AgyVersion) {
				verr := &AgyVersionUnsupportedError{
					Binary:    a.cfg.Binary,
					Detected:  recGuard.AgyVersion,
					Supported: SupportedAgyVersionsString(),
				}
				return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: verr.Error()}, verr
			}
			if recGuard.ToolWhitelistJSON != wantWhitelistJSON {
				prevConvID := pinnedConvID
				var prevTools []string
				_ = json.Unmarshal([]byte(recGuard.ToolWhitelistJSON), &prevTools)
				pinnedConvID = ""
				w.mu.Lock()
				w.nativeSessionID = ""
				w.mu.Unlock()

				summary := fmt.Sprintf("reset agy conversation %s because policy tool whitelist changed (%v -> %v)", prevConvID, prevTools, toolWhitelist)
				emitConversationReset("policy_tool_whitelist_changed", prevConvID, prevTools, summary)
			} else {
				agentName = recGuard.CustomAgentName
				savedMainBlobSHA = recGuard.MainBlobSHA256
				expectedGuard = &ConversationGuardExpectation{
					ConversationID:  pinnedConvID,
					CustomAgentName: agentName,
					ToolWhitelist:   append([]string(nil), toolWhitelist...),
					IsoHome:         isoHome,
					MainBlobSHA256:  savedMainBlobSHA,
				}
				needSaveGuard = false
			}
		} else {
			prevConvID := pinnedConvID
			pinnedConvID = ""
			w.mu.Lock()
			w.nativeSessionID = ""
			w.mu.Unlock()

			summary := fmt.Sprintf("reset agy conversation %s because no Zone 1 custom agent guard record exists", prevConvID)
			emitConversationReset("guard_missing", prevConvID, nil, summary)
		}
	}
	if agentName == "" {
		var nerr error
		agentName, nerr = GenerateRandomAgentName()
		if nerr != nil {
			return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: nerr.Error()}, nerr
		}
	}

	// BeforeStart: allowlist-only HOME wipe + conversation DB scrub/guard verification
	// + custom main agent + unconditional PreToolUse deny hook + settings file outside HOME and workspace.
	var settingsPath string
	var cleanupSettings func()
	if hook, ok := transport.(BeforeStartHook); ok {
		bresp, berr := hook.BeforeStart(ctx, BeforeStartReq{
			AgentID:              req.AgentID,
			PinnedConversationID: pinnedConvID,
			SettingsJSON:         agySettingsJSON,
			AgentName:            agentName,
			ToolWhitelist:        toolWhitelist,
			ExpectedGuard:        expectedGuard,
			WorkDir:              workDir,
			Policy:               pol,
		})
		if berr != nil {
			return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: berr.Error()}, berr
		}
		if strings.TrimSpace(bresp.AgyVersion) != "" {
			if verr := VerifyAgyVersionString(a.cfg.Binary, bresp.AgyVersion); verr != nil {
				if bresp.Cleanup != nil {
					bresp.Cleanup()
				}
				return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: verr.Error()}, verr
			}
			verifiedVersion = strings.TrimSpace(bresp.AgyVersion)
		} else if transport.IsRemote() {
			if bresp.Cleanup != nil {
				bresp.Cleanup()
			}
			verr := &AgyVersionUnsupportedError{
				Binary:    a.cfg.Binary,
				Detected:  "",
				Supported: SupportedAgyVersionsString(),
			}
			return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: verr.Error()}, verr
		}
		if pinnedConvID != "" && bresp.VerifiedMainBlobSHA256 != "" && bresp.VerifiedMainBlobSHA256 != savedMainBlobSHA {
			savedMainBlobSHA = bresp.VerifiedMainBlobSHA256
			_ = a.cfg.Store.UpsertAgyConversationGuard(store.AgyConversationGuard{
				ConversationID:    pinnedConvID,
				AgentID:           req.AgentID,
				CustomAgentName:   agentName,
				ToolWhitelistJSON: wantWhitelistJSON,
				MainBlobSHA256:    bresp.VerifiedMainBlobSHA256,
				AgyVersion:        verifiedVersion,
			}, a.now())
		}
		settingsPath = bresp.SettingsPath
		if strings.TrimSpace(bresp.AgentName) != "" {
			agentName = strings.TrimSpace(bresp.AgentName)
		}
		cleanupSettings = bresp.Cleanup
	} else if transport.IsRemote() {
		rerr := errors.New("agy remote transport must implement BeforeStartHook for HOME wipe, DB guard verification, and version pinning")
		return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: rerr.Error()}, rerr
	} else {
		if werr := WipeIsolatedHomeAllowlist(isoHome, pinnedConvID); werr != nil {
			return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: werr.Error()}, werr
		}
		if a.shouldUseHostOAuth(transport, pol.Env) {
			if oerr := SeedIsolatedHomeOAuth(a.cfg.HostHomeDir, isoHome); oerr != nil {
				return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: oerr.Error()}, oerr
			}
			defer func() {
				_ = SyncBackRefreshedOAuthToken(a.cfg.HostHomeDir, isoHome)
			}()
		}
		if pinnedConvID != "" {
			dbPath, derr := ConversationDBPath(isoHome, pinnedConvID)
			if derr != nil {
				return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: derr.Error()}, derr
			}
			verifiedSHA, serr := ScrubAndVerifyConversationDB(dbPath, expectedGuard)
			if serr != nil {
				return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: serr.Error()}, serr
			}
			if verifiedSHA != "" && verifiedSHA != savedMainBlobSHA {
				savedMainBlobSHA = verifiedSHA
				_ = a.cfg.Store.UpsertAgyConversationGuard(store.AgyConversationGuard{
					ConversationID:    pinnedConvID,
					AgentID:           req.AgentID,
					CustomAgentName:   agentName,
					ToolWhitelistJSON: wantWhitelistJSON,
					MainBlobSHA256:    verifiedSHA,
					AgyVersion:        verifiedVersion,
				}, a.now())
			}
		}
		art, serr := WriteSessionArtifacts(agySettingsJSON, isoHome, workDir)
		if serr != nil {
			return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: serr.Error()}, serr
		}
		settingsPath = art.SettingsPath
		cleanupSettings = art.Cleanup
		if _, _, gerr := WriteIsolatedHomeGuardFiles(isoHome, agentName, toolWhitelist, art.DenyScriptPath); gerr != nil {
			cleanupSettings()
			return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: gerr.Error()}, gerr
		}
	}
	if cleanupSettings != nil {
		defer cleanupSettings()
	}

	// Build agy launch arguments (always launching with --agent <agentName>).
	launchPol := pol
	if a.shouldUseHostOAuth(transport, pol.Env) {
		launchPol.Model = NormalizeOAuthModelID(pol.Model, pol.Env["YOKE_EFFORT"])
	}
	args := BuildHeadlessArgsForVersion(launchPol, pinnedConvID, settingsPath, agentName, verifiedVersion)

	// Build process env (never mutating pol.Env).
	procEnv := make(map[string]string, len(pol.Env)+8)
	maps.Copy(procEnv, pol.Env)
	if !transport.IsRemote() && isoHome != "" {
		procEnv["HOME"] = isoHome
		procEnv["XDG_CONFIG_HOME"] = filepath.Join(isoHome, ".xdg_config")
		procEnv["XDG_CACHE_HOME"] = filepath.Join(isoHome, ".xdg_cache")
	}
	procEnv["AGY_CLI_DISABLE_AUTO_UPDATE"] = "true"
	procEnv["ANTIGRAVITY_SENTRY_SAMPLE_RATE"] = "0"
	delete(procEnv, "ANTIGRAVITY_OTEL_ENABLED")
	if caPath := resolveGatewayCAPath(procEnv); caPath != "" {
		procEnv["SSL_CERT_FILE"] = caPath
		procEnv["AGY_LLM_GATEWAY_CA_CERT"] = caPath
	}

	var agentToken string
	if !transport.IsRemote() {
		agentToken = agentproc.GenerateToken()
	}

	// Check whether Interrupt arrived while BeforeStart was running.
	w.mu.Lock()
	alreadyInterrupted := turn.interrupted || turn.canceled
	w.mu.Unlock()
	if alreadyInterrupted {
		return adapter.TaskOutcome{Status: adapter.TaskCanceled, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: "interrupted"}, nil
	}

	proc, serr := transport.Start(startCtx, adapter.ProcessSpec{
		Argv:                     append([]string{a.cfg.Binary}, args...),
		Env:                      procEnv,
		WorkDir:                  workDir,
		AgentID:                  req.AgentID,
		AgentToken:               agentToken,
		BlockedEnv:               blockedEnv,
		SettingsJSON:             pol.SettingsJSON, // preserves workspace_policy for bwrap jail RO/denied mounts
		TrustWorkspaceExtensions: pol.TrustWorkspaceExtensions,
	})
	if serr != nil {
		w.mu.Lock()
		intDuringStart := turn.interrupted || turn.canceled
		w.mu.Unlock()
		if intDuringStart {
			return adapter.TaskOutcome{Status: adapter.TaskCanceled, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: "interrupted"}, nil
		}
		return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: serr.Error()}, serr
	}

	pid := proc.PID()
	if pid > 0 {
		agentproc.RegisterPID(pid, req.AgentID)
	}
	if agentToken != "" {
		agentproc.RegisterToken(agentToken, req.AgentID)
	}

	w.mu.Lock()
	w.activeProc = proc
	w.activePID = pid
	interruptedAtStart := turn.interrupted || turn.canceled
	w.mu.Unlock()

	if interruptedAtStart {
		_ = proc.Kill()
		_, _ = proc.Wait()
		_ = proc.Close()
		if pid > 0 {
			agentproc.UnregisterPID(pid)
		}
		if agentToken != "" {
			agentproc.UnregisterToken(agentToken)
		}
		return adapter.TaskOutcome{Status: adapter.TaskCanceled, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: "interrupted"}, nil
	}

	stderrBuf := &cappedBuffer{max: maxStderrBytes}
	stderrDoneCh := make(chan struct{})
	if sr := proc.Stderr(); sr != nil {
		go func() {
			defer close(stderrDoneCh)
			_, _ = io.Copy(stderrBuf, sr)
		}()
	} else {
		close(stderrDoneCh)
	}

	procDoneCh := make(chan struct{})
	var exitCode int
	var waitErr error
	go func() {
		defer close(procDoneCh)
		exitCode, waitErr = proc.Wait()
	}()

	defer func() {
		_ = proc.Close()
		<-procDoneCh
		<-stderrDoneCh
		if pid > 0 {
			agentproc.UnregisterPID(pid)
		}
		if agentToken != "" {
			agentproc.UnregisterToken(agentToken)
		}
	}()

	// Watch context cancellation and escalate SIGINT -> SIGTERM -> SIGKILL within <= 1s.
	cancelStopCh := make(chan struct{})
	cancelDoneCh := make(chan struct{})
	go func() {
		defer close(cancelDoneCh)
		select {
		case <-cancelStopCh:
			return
		case <-ctx.Done():
			w.mu.Lock()
			turn.canceled = true
			w.mu.Unlock()
			a.escalateInterruptProc(proc, procDoneCh)
		}
	}()
	defer func() {
		close(cancelStopCh)
		<-cancelDoneCh
	}()

	// Write the single user turn NDJSON frame to stdin.
	userFrame, err := EncodeUserMessage(prompt)
	if err != nil {
		_ = proc.Kill()
		<-procDoneCh
		return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: err.Error()}, err
	}
	if in := proc.Stdin(); in != nil {
		if _, werr := in.Write(userFrame); werr != nil {
			_ = proc.Kill()
			<-procDoneCh
			return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: pinnedConvID, Error: werr.Error()}, werr
		}
	}

	// Stream stdout NDJSON frames with strict conversation-ID pinning and bounded accumulators.
	reader := NewBoundedLineReader(proc.Stdout(), MaxNDJSONLineBytes)
	textAccum := newBoundedTextAccumulator(MaxReportAccumBytes)

	var (
		expectedConvID      = pinnedConvID
		activeModel         = strings.TrimSpace(pol.Model)
		stepInputTokens     int64
		stepOutputTokens    int64
		stepThinkingTokens  int64
		stepCacheReadTokens int64
		hasStepUsage        bool
		hadModelActivity    bool
		invokedSubagent     bool
		malformedLines      int
		finalResult         *WireResult
		streamErr           error
	)

	checkConvID := func(got string, requirePresent bool, raw json.RawMessage) error {
		if got == "" {
			if requirePresent {
				return fmt.Errorf("%w: missing conversation_id in init frame", ErrConversationIDMismatch)
			}
			return nil
		}
		if verr := ValidateConversationID(got); verr != nil {
			return fmt.Errorf("%w: %v", ErrConversationIDMismatch, verr)
		}
		if expectedConvID == "" {
			// Persist the Zone 1 guard BEFORE publishing nativeSessionID so a crash
			// or store error never exposes an unguarded conversation ID.
			if needSaveGuard {
				if uerr := a.cfg.Store.UpsertAgyConversationGuard(store.AgyConversationGuard{
					ConversationID:    got,
					AgentID:           req.AgentID,
					CustomAgentName:   agentName,
					ToolWhitelistJSON: wantWhitelistJSON,
					AgyVersion:        verifiedVersion,
				}, a.now()); uerr != nil {
					return fmt.Errorf("persist agy conversation guard for %q: %w", got, uerr)
				}
				needSaveGuard = false
			}
			expectedConvID = got
			w.mu.Lock()
			w.nativeSessionID = got
			w.mu.Unlock()
			return nil
		}
		if got != expectedConvID {
			if sink != nil {
				sink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     a.now(),
					Layer:         adapter.LayerHarness,
					Type:          "harness.session_id_mismatch",
					AgentID:       req.AgentID,
					TaskID:        req.TaskID,
					SessionID:     sessionID,
					TurnSeq:       turnSeq,
					Harness:       HarnessID,
					NativeRef:     expectedConvID,
					Trusted:       true,
					Payload: map[string]any{
						"expected_conversation_id": expectedConvID,
						"received_conversation_id": got,
					},
					RawPayload: raw,
				})
			}
			return fmt.Errorf("%w: expected %q, got %q", ErrConversationIDMismatch, expectedConvID, got)
		}
		return nil
	}

	for {
		line, rerr := reader.ReadLine()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if errors.Is(rerr, ErrLineTooLarge) {
			malformedLines++
			if malformedLines > MaxMalformedLines {
				streamErr = fmt.Errorf("agy stream exceeded malformed/oversized line limit (%d): %w", MaxMalformedLines, ErrLineTooLarge)
				_ = proc.Kill()
				break
			}
			continue
		}
		if rerr != nil {
			streamErr = rerr
			break
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}

		wf, perr := ParseWireFrame(line)
		if perr != nil {
			malformedLines++
			if malformedLines > MaxMalformedLines {
				streamErr = fmt.Errorf("agy stream exceeded malformed JSON line limit (%d): %w", MaxMalformedLines, perr)
				_ = proc.Kill()
				break
			}
			continue
		}

		switch wf.Event {
		case "init":
			if cerr := checkConvID(wf.EffectiveConversationID(), true, wf.Raw); cerr != nil {
				streamErr = cerr
				_ = proc.Kill()
				break
			}
			if wf.Init != nil && strings.TrimSpace(wf.Init.Model) != "" {
				activeModel = strings.TrimSpace(wf.Init.Model)
			}
			if sink != nil {
				payload := map[string]any{
					"conversation_id": expectedConvID,
				}
				if wf.Init != nil {
					payload["model"] = wf.Init.Model
					payload["cwd"] = wf.Init.Cwd
					payload["permission_mode"] = wf.Init.PermissionMode
				}
				sink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     a.now(),
					Layer:         adapter.LayerHarness,
					Type:          "harness.init",
					AgentID:       req.AgentID,
					TaskID:        req.TaskID,
					SessionID:     sessionID,
					TurnSeq:       turnSeq,
					Harness:       HarnessID,
					NativeRef:     expectedConvID,
					Trusted:       true,
					Payload:       payload,
					RawPayload:    wf.Raw,
				})
			}

		case "step_update":
			if cerr := checkConvID(wf.EffectiveConversationID(), false, wf.Raw); cerr != nil {
				streamErr = cerr
				_ = proc.Kill()
				break
			}
			su := wf.StepUpdate
			if su == nil {
				continue
			}
			if isSubagentStepUpdate(su) {
				hadModelActivity = true
				invokedSubagent = true
			}
			if su.StepType == "agent_response" {
				if su.TextDelta != "" {
					hadModelActivity = true
					textAccum.WriteString(su.TextDelta)
				}
				if strings.EqualFold(su.State, "DONE") && su.Usage != nil {
					hasStepUsage = true
					hadModelActivity = true
					stepInputTokens += maxInt64(0, su.Usage.InputTokens)
					stepOutputTokens += maxInt64(0, su.Usage.OutputTokens)
					stepThinkingTokens += maxInt64(0, su.Usage.ThinkingTokens)
					stepCacheReadTokens += maxInt64(0, su.Usage.CacheReadTokens)
				}
				if sink != nil {
					payload := map[string]any{
						"step_index": su.StepIndex,
						"state":      su.State,
					}
					if su.TextDelta != "" {
						payload["text_delta"] = capStringPreview(su.TextDelta, MaxToolPreviewBytes)
					}
					if strings.EqualFold(su.State, "DONE") && su.Usage != nil {
						stepOut := maxInt64(0, su.Usage.OutputTokens) + maxInt64(0, su.Usage.ThinkingTokens)
						stepCost, known := provider.EstimateCatalogCostUSD(activeModel, su.Usage.InputTokens, su.Usage.CacheReadTokens, stepOut)
						payload["input_tokens"] = su.Usage.InputTokens
						payload["output_tokens"] = su.Usage.OutputTokens
						payload["thinking_tokens"] = su.Usage.ThinkingTokens
						payload["cache_read_tokens"] = su.Usage.CacheReadTokens
						if known {
							payload["cost_usd"] = stepCost
						}
					}
					sink.EmitEvent(adapter.Event{
						SchemaVersion: adapter.SchemaVersionC6,
						Timestamp:     a.now(),
						Layer:         adapter.LayerTrajectory,
						Type:          "assistant.message",
						AgentID:       req.AgentID,
						TaskID:        req.TaskID,
						SessionID:     sessionID,
						TurnSeq:       turnSeq,
						Harness:       HarnessID,
						NativeRef:     expectedConvID,
						Trusted:       true,
						Payload:       payload,
						RawPayload:    wf.Raw,
					})
				}
			} else if su.StepType == "tool" || su.StepType == "subagent" {
				hadModelActivity = true
				if strings.EqualFold(su.State, "DONE") && su.Usage != nil {
					hasStepUsage = true
					stepInputTokens += maxInt64(0, su.Usage.InputTokens)
					stepOutputTokens += maxInt64(0, su.Usage.OutputTokens)
					stepThinkingTokens += maxInt64(0, su.Usage.ThinkingTokens)
					stepCacheReadTokens += maxInt64(0, su.Usage.CacheReadTokens)
				}
				if sink != nil {
					evType := "tool.call"
					if strings.EqualFold(su.State, "DONE") || strings.EqualFold(su.State, "ERROR") {
						evType = "tool.result"
					}
					toolName := su.ToolName
					if toolName == "" && su.ToolInfo != nil {
						toolName = su.ToolInfo.Name
					}
					payload := map[string]any{
						"step_index": su.StepIndex,
						"state":      su.State,
						"tool_name":  toolName,
					}
					if su.ToolInfo != nil {
						if len(su.ToolInfo.Parameters) > 0 {
							payload["parameters"] = capStringPreview(string(su.ToolInfo.Parameters), MaxToolPreviewBytes)
						}
						if su.ToolInfo.Output != "" {
							payload["output"] = capStringPreview(su.ToolInfo.Output, MaxToolPreviewBytes)
						}
						if su.ToolInfo.Error != nil {
							payload["error_type"] = su.ToolInfo.Error.Type
							payload["error_message"] = capStringPreview(su.ToolInfo.Error.Message, MaxToolPreviewBytes)
						}
					}
					sink.EmitEvent(adapter.Event{
						SchemaVersion: adapter.SchemaVersionC6,
						Timestamp:     a.now(),
						Layer:         adapter.LayerTrajectory,
						Type:          evType,
						AgentID:       req.AgentID,
						TaskID:        req.TaskID,
						SessionID:     sessionID,
						TurnSeq:       turnSeq,
						Harness:       HarnessID,
						NativeRef:     expectedConvID,
						Trusted:       true,
						Payload:       payload,
						RawPayload:    wf.Raw,
					})
				}
			} else if strings.EqualFold(su.State, "DONE") && su.Usage != nil {
				hasStepUsage = true
				stepInputTokens += maxInt64(0, su.Usage.InputTokens)
				stepOutputTokens += maxInt64(0, su.Usage.OutputTokens)
				stepThinkingTokens += maxInt64(0, su.Usage.ThinkingTokens)
				stepCacheReadTokens += maxInt64(0, su.Usage.CacheReadTokens)
			}

		case "result":
			if cerr := checkConvID(wf.EffectiveConversationID(), false, wf.Raw); cerr != nil {
				streamErr = cerr
				_ = proc.Kill()
				break
			}
			if wf.Result != nil {
				resCopy := *wf.Result
				finalResult = &resCopy
			}
			// End of turn: close stdin so agy exits cleanly and checkpoints SQLite WAL.
			if in := proc.Stdin(); in != nil {
				_ = in.Close()
			}
			break
		}

		if streamErr != nil || finalResult != nil {
			break
		}
	}

	// Close stdin and wait cleanly for the per-turn process to exit so SQLite checkpoints WAL.
	if in := proc.Stdin(); in != nil {
		_ = in.Close()
	}
	if streamErr != nil {
		_ = proc.Kill()
		<-procDoneCh
	} else {
		exitTimer := time.NewTimer(defaultExitWait)
		select {
		case <-procDoneCh:
			exitTimer.Stop()
		case <-exitTimer.C:
			a.escalateInterruptProc(proc, procDoneCh)
		}
	}
	<-stderrDoneCh

	// After Turn 1 completes cleanly, strictly verify the newly created
	// trajectory_metadata_blob 'main' row and pin its SHA-256 in Zone 1 so
	// subsequent resumes fast-path identical bytes and catch any drift.
	if streamErr == nil && expectedConvID != "" && savedMainBlobSHA == "" {
		recordDBVerifyErr := func(phase string, verr error) {
			if verr == nil {
				return
			}
			summary := fmt.Sprintf("post-turn agy conversation DB %s failed for %s: %v", phase, expectedConvID, verr)
			_, _ = a.cfg.Store.RecordAgentEvent(req.AgentID, EventTypeConversationDBVerifyFailed, summary, a.now())
			if sink != nil {
				sink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     a.now(),
					Layer:         adapter.LayerHarness,
					Type:          EventTypeConversationDBVerifyFailed,
					AgentID:       req.AgentID,
					TaskID:        req.TaskID,
					SessionID:     sessionID,
					TurnSeq:       turnSeq,
					Harness:       HarnessID,
					NativeRef:     expectedConvID,
					Trusted:       true,
					Payload: map[string]any{
						"phase":           phase,
						"conversation_id": expectedConvID,
						"error":           verr.Error(),
					},
				})
			}
		}
		postGuard := &ConversationGuardExpectation{
			ConversationID:  expectedConvID,
			CustomAgentName: agentName,
			ToolWhitelist:   toolWhitelist,
			IsoHome:         isoHome,
		}
		if !transport.IsRemote() && isoHome != "" {
			if dbPath, derr := ConversationDBPath(isoHome, expectedConvID); derr != nil {
				recordDBVerifyErr("path", derr)
			} else if blobSHA, serr := ScrubAndVerifyConversationDB(dbPath, postGuard); serr != nil {
				recordDBVerifyErr("verify", serr)
			} else if blobSHA != "" {
				savedMainBlobSHA = blobSHA
				if uerr := a.cfg.Store.UpsertAgyConversationGuard(store.AgyConversationGuard{
					ConversationID:    expectedConvID,
					AgentID:           req.AgentID,
					CustomAgentName:   agentName,
					ToolWhitelistJSON: wantWhitelistJSON,
					MainBlobSHA256:    blobSHA,
					AgyVersion:        verifiedVersion,
				}, a.now()); uerr != nil {
					recordDBVerifyErr("upsert", uerr)
				}
			}
		} else if transport.IsRemote() {
			if verifier, ok := transport.(PostTurnDBVerifyHook); ok {
				if blobSHA, serr := verifier.VerifyConversationDB(ctx, expectedConvID, postGuard); serr != nil {
					recordDBVerifyErr("remote_verify", serr)
				} else if blobSHA != "" {
					savedMainBlobSHA = blobSHA
					if uerr := a.cfg.Store.UpsertAgyConversationGuard(store.AgyConversationGuard{
						ConversationID:    expectedConvID,
						AgentID:           req.AgentID,
						CustomAgentName:   agentName,
						ToolWhitelistJSON: wantWhitelistJSON,
						MainBlobSHA256:    blobSHA,
						AgyVersion:        verifiedVersion,
					}, a.now()); uerr != nil {
						recordDBVerifyErr("remote_upsert", uerr)
					}
				}
			}
		}
	}

	w.mu.Lock()
	wasInterrupted := turn.interrupted
	wasCanceled := turn.canceled
	w.mu.Unlock()

	latencyMS := maxInt64(0, a.now().Sub(turnStart).Milliseconds())
	totalOutTokens := stepOutputTokens + stepThinkingTokens

	usageRec := adapter.UsageRecord{
		SchemaVersion:   adapter.SchemaVersionC8,
		CostSource:      adapter.CostSourceAdapter,
		AgentID:         req.AgentID,
		TaskID:          req.TaskID,
		SessionID:       sessionID,
		TurnSeq:         turnSeq,
		InputTokens:     stepInputTokens,
		OutputTokens:    totalOutTokens,
		CacheReadTokens: stepCacheReadTokens,
		LatencyMS:       latencyMS,
		Harness:         HarnessID,
		Model:           activeModel,
		Provider:        inferProviderFromModel(activeModel),
	}

	// Price per-step turn tokens via yoke's model catalog; NEVER report $0 as tracked
	// for a charged or unpriced turn.
	if hasStepUsage && (stepInputTokens > 0 || totalOutTokens > 0 || stepCacheReadTokens > 0) {
		if costUSD, known := provider.EstimateCatalogCostUSD(activeModel, stepInputTokens, stepCacheReadTokens, totalOutTokens); known {
			usageRec.CostUSD = costUSD
		} else {
			usageRec.CostUntracked = true
			usageRec.CostUntrackedReason = "unknown_model"
		}
	} else if hadModelActivity || (finalResult != nil && strings.EqualFold(finalResult.Status, "SUCCESS")) {
		usageRec.CostUntracked = true
		if wasInterrupted || wasCanceled || (finalResult != nil && strings.EqualFold(finalResult.FinishedReason, "interrupted")) {
			usageRec.CostUntrackedReason = "interrupted_before_usage"
		} else {
			usageRec.CostUntrackedReason = "missing_step_usage"
		}
	}
	if invokedSubagent {
		usageRec.CostUntracked = true
		usageRec.CostUntrackedReason = "subagent_usage_unreported"
	}

	if sink != nil {
		sink.EmitUsage(usageRec)
	}

	rawReport := textAccum.String()
	if finalResult != nil && strings.TrimSpace(finalResult.Response) != "" {
		// Prefer bounded result.Response when available (cap before adapter.CapReport).
		rawReport = capReportInput(finalResult.Response, MaxReportAccumBytes)
	}

	status := adapter.TaskCompleted
	var outcomeErr error
	var outcomeErrStr string

	switch {
	case streamErr != nil:
		status = adapter.TaskFailed
		outcomeErr = streamErr
		outcomeErrStr = streamErr.Error()
		if rawReport == "" {
			rawReport = outcomeErrStr
		}
	case wasCanceled || ctx.Err() != nil:
		status = adapter.TaskCanceled
		if ctx.Err() != nil {
			outcomeErr = ctx.Err()
			outcomeErrStr = ctx.Err().Error()
		} else {
			outcomeErrStr = "canceled"
		}
		if rawReport == "" {
			rawReport = outcomeErrStr
		}
	case wasInterrupted || (finalResult != nil && strings.EqualFold(finalResult.FinishedReason, "interrupted")):
		status = adapter.TaskCanceled
		outcomeErrStr = "interrupted"
		if finalResult != nil && strings.TrimSpace(finalResult.Error) != "" {
			outcomeErrStr = strings.TrimSpace(finalResult.Error)
		}
		if rawReport == "" {
			rawReport = outcomeErrStr
		}
	case finalResult == nil:
		status = adapter.TaskFailed
		stderrMsg := stderrBuf.String()
		if waitErr != nil {
			outcomeErr = waitErr
			outcomeErrStr = waitErr.Error()
		} else if stderrMsg != "" {
			outcomeErrStr = fmt.Sprintf("agy exited (code %d) without result: %s", exitCode, stderrMsg)
			outcomeErr = errors.New(outcomeErrStr)
		} else {
			outcomeErrStr = fmt.Sprintf("agy exited (code %d) without emitting a result frame", exitCode)
			outcomeErr = errors.New(outcomeErrStr)
		}
		if rawReport == "" {
			rawReport = outcomeErrStr
		}
	case !strings.EqualFold(finalResult.Status, "SUCCESS"):
		status = adapter.TaskFailed
		outcomeErrStr = strings.TrimSpace(finalResult.Error)
		if outcomeErrStr == "" {
			outcomeErrStr = strings.TrimSpace(finalResult.FinishedReason)
		}
		if outcomeErrStr == "" {
			outcomeErrStr = fmt.Sprintf("agy turn failed with status %q", finalResult.Status)
		}
		if rawReport == "" {
			rawReport = outcomeErrStr
		}
	}

	cappedReport, truncated := adapter.CapReport(rawReport, pol.ReportCapBytes)

	if sink != nil {
		evType := "task.completed"
		switch status {
		case adapter.TaskFailed:
			evType = "task.failed"
		case adapter.TaskCanceled:
			evType = "task.canceled"
		}
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     a.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          evType,
			AgentID:       req.AgentID,
			TaskID:        req.TaskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     expectedConvID,
			Trusted:       true,
			Payload: map[string]any{
				"status":           string(status),
				"report_truncated": truncated,
				"cost_delta_usd":   usageRec.CostUSD,
				"cost_untracked":   usageRec.CostUntracked,
				"error":            outcomeErrStr,
			},
		})
	}

	return adapter.TaskOutcome{
		Status:          status,
		Report:          cappedReport,
		ReportTruncated: truncated,
		UsageDelta:      usageRec,
		TurnSeq:         turnSeq,
		NativeSessionID: expectedConvID,
		Error:           outcomeErrStr,
	}, outcomeErr
}

// Deliver rejects mid-turn messages because agy runs one isolated process per turn.
func (a *Adapter) Deliver(ctx context.Context, req adapter.DeliverReq) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w := a.getWorker(req.AgentID)
	if w == nil {
		return adapter.ErrNotAwake
	}
	w.mu.Lock()
	closed := w.closed
	active := w.turnActive
	w.mu.Unlock()
	if closed {
		return adapter.ErrNotAwake
	}
	if active {
		if req.Mode == adapter.ModeSteer {
			return adapter.ErrUnsupportedCapability
		}
		return adapter.ErrTurnActive
	}
	return fmt.Errorf("agy deliver: agent %q has no active turn (use RunTask to dispatch queued inbox items)", req.AgentID)
}

// Interrupt delivers SIGINT to the running agy process, waits briefly for an
// interrupted result and clean exit, then escalates SIGTERM -> SIGKILL so
// interruption always completes within <= 1s.
func (a *Adapter) Interrupt(ctx context.Context, agentID string, expectedTurn int) error {
	w := a.getWorker(agentID)
	if w == nil {
		return adapter.ErrNotAwake
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return adapter.ErrNotAwake
	}
	if !w.turnActive || w.currentTurn == nil {
		w.mu.Unlock()
		return nil
	}
	if expectedTurn != 0 && expectedTurn != w.turnSeq {
		w.mu.Unlock()
		return nil
	}
	w.currentTurn.interrupted = true
	proc := w.activeProc
	exitedCh := w.currentTurn.exitedCh
	startCancel := w.currentTurn.startCancel
	w.mu.Unlock()

	if proc == nil {
		if startCancel != nil {
			startCancel()
		}
		waitTimer := time.NewTimer(a.cfg.InterruptGrace + a.cfg.TermGrace)
		defer waitTimer.Stop()
		select {
		case <-exitedCh:
		case <-waitTimer.C:
		case <-ctx.Done():
		}
		return nil
	}
	a.escalateInterruptProcWithCtx(ctx, proc, exitedCh)
	return nil
}

func (a *Adapter) escalateInterruptProc(proc adapter.TransportProcess, doneCh <-chan struct{}) {
	a.escalateInterruptProcWithCtx(context.Background(), proc, doneCh)
}

func (a *Adapter) escalateInterruptProcWithCtx(ctx context.Context, proc adapter.TransportProcess, doneCh <-chan struct{}) {
	if proc == nil {
		return
	}
	_ = proc.Signal("INT")
	tInt := time.NewTimer(a.cfg.InterruptGrace)
	defer tInt.Stop()
	select {
	case <-doneCh:
		return
	case <-tInt.C:
	case <-ctx.Done():
		_ = proc.Kill()
		return
	}

	_ = proc.Signal("TERM")
	tTerm := time.NewTimer(a.cfg.TermGrace)
	defer tTerm.Stop()
	select {
	case <-doneCh:
		return
	case <-tTerm.C:
	case <-ctx.Done():
		_ = proc.Kill()
		return
	}

	_ = proc.Kill()
	tKill := time.NewTimer(500 * time.Millisecond)
	defer tKill.Stop()
	select {
	case <-doneCh:
	case <-tKill.C:
	}
}

// CancelTask cancels the active turn if taskID matches (or is empty).
func (a *Adapter) CancelTask(ctx context.Context, agentID, taskID string) error {
	w := a.getWorker(agentID)
	if w == nil {
		return adapter.ErrNotAwake
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return adapter.ErrNotAwake
	}
	if !w.turnActive || w.currentTurn == nil {
		w.mu.Unlock()
		return nil
	}
	if taskID != "" && w.currentTurn.taskID != taskID {
		w.mu.Unlock()
		return nil
	}
	w.currentTurn.canceled = true
	turnSeq := w.turnSeq
	w.mu.Unlock()
	return a.Interrupt(ctx, agentID, turnSeq)
}

// Sleep stops any running per-turn process cleanly, releases the headless
// session lease, and removes the worker handle (preserving the agent's isolated
// HOME DB for future resume).
func (a *Adapter) Sleep(ctx context.Context, agentID string) error {
	lock := a.agentLock(agentID)
	lock.Lock()
	defer lock.Unlock()

	w := a.getWorker(agentID)
	if w == nil {
		return nil
	}
	w.mu.Lock()
	w.closed = true
	proc := w.activeProc
	var exitedCh chan struct{}
	if w.currentTurn != nil {
		exitedCh = w.currentTurn.exitedCh
	}
	w.mu.Unlock()

	if proc != nil && exitedCh != nil {
		a.escalateInterruptProcWithCtx(ctx, proc, exitedCh)
	}
	w.stopRenewer()
	a.removeWorker(w)
	w.releaseLease()
	return nil
}

// Terminate forcefully stops any running process, releases the session lease,
// and cleans up ephemeral isolated HOME directories.
func (a *Adapter) Terminate(ctx context.Context, agentID string) error {
	lock := a.agentLock(agentID)
	lock.Lock()
	defer lock.Unlock()

	w := a.getWorker(agentID)
	if w != nil {
		w.mu.Lock()
		w.closed = true
		proc := w.activeProc
		var exitedCh chan struct{}
		if w.currentTurn != nil {
			exitedCh = w.currentTurn.exitedCh
		}
		w.mu.Unlock()

		if proc != nil {
			_ = proc.Kill()
			if exitedCh != nil {
				select {
				case <-exitedCh:
				case <-time.After(time.Second):
				}
			}
		}
		w.stopRenewer()
		a.removeWorker(w)
		w.releaseLease()
	}

	a.mu.Lock()
	if h, ok := a.agentHomes[agentID]; ok && h.ephemeral {
		delete(a.agentHomes, agentID)
		a.mu.Unlock()
		if h.path != "" {
			_ = os.RemoveAll(h.path)
		}
		return nil
	}
	a.mu.Unlock()
	return nil
}

func (a *Adapter) RespondPermission(_ context.Context, _ adapter.PermissionDecision) error {
	return adapter.ErrUnsupportedCapability
}

func (a *Adapter) AttachPTY(_ context.Context, _ adapter.AttachPTYReq) error {
	return adapter.ErrUnsupportedCapability
}

func (a *Adapter) Fork(_ context.Context, _ adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{}, adapter.ErrUnsupportedCapability
}

// BuildHeadlessArgs constructs the CLI argv (excluding binary) for a single agy turn.
func BuildHeadlessArgs(pol adapter.PolicyProfile, pinnedConvID, settingsPath string) []string {
	return BuildHeadlessArgsWithAgent(pol, pinnedConvID, settingsPath, "")
}

func (a *Adapter) shouldUseHostOAuth(transport adapter.HarnessTransport, polEnv map[string]string) bool {
	if a == nil || !a.cfg.UseHostOAuth {
		return false
	}
	if transport != nil && transport.IsRemote() {
		return false
	}
	if strings.TrimSpace(polEnv["AGY_LLM_GATEWAY_URL"]) != "" {
		return false
	}
	if strings.TrimSpace(os.Getenv("AGY_LLM_GATEWAY_URL")) != "" {
		return false
	}
	return true
}

// BuildHeadlessArgsWithAgent constructs the CLI argv (excluding binary) for a
// single agy turn, optionally binding a yoke-generated custom main agent via --agent.
//
// This form targets the agy 1.5.x flag set; callers that know the agy version
// must use BuildHeadlessArgsForVersion so 1.6+ also gets --no-server.
func BuildHeadlessArgsWithAgent(pol adapter.PolicyProfile, pinnedConvID, settingsPath, agentName string) []string {
	return BuildHeadlessArgsForVersion(pol, pinnedConvID, settingsPath, agentName, "")
}

// BuildHeadlessArgsForVersion is BuildHeadlessArgsWithAgent for a known agy
// version. From agy 1.6.0 on it appends --no-server so a headless turn always
// runs its own embedded server and can never attach to a shared CLI server,
// instead of relying only on the wiped isolated HOME hiding the server's
// discovery files. --no-server is unknown on 1.5.x, so older versions (and an
// empty or unparsable version) keep the unchanged argv.
func BuildHeadlessArgsForVersion(pol adapter.PolicyProfile, pinnedConvID, settingsPath, agentName, agyVersion string) []string {
	agyMode, skipPerms := MapPermissionMode(pol.PermissionMode)
	args := []string{
		"-p=",
		"--input-format", "stream-json",
		"--output-format", "stream-json",
		"--mode", agyMode,
		"--disable-slash-commands",
	}
	if AgyVersionAtLeast(agyVersion, 1, 6, 0) {
		args = append(args, "--no-server")
	}
	if skipPerms {
		args = append(args, "--dangerously-skip-permissions")
	}
	if strings.TrimSpace(agentName) != "" {
		args = append(args, "--agent", strings.TrimSpace(agentName))
	}
	if pinnedConvID != "" {
		args = append(args, "--conversation", pinnedConvID)
	}
	if m := strings.TrimSpace(pol.Model); m != "" {
		args = append(args, "--model", m)
	}
	if eff := strings.TrimSpace(pol.Env["YOKE_EFFORT"]); eff != "" {
		args = append(args, "--effort", eff)
	}
	if strings.TrimSpace(settingsPath) != "" {
		args = append(args, "--settings", settingsPath)
	}
	return args
}

// buildHeadlessEnv strips foreign harness credentials, daemon secrets, and telemetry
// opt-in vars, enforces AGY_CLI_DISABLE_AUTO_UPDATE=true and ANTIGRAVITY_SENTRY_SAMPLE_RATE=0,
// and injects yoke agent markers.
func buildHeadlessEnv(extra map[string]string, extraBlocked []string, agentID, agentToken string) []string {
	merged := make(map[string]string, len(extra)+4)
	maps.Copy(merged, extra)
	merged["AGY_CLI_DISABLE_AUTO_UPDATE"] = "true"
	merged["ANTIGRAVITY_SENTRY_SAMPLE_RATE"] = "0"
	delete(merged, "ANTIGRAVITY_OTEL_ENABLED")
	if caPath := resolveGatewayCAPath(merged); caPath != "" {
		merged["SSL_CERT_FILE"] = caPath
		merged["AGY_LLM_GATEWAY_CA_CERT"] = caPath
	}

	blocked := append(append([]string(nil), foreignCredentialEnvVars...), extraBlocked...)
	return agentproc.SanitizeHarnessEnv(os.Environ(), merged, blocked, agentID, agentToken)
}

// foreignCredentialEnvVars are other harnesses' credentials, the daemon's top-level
// provider keys and the telemetry opt-in, stripped from every agy launch (jailed or not).
var foreignCredentialEnvVars = []string{
	"ANTHROPIC_API_KEY",
	"ANTHROPIC_AUTH_TOKEN",
	"CLAUDE_CODE_OAUTH_TOKEN",
	"OPENCODE_SERVER_PASSWORD",
	"OPENAI_API_KEY",
	"GEMINI_API_KEY",
	"GOOGLE_API_KEY",
	"LOCAL_API_KEY",
	"ANTIGRAVITY_OTEL_ENABLED",
}

func resolveSessionKey(sessionKey, nativeSID, sessionID, agentID string) string {
	switch {
	case sessionKey != "":
		return sessionKey
	case nativeSID != "":
		return nativeSID
	case sessionID != "":
		return sessionID
	default:
		return agentID
	}
}

func coalescePrompt(req adapter.RunTaskReq) string {
	return adapter.CoalescePrompt(req)
}

func inferProviderFromModel(model string) string {
	low := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(low, "gemini"), strings.HasPrefix(low, "google/"):
		return "gemini"
	case strings.HasPrefix(low, "claude"), strings.HasPrefix(low, "anthropic/"):
		return "anthropic"
	case strings.HasPrefix(low, "gpt-"), strings.HasPrefix(low, "o1"), strings.HasPrefix(low, "o3"), strings.HasPrefix(low, "o4"), strings.HasPrefix(low, "openai/"):
		return "openai"
	default:
		return "agy-gateway"
	}
}

func capReportInput(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	headBudget := maxBytes / 4
	tailBudget := maxBytes - headBudget
	head := truncateUTF8Head(s, headBudget)
	tail := trimLeadingInvalidUTF8(s[len(s)-tailBudget:])
	omitted := len(s) - len(head) - len(tail)
	if omitted < 0 {
		omitted = 0
	}
	return fmt.Sprintf("%s\n\n[... truncated %d bytes ...]\n\n%s", head, omitted, tail)
}

func isSubagentStepUpdate(su *WireStepUpdate) bool {
	if su == nil {
		return false
	}
	if strings.Contains(strings.ToLower(strings.TrimSpace(su.StepType)), "subagent") {
		return true
	}
	toolName := strings.ToLower(strings.TrimSpace(su.ToolName))
	if toolName == "" && su.ToolInfo != nil {
		toolName = strings.ToLower(strings.TrimSpace(su.ToolInfo.Name))
	}
	switch toolName {
	case "invoke_subagent", "define_subagent", "browser_subagent", "run_workflow", "swarm":
		return true
	}
	return strings.Contains(toolName, "subagent")
}

func canonicalToolWhitelistJSON(tools []string) (string, error) {
	sorted := make([]string, 0, len(tools))
	seen := make(map[string]bool, len(tools))
	for _, t := range tools {
		nt := strings.TrimSpace(t)
		if nt == "" || seen[nt] {
			continue
		}
		seen[nt] = true
		sorted = append(sorted, nt)
	}
	sort.Strings(sorted)
	b, err := json.Marshal(sorted)
	if err != nil {
		return "", fmt.Errorf("marshal canonical agy tool whitelist: %w", err)
	}
	return string(b), nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
