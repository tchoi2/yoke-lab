package opencode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	defaultBinary         = "opencode"
	defaultLeaseTTL       = 30 * time.Second
	defaultStartupTimeout = 15 * time.Second
	defaultSleepTimeout   = 10 * time.Second
)

// Config configures the opencode C1 HarnessAdapter.
type Config struct {
	Binary string
	// ServerURL connects to an existing opencode server when Standalone is false.
	// If empty and Standalone is false, the adapter lazily starts ONE shared local
	// `opencode serve` subprocess inside a sealed isolated XDG root shared across agents
	// whose server-level policy config hash matches.
	ServerURL string
	// ServerPassword optionally provides the Basic Auth password for an external ServerURL.
	// If empty when ServerURL != "", falls back to os.Getenv("OPENCODE_SERVER_PASSWORD") if set.
	// Managed servers always generate a fresh random 32-byte hex password automatically.
	ServerPassword string
	// SharedRoot optionally specifies the isolated root directory for the managed shared server.
	// If empty, Adapter allocates a temporary isolated directory and removes it in Close().
	SharedRoot string
	// Standalone spawns a private per-agent `opencode serve` subprocess with isolated
	// HOME/XDG_* directories inside the agent's work/temp dir and tears down its process
	// group cleanly on Sleep (0 MB RAM, 0 processes).
	Standalone     bool
	Sandbox        sandbox.Provider
	AllowDomains   []string
	Store          store.Store
	LeaseTTL       time.Duration
	StartupTimeout time.Duration
	SleepTimeout   time.Duration
	HTTPClient     *http.Client
	Now            func() time.Time
	// PTYRunner optionally overrides interactive PTY execution for testability.
	PTYRunner func(ctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error
}

// Adapter implements adapter.HarnessAdapter for OpenCode v2.2.6 over HTTP/SSE.
type Adapter struct {
	cfg    Config
	client *Client

	mu            sync.Mutex
	workers       map[string]*worker
	ptyPIDs       map[int]struct{}
	ptySrvPIDs    map[int]struct{}
	agentLocks    map[string]*sync.Mutex
	standaloneDir map[string]string // fallback temp dirs when WorkDir == ""

	serverMu         sync.Mutex
	sharedSrv        *managedServer
	sharedRoot       string
	sharedRootOwned  bool
	sharedConfigHash string
}

var _ adapter.HarnessAdapter = (*Adapter)(nil)

// New constructs an opencode HarnessAdapter with sane defaults.
func New(cfg Config) (*Adapter, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("opencode adapter: store is required")
	}
	if cfg.Binary == "" {
		cfg.Binary = defaultBinary
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = defaultLeaseTTL
	}
	if cfg.StartupTimeout <= 0 {
		cfg.StartupTimeout = defaultStartupTimeout
	}
	if cfg.SleepTimeout <= 0 {
		cfg.SleepTimeout = defaultSleepTimeout
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	a := &Adapter{
		cfg:           cfg,
		client:        NewClient(cfg.HTTPClient),
		workers:       make(map[string]*worker),
		ptyPIDs:       make(map[int]struct{}),
		ptySrvPIDs:    make(map[int]struct{}),
		agentLocks:    make(map[string]*sync.Mutex),
		standaloneDir: make(map[string]string),
	}
	if a.cfg.PTYRunner == nil {
		a.cfg.PTYRunner = a.defaultPTYRunner
	}
	return a, nil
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

// Close sleeps all awake workers, stops any lazily-started shared opencode server,
// and cleans up any adapter-owned temporary shared isolated root directory.
func (a *Adapter) Close() error {
	a.mu.Lock()
	agentIDs := make([]string, 0, len(a.workers))
	for id := range a.workers {
		agentIDs = append(agentIDs, id)
	}
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), a.cfg.SleepTimeout)
	defer cancel()
	for _, id := range agentIDs {
		_ = a.Sleep(ctx, id)
	}

	a.serverMu.Lock()
	srv := a.sharedSrv
	a.sharedSrv = nil
	a.sharedConfigHash = ""
	rootToClean := ""
	if a.sharedRootOwned && a.sharedRoot != "" {
		rootToClean = a.sharedRoot
		a.sharedRoot = ""
		a.sharedRootOwned = false
	}
	a.serverMu.Unlock()

	if srv != nil {
		srv.Stop(a.cfg.SleepTimeout)
	}
	if rootToClean != "" {
		_ = os.RemoveAll(rootToClean)
	}
	return nil
}

// OwnedPIDs returns a sorted snapshot of all OS PIDs currently managed by this adapter
// (shared server if running, standalone per-agent servers, and active PTY processes).
func (a *Adapter) OwnedPIDs() []int {
	pidSet := make(map[int]struct{})

	a.serverMu.Lock()
	if a.sharedSrv != nil && !a.sharedSrv.Exited() && a.sharedSrv.PID() > 0 {
		pidSet[a.sharedSrv.PID()] = struct{}{}
	}
	a.serverMu.Unlock()

	a.mu.Lock()
	for _, w := range a.workers {
		if w.standaloneSrv != nil && !w.standaloneSrv.Exited() && w.standaloneSrv.PID() > 0 {
			pidSet[w.standaloneSrv.PID()] = struct{}{}
		}
	}
	for pid := range a.ptyPIDs {
		if pid > 0 {
			pidSet[pid] = struct{}{}
		}
	}
	for pid := range a.ptySrvPIDs {
		if pid > 0 {
			pidSet[pid] = struct{}{}
		}
	}
	a.mu.Unlock()

	out := make([]int, 0, len(pidSet))
	for pid := range pidSet {
		out = append(out, pid)
	}
	sort.Ints(out)
	return out
}

// SharedServerURL returns the active shared server URL if configured or lazily started.
func (a *Adapter) SharedServerURL() string {
	if a.cfg.Standalone {
		return ""
	}
	if a.cfg.ServerURL != "" {
		return trimBaseURL(a.cfg.ServerURL)
	}
	a.serverMu.Lock()
	defer a.serverMu.Unlock()
	if a.sharedSrv != nil && !a.sharedSrv.Exited() {
		return a.sharedSrv.URL()
	}
	return ""
}

// SharedServerRoot returns the isolated root directory of the managed shared server, if started.
func (a *Adapter) SharedServerRoot() string {
	a.serverMu.Lock()
	defer a.serverMu.Unlock()
	return a.sharedRoot
}

// SharedServerModels queries GET /api/model on the active shared server without exposing credentials.
func (a *Adapter) SharedServerModels(ctx context.Context, workDir string) ([]ModelInfo, error) {
	baseURL, pw, cli := a.sharedServerTarget()
	if baseURL == "" {
		return nil, fmt.Errorf("opencode shared server is not running")
	}
	return cli.ListModels(ctx, baseURL, pw, workDir)
}

// SharedServerConfig queries GET /api/config on the active shared server without exposing credentials.
func (a *Adapter) SharedServerConfig(ctx context.Context, workDir string) ([]ConfigEntry, error) {
	baseURL, pw, cli := a.sharedServerTarget()
	if baseURL == "" {
		return nil, fmt.Errorf("opencode shared server is not running")
	}
	return cli.GetConfig(ctx, baseURL, pw, workDir)
}

func (a *Adapter) sharedServerTarget() (string, string, *Client) {
	if a.cfg.Standalone {
		return "", "", a.client
	}
	if a.cfg.ServerURL != "" {
		pw := a.cfg.ServerPassword
		if pw == "" {
			pw = os.Getenv("OPENCODE_SERVER_PASSWORD")
		}
		return trimBaseURL(a.cfg.ServerURL), pw, a.client
	}
	a.serverMu.Lock()
	defer a.serverMu.Unlock()
	if a.sharedSrv != nil && !a.sharedSrv.Exited() {
		cli := a.sharedSrv.client
		if cli == nil {
			cli = a.client
		}
		return a.sharedSrv.URL(), a.sharedSrv.password, cli
	}
	return "", "", a.client
}

func (a *Adapter) sharedServerPassword() string {
	if a.cfg.ServerURL != "" {
		if a.cfg.ServerPassword != "" {
			return a.cfg.ServerPassword
		}
		return os.Getenv("OPENCODE_SERVER_PASSWORD")
	}
	a.serverMu.Lock()
	defer a.serverMu.Unlock()
	if a.sharedSrv != nil {
		return a.sharedSrv.password
	}
	return ""
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func (a *Adapter) ensureSharedServer(ctx context.Context, compiled CompiledPolicy, workDir string, extraEnv map[string]string, blockedEnv []string, enforceHash bool) (string, string, int, string, *Client, error) {
	if a.cfg.ServerURL != "" {
		pw := a.cfg.ServerPassword
		if pw == "" {
			pw = os.Getenv("OPENCODE_SERVER_PASSWORD")
		}
		return trimBaseURL(a.cfg.ServerURL), pw, 0, "", a.client, nil
	}
	a.serverMu.Lock()
	defer a.serverMu.Unlock()

	if a.sharedSrv != nil && !a.sharedSrv.Exited() {
		if enforceHash && a.sharedConfigHash != "" && a.sharedConfigHash != compiled.ServerConfigHash {
			return "", "", 0, "", nil, fmt.Errorf("%w: running hash %s != requested hash %s",
				ErrPolicyMismatchSharedServer, shortHash(a.sharedConfigHash), shortHash(compiled.ServerConfigHash))
		}
		cli := a.sharedSrv.client
		if cli == nil {
			cli = a.client
		}
		return a.sharedSrv.URL(), a.sharedSrv.password, a.sharedSrv.PID(), a.sharedRoot, cli, nil
	}

	root := a.sharedRoot
	if root == "" {
		if strings.TrimSpace(a.cfg.SharedRoot) != "" {
			root = a.cfg.SharedRoot
			a.sharedRoot = root
			a.sharedRootOwned = false
		} else {
			tmpRoot, err := os.MkdirTemp("", "yoke-opencode-shared-*")
			if err != nil {
				return "", "", 0, "", nil, fmt.Errorf("create shared isolated opencode root: %w", err)
			}
			root = tmpRoot
			a.sharedRoot = root
			a.sharedRootOwned = true
		}
	}

	srv, err := startManagedServer(ctx, serverSpawnSpec{
		Binary:         a.cfg.Binary,
		AgentID:        "opencode:shared",
		ExtraEnv:       extraEnv,
		BlockedEnv:     blockedEnv,
		IsolatedRoot:   root,
		ConfigJSON:     compiled.ConfigJSON,
		WorkDir:        workDir,
		Sandbox:        a.cfg.Sandbox,
		AllowDomains:   a.cfg.AllowDomains,
		StartupTimeout: a.cfg.StartupTimeout,
		Client:         a.client,
	})
	if err != nil {
		return "", "", 0, "", nil, err
	}
	a.sharedSrv = srv
	a.sharedConfigHash = compiled.ServerConfigHash
	cli := srv.client
	if cli == nil {
		cli = a.client
	}
	return srv.URL(), srv.password, srv.PID(), root, cli, nil
}

func (a *Adapter) standaloneRoot(agentID, workDir string) (string, error) {
	seg := sanitizeDirSegment(agentID)
	if workDir != "" {
		return filepath.Join(workDir, ".yoke-opencode", seg), nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if existing, ok := a.standaloneDir[seg]; ok {
		return existing, nil
	}
	dir, err := os.MkdirTemp("", "yoke-opencode-"+seg+"-")
	if err != nil {
		return "", fmt.Errorf("create standalone temp dir: %w", err)
	}
	a.standaloneDir[seg] = dir
	return dir, nil
}

type pendingPerm struct {
	requestID string
	toolName  string
	resources []string
	inputJSON json.RawMessage
	summary   string
}

type turnDone struct {
	outcome adapter.TaskOutcome
	err     error
}

type tokenCounts struct {
	input        int64
	output       int64
	cacheRead    int64
	cacheWrite5m int64
	cacheWrite1h int64
}

type usageAcc struct {
	latencyMS      int64
	stepCosts      map[string]float64
	stepTokens     map[string]tokenCounts
	hasSessionCost bool
	sessionCostUSD float64
}

type activeTurn struct {
	taskID     string
	sessionID  string
	turnSeq    int
	sink       adapter.EventSink
	doneCh     chan turnDone
	finishedCh chan struct{}
	finishOnce sync.Once
	cancelCh   chan struct{}

	canceled         bool
	interrupted      bool
	finalizing       bool
	promptDispatched bool
	sawProgress      bool
	model            string
	provider         string
	lastText         string
	textBuf          strings.Builder
	textKey          string
	sawDeltaForKey   bool
	turnErr          string
	usage            usageAcc
	toolNames        map[string]string
	emittedToolCall  map[string]bool
	emittedToolRes   map[string]bool
	startedAt        time.Time
}

func (t *activeTurn) markFinished() {
	if t == nil || t.finishedCh == nil {
		return
	}
	t.finishOnce.Do(func() {
		close(t.finishedCh)
	})
}

type worker struct {
	adapter *Adapter

	agentID        string
	sessionID      string
	sessionKey     string
	holderID       string
	fenceToken     int64
	workDir        string
	serverURL      string
	serverPassword string
	serverPID      int
	client         *Client
	standaloneSrv  *managedServer
	policy         adapter.PolicyProfile
	compiled       CompiledPolicy
	isRemoteRun    bool
	transport      adapter.HarnessTransport
	blockedEnv     []string

	streamCtx    context.Context
	streamCancel context.CancelFunc

	mu              sync.Mutex
	nativeSessionID string
	turnActive      bool
	turnSeq         int
	currentTask     *activeTurn
	activeProc      adapter.TransportProcess
	pendingPerms    map[string]*pendingPerm
	closed          bool
	exitErr         error
	streamConnected bool
	streamReadyCh   chan struct{}
	activeStream    *EventStream

	exitedCh        chan struct{}
	remoteCloseOnce sync.Once

	renewStopOnce sync.Once
	renewStopCh   chan struct{}
	renewDoneCh   chan struct{}

	releaseOnce sync.Once
}

func (w *worker) getNativeSessionID() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.nativeSessionID
}

func (w *worker) httpClient() *Client {
	if w != nil && w.client != nil {
		return w.client
	}
	return w.adapter.client
}

func (w *worker) closeActiveStream() {
	w.mu.Lock()
	es := w.activeStream
	w.activeStream = nil
	w.mu.Unlock()
	if es != nil {
		_ = es.Close()
	}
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
				w.closed = true
				active := w.turnActive
				nsid := w.nativeSessionID
				proc := w.activeProc
				isRemote := w.isRemoteRun
				w.mu.Unlock()

				if isRemote {
					if proc != nil {
						_ = proc.Kill()
					}
					w.streamCancel()
					w.adapter.mu.Lock()
					if w.adapter.workers[w.agentID] == w {
						delete(w.adapter.workers, w.agentID)
					}
					w.adapter.mu.Unlock()
					w.remoteCloseOnce.Do(func() {
						close(w.exitedCh)
					})
					return
				}

				if active && nsid != "" {
					abortCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
					_ = w.httpClient().InterruptSession(abortCtx, w.serverURL, w.serverPassword, nsid)
					cancel()
				}
				w.streamCancel()
				w.closeActiveStream()
				if w.standaloneSrv != nil {
					w.standaloneSrv.Stop(500 * time.Millisecond)
				}
				return
			}
		}
	}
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

// StartOrWake compiles PolicyProfile, acquires the single-writer "headless" session lease
// before spawning/attaching to an isolated authenticated OpenCode v2 server, creates or
// resumes the session with per-session Permission.Ruleset, subscribes to /api/event, and
// starts the background lease renewer.
func (a *Adapter) StartOrWake(ctx context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	if req.AgentID == "" {
		return adapter.StartOrWakeResp{}, fmt.Errorf("start or wake: agent_id is required")
	}
	if req.Executor != nil {
		return adapter.StartOrWakeResp{}, fmt.Errorf("opencode StartOrWake: remote WorkspaceExecutor is not supported (cannot execute remotely): %w", adapter.ErrUnsupportedCapability)
	}
	if err := ctx.Err(); err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	compiled, err := CompilePolicyForWorkDir(req.Policy, req.WorkDir)
	if err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	if req.Transport != nil {
		return a.startOrWakeRemote(ctx, req, compiled)
	}

	lock := a.agentLock(req.AgentID)
	lock.Lock()
	defer lock.Unlock()

	if existing := a.getWorker(req.AgentID); existing != nil {
		existing.mu.Lock()
		closed := existing.closed
		nsid := existing.nativeSessionID
		existing.mu.Unlock()
		if !closed {
			return adapter.StartOrWakeResp{
				NativeSessionID: nsid,
				SessionKey:      existing.sessionKey,
				LeaseToken:      existing.fenceToken,
				PID:             existing.serverPID,
				Resumed:         false,
			}, nil
		}
		select {
		case <-existing.exitedCh:
		case <-ctx.Done():
			return adapter.StartOrWakeResp{}, ctx.Err()
		}
	}

	nativeSID := req.NativeSessionID
	resume := false
	switch req.WakeMode {
	case adapter.WakeModeResume:
		if nativeSID == "" {
			return adapter.StartOrWakeResp{}, fmt.Errorf("start or wake: native_session_id required for wake_mode=resume")
		}
		resume = true
	case adapter.WakeModeFresh:
		if nativeSID == "" {
			nativeSID = "ses_" + uuid.NewString()
		}
		resume = false
	default: // WakeModeAuto or ""
		if nativeSID != "" {
			resume = true
		} else {
			nativeSID = "ses_" + uuid.NewString()
			resume = false
		}
	}

	sessionKey := resolveSessionKey(req.SessionKey, nativeSID, req.SessionID, req.AgentID)
	holderID := req.HolderID
	if holderID == "" {
		holderID = "headless:" + req.AgentID + ":" + uuid.NewString()
	}

	// Acquire single-writer lease BEFORE spawning/attaching (D6.2).
	lease, err := a.cfg.Store.AcquireSessionLeaseWithRole(sessionKey, holderID, "headless", req.Role, a.cfg.LeaseTTL, a.now())
	if err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	// Keep the session lease alive while server startup, session creation, and SSE
	// subscription run so short LeaseTTLs or heavy host load cannot expire the lease
	// before w.runRenewer() starts.
	startStartupRenewer := func(key, holder string, fenceToken int64) func() {
		stopCh := make(chan struct{})
		doneCh := make(chan struct{})
		interval := a.cfg.LeaseTTL / 3
		if interval < 25*time.Millisecond {
			interval = 25 * time.Millisecond
		}
		go func() {
			defer close(doneCh)
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-stopCh:
					return
				case <-ticker.C:
					_, rerr := a.cfg.Store.RenewSessionLease(key, holder, fenceToken, a.cfg.LeaseTTL, a.now())
					if errors.Is(rerr, store.ErrLeaseLost) {
						return
					}
				}
			}
		}()
		var once sync.Once
		return func() {
			once.Do(func() {
				close(stopCh)
				<-doneCh
			})
		}
	}
	stopStartupRenewer := startStartupRenewer(sessionKey, holderID, lease.FenceToken)

	var (
		serverURL     string
		serverPW      string
		serverPID     int
		srvClient     *Client
		standaloneSrv *managedServer
	)
	cleanupOnErr := func() {
		stopStartupRenewer()
		if standaloneSrv != nil {
			standaloneSrv.Stop(a.cfg.SleepTimeout)
		}
		_ = a.cfg.Store.ReleaseSessionLease(sessionKey, holderID, lease.FenceToken)
	}

	jailed := hasJailedSandbox(a.cfg.Sandbox)
	var roPaths, deniedPaths []string
	if jailed {
		roPaths, deniedPaths = extractWorkspacePolicyPaths(req.Policy.SettingsJSON)
	}
	useStandalone := a.cfg.Standalone
	if !useStandalone && jailed && a.cfg.ServerURL == "" {
		if len(roPaths) > 0 || len(deniedPaths) > 0 {
			useStandalone = true
		} else if reqWorkDir := cleanAbsPath(req.WorkDir); reqWorkDir != "" {
			a.serverMu.Lock()
			if a.sharedSrv != nil && !a.sharedSrv.Exited() && a.sharedSrv.workDir != "" && a.sharedSrv.workDir != reqWorkDir {
				useStandalone = true
			}
			a.serverMu.Unlock()
		}
	}

	if useStandalone {
		isoRoot, rerr := a.standaloneRoot(req.AgentID, req.WorkDir)
		if rerr != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, rerr
		}
		standaloneSrv, err = startManagedServer(ctx, serverSpawnSpec{
			Binary:         a.cfg.Binary,
			AgentID:        req.AgentID,
			ExtraEnv:       req.Policy.Env,
			BlockedEnv:     req.BlockedEnv,
			IsolatedRoot:   isoRoot,
			ConfigJSON:     compiled.ConfigJSON,
			WorkDir:        req.WorkDir,
			ROPaths:        roPaths,
			DeniedPaths:    deniedPaths,
			Sandbox:        a.cfg.Sandbox,
			AllowDomains:   a.cfg.AllowDomains,
			StartupTimeout: a.cfg.StartupTimeout,
			Client:         a.client,
		})
		if err != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, err
		}
		serverURL = standaloneSrv.URL()
		serverPW = standaloneSrv.password
		serverPID = standaloneSrv.PID()
		srvClient = standaloneSrv.client
		if srvClient == nil {
			srvClient = a.client
		}
	} else {
		serverURL, serverPW, serverPID, _, srvClient, err = a.ensureSharedServer(ctx, compiled, req.WorkDir, req.Policy.Env, req.BlockedEnv, true)
		if err != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, err
		}
	}

	var loc *LocationRef
	if strings.TrimSpace(req.WorkDir) != "" {
		loc = &LocationRef{Directory: req.WorkDir}
	}
	createReq := CreateSessionReq{
		ID:          nativeSID,
		Title:       req.Title,
		Model:       compiled.SessionModel,
		Location:    loc,
		Permissions: compiled.SessionPermissions,
	}

	// Create or resume session on opencode server.
	if resume {
		ses, gerr := srvClient.GetSession(ctx, serverURL, serverPW, nativeSID)
		if errors.Is(gerr, ErrSessionNotFound) && req.WakeMode != adapter.WakeModeResume {
			ses, gerr = srvClient.CreateSession(ctx, serverURL, serverPW, createReq)
			resume = false
		}
		if gerr != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, gerr
		}
		if ses.ID != "" {
			nativeSID = ses.ID
		}
	} else {
		ses, cerr := srvClient.CreateSession(ctx, serverURL, serverPW, createReq)
		if cerr != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, cerr
		}
		nativeSID = ses.ID
	}

	// Re-key single-writer lease to authoritative server session ID if caller didn't pin SessionKey.
	if req.SessionKey == "" && nativeSID != "" && nativeSID != sessionKey {
		newLease, lerr := a.cfg.Store.AcquireSessionLeaseWithRole(nativeSID, holderID, "headless", req.Role, a.cfg.LeaseTTL, a.now())
		if lerr != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, lerr
		}
		stopStartupRenewer()
		_ = a.cfg.Store.ReleaseSessionLease(sessionKey, holderID, lease.FenceToken)
		sessionKey = nativeSID
		lease = newLease
		stopStartupRenewer = startStartupRenewer(sessionKey, holderID, lease.FenceToken)
	}

	// Subscribe to /api/event BEFORE returning so zero fast events can ever be missed.
	streamCtx, streamCancel := context.WithCancel(context.Background())
	stopAfter := context.AfterFunc(ctx, streamCancel)
	es, err := srvClient.SubscribeEvents(streamCtx, serverURL, serverPW)
	callerCanceled := !stopAfter()
	if err != nil || callerCanceled {
		if es != nil {
			_ = es.Close()
		}
		streamCancel()
		cleanupOnErr()
		if err != nil {
			return adapter.StartOrWakeResp{}, fmt.Errorf("subscribe opencode events: %w", err)
		}
		return adapter.StartOrWakeResp{}, ctx.Err()
	}

	stopStartupRenewer()
	if _, rerr := a.cfg.Store.RenewSessionLease(sessionKey, holderID, lease.FenceToken, a.cfg.LeaseTTL, a.now()); rerr != nil {
		if es != nil {
			_ = es.Close()
		}
		streamCancel()
		cleanupOnErr()
		return adapter.StartOrWakeResp{}, rerr
	}

	readyCh := make(chan struct{})
	close(readyCh)

	w := &worker{
		adapter:         a,
		agentID:         req.AgentID,
		sessionID:       req.SessionID,
		sessionKey:      sessionKey,
		holderID:        holderID,
		fenceToken:      lease.FenceToken,
		workDir:         req.WorkDir,
		serverURL:       serverURL,
		serverPassword:  serverPW,
		serverPID:       serverPID,
		client:          srvClient,
		standaloneSrv:   standaloneSrv,
		policy:          req.Policy,
		compiled:        compiled,
		streamCtx:       streamCtx,
		streamCancel:    streamCancel,
		nativeSessionID: nativeSID,
		pendingPerms:    make(map[string]*pendingPerm),
		streamConnected: true,
		streamReadyCh:   readyCh,
		activeStream:    es,
		exitedCh:        make(chan struct{}),
		renewStopCh:     make(chan struct{}),
		renewDoneCh:     make(chan struct{}),
	}

	a.mu.Lock()
	a.workers[req.AgentID] = w
	a.mu.Unlock()

	go w.runRenewer()
	go w.runEventLoop(es)

	return adapter.StartOrWakeResp{
		NativeSessionID: nativeSID,
		SessionKey:      sessionKey,
		LeaseToken:      lease.FenceToken,
		PID:             serverPID,
		Resumed:         resume,
	}, nil
}

func (a *Adapter) getWorker(agentID string) *worker {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.workers[agentID]
}

func (a *Adapter) findWorkerBySession(sessionKey, nativeSID string) *worker {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, w := range a.workers {
		if w.sessionKey == sessionKey || (nativeSID != "" && w.getNativeSessionID() == nativeSID) {
			return w
		}
	}
	return nil
}

func (a *Adapter) removeWorker(w *worker) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.workers[w.agentID] == w {
		delete(a.workers, w.agentID)
	}
}

func coalescePrompt(req adapter.RunTaskReq) string {
	var parts []string
	if strings.TrimSpace(req.Prompt) != "" {
		parts = append(parts, req.Prompt)
	}
	if len(req.InboxBatch) == 1 && len(parts) == 0 {
		return req.InboxBatch[0].Body
	}
	for i, msg := range req.InboxBatch {
		if strings.TrimSpace(msg.Body) == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("[%d] %s", i+1, msg.Body))
	}
	return strings.Join(parts, "\n")
}

func parseModelRef(model string) *ModelRef {
	model = strings.TrimSpace(model)
	if model == "" {
		return nil
	}
	prov, id, ok := strings.Cut(model, "/")
	prov = strings.TrimSpace(prov)
	id = strings.TrimSpace(id)
	if !ok || prov == "" || id == "" {
		return nil
	}
	return &ModelRef{ProviderID: prov, ID: id}
}

// RunTask executes one turn on an awake worker, ensuring the SSE stream is subscribed
// before posting /api/session/{id}/prompt, streaming normalized C6 events and C8 delta usage.
func (a *Adapter) RunTask(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	w := a.getWorker(req.AgentID)
	if w == nil {
		return adapter.TaskOutcome{}, adapter.ErrNotAwake
	}
	if w.isRemoteRun {
		return a.runRemoteTask(ctx, w, req, sink)
	}
	prompt := coalescePrompt(req)
	if strings.TrimSpace(prompt) == "" {
		return adapter.TaskOutcome{}, fmt.Errorf("run task: empty prompt and inbox_batch")
	}

	sessionID := req.SessionID
	if sessionID == "" {
		sessionID = w.sessionID
	}

	var (
		turnSeq   int
		doneCh    chan turnDone
		turn      *activeTurn
		nativeSID string
		serverURL string
		serverPW  string
	)
	for {
		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			return adapter.TaskOutcome{}, adapter.ErrNotAwake
		}
		if !w.streamConnected {
			readyCh := w.streamReadyCh
			w.mu.Unlock()
			select {
			case <-readyCh:
				continue
			case <-w.exitedCh:
				return adapter.TaskOutcome{}, adapter.ErrNotAwake
			case <-ctx.Done():
				return adapter.TaskOutcome{}, ctx.Err()
			}
		}
		if w.turnActive {
			w.mu.Unlock()
			return adapter.TaskOutcome{}, adapter.ErrTurnActive
		}
		w.turnSeq++
		turnSeq = w.turnSeq
		doneCh = make(chan turnDone, 1)
		turn = &activeTurn{
			taskID:          req.TaskID,
			sessionID:       sessionID,
			turnSeq:         turnSeq,
			sink:            sink,
			doneCh:          doneCh,
			finishedCh:      make(chan struct{}),
			cancelCh:        make(chan struct{}),
			model:           w.policy.Model,
			startedAt:       a.now(),
			toolNames:       make(map[string]string),
			emittedToolCall: make(map[string]bool),
			emittedToolRes:  make(map[string]bool),
			usage: usageAcc{
				stepCosts:  make(map[string]float64),
				stepTokens: make(map[string]tokenCounts),
			},
		}
		w.turnActive = true
		w.currentTask = turn
		nativeSID = w.nativeSessionID
		serverURL = w.serverURL
		serverPW = w.serverPassword
		w.mu.Unlock()
		break
	}

	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     a.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          "turn.started",
			AgentID:       req.AgentID,
			TaskID:        req.TaskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"idempotency_key": req.IdempotencyKey,
			},
		})
	}

	// Re-check stream readiness atomically right before posting the prompt so an idle SSE
	// drop occurring between turn reservation (or turn.started emission) and PostPrompt
	// reconnects cleanly rather than aborting the turn before any prompt is sent.
	for {
		w.mu.Lock()
		if w.closed || w.currentTask != turn {
			w.mu.Unlock()
			select {
			case res := <-doneCh:
				return res.outcome, res.err
			default:
				return adapter.TaskOutcome{}, adapter.ErrNotAwake
			}
		}
		if turn.canceled {
			w.mu.Unlock()
			if !w.cancelPreDispatchTurn(turn, context.Canceled) {
				res := <-doneCh
				return res.outcome, res.err
			}
			return adapter.TaskOutcome{
				Status:          adapter.TaskCanceled,
				TurnSeq:         turnSeq,
				NativeSessionID: w.getNativeSessionID(),
				Error:           context.Canceled.Error(),
			}, context.Canceled
		}
		if !w.streamConnected {
			readyCh := w.streamReadyCh
			w.mu.Unlock()
			select {
			case <-readyCh:
				continue
			case res := <-doneCh:
				return res.outcome, res.err
			case <-w.exitedCh:
				select {
				case res := <-doneCh:
					return res.outcome, res.err
				default:
					return adapter.TaskOutcome{}, adapter.ErrNotAwake
				}
			case <-turn.cancelCh:
				continue
			case <-ctx.Done():
				if !w.cancelPreDispatchTurn(turn, ctx.Err()) {
					res := <-doneCh
					return res.outcome, res.err
				}
				return adapter.TaskOutcome{
					Status:          adapter.TaskCanceled,
					TurnSeq:         turnSeq,
					NativeSessionID: w.getNativeSessionID(),
					Error:           ctx.Err().Error(),
				}, ctx.Err()
			}
		}
		turn.promptDispatched = true
		w.mu.Unlock()
		break
	}

	postCtx, postCancel := context.WithCancel(w.streamCtx)
	postErrCh := make(chan error, 1)
	go func() {
		_, perr := w.httpClient().PostPrompt(postCtx, serverURL, serverPW, nativeSID, PostPromptReq{
			Text:     prompt,
			Delivery: "queue",
		})
		postErrCh <- perr
	}()

	var postCh <-chan error = postErrCh
	for {
		select {
		case res := <-doneCh:
			postCancel()
			return res.outcome, res.err
		case perr := <-postCh:
			postCh = nil
			if perr != nil {
				select {
				case res := <-doneCh:
					postCancel()
					return res.outcome, res.err
				default:
				}
				postCancel()
				if !w.failTurnIfMatches(turn, perr) {
					res := <-doneCh
					return res.outcome, res.err
				}
				safeErr := sanitizeSecret(perr.Error(), serverPW)
				return adapter.TaskOutcome{
					Status:          adapter.TaskFailed,
					TurnSeq:         turnSeq,
					NativeSessionID: w.getNativeSessionID(),
					Error:           safeErr,
				}, perr
			}
		case <-ctx.Done():
			w.mu.Lock()
			if w.currentTask == turn && !turn.canceled {
				turn.canceled = true
				close(turn.cancelCh)
			}
			w.mu.Unlock()

			abortCtx, abortCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = a.Interrupt(abortCtx, req.AgentID, turnSeq)
			abortCancel()

			waitTimer := time.NewTimer(2 * time.Second)
			defer waitTimer.Stop()
			select {
			case res := <-doneCh:
				postCancel()
				if res.outcome.Status == "" {
					res.outcome.Status = adapter.TaskCanceled
				}
				return res.outcome, ctx.Err()
			case <-waitTimer.C:
				postCancel()
				return adapter.TaskOutcome{
					Status:          adapter.TaskCanceled,
					TurnSeq:         turnSeq,
					NativeSessionID: w.getNativeSessionID(),
					Error:           ctx.Err().Error(),
				}, ctx.Err()
			}
		}
	}
}

func (w *worker) failTurnIfMatches(turn *activeTurn, err error) bool {
	w.mu.Lock()
	if w.currentTask != turn || turn.finalizing {
		w.mu.Unlock()
		return false
	}
	turn.finalizing = true
	nativeSID := w.nativeSessionID
	sink := turn.sink
	taskID := turn.taskID
	sessionID := turn.sessionID
	turnSeq := turn.turnSeq
	w.mu.Unlock()

	safeErr := sanitizeSecret(err.Error(), w.serverPassword)
	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          "task.failed",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"reason": "post_prompt_failed",
				"error":  safeErr,
			},
		})
	}

	w.mu.Lock()
	if w.currentTask == turn {
		w.turnActive = false
		w.currentTask = nil
	}
	clear(w.pendingPerms)
	w.mu.Unlock()
	turn.markFinished()
	return true
}

func (w *worker) cancelPreDispatchTurn(turn *activeTurn, err error) bool {
	w.mu.Lock()
	if w.currentTask != turn || turn.finalizing {
		w.mu.Unlock()
		return false
	}
	turn.finalizing = true
	if !turn.canceled {
		turn.canceled = true
		close(turn.cancelCh)
	}
	nativeSID := w.nativeSessionID
	sink := turn.sink
	taskID := turn.taskID
	sessionID := turn.sessionID
	turnSeq := turn.turnSeq
	w.mu.Unlock()

	safeErr := sanitizeSecret(err.Error(), w.serverPassword)
	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          "task.canceled",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"reason": "canceled_before_dispatch",
				"error":  safeErr,
			},
		})
	}

	w.mu.Lock()
	if w.currentTask == turn {
		w.turnActive = false
		w.currentTask = nil
	}
	clear(w.pendingPerms)
	w.mu.Unlock()
	turn.markFinished()
	return true
}

// Deliver enforces the D2.8 active-turn guard: mode=steer sends a mid-turn steer via
// POST /api/session/{id}/prompt with delivery="steer", while mode=follow_up and mode=park
// return adapter.ErrTurnActive.
func (a *Adapter) Deliver(ctx context.Context, req adapter.DeliverReq) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w := a.getWorker(req.AgentID)
	if w == nil {
		return adapter.ErrNotAwake
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return adapter.ErrNotAwake
	}
	active := w.turnActive
	nativeSID := w.nativeSessionID
	serverURL := w.serverURL
	serverPW := w.serverPassword
	w.mu.Unlock()

	if active {
		if w.isRemoteRun {
			switch req.Mode {
			case adapter.ModeSteer:
				return fmt.Errorf("deliver: remote opencode run does not support mid-turn steer: %w", adapter.ErrUnsupportedCapability)
			case adapter.ModeFollowUp, adapter.ModePark:
				return adapter.ErrTurnActive
			default:
				return fmt.Errorf("deliver: unsupported mode %q", req.Mode)
			}
		}
		switch req.Mode {
		case adapter.ModeSteer:
			_, err := w.httpClient().PostPrompt(ctx, serverURL, serverPW, nativeSID, PostPromptReq{
				Text:     req.Body,
				Delivery: "steer",
			})
			return err
		case adapter.ModeFollowUp, adapter.ModePark:
			return adapter.ErrTurnActive
		default:
			return fmt.Errorf("deliver: unsupported mode %q", req.Mode)
		}
	}

	return fmt.Errorf("deliver: agent %q has no active turn (use RunTask to dispatch queued inbox items)", req.AgentID)
}

// Interrupt calls POST /api/session/{id}/interrupt for the active turn, fenced by expectedTurn.
// Stale expectedTurn (non-zero != current turnSeq) is a no-op.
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
	if !w.turnActive || w.currentTask == nil {
		w.mu.Unlock()
		return nil
	}
	if expectedTurn != 0 && expectedTurn != w.turnSeq {
		w.mu.Unlock()
		return nil
	}
	w.currentTask.interrupted = true
	if w.isRemoteRun {
		proc := w.activeProc
		w.mu.Unlock()
		if proc == nil {
			return nil
		}
		return proc.Kill()
	}
	nativeSID := w.nativeSessionID
	serverURL := w.serverURL
	serverPW := w.serverPassword
	w.mu.Unlock()

	return w.httpClient().InterruptSession(ctx, serverURL, serverPW, nativeSID)
}

// CancelTask marks the active task canceled and interrupts the active turn cleanly.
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
	if !w.turnActive || w.currentTask == nil {
		w.mu.Unlock()
		return nil
	}
	if taskID != "" && w.currentTask.taskID != taskID {
		w.mu.Unlock()
		return nil
	}
	if !w.currentTask.canceled {
		w.currentTask.canceled = true
		if w.currentTask.cancelCh != nil {
			close(w.currentTask.cancelCh)
		}
	}
	skipServerInterrupt := !w.isRemoteRun && !w.currentTask.promptDispatched
	turnSeq := w.turnSeq
	w.mu.Unlock()

	if skipServerInterrupt {
		return nil
	}
	return a.Interrupt(ctx, agentID, turnSeq)
}

// RespondPermission validates the decision BEFORE deleting pendingPerms (restoring on
// transport error if the worker is still open), posts once/reject to
// POST /api/session/{id}/permission/{requestID}/reply, and emits C6 agent.resumed.
func (a *Adapter) RespondPermission(ctx context.Context, dec adapter.PermissionDecision) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w := a.getWorker(dec.AgentID)
	if w == nil {
		return adapter.ErrNotAwake
	}

	var wireDecision string
	switch dec.Behavior {
	case adapter.PermissionAllow:
		wireDecision = "once"
	case adapter.PermissionDeny:
		wireDecision = "reject"
	default:
		return fmt.Errorf("respond permission: unsupported behavior %q", dec.Behavior)
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return adapter.ErrNotAwake
	}
	perm, ok := w.pendingPerms[dec.RequestID]
	if !ok {
		w.mu.Unlock()
		return adapter.ErrPermissionNotFound
	}
	delete(w.pendingPerms, dec.RequestID)
	var sink adapter.EventSink
	var taskID, sessionID string
	var turnSeq int
	if w.currentTask != nil {
		sink = w.currentTask.sink
		taskID = w.currentTask.taskID
		sessionID = w.currentTask.sessionID
		turnSeq = w.currentTask.turnSeq
	}
	nativeSID := w.nativeSessionID
	serverURL := w.serverURL
	serverPW := w.serverPassword
	w.mu.Unlock()

	err := w.httpClient().ReplyPermission(ctx, serverURL, serverPW, nativeSID, dec.RequestID, PermissionReplyReq{
		Decision: wireDecision,
		Message:  dec.Reason,
	})
	if err != nil {
		w.mu.Lock()
		if !w.closed {
			w.pendingPerms[dec.RequestID] = perm
		}
		w.mu.Unlock()
		return err
	}

	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     a.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          "agent.resumed",
			AgentID:       dec.AgentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"kind":       "approval",
				"request_id": dec.RequestID,
				"tool_name":  perm.toolName,
				"behavior":   string(dec.Behavior),
				"reason":     dec.Reason,
			},
		})
	}
	return nil
}

// Sleep closes the worker's SSE stream, stops its lease renewer, releases the lease
// with exact (holderID, fenceToken), and if Standalone==true terminates the private
// server process group cleanly to 0 processes.
func (a *Adapter) Sleep(ctx context.Context, agentID string) error {
	lock := a.agentLock(agentID)
	lock.Lock()
	defer lock.Unlock()

	w := a.getWorker(agentID)
	if w == nil {
		return nil
	}
	return a.stopWorkerGraceful(ctx, w)
}

// Terminate force-interrupts any active turn, kills the standalone server process group
// if standalone, closes the SSE stream, and releases the lease.
func (a *Adapter) Terminate(ctx context.Context, agentID string) error {
	lock := a.agentLock(agentID)
	lock.Lock()
	defer lock.Unlock()

	w := a.getWorker(agentID)
	if w == nil {
		return nil
	}
	return a.stopWorkerForce(w)
}

func (a *Adapter) stopWorkerGraceful(ctx context.Context, w *worker) error {
	if w.isRemoteRun {
		return a.stopRemoteWorker(ctx, w)
	}
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()

	w.streamCancel()
	w.closeActiveStream()

	select {
	case <-w.exitedCh:
		return nil
	case <-ctx.Done():
		if w.standaloneSrv != nil {
			w.standaloneSrv.Stop(500 * time.Millisecond)
		}
		<-w.exitedCh
		return nil
	}
}

func (a *Adapter) stopWorkerForce(w *worker) error {
	if w.isRemoteRun {
		return a.stopRemoteWorker(context.Background(), w)
	}
	w.mu.Lock()
	w.closed = true
	active := w.turnActive
	nativeSID := w.nativeSessionID
	serverURL := w.serverURL
	serverPW := w.serverPassword
	w.mu.Unlock()

	if active && nativeSID != "" {
		abortCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = w.httpClient().InterruptSession(abortCtx, serverURL, serverPW, nativeSID)
		cancel()
	}

	w.streamCancel()
	w.closeActiveStream()
	if w.standaloneSrv != nil {
		w.standaloneSrv.Stop(500 * time.Millisecond)
	}
	<-w.exitedCh
	return nil
}

// AttachPTY stops any same-session headless worker cleanly first (without disturbing unrelated
// sessions under the same agentID), acquires a "pty" lease with a renewer that cancels ptyCtx
// on store.ErrLeaseLost, launches interactive `opencode --server <url> --session <id>` with
// OPENCODE_SERVER_PASSWORD in env (never argv) and process-group cancellation, and releases
// the lease on exit.
func (a *Adapter) AttachPTY(ctx context.Context, req adapter.AttachPTYReq) error {
	nativeSID := req.NativeSessionID
	if nativeSID == "" && req.AgentID != "" {
		if w := a.getWorker(req.AgentID); w != nil {
			nativeSID = w.getNativeSessionID()
		}
	}
	if nativeSID == "" {
		return fmt.Errorf("attach pty: native_session_id is required")
	}
	req.NativeSessionID = nativeSID

	compiled, err := CompilePolicyForWorkDir(req.Policy, req.WorkDir)
	if err != nil {
		return err
	}

	sessionKey := resolveSessionKey(req.SessionKey, nativeSID, req.SessionID, req.AgentID)
	holderID := req.HolderID
	if holderID == "" {
		holderID = "pty:" + uuid.NewString()
	}

	if other := a.findWorkerBySession(sessionKey, nativeSID); other != nil && other.agentID != req.AgentID {
		if serr := a.Sleep(ctx, other.agentID); serr != nil {
			return serr
		}
	}

	var lease store.SessionLease
	func() {
		if req.AgentID != "" {
			lock := a.agentLock(req.AgentID)
			lock.Lock()
			defer lock.Unlock()
			if w := a.getWorker(req.AgentID); w != nil && (w.sessionKey == sessionKey || w.getNativeSessionID() == nativeSID) {
				if serr := a.stopWorkerGraceful(ctx, w); serr != nil {
					err = serr
					return
				}
			}
		}
		lease, err = a.cfg.Store.AcquireSessionLease(sessionKey, holderID, "pty", a.cfg.LeaseTTL, a.now())
	}()
	if err != nil {
		return err
	}

	ptyCtx, ptyCancel := context.WithCancel(ctx)
	defer ptyCancel()

	renewStopCh := make(chan struct{})
	renewDoneCh := make(chan struct{})
	go func() {
		defer close(renewDoneCh)
		interval := a.cfg.LeaseTTL / 3
		if interval < 25*time.Millisecond {
			interval = 25 * time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-renewStopCh:
				return
			case <-ticker.C:
				_, rerr := a.cfg.Store.RenewSessionLease(sessionKey, holderID, lease.FenceToken, a.cfg.LeaseTTL, a.now())
				if errors.Is(rerr, store.ErrLeaseLost) {
					ptyCancel()
					return
				}
			}
		}
	}()
	defer func() {
		close(renewStopCh)
		<-renewDoneCh
		_ = a.cfg.Store.ReleaseSessionLease(sessionKey, holderID, lease.FenceToken)
	}()

	var (
		serverURL     string
		serverPW      string
		isolatedRoot  string
		standaloneSrv *managedServer
	)
	if a.cfg.Standalone {
		agentKey := req.AgentID
		if agentKey == "" {
			agentKey = nativeSID
		}
		isolatedRoot, err = a.standaloneRoot(agentKey, req.WorkDir)
		if err != nil {
			return err
		}
		standaloneSrv, err = startManagedServer(ptyCtx, serverSpawnSpec{
			Binary:         a.cfg.Binary,
			ExtraEnv:       req.Policy.Env,
			IsolatedRoot:   isolatedRoot,
			ConfigJSON:     compiled.ConfigJSON,
			StartupTimeout: a.cfg.StartupTimeout,
			Client:         a.client,
		})
		if err != nil {
			return err
		}
		srvPID := standaloneSrv.PID()
		a.mu.Lock()
		a.ptySrvPIDs[srvPID] = struct{}{}
		a.mu.Unlock()
		defer func() {
			standaloneSrv.Stop(a.cfg.SleepTimeout)
			a.mu.Lock()
			delete(a.ptySrvPIDs, srvPID)
			a.mu.Unlock()
		}()
		serverURL = standaloneSrv.URL()
		serverPW = standaloneSrv.password
	} else {
		serverURL, serverPW, _, isolatedRoot, _, err = a.ensureSharedServer(ptyCtx, compiled, req.WorkDir, req.Policy.Env, nil, false)
		if err != nil {
			return err
		}
	}

	args := []string{"--server", serverURL, "--session", nativeSID}
	cmd := exec.CommandContext(ptyCtx, a.cfg.Binary, args...)
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}
	env, err := buildInteractiveEnv(req.Policy.Env, isolatedRoot, serverPW)
	if err != nil {
		return err
	}
	cmd.Env = env
	configureCmdProcessGroupCancel(cmd)

	return a.cfg.PTYRunner(ptyCtx, cmd, req)
}

// ptyCmdTemplate captures every caller-configured exec.Cmd field that must survive the
// rebuild of a command after a transient ETXTBSY start failure (a started or failed
// exec.Cmd cannot be reused).
type ptyCmdTemplate struct {
	path        string
	args        []string
	dir         string
	env         []string
	stdin       io.Reader
	stdout      io.Writer
	stderr      io.Writer
	extraFiles  []*os.File
	sysProcAttr *syscall.SysProcAttr
	waitDelay   time.Duration
}

func snapshotPTYCmd(cmd *exec.Cmd) ptyCmdTemplate {
	t := ptyCmdTemplate{
		path:        cmd.Path,
		dir:         cmd.Dir,
		env:         cmd.Env,
		stdin:       cmd.Stdin,
		stdout:      cmd.Stdout,
		stderr:      cmd.Stderr,
		extraFiles:  append([]*os.File(nil), cmd.ExtraFiles...),
		sysProcAttr: cmd.SysProcAttr,
		waitDelay:   cmd.WaitDelay,
	}
	if len(cmd.Args) > 1 {
		t.args = append([]string(nil), cmd.Args[1:]...)
	}
	return t
}

// rebuild returns a fresh exec.Cmd with the captured configuration. A caller-set Cancel is
// deliberately not carried over: it is bound to the old, never-started command (its Process is
// nil), so the process-group cancel bound to the new command is always installed instead.
func (t ptyCmdTemplate) rebuild(ctx context.Context) *exec.Cmd {
	c := exec.CommandContext(ctx, t.path, t.args...)
	c.Dir = t.dir
	c.Env = t.env
	c.Stdin = t.stdin
	c.Stdout = t.stdout
	c.Stderr = t.stderr
	if len(t.extraFiles) > 0 {
		c.ExtraFiles = append([]*os.File(nil), t.extraFiles...)
	}
	configureCmdProcessGroupCancel(c)
	if t.sysProcAttr != nil {
		cp := *t.sysProcAttr
		c.SysProcAttr = &cp
	}
	if t.waitDelay > 0 {
		c.WaitDelay = t.waitDelay
	}
	return c
}

func (a *Adapter) defaultPTYRunner(pctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
	if pctx == nil {
		pctx = context.Background()
	}
	if req.Stdin != nil {
		cmd.Stdin = req.Stdin
	}
	if req.Stdout != nil {
		cmd.Stdout = req.Stdout
	}
	if req.Stderr != nil {
		cmd.Stderr = req.Stderr
	}

	tmpl := snapshotPTYCmd(cmd)

	startedCmd := cmd
	attempt := 0
	if err := sandboxdriver.RetryStartOnETXTBSY(pctx, func() error {
		if attempt > 0 {
			startedCmd = tmpl.rebuild(pctx)
		}
		attempt++
		return startedCmd.Start()
	}); err != nil {
		return err
	}

	pid := startedCmd.Process.Pid
	a.mu.Lock()
	a.ptyPIDs[pid] = struct{}{}
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.ptyPIDs, pid)
		a.mu.Unlock()
	}()

	waitDone := make(chan struct{})
	watchDone := make(chan struct{})
	var sigMu sync.Mutex
	reaped := false
	if pctx != nil && pctx.Done() != nil {
		delay := startedCmd.WaitDelay
		if delay <= 0 {
			delay = 500 * time.Millisecond
		}
		escalateAfter := delay * 4 / 5
		if escalateAfter < 50*time.Millisecond {
			escalateAfter = 50 * time.Millisecond
		}
		go func() {
			defer close(watchDone)
			select {
			case <-waitDone:
				return
			case <-pctx.Done():
			}
			timer := time.NewTimer(escalateAfter)
			defer timer.Stop()
			select {
			case <-waitDone:
				return
			case <-timer.C:
				sigMu.Lock()
				if !reaped {
					_ = signalProcessGroup(pid, syscall.SIGKILL)
				}
				sigMu.Unlock()
			}
		}()
	} else {
		close(watchDone)
	}

	waitErr := startedCmd.Wait()
	sigMu.Lock()
	reaped = true
	sigMu.Unlock()
	close(waitDone)
	<-watchDone
	return waitErr
}

// Fork forks an opencode session via POST /api/session/{id}/fork without mutating the source session.
// OpenCode v2.2.6 assigns the new fork session ID server-side and returns it in ForkResp.NativeSessionID.
func (a *Adapter) Fork(ctx context.Context, req adapter.ForkReq) (adapter.ForkResp, error) {
	if req.SourceNativeID == "" {
		return adapter.ForkResp{}, fmt.Errorf("fork: source_native_id is required")
	}
	if req.TargetNativeID != "" && req.SourceNativeID == req.TargetNativeID {
		return adapter.ForkResp{}, fmt.Errorf("fork: target_native_id must differ from source_native_id")
	}
	if req.AtTurn > 0 {
		return adapter.ForkResp{}, fmt.Errorf("opencode adapter does not support turn-level conversation rewind (at_turn=%d): %w", req.AtTurn, adapter.ErrUnsupportedCapability)
	}

	compiled, err := CompilePolicyForWorkDir(req.Policy, req.WorkDir)
	if err != nil {
		return adapter.ForkResp{}, err
	}

	var (
		serverURL string
		serverPW  string
		srvClient *Client
		tempSrv   *managedServer
	)

	// Reuse an active worker's server if it owns the source session (including per-agent jailed servers).
	if req.AgentID != "" {
		if w := a.getWorker(req.AgentID); w != nil && (a.cfg.Standalone || w.standaloneSrv != nil) {
			serverURL = w.serverURL
			serverPW = w.serverPassword
			srvClient = w.httpClient()
		}
	}
	if serverURL == "" {
		if w := a.findWorkerBySession(req.SourceNativeID, req.SourceNativeID); w != nil && (a.cfg.Standalone || w.standaloneSrv != nil) {
			serverURL = w.serverURL
			serverPW = w.serverPassword
			srvClient = w.httpClient()
		}
	}

	if serverURL == "" {
		if a.cfg.Standalone {
			if a.cfg.ServerURL != "" {
				serverURL = trimBaseURL(a.cfg.ServerURL)
				serverPW = a.cfg.ServerPassword
				if serverPW == "" {
					serverPW = os.Getenv("OPENCODE_SERVER_PASSWORD")
				}
				srvClient = a.client
			} else {
				agentKey := req.AgentID
				if agentKey == "" {
					agentKey = req.SourceNativeID
				}
				isoRoot, rerr := a.standaloneRoot(agentKey, req.WorkDir)
				if rerr != nil {
					return adapter.ForkResp{}, rerr
				}
				var roPaths, deniedPaths []string
				if hasJailedSandbox(a.cfg.Sandbox) {
					roPaths, deniedPaths = extractWorkspacePolicyPaths(req.Policy.SettingsJSON)
				}
				tempSrv, err = startManagedServer(ctx, serverSpawnSpec{
					Binary:         a.cfg.Binary,
					ExtraEnv:       req.Policy.Env,
					IsolatedRoot:   isoRoot,
					ConfigJSON:     compiled.ConfigJSON,
					WorkDir:        req.WorkDir,
					ROPaths:        roPaths,
					DeniedPaths:    deniedPaths,
					Sandbox:        a.cfg.Sandbox,
					AllowDomains:   a.cfg.AllowDomains,
					StartupTimeout: a.cfg.StartupTimeout,
					Client:         a.client,
				})
				if err != nil {
					return adapter.ForkResp{}, err
				}
				defer tempSrv.Stop(a.cfg.SleepTimeout)
				serverURL = tempSrv.URL()
				serverPW = tempSrv.password
				srvClient = tempSrv.client
				if srvClient == nil {
					srvClient = a.client
				}
			}
		} else {
			serverURL, serverPW, _, _, srvClient, err = a.ensureSharedServer(ctx, compiled, req.WorkDir, req.Policy.Env, nil, false)
			if err != nil {
				return adapter.ForkResp{}, err
			}
		}
	}
	if srvClient == nil {
		srvClient = a.client
	}

	ses, err := srvClient.ForkSession(ctx, serverURL, serverPW, req.SourceNativeID, ForkSessionReq{})
	if err != nil {
		return adapter.ForkResp{}, err
	}
	return adapter.ForkResp{NativeSessionID: ses.ID}, nil
}

func (w *worker) runEventLoop(initialStream *EventStream) {
	defer close(w.exitedCh)

	es := initialStream
	var loopErr error

	for {
		ev, err := es.NextEvent()
		if err != nil {
			var newReady chan struct{}
			w.mu.Lock()
			closed := w.closed
			midTurn := w.turnActive && (w.currentTask == nil || w.currentTask.promptDispatched)
			standaloneExited := w.standaloneSrv != nil && w.standaloneSrv.Exited()
			if w.activeStream == es {
				w.activeStream = nil
			}
			if !closed && w.streamCtx.Err() == nil && !midTurn && !standaloneExited {
				w.streamConnected = false
				newReady = make(chan struct{})
				w.streamReadyCh = newReady
			}
			w.mu.Unlock()

			_ = es.Close()

			if closed || w.streamCtx.Err() != nil {
				break
			}

			if midTurn || standaloneExited {
				if !errors.Is(err, io.EOF) {
					loopErr = err
				} else {
					loopErr = fmt.Errorf("opencode SSE stream closed unexpectedly")
				}
				break
			}

			reconnected, rerr := w.reconnectIdleStream(newReady)
			if rerr != nil {
				loopErr = rerr
				break
			}
			es = reconnected
			continue
		}

		we, derr := DecodeWireEvent(ev.Data)
		if derr != nil {
			sink, taskID, sessionID, nativeSID, turnSeq := w.snapshotTurnContext()
			if sink != nil {
				sink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     w.adapter.now(),
					Layer:         adapter.LayerHarness,
					Type:          "native.malformed",
					AgentID:       w.agentID,
					TaskID:        taskID,
					SessionID:     sessionID,
					TurnSeq:       turnSeq,
					Harness:       HarnessID,
					NativeRef:     nativeSID,
					Trusted:       true,
					Payload: map[string]any{
						"parse_error": sanitizeSecret(derr.Error(), w.serverPassword),
						"raw_text":    sanitizeSecret(string(ev.Data), w.serverPassword),
					},
				})
			}
			continue
		}
		w.handleWireEvent(we)
	}

	w.mu.Lock()
	w.closed = true
	w.exitErr = loopErr
	crashedTurn := w.currentTask
	if crashedTurn != nil && !crashedTurn.finalizing {
		crashedTurn.finalizing = true
	} else {
		crashedTurn = nil
	}
	w.mu.Unlock()

	w.streamCancel()
	w.closeActiveStream()
	w.stopRenewer()
	if w.standaloneSrv != nil {
		w.standaloneSrv.Stop(w.adapter.cfg.SleepTimeout)
	}
	w.releaseLease()
	w.adapter.removeWorker(w)

	w.mu.Lock()
	clear(w.pendingPerms)
	var crashedCanceled bool
	if crashedTurn != nil {
		crashedCanceled = crashedTurn.canceled
	}
	w.turnActive = false
	w.currentTask = nil
	nativeSID := w.nativeSessionID
	w.mu.Unlock()

	if crashedTurn != nil {
		errMsg := "opencode worker stream closed before turn completion"
		if loopErr != nil {
			errMsg = fmt.Sprintf("%s: %v", errMsg, sanitizeSecret(loopErr.Error(), w.serverPassword))
		}
		status := adapter.TaskFailed
		evType := "task.failed"
		if crashedCanceled {
			status = adapter.TaskCanceled
			evType = "task.canceled"
		}
		if crashedTurn.sink != nil {
			crashedTurn.sink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     w.adapter.now(),
				Layer:         adapter.LayerLifecycle,
				Type:          evType,
				AgentID:       w.agentID,
				TaskID:        crashedTurn.taskID,
				SessionID:     crashedTurn.sessionID,
				TurnSeq:       crashedTurn.turnSeq,
				Harness:       HarnessID,
				NativeRef:     nativeSID,
				Trusted:       true,
				Payload: map[string]any{
					"reason": "stream_disconnected",
					"error":  errMsg,
				},
			})
		}
		crashedTurn.markFinished()
		crashedTurn.doneCh <- turnDone{
			outcome: adapter.TaskOutcome{
				Status:          status,
				TurnSeq:         crashedTurn.turnSeq,
				NativeSessionID: nativeSID,
				Error:           errMsg,
			},
			err: errors.New(errMsg),
		}
	}
}

func (w *worker) reconnectIdleStream(newReady chan struct{}) (*EventStream, error) {
	const maxAttempts = 3
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if w.streamCtx.Err() != nil {
			return nil, w.streamCtx.Err()
		}
		if attempt > 0 {
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-timer.C:
			case <-w.streamCtx.Done():
				timer.Stop()
				return nil, w.streamCtx.Err()
			}
		}
		es, err := w.httpClient().SubscribeEvents(w.streamCtx, w.serverURL, w.serverPassword)
		if err == nil {
			w.mu.Lock()
			if w.closed {
				w.mu.Unlock()
				_ = es.Close()
				return nil, adapter.ErrNotAwake
			}
			w.activeStream = es
			w.streamConnected = true
			close(newReady)
			w.mu.Unlock()
			return es, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("reconnect opencode SSE stream: %w", lastErr)
}

func (w *worker) snapshotTurnContext() (sink adapter.EventSink, taskID, sessionID, nativeSID string, turnSeq int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	nativeSID = w.nativeSessionID
	sessionID = w.sessionID
	turnSeq = w.turnSeq
	if w.currentTask != nil {
		sink = w.currentTask.sink
		taskID = w.currentTask.taskID
		if w.currentTask.sessionID != "" {
			sessionID = w.currentTask.sessionID
		}
		turnSeq = w.currentTask.turnSeq
	}
	return sink, taskID, sessionID, nativeSID, turnSeq
}

func parseRawAny(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if json.Unmarshal(raw, &v) == nil {
		return v
	}
	return string(raw)
}

func extractEventSessionID(data json.RawMessage) string {
	if len(data) == 0 {
		return ""
	}
	var d struct {
		SessionID string `json:"sessionID"`
	}
	if json.Unmarshal(data, &d) != nil {
		return ""
	}
	return d.SessionID
}

func joinToolContent(items []struct {
	Type string `json:"type"`
	Text string `json:"text"`
	URI  string `json:"uri"`
	Name string `json:"name"`
}) string {
	if len(items) == 0 {
		return ""
	}
	parts := make([]string, 0, len(items))
	for _, it := range items {
		switch it.Type {
		case "text":
			if it.Text != "" {
				parts = append(parts, it.Text)
			}
		case "file":
			if it.URI != "" {
				parts = append(parts, it.URI)
			} else if it.Name != "" {
				parts = append(parts, it.Name)
			}
		default:
			if it.Text != "" {
				parts = append(parts, it.Text)
			}
		}
	}
	return strings.Join(parts, "\n")
}

func (w *worker) handleWireEvent(we WireEvent) {
	switch we.Type {
	case "server.connected", "server.heartbeat":
		return
	}

	evSID := extractEventSessionID(we.Data)
	mySID := w.getNativeSessionID()
	if evSID != "" && mySID != "" && evSID != mySID {
		// Belongs to another session on the shared opencode server.
		return
	}

	switch we.Type {
	case "session.step.started":
		w.handleStepStarted(we)
	case "session.text.started":
		w.handleTextStarted(we)
	case "session.text.delta":
		w.handleTextDelta(we)
	case "session.text.ended":
		w.handleTextEnded(we)
	case "session.tool.input.started":
		w.handleToolInputStarted(we)
	case "session.tool.input.delta", "session.tool.input.ended", "session.tool.progress":
		return
	case "session.tool.called":
		w.handleToolCalled(we)
	case "session.tool.success":
		w.handleToolSuccess(we)
	case "session.tool.failed":
		w.handleToolFailed(we)
	case "session.step.ended":
		w.handleStepEnded(we)
	case "session.usage.updated":
		w.handleUsageUpdated(we)
	case "permission.asked":
		w.handlePermissionAsked(we)
	case "permission.replied":
		w.emitHarnessEvent("permission.replied", we.Raw)
	case "session.compaction.ended":
		w.emitHarnessEvent("session.compaction.ended", we.Raw)
	case "session.execution.succeeded":
		w.handleTurnComplete(we, adapter.TaskCompleted, "", false)
	case "session.execution.failed":
		w.handleExecutionFailed(we)
	case "session.execution.interrupted":
		w.handleExecutionInterrupted(we)
	case "session.execution.started":
		w.mu.Lock()
		if w.currentTask != nil {
			w.currentTask.sawProgress = true
		}
		w.mu.Unlock()
		return
	case "session.idle":
		// Fallback finalize ONLY if this turn has observed active progress (prevents a
		// trailing session.idle from a prior turn that already ended via session.execution.*
		// from prematurely completing the next turn).
		w.mu.Lock()
		shouldFinalize := w.currentTask != nil && w.currentTask.sawProgress && !w.currentTask.finalizing
		w.mu.Unlock()
		if shouldFinalize {
			w.handleTurnComplete(we, adapter.TaskCompleted, "", false)
		}
	case "session.created",
		"session.inbox.enqueued", "session.inbox.delivered", "session.inbox.cancelled", "session.inbox.delivery.changed",
		"session.instructions.updated", "session.step.streamed", "session.status",
		"session.reasoning.started", "session.reasoning.delta", "session.reasoning.ended",
		"session.agent.selected", "session.model.selected", "session.permissions",
		"session.renamed", "session.metadata.updated", "session.compaction.started", "session.compaction.delta":
		return
	default:
		// Preserve unknown native event types in RawPayload.
		w.emitHarnessEvent("native."+we.Type, we.Raw)
	}
}

func (w *worker) emitHarnessEvent(evType string, raw json.RawMessage) {
	sink, taskID, sessionID, nativeSID, turnSeq := w.snapshotTurnContext()
	if sink == nil {
		return
	}
	sink.EmitEvent(adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     w.adapter.now(),
		Layer:         adapter.LayerHarness,
		Type:          evType,
		AgentID:       w.agentID,
		TaskID:        taskID,
		SessionID:     sessionID,
		TurnSeq:       turnSeq,
		Harness:       HarnessID,
		NativeRef:     nativeSID,
		Trusted:       true,
		RawPayload:    raw,
	})
}

func (w *worker) handleStepStarted(we WireEvent) {
	var data struct {
		SessionID          string    `json:"sessionID"`
		AssistantMessageID string    `json:"assistantMessageID"`
		Model              *ModelRef `json:"model"`
	}
	if json.Unmarshal(we.Data, &data) != nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.currentTask == nil {
		return
	}
	w.currentTask.sawProgress = true
	if data.Model == nil {
		return
	}
	if data.Model.ProviderID != "" {
		w.currentTask.provider = data.Model.ProviderID
	}
	if data.Model.ID != "" {
		w.currentTask.model = data.Model.ID
	}
}

func (w *worker) handleTextStarted(we WireEvent) {
	var data struct {
		AssistantMessageID string `json:"assistantMessageID"`
		Ordinal            int    `json:"ordinal"`
	}
	if json.Unmarshal(we.Data, &data) != nil {
		return
	}
	key := fmt.Sprintf("%s:%d", data.AssistantMessageID, data.Ordinal)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.currentTask == nil {
		return
	}
	w.currentTask.textKey = key
	w.currentTask.textBuf.Reset()
	w.currentTask.sawDeltaForKey = false
}

func (w *worker) handleTextDelta(we WireEvent) {
	var data struct {
		SessionID          string `json:"sessionID"`
		AssistantMessageID string `json:"assistantMessageID"`
		Ordinal            int    `json:"ordinal"`
		Delta              string `json:"delta"`
	}
	if json.Unmarshal(we.Data, &data) != nil || data.Delta == "" {
		return
	}
	key := fmt.Sprintf("%s:%d", data.AssistantMessageID, data.Ordinal)

	w.mu.Lock()
	var sink adapter.EventSink
	var taskID, sessionID, model string
	var turnSeq int
	nativeSID := w.nativeSessionID
	if w.currentTask != nil {
		t := w.currentTask
		t.sawProgress = true
		if t.textKey != key {
			t.textKey = key
			t.textBuf.Reset()
			t.sawDeltaForKey = false
		}
		t.textBuf.WriteString(data.Delta)
		t.lastText = t.textBuf.String()
		t.sawDeltaForKey = true
		sink = t.sink
		taskID = t.taskID
		sessionID = t.sessionID
		turnSeq = t.turnSeq
		model = t.model
	}
	w.mu.Unlock()

	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerTrajectory,
			Type:          "llm.response",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"message_id": data.AssistantMessageID,
				"ordinal":    data.Ordinal,
				"model":      model,
				"text":       data.Delta,
			},
			RawPayload: we.Raw,
		})
	}
}

func (w *worker) handleTextEnded(we WireEvent) {
	var data struct {
		SessionID          string `json:"sessionID"`
		AssistantMessageID string `json:"assistantMessageID"`
		Ordinal            int    `json:"ordinal"`
		Text               string `json:"text"`
	}
	if json.Unmarshal(we.Data, &data) != nil {
		return
	}
	key := fmt.Sprintf("%s:%d", data.AssistantMessageID, data.Ordinal)

	w.mu.Lock()
	var sink adapter.EventSink
	var taskID, sessionID, model string
	var turnSeq int
	var alreadyStreamed bool
	nativeSID := w.nativeSessionID
	if w.currentTask != nil {
		t := w.currentTask
		t.sawProgress = true
		alreadyStreamed = (t.textKey == key && t.sawDeltaForKey)
		if data.Text != "" {
			t.lastText = data.Text
		}
		sink = t.sink
		taskID = t.taskID
		sessionID = t.sessionID
		turnSeq = t.turnSeq
		model = t.model
	}
	w.mu.Unlock()

	if sink != nil && !alreadyStreamed && data.Text != "" {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerTrajectory,
			Type:          "llm.response",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"message_id": data.AssistantMessageID,
				"ordinal":    data.Ordinal,
				"model":      model,
				"text":       data.Text,
			},
			RawPayload: we.Raw,
		})
	}
}

func (w *worker) handleToolInputStarted(we WireEvent) {
	var data struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if json.Unmarshal(we.Data, &data) != nil || data.ID == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.currentTask == nil {
		return
	}
	if w.currentTask.toolNames == nil {
		w.currentTask.toolNames = make(map[string]string)
	}
	w.currentTask.toolNames[data.ID] = data.Name
}

func (w *worker) handleToolCalled(we WireEvent) {
	var data struct {
		ID    string          `json:"id"`
		Name  string          `json:"name,omitempty"`
		Input json.RawMessage `json:"input"`
	}
	if json.Unmarshal(we.Data, &data) != nil || data.ID == "" {
		return
	}

	w.mu.Lock()
	var sink adapter.EventSink
	var taskID, sessionID, toolName string
	var turnSeq int
	nativeSID := w.nativeSessionID
	emit := false
	if w.currentTask != nil {
		t := w.currentTask
		t.sawProgress = true
		toolName = t.toolNames[data.ID]
		if toolName == "" {
			toolName = data.Name
		}
		if !t.emittedToolCall[data.ID] {
			t.emittedToolCall[data.ID] = true
			emit = true
		}
		sink = t.sink
		taskID = t.taskID
		sessionID = t.sessionID
		turnSeq = t.turnSeq
	}
	w.mu.Unlock()

	if sink != nil && emit {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerTrajectory,
			Type:          "tool.called",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"tool_use_id": data.ID,
				"tool_name":   toolName,
				"input":       parseRawAny(data.Input),
			},
			RawPayload: we.Raw,
		})
	}
}

func (w *worker) handleToolSuccess(we WireEvent) {
	var data struct {
		ID      string `json:"id"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
			URI  string `json:"uri"`
			Name string `json:"name"`
		} `json:"content"`
	}
	if json.Unmarshal(we.Data, &data) != nil || data.ID == "" {
		return
	}

	w.mu.Lock()
	var sink adapter.EventSink
	var taskID, sessionID, toolName string
	var turnSeq int
	nativeSID := w.nativeSessionID
	emit := false
	if w.currentTask != nil {
		t := w.currentTask
		t.sawProgress = true
		toolName = t.toolNames[data.ID]
		if !t.emittedToolRes[data.ID] {
			t.emittedToolRes[data.ID] = true
			emit = true
		}
		sink = t.sink
		taskID = t.taskID
		sessionID = t.sessionID
		turnSeq = t.turnSeq
	}
	w.mu.Unlock()

	if sink != nil && emit {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerTrajectory,
			Type:          "tool.result",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"tool_use_id": data.ID,
				"tool_name":   toolName,
				"is_error":    false,
				"content":     joinToolContent(data.Content),
			},
			RawPayload: we.Raw,
		})
	}
}

func (w *worker) handleToolFailed(we WireEvent) {
	var data struct {
		ID    string `json:"id"`
		Error *struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
			URI  string `json:"uri"`
			Name string `json:"name"`
		} `json:"content"`
	}
	if json.Unmarshal(we.Data, &data) != nil || data.ID == "" {
		return
	}

	errText := ""
	if data.Error != nil && data.Error.Message != "" {
		errText = data.Error.Message
	} else if c := joinToolContent(data.Content); c != "" {
		errText = c
	} else if data.Error != nil {
		errText = data.Error.Type
	}

	w.mu.Lock()
	var sink adapter.EventSink
	var taskID, sessionID, toolName string
	var turnSeq int
	nativeSID := w.nativeSessionID
	emit := false
	if w.currentTask != nil {
		t := w.currentTask
		t.sawProgress = true
		toolName = t.toolNames[data.ID]
		if !t.emittedToolRes[data.ID] {
			t.emittedToolRes[data.ID] = true
			emit = true
		}
		sink = t.sink
		taskID = t.taskID
		sessionID = t.sessionID
		turnSeq = t.turnSeq
	}
	w.mu.Unlock()

	if sink != nil && emit {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerTrajectory,
			Type:          "tool.result",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"tool_use_id": data.ID,
				"tool_name":   toolName,
				"is_error":    true,
				"content":     errText,
			},
			RawPayload: we.Raw,
		})
	}
}

func (w *worker) handleStepEnded(we WireEvent) {
	var data struct {
		SessionID          string          `json:"sessionID"`
		AssistantMessageID string          `json:"assistantMessageID"`
		Cost               float64         `json:"cost"`
		Tokens             *TokenUsageInfo `json:"tokens"`
	}
	if json.Unmarshal(we.Data, &data) != nil {
		return
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.currentTask == nil {
		return
	}
	t := w.currentTask
	t.sawProgress = true
	msgKey := data.AssistantMessageID
	if msgKey == "" {
		msgKey = "_anon"
	}
	if t.usage.stepCosts == nil {
		t.usage.stepCosts = make(map[string]float64)
	}
	t.usage.stepCosts[msgKey] = data.Cost

	if data.Tokens != nil {
		if t.usage.stepTokens == nil {
			t.usage.stepTokens = make(map[string]tokenCounts)
		}
		tc := tokenCounts{
			input:  int64(data.Tokens.Input),
			output: int64(data.Tokens.Output),
		}
		if data.Tokens.Cache != nil {
			tc.cacheRead = int64(data.Tokens.Cache.Read)
			if data.Tokens.Cache.Write5m > 0 || data.Tokens.Cache.Write1h > 0 {
				tc.cacheWrite5m = int64(data.Tokens.Cache.Write5m)
				tc.cacheWrite1h = int64(data.Tokens.Cache.Write1h)
			} else if data.Tokens.Cache.Write > 0 {
				tc.cacheWrite5m = int64(data.Tokens.Cache.Write)
			}
		}
		t.usage.stepTokens[msgKey] = tc
	}
}

func (w *worker) handleUsageUpdated(we WireEvent) {
	var data struct {
		SessionID string  `json:"sessionID"`
		Cost      float64 `json:"cost"`
	}
	if json.Unmarshal(we.Data, &data) != nil {
		return
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.currentTask == nil {
		return
	}
	w.currentTask.usage.hasSessionCost = true
	w.currentTask.usage.sessionCostUSD = data.Cost
}

func (w *worker) handlePermissionAsked(we WireEvent) {
	var data struct {
		ID        string          `json:"id"`
		SessionID string          `json:"sessionID"`
		Action    string          `json:"action"`
		Resources []string        `json:"resources"`
		Metadata  json.RawMessage `json:"metadata"`
		Message   string          `json:"message"`
	}
	if json.Unmarshal(we.Data, &data) != nil || data.ID == "" {
		return
	}

	w.mu.Lock()
	w.pendingPerms[data.ID] = &pendingPerm{
		requestID: data.ID,
		toolName:  data.Action,
		resources: append([]string(nil), data.Resources...),
		inputJSON: append(json.RawMessage(nil), data.Metadata...),
		summary:   data.Message,
	}
	var sink adapter.EventSink
	var taskID, sessionID string
	var turnSeq int
	nativeSID := w.nativeSessionID
	if w.currentTask != nil {
		sink = w.currentTask.sink
		taskID = w.currentTask.taskID
		sessionID = w.currentTask.sessionID
		turnSeq = w.currentTask.turnSeq
	}
	w.mu.Unlock()

	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          "agent.blocked",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"kind":       "approval",
				"request_id": data.ID,
				"tool_name":  data.Action,
				"resources":  data.Resources,
				"input":      parseRawAny(data.Metadata),
				"summary":    data.Message,
			},
			RawPayload: we.Raw,
		})
	}
}

func (w *worker) handleExecutionFailed(we WireEvent) {
	var data struct {
		SessionID string `json:"sessionID"`
		Error     *struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(we.Data, &data)
	errMsg := "opencode execution failed"
	if data.Error != nil {
		if data.Error.Message != "" {
			errMsg = data.Error.Message
		} else if data.Error.Type != "" {
			errMsg = data.Error.Type
		}
	}
	w.handleTurnComplete(we, adapter.TaskFailed, errMsg, false)
}

func (w *worker) handleExecutionInterrupted(we WireEvent) {
	var data struct {
		SessionID string `json:"sessionID"`
		Reason    string `json:"reason"`
	}
	_ = json.Unmarshal(we.Data, &data)
	reason := strings.TrimSpace(data.Reason)
	errMsg := "interrupted"
	if reason != "" {
		errMsg = "interrupted: " + reason
	}
	w.handleTurnComplete(we, adapter.TaskFailed, errMsg, true)
}

func (w *worker) handleTurnComplete(we WireEvent, termStatus adapter.TaskStatus, termErr string, interrupted bool) {
	// Keep turnActive = true while recording cost and emitting all Turn 1 events so a
	// concurrent RunTask or Deliver cannot race before Turn 1 finishes accounting & callbacks.
	w.mu.Lock()
	turn := w.currentTask
	if turn == nil || turn.finalizing {
		w.mu.Unlock()
		return
	}
	turn.finalizing = true
	nativeSID := w.nativeSessionID
	sink := turn.sink
	taskID := turn.taskID
	sessionID := turn.sessionID
	turnSeq := turn.turnSeq
	model := turn.model
	provider := turn.provider
	rawReport := turn.lastText
	turnErr := termErr
	if turnErr == "" {
		turnErr = turn.turnErr
	}
	hasSessionCost := turn.usage.hasSessionCost
	sessionCostUSD := turn.usage.sessionCostUSD
	usageLatencyMS := turn.usage.latencyMS
	var stepCostSum float64
	for _, c := range turn.usage.stepCosts {
		stepCostSum += c
	}
	var totalTokens tokenCounts
	for _, tc := range turn.usage.stepTokens {
		totalTokens.input += tc.input
		totalTokens.output += tc.output
		totalTokens.cacheRead += tc.cacheRead
		totalTokens.cacheWrite5m += tc.cacheWrite5m
		totalTokens.cacheWrite1h += tc.cacheWrite1h
	}
	startedAt := turn.startedAt
	w.mu.Unlock()

	if nativeSID == "" {
		nativeSID = w.sessionKey
	}

	// Delta cost accounting (D6.3): read prior watermark before recording so reset event has exact prev/cur.
	prevTotal, hadPrev, _ := w.adapter.cfg.Store.GetCostWatermark(HarnessID, nativeSID)
	var curTotalUSD float64
	if hasSessionCost {
		curTotalUSD = sessionCostUSD
	} else {
		curTotalUSD = prevTotal + stepCostSum
	}
	deltaUSD, reset, costErr := w.adapter.cfg.Store.RecordCumulativeCost(HarnessID, nativeSID, curTotalUSD, w.adapter.now())

	if reset && sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerHarness,
			Type:          "cost.watermark_reset",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"harness":        HarnessID,
				"native_id":      nativeSID,
				"prev_total_usd": prevTotal,
				"cur_total_usd":  curTotalUSD,
				"delta_usd":      deltaUSD,
				"had_prior":      hadPrev,
			},
			RawPayload: we.Raw,
		})
	}

	latencyMS := usageLatencyMS
	if latencyMS <= 0 && !startedAt.IsZero() {
		latencyMS = w.adapter.now().Sub(startedAt).Milliseconds()
		if latencyMS < 0 {
			latencyMS = 0
		}
	}

	usageRec := adapter.UsageRecord{
		SchemaVersion:      adapter.SchemaVersionC8,
		CostSource:         adapter.CostSourceAdapter,
		AgentID:            w.agentID,
		TaskID:             taskID,
		SessionID:          sessionID,
		TurnSeq:            turnSeq,
		InputTokens:        totalTokens.input,
		OutputTokens:       totalTokens.output,
		CacheReadTokens:    totalTokens.cacheRead,
		CacheWrite5mTokens: totalTokens.cacheWrite5m,
		CacheWrite1hTokens: totalTokens.cacheWrite1h,
		CostUSD:            deltaUSD,
		LatencyMS:          latencyMS,
		Harness:            HarnessID,
		Model:              model,
		Provider:           provider,
	}

	if sink != nil {
		sink.EmitUsage(usageRec)
	}

	cappedReport, truncated := adapter.CapReport(rawReport, w.policy.ReportCapBytes)

	w.mu.Lock()
	canceled := turn.canceled
	w.mu.Unlock()

	status := termStatus
	if status == "" {
		status = adapter.TaskCompleted
	}
	var outcomeErrStr string
	if canceled {
		status = adapter.TaskCanceled
		outcomeErrStr = turnErr
		if outcomeErrStr == "" {
			outcomeErrStr = rawReport
		}
	} else if turnErr != "" {
		status = adapter.TaskFailed
		outcomeErrStr = turnErr
	} else if interrupted {
		status = adapter.TaskFailed
		outcomeErrStr = "interrupted"
	}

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
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          evType,
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"interrupted":      interrupted,
				"report_truncated": truncated,
				"cost_delta_usd":   deltaUSD,
			},
			RawPayload: we.Raw,
		})
	}

	// Clear turnActive/currentTask/pendingPerms right before signaling finishedCh/doneCh
	// so the next turn cannot start before Turn 1 events complete, yet RunTask's caller
	// can immediately dispatch the next turn once RunTask returns.
	w.mu.Lock()
	if w.currentTask == turn {
		w.turnActive = false
		w.currentTask = nil
	}
	clear(w.pendingPerms)
	w.mu.Unlock()

	turn.markFinished()
	turn.doneCh <- turnDone{
		outcome: adapter.TaskOutcome{
			Status:          status,
			Report:          cappedReport,
			ReportTruncated: truncated,
			UsageDelta:      usageRec,
			TurnSeq:         turnSeq,
			NativeSessionID: nativeSID,
			Error:           sanitizeSecret(outcomeErrStr, w.serverPassword),
		},
		err: costErr,
	}
}
