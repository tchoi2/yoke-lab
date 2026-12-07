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
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/store"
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
	// `opencode serve` subprocess shared across all agents.
	ServerURL string
	// Standalone spawns a private per-agent `opencode serve` subprocess with isolated
	// HOME/XDG_* directories inside the agent's work/temp dir and tears down its process
	// group cleanly on Sleep (0 MB RAM, 0 processes).
	Standalone     bool
	Store          store.Store
	LeaseTTL       time.Duration
	StartupTimeout time.Duration
	SleepTimeout   time.Duration
	HTTPClient     *http.Client
	Now            func() time.Time
	// PTYRunner optionally overrides interactive PTY execution for testability.
	PTYRunner func(ctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error
}

// Adapter implements adapter.HarnessAdapter for opencode over HTTP/SSE.
type Adapter struct {
	cfg    Config
	client *Client

	mu            sync.Mutex
	workers       map[string]*worker
	ptyPIDs       map[int]struct{}
	ptySrvPIDs    map[int]struct{}
	agentLocks    map[string]*sync.Mutex
	standaloneDir map[string]string // fallback temp dirs when WorkDir == ""

	serverMu  sync.Mutex
	sharedSrv *managedServer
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

// Close sleeps all awake workers and stops any lazily-started shared opencode server.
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
	a.serverMu.Unlock()
	if srv != nil {
		srv.Stop(a.cfg.SleepTimeout)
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

func (a *Adapter) ensureSharedServer(ctx context.Context, workDir string, extraEnv map[string]string) (string, int, error) {
	if a.cfg.ServerURL != "" {
		return trimBaseURL(a.cfg.ServerURL), 0, nil
	}
	a.serverMu.Lock()
	defer a.serverMu.Unlock()

	if a.sharedSrv != nil && !a.sharedSrv.Exited() {
		return a.sharedSrv.URL(), a.sharedSrv.PID(), nil
	}
	srv, err := startManagedServer(ctx, serverSpawnSpec{
		Binary:         a.cfg.Binary,
		WorkDir:        workDir,
		ExtraEnv:       extraEnv,
		StartupTimeout: a.cfg.StartupTimeout,
		Client:         a.client,
	})
	if err != nil {
		return "", 0, err
	}
	a.sharedSrv = srv
	return srv.URL(), srv.PID(), nil
}

func (a *Adapter) standaloneRoot(agentID, workDir string) (string, error) {
	seg := sanitizeDirSegment(agentID)
	if workDir != "" {
		return filepath.Join(workDir, ".tawl-opencode", seg), nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if existing, ok := a.standaloneDir[seg]; ok {
		return existing, nil
	}
	dir, err := os.MkdirTemp("", "tawl-opencode-"+seg+"-")
	if err != nil {
		return "", fmt.Errorf("create standalone temp dir: %w", err)
	}
	a.standaloneDir[seg] = dir
	return dir, nil
}

type pendingPerm struct {
	requestID string
	toolName  string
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
	latencyMS        int64
	msgCosts         map[string]float64
	msgTokens        map[string]tokenCounts
	hasMessageTokens bool
}

type activeTurn struct {
	taskID     string
	sessionID  string
	turnSeq    int
	sink       adapter.EventSink
	doneCh     chan turnDone
	finishedCh chan struct{}
	finishOnce sync.Once

	canceled        bool
	interrupted     bool
	finalizing      bool
	model           string
	provider        string
	lastText        string
	turnErr         string
	usage           usageAcc
	emittedToolCall map[string]bool
	emittedToolRes  map[string]bool
	startedAt       time.Time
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

	agentID       string
	sessionID     string
	sessionKey    string
	holderID      string
	fenceToken    int64
	workDir       string
	serverURL     string
	serverPID     int
	standaloneSrv *managedServer
	policy        adapter.PolicyProfile

	streamCtx    context.Context
	streamCancel context.CancelFunc

	mu              sync.Mutex
	nativeSessionID string
	turnActive      bool
	turnSeq         int
	currentTask     *activeTurn
	pendingPerms    map[string]*pendingPerm
	closed          bool
	exitErr         error
	streamConnected bool
	streamReadyCh   chan struct{}
	activeStream    *EventStream

	exitedCh chan struct{}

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
				// Lost lease authority: immediately mark closed, abort active turn,
				// close SSE stream, and tear down standalone server if standalone.
				w.mu.Lock()
				w.closed = true
				active := w.turnActive
				nsid := w.nativeSessionID
				w.mu.Unlock()

				if active && nsid != "" {
					abortCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
					_ = w.adapter.client.AbortSession(abortCtx, w.serverURL, nsid, w.workDir)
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

// StartOrWake acquires the single-writer "headless" session lease before spawning/attaching
// to an opencode server, ensures the session exists, subscribes to the SSE event stream,
// and starts the background lease renewer.
func (a *Adapter) StartOrWake(ctx context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	if req.AgentID == "" {
		return adapter.StartOrWakeResp{}, fmt.Errorf("start or wake: agent_id is required")
	}
	if err := ctx.Err(); err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	lock := a.agentLock(req.AgentID)
	lock.Lock()
	defer lock.Unlock()

	// If already awake and alive, return existing handle idempotently.
	// If already closing/exiting, wait for teardown & lease release first (respecting ctx.Done()).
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
	lease, err := a.cfg.Store.AcquireSessionLease(sessionKey, holderID, "headless", a.cfg.LeaseTTL, a.now())
	if err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	var (
		serverURL     string
		serverPID     int
		standaloneSrv *managedServer
	)
	cleanupOnErr := func() {
		if standaloneSrv != nil {
			standaloneSrv.Stop(a.cfg.SleepTimeout)
		}
		_ = a.cfg.Store.ReleaseSessionLease(sessionKey, holderID, lease.FenceToken)
	}

	if a.cfg.Standalone {
		isoRoot, rerr := a.standaloneRoot(req.AgentID, req.WorkDir)
		if rerr != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, rerr
		}
		standaloneSrv, err = startManagedServer(ctx, serverSpawnSpec{
			Binary:         a.cfg.Binary,
			WorkDir:        req.WorkDir,
			ExtraEnv:       req.Policy.Env,
			IsolatedRoot:   isoRoot,
			StartupTimeout: a.cfg.StartupTimeout,
			Client:         a.client,
		})
		if err != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, err
		}
		serverURL = standaloneSrv.URL()
		serverPID = standaloneSrv.PID()
	} else {
		serverURL, serverPID, err = a.ensureSharedServer(ctx, req.WorkDir, req.Policy.Env)
		if err != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, err
		}
	}

	// Create or resume session on opencode server.
	if resume {
		ses, gerr := a.client.GetSession(ctx, serverURL, nativeSID, req.WorkDir)
		if errors.Is(gerr, ErrSessionNotFound) && req.WakeMode != adapter.WakeModeResume {
			ses, gerr = a.client.CreateSession(ctx, serverURL, CreateSessionReq{
				ID:        nativeSID,
				Title:     req.Title,
				Directory: req.WorkDir,
			})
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
		ses, cerr := a.client.CreateSession(ctx, serverURL, CreateSessionReq{
			ID:        nativeSID,
			Title:     req.Title,
			Directory: req.WorkDir,
		})
		if cerr != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, cerr
		}
		nativeSID = ses.ID
	}

	// If caller did not pin an explicit SessionKey and the server returned a different
	// authoritative native session ID, re-key the single-writer lease to nativeSID so
	// cross-adapter AttachPTY/StartOrWake calls contend on the authoritative key.
	if req.SessionKey == "" && nativeSID != "" && nativeSID != sessionKey {
		newLease, lerr := a.cfg.Store.AcquireSessionLease(nativeSID, holderID, "headless", a.cfg.LeaseTTL, a.now())
		if lerr != nil {
			cleanupOnErr()
			return adapter.StartOrWakeResp{}, lerr
		}
		_ = a.cfg.Store.ReleaseSessionLease(sessionKey, holderID, lease.FenceToken)
		sessionKey = nativeSID
		lease = newLease
	}

	// Subscribe to SSE stream BEFORE returning so zero fast events can ever be missed.
	// Bind caller ctx cancellation ONLY during the dial using context.AfterFunc so
	// canceling StartOrWake's ctx after return does not tear down the live SSE stream.
	streamCtx, streamCancel := context.WithCancel(context.Background())
	stopAfter := context.AfterFunc(ctx, streamCancel)
	es, err := a.client.SubscribeEvents(streamCtx, serverURL, req.WorkDir)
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
		serverPID:       serverPID,
		standaloneSrv:   standaloneSrv,
		policy:          req.Policy,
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
	if prov, mod, ok := strings.Cut(model, "/"); ok {
		return &ModelRef{ProviderID: prov, ModelID: mod}
	}
	return &ModelRef{ModelID: model}
}

// RunTask executes one turn on an awake worker, ensuring the SSE stream is subscribed
// before posting /session/{id}/message, streaming normalized C6 events and C8 delta usage.
func (a *Adapter) RunTask(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	w := a.getWorker(req.AgentID)
	if w == nil {
		return adapter.TaskOutcome{}, adapter.ErrNotAwake
	}
	prompt := coalescePrompt(req)
	if strings.TrimSpace(prompt) == "" {
		return adapter.TaskOutcome{}, fmt.Errorf("run task: empty prompt and inbox_batch")
	}

	sessionID := req.SessionID
	if sessionID == "" {
		sessionID = w.sessionID
	}

	// Atomically verify streamConnected == true and claim the active turn under w.mu
	// so RunTask can never post /session/{id}/message during an idle SSE reconnect window.
	var (
		turnSeq   int
		doneCh    chan turnDone
		turn      *activeTurn
		nativeSID string
		serverURL string
		workDir   string
		modelRef  *ModelRef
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
			model:           w.policy.Model,
			startedAt:       a.now(),
			emittedToolCall: make(map[string]bool),
			emittedToolRes:  make(map[string]bool),
			usage: usageAcc{
				msgCosts:  make(map[string]float64),
				msgTokens: make(map[string]tokenCounts),
			},
		}
		w.turnActive = true
		w.currentTask = turn
		nativeSID = w.nativeSessionID
		serverURL = w.serverURL
		workDir = w.workDir
		modelRef = parseModelRef(w.policy.Model)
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

	postCtx, postCancel := context.WithCancel(w.streamCtx)
	postErrCh := make(chan error, 1)
	go func() {
		postErrCh <- a.client.PostMessage(postCtx, serverURL, nativeSID, workDir, PostMessageReq{
			Parts: []MessagePart{{Type: "text", Text: prompt}},
			Model: modelRef,
		})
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
				// If SSE already completed or is finalizing the turn, await doneCh.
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
				return adapter.TaskOutcome{
					Status:          adapter.TaskFailed,
					TurnSeq:         turnSeq,
					NativeSessionID: w.getNativeSessionID(),
					Error:           perr.Error(),
				}, perr
			}
			// POST succeeded (async 202 or sync 200); keep waiting for SSE session.idle -> doneCh.
		case <-ctx.Done():
			w.mu.Lock()
			if w.currentTask == turn {
				turn.canceled = true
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

// failTurnIfMatches atomically transitions turn to failed if SSE has not started finalizing it.
// Returns false if SSE is already finalizing the turn (caller should wait on turn.doneCh).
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
				"reason": "post_message_failed",
				"error":  err.Error(),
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

// Deliver enforces the D2.8 active-turn guard: mode=steer sends a mid-turn user message
// via POST /session/{id}/message, while mode=follow_up and mode=park return adapter.ErrTurnActive.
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
	workDir := w.workDir
	w.mu.Unlock()

	if active {
		switch req.Mode {
		case adapter.ModeSteer:
			return a.client.PostMessage(ctx, serverURL, nativeSID, workDir, PostMessageReq{
				Parts: []MessagePart{{Type: "text", Text: req.Body}},
				Steer: true,
			})
		case adapter.ModeFollowUp, adapter.ModePark:
			return adapter.ErrTurnActive
		default:
			return fmt.Errorf("deliver: unsupported mode %q", req.Mode)
		}
	}

	return fmt.Errorf("deliver: agent %q has no active turn (use RunTask to dispatch queued inbox items)", req.AgentID)
}

// Interrupt calls POST /session/{id}/abort for the active turn, fenced by expectedTurn.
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
	nativeSID := w.nativeSessionID
	serverURL := w.serverURL
	workDir := w.workDir
	w.mu.Unlock()

	return a.client.AbortSession(ctx, serverURL, nativeSID, workDir)
}

// CancelTask marks the active task canceled and aborts the active turn cleanly.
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
	w.currentTask.canceled = true
	turnSeq := w.turnSeq
	w.mu.Unlock()

	return a.Interrupt(ctx, agentID, turnSeq)
}

// RespondPermission validates the decision BEFORE deleting pendingPerms (restoring on
// transport error if the worker is still open), posts allow/deny to
// POST /session/{id}/permissions/{id}, and emits C6 agent.resumed.
func (a *Adapter) RespondPermission(ctx context.Context, dec adapter.PermissionDecision) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w := a.getWorker(dec.AgentID)
	if w == nil {
		return adapter.ErrNotAwake
	}

	var wireResp string
	switch dec.Behavior {
	case adapter.PermissionAllow:
		wireResp = "once"
	case adapter.PermissionDeny:
		wireResp = "reject"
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
	workDir := w.workDir
	w.mu.Unlock()

	err := a.client.RespondPermission(ctx, serverURL, nativeSID, dec.RequestID, workDir, PermissionReplyReq{
		Response: wireResp,
		Reason:   dec.Reason,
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

// Terminate force-aborts any active turn, kills the standalone server process group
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
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()

	w.streamCancel()
	w.closeActiveStream()

	select {
	case <-w.exitedCh:
		return nil
	case <-ctx.Done():
		// Even if caller ctx expires, still wait briefly for standalone process kill so we don't leak.
		if w.standaloneSrv != nil {
			w.standaloneSrv.Stop(500 * time.Millisecond)
		}
		<-w.exitedCh
		return nil
	}
}

func (a *Adapter) stopWorkerForce(w *worker) error {
	w.mu.Lock()
	w.closed = true
	active := w.turnActive
	nativeSID := w.nativeSessionID
	serverURL := w.serverURL
	workDir := w.workDir
	w.mu.Unlock()

	if active && nativeSID != "" {
		abortCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = a.client.AbortSession(abortCtx, serverURL, nativeSID, workDir)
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
// process-group cancellation, and releases the lease on exit.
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

	sessionKey := resolveSessionKey(req.SessionKey, nativeSID, req.SessionID, req.AgentID)
	holderID := req.HolderID
	if holderID == "" {
		holderID = "pty:" + uuid.NewString()
	}

	// Stop any worker under a DIFFERENT agentID holding the same sessionKey/nativeSID before
	// locking req.AgentID (avoids nested agentLock acquisition).
	if other := a.findWorkerBySession(sessionKey, nativeSID); other != nil && other.agentID != req.AgentID {
		if serr := a.Sleep(ctx, other.agentID); serr != nil {
			return serr
		}
	}

	// Atomically serialize stop-headless + acquire-pty-lease for req.AgentID,
	// then release agentLock BEFORE launching the long-running interactive PTY
	// so concurrent callers fail fast with store.ErrLeaseHeld.
	var lease store.SessionLease
	var err error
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

	// Start background renewer for PTY lease; cancel running PTY immediately on ErrLeaseLost.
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
			WorkDir:        req.WorkDir,
			ExtraEnv:       req.Policy.Env,
			IsolatedRoot:   isolatedRoot,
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
	} else {
		serverURL, _, err = a.ensureSharedServer(ptyCtx, req.WorkDir, req.Policy.Env)
		if err != nil {
			return err
		}
	}

	args := []string{"--server", serverURL, "--session", nativeSID}
	cmd := exec.CommandContext(ptyCtx, a.cfg.Binary, args...)
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}
	env, err := buildInteractiveEnv(req.Policy.Env, isolatedRoot)
	if err != nil {
		return err
	}
	cmd.Env = env
	configureCmdProcessGroupCancel(cmd)

	return a.cfg.PTYRunner(ptyCtx, cmd, req)
}

func (a *Adapter) defaultPTYRunner(_ context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
	if req.Stdin != nil {
		cmd.Stdin = req.Stdin
	}
	if req.Stdout != nil {
		cmd.Stdout = req.Stdout
	}
	if req.Stderr != nil {
		cmd.Stderr = req.Stderr
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	a.mu.Lock()
	a.ptyPIDs[pid] = struct{}{}
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.ptyPIDs, pid)
		a.mu.Unlock()
	}()
	return cmd.Wait()
}

// Fork forks an opencode session via POST /session/{id}/fork without mutating the source session.
func (a *Adapter) Fork(ctx context.Context, req adapter.ForkReq) (adapter.ForkResp, error) {
	if req.SourceNativeID == "" {
		return adapter.ForkResp{}, fmt.Errorf("fork: source_native_id is required")
	}
	if req.TargetNativeID != "" && req.SourceNativeID == req.TargetNativeID {
		return adapter.ForkResp{}, fmt.Errorf("fork: target_native_id must differ from source_native_id")
	}

	var (
		serverURL string
		tempSrv   *managedServer
		err       error
	)

	if a.cfg.Standalone {
		// Use live worker's standalone server if awake for req.AgentID or req.SourceNativeID.
		if req.AgentID != "" {
			if w := a.getWorker(req.AgentID); w != nil {
				serverURL = w.serverURL
			}
		}
		if serverURL == "" {
			if w := a.findWorkerBySession(req.SourceNativeID, req.SourceNativeID); w != nil {
				serverURL = w.serverURL
			}
		}
		if serverURL == "" && a.cfg.ServerURL != "" {
			serverURL = trimBaseURL(a.cfg.ServerURL)
		}
		if serverURL == "" {
			agentKey := req.AgentID
			if agentKey == "" {
				agentKey = req.SourceNativeID
			}
			isoRoot, rerr := a.standaloneRoot(agentKey, req.WorkDir)
			if rerr != nil {
				return adapter.ForkResp{}, rerr
			}
			tempSrv, err = startManagedServer(ctx, serverSpawnSpec{
				Binary:         a.cfg.Binary,
				WorkDir:        req.WorkDir,
				ExtraEnv:       req.Policy.Env,
				IsolatedRoot:   isoRoot,
				StartupTimeout: a.cfg.StartupTimeout,
				Client:         a.client,
			})
			if err != nil {
				return adapter.ForkResp{}, err
			}
			defer tempSrv.Stop(a.cfg.SleepTimeout)
			serverURL = tempSrv.URL()
		}
	} else {
		serverURL, _, err = a.ensureSharedServer(ctx, req.WorkDir, req.Policy.Env)
		if err != nil {
			return adapter.ForkResp{}, err
		}
	}

	ses, err := a.client.ForkSession(ctx, serverURL, req.SourceNativeID, req.WorkDir, ForkSessionReq{
		ID:     req.TargetNativeID,
		Prompt: req.Prompt,
	})
	if err != nil {
		return adapter.ForkResp{}, err
	}
	if req.TargetNativeID != "" && ses.ID != req.TargetNativeID {
		return adapter.ForkResp{}, fmt.Errorf("fork session_id mismatch: got %q, want %q", ses.ID, req.TargetNativeID)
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
			_ = es.Close()

			var newReady chan struct{}
			w.mu.Lock()
			closed := w.closed
			active := w.turnActive
			if !closed && w.streamCtx.Err() == nil && !active && !(w.standaloneSrv != nil && w.standaloneSrv.Exited()) {
				// Atomically gate RunTask BEFORE releasing w.mu so no turn can start while disconnected.
				w.streamConnected = false
				newReady = make(chan struct{})
				w.streamReadyCh = newReady
				w.activeStream = nil
			}
			w.mu.Unlock()

			if closed || w.streamCtx.Err() != nil {
				break
			}

			// Standalone server died or stream broke mid-turn: never auto-replay active turn.
			if active || (w.standaloneSrv != nil && w.standaloneSrv.Exited()) {
				if !errors.Is(err, io.EOF) {
					loopErr = err
				} else {
					loopErr = fmt.Errorf("opencode SSE stream closed unexpectedly")
				}
				break
			}

			// Idle shared-server stream drop: attempt bounded reconnect while RunTask waits on newReady.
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
						"parse_error": derr.Error(),
						"raw_text":    string(ev.Data),
					},
				})
			}
			continue
		}
		w.handleWireEvent(we)
	}

	// Mark worker closed BEFORE teardown so StartOrWake never sees a dying worker as alive.
	w.mu.Lock()
	w.closed = true
	w.exitErr = loopErr
	w.mu.Unlock()

	w.streamCancel()
	w.closeActiveStream()
	w.stopRenewer()
	if w.standaloneSrv != nil {
		w.standaloneSrv.Stop(w.adapter.cfg.SleepTimeout)
	}
	w.releaseLease()
	w.adapter.removeWorker(w)

	// Finalize any in-flight turn (crash/disconnect while active -> fail without auto-replay).
	w.mu.Lock()
	clear(w.pendingPerms)
	crashedTurn := w.currentTask
	var crashedCanceled bool
	if crashedTurn != nil && !crashedTurn.finalizing {
		crashedTurn.finalizing = true
		crashedCanceled = crashedTurn.canceled
	} else {
		crashedTurn = nil
	}
	w.turnActive = false
	w.currentTask = nil
	nativeSID := w.nativeSessionID
	w.mu.Unlock()

	if crashedTurn != nil {
		errMsg := "opencode worker stream closed before turn completion"
		if loopErr != nil {
			errMsg = fmt.Sprintf("%s: %v", errMsg, loopErr)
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
		es, err := w.adapter.client.SubscribeEvents(w.streamCtx, w.serverURL, w.workDir)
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

func extractEventSessionID(props json.RawMessage) string {
	if len(props) == 0 {
		return ""
	}
	var p struct {
		SessionID string `json:"sessionID"`
		Info      *struct {
			SessionID string `json:"sessionID"`
		} `json:"info"`
		Part *struct {
			SessionID string `json:"sessionID"`
		} `json:"part"`
		Permission *struct {
			SessionID string `json:"sessionID"`
		} `json:"permission"`
	}
	if json.Unmarshal(props, &p) != nil {
		return ""
	}
	if p.SessionID != "" {
		return p.SessionID
	}
	if p.Info != nil && p.Info.SessionID != "" {
		return p.Info.SessionID
	}
	if p.Part != nil && p.Part.SessionID != "" {
		return p.Part.SessionID
	}
	if p.Permission != nil && p.Permission.SessionID != "" {
		return p.Permission.SessionID
	}
	return ""
}

func (w *worker) handleWireEvent(we WireEvent) {
	switch we.Type {
	case "server.connected", "server.heartbeat":
		return
	}

	evSID := extractEventSessionID(we.Properties)
	mySID := w.getNativeSessionID()
	if evSID != "" && mySID != "" && evSID != mySID {
		// Belongs to another session on the shared opencode server.
		return
	}

	switch we.Type {
	case "message.part.updated":
		w.handlePartUpdated(we)
	case "message.updated":
		w.handleMessageUpdated(we)
	case "permission.updated", "permission.asked":
		w.handlePermissionUpdated(we)
	case "permission.replied":
		sink, taskID, sessionID, nativeSID, turnSeq := w.snapshotTurnContext()
		if sink != nil {
			sink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     w.adapter.now(),
				Layer:         adapter.LayerHarness,
				Type:          "permission.replied",
				AgentID:       w.agentID,
				TaskID:        taskID,
				SessionID:     sessionID,
				TurnSeq:       turnSeq,
				Harness:       HarnessID,
				NativeRef:     nativeSID,
				Trusted:       true,
				RawPayload:    we.Raw,
			})
		}
	case "session.status":
		// Status updates ("busy" / "idle") are informational; session.idle finalizes the turn.
	case "session.error":
		w.handleSessionError(we)
	case "session.idle":
		w.handleTurnComplete(we)
	default:
		// Preserve unknown native event types in RawPayload.
		sink, taskID, sessionID, nativeSID, turnSeq := w.snapshotTurnContext()
		if sink != nil {
			sink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     w.adapter.now(),
				Layer:         adapter.LayerHarness,
				Type:          "native." + we.Type,
				AgentID:       w.agentID,
				TaskID:        taskID,
				SessionID:     sessionID,
				TurnSeq:       turnSeq,
				Harness:       HarnessID,
				NativeRef:     nativeSID,
				Trusted:       true,
				RawPayload:    we.Raw,
			})
		}
	}
}

func (w *worker) handlePartUpdated(we WireEvent) {
	var props struct {
		Delta string `json:"delta"`
		Part  struct {
			ID        string `json:"id"`
			SessionID string `json:"sessionID"`
			MessageID string `json:"messageID"`
			Type      string `json:"type"`
			Text      string `json:"text"`
			Tool      string `json:"tool"`
			CallID    string `json:"callID"`
			State     struct {
				Status string          `json:"status"`
				Input  json.RawMessage `json:"input"`
				Output any             `json:"output"`
				Error  string          `json:"error"`
				Title  string          `json:"title"`
			} `json:"state"`
		} `json:"part"`
	}
	if json.Unmarshal(we.Properties, &props) != nil {
		return
	}

	p := props.Part
	switch p.Type {
	case "text":
		w.mu.Lock()
		var sink adapter.EventSink
		var taskID, sessionID, model string
		var turnSeq int
		nativeSID := w.nativeSessionID
		if w.currentTask != nil {
			sink = w.currentTask.sink
			taskID = w.currentTask.taskID
			sessionID = w.currentTask.sessionID
			turnSeq = w.currentTask.turnSeq
			model = w.currentTask.model
			if p.Text != "" {
				w.currentTask.lastText = p.Text
			} else if props.Delta != "" {
				w.currentTask.lastText += props.Delta
			}
		}
		w.mu.Unlock()

		emitText := props.Delta
		if emitText == "" {
			emitText = p.Text
		}
		if sink != nil && emitText != "" {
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
					"message_id": p.MessageID,
					"part_id":    p.ID,
					"model":      model,
					"text":       emitText,
				},
				RawPayload: we.Raw,
			})
		}

	case "tool":
		key := p.CallID
		if key == "" {
			key = p.ID
		}
		status := p.State.Status

		w.mu.Lock()
		var sink adapter.EventSink
		var taskID, sessionID string
		var turnSeq int
		nativeSID := w.nativeSessionID
		emitCall := false
		emitResult := false
		if w.currentTask != nil {
			sink = w.currentTask.sink
			taskID = w.currentTask.taskID
			sessionID = w.currentTask.sessionID
			turnSeq = w.currentTask.turnSeq
			if (status == "running" || status == "pending") && !w.currentTask.emittedToolCall[key] {
				w.currentTask.emittedToolCall[key] = true
				emitCall = true
			}
			if (status == "completed" || status == "error") && !w.currentTask.emittedToolRes[key] {
				w.currentTask.emittedToolRes[key] = true
				emitResult = true
			}
		}
		w.mu.Unlock()

		if sink == nil {
			return
		}
		if emitCall {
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
					"tool_use_id": key,
					"tool_name":   p.Tool,
					"input":       parseRawAny(p.State.Input),
				},
				RawPayload: we.Raw,
			})
		}
		if emitResult {
			content := p.State.Output
			if status == "error" && p.State.Error != "" {
				content = p.State.Error
			}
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
					"tool_use_id": key,
					"tool_name":   p.Tool,
					"is_error":    status == "error",
					"content":     content,
				},
				RawPayload: we.Raw,
			})
		}
	}
}

func (w *worker) handleMessageUpdated(we WireEvent) {
	var props struct {
		Info struct {
			ID         string  `json:"id"`
			SessionID  string  `json:"sessionID"`
			Role       string  `json:"role"`
			ProviderID string  `json:"providerID"`
			ModelID    string  `json:"modelID"`
			Cost       float64 `json:"cost"`
			Tokens     *struct {
				Input     int64 `json:"input"`
				Output    int64 `json:"output"`
				Reasoning int64 `json:"reasoning"`
				Cache     *struct {
					Read    int64 `json:"read"`
					Write   int64 `json:"write"`
					Write5m int64 `json:"write_5m"`
					Write1h int64 `json:"write_1h"`
				} `json:"cache"`
			} `json:"tokens"`
			Time *struct {
				Created   int64 `json:"created"`
				Completed int64 `json:"completed"`
			} `json:"time"`
			Error *struct {
				Name    string `json:"name"`
				Message string `json:"message"`
			} `json:"error"`
		} `json:"info"`
	}
	if json.Unmarshal(we.Properties, &props) != nil {
		return
	}
	if props.Info.Role != "assistant" {
		return
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.currentTask == nil {
		return
	}
	t := w.currentTask
	if props.Info.ModelID != "" {
		t.model = props.Info.ModelID
	}
	if props.Info.ProviderID != "" {
		t.provider = props.Info.ProviderID
	}
	if props.Info.ID != "" && props.Info.Cost > 0 {
		if t.usage.msgCosts == nil {
			t.usage.msgCosts = make(map[string]float64)
		}
		t.usage.msgCosts[props.Info.ID] = props.Info.Cost
	}
	if props.Info.Tokens != nil {
		t.usage.hasMessageTokens = true
		if t.usage.msgTokens == nil {
			t.usage.msgTokens = make(map[string]tokenCounts)
		}
		tc := tokenCounts{
			input:  props.Info.Tokens.Input,
			output: props.Info.Tokens.Output,
		}
		if props.Info.Tokens.Cache != nil {
			tc.cacheRead = props.Info.Tokens.Cache.Read
			if props.Info.Tokens.Cache.Write5m > 0 || props.Info.Tokens.Cache.Write1h > 0 {
				tc.cacheWrite5m = props.Info.Tokens.Cache.Write5m
				tc.cacheWrite1h = props.Info.Tokens.Cache.Write1h
			} else if props.Info.Tokens.Cache.Write > 0 {
				tc.cacheWrite5m = props.Info.Tokens.Cache.Write
			}
		}
		msgKey := props.Info.ID
		if msgKey == "" {
			msgKey = "_anon"
		}
		t.usage.msgTokens[msgKey] = tc
	}
	if props.Info.Time != nil && props.Info.Time.Completed > props.Info.Time.Created {
		t.usage.latencyMS = props.Info.Time.Completed - props.Info.Time.Created
	}
	if props.Info.Error != nil && props.Info.Error.Message != "" {
		t.turnErr = props.Info.Error.Message
	}
}

func (w *worker) handlePermissionUpdated(we WireEvent) {
	var props struct {
		ID           string          `json:"id"`
		PermissionID string          `json:"permissionID"`
		SessionID    string          `json:"sessionID"`
		Title        string          `json:"title"`
		Permission   string          `json:"permission"`
		Tool         string          `json:"tool"`
		Metadata     json.RawMessage `json:"metadata"`
		Input        json.RawMessage `json:"input"`
	}
	if json.Unmarshal(we.Properties, &props) != nil {
		return
	}
	reqID := props.ID
	if reqID == "" {
		reqID = props.PermissionID
	}
	if reqID == "" {
		return
	}
	toolName := props.Permission
	if toolName == "" {
		toolName = props.Tool
	}
	inputRaw := props.Input
	if len(inputRaw) == 0 {
		inputRaw = props.Metadata
	}

	w.mu.Lock()
	w.pendingPerms[reqID] = &pendingPerm{
		requestID: reqID,
		toolName:  toolName,
		inputJSON: append(json.RawMessage(nil), inputRaw...),
		summary:   props.Title,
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
				"request_id": reqID,
				"tool_name":  toolName,
				"input":      parseRawAny(inputRaw),
				"summary":    props.Title,
			},
			RawPayload: we.Raw,
		})
	}
}

func (w *worker) handleSessionError(we WireEvent) {
	var props struct {
		SessionID string `json:"sessionID"`
		Error     *struct {
			Name    string `json:"name"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(we.Properties, &props)

	errMsg := "opencode session error"
	if props.Error != nil {
		if props.Error.Message != "" {
			errMsg = props.Error.Message
		} else if props.Error.Name != "" {
			errMsg = props.Error.Name
		}
	}

	w.mu.Lock()
	var sink adapter.EventSink
	var taskID, sessionID string
	var turnSeq int
	nativeSID := w.nativeSessionID
	if w.currentTask != nil {
		w.currentTask.turnErr = errMsg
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
			Layer:         adapter.LayerHarness,
			Type:          "session.error",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"error": errMsg,
			},
			RawPayload: we.Raw,
		})
	}
}

func (w *worker) handleTurnComplete(we WireEvent) {
	var props struct {
		SessionID    string   `json:"sessionID"`
		TotalCostUSD *float64 `json:"total_cost_usd"`
		LatencyMS    int64    `json:"latency_ms"`
		Aborted      bool     `json:"aborted"`
		Report       string   `json:"report"`
		Error        string   `json:"error"`
	}
	_ = json.Unmarshal(we.Properties, &props)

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
	rawReport := props.Report
	if rawReport == "" {
		rawReport = turn.lastText
	}
	turnErr := props.Error
	if turnErr == "" {
		turnErr = turn.turnErr
	}
	usageLatencyMS := turn.usage.latencyMS
	var msgCostSum float64
	for _, c := range turn.usage.msgCosts {
		msgCostSum += c
	}
	var totalTokens tokenCounts
	for _, tc := range turn.usage.msgTokens {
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
	if props.TotalCostUSD != nil {
		curTotalUSD = *props.TotalCostUSD
	} else {
		curTotalUSD = prevTotal + msgCostSum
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

	latencyMS := props.LatencyMS
	if latencyMS <= 0 {
		latencyMS = usageLatencyMS
	}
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

	status := adapter.TaskCompleted
	var outcomeErrStr string
	if canceled {
		status = adapter.TaskCanceled
		outcomeErrStr = rawReport
	} else if turnErr != "" {
		status = adapter.TaskFailed
		outcomeErrStr = turnErr
	} else if props.Aborted {
		status = adapter.TaskFailed
		outcomeErrStr = rawReport
		if outcomeErrStr == "" {
			outcomeErrStr = "aborted"
		}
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
				"aborted":          props.Aborted,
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
			Error:           outcomeErrStr,
		},
		err: costErr,
	}
}
