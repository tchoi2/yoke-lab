package claudecode

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/store"
)

const (
	defaultBinary                 = "claude"
	defaultLeaseTTL               = 30 * time.Second
	defaultInterruptEscalateAfter = 5 * time.Second
	defaultSleepTimeout           = 10 * time.Second
	defaultEmptyMCPConfig         = `{"mcpServers":{}}`
	defaultEmptySettings          = `{}`
	maxStderrBytes                = 64 * 1024
)

// Config configures the Claude Code HarnessAdapter.
type Config struct {
	Binary                 string
	Store                  store.Store
	LeaseTTL               time.Duration
	InterruptEscalateAfter time.Duration
	SleepTimeout           time.Duration
	Sandbox                sandbox.Provider
	AllowDomains           []string
	Now                    func() time.Time
	// PTYRunner optionally overrides interactive PTY execution for testability.
	PTYRunner func(ctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error

	// GatewayCredential returns the Zone 1 model API key that the local egress
	// broker gateway swaps in for the in-jail placeholder. It is read per launch
	// and handed only to the broker, never to the jail. It receives the resolved
	// upstream base URL so a per-origin credential can be chosen. When nil the
	// daemon's ANTHROPIC_API_KEY environment variable is used.
	GatewayCredential func(upstream string) string

	// GatewayRootCAs optionally replaces the system roots used by the broker
	// gateway to verify the upstream TLS certificate (test CA injection only).
	GatewayRootCAs *x509.CertPool

	// GatewayAllowInsecureCredential is an explicit opt-in that lets the broker
	// gateway send the real Zone 1 key to a loopback upstream (tests only). Without
	// it a loopback upstream receives only the placeholder.
	GatewayAllowInsecureCredential bool
}

// Adapter implements adapter.HarnessAdapter for Claude Code using long-lived stream-json workers.
type Adapter struct {
	cfg Config

	mu         sync.Mutex
	workers    map[string]*worker
	ptyPIDs    map[int]struct{}
	agentLocks map[string]*sync.Mutex
}

var _ adapter.HarnessAdapter = (*Adapter)(nil)

// New constructs a Claude Code HarnessAdapter with sane defaults.
func New(cfg Config) (*Adapter, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("claudecode adapter: store is required")
	}
	if cfg.Binary == "" {
		cfg.Binary = defaultBinary
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = defaultLeaseTTL
	}
	if cfg.InterruptEscalateAfter <= 0 {
		cfg.InterruptEscalateAfter = defaultInterruptEscalateAfter
	}
	if cfg.SleepTimeout <= 0 {
		cfg.SleepTimeout = defaultSleepTimeout
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	a := &Adapter{
		cfg:        cfg,
		workers:    make(map[string]*worker),
		ptyPIDs:    make(map[int]struct{}),
		agentLocks: make(map[string]*sync.Mutex),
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

// OwnedPIDs returns a sorted snapshot of OS PIDs currently managed by this adapter.
func (a *Adapter) OwnedPIDs() []int {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]int, 0, len(a.workers)+len(a.ptyPIDs))
	for _, w := range a.workers {
		if w.pid > 0 {
			out = append(out, w.pid)
		}
	}
	for pid := range a.ptyPIDs {
		if pid > 0 {
			out = append(out, pid)
		}
	}
	sort.Ints(out)
	return out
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

type pendingPerm struct {
	requestID string
	toolName  string
	inputJSON json.RawMessage
}

type turnDone struct {
	outcome adapter.TaskOutcome
	err     error
}

type activeTurn struct {
	taskID         string
	sessionID      string
	turnSeq        int
	sink           adapter.EventSink
	doneCh         chan turnDone
	finishedCh     chan struct{}
	finishOnce     sync.Once
	canceled       bool
	interrupted    bool
	model          string
	fallbackUsage  *WireUsage
	msgStepCostUSD map[string]float64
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

	agentID         string
	agentToken      string
	tokenRegistered bool
	sessionID       string
	sessionKey      string
	holderID        string
	fenceToken      int64
	policy          adapter.PolicyProfile

	proc         adapter.TransportProcess
	stdin        io.WriteCloser
	isRemote     bool
	isJailed     bool
	pid          int
	stderr       *cappedBuffer
	stderrDoneCh chan struct{}

	writeMu     sync.Mutex
	stdinClosed bool

	mu               sync.Mutex
	nativeSessionID  string
	turnActive       bool
	turnSeq          int
	currentTask      *activeTurn
	pendingPerms     map[string]*pendingPerm
	interruptWaiters map[string]chan struct{}
	closed           bool
	exitErr          error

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

func (w *worker) writeStdin(data []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.stdinClosed {
		return adapter.ErrNotAwake
	}
	in := w.stdin
	if in == nil && w.proc != nil {
		in = w.proc.Stdin()
	}
	if in == nil {
		return adapter.ErrNotAwake
	}
	_, err := in.Write(data)
	return err
}

func (w *worker) closeStdin() {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.stdinClosed {
		return
	}
	w.stdinClosed = true
	in := w.stdin
	if in == nil && w.proc != nil {
		in = w.proc.Stdin()
	}
	if in != nil {
		_ = in.Close()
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

func (w *worker) signalGroup(sig string) error {
	if w.proc == nil {
		return nil
	}
	if adapter.NormalizeSignalName(sig) == "KILL" {
		return w.proc.Kill()
	}
	return w.proc.Signal(sig)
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
				// Lost lease authority: immediately stop child process so it cannot write.
				w.closeStdin()
				if w.isJailed {
					_ = w.proc.Kill()
				} else {
					_ = w.signalGroup("TERM")
				}
				return
			}
		}
	}
}

func buildHeadlessArgs(req adapter.StartOrWakeReq, nativeSessionID string, resume bool) []string {
	permMode := req.Policy.PermissionMode
	if permMode == "" {
		permMode = "manual"
	}
	mcpJSON := req.Policy.MCPConfigJSON
	if mcpJSON == "" {
		mcpJSON = defaultEmptyMCPConfig
	}
	settingsJSON := req.Policy.SettingsJSON
	if settingsJSON == "" {
		settingsJSON = defaultEmptySettings
	}

	args := []string{
		"-p",
		"--input-format", "stream-json",
		"--output-format", "stream-json",
		"--verbose",
		"--replay-user-messages",
		"--permission-prompt-tool", "stdio",
		"--permission-mode", permMode,
	}
	if resume {
		args = append(args, "--resume", nativeSessionID)
	} else {
		args = append(args, "--session-id", nativeSessionID)
	}
	if req.Title != "" {
		args = append(args, "--name", req.Title)
	}
	if req.Policy.Model != "" {
		args = append(args, "--model", req.Policy.Model)
	}
	if len(req.Policy.AllowedTools) > 0 {
		args = append(args, "--allowedTools", strings.Join(req.Policy.AllowedTools, ","))
	}
	if len(req.Policy.DisallowedTools) > 0 {
		args = append(args, "--disallowedTools", strings.Join(req.Policy.DisallowedTools, ","))
	}
	// Explicit trimming without --bare (D6.5).
	args = append(args,
		"--strict-mcp-config",
		"--mcp-config", mcpJSON,
		"--setting-sources", "",
		"--settings", settingsJSON,
		"--disable-slash-commands",
	)
	return args
}

func buildPTYArgs(req adapter.AttachPTYReq) []string {
	// Interactive PTY explicitly omits -p and --disable-slash-commands (D6.2 / D8.7).
	args := []string{"--resume", req.NativeSessionID}
	if req.Policy.Model != "" {
		args = append(args, "--model", req.Policy.Model)
	}
	if req.Policy.PermissionMode != "" {
		args = append(args, "--permission-mode", req.Policy.PermissionMode)
	}
	if req.Policy.MCPConfigJSON != "" {
		args = append(args, "--strict-mcp-config", "--mcp-config", req.Policy.MCPConfigJSON)
	}
	if req.Policy.SettingsJSON != "" {
		args = append(args, "--setting-sources", "", "--settings", req.Policy.SettingsJSON)
	}
	return args
}

func buildForkArgs(req adapter.ForkReq) []string {
	mcpJSON := req.Policy.MCPConfigJSON
	if mcpJSON == "" {
		mcpJSON = defaultEmptyMCPConfig
	}
	settingsJSON := req.Policy.SettingsJSON
	if settingsJSON == "" {
		settingsJSON = defaultEmptySettings
	}
	args := []string{
		"-p",
		"--resume", req.SourceNativeID,
		"--fork-session",
		"--session-id", req.TargetNativeID,
		"--output-format", "stream-json",
		"--verbose",
		"--strict-mcp-config",
		"--mcp-config", mcpJSON,
		"--setting-sources", "",
		"--settings", settingsJSON,
		"--disable-slash-commands",
	}
	if req.Policy.Model != "" {
		args = append(args, "--model", req.Policy.Model)
	}
	prompt := req.Prompt
	if prompt == "" {
		prompt = "Fork session initialized."
	}
	args = append(args, prompt)
	return args
}

// buildHeadlessEnv strips TMUX, TMUX_PANE, CLAUDECODE, foreign harness credentials, and all daemon
// API discovery/credential env vars from headless worker env (D6.5 + S1) and injects agent markers.
func buildHeadlessEnv(extra map[string]string, extraBlocked []string, agentID, agentToken string) []string {
	blocked := append(append([]string(nil), foreignCredentialEnvVars...), extraBlocked...)
	return agentproc.SanitizeHarnessEnv(os.Environ(), extra, blocked, agentID, agentToken)
}

// foreignCredentialEnvVars are other harnesses' credentials and the daemon's top-level
// provider keys. They are stripped from every claude launch (jailed or not).
var foreignCredentialEnvVars = []string{
	"OPENCODE_SERVER_PASSWORD",
	"OPENAI_API_KEY",
	"GEMINI_API_KEY",
	"GOOGLE_API_KEY",
	"LOCAL_API_KEY",
	"AGY_LLM_GATEWAY_API_KEY",
}

func buildInteractiveEnv(extra map[string]string) []string {
	merged := make(map[string]string)
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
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

// StartOrWake acquires the single-writer "headless" session lease before spawning a
// long-lived stream-json Claude Code worker process and starts its lease renewer.
func (a *Adapter) StartOrWake(ctx context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	if req.AgentID == "" {
		return adapter.StartOrWakeResp{}, fmt.Errorf("start or wake: agent_id is required")
	}
	transport := req.Transport
	if transport == nil {
		if req.Executor != nil {
			return adapter.StartOrWakeResp{}, fmt.Errorf("claude-code StartOrWake: remote WorkspaceExecutor is not supported (requires HarnessTransport): %w", adapter.ErrUnsupportedCapability)
		}
		transport = a.NewLocalTransport()
	}
	if err := ctx.Err(); err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	lock := a.agentLock(req.AgentID)
	lock.Lock()
	defer lock.Unlock()

	// If already awake and alive, return existing handle idempotently.
	// If it is already closing/exiting, wait for teardown & lease release to complete first.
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
				PID:             existing.pid,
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
			nativeSID = uuid.NewString()
		}
		resume = false
	default: // WakeModeAuto or ""
		if nativeSID != "" {
			resume = true
		} else {
			nativeSID = uuid.NewString()
			resume = false
		}
	}

	sessionKey := resolveSessionKey(req.SessionKey, nativeSID, req.SessionID, req.AgentID)
	holderID := req.HolderID
	if holderID == "" {
		holderID = "headless:" + req.AgentID + ":" + uuid.NewString()
	}

	// Acquire single-writer lease BEFORE spawning subprocess (D6.2).
	lease, err := a.cfg.Store.AcquireSessionLeaseWithRole(sessionKey, holderID, "headless", req.Role, a.cfg.LeaseTTL, a.now())
	if err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	args := buildHeadlessArgs(req, nativeSID, resume)
	var agentToken string
	if !transport.IsRemote() {
		agentToken = agentproc.GenerateToken()
	}
	stderrBuf := &cappedBuffer{max: maxStderrBytes}

	proc, serr := transport.Start(ctx, adapter.ProcessSpec{
		Argv:         append([]string{a.cfg.Binary}, args...),
		Env:          req.Policy.Env,
		WorkDir:      req.WorkDir,
		AgentID:      req.AgentID,
		AgentToken:   agentToken,
		BlockedEnv:   req.BlockedEnv,
		SettingsJSON: req.Policy.SettingsJSON,
	})
	if serr != nil {
		_ = a.cfg.Store.ReleaseSessionLease(sessionKey, holderID, lease.FenceToken)
		return adapter.StartOrWakeResp{}, serr
	}

	pid := proc.PID()
	if pid > 0 {
		agentproc.RegisterPID(pid, req.AgentID)
	}
	tokenRegistered := false
	if agentToken != "" {
		agentproc.RegisterToken(agentToken, req.AgentID)
		tokenRegistered = true
	}

	isJailed := false
	if lp, ok := proc.(*localTransportProcess); ok {
		isJailed = lp.isJailed()
	}

	stderrDoneCh := make(chan struct{})
	if sr := proc.Stderr(); sr != nil {
		go func() {
			defer close(stderrDoneCh)
			_, _ = io.Copy(stderrBuf, sr)
		}()
	} else {
		close(stderrDoneCh)
	}

	w := &worker{
		adapter:          a,
		agentID:          req.AgentID,
		agentToken:       agentToken,
		tokenRegistered:  tokenRegistered,
		sessionID:        req.SessionID,
		sessionKey:       sessionKey,
		holderID:         holderID,
		fenceToken:       lease.FenceToken,
		policy:           req.Policy,
		proc:             proc,
		stdin:            proc.Stdin(),
		isRemote:         transport.IsRemote(),
		isJailed:         isJailed,
		pid:              pid,
		stderr:           stderrBuf,
		stderrDoneCh:     stderrDoneCh,
		nativeSessionID:  nativeSID,
		pendingPerms:     make(map[string]*pendingPerm),
		interruptWaiters: make(map[string]chan struct{}),
		exitedCh:         make(chan struct{}),
		renewStopCh:      make(chan struct{}),
		renewDoneCh:      make(chan struct{}),
	}

	a.mu.Lock()
	a.workers[req.AgentID] = w
	a.mu.Unlock()

	go w.runRenewer()
	go w.runReader()

	return adapter.StartOrWakeResp{
		NativeSessionID: nativeSID,
		SessionKey:      sessionKey,
		LeaseToken:      lease.FenceToken,
		PID:             w.pid,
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

func configureCmdProcessGroupCancel(cmd *exec.Cmd) {
	configureCmdProcAttr(cmd)
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return signalProcessGroup(cmd.Process.Pid, syscall.SIGTERM)
	}
	cmd.WaitDelay = 500 * time.Millisecond
}

func (a *Adapter) removeWorker(w *worker) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.workers[w.agentID] == w {
		delete(a.workers, w.agentID)
	}
}

func coalescePrompt(req adapter.RunTaskReq) string {
	return adapter.CoalescePrompt(req)
}

// RunTask executes one turn on an awake worker, streaming normalized C6 events and C8 usage.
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
	doneCh := make(chan turnDone, 1)
	turn := &activeTurn{
		taskID:     req.TaskID,
		sessionID:  sessionID,
		turnSeq:    turnSeq,
		sink:       sink,
		doneCh:     doneCh,
		finishedCh: make(chan struct{}),
		model:      w.policy.Model,
	}
	w.turnActive = true
	w.currentTask = turn
	nativeSID := w.nativeSessionID
	w.mu.Unlock()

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

	frameBytes, err := EncodeUserMessageBlocks(adapter.PromptBlocks(req))
	if err != nil {
		w.clearTurnIfMatches(turn)
		return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: nativeSID, Error: err.Error()}, err
	}
	if err := w.writeStdin(frameBytes); err != nil {
		w.clearTurnIfMatches(turn)
		return adapter.TaskOutcome{Status: adapter.TaskFailed, TurnSeq: turnSeq, NativeSessionID: nativeSID, Error: err.Error()}, err
	}

	select {
	case res := <-doneCh:
		return res.outcome, res.err
	case <-ctx.Done():
		// Cooperatively mark canceled and interrupt the active turn; wait briefly for clean result.
		w.mu.Lock()
		if w.currentTask == turn {
			turn.canceled = true
		}
		w.mu.Unlock()

		intCtx, cancel := context.WithTimeout(context.Background(), a.cfg.InterruptEscalateAfter+time.Second)
		_ = a.Interrupt(intCtx, req.AgentID, turnSeq)
		cancel()

		waitTimer := time.NewTimer(2 * time.Second)
		defer waitTimer.Stop()
		select {
		case res := <-doneCh:
			if res.outcome.Status == "" {
				res.outcome.Status = adapter.TaskCanceled
			}
			return res.outcome, ctx.Err()
		case <-waitTimer.C:
			return adapter.TaskOutcome{
				Status:          adapter.TaskCanceled,
				TurnSeq:         turnSeq,
				NativeSessionID: w.getNativeSessionID(),
				Error:           ctx.Err().Error(),
			}, ctx.Err()
		}
	}
}

func (w *worker) clearTurnIfMatches(turn *activeTurn) {
	w.mu.Lock()
	if w.currentTask == turn {
		w.turnActive = false
		w.currentTask = nil
	}
	w.mu.Unlock()
	turn.markFinished()
}

// Deliver enforces the D2.8 active-turn guard: mode=steer injects mid-turn user NDJSON,
// while mode=follow_up and mode=park return ErrTurnActive when a turn is active.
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
	w.mu.Unlock()

	if active {
		switch req.Mode {
		case adapter.ModeSteer:
			frameBytes, err := EncodeUserMessage(req.Body)
			if err != nil {
				return err
			}
			return w.writeStdin(frameBytes)
		case adapter.ModeFollowUp, adapter.ModePark:
			return adapter.ErrTurnActive
		default:
			return fmt.Errorf("deliver: unsupported mode %q", req.Mode)
		}
	}

	return fmt.Errorf("deliver: agent %q has no active turn (use RunTask to dispatch queued inbox items)", req.AgentID)
}

// Interrupt sends a fenced control_request interrupt to the active turn, escalating to SIGINT
// if unacked after InterruptEscalateAfter. Stale expectedTurn is a no-op.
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
	turn := w.currentTask
	turn.interrupted = true
	turnFinishedCh := turn.finishedCh
	reqID := "int_" + uuid.NewString()
	ackCh := make(chan struct{})
	w.interruptWaiters[reqID] = ackCh
	w.mu.Unlock()

	defer func() {
		w.mu.Lock()
		delete(w.interruptWaiters, reqID)
		w.mu.Unlock()
	}()

	frameBytes, err := EncodeControlInterrupt(reqID)
	if err != nil {
		return err
	}
	if err := w.writeStdin(frameBytes); err != nil {
		return err
	}

	timer := time.NewTimer(a.cfg.InterruptEscalateAfter)
	defer timer.Stop()

	select {
	case <-ackCh:
		return nil
	case <-turnFinishedCh:
		return nil
	case <-w.exitedCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		// Guard against spurious SIGINT escalation if ack, turn completion, worker exit,
		// or caller cancellation raced with timer expiry (e.g., under CPU contention).
		select {
		case <-ackCh:
			return nil
		case <-turnFinishedCh:
			return nil
		case <-w.exitedCh:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		w.mu.Lock()
		stillSameTurn := !w.closed && w.turnActive && w.currentTask == turn
		w.mu.Unlock()
		if !stillSameTurn {
			return nil
		}
		// Escalate to SIGINT if control_request interrupt was not acknowledged in time.
		_ = w.signalGroup("INT")
		return nil
	}
}

// CancelTask cooperatively ends the active task with TaskCanceled while keeping the worker alive.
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

// RespondPermission answers a pending can_use_tool control_request via control_response on stdin.
func (a *Adapter) RespondPermission(ctx context.Context, dec adapter.PermissionDecision) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w := a.getWorker(dec.AgentID)
	if w == nil {
		return adapter.ErrNotAwake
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
	// Validate and encode BEFORE removing pendingPerms so invalid decisions never wedge the turn.
	frameBytes, err := EncodePermissionResponse(dec.RequestID, dec, perm.inputJSON)
	if err != nil {
		w.mu.Unlock()
		return err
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
	w.mu.Unlock()

	if err := w.writeStdin(frameBytes); err != nil {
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

// Sleep gracefully exits the worker to 0 MB RAM: closes stdin, escalates SIGINT->SIGTERM->SIGKILL
// on the process group if needed, joins reader & renewer goroutines, and releases the lease.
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

// Terminate forcefully stops the live OS process immediately and releases the lease.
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
	w.closeStdin()

	waitForCtx := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-w.exitedCh:
			return true
		case <-t.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
	waitForTimer := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-w.exitedCh:
			return true
		case <-t.C:
			return false
		}
	}

	if !waitForCtx(a.cfg.SleepTimeout) {
		escWait := 2 * time.Second
		if a.cfg.SleepTimeout/3 < escWait {
			escWait = a.cfg.SleepTimeout / 3
		}
		if escWait < 50*time.Millisecond {
			escWait = 50 * time.Millisecond
		}
		_ = w.signalGroup("INT")
		if !waitForTimer(escWait) {
			_ = w.signalGroup("TERM")
			if !waitForTimer(escWait) {
				_ = w.proc.Kill()
				<-w.exitedCh
			}
		}
	}
	// Reader goroutine has finished proc.Wait(), stopRenewer(), removeWorker(), and releaseLease().
	return nil
}

func (a *Adapter) stopWorkerForce(w *worker) error {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
	w.closeStdin()
	if w.isJailed {
		_ = w.proc.Kill()
		<-w.exitedCh
		return nil
	}
	_ = w.signalGroup("TERM")
	t := time.NewTimer(500 * time.Millisecond)
	defer t.Stop()
	select {
	case <-w.exitedCh:
		return nil
	case <-t.C:
		_ = w.proc.Kill()
		<-w.exitedCh
		return nil
	}
}

// AttachPTY stops any live headless worker cleanly first, acquires a "pty" lease,
// launches interactive `claude --resume <uuid>` WITHOUT `--disable-slash-commands`,
// and releases the "pty" lease on exit (D6.2 / D8.7).
func (a *Adapter) AttachPTY(ctx context.Context, req adapter.AttachPTYReq) error {
	if a.hasJailedSandbox() {
		// The interactive PTY runs claude with the daemon environment (which can hold the
		// real model key) and no jail, so it must not run while a jail is configured.
		return fmt.Errorf("attach pty: refused: an I2+ jail is configured and the interactive PTY runs unjailed with the daemon environment")
	}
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

	// Stop any worker under a different agentID holding the same sessionKey/nativeSID before locking req.AgentID
	// (avoids nested agentLock acquisition).
	if other := a.findWorkerBySession(sessionKey, nativeSID); other != nil && other.agentID != req.AgentID {
		if serr := a.Sleep(ctx, other.agentID); serr != nil {
			return serr
		}
	}

	// Atomically serialize stop-headless + acquire-pty-lease for req.AgentID,
	// then release the agentLock BEFORE launching the long-running interactive PTY
	// so concurrent callers fail fast with store.ErrLeaseHeld instead of blocking.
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

	// Start background renewer for the PTY lease; cancel the running PTY immediately if lease is lost.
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

	args := buildPTYArgs(req)
	cmd := exec.CommandContext(ptyCtx, a.cfg.Binary, args...)
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}
	cmd.Env = buildInteractiveEnv(req.Policy.Env)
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

// Fork runs `--resume <src> --fork-session --session-id <dst>` honoring the caller's deterministic UUID
// without mutating the source transcript.
func (a *Adapter) Fork(ctx context.Context, req adapter.ForkReq) (adapter.ForkResp, error) {
	if req.SourceNativeID == "" {
		return adapter.ForkResp{}, fmt.Errorf("fork: source_native_id is required")
	}
	if req.TargetNativeID == "" {
		return adapter.ForkResp{}, fmt.Errorf("fork: target_native_id is required")
	}
	if req.SourceNativeID == req.TargetNativeID {
		return adapter.ForkResp{}, fmt.Errorf("fork: target_native_id must differ from source_native_id")
	}
	if req.AtTurn > 0 {
		return adapter.ForkResp{}, fmt.Errorf("claude-code adapter does not support turn-level conversation rewind (at_turn=%d): %w", req.AtTurn, adapter.ErrUnsupportedCapability)
	}

	transport := req.Transport
	if transport == nil {
		transport = a.NewLocalTransport()
	}

	args := buildForkArgs(req)
	var agentToken string
	if !transport.IsRemote() {
		agentToken = agentproc.GenerateToken()
	}
	forkAgentID := req.TargetNativeID

	var stdoutBuf bytes.Buffer
	stderrBuf := &cappedBuffer{max: maxStderrBytes}

	proc, serr := transport.Start(ctx, adapter.ProcessSpec{
		Argv:         append([]string{a.cfg.Binary}, args...),
		Env:          req.Policy.Env,
		WorkDir:      req.WorkDir,
		AgentID:      forkAgentID,
		AgentToken:   agentToken,
		SettingsJSON: req.Policy.SettingsJSON,
	})
	if serr != nil {
		return adapter.ForkResp{}, fmt.Errorf("fork claude session: %w (stderr: %s)", serr, stderrBuf.String())
	}
	defer func() { _ = proc.Close() }()
	if in := proc.Stdin(); in != nil {
		_ = in.Close()
	}
	if pid := proc.PID(); pid > 0 {
		agentproc.RegisterPID(pid, forkAgentID)
		defer agentproc.UnregisterPID(pid)
	}
	if agentToken != "" {
		agentproc.RegisterToken(agentToken, forkAgentID)
		defer agentproc.UnregisterToken(agentToken)
	}

	var ioWG sync.WaitGroup
	if out := proc.Stdout(); out != nil {
		ioWG.Add(1)
		go func() {
			defer ioWG.Done()
			_, _ = io.Copy(&stdoutBuf, out)
		}()
	}
	if er := proc.Stderr(); er != nil {
		ioWG.Add(1)
		go func() {
			defer ioWG.Done()
			_, _ = io.Copy(stderrBuf, er)
		}()
	}

	cancelDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = proc.Signal("TERM")
			t := time.NewTimer(500 * time.Millisecond)
			defer t.Stop()
			select {
			case <-cancelDone:
			case <-t.C:
				_ = proc.Kill()
			}
		case <-cancelDone:
		}
	}()

	exitCode, waitErr := proc.Wait()
	close(cancelDone)
	ioWG.Wait()
	if ctx.Err() != nil {
		return adapter.ForkResp{}, fmt.Errorf("fork claude session: %w (stderr: %s)", ctx.Err(), stderrBuf.String())
	}
	if waitErr != nil {
		return adapter.ForkResp{}, fmt.Errorf("fork claude session: %w (stderr: %s)", waitErr, stderrBuf.String())
	}
	if exitCode != 0 {
		return adapter.ForkResp{}, fmt.Errorf("fork claude session: exit status %d (stderr: %s)", exitCode, stderrBuf.String())
	}

	gotID := ""
	reader := NewNDJSONReader(&stdoutBuf)
	for {
		line, rerr := reader.ReadLine()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return adapter.ForkResp{}, fmt.Errorf("parse fork output: %w", rerr)
		}
		wf, derr := DecodeWireFrame(line)
		if derr != nil {
			continue
		}
		if wf.Type == "result" {
			var res ResultFrame
			if json.Unmarshal(line, &res) == nil {
				if res.IsError {
					return adapter.ForkResp{}, fmt.Errorf("fork returned error: %s", res.Result)
				}
				if res.SessionID != "" {
					gotID = res.SessionID
				}
			}
		} else if wf.Type == "system" && wf.SessionID != "" && gotID == "" {
			gotID = wf.SessionID
		}
	}
	if gotID != "" && gotID != req.TargetNativeID {
		return adapter.ForkResp{}, fmt.Errorf("fork session_id mismatch: got %q, want %q", gotID, req.TargetNativeID)
	}
	return adapter.ForkResp{NativeSessionID: req.TargetNativeID}, nil
}

func (w *worker) runReader() {
	defer close(w.exitedCh)
	defer func() {
		if w.pid > 0 {
			agentproc.UnregisterPID(w.pid)
		}
		if w.tokenRegistered {
			agentproc.UnregisterToken(w.agentToken)
		}
	}()

	nr := NewNDJSONReader(w.proc.Stdout())
	var readErr error
	for {
		line, err := nr.ReadLine()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				readErr = err
			}
			break
		}
		w.handleLine(line)
	}

	// Mark worker closed immediately upon stdout EOF/error so StartOrWake/RunTask
	// never observe a dying worker in proc.Wait()/teardown as alive.
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()

	// Stop renewer before waiting/reaping so renewer can never signal a reaped PID.
	w.stopRenewer()
	exitCode, waitErr := w.proc.Wait()
	if waitErr == nil && exitCode != 0 {
		waitErr = fmt.Errorf("exit status %d", exitCode)
	}

	w.closeStdin()
	if w.stderrDoneCh != nil {
		t := time.NewTimer(500 * time.Millisecond)
		select {
		case <-w.stderrDoneCh:
		case <-t.C:
		}
		t.Stop()
	}
	_ = w.proc.Close()
	w.releaseLease()
	w.adapter.removeWorker(w)

	// Finalize any in-flight turn (crash while active -> fail without auto-replay) and pending waiters.
	w.mu.Lock()
	if waitErr != nil {
		w.exitErr = waitErr
	} else {
		w.exitErr = readErr
	}
	for id, ch := range w.interruptWaiters {
		close(ch)
		delete(w.interruptWaiters, id)
	}
	clear(w.pendingPerms)

	crashedTurn := w.currentTask
	w.turnActive = false
	w.currentTask = nil
	nativeSID := w.nativeSessionID
	w.mu.Unlock()

	if crashedTurn != nil {
		errMsg := "claude worker exited unexpectedly before result"
		if w.exitErr != nil {
			errMsg = fmt.Sprintf("%s: %v", errMsg, w.exitErr)
		}
		if se := w.stderr.String(); se != "" {
			errMsg = fmt.Sprintf("%s (stderr: %s)", errMsg, se)
		}
		if crashedTurn.sink != nil {
			crashedTurn.sink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     w.adapter.now(),
				Layer:         adapter.LayerLifecycle,
				Type:          "task.failed",
				AgentID:       w.agentID,
				TaskID:        crashedTurn.taskID,
				SessionID:     crashedTurn.sessionID,
				TurnSeq:       crashedTurn.turnSeq,
				Harness:       HarnessID,
				NativeRef:     nativeSID,
				Trusted:       true,
				Payload: map[string]any{
					"reason": "worker_crashed",
					"error":  errMsg,
				},
			})
		}
		crashedTurn.markFinished()
		crashedTurn.doneCh <- turnDone{
			outcome: adapter.TaskOutcome{
				Status:          adapter.TaskFailed,
				TurnSeq:         crashedTurn.turnSeq,
				NativeSessionID: nativeSID,
				Error:           errMsg,
			},
			err: errors.New(errMsg),
		}
	}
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

func (w *worker) handleLine(line []byte) {
	wf, err := DecodeWireFrame(line)
	if err != nil {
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
				Payload:       map[string]any{"parse_error": err.Error(), "raw_text": string(line)},
			})
		}
		return
	}

	switch wf.Type {
	case "system":
		w.handleSystem(wf)
	case "assistant":
		w.handleAssistant(wf)
	case "user":
		w.handleUser(wf)
	case "control_request":
		w.handleControlRequest(wf)
	case "control_response":
		w.handleControlResponse(wf)
	case "result":
		w.handleResult(wf)
	default:
		sink, taskID, sessionID, nativeSID, turnSeq := w.snapshotTurnContext()
		if sink != nil {
			sink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     w.adapter.now(),
				Layer:         adapter.LayerHarness,
				Type:          "native." + wf.Type,
				AgentID:       w.agentID,
				TaskID:        taskID,
				SessionID:     sessionID,
				TurnSeq:       turnSeq,
				Harness:       HarnessID,
				NativeRef:     nativeSID,
				Trusted:       true,
				RawPayload:    wf.Raw,
			})
		}
	}
}

func (w *worker) handleSystem(wf WireFrame) {
	var sf SystemInitFrame
	_ = json.Unmarshal(wf.Raw, &sf)
	if sf.SessionID != "" {
		w.mu.Lock()
		if w.nativeSessionID == "" {
			w.nativeSessionID = sf.SessionID
		}
		w.mu.Unlock()
	}
	sink, taskID, sessionID, nativeSID, turnSeq := w.snapshotTurnContext()
	if sink != nil {
		evType := "system.event"
		if sf.Subtype != "" {
			evType = "system." + sf.Subtype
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
			Payload: map[string]any{
				"session_id":      sf.SessionID,
				"model":           sf.Model,
				"cwd":             sf.Cwd,
				"permission_mode": sf.PermissionMode,
			},
			RawPayload: wf.Raw,
		})
	}
}

func (w *worker) handleAssistant(wf WireFrame) {
	var af AssistantFrame
	if json.Unmarshal(wf.Raw, &af) != nil {
		return
	}

	w.mu.Lock()
	var sink adapter.EventSink
	var taskID, sessionID, stepModel string
	var turnSeq int
	var emitStepUsage bool
	var stepCostUSD float64
	nativeSID := w.nativeSessionID
	if w.currentTask != nil {
		sink = w.currentTask.sink
		taskID = w.currentTask.taskID
		sessionID = w.currentTask.sessionID
		turnSeq = w.currentTask.turnSeq
		if af.Message.Model != "" {
			w.currentTask.model = af.Message.Model
		}
		stepModel = w.currentTask.model
		if af.Message.Usage != nil {
			uCopy := *af.Message.Usage
			w.currentTask.fallbackUsage = &uCopy
		}
		if af.CostUSD > 0 || af.TotalCostUSD > 0 || af.Message.Usage != nil {
			var frameCostUSD float64
			switch {
			case af.CostUSD > 0:
				frameCostUSD = af.CostUSD
			case af.Message.Usage != nil:
				cw := af.Message.Usage.CacheCreationInputTokens
				if af.Message.Usage.CacheCreation != nil {
					cw = af.Message.Usage.CacheCreation.Ephemeral5mInputTokens + af.Message.Usage.CacheCreation.Ephemeral1hInputTokens
				}
				frameCostUSD = provider.EstimateAnthropicCostUSD(
					stepModel,
					af.Message.Usage.InputTokens,
					cw,
					af.Message.Usage.CacheReadInputTokens,
					af.Message.Usage.OutputTokens,
				)
			}
			// Real Claude Code stream-json can emit multiple assistant frames for the
			// same message.id as output_tokens grow. Track the MAX cost per message.id
			// and emit only the positive delta so mid-turn budget sums stay exact
			// without losing late output_tokens or double-counting duplicate frames.
			if af.Message.ID != "" {
				if w.currentTask.msgStepCostUSD == nil {
					w.currentTask.msgStepCostUSD = make(map[string]float64)
				}
				prev := w.currentTask.msgStepCostUSD[af.Message.ID]
				if frameCostUSD > prev {
					stepCostUSD = frameCostUSD - prev
					w.currentTask.msgStepCostUSD[af.Message.ID] = frameCostUSD
					emitStepUsage = true
				} else if af.TotalCostUSD > 0 {
					emitStepUsage = true
				}
			} else if frameCostUSD > 0 || af.TotalCostUSD > 0 {
				stepCostUSD = frameCostUSD
				emitStepUsage = true
			}
		}
	}
	w.mu.Unlock()

	if sink == nil {
		return
	}
	if emitStepUsage {
		payload := map[string]any{
			"message_id":     af.Message.ID,
			"model":          stepModel,
			"cost_usd":       stepCostUSD,
			"total_cost_usd": af.TotalCostUSD,
		}
		if af.Message.Usage != nil {
			payload["input_tokens"] = af.Message.Usage.InputTokens
			payload["output_tokens"] = af.Message.Usage.OutputTokens
			payload["cache_read_tokens"] = af.Message.Usage.CacheReadInputTokens
		}
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerHarness,
			Type:          "usage.step",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload:       payload,
			RawPayload:    wf.Raw,
		})
	}
	for _, block := range af.Message.Content {
		switch block.Type {
		case "text":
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
					"message_id": af.Message.ID,
					"model":      af.Message.Model,
					"text":       block.Text,
				},
				RawPayload: wf.Raw,
			})
		case "tool_use":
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
					"tool_use_id": block.ID,
					"tool_name":   block.Name,
					"input":       parseRawAny(block.Input),
				},
				RawPayload: wf.Raw,
			})
		}
	}
}

func (w *worker) handleUser(wf WireFrame) {
	sink, taskID, sessionID, nativeSID, turnSeq := w.snapshotTurnContext()
	if sink == nil {
		return
	}
	var uf UserFrame
	if json.Unmarshal(wf.Raw, &uf) != nil {
		return
	}
	var blocks []ContentBlock
	if json.Unmarshal(uf.Message.Content, &blocks) == nil && len(blocks) > 0 {
		var userText []string
		sawToolResult := false
		for _, b := range blocks {
			if b.Type == "text" {
				userText = append(userText, b.Text)
			}
			if b.Type == "tool_result" {
				sawToolResult = true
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
						"tool_use_id": b.ToolUseID,
						"is_error":    b.IsError,
						"content":     parseRawAny(b.Content),
					},
					RawPayload: wf.Raw,
				})
			}
		}
		if !sawToolResult {
			// A user echo delivered as content blocks (a control-plane notice block plus the user
			// block): report only the user's text, never the notice delimiter.
			if joined := adapter.StripNoticeBlocks(strings.Join(userText, "\n")); strings.TrimSpace(joined) != "" {
				w.emitMessageReceived(sink, taskID, sessionID, nativeSID, turnSeq, wf, joined)
			}
		}
		return
	}
	var text string
	if json.Unmarshal(uf.Message.Content, &text) == nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerTrajectory,
			Type:          "message.received",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload:       map[string]any{"content": text},
			RawPayload:    wf.Raw,
		})
	}
}

func (w *worker) emitMessageReceived(sink adapter.EventSink, taskID, sessionID, nativeSID string, turnSeq int, wf WireFrame, content string) {
	sink.EmitEvent(adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     w.adapter.now(),
		Layer:         adapter.LayerTrajectory,
		Type:          "message.received",
		AgentID:       w.agentID,
		TaskID:        taskID,
		SessionID:     sessionID,
		TurnSeq:       turnSeq,
		Harness:       HarnessID,
		NativeRef:     nativeSID,
		Trusted:       true,
		Payload:       map[string]any{"content": content},
		RawPayload:    wf.Raw,
	})
}

func (w *worker) handleControlRequest(wf WireFrame) {
	var cr ControlRequestFrame
	if json.Unmarshal(wf.Raw, &cr) != nil {
		return
	}
	if cr.Request.Subtype == "can_use_tool" {
		w.mu.Lock()
		w.pendingPerms[cr.RequestID] = &pendingPerm{
			requestID: cr.RequestID,
			toolName:  cr.Request.ToolName,
			inputJSON: append(json.RawMessage(nil), cr.Request.Input...),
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
					"request_id": cr.RequestID,
					"tool_name":  cr.Request.ToolName,
					"input":      parseRawAny(cr.Request.Input),
				},
				RawPayload: wf.Raw,
			})
		}
		return
	}

	sink, taskID, sessionID, nativeSID, turnSeq := w.snapshotTurnContext()
	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerHarness,
			Type:          "native.control_request",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			RawPayload:    wf.Raw,
		})
	}
}

func (w *worker) handleControlResponse(wf WireFrame) {
	var resp ControlResponseFrame
	if json.Unmarshal(wf.Raw, &resp) != nil {
		return
	}
	if resp.Response.RequestID != "" {
		w.mu.Lock()
		if ch, ok := w.interruptWaiters[resp.Response.RequestID]; ok {
			close(ch)
			delete(w.interruptWaiters, resp.Response.RequestID)
		}
		w.mu.Unlock()
	}
	sink, taskID, sessionID, nativeSID, turnSeq := w.snapshotTurnContext()
	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerHarness,
			Type:          "control.response",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"request_id": resp.Response.RequestID,
				"subtype":    resp.Response.Subtype,
				"error":      resp.Response.Error,
			},
			RawPayload: wf.Raw,
		})
	}
}

func (w *worker) handleResult(wf WireFrame) {
	var res ResultFrame
	if json.Unmarshal(wf.Raw, &res) != nil {
		return
	}

	// Keep turnActive = true while recording cost and emitting all Turn 1 events so a
	// concurrent RunTask cannot start Turn 2 before Turn 1 finishes accounting & callbacks.
	w.mu.Lock()
	if res.SessionID != "" {
		w.nativeSessionID = res.SessionID
	}
	nativeSID := w.nativeSessionID
	turn := w.currentTask
	var sink adapter.EventSink
	var taskID, sessionID, model string
	var turnSeq int
	var fallbackUsage *WireUsage
	if turn != nil {
		sink = turn.sink
		taskID = turn.taskID
		sessionID = turn.sessionID
		turnSeq = turn.turnSeq
		model = turn.model
		fallbackUsage = turn.fallbackUsage
	} else {
		sessionID = w.sessionID
		model = w.policy.Model
	}
	w.mu.Unlock()

	if nativeSID == "" {
		nativeSID = w.sessionKey
	}

	// Delta cost accounting (D6.3): read prior watermark before recording so reset event has exact prev/cur.
	prevTotal, hadPrev, _ := w.adapter.cfg.Store.GetCostWatermark(HarnessID, nativeSID)
	deltaUSD, reset, costErr := w.adapter.cfg.Store.RecordCumulativeCost(HarnessID, nativeSID, res.TotalCostUSD, w.adapter.now())

	if len(res.ModelUsage) > 0 {
		// Deterministic sorted pick if multiple keys exist.
		keys := make([]string, 0, len(res.ModelUsage))
		for k := range res.ModelUsage {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		model = keys[0]
	}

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
				"cur_total_usd":  res.TotalCostUSD,
				"delta_usd":      deltaUSD,
				"had_prior":      hadPrev,
			},
			RawPayload: wf.Raw,
		})
	}

	wu := res.Usage
	if wu == nil {
		wu = fallbackUsage
	}
	usageRec := adapter.UsageRecord{
		SchemaVersion: adapter.SchemaVersionC8,
		CostSource:    adapter.CostSourceAdapter,
		AgentID:       w.agentID,
		TaskID:        taskID,
		SessionID:     sessionID,
		TurnSeq:       turnSeq,
		CostUSD:       deltaUSD,
		LatencyMS:     res.DurationMS,
		Harness:       HarnessID,
		Model:         model,
		Provider:      "anthropic",
	}
	if usageRec.LatencyMS == 0 {
		usageRec.LatencyMS = res.DurationAPIMS
	}
	if wu != nil {
		usageRec.InputTokens = wu.InputTokens
		usageRec.OutputTokens = wu.OutputTokens
		usageRec.CacheReadTokens = wu.CacheReadInputTokens
		if wu.CacheCreation != nil {
			usageRec.CacheWrite5mTokens = wu.CacheCreation.Ephemeral5mInputTokens
			usageRec.CacheWrite1hTokens = wu.CacheCreation.Ephemeral1hInputTokens
		}
		if usageRec.CacheWrite5mTokens == 0 && usageRec.CacheWrite1hTokens == 0 && wu.CacheCreationInputTokens > 0 {
			usageRec.CacheWrite5mTokens = wu.CacheCreationInputTokens
		}
	}

	if sink != nil {
		sink.EmitUsage(usageRec)
	}

	cappedReport, truncated := adapter.CapReport(res.Result, w.policy.ReportCapBytes)

	w.mu.Lock()
	canceled := turn != nil && turn.canceled
	w.mu.Unlock()

	status := adapter.TaskCompleted
	var outcomeErrStr string
	if canceled {
		status = adapter.TaskCanceled
		outcomeErrStr = res.Result
	} else if res.IsError || strings.HasPrefix(res.Subtype, "error_") {
		status = adapter.TaskFailed
		outcomeErrStr = res.Result
		if outcomeErrStr == "" {
			outcomeErrStr = res.Subtype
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
				"subtype":          res.Subtype,
				"is_error":         res.IsError,
				"report_truncated": truncated,
				"cost_delta_usd":   deltaUSD,
			},
			RawPayload: wf.Raw,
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

	if turn != nil {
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
}
