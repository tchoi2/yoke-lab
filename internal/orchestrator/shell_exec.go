package orchestrator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/redact"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	// DefaultMaxConcurrentShellsPerAgent bounds concurrent interactive PTY shells per agent.
	DefaultMaxConcurrentShellsPerAgent = 2

	// DefaultShellIdleTimeout is the maximum idle time (no stdin/stdout activity) before
	// the daemon automatically closes a shell PTY and snapshots workspace edits.
	DefaultShellIdleTimeout = 30 * time.Minute

	// DefaultShellLeaseTTL is the default keep-awake TTL heartbeat window for an open shell.
	DefaultShellLeaseTTL = 30 * time.Second

	// Terminal dimension bounds enforced on pty.open and pty.resize.
	MinShellCols     = 1
	MaxShellCols     = 500
	MinShellRows     = 1
	MaxShellRows     = 200
	DefaultShellCols = 80
	DefaultShellRows = 24

	// Exec timeout and output capture bounds.
	DefaultExecTimeout        = 10 * time.Minute
	MaxExecTimeout            = 10 * time.Minute
	DefaultExecMaxOutputBytes = 256 * 1024
	MaxExecMaxOutputBytes     = 1024 * 1024

	// execContextSlack gives the Go RPC context extra slack beyond driver TimeoutMS so the
	// driver can enforce the command timeout and return partial output / exit code cleanly.
	execContextSlack = 5 * time.Second

	activeTurnWarningMsg     = "Warning: agent turn is currently running in this sandbox"
	turnStartedWarningMsg    = "Warning: agent turn started in this sandbox"
	shellCloseTimeout        = 5 * time.Second
	shellExecSnapshotTimeout = 30 * time.Second
	maxShellWatchdogInterval = 2 * time.Second
	minShellWatchdogInterval = 25 * time.Millisecond
)

var (
	// ErrShellExecLocalUnsupported is returned when shell or exec targets a local (non-remote) agent.
	ErrShellExecLocalUnsupported = errors.New("agent shell/exec is only supported on remote sandbox agents")

	// ErrMaxShellsExceeded is returned when an agent already has the maximum number of open shells.
	ErrMaxShellsExceeded = errors.New("maximum concurrent shells per agent reached")

	// ErrInvalidShellDimensions is returned when PTY cols/rows are outside [1..500] x [1..200].
	ErrInvalidShellDimensions = errors.New("invalid shell terminal dimensions")

	// ErrInvalidExecRequest is returned when exec argv/command or bounds are malformed.
	ErrInvalidExecRequest = errors.New("invalid exec request")

	// ErrShellClosed is returned when writing/resizing/heartbeating a closed shell.
	ErrShellClosed = errors.New("agent shell is closed")

	// ErrShellCancelled is returned when an opening shell is cancelled by Terminate/Retire/Stop.
	ErrShellCancelled = errors.New("agent shell open cancelled")
)

type shellState int

const (
	shellStateOpening shellState = iota
	shellStateOpen
	shellStateClosing
	shellStateClosed
)

// ExecAgentRequest describes a non-interactive one-shot command run inside a managed
// remote agent's sandbox via the daemon. Caller-supplied env is intentionally NOT
// accepted so host secrets can never enter the sandbox.
type ExecAgentRequest struct {
	AgentID        string   `json:"agent_id,omitempty"`
	Actor          string   `json:"actor,omitempty"`
	ActorPrincipal string   `json:"-"` // server-derived only
	Argv           []string `json:"argv,omitempty"`
	Command        string   `json:"command,omitempty"`
	Cwd            string   `json:"cwd,omitempty"`
	TimeoutSec     int      `json:"timeout_sec,omitempty"`
	MaxOutputBytes int      `json:"max_output_bytes,omitempty"`
}

// ExecAgentResult returns bounded raw output, exit status, and post-exec snapshot metadata.
type ExecAgentResult struct {
	AgentID           string `json:"agent_id"`
	ExitCode          int    `json:"exit_code"`
	Stdout            string `json:"stdout"`
	Stderr            string `json:"stderr"`
	DurationMS        int64  `json:"duration_ms"`
	StdoutBytes       int    `json:"stdout_bytes"`
	StderrBytes       int    `json:"stderr_bytes"`
	Truncated         bool   `json:"truncated"`
	SnapshotID        string `json:"snapshot_id,omitempty"`
	ActiveTurnWarning string `json:"active_turn_warning,omitempty"`
}

// OpenShellRequest configures a daemon-owned interactive PTY shell inside a remote agent's sandbox.
type OpenShellRequest struct {
	AgentID        string        `json:"agent_id,omitempty"`
	Actor          string        `json:"actor,omitempty"`
	ActorPrincipal string        `json:"-"` // server-derived only
	Argv           []string      `json:"argv,omitempty"`
	Cwd            string        `json:"cwd,omitempty"`
	Cols           int           `json:"cols,omitempty"`
	Rows           int           `json:"rows,omitempty"`
	LeaseTTL       time.Duration `json:"-"`
}

// ShellCallbacks delivers asynchronous PTY output, concurrent-turn warnings, and teardown status.
type ShellCallbacks struct {
	OnOutput  func(data []byte)
	OnWarning func(msg string)
	OnExit    func(exitCode int, reason, snapshotID string, err error)
}

// ValidateShellDimensions verifies that cols is within [1..500] and rows within [1..200].
func ValidateShellDimensions(cols, rows int) error {
	if cols < MinShellCols || cols > MaxShellCols || rows < MinShellRows || rows > MaxShellRows {
		return fmt.Errorf("cols=%d rows=%d out of bounds (allowed cols %d..%d, rows %d..%d): %w",
			cols, rows, MinShellCols, MaxShellCols, MinShellRows, MaxShellRows, ErrInvalidShellDimensions)
	}
	return nil
}

func (o *Orchestrator) maxConcurrentShells() int {
	if o.cfg.MaxConcurrentShellsPerAgent > 0 {
		return o.cfg.MaxConcurrentShellsPerAgent
	}
	return DefaultMaxConcurrentShellsPerAgent
}

func (o *Orchestrator) shellIdleTimeout() time.Duration {
	if o.cfg.ShellIdleTimeout > 0 {
		return o.cfg.ShellIdleTimeout
	}
	return DefaultShellIdleTimeout
}

func (o *Orchestrator) defaultShellLeaseTTL() time.Duration {
	if o.cfg.ShellLeaseTTL > 0 {
		return o.cfg.ShellLeaseTTL
	}
	return DefaultShellLeaseTTL
}

func (o *Orchestrator) effectiveExecTimeout(timeoutSec int) (time.Duration, error) {
	if timeoutSec < 0 {
		return 0, fmt.Errorf("timeout_sec must be non-negative: %w", ErrInvalidExecRequest)
	}
	defTimeout := o.cfg.ExecDefaultTimeout
	if defTimeout <= 0 {
		defTimeout = DefaultExecTimeout
	}
	maxTimeout := o.cfg.ExecMaxTimeout
	if maxTimeout <= 0 {
		maxTimeout = MaxExecTimeout
	}
	if defTimeout > maxTimeout {
		defTimeout = maxTimeout
	}
	if timeoutSec == 0 {
		return defTimeout, nil
	}
	d := time.Duration(timeoutSec) * time.Second
	if d > maxTimeout {
		d = maxTimeout
	}
	return d, nil
}

func (o *Orchestrator) effectiveExecMaxOutput(reqMax int) (int, error) {
	if reqMax < 0 {
		return 0, fmt.Errorf("max_output_bytes must be non-negative: %w", ErrInvalidExecRequest)
	}
	defMax := o.cfg.ExecDefaultMaxOutputBytes
	if defMax <= 0 {
		defMax = DefaultExecMaxOutputBytes
	}
	hardMax := o.cfg.ExecMaxOutputBytes
	if hardMax <= 0 {
		hardMax = MaxExecMaxOutputBytes
	}
	if defMax > hardMax {
		defMax = hardMax
	}
	if reqMax == 0 {
		return defMax, nil
	}
	if reqMax > hardMax {
		return hardMax, nil
	}
	return reqMax, nil
}

func resolveExecArgv(argv []string, command string) ([]string, error) {
	if len(argv) > 0 {
		if strings.TrimSpace(argv[0]) == "" {
			return nil, fmt.Errorf("argv[0] must be non-empty: %w", ErrInvalidExecRequest)
		}
		cp := make([]string, len(argv))
		copy(cp, argv)
		return cp, nil
	}
	if strings.TrimSpace(command) != "" {
		return []string{"/bin/sh", "-c", command}, nil
	}
	return nil, fmt.Errorf("either argv or command is required: %w", ErrInvalidExecRequest)
}

func normalizeAuditActor(actor string) string {
	a := redact.ScrubLogSecrets(strings.TrimSpace(actor))
	if a == "" {
		return "operator"
	}
	return a
}

// validateShellExecTarget enforces the binding policy gate order for both shell and exec:
//  1. Agent exists
//  2. Held check (409 ErrAgentHeld — checked BEFORE local placement so held local agents return held refusal)
//  3. Retired check (409 ErrConflict)
//  4. launch_failed check (409 ErrConflict, zero sandbox creates)
//  5. Remote placement check (400 ErrShellExecLocalUnsupported with local workdir hint)
//  6. Leader fence check (503 ErrLeaseLost)
//  7. reap_pending check (409 ErrRemoteReapPending)
func (o *Orchestrator) validateShellExecTarget(agentID string) (store.AgentDetail, store.LeaderFence, *remoteDriverEntry, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return store.AgentDetail{}, store.LeaderFence{}, nil, fmt.Errorf("agent_id is required: %w", ErrInvalidExecRequest)
	}
	detail, err := o.cfg.Store.GetAgentDetail(aid)
	if err != nil {
		return store.AgentDetail{}, store.LeaderFence{}, nil, err
	}
	agt := detail.Agent
	if err := o.checkNotHeld(agt.ID, agt.State); err != nil {
		return store.AgentDetail{}, store.LeaderFence{}, nil, err
	}
	if o.isLocalRecoveryPending(agt.ID) {
		return store.AgentDetail{}, store.LeaderFence{}, nil, fmt.Errorf("agent %q cannot run shell/exec while local crash recovery is in progress: %w", agt.ID, ErrCrashRecoveryInProgress)
	}
	if o.isRewinding(agt.ID) {
		return store.AgentDetail{}, store.LeaderFence{}, nil, fmt.Errorf("agent %q is currently rewinding: %w", agt.ID, ErrRewindActive)
	}
	if agt.State == store.AgentStateRetired {
		return store.AgentDetail{}, store.LeaderFence{}, nil, fmt.Errorf("agent %q is retired: %w", agt.ID, store.ErrConflict)
	}
	if agt.Blocked && agt.BlockedKind == "launch_failed" {
		detailErr := ""
		if detail.Environment != nil {
			detailErr = strings.TrimSpace(detail.Environment.LastError)
		}
		if detailErr != "" {
			return store.AgentDetail{}, store.LeaderFence{}, nil, fmt.Errorf("agent %q is blocked (launch_failed): %s: %w", agt.ID, detailErr, store.ErrConflict)
		}
		return store.AgentDetail{}, store.LeaderFence{}, nil, fmt.Errorf("agent %q is blocked (launch_failed): %w", agt.ID, store.ErrConflict)
	}
	if detail.Environment == nil || detail.Environment.Kind != store.EnvKindRemoteSandbox {
		wd := ""
		if detail.Environment != nil {
			wd = strings.TrimSpace(detail.Environment.RootPath)
		}
		if wd == "" {
			if resolved, rerr := o.cfg.Driver.ResolveWorkDir(agt); rerr == nil {
				wd = strings.TrimSpace(resolved)
			}
		}
		if wd != "" {
			return store.AgentDetail{}, store.LeaderFence{}, nil, fmt.Errorf("%w; for local agent %s use your local shell in %s",
				ErrShellExecLocalUnsupported, agt.ID, wd)
		}
		return store.AgentDetail{}, store.LeaderFence{}, nil, fmt.Errorf("%w; agent %s is a local agent",
			ErrShellExecLocalUnsupported, agt.ID)
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return store.AgentDetail{}, store.LeaderFence{}, nil, store.ErrLeaseLost
	}
	if detail.Environment.State == "reap_pending" {
		return store.AgentDetail{}, store.LeaderFence{}, nil, fmt.Errorf("remote agent %q environment is reap_pending (stale sandbox %q awaits cleanup): %w",
			agt.ID, firstNonEmpty(detail.Environment.SandboxID, detail.Environment.RemoteRef), ErrRemoteReapPending)
	}
	entry, ok := o.remoteDrivers[strings.TrimSpace(detail.Environment.DriverName)]
	if !ok || entry == nil || entry.cfg.Provider == nil {
		return store.AgentDetail{}, store.LeaderFence{}, nil, fmt.Errorf("remote driver %q for agent %q: %w",
			detail.Environment.DriverName, agt.ID, ErrRemoteDriverNotFound)
	}
	return detail, fence, entry, nil
}

// markWokenRemoteAgentIdleWarm transitions a sleeping remote agent whose sandbox was just
// ensured (for exec or shell) into idle_warm with an idle_sleep timer so it sleeps cleanly
// after idle_timeout once the shell/exec finishes and releases its keep-awake lease.
func (o *Orchestrator) markWokenRemoteAgentIdleWarm(fence store.LeaderFence, agentID string, lr *liveRemoteSandbox) {
	agentMu := o.agentReconcileLock(agentID)
	agentMu.Lock()
	defer agentMu.Unlock()

	if f, ok := o.leader.Fence(); ok {
		fence = f
	}
	if o.isInFlight(agentID) || o.isHeld(agentID) {
		return
	}
	latest, gerr := o.cfg.Store.GetAgent(agentID)
	if gerr != nil || latest.State != store.AgentStateSleeping || (latest.Blocked && latest.BlockedKind == "launch_failed") {
		return
	}
	now := o.now()
	idleUntilStr := ""
	if grace, sched := o.remoteIdleGrace(); sched {
		idleUntil := now.Add(grace)
		idleUntilStr = idleUntil.Format(tsLayout)
		_ = o.cfg.Store.ScheduleWakeTimer(fence, agentID, "idle_sleep", "idle_sleep:"+agentID, "{}", idleUntil, now)
	}
	if terr := o.cfg.Store.TransitionAgentState(fence, agentID, store.AgentStateIdleWarm, idleUntilStr, nil, now); terr == nil {
		snapID := ""
		o.mu.Lock()
		if lr != nil {
			snapID = lr.lastSnapshotID
		}
		o.mu.Unlock()
		o.emitLifecyclePhase(agentID, PhaseIdleWarm, "remote sandbox warm for operator access", store.AgentStateIdleWarm, "running", snapID)
	}
}

// markRemoteEnvSnapshotDegraded marks ONLY the remote environment as degraded (preventing
// sleepIdleRemoteAgent from destroying unsnapshotted work) without ever overriding a
// concurrent Active turn's agent.State or calling CommitTurnOutcome mid-turn (S1).
func (o *Orchestrator) markRemoteEnvSnapshotDegraded(
	fence store.LeaderFence,
	agt store.Agent,
	env store.Environment,
	sandboxID, remoteRef string,
	snapErr error,
	now time.Time,
) {
	errMsg := snapErr.Error()
	// The binding update resets the typed degraded reason, so it is carried through the same
	// write: a coordinator retry that fails while the driver is still lost keeps recovery eligible.
	o.degradeEnvBinding(fence, env.ID, sandboxID, remoteRef, errMsg, isSnapshotDriverLostError(snapErr) || o.envKeepsDriverLost(env), now)

	// Only emit a non-active degraded phase when no turn is currently active; never touch
	// agent.State or commit a blocked turn outcome while a turn is running.
	if !o.isInFlight(agt.ID) {
		if fresh, gerr := o.cfg.Store.GetAgent(agt.ID); gerr == nil && fresh.State != store.AgentStateActive {
			o.emitLifecyclePhase(agt.ID, PhaseDegraded, errMsg, fresh.State, "degraded", env.LastSnapshotID)
		}
	}

	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerWorkspace,
			Type:          "remote.snapshot_failed",
			AgentID:       agt.ID,
			SessionID:     agt.ActiveSessionID,
			Harness:       agt.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"workspace_id": env.WorkspaceID,
				"sandbox_id":   sandboxID,
				"remote_ref":   remoteRef,
				"error":        errMsg,
			},
		})
	}
}

func (o *Orchestrator) recordAuditEvent(agentID, kind string, payload map[string]any) {
	actorPrincipal := ""
	if ap, ok := payload["actor_principal"].(string); ok {
		actorPrincipal = strings.TrimSpace(ap)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	summary := redact.ScrubLogSecrets(string(raw))
	now := o.now()
	if o.cfg.Store != nil {
		if actorPrincipal != "" {
			_, _ = o.cfg.Store.RecordAgentEventWithActor(agentID, kind, summary, actorPrincipal, now)
		} else {
			_, _ = o.cfg.Store.RecordAgentEvent(agentID, kind, summary, now)
		}
	}
	_, _ = o.PublishAgentEvent(AgentStreamEvent{
		Type:      StreamEventAudit,
		AgentID:   agentID,
		Source:    kind,
		Text:      summary,
		Timestamp: now.Format(time.RFC3339Nano),
	})
}

func (o *Orchestrator) HasActiveExec(agentID string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.activeExecs[strings.TrimSpace(agentID)] > 0
}

func (o *Orchestrator) HasActiveOrClosingShell(agentID string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.activeShells[strings.TrimSpace(agentID)]) > 0
}

// HasActiveOpenShell returns true if agentID has any shell currently open (or still opening
// and not cancelled), ignoring shells that are already closing/closed or cancelled.
func (o *Orchestrator) HasActiveOpenShell(agentID string) bool {
	aid := strings.TrimSpace(agentID)
	o.mu.Lock()
	m := o.activeShells[aid]
	shells := make([]*AgentShell, 0, len(m))
	for _, sh := range m {
		if sh != nil {
			shells = append(shells, sh)
		}
	}
	o.mu.Unlock()
	for _, sh := range shells {
		sh.mu.Lock()
		active := (sh.state == shellStateOpen || (sh.state == shellStateOpening && !sh.cancelled)) && !sh.closing && !sh.closed
		sh.mu.Unlock()
		if active {
			return true
		}
	}
	return false
}

// ActiveShellCount returns the current number of active, opening, or closing shells for agentID.
func (o *Orchestrator) ActiveShellCount(agentID string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.activeShells[strings.TrimSpace(agentID)])
}

// remoteGatewayCAEnv returns a minimal sandbox-only env map containing
// GIT_SSL_CAINFO when the driver reported EffectiveEgress.GatewayCAPath,
// or nil when no gateway CA path is known. Host env is NEVER forwarded.
func remoteGatewayCAEnv(caPath string) map[string]string {
	ca := strings.TrimSpace(caPath)
	if ca == "" {
		return nil
	}
	return map[string]string{
		"GIT_SSL_CAINFO": ca,
	}
}

// ExecAgent executes a bounded non-interactive command inside a managed remote agent's
// sandbox through the daemon, captures a verified Zone 1 snapshot before releasing its
// keep-awake lease, and records a scrubbed audit event with zero output persisted.
func (o *Orchestrator) ExecAgent(ctx context.Context, req ExecAgentRequest) (ExecAgentResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	argv, err := resolveExecArgv(req.Argv, req.Command)
	if err != nil {
		return ExecAgentResult{}, err
	}
	timeout, err := o.effectiveExecTimeout(req.TimeoutSec)
	if err != nil {
		return ExecAgentResult{}, err
	}
	maxOut, err := o.effectiveExecMaxOutput(req.MaxOutputBytes)
	if err != nil {
		return ExecAgentResult{}, err
	}

	detail, fence, entry, err := o.validateShellExecTarget(req.AgentID)
	if err != nil {
		return ExecAgentResult{}, err
	}
	agt := detail.Agent
	env := *detail.Environment
	actor := normalizeAuditActor(req.Actor)
	cwd := strings.TrimSpace(req.Cwd)

	leaseID := "exec_kal_" + uuid.NewString()
	leaseTTL := timeout + 30*time.Second
	if leaseTTL < time.Duration(DefaultKeepAliveTTLSeconds)*time.Second {
		leaseTTL = time.Duration(DefaultKeepAliveTTLSeconds) * time.Second
	}

	// Serialize taking the live-exec slot + keep-awake lease under agentReconcileLock
	// against sleepIdleAgent so an idle sleep pass can NEVER race and destroy the sandbox
	// after ExecAgent has begun admission. Respect ctx while waiting for the lock and
	// re-validate target state after acquiring it in case sleep/retire/hold ran while waiting.
	agentMu := o.agentReconcileLock(agt.ID)
	if err := agentMu.LockContext(ctx); err != nil {
		return ExecAgentResult{}, err
	}
	if detail2, fence2, entry2, verr := o.validateShellExecTarget(req.AgentID); verr != nil {
		agentMu.Unlock()
		return ExecAgentResult{}, verr
	} else {
		detail, fence, entry = detail2, fence2, entry2
		agt = detail.Agent
		env = *detail.Environment
	}
	if o.testBeforeExecRewindCheckHook != nil {
		o.testBeforeExecRewindCheckHook(agt.ID)
	}
	o.mu.Lock()
	// Q1(c): refuse new execs once orchestrator shutdown has begun so a late exec cannot
	// race shutdownRemoteSandboxes' final snapshot and destroy!
	if o.stopping {
		o.mu.Unlock()
		agentMu.Unlock()
		return ExecAgentResult{}, fmt.Errorf("orchestrator is shutting down: %w", context.Canceled)
	}
	if _, rw := o.rewinding[agt.ID]; rw {
		o.mu.Unlock()
		agentMu.Unlock()
		return ExecAgentResult{}, fmt.Errorf("agent %q is currently rewinding: %w", agt.ID, ErrRewindActive)
	}
	if o.activeExecs == nil {
		o.activeExecs = make(map[string]int)
	}
	o.activeExecs[agt.ID]++
	o.mu.Unlock()
	o.acquireInternalKeepAlive(agt.ID, leaseID, "exec:"+actor, leaseTTL)
	agentMu.Unlock()

	defer func() {
		o.mu.Lock()
		if cur := o.activeExecs[agt.ID]; cur <= 1 {
			delete(o.activeExecs, agt.ID)
		} else {
			o.activeExecs[agt.ID] = cur - 1
		}
		o.mu.Unlock()
		o.ReleaseKeepAlive(agt.ID, leaseID)
	}()

	activeWarn := ""
	if o.isInFlight(agt.ID) || agt.State == store.AgentStateActive {
		activeWarn = activeTurnWarningMsg
	}

	started := o.now()
	adp, _ := o.cfg.Driver.AdapterFor(agt.Harness)
	lr, err := o.ensureRemoteSandboxForTurn(ctx, fence, agt, adp, env)
	if err != nil {
		o.recordAuditEvent(agt.ID, "exec", map[string]any{
			"actor":           actor,
			"actor_principal": req.ActorPrincipal,
			"argv":            redact.ScrubArgv(argv),
			"cwd":             cwd,
			"exit_code":       -1,
			"duration_ms":     max(int64(0), o.now().Sub(started).Milliseconds()),
			"error":           redact.ScrubLogSecrets(err.Error()),
		})
		o.recordRootPolicyLaunchBlock(fence, agt, err)
		return ExecAgentResult{}, err
	}
	o.markWokenRemoteAgentIdleWarm(fence, agt.ID, lr)

	o.mu.Lock()
	sandboxID := lr.sandboxID
	remoteRef := lr.remoteRef
	gatewayCAPath := strings.TrimSpace(lr.gatewayCAPath)
	beforeRPCHook := o.testBeforeShellExecRPC
	o.mu.Unlock()

	if beforeRPCHook != nil {
		beforeRPCHook(sandboxID, sandboxdriver.MethodExecRun)
	}
	if err := entry.cfg.Provider.CheckRPCAllowed(sandboxID, sandboxdriver.MethodExecRun); err != nil {
		o.recordAuditEvent(agt.ID, "exec", map[string]any{
			"actor":           actor,
			"actor_principal": req.ActorPrincipal,
			"argv":            redact.ScrubArgv(argv),
			"cwd":             cwd,
			"exit_code":       -1,
			"duration_ms":     max(int64(0), o.now().Sub(started).Milliseconds()),
			"error":           redact.ScrubLogSecrets(err.Error()),
		})
		return ExecAgentResult{}, err
	}

	cli := entry.cfg.Provider.Client()
	if cli == nil || !cli.Alive() {
		o.recordAuditEvent(agt.ID, "exec", map[string]any{
			"actor":           actor,
			"actor_principal": req.ActorPrincipal,
			"argv":            redact.ScrubArgv(argv),
			"cwd":             cwd,
			"exit_code":       -1,
			"duration_ms":     max(int64(0), o.now().Sub(started).Milliseconds()),
			"error":           remote.ErrDriverLost.Error(),
		})
		return ExecAgentResult{}, remote.ErrDriverLost
	}

	// R2 + R3: durably persist snapshot_pending=1 BEFORE ExecRun starts, failing closed on store error
	// so even a SIGKILL mid-exec leaves snapshot_pending=1 for startup reconcile to recover.
	markedPending := false
	if o.cfg.BundleStore != nil && !o.testMutantR2PendingAfterExec {
		if _, perr := o.markRemoteMutationPending(agt.ID); perr != nil {
			o.recordAuditEvent(agt.ID, "exec", map[string]any{
				"actor":           actor,
				"actor_principal": req.ActorPrincipal,
				"argv":            redact.ScrubArgv(argv),
				"cwd":             cwd,
				"exit_code":       -1,
				"duration_ms":     max(int64(0), o.now().Sub(started).Milliseconds()),
				"error":           redact.ScrubLogSecrets(perr.Error()),
			})
			return ExecAgentResult{}, fmt.Errorf("persist snapshot_pending before exec: %w", perr)
		}
		markedPending = true
	}

	// Re-check the suspended-sandbox RPC allowlist right before putting exec.run on the wire.
	if err := entry.cfg.Provider.CheckRPCAllowed(sandboxID, sandboxdriver.MethodExecRun); err != nil {
		o.recordAuditEvent(agt.ID, "exec", map[string]any{
			"actor":           actor,
			"actor_principal": req.ActorPrincipal,
			"argv":            redact.ScrubArgv(argv),
			"cwd":             cwd,
			"exit_code":       -1,
			"duration_ms":     max(int64(0), o.now().Sub(started).Milliseconds()),
			"error":           redact.ScrubLogSecrets(err.Error()),
		})
		return ExecAgentResult{}, err
	}

	// Give the Go RPC context slight slack beyond TimeoutMS so the sandbox driver can
	// enforce the timeout, kill the remote process, and return partial output/exit code cleanly.
	execCtx, execCancel := context.WithTimeout(ctx, timeout+execContextSlack)
	defer execCancel()

	// Host env is NEVER forwarded: only the sandbox's own env applies, plus
	// GIT_SSL_CAINFO when the driver reported EffectiveEgress.GatewayCAPath.
	resp, execErr := cli.ExecRun(execCtx, sandboxdriver.ExecRunReq{
		SandboxID:      sandboxID,
		Argv:           argv,
		Cwd:            cwd,
		Env:            remoteGatewayCAEnv(gatewayCAPath),
		TimeoutMS:      timeout.Milliseconds(),
		MaxOutputBytes: maxOut,
	})
	durMS := o.now().Sub(started).Milliseconds()
	if resp.DurationMS > 0 {
		durMS = resp.DurationMS
	}

	// Schedule an asynchronous coalesced Zone 1 snapshot BEFORE releasing the exec keep-awake
	// lease (even on non-zero exit or timeout, as long as a remote sandbox is live — Q2 also
	// ensures pending=1 never stays stuck if the live sandbox changed while ExecRun ran).
	snapID := ""
	if o.cfg.BundleStore != nil {
		liveNow := o.LiveRemoteSandboxID(agt.ID)
		if liveNow == sandboxID {
			o.scheduleAsyncSnapshot(agt.ID, sandboxID, remoteRef, "capturing post-exec snapshot")
		} else if markedPending && liveNow != "" {
			o.scheduleAsyncSnapshot(agt.ID, liveNow, "", "capturing post-exec snapshot")
		}
	}

	if execErr != nil {
		o.recordAuditEvent(agt.ID, "exec", map[string]any{
			"actor":           actor,
			"actor_principal": req.ActorPrincipal,
			"argv":            redact.ScrubArgv(argv),
			"cwd":             cwd,
			"exit_code":       -1,
			"duration_ms":     durMS,
			"error":           redact.ScrubLogSecrets(execErr.Error()),
			"snapshot_id":     snapID,
		})
		return ExecAgentResult{}, execErr
	}

	stdoutRaw, _ := base64.StdEncoding.DecodeString(resp.StdoutB64)
	stderrRaw, _ := base64.StdEncoding.DecodeString(resp.StderrB64)

	outTrunc := len(stdoutRaw) > maxOut || strings.Contains(string(stdoutRaw), "...[truncated]...")
	errTrunc := len(stderrRaw) > maxOut || strings.Contains(string(stderrRaw), "...[truncated]...")
	if len(stdoutRaw) > maxOut {
		stdoutRaw = stdoutRaw[:maxOut]
	}
	if len(stderrRaw) > maxOut {
		stderrRaw = stderrRaw[:maxOut]
	}
	truncated := resp.Truncated || outTrunc || errTrunc
	stdoutStr := string(stdoutRaw)
	stderrStr := string(stderrRaw)
	truncMarker := fmt.Sprintf("\n... [output truncated at %d bytes]\n", maxOut)
	if truncated {
		if !outTrunc && !errTrunc {
			// Driver flagged truncated=true without exceeding maxOut or adding a marker:
			// attach the marker to whichever stream produced more output.
			if len(stderrRaw) > len(stdoutRaw) {
				errTrunc = true
			} else {
				outTrunc = true
			}
		}
		if outTrunc && !strings.Contains(stdoutStr, "[output truncated") {
			stdoutStr += truncMarker
		}
		if errTrunc && !strings.Contains(stderrStr, "[output truncated") {
			stderrStr += truncMarker
		}
	}

	result := ExecAgentResult{
		AgentID:           agt.ID,
		ExitCode:          resp.ExitCode,
		Stdout:            stdoutStr,
		Stderr:            stderrStr,
		DurationMS:        durMS,
		StdoutBytes:       len(stdoutRaw),
		StderrBytes:       len(stderrRaw),
		Truncated:         truncated,
		SnapshotID:        snapID,
		ActiveTurnWarning: activeWarn,
	}

	// Audit event records metadata ONLY — NEVER stdout/stderr output!
	o.recordAuditEvent(agt.ID, "exec", map[string]any{
		"actor":           actor,
		"actor_principal": req.ActorPrincipal,
		"argv":            redact.ScrubArgv(argv),
		"cwd":             cwd,
		"exit_code":       result.ExitCode,
		"duration_ms":     result.DurationMS,
		"stdout_bytes":    result.StdoutBytes,
		"stderr_bytes":    result.StderrBytes,
		"truncated":       result.Truncated,
		"snapshot_id":     result.SnapshotID,
	})

	return result, nil
}

// AgentShell represents one daemon-managed interactive PTY session inside a remote agent's sandbox.
type AgentShell struct {
	ID                string
	AgentID           string
	SandboxID         string
	RemoteRef         string
	PTYID             string
	LeaseID           string
	LeaseTTL          time.Duration
	ActiveTurnWarning string

	orch           *Orchestrator
	driverName     string
	provider       *remote.Provider
	envID          string
	actor          string
	actorPrincipal string
	argv           []string
	cwd            string
	startedAt      time.Time

	callbacks ShellCallbacks
	unsubPTY  func()

	mu              sync.Mutex
	state           shellState
	cancelled       bool
	cancelReason    string
	openCancel      context.CancelFunc
	ready           bool
	watchdogStarted bool
	reapDispatched  bool
	lastActivityAt  time.Time
	leaseExpiresAt  time.Time
	bytesIn         int64
	bytesOut        int64
	exitCode        int
	hasExitCode     bool
	closing         bool
	closed          bool
	closeReason     string
	snapshotID      string
	snapshotErr     error

	closeOnce        sync.Once
	stopWatchdogOnce sync.Once
	closedChOnce     sync.Once
	stopWatchdog     chan struct{}
	closedCh         chan struct{}
	watchdogDone     chan struct{}
}

func (s *AgentShell) signalStopWatchdog() {
	s.stopWatchdogOnce.Do(func() {
		close(s.stopWatchdog)
	})
}

func (s *AgentShell) signalClosedCh() {
	s.closedChOnce.Do(func() {
		close(s.closedCh)
	})
}

func (s *AgentShell) checkCancelled() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancelled {
		return fmt.Errorf("%w (%s)", ErrShellCancelled, s.cancelReason)
	}
	return nil
}

// cancelIfOpening atomically marks an opening shell cancelled and cancels its open context
// without waiting on teardown (returning true if it was still opening).
func (s *AgentShell) cancelIfOpening(reason string) bool {
	s.mu.Lock()
	if s.state != shellStateOpening {
		s.mu.Unlock()
		return false
	}
	if !s.cancelled {
		s.cancelled = true
		s.cancelReason = reason
	}
	cancelFn := s.openCancel
	s.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	return true
}

// OpenAgentShell provisions/rehydrates the remote agent's sandbox if needed, acquires a
// daemon-owned TTL keep-awake lease, opens a PTY via the sandbox driver, and starts
// idle + lease-expiry supervision so edits are NEVER lost even on client SIGKILL.
func (o *Orchestrator) OpenAgentShell(ctx context.Context, req OpenShellRequest, callbacks ShellCallbacks) (*AgentShell, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cols := req.Cols
	rows := req.Rows
	if cols == 0 {
		cols = DefaultShellCols
	}
	if rows == 0 {
		rows = DefaultShellRows
	}
	if err := ValidateShellDimensions(cols, rows); err != nil {
		return nil, err
	}

	detail, fence, entry, err := o.validateShellExecTarget(req.AgentID)
	if err != nil {
		return nil, err
	}
	agt := detail.Agent
	env := *detail.Environment
	actor := normalizeAuditActor(req.Actor)
	cwd := strings.TrimSpace(req.Cwd)

	argv := req.Argv
	if len(argv) == 0 {
		argv = []string{"/bin/sh"}
	} else {
		if strings.TrimSpace(argv[0]) == "" {
			return nil, fmt.Errorf("shell argv[0] must be non-empty: %w", ErrInvalidExecRequest)
		}
		cp := make([]string, len(argv))
		copy(cp, argv)
		argv = cp
	}

	leaseTTL := req.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = o.defaultShellLeaseTTL()
	}
	if leaseTTL < minInternalKeepAliveTTL {
		leaseTTL = minInternalKeepAliveTTL
	}
	maxTTL := time.Duration(MaxKeepAliveTTLSeconds) * time.Second
	if leaseTTL > maxTTL {
		leaseTTL = maxTTL
	}

	openCtx, openCancel := context.WithCancel(ctx)
	defer openCancel()

	shellID := "shl_" + uuid.NewString()
	leaseID := "shl_kal_" + uuid.NewString()
	now := o.now()

	sh := &AgentShell{
		ID:             shellID,
		AgentID:        agt.ID,
		LeaseID:        leaseID,
		LeaseTTL:       leaseTTL,
		orch:           o,
		driverName:     entry.name,
		provider:       entry.cfg.Provider,
		envID:          env.ID,
		actor:          actor,
		actorPrincipal: strings.TrimSpace(req.ActorPrincipal),
		argv:           argv,
		cwd:            cwd,
		startedAt:      now,
		callbacks:      callbacks,
		state:          shellStateOpening,
		openCancel:     openCancel,
		lastActivityAt: now,
		leaseExpiresAt: now.Add(leaseTTL),
		stopWatchdog:   make(chan struct{}),
		closedCh:       make(chan struct{}),
		watchdogDone:   make(chan struct{}),
	}

	// Atomically enforce MaxConcurrentShellsPerAgent and reserve a slot in opening state.
	maxShells := o.maxConcurrentShells()
	o.mu.Lock()
	// Q1(c): refuse new shell opens once orchestrator shutdown has begun!
	if o.stopping {
		o.mu.Unlock()
		return nil, fmt.Errorf("orchestrator is shutting down: %w", context.Canceled)
	}
	if _, rw := o.rewinding[agt.ID]; rw {
		o.mu.Unlock()
		return nil, fmt.Errorf("agent %q is currently rewinding: %w", agt.ID, ErrRewindActive)
	}
	if o.activeShells == nil {
		o.activeShells = make(map[string]map[string]*AgentShell)
	}
	if len(o.activeShells[agt.ID]) >= maxShells {
		o.mu.Unlock()
		return nil, fmt.Errorf("agent %s already has %d active shell(s) (max %d): %w",
			agt.ID, len(o.activeShells[agt.ID]), maxShells, ErrMaxShellsExceeded)
	}
	if o.activeShells[agt.ID] == nil {
		o.activeShells[agt.ID] = make(map[string]*AgentShell)
	}
	o.activeShells[agt.ID][shellID] = sh
	o.mu.Unlock()

	o.acquireInternalKeepAlive(agt.ID, leaseID, "shell:"+actor, leaseTTL)

	committed := false
	markedPending := false
	defer func() {
		if committed {
			return
		}
		// Unwind cleanly without ever double-closing stopWatchdog or leaking PTY/sub/lease!
		sh.mu.Lock()
		unsub := sh.unsubPTY
		sh.unsubPTY = nil
		ptyID := sh.PTYID
		sbID := sh.SandboxID
		remRef := sh.RemoteRef
		sh.state = shellStateClosed
		sh.closing = true
		sh.closed = true
		sh.openCancel = nil
		sh.mu.Unlock()

		if unsub != nil {
			unsub()
		}
		if ptyID != "" && sbID != "" && entry.cfg.Provider.CheckRPCAllowed(sbID, sandboxdriver.MethodPTYClose) == nil {
			if cli := entry.cfg.Provider.Client(); cli != nil && cli.Alive() {
				cctx, ccancel := context.WithTimeout(context.Background(), shellCloseTimeout)
				_, _ = cli.PTYClose(cctx, sandboxdriver.PTYCloseReq{
					SandboxID: sbID,
					PTYID:     ptyID,
				})
				ccancel()
			}
		}

		o.mu.Lock()
		if m := o.activeShells[agt.ID]; m != nil {
			delete(m, shellID)
			if len(m) == 0 {
				delete(o.activeShells, agt.ID)
			}
		}
		o.mu.Unlock()

		// Q2: if snapshot_pending=1 was durably marked before a failed/cancelled PTYOpen,
		// schedule an async snapshot while the sandbox is still live so pending=1 gets
		// covered and cleared cleanly instead of pinning sleep/retire forever!
		if markedPending && o.cfg.BundleStore != nil {
			if liveNow := o.LiveRemoteSandboxID(agt.ID); liveNow != "" {
				useRef := remRef
				if liveNow != sbID {
					useRef = ""
				}
				o.scheduleAsyncSnapshot(agt.ID, liveNow, useRef, "clearing pending snapshot after aborted shell open")
			}
		}
		o.ReleaseKeepAlive(agt.ID, leaseID)

		sh.signalStopWatchdog()
		close(sh.watchdogDone)
		sh.signalClosedCh()
		o.Notify()
	}()

	if err := sh.checkCancelled(); err != nil {
		return nil, err
	}

	adp, _ := o.cfg.Driver.AdapterFor(agt.Harness)
	lr, err := o.ensureRemoteSandboxForTurn(openCtx, fence, agt, adp, env)
	if err != nil {
		if cerr := sh.checkCancelled(); cerr != nil {
			return nil, cerr
		}
		o.recordRootPolicyLaunchBlock(fence, agt, err)
		return nil, err
	}
	if err := sh.checkCancelled(); err != nil {
		return nil, err
	}
	o.markWokenRemoteAgentIdleWarm(fence, agt.ID, lr)

	if err := sh.checkCancelled(); err != nil {
		return nil, err
	}
	hs, ok := entry.cfg.Provider.Handshake()
	if !ok || !hs.Capabilities.PTY {
		return nil, fmt.Errorf("remote driver %q does not support PTY capability: %w", entry.name, sandboxdriver.ErrNotSupported)
	}
	cli := entry.cfg.Provider.Client()
	if cli == nil || !cli.Alive() {
		return nil, remote.ErrDriverLost
	}

	o.mu.Lock()
	sbID := lr.sandboxID
	remRef := lr.remoteRef
	gatewayCAPath := strings.TrimSpace(lr.gatewayCAPath)
	beforeRPCHook := o.testBeforeShellExecRPC
	o.mu.Unlock()
	sh.mu.Lock()
	sh.SandboxID = sbID
	sh.RemoteRef = remRef
	sh.mu.Unlock()

	if err := sh.checkCancelled(); err != nil {
		return nil, err
	}
	if beforeRPCHook != nil {
		beforeRPCHook(sbID, sandboxdriver.MethodPTYOpen)
	}
	if err := entry.cfg.Provider.CheckRPCAllowed(sbID, sandboxdriver.MethodPTYOpen); err != nil {
		return nil, err
	}

	// R2 + R3: durably persist snapshot_pending=1 BEFORE PTYOpen starts, failing closed on store error
	// so even a SIGKILL while an interactive shell is open preserves unsnapshotted work on restart.
	if o.cfg.BundleStore != nil {
		if _, perr := o.markRemoteMutationPending(agt.ID); perr != nil {
			return nil, fmt.Errorf("persist snapshot_pending before shell open: %w", perr)
		}
		markedPending = true
	}

	if err := entry.cfg.Provider.CheckRPCAllowed(sbID, sandboxdriver.MethodPTYOpen); err != nil {
		return nil, err
	}

	// Host env is NEVER forwarded into the PTY: only GIT_SSL_CAINFO is injected when
	// the driver reported EffectiveEgress.GatewayCAPath.
	// Dispatch PTYOpen on a detached bounded context while selecting on openCtx.Done() so
	// cancellation returns immediately AND any late in-flight PTYOpen response is closed
	// automatically rather than leaking an orphaned remote PTY.
	type ptyOpenOutcome struct {
		resp sandboxdriver.PTYOpenResp
		err  error
	}
	ptyReq := sandboxdriver.PTYOpenReq{
		SandboxID: sbID,
		Argv:      argv,
		Cwd:       cwd,
		Env:       remoteGatewayCAEnv(gatewayCAPath),
		Cols:      cols,
		Rows:      rows,
	}
	ptyDone := make(chan ptyOpenOutcome, 1)
	ptyCallCtx, ptyCallCancel := context.WithTimeout(context.Background(), 30*time.Second)
	go func() {
		defer ptyCallCancel()
		r, perr := cli.PTYOpen(ptyCallCtx, ptyReq)
		ptyDone <- ptyOpenOutcome{resp: r, err: perr}
	}()

	var ptyResp sandboxdriver.PTYOpenResp
	select {
	case out := <-ptyDone:
		if out.err != nil {
			if cerr := sh.checkCancelled(); cerr != nil {
				return nil, cerr
			}
			return nil, out.err
		}
		ptyResp = out.resp
	case <-openCtx.Done():
		go func() {
			out := <-ptyDone
			if out.err == nil && out.resp.PTYID != "" && cli.Alive() &&
				entry.cfg.Provider.CheckRPCAllowed(sbID, sandboxdriver.MethodPTYClose) == nil {
				cctx, ccancel := context.WithTimeout(context.Background(), shellCloseTimeout)
				_, _ = cli.PTYClose(cctx, sandboxdriver.PTYCloseReq{
					SandboxID: sbID,
					PTYID:     out.resp.PTYID,
				})
				ccancel()
			}
		}()
		if cerr := sh.checkCancelled(); cerr != nil {
			return nil, cerr
		}
		return nil, openCtx.Err()
	}
	sh.mu.Lock()
	sh.PTYID = ptyResp.PTYID
	sh.mu.Unlock()

	if err := sh.checkCancelled(); err != nil {
		return nil, err
	}

	unsub := cli.SubscribePTY(
		ptyResp.PTYID,
		func(n sandboxdriver.PTYOutputNotif) {
			raw, derr := base64.StdEncoding.DecodeString(n.DataB64)
			if derr != nil || len(raw) == 0 {
				return
			}
			sh.mu.Lock()
			if sh.closing || sh.closed || sh.cancelled {
				sh.mu.Unlock()
				return
			}
			sh.lastActivityAt = o.now()
			sh.bytesOut += int64(len(raw))
			sh.mu.Unlock()
			if sh.callbacks.OnOutput != nil {
				sh.callbacks.OnOutput(raw)
			}
		},
		func(n sandboxdriver.PTYExitNotif) {
			sh.mu.Lock()
			sh.exitCode = n.ExitCode
			sh.hasExitCode = true
			isOpen := sh.state == shellStateOpen
			sh.mu.Unlock()
			if isOpen {
				go func() {
					_, _, _ = sh.Close("pty_exit")
				}()
			}
		},
		func(_ error) {
			sh.mu.Lock()
			isOpen := sh.state == shellStateOpen
			sh.mu.Unlock()
			if isOpen {
				go func() {
					_, _, _ = sh.Close("driver_lost")
				}()
			}
		},
	)
	sh.mu.Lock()
	sh.unsubPTY = unsub
	sh.mu.Unlock()

	// Renew lease strictly BEFORE the atomic shellStateOpening -> shellStateOpen commit so a
	// concurrent closer can never have its ReleaseKeepAlive overwritten by a post-close renew!
	openNow := o.now()
	o.acquireInternalKeepAlive(agt.ID, leaseID, "shell:"+actor, leaseTTL)

	// Atomic commit point: if Terminate/Retire/Stop cancelled us before this lock, unwind cleanly!
	sh.mu.Lock()
	if sh.cancelled {
		reason := sh.cancelReason
		sh.mu.Unlock()
		return nil, fmt.Errorf("%w (%s)", ErrShellCancelled, reason)
	}
	sh.state = shellStateOpen
	sh.ready = true
	sh.startedAt = openNow
	sh.lastActivityAt = openNow
	sh.leaseExpiresAt = openNow.Add(leaseTTL)
	sh.watchdogStarted = true
	sh.openCancel = nil
	sh.mu.Unlock()
	committed = true

	if o.isInFlight(agt.ID) || agt.State == store.AgentStateActive {
		sh.ActiveTurnWarning = activeTurnWarningMsg
	}

	// Audit event records open metadata ONLY — NEVER keystrokes or PTY output!
	o.recordAuditEvent(agt.ID, "shell.open", map[string]any{
		"actor":           actor,
		"actor_principal": strings.TrimSpace(req.ActorPrincipal),
		"shell_id":        shellID,
		"argv":            redact.ScrubArgv(argv),
		"cwd":             cwd,
		"cols":            cols,
		"rows":            rows,
	})

	go sh.runWatchdog()
	// Handle race where PTY exited between SubscribePTY and shellStateOpen commit.
	sh.mu.Lock()
	alreadyExited := sh.hasExitCode && !sh.closing && !sh.closed
	sh.mu.Unlock()
	if alreadyExited {
		go func() {
			_, _, _ = sh.Close("pty_exit")
		}()
	}
	return sh, nil
}

func (s *AgentShell) runWatchdog() {
	defer close(s.watchdogDone)
	interval := s.LeaseTTL / 4
	idle := s.orch.shellIdleTimeout()
	if idle > 0 && idle/4 < interval {
		interval = idle / 4
	}
	if interval > maxShellWatchdogInterval {
		interval = maxShellWatchdogInterval
	}
	if interval < minShellWatchdogInterval {
		interval = minShellWatchdogInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopWatchdog:
			return
		case <-ticker.C:
			reason := s.claimExpiredOrIdleReason(s.orch.now())
			if reason != "" {
				go func(r string) {
					_, _, _ = s.Close(r)
				}(reason)
				return
			}
		}
	}
}

func (s *AgentShell) claimExpiredOrIdleReason(now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != shellStateOpen || !s.ready || s.closing || s.closed || s.reapDispatched {
		return ""
	}
	if !s.leaseExpiresAt.After(now) {
		s.reapDispatched = true
		return "lease_expired"
	}
	if idle := s.orch.shellIdleTimeout(); idle > 0 && !now.Before(s.lastActivityAt.Add(idle)) {
		s.reapDispatched = true
		return "idle_timeout"
	}
	return ""
}

// Write forwards raw terminal stdin bytes to the remote PTY and updates activity/byte counters.
func (s *AgentShell) Write(ctx context.Context, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	s.mu.Lock()
	if s.state != shellStateOpen || s.closing || s.closed {
		s.mu.Unlock()
		return ErrShellClosed
	}
	s.lastActivityAt = s.orch.now()
	s.bytesIn += int64(len(data))
	sbID := s.SandboxID
	ptyID := s.PTYID
	s.mu.Unlock()

	if err := s.provider.CheckRPCAllowed(sbID, sandboxdriver.MethodPTYWrite); err != nil {
		return err
	}
	cli := s.provider.Client()
	if cli == nil || !cli.Alive() {
		return remote.ErrDriverLost
	}
	_, err := cli.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
		SandboxID: sbID,
		PTYID:     ptyID,
		DataB64:   base64.StdEncoding.EncodeToString(data),
	})
	return err
}

// Resize validates terminal dimensions and resizes the remote PTY.
func (s *AgentShell) Resize(ctx context.Context, cols, rows int) error {
	if err := ValidateShellDimensions(cols, rows); err != nil {
		return err
	}
	s.mu.Lock()
	if s.state != shellStateOpen || s.closing || s.closed {
		s.mu.Unlock()
		return ErrShellClosed
	}
	sbID := s.SandboxID
	ptyID := s.PTYID
	s.mu.Unlock()

	if err := s.provider.CheckRPCAllowed(sbID, sandboxdriver.MethodPTYResize); err != nil {
		return err
	}
	cli := s.provider.Client()
	if cli == nil || !cli.Alive() {
		return remote.ErrDriverLost
	}
	_, err := cli.PTYResize(ctx, sandboxdriver.PTYResizeReq{
		SandboxID: sbID,
		PTYID:     ptyID,
		Cols:      cols,
		Rows:      rows,
	})
	return err
}

// Heartbeat renews the shell's daemon-owned TTL keep-awake lease.
func (s *AgentShell) Heartbeat() (KeepAliveLease, error) {
	s.mu.Lock()
	if s.state != shellStateOpen || s.closing || s.closed {
		s.mu.Unlock()
		return KeepAliveLease{}, ErrShellClosed
	}
	now := s.orch.now()
	s.leaseExpiresAt = now.Add(s.LeaseTTL)
	s.mu.Unlock()
	return s.orch.acquireInternalKeepAlive(s.AgentID, s.LeaseID, "shell:"+s.actor, s.LeaseTTL), nil
}

// Closed returns a channel closed once the shell PTY, snapshot, audit event, and lease release complete.
func (s *AgentShell) Closed() <-chan struct{} {
	return s.closedCh
}

// Close closes the remote PTY, captures a verified Zone 1 snapshot BEFORE releasing the
// keep-awake lease, records the shell.close audit event, and cleans up all tracking state.
func (s *AgentShell) Close(reason string) (snapshotID string, exitCode int, err error) {
	return s.closeWithOptions(reason, false)
}

func (s *AgentShell) closeWithOptions(reason string, skipSnapshot bool) (snapshotID string, exitCode int, err error) {
	if strings.TrimSpace(reason) == "" {
		reason = "client_close"
	}
	// If shell is still opening, cancel it non-blockingly and let OpenAgentShell unwind cleanly.
	if s.cancelIfOpening(reason) {
		return "", 0, ErrShellCancelled
	}

	s.closeOnce.Do(func() {
		s.mu.Lock()
		if s.state == shellStateClosed {
			s.mu.Unlock()
			return
		}
		s.state = shellStateClosing
		s.closing = true
		s.closeReason = reason
		unsub := s.unsubPTY
		s.unsubPTY = nil
		sbID := s.SandboxID
		remRef := s.RemoteRef
		ptyID := s.PTYID
		watchdogStarted := s.watchdogStarted
		s.mu.Unlock()

		// 1. Unsubscribe & close the remote PTY so no further writes occur during snapshot.
		if unsub != nil {
			unsub()
		}
		if ptyID != "" && s.provider.CheckRPCAllowed(sbID, sandboxdriver.MethodPTYClose) == nil {
			if cli := s.provider.Client(); cli != nil && cli.Alive() {
				closeCtx, cancel := context.WithTimeout(context.Background(), shellCloseTimeout)
				_, _ = cli.PTYClose(closeCtx, sandboxdriver.PTYCloseReq{
					SandboxID: sbID,
					PTYID:     ptyID,
				})
				cancel()
			}
		}

		// 2. Schedule an asynchronous coalesced Zone 1 snapshot BEFORE releasing the shell's
		// keep-awake lease! scheduleAsyncSnapshot acquires the "async-snapshot" keep-awake lease
		// synchronously so sleepIdleAgent can NEVER destroy the pod before verified coverage.
		var snapID string
		var snapErr error
		if !skipSnapshot && sbID != "" && s.orch.LiveRemoteSandboxID(s.AgentID) == sbID && s.orch.cfg.BundleStore != nil {
			if reason == "daemon_shutdown" {
				if fence, ok := s.orch.leader.Fence(); ok {
					if env, isRemote, eerr := s.orch.agentRemoteEnv(s.AgentID); eerr == nil && isRemote {
						snapCtx, snapCancel := context.WithTimeout(context.Background(), shellExecSnapshotTimeout)
						snap, serr := s.orch.snapshotRemoteWorkspace(snapCtx, fence, s.AgentID, env, "capturing shell close snapshot ("+reason+")")
						snapCancel()
						if serr == nil {
							snapID = snap.SnapshotID
						} else {
							snapErr = serr
							if agt, gerr := s.orch.cfg.Store.GetAgent(s.AgentID); gerr == nil {
								s.orch.markRemoteEnvSnapshotDegraded(fence, agt, env, sbID, remRef, serr, s.orch.now())
							}
						}
					}
				}
			} else {
				s.orch.scheduleAsyncSnapshot(s.AgentID, sbID, remRef, "capturing shell close snapshot ("+reason+")")
			}
		}

		// 3. Record shell.close audit event (metadata only — ZERO keystrokes or PTY output!).
		endNow := s.orch.now()
		s.mu.Lock()
		s.snapshotID = snapID
		s.snapshotErr = snapErr
		s.state = shellStateClosed
		s.closed = true
		ec := s.exitCode
		bytesIn := s.bytesIn
		bytesOut := s.bytesOut
		durMS := endNow.Sub(s.startedAt).Milliseconds()
		if durMS < 0 {
			durMS = 0
		}
		onExit := s.callbacks.OnExit
		s.mu.Unlock()

		auditPayload := map[string]any{
			"actor":           s.actor,
			"actor_principal": s.actorPrincipal,
			"shell_id":        s.ID,
			"argv":            redact.ScrubArgv(s.argv),
			"exit_code":       ec,
			"duration_ms":     durMS,
			"bytes_in":        bytesIn,
			"bytes_out":       bytesOut,
			"reason":          reason,
			"snapshot_id":     snapID,
		}
		if snapErr != nil {
			auditPayload["snapshot_error"] = redact.ScrubLogSecrets(snapErr.Error())
		}
		s.orch.recordAuditEvent(s.AgentID, "shell.close", auditPayload)

		// 4. ONLY NOW remove from activeShells and release the keep-awake lease!
		s.orch.mu.Lock()
		if m := s.orch.activeShells[s.AgentID]; m != nil {
			delete(m, s.ID)
			if len(m) == 0 {
				delete(s.orch.activeShells, s.AgentID)
			}
		}
		s.orch.mu.Unlock()
		s.orch.ReleaseKeepAlive(s.AgentID, s.LeaseID)

		// 5. Stop watchdog (only wait if watchdog was actually started), fire onExit, THEN signal closedCh.
		s.signalStopWatchdog()
		if watchdogStarted {
			<-s.watchdogDone
		}

		if onExit != nil {
			onExit(ec, reason, snapID, snapErr)
		}
		s.signalClosedCh()
		s.orch.Notify()
	})

	<-s.closedCh
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotID, s.exitCode, s.snapshotErr
}

// notifyActiveShellsTurnStarted delivers a non-blocking one-line warning to any open
// operator shells on agentID when a turn starts concurrently.
func (o *Orchestrator) notifyActiveShellsTurnStarted(agentID string) {
	o.mu.Lock()
	m := o.activeShells[strings.TrimSpace(agentID)]
	if len(m) == 0 {
		o.mu.Unlock()
		return
	}
	cbs := make([]func(string), 0, len(m))
	for _, sh := range m {
		if sh != nil && sh.callbacks.OnWarning != nil {
			cbs = append(cbs, sh.callbacks.OnWarning)
		}
	}
	o.mu.Unlock()
	for _, fn := range cbs {
		fn(turnStartedWarningMsg)
	}
}

// reapExpiredOrIdleShells asynchronously kicks teardown for any open shell whose TTL
// keep-awake lease has expired or whose idle duration exceeded ShellIdleTimeout (S2).
// It never blocks ReconcileOnce; each shell stays in o.activeShells until its verified
// Zone 1 snapshot completes, so sleepIdleAgent still never destroys unsnapshotted work.
func (o *Orchestrator) reapExpiredOrIdleShells(now time.Time) {
	type victim struct {
		sh     *AgentShell
		reason string
	}
	var victims []victim
	o.mu.Lock()
	for _, m := range o.activeShells {
		for _, sh := range m {
			if sh == nil {
				continue
			}
			if reason := sh.claimExpiredOrIdleReason(now); reason != "" {
				victims = append(victims, victim{sh: sh, reason: reason})
			}
		}
	}
	o.mu.Unlock()

	for _, v := range victims {
		o.wg.Add(1)
		go func(vic victim) {
			defer o.wg.Done()
			_, _, _ = vic.sh.Close(vic.reason)
		}(v)
	}
}

func (o *Orchestrator) cancelOpeningShellsForAgent(agentID, reason string) {
	aid := strings.TrimSpace(agentID)
	o.mu.Lock()
	m := o.activeShells[aid]
	shells := make([]*AgentShell, 0, len(m))
	for _, sh := range m {
		if sh != nil {
			shells = append(shells, sh)
		}
	}
	o.mu.Unlock()
	for _, sh := range shells {
		sh.cancelIfOpening(reason)
	}
}

func (o *Orchestrator) cancelAllOpeningShells(reason string) {
	o.mu.Lock()
	var shells []*AgentShell
	for _, m := range o.activeShells {
		for _, sh := range m {
			if sh != nil {
				shells = append(shells, sh)
			}
		}
	}
	o.mu.Unlock()
	for _, sh := range shells {
		sh.cancelIfOpening(reason)
	}
}

// closeShellsForAgent MUST NEVER be called while holding agentReconcileLock or o.mu (B1).
// Opening shells are marked cancelled without waiting; committed shells are closed and snapshotted.
func (o *Orchestrator) closeShellsForAgent(agentID, reason string, skipSnapshot bool) {
	aid := strings.TrimSpace(agentID)
	o.mu.Lock()
	m := o.activeShells[aid]
	shells := make([]*AgentShell, 0, len(m))
	for _, sh := range m {
		if sh != nil {
			shells = append(shells, sh)
		}
	}
	o.mu.Unlock()
	for _, sh := range shells {
		if sh.cancelIfOpening(reason) {
			continue
		}
		_, _, _ = sh.closeWithOptions(reason, skipSnapshot)
	}
}

func (o *Orchestrator) closeAllShells(reason string) {
	o.mu.Lock()
	var shells []*AgentShell
	for _, m := range o.activeShells {
		for _, sh := range m {
			if sh != nil {
				shells = append(shells, sh)
			}
		}
	}
	o.mu.Unlock()
	for _, sh := range shells {
		if sh.cancelIfOpening(reason) {
			continue
		}
		_, _, _ = sh.Close(reason)
	}
}

// snapshotRemoteWorkspace captures and cryptographically verifies a Zone 1 snapshot of a
// live remote workspace, persists last_snapshot_id, and updates lifecycle phase accurately
// without falsely marking an idle agent as active.
func (o *Orchestrator) snapshotRemoteWorkspace(
	ctx context.Context,
	fence store.LeaderFence,
	agentID string,
	env store.Environment,
	detail string,
) (workspace.Snapshot, error) {
	if o.cfg.BundleStore == nil {
		return workspace.Snapshot{}, fmt.Errorf("BundleStore is not configured")
	}
	checkEnv := env
	if o.cfg.Store != nil {
		if latestEnv, lerr := o.cfg.Store.GetAgentEnvironment(agentID); lerr == nil && latestEnv.ID == env.ID {
			checkEnv = latestEnv
		}
	}
	if o.envHasUntrustedSleepMarker(checkEnv) {
		return workspace.Snapshot{}, fmt.Errorf("refusing to snapshot environment %q carrying untrusted sleep marker", checkEnv.ID)
	}
	curState := store.AgentStateIdleWarm
	if o.isInFlight(agentID) {
		curState = store.AgentStateActive
	}
	if strings.TrimSpace(detail) == "" {
		detail = "capturing workspace snapshot"
	}
	o.emitLifecyclePhase(agentID, PhaseSnapshotting, detail, curState, "snapshotting", env.LastSnapshotID)
	if o.cfg.RemoteSnapshotHook != nil {
		if err := o.cfg.RemoteSnapshotHook(ctx, agentID, env.WorkspaceID); err != nil {
			return workspace.Snapshot{}, err
		}
	}
	snap, err := o.cfg.BundleStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: env.WorkspaceID,
		Fence:       workspace.FromLeaderFence(fence),
	})
	if err != nil {
		return workspace.Snapshot{}, err
	}
	if strings.TrimSpace(snap.SnapshotID) == "" || strings.TrimSpace(snap.TreeOID) == "" {
		return workspace.Snapshot{}, fmt.Errorf("snapshot returned empty snapshot_id or tree_oid")
	}
	if verr := o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, snap.SnapshotID); verr != nil {
		return workspace.Snapshot{}, fmt.Errorf("verify snapshot %q in Zone 1 store: %w", snap.SnapshotID, verr)
	}
	if err := o.cfg.Store.UpdateEnvironmentLastSnapshot(fence, env.ID, snap.SnapshotID, o.now()); err != nil {
		o.checkLeaseLost(err)
		return workspace.Snapshot{}, fmt.Errorf("persist last_snapshot_id %q: %w", snap.SnapshotID, err)
	}
	o.mu.Lock()
	if live, ok := o.remoteSandboxes[agentID]; ok && live != nil {
		live.lastSnapshotID = snap.SnapshotID
	}
	o.mu.Unlock()

	if o.isInFlight(agentID) {
		o.emitLifecyclePhase(agentID, PhaseActive, "workspace snapshot verified", store.AgentStateActive, "running", snap.SnapshotID)
	} else {
		o.emitLifecyclePhase(agentID, PhaseIdleWarm, "workspace snapshot verified", store.AgentStateIdleWarm, "running", snap.SnapshotID)
	}
	return snap, nil
}
