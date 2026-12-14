package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
)

const (
	DefaultAgentHoldTTLSeconds = 30
	MaxAgentHoldTTLSeconds     = 300
	DefaultHoldChildGrace      = 5 * time.Second
)

// ErrHoldUnsupported is returned when `yoke agents open` is requested for an agent
// that is not a local claude-code agent (e.g. remote sandbox or yoke-native) or
// across mismatched PID namespaces.
var ErrHoldUnsupported = errors.New("agents open only supports local claude-code agents")

// AcquireHoldRequest requests an exclusive daemon-owned hold on a local claude-code agent.
type AcquireHoldRequest struct {
	AgentID          string `json:"agent_id,omitempty"`
	WrapperPID       int    `json:"wrapper_pid,omitempty"`
	WrapperStartTime uint64 `json:"wrapper_start_time,omitempty"`
	PIDNSInode       string `json:"pid_ns_inode,omitempty"`
	TTLSeconds       int    `json:"ttl_seconds,omitempty"`
}

// AcquireHoldResult returns the acquired hold metadata plus whether claude should
// launch with `--resume` (existing session) or `--session-id` (brand-new session).
type AcquireHoldResult struct {
	store.AgentHold
	Resume bool `json:"resume"`
}

func (o *Orchestrator) currentPIDNamespace() string {
	if o.cfg.PIDNamespace != nil {
		return strings.TrimSpace(o.cfg.PIDNamespace())
	}
	return CurrentPIDNamespace()
}

func (o *Orchestrator) procAlive(pid int, expectedStartTime uint64) bool {
	if o.cfg.ProcAlive != nil {
		return o.cfg.ProcAlive(pid, expectedStartTime)
	}
	return defaultHoldProcAlive(pid, expectedStartTime)
}

func (o *Orchestrator) sessionProcAlive(nativeSessionID string) bool {
	if o.cfg.SessionProcAlive != nil {
		return o.cfg.SessionProcAlive(nativeSessionID)
	}
	return defaultClaudeSessionProcAlive(nativeSessionID)
}

func (o *Orchestrator) holdChildGrace() time.Duration {
	if o.cfg.HoldChildGrace > 0 {
		return o.cfg.HoldChildGrace
	}
	return DefaultHoldChildGrace
}

// AcquireAgentHold stops the agent's headless worker cleanly, persists an exclusive
// daemon-owned hold in daemon.db, and returns native_session_id and workdir.
// It refuses remote agents, non-claude-code agents (pointing to `yoke attach <id>`),
// cross-PID-namespace wrappers, already-held agents, and agents with an active turn
// ("agent busy, retry") without interrupting or waiting.
func (o *Orchestrator) AcquireAgentHold(ctx context.Context, req AcquireHoldRequest) (AcquireHoldResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	agentID := strings.TrimSpace(req.AgentID)
	if agentID == "" {
		return AcquireHoldResult{}, fmt.Errorf("agent_id is required")
	}
	daemonNS := o.currentPIDNamespace()
	reqNS := strings.TrimSpace(req.PIDNSInode)
	if reqNS != "" && daemonNS != "" && reqNS != daemonNS {
		return AcquireHoldResult{}, fmt.Errorf("wrapper PID namespace %q differs from daemon PID namespace %q; `yoke agents open` requires the same PID namespace for safe liveness checks: %w", reqNS, daemonNS, ErrHoldUnsupported)
	}

	fence, ok := o.leader.Fence()
	if !ok {
		return AcquireHoldResult{}, store.ErrLeaseLost
	}

	agentMu := o.agentReconcileLock(agentID)
	agentMu.Lock()
	defer agentMu.Unlock()

	detail, err := o.cfg.Store.GetAgentDetail(agentID)
	if err != nil {
		return AcquireHoldResult{}, err
	}
	agt := detail.Agent
	if agt.State == store.AgentStateRetired {
		return AcquireHoldResult{}, fmt.Errorf("agent %q is retired: %w", agt.ID, store.ErrConflict)
	}
	if detail.Environment != nil && detail.Environment.Kind == store.EnvKindRemoteSandbox {
		return AcquireHoldResult{}, fmt.Errorf("agent %s is a remote agent; use `yoke attach %s` instead: %w", agt.ID, agt.ID, ErrHoldUnsupported)
	}
	if canonicalHarnessName(agt.Harness) != "claude-code" {
		return AcquireHoldResult{}, fmt.Errorf("agent %s uses harness %q; use `yoke attach %s` instead: %w", agt.ID, agt.Harness, agt.ID, ErrHoldUnsupported)
	}
	if agt.State == store.AgentStateHeld || detail.Hold != nil {
		return AcquireHoldResult{}, fmt.Errorf("agent %s: %w", agt.ID, store.ErrAgentAlreadyHeld)
	}

	// Atomically check busy / held under o.mu and reserve o.held[agt.ID] BEFORE stopping
	// the headless worker so ReconcileOnce cannot start a turn concurrently.
	o.mu.Lock()
	if _, rw := o.rewinding[agt.ID]; rw {
		o.mu.Unlock()
		return AcquireHoldResult{}, fmt.Errorf("agent %s is rewinding: %w", agt.ID, ErrRewindActive)
	}
	if _, busy := o.inFlight[agt.ID]; busy || agt.State == store.AgentStateActive {
		o.mu.Unlock()
		return AcquireHoldResult{}, fmt.Errorf("agent %s: %w", agt.ID, store.ErrAgentBusy)
	}
	if _, alreadyHeld := o.held[agt.ID]; alreadyHeld {
		o.mu.Unlock()
		return AcquireHoldResult{}, fmt.Errorf("agent %s: %w", agt.ID, store.ErrAgentAlreadyHeld)
	}
	o.held[agt.ID] = struct{}{}
	o.mu.Unlock()

	committed := false
	defer func() {
		if !committed {
			o.mu.Lock()
			delete(o.held, agt.ID)
			o.mu.Unlock()
		}
	}()

	// Stop the agent's headless worker cleanly so two writers never run on the same Claude session.
	if adp, aerr := o.cfg.Driver.AdapterFor(agt.Harness); aerr == nil {
		if serr := adp.Sleep(ctx, agt.ID); serr != nil && !errors.Is(serr, adapter.ErrNotAwake) {
			return AcquireHoldResult{}, fmt.Errorf("stop headless worker before hold: %w", serr)
		}
	}
	o.clearAwake(agt.ID)
	o.cancelAutoRetrySchedule(agt.ID)
	o.notifySessionEnded(agt.ActiveSessionID)

	workDir, err := o.cfg.Driver.ResolveWorkDir(agt)
	if err != nil {
		return AcquireHoldResult{}, fmt.Errorf("resolve workdir for agent %s: %w", agt.ID, err)
	}

	nativeSID := ""
	if activeSess, hasActive, _ := o.cfg.Store.GetActiveAgentSession(agt.ID); hasActive {
		nativeSID = strings.TrimSpace(activeSess.NativeSessionID)
	}
	if nativeSID == "" {
		if sessions, serr := o.cfg.Store.ListAgentSessions(agt.ID, 1); serr == nil && len(sessions) > 0 {
			nativeSID = strings.TrimSpace(sessions[0].NativeSessionID)
		}
	}
	if nativeSID == "" && detail.Process != nil {
		nativeSID = strings.TrimSpace(detail.Process.NativeSessionID)
	}

	now := o.now()
	resume := nativeSID != ""
	if nativeSID == "" {
		nativeSID = uuid.NewString()
		if _, serr := o.cfg.Store.EnsureAgentSessionNativeRef(fence, agt.ID, agt.Harness, nativeSID, now); serr != nil {
			o.checkLeaseLost(serr)
			return AcquireHoldResult{}, fmt.Errorf("initialize session native ref for hold: %w", serr)
		}
	} else if _, uerr := uuid.Parse(nativeSID); uerr != nil {
		return AcquireHoldResult{}, fmt.Errorf("invalid native_session_id %q for agent %s (expected UUID): %w", nativeSID, agt.ID, store.ErrConflict)
	}

	ttlSec := req.TTLSeconds
	if ttlSec <= 0 {
		ttlSec = DefaultAgentHoldTTLSeconds
	}
	if ttlSec > MaxAgentHoldTTLSeconds {
		ttlSec = MaxAgentHoldTTLSeconds
	}

	wrapperStart := req.WrapperStartTime
	if req.WrapperPID > 0 && wrapperStart == 0 {
		if st, serr := ReadProcStartTime(req.WrapperPID); serr == nil {
			wrapperStart = st
		}
	}
	nsToStore := reqNS
	if nsToStore == "" {
		nsToStore = daemonNS
	}

	persisted, err := o.cfg.Store.AcquireAgentHold(fence, store.AgentHold{
		AgentID:          agt.ID,
		HoldID:           "hld_" + uuid.NewString(),
		WrapperPID:       req.WrapperPID,
		WrapperStartTime: wrapperStart,
		PIDNSInode:       nsToStore,
		NativeSessionID:  nativeSID,
		WorkDir:          workDir,
		TTLSeconds:       ttlSec,
	}, now)
	if err != nil {
		o.checkLeaseLost(err)
		return AcquireHoldResult{}, err
	}
	committed = true
	o.emitLifecyclePhase(agt.ID, PhaseHeld, "agent held by interactive user session", store.AgentStateHeld, "", "")
	return AcquireHoldResult{
		AgentHold: persisted,
		Resume:    resume,
	}, nil
}

// HeartbeatAgentHold updates the hold's heartbeat timestamp (and optionally records child_pid
// and child_start_time) under the active leader fence. holdID is strictly required.
func (o *Orchestrator) HeartbeatAgentHold(_ context.Context, agentID, holdID string, childPID int, childStartTime uint64) (store.AgentHold, error) {
	fence, ok := o.leader.Fence()
	if !ok {
		return store.AgentHold{}, store.ErrLeaseLost
	}
	if childPID > 0 && childStartTime == 0 {
		if st, serr := ReadProcStartTime(childPID); serr == nil {
			childStartTime = st
		}
	}
	h, err := o.cfg.Store.HeartbeatAgentHold(fence, strings.TrimSpace(agentID), strings.TrimSpace(holdID), childPID, childStartTime, o.now())
	if err != nil {
		o.checkLeaseLost(err)
		return store.AgentHold{}, err
	}
	return h, nil
}

// ReleaseAgentHold releases an active hold, records the single "held by user from T1 to T2"
// event, and wakes the agent normally if its inbox is non-empty.
// holdID is strictly required unless force is true; even with force=true, release is refused
// with store.ErrAgentHeld if the recorded claude process (or live session process) is still alive.
func (o *Orchestrator) ReleaseAgentHold(_ context.Context, agentID, holdID string, force bool) (store.AgentHold, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return store.AgentHold{}, fmt.Errorf("agent_id is required")
	}
	hid := strings.TrimSpace(holdID)
	if hid == "" && !force {
		return store.AgentHold{}, fmt.Errorf("release hold for agent %q: %w", aid, store.ErrHoldTokenRequired)
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return store.AgentHold{}, store.ErrLeaseLost
	}
	agentMu := o.agentReconcileLock(aid)
	agentMu.Lock()
	defer agentMu.Unlock()

	if hid == "" && force {
		cur, gerr := o.cfg.Store.GetAgentHold(aid)
		if gerr != nil {
			return store.AgentHold{}, gerr
		}
		if o.isHoldChildOrSessionAlive(cur) {
			return store.AgentHold{}, fmt.Errorf("cannot force-release hold on agent %s while claude process is alive: %w", aid, store.ErrAgentHeld)
		}
		hid = cur.HoldID
	}
	return o.releaseHoldWithFence(fence, aid, hid, o.now())
}

func (o *Orchestrator) isHoldChildOrSessionAlive(h store.AgentHold) bool {
	if h.ChildPID > 0 {
		return o.procAlive(h.ChildPID, h.ChildStartTime)
	}
	return o.sessionProcAlive(h.NativeSessionID)
}

func (o *Orchestrator) shouldReleaseHold(h store.AgentHold, now time.Time) bool {
	ttl := time.Duration(h.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = DefaultAgentHoldTTLSeconds * time.Second
	}
	if h.ChildPID > 0 {
		hbAt, ok := parseHoldTime(h.HeartbeatAt)
		if ok && now.Before(hbAt.Add(ttl)) {
			return false
		}
		return !o.procAlive(h.ChildPID, h.ChildStartTime)
	}
	// child_pid == 0: never release while a live claude process for this session exists.
	if o.sessionProcAlive(h.NativeSessionID) {
		return false
	}
	// If wrapper already died without registering child_pid (and no claude process exists), release.
	if h.WrapperPID <= 0 || !o.procAlive(h.WrapperPID, h.WrapperStartTime) {
		return true
	}
	// Wrapper is alive, but must register child_pid within the short startup grace period.
	grace := o.holdChildGrace()
	if ttl < grace {
		grace = ttl
	}
	heldAt, heldOK := parseHoldTime(h.HeldAt)
	if !heldOK {
		return true
	}
	return !now.Before(heldAt.Add(grace))
}

func (o *Orchestrator) releaseHoldWithFence(fence store.LeaderFence, agentID, holdID string, now time.Time) (store.AgentHold, error) {
	released, hasQueued, err := o.cfg.Store.ReleaseAgentHold(fence, agentID, holdID, now)
	if err != nil {
		o.checkLeaseLost(err)
		return store.AgentHold{}, err
	}
	o.mu.Lock()
	delete(o.held, agentID)
	o.mu.Unlock()

	if o.cfg.EventSink != nil {
		nowStr := now.UTC().Format(tsLayout)
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now.UTC(),
			Layer:         adapter.LayerLifecycle,
			Type:          "agent.hold_released",
			AgentID:       agentID,
			Trusted:       true,
			Payload: map[string]any{
				"held_at":     released.HeldAt,
				"released_at": nowStr,
				"summary":     fmt.Sprintf("held by user from %s to %s", released.HeldAt, nowStr),
			},
		})
	}
	o.emitLifecyclePhase(agentID, PhaseSleeping, "agent hold released", store.AgentStateSleeping, "", "")
	if hasQueued {
		o.Notify()
	}
	return released, nil
}

func parseHoldTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(tsLayout, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// reconcileAgentHolds syncs in-memory held tracking from persisted daemon.db rows (surviving
// daemon restarts) and recovers expired holds whose child claude PID is no longer alive.
// If heartbeats stopped while child_pid (with matching starttime) or a matching claude session
// process is still alive, the hold is KEPT so two writers never run on the same Claude session.
func (o *Orchestrator) reconcileAgentHolds(fence store.LeaderFence, now time.Time) error {
	holds, err := o.cfg.Store.ListAgentHolds()
	if err != nil {
		return err
	}
	o.mu.Lock()
	for _, h := range holds {
		o.held[h.AgentID] = struct{}{}
	}
	o.mu.Unlock()

	for _, h := range holds {
		if !o.shouldReleaseHold(h, now) {
			continue
		}
		agentMu := o.agentReconcileLock(h.AgentID)
		agentMu.Lock()
		// Re-read inside per-agent lock in case a concurrent heartbeat/registration just arrived.
		cur, gerr := o.cfg.Store.GetAgentHold(h.AgentID)
		if gerr == nil && cur.HoldID == h.HoldID && o.shouldReleaseHold(cur, now) {
			if _, rerr := o.releaseHoldWithFence(fence, cur.AgentID, cur.HoldID, now); rerr != nil {
				agentMu.Unlock()
				if errors.Is(rerr, store.ErrLeaseLost) {
					return rerr
				}
				continue
			}
		}
		agentMu.Unlock()
	}
	return nil
}

func (o *Orchestrator) isHeld(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.held[id]
	return ok
}

func (o *Orchestrator) checkNotHeld(agentID string, currentState store.AgentState) error {
	if o.isHeld(agentID) || currentState == store.AgentStateHeld {
		return fmt.Errorf("agent %s: %w", agentID, store.ErrAgentHeld)
	}
	if _, herr := o.cfg.Store.GetAgentHold(agentID); herr == nil {
		return fmt.Errorf("agent %s: %w", agentID, store.ErrAgentHeld)
	}
	return nil
}
