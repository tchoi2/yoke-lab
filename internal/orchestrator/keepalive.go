package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/store"
)

const (
	DefaultKeepAliveTTLSeconds = 60
	MinKeepAliveTTLSeconds     = 10
	MaxKeepAliveTTLSeconds     = 300
)

// KeepAliveLease is a daemon-owned TTL heartbeat lease that pauses idle sleep while an
// interactive client (attach --keep-awake, shell PTY, etc.) is actively heartbeating.
// Because it is strictly TTL-bounded (not a bare refcount), a crashed client can never
// pin a sandbox awake forever.
type KeepAliveLease struct {
	AgentID    string `json:"agent_id"`
	LeaseID    string `json:"lease_id"`
	Owner      string `json:"owner,omitempty"`
	TTLSeconds int    `json:"ttl_seconds"`
	RenewedAt  string `json:"renewed_at"`
	ExpiresAt  string `json:"expires_at"`
}

type keepAliveEntry struct {
	lease     KeepAliveLease
	expiresAt time.Time
}

// AcquireOrRenewKeepAlive acquires a new TTL keep-awake lease (when leaseID is empty)
// or renews an existing lease for agentID.
func (o *Orchestrator) AcquireOrRenewKeepAlive(agentID, leaseID, owner string, ttlSeconds int) (KeepAliveLease, error) {
	agt, err := o.nonRetiredAgent(agentID)
	if err != nil {
		return KeepAliveLease{}, err
	}
	if o.isLocalRecoveryPending(agt.ID) {
		return KeepAliveLease{}, fmt.Errorf("agent %q cannot acquire keepalive while local crash recovery is in progress: %w", agt.ID, ErrCrashRecoveryInProgress)
	}
	if ttlSeconds <= 0 {
		ttlSeconds = DefaultKeepAliveTTLSeconds
	}
	if ttlSeconds < MinKeepAliveTTLSeconds {
		ttlSeconds = MinKeepAliveTTLSeconds
	}
	if ttlSeconds > MaxKeepAliveTTLSeconds {
		ttlSeconds = MaxKeepAliveTTLSeconds
	}
	lid := strings.TrimSpace(leaseID)
	if lid == "" {
		lid = "kal_" + uuid.NewString()
	}
	own := strings.TrimSpace(owner)
	if own == "" {
		own = "attach"
	}
	now := o.now()
	exp := now.Add(time.Duration(ttlSeconds) * time.Second)
	lease := KeepAliveLease{
		AgentID:    agt.ID,
		LeaseID:    lid,
		Owner:      own,
		TTLSeconds: ttlSeconds,
		RenewedAt:  now.Format(tsLayout),
		ExpiresAt:  exp.Format(tsLayout),
	}

	o.mu.Lock()
	if o.keepAliveLeases == nil {
		o.keepAliveLeases = make(map[string]map[string]keepAliveEntry)
	}
	m := o.keepAliveLeases[agt.ID]
	if m == nil {
		m = make(map[string]keepAliveEntry)
		o.keepAliveLeases[agt.ID] = m
	}
	// Prune any already-expired leases for this agent on write.
	for k, e := range m {
		if !e.expiresAt.After(now) {
			delete(m, k)
		}
	}
	m[lid] = keepAliveEntry{lease: lease, expiresAt: exp}
	o.mu.Unlock()
	return lease, nil
}

// ReleaseKeepAlive removes a keep-awake lease for agentID and pokes the reconciler
// so an idle agent past its idle_timeout can sleep cleanly.
func (o *Orchestrator) ReleaseKeepAlive(agentID, leaseID string) bool {
	aid := strings.TrimSpace(agentID)
	lid := strings.TrimSpace(leaseID)
	if aid == "" || lid == "" {
		return false
	}
	o.mu.Lock()
	m := o.keepAliveLeases[aid]
	_, existed := m[lid]
	if existed {
		delete(m, lid)
		if len(m) == 0 {
			delete(o.keepAliveLeases, aid)
		}
	}
	o.mu.Unlock()
	if existed {
		o.Notify()
	}
	return existed
}

// HasActiveKeepAlive reports whether agentID currently holds at least one non-expired
// TTL keep-awake lease at time now, pruning any expired leases.
func (o *Orchestrator) HasActiveKeepAlive(agentID string, now time.Time) bool {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return false
	}
	if now.IsZero() {
		now = o.now()
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	m := o.keepAliveLeases[aid]
	if len(m) == 0 {
		return false
	}
	for k, e := range m {
		if !e.expiresAt.After(now) {
			delete(m, k)
		}
	}
	if len(m) == 0 {
		delete(o.keepAliveLeases, aid)
		return false
	}
	return true
}

// ActiveKeepAliveCount returns the number of currently active (non-expired) keep-awake leases for agentID.
func (o *Orchestrator) ActiveKeepAliveCount(agentID string) int {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return 0
	}
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	m := o.keepAliveLeases[aid]
	if len(m) == 0 {
		return 0
	}
	for k, e := range m {
		if !e.expiresAt.After(now) {
			delete(m, k)
		}
	}
	if len(m) == 0 {
		delete(o.keepAliveLeases, aid)
		return 0
	}
	return len(m)
}

func (o *Orchestrator) clearKeepAlives(agentID string) {
	o.mu.Lock()
	delete(o.keepAliveLeases, strings.TrimSpace(agentID))
	o.mu.Unlock()
}

const minInternalKeepAliveTTL = 50 * time.Millisecond

// acquireInternalKeepAlive acquires or renews a daemon-owned TTL keep-awake lease for
// internal subsystems (e.g. exec and interactive shell PTY). Unlike the public HTTP
// /keepalive endpoint, internal leases allow sub-10s TTLs for tests and short shell TTLs
// while still enforcing the upper MaxKeepAliveTTLSeconds ceiling.
func (o *Orchestrator) acquireInternalKeepAlive(agentID, leaseID, owner string, ttl time.Duration) KeepAliveLease {
	aid := strings.TrimSpace(agentID)
	lid := strings.TrimSpace(leaseID)
	if lid == "" {
		lid = "kal_" + uuid.NewString()
	}
	own := strings.TrimSpace(owner)
	if own == "" {
		own = "shell"
	}
	if ttl <= 0 {
		ttl = DefaultShellLeaseTTL
	}
	if ttl < minInternalKeepAliveTTL {
		ttl = minInternalKeepAliveTTL
	}
	maxTTL := time.Duration(MaxKeepAliveTTLSeconds) * time.Second
	if ttl > maxTTL {
		ttl = maxTTL
	}
	now := o.now()
	exp := now.Add(ttl)
	ttlSec := int((ttl + time.Second - 1) / time.Second)
	if ttlSec < 1 {
		ttlSec = 1
	}
	lease := KeepAliveLease{
		AgentID:    aid,
		LeaseID:    lid,
		Owner:      own,
		TTLSeconds: ttlSec,
		RenewedAt:  now.Format(tsLayout),
		ExpiresAt:  exp.Format(tsLayout),
	}

	o.mu.Lock()
	if o.keepAliveLeases == nil {
		o.keepAliveLeases = make(map[string]map[string]keepAliveEntry)
	}
	m := o.keepAliveLeases[aid]
	if m == nil {
		m = make(map[string]keepAliveEntry)
		o.keepAliveLeases[aid] = m
	}
	for k, e := range m {
		if !e.expiresAt.After(now) {
			delete(m, k)
		}
	}
	m[lid] = keepAliveEntry{lease: lease, expiresAt: exp}
	o.mu.Unlock()
	return lease
}

// PrewarmResult reports the status of a daemon-owned PrewarmRemoteAgent call.
type PrewarmResult struct {
	AgentID string              `json:"agent_id"`
	Status  string              `json:"status"` // "prewarming" | "ready" | "active"
	Phase   AgentLifecyclePhase `json:"phase"`
}

// PrewarmRemoteAgent asynchronously boots and hydrates/rehydrates a managed remote agent's
// sandbox strictly under the daemon's active leader fence and per-agent reconcile lock
// (warm-on-open for `yoke --remote`). The CLI/TUI never talks to a sandbox driver directly.
func (o *Orchestrator) PrewarmRemoteAgent(ctx context.Context, agentID string) (PrewarmResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return PrewarmResult{}, store.ErrLeaseLost
	}
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return PrewarmResult{}, fmt.Errorf("agent_id is required")
	}
	detail, err := o.cfg.Store.GetAgentDetail(aid)
	if err != nil {
		return PrewarmResult{}, err
	}
	agt := detail.Agent
	if agt.State == store.AgentStateRetired {
		return PrewarmResult{}, fmt.Errorf("agent %q is retired: %w", agt.ID, store.ErrConflict)
	}
	if err := o.checkNotHeld(agt.ID, agt.State); err != nil {
		return PrewarmResult{}, err
	}
	// M6: refuse prewarm on agents parked in fail-fast launch_failed state so repeated
	// POST /prewarm calls can never trigger a sandbox create storm (returns 409 Conflict).
	if agt.Blocked && agt.BlockedKind == "launch_failed" {
		detailErr := ""
		if detail.Environment != nil {
			detailErr = strings.TrimSpace(detail.Environment.LastError)
		}
		if detailErr != "" {
			return PrewarmResult{}, fmt.Errorf("agent %q is blocked (launch_failed): %s: %w", agt.ID, detailErr, store.ErrConflict)
		}
		return PrewarmResult{}, fmt.Errorf("agent %q is blocked (launch_failed): %w", agt.ID, store.ErrConflict)
	}
	if o.isLocalRecoveryPending(agt.ID) {
		return PrewarmResult{}, fmt.Errorf("agent %q cannot prewarm while local crash recovery is in progress: %w", agt.ID, ErrCrashRecoveryInProgress)
	}
	if o.isRewinding(agt.ID) {
		return PrewarmResult{}, fmt.Errorf("agent %q rewind is in progress: %w", agt.ID, ErrRewindActive)
	}
	if o.isInFlight(agt.ID) || agt.State == store.AgentStateActive {
		return PrewarmResult{AgentID: agt.ID, Status: "active", Phase: PhaseActive}, nil
	}
	if detail.Environment == nil || detail.Environment.Kind != store.EnvKindRemoteSandbox {
		o.emitLifecyclePhase(agt.ID, PhaseReady, "local agent ready", agt.State, "", "")
		return PrewarmResult{AgentID: agt.ID, Status: "ready", Phase: PhaseReady}, nil
	}

	o.mu.Lock()
	if _, rw := o.rewinding[agt.ID]; rw {
		o.mu.Unlock()
		return PrewarmResult{}, fmt.Errorf("agent %q rewind is in progress: %w", agt.ID, ErrRewindActive)
	}
	if live, hasLive := o.remoteSandboxes[agt.ID]; hasLive && live != nil && live.hydrated && !live.suspended {
		snapID := live.lastSnapshotID
		o.mu.Unlock()
		o.emitLifecyclePhase(agt.ID, PhaseReady, "remote sandbox already warm", agt.State, "running", snapID)
		return PrewarmResult{AgentID: agt.ID, Status: "ready", Phase: PhaseReady}, nil
	}
	if _, already := o.prewarming[agt.ID]; already {
		o.mu.Unlock()
		return PrewarmResult{AgentID: agt.ID, Status: "prewarming", Phase: o.CurrentLifecyclePhase(agt.ID)}, nil
	}
	if o.prewarming == nil {
		o.prewarming = make(map[string]struct{})
	}
	o.prewarming[agt.ID] = struct{}{}
	runCtx := o.ctx
	o.mu.Unlock()

	adp, _ := o.cfg.Driver.AdapterFor(agt.Harness)
	env := *detail.Environment

	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		defer func() {
			o.mu.Lock()
			delete(o.prewarming, agt.ID)
			o.mu.Unlock()
		}()
		curFence := fence
		if f, ok := o.leader.Fence(); ok {
			curFence = f
		}
		if o.isLocalRecoveryPending(agt.ID) {
			return
		}
		if o.isRewinding(agt.ID) {
			return
		}
		lr, err := o.ensureRemoteSandboxForTurn(runCtx, curFence, agt, adp, env)
		if err != nil {
			o.recordRootPolicyLaunchBlock(curFence, agt, err)
			if runCtx.Err() == nil {
				o.emitLifecyclePhase(agt.ID, PhaseError, err.Error(), agt.State, "error", env.LastSnapshotID)
			}
			return
		}
		// Transition sleeping agent to idle_warm with configured idle timeout so it stays warm
		// while the user composes their first prompt and sleeps cleanly after idle_timeout if unused.
		// M6: hold per-agent reconcile lock across BOTH the isInFlight/DB check and TransitionAgentState
		// so a concurrent turn starting right now can never have active overwritten by idle_warm.
		agentMu := o.agentReconcileLock(agt.ID)
		agentMu.Lock()
		defer agentMu.Unlock()

		if f, ok := o.leader.Fence(); ok {
			curFence = f
		}
		if o.isInFlight(agt.ID) || o.isHeld(agt.ID) || o.isRewinding(agt.ID) {
			return
		}
		latest, gerr := o.cfg.Store.GetAgent(agt.ID)
		if gerr != nil || latest.State != store.AgentStateSleeping || (latest.Blocked && latest.BlockedKind == "launch_failed") {
			return
		}
		now := o.now()
		idleUntilStr := ""
		if grace, sched := o.remoteIdleGrace(); sched {
			idleUntil := now.Add(grace)
			idleUntilStr = idleUntil.Format(tsLayout)
			_ = o.cfg.Store.ScheduleWakeTimer(curFence, agt.ID, "idle_sleep", "idle_sleep:"+agt.ID, "{}", idleUntil, now)
		}
		if terr := o.cfg.Store.TransitionAgentState(curFence, agt.ID, store.AgentStateIdleWarm, idleUntilStr, nil, now); terr == nil {
			snapID := ""
			o.mu.Lock()
			if lr != nil {
				snapID = lr.lastSnapshotID
			}
			o.mu.Unlock()
			o.emitLifecyclePhase(agt.ID, PhaseIdleWarm, "remote sandbox warm and ready", store.AgentStateIdleWarm, "running", snapID)
		}
	}()

	return PrewarmResult{AgentID: agt.ID, Status: "prewarming", Phase: PhaseBooting}, nil
}
