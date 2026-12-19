package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// snapshotFailedPayload is the subset of the snapshot_failed blocked payload that
// driver-lost recovery inspects.
type snapshotFailedPayload struct {
	Kind      string `json:"kind"`
	Transient bool   `json:"transient"`
	Cause     string `json:"cause"`
	Driver    string `json:"driver"`
	TaskID    string `json:"task_id"`
	Error     string `json:"error"`
}

func parseSnapshotFailedPayload(raw string) snapshotFailedPayload {
	var p snapshotFailedPayload
	if strings.TrimSpace(raw) == "" {
		return p
	}
	_ = json.Unmarshal([]byte(raw), &p)
	return p
}

// isSnapshotDriverLostError reports whether err wraps the typed driver-loss sentinel.
// It deliberately never inspects error text: snapshot errors embed workspace paths the
// agent controls, so a text match could be forged with a crafted file name.
func isSnapshotDriverLostError(err error) bool {
	return err != nil && errors.Is(err, sandboxdriver.ErrDriverLost)
}

// envDegradedByDriverLoss reports whether env is degraded specifically because the
// driver process was lost, using the typed reason persisted alongside the state (never
// the free-text last_error). Every other degraded cause stays fail-closed.
func (o *Orchestrator) envDegradedByDriverLoss(env store.Environment) bool {
	if env.State != "degraded" || env.ID == "" {
		return false
	}
	reason, err := o.cfg.Store.GetEnvironmentDegradedReason(env.ID)
	return err == nil && reason == store.EnvDegradedReasonDriverLost
}

// degradeEnvBinding writes the degraded binding and, when driverLost, the typed driver-lost
// reason in the same transaction so no reader sees the degraded env without its reason.
func (o *Orchestrator) degradeEnvBinding(fence store.LeaderFence, envID, sandboxID, remoteRef, detail string, driverLost bool, now time.Time) {
	reason := ""
	if driverLost {
		reason = store.EnvDegradedReasonDriverLost
	}
	if err := o.cfg.Store.UpdateEnvironmentBindingReasonFenced(fence, envID, sandboxID, remoteRef, "degraded", detail, reason, now); err != nil {
		o.checkLeaseLost(err)
	}
}

// remoteDriverHealthy reports whether the named driver's provider is currently connected
// and healthy.
func (o *Orchestrator) remoteDriverHealthy(driverName string) bool {
	entry, ok := o.remoteDrivers[strings.TrimSpace(driverName)]
	if !ok || entry == nil || entry.cfg.Provider == nil {
		return false
	}
	return entry.cfg.Provider.Healthy()
}

// envKeepsDriverLost reports whether a NEW degraded write that is not itself a typed driver
// loss should keep the env's existing driver-lost reason: only while the reason is recorded
// (read live: the env value a caller holds may predate the degrade) AND the driver is still
// not healthy. Once the provider is healthy again a different failure is a genuine degraded
// cause, so the sticky reason is dropped and the env fails closed.
func (o *Orchestrator) envKeepsDriverLost(env store.Environment) bool {
	if env.ID == "" || o.remoteDriverHealthy(env.DriverName) {
		return false
	}
	reason, err := o.cfg.Store.GetEnvironmentDegradedReason(env.ID)
	return err == nil && reason == store.EnvDegradedReasonDriverLost
}

// agentNeedsDriverLostSnapshotRecovery reports whether agt is parked on a transient
// driver-loss snapshot block with a preserved degraded sandbox.
func (o *Orchestrator) agentNeedsDriverLostSnapshotRecovery(agt store.Agent, env store.Environment) bool {
	if !agt.Blocked || agt.BlockedKind != "snapshot_failed" {
		return false
	}
	p := parseSnapshotFailedPayload(agt.BlockedPayloadJSON)
	if !p.Transient || p.Cause != LaunchCauseDriverUnavailable {
		return false
	}
	return env.Kind == store.EnvKindRemoteSandbox && o.envDegradedByDriverLoss(env)
}

// clearDriverLostBlockAfterVerifiedSnapshot clears a transient driver-lost snapshot block
// (compare-and-swap on the kind) once a Zone 1 snapshot has been captured AND verified by a
// path other than the recovery loop (daemon-restart reconcile), and backfills the recovered
// turn's rewind checkpoint. The caller must have verified snapID; it never runs otherwise.
func (o *Orchestrator) clearDriverLostBlockAfterVerifiedSnapshot(fence store.LeaderFence, agt store.Agent, env store.Environment, snapID string, now time.Time) {
	if strings.TrimSpace(snapID) == "" {
		return
	}
	didClear, err := o.cfg.Store.ClearAgentBlockedKindFenced(fence, agt.ID, "snapshot_failed", now)
	if err != nil {
		o.checkLeaseLost(err)
		return
	}
	if !didClear {
		return
	}
	if tid := parseSnapshotFailedPayload(agt.BlockedPayloadJSON).TaskID; tid != "" {
		if _, berr := o.cfg.Store.BackfillTurnSnapshotFenced(fence, agt.ID, tid, snapID, env.WorkspaceID, now); berr != nil {
			o.checkLeaseLost(berr)
		}
	}
	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerWorkspace,
			Type:          "remote.snapshot_recovered",
			AgentID:       agt.ID,
			Harness:       agt.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"workspace_id": env.WorkspaceID,
				"snapshot_id":  snapID,
				"via":          "leader_acquire_reconcile",
			},
		})
	}
}

// startDriverLostSnapshotRecovery launches (at most one per agent) a bounded background
// recovery for an agent blocked by a transient driver-loss snapshot failure. It reports
// whether a recovery was started.
func (o *Orchestrator) startDriverLostSnapshotRecovery(agt store.Agent, env store.Environment, driverName string) bool {
	if !o.agentNeedsDriverLostSnapshotRecovery(agt, env) {
		return false
	}
	o.mu.Lock()
	if _, busy := o.snapshotRecoveries[agt.ID]; busy || o.stopping || o.retiringAgents[agt.ID] > 0 {
		o.mu.Unlock()
		return false
	}
	rctx, rcancel := context.WithCancel(o.ctx)
	h := &snapshotRecoveryHandle{cancel: rcancel, done: make(chan struct{})}
	o.snapshotRecoveries[agt.ID] = h
	o.mu.Unlock()

	if !o.spawnTracked(func() { o.runDriverLostSnapshotRecovery(rctx, h, agt.ID, driverName) }) {
		o.mu.Lock()
		delete(o.snapshotRecoveries, agt.ID)
		o.mu.Unlock()
		rcancel()
		close(h.done)
		return false
	}
	return true
}

// snapshotRecoveryHandle lets retire cancel an in-flight driver-lost recovery and wait
// for it to stop before tearing the agent down.
type snapshotRecoveryHandle struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// cancelAndWaitSnapshotRecovery cancels agentID's driver-lost snapshot recovery (if any)
// and blocks until it has fully stopped. It must be called WITHOUT holding
// agentReconcileLock (the recovery takes that lock).
// It reports whether a recovery was actually cancelled.
func (o *Orchestrator) cancelAndWaitSnapshotRecovery(agentID string) bool {
	o.mu.Lock()
	h := o.snapshotRecoveries[strings.TrimSpace(agentID)]
	o.mu.Unlock()
	if h == nil {
		return false
	}
	h.cancel()
	<-h.done
	return true
}

// retireHold marks a retire set as retiring (so no driver-lost recovery can start behind the
// cancel) and remembers which in-flight recoveries the retire cancelled, so a retire that
// fails closed can put them back.
type retireHold struct {
	ids       []string
	cancelled []string
}

// acquireRetireHold marks ids retiring and cancels+waits any in-flight recovery for them.
func (o *Orchestrator) acquireRetireHold(ids []string) *retireHold {
	h := &retireHold{ids: ids}
	o.mu.Lock()
	if o.retiringAgents == nil {
		o.retiringAgents = make(map[string]int)
	}
	for _, id := range ids {
		o.retiringAgents[id]++
	}
	o.mu.Unlock()
	for _, id := range ids {
		if o.cancelAndWaitSnapshotRecovery(id) {
			h.cancelled = append(h.cancelled, id)
		}
	}
	return h
}

// releaseRetireHold clears the retiring marks. When restart is true (the retire did not
// commit), every recovery the retire cancelled is started again for agents that still need it.
func (o *Orchestrator) releaseRetireHold(h *retireHold, restart bool) {
	if h == nil {
		return
	}
	o.mu.Lock()
	for _, id := range h.ids {
		if o.retiringAgents[id] <= 1 {
			delete(o.retiringAgents, id)
		} else {
			o.retiringAgents[id]--
		}
	}
	o.mu.Unlock()
	if !restart {
		return
	}
	for _, id := range h.cancelled {
		agt, err := o.cfg.Store.GetAgent(id)
		if err != nil || agt.State == store.AgentStateRetired {
			continue
		}
		env, isRemote, eerr := o.agentRemoteEnv(id)
		if eerr != nil || !isRemote {
			continue
		}
		o.startDriverLostSnapshotRecovery(agt, env, env.DriverName)
	}
}

func (o *Orchestrator) runDriverLostSnapshotRecovery(ctx context.Context, h *snapshotRecoveryHandle, agentID, driverName string) {
	defer func() {
		o.mu.Lock()
		delete(o.snapshotRecoveries, agentID)
		o.mu.Unlock()
		h.cancel()
		close(h.done)
	}()
	maxAttempts := o.autoRetryMaxAttempts()
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil || o.isShuttingDown() {
			return
		}
		if o.recoverDriverLostSnapshot(ctx, agentID) {
			return
		}
		timer := time.NewTimer(o.autoRetryBackoff(attempt))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	if ctx.Err() != nil {
		return
	}
	// Bounded retries exhausted: the agent stays blocked with its sandbox preserved so an
	// operator (or the next driver reconnect) can still recover it; nothing is destroyed.
	_, _ = o.cfg.Store.RecordAgentEvent(agentID, "remote.snapshot_recovery_exhausted",
		fmt.Sprintf("driver-lost snapshot recovery exhausted %d attempts on driver %q; sandbox preserved", maxAttempts, driverName), o.now())
}

// snapshotRecoveryRetry records why a recovery attempt must be retried (agent event +
// daemon log) and reports "not finished" to the caller.
func (o *Orchestrator) snapshotRecoveryRetry(agentID, stage string, err error) (finished, cleared bool) {
	msg := stage
	if err != nil {
		msg = stage + ": " + err.Error()
	}
	fmt.Fprintf(os.Stderr, "yoke: driver-lost snapshot recovery for agent %s will retry (%s)\n", agentID, msg)
	_, _ = o.cfg.Store.RecordAgentEvent(agentID, "remote.snapshot_recovery_retry", msg, o.now())
	return false, false
}

// recoverDriverLostSnapshot re-attaches the preserved sandbox of an agent blocked by a
// transient driver-loss snapshot failure and re-runs the turn-boundary snapshot. The
// block and degraded posture are cleared ONLY after that snapshot is captured AND
// verified in Zone 1; the sandbox is never destroyed here. It returns true when the
// recovery is finished (cleared, or no longer applicable / must stay fail-closed) and
// false when it should be retried later.
func (o *Orchestrator) recoverDriverLostSnapshot(ctx context.Context, agentID string) bool {
	fence, ok := o.leader.Fence()
	if !ok || o.cfg.BundleStore == nil {
		return false
	}
	agentMu := o.agentReconcileLock(agentID)
	agentMu.Lock()
	finished, cleared := o.recoverDriverLostSnapshotLocked(ctx, fence, agentID)
	agentMu.Unlock()
	if cleared {
		// Hand the (now verified) sandbox to the normal idle-sleep path. When
		// tiered sleep admits hot optimistically, suspendRemoteLadder runs the
		// asynchronous post-suspend hot-cap pass immediately after committing
		// hot so any transient cap+1 is evicted without blocking recovery.
		_ = o.sleepIdleAgent(context.Background(), fence, agentID, o.now())
	}
	return finished
}

func (o *Orchestrator) recoverDriverLostSnapshotLocked(parent context.Context, fence store.LeaderFence, agentID string) (finished, cleared bool) {
	if o.isInFlight(agentID) || o.isHeld(agentID) || o.isRewinding(agentID) {
		return false, false
	}
	agt, err := o.cfg.Store.GetAgent(agentID)
	if err != nil {
		return false, false
	}
	env, isRemote, eerr := o.agentRemoteEnv(agentID)
	if eerr != nil {
		return false, false
	}
	if !isRemote || agt.State == store.AgentStateRetired || !o.agentNeedsDriverLostSnapshotRecovery(agt, env) {
		return true, false
	}
	persistedID := firstNonEmpty(strings.TrimSpace(env.SandboxID), strings.TrimSpace(env.RemoteRef))
	if persistedID == "" {
		return true, false
	}
	persistedRef := firstNonEmpty(strings.TrimSpace(env.RemoteRef), persistedID)
	entry := o.remoteDrivers[strings.TrimSpace(env.DriverName)]
	if entry == nil || entry.cfg.Provider == nil || !entry.cfg.Provider.Healthy() {
		return o.snapshotRecoveryRetry(agentID, "driver not healthy", nil)
	}
	prov := entry.cfg.Provider

	ctx, cancel := context.WithTimeout(parent, 2*shellExecSnapshotTimeout)
	defer cancel()
	now := o.now()

	// Drop any stale tracking left over from the lost connection, then re-attach fresh.
	o.mu.Lock()
	if stale := o.remoteSandboxes[agentID]; stale != nil {
		delete(o.remoteSandboxes, agentID)
		delete(o.sandboxToAgent, stale.driverName+":"+stale.sandboxID)
	}
	o.mu.Unlock()
	prov.DetachSandbox(persistedID)

	statusEv, perr := prov.AttachSandboxWithOptions(ctx, persistedID, persistedRef, attachOptionsForEnv(env))
	if perr != nil {
		prov.DetachSandbox(persistedID)
		if isTypedSandboxNotFound(perr) {
			o.recordCrashUnsnapshottedIfPending(fence, agt, env, persistedID, perr.Error(), now)
			return true, false
		}
		return o.snapshotRecoveryRetry(agentID, "attach preserved sandbox", perr)
	}
	if statusEv.EffectiveEgress != nil && statusEv.EffectiveEgress.Mismatch {
		prov.DetachSandbox(persistedID)
		return true, false
	}
	switch statusEv.State {
	case sandboxdriver.StateRunning:
	case sandboxdriver.StateCrashed, sandboxdriver.StateStopped:
		prov.DetachSandbox(persistedID)
		o.recordCrashUnsnapshottedIfPending(fence, agt, env, persistedID, string(statusEv.State), now)
		return true, false
	default:
		prov.DetachSandbox(persistedID)
		return o.snapshotRecoveryRetry(agentID, "sandbox state "+string(statusEv.State), nil)
	}

	reExec, xerr := prov.Executor(persistedID)
	if xerr != nil {
		prov.DetachSandbox(persistedID)
		return o.snapshotRecoveryRetry(agentID, "executor", xerr)
	}
	if berr := o.cfg.BundleStore.BindRemoteExecutor(env.WorkspaceID, "", reExec); berr != nil {
		prov.DetachSandbox(persistedID)
		return o.snapshotRecoveryRetry(agentID, "bind executor", berr)
	}
	o.bindBundleExecutor(env.WorkspaceID, persistedID, reExec)
	isModeB, _ := o.isAgentRemoteModeB(agentID)
	live := &liveRemoteSandbox{
		driverName:      entry.name,
		envID:           env.ID,
		workspaceID:     env.WorkspaceID,
		sandboxID:       persistedID,
		remoteRef:       persistedRef,
		exec:            reExec,
		hydrated:        true,
		lastSnapshotID:  env.LastSnapshotID,
		isRemoteModeB:   isModeB,
		harness:         canonicalHarnessName(agt.Harness),
		egressProfile:   strings.TrimSpace(env.EgressProfile),
		recycleRequired: isModeB,
	}
	if isModeB {
		live.recycleReason = "reattach_unknown_history"
	}
	o.mu.Lock()
	o.remoteSandboxes[agentID] = live
	delete(o.reapedSandboxes, live.sandboxID)
	o.sandboxToAgent[entry.name+":"+persistedID] = agentID
	o.mu.Unlock()

	release := func() {
		o.mu.Lock()
		if o.remoteSandboxes[agentID] == live {
			delete(o.remoteSandboxes, agentID)
			delete(o.sandboxToAgent, entry.name+":"+persistedID)
		}
		o.mu.Unlock()
		o.bindBundleExecutor(env.WorkspaceID, persistedID, nil)
		prov.DetachSandbox(persistedID)
	}

	snap, serr := o.snapshotRemoteTurnBoundarySynced(ctx, fence, agentID, env)
	if serr == nil {
		serr = o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, snap.SnapshotID)
	}
	if serr != nil {
		// Still unverified: keep degraded + blocked and the sandbox preserved on the row.
		release()
		return o.snapshotRecoveryRetry(agentID, "snapshot", serr)
	}

	// Verified. Clear the block and the degraded posture, in that order of authority:
	// the verified snapshot above is the only thing that permits either.
	didClear, cerr := o.cfg.Store.ClearAgentBlockedKindFenced(fence, agentID, "snapshot_failed", o.now())
	if cerr != nil {
		o.checkLeaseLost(cerr)
		release()
		return false, false
	}
	if !didClear {
		// The agent was retired, held, or unblocked while we snapshotted: touch neither the
		// environment nor the agent state, and drop the tracking we just re-created.
		release()
		return true, false
	}
	_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, persistedID, persistedRef, "running", "", o.now())
	// Backfill the turn's rewind checkpoint (and task row) with the verified snapshot.
	if tid := parseSnapshotFailedPayload(agt.BlockedPayloadJSON).TaskID; tid != "" {
		if _, berr := o.cfg.Store.BackfillTurnSnapshotFenced(fence, agentID, tid, snap.SnapshotID, env.WorkspaceID, o.now()); berr != nil {
			o.checkLeaseLost(berr)
		}
	}
	if terr := o.cfg.Store.TransitionAgentState(fence, agentID, store.AgentStateIdleWarm, o.now().Format(tsLayout), nil, o.now()); terr != nil {
		o.checkLeaseLost(terr)
	}
	o.emitLifecyclePhase(agentID, PhaseReady, "driver-lost snapshot recovered and verified", store.AgentStateIdleWarm, "running", snap.SnapshotID)
	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     o.now(),
			Layer:         adapter.LayerWorkspace,
			Type:          "remote.snapshot_recovered",
			AgentID:       agentID,
			Harness:       agt.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"workspace_id": env.WorkspaceID,
				"sandbox_id":   persistedID,
				"snapshot_id":  snap.SnapshotID,
			},
		})
	}
	return true, true
}
