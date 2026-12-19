package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/store"
	"golang.org/x/sync/errgroup"
)

const maxParallelRetireDrains = 8

// ErrTurnMismatch is returned by Interrupt when a caller supplies a non-zero
// expected_turn that does not match the agent's currently active turn.
var ErrTurnMismatch = errors.New("interrupt expected_turn does not match active turn")

// InboxDeliverRequest delivers an inbound message to an agent using orthogonal (Mode, Urgency).
type InboxDeliverRequest struct {
	AgentID         string        `json:"agent_id,omitempty"`
	SenderID        string        `json:"sender_id,omitempty"`
	SenderPrincipal string        `json:"-"` // server-derived only; never accepted from JSON body
	Mode            string        `json:"mode,omitempty"`
	Urgency         string        `json:"urgency,omitempty"`
	Body            string        `json:"body"`
	IdempotencyKey  string        `json:"idempotency_key,omitempty"`
	DedupeKey       string        `json:"dedupe_key,omitempty"`
	CreateTask      bool          `json:"create_task,omitempty"`
	Debounce        time.Duration `json:"-"`
}

// InboxDeliverResult describes how an inbound message was accepted or injected mid-turn.
type InboxDeliverResult struct {
	AgentID          string `json:"agent_id,omitempty"`
	InboxItemID      int64  `json:"inbox_item_id"`
	TaskID           string `json:"task_id,omitempty"`
	Mode             string `json:"mode"`
	EffectiveMode    string `json:"effective_mode"`
	DeliveredMidTurn bool   `json:"delivered_mid_turn"`
}

// WakeRequest triggers an immediate wake on an agent with optional trigger/link metadata.
type WakeRequest struct {
	AgentID         string          `json:"agent_id,omitempty"`
	SenderID        string          `json:"sender_id,omitempty"`
	SenderPrincipal string          `json:"-"` // server-derived only; never accepted from JSON body
	IdempotencyKey  string          `json:"idempotency_key,omitempty"`
	TriggerSource   string          `json:"trigger_source,omitempty"`
	ExternalLinkID  string          `json:"external_link_id,omitempty"`
	WakeMode        string          `json:"wake_mode,omitempty"`
	TargetHarness   string          `json:"target_harness,omitempty"`
	Payload         json.RawMessage `json:"payload,omitempty"`
	Body            string          `json:"body,omitempty"`
	ForceRecover    bool            `json:"force_recover,omitempty"`
	SkipSnapshot    bool            `json:"skip_snapshot,omitempty"`
}

// WakeResult confirms an accepted wake delivery.
type WakeResult struct {
	InboxItemID int64  `json:"inbox_item_id"`
	AgentID     string `json:"agent_id"`
	WakeMode    string `json:"wake_mode"`
	Status      string `json:"status"`
}

func (o *Orchestrator) nonRetiredAgent(agentID string) (store.Agent, error) {
	if id := strings.TrimSpace(agentID); id == "" {
		return store.Agent{}, fmt.Errorf("agent_id is required")
	} else if agt, err := o.cfg.Store.GetAgent(id); err != nil {
		return store.Agent{}, err
	} else if agt.State == store.AgentStateRetired {
		return store.Agent{}, fmt.Errorf("agent %q is retired: %w", id, store.ErrConflict)
	} else {
		return agt, nil
	}
}

func (o *Orchestrator) adapterForAgent(agentID string) (store.Agent, adapter.HarnessAdapter, error) {
	agt, err := o.cfg.Store.GetAgent(strings.TrimSpace(agentID))
	if err != nil {
		return store.Agent{}, nil, err
	}
	adp, err := o.cfg.Driver.AdapterFor(agt.Harness)
	return agt, adp, err
}

func (o *Orchestrator) isLive(id string) bool { return o.isAwake(id) || o.isInFlight(id) }

func (o *Orchestrator) activeTaskID(id string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if h, ok := o.awake[id]; ok {
		return h.activeTaskID
	}
	return ""
}

// DeliverInbox routes an inbound message through the single store inbox and enforces C1 steer
// capability & active-turn fallback semantics (D2.8).
func (o *Orchestrator) DeliverInbox(ctx context.Context, req InboxDeliverRequest) (InboxDeliverResult, error) {
	if strings.TrimSpace(req.Body) == "" {
		return InboxDeliverResult{}, fmt.Errorf("body must not be empty")
	}
	agt, err := o.nonRetiredAgent(req.AgentID)
	if err != nil {
		return InboxDeliverResult{}, err
	}
	requested := strings.ToLower(strings.TrimSpace(req.Mode))
	if requested != "steer" && requested != "follow_up" && requested != "park" && requested != "report" {
		requested = "follow_up"
	}
	urgency := firstNonEmpty(strings.ToLower(strings.TrimSpace(req.Urgency)), map[string]string{"park": "passive", "report": "batch"}[requested], "immediate")
	adp, aerr := o.cfg.Driver.AdapterFor(agt.Harness)
	canSteer := requested == "steer" && aerr == nil && o.isInFlight(agt.ID) && adp.Descriptor().Capabilities.Steer
	enqMode, debounce := requested, req.Debounce
	if requested == "steer" {
		urgency, debounce = "immediate", 0
		if !canSteer {
			enqMode = "follow_up"
		}
	}
	preTaskID := ""
	if req.CreateTask && !canSteer && enqMode != "park" {
		preTaskID = "tsk_" + uuid.NewString()
	}
	if requested != "report" {
		if o.AgentAutoRetryStatus(agt.ID) != nil {
			o.resetAutoRetry(agt.ID)
			if fence, ok := o.leader.Fence(); ok {
				_ = o.cfg.Store.CancelAgentTimers(fence, agt.ID, "wake", o.now())
			}
		}
	}
	item, err := o.cfg.Store.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{AgentID: agt.ID, SenderID: req.SenderID, SenderPrincipal: req.SenderPrincipal, Mode: enqMode, Urgency: urgency, IdempotencyKey: req.IdempotencyKey, DedupeKey: req.DedupeKey, Body: req.Body, TaskID: preTaskID, Debounce: debounce}, o.now())
	if err != nil || item.State == "delivered" {
		return InboxDeliverResult{AgentID: agt.ID, InboxItemID: item.ID, TaskID: item.TaskID, Mode: requested, EffectiveMode: item.Mode, DeliveredMidTurn: item.Mode == "steer"}, err
	}
	if canSteer {
		derr := adp.Deliver(ctx, adapter.DeliverReq{AgentID: agt.ID, Mode: adapter.ModeSteer, Urgency: adapter.UrgencyImmediate, Body: req.Body, InboxItemID: item.ID, IdempotencyKey: req.IdempotencyKey, DedupeKey: req.DedupeKey})
		if derr == nil {
			_, _ = o.cfg.Store.MarkInboxItemDelivered(item.ID, o.now())
			_, _ = o.PublishAgentEvent(AgentStreamEvent{
				Type:         StreamEventSubmission,
				AgentID:      agt.ID,
				SessionID:    agt.ActiveSessionID,
				TaskID:       o.activeTaskID(agt.ID),
				Source:       firstNonEmpty(strings.TrimSpace(req.SenderID), "user"),
				DeliveryMode: "steer",
				Text:         req.Body,
			})
			return InboxDeliverResult{AgentID: agt.ID, InboxItemID: item.ID, TaskID: o.activeTaskID(agt.ID), Mode: "steer", EffectiveMode: "steer", DeliveredMidTurn: true}, nil
		}
		if !errors.Is(derr, adapter.ErrNotAwake) && !errors.Is(derr, adapter.ErrTurnActive) && !errors.Is(derr, adapter.ErrUnsupportedCapability) {
			return InboxDeliverResult{}, derr
		}
		_ = o.cfg.Store.DemoteInboxItemToFollowUp(item.ID, o.now())
		enqMode = "follow_up"
	}
	_, _ = o.PublishAgentEvent(AgentStreamEvent{
		Type:         StreamEventSubmission,
		AgentID:      agt.ID,
		SessionID:    agt.ActiveSessionID,
		TaskID:       item.TaskID,
		Source:       firstNonEmpty(strings.TrimSpace(req.SenderID), "user"),
		DeliveryMode: enqMode,
		Text:         req.Body,
	})
	if urgency != "passive" {
		o.Notify()
	}
	return InboxDeliverResult{AgentID: agt.ID, InboxItemID: item.ID, TaskID: item.TaskID, Mode: requested, EffectiveMode: enqMode}, nil
}

// Steer is a thin wrapper over DeliverInbox with mode="steer" and urgency="immediate" (D2.8).
func (o *Orchestrator) Steer(ctx context.Context, agentID, senderID, body, idempotencyKey string) (InboxDeliverResult, error) {
	return o.DeliverInbox(ctx, InboxDeliverRequest{AgentID: agentID, SenderID: senderID, Mode: "steer", Urgency: "immediate", Body: body, IdempotencyKey: idempotencyKey})
}

func isAgentSenderPrincipal(raw string) bool {
	sp := strings.ToLower(strings.TrimSpace(raw))
	return sp == authz.KindAgent || strings.HasPrefix(sp, authz.KindAgent+":")
}

// Wake enqueues an immediate wake message for agentID and pokes the reconciler.
func (o *Orchestrator) Wake(ctx context.Context, req WakeRequest) (WakeResult, error) {
	agt, err := o.nonRetiredAgent(req.AgentID)
	if err != nil {
		return WakeResult{}, err
	}
	wakeMode, body := firstNonEmpty(strings.TrimSpace(req.WakeMode), "auto"), strings.TrimSpace(req.Body)
	targetHarness := strings.TrimSpace(req.TargetHarness)
	lowMode := strings.ToLower(wakeMode)
	if lowMode == "fresh" {
		if p, ok := authz.PrincipalFromContext(ctx); ok && p.IsAgent() {
			return WakeResult{}, fmt.Errorf("%w: agent principals may not invoke wake --mode fresh", authz.ErrForbidden)
		}
		if isAgentSenderPrincipal(req.SenderPrincipal) {
			return WakeResult{}, fmt.Errorf("%w: agent principals may not invoke wake --mode fresh", authz.ErrForbidden)
		}
		if agt.Blocked && agt.BlockedKind == LaunchCauseAgyVersionUnsupported {
			return WakeResult{}, fmt.Errorf("%w: agent %q is blocked by unsupported agy version; install a supported agy (one of: %s) before waking",
				agy.ErrAgyVersionUnsupported, agt.ID, agy.SupportedAgyVersionsString())
		}
	}
	if req.SkipSnapshot && !req.ForceRecover {
		return WakeResult{}, fmt.Errorf("skip_snapshot requires force_recover=true")
	}
	if req.ForceRecover || req.SkipSnapshot {
		if isAgentSenderPrincipal(req.SenderPrincipal) {
			return WakeResult{}, fmt.Errorf("%w: agent principals cannot invoke force_recover or skip_snapshot", authz.ErrForbidden)
		}
	}
	if !req.ForceRecover && agt.Blocked && agt.BlockedKind == BlockedKindCrashRecoveryStalled {
		return WakeResult{}, fmt.Errorf(
			"agent %q is blocked (%s); run `yoke agents wake --force-recover %s` to retry crash recovery: %w",
			agt.ID, BlockedKindCrashRecoveryStalled, agt.ID, store.ErrConflict,
		)
	}
	if req.ForceRecover {
		scheduled, ferr := o.ForceRecoverLocalAgentWithOptions(agt.ID, req.SkipSnapshot, req.SenderPrincipal)
		if ferr != nil {
			return WakeResult{}, ferr
		}
		hasExplicitWork := body != "" ||
			strings.TrimSpace(req.TriggerSource) != "" ||
			strings.TrimSpace(req.ExternalLinkID) != "" ||
			(len(req.Payload) > 0 && string(req.Payload) != "null") ||
			lowMode == "rollover:summary" || lowMode == "fresh" || targetHarness != ""
		if scheduled && !hasExplicitWork {
			return WakeResult{AgentID: agt.ID, WakeMode: wakeMode, Status: "recovery_scheduled"}, nil
		}
	}
	if lowMode == "rollover:summary" || lowMode == "fresh" || targetHarness != "" {
		rollMode := "rollover:summary"
		if lowMode == "fresh" {
			rollMode = "fresh"
		}
		target := firstNonEmpty(targetHarness, agt.Harness)
		if target != agt.Harness {
			if _, err := o.validateRolloverHarness(agt, target); err != nil {
				return WakeResult{}, err
			}
		}
		if _, err := o.cfg.Store.RequestAgentRollover(agt.ID, rollMode, target, "wake_request", o.now()); err != nil {
			return WakeResult{}, err
		}
	}
	if body == "" {
		meta := map[string]any{"wake_mode": wakeMode}
		for k, v := range map[string]string{"trigger_source": strings.TrimSpace(req.TriggerSource), "external_link_id": strings.TrimSpace(req.ExternalLinkID)} {
			if v != "" {
				meta[k] = v
			}
		}
		if len(req.Payload) > 0 && string(req.Payload) != "null" {
			meta["payload"] = json.RawMessage(req.Payload)
		}
		b, _ := json.Marshal(meta)
		body = string(b)
	}
	if o.AgentAutoRetryStatus(agt.ID) != nil {
		o.resetAutoRetry(agt.ID)
		if fence, ok := o.leader.Fence(); ok {
			_ = o.cfg.Store.CancelAgentTimers(fence, agt.ID, "wake", o.now())
		}
	}
	item, err := o.cfg.Store.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{AgentID: agt.ID, SenderID: firstNonEmpty(strings.TrimSpace(req.SenderID), strings.TrimSpace(req.TriggerSource), "wake"), SenderPrincipal: req.SenderPrincipal, Mode: "follow_up", Urgency: "immediate", IdempotencyKey: req.IdempotencyKey, Body: body}, o.now())
	if err != nil {
		return WakeResult{}, err
	}
	o.Notify()
	return WakeResult{InboxItemID: item.ID, AgentID: agt.ID, WakeMode: wakeMode, Status: "accepted"}, nil
}

// Interrupt forwards a turn-scoped interrupt to an awake agent's C1 adapter.
// When expectedTurn > 0, it enforces that a turn is currently active and matches
// expectedTurn; otherwise it returns ErrTurnMismatch (HTTP 409 Conflict) without
// canceling any newer turn or setting the interrupted flag.
func (o *Orchestrator) Interrupt(ctx context.Context, agentID string, expectedTurn int) error {
	agt, adp, err := o.adapterForAgent(agentID)
	if err != nil {
		return err
	}
	if herr := o.checkNotHeld(agt.ID, agt.State); herr != nil {
		return herr
	}
	o.mu.Lock()
	h, live := o.awake[agt.ID]
	if !live {
		o.mu.Unlock()
		return adapter.ErrNotAwake
	}
	if expectedTurn > 0 {
		if h.activeTaskID == "" {
			o.mu.Unlock()
			return fmt.Errorf("%w: expected_turn=%d but no turn is currently active (last_turn=%d)", ErrTurnMismatch, expectedTurn, h.turnSeq)
		}
		if h.turnSeq != expectedTurn {
			o.mu.Unlock()
			return fmt.Errorf("%w: expected_turn=%d does not match active turn %d", ErrTurnMismatch, expectedTurn, h.turnSeq)
		}
	}
	marked := false
	if h.activeTaskID != "" {
		o.interruptedAgents[agt.ID] = struct{}{}
		marked = true
	}
	o.mu.Unlock()
	if err := adp.Interrupt(ctx, agt.ID, expectedTurn); err != nil {
		if marked {
			o.consumeInterrupted(agt.ID)
		}
		return err
	}
	return nil
}

// Terminate forcefully stops an awake managed agent process and transitions it back to Sleeping.
func (o *Orchestrator) Terminate(ctx context.Context, agentID string) error {
	aid := strings.TrimSpace(agentID)
	agt, adp, err := o.adapterForAgent(aid)
	if err != nil && agt.ID == "" {
		return err
	}
	if herr := o.checkNotHeld(agt.ID, agt.State); herr != nil {
		return herr
	}
	if o.isLocalRecoveryPending(agt.ID) {
		return fmt.Errorf("agent %q cannot terminate while local crash recovery is in progress: %w", agt.ID, ErrCrashRecoveryInProgress)
	}
	// B1: NEVER hold agentReconcileLock while cancelling opening shells (an opening shell may
	// need agentReconcileLock inside ensureRemoteSandboxForTurn / markWokenRemoteAgentIdleWarm).
	// R5: only cancel opening shells here; do NOT close already-open shells with skipSnapshot=true
	// until after all early-return checks (checkNotHeld, adp.Terminate) succeed and Terminate is
	// committed to snapshotBeforeTerminate!
	o.cancelOpeningShellsForAgent(agt.ID, "agent_terminated")

	var agentMu *agentMutex
	if aid != "" {
		agentMu = o.agentReconcileLock(aid)
		agentMu.Lock()
	}
	unlockAgentMu := func() {
		if agentMu != nil {
			agentMu.Unlock()
			agentMu = nil
		}
	}
	defer unlockAgentMu()

	// Re-check held state after acquiring lock and non-blockingly cancel any shell that started
	// opening in the window before agentMu was acquired.
	if latest, gerr := o.cfg.Store.GetAgent(agt.ID); gerr == nil {
		agt = latest
	}
	if herr := o.checkNotHeld(agt.ID, agt.State); herr != nil {
		return herr
	}
	if o.isLocalRecoveryPending(agt.ID) {
		return fmt.Errorf("agent %q cannot terminate while local crash recovery is in progress: %w", agt.ID, ErrCrashRecoveryInProgress)
	}
	o.cancelOpeningShellsForAgent(agt.ID, "agent_terminated")

	var quiesceErr error
	if adp != nil && o.isLive(agt.ID) {
		if terr := adp.Terminate(ctx, agt.ID); terr != nil && !errors.Is(terr, adapter.ErrNotAwake) {
			if !errors.Is(terr, adapter.ErrUnsupportedCapability) {
				return terr
			}
			quiesceErr = o.quiesceAdapterBeforeSnapshot(ctx, adp, agt.ID, "terminate", o.LiveRemoteSandboxID(agt.ID))
		}
	}
	// R5 + S2: now past all early returns and committed to snapshotBeforeTerminate.
	// Safe to call closeShellsForAgent under agentReconcileLock here because opening shells
	// (the only shell path that can acquire agentReconcileLock) were already cancelled via
	// cancelOpeningShellsForAgent before locking agentMu.
	o.closeShellsForAgent(agt.ID, "agent_terminated", true)
	o.drainAndStopSnapshotCoord(ctx, agt.ID)
	// Fix #4b + T1: attempt a Zone 1 snapshot before forcefully destroying a remote sandbox
	// (including reattaching a detached degraded/snapshot_pending sandbox after driver_lost).
	// If a detached degraded/snapshot_pending sandbox cannot be snapshotted and is not confirmed
	// dead, refuse Terminate without destroying it so unsnapshotted work is never silently lost.
	snapErr, snapNotice, refuseErr := o.snapshotBeforeTerminate(ctx, agt, quiesceErr)
	if refuseErr != nil {
		// Harness and shells have already been torn down above; keep o.awake and DB agent
		// state consistent (sleeping) while preserving the degraded/bound remote sandbox intact.
		o.clearAwake(agt.ID)
		o.notifySessionEnded(agt.ActiveSessionID)
		if fence, ok := o.leader.Fence(); ok && agt.State != store.AgentStateRetired {
			o.checkLeaseLost(o.cfg.Store.TransitionAgentState(fence, agt.ID, store.AgentStateSleeping, "", nil, o.now()))
		}
		unlockAgentMu()
		o.closeShellsForAgent(agt.ID, "agent_terminated", true)
		return refuseErr
	}
	// R4: drain/release any coordinator created by a racing late exec during snapshotBeforeTerminate.
	o.drainAndStopSnapshotCoord(ctx, agt.ID)
	reapNote := ""
	if snapErr != nil {
		reapNote = "terminate snapshot failed (unsnapshotted work may be lost): " + snapErr.Error()
	}
	o.clearAwake(agt.ID)
	if o.testBeforeTerminateReapHook != nil {
		o.testBeforeTerminateReapHook(agt.ID)
	}
	o.reapRemoteSandboxWithNote(ctx, agt.ID, false, "terminate", reapNote)
	// A cancelled shell open can unwind between the drain above and the reap, see the
	// sandbox as still live, and schedule an async snapshot (new coordinator + keep-awake
	// lease). Once the reap has removed the live sandbox no further snapshot can be
	// scheduled, so drain once more to release that lease instead of leaking it.
	o.drainAndStopSnapshotCoord(ctx, agt.ID)
	o.notifySessionEnded(agt.ActiveSessionID)
	if fence, ok := o.leader.Fence(); ok && agt.State != store.AgentStateRetired {
		var outboxItems []store.OutboxItem
		if snapNotice != nil {
			outboxItems = []store.OutboxItem{*snapNotice}
		}
		o.checkLeaseLost(o.cfg.Store.TransitionAgentState(fence, agt.ID, store.AgentStateSleeping, "", outboxItems, o.now()))
		o.emitLifecyclePhase(agt.ID, PhaseSleeping, "agent terminated", store.AgentStateSleeping, "sleeping", "")
		if len(outboxItems) > 0 {
			o.notifyOutbox()
		}
	}
	unlockAgentMu()
	// Clean up any shell that finished committing in the narrow window before agentMu was acquired.
	o.closeShellsForAgent(agt.ID, "agent_terminated", true)
	return nil
}

// CancelTask cancels a queued or running task in store.Store and best-effort notifies the live adapter.
func (o *Orchestrator) CancelTask(ctx context.Context, taskID string) (store.Task, error) {
	task, err := o.cfg.Store.CancelTask(taskID, o.now())
	if err == nil && o.isLive(task.AgentID) {
		if _, adp, aerr := o.adapterForAgent(task.AgentID); aerr == nil {
			_ = adp.CancelTask(ctx, task.AgentID, task.ID)
		}
	}
	return task, err
}

// RetireOptions configures optional safety overrides when retiring an agent.
type RetireOptions struct {
	// DiscardUnsnapshotted forces retirement and sandbox destruction even when
	// remote mutations are unsnapshotted/degraded, explicitly recording work_lost.
	DiscardUnsnapshotted bool
}

// PrepareRetire validates child_policy (failing closed on reject_if_active BEFORE stopping handles)
// and cancels/sleeps any live managed adapter handles in the retire set WITHOUT deleting Zone 1
// snapshots (snapshots are deleted strictly after store.RetireAgent commits).
func (o *Orchestrator) PrepareRetire(ctx context.Context, agentID string, childPolicy store.RetireChildPolicy) (store.RetireChildPolicy, error) {
	policy, _, err := o.prepareRetireWithTargets(ctx, agentID, childPolicy, RetireOptions{})
	return policy, err
}

func (o *Orchestrator) prepareRetireWithTargets(ctx context.Context, agentID string, childPolicy store.RetireChildPolicy, opts RetireOptions) (store.RetireChildPolicy, []string, error) {
	policy, ids, hold, err := o.prepareRetireHeld(ctx, agentID, childPolicy, opts)
	// A standalone prepare has no commit to wait for: release at once (restarting any recovery
	// it cancelled, since nothing was retired).
	o.releaseRetireHold(hold, true)
	return policy, ids, err
}

// prepareRetireHeld runs the retire prepare and, on success, keeps the retiring marks set so the
// caller holds them through the retire commit (release with releaseRetireHold). On failure it
// releases the hold itself and restarts the driver-lost recoveries the retire cancelled.
func (o *Orchestrator) prepareRetireHeld(ctx context.Context, agentID string, childPolicy store.RetireChildPolicy, opts RetireOptions) (store.RetireChildPolicy, []string, *retireHold, error) {
	var hold *retireHold
	policy, ids, err := o.prepareRetireBody(ctx, agentID, childPolicy, opts, func(targetIDs []string) {
		hold = o.acquireRetireHold(targetIDs)
	})
	if err != nil {
		o.releaseRetireHold(hold, true)
		return "", nil, nil, err
	}
	return policy, ids, hold, nil
}

func (o *Orchestrator) prepareRetireBody(ctx context.Context, agentID string, childPolicy store.RetireChildPolicy, opts RetireOptions, acquireHold func([]string)) (store.RetireChildPolicy, []string, error) {
	policy, err := store.ValidateRetireChildPolicy(childPolicy)
	if err != nil {
		return "", nil, err
	}
	agt, err := o.cfg.Store.GetAgent(strings.TrimSpace(agentID))
	if err != nil {
		return "", nil, err
	}
	targets := []store.Agent{}
	if policy == store.RetireCascade || policy == store.RetireRejectIfActive {
		tree, terr := o.cfg.Store.GetAgentTree(agt.ID, map[bool]int{true: 1000, false: 1}[policy == store.RetireCascade])
		if terr != nil {
			return "", nil, terr
		}
		if policy == store.RetireRejectIfActive {
			for _, ch := range tree.Children {
				if ch.Agent.State != store.AgentStateRetired {
					return "", nil, fmt.Errorf("agent %q has active children: %w", agt.ID, store.ErrActiveChildren)
				}
			}
		} else {
			collectRetireTargetsBottomUp(tree, &targets)
		}
	}
	if policy != store.RetireCascade && agt.State != store.AgentStateRetired {
		targets = []store.Agent{agt}
	}
	// Fail closed BEFORE stopping any handle if any target in the retire set is held by user.
	for _, t := range targets {
		if herr := o.checkNotHeld(t.ID, t.State); herr != nil {
			return "", nil, herr
		}
	}

	// Mark the retire set as retiring (so a recovery can not be started behind the cancel) and
	// stop any in-flight driver-lost snapshot recovery BEFORE teardown so it can never
	// re-register a sandbox or resurrect an agent after retire. The hold outlives this prepare:
	// the caller releases it after the commit.
	retireIDs := make([]string, 0, len(targets))
	for _, t := range targets {
		retireIDs = append(retireIDs, t.ID)
	}
	acquireHold(retireIDs)
	// Rule R4: cancel and wait (bounded) for any in-flight sleep demotion BEFORE
	// quiesce, snapshot, and Step C sandbox reap so a demotion RPC cannot race
	// teardown. retiringAgents is already set by acquireHold, so no new demotion
	// can start behind the cancel.
	for _, id := range retireIDs {
		o.sleepPolicyCancelAndWaitAgent(ctx, id)
	}

	// Amendment A4: before destroying any remote sandbox in the retire set, ensure all
	// remote mutations are covered by a verified Zone 1 snapshot (waiting a bounded duration
	// and attempting recovery if degraded). If still uncovered and !DiscardUnsnapshotted, fail
	// closed with a clear error naming --discard-unsnapshotted!
	workLostRecorded := make(map[string]bool, len(targets))
	for _, t := range targets {
		env, isRemote, eerr := o.agentRemoteEnv(t.ID)
		if eerr != nil || !isRemote {
			continue
		}
		st := o.RemoteSnapshotState(t.ID)
		hasUncovered := st.CoveredSeq < st.MutationSeq || st.InFlight || st.Queued || !st.DegradedSince.IsZero()
		hasTargetSandbox := o.LiveRemoteSandboxID(t.ID) != "" || strings.TrimSpace(env.SandboxID) != "" || strings.TrimSpace(env.RemoteRef) != ""
		if !hasUncovered && (env.State == "degraded" || env.SnapshotPending) && (hasTargetSandbox || opts.DiscardUnsnapshotted) {
			hasUncovered = true
		}
		if !hasUncovered {
			continue
		}
		if !opts.DiscardUnsnapshotted {
			if st.CoveredSeq < st.MutationSeq && !st.InFlight && !st.DegradedSince.IsZero() {
				o.kickImmediateRecoverySnapshotIfDegraded(t.ID)
			} else if st.CoveredSeq == st.MutationSeq && (env.State == "degraded" || env.SnapshotPending) && o.LiveRemoteSandboxID(t.ID) != "" {
				// Environment was persisted degraded or snapshot_pending (e.g. from a prior failed snapshot); attempt one recovery snapshot.
				o.scheduleAsyncSnapshot(t.ID, o.LiveRemoteSandboxID(t.ID), env.RemoteRef, "capturing recovery snapshot before retire")
			} else if (env.State == "degraded" || env.SnapshotPending) && o.LiveRemoteSandboxID(t.ID) == "" && hasTargetSandbox {
				return "", nil, fmt.Errorf(
					"agent %q has unsnapshotted remote changes (state=%s snapshot_pending=%v); wait for snapshot recovery or retry with --discard-unsnapshotted to force destroy and record work_lost: %w",
					t.ID, env.State, env.SnapshotPending, ErrUnsnapshottedWork,
				)
			}
			if werr := o.waitForSnapshotCoverage(ctx, t.ID, 0); werr != nil {
				return "", nil, fmt.Errorf(
					"agent %q has unsnapshotted remote changes (%v); wait for snapshot recovery or retry with --discard-unsnapshotted to force destroy and record work_lost: %w",
					t.ID, werr, ErrUnsnapshottedWork,
				)
			}
			continue
		}

		// Explicit --discard-unsnapshotted: record work_lost via the existing mechanism before teardown!
		now := o.now()
		liveSbID := firstNonEmpty(o.LiveRemoteSandboxID(t.ID), env.SandboxID)
		reason := firstNonEmpty(st.LastErr, env.LastError, fmt.Sprintf("covered_seq=%d < mutation_seq=%d", st.CoveredSeq, st.MutationSeq))
		summary := fmt.Sprintf("discard_unsnapshotted (sandbox=%s): %s", liveSbID, reason)
		if fence, ok := o.leader.Fence(); ok {
			_ = o.cfg.Store.MarkEnvironmentWorkLost(fence, env.ID, "discard_unsnapshotted", summary, now)
			_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now)
		}
		workLostRecorded[t.ID] = true
		if o.cfg.EventSink != nil {
			o.cfg.EventSink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     now,
				Layer:         adapter.LayerWorkspace,
				Type:          "remote.retire_discard_unsnapshotted",
				AgentID:       t.ID,
				SessionID:     t.ActiveSessionID,
				Harness:       t.Harness,
				Trusted:       true,
				Payload: map[string]any{
					"workspace_id": env.WorkspaceID,
					"sandbox_id":   liveSbID,
					"work_lost":    true,
					"reason":       reason,
				},
			})
		}
	}

	// Drain shells and snapshot coordinators in parallel bounded by an errgroup so
	// cascading retires do not serialize up to N * shellExecSnapshotTimeout.
	if len(targets) > 0 {
		var drainGroup errgroup.Group
		drainGroup.SetLimit(maxParallelRetireDrains)
		for _, t := range targets {
			tid := t.ID
			drainGroup.Go(func() error {
				o.closeShellsForAgent(tid, "agent_retired", true)
				o.drainAndStopSnapshotCoord(ctx, tid)
				return nil
			})
		}
		_ = drainGroup.Wait()
	}

	// Step A: Quiesce all live adapter handles BEFORE taking post-quiesce Mode B snapshots
	// or destroying any remote sandboxes.
	quiesceErrs := make(map[string]error)
	for _, t := range targets {
		o.resetAutoRetry(t.ID)
		o.mu.Lock()
		h, live := o.awake[t.ID]
		_, inflight := o.inFlight[t.ID]
		o.mu.Unlock()
		if !live && !inflight {
			continue
		}
		if adp, aerr := o.cfg.Driver.AdapterFor(t.Harness); aerr == nil {
			if h.activeTaskID != "" {
				_ = adp.CancelTask(ctx, t.ID, h.activeTaskID)
			}
			if serr := o.quiesceAdapterBeforeSnapshot(ctx, adp, t.ID, "retire", o.LiveRemoteSandboxID(t.ID)); serr != nil {
				quiesceErrs[t.ID] = serr
				if terr := adp.Terminate(ctx, t.ID); terr != nil && !errors.Is(terr, adapter.ErrNotAwake) {
					fmt.Fprintf(os.Stderr, "yoke: WARNING: retire fallback Terminate failed for agent %s: %v\n", t.ID, terr)
				}
			}
		}
		o.clearAwake(t.ID)
	}

	// Step B (B2 / #52): For remote Mode B targets with a live sandbox, background Bash
	// or hooks could have mutated the workspace after the last turn-boundary snapshot.
	// Now that the harness has quiesced, take a fresh verified workspace + harness-home
	// snapshot BEFORE destroying any sandbox; fail closed (keep sandbox degraded) unless
	// DiscardUnsnapshotted is explicitly set (in which case record work_lost explicitly).
	for _, t := range targets {
		if !o.isRemoteModeBHarness(t.Harness) {
			continue
		}
		env, isRemote, eerr := o.agentRemoteEnv(t.ID)
		if eerr != nil || !isRemote {
			continue
		}
		liveSbID := o.LiveRemoteSandboxID(t.ID)
		if liveSbID == "" {
			continue
		}
		now := o.now()
		// A sleeping agent's harness is already quiesced and its idle-sleep path took (and
		// verified) the post-quiesce workspace + harness-home snapshots before suspending or
		// destroying the sandbox, so there is nothing newer to capture. Skip the snapshot only
		// when that is provable; pending, degraded, or unverified state still fails closed.
		if !opts.DiscardUnsnapshotted && (o.sleepingModeBSnapshotsClean(ctx, t, env) || o.envHasUntrustedSleepMarker(env)) {
			continue
		}
		if opts.DiscardUnsnapshotted {
			if !workLostRecorded[t.ID] {
				reason := "discard_unsnapshotted before remote Mode B post-quiesce snapshot"
				summary := fmt.Sprintf("discard_unsnapshotted (sandbox=%s): %s", liveSbID, reason)
				if fence, ok := o.leader.Fence(); ok {
					_ = o.cfg.Store.MarkEnvironmentWorkLost(fence, env.ID, "discard_unsnapshotted", summary, now)
					_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now)
				}
				workLostRecorded[t.ID] = true
				if o.cfg.EventSink != nil {
					o.cfg.EventSink.EmitEvent(adapter.Event{
						SchemaVersion: adapter.SchemaVersionC6,
						Timestamp:     now,
						Layer:         adapter.LayerWorkspace,
						Type:          "remote.retire_discard_unsnapshotted",
						AgentID:       t.ID,
						SessionID:     t.ActiveSessionID,
						Harness:       t.Harness,
						Trusted:       true,
						Payload: map[string]any{
							"workspace_id": env.WorkspaceID,
							"sandbox_id":   liveSbID,
							"work_lost":    true,
							"reason":       reason,
						},
					})
				}
			}
			continue
		}
		fence, hasFence := o.leader.Fence()
		if !hasFence {
			return "", nil, fmt.Errorf("agent %q cannot capture pre-retire Mode B snapshot without leader lease: %w", t.ID, store.ErrLeaseLost)
		}
		if _, qerr := o.snapshotModeBPostQuiesce(ctx, fence, t.ID, env, "retire", quiesceErrs[t.ID]); qerr != nil {
			_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, true, now)
			o.markRemoteSnapshotDegraded(fence, t, env, liveSbID, env.RemoteRef, fmt.Errorf("pre-retire %w", qerr), now)
			return "", nil, fmt.Errorf(
				"agent %q has unsnapshotted remote Mode B changes (%v); wait for snapshot recovery or retry with --discard-unsnapshotted to force destroy and record work_lost: %w",
				t.ID, qerr, ErrUnsnapshottedWork,
			)
		}
	}

	// Step C: Reap remote sandboxes and emit session-ended notifications.
	targetIDs := make([]string, 0, len(targets))
	for _, t := range targets {
		targetIDs = append(targetIDs, t.ID)
		if o.testBeforeRetireReapHook != nil {
			o.testBeforeRetireReapHook(t.ID)
		}
		o.reapRemoteSandbox(ctx, t.ID, false, "retire")
		// Retire drained earlier but then spent time in quiesce and the Step B snapshot; an exec or
		// cancelled shell open unwinding in that gap may have scheduled a new coordinator and lease.
		// The reap has now recorded the sandbox as reaped, so drain once more to release them.
		o.drainAndStopSnapshotCoord(ctx, t.ID)
		o.notifySessionEnded(t.ActiveSessionID)
	}
	return policy, targetIDs, nil
}

// RetireAgentWithOptions extends RetireAgentWithCommit with RetireOptions (e.g. DiscardUnsnapshotted).
func (o *Orchestrator) RetireAgentWithOptions(
	ctx context.Context,
	agentID string,
	childPolicy store.RetireChildPolicy,
	opts RetireOptions,
	commitFn func(store.RetireChildPolicy) (store.Agent, error),
) (store.Agent, error) {
	policy, targetIDs, hold, err := o.prepareRetireHeld(ctx, agentID, childPolicy, opts)
	if err != nil {
		return store.Agent{}, err
	}
	committed := false
	// Keep the retiring marks through the commit; if the commit does not land, put back any
	// driver-lost recovery the retire cancelled.
	defer func() { o.releaseRetireHold(hold, !committed) }()
	if commitFn == nil {
		commitFn = func(p store.RetireChildPolicy) (store.Agent, error) {
			return o.cfg.Store.RetireAgent(strings.TrimSpace(agentID), p, o.now())
		}
	}
	retired, err := commitFn(policy)
	if err != nil {
		return store.Agent{}, err
	}
	committed = true
	for _, tid := range targetIDs {
		o.clearLocalRecoveryState(tid)
		o.sleepPolicyCancelAgent(tid)
	}
	o.cleanupRetiredRemoteWorkspaces(ctx, targetIDs)
	o.cleanupRetiredLocalWorkspaces(ctx, targetIDs)
	for _, tid := range targetIDs {
		o.clearKeepAlives(tid)
		o.clearHoldIntent(tid)
		o.clearLeaseHeldSince(tid)
		o.emitLifecyclePhase(tid, PhaseRetired, "agent retired", store.AgentStateRetired, "retired", "")
		o.deleteAgentEventChannel(tid)
	}
	return retired, nil
}

// cleanupRetiredLocalWorkspaces removes persisted Zone 1 private object stores and
// workspace manifests for retired local agents strictly AFTER retirement commits in
// store.Store. Attached local worktrees on disk are preserved (managedWorktree=false),
// and shared workspaces still bound to another non-retired agent are left intact.
func (o *Orchestrator) cleanupRetiredLocalWorkspaces(ctx context.Context, agentIDs []string) {
	if o.cfg.WorkspaceStore == nil || len(agentIDs) == 0 {
		return
	}
	cleaner, ok := o.cfg.WorkspaceStore.(workspaceCleaner)
	if !ok {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	fence, hasFence := o.leader.Fence()
	seenWS := make(map[string]bool, len(agentIDs))
	for _, aid := range agentIDs {
		detail, err := o.cfg.Store.GetAgentDetail(aid)
		if err != nil || detail.Environment == nil {
			continue
		}
		if detail.Agent.State != store.AgentStateRetired {
			continue
		}
		env := *detail.Environment
		if env.Kind != store.EnvKindLocalDir {
			continue
		}
		if hasFence && env.State != "retired" {
			_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", "retired", "", o.now())
		}
		wsID := strings.TrimSpace(env.WorkspaceID)
		if wsID == "" || seenWS[wsID] {
			continue
		}
		seenWS[wsID] = true
		func() {
			unlockWS := o.acquireLocalWorkspaceLock(wsID)
			defer unlockWS()
			if o.workspaceHasNonRetiredAgent(wsID) {
				return
			}
			if o.testAfterWorkspaceHasNonRetiredCheckHook != nil {
				o.testAfterWorkspaceHasNonRetiredCheckHook(wsID)
			}
			if cerr := cleaner.Cleanup(ctx, wsID); cerr != nil {
				fmt.Fprintf(os.Stderr, "yoke: WARNING: failed to clean up local workspace %s for retired agent %s: %v\n", wsID, aid, cerr)
			}
		}()
	}
}

func (o *Orchestrator) workspaceHasNonRetiredAgent(wsID string) bool {
	res, err := o.cfg.Store.ResolveRef("ws:" + wsID)
	if err != nil {
		// Fail safe on transient store errors so we never delete a sibling agent's shared store.
		return !errors.Is(err, store.ErrNotFound)
	}
	for _, a := range res.Agents {
		if a.State != store.AgentStateRetired {
			return true
		}
	}
	return false
}

// RetireAgentWithCommit unifies direct Orchestrator.RetireAgent and the HTTP API retire
// endpoint onto ONE shared post-commit cleanup code path (Fix #7): live handles are prepared
// first without deleting snapshots, commitFn atomically commits retirement, and Zone 1 remote
// workspace snapshots/worktrees/manifests are deleted strictly AFTER commitFn returns nil.
func (o *Orchestrator) RetireAgentWithCommit(
	ctx context.Context,
	agentID string,
	childPolicy store.RetireChildPolicy,
	commitFn func(store.RetireChildPolicy) (store.Agent, error),
) (store.Agent, error) {
	return o.RetireAgentWithOptions(ctx, agentID, childPolicy, RetireOptions{}, commitFn)
}

// RetireAgent tears down live managed handles, atomically retires agent(s) in store.Store,
// and cleans up persisted Zone 1 remote workspace snapshots ONLY AFTER retire commits (Fix #7).
func (o *Orchestrator) RetireAgent(ctx context.Context, agentID string, childPolicy store.RetireChildPolicy) (store.Agent, error) {
	return o.RetireAgentWithCommit(ctx, agentID, childPolicy, nil)
}

func collectRetireTargetsBottomUp(node *store.AgentTreeNode, out *[]store.Agent) {
	if node == nil {
		return
	}
	for _, ch := range node.Children {
		collectRetireTargetsBottomUp(ch, out)
	}
	if node.Agent.State != store.AgentStateRetired {
		*out = append(*out, node.Agent)
	}
}

func (o *Orchestrator) clearAwake(id string) {
	o.mu.Lock()
	delete(o.awake, id)
	o.mu.Unlock()
	if o.cfg.Driver != nil {
		o.cfg.Driver.TrackActive(id, false)
	}
}

func (o *Orchestrator) beginAwakeTurn(id, taskID string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	if h, ok := o.awake[id]; ok {
		h.activeTaskID = taskID
		h.turnSeq++
		o.awake[id] = h
		return h.turnSeq
	}
	return 0
}

func (o *Orchestrator) setAwakeMeta(id, taskID string, setTask bool, turnSeq int) {
	o.mu.Lock()
	if h, ok := o.awake[id]; ok {
		if setTask {
			h.activeTaskID = taskID
		}
		if turnSeq > 0 {
			// While a turn is active, the adapter's trusted TurnSeq is authoritative
			// (overwrite, not max) so an early RunTask return before the adapter
			// incremented its own counter cannot leave h.turnSeq permanently ahead
			// for the rest of the wake.
			if (!o.testMutantMaxOnlyTurnSeq && h.activeTaskID != "") || turnSeq > h.turnSeq {
				h.turnSeq = turnSeq
			}
		}
		o.awake[id] = h
	}
	o.mu.Unlock()
}

// CurrentTurnSeq returns the latest trusted turn sequence number observed for an awake agent, or 0 if unknown/asleep.
func (o *Orchestrator) CurrentTurnSeq(agentID string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	if h, ok := o.awake[strings.TrimSpace(agentID)]; ok {
		return h.turnSeq
	}
	return 0
}
