package orchestrator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/store"
)

type turnEventSink struct {
	orch                       *Orchestrator
	ctx                        context.Context
	curFence                   func() store.LeaderFence
	agentID, sessionID, taskID string
	next                       adapter.EventSink

	agentBudgetUSD  float64
	priorCostUSD    float64
	onBudgetOverrun func(reason string)

	budgetMu          sync.Mutex
	midTurnCostUSD    float64
	budgetExceeded    bool
	budgetOverrunText string
}

func (s *turnEventSink) recordMidTurnCost(stepDelta, cumulativeTotal float64, ev adapter.Event) {
	if s.agentBudgetUSD <= 0 {
		return
	}
	var (
		trigger bool
		reason  string
	)
	s.budgetMu.Lock()
	if cumulativeTotal > 0 && cumulativeTotal > s.midTurnCostUSD {
		s.midTurnCostUSD = cumulativeTotal
	} else if stepDelta > 0 {
		s.midTurnCostUSD += stepDelta
	}
	totalSpend := s.priorCostUSD + s.midTurnCostUSD
	if !s.budgetExceeded && totalSpend >= s.agentBudgetUSD {
		s.budgetExceeded = true
		reason = fmt.Sprintf("mid-turn budget overrun: agent %q spend $%.4f reached budget $%.4f (in-flight turn killed)", s.agentID, totalSpend, s.agentBudgetUSD)
		s.budgetOverrunText = reason
		trigger = true
	}
	s.budgetMu.Unlock()

	if trigger {
		overrunEv := adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     s.orch.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          "budget.overrun",
			AgentID:       s.agentID,
			SessionID:     s.sessionID,
			TaskID:        s.taskID,
			TurnSeq:       ev.TurnSeq,
			Harness:       ev.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"budget_usd":     s.agentBudgetUSD,
				"prior_cost_usd": s.priorCostUSD,
				"turn_cost_usd":  s.midTurnCostUSD,
				"reason":         reason,
			},
		}
		s.orch.publishAdapterEvent(overrunEv)
		if s.next != nil {
			s.next.EmitEvent(overrunEv)
		}
		if s.onBudgetOverrun != nil {
			s.onBudgetOverrun(reason)
		}
	}
}

func (s *turnEventSink) budgetOverrunStatus() (exceeded bool, reason string, observedCost float64) {
	s.budgetMu.Lock()
	defer s.budgetMu.Unlock()
	return s.budgetExceeded, s.budgetOverrunText, s.midTurnCostUSD
}

func (s *turnEventSink) EmitEvent(ev adapter.Event) {
	ev.AgentID, ev.SessionID, ev.TaskID = firstNonEmpty(ev.AgentID, s.agentID), firstNonEmpty(ev.SessionID, s.sessionID), firstNonEmpty(ev.TaskID, s.taskID)
	if ev.Trusted && ev.TurnSeq > 0 {
		s.orch.setAwakeMeta(ev.AgentID, "", false, ev.TurnSeq)
	}
	s.orch.publishAdapterEvent(ev)
	if s.next != nil {
		s.next.EmitEvent(ev)
	}
	if ev.Trusted && ev.Layer == adapter.LayerHarness && ev.Type == "usage.step" && ev.Payload != nil {
		var stepCost, totalCost float64
		if f, ok := ev.Payload["cost_usd"].(float64); ok {
			stepCost = f
		}
		if f, ok := ev.Payload["total_cost_usd"].(float64); ok {
			totalCost = f
		}
		if stepCost > 0 || totalCost > 0 {
			s.recordMidTurnCost(stepCost, totalCost, ev)
		}
	}
	if ev.Trusted && ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.blocked" {
		_, _ = s.orch.HandleBlocked(s.ctx, s.curFence(), ev)
	}
}

func (s *turnEventSink) EmitUsage(u adapter.UsageRecord) {
	if s.next != nil {
		s.next.EmitUsage(u)
	}
}

func generateApprovalNonce() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate approval nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func extractBlockedFields(ev adapter.Event) (kind, reqID, tool, summary string, hop int, rawJSON string) {
	p := ev.Payload
	if len(p) == 0 && len(ev.RawPayload) > 0 {
		_ = json.Unmarshal(ev.RawPayload, &p)
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if s, ok := p[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}
	reqID, tool = str("request_id", "adapter_request_id"), str("tool_name", "tool")
	summary = firstNonEmpty(str("summary", "question", "message"), tool)
	if kind = strings.ToLower(str("kind", "blocked_kind")); kind == "" {
		kind = map[bool]string{true: "approval", false: "input"}[reqID != ""]
	}
	if f, ok := p["hop"].(float64); ok {
		hop = int(f)
	} else if n, ok := p["hop"].(int); ok {
		hop = n
	} else if n64, ok := p["hop"].(int64); ok {
		hop = int(n64)
	}
	if len(ev.RawPayload) > 0 {
		rawJSON = string(ev.RawPayload)
	} else if b, err := json.Marshal(p); err == nil && len(p) > 0 {
		rawJSON = string(b)
	}
	return kind, reqID, tool, summary, hop, firstNonEmpty(strings.TrimSpace(rawJSON), "{}")
}

// HandleBlocked enforces D2.6 / D8.3 blocked routing and commits agent blocked state, approval nonce
// (bound to agent_id, adapter_request_id, fence_token), optional parent wake, and transactional
// outbox blocked_notice rows atomically under the leader fence.
func (o *Orchestrator) HandleBlocked(ctx context.Context, fence store.LeaderFence, ev adapter.Event) (store.Approval, error) {
	kind, reqID, tool, summary, hop, rawJSON := extractBlockedFields(ev)
	now := o.now()
	switch kind {
	case "approval":
		return o.recordHumanBlocked(fence, ev, "approval", "human_approval_required", reqID, tool, summary, rawJSON, "", true, now)
	case "auth":
		authErr := "credential broker unavailable"
		if o.cfg.CredentialBroker != nil {
			if berr := o.cfg.CredentialBroker(ctx, ev.AgentID, json.RawMessage(rawJSON)); berr == nil {
				return store.Approval{}, nil
			} else {
				authErr = berr.Error()
			}
		}
		return o.recordHumanBlocked(fence, ev, "auth", "credential_refresh_failed", reqID, tool, summary, rawJSON, authErr, false, now)
	default:
		parentID, _ := o.cfg.Store.GetAgentParentID(ev.AgentID)
		routeToParent, reason := false, "no_parent"
		if hop >= 1 {
			reason = "max_hop_exceeded"
		} else if parentID != "" {
			if parent, perr := o.cfg.Store.GetAgent(parentID); perr == nil {
				switch {
				case parent.State == store.AgentStateRetired:
					reason = "parent_retired_bypass"
				case parent.State == store.AgentStateSleeping:
					reason = "parent_sleeping_bypass"
				case parent.Blocked && parent.BlockedKind == "input":
					reason = "max_hop_exceeded"
				default:
					routeToParent = true
				}
			}
		}
		if !routeToParent {
			return o.recordHumanBlocked(fence, ev, "input", reason, reqID, tool, summary, rawJSON, "", true, now)
		}
		nonce, err := generateApprovalNonce()
		if err != nil {
			return store.Approval{}, err
		}
		app, err := o.cfg.Store.RecordAgentBlocked(fence, store.RecordBlockedReq{
			Nonce: nonce, AgentID: ev.AgentID, SessionID: ev.SessionID, AdapterRequestID: reqID, Kind: "input",
			Summary: summary, PayloadJSON: rawJSON, TurnSeq: ev.TurnSeq, MintApproval: true, BlockedTimeoutAt: now.Add(o.cfg.BlockedTimeout),
			ParentInboxReq: &store.EnqueueInboxReq{AgentID: parentID, SenderID: ev.AgentID, Mode: "follow_up", Urgency: "immediate", IdempotencyKey: "blocked_input:" + nonce, Body: fmt.Sprintf("[CHILD INPUT NEEDED: %s | nonce=%s] %s", ev.AgentID, nonce, summary)},
		}, now)
		if err != nil {
			o.checkLeaseLost(err)
			return store.Approval{}, err
		}
		o.Notify()
		return app, nil
	}
}

func (o *Orchestrator) recordHumanBlocked(fence store.LeaderFence, ev adapter.Event, kind, reason, reqID, tool, summary, rawJSON, errMsg string, mint bool, now time.Time) (store.Approval, error) {
	nonce := ""
	if mint {
		var err error
		if nonce, err = generateApprovalNonce(); err != nil {
			return store.Approval{}, err
		}
	}
	noticeMap := map[string]any{"kind": kind, "reason": reason, "agent_id": ev.AgentID, "session_id": ev.SessionID, "turn_seq": ev.TurnSeq, "summary": summary}
	for k, v := range map[string]string{"nonce": nonce, "adapter_request_id": reqID, "tool_name": tool, "error": errMsg} {
		if v != "" {
			noticeMap[k] = v
		}
	}
	notice, _ := json.Marshal(noticeMap)
	dedupe := firstNonEmpty(map[bool]string{true: "blocked:" + nonce}[nonce != ""], fmt.Sprintf("%s:%s:%d:%s", kind, ev.AgentID, ev.TurnSeq, firstNonEmpty(reqID, now.Format(tsLayout))))
	app, err := o.cfg.Store.RecordAgentBlocked(fence, store.RecordBlockedReq{
		Nonce: nonce, AgentID: ev.AgentID, SessionID: ev.SessionID, AdapterRequestID: reqID, Kind: kind,
		Summary: summary, PayloadJSON: rawJSON, TurnSeq: ev.TurnSeq, MintApproval: mint,
		OutboxItems: []store.OutboxItem{{Kind: "blocked_notice", DedupeKey: dedupe, PayloadJSON: string(notice)}},
	}, now)
	if err != nil {
		o.checkLeaseLost(err)
		return store.Approval{}, err
	}
	o.notifyOutbox()
	return app, nil
}

// ResolveApproval atomically consumes a single-use approval nonce once, emits a C6 approval.resolved
// event, and answers a live in-flight permission prompt (if awake on matching leader fence) or wakes via inbox.
func (o *Orchestrator) ResolveApproval(ctx context.Context, nonce, decision, approverID, replyText string) (store.Approval, error) {
	return o.ResolveApprovalWithMeta(ctx, nonce, decision, store.ApprovalResolutionMeta{ApproverID: approverID, PeerUID: -1}, replyText)
}

// ResolveApprovalWithMeta consumes a single-use approval nonce with full server-derived approver provenance.
func (o *Orchestrator) ResolveApprovalWithMeta(ctx context.Context, nonce, decision string, meta store.ApprovalResolutionMeta, replyText string) (store.Approval, error) {
	now := o.now()
	app, err := o.cfg.Store.ResolveApprovalWithMeta(nonce, decision, meta, now)
	if err != nil {
		return store.Approval{}, err
	}
	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6, Timestamp: now, Layer: adapter.LayerLifecycle,
			Type: "approval.resolved", AgentID: app.AgentID, SessionID: app.SessionID, TurnSeq: app.TurnSeq, Trusted: true,
			Payload: map[string]any{
				"nonce": app.Nonce, "kind": app.Kind, "decision": app.Decision, "approver_id": app.ApproverID,
				"transport": app.ApproverTransport, "peer_uid": app.ApproverUID, "peer_pid": app.ApproverPID, "surface": app.ApproverSurface,
				"adapter_request_id": app.AdapterRequestID, "fence_token": app.FenceToken, "reply_text": replyText,
			},
		})
	}
	curFence, hasFence := o.leader.Fence()
	if app.Kind == "approval" && app.AdapterRequestID != "" && o.isAwake(app.AgentID) && hasFence && (app.FenceToken == 0 || curFence.FenceToken == app.FenceToken) {
		if _, adp, aerr := o.adapterForAgent(app.AgentID); aerr == nil {
			beh := map[bool]adapter.PermissionBehavior{true: adapter.PermissionDeny, false: adapter.PermissionAllow}[app.Decision == "deny"]
			perr := adp.RespondPermission(ctx, adapter.PermissionDecision{AgentID: app.AgentID, RequestID: app.AdapterRequestID, Behavior: beh, Reason: replyText})
			if perr == nil {
				return app, nil
			}
			if !errors.Is(perr, adapter.ErrNotAwake) && !errors.Is(perr, adapter.ErrPermissionNotFound) {
				return app, perr
			}
		}
	}
	body := fmt.Sprintf("[APPROVAL RESOLVED: %s | decision=%s | nonce=%s]", app.Kind, app.Decision, app.Nonce)
	if txt := strings.TrimSpace(replyText); txt != "" {
		body += " " + txt
	}
	if _, err := o.cfg.Store.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{AgentID: app.AgentID, SenderID: firstNonEmpty(app.ApproverID, "approver"), SenderPrincipal: firstNonEmpty(app.ApproverPrincipal, meta.ApproverPrincipal), Mode: "follow_up", Urgency: "immediate", IdempotencyKey: "approval:" + app.Nonce, Body: body}, now); err != nil {
		return app, err
	}
	o.Notify()
	return app, nil
}

func (o *Orchestrator) handleBlockedTimeout(fence store.LeaderFence, tm store.WakeTimer, now time.Time) error {
	var meta struct{ Nonce, Kind, Summary string }
	_ = json.Unmarshal([]byte(tm.PayloadJSON), &meta)
	if meta.Nonce != "" {
		if app, err := o.cfg.Store.GetApproval(meta.Nonce); err == nil {
			if app.ResolvedAt != "" {
				return nil
			}
			meta.Kind, meta.Summary = firstNonEmpty(meta.Kind, app.Kind), firstNonEmpty(meta.Summary, app.Summary)
		}
	}
	agt, err := o.cfg.Store.GetAgent(tm.AgentID)
	if err != nil || agt.State == store.AgentStateRetired {
		return nil
	}
	payload, _ := json.Marshal(map[string]any{"kind": firstNonEmpty(meta.Kind, "input"), "reason": "blocked_timeout", "agent_id": tm.AgentID, "nonce": meta.Nonce, "summary": meta.Summary, "timer_id": tm.ID})
	if err = o.cfg.Store.TransitionAgentState(fence, tm.AgentID, agt.State, agt.IdleWarmUntil, []store.OutboxItem{{
		Kind: "blocked_notice", DedupeKey: fmt.Sprintf("blocked_timeout:%s:%s:%d", tm.AgentID, meta.Nonce, tm.ID), PayloadJSON: string(payload),
	}}, now); err == nil {
		o.notifyOutbox()
	}
	return err
}

func (o *Orchestrator) preserveOpenBlocked(req *store.CommitTurnOutcomeReq, agentID string, now time.Time) {
	if openApp, err := o.cfg.Store.HasOpenApprovals(agentID, now); err == nil && openApp {
		if latest, err := o.cfg.Store.GetAgent(agentID); err == nil && latest.Blocked {
			req.Blocked, req.BlockedKind, req.BlockedPayloadJSON = true, latest.BlockedKind, latest.BlockedPayloadJSON
			if ts, perr := time.Parse(time.RFC3339Nano, latest.BlockedAt); perr == nil {
				req.BlockedAt = ts
			}
		}
	}
}
