package orchestrator

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

// AgentLifecyclePhase is the closed, typed enum of orchestrator lifecycle phases emitted
// on live agent SSE streams and status views. Never emit ad-hoc phase strings.
type AgentLifecyclePhase string

const (
	PhaseBooting      AgentLifecyclePhase = "booting"
	PhaseHydrating    AgentLifecyclePhase = "hydrating"
	PhaseRehydrating  AgentLifecyclePhase = "rehydrating"
	PhaseReady        AgentLifecyclePhase = "ready"
	PhaseActive       AgentLifecyclePhase = "active"
	PhaseSnapshotting AgentLifecyclePhase = "snapshotting"
	PhaseIdleWarm     AgentLifecyclePhase = "idle_warm"
	PhaseSleeping     AgentLifecyclePhase = "sleeping"
	PhaseHeld         AgentLifecyclePhase = "held"
	PhaseDegraded     AgentLifecyclePhase = "degraded"
	PhaseError        AgentLifecyclePhase = "error"
	PhaseRetired      AgentLifecyclePhase = "retired"
)

// RemoteLifecyclePhase aliases AgentLifecyclePhase for callers referring to remote lifecycle transitions.
type RemoteLifecyclePhase = AgentLifecyclePhase

var allLifecyclePhases = []AgentLifecyclePhase{
	PhaseBooting,
	PhaseHydrating,
	PhaseRehydrating,
	PhaseReady,
	PhaseActive,
	PhaseSnapshotting,
	PhaseIdleWarm,
	PhaseSleeping,
	PhaseHeld,
	PhaseDegraded,
	PhaseError,
	PhaseRetired,
}

// AllAgentLifecyclePhases returns a copy of every valid AgentLifecyclePhase enum value.
func AllAgentLifecyclePhases() []AgentLifecyclePhase {
	out := make([]AgentLifecyclePhase, len(allLifecyclePhases))
	copy(out, allLifecyclePhases)
	return out
}

// Valid reports whether p is a known member of the AgentLifecyclePhase enum.
func (p AgentLifecyclePhase) Valid() bool {
	switch p {
	case PhaseBooting,
		PhaseHydrating,
		PhaseRehydrating,
		PhaseReady,
		PhaseActive,
		PhaseSnapshotting,
		PhaseIdleWarm,
		PhaseSleeping,
		PhaseHeld,
		PhaseDegraded,
		PhaseError,
		PhaseRetired:
		return true
	default:
		return false
	}
}

func (p AgentLifecyclePhase) String() string {
	return string(p)
}

// AgentStreamEventType classifies events streamed on GET /v1/agents/{id}/events.
type AgentStreamEventType string

const (
	StreamEventLifecycle    AgentStreamEventType = "lifecycle"
	StreamEventSubmission   AgentStreamEventType = "submission"
	StreamEventRunStart     AgentStreamEventType = "run_start"
	StreamEventThoughtDelta AgentStreamEventType = "thought_delta"
	StreamEventTextDelta    AgentStreamEventType = "text_delta"
	StreamEventToolStart    AgentStreamEventType = "tool_start"
	StreamEventToolChunk    AgentStreamEventType = "tool_chunk"
	StreamEventToolEnd      AgentStreamEventType = "tool_end"
	StreamEventCompact      AgentStreamEventType = "compact"
	StreamEventRunEnd       AgentStreamEventType = "run_end"
	StreamEventError        AgentStreamEventType = "error"
	StreamEventBlocked      AgentStreamEventType = "blocked"
	StreamEventAudit        AgentStreamEventType = "audit"
	StreamEventGap          AgentStreamEventType = "gap"
)

// Gap reasons emitted on StreamEventGap events.
const (
	GapReasonOverflow = "overflow"
	GapReasonEvicted  = "evicted"
	GapReasonReset    = "reset"
)

// AgentStreamEvent is the redacted, sequence-numbered SSE payload delivered for managed agents.
type AgentStreamEvent struct {
	Epoch          string               `json:"epoch,omitempty"`
	Seq            int64                `json:"seq"`
	Type           AgentStreamEventType `json:"type"`
	AgentID        string               `json:"agent_id"`
	SessionID      string               `json:"session_id,omitempty"`
	TaskID         string               `json:"task_id,omitempty"`
	TurnSeq        int                  `json:"turn_seq,omitempty"`
	Phase          AgentLifecyclePhase  `json:"phase,omitempty"`
	AgentState     store.AgentState     `json:"agent_state,omitempty"`
	EnvState       string               `json:"env_state,omitempty"`
	SnapshotID     string               `json:"snapshot_id,omitempty"`
	AgentRole      string               `json:"agent_role,omitempty"`
	Source         string               `json:"source,omitempty"`
	DeliveryMode   string               `json:"delivery_mode,omitempty"`
	Text           string               `json:"text,omitempty"`
	CallID         string               `json:"call_id,omitempty"`
	ToolName       string               `json:"tool_name,omitempty"`
	ToolArgs       string               `json:"tool_args,omitempty"`
	DurationMs     int64                `json:"duration_ms,omitempty"`
	IsError        bool                 `json:"is_error,omitempty"`
	InputTokens    int                  `json:"input_tokens,omitempty"`
	CachedTokens   int                  `json:"cached_tokens,omitempty"`
	OutputTokens   int                  `json:"output_tokens,omitempty"`
	CostUSD        float64              `json:"cost_usd,omitempty"`
	Reason         string               `json:"reason,omitempty"`
	MissedAfterSeq int64                `json:"missed_after_seq,omitempty"`
	CurrentSeq     int64                `json:"current_seq,omitempty"`
	// Sleep-tier lifecycle fields (set only on tiered suspend and wake events).
	SleepTier              string `json:"sleep_tier,omitempty"`
	FilesystemGenerationID string `json:"filesystem_generation_id,omitempty"`
	WakePath               string `json:"wake_path,omitempty"`
	FallbackReason         string `json:"fallback_reason,omitempty"`
	Timestamp              string `json:"timestamp"`
}

const (
	defaultAgentEventSubscriberBuffer = 128
	defaultAgentEventHistoryLimit     = 256
	maxHistoryFieldBytes              = 8 * 1024
	historyTruncationSuffix           = "... [truncated]"
)

func truncateHistoryFieldBytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes - len(historyTruncationSuffix)
	if cut <= 0 {
		return historyTruncationSuffix
	}
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + historyTruncationSuffix
}

func capEventForHistory(ev AgentStreamEvent) AgentStreamEvent {
	ev.Text = truncateHistoryFieldBytes(ev.Text, maxHistoryFieldBytes)
	ev.ToolArgs = truncateHistoryFieldBytes(ev.ToolArgs, maxHistoryFieldBytes)
	return ev
}

type agentEventSub struct {
	agentID string
	epoch   string
	cap     int
	out     chan AgentStreamEvent
	notify  chan struct{}
	stop    chan struct{}

	mu                sync.Mutex
	queue             []AgentStreamEvent
	inOverflow        bool
	missedAfterSeq    int64
	latestOverflowSeq int64
	lastQueuedSeq     int64
	draining          bool
	closed            bool
	stopOnce          sync.Once
}

func newAgentEventSub(agentID, epoch string, bufSize int, afterSeq int64) *agentEventSub {
	if bufSize <= 0 {
		bufSize = defaultAgentEventSubscriberBuffer
	}
	sub := &agentEventSub{
		agentID:       agentID,
		epoch:         epoch,
		cap:           bufSize,
		out:           make(chan AgentStreamEvent, 1),
		notify:        make(chan struct{}, 1),
		stop:          make(chan struct{}),
		queue:         make([]AgentStreamEvent, 0, min(bufSize, 32)),
		lastQueuedSeq: afterSeq,
	}
	go sub.pump()
	return sub
}

func (s *agentEventSub) signal() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// enqueue is strictly O(1) and NEVER blocks the caller (engine or orchestrator).
// When the subscriber's bounded queue is full, excess events transition the subscriber
// into overflow state and coalesce into a single gap marker once space opens.
func (s *agentEventSub) enqueue(ev AgentStreamEvent) {
	s.mu.Lock()
	if s.closed || s.draining {
		s.mu.Unlock()
		return
	}
	if s.inOverflow {
		if ev.Seq > s.latestOverflowSeq {
			s.latestOverflowSeq = ev.Seq
		}
		s.mu.Unlock()
		s.signal()
		return
	}
	if len(s.queue) >= s.cap {
		s.inOverflow = true
		if len(s.queue) > 0 {
			s.missedAfterSeq = s.queue[len(s.queue)-1].Seq
		} else {
			s.missedAfterSeq = s.lastQueuedSeq
		}
		s.latestOverflowSeq = ev.Seq
		s.mu.Unlock()
		s.signal()
		return
	}
	s.queue = append(s.queue, ev)
	if ev.Seq > s.lastQueuedSeq {
		s.lastQueuedSeq = ev.Seq
	}
	s.mu.Unlock()
	s.signal()
}

// enqueueGapEvent queues a synthetic gap event (reason="evicted" or reason="reset")
// ahead of subsequent live events without entering overflow state.
func (s *agentEventSub) enqueueGapEvent(reason string, missedAfterSeq, currentSeq int64, text string) {
	s.mu.Lock()
	if s.closed || s.draining {
		s.mu.Unlock()
		return
	}
	gap := AgentStreamEvent{
		Epoch:          s.epoch,
		Seq:            currentSeq,
		Type:           StreamEventGap,
		AgentID:        s.agentID,
		Reason:         reason,
		MissedAfterSeq: missedAfterSeq,
		CurrentSeq:     currentSeq,
		Text:           text,
		Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
	}
	s.queue = append(s.queue, gap)
	if currentSeq > s.lastQueuedSeq {
		s.lastQueuedSeq = currentSeq
	}
	s.mu.Unlock()
	s.signal()
}

func (s *agentEventSub) closeAfterDrain() {
	s.mu.Lock()
	if !s.closed {
		s.draining = true
	}
	s.mu.Unlock()
	s.signal()
}

func (s *agentEventSub) close() {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.queue = nil
		s.inOverflow = false
		s.mu.Unlock()
		close(s.stop)
	})
}

func (s *agentEventSub) nextEvent() (ev AgentStreamEvent, ok bool, done bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return AgentStreamEvent{}, false, true
	}
	if len(s.queue) > 0 {
		ev = s.queue[0]
		s.queue[0] = AgentStreamEvent{}
		s.queue = s.queue[1:]
		if len(s.queue) == 0 {
			s.queue = s.queue[:0]
		}
		return ev, true, false
	}
	if s.inOverflow {
		gap := AgentStreamEvent{
			Epoch:          s.epoch,
			Seq:            s.latestOverflowSeq,
			Type:           StreamEventGap,
			AgentID:        s.agentID,
			Reason:         GapReasonOverflow,
			MissedAfterSeq: s.missedAfterSeq,
			CurrentSeq:     s.latestOverflowSeq,
			Text:           fmt.Sprintf("stream overflow: missed events after seq %d through %d; resync required", s.missedAfterSeq, s.latestOverflowSeq),
			Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
		}
		s.inOverflow = false
		if s.latestOverflowSeq > s.lastQueuedSeq {
			s.lastQueuedSeq = s.latestOverflowSeq
		}
		return gap, true, false
	}
	if s.draining {
		return AgentStreamEvent{}, false, true
	}
	return AgentStreamEvent{}, false, false
}

func (s *agentEventSub) pump() {
	defer close(s.out)
	for {
		for {
			ev, ok, done := s.nextEvent()
			if done {
				return
			}
			if !ok {
				break
			}
			select {
			case s.out <- ev:
			case <-s.stop:
				return
			}
		}
		select {
		case <-s.stop:
			return
		case <-s.notify:
		}
	}
}

type agentEventChannel struct {
	// redactMu guards redactor across both redaction and the h.mu seq++/append/enqueue step.
	// Strict lock hierarchy: ch.redactMu -> h.mu -> sub.mu (never acquire ch.redactMu under h.mu).
	redactMu sync.Mutex
	redactor *streamSecretRedactor

	// Protected by h.mu:
	seq     int64
	phase   AgentLifecyclePhase
	history []AgentStreamEvent
	subs    map[*agentEventSub]struct{}
	closed  bool
}

const maxDeletedAgents = 16384

type agentEventHub struct {
	mu            sync.Mutex
	epoch         string
	historyLimit  int
	defaultBuf    int
	closed        bool
	channels      map[string]*agentEventChannel
	deletedAgents map[string]struct{}
	deletedOrder  []string
}

func newAgentEventHub(defaultBuf, historyLimit int) *agentEventHub {
	if defaultBuf <= 0 {
		defaultBuf = defaultAgentEventSubscriberBuffer
	}
	if historyLimit <= 0 {
		historyLimit = defaultAgentEventHistoryLimit
	}
	return &agentEventHub{
		epoch:         strings.ReplaceAll(uuid.NewString(), "-", "")[:12],
		historyLimit:  historyLimit,
		defaultBuf:    defaultBuf,
		channels:      make(map[string]*agentEventChannel),
		deletedAgents: make(map[string]struct{}),
	}
}

func (h *agentEventHub) isDeletedLocked(agentID string) bool {
	if h.deletedAgents == nil {
		return false
	}
	_, ok := h.deletedAgents[agentID]
	return ok
}

// markDeletedLocked records agentID as retired/deleted so late publishes cannot
// resurrect a fresh channel and redactor for it. NOTE: Agent IDs are currently
// never reused; any future unretire or respawn-same-agent-ID feature MUST clear
// the agentID entry from deletedAgents before publishing events for it again.
func (h *agentEventHub) markDeletedLocked(agentID string) {
	if h.deletedAgents == nil {
		h.deletedAgents = make(map[string]struct{})
	}
	if _, exists := h.deletedAgents[agentID]; exists {
		return
	}
	for len(h.deletedAgents) >= maxDeletedAgents && len(h.deletedOrder) > 0 {
		oldest := h.deletedOrder[0]
		h.deletedOrder = h.deletedOrder[1:]
		delete(h.deletedAgents, oldest)
	}
	h.deletedAgents[agentID] = struct{}{}
	h.deletedOrder = append(h.deletedOrder, agentID)
}

func (h *agentEventHub) Epoch() string {
	return h.epoch
}

func (h *agentEventHub) channelLocked(agentID string) *agentEventChannel {
	ch, ok := h.channels[agentID]
	if !ok {
		ch = &agentEventChannel{
			redactor: newStreamSecretRedactor(),
			subs:     make(map[*agentEventSub]struct{}),
		}
		h.channels[agentID] = ch
	}
	return ch
}

// publish redacts ev once per agent channel under ch.redactMu (outside h.mu so one
// agent's redaction never stalls other agents), then acquires h.mu while still holding
// ch.redactMu (strict lock order: ch.redactMu -> h.mu -> sub.mu) to assign monotonic
// ch.seq++, append already-redacted frames to history, and enqueue into all subscribers.
// When a delta is buffered inside the stream redactor (not yet emitted) or dropped because
// the hub or agent channel is closed/deleted, publish returns a zero AgentStreamEvent (Seq == 0).
// Returns an error instead of panicking on an invalid AgentLifecyclePhase.
func (h *agentEventHub) publish(ev AgentStreamEvent) (AgentStreamEvent, error) {
	agentID := strings.TrimSpace(ev.AgentID)
	if agentID == "" {
		return AgentStreamEvent{}, fmt.Errorf("agent_id is required")
	}
	ev.AgentID = agentID
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if ev.Type == StreamEventLifecycle && !ev.Phase.Valid() {
		return AgentStreamEvent{}, fmt.Errorf("invalid AgentLifecyclePhase %q", ev.Phase)
	}

	h.mu.Lock()
	if h.closed || h.isDeletedLocked(agentID) {
		h.mu.Unlock()
		return AgentStreamEvent{}, nil
	}
	ch := h.channelLocked(agentID)
	h.mu.Unlock()

	ch.redactMu.Lock()
	defer ch.redactMu.Unlock()
	if ch.redactor == nil {
		return AgentStreamEvent{}, nil
	}

	emitted := ch.redactor.Process(ev)
	if len(emitted) == 0 {
		return AgentStreamEvent{}, nil
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || ch.closed {
		return AgentStreamEvent{}, nil
	}
	var last AgentStreamEvent
	for _, outEv := range emitted {
		ch.seq++
		outEv.Epoch = h.epoch
		outEv.Seq = ch.seq
		if outEv.Type == StreamEventLifecycle && outEv.Phase.Valid() {
			ch.phase = outEv.Phase
		}
		ch.history = append(ch.history, capEventForHistory(outEv))
		if len(ch.history) > h.historyLimit {
			excess := len(ch.history) - h.historyLimit
			copy(ch.history, ch.history[excess:])
			for i := len(ch.history) - excess; i < len(ch.history); i++ {
				ch.history[i] = AgentStreamEvent{}
			}
			ch.history = ch.history[:h.historyLimit]
		}
		// Enqueue under h.mu (strict lock order: ch.redactMu -> h.mu -> sub.mu; sub.enqueue is O(1)).
		for sub := range ch.subs {
			sub.enqueue(outEv)
		}
		last = outEv
	}
	return last, nil
}

func (h *agentEventHub) subscribe(agentID, reqEpoch string, afterSeq int64, bufSize int) (<-chan AgentStreamEvent, func()) {
	agentID = strings.TrimSpace(agentID)
	reqEpoch = strings.TrimSpace(reqEpoch)
	if bufSize <= 0 {
		bufSize = h.defaultBuf
	}
	sub := newAgentEventSub(agentID, h.epoch, bufSize, afterSeq)

	h.mu.Lock()
	if h.closed || h.isDeletedLocked(agentID) {
		h.mu.Unlock()
		sub.close()
		return sub.out, func() {}
	}
	ch := h.channelLocked(agentID)
	switch {
	case reqEpoch != "" && reqEpoch != h.epoch:
		sub.enqueueGapEvent(
			GapReasonReset,
			afterSeq,
			ch.seq,
			fmt.Sprintf("stream epoch changed (%s -> %s); reset cursor and resync", reqEpoch, h.epoch),
		)
	case afterSeq > ch.seq:
		sub.enqueueGapEvent(
			GapReasonReset,
			afterSeq,
			ch.seq,
			fmt.Sprintf("stream sequence reset (after_seq=%d > current=%d); reset cursor and resync", afterSeq, ch.seq),
		)
	case afterSeq > 0 && afterSeq < ch.seq:
		oldestSeq := int64(0)
		if len(ch.history) > 0 {
			oldestSeq = ch.history[0].Seq
		}
		if oldestSeq == 0 || afterSeq < oldestSeq-1 {
			sub.enqueueGapEvent(
				GapReasonEvicted,
				afterSeq,
				ch.seq,
				fmt.Sprintf("stream history evicted after seq %d (current=%d); refetch /logs tail", afterSeq, ch.seq),
			)
		} else {
			for _, histEv := range ch.history {
				if histEv.Seq > afterSeq {
					sub.enqueue(histEv)
				}
			}
		}
	}
	ch.subs[sub] = struct{}{}
	h.mu.Unlock()

	unsub := func() {
		h.mu.Lock()
		if cur, ok := h.channels[agentID]; ok {
			delete(cur.subs, sub)
		}
		h.mu.Unlock()
		sub.close()
	}
	return sub.out, unsub
}

// deleteAgent marks the agent ID as deleted (preventing late publishes from resurrecting
// a fresh channel), flushes any remaining channel redactor bytes fail-closed, and removes
// the per-agent channel and history from memory (called on agent retire) while allowing
// existing subscribers to drain queued terminal events (e.g. PhaseRetired).
// Strict lock order: ch.redactMu -> h.mu -> sub.mu.
func (h *agentEventHub) deleteAgent(agentID string) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return
	}
	h.mu.Lock()
	if !h.closed {
		h.markDeletedLocked(aid)
	}
	ch, ok := h.channels[aid]
	h.mu.Unlock()
	if !ok || ch == nil {
		return
	}

	ch.redactMu.Lock()
	var flushed []AgentStreamEvent
	if ch.redactor != nil {
		flushed = ch.redactor.Flush()
		ch.redactor = nil
	}

	h.mu.Lock()
	var subs []*agentEventSub
	if !ch.closed {
		if !h.closed {
			for _, outEv := range flushed {
				ch.seq++
				outEv.Epoch = h.epoch
				outEv.Seq = ch.seq
				for sub := range ch.subs {
					sub.enqueue(outEv)
				}
			}
		}
		ch.closed = true
		for sub := range ch.subs {
			subs = append(subs, sub)
		}
		ch.subs = nil
		ch.history = nil
		if h.channels[aid] == ch {
			delete(h.channels, aid)
		}
	}
	h.mu.Unlock()
	ch.redactMu.Unlock()

	for _, sub := range subs {
		sub.closeAfterDrain()
	}
}

func (h *agentEventHub) hasChannel(agentID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.channels[strings.TrimSpace(agentID)]
	return ok
}

func (h *agentEventHub) isDeleted(agentID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.isDeletedLocked(strings.TrimSpace(agentID))
}

func (h *agentEventHub) currentSeq(agentID string) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ch, ok := h.channels[strings.TrimSpace(agentID)]; ok {
		return ch.seq
	}
	return 0
}

func (h *agentEventHub) currentPhase(agentID string) (AgentLifecyclePhase, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ch, ok := h.channels[strings.TrimSpace(agentID)]; ok && ch.phase.Valid() {
		return ch.phase, true
	}
	return "", false
}

func (h *agentEventHub) closeAll() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	var channels []*agentEventChannel
	var all []*agentEventSub
	for _, ch := range h.channels {
		channels = append(channels, ch)
		ch.closed = true
		for sub := range ch.subs {
			all = append(all, sub)
		}
		ch.subs = nil
		ch.history = nil
	}
	h.channels = nil
	h.deletedAgents = nil
	h.deletedOrder = nil
	h.mu.Unlock()

	for _, ch := range channels {
		ch.redactMu.Lock()
		if ch.redactor != nil {
			_ = ch.redactor.Flush()
			ch.redactor = nil
		}
		ch.redactMu.Unlock()
	}
	for _, sub := range all {
		sub.close()
	}
}

// StreamEpoch returns the unique daemon-start epoch ID for the live agent SSE hub.
func (o *Orchestrator) StreamEpoch() string {
	if o.eventHub == nil {
		return ""
	}
	return o.eventHub.Epoch()
}

// SubscribeAgentEvents subscribes to live sequence-numbered events for agentID with a bounded buffer.
// If afterSeq > 0, buffered events with seq > afterSeq are replayed (or a gap event is emitted if
// older events were evicted or the daemon restarted). A slow subscriber NEVER blocks the orchestrator or engine.
func (o *Orchestrator) SubscribeAgentEvents(agentID string, afterSeq int64) (<-chan AgentStreamEvent, func()) {
	return o.SubscribeAgentEventsWithCursor(agentID, "", afterSeq, o.cfg.AgentEventBuffer)
}

// SubscribeAgentEventsWithBuffer subscribes with an explicit per-subscriber bounded buffer size.
func (o *Orchestrator) SubscribeAgentEventsWithBuffer(agentID string, afterSeq int64, bufSize int) (<-chan AgentStreamEvent, func()) {
	return o.SubscribeAgentEventsWithCursor(agentID, "", afterSeq, bufSize)
}

// SubscribeAgentEventsWithCursor subscribes using an explicit (epoch, afterSeq) cursor.
// If epoch mismatches the current hub epoch or afterSeq > current_seq, a gap(reason="reset")
// event is emitted immediately. If afterSeq fell out of the hub ring, gap(reason="evicted") is emitted.
func (o *Orchestrator) SubscribeAgentEventsWithCursor(agentID, epoch string, afterSeq int64, bufSize int) (<-chan AgentStreamEvent, func()) {
	if o.eventHub == nil {
		ch := make(chan AgentStreamEvent)
		close(ch)
		return ch, func() {}
	}
	return o.eventHub.subscribe(agentID, epoch, afterSeq, bufSize)
}

// AgentEventHistory returns a copy of the (already stream-redacted) bounded event history
// the hub retains for agentID, oldest first. It is empty after a daemon restart.
func (o *Orchestrator) AgentEventHistory(agentID string) []AgentStreamEvent {
	if o.eventHub == nil {
		return nil
	}
	return o.eventHub.historyCopy(agentID)
}

func (h *agentEventHub) historyCopy(agentID string) []AgentStreamEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch, ok := h.channels[agentID]
	if !ok {
		return nil
	}
	return append([]AgentStreamEvent(nil), ch.history...)
}

// LastAgentEventSeq returns the latest monotonic stream sequence number emitted for agentID.
func (o *Orchestrator) LastAgentEventSeq(agentID string) int64 {
	if o.eventHub == nil {
		return 0
	}
	return o.eventHub.currentSeq(agentID)
}

// HasAgentEventChannel reports whether an in-memory event hub channel currently exists for agentID (for tests/diagnostics).
func (o *Orchestrator) HasAgentEventChannel(agentID string) bool {
	if o.eventHub == nil {
		return false
	}
	return o.eventHub.hasChannel(agentID)
}

// IsAgentEventDeleted reports whether agentID's event hub channel has been deleted on retirement.
func (o *Orchestrator) IsAgentEventDeleted(agentID string) bool {
	if o.eventHub == nil {
		return false
	}
	return o.eventHub.isDeleted(agentID)
}

func (o *Orchestrator) deleteAgentEventChannel(agentID string) {
	if o.eventHub != nil {
		o.eventHub.deleteAgent(agentID)
	}
}

// CurrentLifecyclePhase returns the current typed lifecycle phase for agentID, combining
// live in-memory transitions with persisted agent/environment state as fallback.
func (o *Orchestrator) CurrentLifecyclePhase(agentID string) AgentLifecyclePhase {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return PhaseSleeping
	}
	if o.eventHub != nil {
		if p, ok := o.eventHub.currentPhase(aid); ok {
			return p
		}
	}
	if o.cfg.Store != nil {
		if detail, err := o.cfg.Store.GetAgentDetail(aid); err == nil {
			return deriveLifecyclePhaseFromDetail(detail)
		}
	}
	return PhaseSleeping
}

// DeriveLifecyclePhaseFromDetail maps persisted AgentDetail state into a valid typed AgentLifecyclePhase.
func DeriveLifecyclePhaseFromDetail(d store.AgentDetail) AgentLifecyclePhase {
	return deriveLifecyclePhaseFromDetail(d)
}

func deriveLifecyclePhaseFromDetail(d store.AgentDetail) AgentLifecyclePhase {
	switch d.Agent.State {
	case store.AgentStateRetired:
		return PhaseRetired
	case store.AgentStateHeld:
		return PhaseHeld
	case store.AgentStateActive:
		return PhaseActive
	}
	if d.Environment != nil {
		switch strings.ToLower(strings.TrimSpace(d.Environment.State)) {
		case "degraded":
			return PhaseDegraded
		case "error":
			return PhaseError
		}
	}
	if d.Agent.Blocked && d.Agent.BlockedKind == "snapshot_failed" {
		return PhaseDegraded
	}
	if d.Agent.Blocked && (d.Agent.BlockedKind == "launch_failed" || d.Agent.BlockedKind == workspace.BlockedKindUntrustedHarnessConfig) {
		return PhaseError
	}
	switch d.Agent.State {
	case store.AgentStateIdleWarm, store.AgentStateIdle:
		return PhaseIdleWarm
	case store.AgentStateSleeping, store.AgentStateRescheduling:
		return PhaseSleeping
	default:
		return PhaseSleeping
	}
}

// PublishAgentEvent publishes a sequence-numbered stream event to all non-blocking subscribers.
// When a delta event is buffered inside the per-agent stream redactor (not yet emitted) or
// dropped because the hub/agent channel is closed or deleted, it returns a zero event (Seq == 0).
// Returns an error if a lifecycle event carries an invalid AgentLifecyclePhase.
func (o *Orchestrator) PublishAgentEvent(ev AgentStreamEvent) (AgentStreamEvent, error) {
	if o.eventHub == nil {
		return ev, nil
	}
	if ev.Timestamp == "" {
		ev.Timestamp = o.now().Format(time.RFC3339Nano)
	}
	return o.eventHub.publish(ev)
}

func (o *Orchestrator) emitLifecyclePhase(agentID string, phase AgentLifecyclePhase, detail string, agentState store.AgentState, envState, snapshotID string) {
	o.emitSleepLifecycle(agentID, phase, detail, agentState, envState, snapshotID, sleepLifecycleFields{})
}

// sleepLifecycleFields are the optional sleep-tier fields of a lifecycle event.
type sleepLifecycleFields struct {
	Tier           string
	Generation     string
	WakePath       string
	FallbackReason string
}

// emitSleepLifecycle is emitLifecyclePhase with the sleep-tier payload fields.
func (o *Orchestrator) emitSleepLifecycle(agentID string, phase AgentLifecyclePhase, detail string, agentState store.AgentState, envState, snapshotID string, sl sleepLifecycleFields) {
	if !phase.Valid() || o.eventHub == nil || strings.TrimSpace(agentID) == "" {
		return
	}
	_, _ = o.eventHub.publish(AgentStreamEvent{
		Type:                   StreamEventLifecycle,
		AgentID:                agentID,
		TurnSeq:                o.CurrentTurnSeq(agentID),
		Phase:                  phase,
		AgentState:             agentState,
		EnvState:               envState,
		SnapshotID:             snapshotID,
		Text:                   strings.TrimSpace(detail),
		SleepTier:              sl.Tier,
		FilesystemGenerationID: sl.Generation,
		WakePath:               sl.WakePath,
		FallbackReason:         sl.FallbackReason,
		Timestamp:              o.now().Format(time.RFC3339Nano),
	})
}

func (o *Orchestrator) publishAdapterEvent(ev adapter.Event) {
	if o.eventHub == nil || strings.TrimSpace(ev.AgentID) == "" {
		return
	}
	p := ev.Payload
	if len(p) == 0 && len(ev.RawPayload) > 0 {
		_ = json.Unmarshal(ev.RawPayload, &p)
	}
	strField := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := p[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	intField := func(k string) int {
		switch v := p[k].(type) {
		case int:
			return v
		case int64:
			return int(v)
		case float64:
			return int(v)
		default:
			return 0
		}
	}
	int64Field := func(k string) int64 {
		switch v := p[k].(type) {
		case int64:
			return v
		case int:
			return int64(v)
		case float64:
			return int64(v)
		default:
			return 0
		}
	}
	floatField := func(k string) float64 {
		switch v := p[k].(type) {
		case float64:
			return v
		case int:
			return float64(v)
		case int64:
			return float64(v)
		default:
			return 0
		}
	}
	boolField := func(k string) bool {
		b, _ := p[k].(bool)
		return b
	}

	ts := ev.Timestamp.UTC().Format(time.RFC3339Nano)
	if ev.Timestamp.IsZero() {
		ts = o.now().Format(time.RFC3339Nano)
	}
	turnSeq := ev.TurnSeq
	if turnSeq == 0 {
		turnSeq = o.CurrentTurnSeq(ev.AgentID)
	}
	base := AgentStreamEvent{
		AgentID:   ev.AgentID,
		SessionID: ev.SessionID,
		TaskID:    ev.TaskID,
		TurnSeq:   turnSeq,
		AgentRole: strField("agent_role"),
		Timestamp: ts,
	}

	switch ev.Type {
	case "turn.started", "turn.run_started":
		base.Type = StreamEventRunStart
		_, _ = o.eventHub.publish(base)
	case "llm.thought":
		base.Type = StreamEventThoughtDelta
		base.Text = strField("delta", "text")
		if base.Text != "" {
			_, _ = o.eventHub.publish(base)
		}
	case "llm.response":
		base.Type = StreamEventTextDelta
		base.Text = strField("delta", "text")
		if base.Text != "" {
			_, _ = o.eventHub.publish(base)
		}
	case "tool.called":
		base.Type = StreamEventToolStart
		base.CallID = strField("call_id", "tool_use_id")
		base.ToolName = strField("tool_name", "tool")
		if rawArgs := strField("tool_args"); rawArgs != "" {
			base.ToolArgs = rawArgs
		} else if inp, ok := p["input"]; ok && inp != nil {
			if s, okStr := inp.(string); okStr {
				base.ToolArgs = s
			} else if b, err := json.Marshal(inp); err == nil {
				base.ToolArgs = string(b)
			}
		}
		_, _ = o.eventHub.publish(base)
	case "tool.output_chunk":
		base.Type = StreamEventToolChunk
		base.CallID = strField("call_id")
		base.ToolName = strField("tool_name", "tool")
		base.Text = strField("delta", "text")
		if base.Text != "" {
			_, _ = o.eventHub.publish(base)
		}
	case "tool.result":
		base.Type = StreamEventToolEnd
		base.CallID = strField("call_id", "tool_use_id")
		base.ToolName = strField("tool_name", "tool")
		base.Text = strField("content", "output")
		if base.Text == "" {
			// Some harnesses (claude-code) report structured result content.
			if c, ok := p["content"]; ok && c != nil {
				if b, err := json.Marshal(c); err == nil {
					base.Text = string(b)
				}
			}
		}
		base.IsError = boolField("is_error")
		base.DurationMs = int64Field("duration_ms")
		_, _ = o.eventHub.publish(base)
	case "session.compaction":
		base.Type = StreamEventCompact
		base.Text = strField("text")
		base.InputTokens = intField("input_tokens")
		base.OutputTokens = intField("output_tokens")
		base.CostUSD = floatField("cost_usd")
		_, _ = o.eventHub.publish(base)
	case "turn.run_completed":
		base.Type = StreamEventRunEnd
		base.InputTokens = intField("input_tokens")
		base.CachedTokens = intField("cached_tokens")
		base.OutputTokens = intField("output_tokens")
		base.CostUSD = floatField("cost_usd")
		_, _ = o.eventHub.publish(base)
	case "task.completed", "task.failed", "task.canceled":
		base.Type = StreamEventRunEnd
		base.CostUSD = floatField("cost_delta_usd")
		base.Text = strField("error")
		base.IsError = ev.Type == "task.failed"
		_, _ = o.eventHub.publish(base)
	case "session.error":
		base.Type = StreamEventError
		base.Text = strField("error", "text")
		base.IsError = true
		_, _ = o.eventHub.publish(base)
	case "agent.blocked":
		base.Type = StreamEventBlocked
		base.Text = strField("summary", "message", "tool_name")
		_, _ = o.eventHub.publish(base)
	}
}
