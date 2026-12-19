package web

import (
	"encoding/json"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
)

const (
	traceMaxTurns        = 5   // most recent turns shown
	traceCollapsedItems  = 40  // items shown per turn before the rest is folded away
	traceResultPreview   = 400 // bytes of a tool result shown inline
	traceMaxFieldBytes   = 16 * 1024
	traceMaxAllItems     = 2000 // hard cap even when the full trace is requested
	tracePollEverySecond = 2
)

// TraceItem is one entry of a turn's agent trace: thinking, a tool call card, or an error.
type TraceItem struct {
	Kind       string // "thinking" | "tool" | "error"
	Text       string // thinking text or error text (redacted)
	Preview    string // one-line thinking preview
	CallID     string
	Name       string
	Icon       string
	Summary    string // compact args summary
	ArgsPretty string
	Status     string // "running" | "ok" | "error"
	Duration   string
	Result     string // redacted, capped full result
	ResultHead string // redacted preview
	HasMore    bool   // result longer than the preview
}

// TraceTurn groups the trace items of one turn.
type TraceTurn struct {
	TaskID    string
	TurnSeq   int
	Items     []TraceItem // the items shown inline (most recent traceCollapsedItems)
	Earlier   []TraceItem // folded-away older items, rendered only when the full trace is requested
	EarlierN  int
	HasError  bool
	Running   bool
	ToolCount int
	Summary   string
}

// AgentTrace is the Web UI view model of the agent trace fragment.
type AgentTrace struct {
	AgentID  string
	Running  bool // poll while true
	All      bool
	PollSecs int
	Turns    []TraceTurn
	Source   string // "events" (live ring) | "messages" (durable transcript) | ""
}

func scrubTrace(s string) string {
	s = api.ScrubLogSecrets(s)
	if len(s) > traceMaxFieldBytes {
		cut := traceMaxFieldBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "... [truncated]"
	}
	return s
}

func newToolItem(callID, name, rawArgs string) TraceItem {
	name = scrubTrace(name)
	args := scrubTrace(rawArgs)
	var raw json.RawMessage
	if json.Valid([]byte(args)) {
		raw = json.RawMessage(args)
	} else {
		raw, _ = json.Marshal(args)
	}
	icon, sum, pretty := summarizeToolCall(name, raw)
	return TraceItem{
		Kind: "tool", CallID: callID, Name: name, Icon: icon,
		Summary: scrubTrace(sum), ArgsPretty: scrubTrace(pretty), Status: "running",
	}
}

func finishTool(it *TraceItem, result string, isErr bool, durMs int64) {
	result = scrubTrace(result)
	it.Result = result
	it.ResultHead = result
	if len(result) > traceResultPreview {
		cut := traceResultPreview
		for cut > 0 && !utf8.RuneStart(result[cut]) {
			cut--
		}
		it.ResultHead = result[:cut] + "..."
		it.HasMore = true
	}
	it.Status = "ok"
	if isErr {
		it.Status = "error"
	}
	if durMs > 0 {
		it.Duration = (time.Duration(durMs) * time.Millisecond).Round(time.Millisecond).String()
	}
}

// traceFromEvents folds the normalized agent event stream into per-turn trace items:
// consecutive thought deltas coalesce into one thinking item, tool_start/tool_chunk/tool_end
// into one card keyed by call id, errors into highlighted items.
func traceFromEvents(evs []orchestrator.AgentStreamEvent) []TraceTurn {
	type turnKey struct {
		task string
		seq  int
	}
	var order []turnKey
	turns := map[turnKey]*TraceTurn{}
	openIdx := map[string]struct {
		k turnKey
		i int
	}{}
	lastKind := map[turnKey]string{}
	started := map[string]time.Time{}

	get := func(ev orchestrator.AgentStreamEvent) (*TraceTurn, turnKey) {
		k := turnKey{ev.TaskID, ev.TurnSeq}
		t, ok := turns[k]
		if !ok {
			t = &TraceTurn{TaskID: ev.TaskID, TurnSeq: ev.TurnSeq}
			turns[k] = t
			order = append(order, k)
		}
		return t, k
	}
	for _, ev := range evs {
		switch ev.Type {
		case orchestrator.StreamEventRunStart:
			t, k := get(ev)
			t.Running = true
			lastKind[k] = ""
		case orchestrator.StreamEventThoughtDelta:
			t, k := get(ev)
			if lastKind[k] == "thinking" && len(t.Items) > 0 {
				it := &t.Items[len(t.Items)-1]
				it.Text = scrubTrace(it.Text + ev.Text)
				it.Preview = oneLineThoughtPreview(it.Text)
			} else {
				txt := scrubTrace(ev.Text)
				t.Items = append(t.Items, TraceItem{Kind: "thinking", Text: txt, Preview: oneLineThoughtPreview(txt)})
			}
			lastKind[k] = "thinking"
		case orchestrator.StreamEventToolStart:
			t, k := get(ev)
			t.Items = append(t.Items, newToolItem(ev.CallID, ev.ToolName, ev.ToolArgs))
			t.ToolCount++
			if ev.CallID != "" {
				openIdx[ev.CallID] = struct {
					k turnKey
					i int
				}{k, len(t.Items) - 1}
				if ts, err := time.Parse(time.RFC3339Nano, ev.Timestamp); err == nil {
					started[ev.CallID] = ts
				}
			}
			lastKind[k] = "tool"
		case orchestrator.StreamEventToolChunk:
			if ref, ok := openIdx[ev.CallID]; ok {
				it := &turns[ref.k].Items[ref.i]
				it.Result = scrubTrace(it.Result + ev.Text)
				it.ResultHead = it.Result
			}
		case orchestrator.StreamEventToolEnd:
			t, k := get(ev)
			var it *TraceItem
			if ref, ok := openIdx[ev.CallID]; ok && ev.CallID != "" {
				it = &turns[ref.k].Items[ref.i]
			} else {
				t.Items = append(t.Items, newToolItem(ev.CallID, ev.ToolName, ""))
				t.ToolCount++
				it = &t.Items[len(t.Items)-1]
			}
			dur := ev.DurationMs
			if dur == 0 {
				if st, ok := started[ev.CallID]; ok {
					if et, err := time.Parse(time.RFC3339Nano, ev.Timestamp); err == nil {
						dur = et.Sub(st).Milliseconds()
					}
				}
			}
			result := ev.Text
			if result == "" {
				result = it.Result
			}
			finishTool(it, result, ev.IsError, dur)
			lastKind[k] = "tool"
		case orchestrator.StreamEventError:
			t, k := get(ev)
			t.Items = append(t.Items, TraceItem{Kind: "error", Text: scrubTrace(ev.Text)})
			lastKind[k] = "error"
		case orchestrator.StreamEventRunEnd:
			t, k := get(ev)
			if ev.IsError && ev.Text != "" {
				t.Items = append(t.Items, TraceItem{Kind: "error", Text: scrubTrace(ev.Text)})
			}
			if ev.TaskID != "" || ev.Text != "" || ev.IsError || ev.CostUSD != 0 {
				t.Running = false
			}
			lastKind[k] = ""
		}
	}
	out := make([]TraceTurn, 0, len(order))
	for _, k := range order {
		t := turns[k]
		if len(t.Items) == 0 {
			continue
		}
		out = append(out, *t)
	}
	return out
}

// traceFromBlocks derives a durable trace from stored transcript blocks (used when the
// in-memory event history is empty, e.g. after a daemon restart).
func traceFromBlocks(blocks []TranscriptBlock) []TraceTurn {
	var out []TraceTurn
	for _, b := range blocks {
		if b.Kind != "model" || (len(b.Thoughts) == 0 && len(b.Tools) == 0) {
			continue
		}
		t := TraceTurn{TaskID: b.RunID}
		for _, th := range b.Thoughts {
			t.Items = append(t.Items, TraceItem{Kind: "thinking", Text: scrubTrace(th.Text), Preview: scrubTrace(th.Preview)})
		}
		for _, tc := range b.Tools {
			it := newToolItem(tc.ID, tc.Name, tc.ArgsPretty)
			if tc.HasOutput {
				finishTool(&it, tc.Output, tc.IsError, 0)
			}
			t.Items = append(t.Items, it)
			t.ToolCount++
		}
		out = append(out, t)
	}
	return out
}

// finalizeTrace limits the turns and folds long turns so a huge trace never freezes the browser.
func finalizeTrace(turns []TraceTurn, all, agentRunning bool) []TraceTurn {
	if !all && len(turns) > traceMaxTurns {
		turns = turns[len(turns)-traceMaxTurns:]
	}
	for i := range turns {
		t := &turns[i]
		limit := traceCollapsedItems
		if all {
			limit = traceMaxAllItems
		}
		if len(t.Items) > limit {
			cut := len(t.Items) - limit
			if all {
				t.Items = t.Items[cut:]
			} else {
				t.EarlierN = cut
				t.Items = t.Items[cut:]
			}
		}
		for j := range t.Items {
			it := &t.Items[j]
			if it.Kind == "tool" && it.Status == "running" && !agentRunning {
				it.Status = "incomplete" // the agent stopped before this call reported a result
			}
			if it.Status == "error" || it.Kind == "error" {
				t.HasError = true
			}
			if it.Status == "running" && agentRunning {
				t.Running = true
			}
		}
		// A turn is only "running" while the agent itself is; a missing run-end event on an
		// idle agent must not leave a spinner or a poll loop behind.
		t.Running = t.Running && agentRunning
		t.Summary = pluralCount(t.ToolCount, "tool call", "tool calls")
	}
	return turns
}

func (s *Server) buildAgentTrace(agentID string, running, all bool) AgentTrace {
	tr := AgentTrace{AgentID: agentID, All: all, Running: running}
	turns := traceFromEvents(s.apiSrv.AgentEventHistory(agentID))
	tr.Source = "events"
	if len(turns) == 0 {
		tr.Source = "messages"
		if rawMsgs, _, err := s.mgr.ReadAgentSessionTranscript(agentID, 150); err == nil {
			turns = traceFromBlocks(buildTranscript(rawMsgs, nil, true))
		}
	}
	tr.Turns = finalizeTrace(turns, all, running)
	if len(tr.Turns) == 0 {
		tr.Source = ""
	}
	tr.PollSecs = tracePollEverySecond
	return tr
}

// handleAgentTracePartial serves the htmx trace fragment for a managed agent. The fragment
// polls itself only while the agent is running; once idle the swapped-in markup has no
// hx-trigger, so polling stops.
func (s *Server) handleAgentTracePartial(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireUISessionOrBearer(w, r); !ok {
		return
	}
	resolved, ok := s.apiSrv.ResolveAgentID(w, r, r.PathValue("id"), false, authz.VerbRead)
	if !ok {
		return
	}
	running := false
	if det, err := s.mgr.GetAgentDetail(resolved); err == nil {
		running = det.Agent.State == store.AgentStateActive
	}
	tr := s.buildAgentTrace(resolved, running, r.URL.Query().Get("all") == "1")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.ExecuteTemplate(w, "agentTrace", tr)
}
