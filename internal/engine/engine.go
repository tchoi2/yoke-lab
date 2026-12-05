package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/compact"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/prompt"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/tools"
)

type EventType string

const (
	EventSubmission   EventType = "submission"
	EventRunStart     EventType = "run_start"
	EventTextDelta    EventType = "text_delta"
	EventThoughtDelta EventType = "thought_delta"
	EventToolStart    EventType = "tool_start"
	EventToolChunk    EventType = "tool_chunk"
	EventToolEnd      EventType = "tool_end"
	EventCompact      EventType = "compact"
	EventRunEnd       EventType = "run_end"
	EventError        EventType = "error"
)

type Event struct {
	Type         EventType `json:"type"`
	SessionID    string    `json:"session_id"`
	RunID        string    `json:"run_id,omitempty"`
	AgentID      string    `json:"agent_id,omitempty"`
	Source       string    `json:"source,omitempty"`
	DeliveryMode string    `json:"delivery_mode,omitempty"`
	Text         string    `json:"text,omitempty"`
	CallID       string    `json:"call_id,omitempty"`
	ToolName     string    `json:"tool_name,omitempty"`
	ToolArgs     string    `json:"tool_args,omitempty"`
	IsError      bool      `json:"is_error,omitempty"`
	InputTokens  int       `json:"input_tokens,omitempty"`
	CachedTokens int       `json:"cached_tokens,omitempty"`
	OutputTokens int       `json:"output_tokens,omitempty"`
	CostUSD      float64   `json:"cost_usd,omitempty"`
	Timestamp    string    `json:"timestamp"`
}

// SemaphoreHooks allows SessionManager to enforce global model_limit, api_model_share, and leaf tool_limit.
type SemaphoreHooks struct {
	AcquireModelSlot    func(ctx context.Context, nonInteractive bool) (release func(), err error)
	AcquireLeafToolSlot func(ctx context.Context) (release func(), err error)
}

type Engine struct {
	SessionID         string
	Cwd               string
	Kind              store.SessionKind
	Cfg               config.Config
	Store             *store.SessionStore
	Provider          provider.Provider
	SessionController tools.SessionController
	Hooks             SemaphoreHooks
	OnEvent           func(Event)

	mu            sync.Mutex
	cachedPrefix  string
	lastMemSHA256 string
	toolReg       *tools.Registry
}

func New(sessionID, cwd string, kind store.SessionKind, cfg config.Config, st *store.SessionStore, prov provider.Provider, sc tools.SessionController) *Engine {
	e := &Engine{
		SessionID:         sessionID,
		Cwd:               cwd,
		Kind:              kind,
		Cfg:               cfg,
		Store:             st,
		Provider:          prov,
		SessionController: sc,
	}
	asm := prompt.Assemble(cwd, kind, cfg.MemoryFile)
	e.cachedPrefix = asm.SystemPrompt
	e.lastMemSHA256 = asm.MemorySHA256

	reg := tools.NewRegistry(sessionID, cwd, st)
	reg.Subagents = e
	reg.Sessions = sc
	reg.OnBashChunk = func(callID, chunk string) {
		e.emit(Event{Type: EventToolChunk, CallID: callID, ToolName: "bash", Text: chunk})
	}
	e.toolReg = reg
	return e
}

func (e *Engine) emit(ev Event) {
	if e.OnEvent == nil {
		return
	}
	ev.SessionID = e.SessionID
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	e.OnEvent(ev)
}

func (e *Engine) isNonInteractive() bool {
	return e.Kind == store.KindWorker || e.Kind == store.KindHeartbeat || e.Kind == store.KindBot
}

type TurnParams struct {
	TriggerSource string
	DirectPrompt  string          // Used in one-shot batch/CLI when not pre-queued in submissions
	OutputSchema  json.RawMessage // Optional JSON schema for batch mode
	MaxSteps      int
}

type TurnOutcome struct {
	RunID        string
	FinalText    string
	InputTokens  int
	CachedTokens int
	OutputTokens int
	CostUSD      float64
}

// RunRootTurn executes one serial root turn, draining follow_up + parked submissions and handling live steer injections.
func (e *Engine) RunRootTurn(ctx context.Context, params TurnParams) (TurnOutcome, error) {
	runID := "run_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")

	// 1. Collect inbound user submissions
	var userTexts []string
	var blobHashes []string
	trigger := params.TriggerSource
	if params.DirectPrompt != "" {
		userTexts = append(userTexts, params.DirectPrompt)
		if trigger == "" {
			trigger = "direct"
		}
	}
	drained, err := e.Store.DrainSubmissions(runID, store.DeliveryFollowUp, store.DeliveryPark, store.DeliverySteer)
	if err != nil {
		return TurnOutcome{}, err
	}
	for _, sub := range drained {
		userTexts = append(userTexts, sub.Content)
		blobHashes = append(blobHashes, sub.Attachments...)
		if trigger == "" {
			trigger = sub.Source
		}
	}
	if len(userTexts) == 0 {
		return TurnOutcome{}, nil
	}
	if trigger == "" {
		trigger = "user"
	}

	// 2. Cache-preserving tail-delta MEMORY.md reload if enabled
	e.mu.Lock()
	sysPrompt := e.cachedPrefix
	prevMemHash := e.lastMemSHA256
	e.mu.Unlock()

	memDelta := ""
	if e.Cfg.ReloadPrompt && e.Cfg.MemoryFile != "" {
		delta, newHash := prompt.MemoryTailDelta(e.Cwd, e.Cfg.MemoryFile, prevMemHash)
		if delta != "" {
			memDelta = delta
			e.mu.Lock()
			e.lastMemSHA256 = newHash
			e.mu.Unlock()
		}
	}

	combinedUser := memDelta + strings.Join(userTexts, "\n\n")

	snapID, err := e.Store.CreateConfigSnapshot(store.ConfigSnapshot{
		ID:             "snap_" + strings.ReplaceAll(uuid.NewString()[:12], "-", ""),
		Model:          e.Cfg.Model,
		Cwd:            e.Cwd,
		MemoryFilePath: e.Cfg.MemoryFile,
		ReloadPrompt:   e.Cfg.ReloadPrompt,
		CompactMode:    e.Cfg.CompactMode,
		CompactPercent: e.Cfg.CompactPercent,
		CompactTokens:  e.Cfg.CompactTokens,
	}, []byte(sysPrompt), nil)
	if err != nil {
		return TurnOutcome{}, err
	}

	if err := e.Store.StartRun(store.Run{
		ID:               runID,
		AgentID:          "root",
		ConfigSnapshotID: snapID,
		TriggerSource:    trigger,
		OutputSchema:     string(params.OutputSchema),
	}); err != nil {
		return TurnOutcome{}, err
	}
	_ = e.Store.UpdateAgentStatus("root", "running", "")
	e.emit(Event{Type: EventRunStart, RunID: runID, AgentID: "root"})

	tg := e.Store.NextTurnGroupID("root")
	var initParts []store.MessagePart
	for _, bh := range blobHashes {
		mime, _, berr := e.Store.GetBlob(bh)
		if berr == nil {
			initParts = append(initParts, store.MessagePart{BlobRef: &store.InlineBlobRef{MimeType: mime, SHA256: bh}})
		}
	}
	initParts = append(initParts, store.MessagePart{Text: combinedUser})
	if _, err := e.Store.AppendMessage("root", runID, 0, tg, "user", initParts); err != nil {
		_ = e.Store.FinishRun(runID, store.RunFailed, err.Error())
		return TurnOutcome{}, err
	}

	outcome, runErr := e.executeAgentLoop(ctx, "root", runID, tg, sysPrompt, e.toolReg, params.OutputSchema, params.MaxSteps, true)
	if runErr != nil {
		status := store.RunFailed
		if errors.Is(runErr, context.Canceled) {
			status = store.RunCancelled
		}
		_ = e.Store.FinishRun(runID, status, runErr.Error())
		_ = e.Store.UpdateAgentStatus("root", string(status), "")
		e.emit(Event{Type: EventError, RunID: runID, AgentID: "root", Text: runErr.Error(), IsError: true})
		return outcome, runErr
	}

	_ = e.Store.FinishRun(runID, store.RunCompleted, "")
	_ = e.Store.UpdateAgentStatus("root", "idle", outcome.FinalText)
	e.emit(Event{
		Type:         EventRunEnd,
		RunID:        runID,
		AgentID:      "root",
		Text:         outcome.FinalText,
		InputTokens:  outcome.InputTokens,
		CachedTokens: outcome.CachedTokens,
		OutputTokens: outcome.OutputTokens,
		CostUSD:      outcome.CostUSD,
	})
	return outcome, nil
}

func (e *Engine) executeAgentLoop(
	ctx context.Context,
	agentID, runID string,
	turnGroupID int64,
	sysPrompt string,
	reg *tools.Registry,
	outputSchema json.RawMessage,
	maxSteps int,
	allowSteerAndCompact bool,
) (TurnOutcome, error) {
	if maxSteps <= 0 {
		maxSteps = 64
	}
	out := TurnOutcome{RunID: runID}
	lastPromptTokens := 0

	for step := 0; step < maxSteps; step++ {
		if err := ctx.Err(); err != nil {
			return out, err
		}

		// 1. Drain any mid-run --steer (or parked) messages before calling the model!
		if allowSteerAndCompact && step > 0 {
			steers, _ := e.Store.DrainSubmissions(runID, store.DeliverySteer, store.DeliveryPark)
			if len(steers) > 0 {
				var texts []string
				for _, st := range steers {
					texts = append(texts, fmt.Sprintf("<user_steer source=%q>\n%s\n</user_steer>", st.Source, st.Content))
				}
				_, _ = e.Store.AppendMessage(agentID, runID, step, turnGroupID, "user", []store.MessagePart{{Text: strings.Join(texts, "\n")}})
			}
		}

		msgs, err := e.Store.ListActiveMessages(agentID)
		if err != nil {
			return out, err
		}

		_ = e.Store.UpsertStepCheckpoint(runID, step, store.PhaseModelInFlight, 0, 0, 0, 0)

		// 2. Acquire stream-scoped model_limit (NEVER held during tool execution!)
		var releaseModel func()
		if e.Hooks.AcquireModelSlot != nil {
			rel, serr := e.Hooks.AcquireModelSlot(ctx, e.isNonInteractive())
			if serr != nil {
				return out, serr
			}
			releaseModel = rel
		}

		var toolSpecs []provider.ToolSpec
		if len(outputSchema) == 0 && reg != nil {
			toolSpecs = reg.Specs()
		}

		genRes, genErr := e.Provider.GenerateStream(ctx, provider.GenerateRequest{
			Model:        e.Cfg.Model,
			SystemPrompt: sysPrompt,
			Messages:     msgs,
			BlobResolver: e.Store.GetBlob,
			Tools:        toolSpecs,
			OutputSchema: outputSchema,
		}, provider.StreamCallbacks{
			OnTextDelta: func(d string) {
				if agentID == "root" {
					e.emit(Event{Type: EventTextDelta, RunID: runID, AgentID: agentID, Text: d})
				}
			},
			OnThoughtDelta: func(d string) {
				if agentID == "root" {
					e.emit(Event{Type: EventThoughtDelta, RunID: runID, AgentID: agentID, Text: d})
				}
			},
		})
		if releaseModel != nil {
			releaseModel()
		}
		if genErr != nil {
			return out, genErr
		}

		lastPromptTokens = genRes.InputTokens
		out.InputTokens += genRes.InputTokens
		out.CachedTokens += genRes.CachedTokens
		out.OutputTokens += genRes.OutputTokens
		out.CostUSD += genRes.CostUSD
		_ = e.Store.AddRunUsage(runID, genRes.InputTokens, genRes.CachedTokens, genRes.OutputTokens, genRes.CostUSD)
		_ = e.Store.UpsertStepCheckpoint(runID, step, store.PhaseModelCommitted, genRes.InputTokens, genRes.CachedTokens, genRes.OutputTokens, genRes.CostUSD)

		if len(genRes.Parts) == 0 {
			genRes.Parts = []store.MessagePart{{Text: ""}}
		}
		if _, err := e.Store.AppendMessage(agentID, runID, step, turnGroupID, "model", genRes.Parts); err != nil {
			return out, err
		}

		var calls []store.FunctionCall
		var stepText strings.Builder
		for _, p := range genRes.Parts {
			if p.FunctionCall != nil {
				calls = append(calls, *p.FunctionCall)
			} else if !p.Thought && p.Text != "" {
				stepText.WriteString(p.Text)
			}
		}

		// 3. No tool calls -> turn is complete!
		if len(calls) == 0 {
			out.FinalText = stepText.String()
			if allowSteerAndCompact && compact.ShouldCompact(lastPromptTokens, e.Provider.ContextWindow(e.Cfg.Model), e.Cfg.CompactPercent, e.Cfg.CompactTokens) {
				_ = e.CompactNow(ctx, runID, e.Cfg.CompactMode, lastPromptTokens)
			}
			return out, nil
		}

		// 4. Execute tool calls concurrently up to PerSessionConcurrency, recording IN_FLIGHT BEFORE execution!
		_ = e.Store.UpsertStepCheckpoint(runID, step, store.PhaseToolsInFlight, 0, 0, 0, 0)
		for _, c := range calls {
			if err := e.Store.RecordToolInFlight(c.ID, runID, agentID, step, c.Name, string(c.Args)); err != nil {
				return out, err
			}
			if agentID == "root" {
				e.emit(Event{Type: EventToolStart, RunID: runID, AgentID: agentID, CallID: c.ID, ToolName: c.Name, ToolArgs: string(c.Args)})
			}
		}

		type callResult struct {
			idx int
			out tools.ExecOutput
		}
		results := make([]callResult, len(calls))
		perSessSem := make(chan struct{}, e.Cfg.PerSessionConcurrency)
		var wg sync.WaitGroup
		var firstSemErr error
		var errMu sync.Mutex

		for idx, c := range calls {
			wg.Add(1)
			go func(i int, fc store.FunctionCall) {
				defer wg.Done()
				select {
				case perSessSem <- struct{}{}:
					defer func() { <-perSessSem }()
				case <-ctx.Done():
					errMu.Lock()
					if firstSemErr == nil {
						firstSemErr = ctx.Err()
					}
					errMu.Unlock()
					return
				}

				// Acquire global leaf tool_limit ONLY for the 5 OS I/O tools (NEVER for spawn_agent / session_*)!
				var relLeaf func()
				if tools.IsLeafOSTool(fc.Name) && e.Hooks.AcquireLeafToolSlot != nil {
					rel, lerr := e.Hooks.AcquireLeafToolSlot(ctx)
					if lerr != nil {
						errMu.Lock()
						if firstSemErr == nil {
							firstSemErr = lerr
						}
						errMu.Unlock()
						return
					}
					relLeaf = rel
				}

				t0 := time.Now()
				execOut := reg.Execute(ctx, fc.ID, fc.Name, fc.Args)
				dur := time.Since(t0).Milliseconds()
				if relLeaf != nil {
					relLeaf()
				}

				st := store.ToolCompleted
				if execOut.IsError {
					st = store.ToolError
				}
				_ = e.Store.RecordToolDone(fc.ID, st, execOut.OutputText, execOut.SpillPath, execOut.IsTruncated, dur)
				if agentID == "root" {
					e.emit(Event{Type: EventToolEnd, RunID: runID, AgentID: agentID, CallID: fc.ID, ToolName: fc.Name, Text: execOut.OutputText, IsError: execOut.IsError})
				}
				results[i] = callResult{idx: i, out: execOut}
			}(idx, c)
		}
		wg.Wait()
		if firstSemErr != nil {
			return out, firstSemErr
		}

		var respParts []store.MessagePart
		for i, c := range calls {
			ro := results[i].out
			respMap := map[string]any{"output": ro.OutputText}
			if ro.IsError {
				respMap["is_error"] = true
			}
			respParts = append(respParts, store.MessagePart{
				FunctionResponse: &store.FunctionResponse{
					ID:       c.ID,
					Name:     c.Name,
					Response: respMap,
				},
			})
			respParts = append(respParts, ro.ExtraParts...)
		}
		if _, err := e.Store.AppendMessage(agentID, runID, step, turnGroupID, "user", respParts); err != nil {
			return out, err
		}
		_ = e.Store.UpsertStepCheckpoint(runID, step, store.PhaseStepDone, 0, 0, 0, 0)
	}

	return out, fmt.Errorf("exceeded max steps (%d) in single turn", maxSteps)
}

// RunSubagent implements tools.SubagentRunner: isolated child context window inside the same session.db.
func (e *Engine) RunSubagent(ctx context.Context, role, taskPrompt string, readOnly bool) (string, error) {
	subID := "sub_" + strings.ReplaceAll(uuid.NewString()[:10], "-", "")
	if err := e.Store.EnsureAgent(subID, "root", role, taskPrompt); err != nil {
		return "", err
	}
	_ = e.Store.UpdateAgentStatus(subID, "running", "")

	subReg := tools.NewRegistry(e.SessionID, e.Cwd, e.Store)
	subReg.ReadOnly = readOnly

	asm := prompt.Assemble(e.Cwd, store.KindWorker, "")
	subSys := fmt.Sprintf("You are a focused TAWL subagent (Role: %s). Answer concisely with findings.\n\n%s", role, asm.SystemPrompt)
	snapID, err := e.Store.CreateConfigSnapshot(store.ConfigSnapshot{
		ID:             "snap_" + strings.ReplaceAll(uuid.NewString()[:10], "-", ""),
		Model:          e.Cfg.Model,
		Cwd:            e.Cwd,
		CompactMode:    e.Cfg.CompactMode,
		CompactPercent: e.Cfg.CompactPercent,
		CompactTokens:  e.Cfg.CompactTokens,
	}, []byte(subSys), nil)
	if err != nil {
		return "", err
	}

	subRunID := "run_" + strings.ReplaceAll(uuid.NewString()[:10], "-", "")
	if err := e.Store.StartRun(store.Run{ID: subRunID, AgentID: subID, ConfigSnapshotID: snapID, TriggerSource: "spawn_agent"}); err != nil {
		return "", err
	}
	tg := e.Store.NextTurnGroupID(subID)
	_, _ = e.Store.AppendMessage(subID, subRunID, 0, tg, "user", []store.MessagePart{{Text: taskPrompt}})

	outcome, err := e.executeAgentLoop(ctx, subID, subRunID, tg, subSys, subReg, nil, 24, false)
	if err != nil {
		_ = e.Store.FinishRun(subRunID, store.RunFailed, err.Error())
		_ = e.Store.UpdateAgentStatus(subID, "failed", err.Error())
		return "", err
	}
	_ = e.Store.FinishRun(subRunID, store.RunCompleted, "")
	_ = e.Store.UpdateAgentStatus(subID, "completed", outcome.FinalText)
	return outcome.FinalText, nil
}

// CompactNow executes TAWL's two-stage harness compaction (Memory Flush -> Turn-Aligned Summary -> Prefix Re-Anchor).
func (e *Engine) CompactNow(ctx context.Context, runID, mode string, tokBefore int) error {
	msgs, err := e.Store.ListActiveMessages("root")
	if err != nil {
		return err
	}
	toCompact, _ := compact.SelectTurnAlignedCut(msgs, 2)
	if len(toCompact) == 0 {
		return nil
	}

	memFlushed := false
	// Stage 1: Memory Flush (restricted to read, write, edit ONLY) when harness mode + memory file configured
	if mode != "native" && e.Cfg.MemoryFile != "" {
		flushID := "flush_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
		_ = e.Store.EnsureAgent(flushID, "root", "compactor_flush", "memory flush")
		flushReg := tools.NewRegistry(e.SessionID, e.Cwd, e.Store)
		flushReg.FlushOnly = true
		// Copy existing readHashes so flush can edit MEMORY.md after reading
		tg := e.Store.NextTurnGroupID(flushID)
		_, _ = e.Store.AppendMessage(flushID, runID, 0, tg, "user", []store.MessagePart{{Text: compact.BuildMemoryFlushPrompt(e.Cwd, e.Cfg.MemoryFile)}})
		e.mu.Lock()
		sysP := e.cachedPrefix
		e.mu.Unlock()
		if _, ferr := e.executeAgentLoop(ctx, flushID, runID, tg, sysP, flushReg, nil, 8, false); ferr == nil {
			memFlushed = true
		}
	}

	// Stage 2: Summarize toCompact segment
	sumPrompt := compact.BuildSummaryPrompt(e.Cwd, toCompact)
	var rel func()
	if e.Hooks.AcquireModelSlot != nil {
		r, serr := e.Hooks.AcquireModelSlot(ctx, true)
		if serr != nil {
			return serr
		}
		rel = r
	}
	genRes, err := e.Provider.GenerateStream(ctx, provider.GenerateRequest{
		Model:        e.Cfg.Model,
		SystemPrompt: "You are TAWL's context compactor. Produce a concise, lossless technical state summary.",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: sumPrompt}}},
		},
	}, provider.StreamCallbacks{})
	if rel != nil {
		rel()
	}
	if err != nil {
		return err
	}

	var sumText strings.Builder
	for _, p := range genRes.Parts {
		if !p.Thought {
			sumText.WriteString(p.Text)
		}
	}
	var ids []int64
	for _, m := range toCompact {
		ids = append(ids, m.ID)
	}
	if err := e.Store.RecordCompaction("root", runID, mode, ids, strings.TrimSpace(sumText.String()), tokBefore, genRes.OutputTokens, memFlushed); err != nil {
		return err
	}

	// Re-anchor fresh MEMORY.md into cachedPrefix now that prefix reset!
	asm := prompt.Assemble(e.Cwd, e.Kind, e.Cfg.MemoryFile)
	e.mu.Lock()
	e.cachedPrefix = asm.SystemPrompt
	e.lastMemSHA256 = asm.MemorySHA256
	e.mu.Unlock()

	e.emit(Event{Type: EventCompact, RunID: runID, AgentID: "root", Text: fmt.Sprintf("Compacted %d messages (memory_flushed=%v)", len(ids), memFlushed)})
	return nil
}
