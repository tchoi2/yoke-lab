package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/compact"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/prompt"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/tools"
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
	Type                EventType `json:"type"`
	SessionID           string    `json:"session_id"`
	SubmissionID        int64     `json:"submission_id,omitempty"`
	RunID               string    `json:"run_id,omitempty"`
	AgentID             string    `json:"agent_id,omitempty"`
	AgentRole           string    `json:"agent_role,omitempty"`
	Source              string    `json:"source,omitempty"`
	DeliveryMode        string    `json:"delivery_mode,omitempty"`
	Text                string    `json:"text,omitempty"`
	CallID              string    `json:"call_id,omitempty"`
	ToolName            string    `json:"tool_name,omitempty"`
	ToolArgs            string    `json:"tool_args,omitempty"`
	DurationMs          int64     `json:"duration_ms,omitempty"`
	IsError             bool      `json:"is_error,omitempty"`
	InputTokens         int       `json:"input_tokens,omitempty"`
	CachedTokens        int       `json:"cached_tokens,omitempty"`
	OutputTokens        int       `json:"output_tokens,omitempty"`
	CostUSD             float64   `json:"cost_usd,omitempty"`
	CostCapacityBilled  bool      `json:"cost_capacity_billed,omitempty"`
	CostUntracked       bool      `json:"cost_untracked,omitempty"`
	CostUntrackedReason string    `json:"cost_untracked_reason,omitempty"`
	Timestamp           string    `json:"timestamp"`
}

// SemaphoreHooks allows SessionManager to enforce global model_limit, api_model_share, and leaf tool_limit.
type SemaphoreHooks struct {
	AcquireModelSlot    func(ctx context.Context, nonInteractive bool) (release func(), err error)
	AcquireLeafToolSlot func(ctx context.Context) (release func(), err error)
}

type depthSubagentAdapter struct {
	eng             *Engine
	parentID        string
	depth           int
	inheritedModel  string
	inheritedEffort string
}

func (a depthSubagentAdapter) RunSubagent(ctx context.Context, role, prompt, model, effort string, readOnly bool) (string, error) {
	if strings.TrimSpace(model) == "" && a.inheritedModel != "" {
		model = a.inheritedModel
		if strings.TrimSpace(effort) == "" {
			effort = a.inheritedEffort
		}
	}
	return a.eng.RunSubagentAtDepth(ctx, a.parentID, a.depth+1, role, prompt, model, effort, readOnly)
}

type Engine struct {
	SessionID         string
	Cwd               string
	Kind              store.SessionKind
	Cfg               config.Config
	Store             *store.SessionStore
	Provider          provider.Provider
	SessionController tools.SessionController
	Executor          executor.WorkspaceExecutor
	MemoryDir         string // Host Zone 1 directory for MEMORY.md and global instructions
	Hooks             SemaphoreHooks
	OnEvent           func(Event)

	mu            sync.Mutex
	cachedPrefix  string
	lastMemSHA256 string
	trimmed       bool
	toolReg       *tools.Registry
	activeAgents  atomic.Int32
	agentRoles    sync.Map
}

// Option configures optional Engine capabilities such as remote workspace execution
// and Zone 1 host memory isolation.
type Option func(*Engine)

// WithExecutor binds a Contract C2 WorkspaceExecutor to the engine and its tool
// registries (including subagents), enforcing remote Zone 1 / Zone 2 prompt trust split.
func WithExecutor(exec executor.WorkspaceExecutor) Option {
	return func(e *Engine) {
		e.Executor = exec
	}
}

// WithMemoryDir sets the host Zone 1 directory for MEMORY.md and user-global
// instructions. In remote mode (Executor != nil), memory is read strictly from
// MemoryDir and never from the remote workspace.
func WithMemoryDir(dir string) Option {
	return func(e *Engine) {
		e.MemoryDir = strings.TrimSpace(dir)
	}
}

func (e *Engine) promptOptions(memoryFile string, subagent bool) prompt.AssembleOptions {
	return prompt.AssembleOptions{
		Cwd:        e.Cwd,
		Kind:       e.Kind,
		MemoryFile: memoryFile,
		Trimmed:    e.trimmed,
		Subagent:   subagent,
		Executor:   e.Executor,
		MemoryDir:  e.MemoryDir,
	}
}

// ToolRegistry returns the engine's root tool registry so callers (such as native.Adapter)
// can configure Zone 1 tool allowlists, workspace path policies, output caps, and approval hooks.
func (e *Engine) ToolRegistry() *tools.Registry {
	return e.toolReg
}

// ConfigurePolicy applies fn to the engine's root tool registry under the engine lock.
func (e *Engine) ConfigurePolicy(fn func(reg *tools.Registry)) {
	if fn == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.toolReg != nil {
		fn(e.toolReg)
	}
}

// SetTrimmed enables or disables hermetically trimmed prompt assembly (no user-home config/skills).
func (e *Engine) SetTrimmed(trimmed bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.trimmed = trimmed
	sc := e.activeSessionConfig()
	asm := prompt.AssembleWithOptions(context.Background(), e.promptOptions(sc.MemoryFile, false))
	e.cachedPrefix = asm.SystemPrompt
	e.lastMemSHA256 = asm.MemorySHA256
}

func New(sessionID, cwd string, kind store.SessionKind, cfg config.Config, st *store.SessionStore, prov provider.Provider, sc tools.SessionController, opts ...Option) *Engine {
	e := &Engine{
		SessionID:         sessionID,
		Cwd:               cwd,
		Kind:              kind,
		Cfg:               cfg,
		Store:             st,
		Provider:          prov,
		SessionController: sc,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	memFile := cfg.MemoryFile
	if scfg, err := st.GetSessionConfig(); err == nil && scfg.MemoryFile != "" {
		memFile = scfg.MemoryFile
	}
	asm := prompt.AssembleWithOptions(context.Background(), e.promptOptions(memFile, false))
	e.cachedPrefix = asm.SystemPrompt
	e.lastMemSHA256 = asm.MemorySHA256

	reg := tools.NewRegistry(sessionID, cwd, st)
	reg.ReadOnly = (kind == store.KindHeartbeat)
	reg.Executor = e.Executor
	reg.Subagents = depthSubagentAdapter{eng: e, parentID: "root", depth: 0}
	reg.Sessions = sc
	e.applyAILabToolPolicy(reg)
	reg.OnBashChunk = func(callID, chunk string) {
		e.emit(Event{Type: EventToolChunk, CallID: callID, ToolName: "bash", Text: chunk})
	}
	e.toolReg = reg
	return e
}

type enclaveChecker interface {
	CheckSessionEnclaveAccess(callerSessionID, callerEgress, targetSessionID string) error
}

func (e *Engine) applyAILabToolPolicy(reg *tools.Registry) {
	if e == nil || reg == nil || !e.Cfg.AILab.Enabled {
		return
	}
	if len(e.Cfg.AILab.DisabledTools) > 0 {
		reg.DisallowedTools = append(reg.DisallowedTools, e.Cfg.AILab.DisabledTools...)
	}
	scfg := e.activeSessionConfig()
	reg.SessionEgress = scfg.EngineClass
	if len(scfg.VaultIDs) > 0 {
		if vkey := e.Cfg.AILab.LoadVaultKey(); vkey != "" {
			reg.VaultMCP = tools.NewVaultMCPClient(
				e.Cfg.AILab.EffectiveLabToolsURL(),
				vkey,
				e.SessionID,
				scfg.VaultIDs,
				scfg.EngineClass,
			)
		}
	}
	if ec, ok := e.SessionController.(enclaveChecker); ok {
		callerEgress := scfg.EngineClass
		reg.CheckEnclaveAccess = func(targetSessionID string) error {
			return ec.CheckSessionEnclaveAccess(e.SessionID, callerEgress, targetSessionID)
		}
	}
}

func (e *Engine) activeSessionConfig() store.SessionConfig {
	if sc, err := e.Store.GetSessionConfig(); err == nil {
		return sc
	}
	sc := store.DefaultSessionConfig(e.Cfg.Model)
	sc.CompactMode = e.Cfg.CompactMode
	sc.CompactPercent = e.Cfg.CompactPercent
	sc.CompactTokens = e.Cfg.CompactTokens
	sc.ReloadPrompt = e.Cfg.ReloadPrompt
	sc.MemoryFile = e.Cfg.MemoryFile
	sc.MaxLeafTools = e.Cfg.PerSessionConcurrency
	sc.Normalize()
	return sc
}

func (e *Engine) roleForAgent(agentID string) string {
	if agentID == "" || agentID == "root" {
		return ""
	}
	if v, ok := e.agentRoles.Load(agentID); ok {
		if s, ok2 := v.(string); ok2 {
			return s
		}
	}
	return agentID
}

func (e *Engine) emit(ev Event) {
	if e.OnEvent == nil {
		return
	}
	ev.SessionID = e.SessionID
	if ev.AgentRole == "" && ev.AgentID != "" && ev.AgentID != "root" {
		ev.AgentRole = e.roleForAgent(ev.AgentID)
	}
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
	DirectPrompt  string
	OutputSchema  json.RawMessage
	MaxSteps      int
}

type TurnOutcome struct {
	RunID               string
	FinalText           string
	InputTokens         int
	CachedTokens        int
	OutputTokens        int
	CostUSD             float64
	CostCapacityBilled  bool
	CostUntracked       bool
	CostUntrackedReason string
}

func classifyStepForTool(toolName string) (store.StepKind, store.RepairPolicy) {
	switch toolName {
	case "spawn_agent":
		return store.StepKindSpawn, store.RepairNever
	case "read", "view_image", "session_list", "session_inspect", "session_read":
		return store.StepKindTool, store.RepairSafe
	default:
		return store.StepKindTool, store.RepairNever
	}
}

// RunRootTurn executes one serial root turn on the 3-tier state machine (submissions -> runs -> steps).
func (e *Engine) RunRootTurn(ctx context.Context, params TurnParams) (TurnOutcome, error) {
	runID := "run_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	sc := e.activeSessionConfig()

	// 1. Collect inbound submissions (request -> running; message/report -> delivered)
	var userTexts []string
	var blobHashes []string
	trigger := params.TriggerSource
	if params.DirectPrompt != "" {
		// Record direct batch prompt into Tier-1 submissions so every turn is audited in submissions!
		_, _ = e.Store.EnqueueTypedSubmission("root", store.SubKindRequest, store.DeliveryFollowUp,
			func() string {
				if trigger != "" {
					return trigger
				}
				return "direct"
			}(), params.DirectPrompt, nil)
	}

	claimed, err := e.Store.ClaimTurnSubmissions(runID, store.DeliveryFollowUp, store.DeliveryReport, store.DeliveryPark, store.DeliverySteer)
	if err != nil {
		return TurnOutcome{}, err
	}
	for _, sub := range claimed {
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
	memOpts := e.promptOptions(sc.MemoryFile, false)
	e.mu.Unlock()

	memDelta := ""
	if sc.ReloadPrompt && sc.MemoryFile != "" {
		delta, newHash := prompt.MemoryTailDeltaForOptions(memOpts, prevMemHash)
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
		Model:          sc.Model,
		Effort:         sc.Effort,
		Cwd:            e.Cwd,
		MemoryFilePath: sc.MemoryFile,
		ReloadPrompt:   sc.ReloadPrompt,
		CompactMode:    sc.CompactMode,
		CompactPercent: sc.CompactPercent,
		CompactTokens:  sc.CompactTokens,
		MaxToolRounds:  sc.MaxToolRounds,
		MaxDepth:       sc.MaxDepth,
		MaxAgents:      sc.MaxAgents,
		MaxLeafTools:   sc.MaxLeafTools,
	}, []byte(sysPrompt), nil)
	if err != nil {
		_ = e.Store.SettleRunSubmissions(runID, store.SubStateFailed, err.Error())
		return TurnOutcome{}, err
	}

	if err := e.Store.StartRun(store.Run{
		ID:               runID,
		AgentID:          "root",
		ConfigSnapshotID: snapID,
		TriggerSource:    trigger,
		OutputSchema:     string(params.OutputSchema),
	}); err != nil {
		_ = e.Store.SettleRunSubmissions(runID, store.SubStateFailed, err.Error())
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
		_ = e.Store.MarkRunSettling(runID, false)
		_ = e.Store.FinishRun(runID, store.RunStateFailed, err.Error())
		_ = e.Store.SettleRunSubmissions(runID, store.SubStateFailed, err.Error())
		return TurnOutcome{}, err
	}

	maxRounds := params.MaxSteps
	if maxRounds <= 0 {
		maxRounds = sc.MaxToolRounds
	}

	outcome, runErr := e.executeAgentLoop(ctx, "root", runID, tg, sysPrompt, sc, e.toolReg, params.OutputSchema, maxRounds, true)
	if runErr != nil {
		isCancel := errors.Is(runErr, context.Canceled)
		_ = e.Store.MarkRunSettling(runID, isCancel)
		termRun := store.RunStateFailed
		termSub := store.SubStateFailed
		if isCancel {
			termRun = store.RunStateCancelled
			termSub = store.SubStateCancelled
		}
		_ = e.Store.FinishRun(runID, termRun, runErr.Error())
		_ = e.Store.SettleRunSubmissions(runID, termSub, runErr.Error())
		_ = e.Store.UpdateAgentStatus("root", string(termRun), "")
		e.emit(Event{Type: EventError, RunID: runID, AgentID: "root", Text: runErr.Error(), IsError: true})
		return outcome, runErr
	}

	// Finalization step (pending -> started -> completing -> settled)
	if finID, ferr := e.Store.CreateStep(runID, "root", 0, store.StepKindFinalization, store.RepairSafe, "", "", `{}`); ferr == nil {
		_ = e.Store.TransitionStep(finID, store.StepStateStarted, 0, 0, 0, 0, "")
		_ = e.Store.TransitionStep(finID, store.StepStateCompleting, 0, 0, 0, 0, "")
		_ = e.Store.TransitionStep(finID, store.StepStateSettled, 0, 0, 0, 0, "")
	}
	_ = e.Store.MarkRunSettling(runID, false)
	_ = e.Store.FinishRun(runID, store.RunStateSucceeded, "")
	_ = e.Store.SettleRunSubmissions(runID, store.SubStateAnswered, outcome.FinalText)
	_ = e.Store.UpdateAgentStatus("root", "idle", outcome.FinalText)
	e.emit(Event{
		Type:                EventRunEnd,
		RunID:               runID,
		AgentID:             "root",
		Text:                outcome.FinalText,
		InputTokens:         outcome.InputTokens,
		CachedTokens:        outcome.CachedTokens,
		OutputTokens:        outcome.OutputTokens,
		CostUSD:             outcome.CostUSD,
		CostCapacityBilled:  outcome.CostCapacityBilled,
		CostUntracked:       outcome.CostUntracked,
		CostUntrackedReason: outcome.CostUntrackedReason,
	})
	return outcome, nil
}

func (e *Engine) executeAgentLoop(
	ctx context.Context,
	agentID, runID string,
	turnGroupID int64,
	sysPrompt string,
	sc store.SessionConfig,
	reg *tools.Registry,
	outputSchema json.RawMessage,
	maxSteps int,
	allowSteerAndCompact bool,
) (TurnOutcome, error) {
	if maxSteps <= 0 {
		maxSteps = 1024
	}
	out := TurnOutcome{RunID: runID}
	lastPromptTokens := 0

	for step := 0; step < maxSteps; step++ {
		if err := ctx.Err(); err != nil {
			return out, err
		}

		// Reload live SessionConfig for root so mid-session model/effort/compaction tweaks apply immediately,
		// while preserving any explicit model/effort overrides on child subagents!
		if agentID == "root" {
			if liveCfg, cerr := e.Store.GetSessionConfig(); cerr == nil {
				sc = liveCfg
			}
		}

		// 1. Drain any mid-run --steer, promoted Steer, or parked/report notes before calling the model!
		if allowSteerAndCompact && step > 0 {
			steers, _ := e.Store.DrainSubmissions(runID, store.DeliverySteer, store.DeliveryPark, store.DeliveryReport)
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

		// 2. Tier-3 Model Step (repair_policy = 'safe')
		modelStepID, _ := e.Store.CreateStep(runID, agentID, step, store.StepKindModel, store.RepairSafe, "", "", fmt.Sprintf(`{"model":%q,"effort":%q}`, sc.Model, sc.Effort))
		_ = e.Store.TransitionStep(modelStepID, store.StepStateStarted, 0, 0, 0, 0, "")

		var releaseModel func()
		if e.Hooks.AcquireModelSlot != nil {
			rel, serr := e.Hooks.AcquireModelSlot(ctx, e.isNonInteractive())
			if serr != nil {
				_ = e.Store.TransitionStep(modelStepID, store.StepStateSettled, 0, 0, 0, 0, serr.Error())
				return out, serr
			}
			releaseModel = rel
		}

		var toolSpecs []provider.ToolSpec
		if len(outputSchema) == 0 && reg != nil {
			toolSpecs = reg.Specs()
		}

		genRes, genErr := e.Provider.GenerateStream(ctx, provider.GenerateRequest{
			Model:           sc.Model,
			Effort:          sc.Effort,
			MaxOutputTokens: sc.MaxOutputTokens,
			TimeoutSec:      sc.ProviderTimeoutSec,
			SystemPrompt:    sysPrompt,
			Messages:        msgs,
			BlobResolver:    e.Store.GetBlob,
			Tools:           toolSpecs,
			OutputSchema:    outputSchema,
		}, provider.StreamCallbacks{
			OnTextDelta: func(d string) {
				if agentID == "root" {
					e.emit(Event{Type: EventTextDelta, RunID: runID, AgentID: agentID, Text: d})
				}
			},
			OnThoughtDelta: func(d string) {
				if !strings.HasPrefix(agentID, "flush_") {
					e.emit(Event{Type: EventThoughtDelta, RunID: runID, AgentID: agentID, Text: d})
				}
			},
		})
		if releaseModel != nil {
			releaseModel()
		}
		if genErr != nil {
			_ = e.Store.TransitionStep(modelStepID, store.StepStateSettled, 0, 0, 0, 0, genErr.Error())
			return out, genErr
		}

		_ = e.Store.TransitionStep(modelStepID, store.StepStateCompleting, genRes.InputTokens, genRes.CachedTokens, genRes.OutputTokens, genRes.CostUSD, "")

		lastPromptTokens = genRes.InputTokens
		out.InputTokens += genRes.InputTokens
		out.CachedTokens += genRes.CachedTokens
		out.OutputTokens += genRes.OutputTokens
		out.CostUSD += genRes.CostUSD
		if genRes.PricingKind == provider.PricingCapacityBilled {
			out.CostCapacityBilled = true
		}
		if genRes.CostUntracked || genRes.PricingKind == provider.PricingUntracked {
			out.CostUntracked = true
			if out.CostUntrackedReason == "" {
				out.CostUntrackedReason = genRes.CostUntrackedReason
			}
		}
		_ = e.Store.AddRunUsage(runID, genRes.InputTokens, genRes.CachedTokens, genRes.OutputTokens, genRes.CostUSD)

		if len(genRes.Parts) == 0 {
			genRes.Parts = []store.MessagePart{{Text: ""}}
		}
		if _, err := e.Store.AppendMessage(agentID, runID, step, turnGroupID, "model", genRes.Parts); err != nil {
			_ = e.Store.TransitionStep(modelStepID, store.StepStateSettled, 0, 0, 0, 0, err.Error())
			return out, err
		}
		_ = e.Store.TransitionStep(modelStepID, store.StepStateSettled, genRes.InputTokens, genRes.CachedTokens, genRes.OutputTokens, genRes.CostUSD, "")

		var calls []store.FunctionCall
		var stepText strings.Builder
		for _, p := range genRes.Parts {
			if p.FunctionCall != nil {
				calls = append(calls, *p.FunctionCall)
			} else if !p.Thought && p.Text != "" {
				stepText.WriteString(p.Text)
			}
		}

		// 3. No tool calls -> check if a steer arrived mid-stream before concluding!
		if len(calls) == 0 {
			if allowSteerAndCompact {
				steers, _ := e.Store.DrainSubmissions(runID, store.DeliverySteer)
				if len(steers) > 0 {
					var texts []string
					for _, st := range steers {
						texts = append(texts, fmt.Sprintf("<user_steer source=%q>\n%s\n</user_steer>", st.Source, st.Content))
					}
					_, _ = e.Store.AppendMessage(agentID, runID, step, turnGroupID, "user", []store.MessagePart{{Text: strings.Join(texts, "\n")}})
					continue
				}
			}
			out.FinalText = stepText.String()
			if allowSteerAndCompact && compact.ShouldCompact(lastPromptTokens, e.Provider.ContextWindow(sc.Model), sc.CompactPercent, sc.CompactTokens) {
				_ = e.CompactNow(ctx, runID, sc.CompactMode, lastPromptTokens)
			}
			return out, nil
		}

		// 4. Create Tier-3 Steps (pending) & RecordToolInFlight BEFORE executing any tool!
		stepIDs := make([]int64, len(calls))
		for i, c := range calls {
			sk, pol := classifyStepForTool(c.Name)
			sid, _ := e.Store.CreateStep(runID, agentID, step, sk, pol, c.ID, c.Name, string(c.Args))
			stepIDs[i] = sid
			if err := e.Store.RecordToolInFlight(c.ID, runID, agentID, step, c.Name, string(c.Args)); err != nil {
				_ = e.Store.TransitionStep(sid, store.StepStateSettled, 0, 0, 0, 0, err.Error())
				return out, err
			}
			if !strings.HasPrefix(agentID, "flush_") {
				e.emit(Event{Type: EventToolStart, RunID: runID, AgentID: agentID, CallID: c.ID, ToolName: c.Name, ToolArgs: string(c.Args)})
			}
		}

		type callResult struct {
			idx int
			out tools.ExecOutput
		}
		results := make([]callResult, len(calls))
		leafLimit := sc.MaxLeafTools
		if leafLimit < 1 {
			leafLimit = 4
		}
		perSessLeafSem := make(chan struct{}, leafLimit)

		var wg sync.WaitGroup
		var firstSemErr error
		var errMu sync.Mutex

		for idx, c := range calls {
			wg.Add(1)
			go func(i int, fc store.FunctionCall, stepID int64) {
				defer wg.Done()

				// Per-session `leaf` concurrency cap applies ONLY to the 5 leaf OS tools (never spawn_agent / session_* -> 0 deadlocks!)
				var relSessLeaf func()
				var relGlobalLeaf func()
				if tools.IsLeafOSTool(fc.Name) {
					select {
					case perSessLeafSem <- struct{}{}:
						relSessLeaf = func() { <-perSessLeafSem }
					case <-ctx.Done():
						_ = e.Store.TransitionStep(stepID, store.StepStateSettled, 0, 0, 0, 0, ctx.Err().Error())
						errMu.Lock()
						if firstSemErr == nil {
							firstSemErr = ctx.Err()
						}
						errMu.Unlock()
						return
					}
					if e.Hooks.AcquireLeafToolSlot != nil {
						rel, lerr := e.Hooks.AcquireLeafToolSlot(ctx)
						if lerr != nil {
							relSessLeaf()
							_ = e.Store.TransitionStep(stepID, store.StepStateSettled, 0, 0, 0, 0, lerr.Error())
							errMu.Lock()
							if firstSemErr == nil {
								firstSemErr = lerr
							}
							errMu.Unlock()
							return
						}
						relGlobalLeaf = rel
					}
				}

				_ = e.Store.TransitionStep(stepID, store.StepStateStarted, 0, 0, 0, 0, "")
				t0 := time.Now()
				execOut := reg.Execute(ctx, fc.ID, fc.Name, fc.Args)
				dur := time.Since(t0).Milliseconds()
				if relGlobalLeaf != nil {
					relGlobalLeaf()
				}
				if relSessLeaf != nil {
					relSessLeaf()
				}

				_ = e.Store.TransitionStep(stepID, store.StepStateCompleting, 0, 0, 0, 0, "")
				st := store.ToolCompleted
				errTxt := ""
				if execOut.IsError {
					st = store.ToolError
					errTxt = execOut.OutputText
				}
				_ = e.Store.RecordToolDone(fc.ID, st, execOut.OutputText, execOut.SpillPath, execOut.IsTruncated, dur)
				_ = e.Store.TransitionStep(stepID, store.StepStateSettled, 0, 0, 0, 0, errTxt)

				if !strings.HasPrefix(agentID, "flush_") {
					preview := execOut.OutputText
					if len(preview) > 4096 {
						preview = preview[:4096] + "\n...[truncated]..."
					}
					e.emit(Event{Type: EventToolEnd, RunID: runID, AgentID: agentID, CallID: fc.ID, ToolName: fc.Name, Text: preview, DurationMs: dur, IsError: execOut.IsError})
				}
				results[i] = callResult{idx: i, out: execOut}
			}(idx, c, stepIDs[idx])
		}
		wg.Wait()
		if firstSemErr != nil {
			// Ensure any remaining unstarted steps settle cleanly on cancellation
			for _, sid := range stepIDs {
				_ = e.Store.TransitionStep(sid, store.StepStateSettled, 0, 0, 0, 0, firstSemErr.Error())
			}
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

		// Auto-compact mid-turn if prompt tokens crossed threshold:
		// - root sessions use session config (e.g. 500k on Chief of Staff, 900k / 90% on worker & standard sessions)
		// - in-session subagents use SubagentCompactTokens (default 900k / 90%, configurable)
		if allowSteerAndCompact && compact.ShouldCompact(lastPromptTokens, e.Provider.ContextWindow(sc.Model), sc.CompactPercent, sc.CompactTokens) {
			_ = e.CompactNow(ctx, runID, sc.CompactMode, lastPromptTokens)
		} else if agentID != "root" && !strings.HasPrefix(agentID, "flush_") {
			subCompactTok := e.Cfg.SubagentCompactTokens
			if subCompactTok <= 0 {
				subCompactTok = 900_000
			}
			if compact.ShouldCompact(lastPromptTokens, e.Provider.ContextWindow(sc.Model), 90, subCompactTok) {
				_ = e.compactSubagentNow(ctx, agentID, runID, sc, lastPromptTokens)
			}
		}
	}

	return out, fmt.Errorf("exceeded max tool rounds (%d) in single turn", maxSteps)
}

func (e *Engine) compactSubagentNow(ctx context.Context, agentID, runID string, sc store.SessionConfig, tokBefore int) error {
	msgs, err := e.Store.ListActiveMessages(agentID)
	if err != nil {
		return err
	}
	toCompact, _ := compact.SelectTurnAlignedCut(msgs, 2)
	if len(toCompact) == 0 {
		return nil
	}
	compStepID, _ := e.Store.CreateStep(runID, agentID, 0, store.StepKindCompaction, store.RepairSafe, "", "", `{"mode":"subagent_900k"}`)
	_ = e.Store.TransitionStep(compStepID, store.StepStateStarted, 0, 0, 0, 0, "")

	sumPrompt := compact.BuildSummaryPrompt(e.Cwd, toCompact, "")
	var rel func()
	if e.Hooks.AcquireModelSlot != nil {
		r, serr := e.Hooks.AcquireModelSlot(ctx, true)
		if serr != nil {
			_ = e.Store.TransitionStep(compStepID, store.StepStateSettled, 0, 0, 0, 0, serr.Error())
			return serr
		}
		rel = r
	}
	genRes, err := e.Provider.GenerateStream(ctx, provider.GenerateRequest{
		Model:           sc.Model,
		Effort:          "medium",
		MaxOutputTokens: sc.MaxOutputTokens,
		TimeoutSec:      sc.ProviderTimeoutSec,
		SystemPrompt:    "You are YOKE's subagent context compactor. Produce a concise, lossless technical state summary.",
		Messages:        []store.Message{{Role: "user", Parts: []store.MessagePart{{Text: sumPrompt}}}},
	}, provider.StreamCallbacks{})
	if rel != nil {
		rel()
	}
	if err != nil {
		_ = e.Store.TransitionStep(compStepID, store.StepStateSettled, 0, 0, 0, 0, err.Error())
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
	if err := e.Store.RecordCompaction(agentID, runID, "harness", ids, strings.TrimSpace(sumText.String()), tokBefore, genRes.OutputTokens, false); err != nil {
		_ = e.Store.TransitionStep(compStepID, store.StepStateSettled, 0, 0, 0, 0, err.Error())
		return err
	}
	_ = e.Store.TransitionStep(compStepID, store.StepStateCompleting, genRes.InputTokens, genRes.CachedTokens, genRes.OutputTokens, genRes.CostUSD, "")
	_ = e.Store.TransitionStep(compStepID, store.StepStateSettled, genRes.InputTokens, genRes.CachedTokens, genRes.OutputTokens, genRes.CostUSD, "")
	return nil
}

// RunSubagent runs a depth-1 child subagent from root (inheriting root's model & effort).
func (e *Engine) RunSubagent(ctx context.Context, role, taskPrompt string, readOnly bool) (string, error) {
	return e.RunSubagentAtDepth(ctx, "root", 1, role, taskPrompt, "", "", readOnly)
}

// RunSubagentAtDepth enforces per-session `depth` (max nesting depth, root=0) and `agents` (max concurrent in-session agents).
// Defaults to inheriting parent's model & effort unless modelOverride / effortOverride is specified.
func (e *Engine) RunSubagentAtDepth(ctx context.Context, parentAgentID string, depth int, role, taskPrompt, modelOverride, effortOverride string, readOnly bool) (string, error) {
	sc := e.activeSessionConfig()
	if depth > sc.MaxDepth {
		return "", fmt.Errorf("subagent depth limit exceeded: requested depth %d > session max_depth %d", depth, sc.MaxDepth)
	}

	var catalog []provider.ModelSpec
	if cp, ok := e.Provider.(provider.CatalogProvider); ok {
		catalog = cp.CatalogModels()
	}
	if m := strings.TrimSpace(modelOverride); m != "" {
		resolved := provider.ResolveModelID(m, catalog)
		for _, spec := range catalog {
			if strings.EqualFold(spec.ID, resolved) && !spec.Available {
				return "", fmt.Errorf("subagent model %q requires %s API key to be configured first", resolved, strings.ToUpper(spec.Provider))
			}
		}
		sc.Model = resolved
		sc.Effort = provider.NormalizeEffort(sc.Model, effortOverride, catalog)
	} else if eff := strings.TrimSpace(effortOverride); eff != "" {
		sc.Effort = provider.NormalizeEffort(sc.Model, eff, catalog)
	}
	if e.Cfg.AILab.Enabled {
		if verr := store.ValidateModelForEngineClass(sc.EngineClass, sc.Model, e.Cfg.AILab.LocalOnly); verr != nil {
			return "", verr
		}
	}

	// Enforce per-session max concurrent subagents (`agents` limit) with spin-free backoff wait
	for {
		cur := e.activeAgents.Load()
		if int(cur) < sc.MaxAgents {
			if e.activeAgents.CompareAndSwap(cur, cur+1) {
				break
			}
			continue
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
	defer e.activeAgents.Add(-1)

	subID := "sub_" + strings.ReplaceAll(uuid.NewString()[:10], "-", "")
	e.agentRoles.Store(subID, role)
	defer e.agentRoles.Delete(subID)
	if err := e.Store.EnsureAgentAtDepth(subID, parentAgentID, depth, role, taskPrompt); err != nil {
		return "", err
	}
	_ = e.Store.UpdateAgentStatus(subID, "running", "")

	subReg := tools.NewRegistry(e.SessionID, e.Cwd, e.Store)
	subReg.ReadOnly = readOnly
	if e.toolReg != nil {
		subReg.DisallowedTools = append([]string(nil), e.toolReg.DisallowedTools...)
		subReg.ROPaths = append([]string(nil), e.toolReg.ROPaths...)
		subReg.DeniedPaths = append([]string(nil), e.toolReg.DeniedPaths...)
		subReg.OutputCapBytes = e.toolReg.OutputCapBytes
		subReg.StrictMCP = e.toolReg.StrictMCP
		subReg.AllowedMCPServers = append([]string(nil), e.toolReg.AllowedMCPServers...)
		subReg.Sandbox = e.toolReg.Sandbox
		subReg.Executor = e.toolReg.Executor
		subReg.VaultMCP = e.toolReg.VaultMCP
		subReg.SessionEgress = e.toolReg.SessionEgress
		subReg.CheckEnclaveAccess = e.toolReg.CheckEnclaveAccess
	}
	subReg.OnBashChunk = func(callID, chunk string) {
		e.emit(Event{Type: EventToolChunk, AgentID: subID, AgentRole: role, CallID: callID, ToolName: "bash", Text: chunk})
	}
	if depth < sc.MaxDepth {
		subReg.Subagents = depthSubagentAdapter{
			eng:             e,
			parentID:        subID,
			depth:           depth,
			inheritedModel:  sc.Model,
			inheritedEffort: sc.Effort,
		}
	}

	e.mu.Lock()
	subPromptOpts := e.promptOptions("", true)
	e.mu.Unlock()
	asm := prompt.AssembleWithOptions(ctx, subPromptOpts)
	obsGuard := ""
	if readOnly {
		obsGuard = " Observer guardrail (read_only=true): use bash strictly for non-destructive inspection (rg, find, git status/log/diff, date); never modify files, git state, or processes."
	}
	subSys := fmt.Sprintf("You are a focused YOKE subagent (Role: %s, Depth: %d/%d). Operate directly with your available tools (read, bash, etc.) and answer concisely with concrete findings.%s\n\n%s", role, depth, sc.MaxDepth, obsGuard, asm.SystemPrompt)
	snapID, err := e.Store.CreateConfigSnapshot(store.ConfigSnapshot{
		ID:             "snap_" + strings.ReplaceAll(uuid.NewString()[:10], "-", ""),
		Model:          sc.Model,
		Effort:         sc.Effort,
		Cwd:            e.Cwd,
		CompactMode:    sc.CompactMode,
		CompactPercent: sc.CompactPercent,
		CompactTokens:  sc.CompactTokens,
		MaxToolRounds:  sc.MaxToolRounds,
		MaxDepth:       sc.MaxDepth,
		MaxAgents:      sc.MaxAgents,
		MaxLeafTools:   sc.MaxLeafTools,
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

	subMaxRounds := 64
	if sc.MaxToolRounds < subMaxRounds {
		subMaxRounds = sc.MaxToolRounds
	}
	outcome, err := e.executeAgentLoop(ctx, subID, subRunID, tg, subSys, sc, subReg, nil, subMaxRounds, false)
	if err != nil {
		_ = e.Store.MarkRunSettling(subRunID, errors.Is(err, context.Canceled))
		_ = e.Store.FinishRun(subRunID, store.RunStateFailed, err.Error())
		_ = e.Store.UpdateAgentStatus(subID, "failed", err.Error())
		return "", err
	}
	_ = e.Store.MarkRunSettling(subRunID, false)
	_ = e.Store.FinishRun(subRunID, store.RunStateSucceeded, "")
	_ = e.Store.UpdateAgentStatus(subID, "completed", outcome.FinalText)

	// Record subagent completion report in Tier-1 submissions (queued -> delivered) so Inbox tracks it!
	repSummary := outcome.FinalText
	if len(repSummary) > 240 {
		repSummary = repSummary[:240] + "..."
	}
	if repID, rerr := e.Store.EnqueueTypedSubmission(parentAgentID, store.SubKindReport, store.DeliveryReport, "subagent:"+role, fmt.Sprintf("[%s] %s", role, repSummary), nil); rerr == nil {
		if seq, serr := e.Store.NextSeq("report_delivered"); serr == nil {
			_, _ = e.Store.DB().Exec(`UPDATE submissions SET state = 'delivered', consumed_run = ?, settled_seq = ?, settled_at = ? WHERE id = ?`,
				subRunID, seq, time.Now().UTC().Format(time.RFC3339Nano), repID)
		}
	}

	return outcome.FinalText, nil
}

// CompactNow executes YOKE's two-stage harness compaction inside a Tier-3 'compaction' step.
func (e *Engine) CompactNow(ctx context.Context, runID, mode string, tokBefore int) error {
	sc := e.activeSessionConfig()
	if mode == "" {
		mode = sc.CompactMode
	}
	msgs, err := e.Store.ListActiveMessages("root")
	if err != nil {
		return err
	}
	toCompact, _ := compact.SelectTurnAlignedCut(msgs, 2)
	if len(toCompact) == 0 {
		return nil
	}

	var compStepID int64
	if runID != "" {
		compStepID, _ = e.Store.CreateStep(runID, "root", 0, store.StepKindCompaction, store.RepairSafe, "", "", fmt.Sprintf(`{"mode":%q}`, mode))
		_ = e.Store.TransitionStep(compStepID, store.StepStateStarted, 0, 0, 0, 0, "")
	}

	memFlushed := false
	var flushInTok, flushCachedTok, flushOutTok int
	var flushCostUSD float64
	if mode != "native" && sc.MemoryFile != "" && (e.Executor == nil || strings.TrimSpace(e.MemoryDir) != "") {
		flushID := "flush_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
		_ = e.Store.EnsureAgentAtDepth(flushID, "root", 1, "compactor_flush", "memory flush")
		flushCwd := e.Cwd
		if e.Executor != nil {
			// Zone 1 memory flush always targets host MemoryDir, never the remote sandbox.
			flushCwd = e.MemoryDir
		}
		flushReg := tools.NewRegistry(e.SessionID, flushCwd, e.Store)
		flushReg.FlushOnly = true
		if e.toolReg != nil {
			flushReg.DisallowedTools = append([]string(nil), e.toolReg.DisallowedTools...)
			flushReg.ROPaths = append([]string(nil), e.toolReg.ROPaths...)
			flushReg.DeniedPaths = append([]string(nil), e.toolReg.DeniedPaths...)
			flushReg.OutputCapBytes = e.toolReg.OutputCapBytes
		}
		tg := e.Store.NextTurnGroupID(flushID)
		flushRunID := "run_" + flushID
		flushSc := sc
		if flushSc.Effort == "high" || flushSc.Effort == "xhigh" {
			flushSc.Effort = provider.NormalizeEffort(flushSc.Model, "medium")
		}
		snapID, serr := e.Store.CreateConfigSnapshot(store.ConfigSnapshot{
			ID: "snap_" + flushID, Model: flushSc.Model, Effort: flushSc.Effort, Cwd: e.Cwd,
			CompactMode: mode, CompactPercent: flushSc.CompactPercent, CompactTokens: flushSc.CompactTokens,
		}, []byte("memory flush"), nil)
		if serr == nil && e.Store.StartRun(store.Run{ID: flushRunID, AgentID: flushID, ConfigSnapshotID: snapID, TriggerSource: "compact_flush"}) == nil {
			_, _ = e.Store.AppendMessage(flushID, flushRunID, 0, tg, "user", []store.MessagePart{{Text: compact.BuildMemoryFlushPromptWithTurns(e.Cwd, sc.MemoryFile, toCompact, sc.CompactPromptPath)}})
			e.mu.Lock()
			sysP := e.cachedPrefix
			e.mu.Unlock()
			flushOut, ferr := e.executeAgentLoop(ctx, flushID, flushRunID, tg, sysP, flushSc, flushReg, nil, 8, false)
			flushInTok = flushOut.InputTokens
			flushCachedTok = flushOut.CachedTokens
			flushOutTok = flushOut.OutputTokens
			flushCostUSD = flushOut.CostUSD
			if ferr == nil {
				memFlushed = true
				_ = e.Store.FinishRun(flushRunID, store.RunStateSucceeded, "")
			} else {
				_ = e.Store.FinishRun(flushRunID, store.RunStateFailed, ferr.Error())
			}
		}
	}

	sumPrompt := compact.BuildSummaryPrompt(e.Cwd, toCompact, sc.CompactPromptPath)
	var rel func()
	if e.Hooks.AcquireModelSlot != nil {
		r, serr := e.Hooks.AcquireModelSlot(ctx, true)
		if serr != nil {
			if compStepID > 0 {
				_ = e.Store.TransitionStep(compStepID, store.StepStateSettled, 0, 0, 0, 0, serr.Error())
			}
			return serr
		}
		rel = r
	}
	genRes, err := e.Provider.GenerateStream(ctx, provider.GenerateRequest{
		Model:           sc.Model,
		Effort:          "medium",
		MaxOutputTokens: sc.MaxOutputTokens,
		TimeoutSec:      sc.ProviderTimeoutSec,
		SystemPrompt:    "You are YOKE's context compactor. Produce a concise, lossless technical state summary.",
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: sumPrompt}}},
		},
	}, provider.StreamCallbacks{})
	if rel != nil {
		rel()
	}
	if err != nil {
		if compStepID > 0 {
			_ = e.Store.TransitionStep(compStepID, store.StepStateSettled, 0, 0, 0, 0, err.Error())
		}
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
		if compStepID > 0 {
			_ = e.Store.TransitionStep(compStepID, store.StepStateSettled, 0, 0, 0, 0, err.Error())
		}
		return err
	}
	totalIn := flushInTok + genRes.InputTokens
	totalCached := flushCachedTok + genRes.CachedTokens
	totalOut := flushOutTok + genRes.OutputTokens
	totalCost := flushCostUSD + genRes.CostUSD

	if compStepID > 0 {
		_ = e.Store.TransitionStep(compStepID, store.StepStateCompleting, totalIn, totalCached, totalOut, totalCost, "")
		_ = e.Store.TransitionStep(compStepID, store.StepStateSettled, totalIn, totalCached, totalOut, totalCost, "")
	}

	e.mu.Lock()
	asm := prompt.AssembleWithOptions(ctx, e.promptOptions(sc.MemoryFile, false))
	e.cachedPrefix = asm.SystemPrompt
	e.lastMemSHA256 = asm.MemorySHA256
	e.mu.Unlock()

	e.emit(Event{
		Type:         EventCompact,
		RunID:        runID,
		AgentID:      "root",
		Text:         fmt.Sprintf("Compacted %d messages (%s mode, memory_flushed=%v)", len(ids), mode, memFlushed),
		InputTokens:  totalIn,
		OutputTokens: totalOut,
		CostUSD:      totalCost,
	})
	return nil
}
