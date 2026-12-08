package orchestrator

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/agentproc"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
)

// SpawnRequest configures a managed agent spawn with Zone 1 spec pinning and guardrails.
type SpawnRequest struct {
	ID, Name, Kind, SpecRef, Harness, ParentID, Charter, WorkDir string
	BudgetUSD                                                    float64
	Prompt, SenderID, IdempotencyKey, IsolationLevel, AccessMode string
	RWPaths, ROPaths, DeniedPaths                                []string
	StrictSecurity, AllowAdvisory                                bool
}

// SpawnResult returns the persisted managed AgentDetail, canonical spec pin, and compiled C7 policy.
type SpawnResult struct {
	Detail         store.AgentDetail   `json:"detail"`
	SpecPin        string              `json:"spec_pin"`
	CompiledPolicy spec.CompiledPolicy `json:"compiled_policy"`
	FoundingTaskID string              `json:"founding_task_id,omitempty"`
}

// SpawnManagedAgent resolves and pins spec_ref ONCE to canonical `spec:<name>@<64-hex-hash>`,
// compiles its C7 PolicyProfile (fail-closed), enforces Zone 1 spawn guardrails and carved budget
// atomically under the singleton leader fence, and wakes the reconciler.
func (o *Orchestrator) SpawnManagedAgent(_ context.Context, req SpawnRequest) (SpawnResult, error) {
	specRef := strings.TrimSpace(req.SpecRef)
	if specRef == "" {
		return SpawnResult{}, fmt.Errorf("spec_ref is required for managed agent spawn: %w", spec.ErrInvalidSpec)
	}
	if o.cfg.SpecIndex == nil {
		return SpawnResult{}, fmt.Errorf("spec index is not configured")
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return SpawnResult{}, store.ErrLeaseLost
	}
	if o.cfg.SpecIndex.SpecsDir() != "" {
		if err := o.cfg.SpecIndex.Reload(); err != nil {
			return SpawnResult{}, err
		}
	}
	resolved, err := o.cfg.SpecIndex.Resolve(specRef, false)
	if err != nil {
		return SpawnResult{}, err
	}
	specPin, now := resolved.CanonicalPin(), o.now()
	if raw := resolved.RawBytes(); len(raw) > 0 && len(resolved.FullHash) == 64 {
		src := firstNonEmpty(resolved.Source, spec.SourceFile) + map[bool]string{true: ":dirty"}[resolved.Dirty]
		if err := o.cfg.Store.PutSpecBlob(store.SpecBlob{Hash: resolved.FullHash, Name: resolved.Name, Raw: raw, Source: src}, now); err != nil {
			return SpawnResult{}, fmt.Errorf("persist spec blob %s: %w", specPin, err)
		}
	}
	harness := strings.TrimSpace(req.Harness)
	if harness == "" && len(resolved.Spec.Execution.Harnesses) > 0 {
		harness = resolved.Spec.Execution.Harnesses[0]
	}
	harness = firstNonEmpty(harness, "tawl-native")
	runtimeIso := firstNonEmpty(strings.TrimSpace(o.cfg.RuntimeIsolation), "I1")
	iso := firstNonEmpty(strings.TrimSpace(req.IsolationLevel), runtimeIso)
	if isoRank(iso) < 0 {
		return SpawnResult{}, fmt.Errorf("invalid isolation_level %q: %w", iso, spec.ErrInvalidSpec)
	}
	if isoRank(iso) > isoRank(runtimeIso) {
		return SpawnResult{}, fmt.Errorf("requested isolation %s exceeds placement isolation %s: %w", iso, runtimeIso, spec.ErrInsufficientIsolation)
	}
	compiled, err := o.compileSpec(resolved, harness, iso, strings.TrimSpace(req.ID), "", req.StrictSecurity, req.AllowAdvisory)
	if err != nil {
		return SpawnResult{}, err
	}
	compiled.Profile.Env = agentproc.StripCrossHarnessCreds(compiled.Profile.Env)
	parentID := strings.TrimSpace(req.ParentID)
	limits, err := o.resolveParentLimits(parentID, resolved)
	if err != nil {
		return SpawnResult{}, err
	}
	budgetUSD := req.BudgetUSD
	if budgetUSD == 0 && resolved.Spec.Execution.Budget.USDPerTask > 0 {
		budgetUSD = resolved.Spec.Execution.Budget.USDPerTask
	}
	wp := resolved.Spec.Execution.WorkspacePolicy
	accessMode := firstNonEmpty(strings.TrimSpace(req.AccessMode), map[bool]string{true: "ro", false: "rw"}[strings.EqualFold(strings.TrimSpace(resolved.Spec.Payload.PermissionMode), "plan")])
	var foundingTask *store.Task
	prompt, sender := strings.TrimSpace(req.Prompt), firstNonEmpty(strings.TrimSpace(req.SenderID), parentID)
	if prompt != "" {
		foundingTask = &store.Task{ID: "tsk_" + uuid.NewString(), RequesterID: sender, IdempotencyKey: strings.TrimSpace(req.IdempotencyKey), Prompt: prompt, Status: store.TaskStatusQueued}
	}
	detail, err := o.cfg.Store.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID: strings.TrimSpace(req.ID), Name: strings.TrimSpace(req.Name),
			Kind:    firstNonEmpty(strings.TrimSpace(req.Kind), resolved.Name, "worker"),
			SpecRef: resolved.Ref, SpecPin: specPin, Charter: strings.TrimSpace(req.Charter),
			Harness: harness, Origin: store.AgentOriginManaged, State: store.AgentStateSleeping, BudgetUSD: budgetUSD,
		},
		ParentID: parentID, WorkDir: strings.TrimSpace(req.WorkDir),
		IsolationLevel: iso,
		AccessMode:     accessMode, RWPaths: coalesceStrings(req.RWPaths, wp.RWPaths),
		ROPaths: coalesceStrings(req.ROPaths, wp.ROPaths), DeniedPaths: coalesceStrings(req.DeniedPaths, wp.DeniedPaths),
		FoundingTask: foundingTask, InitialPrompt: prompt, InitialSenderID: sender,
		InitialIdempotencyKey: strings.TrimSpace(req.IdempotencyKey), Guardrails: limits,
	}, now)
	if err != nil {
		o.checkLeaseLost(err)
		return SpawnResult{}, err
	}
	if prompt != "" {
		o.Notify()
	}
	return SpawnResult{Detail: detail, SpecPin: specPin, CompiledPolicy: compiled, FoundingTaskID: detail.Agent.FoundingTaskID}, nil
}

func isoRank(level string) int {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "I0":
		return 0
	case "I1":
		return 1
	case "I2":
		return 2
	case "I3":
		return 3
	case "I4":
		return 4
	default:
		return -1
	}
}

func (o *Orchestrator) compileSpec(resolved spec.IndexedSpec, harness, iso, agentID, sessionID string, strictSec, allowAdv bool) (spec.CompiledPolicy, error) {
	h := firstNonEmpty(strings.TrimSpace(harness), "tawl-native")
	desc, ok := o.cfg.Descriptors.Get(h)
	if !ok {
		return spec.CompiledPolicy{}, fmt.Errorf("harness %q: %w", h, spec.ErrUnknownHarness)
	}
	return spec.Compile(resolved, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: firstNonEmpty(strings.TrimSpace(iso), strings.TrimSpace(o.cfg.RuntimeIsolation), "I1"),
		StrictSecurity:   strictSec, AllowAdvisory: allowAdv, AgentID: agentID, SessionID: sessionID, Now: o.now(),
	})
}

func (o *Orchestrator) resolveParentLimits(parentID string, childSpec spec.IndexedSpec) (store.SpawnGuardrailLimits, error) {
	limits := store.SpawnGuardrailLimits{
		MaxDepth: store.HardMaxSpawnDepth, MaxFanoutActive: 10, MaxFanoutTotal: 30,
		MaxSpawnsPerMin: o.cfg.MaxSpawnsPerMin, DailyBudgetUSD: o.cfg.DailyBudgetUSD,
	}
	if parentID == "" {
		return limits, nil
	}
	parent, err := o.cfg.Store.GetAgent(parentID)
	if err != nil {
		return limits, err
	}
	var pSpec *spec.IndexedSpec
	if pin := strings.TrimSpace(parent.SpecPin); pin != "" {
		sp, perr := o.resolvePinnedSpec(pin)
		if perr != nil {
			return limits, fmt.Errorf("resolve parent spec_pin %q: %w", pin, perr)
		}
		pSpec = &sp
	} else if ref := strings.TrimSpace(parent.SpecRef); ref != "" && o.cfg.SpecIndex != nil {
		if sp, perr := o.cfg.SpecIndex.Resolve(ref, false); perr == nil {
			pSpec = &sp
		}
	}
	if pSpec == nil {
		limits.ParentMaySpawn, limits.CarveFromParent = !strings.EqualFold(strings.TrimSpace(parent.Kind), "worker"), parent.BudgetUSD > 0
		return limits, nil
	}
	ex := pSpec.Spec.Execution
	limits.ParentMaySpawn = ex.MaySpawn
	if ex.MaxDepth > 0 && ex.MaxDepth < limits.MaxDepth {
		limits.MaxDepth = ex.MaxDepth
	}
	if ex.MaxFanout.Active > 0 {
		limits.MaxFanoutActive = ex.MaxFanout.Active
	}
	if ex.MaxFanout.Total > 0 {
		limits.MaxFanoutTotal = ex.MaxFanout.Total
	}
	limits.CarveFromParent = childSpec.Spec.Execution.Budget.CarveFromParent || ex.Budget.CarveFromParent || parent.BudgetUSD > 0
	return limits, nil
}

// resolvePinnedSpec resolves ONLY an explicit @<hash> spec pin — never plain byName lookup (D3.2).
func (o *Orchestrator) resolvePinnedSpec(pin string) (spec.IndexedSpec, error) {
	if p := strings.TrimSpace(pin); !strings.Contains(p, "@") {
		return spec.IndexedSpec{}, fmt.Errorf("spec_pin %q must include @<hash>: %w", pin, spec.ErrInvalidSpec)
	} else if o.cfg.SpecIndex == nil {
		return spec.IndexedSpec{}, fmt.Errorf("spec index not configured for pin %q", pin)
	} else {
		return o.cfg.SpecIndex.Resolve(p, false)
	}
}

func (o *Orchestrator) resolveAgentPolicy(agent store.Agent) (adapter.PolicyProfile, error) {
	return o.resolveAgentPolicyForHarness(agent, agent.Harness, agent.ActiveSessionID)
}

func (o *Orchestrator) resolveAgentPolicyForHarness(agent store.Agent, harness, sessionID string) (adapter.PolicyProfile, error) {
	h := firstNonEmpty(strings.TrimSpace(harness), agent.Harness)
	sid := firstNonEmpty(strings.TrimSpace(sessionID), agent.ActiveSessionID)
	pol := adapter.PolicyProfile{PermissionMode: "bypassPermissions", ReportCapBytes: o.cfg.ReportCapBytes}
	if pin := strings.TrimSpace(agent.SpecPin); pin != "" && o.cfg.SpecIndex != nil {
		resolved, err := o.resolvePinnedSpec(pin)
		if err != nil {
			return adapter.PolicyProfile{}, err
		}
		compiled, err := o.compileSpec(resolved, h, "", agent.ID, sid, false, false)
		if err != nil {
			return adapter.PolicyProfile{}, err
		}
		pol = compiled.Profile
	} else if o.cfg.PolicyForAgent != nil {
		pol = o.cfg.PolicyForAgent(agent)
	}
	pol.Env = agentproc.StripCrossHarnessCreds(pol.Env)
	if pol.ReportCapBytes <= 0 {
		pol.ReportCapBytes = o.cfg.ReportCapBytes
	}
	return pol, nil
}

func coalesceStrings(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}
