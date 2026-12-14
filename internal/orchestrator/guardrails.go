package orchestrator

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/agentproc"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

// SpawnRequest configures a managed agent spawn with Zone 1 spec pinning and guardrails.
type SpawnRequest struct {
	ID, Name, Kind, SpecRef, Harness, ParentID, Charter, WorkDir, WorktreePath string
	BudgetUSD                                                                  float64
	Prompt, SenderID, IdempotencyKey, IsolationLevel, AccessMode               string
	RWPaths, ROPaths, DeniedPaths                                              []string
	StrictSecurity, AllowAdvisory                                              bool
	Remote                                                                     bool
	DriverName, EgressProfile, RepoRef                                         string
	OwnerPrincipal                                                             string `json:"-"` // server-derived only
	Visibility                                                                 string `json:"visibility,omitempty"`
	SenderPrincipal                                                            string `json:"-"` // server-derived only
}

// SpawnResult returns the persisted managed AgentDetail, canonical spec pin, and compiled C7 policy.
type SpawnResult struct {
	Detail              store.AgentDetail   `json:"detail"`
	SpecPin             string              `json:"spec_pin"`
	CompiledPolicy      spec.CompiledPolicy `json:"compiled_policy"`
	FoundingTaskID      string              `json:"founding_task_id,omitempty"`
	DirtyCheckoutNotice string              `json:"dirty_checkout_notice,omitempty"`
}

// SpawnManagedAgent resolves and pins spec_ref ONCE to canonical `spec:<name>@<64-hex-hash>`,
// compiles its C7 PolicyProfile (fail-closed), enforces Zone 1 spawn guardrails and carved budget
// atomically under the singleton leader fence, and wakes the reconciler.
func (o *Orchestrator) SpawnManagedAgent(ctx context.Context, req SpawnRequest) (SpawnResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	specRef := strings.TrimSpace(req.SpecRef)
	if specRef == "" && (req.Remote || strings.TrimSpace(req.DriverName) != "" || isoRank(req.IsolationLevel) >= 3) {
		specRef = strings.TrimSpace(o.cfg.DefaultRemoteSpec)
	}
	if specRef == "" {
		return SpawnResult{}, fmt.Errorf("spec_ref is required for managed agent spawn (pass --spec or configure sandbox.default_spec): %w", spec.ErrInvalidSpec)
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
	harness := strings.TrimSpace(req.Harness)
	if harness == "" && len(resolved.Spec.Execution.Harnesses) > 0 {
		harness = resolved.Spec.Execution.Harnesses[0]
	}
	harness = firstNonEmpty(harness, "tawl-native")

	drvEntry, isRemote, err := o.resolveRemotePlacement(req, resolved)
	if err != nil {
		return SpawnResult{}, err
	}

	var reqPathWarnings []string
	reqRW, rwWarn := spec.NormalizePathPatterns("rw_paths", req.RWPaths)
	reqRO, roWarn := spec.NormalizePathPatterns("ro_paths", req.ROPaths)
	reqDenied, deniedWarn := spec.NormalizePathPatterns("denied_paths", req.DeniedPaths)
	for _, w := range []string{rwWarn, roWarn, deniedWarn} {
		if w != "" {
			reqPathWarnings = append(reqPathWarnings, w)
		}
	}

	wp := resolved.Spec.Execution.WorkspacePolicy
	specRW, _ := spec.NormalizePathPatterns("execution.workspace_policy.rw_paths", wp.RWPaths)
	specRO, _ := spec.NormalizePathPatterns("execution.workspace_policy.ro_paths", wp.ROPaths)
	specDenied, _ := spec.NormalizePathPatterns("execution.workspace_policy.denied_paths", wp.DeniedPaths)
	rwPaths := coalesceStrings(reqRW, specRW)
	roPaths := coalesceStrings(reqRO, specRO)
	deniedPaths := mergeUniqueStrings(specDenied, reqDenied)

	agentID := strings.TrimSpace(req.ID)
	if agentID == "" {
		agentID = "agt_" + uuid.NewString()
	}

	workDir := strings.TrimSpace(req.WorkDir)
	var worktreeWorkspaceID string
	if rawWT := strings.TrimSpace(req.WorktreePath); rawWT != "" {
		wtInfo, werr := workspace.ValidateGitWorktree(ctx, rawWT)
		if werr != nil {
			return SpawnResult{}, werr
		}
		workDir = wtInfo.Path
		ws, _, wserr := o.cfg.Store.EnsureWorktreeWorkspaceForOwner(wtInfo.Path, "", wtInfo.Branch, req.OwnerPrincipal, o.now())
		if wserr != nil {
			return SpawnResult{}, fmt.Errorf("register worktree workspace %q: %w", wtInfo.Path, wserr)
		}
		worktreeWorkspaceID = ws.ID
	}

	var (
		iso                 string
		envKind             = store.EnvKindLocalDir
		driverName          string
		workspaceID         = worktreeWorkspaceID
		egressProfile       string
		repoRef             string
		dirtyCheckoutNotice string
		compiled            spec.CompiledPolicy
	)

	if isRemote {
		if o.cfg.BundleStore == nil {
			return SpawnResult{}, fmt.Errorf("remote placement requires BundleStore configured on orchestrator")
		}
		if err := validateGitRepo(ctx, workDir); err != nil {
			return SpawnResult{}, err
		}
		pinnedOID, refLabel, err := resolvePinnedRepoRef(ctx, workDir, req.RepoRef)
		if err != nil {
			return SpawnResult{}, err
		}
		egressProfile = firstNonEmpty(
			strings.TrimSpace(req.EgressProfile),
			strings.TrimSpace(resolved.Spec.Execution.Egress),
			strings.TrimSpace(drvEntry.cfg.DefaultEgressProfile),
		)
		if egressProfile != "" {
			if err := sandboxdriver.ValidateEgressProfile(egressProfile); err != nil {
				return SpawnResult{}, fmt.Errorf("egress_profile: %w", err)
			}
		}

		// Q1 lazy connect: trigger Connect + handshake on first remote spawn and fail closed on error.
		hs, cerr := o.ensureDriverConnected(ctx, drvEntry)
		if cerr != nil {
			return SpawnResult{}, cerr
		}
		if err := o.validateRemoteHarnessForDriver(drvEntry, hs, harness, egressProfile, &resolved); err != nil {
			return SpawnResult{}, err
		}

		driverMaxIso := drvEntry.cfg.Provider.IsolationLevel()
		driverMinIso := firstNonEmpty(strings.TrimSpace(drvEntry.cfg.MinIsolation), "I3")
		specMinIso := strings.TrimSpace(resolved.Spec.Execution.MinIsolation)

		if reqIso := strings.TrimSpace(req.IsolationLevel); reqIso != "" {
			if isoRank(reqIso) < 0 {
				return SpawnResult{}, fmt.Errorf("invalid isolation_level %q: %w", reqIso, spec.ErrInvalidSpec)
			}
			if isoRank(reqIso) < 3 {
				return SpawnResult{}, fmt.Errorf("remote placement on driver %q requires isolation >= I3 (got %s): %w", drvEntry.name, reqIso, spec.ErrInsufficientIsolation)
			}
			if isoRank(reqIso) < isoRank(driverMinIso) {
				return SpawnResult{}, fmt.Errorf("requested isolation %s is below driver %q min_isolation %s: %w", reqIso, drvEntry.name, driverMinIso, spec.ErrInsufficientIsolation)
			}
			iso = strings.ToUpper(reqIso)
		} else {
			iso = driverMinIso
			if isoRank(specMinIso) > isoRank(iso) {
				iso = specMinIso
			}
		}
		if isoRank(iso) > isoRank(driverMaxIso) {
			return SpawnResult{}, fmt.Errorf("requested isolation %s exceeds remote driver %q max isolation %s: %w",
				iso, drvEntry.name, driverMaxIso, spec.ErrInsufficientIsolation)
		}
		if egressProfile != "" && !hs.Capabilities.NamedEgressProfiles {
			return SpawnResult{}, fmt.Errorf("remote driver %q does not advertise named_egress_profiles capability (egress_profile=%q): %w",
				drvEntry.name, egressProfile, sandboxdriver.ErrNotSupported)
		}
		if egressProfile != "" && len(hs.EgressProfiles) > 0 {
			known := false
			for _, p := range hs.EgressProfiles {
				if p == egressProfile {
					known = true
					break
				}
			}
			if !known {
				return SpawnResult{}, fmt.Errorf("unknown egress_profile %q for remote driver %q (configured profiles: %s): %w",
					egressProfile, drvEntry.name, strings.Join(hs.EgressProfiles, ", "), sandboxdriver.ErrNotSupported)
			}
		}

		compiled, err = o.compileSpecWithOptions(resolved, harness, iso, agentID, "", req.StrictSecurity, req.AllowAdvisory, true, driverSupportsProcSpawn(drvEntry, hs))
		if err != nil {
			return SpawnResult{}, err
		}
		if len(reqPathWarnings) > 0 {
			compiled.Warnings = append(compiled.Warnings, reqPathWarnings...)
		}

		// Carry-in (1) + Fix #8a: gate strictly on the compiled policy's normalized denied_paths
		// (unioned with any normalized request denied_paths so request entries can never weaken spec policy).
		deniedPaths = mergeUniqueStrings(compiled.WorkspacePolicy.DeniedPaths, reqDenied)
		warn, gateErr := o.checkRemoteDeniedPathsGate(drvEntry, hs, deniedPaths)
		if gateErr != nil {
			return SpawnResult{}, gateErr
		}
		if warn != "" {
			pp := firstNonEmpty(strings.TrimSpace(hs.Capabilities.PathPolicy), sandboxdriver.PathPolicyNone)
			compiled.Warnings = append(compiled.Warnings, warn)
			if o.cfg.EventSink != nil {
				o.cfg.EventSink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     o.now(),
					Layer:         adapter.LayerHarness,
					Type:          "remote.unenforced_denied_paths_opt_in",
					AgentID:       agentID,
					Harness:       harness,
					Trusted:       true,
					Payload: map[string]any{
						"driver":       drvEntry.name,
						"path_policy":  pp,
						"denied_paths": deniedPaths,
						"message":      warn,
					},
				})
			}
		}

		// Zone 1 host-side memory directory (NEVER inside the remote sandbox).
		if merr := os.MkdirAll(o.remoteMemoryDir(agentID), 0o700); merr != nil {
			return SpawnResult{}, fmt.Errorf("create zone 1 host memory dir: %w", merr)
		}

		if dirty, derr := isGitCheckoutDirty(ctx, workDir); derr == nil && dirty {
			shortSHA := pinnedOID
			if len(shortSHA) > 12 {
				shortSHA = shortSHA[:12]
			}
			dirtyCheckoutNotice = fmt.Sprintf("local checkout has uncommitted changes; only committed %s (%s) goes remote", refLabel, shortSHA)
			compiled.Warnings = append(compiled.Warnings, dirtyCheckoutNotice)
		}

		envKind = store.EnvKindRemoteSandbox
		driverName = drvEntry.name
		workspaceID = "ws_" + agentID
		repoRef = pinnedOID
	} else {
		runtimeIso := firstNonEmpty(strings.TrimSpace(o.cfg.RuntimeIsolation), "I1")
		iso = firstNonEmpty(strings.TrimSpace(req.IsolationLevel), runtimeIso)
		if isoRank(iso) < 0 {
			return SpawnResult{}, fmt.Errorf("invalid isolation_level %q: %w", iso, spec.ErrInvalidSpec)
		}
		if isoRank(iso) > isoRank(runtimeIso) {
			return SpawnResult{}, fmt.Errorf("requested isolation %s exceeds placement isolation %s: %w", iso, runtimeIso, spec.ErrInsufficientIsolation)
		}
		compiled, err = o.compileSpecWithOptions(resolved, harness, iso, agentID, "", req.StrictSecurity, req.AllowAdvisory, false, false)
		if err != nil {
			return SpawnResult{}, err
		}
		if len(reqPathWarnings) > 0 {
			compiled.Warnings = append(compiled.Warnings, reqPathWarnings...)
		}
	}

	specPin, now := resolved.CanonicalPin(), o.now()
	if raw := resolved.RawBytes(); len(raw) > 0 && len(resolved.FullHash) == 64 {
		src := firstNonEmpty(resolved.Source, spec.SourceFile) + map[bool]string{true: ":dirty"}[resolved.Dirty]
		if err := o.cfg.Store.PutSpecBlob(store.SpecBlob{Hash: resolved.FullHash, Name: resolved.Name, Raw: raw, Source: src}, now); err != nil {
			return SpawnResult{}, fmt.Errorf("persist spec blob %s: %w", specPin, err)
		}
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
	if warn, berr := o.checkUntrackedModelBudget(ctx, compiled.Profile.Model, agentID, parentID, budgetUSD, false); berr != nil {
		return SpawnResult{}, berr
	} else if warn != "" {
		compiled.Warnings = append(compiled.Warnings, warn)
	}
	accessMode := firstNonEmpty(strings.TrimSpace(req.AccessMode), map[bool]string{true: "ro", false: "rw"}[strings.EqualFold(strings.TrimSpace(resolved.Spec.Payload.PermissionMode), "plan")])
	var foundingTask *store.Task
	prompt, sender := strings.TrimSpace(req.Prompt), firstNonEmpty(strings.TrimSpace(req.SenderID), parentID)
	senderPrincipal := strings.TrimSpace(req.SenderPrincipal)
	if senderPrincipal == "" && parentID != "" {
		senderPrincipal = "agent:" + parentID
	}
	if prompt != "" {
		foundingTask = &store.Task{
			ID:                 "tsk_" + uuid.NewString(),
			RequesterID:        sender,
			RequesterPrincipal: senderPrincipal,
			IdempotencyKey:     strings.TrimSpace(req.IdempotencyKey),
			Prompt:             prompt,
			Status:             store.TaskStatusQueued,
		}
	}
	detail, err := o.cfg.Store.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID: agentID, Name: strings.TrimSpace(req.Name),
			Kind:           firstNonEmpty(strings.TrimSpace(req.Kind), resolved.Name, "worker"),
			SpecRef:        resolved.Ref,
			SpecPin:        specPin,
			Charter:        strings.TrimSpace(req.Charter),
			Harness:        harness,
			Origin:         store.AgentOriginManaged,
			OwnerPrincipal: strings.TrimSpace(req.OwnerPrincipal),
			Visibility:     strings.TrimSpace(req.Visibility),
			State:          store.AgentStateSleeping,
			BudgetUSD:      budgetUSD,
		},
		ParentID: parentID, WorkDir: workDir,
		EnvironmentKind: envKind, DriverName: driverName, WorkspaceID: workspaceID,
		EgressProfile: egressProfile, RepoRef: repoRef,
		IsolationLevel: iso,
		AccessMode:     accessMode, RWPaths: rwPaths,
		ROPaths: roPaths, DeniedPaths: deniedPaths,
		FoundingTask: foundingTask, InitialPrompt: prompt, InitialSenderID: sender,
		InitialSenderPrincipal: senderPrincipal,
		InitialIdempotencyKey:  strings.TrimSpace(req.IdempotencyKey), Guardrails: limits,
	}, now)
	if err != nil {
		o.checkLeaseLost(err)
		return SpawnResult{}, err
	}
	if prompt != "" {
		o.Notify()
	}
	return SpawnResult{
		Detail:              detail,
		SpecPin:             specPin,
		CompiledPolicy:      compiled,
		FoundingTaskID:      detail.Agent.FoundingTaskID,
		DirtyCheckoutNotice: dirtyCheckoutNotice,
	}, nil
}

func (o *Orchestrator) effectiveBudgetReason(agentID, parentID string, agentBudgetUSD float64) string {
	if o.cfg.DailyBudgetUSD > 0 {
		return fmt.Sprintf("daily_budget_usd=$%.4f", o.cfg.DailyBudgetUSD)
	}
	if agentBudgetUSD > 0 {
		return fmt.Sprintf("agent budget_usd=$%.4f", agentBudgetUSD)
	}
	if o.cfg.Store == nil {
		return ""
	}
	cur := strings.TrimSpace(parentID)
	if cur == "" && strings.TrimSpace(agentID) != "" {
		if pid, err := o.cfg.Store.GetAgentParentID(agentID); err == nil {
			cur = strings.TrimSpace(pid)
		}
	}
	visited := make(map[string]bool)
	for hop := 0; cur != "" && hop < 32 && !visited[cur]; hop++ {
		visited[cur] = true
		if anc, err := o.cfg.Store.GetAgent(cur); err == nil && anc.BudgetUSD > 0 {
			return fmt.Sprintf("ancestor %s budget_usd=$%.4f", anc.ID, anc.BudgetUSD)
		}
		pid, err := o.cfg.Store.GetAgentParentID(cur)
		if err != nil {
			break
		}
		cur = strings.TrimSpace(pid)
	}
	return ""
}

func (o *Orchestrator) checkUntrackedModelBudget(ctx context.Context, model, agentID, parentID string, agentBudgetUSD float64, perTurn bool) (string, error) {
	m := strings.TrimSpace(model)
	if m == "" {
		m = strings.TrimSpace(o.cfg.DefaultModel)
	}
	if m == "" {
		return "", nil
	}
	kind, _ := provider.ClassifyModelPricing(ctx, o.cfg.Provider, m)
	if kind != provider.PricingUntracked {
		return "", nil
	}
	budgetReason := o.effectiveBudgetReason(agentID, parentID, agentBudgetUSD)
	if budgetReason == "" {
		return "", nil
	}
	if !o.cfg.AllowUntrackedCost {
		return "", fmt.Errorf("model %q has unknown pricing and cannot run under configured budget (%s); set allow_untracked_cost = true to opt in: %w",
			m, budgetReason, store.ErrUntrackedModelBudgetBlocked)
	}
	warn := fmt.Sprintf("model %q has unknown pricing running under configured budget (%s) with allow_untracked_cost=true", m, budgetReason)
	if perTurn {
		fmt.Fprintf(os.Stderr, "tawl: WARNING: agent %s: %s\n", agentID, warn)
		if o.cfg.Store != nil && strings.TrimSpace(agentID) != "" {
			_, _ = o.cfg.Store.RecordAgentEvent(agentID, "untracked_cost.warning", warn, o.now())
		}
		if o.cfg.EventSink != nil {
			o.cfg.EventSink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     o.now(),
				Layer:         adapter.LayerHarness,
				Type:          "budget.untracked_model_warning",
				AgentID:       agentID,
				Trusted:       true,
				Payload: map[string]any{
					"model":   m,
					"budget":  budgetReason,
					"message": warn,
				},
			})
		}
	}
	return warn, nil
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
	return o.compileSpecWithOptions(resolved, harness, iso, agentID, sessionID, strictSec, allowAdv, false, false)
}

func (o *Orchestrator) compileSpecWithOptions(resolved spec.IndexedSpec, harness, iso, agentID, sessionID string, strictSec, allowAdv, remotePlacement, remoteProcSpawn bool) (spec.CompiledPolicy, error) {
	h := firstNonEmpty(strings.TrimSpace(harness), "tawl-native")
	desc, ok := o.cfg.Descriptors.Get(h)
	if !ok {
		return spec.CompiledPolicy{}, fmt.Errorf("harness %q: %w", h, spec.ErrUnknownHarness)
	}
	return spec.Compile(resolved, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RemotePlacement:  remotePlacement,
		RemoteProcSpawn:  remoteProcSpawn,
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
		mountIso := ""
		remotePlacement := false
		remoteProcSpawn := false
		if detail, derr := o.cfg.Store.GetAgentDetail(agent.ID); derr == nil {
			if detail.Mount != nil {
				mountIso = strings.TrimSpace(detail.Mount.IsolationLevel)
			}
			if detail.Environment != nil && detail.Environment.Kind == store.EnvKindRemoteSandbox {
				remotePlacement = true
				if entry, ok := o.remoteDrivers[strings.TrimSpace(detail.Environment.DriverName)]; ok && entry != nil {
					entry.mu.Lock()
					var hs sandboxdriver.HandshakeResp
					if entry.handshake != nil {
						hs = *entry.handshake
					}
					entry.mu.Unlock()
					remoteProcSpawn = driverSupportsProcSpawn(entry, hs)
				}
			}
		}
		compiled, err := o.compileSpecWithOptions(resolved, h, mountIso, agent.ID, sid, false, false, remotePlacement, remoteProcSpawn)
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

func nonEmptyStrings(in []string) []string {
	var out []string
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func coalesceStrings(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}
