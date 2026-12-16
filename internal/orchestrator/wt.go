package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

// ErrWTPreRemoveBlocked is returned when wt-pre-remove refuses removal because one or more
// agents bound to the worktree are active, have pending/degraded snapshots, or have unpromoted changes.
var ErrWTPreRemoveBlocked = errors.New("worktree has agents blocking removal")

// WTPostCreateRequest configures an idempotent `wt` post-create hook invocation.
type WTPostCreateRequest struct {
	WorktreePath    string `json:"worktree_path"`
	SpawnSpec       string `json:"spawn_spec,omitempty"`
	Name            string `json:"name,omitempty"`
	Kind            string `json:"kind,omitempty"`
	Harness         string `json:"harness,omitempty"`
	Isolation       string `json:"isolation_level,omitempty"`
	Remote          bool   `json:"remote,omitempty"`
	DriverName      string `json:"driver,omitempty"`
	EgressProfile   string `json:"egress_profile,omitempty"`
	RepoRef         string `json:"repo_ref,omitempty"`
	Prompt          string `json:"prompt,omitempty"`
	OwnerPrincipal  string `json:"-"`
	SenderPrincipal string `json:"-"`
}

// WTPostCreateResult reports the workspace and optional agent bound to a git worktree.
type WTPostCreateResult struct {
	WorktreePath     string             `json:"worktree_path"`
	Branch           string             `json:"branch,omitempty"`
	Workspace        store.Workspace    `json:"workspace"`
	CreatedWorkspace bool               `json:"created_workspace"`
	Agent            *store.AgentDetail `json:"agent,omitempty"`
	CreatedAgent     bool               `json:"created_agent"`
	DirtyNotice      string             `json:"dirty_checkout_notice,omitempty"`
}

// WTPreRemoveRequest configures a `wt` pre-remove safety check / optional forced retirement.
type WTPreRemoveRequest struct {
	WorktreePath string `json:"worktree_path"`
	ForceRetire  bool   `json:"force_retire,omitempty"`
}

// WTBlockingAgent describes one non-retired agent preventing worktree removal.
type WTBlockingAgent struct {
	AgentID string   `json:"agent_id"`
	Name    string   `json:"name,omitempty"`
	State   string   `json:"state"`
	Reasons []string `json:"reasons"`
}

// WTRetiredAgent records one agent retired during `wt-pre-remove --force-retire`.
type WTRetiredAgent struct {
	AgentID  string `json:"agent_id"`
	Name     string `json:"name,omitempty"`
	WorkLost bool   `json:"work_lost"`
}

// WTPreRemoveResult reports whether worktree removal is safe or lists blocking / retired agents.
type WTPreRemoveResult struct {
	WorktreePath string            `json:"worktree_path"`
	Allowed      bool              `json:"allowed"`
	Blocking     []WTBlockingAgent `json:"blocking,omitempty"`
	Retired      []WTRetiredAgent  `json:"retired,omitempty"`
}

// FormatWTPreRemoveBlockingMessage formats an actionable operator error describing why
// worktree removal was refused.
func FormatWTPreRemoveBlockingMessage(res WTPreRemoveResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "refusing to remove worktree %s: %d blocking agent(s):", res.WorktreePath, len(res.Blocking))
	for _, ba := range res.Blocking {
		label := ba.AgentID
		if ba.Name != "" && ba.Name != ba.AgentID {
			label = fmt.Sprintf("%s (%s)", ba.AgentID, ba.Name)
		}
		fmt.Fprintf(&b, "\n  - %s [state=%s]: %s", label, ba.State, strings.Join(ba.Reasons, "; "))
	}
	b.WriteString("\nResolve with `yoke agents promote <id>` / `yoke agents retire <id>`, or re-run with `--force-retire` (unsnapshotted remote work will be recorded as work_lost).")
	return b.String()
}

func defaultWorktreeAgentName(canonPath string) string {
	base := strings.TrimSpace(filepath.Base(canonPath))
	if base == "" || base == "." || base == string(filepath.Separator) {
		return "worktree"
	}
	if err := store.ValidateAgentName(base, ""); err != nil {
		return "wt-" + base
	}
	return base
}

// WTPostCreate validates req.WorktreePath as a git worktree, idempotently registers it as a
// yoke workspace, and optionally spawns (or reuses an existing non-retired) agent bound to it.
func (o *Orchestrator) WTPostCreate(ctx context.Context, req WTPostCreateRequest) (WTPostCreateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	wtInfo, err := workspace.ValidateGitWorktree(ctx, req.WorktreePath)
	if err != nil {
		return WTPostCreateResult{}, err
	}

	mu := o.agentReconcileLock("wt-hook:" + wtInfo.Path)
	mu.Lock()
	defer mu.Unlock()

	ws, createdWS, err := o.cfg.Store.EnsureWorktreeWorkspaceForOwner(wtInfo.Path, "", wtInfo.Branch, req.OwnerPrincipal, o.now())
	if err != nil {
		return WTPostCreateResult{}, fmt.Errorf("register worktree workspace %q: %w", wtInfo.Path, err)
	}

	existing, err := o.cfg.Store.ListAgentsByWorktreePath(wtInfo.Path, false)
	if err != nil {
		return WTPostCreateResult{}, fmt.Errorf("list agents for worktree %q: %w", wtInfo.Path, err)
	}

	res := WTPostCreateResult{
		WorktreePath:     wtInfo.Path,
		Branch:           wtInfo.Branch,
		Workspace:        ws,
		CreatedWorkspace: createdWS,
	}

	wantsSpawn := strings.TrimSpace(req.SpawnSpec) != "" || req.Remote || strings.TrimSpace(req.DriverName) != ""
	if len(existing) > 0 {
		det := existing[0]
		res.Agent = &det
		res.CreatedAgent = false
		return res, nil
	}
	if !wantsSpawn {
		return res, nil
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = defaultWorktreeAgentName(wtInfo.Path)
	}
	spawnRes, err := o.SpawnManagedAgent(ctx, SpawnRequest{
		Name:            name,
		Kind:            strings.TrimSpace(req.Kind),
		SpecRef:         strings.TrimSpace(req.SpawnSpec),
		Harness:         strings.TrimSpace(req.Harness),
		WorkDir:         wtInfo.Path,
		WorktreePath:    wtInfo.Path,
		IsolationLevel:  strings.TrimSpace(req.Isolation),
		Remote:          req.Remote,
		DriverName:      strings.TrimSpace(req.DriverName),
		EgressProfile:   strings.TrimSpace(req.EgressProfile),
		RepoRef:         strings.TrimSpace(req.RepoRef),
		Prompt:          strings.TrimSpace(req.Prompt),
		OwnerPrincipal:  strings.TrimSpace(req.OwnerPrincipal),
		SenderPrincipal: strings.TrimSpace(req.SenderPrincipal),
	})
	if err != nil {
		return WTPostCreateResult{}, err
	}
	det := spawnRes.Detail
	res.Agent = &det
	res.CreatedAgent = true
	res.DirtyNotice = spawnRes.DirtyCheckoutNotice
	return res, nil
}

// WTPreRemove inspects all non-retired agents bound to req.WorktreePath.
// Unless req.ForceRetire is set, it refuses (Allowed=false with structured Blocking reasons) if
// any bound agent is active (running turn, active exec, active shell, held, or active keep-awake),
// has snapshot_pending or degraded state, or has unpromoted remote changes.
// With req.ForceRetire, it retires all bound non-retired agents through RetireAgentWithOptions
// with DiscardUnsnapshotted=true so unsnapshotted remote work records work_lost rather than
// bypassing the destroy invariant.
func (o *Orchestrator) WTPreRemove(
	ctx context.Context,
	req WTPreRemoveRequest,
	commitFnForAgent func(agentID string, policy store.RetireChildPolicy) (store.Agent, error),
) (WTPreRemoveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	canonPath, err := workspace.CanonicalizeWorktreePath(req.WorktreePath)
	if err != nil {
		return WTPreRemoveResult{}, err
	}

	agents, err := o.cfg.Store.ListAgentsByWorktreePath(canonPath, false)
	if err != nil {
		return WTPreRemoveResult{}, fmt.Errorf("list agents for worktree %q: %w", canonPath, err)
	}
	res := WTPreRemoveResult{
		WorktreePath: canonPath,
		Allowed:      true,
	}
	if len(agents) == 0 {
		return res, nil
	}

	if !req.ForceRetire {
		now := o.now()
		for _, det := range agents {
			reasons := o.worktreeBlockingReasons(ctx, det, now)
			if len(reasons) > 0 {
				res.Blocking = append(res.Blocking, WTBlockingAgent{
					AgentID: det.Agent.ID,
					Name:    det.Agent.Name,
					State:   string(det.Agent.State),
					Reasons: reasons,
				})
			}
		}
		if len(res.Blocking) > 0 {
			res.Allowed = false
			return res, nil
		}
		// Every bound agent passed the checks (idle, nothing unpromoted or unsnapshotted):
		// retire them cleanly so removing the worktree destroys their remote sandboxes and
		// private stores instead of orphaning them. No work can be lost on this path.
		retired, rerr := o.retireWorktreeAgents(ctx, agents, false, commitFnForAgent)
		res.Retired = retired
		if rerr != nil {
			return WTPreRemoveResult{}, rerr
		}
		return res, nil
	}

	retired, rerr := o.retireWorktreeAgents(ctx, agents, true, commitFnForAgent)
	res.Retired = retired
	if rerr != nil {
		return WTPreRemoveResult{}, rerr
	}
	return res, nil
}

// retireWorktreeAgents retires every still-live agent in agents through
// RetireAgentWithOptions. discard selects DiscardUnsnapshotted (force path).
func (o *Orchestrator) retireWorktreeAgents(
	ctx context.Context,
	agents []store.AgentDetail,
	discard bool,
	commitFnForAgent func(agentID string, policy store.RetireChildPolicy) (store.Agent, error),
) ([]WTRetiredAgent, error) {
	var retired []WTRetiredAgent
	for _, det := range agents {
		cur, gerr := o.cfg.Store.GetAgent(det.Agent.ID)
		if gerr != nil {
			if errors.Is(gerr, store.ErrNotFound) {
				continue
			}
			return retired, gerr
		}
		if cur.State == store.AgentStateRetired {
			continue
		}
		var commitFn func(store.RetireChildPolicy) (store.Agent, error)
		if commitFnForAgent != nil {
			aid := det.Agent.ID
			commitFn = func(p store.RetireChildPolicy) (store.Agent, error) {
				return commitFnForAgent(aid, p)
			}
		}
		if _, rerr := o.RetireAgentWithOptions(ctx, det.Agent.ID, store.RetireCascade, RetireOptions{
			DiscardUnsnapshotted: discard,
		}, commitFn); rerr != nil {
			return retired, fmt.Errorf("retire agent %s: %w", det.Agent.ID, rerr)
		}
		workLost := false
		if after, aerr := o.cfg.Store.GetAgentDetail(det.Agent.ID); aerr == nil {
			workLost = after.WorkLost
		}
		retired = append(retired, WTRetiredAgent{
			AgentID:  det.Agent.ID,
			Name:     det.Agent.Name,
			WorkLost: workLost,
		})
	}
	return retired, nil
}

func (o *Orchestrator) worktreeBlockingReasons(ctx context.Context, det store.AgentDetail, now time.Time) []string {
	var reasons []string
	aid := det.Agent.ID

	// 1. Active checks: running turn / active state / running task / active exec / active shell / held / keep-awake.
	hasRunningTask := false
	for _, tk := range det.Tasks {
		if tk.Status == store.TaskStatusRunning {
			hasRunningTask = true
			break
		}
	}
	if o.isInFlight(aid) || det.Agent.State == store.AgentStateActive || det.Agent.State == store.AgentStateRescheduling || hasRunningTask {
		reasons = append(reasons, fmt.Sprintf("active turn (state=%s)", det.Agent.State))
	}
	if o.HasActiveExec(aid) {
		reasons = append(reasons, "active exec")
	}
	if o.HasActiveOrClosingShell(aid) {
		reasons = append(reasons, "active shell")
	}
	if det.Agent.State == store.AgentStateHeld || det.Hold != nil {
		reasons = append(reasons, "held by interactive session")
	}
	if o.HasActiveKeepAlive(aid, now) {
		reasons = append(reasons, "active keep-awake lease")
	}

	// 2. Pending or degraded remote snapshot state.
	env := det.Environment
	if env != nil {
		if env.SnapshotPending {
			reasons = append(reasons, "snapshot_pending")
		}
		if env.State == "degraded" {
			reasons = append(reasons, "environment degraded")
		}
		if env.State == "reap_pending" {
			reasons = append(reasons, "environment reap_pending")
		}
	}
	if o.HasPendingRemoteSnapshot(aid) {
		reasons = append(reasons, "remote snapshot pending")
	}
	if det.Agent.Blocked && det.Agent.BlockedKind == "snapshot_failed" {
		reasons = append(reasons, "snapshot_failed")
	}

	// 3. Unpromoted remote changes (read-only diff against baseline snapshot, never blocking on wait).
	if env != nil && env.Kind == store.EnvKindRemoteSandbox && strings.TrimSpace(env.LastSnapshotID) != "" && o.cfg.BundleStore != nil {
		pathPol := buildWorkspacePathPolicy(det.Mount)
		// Compare against the last promoted snapshot when one exists, so a promote followed by
		// no further tree change (including a no-op turn with an identical tree) reports no
		// unpromoted work; otherwise compare against the workspace base snapshot.
		diffReq := workspace.DiffReq{
			WorkspaceID:         env.WorkspaceID,
			BaseSnapshotID:      strings.TrimSpace(env.LastPromotedSnapshotID),
			CandidateSnapshotID: env.LastSnapshotID,
			IncludePatch:        false,
			Policy:              pathPol,
			SpecHash:            strings.TrimSpace(det.Agent.SpecPin),
		}
		rep, derr := o.cfg.BundleStore.Diff(ctx, diffReq)
		if derr != nil && diffReq.BaseSnapshotID != "" && errors.Is(derr, workspace.ErrSnapshotNotFound) {
			// Promoted snapshot no longer resolvable: fail closed to the workspace base.
			diffReq.BaseSnapshotID = ""
			rep, derr = o.cfg.BundleStore.Diff(ctx, diffReq)
		}
		if derr != nil {
			if !errors.Is(derr, workspace.ErrSnapshotNotFound) {
				reasons = append(reasons, fmt.Sprintf("unable to verify remote diff: %v", derr))
			}
		} else if len(rep.Changes) > 0 {
			reasons = append(reasons, fmt.Sprintf("unpromoted remote changes (%d file(s))", len(rep.Changes)))
		}
	}

	return reasons
}
