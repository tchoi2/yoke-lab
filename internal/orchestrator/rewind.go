package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// RewindMode selects which dimensions of an agent's state are rewound.
type RewindMode string

const (
	RewindModeCode         RewindMode = "code"
	RewindModeConversation RewindMode = "conversation"
	RewindModeBoth         RewindMode = "both"
)

var (
	// ErrRewindActive is returned when rewind or undo is attempted while a turn, exec, or shell is active.
	ErrRewindActive = errors.New("cannot rewind while a turn, exec, or shell is active")
	// ErrRewindNoTarget is returned when no rewind target (turn:N or snap:ID) is provided.
	ErrRewindNoTarget = errors.New("rewind target is required (turn:N or snap:ID)")
	// ErrRewindInvalidTarget is returned when a rewind target cannot be parsed or resolved.
	ErrRewindInvalidTarget = errors.New("invalid rewind target (expected turn:N or snap:ID)")
	// ErrRewindInvalidMode is returned when an unsupported rewind mode is requested.
	ErrRewindInvalidMode = errors.New("invalid rewind mode (expected code, conversation, or both)")
	// ErrRewindNoVerifiedSnap is returned when code rewind targets a turn without a verified snapshot.
	ErrRewindNoVerifiedSnap = errors.New("target has no verified workspace snapshot")
	// ErrRewindNothingToUndo is returned when there is no undoable rewind checkpoint for an agent.
	ErrRewindNothingToUndo = errors.New("no rewind checkpoint available to undo")
	// ErrRewindSnapshotRequired is returned when the mandatory pre-rewind verified snapshot fails.
	ErrRewindSnapshotRequired = errors.New("failed to capture verified pre-rewind snapshot")
)

// RewindPoint describes one selectable turn boundary in the rewind picker.
type RewindPoint struct {
	TurnNumber       int    `json:"turn_number"`
	TaskID           string `json:"task_id,omitempty"`
	SessionID        string `json:"session_id,omitempty"`
	PromptPreview    string `json:"prompt_preview"`
	SnapshotID       string `json:"snapshot_id,omitempty"`
	SnapshotVerified bool   `json:"snapshot_verified"`
	CreatedAt        string `json:"created_at"`
}

// RewindPointsResponse is returned by ListRewindPoints / GET /v1/agents/{id}/rewind-points.
type RewindPointsResponse struct {
	AgentID         string                  `json:"agent_id"`
	ActiveSessionID string                  `json:"active_session_id,omitempty"`
	CurrentSnapID   string                  `json:"current_snapshot_id,omitempty"`
	Points          []RewindPoint           `json:"points"`
	LatestUndoable  *store.RewindCheckpoint `json:"latest_undoable,omitempty"`
	LatestUndone    *store.RewindCheckpoint `json:"latest_undone,omitempty"`
}

// RewindRequest configures rewinding an agent's workspace, conversation, or both.
type RewindRequest struct {
	AgentID              string     `json:"agent_id,omitempty"`
	Target               string     `json:"target,omitempty"` // "turn:N" or "snap:ID"
	Mode                 RewindMode `json:"mode,omitempty"`   // "code" | "conversation" | "both"
	DiscardUnsnapshotted bool       `json:"discard_unsnapshotted,omitempty"`
	Actor                string     `json:"actor,omitempty"`
	ActorPrincipal       string     `json:"-"` // server-derived only
}

// UndoRewindRequest configures undoing an agent's latest non-undone rewind checkpoint.
type UndoRewindRequest struct {
	AgentID              string `json:"agent_id,omitempty"`
	DiscardUnsnapshotted bool   `json:"discard_unsnapshotted,omitempty"`
	Actor                string `json:"actor,omitempty"`
	ActorPrincipal       string `json:"-"` // server-derived only
}

// RewindResult summarizes a completed rewind or undo operation.
type RewindResult struct {
	AgentID            string                 `json:"agent_id"`
	Checkpoint         store.RewindCheckpoint `json:"checkpoint"`
	Undone             bool                   `json:"undone,omitempty"`
	RestoredSnapshotID string                 `json:"restored_snapshot_id,omitempty"`
	RestoredSessionID  string                 `json:"restored_session_id,omitempty"`
	PreUndoSnapshotID  string                 `json:"pre_undo_snapshot_id,omitempty"`
	RecycledSandboxID  string                 `json:"recycled_sandbox_id,omitempty"`
	WorkLostRecorded   bool                   `json:"work_lost_recorded,omitempty"`
	Warnings           []string               `json:"warnings,omitempty"`
}

type snapshotVerifier interface {
	VerifySnapshot(ctx context.Context, workspaceID, snapshotID string) error
}

type workspaceExistenceChecker interface {
	HasWorkspace(workspaceID string) bool
}

func formatRewindPromptPreview(raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return "(no prompt)"
	}
	runes := []rune(s)
	if len(runes) > 120 {
		return string(runes[:117]) + "..."
	}
	return s
}

func normalizeRewindMode(raw RewindMode, target string) (RewindMode, error) {
	m := RewindMode(strings.ToLower(strings.TrimSpace(string(raw))))
	if m == "" {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(target)), "snap:") {
			return RewindModeCode, nil
		}
		return RewindModeBoth, nil
	}
	switch m {
	case RewindModeCode, RewindModeConversation, RewindModeBoth:
		return m, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrRewindInvalidMode, raw)
	}
}

func parseRewindTarget(raw string) (turnNum int, snapID string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, "", ErrRewindNoTarget
	}
	low := strings.ToLower(s)
	switch {
	case strings.HasPrefix(low, "turn:"):
		numStr := strings.TrimSpace(s[len("turn:"):])
		n, perr := strconv.Atoi(numStr)
		if perr != nil || n < 1 {
			return 0, "", fmt.Errorf("%w: %q", ErrRewindInvalidTarget, raw)
		}
		return n, "", nil
	case strings.HasPrefix(low, "snap:"):
		id := strings.TrimSpace(s[len("snap:"):])
		if id == "" {
			return 0, "", fmt.Errorf("%w: %q", ErrRewindInvalidTarget, raw)
		}
		return 0, id, nil
	default:
		return 0, "", fmt.Errorf("%w: %q", ErrRewindInvalidTarget, raw)
	}
}

func (o *Orchestrator) verifyAgentSnapshot(ctx context.Context, detail store.AgentDetail, snapshotID string) error {
	snapID := strings.TrimSpace(snapshotID)
	if snapID == "" {
		return fmt.Errorf("%w: empty snapshot_id", workspace.ErrSnapshotNotFound)
	}
	if detail.Environment == nil || strings.TrimSpace(detail.Environment.WorkspaceID) == "" {
		return fmt.Errorf("%w: agent %q has no workspace", workspace.ErrWorkspaceNotFound, detail.Agent.ID)
	}
	wsID := strings.TrimSpace(detail.Environment.WorkspaceID)
	if detail.Environment.Kind == store.EnvKindRemoteSandbox {
		if o.cfg.BundleStore == nil {
			return fmt.Errorf("remote workspace store is not configured")
		}
		return o.cfg.BundleStore.VerifySnapshot(ctx, wsID, snapID)
	}
	if o.cfg.WorkspaceStore == nil {
		return fmt.Errorf("local workspace store is not configured")
	}
	unlockWS := o.acquireLocalWorkspaceLock(wsID)
	defer unlockWS()
	if v, ok := o.cfg.WorkspaceStore.(snapshotVerifier); ok {
		return v.VerifySnapshot(ctx, wsID, snapID)
	}
	// Fallback: Diff with CandidateSnapshotID checks existence in the store.
	_, err := o.cfg.WorkspaceStore.Diff(ctx, workspace.DiffReq{
		WorkspaceID:         wsID,
		CandidateSnapshotID: snapID,
		Policy:              buildWorkspacePathPolicy(detail.Mount),
		SpecHash:            strings.TrimSpace(detail.Agent.SpecPin),
	})
	return err
}

// ensureLocalWorkspaceAttached lazily attaches a local git worktree into o.cfg.WorkspaceStore
// before/after turns so local turns record verified snapshots for /rewind. Non-git local dirs
// are silently skipped so non-git tests and scratch dirs remain unaffected.
func (o *Orchestrator) ensureLocalWorkspaceAttached(ctx context.Context, fence store.LeaderFence, agt store.Agent) (store.Environment, bool) {
	if o.cfg.WorkspaceStore == nil {
		return store.Environment{}, false
	}
	detail, err := o.cfg.Store.GetAgentDetail(agt.ID)
	if err != nil || detail.Agent.State == store.AgentStateRetired || detail.Environment == nil || detail.Environment.Kind != store.EnvKindLocalDir {
		return store.Environment{}, false
	}
	wsID := strings.TrimSpace(detail.Environment.WorkspaceID)
	if wsID == "" || strings.TrimSpace(detail.Environment.RootPath) == "" {
		return store.Environment{}, false
	}
	unlockWS := o.acquireLocalWorkspaceLock(wsID)
	defer unlockWS()
	return o.ensureLocalWorkspaceAttachedLocked(ctx, fence, agt)
}

// ensureLocalWorkspaceAttachedLocked performs the local workspace attach under
// localWorkspaceLock(wsID) (caller must hold wsMu).
func (o *Orchestrator) ensureLocalWorkspaceAttachedLocked(ctx context.Context, fence store.LeaderFence, agt store.Agent) (store.Environment, bool) {
	if o.cfg.WorkspaceStore == nil {
		return store.Environment{}, false
	}
	detail, err := o.cfg.Store.GetAgentDetail(agt.ID)
	if err != nil || detail.Agent.State == store.AgentStateRetired || detail.Environment == nil || detail.Environment.Kind != store.EnvKindLocalDir {
		return store.Environment{}, false
	}
	env := *detail.Environment
	if strings.TrimSpace(env.WorkspaceID) == "" || strings.TrimSpace(env.RootPath) == "" {
		return store.Environment{}, false
	}
	if env.RootDev == 0 {
		if dev, ok := o.statPathDev(env.RootPath); ok && dev > 0 {
			if uerr := o.cfg.Store.UpdateEnvironmentRootDevFenced(fence, env.ID, dev, o.now()); uerr == nil {
				env.RootDev = dev
			}
		}
	}
	if checker, ok := o.cfg.WorkspaceStore.(workspaceExistenceChecker); ok && checker.HasWorkspace(env.WorkspaceID) {
		return env, true
	}
	if err := validateGitRepo(ctx, env.RootPath); err != nil {
		return store.Environment{}, false
	}
	pathPol := buildWorkspacePathPolicy(detail.Mount)
	mh, err := o.cfg.WorkspaceStore.Materialize(ctx, workspace.MaterializeReq{
		WorkspaceID:    env.WorkspaceID,
		EnvID:          env.ID,
		RepoPath:       env.RootPath,
		WorktreePath:   env.RootPath,
		AttachExisting: true,
		Policy:         pathPol,
		SpecHash:       strings.TrimSpace(detail.Agent.SpecPin),
		Fence:          workspace.FromLeaderFence(fence),
		// Local workspaces attach the operator checkout, so only explicitly declared
		// execution.snapshot.ignore entries apply (built-in defaults are remote-only).
		SnapshotIgnore: o.executionSpecFor(detail.Agent).Snapshot.Ignore,
	})
	if err != nil {
		return store.Environment{}, false
	}
	if env.LastSnapshotID == "" && mh.BaseSnapshotID != "" {
		_ = o.cfg.Store.UpdateEnvironmentLastSnapshot(fence, env.ID, mh.BaseSnapshotID, o.now())
		env.LastSnapshotID = mh.BaseSnapshotID
	}
	return env, true
}

func (o *Orchestrator) snapshotLocalTurnBoundary(ctx context.Context, fence store.LeaderFence, agt store.Agent) (workspace.Snapshot, string, error) {
	if o.cfg.WorkspaceStore == nil {
		return workspace.Snapshot{}, "", nil
	}
	detail, err := o.cfg.Store.GetAgentDetail(agt.ID)
	if err != nil || detail.Agent.State == store.AgentStateRetired || detail.Environment == nil || detail.Environment.Kind != store.EnvKindLocalDir {
		return workspace.Snapshot{}, "", nil
	}
	wsID := strings.TrimSpace(detail.Environment.WorkspaceID)
	if wsID == "" || strings.TrimSpace(detail.Environment.RootPath) == "" {
		return workspace.Snapshot{}, "", nil
	}
	unlockWS := o.acquireLocalWorkspaceLock(wsID)
	env, ok := o.ensureLocalWorkspaceAttachedLocked(ctx, fence, agt)
	if !ok {
		unlockWS()
		return workspace.Snapshot{}, "", nil
	}
	snap, serr := o.cfg.WorkspaceStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: env.WorkspaceID,
		Fence:       workspace.FromLeaderFence(fence),
	})
	if serr != nil {
		unlockWS()
		return workspace.Snapshot{}, env.WorkspaceID, serr
	}
	uerr := o.cfg.Store.UpdateEnvironmentLastSnapshot(fence, env.ID, snap.SnapshotID, o.now())
	unlockWS()
	if uerr != nil {
		o.checkLeaseLost(uerr)
		return workspace.Snapshot{}, env.WorkspaceID, uerr
	}
	return snap, env.WorkspaceID, nil
}

// ListRewindPoints returns the agent's recorded turn boundaries newest-first alongside
// cryptographic snapshot verification status and any latest undoable rewind checkpoint.
func (o *Orchestrator) ListRewindPoints(ctx context.Context, agentID string, limit int) (RewindPointsResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return RewindPointsResponse{}, fmt.Errorf("agent_id is required")
	}
	if limit <= 0 {
		limit = 50
	}
	detail, err := o.cfg.Store.GetAgentDetail(aid)
	if err != nil {
		return RewindPointsResponse{}, err
	}
	agt := detail.Agent
	cps, err := o.cfg.Store.ListTurnCheckpoints(agt.ID, agt.ActiveSessionID, limit)
	if err != nil {
		return RewindPointsResponse{}, err
	}

	points := make([]RewindPoint, 0, len(cps))
	for _, cp := range cps {
		verified := false
		if strings.TrimSpace(cp.SnapshotID) != "" {
			verified = o.verifyAgentSnapshot(ctx, detail, cp.SnapshotID) == nil
		}
		points = append(points, RewindPoint{
			TurnNumber:       cp.TurnNumber,
			TaskID:           cp.TaskID,
			SessionID:        cp.SessionID,
			PromptPreview:    formatRewindPromptPreview(cp.Prompt),
			SnapshotID:       cp.SnapshotID,
			SnapshotVerified: verified,
			CreatedAt:        cp.CreatedAt,
		})
	}

	// Fallback for pre-existing agents that have recorded tasks without turn checkpoints yet.
	if len(points) == 0 && len(detail.Tasks) > 0 {
		completed := make([]store.Task, 0, len(detail.Tasks))
		for _, t := range detail.Tasks {
			if t.SessionID != "" && agt.ActiveSessionID != "" && t.SessionID != agt.ActiveSessionID {
				continue
			}
			if t.Status == store.TaskStatusCompleted || t.Status == store.TaskStatusFailed {
				completed = append(completed, t)
			}
		}
		// detail.Tasks is ordered created_at DESC; assign 1-based turns chronologically then keep newest-first.
		total := len(completed)
		for i, t := range completed {
			turnNum := total - i
			verified := false
			if strings.TrimSpace(t.SnapshotID) != "" {
				verified = o.verifyAgentSnapshot(ctx, detail, t.SnapshotID) == nil
			}
			ts := firstNonEmpty(t.CompletedAt, t.UpdatedAt, t.CreatedAt)
			points = append(points, RewindPoint{
				TurnNumber:       turnNum,
				TaskID:           t.ID,
				SessionID:        t.SessionID,
				PromptPreview:    formatRewindPromptPreview(t.Prompt),
				SnapshotID:       t.SnapshotID,
				SnapshotVerified: verified,
				CreatedAt:        ts,
			})
			if len(points) >= limit {
				break
			}
		}
	}

	curSnap := ""
	if detail.Environment != nil {
		curSnap = detail.Environment.LastSnapshotID
	}
	resp := RewindPointsResponse{
		AgentID:         agt.ID,
		ActiveSessionID: agt.ActiveSessionID,
		CurrentSnapID:   curSnap,
		Points:          points,
	}
	if latest, ok, uerr := o.cfg.Store.GetLatestUndoableRewind(agt.ID); uerr == nil && ok {
		cpCopy := latest
		resp.LatestUndoable = &cpCopy
	}
	if undone, ok, uerr := o.cfg.Store.GetLatestUndoneRewind(agt.ID); uerr == nil && ok {
		if strings.TrimSpace(undone.PreUndoSnapshotID) != "" || strings.TrimSpace(undone.ToSessionID) != "" {
			if resp.LatestUndoable == nil || undone.UndoneAt >= resp.LatestUndoable.CreatedAt {
				undoneCopy := undone
				resp.LatestUndone = &undoneCopy
			}
		}
	}
	return resp, nil
}

// validateRewindPreconditionsLocked enforces all rewind/undo safety gates while holding
// agentReconcileLock and AFTER acquiring the atomic S1 o.rewinding reservation.
func (o *Orchestrator) validateRewindPreconditionsLocked(agentID string) (store.AgentDetail, store.LeaderFence, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return store.AgentDetail{}, store.LeaderFence{}, fmt.Errorf("agent_id is required")
	}
	if o.isStopping() {
		return store.AgentDetail{}, store.LeaderFence{}, fmt.Errorf("orchestrator is shutting down: %w", context.Canceled)
	}
	detail, err := o.cfg.Store.GetAgentDetail(aid)
	if err != nil {
		return store.AgentDetail{}, store.LeaderFence{}, err
	}
	agt := detail.Agent
	if o.isLocalRecoveryPending(agt.ID) {
		return store.AgentDetail{}, store.LeaderFence{}, fmt.Errorf("agent %q cannot rewind while local crash recovery is in progress: %w", agt.ID, ErrCrashRecoveryInProgress)
	}
	if err := o.checkNotHeld(agt.ID, agt.State); err != nil {
		return store.AgentDetail{}, store.LeaderFence{}, err
	}
	if agt.State == store.AgentStateRetired {
		return store.AgentDetail{}, store.LeaderFence{}, fmt.Errorf("agent %q is retired: %w", agt.ID, store.ErrConflict)
	}

	o.mu.Lock()
	_, inFlight := o.inFlight[agt.ID]
	_, creating := o.creatingRemote[agt.ID]
	activeExecs := o.activeExecs[agt.ID]
	activeShells := len(o.activeShells[agt.ID])
	o.mu.Unlock()

	if inFlight || creating || agt.State == store.AgentStateActive || activeExecs > 0 || activeShells > 0 {
		return store.AgentDetail{}, store.LeaderFence{}, fmt.Errorf(
			"agent %q has active work (state=%s in_flight=%v execs=%d shells=%d): %w",
			agt.ID, agt.State, inFlight, activeExecs, activeShells, ErrRewindActive,
		)
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return store.AgentDetail{}, store.LeaderFence{}, store.ErrLeaseLost
	}
	if detail.Environment != nil && detail.Environment.Kind == store.EnvKindRemoteSandbox && detail.Environment.State == "reap_pending" {
		return store.AgentDetail{}, store.LeaderFence{}, fmt.Errorf(
			"remote agent %q environment is reap_pending (stale sandbox %q awaits cleanup): %w",
			agt.ID, firstNonEmpty(detail.Environment.SandboxID, detail.Environment.RemoteRef), ErrRemoteReapPending,
		)
	}
	return detail, fence, nil
}

// RewindAgent rewinds a managed agent's workspace (Code), conversation transcript (Conversation),
// or both atomically (Both). All modes are refused while a turn, exec, or shell is active, or
// while the agent is held/retired, and every rewind persists a durable checkpoint for Undo.
// Both local and remote Zone 1 workspace snapshots persist on disk across daemon restarts when
// snapshot persistence is enabled on the workspace store.
func (o *Orchestrator) RewindAgent(ctx context.Context, req RewindRequest) (RewindResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	aid := strings.TrimSpace(req.AgentID)
	if aid == "" {
		return RewindResult{}, fmt.Errorf("agent_id is required")
	}
	if o.isLocalRecoveryPending(aid) {
		return RewindResult{}, fmt.Errorf("agent %q cannot rewind while local crash recovery is in progress: %w", aid, ErrCrashRecoveryInProgress)
	}
	mode, err := normalizeRewindMode(req.Mode, req.Target)
	if err != nil {
		return RewindResult{}, err
	}
	reqTurn, reqSnap, err := parseRewindTarget(req.Target)
	if err != nil {
		return RewindResult{}, err
	}

	agentMu := o.agentReconcileLock(aid)
	agentMu.Lock()
	defer agentMu.Unlock()

	// S1: Atomically reserve o.rewinding[aid] under o.mu BEFORE reading state or mutating
	// anything so markInFlight, ExecAgent, OpenShell, AcquireHold, and idle sleep cannot
	// race with an in-progress rewind.
	if err := o.tryReserveRewind(aid); err != nil {
		return RewindResult{}, err
	}
	defer o.releaseRewind(aid)

	detail, fence, err := o.validateRewindPreconditionsLocked(aid)
	if err != nil {
		return RewindResult{}, err
	}
	agt := detail.Agent

	// Resolve target turn and/or snapshot from recorded checkpoints.
	pointsResp, err := o.ListRewindPoints(ctx, agt.ID, 500)
	if err != nil {
		return RewindResult{}, err
	}
	targetTurn := reqTurn
	targetSnap := reqSnap
	if targetTurn > 0 {
		found := false
		for _, pt := range pointsResp.Points {
			if pt.TurnNumber == targetTurn {
				found = true
				targetSnap = pt.SnapshotID
				break
			}
		}
		if !found {
			return RewindResult{}, fmt.Errorf("turn %d not found for agent %q: %w", targetTurn, agt.ID, store.ErrNotFound)
		}
	} else if targetSnap != "" {
		for _, pt := range pointsResp.Points {
			if pt.SnapshotID == targetSnap {
				targetTurn = pt.TurnNumber
				break
			}
		}
	}

	// Pre-validate requirements for every requested dimension BEFORE mutating anything.
	wantCode := mode == RewindModeCode || mode == RewindModeBoth
	wantConv := mode == RewindModeConversation || mode == RewindModeBoth

	if wantCode {
		if strings.TrimSpace(targetSnap) == "" {
			return RewindResult{}, fmt.Errorf("turn %d on agent %q has no recorded snapshot: %w", targetTurn, agt.ID, ErrRewindNoVerifiedSnap)
		}
		if verr := o.verifyAgentSnapshot(ctx, detail, targetSnap); verr != nil {
			return RewindResult{}, fmt.Errorf("target snapshot %q on agent %q failed verification (%v): %w", targetSnap, agt.ID, verr, ErrRewindNoVerifiedSnap)
		}
	}

	var (
		adp            adapter.HarnessAdapter
		workDir        string
		pol            adapter.PolicyProfile
		fromSessionID  string
		fromNativeID   string
		toSessionID    string
		toNativeID     string
		actualNativeID string
	)
	if wantConv {
		if targetTurn < 1 {
			return RewindResult{}, fmt.Errorf("conversation rewind requires a turn:N target (or snapshot bound to a turn): %w", ErrRewindInvalidTarget)
		}
		adp, err = o.cfg.Driver.AdapterFor(agt.Harness)
		if err != nil {
			return RewindResult{}, err
		}
		// S2: Verify harness Fork/ForkAtTurn capability BEFORE mutating code or recycling sandboxes.
		caps := adp.Descriptor().Capabilities
		if !caps.Fork || (targetTurn > 0 && !caps.ForkAtTurn) {
			return RewindResult{}, fmt.Errorf(
				"conversation rewind not supported for %s; use --code: %w",
				agt.Harness, adapter.ErrUnsupportedCapability,
			)
		}
		workDir, err = o.cfg.Driver.ResolveWorkDir(agt)
		if err != nil {
			return RewindResult{}, err
		}
		pol, err = o.resolveAgentPolicy(agt)
		if err != nil {
			return RewindResult{}, err
		}
		activeSess, _, _ := o.cfg.Store.GetActiveAgentSession(agt.ID)
		fromSessionID = firstNonEmpty(activeSess.ID, agt.ActiveSessionID)
		fromNativeID = firstNonEmpty(activeSess.NativeSessionID, fromSessionID)
		if fromNativeID == "" {
			return RewindResult{}, fmt.Errorf("agent %q has no active session to fork: %w", agt.ID, store.ErrNotFound)
		}
		toSessionID = "ses_" + uuid.NewString()
		toNativeID = toSessionID
	}

	now := o.now()
	var (
		fromSnapID       string
		recycledSbID     string
		workLostRecorded bool
		warnings         []string
	)

	// Step 1: Code rewind (always first for Both, rolled back if Step 2 fails).
	if wantCode {
		fromSnapID, recycledSbID, workLostRecorded, warnings, err = o.applyCodeRestoreLocked(
			ctx, fence, detail, targetSnap, req.DiscardUnsnapshotted, "rewind", now,
		)
		if err != nil {
			return RewindResult{
				AgentID:           agt.ID,
				RecycledSandboxID: recycledSbID,
				WorkLostRecorded:  workLostRecorded,
				Warnings:          warnings,
			}, err
		}
	}

	// Step 2: Conversation rewind (fork at turn N, preserving later turns in the old session).
	if wantConv {
		if o.testRewindMidpointHook != nil {
			o.testRewindMidpointHook(agt.ID)
		}
		var convErr error
		if o.testFailConversationForkHook != nil {
			convErr = o.testFailConversationForkHook(agt.ID)
		}
		if convErr == nil {
			var forkResp adapter.ForkResp
			forkResp, convErr = adp.Fork(ctx, adapter.ForkReq{
				AgentID:        agt.ID,
				SourceNativeID: fromNativeID,
				TargetNativeID: toNativeID,
				WorkDir:        workDir,
				Policy:         pol,
				AtTurn:         targetTurn,
			})
			if convErr == nil {
				actualNativeID = firstNonEmpty(strings.TrimSpace(forkResp.NativeSessionID), toNativeID)
				if o.isAwake(agt.ID) {
					_ = adp.Sleep(ctx, agt.ID)
					o.clearAwake(agt.ID)
				}
				_, convErr = o.cfg.Store.SwitchAgentSessionFenced(fence, store.SwitchSessionReq{
					AgentID:                 agt.ID,
					FromSessionID:           fromSessionID,
					NewSessionID:            toSessionID,
					NativeSessionID:         actualNativeID,
					CopyTurnCheckpointsUpTo: targetTurn,
				}, now)
			}
		}
		if convErr != nil {
			errRes := RewindResult{
				AgentID:           agt.ID,
				RecycledSandboxID: recycledSbID,
				WorkLostRecorded:  workLostRecorded,
				Warnings:          warnings,
			}
			// Atomicity guarantee for Both: roll back Step 1 cleanly if Step 2 fails!
			if wantCode && strings.TrimSpace(fromSnapID) != "" {
				if rbErr := o.rollbackCodeRestoreLocked(ctx, fence, detail, fromSnapID, targetSnap, now); rbErr != nil {
					return errRes, fmt.Errorf("conversation rewind failed (%w) and code rollback to %s failed (%v)", convErr, fromSnapID, rbErr)
				}
			}
			return errRes, fmt.Errorf("conversation rewind failed: %w", convErr)
		}
	} else if o.testRewindMidpointHook != nil {
		o.testRewindMidpointHook(agt.ID)
	}

	// Persist durable rewind checkpoint for Undo across daemon restarts.
	cp := store.RewindCheckpoint{
		AgentID:           agt.ID,
		Mode:              string(mode),
		TargetTurn:        targetTurn,
		TargetSnapshotID:  targetSnap,
		FromSnapshotID:    fromSnapID,
		ToSnapshotID:      targetSnap,
		FromSessionID:     fromSessionID,
		ToSessionID:       toSessionID,
		FromNativeSession: fromNativeID,
		ToNativeSession:   actualNativeID,
		DiscardedUnsnap:   workLostRecorded,
		CreatedAt:         now.Format(tsLayout),
	}
	if !wantCode {
		cp.FromSnapshotID = ""
		cp.ToSnapshotID = ""
	}
	var savedCP store.RewindCheckpoint
	if o.testFailRewindPersistHook != nil {
		err = o.testFailRewindPersistHook(agt.ID)
	}
	if err == nil {
		savedCP, err = o.cfg.Store.RecordRewindCheckpoint(fence, cp, now)
	}
	if err != nil {
		o.checkLeaseLost(err)
		errRes := RewindResult{
			AgentID:           agt.ID,
			RecycledSandboxID: recycledSbID,
			WorkLostRecorded:  workLostRecorded,
			Warnings:          warnings,
		}
		// S4: Compensate by rolling back mutated conversation & code so we never leave
		// an un-undoable rewind when checkpoint persistence fails.
		var compErrs []string
		if wantConv {
			if _, serr := o.cfg.Store.SwitchAgentSessionFenced(fence, store.SwitchSessionReq{
				AgentID:            agt.ID,
				FromSessionID:      toSessionID,
				NewSessionID:       fromSessionID,
				NativeSessionID:    fromNativeID,
				ReactivateExisting: true,
			}, now); serr != nil {
				compErrs = append(compErrs, fmt.Sprintf("session rollback to %s: %v", fromSessionID, serr))
			}
		}
		if wantCode && strings.TrimSpace(fromSnapID) != "" {
			if rbErr := o.rollbackCodeRestoreLocked(ctx, fence, detail, fromSnapID, targetSnap, now); rbErr != nil {
				compErrs = append(compErrs, fmt.Sprintf("code rollback to %s: %v", fromSnapID, rbErr))
			}
		}
		if len(compErrs) > 0 {
			return errRes, fmt.Errorf("persist rewind checkpoint (%w) and compensation failed (%s)", err, strings.Join(compErrs, "; "))
		}
		return errRes, fmt.Errorf("persist rewind checkpoint (rolled back mutation): %w", err)
	}

	actor := normalizeAuditActor(req.Actor)
	o.recordAuditEvent(agt.ID, "agent.rewind", map[string]any{
		"actor":            actor,
		"actor_principal":  strings.TrimSpace(req.ActorPrincipal),
		"rewind_id":        savedCP.ID,
		"mode":             savedCP.Mode,
		"target_turn":      savedCP.TargetTurn,
		"from_snapshot_id": savedCP.FromSnapshotID,
		"to_snapshot_id":   savedCP.ToSnapshotID,
		"from_session_id":  savedCP.FromSessionID,
		"to_session_id":    savedCP.ToSessionID,
		"recycled_sandbox": recycledSbID,
		"work_lost":        workLostRecorded,
	})
	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerLifecycle,
			Type:          "agent.rewound",
			AgentID:       agt.ID,
			SessionID:     firstNonEmpty(savedCP.ToSessionID, agt.ActiveSessionID),
			Harness:       agt.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"rewind_id":        savedCP.ID,
				"mode":             savedCP.Mode,
				"target_turn":      savedCP.TargetTurn,
				"from_snapshot_id": savedCP.FromSnapshotID,
				"to_snapshot_id":   savedCP.ToSnapshotID,
				"from_session_id":  savedCP.FromSessionID,
				"to_session_id":    savedCP.ToSessionID,
				"work_lost":        workLostRecorded,
			},
		})
	}

	res := RewindResult{
		AgentID:           agt.ID,
		Checkpoint:        savedCP,
		RecycledSandboxID: recycledSbID,
		WorkLostRecorded:  workLostRecorded,
		Warnings:          warnings,
	}
	if wantCode {
		res.RestoredSnapshotID = targetSnap
	}
	if wantConv {
		res.RestoredSessionID = toSessionID
	}
	return res, nil
}

// UndoRewindAgent restores the agent's latest non-undone rewind checkpoint (code back to
// from_snapshot_id, conversation back to from_session_id), refusing while active and
// strictly obeying the #52 verified-snapshot-before-destroy invariant.
func (o *Orchestrator) UndoRewindAgent(ctx context.Context, req UndoRewindRequest) (RewindResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	aid := strings.TrimSpace(req.AgentID)
	if aid == "" {
		return RewindResult{}, fmt.Errorf("agent_id is required")
	}
	if o.isLocalRecoveryPending(aid) {
		return RewindResult{}, fmt.Errorf("agent %q cannot rewind while local crash recovery is in progress: %w", aid, ErrCrashRecoveryInProgress)
	}

	agentMu := o.agentReconcileLock(aid)
	agentMu.Lock()
	defer agentMu.Unlock()

	// S1: Atomically reserve o.rewinding[aid] under o.mu before reading or mutating state.
	if err := o.tryReserveRewind(aid); err != nil {
		return RewindResult{}, err
	}
	defer o.releaseRewind(aid)

	detail, fence, err := o.validateRewindPreconditionsLocked(aid)
	if err != nil {
		return RewindResult{}, err
	}
	agt := detail.Agent

	cp, ok, err := o.cfg.Store.GetLatestUndoableRewind(agt.ID)
	if err != nil {
		return RewindResult{}, err
	}
	if !ok {
		return RewindResult{}, fmt.Errorf("agent %q: %w", agt.ID, ErrRewindNothingToUndo)
	}

	wantCode := cp.Mode == string(RewindModeCode) || cp.Mode == string(RewindModeBoth)
	wantConv := cp.Mode == string(RewindModeConversation) || cp.Mode == string(RewindModeBoth)

	if wantCode {
		if strings.TrimSpace(cp.FromSnapshotID) == "" {
			return RewindResult{}, fmt.Errorf("rewind checkpoint %q has no pre-rewind snapshot to restore (pre-rewind state was discarded): %w", cp.ID, ErrRewindNoVerifiedSnap)
		}
		if verr := o.verifyAgentSnapshot(ctx, detail, cp.FromSnapshotID); verr != nil {
			return RewindResult{}, fmt.Errorf("undo target snapshot %q failed verification (%v): %w", cp.FromSnapshotID, verr, ErrRewindNoVerifiedSnap)
		}
	}
	if wantConv && strings.TrimSpace(cp.FromSessionID) == "" {
		return RewindResult{}, fmt.Errorf("rewind checkpoint %q has no from_session_id to restore", cp.ID)
	}

	now := o.now()
	var (
		preUndoSnapID    string
		recycledSbID     string
		workLostRecorded bool
		warnings         []string
	)

	if wantCode {
		preUndoSnapID, recycledSbID, workLostRecorded, warnings, err = o.applyCodeRestoreLocked(
			ctx, fence, detail, cp.FromSnapshotID, req.DiscardUnsnapshotted, "rewind_undo", now,
		)
		if err != nil {
			return RewindResult{
				AgentID:           agt.ID,
				RecycledSandboxID: recycledSbID,
				WorkLostRecorded:  workLostRecorded,
				Warnings:          warnings,
			}, err
		}
	}

	if wantConv {
		if adp, aerr := o.cfg.Driver.AdapterFor(agt.Harness); aerr == nil && o.isAwake(agt.ID) {
			_ = adp.Sleep(ctx, agt.ID)
			o.clearAwake(agt.ID)
		}
		if _, serr := o.cfg.Store.SwitchAgentSessionFenced(fence, store.SwitchSessionReq{
			AgentID:            agt.ID,
			FromSessionID:      agt.ActiveSessionID,
			NewSessionID:       cp.FromSessionID,
			NativeSessionID:    cp.FromNativeSession,
			ReactivateExisting: true,
		}, now); serr != nil {
			errRes := RewindResult{
				AgentID:           agt.ID,
				RecycledSandboxID: recycledSbID,
				WorkLostRecorded:  workLostRecorded,
				Warnings:          warnings,
			}
			if wantCode && strings.TrimSpace(preUndoSnapID) != "" {
				if rbErr := o.rollbackCodeRestoreLocked(ctx, fence, detail, preUndoSnapID, cp.FromSnapshotID, now); rbErr != nil {
					return errRes, fmt.Errorf("undo conversation rewind failed (%w) and code rollback to %s failed (%v)", serr, preUndoSnapID, rbErr)
				}
			}
			return errRes, fmt.Errorf("undo conversation rewind: %w", serr)
		}
	}

	// S5: Durably persist preUndoSnapID alongside undone_at so the undo itself can be reversed/redone.
	var markErr error
	if o.testFailMarkUndoneHook != nil {
		markErr = o.testFailMarkUndoneHook(agt.ID)
	}
	if markErr == nil {
		markErr = o.cfg.Store.MarkRewindUndone(fence, cp.ID, preUndoSnapID, now)
	}
	if markErr != nil {
		o.checkLeaseLost(markErr)
		errRes := RewindResult{
			AgentID:           agt.ID,
			RecycledSandboxID: recycledSbID,
			WorkLostRecorded:  workLostRecorded,
			Warnings:          warnings,
		}
		// S4: Compensate by rolling back the undo mutations so DB and workspace/session never diverge.
		var compErrs []string
		if wantConv {
			if _, serr := o.cfg.Store.SwitchAgentSessionFenced(fence, store.SwitchSessionReq{
				AgentID:            agt.ID,
				FromSessionID:      cp.FromSessionID,
				NewSessionID:       cp.ToSessionID,
				NativeSessionID:    cp.ToNativeSession,
				ReactivateExisting: true,
			}, now); serr != nil {
				compErrs = append(compErrs, fmt.Sprintf("session rollback to %s: %v", cp.ToSessionID, serr))
			}
		}
		if wantCode && strings.TrimSpace(preUndoSnapID) != "" {
			if rbErr := o.rollbackCodeRestoreLocked(ctx, fence, detail, preUndoSnapID, cp.FromSnapshotID, now); rbErr != nil {
				compErrs = append(compErrs, fmt.Sprintf("code rollback to %s: %v", preUndoSnapID, rbErr))
			}
		}
		if len(compErrs) > 0 {
			return errRes, fmt.Errorf("mark rewind %q undone (%w) and compensation failed (%s)", cp.ID, markErr, strings.Join(compErrs, "; "))
		}
		return errRes, fmt.Errorf("mark rewind %q undone (rolled back undo): %w", cp.ID, markErr)
	}
	cp.UndoneAt = now.Format(tsLayout)
	cp.PreUndoSnapshotID = preUndoSnapID

	actor := normalizeAuditActor(req.Actor)
	o.recordAuditEvent(agt.ID, "agent.rewind_undo", map[string]any{
		"actor":                actor,
		"actor_principal":      strings.TrimSpace(req.ActorPrincipal),
		"rewind_id":            cp.ID,
		"mode":                 cp.Mode,
		"restored_snapshot_id": cp.FromSnapshotID,
		"restored_session_id":  cp.FromSessionID,
		"recycled_sandbox":     recycledSbID,
		"work_lost":            workLostRecorded,
	})
	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerLifecycle,
			Type:          "agent.rewind_undone",
			AgentID:       agt.ID,
			SessionID:     firstNonEmpty(cp.FromSessionID, agt.ActiveSessionID),
			Harness:       agt.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"rewind_id":            cp.ID,
				"mode":                 cp.Mode,
				"restored_snapshot_id": cp.FromSnapshotID,
				"restored_session_id":  cp.FromSessionID,
				"work_lost":            workLostRecorded,
			},
		})
	}

	res := RewindResult{
		AgentID:           agt.ID,
		Checkpoint:        cp,
		Undone:            true,
		PreUndoSnapshotID: preUndoSnapID,
		RecycledSandboxID: recycledSbID,
		WorkLostRecorded:  workLostRecorded,
		Warnings:          warnings,
	}
	if wantCode {
		res.RestoredSnapshotID = cp.FromSnapshotID
	}
	if wantConv {
		res.RestoredSessionID = cp.FromSessionID
	}
	return res, nil
}

// applyCodeRestoreLocked takes a verified snapshot of current state FIRST (refusing without
// --discard-unsnapshotted if that fails), then restores targetSnapID for local or remote agents.
// For remote sandboxes, teardown strictly obeys the #52 destroy invariant via decideDisposition.
func (o *Orchestrator) applyCodeRestoreLocked(
	ctx context.Context,
	fence store.LeaderFence,
	detail store.AgentDetail,
	targetSnapID string,
	discardUnsnapshotted bool,
	opLabel string,
	now time.Time,
) (fromSnapID, recycledSandboxID string, workLostRecorded bool, warnings []string, err error) {
	if detail.Environment == nil {
		return "", "", false, nil, fmt.Errorf("agent %q has no workspace environment: %w", detail.Agent.ID, workspace.ErrWorkspaceNotFound)
	}
	env := *detail.Environment
	if env.Kind == store.EnvKindRemoteSandbox {
		return o.applyRemoteCodeRestoreLocked(ctx, fence, detail, env, targetSnapID, discardUnsnapshotted, opLabel, now)
	}
	return o.applyLocalCodeRestoreLocked(ctx, fence, detail, env, targetSnapID, discardUnsnapshotted, opLabel, now)
}

func (o *Orchestrator) applyLocalCodeRestoreLocked(
	ctx context.Context,
	fence store.LeaderFence,
	detail store.AgentDetail,
	env store.Environment,
	targetSnapID string,
	discardUnsnapshotted bool,
	opLabel string,
	now time.Time,
) (fromSnapID string, recycledSandboxID string, workLostRecorded bool, warnings []string, err error) {
	if o.cfg.WorkspaceStore == nil {
		return "", "", false, nil, fmt.Errorf("local workspace store is not configured")
	}
	unlockWS := o.acquireLocalWorkspaceLock(env.WorkspaceID)
	defer unlockWS()
	wsFence := workspace.FromLeaderFence(fence)
	var workLostKind, workLostSummary string
	if !o.testMutantSkipPreRewindSnapshot {
		var snapErr error
		if o.testPreRewindSnapshotHook != nil {
			snapErr = o.testPreRewindSnapshotHook(ctx, detail.Agent.ID)
		}
		var curSnap workspace.Snapshot
		if snapErr == nil {
			curSnap, snapErr = o.cfg.WorkspaceStore.Snapshot(ctx, workspace.SnapshotReq{
				WorkspaceID: env.WorkspaceID,
				Fence:       wsFence,
			})
		}
		if snapErr != nil {
			if !discardUnsnapshotted {
				return "", "", false, nil, fmt.Errorf(
					"%w (%v); retry with --discard-unsnapshotted to overwrite unsnapshotted changes and record work_lost: %w",
					ErrRewindSnapshotRequired, snapErr, ErrUnsnapshottedWork,
				)
			}
			workLostKind = opLabel + "_discard_unsnapshotted"
			workLostSummary = fmt.Sprintf("%s_discard_unsnapshotted (workspace=%s): %s", opLabel, env.WorkspaceID, snapErr.Error())
			_ = o.cfg.Store.MarkEnvironmentWorkLost(fence, env.ID, workLostKind, workLostSummary, now)
			workLostRecorded = true
			fromSnapID = env.LastSnapshotID
			if strings.TrimSpace(fromSnapID) != "" {
				warnings = append(warnings, fmt.Sprintf("discarded unsnapshotted changes (work_lost recorded); undo falls back to older snapshot %s", fromSnapID))
			} else {
				warnings = append(warnings, "discarded unsnapshotted changes (work_lost recorded); no prior snapshot available for undo")
			}
		} else {
			fromSnapID = curSnap.SnapshotID
		}
	} else {
		fromSnapID = env.LastSnapshotID
	}

	if _, rerr := o.cfg.WorkspaceStore.Rewind(ctx, workspace.RewindReq{
		WorkspaceID:        env.WorkspaceID,
		CheckpointID:       targetSnapID,
		RollbackSnapshotID: fromSnapID,
		Fence:              wsFence,
	}); rerr != nil {
		return "", "", workLostRecorded, warnings, fmt.Errorf("rewind local workspace %q to %q: %w", env.WorkspaceID, targetSnapID, rerr)
	}
	if uerr := o.cfg.Store.UpdateEnvironmentLastSnapshotPreserveWorkLost(fence, env.ID, targetSnapID, now); uerr != nil {
		o.checkLeaseLost(uerr)
		// S3/S4: Restore local checkout from fromSnapID so workspace and DB stay consistent.
		if strings.TrimSpace(fromSnapID) != "" {
			if _, rbErr := o.cfg.WorkspaceStore.Rewind(ctx, workspace.RewindReq{
				WorkspaceID:        env.WorkspaceID,
				CheckpointID:       fromSnapID,
				RollbackSnapshotID: targetSnapID,
				Fence:              wsFence,
			}); rbErr != nil {
				return "", "", workLostRecorded, warnings, fmt.Errorf(
					"persist rewound last_snapshot_id %q (%w) and rollback to %s failed (%v); recover manually via: yoke agents rewind %s --to snap:%s --code",
					targetSnapID, uerr, fromSnapID, rbErr, detail.Agent.ID, fromSnapID,
				)
			}
		}
		return "", "", workLostRecorded, warnings, fmt.Errorf("persist rewound last_snapshot_id %q (restored local checkout): %w", targetSnapID, uerr)
	}
	return fromSnapID, "", workLostRecorded, warnings, nil
}

func (o *Orchestrator) applyRemoteCodeRestoreLocked(
	ctx context.Context,
	fence store.LeaderFence,
	detail store.AgentDetail,
	env store.Environment,
	targetSnapID string,
	discardUnsnapshotted bool,
	opLabel string,
	now time.Time,
) (fromSnapID string, recycledSandboxID string, workLostRecorded bool, warnings []string, err error) {
	if o.cfg.BundleStore == nil {
		return "", "", false, nil, fmt.Errorf("remote workspace store is not configured")
	}
	agt := detail.Agent

	o.mu.Lock()
	live := o.remoteSandboxes[agt.ID]
	var (
		hasLive    bool
		liveDriver string
		liveSbID   string
		liveRef    string
		liveWsID   string
	)
	if live != nil {
		hasLive = true
		liveDriver = live.driverName
		liveSbID = live.sandboxID
		liveRef = live.remoteRef
		liveWsID = live.workspaceID
	}
	o.mu.Unlock()

	targetSbID := liveSbID
	targetRef := liveRef
	targetDrv := liveDriver
	persistedOnly := false
	if targetSbID == "" {
		targetSbID = firstNonEmpty(strings.TrimSpace(env.SandboxID), strings.TrimSpace(env.RemoteRef))
		targetRef = firstNonEmpty(strings.TrimSpace(env.RemoteRef), targetSbID)
		targetDrv = strings.TrimSpace(env.DriverName)
		persistedOnly = targetSbID != ""
	}

	var workLostKind, workLostSummary string
	if targetSbID != "" {
		entry, hasDriver := o.remoteDrivers[targetDrv]
		if !hasDriver || entry == nil || entry.cfg.Provider == nil {
			return "", "", false, nil, fmt.Errorf("remote driver %q for agent %q: %w", targetDrv, agt.ID, ErrRemoteDriverNotFound)
		}
		if _, cerr := o.ensureDriverConnected(ctx, entry); cerr != nil {
			return "", "", false, nil, cerr
		}

		var (
			pollEv                    remote.StateEvent
			pollErr                   error
			currentSnapVerified       bool
			currentSnapVerifyDefinite bool
		)
		if persistedOnly {
			pollEv, pollErr = entry.cfg.Provider.AttachSandboxWithOptions(ctx, targetSbID, targetRef, attachOptionsForEnv(env))
		} else {
			pollEv, pollErr = entry.cfg.Provider.PollStatus(ctx, targetSbID)
		}

		// If the sandbox is suspended, resume it so we can capture a verified pre-rewind snapshot
		// of its live state before recycling (never blindly destroy a suspended sandbox!).
		// A sandbox recorded asleep at a tier but reported in another definite state
		// is never adopted (I6): its generations are abandoned; it is destroyed below.
		if r, serr := o.sleepRecordStateMismatch(fence, agt, env, targetSbID, pollEv, pollErr); serr != nil {
			if persistedOnly {
				entry.cfg.Provider.DetachSandbox(targetSbID)
			}
			return "", "", false, nil, serr
		} else if r != "" && pollErr == nil {
			pollEv.State = sandboxdriver.StateStopped
		}
		if pollErr == nil && pollEv.State == sandboxdriver.StateSuspended {
			// Tiered sleep goes through the same fenced, single-use resume as a turn
			// (without opt-in fsck repair since rewind replaces the workspace anyway).
			sw, werr := o.tieredWake(ctx, fence, agt, env, entry, targetSbID, targetRef, pollEv, false)
			switch {
			case werr != nil:
				if persistedOnly {
					entry.cfg.Provider.DetachSandbox(targetSbID)
				}
				return "", "", false, nil, werr
			case sw.handled && sw.decision.clean():
				pollEv.State = sandboxdriver.StateRunning
				if refreshed, rerr := o.cfg.Store.GetAgentEnvironment(agt.ID); rerr == nil {
					env = refreshed
				}
			case sw.handled:
				// Untrusted remains: never snapshot them. The verified snapshot taken
				// before the suspend (I1) is the pre-rewind state; destroy below.
				pollEv.State = sandboxdriver.StateStopped
			default:
				if rerr := entry.cfg.Provider.ResumeSandbox(ctx, targetSbID); rerr == nil {
					if _, egErr := o.verifyPostResumeEgressNonTiered(ctx, fence, agt, env, entry, targetSbID, targetRef); egErr != nil {
						if persistedOnly {
							entry.cfg.Provider.DetachSandbox(targetSbID)
						}
						return "", "", false, nil, egErr
					}
					pollEv.State = sandboxdriver.StateRunning
				} else if isTypedSandboxNotFound(rerr) {
					pollErr = rerr
				}
			}
		}

		if !o.testMutantSkipPreRewindSnapshot {
			if pollErr == nil && pollEv.State == sandboxdriver.StateRunning {
				// Bind executor if this was a persisted-only reattached sandbox.
				var boundTempExec bool
				var snapErr error
				if persistedOnly {
					reExec, eerr := entry.cfg.Provider.Executor(targetSbID)
					if eerr != nil {
						snapErr = eerr
					} else if berr := o.cfg.BundleStore.BindRemoteExecutor(env.WorkspaceID, "", reExec); berr != nil {
						snapErr = berr
					} else {
						o.bindBundleExecutor(env.WorkspaceID, targetSbID, reExec)
						boundTempExec = true
					}
				}
				if snapErr == nil && o.testPreRewindSnapshotHook != nil {
					snapErr = o.testPreRewindSnapshotHook(ctx, agt.ID)
				}
				var curSnap workspace.Snapshot
				if snapErr == nil {
					curSnap, snapErr = o.snapshotRemoteTurnBoundarySynced(ctx, fence, agt.ID, env)
				}
				if boundTempExec {
					o.bindBundleExecutor(env.WorkspaceID, targetSbID, nil)
				}
				if snapErr == nil {
					if verr := o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, curSnap.SnapshotID); verr != nil {
						snapErr = verr
					}
				}
				if snapErr != nil {
					if !discardUnsnapshotted {
						if persistedOnly {
							entry.cfg.Provider.DetachSandbox(targetSbID)
						}
						o.markRemoteEnvSnapshotDegraded(fence, agt, env, targetSbID, targetRef, snapErr, now)
						return "", "", false, nil, fmt.Errorf(
							"%w (%v); sandbox %q preserved; retry with --discard-unsnapshotted to force rewind and record work_lost: %w",
							ErrRewindSnapshotRequired, snapErr, targetSbID, ErrUnsnapshottedWork,
						)
					}
					workLostKind = opLabel + "_discard_unsnapshotted"
					workLostSummary = fmt.Sprintf("%s_discard_unsnapshotted (sandbox=%s): %s", opLabel, targetSbID, snapErr.Error())
					_ = o.cfg.Store.MarkEnvironmentWorkLost(fence, env.ID, workLostKind, workLostSummary, now)
					_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now)
					workLostRecorded = true
					fromSnapID = env.LastSnapshotID
					if strings.TrimSpace(fromSnapID) != "" {
						warnings = append(warnings, fmt.Sprintf("discarded unsnapshotted changes (work_lost recorded); undo falls back to older snapshot %s", fromSnapID))
					} else {
						warnings = append(warnings, "discarded unsnapshotted changes (work_lost recorded); no prior snapshot available for undo")
					}
					o.emitRewindWorkLostEvent(agt, env, targetSbID, opLabel, snapErr.Error(), now)
				} else {
					fromSnapID = curSnap.SnapshotID
					currentSnapVerified = true
					if refreshed, rerr := o.cfg.Store.GetAgentEnvironment(agt.ID); rerr == nil {
						env = refreshed
					}
				}
			} else {
				// Sandbox is not running (stopped/crashed/not-found/suspended-unresumable/unknown).
				fromSnapID = env.LastSnapshotID
				if strings.TrimSpace(env.LastSnapshotID) == "" {
					currentSnapVerified = false
					currentSnapVerifyDefinite = true
				} else {
					var verr error
					if o.testVerifyCurrentSnapHook != nil {
						verr = o.testVerifyCurrentSnapHook(ctx, env.WorkspaceID, env.LastSnapshotID)
					} else {
						verr = o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, env.LastSnapshotID)
					}
					if verr == nil {
						currentSnapVerified = true
					} else if isDefiniteSnapshotVerifyFailure(verr) {
						currentSnapVerified = false
						currentSnapVerifyDefinite = true
					} else if !env.SnapshotPending && env.State != "degraded" {
						// SF2: Transient error verifying LastSnapshotID on a clean env MUST fail
						// the rewind instead of spuriously recording crash_unsnapshotted work_lost.
						if persistedOnly {
							entry.cfg.Provider.DetachSandbox(targetSbID)
						}
						return "", "", false, nil, fmt.Errorf(
							"transient error verifying current snapshot %q for remote agent %q during %s: %w",
							env.LastSnapshotID, agt.ID, opLabel, verr,
						)
					}
				}
			}

			disp := decideDisposition(env, pollEv, pollErr, currentSnapVerified)
			if !discardUnsnapshotted && disp != dispositionDestroy {
				if persistedOnly {
					entry.cfg.Provider.DetachSandbox(targetSbID)
				}
				return "", "", false, nil, fmt.Errorf(
					"refusing to destroy remote sandbox %q during %s (disposition=%s status=%q poll_err=%v); retry with --discard-unsnapshotted to override: %w",
					targetSbID, opLabel, disp, pollEv.State, pollErr, ErrUnsnapshottedWork,
				)
			}

			if o.testMutantB1DiscardBypassesWorkLostAndReapPending {
				// Test-only mutant (B1): old buggy gating on disp==dispositionDestroy + direct DestroySandbox.
				if disp == dispositionDestroy && !workLostRecorded && (env.SnapshotPending || env.State == "degraded") {
					cause := string(pollEv.State)
					if pollErr != nil {
						cause = pollErr.Error()
					}
					workLostKind = "crash_unsnapshotted"
					workLostSummary = fmt.Sprintf("crash_unsnapshotted (sandbox=%s): sandbox unavailable (%s) before pending Zone 1 snapshot verified", targetSbID, cause)
					o.recordCrashUnsnapshottedIfPending(fence, agt, env, targetSbID, cause, now)
					_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now)
					workLostRecorded = true
				}
			} else {
				deferToReaper := disp == dispositionReapPending || (pollErr == nil && pollEv.State == sandboxdriver.StateUnknown)

				// B1 + SF1 + SF2: Record work_lost whenever env was pending/degraded OR current
				// snapshot verification definitively failed (not found / corrupt).
				// On deferToReaper (SF1), KEEP snapshot_pending set so the reaper attempts a
				// recovery snapshot (SnapshotThenDestroy) if the sandbox comes back online!
				if !workLostRecorded && (env.SnapshotPending || env.State == "degraded" || (!currentSnapVerified && currentSnapVerifyDefinite)) {
					cause := string(pollEv.State)
					if pollErr != nil {
						cause = pollErr.Error()
					}
					if disp == dispositionDestroy && !discardUnsnapshotted {
						workLostKind = "crash_unsnapshotted"
						workLostSummary = fmt.Sprintf("crash_unsnapshotted (sandbox=%s): sandbox unavailable (%s) before pending Zone 1 snapshot verified", targetSbID, cause)
						o.recordCrashUnsnapshottedIfPending(fence, agt, env, targetSbID, cause, now)
						if !env.SnapshotPending {
							_ = o.cfg.Store.MarkEnvironmentWorkLost(fence, env.ID, workLostKind, workLostSummary, now)
						}
					} else {
						workLostKind = opLabel + "_discard_unsnapshotted"
						workLostSummary = fmt.Sprintf("%s_discard_unsnapshotted (sandbox=%s, disposition=%s): %s", opLabel, targetSbID, disp, cause)
						_ = o.cfg.Store.MarkEnvironmentWorkLost(fence, env.ID, workLostKind, workLostSummary, now)
						o.emitRewindWorkLostEvent(agt, env, targetSbID, opLabel, cause, now)
					}
					if !deferToReaper {
						_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now)
					} else if !env.SnapshotPending {
						// SF1: MarkRemoteEnvironmentReapPending changes state from "degraded" to
						// "reap_pending"; ensure snapshot_pending=true so the reaper tries a
						// recovery snapshot (SnapshotThenDestroy) when the sandbox returns.
						_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, true, now)
					}
					workLostRecorded = true
					if discardUnsnapshotted {
						if strings.TrimSpace(fromSnapID) != "" {
							warnings = append(warnings, fmt.Sprintf("discarded unsnapshotted changes (work_lost recorded); undo falls back to older snapshot %s", fromSnapID))
						} else {
							warnings = append(warnings, "discarded unsnapshotted changes (work_lost recorded); no prior snapshot available for undo")
						}
					}
				}

				// B1 fix: when disposition is ReapPending (transient poll error / unreachable) or
				// state is Unknown, NEVER call DestroySandbox directly — mark reap_pending and let
				// the background reaper handle teardown safely.
				if deferToReaper {
					reapReason := fmt.Sprintf("rewind %s deferred to reaper (disposition=%s status=%q poll_err=%v)", opLabel, disp, pollEv.State, pollErr)
					if adp, aerr := o.cfg.Driver.AdapterFor(agt.Harness); aerr == nil && o.isAwake(agt.ID) {
						_ = adp.Sleep(ctx, agt.ID)
					}
					o.clearAwake(agt.ID)
					o.drainAndStopSnapshotCoord(ctx, agt.ID)
					o.mu.Lock()
					delete(o.sandboxToAgent, targetDrv+":"+targetSbID)
					if hasLive && o.remoteSandboxes[agt.ID] == live {
						delete(o.remoteSandboxes, agt.ID)
					}
					o.markSandboxReapedLocked(targetSbID)
					o.mu.Unlock()
					o.drainAndStopSnapshotCoord(ctx, agt.ID)
					o.bindBundleExecutor(firstNonEmpty(liveWsID, env.WorkspaceID), targetSbID, nil)
					if persistedOnly {
						entry.cfg.Provider.DetachSandbox(targetSbID)
					}
					_ = o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, agt.ID, env.ID, reapReason, now)
					if workLostRecorded && workLostKind != "" {
						_ = o.cfg.Store.MarkEnvironmentWorkLost(fence, env.ID, workLostKind, workLostSummary, now)
					}
					o.notifyReap()
					return "", "", workLostRecorded, warnings, fmt.Errorf(
						"remote sandbox %q state is unreachable/unknown during %s (disposition=%s); work_lost=%v, marked reap_pending for background cleanup: %w",
						targetSbID, opLabel, disp, workLostRecorded, ErrRemoteReapPending,
					)
				}
			}
		} else {
			// Mutant path (test-only): skips pre-rewind snapshot and decideDisposition check!
			fromSnapID = env.LastSnapshotID
		}

		// Safe to recycle sandbox now: sleep adapter, drain snapshot coordinator, and destroy.
		if adp, aerr := o.cfg.Driver.AdapterFor(agt.Harness); aerr == nil && o.isAwake(agt.ID) {
			_ = adp.Sleep(ctx, agt.ID)
		}
		o.clearAwake(agt.ID)
		o.drainAndStopSnapshotCoord(ctx, agt.ID)

		o.mu.Lock()
		delete(o.sandboxToAgent, targetDrv+":"+targetSbID)
		if hasLive && o.remoteSandboxes[agt.ID] == live {
			delete(o.remoteSandboxes, agt.ID)
		}
		o.markSandboxReapedLocked(targetSbID)
		o.mu.Unlock()
		o.drainAndStopSnapshotCoord(ctx, agt.ID)
		o.bindBundleExecutor(firstNonEmpty(liveWsID, env.WorkspaceID), targetSbID, nil)

		if !isTypedSandboxNotFound(pollErr) {
			destroyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			derr := entry.cfg.Provider.DestroySandbox(destroyCtx, targetSbID)
			cancel()
			if derr != nil && !isTypedSandboxNotFound(derr) {
				_ = o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, agt.ID, env.ID, derr.Error(), now)
				o.notifyReap()
				return "", "", workLostRecorded, warnings, fmt.Errorf("destroy remote sandbox %q during %s (%w): %v", targetSbID, opLabel, ErrRemoteReapPending, derr)
			}
		}
		// The sandbox is destroyed (or already gone): only now is a sleep record
		// it carried (an abandoned fallback generation) cleared. An early return
		// above keeps it, so the next wake destroys instead of adopting.
		if envHasSleepRecord(env) {
			if cerr := o.cfg.Store.ClearSleepStateFenced(fence, env.ID, WakePathRehydrateFallback, now); cerr != nil {
				o.checkLeaseLost(cerr)
				return "", "", workLostRecorded, warnings, cerr
			}
		}
		recycledSandboxID = targetSbID
	} else {
		// Agent is sleeping with no live sandbox. Still enforce #52 invariant if snapshot_pending or degraded!
		if !o.testMutantSkipPreRewindSnapshot && (env.SnapshotPending || env.State == "degraded" || o.HasPendingRemoteSnapshot(agt.ID)) {
			if !discardUnsnapshotted {
				return "", "", false, nil, fmt.Errorf(
					"agent %q has unsnapshotted/degraded remote environment; retry with --discard-unsnapshotted to force %s and record work_lost: %w",
					agt.ID, opLabel, ErrUnsnapshottedWork,
				)
			}
			reason := firstNonEmpty(env.LastError, "snapshot_pending set while sleeping")
			workLostKind = opLabel + "_discard_unsnapshotted"
			workLostSummary = fmt.Sprintf("%s_discard_unsnapshotted (workspace=%s): %s", opLabel, env.WorkspaceID, reason)
			_ = o.cfg.Store.MarkEnvironmentWorkLost(fence, env.ID, workLostKind, workLostSummary, now)
			_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now)
			workLostRecorded = true
			if strings.TrimSpace(env.LastSnapshotID) != "" {
				warnings = append(warnings, fmt.Sprintf("discarded unsnapshotted changes (work_lost recorded); undo falls back to older snapshot %s", env.LastSnapshotID))
			} else {
				warnings = append(warnings, "discarded unsnapshotted changes (work_lost recorded); no prior snapshot available for undo")
			}
			o.emitRewindWorkLostEvent(agt, env, "", opLabel, reason, now)
		}
		fromSnapID = env.LastSnapshotID
	}

	// Update Zone 1 BundleStore pointer and environment's restore target to targetSnapID.
	if _, rerr := o.cfg.BundleStore.Rewind(ctx, workspace.RewindReq{
		WorkspaceID:  env.WorkspaceID,
		CheckpointID: targetSnapID,
		Fence:        workspace.FromLeaderFence(fence),
	}); rerr != nil {
		return "", recycledSandboxID, workLostRecorded, warnings, fmt.Errorf("set remote workspace restore target %q: %w", targetSnapID, rerr)
	}
	if uerr := o.cfg.Store.UpdateEnvironmentLastSnapshotPreserveWorkLost(fence, env.ID, targetSnapID, now); uerr != nil {
		o.checkLeaseLost(uerr)
		return "", recycledSandboxID, workLostRecorded, warnings, fmt.Errorf("persist rewound last_snapshot_id %q: %w", targetSnapID, uerr)
	}
	if uerr := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", "sleeping", "", now); uerr != nil {
		o.checkLeaseLost(uerr)
		return "", recycledSandboxID, workLostRecorded, warnings, uerr
	}
	if terr := o.cfg.Store.TransitionAgentState(fence, agt.ID, store.AgentStateSleeping, "", nil, now); terr != nil {
		o.checkLeaseLost(terr)
		return "", recycledSandboxID, workLostRecorded, warnings, terr
	}
	o.emitLifecyclePhase(agt.ID, PhaseSleeping, fmt.Sprintf("workspace rewound to %s; next wake will rehydrate", targetSnapID), store.AgentStateSleeping, "sleeping", targetSnapID)
	return fromSnapID, recycledSandboxID, workLostRecorded, warnings, nil
}

func isDefiniteSnapshotVerifyFailure(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, workspace.ErrSnapshotNotFound) ||
		errors.Is(err, workspace.ErrWorkspaceNotFound) ||
		errors.Is(err, workspace.ErrObjectFormatMismatch) ||
		errors.Is(err, workspace.ErrUnsafeRestore)
}

func (o *Orchestrator) rollbackCodeRestoreLocked(
	ctx context.Context,
	fence store.LeaderFence,
	detail store.AgentDetail,
	fromSnapID, currentSnapID string,
	now time.Time,
) error {
	if detail.Environment == nil || strings.TrimSpace(fromSnapID) == "" {
		return nil
	}
	env := *detail.Environment
	wsFence := workspace.FromLeaderFence(fence)
	updateSnap := o.cfg.Store.UpdateEnvironmentLastSnapshotPreserveWorkLost
	if o.testMutantBBRollbackClearsWorkLost {
		// Test-only BB mutant: reproduces old buggy UpdateEnvironmentLastSnapshot clearing work_lost!
		updateSnap = o.cfg.Store.UpdateEnvironmentLastSnapshot
	}
	if env.Kind == store.EnvKindRemoteSandbox {
		if o.cfg.BundleStore != nil {
			if _, err := o.cfg.BundleStore.Rewind(ctx, workspace.RewindReq{
				WorkspaceID:  env.WorkspaceID,
				CheckpointID: fromSnapID,
				Fence:        wsFence,
			}); err != nil {
				return err
			}
		}
		if err := updateSnap(fence, env.ID, fromSnapID, now); err != nil {
			return err
		}
		o.emitLifecyclePhase(detail.Agent.ID, PhaseSleeping, fmt.Sprintf("rolled back rewind to %s", fromSnapID), store.AgentStateSleeping, "sleeping", fromSnapID)
		return nil
	}
	if o.cfg.WorkspaceStore != nil {
		unlockWS := o.acquireLocalWorkspaceLock(env.WorkspaceID)
		_, err := o.cfg.WorkspaceStore.Rewind(ctx, workspace.RewindReq{
			WorkspaceID:        env.WorkspaceID,
			CheckpointID:       fromSnapID,
			RollbackSnapshotID: currentSnapID,
			Fence:              wsFence,
		})
		unlockWS()
		if err != nil {
			return err
		}
	}
	return updateSnap(fence, env.ID, fromSnapID, now)
}

// reconcileLocalRewindBackupsOnStartup scans every non-retired local agent's worktree
// on leader acquisition for leftover `.yoke-rewind-backup-*` directories from an interrupted
// or unverified local rewind, restores any missing files safely without overwriting newer
// files, and reports outcomes loudly via stderr, durable agent events, and EventSink.
func (o *Orchestrator) reconcileLocalRewindBackupsOnStartup(now time.Time) {
	if o.cfg.Store == nil {
		return
	}
	agents, err := o.cfg.Store.ListAgents(store.AgentFilter{IncludeRetired: false})
	if err != nil {
		return
	}
	agentsByRoot := make(map[string][]store.Agent)
	for _, agt := range agents {
		root, gerr := o.cfg.Store.GetAgentWorkDir(agt.ID)
		if gerr != nil || strings.TrimSpace(root) == "" {
			continue
		}
		root = strings.TrimSpace(root)
		agentsByRoot[root] = append(agentsByRoot[root], agt)
	}
	for root, agts := range agentsByRoot {
		recs := workspace.RecoverLeftoverRewindBackups(root)
		for _, rec := range recs {
			kind := "rewind.backup_leftover"
			summary := fmt.Sprintf("leftover rewind backup preserved at %s (restored=%d skipped=%d err=%v); inspect and recover manually",
				rec.BackupDir, rec.RestoredFiles, rec.SkippedFiles, rec.Err)
			if rec.Committed && rec.RemovedBackup {
				kind = "rewind.backup_cleaned"
				summary = fmt.Sprintf("removed already-committed leftover rewind backup %s (no files restored)", rec.BackupDir)
			} else if rec.RemovedBackup {
				kind = "rewind.backup_recovered"
				summary = fmt.Sprintf("recovered %d file(s) from leftover rewind backup %s (removed empty backup dir)",
					rec.RestoredFiles, rec.BackupDir)
			}
			fmt.Fprintf(os.Stderr, "yoke: WARNING: local worktree %s: %s\n", root, summary)
			for _, agt := range agts {
				_, _ = o.cfg.Store.RecordAgentEvent(agt.ID, kind, summary, now)
				if o.cfg.EventSink != nil {
					o.cfg.EventSink.EmitEvent(adapter.Event{
						SchemaVersion: adapter.SchemaVersionC6,
						Timestamp:     now,
						Layer:         adapter.LayerWorkspace,
						Type:          kind,
						AgentID:       agt.ID,
						SessionID:     agt.ActiveSessionID,
						Harness:       agt.Harness,
						Trusted:       true,
						Payload: map[string]any{
							"worktree_path":  rec.WorktreePath,
							"backup_dir":     rec.BackupDir,
							"restored_files": rec.RestoredFiles,
							"skipped_files":  rec.SkippedFiles,
							"removed_backup": rec.RemovedBackup,
						},
					})
				}
			}
		}
	}
}

func (o *Orchestrator) emitRewindWorkLostEvent(
	agt store.Agent,
	env store.Environment,
	sandboxID, opLabel, reason string,
	now time.Time,
) {
	fmt.Fprintf(os.Stderr, "yoke: WARNING: %s discarding unsnapshotted work for agent %s (sandbox=%s): %s\n",
		opLabel, agt.ID, sandboxID, reason)
	if o.cfg.EventSink == nil {
		return
	}
	o.cfg.EventSink.EmitEvent(adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     now,
		Layer:         adapter.LayerWorkspace,
		Type:          "remote." + opLabel + "_discard_unsnapshotted",
		AgentID:       agt.ID,
		SessionID:     agt.ActiveSessionID,
		Harness:       agt.Harness,
		Trusted:       true,
		Payload: map[string]any{
			"workspace_id": env.WorkspaceID,
			"sandbox_id":   sandboxID,
			"work_lost":    true,
			"reason":       reason,
		},
	})
}
