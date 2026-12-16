package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

const (
	localCrashInterruptedReason                  = "daemon_restarted_mid_turn: daemon restarted while local turn was in flight"
	BlockedKindCrashRecoveryStalled              = "crash_recovery_stalled"
	WorkLostKindWorktreeMissing                  = "worktree_missing"
	WorkLostKindWorktreeMissingOperatorConfirmed = "worktree_missing_operator_confirmed"
	WorkLostKindCrashRecoverySnapshotFailed      = "crash_recovery_snapshot_failed"
	defaultLocalRecoveryAgentTimeout             = 15 * time.Second
	defaultLocalRecoveryBaseBackoff              = 5 * time.Second
	defaultLocalRecoveryMaxBackoff               = 5 * time.Minute
	localRecoveryMaxConsecutiveTimeouts          = 5
)

// ErrCrashRecoveryInProgress is returned by immediate-action paths (Exec, Shell, Rewind,
// Hold, KeepAlive, Prewarm, Terminate, ForceRecover) when an agent is currently queued on
// the background local crash recovery worker.
var ErrCrashRecoveryInProgress = fmt.Errorf("crash_recovery_in_progress: %w", store.ErrConflict)

// ErrLeaderNotReady is returned by ForceRecoverLocalAgent when this instance has acquired
// the leader lease but has not yet finished OnAcquire startup initialization.
var ErrLeaderNotReady = fmt.Errorf("leader not ready: %w", store.ErrConflict)

type localRecoveryEntry struct {
	consecutiveFailures     int
	backoffAttempts         int
	nextAttemptAt           time.Time
	lastErr                 string
	lastDeterministicReason string
	actorPrincipal          string
	forceGen                uint64
	skipSnapshot            bool
	pendingClear            bool
}

type localWorkspaceRecoveryOutcome struct {
	snapshotID           string
	workLost             bool
	workLostKind         string
	workLostSummary      string
	snapshotSkipped      bool
	skipReason           string
	createdWorkspace     bool
	createdPrivateGitDir string
	transientErr         error
}

func resolveLocalRecoveryWorkLostKind(outcome localWorkspaceRecoveryOutcome) string {
	return firstNonEmpty(strings.TrimSpace(outcome.workLostKind), WorkLostKindCrashRecoverySnapshotFailed)
}

type workspaceRehydrator interface {
	RehydrateWorkspace(workspaceID string) error
}

type manifestWorktreeDevReader interface {
	ReadManifestWorktreeDev(workspaceID string) uint64
}

type legacyHEADMaterializer interface {
	MaterializeLegacyFromHEAD(ctx context.Context, req workspace.MaterializeReq) (workspace.MountHandle, workspace.Snapshot, error)
}

type workspaceCleaner interface {
	Cleanup(ctx context.Context, workspaceID string) error
}

type guardedWorkspaceCleaner interface {
	CleanupUnmanagedIfPrivateDirMatches(ctx context.Context, workspaceID, expectedPrivateGitDir string) error
}

func (o *Orchestrator) statPathDev(path string) (uint64, bool) {
	if o != nil && o.testStatDevFn != nil {
		return o.testStatDevFn(path)
	}
	return store.StatPathDev(path)
}

func (o *Orchestrator) localRecoveryAgentTimeout() time.Duration {
	if o.testLocalRecoveryTimeout > 0 {
		return o.testLocalRecoveryTimeout
	}
	return defaultLocalRecoveryAgentTimeout
}

func (o *Orchestrator) localRecoveryBackoffDelay(attempt int) time.Duration {
	base := defaultLocalRecoveryBaseBackoff
	if o.testLocalRecoveryBaseBackoff > 0 {
		base = o.testLocalRecoveryBaseBackoff
	}
	maxD := defaultLocalRecoveryMaxBackoff
	if o.testLocalRecoveryMaxBackoff > 0 {
		maxD = o.testLocalRecoveryMaxBackoff
	}
	if maxD < base {
		maxD = base
	}
	if attempt <= 1 {
		return base
	}
	d := base
	for i := 1; i < attempt; i++ {
		if d >= maxD/2 {
			return maxD
		}
		d *= 2
	}
	if d > maxD {
		return maxD
	}
	return d
}

// isLeaseOrFenceErr reports whether err indicates loss of leadership or a stale fence.
// Checked FIRST in every recovery error classifier: lease/fence loss MUST ALWAYS abort
// immediately and NEVER be mapped to work_lost.
func isLeaseOrFenceErr(err error) bool {
	return err != nil && (errors.Is(err, store.ErrLeaseLost) || errors.Is(err, workspace.ErrStaleFence))
}

func isTransientRecoveryCtxErr(ctx context.Context, err error) bool {
	if err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return true
	}
	return ctx != nil && ctx.Err() != nil
}

// isDeterministicUnsupportedLayoutErr reports whether err is a deterministic Zone 1
// workspace layout refusal (e.g., an in-tree .venv symlink escaping the worktree, an
// initialized git submodule containing a nested .git file/dir, a FIFO/socket/device node,
// or an unsupported object format) that normal-turn ensureLocalWorkspaceAttached skips.
// Local recovery mirrors normal-turn semantics and finishes cleanly without a snapshot
// rather than retrying/stalling forever.
func isDeterministicUnsupportedLayoutErr(err error) bool {
	return err != nil && (errors.Is(err, workspace.ErrUnsafeRestore) ||
		errors.Is(err, workspace.ErrGitVersionUnsupported) ||
		errors.Is(err, workspace.ErrPolicyUnbound))
}

func checkDirReadable(dirPath string) error {
	info, err := os.Stat(dirPath)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("path %q is not a directory", dirPath)
	}
	f, err := os.Open(dirPath)
	if err != nil {
		return err
	}
	_, rerr := f.Readdirnames(1)
	_ = f.Close()
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return rerr
	}
	return nil
}

// findNearestExistingAncestorDir walks upward from filepath.Dir(rootPath) until it finds
// the nearest existing ancestor directory on disk. Non-ENOENT/ENOTDIR stat errors (e.g.
// EACCES, EIO, ESTALE) are returned immediately so callers treat them as transient.
func findNearestExistingAncestorDir(rootPath string) (string, error) {
	cur := filepath.Dir(filepath.Clean(rootPath))
	for cur != "" {
		info, err := os.Stat(cur)
		if err == nil {
			if info.IsDir() {
				return cur, nil
			}
			// Ancestor component was replaced by a non-directory (ENOTDIR); keep walking up
			// to find the enclosing directory so we can verify its st_dev against recordedDev.
		} else if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ENOTDIR) {
			return "", err
		}
		next := filepath.Dir(cur)
		if next == cur {
			if err != nil {
				return "", err
			}
			return "", fmt.Errorf("no existing ancestor directory above %q", rootPath)
		}
		cur = next
	}
	return "", fmt.Errorf("no existing ancestor directory above %q", rootPath)
}

// classifyWorktreeAccessWithDev inspects rootPath on disk against recordedDev (the worktree's
// recorded st_dev) and returns:
//   - (false, nil): worktree exists, is a directory, and is readable.
//   - (true, err):  worktree is definitively gone/replaced (os.Stat returned ENOENT/ENOTDIR
//     or !IsDir()) AND recordedDev > 0 AND walking up to the nearest EXISTING ancestor directory
//     finds it readable AND on the EXACT SAME st_dev as recordedDev (proving the filesystem IS
//     mounted and the worktree -- even if deleted together with its parent dir -- was really
//     deleted). ONLY this case may record automatic work_lost.
//   - (false, err): transient OS/mount/resource error (EACCES, EMFILE, ENFILE, EIO, ESTALE,
//     ETIMEDOUT, empty unmounted mountpoint with different st_dev, or legacy row with
//     recordedDev == 0) -> retry/stall, NEVER work_lost.
func classifyWorktreeAccessWithDev(
	rootPath string,
	recordedDev uint64,
	statDev func(string) (uint64, bool),
) (workLost bool, err error) {
	if statDev == nil {
		statDev = store.StatPathDev
	}
	confirmSameDevDeletion := func(origErr error) (bool, error) {
		if recordedDev == 0 {
			return false, fmt.Errorf("worktree %q unavailable with no recorded st_dev (legacy row; stalling safely): %w", rootPath, origErr)
		}
		anc, aerr := findNearestExistingAncestorDir(rootPath)
		if aerr != nil {
			return false, fmt.Errorf("nearest existing ancestor for %q unavailable (%v): %w", rootPath, aerr, origErr)
		}
		if perr := checkDirReadable(anc); perr != nil {
			return false, fmt.Errorf("nearest existing ancestor %q unreadable (%v) while checking %q: %w", anc, perr, rootPath, origErr)
		}
		ancDev, ok := statDev(anc)
		if !ok || ancDev != recordedDev {
			return false, fmt.Errorf("nearest existing ancestor %q st_dev=%d (ok=%v) != recorded worktree st_dev=%d (unmounted volume?): %w", anc, ancDev, ok, recordedDev, origErr)
		}
		return true, origErr
	}

	info, serr := os.Stat(rootPath)
	if serr == nil {
		if !info.IsDir() {
			return confirmSameDevDeletion(fmt.Errorf("path %q is not a directory", rootPath))
		}
		f, oerr := os.Open(rootPath)
		if oerr != nil {
			// Directory exists on disk (os.Stat succeeded); open failure (e.g. EMFILE, EACCES, EIO) is transient.
			return false, oerr
		}
		_, rerr := f.Readdirnames(1)
		_ = f.Close()
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return false, rerr
		}
		return false, nil
	}

	// Only ENOENT / ENOTDIR on the recorded filesystem proves the worktree itself was deleted
	// (as opposed to EMFILE, EACCES, EIO, ESTALE, or an unmounted volume).
	if !errors.Is(serr, syscall.ENOENT) && !errors.Is(serr, syscall.ENOTDIR) {
		return false, serr
	}
	return confirmSameDevDeletion(serr)
}

// checkWorktreeMissingForSkipSnapshot runs on operator-confirmed `--force-recover --skip-snapshot`.
// Returns:
//   - (true, err):  worktree is missing (ENOENT/ENOTDIR at any depth, regardless of recorded st_dev
//     or missing parent) or replaced by a non-directory -> caller records work_lost with kind
//     "worktree_missing_operator_confirmed".
//   - (false, err): transient non-missing OS error (e.g. EACCES, EIO, EMFILE) -> retry/fail closed.
//   - (false, nil): worktree directory exists on disk -> proceed cleanly with snapshot skipped.
func checkWorktreeMissingForSkipSnapshot(rootPath string) (missing bool, err error) {
	info, serr := os.Stat(rootPath)
	if serr == nil {
		if !info.IsDir() {
			return true, fmt.Errorf("path %q is not a directory", rootPath)
		}
		return false, nil
	}
	if errors.Is(serr, syscall.ENOENT) || errors.Is(serr, syscall.ENOTDIR) {
		return true, serr
	}
	return false, serr
}

// parseStalledFailureCount extracts the failure count from a crash_recovery_stalled payload,
// accepting both the canonical "consecutive_failures" key and the legacy "consecutive_timeouts" key.
func parseStalledFailureCount(payloadJSON string) int {
	var m struct {
		ConsecutiveFailures int `json:"consecutive_failures"`
		ConsecutiveTimeouts int `json:"consecutive_timeouts"`
	}
	if err := json.Unmarshal([]byte(payloadJSON), &m); err != nil {
		return 0
	}
	if m.ConsecutiveFailures > 0 {
		return m.ConsecutiveFailures
	}
	return m.ConsecutiveTimeouts
}

// isLocalRecoveryPending reports whether agentID is currently queued on the background
// local crash recovery worker. Used to prevent ReconcileOnce and immediate-action paths
// from racing with an in-progress crash recovery pass.
func (o *Orchestrator) isLocalRecoveryPending(agentID string) bool {
	id := strings.TrimSpace(agentID)
	if id == "" {
		return false
	}
	o.localRecMu.Lock()
	_, pending := o.localRecQueue[id]
	o.localRecMu.Unlock()
	return pending
}

// pendingLocalRecoveryAgentIDs returns a sorted snapshot of agent IDs currently queued on
// the background local crash recovery worker (used by ReconcileOnce to avoid claiming due
// timers for agents awaiting crash recovery).
func (o *Orchestrator) pendingLocalRecoveryAgentIDs() []string {
	o.localRecMu.Lock()
	defer o.localRecMu.Unlock()
	if len(o.localRecQueue) == 0 {
		return nil
	}
	ids := make([]string, 0, len(o.localRecQueue))
	for id := range o.localRecQueue {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// enqueueCrashLeftLocalAgentsOnAcquire performs a fast, DB-only scan during leader OnAcquire
// to identify managed local agents left mid-turn/rescheduling by a prior crashed daemon and
// merge them into localRecQueue for the dedicated post-ready background recovery worker.
// Zero git or snapshot I/O runs inside OnAcquire so leader acquisition stays well under LeaseTTL.
func (o *Orchestrator) enqueueCrashLeftLocalAgentsOnAcquire() {
	agents, err := o.cfg.Store.ListAgents(store.AgentFilter{IncludeRetired: false})
	if err != nil {
		fmt.Fprintf(os.Stderr, "yoke: WARNING: list local agents on leader acquire failed: %v\n", err)
		return
	}
	var pending []string
	for _, agt := range agents {
		if agt.Origin != store.AgentOriginManaged {
			continue
		}
		if agt.State == store.AgentStateRetired || agt.State == store.AgentStateHeld {
			continue
		}
		if agt.Blocked && agt.BlockedKind == BlockedKindCrashRecoveryStalled {
			continue
		}
		if o.isLocalAgentLiveInProcess(agt.ID) {
			continue
		}
		needsReset := agt.State == store.AgentStateActive || agt.State == store.AgentStateRescheduling
		if !needsReset {
			runningTasks, _ := o.cfg.Store.ListTasks(store.TaskFilter{
				AgentID: agt.ID,
				Status:  string(store.TaskStatusRunning),
				Limit:   1,
			})
			needsReset = len(runningTasks) > 0
		}
		if !needsReset {
			continue
		}
		det, derr := o.cfg.Store.GetAgentDetail(agt.ID)
		if derr == nil && det.Environment != nil && det.Environment.Kind == store.EnvKindRemoteSandbox {
			continue
		}
		pending = append(pending, agt.ID)
	}

	o.localRecMu.Lock()
	if o.localRecCancel != nil {
		o.localRecCancel()
		o.localRecCancel = nil
	}
	o.localRecEpoch++
	o.localRecRunning = false
	if o.localRecQueue == nil {
		o.localRecQueue = make(map[string]*localRecoveryEntry, len(pending))
	}
	// Merge newly discovered crash-left agents into localRecQueue (preserving any existing
	// entry such as an operator force-recover that raced with leadership acquisition).
	for _, id := range pending {
		if _, exists := o.localRecQueue[id]; !exists {
			o.localRecQueue[id] = &localRecoveryEntry{}
		}
	}
	if len(o.localRecQueue) > 0 {
		o.localRecGen++
	} else {
		o.localRecDoneGen = o.localRecGen
		o.broadcastLocalRecPassLocked()
	}
	o.localRecMu.Unlock()
}

func (o *Orchestrator) broadcastLocalRecPassLocked() {
	if o.localRecPassCh != nil {
		close(o.localRecPassCh)
	}
	o.localRecPassCh = make(chan struct{})
}

func (o *Orchestrator) notifyLocalRecovery() {
	select {
	case o.localRecNotifyCh <- struct{}{}:
	default:
	}
}

func (o *Orchestrator) startLocalRecoveryWorker() {
	o.mu.Lock()
	parentCtx := o.ctx
	stopping := o.stopping
	o.mu.Unlock()
	if stopping || parentCtx == nil || parentCtx.Err() != nil {
		return
	}

	o.localRecMu.Lock()
	if o.localRecRunning {
		o.localRecMu.Unlock()
		o.notifyLocalRecovery()
		return
	}
	workerCtx, workerCancel := context.WithCancel(parentCtx)
	o.localRecCancel = workerCancel
	o.localRecRunning = true
	epoch := o.localRecEpoch
	o.localRecMu.Unlock()

	started := o.spawnTracked(func() {
		defer o.finishLocalRecoveryWorker(epoch)
		o.runLocalRecoveryWorker(workerCtx, epoch)
	})
	if !started {
		workerCancel()
		o.finishLocalRecoveryWorker(epoch)
		return
	}
	o.notifyLocalRecovery()
}

func (o *Orchestrator) finishLocalRecoveryWorker(epoch int64) {
	o.localRecMu.Lock()
	if o.localRecEpoch == epoch {
		o.localRecRunning = false
		if o.localRecCancel != nil {
			o.localRecCancel()
			o.localRecCancel = nil
		}
		if o.localRecDoneGen < o.localRecGen {
			o.localRecDoneGen = o.localRecGen
			o.broadcastLocalRecPassLocked()
		}
	}
	o.localRecMu.Unlock()
}

func (o *Orchestrator) cancelLocalRecoveryWorker() {
	o.localRecMu.Lock()
	cancel := o.localRecCancel
	o.localRecCancel = nil
	o.localRecEpoch++
	o.localRecRunning = false
	if o.localRecDoneGen < o.localRecGen {
		o.localRecDoneGen = o.localRecGen
		o.broadcastLocalRecPassLocked()
	}
	o.localRecMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (o *Orchestrator) resetLocalRecoveryOnLose() {
	o.localRecMu.Lock()
	cancel := o.localRecCancel
	o.localRecCancel = nil
	o.localRecEpoch++
	o.localRecRunning = false
	o.localRecQueue = make(map[string]*localRecoveryEntry)
	if o.localRecDoneGen < o.localRecGen {
		o.localRecDoneGen = o.localRecGen
		o.broadcastLocalRecPassLocked()
	}
	o.localRecMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (o *Orchestrator) clearLocalRecoveryState(agentID string) {
	o.localRecMu.Lock()
	delete(o.localRecQueue, strings.TrimSpace(agentID))
	o.localRecMu.Unlock()
}

func (o *Orchestrator) clearLeaseHeldSince(agentID string) {
	id := strings.TrimSpace(agentID)
	if id == "" {
		return
	}
	o.mu.Lock()
	delete(o.leaseHeldSince, id)
	delete(o.rescheduleAttempts, id)
	o.mu.Unlock()
}

// HasPendingLocalRecovery reports whether any local agent still has a pending or backed-off
// crash recovery attempt queued on the background worker.
func (o *Orchestrator) HasPendingLocalRecovery() bool {
	o.localRecMu.Lock()
	defer o.localRecMu.Unlock()
	return len(o.localRecQueue) > 0
}

// WaitLocalRecoveryPass blocks until the background local recovery worker finishes processing
// all recovery work enqueued up to the time of the call (or until ctx is canceled).
func (o *Orchestrator) WaitLocalRecoveryPass(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	o.localRecMu.Lock()
	targetGen := o.localRecGen
	for o.localRecDoneGen < targetGen {
		ch := o.localRecPassCh
		o.localRecMu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
		o.localRecMu.Lock()
	}
	o.localRecMu.Unlock()
	return nil
}

// ForceRecoverLocalAgent clears any crash_recovery_stalled block under the active leader fence,
// resets the agent's consecutive failure counter and backoff, and schedules an immediate fresh
// background recovery pass.
func (o *Orchestrator) ForceRecoverLocalAgent(agentID string) (bool, error) {
	return o.ForceRecoverLocalAgentWithOptions(agentID, false, "")
}

// ForceRecoverLocalAgentWithOptions extends ForceRecoverLocalAgent with skipSnapshot (allowing
// a human/system operator to recover a stalled local agent cleanly to sleeping without taking
// a Zone 1 snapshot, leaving the worktree intact and queued inbox preserved) and actorPrincipal
// for durable audit attribution.
func (o *Orchestrator) ForceRecoverLocalAgentWithOptions(agentID string, skipSnapshot bool, actorPrincipal string) (bool, error) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return false, fmt.Errorf("agent_id is required")
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return false, store.ErrLeaseLost
	}
	if !o.leader.IsReady() {
		return false, ErrLeaderNotReady
	}
	detail, err := o.cfg.Store.GetAgentDetail(aid)
	if err != nil {
		return false, err
	}
	agt := detail.Agent
	if agt.State == store.AgentStateRetired {
		return false, fmt.Errorf("agent %q is retired: %w", aid, store.ErrConflict)
	}
	if detail.Environment != nil && detail.Environment.Kind == store.EnvKindRemoteSandbox {
		return false, nil
	}

	needsRecovery := (agt.Blocked && agt.BlockedKind == BlockedKindCrashRecoveryStalled) ||
		agt.State == store.AgentStateActive ||
		agt.State == store.AgentStateRescheduling
	if !needsRecovery {
		runningTasks, lerr := o.cfg.Store.ListTasks(store.TaskFilter{
			AgentID: aid,
			Status:  string(store.TaskStatusRunning),
			Limit:   1,
		})
		if lerr != nil {
			return false, lerr
		}
		needsRecovery = len(runningTasks) > 0
	}
	if !needsRecovery {
		return false, nil
	}

	// Atomically reserve the queue entry BEFORE clearing the DB crash_recovery_stalled block
	// (preventing concurrent ForceRecover or OnAcquire races); roll back if DB clear fails.
	o.localRecMu.Lock()
	if _, already := o.localRecQueue[aid]; already {
		o.localRecMu.Unlock()
		return false, fmt.Errorf("agent %q local crash recovery is already in progress: %w", aid, ErrCrashRecoveryInProgress)
	}
	if o.localRecQueue == nil {
		o.localRecQueue = make(map[string]*localRecoveryEntry)
	}
	o.localRecGen++
	gen := o.localRecGen
	o.localRecQueue[aid] = &localRecoveryEntry{
		consecutiveFailures: 0,
		backoffAttempts:     0,
		nextAttemptAt:       time.Time{},
		actorPrincipal:      strings.TrimSpace(actorPrincipal),
		forceGen:            gen,
		skipSnapshot:        skipSnapshot,
		pendingClear:        true,
	}
	o.localRecMu.Unlock()

	summary := "manual wake --force-recover requested"
	if skipSnapshot {
		summary = "manual wake --force-recover --skip-snapshot requested"
	}
	if _, cerr := o.cfg.Store.ClearLocalAgentCrashRecoveryStalledFenced(fence, aid, summary, actorPrincipal, o.now()); cerr != nil {
		o.localRecMu.Lock()
		if cur, exists := o.localRecQueue[aid]; exists && cur.forceGen == gen {
			delete(o.localRecQueue, aid)
			if len(o.localRecQueue) == 0 && o.localRecDoneGen < o.localRecGen {
				o.localRecDoneGen = o.localRecGen
				o.broadcastLocalRecPassLocked()
			}
		}
		o.localRecMu.Unlock()
		o.checkLeaseLostForFence(fence, cerr)
		return false, cerr
	}

	o.localRecMu.Lock()
	if cur, exists := o.localRecQueue[aid]; exists && cur.forceGen == gen {
		cur.pendingClear = false
	}
	o.localRecMu.Unlock()

	o.startLocalRecoveryWorker()
	return true, nil
}

func (o *Orchestrator) runLocalRecoveryWorker(workerCtx context.Context, epoch int64) {
	for {
		if workerCtx.Err() != nil {
			return
		}
		fence, ok := o.leader.Fence()
		if !ok {
			return
		}

		now := o.now()
		o.localRecMu.Lock()
		if o.localRecEpoch != epoch {
			o.localRecMu.Unlock()
			return
		}
		var dueIDs []string
		var nextWake time.Time
		for id, entry := range o.localRecQueue {
			if entry.pendingClear {
				continue
			}
			if entry.nextAttemptAt.IsZero() || !now.Before(entry.nextAttemptAt) {
				dueIDs = append(dueIDs, id)
			} else if nextWake.IsZero() || entry.nextAttemptAt.Before(nextWake) {
				nextWake = entry.nextAttemptAt
			}
		}
		passGen := o.localRecGen
		if len(dueIDs) == 0 {
			if passGen > o.localRecDoneGen {
				o.localRecDoneGen = passGen
				o.broadcastLocalRecPassLocked()
			}
			o.localRecMu.Unlock()

			if nextWake.IsZero() {
				select {
				case <-workerCtx.Done():
					return
				case <-o.localRecNotifyCh:
				}
				continue
			}
			waitDur := nextWake.Sub(o.now())
			if waitDur <= 0 {
				continue
			}
			timer := time.NewTimer(waitDur)
			select {
			case <-workerCtx.Done():
				timer.Stop()
				return
			case <-o.localRecNotifyCh:
				timer.Stop()
			case <-timer.C:
			}
			continue
		}
		sort.Strings(dueIDs)
		forceGens := make(map[string]uint64, len(dueIDs))
		skipSnaps := make(map[string]bool, len(dueIDs))
		confirmedDetReasons := make(map[string]string, len(dueIDs))
		actorPrincipals := make(map[string]string, len(dueIDs))
		for _, id := range dueIDs {
			ent := o.localRecQueue[id]
			forceGens[id] = ent.forceGen
			skipSnaps[id] = ent.skipSnapshot
			confirmedDetReasons[id] = ent.lastDeterministicReason
			actorPrincipals[id] = ent.actorPrincipal
		}
		o.localRecMu.Unlock()

		for _, id := range dueIDs {
			if workerCtx.Err() != nil {
				return
			}
			curFence, leading := o.leader.Fence()
			if !leading || curFence.FenceToken != fence.FenceToken {
				return
			}
			done, pendingDetReason, rerr := o.reconcileOneLocalAgentWithOpts(
				workerCtx, curFence, id, skipSnaps[id], confirmedDetReasons[id], actorPrincipals[id],
			)
			if isLeaseOrFenceErr(rerr) {
				o.checkLeaseLostForFence(curFence, rerr)
				return
			}
			if rerr == nil && pendingDetReason != "" {
				// First observation (or changed reason) of a deterministic unsupported layout:
				// wait one backoff and re-verify before skipping Zone 1 snapshot so a transient
				// socket/FIFO from a dying orphaned harness still captures a verified snapshot.
				o.localRecMu.Lock()
				if o.localRecEpoch != epoch {
					o.localRecMu.Unlock()
					return
				}
				entry, exists := o.localRecQueue[id]
				if exists && entry.forceGen == forceGens[id] {
					entry.lastDeterministicReason = pendingDetReason
					entry.backoffAttempts++
					delay := o.localRecoveryBackoffDelay(entry.backoffAttempts)
					entry.nextAttemptAt = o.now().Add(delay)
					fmt.Fprintf(os.Stderr, "yoke: WARNING: local startup reconcile saw unsupported layout for agent %s (confirming in %s): %s\n", id, delay, pendingDetReason)
				}
				o.localRecMu.Unlock()
				continue
			}
			if rerr == nil {
				o.localRecMu.Lock()
				if o.localRecEpoch == epoch {
					if cur, exists := o.localRecQueue[id]; exists && cur.forceGen == forceGens[id] {
						delete(o.localRecQueue, id)
					}
				}
				o.localRecMu.Unlock()
				if done {
					o.Notify()
				}
				continue
			}
			if workerCtx.Err() != nil {
				// Shutdown or OnLose canceled our worker context -- do not count as an agent failure.
				return
			}

			o.localRecMu.Lock()
			if o.localRecEpoch != epoch {
				o.localRecMu.Unlock()
				return
			}
			entry, exists := o.localRecQueue[id]
			if !exists || entry.forceGen != forceGens[id] {
				o.localRecMu.Unlock()
				continue
			}
			entry.lastDeterministicReason = ""
			entry.backoffAttempts++
			entry.consecutiveFailures++
			entry.lastErr = rerr.Error()
			failures := entry.consecutiveFailures
			shouldStall := failures >= localRecoveryMaxConsecutiveTimeouts
			delay := o.localRecoveryBackoffDelay(entry.backoffAttempts)
			if !shouldStall {
				entry.nextAttemptAt = o.now().Add(delay)
			}
			o.localRecMu.Unlock()

			if shouldStall {
				if !o.markLocalAgentRecoveryStalled(curFence, id, failures, rerr, epoch, forceGens[id]) {
					// Leadership lost while marking stalled -> abort immediately!
					return
				}
				continue
			}
			fmt.Fprintf(os.Stderr, "yoke: WARNING: local startup reconcile failed for agent %s (retry in %s): %v\n", id, delay, rerr)
		}

		o.localRecMu.Lock()
		if o.localRecEpoch == epoch && passGen > o.localRecDoneGen {
			o.localRecDoneGen = passGen
			o.broadcastLocalRecPassLocked()
		}
		o.localRecMu.Unlock()
	}
}

// markLocalAgentRecoveryStalled transitions an agent to blocked_kind="crash_recovery_stalled"
// without touching its worktree or recording work_lost. Returns false if leadership was lost.
func (o *Orchestrator) markLocalAgentRecoveryStalled(
	fence store.LeaderFence,
	agentID string,
	failures int,
	lastErr error,
	epoch int64,
	forceGen uint64,
) bool {
	stallNow := o.now()
	summary := fmt.Sprintf(
		"local crash recovery stalled after %d consecutive failures (last error: %v); worktree preserved untouched; inspect the error and run `yoke agents wake --force-recover %s` to retry (or add `--skip-snapshot` to recover without a Zone 1 snapshot)",
		failures, lastErr, agentID,
	)
	payloadBytes, _ := json.Marshal(map[string]any{
		"kind":                 BlockedKindCrashRecoveryStalled,
		"consecutive_failures": failures,
		"last_error":           lastErr.Error(),
		"remediation":          fmt.Sprintf("yoke agents wake --force-recover %s", agentID),
		"skip_snapshot_hint":   fmt.Sprintf("yoke agents wake --force-recover --skip-snapshot %s", agentID),
	})
	serr := o.cfg.Store.MarkLocalAgentCrashRecoveryStalledFenced(fence, agentID, summary, string(payloadBytes), stallNow)
	if isLeaseOrFenceErr(serr) {
		o.checkLeaseLostForFence(fence, serr)
		return false
	}
	if serr != nil {
		// Transient store failure recording stalled state; keep entry backed off to retry.
		o.localRecMu.Lock()
		if o.localRecEpoch == epoch {
			if entry, exists := o.localRecQueue[agentID]; exists && entry.forceGen == forceGen {
				entry.nextAttemptAt = o.now().Add(o.localRecoveryBackoffDelay(entry.backoffAttempts))
			}
		}
		o.localRecMu.Unlock()
		fmt.Fprintf(os.Stderr, "yoke: WARNING: failed to record crash_recovery_stalled for agent %s: %v\n", agentID, serr)
		return true
	}

	o.localRecMu.Lock()
	if o.localRecEpoch == epoch {
		if entry, exists := o.localRecQueue[agentID]; exists && entry.forceGen == forceGen {
			delete(o.localRecQueue, agentID)
		}
	}
	o.localRecMu.Unlock()

	fmt.Fprintf(os.Stderr, "yoke: WARNING: %s\n", summary)
	if o.cfg.EventSink != nil {
		sessID, harness := "", ""
		if agt, gerr := o.cfg.Store.GetAgent(agentID); gerr == nil {
			sessID = agt.ActiveSessionID
			harness = agt.Harness
		}
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     stallNow,
			Layer:         adapter.LayerWorkspace,
			Type:          "local.reconcile_stalled",
			AgentID:       agentID,
			SessionID:     sessID,
			Harness:       harness,
			Trusted:       true,
			Payload: map[string]any{
				"blocked_kind":         BlockedKindCrashRecoveryStalled,
				"consecutive_failures": failures,
				"work_lost":            false,
				"reason":               summary,
			},
		})
	}
	return true
}

// ReconcileLocalAgentsOnStartup runs a single synchronous recovery pass over crash-left local
// managed agents under the active leader fence. Primarily used by direct callers and tests;
// daemon startup runs recovery asynchronously via the dedicated post-ready background worker.
func (o *Orchestrator) ReconcileLocalAgentsOnStartup(ctx context.Context) (int, error) {
	fence, ok := o.leader.Fence()
	if !ok {
		return 0, store.ErrLeaseLost
	}
	return o.reconcileLocalAgentsWithFence(ctx, fence)
}

func (o *Orchestrator) reconcileLocalAgentsWithFence(ctx context.Context, fence store.LeaderFence) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	agents, err := o.cfg.Store.ListAgents(store.AgentFilter{IncludeRetired: false})
	if err != nil {
		return 0, fmt.Errorf("list local agents for startup reconcile: %w", err)
	}
	reconciled := 0
	var firstErr error
	for _, agt := range agents {
		if ctx.Err() != nil {
			return reconciled, ctx.Err()
		}
		if agt.Origin != store.AgentOriginManaged {
			continue
		}
		if agt.State == store.AgentStateRetired || agt.State == store.AgentStateHeld {
			continue
		}
		if agt.Blocked && agt.BlockedKind == BlockedKindCrashRecoveryStalled {
			continue
		}
		done, rerr := o.reconcileOneLocalAgent(ctx, fence, agt.ID)
		if rerr != nil {
			if isLeaseOrFenceErr(rerr) {
				o.checkLeaseLostForFence(fence, rerr)
				return reconciled, rerr
			}
			if firstErr == nil {
				firstErr = rerr
			}
			fmt.Fprintf(os.Stderr, "yoke: WARNING: local startup reconcile failed for agent %s (will retry): %v\n", agt.ID, rerr)
			continue
		}
		if done {
			reconciled++
		}
	}
	return reconciled, firstErr
}

func (o *Orchestrator) isLocalAgentLiveInProcess(agentID string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.inFlight[agentID]; ok {
		return true
	}
	if _, ok := o.awake[agentID]; ok {
		return true
	}
	if _, ok := o.held[agentID]; ok {
		return true
	}
	if _, ok := o.rewinding[agentID]; ok {
		return true
	}
	if len(o.activeShells[agentID]) > 0 || o.activeExecs[agentID] > 0 {
		return true
	}
	return false
}

func (o *Orchestrator) reconcileOneLocalAgent(
	parentCtx context.Context,
	fence store.LeaderFence,
	agentID string,
) (bool, error) {
	done, _, err := o.reconcileOneLocalAgentWithOpts(parentCtx, fence, agentID, false, "", "")
	return done, err
}

func (o *Orchestrator) reconcileOneLocalAgentWithOpts(
	parentCtx context.Context,
	fence store.LeaderFence,
	agentID string,
	skipSnapshot bool,
	confirmedDetReason string,
	actorPrincipal string,
) (bool, string, error) {
	agentMu := o.agentReconcileLock(agentID)
	agentMu.Lock()
	defer agentMu.Unlock()

	if o.isLocalAgentLiveInProcess(agentID) {
		return false, "", nil
	}

	detail, err := o.cfg.Store.GetAgentDetail(agentID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, "", nil
		}
		return false, "", fmt.Errorf("get agent detail %q: %w", agentID, err)
	}
	agt := detail.Agent
	if agt.Origin != store.AgentOriginManaged || agt.State == store.AgentStateRetired || agt.State == store.AgentStateHeld {
		return false, "", nil
	}
	if agt.Blocked && agt.BlockedKind == BlockedKindCrashRecoveryStalled {
		return false, "", nil
	}
	if detail.Environment != nil && detail.Environment.Kind == store.EnvKindRemoteSandbox {
		return false, "", nil
	}

	runningTasks, lerr := o.cfg.Store.ListTasks(store.TaskFilter{
		AgentID: agt.ID,
		Status:  string(store.TaskStatusRunning),
		Limit:   32,
	})
	if lerr != nil {
		return false, "", fmt.Errorf("list running tasks for %q: %w", agt.ID, lerr)
	}
	hasRunningTasks := len(runningTasks) > 0
	wasMidTurn := agt.State == store.AgentStateActive || hasRunningTasks
	needsReset := wasMidTurn || agt.State == store.AgentStateRescheduling

	if !needsReset {
		// Already sleeping or idle_warm without running tasks; best-effort rehydrate persisted manifest and backfill root_dev.
		if detail.Environment != nil && detail.Environment.Kind == store.EnvKindLocalDir {
			if detail.Environment.RootDev == 0 && strings.TrimSpace(detail.Environment.RootPath) != "" {
				if dev, ok := o.statPathDev(detail.Environment.RootPath); ok && dev > 0 {
					_ = o.cfg.Store.UpdateEnvironmentRootDevFenced(fence, detail.Environment.ID, dev, o.now())
				}
			}
			if wsID := strings.TrimSpace(detail.Environment.WorkspaceID); wsID != "" && strings.TrimSpace(detail.Environment.LastSnapshotID) != "" {
				if rehyd, ok := o.cfg.WorkspaceStore.(workspaceRehydrator); ok {
					unlockWS := o.acquireLocalWorkspaceLock(wsID)
					_ = rehyd.RehydrateWorkspace(wsID)
					unlockWS()
				}
			}
		}
		return false, "", nil
	}

	// Give each crash-left local agent its own independent recovery deadline so multiple
	// crash-left agents or a large repo never starve later agents.
	agentCtx, cancel := context.WithTimeout(parentCtx, o.localRecoveryAgentTimeout())
	defer cancel()

	var (
		envID            string
		wsID             string
		priorSnapID      string
		backfillRootDev  uint64
		outcome          localWorkspaceRecoveryOutcome
		cleanupNewWSOnce = func() {
			if outcome.createdWorkspace && wsID != "" && o.cfg.WorkspaceStore != nil {
				unlockWS := o.acquireLocalWorkspaceLock(wsID)
				if gc, ok := o.cfg.WorkspaceStore.(guardedWorkspaceCleaner); ok {
					if strings.TrimSpace(outcome.createdPrivateGitDir) != "" {
						_ = gc.CleanupUnmanagedIfPrivateDirMatches(context.Background(), wsID, outcome.createdPrivateGitDir)
					}
				} else if cl, ok := o.cfg.WorkspaceStore.(workspaceCleaner); ok {
					_ = cl.Cleanup(context.Background(), wsID)
				}
				unlockWS()
				outcome.createdWorkspace = false
				outcome.createdPrivateGitDir = ""
			}
		}
	)
	if detail.Environment != nil && detail.Environment.Kind == store.EnvKindLocalDir {
		env := *detail.Environment
		envID = strings.TrimSpace(env.ID)
		wsID = strings.TrimSpace(env.WorkspaceID)
		priorSnapID = strings.TrimSpace(env.LastSnapshotID)
		rootPath := strings.TrimSpace(env.RootPath)
		if wasMidTurn {
			if skipSnapshot {
				// Operator explicitly confirmed `--force-recover --skip-snapshot`: ALWAYS run
				// the worktree access check FIRST. If the worktree is ENOENT/ENOTDIR at any depth
				// (or non-dir), record work_lost with kind "worktree_missing_operator_confirmed"
				// instead of silently succeeding with work_lost=false!
				if rootPath == "" {
					if priorSnapID != "" {
						outcome = localWorkspaceRecoveryOutcome{
							workLost:        true,
							workLostKind:    WorkLostKindWorktreeMissingOperatorConfirmed,
							workLostSummary: fmt.Sprintf("local_crash_recovery (workspace=%s): local workspace has empty root_path on --skip-snapshot", wsID),
						}
					} else {
						outcome = localWorkspaceRecoveryOutcome{
							snapshotSkipped: true,
							skipReason:      "operator --skip-snapshot",
						}
					}
				} else if missing, merr := checkWorktreeMissingForSkipSnapshot(rootPath); merr != nil {
					if missing {
						outcome = localWorkspaceRecoveryOutcome{
							workLost:        true,
							workLostKind:    WorkLostKindWorktreeMissingOperatorConfirmed,
							workLostSummary: fmt.Sprintf("local_crash_recovery (workspace=%s): local worktree %q missing on --skip-snapshot: %v", wsID, rootPath, merr),
						}
					} else {
						return false, "", fmt.Errorf("local_crash_recovery (workspace=%s): transient worktree access error for %q on --skip-snapshot: %w", wsID, rootPath, merr)
					}
				} else {
					if env.RootDev == 0 {
						if dev, ok := o.statPathDev(rootPath); ok && dev > 0 {
							backfillRootDev = dev
						}
					}
					outcome = localWorkspaceRecoveryOutcome{
						snapshotSkipped: true,
						skipReason:      "operator --skip-snapshot",
					}
				}
			} else {
				outcome = o.recoverLocalWorkspaceOnCrash(agentCtx, fence, detail, env)
				if outcome.transientErr != nil {
					if isLeaseOrFenceErr(outcome.transientErr) {
						o.checkLeaseLostForFence(fence, outcome.transientErr)
					}
					// NEVER record durable work_lost on ErrLeaseLost, ErrStaleFence,
					// context.Canceled, context.DeadlineExceeded, or transient OS/attach errors.
					return false, "", outcome.transientErr
				}
				// Require the EXACT SAME deterministic unsupported-layout reason on 2 consecutive
				// attempts (at least one backoff apart) before committing snapshot-skipped recovery,
				// so a transient socket/FIFO left by a dying orphaned harness still gets a real snapshot.
				if outcome.snapshotSkipped && (confirmedDetReason == "" || confirmedDetReason != outcome.skipReason) {
					return false, outcome.skipReason, nil
				}
				if !outcome.workLost && env.RootDev == 0 && rootPath != "" {
					if dev, ok := o.statPathDev(rootPath); ok && dev > 0 {
						backfillRootDev = dev
					}
				}
			}
		} else if wsID != "" && priorSnapID != "" {
			if rehyd, ok := o.cfg.WorkspaceStore.(workspaceRehydrator); ok {
				unlockWS := o.acquireLocalWorkspaceLock(wsID)
				_ = rehyd.RehydrateWorkspace(wsID)
				unlockWS()
			}
		}
	}

	// Defense-in-depth: if the agent became live in-process while snapshotting, return a
	// retryable error instead of silently clobbering state or clearing awake.
	if o.isLocalAgentLiveInProcess(agt.ID) {
		cleanupNewWSOnce()
		return false, "", fmt.Errorf("agent %q became live in-process before crash recovery commit", agt.ID)
	}

	req := store.ReconcileLocalAgentStartupReq{
		AgentID:        agt.ID,
		EnvID:          envID,
		ActorPrincipal: strings.TrimSpace(actorPrincipal),
		RootDev:        backfillRootDev,
	}
	if wasMidTurn {
		req.InterruptedReason = localCrashInterruptedReason
		req.RecoverySnapshotID = outcome.snapshotID
		if outcome.workLost {
			req.WorkLost = true
			req.WorkLostKind = resolveLocalRecoveryWorkLostKind(outcome)
			req.WorkLostSummary = outcome.workLostSummary
			req.EventKind = "work_lost"
			req.EventSummary = outcome.workLostSummary
		} else if outcome.snapshotSkipped {
			req.EventKind = "crash_recovered"
			staleNote := ""
			if priorSnapID != "" {
				staleNote = fmt.Sprintf("; prior snapshot baseline %s may be stale", priorSnapID)
			}
			if skipSnapshot {
				req.EventSummary = fmt.Sprintf("crash_recovered (snapshot skipped: %s%s)", outcome.skipReason, staleNote)
			} else {
				req.EventSummary = fmt.Sprintf("crash_recovered (snapshot skipped: unsupported layout: %s%s)", outcome.skipReason, staleNote)
			}
		} else {
			req.EventKind = "crash_recovered"
			if outcome.snapshotID != "" {
				req.EventSummary = fmt.Sprintf("daemon restarted mid-turn; recovered local agent and captured verified snapshot %s", outcome.snapshotID)
			} else {
				req.EventSummary = "daemon restarted mid-turn; recovered local agent to sleeping"
			}
		}
	}

	if o.testLocalReconcileStoreErrHook != nil {
		if herr := o.testLocalReconcileStoreErrHook(agt.ID); herr != nil {
			o.checkLeaseLostForFence(fence, herr)
			cleanupNewWSOnce()
			return false, "", fmt.Errorf("reconcile local agent %q on startup: %w", agt.ID, herr)
		}
	}

	// Capture a FRESH timestamp right before the fenced DB commit (never reuse a stale
	// timestamp captured prior to slow snapshot I/O!).
	commitNow := o.now()
	recRes, rerr := o.cfg.Store.ReconcileLocalAgentOnStartup(fence, req, commitNow)
	if rerr != nil {
		o.checkLeaseLostForFence(fence, rerr)
		cleanupNewWSOnce()
		return false, "", fmt.Errorf("reconcile local agent %q on startup: %w", agt.ID, rerr)
	}

	// If the agent was concurrently retired (or held) before our atomic commit ran, DO NOT
	// emit PhaseSleeping, recreate deleted event channels, call clearAwake, or leave behind
	// any newly created Zone 1 private store/manifest.
	if recRes.Skipped {
		cleanupNewWSOnce()
		return false, "", nil
	}

	if outcome.snapshotID != "" && len(recRes.InterruptedTaskIDs) > 0 {
		firstTaskID := recRes.InterruptedTaskIDs[0]
		prompt := ""
		sessID := agt.ActiveSessionID
		nativeSID := ""
		if tk, terr := o.cfg.Store.GetTask(firstTaskID); terr == nil {
			prompt = tk.Prompt
			if strings.TrimSpace(tk.SessionID) != "" {
				sessID = tk.SessionID
			}
		}
		if activeSess, ok, _ := o.cfg.Store.GetActiveAgentSession(agt.ID); ok {
			if sessID == "" {
				sessID = activeSess.ID
			}
			nativeSID = activeSess.NativeSessionID
		}
		_, _ = o.cfg.Store.RecordTurnCheckpoint(fence, store.TurnCheckpoint{
			AgentID:         agt.ID,
			SessionID:       sessID,
			NativeSessionID: nativeSID,
			TaskID:          firstTaskID,
			Prompt:          prompt,
			SnapshotID:      outcome.snapshotID,
			WorkspaceID:     wsID,
		}, commitNow)
	}

	if !o.isLocalAgentLiveInProcess(agt.ID) {
		o.clearAwake(agt.ID)
	}
	o.notifySessionEnded(agt.ActiveSessionID)
	phaseMsg := "recovered local agent to sleeping after daemon restart"
	if outcome.workLost {
		phaseMsg = outcome.workLostSummary
		fmt.Fprintf(os.Stderr, "yoke: WARNING: local agent %s crash recovery work_lost: %s\n", agt.ID, outcome.workLostSummary)
	} else if outcome.snapshotSkipped {
		phaseMsg = req.EventSummary
	}
	o.emitLifecyclePhase(agt.ID, PhaseSleeping, phaseMsg, store.AgentStateSleeping, "", outcome.snapshotID)

	if o.cfg.EventSink != nil && wasMidTurn {
		evType := "local.reconcile_recovered"
		payload := map[string]any{
			"workspace_id":         wsID,
			"recovery_snapshot_id": outcome.snapshotID,
			"interrupted_tasks":    recRes.InterruptedTaskIDs,
		}
		if outcome.snapshotSkipped {
			payload["snapshot_skipped"] = true
			payload["skip_reason"] = outcome.skipReason
		}
		if outcome.workLost {
			evType = "local.reconcile_work_lost"
			payload["work_lost"] = true
			payload["work_lost_kind"] = req.WorkLostKind
			payload["reason"] = outcome.workLostSummary
		}
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     commitNow,
			Layer:         adapter.LayerWorkspace,
			Type:          evType,
			AgentID:       agt.ID,
			SessionID:     agt.ActiveSessionID,
			Harness:       agt.Harness,
			Trusted:       true,
			Payload:       payload,
		})
	}
	return recRes.Transitioned || len(recRes.InterruptedTaskIDs) > 0, "", nil
}

// recoverLocalWorkspaceOnCrash rehydrates a crash-left local agent's persisted workspace
// in Zone 1's WorkspaceStore and captures a cryptographically verified recovery snapshot
// preserving all uncommitted working-tree edits written before the daemon crashed.
//
// Invariants:
//   - Fence/lease errors (store.ErrLeaseLost, workspace.ErrStaleFence) are checked FIRST and
//     NEVER record durable work_lost; they return transientErr to abort the pass immediately.
//   - work_lost is recorded ONLY when the worktree itself is definitively gone/replaced
//     (ENOENT/ENOTDIR or non-dir AND parent directory exists and is readable, or empty
//     root_path with a prior snapshot). Transient OS errors (EACCES, EMFILE, ENFILE, EIO,
//     ESTALE, ETIMEDOUT, or missing/unreadable parent dir) return transientErr -> retry/stall.
//   - Deterministic unsupported local layouts (workspace.ErrUnsafeRestore such as in-tree
//     .venv escaping symlinks, initialized submodules with nested .git, or FIFOs/sockets)
//     mirror normal-turn ensureLocalWorkspaceAttached: recovery finishes cleanly WITHOUT a
//     snapshot (snapshotSkipped=true, workLost=false) rather than stalling forever.
//   - On an intact, readable worktree with a supported git layout, recovery attempts:
//     persisted rehydrate -> tree-only HEAD^{tree} attach -> plain Materialize attach fallback
//     (note: plain Materialize preserves all crash-left working-tree file contents intact on
//     disk and inside the Zone 1 snapshot while folding them into the new baseline, so the
//     immediate post-recovery diff against that new baseline is empty). If even plain
//     Materialize fails with a non-layout error, it returns transientErr -> backoff ->
//     crash_recovery_stalled (worktree untouched), NEVER work_lost.
func (o *Orchestrator) recoverLocalWorkspaceOnCrash(
	ctx context.Context,
	fence store.LeaderFence,
	detail store.AgentDetail,
	env store.Environment,
) localWorkspaceRecoveryOutcome {
	if o.cfg.WorkspaceStore == nil {
		return localWorkspaceRecoveryOutcome{}
	}
	wsID := strings.TrimSpace(env.WorkspaceID)
	if wsID == "" {
		return localWorkspaceRecoveryOutcome{}
	}
	rootPath := strings.TrimSpace(env.RootPath)
	hasPriorSnapshot := strings.TrimSpace(env.LastSnapshotID) != ""

	// 1. Check whether the worktree itself exists and is readable on disk.
	//    ONLY a definitively missing/non-dir worktree whose nearest existing readable ancestor
	//    matches the recorded st_dev may record automatic work_lost.
	if rootPath == "" {
		if hasPriorSnapshot {
			return localWorkspaceRecoveryOutcome{
				workLost:        true,
				workLostKind:    WorkLostKindWorktreeMissing,
				workLostSummary: fmt.Sprintf("local_crash_recovery (workspace=%s): local workspace has empty root_path", wsID),
			}
		}
		return localWorkspaceRecoveryOutcome{}
	}
	recordedDev := env.RootDev
	if recordedDev == 0 {
		if dr, ok := o.cfg.WorkspaceStore.(manifestWorktreeDevReader); ok {
			recordedDev = dr.ReadManifestWorktreeDev(wsID)
		}
	}
	if isWorkLost, werr := classifyWorktreeAccessWithDev(rootPath, recordedDev, o.statPathDev); werr != nil {
		if isWorkLost {
			return localWorkspaceRecoveryOutcome{
				workLost:        true,
				workLostKind:    WorkLostKindWorktreeMissing,
				workLostSummary: fmt.Sprintf("local_crash_recovery (workspace=%s): local worktree %q unavailable: %v", wsID, rootPath, werr),
			}
		}
		return localWorkspaceRecoveryOutcome{
			transientErr: fmt.Errorf("local_crash_recovery (workspace=%s): transient worktree access error for %q: %w", wsID, rootPath, werr),
		}
	}

	materializeReq := workspace.MaterializeReq{
		WorkspaceID:    wsID,
		EnvID:          env.ID,
		RepoPath:       rootPath,
		WorktreePath:   rootPath,
		AttachExisting: true,
		Policy:         buildWorkspacePathPolicy(detail.Mount),
		SpecHash:       strings.TrimSpace(detail.Agent.SpecPin),
		Fence:          workspace.FromLeaderFence(fence),
		// Local workspaces attach the operator checkout, so only explicitly declared
		// execution.snapshot.ignore entries apply (built-in defaults are remote-only).
		SnapshotIgnore: o.executionSpecFor(detail.Agent).Snapshot.Ignore,
	}

	verifySnap := func(snapID string) error {
		if v, ok := o.cfg.WorkspaceStore.(snapshotVerifier); ok {
			if verr := v.VerifySnapshot(ctx, wsID, snapID); verr != nil {
				return fmt.Errorf("verify recovery snapshot %q: %w", snapID, verr)
			}
		}
		return nil
	}

	captureAndVerify := func() (string, error) {
		if o.testLocalRecoverySnapshotHook != nil {
			if herr := o.testLocalRecoverySnapshotHook(ctx, detail.Agent.ID, wsID); herr != nil {
				return "", herr
			}
		}
		unlockWS := o.acquireLocalWorkspaceLock(wsID)
		defer unlockWS()
		snap, serr := o.cfg.WorkspaceStore.Snapshot(ctx, workspace.SnapshotReq{
			WorkspaceID: wsID,
			Fence:       workspace.FromLeaderFence(fence),
		})
		if serr != nil {
			return "", serr
		}
		if verr := verifySnap(snap.SnapshotID); verr != nil {
			return "", verr
		}
		return snap.SnapshotID, nil
	}

	rehydrate := func() error {
		unlockWS := o.acquireLocalWorkspaceLock(wsID)
		defer unlockWS()
		if rehyd, ok := o.cfg.WorkspaceStore.(workspaceRehydrator); ok {
			return rehyd.RehydrateWorkspace(wsID)
		}
		if checker, ok := o.cfg.WorkspaceStore.(workspaceExistenceChecker); ok && checker.HasWorkspace(wsID) {
			return nil
		}
		return fmt.Errorf("%w: %w: %q", workspace.ErrWorkspaceNotFound, workspace.ErrManifestNotFound, wsID)
	}

	attachLegacyFromHEAD := func() (string, string, error) {
		if o.testLocalRecoverySnapshotHook != nil {
			if herr := o.testLocalRecoverySnapshotHook(ctx, detail.Agent.ID, wsID); herr != nil {
				return "", "", herr
			}
		}
		lm, ok := o.cfg.WorkspaceStore.(legacyHEADMaterializer)
		if !ok {
			return "", "", fmt.Errorf("workspace store does not support legacy HEAD attach")
		}
		unlockWS := o.acquireLocalWorkspaceLock(wsID)
		defer unlockWS()
		mh, recSnap, merr := lm.MaterializeLegacyFromHEAD(ctx, materializeReq)
		if merr != nil {
			return "", "", merr
		}
		snapID := strings.TrimSpace(recSnap.SnapshotID)
		if snapID == "" {
			return "", mh.PrivateGitDir, fmt.Errorf("legacy attach returned empty snapshot_id")
		}
		if verr := verifySnap(snapID); verr != nil {
			return "", mh.PrivateGitDir, verr
		}
		return snapID, mh.PrivateGitDir, nil
	}

	attachPlainMaterialize := func() (string, string, error) {
		// Note: plain Materialize preserves all crash-left working-tree contents intact on
		// disk and in the Zone 1 snapshot, folding them into the new baseline snapshot (so
		// immediate post-recovery Diff against that baseline is empty).
		unlockWS := o.acquireLocalWorkspaceLock(wsID)
		defer unlockWS()
		mh, merr := o.cfg.WorkspaceStore.Materialize(ctx, materializeReq)
		if merr != nil {
			return "", "", merr
		}
		snapID := strings.TrimSpace(mh.BaseSnapshotID)
		if snapID == "" {
			return "", mh.PrivateGitDir, fmt.Errorf("plain materialize attach returned empty snapshot_id")
		}
		if verr := verifySnap(snapID); verr != nil {
			return "", mh.PrivateGitDir, verr
		}
		return snapID, mh.PrivateGitDir, nil
	}

	// 2. Try persisted manifest rehydration + verified recovery snapshot first.
	rerr := rehydrate()
	if rerr == nil {
		snapID, serr := captureAndVerify()
		if serr == nil {
			return localWorkspaceRecoveryOutcome{snapshotID: snapID}
		}
		if isLeaseOrFenceErr(serr) || isTransientRecoveryCtxErr(ctx, serr) {
			return localWorkspaceRecoveryOutcome{transientErr: serr}
		}
		if isDeterministicUnsupportedLayoutErr(serr) {
			return localWorkspaceRecoveryOutcome{snapshotSkipped: true, skipReason: serr.Error()}
		}
		// Intact, readable worktree: NEVER record work_lost on transient snapshot failure.
		return localWorkspaceRecoveryOutcome{transientErr: serr}
	}
	if isLeaseOrFenceErr(rerr) || isTransientRecoveryCtxErr(ctx, rerr) {
		return localWorkspaceRecoveryOutcome{transientErr: rerr}
	}

	// 3. No usable persisted manifest on disk (legacy pre-manifest upgrade, missing private
	//    store, or corrupt manifest), while the worktree itself IS intact and readable.
	if !hasPriorSnapshot && errors.Is(rerr, workspace.ErrManifestNotFound) {
		if verr := validateGitRepo(ctx, rootPath); verr != nil {
			if isLeaseOrFenceErr(verr) || isTransientRecoveryCtxErr(ctx, verr) {
				return localWorkspaceRecoveryOutcome{transientErr: verr}
			}
			// Plain non-git scratch directory with no prior snapshot: skip snapshot cleanly.
			return localWorkspaceRecoveryOutcome{}
		}
	}

	// 3a. Try tree-only HEAD^{tree} attach (preserves uncommitted diff against HEAD).
	snapID, privDir, aerr := attachLegacyFromHEAD()
	if aerr == nil {
		return localWorkspaceRecoveryOutcome{snapshotID: snapID, createdWorkspace: true, createdPrivateGitDir: privDir}
	}
	if isLeaseOrFenceErr(aerr) || isTransientRecoveryCtxErr(ctx, aerr) {
		return localWorkspaceRecoveryOutcome{transientErr: aerr}
	}
	if isDeterministicUnsupportedLayoutErr(aerr) {
		return localWorkspaceRecoveryOutcome{snapshotSkipped: true, skipReason: aerr.Error()}
	}

	// 3b. Fallback on an intact worktree: plain Materialize attach (never false work_lost!).
	snapID, privDir, merr := attachPlainMaterialize()
	if merr == nil {
		return localWorkspaceRecoveryOutcome{snapshotID: snapID, createdWorkspace: true, createdPrivateGitDir: privDir}
	}
	if isLeaseOrFenceErr(merr) || isTransientRecoveryCtxErr(ctx, merr) {
		return localWorkspaceRecoveryOutcome{transientErr: merr}
	}
	if isDeterministicUnsupportedLayoutErr(merr) {
		return localWorkspaceRecoveryOutcome{snapshotSkipped: true, skipReason: merr.Error()}
	}

	// 3c. Even plain Materialize failed on an intact, readable worktree: treat as retryable
	//     -> exponential backoff -> crash_recovery_stalled (worktree untouched, NEVER work_lost!).
	return localWorkspaceRecoveryOutcome{
		transientErr: fmt.Errorf(
			"local_crash_recovery (workspace=%s): intact worktree %q attach failed (legacy=%v; fallback=%w)",
			wsID, rootPath, aerr, merr,
		),
	}
}
