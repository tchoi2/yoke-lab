package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

var (
	// ErrUnenforcedDeniedPaths is returned fail-closed when spawning or waking a remote agent
	// whose compiled policy contains denied_paths on a driver that does not advertise
	// capabilities.path_policy="enforced" and does not opt in via allow_unenforced_denied_paths.
	ErrUnenforcedDeniedPaths = errors.New("remote driver path_policy does not enforce denied_paths")

	// ErrRemoteDriverNotFound is returned when a requested remote sandbox driver name is not registered.
	ErrRemoteDriverNotFound = errors.New("remote sandbox driver not found")

	// ErrGitRepoRequired is returned fail-closed when remote placement work_dir is not a git repository.
	ErrGitRepoRequired = errors.New("remote placement requires a git repository")

	// ErrInvalidRepoRef is returned fail-closed when a remote spawn request supplies an invalid repo_ref.
	ErrInvalidRepoRef = errors.New("invalid repo_ref")

	// ErrRemoteReapPending indicates a remote agent's previous sandbox awaits asynchronous
	// teardown by ProcessPendingRemoteReapsOnce; pre-turn wake retries waiting on reap_pending
	// do not burn the agent's MaxRescheduleAttempts budget.
	ErrRemoteReapPending = errors.New("remote sandbox awaits pending reap")

	// ErrEgressPolicyMismatch is returned fail-closed when a live remote sandbox's
	// observed egress policy posture does not match its configured egress profile.
	ErrEgressPolicyMismatch = errors.New("remote sandbox egress policy mismatch")
)

// RemoteDriverConfig registers a named out-of-process remote sandbox provider with Orchestrator.
type RemoteDriverConfig struct {
	Name                       string
	Provider                   *remote.Provider
	MinIsolation               string
	DefaultEgressProfile       string
	AllowUnenforcedDeniedPaths bool
	AllowLoopbackReplay        bool
	RemoteClaudeBinary         string
	DefaultClaudeVersion       string
	RemoteOpencodeBinary       string
	DefaultOpencodeVersion     string
	RemoteAgyBinary            string
	DefaultAgyVersion          string
	AgyInstallURL              string
	AgyInstallSHA512           string
	AgyGatewayURL              string
	AgyGatewayWireProtocol     string
	AgyGatewayModels           []string
	// ProcOpener optionally overrides the proc.spawn opener (used in custom tests).
	ProcOpener adapter.RemoteProcOpener
	// SleepTiers optionally narrows Config.SleepTiers for this driver; empty
	// means the global list.
	SleepTiers []string
}

// DriverStatus summarizes the lazy connection state, error detail, and advertised
// capabilities of one configured remote sandbox driver (for /v1/status and diagnostics).
type DriverStatus struct {
	Name         string                      `json:"name"`
	State        string                      `json:"state"` // "unconnected" | "ok" | "error"
	MinIsolation string                      `json:"min_isolation,omitempty"`
	MaxIsolation string                      `json:"max_isolation,omitempty"`
	Error        string                      `json:"error,omitempty"`
	Capabilities *sandboxdriver.Capabilities `json:"capabilities,omitempty"`
}

// PromoteWorkspaceReq configures promoting a remote agent's verified Zone 1 snapshot
// back to the host git repository through the Layer 4 pre-promote diff gate.
type PromoteWorkspaceReq struct {
	TargetRef          string                 `json:"target_ref,omitempty"`
	Format             workspace.ExportFormat `json:"format,omitempty"` // default "branch"
	BundlePath         string                 `json:"bundle_path,omitempty"`
	CommitMessage      string                 `json:"commit_message,omitempty"`
	AuthorName         string                 `json:"author_name,omitempty"`
	AuthorEmail        string                 `json:"author_email,omitempty"`
	AllowHarnessConfig bool                   `json:"allow_harness_config,omitempty"`
}

type remoteDriverEntry struct {
	name string
	cfg  RemoteDriverConfig

	mu          sync.Mutex
	state       string // "unconnected" | "ok" | "error"
	unavailable bool
	lastErr     string
	handshake   *sandboxdriver.HandshakeResp
	watching    bool
	unsubState  func()
	stopWatchCh chan struct{}
}

// liveRemoteSandbox fields are strictly guarded by o.mu after insertion into o.remoteSandboxes.
type liveRemoteSandbox struct {
	driverName                  string
	envID                       string
	workspaceID                 string
	sandboxID                   string
	remoteRef                   string
	exec                        *executor.RemoteExecutor
	hydrated                    bool
	suspended                   bool
	lastSnapshotID              string
	isRemoteModeB               bool
	harness                     string
	egressProfile               string
	gatewayCAPath               string
	harnessHomeDir              string
	remoteHarnessBin            string
	remoteHarnessBinSHA256      string
	remoteHarnessVersion        string
	remoteHarnessBinStatCache   []byte // Zone 1 in-memory per-file stat-cache (never stored on sandbox disk)
	remoteOpencodeSchemaSHA256  string
	remoteManagedSettingsSHA256 string
	remoteWorkDir               string
	priorPolicies               []remotePolicyPosture
	recycleRequired             bool
	recycleReason               string
	// wakeNotice is the one-shot context notice delivered on the first turn after this
	// sandbox was recreated from a workspace snapshot (guarded by Orchestrator.mu).
	wakeNotice string
	// wakeNoticeMeta is the structured form of wakeNotice (tier, snapshot_restored, ...).
	wakeNoticeMeta adapter.NoticeMeta
	// wakeNoticeID makes recording the delivered notice idempotent across a retried dispatch.
	wakeNoticeID string
}

type remoteReapBackoff struct {
	attempts    int
	nextRetryAt time.Time
}

type lostSandboxRecord struct {
	detail    string
	uncertain bool
}

type creatingSandboxRef struct {
	sandboxID string
	remoteRef string
}

// agentMutex is a per-agent lock supporting both blocking Lock() and context-aware LockContext().
type agentMutex struct {
	ch chan struct{}
}

func newAgentMutex() *agentMutex {
	ch := make(chan struct{}, 1)
	ch <- struct{}{}
	return &agentMutex{ch: ch}
}

func (m *agentMutex) Lock()   { <-m.ch }
func (m *agentMutex) Unlock() { m.ch <- struct{}{} }

func (m *agentMutex) LockContext(ctx context.Context) error {
	if ctx == nil {
		m.Lock()
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-m.ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (o *Orchestrator) initRemoteDrivers() {
	o.remoteDrivers = make(map[string]*remoteDriverEntry, len(o.cfg.RemoteDrivers))
	o.remoteSandboxes = make(map[string]*liveRemoteSandbox)
	o.sandboxToAgent = make(map[string]string)
	o.bundleExecutors = make(map[string]executor.WorkspaceExecutor)
	o.deliberateReap = make(map[string]string)
	o.lostSandboxes = make(map[string]lostSandboxRecord)
	o.creatingRemote = make(map[string]struct{})
	o.creatingSandboxRefs = make(map[string]creatingSandboxRef)
	o.reapBackoff = make(map[string]remoteReapBackoff)
	o.agentReconcileLocks = make(map[string]*agentMutex)
	o.snapshotCoords = make(map[string]*remoteSnapshotCoord)

	for _, dc := range o.cfg.RemoteDrivers {
		name := strings.TrimSpace(dc.Name)
		if name == "" || dc.Provider == nil {
			continue
		}
		if strings.TrimSpace(dc.MinIsolation) == "" {
			dc.MinIsolation = "I3"
		}
		o.remoteDrivers[name] = &remoteDriverEntry{
			name:  name,
			cfg:   dc,
			state: "unconnected",
		}
	}
	if o.cfg.BundleStore != nil {
		o.cfg.BundleStore.SetExecutorFactory(o.resolveBundleExecutor)
	}
}

func (o *Orchestrator) stopRemoteDrivers() {
	for _, entry := range o.remoteDrivers {
		entry.mu.Lock()
		unsub := entry.unsubState
		stopCh := entry.stopWatchCh
		entry.unsubState = nil
		entry.stopWatchCh = nil
		entry.watching = false
		entry.mu.Unlock()
		if unsub != nil {
			unsub()
		}
		if stopCh != nil {
			close(stopCh)
		}
	}
	o.remoteWatchWG.Wait()
}

const (
	// shutdownRemoteSandboxConcurrency bounds concurrent per-agent shutdown work
	// (quiesce + post-quiesce snapshot + destroy/detach) so many live Mode B agents
	// do not serialize at up to 10s each and hit supervisor stop timeouts (F1).
	shutdownRemoteSandboxConcurrency = 4
	shutdownRemoteSandboxTimeout     = 10 * time.Second
)

type shutdownLiveSnap struct {
	agentID       string
	driverName    string
	envID         string
	workspaceID   string
	sandboxID     string
	remoteRef     string
	isRemoteModeB bool
}

// shutdownRemoteSandboxes runs during Orchestrator.Stop() AFTER in-flight turns exit
// and BEFORE remote providers are closed or leadership is released. It attempts a
// best-effort Zone 1 snapshot for every live remote sandbox in bounded parallel
// (max shutdownRemoteSandboxConcurrency at a time, each with its own 10s context
// derived from leaderCtx); verified sandboxes are destroyed cleanly, while degraded
// or unsnapshotted sandboxes are detached from their Provider (never blindly destroyed)
// with an explicit loud warning + C6 event.
func (o *Orchestrator) shutdownRemoteSandboxes(leaderCtx context.Context) {
	o.mu.Lock()
	if len(o.remoteSandboxes) == 0 {
		o.mu.Unlock()
		return
	}
	lives := make([]shutdownLiveSnap, 0, len(o.remoteSandboxes))
	for aid, lr := range o.remoteSandboxes {
		if lr == nil {
			continue
		}
		lives = append(lives, shutdownLiveSnap{
			agentID:       aid,
			driverName:    lr.driverName,
			envID:         lr.envID,
			workspaceID:   lr.workspaceID,
			sandboxID:     lr.sandboxID,
			remoteRef:     lr.remoteRef,
			isRemoteModeB: lr.isRemoteModeB,
		})
	}
	o.mu.Unlock()

	if leaderCtx == nil {
		leaderCtx = context.Background()
	}
	fence, hasFence := o.leader.Fence()
	now := o.now()

	sem := make(chan struct{}, shutdownRemoteSandboxConcurrency)
	var wg sync.WaitGroup
	for _, ls := range lives {
		ls := ls
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			o.shutdownOneRemoteSandbox(leaderCtx, fence, hasFence, now, ls)
		}()
	}
	wg.Wait()
}

func (o *Orchestrator) shutdownOneRemoteSandbox(
	leaderCtx context.Context,
	fence store.LeaderFence,
	hasFence bool,
	now time.Time,
	ls shutdownLiveSnap,
) {
	// R2-B1 / F1: Give each agent its own bounded 10s shutdown timeout derived from
	// leaderCtx so leadership cancellation aborts promptly while each agent still has
	// an independent timeout budget.
	agentCtx, agentCancel := context.WithTimeout(leaderCtx, shutdownRemoteSandboxTimeout)
	defer agentCancel()

	entry := o.remoteDrivers[ls.driverName]
	env, isRemote, _ := o.agentRemoteEnv(ls.agentID)
	isModeB := ls.isRemoteModeB
	if !isModeB {
		mb, merr := o.isAgentRemoteModeB(ls.agentID)
		if merr != nil || mb {
			// Fail closed on shutdown lookup error: require Mode B post-quiesce snapshot.
			isModeB = true
		}
	}

	var (
		pollEv  remote.StateEvent
		pollErr error
	)
	if entry == nil || entry.cfg.Provider == nil {
		pollErr = fmt.Errorf("remote driver %q unavailable on shutdown: %w", ls.driverName, ErrRemoteDriverNotFound)
	} else {
		pollEv, pollErr = entry.cfg.Provider.PollStatus(agentCtx, ls.sandboxID)
	}

	snapshotVerified := isRemote && o.verifyRemoteAgentSnapshots(agentCtx, ls.agentID, env)
	untrustedSleep := isRemote && o.envHasUntrustedSleepMarker(env)

	// If the sandbox is running, attempt a best-effort Zone 1 snapshot before applying
	// decideDisposition so both degraded and healthy sandboxes preserve latest state.
	// Never snapshot a sandbox whose environment carries the untrusted sleep marker;
	// no work is lost because the I1 verified snapshot was taken before suspend.
	var (
		snapErr          error
		sleepErr         error
		freshModeBSnapOK bool
	)
	preSeq := o.captureMutationSeq(ls.agentID)
	if !untrustedSleep && pollErr == nil && pollEv.State == sandboxdriver.StateRunning && isRemote {
		if isModeB {
			// R2-B1 (#52): In remote Mode B the harness stays alive between turns,
			// so background Bash/hooks can write after the last turn-boundary
			// snapshot. Quiesce the harness first, then require a fresh verified
			// fenced post-quiesce snapshot before allowing destroy; if there is no
			// leader fence or the snapshot fails, preserve the sandbox (never plain Destroy!).
			if agt, gerr := o.cfg.Store.GetAgent(ls.agentID); gerr == nil {
				if adp, aerr := o.cfg.Driver.AdapterFor(agt.Harness); aerr == nil {
					sleepErr = o.quiesceAdapterBeforeSnapshot(agentCtx, adp, ls.agentID, "shutdown", ls.sandboxID)
				}
			}
			o.clearAwake(ls.agentID)
			if !hasFence {
				snapErr = errors.New("shutdown has no leader fence for Mode B post-quiesce snapshot")
			} else if o.cfg.BundleStore == nil {
				snapErr = errors.New("BundleStore not configured for Mode B post-quiesce snapshot")
			} else if _, serr := o.snapshotModeBPostQuiesce(agentCtx, fence, ls.agentID, env, "shutdown", sleepErr); serr == nil {
				o.clearPendingIfCovered(fence, ls.agentID, env.ID, preSeq)
				if refreshed, rerr := o.cfg.Store.GetAgentEnvironment(ls.agentID); rerr == nil {
					env = refreshed
				}
				snapshotVerified = o.verifyRemoteAgentSnapshots(agentCtx, ls.agentID, env)
				freshModeBSnapOK = snapshotVerified
				if !freshModeBSnapOK {
					snapErr = errors.New("Mode B post-quiesce snapshot verification failed")
				}
			} else {
				snapErr = serr
			}
		} else if hasFence && o.cfg.BundleStore != nil {
			if _, serr := o.snapshotRemoteTurnBoundary(agentCtx, fence, ls.agentID, env); serr == nil {
				// R4: clear snapshot_pending=0 strictly through pendingDBMu ONLY if no newer
				// exec/mutation arrived during the shutdown snapshot!
				o.clearPendingIfCovered(fence, ls.agentID, env.ID, preSeq)
				if refreshed, rerr := o.cfg.Store.GetAgentEnvironment(ls.agentID); rerr == nil {
					env = refreshed
				}
				snapshotVerified = o.verifyRemoteAgentSnapshots(agentCtx, ls.agentID, env)
			} else {
				snapErr = serr
			}
		}
	}

	disp := decideDisposition(env, pollEv, pollErr, snapshotVerified)
	if untrustedSleep {
		// Never snapshot or keep alive a sandbox carrying the untrusted sleep marker.
		// Force plain destroy unless the sandbox is unreachable on poll.
		o.clearAwake(ls.agentID)
		if pollErr == nil || isTypedSandboxNotFound(pollErr) {
			disp = dispositionDestroy
		} else {
			disp = dispositionReapPending
		}
	} else if isModeB && pollErr == nil && pollEv.State == sandboxdriver.StateRunning && !freshModeBSnapOK {
		// R2-B1: A running Mode B sandbox NEVER takes plain Destroy without a fresh
		// verified post-quiesce snapshot captured in this shutdown pass.
		disp = dispositionKeep
	}

	o.mu.Lock()
	delete(o.sandboxToAgent, ls.driverName+":"+ls.sandboxID)
	delete(o.remoteSandboxes, ls.agentID)
	o.mu.Unlock()
	o.bindBundleExecutor(ls.workspaceID, ls.sandboxID, nil)

	if disp == dispositionDestroy {
		// R6: if the sandbox was already dead/gone (or forced to destroy for an
		// untrusted sleep marker) while snapshot_pending or degraded, explicitly
		// record work_lost (crash_unsnapshotted) before clearing binding!
		recordedWorkLost := false
		if hasFence && isRemote && (env.SnapshotPending || env.State == "degraded") {
			cause := string(pollEv.State)
			if pollErr != nil {
				cause = pollErr.Error()
			}
			if agt, gerr := o.cfg.Store.GetAgent(ls.agentID); gerr == nil {
				o.recordCrashUnsnapshottedIfPending(fence, agt, env, ls.sandboxID, cause, now)
				recordedWorkLost = true
			}
		}
		var destroyErr error
		if !isTypedSandboxNotFound(pollErr) && entry != nil && entry.cfg.Provider != nil {
			destroyErr = entry.cfg.Provider.DestroySandboxWithRef(agentCtx, ls.sandboxID, ls.remoteRef)
		}
		if destroyErr != nil && !isTypedSandboxNotFound(destroyErr) {
			if entry != nil && entry.cfg.Provider != nil {
				entry.cfg.Provider.DetachSandbox(ls.sandboxID)
			}
			if hasFence && isRemote {
				_ = o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, ls.agentID, ls.envID, destroyErr.Error(), now)
			}
			return
		}
		if hasFence {
			if untrustedSleep {
				if !recordedWorkLost {
					if latestEnv, lerr := o.cfg.Store.GetAgentEnvironment(ls.agentID); lerr == nil && (latestEnv.SnapshotPending || latestEnv.State == "degraded") {
						if agt, gerr := o.cfg.Store.GetAgent(ls.agentID); gerr == nil {
							o.recordCrashUnsnapshottedIfPending(fence, agt, latestEnv, ls.sandboxID, "shutdown destroyed sandbox with untrusted sleep marker", now)
						}
					}
				}
				_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, ls.envID, false, now)
			} else {
				// Q1(c): never unconditionally wipe snapshot_pending=1; only clear via
				// clearPendingIfCovered, or record work_lost first if a late mutation arrived!
				if !o.clearPendingIfCovered(fence, ls.agentID, ls.envID, preSeq) {
					if !recordedWorkLost {
						if latestEnv, lerr := o.cfg.Store.GetAgentEnvironment(ls.agentID); lerr == nil && (latestEnv.SnapshotPending || latestEnv.State == "degraded") {
							if agt, gerr := o.cfg.Store.GetAgent(ls.agentID); gerr == nil {
								o.recordCrashUnsnapshottedIfPending(fence, agt, latestEnv, ls.sandboxID, "shutdown destroyed sandbox with uncovered pending mutation", now)
							}
						}
					}
					_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, ls.envID, false, now)
				}
			}
			_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, ls.envID, "", "", "sleeping", "", now)
			if untrustedSleep {
				_ = o.cfg.Store.ClearSleepStateFenced(fence, ls.envID, WakePathRehydrateFallback, now)
			}
			_ = o.cfg.Store.TransitionAgentState(fence, ls.agentID, store.AgentStateSleeping, "", nil, now)
		}
		return
	}

	// Cleanly suspended remote sandboxes with verified snapshots stay suspended
	// across daemon restarts (QS.5): detach from Provider so Provider.Close() does
	// not destroy them, and preserve their binding, tier, and generation untouched.
	if disp == dispositionKeep && pollErr == nil && pollEv.State == sandboxdriver.StateSuspended &&
		!untrustedSleep && snapshotVerified && !env.SnapshotPending && env.State == "suspended" {
		if entry != nil && entry.cfg.Provider != nil {
			entry.cfg.Provider.DetachSandbox(ls.sandboxID)
		}
		return
	}

	// dispositionKeep, dispositionSnapshotThenDestroy (snapshot failed), or dispositionReapPending:
	// NEVER destroy on shutdown! Detach from Provider so Provider.Close() skips sandbox.destroy,
	// preserve sandbox_id/remote_ref in SQLite, and emit an explicit loud warning + C6 event.
	if entry != nil && entry.cfg.Provider != nil {
		entry.cfg.Provider.DetachSandbox(ls.sandboxID)
	}
	reason := "no verified Zone 1 snapshot before shutdown"
	if snapErr != nil {
		reason = snapErr.Error()
	} else if pollErr != nil {
		reason = pollErr.Error()
	} else if env.State == "degraded" && env.LastError != "" {
		reason = env.LastError
	}
	fmt.Fprintf(os.Stderr, "yoke: WARNING: shutdown preserving unsnapshotted/degraded remote sandbox %q (agent=%s ref=%s disp=%s): %s\n",
		ls.sandboxID, ls.agentID, ls.remoteRef, disp, reason)
	if hasFence && isRemote {
		nextState := "degraded"
		if disp == dispositionReapPending && (untrustedSleep || (snapshotVerified && env.State != "degraded" && !env.SnapshotPending && (!isModeB || freshModeBSnapOK))) {
			nextState = "reap_pending"
		}
		_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, ls.envID, ls.sandboxID, ls.remoteRef, nextState, reason, now)
		if !untrustedSleep || env.SnapshotPending || env.State == "degraded" {
			summary := fmt.Sprintf("shutdown_unsnapshotted (sandbox=%s): %s", ls.sandboxID, reason)
			_ = o.cfg.Store.MarkEnvironmentWorkLost(fence, ls.envID, "shutdown_unsnapshotted", summary, now)
		}
	}
	if o.cfg.EventSink != nil {
		payload := map[string]any{
			"driver":       ls.driverName,
			"sandbox_id":   ls.sandboxID,
			"remote_ref":   ls.remoteRef,
			"workspace_id": ls.workspaceID,
			"disposition":  disp.String(),
			"reason":       reason,
		}
		if sleepErr != nil {
			payload["sleep_err"] = sleepErr.Error()
		}
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerWorkspace,
			Type:          "remote.shutdown_unsnapshotted",
			AgentID:       ls.agentID,
			Trusted:       true,
			Payload:       payload,
		})
	}
}

// DriverStatuses returns a deterministic snapshot of all configured remote sandbox drivers
// and their current connection state ("unconnected", "ok", or "error") without performing I/O.
func (o *Orchestrator) DriverStatuses() []DriverStatus {
	names := make([]string, 0, len(o.remoteDrivers))
	for name := range o.remoteDrivers {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]DriverStatus, 0, len(names))
	for _, name := range names {
		entry := o.remoteDrivers[name]
		entry.mu.Lock()
		st := DriverStatus{
			Name:         entry.name,
			State:        entry.state,
			MinIsolation: entry.cfg.MinIsolation,
			Error:        entry.lastErr,
		}
		if entry.handshake != nil {
			caps := entry.handshake.Capabilities
			if caps.GitWorkspace != nil {
				caps.GitWorkspace = sandboxdriver.BoolPtr(*caps.GitWorkspace)
			}
			st.Capabilities = &caps
		}
		entry.mu.Unlock()

		if iso := entry.cfg.Provider.IsolationLevel(); iso != "" && iso != "I0" {
			st.MaxIsolation = iso
		}
		if st.State == "ok" && !entry.cfg.Provider.Healthy() {
			st.State = "error"
			if perr := entry.cfg.Provider.Err(); perr != nil {
				st.Error = perr.Error()
			} else if st.Error == "" {
				st.Error = remote.ErrDriverLost.Error()
			}
		}
		out = append(out, st)
	}
	return out
}

func (o *Orchestrator) ensureDriverConnected(ctx context.Context, entry *remoteDriverEntry) (sandboxdriver.HandshakeResp, error) {
	if entry == nil || entry.cfg.Provider == nil {
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("remote driver not configured: %w", ErrRemoteDriverNotFound)
	}
	wasHealthy := entry.cfg.Provider.Healthy()
	hs, err := entry.cfg.Provider.Connect(ctx)
	if err != nil {
		o.markRemoteDriverUnavailable(entry, err.Error())
		return sandboxdriver.HandshakeResp{}, fmt.Errorf("connect remote driver %q: %w", entry.name, err)
	}

	if runID := strings.TrimSpace(hs.DriverRunID); runID != "" && o.cfg.Store != nil {
		_ = o.cfg.Store.RecordDriverRun(entry.name, runID, hs.DriverRunIDOrigin, o.now())
	}

	entry.mu.Lock()
	hsCopy := hs
	if hsCopy.Capabilities.GitWorkspace != nil {
		hsCopy.Capabilities.GitWorkspace = sandboxdriver.BoolPtr(*hsCopy.Capabilities.GitWorkspace)
	}
	entry.handshake = &hsCopy
	if !entry.unavailable {
		entry.state = "ok"
		entry.lastErr = ""
	}
	entry.mu.Unlock()

	o.ensureDriverWatchAttached(entry)
	if !wasHealthy {
		o.recordRemoteDriverRPCSuccess(entry)
	}
	return hs, nil
}

func (o *Orchestrator) watchDriverState(entry *remoteDriverEntry, ch <-chan remote.StateEvent, stopCh <-chan struct{}) {
	defer o.remoteWatchWG.Done()
	for {
		select {
		case <-stopCh:
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			o.handleRemoteStateEvent(entry, ev)
		}
	}
}

func (o *Orchestrator) handleRemoteStateEvent(entry *remoteDriverEntry, ev remote.StateEvent) {
	if o.sleepNoticeRelevant(ev) {
		o.enqueueSleepNotice(entry, ev)
	}
	if ev.Source == "driver_lost" {
		o.markRemoteDriverUnavailable(entry, firstNonEmpty(ev.Detail, remote.ErrDriverLost.Error()))
		if strings.TrimSpace(ev.SandboxID) == "" {
			return
		}
	}

	switch ev.State {
	case sandboxdriver.StateCrashed, sandboxdriver.StateStopped:
	case sandboxdriver.StateUnknown:
		// Transient poll errors ("unknown" with source != "driver_lost") do NOT confirm
		// sandbox death; keep live tracking intact so ensureRemoteSandboxForTurn can
		// re-query status or capture a verified snapshot without orphaning a live sandbox.
		if ev.Source != "driver_lost" {
			return
		}
	default:
		return
	}

	key := entry.name + ":" + strings.TrimSpace(ev.SandboxID)
	detailMsg := firstNonEmpty(strings.TrimSpace(ev.Detail), fmt.Sprintf("remote sandbox %s transitioned to %s (%s)", ev.SandboxID, ev.State, ev.Source))

	o.mu.Lock()
	agentID, tracked := o.sandboxToAgent[key]
	if !tracked {
		o.mu.Unlock()
		return
	}
	live := o.remoteSandboxes[agentID]
	delete(o.sandboxToAgent, key)
	var liveEnvID, liveSbID, liveRef string
	if live != nil && live.sandboxID == ev.SandboxID {
		liveEnvID = live.envID
		liveSbID = live.sandboxID
		liveRef = live.remoteRef
		delete(o.remoteSandboxes, agentID)
	}
	isUncertain := ev.State == sandboxdriver.StateUnknown || ev.Source == "driver_lost"
	_, inFlight := o.inFlight[agentID]
	if inFlight {
		// Record unexpected mid-turn loss so executeTurn commits a failed/interrupted turn
		// and transitions to sleeping rather than silently leaving the agent stuck active.
		o.lostSandboxes[ev.SandboxID] = lostSandboxRecord{
			detail:    detailMsg,
			uncertain: isUncertain,
		}
	}
	o.mu.Unlock()

	if live == nil {
		return
	}
	now := o.now()

	if !inFlight {
		// Fix #6c: non-leader / standby instances MUST NEVER write unfenced to SQLite;
		// drop local in-memory state only unless this orchestrator holds an active leader fence.
		o.clearAwake(agentID)
		if fence, ok := o.leader.Fence(); ok {
			agt, agtErr := o.cfg.Store.GetAgent(agentID)
			if ev.State == sandboxdriver.StateCrashed || ev.State == sandboxdriver.StateStopped {
				// R6: if a sandbox dies/stops unexpectedly while snapshot_pending=1 or degraded,
				// explicitly record work_lost (crash_unsnapshotted) before clearing its binding!
				if curEnv, isRem, eerr := o.agentRemoteEnv(agentID); eerr == nil && isRem && agtErr == nil {
					if curEnv.SnapshotPending || curEnv.State == "degraded" {
						o.recordCrashUnsnapshottedIfPending(fence, agt, curEnv, ev.SandboxID, detailMsg, now)
						_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, liveEnvID, false, now)
					}
				}
			}
			envState := "sleeping"
			nextSbID := ""
			nextRef := ""
			preserveSuspended := false
			if isUncertain {
				if curEnv, isRem, eerr := o.agentRemoteEnv(agentID); eerr == nil && isRem &&
					curEnv.State == "suspended" && envHasSleepRecord(curEnv) && !curEnv.SnapshotPending && !o.envHasUntrustedSleepMarker(curEnv) {
					// A cleanly suspended sandbox already has an I1 verified snapshot:
					// keep its suspended binding, tier, and generation intact so
					// reconnect/startup reconcile can validate it under QS.5.
					preserveSuspended = true
				} else {
					envState = "degraded"
					if !o.testMutantUnbindOnDriverLost {
						// B1: on driver_lost / StateUnknown the remote sandbox may still be alive
						// with unsnapshotted work. Keep sandbox_id and remote_ref bound on the
						// degraded row so reconcile/reattach (#52 R7) can snapshot before destroying,
						// and so the leftover-sandbox scan never mistakes it for an orphan.
						nextSbID = liveSbID
						nextRef = firstNonEmpty(strings.TrimSpace(liveRef), liveSbID)
					}
				}
			}
			if !preserveSuspended {
				if isUncertain && envState == "degraded" && nextSbID != "" {
					o.degradeEnvBinding(fence, liveEnvID, nextSbID, nextRef, detailMsg, true, now)
				} else {
					_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, liveEnvID, nextSbID, nextRef, envState, detailMsg, now)
				}
			}
			if agtErr == nil && agt.State != store.AgentStateRetired {
				if adp, aerr := o.cfg.Driver.AdapterFor(agt.Harness); aerr == nil {
					sleepCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					_ = adp.Sleep(sleepCtx, agentID)
					cancel()
				}
				_ = o.cfg.Store.TransitionAgentState(fence, agentID, store.AgentStateSleeping, "", nil, now)
			}
		}
	}

	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerLifecycle,
			Type:          "remote.sandbox_lost",
			AgentID:       agentID,
			Trusted:       true,
			Payload: map[string]any{
				"driver":     entry.name,
				"sandbox_id": ev.SandboxID,
				"state":      ev.State,
				"source":     ev.Source,
				"detail":     detailMsg,
			},
		})
	}
}

func (o *Orchestrator) consumeDeliberateReap(sandboxID string) string {
	sbID := strings.TrimSpace(sandboxID)
	if sbID == "" {
		return ""
	}
	o.mu.Lock()
	reason := o.deliberateReap[sbID]
	delete(o.deliberateReap, sbID)
	o.mu.Unlock()
	return reason
}

func (o *Orchestrator) consumeLostSandbox(sandboxID string) (lostSandboxRecord, bool) {
	sbID := strings.TrimSpace(sandboxID)
	if sbID == "" {
		return lostSandboxRecord{}, false
	}
	o.mu.Lock()
	rec, ok := o.lostSandboxes[sbID]
	delete(o.lostSandboxes, sbID)
	o.mu.Unlock()
	return rec, ok
}

// ReconcileRemoteAgentsOnStartup scans persisted remote-placed agents under the active
// leader fence, re-attaches and polls authoritative sandbox status, attempts recovery
// snapshots for alive degraded/unsnapshotted sandboxes, applies decideDisposition, and
// transitions confirmed-gone/cleaned agents to sleeping so a restarted daemon never
// resumes a stale remote_ref without re-attestation or destroys unpersisted work.
func (o *Orchestrator) ReconcileRemoteAgentsOnStartup(ctx context.Context) (int, error) {
	fence, ok := o.leader.Fence()
	if !ok {
		return 0, store.ErrLeaseLost
	}
	return o.reconcileRemoteAgentsWithFence(ctx, fence)
}

func (o *Orchestrator) reconcileRemoteAgentsWithFence(ctx context.Context, fence store.LeaderFence) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	rows, err := o.cfg.Store.ListRemoteAgentsForReconcile()
	if err != nil {
		return 0, fmt.Errorf("list remote agents for startup reconcile: %w", err)
	}
	now := o.now()
	reconciled := 0
	anyPending := false
	for _, row := range rows {
		done, rerr := o.reconcileOneRemoteAgent(ctx, fence, row, now)
		if rerr != nil {
			o.reapPendingDirty.Store(true)
			return reconciled, rerr
		}
		if done {
			reconciled++
		} else {
			anyPending = true
		}
	}
	o.reapPendingDirty.Store(anyPending)
	return reconciled, nil
}

// ProcessPendingRemoteReapsOnce runs the dedicated rate-limited exponential-backoff pass
// for remote environments in state="reap_pending" strictly while holding leadership and ready (Bug D + S1).
func (o *Orchestrator) ProcessPendingRemoteReapsOnce(ctx context.Context) (int, error) {
	if !o.leader.IsReady() {
		return 0, nil
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	rows, err := o.cfg.Store.ListRemoteAgentsForReconcile()
	if err != nil {
		return 0, err
	}
	now := o.now()
	reconciled := 0
	remainingPending := 0
	for _, row := range rows {
		if row.Environment.State != "reap_pending" {
			continue
		}
		o.mu.Lock()
		bo, hasBO := o.reapBackoff[row.Agent.ID]
		_, creating := o.creatingRemote[row.Agent.ID]
		o.mu.Unlock()
		if creating {
			remainingPending++
			continue
		}
		if hasBO && now.Before(bo.nextRetryAt) {
			remainingPending++
			continue
		}

		done, rerr := o.reconcileOneRemoteAgent(ctx, fence, row, now)
		if rerr != nil {
			o.reapPendingDirty.Store(true)
			if o.checkLeaseLost(rerr) {
				return reconciled, rerr
			}
			return reconciled, rerr
		}
		if done {
			o.mu.Lock()
			delete(o.reapBackoff, row.Agent.ID)
			o.mu.Unlock()
			reconciled++
			continue
		}
		remainingPending++
		// Still reap_pending (or kept): record exponential backoff for next retry.
		o.mu.Lock()
		nextAttempts := o.reapBackoff[row.Agent.ID].attempts + 1
		delay := o.cfg.RemoteReapBaseBackoff * time.Duration(1<<min(nextAttempts-1, 10))
		if delay > o.cfg.RemoteReapMaxBackoff || delay <= 0 {
			delay = o.cfg.RemoteReapMaxBackoff
		}
		o.reapBackoff[row.Agent.ID] = remoteReapBackoff{
			attempts:    nextAttempts,
			nextRetryAt: now.Add(delay),
		}
		o.mu.Unlock()
	}
	o.reapPendingDirty.Store(remainingPending > 0)
	return reconciled, nil
}

// agentReconcileLock returns a per-agent mutex serializing leader-acquire reconcile
// and the background reap_pending loop so both can never concurrently double-destroy
// or double-recovery-snapshot the same agent (H2).
func (o *Orchestrator) agentReconcileLock(agentID string) *agentMutex {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.agentReconcileLocks == nil {
		o.agentReconcileLocks = make(map[string]*agentMutex)
	}
	m, ok := o.agentReconcileLocks[agentID]
	if !ok {
		m = newAgentMutex()
		o.agentReconcileLocks[agentID] = m
	}
	return m
}

// isAgentActivelyRunningOrCreating returns true if agentID currently has an in-flight turn,
// an in-flight sandbox creation, or an actively owned live sandbox matching the persisted binding.
// Re-checked before every reconcile destroy or state transition as defense in depth (S1(b)).
func (o *Orchestrator) isAgentActivelyRunningOrCreating(agentID, envSandboxID, envRemoteRef, envState string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, creating := o.creatingRemote[agentID]; creating {
		return true
	}
	if _, inFlight := o.inFlight[agentID]; inFlight {
		return true
	}
	if len(o.activeShells[agentID]) > 0 || o.activeExecs[agentID] > 0 {
		return true
	}
	if live, ok := o.remoteSandboxes[agentID]; ok && live != nil && envState != "reap_pending" {
		if live.sandboxID != "" && (live.sandboxID == envSandboxID || live.sandboxID == envRemoteRef) {
			return true
		}
	}
	return false
}

func (o *Orchestrator) reconcileOneRemoteAgent(
	ctx context.Context,
	fence store.LeaderFence,
	row store.RemoteAgentEnvironment,
	now time.Time,
) (bool, error) {
	// H2: serialize per-agent reconcile & reap_pending processing.
	agentMu := o.agentReconcileLock(row.Agent.ID)
	agentMu.Lock()
	defer agentMu.Unlock()

	// Re-read authoritative agent + environment state after acquiring the per-agent lock
	// so a concurrent pass that already finished reconciling/reaping is never duplicated.
	if fresh, ferr := o.cfg.Store.GetAgentDetail(row.Agent.ID); ferr == nil && fresh.Environment != nil {
		row.Agent = fresh.Agent
		row.Environment = *fresh.Environment
	}

	// Bug D + S1(b): never race with an in-flight turn, in-flight sandbox creation, or actively owned live sandbox.
	if o.isAgentActivelyRunningOrCreating(row.Agent.ID, row.Environment.SandboxID, row.Environment.RemoteRef, row.Environment.State) {
		return false, nil
	}

	// If another serialized pass already finished reconciling this row, nothing left to do.
	if row.Agent.State == store.AgentStateRetired && row.Environment.State != "reap_pending" {
		return false, nil
	}
	if row.Agent.State == store.AgentStateSleeping &&
		strings.TrimSpace(row.Environment.SandboxID) == "" &&
		strings.TrimSpace(row.Environment.RemoteRef) == "" &&
		row.Environment.State != "reap_pending" {
		return false, nil
	}

	// N1(b) + S1(b): helper to transition a crash-left active/idle_warm/rescheduling agent row to
	// sleeping after a Keep or failed-recovery-snapshot disposition so it can wake cleanly.
	transitionCrashLeftActiveToSleeping := func() error {
		if o.isAgentActivelyRunningOrCreating(row.Agent.ID, row.Environment.SandboxID, row.Environment.RemoteRef, row.Environment.State) {
			return nil
		}
		if row.Agent.State == store.AgentStateActive ||
			row.Agent.State == store.AgentStateIdleWarm ||
			row.Agent.State == store.AgentStateRescheduling {
			if terr := o.cfg.Store.TransitionAgentState(fence, row.Agent.ID, store.AgentStateSleeping, "", nil, now); terr != nil {
				o.checkLeaseLost(terr)
				return terr
			}
			o.cfg.Driver.TrackActive(row.Agent.ID, false)
		}
		return nil
	}

	targetID := firstNonEmpty(strings.TrimSpace(row.Environment.SandboxID), strings.TrimSpace(row.Environment.RemoteRef))
	if targetID != "" {
		env := row.Environment
		entry, hasDriver := o.remoteDrivers[strings.TrimSpace(env.DriverName)]
		opCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()

		// N2(b): retired agents remaining in reap_pending only need sandbox teardown (their
		// snapshots were already cleaned up post-retire commit). Clear ref ONLY on nil or
		// typed not-found; otherwise stay reap_pending with ref preserved.
		if row.Agent.State == store.AgentStateRetired {
			var destroyErr error
			if !hasDriver || entry == nil || entry.cfg.Provider == nil {
				destroyErr = fmt.Errorf("remote driver %q unavailable during retired reap: %w", env.DriverName, ErrRemoteDriverNotFound)
			} else if _, cerr := o.ensureDriverConnected(opCtx, entry); cerr != nil {
				destroyErr = cerr
			} else {
				destroyErr = entry.cfg.Provider.DestroySandboxWithRef(opCtx, targetID, env.RemoteRef)
			}
			if destroyErr != nil && !isTypedSandboxNotFound(destroyErr) {
				if merr := o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, row.Agent.ID, env.ID, destroyErr.Error(), now); merr != nil {
					o.checkLeaseLost(merr)
					return false, fmt.Errorf("keep retired remote agent %q reap_pending: %w", row.Agent.ID, merr)
				}
				return false, nil
			}
			if err := o.cfg.Store.ReconcileRemoteAgentOnStartup(fence, row.Agent.ID, env.ID, now); err != nil {
				o.checkLeaseLost(err)
				return false, fmt.Errorf("finalize retired remote agent %q reap: %w", row.Agent.ID, err)
			}
			_ = o.cfg.Store.DestroyAllSleepGenerationsFenced(fence, env.ID, now)
			o.mu.Lock()
			delete(o.reapBackoff, row.Agent.ID)
			o.mu.Unlock()
			return true, nil
		}

		snapshotVerified := o.verifyRemoteAgentSnapshots(ctx, row.Agent.ID, env)
		reconcileMarked := envHasSleepRecord(env) && strings.TrimSpace(env.SleepFallbackReason) != ""
		var (
			activeSleepGen *store.SleepGeneration
			untrustedSleep bool
		)
		if envHasSleepRecord(env) && o.cfg.Store != nil {
			if ag, aerr := o.cfg.Store.ActiveSleepGeneration(env.ID); aerr == nil {
				activeSleepGen = &ag
			} else if !reconcileMarked {
				untrustedSleep = true
			}
		} else if envHasSleepRecord(env) && !reconcileMarked {
			untrustedSleep = true
		}

		var (
			pollEv  remote.StateEvent
			pollErr error
		)
		if !hasDriver || entry == nil || entry.cfg.Provider == nil {
			pollErr = fmt.Errorf("remote driver %q unavailable during reconcile: %w", env.DriverName, ErrRemoteDriverNotFound)
		} else if _, cerr := o.ensureDriverConnected(opCtx, entry); cerr != nil {
			pollErr = cerr
		} else {
			pollEv, pollErr = entry.cfg.Provider.AttachSandboxWithOptions(opCtx, targetID, env.RemoteRef, attachOptionsForEnv(env))
		}

		// Reattach egress verification: never silently adopt or blindly destroy a sandbox
		// whose live egress policies diverge from the configured profile; mark degraded.
		// Untrusted sleep sandboxes are always destroyed without snapshotting below.
		if !untrustedSleep && pollErr == nil && pollEv.EffectiveEgress != nil && pollEv.EffectiveEgress.Mismatch {
			if hasDriver && entry != nil && entry.cfg.Provider != nil {
				entry.cfg.Provider.DetachSandbox(targetID)
			}
			reason := firstNonEmpty(
				strings.TrimSpace(pollEv.EffectiveEgress.MismatchReason),
				strings.TrimSpace(pollEv.Detail),
				fmt.Sprintf("reattach egress policy mismatch for profile %q", env.EgressProfile),
			)
			if uerr := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, targetID, firstNonEmpty(env.RemoteRef, targetID), "degraded", reason, now); uerr != nil {
				o.checkLeaseLost(uerr)
				return false, uerr
			}
			if terr := transitionCrashLeftActiveToSleeping(); terr != nil {
				return false, terr
			}
			o.emitLifecyclePhase(row.Agent.ID, PhaseDegraded, reason, store.AgentStateSleeping, "degraded", env.LastSnapshotID)
			return false, nil
		}

		disp := decideDisposition(env, pollEv, pollErr, snapshotVerified)
		if pollErr == nil && pollEv.State == sandboxdriver.StateSuspended && !untrustedSleep && activeSleepGen != nil {
			markedFallback, rerr := o.reconcileSuspendedSleepObservationLocked(fence, entry, row.Agent, env, targetID, activeSleepGen, pollEv, now)
			if rerr != nil {
				return false, rerr
			}
			if !markedFallback && env.State == "degraded" && o.envDegradedByDriverLoss(env) && snapshotVerified && !env.SnapshotPending {
				_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, targetID, firstNonEmpty(env.RemoteRef, targetID), "suspended", "", now)
			}
			disp = dispositionKeep
		} else if reconcileMarked && pollErr == nil && pollEv.State == sandboxdriver.StateSuspended {
			// Already marked for next-wake rehydrate_fallback (advert_lost/mismatch);
			// keep suspended during reconcile so next wake executes the fallback.
			disp = dispositionKeep
		} else if untrustedSleep || (reconcileMarked && (isTypedSandboxNotFound(pollErr) || (pollErr == nil && pollEv.State != sandboxdriver.StateUnknown))) {
			// Never snapshot a sandbox carrying the untrusted sleep marker (a
			// fallback abandoned its generations, or a crash landed between
			// consume and FinishSleepWakeFenced). Force plain destroy whenever
			// the sandbox is reachable (or already gone); no work is lost
			// because the I1 verified snapshot was taken before suspend.
			if pollErr == nil || isTypedSandboxNotFound(pollErr) {
				disp = dispositionDestroy
			} else {
				disp = dispositionReapPending
			}
		} else if o.isRemoteModeBHarness(row.Agent.Harness) && pollErr == nil && pollEv.State == sandboxdriver.StateRunning && disp == dispositionDestroy {
			// R2-B1 (#52): On leader-acquire recovery, a still-running Mode B sandbox may
			// contain post-turn background Bash/hook writes not covered by the stale
			// turn-boundary snapshot. Never take plain Destroy; always capture & verify
			// a fresh workspace + harness-home snapshot before destroying (or preserve
			// degraded if snapshot fails).
			disp = dispositionSnapshotThenDestroy
		}
		switch disp {
		case dispositionReapPending:
			if hasDriver && entry != nil && entry.cfg.Provider != nil {
				entry.cfg.Provider.DetachSandbox(targetID)
			}
			errMsg := "remote sandbox unreachable during reconcile"
			if pollErr != nil {
				errMsg = pollErr.Error()
			}
			if merr := o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, row.Agent.ID, env.ID, errMsg, now); merr != nil {
				o.checkLeaseLost(merr)
				return false, fmt.Errorf("mark remote agent %q reap_pending: %w", row.Agent.ID, merr)
			}
			return false, nil

		case dispositionKeep:
			if hasDriver && entry != nil && entry.cfg.Provider != nil {
				entry.cfg.Provider.DetachSandbox(targetID)
			}
			// N1(b): preserve env.SandboxID for reuse on next wake, and recover any crash-left active agent to sleeping.
			if terr := transitionCrashLeftActiveToSleeping(); terr != nil {
				return false, terr
			}
			return false, nil

		case dispositionSnapshotThenDestroy:
			// Fix #4a: re-attached alive degraded/unsnapshotted sandbox MUST capture and
			// verify a Zone 1 snapshot BEFORE any destroy!
			snapOK := false
			verifiedSnapID := ""
			// Captured BEFORE any store write: a driver-lost transient snapshot block must be
			// cleared here, or the agent stays blocked forever once this snapshot+destroy path
			// has consumed the preserved sandbox that recovery would have re-attached.
			recoveryEligible := o.agentNeedsDriverLostSnapshotRecovery(row.Agent, env)
			var snapErr error
			if o.cfg.BundleStore == nil {
				snapErr = errors.New("BundleStore not configured")
			} else if remoteExec, eerr := entry.cfg.Provider.Executor(targetID); eerr != nil {
				snapErr = eerr
			} else if berr := o.cfg.BundleStore.BindRemoteExecutor(env.WorkspaceID, "", remoteExec); berr != nil {
				snapErr = berr
			} else {
				o.bindBundleExecutor(env.WorkspaceID, targetID, remoteExec)
				snap, serr := o.snapshotRemoteTurnBoundary(opCtx, fence, row.Agent.ID, env)
				o.bindBundleExecutor(env.WorkspaceID, targetID, nil)
				if serr != nil {
					snapErr = serr
				} else if verr := o.cfg.BundleStore.VerifySnapshot(opCtx, env.WorkspaceID, snap.SnapshotID); verr != nil {
					snapErr = verr
				} else {
					snapOK = true
					verifiedSnapID = snap.SnapshotID
				}
			}

			if !snapOK {
				// Snapshot failed -> NEVER destroy the live degraded/unsnapshotted sandbox!
				entry.cfg.Provider.DetachSandbox(targetID)
				reason := "recovery snapshot failed on leader acquire"
				if snapErr != nil {
					reason = snapErr.Error()
				}
				fmt.Fprintf(os.Stderr, "yoke: WARNING: leader-acquire preserving unsnapshotted/degraded remote sandbox %q (agent=%s ref=%s): %s\n",
					targetID, row.Agent.ID, env.RemoteRef, reason)
				if uerr := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, targetID, firstNonEmpty(env.RemoteRef, targetID), "degraded", reason, now); uerr != nil {
					o.checkLeaseLost(uerr)
					return false, uerr
				}
				// N1(b): recover crash-left active agent to sleeping so next wake re-attaches & reuses targetID.
				if terr := transitionCrashLeftActiveToSleeping(); terr != nil {
					return false, terr
				}
				if o.cfg.EventSink != nil {
					o.cfg.EventSink.EmitEvent(adapter.Event{
						SchemaVersion: adapter.SchemaVersionC6,
						Timestamp:     now,
						Layer:         adapter.LayerWorkspace,
						Type:          "remote.reconcile_unsnapshotted",
						AgentID:       row.Agent.ID,
						SessionID:     row.Agent.ActiveSessionID,
						Harness:       row.Agent.Harness,
						Trusted:       true,
						Payload: map[string]any{
							"driver":       env.DriverName,
							"sandbox_id":   targetID,
							"remote_ref":   env.RemoteRef,
							"workspace_id": env.WorkspaceID,
							"reason":       reason,
						},
					})
				}
				return false, nil
			}

			// S1(b) defense in depth: re-check before destroy.
			if o.isAgentActivelyRunningOrCreating(row.Agent.ID, env.SandboxID, env.RemoteRef, env.State) {
				return false, nil
			}
			// Verified snapshot now exists in Zone 1 -> clear durable snapshot_pending and destroy cleanly!
			if perr := o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now); perr != nil {
				o.checkLeaseLost(perr)
			}
			if recoveryEligible {
				o.clearDriverLostBlockAfterVerifiedSnapshot(fence, row.Agent, env, verifiedSnapID, now)
			}
			if derr := entry.cfg.Provider.DestroySandboxWithRef(opCtx, targetID, env.RemoteRef); derr != nil && !isTypedSandboxNotFound(derr) {
				if merr := o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, row.Agent.ID, env.ID, derr.Error(), now); merr != nil {
					o.checkLeaseLost(merr)
					return false, fmt.Errorf("mark remote agent %q reap_pending after recovery snapshot: %w", row.Agent.ID, merr)
				}
				return false, nil
			}

		case dispositionDestroy:
			// B1 + R6: if an async snapshot was durably pending (or env degraded) and the sandbox
			// died or is destroyed for an untrusted sleep marker before a snapshot could be taken,
			// explicitly record work_lost!
			if untrustedSleep || isTypedSandboxNotFound(pollErr) || pollEv.State == sandboxdriver.StateStopped || pollEv.State == sandboxdriver.StateCrashed {
				cause := string(pollEv.State)
				if pollErr != nil {
					cause = pollErr.Error()
				}
				o.recordCrashUnsnapshottedIfPending(fence, row.Agent, env, targetID, cause, now)
			}
			if !isTypedSandboxNotFound(pollErr) && hasDriver && entry != nil && entry.cfg.Provider != nil {
				// S1(b) defense in depth: re-check before destroy.
				if o.isAgentActivelyRunningOrCreating(row.Agent.ID, env.SandboxID, env.RemoteRef, env.State) {
					return false, nil
				}
				if derr := entry.cfg.Provider.DestroySandboxWithRef(opCtx, targetID, env.RemoteRef); derr != nil && !isTypedSandboxNotFound(derr) {
					if merr := o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, row.Agent.ID, env.ID, derr.Error(), now); merr != nil {
						o.checkLeaseLost(merr)
						return false, fmt.Errorf("mark remote agent %q reap_pending: %w", row.Agent.ID, merr)
					}
					return false, nil
				}
			}
		}
	}

	// S1(b) defense in depth: re-check before transitioning agent row to sleeping / clearing binding.
	if o.isAgentActivelyRunningOrCreating(row.Agent.ID, row.Environment.SandboxID, row.Environment.RemoteRef, row.Environment.State) {
		return false, nil
	}
	if err := o.cfg.Store.ReconcileRemoteAgentOnStartup(fence, row.Agent.ID, row.Environment.ID, now); err != nil {
		o.checkLeaseLost(err)
		return false, fmt.Errorf("reconcile remote agent %q on startup: %w", row.Agent.ID, err)
	}
	// Only after the untrusted sandbox is destroyed and unbound is its sleep
	// marker cleared and any lingering session-lease hold released.
	if o.envHasUntrustedSleepMarker(row.Environment) {
		if cerr := o.cfg.Store.ClearSleepStateFenced(fence, row.Environment.ID, WakePathRehydrateFallback, now); cerr != nil {
			o.checkLeaseLost(cerr)
			return false, fmt.Errorf("clear untrusted sleep state for remote agent %q: %w", row.Agent.ID, cerr)
		}
	}
	o.mu.Lock()
	if live, ok := o.remoteSandboxes[row.Agent.ID]; ok {
		delete(o.sandboxToAgent, live.driverName+":"+live.sandboxID)
		delete(o.remoteSandboxes, row.Agent.ID)
	}
	delete(o.awake, row.Agent.ID)
	delete(o.reapBackoff, row.Agent.ID)
	o.mu.Unlock()
	o.cfg.Driver.TrackActive(row.Agent.ID, false)
	return true, nil
}

// reconcileSuspendedSleepObservationLocked applies proposal QS.5 + I6 to a
// suspended sandbox observed via sandbox.status during startup reconcile or
// driver reconnect. It adopts a completed in-flight P6 demotion when the
// driver reports a committed strictly-lower advertised tier, then compares the
// driver-reported tier and filesystem_generation_id against activeSleepGen and
// effective advertised tiers. NEVER calls sandbox.resume.
// Caller MUST hold agentReconcileLock(agt.ID).
func (o *Orchestrator) reconcileSuspendedSleepObservationLocked(
	fence store.LeaderFence,
	entry *remoteDriverEntry,
	agt store.Agent,
	env store.Environment,
	targetID string,
	activeSleepGen *store.SleepGeneration,
	pollEv remote.StateEvent,
	now time.Time,
) (bool, error) {
	effectiveTiers := o.sleepWakeTiers(entry)
	// If a P6 demotion was in progress for activeSleepGen before restart or
	// driver reconnect and the driver now reports a committed strictly-lower
	// advertised tier with a new generation, adopt it through G6 before QS.5
	// validation so a completed in-flight demotion is not misclassified as a
	// mismatch.
	if env.Demoting() &&
		sandboxdriver.IsValidSleepTier(pollEv.SleepTier) &&
		sandboxdriver.SleepTierRank(pollEv.SleepTier) < sandboxdriver.SleepTierRank(activeSleepGen.Tier) &&
		strings.TrimSpace(pollEv.FilesystemGenerationID) != "" &&
		pollEv.FilesystemGenerationID != activeSleepGen.GenerationID {
		lowerAdvertised := false
		for _, t := range effectiveTiers {
			if t == pollEv.SleepTier {
				lowerAdvertised = true
				break
			}
		}
		if lowerAdvertised {
			if res := o.applyPolledDemotionStatusLocked(fence, entry, agt.ID, activeSleepGen.GenerationID, firstNonEmpty(env.DemotionInProgressReason, DemotionReasonPolicy), pollEv); res == polledCommitted {
				if updated, uerr := o.cfg.Store.ActiveSleepGeneration(env.ID); uerr == nil {
					activeSleepGen = &updated
				}
			}
		}
	}
	// Proposal QS.5 + I6: compare driver-reported tier & generation against
	// the active row and advertised tiers. NEVER resume during reconcile.
	if reason := reconcileSuspendedSleepCheck(activeSleepGen, pollEv, effectiveTiers); reason != "" {
		if merr := o.cfg.Store.MarkSleepReconcileFallbackFenced(fence, env.ID, reason, now); merr != nil {
			o.checkLeaseLost(merr)
			return false, merr
		}
		o.emitSleepEvent("remote.sleep_reconcile_fallback_marked", agt, map[string]any{
			"sandbox_id":          targetID,
			"fallback_reason":     reason,
			"recorded_tier":       activeSleepGen.Tier,
			"recorded_generation": activeSleepGen.GenerationID,
			"reported_tier":       pollEv.SleepTier,
			"reported_generation": pollEv.FilesystemGenerationID,
		})
		return true, nil
	}
	return false, nil
}

// reconcileSuspendedAgentsForDriver runs proposal QS.5 status-only validation
// for all non-retired suspended environments bound to entry after a driver
// reconnect. It NEVER calls sandbox.resume and leaves missing/non-suspended
// sandboxes untouched for next wake's state-mismatch classification.
func (o *Orchestrator) reconcileSuspendedAgentsForDriver(ctx context.Context, fence store.LeaderFence, entry *remoteDriverEntry) {
	if o.cfg.Store == nil || entry == nil || entry.cfg.Provider == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := o.cfg.Store.ListRemoteAgentsForReconcile()
	if err != nil {
		return
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return
		}
		if row.Agent.State == store.AgentStateRetired {
			continue
		}
		if strings.TrimSpace(row.Environment.DriverName) != entry.name {
			continue
		}
		if !envHasSleepRecord(row.Environment) || strings.TrimSpace(row.Environment.SleepFallbackReason) != "" {
			continue
		}
		if firstNonEmpty(strings.TrimSpace(row.Environment.SandboxID), strings.TrimSpace(row.Environment.RemoteRef)) == "" {
			continue
		}
		o.reconcileOneSuspendedAgentOnDriver(ctx, fence, entry, row.Agent.ID)
	}
}

func (o *Orchestrator) reconcileOneSuspendedAgentOnDriver(ctx context.Context, fence store.LeaderFence, entry *remoteDriverEntry, agentID string) {
	agentMu := o.agentReconcileLock(agentID)
	agentMu.Lock()
	defer agentMu.Unlock()

	detail, err := o.cfg.Store.GetAgentDetail(agentID)
	if err != nil || detail.Environment == nil {
		return
	}
	agt := detail.Agent
	env := *detail.Environment
	if agt.State == store.AgentStateRetired || strings.TrimSpace(env.DriverName) != entry.name {
		return
	}
	if !envHasSleepRecord(env) || strings.TrimSpace(env.SleepFallbackReason) != "" {
		return
	}
	if o.isAgentActivelyRunningOrCreating(agt.ID, env.SandboxID, env.RemoteRef, env.State) {
		return
	}
	targetID := firstNonEmpty(strings.TrimSpace(env.SandboxID), strings.TrimSpace(env.RemoteRef))
	if targetID == "" {
		return
	}
	activeGen, err := o.cfg.Store.ActiveSleepGeneration(env.ID)
	if err != nil {
		return
	}

	opCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	pollEv, pollErr := entry.cfg.Provider.AttachSandboxWithOptions(opCtx, targetID, env.RemoteRef, attachOptionsForEnv(env))
	if pollErr != nil {
		return
	}
	defer entry.cfg.Provider.DetachSandbox(targetID)

	now := o.now()
	if pollEv.EffectiveEgress != nil && pollEv.EffectiveEgress.Mismatch {
		reason := firstNonEmpty(
			strings.TrimSpace(pollEv.EffectiveEgress.MismatchReason),
			strings.TrimSpace(pollEv.Detail),
			fmt.Sprintf("reattach egress policy mismatch for profile %q", env.EgressProfile),
		)
		if uerr := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, targetID, firstNonEmpty(env.RemoteRef, targetID), "degraded", reason, now); uerr != nil {
			o.checkLeaseLost(uerr)
			return
		}
		o.emitLifecyclePhase(agt.ID, PhaseDegraded, reason, store.AgentStateSleeping, "degraded", env.LastSnapshotID)
		return
	}
	if pollEv.State != sandboxdriver.StateSuspended {
		return
	}
	_, _ = o.reconcileSuspendedSleepObservationLocked(fence, entry, agt, env, targetID, &activeGen, pollEv, now)
}

func (o *Orchestrator) recordCrashUnsnapshottedIfPending(
	fence store.LeaderFence,
	agt store.Agent,
	env store.Environment,
	sandboxID, cause string,
	now time.Time,
) {
	if !env.SnapshotPending && env.State != "degraded" {
		return
	}
	summary := fmt.Sprintf("crash_unsnapshotted (sandbox=%s): sandbox unavailable (%s) before pending Zone 1 snapshot verified", sandboxID, cause)
	if werr := o.cfg.Store.MarkEnvironmentWorkLost(fence, env.ID, "crash_unsnapshotted", summary, now); werr != nil {
		o.checkLeaseLost(werr)
	}
	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerWorkspace,
			Type:          "remote.reconcile_work_lost",
			AgentID:       agt.ID,
			SessionID:     agt.ActiveSessionID,
			Harness:       agt.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"driver":       env.DriverName,
				"sandbox_id":   sandboxID,
				"remote_ref":   env.RemoteRef,
				"workspace_id": env.WorkspaceID,
				"work_lost":    true,
				"reason":       summary,
			},
		})
	}
}

func (o *Orchestrator) validateRemoteHarness(harness string) error {
	h := canonicalHarnessName(harness)
	desc, ok := o.cfg.Descriptors.Get(h)
	if !ok {
		return fmt.Errorf("harness %q: %w", h, spec.ErrUnknownHarness)
	}
	if !desc.Capabilities.RemoteExecutor {
		return fmt.Errorf("harness %q does not honor WorkspaceExecutor and cannot run in remote placement: %w",
			desc.HarnessID, spec.ErrUnsupportedRemoteHarness)
	}
	if adp, aerr := o.cfg.Driver.AdapterFor(h); aerr == nil && !adp.Descriptor().Capabilities.RemoteExecutor {
		return fmt.Errorf("adapter for harness %q does not honor WorkspaceExecutor: %w",
			h, spec.ErrUnsupportedRemoteHarness)
	}
	return nil
}

func (o *Orchestrator) checkRemoteDeniedPathsGate(
	entry *remoteDriverEntry,
	hs sandboxdriver.HandshakeResp,
	deniedPaths []string,
) (string, error) {
	cleanDenied, _ := spec.NormalizePathPatterns("denied_paths", deniedPaths)
	if len(cleanDenied) == 0 || hs.Capabilities.PathPolicy == sandboxdriver.PathPolicyEnforced {
		return "", nil
	}
	pp := firstNonEmpty(strings.TrimSpace(hs.Capabilities.PathPolicy), sandboxdriver.PathPolicyNone)
	if !entry.cfg.AllowUnenforcedDeniedPaths {
		return "", fmt.Errorf(
			"remote driver %q advertises path_policy=%q, so remote bash cannot enforce denied_paths (%v); "+
				"set allow_unenforced_denied_paths = true on [[sandbox.drivers]] to opt in "+
				"(Zone 1 Layer 4 pre-promote diff gate still governs writes on promote): %w",
			entry.name, pp, cleanDenied, ErrUnenforcedDeniedPaths,
		)
	}
	warn := fmt.Sprintf("remote driver %q path_policy=%q cannot enforce denied_paths (%v) in remote bash; allowed via allow_unenforced_denied_paths=true (Zone 1 Layer 4 pre-promote diff gate governs writes on promote)",
		entry.name, pp, cleanDenied)
	return warn, nil
}

func mergeUniqueStrings(slices ...[]string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, sl := range slices {
		for _, s := range sl {
			t := strings.TrimSpace(s)
			if t == "" || seen[t] {
				continue
			}
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func (o *Orchestrator) resolveRemotePlacement(req SpawnRequest, resolved spec.IndexedSpec) (*remoteDriverEntry, bool, error) {
	drvName := strings.TrimSpace(req.DriverName)
	reqIso := strings.TrimSpace(req.IsolationLevel)
	specIso := strings.TrimSpace(resolved.Spec.Execution.MinIsolation)

	needsRemote := req.Remote || drvName != "" || isoRank(reqIso) >= 3 || isoRank(specIso) >= 3
	if !needsRemote {
		return nil, false, nil
	}
	if drvName == "" {
		drvName = strings.TrimSpace(o.cfg.DefaultRemoteDriver)
	}
	if drvName == "" {
		wantIso := firstNonEmpty(reqIso, specIso, "I3")
		return nil, true, fmt.Errorf("isolation %s requires a remote sandbox driver (specify driver or configure sandbox.default_driver): %w",
			wantIso, spec.ErrInsufficientIsolation)
	}
	entry, ok := o.remoteDrivers[drvName]
	if !ok {
		return nil, true, fmt.Errorf("remote sandbox driver %q is not configured: %w", drvName, ErrRemoteDriverNotFound)
	}
	return entry, true, nil
}

func validateGitRepo(ctx context.Context, dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return fmt.Errorf("work_dir is required: %w", ErrGitRepoRequired)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("work_dir %q: %v: %w", dir, err, ErrGitRepoRequired)
	}
	if !info.IsDir() {
		return fmt.Errorf("work_dir %q is not a directory: %w", dir, ErrGitRepoRequired)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--is-inside-work-tree")
	cmd.Env = gitEnvC("GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Only a git exit status means "git ran and said this is not a repository".
		// A cancelled/expired context, a missing git binary or a failed fork are
		// execution failures: reporting them as ErrGitRepoRequired would mislead the
		// operator and be classified as a permanent launch failure.
		var exitErr *exec.ExitError
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("work_dir %q: git rev-parse interrupted: %w", dir, ctxErr)
		}
		if !errors.As(err, &exitErr) {
			return fmt.Errorf("work_dir %q: run git rev-parse: %w", dir, err)
		}
		return fmt.Errorf("work_dir %q is not a git repository (remote placement requires a git repo in v1): %s: %w",
			dir, strings.TrimSpace(string(out)), ErrGitRepoRequired)
	}
	if strings.TrimSpace(string(out)) != "true" {
		return fmt.Errorf("work_dir %q is not a git work tree (remote placement requires a git repo in v1): %w", dir, ErrGitRepoRequired)
	}
	return nil
}

func isHexCommitSHA(s string) bool {
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func validateRepoRef(ctx context.Context, rawRef string) error {
	ref := strings.TrimSpace(rawRef)
	if ref == "" {
		return nil
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("repo_ref %q must not start with '-': %w", ref, ErrInvalidRepoRef)
	}
	for i := 0; i < len(ref); i++ {
		if ref[i] <= 0x20 || ref[i] == 0x7f {
			return fmt.Errorf("repo_ref %q contains invalid whitespace or control character: %w", ref, ErrInvalidRepoRef)
		}
	}
	if isHexCommitSHA(ref) {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "git", "check-ref-format", "--allow-onelevel", ref)
	cmd.Env = gitEnvC("GIT_TERMINAL_PROMPT=0")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("repo_ref %q failed git check-ref-format: %w", ref, ErrInvalidRepoRef)
	}
	return nil
}

// resolvePinnedRepoRef validates rawRef (defaulting empty to "HEAD"), resolves it in workDir
// to its exact immutable commit OID (matching the repo's sha1 or sha256 object format), and
// returns (pinnedOID, displayRefLabel, nil). Never returns a symbolic ref like "HEAD" or "main".
func resolvePinnedRepoRef(ctx context.Context, workDir, rawRef string) (string, string, error) {
	if err := validateRepoRef(ctx, rawRef); err != nil {
		return "", "", err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ref := strings.TrimSpace(rawRef)
	if ref == "" {
		ref = "HEAD"
	}
	objFmt, err := workspace.DetectRepoObjectFormat(ctx, workDir)
	if err != nil {
		return "", "", fmt.Errorf("detect git object format in %q: %w", workDir, err)
	}
	cmd := exec.CommandContext(ctx, "git", "-C", workDir, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	cmd.Env = gitEnvC("GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("resolve repo_ref %q in %q: %v (%s): %w", ref, workDir, err, strings.TrimSpace(string(out)), ErrInvalidRepoRef)
	}
	oid := strings.ToLower(strings.TrimSpace(string(out)))
	if !workspace.IsValidHexOID(oid, objFmt) {
		return "", "", fmt.Errorf("resolved repo_ref %q -> %q is not a valid %s commit OID: %w", ref, oid, objFmt, ErrInvalidRepoRef)
	}
	return oid, ref, nil
}

func isGitCheckoutDirty(ctx context.Context, workDir string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "git", "-C", workDir, "status", "--porcelain", "--untracked-files=normal")
	cmd.Env = gitEnvC("GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) != "", nil
}

// gitEnvC returns a copy of os.Environ() with locale variables pinned to the
// POSIX/C locale so host git output and error classification are locale-proof.
func gitEnvC(extra ...string) []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+len(extra)+3)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "LC_ALL", "LANG", "LANGUAGE", "LC_MESSAGES":
			continue
		default:
			out = append(out, kv)
		}
	}
	out = append(out, extra...)
	out = append(out, "LC_ALL=C", "LANG=C", "LANGUAGE=C")
	return out
}

func (o *Orchestrator) remoteMemoryDir(agentID string) string {
	root := strings.TrimSpace(o.cfg.MemoryRootDir)
	if root == "" {
		root = filepath.Join(os.TempDir(), "yoke-agent-memory")
	}
	return filepath.Join(root, sanitizeDirComponent(agentID))
}

func sanitizeDirComponent(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "agent"
	}
	return b.String()
}

func (o *Orchestrator) agentRemoteEnv(agentID string) (store.Environment, bool, error) {
	env, err := o.cfg.Store.GetAgentEnvironment(agentID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.Environment{}, false, nil
		}
		return store.Environment{}, false, err
	}
	return env, env.Kind == store.EnvKindRemoteSandbox, nil
}

func (o *Orchestrator) remoteIdleGrace() (time.Duration, bool) {
	if o.cfg.DisableRemoteIdleTimeout {
		return 0, false
	}
	if o.cfg.RemoteIdleTimeout > 0 {
		return o.cfg.RemoteIdleTimeout, true
	}
	return config.DefaultSandboxIdleTimeout, true
}

func (o *Orchestrator) resolveBundleExecutor(_ context.Context, workspaceID, envID string) (executor.WorkspaceExecutor, error) {
	key := strings.TrimSpace(workspaceID) + "\x00" + strings.TrimSpace(envID)
	o.mu.Lock()
	ex := o.bundleExecutors[key]
	o.mu.Unlock()
	if ex == nil {
		return nil, fmt.Errorf("no live remote executor bound for workspace %q env %q", workspaceID, envID)
	}
	return ex, nil
}

func (o *Orchestrator) bindBundleExecutor(workspaceID, envID string, ex executor.WorkspaceExecutor) {
	key := strings.TrimSpace(workspaceID) + "\x00" + strings.TrimSpace(envID)
	o.mu.Lock()
	if ex == nil {
		delete(o.bundleExecutors, key)
	} else {
		o.bundleExecutors[key] = ex
	}
	o.mu.Unlock()
}

func buildWorkspacePathPolicy(mount *store.WorkspaceMount) workspace.PathPolicy {
	var pol workspace.PathPolicy
	if mount != nil {
		_ = json.Unmarshal([]byte(mount.RWPathsJSON), &pol.RWPaths)
		_ = json.Unmarshal([]byte(mount.ROPathsJSON), &pol.ROPaths)
		_ = json.Unmarshal([]byte(mount.DeniedPathsJSON), &pol.DeniedPaths)
	}
	pol = pol.Canonical()
	if pol.IsEmpty() {
		pol.RWPaths = []string{"**"}
	}
	return pol
}

// recordRootPolicyLaunchBlock parks the agent in a fail-closed, non-retryable launch_failed
// block when a sandbox creation entrypoint other than a turn (shell exec, PTY open, prewarm)
// was refused by execution.sandbox.root_policy. It uses the same path as a refused turn, so
// later attempts are rejected by the launch_failed gate before any sandbox is created instead
// of each retry creating and destroying another root sandbox. Other errors are ignored.
func (o *Orchestrator) recordRootPolicyLaunchBlock(fence store.LeaderFence, agent store.Agent, err error) {
	if !errors.Is(err, ErrRemoteRootPolicyViolation) {
		return
	}
	if f, ok := o.leader.Fence(); ok {
		fence = f
	}
	o.handlePreTurnFailure(fence, agent, err)
}

func (o *Orchestrator) ensureRemoteSandboxForTurn(
	ctx context.Context,
	fence store.LeaderFence,
	agent store.Agent,
	adp adapter.HarnessAdapter,
	env store.Environment,
) (*liveRemoteSandbox, error) {
	recordPreCreateErr := func(cause error) error {
		if cause != nil && env.ID != "" && env.State != "reap_pending" && env.State != "degraded" && env.State != "retired" && !errors.Is(cause, ErrRemoteReapPending) {
			_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, env.SandboxID, env.RemoteRef, "error", cause.Error(), o.now())
			o.emitLifecyclePhase(agent.ID, PhaseError, cause.Error(), agent.State, "error", env.LastSnapshotID)
		}
		return cause
	}
	if o.cfg.BundleStore == nil {
		return nil, recordPreCreateErr(fmt.Errorf("remote agent %q requires BundleStore configured on orchestrator", agent.ID))
	}
	if env.State == "reap_pending" {
		return nil, fmt.Errorf("remote agent %q environment is reap_pending (stale sandbox %q awaits cleanup): %w",
			agent.ID, firstNonEmpty(env.SandboxID, env.RemoteRef), ErrRemoteReapPending)
	}
	entry, ok := o.remoteDrivers[strings.TrimSpace(env.DriverName)]
	if !ok {
		return nil, recordPreCreateErr(fmt.Errorf("remote driver %q for agent %q: %w", env.DriverName, agent.ID, ErrRemoteDriverNotFound))
	}

	hs, err := o.ensureDriverConnected(ctx, entry)
	if err != nil {
		return nil, recordPreCreateErr(err)
	}

	detail, err := o.cfg.Store.GetAgentDetail(agent.ID)
	if err != nil {
		return nil, recordPreCreateErr(err)
	}
	if detail.Environment != nil {
		env = *detail.Environment
	}
	if err := o.validateRemoteHarnessForDriver(entry, hs, agent.Harness, env.EgressProfile, o.resolveAgentPinnedSpec(agent)); err != nil {
		return nil, recordPreCreateErr(err)
	}
	isModeB := o.isRemoteModeBHarness(agent.Harness)
	pathPol := buildWorkspacePathPolicy(detail.Mount)
	execSpec := o.executionSpecFor(agent)
	if isModeB {
		// root_policy is a security setting: a pinned spec that cannot be resolved must not
		// silently degrade to the default warn policy.
		if pin := strings.TrimSpace(agent.SpecPin); pin != "" && o.cfg.SpecIndex != nil {
			if _, perr := o.resolvePinnedSpec(pin); perr != nil {
				// This is a spec-resolution failure, not a root_policy decision: it must classify as a
				// bad-spec launch failure (fail fast) whatever root_policy is set to.
				return nil, recordPreCreateErr(fmt.Errorf("cannot resolve pinned spec %q, so execution.sandbox.root_policy cannot be read: %w: %w", pin, spec.ErrInvalidSpec, perr))
			}
		}
	}
	snapshotIgnore := execSpec.Snapshot.EffectiveIgnore()

	// Fix #8b: re-check denied_paths against the driver's current path_policy and current
	// allow_unenforced_denied_paths config opt-in on EVERY wake / new sandbox creation!
	if _, gerr := o.checkRemoteDeniedPathsGate(entry, hs, pathPol.DeniedPaths); gerr != nil {
		return nil, recordPreCreateErr(gerr)
	}

	// S1(b) + Bug D: take the per-agent reconcile lock AND mark creatingRemote so
	// ensureRemoteSandboxForTurn is strictly serialized against startup reconcile / reap_pending.
	agentMu := o.agentReconcileLock(agent.ID)
	agentMu.Lock()
	defer agentMu.Unlock()

	o.mu.Lock()
	o.creatingRemote[agent.ID] = struct{}{}
	o.mu.Unlock()
	defer func() {
		o.mu.Lock()
		delete(o.creatingRemote, agent.ID)
		o.mu.Unlock()
	}()

	// Re-read environment after acquiring agentMu in case a serialized reconcile just updated it.
	if freshEnv, ferr := o.cfg.Store.GetAgentEnvironment(agent.ID); ferr == nil {
		env = freshEnv
		if env.State == "reap_pending" {
			return nil, fmt.Errorf("remote agent %q environment is reap_pending (stale sandbox %q awaits cleanup): %w",
				agent.ID, firstNonEmpty(env.SandboxID, env.RemoteRef), ErrRemoteReapPending)
		}
	}

	// Fix #9: read all liveRemoteSandbox fields strictly under o.mu.
	o.mu.Lock()
	existing := o.remoteSandboxes[agent.ID]
	var (
		hasExisting  bool
		exSandboxID  string
		exRemoteRef  string
		exDriverName string
		exWsID       string
		exHydrated   bool
		exSuspended  bool
	)
	if existing != nil {
		hasExisting = true
		exSandboxID = existing.sandboxID
		exRemoteRef = existing.remoteRef
		exDriverName = existing.driverName
		exWsID = existing.workspaceID
		exHydrated = existing.hydrated
		exSuspended = existing.suspended
	}
	o.mu.Unlock()

	var existingPollErr error
	var persistedToDestroy string
	var persistedToDestroyRef string
	// sleepFallbackReason is set when a tiered wake refused the suspended sandbox
	// (rehydrate_fallback): the remains are destroyed below and the environment is
	// recreated from the verified snapshot, with the setup script and the notice.
	sleepFallbackReason := ""
	if hasExisting && exHydrated {
		// Fix #4c + Structural Ask: re-query authoritative PollStatus and route ALL
		// teardown/preservation decisions through decideDisposition (typed errors only).
		statusEv, pollErr := entry.cfg.Provider.PollStatusWithProfile(ctx, exSandboxID, env.EgressProfile)
		if pollErr == nil && statusEv.EffectiveEgress != nil && statusEv.EffectiveEgress.Mismatch {
			reason := firstNonEmpty(
				strings.TrimSpace(statusEv.EffectiveEgress.MismatchReason),
				strings.TrimSpace(statusEv.Detail),
				fmt.Sprintf("egress policy mismatch for profile %q", env.EgressProfile),
			)
			if uerr := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, exSandboxID, exRemoteRef, "degraded", reason, o.now()); uerr != nil {
				o.checkLeaseLost(uerr)
			}
			o.emitLifecyclePhase(agent.ID, PhaseDegraded, reason, agent.State, "degraded", env.LastSnapshotID)
			return nil, fmt.Errorf("refusing to use remote sandbox %q: %s: %w", exSandboxID, reason, ErrEgressPolicyMismatch)
		}
		if r, serr := o.sleepRecordStateMismatch(fence, agent, env, exSandboxID, statusEv, pollErr); serr != nil {
			return nil, serr
		} else if r != "" {
			sleepFallbackReason = r
		}
		if sleepFallbackReason == "" && pollErr == nil && statusEv.State == sandboxdriver.StateRunning {
			ca := ""
			if statusEv.EffectiveEgress != nil {
				ca = strings.TrimSpace(statusEv.EffectiveEgress.GatewayCAPath)
			}
			if exSuspended || ca != "" {
				o.mu.Lock()
				if cur := o.remoteSandboxes[agent.ID]; cur == existing {
					if exSuspended {
						cur.suspended = false
					}
					if ca != "" {
						cur.gatewayCAPath = ca
					}
				}
				o.mu.Unlock()
			}
			o.recordRemoteDriverRPCSuccess(entry)
			return existing, nil
		}
		var sw sleepWakeOutcome
		if sleepFallbackReason == "" && pollErr == nil && statusEv.State == sandboxdriver.StateSuspended {
			var werr error
			if sw, werr = o.tieredWake(ctx, fence, agent, env, entry, exSandboxID, exRemoteRef, statusEv, true); werr != nil {
				return nil, werr
			}
			if sw.handled && sw.decision.clean() {
				ca := sw.gatewayCAPath
				if ca == "" && statusEv.EffectiveEgress != nil {
					ca = strings.TrimSpace(statusEv.EffectiveEgress.GatewayCAPath)
				}
				o.mu.Lock()
				if cur := o.remoteSandboxes[agent.ID]; cur == existing {
					cur.suspended = false
					if ca != "" {
						cur.gatewayCAPath = ca
					}
					if sw.decision.Path == WakePathCold {
						cur.wakeNotice = buildColdWakeNotice(sw.decision.Demoted)
						cur.wakeNoticeMeta = coldWakeNoticeMeta()
						cur.wakeNoticeID = "wake:" + uuid.NewString()
					}
				}
				o.mu.Unlock()
				o.recordRemoteDriverRPCSuccess(entry)
				return existing, nil
			}
			if sw.handled && sw.decision.recovered() {
				setupRan, resolvedHome, fbReason, rerr := o.completeUncleanRecovery(
					ctx, fence, agent, env, entry, exSandboxID, exRemoteRef,
					existing.exec, isModeB, execSpec, pathPol, existing.harnessHomeDir, sw,
				)
				if rerr != nil {
					return nil, rerr
				}
				if fbReason == "" {
					ca := sw.gatewayCAPath
					if ca == "" && statusEv.EffectiveEgress != nil {
						ca = strings.TrimSpace(statusEv.EffectiveEgress.GatewayCAPath)
					}
					o.mu.Lock()
					if cur := o.remoteSandboxes[agent.ID]; cur == existing {
						cur.suspended = false
						if ca != "" {
							cur.gatewayCAPath = ca
						}
						if resolvedHome != "" {
							cur.harnessHomeDir = resolvedHome
						}
						cur.wakeNotice = buildRecoveryWakeNotice(snapshotIgnore, setupRan)
						cur.wakeNoticeMeta = buildRecoveryWakeNoticeMeta(snapshotIgnore, setupRan)
						cur.wakeNoticeID = "wake:" + uuid.NewString()
					}
					o.mu.Unlock()
					o.recordRemoteDriverRPCSuccess(entry)
					return existing, nil
				}
				sleepFallbackReason = fbReason
			} else if sw.handled {
				sleepFallbackReason = sw.decision.Reason
			}
		}
		if !sw.handled && sleepFallbackReason == "" && pollErr == nil && statusEv.State == sandboxdriver.StateSuspended {
			if rerr := entry.cfg.Provider.ResumeSandbox(ctx, exSandboxID); rerr == nil {
				postEv, egErr := o.verifyPostResumeEgressNonTiered(ctx, fence, agent, env, entry, exSandboxID, exRemoteRef)
				if egErr != nil {
					return nil, egErr
				}
				ca := ""
				if postEv.EffectiveEgress != nil {
					ca = strings.TrimSpace(postEv.EffectiveEgress.GatewayCAPath)
				} else if statusEv.EffectiveEgress != nil {
					ca = strings.TrimSpace(statusEv.EffectiveEgress.GatewayCAPath)
				}
				o.mu.Lock()
				if cur := o.remoteSandboxes[agent.ID]; cur == existing {
					cur.suspended = false
					if ca != "" {
						cur.gatewayCAPath = ca
					}
				}
				o.mu.Unlock()
				_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, exSandboxID, exRemoteRef, "running", "", o.now())
				o.recordRemoteDriverRPCSuccess(entry)
				return existing, nil
			} else if isTypedSandboxNotFound(rerr) {
				pollErr = rerr
			}
		}

		existingPollErr = pollErr
		var disp remoteDisposition
		hasVerified := false
		if sleepFallbackReason != "" {
			// The untrusted remains are destroyed below (typed not-found skips the
			// destroy); a failed destroy records reap_pending and fails the wake, so
			// a second sandbox is never created next to one that may be alive. The
			// environment keeps its sleep record until then (finishSleepFallback).
			if herr := o.sleepFallbackBeforeDestroy(agent.ID); herr != nil {
				return nil, herr
			}
			disp = dispositionDestroy
		} else {
			hasVerified = strings.TrimSpace(env.LastSnapshotID) != "" &&
				o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, env.LastSnapshotID) == nil
			disp = decideDisposition(env, statusEv, pollErr, hasVerified)
		}
		switch disp {
		case dispositionKeep, dispositionReapPending:
			// StateUnknown (even with pollErr==nil), StateSuspended after failed resume,
			// or non-not-found poll errors are NOT dead: NEVER destroy!
			detailErr := fmt.Sprintf("refusing to destroy remote sandbox %q (disposition=%s status=%q poll_err=%v)",
				exSandboxID, disp, statusEv.State, pollErr)
			if env.State == "degraded" || env.SnapshotPending || !hasVerified {
				// The binding update resets the typed degraded reason, so capture it first and
				// re-apply it when this refusal is still driver loss (typed, never text).
				driverLost := (pollErr != nil && errors.Is(pollErr, sandboxdriver.ErrDriverLost)) || (o.envDegradedByDriverLoss(env) && !o.remoteDriverHealthy(env.DriverName))
				o.degradeEnvBinding(fence, env.ID, exSandboxID, exRemoteRef, detailErr, driverLost, o.now())
			}
			return nil, errors.New(detailErr)

		case dispositionSnapshotThenDestroy:
			snap, serr := o.snapshotRemoteTurnBoundary(ctx, fence, agent.ID, env)
			if serr != nil || o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, snap.SnapshotID) != nil {
				detailErr := fmt.Sprintf("refusing to destroy degraded/unsnapshotted sandbox %q (status=%q poll_err=%v snapshot_err=%v)",
					exSandboxID, statusEv.State, pollErr, serr)
				_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, exSandboxID, exRemoteRef, "degraded", detailErr, o.now())
				return nil, errors.New(detailErr)
			}
			_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, o.now())
			env.SnapshotPending = false
			env.LastSnapshotID = snap.SnapshotID

		case dispositionDestroy:
			// R6: if the existing sandbox died/vanished (or is destroyed for an untrusted
			// sleep marker) while snapshot_pending or degraded, explicitly record work_lost
			// before replacing it!
			if env.SnapshotPending || env.State == "degraded" {
				cause := string(statusEv.State)
				if pollErr != nil {
					cause = pollErr.Error()
				}
				o.recordCrashUnsnapshottedIfPending(fence, agent, env, exSandboxID, cause, o.now())
			}
			// Safe to destroy/replace existing sandbox below.
		}
	} else if !hasExisting {
		// N1(a): When the in-memory map is empty, consult the persisted env.SandboxID/RemoteRef
		// BEFORE ever creating a new sandbox! Re-attach (status poll), reuse if alive/resumed,
		// or apply decideDisposition so a preserved sandbox and its unsnapshotted work are NEVER orphaned.
		if persistedID := firstNonEmpty(strings.TrimSpace(env.SandboxID), strings.TrimSpace(env.RemoteRef)); persistedID != "" {
			persistedRef := firstNonEmpty(strings.TrimSpace(env.RemoteRef), persistedID)
			statusEv, pollErr := entry.cfg.Provider.AttachSandboxWithOptions(ctx, persistedID, persistedRef, attachOptionsForEnv(env))
			if pollErr == nil && statusEv.EffectiveEgress != nil && statusEv.EffectiveEgress.Mismatch {
				entry.cfg.Provider.DetachSandbox(persistedID)
				reason := firstNonEmpty(
					strings.TrimSpace(statusEv.EffectiveEgress.MismatchReason),
					strings.TrimSpace(statusEv.Detail),
					fmt.Sprintf("reattach egress policy mismatch for profile %q", env.EgressProfile),
				)
				if uerr := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, persistedID, persistedRef, "degraded", reason, o.now()); uerr != nil {
					o.checkLeaseLost(uerr)
				}
				o.emitLifecyclePhase(agent.ID, PhaseDegraded, reason, agent.State, "degraded", env.LastSnapshotID)
				return nil, fmt.Errorf("refusing to adopt remote sandbox %q: %s: %w", persistedID, reason, ErrEgressPolicyMismatch)
			}

			reusePersisted := func(stateLabel string) (*liveRemoteSandbox, error) {
				reExec, eerr := entry.cfg.Provider.Executor(persistedID)
				if eerr != nil {
					entry.cfg.Provider.DetachSandbox(persistedID)
					return nil, fmt.Errorf("re-attach remote executor for preserved sandbox %q: %w", persistedID, eerr)
				}
				if berr := o.cfg.BundleStore.BindRemoteExecutor(env.WorkspaceID, "", reExec); berr != nil {
					entry.cfg.Provider.DetachSandbox(persistedID)
					return nil, fmt.Errorf("re-bind bundle executor for preserved sandbox %q: %w", persistedID, berr)
				}
				var reHomeDir, reGatewayCA string
				if statusEv.EffectiveEgress != nil {
					reGatewayCA = strings.TrimSpace(statusEv.EffectiveEgress.GatewayCAPath)
				}
				if isModeB {
					if strings.TrimSpace(env.EgressProfile) != "" {
						if err := validateGatewayCAPath(agent.ID, entry.name, env.EgressProfile, reGatewayCA); err != nil {
							entry.cfg.Provider.DetachSandbox(persistedID)
							return nil, err
						}
					}
					hd, herr := o.cfg.BundleStore.ResolveRemoteHarnessHomeDir(ctx, reExec)
					if herr != nil {
						entry.cfg.Provider.DetachSandbox(persistedID)
						return nil, fmt.Errorf("resolve harness home on preserved sandbox %q: %w", persistedID, herr)
					}
					reHomeDir = hd
				}
				o.bindBundleExecutor(env.WorkspaceID, persistedID, reExec)
				// A reattached Mode B sandbox (claude-code or opencode) has unknown
				// prior policy history and binary integrity across the daemon restart:
				// NEVER run ensureRemoteModeBHarness or take the binary SHA-256 baseline
				// from it; mark it for pre-turn snapshot-and-recycle into a fresh sandbox.
				reattached := &liveRemoteSandbox{
					driverName:      entry.name,
					envID:           env.ID,
					workspaceID:     env.WorkspaceID,
					sandboxID:       persistedID,
					remoteRef:       persistedRef,
					exec:            reExec,
					hydrated:        true,
					lastSnapshotID:  env.LastSnapshotID,
					isRemoteModeB:   isModeB,
					harness:         canonicalHarnessName(agent.Harness),
					egressProfile:   strings.TrimSpace(env.EgressProfile),
					gatewayCAPath:   reGatewayCA,
					harnessHomeDir:  reHomeDir,
					recycleRequired: isModeB,
					recycleReason: func() string {
						if isModeB {
							return "reattach_unknown_history"
						}
						return ""
					}(),
				}
				o.mu.Lock()
				o.remoteSandboxes[agent.ID] = reattached
				delete(o.reapedSandboxes, reattached.sandboxID)
				o.sandboxToAgent[entry.name+":"+persistedID] = agent.ID
				o.mu.Unlock()
				if stateLabel != "" {
					_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, persistedID, persistedRef, stateLabel, "", o.now())
				}
				return reattached, nil
			}

			if r, serr := o.sleepRecordStateMismatch(fence, agent, env, persistedID, statusEv, pollErr); serr != nil {
				entry.cfg.Provider.DetachSandbox(persistedID)
				return nil, serr
			} else if r != "" {
				sleepFallbackReason = r
			}
			if sleepFallbackReason == "" && pollErr == nil && statusEv.State == sandboxdriver.StateRunning {
				// Reuse the preserved running sandbox directly so all unsnapshotted work survives!
				nextState := ""
				if env.State != "degraded" {
					nextState = "running"
				}
				reused, rerr := reusePersisted(nextState)
				if rerr == nil {
					o.emitLifecyclePhase(agent.ID, PhaseReady, "reattached to running remote sandbox", agent.State, firstNonEmpty(nextState, env.State), env.LastSnapshotID)
					o.recordRemoteDriverRPCSuccess(entry)
				}
				return reused, rerr
			}
			var psw sleepWakeOutcome
			if sleepFallbackReason == "" && pollErr == nil && statusEv.State == sandboxdriver.StateSuspended {
				var werr error
				if psw, werr = o.tieredWake(ctx, fence, agent, env, entry, persistedID, persistedRef, statusEv, true); werr != nil {
					entry.cfg.Provider.DetachSandbox(persistedID)
					return nil, werr
				}
				if psw.handled && psw.decision.clean() {
					if psw.gatewayCAPath != "" {
						if statusEv.EffectiveEgress == nil {
							statusEv.EffectiveEgress = &sandboxdriver.EffectiveEgress{GatewayCAPath: psw.gatewayCAPath}
						} else {
							statusEv.EffectiveEgress.GatewayCAPath = psw.gatewayCAPath
						}
					}
					reused, uerr := reusePersisted("running")
					if uerr == nil {
						if psw.decision.Path == WakePathCold {
							o.mu.Lock()
							reused.wakeNotice = buildColdWakeNotice(psw.decision.Demoted)
							reused.wakeNoticeMeta = coldWakeNoticeMeta()
							reused.wakeNoticeID = "wake:" + uuid.NewString()
							o.mu.Unlock()
						}
						o.recordRemoteDriverRPCSuccess(entry)
					}
					return reused, uerr
				}
				if psw.handled && psw.decision.recovered() {
					reExec, eerr := entry.cfg.Provider.Executor(persistedID)
					if eerr != nil {
						failOut := psw
						failOut.decision = fallback(FallbackRepairFailed)
						if ferr := o.finishSleepFallback(fence, agent, env, persistedID, failOut); ferr != nil {
							entry.cfg.Provider.DetachSandbox(persistedID)
							return nil, ferr
						}
						sleepFallbackReason = FallbackRepairFailed
					} else {
						setupRan, _, fbReason, rerr := o.completeUncleanRecovery(
							ctx, fence, agent, env, entry, persistedID, persistedRef,
							reExec, isModeB, execSpec, pathPol, "", psw,
						)
						if rerr != nil {
							entry.cfg.Provider.DetachSandbox(persistedID)
							return nil, rerr
						}
						if fbReason == "" {
							if psw.gatewayCAPath != "" {
								if statusEv.EffectiveEgress == nil {
									statusEv.EffectiveEgress = &sandboxdriver.EffectiveEgress{GatewayCAPath: psw.gatewayCAPath}
								} else {
									statusEv.EffectiveEgress.GatewayCAPath = psw.gatewayCAPath
								}
							}
							reused, uerr := reusePersisted("running")
							if uerr == nil {
								o.mu.Lock()
								reused.wakeNotice = buildRecoveryWakeNotice(snapshotIgnore, setupRan)
								reused.wakeNoticeMeta = buildRecoveryWakeNoticeMeta(snapshotIgnore, setupRan)
								reused.wakeNoticeID = "wake:" + uuid.NewString()
								o.mu.Unlock()
								o.recordRemoteDriverRPCSuccess(entry)
							}
							return reused, uerr
						}
						sleepFallbackReason = fbReason
					}
				} else if psw.handled {
					sleepFallbackReason = psw.decision.Reason
				}
			}
			if !psw.handled && sleepFallbackReason == "" && pollErr == nil && statusEv.State == sandboxdriver.StateSuspended {
				o.emitLifecyclePhase(agent.ID, PhaseBooting, "resuming suspended remote sandbox", agent.State, "suspended", env.LastSnapshotID)
				if rerr := entry.cfg.Provider.ResumeSandbox(ctx, persistedID); rerr == nil {
					postEv, egErr := o.verifyPostResumeEgressNonTiered(ctx, fence, agent, env, entry, persistedID, persistedRef)
					if egErr != nil {
						entry.cfg.Provider.DetachSandbox(persistedID)
						return nil, egErr
					}
					if postEv.EffectiveEgress != nil {
						statusEv.EffectiveEgress = postEv.EffectiveEgress
					}
					reused, uerr := reusePersisted("running")
					if uerr == nil {
						o.emitLifecyclePhase(agent.ID, PhaseReady, "resumed remote sandbox", agent.State, "running", env.LastSnapshotID)
						o.recordRemoteDriverRPCSuccess(entry)
					}
					return reused, uerr
				} else if isTypedSandboxNotFound(rerr) {
					pollErr = rerr
				}
			}

			existingPollErr = pollErr
			var disp remoteDisposition
			if sleepFallbackReason != "" {
				if herr := o.sleepFallbackBeforeDestroy(agent.ID); herr != nil {
					entry.cfg.Provider.DetachSandbox(persistedID)
					return nil, herr
				}
				disp = dispositionDestroy
			} else {
				hasVerified := strings.TrimSpace(env.LastSnapshotID) != "" &&
					o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, env.LastSnapshotID) == nil
				disp = decideDisposition(env, statusEv, pollErr, hasVerified)
			}
			switch disp {
			case dispositionKeep, dispositionReapPending:
				entry.cfg.Provider.DetachSandbox(persistedID)
				detailErr := fmt.Sprintf("refusing to orphan preserved remote sandbox %q (disposition=%s status=%q poll_err=%v)",
					persistedID, disp, statusEv.State, pollErr)
				if disp == dispositionReapPending {
					_ = o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, agent.ID, env.ID, detailErr, o.now())
					o.notifyReap()
				}
				return nil, errors.New(detailErr)

			case dispositionSnapshotThenDestroy:
				reExec, eerr := entry.cfg.Provider.Executor(persistedID)
				var serr error
				var snap workspace.Snapshot
				if eerr != nil {
					serr = eerr
				} else if berr := o.cfg.BundleStore.BindRemoteExecutor(env.WorkspaceID, "", reExec); berr != nil {
					serr = berr
				} else {
					o.bindBundleExecutor(env.WorkspaceID, persistedID, reExec)
					snap, serr = o.snapshotRemoteTurnBoundary(ctx, fence, agent.ID, env)
					o.bindBundleExecutor(env.WorkspaceID, persistedID, nil)
				}
				if serr != nil || o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, snap.SnapshotID) != nil {
					entry.cfg.Provider.DetachSandbox(persistedID)
					detailErr := fmt.Sprintf("refusing to replace preserved unsnapshotted sandbox %q (status=%q snapshot_err=%v)",
						persistedID, statusEv.State, serr)
					_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, persistedID, persistedRef, "degraded", detailErr, o.now())
					return nil, errors.New(detailErr)
				}
				_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, o.now())
				env.SnapshotPending = false
				env.LastSnapshotID = snap.SnapshotID
				persistedToDestroy = persistedID
				persistedToDestroyRef = persistedRef

			case dispositionDestroy:
				// R6: if the preserved sandbox died/vanished (or is destroyed for an untrusted
				// sleep marker) while snapshot_pending or degraded, explicitly record work_lost
				// before replacing it!
				if env.SnapshotPending || env.State == "degraded" {
					cause := string(statusEv.State)
					if pollErr != nil {
						cause = pollErr.Error()
					}
					o.recordCrashUnsnapshottedIfPending(fence, agent, env, persistedID, cause, o.now())
				}
				if !isTypedSandboxNotFound(pollErr) {
					persistedToDestroy = persistedID
					persistedToDestroyRef = persistedRef
				}
			}
		}
	}

	// If a stale adapter worker is awake holding an old/dead Executor, sleep it first
	// so native.Adapter.StartOrWake binds the freshly created RemoteExecutor.
	if o.isAwake(agent.ID) && adp != nil {
		_ = adp.Sleep(ctx, agent.ID)
		o.clearAwake(agent.ID)
	}
	if hasExisting {
		o.mu.Lock()
		delete(o.sandboxToAgent, exDriverName+":"+exSandboxID)
		if o.remoteSandboxes[agent.ID] == existing {
			delete(o.remoteSandboxes, agent.ID)
		}
		o.mu.Unlock()
		o.bindBundleExecutor(exWsID, exSandboxID, nil)
		if !isTypedSandboxNotFound(existingPollErr) {
			destroyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			derr := entry.cfg.Provider.DestroySandboxWithRef(destroyCtx, exSandboxID, exRemoteRef)
			cancel()
			if derr != nil && !isTypedSandboxNotFound(derr) {
				// N2(c): failed destroy MUST retain sandbox_id/remote_ref and mark reap_pending!
				_ = o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, agent.ID, env.ID, derr.Error(), o.now())
				o.notifyReap()
				return nil, fmt.Errorf("destroy previous remote sandbox %q before replace (%w): %v", exSandboxID, ErrRemoteReapPending, derr)
			}
		}
	} else if persistedToDestroy != "" {
		destroyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		derr := entry.cfg.Provider.DestroySandboxWithRef(destroyCtx, persistedToDestroy, persistedToDestroyRef)
		cancel()
		if derr != nil && !isTypedSandboxNotFound(derr) {
			// N2(c): failed destroy MUST retain sandbox_id/remote_ref and mark reap_pending!
			_ = o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, agent.ID, env.ID, derr.Error(), o.now())
			o.notifyReap()
			return nil, fmt.Errorf("destroy preserved remote sandbox %q before replace (%w): %v", persistedToDestroy, ErrRemoteReapPending, derr)
		}
	}

	// Any sleep state still recorded for this environment belongs to a sandbox that
	// is gone or was just destroyed: this is the final clear of a fallback
	// (generations destroyed, the record removed, holds released), done only now
	// that no sandbox is bound, so it can never be resumed and a stale hold can
	// never block the new worker's lease.
	if envHasSleepRecord(env) {
		if cerr := o.cfg.Store.ClearSleepStateFenced(fence, env.ID, WakePathRehydrateFallback, o.now()); cerr != nil {
			o.checkLeaseLost(cerr)
			return nil, cerr
		}
		if sleepFallbackReason == "" {
			sleepFallbackReason = FallbackUnexpectedState
		}
	}

	mountIso := entry.cfg.MinIsolation
	if detail.Mount != nil && strings.TrimSpace(detail.Mount.IsolationLevel) != "" {
		mountIso = strings.TrimSpace(detail.Mount.IsolationLevel)
	}
	specHash := strings.TrimSpace(agent.SpecPin)
	wsFence := workspace.FromLeaderFence(fence)

	// Perform all Zone 1 local workspace validation, object-format checks, shadow checkout,
	// snapshot verification, and bundle construction strictly BEFORE CreateSandbox so a local
	// failure (missing repo, bad ref, unsupported/mismatched object format, missing snapshot,
	// unsafe restore) creates ZERO remote sandboxes.
	var (
		prepMat *workspace.PreparedMaterialize
		prepReh *workspace.PreparedRehydrate
	)
	if strings.TrimSpace(env.LastSnapshotID) == "" {
		var perr error
		prepMat, perr = o.cfg.BundleStore.PrepareMaterialize(ctx, workspace.MaterializeReq{
			WorkspaceID: env.WorkspaceID,
			EnvID:       env.ID,
			RepoPath:    env.RootPath,
			Ref:         env.RepoRef,
			Policy:      pathPol,
			SpecHash:    specHash,
			Fence:       wsFence,

			SnapshotIgnore: snapshotIgnore,
		})
		if perr != nil {
			wrapped := fmt.Errorf("materialize remote workspace %q: %w", env.WorkspaceID, perr)
			_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", "error", wrapped.Error(), o.now())
			o.emitLifecyclePhase(agent.ID, PhaseError, wrapped.Error(), agent.State, "error", env.LastSnapshotID)
			return nil, wrapped
		}
		defer prepMat.Abort()
	} else {
		var perr error
		prepReh, perr = o.cfg.BundleStore.PrepareRehydrate(ctx, workspace.RehydrateReq{
			WorkspaceID: env.WorkspaceID,
			EnvID:       env.ID,
			SnapshotID:  env.LastSnapshotID,
			Policy:      pathPol,
			SpecHash:    specHash,
			Fence:       wsFence,
		})
		if perr != nil {
			wrapped := fmt.Errorf("rehydrate remote workspace %q from snapshot %q: %w", env.WorkspaceID, env.LastSnapshotID, perr)
			_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", "error", wrapped.Error(), o.now())
			o.emitLifecyclePhase(agent.ID, PhaseError, wrapped.Error(), agent.State, "error", env.LastSnapshotID)
			return nil, wrapped
		}
	}

	egressProfile := strings.TrimSpace(env.EgressProfile)
	if prepReh != nil && o.testMutantDropEgressProfileOnRehydrate {
		egressProfile = ""
	}
	o.emitLifecyclePhase(agent.ID, PhaseBooting, "creating remote sandbox", agent.State, "booting", env.LastSnapshotID)
	timing := newRemoteSetupTiming()
	inst, err := entry.cfg.Provider.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: mountIso,
		ROPaths:      append([]string(nil), pathPol.ROPaths...),
		DeniedPaths:  append([]string(nil), pathPol.DeniedPaths...),
		Network: sandboxdriver.NetworkConfig{
			EgressProfile: egressProfile,
		},
		Labels: map[string]string{
			"yoke-agent-id":     agent.ID,
			"yoke-workspace-id": env.WorkspaceID,
			"yoke-env-id":       env.ID,
		},
	})
	if err != nil {
		_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", "error", err.Error(), o.now())
		o.emitLifecyclePhase(agent.ID, PhaseError, err.Error(), agent.State, "error", env.LastSnapshotID)
		return nil, fmt.Errorf("create remote sandbox on driver %q: %w", entry.name, err)
	}
	timing.mark(timingCreate)

	// S1: record the newly created sandbox ID/ref immediately after CreateSandbox returns so
	// an orphan scan running during slow hydration (> OrphanGracePeriod) sees it as referenced
	// before it enters o.remoteSandboxes and the persisted environment row.
	creatingRef := creatingSandboxRef{
		sandboxID: strings.TrimSpace(inst.SandboxID),
		remoteRef: firstNonEmpty(strings.TrimSpace(inst.RemoteRef), strings.TrimSpace(inst.SandboxID)),
	}
	o.mu.Lock()
	if o.creatingSandboxRefs == nil {
		o.creatingSandboxRefs = make(map[string]creatingSandboxRef)
	}
	o.creatingSandboxRefs[agent.ID] = creatingRef
	o.mu.Unlock()
	defer func() {
		o.mu.Lock()
		if cur, ok := o.creatingSandboxRefs[agent.ID]; ok && cur.sandboxID == creatingRef.sandboxID {
			delete(o.creatingSandboxRefs, agent.ID)
		}
		o.mu.Unlock()
	}()

	cleanupNewSandbox := func(reason string) {
		o.mu.Lock()
		delete(o.sandboxToAgent, entry.name+":"+inst.SandboxID)
		if cur := o.remoteSandboxes[agent.ID]; cur != nil && cur.sandboxID == inst.SandboxID {
			delete(o.remoteSandboxes, agent.ID)
		}
		o.mu.Unlock()
		o.bindBundleExecutor(env.WorkspaceID, inst.SandboxID, nil)
		destroyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		derr := entry.cfg.Provider.DestroySandboxWithRef(destroyCtx, inst.SandboxID, inst.RemoteRef)
		cancel()
		reason = strings.TrimSpace(reason)
		if derr != nil && !isTypedSandboxNotFound(derr) {
			// N2(c): failed teardown of a newly created sandbox MUST persist its ref as reap_pending!
			newRef := firstNonEmpty(strings.TrimSpace(inst.RemoteRef), inst.SandboxID)
			reapErr := derr.Error()
			if reason != "" {
				reapErr = fmt.Sprintf("%s (cleanup destroy failed: %v)", reason, derr)
			}
			_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, inst.SandboxID, newRef, "reap_pending", reapErr, o.now())
			o.notifyReap()
			return
		}
		nextState := "sleeping"
		if reason != "" {
			nextState = "error"
		}
		_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", nextState, reason, o.now())
	}

	if isModeB {
		if uerr := o.enforceRemoteRootPolicy(agent, entry.name, inst.SandboxID, inst.EffectiveUID, execSpec.Sandbox.EffectiveRootPolicy()); uerr != nil {
			cleanupNewSandbox(uerr.Error())
			o.emitLifecyclePhase(agent.ID, PhaseError, uerr.Error(), agent.State, "error", env.LastSnapshotID)
			return nil, uerr
		}
	}

	remoteExec, err := entry.cfg.Provider.Executor(inst.SandboxID)
	if err != nil {
		wrapped := fmt.Errorf("acquire remote executor for sandbox %q: %w", inst.SandboxID, err)
		cleanupNewSandbox(wrapped.Error())
		return nil, wrapped
	}

	o.bindBundleExecutor(env.WorkspaceID, inst.SandboxID, remoteExec)
	timing.mark(timingOther)

	if prepMat != nil {
		o.emitLifecyclePhase(agent.ID, PhaseHydrating, "hydrating remote workspace", agent.State, "hydrating", env.LastSnapshotID)
		if _, err := o.cfg.BundleStore.ApplyPreparedMaterialize(ctx, prepMat, remoteExec); err != nil {
			wrapped := fmt.Errorf("materialize remote workspace %q: %w", env.WorkspaceID, err)
			cleanupNewSandbox(wrapped.Error())
			o.emitLifecyclePhase(agent.ID, PhaseError, wrapped.Error(), agent.State, "error", env.LastSnapshotID)
			return nil, wrapped
		}
	} else {
		o.emitLifecyclePhase(agent.ID, PhaseRehydrating, "rehydrating remote workspace from snapshot", agent.State, "rehydrating", env.LastSnapshotID)
		prepReh.EnvID = inst.SandboxID
		mh, rerr := o.cfg.BundleStore.ApplyPreparedRehydrate(ctx, prepReh, remoteExec)
		if rerr != nil {
			wrapped := fmt.Errorf("rehydrate remote workspace %q from snapshot %q: %w", env.WorkspaceID, env.LastSnapshotID, rerr)
			cleanupNewSandbox(wrapped.Error())
			o.emitLifecyclePhase(agent.ID, PhaseError, wrapped.Error(), agent.State, "error", env.LastSnapshotID)
			return nil, wrapped
		}
		for _, w := range mh.Warnings {
			fmt.Fprintf(os.Stderr, "yoke: WARNING: rehydrate agent %s workspace %s: %s\n", agent.ID, env.WorkspaceID, w)
			if o.cfg.EventSink != nil {
				o.cfg.EventSink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     o.now(),
					Layer:         adapter.LayerWorkspace,
					Type:          "remote.rehydrate_warning",
					AgentID:       agent.ID,
					SessionID:     agent.ActiveSessionID,
					Harness:       agent.Harness,
					Trusted:       true,
					Payload: map[string]any{
						"workspace_id": env.WorkspaceID,
						"snapshot_id":  env.LastSnapshotID,
						"sandbox_id":   inst.SandboxID,
						"warning":      w,
					},
				})
			}
		}
	}

	timing.mark(timingWorkspaceUpload)

	var (
		harnessHomeDir              string
		remoteHarnessBin            string
		remoteHarnessBinSHA256      string
		remoteHarnessVersion        string
		remoteHarnessBinStatCache   []byte
		remoteOpencodeSchemaSHA256  string
		remoteManagedSettingsSHA256 string
		remoteWorkDir               string
		gatewayCAPath               string
	)
	if inst.EffectiveEgress != nil {
		gatewayCAPath = strings.TrimSpace(inst.EffectiveEgress.GatewayCAPath)
	}
	if isModeB {
		if strings.TrimSpace(env.EgressProfile) != "" {
			if cerr := validateGatewayCAPath(agent.ID, entry.name, env.EgressProfile, gatewayCAPath); cerr != nil {
				cleanupNewSandbox(cerr.Error())
				o.emitLifecyclePhase(agent.ID, PhaseError, cerr.Error(), agent.State, "error", env.LastSnapshotID)
				return nil, cerr
			}
		}
		hd, herr := o.cfg.BundleStore.ResolveRemoteHarnessHomeDir(ctx, remoteExec)
		if herr != nil {
			wrapped := fmt.Errorf("resolve remote harness home for agent %q: %w", agent.ID, herr)
			cleanupNewSandbox(wrapped.Error())
			o.emitLifecyclePhase(agent.ID, PhaseError, wrapped.Error(), agent.State, "error", env.LastSnapshotID)
			return nil, wrapped
		}
		// Run harness probe / fallback pinned install BEFORE rehydrating the
		// agent-controlled harness home so no restored ~/.npmrc can influence npm.
		timing.mark(timingOther)
		hBase, cerr := o.ensureRemoteModeBHarness(ctx, remoteExec, entry, agent, hd, gatewayCAPath)
		if cerr != nil {
			cleanupNewSandbox(cerr.Error())
			o.emitLifecyclePhase(agent.ID, PhaseError, cerr.Error(), agent.State, "error", env.LastSnapshotID)
			return nil, cerr
		}
		timing.mark(timingHarnessInstall)
		if canonicalHarnessName(agent.Harness) == "claude-code" {
			managedDir := o.claudeManagedSettingsDir()
			mb, merr := workspace.BaselineClaudeManagedSettings(ctx, remoteExec, managedDir)
			if merr != nil {
				wrapped := fmt.Errorf("baseline claude managed settings for agent %q: %w", agent.ID, merr)
				cleanupNewSandbox(wrapped.Error())
				o.emitLifecyclePhase(agent.ID, PhaseError, wrapped.Error(), agent.State, "error", env.LastSnapshotID)
				return nil, wrapped
			}
			remoteManagedSettingsSHA256 = mb.SHA256
			if (mb.DirWritable || mb.ParentWritable || mb.IsRoot) && o.cfg.EventSink != nil {
				o.cfg.EventSink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     o.now(),
					Layer:         adapter.LayerWorkspace,
					Type:          "remote.claude_managed_settings_writable_warning",
					AgentID:       agent.ID,
					Harness:       "claude-code",
					Trusted:       true,
					Payload: map[string]any{
						"agent_id":             agent.ID,
						"sandbox_id":           inst.SandboxID,
						"managed_settings_dir": managedDir,
						"dir_writable":         mb.DirWritable,
						"parent_writable":      mb.ParentWritable,
						"is_root":              mb.IsRoot,
					},
				})
			}
		}
		hhOpts := harnessHomeOptionsForHarness(agent.Harness)
		if _, rerr := o.cfg.BundleStore.InitOrRehydrateHarnessHome(ctx, agent.ID, remoteExec, hd, hhOpts...); rerr != nil {
			wrapped := fmt.Errorf("init/rehydrate remote harness home for agent %q: %w", agent.ID, rerr)
			cleanupNewSandbox(wrapped.Error())
			o.emitLifecyclePhase(agent.ID, PhaseError, wrapped.Error(), agent.State, "error", env.LastSnapshotID)
			return nil, wrapped
		}
		timing.mark(timingHarnessHome)
		harnessHomeDir = hd
		remoteHarnessBin = hBase.Bin
		remoteHarnessBinSHA256 = hBase.BinSHA256
		remoteHarnessVersion = hBase.HarnessVersion
		remoteHarnessBinStatCache = hBase.StatCacheJSON
		remoteOpencodeSchemaSHA256 = hBase.OpencodeSchemaSHA256
		remoteWorkDir = resolveRemoteWorkDir(ctx, remoteExec)
	}

	// Declared per-agent setup script: runs on every fresh create and rehydrate, before the
	// harness starts, and fails closed (the new sandbox is torn down) on any failure.
	setupRan := false
	if strings.TrimSpace(execSpec.Sandbox.SetupScript) != "" {
		o.emitLifecyclePhase(agent.ID, PhaseHydrating, "running sandbox setup script", agent.State, "hydrating", env.LastSnapshotID)
		ran, serr := o.runRemoteSetupScript(ctx, agent, remoteExec, inst.SandboxID, execSpec.Sandbox, prepReh != nil)
		if serr != nil {
			cleanupNewSandbox(serr.Error())
			o.emitLifecyclePhase(agent.ID, PhaseError, serr.Error(), agent.State, "error", env.LastSnapshotID)
			return nil, serr
		}
		setupRan = ran
		timing.mark(timingSetupScript)
	}
	wakeNotice, wakeNoticeMeta, wakeNoticeID := "", adapter.NoticeMeta{}, ""
	if prepReh != nil {
		wakeNotice = buildFallbackWakeNotice(snapshotIgnore, setupRan, sleepFallbackReason)
		wakeNoticeMeta = buildFallbackWakeNoticeMeta(snapshotIgnore, setupRan, sleepFallbackReason)
		wakeNoticeID = "wake:" + uuid.NewString()
	}

	remoteRef := firstNonEmpty(strings.TrimSpace(inst.RemoteRef), inst.SandboxID)
	live := &liveRemoteSandbox{
		wakeNotice:                  wakeNotice,
		wakeNoticeMeta:              wakeNoticeMeta,
		wakeNoticeID:                wakeNoticeID,
		driverName:                  entry.name,
		envID:                       env.ID,
		workspaceID:                 env.WorkspaceID,
		sandboxID:                   inst.SandboxID,
		remoteRef:                   remoteRef,
		exec:                        remoteExec,
		hydrated:                    true,
		lastSnapshotID:              env.LastSnapshotID,
		isRemoteModeB:               isModeB,
		harness:                     canonicalHarnessName(agent.Harness),
		egressProfile:               strings.TrimSpace(env.EgressProfile),
		gatewayCAPath:               gatewayCAPath,
		harnessHomeDir:              harnessHomeDir,
		remoteHarnessBin:            remoteHarnessBin,
		remoteHarnessBinSHA256:      remoteHarnessBinSHA256,
		remoteHarnessVersion:        remoteHarnessVersion,
		remoteHarnessBinStatCache:   remoteHarnessBinStatCache,
		remoteOpencodeSchemaSHA256:  remoteOpencodeSchemaSHA256,
		remoteManagedSettingsSHA256: remoteManagedSettingsSHA256,
		remoteWorkDir:               remoteWorkDir,
	}
	// Bug D: insert into o.remoteSandboxes BEFORE persisting binding to SQLite (rolling back on error)
	// so a concurrent reaper can never observe a persisted sandbox_id missing from the in-memory map.
	o.mu.Lock()
	o.remoteSandboxes[agent.ID] = live
	delete(o.reapedSandboxes, live.sandboxID)
	o.sandboxToAgent[entry.name+":"+inst.SandboxID] = agent.ID
	o.mu.Unlock()

	if err := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, inst.SandboxID, remoteRef, "running", "", o.now()); err != nil {
		wrapped := fmt.Errorf("persist remote_ref for agent %q: %w", agent.ID, err)
		cleanupNewSandbox(wrapped.Error())
		o.emitLifecyclePhase(agent.ID, PhaseError, wrapped.Error(), agent.State, "error", env.LastSnapshotID)
		return nil, wrapped
	}
	// Q1(a) + R6: before clearing any stale snapshot_pending carried onto a fresh replacement
	// sandbox (e.g. after a mid-turn sandbox crash cleared sandbox_id without recording work_lost),
	// record crash_unsnapshotted if snapshot_pending is still set!
	latestEnv := env
	if refreshed, rerr := o.cfg.Store.GetAgentEnvironment(agent.ID); rerr == nil {
		latestEnv = refreshed
	}
	if latestEnv.SnapshotPending {
		if !o.testMutantQ1SkipReplaceWorkLost {
			o.recordCrashUnsnapshottedIfPending(fence, agent, latestEnv, firstNonEmpty(env.SandboxID, "previous"), "sandbox replaced before pending snapshot verified", o.now())
		}
		if perr := o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, o.now()); perr != nil {
			o.checkLeaseLost(perr)
		}
	}
	o.emitLifecyclePhase(agent.ID, PhaseReady, "remote sandbox ready", agent.State, "running", env.LastSnapshotID)
	o.recordRemoteDriverRPCSuccess(entry)
	o.emitRemoteSetupTiming(agent, entry.name, inst.SandboxID, isModeB, prepReh != nil, timing)
	return live, nil
}

func (o *Orchestrator) snapshotRemoteTurnBoundary(
	ctx context.Context,
	fence store.LeaderFence,
	agentID string,
	env store.Environment,
) (workspace.Snapshot, error) {
	if o.cfg.BundleStore == nil {
		return workspace.Snapshot{}, fmt.Errorf("BundleStore is not configured")
	}
	checkEnv := env
	if o.cfg.Store != nil {
		if latestEnv, lerr := o.cfg.Store.GetAgentEnvironment(agentID); lerr == nil && latestEnv.ID == env.ID {
			checkEnv = latestEnv
		}
	}
	if o.envHasUntrustedSleepMarker(checkEnv) {
		return workspace.Snapshot{}, fmt.Errorf("refusing to snapshot environment %q carrying untrusted sleep marker", checkEnv.ID)
	}
	o.emitLifecyclePhase(agentID, PhaseSnapshotting, "capturing turn-boundary snapshot", store.AgentStateActive, "snapshotting", env.LastSnapshotID)
	if o.cfg.RemoteSnapshotHook != nil {
		if err := o.cfg.RemoteSnapshotHook(ctx, agentID, env.WorkspaceID); err != nil {
			return workspace.Snapshot{}, err
		}
	}
	snap, err := o.cfg.BundleStore.Snapshot(ctx, workspace.SnapshotReq{
		WorkspaceID: env.WorkspaceID,
		Fence:       workspace.FromLeaderFence(fence),
	})
	if err != nil {
		return workspace.Snapshot{}, err
	}
	if strings.TrimSpace(snap.SnapshotID) == "" || strings.TrimSpace(snap.TreeOID) == "" {
		return workspace.Snapshot{}, fmt.Errorf("snapshot returned empty snapshot_id or tree_oid")
	}
	if verr := o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, snap.SnapshotID); verr != nil {
		return workspace.Snapshot{}, fmt.Errorf("verify snapshot %q in Zone 1 store: %w", snap.SnapshotID, verr)
	}
	isModeB, merr := o.isAgentRemoteModeB(agentID)
	if merr != nil {
		return workspace.Snapshot{}, fmt.Errorf("determine Mode B status for agent %q before harness home snapshot: %w", agentID, merr)
	}
	if isModeB {
		if hhErr := o.snapshotAndVerifyRemoteHarnessHome(ctx, agentID, env); hhErr != nil {
			return workspace.Snapshot{}, fmt.Errorf("snapshot remote harness home for agent %q: %w", agentID, hhErr)
		}
	}
	if err := o.cfg.Store.UpdateEnvironmentLastSnapshot(fence, env.ID, snap.SnapshotID, o.now()); err != nil {
		o.checkLeaseLost(err)
		return workspace.Snapshot{}, fmt.Errorf("persist last_snapshot_id %q: %w", snap.SnapshotID, err)
	}
	o.mu.Lock()
	if live, ok := o.remoteSandboxes[agentID]; ok && live != nil {
		live.lastSnapshotID = snap.SnapshotID
	}
	o.mu.Unlock()
	pruneEnv := env
	pruneEnv.LastSnapshotID = snap.SnapshotID
	o.pruneRemoteSnapshots(ctx, agentID, pruneEnv)
	return snap, nil
}

func (o *Orchestrator) sleepIdleRemoteAgent(
	ctx context.Context,
	fence store.LeaderFence,
	agt store.Agent,
	env store.Environment,
	now time.Time,
) error {
	// Never destroy a sandbox on idle sleep if the agent is already in degraded snapshot posture
	// or has any pending/unverified asynchronous snapshot mutations (Constraint #1).
	if env.State == "degraded" || env.SnapshotPending || (agt.Blocked && agt.BlockedKind == "snapshot_failed") || o.HasPendingRemoteSnapshot(agt.ID) {
		return nil
	}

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

	entry := o.remoteDrivers[strings.TrimSpace(env.DriverName)]
	// A sandbox whose environment still carries a sleep record is one a wake
	// refused (fallback before its destroy, or an unrecorded clean wake): it is
	// never snapshotted or suspended again, only destroyed below.
	untrustedSleep := o.envHasUntrustedSleepMarker(env) || envHasSleepRecord(env)

	// Fix #10: cryptographically verify pinned snapshot ref & git tree objects (and harness
	// home manifest root for remote Mode B) in Zone 1 BEFORE any destroy or suspend.
	if !untrustedSleep {
		hasVerified := o.verifyRemoteAgentSnapshots(ctx, agt.ID, env)

		if hasLive && !hasVerified {
			snap, serr := o.snapshotRemoteTurnBoundary(ctx, fence, agt.ID, env)
			if serr != nil || o.cfg.BundleStore.VerifySnapshot(ctx, env.WorkspaceID, snap.SnapshotID) != nil {
				if serr == nil {
					serr = fmt.Errorf("post-snapshot verification failed for %q", snap.SnapshotID)
				}
				// Failed-snapshot degraded posture: NEVER destroy the sandbox!
				o.markRemoteSnapshotDegraded(fence, agt, env, liveSbID, liveRef, serr, now)
				return nil
			}
			env.LastSnapshotID = snap.SnapshotID
		}
		if hasLive && !o.verifyRemoteAgentSnapshots(ctx, agt.ID, env) {
			o.markRemoteSnapshotDegraded(fence, agt, env, liveSbID, liveRef, errors.New("refusing idle destroy without verified Zone 1 snapshot objects"), now)
			return nil
		}
	}

	// Defense in depth under agentReconcileLock: re-check active execs, shells, pending
	// snapshots, and keep-awake leases immediately before sleeping/destroying the sandbox.
	if o.HasActiveExec(agt.ID) || o.HasActiveOrClosingShell(agt.ID) || o.HasPendingRemoteSnapshot(agt.ID) || o.HasActiveKeepAlive(agt.ID, o.now()) {
		return nil
	}

	if adp, aerr := o.cfg.Driver.AdapterFor(agt.Harness); aerr == nil {
		if serr := o.quiesceAdapterBeforeSnapshot(ctx, adp, agt.ID, "idle_sleep", liveSbID); serr != nil {
			return serr
		}
	}
	o.clearAwake(agt.ID)
	o.notifySessionEnded(agt.ActiveSessionID)

	// B2 (#52): In remote Mode B, the harness process stays alive between turns, so
	// background Bash jobs or hooks can mutate the workspace after the turn-boundary
	// snapshot cleared snapshot_pending. Now that adp.Sleep has quiesced the harness,
	// capture a fresh verified workspace snapshot AND harness-home snapshot BEFORE
	// any suspend/destroy. If either fails, enter degraded posture and keep the sandbox!
	if hasLive && !untrustedSleep && o.isRemoteModeBHarness(agt.Harness) {
		snap, qerr := o.snapshotModeBPostQuiesce(ctx, fence, agt.ID, env, "idle_sleep", nil)
		if qerr != nil {
			_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, true, now)
			o.markRemoteSnapshotDegraded(fence, agt, env, liveSbID, liveRef, fmt.Errorf("pre-sleep %w", qerr), now)
			return nil
		}
		env.LastSnapshotID = snap.SnapshotID
	}

	if hasLive && entry != nil {
		supportsSuspend := false
		entry.mu.Lock()
		if entry.handshake != nil {
			supportsSuspend = entry.handshake.Capabilities.SuspendResume
		}
		entry.mu.Unlock()

		if tier := o.sleepEntryTier(agt, entry); supportsSuspend && tier != "" && !untrustedSleep {
			// Tiered suspend: record the generation (and the hot hold) in the same
			// fenced write that marks the binding suspended. Unsupported tier,
			// limit, any other error, or an unrecordable generation falls through
			// to today's destroy below (a verified snapshot exists).
			if handled, terr := o.suspendRemoteLadder(ctx, fence, agt, env, entry, live, liveSbID, liveRef, tier, now); handled {
				return terr
			}
		} else if supportsSuspend && !o.sleepEnabledFor(entry) && !untrustedSleep {
			// Tier-less suspend only while tiered sleep is off for this driver:
			// with sleep on but no effective tier (for example hot dropped for a
			// missing clock_resync) a suspend would leave a driver-chosen state
			// that Zone 1 never fenced, so the destroy below is taken instead.
			if serr := entry.cfg.Provider.SuspendSandbox(ctx, liveSbID); serr == nil {
				o.mu.Lock()
				if cur := o.remoteSandboxes[agt.ID]; cur == live {
					cur.suspended = true
				}
				o.mu.Unlock()
				_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, liveSbID, liveRef, "suspended", "", now)
				if terr := o.cfg.Store.TransitionAgentState(fence, agt.ID, store.AgentStateSleeping, "", nil, now); terr != nil {
					return terr
				}
				o.emitLifecyclePhase(agt.ID, PhaseSleeping, "remote sandbox suspended on idle timeout", store.AgentStateSleeping, "suspended", env.LastSnapshotID)
				return nil
			} else if !errors.Is(serr, remote.ErrNotSupported) {
				// Suspend failed unexpectedly; fall through to destroy since verified snapshot exists.
			}
		}

		// Driver does not support suspend_resume (or suspend unsupported/failed):
		// verified snapshot objects exist, so destroy sandbox cleanly and clear remote_ref
		// ONLY after DestroySandbox succeeds or returns typed not-found (N2(a)).
		o.mu.Lock()
		delete(o.sandboxToAgent, liveDriver+":"+liveSbID)
		if o.remoteSandboxes[agt.ID] == live {
			delete(o.remoteSandboxes, agt.ID)
		}
		o.mu.Unlock()
		o.bindBundleExecutor(liveWsID, liveSbID, nil)

		if derr := entry.cfg.Provider.DestroySandboxWithRef(ctx, liveSbID, liveRef); derr != nil && !isTypedSandboxNotFound(derr) {
			if merr := o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, agt.ID, env.ID, derr.Error(), now); merr != nil {
				return merr
			}
			o.notifyReap()
			return nil
		}
		_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", "sleeping", "", now)
		if untrustedSleep {
			_ = o.cfg.Store.ClearSleepStateFenced(fence, env.ID, WakePathRehydrateFallback, now)
		}
	} else {
		_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", "sleeping", "", now)
		if untrustedSleep {
			_ = o.cfg.Store.ClearSleepStateFenced(fence, env.ID, WakePathRehydrateFallback, now)
		}
	}

	if terr := o.cfg.Store.TransitionAgentState(fence, agt.ID, store.AgentStateSleeping, "", nil, now); terr != nil {
		return terr
	}
	o.emitLifecyclePhase(agt.ID, PhaseSleeping, "remote sandbox torn down on idle timeout", store.AgentStateSleeping, "sleeping", env.LastSnapshotID)
	return nil
}

func (o *Orchestrator) markRemoteSnapshotDegraded(
	fence store.LeaderFence,
	agt store.Agent,
	env store.Environment,
	sandboxID, remoteRef string,
	snapErr error,
	now time.Time,
) {
	errMsg := snapErr.Error()
	o.degradeEnvBinding(fence, env.ID, sandboxID, remoteRef, errMsg, isSnapshotDriverLostError(snapErr) || o.envKeepsDriverLost(env), now)

	payloadMap := map[string]any{
		"kind":         "snapshot_failed",
		"agent_id":     agt.ID,
		"workspace_id": env.WorkspaceID,
		"sandbox_id":   sandboxID,
		"remote_ref":   remoteRef,
		"error":        errMsg,
	}
	if isSnapshotDriverLostError(snapErr) {
		// Typed driver loss stays transient so driver-lost recovery remains eligible.
		payloadMap["transient"] = true
		payloadMap["cause"] = LaunchCauseDriverUnavailable
		payloadMap["driver"] = strings.TrimSpace(env.DriverName)
	}
	payload, _ := json.Marshal(payloadMap)
	_ = o.cfg.Store.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID:            agt.ID,
		State:              store.AgentStateIdleWarm,
		Blocked:            true,
		BlockedKind:        "snapshot_failed",
		BlockedPayloadJSON: string(payload),
		BlockedAt:          now,
		ScheduleIdleSleep:  false,
		OutboxItems: []store.OutboxItem{{
			Kind:        "blocked_notice",
			DedupeKey:   fmt.Sprintf("snapshot_failed:%s:%d", agt.ID, now.UnixNano()),
			PayloadJSON: string(payload),
		}},
	}, now)
	o.notifyOutbox()
	o.emitLifecyclePhase(agt.ID, PhaseDegraded, errMsg, store.AgentStateIdleWarm, "degraded", env.LastSnapshotID)

	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerWorkspace,
			Type:          "remote.snapshot_failed",
			AgentID:       agt.ID,
			SessionID:     agt.ActiveSessionID,
			Harness:       agt.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"workspace_id": env.WorkspaceID,
				"sandbox_id":   sandboxID,
				"remote_ref":   remoteRef,
				"error":        errMsg,
			},
		})
	}
}

// snapshotBeforeTerminate attempts a best-effort Zone 1 snapshot before Terminate
// destroys a live remote sandbox and records the outcome as a C6 agent event + durable
// outbox notice on failure so the user can see that unsnapshotted work was lost (Fix #4b).
//
// T1: When live == nil (e.g. after driver_lost left a bound degraded/snapshot_pending
// sandbox detached from o.remoteSandboxes), it first attempts to reattach via RemoteRef
// and capture a verified covering snapshot before allowing teardown; if reattach or
// snapshot fails while the sandbox may still be alive, it returns a non-nil refuseErr
// (wrapping ErrUnsnapshottedWork) so Terminate NEVER destroys unsnapshotted work without
// a covering snapshot or a durably recorded work_lost notice.
func (o *Orchestrator) snapshotBeforeTerminate(ctx context.Context, agt store.Agent, sleepErr error) (error, *store.OutboxItem, error) {
	agentID := agt.ID
	o.mu.Lock()
	live := o.remoteSandboxes[agentID]
	var liveSbID string
	if live != nil {
		liveSbID = live.sandboxID
	}
	o.mu.Unlock()
	if live == nil {
		env, isRemote, err := o.agentRemoteEnv(agentID)
		if err != nil || !isRemote {
			return nil, nil, nil
		}
		if o.envHasUntrustedSleepMarker(env) {
			if env.SnapshotPending || env.State == "degraded" {
				if fence, ok := o.leader.Fence(); ok {
					sbID := firstNonEmpty(strings.TrimSpace(env.SandboxID), strings.TrimSpace(env.RemoteRef))
					o.recordCrashUnsnapshottedIfPending(fence, agt, env, sbID, "terminate destroyed sandbox with untrusted sleep marker", o.now())
					_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, o.now())
				}
			}
			return nil, nil, nil
		}
		persistedID := firstNonEmpty(strings.TrimSpace(env.SandboxID), strings.TrimSpace(env.RemoteRef))
		if persistedID != "" && (env.State == "degraded" || env.SnapshotPending) && !o.testMutantTerminateSkipDetachedRecovery {
			return o.recoverDetachedBeforeTerminate(ctx, agt, env, persistedID, strings.TrimSpace(env.RemoteRef))
		}
		return nil, nil, nil
	}
	env, isRemote, err := o.agentRemoteEnv(agentID)
	if err != nil || !isRemote || o.cfg.BundleStore == nil {
		return nil, nil, nil
	}
	if o.envHasUntrustedSleepMarker(env) {
		if env.SnapshotPending || env.State == "degraded" {
			if fence, ok := o.leader.Fence(); ok {
				o.recordCrashUnsnapshottedIfPending(fence, agt, env, liveSbID, "terminate destroyed sandbox with untrusted sleep marker", o.now())
				_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, o.now())
			}
		}
		return nil, nil, nil
	}
	now := o.now()
	fence, hasFence := o.leader.Fence()
	var (
		snap    workspace.Snapshot
		snapErr error
	)
	if !hasFence {
		snapErr = store.ErrLeaseLost
	} else {
		preSeq := o.captureMutationSeq(agentID)
		snapCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		snap, snapErr = o.snapshotRemoteTurnBoundary(snapCtx, fence, agentID, env)
		cancel()
		if snapErr == nil {
			// R4 + Q1(b) + T1: clear snapshot_pending=0 strictly through pendingDBMu ONLY if no
			// newer mutation arrived and no active exec or open shell remains. Terminate has already
			// killed the harness and closed shells, so ignore executeTurn's async inFlight unwind
			// and closing shells while strictly keeping HasActiveExec (T1).
			cleared := o.clearPendingIfCoveredForTerminate(fence, agentID, env.ID, preSeq)
			if !cleared && !o.testMutantQ1IgnoreTerminateUncover {
				snapErr = fmt.Errorf("terminate snapshot left uncovered mutations (active_exec=%v active_open_shell=%v)",
					o.HasActiveExec(agentID), o.HasActiveOpenShell(agentID))
			}
		}
	}

	payload := map[string]any{
		"agent_id":     agentID,
		"workspace_id": env.WorkspaceID,
		"sandbox_id":   liveSbID,
		"ok":           snapErr == nil,
	}
	if sleepErr != nil {
		payload["sleep_err"] = sleepErr.Error()
	}
	var noticeItem *store.OutboxItem
	if snapErr == nil {
		payload["snapshot_id"] = snap.SnapshotID
	} else {
		payload["error"] = snapErr.Error()
		payload["work_lost"] = true
		fmt.Fprintf(os.Stderr, "yoke: WARNING: best-effort snapshot before Terminate failed for agent %s (sandbox=%s): %v\n",
			agentID, liveSbID, snapErr)
		rawNotice, _ := json.Marshal(map[string]any{
			"kind":         "terminate_snapshot_failed",
			"agent_id":     agentID,
			"session_id":   agt.ActiveSessionID,
			"workspace_id": env.WorkspaceID,
			"sandbox_id":   liveSbID,
			"work_lost":    true,
			"error":        snapErr.Error(),
		})
		noticeItem = &store.OutboxItem{
			Kind:        "blocked_notice",
			DedupeKey:   fmt.Sprintf("terminate_snapshot_failed:%s:%s:%d", agentID, liveSbID, now.UnixNano()),
			PayloadJSON: string(rawNotice),
		}
		if hasFence {
			summary := fmt.Sprintf("terminate_snapshot_failed (sandbox=%s): %s", liveSbID, snapErr.Error())
			_ = o.cfg.Store.MarkEnvironmentWorkLost(fence, env.ID, "terminate_snapshot_failed", summary, now)
			_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now)
		}
	}
	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerWorkspace,
			Type:          "remote.terminate_snapshot",
			AgentID:       agentID,
			SessionID:     agt.ActiveSessionID,
			Harness:       agt.Harness,
			Trusted:       true,
			Payload:       payload,
		})
	}
	return snapErr, noticeItem, nil
}

// recoverDetachedBeforeTerminate enforces T1 when Terminate is called on an agent whose
// remote sandbox is detached from o.remoteSandboxes (e.g. after driver_lost) while the
// persisted environment row is still degraded or snapshot_pending:
//   - Path (a): reattach via RemoteRef, capture and verify a covering Zone 1 snapshot, clear
//     snapshot_pending, then permit Terminate to destroy the sandbox cleanly.
//   - Confirmed dead/gone: record durable crash_unsnapshotted work_lost and clear pending,
//     then permit Terminate to clean up the dead binding.
//   - Path (b) fallback: if reattach or snapshot fails while the sandbox may still be alive,
//     refuse Terminate with ErrUnsnapshottedWork and leave the sandbox alive & bound!
func (o *Orchestrator) recoverDetachedBeforeTerminate(
	ctx context.Context,
	agt store.Agent,
	env store.Environment,
	persistedID, persistedRef string,
) (error, *store.OutboxItem, error) {
	now := o.now()
	refuse := func(reason string) (error, *store.OutboxItem, error) {
		return nil, nil, fmt.Errorf(
			"refusing to terminate agent %q: bound remote sandbox %q is %s (snapshot_pending=%v) and recovery snapshot failed (%s); recover driver or retire with --discard-unsnapshotted to force destroy and record work_lost: %w",
			agt.ID, persistedID, env.State, env.SnapshotPending, reason, ErrUnsnapshottedWork,
		)
	}

	fence, hasFence := o.leader.Fence()
	if !hasFence {
		return nil, nil, store.ErrLeaseLost
	}
	if o.cfg.BundleStore == nil {
		return refuse("workspace bundle store unavailable")
	}
	entry, ok := o.remoteDrivers[strings.TrimSpace(env.DriverName)]
	if !ok || entry == nil || entry.cfg.Provider == nil {
		return refuse(fmt.Sprintf("remote driver %q unavailable", env.DriverName))
	}

	opCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	if _, cerr := o.ensureDriverConnected(opCtx, entry); cerr != nil {
		return refuse(cerr.Error())
	}
	pollEv, pollErr := entry.cfg.Provider.AttachSandboxWithOptions(opCtx, persistedID, persistedRef, attachOptionsForEnv(env))
	if pollErr == nil && pollEv.EffectiveEgress != nil && pollEv.EffectiveEgress.Mismatch {
		entry.cfg.Provider.DetachSandbox(persistedID)
		reason := firstNonEmpty(
			strings.TrimSpace(pollEv.EffectiveEgress.MismatchReason),
			strings.TrimSpace(pollEv.Detail),
			fmt.Sprintf("reattach egress policy mismatch for profile %q", env.EgressProfile),
		)
		return refuse(reason)
	}

	if pollErr == nil && pollEv.State == sandboxdriver.StateRunning {
		reExec, eerr := entry.cfg.Provider.Executor(persistedID)
		if eerr != nil {
			entry.cfg.Provider.DetachSandbox(persistedID)
			return refuse(eerr.Error())
		}
		if berr := o.cfg.BundleStore.BindRemoteExecutor(env.WorkspaceID, "", reExec); berr != nil {
			entry.cfg.Provider.DetachSandbox(persistedID)
			return refuse(berr.Error())
		}
		o.bindBundleExecutor(env.WorkspaceID, persistedID, reExec)
		preSeq := o.captureMutationSeq(agt.ID)
		snap, serr := o.snapshotRemoteTurnBoundary(opCtx, fence, agt.ID, env)
		o.bindBundleExecutor(env.WorkspaceID, persistedID, nil)
		if serr != nil {
			entry.cfg.Provider.DetachSandbox(persistedID)
			return refuse(serr.Error())
		}
		if verr := o.cfg.BundleStore.VerifySnapshot(opCtx, env.WorkspaceID, snap.SnapshotID); verr != nil {
			entry.cfg.Provider.DetachSandbox(persistedID)
			return refuse(fmt.Sprintf("verify recovery snapshot %s: %v", snap.SnapshotID, verr))
		}
		cleared := o.clearPendingIfCoveredForTerminate(fence, agt.ID, env.ID, preSeq)
		if !cleared && !o.testMutantQ1IgnoreTerminateUncover {
			entry.cfg.Provider.DetachSandbox(persistedID)
			return refuse(fmt.Sprintf("recovery snapshot left uncovered mutations (active_exec=%v active_open_shell=%v)",
				o.HasActiveExec(agt.ID), o.HasActiveOpenShell(agt.ID)))
		}
		if o.cfg.EventSink != nil {
			o.cfg.EventSink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     now,
				Layer:         adapter.LayerWorkspace,
				Type:          "remote.terminate_snapshot",
				AgentID:       agt.ID,
				SessionID:     agt.ActiveSessionID,
				Harness:       agt.Harness,
				Trusted:       true,
				Payload: map[string]any{
					"agent_id":     agt.ID,
					"workspace_id": env.WorkspaceID,
					"sandbox_id":   persistedID,
					"ok":           true,
					"snapshot_id":  snap.SnapshotID,
					"reattached":   true,
				},
			})
		}
		return nil, nil, nil
	}

	confirmedGone := isTypedSandboxNotFound(pollErr) ||
		(pollErr == nil && (pollEv.State == sandboxdriver.StateStopped || pollEv.State == sandboxdriver.StateCrashed))
	if confirmedGone {
		cause := string(pollEv.State)
		if pollErr != nil {
			cause = pollErr.Error()
		}
		o.recordCrashUnsnapshottedIfPending(fence, agt, env, persistedID, cause, now)
		_ = o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now)
		return nil, nil, nil
	}

	entry.cfg.Provider.DetachSandbox(persistedID)
	reason := string(pollEv.State)
	if pollErr != nil {
		reason = pollErr.Error()
	}
	return refuse(firstNonEmpty(strings.TrimSpace(reason), "sandbox state unknown"))
}

func attachOptionsForEnv(env store.Environment) remote.AttachOptions {
	return remote.AttachOptions{
		EgressProfile:      env.EgressProfile,
		PersistedSuspended: env.State == "suspended" || envHasSleepRecord(env),
		PersistedSleepTier: strings.TrimSpace(env.SleepTier),
	}
}

func (o *Orchestrator) reapRemoteSandbox(ctx context.Context, agentID string, cleanupWorkspace bool, reason string) {
	o.reapRemoteSandboxWithNote(ctx, agentID, cleanupWorkspace, reason, "")
}

// reapedSandboxRetention bounds how long a reaped sandbox ID is remembered; a stale scheduler
// can only be descheduled for a tiny window, so a short retention is ample.
const reapedSandboxRetention = 10 * time.Minute

// markSandboxReapedLocked records sandboxID as deliberately reaped. Caller holds o.mu.
func (o *Orchestrator) markSandboxReapedLocked(sandboxID string) {
	if sandboxID == "" {
		return
	}
	now := o.now()
	if o.reapedSandboxes == nil {
		o.reapedSandboxes = make(map[string]time.Time)
	}
	for id, at := range o.reapedSandboxes {
		if now.Sub(at) > reapedSandboxRetention {
			delete(o.reapedSandboxes, id)
		}
	}
	o.reapedSandboxes[sandboxID] = now
}

func (o *Orchestrator) reapRemoteSandboxWithNote(ctx context.Context, agentID string, cleanupWorkspace bool, reason, note string) {
	o.mu.Lock()
	live := o.remoteSandboxes[agentID]
	var (
		liveDriver string
		liveSbID   string
		liveRef    string
		liveWsID   string
	)
	if live != nil {
		liveDriver = live.driverName
		liveSbID = live.sandboxID
		liveRef = live.remoteRef
		liveWsID = live.workspaceID
		delete(o.sandboxToAgent, liveDriver+":"+liveSbID)
		delete(o.remoteSandboxes, agentID)
		o.markSandboxReapedLocked(liveSbID)
		if reason != "" {
			// Nit 1: only record deliberateReap while a turn for agentID is actively in flight;
			// when not in flight, clean up immediately to prevent unbounded map growth.
			if _, inFlight := o.inFlight[agentID]; inFlight {
				o.deliberateReap[liveSbID] = reason
			} else {
				delete(o.deliberateReap, liveSbID)
			}
			delete(o.lostSandboxes, liveSbID)
		}
	}
	o.mu.Unlock()

	env, isRemote, err := o.agentRemoteEnv(agentID)
	if !isRemote && live == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var destroyErr error
	targetSbID := liveSbID
	targetRef := liveRef
	targetDrv := liveDriver
	if targetSbID == "" && err == nil && isRemote {
		targetSbID = firstNonEmpty(strings.TrimSpace(env.SandboxID), strings.TrimSpace(env.RemoteRef))
		targetDrv = strings.TrimSpace(env.DriverName)
	}
	if targetRef == "" && err == nil && isRemote {
		targetRef = strings.TrimSpace(env.RemoteRef)
	}
	if live != nil {
		o.bindBundleExecutor(liveWsID, liveSbID, nil)
	}
	if targetSbID != "" || targetRef != "" {
		if entry, ok := o.remoteDrivers[targetDrv]; ok && entry.cfg.Provider != nil {
			destroyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if _, cerr := o.ensureDriverConnected(destroyCtx, entry); cerr != nil {
				destroyErr = cerr
			} else {
				destroyErr = entry.cfg.Provider.DestroySandboxWithRef(destroyCtx, targetSbID, targetRef)
			}
			cancel()
		} else {
			destroyErr = fmt.Errorf("remote driver %q unavailable on reap: %w", targetDrv, ErrRemoteDriverNotFound)
		}
	}

	if err == nil && isRemote {
		nextState := "sleeping"
		if cleanupWorkspace {
			nextState = "retired"
		}
		// Fix #6 + N2(b): NEVER perform unfenced DB writes, and NEVER clear sandbox_id/remote_ref
		// if DestroySandbox failed with a non-not-found error!
		if fence, ok := o.leader.Fence(); ok {
			if targetSbID != "" && destroyErr != nil && !isTypedSandboxNotFound(destroyErr) {
				_ = o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, agentID, env.ID, firstNonEmpty(note, destroyErr.Error()), o.now())
				o.notifyReap()
			} else {
				_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", nextState, note, o.now())
				if reason == "retire" || cleanupWorkspace {
					_ = o.cfg.Store.DestroyAllSleepGenerationsFenced(fence, env.ID, o.now())
				} else if envHasSleepRecord(env) {
					_ = o.cfg.Store.ClearSleepStateFenced(fence, env.ID, WakePathRehydrateFallback, o.now())
				}
			}
		}
		if cleanupWorkspace && o.cfg.BundleStore != nil && strings.TrimSpace(env.WorkspaceID) != "" {
			_ = o.cfg.BundleStore.Cleanup(ctx, env.WorkspaceID)
			_ = o.cfg.BundleStore.CleanupHarnessHome(agentID)
		}
	}
}

// cleanupRetiredRemoteWorkspaces removes Zone 1 snapshot stores and marks remote
// environments "retired" strictly AFTER RetireAgent commits in store.Store (Fix #7),
// using strictly leader-fenced DB writes (Fix #6). When a prior reap left the environment
// in state="reap_pending" with a non-empty sandbox_id/remote_ref (N2(b)), it preserves
// that pending binding so ProcessPendingRemoteReapsOnce can destroy the sandbox later.
func (o *Orchestrator) cleanupRetiredRemoteWorkspaces(ctx context.Context, agentIDs []string) {
	if ctx == nil {
		ctx = context.Background()
	}
	fence, hasFence := o.leader.Fence()
	for _, aid := range agentIDs {
		env, isRemote, err := o.agentRemoteEnv(aid)
		if err != nil || !isRemote {
			continue
		}
		if hasFence && env.State != "reap_pending" &&
			strings.TrimSpace(env.SandboxID) == "" && strings.TrimSpace(env.RemoteRef) == "" {
			_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", "retired", "", o.now())
			_ = o.cfg.Store.DestroyAllSleepGenerationsFenced(fence, env.ID, o.now())
		}
		if o.cfg.BundleStore != nil && strings.TrimSpace(env.WorkspaceID) != "" {
			_ = o.cfg.BundleStore.Cleanup(ctx, env.WorkspaceID)
			_ = o.cfg.BundleStore.CleanupHarnessHome(aid)
		}
	}
}

// DiffWorkspaceOptions configures read-only DiffAgentWorkspaceWithOptions requests.
type DiffWorkspaceOptions struct {
	IncludePatch  bool
	MaxPatchBytes int
}

// DiffAgentWorkspace returns a read-only Layer 4 pre-promote DiffReport for a managed
// agent (local git worktree or remote sandbox) comparing its latest verified Zone 1
// snapshot against its immutable baseline snapshot.
func (o *Orchestrator) DiffAgentWorkspace(ctx context.Context, agentID string) (workspace.DiffReport, error) {
	return o.DiffAgentWorkspaceWithOptions(ctx, agentID, DiffWorkspaceOptions{})
}

// DiffAgentWorkspaceWithOptions returns a strictly read-only Layer 4 DiffReport from verified
// Zone 1 snapshots (NEVER creating a new snapshot), optionally including a size-capped unified patch.
func (o *Orchestrator) DiffAgentWorkspaceWithOptions(ctx context.Context, agentID string, opts DiffWorkspaceOptions) (workspace.DiffReport, error) {
	aid := strings.TrimSpace(agentID)
	detail, err := o.cfg.Store.GetAgentDetail(aid)
	if err != nil {
		return workspace.DiffReport{}, err
	}
	if detail.Environment == nil {
		return workspace.DiffReport{}, fmt.Errorf("agent %q has no workspace environment: %w", detail.Agent.ID, workspace.ErrWorkspaceNotFound)
	}

	var wsStore workspace.WorkspaceStore
	switch detail.Environment.Kind {
	case store.EnvKindRemoteSandbox:
		if o.cfg.BundleStore == nil {
			return workspace.DiffReport{}, fmt.Errorf("remote workspace store is not configured")
		}
		if err := o.waitForSnapshotCoverage(ctx, aid, 0); err != nil {
			return workspace.DiffReport{}, err
		}
		// Re-read detail after waiting for async snapshot coverage so LastSnapshotID is current.
		detail, err = o.cfg.Store.GetAgentDetail(aid)
		if err != nil {
			return workspace.DiffReport{}, err
		}
		if detail.Environment == nil {
			return workspace.DiffReport{}, fmt.Errorf("agent %q has no workspace environment: %w", detail.Agent.ID, workspace.ErrWorkspaceNotFound)
		}
		wsStore = o.cfg.BundleStore
	case store.EnvKindLocalDir:
		if o.cfg.WorkspaceStore == nil {
			return workspace.DiffReport{}, fmt.Errorf("local workspace store is not configured")
		}
		wsStore = o.cfg.WorkspaceStore
	default:
		return workspace.DiffReport{}, fmt.Errorf("agent %q has unsupported workspace environment kind %q", detail.Agent.ID, detail.Environment.Kind)
	}

	if strings.TrimSpace(detail.Environment.WorkspaceID) == "" {
		return workspace.DiffReport{}, fmt.Errorf("agent %q has no bound workspace: %w", detail.Agent.ID, workspace.ErrWorkspaceNotFound)
	}
	if strings.TrimSpace(detail.Environment.LastSnapshotID) == "" {
		return workspace.DiffReport{}, fmt.Errorf("agent %q has no verified Zone 1 snapshot yet: %w", detail.Agent.ID, workspace.ErrSnapshotNotFound)
	}
	if detail.Environment.Kind == store.EnvKindLocalDir {
		unlockWS := o.acquireLocalWorkspaceLock(detail.Environment.WorkspaceID)
		defer unlockWS()
	}
	pathPol := buildWorkspacePathPolicy(detail.Mount)
	return wsStore.Diff(ctx, workspace.DiffReq{
		WorkspaceID:         detail.Environment.WorkspaceID,
		CandidateSnapshotID: detail.Environment.LastSnapshotID,
		IncludePatch:        opts.IncludePatch,
		MaxPatchBytes:       opts.MaxPatchBytes,
		Policy:              pathPol,
		SpecHash:            strings.TrimSpace(detail.Agent.SpecPin),
		EventSink:           o.cfg.EventSink,
		EventMeta: workspace.EventMeta{
			AgentID:   detail.Agent.ID,
			SessionID: detail.Agent.ActiveSessionID,
			Harness:   detail.Agent.Harness,
		},
	})
}

// PromoteAgentWorkspace promotes a managed agent's (local git worktree or remote sandbox)
// latest verified Zone 1 snapshot back into the host git repository under the active leader
// lease fence and Layer 4 diff gate.
func (o *Orchestrator) PromoteAgentWorkspace(ctx context.Context, agentID string, req PromoteWorkspaceReq) (workspace.ExportResult, error) {
	fence, ok := o.leader.Fence()
	if !ok {
		return workspace.ExportResult{}, store.ErrLeaseLost
	}
	aid := strings.TrimSpace(agentID)
	detail, err := o.cfg.Store.GetAgentDetail(aid)
	if err != nil {
		return workspace.ExportResult{}, err
	}
	if detail.Environment == nil {
		return workspace.ExportResult{}, fmt.Errorf("agent %q has no workspace environment: %w", detail.Agent.ID, workspace.ErrWorkspaceNotFound)
	}

	var wsStore workspace.WorkspaceStore
	switch detail.Environment.Kind {
	case store.EnvKindRemoteSandbox:
		if o.cfg.BundleStore == nil {
			return workspace.ExportResult{}, fmt.Errorf("remote workspace store is not configured")
		}
		if err := o.waitForSnapshotCoverage(ctx, aid, 0); err != nil {
			return workspace.ExportResult{}, err
		}
		detail, err = o.cfg.Store.GetAgentDetail(aid)
		if err != nil {
			return workspace.ExportResult{}, err
		}
		if detail.Environment == nil {
			return workspace.ExportResult{}, fmt.Errorf("agent %q has no workspace environment: %w", detail.Agent.ID, workspace.ErrWorkspaceNotFound)
		}
		wsStore = o.cfg.BundleStore
	case store.EnvKindLocalDir:
		if o.cfg.WorkspaceStore == nil {
			return workspace.ExportResult{}, fmt.Errorf("local workspace store is not configured")
		}
		wsStore = o.cfg.WorkspaceStore
	default:
		return workspace.ExportResult{}, fmt.Errorf("agent %q has unsupported workspace environment kind %q", detail.Agent.ID, detail.Environment.Kind)
	}

	if strings.TrimSpace(detail.Environment.WorkspaceID) == "" {
		return workspace.ExportResult{}, fmt.Errorf("agent %q has no bound workspace: %w", detail.Agent.ID, workspace.ErrWorkspaceNotFound)
	}
	if strings.TrimSpace(detail.Environment.LastSnapshotID) == "" {
		return workspace.ExportResult{}, fmt.Errorf("agent %q has no verified Zone 1 snapshot yet: %w", detail.Agent.ID, workspace.ErrSnapshotNotFound)
	}

	format := req.Format
	if format == "" {
		format = workspace.ExportFormatBranch
	}
	targetRef := strings.TrimSpace(req.TargetRef)
	if targetRef == "" && format == workspace.ExportFormatBranch {
		targetRef = "yoke/" + detail.Agent.ID
	}

	if detail.Environment.Kind == store.EnvKindLocalDir {
		unlockWS := o.acquireLocalWorkspaceLock(detail.Environment.WorkspaceID)
		defer unlockWS()
	}
	pathPol := buildWorkspacePathPolicy(detail.Mount)
	res, err := wsStore.ExportGit(ctx, workspace.ExportGitReq{
		WorkspaceID:         detail.Environment.WorkspaceID,
		CandidateSnapshotID: detail.Environment.LastSnapshotID,
		Policy:              pathPol,
		SpecHash:            strings.TrimSpace(detail.Agent.SpecPin),
		TargetRef:           targetRef,
		Format:              format,
		BundlePath:          strings.TrimSpace(req.BundlePath),
		CommitMessage:       strings.TrimSpace(req.CommitMessage),
		AuthorName:          strings.TrimSpace(req.AuthorName),
		AuthorEmail:         strings.TrimSpace(req.AuthorEmail),
		AllowHarnessConfig:  req.AllowHarnessConfig,
		Fence:               workspace.FromLeaderFence(fence),
		EventSink:           o.cfg.EventSink,
		EventMeta: workspace.EventMeta{
			AgentID:   detail.Agent.ID,
			SessionID: detail.Agent.ActiveSessionID,
			Harness:   detail.Agent.Harness,
		},
	})
	if err != nil {
		o.checkLeaseLost(err)
		return res, err
	}
	// Record the exact snapshot that was exported, under the same leader fence, so later
	// retire/wt-pre-remove checks diff against it instead of the workspace base. Only a
	// successful export reaches this point; rejected or failed promotes never mark anything.
	promotedID := firstNonEmpty(strings.TrimSpace(res.CandidateSnapshotID), strings.TrimSpace(detail.Environment.LastSnapshotID))
	if perr := o.cfg.Store.SetEnvironmentLastPromotedSnapshotFenced(fence, detail.Environment.ID, promotedID, o.now()); perr != nil {
		o.checkLeaseLost(perr)
		return res, fmt.Errorf("promoted snapshot %q but failed to record it: %w", promotedID, perr)
	}
	return res, nil
}

// LiveRemoteSandboxID returns the currently active sandbox ID for agentID, if any (primarily for diagnostics/tests).
func (o *Orchestrator) LiveRemoteSandboxID(agentID string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if live, ok := o.remoteSandboxes[strings.TrimSpace(agentID)]; ok && live != nil {
		return live.sandboxID
	}
	return ""
}
