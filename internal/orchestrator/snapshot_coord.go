package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

const (
	defaultAsyncSnapshotRetryBase      = 30 * time.Second
	defaultAsyncSnapshotRetryMax       = 15 * time.Minute
	defaultSnapshotCoverageWaitTimeout = 30 * time.Second
	defaultAsyncSnapshotLeaseTTL       = 60 * time.Second
	minAsyncSnapshotLeaseRenewInterval = 20 * time.Millisecond
)

var (
	// ErrSnapshotDegraded indicates a remote agent's asynchronous Zone 1 snapshot
	// failed and the environment is in degraded posture awaiting recovery or explicit action.
	ErrSnapshotDegraded = errors.New("remote workspace snapshot is degraded")

	// ErrUnsnapshottedWork indicates an operation (such as Retire) was refused because
	// remote workspace mutations have not yet been covered by a verified Zone 1 snapshot.
	ErrUnsnapshottedWork = errors.New("remote workspace has unsnapshotted changes")
)

// RemoteSnapshotCoordStatus exposes a point-in-time diagnostic view of one agent's
// per-workspace snapshot coordinator state.
type RemoteSnapshotCoordStatus struct {
	MutationSeq   uint64
	CoveredSeq    uint64
	InFlight      bool
	Queued        bool
	QueuedSeq     uint64
	TurnPending   bool
	DegradedSince time.Time
	LastErr       string
	RetryCount    int
	NextRetryAt   time.Time
	HasLease      bool
	HasRetryTimer bool
	Closed        bool
}

type remoteSnapshotCoord struct {
	agentID string

	// pendingDBMu serializes durable SQLite snapshot_pending transitions (1 vs 0)
	// with mutationSeq/coveredSeq updates so a completing older snapshot can NEVER
	// clear snapshot_pending=0 after a newer concurrent exec already wrote snapshot_pending=1.
	// Lock order: pendingDBMu -> mu (never reverse; never hold mu across SQLite I/O).
	pendingDBMu sync.Mutex

	mu            sync.Mutex
	changedCh     chan struct{}
	mutationSeq   uint64
	coveredSeq    uint64
	inFlight      bool
	queued        bool
	queuedSeq     uint64
	queuedDetail  string
	queuedSbID    string
	queuedRef     string
	turnPending   bool
	leaseID       string
	leaseStopCh   chan struct{}
	leaseDoneCh   chan struct{}
	degradedSince time.Time
	lastErr       string
	retryCount    int
	nextRetryAt   time.Time
	retryTimer    *time.Timer
	closed        bool
	// drained is set (under mu) once the coordinator has been removed from o.snapshotCoords by
	// drainAndStopSnapshotCoord/stopSnapshotCoord. A drained coordinator is never revived.
	drained bool
}

func newRemoteSnapshotCoord(agentID string) *remoteSnapshotCoord {
	return &remoteSnapshotCoord{
		agentID:   agentID,
		changedCh: make(chan struct{}),
	}
}

func (c *remoteSnapshotCoord) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *remoteSnapshotCoord) broadcastLocked() {
	if c.changedCh != nil {
		close(c.changedCh)
	}
	c.changedCh = make(chan struct{})
}

func (c *remoteSnapshotCoord) cancelRetryTimerLocked() {
	if c.retryTimer != nil {
		c.retryTimer.Stop()
		c.retryTimer = nil
	}
}

func (o *Orchestrator) asyncSnapshotRetryBase() time.Duration {
	if o.cfg.AsyncSnapshotRetryBase > 0 {
		return o.cfg.AsyncSnapshotRetryBase
	}
	return defaultAsyncSnapshotRetryBase
}

func (o *Orchestrator) asyncSnapshotRetryMax() time.Duration {
	if o.cfg.AsyncSnapshotRetryMax > 0 {
		return o.cfg.AsyncSnapshotRetryMax
	}
	return defaultAsyncSnapshotRetryMax
}

func (o *Orchestrator) snapshotCoverageWaitTimeout() time.Duration {
	if o.cfg.SnapshotCoverageWaitTimeout > 0 {
		return o.cfg.SnapshotCoverageWaitTimeout
	}
	return defaultSnapshotCoverageWaitTimeout
}

func (o *Orchestrator) asyncSnapshotLeaseTTL() time.Duration {
	if o.cfg.AsyncSnapshotLeaseTTL > 0 {
		return o.cfg.AsyncSnapshotLeaseTTL
	}
	return defaultAsyncSnapshotLeaseTTL
}

func (o *Orchestrator) getSnapshotCoord(agentID string) *remoteSnapshotCoord {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.snapshotCoords == nil {
		return nil
	}
	return o.snapshotCoords[aid]
}

func (o *Orchestrator) getOrCreateSnapshotCoord(agentID string) *remoteSnapshotCoord {
	aid := strings.TrimSpace(agentID)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.snapshotCoords == nil {
		o.snapshotCoords = make(map[string]*remoteSnapshotCoord)
	}
	c, ok := o.snapshotCoords[aid]
	if !ok {
		c = newRemoteSnapshotCoord(aid)
		o.snapshotCoords[aid] = c
	}
	return c
}

// getLiveSnapshotCoord refuses sandboxID if it was deliberately reaped, and otherwise gets or
// creates the coordinator, both inside ONE o.mu critical section. The reap records the ID
// under o.mu together with deleting remoteSandboxes, and the drain removes the coordinator
// under o.mu, so against any schedule either the schedule wins (the drain then releases its
// lease) or it loses and is refused here without creating a coordinator or lease. Untracked
// or replaced (not reaped) sandboxes still schedule so pending/degraded handling is preserved.
func (o *Orchestrator) getLiveSnapshotCoord(agentID, sandboxID string) (*remoteSnapshotCoord, bool) {
	aid := strings.TrimSpace(agentID)
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, reaped := o.reapedSandboxes[sandboxID]; reaped {
		return nil, false
	}
	if o.snapshotCoords == nil {
		o.snapshotCoords = make(map[string]*remoteSnapshotCoord)
	}
	c, ok := o.snapshotCoords[aid]
	if !ok {
		c = newRemoteSnapshotCoord(aid)
		o.snapshotCoords[aid] = c
	}
	return c, true
}

// persistSnapshotPending writes the durable B1/R2/R3 snapshot_pending marker on the
// agent's remote environment using a leader-fenced SQLite update. Callers holding
// c.pendingDBMu ensure strict ordering between setting pending=true and clearing pending=false.
//
// R3: When pending==true, retries once on non-ErrLeaseLost store errors and returns the error
// so callers (ExecAgent, OpenAgentShell, executeTurn) fail closed before mutating the sandbox.
// When pending==false, failures are logged loudly and remain best-effort.
func (o *Orchestrator) persistSnapshotPending(agentID string, pending bool) error {
	if pending && o.testMutantSkipPersistPending {
		return nil
	}
	fence, hasFence := o.leader.Fence()
	if !hasFence {
		if pending {
			return store.ErrLeaseLost
		}
		return nil
	}
	env, isRemote, err := o.agentRemoteEnv(agentID)
	if err != nil {
		if pending {
			return fmt.Errorf("lookup remote environment for snapshot_pending: %w", err)
		}
		fmt.Fprintf(os.Stderr, "yoke: WARNING: failed to lookup remote env while clearing snapshot_pending for %s: %v\n", agentID, err)
		return err
	}
	if !isRemote || strings.TrimSpace(env.ID) == "" {
		return nil
	}

	writeOnce := func() error {
		if hookPtr := o.testSetPendingErrHook.Load(); hookPtr != nil && *hookPtr != nil {
			if herr := (*hookPtr)(env.ID, pending); herr != nil {
				return herr
			}
		}
		return o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, env.ID, pending, o.now())
	}

	serr := writeOnce()
	if serr != nil && pending && !errors.Is(serr, store.ErrLeaseLost) {
		time.Sleep(10 * time.Millisecond)
		serr = writeOnce()
	}
	if serr != nil {
		o.checkLeaseLost(serr)
		fmt.Fprintf(os.Stderr, "yoke: WARNING: SetEnvironmentSnapshotPendingFenced(agent=%s env=%s pending=%v) failed: %v\n",
			agentID, env.ID, pending, serr)
		return serr
	}
	return nil
}

// markRemoteMutationPending durably persists snapshot_pending=1 BEFORE a remote mutation
// begins (ExecRun, PTYOpen, or turn execution — R2) and fails closed on store error (R3).
// Q2: on failure the sandbox was never touched, so roll back mutationSeq and do NOT set
// degradedSince (which would pin idle sleep with no retry timer armed).
func (o *Orchestrator) markRemoteMutationPending(agentID string) (uint64, error) {
	c := o.getOrCreateSnapshotCoord(agentID)
	c.pendingDBMu.Lock()
	c.mu.Lock()
	if c.closed {
		c.closed = false
	}
	prevSeq := c.mutationSeq
	c.mutationSeq++
	seq := c.mutationSeq
	c.mu.Unlock()

	err := o.persistSnapshotPending(agentID, true)
	if err != nil {
		c.mu.Lock()
		if c.mutationSeq == seq {
			c.mutationSeq = prevSeq
		}
		c.broadcastLocked()
		c.mu.Unlock()
		c.pendingDBMu.Unlock()
		return 0, err
	}
	c.pendingDBMu.Unlock()
	return seq, nil
}

// captureMutationSeq returns the agent's current mutationSeq (0 if no coordinator exists).
// Callers taking an authoritative final snapshot (shutdownRemoteSandboxes, snapshotBeforeTerminate)
// capture this BEFORE snapshotting and pass it to clearPendingIfCovered AFTER snapshotting (R4).
func (o *Orchestrator) captureMutationSeq(agentID string) uint64 {
	c := o.getSnapshotCoord(agentID)
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mutationSeq
}

// clearPendingIfCovered serializes clearing snapshot_pending=0 through c.pendingDBMu and ONLY
// clears when coveredSeq >= c.mutationSeq AND no remote exec, shell, or turn is active (R4 + Nit #2).
func (o *Orchestrator) clearPendingIfCovered(fence store.LeaderFence, agentID, envID string, coveredSeq uint64) bool {
	return o.clearPendingIfCoveredOpts(fence, agentID, envID, coveredSeq, false)
}

// clearPendingIfCoveredForTerminate is the Terminate-only variant used by snapshotBeforeTerminate
// AFTER adp.Terminate and closeShellsForAgent(skipSnapshot=true) have already killed the harness
// and closed shells. It ignores inFlight (executeTurn's defer unwinds asynchronously) and
// closing/cancelled shells, while strictly keeping the mutationSeq, HasActiveExec, and
// HasActiveOpenShell checks (T1 + Q1b).
func (o *Orchestrator) clearPendingIfCoveredForTerminate(fence store.LeaderFence, agentID, envID string, coveredSeq uint64) bool {
	return o.clearPendingIfCoveredOpts(fence, agentID, envID, coveredSeq, true)
}

func (o *Orchestrator) clearPendingIfCoveredOpts(fence store.LeaderFence, agentID, envID string, coveredSeq uint64, forTerminate bool) bool {
	c := o.getOrCreateSnapshotCoord(agentID)
	c.pendingDBMu.Lock()
	defer c.pendingDBMu.Unlock()

	c.mu.Lock()
	if coveredSeq > c.coveredSeq {
		c.coveredSeq = coveredSeq
	}
	covered := c.coveredSeq >= c.mutationSeq
	c.mu.Unlock()

	var canClear bool
	if forTerminate {
		canClear = covered &&
			!o.HasActiveExec(agentID) &&
			!o.HasActiveOpenShell(agentID)
	} else {
		canClear = covered &&
			!o.HasActiveExec(agentID) &&
			!o.HasActiveOrClosingShell(agentID) &&
			!o.isInFlight(agentID)
	}
	if !canClear {
		return false
	}
	if strings.TrimSpace(envID) != "" {
		if serr := o.cfg.Store.SetEnvironmentSnapshotPendingFenced(fence, envID, false, o.now()); serr != nil {
			o.checkLeaseLost(serr)
			fmt.Fprintf(os.Stderr, "yoke: WARNING: clearPendingIfCovered(agent=%s env=%s) failed: %v\n", agentID, envID, serr)
			return false
		}
	}
	return true
}

// ensureAsyncLeaseLocked reserves a fresh keep-awake lease ID on c if none is active.
// The caller MUST invoke startOrRenewAsyncLease(c, agentID, leaseID, stopCh, doneCh, startedNew)
// immediately AFTER unlocking c.mu.
func (c *remoteSnapshotCoord) ensureAsyncLeaseLocked() (leaseID string, stopCh chan struct{}, doneCh chan struct{}, startedNew bool) {
	if c.leaseID != "" {
		return c.leaseID, nil, nil, false
	}
	c.leaseID = "async_snap_" + uuid.NewString()
	c.leaseStopCh = make(chan struct{})
	c.leaseDoneCh = make(chan struct{})
	return c.leaseID, c.leaseStopCh, c.leaseDoneCh, true
}

func (c *remoteSnapshotCoord) takeAsyncLeaseForReleaseLocked() (leaseID string, stopCh chan struct{}, doneCh chan struct{}) {
	leaseID = c.leaseID
	stopCh = c.leaseStopCh
	doneCh = c.leaseDoneCh
	c.leaseID = ""
	c.leaseStopCh = nil
	c.leaseDoneCh = nil
	return leaseID, stopCh, doneCh
}

// startOrRenewAsyncLease returns false when a concurrent drain took leaseID off c (or drained c)
// before the lease could be acquired; in that case no lease or heartbeat is left behind.
func (o *Orchestrator) startOrRenewAsyncLease(c *remoteSnapshotCoord, agentID, leaseID string, stopCh, doneCh chan struct{}, startedNew bool) bool {
	if leaseID == "" {
		return true
	}
	stillOwned := func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return !c.drained && c.leaseID == leaseID
	}
	abandon := func() bool {
		// The drain already took (or will take) the lease and waits on doneCh/stopCh for a
		// heartbeat that will never start: finish them so it cannot block, then drop any lease.
		if startedNew && doneCh != nil {
			close(doneCh)
		}
		o.ReleaseKeepAlive(agentID, leaseID)
		return false
	}
	if !stillOwned() {
		return abandon()
	}
	ttl := o.asyncSnapshotLeaseTTL()
	// Acquire/renew synchronously BEFORE returning so there is zero window where
	// sleepIdleAgent can observe no active keep-awake lease (Constraint #1).
	o.acquireInternalKeepAlive(agentID, leaseID, "async-snapshot", ttl)
	if !stillOwned() {
		return abandon()
	}
	if !startedNew {
		return true
	}
	renewEvery := ttl / 3
	if renewEvery < minAsyncSnapshotLeaseRenewInterval {
		renewEvery = minAsyncSnapshotLeaseRenewInterval
	}
	o.mu.Lock()
	runCtx := o.ctx
	o.mu.Unlock()
	if runCtx == nil {
		runCtx = context.Background()
	}
	if !o.spawnTracked(func() {
		defer close(doneCh)
		ticker := time.NewTicker(renewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-runCtx.Done():
				return
			case <-ticker.C:
				o.acquireInternalKeepAlive(agentID, leaseID, "async-snapshot", ttl)
			}
		}
	}) {
		close(doneCh)
	}
	return true
}

func (o *Orchestrator) releaseAsyncLease(agentID, leaseID string, stopCh, doneCh chan struct{}) {
	if stopCh != nil {
		close(stopCh)
	}
	if doneCh != nil {
		<-doneCh
	}
	if leaseID != "" {
		o.ReleaseKeepAlive(agentID, leaseID)
	}
}

// scheduleAsyncSnapshot records a remote workspace mutation from exec/!<cmd>/shell close,
// durably persists snapshot_pending=1 BEFORE returning (B1), acquires/renews the daemon
// keep-awake lease (owner="async-snapshot") synchronously BEFORE returning, and either
// starts a single background snapshot worker or coalesces into at most 1 queued follow-up
// snapshot (Constraints #1, #2 & Amendment A5).
func (o *Orchestrator) scheduleAsyncSnapshot(agentID, sandboxID, remoteRef, detail string) uint64 {
	c, live := o.getLiveSnapshotCoord(agentID, sandboxID)
	if !live {
		fmt.Fprintf(os.Stderr, "yoke: skipping async snapshot for agent=%s: sandbox %q was reaped\n", agentID, sandboxID)
		return 0
	}
	turnActive := o.isInFlight(agentID)

	c.pendingDBMu.Lock()
	c.mu.Lock()
	if c.drained {
		// A drain removed this coordinator between the liveness gate and here: never revive it.
		c.mu.Unlock()
		c.pendingDBMu.Unlock()
		return 0
	}
	if c.closed {
		c.closed = false
	}
	c.mutationSeq++
	seq := c.mutationSeq
	c.cancelRetryTimerLocked()

	leaseID, stopCh, doneCh, startedNew := c.ensureAsyncLeaseLocked()

	startWorker := false
	if !c.inFlight && !c.turnPending && !turnActive {
		c.inFlight = true
		c.queued = false
		c.queuedSeq = 0
		startWorker = true
	} else {
		// Coalesce: at most ONE follow-up snapshot queued while a snapshot or turn is active.
		c.queued = true
		c.queuedSeq = seq
		c.queuedDetail = detail
		c.queuedSbID = sandboxID
		c.queuedRef = remoteRef
	}
	c.broadcastLocked()
	c.mu.Unlock()

	// B1/R3: durably persist snapshot_pending=1 BEFORE releasing pendingDBMu and BEFORE returning!
	if perr := o.persistSnapshotPending(agentID, true); perr != nil {
		now := o.now()
		c.mu.Lock()
		if c.degradedSince.IsZero() {
			c.degradedSince = now
		}
		c.lastErr = "persist snapshot_pending failed: " + perr.Error()
		c.broadcastLocked()
		c.mu.Unlock()
	}
	c.pendingDBMu.Unlock()

	if o.testAfterAsyncLeaseReservedHook != nil {
		o.testAfterAsyncLeaseReservedHook(agentID)
	}
	// Synchronously acquire/renew keep-awake lease BEFORE returning to caller!
	if !o.startOrRenewAsyncLease(c, agentID, leaseID, stopCh, doneCh, startedNew) {
		// A drain took the lease between reservation and acquisition: nothing was leaked.
		c.mu.Lock()
		if startWorker {
			c.inFlight = false
		}
		c.broadcastLocked()
		c.mu.Unlock()
		return 0
	}

	if startWorker {
		if !o.spawnTracked(func() {
			o.runAsyncSnapshotWorker(c, sandboxID, remoteRef, detail)
		}) {
			c.mu.Lock()
			c.inFlight = false
			c.broadcastLocked()
			c.mu.Unlock()
		}
	} else if !o.isInFlight(agentID) {
		// S1 Dekker re-check: if the turn cleared inFlight and ran kickQueuedAsyncSnapshotIfAny
		// BEFORE we set c.queued=true above, kick now so the queued snapshot is never stranded!
		o.kickQueuedAsyncSnapshotIfAny(agentID)
	}
	return seq
}

func (o *Orchestrator) computeAsyncRetryDelay(retryCount int) time.Duration {
	base := o.asyncSnapshotRetryBase()
	maxDelay := o.asyncSnapshotRetryMax()
	if retryCount < 1 {
		retryCount = 1
	}
	shift := min(retryCount-1, 10)
	delay := base * time.Duration(1<<shift)
	if delay <= 0 || delay > maxDelay {
		delay = maxDelay
	}
	return delay
}

func (o *Orchestrator) isShuttingDown() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.stopping || (o.ctx != nil && o.ctx.Err() != nil)
}

func (o *Orchestrator) runAsyncSnapshotWorker(c *remoteSnapshotCoord, sandboxID, remoteRef, detail string) {
	curSbID := sandboxID
	curRef := remoteRef
	curDetail := detail

	for {
		if o.isShuttingDown() {
			c.mu.Lock()
			relID, relStop, relDone := c.takeAsyncLeaseForReleaseLocked()
			c.mu.Unlock()
			o.releaseAsyncLease(c.agentID, relID, relStop, relDone)
			c.mu.Lock()
			c.inFlight = false
			c.queued = false
			c.queuedSeq = 0
			c.broadcastLocked()
			c.mu.Unlock()
			return
		}
		c.mu.Lock()
		if c.closed {
			c.inFlight = false
			c.broadcastLocked()
			c.mu.Unlock()
			return
		}
		targetSeq := c.mutationSeq
		if c.queued {
			c.queued = false
			c.queuedSeq = 0
			if c.queuedDetail != "" {
				curDetail = c.queuedDetail
			}
			if c.queuedSbID != "" {
				curSbID = c.queuedSbID
			}
			if c.queuedRef != "" {
				curRef = c.queuedRef
			}
		}
		c.mu.Unlock()

		// S3: Inspect live sandbox tracking explicitly. NEVER falsely mark work covered
		// when a sandbox disappears from memory (e.g. driver_lost/StateUnknown), and NEVER
		// silently hold the async-snapshot lease until terminate when untracked or replaced!
		var snapErr error
		allowRetry := true
		releaseLeaseReason := ""
		liveID := o.LiveRemoteSandboxID(c.agentID)
		if liveID == "" {
			if c.isClosed() {
				c.mu.Lock()
				relID, relStop, relDone := c.takeAsyncLeaseForReleaseLocked()
				c.mu.Unlock()
				o.releaseAsyncLease(c.agentID, relID, relStop, relDone)
				c.mu.Lock()
				c.inFlight = false
				c.queued = false
				c.broadcastLocked()
				c.mu.Unlock()
				return
			}
			env, isRemote, eerr := o.agentRemoteEnv(c.agentID)
			if eerr == nil && (!isRemote || (env.State == "retired" && strings.TrimSpace(env.SandboxID) == "")) {
				c.mu.Lock()
				relID, relStop, relDone := c.takeAsyncLeaseForReleaseLocked()
				c.mu.Unlock()
				o.releaseAsyncLease(c.agentID, relID, relStop, relDone)
				c.mu.Lock()
				c.inFlight = false
				c.queued = false
				c.broadcastLocked()
				c.mu.Unlock()
				return
			}
			// Sandbox is untracked (e.g. driver_lost / StateUnknown) while possibly still alive:
			// leave coveredSeq unchanged AND leave B1 snapshot_pending=1 set, and release the
			// keep-awake lease with an explicit recorded reason + C6 event instead of holding
			// it indefinitely until terminate.
			snapErr = errors.New("remote sandbox is untracked (driver lost or state unknown); unsnapshotted changes preserved as pending")
			allowRetry = false
			releaseLeaseReason = "sandbox_untracked"
		} else if curSbID != "" && liveID != curSbID {
			// Sandbox was replaced before pending mutations on curSbID were verified:
			// NEVER claim curSbID's mutations are covered and NEVER hold the lease or stall waiters!
			snapErr = fmt.Errorf("remote sandbox changed from %q to %q before pending snapshot verified", curSbID, liveID)
			allowRetry = false
			releaseLeaseReason = "sandbox_replaced"
		} else {
			if curSbID == "" {
				curSbID = liveID
			}
			fence, hasFence := o.leader.Fence()
			if !hasFence {
				snapErr = store.ErrLeaseLost
			} else if o.cfg.BundleStore == nil {
				snapErr = errors.New("BundleStore is not configured")
			} else {
				env, isRemote, eerr := o.agentRemoteEnv(c.agentID)
				if eerr != nil {
					snapErr = eerr
				} else if !isRemote {
					snapErr = errors.New("agent is no longer remote")
				} else {
					if curRef == "" {
						curRef = firstNonEmpty(env.RemoteRef, curSbID)
					}
					snapCtx, snapCancel := context.WithTimeout(context.Background(), shellExecSnapshotTimeout)
					_, serr := o.snapshotRemoteWorkspace(snapCtx, fence, c.agentID, env, curDetail)
					snapCancel()
					if serr == nil {
						if env.State == "degraded" && !c.isClosed() {
							_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, curSbID, curRef, "running", "", o.now())
						}
					} else {
						snapErr = serr
						// S2: if Terminate/Retire/Stop already closed this coordinator, do NOT
						// overwrite the sleeping/retired environment state with degraded!
						if !c.isClosed() {
							if agt, gerr := o.cfg.Store.GetAgent(c.agentID); gerr == nil {
								o.markRemoteEnvSnapshotDegraded(fence, agt, env, curSbID, curRef, serr, o.now())
							}
						}
					}
				}
			}
		}

		if snapErr == nil {
			turnActiveNow := o.isInFlight(c.agentID)
			stoppingNow := o.isShuttingDown()

			c.pendingDBMu.Lock()
			c.mu.Lock()
			effectiveCovered := c.coveredSeq
			if targetSeq > effectiveCovered {
				effectiveCovered = targetSeq
			}
			c.degradedSince = time.Time{}
			c.lastErr = ""
			c.retryCount = 0
			c.nextRetryAt = time.Time{}
			c.cancelRetryTimerLocked()

			// Amendment A5: if a synchronous turn-boundary snapshot is waiting, hand it the
			// immediate next slot and let it supersede any queued async snapshot!
			if c.turnPending {
				c.coveredSeq = effectiveCovered
				c.inFlight = false
				c.queued = false
				c.queuedSeq = 0
				c.broadcastLocked()
				c.mu.Unlock()
				c.pendingDBMu.Unlock()
				return
			}
			// Coalesced follow-up: if additional mutations arrived during this snapshot AND no
			// turn is actively running to supersede them (and orchestrator is not shutting down),
			// loop once more (keeping snapshot_pending=1)!
			if !c.closed && !stoppingNow && effectiveCovered < c.mutationSeq {
				c.coveredSeq = effectiveCovered
				if turnActiveNow {
					// A turn started while we were snapshotting; defer to turn-boundary snapshot!
					c.inFlight = false
					c.queued = true
					c.queuedSeq = c.mutationSeq
					c.broadcastLocked()
					c.mu.Unlock()
					c.pendingDBMu.Unlock()
					// S1 Dekker re-check: if the turn already exited before c.queued=true, kick now!
					if !o.isInFlight(c.agentID) {
						o.kickQueuedAsyncSnapshotIfAny(c.agentID)
					}
					return
				}
				c.queued = false
				c.queuedSeq = 0
				if c.queuedDetail != "" {
					curDetail = c.queuedDetail
				}
				if c.queuedSbID != "" {
					curSbID = c.queuedSbID
				}
				if c.queuedRef != "" {
					curRef = c.queuedRef
				}
				c.broadcastLocked()
				c.mu.Unlock()
				c.pendingDBMu.Unlock()
				continue
			}

			// R1: ONLY clear durable snapshot_pending=0 when coveredSeq >= mutationSeq
			// (regardless of c.closed!). If the coordinator was closed while a later seq
			// remained uncovered, leave snapshot_pending=1 intact for shutdown/restart recovery!
			allCovered := effectiveCovered >= c.mutationSeq
			if o.testMutantDropR1ClosedGuard {
				allCovered = true
			}
			// Keep c.inFlight=true and defer exposing c.coveredSeq + c.broadcastLocked()
			// until AFTER both persistSnapshotPending(false) and releaseAsyncLease complete,
			// so waitForSnapshotCoverage never wakes while the keep-awake lease or pending=1
			// is still live. Clear any queued flag already covered by this snapshot before
			// unlocking so only a brand-new scheduleAsyncSnapshot (which acquires a fresh
			// lease) can trigger a follow-up iteration.
			c.queued = false
			c.queuedSeq = 0
			relID, relStop, relDone := c.takeAsyncLeaseForReleaseLocked()
			c.mu.Unlock()

			if allCovered {
				_ = o.persistSnapshotPending(c.agentID, false)
			}
			c.pendingDBMu.Unlock()

			o.releaseAsyncLease(c.agentID, relID, relStop, relDone)

			turnActiveAfter := o.isInFlight(c.agentID)
			stoppingAfter := o.isShuttingDown()
			c.mu.Lock()
			if effectiveCovered > c.coveredSeq {
				c.coveredSeq = effectiveCovered
			}
			if c.turnPending {
				c.inFlight = false
				c.queued = false
				c.queuedSeq = 0
				c.broadcastLocked()
				c.mu.Unlock()
				o.Notify()
				return
			}
			if c.queued && c.coveredSeq < c.mutationSeq && !c.closed && !stoppingAfter {
				if turnActiveAfter {
					c.inFlight = false
					c.queuedSeq = c.mutationSeq
					c.broadcastLocked()
					c.mu.Unlock()
					if !o.isInFlight(c.agentID) {
						o.kickQueuedAsyncSnapshotIfAny(c.agentID)
					}
					o.Notify()
					return
				}
				c.queued = false
				c.queuedSeq = 0
				if c.queuedDetail != "" {
					curDetail = c.queuedDetail
				}
				if c.queuedSbID != "" {
					curSbID = c.queuedSbID
				}
				if c.queuedRef != "" {
					curRef = c.queuedRef
				}
				c.broadcastLocked()
				c.mu.Unlock()
				continue
			}
			c.inFlight = false
			c.queued = false
			c.queuedSeq = 0
			c.broadcastLocked()
			c.mu.Unlock()
			o.Notify()
			return
		}

		// Snapshot FAILED (or live sandbox untracked / replaced) -> mark degraded, KEEP
		// keep-awake lease held & snapshot_pending=1 set, wake all waiters immediately,
		// and schedule capped exponential backoff retry when applicable!
		if !c.isClosed() && !allowRetry {
			if fence, hasFence := o.leader.Fence(); hasFence {
				if env, isRemote, eerr := o.agentRemoteEnv(c.agentID); eerr == nil && isRemote {
					if agt, gerr := o.cfg.Store.GetAgent(c.agentID); gerr == nil {
						o.markRemoteEnvSnapshotDegraded(fence, agt, env, firstNonEmpty(liveID, curSbID), firstNonEmpty(env.RemoteRef, liveID, curSbID), snapErr, o.now())
					}
				}
			}
		}

		var (
			relID   string
			relStop chan struct{}
			relDone chan struct{}
		)
		now := o.now()
		stopping := o.isShuttingDown()
		c.mu.Lock()
		if c.degradedSince.IsZero() {
			c.degradedSince = now
		}
		c.lastErr = snapErr.Error()
		c.retryCount++
		delay := o.computeAsyncRetryDelay(c.retryCount)
		c.nextRetryAt = now.Add(delay)
		shouldScheduleRetry := allowRetry && !c.closed && !c.turnPending && !stopping
		if shouldScheduleRetry {
			c.cancelRetryTimerLocked()
			retrySbID := curSbID
			retryRef := curRef
			c.retryTimer = time.AfterFunc(delay, func() {
				o.triggerDegradedSnapshotRetry(c, retrySbID, retryRef)
			})
		} else if releaseLeaseReason != "" {
			c.cancelRetryTimerLocked()
			c.nextRetryAt = time.Time{}
			c.queued = false
			c.queuedSeq = 0
			relID, relStop, relDone = c.takeAsyncLeaseForReleaseLocked()
		}
		releasing := relID != "" || relStop != nil || relDone != nil
		if !releasing {
			c.inFlight = false
			c.queued = false
			c.broadcastLocked()
		}
		c.mu.Unlock()
		if releasing {
			o.releaseAsyncLease(c.agentID, relID, relStop, relDone)
			o.recordSnapshotLeaseReleased(c.agentID, curSbID, curRef, releaseLeaseReason, snapErr.Error(), now)
			turnActiveNow := o.isInFlight(c.agentID)
			stoppingAfter := o.isShuttingDown()
			c.mu.Lock()
			if c.queued && c.coveredSeq < c.mutationSeq && !c.closed && !c.turnPending && !stoppingAfter {
				if turnActiveNow {
					// Intentionally leave c.queued=true after releasing the untracked/replaced
					// lease while a turn is active: waitForSnapshotCoverage waits until coverage
					// or its timeout rather than failing fast with ErrSnapshotDegraded, while the
					// active turn's boundary snapshot (or post-turn kick) handles the newly queued
					// mutation.
					c.inFlight = false
					c.queuedSeq = c.mutationSeq
					c.broadcastLocked()
					c.mu.Unlock()
					if !o.isInFlight(c.agentID) {
						o.kickQueuedAsyncSnapshotIfAny(c.agentID)
					}
					return
				}
				c.queued = false
				c.queuedSeq = 0
				if c.queuedDetail != "" {
					curDetail = c.queuedDetail
				}
				if c.queuedSbID != "" {
					curSbID = c.queuedSbID
				}
				if c.queuedRef != "" {
					curRef = c.queuedRef
				}
				c.mu.Unlock()
				continue
			}
			c.inFlight = false
			c.queued = false
			c.broadcastLocked()
			c.mu.Unlock()
		}
		return
	}
}

func (o *Orchestrator) recordSnapshotLeaseReleased(agentID, sandboxID, remoteRef, reason, errDetail string, now time.Time) {
	payload := map[string]any{
		"agent_id":   agentID,
		"sandbox_id": sandboxID,
		"remote_ref": remoteRef,
		"reason":     reason,
		"error":      errDetail,
	}
	o.recordAuditEvent(agentID, "snapshot_lease_released", payload)
	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerWorkspace,
			Type:          "remote.snapshot_lease_released",
			AgentID:       agentID,
			Trusted:       true,
			Payload:       payload,
		})
	}
}

func (o *Orchestrator) triggerDegradedSnapshotRetry(c *remoteSnapshotCoord, sandboxID, remoteRef string) {
	if c == nil || o.isShuttingDown() {
		return
	}

	if o.LiveRemoteSandboxID(c.agentID) == "" {
		// S3 follow-up: if the sandbox became untracked before the retry timer fired,
		// release the async-snapshot lease with an explicit recorded reason + event
		// rather than silently dropping the timer and holding the lease until terminate.
		c.mu.Lock()
		c.retryTimer = nil
		c.nextRetryAt = time.Time{}
		if c.closed || c.inFlight || c.turnPending || c.coveredSeq >= c.mutationSeq {
			c.mu.Unlock()
			return
		}
		relID, relStop, relDone := c.takeAsyncLeaseForReleaseLocked()
		if c.lastErr == "" {
			c.lastErr = "remote sandbox is untracked during degraded snapshot retry"
		}
		lastErr := c.lastErr
		c.mu.Unlock()
		if relID != "" || relStop != nil || relDone != nil {
			o.releaseAsyncLease(c.agentID, relID, relStop, relDone)
			o.recordSnapshotLeaseReleased(c.agentID, sandboxID, remoteRef, "sandbox_untracked_on_retry", lastErr, o.now())
		}
		c.mu.Lock()
		c.broadcastLocked()
		c.mu.Unlock()
		return
	}
	c.mu.Lock()
	if c.closed || c.inFlight || c.turnPending || c.coveredSeq >= c.mutationSeq {
		c.mu.Unlock()
		return
	}
	c.inFlight = true
	c.queued = false
	c.retryTimer = nil
	c.broadcastLocked()
	c.mu.Unlock()

	if !o.spawnTracked(func() {
		o.runAsyncSnapshotWorker(c, sandboxID, remoteRef, "retrying degraded remote snapshot")
	}) {
		c.mu.Lock()
		c.inFlight = false
		c.broadcastLocked()
		c.mu.Unlock()
	}
}

// kickQueuedAsyncSnapshotIfAny launches a background async snapshot if any mutations are
// queued and uncovered with no snapshot currently in flight (e.g. if a turn exits early
// without reaching its turn-boundary snapshot, or when Diff/Promote/Retire waits).
func (o *Orchestrator) kickQueuedAsyncSnapshotIfAny(agentID string) {
	if o.isShuttingDown() {
		return
	}
	c := o.getSnapshotCoord(agentID)
	if c == nil {
		return
	}
	liveID := o.LiveRemoteSandboxID(agentID)
	if liveID == "" {
		return
	}

	c.mu.Lock()
	if c.closed || c.inFlight || c.turnPending || c.coveredSeq >= c.mutationSeq {
		c.mu.Unlock()
		return
	}
	// Do not bypass backoff automatically unless queued (fresh mutation) or explicitly requested.
	if !c.queued && !c.degradedSince.IsZero() {
		c.mu.Unlock()
		return
	}
	c.inFlight = true
	c.queued = false
	c.queuedSeq = 0
	sbID := firstNonEmpty(c.queuedSbID, liveID)
	ref := c.queuedRef
	detail := firstNonEmpty(c.queuedDetail, "capturing deferred workspace snapshot")
	c.cancelRetryTimerLocked()
	leaseID, stopCh, doneCh, startedNew := c.ensureAsyncLeaseLocked()
	c.broadcastLocked()
	c.mu.Unlock()

	_ = o.startOrRenewAsyncLease(c, agentID, leaseID, stopCh, doneCh, startedNew)
	if !o.spawnTracked(func() {
		o.runAsyncSnapshotWorker(c, sbID, ref, detail)
	}) {
		c.mu.Lock()
		c.inFlight = false
		c.broadcastLocked()
		c.mu.Unlock()
	}
}

// kickImmediateRecoverySnapshotIfDegraded triggers one immediate retry attempt when an agent
// is in degraded snapshot posture with uncovered mutations (used by Retire before failing).
func (o *Orchestrator) kickImmediateRecoverySnapshotIfDegraded(agentID string) {
	if o.isShuttingDown() {
		return
	}
	c := o.getSnapshotCoord(agentID)
	if c == nil {
		return
	}
	liveID := o.LiveRemoteSandboxID(agentID)
	if liveID == "" {
		return
	}
	c.mu.Lock()
	if c.closed || c.inFlight || c.turnPending || c.coveredSeq >= c.mutationSeq {
		c.mu.Unlock()
		return
	}
	c.inFlight = true
	c.queued = false
	c.cancelRetryTimerLocked()
	sbID := firstNonEmpty(c.queuedSbID, liveID)
	ref := c.queuedRef
	leaseID, stopCh, doneCh, startedNew := c.ensureAsyncLeaseLocked()
	c.broadcastLocked()
	c.mu.Unlock()

	_ = o.startOrRenewAsyncLease(c, agentID, leaseID, stopCh, doneCh, startedNew)
	if !o.spawnTracked(func() {
		o.runAsyncSnapshotWorker(c, sbID, ref, "capturing recovery snapshot before retire")
	}) {
		c.mu.Lock()
		c.inFlight = false
		c.broadcastLocked()
		c.mu.Unlock()
	}
}

// snapshotRemoteTurnBoundarySynced executes a synchronous turn-boundary snapshot through
// the agent's serialized snapshot coordinator (Constraint #3 & Amendment A5).
// It claims the next immediate slot (waiting only for any single already-in-flight snapshot,
// never behind queued async exec snapshots) and supersedes any queued async snapshots.
func (o *Orchestrator) snapshotRemoteTurnBoundarySynced(
	ctx context.Context,
	fence store.LeaderFence,
	agentID string,
	env store.Environment,
) (workspace.Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c := o.getOrCreateSnapshotCoord(agentID)

	c.pendingDBMu.Lock()
	c.mu.Lock()
	if c.closed {
		c.closed = false
	}
	c.mutationSeq++
	c.turnPending = true
	c.queued = false
	c.queuedSeq = 0
	c.cancelRetryTimerLocked()
	leaseID, stopCh, doneCh, startedNew := c.ensureAsyncLeaseLocked()
	c.broadcastLocked()
	c.mu.Unlock()

	_ = o.persistSnapshotPending(agentID, true)
	c.pendingDBMu.Unlock()

	_ = o.startOrRenewAsyncLease(c, agentID, leaseID, stopCh, doneCh, startedNew)

	// Wait ONLY for any single already-in-flight snapshot to finish, then immediately claim the slot.
	for {
		c.mu.Lock()
		if !c.inFlight {
			c.inFlight = true
			c.turnPending = false
			c.queued = false
			c.queuedSeq = 0
			targetSeq := c.mutationSeq
			c.broadcastLocked()
			c.mu.Unlock()

			snap, err := o.snapshotRemoteTurnBoundary(ctx, fence, agentID, env)
			if err == nil {
				if env.State == "degraded" && !c.isClosed() {
					liveSb := o.LiveRemoteSandboxID(agentID)
					sbID := firstNonEmpty(liveSb, env.SandboxID)
					ref := firstNonEmpty(env.RemoteRef, sbID)
					if sbID != "" {
						_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, sbID, ref, "running", "", o.now())
					}
				}
				stoppingNow := o.isShuttingDown()
				c.pendingDBMu.Lock()
				c.mu.Lock()
				effectiveCovered := c.coveredSeq
				if targetSeq > effectiveCovered {
					effectiveCovered = targetSeq
				}
				c.degradedSince = time.Time{}
				c.lastErr = ""
				c.retryCount = 0
				c.nextRetryAt = time.Time{}
				c.cancelRetryTimerLocked()

				if !c.closed && !stoppingNow && effectiveCovered < c.mutationSeq {
					// Another exec completed while the turn-boundary snapshot was running:
					// keep c.inFlight=true and snapshot_pending=1, and kick one coalesced async follow-up!
					c.coveredSeq = effectiveCovered
					c.queued = false
					c.queuedSeq = 0
					sbID := firstNonEmpty(c.queuedSbID, env.SandboxID)
					ref := firstNonEmpty(c.queuedRef, env.RemoteRef)
					det := firstNonEmpty(c.queuedDetail, "capturing post-turn exec snapshot")
					c.broadcastLocked()
					c.mu.Unlock()
					c.pendingDBMu.Unlock()

					if !o.spawnTracked(func() {
						o.runAsyncSnapshotWorker(c, sbID, ref, det)
					}) {
						c.mu.Lock()
						c.inFlight = false
						c.broadcastLocked()
						c.mu.Unlock()
					}
					return snap, nil
				}

				// R1: ONLY clear durable snapshot_pending=0 when coveredSeq >= mutationSeq
				// (never clear if closed with a newer uncovered mutation!).
				allCovered := effectiveCovered >= c.mutationSeq
				if o.testMutantDropR1ClosedGuard {
					allCovered = true
				}
				// Keep c.inFlight=true and defer exposing c.coveredSeq + c.broadcastLocked()
				// until AFTER both persistSnapshotPending(false) and releaseAsyncLease finish.
				c.queued = false
				c.queuedSeq = 0
				relID, relStop, relDone := c.takeAsyncLeaseForReleaseLocked()
				c.mu.Unlock()

				if allCovered {
					_ = o.persistSnapshotPending(agentID, false)
				}
				c.pendingDBMu.Unlock()

				o.releaseAsyncLease(agentID, relID, relStop, relDone)

				stoppingAfter := o.isShuttingDown()
				c.mu.Lock()
				if effectiveCovered > c.coveredSeq {
					c.coveredSeq = effectiveCovered
				}
				if c.queued && c.coveredSeq < c.mutationSeq && !c.closed && !stoppingAfter {
					c.queued = false
					c.queuedSeq = 0
					sbID := firstNonEmpty(c.queuedSbID, env.SandboxID)
					ref := firstNonEmpty(c.queuedRef, env.RemoteRef)
					det := firstNonEmpty(c.queuedDetail, "capturing post-turn exec snapshot")
					c.broadcastLocked()
					c.mu.Unlock()

					if !o.spawnTracked(func() {
						o.runAsyncSnapshotWorker(c, sbID, ref, det)
					}) {
						c.mu.Lock()
						c.inFlight = false
						c.broadcastLocked()
						c.mu.Unlock()
					}
					return snap, nil
				}
				c.inFlight = false
				c.queued = false
				c.queuedSeq = 0
				c.broadcastLocked()
				c.mu.Unlock()
				return snap, nil
			}

			// Turn-boundary snapshot failed -> mark coordinator degraded, keep lease held
			// and snapshot_pending=1, schedule capped exponential backoff retries!
			now := o.now()
			stopping := o.isShuttingDown()
			c.mu.Lock()
			if c.degradedSince.IsZero() {
				c.degradedSince = now
			}
			c.lastErr = err.Error()
			c.retryCount++
			delay := o.computeAsyncRetryDelay(c.retryCount)
			c.nextRetryAt = now.Add(delay)
			c.inFlight = false
			if !c.closed && !stopping {
				c.cancelRetryTimerLocked()
				sbID := firstNonEmpty(o.LiveRemoteSandboxID(agentID), env.SandboxID)
				ref := firstNonEmpty(env.RemoteRef, sbID)
				c.retryTimer = time.AfterFunc(delay, func() {
					o.triggerDegradedSnapshotRetry(c, sbID, ref)
				})
			}
			c.broadcastLocked()
			c.mu.Unlock()
			return workspace.Snapshot{}, err
		}
		ch := c.changedCh
		c.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			c.mu.Lock()
			c.turnPending = false
			c.broadcastLocked()
			c.mu.Unlock()
			return workspace.Snapshot{}, ctx.Err()
		}
	}
}

// waitForSnapshotCoverage blocks until agentID's verified snapshot coverage reaches at
// least targetSeq (or the current mutationSeq when targetSeq == 0), failing cleanly with
// ErrSnapshotDegraded if the snapshot is degraded or ctx / bounded wait times out.
func (o *Orchestrator) waitForSnapshotCoverage(ctx context.Context, agentID string, targetSeq uint64) error {
	c := o.getSnapshotCoord(agentID)
	if c == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	c.mu.Lock()
	if targetSeq == 0 {
		targetSeq = c.mutationSeq
	}
	if c.coveredSeq >= targetSeq {
		c.mu.Unlock()
		return nil
	}
	needsKick := !c.inFlight && !c.turnPending && c.queued
	c.mu.Unlock()

	if needsKick {
		o.kickQueuedAsyncSnapshotIfAny(agentID)
	}

	// The wait is a stall limit, not a total budget: it re-arms on every coordinator state
	// change, and while a snapshot worker is in flight (itself bounded by
	// shellExecSnapshotTimeout, and always broadcasting when it finishes) it is never
	// shorter than that bound. A slow-but-live snapshot under host load therefore is not
	// cut off, while an idle uncovered coordinator still fails after the configured timeout.
	stall := o.snapshotCoverageWaitTimeout()
	stallTimer := time.NewTimer(stall)
	defer stallTimer.Stop()

	for {
		c.mu.Lock()
		if c.coveredSeq >= targetSeq {
			c.mu.Unlock()
			return nil
		}
		if !c.inFlight && !c.turnPending && !c.queued && !c.degradedSince.IsZero() {
			lastErr := c.lastErr
			since := c.degradedSince
			c.mu.Unlock()
			age := o.now().Sub(since).Truncate(time.Second)
			if age < 0 {
				age = 0
			}
			return fmt.Errorf("%w (degraded for %s: %s)", ErrSnapshotDegraded, age, lastErr)
		}
		if c.closed {
			c.mu.Unlock()
			return fmt.Errorf("%w: snapshot coordinator closed before covering seq %d", ErrUnsnapshottedWork, targetSeq)
		}
		needsKickNow := !c.inFlight && !c.turnPending && c.queued && c.degradedSince.IsZero()
		ch := c.changedCh
		limit := o.snapshotCoverageWaitTimeout()
		if c.inFlight && limit < shellExecSnapshotTimeout {
			limit = shellExecSnapshotTimeout
		}
		c.mu.Unlock()

		if needsKickNow {
			o.kickQueuedAsyncSnapshotIfAny(agentID)
		}
		if !stallTimer.Stop() {
			select {
			case <-stallTimer.C:
			default:
			}
		}
		stallTimer.Reset(limit)

		select {
		case <-ch:
		case <-ctx.Done():
			return fmt.Errorf("waiting for remote snapshot coverage: %w", ctx.Err())
		case <-stallTimer.C:
			c.mu.Lock()
			if c.coveredSeq >= targetSeq {
				c.mu.Unlock()
				return nil
			}
			cov, mut, lastErr := c.coveredSeq, c.mutationSeq, c.lastErr
			inFlight, queued, turnPending, closed := c.inFlight, c.queued, c.turnPending, c.closed
			hasLease := c.leaseID != ""
			degraded := !c.degradedSince.IsZero()
			retryCount := c.retryCount
			// Captured inside the same locked diagnostic snapshot as the fields above.
			// Lock order c.mu -> o.mu: no path acquires c.mu while holding o.mu.
			liveSbID := o.LiveRemoteSandboxID(agentID)
			c.mu.Unlock()
			if lastErr != "" {
				return fmt.Errorf("timed out waiting for remote snapshot coverage (covered=%d < target=%d, mut=%d, in_flight=%v, queued=%v, turn_pending=%v, closed=%v, has_lease=%v, degraded=%v, retries=%d, live_sandbox=%q, last_error=%s): %w",
					cov, targetSeq, mut, inFlight, queued, turnPending, closed, hasLease, degraded, retryCount, liveSbID, lastErr, context.DeadlineExceeded)
			}
			return fmt.Errorf("timed out waiting for remote snapshot coverage (covered=%d < target=%d, mut=%d, in_flight=%v, queued=%v, turn_pending=%v, closed=%v, has_lease=%v, degraded=%v, retries=%d, live_sandbox=%q): %w",
				cov, targetSeq, mut, inFlight, queued, turnPending, closed, hasLease, degraded, retryCount, liveSbID, context.DeadlineExceeded)
		}
	}
}

// HasPendingRemoteSnapshot reports whether agentID has any unverified remote mutation,
// in-flight/queued snapshot, or degraded async snapshot state. sleepIdleAgent MUST NEVER
// destroy a sandbox while this returns true (Constraint #1).
func (o *Orchestrator) HasPendingRemoteSnapshot(agentID string) bool {
	c := o.getSnapshotCoord(agentID)
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.coveredSeq < c.mutationSeq || c.inFlight || c.queued || c.turnPending || !c.degradedSince.IsZero()
}

// RemoteSnapshotDegradedSince returns the timestamp when agentID's async snapshot
// entered degraded state, or the zero time if healthy.
func (o *Orchestrator) RemoteSnapshotDegradedSince(agentID string) time.Time {
	c := o.getSnapshotCoord(agentID)
	if c == nil {
		return time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.degradedSince
}

func (c *remoteSnapshotCoord) statusLocked() RemoteSnapshotCoordStatus {
	return RemoteSnapshotCoordStatus{
		MutationSeq:   c.mutationSeq,
		CoveredSeq:    c.coveredSeq,
		InFlight:      c.inFlight,
		Queued:        c.queued,
		QueuedSeq:     c.queuedSeq,
		TurnPending:   c.turnPending,
		DegradedSince: c.degradedSince,
		LastErr:       c.lastErr,
		RetryCount:    c.retryCount,
		NextRetryAt:   c.nextRetryAt,
		HasLease:      c.leaseID != "",
		HasRetryTimer: c.retryTimer != nil,
		Closed:        c.closed,
	}
}

// RemoteSnapshotState returns a copy of agentID's coordinator state for diagnostics and tests.
func (o *Orchestrator) RemoteSnapshotState(agentID string) RemoteSnapshotCoordStatus {
	c := o.getSnapshotCoord(agentID)
	if c == nil {
		return RemoteSnapshotCoordStatus{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked()
}

// drainAndStopSnapshotCoord marks agentID's coordinator closed, cancels retry timers,
// waits boundedly for any currently in-flight async snapshot worker to exit (S2),
// removes the coordinator, and releases its keep-awake lease.
func (o *Orchestrator) drainAndStopSnapshotCoord(ctx context.Context, agentID string) {
	aid := strings.TrimSpace(agentID)
	o.mu.Lock()
	c := o.snapshotCoords[aid]
	delete(o.snapshotCoords, aid)
	o.mu.Unlock()
	if c == nil {
		return
	}
	c.mu.Lock()
	c.closed = true
	c.drained = true
	c.queued = false
	c.cancelRetryTimerLocked()
	relID, relStop, relDone := c.takeAsyncLeaseForReleaseLocked()
	c.broadcastLocked()
	c.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	waitCtx, cancel := context.WithTimeout(ctx, shellExecSnapshotTimeout)
	defer cancel()
	for {
		c.mu.Lock()
		if !c.inFlight {
			c.mu.Unlock()
			break
		}
		ch := c.changedCh
		c.mu.Unlock()
		select {
		case <-ch:
		case <-waitCtx.Done():
			o.releaseAsyncLease(aid, relID, relStop, relDone)
			return
		}
	}
	o.releaseAsyncLease(aid, relID, relStop, relDone)
}

// stopSnapshotCoord stops timers, lease heartbeats, and releases any async-snapshot lease for agentID.
func (o *Orchestrator) stopSnapshotCoord(agentID string) {
	aid := strings.TrimSpace(agentID)
	o.mu.Lock()
	c := o.snapshotCoords[aid]
	delete(o.snapshotCoords, aid)
	o.mu.Unlock()
	if c == nil {
		return
	}
	c.mu.Lock()
	c.closed = true
	c.drained = true
	c.queued = false
	c.cancelRetryTimerLocked()
	relID, relStop, relDone := c.takeAsyncLeaseForReleaseLocked()
	c.broadcastLocked()
	c.mu.Unlock()

	o.releaseAsyncLease(aid, relID, relStop, relDone)
}

// cancelAllSnapshotCoordTimers marks all coordinators closed, stops all time.AfterFunc
// retry timers, and closes lease heartbeat stop channels BEFORE Stop()'s o.wg.Wait() (S4).
func (o *Orchestrator) cancelAllSnapshotCoordTimers() {
	o.mu.Lock()
	coords := make([]*remoteSnapshotCoord, 0, len(o.snapshotCoords))
	for _, c := range o.snapshotCoords {
		if c != nil {
			coords = append(coords, c)
		}
	}
	o.mu.Unlock()

	for _, c := range coords {
		c.mu.Lock()
		c.closed = true
		c.queued = false
		c.cancelRetryTimerLocked()
		stopCh := c.leaseStopCh
		c.leaseStopCh = nil
		c.broadcastLocked()
		c.mu.Unlock()
		if stopCh != nil {
			close(stopCh)
		}
	}
}

func (o *Orchestrator) stopAllSnapshotCoords() {
	o.mu.Lock()
	coords := make([]*remoteSnapshotCoord, 0, len(o.snapshotCoords))
	for _, c := range o.snapshotCoords {
		if c != nil {
			coords = append(coords, c)
		}
	}
	o.mu.Unlock()

	for _, c := range coords {
		c.mu.Lock()
		c.closed = true
		c.queued = false
		c.cancelRetryTimerLocked()
		relID, relStop, relDone := c.takeAsyncLeaseForReleaseLocked()
		c.broadcastLocked()
		c.mu.Unlock()
		o.releaseAsyncLease(c.agentID, relID, relStop, relDone)
	}
}
