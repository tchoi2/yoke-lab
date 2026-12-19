package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/redact"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/tracker"
	"github.com/tchoi2/yoke/internal/workspace"
)

const tsLayout = "2006-01-02T15:04:05.000000000Z"

// OutboxDispatcher executes committed outbox side effects idempotently after commit.
type OutboxDispatcher interface {
	Dispatch(ctx context.Context, item store.OutboxItem) error
}

// ParentReportPayload is the JSON body persisted in outbox rows with kind="parent_report".
type ParentReportPayload struct {
	ParentID string `json:"parent_id"`
	AgentID  string `json:"agent_id"`
	TaskID   string `json:"task_id,omitempty"`
	Outcome  string `json:"outcome"`
	Report   string `json:"report"`
}

// Config configures the singleton level-triggered fleet orchestrator.
type Config struct {
	Store                    store.Store
	Driver                   PlacementDriver
	WorkspaceStore           workspace.WorkspaceStore
	Tracker                  tracker.TrackerLink
	OutboxDispatcher         OutboxDispatcher
	Leader                   LeaderConfig
	WakeQueue                WakeQueueConfig
	TickInterval             time.Duration
	OwnerIdleWarmGrace       time.Duration
	WorkerIdleWarmGrace      time.Duration
	RescheduleBaseDelay      time.Duration
	MaxRescheduleAttempts    int
	OutboxBaseBackoff        time.Duration
	OutboxMaxBackoff         time.Duration
	LeaseTTL                 time.Duration
	ParentReportBatchWindow  time.Duration
	ParentReportBatchQuorum  int
	ReportCapBytes           int
	PolicyForAgent           func(agent store.Agent) adapter.PolicyProfile
	OnBlockedNotice          func(ctx context.Context, payload json.RawMessage) error
	EventSink                adapter.EventSink
	SpecIndex                *spec.Index
	Descriptors              *spec.DescriptorCatalog
	RuntimeIsolation         string
	DailyBudgetUSD           float64
	AllowUntrackedCost       bool
	DefaultModel             string
	MaxSpawnsPerMin          int
	BlockedTimeout           time.Duration
	CredentialBroker         func(ctx context.Context, agentID string, payload json.RawMessage) error
	Provider                 provider.Provider
	RolloverModel            string
	RolloverTokenThreshold   int64
	RolloverSummaryCapBytes  int
	OnParentInboxEnqueued    func(parentID string)
	OnSessionEnded           func(sessionID string)
	RemoteDrivers            []RemoteDriverConfig
	DefaultRemoteDriver      string
	DefaultRemoteSpec        string
	RemoteIdleTimeout        time.Duration
	DisableRemoteIdleTimeout bool
	// SleepTiers is [sandbox.sleep].tiers (validated by the config package), highest
	// first: "hot", "cold" or the ladder "hot","cold". Empty keeps today's
	// destroy-on-sleep behaviour exactly.
	SleepTiers []string
	// Sleep ladder and hot-cap policy ([sandbox.sleep], validated by the config
	// package). Zero values disable the matching rule: no cold_after means no
	// timed demotion, no hot cap means no cap enforcement (the config package
	// refuses hot without a cap, so only a directly built Config can omit one).
	SleepColdAfter     time.Duration
	SleepHotMaxBytes   int64
	SleepHotMaxCount   int
	SleepAdvertMaxAge  time.Duration
	SleepDemoteTimeout time.Duration
	// SleepResumeTimeout bounds every tiered resume ([sandbox.sleep].resume_timeout);
	// required when SleepTiers is non-empty.
	SleepResumeTimeout time.Duration
	// SleepAllowFSCKRecovery controls whether Zone 1 may authorize a single opt-in
	// unclean-shutdown repair retry (proposal I4). Nil (unset) defaults to true.
	SleepAllowFSCKRecovery      *bool
	OrphanScanInterval          time.Duration
	DisableOrphanScan           bool
	OrphanGracePeriod           time.Duration
	RemoteReapBaseBackoff       time.Duration
	RemoteReapMaxBackoff        time.Duration
	AutoRetryBaseBackoff        time.Duration
	AutoRetryMaxBackoff         time.Duration
	AutoRetryMaxAttempts        int
	DriverHealthProbeInterval   time.Duration
	AsyncSnapshotRetryBase      time.Duration
	AsyncSnapshotRetryMax       time.Duration
	SnapshotCoverageWaitTimeout time.Duration
	AsyncSnapshotLeaseTTL       time.Duration
	BundleStore                 *workspace.GitBundleStore
	PlaceholderLedger           *workspace.PlaceholderLedger
	MemoryRootDir               string
	RemoteSnapshotHook          func(ctx context.Context, agentID, workspaceID string) error
	ProcAlive                   func(pid int, expectedStartTime uint64) bool
	SessionProcAlive            func(nativeSessionID string) bool
	PIDNamespace                func() string
	HoldChildGrace              time.Duration
	HoldIntentTTL               time.Duration
	AgentEventBuffer            int
	MaxConcurrentShellsPerAgent int
	ShellIdleTimeout            time.Duration
	ShellLeaseTTL               time.Duration
	ExecDefaultTimeout          time.Duration
	ExecMaxTimeout              time.Duration
	ExecDefaultMaxOutputBytes   int
	ExecMaxOutputBytes          int
	Now                         func() time.Time
}

type refCountedMutex struct {
	mu   sync.Mutex
	refs int
}

type awakeHandle struct {
	harness         string
	nativeSessionID string
	activeTaskID    string
	turnSeq         int
}

// Orchestrator is the compact, singleton, level-triggered DB-backed fleet reconciler.
type Orchestrator struct {
	cfg        Config
	leader     *LeaderElector
	wakeQueue  *WakeQueue
	dispatcher OutboxDispatcher

	notifyCh           chan struct{}
	outboxNotifyCh     chan struct{}
	reapNotifyCh       chan struct{}
	orphanScanNotifyCh chan struct{}
	orphanScanMu       sync.Mutex
	ticks              atomic.Int64
	reapPendingDirty   atomic.Bool
	sleepMetrics       sleepMetrics

	localRecMu       sync.Mutex
	localRecQueue    map[string]*localRecoveryEntry
	localRecEpoch    int64
	localRecRunning  bool
	localRecCancel   context.CancelFunc
	localRecGen      uint64
	localRecDoneGen  uint64
	localRecPassCh   chan struct{}
	localRecNotifyCh chan struct{}

	mu                           sync.Mutex
	inFlight                     map[string]struct{}
	held                         map[string]struct{}
	holdIntents                  map[string]holdIntentEntry
	holdIntentGen                uint64
	rewinding                    map[string]struct{}
	awake                        map[string]awakeHandle
	interruptedAgents            map[string]struct{}
	rescheduleAttempts           map[string]int
	consecutiveIntegrityFailures map[string]int
	leaseHeldSince               map[string]time.Time
	autoRetries                  map[string]*agentAutoRetryState
	snapshotRecoveries           map[string]*snapshotRecoveryHandle
	retiringAgents               map[string]int
	remoteDrivers                map[string]*remoteDriverEntry
	remoteSandboxes              map[string]*liveRemoteSandbox
	sandboxToAgent               map[string]string
	// reapedSandboxes records sandbox IDs deliberately torn down by reapRemoteSandboxWithNote
	// (terminate/retire) and the rewind recycle paths, written under o.mu in the same critical
	// section that deletes remoteSandboxes. The sleep destroy path does not record here.
	// scheduleAsyncSnapshot refuses them so a caller that read the live ID before the reap can
	// never recreate a coordinator or lease. Entries are cleared when that ID is registered live again.
	reapedSandboxes     map[string]time.Time
	bundleExecutors     map[string]executor.WorkspaceExecutor
	deliberateReap      map[string]string
	lostSandboxes       map[string]lostSandboxRecord
	creatingRemote      map[string]struct{}
	creatingSandboxRefs map[string]creatingSandboxRef
	reapBackoff         map[string]remoteReapBackoff
	agentReconcileLocks map[string]*agentMutex
	localWorkspaceLocks map[string]*refCountedMutex
	keepAliveLeases     map[string]map[string]keepAliveEntry
	prewarming          map[string]struct{}
	activeShells        map[string]map[string]*AgentShell
	activeExecs         map[string]int
	snapshotCoords      map[string]*remoteSnapshotCoord
	lastOrphanScanAt    time.Time
	lastOrphanReaped    int
	remoteWatchWG       sync.WaitGroup
	eventHub            *agentEventHub

	ctx          context.Context
	cancel       context.CancelFunc
	leaderCtx    context.Context
	leaderCancel context.CancelFunc
	stopping     bool
	wg           sync.WaitGroup
	leaderWG     sync.WaitGroup
	stopOnce     sync.Once

	// Unexported test-only seams for mutant & fault-injection verification (never exported in Config).
	testMutantSkipPersistPending                      bool
	testSleepMutants                                  sleepMutantFlags
	sleepPolicy                                       sleepPolicyState
	testMutantDropR1ClosedGuard                       bool
	testMutantR2PendingAfterExec                      bool
	testBeforeShellExecRPC                            func(sandboxID, method string)
	testMutantQ1SkipReplaceWorkLost                   bool
	testMutantQ1IgnoreTerminateUncover                bool
	testMutantSkipOrphanRunIDCheck                    bool
	testMutantSkipOrphanGraceCheck                    bool
	testMutantUnbindOnDriverLost                      bool
	testMutantSkipCreatingRemoteRef                   bool
	testMutantTerminateSkipDetachedRecovery           bool
	testMutantSwallowCollectRefAgentsErr              bool
	testMutantAutoRetryDefiniteError                  bool
	testMutantMaxOnlyTurnSeq                          bool
	testMutantDropEgressProfileOnRehydrate            bool
	testMutantSkipModeBPostQuiesceSnapshot            bool
	testMutantPreSanitizeRealKey                      string
	testClaudeManagedSettingsDir                      string
	testClaudeIntegrityExecErrHook                    func(agentID string) error
	testMutantBypassSanitizerWrapOpener               func(adapter.RemoteProcOpener) adapter.RemoteProcOpener
	testMutantSkipPreRewindSnapshot                   bool
	testMutantB1DiscardBypassesWorkLostAndReapPending bool
	testMutantBBRollbackClearsWorkLost                bool
	testMutantS1SkipRewindReservation                 bool
	testSetPendingErrHook                             atomic.Pointer[func(envID string, pending bool) error]
	testListRemoteAgentsForReconcileErrHook           atomic.Pointer[func() error]
	testPreRewindSnapshotHook                         func(ctx context.Context, agentID string) error
	testVerifyCurrentSnapHook                         func(ctx context.Context, workspaceID, snapshotID string) error
	testFailConversationForkHook                      func(agentID string) error
	testRewindMidpointHook                            func(agentID string)
	testFailRewindPersistHook                         func(agentID string) error
	testFailMarkUndoneHook                            func(agentID string) error
	testLocalRecoveryTimeout                          time.Duration
	testLocalRecoveryBaseBackoff                      time.Duration
	testLocalRecoveryMaxBackoff                       time.Duration
	testLocalRecoverySnapshotHook                     func(ctx context.Context, agentID, workspaceID string) error
	testLocalReconcileStoreErrHook                    func(agentID string) error
	testBeforeExecRewindCheckHook                     func(agentID string)
	testBeforeTerminateReapHook                       func(agentID string)
	testAfterAsyncLeaseReservedHook                   func(agentID string)
	testBeforeRetireReapHook                          func(agentID string)
	testAfterWorkspaceHasNonRetiredCheckHook          func(workspaceID string)
	testStatDevFn                                     func(path string) (uint64, bool)
}

func (o *Orchestrator) setTestSetPendingErrHook(fn func(envID string, pending bool) error) {
	if fn == nil {
		o.testSetPendingErrHook.Store(nil)
		return
	}
	o.testSetPendingErrHook.Store(&fn)
}

func defaultDur(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

// New constructs an Orchestrator with sensible production defaults.
func New(cfg Config) (*Orchestrator, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("orchestrator: store is required")
	}
	if cfg.Driver == nil {
		return nil, fmt.Errorf("orchestrator: placement driver is required")
	}
	if err := validateSleepTierConfig(cfg.SleepTiers, cfg.SleepResumeTimeout, cfg.RemoteDrivers); err != nil {
		return nil, err
	}
	if cfg.Tracker == nil {
		cfg.Tracker = tracker.Noop{}
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.TickInterval = defaultDur(cfg.TickInterval, time.Second); cfg.OwnerIdleWarmGrace <= 0 {
		cfg.OwnerIdleWarmGrace = 10 * time.Minute
	}
	cfg.WorkerIdleWarmGrace = defaultDur(cfg.WorkerIdleWarmGrace, 2*time.Minute)
	cfg.RescheduleBaseDelay = defaultDur(cfg.RescheduleBaseDelay, 2*time.Second)
	cfg.OutboxBaseBackoff = defaultDur(cfg.OutboxBaseBackoff, time.Second)
	cfg.OutboxMaxBackoff = defaultDur(cfg.OutboxMaxBackoff, 60*time.Second)
	cfg.RemoteReapBaseBackoff = defaultDur(cfg.RemoteReapBaseBackoff, 5*time.Second)
	cfg.RemoteReapMaxBackoff = defaultDur(cfg.RemoteReapMaxBackoff, 5*time.Minute)
	cfg.AutoRetryBaseBackoff = defaultDur(cfg.AutoRetryBaseBackoff, defaultAutoRetryBaseBackoff)
	cfg.AutoRetryMaxBackoff = defaultDur(cfg.AutoRetryMaxBackoff, defaultAutoRetryMaxBackoff)
	if cfg.AutoRetryMaxBackoff < cfg.AutoRetryBaseBackoff {
		cfg.AutoRetryMaxBackoff = cfg.AutoRetryBaseBackoff
	}
	if cfg.AutoRetryMaxAttempts <= 0 {
		cfg.AutoRetryMaxAttempts = defaultAutoRetryMaxAttempts
	}
	cfg.DriverHealthProbeInterval = defaultDur(cfg.DriverHealthProbeInterval, defaultDriverHealthProbeInterval)
	cfg.LeaseTTL = defaultDur(cfg.LeaseTTL, 30*time.Second)
	cfg.ParentReportBatchWindow = defaultDur(cfg.ParentReportBatchWindow, 5*time.Second)
	if cfg.MaxRescheduleAttempts <= 0 {
		cfg.MaxRescheduleAttempts = 3
	}
	if cfg.ParentReportBatchQuorum <= 0 {
		cfg.ParentReportBatchQuorum = 3
	}
	if cfg.ReportCapBytes <= 0 {
		cfg.ReportCapBytes = adapter.DefaultReportCapBytes
	}
	if cfg.Descriptors == nil {
		cfg.Descriptors = spec.DefaultDescriptorCatalog()
	}
	if strings.TrimSpace(cfg.RuntimeIsolation) == "" {
		if isoDriver, ok := cfg.Driver.(interface{ RuntimeIsolation(context.Context) string }); ok {
			probeCtx, probeCancel := context.WithTimeout(context.Background(), 5*time.Second)
			cfg.RuntimeIsolation = strings.TrimSpace(isoDriver.RuntimeIsolation(probeCtx))
			probeCancel()
		}
	}
	cfg.RuntimeIsolation = firstNonEmpty(strings.TrimSpace(cfg.RuntimeIsolation), "I1")
	if cfg.MaxSpawnsPerMin <= 0 {
		cfg.MaxSpawnsPerMin = 5
	}
	cfg.BlockedTimeout = defaultDur(cfg.BlockedTimeout, 5*time.Minute)
	cfg.RolloverModel = firstNonEmpty(strings.TrimSpace(cfg.RolloverModel), DefaultRolloverModel)
	if cfg.RolloverTokenThreshold <= 0 {
		cfg.RolloverTokenThreshold = DefaultRolloverTokenThreshold
	}
	if cfg.RolloverSummaryCapBytes <= 0 {
		cfg.RolloverSummaryCapBytes = DefaultRolloverSummaryCapBytes
	}
	if cfg.SpecIndex != nil {
		cfg.SpecIndex.EnsureBlobStore(cfg.Store)
	}

	wqCfg := cfg.WakeQueue
	if wqCfg.Now == nil {
		wqCfg.Now = cfg.Now
	}

	ctx, cancel := context.WithCancel(context.Background())
	o := &Orchestrator{
		cfg:                 cfg,
		wakeQueue:           NewWakeQueue(wqCfg),
		notifyCh:            make(chan struct{}, 1),
		outboxNotifyCh:      make(chan struct{}, 1),
		reapNotifyCh:        make(chan struct{}, 1),
		orphanScanNotifyCh:  make(chan struct{}, 1),
		localRecQueue:       make(map[string]*localRecoveryEntry),
		localRecPassCh:      make(chan struct{}),
		localRecNotifyCh:    make(chan struct{}, 1),
		inFlight:            make(map[string]struct{}),
		held:                make(map[string]struct{}),
		holdIntents:         make(map[string]holdIntentEntry),
		rewinding:           make(map[string]struct{}),
		awake:               make(map[string]awakeHandle),
		interruptedAgents:   make(map[string]struct{}),
		rescheduleAttempts:  make(map[string]int),
		leaseHeldSince:      make(map[string]time.Time),
		autoRetries:         make(map[string]*agentAutoRetryState),
		snapshotRecoveries:  make(map[string]*snapshotRecoveryHandle),
		retiringAgents:      make(map[string]int),
		keepAliveLeases:     make(map[string]map[string]keepAliveEntry),
		prewarming:          make(map[string]struct{}),
		activeShells:        make(map[string]map[string]*AgentShell),
		activeExecs:         make(map[string]int),
		localWorkspaceLocks: make(map[string]*refCountedMutex),
		eventHub:            newAgentEventHub(cfg.AgentEventBuffer, defaultAgentEventHistoryLimit),
		ctx:                 ctx,
		cancel:              cancel,
	}
	o.reapPendingDirty.Store(true)

	leaderCfg := cfg.Leader
	if leaderCfg.Now == nil {
		leaderCfg.Now = cfg.Now
	}
	userOnAcquire := cfg.Leader.OnAcquire
	userOnReady := cfg.Leader.OnReady
	userOnLose := cfg.Leader.OnLose
	leaderCfg.OnAcquire = func(fence store.LeaderFence, activeByRole map[string]int) {
		o.sleepPolicyOnAcquire()
		o.wakeQueue.SeedActiveCounts(activeByRole)
		// Recover any leftover local rewind backup directories before capturing crash-recovery snapshots.
		o.reconcileLocalRewindBackupsOnStartup(o.now())
		if o.cfg.PlaceholderLedger != nil {
			_, _, _ = o.cfg.PlaceholderLedger.CleanupStale()
		}
		// Keep OnAcquire fast and bounded (well under leader LeaseTTL, where renewal is not running):
		// 1. Reap prior-epoch daemon headless leases (DB-only).
		// 2. Run bounded remote startup reconcile and reclaim any expired sleep demotion markers.
		// 3. Scan DB for crash-left local agents and enqueue them for the dedicated post-ready
		//    background recovery worker (snapshot I/O runs AFTER leadership is ready and renewing).
		recCtx, cancel := context.WithTimeout(o.ctx, 15*time.Second)
		_, _ = o.cfg.Store.ReapStaleHeadlessLeasesFenced(fence, o.liveInProcessAgentIDs(), o.now())
		_, _ = o.reconcileRemoteAgentsWithFence(recCtx, fence)
		o.reclaimExpiredSleepDemotions(recCtx, fence, o.now())
		cancel()
		o.enqueueCrashLeftLocalAgentsOnAcquire()
		_ = o.reconcileAgentHolds(fence, o.now())
		o.seedUnavailableDriversOnAcquire()
		if freshCounts, cerr := o.cfg.Store.CountActiveLeasesByRole(o.now()); cerr == nil {
			o.wakeQueue.SeedActiveCounts(freshCounts)
		}
		if userOnAcquire != nil {
			userOnAcquire(fence, activeByRole)
		}
	}
	leaderCfg.OnReady = func() {
		o.startLocalRecoveryWorker()
		o.Notify()
		o.notifyOutbox()
		if o.reapPendingDirty.Load() {
			o.notifyReap()
		}
		if len(o.remoteDrivers) > 0 {
			o.notifyOrphanScan()
		}
		if userOnReady != nil {
			userOnReady()
		}
	}
	leaderCfg.OnLose = func() {
		o.sleepPolicyOnLose()
		o.resetLocalRecoveryOnLose()
		if userOnLose != nil {
			userOnLose()
		}
	}
	o.leader = NewLeaderElector(cfg.Store, leaderCfg)
	o.dispatcher = cfg.OutboxDispatcher
	if o.dispatcher == nil {
		o.dispatcher = &defaultOutboxDispatcher{orch: o}
	}
	o.initRemoteDrivers()
	return o, nil
}

// RuntimeIsolation returns the effective placement isolation level configured on this orchestrator.
func (o *Orchestrator) RuntimeIsolation() string {
	return o.cfg.RuntimeIsolation
}

// WorkspaceStore returns the configured Contract C3 WorkspaceStore (if any).
func (o *Orchestrator) WorkspaceStore() workspace.WorkspaceStore {
	return o.cfg.WorkspaceStore
}

// acquireLocalWorkspaceLock acquires a ref-counted per-workspace-ID mutex serializing
// retired local workspace cleanup (workspaceHasNonRetiredAgent + WorkspaceStore.Cleanup)
// against local workspace attach, materialize, rehydrate, snapshot, diff, rewind, and export.
// When the last holder releases its unlock callback, the map entry is pruned so
// o.localWorkspaceLocks never grows unboundedly.
//
// Strict lock order (never invert):
//
//	agentReconcileLock(agentID) -> localWorkspaceLock(wsID) -> o.mu -> WorkspaceStore.mu
//
// Callers MUST NEVER hold o.mu when calling acquireLocalWorkspaceLock or invoking unlock,
// and MUST hold at most one local workspace lock at a time.
func (o *Orchestrator) acquireLocalWorkspaceLock(workspaceID string) func() {
	wsID := strings.TrimSpace(workspaceID)
	o.mu.Lock()
	if o.localWorkspaceLocks == nil {
		o.localWorkspaceLocks = make(map[string]*refCountedMutex)
	}
	entry, ok := o.localWorkspaceLocks[wsID]
	if !ok {
		entry = &refCountedMutex{}
		o.localWorkspaceLocks[wsID] = entry
	}
	entry.refs++
	o.mu.Unlock()

	entry.mu.Lock()

	var once sync.Once
	return func() {
		once.Do(func() {
			// Release entry.mu BEFORE taking o.mu to strictly preserve lock order
			// (localWorkspaceLock -> o.mu) and prevent deadlock with concurrent acquirers.
			entry.mu.Unlock()
			o.mu.Lock()
			entry.refs--
			if entry.refs == 0 && o.localWorkspaceLocks[wsID] == entry {
				delete(o.localWorkspaceLocks, wsID)
			}
			o.mu.Unlock()
		})
	}
}

// LockLocalWorkspace acquires the per-workspace-ID local workspace lock and returns
// an idempotent unlock function that releases the lock and prunes idle map entries.
//
// Strict lock order (never invert):
//
//	agentReconcileLock(agentID) -> LockLocalWorkspace(wsID) -> o.mu -> WorkspaceStore.mu
func (o *Orchestrator) LockLocalWorkspace(workspaceID string) func() {
	return o.acquireLocalWorkspaceLock(workspaceID)
}

// WithLocalWorkspaceLock runs fn while holding the per-workspace-ID local workspace lock.
// If workspaceID is empty/whitespace, fn runs without acquiring a lock.
func (o *Orchestrator) WithLocalWorkspaceLock(workspaceID string, fn func() error) error {
	if strings.TrimSpace(workspaceID) == "" {
		return fn()
	}
	unlock := o.acquireLocalWorkspaceLock(workspaceID)
	defer unlock()
	return fn()
}

// Start launches leadership election, reconciler loop, and outbox worker goroutines.
func (o *Orchestrator) Start(parent context.Context) {
	if parent == nil {
		parent = context.Background()
	}
	o.mu.Lock()
	o.ctx, o.cancel = context.WithCancel(parent)
	leaderCtx, leaderCancel := context.WithCancel(parent)
	o.leaderCtx = leaderCtx
	o.leaderCancel = leaderCancel
	ctx := o.ctx
	o.mu.Unlock()

	o.leaderWG.Add(1)
	go func() { defer o.leaderWG.Done(); o.leader.Run(leaderCtx) }()

	o.wg.Add(5)
	go func() { defer o.wg.Done(); o.runLoop(ctx, o.notifyCh, func() { _ = o.ReconcileOnce(ctx) }) }()
	go func() {
		defer o.wg.Done()
		o.runLoop(ctx, o.outboxNotifyCh, func() { _, _ = o.ProcessOutboxOnce(ctx) })
	}()
	go func() {
		defer o.wg.Done()
		o.runReapLoop(ctx)
	}()
	go func() {
		defer o.wg.Done()
		o.runOrphanScanLoop(ctx)
	}()
	go func() {
		defer o.wg.Done()
		o.runDriverHealthProbeLoop(ctx)
	}()
}

// runReapLoop processes reap_pending remote environments on its own backoff-scaled cadence
// (never hammering SQLite on TickInterval when no reap_pending environments exist).
func (o *Orchestrator) runReapLoop(ctx context.Context) {
	interval := o.cfg.RemoteReapBaseBackoff
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-o.reapNotifyCh:
			_, _ = o.ProcessPendingRemoteReapsOnce(ctx)
		case <-ticker.C:
			if o.reapPendingDirty.Load() {
				_, _ = o.ProcessPendingRemoteReapsOnce(ctx)
			}
		}
	}
}

func (o *Orchestrator) runLoop(ctx context.Context, ch <-chan struct{}, step func()) {
	ticker := time.NewTicker(o.cfg.TickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			step()
		case <-ticker.C:
			step()
		}
	}
}

func (o *Orchestrator) isStopping() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.stopping
}

// spawnTracked runs fn inside a WaitGroup-tracked goroutine strictly if the
// orchestrator is not stopping. Holding o.mu across the stopping check and
// o.wg.Add(1) prevents any timer/async callback from racing Stop()'s o.wg.Wait().
func (o *Orchestrator) spawnTracked(fn func()) bool {
	o.mu.Lock()
	if o.stopping || (o.ctx != nil && o.ctx.Err() != nil) {
		o.mu.Unlock()
		return false
	}
	o.wg.Add(1)
	o.mu.Unlock()
	go func() {
		defer o.wg.Done()
		fn()
	}()
	return true
}

// Stop cancels background loops, waits for in-flight turns to exit, and releases leadership.
func (o *Orchestrator) Stop() {
	o.stopOnce.Do(func() {
		o.mu.Lock()
		o.stopping = true
		o.clearAllHoldIntentsLocked()
		cancel := o.cancel
		leaderCtx := o.leaderCtx
		leaderCancel := o.leaderCancel
		o.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		o.sleepPolicyOnLose()
		o.cancelLocalRecoveryWorker()
		o.cancelAllOpeningShells("daemon_shutdown")
		o.cancelAllSnapshotCoordTimers()
		o.wg.Wait()
		o.stopAllSnapshotCoords()
		o.closeAllShells("daemon_shutdown")
		// Run shutdownRemoteSandboxes while leadership is still held so Mode B
		// post-quiesce snapshots (and Mode A final snapshots) can persist fenced
		// Zone 1 snapshots cleanly before releasing leadership (R2-B1).
		o.shutdownRemoteSandboxes(leaderCtx)
		o.stopRemoteDrivers()
		if o.eventHub != nil {
			o.eventHub.closeAll()
		}
		if leaderCancel != nil {
			leaderCancel()
		}
		o.leaderWG.Wait()
		o.sleepPolicy.wg.Wait()
		_ = o.leader.Release()
	})
}

func (o *Orchestrator) Notify() {
	select {
	case o.notifyCh <- struct{}{}:
	default:
	}
}
func (o *Orchestrator) notifyOutbox() {
	select {
	case o.outboxNotifyCh <- struct{}{}:
	default:
	}
}
func (o *Orchestrator) notifyReap() {
	o.reapPendingDirty.Store(true)
	select {
	case o.reapNotifyCh <- struct{}{}:
	default:
	}
}

func (o *Orchestrator) IsLeader() bool         { return o.leader.IsLeader() }
func (o *Orchestrator) Leader() *LeaderElector { return o.leader }
func (o *Orchestrator) WakeQueue() *WakeQueue  { return o.wakeQueue }
func (o *Orchestrator) ReconcileTicks() int64  { return o.ticks.Load() }
func (o *Orchestrator) now() time.Time         { return o.cfg.Now().UTC() }

func (o *Orchestrator) checkLeaseLost(err error) bool {
	if errors.Is(err, store.ErrLeaseLost) || errors.Is(err, workspace.ErrStaleFence) {
		o.leader.MarkLost()
		return true
	}
	return false
}

func (o *Orchestrator) checkLeaseLostForFence(fence store.LeaderFence, err error) bool {
	if errors.Is(err, store.ErrLeaseLost) || errors.Is(err, workspace.ErrStaleFence) {
		o.leader.MarkLostIfFence(fence.FenceToken)
		return true
	}
	return false
}

// ReconcileOnce performs one level-triggered reconciliation pass strictly while holding
// leadership AND after OnAcquire startup reconciliation has completed (S1 ready gate).
func (o *Orchestrator) ReconcileOnce(ctx context.Context) error {
	if !o.leader.IsReady() {
		return nil
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return nil
	}
	o.ticks.Add(1)
	now := o.now()
	nowStr := now.Format(tsLayout)

	if herr := o.reconcileAgentHolds(fence, now); herr != nil {
		if o.checkLeaseLost(herr) {
			return herr
		}
	}
	if len(o.cfg.SleepTiers) > 0 {
		// The leader (never anything inside a sandbox) keeps every hot sleep
		// hold alive while its generation is active.
		if _, rerr := o.cfg.Store.RenewSleepHoldsFenced(fence, o.sleepHoldTTL(), now); rerr != nil && o.checkLeaseLost(rerr) {
			return rerr
		}
	}
	o.sleepPolicyTick(fence, now)
	o.reapExpiredOrIdleShells(now)

	excludedWakeAgents := o.activeHoldIntentAgents(now)
	pendingRecIDs := o.pendingLocalRecoveryAgentIDs()
	timers, err := o.cfg.Store.ClaimDueTimersFiltered(fence, 64, pendingRecIDs, excludedWakeAgents, now)
	if err != nil {
		o.checkLeaseLost(err)
		return err
	}

	wakeSet := make(map[string]bool)
	timerWakeSet := make(map[string]bool)
	sleepSet := make(map[string]bool)
	for _, tm := range timers {
		switch tm.Kind {
		case "wake", "batch_flush":
			if o.hasActiveHoldIntent(tm.AgentID, o.now()) {
				wakeAt := now
				if parsed, ok := parseHoldTime(tm.WakeAt); ok {
					wakeAt = parsed
				}
				_ = o.cfg.Store.ScheduleWakeTimer(fence, tm.AgentID, tm.Kind, tm.DedupeKey, tm.PayloadJSON, wakeAt, o.now())
				continue
			}
			if strings.HasPrefix(tm.DedupeKey, autoRetryTimerDedupePrefix) {
				if o.prepareAutoRetryWake(tm, now) {
					wakeSet[tm.AgentID] = true
					timerWakeSet[tm.AgentID] = true
				}
				continue
			}
			wakeSet[tm.AgentID] = true
			timerWakeSet[tm.AgentID] = true
		case "idle_sleep":
			sleepSet[tm.AgentID] = true
		case "blocked_timeout":
			if err := o.handleBlockedTimeout(fence, tm, now); o.checkLeaseLost(err) {
				return err
			}
		}
	}

	fetchedAgents := make(map[string]store.Agent)
	if dueAgents, derr := o.cfg.Store.ListAgentsWithDueWork(now); derr == nil {
		for _, id := range dueAgents {
			agt, gerr := o.cfg.Store.GetAgent(id)
			if gerr != nil || agt.State == store.AgentStateRetired {
				continue
			}
			fetchedAgents[id] = agt
			if agt.State == store.AgentStateHeld || o.isHeld(id) || o.isLocalRecoveryPending(id) {
				continue
			}
			if agt.State == store.AgentStateIdleWarm && agt.IdleWarmUntil != "" && agt.IdleWarmUntil <= nowStr {
				sleepSet[id] = true
			}
			if o.hasActiveHoldIntent(id, now) {
				continue
			}
			freshRecovery := strings.EqualFold(strings.TrimSpace(agt.PendingRolloverMode), "fresh")
			blockedByVersion := agt.Blocked && agt.BlockedKind == LaunchCauseAgyVersionUnsupported
			blockedByRecoverable := agt.Blocked && (agt.BlockedKind == "launch_failed" || agt.BlockedKind == workspace.BlockedKindUntrustedHarnessConfig)
			if agt.State != store.AgentStateActive &&
				agt.State != store.AgentStateRescheduling &&
				!(agt.Blocked && agt.BlockedKind == BlockedKindCrashRecoveryStalled) &&
				!blockedByVersion &&
				(freshRecovery || !blockedByRecoverable) &&
				o.hasEligibleImmediate(id, nowStr) {
				wakeSet[id] = true
			}
		}
	}

	// 1. Reconcile IdleWarm -> Sleeping first (frees FDs/RAM before new wakes).
	// Do not pre-skip on unlocked o.isInFlight(id): executeTurn holds agentReconcileLock
	// across CommitTurnOutcome + clearInFlight, so checking o.isInFlight inside
	// sleepIdleAgent under agentReconcileLock serializes cleanly with a finishing turn.
	for id := range sleepSet {
		if wakeSet[id] || o.isHeld(id) || o.isCreatingRemote(id) || o.isLocalRecoveryPending(id) {
			continue
		}
		if err := o.sleepIdleAgent(ctx, fence, id, now); o.checkLeaseLost(err) {
			return err
		}
	}

	// 2. Load wake candidates and sort by RoleTier DESC (interactive > owner > worker).
	// Check reap_pending remote environments at most ONCE per tick (and skip SQLite completely
	// when reapPendingDirty is false) instead of running an N-per-tick JOIN for every candidate.
	var reapPendingAgents map[string]bool
	if len(wakeSet) > 0 && o.reapPendingDirty.Load() {
		if rows, rerr := o.cfg.Store.ListRemoteAgentsForReconcile(); rerr == nil {
			for _, row := range rows {
				if row.Environment.State == "reap_pending" {
					if reapPendingAgents == nil {
						reapPendingAgents = make(map[string]bool)
					}
					reapPendingAgents[row.Agent.ID] = true
				}
			}
			if len(reapPendingAgents) == 0 {
				o.reapPendingDirty.Store(false)
			}
		}
	}
	candidates := make([]store.Agent, 0, len(wakeSet))
	for id := range wakeSet {
		if o.isInFlight(id) || o.isHeld(id) || o.hasActiveHoldIntent(id, now) || o.isLocalRecoveryPending(id) {
			continue
		}
		if reapPendingAgents[id] {
			continue
		}
		agt, ok := fetchedAgents[id]
		if !ok {
			var gerr error
			agt, gerr = o.cfg.Store.GetAgent(id)
			if gerr != nil {
				continue
			}
		}
		if agt.State == store.AgentStateRetired || agt.State == store.AgentStateActive || agt.State == store.AgentStateHeld {
			continue
		}
		if agt.Blocked && agt.BlockedKind == BlockedKindCrashRecoveryStalled {
			continue
		}
		freshRecovery := strings.EqualFold(strings.TrimSpace(agt.PendingRolloverMode), "fresh")
		if agt.Blocked && agt.BlockedKind == LaunchCauseAgyVersionUnsupported && !timerWakeSet[id] {
			continue
		}
		if agt.Blocked && (agt.BlockedKind == "launch_failed" || agt.BlockedKind == workspace.BlockedKindUntrustedHarnessConfig) && !timerWakeSet[id] && !freshRecovery {
			continue
		}
		if cnt, cerr := o.cfg.Store.CountQueuedInbox(id); cerr != nil || cnt == 0 {
			continue
		}
		candidates = append(candidates, agt)
	}
	sort.Slice(candidates, func(i, j int) bool {
		ti, tj := TierForRole(candidates[i].Kind), TierForRole(candidates[j].Kind)
		if ti != tj {
			return ti > tj
		}
		return candidates[i].ID < candidates[j].ID
	})

	// 3. Admit wake candidates through WakeQueue and spawn bounded turn goroutines.
	for _, agt := range candidates {
		admitted, retryAfter := o.wakeQueue.TryAcquire(agt.Kind, !o.isAwake(agt.ID))
		if !admitted {
			_ = o.cfg.Store.ScheduleWakeTimer(fence, agt.ID, "wake", "throttle:"+agt.ID, "{}", now.Add(retryAfter), now)
			continue
		}
		if !o.markInFlight(agt.ID) {
			o.cancelAutoRetrySchedule(agt.ID)
			o.wakeQueue.Release(agt.Kind)
			continue
		}
		o.wg.Add(1)
		go func(agent store.Agent) {
			defer o.wg.Done()
			o.executeTurn(fence, agent)
		}(agt)
	}
	return nil
}

func (o *Orchestrator) hasEligibleImmediate(agentID, nowStr string) bool {
	items, err := o.cfg.Store.ListAgentInbox(agentID, "queued", 16)
	if err != nil {
		return false
	}
	for _, it := range items {
		if it.Urgency == "immediate" && (it.AvailableAt == "" || it.AvailableAt <= nowStr) {
			return true
		}
	}
	return false
}

func (o *Orchestrator) sleepIdleAgent(ctx context.Context, fence store.LeaderFence, agentID string, now time.Time) error {
	agentMu := o.agentReconcileLock(agentID)
	agentMu.Lock()
	defer agentMu.Unlock()

	if o.isInFlight(agentID) || o.isHeld(agentID) || o.isRewinding(agentID) {
		return nil
	}
	agt, err := o.cfg.Store.GetAgent(agentID)
	if err != nil || agt.State != store.AgentStateIdleWarm {
		return nil
	}
	if err := o.checkNotHeld(agentID, agt.State); err != nil {
		return nil
	}
	if openApp, err := o.cfg.Store.HasOpenApprovals(agentID, now); err != nil || openApp {
		return nil
	}
	if o.HasActiveOrClosingShell(agentID) || o.HasActiveExec(agentID) || o.HasPendingRemoteSnapshot(agentID) {
		return nil
	}
	if o.HasActiveKeepAlive(agentID, now) {
		return nil
	}
	if cnt, cerr := o.cfg.Store.CountQueuedInbox(agentID); cerr != nil || cnt > 0 {
		return nil
	}
	if env, isRemote, eerr := o.agentRemoteEnv(agentID); eerr == nil && isRemote {
		return o.sleepIdleRemoteAgent(ctx, fence, agt, env, now)
	}
	if adp, aerr := o.cfg.Driver.AdapterFor(agt.Harness); aerr == nil {
		if serr := adp.Sleep(ctx, agentID); serr != nil && !errors.Is(serr, adapter.ErrNotAwake) {
			return serr
		}
	}
	o.clearAwake(agentID)
	o.notifySessionEnded(agt.ActiveSessionID)
	if terr := o.cfg.Store.TransitionAgentState(fence, agentID, store.AgentStateSleeping, "", nil, now); terr != nil && !errors.Is(terr, store.ErrAgentHeld) {
		return terr
	}
	o.emitLifecyclePhase(agentID, PhaseSleeping, "idle timeout reached", store.AgentStateSleeping, "", "")
	return nil
}

func (o *Orchestrator) notifySessionEnded(sessionID string) {
	if o.cfg.OnSessionEnded == nil {
		return
	}
	if sid := strings.TrimSpace(sessionID); sid != "" {
		o.cfg.OnSessionEnded(sid)
	}
}

func (o *Orchestrator) executeTurn(initialFence store.LeaderFence, agent store.Agent) {
	turnSlotReleased := false
	releaseTurnSlot := func() {
		if turnSlotReleased {
			return
		}
		turnSlotReleased = true
		o.cancelAutoRetrySchedule(agent.ID)
		o.clearInFlight(agent.ID)
		o.wakeQueue.Release(agent.Kind)
	}
	defer func() {
		releaseTurnSlot()
		o.kickQueuedAsyncSnapshotIfAny(agent.ID)
		o.Notify()
	}()

	admitNow := o.now()
	o.mu.Lock()
	ctx := o.ctx
	prevHandle := o.awake[agent.ID]
	blockedByHold := o.hasActiveHoldIntentLocked(agent.ID, admitNow)
	if !blockedByHold {
		_, blockedByHold = o.held[agent.ID]
	}
	o.mu.Unlock()
	if blockedByHold {
		return
	}

	curFence := func() store.LeaderFence {
		if f, ok := o.leader.Fence(); ok {
			return f
		}
		return initialFence
	}

	if latest, gerr := o.cfg.Store.GetAgent(agent.ID); gerr == nil {
		if latest.State == store.AgentStateRetired || latest.State == store.AgentStateHeld || o.isHeld(agent.ID) {
			return
		}
		agent = latest
	}

	// Snapshot the highest queued inbox item ID visible BEFORE prepareWakeSession/StartOrWake.
	// If a newer Wake(fresh/rollover) arrives concurrently while this turn is booting, we cap
	// DrainAgentInbox to preBootInboxCutoffID so the newer rollover's message is never swallowed
	// into the outgoing session and immediately triggers the follow-up rollover turn.
	var preBootInboxCutoffID int64
	if queuedBefore, qerr := o.cfg.Store.ListAgentInbox(agent.ID, "queued", 256); qerr == nil {
		for _, it := range queuedBefore {
			if it.ID > preBootInboxCutoffID {
				preBootInboxCutoffID = it.ID
			}
		}
	}

	plan, permanentFail, err := o.prepareWakeSession(ctx, curFence, agent, prevHandle)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if permanentFail {
			o.handlePermanentRolloverFailure(curFence(), agent, err)
			return
		}
		o.handlePreTurnFailure(curFence(), agent, err)
		return
	}
	agent, adp, workDir, pol, sessionID := plan.agent, plan.adp, plan.workDir, plan.policy, plan.sessionID

	if _, berr := o.checkUntrackedModelBudget(ctx, pol.Model, agent.ID, "", agent.BudgetUSD, true); berr != nil {
		if ctx.Err() == nil {
			o.handlePreTurnFailure(curFence(), agent, berr)
		}
		return
	}
	if berr := o.checkTurnBudget(agent); berr != nil {
		if ctx.Err() == nil {
			o.handlePreTurnFailure(curFence(), agent, berr)
		}
		return
	}

	var (
		remoteEnv             store.Environment
		isRemote              bool
		liveRemote            *liveRemoteSandbox
		liveSbID              string
		liveRef               string
		wakeExec              executor.WorkspaceExecutor
		wakeTransport         adapter.HarnessTransport
		wakeMemDir            string
		claudeBeforeStartRan  atomic.Bool
		cleanupSandboxMarkers = func() {}
	)
	if env, rem, eerr := o.agentRemoteEnv(agent.ID); eerr != nil {
		if ctx.Err() == nil {
			o.handlePreTurnFailure(curFence(), agent, eerr)
		}
		return
	} else if rem {
		caps := adp.Descriptor().Capabilities
		if !caps.RemoteExecutor && !caps.RemoteProcTransport {
			if ctx.Err() == nil {
				o.handlePreTurnFailure(curFence(), agent, fmt.Errorf("adapter %q does not support remote placement: %w", agent.Harness, spec.ErrUnsupportedRemoteHarness))
			}
			return
		}
		remoteEnv = env
		isRemote = true
		if rcyEnv, rcyErr := o.recycleRemoteModeBSandboxBeforeTurn(ctx, curFence(), agent, adp, remoteEnv, pol); rcyErr != nil {
			if ctx.Err() == nil {
				o.handlePreTurnFailure(curFence(), agent, rcyErr)
			}
			return
		} else if rcyEnv.ID != "" {
			remoteEnv = rcyEnv
		}
		lr, rerr := o.ensureRemoteSandboxForTurn(ctx, curFence(), agent, adp, remoteEnv)
		if rerr != nil {
			if ctx.Err() == nil {
				o.handlePreTurnFailure(curFence(), agent, rerr)
			}
			return
		}
		if o.isRemoteSandboxRecycleRequired(lr) {
			rcyEnv, rcyErr := o.recycleRemoteModeBSandboxBeforeTurn(ctx, curFence(), agent, adp, remoteEnv, pol)
			if rcyErr != nil {
				if ctx.Err() == nil {
					o.handlePreTurnFailure(curFence(), agent, rcyErr)
				}
				return
			}
			if rcyEnv.ID != "" {
				remoteEnv = rcyEnv
			}
			lr, rerr = o.ensureRemoteSandboxForTurn(ctx, curFence(), agent, adp, remoteEnv)
			if rerr != nil {
				if ctx.Err() == nil {
					o.handlePreTurnFailure(curFence(), agent, rerr)
				}
				return
			}
		}
		liveRemote = lr
		o.recordRemoteModeBPolicyPosture(agent.ID, lr, pol)
		o.mu.Lock()
		liveSbID = lr.sandboxID
		liveRef = lr.remoteRef
		isModeB := lr.isRemoteModeB
		if !isModeB {
			wakeExec = lr.exec
		}
		o.mu.Unlock()
		if isModeB {
			entry := o.remoteDrivers[strings.TrimSpace(lr.driverName)]
			tr, terr := o.buildRemoteModeBTransport(ctx, entry, lr, agent, pol)
			if terr != nil {
				if ctx.Err() == nil {
					o.handlePreTurnFailure(curFence(), agent, terr)
				}
				return
			}
			if rpt, ok := tr.(*adapter.RemoteProcTransport); ok && canonicalHarnessName(agent.Harness) == "claude-code" && rpt.BeforeStart != nil {
				origBeforeStart := rpt.BeforeStart
				rpt.BeforeStart = func(bctx context.Context) (map[string]string, error) {
					claudeBeforeStartRan.Store(true)
					return origBeforeStart(bctx)
				}
			}
			wakeTransport = tr
		}
		sandboxMarkersCleaned := false
		cleanupSandboxMarkers = func() {
			if sandboxMarkersCleaned || liveSbID == "" {
				return
			}
			sandboxMarkersCleaned = true
			o.mu.Lock()
			delete(o.deliberateReap, liveSbID)
			delete(o.lostSandboxes, liveSbID)
			o.mu.Unlock()
		}
		defer cleanupSandboxMarkers()
		wakeMemDir = o.remoteMemoryDir(agent.ID)
		if merr := os.MkdirAll(wakeMemDir, 0o700); merr != nil {
			if ctx.Err() == nil {
				o.handlePreTurnFailure(curFence(), agent, fmt.Errorf("create zone 1 memory dir: %w", merr))
			}
			return
		}
		workDir = "."
	}

	turnHolderID := o.daemonHeadlessHolderID(curFence(), agent.ID)
	var preTurnConfigScan workspace.HarnessConfigScanResult
	if needsAgyWorkspaceConfigGate(agent.Harness) {
		var gateErr error
		if isRemote {
			preTurnConfigScan, gateErr = o.runPreTurnRemoteHarnessConfigGate(ctx, agent, liveRemote, pol)
		} else {
			preTurnConfigScan, gateErr = o.runPreTurnHarnessConfigGate(ctx, curFence(), agent, workDir, pol)
		}
		if gateErr != nil {
			if ctx.Err() == nil {
				o.handlePreTurnFailure(curFence(), agent, gateErr)
			}
			return
		}
	}
	wakeResp, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: agent.ID, SessionID: sessionID, NativeSessionID: plan.nativeSessionID, HolderID: turnHolderID,
		Title: agent.Name, WorkDir: workDir, WakeMode: plan.wakeMode, Policy: pol, BlockedEnv: plan.blockedEnv, Role: agent.Kind,
		Executor: wakeExec, Transport: wakeTransport, MemoryDir: wakeMemDir,
	})
	if err != nil {
		if isRemote && liveRemote != nil && isRemoteIntegrityTamperError(err) {
			o.handleRemoteIntegrityTamperPreTurn(ctx, curFence(), agent, adp, remoteEnv, liveRemote, err)
			return
		}
		if ctx.Err() == nil {
			o.handlePreTurnFailure(curFence(), agent, err)
		}
		return
	}
	// If claude-code reused an already-awake long-lived worker process, StartOrWake
	// did not invoke transport.Start / BeforeStart. Still enforce the per-turn
	// /etc/claude-code managed-settings baseline and binary SHA-256 tripwire before
	// dispatching the next turn.
	if isRemote && liveRemote != nil && canonicalHarnessName(agent.Harness) == "claude-code" && !claudeBeforeStartRan.Load() {
		if ierr := o.verifyRemoteClaudeTurnIntegrity(ctx, liveRemote, agent); ierr != nil {
			if isRemoteIntegrityTamperError(ierr) {
				o.handleRemoteIntegrityTamperPreTurn(ctx, curFence(), agent, adp, remoteEnv, liveRemote, ierr)
				return
			}
			if ctx.Err() == nil {
				o.handlePreTurnFailure(curFence(), agent, ierr)
			}
			return
		}
	}
	if wakeResp.NativeSessionID != "" {
		_ = o.cfg.Store.UpdateSessionNativeRef(curFence(), sessionID, wakeResp.NativeSessionID, o.now())
	}

	releaseTurnLease := func() {}
	if wakeResp.LeaseToken == 0 {
		lk, lh := "turn:"+agent.ID, turnHolderID
		if tl, lerr := o.cfg.Store.AcquireSessionLeaseWithRole(lk, lh, "headless", agent.Kind, o.cfg.LeaseTTL, o.now()); lerr == nil {
			released := false
			releaseTurnLease = func() {
				if released {
					return
				}
				released = true
				_ = o.cfg.Store.ReleaseSessionLease(lk, lh, tl.FenceToken)
			}
			defer releaseTurnLease()
		}
	}

	o.mu.Lock()
	prevTurnSeq := 0
	if prev, ok := o.awake[agent.ID]; ok && prev.harness == agent.Harness && prev.nativeSessionID == wakeResp.NativeSessionID {
		prevTurnSeq = prev.turnSeq
	}
	o.awake[agent.ID] = awakeHandle{
		harness:         agent.Harness,
		nativeSessionID: wakeResp.NativeSessionID,
		turnSeq:         prevTurnSeq,
	}
	o.mu.Unlock()
	o.cfg.Driver.TrackActive(agent.ID, true)

	now := o.now()
	agentMu := o.agentReconcileLock(agent.ID)
	agentMu.Lock()
	transErr := o.cfg.Store.TransitionAgentState(curFence(), agent.ID, store.AgentStateActive, "", nil, now)
	agentMu.Unlock()
	if transErr != nil {
		o.checkLeaseLost(transErr)
		return
	}
	o.resetAutoRetry(agent.ID)
	activeSnapID := ""
	activeEnvState := ""
	if isRemote {
		activeEnvState = "running"
		activeSnapID = remoteEnv.LastSnapshotID
	}
	o.emitLifecyclePhase(agent.ID, PhaseActive, "executing turn", store.AgentStateActive, activeEnvState, activeSnapID)
	o.notifyActiveShellsTurnStarted(agent.ID)
	var items []store.InboxItem
	hasConcurrentRollover := false
	if latestAgt, gerr := o.cfg.Store.GetAgent(agent.ID); gerr == nil {
		hasConcurrentRollover = strings.TrimSpace(latestAgt.PendingRolloverMode) != "" ||
			(strings.TrimSpace(latestAgt.PendingRolloverHarness) != "" && strings.TrimSpace(latestAgt.PendingRolloverHarness) != agent.Harness)
	}
	if hasConcurrentRollover {
		if preBootInboxCutoffID > 0 {
			items, err = o.cfg.Store.DrainAgentInboxUpTo(curFence(), agent.ID, preBootInboxCutoffID, now)
		}
	} else {
		items, err = o.cfg.Store.DrainAgentInbox(curFence(), agent.ID, now)
	}
	if err != nil {
		o.checkLeaseLost(err)
		return
	}
	if len(items) == 0 {
		releaseTurnLease()
		cleanupSandboxMarkers()
		agentMu.Lock()
		_ = o.cfg.Store.TransitionAgentState(curFence(), agent.ID, store.AgentStateIdleWarm, now.Add(o.idleGraceFor(agent.Kind)).Format(tsLayout), nil, now)
		releaseTurnSlot()
		agentMu.Unlock()
		return
	}
	// R2 + R3 (after empty-inbox no-op return): persist durable snapshot_pending=1 BEFORE
	// RunTask can mutate the remote sandbox, failing closed on store error.
	if isRemote {
		if _, perr := o.markRemoteMutationPending(agent.ID); perr != nil {
			if ctx.Err() == nil {
				o.handlePreTurnFailure(curFence(), agent, fmt.Errorf("persist remote snapshot_pending before turn: %w", perr))
			}
			return
		}
	} else {
		// Best-effort attach local git worktree before turn so baseline + per-turn snapshots exist for /rewind.
		_, _ = o.ensureLocalWorkspaceAttached(ctx, curFence(), agent)
	}

	batch := make([]adapter.InboxMessage, 0, len(items)+2)
	if plan.seedEnvelope != "" {
		batch = append(batch, adapter.InboxMessage{
			ID: "rollover:" + sessionID, SenderID: adapter.NoticeSenderControlPlane,
			Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: plan.seedEnvelope,
			Kind:   adapter.MessageKindRolloverNotice,
			Notice: &adapter.NoticeMeta{Subkind: adapter.NoticeSubkindRollover},
		})
	}
	// One-shot wake notice, delivered as its own control_plane message (never spliced into a
	// sender's body). It is peeked here and cleared only after RunTask has been invoked with it,
	// so a turn that fails before dispatch does not lose it.
	var wake pendingWakeNotice
	if isRemote {
		wake = o.peekWakeNotice(liveRemote)
	}
	wakeNotice := wake.Text
	if wakeNotice != "" {
		meta := wake.Meta
		batch = append(batch, adapter.InboxMessage{
			ID: "wake-notice:" + sessionID, SenderID: adapter.NoticeSenderControlPlane,
			Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: wakeNotice,
			Kind: adapter.MessageKindEnvironmentNotice, Notice: &meta,
		})
	}
	var promptParts []string
	var inboxTaskIDs []string
	seenTaskIDs := make(map[string]bool)
	for _, it := range items {
		batch = append(batch, adapter.InboxMessage{
			ID: fmt.Sprintf("%d", it.ID), SenderID: it.SenderID,
			Mode: adapter.DeliveryMode(it.Mode), Urgency: adapter.DeliveryUrgency(it.Urgency),
			Body: it.Body, IdempotencyKey: it.IdempotencyKey, DedupeKey: it.DedupeKey,
		})
		if b := strings.TrimSpace(it.Body); b != "" {
			promptParts = append(promptParts, b)
		}
		if tid := strings.TrimSpace(it.TaskID); tid != "" && !seenTaskIDs[tid] {
			seenTaskIDs[tid] = true
			inboxTaskIDs = append(inboxTaskIDs, tid)
		}
	}
	taskID := ""
	if len(inboxTaskIDs) > 0 {
		taskID = inboxTaskIDs[0]
	} else if agent.FoundingTaskID != "" {
		if ft, terr := o.cfg.Store.GetTask(agent.FoundingTaskID); terr == nil && ft.Status == store.TaskStatusQueued {
			taskID = ft.ID
		}
	}
	if taskID == "" {
		taskID = "tsk_" + uuid.NewString()
	}
	var extraTaskIDs []string
	for _, tid := range inboxTaskIDs {
		if tid != taskID {
			extraTaskIDs = append(extraTaskIDs, tid)
		}
	}
	o.beginAwakeTurn(agent.ID, taskID)
	awakeMetaCleared := false
	clearAwakeMeta := func() {
		if awakeMetaCleared {
			return
		}
		awakeMetaCleared = true
		o.setAwakeMeta(agent.ID, "", true, 0)
	}
	defer clearAwakeMeta()
	o.consumeInterrupted(agent.ID)

	// Persist in-flight task(s) as running under the active leader fence before RunTask
	// so a mid-turn daemon crash (e.g. SIGKILL) leaves durable running-task provenance.
	runningTasks := make([]store.Task, 0, 1+len(extraTaskIDs))
	turnPrompt := strings.Join(promptParts, "\n\n")
	runningTasks = append(runningTasks, store.Task{
		ID:        taskID,
		AgentID:   agent.ID,
		SessionID: sessionID,
		Prompt:    turnPrompt,
		Status:    store.TaskStatusRunning,
	})
	for _, etid := range extraTaskIDs {
		runningTasks = append(runningTasks, store.Task{
			ID:        etid,
			AgentID:   agent.ID,
			SessionID: sessionID,
			Prompt:    turnPrompt,
			Status:    store.TaskStatusRunning,
		})
	}
	if serr := o.cfg.Store.StartTurnTasksFenced(curFence(), runningTasks, o.now()); serr != nil {
		if o.checkLeaseLost(serr) {
			return
		}
	}

	turnCtx, turnCancel := context.WithCancel(ctx)
	defer turnCancel()

	sink := &turnEventSink{
		orch: o, ctx: ctx, curFence: curFence,
		agentID: agent.ID, sessionID: sessionID, taskID: taskID, next: o.cfg.EventSink,
		agentBudgetUSD:  agent.BudgetUSD,
		priorCostUSD:    agent.TotalCostUSD,
		onBudgetOverrun: func(_ string) { turnCancel() },
	}
	// Record each control-plane notice as its own structured entry (never as user text)
	// before dispatch so it is visible while the turn runs; idempotent on a retried dispatch.
	o.recordTurnNotices(agent.ID, sessionID, taskID, batch, wake.ID)
	// Execute opaque turn; once started, failures NEVER auto-replay.
	outcome, runErr := adp.RunTask(turnCtx, adapter.RunTaskReq{
		AgentID: agent.ID, TaskID: taskID, SessionID: sessionID, InboxBatch: batch,
	}, sink)
	if wakeNotice != "" {
		o.clearWakeNotice(liveRemote, wakeNotice)
	}
	if nsid := strings.TrimSpace(outcome.NativeSessionID); nsid != "" && nsid != wakeResp.NativeSessionID {
		wakeResp.NativeSessionID = nsid
		_ = o.cfg.Store.UpdateSessionNativeRef(curFence(), sessionID, nsid, o.now())
		o.mu.Lock()
		if cur, ok := o.awake[agent.ID]; ok {
			cur.nativeSessionID = nsid
			o.awake[agent.ID] = cur
		}
		o.mu.Unlock()
	}
	wasInterrupted := o.consumeInterrupted(agent.ID)
	budgetExceeded, budgetReason, observedStepCost := sink.budgetOverrunStatus()
	if ctx.Err() != nil && errors.Is(runErr, context.Canceled) {
		return
	}

	finishNow := o.now()
	failed := runErr != nil || budgetExceeded || (outcome.Status != "" && outcome.Status != adapter.TaskCompleted)
	if wasInterrupted && (failed || outcome.Status == "" || outcome.Status == adapter.TaskCanceled) {
		failed = true
	}
	taskStatus, outcomeLabel, rawReport := store.TaskStatusCompleted, "completed", outcome.Report
	if failed {
		taskStatus, outcomeLabel = store.TaskStatusFailed, "failed"
		if outcome.Status != "" && outcome.Status != adapter.TaskCompleted {
			outcomeLabel = string(outcome.Status)
		}
		if budgetExceeded {
			outcomeLabel = "budget_exceeded"
		} else if wasInterrupted {
			outcomeLabel = "interrupted"
		}
		if rawReport == "" || budgetExceeded {
			if budgetExceeded {
				rawReport = firstNonEmpty(budgetReason, store.ErrBudgetExceeded.Error())
			} else if wasInterrupted {
				rawReport = "turn interrupted"
			} else {
				rawReport = firstNonEmpty(errString(runErr), outcome.Error, "turn failed")
			}
		}
	} else {
		o.resetReschedule(agent.ID)
		o.resetAutoRetry(agent.ID)
		if !isRemote {
			if env, eerr := o.cfg.Store.GetAgentEnvironment(agent.ID); eerr == nil && env.ID != "" && env.LastError != "" {
				_ = o.cfg.Store.UpdateEnvironmentBindingFenced(curFence(), env.ID, env.SandboxID, env.RemoteRef, env.State, "", finishNow)
			}
		}
	}

	cappedReport, _ := adapter.CapReport(rawReport, o.cfg.ReportCapBytes)
	outboxItems := o.buildTurnOutbox(agent, taskID, sessionID, outcomeLabel, cappedReport, failed)
	deltaTokens := outcome.UsageDelta.InputTokens + outcome.UsageDelta.CacheReadTokens + outcome.UsageDelta.OutputTokens
	if deltaTokens < 0 {
		deltaTokens = 0
	}
	deltaCostUSD := outcome.UsageDelta.CostUSD
	if budgetExceeded && observedStepCost > deltaCostUSD {
		deltaCostUSD = observedStepCost
	}
	commitReq := store.CommitTurnOutcomeReq{
		AgentID:             agent.ID,
		State:               store.AgentStateIdleWarm,
		IdleWarmUntil:       finishNow.Add(o.idleGraceFor(agent.Kind)),
		DeltaCostUSD:        deltaCostUSD,
		DeltaTokens:         deltaTokens,
		CostCapacityBilled:  outcome.UsageDelta.CostCapacityBilled,
		CostCapacityModel:   outcome.UsageDelta.Model,
		CostUntracked:       outcome.UsageDelta.CostUntracked,
		CostUntrackedModel:  outcome.UsageDelta.Model,
		CostUntrackedReason: outcome.UsageDelta.CostUntrackedReason,
		UsageModel:          outcome.UsageDelta.Model,
		UsageSessionID:      sessionID,
		UsageInputTokens:    int(outcome.UsageDelta.InputTokens),
		UsageCachedTokens:   int(outcome.UsageDelta.CacheReadTokens),
		UsageOutputTokens:   int(outcome.UsageDelta.OutputTokens),
		UsageDedupeKey:      "turn:" + agent.ID + ":" + taskID,
		ScheduleIdleSleep:   true,
		Task: &store.Task{
			ID: taskID, AgentID: agent.ID, SessionID: sessionID,
			Prompt: strings.Join(promptParts, "\n\n"), Status: taskStatus,
			Outcome: outcomeLabel, Report: cappedReport, CompletedAt: finishNow.Format(tsLayout),
		},
		OutboxItems: outboxItems,
	}
	syncExtraTasks := func() {
		if len(extraTaskIDs) == 0 || commitReq.Task == nil {
			return
		}
		commitReq.ExtraTasks = make([]store.Task, 0, len(extraTaskIDs))
		for _, etid := range extraTaskIDs {
			et := *commitReq.Task
			et.ID = etid
			commitReq.ExtraTasks = append(commitReq.ExtraTasks, et)
		}
	}
	syncExtraTasks()
	var (
		turnSnapID      string
		turnWorkspaceID string

		transientSnapshotDriver string
		transientSnapshotErr    string
	)
	if isRemote && liveRemote != nil {
		if latest, gerr := o.cfg.Store.GetAgent(agent.ID); gerr == nil && latest.State == store.AgentStateRetired {
			return
		}
		if reason := o.consumeDeliberateReap(liveSbID); reason != "" {
			// Sandbox was deliberately reaped by RetireAgent/Terminate during the turn.
			return
		}
		loss, wasLost := o.consumeLostSandbox(liveSbID)
		if wasLost || o.LiveRemoteSandboxID(agent.ID) != liveSbID {
			// Blocker 2: unexpected mid-turn sandbox loss MUST commit the turn as failed/interrupted
			// and transition the agent to sleeping so the next Wake rehydrates from last_snapshot_id.
			// B1: when loss is uncertain (driver_lost / StateUnknown), the remote sandbox may still
			// be alive with unsnapshotted work — keep sandbox_id and remote_ref on the degraded row
			// so reconcile/reattach can snapshot before destroying and orphan scan will never reap it.
			lossDetail := loss.detail
			if lossDetail == "" {
				lossDetail = fmt.Sprintf("remote sandbox %s lost mid-turn", liveSbID)
			}
			_ = adp.Sleep(ctx, agent.ID)
			o.clearAwake(agent.ID)
			o.notifySessionEnded(sessionID)
			if loss.uncertain && !o.testMutantUnbindOnDriverLost {
				o.degradeEnvBinding(curFence(), remoteEnv.ID, liveSbID, liveRef, lossDetail, true, finishNow)
			} else {
				_ = o.cfg.Store.UpdateEnvironmentBindingFenced(curFence(), remoteEnv.ID, "", "", "sleeping", lossDetail, finishNow)
			}

			failed = true
			taskStatus, outcomeLabel = store.TaskStatusFailed, "interrupted"
			if rawReport == "" {
				rawReport = lossDetail
			} else if !strings.Contains(rawReport, lossDetail) {
				rawReport = rawReport + "\n" + lossDetail
			}
			cappedReport, _ = adapter.CapReport(rawReport, o.cfg.ReportCapBytes)
			outboxItems = o.buildTurnOutbox(agent, taskID, sessionID, outcomeLabel, cappedReport, true)
			commitReq.State = store.AgentStateSleeping
			commitReq.IdleWarmUntil = time.Time{}
			commitReq.ScheduleIdleSleep = false
			commitReq.Task.Status = taskStatus
			commitReq.Task.Outcome = outcomeLabel
			commitReq.Task.Report = cappedReport
			commitReq.OutboxItems = outboxItems
			syncExtraTasks()
		} else if snap, snapErr := o.snapshotRemoteTurnBoundarySynced(ctx, curFence(), agent.ID, remoteEnv); snapErr != nil {
			if latest, gerr := o.cfg.Store.GetAgent(agent.ID); gerr == nil && latest.State == store.AgentStateRetired {
				return
			}
			if reason := o.consumeDeliberateReap(liveSbID); reason != "" {
				return
			}
			// Failed-snapshot degraded posture: NEVER destroy the sandbox; keep it alive
			// and surface clear degraded status/event so remote work is not lost.
			errMsg := snapErr.Error()
			o.degradeEnvBinding(curFence(), remoteEnv.ID, liveSbID, liveRef, errMsg, isSnapshotDriverLostError(snapErr), finishNow)
			payloadMap := map[string]any{
				"kind":         "snapshot_failed",
				"agent_id":     agent.ID,
				"task_id":      taskID,
				"workspace_id": remoteEnv.WorkspaceID,
				"sandbox_id":   liveSbID,
				"remote_ref":   liveRef,
				"error":        errMsg,
			}
			if isSnapshotDriverLostError(snapErr) {
				// The driver (not the snapshot itself) failed: the sandbox is preserved and the
				// block is transient. Recovery re-runs a VERIFIED snapshot once the driver is
				// back and only then clears the block (see recoverDriverLostSnapshot).
				payloadMap["transient"] = true
				payloadMap["cause"] = LaunchCauseDriverUnavailable
				payloadMap["driver"] = strings.TrimSpace(remoteEnv.DriverName)
				o.consumeLostSandbox(liveSbID)
				// Marked AFTER the block commits (see below): marking first would let a health
				// probe reconnect and schedule recovery before the agent is blocked, stranding it.
				transientSnapshotDriver, transientSnapshotErr = strings.TrimSpace(remoteEnv.DriverName), errMsg
			}
			payload, _ := json.Marshal(payloadMap)
			commitReq.Blocked = true
			commitReq.BlockedKind = "snapshot_failed"
			commitReq.BlockedPayloadJSON = string(payload)
			commitReq.BlockedAt = finishNow
			commitReq.ScheduleIdleSleep = false
			commitReq.IdleWarmUntil = time.Time{}
			commitReq.OutboxItems = append(commitReq.OutboxItems, store.OutboxItem{
				Kind:        "blocked_notice",
				DedupeKey:   fmt.Sprintf("snapshot_failed:%s:%s", agent.ID, taskID),
				PayloadJSON: string(payload),
			})
			if o.cfg.EventSink != nil {
				o.cfg.EventSink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     finishNow,
					Layer:         adapter.LayerWorkspace,
					Type:          "remote.snapshot_failed",
					AgentID:       agent.ID,
					TaskID:        taskID,
					SessionID:     sessionID,
					Harness:       agent.Harness,
					Trusted:       true,
					Payload: map[string]any{
						"workspace_id": remoteEnv.WorkspaceID,
						"sandbox_id":   liveSbID,
						"remote_ref":   liveRef,
						"error":        errMsg,
						"transient":    payloadMap["transient"] == true,
					},
				})
			}
		} else {
			turnSnapID = snap.SnapshotID
			turnWorkspaceID = remoteEnv.WorkspaceID
			if commitReq.Task != nil {
				commitReq.Task.SnapshotID = turnSnapID
				syncExtraTasks()
			}
			// Fix #3: successful snapshot clears any prior snapshot_failed block & degraded posture.
			commitReq.Blocked = false
			commitReq.BlockedKind = ""
			commitReq.BlockedPayloadJSON = ""
			if grace, sched := o.remoteIdleGrace(); sched {
				commitReq.IdleWarmUntil = finishNow.Add(grace)
				commitReq.ScheduleIdleSleep = true
			} else {
				commitReq.IdleWarmUntil = time.Time{}
				commitReq.ScheduleIdleSleep = false
			}
		}
		if needsAgyWorkspaceConfigGate(agent.Harness) {
			o.runPostTurnRemoteHarnessConfigScan(ctx, agent, adp, liveRemote, sessionID, taskID, pol, preTurnConfigScan, finishNow)
		}
	} else if !isRemote {
		o.runPostTurnHarnessConfigScan(ctx, curFence(), agent, adp, sessionID, taskID, workDir, pol, preTurnConfigScan, finishNow)
		if snap, wsID, serr := o.snapshotLocalTurnBoundary(ctx, curFence(), agent); serr == nil && snap.SnapshotID != "" {
			turnSnapID = snap.SnapshotID
			turnWorkspaceID = wsID
			if commitReq.Task != nil {
				commitReq.Task.SnapshotID = turnSnapID
				syncExtraTasks()
			}
		}
	}
	if runErr != nil && errors.Is(runErr, workspace.ErrUntrustedHarnessConfig) {
		recoveryCmd := fmt.Sprintf("yoke agents wake %s --mode fresh", agent.ID)
		payload, _ := json.Marshal(map[string]any{
			"kind":             workspace.BlockedKindUntrustedHarnessConfig,
			"permanent":        true,
			"cause":            workspace.BlockedKindUntrustedHarnessConfig,
			"agent_id":         agent.ID,
			"task_id":          taskID,
			"recovery_mode":    "fresh",
			"recovery_command": recoveryCmd,
			"error":            runErr.Error(),
		})
		commitReq.State = store.AgentStateSleeping
		commitReq.IdleWarmUntil = time.Time{}
		commitReq.ScheduleIdleSleep = false
		commitReq.Blocked = true
		commitReq.BlockedKind = workspace.BlockedKindUntrustedHarnessConfig
		commitReq.BlockedPayloadJSON = string(payload)
		commitReq.BlockedAt = finishNow
		commitReq.OutboxItems = append(commitReq.OutboxItems, store.OutboxItem{
			Kind:        "blocked_notice",
			DedupeKey:   fmt.Sprintf("%s:%s:%s", workspace.BlockedKindUntrustedHarnessConfig, agent.ID, taskID),
			PayloadJSON: string(payload),
		})
		_, _ = o.cfg.Store.RecordAgentEvent(agent.ID, workspace.EventTypeUntrustedHarnessConfigBlocked, runErr.Error(), finishNow)
		if o.cfg.EventSink != nil {
			o.cfg.EventSink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     finishNow,
				Layer:         adapter.LayerHarness,
				Type:          workspace.EventTypeUntrustedHarnessConfigBlocked,
				AgentID:       agent.ID,
				TaskID:        taskID,
				SessionID:     sessionID,
				Harness:       agent.Harness,
				Trusted:       true,
				Payload: map[string]any{
					"error":            runErr.Error(),
					"recovery_mode":    "fresh",
					"recovery_command": recoveryCmd,
				},
			})
		}
		if adp != nil {
			_ = adp.Sleep(ctx, agent.ID)
		}
		o.clearAwake(agent.ID)
	} else if runErr != nil && errors.Is(runErr, agy.ErrAgyVersionUnsupported) {
		payload, _ := json.Marshal(map[string]any{
			"kind":      LaunchCauseAgyVersionUnsupported,
			"permanent": true,
			"cause":     LaunchCauseAgyVersionUnsupported,
			"agent_id":  agent.ID,
			"task_id":   taskID,
			"error":     runErr.Error(),
		})
		commitReq.State = store.AgentStateSleeping
		commitReq.IdleWarmUntil = time.Time{}
		commitReq.ScheduleIdleSleep = false
		commitReq.Blocked = true
		commitReq.BlockedKind = LaunchCauseAgyVersionUnsupported
		commitReq.BlockedPayloadJSON = string(payload)
		commitReq.BlockedAt = finishNow
		commitReq.OutboxItems = append(commitReq.OutboxItems, store.OutboxItem{
			Kind:        "blocked_notice",
			DedupeKey:   fmt.Sprintf("%s:%s:%s", LaunchCauseAgyVersionUnsupported, agent.ID, taskID),
			PayloadJSON: string(payload),
		})
		if adp != nil {
			_ = adp.Sleep(ctx, agent.ID)
		}
		o.clearAwake(agent.ID)
	}
	o.preserveOpenBlocked(&commitReq, agent.ID, finishNow)
	var scheduleNextAfterIntegrityRecycle bool
	if isRemote && liveRemote != nil && o.isRemoteSandboxRecycleRequired(liveRemote) {
		if rerr := o.recycleRemoteModeBSandboxAfterIntegrityFailure(ctx, curFence(), agent, adp, remoteEnv); rerr == nil {
			commitReq.State = store.AgentStateSleeping
			commitReq.IdleWarmUntil = time.Time{}
			if isRemoteIntegrityTamperError(runErr) {
				strikes := o.recordRemoteIntegrityFailure(agent.ID)
				if strikes >= maxConsecutiveIntegrityFailures {
					_, _ = o.cfg.Store.FailAgentQueuedInbox(curFence(), agent.ID, runErr.Error(), finishNow)
					bp, _ := json.Marshal(launchFailedPayload{
						Kind:      "launch_failed",
						Permanent: true,
						Cause:     LaunchCausePermanent,
						Driver:    strings.TrimSpace(remoteEnv.DriverName),
						AgentID:   agent.ID,
						TaskID:    taskID,
						Error:     runErr.Error(),
					})
					commitReq.Blocked = true
					commitReq.BlockedKind = "launch_failed"
					commitReq.BlockedPayloadJSON = string(bp)
					commitReq.BlockedAt = finishNow
				} else {
					scheduleNextAfterIntegrityRecycle = true
				}
			}
		}
	} else if !failed {
		o.resetRemoteIntegrityFailures(agent.ID)
	}
	// Release turn session lease and clear per-sandbox markers before committing idle_warm
	// and releasing the inFlight slot under agentMu so neither sleepIdleAgent nor a subsequent
	// turn can observe a stale inFlight flag or have its state clobbered by deferred cleanup.
	releaseTurnLease()
	cleanupSandboxMarkers()
	agentMu.Lock()
	err = o.cfg.Store.CommitTurnOutcome(curFence(), commitReq, finishNow)
	if o.checkLeaseLost(err) || err != nil {
		agentMu.Unlock()
		return
	}
	if transientSnapshotDriver != "" {
		o.markRemoteDriverUnavailableByName(transientSnapshotDriver, transientSnapshotErr)
	}
	if scheduleNextAfterIntegrityRecycle {
		if cnt, cerr := o.cfg.Store.CountQueuedInbox(agent.ID); cerr == nil && cnt > 0 {
			_ = o.cfg.Store.ScheduleWakeTimer(curFence(), agent.ID, "wake", "integrity-recycle:"+agent.ID, "{}", finishNow, finishNow)
		}
	}
	_, _ = o.cfg.Store.RecordTurnCheckpoint(curFence(), store.TurnCheckpoint{
		AgentID:         agent.ID,
		SessionID:       sessionID,
		NativeSessionID: wakeResp.NativeSessionID,
		TaskID:          taskID,
		Prompt:          strings.Join(promptParts, "\n\n"),
		SnapshotID:      turnSnapID,
		WorkspaceID:     turnWorkspaceID,
	}, finishNow)
	clearAwakeMeta()
	releaseTurnSlot()
	agentMu.Unlock()
	postSnapID := ""
	postEnvState := ""
	if isRemote {
		if refreshed, rerr := o.cfg.Store.GetAgentEnvironment(agent.ID); rerr == nil {
			postSnapID = refreshed.LastSnapshotID
			postEnvState = refreshed.State
		}
	}
	switch {
	case commitReq.Blocked && commitReq.BlockedKind == "snapshot_failed":
		o.emitLifecyclePhase(agent.ID, PhaseDegraded, "turn snapshot failed; sandbox preserved", commitReq.State, "degraded", postSnapID)
	case commitReq.State == store.AgentStateSleeping:
		o.emitLifecyclePhase(agent.ID, PhaseSleeping, "agent sleeping after turn", commitReq.State, postEnvState, postSnapID)
	default:
		o.emitLifecyclePhase(agent.ID, PhaseIdleWarm, "turn completed; agent idle warm", commitReq.State, postEnvState, postSnapID)
	}
	if len(commitReq.OutboxItems) > 0 {
		o.notifyOutbox()
	}
}

// isPermanentPreTurnError classifies typed pre-turn errors that cannot succeed on retry
// (bad spec, auth, quota, invalid params, budget block, object-format mismatch, unsupported
// git version, missing repo, bad ref, unsafe restore, unsupported harness/isolation, policy
// mismatch, missing driver/snapshot).
func isPermanentPreTurnError(err error) bool {
	_, permanent := classifyPreTurnError(err)
	return permanent
}

const maxConsecutiveIntegrityFailures = 3

func isRemoteIntegrityTamperError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrRemoteHarnessBinaryIntegrity) ||
		errors.Is(err, workspace.ErrClaudeManagedSettingsTampered)
}

func (o *Orchestrator) recordRemoteIntegrityFailure(agentID string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.consecutiveIntegrityFailures == nil {
		o.consecutiveIntegrityFailures = make(map[string]int)
	}
	o.consecutiveIntegrityFailures[agentID]++
	return o.consecutiveIntegrityFailures[agentID]
}

func (o *Orchestrator) resetRemoteIntegrityFailures(agentID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.consecutiveIntegrityFailures, agentID)
}

// handleRemoteIntegrityTamperPreTurn is the unified recovery path for BOTH
// binary SHA-256 tamper and /etc/claude-code managed-settings tamper detected
// before a turn runs:
//   - Always recycles the compromised sandbox (snapshot-first before destroy).
//   - On strikes 1 and 2, fails ONLY the current turn cleanly, preserves all
//     remaining queued inbox items (never calling FailAgentQueuedInbox or
//     marking launch_failed), and schedules an immediate wake so the next turn
//     boots a fresh baselined sandbox.
//   - After 3 consecutive integrity failures across fresh sandboxes (indicating
//     a compromised base image), blocks the agent permanently as launch_failed.
func (o *Orchestrator) handleRemoteIntegrityTamperPreTurn(
	ctx context.Context,
	fence store.LeaderFence,
	agent store.Agent,
	adp adapter.HarnessAdapter,
	remoteEnv store.Environment,
	liveRemote *liveRemoteSandbox,
	tamperErr error,
) {
	if liveRemote != nil && o.isRemoteSandboxRecycleRequired(liveRemote) {
		if rerr := o.recycleRemoteModeBSandboxAfterIntegrityFailure(ctx, fence, agent, adp, remoteEnv); rerr != nil {
			// Recycle failed: do NOT increment fresh-sandbox integrity strikes; route
			// cleanly to handlePreTurnFailure so recycle can be retried.
			if ctx.Err() == nil {
				o.handlePreTurnFailure(fence, agent, rerr)
			}
			return
		}
	}
	if ctx.Err() != nil {
		return
	}
	strikes := o.recordRemoteIntegrityFailure(agent.ID)
	if strikes >= maxConsecutiveIntegrityFailures {
		o.handlePreTurnPermanentFailure(fence, agent, tamperErr)
		return
	}

	now := o.now()
	o.resetReschedule(agent.ID)
	o.resetAutoRetry(agent.ID)

	// Consume ONLY the earliest queued inbox item for the failed turn so any
	// subsequent queued items remain intact and run automatically on the fresh
	// recycled sandbox.
	var (
		taskID     string
		taskPrompt string
	)
	if earliest, lerr := o.cfg.Store.ListAgentInbox(agent.ID, "queued", 1); lerr == nil && len(earliest) > 0 {
		drained, derr := o.cfg.Store.DrainAgentInboxUpTo(fence, agent.ID, earliest[0].ID, now)
		if o.checkLeaseLost(derr) {
			return
		}
		if derr == nil && len(drained) > 0 {
			taskID = strings.TrimSpace(drained[0].TaskID)
			taskPrompt = strings.TrimSpace(drained[0].Body)
		}
	}
	if taskPrompt == "" {
		taskPrompt = "pre-turn integrity check"
	}
	if taskID == "" && agent.FoundingTaskID != "" {
		if ft, terr := o.cfg.Store.GetTask(agent.FoundingTaskID); terr == nil && ft.Status == store.TaskStatusQueued {
			taskID = ft.ID
			if ft.Prompt != "" {
				taskPrompt = ft.Prompt
			}
		}
	}
	if taskID == "" {
		taskID = "tsk_" + uuid.NewString()
	}

	capped, _ := adapter.CapReport(tamperErr.Error(), o.cfg.ReportCapBytes)
	outboxItems := o.buildTurnOutbox(agent, taskID, agent.ActiveSessionID, "failed", capped, true)
	if err := o.cfg.Store.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID:     agent.ID,
		State:       store.AgentStateSleeping,
		Blocked:     false,
		OutboxItems: outboxItems,
		Task: &store.Task{
			ID:          taskID,
			AgentID:     agent.ID,
			SessionID:   agent.ActiveSessionID,
			Prompt:      taskPrompt,
			Status:      store.TaskStatusFailed,
			Outcome:     "failed",
			Report:      capped,
			CompletedAt: now.Format(tsLayout),
		},
	}, now); err != nil {
		o.checkLeaseLost(err)
		return
	}
	if cnt, cerr := o.cfg.Store.CountQueuedInbox(agent.ID); cerr == nil && cnt > 0 {
		_ = o.cfg.Store.ScheduleWakeTimer(fence, agent.ID, "wake", "integrity-recycle:"+agent.ID, "{}", now, now)
	}
	o.notifySessionEnded(agent.ActiveSessionID)
	o.emitLifecyclePhase(agent.ID, PhaseSleeping, "sandbox recycled after integrity failure", store.AgentStateSleeping, "sleeping", "")
	o.notifyOutbox()
}

func (o *Orchestrator) handlePreTurnFailure(fence store.LeaderFence, agent store.Agent, launchErr error) {
	o.handlePreTurnFailureInternal(fence, agent, launchErr, false)
}

func (o *Orchestrator) handlePreTurnPermanentFailure(fence store.LeaderFence, agent store.Agent, launchErr error) {
	o.handlePreTurnFailureInternal(fence, agent, launchErr, true)
}

func (o *Orchestrator) handlePreTurnFailureInternal(fence store.LeaderFence, agent store.Agent, launchErr error, forcePermanent bool) {
	now := o.now()
	if !forcePermanent && errors.Is(launchErr, ErrRemoteReapPending) {
		fmt.Fprintf(os.Stderr, "yoke: agent %s pre-turn deferred (reap_pending): %v\n", agent.ID, launchErr)
		// Optional nit: do not burn MaxRescheduleAttempts while awaiting ProcessPendingRemoteReapsOnce.
		if err := o.cfg.Store.TransitionAgentState(fence, agent.ID, store.AgentStateRescheduling, "", nil, now); err != nil {
			o.checkLeaseLost(err)
			return
		}
		if err := o.cfg.Store.ScheduleWakeTimer(fence, agent.ID, "wake", "reschedule:"+agent.ID, "{}", now.Add(o.cfg.RescheduleBaseDelay), now); err != nil {
			o.checkLeaseLost(err)
		}
		return
	}

	o.mu.Lock()
	existingAR := o.autoRetries[agent.ID]
	isAutoRetryTurn := existingAR != nil && existingAR.inProgress
	if isAutoRetryTurn {
		existingAR.inProgress = false
		existingAR.nextRetryAt = time.Time{}
	}
	o.mu.Unlock()

	cause, permanent := classifyPreTurnError(launchErr)
	if forcePermanent {
		cause = LaunchCausePermanent
		permanent = true
	}
	if !permanent && !isAutoRetryTurn {
		o.mu.Lock()
		o.rescheduleAttempts[agent.ID]++
		attempt := o.rescheduleAttempts[agent.ID]
		var leaseFirstSeen time.Time
		if cause == LaunchCauseLeaseHeld {
			if o.leaseHeldSince == nil {
				o.leaseHeldSince = make(map[string]time.Time)
			}
			leaseFirstSeen = o.leaseHeldSince[agent.ID]
			if leaseFirstSeen.IsZero() {
				leaseFirstSeen = now
				o.leaseHeldSince[agent.ID] = leaseFirstSeen
			}
		} else {
			delete(o.leaseHeldSince, agent.ID)
		}
		o.mu.Unlock()

		if cause == LaunchCauseLeaseHeld {
			leaseWindow := o.cfg.LeaseTTL
			if leaseWindow < o.cfg.RescheduleBaseDelay {
				leaseWindow = o.cfg.RescheduleBaseDelay
			}
			deadline := leaseFirstSeen.Add(leaseWindow)
			if now.Before(deadline) {
				maxStep := max(o.cfg.RescheduleBaseDelay, min(5*time.Second, leaseWindow/3))
				delay := min(maxStep, o.cfg.RescheduleBaseDelay*time.Duration(1<<min(attempt-1, 4)))
				if remaining := deadline.Sub(now); delay > remaining {
					// Clamp the final retry just past the lease TTL deadline so an expiring
					// lease succeeds on the final retry while a continuously-renewed lease
					// fails cleanly once now >= deadline.
					grace := min(50*time.Millisecond, max(time.Millisecond, o.cfg.RescheduleBaseDelay/4))
					delay = remaining + grace
				}
				fmt.Fprintf(os.Stderr, "yoke: agent %s pre-turn lease held (attempt %d, retry in %s, ttl_window=%s): %v\n",
					agent.ID, attempt, delay.Round(time.Millisecond), leaseWindow, launchErr)
				if err := o.cfg.Store.TransitionAgentState(fence, agent.ID, store.AgentStateRescheduling, "", nil, now); err != nil {
					o.checkLeaseLost(err)
					return
				}
				if err := o.cfg.Store.ScheduleWakeTimer(fence, agent.ID, "wake", "reschedule:"+agent.ID, "{}", now.Add(delay), now); err != nil {
					o.checkLeaseLost(err)
				}
				return
			}
			fmt.Fprintf(os.Stderr, "yoke: agent %s pre-turn lease still held past lease TTL (%s, attempts=%d): %v\n",
				agent.ID, leaseWindow, attempt, launchErr)
		} else {
			fmt.Fprintf(os.Stderr, "yoke: agent %s pre-turn failure (attempt %d/%d): %v\n",
				agent.ID, attempt, o.cfg.MaxRescheduleAttempts, launchErr)

			if attempt <= o.cfg.MaxRescheduleAttempts {
				delay := min(5*time.Minute, o.cfg.RescheduleBaseDelay*time.Duration(1<<min(attempt-1, 8)))
				if err := o.cfg.Store.TransitionAgentState(fence, agent.ID, store.AgentStateRescheduling, "", nil, now); err != nil {
					o.checkLeaseLost(err)
					return
				}
				if err := o.cfg.Store.ScheduleWakeTimer(fence, agent.ID, "wake", "reschedule:"+agent.ID, "{}", now.Add(delay), now); err != nil {
					o.checkLeaseLost(err)
				}
				return
			}
		}
	} else if permanent {
		fmt.Fprintf(os.Stderr, "yoke: agent %s permanent pre-turn failure (fail-fast, cause=%s): %v\n", agent.ID, cause, launchErr)
	} else {
		fmt.Fprintf(os.Stderr, "yoke: agent %s auto-retry pre-turn failure (cause=%s): %v\n", agent.ID, cause, launchErr)
	}

	// Terminal pre-turn failure (permanent error or transient retries exhausted):
	// - Permanent errors fail/drain queued inbox items with fail_reason.
	// - Transient retry exhaustion preserves queued inbox items for redelivery on recovery
	//   while cancelling pending wake timers and blocking the agent (launch_failed) so
	//   ReconcileOnce never loops until a new explicit wake or driver recovery arrives.
	o.resetReschedule(agent.ID)

	var promptItems []store.InboxItem
	if permanent {
		o.resetAutoRetry(agent.ID)
		failedItems, ferr := o.cfg.Store.FailAgentQueuedInbox(fence, agent.ID, launchErr.Error(), now)
		if o.checkLeaseLost(ferr) {
			return
		}
		promptItems = failedItems
	} else {
		if cerr := o.cfg.Store.CancelAgentTimers(fence, agent.ID, "wake", now); o.checkLeaseLost(cerr) {
			return
		}
		if cerr := o.cfg.Store.CancelAgentTimers(fence, agent.ID, "batch_flush", now); o.checkLeaseLost(cerr) {
			return
		}
		if queued, qerr := o.cfg.Store.ListAgentInbox(agent.ID, "queued", 64); qerr == nil {
			promptItems = queued
		}
	}
	var promptParts []string
	for _, it := range promptItems {
		if b := strings.TrimSpace(it.Body); b != "" {
			promptParts = append(promptParts, b)
		}
	}
	taskPrompt := strings.Join(promptParts, "\n\n")
	if taskPrompt == "" {
		taskPrompt = "pre-turn launch"
	}

	taskID := "launch_" + uuid.NewString()
	for _, it := range promptItems {
		if tid := strings.TrimSpace(it.TaskID); tid != "" {
			taskID = tid
			break
		}
	}
	if strings.HasPrefix(taskID, "launch_") && agent.FoundingTaskID != "" {
		if ft, terr := o.cfg.Store.GetTask(agent.FoundingTaskID); terr == nil && ft.Status == store.TaskStatusQueued {
			taskID = ft.ID
			if ft.Prompt != "" {
				taskPrompt = ft.Prompt
			}
		}
	}

	driverName := ""
	if env, eerr := o.cfg.Store.GetAgentEnvironment(agent.ID); eerr == nil && env.ID != "" {
		if env.Kind == store.EnvKindRemoteSandbox {
			driverName = strings.TrimSpace(env.DriverName)
		}
		if env.State != "reap_pending" && env.State != "degraded" && env.State != "retired" {
			nextState := env.State
			if env.Kind == store.EnvKindRemoteSandbox && !errors.Is(launchErr, workspace.ErrUntrustedHarnessConfig) {
				nextState = "error"
			}
			if uerr := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, env.SandboxID, env.RemoteRef, nextState, launchErr.Error(), now); o.checkLeaseLost(uerr) {
				return
			}
		}
	}

	prefix := "launch failed after retries: "
	if permanent {
		prefix = "launch failed (permanent): "
	}
	blockedKind := "launch_failed"
	var blockedPayload []byte
	var untrustedErr *workspace.UntrustedHarnessConfigError
	if errors.As(launchErr, &untrustedErr) || errors.Is(launchErr, workspace.ErrUntrustedHarnessConfig) {
		blockedKind = workspace.BlockedKindUntrustedHarnessConfig
		prefix = ""
		var paths, modified []string
		var trustOptIn bool
		if untrustedErr != nil {
			paths = untrustedErr.Paths
			modified = untrustedErr.ModifiedPaths
			trustOptIn = untrustedErr.TrustOptIn
		}
		blockedPayload, _ = json.Marshal(map[string]any{
			"kind":           blockedKind,
			"permanent":      true,
			"cause":          cause,
			"agent_id":       agent.ID,
			"task_id":        taskID,
			"paths":          paths,
			"modified_paths": modified,
			"trust_opt_in":   trustOptIn,
			"error":          launchErr.Error(),
		})
		_, _ = o.cfg.Store.RecordAgentEvent(agent.ID, workspace.EventTypeUntrustedHarnessConfigBlocked, launchErr.Error(), now)
		if o.cfg.EventSink != nil {
			o.cfg.EventSink.EmitEvent(adapter.Event{
				SchemaVersion: adapter.SchemaVersionC6,
				Timestamp:     now,
				Layer:         adapter.LayerHarness,
				Type:          workspace.EventTypeUntrustedHarnessConfigBlocked,
				AgentID:       agent.ID,
				TaskID:        taskID,
				SessionID:     agent.ActiveSessionID,
				Harness:       agent.Harness,
				Trusted:       true,
				Payload: map[string]any{
					"paths":          paths,
					"modified_paths": modified,
					"trust_opt_in":   trustOptIn,
					"error":          launchErr.Error(),
				},
			})
		}
	} else if errors.Is(launchErr, agy.ErrAgyVersionUnsupported) {
		blockedKind = LaunchCauseAgyVersionUnsupported
		prefix = ""
		blockedPayload, _ = json.Marshal(map[string]any{
			"kind":      blockedKind,
			"permanent": true,
			"cause":     cause,
			"driver":    driverName,
			"agent_id":  agent.ID,
			"task_id":   taskID,
			"error":     launchErr.Error(),
		})
	} else {
		blockedPayload, _ = json.Marshal(launchFailedPayload{
			Kind:      "launch_failed",
			Permanent: permanent,
			Cause:     cause,
			Driver:    driverName,
			AgentID:   agent.ID,
			TaskID:    taskID,
			Error:     launchErr.Error(),
		})
	}
	capped, _ := adapter.CapReport(prefix+launchErr.Error(), o.cfg.ReportCapBytes)
	outboxItems := o.buildTurnOutbox(agent, taskID, agent.ActiveSessionID, "failed", capped, true)
	if err := o.cfg.Store.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID:            agent.ID,
		State:              store.AgentStateSleeping,
		Blocked:            true,
		BlockedKind:        blockedKind,
		BlockedPayloadJSON: string(blockedPayload),
		BlockedAt:          now,
		OutboxItems:        outboxItems,
		Task: &store.Task{
			ID:          taskID,
			AgentID:     agent.ID,
			SessionID:   agent.ActiveSessionID,
			Prompt:      taskPrompt,
			Status:      store.TaskStatusFailed,
			Outcome:     "failed",
			Report:      capped,
			CompletedAt: now.Format(tsLayout),
		},
	}, now); err != nil {
		o.checkLeaseLost(err)
		return
	}
	if !permanent && driverName != "" {
		o.markRemoteDriverUnavailableByName(driverName, launchErr.Error())
		o.mu.Lock()
		st := o.autoRetries[agent.ID]
		if st == nil {
			st = &agentAutoRetryState{maxAttempts: o.autoRetryMaxAttempts()}
			o.autoRetries[agent.ID] = st
		}
		st.maxAttempts = o.autoRetryMaxAttempts()
		st.cause = cause
		st.driverName = driverName
		st.nextRetryAt = time.Time{}
		st.inProgress = false
		o.mu.Unlock()
	}
	o.notifySessionEnded(agent.ActiveSessionID)
	o.emitLifecyclePhase(agent.ID, PhaseError, launchErr.Error(), store.AgentStateSleeping, "error", "")
	o.notifyOutbox()
}

func (o *Orchestrator) buildTurnOutbox(agent store.Agent, taskID, sessionID, outcomeLabel, cappedReport string, failed bool) []store.OutboxItem {
	scrubbedReport := redact.ScrubLogSecrets(cappedReport)
	var items []store.OutboxItem
	if parentID, err := o.cfg.Store.GetAgentParentID(agent.ID); err == nil && parentID != "" {
		payload, _ := json.Marshal(ParentReportPayload{
			ParentID: parentID, AgentID: agent.ID, TaskID: taskID, Outcome: outcomeLabel, Report: scrubbedReport,
		})
		items = append(items, store.OutboxItem{
			Kind: "parent_report", DedupeKey: "report:" + agent.ID + ":" + taskID, PayloadJSON: string(payload),
		})
	}
	if failed {
		payload, _ := json.Marshal(map[string]any{
			"kind": "turn_failed", "agent_id": agent.ID, "task_id": taskID, "outcome": outcomeLabel, "report": scrubbedReport,
		})
		items = append(items, store.OutboxItem{
			Kind: "blocked_notice", DedupeKey: "failed:" + agent.ID + ":" + taskID, PayloadJSON: string(payload),
		})
	}
	if o.cfg.Tracker != nil && o.cfg.Tracker.Name() != "none" {
		evPayload, _ := json.Marshal(tracker.DomainEvent{
			Type: "task." + outcomeLabel, AgentID: agent.ID, TaskID: taskID,
			SessionID: sessionID, Outcome: outcomeLabel, Report: scrubbedReport,
		})
		items = append(items, store.OutboxItem{
			Kind: "tracker_event", DedupeKey: "tracker:" + agent.ID + ":" + taskID, PayloadJSON: string(evPayload),
		})
	}
	return items
}

// ProcessOutboxOnce dispatches pending outbox rows with exponential backoff under the leader fence.
func (o *Orchestrator) ProcessOutboxOnce(ctx context.Context) (int, error) {
	fence, ok := o.leader.Fence()
	if !ok {
		return 0, nil
	}
	pending, err := o.cfg.Store.ClaimPendingOutbox(fence, 32, o.now())
	if err != nil {
		o.checkLeaseLost(err)
		return 0, err
	}

	sent := 0
	for _, it := range pending {
		derr := o.dispatcher.Dispatch(ctx, it)
		curFence, stillLeader := o.leader.Fence()
		if !stillLeader {
			return sent, store.ErrLeaseLost
		}
		stepNow := o.now()
		if derr == nil {
			if merr := o.cfg.Store.MarkOutboxSent(curFence, it.ID, stepNow); merr != nil {
				o.checkLeaseLost(merr)
				return sent, merr
			}
			sent++
			continue
		}
		backoff := min(o.cfg.OutboxMaxBackoff, o.cfg.OutboxBaseBackoff*time.Duration(1<<min(it.Attempts, 10)))
		if rerr := o.cfg.Store.RescheduleOutboxRetry(curFence, it.ID, stepNow.Add(backoff), derr.Error(), stepNow); rerr != nil {
			o.checkLeaseLost(rerr)
			return sent, rerr
		}
	}
	return sent, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func (o *Orchestrator) idleGraceFor(role string) time.Duration {
	if TierForRole(role) >= TierOwner {
		return o.cfg.OwnerIdleWarmGrace
	}
	return o.cfg.WorkerIdleWarmGrace
}

func (o *Orchestrator) isInFlight(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.inFlight[id]
	return ok
}
func (o *Orchestrator) isCreatingRemote(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.creatingRemote[id]
	return ok
}
func (o *Orchestrator) clearInFlight(id string) { o.mu.Lock(); delete(o.inFlight, id); o.mu.Unlock() }
func (o *Orchestrator) markInterrupted(id string) {
	o.mu.Lock()
	o.interruptedAgents[id] = struct{}{}
	o.mu.Unlock()
}

func (o *Orchestrator) consumeInterrupted(id string) bool {
	o.mu.Lock()
	_, ok := o.interruptedAgents[id]
	delete(o.interruptedAgents, id)
	o.mu.Unlock()
	return ok
}

func (o *Orchestrator) isAwake(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.awake[id]
	return ok
}
func (o *Orchestrator) resetReschedule(id string) {
	o.mu.Lock()
	delete(o.rescheduleAttempts, id)
	delete(o.leaseHeldSince, id)
	o.mu.Unlock()
}

func (o *Orchestrator) daemonHeadlessHolderID(fence store.LeaderFence, agentID string) string {
	return store.FormatDaemonHeadlessHolderID(fence, agentID, uuid.NewString())
}

func (o *Orchestrator) liveInProcessAgentIDs() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	seen := make(map[string]bool, len(o.inFlight)+len(o.awake))
	for id := range o.inFlight {
		seen[id] = true
	}
	for id := range o.awake {
		seen[id] = true
	}
	for id := range o.held {
		seen[id] = true
	}
	for id := range o.rewinding {
		seen[id] = true
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	return out
}
func (o *Orchestrator) isRewinding(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.rewinding[strings.TrimSpace(id)]
	return ok
}

// tryReserveRewind atomically verifies no turn, remote-create, exec, shell, hold, or
// concurrent rewind is active for id and sets o.rewinding[id] under o.mu (S1).
func (o *Orchestrator) tryReserveRewind(id string) error {
	aid := strings.TrimSpace(id)
	o.mu.Lock()
	defer o.mu.Unlock()
	_, inFlight := o.inFlight[aid]
	_, creating := o.creatingRemote[aid]
	_, held := o.held[aid]
	_, rw := o.rewinding[aid]
	activeExecs := o.activeExecs[aid]
	activeShells := len(o.activeShells[aid])
	if held {
		return fmt.Errorf("agent %q is held: %w", aid, store.ErrAgentHeld)
	}
	if inFlight || creating || rw || activeExecs > 0 || activeShells > 0 {
		return fmt.Errorf(
			"agent %q has active work (in_flight=%v creating=%v rewinding=%v execs=%d shells=%d): %w",
			aid, inFlight, creating, rw, activeExecs, activeShells, ErrRewindActive,
		)
	}
	if !o.testMutantS1SkipRewindReservation {
		if o.rewinding == nil {
			o.rewinding = make(map[string]struct{})
		}
		o.rewinding[aid] = struct{}{}
	}
	return nil
}

// releaseRewind clears the S1 rewind reservation and pokes the reconciler so any inbox
// items queued during the rewind run immediately on the new session/workspace state.
func (o *Orchestrator) releaseRewind(id string) {
	aid := strings.TrimSpace(id)
	o.mu.Lock()
	delete(o.rewinding, aid)
	o.mu.Unlock()
	o.Notify()
}

func (o *Orchestrator) markInFlight(id string) bool {
	now := o.now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, exists := o.inFlight[id]; exists {
		return false
	}
	if _, held := o.held[id]; held {
		return false
	}
	if _, rw := o.rewinding[id]; rw {
		return false
	}
	if o.hasActiveHoldIntentLocked(id, now) {
		return false
	}
	o.inFlight[id] = struct{}{}
	return true
}

type defaultOutboxDispatcher struct{ orch *Orchestrator }

func (d *defaultOutboxDispatcher) Dispatch(ctx context.Context, item store.OutboxItem) error {
	switch item.Kind {
	case "parent_report":
		var p ParentReportPayload
		if err := json.Unmarshal([]byte(item.PayloadJSON), &p); err != nil {
			return fmt.Errorf("decode parent_report: %w", err)
		}
		capped, _ := adapter.CapReport(redact.ScrubLogSecrets(p.Report), d.orch.cfg.ReportCapBytes)
		body, _ := adapter.CapReport(fmt.Sprintf("[WORKER %s: %s] %s", strings.ToUpper(p.Outcome), p.AgentID, capped), d.orch.cfg.ReportCapBytes)
		if _, err := d.orch.cfg.Store.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
			AgentID: p.ParentID, SenderID: p.AgentID, Mode: "report", Urgency: "batch",
			IdempotencyKey: item.DedupeKey, Body: body,
			BatchWindow: d.orch.cfg.ParentReportBatchWindow, BatchQuorum: d.orch.cfg.ParentReportBatchQuorum,
		}, d.orch.now()); err != nil {
			return err
		}
		if d.orch.cfg.OnParentInboxEnqueued != nil {
			d.orch.cfg.OnParentInboxEnqueued(p.ParentID)
		}
		d.orch.Notify()
		return nil

	case "tracker_event":
		var ev tracker.DomainEvent
		if err := json.Unmarshal([]byte(item.PayloadJSON), &ev); err != nil {
			return fmt.Errorf("decode tracker_event: %w", err)
		}
		return d.orch.cfg.Tracker.OnEvent(ctx, ev)

	case "blocked_notice":
		if d.orch.cfg.OnBlockedNotice != nil {
			return d.orch.cfg.OnBlockedNotice(ctx, json.RawMessage(item.PayloadJSON))
		}
		return nil

	default:
		return fmt.Errorf("unknown outbox kind %q", item.Kind)
	}
}
