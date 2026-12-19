package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// Sleep policy controller (sleep tiers plan, P6): the ladder idle -> hot -> cold,
// the per-placement hot RAM cap with LRU demotion, and provider-initiated
// demotion notifications. With [sandbox.sleep].tiers empty nothing in this file
// runs. Every action takes the per-agent lock the wake path uses (agentReconcileLock)
// and the leader fence; the recorded environment, never an in-memory counter,
// is the authority, and every store write re-checks it inside its transaction.
//
// Demotion is never assumed instant (rule R5): a demotion marks the environment
// in_progress without touching its tier or active generation, runs its RPC off
// the scheduler loop with its own bound and expected_filesystem_generation_id,
// and only the commit mints the new generation. A wake that arrives meanwhile
// proceeds against the old generation; the driver refuses a late demotion whose
// expected_filesystem_generation_id no longer matches (STATE_LOST), and on a
// superseded commit yoke also polls status to route any misbehaving driver's
// suspended-while-running sandbox to recovery. Every in_progress marker carries
// a lease (demote_timeout + grace); expired markers are reclaimed via
// sandbox.status on leader acquire, on each tick, and before starting a new
// demotion.
//
// LRU ordering note: the cap evicts by environments.suspended_at (oldest first,
// pinned-hot last). Agent rows do not persist a separate last_active_at column;
// suspended_at is the durable timestamp when the sandbox stopped running (equal
// to last_active_at + idle_warm_grace under uniform grace settings).

const (
	// EventTypeRemoteSleepDemotion is the trusted event for every demotion
	// decision: started, committed, superseded, failed, timed_out, ignored.
	EventTypeRemoteSleepDemotion = "remote.sleep_demotion"

	// Reasons for a yoke-initiated demotion (a provider supplies its own:
	// memory_pressure or node_drain).
	DemotionReasonPolicy = "policy"
	DemotionReasonHotCap = "hot_cap"

	sleepDemotionLeaseGraceMin    = 50 * time.Millisecond
	sleepDemotionLeaseGraceMax    = 30 * time.Second
	sleepDemotionDefaultLeaseBase = 5 * time.Minute

	sleepNoticeLockTimeout     = 10 * time.Second
	sleepRetireCancelWaitBound = 5 * time.Second
)

// Why a demotion or notification was not applied.
const (
	ignoreNotSuspended  = "not_suspended"
	ignoreStaleGen      = "stale_generation"
	ignoreTierNotLower  = "tier_not_lower"
	ignoreInvalidTier   = "invalid_tier"
	ignoreNoGeneration  = "no_generation"
	ignoreNoDemotion    = "no_demotion"
	ignoreUnknownSbx    = "unknown_sandbox"
	ignoreRaceLost      = "superseded_by_wake"
	ignoreAlreadyMarked = "already_demoting"
)

type sleepPolicyState struct {
	mu           sync.Mutex
	runs         map[string]*sleepDemotionRun // agent ID -> demotion or reclaim in flight
	cooldown     map[string]time.Time         // agent ID -> no new demotion before
	noticeQueues map[string]*sleepNoticeQueue // driver:sandbox -> per-sandbox FIFO notice queue
	leaseCtx     context.Context              // scoped to the current leader lease
	leaseCancel  context.CancelFunc
	loggedCold   map[string]string // agent ID -> last logged "source:duration"
	wg           sync.WaitGroup

	// Test hooks (nil in production).
	rpc               func(ctx context.Context, entry *remoteDriverEntry, sandboxID, target, expectedGen string) (sandboxdriver.SuspendSandboxResp, error)
	pollStatus        func(ctx context.Context, entry *remoteDriverEntry, sandboxID string) (remote.StateEvent, error)
	onSetMark         func(agentID, envID, gen string)
	logf              func(format string, args ...any)
	noticeLockTimeout time.Duration
	retireWaitBound   time.Duration
}

type sleepDemotionRun struct {
	cancel context.CancelFunc
	done   chan struct{}
}

type sleepNoticeQueue struct {
	items []sleepNotice
}

type sleepNotice struct {
	entry *remoteDriverEntry
	ev    remote.StateEvent
}

type sleepPins struct{ min, max string }

// ---------------------------------------------------------------------------
// Pure policy
// ---------------------------------------------------------------------------

// ladderDueTarget reports the tier the ladder wants a sandbox demoted to now.
// Only hot demotes by timer, only after coldAfter in the tier, and never below a
// min_sleep_tier pin.
func ladderDueTarget(tier string, enteredAt, now time.Time, coldAfter time.Duration, pins sleepPins) (string, bool) {
	if tier != sandboxdriver.SleepTierHot || coldAfter <= 0 || enteredAt.IsZero() {
		return "", false
	}
	if pins.min == sandboxdriver.SleepTierHot {
		return "", false
	}
	if now.Sub(enteredAt) < coldAfter {
		return "", false
	}
	return sandboxdriver.SleepTierCold, true
}

// chooseEntryTier picks the tier an idle sandbox enters: the highest effective
// tier not above the agent's max_sleep_tier pin; hot only when it is usable (a
// cap is enforceable for the driver).
func chooseEntryTier(effective []string, pins sleepPins, hotUsable bool) string {
	best := ""
	for _, t := range effective {
		if t == sandboxdriver.SleepTierHot && !hotUsable {
			continue
		}
		if pins.max != "" && sandboxdriver.SleepTierRank(t) > sandboxdriver.SleepTierRank(pins.max) {
			continue
		}
		if sandboxdriver.SleepTierRank(t) > sandboxdriver.SleepTierRank(best) {
			best = t
		}
	}
	return best
}

type hotCap struct {
	count         int
	bytes         int64
	bytesEnforced bool
}

func (c hotCap) any() bool { return c.count > 0 || (c.bytesEnforced && c.bytes > 0) }

type hotUse struct {
	n     int
	bytes int64
}

func (c hotCap) fits(u hotUse) bool {
	if c.count > 0 && u.n > c.count {
		return false
	}
	if c.bytesEnforced && c.bytes > 0 && u.bytes > c.bytes {
		return false
	}
	return true
}

type capCandidate struct {
	agentID   string
	env       store.Environment
	pinned    bool // min_sleep_tier = hot: evicted last
	demoting  bool // an unexpired demotion is in progress (still counted until commit)
	suspended string
}

// pickCapVictims chooses which hot sandboxes to demote so use fits under cap, in
// LRU order (oldest suspended_at first, pinned-hot last). Sandboxes with an
// unexpired demotion in progress are still counted at their old tier (R5) but
// are assumed to leave, so they are never chosen twice. ok is false when even
// demoting every candidate would not fit (the newcomer alone exceeds the cap).
func pickCapVictims(c hotCap, use hotUse, cands []capCandidate, sorted bool) (victims []capCandidate, ok bool) {
	cs := append([]capCandidate(nil), cands...)
	if sorted {
		sort.SliceStable(cs, func(i, j int) bool {
			if cs[i].pinned != cs[j].pinned {
				return !cs[i].pinned
			}
			if cs[i].suspended != cs[j].suspended {
				return cs[i].suspended < cs[j].suspended
			}
			return cs[i].env.ID < cs[j].env.ID
		})
	}
	for _, cd := range cs {
		if cd.demoting {
			use.n--
			use.bytes -= cd.env.HeldMemoryBytes
		}
	}
	for _, cd := range cs {
		if c.fits(use) {
			return victims, true
		}
		if cd.demoting {
			continue
		}
		victims = append(victims, cd)
		use.n--
		use.bytes -= cd.env.HeldMemoryBytes
	}
	return victims, c.fits(use)
}

// noticeAction is what classifySleepNotice decides for a provider notification.
type noticeAction int

const (
	noticeIgnore noticeAction = iota
	noticeInProgress
	noticeCommit
)

// classifySleepNotice applies fence rule G6 to a provider sandbox.state demotion
// notification, as a pure function of the recorded environment and its active
// generation. A notification is applied only when the environment is still
// suspended with an active generation, its tier is strictly lower than the
// recorded tier, and its generation is present (matching the active generation
// for in_progress, and different from the active generation for commit);
// whether the generation was ever seen before (G1) is enforced again inside the
// store transaction. Everything else is ignored with a reason.
func classifySleepNotice(env store.Environment, active store.SleepGeneration, hasActive bool, ev remote.StateEvent) (noticeAction, string) {
	if !hasActive || env.State != "suspended" || env.SleepTier == "" || active.GenerationID == "" {
		return noticeIgnore, ignoreNotSuspended
	}
	if ev.SleepTier != "" && !sandboxdriver.IsValidSleepTier(ev.SleepTier) {
		return noticeIgnore, ignoreInvalidTier
	}
	switch {
	case ev.DemotionState == sandboxdriver.DemotionStateInProgress:
		target := ev.DemotionTargetTier
		if !sandboxdriver.IsValidSleepTier(target) || sandboxdriver.SleepTierRank(target) >= sandboxdriver.SleepTierRank(env.SleepTier) {
			return noticeIgnore, ignoreTierNotLower
		}
		if strings.TrimSpace(ev.FilesystemGenerationID) == "" {
			return noticeIgnore, ignoreNoGeneration
		}
		if ev.FilesystemGenerationID != active.GenerationID {
			return noticeIgnore, ignoreStaleGen
		}
		return noticeInProgress, ""
	case ev.DemotionState == sandboxdriver.DemotionStateCommitted,
		ev.DemotionState == "" && ev.Reason != "" && ev.SleepTier != "":
		if strings.TrimSpace(ev.FilesystemGenerationID) == "" {
			return noticeIgnore, ignoreNoGeneration
		}
		if ev.FilesystemGenerationID == active.GenerationID {
			return noticeIgnore, ignoreStaleGen
		}
		if !sandboxdriver.IsValidSleepTier(ev.SleepTier) {
			return noticeIgnore, ignoreInvalidTier
		}
		if sandboxdriver.SleepTierRank(ev.SleepTier) >= sandboxdriver.SleepTierRank(env.SleepTier) {
			return noticeIgnore, ignoreTierNotLower
		}
		return noticeCommit, ""
	default:
		return noticeIgnore, ignoreNoDemotion
	}
}

// ---------------------------------------------------------------------------
// Controller inputs & lease lifecycle
// ---------------------------------------------------------------------------

// sleepPinsFor returns an agent's sleep tier pins and effective cold_after.
// Only the explicit per-agent execution.sleep.cold_after overrides
// [sandbox.sleep].cold_after; built-in presets' execution.lifecycle.sleep_to_hibernate
// is never reused here. The effective cold_after is logged once per agent (and
// whenever it changes).
func (o *Orchestrator) sleepPinsFor(agt store.Agent) (sleepPins, time.Duration) {
	ex := o.executionSpecFor(agt)
	lc := ex.Lifecycle
	pins := sleepPins{min: strings.TrimSpace(lc.MinSleepTier), max: strings.TrimSpace(lc.MaxSleepTier)}
	coldAfter := o.cfg.SleepColdAfter
	source := "global"
	if v := strings.TrimSpace(ex.Sleep.ColdAfter); v != "" && v != "0" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			coldAfter = d
			source = "spec"
		}
	}
	o.logEffectiveColdAfter(agt.ID, coldAfter, source)
	return pins, coldAfter
}

func (o *Orchestrator) logEffectiveColdAfter(agentID string, coldAfter time.Duration, source string) {
	if agentID == "" {
		return
	}
	key := fmt.Sprintf("%s:%s", source, coldAfter)
	ps := &o.sleepPolicy
	ps.mu.Lock()
	if ps.loggedCold == nil {
		ps.loggedCold = map[string]string{}
	}
	if ps.loggedCold[agentID] == key {
		ps.mu.Unlock()
		return
	}
	ps.loggedCold[agentID] = key
	logf := ps.logf
	ps.mu.Unlock()
	if logf != nil {
		logf("yoke: sleep ladder effective cold_after for agent %s: %s (source=%s)\n", agentID, coldAfter, source)
	} else {
		fmt.Fprintf(os.Stderr, "yoke: sleep ladder effective cold_after for agent %s: %s (source=%s)\n", agentID, coldAfter, source)
	}
}

// sleepDemotionLease returns the lease duration for an in_progress marker:
// demote_timeout + grace (grace clamped to [50ms, 30s]). When demote_timeout is
// unset (provider-only notifications), a bounded fallback lease still prevents
// an abandoned provider in_progress marker from sticking forever.
func (o *Orchestrator) sleepDemotionLease() time.Duration {
	base := o.cfg.SleepDemoteTimeout
	if base <= 0 {
		base = sleepDemotionDefaultLeaseBase
	}
	grace := base / 4
	if grace < sleepDemotionLeaseGraceMin {
		grace = sleepDemotionLeaseGraceMin
	}
	if grace > sleepDemotionLeaseGraceMax {
		grace = sleepDemotionLeaseGraceMax
	}
	return base + grace
}

// sleepHotCapFor returns the hot cap enforceable for the driver: the byte cap
// only when the driver reports both held cost and placement, the count cap always.
func (o *Orchestrator) sleepHotCapFor(entry *remoteDriverEntry) (hotCap, bool) {
	placement, heldCost := false, false
	if entry != nil && entry.cfg.Provider != nil {
		placement, heldCost, _, _ = entry.cfg.Provider.SleepReports()
	}
	return hotCap{
		count:         o.cfg.SleepHotMaxCount,
		bytes:         o.cfg.SleepHotMaxBytes,
		bytesEnforced: placement && heldCost && o.cfg.SleepHotMaxBytes > 0,
	}, placement
}

// sleepHotUsable reports whether hot may be entered on the driver: with a cap
// configured, at least one cap must be enforceable (a byte cap alone is useless
// against a driver that does not report held cost: fail closed, never unbounded).
func (o *Orchestrator) sleepHotUsable(entry *remoteDriverEntry) bool {
	c, _ := o.sleepHotCapFor(entry)
	if o.cfg.SleepHotMaxCount == 0 && o.cfg.SleepHotMaxBytes == 0 {
		return true // no cap configured at all (directly built Config only)
	}
	return c.any()
}

// sleepDemoteEnabled reports whether this daemon may send a demotion to the
// driver: cold is usable, the driver advertises both demote_without_resume and
// demotion_fence (so pre-fence drivers that ignore unknown fields cannot
// suspend a woken sandbox), and a demotion bound is configured (no default is
// invented).
func (o *Orchestrator) sleepDemoteEnabled(entry *remoteDriverEntry) bool {
	if entry == nil || entry.cfg.Provider == nil || o.cfg.SleepDemoteTimeout <= 0 {
		return false
	}
	_, _, demote, fence := entry.cfg.Provider.SleepReports()
	if !demote || !fence {
		return false
	}
	for _, t := range o.sleepWakeTiers(entry) {
		if t == sandboxdriver.SleepTierCold {
			return true
		}
	}
	return false
}

// sleepEntryTier is the tier an idle sandbox enters for the agent: the effective
// ladder clamped by the agent's spec pins.
func (o *Orchestrator) sleepEntryTier(agt store.Agent, entry *remoteDriverEntry) string {
	if entry == nil || entry.cfg.Provider == nil || len(o.cfg.SleepTiers) == 0 {
		return ""
	}
	pins, _ := o.sleepPinsFor(agt)
	return chooseEntryTier(o.sleepWakeTiers(entry), pins, o.sleepHotUsable(entry))
}

func (o *Orchestrator) sleepLowerTier(entry *remoteDriverEntry, below string) string {
	best := ""
	for _, t := range o.sleepWakeTiers(entry) {
		r := sandboxdriver.SleepTierRank(t)
		if r < sandboxdriver.SleepTierRank(below) && r > sandboxdriver.SleepTierRank(best) {
			best = t
		}
	}
	return best
}

func (o *Orchestrator) isRetiring(agentID string) bool {
	o.mu.Lock()
	n := o.retiringAgents[strings.TrimSpace(agentID)]
	o.mu.Unlock()
	return n > 0
}

// sleepPolicyOnAcquire creates a fresh context scoped to the newly acquired
// leader lease.
func (o *Orchestrator) sleepPolicyOnAcquire() {
	o.mu.Lock()
	parent := o.ctx
	o.mu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	ps := &o.sleepPolicy
	ps.mu.Lock()
	prev := ps.leaseCancel
	ps.leaseCtx = ctx
	ps.leaseCancel = cancel
	ps.mu.Unlock()
	if prev != nil {
		prev()
	}
}

// sleepPolicyOnLose cancels the lease-scoped context and every in-flight
// demotion or reclaim run immediately upon leader lease loss or daemon stop.
// The cancelled leaseCtx is retained (until the next sleepPolicyOnAcquire) so
// any racing start sees an already-cancelled context rather than falling back
// to context.Background.
func (o *Orchestrator) sleepPolicyOnLose() {
	ps := &o.sleepPolicy
	ps.mu.Lock()
	cancel := ps.leaseCancel
	ps.leaseCancel = nil
	for _, r := range ps.runs {
		r.cancel()
	}
	ps.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (o *Orchestrator) sleepPolicyFallbackContext() context.Context {
	o.mu.Lock()
	c := o.leaderCtx
	o.mu.Unlock()
	if c != nil {
		return c
	}
	return context.Background()
}

// sleepPolicyContextLocked returns the lease-scoped context while ps.mu is
// held, falling back to fallback (pre-read outside ps.mu to avoid nesting o.mu).
func (o *Orchestrator) sleepPolicyContextLocked(fallback context.Context) context.Context {
	if o.sleepPolicy.leaseCtx != nil {
		return o.sleepPolicy.leaseCtx
	}
	if fallback != nil {
		return fallback
	}
	return context.Background()
}

func (o *Orchestrator) sleepPolicyContext() context.Context {
	ps := &o.sleepPolicy
	ps.mu.Lock()
	c := ps.leaseCtx
	ps.mu.Unlock()
	if c != nil {
		return c
	}
	return o.sleepPolicyFallbackContext()
}

func (o *Orchestrator) canPollSleepStatus(entry *remoteDriverEntry) bool {
	if o.sleepPolicy.pollStatus != nil {
		return true
	}
	return entry != nil && entry.cfg.Provider != nil
}

func (o *Orchestrator) pollSleepStatus(ctx context.Context, entry *remoteDriverEntry, sandboxID string) (remote.StateEvent, error) {
	if o.sleepPolicy.pollStatus != nil {
		return o.sleepPolicy.pollStatus(ctx, entry, sandboxID)
	}
	if entry == nil || entry.cfg.Provider == nil {
		return remote.StateEvent{}, errors.New("no remote provider for status poll")
	}
	return entry.cfg.Provider.PollStatus(ctx, sandboxID)
}

func parseSleepTime(raw string) time.Time {
	t, _ := parseHoldTime(raw)
	return t
}

func (o *Orchestrator) emitDemotionEvent(agentID, status string, payload map[string]any) {
	agt, err := o.cfg.Store.GetAgent(agentID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "yoke: sleep demotion %s for agent %s: %v\n", status, agentID, payload)
		return
	}
	payload["status"] = status
	o.emitSleepEvent(EventTypeRemoteSleepDemotion, agt, payload)
}

// ---------------------------------------------------------------------------
// Tick, expired-marker reclaim, and the hot cap
// ---------------------------------------------------------------------------

// sleepPolicyTick runs on every leader reconcile tick (the 5 s scheduler loop):
// it reclaims expired in_progress markers and starts due ladder demotions and
// cap evictions, each off the loop.
func (o *Orchestrator) sleepPolicyTick(fence store.LeaderFence, now time.Time) {
	if len(o.cfg.SleepTiers) == 0 {
		return
	}
	list, err := o.cfg.Store.ListSleepingEnvironments()
	if err != nil {
		o.checkLeaseLost(err)
		return
	}
	lease := o.sleepDemotionLease()
	for _, se := range list {
		if se.Env.DemotionExpired(now, lease) {
			o.startSleepDemotionReclaim(fence, se.AgentID, se.Env)
		}
	}
	for _, se := range list {
		env := se.Env
		if env.SleepTier != sandboxdriver.SleepTierHot || env.DemotingAt(now, lease) {
			continue
		}
		entry := o.remoteDrivers[strings.TrimSpace(env.DriverName)]
		if !o.sleepDemoteEnabled(entry) {
			continue // leave the sandbox until its next wake (proposal 3.4)
		}
		agt, aerr := o.cfg.Store.GetAgent(se.AgentID)
		if aerr != nil {
			continue
		}
		pins, coldAfter := o.sleepPinsFor(agt)
		target, due := ladderDueTarget(env.SleepTier, parseSleepTime(env.TierEnteredAt), now, coldAfter, pins)
		if !due {
			continue
		}
		o.startSleepDemotion(fence, se.AgentID, env, target, DemotionReasonPolicy)
	}
	o.sleepHotCapPass(fence, list, now)
}

// reclaimExpiredSleepDemotions synchronously polls status for every expired
// in_progress marker on leader acquire (bounded by ctx), adopting any committed
// lower-tier generation through G6 or clearing the stale marker. Agents with a
// live demotion or reclaim run (or marked retiring) are skipped, matching
// startSleepDemotionReclaim on the tick path.
func (o *Orchestrator) reclaimExpiredSleepDemotions(ctx context.Context, fence store.LeaderFence, now time.Time) {
	if len(o.cfg.SleepTiers) == 0 {
		return
	}
	list, err := o.cfg.Store.ListSleepingEnvironments()
	if err != nil {
		o.checkLeaseLost(err)
		return
	}
	lease := o.sleepDemotionLease()
	ps := &o.sleepPolicy
	for _, se := range list {
		if ctx.Err() != nil {
			return
		}
		if !se.Env.DemotionExpired(now, lease) || o.isRetiring(se.AgentID) {
			continue
		}
		ps.mu.Lock()
		if ps.runs[se.AgentID] != nil {
			ps.mu.Unlock()
			continue
		}
		if ps.runs == nil {
			ps.runs = map[string]*sleepDemotionRun{}
		}
		rctx, rcancel := context.WithCancel(ctx)
		run := &sleepDemotionRun{cancel: rcancel, done: make(chan struct{})}
		ps.runs[se.AgentID] = run
		ps.mu.Unlock()

		o.reclaimExpiredSleepDemotion(rctx, fence, se.AgentID, se.Env.ID, se.Env.DemotionGenerationID, se.Env.DemotionInProgressReason)

		ps.mu.Lock()
		if ps.runs[se.AgentID] == run {
			delete(ps.runs, se.AgentID)
		}
		ps.mu.Unlock()
		rcancel()
		close(run.done)
	}
}

func (o *Orchestrator) startSleepDemotionReclaim(fence store.LeaderFence, agentID string, env store.Environment) <-chan struct{} {
	if o.isRetiring(agentID) {
		return closedSleepChan
	}
	fallback := o.sleepPolicyFallbackContext()
	ps := &o.sleepPolicy
	ps.mu.Lock()
	if r := ps.runs[agentID]; r != nil {
		ps.mu.Unlock()
		return r.done
	}
	if ps.runs == nil {
		ps.runs = map[string]*sleepDemotionRun{}
	}
	ctx, cancel := context.WithCancel(o.sleepPolicyContextLocked(fallback))
	run := &sleepDemotionRun{cancel: cancel, done: make(chan struct{})}
	ps.runs[agentID] = run
	ps.wg.Add(1)
	ps.mu.Unlock()
	envID := env.ID
	gen := env.DemotionGenerationID
	reason := env.DemotionInProgressReason
	go func() {
		defer func() {
			ps.mu.Lock()
			if ps.runs[agentID] == run {
				delete(ps.runs, agentID)
			}
			ps.mu.Unlock()
			cancel()
			close(run.done)
			ps.wg.Done()
		}()
		o.reclaimExpiredSleepDemotion(ctx, fence, agentID, envID, gen, reason)
	}()
	return run.done
}

// reclaimExpiredSleepDemotion polls sandbox.status outside the agent lock, then
// under the lock either adopts a committed lower-tier generation (G6), refreshes
// an in_progress demotion for the same generation (stamped with yoke's time),
// or clears the expired marker.
func (o *Orchestrator) reclaimExpiredSleepDemotion(ctx context.Context, fence store.LeaderFence, agentID, envID, gen, fallbackReason string) {
	env, eerr := o.cfg.Store.GetAgentEnvironment(agentID)
	if eerr != nil || env.ID != envID || !env.DemotionExpired(o.now(), o.sleepDemotionLease()) || env.DemotionGenerationID != gen {
		return
	}
	entry := o.remoteDrivers[strings.TrimSpace(env.DriverName)]
	var ev remote.StateEvent
	var perr error
	polled := false
	if o.canPollSleepStatus(entry) && strings.TrimSpace(env.SandboxID) != "" {
		polled = true
		pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
		ev, perr = o.pollSleepStatus(pctx, entry, env.SandboxID)
		pcancel()
	}
	agentMu := o.agentReconcileLock(agentID)
	lctx, lcancel := context.WithTimeout(ctx, 5*time.Second)
	lerr := agentMu.LockContext(lctx)
	lcancel()
	if lerr != nil {
		return
	}
	defer agentMu.Unlock()

	env, eerr = o.cfg.Store.GetAgentEnvironment(agentID)
	if eerr != nil || env.ID != envID || !env.DemotionExpired(o.now(), o.sleepDemotionLease()) || env.DemotionGenerationID != gen {
		return
	}
	if polled && perr == nil {
		res := o.applyPolledDemotionStatusLocked(fence, entry, agentID, gen, firstNonEmpty(env.DemotionInProgressReason, fallbackReason, DemotionReasonPolicy), ev)
		if res == polledCommitted || res == polledRefreshed {
			return
		}
	}
	if cerr := o.cfg.Store.ClearSleepDemotionFenced(fence, env.ID, gen, o.now()); cerr != nil {
		o.checkLeaseLost(cerr)
		return
	}
	payload := map[string]any{
		"sandbox_id":               env.SandboxID,
		"reason":                   firstNonEmpty(env.DemotionInProgressReason, fallbackReason, DemotionReasonPolicy),
		"from_tier":                env.SleepTier,
		"to_tier":                  env.DemotionTargetTier,
		"filesystem_generation_id": gen,
		"marker_expired":           true,
	}
	if polled && perr != nil {
		payload["poll_error"] = perr.Error()
	}
	o.emitDemotionEvent(agentID, "timed_out", payload)
}

// hotCapCandidates returns the hot sandboxes on the driver and placement key.
// Expired in_progress markers are not treated as demoting, so a crashed or stuck
// marker can never hide a hot sandbox from the cap.
func (o *Orchestrator) hotCapCandidates(list []store.SleepingEnvironment, entry *remoteDriverEntry, key string, keyed bool, now time.Time) ([]capCandidate, hotUse) {
	lease := o.sleepDemotionLease()
	var cands []capCandidate
	var use hotUse
	for _, se := range list {
		env := se.Env
		if env.SleepTier != sandboxdriver.SleepTierHot || strings.TrimSpace(env.DriverName) != entry.name {
			continue
		}
		if keyed && env.PlacementKey != key {
			continue
		}
		use.n++
		use.bytes += env.HeldMemoryBytes
		pinned := false
		if agt, err := o.cfg.Store.GetAgent(se.AgentID); err == nil {
			pins, _ := o.sleepPinsFor(agt)
			pinned = pins.min == sandboxdriver.SleepTierHot
		}
		cands = append(cands, capCandidate{
			agentID:   se.AgentID,
			env:       env,
			pinned:    pinned,
			demoting:  env.DemotingAt(now, lease),
			suspended: env.SuspendedAt,
		})
	}
	return cands, use
}

// sleepHotCapPass enforces the hot cap on every driver and placement key,
// launching LRU victim demotions asynchronously off the caller's goroutine.
func (o *Orchestrator) sleepHotCapPass(fence store.LeaderFence, list []store.SleepingEnvironment, now time.Time) {
	type groupKey struct {
		driver, key string
	}
	seen := map[groupKey]bool{}
	for _, se := range list {
		env := se.Env
		if env.SleepTier != sandboxdriver.SleepTierHot {
			continue
		}
		entry := o.remoteDrivers[strings.TrimSpace(env.DriverName)]
		if entry == nil || !o.sleepDemoteEnabled(entry) {
			continue
		}
		cap, keyed := o.sleepHotCapFor(entry)
		if !cap.any() {
			continue
		}
		key := ""
		if keyed {
			key = env.PlacementKey
		}
		gk := groupKey{entry.name, key}
		if seen[gk] {
			continue
		}
		seen[gk] = true
		cands, use := o.hotCapCandidates(list, entry, key, keyed, now)
		victims, _ := pickCapVictims(cap, use, cands, !o.sleepMutants().noLRUSort)
		for _, v := range victims {
			o.startSleepDemotion(fence, v.agentID, v.env, sandboxdriver.SleepTierCold, DemotionReasonHotCap)
		}
	}
}

// sleepAdmitHot decides whether a running sandbox may enter hot without
// blocking the reconcile loop (rule R5). It never waits for demotion RPCs:
//   - If the newcomer fits under the cap, return hot.
//   - If evicting existing hot candidates can make room and demotion is enabled,
//     admit hot optimistically and let the immediate post-suspend cap pass start
//     LRU evictions off-loop.
//   - If the newcomer alone cannot fit (or demotion is unavailable), enter the
//     next lower tier ("" means the destroy path).
func (o *Orchestrator) sleepAdmitHot(ctx context.Context, _ store.LeaderFence, _ store.Agent, entry *remoteDriverEntry, sandboxID string) string {
	hot := sandboxdriver.SleepTierHot
	cap, keyed := o.sleepHotCapFor(entry)
	if !cap.any() {
		return hot
	}
	lower := o.sleepLowerTier(entry, hot)
	key, est := "", int64(0)
	if placement, heldCost, _, _ := entry.cfg.Provider.SleepReports(); placement || heldCost {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if ev, err := entry.cfg.Provider.PollStatus(sctx, sandboxID); err == nil {
			if placement {
				key = ev.PlacementKey
			}
			if heldCost {
				est = ev.HeldMemoryBytes
			}
		}
		cancel()
	}
	list, err := o.cfg.Store.ListSleepingEnvironments()
	if err != nil {
		return lower
	}
	// Guard placement-key filtering with keyed && key != "": a running sandbox
	// may report an empty placement key before suspension.
	cands, use := o.hotCapCandidates(list, entry, key, keyed && key != "", o.now())
	use.n++
	use.bytes += est
	if cap.fits(use) {
		return hot
	}
	victims, ok := pickCapVictims(cap, use, cands, !o.sleepMutants().noLRUSort)
	if !ok || (len(victims) > 0 && !o.sleepDemoteEnabled(entry)) {
		return lower
	}
	return hot
}

// suspendRemoteLadder is the ladder's suspend: it runs the non-blocking pre-hot
// admission check, suspends into the chosen tier, and immediately runs the
// asynchronous post-suspend hot-cap pass so any transient cap+1 (including
// suspends triggered from driver-lost snapshot recovery) is evicted off-loop.
// On a driver limit refusal (-32006) at hot, it starts one asynchronous LRU
// peer demotion without blocking ReconcileOnce and immediately enters the next
// lower tier.
func (o *Orchestrator) suspendRemoteLadder(
	ctx context.Context,
	fence store.LeaderFence,
	agt store.Agent,
	env store.Environment,
	entry *remoteDriverEntry,
	live *liveRemoteSandbox,
	sandboxID, remoteRef, tier string,
	now time.Time,
) (bool, error) {
	if tier == sandboxdriver.SleepTierHot {
		tier = o.sleepAdmitHot(ctx, fence, agt, entry, sandboxID)
	}
	if tier == "" {
		return false, nil
	}
	handled, limited, err := o.suspendRemoteTiered(ctx, fence, agt, env, entry, live, sandboxID, remoteRef, tier, now)
	if handled {
		if tier == sandboxdriver.SleepTierHot {
			if list, lerr := o.cfg.Store.ListSleepingEnvironments(); lerr == nil {
				o.sleepHotCapPass(fence, list, now)
			}
		}
		return true, nil
	}
	if !limited || tier != sandboxdriver.SleepTierHot {
		return false, err
	}
	if o.sleepDemoteEnabled(entry) {
		o.demoteOneLRUPeerAsync(ctx, fence, entry, sandboxID)
	}
	if lower := o.sleepLowerTier(entry, sandboxdriver.SleepTierHot); lower != "" {
		handled, _, err = o.suspendRemoteTiered(ctx, fence, agt, env, entry, live, sandboxID, remoteRef, lower, now)
		return handled, err
	}
	return false, nil
}

// demoteOneLRUPeerAsync starts demoting the least recently used hot sandbox on
// the same placement key (every hot sandbox of the driver when the key is
// unknown) off-loop without waiting, so a driver -32006 never stalls the
// reconcile loop.
func (o *Orchestrator) demoteOneLRUPeerAsync(ctx context.Context, fence store.LeaderFence, entry *remoteDriverEntry, sandboxID string) bool {
	_, keyed := o.sleepHotCapFor(entry)
	key := ""
	if keyed {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if ev, err := entry.cfg.Provider.PollStatus(sctx, sandboxID); err == nil {
			key = ev.PlacementKey
		}
		cancel()
	}
	list, err := o.cfg.Store.ListSleepingEnvironments()
	if err != nil {
		return false
	}
	cands, _ := o.hotCapCandidates(list, entry, key, keyed && key != "", o.now())
	var free []capCandidate
	for _, c := range cands {
		if !c.demoting {
			free = append(free, c)
		}
	}
	if len(free) == 0 {
		return false
	}
	victims, _ := pickCapVictims(hotCap{count: 1}, hotUse{n: len(free) + 1}, free, !o.sleepMutants().noLRUSort)
	if len(victims) == 0 {
		return false
	}
	v := victims[0]
	o.startSleepDemotion(fence, v.agentID, v.env, sandboxdriver.SleepTierCold, DemotionReasonHotCap)
	return true
}

// ---------------------------------------------------------------------------
// yoke-initiated demotion
// ---------------------------------------------------------------------------

var closedSleepChan = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// startSleepDemotion starts one demotion off the caller's goroutine and returns
// a channel closed when it finished. A demotion already in flight for the agent,
// one for a retiring agent, or one in its post-failure cooldown is not started.
func (o *Orchestrator) startSleepDemotion(fence store.LeaderFence, agentID string, env store.Environment, target, reason string) <-chan struct{} {
	timeout := o.cfg.SleepDemoteTimeout
	if timeout <= 0 || o.isRetiring(agentID) {
		return closedSleepChan
	}
	fallback := o.sleepPolicyFallbackContext()
	ps := &o.sleepPolicy
	ps.mu.Lock()
	if r := ps.runs[agentID]; r != nil {
		ps.mu.Unlock()
		return r.done
	}
	if until, ok := ps.cooldown[agentID]; ok && o.now().Before(until) {
		ps.mu.Unlock()
		return closedSleepChan
	}
	if ps.runs == nil {
		ps.runs = map[string]*sleepDemotionRun{}
	}
	ctx, cancel := context.WithCancel(o.sleepPolicyContextLocked(fallback))
	run := &sleepDemotionRun{cancel: cancel, done: make(chan struct{})}
	ps.runs[agentID] = run
	ps.wg.Add(1)
	ps.mu.Unlock()
	gen := env.FilesystemGenerationID
	envID := env.ID
	go func() {
		defer func() {
			ps.mu.Lock()
			if ps.runs[agentID] == run {
				delete(ps.runs, agentID)
			}
			ps.mu.Unlock()
			cancel()
			close(run.done)
			ps.wg.Done()
		}()
		o.runSleepDemotion(ctx, fence, agentID, envID, gen, target, reason, timeout)
	}()
	return run.done
}

// sleepPolicyCancelAgent cancels pending controller work for an agent and drops
// its cooldown and cached cold_after log state without waiting.
func (o *Orchestrator) sleepPolicyCancelAgent(agentID string) {
	ps := &o.sleepPolicy
	ps.mu.Lock()
	if r := ps.runs[agentID]; r != nil {
		r.cancel()
	}
	delete(ps.cooldown, agentID)
	delete(ps.loggedCold, agentID)
	ps.mu.Unlock()
}

// sleepPolicyCancelAndWaitAgent cancels pending controller work for an agent
// and waits (bounded by ctx and sleepRetireCancelWaitBound) for any in-flight
// demotion run to exit before teardown proceeds (rule R4). Must be called
// without holding agentReconcileLock.
//
// If the in-flight demotion does not exit within sleepRetireCancelWaitBound
// (5 s) after context cancellation, retire logs a warning and proceeds to
// teardown; drivers must serialize sandbox.destroy behind any in-flight
// demotion so destroy never races a demotion commit or leaves lower-tier
// artifacts behind.
func (o *Orchestrator) sleepPolicyCancelAndWaitAgent(ctx context.Context, agentID string) {
	ps := &o.sleepPolicy
	ps.mu.Lock()
	r := ps.runs[agentID]
	if r != nil {
		r.cancel()
	}
	delete(ps.cooldown, agentID)
	delete(ps.loggedCold, agentID)
	logf := ps.logf
	bound := ps.retireWaitBound
	ps.mu.Unlock()
	if r == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if bound <= 0 {
		bound = sleepRetireCancelWaitBound
	}
	t := time.NewTimer(bound)
	defer t.Stop()
	select {
	case <-r.done:
	case <-t.C:
		if logf != nil {
			logf("yoke: WARNING: retire wait for in-flight sleep demotion on agent %s timed out after %s; proceeding to destroy (driver must serialize destroy behind in-flight demotion)\n", agentID, bound)
		} else {
			fmt.Fprintf(os.Stderr, "yoke: WARNING: retire wait for in-flight sleep demotion on agent %s timed out after %s; proceeding to destroy (driver must serialize destroy behind in-flight demotion)\n", agentID, bound)
		}
	case <-ctx.Done():
	}
}

func (o *Orchestrator) sleepCooldown(agentID string, d time.Duration) {
	ps := &o.sleepPolicy
	ps.mu.Lock()
	if ps.cooldown == nil {
		ps.cooldown = map[string]time.Time{}
	}
	ps.cooldown[agentID] = o.now().Add(d)
	ps.mu.Unlock()
}

func (o *Orchestrator) runSleepDemotion(ctx context.Context, fence store.LeaderFence, agentID, envID, gen, target, reason string, timeout time.Duration) {
	agentMu := o.agentReconcileLock(agentID)
	if err := agentMu.LockContext(ctx); err != nil {
		return
	}
	// Step 1, under the agent lock: a wake or retire that got the agent first
	// wins (R1/R4); re-read the record and no-op unless it is still exactly what
	// was chosen. An expired in_progress marker is reclaimed via status poll
	// outside the lock before starting a fresh demotion.
	reclaimedOnce := false
step1:
	agt, aerr := o.cfg.Store.GetAgent(agentID)
	env, eerr := o.cfg.Store.GetAgentEnvironment(agentID)
	entry := (*remoteDriverEntry)(nil)
	if eerr == nil {
		entry = o.remoteDrivers[strings.TrimSpace(env.DriverName)]
	}
	switch {
	case aerr != nil || eerr != nil || agt.State == store.AgentStateRetired || o.isRetiring(agentID):
		agentMu.Unlock()
		o.emitDemotionEvent(agentID, "ignored", map[string]any{"reason": ignoreNotSuspended, "source": reason})
		return
	case env.ID != envID || env.State != "suspended" || env.FilesystemGenerationID != gen ||
		sandboxdriver.SleepTierRank(env.SleepTier) <= sandboxdriver.SleepTierRank(target):
		agentMu.Unlock()
		o.emitDemotionEvent(agentID, "ignored", map[string]any{"reason": ignoreRaceLost, "source": reason, "filesystem_generation_id": gen})
		return
	case env.Demoting():
		if !env.DemotionExpired(o.now(), o.sleepDemotionLease()) || reclaimedOnce {
			agentMu.Unlock()
			o.emitDemotionEvent(agentID, "ignored", map[string]any{"reason": ignoreAlreadyMarked, "source": reason, "filesystem_generation_id": gen})
			return
		}
		reclaimedOnce = true
		sbID := env.SandboxID
		expReason := firstNonEmpty(env.DemotionInProgressReason, reason)
		agentMu.Unlock()

		var ev remote.StateEvent
		var perr error
		polled := false
		if o.canPollSleepStatus(entry) && strings.TrimSpace(sbID) != "" {
			polled = true
			pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
			ev, perr = o.pollSleepStatus(pctx, entry, sbID)
			pcancel()
		}
		if err := agentMu.LockContext(ctx); err != nil {
			return
		}
		curEnv, ceErr := o.cfg.Store.GetAgentEnvironment(agentID)
		if ceErr == nil && curEnv.ID == envID && curEnv.DemotionExpired(o.now(), o.sleepDemotionLease()) && curEnv.DemotionGenerationID == gen {
			if polled && perr == nil {
				res := o.applyPolledDemotionStatusLocked(fence, entry, agentID, gen, expReason, ev)
				if res == polledCommitted || res == polledRefreshed {
					agentMu.Unlock()
					return
				}
			}
			if cerr := o.cfg.Store.ClearSleepDemotionFenced(fence, curEnv.ID, gen, o.now()); cerr != nil {
				agentMu.Unlock()
				o.checkLeaseLost(cerr)
				return
			}
			expPayload := map[string]any{
				"sandbox_id": sbID, "reason": expReason, "from_tier": curEnv.SleepTier,
				"to_tier": curEnv.DemotionTargetTier, "filesystem_generation_id": gen, "marker_expired": true,
			}
			if polled && perr != nil {
				expPayload["poll_error"] = perr.Error()
			}
			o.emitDemotionEvent(agentID, "timed_out", expPayload)
		}
		goto step1
	case entry == nil || (entry.cfg.Provider == nil && o.sleepPolicy.rpc == nil):
		agentMu.Unlock()
		return
	}
	fromTier, sandboxID := env.SleepTier, env.SandboxID
	started := o.now()
	if o.sleepPolicy.onSetMark != nil {
		o.sleepPolicy.onSetMark(agentID, env.ID, gen)
	}
	if err := o.cfg.Store.SetSleepDemotionFenced(fence, env.ID, gen, target, reason, started, started); err != nil {
		agentMu.Unlock()
		if !o.checkLeaseLost(err) {
			o.emitDemotionEvent(agentID, "ignored", map[string]any{"reason": ignoreRaceLost, "source": reason, "error": err.Error()})
		}
		return
	}
	agentMu.Unlock()
	o.emitDemotionEvent(agentID, "started", map[string]any{
		"sandbox_id": sandboxID, "reason": reason, "from_tier": fromTier, "to_tier": target, "filesystem_generation_id": gen,
	})

	// Step 2, no lock held: the RPC may take minutes and a wake may proceed
	// against the old generation meanwhile. The request pins
	// expected_filesystem_generation_id so a late demotion arriving after a wake
	// resumed the sandbox is refused with STATE_LOST instead of suspending it.
	rctx, rcancel := context.WithTimeout(ctx, timeout)
	req := sandboxdriver.SuspendSandboxReq{
		SandboxID:                      sandboxID,
		Tier:                           target,
		ExpectedFilesystemGenerationID: gen,
	}
	var resp sandboxdriver.SuspendSandboxResp
	var rerr error
	if o.sleepPolicy.rpc != nil {
		resp, rerr = o.sleepPolicy.rpc(rctx, entry, sandboxID, target, gen)
	} else {
		resp, rerr = entry.cfg.Provider.DemoteSandboxTier(rctx, sandboxID, target, gen)
	}
	timedOut := errors.Is(rctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
	rcancel()
	if rerr == nil {
		rerr = sandboxdriver.ValidateSuspendResp(req, resp)
		if rerr == nil && (resp.Tier != target || resp.FilesystemGenerationID == "") {
			rerr = fmt.Errorf("demotion response tier %q generation %q does not match requested tier %q", resp.Tier, resp.FilesystemGenerationID, target)
		}
	}

	// Step 3, under the agent lock again: commit only if the record still has
	// the generation the demotion started from. When cancelled (retire or lease
	// loss), bound the lock wait tightly so teardown returns promptly.
	lockTimeout := timeout
	if ctx.Err() != nil && lockTimeout > 2*time.Second {
		lockTimeout = 2 * time.Second
	}
	lockCtx, lockCancel := context.WithTimeout(context.Background(), lockTimeout)
	lerr := agentMu.LockContext(lockCtx)
	lockCancel()
	if lerr != nil {
		return // marker expires at lease boundary and is reclaimed via status poll
	}
	locked := true
	unlock := func() {
		if locked {
			locked = false
			agentMu.Unlock()
		}
	}
	defer unlock()

	if rerr != nil {
		_ = o.cfg.Store.ClearSleepDemotionFenced(fence, env.ID, gen, o.now())
		// If the driver refused with STATE_LOST because a wake or newer commit
		// already superseded gen, record superseded cleanly with no cooldown.
		if errors.Is(rerr, sandboxdriver.ErrStateLost) {
			curEnv, ceErr := o.cfg.Store.GetAgentEnvironment(agentID)
			active, gErr := o.cfg.Store.ActiveSleepGeneration(env.ID)
			if ceErr == nil && (curEnv.State != "suspended" || gErr != nil || active.GenerationID != gen) {
				o.emitDemotionEvent(agentID, "superseded", map[string]any{
					"sandbox_id": sandboxID, "reason": reason, "from_tier": fromTier, "to_tier": target,
					"filesystem_generation_id": gen, "driver_refused": true, "error": rerr.Error(),
				})
				return
			}
		}
		if ctx.Err() == nil {
			o.sleepCooldown(agentID, timeout)
		}
		status := "failed"
		if timedOut {
			status = "timed_out"
		}
		o.emitDemotionEvent(agentID, status, map[string]any{
			"sandbox_id": sandboxID, "reason": reason, "from_tier": fromTier, "to_tier": target,
			"filesystem_generation_id": gen, "error": rerr.Error(),
		})
		// A timed-out or errored demotion records nothing new; poll sandbox.status
		// off-lock and adopt any committed lower tier through G6.
		if ctx.Err() == nil && o.canPollSleepStatus(entry) {
			unlock()
			pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
			ev, perr := o.pollSleepStatus(pctx, entry, sandboxID)
			pcancel()
			if perr == nil {
				rLockCtx, rLockCancel := context.WithTimeout(ctx, 5*time.Second)
				if agentMu.LockContext(rLockCtx) == nil {
					locked = true
					o.applyPolledDemotionStatusLocked(fence, entry, agentID, gen, reason, ev)
				}
				rLockCancel()
			}
		}
		return
	}
	outcome, seq, cerr := o.cfg.Store.CommitSleepDemotionFenced(fence, env.ID, gen,
		store.SleepGeneration{GenerationID: resp.FilesystemGenerationID, Tier: target, MintedBy: store.SleepMintedByDemote},
		store.SleepEnvUpdate{HeldMemoryBytes: resp.HeldMemoryBytes, HeldDiskBytes: resp.HeldDiskBytes, PlacementKey: resp.PlacementKey, DemotionReason: reason},
		true, o.now())
	payload := map[string]any{
		"sandbox_id": sandboxID, "reason": reason, "from_tier": fromTier, "to_tier": target,
		"filesystem_generation_id": gen, "new_filesystem_generation_id": resp.FilesystemGenerationID,
	}
	switch {
	case cerr == nil && outcome == store.SleepDemotionCommitted:
		payload["sleep_seq"] = seq
		o.emitDemotionEvent(agentID, "committed", payload)
	case cerr == nil:
		// Rule R2: a wake consumed the old generation first; the new one is
		// recorded as superseded and never becomes active. Belt and braces: if
		// yoke now records this sandbox as running (e.g. a non-conformant driver
		// ignored expected_filesystem_generation_id and suspended the woken
		// sandbox anyway), poll status and route a suspended-but-running env to
		// recovery so yoke never leaves a frozen sandbox recorded as running.
		curAgt, caErr := o.cfg.Store.GetAgent(agentID)
		curEnv, ceErr := o.cfg.Store.GetAgentEnvironment(agentID)
		if caErr == nil && ceErr == nil && curAgt.State != store.AgentStateRetired &&
			curEnv.State == "running" && curEnv.SandboxID == sandboxID && o.canPollSleepStatus(entry) {
			unlock()
			pctx, pcancel := context.WithTimeout(o.sleepPolicyContext(), 10*time.Second)
			ev, perr := o.pollSleepStatus(pctx, entry, sandboxID)
			pcancel()
			if perr != nil {
				payload["poll_error"] = perr.Error()
			} else if ev.State == sandboxdriver.StateSuspended {
				rLockCtx, rLockCancel := context.WithTimeout(context.Background(), 5*time.Second)
				if agentMu.LockContext(rLockCtx) == nil {
					locked = true
					curAgt, caErr = o.cfg.Store.GetAgent(agentID)
					curEnv, ceErr = o.cfg.Store.GetAgentEnvironment(agentID)
					if caErr == nil && ceErr == nil && curAgt.State != store.AgentStateRetired &&
						curEnv.State == "running" && curEnv.SandboxID == sandboxID {
						recovery := o.routeFrozenRunningSandboxToRecoveryLocked(
							fence, entry, curAgt, curEnv, sandboxID,
							firstNonEmpty(ev.SleepTier, target), resp.FilesystemGenerationID,
						)
						payload["recovery"] = recovery
					}
				}
				rLockCancel()
			}
		}
		o.emitDemotionEvent(agentID, "superseded", payload)
	case errors.Is(cerr, store.ErrLeaseLost):
		o.checkLeaseLost(cerr)
	default:
		_ = o.cfg.Store.ClearSleepDemotionFenced(fence, env.ID, gen, o.now())
		payload["error"] = cerr.Error()
		o.emitDemotionEvent(agentID, "failed", payload)
	}
}

// routeFrozenRunningSandboxToRecoveryLocked handles the belt-and-braces B1
// recovery path when a superseded demotion finds the driver reporting suspended
// for an environment yoke records as running. Caller holds agentReconcileLock.
func (o *Orchestrator) routeFrozenRunningSandboxToRecoveryLocked(
	fence store.LeaderFence,
	entry *remoteDriverEntry,
	agt store.Agent,
	env store.Environment,
	sandboxID, tier, supersededGen string,
) string {
	now := o.now()
	detail := fmt.Sprintf("late demotion suspended running sandbox %s at tier %s (generation %s superseded); routing to recovery",
		sandboxID, tier, supersededGen)

	key := entry.name + ":" + strings.TrimSpace(sandboxID)
	o.mu.Lock()
	if live := o.remoteSandboxes[agt.ID]; live != nil && live.sandboxID == sandboxID {
		delete(o.remoteSandboxes, agt.ID)
	}
	if o.sandboxToAgent[key] == agt.ID {
		delete(o.sandboxToAgent, key)
	}
	_, inFlight := o.inFlight[agt.ID]
	if inFlight {
		if o.lostSandboxes == nil {
			o.lostSandboxes = make(map[string]lostSandboxRecord)
		}
		o.lostSandboxes[sandboxID] = lostSandboxRecord{
			detail:    detail,
			uncertain: false,
		}
	}
	o.mu.Unlock()

	o.bindBundleExecutor(env.WorkspaceID, env.ID, nil)
	if !inFlight {
		o.clearAwake(agt.ID)
	}

	recovery := "reap_pending"
	if env.SnapshotPending {
		recovery = "degraded"
		if err := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, sandboxID, env.RemoteRef, "degraded", detail, now); err != nil {
			o.checkLeaseLost(err)
		}
	} else {
		if err := o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, agt.ID, env.ID, detail, now); err != nil {
			o.checkLeaseLost(err)
		}
		if !inFlight && agt.State == store.AgentStateIdleWarm {
			_ = o.cfg.Store.TransitionAgentState(fence, agt.ID, store.AgentStateSleeping, "", nil, now)
		}
		o.notifyReap()
	}
	o.emitLifecyclePhase(agt.ID, PhaseDegraded, detail, agt.State, "late_demotion_suspended_running", "")
	return recovery
}

// ---------------------------------------------------------------------------
// Polled status adoption (M-c & B3) and provider notifications (G6/R3)
// ---------------------------------------------------------------------------

type polledStatusOutcome int

const (
	polledNoChange polledStatusOutcome = iota
	polledCommitted
	polledRefreshed
	polledStillAtTier
	polledNotSuspended
	polledRejected
)

// applyPolledDemotionStatusLocked reconciles a sandbox.status poll against the
// recorded environment under agentReconcileLock. Because sandbox.status does not
// carry a notification Reason, a polled suspended state at a strictly lower tier
// with a new generation is adopted directly through CommitSleepDemotionFenced,
// letting the store enforce G1, G6, and the leader fence.
func (o *Orchestrator) applyPolledDemotionStatusLocked(
	fence store.LeaderFence,
	entry *remoteDriverEntry,
	agentID, expectedGen, fallbackReason string,
	ev remote.StateEvent,
) polledStatusOutcome {
	env, eerr := o.cfg.Store.GetAgentEnvironment(agentID)
	if eerr != nil || env.State != "suspended" || env.SleepTier == "" {
		return polledNoChange
	}
	active, gerr := o.cfg.Store.ActiveSleepGeneration(env.ID)
	if gerr != nil || active.GenerationID == "" {
		return polledNoChange
	}
	if expectedGen != "" && active.GenerationID != expectedGen {
		return polledNoChange
	}
	if ev.State != sandboxdriver.StateSuspended {
		return polledNotSuspended
	}
	reason := firstNonEmpty(ev.Reason, fallbackReason, DemotionReasonPolicy)
	base := map[string]any{
		"sandbox_id":                        firstNonEmpty(ev.SandboxID, env.SandboxID),
		"source":                            "status_poll",
		"reason":                            reason,
		"from_tier":                         env.SleepTier,
		"to_tier":                           firstNonEmpty(ev.SleepTier, ev.DemotionTargetTier),
		"filesystem_generation_id":          active.GenerationID,
		"notified_filesystem_generation_id": ev.FilesystemGenerationID,
	}
	if sandboxdriver.IsValidSleepTier(ev.SleepTier) &&
		sandboxdriver.SleepTierRank(ev.SleepTier) < sandboxdriver.SleepTierRank(env.SleepTier) &&
		strings.TrimSpace(ev.FilesystemGenerationID) != "" &&
		ev.FilesystemGenerationID != active.GenerationID {
		outcome, seq, err := o.cfg.Store.CommitSleepDemotionFenced(fence, env.ID, active.GenerationID,
			store.SleepGeneration{GenerationID: ev.FilesystemGenerationID, Tier: ev.SleepTier, MintedBy: store.SleepMintedByDemote},
			store.SleepEnvUpdate{HeldMemoryBytes: nonNegative(ev.HeldMemoryBytes), HeldDiskBytes: nonNegative(ev.HeldDiskBytes), PlacementKey: ev.PlacementKey, DemotionReason: reason},
			false, o.now())
		if err != nil {
			if !o.checkLeaseLost(err) {
				base["ignored_reason"] = noticeStoreReason(err)
				o.emitDemotionEvent(agentID, "ignored", base)
			}
			return polledRejected
		}
		base["sleep_seq"] = seq
		base["new_filesystem_generation_id"] = ev.FilesystemGenerationID
		o.emitDemotionEvent(agentID, string(outcome), base)
		return polledCommitted
	}
	// Whenever the driver reports an in_progress demotion for the same
	// generation, refresh the marker stamped with yoke's time so a long-running
	// provider demotion (exceeding one lease window or carrying a skewed
	// demotion_started_at) is never cleared and started a second time.
	if ev.DemotionState == sandboxdriver.DemotionStateInProgress &&
		sandboxdriver.IsValidSleepTier(ev.DemotionTargetTier) &&
		sandboxdriver.SleepTierRank(ev.DemotionTargetTier) < sandboxdriver.SleepTierRank(env.SleepTier) &&
		ev.FilesystemGenerationID == active.GenerationID {
		now := o.now()
		if err := o.cfg.Store.SetSleepDemotionFenced(fence, env.ID, active.GenerationID, ev.DemotionTargetTier, reason, now, now); err != nil {
			o.checkLeaseLost(err)
			return polledRejected
		}
		return polledRefreshed
	}
	return polledStillAtTier
}

// sleepNoticeRelevant reports whether a driver state event is a sleep demotion
// notification the controller must look at. With sleep disabled, never.
func (o *Orchestrator) sleepNoticeRelevant(ev remote.StateEvent) bool {
	if len(o.cfg.SleepTiers) == 0 || ev.State != sandboxdriver.StateSuspended {
		return false
	}
	return ev.DemotionState != "" || ev.Reason != ""
}

// enqueueSleepNotice hands a notification to a per-sandbox FIFO queue so
// notifications for the same sandbox stay strictly ordered while a slow agent
// lock on one sandbox never stalls notifications for other sandboxes.
func (o *Orchestrator) enqueueSleepNotice(entry *remoteDriverEntry, ev remote.StateEvent) {
	key := entry.name + ":" + strings.TrimSpace(ev.SandboxID)
	ps := &o.sleepPolicy
	ps.mu.Lock()
	if ps.noticeQueues == nil {
		ps.noticeQueues = map[string]*sleepNoticeQueue{}
	}
	q, exists := ps.noticeQueues[key]
	if !exists {
		q = &sleepNoticeQueue{}
		ps.noticeQueues[key] = q
	}
	q.items = append(q.items, sleepNotice{entry: entry, ev: ev})
	if exists {
		ps.mu.Unlock()
		return
	}
	ps.wg.Add(1)
	ps.mu.Unlock()
	go func() {
		defer ps.wg.Done()
		for {
			ps.mu.Lock()
			if len(q.items) == 0 {
				delete(ps.noticeQueues, key)
				ps.mu.Unlock()
				return
			}
			n := q.items[0]
			q.items = q.items[1:]
			ps.mu.Unlock()
			o.ingestSleepNotice(n.entry, n.ev)
		}
	}()
}

// ingestSleepNotice applies one provider demotion notification to the record
// (G6, R3). It takes the per-agent lock with a bounded timeout so it never
// interleaves with a wake or blocks indefinitely.
func (o *Orchestrator) ingestSleepNotice(entry *remoteDriverEntry, ev remote.StateEvent) {
	fence, ok := o.leader.Fence()
	if !ok {
		return // a standby never writes
	}
	se, err := o.cfg.Store.SleepEnvironmentBySandbox(entry.name, ev.SandboxID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "yoke: sleep demotion notification for sandbox %s ignored: %s\n", ev.SandboxID, ignoreUnknownSandboxReason(err))
		return
	}
	lockTimeout := o.sleepPolicy.noticeLockTimeout
	if lockTimeout <= 0 {
		lockTimeout = sleepNoticeLockTimeout
	}
	policyCtx := o.sleepPolicyContext()
	lctx, lcancel := context.WithTimeout(policyCtx, lockTimeout)
	agentMu := o.agentReconcileLock(se.AgentID)
	lerr := agentMu.LockContext(lctx)
	lcancel()
	if lerr != nil {
		if policyCtx.Err() == nil {
			fmt.Fprintf(os.Stderr, "yoke: sleep demotion notification for agent %s sandbox %s skipped: agent lock timeout (%v)\n", se.AgentID, ev.SandboxID, lerr)
		}
		return
	}
	defer agentMu.Unlock()
	o.applySleepNoticeLocked(fence, entry, se.AgentID, ev)
}

func ignoreUnknownSandboxReason(err error) string {
	if errors.Is(err, store.ErrNotFound) {
		return ignoreUnknownSbx
	}
	return err.Error()
}

// applySleepNoticeLocked classifies and applies one notification. The caller
// holds the agent's reconcile lock and the leader fence.
func (o *Orchestrator) applySleepNoticeLocked(fence store.LeaderFence, entry *remoteDriverEntry, agentID string, ev remote.StateEvent) {
	env, eerr := o.cfg.Store.GetAgentEnvironment(agentID)
	if eerr != nil {
		return
	}
	active, gerr := o.cfg.Store.ActiveSleepGeneration(env.ID)
	hasActive := gerr == nil
	action, why := classifySleepNotice(env, active, hasActive, ev)
	base := map[string]any{
		"sandbox_id": ev.SandboxID, "source": "provider", "reason": ev.Reason,
		"to_tier": firstNonEmpty(ev.DemotionTargetTier, ev.SleepTier), "from_tier": env.SleepTier,
		"filesystem_generation_id": env.FilesystemGenerationID, "notified_filesystem_generation_id": ev.FilesystemGenerationID,
		"demotion_state": ev.DemotionState,
	}
	ignore := func(reason string) {
		base["ignored_reason"] = reason
		o.emitDemotionEvent(agentID, "ignored", base)
	}
	switch action {
	case noticeIgnore:
		if why != ignoreNoDemotion { // a plain status poll is not a demotion notification
			ignore(why)
		}
	case noticeInProgress:
		now := o.now()
		if err := o.cfg.Store.SetSleepDemotionFenced(fence, env.ID, active.GenerationID, ev.DemotionTargetTier, ev.Reason, now, now); err != nil {
			if !o.checkLeaseLost(err) {
				ignore(noticeStoreReason(err))
			}
			return
		}
		o.emitDemotionEvent(agentID, "started", base)
	case noticeCommit:
		outcome, seq, err := o.cfg.Store.CommitSleepDemotionFenced(fence, env.ID, active.GenerationID,
			store.SleepGeneration{GenerationID: ev.FilesystemGenerationID, Tier: ev.SleepTier, MintedBy: store.SleepMintedByNotify},
			store.SleepEnvUpdate{HeldMemoryBytes: nonNegative(ev.HeldMemoryBytes), HeldDiskBytes: nonNegative(ev.HeldDiskBytes), PlacementKey: ev.PlacementKey, DemotionReason: ev.Reason},
			false, o.now())
		if err != nil {
			if !o.checkLeaseLost(err) {
				ignore(noticeStoreReason(err))
			}
			return
		}
		base["sleep_seq"] = seq
		base["new_filesystem_generation_id"] = ev.FilesystemGenerationID
		o.emitDemotionEvent(agentID, string(outcome), base)
	}
}

func nonNegative(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

func noticeStoreReason(err error) string {
	switch {
	case errors.Is(err, store.ErrGenerationReused):
		return ignoreStaleGen
	case errors.Is(err, store.ErrDemotionNotLower):
		return ignoreTierNotLower
	case errors.Is(err, store.ErrGenerationNotActive), errors.Is(err, store.ErrDemotionNotSuspended):
		return ignoreNotSuspended
	default:
		return err.Error()
	}
}
