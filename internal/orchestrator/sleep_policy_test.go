package orchestrator

import (
	"context"
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// --- Pure policy ---------------------------------------------------------

// TestSleepPolicyLadderOrder: the ladder moves idle -> hot -> cold on a fake
// clock; only hot demotes by timer, never before cold_after, never below a
// min_sleep_tier pin, and never with the timer unset.
func TestSleepPolicyLadderOrder(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	const coldAfter = 10 * time.Minute
	cases := []struct {
		name  string
		tier  string
		since time.Duration
		after time.Duration
		pins  sleepPins
		want  string
	}{
		{"hot_before_timer", "hot", 9*time.Minute + 59*time.Second, coldAfter, sleepPins{}, ""},
		{"hot_at_timer", "hot", coldAfter, coldAfter, sleepPins{}, "cold"},
		{"hot_after_timer", "hot", time.Hour, coldAfter, sleepPins{}, "cold"},
		{"cold_is_the_floor", "cold", 24 * time.Hour, coldAfter, sleepPins{}, ""},
		{"timer_unset", "hot", 24 * time.Hour, 0, sleepPins{}, ""},
		{"pinned_hot_never_demotes_by_timer", "hot", 24 * time.Hour, coldAfter, sleepPins{min: "hot"}, ""},
		{"min_cold_pin_allows_cold", "hot", time.Hour, coldAfter, sleepPins{min: "cold"}, "cold"},
		{"max_pin_does_not_block_demotion", "hot", time.Hour, coldAfter, sleepPins{max: "hot"}, "cold"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, due := ladderDueTarget(tc.tier, t0, t0.Add(tc.since), tc.after, tc.pins)
			if got != tc.want || due != (tc.want != "") {
				t.Fatalf("ladderDueTarget = (%q, %v), want %q", got, due, tc.want)
			}
		})
	}
	if _, due := ladderDueTarget("hot", time.Time{}, t0, coldAfter, sleepPins{}); due {
		t.Fatal("an unknown tier_entered_at must never be due")
	}

	hotCold := []string{"hot", "cold"}
	entry := []struct {
		name      string
		eff       []string
		pins      sleepPins
		hotUsable bool
		want      string
	}{
		{"ladder_enters_hot", hotCold, sleepPins{}, true, "hot"},
		{"max_cold_skips_hot", hotCold, sleepPins{max: "cold"}, true, "cold"},
		{"hot_unusable_falls_to_cold", hotCold, sleepPins{}, false, "cold"},
		{"hot_only_unusable_is_destroy", []string{"hot"}, sleepPins{}, false, ""},
		{"cold_only", []string{"cold"}, sleepPins{}, true, "cold"},
		{"nothing_effective", nil, sleepPins{}, true, ""},
	}
	for _, tc := range entry {
		t.Run(tc.name, func(t *testing.T) {
			if got := chooseEntryTier(tc.eff, tc.pins, tc.hotUsable); got != tc.want {
				t.Fatalf("chooseEntryTier = %q, want %q", got, tc.want)
			}
		})
	}
}

func cand(id, suspendedAt string, mem int64, pinned, demoting bool) capCandidate {
	return capCandidate{agentID: id, suspended: suspendedAt, pinned: pinned, demoting: demoting,
		env: store.Environment{ID: "env_" + id, SuspendedAt: suspendedAt, HeldMemoryBytes: mem}}
}

func victimIDs(vs []capCandidate) string {
	var ids []string
	for _, v := range vs {
		ids = append(ids, v.agentID)
	}
	return strings.Join(ids, ",")
}

// TestHotCapLRUKeepsMostRecentK: with K = 2 and four hot sandboxes plus the new
// one, the three least recently used are demoted, oldest first. Candidates arrive
// in an order unrelated to age, so only the LRU sort gets this right.
func TestHotCapLRUKeepsMostRecentK(t *testing.T) {
	c := hotCap{count: 2}
	cands := []capCandidate{
		cand("d-newest", "2026-12-19T09:04:00Z", 0, false, false),
		cand("a-oldest", "2026-12-19T09:01:00Z", 0, false, false),
		cand("c", "2026-12-19T09:03:00Z", 0, false, false),
		cand("b", "2026-12-19T09:02:00Z", 0, false, false),
	}
	use := hotUse{n: 5} // four held plus the sandbox about to enter hot
	v, ok := pickCapVictims(c, use, cands, true)
	if !ok || victimIDs(v) != "a-oldest,b,c" {
		t.Fatalf("victims = %q ok=%v, want a-oldest,b,c", victimIDs(v), ok)
	}
	// Mutation: dropping the sort evicts in arrival order and must differ.
	if v, _ := pickCapVictims(c, use, cands, false); victimIDs(v) == "a-oldest,b,c" {
		t.Fatalf("the unsorted mutant still evicted in LRU order: %q", victimIDs(v))
	}
}

func TestHotCapPinnedHotLast(t *testing.T) {
	c := hotCap{count: 2}
	cands := []capCandidate{
		cand("pinned-oldest", "2026-12-19T09:00:00Z", 0, true, false),
		cand("b", "2026-12-19T09:02:00Z", 0, false, false),
		cand("a", "2026-12-19T09:01:00Z", 0, false, false),
	}
	v, ok := pickCapVictims(c, hotUse{n: 4}, cands, true)
	if !ok || victimIDs(v) != "a,b" {
		t.Fatalf("pinned-hot must be evicted last: %q ok=%v", victimIDs(v), ok)
	}
	// Only when every unpinned sandbox is gone does the pinned one go.
	v, ok = pickCapVictims(hotCap{count: 0 + 1}, hotUse{n: 4}, cands, true)
	if !ok || victimIDs(v) != "a,b,pinned-oldest" {
		t.Fatalf("pinned-hot last under a tight cap: %q ok=%v", victimIDs(v), ok)
	}
}

func TestHotCapBytesAndCountOnlyFallback(t *testing.T) {
	const gib = int64(1 << 30)
	cands := []capCandidate{
		cand("old", "2026-12-19T09:01:00Z", 8*gib, false, false),
		cand("new", "2026-12-19T09:02:00Z", 8*gib, false, false),
	}
	// Byte cap enforced (driver reports placement and held cost): 16 GiB held plus
	// an 8 GiB newcomer is over 16 GiB, so the oldest goes.
	bytesCap := hotCap{bytes: 16 * gib, bytesEnforced: true}
	v, ok := pickCapVictims(bytesCap, hotUse{n: 3, bytes: 24 * gib}, cands, true)
	if !ok || victimIDs(v) != "old" {
		t.Fatalf("byte cap victims = %q ok=%v", victimIDs(v), ok)
	}
	// The same bytes with a driver that reports no cost: the byte cap is not
	// enforced, only the count backstop is.
	countOnly := hotCap{bytes: 16 * gib, bytesEnforced: false, count: 5}
	if v, _ := pickCapVictims(countOnly, hotUse{n: 3, bytes: 24 * gib}, cands, true); len(v) != 0 {
		t.Fatalf("count-only cap demoted on bytes: %q", victimIDs(v))
	}
	if countOnly.any() != true || (hotCap{bytes: 16 * gib}).any() {
		t.Fatal("hotCap.any: a byte cap that cannot be enforced must not count as a cap")
	}
	// A newcomer that alone exceeds the cap cannot be admitted by demoting others.
	if _, ok := pickCapVictims(hotCap{bytes: 4 * gib, bytesEnforced: true}, hotUse{n: 1, bytes: 8 * gib}, nil, true); ok {
		t.Fatal("an over-cap newcomer was reported as admissible")
	}
}

// TestHotCapDemotingStillCounted (R5): a sandbox whose demotion is in progress is
// still counted at its old tier, never chosen a second time, and assumed to leave.
func TestHotCapDemotingStillCounted(t *testing.T) {
	c := hotCap{count: 2}
	cands := []capCandidate{
		cand("leaving", "2026-12-19T09:01:00Z", 0, false, true),
		cand("b", "2026-12-19T09:02:00Z", 0, false, false),
		cand("c", "2026-12-19T09:03:00Z", 0, false, false),
	}
	// 3 held + newcomer = 4 > 2: one is already leaving, so exactly one more.
	v, ok := pickCapVictims(c, hotUse{n: 4}, cands, true)
	if !ok || victimIDs(v) != "b" {
		t.Fatalf("victims = %q ok=%v, want only b (leaving is already demoting)", victimIDs(v), ok)
	}
	// With the demotion already enough, nothing more is started.
	if v, _ := pickCapVictims(c, hotUse{n: 3}, cands, true); len(v) != 0 {
		t.Fatalf("a second demotion was started although one in progress suffices: %q", victimIDs(v))
	}
}

// TestStaleDemotionNotificationIgnoredTable is the G6 table over the pure
// classifier: every shape of stale, replayed, out-of-order, or mismatched
// notification is ignored; only a genuine lower-tier commit or in-progress mark
// is applied.
func TestStaleDemotionNotificationIgnoredTable(t *testing.T) {
	susp := store.Environment{State: "suspended", SleepTier: "hot", FilesystemGenerationID: "g1"}
	active := store.SleepGeneration{GenerationID: "g1", Tier: "hot", State: store.SleepGenerationActive}
	committed := func(mut func(*remote.StateEvent)) remote.StateEvent {
		ev := remote.StateEvent{State: "suspended", SleepTier: "cold", FilesystemGenerationID: "g2",
			Reason: "node_drain", DemotionState: sandboxdriver.DemotionStateCommitted, DemotionTargetTier: "cold"}
		if mut != nil {
			mut(&ev)
		}
		return ev
	}
	inProg := func(mut func(*remote.StateEvent)) remote.StateEvent {
		ev := remote.StateEvent{State: "suspended", SleepTier: "hot", FilesystemGenerationID: "g1",
			Reason: "node_drain", DemotionState: sandboxdriver.DemotionStateInProgress, DemotionTargetTier: "cold"}
		if mut != nil {
			mut(&ev)
		}
		return ev
	}
	cases := []struct {
		name      string
		env       store.Environment
		hasActive bool
		ev        remote.StateEvent
		want      noticeAction
		why       string
	}{
		{"committed_applies", susp, true, committed(nil), noticeCommit, ""},
		{"legacy_notify_with_reason_applies", susp, true, committed(func(e *remote.StateEvent) { e.DemotionState = "" }), noticeCommit, ""},
		{"in_progress_applies", susp, true, inProg(nil), noticeInProgress, ""},
		{"replayed_committed_same_generation", susp, true, committed(func(e *remote.StateEvent) { e.FilesystemGenerationID = "g1" }), noticeIgnore, ignoreStaleGen},
		{"committed_not_lower", susp, true, committed(func(e *remote.StateEvent) { e.SleepTier, e.DemotionTargetTier = "hot", "hot" }), noticeIgnore, ignoreTierNotLower},
		{"committed_higher_tier", store.Environment{State: "suspended", SleepTier: "cold", FilesystemGenerationID: "g1"}, true,
			committed(func(e *remote.StateEvent) { e.SleepTier, e.DemotionTargetTier = "hot", "hot" }), noticeIgnore, ignoreTierNotLower},
		{"committed_without_generation", susp, true, committed(func(e *remote.StateEvent) { e.FilesystemGenerationID = "" }), noticeIgnore, ignoreNoGeneration},
		{"committed_invalid_tier", susp, true, committed(func(e *remote.StateEvent) { e.SleepTier = "lukewarm" }), noticeIgnore, ignoreInvalidTier},
		{"late_in_progress_after_commit", store.Environment{State: "suspended", SleepTier: "cold", FilesystemGenerationID: "g2"}, true,
			inProg(func(e *remote.StateEvent) { e.FilesystemGenerationID = "g1" }), noticeIgnore, ignoreTierNotLower},
		{"in_progress_without_generation", susp, true, inProg(func(e *remote.StateEvent) { e.FilesystemGenerationID = "" }), noticeIgnore, ignoreNoGeneration},
		{"in_progress_for_another_generation", susp, true, inProg(func(e *remote.StateEvent) { e.FilesystemGenerationID = "g0" }), noticeIgnore, ignoreStaleGen},
		{"in_progress_not_lower", susp, true, inProg(func(e *remote.StateEvent) { e.DemotionTargetTier = "hot" }), noticeIgnore, ignoreTierNotLower},
		{"after_consume_no_active_generation", store.Environment{State: "running"}, false, committed(nil), noticeIgnore, ignoreNotSuspended},
		{"environment_running", store.Environment{State: "running", SleepTier: "hot"}, true, committed(nil), noticeIgnore, ignoreNotSuspended},
		{"environment_retired", store.Environment{State: "retired", SleepTier: "hot"}, true, committed(nil), noticeIgnore, ignoreNotSuspended},
		{"plain_suspended_echo", susp, true, remote.StateEvent{State: "suspended"}, noticeIgnore, ignoreNoDemotion},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			act := active
			if !tc.hasActive {
				act = store.SleepGeneration{}
			}
			got, why := classifySleepNotice(tc.env, act, tc.hasActive, tc.ev)
			if got != tc.want || why != tc.why {
				t.Fatalf("classifySleepNotice = (%v, %q), want (%v, %q)", got, why, tc.want, tc.why)
			}
		})
	}
}

// --- Controller against the real store (no driver) -----------------------

type polFixture struct {
	o       *Orchestrator
	ds      *store.DaemonStore
	fence   store.LeaderFence
	mu      sync.Mutex
	events  []adapter.Event
	rpcSeq  atomic.Int64
	rpcLat  func()
	rpcCall atomic.Int64
}

func newPolFixture(t *testing.T) *polFixture {
	t.Helper()
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	f := &polFixture{ds: ds}
	now := func() time.Time { return time.Now().UTC() }
	f.o = &Orchestrator{
		cfg: Config{
			Store: ds, Now: now, SleepTiers: []string{"hot", "cold"}, SleepDemoteTimeout: 5 * time.Second,
			EventSink: adapter.CallbackSink{OnEvent: func(ev adapter.Event) {
				f.mu.Lock()
				f.events = append(f.events, ev)
				f.mu.Unlock()
			}},
		},
		remoteDrivers: map[string]*remoteDriverEntry{"cloud": {name: "cloud"}},
	}
	f.o.leader = NewLeaderElector(ds, LeaderConfig{
		LeaseTTL:  time.Hour,
		Now:       now,
		OnAcquire: func(_ store.LeaderFence, _ map[string]int) { f.o.sleepPolicyOnAcquire() },
		OnLose:    func() { f.o.sleepPolicyOnLose() },
	})
	if ok, err := f.o.leader.TryAcquire(now()); err != nil || !ok {
		t.Fatalf("TryAcquire: %v %v", ok, err)
	}
	f.fence, _ = f.o.leader.Fence()
	f.o.sleepPolicy.rpc = func(ctx context.Context, _ *remoteDriverEntry, sandboxID, target, expectedGen string) (sandboxdriver.SuspendSandboxResp, error) {
		f.rpcCall.Add(1)
		if f.rpcLat != nil {
			f.rpcLat()
		}
		select {
		case <-ctx.Done():
			return sandboxdriver.SuspendSandboxResp{}, ctx.Err()
		default:
		}
		return sandboxdriver.SuspendSandboxResp{
			SandboxID: sandboxID, State: sandboxdriver.StateSuspended, Tier: target,
			FilesystemGenerationID: fmt.Sprintf("d%d", f.rpcSeq.Add(1)), HeldDiskBytes: 9, PlacementKey: "pk",
		}, nil
	}
	return f
}

// suspended spawns an agent and records a suspended hot generation for it.
func (f *polFixture) suspended(t *testing.T, agentID, gen, tier string) store.Environment {
	t.Helper()
	now := time.Now().UTC()
	det, err := f.ds.SpawnManagedAgent(f.fence, store.SpawnManagedAgentReq{
		Agent:   store.Agent{ID: agentID, Name: agentID, Harness: "yoke-native", State: store.AgentStateIdleWarm},
		WorkDir: "/tmp/" + agentID, EnvironmentKind: store.EnvKindRemoteSandbox, DriverName: "cloud", IsolationLevel: "I3",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	f.record(t, det.Environment.ID, "sb-"+agentID, gen, tier)
	env, _ := f.ds.GetAgentEnvironment(agentID)
	return env
}

func (f *polFixture) record(t *testing.T, envID, sandboxID, gen, tier string) {
	t.Helper()
	if _, err := f.ds.RecordSleepGenerationFenced(f.fence, envID,
		store.SleepGeneration{GenerationID: gen, Tier: tier, MintedBy: store.SleepMintedBySuspend},
		store.SleepEnvUpdate{SuspendedSnapshotID: "snap", HeldMemoryBytes: 100, PlacementKey: "pk", SandboxID: sandboxID, RemoteRef: sandboxID, BindingState: "suspended"},
		nil, time.Now().UTC()); err != nil {
		t.Fatalf("record %s: %v", gen, err)
	}
}

// simWake is what a wake does under the agent lock: consume the active
// generation and finish the clean wake.
func (f *polFixture) simWake(agentID string) string {
	mu := f.o.agentReconcileLock(agentID)
	mu.Lock()
	defer mu.Unlock()
	env, err := f.ds.GetAgentEnvironment(agentID)
	if err != nil {
		return ""
	}
	gen, err := f.ds.ActiveSleepGeneration(env.ID)
	if err != nil {
		return ""
	}
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, env.ID, gen.GenerationID, nil, time.Now().UTC()); err != nil {
		return ""
	}
	now := time.Now().UTC()
	_ = f.ds.FinishSleepWakeFenced(f.fence, env.ID, WakePathHot, store.SleepHeld{}, now)
	_ = f.ds.UpdateEnvironmentBindingFenced(f.fence, env.ID, env.SandboxID, env.RemoteRef, "running", "", now)
	return gen.GenerationID
}

func (f *polFixture) states(t *testing.T, envID string) map[string]string {
	t.Helper()
	gens, err := f.ds.ListSleepGenerations(envID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, g := range gens {
		out[g.GenerationID] = g.State
	}
	return out
}

func (f *polFixture) eventStatuses() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, ev := range f.events {
		if ev.Type == EventTypeRemoteSleepDemotion {
			s, _ := ev.Payload["status"].(string)
			if r, _ := ev.Payload["ignored_reason"].(string); r != "" {
				s += ":" + r
			}
			out = append(out, s)
		}
	}
	return out
}

func committedNotice(sandboxID, gen string) remote.StateEvent {
	return remote.StateEvent{SandboxID: sandboxID, State: sandboxdriver.StateSuspended, Source: "push", ObservedAt: time.Now().UTC(),
		SleepTier: "cold", FilesystemGenerationID: gen, Reason: sandboxdriver.DemotionReasonNodeDrain, PlacementKey: "pk",
		HeldMemoryBytes: 0, HeldDiskBytes: 7, DemotionState: sandboxdriver.DemotionStateCommitted, DemotionTargetTier: "cold"}
}

func inProgressNotice(sandboxID, gen string) remote.StateEvent {
	return remote.StateEvent{SandboxID: sandboxID, State: sandboxdriver.StateSuspended, Source: "push", ObservedAt: time.Now().UTC(),
		SleepTier: "hot", FilesystemGenerationID: gen, Reason: sandboxdriver.DemotionReasonNodeDrain, PlacementKey: "pk",
		DemotionState: sandboxdriver.DemotionStateInProgress, DemotionTargetTier: "cold", DemotionStartedAt: time.Now().UTC()}
}

func TestProviderDemotionNotificationApplied(t *testing.T) {
	f := newPolFixture(t)
	env := f.suspended(t, "agt_n1", "g1", "hot")
	entry := f.o.remoteDrivers["cloud"]

	f.o.ingestSleepNotice(entry, inProgressNotice("sb-agt_n1", "g1"))
	e, _ := f.ds.GetAgentEnvironment("agt_n1")
	if !e.Demoting() || e.DemotionTargetTier != "cold" || e.DemotionInProgressReason != "node_drain" || e.DemotionReason != "" || e.SleepTier != "hot" || e.FilesystemGenerationID != "g1" {
		t.Fatalf("after in_progress: %+v", e)
	}
	if g, _ := f.ds.ActiveSleepGeneration(env.ID); g.GenerationID != "g1" {
		t.Fatalf("in_progress must keep the expected generation, active = %+v", g)
	}

	f.o.ingestSleepNotice(entry, committedNotice("sb-agt_n1", "g2"))
	e, _ = f.ds.GetAgentEnvironment("agt_n1")
	if e.Demoting() || e.SleepTier != "cold" || e.FilesystemGenerationID != "g2" || e.HeldMemoryBytes != 0 || e.HeldDiskBytes != 7 || e.DemotionReason != "node_drain" || e.DemotionInProgressReason != "" {
		t.Fatalf("after committed: %+v", e)
	}
	if g, _ := f.ds.ActiveSleepGeneration(env.ID); g.GenerationID != "g2" || g.Tier != "cold" || g.MintedBy != store.SleepMintedByNotify {
		t.Fatalf("active after commit = %+v", g)
	}
	if got := strings.Join(f.eventStatuses(), ","); got != "started,committed" {
		t.Fatalf("events = %s", got)
	}
}

// TestStaleDemotionNotificationIgnored (G6): after a real commit, every replayed,
// out-of-order, or post-consume notification is ignored and the record does not
// move by one byte.
func TestStaleDemotionNotificationIgnored(t *testing.T) {
	f := newPolFixture(t)
	env := f.suspended(t, "agt_s1", "g1", "hot")
	entry := f.o.remoteDrivers["cloud"]
	f.o.ingestSleepNotice(entry, committedNotice("sb-agt_s1", "g2"))

	snapshot := func() (store.Environment, map[string]string) {
		e, _ := f.ds.GetAgentEnvironment("agt_s1")
		e.UpdatedAt = "" // an ignored event must not even touch updated_at; compared separately below
		return e, f.states(t, env.ID)
	}
	rawBefore, _ := f.ds.GetAgentEnvironment("agt_s1")
	envBefore, gensBefore := snapshot()

	stale := []remote.StateEvent{
		committedNotice("sb-agt_s1", "g2"),  // replay of the applied commit
		committedNotice("sb-agt_s1", "g1"),  // replay of the original generation
		inProgressNotice("sb-agt_s1", "g1"), // late "in_progress" for the old hot generation
		inProgressNotice("sb-agt_s1", ""),   // "in_progress" without generation (Minor #2)
		func() remote.StateEvent {
			e := committedNotice("sb-agt_s1", "g3")
			e.SleepTier = "hot"
			e.DemotionTargetTier = "hot"
			return e
		}(), // promotion
		func() remote.StateEvent { e := committedNotice("sb-agt_s1", "g4"); e.SleepTier = "cold"; return e }(), // cold to cold
		func() remote.StateEvent { e := committedNotice("sb-agt_s1", ""); return e }(),                         // no generation
	}
	for i, ev := range stale {
		f.o.ingestSleepNotice(entry, ev)
		rawAfter, _ := f.ds.GetAgentEnvironment("agt_s1")
		envAfter, gensAfter := snapshot()
		if fmt.Sprint(envAfter) != fmt.Sprint(envBefore) || fmt.Sprint(gensAfter) != fmt.Sprint(gensBefore) || rawAfter.UpdatedAt != rawBefore.UpdatedAt {
			t.Fatalf("stale notification %d changed the record:\nbefore=%+v %v\nafter=%+v %v", i, envBefore, gensBefore, envAfter, gensAfter)
		}
	}
	// Retire or consume then a notification: also ignored (R3).
	if got := f.simWake("agt_s1"); got != "g2" {
		t.Fatalf("simulated wake consumed %q, want g2", got)
	}
	afterWake := f.states(t, env.ID)
	f.o.ingestSleepNotice(entry, committedNotice("sb-agt_s1", "g9"))
	if fmt.Sprint(f.states(t, env.ID)) != fmt.Sprint(afterWake) {
		t.Fatalf("a notification after the consume changed the generations: %v -> %v", afterWake, f.states(t, env.ID))
	}
	if e, _ := f.ds.GetAgentEnvironment("agt_s1"); e.SleepTier != "" || e.FilesystemGenerationID != "" {
		t.Fatalf("a notification after the wake re-armed the sleep record: %+v", e)
	}
	ignored := 0
	for _, s := range f.eventStatuses() {
		if strings.HasPrefix(s, "ignored:") {
			ignored++
		}
	}
	if ignored != len(stale)+1 {
		t.Fatalf("ignored events = %d (%v), want %d", ignored, f.eventStatuses(), len(stale)+1)
	}
}

func TestSleepPolicyDisabledDoesNothing(t *testing.T) {
	f := newPolFixture(t)
	f.o.cfg.SleepTiers = nil
	f.suspended(t, "agt_d1", "g1", "hot")
	f.o.sleepPolicyTick(f.fence, time.Now().UTC().Add(100*time.Hour))
	if f.o.sleepNoticeRelevant(committedNotice("sb-agt_d1", "g2")) {
		t.Fatal("notifications are relevant with sleep tiers disabled")
	}
	if f.rpcCall.Load() != 0 || len(f.eventStatuses()) != 0 {
		t.Fatalf("disabled controller acted: rpc=%d events=%v", f.rpcCall.Load(), f.eventStatuses())
	}
}

// --- Race tests (R1, R2, R3, R4) -----------------------------------------

func jitter(r *rand.Rand) { time.Sleep(time.Duration(r.Intn(400)) * time.Microsecond) }

// TestNotificationVsWakeRace: a provider commit and a wake race for the same
// agent 200 times. Whichever takes the agent first wins; the generation is
// consumed exactly once and never both.
func TestNotificationVsWakeRace(t *testing.T) {
	f := newPolFixture(t)
	f.suspended(t, "agt_r1", "g0", "hot")
	entry := f.o.remoteDrivers["cloud"]
	env, _ := f.ds.GetAgentEnvironment("agt_r1")
	var notifFirst, wakeFirst int
	for i := 0; i < 200; i++ {
		g, n := fmt.Sprintf("g%da", i+1), fmt.Sprintf("n%d", i+1)
		f.record(t, env.ID, "sb-agt_r1", g, "hot")
		r := rand.New(rand.NewSource(int64(i)))
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); jitter(r); f.o.ingestSleepNotice(entry, committedNotice("sb-agt_r1", n)) }()
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(rand.New(rand.NewSource(int64(i)+7)).Intn(400)) * time.Microsecond)
			f.simWake("agt_r1")
		}()
		wg.Wait()
		st := f.states(t, env.ID)
		switch {
		case st[g] == store.SleepGenerationConsumed && st[n] == "":
			wakeFirst++
		case st[g] == store.SleepGenerationSuperseded && st[n] == store.SleepGenerationConsumed:
			notifFirst++
		default:
			t.Fatalf("iteration %d: impossible generation states %s=%q %s=%q", i, g, st[g], n, st[n])
		}
		for id, s := range st {
			if s == store.SleepGenerationActive {
				t.Fatalf("iteration %d: generation %s still active after the wake", i, id)
			}
		}
		if e, _ := f.ds.GetAgentEnvironment("agt_r1"); e.SleepTier != "" || e.Demoting() {
			t.Fatalf("iteration %d: environment not cleared after the wake: %+v", i, e)
		}
	}
	t.Logf("wake first %d, notification first %d", wakeFirst, notifFirst)
}

// TestDemotionVsWakeRace: a yoke-initiated demotion and a wake race 200 times
// with latency injected into the demotion RPC (R1, R2).
func TestDemotionVsWakeRace(t *testing.T) {
	f := newPolFixture(t)
	f.suspended(t, "agt_r2", "g0", "hot")
	env, _ := f.ds.GetAgentEnvironment("agt_r2")
	r := rand.New(rand.NewSource(1))
	var rmu sync.Mutex
	f.rpcLat = func() { rmu.Lock(); d := time.Duration(r.Intn(500)) * time.Microsecond; rmu.Unlock(); time.Sleep(d) }
	var superseded, committed, noop int
	for i := 0; i < 200; i++ {
		g := fmt.Sprintf("g%da", i+1)
		f.record(t, env.ID, "sb-agt_r2", g, "hot")
		cur, _ := f.ds.GetAgentEnvironment("agt_r2")
		before := f.rpcSeq.Load()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-f.o.startSleepDemotion(f.fence, "agt_r2", cur, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
		}()
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(rand.New(rand.NewSource(int64(i)+3)).Intn(600)) * time.Microsecond)
			f.simWake("agt_r2")
		}()
		wg.Wait()
		d := fmt.Sprintf("d%d", before+1)
		st := f.states(t, env.ID)
		switch {
		case st[g] == store.SleepGenerationConsumed && st[d] == "":
			noop++
		case st[g] == store.SleepGenerationConsumed && st[d] == store.SleepGenerationSuperseded:
			superseded++ // R2: the response arrived after the consume
		case st[g] == store.SleepGenerationSuperseded && st[d] == store.SleepGenerationConsumed:
			committed++
		default:
			t.Fatalf("iteration %d: impossible generation states %s=%q %s=%q (all %v)", i, g, st[g], d, st[d], st)
		}
		for id, s := range st {
			if s == store.SleepGenerationActive {
				t.Fatalf("iteration %d: generation %s active after the wake (R2 violated)", i, id)
			}
		}
		if e, _ := f.ds.GetAgentEnvironment("agt_r2"); e.SleepTier != "" || e.Demoting() {
			t.Fatalf("iteration %d: environment not cleared: %+v", i, e)
		}
	}
	if !f.o.TestWaitSleepPolicyIdle(5 * time.Second) {
		t.Fatal("controller did not go idle")
	}
	t.Logf("wake won %d, demotion landed superseded %d, demotion committed first %d", noop, superseded, committed)
}

// TestDemotionVsRetireRace: retire cancels pending controller work (R4); a
// demotion that lands after a retire changes nothing.
func TestDemotionVsRetireRace(t *testing.T) {
	f := newPolFixture(t)
	r := rand.New(rand.NewSource(2))
	var rmu sync.Mutex
	f.rpcLat = func() { rmu.Lock(); d := time.Duration(r.Intn(500)) * time.Microsecond; rmu.Unlock(); time.Sleep(d) }
	for i := 0; i < 200; i++ {
		id := fmt.Sprintf("agt_rt%d", i)
		env := f.suspended(t, id, fmt.Sprintf("g%d", i), "hot")
		before := f.rpcSeq.Load()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-f.o.startSleepDemotion(f.fence, id, env, sandboxdriver.SleepTierCold, DemotionReasonHotCap)
		}()
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(rand.New(rand.NewSource(int64(i)+5)).Intn(600)) * time.Microsecond)
			f.o.sleepPolicyCancelAgent(id)
			if _, err := f.ds.RetireAgent(id, store.RetireRejectIfActive, time.Now().UTC()); err != nil {
				t.Errorf("RetireAgent: %v", err)
			}
		}()
		wg.Wait()
		d := fmt.Sprintf("d%d", before+1)
		g := fmt.Sprintf("g%d", i)
		st := f.states(t, env.ID)
		e, _ := f.ds.GetAgentEnvironment(id)
		if e.Demoting() {
			t.Fatalf("iteration %d: demotion marker left behind after retire: %+v", i, e)
		}
		active := ""
		for gid, s := range st {
			if s == store.SleepGenerationActive {
				active = gid
			}
		}
		switch {
		case st[d] == "": // the demotion never reached the commit
			if active != "" && active != g {
				t.Fatalf("iteration %d: unexpected active generation %q (%v)", i, active, st)
			}
		case st[d] == store.SleepGenerationActive && st[g] == store.SleepGenerationSuperseded: // committed before the retire
			if e.SleepTier != "cold" && e.SleepTier != "" {
				t.Fatalf("iteration %d: committed demotion but environment says %+v", i, e)
			}
		default:
			t.Fatalf("iteration %d: impossible states %s=%q %s=%q", i, g, st[g], d, st[d])
		}
	}
	if !f.o.TestWaitSleepPolicyIdle(5 * time.Second) {
		t.Fatal("controller did not go idle")
	}
}

// TestYokeDemotionTimeoutRecordsNothing: a demotion RPC that times out leaves the
// generation and tier untouched, clears the in-progress marker, and starts a
// cooldown so the next tick does not resend it at once.
func TestYokeDemotionTimeoutRecordsNothing(t *testing.T) {
	f := newPolFixture(t)
	f.o.cfg.SleepDemoteTimeout = 100 * time.Millisecond
	env := f.suspended(t, "agt_to", "g1", "hot")
	f.o.sleepPolicy.rpc = func(ctx context.Context, _ *remoteDriverEntry, _, _, _ string) (sandboxdriver.SuspendSandboxResp, error) {
		f.rpcCall.Add(1)
		<-ctx.Done()
		return sandboxdriver.SuspendSandboxResp{}, ctx.Err()
	}
	<-f.o.startSleepDemotion(f.fence, "agt_to", env, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
	e, _ := f.ds.GetAgentEnvironment("agt_to")
	if e.SleepTier != "hot" || e.FilesystemGenerationID != "g1" || e.Demoting() || e.DemotionState != "" {
		t.Fatalf("timed-out demotion changed the record: %+v", e)
	}
	if st := f.states(t, env.ID); len(st) != 1 || st["g1"] != store.SleepGenerationActive {
		t.Fatalf("timed-out demotion recorded a generation: %v", st)
	}
	if got := strings.Join(f.eventStatuses(), ","); got != "started,timed_out" {
		t.Fatalf("events = %s", got)
	}
	// Cooldown: an immediate retry does not send a second RPC.
	<-f.o.startSleepDemotion(f.fence, "agt_to", e, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
	if f.rpcCall.Load() != 1 {
		t.Fatalf("rpc calls = %d, want 1 (cooldown)", f.rpcCall.Load())
	}
}

// While the demotion RPC is in flight the environment shows demoting, the
// generation stays expected, and the hot accounting still counts the sandbox (R5).
func TestYokeDemotionNotInstant(t *testing.T) {
	f := newPolFixture(t)
	env := f.suspended(t, "agt_ni", "g1", "hot")
	release := make(chan struct{})
	entered := make(chan struct{})
	f.o.sleepPolicy.rpc = func(ctx context.Context, _ *remoteDriverEntry, sandboxID, target, _ string) (sandboxdriver.SuspendSandboxResp, error) {
		close(entered)
		<-release
		return sandboxdriver.SuspendSandboxResp{SandboxID: sandboxID, State: sandboxdriver.StateSuspended, Tier: target, FilesystemGenerationID: "d1"}, nil
	}
	done := f.o.startSleepDemotion(f.fence, "agt_ni", env, sandboxdriver.SleepTierCold, DemotionReasonHotCap)
	<-entered
	e, _ := f.ds.GetAgentEnvironment("agt_ni")
	if !e.Demoting() || e.DemotionInProgressReason != DemotionReasonHotCap || e.DemotionTargetTier != "cold" || e.SleepTier != "hot" || e.FilesystemGenerationID != "g1" {
		t.Fatalf("during the demotion: %+v", e)
	}
	list, _ := f.ds.ListSleepingEnvironments()
	cands, use := f.o.hotCapCandidatesForTest(list)
	if use.n != 1 || len(cands) != 1 || !cands[0].demoting {
		t.Fatalf("accounting during demotion: use=%+v cands=%+v", use, cands)
	}
	close(release)
	<-done
	e, _ = f.ds.GetAgentEnvironment("agt_ni")
	if e.Demoting() || e.SleepTier != "cold" || e.FilesystemGenerationID != "d1" {
		t.Fatalf("after commit: %+v", e)
	}
	list, _ = f.ds.ListSleepingEnvironments()
	if _, use := f.o.hotCapCandidatesForTest(list); use.n != 0 {
		t.Fatalf("a committed cold sandbox is still counted hot: %+v", use)
	}
}

func (o *Orchestrator) hotCapCandidatesForTest(list []store.SleepingEnvironment) ([]capCandidate, hotUse) {
	return o.hotCapCandidates(list, &remoteDriverEntry{name: "cloud"}, "", false, o.now())
}

// Ported review probe (B3): a crash between SetSleepDemotionFenced and commit
// leaves an expired in_progress marker; after restart, the controller reclaims
// it, demotes normally, and never hides the hot sandbox from the cap.
func TestReviewProbeStaleMarkerAfterCrash(t *testing.T) {
	f := newPolFixture(t)
	env := f.suspended(t, "agt_crash", "g1", "hot")
	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := f.ds.SetSleepDemotionFenced(f.fence, env.ID, "g1", "cold", DemotionReasonPolicy, old, old); err != nil {
		t.Fatal(err)
	}

	// Cap math BEFORE reclaim: cap count 1, one stale-demoting hot sandbox plus
	// one normal hot sandbox. Because the stale marker is expired under the lease,
	// hotCapCandidates must NOT mark it demoting and pickCapVictims must evict one.
	other := f.suspended(t, "agt_other", "h1", "hot")
	list, _ := f.ds.ListSleepingEnvironments()
	cands, use := f.o.hotCapCandidatesForTest(list)
	victims, ok := pickCapVictims(hotCap{count: 1}, use, cands, true)
	if !ok || len(victims) != 1 {
		t.Fatalf("cap=1 held_hot=2 (one expired marker): want 1 victim, got len=%d ok=%v cands=%+v", len(victims), ok, cands)
	}
	_ = other

	// "Restart": no run in flight in this process. Starting a demotion reclaims
	// the expired marker and proceeds to commit cold.
	env, _ = f.ds.GetAgentEnvironment("agt_crash")
	<-f.o.startSleepDemotion(f.fence, "agt_crash", env, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
	if f.rpcCall.Load() != 1 {
		t.Fatalf("stale marker blocked demotion: rpc calls=%d events=%v", f.rpcCall.Load(), f.eventStatuses())
	}
	after, _ := f.ds.GetAgentEnvironment("agt_crash")
	if after.SleepTier != "cold" || after.Demoting() {
		t.Fatalf("after stale-marker reclaim + demotion: %+v", after)
	}
}

// B3: expired markers are reclaimed on leader acquire and on each tick via
// sandbox.status (adopting a committed lower tier through G6, or clearing if
// still hot), while unexpired markers are left alone.
func TestExpiredMarkerReclaimOnLeaderAcquireAndTick(t *testing.T) {
	t.Run("leader_acquire_adopts_committed_lower_tier", func(t *testing.T) {
		f := newPolFixture(t)
		env := f.suspended(t, "agt_adopt", "g1", "hot")
		old := time.Now().UTC().Add(-48 * time.Hour)
		if err := f.ds.SetSleepDemotionFenced(f.fence, env.ID, "g1", "cold", DemotionReasonHotCap, old, old); err != nil {
			t.Fatal(err)
		}
		// Driver status poll reports cold at a new generation with empty Reason (M-c + B3).
		f.o.sleepPolicy.pollStatus = func(_ context.Context, _ *remoteDriverEntry, sb string) (remote.StateEvent, error) {
			return remote.StateEvent{
				SandboxID: sb, State: sandboxdriver.StateSuspended,
				SleepTier: "cold", FilesystemGenerationID: "g2-polled", HeldDiskBytes: 42, PlacementKey: "pk",
			}, nil
		}
		if err := f.o.TestReclaimExpiredSleepDemotions(context.Background()); err != nil {
			t.Fatal(err)
		}
		after, _ := f.ds.GetAgentEnvironment("agt_adopt")
		if after.SleepTier != "cold" || after.FilesystemGenerationID != "g2-polled" || after.Demoting() || after.DemotionReason != DemotionReasonHotCap {
			t.Fatalf("leader acquire did not adopt committed lower tier: %+v", after)
		}
		if g, err := f.ds.ActiveSleepGeneration(env.ID); err != nil || g.GenerationID != "g2-polled" {
			t.Fatalf("active gen = %+v err=%v", g, err)
		}
	})

	t.Run("leader_acquire_clears_still_hot_marker", func(t *testing.T) {
		f := newPolFixture(t)
		env := f.suspended(t, "agt_clear", "g1", "hot")
		old := time.Now().UTC().Add(-48 * time.Hour)
		if err := f.ds.SetSleepDemotionFenced(f.fence, env.ID, "g1", "cold", DemotionReasonPolicy, old, old); err != nil {
			t.Fatal(err)
		}
		f.o.sleepPolicy.pollStatus = func(_ context.Context, _ *remoteDriverEntry, sb string) (remote.StateEvent, error) {
			return remote.StateEvent{
				SandboxID: sb, State: sandboxdriver.StateSuspended,
				SleepTier: "hot", FilesystemGenerationID: "g1",
			}, nil
		}
		if err := f.o.TestReclaimExpiredSleepDemotions(context.Background()); err != nil {
			t.Fatal(err)
		}
		after, _ := f.ds.GetAgentEnvironment("agt_clear")
		if after.SleepTier != "hot" || after.FilesystemGenerationID != "g1" || after.Demoting() || after.DemotionState != "" {
			t.Fatalf("expired still-hot marker not cleared: %+v", after)
		}
		if got := strings.Join(f.eventStatuses(), ","); got != "timed_out" {
			t.Fatalf("events = %s, want timed_out", got)
		}
	})

	t.Run("tick_reclaims_expired_and_keeps_unexpired", func(t *testing.T) {
		f := newPolFixture(t)
		expEnv := f.suspended(t, "agt_texp", "g1", "hot")
		liveEnv := f.suspended(t, "agt_tlive", "h1", "hot")
		old := time.Now().UTC().Add(-48 * time.Hour)
		now := time.Now().UTC()
		if err := f.ds.SetSleepDemotionFenced(f.fence, expEnv.ID, "g1", "cold", DemotionReasonPolicy, old, old); err != nil {
			t.Fatal(err)
		}
		if err := f.ds.SetSleepDemotionFenced(f.fence, liveEnv.ID, "h1", "cold", DemotionReasonPolicy, now, now); err != nil {
			t.Fatal(err)
		}
		f.o.sleepPolicy.pollStatus = func(_ context.Context, _ *remoteDriverEntry, sb string) (remote.StateEvent, error) {
			return remote.StateEvent{SandboxID: sb, State: sandboxdriver.StateSuspended, SleepTier: "hot", FilesystemGenerationID: "g1"}, nil
		}
		f.o.sleepPolicyTick(f.fence, now)
		if !f.o.TestWaitSleepPolicyIdle(5 * time.Second) {
			t.Fatal("tick reclaim did not finish")
		}
		if e, _ := f.ds.GetAgentEnvironment("agt_texp"); e.Demoting() {
			t.Fatalf("expired marker not reclaimed on tick: %+v", e)
		}
		if e, _ := f.ds.GetAgentEnvironment("agt_tlive"); !e.Demoting() {
			t.Fatalf("unexpired marker was cleared early: %+v", e)
		}
	})
}

// Ported review probe (B1): when a wake runs during the demotion RPC window:
//  1. A conformant driver receives expected_filesystem_generation_id and refuses
//     with STATE_LOST without suspending the running sandbox.
//  2. Belt and braces: if a non-conformant driver ignores the expected
//     generation and suspends the running sandbox anyway, yoke polls status on
//     the superseded commit and routes the frozen sandbox out of "running" to
//     recovery (reap_pending or degraded when snapshot_pending).
func TestReviewProbeWakeInterleavesDemotionRPC(t *testing.T) {
	t.Run("conformant_driver_refuses_with_expected_generation", func(t *testing.T) {
		f := newPolFixture(t)
		env := f.suspended(t, "agt_il1", "g1", "hot")
		inRPC := make(chan struct{})
		release := make(chan struct{})
		var gotExpected string
		f.o.sleepPolicy.rpc = func(ctx context.Context, _ *remoteDriverEntry, sb, target, expectedGen string) (sandboxdriver.SuspendSandboxResp, error) {
			gotExpected = expectedGen
			close(inRPC)
			<-release
			// Conformant driver: sandbox was resumed meanwhile, so expectedGen is rejected with STATE_LOST.
			return sandboxdriver.SuspendSandboxResp{}, &sandboxdriver.StateError{
				Kind: sandboxdriver.ErrStateLost,
				Data: sandboxdriver.StateErrorData{FilesystemGenerationID: expectedGen, Detail: "sandbox is running"},
			}
		}
		done := f.o.startSleepDemotion(f.fence, "agt_il1", env, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
		<-inRPC
		woke := f.simWake("agt_il1")
		close(release)
		<-done

		if gotExpected != "g1" {
			t.Fatalf("demotion RPC expected_filesystem_generation_id = %q, want g1", gotExpected)
		}
		if woke != "g1" {
			t.Fatalf("wake consumed %q, want g1", woke)
		}
		e, _ := f.ds.GetAgentEnvironment("agt_il1")
		if e.State != "running" || e.SleepTier != "" || e.Demoting() {
			t.Fatalf("running sandbox disturbed after driver-refused late demotion: %+v", e)
		}
		if got := strings.Join(f.eventStatuses(), ","); got != "started,superseded" {
			t.Fatalf("events = %s, want started,superseded", got)
		}
	})

	for _, snapPending := range []bool{false, true} {
		name := "belt_and_braces_reap_pending"
		wantState := "reap_pending"
		if snapPending {
			name = "belt_and_braces_degraded_when_snapshot_pending"
			wantState = "degraded"
		}
		t.Run(name, func(t *testing.T) {
			f := newPolFixture(t)
			env := f.suspended(t, "agt_il2", "g1", "hot")
			inRPC := make(chan struct{})
			release := make(chan struct{})
			base := f.o.sleepPolicy.rpc
			f.o.sleepPolicy.rpc = func(ctx context.Context, e *remoteDriverEntry, sb, target, expectedGen string) (sandboxdriver.SuspendSandboxResp, error) {
				close(inRPC)
				<-release
				// Faulty driver ignores expectedGen and freezes the running sandbox anyway.
				return base(ctx, e, sb, target, expectedGen)
			}
			f.o.sleepPolicy.pollStatus = func(_ context.Context, _ *remoteDriverEntry, sb string) (remote.StateEvent, error) {
				return remote.StateEvent{SandboxID: sb, State: sandboxdriver.StateSuspended, SleepTier: "cold", FilesystemGenerationID: "d1"}, nil
			}
			done := f.o.startSleepDemotion(f.fence, "agt_il2", env, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
			<-inRPC
			woke := f.simWake("agt_il2")
			if snapPending {
				_ = f.ds.SetEnvironmentSnapshotPendingFenced(f.fence, env.ID, true, time.Now().UTC())
			}
			close(release)
			<-done

			if woke != "g1" {
				t.Fatalf("wake consumed %q, want g1", woke)
			}
			e, _ := f.ds.GetAgentEnvironment("agt_il2")
			if e.State != wantState {
				t.Fatalf("belt-and-braces did not route frozen sandbox to %s: got state=%q env=%+v", wantState, e.State, e)
			}
			if st := f.states(t, env.ID); st["d1"] != store.SleepGenerationSuperseded {
				t.Fatalf("superseded generation not recorded: %v", st)
			}
		})
	}
}

// M-c: when a demotion RPC times out and the subsequent sandbox.status poll
// (with empty Reason and empty DemotionState) reports a strictly lower tier and
// new generation, yoke adopts it through CommitSleepDemotionFenced.
func TestYokeDemotionTimeoutPolledStatusAdoptsCommittedLowerTier(t *testing.T) {
	f := newPolFixture(t)
	f.o.cfg.SleepDemoteTimeout = 60 * time.Millisecond
	env := f.suspended(t, "agt_mc", "g1", "hot")
	f.o.sleepPolicy.rpc = func(ctx context.Context, _ *remoteDriverEntry, _, _, _ string) (sandboxdriver.SuspendSandboxResp, error) {
		<-ctx.Done()
		return sandboxdriver.SuspendSandboxResp{}, ctx.Err()
	}
	f.o.sleepPolicy.pollStatus = func(_ context.Context, _ *remoteDriverEntry, sb string) (remote.StateEvent, error) {
		return remote.StateEvent{
			SandboxID: sb, State: sandboxdriver.StateSuspended,
			SleepTier: "cold", FilesystemGenerationID: "d_polled", HeldDiskBytes: 17, PlacementKey: "pk",
		}, nil
	}
	<-f.o.startSleepDemotion(f.fence, "agt_mc", env, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
	e, _ := f.ds.GetAgentEnvironment("agt_mc")
	if e.SleepTier != "cold" || e.FilesystemGenerationID != "d_polled" || e.Demoting() || e.HeldDiskBytes != 17 || e.DemotionReason != DemotionReasonPolicy {
		t.Fatalf("polled committed lower tier was not adopted: %+v", e)
	}
	if got := strings.Join(f.eventStatuses(), ","); got != "started,timed_out,committed" {
		t.Fatalf("events = %s, want started,timed_out,committed", got)
	}
	list, _ := f.ds.ListSleepingEnvironments()
	if _, use := f.o.hotCapCandidatesForTest(list); use.n != 0 {
		t.Fatalf("phantom hot sandbox still counted after polled adoption: %+v", use)
	}
}

// Kills mutant M9 (dropping Step-1 record re-check):
//  1. If a wake already won before Step 1 runs, Step 1 returns without issuing
//     a SetSleepDemotionFenced store write (and without an error field).
//  2. If the agent is already marked retired while environments.state is still
//     suspended at the old generation, Step 1 refuses BEFORE SetSleepDemotionFenced
//     (which only inspects environments) and sends zero demotion RPCs.
func TestStep1RecordRecheckSkipsStoreWriteAndBlocksRetiredAgent(t *testing.T) {
	t.Run("woken_before_step1_skips_set_marker", func(t *testing.T) {
		f := newPolFixture(t)
		env := f.suspended(t, "agt_m9a", "g1", "hot")
		var setCalls atomic.Int32
		f.o.sleepPolicy.onSetMark = func(_, _, _ string) { setCalls.Add(1) }
		f.simWake("agt_m9a")
		<-f.o.startSleepDemotion(f.fence, "agt_m9a", env, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
		if setCalls.Load() != 0 {
			t.Fatalf("Step 1 failed to short-circuit woken env: SetSleepDemotionFenced called %d times", setCalls.Load())
		}
		if f.rpcCall.Load() != 0 {
			t.Fatalf("unexpected RPC call: %d", f.rpcCall.Load())
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.events) != 1 || f.events[0].Payload["status"] != "ignored" || f.events[0].Payload["error"] != nil {
			t.Fatalf("expected clean Step-1 ignored event without store error, got %+v", f.events)
		}
	})

	t.Run("retired_agent_with_suspended_env_blocked_in_step1", func(t *testing.T) {
		f := newPolFixture(t)
		env := f.suspended(t, "agt_m9b", "g1", "hot")
		if _, err := f.ds.RetireAgent("agt_m9b", store.RetireRejectIfActive, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		var setCalls atomic.Int32
		f.o.sleepPolicy.onSetMark = func(_, _, _ string) { setCalls.Add(1) }
		<-f.o.startSleepDemotion(f.fence, "agt_m9b", env, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
		if setCalls.Load() != 0 || f.rpcCall.Load() != 0 {
			t.Fatalf("Step 1 did not block retired agent with suspended env: setCalls=%d rpcCalls=%d", setCalls.Load(), f.rpcCall.Load())
		}
	})
}

// Minor #4: per-sandbox FIFO notice queues with bounded lock timeout prevent a
// stuck agent lock from head-of-line blocking notifications for other agents.
func TestSleepNoticesDoNotHeadOfLineBlockAcrossAgents(t *testing.T) {
	f := newPolFixture(t)
	f.o.sleepPolicy.noticeLockTimeout = 80 * time.Millisecond
	f.suspended(t, "agt_slow", "g1", "hot")
	f.suspended(t, "agt_fast", "h1", "hot")
	entry := f.o.remoteDrivers["cloud"]

	slowMu := f.o.agentReconcileLock("agt_slow")
	slowMu.Lock()
	defer slowMu.Unlock()

	f.o.enqueueSleepNotice(entry, committedNotice("sb-agt_slow", "g2"))
	f.o.enqueueSleepNotice(entry, committedNotice("sb-agt_fast", "h2"))

	// agt_fast must commit while agt_slow's lock is still held.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if e, _ := f.ds.GetAgentEnvironment("agt_fast"); e.SleepTier == "cold" && e.FilesystemGenerationID == "h2" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if e, _ := f.ds.GetAgentEnvironment("agt_fast"); e.SleepTier != "cold" {
		t.Fatalf("agt_fast notice was head-of-line blocked by agt_slow: %+v", e)
	}
	// agt_slow's notice must also exit cleanly via noticeLockTimeout instead of hanging.
	if !f.o.TestWaitSleepPolicyIdle(2 * time.Second) {
		t.Fatal("slow notice did not time out cleanly")
	}
}

// Minor #5: sleepPolicyContext is scoped to the leader lease, so losing
// leadership cancels any in-flight demotion RPC immediately.
func TestSleepPolicyLeaseLossCancelsInFlightDemotion(t *testing.T) {
	f := newPolFixture(t)
	env := f.suspended(t, "agt_ll", "g1", "hot")
	inRPC := make(chan struct{})
	canceled := make(chan struct{})
	f.o.sleepPolicy.rpc = func(ctx context.Context, _ *remoteDriverEntry, _, _, _ string) (sandboxdriver.SuspendSandboxResp, error) {
		close(inRPC)
		<-ctx.Done()
		close(canceled)
		return sandboxdriver.SuspendSandboxResp{}, ctx.Err()
	}
	done := f.o.startSleepDemotion(f.fence, "agt_ll", env, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
	<-inRPC
	f.o.leader.MarkLost()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("lease loss did not cancel in-flight demotion RPC")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("demotion run did not exit after lease loss")
	}
}

// A long-running provider demotion whose duration exceeds one marker lease
// (or whose driver reports an older or zero demotion_started_at) must have its
// marker refreshed with yoke's time whenever sandbox.status reports in_progress
// for the same generation, so yoke never clears it or starts a second demotion.
func TestLongProviderDemotionRefreshesMarkerWithYokeTime(t *testing.T) {
	for _, tc := range []struct {
		name              string
		reportedStartedAt func(t0 time.Time) time.Time
		viaStartDemotion  bool
	}{
		{"reclaim_refreshes_stale_driver_timestamp", func(t0 time.Time) time.Time { return t0 }, false},
		{"reclaim_refreshes_zero_driver_timestamp", func(time.Time) time.Time { return time.Time{} }, false},
		{"start_demotion_refreshes_and_skips_duplicate_rpc", func(t0 time.Time) time.Time { return t0 }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPolFixture(t)
			f.o.cfg.SleepDemoteTimeout = 200 * time.Millisecond // lease = 250ms
			t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
			var clockMu sync.Mutex
			now := t0
			f.o.cfg.Now = func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return now
			}
			env := f.suspended(t, "agt_long", "g1", "hot")
			// Provider marks in_progress at t0.
			if err := f.ds.SetSleepDemotionFenced(f.fence, env.ID, "g1", "cold", sandboxdriver.DemotionReasonNodeDrain, t0, t0); err != nil {
				t.Fatal(err)
			}

			// Advance yoke's clock well past t0 + lease (10m >> 250ms).
			t1 := t0.Add(10 * time.Minute)
			clockMu.Lock()
			now = t1
			clockMu.Unlock()

			var pollCalls atomic.Int32
			f.o.sleepPolicy.pollStatus = func(_ context.Context, _ *remoteDriverEntry, sb string) (remote.StateEvent, error) {
				pollCalls.Add(1)
				return remote.StateEvent{
					SandboxID:              sb,
					State:                  sandboxdriver.StateSuspended,
					SleepTier:              "hot",
					FilesystemGenerationID: "g1",
					DemotionState:          sandboxdriver.DemotionStateInProgress,
					DemotionTargetTier:     "cold",
					DemotionStartedAt:      tc.reportedStartedAt(t0),
				}, nil
			}

			if tc.viaStartDemotion {
				cur, _ := f.ds.GetAgentEnvironment("agt_long")
				<-f.o.startSleepDemotion(f.fence, "agt_long", cur, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
			} else {
				if err := f.o.TestReclaimExpiredSleepDemotions(context.Background()); err != nil {
					t.Fatal(err)
				}
			}

			if pollCalls.Load() != 1 {
				t.Fatalf("pollStatus calls = %d, want 1", pollCalls.Load())
			}
			if f.rpcCall.Load() != 0 {
				t.Fatalf("duplicate demotion RPC issued during long provider demotion: %d", f.rpcCall.Load())
			}
			after, _ := f.ds.GetAgentEnvironment("agt_long")
			if !after.Demoting() || after.DemotionExpired(t1, f.o.sleepDemotionLease()) {
				t.Fatalf("marker was not refreshed with yoke time %s: %+v", t1, after)
			}
			gotStarted := parseSleepTime(after.DemotionStartedAt)
			if !gotStarted.Equal(t1) {
				t.Fatalf("DemotionStartedAt = %s, want yoke time %s", gotStarted, t1)
			}
			if got := strings.Join(f.eventStatuses(), ","); got != "" {
				t.Fatalf("unexpected demotion events on refresh: %s", got)
			}

			// A subsequent tick while within the refreshed lease must neither
			// reclaim nor start a duplicate demotion RPC.
			f.o.sleepPolicyTick(f.fence, t1.Add(50*time.Millisecond))
			if !f.o.TestWaitSleepPolicyIdle(5 * time.Second) {
				t.Fatal("controller did not go idle")
			}
			if f.rpcCall.Load() != 0 {
				t.Fatalf("tick started duplicate RPC after refresh: %d", f.rpcCall.Load())
			}
		})
	}
}

// When an in-flight demotion does not exit within the retire wait bound after
// context cancellation, retire logs a warning and proceeds so teardown never
// hangs forever; drivers serialize destroy behind any in-flight demotion.
func TestRetireCancelAndWaitLogsTimeout(t *testing.T) {
	f := newPolFixture(t)
	f.o.sleepPolicy.retireWaitBound = 50 * time.Millisecond
	var logMu sync.Mutex
	var logs []string
	f.o.sleepPolicy.logf = func(format string, args ...any) {
		logMu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		logMu.Unlock()
	}

	env := f.suspended(t, "agt_rto", "g1", "hot")
	entered := make(chan struct{})
	release := make(chan struct{})
	f.o.sleepPolicy.rpc = func(_ context.Context, _ *remoteDriverEntry, sb, target, _ string) (sandboxdriver.SuspendSandboxResp, error) {
		close(entered)
		<-release // intentionally ignore ctx.Done() to simulate an unresponsive driver RPC
		return sandboxdriver.SuspendSandboxResp{SandboxID: sb, State: sandboxdriver.StateSuspended, Tier: target, FilesystemGenerationID: "d_late"}, nil
	}
	done := f.o.startSleepDemotion(f.fence, "agt_rto", env, sandboxdriver.SleepTierCold, DemotionReasonPolicy)
	<-entered

	start := time.Now()
	f.o.sleepPolicyCancelAndWaitAgent(context.Background(), "agt_rto")
	elapsed := time.Since(start)
	if elapsed < 40*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("retire wait duration = %s, want ~50ms", elapsed)
	}

	close(release)
	<-done

	logMu.Lock()
	joined := strings.Join(logs, "")
	logMu.Unlock()
	if !strings.Contains(joined, "WARNING") || !strings.Contains(joined, "agt_rto") || !strings.Contains(joined, "timed out") || !strings.Contains(joined, "serialize destroy") {
		t.Fatalf("expected retire timeout warning log, got %q", joined)
	}
}

// Leader-acquire reclaim must skip agents that already have a live demotion or
// reclaim run (matching startSleepDemotionReclaim on the tick path), while
// still reclaiming expired markers for idle agents.
func TestLeaderAcquireReclaimSkipsLiveRun(t *testing.T) {
	f := newPolFixture(t)
	liveEnv := f.suspended(t, "agt_live", "g1", "hot")
	idleEnv := f.suspended(t, "agt_idle", "h1", "hot")

	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := f.ds.SetSleepDemotionFenced(f.fence, liveEnv.ID, "g1", "cold", DemotionReasonPolicy, old, old); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.SetSleepDemotionFenced(f.fence, idleEnv.ID, "h1", "cold", DemotionReasonPolicy, old, old); err != nil {
		t.Fatal(err)
	}

	// Register a live run for agt_live.
	liveDone := make(chan struct{})
	f.o.sleepPolicy.mu.Lock()
	if f.o.sleepPolicy.runs == nil {
		f.o.sleepPolicy.runs = map[string]*sleepDemotionRun{}
	}
	f.o.sleepPolicy.runs["agt_live"] = &sleepDemotionRun{cancel: func() {}, done: liveDone}
	f.o.sleepPolicy.mu.Unlock()
	t.Cleanup(func() {
		f.o.sleepPolicy.mu.Lock()
		delete(f.o.sleepPolicy.runs, "agt_live")
		f.o.sleepPolicy.mu.Unlock()
		close(liveDone)
	})

	var polledMu sync.Mutex
	var polled []string
	f.o.sleepPolicy.pollStatus = func(_ context.Context, _ *remoteDriverEntry, sb string) (remote.StateEvent, error) {
		polledMu.Lock()
		polled = append(polled, sb)
		polledMu.Unlock()
		return remote.StateEvent{SandboxID: sb, State: sandboxdriver.StateSuspended, SleepTier: "hot", FilesystemGenerationID: "h1"}, nil
	}

	if err := f.o.TestReclaimExpiredSleepDemotions(context.Background()); err != nil {
		t.Fatal(err)
	}

	polledMu.Lock()
	gotPolled := append([]string(nil), polled...)
	polledMu.Unlock()
	if len(gotPolled) != 1 || gotPolled[0] != "sb-agt_idle" {
		t.Fatalf("leader-acquire reclaim polled %v, want only [sb-agt_idle] (must skip live run)", gotPolled)
	}
	if e, _ := f.ds.GetAgentEnvironment("agt_live"); !e.Demoting() {
		t.Fatalf("agt_live marker was touched despite live run: %+v", e)
	}
	if e, _ := f.ds.GetAgentEnvironment("agt_idle"); e.Demoting() {
		t.Fatalf("agt_idle expired marker was not reclaimed: %+v", e)
	}
}
