package store

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func (f *sleepFenceFixture) env(t *testing.T) Environment {
	t.Helper()
	e, err := f.ds.getEnvironmentByID(f.envID)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (f *sleepFenceFixture) commit(gen, tier, by string, expected string, recordSuperseded bool) (SleepDemotionOutcome, int64, error) {
	return f.ds.CommitSleepDemotionFenced(f.fence, f.envID, expected,
		SleepGeneration{GenerationID: gen, Tier: tier, MintedBy: by},
		SleepEnvUpdate{HeldMemoryBytes: 0, HeldDiskBytes: 5, PlacementKey: "pk-a", DemotionReason: "node_drain"},
		recordSuperseded, f.now.Add(time.Minute))
}

func TestSleepDemotionInProgressLeavesTierAndGenerationUntouched(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	before := f.env(t)
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g1", "cold", "memory_pressure", f.now, f.now); err != nil {
		t.Fatal(err)
	}
	e := f.env(t)
	if !e.Demoting() || e.DemotionTargetTier != "cold" || e.DemotionInProgressReason != "memory_pressure" || e.DemotionReason != "" || e.DemotionStartedAt == "" {
		t.Fatalf("marker not recorded: %+v", e)
	}
	if e.SleepTier != before.SleepTier || e.FilesystemGenerationID != before.FilesystemGenerationID ||
		e.HeldMemoryBytes != before.HeldMemoryBytes || e.SleepSeq != before.SleepSeq || e.TierEnteredAt != before.TierEnteredAt {
		t.Fatalf("in-progress changed tier, generation, held cost or sequence: before=%+v after=%+v", before, e)
	}
	if g, err := f.ds.ActiveSleepGeneration(f.envID); err != nil || g.GenerationID != "g1" {
		t.Fatalf("active generation = %+v, %v", g, err)
	}
	if err := f.ds.ClearSleepDemotionFenced(f.fence, f.envID, "g1", f.now); err != nil {
		t.Fatal(err)
	}
	if e := f.env(t); e.Demoting() || e.DemotionState != "" || e.DemotionInProgressReason != "" {
		t.Fatalf("marker not cleared: %+v", e)
	}
}

func TestSleepDemotionClearPreservesCommittedReason(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	out, _, err := f.ds.CommitSleepDemotionFenced(f.fence, f.envID, "g1",
		SleepGeneration{GenerationID: "g2", Tier: "warm", MintedBy: SleepMintedByNotify},
		SleepEnvUpdate{HeldMemoryBytes: 0, HeldDiskBytes: 5, PlacementKey: "pk-a", DemotionReason: "memory_pressure"},
		false, f.now.Add(time.Second))
	if err != nil || out != SleepDemotionCommitted {
		t.Fatalf("first commit = %v, %v", out, err)
	}
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g2", "cold", "policy", f.now.Add(2*time.Second), f.now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	e := f.env(t)
	if e.DemotionReason != "memory_pressure" || e.DemotionInProgressReason != "policy" {
		t.Fatalf("in-progress clobbered committed reason: %+v", e)
	}
	if err := f.ds.ClearSleepDemotionFenced(f.fence, f.envID, "g2", f.now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	e = f.env(t)
	if e.Demoting() || e.DemotionInProgressReason != "" {
		t.Fatalf("in-progress marker not cleared: %+v", e)
	}
	if e.DemotionReason != "memory_pressure" {
		t.Fatalf("clear wiped committed demotion_reason: got %q, want %q", e.DemotionReason, "memory_pressure")
	}
}

func TestSleepDemotionLeaseExpiry(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g1", "cold", "policy", f.now, f.now); err != nil {
		t.Fatal(err)
	}
	e := f.env(t)
	lease := 2 * time.Minute
	if e.DemotionExpired(f.now.Add(time.Minute), lease) || !e.DemotingAt(f.now.Add(time.Minute), lease) {
		t.Fatalf("marker expired before lease elapsed: %+v", e)
	}
	if !e.DemotionExpired(f.now.Add(lease), lease) || e.DemotingAt(f.now.Add(lease), lease) {
		t.Fatalf("marker should expire at lease boundary: %+v", e)
	}
	// Malformed/empty demotion_started_at on a live marker is treated as expired.
	bad := e
	bad.DemotionStartedAt = ""
	if !bad.DemotionExpired(f.now, lease) {
		t.Fatal("missing demotion_started_at should be treated as expired")
	}
}

func TestSleepDemotionGuards(t *testing.T) {
	f := newSleepFenceFixture(t)
	// not suspended yet
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g1", "cold", "policy", f.now, f.now); !errors.Is(err, ErrDemotionNotSuspended) {
		t.Fatalf("unsuspended env: %v", err)
	}
	f.record(t, "g1", "hot", nil)
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "other", "cold", "policy", f.now, f.now); !errors.Is(err, ErrGenerationNotActive) {
		t.Fatalf("wrong generation: %v", err)
	}
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g1", "hot", "policy", f.now, f.now); !errors.Is(err, ErrDemotionNotLower) {
		t.Fatalf("same tier: %v", err)
	}
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g1", "bogus", "policy", f.now, f.now); err == nil {
		t.Fatal("invalid target accepted")
	}
	stale := LeaderFence{LeaseKey: f.fence.LeaseKey, HolderID: f.fence.HolderID, FenceToken: f.fence.FenceToken + 7}
	if err := f.ds.SetSleepDemotionFenced(stale, f.envID, "g1", "cold", "policy", f.now, f.now); err == nil {
		t.Fatal("stale fence wrote a marker")
	}
}

func TestSleepDemotionCommitMintsNewActiveGeneration(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", &SleepHold{SessionKey: "sess-1", HolderID: SleepHoldHolderID("agt_sleep_1", "g1"), TTL: time.Minute})
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g1", "cold", "node_drain", f.now, f.now); err != nil {
		t.Fatal(err)
	}
	out, seq, err := f.commit("g2", "cold", SleepMintedByNotify, "g1", false)
	if err != nil || out != SleepDemotionCommitted {
		t.Fatalf("commit = %v, %v", out, err)
	}
	e := f.env(t)
	if e.SleepTier != "cold" || e.FilesystemGenerationID != "g2" || e.SleepSeq != seq || e.Demoting() || e.DemotionState != "" ||
		e.HeldMemoryBytes != 0 || e.HeldDiskBytes != 5 || e.DemotionReason != "node_drain" || e.State != "suspended" {
		t.Fatalf("environment after commit: %+v", e)
	}
	gens, _ := f.ds.ListSleepGenerations(f.envID)
	if len(gens) != 2 || gens[0].State != SleepGenerationSuperseded || gens[1].State != SleepGenerationActive || gens[1].MintedBy != SleepMintedByNotify {
		t.Fatalf("generations = %+v", gens)
	}
	// The hot generation's session-lease hold is released with the demotion.
	if _, err := f.ds.AcquireSessionLease("sess-1", "someone-else", "headless", time.Minute, f.now); err != nil {
		t.Fatalf("hold not released by demotion: %v", err)
	}
}

func TestSleepDemotionCommitRejections(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	// G1: the active generation itself, and any generation seen before, is reused.
	if _, _, err := f.commit("g1", "cold", SleepMintedByNotify, "g1", false); !errors.Is(err, ErrGenerationReused) {
		t.Fatalf("replayed active generation: %v", err)
	}
	// G6: not strictly lower.
	if _, _, err := f.commit("g2", "hot", SleepMintedByNotify, "g1", false); !errors.Is(err, ErrDemotionNotLower) {
		t.Fatalf("same tier: %v", err)
	}
	if _, _, err := f.commit("g2", "cold", SleepMintedByNotify, "g1", false); err != nil {
		t.Fatal(err)
	}
	// Out of order and replayed after a newer generation: nothing changes.
	for _, gen := range []string{"g1", "g2"} {
		if _, _, err := f.commit(gen, "cold", SleepMintedByNotify, "g2", false); !errors.Is(err, ErrGenerationReused) {
			t.Fatalf("replay of %s: %v", gen, err)
		}
	}
	if _, _, err := f.commit("g3", "cold", SleepMintedByNotify, "g2", false); !errors.Is(err, ErrDemotionNotLower) {
		t.Fatalf("cold to cold: %v", err)
	}
	if e := f.env(t); e.FilesystemGenerationID != "g2" || e.SleepTier != "cold" {
		t.Fatalf("rejected commits changed the record: %+v", e)
	}
}

func TestSleepDemotionAfterConsumeIsSupersededOrRejected(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); err != nil {
		t.Fatal(err)
	}
	// A notification (recordSuperseded=false) after the consume changes nothing.
	if _, _, err := f.commit("g2", "cold", SleepMintedByNotify, "g1", false); !errors.Is(err, ErrGenerationNotActive) {
		t.Fatalf("notification after consume: %v", err)
	}
	if gens, _ := f.ds.ListSleepGenerations(f.envID); len(gens) != 1 {
		t.Fatalf("notification after consume inserted a row: %+v", gens)
	}
	// A demotion this daemon started records its generation as superseded (R2).
	out, _, err := f.commit("g2", "cold", SleepMintedByDemote, "g1", true)
	if err != nil || out != SleepDemotionSuperseded {
		t.Fatalf("own demotion after consume = %v, %v", out, err)
	}
	gens, _ := f.ds.ListSleepGenerations(f.envID)
	if len(gens) != 2 || gens[1].GenerationID != "g2" || gens[1].State != SleepGenerationSuperseded {
		t.Fatalf("generations = %+v", gens)
	}
	if _, err := f.ds.ActiveSleepGeneration(f.envID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a superseded demotion became active: %v", err)
	}
	// The generation can never be handed out again.
	if _, _, err := f.commit("g2", "cold", SleepMintedByDemote, "g1", true); !errors.Is(err, ErrGenerationReused) {
		t.Fatalf("reuse of superseded generation: %v", err)
	}
}

// Rule R2 (M-d): a late demotion response for g1 arriving AFTER a wake consumed
// g1 and the agent re-suspended at a new active generation g2 must record d1 as
// superseded and leave g2 active at hot.
func TestSleepDemotionSupersededAfterWakeAndResuspend(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.FinishSleepWakeFenced(f.fence, f.envID, "hot_wake", SleepHeld{}, f.now.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	f.record(t, "g2", "hot", nil)

	// A notification (recordSuperseded=false) tied to g1 must be refused and leave g2 active.
	if _, _, err := f.commit("n1", "cold", SleepMintedByNotify, "g1", false); !errors.Is(err, ErrGenerationNotActive) {
		t.Fatalf("late notification for g1 while g2 active: want ErrGenerationNotActive, got %v", err)
	}
	// A yoke-initiated demotion (recordSuperseded=true) for g1 must record d1 as
	// superseded and MUST NOT replace active generation g2.
	out, _, err := f.commit("d1", "cold", SleepMintedByDemote, "g1", true)
	if err != nil || out != SleepDemotionSuperseded {
		t.Fatalf("late demotion commit for g1 while g2 active: got outcome=%q err=%v, want superseded", out, err)
	}
	active, err := f.ds.ActiveSleepGeneration(f.envID)
	if err != nil || active.GenerationID != "g2" || active.Tier != "hot" {
		t.Fatalf("active generation after late g1 demotion = %+v, %v (want g2/hot)", active, err)
	}
	e := f.env(t)
	if e.FilesystemGenerationID != "g2" || e.SleepTier != "hot" || e.State != "suspended" {
		t.Fatalf("environment altered by late g1 demotion: %+v", e)
	}
	gens, _ := f.ds.ListSleepGenerations(f.envID)
	foundD1 := false
	for _, g := range gens {
		if g.GenerationID == "d1" {
			foundD1 = true
			if g.State != SleepGenerationSuperseded {
				t.Fatalf("d1 state = %q, want superseded", g.State)
			}
		}
	}
	if !foundD1 {
		t.Fatalf("d1 was not recorded as superseded: %+v", gens)
	}
}

func TestSleepDemotionClearGuardedByGeneration(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g1", "cold", "policy", f.now, f.now); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.ClearSleepDemotionFenced(f.fence, f.envID, "stale", f.now); err != nil {
		t.Fatal(err)
	}
	if !f.env(t).Demoting() {
		t.Fatal("clear for another generation removed the marker")
	}
}

// A marker left behind by a wake never reads as live on a later generation.
func TestSleepDemotionMarkerDoesNotSurviveANewGeneration(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g1", "cold", "policy", f.now, f.now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.FinishSleepWakeFenced(f.fence, f.envID, "hot_wake", SleepHeld{}, f.now); err != nil {
		t.Fatal(err)
	}
	f.record(t, "g3", "hot", nil)
	if e := f.env(t); e.Demoting() {
		t.Fatalf("stale marker reads as live on the new generation: %+v", e)
	}
}

func TestListSleepingEnvironmentsAndBySandbox(t *testing.T) {
	f := newSleepFenceFixture(t)
	if l, err := f.ds.ListSleepingEnvironments(); err != nil || len(l) != 0 {
		t.Fatalf("before suspend: %+v %v", l, err)
	}
	f.record(t, "g1", "hot", nil)
	l, err := f.ds.ListSleepingEnvironments()
	if err != nil || len(l) != 1 || l[0].AgentID != "agt_sleep_1" || l[0].Env.SleepTier != "hot" {
		t.Fatalf("list = %+v, %v", l, err)
	}
	se, err := f.ds.SleepEnvironmentBySandbox("cloud", "sb-1")
	if err != nil || se.AgentID != "agt_sleep_1" {
		t.Fatalf("by sandbox = %+v, %v", se, err)
	}
	if _, err := f.ds.SleepEnvironmentBySandbox("cloud", "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown sandbox: %v", err)
	}
}

// Many racing demotion commits for one active generation: exactly one wins.
func TestConcurrentDemotionCommitExactlyOneWins(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	var wins, rejected atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, err := f.commit(fmt.Sprintf("n%d", i), "cold", SleepMintedByNotify, "g1", false)
			if err == nil {
				wins.Add(1)
			} else {
				rejected.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 || rejected.Load() != 31 {
		t.Fatalf("wins=%d rejected=%d, want exactly one commit", wins.Load(), rejected.Load())
	}
}
