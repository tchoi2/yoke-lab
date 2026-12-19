package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type sleepFenceFixture struct {
	ds    *DaemonStore
	fence LeaderFence
	envID string
	now   time.Time
}

func newSleepFenceFixture(t *testing.T) *sleepFenceFixture {
	t.Helper()
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(LeaderLeaseKey, "orch-sleep", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	det, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:           Agent{ID: "agt_sleep_1", Name: "sleep", Harness: "yoke-native", State: AgentStateIdleWarm},
		WorkDir:         "/tmp/sleep-repo",
		EnvironmentKind: EnvKindRemoteSandbox,
		DriverName:      "cloud",
		IsolationLevel:  "I3",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	return &sleepFenceFixture{ds: ds, fence: fence, envID: det.Environment.ID, now: now}
}

func (f *sleepFenceFixture) record(t *testing.T, gen, tier string, hold *SleepHold) int64 {
	t.Helper()
	seq, err := f.ds.RecordSleepGenerationFenced(f.fence, f.envID,
		SleepGeneration{GenerationID: gen, Tier: tier, MintedBy: SleepMintedBySuspend},
		SleepEnvUpdate{SuspendedSnapshotID: "snap-1", HeldMemoryBytes: 7, PlacementKey: "pk-a", SandboxID: "sb-1", RemoteRef: "sb-1", BindingState: "suspended"},
		hold, f.now)
	if err != nil {
		t.Fatalf("RecordSleepGenerationFenced(%s): %v", gen, err)
	}
	return seq
}

func TestRecordSleepGenerationWritesEnvironmentAndAdvancesSeq(t *testing.T) {
	f := newSleepFenceFixture(t)
	seq1 := f.record(t, "g1", "cold", nil)
	env, err := f.ds.getEnvironmentByID(f.envID)
	if err != nil {
		t.Fatal(err)
	}
	if env.SleepTier != "cold" || env.FilesystemGenerationID != "g1" || env.SuspendedSnapshotID != "snap-1" ||
		env.HeldMemoryBytes != 7 || env.PlacementKey != "pk-a" || env.SleepSeq != seq1 || env.State != "suspended" ||
		env.SandboxID != "sb-1" || env.SuspendedAt == "" || env.TierEnteredAt == "" {
		t.Fatalf("environment after record = %+v", env)
	}
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.FinishSleepWakeFenced(f.fence, f.envID, "cold_wake", SleepHeld{DiskBytes: 1}, f.now); err != nil {
		t.Fatal(err)
	}
	seq2 := f.record(t, "g2", "cold", nil)
	// G2: the sequence advances on every mint and on every resume attempt.
	if !(seq2 > seq1+1) {
		t.Fatalf("seq did not advance across mint+consume+mint: %d then %d", seq1, seq2)
	}
}

func TestConsumeIsSingleUse(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "cold", nil)
	seq, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now)
	if err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); !errors.Is(err, ErrGenerationNotActive) {
		t.Fatalf("second consume err = %v, want ErrGenerationNotActive", err)
	}
	gens, _ := f.ds.ListSleepGenerations(f.envID)
	if len(gens) != 1 || gens[0].State != SleepGenerationConsumed || gens[0].ConsumedSeq != seq {
		t.Fatalf("generations after consume = %+v", gens)
	}
	if _, err := f.ds.ActiveSleepGeneration(f.envID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ActiveSleepGeneration after consume err = %v, want ErrNotFound", err)
	}
	// G4: clearing state never resurrects a consumed row.
	if err := f.ds.ClearSleepStateFenced(f.fence, f.envID, "rehydrate_fallback", f.now); err != nil {
		t.Fatal(err)
	}
	gens, _ = f.ds.ListSleepGenerations(f.envID)
	if gens[0].State != SleepGenerationConsumed {
		t.Fatalf("consumed row changed by clear: %+v", gens[0])
	}
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); !errors.Is(err, ErrGenerationNotActive) {
		t.Fatalf("consume after clear err = %v", err)
	}
}

func TestConsumeUnknownOrEmptyGenerationRefused(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	for _, gen := range []string{"", "g0", "G1", "g1 "} {
		if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, gen, nil, f.now); !errors.Is(err, ErrGenerationNotActive) {
			t.Fatalf("consume %q err = %v, want ErrGenerationNotActive", gen, err)
		}
	}
	if g, err := f.ds.ActiveSleepGeneration(f.envID); err != nil || g.GenerationID != "g1" {
		t.Fatalf("active generation changed by refused consumes: %+v err=%v", g, err)
	}
}

func TestGenerationReuseRejected(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "cold", nil)
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); err != nil {
		t.Fatal(err)
	}
	// A driver answering a generation already seen (active, consumed, or destroyed)
	// is rejected, and nothing is adopted.
	before, _ := f.ds.getEnvironmentByID(f.envID)
	_, err := f.ds.RecordSleepGenerationFenced(f.fence, f.envID,
		SleepGeneration{GenerationID: "g1", Tier: "cold", MintedBy: SleepMintedBySuspend}, SleepEnvUpdate{BindingState: "suspended"}, nil, f.now)
	if !errors.Is(err, ErrGenerationReused) {
		t.Fatalf("reuse err = %v, want ErrGenerationReused", err)
	}
	after, _ := f.ds.getEnvironmentByID(f.envID)
	if after.SleepSeq != before.SleepSeq || after.FilesystemGenerationID != before.FilesystemGenerationID {
		t.Fatalf("rejected reuse changed environment: before=%+v after=%+v", before, after)
	}
	if _, err := f.ds.ActiveSleepGeneration(f.envID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reused generation adopted as active: %v", err)
	}
}

func TestOneActiveGenerationIndex(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	f.record(t, "g2", "cold", nil) // demotion-style mint supersedes g1
	gens, _ := f.ds.ListSleepGenerations(f.envID)
	active := 0
	for _, g := range gens {
		if g.State == SleepGenerationActive {
			active++
		}
	}
	if active != 1 || gens[0].State != SleepGenerationSuperseded || gens[1].State != SleepGenerationActive {
		t.Fatalf("generations = %+v", gens)
	}
	// The partial unique index refuses a second active row even from raw SQL.
	_, err := f.ds.db.Exec(`INSERT INTO sleep_generations (env_id, generation_id, tier, minted_seq, minted_by, state, minted_at, updated_at)
		VALUES (?, 'g3', 'cold', 99, 'suspend', 'active', 'x', 'x')`, f.envID)
	if err == nil {
		t.Fatalf("second active generation accepted by the schema")
	}
	// A superseded generation can never be consumed.
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); !errors.Is(err, ErrGenerationNotActive) {
		t.Fatalf("consume superseded err = %v", err)
	}
}

func TestStaleFenceCannotConsume(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "cold", nil)
	stale := f.fence
	stale.FenceToken++
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(stale, f.envID, "g1", nil, f.now); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale consume err = %v, want ErrLeaseLost", err)
	}
	if _, err := f.ds.RecordSleepGenerationFenced(stale, f.envID, SleepGeneration{GenerationID: "g9", Tier: "cold", MintedBy: SleepMintedBySuspend}, SleepEnvUpdate{}, nil, f.now); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale record err = %v, want ErrLeaseLost", err)
	}
	if err := f.ds.ClearSleepStateFenced(stale, f.envID, "", f.now); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale clear err = %v, want ErrLeaseLost", err)
	}
	// An expired leader lease is stale too.
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now.Add(2*time.Minute)); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expired-leader consume err = %v, want ErrLeaseLost", err)
	}
	if g, err := f.ds.ActiveSleepGeneration(f.envID); err != nil || g.GenerationID != "g1" {
		t.Fatalf("stale leader moved the generation: %+v %v", g, err)
	}
}

func TestConcurrentConsumeExactlyOneWins(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "hot", nil)
	const n = 32
	var wins, refused atomic.Int32
	var other sync.Map
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now)
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, ErrGenerationNotActive):
				refused.Add(1)
			default:
				other.Store(i, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	other.Range(func(k, v any) bool { t.Errorf("goroutine %v unexpected err: %v", k, v); return true })
	if wins.Load() != 1 || refused.Load() != n-1 {
		t.Fatalf("wins=%d refused=%d, want 1 and %d", wins.Load(), refused.Load(), n-1)
	}
}

func TestSleepHoldAcquireSwapRenewAndRelease(t *testing.T) {
	f := newSleepFenceFixture(t)
	const key = "native-session-1"
	holder := SleepHoldHolderID("agt_sleep_1", "g1")
	f.record(t, "g1", "hot", &SleepHold{SessionKey: key, HolderID: holder, TTL: time.Minute})

	l, err := f.ds.GetSessionLease(key)
	if err != nil || l.HolderID != holder || l.Mode != "orchestrator" {
		t.Fatalf("hold lease = %+v err=%v", l, err)
	}
	// The hold blocks every other writer on the key: PTY and headless alike.
	if _, err := f.ds.AcquireSessionLease(key, "pty-attacher", "pty", time.Minute, f.now); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("pty acquire under hold err = %v, want ErrLeaseHeld", err)
	}
	if _, err := f.ds.AcquireSessionLease(key, "other-worker", "headless", time.Minute, f.now); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("headless acquire under hold err = %v, want ErrLeaseHeld", err)
	}
	// The leader renews it.
	later := f.now.Add(50 * time.Second)
	if n, err := f.ds.RenewSleepHoldsFenced(f.fence, time.Minute, later); err != nil || n != 1 {
		t.Fatalf("RenewSleepHoldsFenced = %d, %v", n, err)
	}
	if _, err := f.ds.AcquireSessionLease(key, "pty-attacher", "pty", time.Minute, f.now.Add(90*time.Second)); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("renewed hold expired early: %v", err)
	}
	// Consume swaps the hold for a headless lease with a new fence token.
	_, swapped, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", &SleepHoldSwap{HolderID: "wake-holder", Role: "worker", TTL: time.Minute}, f.now)
	if err != nil {
		t.Fatalf("consume with swap: %v", err)
	}
	if swapped.HolderID != "wake-holder" || swapped.Mode != "headless" || swapped.FenceToken <= l.FenceToken {
		t.Fatalf("swapped lease = %+v (hold was %+v)", swapped, l)
	}
	if n, _ := f.ds.RenewSleepHoldsFenced(f.fence, time.Minute, f.now); n != 0 {
		t.Fatalf("renew touched %d leases after consume", n)
	}
}

func TestSleepHoldLostFailsClosedButStillConsumes(t *testing.T) {
	f := newSleepFenceFixture(t)
	const key = "native-session-2"
	holder := SleepHoldHolderID("agt_sleep_1", "g1")
	f.record(t, "g1", "hot", &SleepHold{SessionKey: key, HolderID: holder, TTL: time.Minute})
	// Another writer takes the key after the hold expired (no renewal happened).
	if _, err := f.ds.AcquireSessionLease(key, "pty-attacher", "pty", time.Minute, f.now.Add(2*time.Minute)); err != nil {
		t.Fatalf("pty acquire after expiry: %v", err)
	}
	_, swapped, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", &SleepHoldSwap{HolderID: "wake-holder", TTL: time.Minute}, f.now)
	if !errors.Is(err, ErrSleepHoldLost) || swapped.HolderID != "" {
		t.Fatalf("consume with lost hold err=%v swapped=%+v", err, swapped)
	}
	// The generation is consumed anyway (G4): it can never be resumed later.
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); !errors.Is(err, ErrGenerationNotActive) {
		t.Fatalf("generation still active after lost-hold consume: %v", err)
	}
	if l, _ := f.ds.GetSessionLease(key); l.HolderID != "pty-attacher" {
		t.Fatalf("other writer's lease touched: %+v", l)
	}
}

func TestSleepHoldRefusedWhenKeyHeldRollsBackRecord(t *testing.T) {
	f := newSleepFenceFixture(t)
	const key = "native-session-3"
	if _, err := f.ds.AcquireSessionLease(key, "pty-attacher", "pty", time.Minute, f.now); err != nil {
		t.Fatal(err)
	}
	_, err := f.ds.RecordSleepGenerationFenced(f.fence, f.envID, SleepGeneration{GenerationID: "g1", Tier: "hot", MintedBy: SleepMintedBySuspend},
		SleepEnvUpdate{BindingState: "suspended", SandboxID: "sb"}, &SleepHold{SessionKey: key, HolderID: SleepHoldHolderID("agt_sleep_1", "g1"), TTL: time.Minute}, f.now)
	if !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("record with held key err = %v, want ErrLeaseHeld", err)
	}
	if gens, _ := f.ds.ListSleepGenerations(f.envID); len(gens) != 0 {
		t.Fatalf("generation recorded despite refused hold: %+v", gens)
	}
	if env, _ := f.ds.getEnvironmentByID(f.envID); env.State == "suspended" || env.SleepTier != "" {
		t.Fatalf("environment written despite refused hold: %+v", env)
	}
}

func TestClearSleepStateDestroysAndReleases(t *testing.T) {
	f := newSleepFenceFixture(t)
	const key = "native-session-4"
	f.record(t, "g1", "hot", &SleepHold{SessionKey: key, HolderID: SleepHoldHolderID("agt_sleep_1", "g1"), TTL: time.Minute})
	if err := f.ds.ClearSleepStateFenced(f.fence, f.envID, "rehydrate_fallback", f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ds.GetSessionLease(key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hold survived clear: %v", err)
	}
	gens, _ := f.ds.ListSleepGenerations(f.envID)
	if len(gens) != 1 || gens[0].State != SleepGenerationDestroyed {
		t.Fatalf("generations after clear = %+v", gens)
	}
	env, _ := f.ds.getEnvironmentByID(f.envID)
	if env.SleepTier != "" || env.FilesystemGenerationID != "" || env.SuspendedSnapshotID != "" || env.LastWakePath != "rehydrate_fallback" || env.SleepSeq == 0 {
		t.Fatalf("environment after clear = %+v", env)
	}
}

func TestFinishSleepWakeKeepsRunningHeldCost(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "cold", nil)
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.FinishSleepWakeFenced(f.fence, f.envID, "cold_wake", SleepHeld{DiskBytes: 4096, PlacementKey: "pk-b"}, f.now); err != nil {
		t.Fatal(err)
	}
	env, _ := f.ds.getEnvironmentByID(f.envID)
	if env.HeldDiskBytes != 4096 || env.PlacementKey != "pk-b" || env.LastWakePath != "cold_wake" || env.FilesystemGenerationID != "" || env.SleepTier != "" {
		t.Fatalf("environment after clean wake = %+v", env)
	}
	gens, _ := f.ds.ListSleepGenerations(f.envID)
	if gens[0].State != SleepGenerationConsumed {
		t.Fatalf("consumed row changed by finish: %+v", gens[0])
	}
}

func TestSleepGenerationRejectsBadInput(t *testing.T) {
	f := newSleepFenceFixture(t)
	cases := []SleepGeneration{
		{GenerationID: "", Tier: "cold", MintedBy: SleepMintedBySuspend},
		{GenerationID: " g", Tier: "cold", MintedBy: SleepMintedBySuspend},
		{GenerationID: "g", Tier: "lukewarm", MintedBy: SleepMintedBySuspend},
		{GenerationID: "g", Tier: "cold", MintedBy: "guess"},
	}
	for i, c := range cases {
		if _, err := f.ds.RecordSleepGenerationFenced(f.fence, f.envID, c, SleepEnvUpdate{}, nil, f.now); err == nil {
			t.Fatalf("case %d (%+v) accepted", i, c)
		}
	}
	if _, err := f.ds.RecordSleepGenerationFenced(f.fence, f.envID, SleepGeneration{GenerationID: "g", Tier: "cold", MintedBy: SleepMintedBySuspend},
		SleepEnvUpdate{HeldDiskBytes: -1}, nil, f.now); err == nil {
		t.Fatalf("negative held bytes accepted")
	}
	if gens, _ := f.ds.ListSleepGenerations(f.envID); len(gens) != 0 {
		t.Fatalf("bad input recorded rows: %s", fmt.Sprint(gens))
	}
}

// TestAbandonKeepsUntrustedMarkerAndHoldsUntilClear: a fallback abandons the
// generations but keeps the environment's sleep record (the "must destroy" marker)
// and the swapped hold until the final clear after the destroy. While the marker
// is present nothing can be resumed and no new generation can be recorded.
func TestAbandonKeepsUntrustedMarkerAndHoldsUntilClear(t *testing.T) {
	f := newSleepFenceFixture(t)
	const key = "native-session-abandon"
	f.record(t, "g1", "hot", &SleepHold{SessionKey: key, HolderID: SleepHoldHolderID("agt_sleep_1", "g1"), TTL: time.Minute})
	_, swapped, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", &SleepHoldSwap{HolderID: "wake-holder", Role: "worker", TTL: time.Minute}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if gens, _ := f.ds.ListSleepGenerations(f.envID); len(gens) != 1 || gens[0].HoldHolderID != swapped.HolderID {
		t.Fatalf("swapped holder not recorded on the row: %+v", gens)
	}
	if err := f.ds.AbandonSleepGenerationsFenced(f.fence, f.envID, f.now); err != nil {
		t.Fatal(err)
	}
	env, _ := f.ds.getEnvironmentByID(f.envID)
	if env.SleepTier != "hot" || env.FilesystemGenerationID != "g1" {
		t.Fatalf("abandon dropped the untrusted marker: %+v", env)
	}
	if l, err := f.ds.GetSessionLease(key); err != nil || l.HolderID != "wake-holder" {
		t.Fatalf("abandon released the hold before the destroy: %+v err=%v", l, err)
	}
	if _, err := f.ds.AcquireSessionLease(key, "pty-attacher", "pty", time.Minute, f.now); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("PTY open on an abandoned, undestroyed sandbox err = %v, want ErrLeaseHeld", err)
	}
	_, err = f.ds.RecordSleepGenerationFenced(f.fence, f.envID,
		SleepGeneration{GenerationID: "g2", Tier: "hot", MintedBy: SleepMintedBySuspend}, SleepEnvUpdate{BindingState: "suspended", SandboxID: "sb-1"}, nil, f.now)
	if !errors.Is(err, ErrSleepStateUntrusted) {
		t.Fatalf("record over the untrusted marker err = %v, want ErrSleepStateUntrusted", err)
	}
	if _, err := f.ds.ActiveSleepGeneration(f.envID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an abandoned environment has an active generation: %v", err)
	}
	// After the destroy: the final clear removes the marker and the swapped lease.
	if err := f.ds.ClearSleepStateFenced(f.fence, f.envID, "rehydrate_fallback", f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ds.GetSessionLease(key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("swapped hold survived the final clear: %v", err)
	}
	if env, _ := f.ds.getEnvironmentByID(f.envID); env.SleepTier != "" || env.FilesystemGenerationID != "" {
		t.Fatalf("marker survived the final clear: %+v", env)
	}
	f.record(t, "g2", "hot", nil)
}
