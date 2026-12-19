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

func TestBeginSleepRecoverySingleUse(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "cold", nil)

	// Active row cannot jump directly to recovering before consume.
	if _, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g1", f.now); !errors.Is(err, ErrRecoveryNotAuthorized) {
		t.Fatalf("begin recovery on active row err = %v, want ErrRecoveryNotAuthorized", err)
	}

	seqConsume, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now)
	if err != nil {
		t.Fatalf("ConsumeSleepGenerationFenced: %v", err)
	}

	// Stale leader fence fails closed without moving the row.
	stale := f.fence
	stale.FenceToken++
	if _, err := f.ds.BeginSleepRecoveryFenced(stale, f.envID, "g1", f.now); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale BeginSleepRecoveryFenced err = %v, want ErrLeaseLost", err)
	}

	// Exactly ONE consumed -> recovering transition succeeds and advances sleep_seq.
	seqRec, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g1", f.now)
	if err != nil {
		t.Fatalf("first BeginSleepRecoveryFenced: %v", err)
	}
	if seqRec <= seqConsume {
		t.Fatalf("sleep_seq did not advance on recovery: consume=%d rec=%d", seqConsume, seqRec)
	}
	gens, err := f.ds.ListSleepGenerations(f.envID)
	if err != nil || len(gens) != 1 || gens[0].State != SleepGenerationRecovering {
		t.Fatalf("generations after first BeginSleepRecoveryFenced = %+v err=%v", gens, err)
	}

	// I4: a second recovery attempt on the same row MUST be refused.
	if _, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g1", f.now); !errors.Is(err, ErrRecoveryNotAuthorized) {
		t.Fatalf("second BeginSleepRecoveryFenced err = %v, want ErrRecoveryNotAuthorized", err)
	}
}

func TestConcurrentBeginSleepRecoveryExactlyOneWins(t *testing.T) {
	f := newSleepFenceFixture(t)
	f.record(t, "g1", "cold", nil)
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); err != nil {
		t.Fatal(err)
	}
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
			_, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g1", f.now)
			switch {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, ErrRecoveryNotAuthorized):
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

func TestRecordRecoveredSleepGenerationFenced(t *testing.T) {
	f := newSleepFenceFixture(t)
	// Seed an older superseded generation g0 to test G1 reuse across historical rows too.
	f.record(t, "g0", "hot", nil)
	const key = "native-session-recover"
	f.record(t, "g1", "cold", &SleepHold{SessionKey: key, HolderID: SleepHoldHolderID("agt_sleep_1", "g1"), TTL: time.Minute})
	_, swapped, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", &SleepHoldSwap{HolderID: "wake-holder", Role: "worker", TTL: time.Minute}, f.now)
	if err != nil {
		t.Fatal(err)
	}

	// Must require g1 to be in 'recovering' state first.
	if _, err := f.ds.RecordRecoveredSleepGenerationFenced(f.fence, f.envID, "g1",
		SleepGeneration{GenerationID: "g2", Tier: "cold", MintedBy: SleepMintedByRecover}, f.now); !errors.Is(err, ErrRecoveryNotAuthorized) {
		t.Fatalf("record recovered before recovering state err = %v, want ErrRecoveryNotAuthorized", err)
	}

	seqRec, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g1", f.now)
	if err != nil {
		t.Fatal(err)
	}

	// G1: reusing the recovering generation (g1) or any historical generation (g0) MUST be rejected.
	for _, reused := range []string{"g1", "g0"} {
		if _, err := f.ds.RecordRecoveredSleepGenerationFenced(f.fence, f.envID, "g1",
			SleepGeneration{GenerationID: reused, Tier: "cold", MintedBy: SleepMintedByRecover}, f.now); !errors.Is(err, ErrGenerationReused) {
			t.Fatalf("reused generation %q on recovery err = %v, want ErrGenerationReused", reused, err)
		}
	}

	// Valid new generation accepted: g1 -> superseded, g2 -> minted_by='recover', state='consumed', inherits swapped hold.
	seqNew, err := f.ds.RecordRecoveredSleepGenerationFenced(f.fence, f.envID, "g1",
		SleepGeneration{GenerationID: "g2", Tier: "cold", MintedBy: SleepMintedByRecover}, f.now)
	if err != nil {
		t.Fatalf("RecordRecoveredSleepGenerationFenced: %v", err)
	}
	if seqNew <= seqRec {
		t.Fatalf("sleep_seq did not advance on recovered record: rec=%d new=%d", seqRec, seqNew)
	}
	gens, err := f.ds.ListSleepGenerations(f.envID)
	if err != nil || len(gens) != 3 {
		t.Fatalf("generations = %+v err=%v", gens, err)
	}
	if gens[1].GenerationID != "g1" || gens[1].State != SleepGenerationSuperseded || gens[1].HoldHolderID != "" {
		t.Fatalf("g1 after recovery = %+v", gens[1])
	}
	if gens[2].GenerationID != "g2" || gens[2].MintedBy != SleepMintedByRecover || gens[2].State != SleepGenerationConsumed || gens[2].HoldHolderID != swapped.HolderID {
		t.Fatalf("g2 after recovery = %+v", gens[2])
	}
	// Untrusted marker remains until FinishSleepWakeFenced (no active generation).
	if _, err := f.ds.ActiveSleepGeneration(f.envID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ActiveSleepGeneration after recovery err = %v, want ErrNotFound", err)
	}
	// I4: a recovered generation can never itself enter recovery.
	if _, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g2", f.now); !errors.Is(err, ErrRecoveryNotAuthorized) {
		t.Fatalf("BeginSleepRecoveryFenced on minted_by='recover' row err = %v, want ErrRecoveryNotAuthorized", err)
	}
}

func TestMarkSleepReconcileFallbackAndDestroyAll(t *testing.T) {
	f := newSleepFenceFixture(t)
	const key = "native-session-reconcile"
	f.record(t, "g1", "hot", &SleepHold{SessionKey: key, HolderID: SleepHoldHolderID("agt_sleep_1", "g1"), TTL: time.Minute})

	stale := f.fence
	stale.FenceToken++
	if err := f.ds.MarkSleepReconcileFallbackFenced(stale, f.envID, "advert_lost", f.now); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale MarkSleepReconcileFallbackFenced err = %v, want ErrLeaseLost", err)
	}
	if err := f.ds.MarkSleepReconcileFallbackFenced(f.fence, f.envID, "advert_lost", f.now); err != nil {
		t.Fatalf("MarkSleepReconcileFallbackFenced: %v", err)
	}
	env, err := f.ds.getEnvironmentByID(f.envID)
	if err != nil {
		t.Fatal(err)
	}
	if env.SleepFallbackReason != "advert_lost" || env.SleepTier != "hot" || env.FilesystemGenerationID != "g1" || env.State != "suspended" {
		t.Fatalf("env after MarkSleepReconcileFallbackFenced = %+v", env)
	}
	if _, err := f.ds.ActiveSleepGeneration(f.envID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("active generation survived MarkSleepReconcileFallbackFenced: err=%v", err)
	}
	// Hold stays in place until destroy + clear.
	if _, err := f.ds.GetSessionLease(key); err != nil {
		t.Fatalf("session hold lost on reconcile fallback mark: %v", err)
	}

	// Now simulate retire: add a consumed + recovering generation history and verify DestroyAll marks EVERY row destroyed.
	if err := f.ds.ClearSleepStateFenced(f.fence, f.envID, "rehydrate_fallback", f.now); err != nil {
		t.Fatal(err)
	}
	f.record(t, "g2", "hot", nil)
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g2", nil, f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g2", f.now); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.DestroyAllSleepGenerationsFenced(stale, f.envID, f.now); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale DestroyAllSleepGenerationsFenced err = %v, want ErrLeaseLost", err)
	}
	if err := f.ds.DestroyAllSleepGenerationsFenced(f.fence, f.envID, f.now); err != nil {
		t.Fatalf("DestroyAllSleepGenerationsFenced: %v", err)
	}
	gens, err := f.ds.ListSleepGenerations(f.envID)
	if err != nil || len(gens) != 2 {
		t.Fatalf("gens after DestroyAll = %+v err=%v", gens, err)
	}
	for _, g := range gens {
		if g.State != SleepGenerationDestroyed {
			t.Fatalf("row %s not destroyed after DestroyAllSleepGenerationsFenced: %+v", g.GenerationID, g)
		}
	}
	env, _ = f.ds.getEnvironmentByID(f.envID)
	if env.SleepTier != "" || env.FilesystemGenerationID != "" || env.SleepFallbackReason != "" || env.SleepSeq == 0 {
		t.Fatalf("env after DestroyAll = %+v", env)
	}
}

func TestMigrateSleepGenerationsSchemaAddsRecovering(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "pre_p5.db")
	ds1, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore #1: %v", err)
	}
	now := time.Now().UTC()
	lease, err := ds1.AcquireSessionLease(LeaderLeaseKey, "orch-mig", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	det, err := ds1.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:           Agent{ID: "agt_mig", Name: "mig", Harness: "yoke-native", State: AgentStateIdleWarm},
		WorkDir:         "/tmp/mig-repo",
		EnvironmentKind: EnvKindRemoteSandbox,
		DriverName:      "cloud",
		IsolationLevel:  "I3",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	envID := det.Environment.ID

	// Downgrade sleep_generations to the pre-P5 4-state CHECK schema with an existing consumed row.
	if _, err := ds1.db.Exec(`
DROP TABLE sleep_generations;
CREATE TABLE sleep_generations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    env_id TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    tier TEXT NOT NULL CHECK (tier IN ('hot', 'warm', 'cold')),
    minted_seq INTEGER NOT NULL,
    minted_by TEXT NOT NULL CHECK (minted_by IN ('suspend', 'demote', 'recover')),
    state TEXT NOT NULL CHECK (state IN ('active', 'consumed', 'superseded', 'destroyed')),
    consumed_seq INTEGER,
    hold_session_key TEXT NOT NULL DEFAULT '',
    hold_holder_id TEXT NOT NULL DEFAULT '',
    minted_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(env_id, generation_id)
);
CREATE UNIQUE INDEX idx_sleep_gen_one_active ON sleep_generations(env_id) WHERE state = 'active';
CREATE INDEX idx_sleep_gen_env_state ON sleep_generations(env_id, state);
INSERT INTO sleep_generations (env_id, generation_id, tier, minted_seq, minted_by, state, consumed_seq, minted_at, updated_at)
VALUES (?, 'g_old', 'cold', 1, 'suspend', 'consumed', 2, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
UPDATE environments SET sleep_tier = 'cold', filesystem_generation_id = 'g_old', sleep_seq = 2 WHERE id = ?;
`, envID, envID); err != nil {
		t.Fatalf("simulate pre-P5 schema: %v", err)
	}
	if err := ds1.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open store: migration must preserve 'g_old' and allow 'recovering'.
	ds2, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore #2 (post-migration): %v", err)
	}
	defer func() { _ = ds2.Close() }()

	if _, err := ds2.BeginSleepRecoveryFenced(fence, envID, "g_old", now); err != nil {
		t.Fatalf("BeginSleepRecoveryFenced after pre-P5 schema migration: %v", err)
	}
	gens, err := ds2.ListSleepGenerations(envID)
	if err != nil || len(gens) != 1 || gens[0].GenerationID != "g_old" || gens[0].State != SleepGenerationRecovering {
		t.Fatalf("gens after migration + recovery = %+v err=%v", gens, err)
	}
}

func TestBeginSleepRecoveryRefusesMismatchedGenerationID(t *testing.T) {
	f := newSleepFenceFixture(t)

	// Cycle 1: suspend g1 -> consume g1 -> finish wake (clears env.FilesystemGenerationID,
	// leaving g1 as state='consumed' in sleep_generations history).
	f.record(t, "g1", "cold", nil)
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g1", nil, f.now); err != nil {
		t.Fatalf("ConsumeSleepGenerationFenced(g1): %v", err)
	}
	if err := f.ds.FinishSleepWakeFenced(f.fence, f.envID, "cold_wake", SleepHeld{}, f.now); err != nil {
		t.Fatalf("FinishSleepWakeFenced(g1): %v", err)
	}

	envAfterFinish, err := f.ds.getEnvironmentByID(f.envID)
	if err != nil {
		t.Fatal(err)
	}
	// Historical consumed row g1 MUST NOT authorize recovery after FinishSleepWakeFenced cleared env.
	if _, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g1", f.now); !errors.Is(err, ErrRecoveryNotAuthorized) {
		t.Fatalf("BeginSleepRecoveryFenced(g1 after finish) err = %v, want ErrRecoveryNotAuthorized", err)
	}
	envCheck1, _ := f.ds.getEnvironmentByID(f.envID)
	if envCheck1.SleepSeq != envAfterFinish.SleepSeq {
		t.Fatalf("rejected BeginSleepRecoveryFenced mutated sleep_seq: %d -> %d", envAfterFinish.SleepSeq, envCheck1.SleepSeq)
	}

	// Cycle 2 (active): g2 is active while g1 is still 'consumed' in history.
	f.record(t, "g2", "cold", nil)
	if _, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g1", f.now); !errors.Is(err, ErrRecoveryNotAuthorized) {
		t.Fatalf("BeginSleepRecoveryFenced(stale g1 while g2 active) err = %v, want ErrRecoveryNotAuthorized", err)
	}
	if _, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g2", f.now); !errors.Is(err, ErrRecoveryNotAuthorized) {
		t.Fatalf("BeginSleepRecoveryFenced(active g2) err = %v, want ErrRecoveryNotAuthorized", err)
	}

	// Cycle 2 (consumed): BOTH g1 and g2 are state='consumed' in sleep_generations,
	// while environments.filesystem_generation_id is bound to g2.
	if _, _, err := f.ds.ConsumeSleepGenerationFenced(f.fence, f.envID, "g2", nil, f.now); err != nil {
		t.Fatalf("ConsumeSleepGenerationFenced(g2): %v", err)
	}
	envBeforeRec, err := f.ds.getEnvironmentByID(f.envID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g1", f.now); !errors.Is(err, ErrRecoveryNotAuthorized) {
		t.Fatalf("BeginSleepRecoveryFenced(mismatched older consumed g1) err = %v, want ErrRecoveryNotAuthorized", err)
	}
	if _, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g_unknown", f.now); !errors.Is(err, ErrRecoveryNotAuthorized) {
		t.Fatalf("BeginSleepRecoveryFenced(unknown gen) err = %v, want ErrRecoveryNotAuthorized", err)
	}
	envCheck2, _ := f.ds.getEnvironmentByID(f.envID)
	if envCheck2.SleepSeq != envBeforeRec.SleepSeq {
		t.Fatalf("rejected mismatched BeginSleepRecoveryFenced mutated sleep_seq: %d -> %d", envBeforeRec.SleepSeq, envCheck2.SleepSeq)
	}
	gensBefore, err := f.ds.ListSleepGenerations(f.envID)
	if err != nil || len(gensBefore) != 2 || gensBefore[0].State != SleepGenerationConsumed || gensBefore[1].State != SleepGenerationConsumed {
		t.Fatalf("gens mutated by rejected mismatched recovery: %+v err=%v", gensBefore, err)
	}

	// Matching consumed generation g2 succeeds and transitions ONLY g2 to recovering.
	seqRec, err := f.ds.BeginSleepRecoveryFenced(f.fence, f.envID, "g2", f.now)
	if err != nil {
		t.Fatalf("BeginSleepRecoveryFenced(matching g2): %v", err)
	}
	if seqRec != envBeforeRec.SleepSeq+1 {
		t.Fatalf("seqRec = %d, want %d", seqRec, envBeforeRec.SleepSeq+1)
	}
	gensAfter, err := f.ds.ListSleepGenerations(f.envID)
	if err != nil || len(gensAfter) != 2 ||
		gensAfter[0].GenerationID != "g1" || gensAfter[0].State != SleepGenerationConsumed ||
		gensAfter[1].GenerationID != "g2" || gensAfter[1].State != SleepGenerationRecovering {
		t.Fatalf("gens after matching recovery = %+v err=%v", gensAfter, err)
	}
}

func TestP5P6DemotionMarkersClearedAndFallbackExcluded(t *testing.T) {
	f := newSleepFenceFixture(t)
	now := time.Now().UTC()

	// Suspend at hot and start a P6 demotion marker.
	if _, err := f.ds.RecordSleepGenerationFenced(f.fence, f.envID,
		SleepGeneration{GenerationID: "g1", Tier: "hot", MintedBy: SleepMintedBySuspend},
		SleepEnvUpdate{SuspendedSnapshotID: "snap1", SandboxID: "sb-1", RemoteRef: "ref-1", BindingState: "suspended"},
		nil, now,
	); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g1", "cold", "policy", now, now); err != nil {
		t.Fatal(err)
	}

	// Visible to ListSleepingEnvironments before reconcile fallback.
	list, err := f.ds.ListSleepingEnvironments()
	if err != nil || len(list) != 1 || list[0].Env.ID != f.envID || !list[0].Env.Demoting() {
		t.Fatalf("ListSleepingEnvironments before fallback = %+v err=%v", list, err)
	}

	// MarkSleepReconcileFallbackFenced must clear demotion_* columns and exclude
	// the environment from ListSleepingEnvironments so P6 does not demote it.
	if err := f.ds.MarkSleepReconcileFallbackFenced(f.fence, f.envID, "advert_lost", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	env, err := f.ds.getEnvironmentByID(f.envID)
	if err != nil {
		t.Fatal(err)
	}
	if env.SleepFallbackReason != "advert_lost" {
		t.Fatalf("SleepFallbackReason = %q, want advert_lost", env.SleepFallbackReason)
	}
	if env.DemotionState != "" || env.DemotionTargetTier != "" || env.DemotionStartedAt != "" ||
		env.DemotionGenerationID != "" || env.DemotionInProgressReason != "" {
		t.Fatalf("MarkSleepReconcileFallbackFenced left demotion_* set: %+v", env)
	}
	list, err = f.ds.ListSleepingEnvironments()
	if err != nil || len(list) != 0 {
		t.Fatalf("ListSleepingEnvironments after fallback = %+v err=%v, want empty", list, err)
	}

	// DestroyAllSleepGenerationsFenced must also clear demotion_* columns.
	if err := f.ds.ClearSleepStateFenced(f.fence, f.envID, "rehydrate_fallback", now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ds.RecordSleepGenerationFenced(f.fence, f.envID,
		SleepGeneration{GenerationID: "g2", Tier: "hot", MintedBy: SleepMintedBySuspend},
		SleepEnvUpdate{SuspendedSnapshotID: "snap2", SandboxID: "sb-2", RemoteRef: "ref-2", BindingState: "suspended"},
		nil, now.Add(3*time.Second),
	); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.SetSleepDemotionFenced(f.fence, f.envID, "g2", "cold", "hot_cap", now.Add(3*time.Second), now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := f.ds.DestroyAllSleepGenerationsFenced(f.fence, f.envID, now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	env, err = f.ds.getEnvironmentByID(f.envID)
	if err != nil {
		t.Fatal(err)
	}
	if env.DemotionState != "" || env.DemotionTargetTier != "" || env.DemotionStartedAt != "" ||
		env.DemotionGenerationID != "" || env.DemotionInProgressReason != "" {
		t.Fatalf("DestroyAllSleepGenerationsFenced left demotion_* set: %+v", env)
	}
}
