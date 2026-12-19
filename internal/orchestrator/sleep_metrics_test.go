package orchestrator

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func TestSleepMetricsAtomicCounters(t *testing.T) {
	var m sleepMetrics
	paths := []string{
		WakePathHot,
		WakePathWarm,
		WakePathCold,
		WakePathRehydrateFallback,
		WakePathUncleanRecovered,
		"ignored_unknown_path",
	}
	var wg sync.WaitGroup
	const perPath = 64
	for _, p := range paths {
		p := p
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perPath; i++ {
				m.recordWakePath(p)
			}
		}()
	}
	wg.Wait()

	got := m.snapshot()
	if got.HotWake != perPath || got.WarmWake != perPath || got.ColdWake != perPath ||
		got.RehydrateFallback != perPath || got.UncleanRecovered != perPath {
		t.Fatalf("unexpected wake path counts: %+v", got)
	}
}

func TestSleepStatusDisabledReturnsNil(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	o := &Orchestrator{cfg: Config{Store: ds}}
	if st := o.SleepStatus(); st != nil {
		t.Fatalf("expected nil SleepStatus when tiered sleep disabled and idle, got %+v", st)
	}
}

func TestSleepStatusPlacementTotalsAndDemotingCountsAtHot(t *testing.T) {
	f := newPolFixture(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	seedEnv := func(agentID, tier, pk string, mem, disk int64, demoting bool) {
		t.Helper()
		det, err := f.ds.SpawnManagedAgent(f.fence, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: agentID, Name: agentID, Harness: "yoke-native", State: store.AgentStateSleeping},
			WorkDir:         "/tmp/" + agentID,
			EnvironmentKind: store.EnvKindRemoteSandbox,
			DriverName:      "cloud",
			IsolationLevel:  "I3",
		}, now)
		if err != nil {
			t.Fatalf("SpawnManagedAgent(%s): %v", agentID, err)
		}
		genID := "gen-" + agentID
		sbID := "sb-" + agentID
		if _, err := f.ds.RecordSleepGenerationFenced(f.fence, det.Environment.ID,
			store.SleepGeneration{GenerationID: genID, Tier: tier, MintedBy: store.SleepMintedBySuspend},
			store.SleepEnvUpdate{
				SuspendedSnapshotID: "snap-" + agentID,
				HeldMemoryBytes:     mem,
				HeldDiskBytes:       disk,
				PlacementKey:        pk,
				SandboxID:           sbID,
				RemoteRef:           sbID,
				BindingState:        "suspended",
			}, nil, now); err != nil {
			t.Fatalf("RecordSleepGenerationFenced(%s): %v", agentID, err)
		}
		if demoting {
			if err := f.ds.SetSleepDemotionFenced(f.fence, det.Environment.ID, genID, sandboxdriver.SleepTierCold, "memory_pressure", now, now); err != nil {
				t.Fatalf("SetSleepDemotionFenced(%s): %v", agentID, err)
			}
		}
	}

	seedEnv("a-hot-1", sandboxdriver.SleepTierHot, "pk-b", 8<<20, 4<<20, false)
	seedEnv("a-hot-2", sandboxdriver.SleepTierHot, "pk-b", 12<<20, 4<<20, true) // still hot while demoting (R5)
	seedEnv("a-hot-3", sandboxdriver.SleepTierHot, "pk-a", 16<<20, 4<<20, false)
	seedEnv("a-cold-1", sandboxdriver.SleepTierCold, "pk-a", 0, 10<<20, false) // cold must not count in hot totals

	f.o.sleepMetrics.recordWakePath(WakePathHot)
	f.o.sleepMetrics.recordWakePath(WakePathCold)
	f.o.sleepMetrics.recordWakePath(WakePathRehydrateFallback)
	f.o.sleepMetrics.recordWakePath(WakePathUncleanRecovered)

	st := f.o.SleepStatus()
	if st == nil {
		t.Fatal("expected non-nil SleepStatus")
	}
	if len(st.TiersEnabled) != 2 || st.TiersEnabled[0] != "hot" || st.TiersEnabled[1] != "cold" {
		t.Fatalf("unexpected TiersEnabled: %+v", st.TiersEnabled)
	}
	if st.WakePaths.HotWake != 1 || st.WakePaths.WarmWake != 0 || st.WakePaths.ColdWake != 1 ||
		st.WakePaths.RehydrateFallback != 1 || st.WakePaths.UncleanRecovered != 1 {
		t.Fatalf("unexpected WakePaths: %+v", st.WakePaths)
	}
	if len(st.Placements) != 2 {
		t.Fatalf("expected 2 sorted placements, got %+v", st.Placements)
	}
	if st.Placements[0].PlacementKey != "pk-a" || st.Placements[0].HotCount != 1 || st.Placements[0].HotHeldMemoryBytes != 16<<20 {
		t.Fatalf("unexpected placement[0]: %+v", st.Placements[0])
	}
	if st.Placements[1].PlacementKey != "pk-b" || st.Placements[1].HotCount != 2 || st.Placements[1].HotHeldMemoryBytes != 20<<20 {
		t.Fatalf("unexpected placement[1]: %+v", st.Placements[1])
	}
}
