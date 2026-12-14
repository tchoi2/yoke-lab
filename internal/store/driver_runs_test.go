package store

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestDriverRunsPersistenceAndListAllRemoteEnvironments(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "daemon.db")
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	ds, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}

	// 1. Record driver runs across two drivers + duplicates (idempotent), mixing
	//    "generated" (reapable) and "configured" / empty (report-only, fail-closed).
	if err := ds.RecordDriverRun("cloud", "run-1", "generated", now); err != nil {
		t.Fatalf("RecordDriverRun(cloud, run-1): %v", err)
	}
	if err := ds.RecordDriverRun("cloud", "run-1", "generated", now.Add(time.Minute)); err != nil {
		t.Fatalf("RecordDriverRun duplicate: %v", err)
	}
	if err := ds.RecordDriverRun("cloud", "run-2", "configured", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RecordDriverRun(cloud, run-2): %v", err)
	}
	if err := ds.RecordDriverRun("cloud", "run-empty-origin", "", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RecordDriverRun(cloud, run-empty-origin): %v", err)
	}
	if err := ds.RecordDriverRun("other", "run-3", "generated", now.Add(3*time.Minute)); err != nil {
		t.Fatalf("RecordDriverRun(other, run-3): %v", err)
	}

	// 2. Spawn remote agents in various states: running, reap_pending, degraded/snapshot_pending, and retired.
	lease, err := ds.AcquireSessionLease(LeaderLeaseKey, "holder-1", "orchestrator", time.Minute, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	spawn := func(name, sbID, ref, envState string, snapPending bool, retire bool) {
		t.Helper()
		det, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
			Agent:           Agent{ID: "agt_" + name, Name: name, Kind: "worker", Harness: "tawl-native", State: AgentStateSleeping},
			WorkDir:         "/tmp/repo",
			EnvironmentKind: EnvKindRemoteSandbox,
			DriverName:      "cloud",
			IsolationLevel:  "I3",
		}, now)
		if err != nil {
			t.Fatalf("SpawnManagedAgent(%s): %v", name, err)
		}
		if err := ds.UpdateEnvironmentBindingFenced(fence, det.Environment.ID, sbID, ref, envState, "", now); err != nil {
			t.Fatalf("UpdateEnvironmentBindingFenced(%s): %v", name, err)
		}
		if snapPending {
			if err := ds.SetEnvironmentSnapshotPendingFenced(fence, det.Environment.ID, true, now); err != nil {
				t.Fatalf("SetEnvironmentSnapshotPendingFenced(%s): %v", name, err)
			}
		}
		if retire {
			if _, err := ds.RetireAgent(det.Agent.ID, RetireCascade, now); err != nil {
				t.Fatalf("RetireAgent(%s): %v", name, err)
			}
		}
	}

	spawn("running-a", "sb-run", "ref-run", "running", false, false)
	spawn("reap-b", "sb-reap", "ref-reap", "reap_pending", false, false)
	spawn("degraded-c", "sb-deg", "ref-deg", "degraded", true, false)
	spawn("retired-d", "sb-ret", "ref-ret", "retired", false, true)

	if err := ds.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 3. Reopen DB and verify driver_runs AND all 4 remote environments survive.
	ds2, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("reopen OpenDaemonStore: %v", err)
	}
	defer ds2.Close()

	cloudRuns, err := ds2.ListDriverRuns("cloud")
	if err != nil {
		t.Fatalf("ListDriverRuns(cloud): %v", err)
	}
	if !reflect.DeepEqual(cloudRuns, []string{"run-1", "run-2", "run-empty-origin"}) {
		t.Fatalf("ListDriverRuns(cloud) = %v, want [run-1 run-2 run-empty-origin]", cloudRuns)
	}
	allRuns, err := ds2.ListDriverRuns("")
	if err != nil {
		t.Fatalf("ListDriverRuns(all): %v", err)
	}
	if !reflect.DeepEqual(allRuns, []string{"run-1", "run-2", "run-3", "run-empty-origin"}) {
		t.Fatalf("ListDriverRuns(all) = %v, want [run-1 run-2 run-3 run-empty-origin]", allRuns)
	}
	// S3: ListReapableDriverRuns MUST return ONLY origin='generated' run IDs (never configured/empty).
	reapableCloud, err := ds2.ListReapableDriverRuns("cloud")
	if err != nil {
		t.Fatalf("ListReapableDriverRuns(cloud): %v", err)
	}
	if !reflect.DeepEqual(reapableCloud, []string{"run-1"}) {
		t.Fatalf("ListReapableDriverRuns(cloud) = %v, want [run-1]", reapableCloud)
	}
	reapableAll, err := ds2.ListReapableDriverRuns("")
	if err != nil {
		t.Fatalf("ListReapableDriverRuns(all): %v", err)
	}
	if !reflect.DeepEqual(reapableAll, []string{"run-1", "run-3"}) {
		t.Fatalf("ListReapableDriverRuns(all) = %v, want [run-1 run-3]", reapableAll)
	}

	envs, err := ds2.ListAllRemoteEnvironments()
	if err != nil {
		t.Fatalf("ListAllRemoteEnvironments: %v", err)
	}
	if len(envs) != 4 {
		t.Fatalf("ListAllRemoteEnvironments returned %d rows, want 4: %+v", len(envs), envs)
	}
	seenSB := map[string]bool{}
	for _, e := range envs {
		seenSB[e.SandboxID] = true
	}
	for _, want := range []string{"sb-run", "sb-reap", "sb-deg", "sb-ret"} {
		if !seenSB[want] {
			t.Fatalf("ListAllRemoteEnvironments missing %q (got %+v)", want, seenSB)
		}
	}
}
