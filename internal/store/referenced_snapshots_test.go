package store

import (
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"
)

func TestListReferencedSnapshotIDsUnionsCheckpointsRewindsAndEnvironment(t *testing.T) {
	st, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 13, 22, 0, 0, 0, time.UTC)
	lease, err := st.AcquireSessionLease(LeaderLeaseKey, "leader-1", "headless", time.Minute, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: "leader-1", FenceToken: lease.FenceToken}
	det, err := st.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:   Agent{ID: "agt_refsnap", Name: "refsnap", Kind: "worker", Harness: "yoke-native", State: AgentStateSleeping},
		WorkDir: t.TempDir(),
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if _, err := st.ListReferencedSnapshotIDs(" "); err == nil {
		t.Fatalf("empty agent id must be rejected")
	}
	if ids, err := st.ListReferencedSnapshotIDs(det.Agent.ID); err != nil || len(ids) != 0 {
		t.Fatalf("fresh agent refs = %v err=%v, want none", ids, err)
	}

	for i, sid := range []string{"snap_cp1", "snap_cp2"} {
		if _, err := st.RecordTurnCheckpoint(fence, TurnCheckpoint{
			AgentID: det.Agent.ID, SessionID: det.Agent.ActiveSessionID, TaskID: "tsk", Prompt: "p", SnapshotID: sid,
		}, now.Add(time.Duration(i+1)*time.Second)); err != nil {
			t.Fatalf("RecordTurnCheckpoint: %v", err)
		}
	}
	if _, err := st.RecordRewindCheckpoint(fence, RewindCheckpoint{
		AgentID: det.Agent.ID, Mode: "code", TargetSnapshotID: "snap_target", FromSnapshotID: "snap_from", ToSnapshotID: "snap_to",
	}, now.Add(5*time.Second)); err != nil {
		t.Fatalf("RecordRewindCheckpoint: %v", err)
	}

	if _, err := st.db.Exec(`UPDATE environments SET last_promoted_snapshot_id = 'snap_promoted' WHERE id = ?`, det.Environment.ID); err != nil {
		t.Fatalf("set last promoted: %v", err)
	}

	got, err := st.ListReferencedSnapshotIDs(det.Agent.ID)
	if err != nil {
		t.Fatalf("ListReferencedSnapshotIDs: %v", err)
	}
	sort.Strings(got)
	want := []string{"snap_cp1", "snap_cp2", "snap_from", "snap_promoted", "snap_target", "snap_to"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("refs = %v, want %v", got, want)
	}
}
