package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestAgentNoticesRoundTripStructuredFieldsAndIdempotency(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	now := time.Now().UTC()
	if err := ds.UpsertManagedAgent(Agent{ID: "agt_n1", Name: "n1", Kind: "worker", Harness: "yoke-native", State: AgentStateSleeping}, "", t.TempDir(), now); err != nil {
		t.Fatal(err)
	}

	in := AgentNotice{
		AgentID: "agt_n1", NoticeKey: "wake:abc", Kind: "environment_notice", Subkind: "wake",
		SessionID: "ses_1", TaskID: "tsk_1", Text: "[environment notice] recreated",
		Tier: "cold", SnapshotRestored: true, SetupRan: false, IgnoredDirs: []string{"node_modules", ".venv"},
	}
	got, created, err := ds.RecordAgentNotice(in, now)
	if err != nil || !created {
		t.Fatalf("first record: created=%v err=%v", created, err)
	}
	if got.Sender != "control_plane" || got.Kind != "environment_notice" || got.Tier != "cold" ||
		!got.SnapshotRestored || got.SetupRan || len(got.IgnoredDirs) != 2 || got.IgnoredDirs[1] != ".venv" || got.TaskID != "tsk_1" {
		t.Fatalf("structured fields not preserved: %+v", got)
	}

	again, created, err := ds.RecordAgentNotice(in, now.Add(time.Minute))
	if err != nil || created || again.ID != got.ID {
		t.Fatalf("same notice_key must be idempotent: created=%v id=%d/%d err=%v", created, again.ID, got.ID, err)
	}

	if _, _, err := ds.RecordAgentNotice(AgentNotice{AgentID: "agt_n1", Kind: "rollover_notice", Subkind: "rollover", Text: "seed", NoticeKey: "rollover:ses_2"}, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	list, err := ds.ListAgentNotices("agt_n1", 10)
	if err != nil || len(list) != 2 || list[0].Kind != "rollover_notice" || list[0].IgnoredDirs == nil {
		t.Fatalf("list newest first with non-nil ignored_dirs: %+v err=%v", list, err)
	}
	if _, _, err := ds.RecordAgentNotice(AgentNotice{AgentID: "agt_n1", Kind: "environment_notice"}, now); err == nil {
		t.Fatal("empty text must be rejected")
	}
}
