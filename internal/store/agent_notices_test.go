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
	coldGot, created, err := ds.RecordAgentNotice(AgentNotice{
		AgentID: "agt_n1", NoticeKey: "wake:cold_tier", Kind: "environment_notice", Subkind: "wake",
		Text: "[environment notice] processes stopped", Tier: "cold", WakePath: "cold_wake",
		SnapshotRestored: false, SetupRan: false,
	}, now.Add(3*time.Minute))
	if err != nil || !created || coldGot.WakePath != "cold_wake" || coldGot.FallbackReason != "" || coldGot.SnapshotRestored {
		t.Fatalf("cold_wake notice round-trip: %+v created=%v err=%v", coldGot, created, err)
	}
	fbGot, created, err := ds.RecordAgentNotice(AgentNotice{
		AgentID: "agt_n1", NoticeKey: "wake:fallback", Kind: "environment_notice", Subkind: "wake",
		Text: "[environment notice] recreated (state_corrupt)", Tier: "cold",
		WakePath: "rehydrate_fallback", FallbackReason: "state_corrupt",
		SnapshotRestored: true, SetupRan: true,
	}, now.Add(4*time.Minute))
	if err != nil || !created || fbGot.WakePath != "rehydrate_fallback" || fbGot.FallbackReason != "state_corrupt" || !fbGot.SnapshotRestored || !fbGot.SetupRan {
		t.Fatalf("rehydrate_fallback notice round-trip: %+v created=%v err=%v", fbGot, created, err)
	}
	list, err := ds.ListAgentNotices("agt_n1", 10)
	if err != nil || len(list) != 4 || list[0].NoticeKey != "wake:fallback" || list[1].NoticeKey != "wake:cold_tier" || list[2].Kind != "rollover_notice" || list[2].IgnoredDirs == nil {
		t.Fatalf("list newest first with non-nil ignored_dirs: %+v err=%v", list, err)
	}
	if _, _, err := ds.RecordAgentNotice(AgentNotice{AgentID: "agt_n1", Kind: "environment_notice"}, now); err == nil {
		t.Fatal("empty text must be rejected")
	}
}
