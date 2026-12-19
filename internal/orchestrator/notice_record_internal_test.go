package orchestrator

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
)

func TestRecordTurnNoticesStructuredWakeAndRollover(t *testing.T) {
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	now := time.Now().UTC()
	if err := ds.UpsertManagedAgent(store.Agent{ID: "agt_rn", Name: "rn", Kind: "worker", Harness: "yoke-native", State: store.AgentStateSleeping}, "", t.TempDir(), now); err != nil {
		t.Fatal(err)
	}
	o := &Orchestrator{cfg: Config{Store: ds, Now: func() time.Time { return now }}}

	meta := buildWakeNoticeMeta([]string{"node_modules"}, true)
	batch := []adapter.InboxMessage{
		{ID: "rollover:ses_9", SenderID: adapter.NoticeSenderControlPlane, Kind: adapter.MessageKindRolloverNotice, Notice: &adapter.NoticeMeta{Subkind: adapter.NoticeSubkindRollover}, Body: "<rollover_summary>x</rollover_summary>"},
		{ID: "wake-notice:ses_9", SenderID: adapter.NoticeSenderControlPlane, Kind: adapter.MessageKindEnvironmentNotice, Notice: &meta, Body: buildWakeNotice([]string{"node_modules"}, true)},
		{ID: "7", SenderID: "user", Body: "real user text"}, // never recorded as a notice
	}
	o.recordTurnNotices("agt_rn", "ses_9", "tsk_9", batch, "wake:fixed")
	o.recordTurnNotices("agt_rn", "ses_9", "tsk_10", batch, "wake:fixed") // retried dispatch: wake not duplicated

	list, err := ds.ListAgentNotices("agt_rn", 10)
	if err != nil {
		t.Fatal(err)
	}
	byKind := map[string]store.AgentNotice{}
	for _, n := range list {
		byKind[n.Kind] = n
	}
	if len(byKind) != 2 || len(list) != 2 {
		t.Fatalf("want exactly one wake + one rollover record, got %+v", list)
	}
	w := byKind[adapter.MessageKindEnvironmentNotice]
	if w.Sender != "control_plane" || w.Tier != "cold" || !w.SnapshotRestored || !w.SetupRan || len(w.IgnoredDirs) != 1 || w.IgnoredDirs[0] != "node_modules" || w.Subkind != "wake" {
		t.Fatalf("wake record: %+v", w)
	}
	if r := byKind[adapter.MessageKindRolloverNotice]; r.Subkind != "rollover" || r.Sender != "control_plane" || r.Text == "" {
		t.Fatalf("rollover record: %+v", r)
	}
}
