package store

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestTrajectoryEventsAppendOnlyAndLayers(t *testing.T) {
	ss, err := OpenSessionStore(filepath.Join(t.TempDir(), "session.db"))
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	defer ss.Close()

	var syncMode int
	if err := ss.DB().QueryRow(`PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatalf("pragma synchronous: %v", err)
	}
	if syncMode != 1 {
		t.Fatalf("session.db synchronous=%d, want 1 (NORMAL)", syncMode)
	}

	seq1, err := ss.AppendTrajectoryEvent(TrajectoryEvent{
		Layer:       LayerLifecycle,
		Type:        "agent.spawned",
		AgentID:     "agt-1",
		SessionID:   "agt-1",
		PayloadJSON: `{"kind":"standard"}`,
	})
	if err != nil || seq1 <= 0 {
		t.Fatalf("AppendTrajectoryEvent(lifecycle): seq=%d err=%v", seq1, err)
	}

	seq2, err := ss.AppendTrajectoryEvent(TrajectoryEvent{
		Layer:       LayerTrajectory,
		Type:        "tool.call",
		AgentID:     "agt-1",
		TaskID:      "tsk-1",
		SessionID:   "agt-1",
		TurnSeq:     1,
		PayloadJSON: `{"tool":"read"}`,
	})
	if err != nil || seq2 <= seq1 {
		t.Fatalf("AppendTrajectoryEvent(trajectory): seq=%d err=%v", seq2, err)
	}

	seq3, err := ss.AppendTrajectoryEvent(TrajectoryEvent{
		Layer:       LayerHarness,
		Type:        "raw.frame",
		AgentID:     "agt-1",
		SessionID:   "agt-1",
		Trusted:     false,
		PayloadJSON: `{"raw":"ok"}`,
	})
	if err != nil || seq3 <= seq2 {
		t.Fatalf("AppendTrajectoryEvent(harness): seq=%d err=%v", seq3, err)
	}

	if _, err := ss.AppendTrajectoryEvent(TrajectoryEvent{
		Layer:     TrajectoryLayer("bogus"),
		Type:      "bad.event",
		AgentID:   "agt-1",
		SessionID: "agt-1",
	}); err == nil {
		t.Fatal("expected CHECK constraint error for invalid layer")
	}

	if _, err := ss.DB().Exec(`DELETE FROM trajectory_events WHERE seq = ?`, seq1); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("expected append-only DELETE error, got: %v", err)
	}
	if _, err := ss.DB().Exec(`UPDATE trajectory_events SET type = 'mutated' WHERE seq = ?`, seq1); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("expected append-only UPDATE error, got: %v", err)
	}

	all, err := ss.ListTrajectoryEvents("", 0, 10)
	if err != nil || len(all) != 3 {
		t.Fatalf("ListTrajectoryEvents(all): len=%d err=%v", len(all), err)
	}
	if all[0].SchemaVersion != TrajectorySchemaVersion || !all[0].Trusted {
		t.Fatalf("unexpected first event defaults: %+v", all[0])
	}
	if all[2].Trusted {
		t.Fatalf("expected harness event trusted=false, got true")
	}

	lc, err := ss.ListTrajectoryEvents(string(LayerLifecycle), 0, 10)
	if err != nil || len(lc) != 1 || lc[0].Type != "agent.spawned" {
		t.Fatalf("ListTrajectoryEvents(lifecycle): %+v err=%v", lc, err)
	}

	after, err := ss.ListTrajectoryEvents("", seq1, 10)
	if err != nil || len(after) != 2 || after[0].Seq != seq2 {
		t.Fatalf("ListTrajectoryEvents(afterSeq): %+v err=%v", after, err)
	}
}
