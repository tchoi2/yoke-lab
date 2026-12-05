package store

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSessionStorePassiveCrashRecoveryAndCompaction(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "ses_1", "session.db")
	s, err := OpenSessionStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	_, err = s.InitOrLoadMeta(SessionMeta{
		ID:    "ses_1",
		Title: "Test Session",
		Kind:  KindStandard,
		Cwd:   tmp,
		Model: "gemini-2.5-pro",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Singleton lease contention test
	if err := s.AcquireLease("holder-A", "serve", 15*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.AcquireLease("holder-B", "cli", 15*time.Second); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("expected ErrLeaseHeld, got %v", err)
	}

	// 2. Blob deduplication test
	h1, err := s.PutBlob("text/markdown", []byte("SYSTEM PROMPT"))
	if err != nil {
		t.Fatal(err)
	}
	h2, err := s.PutBlob("text/markdown", []byte("SYSTEM PROMPT"))
	if err != nil || h1 != h2 {
		t.Fatalf("expected identical sha256 %s == %s", h1, h2)
	}

	snapID, err := s.CreateConfigSnapshot(ConfigSnapshot{
		ID:             "snap_1",
		Model:          "gemini-2.5-pro",
		Cwd:            tmp,
		CompactMode:    "harness",
		CompactPercent: 90,
		CompactTokens:  160000,
	}, []byte("SYSTEM PROMPT"), nil)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Simulate a crash mid-tool-call (IN_FLIGHT)
	if err := s.StartRun(Run{ID: "run_1", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "tui"}); err != nil {
		t.Fatal(err)
	}
	tg := s.NextTurnGroupID("root")
	_, _ = s.AppendMessage("root", "run_1", 0, tg, "user", []MessagePart{{Text: "deploy service"}})
	_, _ = s.AppendMessage("root", "run_1", 0, tg, "model", []MessagePart{
		{Text: "Deploying...", Thought: true, ThoughtSignature: "sig_opaque_123"},
		{FunctionCall: &FunctionCall{ID: "call_99", Name: "bash", Args: json.RawMessage(`{"command":"./deploy.sh"}`)}},
	})
	if err := s.RecordToolInFlight("call_99", "run_1", "root", 0, "bash", `{"command":"./deploy.sh"}`); err != nil {
		t.Fatal(err)
	}

	// Run Passive Crash Recovery!
	recovered, err := s.RecoverInterruptedRuns()
	if err != nil {
		t.Fatal(err)
	}
	if recovered != 1 {
		t.Fatalf("expected 1 recovered run, got %d", recovered)
	}

	run, err := s.GetRun("run_1")
	if err != nil || run.Status != RunInterrupted {
		t.Fatalf("expected RunInterrupted, got %+v (%v)", run, err)
	}

	activeMsgs, err := s.ListActiveMessages("root")
	if err != nil {
		t.Fatal(err)
	}
	if len(activeMsgs) != 3 {
		t.Fatalf("expected 3 messages (user, model, synthetic tool_response), got %d", len(activeMsgs))
	}
	// Verify thoughtSignature survived verbatim and synthetic FunctionResponse closed call_99
	if activeMsgs[1].Parts[0].ThoughtSignature != "sig_opaque_123" {
		t.Fatalf("thoughtSignature lost: %+v", activeMsgs[1].Parts[0])
	}
	if activeMsgs[2].Parts[0].FunctionResponse == nil || activeMsgs[2].Parts[0].FunctionResponse.ID != "call_99" {
		t.Fatalf("missing synthetic FunctionResponse: %+v", activeMsgs[2])
	}

	// 4. Test Compaction preserving recent turn_group_id while replacing old messages
	tg2 := s.NextTurnGroupID("root")
	_, _ = s.AppendMessage("root", "run_2", 0, tg2, "user", []MessagePart{{Text: "recent question"}})
	_, _ = s.AppendMessage("root", "run_2", 0, tg2, "model", []MessagePart{{Text: "recent answer"}})

	compactIDs := []int64{activeMsgs[0].ID, activeMsgs[1].ID, activeMsgs[2].ID}
	if err := s.RecordCompaction("root", "run_2", "harness", compactIDs, "Summary of deploy crash", 50000, 4000, true); err != nil {
		t.Fatal(err)
	}

	postCompact, err := s.ListActiveMessages("root")
	if err != nil {
		t.Fatal(err)
	}
	if len(postCompact) != 3 || postCompact[0].Role != "compaction_summary" {
		t.Fatalf("expected [compaction_summary, user, model], got %+v", postCompact)
	}
}

func TestDaemonStoreRatesAndSchedules(t *testing.T) {
	tmp := t.TempDir()
	d, err := OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	for i := 0; i < 3; i++ {
		if err := d.CheckAndRecordRate("api_create", 3); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.CheckAndRecordRate("api_create", 3); !errors.Is(err, ErrRateLimitExceeded) {
		t.Fatalf("expected ErrRateLimitExceeded, got %v", err)
	}

	// Schedule < 300s should clamp to 300s (5m)
	if err := d.AddSchedule(Schedule{ID: "sch_1", SessionID: "cos", Name: "hb", EverySec: 60, TargetMode: "fresh", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	list, err := d.ListSchedules("cos")
	if err != nil || len(list) != 1 || list[0].EverySec != 300 {
		t.Fatalf("unexpected schedules: %+v (%v)", list, err)
	}
}
