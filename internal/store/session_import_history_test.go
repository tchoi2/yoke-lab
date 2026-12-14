package store

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"
)

func TestImportHistoryRemapsIDsAndPreservesAppendOnlyTriggers(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "sessions", "imp-test", "session.db")
	st, err := OpenSessionStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	_, err = st.InitOrLoadMeta(SessionMeta{
		ID:             "imp-test",
		Title:          "Imported History Test",
		Kind:           KindStandard,
		Cwd:            "/workspace/imported",
		OwnerPrincipal: "local:uid=2002",
		Origin:         "import",
	}, DefaultSessionConfig("replay-gpt-5"))
	if err != nil {
		t.Fatal(err)
	}

	// Advance importer's events_seq so we verify remapping uses importer's sequence!
	for i := 0; i < 5; i++ {
		if _, err := st.NextSeq("pre_existing"); err != nil {
			t.Fatal(err)
		}
	}

	sysBytes := []byte("system prompt")
	sysSum := sha256.Sum256(sysBytes)
	sysHash := hex.EncodeToString(sysSum[:])
	oldSettled := int64(99)

	err = st.ImportHistory(ImportedHistory{
		SessionID: "imp-test",
		Blobs: []BlobRecord{{
			SHA256:    sysHash,
			MimeType:  "text/markdown",
			Bytes:     sysBytes,
			CreatedAt: nowUTC(),
		}},
		Agents: []SessionAgent{
			{ID: "root", Depth: 0, Role: "root", Status: "idle", CreatedAt: nowUTC()},
			{ID: "sub-1", ParentAgentID: "root", Depth: 1, Role: "research", Status: "completed", CreatedAt: nowUTC()},
		},
		ConfigSnapshots: []ConfigSnapshot{{
			ID:                 "snap_1",
			Model:              "replay-gpt-5",
			Effort:             "high",
			Cwd:                "<workspace>",
			SystemPromptSHA256: sysHash,
			ReloadPrompt:       true,
			CompactMode:        "harness",
			CompactPercent:     90,
			CompactTokens:      900000,
			MaxToolRounds:      1024,
			MaxDepth:           3,
			MaxAgents:          4,
			MaxLeafTools:       8,
		}},
		Runs: []Run{{
			ID:               "run_1",
			AgentID:          "root",
			ConfigSnapshotID: "snap_1",
			TriggerSource:    "cli",
			State:            RunStateSucceeded,
			InputTokens:      100,
			OutputTokens:     25,
			CostUSD:          0.01,
			CreatedSeq:       1,
			SettledSeq:       &oldSettled,
			StartedAt:        nowUTC(),
			EndedAt:          nowUTC(),
		}},
		Steps: []Step{{
			ID:           42,
			RunID:        "run_1",
			AgentID:      "root",
			StepIndex:    1,
			StepKind:     StepKindModel,
			State:        StepStateSettled,
			RepairPolicy: RepairSafe,
			DetailJSON:   "{}",
			CreatedSeq:   2,
			SettledSeq:   &oldSettled,
			CreatedAt:    nowUTC(),
			SettledAt:    nowUTC(),
		}},
		Messages: []Message{
			{ID: 100, AgentID: "root", RunID: "run_1", StepIndex: 0, TurnGroupID: 1, Role: "user", Parts: []MessagePart{{Text: "hello"}}, CompactedByID: 7},
			{ID: 101, AgentID: "root", RunID: "run_1", StepIndex: 1, TurnGroupID: 1, Role: "model", Parts: []MessagePart{{Text: "world"}}, CompactedByID: 7},
			{ID: 102, AgentID: "root", RunID: "run_1", StepIndex: 0, TurnGroupID: 0, Role: "compaction_summary", Parts: []MessagePart{{Text: "summary"}}},
			{ID: 103, AgentID: "root", RunID: "run_1", StepIndex: 2, TurnGroupID: 2, Role: "user", Parts: []MessagePart{{Text: "after summary"}}},
		},
		Compactions: []CompactionRecord{{
			ID:               7,
			AgentID:          "root",
			RunID:            "run_1",
			Mode:             "harness",
			UpToMessageID:    101,
			SummaryMessageID: 102,
			TokensBefore:     500,
			TokensAfter:      100,
		}},
		ToolExecutions: []ToolExecution{{
			CallID:     "call_1",
			RunID:      "run_1",
			AgentID:    "root",
			StepIndex:  1,
			ToolName:   "bash",
			ArgsJSON:   `{"cmd":"ls"}`,
			Status:     ToolCompleted,
			OutputText: "README.md",
			StartedAt:  nowUTC(),
			EndedAt:    nowUTC(),
		}},
		TrajectoryEvents: []TrajectoryEvent{{
			Seq:         500,
			EventID:     "evt_orig_1",
			Layer:       LayerTrajectory,
			Type:        "turn.done",
			AgentID:     "root",
			SessionID:   "exported",
			TurnSeq:     1,
			Harness:     "tawl",
			PayloadJSON: `{"ok":true}`,
		}},
	})
	if err != nil {
		t.Fatalf("ImportHistory: %v", err)
	}

	// Verify run created_seq was remapped from importer's sequence (> 5)!
	r, err := st.GetRun("run_1")
	if err != nil {
		t.Fatal(err)
	}
	if r.CreatedSeq <= 5 || r.SettledSeq == nil || *r.SettledSeq <= r.CreatedSeq {
		t.Fatalf("run sequences not remapped from importer sequence: created=%d settled=%v", r.CreatedSeq, r.SettledSeq)
	}

	// Verify ListActiveMessages returns compaction summary + active post-compaction message!
	active, err := st.ListActiveMessages("root")
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 2 || active[0].Role != "compaction_summary" || active[1].Parts[0].Text != "after summary" {
		t.Fatalf("unexpected active messages after compaction remap: %+v", active)
	}

	// Verify append-only triggers are STILL active (DELETE must fail!).
	if _, err := st.DB().Exec(`DELETE FROM messages`); err == nil {
		t.Fatalf("expected append-only trigger to block DELETE on messages")
	}
	if _, err := st.DB().Exec(`DELETE FROM events_seq`); err == nil {
		t.Fatalf("expected append-only trigger to block DELETE on events_seq")
	}

	// Verify daemon.db session_imports provenance round-trip.
	ds, err := OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	rec := SessionImport{
		SessionID:         "imp-test",
		BundleSHA256:      sysHash,
		ExporterName:      "Alice",
		SourceTitle:       "Source",
		CutTurnSeq:        2,
		CutRunID:          "run_1",
		SpecPin:           "spec:worker@" + sysHash,
		WorkspaceRef:      "refs/tawl/imports/imp_1234",
		ImporterPrincipal: "local:uid=2002",
		ImportedAt:        time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := ds.RecordSessionImport(rec); err != nil {
		t.Fatalf("RecordSessionImport: %v", err)
	}
	got, err := ds.GetSessionImport("imp-test")
	if err != nil {
		t.Fatalf("GetSessionImport: %v", err)
	}
	if got.BundleSHA256 != rec.BundleSHA256 || got.ImporterPrincipal != rec.ImporterPrincipal || got.WorkspaceRef != rec.WorkspaceRef {
		t.Fatalf("GetSessionImport mismatch: got %+v, want %+v", got, rec)
	}
}
