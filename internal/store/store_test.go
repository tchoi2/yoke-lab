package store

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSQLiteThreeTierStateMachineInvariants(t *testing.T) {
	tmp := t.TempDir()
	st, err := OpenSessionStore(filepath.Join(tmp, "session.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.AcquireLease("h1", "serve", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := st.AcquireLease("h2", "cli", 10*time.Second); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("expected ErrLeaseHeld, got %v", err)
	}

	cfgIn := DefaultSessionConfig("gemini-4-neon")
	cfgIn.Effort = "xhigh"
	cfgIn.MaxDepth = 5
	cfgIn.MaxAgents = 6
	cfgIn.MaxLeafTools = 12
	meta, err := st.InitOrLoadMeta(SessionMeta{
		ID:     "s1",
		Title:  "Three Tier Test",
		Kind:   KindStandard,
		Cwd:    tmp,
		Pinned: true,
	}, cfgIn)
	if err != nil {
		t.Fatal(err)
	}
	if !meta.Pinned {
		t.Fatal("expected Pinned=true")
	}
	gotCfg, err := st.GetSessionConfig()
	if err != nil {
		t.Fatal(err)
	}
	if gotCfg.Effort != "xhigh" || gotCfg.MaxDepth != 5 || gotCfg.MaxAgents != 6 || gotCfg.MaxLeafTools != 12 || gotCfg.MaxToolRounds != 1024 {
		t.Fatalf("unexpected SessionConfig: %+v", gotCfg)
	}

	// 1. Enqueue a request submission -> session is NOT settled while submission is queued!
	subID, err := st.EnqueueSubmission(DeliveryFollowUp, "web", "build feature", nil)
	if err != nil {
		t.Fatal(err)
	}
	ds := st.DeriveState(false)
	if ds.IsSettled || ds.UIState != "idle" || ds.QueuedSubmissions != 1 {
		t.Fatalf("expected idle + unsettled with 1 queued sub, got %+v", ds)
	}

	// Archive MUST refuse with exact message both in Go and via raw SQLite trigger!
	if aerr := st.SetArchived(true); !errors.Is(aerr, ErrArchiveRequiresSettled) {
		t.Fatalf("expected ErrArchiveRequiresSettled, got %v", aerr)
	}
	if _, rawErr := st.DB().Exec(`UPDATE session_meta SET archived = 1`); rawErr == nil || !strings.Contains(rawErr.Error(), "Archive needs a settled session") {
		t.Fatalf("expected SQLite trigger to block archive, got %v", rawErr)
	}

	// Append-only trigger MUST forbid DELETE and INSERT OR REPLACE!
	if _, delErr := st.DB().Exec(`DELETE FROM submissions WHERE id = ?`, subID); delErr == nil {
		t.Fatal("expected BEFORE DELETE trigger to block DELETE on submissions")
	}

	// 2. Claim submission & start run -> verify runs_live partial unique index blocks concurrent active run on root!
	claimed, err := st.ClaimTurnSubmissions("run_1", DeliveryFollowUp)
	if err != nil || len(claimed) != 1 || claimed[0].State != SubStateRunning {
		t.Fatalf("unexpected claimed submissions: %+v, err=%v", claimed, err)
	}
	snapID, err := st.CreateConfigSnapshot(ConfigSnapshot{
		ID:             "snap_1",
		Model:          "gemini-4-neon",
		Effort:         "xhigh",
		Cwd:            tmp,
		CompactMode:    "harness",
		CompactPercent: 90,
		CompactTokens:  500_000,
	}, []byte("system"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartRun(Run{ID: "run_1", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "web"}); err != nil {
		t.Fatal(err)
	}
	// Attempting a second concurrent run on 'root' MUST fail via runs_live unique partial index!
	if dupErr := st.StartRun(Run{ID: "run_2", AgentID: "root", ConfigSnapshotID: snapID, TriggerSource: "web"}); dupErr == nil {
		t.Fatal("expected runs_live partial unique index to forbid 2 concurrent active runs on root")
	}
	// Attempting INSERT OR REPLACE on runs MUST fail via recursive_triggers + BEFORE DELETE!
	if _, repErr := st.DB().Exec(`INSERT OR REPLACE INTO runs (id, agent_id, config_snapshot_id, trigger_source, state, created_seq, started_at) VALUES ('run_1', 'root', 'snap_1', 'web', 'active', 99, 'now')`); repErr == nil {
		t.Fatal("expected INSERT OR REPLACE to be blocked by append-only trigger")
	}

	// Verify CHECK ((state = 'settled') = (settled_seq IS NOT NULL)) on steps
	if _, chkErr := st.DB().Exec(`INSERT INTO steps (run_id, agent_id, step_index, step_kind, state, repair_policy, created_seq, created_at) VALUES ('run_1', 'root', 0, 'model', 'settled', 'safe', 10, 'now')`); chkErr == nil {
		t.Fatal("expected CHECK constraint to reject state='settled' when settled_seq IS NULL")
	}

	// 3. Create an unsafe ('never') tool step, leave it started, and check derived 'running' vs 'paused'
	stepID, err := st.CreateStep("run_1", "root", 0, StepKindTool, RepairNever, "call_1", "bash", `{"command":"make"}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.TransitionStep(stepID, StepStateStarted, 0, 0, 0, 0, ""); err != nil {
		t.Fatal(err)
	}
	_ = st.RecordToolInFlight("call_1", "run_1", "root", 0, "bash", `{"command":"make"}`)
	_, _ = st.AppendMessage("root", "run_1", 0, 1, "model", []MessagePart{{
		ThoughtSignature: "sig_42",
		FunctionCall:     &FunctionCall{ID: "call_1", Name: "bash", Args: []byte(`{"command":"make"}`)},
	}})

	if dRun := st.DeriveState(true); dRun.UIState != "running" || dRun.IsSettled {
		t.Fatalf("expected UIState='running', got %+v", dRun)
	}
	if dPaused := st.DeriveState(false); dPaused.UIState != "paused" || !dPaused.NeedsRepair || dPaused.IsSettled {
		t.Fatalf("expected UIState='paused' & NeedsRepair=true when no live runner, got %+v", dPaused)
	}

	// 4. Test mid-run Steer promotion on a newly sent queued request
	sub2, err := st.EnqueueSubmission(DeliveryFollowUp, "web", "actually use go test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PromoteSubmissionToSteer(sub2); err != nil {
		t.Fatalf("PromoteSubmissionToSteer failed: %v", err)
	}
	steered, err := st.DrainSubmissions("run_1", DeliverySteer)
	if err != nil || len(steered) != 1 || steered[0].State != SubStateDelivered {
		t.Fatalf("expected promoted steer to drain as 'delivered', got %+v (err=%v)", steered, err)
	}

	// 5. Settle paused run without replay -> verify session becomes 100% settled and archivable!
	n, err := st.SettlePausedOrInterrupted(false)
	if err != nil || n != 1 {
		t.Fatalf("SettlePausedOrInterrupted got n=%d, err=%v", n, err)
	}
	dFinal := st.DeriveState(false)
	if !dFinal.IsSettled || dFinal.UIState != "idle" {
		t.Fatalf("expected IsSettled=true & UIState='idle', got %+v", dFinal)
	}
	// Mutating a settled run MUST fail via BEFORE UPDATE trigger!
	if _, mutErr := st.DB().Exec(`UPDATE runs SET state = 'active', settled_seq = NULL WHERE id = 'run_1'`); mutErr == nil {
		t.Fatal("expected settled run to be immutable")
	}
	// Archiving now succeeds cleanly!
	if err := st.SetArchived(true); err != nil {
		t.Fatalf("expected archive on settled session to succeed, got %v", err)
	}
}

func TestDaemonStoreAndSidebarGrouping(t *testing.T) {
	tmp := t.TempDir()
	ds, err := OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	rows := []SessionIndexRow{
		{SessionMeta: SessionMeta{ID: "cos", Title: "Chief of Staff", Pinned: true}, ActiveStatus: "idle"},
		{SessionMeta: SessionMeta{ID: "paused-1", Title: "Paused Worker"}, ActiveStatus: "paused"},
		{SessionMeta: SessionMeta{ID: "unread-1", Title: "Unread Session", Unread: true}, ActiveStatus: "idle"},
		{SessionMeta: SessionMeta{ID: "run-1", Title: "Active Coding"}, ActiveStatus: "running"},
		{SessionMeta: SessionMeta{ID: "recent-1", Title: "Finished Worker", Kind: KindWorker}, ActiveStatus: "idle"},
	}
	for _, r := range rows {
		if err := ds.UpsertSessionIndex(r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ds.ListSessions(false)
	if err != nil {
		t.Fatal(err)
	}
	grp := GroupSessionsForSidebar(got)
	if len(grp.Pinned) != 1 || len(grp.NeedsAttention) != 2 || len(grp.Running) != 1 || len(grp.Recent) != 1 {
		t.Fatalf("unexpected sidebar grouping: %+v", grp)
	}
}
