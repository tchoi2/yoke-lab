package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRewindCheckpointsTurnCheckpointsAndSessionSwitchDurable(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "daemon.db")
	st, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	now := time.Date(2026, 12, 13, 22, 0, 0, 0, time.UTC)
	lease, err := st.AcquireSessionLease(LeaderLeaseKey, "leader-1", "headless", time.Minute, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: "leader-1", FenceToken: lease.FenceToken}

	det, err := st.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent: Agent{
			ID:      "agt_rwd_store",
			Name:    "rewind-agent",
			Kind:    "worker",
			Harness: "yoke-native",
			State:   AgentStateSleeping,
		},
		WorkDir: t.TempDir(),
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	origSess := det.Agent.ActiveSessionID

	cp1, err := st.RecordTurnCheckpoint(fence, TurnCheckpoint{
		AgentID:    det.Agent.ID,
		SessionID:  origSess,
		TaskID:     "tsk_1",
		Prompt:     "turn 1 prompt",
		SnapshotID: "snap_1",
	}, now.Add(time.Second))
	if err != nil || cp1.TurnNumber != 1 {
		t.Fatalf("RecordTurnCheckpoint 1: cp=%+v err=%v", cp1, err)
	}
	cp2, err := st.RecordTurnCheckpoint(fence, TurnCheckpoint{
		AgentID:    det.Agent.ID,
		SessionID:  origSess,
		TaskID:     "tsk_2",
		Prompt:     "turn 2 prompt",
		SnapshotID: "snap_2",
	}, now.Add(2*time.Second))
	if err != nil || cp2.TurnNumber != 2 {
		t.Fatalf("RecordTurnCheckpoint 2: cp=%+v err=%v", cp2, err)
	}

	// ListTurnCheckpoints returns newest-first.
	pts, err := st.ListTurnCheckpoints(det.Agent.ID, origSess, 10)
	if err != nil || len(pts) != 2 || pts[0].TurnNumber != 2 || pts[1].TurnNumber != 1 {
		t.Fatalf("ListTurnCheckpoints: got %+v err=%v", pts, err)
	}

	// Fork session at turn 1 -> copies turn 1 checkpoint to new session, keeps old session intact.
	forkedSess, err := st.SwitchAgentSessionFenced(fence, SwitchSessionReq{
		AgentID:                 det.Agent.ID,
		FromSessionID:           origSess,
		NewSessionID:            "ses_fork_1",
		NativeSessionID:         "ses_fork_1",
		CopyTurnCheckpointsUpTo: 1,
	}, now.Add(3*time.Second))
	if err != nil || forkedSess.ID != "ses_fork_1" || forkedSess.Status != "active" {
		t.Fatalf("SwitchAgentSessionFenced fork: %+v err=%v", forkedSess, err)
	}
	forkPts, err := st.ListTurnCheckpoints(det.Agent.ID, "", 10)
	if err != nil || len(forkPts) != 1 || forkPts[0].TurnNumber != 1 || forkPts[0].SnapshotID != "snap_1" {
		t.Fatalf("forked session checkpoints: got %+v err=%v", forkPts, err)
	}

	// Record rewind checkpoint and reopen store to prove durability across restarts.
	rwd, err := st.RecordRewindCheckpoint(fence, RewindCheckpoint{
		AgentID:        det.Agent.ID,
		Mode:           "both",
		TargetTurn:     1,
		FromSnapshotID: "snap_2",
		ToSnapshotID:   "snap_1",
		FromSessionID:  origSess,
		ToSessionID:    "ses_fork_1",
	}, now.Add(4*time.Second))
	if err != nil || rwd.ID == "" {
		t.Fatalf("RecordRewindCheckpoint: %+v err=%v", rwd, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("reopen DaemonStore: %v", err)
	}
	defer st2.Close()

	latest, ok, err := st2.GetLatestUndoableRewind(det.Agent.ID)
	if err != nil || !ok || latest.ID != rwd.ID || latest.FromSnapshotID != "snap_2" || latest.FromSessionID != origSess {
		t.Fatalf("GetLatestUndoableRewind after restart: latest=%+v ok=%v err=%v", latest, ok, err)
	}

	// Undo: reactivate origSess and mark rewind undone.
	if _, err := st2.SwitchAgentSessionFenced(fence, SwitchSessionReq{
		AgentID:            det.Agent.ID,
		FromSessionID:      "ses_fork_1",
		NewSessionID:       origSess,
		ReactivateExisting: true,
	}, now.Add(5*time.Second)); err != nil {
		t.Fatalf("SwitchAgentSessionFenced reactivate: %v", err)
	}
	if err := st2.MarkRewindUndone(fence, rwd.ID, "snap_pre_undo_1", now.Add(5*time.Second)); err != nil {
		t.Fatalf("MarkRewindUndone: %v", err)
	}
	if _, ok, err := st2.GetLatestUndoableRewind(det.Agent.ID); err != nil || ok {
		t.Fatalf("expected no undoable rewind after MarkRewindUndone, ok=%v err=%v", ok, err)
	}
	undone, ok, err := st2.GetLatestUndoneRewind(det.Agent.ID)
	if err != nil || !ok || undone.ID != rwd.ID || undone.PreUndoSnapshotID != "snap_pre_undo_1" {
		t.Fatalf("GetLatestUndoneRewind: undone=%+v ok=%v err=%v", undone, ok, err)
	}
	restoredPts, err := st2.ListTurnCheckpoints(det.Agent.ID, "", 10)
	if err != nil || len(restoredPts) != 2 {
		t.Fatalf("original session checkpoints should still have 2 turns: got %+v err=%v", restoredPts, err)
	}
}

func TestUpdateEnvironmentLastSnapshotPreserveWorkLost(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "daemon.db")
	st, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC()
	lease, err := st.AcquireSessionLease(LeaderLeaseKey, "leader-wl", "headless", 30*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: "leader-wl", FenceToken: lease.FenceToken}
	det, err := st.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent: Agent{
			ID:      "agt_wl_store",
			Name:    "wl-agent",
			Kind:    "worker",
			Harness: "yoke-native",
			State:   AgentStateSleeping,
		},
		WorkDir: t.TempDir(),
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	envID := det.Environment.ID

	if err := st.MarkEnvironmentWorkLost(fence, envID, "rewind_discard_unsnapshotted", "discarded unsnapshotted changes", now); err != nil {
		t.Fatalf("MarkEnvironmentWorkLost: %v", err)
	}
	// PreserveWorkLost MUST update last_snapshot_id while keeping work_lost=true and metadata intact!
	if err := st.UpdateEnvironmentLastSnapshotPreserveWorkLost(fence, envID, "snap_rolled_back", now.Add(time.Second)); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshotPreserveWorkLost: %v", err)
	}
	env, err := st.GetAgentEnvironment(det.Agent.ID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if env.LastSnapshotID != "snap_rolled_back" {
		t.Fatalf("expected LastSnapshotID=snap_rolled_back, got %q", env.LastSnapshotID)
	}
	if !env.WorkLost || env.WorkLostKind != "rewind_discard_unsnapshotted" || env.WorkLostSummary != "discarded unsnapshotted changes" || env.WorkLostAt == "" {
		t.Fatalf("BB VIOLATION: UpdateEnvironmentLastSnapshotPreserveWorkLost cleared work_lost: %+v", env)
	}

	// Normal UpdateEnvironmentLastSnapshot (fresh verified snapshot) still clears work_lost.
	if err := st.UpdateEnvironmentLastSnapshot(fence, envID, "snap_fresh", now.Add(2*time.Second)); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot: %v", err)
	}
	env2, err := st.GetAgentEnvironment(det.Agent.ID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if env2.LastSnapshotID != "snap_fresh" || env2.WorkLost || env2.WorkLostKind != "" {
		t.Fatalf("expected fresh snapshot to clear work_lost, got %+v", env2)
	}
}

func TestTruncateForkedSessionDBAtTurnPreservesSourceAndTriggers(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src", "session.db")

	src, err := OpenSessionStore(srcPath)
	if err != nil {
		t.Fatalf("OpenSessionStore src: %v", err)
	}
	defer src.Close()
	if _, err := src.InitOrLoadMeta(SessionMeta{ID: "ses_src", Title: "src", Kind: KindStandard, Cwd: dir}, DefaultSessionConfig("test-model")); err != nil {
		t.Fatal(err)
	}
	cfgSnapID, err := src.CreateConfigSnapshot(ConfigSnapshot{
		ID: "cfg_1", Model: "test-model", Effort: "high", Cwd: dir,
		CompactMode: "harness", CompactPercent: 90, CompactTokens: 900000,
	}, []byte("sys"), nil)
	if err != nil {
		t.Fatal(err)
	}

	// Record Turn 1 and Turn 2 in src.
	if err := src.StartRun(Run{ID: "run_1", AgentID: "root", ConfigSnapshotID: cfgSnapID, TriggerSource: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.AppendMessage("root", "run_1", 0, 1, "user", []MessagePart{{Text: "turn 1 user"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.AppendMessage("root", "run_1", 1, 1, "model", []MessagePart{{Text: "turn 1 reply"}}); err != nil {
		t.Fatal(err)
	}
	if err := src.FinishRun("run_1", RunStateSucceeded, ""); err != nil {
		t.Fatal(err)
	}

	if err := src.StartRun(Run{ID: "run_2", AgentID: "root", ConfigSnapshotID: cfgSnapID, TriggerSource: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.AppendMessage("root", "run_2", 0, 2, "user", []MessagePart{{Text: "turn 2 user"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.AppendMessage("root", "run_2", 1, 2, "model", []MessagePart{{Text: "turn 2 reply"}}); err != nil {
		t.Fatal(err)
	}
	if err := src.FinishRun("run_2", RunStateSucceeded, ""); err != nil {
		t.Fatal(err)
	}

	// VACUUM INTO dstPath2 and truncate at turn 1.
	dstPath2 := filepath.Join(dir, "dst", "fork.db")
	if err := os.MkdirAll(filepath.Dir(dstPath2), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := src.DB().Exec(`VACUUM INTO ?`, dstPath2); err != nil {
		t.Fatalf("VACUUM INTO: %v", err)
	}
	if err := TruncateForkedSessionDBAtTurn(dstPath2, "ses_dst", 1); err != nil {
		t.Fatalf("TruncateForkedSessionDBAtTurn: %v", err)
	}

	// Verify source still has 4 messages (2 turns).
	srcMsgs, err := src.ListActiveMessages("root")
	if err != nil || len(srcMsgs) != 4 {
		t.Fatalf("source messages should be untouched (4), got %d (err=%v)", len(srcMsgs), err)
	}

	// Verify fork has ONLY Turn 1 (2 messages) AND append-only delete trigger is active!
	dst, err := OpenSessionStore(dstPath2)
	if err != nil {
		t.Fatalf("OpenSessionStore dst: %v", err)
	}
	defer dst.Close()

	dstMsgs, err := dst.ListActiveMessages("root")
	if err != nil || len(dstMsgs) != 2 {
		t.Fatalf("forked messages should have 2 (turn 1 only), got %d (err=%v)", len(dstMsgs), err)
	}
	if dstMsgs[0].Parts[0].Text != "turn 1 user" || dstMsgs[1].Parts[0].Text != "turn 1 reply" {
		t.Fatalf("unexpected forked messages: %+v", dstMsgs)
	}
	if _, err := dst.DB().Exec(`DELETE FROM messages`); err == nil {
		t.Fatalf("expected append-only trigger trg_messages_no_delete to reject DELETE on forked db")
	}
}
