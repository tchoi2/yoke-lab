package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoteEnvironmentMigrationIdempotentAndRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "daemon.db")

	// 1. Seed a legacy daemon.db whose environments table predates remote metadata columns.
	legacyDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	if _, err := legacyDB.Exec(`
		CREATE TABLE workspaces (
			id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL, updated_at TEXT NOT NULL
		);
		CREATE TABLE environments (
			id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL REFERENCES workspaces(id),
			kind TEXT NOT NULL DEFAULT 'local_dir', root_path TEXT NOT NULL DEFAULT '',
			remote_ref TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT 'ready',
			created_at TEXT NOT NULL, updated_at TEXT NOT NULL
		);
	`); err != nil {
		_ = legacyDB.Close()
		t.Fatalf("seed legacy environments: %v", err)
	}
	_ = legacyDB.Close()

	// 2. OpenDaemonStore must migrate cleanly and be idempotent on reopen.
	ds, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore (first): %v", err)
	}
	if err := ds.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	ds, err = OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore (reopen): %v", err)
	}
	defer ds.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(LeaderLeaseKey, "orch-test", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	// 3. Spawn a local agent (default EnvKindLocalDir) and a remote agent (EnvKindRemoteSandbox).
	localDet, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:          Agent{ID: "agt_local_1", Name: "local", Harness: "yoke-native", State: AgentStateIdleWarm},
		WorkDir:        "/tmp/local-repo",
		IsolationLevel: "I1",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent(local): %v", err)
	}
	if localDet.Environment == nil || localDet.Environment.Kind != EnvKindLocalDir {
		t.Fatalf("local agent environment = %+v, want kind=%q", localDet.Environment, EnvKindLocalDir)
	}

	remoteDet, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:           Agent{ID: "agt_remote_1", Name: "remote", Harness: "yoke-native", State: AgentStateSleeping},
		WorkDir:         "/tmp/remote-repo",
		EnvironmentKind: EnvKindRemoteSandbox,
		DriverName:      "cloud",
		WorkspaceID:     "ws_custom_remote_1",
		EgressProfile:   "restricted",
		RepoRef:         "main",
		IsolationLevel:  "I3",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent(remote): %v", err)
	}
	if remoteDet.Environment == nil {
		t.Fatal("expected Environment populated on GetAgentDetail")
	}
	if remoteDet.Environment.Kind != EnvKindRemoteSandbox ||
		remoteDet.Environment.DriverName != "cloud" ||
		remoteDet.Environment.WorkspaceID != "ws_custom_remote_1" ||
		remoteDet.Environment.EgressProfile != "restricted" ||
		remoteDet.Environment.RepoRef != "main" {
		t.Fatalf("unexpected remote environment: %+v", remoteDet.Environment)
	}

	// 4. Persist remote_ref and last_snapshot_id and verify round-trip.
	if err := ds.UpdateEnvironmentRemoteRef(remoteDet.Environment.ID, "sb-ref-42", "running", "", now.Add(time.Second)); err != nil {
		t.Fatalf("UpdateEnvironmentRemoteRef: %v", err)
	}
	if err := ds.UpdateEnvironmentLastSnapshot(LeaderFence{}, remoteDet.Environment.ID, "snap_unfenced", now.Add(2*time.Second)); err != ErrLeaseLost {
		t.Fatalf("UpdateEnvironmentLastSnapshot(empty fence): want ErrLeaseLost, got %v", err)
	}
	if err := ds.UpdateEnvironmentLastSnapshot(fence, remoteDet.Environment.ID, "snap_verified_1", now.Add(2*time.Second)); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot: %v", err)
	}
	if err := ds.TransitionAgentState(fence, "agt_remote_1", AgentStateIdleWarm, now.Add(10*time.Minute).Format(leaseTimeLayout), nil, now.Add(2*time.Second)); err != nil {
		t.Fatalf("TransitionAgentState: %v", err)
	}

	env, err := ds.GetAgentEnvironment("agt_remote_1")
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	if env.RemoteRef != "sb-ref-42" || env.LastSnapshotID != "snap_verified_1" || env.State != "running" {
		t.Fatalf("GetAgentEnvironment round-trip mismatch: %+v", env)
	}

	// 4b. last_promoted_snapshot_id is fenced, round-trips, and is untouched by snapshot updates.
	if env.LastPromotedSnapshotID != "" {
		t.Fatalf("fresh environment must have empty last_promoted_snapshot_id, got %q", env.LastPromotedSnapshotID)
	}
	if err := ds.SetEnvironmentLastPromotedSnapshotFenced(LeaderFence{}, env.ID, "snap_verified_1", now.Add(2*time.Second)); err != ErrLeaseLost {
		t.Fatalf("SetEnvironmentLastPromotedSnapshotFenced(empty fence): want ErrLeaseLost, got %v", err)
	}
	if err := ds.SetEnvironmentLastPromotedSnapshotFenced(fence, env.ID, "snap_verified_1", now.Add(2*time.Second)); err != nil {
		t.Fatalf("SetEnvironmentLastPromotedSnapshotFenced: %v", err)
	}
	if err := ds.UpdateEnvironmentLastSnapshot(fence, env.ID, "snap_verified_2", now.Add(3*time.Second)); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot: %v", err)
	}
	if env, err = ds.GetAgentEnvironment("agt_remote_1"); err != nil || env.LastPromotedSnapshotID != "snap_verified_1" || env.LastSnapshotID != "snap_verified_2" {
		t.Fatalf("promoted/last snapshot round-trip mismatch: %+v err=%v", env, err)
	}

	// 5. ListRemoteAgentsForReconcile returns ONLY the non-retired remote agent, not local.
	reconcileList, err := ds.ListRemoteAgentsForReconcile()
	if err != nil {
		t.Fatalf("ListRemoteAgentsForReconcile: %v", err)
	}
	if len(reconcileList) != 1 || reconcileList[0].Agent.ID != "agt_remote_1" {
		t.Fatalf("ListRemoteAgentsForReconcile = %+v, want [agt_remote_1]", reconcileList)
	}

	// 6. ReconcileRemoteAgentOnStartup fails closed without a valid leader fence.
	if err := ds.ReconcileRemoteAgentOnStartup(LeaderFence{}, "agt_remote_1", env.ID, now.Add(3*time.Second)); err != ErrLeaseLost {
		t.Fatalf("ReconcileRemoteAgentOnStartup(empty fence): want ErrLeaseLost, got %v", err)
	}

	// Mark degraded then verify UpdateEnvironmentLastSnapshot resets degraded -> running.
	if err := ds.UpdateEnvironmentBindingFenced(fence, env.ID, "sb-42", "sb-ref-42", "degraded", "disk full", now.Add(3*time.Second)); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced(degraded): %v", err)
	}
	// B1: SetEnvironmentSnapshotPendingFenced fails closed without fence and persists pending=1/0.
	if err := ds.SetEnvironmentSnapshotPendingFenced(LeaderFence{}, env.ID, true, now.Add(3*time.Second)); err != ErrLeaseLost {
		t.Fatalf("SetEnvironmentSnapshotPendingFenced(empty fence): want ErrLeaseLost, got %v", err)
	}
	if err := ds.SetEnvironmentSnapshotPendingFenced(fence, env.ID, true, now.Add(3*time.Second)); err != nil {
		t.Fatalf("SetEnvironmentSnapshotPendingFenced(true): %v", err)
	}
	pendEnv, err := ds.GetAgentEnvironment("agt_remote_1")
	if err != nil || !pendEnv.SnapshotPending {
		t.Fatalf("expected SnapshotPending=true, got %+v err=%v", pendEnv, err)
	}
	if err := ds.UpdateEnvironmentLastSnapshot(fence, env.ID, "snap_verified_2", now.Add(4*time.Second)); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot(clear degraded): %v", err)
	}
	clearedEnv, err := ds.GetAgentEnvironment("agt_remote_1")
	if err != nil || clearedEnv.State != "running" || clearedEnv.LastError != "" || clearedEnv.LastSnapshotID != "snap_verified_2" || !clearedEnv.SnapshotPending {
		t.Fatalf("expected degraded cleared to running (with SnapshotPending preserved until explicit clear), got %+v err=%v", clearedEnv, err)
	}
	if err := ds.SetEnvironmentSnapshotPendingFenced(fence, env.ID, false, now.Add(4*time.Second)); err != nil {
		t.Fatalf("SetEnvironmentSnapshotPendingFenced(false): %v", err)
	}
	clearedEnv, err = ds.GetAgentEnvironment("agt_remote_1")
	if err != nil || clearedEnv.SnapshotPending {
		t.Fatalf("expected SnapshotPending=false after clear, got %+v err=%v", clearedEnv, err)
	}
	// Set pending=true again to prove ReconcileRemoteAgentOnStartup clears it when transitioning to sleeping.
	if err := ds.SetEnvironmentSnapshotPendingFenced(fence, env.ID, true, now.Add(4*time.Second)); err != nil {
		t.Fatalf("SetEnvironmentSnapshotPendingFenced(true before reconcile): %v", err)
	}

	// Mark reap_pending keeps remote_ref/sandbox_id and keeps agent in ListRemoteAgentsForReconcile.
	if err := ds.MarkRemoteEnvironmentReapPending(fence, "agt_remote_1", env.ID, "driver unreachable", now.Add(5*time.Second)); err != nil {
		t.Fatalf("MarkRemoteEnvironmentReapPending: %v", err)
	}
	pendingList, err := ds.ListRemoteAgentsForReconcile()
	if err != nil || len(pendingList) != 1 || pendingList[0].Environment.State != "reap_pending" || pendingList[0].Environment.SandboxID != "sb-42" {
		t.Fatalf("expected reap_pending agent still listed with sandbox_id, got %+v err=%v", pendingList, err)
	}

	// Fenced ReconcileRemoteAgentOnStartup clears sandbox_id/remote_ref, keeps last_snapshot_id, and marks sleeping.
	if err := ds.ReconcileRemoteAgentOnStartup(fence, "agt_remote_1", env.ID, now.Add(6*time.Second)); err != nil {
		t.Fatalf("ReconcileRemoteAgentOnStartup: %v", err)
	}
	afterAgt, err := ds.GetAgent("agt_remote_1")
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if afterAgt.State != AgentStateSleeping || afterAgt.IdleWarmUntil != "" {
		t.Fatalf("expected sleeping agent with cleared idle_warm_until, got %+v", afterAgt)
	}
	afterEnv, err := ds.GetAgentEnvironment("agt_remote_1")
	if err != nil {
		t.Fatalf("GetAgentEnvironment after reconcile: %v", err)
	}
	if afterEnv.SandboxID != "" || afterEnv.RemoteRef != "" || afterEnv.State != "sleeping" || afterEnv.LastSnapshotID != "snap_verified_2" {
		t.Fatalf("unexpected environment after startup reconcile: %+v", afterEnv)
	}

	// Second reconcile pass sees zero agents needing reconcile.
	reconcileList2, err := ds.ListRemoteAgentsForReconcile()
	if err != nil {
		t.Fatalf("ListRemoteAgentsForReconcile (2): %v", err)
	}
	if len(reconcileList2) != 0 {
		t.Fatalf("expected 0 agents needing reconcile after reconcile, got %+v", reconcileList2)
	}

	// Retired agent whose env is reap_pending with sandbox_id MUST stay in ListRemoteAgentsForReconcile
	// until ReconcileRemoteAgentOnStartup clears it to 'retired' (N2(b)).
	if err := ds.UpdateEnvironmentBindingFenced(fence, env.ID, "sb-retire-fail", "remote://cloud/sb-retire-fail", "reap_pending", "destroy failed", now.Add(7*time.Second)); err != nil {
		t.Fatalf("seed retired reap_pending: %v", err)
	}
	if _, err := ds.RetireAgent("agt_remote_1", RetireRejectIfActive, now.Add(7*time.Second)); err != nil {
		t.Fatalf("RetireAgent: %v", err)
	}
	retPending, err := ds.ListRemoteAgentsForReconcile()
	if err != nil || len(retPending) != 1 || retPending[0].Agent.State != AgentStateRetired || retPending[0].Environment.State != "reap_pending" {
		t.Fatalf("expected retired agent with reap_pending env listed, got %+v err=%v", retPending, err)
	}
	if err := ds.ReconcileRemoteAgentOnStartup(fence, "agt_remote_1", env.ID, now.Add(8*time.Second)); err != nil {
		t.Fatalf("ReconcileRemoteAgentOnStartup(retired reap_pending): %v", err)
	}
	retEnvAfter, err := ds.GetAgentEnvironment("agt_remote_1")
	if err != nil || retEnvAfter.State != "retired" || retEnvAfter.SandboxID != "" || retEnvAfter.RemoteRef != "" {
		t.Fatalf("expected retired env cleared after reap, got %+v err=%v", retEnvAfter, err)
	}
	retListAfter, err := ds.ListRemoteAgentsForReconcile()
	if err != nil || len(retListAfter) != 0 {
		t.Fatalf("expected 0 rows after retired reap_pending cleared, got %+v err=%v", retListAfter, err)
	}
}

func TestInboxFailedStateMigrationAndFailAgentQueuedInbox(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy-inbox.db")

	// Seed a legacy DB whose inbox table has the pre-PR CHECK constraint without 'failed' and without fail_reason.
	legacyDB, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	if _, err := legacyDB.Exec(`
		CREATE TABLE agents (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'worker',
			harness TEXT NOT NULL DEFAULT 'yoke-native',
			state TEXT NOT NULL DEFAULT 'sleeping',
			active_session_id TEXT NOT NULL DEFAULT '',
			founding_task_id TEXT NOT NULL DEFAULT '',
			budget_usd REAL NOT NULL DEFAULT 0.0,
			total_cost_usd REAL NOT NULL DEFAULT 0.0,
			blocked INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);
		CREATE TABLE inbox (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			agent_id TEXT NOT NULL REFERENCES agents(id),
			sender_id TEXT NOT NULL DEFAULT '',
			mode TEXT NOT NULL DEFAULT 'follow_up' CHECK (mode IN ('steer','follow_up','park','report')),
			urgency TEXT NOT NULL DEFAULT 'batch' CHECK (urgency IN ('immediate','batch','passive')),
			idempotency_key TEXT NOT NULL DEFAULT '',
			dedupe_key TEXT NOT NULL DEFAULT '',
			body TEXT NOT NULL,
			state TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','delivered','dropped','expired')),
			created_at TEXT NOT NULL,
			delivered_at TEXT NOT NULL DEFAULT ''
		);
		INSERT INTO agents (id, name, created_at, updated_at) VALUES ('agt_leg', 'leg', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
		INSERT INTO inbox (agent_id, mode, urgency, body, state, created_at) VALUES ('agt_leg', 'follow_up', 'immediate', 'legacy msg', 'queued', '2026-01-01T00:00:00Z');
	`); err != nil {
		_ = legacyDB.Close()
		t.Fatalf("seed legacy inbox: %v", err)
	}
	_ = legacyDB.Close()

	ds, err := OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore(migrated): %v", err)
	}
	defer ds.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(LeaderLeaseKey, "orch-mig", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	failed, err := ds.FailAgentQueuedInbox(fence, "agt_leg", "invalid git ref", now)
	if err != nil {
		t.Fatalf("FailAgentQueuedInbox: %v", err)
	}
	if len(failed) != 1 || failed[0].State != "failed" || failed[0].FailReason != "invalid git ref" || failed[0].Body != "legacy msg" {
		t.Fatalf("unexpected failed inbox rows: %+v", failed)
	}
	if cnt, err := ds.CountQueuedInbox("agt_leg"); err != nil || cnt != 0 {
		t.Fatalf("expected 0 queued inbox items after fail, got cnt=%d err=%v", cnt, err)
	}
}

// TestListRemoteEnvironmentsWithErrors_IncludesPreSandboxFailFast pins S1:
// a sleeping/blocked fail-fast remote agent with NO sandbox_id/remote_ref and
// env.state='error', last_error!=” MUST NOT be added to ListRemoteAgentsForReconcile
// (keeping reconcile tight) and MUST be returned by ListRemoteEnvironmentsWithErrors.
func TestListRemoteEnvironmentsWithErrors_IncludesPreSandboxFailFast(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "s1-status.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(LeaderLeaseKey, "orch-s1", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := LeaderFence{LeaseKey: LeaderLeaseKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	det, err := ds.SpawnManagedAgent(fence, SpawnManagedAgentReq{
		Agent:           Agent{ID: "agt_s1_failfast", Name: "failfast", Harness: "yoke-native", State: AgentStateSleeping},
		WorkDir:         "/tmp/broken-repo",
		EnvironmentKind: EnvKindRemoteSandbox,
		DriverName:      "cloud",
		WorkspaceID:     "ws_s1_failfast",
		IsolationLevel:  "I3",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	if err := ds.UpdateEnvironmentBindingFenced(fence, det.Environment.ID, "", "", "error", "invalid git ref: refs/heads/missing", now.Add(time.Second)); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}
	if err := ds.CommitTurnOutcome(fence, CommitTurnOutcomeReq{
		AgentID:     "agt_s1_failfast",
		State:       AgentStateSleeping,
		Blocked:     true,
		BlockedKind: "launch_failed",
		BlockedAt:   now.Add(time.Second),
	}, now.Add(time.Second)); err != nil {
		t.Fatalf("CommitTurnOutcome: %v", err)
	}

	reconcileRows, err := ds.ListRemoteAgentsForReconcile()
	if err != nil {
		t.Fatalf("ListRemoteAgentsForReconcile: %v", err)
	}
	if len(reconcileRows) != 0 {
		t.Fatalf("S1: fail-fast sleeping agent with no sandbox MUST NOT widen ListRemoteAgentsForReconcile, got %+v", reconcileRows)
	}

	errRows, err := ds.ListRemoteEnvironmentsWithErrors()
	if err != nil {
		t.Fatalf("ListRemoteEnvironmentsWithErrors: %v", err)
	}
	if len(errRows) != 1 || errRows[0].Agent.ID != "agt_s1_failfast" || errRows[0].Environment.State != "error" || errRows[0].Environment.SandboxID != "" || errRows[0].Environment.LastError != "invalid git ref: refs/heads/missing" {
		t.Fatalf("S1: ListRemoteEnvironmentsWithErrors missing fail-fast agent, got %+v", errRows)
	}
}

func TestOpenDaemonStoreAddsLastPromotedSnapshotColumnToLegacyDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.db")
	ds, err := OpenDaemonStore(path)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	if _, err := ds.db.Exec(`ALTER TABLE environments DROP COLUMN last_promoted_snapshot_id`); err != nil {
		t.Fatalf("simulate legacy schema: %v", err)
	}
	if err := ds.Close(); err != nil {
		t.Fatal(err)
	}
	ds2, err := OpenDaemonStore(path)
	if err != nil {
		t.Fatalf("reopen legacy DB: %v", err)
	}
	defer ds2.Close()
	if _, err := ds2.db.Exec(`SELECT last_promoted_snapshot_id FROM environments LIMIT 1`); err != nil {
		t.Fatalf("column missing after upgrade: %v", err)
	}
}
