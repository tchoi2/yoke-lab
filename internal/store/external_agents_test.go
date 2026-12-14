package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestExternalAgentMigrationFromPreM2DBIsIdempotent(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")

	// Simulate an M1b daemon.db where agents exists WITHOUT the origin column and WITHOUT processes table.
	raw, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	if _, err := raw.Exec(`
		CREATE TABLE sessions_index (
			id TEXT PRIMARY KEY,
			title TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'standard',
			parent_session_id TEXT NOT NULL DEFAULT '',
			template TEXT NOT NULL DEFAULT '',
			cwd TEXT NOT NULL,
			worktree_path TEXT NOT NULL DEFAULT '',
			worktree_branch TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT 'gemini-4-neon',
			archived INTEGER NOT NULL DEFAULT 0,
			active_status TEXT NOT NULL DEFAULT 'idle',
			total_runs INTEGER NOT NULL DEFAULT 0,
			total_cost_usd REAL NOT NULL DEFAULT 0.0,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);
		CREATE TABLE agents (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'standard',
			spec_ref TEXT NOT NULL DEFAULT '',
			charter TEXT NOT NULL DEFAULT '',
			founding_task_id TEXT NOT NULL DEFAULT '',
			active_session_id TEXT NOT NULL DEFAULT '',
			harness TEXT NOT NULL DEFAULT 'yoke',
			state TEXT NOT NULL DEFAULT 'idle',
			blocked INTEGER NOT NULL DEFAULT 0,
			budget_usd REAL NOT NULL DEFAULT 0.0,
			total_cost_usd REAL NOT NULL DEFAULT 0.0,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			retired_at TEXT NOT NULL DEFAULT ''
		);
		INSERT INTO agents (id, name, kind, charter, active_session_id, harness, state, created_at, updated_at)
		VALUES ('legacy-managed', 'Legacy Managed', 'standard', 'Legacy', 'legacy-managed', 'yoke', 'idle', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z');
	`); err != nil {
		t.Fatalf("seed pre-M2 schema: %v", err)
	}
	_ = raw.Close()

	// Open twice to confirm idempotent ALTER TABLE and processes table creation.
	for attempt := 0; attempt < 2; attempt++ {
		ds, err := OpenDaemonStore(dbPath)
		if err != nil {
			t.Fatalf("attempt %d OpenDaemonStore: %v", attempt, err)
		}
		agt, err := ds.GetAgent("legacy-managed")
		if err != nil {
			_ = ds.Close()
			t.Fatalf("attempt %d GetAgent: %v", attempt, err)
		}
		if agt.Origin != AgentOriginManaged || agt.StateSource != StateSourceSupervised {
			_ = ds.Close()
			t.Fatalf("attempt %d expected managed/supervised, got origin=%q source=%q", attempt, agt.Origin, agt.StateSource)
		}
		// Verify processes table exists and is queryable.
		var cnt int
		if err := ds.db.QueryRow(`SELECT COUNT(1) FROM processes`).Scan(&cnt); err != nil {
			_ = ds.Close()
			t.Fatalf("attempt %d query processes: %v", attempt, err)
		}
		_ = ds.Close()
	}
}

func TestRegisterExternalAgentAndFilters(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Missing harness fails validation.
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{ID: "bad-1"}, now); err == nil {
		t.Fatal("expected error when harness is empty")
	}

	// Missing parent returns ErrNotFound.
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{
		ID:       "orphan-1",
		Harness:  "codex",
		ParentID: "does-not-exist",
	}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing parent, got %v", err)
	}

	// Seed a managed parent lead.
	if err := s.SyncSessionCreated(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "lead", Title: "Lead", Kind: KindStandard, Cwd: "/repo"},
	}, nil); err != nil {
		t.Fatalf("SyncSessionCreated: %v", err)
	}

	// Register external child with worktree -> I2 mount, tags, parent edges, process row.
	detail, err := s.RegisterExternalAgent(RegisterExternalAgentReq{
		ID:              "ext-codex-1",
		Name:            "Codex Worker",
		Harness:         "codex",
		ParentID:        "lead",
		Charter:         "Implement parser",
		Cwd:             "/repo",
		WorktreePath:    "/repo-wt/codex-1",
		WorktreeBranch:  "feat/parser",
		Host:            "workstation",
		PID:             4242,
		TmuxTarget:      "%12",
		NativeSessionID: "cx-sess-1",
		Tags:            []string{"team/core", "lang/go"},
	}, now)
	if err != nil {
		t.Fatalf("RegisterExternalAgent: %v", err)
	}
	if detail.Agent.ID != "ext-codex-1" || detail.Agent.Origin != AgentOriginExternal || detail.Agent.StateSource != StateSourceReported {
		t.Fatalf("unexpected external agent metadata: %+v", detail.Agent)
	}
	if detail.Agent.Kind != "external" || detail.Agent.State != AgentStateActive {
		t.Fatalf("expected default kind=external state=active, got %+v", detail.Agent)
	}
	if detail.Process == nil || detail.Process.Harness != "codex" || detail.Process.PID != 4242 || detail.Process.Host != "workstation" || detail.Process.TmuxTarget != "%12" || detail.Process.NativeSessionID != "cx-sess-1" || detail.Process.EndedAt != "" {
		t.Fatalf("unexpected process row: %+v", detail.Process)
	}
	if detail.Process.SessionID != "" {
		t.Fatalf("expected empty/NULL session_id on external process, got %q", detail.Process.SessionID)
	}
	if detail.Mount == nil || detail.Mount.IsolationLevel != "I2" {
		t.Fatalf("expected I2 mount for worktree_path, got %+v", detail.Mount)
	}
	if len(detail.Tags) != 2 {
		t.Fatalf("expected 2 tags, got %+v", detail.Tags)
	}
	if len(detail.Edges) != 2 {
		t.Fatalf("expected 2 edges (spawned_by + reports_to), got %+v", detail.Edges)
	}

	// Duplicate ID returns ErrConflict.
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{
		ID:      "ext-codex-1",
		Harness: "codex",
	}, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate ID, got %v", err)
	}

	// Empty ID generates UUID; cwd without worktree -> I1 mount.
	autoDet, err := s.RegisterExternalAgent(RegisterExternalAgentReq{
		Name:    "OpenCode Peer",
		Harness: "opencode",
		Cwd:     "/repo",
	}, now)
	if err != nil {
		t.Fatalf("RegisterExternalAgent(auto ID): %v", err)
	}
	if len(autoDet.Agent.ID) < 36 {
		t.Fatalf("expected UUID when ID omitted, got %q", autoDet.Agent.ID)
	}
	if autoDet.Mount == nil || autoDet.Mount.IsolationLevel != "I1" {
		t.Fatalf("expected I1 mount for cwd-only registration, got %+v", autoDet.Mount)
	}

	// Verify Origin & Harness filters on ListAgents.
	extOnly, err := s.ListAgents(AgentFilter{Origin: AgentOriginExternal})
	if err != nil || len(extOnly) != 2 {
		t.Fatalf("ListAgents(origin=external): len=%d err=%v", len(extOnly), err)
	}
	managedOnly, err := s.ListAgents(AgentFilter{Origin: AgentOriginManaged})
	if err != nil || len(managedOnly) != 1 || managedOnly[0].ID != "lead" {
		t.Fatalf("ListAgents(origin=managed): got=%+v err=%v", managedOnly, err)
	}
	codexOnly, err := s.ListAgents(AgentFilter{Harness: "codex"})
	if err != nil || len(codexOnly) != 1 || codexOnly[0].ID != "ext-codex-1" {
		t.Fatalf("ListAgents(harness=codex): got=%+v err=%v", codexOnly, err)
	}

	// Verify ListActiveExternalProcesses returns worktree branch and cwd.
	views, err := s.ListActiveExternalProcesses()
	if err != nil || len(views) != 2 {
		t.Fatalf("ListActiveExternalProcesses: len=%d err=%v", len(views), err)
	}
	var foundCodex *ExternalProcessView
	for i := range views {
		if views[i].AgentID == "ext-codex-1" {
			foundCodex = &views[i]
		}
	}
	if foundCodex == nil || foundCodex.WorktreeBranch != "feat/parser" || foundCodex.Cwd != "/repo-wt/codex-1" || foundCodex.StateSource != StateSourceReported {
		t.Fatalf("unexpected ExternalProcessView: %+v", foundCodex)
	}
}

func TestUpdateExternalAgentHeartbeatAndReopenProcess(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if err := s.SyncSessionCreated(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "managed-1", Title: "Managed", Kind: KindStandard, Cwd: "/repo"},
	}, nil); err != nil {
		t.Fatalf("SyncSessionCreated: %v", err)
	}

	// Reject PATCH on managed agent with ErrManagedAgent.
	idle := "idle"
	if _, err := s.UpdateExternalAgent("managed-1", ExternalAgentPatch{State: &idle}, t0); !errors.Is(err, ErrManagedAgent) {
		t.Fatalf("expected ErrManagedAgent, got %v", err)
	}
	// Reject PATCH on missing agent with ErrNotFound.
	if _, err := s.UpdateExternalAgent("no-such-agent", ExternalAgentPatch{State: &idle}, t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	det, err := s.RegisterExternalAgent(RegisterExternalAgentReq{
		ID:      "ext-1",
		Name:    "Initial",
		Harness: "claude-code",
		Host:    "devbox",
		PID:     1001,
	}, t0)
	if err != nil {
		t.Fatalf("RegisterExternalAgent: %v", err)
	}
	firstProcID := det.Process.ID

	t1 := t0.Add(30 * time.Second)
	newName := "Renamed"
	newState := "idle"
	blocked := true
	charter := "Updated charter"
	newPID := 1002
	newTmux := "%99"
	newNative := "cc-uuid-1"
	updated, err := s.UpdateExternalAgent("ext-1", ExternalAgentPatch{
		Name:            &newName,
		State:           &newState,
		Blocked:         &blocked,
		Charter:         &charter,
		PID:             &newPID,
		TmuxTarget:      &newTmux,
		NativeSessionID: &newNative,
	}, t1)
	if err != nil {
		t.Fatalf("UpdateExternalAgent: %v", err)
	}
	if updated.Agent.Name != newName || updated.Agent.State != AgentStateIdle || !updated.Agent.Blocked || updated.Agent.Charter != charter {
		t.Fatalf("unexpected updated agent: %+v", updated.Agent)
	}
	if updated.Process == nil || updated.Process.ID != firstProcID || updated.Process.PID != 1002 || updated.Process.TmuxTarget != "%99" || updated.Process.NativeSessionID != "cc-uuid-1" {
		t.Fatalf("expected same active process updated in place, got %+v", updated.Process)
	}
	if updated.Process.LastSeenAt != formatStoreTime(t1) {
		t.Fatalf("last_seen_at=%q want %q", updated.Process.LastSeenAt, formatStoreTime(t1))
	}

	// Expire the process via sweep, then send an update setting active -> opens a new process row.
	t2 := t1.Add(10 * time.Minute)
	swept, err := s.SweepStaleExternalProcesses("devbox", 5*time.Minute, func(int) bool { return true }, t2)
	if err != nil || swept != 1 {
		t.Fatalf("SweepStaleExternalProcesses: swept=%d err=%v", swept, err)
	}
	afterSweep, err := s.GetAgentDetail("ext-1")
	if err != nil {
		t.Fatalf("GetAgentDetail after sweep: %v", err)
	}
	if afterSweep.Agent.State != AgentStateUnknown {
		t.Fatalf("expected state=unknown after sweep, got %q", afterSweep.Agent.State)
	}
	if afterSweep.Process == nil || afterSweep.Process.EndedAt == "" {
		t.Fatalf("expected ended process after sweep, got %+v", afterSweep.Process)
	}

	t3 := t2.Add(5 * time.Second)
	active := "active"
	rePID := 2002
	reopened, err := s.UpdateExternalAgent("ext-1", ExternalAgentPatch{State: &active, PID: &rePID}, t3)
	if err != nil {
		t.Fatalf("UpdateExternalAgent reopen: %v", err)
	}
	if reopened.Agent.State != AgentStateActive {
		t.Fatalf("expected state=active after reopen, got %q", reopened.Agent.State)
	}
	if reopened.Process == nil || reopened.Process.ID == firstProcID || reopened.Process.EndedAt != "" || reopened.Process.PID != 2002 {
		t.Fatalf("expected new active process row, got %+v", reopened.Process)
	}
}

func TestSweepStaleExternalProcessesNeverProbesRemoteHost(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	// 1. Local dead PID (explicit local host)
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{
		ID: "local-dead", Harness: "codex", Host: "host-a", PID: 5555,
	}, t0); err != nil {
		t.Fatal(err)
	}
	// 2. Local dead PID (empty host == local)
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{
		ID: "empty-host-dead", Harness: "codex", Host: "", PID: 6666,
	}, t0); err != nil {
		t.Fatal(err)
	}
	// 3. Remote host with PID that is NOT alive locally -> MUST NOT probe /proc or sweep while TTL is fresh!
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{
		ID: "remote-alive", Harness: "opencode", Host: "host-b", PID: 7777,
	}, t0); err != nil {
		t.Fatal(err)
	}
	// 4. Local alive PID within TTL -> stays active.
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{
		ID: "local-alive", Harness: "claude-code", Host: "host-a", PID: 8888,
	}, t0); err != nil {
		t.Fatal(err)
	}

	probed := map[int]bool{}
	pidAlive := func(pid int) bool {
		probed[pid] = true
		return pid == 8888
	}

	t1 := t0.Add(1 * time.Minute)
	swept, err := s.SweepStaleExternalProcesses("host-a", 5*time.Minute, pidAlive, t1)
	if err != nil {
		t.Fatalf("SweepStaleExternalProcesses: %v", err)
	}
	if swept != 2 {
		t.Fatalf("expected 2 swept (local-dead + empty-host-dead), got %d", swept)
	}
	if probed[7777] {
		t.Fatal("SweepStaleExternalProcesses MUST NEVER probe pidAlive for a remote host")
	}

	for _, id := range []string{"local-dead", "empty-host-dead"} {
		det, err := s.GetAgentDetail(id)
		if err != nil {
			t.Fatalf("GetAgentDetail(%s): %v", id, err)
		}
		if det.Agent.State != AgentStateUnknown {
			t.Fatalf("%s state=%q want unknown (never idle)", id, det.Agent.State)
		}
		if det.Process == nil || det.Process.EndedAt == "" {
			t.Fatalf("%s process should have ended_at set: %+v", id, det.Process)
		}
	}
	for _, id := range []string{"remote-alive", "local-alive"} {
		det, err := s.GetAgentDetail(id)
		if err != nil {
			t.Fatalf("GetAgentDetail(%s): %v", id, err)
		}
		if det.Agent.State != AgentStateActive || det.Process == nil || det.Process.EndedAt != "" {
			t.Fatalf("%s should remain active with open process, got %+v", id, det)
		}
	}

	// After heartbeatTTL elapses, remote-alive and local-alive BOTH expire to unknown.
	t2 := t0.Add(6 * time.Minute)
	swept2, err := s.SweepStaleExternalProcesses("host-a", 5*time.Minute, pidAlive, t2)
	if err != nil || swept2 != 2 {
		t.Fatalf("SweepStaleExternalProcesses after TTL: swept=%d err=%v", swept2, err)
	}
	for _, id := range []string{"remote-alive", "local-alive"} {
		det, err := s.GetAgentDetail(id)
		if err != nil {
			t.Fatalf("GetAgentDetail(%s): %v", id, err)
		}
		if det.Agent.State != AgentStateUnknown || det.Process == nil || det.Process.EndedAt == "" {
			t.Fatalf("%s should be unknown with ended process after TTL, got %+v", id, det)
		}
	}
}

func TestRetireAgentChildPoliciesAndEdgeHistory(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if err := s.SyncSessionCreated(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "lead", Title: "Lead", Kind: KindStandard, Cwd: "/repo"},
	}, nil); err != nil {
		t.Fatal(err)
	}
	// Tree: lead -> mid -> leaf1, leaf2; lead -> cascade-root -> cascade-child -> cascade-grandchild
	for _, req := range []RegisterExternalAgentReq{
		{ID: "mid", Name: "Mid", Harness: "codex", ParentID: "lead"},
		{ID: "leaf1", Name: "Leaf 1", Harness: "opencode", ParentID: "mid"},
		{ID: "leaf2", Name: "Leaf 2", Harness: "claude-code", ParentID: "mid"},
		{ID: "cascade-root", Name: "Cascade Root", Harness: "codex", ParentID: "lead"},
		{ID: "cascade-child", Name: "Cascade Child", Harness: "codex", ParentID: "cascade-root"},
		{ID: "cascade-grandchild", Name: "Cascade Grandchild", Harness: "opencode", ParentID: "cascade-child"},
	} {
		if _, err := s.RegisterExternalAgent(req, t0); err != nil {
			t.Fatalf("RegisterExternalAgent(%s): %v", req.ID, err)
		}
	}

	// Invalid policy returns error.
	if _, err := s.RetireAgent("mid", RetireChildPolicy("bogus"), t0); err == nil {
		t.Fatal("expected error for invalid child_policy")
	}

	// Default policy (empty -> reject_if_active) rejects when active children exist.
	if _, err := s.RetireAgent("mid", "", t0.Add(time.Second)); !errors.Is(err, ErrActiveChildren) {
		t.Fatalf("expected ErrActiveChildren, got %v", err)
	}

	// reparent_to_grandparent closes old reports_to edges (valid_to != '') and inserts new reports_to -> lead.
	t1 := t0.Add(10 * time.Second)
	retiredMid, err := s.RetireAgent("mid", RetireReparentGrandparent, t1)
	if err != nil {
		t.Fatalf("RetireAgent(reparent_to_grandparent): %v", err)
	}
	if retiredMid.State != AgentStateRetired || retiredMid.RetiredAt != formatStoreTime(t1) {
		t.Fatalf("unexpected retired mid: %+v", retiredMid)
	}
	midDet, err := s.GetAgentDetail("mid")
	if err != nil || midDet.Process == nil || midDet.Process.EndedAt != formatStoreTime(t1) {
		t.Fatalf("expected mid process ended_at=%s, got %+v err=%v", formatStoreTime(t1), midDet.Process, err)
	}

	// Verify leaf1 & leaf2 now report to lead AND preserve closed edge to mid + original spawned_by edge!
	for _, cid := range []string{"leaf1", "leaf2"} {
		det, err := s.GetAgentDetail(cid)
		if err != nil {
			t.Fatalf("GetAgentDetail(%s): %v", cid, err)
		}
		var sawClosedOld, sawOpenNew, sawSpawnedBy bool
		for _, e := range det.Edges {
			if e.FromAgentID != cid {
				continue
			}
			if e.EdgeType == EdgeReportsTo && e.ToAgentID == "mid" && e.ValidTo == formatStoreTime(t1) {
				sawClosedOld = true
			}
			if e.EdgeType == EdgeReportsTo && e.ToAgentID == "lead" && e.ValidTo == "" && e.ValidFrom == formatStoreTime(t1) {
				sawOpenNew = true
			}
			if e.EdgeType == EdgeSpawnedBy && e.ToAgentID == "mid" && e.ValidTo == "" {
				sawSpawnedBy = true
			}
		}
		if !sawClosedOld || !sawOpenNew || !sawSpawnedBy {
			t.Fatalf("%s edges mismatch (closedOld=%v openNew=%v spawnedBy=%v): %+v", cid, sawClosedOld, sawOpenNew, sawSpawnedBy, det.Edges)
		}
	}

	// Tree under lead now has leaf1 & leaf2 as direct children (and mid is no longer their parent).
	tree, err := s.GetAgentTree("lead", 5)
	if err != nil {
		t.Fatalf("GetAgentTree: %v", err)
	}
	directIDs := map[string]bool{}
	for _, ch := range tree.Children {
		directIDs[ch.Agent.ID] = true
	}
	if !directIDs["leaf1"] || !directIDs["leaf2"] {
		t.Fatalf("expected leaf1 and leaf2 reparented directly under lead, got children=%+v", directIDs)
	}

	// cascade_retire retires entire descendant subtree + self and closes all open processes in one tx.
	t2 := t0.Add(20 * time.Second)
	retiredCR, err := s.RetireAgent("cascade-root", RetireCascade, t2)
	if err != nil {
		t.Fatalf("RetireAgent(cascade_retire): %v", err)
	}
	if retiredCR.State != AgentStateRetired {
		t.Fatalf("expected cascade-root retired, got %+v", retiredCR)
	}
	for _, id := range []string{"cascade-root", "cascade-child", "cascade-grandchild"} {
		det, err := s.GetAgentDetail(id)
		if err != nil {
			t.Fatalf("GetAgentDetail(%s): %v", id, err)
		}
		if det.Agent.State != AgentStateRetired || det.Agent.RetiredAt != formatStoreTime(t2) {
			t.Fatalf("expected %s retired at %s, got %+v", id, formatStoreTime(t2), det.Agent)
		}
		if det.Process == nil || det.Process.EndedAt != formatStoreTime(t2) {
			t.Fatalf("expected %s process closed at %s, got %+v", id, formatStoreTime(t2), det.Process)
		}
	}

	// Retiring a root agent with reparent_to_grandparent (no grandparent) closes child's reports_to edge without inserting a new one.
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{ID: "solo-parent", Harness: "codex"}, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{ID: "solo-child", Harness: "codex", ParentID: "solo-parent"}, t0); err != nil {
		t.Fatal(err)
	}
	t3 := t0.Add(30 * time.Second)
	if _, err := s.RetireAgent("solo-parent", RetireReparentGrandparent, t3); err != nil {
		t.Fatalf("RetireAgent(solo-parent): %v", err)
	}
	scDet, err := s.GetAgentDetail("solo-child")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range scDet.Edges {
		if e.EdgeType == EdgeReportsTo && e.ValidTo == "" {
			t.Fatalf("expected solo-child to have no open reports_to edge after root parent reparent, got %+v", e)
		}
	}
}

func TestExternalAgentEdgeCasesAndConcurrency(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Invalid IDs containing '/' or whitespace are rejected so URL/ref routing cannot break.
	for _, badID := range []string{"foo/bar", "bad id", "tab\tid"} {
		if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{ID: badID, Harness: "codex"}, t0); err == nil {
			t.Fatalf("expected error for invalid agent id %q", badID)
		}
	}

	// Reopening a swept (unknown) agent by sending fresh process info (without explicit state)
	// must open a new process AND recover state from unknown -> active.
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{ID: "ext-reopen", Harness: "codex", Host: "devbox", PID: 100}, t0); err != nil {
		t.Fatal(err)
	}
	if swept, err := s.SweepStaleExternalProcesses("devbox", 5*time.Minute, func(int) bool { return false }, t0.Add(time.Second)); err != nil || swept != 1 {
		t.Fatalf("expected 1 swept, got %d err=%v", swept, err)
	}
	newPID := 200
	recovered, err := s.UpdateExternalAgent("ext-reopen", ExternalAgentPatch{PID: &newPID}, t0.Add(2*time.Second))
	if err != nil {
		t.Fatalf("UpdateExternalAgent(reopen by pid): %v", err)
	}
	if recovered.Agent.State != AgentStateActive {
		t.Fatalf("expected unknown agent reopened with fresh PID to recover to active, got %q", recovered.Agent.State)
	}
	if recovered.Process == nil || recovered.Process.EndedAt != "" || recovered.Process.PID != 200 {
		t.Fatalf("expected fresh active process with pid=200, got %+v", recovered.Process)
	}

	// Concurrent RegisterExternalAgent with the same ID: exactly 1 succeeds, all others get ErrConflict.
	const workers = 8
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func() {
			_, rerr := s.RegisterExternalAgent(RegisterExternalAgentReq{
				ID:      "race-dup-id",
				Harness: "codex",
			}, t0)
			errs <- rerr
		}()
	}
	var okCnt, conflictCnt int
	for i := 0; i < workers; i++ {
		e := <-errs
		switch {
		case e == nil:
			okCnt++
		case errors.Is(e, ErrConflict):
			conflictCnt++
		default:
			t.Fatalf("unexpected concurrent register error: %v", e)
		}
	}
	if okCnt != 1 || conflictCnt != workers-1 {
		t.Fatalf("concurrent duplicate register: ok=%d conflict=%d want 1/%d", okCnt, conflictCnt, workers-1)
	}
}

func TestReopenCarriesForwardProcessFieldsAndFixedWidthTimestampSorting(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	// Finding 3: whole-second timestamp followed by sub-second timestamp in the same second.
	// With variable-width RFC3339Nano, "2026-12-07T20:00:00Z" sorts AFTER "2026-12-07T20:00:00.5Z" in SQL!
	tWhole := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	tSub := time.Date(2026, 12, 7, 20, 0, 0, 500_000_000, time.UTC)

	det0, err := s.RegisterExternalAgent(RegisterExternalAgentReq{
		ID:              "remote-reopen",
		Name:            "Remote Worker",
		Harness:         "codex",
		Host:            "remote-gpu-01",
		PID:             999,
		TmuxTarget:      "%41",
		NativeSessionID: "cx-1",
	}, tWhole)
	if err != nil {
		t.Fatalf("RegisterExternalAgent: %v", err)
	}
	firstProcID := det0.Process.ID

	// Expire via heartbeat TTL at tSub (same second? no, +10m, then reopen at tWhole2 and check ordering with tSub2).
	tSweep := tWhole.Add(10 * time.Minute)
	if swept, err := s.SweepStaleExternalProcesses("local-box", 5*time.Minute, func(int) bool { return false }, tSweep); err != nil || swept != 1 {
		t.Fatalf("SweepStaleExternalProcesses: swept=%d err=%v", swept, err)
	}

	// Finding 2: Reopen via PATCH {"state":"active"} WITHOUT resending host/pid/tmux/native_session.
	active := "active"
	reopened, err := s.UpdateExternalAgent("remote-reopen", ExternalAgentPatch{State: &active}, tSweep.Add(time.Second))
	if err != nil {
		t.Fatalf("UpdateExternalAgent reopen: %v", err)
	}
	if reopened.Process == nil || reopened.Process.ID == firstProcID || reopened.Process.EndedAt != "" {
		t.Fatalf("expected new open process row, got %+v", reopened.Process)
	}
	if reopened.Process.Host != "remote-gpu-01" || reopened.Process.PID != 999 || reopened.Process.TmuxTarget != "%41" || reopened.Process.NativeSessionID != "cx-1" {
		t.Fatalf("expected carried-forward process metadata (host=remote-gpu-01 pid=999 tmux=%%41 native=cx-1), got %+v", reopened.Process)
	}
	// Verify remote host identity is still preserved so local sweep does NOT probe local /proc!
	probed := false
	sweptAgain, err := s.SweepStaleExternalProcesses("local-box", 5*time.Minute, func(int) bool {
		probed = true
		return false
	}, tSweep.Add(2*time.Second))
	if err != nil || sweptAgain != 0 || probed {
		t.Fatalf("reopened remote agent must not be treated as local (swept=%d probed=%v err=%v)", sweptAgain, probed, err)
	}

	// Verify SQL ORDER BY last_seen_at DESC orders tSub BEFORE tWhole!
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{ID: "ts-whole", Harness: "codex"}, tWhole); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterExternalAgent(RegisterExternalAgentReq{ID: "ts-sub", Harness: "codex"}, tSub); err != nil {
		t.Fatal(err)
	}
	// Query active external processes ordered by last_seen_at DESC; ts-sub MUST come before ts-whole.
	views, err := s.ListActiveExternalProcesses()
	if err != nil {
		t.Fatalf("ListActiveExternalProcesses: %v", err)
	}
	idxWhole, idxSub := -1, -1
	for i, v := range views {
		if v.AgentID == "ts-whole" {
			idxWhole = i
		}
		if v.AgentID == "ts-sub" {
			idxSub = i
		}
	}
	if idxSub < 0 || idxWhole < 0 || idxSub > idxWhole {
		t.Fatalf("expected ts-sub (%v) to sort BEFORE ts-whole (%v) in SQL ORDER BY DESC; idxSub=%d idxWhole=%d views=%+v", tSub, tWhole, idxSub, idxWhole, views)
	}
}
