package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestRegistryMigrationFromLegacySessionsIndexIsIdempotent(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")

	// Simulate a pre-M1b daemon.db with only sessions_index populated.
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
		INSERT INTO sessions_index (id, title, kind, parent_session_id, cwd, worktree_path, worktree_branch, archived, active_status, created_at, updated_at)
		VALUES
			('lead-1', 'Lead Agent', 'standard', '', '/work/repo', '', '', 0, 'idle', '2026-12-07T00:00:00Z', '2026-12-07T00:01:00Z'),
			('worker-1', 'Auth Worker', 'worker', 'lead-1', '/work/wt/worker-1', '/work/wt/worker-1', 'tawl/worker-1', 0, 'idle', '2026-12-07T00:02:00Z', '2026-12-07T00:03:00Z'),
			('old-1', 'Retired Worker', 'worker', 'lead-1', '/work/repo', '', '', 1, 'idle', '2026-12-06T00:00:00Z', '2026-12-06T01:00:00Z');
	`); err != nil {
		t.Fatalf("seed legacy sessions_index: %v", err)
	}
	_ = raw.Close()

	// Open twice to verify strict idempotency.
	for attempt := 0; attempt < 2; attempt++ {
		ds, err := OpenDaemonStore(dbPath)
		if err != nil {
			t.Fatalf("attempt %d OpenDaemonStore: %v", attempt, err)
		}
		var s Store = ds

		sessions, err := s.ListSessions(true)
		if err != nil || len(sessions) != 3 {
			t.Fatalf("attempt %d ListSessions: len=%d err=%v", attempt, len(sessions), err)
		}

		agents, err := s.ListAgents(AgentFilter{IncludeRetired: true})
		if err != nil || len(agents) != 3 {
			t.Fatalf("attempt %d ListAgents: len=%d err=%v", attempt, len(agents), err)
		}

		detail, err := s.GetAgentDetail("worker-1")
		if err != nil {
			t.Fatalf("attempt %d GetAgentDetail(worker-1): %v", attempt, err)
		}
		if detail.Agent.ID != "worker-1" || detail.Agent.ActiveSessionID != "worker-1" {
			t.Fatalf("expected agent.id == session.id == worker-1, got %+v", detail.Agent)
		}
		if detail.Mount == nil || detail.Mount.IsolationLevel != "I2" {
			t.Fatalf("expected I2 mount for worktree session, got %+v", detail.Mount)
		}
		if len(detail.Edges) != 2 {
			t.Fatalf("expected 2 edges (spawned_by + reports_to), got %d: %+v", len(detail.Edges), detail.Edges)
		}

		retired, err := s.GetAgent("old-1")
		if err != nil || retired.State != AgentStateRetired {
			t.Fatalf("expected old-1 retired, got %+v err=%v", retired, err)
		}

		_ = s.Close()
	}
}

func TestTasksNullableExternalLinkIDAndFoundingTask(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	founding := &Task{
		ID:          "tsk-founding-1",
		AgentID:     "worker-a",
		SessionID:   "worker-a",
		RequesterID: "lead",
		Prompt:      "audit auth handlers",
		Status:      TaskStatusQueued,
	}
	if err := s.SyncSessionCreated(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "worker-a", Title: "Worker A", Kind: KindWorker, Cwd: "/tmp/a"},
	}, founding); err != nil {
		t.Fatalf("SyncSessionCreated: %v", err)
	}

	agt, err := s.GetAgent("worker-a")
	if err != nil || agt.FoundingTaskID != "tsk-founding-1" {
		t.Fatalf("expected founding_task_id=tsk-founding-1, got %+v err=%v", agt, err)
	}
	tsk, err := s.GetTask("tsk-founding-1")
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if tsk.ExternalLinkID != nil {
		t.Fatalf("expected nil ExternalLinkID, got %q", *tsk.ExternalLinkID)
	}

	lnk, err := s.AddExternalLink(ExternalLink{
		AgentID:    "worker-a",
		Provider:   "github",
		EntityType: "issue",
		ExternalID: "org/repo#77",
		Relation:   "implements",
	})
	if err != nil {
		t.Fatalf("AddExternalLink: %v", err)
	}
	tsk.ExternalLinkID = &lnk.ID
	tsk.Status = TaskStatusCompleted
	tsk.Outcome = "completed"
	if err := s.UpsertTask(tsk); err != nil {
		t.Fatalf("UpsertTask with ExternalLinkID: %v", err)
	}
	got, err := s.GetTask("tsk-founding-1")
	if err != nil || got.ExternalLinkID == nil || *got.ExternalLinkID != lnk.ID {
		t.Fatalf("expected ExternalLinkID=%q, got %+v err=%v", lnk.ID, got, err)
	}
}

func TestAgentTreeDepthAndEdges(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	for _, row := range []SessionIndexRow{
		{SessionMeta: SessionMeta{ID: "root", Title: "Root", Kind: KindStandard, Cwd: "/tmp/r"}},
		{SessionMeta: SessionMeta{ID: "mid", Title: "Mid", Kind: KindWorker, ParentSessionID: "root", Cwd: "/tmp/r"}},
		{SessionMeta: SessionMeta{ID: "leaf", Title: "Leaf", Kind: KindWorker, ParentSessionID: "mid", Cwd: "/tmp/r"}},
	} {
		if err := s.SyncSessionCreated(row, nil); err != nil {
			t.Fatalf("SyncSessionCreated(%s): %v", row.ID, err)
		}
	}

	fullTree, err := s.GetAgentTree("root", 10)
	if err != nil {
		t.Fatalf("GetAgentTree full: %v", err)
	}
	if fullTree.Agent.ID != "root" || len(fullTree.Children) != 1 || fullTree.Children[0].Agent.ID != "mid" || len(fullTree.Children[0].Children) != 1 || fullTree.Children[0].Children[0].Agent.ID != "leaf" {
		t.Fatalf("unexpected full tree: %+v", fullTree)
	}

	shallowTree, err := s.GetAgentTree("root", 1)
	if err != nil {
		t.Fatalf("GetAgentTree depth=1: %v", err)
	}
	if len(shallowTree.Children) != 1 || len(shallowTree.Children[0].Children) != 0 {
		t.Fatalf("expected depth=1 to prune leaf, got %+v", shallowTree)
	}
}

func TestResolveRefAllPrefixesAndAmbiguity(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	if err := s.SyncSessionCreated(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "agt-alpha", Title: "Alpha", Kind: KindStandard, Cwd: "/tmp/a"},
	}, nil); err != nil {
		t.Fatalf("sync alpha: %v", err)
	}
	if err := s.UpsertTask(Task{
		ID:          "tsk-001",
		AgentID:     "agt-alpha",
		RequesterID: "human",
		Prompt:      "fix tests",
		Status:      TaskStatusCompleted,
	}); err != nil {
		t.Fatalf("upsert task: %v", err)
	}
	if err := s.AddAgentTag("agt-alpha", "platform/networking", "Shared context"); err != nil {
		t.Fatalf("AddAgentTag: %v", err)
	}

	cases := []struct {
		ref      string
		wantKind string
		wantID   string
	}{
		{"agent:agt-alpha", "agent", "agt-alpha"},
		{"agent:Alpha", "agent", "agt-alpha"},
		{"task:tsk-001", "task", "tsk-001"},
		{"ses:agt-alpha", "session", "agt-alpha"},
		{"ws:ws_agt-alpha", "workspace", "ws_agt-alpha"},
		{"tag:platform/networking", "tag", "platform/networking"},
		{"Alpha", "agent", "agt-alpha"},
	}
	for _, tc := range cases {
		res, err := s.ResolveRef(tc.ref)
		if err != nil {
			t.Fatalf("ResolveRef(%q): %v", tc.ref, err)
		}
		if res.Kind != tc.wantKind || res.ID != tc.wantID {
			t.Fatalf("ResolveRef(%q) = (%s, %s), want (%s, %s)", tc.ref, res.Kind, res.ID, tc.wantKind, tc.wantID)
		}
	}

	// Empty workspace key must return ErrNotFound even when environments/workspaces exist.
	if _, err := s.ResolveRef("ws:"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ResolveRef(ws:) err=%v, want ErrNotFound", err)
	}
	if _, err := s.ResolveRef("ws:   "); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ResolveRef(ws:   ) err=%v, want ErrNotFound", err)
	}

	// spec: is explicitly stubbed as not-found in M1b.
	if _, err := s.ResolveRef("spec:reviewer@abc123"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ResolveRef(spec:...) err=%v, want ErrNotFound", err)
	}

	// Add a second agent with the same display name "Alpha" to test ambiguity.
	if err := s.SyncSessionCreated(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "agt-alpha-2", Title: "Alpha", Kind: KindStandard, Cwd: "/tmp/b"},
	}, nil); err != nil {
		t.Fatalf("sync alpha-2: %v", err)
	}
	if _, err := s.ResolveRef("agent:Alpha"); !errors.Is(err, ErrAmbiguousRef) {
		t.Fatalf("ResolveRef(agent:Alpha) err=%v, want ErrAmbiguousRef", err)
	}
}

func TestTagsAndExternalLinksCRUD(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	if err := s.SyncSessionCreated(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "agt-1", Title: "Agent One", Kind: KindStandard, Cwd: "/tmp/1"},
	}, nil); err != nil {
		t.Fatalf("sync: %v", err)
	}

	if err := s.AddAgentTag("agt-1", "backend/auth", "Auth notes"); err != nil {
		t.Fatalf("AddAgentTag: %v", err)
	}
	filtered, err := s.ListAgents(AgentFilter{Tag: "backend/auth"})
	if err != nil || len(filtered) != 1 || filtered[0].ID != "agt-1" {
		t.Fatalf("ListAgents(tag=backend/auth): got=%+v err=%v", filtered, err)
	}

	link, err := s.AddExternalLink(ExternalLink{
		AgentID:    "agt-1",
		Provider:   "github",
		EntityType: "pr",
		ExternalID: "org/repo#42",
		URL:        "https://github.com/org/repo/pull/42",
		Relation:   "implements",
	})
	if err != nil || link.ID == "" {
		t.Fatalf("AddExternalLink: link=%+v err=%v", link, err)
	}

	detail, err := s.GetAgentDetail("agt-1")
	if err != nil {
		t.Fatalf("GetAgentDetail: %v", err)
	}
	if len(detail.Tags) != 1 || len(detail.ExternalLinks) != 1 {
		t.Fatalf("expected 1 tag & 1 link, got tags=%+v links=%+v", detail.Tags, detail.ExternalLinks)
	}

	if err := s.RemoveAgentTag("agt-1", "backend/auth"); err != nil {
		t.Fatalf("RemoveAgentTag: %v", err)
	}
	if err := s.RemoveExternalLink("agt-1", link.ID); err != nil {
		t.Fatalf("RemoveExternalLink: %v", err)
	}

	detail, _ = s.GetAgentDetail("agt-1")
	if len(detail.Tags) != 0 || len(detail.ExternalLinks) != 0 {
		t.Fatalf("expected 0 tags & 0 links after removal, got tags=%+v links=%+v", detail.Tags, detail.ExternalLinks)
	}
}

func TestSessionsIndexAgentIDPopulatedAfterUpsertAndSyncCreated(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	row := SessionIndexRow{
		SessionMeta: SessionMeta{ID: "ses-new-1", Title: "New Session", Kind: KindStandard, Cwd: "/tmp/new"},
	}
	// Mirrors registerActor -> syncActorIndex -> UpsertSessionIndex followed by SyncSessionCreated.
	if err := ds.UpsertSessionIndex(row); err != nil {
		t.Fatalf("UpsertSessionIndex: %v", err)
	}
	if err := ds.SyncSessionCreated(row, nil); err != nil {
		t.Fatalf("SyncSessionCreated: %v", err)
	}

	var agentID string
	if err := ds.db.QueryRow(`SELECT agent_id FROM sessions_index WHERE id = ?`, row.ID).Scan(&agentID); err != nil {
		t.Fatalf("query agent_id: %v", err)
	}
	if agentID != row.ID {
		t.Fatalf("sessions_index.agent_id=%q, want %q", agentID, row.ID)
	}
}

func TestTaskAndLinkIDsFullUUIDAndUpsertScopedByAgent(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	for _, id := range []string{"agt-a", "agt-b"} {
		if err := ds.SyncSessionCreated(SessionIndexRow{
			SessionMeta: SessionMeta{ID: id, Title: id, Kind: KindWorker, Cwd: "/tmp/" + id},
		}, nil); err != nil {
			t.Fatalf("SyncSessionCreated(%s): %v", id, err)
		}
	}

	// Generated task & link IDs must use full UUIDs (36 chars after prefix), not 8-char prefixes.
	ft := &Task{AgentID: "agt-a", Prompt: "work", Status: TaskStatusQueued}
	if err := ds.SyncSessionCreated(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "agt-a", Title: "agt-a", Kind: KindWorker, Cwd: "/tmp/agt-a"},
	}, ft); err != nil {
		t.Fatalf("SyncSessionCreated with founding task: %v", err)
	}
	if len(ft.ID) < len("tsk_")+36 {
		t.Fatalf("generated task ID %q too short (expected full UUID)", ft.ID)
	}

	lnk, err := ds.AddExternalLink(ExternalLink{
		AgentID:    "agt-a",
		Provider:   "github",
		EntityType: "issue",
		ExternalID: "org/repo#1",
	})
	if err != nil {
		t.Fatalf("AddExternalLink: %v", err)
	}
	if len(lnk.ID) < len("lnk_")+36 {
		t.Fatalf("generated link ID %q too short (expected full UUID)", lnk.ID)
	}

	// Upserting with the same task ID for a DIFFERENT agent must NOT overwrite agt-a's task.
	if err := ds.UpsertTask(Task{
		ID:      ft.ID,
		AgentID: "agt-b",
		Status:  TaskStatusFailed,
		Outcome: "hijacked",
		Report:  "should not overwrite",
	}); err == nil {
		t.Fatalf("expected error when upserting another agent's task ID %q", ft.ID)
	}

	got, err := ds.GetTask(ft.ID)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if got.AgentID != "agt-a" || got.Status != TaskStatusQueued || got.Outcome != "" {
		t.Fatalf("agt-a task was clobbered by agt-b upsert: %+v", got)
	}
}

func TestRegistryErrorPropagation(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	if err := ds.SyncSessionCreated(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "agt-err-1", Title: "Err Test", Kind: KindStandard, Cwd: "/tmp/e"},
	}, nil); err != nil {
		t.Fatalf("SyncSessionCreated: %v", err)
	}

	// Dropping agent_tags forces query errors in GetAgentDetail and GetAgentTree.
	if _, err := ds.db.Exec(`DROP TABLE agent_tags`); err != nil {
		t.Fatalf("DROP TABLE agent_tags: %v", err)
	}
	if _, err := ds.GetAgentDetail("agt-err-1"); err == nil {
		t.Fatal("GetAgentDetail swallowed query error on missing agent_tags table")
	}
	if _, err := ds.GetAgentTree("agt-err-1", 5); err == nil {
		t.Fatal("GetAgentTree swallowed query error on missing agent_tags table")
	}

	// Passing a rolled-back tx to ensureParentEdgesTx must propagate the query error, not return nil.
	tx, err := ds.db.Begin()
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	_ = tx.Rollback()
	if err := ensureParentEdgesTx(tx, "child", "agt-err-1", nowUTC()); err == nil {
		t.Fatal("ensureParentEdgesTx swallowed tx query error and returned nil")
	}
}

func TestSyncSessionStateRetiredAtAndSyncCreatedConflictRefresh(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	// Seed an existing agent row with blank active_session_id and old charter.
	if _, err := ds.db.Exec(`
		INSERT INTO agents (id, name, kind, charter, active_session_id, harness, state, created_at, updated_at)
		VALUES ('agt-sync-1', 'Old', 'standard', 'Old Charter', '', 'tawl', 'idle', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z')`); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	// Conflict path in SyncSessionCreated must refresh active_session_id and charter.
	if err := ds.SyncSessionCreated(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "agt-sync-1", Title: "Updated Charter", Kind: KindStandard, Cwd: "/tmp/s"},
	}, nil); err != nil {
		t.Fatalf("SyncSessionCreated: %v", err)
	}
	a, err := ds.GetAgent("agt-sync-1")
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if a.ActiveSessionID != "agt-sync-1" || a.Charter != "Updated Charter" {
		t.Fatalf("conflict path did not refresh active_session_id/charter: %+v", a)
	}

	// SyncSessionState with Archived=true must set retired_at.
	if err := ds.SyncSessionState(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "agt-sync-1", Title: "Updated Charter", Kind: KindStandard, Cwd: "/tmp/s", Archived: true},
	}); err != nil {
		t.Fatalf("SyncSessionState(archived=true): %v", err)
	}
	a, err = ds.GetAgent("agt-sync-1")
	if err != nil {
		t.Fatalf("GetAgent after retire: %v", err)
	}
	if a.State != AgentStateRetired || a.RetiredAt == "" {
		t.Fatalf("expected retired state with non-empty retired_at, got %+v", a)
	}

	// SyncSessionState with Archived=false must clear retired_at.
	if err := ds.SyncSessionState(SessionIndexRow{
		SessionMeta:  SessionMeta{ID: "agt-sync-1", Title: "Updated Charter", Kind: KindStandard, Cwd: "/tmp/s", Archived: false},
		ActiveStatus: "idle",
	}); err != nil {
		t.Fatalf("SyncSessionState(archived=false): %v", err)
	}
	a, err = ds.GetAgent("agt-sync-1")
	if err != nil {
		t.Fatalf("GetAgent after unarchive: %v", err)
	}
	if a.State != AgentStateIdle || a.RetiredAt != "" {
		t.Fatalf("expected idle state with empty retired_at, got %+v", a)
	}
}

func TestResolveRefByExternalLink(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	for _, id := range []string{"worker-1", "worker-2"} {
		if err := s.SyncSessionCreated(SessionIndexRow{
			SessionMeta: SessionMeta{ID: id, Title: id, Kind: KindWorker, Cwd: "/tmp/" + id},
		}, nil); err != nil {
			t.Fatalf("SyncSessionCreated(%s): %v", id, err)
		}
	}

	lnk1, err := s.AddExternalLink(ExternalLink{
		AgentID:    "worker-1",
		Provider:   "tracker",
		EntityType: "issue",
		ExternalID: "ISSUE-42",
		URL:        "https://tracker.example/ISSUE-42",
		Relation:   "implements",
	})
	if err != nil {
		t.Fatalf("AddExternalLink(1): %v", err)
	}

	// Single match via canonical link:<provider>/<entity_type>/<external_id>.
	res, err := s.ResolveRef("link:tracker/issue/ISSUE-42")
	if err != nil {
		t.Fatalf("ResolveRef(link:tracker/issue/ISSUE-42): %v", err)
	}
	if res.Kind != "link" || res.ID != lnk1.ID || res.Link == nil || res.Link.ID != lnk1.ID {
		t.Fatalf("unexpected link resolve result: %+v", res)
	}
	if res.Agent == nil || res.Agent.ID != "worker-1" {
		t.Fatalf("expected agent worker-1 on link resolve, got %+v", res.Agent)
	}
	if len(res.Matches) != 1 || res.Matches[0].Agent == nil || res.Matches[0].Agent.ID != "worker-1" {
		t.Fatalf("expected 1 match for worker-1, got %+v", res.Matches)
	}

	// Shorthand link:<external_id> also resolves.
	resShort, err := s.ResolveRef("link:ISSUE-42")
	if err != nil || resShort.Agent == nil || resShort.Agent.ID != "worker-1" {
		t.Fatalf("ResolveRef(link:ISSUE-42): res=%+v err=%v", resShort, err)
	}

	// External ID containing slashes (e.g. github org/repo#12).
	lnkGH, err := s.AddExternalLink(ExternalLink{
		AgentID:    "worker-2",
		Provider:   "github",
		EntityType: "pr",
		ExternalID: "org/repo#12",
		Relation:   "implements",
	})
	if err != nil {
		t.Fatalf("AddExternalLink(gh): %v", err)
	}
	resGH, err := s.ResolveRef("link:github/pr/org/repo#12")
	if err != nil || resGH.Link == nil || resGH.Link.ID != lnkGH.ID || resGH.Agent == nil || resGH.Agent.ID != "worker-2" {
		t.Fatalf("ResolveRef(github/pr/org/repo#12): res=%+v err=%v", resGH, err)
	}

	// Ambiguous match: link a second agent to ISSUE-42 -> returns all matches with their agents.
	lnk2, err := s.AddExternalLink(ExternalLink{
		AgentID:    "worker-2",
		Provider:   "tracker",
		EntityType: "issue",
		ExternalID: "ISSUE-42",
		Relation:   "reviews",
	})
	if err != nil {
		t.Fatalf("AddExternalLink(2): %v", err)
	}
	amb, err := s.ResolveRef("link:tracker/issue/ISSUE-42")
	if err != nil {
		t.Fatalf("ResolveRef ambiguous link: %v", err)
	}
	if amb.Kind != "link" || len(amb.Matches) != 2 {
		t.Fatalf("expected 2 matches for ambiguous link, got %+v", amb)
	}
	seenLinks := map[string]string{}
	for _, m := range amb.Matches {
		if m.Agent == nil {
			t.Fatalf("expected non-nil agent on match %+v", m)
		}
		seenLinks[m.Link.ID] = m.Agent.ID
	}
	if seenLinks[lnk1.ID] != "worker-1" || seenLinks[lnk2.ID] != "worker-2" {
		t.Fatalf("unexpected ambiguous matches: %+v", seenLinks)
	}

	// Non-existent link returns ErrNotFound.
	if _, err := s.ResolveRef("link:tracker/issue/ISSUE-999"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ResolveRef missing link err=%v, want ErrNotFound", err)
	}
}

func TestResolveTagIncludesTaggedAgents(t *testing.T) {
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	var s Store = ds

	if err := s.SyncSessionCreated(SessionIndexRow{
		SessionMeta:  SessionMeta{ID: "agt-t1", Title: "Tag One", Kind: KindWorker, Cwd: "/tmp/t1"},
		ActiveStatus: "running",
	}, nil); err != nil {
		t.Fatalf("sync t1: %v", err)
	}
	if err := s.SyncSessionCreated(SessionIndexRow{
		SessionMeta:  SessionMeta{ID: "agt-t2", Title: "Tag Two", Kind: KindStandard, Cwd: "/tmp/t2"},
		ActiveStatus: "idle",
	}, nil); err != nil {
		t.Fatalf("sync t2: %v", err)
	}
	if err := s.AddAgentTag("agt-t1", "area:registry", "Registry work"); err != nil {
		t.Fatalf("AddAgentTag(t1): %v", err)
	}
	if err := s.AddAgentTag("agt-t2", "area:registry", ""); err != nil {
		t.Fatalf("AddAgentTag(t2): %v", err)
	}

	res, err := s.ResolveRef("tag:area:registry")
	if err != nil {
		t.Fatalf("ResolveRef(tag:area:registry): %v", err)
	}
	if res.Kind != "tag" || res.Tag == nil || res.Tag.Name != "area:registry" {
		t.Fatalf("unexpected tag resolve: %+v", res)
	}
	if len(res.Agents) != 2 {
		t.Fatalf("expected 2 tagged agents, got %+v", res.Agents)
	}
	byID := map[string]AgentSummary{}
	for _, a := range res.Agents {
		byID[a.ID] = a
	}
	if byID["agt-t1"].Name != "Tag One" || byID["agt-t1"].State != AgentStateActive {
		t.Fatalf("unexpected agt-t1 summary: %+v", byID["agt-t1"])
	}
	if byID["agt-t2"].Name != "Tag Two" || byID["agt-t2"].State != AgentStateIdle {
		t.Fatalf("unexpected agt-t2 summary: %+v", byID["agt-t2"])
	}
}
