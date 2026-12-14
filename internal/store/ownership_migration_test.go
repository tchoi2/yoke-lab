package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/tchoi2/tawl/internal/authz"
	_ "modernc.org/sqlite"
)

func TestOwnershipMigrationBackfillAndIdempotency(t *testing.T) {
	tmp := t.TempDir()
	daemonDBPath := filepath.Join(tmp, "daemon.db")
	sessionDBPath := filepath.Join(tmp, "session.db")
	wantOwner := authz.DaemonOwner()

	// 1. Build a genuine pre-W10 daemon.db by running all pre-W10 schemas WITHOUT migrateOwnershipSchema.
	rawDB, err := sql.Open("sqlite", daemonDBPath)
	if err != nil {
		t.Fatalf("open raw daemon.db: %v", err)
	}
	if _, err := rawDB.Exec(daemonSchemaSQL); err != nil {
		t.Fatalf("exec daemonSchemaSQL: %v", err)
	}
	if err := migrateRegistrySchema(rawDB); err != nil {
		t.Fatalf("migrateRegistrySchema: %v", err)
	}
	if err := migrateLeasesSchema(rawDB); err != nil {
		t.Fatalf("migrateLeasesSchema: %v", err)
	}
	if err := migrateOrchestratorSchema(rawDB); err != nil {
		t.Fatalf("migrateOrchestratorSchema: %v", err)
	}
	// Confirm pre-W10 DB does NOT yet have owner_principal.
	var dummy string
	if err := rawDB.QueryRow(`SELECT owner_principal FROM agents LIMIT 1`).Scan(&dummy); err == nil {
		t.Fatal("expected pre-W10 agents table to lack owner_principal column")
	}

	ts := "2026-12-01T00:00:00Z"
	seedStmts := []string{
		`INSERT INTO workspaces (id, name, created_at, updated_at) VALUES ('ws-legacy', 'legacy', '` + ts + `', '` + ts + `')`,
		`INSERT INTO environments (id, workspace_id, kind, root_path, state, created_at, updated_at) VALUES ('env-legacy', 'ws-legacy', 'local', '/tmp', 'ready', '` + ts + `', '` + ts + `')`,
		`INSERT INTO sessions_index (id, title, kind, cwd, created_at, updated_at) VALUES ('ses-legacy', 'Legacy', 'standard', '/tmp', '` + ts + `', '` + ts + `')`,
		`INSERT INTO agents (id, name, kind, harness, origin, state, active_session_id, created_at, updated_at) VALUES ('agt-legacy', 'Legacy Agent', 'worker', 'tawl', 'managed', 'idle', 'ses-legacy', '` + ts + `', '` + ts + `')`,
		`INSERT INTO schedules (id, session_id, name, every_sec, prompt, created_at) VALUES ('sch-legacy', 'ses-legacy', 'Legacy Sched', 300, 'ping', '` + ts + `')`,
		`INSERT INTO tasks (id, agent_id, requester_id, prompt, status, created_at, updated_at) VALUES ('tsk-legacy', 'agt-legacy', 'old-user', 'do work', 'queued', '` + ts + `', '` + ts + `')`,
		`INSERT INTO inbox (agent_id, sender_id, body, urgency, state, created_at) VALUES ('agt-legacy', 'old-sender', 'hello', 'immediate', 'queued', '` + ts + `')`,
		`INSERT INTO approvals (nonce, agent_id, adapter_request_id, kind, summary, expires_at, approver_id, created_at, resolved_at) VALUES ('apv-legacy', 'agt-legacy', 'req-1', 'approval', 'check', '` + ts + `', 'human', '` + ts + `', '` + ts + `')`,
		`INSERT INTO agent_events (agent_id, kind, summary, created_at) VALUES ('agt-legacy', 'agent.created', 'legacy event', '` + ts + `')`,
		`INSERT INTO usage_ledger (day, timestamp, session_id, kind, model, input_tokens, cached_tokens, output_tokens, cost_usd) VALUES ('2026-12-01', '` + ts + `', 'ses-legacy', 'standard', 'test-model', 10, 0, 5, 0.01)`,
	}
	for _, stmt := range seedStmts {
		if _, err := rawDB.Exec(stmt); err != nil {
			t.Fatalf("seed stmt %q: %v", stmt, err)
		}
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	// 2. Build a genuine pre-W10 session.db without owner_principal / origin on session_meta.
	rawSes, err := sql.Open("sqlite", sessionDBPath)
	if err != nil {
		t.Fatalf("open raw session.db: %v", err)
	}
	if _, err := rawSes.Exec(sessionSchemaSQL); err != nil {
		t.Fatalf("exec sessionSchemaSQL: %v", err)
	}
	if _, err := rawSes.Exec(`INSERT INTO session_meta (id, title, kind, cwd, created_at, updated_at) VALUES ('ses-legacy', 'Legacy', 'standard', '/tmp', ?, ?)`, ts, ts); err != nil {
		t.Fatalf("seed pre-W10 session_meta: %v", err)
	}
	if err := rawSes.Close(); err != nil {
		t.Fatal(err)
	}

	// 3. First open runs W10 migration + backfill.
	ds, err := OpenDaemonStore(daemonDBPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore #1: %v", err)
	}

	assertColVal := func(query, want string) {
		t.Helper()
		var got string
		if err := ds.db.QueryRow(query).Scan(&got); err != nil {
			t.Fatalf("query %q: %v", query, err)
		}
		if got != want {
			t.Fatalf("query %q = %q, want %q", query, got, want)
		}
	}

	assertColVal(`SELECT owner_principal FROM agents WHERE id = 'agt-legacy'`, wantOwner)
	assertColVal(`SELECT visibility FROM agents WHERE id = 'agt-legacy'`, "private")
	assertColVal(`SELECT owner_principal FROM sessions_index WHERE id = 'ses-legacy'`, wantOwner)
	assertColVal(`SELECT visibility FROM sessions_index WHERE id = 'ses-legacy'`, "private")
	assertColVal(`SELECT owner_principal FROM workspaces WHERE id = 'ws-legacy'`, wantOwner)
	assertColVal(`SELECT owner_principal FROM environments WHERE id = 'env-legacy'`, wantOwner)
	assertColVal(`SELECT remote_principal FROM environments WHERE id = 'env-legacy'`, "")
	assertColVal(`SELECT owner_principal FROM schedules WHERE id = 'sch-legacy'`, wantOwner)
	assertColVal(`SELECT requester_principal FROM tasks WHERE id = 'tsk-legacy'`, wantOwner)
	assertColVal(`SELECT sender_principal FROM inbox WHERE agent_id = 'agt-legacy' LIMIT 1`, wantOwner)
	assertColVal(`SELECT owner_principal FROM approvals WHERE nonce = 'apv-legacy'`, wantOwner)
	assertColVal(`SELECT approver_principal FROM approvals WHERE nonce = 'apv-legacy'`, wantOwner)
	assertColVal(`SELECT actor_principal FROM agent_events WHERE agent_id = 'agt-legacy'`, wantOwner)
	assertColVal(`SELECT principal FROM usage_ledger WHERE session_id = 'ses-legacy'`, wantOwner)

	// Mutate one row to a non-default owner & visibility to verify second migration run is idempotent.
	if _, err := ds.db.Exec(`UPDATE agents SET owner_principal = 'local:uid=999999', visibility = 'shared_ro' WHERE id = 'agt-legacy'`); err != nil {
		t.Fatal(err)
	}
	if err := ds.Close(); err != nil {
		t.Fatal(err)
	}

	// 4. Second open MUST be 100% idempotent and preserve custom ownership/visibility.
	ds, err = OpenDaemonStore(daemonDBPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore #2 (idempotency): %v", err)
	}
	defer ds.Close()

	assertColVal(`SELECT owner_principal FROM agents WHERE id = 'agt-legacy'`, "local:uid=999999")
	assertColVal(`SELECT visibility FROM agents WHERE id = 'agt-legacy'`, "shared_ro")
	assertColVal(`SELECT owner_principal FROM sessions_index WHERE id = 'ses-legacy'`, wantOwner)
	assertColVal(`SELECT owner_principal FROM schedules WHERE id = 'sch-legacy'`, wantOwner)

	// 5. Verify session.db migration + idempotency.
	ss, err := OpenSessionStore(sessionDBPath)
	if err != nil {
		t.Fatalf("OpenSessionStore #1: %v", err)
	}
	meta, err := ss.GetMeta()
	if err != nil {
		t.Fatalf("GetMeta #1: %v", err)
	}
	if meta.OwnerPrincipal != wantOwner {
		t.Fatalf("session_meta.owner_principal = %q, want %q", meta.OwnerPrincipal, wantOwner)
	}
	if meta.Origin != "native" {
		t.Fatalf("session_meta.origin = %q, want %q", meta.Origin, "native")
	}
	if _, err := ss.db.Exec(`UPDATE session_meta SET owner_principal = 'local:uid=888888', origin = 'fork:src-1' WHERE id = 'ses-legacy'`); err != nil {
		t.Fatal(err)
	}
	if err := ss.Close(); err != nil {
		t.Fatal(err)
	}

	ss, err = OpenSessionStore(sessionDBPath)
	if err != nil {
		t.Fatalf("OpenSessionStore #2: %v", err)
	}
	defer ss.Close()
	meta2, err := ss.GetMeta()
	if err != nil {
		t.Fatalf("GetMeta #2: %v", err)
	}
	if meta2.OwnerPrincipal != "local:uid=888888" || meta2.Origin != "fork:src-1" {
		t.Fatalf("second OpenSessionStore overwrote custom fields: %+v", meta2)
	}

	if wantOwner != authz.LocalUID(os.Getuid()).String() {
		t.Fatalf("unexpected daemon owner %q", wantOwner)
	}
}

func TestSyncSessionCreatedDoesNotOverwriteOwnerOrVisibility(t *testing.T) {
	ds := openTestDaemonStore(t)
	now := "2026-12-14T00:00:00Z"

	orig := SessionIndexRow{
		SessionMeta: SessionMeta{
			ID:             "ses-immutable-vis",
			Title:          "Private Victim",
			Kind:           KindStandard,
			Cwd:            "/tmp",
			OwnerPrincipal: "local:uid=999999",
			Visibility:     "private",
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		ActiveStatus: "idle",
		IsSettled:    true,
	}
	if err := ds.SyncSessionCreated(orig, nil); err != nil {
		t.Fatalf("initial SyncSessionCreated: %v", err)
	}

	// SF4: Attempting to re-sync the same ID with a different owner & widened visibility MUST NOT mutate them.
	widened := orig
	widened.OwnerPrincipal = authz.DaemonOwner()
	widened.Visibility = "shared"
	if err := ds.SyncSessionCreated(widened, nil); err != nil {
		t.Fatalf("second SyncSessionCreated: %v", err)
	}

	row, err := ds.GetSessionIndex("ses-immutable-vis")
	if err != nil {
		t.Fatal(err)
	}
	if row.OwnerPrincipal != "local:uid=999999" || row.Visibility != "private" {
		t.Fatalf("sessions_index mutated on conflict: owner=%q vis=%q, want owner=local:uid=999999 vis=private", row.OwnerPrincipal, row.Visibility)
	}
	agt, err := ds.GetAgent("ses-immutable-vis")
	if err != nil {
		t.Fatal(err)
	}
	if agt.OwnerPrincipal != "local:uid=999999" || agt.Visibility != "private" {
		t.Fatalf("agents mutated on conflict: owner=%q vis=%q, want owner=local:uid=999999 vis=private", agt.OwnerPrincipal, agt.Visibility)
	}
}
