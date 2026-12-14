# M1b: Control-Plane Registry, Storage Interface, Lazy Session Close & C5 Read API Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build Stage 1 (M1b) of the `yoke` Layer B control plane: place daemon and registry persistence behind a small Go `store.Store` interface (SQLite backend only in M1b; Postgres planned for hosted mode), introduce the core registry schema with idempotent migration from `sessions_index` and a no-op `TrackerLink` seam, add the C6 three-layer append-only trajectory table to `session.db`, close idle `session.db` handles lazily (`0` FDs asleep) with transparent reopen, and expose the C5 read + metadata HTTP API and `yoke agents` CLI.

**Architecture:** `store.Store` abstracts daemon and registry persistence so `sessionmanager` and `api` never couple directly to SQLite. In M1b, `*store.DaemonStore` (SQLite, keeping its existing `WAL` + `synchronous=NORMAL` + `busy_timeout=5000` pragmas) is the sole backend, holding `agents`, `tasks` (thin execution records with nullable `external_link_id`, created only for spawned/worker founding tasks in M1b—never per chat/root turn), `agent_edges` (typed with `valid_from`/`valid_to` history), `tags`, `agent_tags`, `inbox`, `workspaces`, `repo_bindings`, `environments`, `workspace_mounts`, and `external_links` alongside the preserved `sessions_index` table. A Postgres backend implementing `store.Store` is planned for hosted control-plane mode (not in M1b). A pluggable `tracker.TrackerLink` interface ships with a no-op default (`none`) so domain events dispatch zero-token updates without coupling Layer B to any external issue tracker. Each session's `session.db` keeps `synchronous=NORMAL`, gains an immutable trigger-guarded `trajectory_events` table (`schema_version = "c6/v1"` across `lifecycle`, `trajectory`, and `harness` layers), and is closed automatically once an actor is settled and idle with zero subscribers, transparently reopening on demand. A C5 read + narrow-write HTTP surface (`/v1/agents`, `/v1/agents/{id}`, `/v1/agents/{id}/tree`, `/v1/tasks`, `/v1/resolve/{ref...}`, tag/link endpoints) powers `yoke agents ls|tree|inspect`.

**Tech Stack:** Go 1.22+ stdlib (`database/sql`, `net/http` ServeMux method+wildcard routing, `encoding/json`, `flag`, `os/exec`), existing `modernc.org/sqlite` (pure Go, `CGO_ENABLED=0`) and `github.com/google/uuid`. **Zero new direct dependencies.**

---

## Scope, Cut, and Ordering Rationale

This plan covers Stage 1 of [docs/architecture/README.md](../../architecture/README.md), trimmed to the minimum durable foundation v1 needs before external harness adapters and wake scheduling (M2) land:

1. **Task 1 comes first (`store.Store` interface):** Decoupling `sessionmanager.Manager` from concrete `*store.DaemonStore` up front puts all daemon and registry persistence behind a small Go `store.Store` interface. SQLite (`daemon.db`, keeping its existing pragmas) is the only backend in M1b; a Postgres backend for hosted control-plane mode is planned later and will implement the same interface without touching `sessionmanager` or `api`.
2. **Task 2 builds the registry schema & `sessions_index` backfill on `store.Store`:** Adds all 11 Stage 1 tables (including nullable `tasks.external_link_id`) plus an idempotent startup migration that maps every existing `sessions_index` row 1:1 to an `agents` row (preserving `agents.id = sessions_index.id`), a `workspaces` + `repo_bindings` + `environments` + `workspace_mounts` record, and `spawned_by`/`reports_to` edges from `parent_session_id`, while keeping `sessions_index` intact so every existing CLI, web, and TUI flow continues working without disruption.
3. **Task 3 adds the C6 trajectory schema to `session.db`:** Lands the append-only `trajectory_events` table (`schema_version = "c6/v1"`) with `BEFORE DELETE` and `BEFORE UPDATE` triggers.
4. **Task 4 implements lazy `session.db` closing:** Stops `recoverExistingSessions()` from eagerly opening settled idle sessions at boot and adds an idle reaper (`idle_close_after`, default `2m`) that closes settled zero-subscriber actors (`0` open `session.db` FDs asleep) with transparent reopen in `ensureActor()`.
5. **Task 5 adds `TrackerLink` (`none` default), wires registry lifecycle sync, and hooks C6 trajectory emission:** Keeps `agents`, `agent_edges`, and workspace records synced on `CreateSession`/`runActorLoop`/`ArchiveSession`. Enforces the binding `Task` creation rule: **no `Task` row per chat/root turn**; in M1b a `Task` row is created only for a spawned/worker session's founding task (closed when the worker finishes or retires). Emits `agent.spawned` and `task.completed`/`task.failed` to both `trajectory_events` and the pluggable `tracker.TrackerLink` interface.
6. **Task 6 exposes the C5 HTTP API + `api.Client` methods:** Adds all M1b read endpoints (`GET /v1/agents`, `GET /v1/agents/{id}`, `GET /v1/agents/{id}/tree`, `GET /v1/tasks`, `GET /v1/resolve/{ref...}`) plus tag and external-link add/remove endpoints, automatically inheriting `--server` / bearer-token remote control plane support from M1a.
7. **Task 7 adds the `yoke agents` CLI & runs end-to-end verification:** Implements `yoke agents ls|tree|inspect` (plus `tag` and `link` subcommands) and verifies the full suite against an isolated temp daemon.

**Explicitly Out of Scope (Deferred to M2/M3):**
- Postgres backend implementation for hosted control-plane mode (planned against `store.Store`; M1b ships SQLite only).
- Real `TrackerLink` connectors (GitHub / external issue trackers) and explicit "work this item" API/CLI task creation path (M2; M1b ships the `TrackerLink` interface with `none` no-op default and worker founding tasks).
- External harness adapters (Claude Code `stream-json`, `opencode`, Codex, ACP — Mode B) and `wsd` relay (M2).
- Wake queue, spawn/budget caps, inbox draining/coalescing workers, and `Active`/`Sleeping`/`Waking`/`Suspended` state-machine transitions beyond existing native `idle`/`running`/`retired` sync (M2). The `inbox` table schema lands in M1b so M2 can write to it without a breaking migration.
- `AgentSpec` git index and `spec:` resolver implementation — `GET /v1/resolve/spec:...` returns a clean `404` stub (`spec registry not yet implemented`) in M1b (M2).
- Isolation enforcement (`bwrap`/`Seatbelt` jails, `WorkspaceExecutor` remote RPC, `SandboxProvider`, `EgressAndCredBroker`, `WorkspaceStore` snapshots/diff-gate) (M3).

---

## Global Constraints

- **Zero new direct Go dependencies:** Keep `go.mod` direct dependencies at 4 (`< 10` Zone 1 trusted-code budget).
- **Storage boundary:** `sessionmanager` and `api` MUST consume `store.Store` (never concrete `*store.DaemonStore`). Keep `daemon.db` at its existing SQLite pragmas (`WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, `MaxOpenConns(1)`); `session.db` stays on `synchronous=NORMAL`.
- **Backward compatibility:** Do not break `OpenDaemonStore(dbPath)` signature, `sessions_index` queries, `/v1/sessions*` routes, `yoke sessions`, or existing TUI/web behavior.
- **Task creation rule:** Never create a `Task` row for an interactive chat/root turn. In M1b, only spawned/worker sessions (`store.KindWorker`) create a founding `Task` row (with nullable `external_link_id`).
- **Append-only guarantees:** `trajectory_events` in `session.db` MUST block `DELETE`, `UPDATE`, and `INSERT OR REPLACE` via SQLite triggers (`recursive_triggers=ON`).
- **Route wildcards:** Go 1.22+ `http.ServeMux` patterns `/v1/resolve/{ref...}` and `/v1/agents/{id}/tags/{tag...}` MUST use `...` wildcards so slash-delimited tags (e.g., `tag:platform/networking`) resolve without `404`.
- **Test hygiene:** All tests MUST use `t.TempDir()` and `t.Setenv("YOKE_HOME", ...)`; never touch `~/.config/yoke`, `~/.local/share/yoke`, or any running daemon.

---

## File Structure

| Action | Path | Responsibility |
| --- | --- | --- |
| Create | `internal/store/store_iface.go` | `Store` interface decoupling control-plane callers from the SQLite backend (Postgres backend planned for hosted mode) |
| Create | `internal/store/store_iface_test.go` | Interface conformance and SQLite pragma-preservation tests |
| Create | `internal/store/registry_types.go` | Typed structs (`Agent`, `Task` with nullable `ExternalLinkID`, `AgentEdge`, `Tag`, `InboxItem`, `Workspace`, `RepoBinding`, `Environment`, `WorkspaceMount`, `ExternalLink`, `AgentDetail`, `AgentTreeNode`, `ResolvedRef`) and sentinel errors (`ErrNotFound`, `ErrAmbiguousRef`) |
| Create | `internal/store/registry.go` | M1b 11-table DDL, idempotent `sessions_index` backfill migration, SQLite implementations of registry CRUD, recursive CTE `GetAgentTree`, `ResolveRef`, and tag/link writes |
| Modify | `internal/store/daemon_store.go` | Keep existing pragmas (`WAL`, `synchronous=NORMAL`, `busy_timeout=5000`), enable `foreign_keys(ON)`, add `agent_id` column to `sessions_index`, and invoke `migrateRegistrySchema` on open |
| Create | `internal/store/registry_test.go` | Migration idempotency, nullable `tasks.external_link_id`, `reports_to` uniqueness, recursive tree depth/cycle guard, C5 resolver (all prefixes + bare ambiguity + `spec:` stub), and tag/link tests |
| Modify | `internal/store/session_store.go` | Append-only `trajectory_events` table (`schema_version = "c6/v1"`), immutability triggers, `AppendTrajectoryEvent`, `ListTrajectoryEvents` |
| Create | `internal/store/trajectory_test.go` | Layer check constraint, `DELETE`/`UPDATE` trigger rejection, `synchronous=NORMAL` verification, and cursor pagination tests |
| Modify | `internal/config/config.go` | Add `IdleCloseAfter` (`toml:"idle_close_after"`, default `"2m"`) and `IdleCloseAfterDuration()` |
| Create | `internal/tracker/tracker.go` | `TrackerLink` Go interface (`Name`, `OnEvent`), `DomainEvent`, and no-op `"none"` default implementation |
| Create | `internal/tracker/tracker_test.go` | Factory and no-op behavior tests for `TrackerLink` |
| Modify | `internal/sessionmanager/manager.go` | Consume `store.Store` and `tracker.TrackerLink`; lazy boot recovery, `lastActive` tracking, `CloseIdleActors`, `LoadedActorCount`, closing-actor guards, founding-task-only creation for workers, C6 trajectory emission, and registry pass-through methods |
| Create | `internal/sessionmanager/lazy_close_test.go` | Lazy boot recovery, idle close FD-count drop (`/proc/self/fd` on Linux), active-subscriber pin, and transparent reopen tests |
| Create | `internal/sessionmanager/registry_sync_test.go` | End-to-end manager tests verifying standard turns create 0 tasks, worker spawns create/close founding task, `TrackerLink` receives domain events, C6 trajectory records events, archive retires agent, and tree/tag/link operations work |
| Modify | `internal/api/api.go` | Register C5 read + tag/link HTTP handlers and add matching `api.Client` methods |
| Create | `internal/api/agents_api_test.go` | `httptest` coverage for all C5 read endpoints, query filters, `{ref...}` with slashes, `404`/`409` status mapping, and tag/link mutations |
| Create | `cmd/yoke/agents.go` | `cmdAgents` implementation (`ls`, `tree`, `inspect`, `tag add|rm`, `link add|rm`) and ASCII tree/table renderers |
| Modify | `cmd/yoke/main.go` | Dispatch `"agents", "agent"` to `cmdAgents(args[1:])` |
| Create | `cmd/yoke/agents_test.go` | Unit tests for table/tree output and CLI subcommands against `httptest.Server` via `YOKE_SERVER` |

---

### Task 1: Abstract Daemon Persistence Behind `store.Store` Interface

**Files:**
- Create: `internal/store/store_iface.go`
- Modify: `internal/sessionmanager/manager.go` (change `daemon *store.DaemonStore` field and `New` parameter to `store.Store`)
- Test: `internal/store/store_iface_test.go`

**Interfaces:**
- Consumes: existing `*store.DaemonStore` methods and `store` types (`SessionIndexRow`, `Schedule`, `UsageRecord`)
- Produces: `store.Store` interface (extended with registry methods in Task 2; SQLite `*DaemonStore` is the only backend in M1b, with a Postgres backend planned for hosted control-plane mode)

- [ ] **Step 1: Write failing tests asserting `store.Store` satisfaction and preserved SQLite pragmas**

Create `internal/store/store_iface_test.go`:

```go
package store

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDaemonStoreImplementsStoreAndKeepsPragmas(t *testing.T) {
	tmp := t.TempDir()
	ds, err := OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	// Compile-time & runtime interface satisfaction check.
	var s Store = ds

	if err := s.UpsertSessionIndex(SessionIndexRow{
		SessionMeta: SessionMeta{ID: "ses-iface-1", Title: "Interface Check", Kind: KindStandard, Cwd: tmp},
	}); err != nil {
		t.Fatalf("UpsertSessionIndex via Store: %v", err)
	}
	got, err := s.GetSessionIndex("ses-iface-1")
	if err != nil || got.ID != "ses-iface-1" {
		t.Fatalf("GetSessionIndex via Store: got=%+v err=%v", got, err)
	}

	var journalMode string
	if err := ds.db.QueryRow(`PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("pragma journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("daemon.db journal_mode=%q, want wal", journalMode)
	}

	var syncMode int
	if err := ds.db.QueryRow(`PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatalf("pragma synchronous: %v", err)
	}
	if syncMode != 1 {
		t.Fatalf("daemon.db synchronous=%d, want 1 (NORMAL, unchanged in M1b)", syncMode)
	}
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `go test -v ./internal/store -run TestDaemonStoreImplementsStoreAndKeepsPragmas`
Expected: FAIL to compile (`Store` undefined).

- [ ] **Step 3: Create `internal/store/store_iface.go` and switch `sessionmanager.Manager` to consume `store.Store`**

Create `internal/store/store_iface.go`:

```go
package store

// Store abstracts daemon and control-plane registry persistence.
// In M1b, *DaemonStore (SQLite) is the sole backend; a Postgres backend
// implementing Store is planned for hosted control-plane mode.
type Store interface {
	Close() error

	// Legacy sessions_index, schedules, rate limits, and usage ledger.
	UpsertSessionIndex(row SessionIndexRow) error
	SetSessionArchived(id string, archived bool) error
	ListSessions(includeArchived bool) ([]SessionIndexRow, error)
	GetSessionIndex(id string) (SessionIndexRow, error)
	AddSchedule(sc Schedule) error
	ListSchedules(sessionID string) ([]Schedule, error)
	DeleteSchedule(id string) error
	UpdateScheduleState(id, activeSessionID, lastRunAt, lastStatus string) error
	CheckAndRecordRate(bucket string, maxPerHour int) error
	RecordUsage(u UsageRecord) error
	TodaySpendUSD(nonInteractiveOnly bool) float64
}

var _ Store = (*DaemonStore)(nil)
```

In `internal/sessionmanager/manager.go`, update `Manager.daemon` and `New(...)` to accept `store.Store` instead of concrete `*store.DaemonStore`:

```go
type Manager struct {
	cfg      config.Config
	daemon   store.Store
	prov     provider.Provider
	holderID string
```

```go
func New(cfg config.Config, daemon store.Store, prov provider.Provider) (*Manager, error) {
```

- [ ] **Step 4: Run tests to verify pass across `store` and all callers**

Run: `go test -v ./internal/store/... ./internal/sessionmanager/... ./internal/api/...`
Expected: All tests PASS (existing callers passing `*store.DaemonStore` satisfy `store.Store` automatically).

- [ ] **Step 5: Commit**

```bash
git add internal/store/store_iface.go internal/store/store_iface_test.go internal/sessionmanager/manager.go
git commit -m "refactor(store): put daemon persistence behind store.Store interface"
```

---

### Task 2: M1b Registry Schema (SQLite Backend), Nullable `tasks.external_link_id` & Idempotent `sessions_index` Migration

**Files:**
- Create: `internal/store/registry_types.go`
- Create: `internal/store/registry.go`
- Modify: `internal/store/store_iface.go` (add registry methods to `Store`)
- Modify: `internal/store/daemon_store.go` (keep current pragmas, enable `foreign_keys(ON)`, add `agent_id` column on `sessions_index`, run `migrateRegistrySchema`)
- Test: `internal/store/registry_test.go`

**Interfaces:**
- Consumes: `store.Store`, SQLite `*DaemonStore.db`, `github.com/google/uuid`
- Produces:
  - Tables: `agents`, `external_links`, `tasks` (with nullable `external_link_id`), `agent_edges`, `tags`, `agent_tags`, `inbox`, `workspaces`, `repo_bindings`, `environments`, `workspace_mounts`
  - Types: `Agent`, `AgentFilter`, `AgentDetail`, `AgentEdge`, `AgentTreeNode`, `Task`, `TaskFilter`, `Tag`, `InboxItem`, `Workspace`, `RepoBinding`, `Environment`, `WorkspaceMount`, `ExternalLink`, `ResolvedRef`
  - Errors: `ErrNotFound`, `ErrAmbiguousRef`
  - Methods added to `store.Store` (and implemented on `*DaemonStore`): `ListAgents`, `GetAgent`, `GetAgentDetail`, `GetAgentTree`, `ListTasks`, `GetTask`, `ResolveRef`, `SyncSessionCreated`, `SyncSessionState`, `SyncSessionArchived`, `UpsertTask`, `AddAgentTag`, `RemoveAgentTag`, `AddExternalLink`, `RemoveExternalLink`

- [ ] **Step 1: Write failing tests covering schema creation, idempotent `sessions_index` backfill, nullable `tasks.external_link_id`, recursive tree query, C5 resolution, and tag/link writes**

Create `internal/store/registry_test.go`:

```go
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
			('worker-1', 'Auth Worker', 'worker', 'lead-1', '/work/wt/worker-1', '/work/wt/worker-1', 'yoke/worker-1', 0, 'idle', '2026-12-07T00:02:00Z', '2026-12-07T00:03:00Z'),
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
	if err := s.RemoveExternalLink(link.ID); err != nil {
		t.Fatalf("RemoveExternalLink: %v", err)
	}

	detail, _ = s.GetAgentDetail("agt-1")
	if len(detail.Tags) != 0 || len(detail.ExternalLinks) != 0 {
		t.Fatalf("expected 0 tags & 0 links after removal, got tags=%+v links=%+v", detail.Tags, detail.ExternalLinks)
	}
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -v ./internal/store -run 'Test(Registry|TasksNullable|AgentTree|ResolveRef|TagsAndExternalLinks)'`
Expected: FAIL to compile (`AgentFilter`, `SyncSessionCreated`, `ResolveRef`, etc. undefined).

- [ ] **Step 3: Create `internal/store/registry_types.go` and extend `internal/store/store_iface.go`**

Create `internal/store/registry_types.go`:

```go
package store

import "errors"

var (
	ErrNotFound     = errors.New("not found")
	ErrAmbiguousRef = errors.New("ambiguous reference")
)

type AgentState string

const (
	AgentStateIdle    AgentState = "idle"
	AgentStateActive  AgentState = "active"
	AgentStatePaused  AgentState = "paused"
	AgentStateRetired AgentState = "retired"
)

type EdgeType string

const (
	EdgeReportsTo     EdgeType = "reports_to"
	EdgeSpawnedBy     EdgeType = "spawned_by"
	EdgeForkedFrom    EdgeType = "forked_from"
	EdgeHandedOffTo   EdgeType = "handed_off_to"
	EdgeFeedsInto     EdgeType = "feeds_into"
	EdgeDependsOn     EdgeType = "depends_on"
	EdgeConvergedInto EdgeType = "converged_into"
)

type TaskStatus string

const (
	TaskStatusQueued    TaskStatus = "queued"
	TaskStatusRunning   TaskStatus = "running"
	TaskStatusCompleted TaskStatus = "completed"
	TaskStatusFailed    TaskStatus = "failed"
	TaskStatusRejected  TaskStatus = "rejected"
	TaskStatusCanceled  TaskStatus = "canceled"
)

type Agent struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Kind            string     `json:"kind"`
	SpecRef         string     `json:"spec_ref,omitempty"`
	Charter         string     `json:"charter,omitempty"`
	FoundingTaskID  string     `json:"founding_task_id,omitempty"`
	ActiveSessionID string     `json:"active_session_id,omitempty"`
	Harness         string     `json:"harness"`
	State           AgentState `json:"state"`
	Blocked         bool       `json:"blocked"`
	BudgetUSD       float64    `json:"budget_usd,omitempty"`
	TotalCostUSD    float64    `json:"total_cost_usd"`
	CreatedAt       string     `json:"created_at"`
	UpdatedAt       string     `json:"updated_at"`
	RetiredAt       string     `json:"retired_at,omitempty"`
}

type AgentFilter struct {
	State          string
	Tag            string
	IncludeRetired bool
}

// Task is a thin execution record; planning fields live in the external tracker (Layer A).
// Created only for (a) a spawned/worker session's founding task or (b) an explicit work-item request.
type Task struct {
	ID             string     `json:"id"`
	AgentID        string     `json:"agent_id"`
	SessionID      string     `json:"session_id,omitempty"`
	RequesterID    string     `json:"requester_id,omitempty"`
	ExternalLinkID *string    `json:"external_link_id,omitempty"`
	IdempotencyKey string     `json:"idempotency_key,omitempty"`
	Prompt         string     `json:"prompt,omitempty"`
	Status         TaskStatus `json:"status"`
	Outcome        string     `json:"outcome,omitempty"`
	Report         string     `json:"report,omitempty"`
	CreatedAt      string     `json:"created_at"`
	UpdatedAt      string     `json:"updated_at"`
	CompletedAt    string     `json:"completed_at,omitempty"`
}

type TaskFilter struct {
	AgentID string
	Status  string
	Limit   int
}

type AgentEdge struct {
	ID          int64    `json:"id"`
	FromAgentID string   `json:"from_agent_id"`
	ToAgentID   string   `json:"to_agent_id"`
	EdgeType    EdgeType `json:"edge_type"`
	ValidFrom   string   `json:"valid_from"`
	ValidTo     string   `json:"valid_to,omitempty"`
	Metadata    string   `json:"metadata_json,omitempty"`
}

type Tag struct {
	Name      string `json:"name"`
	ContextMD string `json:"context_md,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type InboxItem struct {
	ID             int64  `json:"id"`
	AgentID        string `json:"agent_id"`
	SenderID       string `json:"sender_id,omitempty"`
	Mode           string `json:"mode"`
	Urgency        string `json:"urgency"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	DedupeKey      string `json:"dedupe_key,omitempty"`
	Body           string `json:"body"`
	State          string `json:"state"`
	CreatedAt      string `json:"created_at"`
	DeliveredAt    string `json:"delivered_at,omitempty"`
}

type Workspace struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

type RepoBinding struct {
	ID          int64  `json:"id"`
	WorkspaceID string `json:"workspace_id"`
	RepoURL     string `json:"repo_url,omitempty"`
	MountPath   string `json:"mount_path"`
	Ref         string `json:"ref,omitempty"`
	Mode        string `json:"mode"`
	CreatedAt   string `json:"created_at"`
}

type Environment struct {
	ID          string `json:"id"`
	WorkspaceID string `json:"workspace_id"`
	Kind        string `json:"kind"`
	RootPath    string `json:"root_path,omitempty"`
	RemoteRef   string `json:"remote_ref,omitempty"`
	State       string `json:"state"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

type WorkspaceMount struct {
	ID                   int64  `json:"id"`
	AgentID              string `json:"agent_id"`
	WorkspaceID          string `json:"workspace_id"`
	EnvironmentID        string `json:"environment_id,omitempty"`
	IsolationLevel       string `json:"isolation_level"`
	AccessMode           string `json:"access_mode"`
	RWPathsJSON          string `json:"rw_paths_json,omitempty"`
	ROPathsJSON          string `json:"ro_paths_json,omitempty"`
	DeniedPathsJSON      string `json:"denied_paths_json,omitempty"`
	ForkedFromSnapshotID string `json:"forked_from_snapshot_id,omitempty"`
	Active               bool   `json:"active"`
	CreatedAt            string `json:"created_at"`
	UpdatedAt            string `json:"updated_at"`
}

type ExternalLink struct {
	ID         string `json:"id"`
	AgentID    string `json:"agent_id,omitempty"`
	TaskID     string `json:"task_id,omitempty"`
	Provider   string `json:"provider"`
	EntityType string `json:"entity_type"`
	ExternalID string `json:"external_id"`
	URL        string `json:"url,omitempty"`
	Relation   string `json:"relation,omitempty"`
	CreatedAt  string `json:"created_at"`
}

type AgentDetail struct {
	Agent         Agent            `json:"agent"`
	Session       *SessionIndexRow `json:"session,omitempty"`
	Tags          []Tag            `json:"tags"`
	ExternalLinks []ExternalLink   `json:"external_links"`
	Edges         []AgentEdge      `json:"edges"`
	Mount         *WorkspaceMount  `json:"mount,omitempty"`
	Tasks         []Task           `json:"tasks"`
}

type AgentTreeNode struct {
	Agent    Agent            `json:"agent"`
	Tags     []string         `json:"tags,omitempty"`
	Depth    int              `json:"depth"`
	Children []*AgentTreeNode `json:"children,omitempty"`
}

type ResolvedRef struct {
	Ref       string           `json:"ref"`
	Kind      string           `json:"kind"` // agent | task | session | workspace | tag
	ID        string           `json:"id"`
	Canonical string           `json:"canonical"`
	Agent     *Agent           `json:"agent,omitempty"`
	Task      *Task            `json:"task,omitempty"`
	Session   *SessionIndexRow `json:"session,omitempty"`
	Workspace *Workspace       `json:"workspace,omitempty"`
	Tag       *Tag             `json:"tag,omitempty"`
}
```

Update `internal/store/store_iface.go` to add the M1b registry methods:

```go
package store

// Store abstracts daemon and control-plane registry persistence.
// In M1b, *DaemonStore (SQLite) is the sole backend; a Postgres backend
// implementing Store is planned for hosted control-plane mode.
type Store interface {
	Close() error

	// Legacy sessions_index, schedules, rate limits, and usage ledger.
	UpsertSessionIndex(row SessionIndexRow) error
	SetSessionArchived(id string, archived bool) error
	ListSessions(includeArchived bool) ([]SessionIndexRow, error)
	GetSessionIndex(id string) (SessionIndexRow, error)
	AddSchedule(sc Schedule) error
	ListSchedules(sessionID string) ([]Schedule, error)
	DeleteSchedule(id string) error
	UpdateScheduleState(id, activeSessionID, lastRunAt, lastStatus string) error
	CheckAndRecordRate(bucket string, maxPerHour int) error
	RecordUsage(u UsageRecord) error
	TodaySpendUSD(nonInteractiveOnly bool) float64

	// M1b registry, graph, tasks, resolution, tags, and external links.
	SyncSessionCreated(row SessionIndexRow, foundingTask *Task) error
	SyncSessionState(row SessionIndexRow) error
	SyncSessionArchived(id string) error
	ListAgents(f AgentFilter) ([]Agent, error)
	GetAgent(id string) (Agent, error)
	GetAgentDetail(id string) (AgentDetail, error)
	GetAgentTree(rootID string, maxDepth int) (*AgentTreeNode, error)
	UpsertTask(t Task) error
	GetTask(id string) (Task, error)
	ListTasks(f TaskFilter) ([]Task, error)
	ResolveRef(ref string) (ResolvedRef, error)
	AddAgentTag(agentID, tagName, contextMD string) error
	RemoveAgentTag(agentID, tagName string) error
	AddExternalLink(l ExternalLink) (ExternalLink, error)
	RemoveExternalLink(linkID string) error
}

var _ Store = (*DaemonStore)(nil)
```

- [ ] **Step 4: Create `internal/store/registry.go` and hook `migrateRegistrySchema` into `internal/store/daemon_store.go`**

Create `internal/store/registry.go`:

```go
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

const registrySchemaSQL = `
CREATE TABLE IF NOT EXISTS agents (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL DEFAULT '',
    kind              TEXT NOT NULL DEFAULT 'standard',
    spec_ref          TEXT NOT NULL DEFAULT '',
    charter           TEXT NOT NULL DEFAULT '',
    founding_task_id  TEXT NOT NULL DEFAULT '',
    active_session_id TEXT NOT NULL DEFAULT '',
    harness           TEXT NOT NULL DEFAULT 'yoke',
    state             TEXT NOT NULL DEFAULT 'idle',
    blocked           INTEGER NOT NULL DEFAULT 0,
    budget_usd        REAL NOT NULL DEFAULT 0.0,
    total_cost_usd    REAL NOT NULL DEFAULT 0.0,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    retired_at        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agents_state ON agents(state, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_agents_name ON agents(name);

CREATE TABLE IF NOT EXISTS external_links (
    id          TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL DEFAULT '',
    task_id     TEXT NOT NULL DEFAULT '',
    provider    TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    external_id TEXT NOT NULL,
    url         TEXT NOT NULL DEFAULT '',
    relation    TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    CHECK (agent_id <> '' OR task_id <> '')
);
CREATE INDEX IF NOT EXISTS idx_external_links_agent ON external_links(agent_id);
CREATE INDEX IF NOT EXISTS idx_external_links_task ON external_links(task_id);

CREATE TABLE IF NOT EXISTS tasks (
    id               TEXT PRIMARY KEY,
    agent_id         TEXT NOT NULL REFERENCES agents(id),
    session_id       TEXT NOT NULL DEFAULT '',
    requester_id     TEXT NOT NULL DEFAULT '',
    external_link_id TEXT DEFAULT NULL REFERENCES external_links(id) ON DELETE SET NULL,
    idempotency_key  TEXT NOT NULL DEFAULT '',
    prompt           TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT 'queued',
    outcome          TEXT NOT NULL DEFAULT '',
    report           TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    completed_at     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_tasks_agent_created ON tasks(agent_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status, updated_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_idempotency ON tasks(agent_id, idempotency_key) WHERE idempotency_key <> '';

CREATE TABLE IF NOT EXISTS agent_edges (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    from_agent_id TEXT NOT NULL REFERENCES agents(id),
    to_agent_id   TEXT NOT NULL REFERENCES agents(id),
    edge_type     TEXT NOT NULL CHECK (edge_type IN (
        'reports_to','spawned_by','forked_from','handed_off_to','feeds_into','depends_on','converged_into'
    )),
    valid_from    TEXT NOT NULL,
    valid_to      TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_agent_edges_from ON agent_edges(from_agent_id, edge_type, valid_to);
CREATE INDEX IF NOT EXISTS idx_agent_edges_to ON agent_edges(to_agent_id, edge_type, valid_to);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_edges_single_current_parent
    ON agent_edges(from_agent_id)
    WHERE edge_type = 'reports_to' AND valid_to = '';

CREATE TABLE IF NOT EXISTS tags (
    name       TEXT PRIMARY KEY,
    context_md TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_tags (
    agent_id   TEXT NOT NULL REFERENCES agents(id),
    tag_name   TEXT NOT NULL REFERENCES tags(name),
    created_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, tag_name)
);
CREATE INDEX IF NOT EXISTS idx_agent_tags_tag ON agent_tags(tag_name, agent_id);

CREATE TABLE IF NOT EXISTS inbox (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id        TEXT NOT NULL REFERENCES agents(id),
    sender_id       TEXT NOT NULL DEFAULT '',
    mode            TEXT NOT NULL DEFAULT 'follow_up' CHECK (mode IN ('steer','follow_up','park','report')),
    urgency         TEXT NOT NULL DEFAULT 'batch' CHECK (urgency IN ('immediate','batch','passive')),
    idempotency_key TEXT NOT NULL DEFAULT '',
    dedupe_key      TEXT NOT NULL DEFAULT '',
    body            TEXT NOT NULL,
    state           TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','delivered','dropped','expired')),
    created_at      TEXT NOT NULL,
    delivered_at    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_inbox_agent_state ON inbox(agent_id, state, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_inbox_idempotency ON inbox(agent_id, idempotency_key) WHERE idempotency_key <> '';

CREATE TABLE IF NOT EXISTS workspaces (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repo_bindings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    repo_url     TEXT NOT NULL DEFAULT '',
    mount_path   TEXT NOT NULL,
    ref          TEXT NOT NULL DEFAULT '',
    mode         TEXT NOT NULL DEFAULT 'rw' CHECK (mode IN ('rw','ro')),
    created_at   TEXT NOT NULL,
    UNIQUE(workspace_id, mount_path)
);

CREATE TABLE IF NOT EXISTS environments (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    kind         TEXT NOT NULL DEFAULT 'local_dir',
    root_path    TEXT NOT NULL DEFAULT '',
    remote_ref   TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL DEFAULT 'ready',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_environments_workspace ON environments(workspace_id);

CREATE TABLE IF NOT EXISTS workspace_mounts (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id                TEXT NOT NULL REFERENCES agents(id),
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id),
    environment_id          TEXT NOT NULL DEFAULT '',
    isolation_level         TEXT NOT NULL DEFAULT 'I1' CHECK (isolation_level IN ('I0','I1','I2','I3','I4')),
    access_mode             TEXT NOT NULL DEFAULT 'rw' CHECK (access_mode IN ('ro','confined_rw','rw')),
    rw_paths_json           TEXT NOT NULL DEFAULT '[]',
    ro_paths_json           TEXT NOT NULL DEFAULT '[]',
    denied_paths_json       TEXT NOT NULL DEFAULT '[]',
    forked_from_snapshot_id TEXT NOT NULL DEFAULT '',
    active                  INTEGER NOT NULL DEFAULT 1,
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_workspace_mounts_agent_active
    ON workspace_mounts(agent_id)
    WHERE active = 1;
`

func nullStringPtr(p *string) any {
	if p == nil || strings.TrimSpace(*p) == "" {
		return nil
	}
	return *p
}

func migrateRegistrySchema(db *sql.DB) error {
	if _, err := db.Exec(registrySchemaSQL); err != nil {
		return fmt.Errorf("create registry schema: %w", err)
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.Query(`
		SELECT id, title, kind, parent_session_id, cwd, worktree_path, worktree_branch,
		       archived, active_status, total_cost_usd, created_at, updated_at
		FROM sessions_index
		ORDER BY created_at ASC`)
	if err != nil {
		return fmt.Errorf("read sessions_index for backfill: %w", err)
	}
	type legacyRow struct {
		id, title, kind, parentID, cwd, wtPath, wtBranch, activeStatus, createdAt, updatedAt string
		archived                                                                             int
		totalCost                                                                            float64
	}
	var existing []legacyRow
	for rows.Next() {
		var r legacyRow
		if err := rows.Scan(
			&r.id, &r.title, &r.kind, &r.parentID, &r.cwd, &r.wtPath, &r.wtBranch,
			&r.archived, &r.activeStatus, &r.totalCost, &r.createdAt, &r.updatedAt,
		); err != nil {
			_ = rows.Close()
			return err
		}
		existing = append(existing, r)
	}
	_ = rows.Close()

	for _, r := range existing {
		state := mapSessionStateToAgentState(r.archived != 0, r.activeStatus)
		retiredAt := ""
		if state == AgentStateRetired {
			retiredAt = r.updatedAt
		}
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO agents (
				id, name, kind, charter, active_session_id, harness, state, total_cost_usd, created_at, updated_at, retired_at
			) VALUES (?, ?, ?, ?, ?, 'yoke', ?, ?, ?, ?, ?)`,
			r.id, r.title, r.kind, r.title, r.id, string(state), r.totalCost, r.createdAt, r.updatedAt, retiredAt,
		); err != nil {
			return fmt.Errorf("backfill agent %s: %w", r.id, err)
		}
		if _, err := tx.Exec(`UPDATE sessions_index SET agent_id = ? WHERE id = ? AND agent_id = ''`, r.id, r.id); err != nil {
			return err
		}
		if err := ensureDefaultWorkspaceTx(tx, r.id, r.title, r.cwd, r.wtPath, r.wtBranch, r.createdAt, r.updatedAt); err != nil {
			return fmt.Errorf("backfill workspace %s: %w", r.id, err)
		}
	}

	for _, r := range existing {
		if r.parentID == "" || r.parentID == r.id {
			continue
		}
		if err := ensureParentEdgesTx(tx, r.id, r.parentID, r.createdAt); err != nil {
			return fmt.Errorf("backfill edges %s->%s: %w", r.id, r.parentID, err)
		}
	}

	return tx.Commit()
}

func mapSessionStateToAgentState(archived bool, activeStatus string) AgentState {
	if archived {
		return AgentStateRetired
	}
	switch activeStatus {
	case "running":
		return AgentStateActive
	case "paused":
		return AgentStatePaused
	default:
		return AgentStateIdle
	}
}

func ensureDefaultWorkspaceTx(tx *sql.Tx, agentID, name, cwd, wtPath, wtBranch, createdAt, updatedAt string) error {
	if cwd == "" {
		return nil
	}
	wsID := "ws_" + agentID
	envID := "env_" + agentID
	iso := "I1"
	if wtPath != "" {
		iso = "I2"
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO workspaces (id, name, created_at, updated_at)
		VALUES (?, ?, ?, ?)`,
		wsID, name, createdAt, updatedAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO repo_bindings (workspace_id, mount_path, ref, mode, created_at)
		VALUES (?, ?, ?, 'rw', ?)`,
		wsID, cwd, wtBranch, createdAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO environments (id, workspace_id, kind, root_path, state, created_at, updated_at)
		VALUES (?, ?, 'local_dir', ?, 'ready', ?, ?)`,
		envID, wsID, cwd, createdAt, updatedAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO workspace_mounts (
			agent_id, workspace_id, environment_id, isolation_level, access_mode, active, created_at, updated_at
		) VALUES (?, ?, ?, ?, 'rw', 1, ?, ?)`,
		agentID, wsID, envID, iso, createdAt, updatedAt,
	); err != nil {
		return err
	}
	return nil
}

func ensureParentEdgesTx(tx *sql.Tx, childID, parentID, validFrom string) error {
	var parentExists int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM agents WHERE id = ?`, parentID).Scan(&parentExists); err != nil || parentExists == 0 {
		return nil
	}
	for _, edgeType := range []EdgeType{EdgeSpawnedBy, EdgeReportsTo} {
		var exists int
		if err := tx.QueryRow(`
			SELECT COUNT(1) FROM agent_edges
			WHERE from_agent_id = ? AND to_agent_id = ? AND edge_type = ? AND valid_to = ''`,
			childID, parentID, string(edgeType),
		).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO agent_edges (from_agent_id, to_agent_id, edge_type, valid_from, valid_to)
			VALUES (?, ?, ?, ?, '')`,
			childID, parentID, string(edgeType), validFrom,
		); err != nil {
			return err
		}
	}
	return nil
}

func upsertTaskTx(tx *sql.Tx, t Task) error {
	if t.ID == "" {
		t.ID = "tsk_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	}
	now := nowUTC()
	if t.CreatedAt == "" {
		t.CreatedAt = now
	}
	if t.UpdatedAt == "" {
		t.UpdatedAt = now
	}
	if t.Status == "" {
		t.Status = TaskStatusQueued
	}
	_, err := tx.Exec(`
		INSERT INTO tasks (
			id, agent_id, session_id, requester_id, external_link_id, idempotency_key,
			prompt, status, outcome, report, created_at, updated_at, completed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			external_link_id = COALESCE(excluded.external_link_id, tasks.external_link_id),
			status = excluded.status,
			outcome = excluded.outcome,
			report = excluded.report,
			updated_at = excluded.updated_at,
			completed_at = excluded.completed_at`,
		t.ID, t.AgentID, t.SessionID, t.RequesterID, nullStringPtr(t.ExternalLinkID), t.IdempotencyKey,
		t.Prompt, string(t.Status), t.Outcome, t.Report, t.CreatedAt, t.UpdatedAt, t.CompletedAt,
	)
	return err
}

// SyncSessionCreated upserts sessions_index + agents + workspace records + parent edges,
// and optionally attaches a founding Task (used for spawned/worker sessions only).
func (d *DaemonStore) SyncSessionCreated(row SessionIndexRow, foundingTask *Task) error {
	if row.ActiveStatus == "" {
		row.ActiveStatus = "idle"
	}
	if row.Model == "" {
		row.Model = "gemini-4-neon"
	}
	if row.Effort == "" {
		row.Effort = "high"
	}
	if row.UpdatedAt == "" {
		row.UpdatedAt = nowUTC()
	}
	if row.CreatedAt == "" {
		row.CreatedAt = row.UpdatedAt
	}
	state := mapSessionStateToAgentState(row.Archived, row.ActiveStatus)
	foundingID := ""
	if foundingTask != nil {
		if foundingTask.ID == "" {
			foundingTask.ID = "tsk_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
		}
		foundingID = foundingTask.ID
	}

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`
		INSERT INTO sessions_index (
			id, agent_id, title, kind, parent_session_id, template, cwd, worktree_path, worktree_branch,
			model, effort, pinned, unread, archived, active_status, is_settled, last_run_failed,
			total_runs, input_tokens, cached_tokens, output_tokens, total_cost_usd, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			title = excluded.title,
			active_status = excluded.active_status,
			total_cost_usd = excluded.total_cost_usd,
			updated_at = excluded.updated_at`,
		row.ID, row.ID, row.Title, string(row.Kind), row.ParentSessionID, row.Template, row.Cwd,
		row.WorktreePath, row.WorktreeBranch, row.Model, row.Effort,
		boolInt(row.Pinned), boolInt(row.Unread), boolInt(row.Archived),
		row.ActiveStatus, boolInt(row.IsSettled), boolInt(row.LastRunFailed),
		row.TotalRuns, row.InputTokens, row.CachedTokens, row.OutputTokens, row.TotalCostUSD,
		row.CreatedAt, row.UpdatedAt,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO agents (
			id, name, kind, charter, founding_task_id, active_session_id, harness, state, total_cost_usd, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, 'yoke', ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			founding_task_id = CASE WHEN excluded.founding_task_id <> '' THEN excluded.founding_task_id ELSE agents.founding_task_id END,
			state = excluded.state,
			total_cost_usd = excluded.total_cost_usd,
			updated_at = excluded.updated_at`,
		row.ID, row.Title, string(row.Kind), row.Title, foundingID, row.ID, string(state), row.TotalCostUSD, row.CreatedAt, row.UpdatedAt,
	); err != nil {
		return err
	}
	if foundingTask != nil {
		ft := *foundingTask
		if ft.AgentID == "" {
			ft.AgentID = row.ID
		}
		if ft.SessionID == "" {
			ft.SessionID = row.ID
		}
		if err := upsertTaskTx(tx, ft); err != nil {
			return err
		}
	}
	if err := ensureDefaultWorkspaceTx(tx, row.ID, row.Title, row.Cwd, row.WorktreePath, row.WorktreeBranch, row.CreatedAt, row.UpdatedAt); err != nil {
		return err
	}
	if row.ParentSessionID != "" && row.ParentSessionID != row.ID {
		if err := ensureParentEdgesTx(tx, row.ID, row.ParentSessionID, row.CreatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DaemonStore) SyncSessionState(row SessionIndexRow) error {
	now := row.UpdatedAt
	if now == "" {
		now = nowUTC()
	}
	state := mapSessionStateToAgentState(row.Archived, row.ActiveStatus)
	_, err := d.db.Exec(`
		UPDATE agents
		SET name = ?, state = ?, total_cost_usd = ?, updated_at = ?
		WHERE id = ?`,
		row.Title, string(state), row.TotalCostUSD, now, row.ID,
	)
	return err
}

func (d *DaemonStore) SyncSessionArchived(id string) error {
	now := nowUTC()
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`UPDATE sessions_index SET archived = 1, updated_at = ? WHERE id = ?`, now, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE agents SET state = ?, retired_at = ?, updated_at = ? WHERE id = ?`, string(AgentStateRetired), now, now, id); err != nil {
		return err
	}
	return tx.Commit()
}

const agentSelectCols = `
	id, name, kind, spec_ref, charter, founding_task_id, active_session_id,
	harness, state, blocked, budget_usd, total_cost_usd, created_at, updated_at, retired_at`

func scanAgent(scanner interface{ Scan(...any) error }) (Agent, error) {
	var a Agent
	var stateStr string
	var blocked int
	err := scanner.Scan(
		&a.ID, &a.Name, &a.Kind, &a.SpecRef, &a.Charter, &a.FoundingTaskID, &a.ActiveSessionID,
		&a.Harness, &stateStr, &blocked, &a.BudgetUSD, &a.TotalCostUSD, &a.CreatedAt, &a.UpdatedAt, &a.RetiredAt,
	)
	a.State = AgentState(stateStr)
	a.Blocked = blocked != 0
	return a, err
}

func (d *DaemonStore) ListAgents(f AgentFilter) ([]Agent, error) {
	var args []any
	q := `SELECT a.id, a.name, a.kind, a.spec_ref, a.charter, a.founding_task_id, a.active_session_id,
	             a.harness, a.state, a.blocked, a.budget_usd, a.total_cost_usd, a.created_at, a.updated_at, a.retired_at
	      FROM agents a`
	var where []string
	if f.Tag != "" {
		q += ` JOIN agent_tags at ON at.agent_id = a.id`
		where = append(where, `at.tag_name = ?`)
		args = append(args, f.Tag)
	}
	if f.State != "" {
		where = append(where, `a.state = ?`)
		args = append(args, f.State)
	} else if !f.IncludeRetired {
		where = append(where, `a.state <> 'retired'`)
	}
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` ORDER BY a.updated_at DESC`

	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Agent{}
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DaemonStore) GetAgent(id string) (Agent, error) {
	row := d.db.QueryRow(`SELECT `+agentSelectCols+` FROM agents WHERE id = ?`, id)
	a, err := scanAgent(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Agent{}, fmt.Errorf("agent %q: %w", id, ErrNotFound)
	}
	return a, err
}

func (d *DaemonStore) GetAgentDetail(id string) (AgentDetail, error) {
	a, err := d.GetAgent(id)
	if err != nil {
		return AgentDetail{}, err
	}
	detail := AgentDetail{
		Agent:         a,
		Tags:          []Tag{},
		ExternalLinks: []ExternalLink{},
		Edges:         []AgentEdge{},
		Tasks:         []Task{},
	}

	if a.ActiveSessionID != "" {
		if ses, serr := d.GetSessionIndex(a.ActiveSessionID); serr == nil {
			detail.Session = &ses
		}
	}

	if rows, err := d.db.Query(`
		SELECT t.name, t.context_md, t.created_at, t.updated_at
		FROM tags t JOIN agent_tags at ON at.tag_name = t.name
		WHERE at.agent_id = ? ORDER BY t.name ASC`, id); err == nil {
		defer rows.Close()
		for rows.Next() {
			var tg Tag
			if rows.Scan(&tg.Name, &tg.ContextMD, &tg.CreatedAt, &tg.UpdatedAt) == nil {
				detail.Tags = append(detail.Tags, tg)
			}
		}
	}

	if rows, err := d.db.Query(`
		SELECT id, agent_id, task_id, provider, entity_type, external_id, url, relation, created_at
		FROM external_links WHERE agent_id = ? ORDER BY created_at DESC`, id); err == nil {
		defer rows.Close()
		for rows.Next() {
			var l ExternalLink
			if rows.Scan(&l.ID, &l.AgentID, &l.TaskID, &l.Provider, &l.EntityType, &l.ExternalID, &l.URL, &l.Relation, &l.CreatedAt) == nil {
				detail.ExternalLinks = append(detail.ExternalLinks, l)
			}
		}
	}

	if rows, err := d.db.Query(`
		SELECT id, from_agent_id, to_agent_id, edge_type, valid_from, valid_to, metadata_json
		FROM agent_edges
		WHERE (from_agent_id = ? OR to_agent_id = ?) AND valid_to = ''
		ORDER BY id ASC`, id, id); err == nil {
		defer rows.Close()
		for rows.Next() {
			var e AgentEdge
			var et string
			if rows.Scan(&e.ID, &e.FromAgentID, &e.ToAgentID, &et, &e.ValidFrom, &e.ValidTo, &e.Metadata) == nil {
				e.EdgeType = EdgeType(et)
				detail.Edges = append(detail.Edges, e)
			}
		}
	}

	var m WorkspaceMount
	var active int
	if err := d.db.QueryRow(`
		SELECT id, agent_id, workspace_id, environment_id, isolation_level, access_mode,
		       rw_paths_json, ro_paths_json, denied_paths_json, forked_from_snapshot_id, active, created_at, updated_at
		FROM workspace_mounts WHERE agent_id = ? AND active = 1`, id).Scan(
		&m.ID, &m.AgentID, &m.WorkspaceID, &m.EnvironmentID, &m.IsolationLevel, &m.AccessMode,
		&m.RWPathsJSON, &m.ROPathsJSON, &m.DeniedPathsJSON, &m.ForkedFromSnapshotID, &active, &m.CreatedAt, &m.UpdatedAt,
	); err == nil {
		m.Active = active != 0
		detail.Mount = &m
	}

	if tasks, terr := d.ListTasks(TaskFilter{AgentID: id, Limit: 25}); terr == nil {
		detail.Tasks = tasks
	}

	return detail, nil
}

func (d *DaemonStore) GetAgentTree(rootID string, maxDepth int) (*AgentTreeNode, error) {
	if maxDepth <= 0 {
		maxDepth = 10
	}
	rootAgent, err := d.GetAgent(rootID)
	if err != nil {
		return nil, err
	}

	rows, err := d.db.Query(`
		WITH RECURSIVE tree(agent_id, parent_id, depth, path) AS (
			SELECT ?, '', 0, ',' || ? || ','
			UNION ALL
			SELECT e.from_agent_id, e.to_agent_id, t.depth + 1, t.path || e.from_agent_id || ','
			FROM agent_edges e
			JOIN tree t ON e.to_agent_id = t.agent_id
			WHERE e.edge_type = 'reports_to'
			  AND e.valid_to = ''
			  AND t.depth < ?
			  AND instr(t.path, ',' || e.from_agent_id || ',') = 0
		)
		SELECT t.agent_id, t.parent_id, t.depth,
		       a.id, a.name, a.kind, a.spec_ref, a.charter, a.founding_task_id, a.active_session_id,
		       a.harness, a.state, a.blocked, a.budget_usd, a.total_cost_usd, a.created_at, a.updated_at, a.retired_at
		FROM tree t
		JOIN agents a ON a.id = t.agent_id
		ORDER BY t.depth ASC, a.created_at ASC`,
		rootID, rootID, maxDepth,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	nodes := map[string]*AgentTreeNode{
		rootID: {Agent: rootAgent, Depth: 0},
	}
	type link struct {
		parentID string
		childID  string
	}
	var links []link

	for rows.Next() {
		var agentID, parentID string
		var depth int
		var a Agent
		var stateStr string
		var blocked int
		if err := rows.Scan(
			&agentID, &parentID, &depth,
			&a.ID, &a.Name, &a.Kind, &a.SpecRef, &a.Charter, &a.FoundingTaskID, &a.ActiveSessionID,
			&a.Harness, &stateStr, &blocked, &a.BudgetUSD, &a.TotalCostUSD, &a.CreatedAt, &a.UpdatedAt, &a.RetiredAt,
		); err != nil {
			return nil, err
		}
		a.State = AgentState(stateStr)
		a.Blocked = blocked != 0
		if _, exists := nodes[agentID]; !exists {
			nodes[agentID] = &AgentTreeNode{Agent: a, Depth: depth}
		}
		if parentID != "" {
			links = append(links, link{parentID: parentID, childID: agentID})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for id, node := range nodes {
		if trows, terr := d.db.Query(`SELECT tag_name FROM agent_tags WHERE agent_id = ? ORDER BY tag_name ASC`, id); terr == nil {
			for trows.Next() {
				var tn string
				if trows.Scan(&tn) == nil {
					node.Tags = append(node.Tags, tn)
				}
			}
			_ = trows.Close()
		}
	}

	for _, l := range links {
		if parent, ok := nodes[l.parentID]; ok {
			if child, ok := nodes[l.childID]; ok {
				parent.Children = append(parent.Children, child)
			}
		}
	}
	return nodes[rootID], nil
}

func (d *DaemonStore) UpsertTask(t Task) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := upsertTaskTx(tx, t); err != nil {
		return err
	}
	return tx.Commit()
}

func scanTask(scanner interface{ Scan(...any) error }) (Task, error) {
	var t Task
	var statusStr string
	var extLink sql.NullString
	err := scanner.Scan(
		&t.ID, &t.AgentID, &t.SessionID, &t.RequesterID, &extLink, &t.IdempotencyKey,
		&t.Prompt, &statusStr, &t.Outcome, &t.Report, &t.CreatedAt, &t.UpdatedAt, &t.CompletedAt,
	)
	t.Status = TaskStatus(statusStr)
	if extLink.Valid && extLink.String != "" {
		v := extLink.String
		t.ExternalLinkID = &v
	}
	return t, err
}

func (d *DaemonStore) ListTasks(f TaskFilter) ([]Task, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	var where []string
	var args []any
	if f.AgentID != "" {
		where = append(where, `agent_id = ?`)
		args = append(args, f.AgentID)
	}
	if f.Status != "" {
		where = append(where, `status = ?`)
		args = append(args, f.Status)
	}
	q := `SELECT id, agent_id, session_id, requester_id, external_link_id, idempotency_key,
	             prompt, status, outcome, report, created_at, updated_at, completed_at FROM tasks`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	q += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, f.Limit)

	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Task{}
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DaemonStore) GetTask(id string) (Task, error) {
	row := d.db.QueryRow(`
		SELECT id, agent_id, session_id, requester_id, external_link_id, idempotency_key,
		       prompt, status, outcome, report, created_at, updated_at, completed_at
		FROM tasks WHERE id = ?`, id)
	t, err := scanTask(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, fmt.Errorf("task %q: %w", id, ErrNotFound)
	}
	return t, err
}

func (d *DaemonStore) AddAgentTag(agentID, tagName, contextMD string) error {
	tagName = strings.TrimSpace(tagName)
	if tagName == "" {
		return fmt.Errorf("tag name is required")
	}
	if _, err := d.GetAgent(agentID); err != nil {
		return err
	}
	now := nowUTC()
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`
		INSERT INTO tags (name, context_md, created_at, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			context_md = CASE WHEN excluded.context_md <> '' THEN excluded.context_md ELSE tags.context_md END,
			updated_at = excluded.updated_at`,
		tagName, contextMD, now, now,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO agent_tags (agent_id, tag_name, created_at) VALUES (?, ?, ?)`, agentID, tagName, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DaemonStore) RemoveAgentTag(agentID, tagName string) error {
	res, err := d.db.Exec(`DELETE FROM agent_tags WHERE agent_id = ? AND tag_name = ?`, agentID, tagName)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("tag %q on agent %q: %w", tagName, agentID, ErrNotFound)
	}
	return nil
}

func (d *DaemonStore) AddExternalLink(l ExternalLink) (ExternalLink, error) {
	if l.AgentID == "" && l.TaskID == "" {
		return ExternalLink{}, fmt.Errorf("agent_id or task_id is required")
	}
	if strings.TrimSpace(l.Provider) == "" || strings.TrimSpace(l.EntityType) == "" || strings.TrimSpace(l.ExternalID) == "" {
		return ExternalLink{}, fmt.Errorf("provider, entity_type, and external_id are required")
	}
	if l.AgentID != "" {
		if _, err := d.GetAgent(l.AgentID); err != nil {
			return ExternalLink{}, err
		}
	}
	if l.ID == "" {
		l.ID = "lnk_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	}
	if l.CreatedAt == "" {
		l.CreatedAt = nowUTC()
	}
	_, err := d.db.Exec(`
		INSERT INTO external_links (id, agent_id, task_id, provider, entity_type, external_id, url, relation, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.ID, l.AgentID, l.TaskID, l.Provider, l.EntityType, l.ExternalID, l.URL, l.Relation, l.CreatedAt,
	)
	return l, err
}

func (d *DaemonStore) RemoveExternalLink(linkID string) error {
	res, err := d.db.Exec(`DELETE FROM external_links WHERE id = ?`, linkID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("external link %q: %w", linkID, ErrNotFound)
	}
	return nil
}

func (d *DaemonStore) resolveAgentKey(key string) (ResolvedRef, error) {
	if a, err := d.GetAgent(key); err == nil {
		return ResolvedRef{Ref: "agent:" + key, Kind: "agent", ID: a.ID, Canonical: "agent:" + a.ID, Agent: &a}, nil
	}
	rows, err := d.db.Query(`SELECT `+agentSelectCols+` FROM agents WHERE name = ?`, key)
	if err != nil {
		return ResolvedRef{}, err
	}
	defer rows.Close()
	var matches []Agent
	for rows.Next() {
		a, serr := scanAgent(rows)
		if serr == nil {
			matches = append(matches, a)
		}
	}
	if len(matches) == 0 {
		return ResolvedRef{}, fmt.Errorf("agent %q: %w", key, ErrNotFound)
	}
	if len(matches) > 1 {
		return ResolvedRef{}, fmt.Errorf("agent name %q matches %d agents: %w", key, len(matches), ErrAmbiguousRef)
	}
	a := matches[0]
	return ResolvedRef{Ref: "agent:" + key, Kind: "agent", ID: a.ID, Canonical: "agent:" + a.ID, Agent: &a}, nil
}

// ResolveRef resolves C5 addresses (agent:, task:, ses:, ws:, tag:, spec:) and bare shorthand names.
func (d *DaemonStore) ResolveRef(ref string) (ResolvedRef, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ResolvedRef{}, fmt.Errorf("empty ref: %w", ErrNotFound)
	}
	if prefix, body, hasColon := strings.Cut(ref, ":"); hasColon {
		switch prefix {
		case "agent":
			return d.resolveAgentKey(body)
		case "task":
			t, err := d.GetTask(body)
			if err != nil {
				return ResolvedRef{}, err
			}
			return ResolvedRef{Ref: ref, Kind: "task", ID: t.ID, Canonical: "task:" + t.ID, Task: &t}, nil
		case "ses":
			s, err := d.GetSessionIndex(body)
			if errors.Is(err, sql.ErrNoRows) {
				return ResolvedRef{}, fmt.Errorf("session %q: %w", body, ErrNotFound)
			}
			if err != nil {
				return ResolvedRef{}, err
			}
			return ResolvedRef{Ref: ref, Kind: "session", ID: s.ID, Canonical: "ses:" + s.ID, Session: &s}, nil
		case "ws":
			var ws Workspace
			err := d.db.QueryRow(`SELECT id, name, description, created_at, updated_at FROM workspaces WHERE id = ?`, body).
				Scan(&ws.ID, &ws.Name, &ws.Description, &ws.CreatedAt, &ws.UpdatedAt)
			if errors.Is(err, sql.ErrNoRows) {
				return ResolvedRef{}, fmt.Errorf("workspace %q: %w", body, ErrNotFound)
			}
			if err != nil {
				return ResolvedRef{}, err
			}
			return ResolvedRef{Ref: ref, Kind: "workspace", ID: ws.ID, Canonical: "ws:" + ws.ID, Workspace: &ws}, nil
		case "tag":
			var tg Tag
			err := d.db.QueryRow(`SELECT name, context_md, created_at, updated_at FROM tags WHERE name = ?`, body).
				Scan(&tg.Name, &tg.ContextMD, &tg.CreatedAt, &tg.UpdatedAt)
			if errors.Is(err, sql.ErrNoRows) {
				return ResolvedRef{}, fmt.Errorf("tag %q: %w", body, ErrNotFound)
			}
			if err != nil {
				return ResolvedRef{}, err
			}
			return ResolvedRef{Ref: ref, Kind: "tag", ID: tg.Name, Canonical: "tag:" + tg.Name, Tag: &tg}, nil
		case "spec":
			return ResolvedRef{}, fmt.Errorf("spec registry not yet implemented (%s): %w", ref, ErrNotFound)
		}
	}

	var found []ResolvedRef
	if res, err := d.resolveAgentKey(ref); err == nil {
		res.Ref = ref
		found = append(found, res)
	} else if errors.Is(err, ErrAmbiguousRef) {
		return ResolvedRef{}, err
	}
	if len(found) == 0 {
		if s, err := d.GetSessionIndex(ref); err == nil {
			found = append(found, ResolvedRef{Ref: ref, Kind: "session", ID: s.ID, Canonical: "ses:" + s.ID, Session: &s})
		}
	}
	var ws Workspace
	if err := d.db.QueryRow(`SELECT id, name, description, created_at, updated_at FROM workspaces WHERE id = ?`, ref).
		Scan(&ws.ID, &ws.Name, &ws.Description, &ws.CreatedAt, &ws.UpdatedAt); err == nil {
		found = append(found, ResolvedRef{Ref: ref, Kind: "workspace", ID: ws.ID, Canonical: "ws:" + ws.ID, Workspace: &ws})
	}
	var tg Tag
	if err := d.db.QueryRow(`SELECT name, context_md, created_at, updated_at FROM tags WHERE name = ?`, ref).
		Scan(&tg.Name, &tg.ContextMD, &tg.CreatedAt, &tg.UpdatedAt); err == nil {
		found = append(found, ResolvedRef{Ref: ref, Kind: "tag", ID: tg.Name, Canonical: "tag:" + tg.Name, Tag: &tg})
	}

	if len(found) == 0 {
		return ResolvedRef{}, fmt.Errorf("ref %q: %w", ref, ErrNotFound)
	}
	if len(found) > 1 {
		return ResolvedRef{}, fmt.Errorf("ref %q matches %d entities: %w", ref, len(found), ErrAmbiguousRef)
	}
	return found[0], nil
}
```

In `internal/store/daemon_store.go`, make three surgical edits (keeping `journal_mode(WAL)`, `synchronous(NORMAL)`, and `busy_timeout(5000)` unchanged):
1. Add `_pragma=foreign_keys(ON)` to the existing `dsn` in `OpenDaemonStore`:
```go
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
```
2. Add `ALTER TABLE sessions_index ADD COLUMN agent_id TEXT NOT NULL DEFAULT ''` to `alterCols`, and invoke `migrateRegistrySchema(db)` right after the `alterCols` loop:
```go
	for _, stmt := range alterCols {
		_, _ = db.Exec(stmt)
	}
	if err := migrateRegistrySchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate registry schema: %w", err)
	}
```

- [ ] **Step 5: Run tests to verify pass**

Run: `go test -v ./internal/store/...`
Expected: All `store` tests PASS.

- [ ] **Step 6: Commit**

```bash
git add internal/store/registry_types.go internal/store/registry.go internal/store/registry_test.go internal/store/store_iface.go internal/store/daemon_store.go
git commit -m "feat(store): add M1b registry schema, nullable tasks.external_link_id, and SQLite Store methods"
```

---

### Task 3: C6 Three-Layer Trajectory Table in `session.db` & Store Methods

**Files:**
- Modify: `internal/store/session_store.go`
- Test: `internal/store/trajectory_test.go`

**Interfaces:**
- Consumes: `(*SessionStore).db`, `nowUTC()`, `boolInt()`, `github.com/google/uuid`
- Produces:
  - Table `trajectory_events` (`schema_version = "c6/v1"`, `layer IN ('lifecycle','trajectory','harness')`) + immutability triggers (`trg_trajectory_events_no_delete`, `trg_trajectory_events_no_update`)
  - Types: `TrajectoryLayer`, `TrajectoryEvent` (`LayerLifecycle`, `LayerTrajectory`, `LayerHarness`, `TrajectorySchemaVersion = "c6/v1"`)
  - Methods on `*SessionStore`: `AppendTrajectoryEvent(ev TrajectoryEvent) (int64, error)`, `ListTrajectoryEvents(layer string, afterSeq int64, limit int) ([]TrajectoryEvent, error)`

- [ ] **Step 1: Write failing tests for C6 table constraints, immutability triggers, and pagination**

Create `internal/store/trajectory_test.go`:

```go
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
```

- [ ] **Step 2: Run test to verify failure**

Run: `go test -v ./internal/store -run TestTrajectoryEventsAppendOnlyAndLayers`
Expected: FAIL to compile (`TrajectoryEvent`, `AppendTrajectoryEvent`, `ListTrajectoryEvents` undefined).

- [ ] **Step 3: Add `trajectory_events` schema, triggers, and methods to `internal/store/session_store.go`**

Append the `trajectory_events` table and triggers inside `sessionSchemaSQL` (right before the closing backtick in `internal/store/session_store.go`):

```sql
CREATE TABLE IF NOT EXISTS trajectory_events (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id       TEXT NOT NULL UNIQUE,
    schema_version TEXT NOT NULL DEFAULT 'c6/v1',
    timestamp      TEXT NOT NULL,
    layer          TEXT NOT NULL CHECK (layer IN ('lifecycle','trajectory','harness')),
    type           TEXT NOT NULL,
    agent_id       TEXT NOT NULL,
    task_id        TEXT NOT NULL DEFAULT '',
    session_id     TEXT NOT NULL,
    turn_seq       INTEGER NOT NULL DEFAULT 0,
    harness        TEXT NOT NULL DEFAULT 'yoke',
    native_ref     TEXT NOT NULL DEFAULT '',
    trusted        INTEGER NOT NULL DEFAULT 1,
    payload_json   TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_trajectory_layer_seq ON trajectory_events(layer, seq);
CREATE INDEX IF NOT EXISTS idx_trajectory_type_seq ON trajectory_events(type, seq);

CREATE TRIGGER IF NOT EXISTS trg_trajectory_events_no_delete
BEFORE DELETE ON trajectory_events
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: DELETE/REPLACE forbidden on trajectory_events');
END;

CREATE TRIGGER IF NOT EXISTS trg_trajectory_events_no_update
BEFORE UPDATE ON trajectory_events
BEGIN
    SELECT RAISE(ABORT, 'append-only violation: UPDATE forbidden on trajectory_events');
END;
```

Add `"github.com/google/uuid"` to the import block of `internal/store/session_store.go`, and add the types and methods at the end of `internal/store/session_store.go`:

```go
type TrajectoryLayer string

const (
	LayerLifecycle  TrajectoryLayer = "lifecycle"
	LayerTrajectory TrajectoryLayer = "trajectory"
	LayerHarness    TrajectoryLayer = "harness"

	TrajectorySchemaVersion = "c6/v1"
)

type TrajectoryEvent struct {
	Seq           int64           `json:"seq"`
	EventID       string          `json:"event_id"`
	SchemaVersion string          `json:"schema_version"`
	Timestamp     string          `json:"timestamp"`
	Layer         TrajectoryLayer `json:"layer"`
	Type          string          `json:"type"`
	AgentID       string          `json:"agent_id"`
	TaskID        string          `json:"task_id,omitempty"`
	SessionID     string          `json:"session_id"`
	TurnSeq       int             `json:"turn_seq"`
	Harness       string          `json:"harness"`
	NativeRef     string          `json:"native_ref,omitempty"`
	Trusted       bool            `json:"trusted"`
	PayloadJSON   string          `json:"payload_json"`
}

func (s *SessionStore) AppendTrajectoryEvent(ev TrajectoryEvent) (int64, error) {
	if ev.EventID == "" {
		ev.EventID = "evt_" + uuid.NewString()
	}
	if ev.SchemaVersion == "" {
		ev.SchemaVersion = TrajectorySchemaVersion
	}
	if ev.Timestamp == "" {
		ev.Timestamp = nowUTC()
	}
	if ev.Harness == "" {
		ev.Harness = "yoke"
	}
	if ev.PayloadJSON == "" {
		ev.PayloadJSON = "{}"
	}
	trusted := ev.Trusted
	if ev.Layer != LayerHarness {
		trusted = true
	}
	res, err := s.db.Exec(`
		INSERT INTO trajectory_events (
			event_id, schema_version, timestamp, layer, type, agent_id, task_id,
			session_id, turn_seq, harness, native_ref, trusted, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.EventID, ev.SchemaVersion, ev.Timestamp, string(ev.Layer), ev.Type,
		ev.AgentID, ev.TaskID, ev.SessionID, ev.TurnSeq, ev.Harness, ev.NativeRef,
		boolInt(trusted), ev.PayloadJSON,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *SessionStore) ListTrajectoryEvents(layer string, afterSeq int64, limit int) ([]TrajectoryEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	var rows *sql.Rows
	var err error
	if layer != "" {
		rows, err = s.db.Query(`
			SELECT seq, event_id, schema_version, timestamp, layer, type, agent_id, task_id,
			       session_id, turn_seq, harness, native_ref, trusted, payload_json
			FROM trajectory_events
			WHERE layer = ? AND seq > ?
			ORDER BY seq ASC LIMIT ?`, layer, afterSeq, limit)
	} else {
		rows, err = s.db.Query(`
			SELECT seq, event_id, schema_version, timestamp, layer, type, agent_id, task_id,
			       session_id, turn_seq, harness, native_ref, trusted, payload_json
			FROM trajectory_events
			WHERE seq > ?
			ORDER BY seq ASC LIMIT ?`, afterSeq, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []TrajectoryEvent{}
	for rows.Next() {
		var ev TrajectoryEvent
		var layerStr string
		var trustedInt int
		if err := rows.Scan(
			&ev.Seq, &ev.EventID, &ev.SchemaVersion, &ev.Timestamp, &layerStr, &ev.Type,
			&ev.AgentID, &ev.TaskID, &ev.SessionID, &ev.TurnSeq, &ev.Harness, &ev.NativeRef,
			&trustedInt, &ev.PayloadJSON,
		); err != nil {
			return nil, err
		}
		ev.Layer = TrajectoryLayer(layerStr)
		ev.Trusted = trustedInt != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}
```

- [ ] **Step 4: Run tests to verify pass**

Run: `go test -v ./internal/store/...`
Expected: All `store` tests PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/store/session_store.go internal/store/trajectory_test.go
git commit -m "feat(store): add C6 append-only three-layer trajectory_events table in session.db"
```


---

### Task 4: Lazy `session.db` Closing on Idle (`0` FDs Asleep) & Transparent Reopen

**Files:**
- Modify: `internal/config/config.go`
- Modify: `internal/sessionmanager/manager.go`
- Test: `internal/sessionmanager/lazy_close_test.go`

**Interfaces:**
- Consumes: `store.Store`, `store.OpenSessionStore`, `(*store.SessionStore).DeriveState`, `(*store.SessionStore).HasPendingFollowUp`, `(*store.SessionStore).ReleaseLease`, `(*store.SessionStore).Close`
- Produces:
  - `config.Config.IdleCloseAfter` (`toml:"idle_close_after"`, default `"2m"`), `(config.Config).IdleCloseAfterDuration() time.Duration`
  - `(*Manager).LoadedActorCount() int`, `(*Manager).CloseIdleActors(now time.Time) int`

- [ ] **Step 1: Write failing tests for lazy startup, idle FD release (`/proc/self/fd`), subscriber pinning, and transparent reopen**

Create `internal/sessionmanager/lazy_close_test.go`:

```go
package sessionmanager

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/store"
)

func countOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	return len(entries)
}

func TestLazySessionDBCloseReleasesFDsAndReopensTransparently(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.IdleCloseAfter = "1m"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			return provider.GenerateResult{
				Parts:        []store.MessagePart{{Text: "woke up cleanly"}},
				InputTokens:  10,
				OutputTokens: 5,
			}
		},
	}

	mgr, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	defer mgr.Close()

	var baselineFDs int
	if runtime.GOOS == "linux" {
		baselineFDs = countOpenFDs(t)
	}

	const sessionCount = 24
	for i := 0; i < sessionCount; i++ {
		_, err := mgr.CreateSession(CreateSessionReq{
			ID:    fmt.Sprintf("idle-ses-%02d", i),
			Title: fmt.Sprintf("Idle %d", i),
			Kind:  store.KindStandard,
			Cwd:   tmp,
		}, false)
		if err != nil {
			t.Fatalf("CreateSession %d: %v", i, err)
		}
	}

	if got := mgr.LoadedActorCount(); got != sessionCount {
		t.Fatalf("LoadedActorCount=%d, want %d", got, sessionCount)
	}

	// Keep one session subscribed to verify active subscribers pin the actor open.
	_, unsub, err := mgr.Subscribe("idle-ses-00")
	if err != nil {
		t.Fatalf("Subscribe(idle-ses-00): %v", err)
	}

	closed := mgr.CloseIdleActors(time.Now().Add(5 * time.Minute))
	if closed != sessionCount-1 {
		t.Fatalf("CloseIdleActors closed=%d, want %d (1 pinned by subscriber)", closed, sessionCount-1)
	}
	if got := mgr.LoadedActorCount(); got != 1 {
		t.Fatalf("LoadedActorCount=%d, want 1", got)
	}

	unsub()
	closed2 := mgr.CloseIdleActors(time.Now().Add(5 * time.Minute))
	if closed2 != 1 {
		t.Fatalf("second CloseIdleActors closed=%d, want 1", closed2)
	}
	if got := mgr.LoadedActorCount(); got != 0 {
		t.Fatalf("LoadedActorCount=%d, want 0", got)
	}

	if runtime.GOOS == "linux" {
		afterFDs := countOpenFDs(t)
		if delta := afterFDs - baselineFDs; delta > 3 {
			t.Fatalf("FD leak after closing %d idle sessions: baseline=%d after=%d (delta=%d)", sessionCount, baselineFDs, afterFDs, delta)
		}
	}

	if _, err := mgr.Submit("idle-ses-05", store.DeliveryFollowUp, "test", "hello again", nil); err != nil {
		t.Fatalf("Submit to closed idle session: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, err := ds.GetSessionIndex("idle-ses-05")
		if err == nil && row.TotalRuns >= 1 && row.ActiveStatus == "idle" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("reopened session did not complete turn within 5s")
}

func TestRecoverExistingSessionsSkipsSettledIdleOnBoot(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}
		},
	}

	mgr1, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("mgr1 New: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := mgr1.CreateSession(CreateSessionReq{
			ID:    fmt.Sprintf("boot-idle-%d", i),
			Title: "Boot Idle",
			Kind:  store.KindStandard,
			Cwd:   tmp,
		}, false); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
	}
	mgr1.Close()

	mgr2, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("mgr2 New: %v", err)
	}
	defer mgr2.Close()

	if got := mgr2.LoadedActorCount(); got != 0 {
		t.Fatalf("LoadedActorCount after restart=%d, want 0 for settled idle sessions", got)
	}
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -v ./internal/sessionmanager -run 'Test(LazySessionDBClose|RecoverExistingSessionsSkipsSettledIdle)'`
Expected: FAIL to compile (`cfg.IdleCloseAfter`, `LoadedActorCount`, `CloseIdleActors` undefined).

- [ ] **Step 3: Add `IdleCloseAfter` to `internal/config/config.go`**

In `internal/config/config.go`:
1. Add field to `Config` right next to `ArchiveAfter`:
```go
	IdleCloseAfter        string `toml:"idle_close_after"`        // default "2m"; "0" disables lazy session.db close
```
2. Set default in `Default()`:
```go
		IdleCloseAfter:        "2m",
```
3. In `Normalize()`:
```go
	if strings.TrimSpace(c.IdleCloseAfter) == "" {
		c.IdleCloseAfter = "2m"
	}
```
4. Add parser helper right after `ArchiveAfterDuration()`:
```go
// IdleCloseAfterDuration parses IdleCloseAfter ("2m" default; "0" / "off" -> 0 disabled).
func (c Config) IdleCloseAfterDuration() time.Duration {
	v := strings.TrimSpace(strings.ToLower(c.IdleCloseAfter))
	if v == "" {
		return 2 * time.Minute
	}
	if v == "0" || v == "0s" || v == "0m" || v == "off" || v == "false" || v == "disabled" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 2 * time.Minute
	}
	return d
}
```

- [ ] **Step 4: Implement lazy boot recovery, `lastActive` tracking, and `CloseIdleActors` in `internal/sessionmanager/manager.go`**

Make the following targeted updates in `internal/sessionmanager/manager.go`:

1. Add `lastActive time.Time` to `sessionActor` and helper `touch()`:
```go
type sessionActor struct {
	meta     store.SessionMeta
	store    *store.SessionStore
	eng      *engine.Engine
	wakeCh   chan struct{}
	stopCh   chan struct{}
	doneCh   chan struct{}
	stopOnce sync.Once

	mu          sync.Mutex
	running     bool
	closing     bool
	lastActive  time.Time
	cancelRun   context.CancelFunc
	lastOutcome engine.TurnOutcome
	subs        map[chan engine.Event]struct{}
}

func (a *sessionActor) touch() {
	a.mu.Lock()
	a.lastActive = time.Now()
	a.mu.Unlock()
}
```

2. Initialize `lastActive: time.Now()` inside `registerActor`, and call `act.touch()` on:
   - `Subscribe` (both subscribe and unsubscribe)
   - `runActorLoop` (when a turn starts and when it finishes)
   - `SubmitTyped` (after resolving `act` via `ensureActor`)

3. Update `recoverExistingSessions()` to only eagerly open unsettled or non-idle sessions:
```go
func (m *Manager) recoverExistingSessions() error {
	rows, err := m.daemon.ListSessions(false)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if r.IsSettled && r.ActiveStatus == "idle" {
			continue
		}
		_, _ = m.ensureActor(r.ID)
	}
	return nil
}
```

4. Harden `ensureActor(id)` so if an actor is concurrently closing, callers wait for its loop and DB close to finish before reopening cleanly:
```go
func (m *Manager) ensureActor(id string) (*sessionActor, error) {
	for {
		m.mu.Lock()
		a, ok := m.actors[id]
		m.mu.Unlock()
		if !ok {
			break
		}
		if a.isClosing() {
			<-a.doneCh
			continue
		}
		a.touch()
		return a, nil
	}

	dbPath := m.cfg.SessionDBPath(id)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("session %q not found", id)
	}
	st, err := store.OpenSessionStore(dbPath)
	if err != nil {
		return nil, err
	}
	if err := st.AcquireLease(m.holderID, "serve", 30*time.Second); err != nil {
		_ = st.Close()
		return nil, err
	}
	meta, err := st.GetMeta()
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	if meta.Archived {
		_ = st.ReleaseLease(m.holderID)
		_ = st.Close()
		return nil, fmt.Errorf("%w: %s", ErrSessionArchived, id)
	}

	return m.registerActor(meta, st), nil
}
```

5. In `InspectSessionFull`, ignore a closing actor and open an ephemeral read handle instead:
```go
	m.mu.Lock()
	act, ok := m.actors[sessionID]
	m.mu.Unlock()
	if ok && !act.isClosing() {
		act.touch()
		st = act.store
		hasRunner = act.isRunning()
		row = m.syncActorIndex(act)
	} else {
		if ok {
			<-act.doneCh
		}
		opened, oerr := store.OpenSessionStore(m.cfg.SessionDBPath(sessionID))
		if oerr != nil {
			return FullSessionDetails{}, oerr
		}
		st = opened
		closeAfter = true
	}
```

6. Add `LoadedActorCount()` and `CloseIdleActors(now time.Time) int`, and invoke `m.CloseIdleActors(now)` inside `schedulerLoop()`:
```go
func (m *Manager) LoadedActorCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.actors)
}

func (m *Manager) CloseIdleActors(now time.Time) int {
	idleAfter := m.cfg.IdleCloseAfterDuration()
	if idleAfter <= 0 {
		return 0
	}

	m.mu.Lock()
	candidates := make([]*sessionActor, 0, len(m.actors))
	for _, a := range m.actors {
		candidates = append(candidates, a)
	}
	m.mu.Unlock()

	closedCount := 0
	for _, act := range candidates {
		act.mu.Lock()
		if act.running || act.closing || len(act.subs) > 0 || now.Sub(act.lastActive) < idleAfter {
			act.mu.Unlock()
			continue
		}
		ds := act.store.DeriveState(false)
		if !ds.IsSettled || act.store.HasPendingFollowUp() {
			act.mu.Unlock()
			continue
		}
		act.closing = true
		id := act.meta.ID
		act.mu.Unlock()

		m.mu.Lock()
		if cur, ok := m.actors[id]; ok && cur == act {
			delete(m.actors, id)
		}
		m.mu.Unlock()

		act.stop()
		<-act.doneCh
		_ = act.store.ReleaseLease(m.holderID)
		_ = act.store.Close()
		closedCount++
	}
	return closedCount
}
```

In `schedulerLoop()`:
```go
		case now := <-ticker.C:
			m.evalSchedulesOnce(now)
			_ = m.CloseIdleActors(now)
			_ = m.RunIdleAutoArchive(now)
```

- [ ] **Step 5: Run tests to verify pass**

Run: `go test -v ./internal/sessionmanager/... ./internal/config/...`
Expected: All `sessionmanager` and `config` tests PASS.

- [ ] **Step 6: Commit**

```bash
git add internal/config/config.go internal/sessionmanager/manager.go internal/sessionmanager/lazy_close_test.go
git commit -m "feat(sessionmanager): lazily close idle session.db handles and skip settled boot opens"
```

---

### Task 5: `TrackerLink` No-Op Interface, Registry Lifecycle Sync & Trajectory Emission Hooks

**Files:**
- Create: `internal/tracker/tracker.go`
- Test: `internal/tracker/tracker_test.go`
- Modify: `internal/sessionmanager/manager.go`
- Test: `internal/sessionmanager/registry_sync_test.go`

**Interfaces:**
- Consumes: `store.Store` (`SyncSessionCreated`, `SyncSessionState`, `SyncSessionArchived`, `GetAgent`, `UpsertTask`, `ListAgents`, `GetAgentDetail`, `GetAgentTree`, `ListTasks`, `ResolveRef`, `AddAgentTag`, `RemoveAgentTag`, `AddExternalLink`, `RemoveExternalLink`), `(*store.SessionStore).AppendTrajectoryEvent`, `tracker.TrackerLink`
- Produces:
  - `tracker.DomainEvent`, `tracker.TrackerLink`, `tracker.Noop` (`Name() == "none"`), `tracker.New(kind string) (TrackerLink, error)`
  - Worker-only founding `Task` creation on `CreateSession` (zero `Task` rows for chat/root turns on non-worker sessions), founding `Task` completion on worker run finish / archive
  - C6 trajectory emission (`agent.spawned`, `task.completed`, `task.failed`) + zero-token `TrackerLink.OnEvent` dispatch
  - Manager methods: `SetTracker`, `ListAgents`, `GetAgentDetail`, `GetAgentTree`, `ListTasks`, `ResolveRef`, `AddAgentTag`, `RemoveAgentTag`, `AddExternalLink`, `RemoveExternalLink`

- [ ] **Step 1: Write failing tests for `tracker.TrackerLink`, zero-task chat turns, worker founding tasks, trajectory events, and registry sync**

Create `internal/tracker/tracker_test.go`:

```go
package tracker

import (
	"context"
	"testing"
)

func TestTrackerFactoryAndNoopDefault(t *testing.T) {
	for _, name := range []string{"", "none"} {
		tr, err := New(name)
		if err != nil {
			t.Fatalf("New(%q): %v", name, err)
		}
		if tr.Name() != "none" {
			t.Fatalf("New(%q).Name()=%q, want none", name, tr.Name())
		}
		if err := tr.OnEvent(context.Background(), DomainEvent{
			Type:    "task.completed",
			AgentID: "agt-1",
			TaskID:  "tsk-1",
		}); err != nil {
			t.Fatalf("Noop OnEvent: %v", err)
		}
	}
	if _, err := New("unsupported-connector"); err == nil {
		t.Fatal("expected error for unknown tracker connector in M1b")
	}
}
```

Create `internal/sessionmanager/registry_sync_test.go`:

```go
package sessionmanager

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/tracker"
)

type spyTracker struct {
	mu     sync.Mutex
	events []tracker.DomainEvent
}

func (s *spyTracker) Name() string { return "spy" }

func (s *spyTracker) OnEvent(_ context.Context, ev tracker.DomainEvent) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return nil
}

func (s *spyTracker) snapshot() []tracker.DomainEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]tracker.DomainEvent, len(s.events))
	copy(out, s.events)
	return out
}

func TestSessionLifecycleSyncsRegistryFoundingTasksAndTrackerLink(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	mp := &mockProvider{
		fn: func(req provider.GenerateRequest) provider.GenerateResult {
			return provider.GenerateResult{
				Parts:        []store.MessagePart{{Text: "completed child work"}},
				InputTokens:  40,
				OutputTokens: 15,
				CostUSD:      0.002,
			}
		},
	}

	mgr, err := New(cfg, ds, mp)
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	defer mgr.Close()

	spy := &spyTracker{}
	mgr.SetTracker(spy)

	// 1. Standard interactive session + chat turn must NOT create any Task row.
	parent, err := mgr.CreateSession(CreateSessionReq{
		ID:            "lead-agent",
		Title:         "Lead",
		Kind:          store.KindStandard,
		Cwd:           tmp,
		InitialPrompt: "hello lead",
	}, false)
	if err != nil {
		t.Fatalf("CreateSession(parent): %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		row, rerr := ds.GetSessionIndex(parent.ID)
		if rerr == nil && row.TotalRuns >= 1 && row.ActiveStatus == "idle" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	parentTasks, err := mgr.ListTasks(store.TaskFilter{AgentID: parent.ID})
	if err != nil {
		t.Fatalf("ListTasks(parent): %v", err)
	}
	if len(parentTasks) != 0 {
		t.Fatalf("expected 0 tasks for standard chat turns, got %d: %+v", len(parentTasks), parentTasks)
	}

	// 2. Spawned worker session MUST create a single founding Task and close it when finished.
	child, err := mgr.CreateSession(CreateSessionReq{
		ID:              "child-worker",
		Title:           "Worker",
		Kind:            store.KindWorker,
		ParentSessionID: parent.ID,
		Cwd:             tmp,
		InitialPrompt:   "run audit",
	}, false)
	if err != nil {
		t.Fatalf("CreateSession(child): %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tasks, _ := mgr.ListTasks(store.TaskFilter{AgentID: child.ID})
		if len(tasks) == 1 && tasks[0].Status == store.TaskStatusCompleted {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	tree, err := mgr.GetAgentTree(parent.ID, 5)
	if err != nil {
		t.Fatalf("GetAgentTree: %v", err)
	}
	if len(tree.Children) != 1 || tree.Children[0].Agent.ID != child.ID {
		t.Fatalf("expected child %q under parent, got %+v", child.ID, tree.Children)
	}

	tasks, err := mgr.ListTasks(store.TaskFilter{AgentID: child.ID})
	if err != nil || len(tasks) != 1 || tasks[0].Status != store.TaskStatusCompleted {
		t.Fatalf("expected 1 completed founding task, got %+v err=%v", tasks, err)
	}
	if tasks[0].Prompt != "run audit" {
		t.Fatalf("expected founding task prompt from spawn brief, got %q", tasks[0].Prompt)
	}

	// Verify C6 trajectory_events in child's session.db contain agent.spawned and task.completed.
	st, err := store.OpenSessionStore(cfg.SessionDBPath(child.ID))
	if err != nil {
		t.Fatalf("OpenSessionStore(child): %v", err)
	}
	evs, err := st.ListTrajectoryEvents(string(store.LayerLifecycle), 0, 50)
	_ = st.Close()
	if err != nil {
		t.Fatalf("ListTrajectoryEvents: %v", err)
	}
	hasSpawned, hasCompleted := false, false
	for _, ev := range evs {
		if ev.SchemaVersion != store.TrajectorySchemaVersion {
			t.Fatalf("unexpected schema_version=%q", ev.SchemaVersion)
		}
		if ev.Type == "agent.spawned" {
			hasSpawned = true
		}
		if ev.Type == "task.completed" && ev.TaskID == tasks[0].ID {
			hasCompleted = true
		}
	}
	if !hasSpawned || !hasCompleted {
		t.Fatalf("missing lifecycle events (spawned=%v completed=%v): %+v", hasSpawned, hasCompleted, evs)
	}

	// Verify TrackerLink received domain events without spending tokens.
	gotTracked := spy.snapshot()
	trackedSpawned, trackedCompleted := false, false
	for _, ev := range gotTracked {
		if ev.AgentID == child.ID && ev.Type == "agent.spawned" {
			trackedSpawned = true
		}
		if ev.AgentID == child.ID && ev.Type == "task.completed" && ev.TaskID == tasks[0].ID {
			trackedCompleted = true
		}
	}
	if !trackedSpawned || !trackedCompleted {
		t.Fatalf("spy TrackerLink missing events (spawned=%v completed=%v): %+v", trackedSpawned, trackedCompleted, gotTracked)
	}

	// Tag & external link writes via Manager.
	if err := mgr.AddAgentTag(child.ID, "security/audit", ""); err != nil {
		t.Fatalf("AddAgentTag: %v", err)
	}
	lnk, err := mgr.AddExternalLink(store.ExternalLink{
		AgentID:    child.ID,
		Provider:   "github",
		EntityType: "issue",
		ExternalID: "org/repo#99",
		Relation:   "tracks",
	})
	if err != nil || lnk.ID == "" {
		t.Fatalf("AddExternalLink: %+v err=%v", lnk, err)
	}

	// Archive child -> agent becomes retired in store.
	if err := mgr.ArchiveSession(child.ID); err != nil {
		t.Fatalf("ArchiveSession(child): %v", err)
	}
	detail, err := mgr.GetAgentDetail(child.ID)
	if err != nil {
		t.Fatalf("GetAgentDetail(child): %v", err)
	}
	if detail.Agent.State != store.AgentStateRetired {
		t.Fatalf("expected archived child state=retired, got %q", detail.Agent.State)
	}
	if len(detail.Tags) != 1 || len(detail.ExternalLinks) != 1 {
		t.Fatalf("expected tag & link preserved after retire: tags=%+v links=%+v", detail.Tags, detail.ExternalLinks)
	}
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -v ./internal/tracker/... ./internal/sessionmanager -run TestSessionLifecycleSyncsRegistryFoundingTasksAndTrackerLink`
Expected: FAIL (`internal/tracker` package missing, `SetTracker` / registry pass-through methods undefined).

- [ ] **Step 3: Create `internal/tracker/tracker.go`**

```go
package tracker

import (
	"context"
	"fmt"
	"strings"

	"github.com/tchoi2/yoke/internal/store"
)

// DomainEvent carries a Layer B lifecycle event across the one-way TrackerLink seam.
type DomainEvent struct {
	Type          string               `json:"type"`
	AgentID       string               `json:"agent_id"`
	TaskID        string               `json:"task_id,omitempty"`
	SessionID     string               `json:"session_id,omitempty"`
	Outcome       string               `json:"outcome,omitempty"`
	Report        string               `json:"report,omitempty"`
	ExternalLinks []store.ExternalLink `json:"external_links,omitempty"`
}

// TrackerLink is the pluggable zero-token Layer A connector interface.
// The control plane invokes OnEvent from domain events via plain API calls;
// agents hold no ticket-editing tools by default.
type TrackerLink interface {
	Name() string
	OnEvent(ctx context.Context, ev DomainEvent) error
}

// Noop is the default TrackerLink ("none") used when no external tracker is configured.
type Noop struct{}

func (Noop) Name() string { return "none" }

func (Noop) OnEvent(context.Context, DomainEvent) error { return nil }

// New constructs a TrackerLink connector by name. M1b ships only the "none" default.
func New(kind string) (TrackerLink, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", "none":
		return Noop{}, nil
	default:
		return nil, fmt.Errorf("unsupported tracker connector %q (only \"none\" is supported in M1b)", kind)
	}
}
```

- [ ] **Step 4: Wire `TrackerLink`, worker-only founding `Task` sync, C6 trajectory emission, and manager methods in `internal/sessionmanager/manager.go`**

Make the following updates in `internal/sessionmanager/manager.go`:

1. Add `"encoding/json"` and `"github.com/tchoi2/yoke/internal/tracker"` to imports.
2. Add `tracker tracker.TrackerLink` to `Manager`, initialize it to `tracker.Noop{}` in `New(...)`, and expose `SetTracker(t tracker.TrackerLink)` (guarding `t == nil` by resetting to `tracker.Noop{}`).
3. In `syncActorIndex(act *sessionActor)`: after `_ = m.daemon.UpsertSessionIndex(row)`, also call `_ = m.daemon.SyncSessionState(row)`.
4. In `CreateSession`: right after `act := m.registerActor(meta, st)`, create a founding `store.Task` **only when `meta.Kind == store.KindWorker`** (never for `KindStandard`, `KindBot`, or `KindHeartbeat`), persist via `m.daemon.SyncSessionCreated(initRow, foundingTask)`, emit `agent.spawned` to `st.AppendTrajectoryEvent(...)`, and dispatch `agent.spawned` to `m.tracker.OnEvent(...)`:
```go
	var foundingTask *store.Task
	if meta.Kind == store.KindWorker {
		brief := strings.TrimSpace(req.InitialPrompt)
		if brief == "" {
			brief = meta.Title
		}
		foundingTask = &store.Task{
			ID:          "tsk_" + strings.ReplaceAll(uuid.NewString()[:8], "-", ""),
			AgentID:     meta.ID,
			SessionID:   meta.ID,
			RequesterID: meta.ParentSessionID,
			Prompt:      brief,
			Status:      store.TaskStatusQueued,
		}
	}

	initRow := m.syncActorIndex(act)
	_ = m.daemon.SyncSessionCreated(initRow, foundingTask)

	foundingTaskID := ""
	if foundingTask != nil {
		foundingTaskID = foundingTask.ID
	}
	spawnPayload, _ := json.Marshal(map[string]any{
		"kind":              string(meta.Kind),
		"parent_session_id": meta.ParentSessionID,
		"founding_task_id":  foundingTaskID,
		"cwd":               meta.Cwd,
		"worktree_branch":   meta.WorktreeBranch,
	})
	_, _ = st.AppendTrajectoryEvent(store.TrajectoryEvent{
		Layer:       store.LayerLifecycle,
		Type:        "agent.spawned",
		AgentID:     meta.ID,
		TaskID:      foundingTaskID,
		SessionID:   meta.ID,
		Harness:     "yoke",
		Trusted:     true,
		PayloadJSON: string(spawnPayload),
	})
	_ = m.emitTrackerEvent(tracker.DomainEvent{
		Type:      "agent.spawned",
		AgentID:   meta.ID,
		TaskID:    foundingTaskID,
		SessionID: meta.ID,
	})
```
5. In `runActorLoop`: look up whether this agent has an open `FoundingTaskID` (only true for worker sessions — standard chat sessions have `FoundingTaskID == ""` and create **zero** `Task` rows!). If an open founding task exists, mark it `running` before `RunRootTurn`, close it as `completed` or `failed` with a bounded report afterward, emit `task.completed` or `task.failed` to `act.store.AppendTrajectoryEvent(...)`, and dispatch the domain event to `m.emitTrackerEvent(...)`:
```go
				var activeFoundingTask *store.Task
				if agt, aerr := m.daemon.GetAgent(act.meta.ID); aerr == nil && agt.FoundingTaskID != "" {
					if ft, terr := m.daemon.GetTask(agt.FoundingTaskID); terr == nil && (ft.Status == store.TaskStatusQueued || ft.Status == store.TaskStatusRunning) {
						ft.Status = store.TaskStatusRunning
						ft.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
						_ = m.daemon.UpsertTask(ft)
						activeFoundingTask = &ft
					}
				}

				outcome, err := act.eng.RunRootTurn(runCtx, engine.TurnParams{})
				cancelRun()

				if activeFoundingTask != nil {
					completedAt := time.Now().UTC().Format(time.RFC3339Nano)
					evType := "task.completed"
					activeFoundingTask.Status = store.TaskStatusCompleted
					activeFoundingTask.Outcome = "completed"
					activeFoundingTask.Report = FormatBoundedNotice("", act.meta.ID, outcome.FinalText)
					if err != nil {
						evType = "task.failed"
						activeFoundingTask.Status = store.TaskStatusFailed
						activeFoundingTask.Outcome = "failed"
						activeFoundingTask.Report = FormatBoundedNotice("", act.meta.ID, fmt.Sprintf("Error: %v\n%s", err, outcome.FinalText))
					}
					activeFoundingTask.UpdatedAt = completedAt
					activeFoundingTask.CompletedAt = completedAt
					_ = m.daemon.UpsertTask(*activeFoundingTask)

					donePayload, _ := json.Marshal(map[string]any{
						"run_id":        outcome.RunID,
						"outcome":       activeFoundingTask.Outcome,
						"input_tokens":  outcome.InputTokens,
						"cached_tokens": outcome.CachedTokens,
						"output_tokens": outcome.OutputTokens,
						"cost_usd":      outcome.CostUSD,
					})
					_, _ = act.store.AppendTrajectoryEvent(store.TrajectoryEvent{
						Layer:       store.LayerLifecycle,
						Type:        evType,
						AgentID:     act.meta.ID,
						TaskID:      activeFoundingTask.ID,
						SessionID:   act.meta.ID,
						Harness:     "yoke",
						Trusted:     true,
						PayloadJSON: string(donePayload),
					})
					_ = m.emitTrackerEvent(tracker.DomainEvent{
						Type:      evType,
						AgentID:   act.meta.ID,
						TaskID:    activeFoundingTask.ID,
						SessionID: act.meta.ID,
						Outcome:   activeFoundingTask.Outcome,
						Report:    activeFoundingTask.Report,
					})
				}
```
6. In `ArchiveSession`: replace `return m.daemon.SetSessionArchived(sessionID, true)` (both branches) with `return m.daemon.SyncSessionArchived(sessionID)`.
7. Add `SetTracker`, `emitTrackerEvent`, and the registry query/write pass-through methods at the end of `internal/sessionmanager/manager.go`:
```go
func (m *Manager) SetTracker(t tracker.TrackerLink) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t == nil {
		m.tracker = tracker.Noop{}
		return
	}
	m.tracker = t
}

func (m *Manager) emitTrackerEvent(ev tracker.DomainEvent) error {
	m.mu.Lock()
	tr := m.tracker
	m.mu.Unlock()
	if tr == nil {
		return nil
	}
	if detail, err := m.daemon.GetAgentDetail(ev.AgentID); err == nil {
		ev.ExternalLinks = detail.ExternalLinks
	}
	return tr.OnEvent(m.ctx, ev)
}

func (m *Manager) ListAgents(f store.AgentFilter) ([]store.Agent, error) {
	return m.daemon.ListAgents(f)
}

func (m *Manager) GetAgentDetail(id string) (store.AgentDetail, error) {
	return m.daemon.GetAgentDetail(id)
}

func (m *Manager) GetAgentTree(rootID string, depth int) (*store.AgentTreeNode, error) {
	return m.daemon.GetAgentTree(rootID, depth)
}

func (m *Manager) ListTasks(f store.TaskFilter) ([]store.Task, error) {
	return m.daemon.ListTasks(f)
}

func (m *Manager) ResolveRef(ref string) (store.ResolvedRef, error) {
	return m.daemon.ResolveRef(ref)
}

func (m *Manager) AddAgentTag(agentID, tagName, contextMD string) error {
	return m.daemon.AddAgentTag(agentID, tagName, contextMD)
}

func (m *Manager) RemoveAgentTag(agentID, tagName string) error {
	return m.daemon.RemoveAgentTag(agentID, tagName)
}

func (m *Manager) AddExternalLink(l store.ExternalLink) (store.ExternalLink, error) {
	return m.daemon.AddExternalLink(l)
}

func (m *Manager) RemoveExternalLink(linkID string) error {
	return m.daemon.RemoveExternalLink(linkID)
}
```

- [ ] **Step 5: Run tests to verify pass**

Run: `go test -v ./internal/tracker/... ./internal/sessionmanager/...`
Expected: All `tracker` and `sessionmanager` tests PASS.

- [ ] **Step 6: Commit**

```bash
git add internal/tracker/tracker.go internal/tracker/tracker_test.go internal/sessionmanager/manager.go internal/sessionmanager/registry_sync_test.go
git commit -m "feat(sessionmanager): add TrackerLink none seam, worker founding tasks, and C6 trajectory hooks"
```

---

### Task 6: C5 Read & Metadata HTTP API + Remote Client Methods

**Files:**
- Modify: `internal/api/api.go`
- Test: `internal/api/agents_api_test.go`

**Interfaces:**
- Consumes: `(*sessionmanager.Manager)` (backed by `store.Store`), `store.ErrNotFound`, `store.ErrAmbiguousRef`, `store` registry types
- Produces:
  - HTTP routes: `GET /v1/agents`, `GET /v1/agents/{id}`, `GET /v1/agents/{id}/tree`, `GET /v1/tasks`, `GET /v1/resolve/{ref...}`, `POST /v1/agents/{id}/tags`, `DELETE /v1/agents/{id}/tags/{tag...}`, `POST /v1/agents/{id}/links`, `DELETE /v1/agents/{id}/links/{linkID}`
  - Client methods: `(*Client).ListAgents`, `GetAgent`, `GetAgentTree`, `ListTasks`, `ResolveRef`, `AddAgentTag`, `RemoveAgentTag`, `AddExternalLink`, `RemoveExternalLink`

- [ ] **Step 1: Write failing HTTP + Client tests covering all C5 read endpoints, slash-path tags, error codes, and tag/link writes**

Create `internal/api/agents_api_test.go`:

```go
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func newTestAgentsServer(t *testing.T) (*httptest.Server, *Client, *sessionmanager.Manager) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatalf("Manager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	srv := NewServer(mgr, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	cli := NewRemoteClient(ts.URL, "")
	return ts, cli, mgr
}

func TestC5ReadAndMetadataEndpoints(t *testing.T) {
	ts, cli, mgr := newTestAgentsServer(t)
	ctx := context.Background()
	cwd := t.TempDir()

	p, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "coord",
		Title: "Coordinator",
		Kind:  store.KindStandard,
		Cwd:   cwd,
	}, false)
	if err != nil {
		t.Fatalf("create parent: %v", err)
	}
	c, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:              "worker-a",
		Title:           "Worker A",
		Kind:            store.KindWorker,
		ParentSessionID: p.ID,
		Cwd:             cwd,
	}, false)
	if err != nil {
		t.Fatalf("create child: %v", err)
	}

	if err := cli.AddAgentTag(ctx, c.ID, "platform/networking", "Net context"); err != nil {
		t.Fatalf("AddAgentTag: %v", err)
	}
	tagged, err := cli.ListAgents(ctx, store.AgentFilter{Tag: "platform/networking"})
	if err != nil || len(tagged) != 1 || tagged[0].ID != c.ID {
		t.Fatalf("ListAgents(tag): got=%+v err=%v", tagged, err)
	}

	lnk, err := cli.AddExternalLink(ctx, c.ID, store.ExternalLink{
		Provider:   "github",
		EntityType: "pr",
		ExternalID: "org/repo#12",
		URL:        "https://github.com/org/repo/pull/12",
		Relation:   "implements",
	})
	if err != nil || lnk.ID == "" {
		t.Fatalf("AddExternalLink: %+v err=%v", lnk, err)
	}

	detail, err := cli.GetAgent(ctx, c.ID)
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if detail.Agent.ID != c.ID || len(detail.Tags) != 1 || len(detail.ExternalLinks) != 1 {
		t.Fatalf("unexpected AgentDetail: %+v", detail)
	}

	tree, err := cli.GetAgentTree(ctx, p.ID, 2)
	if err != nil {
		t.Fatalf("GetAgentTree: %v", err)
	}
	if tree.Agent.ID != p.ID || len(tree.Children) != 1 || tree.Children[0].Agent.ID != c.ID {
		t.Fatalf("unexpected tree: %+v", tree)
	}

	// Worker child has 1 founding task; standard parent has 0 tasks.
	childTasks, err := cli.ListTasks(ctx, store.TaskFilter{AgentID: c.ID})
	if err != nil || len(childTasks) != 1 {
		t.Fatalf("ListTasks(child): got=%+v err=%v", childTasks, err)
	}
	parentTasks, err := cli.ListTasks(ctx, store.TaskFilter{AgentID: p.ID})
	if err != nil || len(parentTasks) != 0 {
		t.Fatalf("ListTasks(parent): expected 0, got=%+v err=%v", parentTasks, err)
	}

	resTag, err := cli.ResolveRef(ctx, "tag:platform/networking")
	if err != nil || resTag.Kind != "tag" || resTag.ID != "platform/networking" {
		t.Fatalf("ResolveRef(tag:platform/networking): %+v err=%v", resTag, err)
	}
	resAgent, err := cli.ResolveRef(ctx, "agent:coord")
	if err != nil || resAgent.Kind != "agent" || resAgent.ID != "coord" {
		t.Fatalf("ResolveRef(agent:coord): %+v err=%v", resAgent, err)
	}

	resp, err := http.Get(ts.URL + "/v1/resolve/spec:reviewer@abc")
	if err != nil {
		t.Fatalf("GET spec stub: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("spec resolve status=%d, want 404", resp.StatusCode)
	}

	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "coord-dup",
		Title: "Coordinator",
		Kind:  store.KindStandard,
		Cwd:   cwd,
	}, false); err != nil {
		t.Fatalf("create dup: %v", err)
	}
	resp2, err := http.Get(ts.URL + "/v1/resolve/Coordinator")
	if err != nil {
		t.Fatalf("GET ambiguous: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("ambiguous resolve status=%d, want 409", resp2.StatusCode)
	}

	if err := cli.RemoveAgentTag(ctx, c.ID, "platform/networking"); err != nil {
		t.Fatalf("RemoveAgentTag: %v", err)
	}
	if err := cli.RemoveExternalLink(ctx, c.ID, lnk.ID); err != nil {
		t.Fatalf("RemoveExternalLink: %v", err)
	}
	detail2, err := cli.GetAgent(ctx, c.ID)
	if err != nil {
		t.Fatalf("GetAgent after deletes: %v", err)
	}
	if len(detail2.Tags) != 0 || len(detail2.ExternalLinks) != 0 {
		t.Fatalf("expected 0 tags & links after delete, got %+v", detail2)
	}
	if !strings.HasPrefix(cli.Target(), "http://") {
		t.Fatalf("unexpected target %q", cli.Target())
	}
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `go test -v ./internal/api -run TestC5ReadAndMetadataEndpoints`
Expected: FAIL to compile (`cli.AddAgentTag`, `cli.ListAgents`, `cli.GetAgentTree`, `cli.ResolveRef`, etc. undefined).

- [ ] **Step 3: Implement C5 HTTP handlers and `api.Client` methods in `internal/api/api.go`**

1. Import `"errors"` in `internal/api/api.go`.
2. Register the 9 routes inside `(*Server).Handler()`:
```go
	mux.HandleFunc("GET /v1/agents", s.handleListAgents)
	mux.HandleFunc("GET /v1/agents/{id}", s.handleGetAgent)
	mux.HandleFunc("GET /v1/agents/{id}/tree", s.handleGetAgentTree)
	mux.HandleFunc("POST /v1/agents/{id}/tags", s.handleAddAgentTag)
	mux.HandleFunc("DELETE /v1/agents/{id}/tags/{tag...}", s.handleRemoveAgentTag)
	mux.HandleFunc("POST /v1/agents/{id}/links", s.handleAddExternalLink)
	mux.HandleFunc("DELETE /v1/agents/{id}/links/{linkID}", s.handleRemoveExternalLink)
	mux.HandleFunc("GET /v1/tasks", s.handleListTasks)
	mux.HandleFunc("GET /v1/resolve/{ref...}", s.handleResolveRef)
```

3. Add `writeStoreErr` and the handlers in `internal/api/api.go`:
```go
func writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, err)
	case errors.Is(err, store.ErrAmbiguousRef):
		writeErr(w, http.StatusConflict, err)
	default:
		writeErr(w, http.StatusBadRequest, err)
	}
}

type AddTagRequest struct {
	Tag       string `json:"tag"`
	ContextMD string `json:"context_md,omitempty"`
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	includeRetired := q.Get("include_retired") == "1" || q.Get("include_retired") == "true" || q.Get("all") == "1"
	agents, err := s.mgr.ListAgents(store.AgentFilter{
		State:          q.Get("state"),
		Tag:            q.Get("tag"),
		IncludeRetired: includeRetired,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, agents)
}

func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	detail, err := s.mgr.GetAgentDetail(r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleGetAgentTree(w http.ResponseWriter, r *http.Request) {
	depth := 10
	if raw := r.URL.Query().Get("depth"); raw != "" {
		if d, err := strconv.Atoi(raw); err == nil && d > 0 {
			depth = d
		}
	}
	tree, err := s.mgr.GetAgentTree(r.PathValue("id"), depth)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tree)
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	tasks, err := s.mgr.ListTasks(store.TaskFilter{
		AgentID: q.Get("agent_id"),
		Status:  q.Get("status"),
		Limit:   limit,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, tasks)
}

func (s *Server) handleResolveRef(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("ref")
	res, err := s.mgr.ResolveRef(ref)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAddAgentTag(w http.ResponseWriter, r *http.Request) {
	var req AddTagRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.mgr.AddAgentTag(r.PathValue("id"), req.Tag, req.ContextMD); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleRemoveAgentTag(w http.ResponseWriter, r *http.Request) {
	if err := s.mgr.RemoveAgentTag(r.PathValue("id"), r.PathValue("tag")); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAddExternalLink(w http.ResponseWriter, r *http.Request) {
	var req store.ExternalLink
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	req.AgentID = r.PathValue("id")
	created, err := s.mgr.AddExternalLink(req)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleRemoveExternalLink(w http.ResponseWriter, r *http.Request) {
	if err := s.mgr.RemoveExternalLink(r.PathValue("linkID")); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
```

4. Add path-segment helper and `Client` methods at the bottom of `internal/api/api.go`:
```go
func escapePathSegments(s string) string {
	parts := strings.Split(s, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func (c *Client) ListAgents(ctx context.Context, f store.AgentFilter) ([]store.Agent, error) {
	params := url.Values{}
	if f.State != "" {
		params.Set("state", f.State)
	}
	if f.Tag != "" {
		params.Set("tag", f.Tag)
	}
	if f.IncludeRetired {
		params.Set("include_retired", "1")
	}
	path := "/v1/agents"
	if enc := params.Encode(); enc != "" {
		path += "?" + enc
	}
	var out []store.Agent
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) GetAgent(ctx context.Context, id string) (store.AgentDetail, error) {
	var out store.AgentDetail
	err := c.doJSON(ctx, http.MethodGet, "/v1/agents/"+url.PathEscape(id), nil, &out)
	return out, err
}

func (c *Client) GetAgentTree(ctx context.Context, id string, depth int) (*store.AgentTreeNode, error) {
	path := fmt.Sprintf("/v1/agents/%s/tree", url.PathEscape(id))
	if depth > 0 {
		path += fmt.Sprintf("?depth=%d", depth)
	}
	var out store.AgentTreeNode
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ListTasks(ctx context.Context, f store.TaskFilter) ([]store.Task, error) {
	params := url.Values{}
	if f.AgentID != "" {
		params.Set("agent_id", f.AgentID)
	}
	if f.Status != "" {
		params.Set("status", f.Status)
	}
	if f.Limit > 0 {
		params.Set("limit", strconv.Itoa(f.Limit))
	}
	path := "/v1/tasks"
	if enc := params.Encode(); enc != "" {
		path += "?" + enc
	}
	var out []store.Task
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) ResolveRef(ctx context.Context, ref string) (store.ResolvedRef, error) {
	var out store.ResolvedRef
	err := c.doJSON(ctx, http.MethodGet, "/v1/resolve/"+escapePathSegments(ref), nil, &out)
	return out, err
}

func (c *Client) AddAgentTag(ctx context.Context, agentID, tag, contextMD string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/tags", AddTagRequest{
		Tag:       tag,
		ContextMD: contextMD,
	}, nil)
}

func (c *Client) RemoveAgentTag(ctx context.Context, agentID, tag string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/agents/"+url.PathEscape(agentID)+"/tags/"+escapePathSegments(tag), nil, nil)
}

func (c *Client) AddExternalLink(ctx context.Context, agentID string, link store.ExternalLink) (store.ExternalLink, error) {
	var out store.ExternalLink
	err := c.doJSON(ctx, http.MethodPost, "/v1/agents/"+url.PathEscape(agentID)+"/links", link, &out)
	return out, err
}

func (c *Client) RemoveExternalLink(ctx context.Context, agentID, linkID string) error {
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/v1/agents/%s/links/%s", url.PathEscape(agentID), url.PathEscape(linkID)), nil, nil)
}
```

- [ ] **Step 4: Run tests to verify pass**

Run: `go test -v ./internal/api/...`
Expected: All `api` tests PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/api/api.go internal/api/agents_api_test.go
git commit -m "feat(api): expose C5 read endpoints, wildcard resolver, and tag/link routes"
```

---

### Task 7: `yoke agents ls|tree|inspect` CLI (+ Tag/Link Subcommands) & Final Verification

**Files:**
- Create: `cmd/yoke/agents.go`
- Modify: `cmd/yoke/main.go`
- Test: `cmd/yoke/agents_test.go`

**Interfaces:**
- Consumes: `newClient(ctx, cfg)`, `(*api.Client).ListAgents`, `GetAgent`, `GetAgentTree`, `ResolveRef`, `AddAgentTag`, `RemoveAgentTag`, `AddExternalLink`, `RemoveExternalLink`
- Produces: `yoke agents [ls|list|tree|inspect|tag|link]` CLI commands honoring `--server` and `YOKE_SERVER`

- [ ] **Step 1: Write failing tests for table/tree rendering and `cmdAgents` subcommands**

Create `cmd/yoke/agents_test.go`:

```go
package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/store"
)

func TestWriteAgentsTableAndTreeRendering(t *testing.T) {
	var buf bytes.Buffer
	writeAgentsTable(&buf, []store.Agent{
		{ID: "lead-1", Kind: "standard", State: store.AgentStateActive, Harness: "yoke", TotalCostUSD: 0.125, Name: "Lead"},
		{ID: "worker-1", Kind: "worker", State: store.AgentStateIdle, Harness: "yoke", TotalCostUSD: 0.01, Name: "Auth Fix"},
	})
	out := buf.String()
	if !strings.Contains(out, "lead-1") || !strings.Contains(out, "worker-1") || !strings.Contains(out, "$0.1250") {
		t.Fatalf("unexpected table output:\n%s", out)
	}

	tree := &store.AgentTreeNode{
		Agent: store.Agent{ID: "lead-1", Name: "Lead", State: store.AgentStateActive},
		Tags:  []string{"platform/core"},
		Depth: 0,
		Children: []*store.AgentTreeNode{
			{Agent: store.Agent{ID: "worker-1", Name: "Worker 1", State: store.AgentStateIdle}, Depth: 1},
			{Agent: store.Agent{ID: "worker-2", Name: "Worker 2", State: store.AgentStateRetired}, Depth: 1},
		},
	}
	buf.Reset()
	writeAgentTree(&buf, tree, "", true, true)
	treeOut := buf.String()
	if !strings.Contains(treeOut, "lead-1 [active]") ||
		!strings.Contains(treeOut, "├── worker-1 [idle]") ||
		!strings.Contains(treeOut, "└── worker-2 [retired]") ||
		!strings.Contains(treeOut, "#platform/core") {
		t.Fatalf("unexpected tree output:\n%s", treeOut)
	}
}

func TestCmdAgentsDispatchesAgainstRemoteServer(t *testing.T) {
	var seen []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents":
			_ = json.NewEncoder(w).Encode([]store.Agent{
				{ID: "lead-1", Name: "Lead", Kind: "standard", Harness: "yoke", State: store.AgentStateIdle},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/lead-1/tree":
			_ = json.NewEncoder(w).Encode(store.AgentTreeNode{
				Agent: store.Agent{ID: "lead-1", Name: "Lead", State: store.AgentStateIdle},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/resolve/agent:lead-1":
			_ = json.NewEncoder(w).Encode(store.ResolvedRef{
				Ref: "agent:lead-1", Kind: "agent", ID: "lead-1", Canonical: "agent:lead-1",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/lead-1":
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "lead-1", Name: "Lead", State: store.AgentStateIdle, Harness: "yoke"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/lead-1/tags":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/agents/lead-1/tags/team/core":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		default:
			http.Error(w, "unexpected route "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer ts.Close()

	t.Setenv("YOKE_HOME", t.TempDir())
	t.Setenv("YOKE_SERVER", ts.URL)

	for _, argv := range [][]string{
		{"agents", "ls"},
		{"agents", "tree", "lead-1", "--depth", "3"},
		{"agents", "inspect", "agent:lead-1"},
		{"agents", "tag", "add", "lead-1", "team/core"},
		{"agents", "tag", "rm", "lead-1", "team/core"},
	} {
		if err := run(argv); err != nil {
			t.Fatalf("run(%v) failed: %v", argv, err)
		}
	}
	if len(seen) < 6 {
		t.Fatalf("expected >= 6 API calls, saw %v", seen)
	}
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test -v ./cmd/yoke -run 'Test(WriteAgentsTable|CmdAgents)'`
Expected: FAIL to compile (`writeAgentsTable`, `writeAgentTree` undefined).

- [ ] **Step 3: Create `cmd/yoke/agents.go` and wire dispatch in `cmd/yoke/main.go`**

Create `cmd/yoke/agents.go`:

```go
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/store"
)

func writeAgentsTable(w io.Writer, agents []store.Agent) {
	fmt.Fprintf(w, "%-22s %-10s %-10s %-8s %-10s %s\n", "ID", "KIND", "STATE", "HARNESS", "COST", "NAME")
	for _, a := range agents {
		fmt.Fprintf(w, "%-22s %-10s %-10s %-8s $%-9.4f %s\n", a.ID, a.Kind, a.State, a.Harness, a.TotalCostUSD, a.Name)
	}
}

func writeAgentTree(w io.Writer, node *store.AgentTreeNode, prefix string, isLast bool, isRoot bool) {
	if node == nil {
		return
	}
	connector := ""
	nextPrefix := prefix
	if !isRoot {
		if isLast {
			connector = "└── "
			nextPrefix += "    "
		} else {
			connector = "├── "
			nextPrefix += "│   "
		}
	}
	label := fmt.Sprintf("%s [%s]", node.Agent.ID, node.Agent.State)
	if node.Agent.Name != "" && node.Agent.Name != node.Agent.ID {
		label += " " + node.Agent.Name
	}
	if len(node.Tags) > 0 {
		tags := make([]string, len(node.Tags))
		for i, tg := range node.Tags {
			tags[i] = "#" + tg
		}
		label += " (" + strings.Join(tags, " ") + ")"
	}
	fmt.Fprintf(w, "%s%s%s\n", prefix, connector, label)
	for i, child := range node.Children {
		writeAgentTree(w, child, nextPrefix, i == len(node.Children)-1, false)
	}
}

func writeAgentInspect(w io.Writer, d store.AgentDetail) {
	fmt.Fprintf(w, "Agent:   %s (%s)\n", d.Agent.ID, d.Agent.Name)
	fmt.Fprintf(w, "State:   %s  Kind: %s  Harness: %s  Cost: $%.4f\n", d.Agent.State, d.Agent.Kind, d.Agent.Harness, d.Agent.TotalCostUSD)
	if d.Agent.ActiveSessionID != "" {
		fmt.Fprintf(w, "Session: %s\n", d.Agent.ActiveSessionID)
	}
	if d.Mount != nil {
		fmt.Fprintf(w, "Mount:   ws=%s env=%s isolation=%s mode=%s\n", d.Mount.WorkspaceID, d.Mount.EnvironmentID, d.Mount.IsolationLevel, d.Mount.AccessMode)
	}
	if len(d.Tags) > 0 {
		names := make([]string, len(d.Tags))
		for i, tg := range d.Tags {
			names[i] = tg.Name
		}
		fmt.Fprintf(w, "Tags:    %s\n", strings.Join(names, ", "))
	}
	if len(d.Edges) > 0 {
		fmt.Fprintln(w, "Edges:")
		for _, e := range d.Edges {
			fmt.Fprintf(w, "  %s --[%s]--> %s\n", e.FromAgentID, e.EdgeType, e.ToAgentID)
		}
	}
	if len(d.ExternalLinks) > 0 {
		fmt.Fprintln(w, "Links:")
		for _, l := range d.ExternalLinks {
			fmt.Fprintf(w, "  [%s] %s/%s %s (%s) %s\n", l.ID, l.Provider, l.EntityType, l.ExternalID, l.Relation, l.URL)
		}
	}
	if len(d.Tasks) > 0 {
		fmt.Fprintf(w, "Recent Tasks (%d):\n", len(d.Tasks))
		for _, t := range d.Tasks {
			fmt.Fprintf(w, "  %s [%s] %s\n", t.ID, t.Status, t.CreatedAt)
		}
	}
}

func cmdAgents(args []string) error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	ctx := context.Background()
	cli, err := newClient(ctx, cfg)
	if err != nil {
		return err
	}

	if len(args) == 0 || args[0] == "ls" || args[0] == "list" {
		fs := flag.NewFlagSet("agents ls", flag.ContinueOnError)
		all := fs.Bool("all", false, "Include retired agents")
		state := fs.String("state", "", "Filter by state (idle|active|paused|retired)")
		tag := fs.String("tag", "", "Filter by tag name")
		asJSON := fs.Bool("json", false, "Output JSON")
		if len(args) > 0 {
			if err := fs.Parse(args[1:]); err != nil {
				return err
			}
		}
		agents, err := cli.ListAgents(ctx, store.AgentFilter{
			State:          *state,
			Tag:            *tag,
			IncludeRetired: *all,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(agents, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentsTable(os.Stdout, agents)
		return nil
	}

	switch args[0] {
	case "tree":
		fs := flag.NewFlagSet("agents tree", flag.ContinueOnError)
		depth := fs.Int("depth", 10, "Maximum tree depth")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: yoke agents tree <agent-id> [--depth N] [--json]")
		}
		tree, err := cli.GetAgentTree(ctx, fs.Arg(0), *depth)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(tree, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentTree(os.Stdout, tree, "", true, true)
		return nil

	case "inspect":
		fs := flag.NewFlagSet("agents inspect", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: yoke agents inspect <id|ref> [--json]")
		}
		target := fs.Arg(0)
		agentID := target
		if strings.Contains(target, ":") {
			res, err := cli.ResolveRef(ctx, target)
			if err != nil {
				return err
			}
			switch res.Kind {
			case "agent", "session":
				agentID = res.ID
			default:
				if *asJSON {
					b, _ := json.MarshalIndent(res, "", "  ")
					fmt.Println(string(b))
					return nil
				}
				fmt.Printf("Resolved %s -> %s (%s)\n", res.Ref, res.Canonical, res.Kind)
				return nil
			}
		}
		detail, err := cli.GetAgent(ctx, agentID)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(detail, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		writeAgentInspect(os.Stdout, detail)
		return nil

	case "tag":
		if len(args) < 4 {
			return fmt.Errorf("usage: yoke agents tag <add|rm> <agent-id> <tag> [--context TEXT]")
		}
		sub, agentID, tagName := args[1], args[2], args[3]
		switch sub {
		case "add":
			fs := flag.NewFlagSet("agents tag add", flag.ContinueOnError)
			ctxMD := fs.String("context", "", "Optional shared tag context markdown")
			if err := fs.Parse(args[4:]); err != nil {
				return err
			}
			return cli.AddAgentTag(ctx, agentID, tagName, *ctxMD)
		case "rm", "remove", "delete":
			return cli.RemoveAgentTag(ctx, agentID, tagName)
		default:
			return fmt.Errorf("unknown tag action %q (expected add|rm)", sub)
		}

	case "link":
		if len(args) < 3 {
			return fmt.Errorf("usage: yoke agents link <add|rm> <agent-id> ...")
		}
		sub, agentID := args[1], args[2]
		switch sub {
		case "add":
			fs := flag.NewFlagSet("agents link add", flag.ContinueOnError)
			prov := fs.String("provider", "", "External tracker provider (e.g. github)")
			etype := fs.String("type", "", "Entity type (e.g. pr, issue)")
			extID := fs.String("external-id", "", "Opaque external identifier")
			rawURL := fs.String("url", "", "Optional link URL")
			rel := fs.String("relation", "implements", "Relation label")
			if err := fs.Parse(args[3:]); err != nil {
				return err
			}
			lnk, err := cli.AddExternalLink(ctx, agentID, store.ExternalLink{
				Provider:   *prov,
				EntityType: *etype,
				ExternalID: *extID,
				URL:        *rawURL,
				Relation:   *rel,
			})
			if err != nil {
				return err
			}
			fmt.Println(lnk.ID)
			return nil
		case "rm", "remove", "delete":
			if len(args) < 4 {
				return fmt.Errorf("usage: yoke agents link rm <agent-id> <link-id>")
			}
			return cli.RemoveExternalLink(ctx, agentID, args[3])
		default:
			return fmt.Errorf("unknown link action %q (expected add|rm)", sub)
		}

	default:
		return fmt.Errorf("unknown agents subcommand %q (expected ls|tree|inspect|tag|link)", args[0])
	}
}
```

In `cmd/yoke/main.go`, inside `run(args []string)`'s `switch args[0]` block right after `case "sessions", "session":`, add:

```go
		case "agents", "agent":
			return cmdAgents(args[1:])
```

- [ ] **Step 4: Run tests to verify pass**

Run: `go test -v ./cmd/yoke/...`
Expected: All `cmd/yoke` tests PASS.

- [ ] **Step 5: Run full test suite, race detector, vet, and dependency check**

Run:
```bash
go vet ./...
go test -race ./...
go list -m -f '{{if not .Indirect}}{{.Path}}{{end}}' all | grep -v '^$'
```
Expected:
- `go vet ./...` exits 0 with zero warnings.
- `go test -race ./...` passes across every package (`internal/store`, `internal/config`, `internal/tracker`, `internal/sessionmanager`, `internal/api`, `internal/web`, `internal/tui`, `cmd/yoke`).
- Direct dependencies remain unchanged (`github.com/BurntSushi/toml`, `github.com/google/uuid`, `golang.org/x/term`, `modernc.org/sqlite`).

- [ ] **Step 6: Isolated manual end-to-end verification (never touches `~/.config/yoke` or a running daemon)**

```bash
TMP=$(mktemp -d)
YOKE_HOME="$TMP/data" YOKE_SOCKET="$TMP/api.sock" go run ./cmd/yoke serve --listen 127.0.0.1:0 &
SRV_PID=$!
sleep 1
YOKE_HOME="$TMP/data" YOKE_SOCKET="$TMP/api.sock" go run ./cmd/yoke sessions create --title "Lead" --cwd "$TMP"
YOKE_HOME="$TMP/data" YOKE_SOCKET="$TMP/api.sock" go run ./cmd/yoke agents ls
YOKE_HOME="$TMP/data" YOKE_SOCKET="$TMP/api.sock" go run ./cmd/yoke agents inspect Lead
kill "$SRV_PID" && wait "$SRV_PID" 2>/dev/null || true
rm -rf "$TMP"
```

- [ ] **Step 7: Commit**

```bash
git add cmd/yoke/agents.go cmd/yoke/agents_test.go cmd/yoke/main.go
git commit -m "feat(cli): add yoke agents ls|tree|inspect|tag|link subcommands"
```

---

## Plan Self-Review Checklist

- **Spec coverage:**
  - `store.Store` interface with SQLite `*DaemonStore` as the sole M1b backend (keeping existing `daemon.db` pragmas) and Postgres planned for hosted control-plane mode: covered in Tasks 1 & 2; consumed by all later tasks (`sessionmanager`, `api`).
  - `daemon.db` 11 registry tables (`agents`, `external_links`, `tasks` with nullable `external_link_id`, `agent_edges`, `tags`, `agent_tags`, `inbox`, `workspaces`, `repo_bindings`, `environments`, `workspace_mounts`) + idempotent `sessions_index` migration preserving `agents.id = sessions_index.id` and `sessions_index`: covered in Task 2.
  - `Task` creation rules (zero tasks per chat/root turn; founding task only for spawned/worker sessions in M1b) + `tracker.TrackerLink` Go interface with `"none"` no-op default: covered in Task 5.
  - C6 three-layer append-only trajectory table in `session.db` (`lifecycle`/`trajectory`/`harness`, `schema_version = "c6/v1"`, immutability triggers, `synchronous=NORMAL`) + emission of `agent.spawned` and `task.completed`/`task.failed`: covered in Tasks 3 & 5.
  - Lazy `session.db` closing on idle (`idle_close_after` default `2m`, `0` FDs asleep, transparent reopen, lazy boot recovery, Linux `/proc/self/fd` test): covered in Task 4.
  - C5 read API (`GET /v1/agents`, `/v1/agents/{id}`, `/v1/agents/{id}/tree?depth=`, `/v1/tasks`, `/v1/resolve/{ref...}` for `agent:`, `task:`, `ses:`, `ws:`, `tag:`, `spec:` 404 stub + bare shorthand), narrow tag/link writes, and `yoke agents ls|tree|inspect` CLI: covered in Tasks 5, 6, and 7.
- **Type & signature consistency:** Every struct (`Agent`, `AgentDetail`, `AgentTreeNode`, `Task` with `*string` `ExternalLinkID`, `ExternalLink`, `ResolvedRef`, `TrajectoryEvent`, `tracker.DomainEvent`), interface (`store.Store`, `tracker.TrackerLink`), sentinel error (`ErrNotFound`, `ErrAmbiguousRef`), method name, and HTTP route matches across Tasks 1–7.
- **Zero placeholders / zero new direct deps:** Every code block is complete and uses only stdlib + existing `go.mod` dependencies.
