---
type: architecture
title: Current state of tawl on origin/main
description: Factual inventory of what tawl implements today on origin/main (commit 46711f7) with file:line citations across nine subsystem areas, plus a gap map to the target architecture.
status: draft
audience: eng
scope: public
drafted: 2026-12-07
---

# Current state of `tawl` (`origin/main` @ `46711f7`)

This page describes **only what runs on `origin/main` today** (commit `46711f7`, Go `1.27.4`, 4 direct dependencies in `go.mod`: `BurntSushi/toml`, `google/uuid`, `golang.org/x/term`, `modernc.org/sqlite`). Target architecture lives in the sibling docs under `docs/architecture/`.

---

## 1. Process model and daemon

| Capability | How it works today | `file:line` |
| --- | --- | --- |
| Single static binary | Pure Go (`CGO_ENABLED=0`), 4 direct module deps; no Node, Python, or CGO required. | `go.mod:3-11` |
| Long-lived background daemon | `tawl serve` / `tawl service-run` runs one `SessionManager` process serving HTTP web UI (`ListenAddr`, default `0.0.0.0:7070`), `/v1/*` API on Unix socket (`0600`) and TCP, and a 5 s scheduler loop. | `cmd/tawl/main.go:525-589`, `internal/config/config.go:129`, `internal/api/api.go:73-77` |
| Auto-start & OS service install | `tawl install` / `tawl uninstall` manages a `systemd` unit (`tawl.service`); interactive CLI commands auto-boot the daemon via `install.EnsureDaemonRunning` unless `--standalone` is passed. | `cmd/tawl/main.go:70,282,341,607-644`, `internal/install/install.go:50-70` |
| Per-session actor goroutines | Each active (unarchived) session runs one `runActorLoop` goroutine renewing its `session.db` lease every 10 s. All unarchived sessions are loaded at daemon startup (`recoverExistingSessions`); idle actors are not lazily evicted until archived. | `internal/sessionmanager/manager.go:334-360,419,473-487` |
| Clean actor shutdown on archive | `ArchiveSession` enforces the settled invariant, stops and joins `runActorLoop` before closing `session.db`, prunes clean git worktrees, and releases the lease. | `internal/sessionmanager/manager.go:1073-1114` |

## 2. Sessions and stores

| Capability | How it works today | `file:line` |
| --- | --- | --- |
| Two-tier WAL SQLite storage | Global `daemon.db` (`sessions_index`, `schedules`, `rate_events`, `usage_ledger`) plus one isolated `sessions/<id>/session.db` per session, both opened with `journal_mode(WAL)`, `synchronous(NORMAL)`, `busy_timeout(5000)`, `MaxOpenConns(1)`. | `internal/store/daemon_store.go:16-96`, `internal/store/session_store.go:24-350` |
| Append-only 3-tier state machine | Per-session `submissions → runs → steps` tables guarded by SQLite `BEFORE DELETE` and `BEFORE UPDATE` immutability triggers, partial unique index `runs_live` on `(agent_id)`, and `trg_archive_requires_settled`. | `internal/store/session_store.go:167-291` |
| Derived UI status & passive crash recovery | `DeriveState` derives `running \| paused \| idle` and `IsSettled` from `runs`/`steps` rows (no drift-prone status column). On restart, in-flight `repair_policy = 'never'` steps are fenced (never auto-replayed) and surfaced as `[PASSIVE_CRASH_RECOVERY]`. | `internal/store/session_store.go:249,554-589,1397-1485` |
| Singleton session lease | `AcquireLease` claims or renews `singleton_id = 1` in `session_lease` without `DELETE`/`REPLACE`. | `internal/store/session_store.go:91-109,602-625` |
| Git worktrees per worker session | `CreateSession` with `Worktree: true` (non-bot) runs `git worktree add -b <branch> <worktrees_dir>/<id> HEAD`; `ArchiveSession` removes clean worktrees via `git worktree remove`. | `internal/sessionmanager/manager.go:770-799,837-858,1108-1130` |
| Built-in bot templates | `templates.ProvisionBot` materializes `chief-of-staff` (`SYSTEM.md`, `COMPACT.md`, `MEMORY.md`, `HEARTBEAT.md`, `check.sh`, 500k compaction default) under `$HOME/tawl/bots/<slug>`. | `internal/templates/templates.go:68-145,340-385` |

## 3. Engine and providers

| Capability | How it works today | `file:line` |
| --- | --- | --- |
| Narrow 2-method `Provider` seam | All model backends implement `GenerateStream(ctx, req, cb)` and `ContextWindow(model)` using Go stdlib `net/http` SSE (zero third-party LLM SDKs). | `internal/provider/provider.go:49-51` |
| Multi-provider router | `RouterProvider` routes across Anthropic, OpenAI (both `/chat/completions` and `/responses` plus local `/models` discovery), and Gemini; supports custom `[[providers]]` entries. | `internal/provider/router.go:81-110`, `internal/provider/openai.go:86-115,402,733`, `internal/provider/gemini.go:30` |
| Prompt caching | Anthropic provider sets ephemeral `cache_control` breakpoints (system, last tool, last cacheable message block) and records `cache_creation_input_tokens` and `cache_read_input_tokens`. OpenAI and Gemini parse `cached_tokens` / `cachedContentTokenCount`. | `internal/provider/anthropic.go:108,309-395`, `internal/provider/openai.go:477,804`, `internal/provider/gemini.go:151` |
| Role-split compaction & Stage 1 memory flush | Separate compaction ceilings (`900k` / `90%` for standard/workers/subagents; `500k` for `chief-of-staff` bot). When `MemoryFile` is set and `CompactMode != "native"`, Stage 1 runs a `FlushOnly` loop with `BuildMemoryFlushPromptWithTurns` before summarizing history. | `internal/config/config.go:84-87,144-147`, `internal/engine/engine.go:845-885` |
| Prefix-stable memory & lazy skills | `prompt.Assemble` caps `MEMORY.md` at 16 KB, indexes `SKILL.md` YAML frontmatter lazily (read on demand), and appends mid-session `MEMORY.md` edits as tail deltas (`MemoryTailDelta`) to preserve prefix cache. | `internal/prompt/prompt.go:37-85,150-185,217-285` |
| In-session subagents | `RunSubagentAtDepth` executes ephemeral depth-bounded child agents inside the same `session.db` (`sub_*`), inheriting model/effort unless overridden. | `internal/engine/engine.go:73-82,700-720` |

## 4. Tools and safety

| Capability | How it works today | `file:line` |
| --- | --- | --- |
| Minimal 5-tool leaf surface + virtual orchestration tools | Leaf OS tools (`read`, `write`, `edit`, `bash`, `view_image`) acquire `leafToolSem`; virtual orchestration tools (`spawn_agent`, `session_list`, `session_inspect`, `session_create`, `session_send`, `session_archive`) bypass `leafToolSem` to avoid deadlocks. | `internal/tools/tools.go:104-215` |
| Frozen tool-schema model hint | `resolveModelHint` caches `AvailableModelsHint()` keyed on `ProviderKeyFingerprint()` so 15 s local `/models` polls never mutate tool schemas and bust prompt caches mid-session. | `internal/tools/tools.go:65-93,154` |
| Bounded output with disk spill | `BoundOutput` caps `bash` at 32 KB / 2,048 lines (head + tail) and writes full raw output to `/tmp/tawl-bash-<spillID>.log`; `read` caps at 2,000 lines / 32 KB; worker completion notices cap at `MaxNoticeBytes = 2048`. | `internal/tools/bounded_output.go:10-80`, `internal/tools/tools.go:121,333`, `internal/sessionmanager/manager.go:26,543-550` |
| `ReadOnly` vs. `FlushOnly` modes | `ReadOnly` hides `write`, `edit`, `spawn_agent`, and session-mutation tools while **keeping `bash` available** for read-only inspection. `FlushOnly` (used during Stage 1 memory flush) allows only `read`, `write`, `edit` and explicitly disables `bash`. | `internal/tools/tools.go:51-52,125-156,410-413` |
| Process-group cleanup | Linux `bash` executions set `Setpgid: true` and `Pdeathsig: SIGTERM` and kill the entire process group on timeout or cancellation. | `internal/tools/proc_linux.go:11-22` |
| Sandboxing / OS isolation | **None.** All tools execute directly on the host as the daemon's user; no `bwrap`, `Seatbelt`, Landlock, or remote sandbox executor exists yet. | `internal/tools/tools.go:410-440` |

## 5. Scheduling and budgets

| Capability | How it works today | `file:line` |
| --- | --- | --- |
| Deadlock-free concurrency semaphores | `Manager` enforces `ModelLimit` (default 8), `APIModelShare` (clamped `< ModelLimit` so interactive slots are preserved), and `ToolLimit` (default 16, leaf OS tools only). | `internal/config/config.go:91-93,149-151,368-378`, `internal/sessionmanager/manager.go:169-195,275-298` |
| 5 s scheduler with zero-token `check_cmd` gate | `schedulerLoop` ticks every 5 s, evaluates schedules (`every_sec >= 300`, optional `hours_window`), runs optional `check_cmd` via `bash -c` (30 s timeout), and returns `empty_ok (0 tokens)` when stdout is empty. | `internal/store/daemon_store.go:43-57`, `internal/sessionmanager/manager.go:1316-1431` |
| Throwaway heartbeats & idle auto-archive | Schedules in `target_mode = "fresh"` run a throwaway `KindHeartbeat` session (auto-archived on completion; non-`HEARTBEAT_OK` notices pushed to parent). `RunIdleAutoArchive` archives unpinned settled sessions past `--archive-after` (default 720 h). | `cmd/tawl/main.go:529`, `internal/sessionmanager/manager.go:1332-1361,1460-1522` |
| Daily USD budget & hourly rate limits | `CheckAndRecordRate` enforces per-bucket hourly caps (`rate_events`). `TodaySpendUSD(true)` checks `DailyBudgetUSD` (`ErrDailyBudgetExceeded`) for non-interactive runs against `usage_ledger`. | `internal/store/daemon_store.go:59-79,286-335`, `internal/sessionmanager/manager.go:29,266-269` |

## 6. API and auth

| Capability | How it works today | `file:line` |
| --- | --- | --- |
| Versioned `/v1/*` HTTP + SSE API | `api.Server` exposes `/v1/status`, `/v1/models`, `/v1/templates`, `/v1/providers`, `/v1/sessions` (list/create/inspect/patch/config/submissions/steer/withdraw/resume/cancel/compact/archive/events SSE), `/v1/external-sessions`, and `/v1/schedules`. | `internal/api/api.go:41-64` |
| Local Unix socket (`0600`) | Daemon binds a local Unix socket with mode `0600`; local CLI uses it directly without bearer auth. | `internal/api/api.go:73-79,508-521` |
| Non-loopback IP & token auth guard | `web.Server` wraps all TCP traffic (web UI + `/v1/*`) in `hostAndAuthGuard` (DNS-rebinding Host check) + `http.NewCrossOriginProtection()`. Only loopback and explicitly configured `trusted_cidrs` bypass auth; all other IPs require `Authorization: Bearer <token>` or `?token=` `HttpOnly` cookie (`tawl_auth`) compared in constant time. Binding non-loopback without `auth_token` logs `ListenWarning` and rejects remote IPs with `403`. | `internal/web/web.go:98,129-208` |

## 7. Remote access

| Capability | How it works today | `file:line` |
| --- | --- | --- |
| `--server` / `TAWL_SERVER` remote client | Global `--server <url>` flag (or `TAWL_SERVER`) switches CLI commands (`sessions`, `attach`, TUI) from Unix socket to `api.NewRemoteClient(baseURL, token)` sending `Authorization: Bearer`. Refused on local-only commands (`serve`, `acp`, `install`, `uninstall`). | `cmd/tawl/main.go:47-86,276`, `internal/api/api.go:523-547` |
| Named `[[remote_servers]]` config | `config.toml` accepts `[[remote_servers]]` entries (`name`, `url`, `token` / `token_env`) used by `sessions list --format jump --all-hosts` to aggregate remote daemons alongside the local host. | `internal/config/config.go:35-46,59`, `cmd/tawl/main.go:674-696` |
| TLS termination | `tawl` listens plain HTTP on `ListenAddr`; remote encryption assumes a VPN/mesh tunnel or reverse proxy (no native TLS listener or mTLS in Go yet). | `cmd/tawl/main.go:581`, `internal/config/config.go:129` |

## 8. Discovery and jump feed

| Capability | How it works today | `file:line` |
| --- | --- | --- |
| Read-only Claude Code session discovery | `discovery.DiscoverClaudeCode` scans `<home>/.claude/sessions/*.json` (explicitly never opening sibling `*.key` files), filters live PIDs via `/proc/<pid>`, and returns `ExternalSession` records served at `GET /v1/external-sessions`. | `internal/discovery/claudecode.go:39-93`, `internal/api/api.go:49` |
| Tab-separated jump feed | `tawl sessions list --format jump [--all-hosts]` queries local and remote daemons in parallel (3 s timeout) via `jumpfeed.Collect`, emitting `badge\tlabel\ttarget\tstatus\thost` (`◆` for `tawl`, `✳` for Claude Code) and normalizing tmux targets to stable `%pane` / `@window` IDs. | `cmd/tawl/main.go:670-706`, `internal/jumpfeed/jumpfeed.go:17-138` |

## 9. Surfaces: TUI, web, and ACP

| Capability | How it works today | `file:line` |
| --- | --- | --- |
| Split-pane Vim TUI | `RunSplitScreenTUI` renders a multi-pane sidebar + chat + details + model-picker interface synced to the daemon over API + SSE. | `internal/tui/split.go:476,1579,2598` |
| Scrollback-preserving inline TUI & attach REPL | `InlineViewport` commits overflowing lines above the live viewport without alt-screen; `RunSyncedTUI` drives a synced session inline; `tawl sessions attach <id>` runs `RunAttachREPL` over the API (works locally or via `--server`). | `cmd/tawl/main.go:851-856`, `internal/tui/tui.go:40-65,575,1145` |
| Embedded HTMX Web UI | `internal/web/web.go` serves a self-contained web UI with 4 sidebar groups (`GroupSessionsForSidebar`), session creation, message submission, archive, schedules, and live SSE updates. | `internal/web/web.go:90-98,552,620` |
| Stdio ACP server (`tawl acp`) | `acp.Server` handles JSON-RPC `session/new`, `session/load`, `session/prompt`, `session/cancel` and emits `session/update` notifications. It opens `SessionStore` directly (bypassing `SessionManager` and the daemon). | `cmd/tawl/main.go:591-606`, `internal/acp/acp.go:68-260` |

---

## 10. Gap to target design

Maps every glossary entity, lifecycle state, contract (`C1`–`C10`), and generic extension seam from the target architecture (`docs/architecture/`) to its status on `origin/main` (`46711f7`).

### Entities & lifecycle

| Target concept | Status | Pointer on `origin/main` / Gap |
| --- | --- | --- |
| **Agent** (durable identity, charter, memory, pinned spec) | **partial** | Modeled only as `SessionMeta` + `KindBot` templates (`internal/store/types.go`, `internal/templates/templates.go:80-145`); no separate durable `Agent` table above `Session`. |
| **Task** (idempotency key, outcome, capped report, optional founding task) | **partial** | `submissions` + `MaxNoticeBytes = 2048` (`internal/store/session_store.go:167`, `internal/sessionmanager/manager.go:26`); no `Task` entity with terminal outcomes (`completed\|failed\|rejected\|canceled`). |
| **Session** & **Turn** & **Process** | **partial** | Native `SessionStore` models `submissions → runs → steps` (`internal/store/session_store.go:167-291`); no multi-episode `Session` lineage per `Agent` and no external `Process` supervision. |
| **AgentEdge** (typed, time-ranged DAG: `reports_to`, `spawned_by`, `feeds_into`, etc.) | **partial** | Only a single `parent_session_id` column on `sessions_index` (`internal/store/daemon_store.go:21`); no edges table or `tawl tree`/`graph`. |
| **AgentSpec** (Layer D git-backed role pinned by content hash) & **HarnessDescriptor** | **not started** | Only static `chief-of-staff` template files (`internal/templates/templates.go:111-145`); no content-hashed spec index or harness descriptors. |
| **Tag** (many-to-many labels with optional shared context) | **not started** | No tags table or context-recipe assembly. |
| **Inbox** (coalescing `immediate\|batch\|passive`, debounce, `dedupe_key`) | **partial** | `submissions` queue supports `DeliveryFollowUp`/`DeliverySteer`/`DeliveryReport` (`internal/store/session_store.go:167`); no urgency coalescing, debounce, or sleeping-agent wake queue. |
| **Workspace**, **RepoBinding**, **WorkspaceMount** (`I0`–`I4`), **Environment**, **Checkpoint** | **partial** | Single `cwd` + optional single-repo `git worktree` (`internal/sessionmanager/manager.go:770-858`); no multi-repo bindings, isolation mounts, remote environments, or composite turn-end checkpoints. |
| **ExternalLink** (opaque tracker/PR pointer) | **not started** | Not in `daemon.db` or `session.db`. |
| **Lifecycle states** (`Active`, `IdleWarm`, `Sleeping`, `Hibernated`, `Rescheduling`, `Retired`) + `Paused` + typed `blocked` | **partial** | `DeriveState` yields `running \| paused \| idle` + `archived` (`internal/store/session_store.go:554-589`); no `IdleWarm`/`Sleeping`/`Hibernated`, no lazy `session.db` FD closing, no typed `blocked` flag, no `Retire` `child_policy`. |
| **Wake queue, depth/fan-out/carved-budget caps** | **partial** | `ModelLimit`/`ToolLimit` semaphores and global `DailyBudgetUSD` exist (`internal/sessionmanager/manager.go:169-195,266`); no wake token bucket, role caps, recursive spawn depth/fan-out caps, or carved sub-budgets. |

### Contracts & extension seams

| Contract / Seam | Status | Pointer on `origin/main` / Gap |
| --- | --- | --- |
| **C1 · Task & HarnessDescriptor** (`HarnessAdapter` seam) | **not started** | Only native Go `Engine` + read-only Claude Code discovery (`internal/discovery/claudecode.go:49`); no external harness execution or `RunTask`/`Deliver`/`Cancel` router. |
| **C2 · `WorkspaceExecutor`** (`SandboxProvider` seam) | **not started** | Local host `os`/`exec` directly in `internal/tools/tools.go`; no local OS jail (`bwrap`/`Seatbelt`) or remote executor interface. |
| **C3 · `WorkspaceStore` & Checkpoint** | **partial** | Inline `git worktree` helpers (`internal/sessionmanager/manager.go:837-858,1116-1130`); no 6-method `WorkspaceStore` interface or snapshot/bundle/diff-gate support. |
| **C4 · `Provider` seam** (`ModelGateway` seam) | **exists** | Clean 2-method interface (`internal/provider/provider.go:49-51`) with native Anthropic caching (`internal/provider/anthropic.go:309-395`), OpenAI `/responses` + `/chat/completions`, and Gemini. |
| **C5 · Control-plane API, address grammar & `ViewProfile`** (`SurfaceClient` seam) | **partial** | `/v1/*` API + `--server` remote client + jump feed exist (`internal/api/api.go:41-64,523`, `internal/jumpfeed/jumpfeed.go:102`); missing `GET /v1/resolve/{ref}` (`agent:`/`task:`/`ses:`/`ws:`/`tag:`/`spec:`), `POST /v1/agents/{id}/wake`, and `ViewProfile` support. |
| **C6 · Two/three-layer Event schema (Trajectory log)** | **partial** | `events_seq` + `engine.EventType` SSE stream (`internal/store/session_store.go:24`, `internal/engine/engine.go:22-38`); missing typed `agent.*`/`task.*`/harness-layer events and OTel GenAI export. |
| **C7 · Policy profile & C10 · `AgentSpec` format** | **not started** | Per-session `session_config` patch exists (`internal/api/api.go:53`); no Policy Compiler or `policy.gap` reporting. |
| **C8 · Usage record** | **partial** | `usage_ledger` records per-run tokens and cost (`internal/store/daemon_store.go:66-79,312`); no per-agent/task attribution tags or delta-cost normalization for external harnesses. |
| **C9 · Relay uplink (`wsd`)** | **not started** | No separate `wsd` binary, outbound outbox, or local MCP relay. |
| **`EgressAndCredBroker` & `TrackerLink` seams** | **not started** | No perimeter egress/MCP proxy or external tracker webhook integration; `tawl` runs directly on host credentials. |
