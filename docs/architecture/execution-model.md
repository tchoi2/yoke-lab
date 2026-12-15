---
type: design
title: Execution model (Agent, Task, Session, Turn, and Edges)
description: Layer B core domain model for multi-harness agent execution, typed time-ranged relationship graphs, identity operations, live-turn control verbs, and single-writer persistence.
status: draft
audience: eng
scope: public
drafted: 2026-12-07
---

# Execution model

Layer B is the execution control plane. It defines the durable entities that represent agent work, how agents relate in a directed graph, which operations mutate identity or control active turns, and how state is persisted without write contention or transcript corruption.

Related architecture docs (see [README.md](./README.md) for the full map):
- Lifecycle states, sleep/wake, inbox coalescing, and scaling guardrails: [lifecycle-and-scaling.md](./lifecycle-and-scaling.md)
- Role authoring (`AgentSpec`), `HarnessDescriptor`, and policy compilation: [agent-design.md](./agent-design.md)
- Workspaces, checkpoints, isolation (`I0–I4`), and perimeter security: [workspaces-and-security.md](./workspaces-and-security.md)
- Harness adapters, workspace relay (`wsd`), and telemetry: [runtime-and-adapters.md](./runtime-and-adapters.md)
- Control-plane API (Contract C5), clients, and `TrackerLink` seam: [surfaces-and-seams.md](./surfaces-and-seams.md)

---

## 1. Four Layers, One-Way Dependencies

Planning, role authoring, execution, and views are kept strictly separate. **Layer B never depends on Layer A**, and reads only the small typed execution contract and context recipe from **Layer D**.

| Layer | Name | Owns | Depends on |
|---|---|---|---|
| **A** | Planning | External issue tracker and documentation, referenced opaquely via `ExternalLink` (`TrackerLink` seam). | Subscribes to Layer B domain events and reads `ExternalLink`s |
| **D** | Agent design | `AgentSpec` (immutable, git-backed role definitions) and `HarnessDescriptor` (pure-data capability tables). | None |
| **B** | Execution | `Agent`, `Task`, `Session`, `Turn`, `Process`, `AgentEdge`, `Tag`, `Inbox`, `Workspace`, `WorkspaceMount`, `Checkpoint`, `ExternalLink`. | Reads execution contract and context recipe from D |
| **C** | Views | CLI and attach, terminal multiplexer layouts, web, approval bridge, graph view (`SurfaceClient` seam). Disposable projections. | Layer B control-plane API (Contract C5) |

```mermaid
flowchart TB
  subgraph A["Layer A · Planning (external issue tracker)"]
    TR["Initiatives / Epics / Issues / PRs"]
  end
  subgraph D["Layer D · Agent design (git-backed)"]
    SP["AgentSpec@hash"]
    HD["HarnessDescriptor"]
  end
  subgraph B["Layer B · Execution (control plane)"]
    AG["Agent"] --- S["Session"] --- W["Workspace"]
    TK["Task"] --> AG
    TG["Tag"] -.-> AG
  end
  subgraph C["Layer C · Views (disposable)"]
    CLI["yoke: CLI, attach, tree"]
    MUX["terminal multiplexer layouts"]
    WEB["web / graph / approval bridge"]
  end

  AG -- "pins spec hash" --> SP
  B -- "ExternalLink (opaque)" --> A
  B -- "events: agent.spawned, task.completed, agent.blocked, pr.opened" --> A
  C -- "Contract C5 API + address grammar" --> B

  classDef layerA fill:#dbeafe,stroke:#1d4ed8,color:#0b1b3f
  classDef layerD fill:#f3e8ff,stroke:#7e22ce,color:#2e1065
  classDef layerB fill:#fef9c3,stroke:#a16207,color:#422006
  classDef layerC fill:#dcfce7,stroke:#15803d,color:#052e16
  class TR layerA
  class SP,HD layerD
  class AG,S,W,TK,TG layerB
  class CLI,MUX,WEB layerC
```

**Why execution avoids tracker terms ("Workstream") and extra wrapper containers ("Lane"):**
- Formal planning objects in an external issue tracker are sign-off-gated and long-lived with human ownership. Execution agents are created, delegated, forked, and retired continuously, including by other agents. Reusing tracker nouns conflates opposite lifecycles.
- Putting a separate container entity between an owner and its `Session`s creates two competing hierarchies (container reporting vs session spawn provenance). Collapsing durable ownership, charter, memory, and graph edges directly into **Agent** yields one reporting tree and makes sleep/wake and mid-flight harness swaps natural. Ownerless groupings become lightweight **Tags**.

---

## 2. Core Execution Entities

| Entity | Definition | Survives | Key fields / notes |
|---|---|---|---|
| **Agent** | Durable identity and single owner of a charter; pins an `AgentSpec` version (`spec:<role>@<hash>`). Short-lived workers are agents too, with a narrow charter. | Sleep, compaction, crashes, harness swaps | `id`, `name`, `spec_ref`, `charter`, `founding_task_id` (`0..1`), `memory`, `budget`, `state`, `paused`, `blocked` |
| **Charter** | An agent's scope, brief, and success criteria. Mandatory on every agent. | Lifetime of the agent | Stored on the `Agent` record; assembled per the spec's context recipe |
| **Task** | Thin execution record for one unit of requested work (requester, nullable `external_link_id`, idempotency key, status, outcome `completed`/`failed`/`rejected`/`canceled`, capped report 2–8 KB). Planning fields (priority, estimates, milestones, assignee) live in the external tracker (Layer A). | Until outcome is reported (kept in history) | **No `Task` row per chat/root turn.** Created only for (a) a spawned/worker session's founding task (from the spawn brief; closed when the worker finishes) and (b) an explicit "work this item" request |
| **Founding task** | Optional (`0..1`) task an agent is created with. Finite agents have one; **standing agents** do not. | Lifetime of finite agent | Retirement closes it (`completed`, `rejected`, or handed off) |
| **Standing agent** | An agent whose charter never completes (CI, observability, on-call, cluster steward, coordinator). | Indefinite (until manually retired) | Handles discrete incoming tasks with no founding task |
| **Session** | One harness conversation (native id + transcript). An agent has many over time, at most one active. *(Gloss: episode.)* | Compaction and `Resume` within one harness | `id`, `agent_id`, `harness`, `native_session_id`, `transcript_ref`, `remote_ref` (optional, P4 remote platform pointer), `started_at`, `ended_at` |
| **Turn** | One model run inside a session; the unit of durability (checkpoint at turn end) and interrupt. | — | Monotonic `turn_seq` per session; fenced by lease token |
| **Process** | The live OS process (or remote sandbox process). Zero while `Sleeping` (and `Hibernated`, post-v1). | Nothing | PID / remote exec handle; ephemeral |
| **AgentEdge** | Typed, time-ranged directed link between two agents. | History kept (`valid_from`, `valid_to`) | One table for tree backbone and DAG overlays (§4) |
| **Tag** | Freeform, many-to-many, optionally path-shaped label (`platform/networking`); can carry shared context. Owns nothing, reports to nobody. | Until removed | A "project" in this model is a `Tag` with shared context |
| **Inbox** | Queue of messages and tasks for a non-active agent, with urgency (`immediate`, `batch`, `passive`) and idempotency key. | Sleep and control-plane restart | Drained in one coalesced turn on wake |
| **Workspace** | Code and file state: `RepoBinding`s plus snapshot lineage, materialised onto at most one `Environment`. | The work product | Owned by `WorkspaceStore` (Component #4); independent of `Agent` and `Session` |
| **Environment** | Where a workspace is materialised: local dir, OS jail, or remote container/VM sandbox (`SandboxProvider` seam). | Until suspended or torn down | `0..1` per `Workspace`; optional `remote_ref` for remote platform records |
| **WorkspaceMount** | How an agent uses a workspace: isolation level `I0–I4`, access mode, path rules, forked-from snapshot. | The agent's use of it | `0..1` current per `Agent`; `0..N` per `Workspace` |
| **Checkpoint** | Composite turn-end manifest: workspace snapshot, native session id, transcript position, trace position. | Retention TTL | Keeps filesystem and transcript synchronized |
| **ExternalLink** | Opaque pointer from an agent or task to an external tracker item or PR (`TrackerLink` seam). | Until removed | One-way link; Layer B never imports tracker semantics |

```mermaid
erDiagram
  AGENT }o--|| AGENT_SPEC_VERSION : "pins hash"
  AGENT ||--o{ AGENT_EDGE : "from"
  AGENT ||--o{ AGENT_EDGE : "to"
  AGENT ||--o{ TASK : "works on (0..1 founding)"
  AGENT ||--|{ SESSION : "has (<=1 active)"
  AGENT ||--o{ INBOX_ITEM : "queues while non-active"
  SESSION ||--o{ TURN : "runs"
  TURN ||--o| CHECKPOINT : "ends with"
  SESSION ||--o| PROCESS : "live OS proc (0 asleep)"
  AGENT }o--o{ TAG : "tagged"
  AGENT ||--o| WORKSPACE_MOUNT : "mounts (0..1 current)"
  WORKSPACE ||--o{ WORKSPACE_MOUNT : "mounted by (0..N)"
  WORKSPACE ||--|{ REPO_BINDING : "binds"
  WORKSPACE ||--o{ SNAPSHOT : "has"
  SNAPSHOT ||--o{ WORKSPACE : "forks into"
  WORKSPACE ||--o| ENVIRONMENT : "materialises on"
  AGENT ||--o{ EXTERNAL_LINK : "links to layer A"
  TASK ||--o{ EXTERNAL_LINK : "links to layer A"
```

---

## 3. Charter, Founding Tasks, and Tags

1. **Mandatory charter, thin `Task` records, optional founding task (`0..1`).** A `Task` is a thin execution record (`external_link_id` nullable); planning fields stay in Layer A. **No `Task` row is created for routine chat or root turns** — a `Task` row is created only for (a) a spawned/worker session's founding task (from the spawn brief, closed when the worker finishes or retires) or (b) an explicit "work this item" request. Standing agents (CI, observability, on-call, steward, coordinator) hold a rolling charter without a founding task.
2. **A "project" is a `Tag` with shared context.** Instead of forcing every chat into one rigid folder, an agent may carry multiple `Tag`s (`platform/networking/ingress`). Tagged agents inherit shared tag context only if their `AgentSpec` context recipe opts in ([agent-design.md](./agent-design.md)). Ownership stays strictly on the `Agent` graph, so ownerless parallel peer batches need no synthetic parent agent.
3. **One-way tracker integration (`TrackerLink` seam).** Layer B stores opaque `ExternalLink` pointers (for example, a GitHub PR or external tracker issue URL) and emits domain events (`agent.spawned`, `task.completed`, `agent.blocked`, `pr.opened`). External automation subscribes to those events to update issues or PRs; Layer B works identically with no tracker attached.

---

## 4. Relationships: One Typed `AgentEdge` Table with History

All inter-agent relationships live in one SQLite table with `valid_from` and `valid_to` timestamps, keeping graph history queryable.

| Edge type | Meaning | Cardinality | Mutable? |
|---|---|---|---|
| `reports_to` | Current parent; the single backbone tree for escalation, picker grouping, and layout nesting | At most 1 current | Yes (prior edge closed with `valid_to`) |
| `spawned_by` | Provenance: who created this agent | `0..1` | No |
| `forked_from` | Branched from another agent at a `Checkpoint` | `0..1` | No |
| `handed_off_to` | Ownership moved from A to B; A retires | `0..1` | No |
| `feeds_into` | Knowledge or work output flows from A to B | Any (`0..N`) | Yes |
| `depends_on` | A depends on or is blocked on B's output | Any (`0..N`) | Yes |
| `converged_into` | A was absorbed into B | `0..1` | No |

- **Why keep both `spawned_by` and `reports_to`:** They match at creation and diverge after `Re-home`, `Converge`, or `Handoff`. Enforcing at most one current `reports_to` edge keeps tree navigation (`yoke tree`) and escalation unambiguous while `feeds_into` and `depends_on` form an evolving DAG overlay.
- **Agents may spawn owner agents freely.** A top-level owner can decompose a large effort into sub-scopes with concrete criteria and spawn a child owner agent per sub-scope (`spawned_by` and `reports_to` the parent), bounded by Zone 1 depth, fan-out, and budget caps (defined in [lifecycle-and-scaling.md](./lifecycle-and-scaling.md)).
- **Storage and query:** SQLite `agent_edges` queried with recursive CTEs. Exposed via `GET /v1/agents/{id}/tree?depth=` (Contract C5) and `yoke graph --format json|dot|mermaid`. No separate graph database or GraphQL layer is required.

---

## 5. Operations and Control Verbs

Identity/lineage operations and live-turn control verbs are separate surfaces.

### Identity and lineage operations

| Operation | Agent | Session | Effect and notes | v1? |
|---|---|---|---|---|
| **Spawn** | New child | New | Creates `spawned_by` and `reports_to` edges, pins `AgentSpec@<hash>`, creates `WorkspaceMount` (`I0–I4`), optionally attaches a founding `Task`. | Yes |
| **Resume** | Same | Same | Same harness continues the exact native transcript (e.g., `--resume <id>`). | Yes |
| **Rollover** | Same | New | Fresh session under the same `Agent` identity, seeded per wake mode (`rollover:summary`, `rollover:summary+transcript`, `rollover:full`). Covers long sleeps, context exhaustion, and harness swaps. Equivalent to Temporal's `Continue-As-New`. | Yes |
| **Fork** | New | New | Branches from a `Checkpoint`; adds `forked_from`. Declares scope: `conversation`, `workspace`, or `both`. Conversation forks on Claude Code use `--resume <id> --fork-session --session-id <new_uuid>` without mutating the source transcript. | Later |
| **Rewind** | Same | Same or new | Rolls back in place to an earlier `Checkpoint` (time travel); later turns remain in history, not deleted. | Later |
| **Handoff** | A → B | New | Transfers ownership (`ExternalLink`s, workspace, optional child `reports_to`) from A to B; adds `handed_off_to`; A retires. *(Distinct from frameworks that use "handoff" to mean intra-run control transfer without retiring.)* | Later |
| **Converge** | New or existing | — | Adds `feeds_into` from contributors; adds `converged_into` if a source agent is absorbed. | Partial (`feeds_into` in v1) |
| **Re-home** | Same | Same | Closes current `reports_to` edge (`valid_to`) and opens a new one; history and workspace stay untouched. | Later |
| **Upgrade spec** | Same | Next session | Re-pins `Agent.spec_ref` to a newer `spec:<role>@<hash>`; takes effect on the next session. | Later (pinning in v1) |

### Control verbs

| Verb | Effect | Implementation / v1 notes |
|---|---|---|
| **Steer** | Inject a message into the current turn of an `Active` agent. | Supported natively by the Mode A native engine and by long-lived Claude Code `stream-json` workers (NDJSON `user` message delivered right after `tool_result` inside the active turn). Falls back to `Inbox` queue on harnesses without native steer. Follow-up messages stay in `Inbox` until turn `result` so they never accidentally steer an active turn. |
| **Interrupt** | Stop the current turn; session and task stay open. Carries `expected_turn` so a stale interrupt is a no-op. | In Claude Code `stream-json`, sends `control_request` `{"subtype":"interrupt"}` (~60 ms ack, keeps worker alive); fallback `SIGINT`. |
| **Cancel task** | Cooperatively end one `Task` with outcome `canceled`; the `Agent` stays alive. | v1 |
| **Terminate** | Forcefully stop the agent's live `Process` now. | v1 (escalation if `Interrupt` times out) |
| **Pause / Unpause** | Orthogonal manual hold via the `Paused` flag: suppresses wakes until unpaused (distinct from idle `Sleeping`). | Later (both the `Paused` flag and `Pause`/`Unpause` verbs are post-v1) |
| **Retire** | Stop the agent permanently; close founding task if present; purge private workspace snapshot history while keeping transcript history, memory, and graph. | v1. Requires explicit `child_policy`: `reject_if_active` (default), `cascade_retire`, or `reparent_to_grandparent`. |
| **Delete** | Purge history, ledger rows, and storage. | Later |
| **Query** | Read status, tasks, inbox, and tree from Zone 1 at zero token and zero wake cost. | v1 |

---

## 6. Single-Writer Persistence, Leases & Contracts (C1, C5)

Component #2 (**Agent registry and ledger**, Zone 1 trusted control plane with under 10 direct dependencies) persists Layer B state behind a small Go `Store` interface (SQLite local, Postgres hosted planned — superseding D2.9 group commit):

- **Control-plane registry store (`Store` interface; local `daemon.db` SQLite, hosted Postgres planned):** Stores `agents`, `tasks` (with nullable `external_link_id`), `agent_edges`, `tags`, `external_links`, `workspaces`, `workspace_mounts`, `inbox`, and budget state behind the `Store` interface. Local deployments use SQLite `daemon.db` at its existing pragmas (`WAL`, `synchronous=NORMAL`); hosted control-plane deployments target Postgres behind the same interface *(supersedes D2.9 group commit)*.
- **Per-session `session.db` (state machine + Trajectory Log tables):** Owned by **one actor goroutine per active agent/session** — the sole writer for both state-machine rows and trajectory events (Component #7). **Lazy unloading (v1 requirement):** close `session.db` handles while an agent sleeps so idle agents hold **0 open file descriptors**, allowing thousands of sleeping agents without hitting OS open-file limits.
- **Single-writer session lease (Component 2) and fencing token ([lifecycle-and-scaling.md](./lifecycle-and-scaling.md) D2.3):** Every active session holds a single-writer session lease with a monotonic fencing token. A restarted process cannot overwrite a newer checkpoint; a turn that never reached the harness may be retried, while a started turn is never re-run. This lease is mandatory for black-box CLI harnesses: Claude Code does not lock its `<session_id>.jsonl` file, so concurrent headless and interactive writers silently fork `parentUuid` and drop turns. **Interactive attach must acquire the single-writer session lease (Component 2) and stop the headless `stream-json` worker first** before starting an interactive TTY.
- **Delta cost accounting ([lifecycle-and-scaling.md](./lifecycle-and-scaling.md) D2.4):** Harnesses such as Claude Code report `result.total_cost_usd` (and API duration) cumulatively across turns and across `--resume` invocations. The ledger must persist `prev_total` per native `session_id` across worker exits and `--resume` restarts and record `delta = max(0, cur_total - prev_total)` per turn (or sum per-assistant token usage) so budget breakers never overcount spend.
- **Primary Layer B contracts:**
  - **C1 (Orchestrator, #3 — canonical definition in [runtime-and-adapters.md](./runtime-and-adapters.md)):** `StartOrWake`, `RunTask`, `Deliver` (orthogonal `mode: steer | follow_up | park` and `urgency: immediate | batch | passive`, with `idempotency_key` and `dedupe_key`), `Interrupt`, `CancelTask`, `Terminate`, `RespondPermission`, `Sleep`, `AttachPTY`, and `Fork`, plus `HarnessDescriptor.capabilities` (`steer`, `interrupt`, `pty_attach`, `fork`, `native_resume`, `permission_stdio`).
  - **C5 (Registry, #2):** Control-plane HTTPS+SSE / Unix-socket API and unified address grammar resolved by `GET /v1/resolve/{ref}` (`agent:`, `task:`, `ses:`, `ws:`, `tag:`, `spec:`), plus `agents`, `tasks`, `inbox`, `tree`, `wake`, `steer`, and `interrupt` endpoints ([surfaces-and-seams.md](./surfaces-and-seams.md)).

---

## 7. Worked Example (Multi-Owner Hierarchy)

```text
Layer A (Issue tracker)           Layer B (Agents; ─ reports_to, ⇢ feeds_into)       Layer D (spec)
───────────────────────           ────────────────────────────────────────────       ──────────────
[Initiative: Platform] ◄─link──   coordinator                                        spec:coordinator@<hash>
[Epic: Networking]     ◄─link──   └─ net-owner               tag platform/net        spec:owner@<hash>
                                     ├─ net-status           (no workspace)          spec:worker@<hash>
                                     ├─ ingress-owner        tag platform/net/ing    spec:owner@<hash>
                                     │  └─ 12 ticket workers (I2 worktree each)      spec:worker@<hash>
                                     └─ verifier-owner       tag platform/net/verify spec:owner@<hash>
                                          ├─ scout           I0 (parent workspace)   spec:scout@<hash>
[Issue #412]           ◄─link──           └─ issue-412-logs  ⇢ obs-owner             spec:worker@<hash>
[Topic: Observability] ◄─link──   obs-owner                  tag platform/obs        spec:owner@<hash>

Ownerless peers:  doc-ingress … doc-routing   tag platform/design  (no parent Agent required)
```

---

## 8. Industry Comparison & Naming Conventions

| Concept | Industry reference | Layer B equivalent |
|---|---|---|
| Definition vs instance | Claude Managed Agents (`Agent`/`Session`), CrewAI role files | `AgentSpec@<hash>`, `Agent` |
| Resume exact transcript | CLI `--resume` | `Resume` (same session) |
| Same identity, fresh context | Temporal `Continue-As-New` | `Rollover` (new session, same agent) |
| Branching / time travel | Claude `--fork-session`, LangGraph `fork` & time travel | `Fork` (scoped), `Rewind` (keeps history) |
| Turn & task control | Managed Agents `user.interrupt`, A2A `CancelTask`, Temporal cancel vs terminate | `Interrupt` (`expected_turn`), `Cancel task`, `Terminate` |
| Blocked state & outcomes | A2A `input-required` / `auth-required` + outcomes, MCP elicitation | Typed `blocked` flag (`input \| approval \| auth`), `Task.outcome` |
| Live steering | Managed Agents events, Temporal `Signal` | `Steer` (native in `stream-json` & Mode A engine) |
| Ownership transfer | *Naming collision:* OpenAI "handoff" transfers control within one run | `Handoff` transfers durable ownership A → B and retires A |
| Coalescing inbox & warm/sleep split | Distinctive to this design | `Inbox` for non-active agents; `IdleWarm` vs `Sleeping` vs `Hibernated` (defined in model; deferred past v1) |

---

## Decisions

| ID | Decision | Status | Rationale | Alternatives rejected |
|---|---|---|---|---|
| D1.1 | Durable `Agent` + lightweight `Tag` instead of a separate `Lane` or tracker "Workstream" | agreed | Avoids two competing trees (`reports_to` vs spawn provenance), keeps single-owner delegation crisp, and models ownerless peer batches via `Tag`. | Separate `Lane` container; reusing tracker "Workstream" terminology. |
| D1.2 | Mandatory `Charter`, optional `Founding task` (`0..1`) | agreed | Finite feature/ticket agents close a founding task at retirement; standing agents (CI, observability, on-call, steward, coordinator) hold rolling charters that never finish. | Mandatory founding task on every agent; omitting `Task` entirely. |
| D1.3 | One typed, time-ranged `AgentEdge` table (`reports_to` ≤ 1 + DAG overlays) | agreed | Keeps tree views and escalation deterministic via `reports_to` while preserving spawn provenance (`spawned_by`), convergence (`feeds_into`, `converged_into`), and history in SQLite. | Undifferentiated graph edges; external graph database or GraphQL. |
| D1.4 | Separate `Resume` (same session) vs `Rollover` (new session, same agent) | agreed | Supports cold multi-day wakes and mid-flight harness swaps without losing agent identity or attempting cross-harness transcript translation. | Naming it "Rehydrate"; treating harness swaps as forks. |
| D1.5 | Mandatory `child_policy` on `Retire` (`reject_if_active` default) | agreed | Prevents orphaned child subtrees when a parent retires (`cascade_retire` and `reparent_to_grandparent` require explicit opt-in). | Implicit orphaning or silent cascade termination. |
| D1.6 | Keep runtime facts on a `processes` table (`agent_id`, `session_id`, `harness`, `native_session_id`, `host`, `pid`, optional `tmux_target`, `started_at`, `last_seen_at`, `ended_at`), never on `agents`; record `agents.origin` as `managed\|external`. The state of an external agent is *reported* (`state_source: reported\|supervised` in the API): a stale heartbeat or dead local pid ends the process and marks the agent `unknown`, never `idle` | agreed | An `Agent` is durable identity across sessions and harness swaps; pid and host describe the process running it right now. The control plane does not supervise external agents, so their state must not be treated as authoritative by the wake queue or Insights. | Storing `pid`/`host` on `agents`; deriving external state as if supervised; a `managed` boolean (a third origin is expected for remote placements). |

*(Related agreed decisions owned by [lifecycle-and-scaling.md](./lifecycle-and-scaling.md): single-writer session lease & interactive attach stopping headless worker first **D2.3**, long-lived streaming worker & native `Steer` **D2.2**, delta cost accounting **D2.4**.)*

## Open questions

| ID | Question | Blocking? | Leaning |
|---|---|---|---|
| Q1.1 | Should `Converge` with `converged_into` automatically create a synthesis `Task` on the target agent, or only record edges and enqueue an inbox notice? | M2 | Record edges and enqueue an inbox notice; let the target owner decide whether to spawn a synthesis task. |
| Q1.2 | How long should closed `AgentEdge` rows (`valid_to IS NOT NULL`) and retired `Task` reports remain in `daemon.db` before archival? | M3 | Retain indefinitely in SQLite (compact rows); add archive export if `daemon.db` grows past ~100 MB. |
| Q1.3 | Should `agent:<path>` resolution derive path segments from `reports_to` ancestry, primary `Tag` paths, or both? | M2 | Resolve unique short names directly, `reports_to` path as canonical `agent:<path>`, and `tag:<path>` strictly for tags. |
| Q1.4 | When `Rewind` lands post-v1, should rewound turns stay visible in default tree/trajectory summaries or be hidden behind an opt-in flag? | no | Retain in the append-only trajectory log marked `superseded_by_rewind`, hidden by default unless `--all-history` is requested. |
