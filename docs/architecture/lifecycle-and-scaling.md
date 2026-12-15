---
type: architecture
title: Agent lifecycle, sleep/wake, inbox, and scaling guardrails
description: Target lifecycle state machine, durable inbox coalescing, single-writer session lease, resume vs. lazy rollover, turn durability, and swarm scaling guardrails for the control plane.
status: draft
audience: eng
scope: public
drafted: 2026-12-07
---

# Agent lifecycle, sleep/wake, inbox, and scaling guardrails

A large agent swarm holds hundreds to a thousand **Agents**, with only tens active at once. Keeping every agent's harness **Process** resident wastes tens to hundreds of gigabytes of RAM, while spawning a cold CLI process on every turn adds multi-second latency and churns prompt caches.

This document specifies the target lifecycle, sleep/wake protocol, durable **Inbox**, turn durability, and scaling guardrails owned by **Component 2 (Agent registry and ledger)** and **Component 3 (Orchestrator, task router and wake queue)**.

## 1. Design principles

| Principle | In one line | Today (`origin/main`) |
| --- | --- | --- |
| **Separate identity from process** | An **Agent** and its **Session** outlive any OS **Process** (`0 MB` idle worker RAM). | Native sessions are lightweight Go actors; external harness supervision and reaping are not implemented yet. |
| **Zero-token waiting** | Sleeping agents never poll; alarms, watchers, and **Inbox** triggers wake them. | Native scheduler supports zero-token shell pre-checks; unified cross-harness wake triggers are target design. |
| **Single-writer session lease** | At most one **Process** (headless or interactive) writes a **Session** transcript at a time. | Native sessions hold a per-session DB lease; external CLI single-writer coordination is target design. |
| **Fail closed on runaway growth** | Wake storms, recursive spawns, and cold-cache cascades are bounded in Zone 1 before model calls fire. | Model/tool semaphores and daily USD breakers exist; wake queue, depth/fan-out caps, and lazy DB closing are target design. |

## 2. Lifecycle states, flags, and transitions

```mermaid
stateDiagram-v2
    [*] --> Active
    Active --> IdleWarm : turn ends
    IdleWarm --> Active : deliver (immediate inbox) or attach
    IdleWarm --> Sleeping : grace expires (process reaped)
    Sleeping --> Hibernated : environment TTL (snapshot + suspend or tear down)
    Sleeping --> Active : wake trigger (via wake queue)
    Hibernated --> Active : wake trigger (restore environment first)
    Active --> Rescheduling : process lost before turn started
    Rescheduling --> Active : retry
    Active --> Retired : retire (with child_policy)
    IdleWarm --> Retired : retire (with child_policy)
    Sleeping --> Retired : retire (with child_policy)
    Hibernated --> Retired : retire (with child_policy)
    Retired --> [*]
```

| State | Process | Workspace & Environment | Steady-State Cost | Notes |
| --- | --- | --- | --- | --- |
| **Active** | Running | Live | Full (RAM + tokens) | One active **Turn** at a time, fenced by a renewable lease. |
| **IdleWarm** | Running | Live | RAM only (0 tokens) | Grace window (5–15 min for interactive owners; 1–2 min for workers — canonical defaults owned here, Q2.1) hides CLI resume wake (~1.0–1.6 s) and cold-turn (~3.2–6 s) overhead during bursts. |
| **Sleeping** | None | On disk, environment warm | **0 MB** worker RAM; `0` open `session.db` FDs | Native transcript and local directory/sandbox remain in place. |
| **Hibernated** | None | Snapshotted (`filesystem` or `memory`); environment suspended or torn down | **0** compute | Defined in the model; implementation deferred past v1 (v1 agents go no further than `Sleeping`). Target default TTL: `24h` (`sleep_to_hibernate` in `AgentSpec`). |
| **Rescheduling** | None | Live | Transient | Only when a process dies before a **Turn** reaches the harness; started turns never auto-replay. |
| **Retired** | None | Final **Checkpoint** saved; ephemeral env torn down | Storage only | Graph history, memory, and logs remain queryable until **Delete**. |

### Orthogonal flags (not states)

- **`Paused` (manual hold, post-v1):** Orthogonal flag set and cleared by the `Pause` / `Unpause` verbs (both post-v1). Blocks all wakes until **Unpause**, while continuing to queue incoming **Inbox** items. Distinct from idle **Sleeping**.
- **`blocked: {kind: input | approval | auth, payload, asked_at}`:** Stored in Zone 1 so an agent blocked for hours on a human response can still reap from **IdleWarm → Sleeping** (`0 MB` RAM) while its question and single-use approval nonce remain live. Senders receive `"queued: waiting on human"` instead of silent pile-up, and the **Inbox** reports `"N pending while blocked"`.

### Blocked-question routing

Configured in the **AgentSpec** execution contract (C10). Defaults:

| `blocked.kind` | Default target | Escalation & guardrail |
| --- | --- | --- |
| `input` (clarifying question) | Parent **Agent** first, then human on timeout | **Max 1 escalation hop.** If the parent is **Sleeping** with a cold prompt cache, route directly to the human (or batch for the parent's next wake) rather than paying a cold parent wake for one question. |
| `approval` (irreversible or cross-owner action) | Human attention inbox always | Never auto-approved by a parent agent. |
| `auth` (missing or expired credential) | Zone 2 `EgressAndCredBroker` seam | Never passes raw secrets into Zone 3. |

## 3. Durable inbox, wake triggers, and single-writer lease

```mermaid
sequenceDiagram
    autonumber
    participant S as Sender (Parent / Worker / Webhook / Human)
    participant R as Agent Registry & Wake Queue (Zone 1)
    participant A as HarnessAdapter (13) / wsd (14), Zone 3
    participant H as Harness Process (Streaming Worker)
    S->>R: Deliver(agent_id, mode, urgency, body, idempotency_key, dedupe_key)
    alt Agent is Active
        alt mode == steer
            R->>A: Deliver(agent_id, mode: steer, ...)
            A->>H: Inject mid-turn user message (delivered after active tool result)
        else mode == follow_up | park
            R->>R: Hold in Agent.inbox until current Turn emits result
        end
    else Agent is Sleeping
        R->>R: Append to Agent.inbox (2-5 s debounce on dedupe_key)
        opt urgency == immediate OR batch quorum/timer met
            R->>R: Acquire role semaphore + boot token bucket + single-writer session lease
            R->>A: StartOrWake(agent_id, session_id, native_id, wake_mode, policy_profile, lease_token)
            R->>A: RunTask(agent_id, task_id, idempotency_key, inbox_batch)
            A->>H: Start streaming worker (--resume <native_id>)
            H-->>A: result (delta cost from persisted prev_total)
            A-->>R: Turn Checkpoint written (fenced) -> IdleWarm
        end
    end
```

### Inbox semantics and peer messaging

Canonical Contract C1 signatures live in [runtime-and-adapters.md](./runtime-and-adapters.md). `Deliver(agent_id, mode, urgency, body, idempotency_key, dedupe_key)` separates two orthogonal axes:
- **`mode` (`steer | follow_up | park`):** How a message relates to an active turn. `steer` is a `mode` (never an `urgency`) and falls back to `follow_up` when `HarnessDescriptor.capabilities.steer` is false.
- **`urgency` (`immediate | batch | passive`):** Whether a message wakes a non-active agent:
  - **`immediate`** wakes the agent via the wake queue and drains **all** queued items as **one coalesced turn**, paying the prompt prefix once.
  - **`batch`** waits for a quorum count or timer before scheduling a single wake (essential when many parallel workers report to one owner).
  - **`passive`** rides along on the next wake and never triggers one alone.
- **Active-turn guard:** While an agent is **Active**, the control plane holds `follow_up` and `park` **Inbox** items in Zone 1 until the active **Turn** emits `result`. Mid-turn stdin injection is reserved strictly for `mode: steer` so queued follow-ups do not hijack an in-flight tool sequence.
- **Peer messaging tools (`session_send`, `session_inspect`):** Opt-in peer messaging flows through the Zone 2 MCP proxy (Component 11) into Zone 1 **Inbox**. Calls are send-only (workers cannot read other agents' inboxes), sender-verified by Zone 1, rate-limited, and charged to the global USD breaker; `session_inspect` returns read-only status via `Query` without waking the target agent.

### Wake triggers (zero tokens until fired)

1. Human input or interactive attach via `SurfaceClient` (C5).
2. **Inbox** item satisfying wake policy (`immediate` or `batch` quorum/timer).
3. External event webhook: `POST /v1/agents/{id}/wake` (integrates with `TrackerLink` blocker-cleared events and CI webhooks).
4. Registry alarms and `wsd` watchers (shell pre-checks, file/process watchers).
5. Human approval resolving `blocked: {kind: approval}`.

### Single-writer session lease and interactive attach

External CLI harnesses commonly store transcripts as local files (such as append-only JSONL) with **no OS file lock**. Running a headless worker concurrently with an interactive terminal session against the same native session ID silently branches the transcript tree and orphans turns.

Component 2 therefore enforces a **single-writer session lease** with a monotonic fencing token:
- Every **Turn** ends with a **Checkpoint** (`{workspace_snapshot_id, native_session_id, transcript_pos, trace_pos}`) validated against the lease fencing token so stale or restarted processes cannot overwrite newer state.
- **Interactive attach sequence:** Acquire the session lease → cleanly stop/sleep any running headless worker (close stdin, wait for clean exit; fallback `SIGINT` → `SIGTERM`) → launch the interactive harness terminal (preserving interactive slash commands) → on exit, release the lease back to **Sleeping**.
- **Hold-request fairness intent:** When a human or system caller receives `ErrAgentBusy` while requesting an interactive hold (e.g., `yoke agents open`), the orchestrator records a brief 2 s fairness intent that yields new turn admission and defers wake-timer consumption for that agent without dropping queued inbox work, and expires automatically if the caller stops retrying (agent callers cannot register an intent).

## 4. Wake modes and harness adapter mechanics

### `Resume` vs. `Rollover` (policy `auto`, overridable per wake)

| Wake mode | Context loaded | When used |
| --- | --- | --- |
| **`resume`** | Full native transcript via the harness's resume mechanism | Cache likely warm, transcript small, or exact tool history matters. |
| **`rollover:summary`** | Charter, memory file, lazy control-plane summary of prior sessions, workspace diff | Long sleep with cold large transcript, context exhaustion, or **harness swap** (transcripts do not port across harnesses). |
| **`rollover:summary+transcript`** | Summary plus full prior transcript attached as a searchable file | Long sleep where deep history search may be needed. |
| **`rollover:full`** | Full prior transcript serialized as text | Rare; expensive fallback. |

- **Lazy summaries:** Rollover summaries are produced **lazily by the control plane at rollover time** using a cheap model over the transcript or Trajectory Log. Sleeping agents do not run an extra summarization turn on every sleep—most sleeps either resume warm or never wake again, and crashed agents cannot summarize. Agents update their memory file during normal turns when finishing milestones.
- **Cost crossover:** For short warm sessions, `resume` is cheaper because a fresh session pays a new prompt-cache write. After long cold sleeps on multi-hundred-thousand-token transcripts, `rollover:summary` (~10–20k tokens) avoids re-prefilling the entire cold transcript (roughly an order of magnitude cheaper [estimate]).

### Harness runtime patterns (via `HarnessAdapter`, C1/C9)

| Harness class | Awake process pattern | Sleep, wake, and accounting notes |
| --- | --- | --- |
| **Streaming CLI harnesses** (e.g., Claude Code `stream-json` mode) | One **long-lived streaming worker** per awake agent (`--input-format stream-json --output-format stream-json --permission-prompt-tool stdio`, with trimmed plugins/MCP for workers). Strip multiplexer env vars (`TMUX`/`TMUX_PANE`) so workers do not spoof interactive sessions. | Warm turns run in `~0.9 s` vs. `~1.0–1.6 s` resume wake, `~3.2 s` trimmed cold turn, and `~6 s` default cold; unlocks native mid-turn **`Steer`**, non-destructive **`Interrupt`** (`control_request`), and host-mediated **`approval`** prompts (`can_use_tool`). Close stdin on `IdleWarm` expiry → `0 MB` RAM. **Delta cost rule:** where a harness reports cumulative `total_cost_usd` across turns and `--resume` restarts, persist `prev_total` per native `session_id` across worker exits and compute per-turn spend as `delta = max(0, cur - prev)` (or from per-turn usage) so budgets never overcount. |
| **Shared-server harnesses** (e.g., `opencode serve`) | One background server persists idle sessions in SQLite; wake via HTTP/CLI session ID. | Zero extra processes per sleeping session; use thin streaming attach clients rather than one heavy TUI process per pane. |
| **Mode A native engine (`yoke`)** | Lazy Go actor reopens `session.db` in Zone 1 (`< 10 ms` wake [estimate]). | Must close `session.db` on **Sleeping** so idle agents hold `0` open file descriptors. |
| **Remote `SandboxProvider` (Hibernated)** | Restore via provider suspend/resume, or cold provision + hydrate **Checkpoint** from `WorkspaceStore` (C3). | Use periodic application keepalives (60–120 s) on long streams to survive load-balancer idle timeouts. |

## 5. Scaling limits, failure modes, and mandatory v1 safety rails

Thousands of total agents are practical when most are **Sleeping**; **concurrent awake agents** determine load.

| Swarm size (Total / Awake) | Typical first bottleneck | Mitigation |
| --- | --- | --- |
| **50 / ~10** | Human attention & short prompt-cache TTL expiry. | Attention inbox; role-tuned cache TTL via `ModelGateway`. |
| **200 / ~30** | Cold-wake token bursts & cache churn; wake storms; multiplexer clutter. | Wake queue, boot token bucket, role concurrency caps, batched reports. |
| **1,000 / 50–100** | OS open-file limit (`ulimit -Sn`, often a few thousand per process) if `session.db` stays open; shared-DB SQLite write contention (`SQLITE_BUSY` [estimate]); worktree disk bloat (`1–2 TB` [estimate] across build caches). | Close `session.db` on **Sleeping** (`0` FDs); raise soft FD limit; put registry storage behind a `Store` interface (SQLite local, Postgres hosted planned); shared git object store + worktree cleanup on **Retire**. |
| **Thousands awake** | Provider token/request rate limits, USD spend, active harness RAM (hundreds of MB per active CLI process). | Distribute workers across remote `SandboxProvider` environments; enforce global USD breakers. |

### Four swarm failure modes (required guardrails in v1)

1. **Wake storms (e.g., one CI webhook waking 30 agents):** Bound with (a) a **wake queue + startup token bucket** (4–6 cold boots/sec + jitter), (b) **role-priority concurrency semaphores** (reserved interactive slots > owners > workers), and (c) a **2–5 s `Inbox` debounce** on `dedupe_key`.
2. **Recursive spawn runaway:** Hard Zone 1 caps that agents cannot override: `max_depth <= 4` (workers get `may_spawn: false`), `max_fanout` per parent (~10 active / ~30 total), **carved sub-budgets** deducted from the parent's remaining USD cap plus a global daily breaker, and a per-subtree spawn rate limit (~5/min).
3. **Orphaned subtrees on parent `Retire`:** Every **Retire** requires an explicit `child_policy`: `reject_if_active` (default), `cascade_retire` (atomic cancel + snapshot + retire descendants), or `reparent_to_grandparent` (re-home active children's `reports_to` edge up one level).
4. **Reporting-chain prefix cost:** Even with a 2 KB (~500-token) report cap, every hop wakes its parent and pays that parent's **full prompt prefix**. A 3-hop chain through cold 150k-token owners costs ~25× more than a warm chain [estimate]. Deliver worker reports with `urgency: batch` so owners wake once per N completions or timer, keep owner contexts lean (`200–400k` or cold `Rollover`), and never bubble intermediate status pings.

### Failure-handling matrix

| Failure | Detection | Behaviour |
| --- | --- | --- |
| Harness crashes / OOM-killed | Process exit observed by the control plane or `SandboxProvider` (never `wsd` or harness hooks) | Release fenced lease; if turn never started → **Rescheduling**; if started → never auto-replayed, synthesize `crashed` to parent or `blocked`. |
| `wsd` crashes | C9 uplink drops | Harnesses keep running; restarted `wsd` re-adopts PIDs and flushes unacked outbox events (`trusted: false`). |
| Control plane restarts | Clients reconnect | Workers continue; `wsd` outboxes buffer; passive crash recovery marks interrupted mid-step Mode A runs halted/requires-resume (never auto-replays side effects; `Paused` flag and `Pause`/`Unpause` verbs are post-v1). |
| Remote sandbox restarts | Provider state notification or restart count | Restore from last turn **Checkpoint**; unfinished tool calls fenced. |
| `ModelGateway` outage or USD breaker | Gateway 5xx / Registry breaker | Pause dispatch and raise attention notice; no blind retry storms. |
| Cache hit rate drops | Insights (Component 8) alarm | Flag agent & spec profile for prefix drift or TTL mismatch. |

## 6. Decisions

| ID | Decision | Status | Rationale | Alternatives rejected |
| --- | --- | --- | --- | --- |
| D2.1 | Split idle states into **IdleWarm**, **Sleeping**, and **Hibernated** (`Hibernated` defined in model, deferred past v1) | agreed | Hides CLI resume wake (`~1.0–1.6 s`) and cold-turn (`~3.2–6 s`) overhead during bursts while reaping idle processes to `0 MB` and separating environment teardown. | Single `Parked` state (either wastes RAM or pays cold start every turn). |
| D2.2 | Run one long-lived streaming worker per awake CLI agent, sleeping on idle | agreed | Cuts warm turn latency (`~0.9 s` vs. `~3.2–6 s` cold turns) and unlocks native `Steer`, non-destructive `Interrupt`, and host-mediated `approval` prompts. | One headless CLI process per turn (high latency, no mid-turn steer). |
| D2.3 | Enforce a single-writer session lease in Component 2; interactive attach stops headless worker first | agreed | Prevents silent transcript branching and lost turns when external CLIs lack file locks. | Concurrent headless + interactive access. |
| D2.4 | Track per-turn cost via delta (`max(0, cur - prev)`) with `prev_total` persisted per native session ID | agreed | Streaming CLIs may report cumulative session totals across turns and `--resume` restarts; naive summation trips budgets early. | Summing reported `total_cost_usd` directly. |
| D2.5 | Generate `Rollover` summaries lazily in the control plane at rollover time | agreed | Zero LLM cost when agents resume warm or never wake again; crash-safe and harness-neutral. | Agent-written summary at every sleep transition. |
| D2.6 | Route `input` questions to parent (max 1 hop, skip cold-sleeping parent), `approval` to human, `auth` to broker | agreed | Prevents human noise without triggering expensive cold parent wakes or clarification loops. | Human-only for all questions; unbounded multi-hop parent escalation. |
| D2.7 | Ship lazy `session.db` closing, wake queue + role caps, and depth/fan-out/budget caps in v1 (alongside `Retire` `child_policy`, [execution-model.md](./execution-model.md) D1.5) | agreed | Prevents FD exhaustion, wake storms, runaway spawns, and orphaned subtrees from day one. | Deferring safety rails to later milestones. |
| D2.8 | Hold non-steer `Inbox` items (`follow_up`/`park`) in Zone 1 while `Active`; write stdin mid-turn only for `mode: steer` | agreed | Streaming CLIs treat any mid-turn stdin user frame as an immediate steer after the active tool result. | Streaming all queued items to stdin immediately. |
| D2.9 | *(Superseded: storage sits behind a `Store` interface; SQLite local, Postgres hosted (planned).)* Previously proposed `daemon.db` group commit (`WAL` + `synchronous=FULL`, batching writer acking after commit). | superseded | Hosted control-plane mode (server + Postgres) is a first-class target; abstracting persistence behind a Go `Store` interface keeps local SQLite simple (existing pragmas) while enabling Postgres for hosted deployments without custom SQLite batching. | Custom SQLite group-commit batcher (`WAL` + `synchronous=FULL`). |
| D2.10 | Keep one durable inbox in `daemon.db` for every harness. Mode A handoff is insert-first: the submission is written to `session.db` under a unique `inbox_item_id` before the inbox row is marked delivered, and a startup reconcile finishes any half-done handoff | agreed | The two databases cannot commit atomically; inserting first under a unique key makes the handoff idempotent, so a crash between the two writes duplicates nothing and loses nothing. | Marking delivered, then inserting (a crash loses the message); a second per-session inbox. |
| D2.11 | Run exactly one active orchestrator, holding a leader lease with a monotonic `fence_token`. Every leader-owned transaction re-asserts the lease and fence inside the transaction, and side effects go through a transactional outbox committed with the state change | agreed | A stale leader that lost its lease cannot commit, and effects run only after their state change is durable; works unchanged on SQLite and Postgres. | A workflow engine with replay; checking the lease outside the transaction. |
| D2.12 | A failed `Rollover` never drains the inbox: the agent is blocked (`rollover_failed`) with a backoff wake timer. The summary is generated through C4, treated as untrusted, capped at 4 KB, and its cost is recorded idempotently as control-plane usage before commit. The drain that follows a successful rollover takes only items up to the cutoff the rollover saw | agreed | Pending messages are the agent's work; a summarizer outage must delay them, not delete them. Items that arrive during the rollover stay for the next wake. | Draining on failure; a separate summarizer model client outside C4; unaccounted summary cost. |
| D2.13 | Cost-reset rule (refines `D2.4`): key the cumulative-cost watermark by `(harness, native_session_id)` and update it atomically with the delta. If `cur < prev`, the harness process restarted, so `delta = cur`; log the reset as a C6 harness event | agreed | A resumed session in a new process reports from zero; `max(0, cur - prev)` alone would drop that spend. | Keying by native session ID alone; treating a reset as zero delta. |

## 7. Open questions

| ID | Question | Blocking? | Leaning |
| --- | --- | --- | --- |
| Q2.1 | Default `IdleWarm` grace duration per role and cold-transcript token threshold for automatic `Rollover` | M2 | 5–15 min for interactive owners, 1–2 min for workers; rollover above ~150–250k cold tokens, tuned by measurement. |
| Q2.3 | Default `Inbox` debounce window (`2–5 s`) vs. interactive responsiveness | M2 | Apply debounce to `batch` and automated webhook wakes; `0 ms` delay for direct human input. |
