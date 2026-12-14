---
type: design
title: Runtime, harness adapters, model gateway, and telemetry
description: Mode A native engine (C4), Mode B canonical HarnessAdapter seam (C1, C7), Claude Code long-lived stream-json pattern, optional workspace relay wsd (C9), ModelGateway passthrough and cache economics, Trajectory log (C6), delta-accounted Usage records (C8), and read-only Insights.
status: draft
audience: eng
scope: public
drafted: 2026-12-07
---

# Runtime, harness adapters, model gateway, and telemetry

The control plane runs coding agents in two execution modes while keeping Zone 1 a single static Go binary with fewer than 10 direct dependencies:

- **Mode A (native engine, Component #6, Zone 1):** A compact Go agent loop runs in Zone 1, calls models through the **Provider** seam (Contract C4), and dispatches file and shell calls to a Zone 3 **WorkspaceExecutor** (Contract C2, specified in [workspaces-and-security.md](./workspaces-and-security.md)).
- **Mode B (harness workers, Component #13, Zone 3):** Unmodified external CLI harnesses (Claude Code, `opencode`, Codex, ACP agents) run inside Zone 3 behind thin per-harness adapters (**HarnessAdapter**, canonical Contract C1) and an optional **Workspace relay (`wsd`, Component #14, Zone 3, Contract C9)**.

All model traffic exits through the Zone 2 **ModelGateway** seam (Component #9), which holds real API keys, routes native provider protocols to preserve prompt caching, and emits attributed **Usage records** (Contract C8). Each session's single actor writes an append-only three-layer **Trajectory log** (Component #7, Contract C6), and **Insights** (Component #8) computes cost, cache alarms, budgets, and conformance read-only (**the checker is never the writer**).

Related docs (see [README.md](./README.md)):
- Layer B entities, edges, and operations: [execution-model.md](./execution-model.md)
- Lifecycle states, sleep/wake, inbox coalescing, and guardrails: [lifecycle-and-scaling.md](./lifecycle-and-scaling.md)
- Layer D `AgentSpec`, `HarnessDescriptor`, and policy compilation (C7, C10): [agent-design.md](./agent-design.md)
- Workspaces, isolation (`I0–I4`), `WorkspaceExecutor` (C2, Component #15), and perimeter trust: [workspaces-and-security.md](./workspaces-and-security.md)
- Surfaces, C5 API, Approval Bridge, and `TrackerLink`: [surfaces-and-seams.md](./surfaces-and-seams.md)

---

## 1. Execution Modes and Closed Telemetry Loop

| Axis | Mode A · Native Go Engine | Mode B · Monolithic Harness Worker |
| --- | --- | --- |
| **Loop location** | Zone 1 (trusted control plane) | Zone 3 (untrusted execution) |
| **Model path** | Zone 1 -> C4 `Provider` -> Zone 2 `ModelGateway` | Harness (placeholder key) -> Zone 2 `ModelGateway` |
| **Tool path** | Zone 1 -> C2 `WorkspaceExecutor` ([workspaces-and-security.md](./workspaces-and-security.md)) -> Zone 3 executor | Built-in harness tools (hooks + OS/sandbox path policy) |
| **Needs `wsd`?** | **No** | Optional (hooks, local MCP relay, zero-token watchers, PTY) |
| **Idle footprint** | **~0.6 MB** RAM (measured at 100 idle sessions); 0 FDs with lazy DB closing | **0 MB** RAM while `Sleeping` (process reaped) |
| **Wake / turn latency** | **< 10 ms** wake (target; lazy actor reopens `session.db`) | Claude Code (measured): **~0.9 s** warm turn in live worker, **~1.0–1.6 s** `--resume` wake to first turn (trimmed), **~3.2 s** cold trimmed turn, **~6 s** default cold turn; `opencode` **< 1 s** (claimed) |
| **Policy fidelity** | Exact enforcement of every knob | Best-effort via C7 profile; unsupported knobs emit `policy.gap` |

```mermaid
flowchart LR
  subgraph Z1["Zone 1 · Trusted control plane (static Go)"]
    ORC["3 Orchestrator<br/>(C1 dispatch)"]
    ENG["6 Native engine, Mode A<br/>(C4 Provider seam)"]
    REG["2 Agent registry actor<br/>(single writer)"]
    TL["7 Trajectory log<br/>(session.db · C6)"]
    INS["8 Insights (read-only)<br/>cost, alarms, conformance"]
  end
  subgraph Z2["Zone 2 · Trusted perimeter (real keys)"]
    MG["9 ModelGateway seam<br/>(native passthrough · C8)"]
    SM["12 SandboxProvider<br/>(liveness & PTY authority)"]
    MCP["11 MCP proxy"]
  end
  subgraph Z3["Zone 3 · Untrusted execution (placeholder creds)"]
    HND["15 WorkspaceExecutor<br/>(C2, workspaces-and-security)"]
    ADP["13 HarnessAdapter +<br/>unmodified harness (Mode B)"]
    WSD["14 Workspace relay, wsd<br/>(optional; always Zone 3)"]
  end
  subgraph EXT["External sinks"]
    OTLP["OTLP GenAI export<br/>(gen_ai.* spans)"]
  end

  ORC -- "Mode B dispatch" --> SM
  SM -- "launch / liveness" --> ADP
  ENG -- "C4 HTTP" --> MG
  ENG -- "C2 tool calls" --> HND
  ADP -- "model calls" --> MG
  ADP --- WSD
  WSD -- "C9 outbound outbox<br/>(always trusted: false)" --> REG
  WSD -- "local MCP" --> MCP
  MG -- "C8 usage records" --> REG
  REG -- "append-only" --> TL
  TL --> INS
  TL -- "async export" --> OTLP
  INS -- "budget breakers" --> ORC

  classDef z1 fill:#fef9c3,stroke:#a16207,color:#422006
  classDef z2 fill:#f3e8ff,stroke:#7e22ce,color:#2e1065
  classDef z3 fill:#fee2e2,stroke:#b91c1c,color:#450a0a
  classDef ext fill:#dbeafe,stroke:#1d4ed8,color:#0b1b3f
  class ORC,ENG,REG,TL,INS z1
  class MG,SM,MCP z2
  class HND,ADP,WSD z3
  class OTLP ext
```

---

## 2. Canonical Contract C1 and the `HarnessAdapter` Seam

Harness-specific code lives strictly inside thin per-harness adapters (~100 lines target per CLI). Adding a new harness requires pure data plus an adapter wrapper, with zero control-plane schema changes. This section is the single canonical definition of **Contract C1**.

### Pure-Data `HarnessDescriptor`

Each adapter registers a `HarnessDescriptor` consumed by the Policy Compiler (Component #5, [agent-design.md](./agent-design.md)):

```text
HarnessDescriptor {
  harness_id:       string
  loop_location:    "control_plane" | "workspace"
  instruction_file: string
  slots:            { context_window, compaction, tool_allowlist, output_cap, model_override }
  capabilities:     { steer, interrupt, pty_attach, fork, native_resume, permission_stdio }
}
```

### Canonical C1 Methods (`HarnessAdapter`)

| Method | Signature & Contract |
| --- | --- |
| **`StartOrWake`** | `StartOrWake(agent_id, session_id, native_id, wake_mode, policy_profile, lease_token)`<br>Acquires the **single-writer session lease (Component #2)** before spawning. The control plane (Zone 1) compiles the launch spec and C7 `policy_profile`; the adapter (Zone 3) only executes it and emits `policy.gap` for unhonoured knobs. |
| **`RunTask`** | `RunTask(agent_id, task_id, idempotency_key, inbox_batch) -> stream + outcome`<br>Emits normalized C6 lifecycle, trajectory, and **delta** usage envelopes from the wrapper (preserving unknown native types in raw payload). Outcome: `{status: completed \| failed \| rejected \| canceled, report (capped 2–8 KB), usage_delta, artifacts[]}`. |
| **`Deliver`** | `Deliver(agent_id, mode, urgency, body, idempotency_key, dedupe_key)`<br>Two orthogonal axes: **`mode`** (`steer \| follow_up \| park`) controls how the message relates to an active turn; **`urgency`** (`immediate \| batch \| passive`) controls whether it wakes a non-active agent. `steer` is a mode, never an urgency. When `capabilities.steer` is `false`, `mode: steer` falls back to `follow_up`. |
| **`Interrupt`** | `Interrupt(agent_id, expected_turn)`<br>Cooperatively stops the active turn while keeping the session and task open. Fenced by `expected_turn` so stale interrupts are no-ops. |
| **`CancelTask`** | `CancelTask(agent_id, task_id)`<br>Cooperatively ends one task with outcome `canceled` while keeping the agent alive. |
| **`Terminate`** | `Terminate(agent_id)`<br>Forcefully stops the agent's live OS process immediately. |
| **`RespondPermission`** | `RespondPermission(agent_id, request_id, allow \| deny, reason)`<br>Answers host-mediated tool prompts (`blocked {kind: approval}`) for harnesses with `permission_stdio`. |
| **`Sleep`** | `Sleep(agent_id)`<br>Gracefully exits the worker process to `0 MB` RAM while keeping native session ID and transcript intact on disk or in a Checkpoint. |
| **`AttachPTY`** | `AttachPTY(agent_id)`<br>Acquires the **single-writer session lease (Component #2)**, stops any active headless worker first, attaches an interactive PTY without disabling user slash commands, and releases the lease on exit. |
| **`Fork`** | `Fork(source_native_id, target_native_id)`<br>Creates an isolated conversation branch under a caller-chosen deterministic `target_native_id` without mutating the source transcript. |

### External Harness Adapter Matrix

| Harness | Control surface | `steer` | `interrupt` | `native_resume` | Notes |
| --- | --- | --- | --- | --- | --- |
| **Claude Code** | Long-lived `stream-json` NDJSON + `control_request` stdio; PTY attach | **Yes** | **Yes** (60 ms ack, measured) | `--resume <uuid>` | See Section 3 for the binding hybrid worker pattern and caveats. |
| **`opencode`** | HTTP API / SDK, `opencode acp` | **Yes** | **Yes** | `--session <id>` | Measured shared server ~11 MB/session amortized at 50 sessions (`335 -> 546–641 MB` RSS); wake < 1 s (claimed). **Must run `--standalone` inside jails/sandboxes** so its shared daemon cannot escape isolation. Avoid 185 MB/pane Bun TUI. |
| **Codex** | `codex app-server`, JSON events | Verify (`Q6.3`) | Verify (`Q6.3`) | Verify (`Q6.3`) | Community reports ~10 s full-context polling (`openai/codex #13733`, unverified); audit before onboarding so zero-token waiting is preserved. |
| **Generic ACP / stdio CLIs** | JSON-RPC over stdio/socket | By descriptor | By descriptor | By descriptor | Wrap in two-image layering for remote sandboxes: shared hands-only base image + thin per-harness layer pinned per profile. |

---

## 3. Claude Code Adapter: Hybrid Long-Lived `stream-json` Pattern

Measured against Claude Code CLI (`2.1.337`, Haiku-class model, OAuth login) across 54 headless turns and 33 sessions. Five operational consequences are binding on any adapter driving Claude Code.

### Hybrid Process Model: Warm `stream-json` + Sleep-on-Idle

Spawning one `-p --resume` process per turn pays ~1.0 s binary boot + ~1.2–1.5 s exit teardown every turn; keeping idle processes resident forever wastes ~500–700 MB per session (1.46 GB average after 20+ days, measured). The adapter combines both:

1. **Awake (`Active` / `IdleWarm`):** Run one long-lived child process per awake agent speaking NDJSON over stdin/stdout:
   ```bash
   claude -p \
     --input-format stream-json \
     --output-format stream-json \
     --verbose \
     --replay-user-messages \
     --permission-prompt-tool stdio \
     --permission-mode <mode> \
     --session-id <uuid> \          # or --resume <uuid> on wake
     --name <title> \
     --strict-mcp-config --mcp-config <explicit-or-empty-json> \
     --setting-sources "" --settings <hooks-or-empty> \
     --disable-slash-commands
   ```
   - `--verbose` is required with `-p` + `--output-format stream-json` (omitting it exits `rc=1`).
   - **Zero SDK runtime deps:** This NDJSON + `control_request`/`control_response` protocol *is* the Claude Agent SDK wire protocol; the Go control plane speaks it directly with stdlib JSON.
2. **Trimming without `--bare`:** `--bare` refuses OAuth logins (`rc=1`, `"Not logged in"`). Explicit trimming (`--strict-mcp-config`, `--setting-sources ""`, `--disable-slash-commands`) works with OAuth and cuts cold trimmed turn time to **~3.2 s** (`5.0k` cache write, `$0.0012`) vs. **~6 s** default cold (`28.0k` cache write, `$0.0058` — **~5× cheaper**, measured). Warm turns inside the long-lived worker run in **~0.9 s** (`0.87 s` measured, **3.4× faster** than `-p --resume`).
3. **Sleep-on-idle (`IdleWarm -> Sleeping`):** After the role's `IdleWarm` grace window (**1–2 min for workers, 5–15 min for interactive owners**; owned by [lifecycle-and-scaling.md](./lifecycle-and-scaling.md)) with no active turn or pending permission prompt, `Sleep` closes stdin and waits for clean exit (`rc=0`, ~4.3 s teardown; escalate `SIGINT` -> `SIGTERM`). RAM drops to **0 MB**. On 1-hour ephemeral cache plans (`ephemeral_1h_input_tokens`), a measured **9.43-minute** sleep retained a **99.6% cache hit** (`cw=83, cr=19,254`).
4. **Wake (`Sleeping -> Active`):** `StartOrWake` respawns the worker with `--resume <uuid>` (**~1.0–1.6 s** to first turn, trimmed) and concatenates all queued `Inbox` messages into one structured `user` NDJSON message (one turn, one prefix read).

```mermaid
stateDiagram-v2
  [*] --> Sleeping
  Sleeping --> IdleWarm : StartOrWake (--resume uuid, acquire lease)
  IdleWarm --> Active : RunTask (batched inbox user NDJSON)
  Active --> Active : Deliver(mode=steer) mid-turn user NDJSON
  Active --> IdleWarm : result (success / error_during_execution)
  IdleWarm --> Sleeping : IdleWarm grace expires (Sleep -> close stdin, release lease)
  IdleWarm --> Active : AttachPTY (stop headless worker first -> claude --resume uuid)
  Active --> Sleeping : Interactive PTY exits (release lease)

  note right of Active
    Orthogonal flag: blocked {kind: approval}
    emitted on control_request (can_use_tool);
    cleared by RespondPermission (control_response).
    Interactive PTY omits --disable-slash-commands.
  end note
```

### Binding Adapter Rules (Measured Caveats)

| Rule | Measured behaviour | Enforcement |
| --- | --- | --- |
| **Single-writer session lease** | Claude Code holds no lock on `<session_id>.jsonl`. Concurrent headless + interactive runs on the same ID both succeeded (`rc=0`) and created a silent `parentUuid` DAG fork, losing the headless turn on subsequent resumes. | **Component #2** enforces one active writer lease per native ID. `AttachPTY` **always stops the headless worker first**, runs interactive `claude --resume <uuid>` **without** `--disable-slash-commands` (so `/exit` and `/compact` work), and releases the lease on exit. |
| **Delta cost accounting** | `result.total_cost_usd` and `duration_api_ms` accumulate across turns within a process **and** across `--resume` invocations (measured: `$0.001186 -> $0.001774 -> $0.002020`, where turn 3 cost `$0.000246`). | Always compute `delta = max(0, cur_total - prev_total)` and **persist `prev_total` per native `session_id` across worker restarts** (or sum per-assistant `message.usage`). Never sum `result.total_cost_usd` directly. |
| **Steer vs. FollowUp** | Writing `{"type":"user",...}` to stdin mid-turn injects right after the active `tool_result` inside the running turn. | Support `Steer` natively via `Deliver(..., mode=steer)`, and hold `mode=follow_up` and `mode=park` in Zone 1's `Inbox` until `result` arrives so queued work never accidentally steers an active turn. |
| **Non-destructive interrupt** | `control_request` `{"subtype":"interrupt"}` acked in **60 ms**, aborted a running shell tool (~2.1 s), emitted `result/error_during_execution`, and kept the worker alive. `SIGINT` exited cleanly (`rc=0`, valid JSONL) in **34 ms**. | `Interrupt(agent_id, expected_turn)` sends `control_request` `interrupt` first and escalates to `SIGINT` only if unacked after 5 s. |
| **Host-mediated permissions** | `--permission-prompts host` alone auto-denies in headless mode; `--permission-mode manual --permission-prompt-tool stdio` pauses on `control_request` (`can_use_tool`). `acceptEdits` silently allowed in-cwd `Bash` redirection. | Drive headless `blocked {kind: approval}` strictly from `control_request` (`can_use_tool`) + `RespondPermission` (`control_response`). Do not treat `acceptEdits` as a shell block. For interactive PTY, poll `~/.claude/sessions/<pid>.json` (`status: waiting`) and hooks. |
| **Env hygiene & discovery** | Headless `stream-json` writes `~/.claude/sessions/<pid>.json` (`entrypoint: "sdk-cli"`) and inherits `TMUX`/`TMUX_PANE`. | Strip `TMUX` and `TMUX_PANE` from headless worker env and filter control-plane-owned PIDs in local session discovery to avoid duplicate listings. |
| **Deterministic fork** | `--resume <orig> --fork-session --session-id <new_uuid>` honored the caller's UUID with zero mutation of the original JSONL. | `Fork` uses `--fork-session --session-id <target_native_id>`. |

---

## 4. Workspace Relay (`wsd`) and Contract C9

`wsd` (Component #14) is a small static Go helper binary built from process-group (`Setpgid` / `Pdeathsig`), bounded-output spill, and watcher utilities. It is **optional** and **never used for Mode A**.

- **Responsibilities:** Receive harness hook callbacks (`PreToolUse`, `PostToolUse`, `PermissionRequest`, `Stop`, `PreCompact`); serve a local MCP endpoint relaying to the Zone 2 MCP proxy (keeping SaaS OAuth tokens outside Zone 3); run zero-token watchers (`check.sh`, CI, file watches); relay PTYs when not driven directly by the remote executor; buffer events in an at-least-once local outbox.
- **Crash recovery:** If `wsd` crashes, running harnesses stay alive; a restarted `wsd` re-adopts live child process groups and flushes unacknowledged outbox events.
- **Trust boundary (always Zone 3):** **`wsd` is always a Zone 3 component in every placement (local host, local OS jail, or remote sandbox).** It runs beside the harness, holds at most a workspace-scoped token (never real secrets), never compiles launch specs or policy profiles (Zone 1 compiles; Zone 3 only executes), and **is never authoritative for liveness, policy, or spend**. Authoritative liveness and `crashed` / OOM detection always come from the control plane's own process observation or `SandboxProvider`'s state stream (Zone 2, [workspaces-and-security.md](./workspaces-and-security.md)).

### Contract C9 (Relay Uplink)

| Property | Specification |
| --- | --- |
| **Direction** | Outbound HTTP-over-UDS stream from `wsd` -> Zone 1 C9 ingest endpoint (no inbound ports required into sandboxes) |
| **Transport & isolation** | Dedicated ingest-only Unix domain socket (`ingest.sock`, mode `0600` inside a `0700` directory), strictly separate from the control-plane `api.sock`. Both `c9ingest.Server.StartUnixSocket` and `bwrap` path validation reject symlinks, symlinked ancestor directories, hardlinked sockets (`st_nlink != 1`), non-sockets, and canonical-path or `os.SameFile` collisions with `api.sock`/`broker.sock`/`YOKE_SOCKET` fail-closed. Inside `bwrap` jails, only that single UDS file is mounted read-only (`--ro-bind`) at `/run/yoke/ingest.sock` with a single-file Landlock `LL_RW` rule so `AF_UNIX` `connect()` succeeds while `chmod` on the shared host socket inode fails with `EROFS`; `wsd` disables proxy env resolution (`Proxy: nil`) so in-jail egress proxies never intercept C9 traffic. |
| **Route allowlist** | Exposes only `POST /v1/c9/sessions/{session_id}/events`, `POST /v1/c9/sessions/{session_id}/keepalive` (or `POST /v1/c9/keepalive`), and `GET /v1/c9/health`. Every other route or method on `ingest.sock` (including `/v1/approvals/{nonce}`, `/v1/sessions`, and `/v1/agents/...`) returns `403 Forbidden`. |
| **Token scoping** | Per-workspace 256-bit `crypto/rand` bearer token (`yoke_c9_<64-hex>`) minted by Zone 1's `IngestTokenRegistry` per `(workspace_id, session_id, agent_id)` with a default 24 h TTL (`WithTokenTTL` / `ExpiresAt` + `RevokeExpired`), compared in constant time (`crypto/subtle.ConstantTimeCompare`), and automatically revoked on session archive, sleep, terminate, or agent retire (`Revoke` / `RevokeSession`). Revocation and expiry are re-checked atomically under per-token serialization immediately before persisting events or recording keepalives (eliminating slow-body in-flight TOCTOU). Missing tokens return `401 Unauthorized`; invalid, expired, revoked, or cross-session tokens return `403 Forbidden`. Presenting any C9 ingest token (across all `Authorization` headers case-insensitively, all `X-Yoke-Wsd-Token` headers, all `?token=` query params, or all `yoke_auth` cookies) to the main control-plane API (`internal/api`) or Web server (`internal/web`) returns `403 Forbidden` on every route (including approvals and loopback requests). |
| **Delivery & outbox** | At-least-once with monotonic positive `seq` (`1 <= seq < math.MaxInt64`) per `relay_session_id` and explicit Zone 1 `ack_seq` responses. Zone 1 serializes per-token ingest, tracks up to `256` distinct `relay_session_id` high-water marks without evicting active entries (returning `429 Too Many Requests` when full so replay attacks cannot evict deduplication state), and deduplicates retries (`seq <= last_acked`) without double-storing. `wsd` validates event fields locally, bounds all metadata fields (`type`, `harness`, `task_id`, `native_ref`) and payload bytes fail-closed within `max_entry_bytes` / `max_total_bytes` (default `512` entries / `512 KiB` total / `16 KiB` per entry with 25% head + 75% tail payload truncation and oldest-entry eviction on overflow), rotates `relay_session_id` cleanly if `ack_seq` reaches `math.MaxInt64`, uses a stable `emit-direct` relay ID for one-shot `wsd emit` calls, probes/drops permanently rejected head events on multi-event `400`/`413` responses to prevent head-of-line deadlocks, and retries with exponential backoff on disconnect or `429`. |
| **Trust flag & identity** | Zone 1 inspects raw JSON keys to reject duplicate or case-variant spoofed `session_id`/`agent_id` fields with `403 Forbidden`, unconditionally overwrites `trusted: false` and `layer: harness` on every stored/forwarded C6 `adapter.Event` (ignoring any `"trusted": true`, non-harness `layer`, or untrusted `turn_seq` sent by `wsd`), and stamps authoritative `session_id` and `agent_id` from the validated token binding. Trajectory writes reject archived (`ErrSessionArchived`) or non-existent sessions without creating orphan session databases, pin loaded actors safely against concurrent archive/idle-close teardown, and never mutate supervised agent liveness, orchestrator `turnSeq`, policy, approvals, or spend ledgers. |
| **Rate, size & malformed caps** | Per-token token-bucket rate limiter (default `20` events/sec, burst `40`) charges immediately after authentication—before parsing request bodies or serving `/health` or `/keepalive`—and charges remaining items on multi-event batches, returning `429 Too Many Requests` (`Retry-After: 1`) when exceeded. Hard HTTP body cap (`64 KiB` via `http.MaxBytesReader`), streaming bounded JSON array decoding (stopping past `32` events and incrementing `OversizedDropped` by `1` per rejected batch), and `16 KiB` single-event cap return `413 Request Entity Too Large`. Malformed JSON, invalid timestamps, bad field types, negative `turn_seq`, duplicate JSON keys, and missing required fields are dropped and counted via atomic `Stats()` counters (`Accepted`, `Deduplicated`, `Keepalives`, `MalformedDropped`, `OversizedDropped`, `RateLimited`, `ForbiddenRejected`, `UnauthorizedRejected`) without crashing or panicking the daemon. |
| **Keepalives** | Application keepalive frames every **60–120 s** (default `60 s`, configurable via `--keepalive` / `YOKE_WSD_KEEPALIVE`) across C2/C5/C9 ([workspaces-and-security.md](./workspaces-and-security.md)) to survive intermediate load-balancer idle timeouts. Keepalives record visibility timestamps only and never drive agent liveness. |
| **Invocation & env hygiene** | `yoke __wsd` (also exposed as `yoke wsd` and standalone `cmd/wsd`) is intercepted by `wsd.MaybeRunWSD()`, enabling `/run/yoke/jail-exec __wsd [run\|emit]` inside `bwrap` jails without installing extra host binaries while capping `GOMAXPROCS(1)` for tight cgroup `pids.max` ceilings. `agentproc.SanitizeHarnessEnv` and `StripCrossHarnessCreds` strip ambient `YOKE_INGEST_SOCKET`, `YOKE_WSD_TOKEN`, and `YOKE_WSD_INGEST_SOCKET`, and `bwrap` rejects forbidden host control-plane env keys (including `YOKE_INGEST_SOCKET` and `YOKE_SOCKET`) case-insensitively. `wsd` reads only explicitly injected Zone 3 `YOKE_WSD_*` variables (`YOKE_WSD_INGEST_SOCKET`, `YOKE_WSD_TOKEN`, `YOKE_WSD_SESSION_ID`, `YOKE_WSD_HOOK_SOCKET`, `YOKE_WSD_OUTBOX_PATH`, `YOKE_WSD_KEEPALIVE`), exits cleanly on `SIGTERM`/`SIGINT` with a bounded final flush without signaling sibling harness processes, and does not implement local MCP proxying. |

---

## 5. Mode A Native Engine (Component #6) and C4 `Provider` Seam

Mode A evolves the control plane's native Go agent loop into a high-density, exact-policy worker (< ~1,000 lines for policy controls, hot-reloadable toggles, zero heavy LLM framework libraries in Zone 1). Measured idle memory is **~0.6 MB per session** (`21.6 MB -> 82 MB` across 100 idle sessions), with 0 idle FDs once lazy `session.db` closing is active.

### Context and Routing Techniques

- **Small toolset and hard caps:** 5-tool leaf surface; bounded tool output retaining **25% head + 75% tail** (`32 KB` / `2,048` lines for shell, `8 KB` subagent, `2 KB` worker report) with `/tmp` spill files.
- **Role-tiered compaction & memory flush:** Separate ceilings for long-lived owners (400–500k tokens) vs. leaf workers (900k tokens), flushing durable facts to `MEMORY.md` before compacting.
- **Prefix stability:** Frozen instruction epochs with tail deltas, up to 4 cache breakpoints, `prompt_cache_key`, cache-warm compaction summaries, and lazy skill/MCP loading (CodeMode for large tool catalogs).
- **Optional tiered sidekick/scout routing:** Routing routine read/search sub-steps to a cheaper sidekick model can cut cost on long tasks (directional benchmark: `-37%` overall, `-46%` on long tasks, but `+34%` to `+73%` overhead on short tasks across 4 cached tasks). Keep behind a hot-reloadable toggle until validated by the conformance suite.

### Contract C4 (`Provider` Seam)

```go
type Provider interface {
    GenerateStream(ctx context.Context, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error)
    ContextWindow(model string) int
}
```

The default implementation uses Go stdlib HTTP speaking native provider APIs directly to the `ModelGateway` seam, preserving minimal Zone 1 dependencies while keeping official provider Go SDKs a reversible swap behind C4. Mode A dispatches filesystem, git, and shell operations to Zone 3 through **Contract C2 (`WorkspaceExecutor`)** and **Component #15**, both specified in [workspaces-and-security.md](./workspaces-and-security.md).

---

## 6. `ModelGateway` Seam (Component #9) and Cache Economics

Zone 3 workers hold only placeholder tokens and point provider base URLs (`ANTHROPIC_BASE_URL`, etc.) at Zone 2's **`ModelGateway`** seam. Real provider keys stay in Zone 2.

- **Generic default:** Direct native provider HTTP passthrough (`/anthropic/v1/messages`, `/openai/v1/responses`, Gemini) or a thin local passthrough proxy.
- **Why native passthrough is mandatory:** Translation proxies (e.g., routing Anthropic models through OpenAI-compatible `/v1/chat/completions`) frequently drop or fail to inject provider cache markers—measured **0% cache reads** on an OpenAI-compatible route vs. **99.9% cache reads** (`25,509 / 25,509` tokens, latency `2.07 s -> 0.70 s`) on native passthrough. Over 100 calls at 300k context, Sonnet-tier arithmetic is **~$60 uncached vs. ~$4.25 cached (estimate)**.
- **Required seam capabilities:**
  1. **Strict provider pinning:** Prevent silent cross-provider failover from invalidating prompt caches.
  2. **Per-request attribution headers:** Tag every call with `agent_id`, `task_id`, `session_id`, `role`, and `harness` so gateway usage logs reconcile directly into Contract C8.
  3. **Optional marker injection:** For harnesses that cannot emit native cache breakpoints, the gateway injects breakpoints per role (4-breakpoint placement); OpenAI-only targets remain an explicit fallback route.

### Prompt-Cache TTL Policy and Swarm Cost Levers

Standard Anthropic prompt-cache pricing charges **`1.25×`** for 5-minute TTL writes, **`2×`** for 1-hour TTL writes, and **`0.05×`** for cache reads (each read resets the timer).

| Role / idle pattern | Policy | Rationale |
| --- | --- | --- |
| **Active workers / tight loops** | 5-minute TTL (`1.25×` write) | Turns arrive seconds apart; avoids `2×` write premium. |
| **Interactive owners / parked roots** | 1-hour TTL (`2×` write) or `max_tokens: 0` keep-alive | Survives 5–60 min human/subagent gaps without cold re-prefill. |
| **Multi-day sleeping agents** | No keep-warm; lazy **`Rollover`** when cold transcript is large | Re-reading a 400k cold transcript costs ~20× more than a 10–20k `Rollover` summary (**estimate**). While short and warm, `--resume` wins (measured: `$0.00031` 4-turn warm resume vs. `$0.00127` fresh seeded rollover). Threshold tuning is tracked in [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) (`Q2.1`). |

**Four swarm-wide cost levers:**
1. **Prefix hygiene:** Freeze instruction epochs, trim old tool output only at compaction boundaries, and ignore Claude Code's measured **Turn-2 rewrite quirk** (~1,850 tokens rewritten once on Turn 2 before Turn 3+ drops to 70–110 tokens) in cache alarms.
2. **Trimmed headless workers:** Disabling unneeded MCP servers, plugins, and slash commands cuts Claude Code cold cache writes ~5× (`28.0k -> 5.0k`, measured).
3. **Batched reporting chains (estimate):** Even with a `2 KB` report cap, waking a 150k-token parent costs ~$0.015/hop warm vs. **$0.375–$0.75/hop cold** (Sonnet/Opus list prices; 3 cold hops = `$1.13–$2.25`). Deliver worker completions with `urgency: batch` so parents wake once per batch.
4. **Wake-storm smoothing (estimate):** 30 simultaneous cold wakes at 150k context emit `4.5M` cache-write tokens in seconds (`$11–$22` burst + provider rate-limit risk). Bound with the wake queue and per-role concurrency caps ([lifecycle-and-scaling.md](./lifecycle-and-scaling.md)).

---

## 7. Trajectory Log (C6), Usage Record (C8), and Insights (#8)

### Trajectory Log (Component #7 · Contract C6)

Each session stores its append-only Trajectory Log in dedicated tables inside its own `session.db` (WAL SQLite). Only that session's single actor goroutine writes to it (zero multi-writer contention), and the file handle closes while `Sleeping` (0 open FDs).

| Layer | Purpose | Canonical event types |
| --- | --- | --- |
| **1 · Lifecycle** | Agent, task, and turn state transitions | `agent.spawned`, `agent.slept`, `agent.woke`, `agent.blocked`, `agent.resumed`, `agent.rolled_over`, `agent.handed_off`, `agent.retired`, `task.created`, `task.completed`, `task.failed`, `task.rejected`, `task.canceled`, `turn.started`, `turn.checkpointed`, `pr.opened` |
| **2 · Trajectory** | Normalized agent actions | `llm.request`, `llm.response`, `tool.called`, `tool.result`, `message.sent`, `message.received` |
| **3 · Harness** | Platform interventions & efficiency | `compaction.completed` (before/after tokens), `cache.hit`, `cache.miss` (`ttl_expiry \| prefix_mutation \| provider_failover`), `output.truncated`, `wake.triggered`, `policy.gap`, `retry.attempted`, `escalation.raised`, `budget.tripped` |

```json
{
  "schema_version": "c6/v1",
  "event_id": "evt_01J...",
  "seq": 104,
  "timestamp": "2026-12-07T06:15:02.140Z",
  "layer": "harness",
  "type": "cache.miss",
  "agent_id": "agent:platform/runtime/worker-1",
  "task_id": "task_01J...",
  "session_id": "ses_01J...",
  "turn_seq": 14,
  "harness": "claude-code",
  "native_ref": "jsonl:line:842",
  "trusted": true,
  "payload": { "reason": "ttl_expiry", "idle_seconds": 412, "cache_write_tokens": 148200 }
}
```

- Consumers accept current and previous `schema_version` and preserve unknown `type`s.
- `native_ref` points back to the harness's authoritative store (native transcripts remain authoritative; the mirror rebuilds on resume).
- **OTLP GenAI export:** An async exporter maps C6 records to standard OpenTelemetry `gen_ai.*` spans for any OTLP-compatible observability backend.

### Usage Record (Contract C8) and Delta Accounting

```json
{
  "schema_version": "c8/v1",
  "record_id": "usg_01J...",
  "timestamp": "2026-12-07T06:15:03.900Z",
  "agent_id": "agent:platform/runtime/worker-1",
  "task_id": "task_01J...",
  "session_id": "ses_01J...",
  "turn_seq": 14,
  "role": "owner",
  "harness": "claude-code",
  "provider": "anthropic",
  "model": "claude-sonnet-5-5",
  "route": "native",
  "input_tokens": 1200,
  "output_tokens": 640,
  "cache_read_tokens": 146800,
  "cache_write_5m_tokens": 0,
  "cache_write_1h_tokens": 1200,
  "cost_usd": 0.0154,
  "cost_source": "gateway",
  "latency_ms": 1420,
  "gateway_overhead_ms": 19,
  "tagged": true
}
```

- **Delta accounting (binding):** Harness wrappers that receive cumulative totals (such as Claude Code's `result.total_cost_usd` and `duration_api_ms`, where naive summation overstated measured 54-turn spend by 60%: `$0.1238` vs. `$0.0773` actual) must emit `delta = max(0, cur_total - prev_total)` with **`prev_total` persisted per native `session_id` across worker restarts**, or compute from per-assistant `message.usage`.
- **Reconciliation:** `ModelGateway` usage records (`cost_source: "gateway"`) are authoritative for billing; adapter deltas drive real-time turn breakers until gateway records arrive. Untagged gateway spend triggers an Insights alarm.

### Insights: Cost, Budgets, and Conformance (Component #8 · Read-Only)

Insights reads C6 and C8 and never mutates session history:

1. **Cost attribution & budget breakers:** Rolls up spend per `Agent`, `Task`, `Tag`, role, harness, and model; feeds Zone 1 rolling rate/USD breakers, carved parent-to-child sub-budgets, and the global daily breaker.
2. **Cache and hygiene alarms:** Flags long sessions dropping below **80% input from cache** with root cause (`ttl_expiry`, `prefix_mutation`, `provider_failover`, missing markers); surfaces noisy tool outputs, wasted polling, and the cost of `policy.gap` events.
3. **10-task conformance suite:** A small (~150-line) Go runner reusing the usage ledger and byte-exact HTTP cassettes to vet `(harness, policy profile)` pairs before promotion. Each run checks:
   - **Cache hit rate ≥ 80%** on multi-turn tasks;
   - **Report-cap enforcement** (worker reports stay within the configured 2–8 KB cap);
   - **Blocked-path write prevention or diff-gate catch** (`ro_paths` / `denied_paths` violations are prevented or caught before promote);
   - **Policy-gap accounting**, **compaction recall** on held-out questions, and **Mode A vs. external harness** cost comparisons.

---

## Decisions

| ID | Decision | Status | Rationale | Alternatives rejected |
| --- | --- | --- | --- | --- |
| D6.1 | Drive awake Claude Code agents via one long-lived `stream-json` worker per session and sleep-on-idle to `0 MB` | agreed | Measured `~0.9 s` (`0.87 s`) warm turns (3.4× faster than `--resume`), unlocks native mid-turn steer, 60 ms interrupt, and stdio permission gating while preserving 99.6% cache hits across 9.4 min sleeps | One `-p --resume` process per turn; keeping idle processes resident forever |
| D6.2 | Enforce a single-writer session lease (Component #2); `AttachPTY` stops the headless worker first | agreed | Prevents silent JSONL `parentUuid` DAG forks and lost turns observed when headless and interactive CLIs share one native session ID | Concurrent headless and interactive access on one session ID |
| D6.3 | Compute per-turn cost via delta (`max(0, cur_total - prev_total)` with `prev_total` persisted per native `session_id`) or per-assistant usage, reconciled against `ModelGateway` C8 records | agreed | Streaming CLIs report cumulative `total_cost_usd` across turns and resumes; naive summation trips budget breakers prematurely | Summing `result.total_cost_usd` directly; hardcoded flat model pricing |
| D6.4 | Canonicalize C1 with orthogonal `Deliver(mode, urgency)` (`mode = steer \| follow_up \| park`; `urgency = immediate \| batch \| passive`) and separate `Interrupt`, `CancelTask`, and `Terminate` calls | agreed | Supports native `Steer` on Claude Code without polluting `urgency` or conflating three distinct control verbs; holding `follow_up`/`park` in Zone 1 until `result` prevents accidental mid-turn steers | Combined `Cancel(kind)`; treating `steer` as an urgency value; disabling Claude Code steer |
| D6.5 | Trim headless Claude Code workers with explicit empty/scoped MCP, settings, and slash-command flags (plus stripping `TMUX`/`TMUX_PANE`) instead of `--bare` | agreed | `--bare` breaks OAuth logins; explicit trimming cuts cold turns from ~6 s to ~3.2 s and cold cache writes ~5× (`28.0k -> 5.0k`) without breaking auth | Passing `--bare`; launching workers with full interactive plugin/MCP configs |
| D6.6 | Speak Claude Code's `stream-json` + `control_request` NDJSON protocol directly from Go stdlib | agreed | Matches the Agent SDK wire protocol with zero Node or Python runtime dependencies in Zone 1 | Embedding Node or Python agent SDK runtimes in Zone 1 |
| D6.7 | Keep `wsd` optional (unused in Mode A), always a Zone 3 component (`trusted: false` on C9 in every placement), and never authoritative for liveness, policy, or spend | agreed | Ensures a compromised or OOM-killed harness/sandbox cannot fake liveness, compile policy, widen egress, or tamper with budgets | Treating `wsd` as Zone 1/2 or trusted locally; making `wsd` authoritative for liveness |
| D6.8 | Default `ModelGateway` to direct native provider HTTP passthrough with strict provider pinning and per-agent/task attribution headers | agreed | Preserves native prompt caching (99.9% measured vs. 0% on OpenAI-compat translation) and prevents silent failover cache busts | Routing all providers through an OpenAI-compatible translation proxy |
| D6.9 | Set prompt-cache TTL per role (`5m` active loops, `1h` or keep-alive for interactive owners, lazy `Rollover` for large multi-day cold transcripts) | agreed | Aligns `1.25×` vs. `2×` write multipliers to expected idle gaps and avoids paying cold re-prefills on huge transcripts | One global cache TTL; unconditional keep-warm; unconditional cold `--resume` |
| D6.10 | Store the 3-layer Trajectory Log (C6) per session in `session.db` (single actor writer, async OTLP GenAI export) and keep Insights (#8) strictly read-only | agreed | Eliminates multi-writer SQLite contention, drops idle FDs to 0 while sleeping, and prevents feedback loops between checker and ledger | Shared global event SQLite DB; letting Insights mutate session state |
| D6.11 | Keep Go stdlib HTTP behind the 2-method C4 `Provider` seam for Mode A; gate tiered sidekick/scout routing and harness profiles on the 10-task conformance suite (incl. cache, report-cap, and blocked-path checks) | agreed | Preserves minimal Zone 1 deps while keeping official Go SDKs reversible; directional sidekick benchmarks added overhead on short tasks | Importing heavy LLM framework libraries into Zone 1; shipping unmeasured harness profiles |
| D6.12 | `Deliver(mode: steer)` to a harness without `capabilities.steer` falls back to `follow_up`, and the response reports the `effective_mode` | agreed | Callers learn what actually happened instead of assuming a mid-turn steer landed. | Rejecting the delivery; silently downgrading. |
| D6.13 | Conformance runs the real harness binaries against a replay model server and asserts outcomes (C6 events, task outcome, report size cap, blocked-path enforcement, cost delta), never byte-exact recordings of harness output. Each result records how it was enforced (`native\|gate\|gap`); an isolation gap caps a task at `GAP`, and a post-hoc diff never counts as enforcement. A separate jail tier runs adversarial probes, each with a mutation control, on a real kernel in CI | agreed | Harness output changes between versions, so byte-exact recordings break on every upgrade without catching regressions. Recording the enforcement tier keeps a detected-after-the-fact result from passing as prevention. | Byte-exact cassettes gating CI; scoring a task PASS because a later diff caught the write. |

## Open questions

*(Rollover threshold is owned by [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) `Q2.1`.)*

| ID | Question | Blocking? | Leaning |
| --- | --- | --- | --- |
| Q6.1 | For OpenAI-only targets or harnesses that omit native `cache_control` markers, should `ModelGateway` default to a built-in proxy injector or a thin 4-breakpoint middleware plugin? | M2 | Use proxy built-in injection where available; fall back to a thin 4-breakpoint plugin matching `opencode`'s rules |
| Q6.2 | Should Mode A's native Go engine (with optional tiered sidekick/scout routing) become the default worker harness long-term, or stay alongside Claude Code and `opencode` by task type? | no | Decide after 10-task side-by-side cost and quality benchmarks across Mode A, trimmed Claude Code, and `opencode` |
| Q6.3 | Does Codex (`codex app-server`) poll with full context (~10 s, `openai/codex #13733`), and does it support non-destructive interrupt and resume? | no | Audit Codex source before onboarding; block onboarding if it violates zero-token waiting |
| Q6.4 | Should the 10-task conformance runner run live provider calls on demand only, or gate CI via recorded byte-exact HTTP cassettes? | resolved (`D6.13`) | CI runs the real harness against a replay model server and asserts outcomes; live provider runs stay on demand, and a harness binary CI can't install is skipped with a clear message. |
