# YOKE — Architecture & Systems Design Specification

**YOKE** (**T**erminal **A**gentic **W**orkflow **L**oop) is a single-binary **Go** (`CGO_ENABLED=0`) agentic runtime, server-rendered Light/Dark Web UI, inline terminal UI, and multi-session control plane ("harness of harnesses").

YOKE solves the two structural failure modes of agentic runtimes at the systems layer:
1. **Crash fragility & unsafe tool replay**: Every session runs on an explicit, SQLite-enforced **3-tier append-only state machine** (`submissions` $\to$ `runs` $\to$ `steps`) with passive crash recovery — unacknowledged side-effecting tool calls are **never** silently re-executed on restart.
2. **Unbounded context rot**: Core execution exposes **5 leaf OS tools** (`read`, `write`, `edit`, `bash`, `view_image` bounded at `32 KB` / `2,048` lines) + lazy `SKILL.md` indexing (zero upfront MCP schema tax), isolated `git worktree` workers returning `<= 2 KB` completion notices, zero-token `check.sh` shell gates, and auto-archived `--target fresh` `HEARTBEAT_OK` audits.

---

## 1. Locked Technology Stack

| Layer | Implementation | Engineering Rationale |
| :--- | :--- | :--- |
| **Binary & SQLite** | **Go 1.23+** (`CGO_ENABLED=0`) + **`modernc.org/sqlite`** | Static single binary (`~/.local/bin/yoke`), embedded web assets (`embed.FS`), zero CGO/Node runtime dependencies. |
| **Storage Isolation** | **`sessions/<id>/session.db`** (WAL) + **`daemon.db`** | `MaxOpenConns(1)` writer per session eliminates cross-session lock contention; `daemon.db` indexes sessions, schedules, rate buckets, and USD usage. |
| **Model Router** | **`RouterProvider`** (`gemini`, `anthropic`, `openai`, `local`) | Native SSE streaming across Google Gemini (`thinkingLevel` `minimal..xhigh`), Claude (`thinking.budget_tokens`), OpenAI, local `vLLM`/`llama-swap` (`chat_template_kwargs.enable_thinking`), and custom `[[providers]]`/`[[models]]`. |
| **Web UI** | **Go `html/template` + HTMX + SSE + KaTeX + Mermaid** | Claude.ai-inspired Light (default) / Dark toggleable UI, 4-bucket left sidebar, post-send `⚡ Steer`, `+ Add session` / `+ Add bot`, and 9-part right Session Details drawer. |
| **Web & IPC Security** | **`api.sock` (`0600`) + `CrossOriginProtection` + `Host` Guard** | Password-free access over localhost, LAN, and WireGuard while blocking browser CSRF and DNS-rebinding attacks. |
| **Terminal & Editor** | **Inline TUI (`DEC 2026`) + ACP JSON-RPC 2.0** | Native scrollback preservation (no alt-screen) synced live with Web UI, plus `yoke acp` over stdio for editors. |

---

## 2. End-to-End Architecture & Deadlock-Free Admission Control

```mermaid
flowchart TB
    subgraph Frontends["1. Frontends (Single Static yoke Binary)"]
        WebUI["Claude-Style Web UI (Light/Dark)<br/>(+ Add session / + Add bot / Steer / SSE)"]
        TUI["Synced Inline TUI<br/>(Commit-Above-Viewport + DEC 2026)"]
        CLI["CLI & Batch / ACP<br/>(yoke bots / sessions / setup / acp)"]
    end

    subgraph Daemon["2. yoke.service Control Plane (api.sock + HTTP)"]
        SM["SessionManager & Scheduler<br/>(Semaphores, Rate Breakers, 720h Idle Auto-Archive)"]
        Actors["Per-Session Actors<br/>(Pinned Bots, Ad-hoc Sessions, Git-Worktree Workers, Fresh Heartbeats)"]
        Engine["Turn & Subagent Engine<br/>(Tail-Delta MEMORY.md + 500k CoS / 900k Worker & Subagent Compaction)"]
        Router["Multi-Provider Router<br/>(Gemini / Claude / OpenAI / Local vLLM + Custom TOML)"]
    end

    subgraph Storage["3. Durable Storage & Plain-Directory Workspaces"]
        DaemonDB[("daemon.db<br/>sessions_index, schedules,<br/>rate_events, usage_ledger")]
        SessionDB[("sessions/{id}/session.db<br/>Append-Only 3-Tier State Machine")]
        Templates["~/yoke/templates/{name}/<br/>Plain-Dir Bot Templates (chief-of-staff)"]
        Bots["~/yoke/bots/{slug}/<br/>Git-Init Bot Repos + .yoke/session.json"]
        Worktrees["worktrees/{id}/<br/>Isolated Worker Git Worktrees"]
    end

    WebUI & TUI & CLI <--> SM
    SM <--> DaemonDB
    SM --> Templates
    Templates -.->|"Copy + git init + commit"| Bots
    SM --> Actors --> Engine
    Engine <--> SessionDB
    Engine --> Router
    Engine --> Bots & Worktrees
```

### Deadlock-Free Concurrency & Loop Breakers
```mermaid
flowchart LR
    Step["Agent Step"] --> Kind{"Session Kind?"}
    Kind -->|"bot / worker / heartbeat"| Share["Acquire api_model_share (5 of 8)"] --> Model["Acquire model_limit (8)"]
    Kind -->|"Interactive Web / TUI"| Model
    Model --> Stream["Stream Provider SSE -> Release model_limit Immediately!"]
    Stream --> ToolType{"Tool Type?"}
    ToolType -->|"spawn_agent / session_*"| Virtual["Virtual Orchestration Tool<br/>(0 Leaf Slots Held -> Zero Deadlock!)"]
    ToolType -->|"read / write / edit / bash / view_image"| Leaf["Acquire Per-Session leaf (8)<br/>+ Global tool_limit (16)"]
```

- **Per-Session SQLite Limits (`session_config`)**: `max_depth = 3` (nesting depth, `root = 0`), `max_agents = 4` (concurrent in-session subagents), `max_leaf_tools = 8` (concurrent leaf OS tools), `max_tool_rounds = 1024`, `provider_timeout_sec = 600`, `max_output_tokens = 65536`.
- **Rolling Hourly Breakers**: `api_create_limit = 20/hr` and `api_message_limit = 60/hr` prevent recursive worker-spawning or cross-session ping-pong storms; `daily_budget_usd` optionally gates non-interactive spend.

---

## 3. SQLite 3-Tier Append-Only State Machine & Settled Lifecycle

Every table in `session.db` enforces `PRAGMA recursive_triggers = ON` with `BEFORE DELETE` triggers forbidding both `DELETE` and `INSERT OR REPLACE`, plus `BEFORE UPDATE` triggers freezing any row once `settled_seq IS NOT NULL`. Monotonic sequence IDs come from `events_seq`.

```mermaid
stateDiagram-v2
    state "1. submissions (Partial Index: sub_queued)" as T1 {
        [*] --> queued: request / compact / message / report
        queued --> running: claim request or compact
        running --> answered: settled_seq
        running --> sub_failed: settled_seq
        running --> sub_cancelled: settled_seq
        queued --> delivered: steer / parked note / subagent report
        queued --> staled: settled_seq
        queued --> withdrawn: settled_seq
    }

    state "2. runs (Partial UNIQUE Index: runs_live per agent_id)" as T2 {
        [*] --> active: StartRun (lease.dirty = 1)
        active --> settling: cancel_requested_seq or draining
        active --> succeeded: normal finish (settled_seq)
        settling --> succeeded: settled_seq
        settling --> failed: settled_seq
        settling --> cancelled: settled_seq
    }

    state "3. steps (Partial Index: steps_open + repair_policy)" as T3 {
        [*] --> pending: model / tool / spawn / wait / compaction / finalization
        pending --> started: lease.dirty = 1
        started --> completing: execution returned
        completing --> settled: settled_seq
    }
```

### Derived Session State & Archiving Rules
`session_meta` stores **no** mutable `state` column; status is computed directly from `runs_live`, `steps_open`, and `sub_queued`:
- **`running`**: Active in-process runner is driving open runs/steps.
- **`paused`**: Unfinished runs/steps exist in SQLite with no runner (e.g., after daemon crash or restart). Waits for explicit **Resume**, which retries `repair_policy = 'safe'` steps (`model`, `read`, `view_image`, `session_list`, `session_read`) and fences `repair_policy = 'never'` steps (`write`, `edit`, `bash`, `spawn_agent`, mutating `session_*`) with `[INTERRUPTED_BY_RESTART]`.
- **`idle`**: `0` live runs and `0` open steps.
- **`settled` (Archive Prerequisite)**: `0` live runs + `0` open steps + `0` `queued`/`running` submissions + not `paused`. Both Go and SQLite trigger `trg_archive_requires_settled` reject archiving unsettled sessions with `"Archive needs a settled session. Stop or finish its work first"`.
- **Auto-Archival**:
  1. **Idle Auto-Archive (`-archive-after=720h`)**: Unpinned `settled` sessions with 30 days of inactivity are auto-archived (`0` disables).
  2. **Throwaway Schedules (`--target fresh`)**: Fresh heartbeat sessions auto-archive immediately upon settling.

### 3-Mode Mid-Turn Submission Delivery
| Mode | Behavior While Session Is Running | Behavior While Session Is Idle |
| :--- | :--- | :--- |
| **`follow_up`** (Queue) | Queued in `submissions`; Web UI renders a **`⚡ Steer`** promotion button on the queued card. Starts next turn when active turn finishes. | Starts a new root turn immediately. |
| **`steer`** | Drained before the **next model step** of the active run (as soon as in-flight tool calls return). | Promoted to `follow_up` and starts a new turn. |
| **`park`** (`--message`) | Stored as a non-starting note; swept into the next step/turn without waking an idle session (`0` tokens while idle). | Remains parked (`0` tokens) until next run. |

---

## 4. Prompt Caching, Split Compaction (`500k` / `900k`), Schedules & Bots

```mermaid
flowchart LR
    subgraph Prefix["Immutable Cached Prefix"]
        Sys[".yoke/SYSTEM.md"] --> Docs["Upward AGENTS.md / CLAUDE.md"] --> Skills["Lazy Skill Index<br/>(name, description, SKILL.md path)"] --> Mem["Anchored MEMORY.md<br/>(<= 16 KB Prompt Cap)"]
    end

    subgraph Active["Active Conversation"]
        Turns["Compaction Summary + Recent Turn Groups"] --> Delta["Tail-Delta <memory_reloaded><br/>(Appended ONLY when MEMORY.md SHA-256 changes)"]
    end

    subgraph Compaction["Two-Stage Harness Compaction"]
        Flush["Stage 1: Flush Turn (.yoke/COMPACT.md)<br/>(read/write/edit ONLY -> MEMORY.md + memory/YYYY-MM-DD.md)"] --> Cut["Stage 2: Turn-Aligned Summary<br/>(Keep Last 2 Turn Groups & Re-Anchor Prefix)"]
    end

    Prefix --> Active -->|"CoS >= 500k | Worker/Subagent >= min(90%, 900k)"| Compaction
    Compaction -.-> Prefix
```

### Plain-Directory Bot Templates (`~/yoke/templates/<name>`) & `Chief of Staff`
1. **Template Discovery & Override**: `EnsureBuiltinTemplatesOnDisk()` scaffolds `~/yoke/templates/chief-of-staff`. Modifying files in `~/yoke/templates/<name>` overrides the built-in template; adding sibling folders registers new templates in `+ Add bot` and `yoke bots templates`.
2. **`New Bot` Provisioning Pipeline**:
   - Recursively copies `~/yoke/templates/<name>` into `~/yoke/bots/<slug>`.
   - Runs `git init -b main` + initial `git commit`.
   - Creates a **pinned** session configured from `.yoke/session.json` (`reload_prompt: true`, `memory_files: ["MEMORY.md"]`, `compact_tokens: 500000`, `compaction_mode: "harness"`).
   - Attaches schedules (`15m` `./check.sh` $\to$ `main` + `2h` `HEARTBEAT.md` $\to$ `fresh` read-only throwaway) and sends `first_message` (`"Read MEMORY.md Introduce yourself briefly and ask me for the missing facts."`).
3. **Chief-of-Staff Orchestration Flow**:
   - **8-Section `MEMORY.md` (`< 8 KB` target, `16 KB` cap)**: `## Projects / Goals`, `## Active workers`, `## Waiting on user`, `## Open tasks`, `## Watching` (RFC 3339 timestamps polled by `./check.sh`), `## Reported`, `## Decisions`, `## Facts`.
   - **Zero-Token & Throwaway Gates**: Empty `./check.sh` stdout spends `0` tokens; non-zero exit triggers `Check "check" failed` repair; `--target fresh` heartbeats run with `ReadOnly = true` (blocking `write`/`edit` on `MEMORY.md`), auto-archive on finish, and spend `0` CoS tokens when replying `HEARTBEAT_OK`.

---

## 5. Tool Suite & Codebase Layout

### Built-In Leaf & Orchestration Tools (`internal/tools`)
| Tool | Kind | Capabilities & Hard Safety Bounds |
| :--- | :--- | :--- |
| **`read`** | Leaf (`safe`) | Numbered slices capped at `2,000` lines / `32 KB`; records `readHashes[path]`. |
| **`write` / `edit`** | Leaf (`never`) | Atomic temp-file rename; refuses modifying existing unread or externally mutated files until re-`read`. |
| **`bash`** | Leaf (`never`) | Process-group isolated (`Setpgid`), injects `$YOKE_SESSION_ID`, `200ms` post-leader pipe drain (never hangs on background daemons), `32 KB` / `2,048`-line head+tail cap with `/tmp` spill file. |
| **`view_image`** | Leaf (`safe`) | Deduplicates PNG/JPEG/WEBP/GIF (`<= 10 MB`) into `blobs(sha256)` for multimodal inspection. |
| **`spawn_agent`** | Virtual (`never`) | Isolated child context in `session.db` enforcing `max_depth` (`3`), `max_agents` (`4`), and `900k` (`90%`) subagent compaction; returns `<= 8 KB` report. |
| **`session_create`** | Virtual (`never`) | Spawns worker session (with isolated `git worktree` on branch `yoke/<id>`); delivers `<= 2 KB` `[WORKER COMPLETED]` / `[WORKER FAILED]` report automatically. |
| **`session_list` / `session_read`** | Virtual (`safe`) | Fast `daemon.db` index listing & `<= 16 KB` bounded transcript/status inspection (`session_inspect` alias). Available to read-only heartbeats. |
| **`session_message` / `session_followup`** | Virtual (`never`) | Cross-session non-starting `park` / `steer` notes (`session_message`) or turn-starting requests (`session_followup`, `session_send`). |
| **`session_stop` / `session_archive`** | Virtual (`never`) | Stops active worker run (`session_cancel` alias) or archives a settled worker session. |

### Go Package Map
```text
yoke/
├── cmd/yoke/             # Unified CLI entrypoint (daemon bootstrap, TUI, bots, sessions, setup, models, acp)
├── internal/
│   ├── config/           # TOML + env + 0600 ~/.config/yoke/env secret persistence
│   ├── store/            # Append-only 3-tier session.db + daemon.db + sidebar grouping
│   ├── provider/         # RouterProvider + Gemini, Anthropic, OpenAI, Local vLLM SSE + 0-token key verification
│   ├── engine/           # Serial root turn, nested subagents, steer/park drain, 500k/900k compaction
│   ├── sessionmanager/   # Session actors, bot provisioning, git worktrees, semaphores, scheduler, auto-archive
│   ├── templates/        # ~/yoke/templates discovery/override + chief-of-staff manifest, SYSTEM.md & MEMORY.md
│   ├── prompt/           # .yoke/SYSTEM.md, upward AGENTS.md/CLAUDE.md, lazy SKILL.md index, 16 KB tail-delta memory
│   ├── compact/          # Two-stage harness compaction (.yoke/COMPACT.md flush + turn-aligned summary)
│   ├── tools/            # 5 leaf OS tools + spawn_agent + session_* orchestration tools
│   ├── api/              # HTTP/JSON server & client over $XDG_RUNTIME_DIR/yoke/api.sock (0600)
│   ├── web/              # Embedded Claude-style Light/Dark HTML/HTMX/SSE UI + CSRF/Host guards
│   ├── tui/              # Synced inline DEC-2026 TUI + interactive API key setup wizard
│   ├── acp/              # Agent Client Protocol JSON-RPC 2.0 stdio server
│   └── install/          # systemd --user yoke.service installer & zero-config daemon bootstrapper
├── README.md
└── DESIGN.md
```
