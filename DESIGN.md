# TAWL — Architecture & Systems Design Specification (`v0.3`)

## 1. Executive Summary & Core Philosophy

**TAWL** (**T**erminal **A**gentic **W**orkflow **L**oop) is a single-binary **Go** agentic runtime, inline terminal UI, server-rendered Web UI, and multi-session control plane ("harness of harnesses").

Most agent frameworks degrade in real-world engineering workflows for two structural reasons:
1. **Shared-state concurrency & crash fragility**: In-memory loops lose state on restart, while naive durable-execution engines replay unacknowledged steps — a catastrophic bug for non-idempotent shell commands (`git push`, `rm`, API mutations).
2. **Unbounded context rot**: Dumping dozens of MCP tool schemas onto turn 0, feeding unfiltered `500 KB` test logs into context, and running repetitive monitoring checks inside the main chat window rapidly exhaust token budgets and degrade reasoning quality.

TAWL solves both problems at the systems layer through **five core pillars**:
1. **Durable Per-Session SQLite State Machine** (`1 DB per session` + passive crash recovery with zero silent tool replay).
2. **One Binary, Five Modes** (Inline TUI REPL / Batch, Shell-Driven Durable Sessions, ACP Editor Server, Multi-Session Daemon + Remote CLI, and Systemd Installer).
3. **Server Scheduling, 3-Mode Queues & Deadlock-Free Admission Control** (`follow_up`, `steer`, `park`, interactive slot reservation, leaf semaphores, and rolling hourly loop breakers).
4. **Cache-Preserving Prompts, Turn-Aligned Compaction, Cheap Schedules & Template Bots** (`SYSTEM.md`, `COMPACT.md`, `MEMORY.md`, `HEARTBEAT.md`, `check.sh`).
5. **Discipline-First Context Management** (5 core tools, `CLI + SKILL.md` instead of MCP bloat, `32 KB` output caps, isolated `git worktree` coding workers, and throwaway `HEARTBEAT_OK` triage sessions).

### Locked Technology Stack

| Layer | Choice | Engineering Rationale |
| :--- | :--- | :--- |
| **Language & Binary** | **Go 1.23+** (`CGO_ENABLED=0` static binary `tawl`) | Fast startup, native goroutine concurrency, embedded web assets (`embed.FS`), zero runtime dependencies. |
| **SQLite Engine** | **Pure-Go `modernc.org/sqlite`** | Zero CGO build complexity; trivial static cross-compilation (`linux/amd64`, `linux/arm64`, `darwin/arm64`). |
| **Storage Layout** | **1 SQLite DB per session** (`sessions/<id>/session.db`) + `daemon.db` | `MaxOpenConns(1)` writer + WAL per session eliminates cross-session lock contention; `daemon.db` holds schedules, session index, rate buckets, and usage rollups. |
| **Terminal UI** | **Inline Scrollback-Preserving TUI** | Preserves native terminal scrollback and mouse copy/paste (no alt-screen `smcup`); redraws only the visible bottom viewport via DEC Mode `2026` synchronized updates. |
| **Web UI** | **Go `html/template` + HTMX + SSE + KaTeX + Mermaid** | Server-rendered HTML partials, live token/tool SSE streaming, zero Node/React build pipeline. |
| **Web Security** | **WireGuard / LAN Bind + `CrossOriginProtection` + `Host` Allowlist** | Password-free convenience over trusted WireGuard/LAN while blocking browser CSRF and DNS-rebinding attacks. |
| **Local Control IPC** | **`api.sock`** (HTTP/JSON over Unix Domain Socket `0600`) | Reuses standard Go `net/http` handlers between Web UI, `tawl sessions` CLI, and `session_*` worker tools. |
| **Editor Protocol** | **ACP (Agent Client Protocol)** JSON-RPC 2.0 | First-class integration for Zed, Neovim, VS Code, and JetBrains. |
| **Model Provider** | **Gemini Native HTTP Streaming** (extensible `Provider` interface) | Direct `streamGenerateContent` SSE client with exponential backoff, verbatim `thoughtSignature` preservation, and exact token/USD accounting. |
| **Tool Ecosystem** | **5 Core Tools + `CLI + SKILL.md` (Zero MCP in Core)** | Avoids `20k-40k` upfront MCP schema tax; external tools run as composable UNIX CLIs via `bash` only when their `SKILL.md` is read. |

---

## 2. Full System Architecture Diagrams

### 2.1 End-to-End Component & Deployment Architecture

```mermaid
flowchart TB
    subgraph Frontends["1. Frontends & Invocation Modes (Single tawl Binary)"]
        TUI["Mode 1a: Inline TUI REPL<br/>(Commit-Above-Viewport + DEC 2026)"]
        Batch["Mode 1b: One-Shot Batch<br/>(tawl -prompt / -output-schema)"]
        ShellMode["Mode 2: Serverless Shell Session<br/>(Direct SQLite Lease Acquisition)"]
        ACP["Mode 3: ACP JSON-RPC Server<br/>(Editor Integration over stdio)"]
        RemoteCLI["Mode 4b: Remote CLI<br/>(tawl sessions ...)"]
        Browser["Web Browser (LAN / WireGuard)<br/>(HTMX + SSE + KaTeX + Mermaid)"]
    end

    subgraph SecurityIPC["2. Transport & Security Boundary"]
        WebMux["Go net/http Web Server<br/>(Host Allowlist + CrossOriginProtection)"]
        UnixSock["Unix Domain Socket (0600)<br/>($XDG_RUNTIME_DIR/tawl/api.sock)"]
    end

    subgraph Daemon["3. tawl.service Daemon (Mode 4a: tawl serve / service-run)"]
        subgraph SM["Session Manager (internal/sessionmanager)"]
            Registry["Session Registry & Lifecycle"]
            Scheduler["Cheap Scheduler (>= 5m Cadence)<br/>(Single-Flight + Parent-Idle Gate)"]
            Admission["Admission & Rate Controller<br/>(model_limit, api_model_share,<br/>leaf tool_limit, hourly caps, daily_budget_usd)"]
            NoticeBus["Cross-Session Notice Router<br/>(Head+Tail Capped at 2KB)"]
            SSEBroker["Live Event Fanout Broker (SSE)"]
        end

        subgraph Actors["Per-Session Serial Root Actors (Max 1 Root Turn / Session)"]
            CoS["Chief-of-Staff Bot Session<br/>(Orchestrator - Single Writer of MEMORY.md)"]
            Interactive["Interactive User Session<br/>(Web UI / Attached TUI)"]
            Worker["Isolated Coding Worker Session<br/>(Dedicated git worktree tawl/slug)"]
            Heartbeat["Throwaway Heartbeat Session<br/>(--target fresh -> Auto-Archive)"]
        end

        subgraph Engine["Execution Engine (internal/engine, prompt, compact)"]
            PromptAsm["Prompt & Tail-Delta Memory Assembler<br/>(SYSTEM.md + AGENTS.md + Skill Index + MEMORY.md)"]
            StepRunner["Checkpointed Turn & Subagent Runner<br/>(follow_up / steer / park + Passive Recovery)"]
            Compactor["Compaction Engine (160k Ceiling)<br/>(COMPACT.md Memory Flush + Turn-Aligned Cut)"]
        end

        subgraph LeafExec["Leaf Providers & Built-in Tool Runtime"]
            Gemini["Gemini HTTP Streaming Provider<br/>(Retry/Backoff + thoughtSignature + Cost Calc)"]
            CoreTools["5 Leaf OS Tools<br/>(read, write, edit, bash 32KB/2048L, view_image)"]
            OrchTools["Virtual Orchestration Tools<br/>(spawn_agent, session_create/send/list/inspect)"]
        end
    end

    subgraph Persistence["4. Durable Storage & Workspace Layer"]
        DaemonDB[("daemon.db (SQLite WAL)<br/>schedules, sessions_index,<br/>rate_events, usage_ledger")]
        SessionDBs[("sessions/{id}/session.db<br/>1 Isolated SQLite WAL DB per Session")]
        Worktrees["worktrees/{session_id}/<br/>Isolated Git Worktrees per Worker"]
        BotRepo["Bot Git Workspace (e.g. ~/bots/cos)<br/>.tawl/SYSTEM.md, COMPACT.md,<br/>MEMORY.md, HEARTBEAT.md, check.sh"]
    end

    Browser <-->|"HTML Partials + SSE"| WebMux
    RemoteCLI <-->|"HTTP/JSON"| UnixSock
    TUI <-->|"Direct Lease or Attach SSE"| UnixSock
    Batch & ShellMode & ACP -->|"In-Process Engine"| StepRunner

    WebMux --> SM
    UnixSock --> SM
    OrchTools -.->|"Internal RPC"| SM

    SM <--> DaemonDB
    Scheduler -->|"--check CMD (0 tokens if empty)"| BotRepo
    Scheduler -->|"Wake or Spawn"| Actors
    NoticeBus -->|"follow_up Notice"| CoS

    Registry --> Actors
    Actors --> StepRunner
    StepRunner --> PromptAsm & Compactor
    PromptAsm --> BotRepo
    StepRunner --> Admission
    Admission -->|"Stream-Scoped Slot"| Gemini
    Admission -->|"Leaf-Only Slot"| CoreTools
    StepRunner --> OrchTools

    StepRunner <--> SessionDBs
    CoreTools <--> Worktrees
    Actors -->|"Deltas & Tool States"| SSEBroker
    SSEBroker --> WebMux & UnixSock
```

### 2.2 Multi-Session Admission Control & Deadlock-Free Semaphore Flow

```mermaid
flowchart LR
    subgraph TurnStep["Single Step Inside a Session Actor"]
        Start["1. Drain steer / park Queue<br/>& Assemble Request"]
        LLMGate{"Session Kind?"}
        APIShare["Acquire api_model_share<br/>(Max K of N Slots for Bots/Workers/Cron)"]
        ModelSem["Acquire Global model_limit<br/>(Max N Concurrent HTTP Streams;<br/>N - K Reserved for Interactive UI/TUI)"]
        Stream["Stream Gemini HTTP Response<br/>& Commit MODEL_COMMITTED"]
        RelModel["Release model_limit<br/>(& api_model_share Immediately!)"]
        ToolKind{"Tool Call Type?"}
        OrchExec["Virtual Tool (spawn_agent / session_*)<br/>NO tool_limit Acquired -> Zero Deadlock!"]
        PerSessSem["Acquire per_session_concurrency<br/>(e.g. Max 4 Parallel Tools)"]
        GlobalToolSem["Acquire Global Leaf tool_limit<br/>(Max M Concurrent OS I/O Ops)"]
        OSExec["Commit IN_FLIGHT -> Run OS Tool<br/>(read/write/edit/bash/view_image)<br/>-> Release Semaphores & Commit Result"]
    end

    Start --> LLMGate
    LLMGate -->|"worker / bot / heartbeat / schedule"| APIShare
    APIShare --> ModelSem
    LLMGate -->|"Interactive Web UI / TUI"| ModelSem
    ModelSem --> Stream --> RelModel --> ToolKind
    ToolKind -->|"spawn_agent / session_*"| OrchExec
    ToolKind -->|"5 Leaf Core Tools"| PerSessSem --> GlobalToolSem --> OSExec
```

---

## 3. Pillar 1 — Durable SQLite State Machine & Passive Crash Recovery

### 3.1 Per-Session Database Isolation
Every session owns a self-contained directory `<data_dir>/sessions/<session_id>/session.db` configured with:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
```
The Go writer connection pool enforces `db.SetMaxOpenConns(1)` per session DB so writes serialize deterministically in-memory without `SQLITE_BUSY` errors, while Web UI / `session_inspect` readers query concurrent WAL snapshots freely.

### 3.2 Per-Session SQLite Entity-Relationship Diagram

```mermaid
erDiagram
    SESSION_META ||--o| SESSION_LEASE : "enforces single writer"
    SESSION_META ||--o{ AGENTS : "contains root + subagents"
    AGENTS ||--o{ AGENTS : "spawns child (parent_agent_id)"
    BLOBS ||--o{ CONFIG_SNAPSHOTS : "deduplicates system_prompt & memory"
    AGENTS ||--o{ RUNS : "executes"
    CONFIG_SNAPSHOTS ||--o{ RUNS : "freezes config for"
    SUBMISSIONS }o--o| RUNS : "consumed by"
    RUNS ||--o{ STEP_CHECKPOINTS : "advances through"
    RUNS ||--o{ MESSAGES : "appends"
    RUNS ||--o{ TOOL_EXECUTIONS : "dispatches"
    AGENTS ||--o{ COMPACTIONS : "summarizes at turn_group_id"

    SESSION_META {
        text id PK
        text kind "standard | worker | heartbeat | bot"
        text parent_session_id
        text cwd
        text worktree_path
        text worktree_branch
        int archived
    }
    SESSION_LEASE {
        int singleton_id PK "CHECK = 1"
        text holder_id
        text mode "serve | cli | acp"
        int pid
        text expires_at
    }
    BLOBS {
        text sha256 PK
        text mime_type
        blob bytes
    }
    AGENTS {
        text id PK "root | sub_*"
        text parent_agent_id FK
        text role
        text status
        text final_result
    }
    CONFIG_SNAPSHOTS {
        text id PK
        text model
        text system_prompt_sha256 FK
        text memory_sha256 FK
        int reload_prompt
        text compact_mode
        int compact_percent
        int compact_tokens
    }
    SUBMISSIONS {
        int id PK
        text delivery_mode "follow_up | steer | park"
        text source
        text content
        text status "pending | injected | cancelled"
    }
    RUNS {
        text id PK
        text agent_id FK
        text config_snapshot_id FK
        text status "running | completed | failed | cancelled | interrupted"
        int input_tokens
        int cached_tokens
        int output_tokens
        real cost_usd
    }
    STEP_CHECKPOINTS {
        int id PK
        text run_id FK
        int step_index
        text phase "MODEL_IN_FLIGHT | MODEL_COMMITTED | TOOLS_IN_FLIGHT | STEP_DONE"
    }
    MESSAGES {
        int id PK
        text agent_id FK
        text run_id FK
        int turn_group_id
        text role "user | model | compaction_summary"
        text parts_json "Verbatim Gemini Parts incl thoughtSignature"
        int compacted_by_id
    }
    TOOL_EXECUTIONS {
        text call_id PK
        text run_id FK
        text tool_name
        text args_json
        text status "IN_FLIGHT | COMPLETED | ERROR | INTERRUPTED_BY_RESTART"
        text output_text "Hard-capped at 32KB"
        text spill_path
    }
    COMPACTIONS {
        int id PK
        text agent_id FK
        text mode "harness | native"
        int up_to_message_id FK
        int summary_message_id FK
        int memory_flushed
    }
```

### 3.3 Passive Crash Recovery State Machine (Zero Side-Effect Replay)

If `tawl.service` crashes, is `SIGKILL`ed, or restarts mid-turn, **TAWL never automatically re-runs an unacknowledged side-effecting tool call**:

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> RunStarting: Dequeue follow_up (+ sweep parked msgs)
    RunStarting --> StepStart: Freeze config_snapshot + Check Compaction Threshold

    StepStart --> ModelInFlight: Drain steer Queue -> Commit MODEL_IN_FLIGHT
    ModelInFlight --> ModelCommitted: Stream Complete -> Commit Verbatim Assistant Parts
    ModelInFlight --> CrashRollback: Restart Detected (Uncommitted Stream Discarded)

    ModelCommitted --> RunCompleted: No functionCall Parts
    ModelCommitted --> ToolsInFlight: Commit tool_executions (status = IN_FLIGHT) BEFORE exec

    ToolsInFlight --> ToolsCompleted: All Tools Return -> Commit Bounded Outputs (<= 32KB)
    ToolsInFlight --> PassiveInterrupt: Restart Detected While status == IN_FLIGHT

    PassiveInterrupt --> InterruptedIdle: Write Synthetic [INTERRUPTED_BY_RESTART] Tool Result<br/>Set run.status = interrupted (NEVER Replay Tool!)
    CrashRollback --> InterruptedIdle: Set run.status = interrupted

    ToolsCompleted --> StepStart: Next Step in Active Run
    RunCompleted --> Idle: Emit Completion Notice (if Worker/Heartbeat)
    InterruptedIdle --> RunStarting: Explicit User / Schedule / CoS Resume Only
```

### 3.4 Daemon Control-Plane SQLite (`daemon.db`)
Maintains lightweight global state so `tawl serve` never needs to open hundreds of archived `session.db` files on startup or list calls:
* **`sessions_index`**: Cached metadata (`id`, `title`, `kind`, `parent_session_id`, `status`, `archived`, `cwd`, `worktree_branch`, `updated_at`).
* **`schedules`**: Schedule definitions (`id`, `session_id`, `name`, `every_sec >= 300`, `hours_window`, `check_cmd`, `target_mode`, `prompt`, `active_session_id`, `last_run_at`, `last_status`).
* **`rate_events`**: Sliding 60-minute window rows enforcing `api_create_limit` and `api_message_limit`.
* **`usage_ledger`**: One append row per completed run (`day`, `session_id`, `parent_session_id`, `kind`, `model`, `input_tokens`, `cached_tokens`, `output_tokens`, `cost_usd`) driving Web UI cost views and the optional `daily_budget_usd` non-interactive circuit breaker.

---

## 4. Pillar 2 — One Binary, Five Operational Modes

```text
# 1. Interactive Inline TUI REPL & One-Shot Batch
tawl                                                        # Launch inline TUI in new/resumed cwd session
tawl -prompt "fix failing tests"                            # Headless batch run -> stdout
tawl -prompt "extract routes" -output-schema schema.json    # Structured JSON batch output

# 2. Shell-Driven Durable Sessions (Serverless Direct SQLite Lease)
tawl -session auth-refactor -prompt "step 1: ..."           # Acquires session.db lease in-process, runs turn, exits
tawl -session auth-refactor --steer "use stdlib net/http"   # Steers active local or daemon session

# 3. ACP JSON-RPC Server (Editor Integration)
tawl acp [--cwd DIR]                                        # Speaks ACP JSON-RPC 2.0 over stdio

# 4. Persistent Multi-Session Daemon + Remote Control CLI (via api.sock)
tawl serve [--listen 192.168.1.157:7070]                    # Foreground server (Web UI + api.sock + Scheduler)
tawl service-run                                            # Systemd entrypoint

tawl sessions list [--all] [--json]
tawl sessions create [--id SLUG] [--cwd DIR] [--template NAME] [--worktree=true|false] [--model MODEL]
tawl sessions send <id> "text" [--follow-up | --steer | --message]
tawl sessions attach <id>                                   # Live inline TUI attached to daemon session SSE/sock
tawl sessions inspect <id> [--tail N] [--json]
tawl sessions cancel <id>
tawl sessions compact <id> [--mode harness|native]
tawl sessions archive <id>
tawl sessions schedule add <id> --name NAME --every 30m [--hours 08:00-23:00] [--check CMD] [--target main|fresh] [--prompt TEXT]
tawl sessions schedule list [<id>]
tawl sessions schedule rm <schedule-id>

# 5. Systemd Unit & Directory Installer
tawl install [--user] [--listen ADDR]                       # Writes & enables tawl.service (KillMode=control-group)
```

---

## 5. Pillar 3 — Queues, Scheduling & Capacity Control (`internal/sessionmanager`)

### 5.1 Per-Session Serial Root Loop & 3-Mode Mid-Turn Delivery
Every session runs **at most one root turn at a time**. Messages arriving while a turn is active follow three explicit modes:

| Delivery Mode | Flag / API Field | When Session Is Busy | When Session Is Idle |
| :--- | :--- | :--- | :--- |
| **Queue (`follow_up`)** | Default / `--follow-up` | Queued FIFO in `submissions`; starts a new turn immediately after the current turn ends. | Starts a new root turn immediately. |
| **Steer (`steer`)** | `--steer` | Injected at the **next model step** of the *active* run (as soon as in-flight tool calls finish). | Starts a new root turn immediately. |
| **Park (`park`)** | `--message` | Stored durably in `submissions` **without starting a run**; swept into context on the next active step/run. | Remains parked (`0` tokens spent) until the next run. |

### 5.2 Global Capacity Limits & Loop Breakers
1. **`model_limit` (default `8`)**: Hard cap on simultaneous in-flight Gemini HTTP streams across all sessions (acquired strictly during HTTP streaming, never held during tool execution).
2. **`api_model_share` (default `5` of `8`)**: Caps how many `model_limit` slots background/API runs (`worker`, `bot`, `schedule`, `heartbeat`) may occupy concurrently — reserving `3` guaranteed fast-lane slots for interactive Web UI and TUI users.
3. **`tool_limit` (default `16`) + `per_session_concurrency` (default `4`)**: Acquired *only* on the 5 leaf OS tools (`read`, `write`, `edit`, `bash`, `view_image`), never on `spawn_agent` or `session_*` calls (preventing nested semaphore deadlocks).
4. **`api_create_limit` (`20/hr`) & `api_message_limit` (`60/hr`)**: Rolling hourly caps stopping recursive worker-spawning or inter-session ping-pong storms.
5. **`daily_budget_usd` (optional)**: Pauses non-interactive scheduled/worker runs if daily USD spend exceeds threshold while keeping interactive sessions available.

---

## 6. Pillar 4 — Prompts, Compaction, Cheap Schedules & Bots

### 6.1 Cache-Preserving Prompt Assembly & Compaction Flow

```mermaid
flowchart LR
    subgraph Prefix["Immutable Cached Prefix (90%+ Gemini Cache Hit)"]
        Sys[".tawl/SYSTEM.md<br/>(or Built-in Base Prompt)"]
        Tree["AGENTS.md / CLAUDE.md<br/>(Walked Up Directory Tree)"]
        Skills["Compact Skill Index<br/>(name, description, path ONLY)"]
        BaseMem["Baseline MEMORY.md<br/>(Anchored at Session Start / Compaction)"]
        Sys --> Tree --> Skills --> BaseMem
    end

    subgraph History["Active Turn Window"]
        Turns["Verbatim Conversation Turns<br/>(Post-Compaction Summary + Raw Turns)"]
        TailMem["Tail-Delta MEMORY.md Block<br/>(Appended ONLY if MEMORY.md hash changed!)"]
        Turns --> TailMem
    end

    subgraph Compact["Two-Stage Harness Compaction (at min(90%, 160k tokens))"]
        Flush["Stage 1: Memory Flush Turn<br/>(.tawl/COMPACT.md; read/write/edit ONLY)<br/>Writes MEMORY.md & memory/YYYY-MM-DD.md"]
        Sum["Stage 2: Turn-Boundary Summary<br/>Keep Last 2-3 Complete turn_group_ids<br/>Re-Anchor Fresh MEMORY.md in Prefix"]
        Flush --> Sum
    end

    Prefix --> History
    History -->|"Tokens >= 160k"| Compact
    Compact -.->|"New Clean Prefix"| Prefix
```

* **Why Tail-Delta `--reload-prompt` Matters**: Rewriting byte 0 of the system prompt whenever `MEMORY.md` changes would invalidate Gemini's prefix cache across the entire `50k–160k` conversation history. Injecting mid-session `MEMORY.md` changes at the tail preserves full cache hits until the next compaction resets and re-anchors the prefix.
* **Why Default `--compact-tokens 160000`**: Keeps sessions safely beneath Gemini's `200k` 2× input-token pricing cliff, preserves sharp attention, and guarantees headroom so the pre-compaction memory-flush turn never hits `100%` context overflow.

### 6.2 Orchestrator, Workers, `check.sh` & Throwaway `HEARTBEAT_OK` Workflow

```mermaid
sequenceDiagram
    actor User
    participant CoS as Main CoS Session<br/>(Single Writer of MEMORY.md)
    participant SM as SessionManager & Scheduler
    participant Wrk as Coding Worker Session<br/>(Isolated git worktree)
    participant Sh as check.sh (Shell Gate)
    participant HB as Throwaway Heartbeat<br/>(--target fresh)

    User->>CoS: "Implement feature X and monitor progress"
    CoS->>SM: session_create(title="feat-x", cwd="~/repos/app", worktree=true)
    SM->>Wrk: git worktree add worktrees/wrk_1 -b tawl/feat-x & start run
    CoS->>CoS: Record wrk_1 under "## Active Workers" in MEMORY.md

    loop Coding Isolated in wrk_1/session.db (Zero Tokens in CoS)
        Wrk->>Wrk: read / edit / bash (go test ./...) / git commit
    end

    Wrk-->>SM: Run Completed
    SM-->>CoS: Queue <= 2KB Head+Tail [WORKER COMPLETED] Notice (follow_up)
    CoS->>CoS: Move wrk_1 to "## Reported" in MEMORY.md & summarize for User

    Note over SM,HB: Periodic Monitoring (>= 5m Cadence, Single-Flight + Parent-Idle Gate)
    SM->>Sh: Execute --check ./check.sh
    alt stdout is empty
        Sh-->>SM: "" -> Short-circuit (0 LLM tokens spent!)
    else stdout non-empty (or scheduled 2h LLM audit tick while CoS is idle)
        SM->>HB: Spawn ephemeral session (reads HEARTBEAT.md + MEMORY.md)
        HB->>SM: session_list / session_inspect / bash (read-only by HEARTBEAT.md convention)
        alt No unreported worker state changes or stalls
            HB-->>SM: "HEARTBEAT_OK"
            SM->>HB: Auto-archive session (0 bytes injected into CoS!)
        else Stalled worker or unreported state delta found
            HB-->>SM: "Worker wrk_2 failed build step: ..."
            SM->>HB: Auto-archive session
            SM-->>CoS: Queue <= 2KB [HEARTBEAT NOTICE] (follow_up)
            CoS->>CoS: Update MEMORY.md & alert User
        end
    end
```

* **Why Cooperative `HEARTBEAT.md` + Parent-Idle Gate Works Without Engine Magic**:
  * Throwaway `--target fresh` sessions keep the standard TAWL toolset (so they can run `git log`, `curl`, `jq`, and `session_inspect`), while `HEARTBEAT.md` instructs cooperative read-only handling of `MEMORY.md` (*never edit `MEMORY.md` directly; emit a notice so main CoS updates it, or reply exact `HEARTBEAT_OK`*).
  * `SessionManager` enforces **single-flight per schedule** and **skips/defers `--target fresh` ticks whenever the parent CoS session is actively `running` or has pending `follow_up` notices**, eliminating races and duplicate alerts.

### 6.3 Bots as Plain Git Templates (`--template chief-of-staff`)
`tawl sessions create --id cos --cwd ~/bots/cos --template chief-of-staff` initializes a plain git repository:
```text
~/bots/cos/
├── .tawl/
│   ├── SYSTEM.md        # Orchestrator persona: delegate coding via session_create; own MEMORY.md
│   └── COMPACT.md       # Flush Active Workers, decisions, & blockers to MEMORY.md + memory/YYYY-MM-DD.md
├── MEMORY.md            # Sections: ## Goals, ## Active Workers, ## Reported, ## Standing Context
├── HEARTBEAT.md         # Read-only audit rubric: diff session_list/inspect vs MEMORY.md; reply HEARTBEAT_OK if clean
├── check.sh             # Fast zero-token shell pre-check
└── memory/              # Daily append journals (YYYY-MM-DD.md)
```

---

## 7. Pillar 5 — Discipline-First Context Management & Tool Spec

### 7.1 Five Leaf Core Tools (`internal/tools`)
Zero MCP servers in core. External integrations use composable CLIs documented in lazy `SKILL.md` files (loaded via `read` only when relevant):

| Tool | Signature | Safety, Concurrency & Hard Output Caps |
| :--- | :--- | :--- |
| **`read`** | `read(path, start_line?, end_line?)` | Returns numbered lines + total line count; hard-capped at **`2,000 lines` / `32 KB`**. Records `lastReadHash[path]` in session memory. |
| **`write`** | `write(path, content)` | Atomic temp-file + rename; rejects blind overwrite of an existing unread/externally-modified file until `read` refreshes `lastReadHash`. |
| **`edit`** | `edit(path, old_text, new_text, replace_all?)` | Verifies `lastReadHash[path]`, normalizes CRLF while preserving file line endings, strips accidental line-number prefixes on unique fallback, returns compact unified diff. |
| **`bash`** | `bash(command, timeout_sec=120, cwd?)` | Runs with `SysProcAttr{Setpgid: true, Pdeathsig: SIGTERM}`. Waits for leader `bash` exit + **`200ms` pipe drain** (never hangs on backgrounded daemons). Streams into **`boundedOutput`** (`<= 32 KB`, `<= 2,048 lines`, head `25%` + tail `75%`, spilling full raw output to `/tmp/tawl-bash-<call_id>.log`). |
| **`view_image`** | `view_image(path)` | Validates PNG/JPEG/WEBP/GIF (`<= 10 MB`), deduplicates into `blobs(sha256)`, and attaches as Gemini multimodal `inlineData`. |

### 7.2 Subagent & Cross-Session Worker Tools
| Tool | Scope | Behavior & Context Cap |
| :--- | :--- | :--- |
| **`spawn_agent`** | In-session (`agents` table) | `spawn_agent(role, prompt, read_only=true)` — Runs isolated child context window inside the same `session.db`; returns **`<= 8 KB`** distilled answer to parent. |
| **`session_create`** | Cross-session (`api.sock`) | `session_create(title, cwd, prompt, worktree=true, template?, model?)` — Creates independent worker session (`session.db` + auto `git worktree` on branch `tawl/<slug>` when `cwd` is a git repo). Auto-delivers **`<= 2 KB` head+tail `[WORKER COMPLETED]` notice** to creator session when finished. |
| **`session_send`** | Cross-session (`api.sock`) | `session_send(session_id, message, mode="follow_up"\|"steer"\|"park")` |
| **`session_list`** | Cross-session (`api.sock`) | `session_list(include_archived=false)` — Fast query against `daemon.db` `sessions_index`. |
| **`session_inspect`** | Cross-session (`api.sock`) | `session_inspect(session_id, tail_messages=5)` — Bounded **`<= 16 KB`** status, recent turns, & error summary. |
| **`session_cancel`** | Cross-session (`api.sock`) | `session_cancel(session_id)` — Cancels active run & signals active `bash` process group. |

---

## 8. Frontends, `api.sock` Wire Protocol & Repository Layout

### 8.1 `api.sock` HTTP-over-Unix-Socket Endpoints
Bound at `$XDG_RUNTIME_DIR/tawl/api.sock` (`0600`):
* `GET  /v1/sessions` — List sessions (`?archived=0|1`)
* `POST /v1/sessions` — Create session (optional `template`, `worktree`, initial `prompt`)
* `GET  /v1/sessions/{id}` — Session metadata, active run state, worktree info, & tail messages
* `POST /v1/sessions/{id}/submissions` — Enqueue `{content, delivery_mode: "follow_up"|"steer"|"park"}`
* `POST /v1/sessions/{id}/cancel` — Cancel active run
* `POST /v1/sessions/{id}/compact` — Trigger `harness` or `native` compaction
* `POST /v1/sessions/{id}/archive` — Archive session & prune clean git worktree
* `GET  /v1/sessions/{id}/events` — Real-time SSE stream (`text_delta`, `thought_delta`, `tool_start`, `tool_output`, `tool_end`, `run_state`, `usage`)
* `GET|POST|DELETE /v1/schedules` — Manage cheap schedules
* `GET  /v1/status` — Active semaphores (`model_limit`, `api_model_share`, `tool_limit`), rate counters, & today's `usage_ledger` totals

### 8.2 Inline TUI ("Commit-Above-Viewport")
* Tracks terminal `(cols, rows)` dynamically via `SIGWINCH` and restores raw mode via signal/panic `defer`.
* Completed prompts, compact tool headers/diffs, and finished assistant turns flush permanently to native terminal scrollback.
* Only the active streaming block (`<= rows - 4` lines; top overflow flushes incrementally to scrollback) + status footer redraw in place inside DEC Mode `2026` synchronized frames (`\x1b[?2026h ... \x1b[?2026l`).
* Supports live mid-turn `Enter` (`follow_up`), `Alt+Enter` (`steer`), and `Ctrl+C` (`cancel`).

### 8.3 Web UI (`html/template` + HTMX + SSE + KaTeX + Mermaid)
* Embedded into the `tawl` binary (`embed.FS`) with bundled `htmx.min.js`, `htmx-ext-sse.js`, `katex.min.js`, and `mermaid.min.js` for zero external CDN dependencies.
* Wrapped in Go `http.CrossOriginProtection` + strict `Host` header allowlist (`localhost`, `127.0.0.1`, configured LAN/WireGuard IPs & `.lan` hostnames) to block CSRF and DNS rebinding while keeping access frictionless over WireGuard.

### 8.4 Go Package Layout
```text
tawl/
├── cmd/tawl/                  # CLI & mode dispatch (TUI, batch, session, acp, serve, install)
├── internal/
│   ├── config/                # Flags, env, & ~/.config/tawl/config.toml loader
│   ├── store/                 # Per-session SQLite (session.db) & control-plane (daemon.db) + blobs/leases
│   ├── engine/                # Serial root loop, subagent runner, steer/park drain, passive crash recovery
│   ├── sessionmanager/        # Multi-session actors, git worktrees, leaf semaphores, rate caps, scheduler
│   ├── provider/              # Provider interface + Gemini native HTTP streaming, retry, & pricing
│   ├── prompt/                # SYSTEM.md, upward AGENTS.md/CLAUDE.md walk, skill index, tail-delta MEMORY.md
│   ├── compact/               # 160k threshold check, COMPACT.md memory-flush turn, turn-aligned summarization
│   ├── tools/                 # read, write, edit, bash (boundedOutput + 200ms drain), view_image, spawn_agent, session_*
│   ├── api/                   # api.sock HTTP/JSON server + Go client used by CLI & session_* tools
│   ├── web/                   # html/template views, HTMX partials, SSE handler, Origin/Host security middleware
│   ├── tui/                   # Commit-above-viewport inline TUI renderer & live keybindings
│   ├── acp/                   # Agent Client Protocol JSON-RPC 2.0 server
│   ├── templates/             # Embedded bot templates (chief-of-staff)
│   └── install/               # systemd unit generator & installer
├── README.md
└── DESIGN.md
```


---

## 9. v0.4 Specification — SQLite 3-Tier Append-Only State Machine, Per-Session Limits & Claude-Style UI

### 9.1 Explicit SQLite-Enforced 3-Tier State Machine
Every table in `session.db` is strictly **append-only** (`PRAGMA recursive_triggers = ON` + `BEFORE DELETE` triggers blocking both `DELETE` and `INSERT OR REPLACE`, plus `BEFORE UPDATE` triggers freezing any row once `settled_seq IS NOT NULL`). A monotonic `events_seq` table stamps `created_seq`, `cancel_requested_seq`, and `settled_seq`.

```mermaid
stateDiagram-v2
    state "Tier 1: submissions (sub_queued)" as T1 {
        [*] --> sub_queued: request / compact / message / report
        sub_queued --> sub_running: claim request/compact
        sub_running --> answered: settled_seq set
        sub_running --> sub_failed: settled_seq set
        sub_running --> sub_cancelled: settled_seq set
        sub_queued --> delivered: message (steer/note) or report
        sub_queued --> staled: settled_seq set
        sub_queued --> withdrawn: settled_seq set
    }

    state "Tier 2: runs (UNIQUE runs_live per agent)" as T2 {
        [*] --> active: StartRun (dirty=1)
        active --> settling: cancel_requested_seq / draining
        active --> succeeded: normal finish (settled_seq)
        settling --> succeeded: settled_seq set
        settling --> failed: settled_seq set
        settling --> cancelled: settled_seq set
    }

    state "Tier 3: steps (steps_open + repair_policy)" as T3 {
        [*] --> pending: model / tool / spawn / wait / compaction / finalization
        pending --> started: dirty=1
        started --> completing: execution done
        completing --> settled: settled_seq set
    }
```

* **Derived Session State (`session_meta` has NO `state` column)**:
  * `running`: live runner driving open `runs_live` / `steps_open`.
  * `paused`: unfinished `runs_live` / `steps_open` in SQLite with no active runner (after server crash/restart) $\to$ waits for explicit **Resume** (repairs `repair_policy = 'safe'` steps and fences `repair_policy = 'never'` steps with `INTERRUPTED_BY_RESTART`).
  * `idle`: `0` live runs and `0` open steps.
* **Settled Archive Invariant (`trg_archive_requires_settled`)**:
  * Enforced both in Go and by a SQLite `BEFORE UPDATE OF archived ON session_meta` trigger: archiving requires `0` live runs, `0` open steps, and `0` `queued`/`running` submissions; otherwise SQLite aborts with `"Archive needs a settled session. Stop or finish its work first"`.
* **Idle & Throwaway Auto-Archive**:
  * `-archive-after` defaults to `720h` (`30 days`, `0` disables); `tawl service-run` preserves the default so unpinned `settled` sessions inactive for 30 days auto-archive.
  * `--target fresh` schedule runs auto-archive immediately upon settling.

### 9.2 Per-Session SQLite Config, Reasoning Effort & UI Surfaces
* **Per-Session `session_config`**: Persists `model` (default `gemini-4-neon`), `effort` (`minimal` / `low` / `medium` / `high` / `xhigh` via `thinkingConfig.thinkingLevel`), `compact_mode`, `compact_tokens` (`500,000`), `compact_percent` (`90%`), `reload_prompt`, `memory_file`, `compact_prompt_path` (`.tawl/COMPACT.md`), `max_tool_rounds` (`1024`), `provider_timeout_sec` (`600s`), `max_output_tokens` (`65536`), and per-session concurrency/nesting limits (`max_depth=3`, `max_agents=4`, `max_leaf_tools=8`).
* **Claude.ai Light/Dark Web UI (`default: light`) & Synced TUI**:
  * **Left Sidebar**: 4-bucket hierarchy (`Pinned` with CoS pinned by default, `Needs Attention`, `Running`, `Recent`).
  * **Composer**: Model/Context (`1049k`) + Effort (`xhigh`, etc.) selectors directly left of Send; sending a message while a session is already working queues it with an immediate post-send **`⚡ Steer`** promotion button.
  * **Toggleable Right Session Details Pane**: Rename, Pin/Unpin, Mark Unread, Copy ID, Archive, Usage Details, Inbox (`Answered Requests` + `Delivered Messages`), Settings (with live `Effective: 500k tokens (out of 1049k window)` readout), and Schedules.

### 9.3 Multi-Provider Router & Config-Driven Model Catalog (`v0.5`)
`RouterProvider` (`internal/provider/router.go`) dispatches requests across four provider families while keeping `store`, `engine`, `sessionmanager`, `tui`, and `web` 100% provider-agnostic:
1. **`local` (`OpenAIProvider` / `llama-swap` + `vLLM`)**: Auto-discovers live models and context windows (`262k`) from `http://127.0.0.1:8000/v1/models` (`local/qwen3.8-27b ●`, `local/qwen3-moe`, `local/qwen3-coder`), streams `delta.reasoning` + `delta.tool_calls`, controls Qwen3 thinking via `chat_template_kwargs.enable_thinking`, and serves as automatic zero-key fallback when cloud API keys are unset.
2. **`gemini` (`GeminiProvider`)**: Native Google Generative Language SSE (`thinkingConfig.thinkingLevel` `minimal..xhigh` on Gemini 3/4, `thinkingBudget` on Gemini 2.5, lossless `thoughtSignature` preservation).
3. **`anthropic` (`AnthropicProvider`)**: Native `/v1/messages` SSE (`claude-opus-4-6`, `claude-sonnet-4-6`) with extended `thinking` (`budget_tokens`), `signature_delta` preservation, and `tool_use` / `tool_result` blocks.
4. **`openai` & Custom `[[providers]]` / `[[models]]` in `~/.config/tawl/config.toml`**:

```toml
[[providers]]
name = "openrouter"
kind = "openai"
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"

[[models]]
id = "openrouter/deepseek/deepseek-r1"
provider = "openrouter"
label = "DeepSeek R1"
context_window = 163840
efforts = ["medium", "high"]
default_effort = "high"
```

### 9.4 Plain-Directory Bot Templates & `New Bot` Provisioning (`v0.6`)
* **Plain-Directory Templates (`$HOME/tawl/templates/<name>`)**:
  * Built-in `chief-of-staff` is materialized automatically to `$HOME/tawl/templates/chief-of-staff`. Editing files in `$HOME/tawl/templates/<name>` overrides the built-in template, and adding new sibling directories registers new bot templates immediately in the Web UI (`+ Add bot`), TUI (`/add-bot`), and CLI (`tawl bots templates`).
* **`New Bot` Provisioning (`$HOME/tawl/bots/<slug>`)**:
  * Recursively copies `$HOME/tawl/templates/<name>` into `$HOME/tawl/bots/<slug>`, initializes a clean Git repository (`git init -b main` + initial commit), creates a **pinned** session applying `.tawl/session.json` (`reload_prompt: true`, `memory_files: ["MEMORY.md"]`, `compact_tokens: 500000`, `compaction_mode: "harness"`, `15m check` + `2h heartbeat`), and immediately dispatches `first_message` (`"Read MEMORY.md Introduce yourself briefly and ask me for the missing facts."`).
* **Split Compaction Thresholds**:
  * Chief-of-Staff bots use `500k` (`500,000` tokens, `harness` mode) per `.tawl/session.json`, whereas ad-hoc sessions, worker sessions, and in-session `spawn_agent` subagents default to `900k` (`900,000` tokens / `90%`, configurable via `compact_tokens` and `subagent_compact_tokens`).

