---
type: design
title: Surfaces, control-plane API (C5), and the TrackerLink seam
description: Layer C peer clients (CLI, thin attach, terminal multiplexer layouts, web, approval bridge, graph view), Contract C5 API and shared address grammar, jump feed, remote access, and the one-way Layer A TrackerLink seam.
status: draft
audience: eng
scope: public
drafted: 2026-12-07
---

# Surfaces, control-plane API (C5), and the `TrackerLink` seam

Surfaces (Layer C, UX plane) are disposable projections over the Layer B control plane. Closing a terminal pane, browser tab, or laptop never stops an agent or alters process lifetime. Planning and issue tracking (Layer A) sit on the opposite side of a strictly one-way seam: Layer B stores opaque `ExternalLink` pointers and emits domain events, and never depends on any external issue tracker's schema or workflow.

This document owns **Component 1 (Surfaces and view profiles, including the Approval Bridge)**, specifies the client-facing side of **Contract C5 (Control-plane API, address grammar, and view profiles)**, and defines the **`SurfaceClient`** and **`TrackerLink`** seams.

Related architecture docs (see [README.md](./README.md) for the full map):
- Layer B entities, operations, and persistence: [execution-model.md](./execution-model.md)
- Lifecycle states, sleep/wake, inbox coalescing, and scaling guardrails: [lifecycle-and-scaling.md](./lifecycle-and-scaling.md)
- Role authoring (`AgentSpec`) and policy compilation: [agent-design.md](./agent-design.md)
- Workspaces, isolation (`I0–I4`), and perimeter security: [workspaces-and-security.md](./workspaces-and-security.md)
- Harness adapters, workspace relay (`wsd`), and telemetry: [runtime-and-adapters.md](./runtime-and-adapters.md)

---

## 1. Architecture and Boundaries

Dependencies flow inward to Layer B. Layer C clients (`SurfaceClient` seam) talk Contract C5 to Zone 1 and attach to harness PTYs through the `SandboxProvider` (Zone 2). External issue tracker automation (`TrackerLink` seam) subscribes to Layer B domain events (C6) and wakes sleeping agents through `POST /v1/agents/{id}/wake`.

```mermaid
flowchart LR
  subgraph C["Layer C · Surfaces (UX plane)"]
    TW["yoke CLI, thin attach,<br/>jump feed, Web UI"]
    MUX["Terminal multiplexer<br/>layout tool (YAML ViewProfiles)"]
    AB["Approval Bridge<br/>(chat / mobile HITL)"]
  end
  subgraph Z1["Zone 1 · Control plane (Layer B)"]
    API["Control-plane API (C5)<br/>/v1/resolve/{ref}, SSE, wake"]
    REG["Agent registry, inbox,<br/>AgentEdge, ExternalLink"]
    EV["Trajectory log (C6)<br/>domain events"]
  end
  subgraph Z2["Zone 2 · Perimeter"]
    SM["SandboxProvider<br/>(remote / local PTY relay)"]
    CB["EgressAndCredBroker<br/>(auth blockers)"]
  end
  subgraph A["Layer A · External issue tracker"]
    TR["TrackerLink subscriber<br/>(e.g. GitHub Issues & PRs)"]
  end

  TW -- "HTTPS / Unix sock + SSE (C5)" --> API
  MUX -- "GET /v1/resolve/{ref} (C5)" --> API
  AB -- "Auth SSE + POST /v1/approvals" --> API
  TW -. "PTY attach (keepalive 60-120s)" .-> SM
  MUX -. "Agent pane PTY / SSE" .-> SM
  API <--> REG
  REG --> EV
  REG -- "blocked.auth" --> CB
  EV -- "agent.spawned, task.completed,<br/>agent.blocked, pr.opened" --> TR
  TR -- "POST /v1/agents/{id}/wake" --> API

  classDef ux fill:#dbeafe,stroke:#1d4ed8,color:#0b1b3f
  classDef z1 fill:#fef9c3,stroke:#a16207,color:#422006
  classDef z2 fill:#f3e8ff,stroke:#7e22ce,color:#2e1065
  classDef la fill:#e5e7eb,stroke:#4b5563,color:#111827
  class TW,MUX,AB ux
  class API,REG,EV z1
  class SM,CB z2
  class TR la
```

---

## 2. Contract C5: Control-Plane API, Remote Access, and Address Grammar

All Layer C clients share one HTTP/SSE contract and one address grammar.

### Transport, Remote Access, and Auth

| Concern | Local host | Remote machine / network |
| --- | --- | --- |
| **Transport** | Unix domain socket (`$XDG_RUNTIME_DIR/yoke/api.sock` or `/tmp/yoke-<uid>/api.sock`) | HTTPS or mTLS over private mesh/VPN via global `--server <url>` flag (or `YOKE_SERVER`) |
| **Multi-host config** | Single local daemon | Named `[[remote_servers]]` entries (`name`, `url`, `token_env`) in `config.toml`; each entry resolves its bearer token from `$<token_env>`, falling back to `YOKE_AUTH_TOKEN` |
| **Authentication** | Loopback and socket file permissions | Bearer token (`auth_token` / `YOKE_AUTH_TOKEN`, accepted via `Authorization: Bearer`, cookie, or `?token=`) or mTLS mandatory on every non-loopback path. Only loopback and explicit `trusted_cidrs` bypass the token; unauthenticated remote calls get `403`. `allowed_hosts` guards against DNS rebinding |
| **Long streams** | SSE (`GET /v1/sessions/{id}/events`) and local PTY | Application keepalives every **60–120 s** on C5 SSE and remote PTY streams (part of the C2/C5/C9 keepalive policy, [workspaces-and-security.md](./workspaces-and-security.md)) to survive intermediate load-balancer idle timeouts |

### Shared Address Grammar

Every surface resolves user-supplied targets through one endpoint: `GET /v1/resolve/{ref}`. The resolver returns the canonical entity ID, kind, active session (if any), workspace binding, and attach endpoints.

| Prefix | Target | Example | Resolves to |
| --- | --- | --- | --- |
| `agent:` | Durable `Agent` by ID or path *(leaning; path derivation from `reports_to` vs. `Tag` is still open in [execution-model.md](./execution-model.md) `Q1.3`)* | `agent:platform/net/ingress` *(illustrative)* | Agent record, active `Session`, `WorkspaceMount`, attach URL |
| `task:` | Discrete `Task` | `task:tsk_01j...` | Task status, outcome, owning `Agent`, capped report |
| `ses:` | Specific `Session` episode | `ses:ses_01j...` | Native harness session ID, transcript ref, state |
| `ws:` | `Workspace` | `ws:ws_platform_net` | `RepoBinding`s, `Environment`, mounted `Agent`s |
| `tag:` | Path-shaped `Tag` | `tag:platform/net` | Matching `Agent`s and shared tag context |
| `spec:` | Pinned `AgentSpec` version | `spec:owner@a1b2c3d` | Immutable git blob spec and execution contract |

Bare names (without a prefix) resolve via unambiguous shorthand lookup against active agents, workspaces, and tags.

### Current vs. Target Control-Plane Endpoints

| Surface capability | Shipped today (`yoke`) | Target (Contract C5) |
| --- | --- | --- |
| **Resolve ref** | — | `GET /v1/resolve/{ref}` |
| **Spawn & list agents** | `GET /v1/sessions`, `GET /v1/external-sessions` | `POST /v1/agents` (spawn with optional founding task and `WorkspaceMount`), `GET /v1/agents`, `GET /v1/sessions`, `GET /v1/external-sessions` |
| **Identity operations** | — | `POST /v1/agents/{id}/rollover` (new session, same identity); `POST /v1/agents/{id}/fork` *(post-v1; scoped `conversation \| workspace \| both`)*; `POST /v1/agents/{id}/upgrade-spec` *(post-v1)* |
| **Graph & tree** | — | `GET /v1/agents/{id}/tree?depth=` (SQLite recursive query over `AgentEdge`) |
| **Inbox & wake** | `POST /v1/sessions/{id}/submissions`, `POST /v1/sessions/{id}/resume` | `POST /v1/agents/{id}/inbox` (`mode: steer \| follow_up \| park`, `urgency: immediate \| batch \| passive`, `idempotency_key`, `dedupe_key`); `POST /v1/agents/{id}/wake` (`idempotency_key`, `wake_mode`) |
| **Control verbs** | `POST .../steer`, `POST .../cancel`, `POST .../compact`, `POST .../archive` | `POST /v1/agents/{id}/steer`, `POST /v1/agents/{id}/interrupt` (`expected_turn`), `POST /v1/agents/{id}/terminate`, `POST /v1/agents/{id}/retire` (`child_policy: reject_if_active \| cascade_retire \| reparent_to_grandparent`), `POST /v1/tasks/{id}/cancel` |
| **Post-v1 lifecycle** | — | `POST /v1/agents/{id}/pause`, `POST /v1/agents/{id}/unpause`, `DELETE /v1/agents/{id}` *(all post-v1; `Paused` flag and verbs defer past v1)* |
| **Tasks & outcomes** | — | `POST /v1/tasks`, `GET /v1/tasks/{id}` |
| **Approvals (HITL)** | — | `GET /v1/approvals`, `POST /v1/approvals/{nonce}` |
| **Live event stream** | `GET /v1/sessions/{id}/events` (SSE) | `GET /v1/events` (filtered SSE) + per-agent/session SSE |

**Agent-to-agent messaging tools:** Opt-in peer messaging (`session_send`, `session_inspect`) routes through the Zone 2 MCP proxy (Component #11) into `POST /v1/agents/{id}/inbox` (send-only for peers, rate-limited, and charged to the global budget breaker).

---

## 3. Peer Clients (`SurfaceClient` Seam), `ViewProfile`, and Attach Modes

### Clients Are Peers

No Layer C client depends on another. Both the `yoke` CLI and any external terminal multiplexer layout tool are independent peers talking Contract C5 to Zone 1 and accepting the same `<ref>` grammar.

| Surface | Owns | Requires multiplexer? | Typical invocation |
| --- | --- | --- | --- |
| **`yoke` CLI & thin attach** | Lifecycle, identity, and control commands (`spawn`, `wake`, `rollover`, `fork`, `steer`, `interrupt`, `retire`, `query`), `yoke tree`, `yoke graph --format json\|dot\|mermaid`, thin inline attach, jump feed | **No** (works over plain SSH or remote HTTPS) | `yoke sessions attach <id> --server https://host:7070` |
| **Terminal multiplexer layout tool** | Multi-pane layouts from YAML `ViewProfile`s (editor, logs, cluster tools, port forwards, shells, agent panes; supports agentless `--agent none` layouts) | **Yes** (e.g. `tmux`) | Opens a `ViewProfile` for any `ws:` / `agent:` / `tag:` ref via C5 |
| **Session picker / switcher** | Fast fuzzy switching across local and remote sessions with live status badges | **Yes** | Consumes `yoke sessions ls --format jump --all-hosts` |
| **Web UI & Graph View** | 4-bucket attention sidebar (Pinned, Needs Attention, Running, Recent), blocked-item queue, future replay/compare and interactive DAG graph | **No** | Browser over HTTPS |
| **Approval Bridge** | Authenticated out-of-band approve/deny/reply delivery for blocked agents | **No** | Subscribes to C5 SSE + calls `POST /v1/approvals/{nonce}` |

**`ViewProfile`.** A `ViewProfile` is a declarative YAML layout recipe rendering an `Agent`, `Tag`, or `Workspace` into multiplexer panes across local or remote environments.

### Declarative `ViewProfile`s and `yoke view`

`yoke` embeds three compiled-in YAML `ViewProfile`s and overlays user YAML files (`*.yaml`, `*.yml`) from `view_profiles_dir` (default `~/.config/yoke/views`, overridable via `YOKE_VIEW_PROFILES_DIR` or `--dir`). Each profile is hashed by content, validated fail-closed on load, and resolved strictly through read-only C5 endpoints (`GET /v1/resolve/{ref}`, `GET /v1/agents/{id}`, `GET /v1/agents?tag=...`, `GET /v1/sessions/{id}`) without direct SQLite access.

| Built-in profile | Layout | Panes |
| --- | --- | --- |
| **`supervisor`** | `main-vertical` | Inline `attach` pane, live `c5_read` panes (`agents.tree`, `agents.inspect`, `tasks.list`), and a workspace `shell` pane |
| **`ui`** | `main-vertical` | Inline `attach` pane, live `c5_read` `sessions.events` pane, and a workspace `shell` pane |
| **`infra`** | `tiled` | Inline `attach` pane, live `c5_read` `agents.tree` pane, and two workspace `shell` panes |

**Schema and privilege boundary.** A `ViewProfile` is pure YAML data (`api_version: fabric.yoke/v1`, `kind: ViewProfile`) decoded with strict known-field checking. Every pane must declare one of three safe kinds:
1. **`c5_read`** — renders an allowlisted read-only C5 view (`agents.inspect`, `agents.tree`, `agents.list`, `sessions.inspect`, `sessions.events`, `tasks.list`, `status`, or `resolve`) with an optional poll interval.
2. **`attach`** — connects to the resolved session via thin inline attach (or split TUI mode), skipping or degrading cleanly on `--agent none` or sessionless targets.
3. **`shell`** — opens a plain shell in the resolved workspace directory with an optional read-only startup command restricted strictly against shell wrappers, approval endpoints, and mutating control-plane commands.

Profiles grant no new privilege: secret/token/hijack `env` keys, approval or mutating commands, and shell metacharacters or control characters in interpolated target values fail validation closed, and rendered tmux panes execute direct `argv` slices without `sh -c` interpolation.

**CLI commands:**
- `yoke view ls` (or `yoke view profiles`) — lists built-in and user-override profiles with source, content hash, layout, pane count, and description (`--format table|json`).
- `yoke view inspect <profile>` — prints the resolved YAML or JSON profile definition and pane specs (`--format yaml|json`).
- `yoke view open <profile> <ref>` — resolves `<ref>` (`agent:`, `tag:`, `ws:`, bare ID, or `none`) over C5 and either prints the render plan (`--dry-run`) or opens the layout in `tmux` (supporting `--tmux-socket <path>`, `--session <name>`, `--agent none`, `--server <url>`, and `--socket <path>`).
- `yoke view read <view>` — renders an allowlisted read-only C5 view once or on a poll interval (`--interval`), or streams live session SSE events (`sessions.events`).

### Thin Inline Attach vs. PTY Attach

Running a monolithic TUI process per pane does not fit dozens of open panes.

| Client mode | Footprint | Best for |
| --- | --- | --- |
| **Monolithic harness TUI** | Hundreds of MB per pane (e.g. Node/Bun TUIs grow to multi-GB across dozens of panes) | Focused interactive editing in a single pane when the harness's native TUI is desired |
| **Thin inline attach CLI** | `< 15 MB` RSS *(estimate, target Go client over C5 SSE)* | Default pane client for monitoring, steering, and remote attach; preserves terminal scrollback and avoids alt-screen conflicts |
| **PTY attach (`SandboxProvider` / local)** | Harness process only; remote PTY relayed over C5/C2 without external SSH | Full interactive TUI attach for external CLIs or remote sandbox shells |

**Single-writer session lease on interactive attach (binding).** Black-box CLI harnesses such as Claude Code do not lock their native transcript JSONL files; running a headless worker and an interactive CLI concurrently on the same native session ID silently branches `parentUuid` and loses turns. When any surface requests interactive PTY attach on a managed CLI agent:
1. **Component #2** acquires the **single-writer session lease** for that session.
2. The control plane stops any active headless `stream-json` worker cleanly first (closing stdin and waiting for exit).
3. The surface launches interactive `claude --resume <native_id>` **without** `--disable-slash-commands` (so `/exit` and `/compact` remain usable).
4. On interactive exit, Component #2 releases the lease and the agent returns to `Sleeping`, ready to wake headlessly on the exact same transcript.

### Session-Jump Feed (Shipped Today)

`yoke` ships a unified tab-separated feed for terminal multiplexer pickers and switchers:

```bash
yoke sessions ls --format jump [--all-hosts] [--headless]
```

Each line emits five tab-separated fields sorted by `UpdatedAt` descending: `badge`, `label`, `target`, `status`, `host`.

| Element | Shipped format | Meaning |
| --- | --- | --- |
| **Badges** | `◆` / `✳` | `◆` for `yoke`-managed sessions; `✳` for live external Claude Code sessions discovered read-only from `~/.claude/sessions/*.json` (sibling `*.key` files are never opened) |
| **Managed target** | `yoke:<host>:<id>` | Routes picker selection to `yoke sessions attach` on `<host>` |
| **Multiplexer targets** | `tmux:%<pane>` or `tmux:@<window>` | Stable pane or window IDs for external sessions running inside `tmux` (avoids stale session-name lookups) |
| **Non-tmux / headless target** | `cc:<host>:<id>` | External Claude Code sessions with no tmux target (or headless workers when `--headless` is passed) |
| **Multi-host aggregation** | `--all-hosts` | Queries the local daemon plus every `[[remote_servers]]` entry in parallel (3 s per-host timeout) |
| **Headless filtering** | `--headless` *(off by default)* | Headless `stream-json` workers also write `~/.claude/sessions/<pid>.json` (`entrypoint: "sdk-cli"`) and inherit `TMUX`/`TMUX_PANE` unless stripped. By default `yoke sessions ls` hides headless external sessions to avoid duplicate `✳` entries; `--headless` opts in to show them with status `headless` and target `cc:<host>:<id>`, and adapters strip `TMUX`/`TMUX_PANE` on spawn |

---

## 4. Greenfield Approval Bridge (HITL)

Remote approvals for blocked agents require a dedicated, authenticated Approval Bridge over C5 — never terminal keystroke injection (`tmux send-keys`), which fails on headless workers, remote sandboxes, and sleeping agents and lacks cryptographic binding to a pending action.

### Target Design

1. **Authenticated event subscriber:** Connects to Zone 1 C5 SSE (or webhook) with a scoped bridge token and subscribes to `agent.blocked` events where `kind` is `input` or `approval` (never `auth`, which routes to Zone 2).
2. **Single-use approval nonces in Zone 1:** When an agent blocks, Zone 1 mints a single-use cryptographic `nonce` bound to `{agent_id, session_id, turn, request_id, action_summary, expires_at}` and persists it in SQLite. The nonce survives if the agent transitions to `Sleeping` while waiting for a human.
3. **Verified approver identity:** Inbound chat/mobile callbacks verify platform signatures and map the caller ID to an authorized approver allowlist in Zone 1. Unverified or expired callbacks fail closed.
4. **API delivery with return-promptly semantics:** The bridge calls `POST /v1/approvals/{nonce}` with `{decision: allow | deny | reply, text, approver_id}`. Zone 1 atomically consumes the nonce once, records the decision in the Trajectory Log (C6), and either delivers `RespondPermission` (`control_response` `can_use_tool`) to an awake headless worker or enqueues a wake with `urgency: immediate` on a sleeping agent.
5. **Blocked-agent attention UX:** Senders messaging a blocked agent immediately receive `"queued: waiting on human"` instead of silent pile-up. Surfaces show `"N pending while blocked"`, letting operators answer, steer, or leave queued items waiting.

### Blocked-Question Routing Rules

| `blocked.kind` | Default route | Guardrails |
| --- | --- | --- |
| `input` *(plain question)* | Parent agent first → human on timeout | Max **1 escalation hop**. If the parent is `Sleeping` with a cold cache, route directly to human (or batch for the parent's next wake) rather than paying a cold wake for one question |
| `approval` *(tool gate, irreversible, cross-owner)* | **Human always** (Attention Inbox + Approval Bridge) | Configurable in `AgentSpec`, but irreversible and cross-owner actions never auto-approve via a parent |
| `auth` *(expired OAuth / missing token)* | **Zone 2 `EgressAndCredBroker`** ([workspaces-and-security.md](./workspaces-and-security.md)) | Escalates to human only if the broker cannot refresh |

---

## 5. `TrackerLink` Seam (Layer A Boundary)

Layer B never imports issue-tracker workflows, hierarchy rules, or credentials. External issue trackers attach strictly one-way via opaque `ExternalLink` records, outbound C6 domain events, and an inbound wake endpoint. The control plane works identically with GitHub Issues/PRs, any other issue tracker, or no tracker at all.

```mermaid
flowchart LR
  subgraph B["Layer B · Execution (Control plane)"]
    AG["Agent<br/>(charter, founding_task 0..1)"]
    TK["Task<br/>(outcome, capped report)"]
    EL["ExternalLink<br/>(opaque pointer)"]
    EV["Domain events (C6)<br/>agent.spawned, task.completed,<br/>agent.blocked, pr.opened"]
  end
  subgraph A["Layer A · External issue tracker"]
    SYNC["TrackerLink subscriber<br/>(e.g. GitHub sync bot)"]
    GH["GitHub Issues & PRs<br/>(or any issue tracker)"]
  end

  AG --- EL
  TK --- EL
  EL -. "opaque ref (url, external_id)" .-> GH
  EV -- "outbound events (1-way)" --> SYNC
  SYNC -- "status, comments, PR links" --> GH
  GH -- "PR review / blocker cleared:<br/>POST /v1/agents/{id}/wake" --> AG

  classDef z1 fill:#fef9c3,stroke:#a16207,color:#422006
  classDef la fill:#e5e7eb,stroke:#4b5563,color:#111827
  class AG,TK,EL,EV z1
  class SYNC,GH la
```

### `ExternalLink` Record Shape

Stored in Zone 1 SQLite alongside `Agent` and `Task`. Layer B treats `provider`, `entity_type`, and `external_id` as opaque strings.

```text
ExternalLink {
  id:           string
  target_kind:  "agent" | "task"
  target_id:    string
  provider:     string   // opaque: e.g. "github", "custom"
  entity_type:  string   // opaque: e.g. "issue", "pr", "epic", "doc"
  external_id:  string   // e.g. "org/repo#412"
  url:          string   // canonical deep link for surfaces
  relation:     "tracks" | "implements" | "informs" | "blocks"
  cached_title: string   // optional display cache written by subscribers; never authoritative
  cached_state: string
  synced_at:    timestamp
}
```

### Outbound Domain Events and Inbound Wakes

- **Outbound events (Contract C6 over C5 SSE / webhook):** Layer B emits `agent.spawned`, `agent.blocked`, `agent.slept`, `agent.woke`, `agent.handed_off`, `agent.retired`, `task.completed`, `task.failed`, `task.rejected`, `task.canceled`, and `pr.opened` (canonical C6 list in [runtime-and-adapters.md](./runtime-and-adapters.md)), carrying attached `ExternalLink`s and capped reports (2–8 KB). External subscribers consume these events to update tracker state, post summaries, or link PRs.
- **Inbound wake endpoint (Contract C5):**
  ```text
  POST /v1/agents/{id}/wake
  {
    idempotency_key:  string,
    trigger_source:   string,   // e.g. "github.pull_request_review"
    external_link_id: string?,  // optional ExternalLink ID
    wake_mode:        string?,  // optional override: resume | rollover:*
    payload:          object
  }
  ```
  When an external blocker clears or a GitHub PR review arrives, the external webhook handler calls `POST /v1/agents/{id}/wake`. While waiting, the agent remains `Sleeping` at `0 MB` worker RAM and `0` tokens.

### Tracker Sync Invariants and Starting Configuration

Two invariants govern how `TrackerLink` writes back to external issue trackers (**D8.8**):

1. **Zero-token updates by default (`I1`):** The control plane writes to the external tracker from Layer B domain events via plain API calls through the pluggable `TrackerLink` connector (defaulting to a no-op `none` connector when no tracker is configured). Agents hold no ticket-editing tools by default.
2. **Opt-in agent writes (`I2`):** Agent-written tracker updates (the token-spending path) are strictly opt-in per role/`AgentSpec` or per situation.

Concrete sync mechanics—event → action mapping, status mapping table, branch naming (`<issue-key>-<slug>`), one-to-one mapping (`one issue ↔ one task ↔ one owning agent`), and a non-destructive default that never creates or re-prioritises issues—are treated as an explicitly tunable **starting configuration** rather than fixed invariants (**Q8.6**).

### Example Mapping (GitHub Issues & PRs)

| External item | Layer B mapping | Notes |
| --- | --- | --- |
| **Tracking issue / epic** | Owner `Agent`'s `Charter` + optional `Founding task` | Finite goal; retiring the owner closes the founding task and emits `task.completed` |
| **Discrete issue** | Worker `Agent`'s `Task` (`ExternalLink` `relation: implements`) | Task outcome (`completed`, `failed`, `rejected`, `canceled`) + capped report sync back as issue comments or labels |
| **Pull request** | `ExternalLink` attached on `pr.opened` | Review comments or CI check failures trigger `POST /v1/agents/{id}/wake` |
| **Rolling area** *(CI, observability, on-call, coordinator)* | **Standing agent** (`Charter` only, no `Founding task`) | Runs indefinitely; handles discrete incoming tasks without an uncompletable founding task |

---

## 6. Decisions

| ID | Decision | Status | Rationale | Alternatives rejected |
| --- | --- | --- | --- | --- |
| **D8.1** | `yoke` CLI and any terminal multiplexer layout tool are independent peer clients sharing `GET /v1/resolve/{ref}` and one address grammar | agreed | Avoids coupling the control-plane CLI to a multiplexer or forcing layout tools to shell through `yoke`; both open any `agent:`, `task:`, `ses:`, `ws:`, `tag:`, or `spec:` ref | Making layout tools wrap `yoke attach`; building a multiplexer inside `yoke` |
| **D8.2** | Keep the user's terminal multiplexer as window manager; use thin inline attach (`< 15 MB` est.) by default and PTY attach only when native TUI is requested | agreed | Avoids multi-hundred-MB TUI overhead per pane and alt-screen fights while preserving multiplexer workflows | Running a heavy TUI client per pane; replacing the multiplexer |
| **D8.3** | Build the Approval Bridge over authenticated C5 events, single-use Zone 1 nonces, and `POST /v1/approvals/{nonce}` | agreed | Eliminates fragile terminal keystroke injection and works uniformly for headless, sleeping, and remote sandbox agents | Injecting approvals via `tmux send-keys` |
| **D8.4** | Attach external issue trackers strictly one-way via the `TrackerLink` seam (`ExternalLink`, C6 domain events, and `POST /v1/agents/{id}/wake`) | agreed | Keeps Layer B general across repositories, incident response, and issue trackers without coupling core state to tracker lifecycles | Embedding issue-tracker schemas inside Layer B; naming Layer B entities after formal planning objects |
| **D8.5** | Make `Founding task` optional (`0..1`): finite epic/issue agents get one; standing roles hold only a `Charter` *(canonical in [execution-model.md](./execution-model.md) `D1.2`)* | agreed | Standing roles (CI, observability, on-call, coordinator) never sit in an uncompletable task state | Requiring every agent to hold a founding task |
| **D8.6** | Route `blocked.input` to parent first (if warm, max 1 hop, human on timeout), `blocked.approval` always to human, `blocked.auth` to `EgressAndCredBroker` *(canonical in [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) `D2.6`)* | agreed | Avoids waking a cold-cache parent for one clarifying question while keeping irreversible or cross-owner approvals strictly human-gated | Routing every block to humans; unbounded multi-hop parent escalation |
| **D8.7** | Interactive CLI PTY attach acquires the single-writer session lease (Component #2) and stops the headless worker before launching `claude --resume <id>` without `--disable-slash-commands` *(canonical in [runtime-and-adapters.md](./runtime-and-adapters.md) `D6.2`)* | agreed | Prevents silent JSONL `parentUuid` branching under concurrent headless + interactive access and keeps `/exit` working | Running interactive attach concurrently with a headless worker |
| **D8.8** | Tracker updates are zero-token by default (`I1`: control plane writes via plain API calls through pluggable `TrackerLink` on domain events; agents hold no ticket-editing tools by default); agent-written tracker updates are opt-in per role/`AgentSpec` or situation (`I2`, token-spending path) | agreed | Keeps routine status/PR/comment sync deterministic and zero-token while allowing explicit roles to edit tickets when warranted | Giving every agent ticket-editing tools by default; coupling tracker updates to LLM turns |
| **D8.9** | Approvals (refines `D8.3`): `POST /v1/approvals/{nonce}` is the only approval route. Nonces are random, single-use, bound to (agent, request, lease fence) and expire; a replay gets 409. The approver identity is derived server-side from the caller's peer credentials, transport and surface, never from the request body. A caller whose process ancestry includes a supervised agent gets 403 `approver_is_agent`; agents see nonces redacted; the control-plane socket, token, config path and home are stripped from every harness environment. Where peer credentials are unavailable the route refuses (403 `peercred_unavailable`), and at `I1` the compiled policy records an `approval_integrity` isolation gap | agreed | Without isolation, an agent running as the same user could approve its own request; these rules make self-approval fail closed and say plainly where only isolation can close it. | Trusting an `approver_id` in the body; a separate permissions route; approving by keystrokes into a terminal. |

---

## 7. Open Questions

| ID | Question | Blocking? | Leaning |
| --- | --- | --- | --- |
| **Q8.1** | Should a terminal multiplexer layout tool connect agent panes via a tiny embedded SSE/PTY shim or invoke `yoke sessions attach` as an optional binary when present? | M2 | Resolve via C5 directly and support a tiny PTY/SSE client (with optional CLI attach fallback) so neither has a hard build dependency |
| **Q8.2** | How should chat/mobile identity map to authorized Zone 1 approvers, and what default TTL should govern unapproved nonces before re-notifying? | M3 | Map external user IDs to a configured approver allowlist in Zone 1; default 24 h nonce TTL while the agent sleeps |
| **Q8.3** | Should `yoke graph` ship an interactive web DAG view in M3 or stay CLI (`json\|dot\|mermaid`) + `yoke tree` until swarm size demands it? | no | CLI `tree` + `graph` first; add interactive web DAG view once `AgentEdge` history is populated |
| **Q8.4** | *(Post-v1; depends on `Handoff`)* How should a `TrackerLink` subscriber update external issue assignments when an agent hands off ownership (`handed_off_to`) to a new agent? | no | Subscribe to `agent.handed_off` and update the tracker's delegate/assignee metadata while keeping historical `ExternalLink` rows intact |
| **Q8.6** | Default `TrackerLink` sync configuration: event → action mapping, status mapping table, branch naming (`<issue-key>-<slug>`), one issue ↔ one task ↔ one owning agent mapping, and non-destructive default (never creating or re-prioritising issues) | M2 | Treat this non-destructive 1:1:1 mapping and `<issue-key>-<slug>` branch convention as the tunable starting configuration and refine from real runs |
