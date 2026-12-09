---
type: architecture
title: tawl architecture overview
description: Hub for tawl's target multi-harness control plane and current-state inventory. Covers motivation, design principles with today's status, functional layers, trust zones, all 15 components, the 6 extension seams, roadmap and v1 cut, and links to every sibling architecture doc.
status: draft
audience: eng
scope: public
drafted: 2026-12-07
---

# `tawl` architecture overview

`tawl` is evolving from a single-harness Go agent daemon into a lightweight, multi-harness **control plane** that supervises both its own native Go agent loop (**Mode A**) and unmodified external coding harnesses (**Mode B**—such as Claude Code, `opencode`, Codex, and ACP-compatible agents) across local directories, OS jails, and remote container or VM sandboxes.

Start here. For **what runs on `origin/main` today** (stated strictly as verified `file:line` facts), read [current-state.md](./current-state.md). Everything else in this directory specifies **target design**—clearly separated from current behaviour and structured around six pluggable extension seams so `tawl` runs standalone out of the box while plugging cleanly into external gateways, sandboxes, credential brokers, and issue trackers.

---

## 1. Motivation

Running many parallel coding agents with today's standalone CLI harnesses hits four structural problems:

1. **Idle RAM exhaustion from resident runtimes:** Keeping dozens or hundreds of monolithic Node, Bun, or Python agent processes open in terminal panes wastes tens to hundreds of gigabytes of RAM while most sessions sit idle waiting on human input or child tasks.
2. **Silent prompt-cache misses and scattered policy:** Routing models through translation proxies or mismatched configs silently drops provider cache breakpoints (inflating long-session token costs by an order of magnitude). Compaction thresholds, output caps, and model tiers are fragmented across incompatible per-harness configs.
3. **Unbounded swarm chatter:** Peer-to-peer chat meshes between persistent agents multiply full-context wakeups, burn cold prompt prefixes across reporting hops, and lack global USD budgets or spawn circuit breakers.
4. **Coupling sessions to one local directory and terminal:** Harnesses assume a single local `cwd` per conversation, fighting multi-repo workspaces, subagent isolation, remote sandboxes, and disposable terminal or web surfaces.

**Core thesis — compose, do not rewrite:** Keep Zone 1 a minimal trusted control plane: a server process with no harness code and no npm/PyPI dependency trees, which today ships as one static Go binary (`CGO_ENABLED=0`, 4 direct dependencies). External services such as a database are allowed behind seams. Let external harnesses run unmodified inside untrusted execution boundaries behind narrow, versioned contracts, while the control plane owns durable identity, scheduling, budgets, workspace snapshots, and policy compilation.

---

## 2. Design principles

| Principle | In one line | Today (`origin/main`) | Where it is defined |
| --- | --- | --- | --- |
| **Minimal trusted base** | The Zone 1 process contains no harness code and no npm/PyPI dependency trees; external services are allowed behind seams, and heavy third-party harnesses run confined in Zone 3. | Met: 4 direct Go deps (`go.mod`), pure Go SQLite ([current-state.md §1](./current-state.md#1-process-model-and-daemon)). | [workspaces-and-security.md](./workspaces-and-security.md) |
| **Separate identity from process** | A durable **Agent** and its **Session** survive when its OS **Process** exits (`0 MB` idle RAM) or swaps harnesses via **Rollover**. | Partial: native sessions are lightweight Go actors; external harness reaping and lazy DB closing are target design ([current-state.md §1–2](./current-state.md#1-process-model-and-daemon)). | [execution-model.md](./execution-model.md), [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) |
| **Supervisor outside the boundary** | Authoritative liveness, crash detection, credentials, and egress policy sit outside Zone 3; a compromised worker cannot fake progress or read real keys. | Not started: tools execute directly on the host as the daemon's user ([current-state.md §4](./current-state.md#4-tools-and-safety)). | [workspaces-and-security.md](./workspaces-and-security.md) |
| **Harnesses are black boxes** | Never fork upstream harnesses; drive them via compiled profiles (C7), streaming CLI/ACP protocols (C1), and gateway-level caching (C8). | Partial: read-only Claude Code discovery exists ([current-state.md §8](./current-state.md#8-discovery-and-jump-feed)); external adapters are target design. | [runtime-and-adapters.md](./runtime-and-adapters.md), [agent-design.md](./agent-design.md) |
| **Zero-token waiting & hub-and-spoke default** | Sleeping agents never poll; alarms, watchers, and coalesced **Inbox** batches wake them. Workers delegate hierarchically with capped reports (`2–8 KB`). | Partial: 5 s scheduler with `check_cmd` 0-token gate and 2 KB worker notices exist ([current-state.md §4–5](./current-state.md#5-scheduling-and-budgets)). | [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) |
| **Workspace ≠ compute ≠ conversation** | Multi-repo **Workspaces** and turn **Checkpoints** (C3) decouple from **Environments** and **Sessions**, supporting **I0–I4** subagent isolation. | Partial: single `cwd` plus optional single-repo `git worktree` ([current-state.md §2](./current-state.md#2-sessions-and-stores)). | [workspaces-and-security.md](./workspaces-and-security.md) |
| **One-way seams, disposable surfaces** | Layer B never depends on Layer A trackers or Layer C surfaces; closing a terminal or laptop never stops running work. | Partial: `/v1/*` HTTP+SSE API, `--server` remote CLI, inline attach, and web UI exist ([current-state.md §6–9](./current-state.md#6-api-and-auth)). | [surfaces-and-seams.md](./surfaces-and-seams.md) |
| **Append-only records, crash-safe turns** | Turn state and Trajectory logs are append-only; a started side-effecting step is never auto-replayed on restart; checkers never mutate history. | Met for native runs: trigger-guarded 3-tier SQLite state machine + passive crash recovery ([current-state.md §2](./current-state.md#2-sessions-and-stores)). | [execution-model.md](./execution-model.md), [runtime-and-adapters.md](./runtime-and-adapters.md) |

---

## 3. Layers, trust zones, and system overview

The architecture separates **four functional layers** (what each part owns) and **four trust zones** (where code and credentials live):

| Layer | Name | Owns | Dependency rule |
| --- | --- | --- | --- |
| **A** | Planning | External issue tracker, referenced opaquely via `ExternalLink` and domain events | Layer B never depends on Layer A. |
| **D** | Agent design | Immutable git-backed **AgentSpecs** (C10) and pure-data **HarnessDescriptors** | Layer B reads only the typed execution contract and context recipe. |
| **B** | Execution | **Agents**, **Tasks**, **Sessions**, **Turns**, **Workspaces**, **Inbox**, wake queue, ledger | Core control plane (Zone 1). |
| **C** | Views | CLI and attach, terminal multiplexer layouts, web UI, approval bridge, graph view | Clients of Contract C5 only; never own process lifetime. |

| Zone | Trust posture | Holds real credentials? | Contents (Component #) |
| --- | --- | --- | --- |
| **UX** | Disposable client | User auth token only | Layer C surfaces (#1) |
| **Zone 1** | Trusted control plane (no harness code, no npm/PyPI trees) | Control-plane / gateway tokens only | Registry & ledger (#2), Orchestrator & wake queue (#3), WorkspaceStore (#4), Policy compiler (#5), Mode A native engine (#6), Trajectory log (#7), Insights (#8) |
| **Zone 2** | Trusted perimeter (outside every sandbox; fail-closed) | **Yes** (injected at egress) | `ModelGateway` (#9), `EgressAndCredBroker` (#10), MCP & capability proxy (#11), `SandboxProvider` & inner-jail enforcer (#12) |
| **Zone 3** | Untrusted execution (unprivileged UID) | **Never** (placeholders only) | Harness workers & adapters (#13), optional workspace relay `wsd` (#14 — always Zone 3, never authoritative for liveness, policy, or spend; C9 events stamped `trusted: false`), `WorkspaceExecutor` hands (#15) |

```mermaid
flowchart TB
    subgraph UX["UX Plane · Layer C (Disposable Clients)"]
        C1["1 Surfaces, ViewProfiles & Approval Bridge\n(CLI/attach, multiplexer layouts, web, graph view)"]
    end

    subgraph D["Layer D · Agent Design (Git-Backed)"]
        SPEC["AgentSpec@hash (C10) + HarnessDescriptor"]
    end

    subgraph Z1["Zone 1 · Layer B Control Plane (No Harness Code, No npm/PyPI)"]
        C2["2 Agent Registry & Ledger (C5)"]
        C3["3 Orchestrator, Router & Wake Queue (C1)"]
        C4["4 WorkspaceStore & Checkpoints (C3)"]
        C5["5 Policy Compiler & Spec Index (C7)"]
        C6["6 Native Engine, Mode A (C4)"]
        C7["7 Trajectory Log (C6)"]
        C8["8 Insights: Cost, Budgets & Conformance"]
    end

    subgraph Z2["Zone 2 · Trusted Perimeter (Real Credentials, Fail-Closed)"]
        C9["9 ModelGateway Seam (C8)"]
        C10["10 EgressAndCredBroker Seam"]
        C11["11 MCP & Capability Proxy"]
        C12["12 SandboxProvider & Inner-Jail Enforcer"]
    end

    subgraph Z3["Zone 3 · Untrusted Execution (Placeholder Tokens Only)"]
        C13["13 Harness Workers & Adapters (Mode B)"]
        C14["14 Workspace Relay wsd (C9)"]
        C15["15 WorkspaceExecutor Hands (C2, Mode A)"]
    end

    A["Layer A · External Issue Tracker\n(TrackerLink: ExternalLink + Events)"]

    C1 -->|"C5 HTTPS + SSE"| C2
    SPEC --> C5
    C2 -.->|"ExternalLink & Events"| A
    C2 <--> C3
    C2 <--> C4
    C3 --> C5
    C3 --> C6
    C3 -->|"C1 StartOrWake / RunTask"| C12
    C4 -->|"C3 Hydrate / Snapshot / Diff-Gate"| C12
    C6 -->|"C2 Tool RPC"| C15
    C6 -->|"C4 Native Passthrough"| C9
    C12 --> C13
    C12 --> C15
    C13 --- C14
    C14 -->|"C9 Outbound Outbox (trusted: false)"| C7
    C14 -->|"Scoped MCP"| C11
    C13 -->|"Model Calls"| C9
    C13 -->|"Egress"| C10
    C15 -->|"Egress"| C10
    C9 -->|"C8 Usage"| C7
    C7 --> C8
```

---

## 4. The 15 components

Component numbers are fixed across all architecture documents.

| # | Component | Zone | Posture in `tawl` | Primary doc |
| --- | --- | --- | --- | --- |
| 1 | Surfaces and view profiles (incl. greenfield Approval Bridge) | UX | Borrow CLI/mux; build Approval Bridge | [surfaces-and-seams.md](./surfaces-and-seams.md) |
| 2 | Agent registry and ledger | 1 | Evolve from `tawl` SQLite actor store | [execution-model.md](./execution-model.md), [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) |
| 3 | Orchestrator, task router, and wake queue | 1 | Build (admission, role caps, spawn limits) | [execution-model.md](./execution-model.md), [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) |
| 4 | WorkspaceStore and checkpoints | 1 | Build (`GitWorktree`/`GitBundle` default) | [workspaces-and-security.md](./workspaces-and-security.md) |
| 5 | Policy compiler and AgentSpec index | 1 | Build (git-backed specs + `policy.gap`) | [agent-design.md](./agent-design.md) |
| 6 | Native engine (Mode A) | 1 | Evolve from `tawl` Go loop | [runtime-and-adapters.md](./runtime-and-adapters.md) |
| 7 | Trajectory log | 1 | Build (3-layer schema + OTel GenAI export) | [runtime-and-adapters.md](./runtime-and-adapters.md) |
| 8 | Insights: cost, budgets, conformance | 1 | Build read-only projections + test runner | [runtime-and-adapters.md](./runtime-and-adapters.md) |
| 9 | **`ModelGateway` seam** | 2 | Extension seam (direct passthrough default) | [runtime-and-adapters.md](./runtime-and-adapters.md) |
| 10 | **`EgressAndCredBroker` seam** | 2 | Extension seam (local egress proxy default) | [workspaces-and-security.md](./workspaces-and-security.md) |
| 11 | MCP and capability proxy | 2 | Thin Zone 2 proxy keeping OAuth out of Zone 3 | [workspaces-and-security.md](./workspaces-and-security.md) |
| 12 | **`SandboxProvider` & inner-jail enforcer** | 2 | Extension seam (local OS jail default) | [workspaces-and-security.md](./workspaces-and-security.md) |
| 13 | Harness workers and adapters (Mode B) | 3 | Build thin per-harness adapters | [runtime-and-adapters.md](./runtime-and-adapters.md) |
| 14 | Workspace relay (`wsd`) | 3 | Build small static Go relay/outbox (always Zone 3; never authoritative for liveness, policy, or spend) | [runtime-and-adapters.md](./runtime-and-adapters.md), [workspaces-and-security.md](./workspaces-and-security.md) |
| 15 | **`WorkspaceExecutor` (Hands)** | 3 | Extension seam (local host executor default) | [workspaces-and-security.md](./workspaces-and-security.md) |

---

## 5. Extension seams

Every environment- or organization-specific integration sits behind one of six named seams with a working standalone default:

| Seam | Contracts | Generic default in `tawl` | Defined in |
| --- | --- | --- | --- |
| **`ModelGateway` + `Provider`** | C4, C8 | Direct native provider HTTP passthrough (Anthropic, OpenAI, Gemini) or local proxy; role-based cache TTL and usage tagging. | [runtime-and-adapters.md](./runtime-and-adapters.md) |
| **`SandboxProvider` + `WorkspaceExecutor`** | C2 | Local host execution (`LocalHostExecutor`) and zero-daemon OS jails (`bwrap` on Linux, `Seatbelt` on macOS); pluggable remote container/VM RPC with keepalives. | [workspaces-and-security.md](./workspaces-and-security.md) |
| **`EgressAndCredBroker`** | Layers 1–2 | Local egress proxy with workspace-scoped tokens and a perimeter MCP proxy keeping SaaS OAuth tokens out of Zone 3. | [workspaces-and-security.md](./workspaces-and-security.md) |
| **`WorkspaceStore`** | C3 | `GitWorktreeStore` (local multi-repo checkouts) and `GitBundleStore` (remote hydrate/promote + diff-gate); swappable for `jj` or copy-on-write filesystems. | [workspaces-and-security.md](./workspaces-and-security.md) |
| **`TrackerLink`** | Layer A seam | Opaque `ExternalLink` pointers (`provider`, `entity_type`, `external_id`, `relation`) plus outbound domain events (`agent.spawned`, `task.completed`, `agent.blocked`, `pr.opened`); generic GitHub PR/issue adapter example. | [surfaces-and-seams.md](./surfaces-and-seams.md) |
| **`HarnessAdapter` + `SurfaceClient`** | C1, C5, C9 | Mode A native Go engine + streaming CLI/ACP adapter contract (Claude Code `stream-json`, `opencode`, Codex); standalone `tawl` CLI/attach/web + peer multiplexer layouts & greenfield Approval Bridge. | [runtime-and-adapters.md](./runtime-and-adapters.md), [surfaces-and-seams.md](./surfaces-and-seams.md) |

---

## 6. Doc map and reading order

| File | Scope | Read it for |
| --- | --- | --- |
| [current-state.md](./current-state.md) | **Today (`origin/main`)** | Verified `file:line` inventory of what `tawl` does now, plus a concept-by-concept gap table to target design. |
| [execution-model.md](./execution-model.md) | Target · Layer B | Durable `Agent`, `Task`, `Session`, `Turn`, `AgentEdge` DAG, `Tag`, `ExternalLink`, identity operations, control verbs, single-writer persistence. |
| [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) | Target · Layer B | `Active`/`IdleWarm`/`Sleeping`/`Hibernated`/`Rescheduling`/`Retired` states, orthogonal `Paused` & `blocked` flags, `Inbox` coalescing, single-writer lease, lazy `Rollover`, wake/spawn/hop guardrails. |
| [agent-design.md](./agent-design.md) | Target · Layer D | Git-backed `AgentSpec@<hash>` (C10), `HarnessDescriptor`, Policy Compiler & `policy.gap` (C7), built-in role presets. |
| [workspaces-and-security.md](./workspaces-and-security.md) | Target · Zones 1–3 | `Workspace`, `WorkspaceMount`, `I0–I4` isolation, `WorkspaceStore` (C3), `WorkspaceExecutor` (C2), P1–P5 placements, 4-layer security perimeter, untrusted `wsd` boundary. |
| [remote-sandbox-driver.md](./remote-sandbox-driver.md) | Active · Zones 1–3 | Published `tawl.sandbox.driver/v1` stdio JSON-RPC 2.0 driver protocol (`pkg/sandboxdriver`), fail-closed `I3`/`I4` remote provider, Zone 1 liveness supervision, zero-secret env boundary, and driver conformance suite. |
| [runtime-and-adapters.md](./runtime-and-adapters.md) | Target · Zones 1–3 | Mode A native engine (C4), Mode B `HarnessAdapter` (C1), long-lived `stream-json` pattern, `wsd` relay (C9), `ModelGateway` caching, Trajectory log (C6), delta usage (C8), Insights. |
| [surfaces-and-seams.md](./surfaces-and-seams.md) | Target · Layers A & C | Contract C5 API & address grammar (`GET /v1/resolve/{ref}`), peer CLI/multiplexer surfaces, thin attach, Approval Bridge, one-way `TrackerLink` seam. |

**Recommended reading order:**
- *Evaluating `tawl` today:* `README.md` → `current-state.md`.
- *Understanding the multi-agent model:* `execution-model.md` → `lifecycle-and-scaling.md` → `agent-design.md`.
- *Building an adapter, sandbox, or frontend integration:* `workspaces-and-security.md` → `runtime-and-adapters.md` → `surfaces-and-seams.md`.

---

## 7. Roadmap and v1 cut (target design)

Execution proceeds in incremental stages, keeping every stage shippable on a single workstation before introducing remote sandboxes or standalone cloud deployment:

| Stage | Target focus |
| --- | --- |
| **Stage 1 · Control plane & surfaces** | Generalize registry tables (`Agent`, `Task`, `AgentEdge`, `Workspace`, `ExternalLink`), 3-layer Trajectory schema, `GET /v1/resolve/{ref}`, authenticated remote CLI/attach, jump feed, and `tawl tree`. |
| **Stage 2 · Two-harness task driver & sleep/wake** | Implement C1 orchestrator + wake queue, first external adapter (long-lived streaming CLI worker with single-writer session lease and delta cost accounting), local `wsd`, lazy `Rollover`, Policy Compiler basics, and side-by-side cost/conformance runner. |
| **Stage 3 · Isolation, remote executors & views** | Implement `bwrap`/`Seatbelt` local jail driver (P2), pluggable remote `WorkspaceExecutor` (C2) + `GitBundleStore` with Layer 4 pre-promote diff-gate, Zone 2 MCP proxy, declarative `ViewProfile` layouts, and greenfield Approval Bridge. |
| **Stage 4 · Always-on service, cloud placement & next-gen stores** | Optional standalone control-plane service (with Postgres/Litestream option), remote autonomous sandbox placements (P4/P5), `Hibernated` suspend/resume, and next-generation `WorkspaceStore` backends (`jj`, copy-on-write overlays). |

### v1 cut (what ships first vs. deferred)

| Included in v1 | Deferred to later stages |
| --- | --- |
| **Spawn** with optional founding task (`0..1`); **Tasks** with outcomes; coalescing **Inbox** | **Rewind**, scoped **Fork**, **Handoff**, `Paused` flag (`Pause` / `Unpause` verbs) |
| **Resume** and lazy control-plane **Rollover**; C1 `Deliver` (`mode: follow_up\|park`, `urgency: immediate\|batch\|passive`) + separate `Interrupt` / `CancelTask` / `Terminate` everywhere; `mode: steer` where `capabilities.steer` is true (falls back to `follow_up`) | **Hibernated** implementation (state is defined in the model; v1 agents go no further than **Sleeping**) |
| **Active** / **IdleWarm** (grace windows owned by [lifecycle-and-scaling.md](./lifecycle-and-scaling.md): 5–15 min interactive owners, 1–2 min workers) / **Sleeping** states + typed `blocked` flag; single-writer session lease (`AttachPTY` stops headless worker first); delta cost accounting | Automated **Spec upgrades** (pinning by content hash is sufficient for v1) |
| `reports_to`, `spawned_by`, and `feeds_into` edges; `tawl tree` | Graph visualization UI |
| **Mandatory v1 safety rails:** close `session.db` while **Sleeping** (`0` open FDs); wake queue + role concurrency caps; non-overridable depth, fan-out, carved-USD budget, and spawn-rate caps; explicit `Retire` `child_policy` | Remote multi-tenant cloud placement & copy-on-write `WorkspaceStore` backends |

---

## 8. Decisions

| ID | Decision | Status | Rationale | Alternatives rejected |
| --- | --- | --- | --- | --- |
| D0.1 | Keep one minimal control plane (Zone 1: a server with no harness code and no npm/PyPI trees in the process) supervising unmodified external harnesses (Zone 3) | agreed | Preserves low idle footprint and a tiny auditable TCB without rewriting mature upstream coding harnesses. | Adopting a heavy Node/Python harness as the outer control plane; rewriting all harnesses in Go. |
| D0.2 | Separate four functional layers (A Planning, D Agent design, B Execution, C Views) with one-way dependencies | agreed | Keeps `tawl` standalone and reusable across any issue tracker, role library, or terminal/web UX. | Coupling execution entities to one issue tracker's hierarchy or one TUI process. |
| D0.3 | Isolate all environment-specific integrations behind six explicit extension seams with local defaults | agreed | Lets `tawl` run out of the box on a laptop while plugging cleanly into managed gateways, sandboxes, and credential brokers. | Hardcoding one cloud sandbox, gateway, or tracker into Zone 1. |
| D0.4 | Make `Agent` (not a separate container) the durable single-owner node; use `Tag` for ownerless grouping | agreed | Eliminates "two trees" confusion while still supporting ownerless peer batches and multi-repo tags. | Separate container entity above `Session`; overloading tracker "workstream" terminology. |
| D0.5 | Treat CLI (`tawl`) and terminal multiplexer layouts as peer clients of Contract C5 | agreed | Removes forced dependencies between tools while sharing one `GET /v1/resolve/{ref}` address grammar. | Making the multiplexer require shelling out to `tawl` or embedding tmux management inside `tawl`. |
| D0.6 | Keep `current-state.md` strictly factual (`origin/main` `file:line`) and separate from target design docs | agreed | Prevents readers and contributors from confusing implemented behaviour with planned architecture. | Mixing current behaviour and future plans in one file; citing unmerged PRs. |

## 9. Open questions

Hub-level open questions only; subsystem questions live in their owning sibling docs (e.g., default worker engine in [runtime-and-adapters.md](./runtime-and-adapters.md) `Q6.3`, rollover threshold in [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) `Q2.1`).

| ID | Question | Blocking? | Leaning |
| --- | --- | --- | --- |
| Q0.1 | Native Zone 1 `Provider` implementation: stay on Go stdlib `net/http` SSE vs. pinned official provider SDKs | no | Stay on stdlib `net/http` for v1; cleanly reversible behind Contract C4. |
| Q0.2 | Dedicated cross-agent shared context store (beyond `MEMORY.md`, `Tag` context, and git artifacts) | no | Defer to a dedicated design doc once v1 multi-agent workflows run daily. |
