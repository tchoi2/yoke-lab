---
type: architecture
title: yoke architecture overview
description: Hub for yoke's target multi-harness control plane and current-state inventory. Covers motivation, design principles with today's status, functional layers, trust zones, all 15 components, the 6 extension seams, roadmap and v1 cut, and links to every sibling architecture doc.
status: active
audience: eng
scope: public
drafted: 2026-12-07
updated: 2026-12-19
---

# `yoke` architecture overview

`yoke` is a lightweight, multi-harness **control plane** that supervises both its own native Go agent loop (**Mode A**) and unmodified external coding harnesses (**Mode B** -- such as Claude Code, `opencode`, `agy`, Codex, and ACP-compatible agents) across local directories, OS jails, and remote container or VM sandboxes.

Start here. For **what runs on `origin/main` today** (stated strictly as verified `file:line` facts), read [current-state.md](./current-state.md). Everything else in this directory specifies **target design** or active subsystem contracts -- clearly separated from current behaviour and structured around six pluggable extension seams so `yoke` runs standalone out of the box while plugging cleanly into external gateways, sandboxes, credential brokers, and issue trackers.

---

## 1. Motivation

Running many parallel coding agents with today's standalone CLI harnesses hits four structural problems:

1. **Idle RAM exhaustion from resident runtimes:** Keeping dozens or hundreds of monolithic Node, Bun, or Python agent processes open in terminal panes wastes tens to hundreds of gigabytes of RAM while most sessions sit idle waiting on human input or child tasks.
2. **Silent prompt-cache misses and scattered policy:** Routing models through translation proxies or mismatched configs silently drops provider cache breakpoints (inflating long-session token costs by an order of magnitude). Compaction thresholds, output caps, and model tiers are fragmented across incompatible per-harness configs.
3. **Unbounded swarm chatter:** Peer-to-peer chat meshes between persistent agents multiply full-context wakeups, burn cold prompt prefixes across reporting hops, and lack global USD budgets or spawn circuit breakers.
4. **Coupling sessions to one local directory and terminal:** Harnesses assume a single local `cwd` per conversation, fighting multi-repo workspaces, subagent isolation, remote sandboxes, and disposable terminal or web surfaces.

**Core thesis -- compose, do not rewrite:** Keep Zone 1 a minimal trusted control plane: a server process with no harness code and no npm/PyPI dependency trees, which today ships as one static Go binary (`CGO_ENABLED=0`, 7 direct dependencies). External services such as a database are allowed behind seams. Let external harnesses run unmodified inside untrusted execution boundaries behind narrow, versioned contracts, while the control plane owns durable identity, scheduling, budgets, workspace snapshots, and policy compilation.

---

## 2. Design principles

| Principle | In one line | Today (`origin/main`) | Where it is defined |
| --- | --- | --- | --- |
| **Minimal trusted base** | The Zone 1 process contains no harness code and no npm/PyPI dependency trees; external services are allowed behind seams, and heavy third-party harnesses run confined in Zone 3. | Met: 7 direct Go deps (`go.mod`), pure Go SQLite, zero npm/PyPI in Zone 1 ([current-state.md Section 1](./current-state.md#1-process-model-and-daemon)). | [workspaces-and-security.md](./workspaces-and-security.md) |
| **Separate identity from process** | A durable **Agent** and its **Session** survive when its OS **Process** exits (`0 MB` idle RAM) or swaps harnesses via **Rollover**. | Met for `Active`/`IdleWarm`/`Sleeping`: durable `Agent`/`Session` registry, external harness reaping, lazy `session.db` close (`0` open FDs while sleeping), and lazy `Rollover` ([current-state.md Sections 1-2, 5](./current-state.md#5-orchestrator-lifecycle-workspaces-and-recovery)); remote wake recreates the sandbox from a snapshot, re-runs the declared `execution.sandbox.setup_script`, and tells the agent via a one-shot wake notice. With opt-in sleep tiers (`[sandbox.sleep].tiers`, off by default) a clean `hot` or `cold` resume keeps the environment behind a fenced, single-use generation (`cold` stops processes), with read-only wake counters, placement hot totals, and tier/demotion status surfaced in `/v1/status`, `/v1/agents`, the CLI, and the Web UI ([current-state.md Sections 5, 8-9](./current-state.md#8-api-principals-web-security-and-secret-redaction)); otherwise state outside the workspace still resets ([current-state.md Section 10](./current-state.md#10-honest-gaps-and-known-residuals)); `Hibernated` and `Paused` remain deferred. | [execution-model.md](./execution-model.md), [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) |
| **Supervisor outside the boundary** | Authoritative liveness, crash detection, credentials, and egress policy sit outside Zone 3; a compromised worker cannot fake progress or read real keys. | Met on Linux `I2` and remote `I3`/`I4`: `bwrap` + Landlock + seccomp + cgroup v2 + UDS `EgressBroker` locally, and `yoke.sandbox.driver/v1` + zero-secret `yoke-placeholder` env + delegated egress gateways remotely, with the guest UID reported as `effective_uid` and `execution.sandbox.root_policy` able to fail closed on a root sandbox ([current-state.md Sections 4, 6](./current-state.md#6-tools-isolation-and-remote-sandbox-drivers)); non-Linux local `I2` remains open, and local jailed `claude-code` and `agy` get their model key from the `EgressBroker` gateway (jail env holds only `yoke-placeholder`; `agy` keys come from the matching `[[providers]]` entry), while local jailed `opencode` still receives real keys. | [workspaces-and-security.md](./workspaces-and-security.md) |
| **Harnesses are black boxes** | Never fork upstream harnesses; drive them via compiled profiles (C7), streaming CLI/ACP protocols (C1), and gateway-level caching (C8). | Met: C1 `HarnessAdapter` + C7 Policy Compiler drive `yoke-native`, `claude-code`, `opencode`, and `agy` across local and remote Mode B with conformance suites (`33/33` harness, `12/13 + GAP(disk_total)` jail) and the opt-in Phases P0-P1 workload benchmark suite (`tools/bench-workload` running deterministic `PH1`-`PH10` traces across the frozen 13-repo public corpus on `bwrap`, the fake driver, and any external `yoke.sandbox.driver/v1` driver with P1 toggles, fail-closed quiet-host preflight, and Mann-Whitney U + Holm-Bonferroni comparison) ([current-state.md Sections 3-4, 6](./current-state.md#4-harnesses-and-execution-modes-mode-a-and-mode-b)). | [runtime-and-adapters.md](./runtime-and-adapters.md), [agent-design.md](./agent-design.md) |
| **Zero-token waiting & hub-and-spoke default** | Sleeping agents never poll; alarms, watchers, and coalesced **Inbox** batches wake them. Workers delegate hierarchically with capped reports (`2-8 KB`). | Met: wake queue with role-tier caps, coalesced `Inbox`, placement-aware `check_cmd` 0-token gate, non-overridable depth/fan-out/USD budget caps, and capped reports ([current-state.md Sections 5, 7](./current-state.md#7-scheduling-budgets-and-c9-wsd-relay)). | [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) |
| **Workspace != compute != conversation** | Multi-repo **Workspaces** and turn **Checkpoints** (C3) decouple from **Environments** and **Sessions**, supporting **I0-I4** subagent isolation. | Met for single-repo workspaces across `I0`-`I4`: `GitWorktreeStore` and `GitBundleStore` (SHA-1 + SHA-256), verified turn checkpoints, Layer 4 diff/promote gates, `/rewind`, `wt` hooks, per-agent snapshot ignore lists and retention (`execution.snapshot`), and a `64 MiB` per-download cap on remote snapshots ([current-state.md Section 5](./current-state.md#5-orchestrator-lifecycle-workspaces-and-recovery)); multi-repo composite checkpoints and `jj`/CoW stores remain future work. | [workspaces-and-security.md](./workspaces-and-security.md) |
| **One-way seams, disposable surfaces** | Layer B never depends on Layer A trackers or Layer C surfaces; closing a terminal or laptop never stops running work. | Met for core surfaces: `/v1/*` HTTP+SSE API, `GET /v1/resolve/{ref}`, `yoke attach` / `yoke --remote` TUI, persisted-auth HTMX Web UI, `.yokesession` export/import, `ViewProfile`, and `TrackerLink` seam ([current-state.md Sections 8-9](./current-state.md#9-surfaces-cli-tui-web-ui-exportimport-discovery-topology-and-acp)); real `TrackerLink` adapters and dedicated Approval Bridge UI remain open. | [surfaces-and-seams.md](./surfaces-and-seams.md) |
| **Append-only records, crash-safe turns** | Turn state and Trajectory logs are append-only; a started side-effecting step is never auto-replayed on restart; checkers never mutate history. | Met: trigger-guarded 3-tier SQLite state machine, passive crash recovery, non-blocking local crash recovery (`root_dev` guard), post-quiesce verified snapshots, and C9 `wsd` events stamped `trusted: false` ([current-state.md Sections 2, 5, 7](./current-state.md#2-registry-sessions-and-sqlite-stores)). | [execution-model.md](./execution-model.md), [runtime-and-adapters.md](./runtime-and-adapters.md) |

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
| **UX** | Disposable client | User auth token only | Layer C surfaces (1) |
| **Zone 1** | Trusted control plane (no harness code, no npm/PyPI trees) | Control-plane / gateway tokens only | Registry & ledger (2), Orchestrator & wake queue (3), WorkspaceStore (4), Policy compiler (5), Mode A native engine (6), Trajectory log (7), Insights (8) |
| **Zone 2** | Trusted perimeter (outside every sandbox; fail-closed) | **Yes** (injected at egress) | `ModelGateway` (9), `EgressAndCredBroker` (10), MCP & capability proxy (11), `SandboxProvider` & inner-jail enforcer (12) |
| **Zone 3** | Untrusted execution (unprivileged UID) | **Never** (placeholders only) | Harness workers & adapters (13), optional workspace relay `wsd` (14 -- always Zone 3, never authoritative for liveness, policy, or spend; C9 events stamped `trusted: false`), `WorkspaceExecutor` hands (15) |

```mermaid
flowchart TB
    subgraph UX["UX Plane - Layer C (Disposable Clients)"]
        C1["1 Surfaces, ViewProfiles & Approval Bridge\n(CLI/attach, multiplexer layouts, web, graph view)"]
    end

    subgraph D["Layer D - Agent Design (Git-Backed)"]
        SPEC["AgentSpec@hash (C10) + HarnessDescriptor"]
    end

    subgraph Z1["Zone 1 - Layer B Control Plane (No Harness Code, No npm/PyPI)"]
        C2["2 Agent Registry & Ledger (C5)"]
        C3["3 Orchestrator, Router & Wake Queue (C1)"]
        C4["4 WorkspaceStore & Checkpoints (C3)"]
        C5["5 Policy Compiler & Spec Index (C7)"]
        C6["6 Native Engine, Mode A (C4)"]
        C7["7 Trajectory Log (C6)"]
        C8["8 Insights: Cost, Budgets & Conformance"]
    end

    subgraph Z2["Zone 2 - Trusted Perimeter (Real Credentials, Fail-Closed)"]
        C9["9 ModelGateway Seam (C8)"]
        C10["10 EgressAndCredBroker Seam"]
        C11["11 MCP & Capability Proxy"]
        C12["12 SandboxProvider & Inner-Jail Enforcer"]
    end

    subgraph Z3["Zone 3 - Untrusted Execution (Placeholder Tokens Only)"]
        C13["13 Harness Workers & Adapters (Mode B)"]
        C14["14 Workspace Relay wsd (C9)"]
        C15["15 WorkspaceExecutor Hands (C2, Mode A)"]
    end

    A["Layer A - External Issue Tracker\n(TrackerLink: ExternalLink + Events)"]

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

| # | Component | Zone | Posture in `yoke` | Primary doc |
| --- | --- | --- | --- | --- |
| 1 | Surfaces and view profiles (incl. greenfield Approval Bridge) | UX | Borrow CLI/mux; build Approval Bridge | [surfaces-and-seams.md](./surfaces-and-seams.md) |
| 2 | Agent registry and ledger | 1 | Evolve from `yoke` SQLite actor store | [execution-model.md](./execution-model.md), [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) |
| 3 | Orchestrator, task router, and wake queue | 1 | Build (admission, role caps, spawn limits) | [execution-model.md](./execution-model.md), [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) |
| 4 | WorkspaceStore and checkpoints | 1 | Build (`GitWorktree`/`GitBundle` default) | [workspaces-and-security.md](./workspaces-and-security.md) |
| 5 | Policy compiler and AgentSpec index | 1 | Build (git-backed specs + `policy.gap`) | [agent-design.md](./agent-design.md) |
| 6 | Native engine (Mode A) | 1 | Evolve from `yoke` Go loop | [runtime-and-adapters.md](./runtime-and-adapters.md) |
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

| Seam | Contracts | Generic default in `yoke` | Defined in |
| --- | --- | --- | --- |
| **`ModelGateway` + `Provider`** | C4, C8 | Direct native provider HTTP passthrough (Anthropic, OpenAI, Gemini) or local proxy; role-based cache TTL and usage tagging. | [runtime-and-adapters.md](./runtime-and-adapters.md) |
| **`SandboxProvider` + `WorkspaceExecutor`** | C2 | Local host execution (`LocalHostExecutor`) and zero-daemon OS jails (`bwrap` on Linux, `Seatbelt` on macOS); pluggable remote container/VM RPC with keepalives. | [workspaces-and-security.md](./workspaces-and-security.md) |
| **`EgressAndCredBroker`** | Layers 1-2 | Local egress proxy with workspace-scoped tokens and a perimeter MCP proxy keeping SaaS OAuth tokens out of Zone 3. | [workspaces-and-security.md](./workspaces-and-security.md) |
| **`WorkspaceStore`** | C3 | `GitWorktreeStore` (local multi-repo checkouts) and `GitBundleStore` (remote hydrate/promote + diff-gate); swappable for `jj` or copy-on-write filesystems. | [workspaces-and-security.md](./workspaces-and-security.md) |
| **`TrackerLink`** | Layer A seam | Opaque `ExternalLink` pointers (`provider`, `entity_type`, `external_id`, `relation`) plus outbound domain events (`agent.spawned`, `task.completed`, `agent.blocked`, `pr.opened`); generic GitHub PR/issue adapter example. | [surfaces-and-seams.md](./surfaces-and-seams.md) |
| **`HarnessAdapter` + `SurfaceClient`** | C1, C5, C9 | Mode A native Go engine + streaming CLI/ACP adapter contract (Claude Code `stream-json`, `opencode`, `agy`, Codex); standalone `yoke` CLI/attach/web + peer multiplexer layouts & greenfield Approval Bridge. | [runtime-and-adapters.md](./runtime-and-adapters.md), [surfaces-and-seams.md](./surfaces-and-seams.md) |

---

## 6. Doc map and reading order

| File | Scope | Read it for |
| --- | --- | --- |
| [current-state.md](./current-state.md) | **Today (`origin/main`)** | Verified `file:line` inventory of what `yoke` does now, honest gaps, and a concept-by-concept gap table to target design. |
| [execution-model.md](./execution-model.md) | Target - Layer B | Durable `Agent`, `Task`, `Session`, `Turn`, `AgentEdge` DAG, `Tag`, `ExternalLink`, identity operations, control verbs, single-writer persistence. |
| [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) | Target - Layer B | `Active`/`IdleWarm`/`Sleeping`/`Hibernated`/`Rescheduling`/`Retired` states, orthogonal `Paused` & `blocked` flags, `Inbox` coalescing, single-writer lease, lazy `Rollover`, wake/spawn/hop guardrails. |
| [agent-design.md](./agent-design.md) | Target - Layer D | Git-backed `AgentSpec@<hash>` (C10), `HarnessDescriptor`, Policy Compiler & `policy.gap` (C7), built-in role presets. |
| [workspaces-and-security.md](./workspaces-and-security.md) | Target - Zones 1-3 | `Workspace`, `WorkspaceMount`, `I0-I4` isolation, `WorkspaceStore` (C3), `WorkspaceExecutor` (C2), P1-P5 placements, 4-layer security perimeter, untrusted `wsd` boundary. |
| [local-jail-i2.md](./local-jail-i2.md) | Active - Zones 1-3 | Linux `I2` `bwrap` + Landlock + seccomp + cgroup v2 + UDS `EgressBroker` architecture, fail-closed prerequisites, explicit limits, and conformance verification commands. |
| [remote-sandbox-driver.md](./remote-sandbox-driver.md) | Active - Zones 1-3 | Published `yoke.sandbox.driver/v1` stdio JSON-RPC 2.0 driver protocol (`pkg/sandboxdriver`), fail-closed `I3`/`I4` remote provider, Zone 1 liveness supervision, zero-secret env boundary, and driver conformance suite. |
| [sleep-tiers-proposal.md](./sleep-tiers-proposal.md) | Proposal - Layer B, Zones 1-3 | Sub-second wake for remote agents: `hot` / `warm` / `cold` sleep tiers on `yoke.sandbox.driver/v1` suspend/resume, capability advertisement, filesystem generation checks, typed lost/corrupt/unclean errors, the policy ladder and per-node hot cap, and the stress-harness measurement plan. |
| [sleep-tiers-implementation-plan.md](./sleep-tiers-implementation-plan.md) | Plan - Layer B, Zones 1-3 | PR-by-PR `yoke`-side implementation plan for the sleep tiers proposal, proven against the fake driver: twelve phases grouped into three provider deliveries (`hot` + `cold`, including the harness kept alive across `hot`; `warm` with a fresh launcher start; sub-second `warm`), the Zone 1 single-use generation fence, wake outcome classification, demotion policy, observability, and the stress-harness extension. |
| [workload-benchmark-proposal.md](./workload-benchmark-proposal.md) | Active (P0-P1 landed) - Zones 1-3 | Harness-agnostic, driver-based performance benchmark of coding operations (create, wake per sleep tier, clone, install, build, test, lint, git on a large repo, gateway model and credentialed calls) that runs the same suite on local `bwrap`, the fake driver, and any external `yoke.sandbox.driver/v1` driver: Phases P0-P1 (`tools/bench-workload`, frozen 13-repo `bench/corpus.toml` + lockfiles + traces, `--target driver`, `PH1`-`PH10`, P1 toggle axes, `yoke.bench.results/v1`, `compare`, fail-closed quiet-host preflight) are landed; P2 remains planned. |
| [runtime-and-adapters.md](./runtime-and-adapters.md) | Target - Zones 1-3 | Mode A native engine (C4), Mode B `HarnessAdapter` (C1), long-lived `stream-json` pattern, `wsd` relay (C9), `ModelGateway` caching, Trajectory log (C6), delta usage (C8), Insights. |
| [surfaces-and-seams.md](./surfaces-and-seams.md) | Target - Layers A & C | Contract C5 API & address grammar (`GET /v1/resolve/{ref}`), peer CLI/multiplexer surfaces, thin attach, Approval Bridge, one-way `TrackerLink` seam. |

**Recommended reading order:**
- *Evaluating `yoke` today:* `README.md` -> `current-state.md`.
- *Understanding the multi-agent model:* `execution-model.md` -> `lifecycle-and-scaling.md` -> `agent-design.md`.
- *Building an adapter, sandbox, or frontend integration:* `workspaces-and-security.md` -> `local-jail-i2.md` -> `remote-sandbox-driver.md` -> `runtime-and-adapters.md` -> `surfaces-and-seams.md`.

---

## 7. Roadmap and v1 cut

Execution proceeds in incremental stages, keeping every stage shippable on a single workstation before introducing remote sandboxes or standalone cloud deployment:

| Stage | Status on `origin/main` | Scope (landed vs. remaining) |
| --- | --- | --- |
| **Stage 1 - Control plane & surfaces** | **Landed** | Registry tables (`agents`, `tasks`, `agent_edges`, `workspaces`, `environments`, `external_links`, `tags`), `GET /v1/resolve/{ref}`, `GET /v1/topology`, server-derived principals + `authz.Can`, persisted hashed Web UI sessions + CSRF + immediate SSE revocation, linear per-stream SSE secret redactor, live attach TUI (`yoke attach`, `yoke --remote`), jump feed, `yoke agents tree`, and scrubbed `.yokesession` export/import. |
| **Stage 2 - Multi-harness task driver & sleep/wake** | **Landed** | Leader-fenced C1 orchestrator + `WakeQueue`, four adapters (`yoke-native`, `claude-code`, `opencode`, `agy`), single-writer session leases + persisted `agent_holds` with hold-fairness intent, delta cost accounting + mid-turn overrun kill, lazy `session.db` close, local `wsd` + `c9ingest`, lazy `Rollover`, C7 Policy Compiler + `AgentSpec` index, `/rewind` (`code`/`conversation`/`both`/`undo`), and `33/33` harness conformance suite. |
| **Stage 3 - Isolation, remote executors & views** | **Mostly landed** | **Landed:** Linux `I2` `bwrap` OS jail + `EgressBroker` (`12/13 + GAP(disk_total)` jail conformance), published `yoke.sandbox.driver/v1` OpenRPC driver protocol + `RemoteExecutor` (C2), Remote Mode B (`claude-code` api_key + oauth, `opencode`, `agy`) with Zone 1 harness-home allowlists and integrity gates, `GitWorktreeStore`/`GitBundleStore` (SHA-1 + SHA-256) with Layer 4 diff + `executable-harness-config` gates and `branch`/`patch`/`bundle` promote, local crash recovery + orphan scan, `wt` hooks, and declarative `ViewProfile`. **Remaining:** macOS Seatbelt / non-Linux `I2`, `P08` `disk_total` quota, local Zone 2 broker credential injection for `opencode` (local jailed `claude-code` and `agy` landed) + MCP OAuth proxy, real `TrackerLink` adapters, dedicated Approval Bridge UI, and OTel GenAI export. |
| **Stage 4 - Always-on service, multi-tenancy & next-gen stores** | **Planned** | Multi-user OIDC / per-agent scoped Bearer tokens, native TLS/mTLS, optional standalone control-plane service (Postgres/Litestream), `Hibernated` / `Paused` / fleet-wide `Fork` & `Handoff`, multi-repo composite checkpoints, and next-generation `WorkspaceStore` backends (`jj`, copy-on-write overlays). |

### v1 cut (landed vs. remaining / deferred)

| Landed on `origin/main` | Remaining / deferred to later stages |
| --- | --- |
| **Spawn** with optional founding task (`0..1`); **Tasks** with outcomes; coalescing **Inbox**; **Rewind** (`code`/`conversation`/`both`/`undo`); scrubbed `.yokesession` export/import (`yoke-native`) | Scoped fleet-wide **Fork** (native adapter only today), **Handoff**, `Paused` flag (`Pause`/`Unpause` verbs), non-native session export |
| **Resume** and lazy control-plane **Rollover**; C1 `Deliver` (`follow_up`/`park`/`steer`) + separate `Interrupt` / `CancelTask` / `Terminate`; `yoke-native`, `claude-code`, `opencode`, and `agy` across local + remote Mode B | **Hibernated** agent lifecycle implementation (driver `sandbox.suspend`/`resume` RPC exists; agents stop at **Sleeping** today) |
| **Active** / **IdleWarm** / **Sleeping** / **Retired** states + typed `blocked` flag; single-writer session lease + persisted `agent_holds` (PTY handoff); delta cost accounting + `cost_untracked` | Automated **Spec upgrades** (content-hash pinning is sufficient for v1); OTel GenAI trajectory exporter |
| `reports_to`, `spawned_by`, and `feeds_into` edges; `yoke agents tree`; `GET /v1/topology`; `ViewProfile` YAML + tmux renderer; `wt` post-create/pre-remove hooks | Dedicated Approval Bridge UI, real `TrackerLink` adapters (only `Noop` seam today), shared `Tag` context-recipe assembly |
| **Safety rails:** close `session.db` while **Sleeping** (`0` open FDs); wake queue + role concurrency caps; non-overridable depth/fan-out/USD budget caps; explicit `Retire` `child_policy` + private-store purge; Linux `I2` `bwrap` jail + remote `I3`/`I4` zero-secret boundary + AST listener audit | macOS Seatbelt / non-Linux `I2` jail; `P08` `disk_total` workspace quota; local Zone 2 broker credential injection for `opencode` & MCP OAuth proxy; multi-user OIDC / per-agent scoped tokens; standalone cloud service & `jj`/CoW `WorkspaceStore` backends |

---

## 8. Decisions

| ID | Decision | Status | Rationale | Alternatives rejected |
| --- | --- | --- | --- | --- |
| D0.1 | Keep one minimal control plane (Zone 1: a server with no harness code and no npm/PyPI trees in the process) supervising unmodified external harnesses (Zone 3) | agreed | Preserves low idle footprint and a tiny auditable TCB without rewriting mature upstream coding harnesses. | Adopting a heavy Node/Python harness as the outer control plane; rewriting all harnesses in Go. |
| D0.2 | Separate four functional layers (A Planning, D Agent design, B Execution, C Views) with one-way dependencies | agreed | Keeps `yoke` standalone and reusable across any issue tracker, role library, or terminal/web UX. | Coupling execution entities to one issue tracker's hierarchy or one TUI process. |
| D0.3 | Isolate all environment-specific integrations behind six explicit extension seams with local defaults | agreed | Lets `yoke` run out of the box on a laptop while plugging cleanly into managed gateways, sandboxes, and credential brokers. | Hardcoding one cloud sandbox, gateway, or tracker into Zone 1. |
| D0.4 | Make `Agent` (not a separate container) the durable single-owner node; use `Tag` for ownerless grouping | agreed | Eliminates "two trees" confusion while still supporting ownerless peer batches and multi-repo tags. | Separate container entity above `Session`; overloading tracker "workstream" terminology. |
| D0.5 | Treat CLI (`yoke`) and terminal multiplexer layouts as peer clients of Contract C5 | agreed | Removes forced dependencies between tools while sharing one `GET /v1/resolve/{ref}` address grammar. | Making the multiplexer require shelling out to `yoke` or embedding tmux management inside `yoke`. |
| D0.6 | Keep `current-state.md` strictly factual (`origin/main` `file:line`) and separate from target design docs | agreed | Prevents readers and contributors from confusing implemented behaviour with planned architecture. | Mixing current behaviour and future plans in one file; citing unmerged PRs. |

## 9. Open questions

Hub-level open questions only; subsystem questions live in their owning sibling docs (e.g., default worker engine in [runtime-and-adapters.md](./runtime-and-adapters.md) `Q6.3`, rollover threshold in [lifecycle-and-scaling.md](./lifecycle-and-scaling.md) `Q2.1`).

| ID | Question | Blocking? | Leaning |
| --- | --- | --- | --- |
| Q0.1 | Native Zone 1 `Provider` implementation: stay on Go stdlib `net/http` SSE vs. pinned official provider SDKs | no | Stay on stdlib `net/http` for v1; cleanly reversible behind Contract C4. |
| Q0.2 | Dedicated cross-agent shared context store (beyond `MEMORY.md`, `Tag` context, and git artifacts) | no | Defer to a dedicated design doc once v1 multi-agent workflows run daily. |
