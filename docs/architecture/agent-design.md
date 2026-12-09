---
type: design
title: Agent design (Layer D — AgentSpec, HarnessDescriptor, and Policy Compiler)
description: Git-backed immutable AgentSpec definitions (Contract C10), pure-data HarnessDescriptors, Zone 1 policy compilation into Contract C7 profiles with policy.gap reporting, and built-in role presets.
status: draft
audience: eng
scope: public
drafted: 2026-12-07
---

# Agent design (Layer D)

Layer D separates **role authoring** from **runtime execution**. Roles (`coordinator`, `owner`, `steward`, `worker`, `scout`, `reviewer`) are authored as immutable, git-backed **AgentSpecs**, independent of which harness executes them. Component #5 (**Policy compiler and AgentSpec index**, Zone 1) indexes specs, compiles each agent's execution contract against a target **HarnessDescriptor** into a harness-specific **Policy profile** (Contract C7), and records every knob a harness cannot honour as a `policy.gap`.

This document defines **Contract C10** (`AgentSpec` format) and **Contract C7** (`Policy profile`). Related docs (see [README.md](./README.md)):
- Layer B entity pinning and operations: [execution-model.md](./execution-model.md)
- Lifecycle, sleep/wake, blocked-question routing, and spawn guardrails: [lifecycle-and-scaling.md](./lifecycle-and-scaling.md)
- Workspace isolation (`I0–I4`) and perimeter enforcement: [workspaces-and-security.md](./workspaces-and-security.md)
- Harness adapters, `ModelGateway`, and trajectory/conformance: [runtime-and-adapters.md](./runtime-and-adapters.md)

---

## 1. Why Layer D Is Separate from Layer B

- **One-way contract:** Layer B reads only the small typed **execution contract** and **context recipe** from an `AgentSpec`. System prompts, skills, and harness-specific tool configs stay in an **opaque payload** passed straight to the `HarnessAdapter`.
- **Orthogonal harness axis:** A spec declares which harnesses it supports; an `Agent` selects one harness per `Session`. Swapping harnesses mid-flight is a normal `Rollover` ([execution-model.md](./execution-model.md)), not a fork or rewrite.
- **Single policy surface:** Compaction thresholds, output caps, cache TTLs, budgets, egress profiles, and file path guardrails are declared once per role instead of duplicated across harness-specific config files.

---

## 2. `AgentSpec` Format (Contract C10)

Every `AgentSpec` has three sections with strict ownership:

| Section | Read by | Contents |
|---|---|---|
| **Execution contract** *(small, typed)* | Control plane (Zone 1) + Perimeter (Zone 2) | Supported harnesses, default model tier, budget caps, `min_isolation` (`I0–I4`), `may_spawn` / `max_depth` / `max_fanout`, `wake_mode` (`auto` / `resume` / `rollover:*`), `IdleWarm` grace and TTLs, `blocked_routing`, `report_cap`, compaction & output-cap intent, cache TTL policy, `egress` profile, file path rules (`rw_paths` / `ro_paths` / `denied_paths`). |
| **Context recipe** | Control plane assembles; harness consumes | Ordered list of context sources: spec instructions, `Tag` contexts (with explicit path-inheritance toggle), `Charter`, `MEMORY.md`, `Inbox`, and optional `Rollover` summary. Inheritance is a property of the recipe, not hardwired in Layer B, so roles choose independently. |
| **Opaque payload** | `HarnessAdapter` (Component #13) only | System prompt body, skill references, subagent definitions, tool allow/deny lists, MCP server declarations, harness-native hook or config fragments. |

### Contract C10 shape (illustrative YAML)

```yaml
apiVersion: fabric.tawl/v1
kind: AgentSpec
metadata:
  name: owner
  description: Durable feature or topic owner
execution:
  harnesses: [claude-code, opencode, tawl-native]
  default_model: sonnet
  min_isolation: I2
  may_spawn: true
  max_depth: 4               # bounded by Zone 1 ceiling
  max_fanout: { active: 10, total: 30 }
  budget: { usd_per_task: 15, carve_from_parent: true }
  lifecycle:
    idle_warm_grace: 10m     # role defaults owned by lifecycle-and-scaling.md (owners 5–15m, workers 1–2m; Q2.1)
    sleep_to_hibernate: 24h  # Hibernated defined in model; deferred past v1
    wake_mode: auto          # resume | rollover:summary | rollover:summary+transcript | rollover:full
  blocked_routing:
    input: parent_then_human # max 1 hop; bypass cold-sleeping parent -> human
    approval: human_only
    auth: credential_broker
  context_policy:
    compact_at: 400k
    keep_tail: 20k
    memory_flush: true
    report_cap: 8KB
    output_cap: { shell: 32KB, split: 25/75, max_lines: 2048 } # illustrative
    cache_ttl: by_idle_gap   # 5m active loops; 1h or keep-alive for parked owners
  workspace_policy:
    rw_paths: [src/, docs/]
    ro_paths: [.github/workflows/]
    denied_paths: [.git/hooks/]
  egress: github-pr          # compiled via EgressAndCredBroker seam
  capabilities: [messaging, artifacts, skills]
context_recipe:
  - source: spec.instructions
  - source: tags
    inherit_paths: true
  - source: agent.charter
  - source: agent.memory
  - source: agent.inbox
payload:
  instructions_file: ./owner.md
  tools: { allow: [read, write, edit, bash, view_image] }
  mcp_servers: [tracker-ro, metrics-ro]
  skills: [pr-description, code-review]
```

---

## 3. Git-Backed Versioning, Pinning & Bounded Overrides

- **Specs live as files in git.** No database CMS or draft/published workflow in v1. Component #5 indexes spec files from configured repositories into the control plane.
- **Content-hash pinning (`spec:<role>@<hash>`).** An `Agent` pins the **blob/content hash** of its spec file — **not** the repository HEAD commit SHA — so unrelated commits never look like spec upgrades.
- **Sticky pin on resume.** Resuming or rolling over an agent keeps its pinned `spec:<role>@<hash>` unless `Upgrade spec` is explicitly called. Silent "resume on latest" is rejected because long-running owners span weeks and unannounced prompt or policy changes introduce regressions.
- **Dirty working trees.** Local placements (local dir or local OS jail) may permit an uncommitted spec file with an explicit dirty digest warning; remote sandbox placements reject dirty specs and require a committed blob hash.
- **Bounded per-agent overrides.** An individual `Agent` may carry bounded overrides for **tools and MCP servers only**, mutable **only while idle** (never mid-turn).
- **Immutable Zone 1 safety floors.** Neither an agent nor a child spawn call can weaken `min_isolation`, `may_spawn: false`, `max_depth` (~4), `max_fanout`, parent-carved USD budgets, global daily circuit breakers, `egress` denials, or `workspace_policy.denied_paths`.

---

## 4. `HarnessDescriptor` & Adapter Capabilities

A **HarnessDescriptor** is pure data describing a harness's transport, capabilities, and policy slots. Keeping harness differences in data and thin adapters (`HarnessAdapter` seam) prevents harness-specific branching in the orchestrator or registry. Canonical `HarnessDescriptor.capabilities` flags (Contract C1, owned by [runtime-and-adapters.md](./runtime-and-adapters.md)) are `steer`, `interrupt`, `pty_attach`, `fork`, `native_resume`, and `permission_stdio`.

| Field / Capability | Claude Code (Mode B) | `opencode` (Mode B) | Codex (Mode B) | Native engine (`tawl`, Mode A) |
|---|---|---|---|---|
| **Control transport** | Long-lived `claude -p --input-format stream-json --output-format stream-json --verbose --replay-user-messages` | HTTP API / SDK, `opencode acp` (`--standalone` in jails) | `codex app-server`, JSON events | Direct in-process Go loop |
| **`steer`** | **Yes** (`user` NDJSON mid-turn) | Yes | Verify | Yes |
| **`interrupt`** | **Yes** (`control_request` `interrupt`, ~60 ms ack) | Yes | Verify | Yes |
| **`permission_stdio`** | **Yes** (`--permission-mode manual --permission-prompt-tool stdio` → `can_use_tool`) | Native permissions | Verify | Exact in-process |
| **`pty_attach`** | Yes (stop headless worker first; omit `--disable-slash-commands`) | Attach / server | PTY | Inline `<15 MB` attach |
| **`fork`** | Yes (`--resume <id> --fork-session --session-id <uuid>`) | Native fork columns | Verify | Native `session.db` fork |
| **`native_resume`** | Yes (`--resume <id>`, ~1.0–1.6 s wake to first turn trimmed) | Yes (`--session`) | Verify | Yes (`session.db`) |
| **Trimmed worker boot** | `--strict-mcp-config --mcp-config '{"mcpServers":{}}' --setting-sources "" --settings '{}' --disable-slash-commands` (cuts cold turns ~6 s → ~3.2 s, warm turn ~0.9 s, ~5× lower cold token write). Avoid `--bare` with OAuth login (requires API key auth). | `--standalone` + minimal config | Minimal config | `<10 ms` (claimed) |
| **Descriptor caveats** | `acceptEdits` allows in-cwd shell redirection (use `manual`+`stdio` or `--disallowedTools` for strict gating); unset `TMUX`/`TMUX_PANE` on headless workers; `total_cost_usd` is cumulative. | Pass `--standalone` inside jails so a shared daemon cannot escape the sandbox. | Verify waiting behavior before enabling (avoid full-context polling). | 5-tool leaf surface. |

Each policy slot declares one of four enforcement levels:
- **`native`:** Harness enforces the knob directly via generated config or CLI flags.
- **`extension`:** Adapter or wrapper enforces it via hooks (`PreCompact`, `PostToolUse`) or wrapper-side caps.
- **`measured`:** Harness cannot enforce the knob; Insights (Component #8) measures drift from trajectory logs.
- **`unsupported`:** Knob cannot be honoured or measured; emits a `policy.gap` event and fails compilation when marked strict.

---

## 5. Policy Compiler, `policy.gap` & Vetted Profiles (Contract C7)

Component #5 (**Policy compiler and AgentSpec index**) runs strictly in **Zone 1**. Policy compilation and launch flags are never generated inside untrusted Zone 3.

```mermaid
flowchart LR
  SP["AgentSpec@hash<br/>(git-backed, C10)"] --> PC["5 · Policy compiler<br/>& AgentSpec index<br/>(Zone 1)"]
  HD["HarnessDescriptor<br/>(pure data)"] --> PC
  OV["Bounded overrides<br/>(tools/MCP, idle-only)"] --> PC

  PC -- "C7 Policy profile<br/>(flags, settings, hooks)" --> AD["13 · HarnessAdapter<br/>or 6 · Native engine"]
  PC -- "Access Layer 1 egress<br/>& Layer 4 paths" --> PER["Zone 2 · Perimeter<br/>(SandboxProvider / EgressAndCredBroker)"]
  PC -- "policy.gap events (C6)" --> TL["7 · Trajectory log<br/>& 8 · Insights"]

  classDef ld fill:#f1f5f9,stroke:#475569,color:#0f172a
  classDef z1 fill:#fef9c3,stroke:#a16207,color:#422006
  classDef z2 fill:#f3e8ff,stroke:#7e22ce,color:#2e1065
  classDef z3 fill:#fee2e2,stroke:#b91c1c,color:#450a0a
  class SP,HD ld
  class PER z2
  class PC,OV,TL z1
  class AD z3
```

### Per-harness compilation matrix (Contract C7)

| Execution contract knob | Claude Code | `opencode` | Native engine (Mode A) | Enforcement zone |
|---|---|---|---|---|
| `compact_at` / `memory_flush` | **`measured` + `extension`**: threshold not exposed (`policy.gap`); `PreCompact` hook flushes memory | **`native`**: `compaction.buffer` and `keep` | **`native`**: exact (e.g., 400–500k owner, 900k worker) | Zone 1 / Adapter |
| Cache markers & TTL | **`native`**: own markers via `ModelGateway` native passthrough; gateway enforces TTL | **`native`**: `cacheFormat: "anthropic"` + `cache.ttl` via native passthrough | **`native`**: exact breakpoints + prefix stability | Zone 2 (`ModelGateway`) / Engine |
| Tool allow/deny | **`native`**: `--disallowedTools` / `--permission-mode manual --permission-prompt-tool stdio` | **`native`**: agent permissions | **`native`**: exact tool registry | Adapter / Zone 1 |
| `output_cap` | **`extension`**: `PostToolUse` hook truncation; else `measured` | **`native`**: `tool_output` limits | **`native`**: head 25% / tail 75% with `/tmp` spill | Adapter / Zone 1 |
| `report_cap` (2–8 KB) | **`extension`**: adapter caps final task report | **`extension`**: adapter caps final task report | **`native`**: exact | Zone 1 / Adapter |
| `default_model` | **`native`**: `--model` flag | **`native`**: per-agent model | **`native`**: exact | Adapter / `ModelGateway` |
| `workspace_policy` (`rw_paths`/`ro_paths`/`denied_paths`) | **Perimeter (Layer 4)**: `SandboxProvider` read-only mounts + UID split (+ Landlock on VM tiers) + Zone 1 diff-gate | **Perimeter (Layer 4)** | **Perimeter (Layer 4)** | Zone 2 + Zone 1 diff-gate |
| `egress` profile | **Perimeter (Layer 1)**: `EgressAndCredBroker` outbound policy / local jail proxy | **Perimeter (Layer 1)** | **Perimeter (Layer 1)** | Zone 2 |
| `min_isolation` (`I0–I4`) | `I0`/`I1` are **advisory** inside Claude Code → compiler emits `policy.gap` and defaults to fail-closed (requiring `I2+`/jail for strict RO), pending **Q3.3** | Same (`I0`/`I1` tool-level; `I2+` filesystem/jail) | Exact tool-level + `WorkspaceMount` | Zone 1 + Zone 2 |

**`policy.gap` and vetted profiles:**
- Whenever a spec asks for a knob whose descriptor level is `measured` or `unsupported`, the compiler attaches the gap list to the C7 `Policy profile` and emits a `policy.gap` event to the Trajectory Log (Contract C6). Insights (Component #8) measures the token and reliability cost of each gap ([runtime-and-adapters.md](./runtime-and-adapters.md)).
- **Vetted profiles (target design):** A **vetted profile** is a `(AgentSpec@<hash>, HarnessDescriptor@version)` pair that passes the conformance suite (cache hit rate ≥ 80%, report cap honoured, blocked-path writes prevented or caught by the pre-promote diff gate).

---

## 6. Generic Role Presets

Special-purpose coordinator bots (such as a "Chief of Staff") **dissolve as first-class control-plane entities** and become a reusable `coordinator` `AgentSpec` instantiated at any depth. Existing prompt templates (such as `tawl` templates or `.claude/agents/*.md` role files) map directly into version 0 git-backed specs:

| Role preset (`AgentSpec`) | Founding task? | `may_spawn` | `min_isolation` | `report_cap` | `IdleWarm` grace | Typical model / wake |
|---|---|---|---|---|---|---|
| **`coordinator`** | No (standing) | Yes (owners/workers) | `I0` or none | — | 5–15m ([lifecycle-and-scaling.md](./lifecycle-and-scaling.md)) | Reasoning tier; `auto` (1h TTL) |
| **`owner`** | Yes (epic/feature) | Yes (sub-owners/workers) | `I2` (or none for pure coordination) | 8 KB | 5–15m | Balanced/reasoning; `auto` |
| **`steward`** | No (standing) | Yes (workers/scouts) | `I2` | 8 KB | 5–15m | Balanced; `auto` |
| **`worker`** | Yes (issue/task) | **No** (`false`) | `I2` (local) / `I4` (remote sandbox) | 2 KB | 1–2m | Balanced/fast; trimmed boot, `rollover` on long sleep |
| **`scout`** | Yes (query task) | **No** (`false`) | `I0` (advisory) or `I2` jailed (strict RO) | 2–4 KB | 1–2m (0 = sleep at turn end) | Fast/cheap; trimmed boot |
| **`reviewer`** | Yes (review task) | **No** (`false`) | `I0` or `I2` RO | 4 KB | 1–2m | Balanced/reasoning; trimmed boot |

---

## Decisions

| ID | Decision | Status | Rationale | Alternatives rejected |
|---|---|---|---|---|
| D3.1 | Store `AgentSpec`s as files in git, pinned by file content/blob hash (`spec:<role>@<hash>`) | agreed | Git gives diffable review and history without a database CMS; pinning the blob hash (not repo HEAD SHA) ensures unrelated commits do not look like spec upgrades. | Control-plane DB with draft/published workflow in v1; pinning repo HEAD commit SHA. |
| D3.2 | Sticky version pin on resume; explicit `Upgrade spec` for updates | agreed | Long-lived owner agents run for weeks; silently changing prompts or policies on wake introduces regressions. | Implicit "resume on latest unless pinned". |
| D3.3 | Split `AgentSpec` into execution contract, context recipe, and opaque payload (Contract C10) | agreed | Keeps Layer B harness-agnostic and small while letting each role opt in or out of tag context inheritance. | Control plane parsing harness-specific prompt/tool configs; mandatory global context inheritance. |
| D3.4 | Pure-data `HarnessDescriptor` + Policy Compiler emitting `policy.gap` (Contract C7) | agreed | Adding a harness becomes data plus a thin adapter; unsupported knobs stay visible and cost-measurable rather than silently dropped. | Hardcoding per-harness policy branches in the orchestrator; failing hard on any non-native knob. |
| D3.5 | Bounded per-agent overrides (tools & MCP only, idle-only) with immutable Zone 1 safety floors | agreed | Allows attaching an extra MCP server without new spec commits while guaranteeing agents cannot weaken isolation, depth, fan-out, budget, or egress denials. | Unrestricted runtime overrides; zero per-agent overrides. |
| D3.6 | Dissolve coordinator/Chief-of-Staff bots into a reusable `coordinator` `AgentSpec` preset | agreed | Real swarms run fractal owners at multiple depths; modeling coordinators as a spec preset eliminates special-case schema. | First-class coordinator entity in Layer B. |
| D3.7 | Compile policies strictly in Zone 1; trim headless Claude Code workers without `--bare` | agreed | Untrusted Zone 3 must never generate its own launch flags or policy; explicit trimming flags cut cold turns (~6 s → ~3.2 s) without breaking OAuth logins. | Passing `--bare` to Claude Code workers; compiling policies inside Zone 3. |
| D3.8 | Ship `HarnessDescriptor`s compiled into the binary, with an optional local override file; keep `AgentSpec`s flat in v1 (no `extends`). Adapters launch harnesses from the compiled policy only and never let a harness load the user's own configuration where the policy says otherwise | agreed | Descriptors track adapter code, so they version with it; flat specs keep single-file content-hash pins. A harness that reads user config at launch would silently bypass the compiled policy (fail-open). | Loading descriptors from git; spec inheritance in v1; trusting harness defaults. |

## Open questions

| ID | Question | Blocking? | Leaning |
|---|---|---|---|
| Q3.1 | Should default `HarnessDescriptor` definitions ship compiled into the Zone 1 binary (tracking adapter code) or also load from git alongside `AgentSpec`s? | resolved (`D3.8`) | Ship defaults compiled with the adapter binary and allow optional local override files for testing new harness versions. |
| Q3.2 | Should v1 support `AgentSpec` inheritance (`extends: owner`), or keep specs flat files until duplication hurts? | resolved (`D3.8`) | Flat files in v1 (clean single-file content-hash pinning without transitive hashes); revisit `extends` if role count exceeds ~15. |
| Q3.3 | Should `policy.gap` on security-relevant knobs (e.g., `I0` advisory read-only on Claude Code) be a hard compile error by default unless `allow_advisory: true` is set? | M3 | Yes for `workspace_policy` and isolation floors (fail closed); warn-and-log for optimization knobs like `compact_at`. |
| Q3.4 | How should `context_recipe` allocate token budgets across competing inputs (`tags`, `agent.memory`, `agent.inbox`) near the context ceiling? | no | Fixed priority order (`spec.instructions` → `charter` → `inbox` → `memory` → `tags`) with per-section soft caps tuned by measurement. |
