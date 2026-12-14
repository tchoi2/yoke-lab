---
type: design
title: Workspaces, checkpoints, isolation, and perimeter security
description: Workspace domain model, I0–I4 subagent isolation (intent vs. fact), WorkspaceStore (C3), WorkspaceExecutor (C2), P1–P5 placements, four-layer trust model, per-placement wsd boundary, and SandboxProvider / EgressAndCredBroker seams.
status: draft
audience: eng
scope: public
drafted: 2026-12-07
---

# Workspaces, checkpoints, isolation, and perimeter security

Harnesses today couple one conversation to one local directory and run untrusted agent code alongside user credentials. This document defines how the control plane decouples **Workspace**, **Environment**, and **Agent / Session**, enforces subagent isolation (**I0–I4**), binds turns to durable **Checkpoints** behind **Contract C3 (`WorkspaceStore`)** and **Contract C2 (`WorkspaceExecutor`)**, places work across **P1–P5**, and confines untrusted execution behind a **four-layer security perimeter**.

Related architecture docs (see [README.md](./README.md)):
- Layer B entities, edges, and operations: [execution-model.md](./execution-model.md)
- Lifecycle states, sleep/wake, inbox coalescing, and scaling guardrails: see the lifecycle and scaling architecture doc (linked from [README.md](./README.md))
- `AgentSpec` execution contracts, `HarnessDescriptor`, and policy compilation (C7, C10): [agent-design.md](./agent-design.md)
- Harness adapters, `wsd`, Mode A native engine, `ModelGateway`, and telemetry: [runtime-and-adapters.md](./runtime-and-adapters.md)
- Control-plane API (C5), views, and `TrackerLink` seam: [surfaces-and-seams.md](./surfaces-and-seams.md)

---

## 1. Workspace domain model

**Workspace** (logical code and file state), **Environment** (where it materialises), and **Agent / Session** (who works in it) are separate entities. An agent can hold zero workspaces (coordination or status roles), share a workspace with read-only scouts, bind multiple repositories into one workspace, or move a workspace between a local workstation and a remote sandbox without losing identity.

```mermaid
erDiagram
  AGENT ||--|{ SESSION : "runs (at most 1 active)"
  SESSION ||--o{ TURN : "executes"
  TURN ||--o| CHECKPOINT : "ends with"
  AGENT ||--o| WORKSPACE_MOUNT : "uses (0..1 current)"
  WORKSPACE ||--o{ WORKSPACE_MOUNT : "mounted by (0..N)"
  WORKSPACE ||--|{ REPO_BINDING : "binds (ro or rw)"
  WORKSPACE ||--o{ SNAPSHOT : "has"
  SNAPSHOT ||--o{ WORKSPACE : "forks into"
  WORKSPACE ||--o| ENVIRONMENT : "materialises on (0..1)"
```

| Entity | Owns / holds | Cardinality | Survives |
| --- | --- | --- | --- |
| **Workspace** | Logical file and code state: `repo_bindings`, `snapshot` lineage, metadata. Independent of host or harness. | `0..N` mounts; `1..N` repo bindings | The work product |
| **RepoBinding** | One repository mounted into a workspace: `repo_url`, `mount_path`, `ref`, `mode (rw \| ro)`. Enables multi-repo workspaces. | `1..N` per workspace | Workspace lifetime |
| **Snapshot** | Immutable point-in-time capture of workspace files and refs (`snapshot_id`, `parent_snapshot_id`, `kind`, `storage_ref`). | `0..N` per workspace | Retention TTL |
| **Checkpoint** | Turn-end composite manifest binding a workspace `Snapshot` to `native_session_id`, transcript position, and trace position. | `0..1` per `Turn` | Retention TTL |
| **Environment** | Materialised execution target: local directory, local OS jail, or remote container/VM sandbox. Carries optional `remote_ref` for centrally hosted runtimes. | `0..1` active per workspace | Until `Hibernated` teardown or `Retired` |
| **WorkspaceMount** | Realised `Agent ↔ Workspace` binding: `isolation_level (I0–I4)`, `access_mode`, `rw_paths`, `ro_paths`, `denied_paths`, `forked_from_snapshot_id`. | `0..1` current per agent | Agent's use of the workspace |

**Remote runtime references:** When a remote runtime owns its own authoritative session or sandbox record (placement **P4**), the control plane stores that opaque identifier in a `remote_ref` field on `Session` or `Environment`—never in `ExternalLink` (which is reserved strictly for Layer A external issue trackers and PRs).

**Disk growth hygiene:** Large swarms running hundreds of worktrees accumulate significant disk overhead from build caches and virtual environments (~1–2 GB per worktree, estimate). Mitigations: share one `.git` object store per repository, use sparse checkouts for large monorepos, reclaim ephemeral worktrees automatically on `Retire`, and enforce explicit retention TTLs on `Snapshot`s and `Checkpoint`s.

---

## 2. Subagent isolation spectrum (I0–I4): intent vs. fact

Parent-to-child workspace isolation is **never** stored on `AgentEdge`. It is split into **intent** and **fact**:
1. **Intent (policy):** Declared in the `AgentSpec` execution contract ([agent-design.md](./agent-design.md)) or the `Spawn` call (for example, `min_isolation: I2`, `ro_paths: [".github/workflows/"]`).
2. **Fact (realised state):** Recorded on `WorkspaceMount` once Zone 1 and `SandboxProvider` (#12) materialise the mount.

| Level | Name | Filesystem and compute sharing | Typical harness mechanisms | Enforced by | `WorkspaceMount` effect |
| --- | --- | --- | --- | --- | --- |
| **I0** | Shared tree, read-only | Parent's `Workspace` and `Environment`; no writes. | Read-only subagent modes (e.g., Claude Code Explore/Plan, `opencode` read-only, `yoke` read-only subagent) | Tool allowlist only (**advisory**) | Points to parent `workspace_id`, `access_mode: ro` |
| **I1** | Shared tree, confined writes | Parent's `Workspace` and `Environment`; writes limited to `rw_paths`. | Default subagent modes sharing parent tree | Tool rules; OS-enforced only inside a jail | Points to parent `workspace_id`, `access_mode: confined_rw` |
| **I2** | Isolated git worktree | New `Workspace` and branch; shares `.git` object store and host OS. | Git worktree isolation (`git worktree`, worktree hooks) | Separate working directory | New `workspace_id`, `forked_from_snapshot_id` set |
| **I3** | Clone or snapshot fork | Independent copy via clone, git bundle, `jj`, or CoW; optional local OS jail (`P2`). | `WorkspaceStore.Fork` + local `bwrap` / `Seatbelt` jail | Independent filesystem + OS jail (if `P2`) | New `workspace_id`, `forked_from_snapshot_id` set |
| **I4** | Separate compute sandbox | Forked `Workspace` **plus** dedicated remote `Environment` (container/microVM), Layers 1–4 policy, Zone 1 diff gate. | Remote sandbox workers (`SandboxProvider`) | Container / microVM + Layers 1–4 + Zone 1 diff gate | New `workspace_id` + new `environment_id` |

> [!WARNING]
> **Advisory limits on I0/I1:** Harness-level read-only and path-restriction flags are advisory in many black-box CLIs (for example, permissive edit modes can still allow in-directory shell redirection via `Bash`). Work that requires hard read-only or path-confinement guarantees **must** run at `I2+` inside a local OS jail (`P2`) or a remote sandbox (`I4`), with the Policy Compiler failing closed by default on security-relevant `I0`/`I1` gaps (pending `Q3.3` in [agent-design.md](./agent-design.md)).

---

## 3. `WorkspaceStore` and checkpoints (Component #4 · Contract C3)

Component #4 lives in Zone 1 (trusted control plane, static Go). It manages workspace materialisation, snapshot lineage, composite checkpoints, and pre-promote diff checks behind **Contract C3**.

### Contract C3: `WorkspaceStore` interface (`v1`)

| Method | Signature (logical) | Behaviour |
| --- | --- | --- |
| `Materialize` | `(workspace_id, env_id, mount_spec) -> MountHandle` | Hydrates all `RepoBinding`s (`rw`/`ro`, ref) onto the target `Environment`, enforcing path-traversal, device-node, and symlink checks on restore. |
| `Snapshot` | `(workspace_id, kind, fence_token) -> Snapshot` | Captures workspace state at turn end (`kind: filesystem \| memory`). Rejects writes with a stale `fence_token`. |
| `Fork` | `(snapshot_id, new_workspace_spec) -> Workspace` | Creates a child `Workspace` rooted at `snapshot_id` (for `I2`–`I4` spawns and `Fork` with `workspace` or `both` scope). |
| `Rewind` | `(workspace_id, checkpoint_id, fence_token) -> Snapshot` | Restores workspace files in place to an earlier checkpoint; later snapshots and turns stay in history (post-v1). |
| `Diff` | `(workspace_id, base_snapshot_id, path_policy) -> DiffReport` | Computes changed paths and patches; **doubles as the Layer 4 pre-promote gate**, failing closed if any diff touches `ro_paths` or `denied_paths`. |
| `ExportGit` | `(workspace_id, target_ref) -> ExportResult` | Exports verified changes as a branch, patch, or git bundle after `Diff` passes. |

**`Checkpoint` manifest (`c3/v1`; `agent_id` path form is illustrative per `Q1.3` in [execution-model.md](./execution-model.md)):**

```json
{
  "schema_version": "c3/v1",
  "checkpoint_id": "chk_01J...",
  "agent_id": "agent:platform/auth/worker",
  "session_id": "ses_01J...",
  "turn_seq": 14,
  "workspace_id": "ws_01J...",
  "workspace_snapshot_id": "snap_01J...",
  "snapshot_kind": "filesystem",
  "native_session_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
  "transcript_ref": "file:///var/lib/yoke/transcripts/f47ac10b.jsonl",
  "transcript_pos": 48210,
  "trace_pos": 912,
  "fence_token": 42,
  "created_at": "2026-12-07T06:00:00Z"
}
```

### Durability, fencing, and the single-writer lease

- **Turn-end checkpoints:** Every `Turn` ends with a `Checkpoint` binding workspace files to `native_session_id`, `transcript_pos`, and `trace_pos`, so files and conversation stay aligned and a crash loses at most one turn.
- **Single-writer session lease and fencing (Component #2):** Component #2 (Agent registry and ledger) holds one renewable **single-writer session lease** per active session carrying a monotonically increasing `fence_token`. Stale `Snapshot` or `Checkpoint` commits from a zombie process are rejected; a turn that never reached the worker may retry (`Rescheduling`), while a started turn is never re-run. This same lease prevents transcript corruption: external CLI harnesses such as Claude Code hold **no file lock** on their native JSONL transcript, so running a headless worker and an interactive CLI concurrently on the same session ID silently branches `parentUuid` and orphans turns on later resumes. Interactive attach **must** acquire the lease, stop the headless worker, and wait for process exit before launching the PTY.
- **Hibernation archival (post-v1):** `Hibernated` is defined in the execution model, while implementation is deferred past v1 (v1 agents go no further than `Sleeping`). On `Sleeping → Hibernated`, Zone 1 records `snapshot_kind` (`filesystem` or `memory`), archives the native transcript alongside the `Checkpoint`, and suspends or tears down the `Environment`. Waking restores from the manifest via sandbox suspend/resume or cold create + hydrate.
- **Default backend and evolution:** The generic default combines **`GitWorktreeStore`** locally (zero infra, shared `.git` object store) and **`GitBundleStore`** for remote sandboxes (clean hydrate/promote without shipping multi-GB `.venv` or `node_modules` tarballs). Alternative backends—Jujutsu (`jj`) or Copy-on-Write (`AgentFS`, OverlayFS, CSI volume snapshots)—swap cleanly behind C3 without changing the control plane.

### Local `GitWorktreeStore` and Layer 4 pre-promote diff-gate (`internal/workspace`)

`internal/workspace` implements the 6-method `WorkspaceStore` interface locally via `GitWorktreeStore`:

- **Method status:** `Materialize`, `Snapshot`, `Diff`, and `ExportGit` are implemented against git plumbing and isolated git worktrees. **`Fork` and `Rewind` return `ErrNotImplemented`.**
- **Zone 1-private object store & restore hardening:** `Materialize` validates mount paths, commit trees before checkout, and materialized trees on disk against path traversal, backslash paths, device nodes/special files, escaping or absolute symlinks, and `.git` variants. Managed worktrees are created with `git worktree add --detach --no-checkout`, populated directly in Go through `os.OpenRoot` from `git cat-file --batch`, and index-synced with `git read-tree`, so repository-controlled `filter.*.smudge`, `filter.*.process`, and `submodule.recurse` hooks never execute. Each workspace allocates a **Zone 1-private bare git object store** (`0700`, `--object-format=sha1`, canonicalized with `filepath.EvalSymlinks` to enforce placement strictly outside every workspace, repo, gitdir, and jail mount, with zero `objects/info/alternates`). Both baseline (`Materialize`) and candidate (`Snapshot`) working trees are captured by walking per-directory `os.Root` handles, verifying `os.SameFile` on every directory and regular-file descriptor to defeat TOCTOU symlink swaps, writing loose SHA-1 blobs directly in Go from the verified open file descriptors (never passing live workspace paths to `git hash-object`), and verifying via `git ls-files -z` that `update-index -z --index-info` dropped zero paths—without mutating the workspace's `.git/index`, `.git/objects`, or `HEAD`. Every git plumbing invocation sets `GIT_NO_REPLACE_OBJECTS=1` and `GIT_GRAFT_FILE=/dev/null` alongside hardened config overrides (`core.fsmonitor=false`, `core.hooksPath=/dev/null`, `core.pager=cat`, `core.sshCommand=false`, `core.alternateRefsCommand=false`, `core.gitProxy=false`, `credential.helper=`, `submodule.recurse=false`, `diff.external=`, `protocol.ext.allow=never`).
- **Covered mutation classes (`Diff`):** `Diff` runs `git diff-tree -r -M -z` strictly against the Zone 1-private object store and enforces the workspace's bound Layer 4 `PathPolicy` across:
  1. Tracked additions and modifications;
  2. Untracked and `.gitignore`-ignored-but-present files;
  3. Deletes;
  4. Renames (both source and destination paths checked);
  5. Git-recorded mode and entry-type changes (executable bit `100644` ↔ `100755` and symlink type `120000`, avoiding false positives from benign umask differences such as `0664` vs `0644`);
  6. Symlinks (symlinks placed inside `ro_paths`/`denied_paths`, all absolute symlinks, and symlinks inside `rw` paths whose component-by-component in-memory expansion—without lexical `path.Clean` prior to symlink expansion—lands in `ro_paths`, `denied_paths`, `.git/`, escapes the workspace root, loops, or targets a directory enclosing protected tree entries or glob patterns; whenever the symlink set changes, all symlinks in the candidate snapshot are re-evaluated to catch pre-existing symlink depth-shift attacks);
  7. Unconditional `.git/` internals across standalone `.git/` directories and linked-worktree `gitdir:`/`commondir` pairs (`HEAD`, `packed-refs`, `shallow`, `config`, `config.worktree`, `commondir`, `gitdir`, `objects` and `worktrees` directory `Lstat` entries, `objects/info/{alternates,http-alternates}`, `hooks/**`, `info/**`, `refs/**` including `refs/replace/**`, `reftable/**`, `modules/**`, the `.git` entry itself, and working-tree case/NTFS/HFS `.git` variants such as `.GIT`, `.git.`, `.git `, `git~1`, `.git::$DATA`, and HFS+ ignorable codepoints), always classified under `denied_paths`.
- **Fail-closed defaults (policy binding & lease fencing):** `Materialize` and `DiffDirectorySnapshots` require a non-empty compiled `PathPolicy` (plus optional `SpecHash`) and bind it immutably to the workspace (`ErrPolicyUnbound` if omitted). `Diff` and `ExportGit` always enforce that bound policy—using it automatically when a request omits `Policy` and failing closed (`ErrPolicyMismatch` / `ErrPromotionRejected`) if a request supplies a different `Policy` or `SpecHash`. `Snapshot`, live-capture `Diff`, and `ExportGit` require a Component 2 `FenceValidator` by default, bind `SessionKey` per workspace to reject cross-workspace lease replay, and reject missing, stale, expired, or mismatched `fence_token` values with `ErrStaleFence` wrapping `store.ErrLeaseLost` (D4.4). The production daemon (`cmd/yoke`) wires `workspace.NewStoreFenceValidator(daemonStore)` into `GitWorktreeStore` via `newProductionWorkspaceStore`, and a repository-wide static Go AST guard test scans every non-test `.go` file under `cmd/`, `internal/`, and `pkg/` to verify that zero production call sites set `AllowUnfencedForTesting` or `AllowEmptyPolicyForTesting`, zero production files use unkeyed positional literals of `GitWorktreeStoreConfig`/`GitBundleStoreConfig`/`MaterializeReq`, and `cmdServe` structurally wires `NewStoreFenceValidator` into `FenceValidator`.
- **Path normalization, zero-TOCTOU promotion, and authoritative artifacts:** Real workspace paths preserve whitespace verbatim and reject backslashes (`\`), NUL bytes, leading `/`, and `..` traversal fail-closed. Policy patterns strip leading `/` cleanly, support trailing-slash and `**` directory globs for denylists without expanding file-glob `rw_paths` allowlists (`src/*.go`) to subdirectories, match literal bracket paths (`app/[id]/page.tsx`) verbatim, and fall back to literal matching on malformed globs rather than failing open; denylists (`denied_paths`, `ro_paths`, and `.git/` internals) match case-insensitively by default while `rw_paths` allowlists remain strictly case-sensitive by default. Any error during snapshot capture, git plumbing, symlink resolution, or `.git/` inventory inspection fails closed (`Blocked: true`, non-nil error). `ExportGit` always verifies the candidate snapshot against the immutable baseline snapshot recorded at `Materialize` (rejecting mismatched `BaseSnapshotID`), serializes per-workspace private-store bundle and branch ref updates, refuses branch export when `TargetRef` is an existing symbolic ref (`update-ref --no-deref`), and exports directly from the verified immutable snapshot tree OID without re-reading the live working directory after `Diff`. At `I1` and wherever the workspace repository's `.git` directory is agent-writable, **`bundle` and `patch` exports generated strictly from the Zone 1-private object store are the authoritative tamper-proof promotion artifacts**, while `branch` export into the workspace repository is a convenience ref update.
- **C6 telemetry & safe conformance rollback:** Whenever `Diff` or `ExportGit` rejects a promotion, Zone 1 emits a trusted C6 `workspace.promote_rejected` event (`schema_version: "c6/v1"`, `layer: "workspace"`, `trusted: true`) containing `workspace_id`, `base_snapshot_id`, `candidate_snapshot_id`, and structured `{path, policy, action}` violations. Tool-event auditing (`AuditToolEvents`) tokenizes shell redirections/subshells and inspects expanded path-bearing payload keys against `denied_paths` and `.git/`. Conformance rollback (`PromoteCandidate`) operates strictly inside `os.OpenRoot`, replacing symlinked ancestors and read-only/directory obstructions without following symlinks outside the workspace, restoring backed-up `.git/` metadata rather than deleting it, and surfacing rollback errors.

### Remote `GitBundleStore` (`internal/workspace/git_bundle_store.go`)

`GitBundleStore` implements the exact 6-method Contract C3 `WorkspaceStore` interface for remote sandboxes (`Fork` and `Rewind` return `ErrNotImplemented`), delegating all policy binding, lease fencing, diff evaluation, C6 telemetry, and git export directly to `GitWorktreeStore` in Zone 1 with zero duplicated policy or diff logic:

- **Hydrate (`Materialize`):** Validates the local source repository and target ref with `validateGitTreeBeforeCheckout`, validates all remote `WorktreePath` / `RepoBinding.MountPath` values as safe relative paths while keeping Zone 1 shadow worktrees strictly under `ShadowRootDir`, allocates a Zone 1-private bare git object store (`0700`), creates a `git bundle` of the baseline commit, uploads it into the remote sandbox via Contract C2 `WorkspaceExecutor.Upload`, refuses to hydrate into a remote directory that already contains `.git` before extracting via hardened `WorkspaceExecutor.Exec` calls, and downloads + verifies that the remote baseline tree OID matches Zone 1's validated baseline while requiring and recording the remote `.git/` internals baseline inventory (`.git`, `.git/HEAD`, `.git/config`, hooks, refs, alternates).
- **Snapshot (`Snapshot`):** Validates the single-writer `LeaseFence` fail-closed (D4.4), pulls the remote workspace state (tracked, untracked, `.gitignore`-ignored files, modes, raw symlink targets, and `.git/` internals) back to Zone 1 via `WorkspaceExecutor.Download`, independently enforces `MaxDownloadBytes`, required `.git/` internals presence, and path containment (failing closed on traversal or out-of-prefix entries), and hashes all entries strictly into Zone 1's private bare git object store without writing untrusted symlinks or special files onto the Zone 1 host filesystem.
- **Pre-promote Diff gate & zero-TOCTOU `ExportGit`:** Runs `GitWorktreeStore.Diff` strictly inside Zone 1's private object store (enforcing bound `PathPolicy` + `SpecHash`, `GIT_NO_REPLACE_OBJECTS=1`, `GIT_GRAFT_FILE=/dev/null`, all seven mutation classes, fail-closed errors, and trusted C6 `workspace.promote_rejected` events). `ExportGit` verifies against the immutable baseline, re-validates `LeaseFence`, refuses promotion on any violation or driver failure, and exports the exact verified snapshot tree OID directly into the local git repository (`branch` with `--no-deref`, `patch`, or `bundle`) with zero TOCTOU.

---

## 4. `WorkspaceExecutor` (Component #15 · Contract C2)

Component #15 runs inside the target `Environment` (Zone 3) and executes bounded file, git, shell, and PTY operations for Mode A loops (#6) and `WorkspaceStore` (#4) hydration.

### Contract C2: `WorkspaceExecutor` interface (`v1`)

| Method | Purpose | Guardrails |
| --- | --- | --- |
| `Read(path, range)` | Read file slice | Enforces Layer 4 `denied_paths`; bounded byte cap |
| `Write(path, bytes)` | Create or overwrite file | Enforces `rw_paths` / `ro_paths`; atomic write |
| `Edit(path, edits)` | Targeted patch | Rejects ambiguous or out-of-scope edits |
| `Exec(cmd, cwd, env, timeout)` | Run shell command | Separate process group (`Setpgid`), 200 ms pipe drain, head 25% / tail 75% bounded output cap (`32 KB` / `2,048` lines shell default) with `/tmp` spill |
| `Upload(stream, dest)` | Hydrate git bundle or files | Path-traversal, symlink, and device-node validation |
| `Download(paths)` | Pull diffs, bundles, or artifacts | Bounded transfer; feeds `WorkspaceStore.Diff` |
| `PTYAttach(target)` | Interactive terminal stream | Routed via the executor's RPC/PTY channel (never external `sshd`); reattachable |

**Mandatory stream keepalives:** Remote network load balancers commonly impose fixed idle TCP stream timeouts (often a few minutes) and silently drop quiet connections. Every long-lived C2 stream (`Exec`, `PTYAttach`, `Upload`/`Download`), along with C5 and C9 streams, **must** send application keepalives every **60–120 s**.

**Generic default:** `LocalHostExecutor` (for local host and `P2` OS jails) plus `RemoteExecutor` (`internal/executor`) implementing Contract C2 over `pkg/sandboxdriver.Client` for remote sandboxes (`P3`/`P4`/`P5`).

### Remote C2 `WorkspaceExecutor` (`internal/executor`)

`internal/executor` defines the canonical 7-method Go `WorkspaceExecutor` interface (`Read`, `Write`, `Edit`, `Exec`, `Upload`, `Download`, `PTYAttach`) and `PTYStream`, implemented for remote sandboxes by `RemoteExecutor`:

- **Bounded execution:** `RemoteExecutor.Exec` enforces Zone 1's 25% head / 75% tail output capping (`32 KB` / `2,048` lines default, with optional spill file) on decoded stdout and stderr.
- **Integrity & keepalives:** `Upload` and `Download` enforce SHA-256 verification on transferred payloads; the underlying `pkg/sandboxdriver.Client` sends `stream.keepalive` heartbeats every 60–120 s during long-lived `Exec` and `PTYAttach` streams.
- **Fail-closed transport:** Interactive `PTYAttach` streams multiplex `pty.output` and `pty.exit` notifications over the driver JSON-RPC channel (never external `sshd`). If the driver subprocess exits unexpectedly, every active PTY stream and subsequent C2 call fails closed immediately with `ErrDriverLost`.

---

## 5. Execution modes, placements (P1–P5), and the `wsd` trust rule

Every session runs in one of two execution modes, and **never** uses two sandboxes per session (holding credentials in Zone 2 eliminates any reason to split agent and tool sandboxes):
- **Mode A (native loop):** Native engine (#6) runs in Zone 1 and sends tool calls over C2 to `WorkspaceExecutor` (#15). Densest; requires no `wsd`.
- **Mode B (monolithic harness):** An unmodified harness (Claude Code, `opencode`, Codex, or ACP-compatible CLI) runs in Zone 3 as a worker (#13).

| Placement | Mode | Isolation | `Environment` | `wsd` (#14) zone & trust | `WorkspaceStore` default |
| --- | --- | --- | --- | --- | --- |
| **P1** Local plain | B | I0–I2 | Local directory / git worktree | **Zone 3 (untrusted)** relay beside harness (`trusted: false`) | `GitWorktreeStore` |
| **P2** Local jailed | B | I0–I3 | Local OS jail (`bwrap` Linux / `Seatbelt` macOS) | **Zone 3 (untrusted)** relay inside the same OS jail (`/run/yoke/jail-exec __wsd`) over a read-only (`--ro-bind`) single-file ingest-only UDS (`/run/yoke/ingest.sock`) with a TTL-bounded per-workspace ingest token automatically revoked on session archive/sleep/retire (`trusted: false`) | `GitWorktreeStore` / `Fork` |
| **P3** Remote sandbox from local control plane | B | I4 | Remote container/microVM (`SandboxProvider`) | **Zone 3 (untrusted)** relay, or omitted when remote executor drives exec/PTY | `GitBundleStore` + diff gate |
| **P4** Centrally managed remote sandbox | B | I4 | Remote container/microVM or managed cloud runtime (`remote_ref`) | **Zone 3 (untrusted)** inside sandbox (zero secrets, workspace-scoped token, `trusted: false`) | `GitBundleStore` (or runtime store) |
| **P5** Mode A native | A | I0–I4 | Local dir, local OS jail, or remote sandbox | **Not used** | `GitWorktreeStore` / `GitBundleStore` |

**Non-negotiable placement invariants:**
- **External supervisor of record:** `wsd` (#14) is **always a Zone 3 component** across every placement P1–P5 and is never authoritative for liveness, policy, or spend; its C9 events are always stamped `trusted: false`. Authoritative liveness and `crashed` detection come solely from the control plane's own process observation (local) or `SandboxProvider.SubscribeState` (remote). A compromised or OOM-killed sandbox cannot fake progress, widen its egress, or hang its parent.
- **Zone 1 policy compilation only:** Zone 1 compiles the launch spec and policy profile (#5); `wsd` and the adapter (Zone 3) only execute them. Any harness configuration discovered inside a workspace repository is treated as untrusted input.
- **Authenticated remote control plane and approvals:** Every non-loopback control-plane endpoint requires authenticated HTTPS + bearer token or mTLS. Human approval bridges subscribe to authenticated control-plane events with verified approver identity and single-use nonces, replying via the API—never via raw terminal keystroke injection.

---

## 6. Four-layer trust model and security zones

Untrusted agent code and heavy third-party dependency trees (Node, Bun, Python harnesses) never share a trust boundary with real credentials, the agent ledger, or policy enforcement.

| Property | Zone 1: Control Plane (#2–8) | Zone 2: Perimeter (#9–12) | Zone 3: Untrusted Execution (#13, #14, #15) | UX Plane (#1) |
| --- | --- | --- | --- | --- |
| Runs untrusted agent code | No | No | **Yes (unprivileged UID)** | No |
| Holds real model / cloud / SaaS keys | Control-plane tokens only | **Yes (injected at egress)** | **Never (placeholders only)** | User auth token only |
| Dependency posture | One static Go binary (`< 10` direct deps, 0 npm/PyPI) | First-party / proxy infra | Unconstrained (Node/Bun/Python jailed) | Thin CLI / multiplexer / Web |
| Failure mode | Passive crash recovery (never auto-replays side effects) | **Fail closed** (blocks egress / freezes sandbox) | External supervisor emits `crashed`; reaped | Detaches; work continues |

```mermaid
flowchart TB
  subgraph Z1["Zone 1 · Trusted Control Plane (static Go, <10 direct deps)"]
    REG["2 Agent Registry + 3 Orchestrator"]
    WS["4 WorkspaceStore + Diff Gate"]
  end
  subgraph Z2["Zone 2 · Trusted Perimeter (holds real credentials, fail-closed)"]
    L1["10 EgressAndCredBroker (Layer 1: egress allowlist + cred injection)"]
    L2["9 ModelGateway + 11 MCP Proxy (Layer 2: model + scoped SaaS tools)"]
    L34["12 SandboxProvider & Inner-Jail Enforcer (Layers 3-4: sandbox + RO mounts + Landlock)"]
  end
  subgraph Z3["Zone 3 · Untrusted Execution (unprivileged UID, placeholder tokens only)"]
    W["13 Harness Workers (Mode B)"]
    WSD["14 wsd Relay (Zone 3 untrusted outbox, zero secrets)"]
    EX["15 WorkspaceExecutor (Mode A / P5)"]
  end

  REG -- "commands + compiled policy" --> L34
  WS -- "hydrate / snapshot / diff gate" --> L34
  L34 --> W
  L34 --> EX
  W --- WSD
  WSD -- "C9 events (trusted=false)" --> REG
  WSD -- "scoped MCP" --> L2
  W -- "model calls" --> L2
  W -- "outbound network" --> L1
  EX -- "outbound network" --> L1

  classDef z1 fill:#fef9c3,stroke:#a16207,color:#422006
  classDef z2 fill:#f3e8ff,stroke:#7e22ce,color:#2e1065
  classDef z3 fill:#fee2e2,stroke:#b91c1c,color:#450a0a
  class REG,WS z1
  class L1,L2,L34 z2
  class W,WSD,EX z3
```

### The four access layers

| Layer | Threat / Example | Out-of-process enforcer | Design requirement |
| --- | --- | --- | --- |
| **Layer 1 · Network egress & credentials** | `git push`, cloud CLIs, arbitrary HTTP, key exfiltration | `EgressAndCredBroker` (#10): deny-by-default egress allowlist, DNS filtering, egress-side credential injection; local egress proxy in `P2` | Zone 1 emits declarative per-workspace profiles (`offline`, `package-install`, `git-pr`, `dev-cluster`). Fail closed on perimeter disconnect; private/control-plane addresses blocked except explicitly approved routes. |
| **Layer 2 · External tools & MCP** | Issue tracker, docs, chat, observability tools, fabric mailbox, model APIs | Zone 2 MCP proxy (#11) + `ModelGateway` (#9) | Real OAuth tokens and model keys stay in Zone 2. Harnesses reach shared capabilities and scoped messaging (`session_send`, `session_inspect`) through `wsd`'s local MCP endpoint. |
| **Layer 3 · Host & cross-tenant isolation** | Host secrets (cloud credentials, SSH keys), lateral sandbox-to-sandbox access | `SandboxProvider` (#12): isolated runtime (`gVisor`, KubeVirt, Cloud Hypervisor) + authenticated executor RPC + inter-sandbox network policy | Strict 1:1 tenant and data-classification isolation enforced by Zone 1 (never share a sandbox across users or sensitivity boundaries). |
| **Layer 4 · In-sandbox inner jail** | Enforcing `rw src/`, `ro .github/workflows/` & `docs/`, `deny .git/hooks/`—even from `bash` | Privileged setup before dropping privileges: **RO bind mounts + POSIX UID split** (portable baseline across every runtime, since user-space kernels like `gVisor` lack Landlock); **Landlock ABI 4 + seccomp** on full VMs/microVMs; plus **Zone 1 pre-promote `WorkspaceStore.Diff` gate** | Network proxies cannot observe local shell or file edits. Layer 4 enforces path rules in-OS where supported and always gates promotion in Zone 1 before changes leave the sandbox. |

**Auth-blocker flow (`blocked: {kind: auth}`):** When an agent encounters an expired or missing credential, Zone 1 sets `blocked: {kind: auth}` and routes the signal to **`EgressAndCredBroker` (#10)** in Zone 2. The broker refreshes or re-mints the scoped egress credential and signals Zone 1 to clear the blocker and resume the agent; only if the broker cannot refresh does Zone 1 escalate to a human. Raw secrets never enter Zone 3.

### Asset reachability under Zone 3 compromise

| Asset | Reachable by compromised worker? | Protection / blast radius |
| --- | --- | --- |
| Own workspace files and native transcript | Yes, within Layer 4 path rules | Expected; promotion gated by Zone 1 `WorkspaceStore.Diff`. |
| Model, cloud, Git, and SaaS credentials | **No** | Placeholder tokens only; real credentials added at egress in Zone 2. |
| Other agents' sessions, transcripts, and workspaces | **No** | Workspace-scoped identity reaches only own session; Layer 3 isolation. |
| Agent ledger, USD budgets, and egress policy | **No** | Owned by Zone 1/2; `wsd` events stamped untrusted; widening policy requires human `blocked: {kind: approval}` escalation. |
| Messaging (`Inbox`) | Send-only, rate-limited, budgeted | Sender verified by Zone 1; cannot read other agents' inboxes. |
| Local host (in `P2` local jail) | Allowlisted paths only | `bwrap`/`Seatbelt` filesystem allowlist + local egress proxy; `wsd` runs inside the same jail with only `/run/yoke/ingest.sock` bound read-only (`--ro-bind` + Landlock `LL_RW`, rejecting `api.sock`/`broker.sock`, hardlinks with `st_nlink != 1` or `os.SameFile` collisions, symlinks and symlinked ancestors, traversal, non-sockets, and case-insensitive control-plane `YOKE_*` env vars including `YOKE_INGEST_SOCKET` fail-closed) using a TTL-bounded token revoked on session archive/sleep/retire, and remains a Zone 3 untrusted relay (`trusted: false`). |

### Three tool execution paths

| Path | Example | Control posture | Mechanism |
| --- | --- | --- | --- |
| Built-in harness tools | `Bash`, file edit | Observe and gate inside harness | Harness hooks, Layer 4 inner jail, Zone 1 `Diff` gate on promote. |
| Shared capabilities & SaaS | Mailbox, artifacts, issue tracker, docs | Fully mediated and audited | `wsd` local MCP endpoint → Zone 2 MCP proxy (#11). |
| Network from tools | `curl`, `git push`, package installs | Deny-by-default allowlist + egress creds | `EgressAndCredBroker` (#10) in Zone 2 (or local jail proxy in `P2`). |

---

## 7. Extension seams and generic defaults

All infrastructure-specific backends plug in behind four generic interfaces so the core stays standalone and portable:

| Seam | Contract / # | Core methods / shape | Generic default |
| --- | --- | --- | --- |
| **`WorkspaceStore`** | C3 / #4 | `Materialize`, `Snapshot`, `Fork`, `Rewind`, `Diff`, `ExportGit` + `Checkpoint` manifest (`c3/v1`) | `GitWorktreeStore` (local) + `GitBundleStore` (remote, reusing `GitWorktreeStore`'s Layer 4 pre-promote `Diff` gate and restore hardening; `jj` / CoW swappable). |
| **`WorkspaceExecutor`** | C2 / #15 | `Read`, `Write`, `Edit`, `Exec`, `Upload`, `Download`, `PTYAttach` + 60–120 s keepalives | `LocalHostExecutor` + `RemoteExecutor` (`internal/executor`) backed by `pkg/sandboxdriver.Client`. |
| **`SandboxProvider`** | #12 | `Name`, `IsolationLevel`, `Prerequisites`, `Launch` + remote `CreateSandbox`, `Connect`, `PollStatus`, `SubscribeState`, `DestroySandbox`, `Executor` | Local OS jail (`bwrap` Linux / `Seatbelt` macOS) + out-of-process remote provider (`internal/sandbox/remote`) speaking [`yoke.sandbox.driver/v1`](./remote-sandbox-driver.md). |
| **`EgressAndCredBroker`** | #10 | Declarative egress profiles (`offline`, `package-install`, `git-pr`, `dev-cluster`), egress-side credential injection, fail-closed policy enforcement | Local HTTP/network egress proxy + scoped session tokens; Zone 2 MCP proxy holding SaaS OAuth outside Zone 3. |

External remote sandbox drivers plug into `internal/sandbox/remote` strictly through the published `pkg/sandboxdriver` stdio NDJSON JSON-RPC 2.0 protocol and validate compliance with `pkg/sandboxdriver/conformance` without importing `internal/` packages. See [remote-sandbox-driver.md](./remote-sandbox-driver.md) for the complete protocol specification, fail-closed `I3`/`I4` enforcement rules, Zone 1 liveness supervision (`StateUnknown` on unreadable status), and zero-secret environment scrubbing contract.

---

## Decisions

| ID | Decision | Status | Rationale | Alternatives rejected |
| --- | --- | --- | --- | --- |
| D4.1 | Separate `Workspace`, `RepoBinding`, `Snapshot`, `Environment`, and `Agent`/`Session`, joined via `WorkspaceMount` (`0..1` per agent, `0..N` per workspace). | agreed | Supports 0-workspace agents, multi-repo workspaces, shared parent+scout mounts, and local↔remote migration. | Direct 1:1 `Session → Workspace` link; binding workspaces to `AgentEdge`. |
| D4.2 | Split isolation into policy intent (`AgentSpec` / `Spawn`) vs realised fact (`WorkspaceMount`, `I0–I4`). | agreed | Makes advisory `I0`/`I1` limits explicit and auditable instead of conflating harness flags with OS enforcement. | Storing isolation level on `AgentEdge`; trusting harness allowlists as security boundaries. |
| D4.3 | Default `WorkspaceStore` (C3) to `GitWorktreeStore` (local) + `GitBundleStore` (remote), keeping `jj` and CoW backends swappable. | agreed | Zero local infra; avoids multi-GB tarball bloat from `.venv` and `node_modules`; clean pre-promote diff seam. | Gzipped whole-directory tarballs; building a custom FUSE filesystem in v1. |
| D4.4 | Enforce turn-end `Checkpoint` manifests (C3) fenced by Component #2's single-writer session lease. | agreed | Crash loses at most one turn; fencing rejects stale checkpoint writes and prevents silent JSONL DAG forks from concurrent headless+interactive CLI runs. | Lockless concurrent access to native transcripts; control plane replacing native transcripts. |
| D4.5 | Use `WorkspaceStore.Diff` as the Zone 1 pre-promote gate alongside Layer 4 OS enforcement (RO bind mounts + UID split everywhere; Landlock ABI 4 + seccomp on VMs). | agreed | Network proxies cannot see local shell edits; user-space kernels like `gVisor` lack Landlock; Zone 1 diff gating catches policy violations before code leaves any untrusted environment. | Egress proxy alone; harness-level tool allowlists alone. |
| D4.6 | Supervisor of record always sits outside the sandbox (Zone 1 process observation or `SandboxProvider.SubscribeState`). | agreed | A compromised or OOM-killed sandbox cannot fake liveness, widen egress, or hang its parent without a `crashed` event. | In-sandbox `wsd` as authoritative liveness source. |
| D4.7 | Never run two sandboxes per session; `wsd` (#14) is always Zone 3 across P1–P5 (never authoritative for liveness, policy, or spend; C9 events stamped `trusted: false`; unused in P5). | agreed | Credentials live in Zone 2, so splitting agent and tool sandboxes doubles overhead for no security gain while keeping Zone 1 a minimal static Go binary and preventing untrusted relay spoofing. | Dual agent+tool sandboxes per session; treating `wsd` as Zone 1/2 trusted in P1–P3; compiling policy inside Zone 3. |
| D4.8 | Mandate 60–120 s application keepalives on C2/C5/C9 streams and route PTY attach via `WorkspaceExecutor.PTYAttach` rather than external `sshd`. | agreed | Prevents silent disconnects across network load balancers with fixed idle TCP timeouts and removes SSH surface inside sandboxes. | Relying on load-balancer timeout tuning; running `sshd` inside sandboxes. |
| D4.9 | Enforce 1:1 tenant/classification isolation in Zone 1, require token or mTLS auth on all non-loopback control-plane paths, and build approval bridges strictly against authenticated APIs with single-use nonces. | agreed | Closes multi-tenant lateral risks, unauthenticated LAN/VPN trust, and raw terminal keystroke-injection vulnerabilities. | Sharing sandboxes across users/classifications; trusting unauthenticated local networks; injecting approvals via terminal `send-keys`. |
| D4.10 | Store remote hosted-runtime session/sandbox pointers in `remote_ref` on `Session`/`Environment`, never in `ExternalLink`. | agreed | Keeps `ExternalLink` strictly scoped to Layer A issue trackers and PRs without leaking infrastructure identity into planning links. | Overloading `ExternalLink` with remote sandbox/runtime IDs. |
| D4.11 | The local Linux `I2` backend is `bwrap` with an allowlist mount builder (`--tmpfs /`), a build-time-pinned cBPF seccomp filter, a pure-Go in-jail wrapper (Landlock ABI 4, `RLIMIT_FSIZE`, `NO_NEW_PRIVS`), a transient `systemd-run --user --scope` for memory and pids bounds, and a UDS egress broker with a per-spec domain allowlist. Every missing prerequisite fails closed with `ErrInsufficientIsolation`; `I2` never degrades to `I1`. Details and limits: [local-jail-i2.md](./local-jail-i2.md) | agreed | Tied with nsjail on a 13-property probe spike, and wins on install (distro-packaged), trusted-code size and filesystem depth (mounts plus Landlock). | nsjail (custom build, larger TCB); a container platform (an `I3` design that duplicates the control plane); a deny-list `--ro-bind / /` jail. |
| D4.12 | Hosted container and microVM providers stay the `I3`/`I4` backends behind `SandboxProvider`. Launchers that need root on the host are not reused for local `I2` | agreed | A rootless devbox jail and a root-owned node launcher have different trust and privilege models; sharing the seam, not the launcher, keeps both simple. | Adding a rootless mode to a hosted launcher. |
| D4.13 | Defer L7 egress checks and credential injection at the boundary for local placements; the local broker stays domain-level | agreed | Comparable local harnesses stop at a domain allowlist or no network; boundary credential injection is a hosted-platform feature and a large build. Revisit with hosted placement, or with the first task that needs third-party credentials inside the jail. | Building an L7, credential-injecting broker for `I2` now. |
| D4.14 | Support opt-in delegated Zone 2 egress credential injection for remote sandboxes (`capabilities.egress_credential_injection` + `network.delegate_egress_credentials`, default `false`). The local/control-plane broker remains the default (`egress_credential_boundary: "local_broker"`). Delegated mode requires both driver capability advertisement and explicit placement opt-in, records `egress_credential_boundary: "delegated"` in Zone 1 placement policy state, and preserves the zero-secret Zone 3 environment boundary unconditionally. | agreed | Lets hosted remote sandbox environments operate their own Zone 2 egress proxy without double-proxying through a local control plane while keeping delegation explicit, fail-closed, auditable in Zone 1 placement records, and strictly outside Zone 3 process environments. | Forwarding real credentials inside sandbox environment variables; auto-enabling delegated injection whenever a driver advertises the capability without explicit placement opt-in; relaxing Zone 1 pre-promote diff gating. |

## Open questions

| ID | Question | Blocking? | Leaning |
| --- | --- | --- | --- |
| Q4.1 | Is `GitBundleStore` hydrate/promote sufficient for interactive editing in remote sandboxes, or will daily editing require live sync or FUSE (`AgentFS`, Mutagen)? | M3 | Start with git bundles; add live sync or CoW only if interactive edit latency becomes painful. |
| Q4.2 | Which CoW backend should lead post-v1 benchmarking (`jj`, `AgentFS`, OverlayFS, or CSI volume snapshots) for multi-GB repositories? | no | Benchmark `jj` (VCS ergonomics) and CoW snapshots (`AgentFS` / CSI, O(1) disk) side by side behind C3. |
| Q4.3 | What default retention TTLs should govern `Checkpoint`s, `Snapshot`s, and retired worktrees to bound disk usage at 1,000 agents? | M2 | Auto-prune retired worker worktrees after merge/retire (24 h grace); keep turn checkpoints 7 days (configurable per `AgentSpec`). |
| Q4.4 | Should `P2` local jails default to unshared network namespaces (`bwrap --unshare-net`) plus a local HTTP egress proxy for all non-interactive workers? | resolved (`D4.11`) | An `I2` spec always unshares the network and routes egress through the UDS broker; agents whose spec doesn't ask for `I2` run without the jail. |
| Q4.5 | When a remote sandbox provider lacks dynamic per-task `ro_paths` enforcement, are static container RO bind mounts plus the Zone 1 `Diff` gate sufficient for `M3`? | M3 | Yes for static repository paths; dynamic per-task `ro_paths` enforcement activates automatically once the `SandboxProvider` supports it. |
