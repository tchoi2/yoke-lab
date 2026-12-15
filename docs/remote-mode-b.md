# Remote Mode B (Claude Code)

yoke runs Mode B (`claude-code`) managed agents inside remote `I3`/`I4` sandboxes without forking the adapter. The host keeps the adapter, state machine, event pipeline, and Zone 1 snapshot stores; the harness process itself runs inside the remote sandbox over `proc.spawn`.

## HarnessTransport seam

`internal/adapter` defines `HarnessTransport` (`Start`, `Stdin`, `Stdout`, `Stderr`, `Signal`, `Kill`, `Wait`, `Close`) with two implementations:

- **`LocalTransport` (`internal/adapter/claudecode`)**: wraps the local jailed OS sandbox (`bwrap` + egress broker) or local process-group `exec.Cmd` launch with unchanged local behaviour.
- **`RemoteProcTransport` (`internal/adapter`)**: launches the harness inside a remote sandbox via `proc.spawn`, streaming binary-safe NDJSON stdio and signals (`INT`, `TERM`, `KILL`) over the driver connection.

`claude-code` (`stream-json` over stdio) runs unchanged across both transports, including mid-turn steer (`mode=steer`), fenced interrupt (`control_request` with `SIGINT` escalation), permission prompts, and `--resume`.

## Capability, egress profile, and gateway CA gates

Remote Mode B placement fails closed at spawn, wake, and rollover unless all of the following hold:

1. **Driver `proc_spawn` capability**: the remote driver must advertise `capabilities.proc_spawn = true`. Drivers without it refuse `claude-code` with an unsupported remote harness error.
2. **Egress profile required**: the agent must have a non-empty `egress_profile` (from `--egress-profile`, spec `execution.egress`, or driver `egress_profile`) that grants model access with gateway-injected credentials. Without an egress profile, yoke refuses spawn and wake with:
   `remote Mode B needs an egress profile that grants model access`
   yoke never falls back to placing a real provider API key in sandbox environment variables.
3. **Gateway CA discovery (required for egress profiles)**: Claude Code runs on Node, which ignores the OS CA store, and `git` requires `GIT_SSL_CAINFO` to trust an egress gateway MITM CA bundle. When launching with an `egress_profile`, the driver must report the injected egress gateway CA bundle path in `effective_egress.gateway_ca_path` (yoke never hardcodes a CA path). yoke sets `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, and `GIT_SSL_CAINFO` to that path in the remote harness environment (and in fallback `npm` installs), and also sets `GIT_SSL_CAINFO` on Mode A remote `exec` and interactive shell (`pty.open`) sessions whenever `effective_egress.gateway_ca_path` is reported. If a Mode B launch with an `egress_profile` receives an empty or invalid `gateway_ca_path`, launch fails closed with an actionable error.
4. **Loopback replay opt-in (testing only)**: setting `allow_loopback_replay = true` on a `[[sandbox.drivers]]` entry permits omitting `egress_profile` (and does not require `gateway_ca_path`) strictly when `execution.provider_base_url` is a loopback HTTP URL (`http://127.0.0.1:<port>`, `http://[::1]:<port>`, or `http://localhost:<port>`) pointing at a scripted replay server running inside the same sandbox. Non-loopback URLs still require an egress profile.

## Zero-credential remote environment

`RemoteProcTransport` never inherits host `os.Environ()` and strips host API keys, control-plane authority variables, and host home paths before overlaying transport-enforced variables:

- `ANTHROPIC_BASE_URL`: resolved strictly from spec `execution.provider_base_url`, defaulting to `https://api.anthropic.com`. The host daemon's `anthropic_base` setting is never forwarded into remote sandboxes.
- `ANTHROPIC_API_KEY=yoke-placeholder`: non-secret placeholder overwritten by the sandbox egress gateway on outbound model requests.
- `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, and `GIT_SSL_CAINFO`: set to the driver-reported `effective_egress.gateway_ca_path` whenever an `egress_profile` is active (or whenever the driver reports a non-empty `gateway_ca_path`). Mode A remote `exec` and interactive shell (`pty.open`) sessions also receive `GIT_SSL_CAINFO` whenever `gateway_ca_path` is non-empty.
- `IS_SANDBOX=1`: informs Claude Code it is executing inside an isolated `I3`/`I4` sandbox when container images run as UID 0.
- `HOME=/tmp/.yoke/home` (plus `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME` strictly beneath it).
- Telemetry and auto-update disabled via Claude Code's documented environment variables:
  - `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`
  - `DISABLE_AUTOUPDATER=1`
  - `DISABLE_TELEMETRY=1`
  - `DISABLE_ERROR_REPORTING=1`

## Harness installation and version pinning

Remote Mode B follows an image-first policy:

1. **Preinstalled image (preferred)**: yoke probes `claude --version` (or the driver's `remote_claude_binary`) inside the sandbox using a fresh temporary `HOME`. When `execution.harness_version` (or driver `default_claude_version`) is set, the installed version must match the exact pinned semver or launch fails closed.
2. **Hardened pinned fallback install**: if the image lacks `claude`, yoke runs the install **before** rehydrating the agent-controlled harness home, using a fresh temporary `HOME`, distinct empty temporary `NPM_CONFIG_USERCONFIG` and `NPM_CONFIG_GLOBALCONFIG` files, explicit `--registry https://registry.npmjs.org/`, `--ignore-scripts`, `--no-audit`, and `--no-fund`, into `/tmp/.yoke/npm-global`, and verifies both installed `package.json` metadata and `--version` match `<pinned>`. Note: the fallback install pins the exact package version (not a tarball SHA-512 integrity hash); prebuilding a pinned image is preferred for strict supply-chain integrity.
3. **Unpinned installs refused**: missing versions, tags (`latest`, `next`), and semver ranges (`^`, `~`, `*`) are rejected.

## Isolated harness home snapshot and rehydrate

Each remote Mode B agent gets a fresh, per-agent harness home at `/tmp/.yoke/home` inside its sandbox. It is never seeded from the host's `~/.claude` and is never shared across agents.

- **Strict allowlist for Claude Code**: for `claude-code`, both Zone 1 snapshotting (`SnapshotHarnessHome`) and sandbox rehydration (`InitOrRehydrateHarnessHome`) enforce a strict allowlist that retains **only** regular `*.jsonl` files at any depth under `.claude/projects/<project>/` (and their real directory ancestors). All configuration, extension, auto-memory (`memory/MEMORY.md`), and symlink paths -- including `.claude/settings*.json`, `.claude.json`, `.claude/.claude.json`, `.claude/hooks/`, `.claude/agents/`, `.claude/plugins/`, `.claude/commands/`, `.claude/skills/`, and any symlinks or non-`.jsonl` files -- are excluded on both snapshot and rehydrate.
- **Pre-launch symlink-safe scrub**: on every `claude-code` spawn or wake (including re-attached or restarted sandboxes), `RemoteProcTransport.BeforeStart` runs a symlink-safe scrub inside `/tmp/.yoke/home` using `lstat` (never following symlinks, and making read-only `0555`/`0400` directories and files writable before removal) to wipe `.claude.json`, `.claude/settings*.json`, `.claude/{hooks,agents,plugins,commands,skills}`, and every other non-allowlisted entry under `.claude/` before launching `claude` with `--setting-sources ""`, `--strict-mcp-config`, `--mcp-config '{"mcpServers":{}}'`, `--settings '{}'`, and `--disable-slash-commands`.
- **Separate Zone 1 manifest root**: after each turn (and after graceful harness sleep), yoke captures `/tmp/.yoke/home` into its own content-addressed Zone 1 manifest root under `<data_dir>/remote-workspace-objects/harness-homes/<agent-id>/`. All sandbox-supplied SHA-256 digests are strictly validated as 64 lowercase hex characters, blobs are verified via `Lstat` + `O_NOFOLLOW` + bounded streaming reads, and restored modes mask setuid, setgid, and sticky bits. For non-allowlisted harnesses, transient tool caches under `HOME` (`.cache`, `.npm`, `.yarn`, `.pnpm-store`, `.bun`, `.cargo`, `.rustup`, `.m2`, `.gradle`, `go`, `node_modules`, `.local/share/uv`, `.local/share/virtualenv`, `.local/pipx`) are excluded so package builds do not exhaust the snapshot byte cap.
- **No workspace bleed**: because the harness home is snapshotted outside the workspace git store, harness session files never appear in `yoke agents diff` or `yoke agents promote`.
- **Safe rehydration across symlinks, read-only modes, and kind changes**: on wake into a fresh sandbox, yoke verifies and rehydrates the agent's Zone 1 harness home snapshot into `/tmp/.yoke/home` before starting `claude --resume <native_session_id>`. Rehydration replaces any conflicting pre-created directory, file, or symlink without following symlink targets, writes directories (`0700`) and files (`0600`) writable first, and applies final file modes and deepest-first directory modes (`0555`, `0400`, etc.) only after all writes complete.
- **Destroy invariant and post-quiesce snapshots**: `snapshot_pending` is persisted before the turn begins. Because a Mode B harness remains running between turns (so background Bash jobs or hooks can write after the turn boundary), idle sleep, retire, rollover, daemon shutdown, and leader-acquire recovery never silently destroy a running Mode B sandbox on a stale turn-boundary snapshot: they quiesce the harness (`Sleep`), then capture and verify a fresh workspace snapshot plus harness-home snapshot before destroying. If no leader fence is held or snapshotting fails, the sandbox is preserved in degraded posture (or retire requires `--discard-unsnapshotted` and records `work_lost` explicitly). Note: on retire, once retirement commits, Zone 1 workspace and harness-home snapshots are cleaned up (promote before retiring if you want to keep changes); and depending on the underlying sandbox driver's signal RPC, detached child processes that escaped the harness process group may outlive harness `Sleep` until the sandbox itself is destroyed.

## Usage accounting and budget enforcement

Usage and cost are parsed from Claude Code's `stream-json` event stream and recorded on the agent and ledger for both local and remote Mode B:

- **Between turns**: before starting or waking a turn, yoke checks per-agent `budget_usd` and daemon `daily_budget_usd`. Once reached, subsequent turns fail closed permanently (`budget_blocked`) and are never auto-retried.
- **Mid-turn overrun**: as multi-step `assistant` frames stream in during a turn, the `claudecode` adapter emits `usage.step` deltas tracking the maximum cost per `message.id` across partial streaming frames, and yoke interrupts the active turn (`budget.overrun` event) if the agent's budget is exceeded before the next step runs.
- **Limitations (honesty note)**:
  - Because the harness talks directly to the model endpoint, a single already-in-flight API request cannot be capped mid-response; enforcement stops any further steps within the turn and prevents subsequent turns.
  - Because Mode B usage and cost are self-reported by the harness over `stream-json`, Mode B budgets are advisory against a hostile agent inside the sandbox. Authoritative cost metering requires metering at the egress gateway.

## Example AgentSpec for remote Mode B

```toml
api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-claude"
description = "Remote Mode B Claude Code worker"

[execution]
harnesses = ["claude-code"]
default_model = "claude-sonnet-4-6"
min_isolation = "I3"
egress = "anthropic-model"
harness_version = "2.1.72"
provider_base_url = "https://api.anthropic.com"

[execution.workspace_policy]
rw_paths = ["**"]

[payload]
permission_mode = "bypassPermissions"
```
