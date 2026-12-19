# Remote Mode B (Claude Code, OpenCode, and Antigravity CLI)

yoke runs Mode B managed agents (`claude-code`, `opencode`, and `agy`) inside remote `I3`/`I4` sandboxes without forking the adapters. The host keeps the adapter, state machine, event pipeline, and Zone 1 snapshot stores; the harness process itself runs inside the remote sandbox over `proc.spawn`.

## HarnessTransport seam

`internal/adapter` defines `HarnessTransport` (`Start`, `Stdin`, `Stdout`, `Stderr`, `Signal`, `Kill`, `Wait`, `Close`) with two implementations:

- **Local execution**: `claudecode` uses `LocalTransport` (jailed OS sandbox or local process-group `exec.Cmd`), and `opencode` uses its local authenticated HTTP/SSE `opencode serve` path with unchanged local behaviour.
- **`RemoteProcTransport` (`internal/adapter`)**: launches the harness inside a remote sandbox via `proc.spawn`, streaming binary-safe NDJSON stdio and signals (`INT`, `TERM`, `KILL`) over the driver connection.

Process models over `RemoteProcTransport`:

- **`claude-code`**: runs `claude` in `stream-json` stdio mode across both transports, including mid-turn steer (`mode=steer`), fenced interrupt (`control_request` with `SIGINT` escalation), permission prompts, and `--resume`.
- **`opencode`**: runs one non-interactive `opencode run --standalone --format json --session <ses_...>` process per turn over stdio (prompt delivered over stdin), resuming sessions across turns and across sleep/wake by session ID. yoke never runs `opencode serve` or exposes an HTTP bridge inside remote sandboxes. Interrupt sends `proc.kill` (`KILL`) to the remote process group (`<= 1s`). Mid-turn `mode=steer` is unsupported in remote per-turn stdio mode and returns `ErrUnsupportedCapability`.
- **`agy` (Antigravity CLI)**: runs one non-interactive `agy -p= --input-format stream-json --output-format stream-json --agent <random-32-hex> --settings <per-turn-path> [--conversation <id>]` process per turn over stdio (prompt delivered as a single NDJSON user frame on stdin), resuming conversations across turns and across sleep/wake by pinned conversation ID. Interrupt escalates `SIGINT` -> `SIGTERM` -> `SIGKILL` (`<= 1s`). Mid-turn `mode=steer` is unsupported in per-turn stdio mode and returns `ErrUnsupportedCapability`.

## Capability, egress profile, and gateway CA gates

Remote Mode B placement fails closed at spawn, wake, and rollover unless all of the following hold:

1. **Driver `proc_spawn` capability**: the remote driver must advertise `capabilities.proc_spawn = true`. Drivers without it refuse `claude-code`, `opencode`, and `agy` with an unsupported remote harness error.
2. **Egress profile required**: the agent must have a non-empty `egress_profile` (from `--egress-profile`, spec `execution.egress`, or driver `egress_profile`) that grants model access with gateway-injected credentials. Without an egress profile, yoke refuses spawn and wake with:
   `remote Mode B needs an egress profile that grants model access`
   yoke never falls back to placing a real provider API key in sandbox environment variables.
3. **Gateway CA discovery (required for egress profiles)**: Node, OpenCode, `agy`, and git clients inside sandboxes require explicit CA configuration to trust an egress gateway CA. When launching with an `egress_profile`, the driver must report the injected egress gateway CA bundle path in `effective_egress.gateway_ca_path` (yoke never hardcodes a CA path). yoke sets `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `AGY_LLM_GATEWAY_CA_CERT`, and `GIT_SSL_CAINFO` to that path in the remote harness environment (and in fallback harness installs), and also sets `GIT_SSL_CAINFO` on Mode A remote `exec` and interactive shell (`pty.open`) sessions whenever `effective_egress.gateway_ca_path` is reported. If the driver reports an empty or invalid `gateway_ca_path`, launch fails closed with an actionable error.
4. **Loopback replay opt-in (testing only)**: setting `allow_loopback_replay = true` on a `[[sandbox.drivers]]` entry permits omitting `egress_profile` (and does not require `gateway_ca_path`) strictly when `execution.provider_base_url` is a loopback HTTP URL (`http://127.0.0.1:<port>`, `http://[::1]:<port>`, or `http://localhost:<port>`) pointing at a scripted replay server running inside the same sandbox. Non-loopback URLs still require an egress profile.

## Sandbox user and `root_policy`

Remote sandboxes run commands as the user of the container image (`USER`); the sandbox control plane does not override it. Common images such as `node:22-bookworm` and `python:3.12` declare no `USER`, so commands run as `uid=0`. After `sandbox.create`, a driver may report the guest UID it observed in the optional `effective_uid` response field (the ARP driver probes `id -u` once the data plane connects; an absent value means unknown and is never treated as root).

`execution.sandbox.root_policy` decides what a reported UID `0` means for remote Mode B (`claude-code`, `opencode`, `agy`):

| Value | Behavior on `effective_uid == 0` |
| --- | --- |
| `warn` (default) | Log a warning to the daemon's stderr, emit a trusted `remote.root_sandbox_warning` event, and continue. |
| `require_non_root` | Fail closed before any workspace upload or harness install unless the driver reported a UID greater than `0`: a root, negative, or unreported UID is refused, the new sandbox is destroyed (a failed destroy is recorded as `reap_pending`), and the launch fails fast as a bad-spec error instead of being retried. |
| `allow_root` | Continue silently. |

Under `warn` and `allow_root` an unreported UID is accepted, so drivers that do not implement the probe keep working. Under `require_non_root` it is refused. The UID comes from a command run by the image itself, so it guards against misconfiguration (a root image where a non-root one was intended), not against a hostile image that lies about its UID. `root_policy` applies only to remote Mode B harnesses, and a spec that lists only other harnesses is rejected; a pinned spec that cannot be resolved at launch fails closed.

To run Mode B as a non-root user, point the driver at an image whose `USER` is non-root and give it a work directory that user can create (a non-root user cannot create `/workspace` at the filesystem root, and the ARP driver reports that failure with a hint). Harness homes, npm fallback installs, and per-turn config directories live under `/tmp/.yoke`, so they are writable for any UID. Example for the ARP driver with a public Node image whose user is `circleci`:

```toml
[sandbox.drivers.env]
YOKE_ARP_IMAGE = "cimg/node:22.12"
YOKE_ARP_WORK_DIR = "/home/circleci/workspace"
```

```toml
[execution.sandbox]
root_policy = "require_non_root"
```

Running as non-root keeps the agent out of root-owned paths (for example the Claude Code managed-settings directory), but the harness and every tool the agent runs still share one UID inside the sandbox, so the same-UID residual described in `docs/security.md` is unchanged.

## Zero-credential remote environment

`RemoteProcTransport` never inherits host `os.Environ()` and strips host API keys, control-plane authority variables, `OPENCODE_CONFIG*` overrides, `NODE_PATH`, and host home/XDG paths before overlaying transport-enforced variables (including `NODE_PATH=""` for Mode B):

- **Placeholder credentials only**: the active provider credential env var (for `claude-code`: `ANTHROPIC_API_KEY` when `execution.auth_mode` is `"api_key"` or omitted, or `CLAUDE_CODE_OAUTH_TOKEN` when `execution.auth_mode = "oauth"` with `ANTHROPIC_API_KEY` omitted; for `opencode`: the configured model's provider env var such as `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_GENERATIVE_AI_API_KEY`/`GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `MISTRAL_API_KEY`, `XAI_API_KEY`, `DEEPSEEK_API_KEY`, `TOGETHER_API_KEY`, or `FIREWORKS_API_KEY`; for `agy`: `AGY_LLM_GATEWAY_API_KEY`) is set strictly to the non-secret literal `yoke-placeholder`, which the sandbox egress gateway overwrites on outbound model requests. Every other value (including real API keys or OAuth tokens such as `sk-ant-oat01-...`) fails closed with `ErrSecretRejected`.
- **Base URL isolation**: base URLs come strictly from spec `execution.provider_base_url` (or driver `agy_gateway_url` for `agy`) or the provider's public default. Host daemon base URLs (`anthropic_base`, `OPENAI_BASE_URL`, `AGY_LLM_GATEWAY_URL`, etc.) are never forwarded into remote sandboxes. For `opencode`, an explicit `provider_base_url` is written into `providers.<provider>.settings.baseURL` in compiled `opencode.json`. The session model ID (the part of `model` after `<provider>/`, minus any `#variant`) is also registered under `providers.<provider>.models.<model-id>` so a custom gateway model that is not in opencode's built-in catalog is accepted instead of failing with `Model unavailable`; registration merges into built-in catalog entries and never overwrites a model already defined in `settings_json`. For `agy`, `AGY_LLM_GATEWAY_URL` is required (from spec `execution.provider_base_url` or driver `agy_gateway_url`), and `AGY_LLM_GATEWAY_WIRE_PROTOCOL` (`openai` or `genai`, default `openai`) and `AGY_LLM_GATEWAY_MODELS` are set explicitly by the transport.
- **Gateway CA**: `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `AGY_LLM_GATEWAY_CA_CERT`, and `GIT_SSL_CAINFO` are set to the driver-reported `effective_egress.gateway_ca_path` whenever an `egress_profile` is active (or whenever the driver reports a non-empty `gateway_ca_path`). Mode A remote `exec` and interactive shell (`pty.open`) sessions also receive `GIT_SSL_CAINFO` whenever `gateway_ca_path` is non-empty.
- **Claude Code specifics**:
  - `IS_SANDBOX=1`
  - `HOME=/tmp/.yoke/home` (plus `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME` strictly beneath it)
  - `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_AUTOUPDATER=1`, `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`
  - **Pre-turn managed-settings and binary integrity tripwires**: on clean sandbox creation (never on reattached sandboxes), yoke baselines a deterministic SHA-256 fingerprint of `/etc/claude-code` (emitting `remote.claude_managed_settings_writable_warning` if `/etc/claude-code` or `/etc` is writable by the sandbox UID) and the harness binary SHA-256 (direct SHA-256 for ELF binaries, or full npm package-root + `node`-derived module-resolution paths from `require('module').globalPaths` and `require('module')._nodeModulePaths(pkgRoot)` with `NODE_PATH=""` -- covering `<node prefix>/lib/node`, `$HOME/.node_modules`, `$HOME/.node_libraries`, and all ancestor `node_modules` -- + `package.json` version + `realpath(node)` SHA-256 for Node JS entries; shell/script wrappers fail closed at baseline; symlinks record only the link target string, not target file content). To keep per-turn verification fast even when global `node_modules` trees are large, yoke stores an in-memory Zone 1 stat-cache keyed on `(dev, ino, size, mtime_ns, ctime_ns)` for the sandbox lifetime (never stored in or trusted from sandbox disk) and feeds it over stdin to subsequent verifiers so unchanged regular files reuse the Zone 1 baseline digest without re-reading file bytes (any overwrite, rename, `chmod`, or `utimes` backdating changes `ctime_ns`/`ino`/`size` and forces a fresh hash). Before every turn (`BeforeStart` on launch/restart and pre-turn verification when reusing an awake worker), yoke wipes `$HOME/.node_modules` and `$HOME/.node_libraries` (symlink-safely) and verifies both baselines: a genuine mismatch (or a post-baseline `OSError` such as an unreadable `0000` file/directory) fails the current turn, recycles the sandbox while preserving queued inbox items for a fresh sandbox, and blocks the agent (`launch_failed`) after 3 consecutive failures across fresh sandboxes. These checks are point-in-time tripwires that run via the sandbox's `python3`/`node` interpreter and do not follow symlinked `/etc/claude-code` entries; Mode B containers should run non-root and/or not ship writable `/etc/claude-code`.
- **OpenCode specifics**:
  - `HOME=/tmp/.yoke/home/home`, `XDG_DATA_HOME=/tmp/.yoke/home/data`, `XDG_STATE_HOME=/tmp/.yoke/home/state`, `XDG_CACHE_HOME=/tmp/.yoke/home/cache`
  - `XDG_CONFIG_HOME=/tmp/.yoke/opencode-cfg-<random>` (strictly **outside** the `/tmp/.yoke/home` harness-home snapshot root, created with a fresh cryptographic random suffix and `O_EXCL` mkdir semantics before every turn)
  - `OPENCODE_DISABLE_PROJECT_CONFIG=true`, `OPENCODE_DISABLE_AUTOUPDATE=true`, `OPENCODE_DISABLE_MODELS_FETCH=true`
  - **Per-turn config isolation, harness-home scrub, DB permission/schedule scrub, and binary integrity tripwire**: yoke compiles the per-session permission ruleset (`permissions[]`, including tool allow/deny, MCP boundaries, and `workspace_policy` `ro_paths`/`denied_paths`) into `opencode.json`. Before **every** turn, yoke:
    1. Symlink-safely scrubs `/tmp/.yoke/home` to wipe `home/`, `cache/`, `state/`, `data/opencode/snapshot/` (OpenCode's undo-snapshot git repo), `$HOME/.node_modules`, `$HOME/.node_libraries`, and any other unallowlisted paths while retaining only the allowlisted SQLite files (`data/opencode/opencode.db`, `opencode.db-wal`, `opencode.db-shm`) and keeping a real `data/opencode/shell/` directory **unscrubbed** across turns within a single live sandbox lifetime so background-job output retrieval still works (`data/opencode/shell/` is wiped if it is a symlink and is strictly excluded from Zone 1 harness-home snapshots across sleep/wake/recycle). Fails closed if `opencode.db`, `opencode.db-wal`, or `opencode.db-shm` is a symlink or non-regular file.
    2. Cleans up prior per-turn config directories (without following symlinks) and creates a fresh random `/tmp/.yoke/opencode-cfg-<random>` directory with `O_EXCL` semantics containing **only** compiled `opencode.json` (`0600`), failing cleanly on `EEXIST`. A same-UID process can still find the random config dir; the random name only defeats planting at a fixed path.
    3. Verifies and scrubs persisted permission grants and dormant schedules in `/tmp/.yoke/home/data/opencode/opencode.db` (`PRAGMA trusted_schema = OFF`, verifying the exact pinned `opencode v2.2.6` `sqlite_master` DDL -- any other `opencode` version fails closed permanently as a `BadSpec` launch block with `opencode_version_unsupported`, and any extra, missing, or altered table, index, `DEFAULT`/`CHECK`/`GENERATED` clause, trigger, or view fails closed -- then running `UPDATE session_v2 SET permission = NULL; DELETE FROM permission; DELETE FROM schedule;` and recounting post-commit to verify zero rows remain). Snapshot capture (across sleep/wake and policy-tightening recycles) runs the identical schema verification and audit, additionally deletes all rows from `job` and `session_inbox` (with post-commit zero-row verification so stale recovery/queued items cannot replay under a tightened policy), and emits `remote.harness_home_permission_state_detected` if non-empty permission/schedule rows are found. If an agent carries a half-migrated or older-version `opencode.db` that fails the pinned DDL check, yoke preserves the sandbox in `degraded` posture rather than discarding work; recover with `yoke agents wake <id> --mode fresh`.
    4. Verifies the harness binary SHA-256 (direct SHA-256 for ELF binaries, or full npm package-root + `node`-derived module-resolution paths + `node` SHA-256 for Node JS entries, accelerated by Zone 1's in-memory `(dev, ino, size, mtime_ns, ctime_ns)` stat-cache; shell/script wrappers fail closed at baseline; symlinks record only the link target string, not target file content) immediately after config creation and before `proc.spawn`. A genuine mismatch (or post-baseline `OSError` such as an unreadable `0000` path) fails the current turn, recycles the sandbox while preserving queued inbox items, and blocks (`launch_failed`) after 3 consecutive failures across fresh sandboxes. Note: this check is a point-in-time **tripwire** relying on the sandbox's `python3`/`node` interpreter, not a security guarantee against a compromised in-sandbox process running under the same UID (there is an inherent hash-then-exec TOCTOU window, and a background job could modify and revert files between checks).
- **Antigravity CLI (`agy`) specifics**:
  - `HOME=/tmp/.yoke/home`, `XDG_CONFIG_HOME=/tmp/.yoke/home/.xdg_config`, `XDG_CACHE_HOME=/tmp/.yoke/home/.xdg_cache`
  - `AGY_LLM_GATEWAY_API_KEY=yoke-placeholder`, `AGY_LLM_GATEWAY_URL=<spec provider_base_url or driver agy_gateway_url>`, `AGY_LLM_GATEWAY_WIRE_PROTOCOL=<openai|genai>`, `AGY_LLM_GATEWAY_MODELS=<comma-separated models>`
  - `AGY_CLI_DISABLE_AUTO_UPDATE=true`, `ANTIGRAVITY_SENTRY_SAMPLE_RATE=0`, `SSL_CERT_FILE=<gateway_ca>`, `AGY_LLM_GATEWAY_CA_CERT=<gateway_ca>`, `GIT_SSL_CAINFO=<gateway_ca>`
  - **Per-turn defense-in-depth (`BeforeStart`) and Zone 1 DB verification**: before **every** remote `agy` turn, yoke:
    1. Symlink-safely wipes `/tmp/.yoke/home` to retain **only** regular files `.gemini/antigravity-cli/conversations/<pinned-id>.db`, `.db-wal`, and `.db-shm` (failing closed if any of them is a symlink or non-regular file), writes `.gemini/antigravity-cli/telemetry_force_disabled`, and enumerates outside-workspace sibling directories along the `/` -> `workDir` path chain.
    2. When resuming an existing conversation, pulls `conversations/<pinned-id>.db` and optional `.db-wal` into a private `0700` Zone 1 host temporary directory and runs Zone 1's canonical Go `ScrubAndVerifyConversationDB` (avoiding reliance on an in-sandbox SQLite/protobuf parser): enforces `PRAGMA trusted_schema = OFF`, checkpoints WAL (`busy == 0`), runs `PRAGMA quick_check`, pins every `sqlite_master` table and index DDL to the exact `agy 1.5.31`/`1.5.32`/`1.6.1` schema (identical across all three) (rejecting triggers, views, virtual tables, unexpected objects, or DDL drift), requires strictly one TEXT `'main'` row in `trajectory_metadata_blob`, verifies the Zone 1 `MainBlobSHA256` byte-pin (or strict recursive `agy 1.5.31`/`1.5.32`/`1.6.1` protobuf allowlist + exact remote `IsoHome` agent-source URI on first check/miss), scrubs `steps.permissions` to `NULL`, and unconditionally pushes the verified DB bytes back atomically (`O_CREAT|O_EXCL|O_NOFOLLOW`, unlinking `-wal`/`-shm` and verifying post-rename size and SHA-256). Missing `.db` when a Zone 1 guard exists, orphan `-wal`/`-shm` sidecars, or any tamper fails closed with `blocked_kind = "untrusted_harness_config"` without spawning `agy` (human/system operators recover via `yoke agents wake <agent> --mode fresh`). After Turn 1 completes cleanly, yoke pulls and verifies the new conversation DB in Zone 1 to pin `MainBlobSHA256` and `agy_version` in `agy_conversation_guards`. Note: this is a point-in-time check before launch; within the same sandbox lifetime when a shell tool is enabled, a lingering same-UID process could still swap the DB, custom main agent file, `hooks.json`, `settings.json`, or `agy` binary after `BeforeStart` completes (hard OS isolation awaits per-process non-root UID support in the sandbox driver).
    3. Creates a fresh per-turn random `O_EXCL` directory `/tmp/.yoke/agy-cfg-<random>` outside `HOME` and the workspace containing compiled `settings.json` (`0600`, with literal-dir `write_file(<dir>)` and `edit_file(<dir>)` denies for `<HOME>/.gemini` AND every re-enumerated outside-workspace sibling directory along `/` -> `workDir`, plus `manage_task(*)` denies in `plan` mode and whenever `command(*)` is denied; sibling-directory enumeration fails closed without launching `agy` and emits `remote.agy_sibling_dir_cap_exceeded` if the per-parent `512` or total `1024` cap is exceeded rather than truncating the deny list), static `deny-subagent.sh` (`0500`), and a hardened `PreToolUse` workspace-boundary write/edit guard `guard-write.sh` (`0500`, pinned to `/` with `/usr/bin/python3 -I -S -B` or trusted absolute Node, wrapped in fail-closed error handlers in both the interpreter script and outer shell so malformed JSON, missing paths, NUL bytes, or `realpath` failures emit an explicit deny, blocking any lexical `..`, `/proc/self/root/...`, or symlink escape outside `workDir` -- including plain files directly in ancestor directories such as `<workDir>/../file` -- even under `--dangerously-skip-permissions`), and regenerates `<HOME>/.gemini/config/agents/<random-32-hex>.md` (`0400`, `mainAgent: true`, `inheritCustomizations: false`, explicit `hooks: ["<HOME>/.gemini/config"]`, policy-compiled `tools:` whitelist excluding subagent/swarm/workflow tools) and `<HOME>/.gemini/config/hooks.json` (`0400`, mounting both `deny-subagent.sh` and `guard-write.sh`). Zone 1's `ScrubAndVerifyConversationDB` pins `customization_discovery.field9` to exact `<HOME>/.gemini/config` so tampering with the mounted hooks directory in `trajectory_metadata_blob` fails closed. Note: writes to `ArtifactMetadata` / `brain` paths under `<HOME>/.gemini` are denied by design (both `settings.json` and `guard-write.sh` refuse writes under `<HOME>/.gemini`), and `agy` user `PreToolUse` hooks fail open if the hook binary itself cannot be executed (for example a missing interpreter or exec error); in that case, the fail-closed Layer 1 `settings.json` sibling-directory deny list remains the active backstop while hard OS filesystem enforcement awaits non-root UID support in the sandbox driver.
    4. Verifies the SHA-256 of `realpath(agy)` immediately before `proc.spawn` (recycling the sandbox on mismatch) and runs the remote workspace extension scan (comparing all entries under `.agents/`, `.agent/`, `_agents/`, `_agent/`, plus `plugins.json` and `plugins.txt`, strictly against Zone 1's verified git baseline).
    5. On policy tool-whitelist changes, starts a fresh `agy` conversation and emits `harness.conversation_reset` (and recycles the sandbox whenever policy tightens).
- **Sandbox-lifetime policy boundary, recycle on tightening, and reattach recycle**: within a single sandbox lifetime, an agent that has executed shell commands controls everything owned by its UID inside the sandbox (including lingering background jobs, which Mode B deliberately preserves across turns). In-sandbox harness policy enforcement is therefore only as strong as the **loosest earlier turn** in that sandbox lifetime. Whenever a new turn's effective policy is strictly tighter than any earlier turn in the same sandbox (for example, newly denied tools, narrowed allowed tools, `plan` mode enabled, or narrowed workspace paths) -- or whenever a persisted Mode B sandbox (`claude-code`, `opencode`, or `agy`) is reattached after a daemon restart with unknown prior policy history and binary state -- yoke quiesces the harness, captures a verified post-quiesce workspace and allowlisted harness-home snapshot, destroys the sandbox (killing all lingering background processes), and wakes into a fresh sandbox (taking a fresh binary SHA-256 baseline) before running the turn. Real security enforcement comes from the sandbox boundary itself, the egress gateway policy, the absence of real credentials in the sandbox, and host-side Zone 1 diff/promote gates.

### gVisor namespace probe for remote `agy`

In local Mode A (I2+), yoke uses `bwrap` inside the host sandbox to mount read-only masks over workspace extension dotdirs and `$HOME/.gemini/antigravity-cli/worktrees`. Before finalizing the remote Mode B `agy` design, yoke probed namespace support in a staging `I3` gVisor sandbox (`4.19.0-gvisor`, `node:22-bookworm`, `uid=0`):

- `unshare -Urm true`: exited `0` (unprivileged user + mount namespace creation succeeds under gVisor).
- `unshare -Ur true`: exited `0`.
- `unshare -m true`: exited `1` (`unshare: unshare failed: Operation not permitted`).
- `bwrap`: not preinstalled in standard `node:22-bookworm` images (`exit 127`, `bwrap: not found`).

Because standard remote sandbox images run as `uid=0` by default (see `execution.sandbox.root_policy`) without `bwrap` preinstalled, and the harness and agent tools share one UID even on a non-root image, remote Mode B `agy` enforces its in-sandbox boundary through the custom main-agent `tools:` whitelist, the global `PreToolUse` deny hook, sibling-directory write denies, Zone 1 conversation DB verification, and pre/post-turn remote workspace extension scans rather than `bwrap` read-only masks. See `docs/security.md` for the explicit security residual.

## Claude Code authentication modes

Remote Mode B `claude-code` supports three gateway authentication patterns controlled by `execution.auth_mode` and `execution.provider_base_url`:

1. **`api_key` (direct provider API key, default)**:
   - Configure `auth_mode = "api_key"` (or omit `auth_mode`) with `provider_base_url` omitted or set to `https://api.anthropic.com`.
   - yoke sets `ANTHROPIC_API_KEY=yoke-placeholder` and never sets `CLAUDE_CODE_OAUTH_TOKEN`.
   - Claude Code sends `x-api-key: yoke-placeholder`; the egress gateway overwrites `x-api-key` with the real Anthropic API key on outbound requests.
2. **LLM gateway / proxy (`api_key` mode with `provider_base_url`)**:
   - Configure `auth_mode = "api_key"` (or omit `auth_mode`) and set `provider_base_url` to the LLM proxy or gateway base URL.
   - yoke sets `ANTHROPIC_API_KEY=yoke-placeholder` and `ANTHROPIC_BASE_URL=<provider_base_url>`.
   - Claude Code sends `x-api-key: yoke-placeholder` to the proxy; the egress gateway strips `x-api-key` and injects the proxy's `Authorization: Bearer <token>` header on outbound requests.
3. **`oauth` (subscription / `claude setup-token`)**:
   - Configure `auth_mode = "oauth"` (supported strictly for `claude-code`; spec validation and policy compilation fail closed if `"claude-code"` is not in `execution.harnesses` or when compiling/launching any other harness).
   - yoke sets `CLAUDE_CODE_OAUTH_TOKEN=yoke-placeholder` and omits `ANTHROPIC_API_KEY` completely (`ANTHROPIC_API_KEY` takes precedence in Claude Code and would override OAuth).
   - `pkg/sandboxdriver` allows `CLAUDE_CODE_OAUTH_TOKEN` strictly when its value equals `yoke-placeholder`; real tokens (e.g. `sk-ant-oat01-...`) and all other values fail closed with `ErrSecretRejected`.
   - Claude Code sends `Authorization: Bearer yoke-placeholder` along with its OAuth `anthropic-beta` header and no `x-api-key` header.
   - Store a long-lived token generated via `claude setup-token` in the egress gateway's secret store as `Bearer <token>` and configure the gateway to overwrite the outbound `authorization` header.
   - **Refresh scope**: upstream OAuth refresh lifecycle (exchanging refresh tokens for short-lived access tokens) is out of scope for static credential-injection gateways; rotate the stored `claude setup-token` in the gateway secret store when needed.

## Harness installation and version pinning

Remote Mode B follows an image-first policy:

1. **Preinstalled image (preferred)**: yoke probes `claude --version` (or `remote_claude_binary`), `opencode --version` (or `remote_opencode_binary`), or `agy --version` (or `remote_agy_binary`) inside the sandbox using a fresh temporary `HOME`. When `execution.harness_version` (or driver `default_claude_version` / `default_opencode_version` / `default_agy_version`) is set, the installed version must match the exact pinned semver or launch fails closed. For `agy`, yoke always enforces an explicit supported-version allowlist (`1.5.31`, `1.5.32` and `1.6.1`, which have identical audited SQLite schemas and protobuf trees; anything else, including an unreadable version, fails closed with `agy_version_unsupported`, and the error lists the allowed set) so the SQLite DDL pin and recursive protobuf allowlist cannot silently drift. Sandbox images baked with an agy version outside the supported set must be rebuilt. A conversation whose Zone 1 guard recorded one supported version may be resumed by another supported version only because the audited SQLite DDL and protobuf field tree are identical across them; a guard recorded under any other version fails closed with `agy_version_unsupported` until the agent is restarted with `yoke agents wake <agent> --mode fresh`.
2. **Hardened pinned fallback install**: if the image lacks the binary, yoke runs the install **before** rehydrating the agent-controlled harness home:
   - `claude-code`: installs `@anthropic-ai/claude-code@<pinned>` via npm with a fresh temporary `HOME`, distinct empty temporary `NPM_CONFIG_USERCONFIG` and `NPM_CONFIG_GLOBALCONFIG` files, explicit `--registry https://registry.npmjs.org/`, `--ignore-scripts`, `--no-audit`, and `--no-fund`, into `/tmp/.yoke/npm-global`, and verifies both `package.json` metadata and `--version`.
   - `opencode`: detects sandbox architecture and libc (`x64`/`arm64`, `glibc`/`musl`) and installs the exact platform package `@opencode/cli-linux-<arch>@<pinned>` directly with `--ignore-scripts` (zero postinstall scripts), linking its `bin/opencode` into `/tmp/.yoke/npm-global/bin/opencode`, and verifies both `package.json` metadata and `--version`.
   - `agy`: requires a glibc-based Linux image (musl/Alpine is rejected upfront), requires an exact pinned version from the supported set (remote installs use `1.5.31`; `1.5.32` and `1.6.1` are accepted for preinstalled images), and requires both `agy_install_url` and `agy_install_sha512` (128 hex chars) on the driver config. yoke downloads the tarball without piping to a shell, verifies its exact SHA-512 digest **before** extraction, extracts `antigravity`/`agy` into `/tmp/.yoke/agy/bin/agy`, and verifies `--version` matches the pinned version.
   - Note: for `claude-code` and `opencode`, npm fallback installs pin the exact package version (not a tarball SHA-512 integrity hash); prebuilding a pinned image is preferred for strict supply-chain integrity. For `agy`, baking `agy` directly into a Debian/glibc sandbox image is also recommended for fast startup:

```dockerfile
FROM node:22-bookworm-slim
ARG AGY_VERSION=1.5.31
ARG AGY_TARBALL_URL
ARG AGY_TARBALL_SHA512
RUN set -eu \
 && curl -fsSL -o /tmp/agy.tar.gz "${AGY_TARBALL_URL}" \
 && printf '%s  /tmp/agy.tar.gz\n' "${AGY_TARBALL_SHA512}" | sha512sum -c - \
 && tar -xzf /tmp/agy.tar.gz -C /tmp \
 && install -m 0755 /tmp/antigravity /usr/local/bin/agy \
 && rm -f /tmp/agy.tar.gz /tmp/antigravity \
 && agy --version
```

3. **Unpinned installs refused**: missing versions, tags (`latest`, `next`), and semver ranges (`^`, `~`, `*`) are rejected. For `agy`, missing `agy_install_url` or `agy_install_sha512` also fails closed.

### Setup timing breakdown

Each remote sandbox create or rehydrate prints one stderr line and emits a trusted `remote.setup_timing` event splitting wall time into `create` (driver `sandbox.create`, including image pull and readiness), `workspace_upload` (workspace materialize or rehydrate), `harness_install` (binary probe, plus the pinned install when the image lacks the harness), `harness_home`, `setup_script`, and `other`; the `*_ms` fields sum to `total_ms`:

```
yoke: remote setup timing agent=<id> harness=<name> mode_b=true kind=fresh create=5087ms workspace_upload=465ms harness_install=4935ms harness_home=78ms setup_script=0ms other=31ms total=10596ms
```

`TestRemoteModeBAgy_SetupTimingBreakdown` adds `first_turn` (sandbox ready to first completed task) for `agy`. The opt-in `TestLiveDriver_*` tests run the same path against a real driver when `YOKE_LIVE_DRIVER_BIN` (plus `YOKE_LIVE_DRIVER_ARGS` and a newline-separated `YOKE_LIVE_DRIVER_ENV`) is set.

## Isolated harness home snapshot and rehydrate

Each remote Mode B agent gets a fresh, per-agent harness home at `/tmp/.yoke/home` inside its sandbox. It is never seeded from the host's `~/.claude` or `~/.config/opencode` and is never shared across agents.

- **Strict allowlist for Claude Code**: for `claude-code`, both Zone 1 snapshotting (`SnapshotHarnessHome`) and sandbox rehydration (`InitOrRehydrateHarnessHome`) enforce a strict allowlist that retains **only** regular `*.jsonl` files at any depth under `.claude/projects/<project>/` (and their real directory ancestors). All configuration, extension, auto-memory (`memory/MEMORY.md`), and symlink paths -- including `.claude/settings*.json`, `.claude.json`, `.claude/.claude.json`, `.claude/hooks/`, `.claude/agents/`, `.claude/plugins/`, `.claude/commands/`, `.claude/skills/`, and any symlinks or non-`.jsonl` files -- are excluded on both snapshot and rehydrate.
- **Pre-launch symlink-safe scrub (Claude Code)**: on every `claude-code` spawn or wake (including re-attached or restarted sandboxes), `RemoteProcTransport.BeforeStart` runs a symlink-safe scrub inside `/tmp/.yoke/home` using `lstat` (never following symlinks, and making read-only `0555`/`0400` directories and files writable before removal) to wipe `.claude.json`, `.claude/settings*.json`, `.claude/{hooks,agents,plugins,commands,skills}`, and every other non-allowlisted entry under `.claude/`, verifies `/etc/claude-code` against its clean-sandbox baseline and verifies the `claude` binary SHA-256 before launching `claude` with `--setting-sources ""`, `--strict-mcp-config`, `--mcp-config '{"mcpServers":{}}'`, `--settings '{}'`, and `--disable-slash-commands`.
- **Strict allowlist for OpenCode**: for `opencode` (`HarnessHomeFilterOpencode`), both Zone 1 snapshotting (`SnapshotHarnessHome`, including the Python and Node in-sandbox walkers) and sandbox rehydration (`InitOrRehydrateHarnessHome`) enforce a strict allowlist that retains **only** regular SQLite session files `data/opencode/opencode.db`, `data/opencode/opencode.db-wal`, and `data/opencode/opencode.db-shm` (plus their real directory ancestors `data` and `data/opencode`). All other paths -- including `data/opencode/snapshot/` (OpenCode's undo-snapshot git repository), `data/opencode/shell/`, `state/`, `config/`, `home/`, `cache/`, and all symlinks -- are excluded on snapshot and rehydrate; `BeforeStart` wipes `home/`, `cache/`, `state/`, and `data/opencode/snapshot/` before every turn while keeping a real `data/opencode/shell/` directory unscrubbed within one live sandbox lifetime for background-job output retrieval (never carried across sleep/wake/recycle snapshots).
- **Strict allowlist for Antigravity CLI (`agy`)**: for `agy` (`HarnessHomeFilterAgy`), both Zone 1 snapshotting (`SnapshotHarnessHome`, including both the Python and Node in-sandbox walkers) and sandbox rehydration (`InitOrRehydrateHarnessHome`) enforce a strict allowlist that retains **only** regular SQLite conversation files matching `.gemini/antigravity-cli/conversations/<valid-id>.db`, `.db-wal`, and `.db-shm` (plus their real directory ancestors `.gemini`, `.gemini/antigravity-cli`, and `.gemini/antigravity-cli/conversations`). All other paths -- including `.gemini/config/`, `hooks.json`, `agents/`, `worktrees/`, `brain/`, `cache/`, `conversation_summaries.db`, and all symlinks -- are excluded on snapshot and rehydrate and wiped by `BeforeStart` before every turn. If an agent's harness cannot be resolved before snapshotting, Zone 1 fails closed rather than falling back to an unfiltered snapshot.
- **Separate Zone 1 manifest root**: after each turn (and after graceful harness sleep), yoke captures `/tmp/.yoke/home` into its own content-addressed Zone 1 manifest root under `<data_dir>/remote-workspace-objects/harness-homes/<agent-id>/`. All sandbox-supplied SHA-256 digests are strictly validated as 64 lowercase hex characters, blobs are verified via `Lstat` + `O_NOFOLLOW` + bounded streaming reads, and restored modes mask setuid, setgid, and sticky bits. For non-allowlisted harnesses, transient tool caches under `HOME` (`.cache`, `cache`, `.npm`, `.yarn`, `.pnpm-store`, `.bun`, `.cargo`, `.rustup`, `.m2`, `.gradle`, `go`, `node_modules`, `.local/share/uv`, `.local/share/virtualenv`, `.local/pipx`) are excluded so package builds do not exhaust the snapshot byte cap.
- **No workspace bleed**: because the harness home is snapshotted outside the workspace git store, harness session files (`~/.claude` transcripts, OpenCode SQLite `data/opencode/opencode.db`) never appear in `yoke agents diff` or `yoke agents promote`.
- **Safe rehydration across symlinks, read-only modes, and kind changes**: on wake into a fresh sandbox, yoke verifies and rehydrates the agent's Zone 1 harness home snapshot (`claude-code` allowlisted `.jsonl` transcripts only; OpenCode allowlisted `data/opencode/opencode.db{,-wal,-shm}` only) into `/tmp/.yoke/home` before starting the resumed session. For OpenCode, `BeforeStart` additionally scrubs non-allowlisted harness-home entries and `opencode.db` permission grants fail-closed, creates a fresh per-turn random `O_EXCL` `/tmp/.yoke/opencode-cfg-<random>` directory containing only yoke's compiled `opencode.json`, and verifies the harness binary SHA-256 before every turn. Rehydration replaces any conflicting pre-created directory, file, or symlink without following symlink targets, writes directories (`0700`) and files (`0600`) writable first, and applies final file modes and deepest-first directory modes (`0555`, `0400`, etc.) only after all writes complete.
- **Destroy invariant and post-quiesce snapshots**: `snapshot_pending` is persisted before the turn begins. Because a Mode B harness (or background shell jobs spawned during a turn) can write after the turn boundary, idle sleep, retire, rollover, daemon shutdown, and leader-acquire recovery never silently destroy a running Mode B sandbox on a stale turn-boundary snapshot: they quiesce the harness (`Sleep`), then capture and verify a fresh workspace snapshot plus harness-home snapshot before destroying. If no leader fence is held or snapshotting fails, the sandbox is preserved in degraded posture (or retire requires `--discard-unsnapshotted` and records `work_lost` explicitly). Note: on retire, once retirement commits, Zone 1 workspace and harness-home snapshots are cleaned up (promote before retiring if you want to keep changes); and depending on the underlying sandbox driver's signal RPC, detached child processes that escaped the harness process group may outlive harness `Sleep` until the sandbox itself is destroyed.

## Usage accounting and budget enforcement

Usage and cost are parsed from the harness JSON event stream (`stream-json` for `claude-code`; `step_finish` events with exact `cost` and `tokens` for `opencode v2`) and recorded on the agent and ledger for both local and remote Mode B:

- **Between turns**: before starting or waking a turn, yoke checks per-agent `budget_usd` and daemon `daily_budget_usd`. Once reached, subsequent turns fail closed permanently (`budget_blocked`) and are never auto-retried.
- **Mid-turn overrun**: as multi-step frames stream in during a turn, both adapters emit `usage.step` deltas, and yoke interrupts/kills the active turn (`budget.overrun` event) if the agent's budget is exceeded before the next step runs.
- **Untracked cost**: if `opencode run` reports non-zero token usage with zero cost (for example, an unpriced custom model), if a turn is killed mid-step before `step_finish` reports cost, or if a turn spawns subagents (whose model cost is not reported in the parent `opencode run` JSON stream), yoke records `cost_untracked = true` and never estimates cost or silently accounts partial/killed turns as complete `$0` spend.
- **Limitations (honesty note)**:
  - Because the harness talks directly to the model endpoint, a single already-in-flight API request cannot be capped mid-response; enforcement stops any further steps within the turn and prevents subsequent turns.
  - Because Mode B usage and cost are self-reported by the harness over stdio JSON, Mode B budgets are advisory against a hostile agent inside the sandbox. Authoritative cost metering requires metering at the egress gateway.

## Example AgentSpecs for remote Mode B

### Claude Code (API key, default)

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
auth_mode = "api_key"

[execution.workspace_policy]
rw_paths = ["**"]

[payload]
permission_mode = "bypassPermissions"
```

### Claude Code (OAuth via `claude setup-token`)

```toml
api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-claude-oauth"
description = "Remote Mode B Claude Code OAuth worker"

[execution]
harnesses = ["claude-code"]
default_model = "claude-sonnet-4-6"
min_isolation = "I3"
egress = "anthropic-oauth"
harness_version = "2.1.72"
provider_base_url = "https://api.anthropic.com"
auth_mode = "oauth"

[execution.workspace_policy]
rw_paths = ["**"]

[payload]
permission_mode = "bypassPermissions"
```

### Antigravity CLI (`agy`)

```toml
api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-agy"
description = "Remote Mode B Antigravity CLI worker"

[execution]
harnesses = ["agy"]
default_model = "gemini-2.5-pro"
min_isolation = "I3"
egress = "model-gateway"
harness_version = "1.5.31"
provider_base_url = "https://llm-gateway.example.com"

[execution.agy]
gateway_wire_protocol = "openai"
gateway_models = ["gemini-2.5-pro"]

[execution.workspace_policy]
rw_paths = ["**"]
ro_paths = ["docs"]
denied_paths = ["secrets"]

[payload]
permission_mode = "auto"
```

### OpenCode

```toml
api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-opencode"
description = "Remote Mode B OpenCode worker"

[execution]
harnesses = ["opencode"]
default_model = "openai/gpt-5.4"
min_isolation = "I3"
egress = "openai-model"
harness_version = "2.2.6"
provider_base_url = "https://api.openai.com/v1"

[execution.workspace_policy]
rw_paths = ["**"]
ro_paths = ["docs"]
denied_paths = ["secrets"]

[payload]
permission_mode = "bypassPermissions"
```

### Antigravity CLI (`agy`)

```toml
api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "remote-agy"
description = "Remote Mode B Antigravity CLI worker"

[execution]
harnesses = ["agy"]
default_model = "gemini-2.5-pro"
min_isolation = "I3"
egress = "model-gateway"
harness_version = "1.5.31"
provider_base_url = "https://llm-gateway.example.com"

[execution.agy]
gateway_wire_protocol = "openai"
gateway_models = ["gemini-2.5-pro"]

[execution.workspace_policy]
rw_paths = ["**"]
ro_paths = ["docs"]
denied_paths = ["secrets"]

[payload]
permission_mode = "auto"
```
