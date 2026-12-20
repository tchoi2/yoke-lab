# yoke configuration reference

yoke reads settings from four places. Later sources override earlier ones:

1. **Built-in defaults** (listed in the tables below)
2. **Config file**: `~/.config/yoke/config.toml`, or the path in `$YOKE_CONFIG` or `--config`
3. **Environment variables**: provider keys also fall back to `~/.config/yoke/env`, a `0600` `KEY=value` file written by `yoke setup`
4. **Command-line flags**, where one exists

## Paths and transport

| Setting | Config key | Env | Flag | Default |
|---|---|---|---|---|
| Config file | — | `YOKE_CONFIG` | `--config` | `~/.config/yoke/config.toml` |
| Data dir (session DBs, `daemon.db`) | `data_dir` | `YOKE_HOME` | — | `$XDG_DATA_HOME/yoke`, else `~/.local/share/yoke` |
| API unix socket | `socket_path` | `YOKE_SOCKET` | `serve --socket` | `$XDG_RUNTIME_DIR/yoke/api.sock`, else `/tmp/yoke-<uid>/api.sock` |
| View profiles override directory | `view_profiles_dir` | `YOKE_VIEW_PROFILES_DIR` | `view --dir` | `~/.config/yoke/views` (`<configDir>/views`) |
| Web UI + HTTP API listen address | `listen_addr` | — | `serve --listen`, `install --listen` | `0.0.0.0:7070` |
| Remote server for CLI commands | — | `YOKE_SERVER` | `--server URL` (global) | unset, which means use the local socket |
| Named remote servers for `--all-hosts` | `[[remote_servers]]` (`name`, `url`, `token_env`) | token from `$<token_env>`, else `YOKE_AUTH_TOKEN` | — | none |

`YOKE_HOME` and `YOKE_SOCKET` override `data_dir` and `socket_path` even when the config file sets them. `yoke sessions ls` skips headless external sessions by default; pass `--headless` (table or `--format jump`) to include them with status `headless` and a `cc:<host>:<id>` target.

## Web and API security

| Setting | Config key | Env | Default | Notes |
|---|---|---|---|---|
| Auth token | `auth_token` | `YOKE_AUTH_TOKEN`, `YOKE_AUTH_TOKEN_FILE` | unset | Required for CLI `--server` / `YOKE_SERVER` and non-browser TCP API calls via `Authorization: Bearer <token>`. `YOKE_AUTH_TOKEN_FILE` must point to a `0600` regular file. |
| Trusted CIDRs | `trusted_cidrs` | -- | `[]` | Allows clients in these ranges to reach the sign-in page and static assets when `auth_token` is unset. Never bypasses `/v1/*` or data-rendering `/ui/*` authentication. |
| Allowed `Host` headers | `allowed_hosts` | -- | `localhost`, `127.0.0.1`, `::1` | Guards against DNS rebinding. The machine hostname, `<hostname>.lan`, the listen IP and any private or Tailscale IP literal are also accepted. Add a full Tailscale name (`host.tailnet.ts.net`) here to use it. |

### Accessing the Web UI (`yoke web login` / `yoke ui`)

Loopback TCP connections are never implicitly trusted. To sign in from a browser on the same machine without pasting an API token:

```sh
yoke web login          # prints a single-use 60s login URL (alias: yoke ui)
yoke web login --open   # prints and opens the login URL in your default browser
```

`yoke web login` authenticates to the local Unix socket (`api.sock`, mode `0600`, verified by peer UID, refusing agent processes), mints a single-use nonce URL (`http://127.0.0.1:7070/ui/login?nonce=...`), and exchanges it for an `HttpOnly`, `SameSite=Strict` `yoke_ui_session` cookie paired with a per-session `X-Yoke-UI-CSRF` header for mutations. Static assets (`/static/*`) and the zero-data sign-in page on `GET /` remain public; every `/v1/*` route and data-rendering `/ui/*` route requires authentication.

### TCP API authentication (`--server` / `YOKE_SERVER`)

Every `/v1/*` route over TCP (including loopback `127.0.0.1`/`::1` and any `trusted_cidrs`) requires either a valid `Authorization: Bearer <token>` header or a signed-in human Web UI session cookie (plus `X-Yoke-UI-CSRF` on non-GET requests). Sensitive control-plane routes (`GET /v1/approvals`, `POST /v1/approvals/{nonce}`, `GET /v1/schedules`, `POST /v1/schedules`, `DELETE /v1/schedules/{id}`, `POST /v1/providers/keys`, `POST /v1/web/login-nonce`, `POST /v1/sessions/{id}/export`, `POST /v1/sessions/exports/{staging_id}/confirm`, `POST /v1/sessions/import`, `POST /v1/agents/{id}/exec`, `POST /v1/agents/{id}/shell`, `POST /v1/agents/{id}/rewind`, and `POST /v1/agents/{id}/rewind/undo`) strictly require the configured `Authorization: Bearer <auth_token>` over TCP and fail closed if `auth_token` is unset (`GET /v1/agents/{id}/rewind-points` is read-only and does not require strict Bearer).

Local CLI calls without `--server` / `YOKE_SERVER` talk over the private Unix socket (`api.sock`) authenticated by kernel `SO_PEERCRED` (peer UID/PID) without requiring a TCP token.

Configure the client-side token for `--server` / `YOKE_SERVER` calls in any of four ways:

1. **Token file (highest precedence, mode `0600` required):**
   ```sh
   export YOKE_AUTH_TOKEN_FILE="$HOME/.config/yoke/auth_token"
   yoke --server http://127.0.0.1:7070 sessions ls
   ```
2. **Environment variable:**
   ```sh
   export YOKE_AUTH_TOKEN="your-daemon-token"
   yoke --server http://127.0.0.1:7070 agents exec <agent-id> -- uname -a
   ```
3. **Global config file (`~/.config/yoke/config.toml`):**
   ```toml
   auth_token = "your-daemon-token"
   ```
4. **Named remote server (`[[remote_servers]]` in `~/.config/yoke/config.toml`):**
   ```toml
   [[remote_servers]]
   name = "staging"
   url = "https://yoke.example.com"
   token_env = "STAGING_YOKE_TOKEN"   # falls back to YOKE_AUTH_TOKEN if unset
   ```

## Models and providers

| Setting | Config key | Env | Flag | Default |
|---|---|---|---|---|
| Default model | `model` | `YOKE_MODEL` | `--model` | `gemini-4-neon` |
| Default effort | `effort` | — | `--effort` | `high` (`minimal\|low\|medium\|high\|xhigh`) |
| Gemini key | `gemini_api_key` | `GEMINI_API_KEY`, `GOOGLE_API_KEY` | — | unset |
| Gemini base URL | `gemini_base_url` | — | — | `https://generativelanguage.googleapis.com/v1beta` |
| Gemini auth header | `gemini_auth` | — | — | `""` sends `x-goog-api-key`; `"bearer"` sends `Authorization: Bearer` (for gateways that expect a Bearer token) |
| OpenAI key / base | `openai_api_key` / `openai_base_url` | `OPENAI_API_KEY` | — | — / `https://api.openai.com/v1` |
| Anthropic key / base | `anthropic_api_key` / `anthropic_base_url` | `ANTHROPIC_API_KEY` | — | — / `https://api.anthropic.com` |
| Local (OpenAI-compatible) key / base | `local_api_key` / `local_base_url` | `LOCAL_API_KEY` | — | `local-ai-lab` / `http://127.0.0.1:8000/v1` |
| Headless `agy` local OAuth | `agy_use_host_oauth` | `YOKE_AGY_USE_HOST_OAUTH` | — | `false` (when `true`, seeds `~/.gemini/antigravity-cli/antigravity-oauth-token` into local `agy` isolated homes and enables `agy/*` subscription models) |
| Default worker harness | `default_worker_harness` | `YOKE_DEFAULT_WORKER_HARNESS` | — | `""` (`"yoke"` native loop; set `"agy"` to route `session_create` workers to headless `agy` by default) |
| Extra providers | `[[providers]]`: `name`, `kind` (`gemini\|openai\|anthropic`), `base_url`, `api_key` or `api_key_env`, `auth` (`"bearer"` for gemini kinds). A non-empty `api_key_env` name is blocked from every harness launch, jailed or not, so a standard name such as `ANTHROPIC_API_KEY` is also stripped from unjailed harnesses (see [security.md](security.md)) | - | - | none |
| Extra models | `[[models]]`: `id`, `provider`, `label`, `context_window`, `default_max_output`, `efforts`, `default_effort` | — | — | built-in list (`yoke models`) |

### Example: Gemini through a gateway

```toml
model = "gemini-4-neon"
gemini_base_url = "https://llm-gateway.example.com/gemini/v1beta"
gemini_auth = "bearer"          # if the gateway expects Authorization: Bearer
```

Then export `GEMINI_API_KEY` with the gateway's key. For the dev server, set `YOKE_DEV_GEMINI_BASE_URL` and `YOKE_DEV_GEMINI_AUTH` instead and `just up` writes this config.

### Example: local jailed `agy` through a model gateway

In the local `I2` jail, `agy` never holds the gateway key: it sees only `AGY_LLM_GATEWAY_API_KEY=yoke-placeholder` and the egress broker's in-jail URL, and the broker swaps in the real key (see [security.md](security.md)). The key comes from the `[[providers]]` entry whose `base_url` matches the spec's `execution.provider_base_url` (scheme, host and path; host case, default port and a trailing slash are ignored) and whose `kind` matches the wire protocol: `kind = "openai"` for `gateway_wire_protocol = "openai"` (the default), `kind = "gemini"` for `"genai"`.

```toml
# config.toml
[[providers]]
name        = "team-gateway"
kind        = "openai"
base_url    = "https://llm-gateway.example.com/openai/v1"
api_key_env = "TEAM_GATEWAY_KEY"   # read from the daemon env per launch; never reaches the jail
```

```toml
# agent spec
[execution]
harnesses         = ["agy"]
min_isolation     = "I2"
default_model     = "gemini-2.5-pro"
provider_base_url = "https://llm-gateway.example.com/openai/v1"

[execution.agy]
gateway_wire_protocol = "openai"            # or "genai" (needs a kind = "gemini" entry)
gateway_models        = ["gemini-2.5-pro"]  # optional; the default model is always included
```

Without a `provider_base_url`, the daemon's `AGY_LLM_GATEWAY_URL` / `AGY_LLM_GATEWAY_WIRE_PROTOCOL` are used the same way. Top-level `openai_api_key` / `gemini_api_key` are never sent to a gateway upstream, and `AGY_LLM_GATEWAY_API_KEY` is no longer forwarded into the jail: a jailed launch that still finds a real (non-placeholder) `AGY_LLM_GATEWAY_API_KEY` in the daemon env or `Policy.Env` and no matching `[[providers]]` key fails closed with an error naming the entry to add. A matching entry whose key is empty (for example an unset `api_key_env`) also fails closed and never falls back to another key. Move the key into `[[providers]]` as above. Remote Mode B `agy` is unaffected (see [remote-mode-b.md](remote-mode-b.md)).

## Prompt, compaction and lifecycle

| Config key | Flag | Default | Meaning |
|---|---|---|---|
| `reload_prompt` | `--reload-prompt` | `true` | Re-read the memory file before each run |
| `memory_file` | `--memory-file` | `MEMORY.md` | Workspace-relative memory file(s), comma-separated (absolute paths, `..`, and escaping symlinks are ignored with a warning) |
| `compact_mode` | — | `harness` | `harness` or `native` |
| `compact_percent` | `--compact-percent` | `90` | Auto-compact at this % of the context window |
| `compact_tokens` | `--compact-tokens` | `900000` | Token ceiling for auto-compaction (the Chief of Staff bot uses 500k) |
| `subagent_compact_tokens` | — | `900000` | Same, for in-session subagents |
| `archive_after` | `serve --archive-after` | `720h` | Auto-archive idle, settled, unpinned sessions; `0` disables |

## Admission control and budgets

| Config key | Env | Default | Meaning |
|---|---|---|---|
| `model_limit` | — | `8` | Concurrent model calls across the daemon |
| `api_model_share` | — | `5` | Portion of `model_limit` available to API-created sessions (kept below `model_limit`) |
| `tool_limit` | — | `16` | Concurrent tool executions |
| `per_session_concurrency` | — | `4` | Concurrent runs per session |
| `api_create_limit` | — | `20` | Sessions created per hour through the API |
| `api_message_limit` | — | `60` | Messages per hour through the API |
| `daily_budget_usd` | `YOKE_DAILY_BUDGET_USD` | `0` | Daily spend cap; `0` means unlimited |
| `allow_untracked_cost` | `YOKE_ALLOW_UNTRACKED_COST` | `false` | Allow models with unknown pricing to run when any budget applies (`daily_budget_usd > 0` or agent/ancestor `budget_usd > 0`); logs a warning per turn when enabled |

### Model pricing categories and budget enforcement

yoke classifies model spend into three categories:

1. **Tracked** (known per-token rates or free local GPU): counted normally against `daily_budget_usd` and per-agent/ancestor `budget_usd`.
2. **Capacity-billed** (explicitly declared by a provider's `models_url` via `costTracked: false` or `billing: "capacity"`): counts as an explicit `$0` against budgets (permitted even when budgets are configured) and displays as `capacity-billed ($0)` in `yoke status` and `yoke agents inspect`.
3. **Untracked** (unknown model name with no pricing table entry and no capacity declaration):
   - When **any budget applies** (`daily_budget_usd > 0` or the agent or any ancestor has `budget_usd > 0`), spawn and turns **fail closed** unless `allow_untracked_cost = true` is explicitly configured (which permits execution with a per-turn warning).
   - When **no budget applies**, execution is permitted at `$0` and visibly labeled `untracked (<model>)` in `yoke status` and `yoke agents inspect`.

### Per-session limits (`yoke sessions create`)

These are set per session, not globally: `--depth` (subagent nesting, default 3), `--agents` (concurrent agents, 4), `--leaf` (concurrent OS tool calls, 8), `--max-rounds` (1024), `--timeout` (provider seconds, 600), `--max-output` (65536).

## Wake queue concurrency (`[orchestrator]`)

The orchestrator admits agent wakes and cold boots through a wake queue that caps concurrently active agents and rate-limits cold boots with a token bucket. All keys are optional; `0` or unset selects the default.

| Config key | Default | Range | Meaning |
|---|---|---|---|
| `max_active` | `8` | `1..256` | Maximum agents awake or booting at once. Wakes beyond this wait in waves |
| `cold_boots_per_sec` | `4` | `(0, 1000]` | Sustained cold-boot admission rate |
| `cold_boot_burst` | `max(6, max_active)` | `1..1024` | Cold-boot token bucket size. Scales with `max_active` so a raised cap is not re-serialized by the bucket |

Negative or out-of-range values fail daemon startup with an `invalid orchestrator config` error. Raise `max_active` when many remote sandboxes cold-boot together: with the default `8`, a burst of 25 wakes is admitted in four waves, so later agents wait for earlier boots to finish.

```toml
[orchestrator]
max_active = 25
```

## Remote sandbox drivers (`[sandbox]`)

yoke can run Mode A (`yoke-native`) and Mode B (`claude-code`) managed agents inside remote `I3`/`I4` sandboxes by speaking the `yoke.sandbox.driver/v1` protocol to any configured out-of-process driver binary. See [docs/remote-mode-b.md](remote-mode-b.md) for Mode B transport, egress profile, harness home isolation, and budget details.

At daemon startup (`yoke serve`), yoke validates `[sandbox]` and statically checks that each configured driver `bin` exists and is executable without opening network connections. Drivers start in state `"unconnected"` in `GET /v1/status` (`yoke status`) and connect lazily on the first remote spawn.

### `[sandbox]` settings

| Config key | Default | Meaning |
|---|---|---|
| `require` | `auto` | Local I2 `bwrap` jail policy: `auto`, `bwrap`, or `none` (see [Local I2 jail (`require`)](#local-i2-jail-require)); any other value fails daemon startup |
| `default_driver` | unset | Default `[[sandbox.drivers]]` name used when spawning a remote (`--remote` or `I3`/`I4`) agent without `--driver` |
| `default_spec` | unset | Default agent spec reference used when spawning a remote agent with `--remote` and no explicit `--spec` |
| `idle_timeout` | `15m` | Duration before an idle remote agent snapshots and sleeps (`0`, `off`, or `disabled` disables idle sleep) |

### `[[sandbox.drivers]]` settings

| Config key | Default | Meaning |
|---|---|---|
| `name` | required | Unique driver identifier referenced by `default_driver` and `--driver` |
| `bin` | required | Path or `PATH` name of the `yoke.sandbox.driver/v1` executable |
| `args` | `[]` | Command-line arguments passed to the driver subprocess |
| `dir` | unset | Working directory for the driver subprocess |
| `env` | `{}` | Explicit `KEY = "value"` environment variables passed strictly to the driver subprocess (never into sandboxes); takes precedence over `env_from` |
| `env_from` | `[]` | Allowlist of host environment variable names (or entries in `~/.config/yoke/env`) forwarded strictly to the driver subprocess (control-plane authority variables such as `YOKE_AUTH_TOKEN` and `YOKE_SOCKET` are always stripped) |
| `min_isolation` | `"I3"` | Minimum isolation level required from the driver (`"I3"` or `"I4"`) |
| `require_attestation_source` | `""` | Optional attestation source requirement (`""`, `"driver_probe"`, or `"control_plane"`) |
| `allow_delegated_egress_credentials` | `false` | Opt in to drivers advertising `egress_credential_injection` (requires a non-empty `egress_profile` so credentials stay in the egress gateway rather than inside the sandbox) |
| `allow_unenforced_denied_paths` | `false` | Opt in to spawning agents with non-empty `denied_paths` on drivers that advertise `path_policy = "none"` (see below) |
| `allow_loopback_replay` | `false` | Opt in to running remote Mode B without an `egress_profile` strictly when `execution.provider_base_url` is an in-sandbox loopback HTTP URL (`http://127.0.0.1:<port>`) for credential-free replay testing |
| `remote_claude_binary` | `"claude"` | Binary name or path checked first inside remote sandboxes for Mode B `claude-code` |
| `default_claude_version` | unset | Optional default exact pinned semver for `@anthropic-ai/claude-code` when a spec omits `execution.harness_version` |
| `remote_opencode_binary` | `"opencode"` | Binary name or path checked first inside remote sandboxes for Mode B `opencode` |
| `default_opencode_version` | unset | Optional default exact pinned semver for `@opencode/cli` (installed via the platform-specific `@opencode/cli-linux-<arch>` package with `--ignore-scripts`) when a spec omits `execution.harness_version` |
| `remote_agy_binary` | `"agy"` | Binary name or path checked first inside remote sandboxes for Mode B `agy` |
| `default_agy_version` | unset | Optional default exact pinned semver for `agy` (must be one of yoke's supported versions, `1.5.31`, `1.5.32` or `1.6.1`; any other value is rejected when the agent launches) when a spec omits `execution.harness_version` |
| `agy_install_url` | unset | Optional `http(s)` tarball URL for pinned SHA-512-verified `agy` fallback installation inside glibc Linux sandboxes (must be paired with `agy_install_sha512`) |
| `agy_install_sha512` | unset | Optional 128-hex SHA-512 digest verified before extracting `agy_install_url` (must be paired with `agy_install_url`) |
| `agy_gateway_url` | unset | Optional default `http(s)` LLM gateway base URL for remote Mode B `agy` when a spec omits `execution.provider_base_url` |
| `agy_gateway_wire_protocol` | `"openai"` | Default gateway wire protocol for remote Mode B `agy` (`"openai"` or `"genai"`) when a spec omits `execution.agy.gateway_wire_protocol` |
| `agy_gateway_models` | `[]` | Default model IDs passed in `AGY_LLM_GATEWAY_MODELS` for remote Mode B `agy` when a spec omits `execution.agy.gateway_models` |
| `egress_profile` | unset | Default named egress profile passed on sandbox creation when neither the spawn request nor the agent spec specifies one; requires `named_egress_profiles`, fails closed if unknown, persists across wake/rehydrate/auto-retry, and is verified on daemon-crash reattach (mismatch marks the environment `degraded`; profile edits while sleeping apply on next create) |
| `keepalive_interval` | driver default | Interval for driver keepalive pings (Go duration string, e.g. `"30s"`) |
| `keepalive_timeout` | driver default | Timeout for each keepalive ping (Go duration string, e.g. `"10s"`) |
| `max_missed_keepalives` | driver default | Consecutive missed keepalives before marking the driver lost (`>= 0`) |
| `poll_interval` | driver default | Background sandbox status poll interval (Go duration string, e.g. `"15s"`) |
| `status_timeout` | driver default | Timeout for each sandbox status poll (Go duration string, e.g. `"10s"`) |
| `reject_secret_env` | `false` | Fail closed if a sandbox exec environment contains secret-like variable names |
| `sleep_tiers` | `[]` (use `[sandbox.sleep].tiers`) | Optional per-driver narrowing of `[sandbox.sleep].tiers`; every entry must also be in the global list, so this can only turn a tier off for one driver, never on |

### Sleep tiers (`[sandbox.sleep]`)

Sleep tiers are **disabled by default**. With `tiers = []` (or no `[sandbox.sleep]` table) an idle remote agent sleeps exactly as before: snapshot to the Zone 1 store, then destroy the sandbox (or the driver's plain suspend when it supports one), and the next turn rehydrates from the verified snapshot, re-runs the setup script and receives the full wake notice. No sleep column is written and no sleep field is sent to the driver.

| Config key | Default | Meaning |
|---|---|---|
| `tiers` | `[]` | Sleep tiers an idle remote sandbox is suspended into instead of being destroyed, highest first: `["hot"]`, `["cold"]` or `["hot", "cold"]`. `"hot"` keeps memory, processes and file system (processes resume where they stopped); `"cold"` keeps the file system and stops every process. `"warm"`, unknown names, duplicates, entries with surrounding spaces and a `cold`-before-`hot` order are rejected at startup |
| `resume_timeout` | none | Bound on each tiered resume (Go duration, positive). Required whenever `tiers` is non-empty; a resume that does not answer in time takes the rehydrate fallback |
| `allow_fsck_recovery` | `true` (when unset) | Allow a single opt-in unclean-shutdown repair retry (`allow_fsck_recovery = true` on `sandbox.resume`) when a driver returns `STATE_UNCLEAN` and advertises `fsck_recovery`. After a successful repair the workspace is overwritten from `suspended_snapshot_id`, the harness-home allowlist is re-applied, the setup script re-runs, and a recovery notice is delivered. Set `false` to skip repair and take `rehydrate_fallback` immediately without modifying the suspended filesystem |
| `cold_after` | none | Ladder timer: how long a sandbox stays `hot` before the controller demotes it to `cold` (Go duration, positive). Required when `tiers = ["hot", "cold"]`, rejected otherwise. A per-agent `execution.sleep.cold_after` overrides it for that agent; built-in presets' `execution.lifecycle.sleep_to_hibernate` (`"24h"`) does not override `cold_after`. The effective `cold_after` is logged per agent |
| `warm_after` | none | Reserved. `warm` is not available, so any value is rejected at startup |
| `hot_max_bytes_per_node` | none | Byte cap (for example `"32GiB"`) on held `hot` memory per `placement_key`. Enforced only when the driver reports both held cost and placement; otherwise only `hot_max_per_node` applies. Requires `hot` in `tiers` |
| `hot_max_per_node` | none | Count cap on `hot` sandboxes per `placement_key` (or per driver when the driver reports no placement). `hot` in `tiers` needs at least one of the two caps or startup fails |
| `advert_max_age` | none | Maximum age of a driver's placement advertisement (Go duration, positive). It is parsed, validated and carried to the orchestrator; nothing consumes it yet. Requires `tiers` |
| `demote_timeout` | none | Bound on one yoke-initiated demotion request (Go duration, positive). Required when `tiers = ["hot", "cold"]`, rejected otherwise. Also sizes the `in_progress` marker lease (`demote_timeout + grace`); after a timeout or crash, yoke polls `sandbox.status` to adopt any committed lower tier through the generation fence or clear the stale marker so the old generation stays expected on wake |

A tier is used only when it is configured here, not narrowed away by the driver's `sleep_tiers`, and advertised by the driver's handshake (`hot` additionally needs the driver to advertise `clock_resync`). When sleep is enabled but no tier is usable for a driver, that driver gets today's destroy path, never an unfenced suspend.

Every tiered suspend records a filesystem generation in the Zone 1 store. Every wake consumes that generation exactly once, under the leader fence, before the resume request is sent. The resume is accepted only when the driver answers with the same generation and a tier that was advertised, and every resume (tiered or non-tiered) runs an egress-profile readback before any turn starts, failing closed on mismatch. A clean `hot` wake skips the setup script and the wake notice. A clean `cold` wake skips the setup script and sends a short notice that processes were stopped. On `STATE_UNCLEAN`, when `allow_fsck_recovery` is enabled (default `true`) and the driver advertises `fsck_recovery`, Zone 1 authorizes at most one repair retry via a fenced `consumed -> recovering` transition on the same generation row, overwrites the workspace from `suspended_snapshot_id`, re-applies the harness-home allowlist, re-runs the setup script, and delivers a recovery notice; opting out (`allow_fsck_recovery = false`), a driver without `fsck_recovery`, or any repair/overwrite failure takes `rehydrate_fallback`. Any other answer (state lost or corrupt, an empty or different generation, a tier that was not advertised, a timeout, or a sandbox that is no longer suspended) also takes `rehydrate_fallback`, which destroys the sandbox, rehydrates from the verified snapshot, runs the setup script and sends the full wake notice. If the destroy fails, the environment is marked `reap_pending` and the turn fails instead of running next to the old sandbox. A `hot` sandbox also holds the agent's session lease while it sleeps, so no PTY open or second writer can race the wake. The leader renews that lease on every reconcile.

#### Ladder, hot cap and demotion

With `tiers = ["hot", "cold"]` an idle agent suspends into `hot` and the controller moves it to `cold` once `cold_after` has passed (the existing idle timeout is the first step). A spec can narrow this per agent with `execution.lifecycle.min_sleep_tier` and `max_sleep_tier` (`"hot"` or `"cold"`; the minimum may not rank above the maximum), and override the timer with `execution.sleep.cold_after`. `max_sleep_tier = "cold"` skips `hot`; `min_sleep_tier = "hot"` keeps the agent out of `cold`, so the cap demotes it last. Yoke-initiated demotion requires the driver to advertise both `demote_without_resume` and `demotion_fence` in `capabilities.sleep_tiers`; without both nothing is demoted and the sandbox stays in its entry tier.

The `hot` caps are per `placement_key` (or per driver when the driver reports no placement). Admission never blocks the reconcile loop on a cold upload: a sandbox that alone fits the cap enters `hot` optimistically, and the post-suspend cap pass (and each reconcile tick) asynchronously demotes the least recently suspended `hot` sandboxes on that key to `cold` until usage is back under the cap. If the driver refuses a `hot` suspend with `-32006` (limit exceeded), yoke starts an asynchronous demotion of one LRU peer on the same key and falls straight back to `cold` for the new suspend.

A demotion is never instant. It first records a leased `in_progress` marker (`demote_timeout + grace`); the tier and generation stay as they were until the driver confirms, and the sandbox still counts against the `hot` cap at its old tier. Yoke sends `expected_filesystem_generation_id` on every demotion `sandbox.suspend` (gated on `demotion_fence`) so a wake that resumes the sandbox first causes a late demotion to be refused with `STATE_LOST` rather than freezing a running sandbox; as belt and braces, a superseded demotion also polls `sandbox.status` and routes any suspended-but-recorded-running environment to recovery. On commit the new generation is recorded and the old one is marked superseded. On timeout, crash, lost lock or a provider `in_progress` without commit, expired markers are reclaimed via `sandbox.status` on leader acquire (skipping agents with a live run), on each tick and before starting a new demotion (adopting any committed lower tier through the generation fence, refreshing the marker stamped with yoke's time whenever the driver still reports `in_progress` for the same generation, or clearing the marker). Both yoke-initiated and driver-initiated demotions (a `sandbox.state` notification with a reason such as `memory_pressure` or `node_drain`) go through the same generation fence: a notification that names a consumed, superseded, retired or unknown generation is ignored and never becomes active. Retiring an agent cancels and waits (up to 5 s, logging a warning if the wait times out) for its demotion work before reaping the sandbox; drivers must serialize `sandbox.destroy` behind any in-flight demotion. Each demotion emits a `remote.sleep_demotion` event with status `started`, `committed`, `superseded`, `failed`, `timed_out` or `ignored`, and a reason.

```toml
[sandbox.sleep]
tiers = ["hot", "cold"]
resume_timeout = "60s"
allow_fsck_recovery = true
cold_after = "30m"
demote_timeout = "5m"
hot_max_per_node = 8
hot_max_bytes_per_node = "32GiB"
```

### Local I2 jail (`require`)

The daemon-level key is `require` in the top-level `[sandbox]` table of `config.toml` (there is no `[execution.sandbox]` table; the per-agent spec `execution` block does not control daemon startup isolation).

| Value | Behaviour |
|---|---|
| `auto` (default) | Enforce the I2 `bwrap` jail when the host supports it. Fall back to advisory I1 only when the startup probe hits a **permanent** cause (`bwrap` missing, user namespaces denied by EPERM/AppArmor/`max_user_namespaces=0`, Landlock ABI too low, no cgroup v2, systemd tools missing or user manager offline). Any other failure (timeout, `EAGAIN`, `ENOSPC` from an exhausted limit, `ENOMEM`, fork failure, unknown error) never falls back: the jail stays the active provider, unverified, and jailed launches are refused fail-closed while a background re-probe retries |
| `bwrap` | Never fall back to I1. Even a deterministic failure leaves the jail unavailable: jailed launches are refused with a clear error and the host is re-probed in the background (5 minute cap), so fixing the host recovers without a restart |
| `none` | Explicit advisory I1: no probe, no jail enforcement, logged at startup |

Each subprocess prerequisite check (`bwrap --version`, user-namespace smoke test, `systemctl --user`, `systemd-run --user --scope`) has its own 15 s budget and one retry on timeout; the startup probe as a whole is bounded at 45 s and anything unfinished is reported transient and re-probed in the background (2 s backoff doubling to 60 s). `yoke status` prints the live state, for example `Sandbox: I2 unverified (fail-closed) (require=auto)` followed by the last probe (timestamp, outcome, missing checks). `GET /v1/status` exposes the same data as `sandbox_isolation`.

```toml
[sandbox]
require = "bwrap"
```

### Example: Remote sandbox driver

```toml
[sandbox]
default_driver = "remote-gvisor"
default_spec = "worker"
idle_timeout = "15m"

[[sandbox.drivers]]
name = "remote-gvisor"
bin = "/usr/local/bin/my-sandbox-driver"
args = ["--profile", "standard"]
min_isolation = "I3"
egress_profile = "restricted"
env_from = ["SANDBOX_API_TOKEN"]
allow_unenforced_denied_paths = false
keepalive_interval = "30s"
keepalive_timeout = "10s"
max_missed_keepalives = 3
poll_interval = "15s"
status_timeout = "10s"
```

### Remote Mode A constraints and security boundaries (v1)

- **Git repository required:** Remote placement requires `work_dir` to be a git repository in v1. Spawning a remote agent against a non-git directory fails closed.
- **Turn-boundary snapshots and non-git state:** After every completed turn, yoke captures a verified Zone 1 snapshot of the workspace. State outside the git workspace -- including installed OS, Python, or Node packages, background processes, and files under `/tmp` or outside the workspace root -- does NOT survive idle sleep, sandbox TTL expiry, crash recovery, or daemon restart. Only git history/branches and workspace files are preserved across rehydration.
- **Prompt and persona trust split (Zone 1 vs Zone 2):** In v1 remote Mode A, yoke intentionally drops repository skills and repository `.yoke/SYSTEM.md` persona by design so untrusted repository code cannot alter host-trusted agent instructions. Project `AGENTS.md` may be read from the remote workspace, while `MEMORY.md` and user-global instructions stay strictly host-side in Zone 1 and are never read from the sandbox.
- **Unenforced `denied_paths` opt-in (`allow_unenforced_denied_paths`):** When a driver advertises `path_policy = "none"`, remote `bash` commands bypass `denied_paths` and `ro_paths` inside the sandbox. Spawn and wake therefore fail closed whenever the compiled agent policy has non-empty `denied_paths`, unless `allow_unenforced_denied_paths = true` is explicitly set on that `[[sandbox.drivers]]` entry. Even with the opt-in enabled, Zone 1's Layer 4 pre-promote diff gate remains authoritative and rejects unauthorized writes on `yoke agents promote` (`POST /v1/agents/{id}/promote`).
- **Diff and promote workflow:** Inspect remote changes read-only with `yoke agents diff <agent-id>` (`GET /v1/agents/{id}/diff`) and promote the latest verified Zone 1 snapshot into a host git branch with `yoke agents promote <agent-id> --ref <branch>` (`POST /v1/agents/{id}/promote`).
- **Operator escape hatch (`shell`, `exec`, and TUI `!<cmd>`):**
  - `yoke agents shell <exact-target> [--cols N] [--rows N] [--shell /bin/sh] [--cwd DIR] [--lease-ttl 30s]` opens an interactive PTY through the daemon (`POST /v1/agents/{id}/shell` with `Upgrade: yoke-pty/v1`). Interactive PTY output passes raw terminal bytes through by design so full-screen editors and prompts work natively.
  - `yoke agents exec <exact-target> [--raw] [--timeout 10m] [--cwd DIR] [--max-output N] [--json] -- <cmd...>` runs a bounded one-shot command through the daemon (`POST /v1/agents/{id}/exec`). A single command argument runs via `/bin/sh -c`; multiple arguments run directly as `argv`. Output is sanitized through terminal escape/bidi escaping by default; pass `--raw` to opt out or `--json` for raw JSON-escaped strings.
  - In `yoke attach <target>` (both split TUI and `--inline` mode), `!<cmd>` runs a separate daemon `exec` call with sanitized output and never steers or interrupts an active turn; pressing `Ctrl-C` while `!<cmd>` is running cancels only the `!<cmd>` exec without interrupting an active agent turn.
  - All `shell` and `exec` paths are strictly daemon-only, require an exact agent ID or exact name (no prefixes), refuse held/retired/`launch_failed` and local agents, require a valid Bearer `auth_token` over TCP (including loopback and trusted CIDRs; Unix socket calls derive audit actors from `SO_PEERCRED`), never forward host environment variables into the sandbox, hold a daemon-owned TTL keep-awake lease while open, capture a verified Zone 1 snapshot BEFORE releasing the lease (on normal close, client disconnect, lease expiry, or 30m idle close), apply bounded backpressure on PTY output (closing explicitly with `reason=slow_client` rather than silently dropping bytes), enforce bounds (default 2 concurrent shells per agent, 10m exec timeout, 256 KiB default output cap with per-stream truncation marker, `1..500` cols x `1..200` rows resize validation), and record scrubbed `shell.open`, `shell.close`, and `exec` audit events without ever storing PTY keystrokes or command output.

## Dev server (`just`)

`just up` runs an isolated server from source with all of its state in `./.dev/`. These variables tune it:

| Env | Default | Meaning |
|---|---|---|
| `YOKE_DEV_PORT` | `47171` | Port |
| `YOKE_DEV_LISTEN` | `127.0.0.1:$YOKE_DEV_PORT` | Listen address; use `0.0.0.0:47171` to expose it |
| `YOKE_DEV_TOKEN` | `devtok` | Auth token for the dev server |
| `GEMINI_API_KEY` | — | Model key passed to the dev server |
| `YOKE_DEV_GEMINI_BASE_URL` | — | If set when `.dev/config.toml` is first written, routes Gemini through this base URL |
| `YOKE_DEV_GEMINI_AUTH` | — | Set to `bearer` if that gateway expects `Authorization: Bearer` |
