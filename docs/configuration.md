# tawl configuration reference

tawl reads settings from four places. Later sources override earlier ones:

1. **Built-in defaults** (listed in the tables below)
2. **Config file**: `~/.config/tawl/config.toml`, or the path in `$TAWL_CONFIG` or `--config`
3. **Environment variables**: provider keys also fall back to `~/.config/tawl/env`, a `0600` `KEY=value` file written by `tawl setup`
4. **Command-line flags**, where one exists

## Paths and transport

| Setting | Config key | Env | Flag | Default |
|---|---|---|---|---|
| Config file | — | `TAWL_CONFIG` | `--config` | `~/.config/tawl/config.toml` |
| Data dir (session DBs, `daemon.db`) | `data_dir` | `TAWL_HOME` | — | `$XDG_DATA_HOME/tawl`, else `~/.local/share/tawl` |
| API unix socket | `socket_path` | `TAWL_SOCKET` | `serve --socket` | `$XDG_RUNTIME_DIR/tawl/api.sock`, else `/tmp/tawl-<uid>/api.sock` |
| View profiles override directory | `view_profiles_dir` | `TAWL_VIEW_PROFILES_DIR` | `view --dir` | `~/.config/tawl/views` (`<configDir>/views`) |
| Web UI + HTTP API listen address | `listen_addr` | — | `serve --listen`, `install --listen` | `0.0.0.0:7070` |
| Remote server for CLI commands | — | `TAWL_SERVER` | `--server URL` (global) | unset, which means use the local socket |
| Named remote servers for `--all-hosts` | `[[remote_servers]]` (`name`, `url`, `token_env`) | token from `$<token_env>`, else `TAWL_AUTH_TOKEN` | — | none |

`TAWL_HOME` and `TAWL_SOCKET` override `data_dir` and `socket_path` even when the config file sets them. `tawl sessions ls` skips headless external sessions by default; pass `--headless` (table or `--format jump`) to include them with status `headless` and a `cc:<host>:<id>` target.

## Web and API security

| Setting | Config key | Env | Default | Notes |
|---|---|---|---|---|
| Auth token | `auth_token` | `TAWL_AUTH_TOKEN` | unset | Accepted as `Authorization: Bearer`, the `tawl_auth` cookie, or `?token=`. Remote CLI clients send it as Bearer. |
| Trusted CIDRs | `trusted_cidrs` | — | `[]` | Clients in these ranges skip the token. Loopback is always trusted. LAN and Tailscale ranges are not trusted implicitly. |
| Allowed `Host` headers | `allowed_hosts` | — | `localhost`, `127.0.0.1`, `::1` | Guards against DNS rebinding. The machine hostname, `<hostname>.lan`, the listen IP and any private or Tailscale IP literal are also accepted. Add a full Tailscale name (`host.tailnet.ts.net`) here to use it. |

## Models and providers

| Setting | Config key | Env | Flag | Default |
|---|---|---|---|---|
| Default model | `model` | `TAWL_MODEL` | `--model` | `gemini-4-neon` |
| Default effort | `effort` | — | `--effort` | `high` (`minimal\|low\|medium\|high\|xhigh`) |
| Gemini key | `gemini_api_key` | `GEMINI_API_KEY`, `GOOGLE_API_KEY` | — | unset |
| Gemini base URL | `gemini_base_url` | — | — | `https://generativelanguage.googleapis.com/v1beta` |
| Gemini auth header | `gemini_auth` | — | — | `""` sends `x-goog-api-key`; `"bearer"` sends `Authorization: Bearer` (for gateways that expect a Bearer token) |
| OpenAI key / base | `openai_api_key` / `openai_base_url` | `OPENAI_API_KEY` | — | — / `https://api.openai.com/v1` |
| Anthropic key / base | `anthropic_api_key` / `anthropic_base_url` | `ANTHROPIC_API_KEY` | — | — / `https://api.anthropic.com` |
| Local (OpenAI-compatible) key / base | `local_api_key` / `local_base_url` | `LOCAL_API_KEY` | — | `local-ai-lab` / `http://127.0.0.1:8000/v1` |
| Extra providers | `[[providers]]`: `name`, `kind` (`gemini\|openai\|anthropic`), `base_url`, `api_key` or `api_key_env`, `auth` (`"bearer"` for gemini kinds) | — | — | none |
| Extra models | `[[models]]`: `id`, `provider`, `label`, `context_window`, `default_max_output`, `efforts`, `default_effort` | — | — | built-in list (`tawl models`) |

### Example: Gemini through a gateway

```toml
model = "gemini-4-neon"
gemini_base_url = "https://llm-gateway.example.com/gemini/v1beta"
gemini_auth = "bearer"          # if the gateway expects Authorization: Bearer
```

Then export `GEMINI_API_KEY` with the gateway's key. For the dev server, set `TAWL_DEV_GEMINI_BASE_URL` and `TAWL_DEV_GEMINI_AUTH` instead and `just up` writes this config.

## Prompt, compaction and lifecycle

| Config key | Flag | Default | Meaning |
|---|---|---|---|
| `reload_prompt` | `--reload-prompt` | `true` | Re-read the memory file before each run |
| `memory_file` | `--memory-file` | `MEMORY.md` | External memory file |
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
| `daily_budget_usd` | `TAWL_DAILY_BUDGET_USD` | `0` | Daily spend cap; `0` means unlimited |

### Per-session limits (`tawl sessions create`)

These are set per session, not globally: `--depth` (subagent nesting, default 3), `--agents` (concurrent agents, 4), `--leaf` (concurrent OS tool calls, 8), `--max-rounds` (1024), `--timeout` (provider seconds, 600), `--max-output` (65536).

## Dev server (`just`)

`just up` runs an isolated server from source with all of its state in `./.dev/`. These variables tune it:

| Env | Default | Meaning |
|---|---|---|
| `TAWL_DEV_PORT` | `47171` | Port |
| `TAWL_DEV_LISTEN` | `127.0.0.1:$TAWL_DEV_PORT` | Listen address; use `0.0.0.0:47171` to expose it |
| `TAWL_DEV_TOKEN` | `devtok` | Auth token for the dev server |
| `GEMINI_API_KEY` | — | Model key passed to the dev server |
| `TAWL_DEV_GEMINI_BASE_URL` | — | If set when `.dev/config.toml` is first written, routes Gemini through this base URL |
| `TAWL_DEV_GEMINI_AUTH` | — | Set to `bearer` if that gateway expects `Authorization: Bearer` |
