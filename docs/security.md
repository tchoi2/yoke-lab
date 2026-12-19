# Security and Ownership Model

This document describes the current principal, ownership, authorization, and
isolation model implemented by `yoke`.

## Principals

Every HTTP API request and internal session tool call runs under a
server-derived `Principal` (`internal/authz`):

- `local:uid=<N>` -- A local human user, derived from `SO_PEERCRED` on the
  Unix domain socket (`api.sock`, mode `0600`) or mapped to the daemon's own
  local UID for authenticated single-user TCP / loopback requests.
- `agent:<id>` (acting for `<owner_principal>`) -- An agent process detected
  on every route via:
  1. `SO_PEERCRED` PID and `/proc/<pid>` ancestry against the daemon's live
     agent process table (`internal/agentproc`).
  2. `X-Yoke-Agent-Token` (or `/proc/<pid>/environ` `YOKE_AGENT_TOKEN`)
     matched against daemon-minted per-agent tokens.
  3. `X-Yoke-Agent-Process` or `/proc/<pid>/environ` marker variables without
     a verified token -- these always yield an unresolved `agent:` principal
     with empty owner (`YOKE_AGENT_ID` from process environ is never trusted).
  The daemon resolves `<owner_principal>` from the persisted agent or session
  record in `daemon.db`. An unresolved `agent:` principal has an empty owner
  and fails closed on all private objects. Note that over TCP, agent detection
  relies on headers or tokens the caller chooses to send (`X-Yoke-Agent-Token`,
  `X-Yoke-Agent-Process`, or an agent token in `Authorization: Bearer`),
  whereas local Unix domain socket connections additionally verify OS peer
  credentials (`SO_PEERCRED` on Linux; `LOCAL_PEERCRED`/`LOCAL_PEERPID` on
  macOS) and process ancestry. On Unix sockets, "not an agent" is a positive
  finding: if the peer process has already exited (e.g. fd handoff), any
  ancestry hop is unreadable before PID 1, or the peer's `/proc/<pid>/stat`
  start time changes (PID reuse), the daemon fails closed to an unresolved
  `agent:` principal (`peer_unresolvable`) which is refused on all sensitive
  routes and private objects.
- `system` -- Internal daemon components (scheduler, reconciler, lifecycle
  workers). `system` acts for the target object's owner.

## Ownership and Visibility

Durable state tables in `daemon.db` and `session.db` record explicit ownership:

- `agents`, `sessions_index`: `owner_principal`, `visibility` (default
  `'private'`; allowed values: `'private'`, `'shared_ro'`, `'shared'`).
- `workspaces`, `environments`, `schedules`, `approvals`: `owner_principal`
  (`environments` also records `remote_principal` for remote sandbox bindings).
- `session_meta` (in each `session.db`): `owner_principal`, `origin`.
- Audit and message tables persist server-derived actor identity:
  - `inbox.sender_principal`
  - `tasks.requester_principal`
  - `approvals.approver_principal`
  - `agent_events.actor_principal`
  - `usage_ledger.principal`

Body-supplied `sender_id` and `requester_id` fields are display-only metadata
and never override the stored server-derived principal.

Child agents and child sessions unconditionally inherit their parent's
`owner_principal`. A spawner or API caller cannot choose or spoof an owner.

Existing databases opened after upgrade run an idempotent schema migration and
one-shot backfill that stamps empty ownership columns with the daemon user's
`local:uid=<N>` and `'private'` visibility.

Note for future multi-user / team-mode work: `deterministicWorktreeWorkspaceID`
currently hashes only the canonical worktree path (`ws_wt_<sha256(path)>`) and
will need to incorporate the owner principal before multiple human owners share
one daemon.

## Authorization Boundary

All API route checks and native session tools call the single canonical
function `internal/authz.Can(principal, verb, object)`:

- **Human owner (`local:uid=N`)**: allowed on objects where
  `object.owner_principal == principal`, and allowed read access on objects
  with visibility `'shared'` or `'shared_ro'`.
- **Agent (`agent:<id>` acting for `owner`)**: allowed on all agents and
  sessions owned by the same `owner_principal` (itself, children, siblings,
  and other root agents of the same owner), and allowed read access on
  `'shared'` / `'shared_ro'` objects. Denied (`403 Forbidden`) on any private
  object with a different `owner_principal`, and denied on all private objects
  when `ActsFor` is unresolved.
- **`system`**: allowed on any object (acting for the object's owner).

### Enforcement Points

- **Agent routes**: `resolveAgentID` enforces `authz.Can` on every
  `/v1/agents/{id}/*` endpoint (inspect, logs, tree, inbox, steer, wake,
  interrupt, terminate, retire, exec, shell, workspace diff/promote, and SSE
  event streams).
- **Session routes**: `resolveSession` enforces `authz.Can` on every
  `/v1/sessions/{id}/*` endpoint (inspect, patch, config, submissions, steer,
  withdraw, resume, cancel, compact, archive, and SSE event streams).
- **List and aggregate endpoints**: `/v1/sessions`, `/v1/agents`,
  `/v1/external-agents`, `/v1/tasks`, `/v1/approvals`, `/v1/schedules`,
  `/v1/topology`, `/v1/status`, and `/v1/resolve` filter out private objects
  the caller is not authorized to read.
- **Native session tools**: `session_list`, `session_inspect`, `session_send`,
  `session_cancel`, and `session_archive` pass the caller's session ID and
  enforce `authz.Can` against the caller's `owner_principal`.
  `InspectSessionSummary` redacts sensitive keys and secret patterns (API keys,
  bearer tokens, passwords) before returning tool arguments or output.
- **Approvals**: `agent:` callers cannot resolve approvals (`403
  approver_is_agent`), approval nonces are redacted from `GET /v1/approvals`
  for agent callers, and approval resolution requires
  `approver_principal == owner_principal`.

### TCP Authentication and Web UI Access

Loopback (`127.0.0.1` / `::1`) and `trusted_cidrs` are NEVER implicitly trusted
on the TCP listener. One outer authentication middleware guards all TCP traffic
before any routing:

- **Encoded path-segment rejection**: any request targeting `/v1/` or
  `/ui/agents/` whose raw path or request URI path contains an encoded slash
  (`%2F` / `%2f`) or encoded dot (`%2E` / `%2e`) is rejected with
  `400 Bad Request` before routing.
- **Every `/v1/*` route over TCP** requires either:
  1. A valid `Authorization: Bearer <token>` header (the configured
     `auth_token`, or a daemon-minted per-agent token for non-strict `/v1/*`
     routes), OR
  2. A valid signed-in human Web UI session cookie (`yoke_ui_session`), paired
     with the matching `X-Yoke-UI-CSRF` header on every non-GET/HEAD/OPTIONS
     request (missing or mismatched CSRF returns `401 Unauthorized`).
  An agent's Bearer token acts for its `owner_principal` on all non-strict
  `/v1/*` routes (including `POST /v1/sessions` and lifecycle mutations such as
  retire, terminate, and promote on same-owner agents); narrower per-agent
  scoping is planned as part of future tenancy work. Agent Bearer tokens are
  rejected with `401 Unauthorized` on strict Bearer `/v1/*` routes and `403
  Forbidden` on Web UI routes (`/`, `/ui/login`, `/ui/*`). Agent principals
  presenting a `yoke_ui_session` cookie are always rejected with `403
  Forbidden`. When `auth_token` is unset, non-loopback requests outside
  `trusted_cidrs` are refused with `403 Forbidden` before checking any session
  cookie. Unauthenticated loopback requests to any `/v1/*` route receive `401
  Unauthorized`.
- **Unix domain socket (`api.sock`)**: unchanged. Local CLI calls authenticate
  via `0600`/`0700` filesystem permissions and OS `SO_PEERCRED` peer UID/PID
  without needing a TCP token.
- **CLI over TCP (`--server http://...` / `YOKE_SERVER`)**: requires a Bearer
  token configured via `YOKE_AUTH_TOKEN`, `YOKE_AUTH_TOKEN_FILE` (mode `0600`),
  or `auth_token` in `~/.config/yoke/config.toml`.

### Sensitive Routes Restricted to Human Callers and Strict Bearer TCP

The following routes strictly require the configured
`Authorization: Bearer <auth_token>` over TCP (enforced per matched route in
the API route table; neither UI session cookies nor agent tokens are accepted).
All mutating routes below also reject `agent:` callers with `403 Forbidden`
regardless of owner and fail closed (`403 peercred_unavailable`) on Unix
sockets when OS `SO_PEERCRED` is unavailable:

- `GET /v1/schedules`, `POST /v1/schedules`, and `DELETE /v1/schedules/{id}`
- `POST /v1/providers/keys`
- `POST /v1/web/login-nonce`
- `GET /v1/approvals` and `POST /v1/approvals/{nonce}`
- `POST /v1/sessions/{id}/export`, `POST /v1/sessions/exports/{staging_id}/confirm`,
  and `POST /v1/sessions/import`
- `POST /v1/agents/{id}/exec`, `POST /v1/agents/{id}/shell`,
  `POST /v1/agents/{id}/rewind`, and `POST /v1/agents/{id}/rewind/undo`
  (`GET /v1/agents/{id}/rewind-points` is read-only and is not strict Bearer)

The embedded Web UI (`/`, `/ui/*`, `/static/*`) runs under the same outer
middleware, principal derivation, and `authz.Can` enforcement and NEVER mints a
session cookie on `GET /` or trusts loopback for `/ui/login`:

- **Nonce login (`yoke web login` / `yoke ui`)**: `yoke web login` (also
  available as `yoke ui` and `yoke web`) requests a 32-byte single-use login
  nonce (valid for 60 seconds) via `POST /v1/web/login-nonce` over the local
  Unix socket (authenticated by peer UID, refusing `agent:` callers and
  peercred-unavailable hosts) or over Bearer-authenticated TCP, and prints or
  opens `http://<host>/ui/login?nonce=<nonce>`. Pass `--no-open` to print
  without launching a browser or `--open` to open it automatically.
- **Per-login browser sessions (`GET /ui/login`)**: atomically consumes the
  single-use nonce (or accepts valid configured `Authorization: Bearer`) and
  issues a per-login random `HttpOnly`, `SameSite=Strict` (`Secure` over TLS)
  cookie `yoke_ui_session` paired with a per-login CSRF token
  (`window.YOKE_UI_CSRF` and hidden `ui_csrf` form field). Sessions expire
  server-side after 12 hours idle or 7 days absolute, and can be revoked via
  `POST /ui/logout`.
- **Public assets vs data-rendering pages**: static assets under `/static/*`
  and the zero-data sign-in page on `GET /` (no workspace data and no
  `Set-Cookie` header) stay public. Every data-rendering page and `/ui/*`
  endpoint requires a valid session (and matching CSRF token on mutations) or
  configured Bearer auth.
- **Host header check**: requests whose `Host` header does not match the
  configured listen address, loopback (`localhost`/`127.0.0.1`/`::1`), or
  explicitly configured `allowed_hosts` are rejected with `403 Forbidden` to
  block DNS rebinding.
- **Sensitive UI mutations**: `POST /ui/providers/keys`,
  `POST /ui/sessions/{id}/schedules`, `DELETE /ui/schedules/{id}`,
  `POST /ui/agents/{id}/exec`, `POST /ui/agents/{id}/rewind`, and
  `POST /ui/agents/{id}/rewind/undo` reject all `agent:` callers (`403`) and
  intentionally accept either `Authorization: Bearer` or a valid signed-in
  human `yoke_ui_session` cookie paired with its matching per-login CSRF token
  over TCP. This is an explicit design choice: a Web UI login nonce can only be
  minted over the owner-UID Unix socket (authenticated via OS peer credentials,
  refusing agents and peercred-unavailable hosts) or over admin
  Bearer-authenticated TCP, so a signed-in UI session already represents the
  human owner. Over TCP, `/ui/agents/{id}/exec`, `/ui/agents/{id}/rewind`, and
  `/ui/agents/{id}/rewind/undo` are intentionally reachable with a browser
  session plus CSRF, while the `/v1/agents/{id}/exec`, `/v1/agents/{id}/rewind`,
  and `/v1/agents/{id}/rewind/undo` forms (like `/v1/schedules*` and
  `/v1/providers/keys`) stay strict Bearer-only so agent tokens and
  cookie-based API scripting stay off those `/v1` control-plane routes.

### Local Listener Inventory and Shared-Host Hardening

Every non-test socket listener in `yoke` is hardened so another local UID on a
shared multi-user Linux host cannot connect to, spoof, or drive any local
service:

- **Daemon HTTP / Web UI + `/v1/*` TCP (`internal/web`)**: guarded by outer
  authentication middleware (`tcpAuthGuard`), Host/Origin checks, encoded
  path-segment rejection, and strict per-route Bearer enforcement as described
  above.
- **Control-plane `api.sock` (`internal/api`)**: Unix domain socket bound with
  pre-bind `fchmod(0600)` inside a validated non-group/world-writable `0700`
  directory, with OS `SO_PEERCRED` / `LOCAL_PEERCRED` peer credential checks.
- **Zone 1 C9 `ingest.sock` (`internal/c9ingest`)**: Unix domain socket bound
  with pre-bind `fchmod(0600)` inside a validated `0700` directory, requiring a
  per-workspace ingest Bearer token on every request.
- **Host-side egress broker `broker.sock` (`internal/sandbox/broker`)**: listens
  exclusively on a Unix domain socket (never host TCP) bound with pre-bind
  `fchmod(0600)` inside a validated non-group/world-writable `0700` directory,
  enforcing OS `SO_PEERCRED` / `LOCAL_PEERCRED` peer UID equality against the
  daemon's UID on every accepted connection before reading HTTP bytes.
  - *Credential-injecting model gateway (local jailed Claude Code)*: the jail
    env carries only `ANTHROPIC_API_KEY=yoke-placeholder`; the real key is held
    only in the broker (read from the daemon provider-key store per launch).
    `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, and `CLAUDE_CODE_OAUTH_TOKEN`
    are blocked from the daemon env and `Policy.Env` for jailed launches, and
    `verifyZeroSecretJailEnv` fails the launch before spawn if the placeholder
    is wrong or any resolved daemon secret would reach the jail env under any
    variable name (shared value check, see *Jailed launch env* below). The broker terminates
    the jail's plain-HTTP request, accepts it only when every present
    `x-api-key` / `Authorization: Bearer` value equals the exact placeholder
    (constant-time compare, one header each), swaps in the Zone 1 key, and
    forwards over verified TLS (system roots; never `InsecureSkipVerify`) with
    the SSRF/DNS-rebinding guard. Only `POST {prefix}/v1/messages`,
    `POST {prefix}/v1/messages/count_tokens`, and `GET {prefix}/v1/models[/<id>]` (one path segment)
    are forwarded, where `{prefix}` is the path of the base URL; every other
    method (TRACE, PUT, DELETE, OPTIONS, ...) or path, any `Upgrade` request,
    and any non-canonical path (`..`, `//`, percent-encoding, `;`, trailing
    slash) returns 403 and an audit entry. A missing, empty, or non-placeholder
    credential also returns 403 and an audit entry (credential values are never
    logged). The broker also redacts the key from upstream responses: the raw
    key, `Bearer <key>`, and their base64 (std/url, padded/unpadded, any
    alignment) forms are removed from response headers and bodies (streamed
    SSE is scrubbed with a boundary-spanning hold-back), trailers are never forwarded (cleared at body EOF/close), only `beta=true` (messages) or
    `limit`/`after_id`/`before_id` simple tokens (model list) survive from the query string,
    1xx informational responses (for example 103 Early Hints) are dropped, method-override headers are stripped,
    compression is not negotiated, and a compressed response is refused
    because it cannot be scrubbed. The upstream origin (spec
    `execution.provider_base_url`, else `https://api.anthropic.com`) is removed
    from the `CONNECT`/proxy-form allowlist, so model traffic cannot bypass
    injection or auditing. A jail with no Zone 1 key configured is refused; the
    refusal names both ways to supply one (never a value). The key is selected
    per launch from the resolved upstream: a `[[providers]]` entry with
    `kind = "anthropic"` whose normalized `base_url` (scheme/host case, default
    port, trailing slash ignored; no fuzzy matching across hosts or paths)
    equals the upstream supplies its `api_key` / `api_key_env`. A matching entry
    whose key resolves empty (for example an unset `api_key_env`) is refused and
    never falls back to `anthropic_api_key`, so the default key cannot reach a
    gateway the operator configured separately. Entries of another kind never
    supply this key. With no matching entry, top-level `anthropic_api_key` /
    `ANTHROPIC_API_KEY` applies.
    The real key is never sent to a loopback upstream (another local user could
    bind the port) unless a separate programmatic opt-in
    (`GatewayAllowInsecureCredential`, tests only) is set; a loopback replay
    upstream otherwise receives only the placeholder. Loopback means an IP
    literal; `localhost` and `*.localhost` are not trusted. Launches below `I2`
    (no jail) and remote Mode B are unchanged, and `AttachPTY` refuses to run
    while an `I2`+ jail is configured because it would run unjailed with the
    daemon environment.
  - *Credential-injecting model gateway (local jailed `agy`)*: the same broker
    gateway serves `agy` with the same guarantees. The jail env carries only
    `AGY_LLM_GATEWAY_API_KEY=yoke-placeholder` and
    `AGY_LLM_GATEWAY_URL=http://127.0.0.1:18080/<prefix>` (the jail's loopback
    bridge listener, which forwards only to `broker.sock`; `agy` ignores a
    plain-http gateway URL on a non-loopback hostname, so the broker accepts the
    origin-form `Host: 127.0.0.1` as its own name for this route only, never
    another loopback spelling). `AGY_LLM_GATEWAY_URL`, `AGY_LLM_GATEWAY_API_KEY`,
    `AGY_LLM_GATEWAY_WIRE_PROTOCOL` and the spec base URL carrier are never
    copied into the jail from the daemon env or `Policy.Env`; they are read in
    Zone 1 and rewritten. The upstream is the spec's
    `execution.provider_base_url`, else `AGY_LLM_GATEWAY_URL` (`Policy.Env`, then
    daemon env); the wire protocol is `execution.agy.gateway_wire_protocol`, else
    `AGY_LLM_GATEWAY_WIRE_PROTOCOL`, else `openai` (as in remote Mode B), and
    the jail is always told the protocol explicitly so `agy` and the broker
    agree. The Zone 1 key comes only from the `[[providers]]` entry whose
    normalized `base_url` equals the upstream and whose `kind` matches the wire
    protocol (`openai` for `openai`, `gemini` for `genai`); top-level
    `openai_api_key` / `gemini_api_key` are never sent to a gateway upstream,
    and `AGY_LLM_GATEWAY_API_KEY` is never used as a credential. The launch fails
    closed, naming the fix (`[[providers]]` with `kind`, `base_url` and
    `api_key` / `api_key_env`) and never a value, when a matching entry resolves
    no key (no fallback to any other key), when no key is configured for a
    non-loopback upstream, or when a real (non-placeholder)
    `AGY_LLM_GATEWAY_API_KEY` is still supplied in the daemon env or `Policy.Env`
    without a backing `[[providers]]` key, so a pre-broker setup gets a clear
    error instead of an unauthenticated turn. Such a stale key is also added to
    the forbidden-value set of the zero-secret check. Each protocol forwards only
    the exact HTTP surface real `agy 1.6.1` calls under `{root}` (the base URL
    path, plus `/v1` for `openai` or `/v1beta` for `genai` unless it already ends
    with that segment, as `agy` builds its URLs): `openai` forwards
    `POST {root}/chat/completions` and `GET {root}/models` with no query
    parameters; `genai` forwards
    `POST {root}/models/<model>:streamGenerateContent` (one model-name segment;
    only `alt=sse` kept) and `GET {root}/models` (only numeric `pageSize` and a
    simple-token `pageToken` kept). Both accept exactly one
    `Authorization: Bearer <placeholder>` (constant-time compare) and refuse
    any `x-api-key`, `x-goog-api-key` or `api-key` header, a duplicate
    `Authorization`, or a wrong, empty or missing value with 403 and an audit
    entry. Every other method, path, non-canonical path and `Upgrade` request is
    refused the same way, and method-override headers, response-header / body /
    SSE / trailer reflections, 1xx responses and compression are handled exactly
    as for Claude Code above. The upstream host and both vendor default hosts
    (`api.openai.com`, `generativelanguage.googleapis.com`) are removed from the
    `CONNECT`/proxy-form allowlist even when an operator rule names or wildcards
    them. The real key is never sent to a loopback upstream without the
    test-only `GatewayAllowInsecureCredential` opt-in. Because the broker, not
    `agy`, now terminates TLS to the gateway, a configured
    `AGY_LLM_GATEWAY_CA_CERT` / `SSL_CERT_FILE` CA is added to the system roots
    the broker verifies the upstream with. Launches below `I2` and remote Mode B
    `agy` are unchanged.
  - *Trust in `provider_base_url`*: a spec's `execution.provider_base_url` (or
    the daemon `ANTHROPIC_BASE_URL` / `AGY_LLM_GATEWAY_URL` when the spec sets
    none) receives the Zone 1 key of the matching provider for the allowed model
    routes, so a spec author is trusted on par with the key itself. Only specs
    from trusted authors should set it; the gateway limits the blast radius
    (fixed routes, https, scrubbed responses) but cannot make an untrusted
    upstream safe.
- **Jailed launch env (`internal/agentproc`, all local `I2`+ harness launches)**:
  - *Strict host allowlist*: a jailed `claude-code`, `opencode`, or `agy` child
    never inherits the daemon environment. `agentproc.JailHarnessEnv` copies only
    `PATH`, `LANG`, the fixed POSIX locale set (`LC_ALL`, `LC_CTYPE`,
    `LC_MESSAGES`, `LC_COLLATE`, `LC_NUMERIC`, `LC_TIME`, `LC_MONETARY`; not an
    `LC_` prefix match, so `LC_SECRET`-style names are dropped), `TERM`,
    `COLORTERM`, `TZ`, `USER`, `LOGNAME`, `SHELL`, and `NO_COLOR` from the host, then layers `Policy.Env` (explicit operator
    intent), then the adapter's sealed isolation variables (`HOME`, config dirs,
    base URL, placeholder key, proxy/CA vars), then the `YOKE_AGENT_*` markers.
    Sealed variables win over `Policy.Env` so a spec cannot escape isolation.
    Custom gateway keys, cloud credentials, and arbitrary `FOO_SECRET`-style
    daemon variables therefore never reach a jail.
  - *Configured provider keys are blocked everywhere*: every non-empty
    `[[providers]].api_key_env` name is stripped from every harness launch,
    jailed or not (`SanitizeHarnessEnv`), re-read from config per launch through
    `agentproc.SetDaemonSecretSource`. This includes standard provider variable
    names: a `[[providers]]` entry with `api_key_env = "ANTHROPIC_API_KEY"` adds
    `ANTHROPIC_API_KEY` to the blocked list, so that variable is also stripped
    from unjailed harnesses (for example a headless `claude-code` or `opencode`
    launched with no jail) and from the jailed `opencode` passthrough. Give the
    entry a yoke-specific variable name (for example `YOKE_ANTHROPIC_KEY`) when a
    harness must keep receiving the standard name.
  - *Shared value-based check*: before a jailed launch, `VerifyZeroSecretEnv`
    refuses if any env value contains any resolved daemon secret (every
    `[[providers]]` key, the top-level Gemini/OpenAI/Anthropic/local keys, the
    daemon auth token, and for `claude-code` and `agy` the gateway credential), whatever the
    variable is called, including as a substring. Secrets shorter than 8 bytes,
    empty values, and the dummy default `local_api_key` (`local-ai-lab`) are
    ignored to avoid false positives. The error names the variable and never a
    value.
  - *Launcher environment*: the `systemd-run --user --scope` / `bwrap` launcher
    process is started with a minimal environment (`PATH`, `XDG_RUNTIME_DIR`,
    `DBUS_SESSION_BUS_ADDRESS` only), not the daemon environment, so the in-jail
    init (PID 1 of the jail) never holds daemon secrets in `/proc/1/environ`,
    independent of the kernel `NoNewPrivs` + seccomp ptrace check that also hides
    it. The target's own environment is delivered separately (`--clearenv` plus
    `LaunchSpec.Env`).
  - *Remaining Zone 1 gap (jailed `opencode` still holds a real key)*:
    `claude-code` and `agy` are exempt from nothing: their jails hold only
    `yoke-placeholder`. `opencode` has no broker gateway yet, so exactly
    these variables are still forwarded into its jail, and the value check lets
    that one value sit in that one variable only. The expected value is the one
    the daemon host environment holds for that variable, never a value read back
    from the jail env, so a different daemon secret placed in an exempt variable
    (for example through `Policy.Env`) is refused, and so is the same key in any
    other variable or any other secret anywhere:
    `opencode` receives `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`,
    `GOOGLE_GENERATIVE_AI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`,
    `MISTRAL_API_KEY`, `XAI_API_KEY`, `DEEPSEEK_API_KEY`, `TOGETHER_API_KEY`, and
    `FIREWORKS_API_KEY` when set in the daemon env (a `Policy.Env` value for one of
    these names is also passed through but gets the full value check, so it is
    refused if it is a daemon secret; and not
    configured as a `[[providers]].api_key_env`, which stays blocked). A jailed
    `agy` still receives only the non-secret `AGY_LLM_GATEWAY_MODELS`,
    `AGY_LLM_GATEWAY_CA_CERT` and `SSL_CERT_FILE` from the daemon env. Closing
    the `opencode` gap needs a broker gateway for it.
- **In-jail `bwrap` bridge (`internal/sandbox/bwrap`, `yoke __jail-bridge`)**:
  - The outbound TCP relay (`127.0.0.1:18080`) listens strictly inside `bwrap`'s
    private `--unshare-net` network namespace (unreachable from host loopback;
    `BuildPlan` fails closed if `--unshare-net` is omitted).
  - The inbound UDS relay (`/run/yoke/inbound/serve.sock`) binds with pre-bind
    `fchmod(0600)` inside a host `0700` directory and enforces Linux
    `SO_PEERCRED` UID equality against the jailed owner UID on every accepted
    connection before forwarding to jail-local `127.0.0.1`.
- **Local `wsd` hook socket and FIFO (`internal/wsd`)**:
  - `HookSocket` binds a Unix domain socket with pre-bind `fchmod(0600)` inside
    a validated non-group/world-writable `0700` directory and enforces OS
    `SO_PEERCRED` / `LOCAL_PEERCRED` peer UID equality on every accepted
    connection before reading NDJSON hook lines.
  - `HookFIFO` enforces the same private non-symlink `0700` parent-directory
    check plus `O_NOFOLLOW` + `fstat` verification that the FIFO is a named pipe
    owned by the current UID with mode `0600` (no group/other bits).
  - Placing a hook socket or FIFO directly inside a group/world-writable or
    `1777` sticky shared directory (such as `/tmp`) is refused by design,
    matching the daemon Unix socket policy; place it in a private `0700`
    subdirectory instead.
- **Managed local `opencode serve` (`internal/adapter/opencode`)**:
  - In **I2+ (`bwrap`)** mode, `opencode serve` runs inside `--unshare-net` on a
    jail-private loopback port (`127.0.0.1:18081`), reachable from the host only
    through the `0600` inbound UDS (`serve.sock`) with `SO_PEERCRED` UID
    enforcement and a per-launch 256-bit random `OPENCODE_SERVER_PASSWORD`.
  - In **I1 (unjailed)** mode, `opencode serve` is launched on host loopback
    with `--hostname 127.0.0.1 --port 0` (atomic kernel port assignment, zero
    allocate-then-close port-squatting TOCTOU), private `0700` `TMPDIR` inside
    the isolated root, and a fresh per-attempt 256-bit `crypto/rand`
    `OPENCODE_SERVER_PASSWORD` passed strictly via subprocess env (never CLI
    argv; `OPENCODE_SERVER_USERNAME` is stripped and inherited passwords are
    never leaked). Before trusting a newly started server or transmitting
    credentials, the adapter verifies fail-closed that (1) an unauthenticated
    `GET /api/info` returns `401 Unauthorized`, (2) on Linux, `/proc/net/tcp`
    (and `/proc/net/tcp6`) plus `/proc/<pid>/fd/*` confirm that the spawned
    process (or a descendant) actually owns the listening socket on
    `127.0.0.1:<port>` before credentials are ever transmitted, and (3)
    authenticated `GET /api/info` succeeds with a positive PID matching or
    descending from the spawned server process (non-Linux hosts enforce steps 1
    and 3 without `/proc/net/tcp` inode inspection). Both raw and Base64 Basic
    forms of the password are scrubbed from error diagnostics.
  - **Agent self-access residual:** `OPENCODE_SERVER_PASSWORD` protects the
    local `opencode serve` loopback listener against **other local UIDs** on a
    shared host, not against the agent itself. Shell tools spawned by `opencode`
    inherit `OPENCODE_SERVER_PASSWORD` (or can read `/proc/*/environ` under the
    same UID), so a prompt-injected agent can call its own `opencode` API.
- **Conformance `replaymodel` loopback server (`internal/conformance/replaymodel`)**:
  binds ephemeral `127.0.0.1:0` during `yoke conformance run` with an
  auto-generated per-instance 256-bit random token checked with
  `subtle.ConstantTimeCompare` on every request (via `/t/<token>/...` path
  prefix stripped before routing/proxying/cassette persistence, or
  `Authorization: Bearer` / `x-api-key` headers). Unauthenticated or wrong-token
  requests receive `401 Unauthorized` before touching upstream URLs, cassettes,
  or observations.
- **Jail conformance probe canaries (`internal/conformance/jail`)**: temporary
  stateless read-only echo listeners (`0600` UDS and ephemeral loopback
  TCP/UDP) bound solely while `yoke conformance run --tier jail` verifies that
  jailed processes cannot reach host sockets or host loopback. They hold no
  secrets, mutate no state, perform no proxying, and close immediately when the
  probe completes.

A static AST inventory test (`cmd/yoke/listener_audit_test.go`) scans `cmd/`,
`internal/` (excluding `internal/testutil/`), `pkg/`, and `drivers/` (excluding
test fakes) per `(file, function, call kind)` with exact call counts and fails
the test suite if any new or extra non-test listener or `opencode serve` spawn
is introduced without being audited and hardened.

## Scheduler `check_cmd` Placement Execution

Scheduled `check_cmd` gates execute under the owning session's placement rather
than unconditionally running on the host:

- **Local I2+ (`bwrap`)**: `check_cmd` launches inside the same `bwrap` OS
  jail profile as the session (workspace bind, `ro_paths`, `denied_paths`,
  private `/tmp`, network/seccomp policy, sanitized environment). Host-only
  files outside the jail are unreadable. If the sandbox provider or host
  prerequisites are unavailable, the daemon refuses cleanly without falling
  back to the host and records `refused: <reason>` on the schedule.
- **Remote placement (I3/I4)**: `check_cmd` executes inside the owning remote
  sandbox via the orchestrator exec path; if unavailable, the daemon refuses
  cleanly and records `refused: <reason>` without falling back to the host.
- **Local I1 (human owner)**: existing local I1 schedules continue to run via
  `bash -c` on the host only when placement lookup definitively reports no
  higher-isolation mount and the owner is a `local:` human principal, using a
  sanitized environment that strips daemon tokens and provider API keys. Any
  placement lookup error or missing/archived owning session records
  `refused: <reason>` on the schedule.

## Isolation Honesty (I1 vs I2+)

At isolation level **I1** (no OS jail), an agent process runs as the same OS
user as the `yoke` daemon. A malicious or determined agent at I1 can read
daemon files directly from the host filesystem (`daemon.db`, `session.db`,
`~/.config/yoke/env`, and host credentials such as `~/.claude`), and can evade
best-effort process-lineage detection (for example by double-forking via
`setsid` and clearing its environment) without going through OS isolation.

The ownership and authorization layer scopes every API route, Web UI route,
SSE stream, scheduler gate, and native session tool so confused or
prompt-injected agents using `yoke` normally cannot cross ownership boundaries
or invoke privileged control-plane routes. Real filesystem, credential,
process, and network isolation requires running agents at **I2** (`bwrap` OS
jail) or higher (**I3/I4** remote sandboxes).

Additional I1 residuals (not isolated without I2+):

- **Loopback cookie sharing (RFC 6265 section 8.5)**: HTTP cookies are not
  port-scoped, so the `yoke_ui_session` cookie is not isolated from other
  loopback HTTP servers run by I0/I1 agents on a different port of `127.0.0.1`.
  Use I2+ (`--unshare-net`) for real isolation. (Planned follow-up: bind the
  UI session to a per-login secret in `sessionStorage` or a dedicated
  `yoke.localhost` origin.)
- **`yoke web --open` argv exposure**: passing `--open` supplies the 60-second
  single-use login URL on the browser launcher's command line, which is visible
  to same-user I1 processes for up to 60 seconds.

Note: `yoke acp` opens `session.db` directly as a human-only local developer
tool and is not exposed to remote or agent callers.

### Local I2 jail startup verification is fail-closed

At `yoke serve` startup the daemon probes the host's I2 (`bwrap`) prerequisites
(`bwrap --version`, the user-namespace smoke test, the `systemctl --user`
manager, a `systemd-run --user --scope` transient scope, Landlock ABI, cgroup
v2 delegation). Each subprocess check has its own 15 s budget and one bounded
retry, and every failed check is classified:

- **Deterministic unsupported** (a short allowlist of permanent causes; only
  these can ever lead to advisory I1): the `bwrap` binary is absent or not
  executable; unprivileged user namespaces are denied (EPERM, "Operation not
  permitted", "Permission denied", an AppArmor denial, kernel policy, or
  `max_user_namespaces=0`); Landlock ABI below the minimum; cgroup v2 missing or
  without the `memory`/`pids` delegation; `systemd-run`/`systemctl` missing, the
  user manager reported `offline`, or a permanent bus refusal (no user bus, access
  denied, authentication required).
- **Transient**: everything else. That includes timeouts, a cancelled context,
  host-load stalls, `EAGAIN` ("Resource temporarily unavailable"), `ENOSPC` when
  the namespace limit is merely exhausted (jails left from before a restart),
  `ENOMEM`, fork/exec failures, a user manager that is still starting, and any
  unknown error. A transient result means *unverified*, never *unsupported*.

A transient failure never downgrades to I1. The jail stays the active sandbox
provider in an **unverified** state: every jailed launch is refused with
`placement isolation level is below spec min_isolation` and the last probe
detail, and a background loop re-probes with bounded exponential backoff (2 s
doubling to a 60 s cap, cancelled on daemon shutdown) until the jail verifies,
after which launches proceed without a restart. A managed agent whose launch was refused this way is recorded as `launch_failed` with the retryable cause `sandbox_unverified` (not a permanent bad spec) and is auto-retried with backoff. The `[sandbox] require` setting
controls what a deterministic result does:

| `require` | Deterministic unsupported | Transient | Notes |
|---|---|---|---|
| `auto` (default) | Advisory I1, logged with the missing checks | Unverified I2, launches refused, re-probe | A deterministic failure seen only by a later re-probe (after the jail was wired) stays fail-closed, never I1 |
| `bwrap` | Unavailable I2, launches refused, re-probe continues (5 min cap) | Unverified I2, launches refused, re-probe | Never downgrades to I1 |
| `none` | Explicit advisory I1, nothing probed | n/a | Use only when running without an OS jail is intended |

An unknown `require` value fails daemon startup. The live state (`verified`,
`unverified`, `unavailable` or `advisory`), the configured `require` mode, and
the last probe (timestamp, `supported`/`transient`/`deterministic` outcome,
missing checks, detail) appear in `yoke status`, `yoke doctor`,
`GET /v1/status` (`sandbox_isolation`) and the Web UI status bar. Every state
transition is logged to stderr.

## Workspace Executable Harness Config Gate

Some external harnesses (such as `agy`) automatically discover and execute
workspace extension files (`hooks.json`, `mcp_config.json`, `plugins.json`,
`plugins.txt`, `plugins/**`, and custom agent definitions under `agents/**`)
under `.agents/`, `.agent/`, `_agents/`, and `_agent/`, as well as
`plugins.json` and `plugins.txt` directly in walked directories from the
working directory up to the VCS root. Because these extensions execute outside
`--settings permissions.deny` and become a host supply-chain vector if promoted
into the user's repository, `yoke` enforces a fail-closed gate across the turn
and promotion lifecycle:

- **Per-turn process isolation**: `agy` hot-reloads workspace `hooks.json` and
  `mcp_config.json` mid-session across turns of a single process, so `yoke`
  spawns one `agy` process per turn and resumes with `--conversation <id>`.
- **Per-conversation custom main agent whitelist, DB integrity verification, and
  PreToolUse deny hook (known limitation: no `agy` subagents)**: when starting a
  new `agy` conversation, `yoke` generates a random 32-hex custom main agent
  name and compiles a minimal native tool whitelist from the spec policy
  (`read_file`, `write_file`, `edit_file`, `run_command`, `update_steps`,
  dropping `run_command` when `command(*)` is denied, dropping
  `write_file`/`edit_file`/`run_command` in `plan` mode, and omitting
  `manage_task`, `define_subagent`, `invoke_subagent`, `manage_subagents`,
  `swarm`, and `run_workflow`). `yoke` persists the random agent name and
  compiled tool whitelist per conversation in Zone 1 `daemon.db`, writes
  `$HOME/.gemini/config/agents/<name>.md` (`mainAgent: true`,
  `inheritCustomizations: false`), and launches `agy --agent <name>`. Because
  `agy` stores the agent definition inside `conversations/<id>.db` and ignores
  `--agent` on resume, `yoke` keeps the custom agent name fixed per
  conversation and checks two conditions before every resume:
  - *Policy change or missing guard -> fresh conversation*: if a policy change
    alters the compiled tool whitelist between turns, or if Zone 1 has no guard
    record for a conversation ID (for example after an import, rehydrate, or
    crash before guard persistence), `yoke` does not resume the old `agy`
    conversation; instead it starts a fresh `agy` conversation with a new random
    32-hex agent name and the new whitelist and emits an explicit
    `harness.conversation_reset` event. Note that existing session exports
    referencing the superseded `previous_conversation_id` dangle after a
    conversation reset.
  - *Version pin and resume integrity verification*: `yoke` pins the local `agy`
    binary to one of the audited versions `1.5.31`, `1.5.32` or `1.6.1` (failing closed with `agy_version_unsupported` on
    mismatch) so SQLite DDL and protobuf schema assumptions cannot silently
    drift. After Turn 1 completes, `yoke` strictly verifies
    `trajectory_metadata_blob` row `'main'` and pins its SHA-256 digest in Zone
    1 `daemon.db`. Before every resume, `ScrubAndVerifyConversationDB` verifies
    the Zone 1 guard's `agent_id` ownership, opens `conversations/<id>.db` with
    `PRAGMA trusted_schema = OFF`, runs `PRAGMA wal_checkpoint(TRUNCATE)`
    requiring `busy == 0` followed by `PRAGMA quick_check` requiring `"ok"`,
    pins every `sqlite_master` table and index DDL to the exact `agy 1.5.31`/`1.5.32`/`1.6.1`
    schema, verifies strictly one TEXT `'main'` row exists in
    `trajectory_metadata_blob`, and validates the blob via the SHA-256 byte-pin
    fast-path or (on pin absence or mismatch) a strict recursive protobuf
    allowlist verifier (rejecting any unknown field, duplicate singular field,
    non-builtin `NamedItem` pattern oneof, disallowed `AgentConfig` fields such
    as MCP servers or custom tools, any agent-source URI differing from the
    exact isolated `$HOME` agent file path, or byte mismatch between fields
    `4.7.18` and `10.18`). Any violation fails closed and blocks the agent with
    `blocked_kind = "untrusted_harness_config"` without spawning `agy`; human
    or system principals can recover a tamper-blocked agent into a clean
    conversation via `yoke agents wake <agent> --mode fresh` (or `--fresh`;
    agent principals are denied `403`, and `agy_version_unsupported` blocks
    cannot be bypassed by `--mode fresh`).
  - *`agy 1.6.1` audit result*: a real `agy 1.6.1` conversation database was
    captured from the real binary (isolated `$HOME`, local fake gateway) and
    compared with a real `1.5.32` capture. Unchanged, so `db_scrub.go` needed no
    edit: all 7 table DDL strings, the 2 user indexes, the 2 autoindexes, the
    absence of triggers and views, `PRAGMA user_version` (`1`), the complete
    `trajectory_metadata_blob` protobuf field and wire-type tree (only
    timestamps and path-string lengths differ), the `--help` flags that yoke passes (all still present: `-p=`, `--input-format`, `--output-format`, `--mode`,
    `--disable-slash-commands`, `--dangerously-skip-permissions`, `--agent`,
    `--conversation`, `--model`, `--effort`, `--settings`, plus `--no-server` on 1.6+), the 60-tool
    unrestricted tool set (including `define_subagent`, `invoke_subagent`,
    `manage_subagents`, `browser_subagent`, `run_workflow`, `schedule`,
    `send_message`, `call_mcp_tool`), the generated custom-agent and hook
    contract, `agy --version` output (a bare semver), and which workspace paths
    agy honors (only `.agents`, `.agent`, `_agents`, `_agent`; plugin or hook
    manifests at the workspace root, under `.antigravity/`, `.claude/`,
    `.gemini/`, or in a non-dot `plugins/` directory are ignored, exactly as in
    `1.5.32`). New in `1.6.x` and handled: (1) Agent Plugins 1.1.0 plugins and
    portable `hooks.json` files now load, but only from a `plugins/` directory
    inside the same four customization roots that the read-only masks and the
    workspace extension scan already cover, and yoke's main agent sets
    `inheritCustomizations: false`; (2) the shared local server
    (`agy server`, `--server`, `--no-server`) defaults to "attach if one is
    already running" for interactive sessions, so yoke explicitly passes
    `--no-server` on every headless turn of agy 1.6.0 or later (local and
    remote Mode B, chosen from the verified agy version; the flag is unknown on
    1.5.x, whose argv is unchanged) and never passes `--server`; as a second
    layer the server discovery files live under the per-agent isolated `$HOME`
    that yoke wipes before every turn, and a real-binary test asserts no
    `cli-server*` file appears; (3) new built-in assets
    (`media_cas/`, a built-in `memory` skill) land only under the isolated
    `$HOME`, which is wiped to the conversation database before the next
    turn. A conversation recorded under any supported version resumes under any
    other supported version (verified with real `1.5.32` and `1.6.1` binaries
    alternating on one conversation); `1.6.0`, `1.6.2` and every other version
    stay refused.
  - *Second layer*: `yoke` writes an unconditional `PreToolUse` deny hook at
    `$HOME/.gemini/config/hooks.json` (pointing to a read-only static script
    outside `$HOME` and the workspace) matching
    `define_subagent|invoke_subagent|manage_subagents|browser_subagent|swarm|run_workflow|schedule|send_message`,
    emits `manage_task(*)` in `--settings` `permissions.deny` in `plan` mode and
    whenever `command(*)` is denied, and adds literal-directory denies
    `write_file(<HOME>/.gemini)` and `edit_file(<HOME>/.gemini)`. As a known
    limitation, `yoke`'s `agy` harness intentionally disables `agy` subagents,
    swarm, and workflow tools so a turn cannot trigger nested session-start
    extension reloads (for example via branch-mode subagent worktrees).
- **Jail read-only extension and worktree masks (I2+ `bwrap`)**: inside the
  local `bwrap` jail, `yoke` mounts read-only masks over `.agents`, `.agent`,
  `_agents`, `_agent`, `plugins.json`, and `plugins.txt` in the workspace and
  any in-jail directories up to the VCS root, binds yoke's generated custom
  main agent and hooks files read-only, and mounts an empty read-only tmpfs
  mask over `$HOME/.gemini/antigravity-cli/worktrees` so branch/share worktrees
  cannot be created inside the jail even if the tool whitelist and hook layer
  were bypassed. When a workspace extension path does not yet exist on disk,
  `yoke` durably records the path in a daemon-side fsynced placeholder ledger
  under `<data_dir>/agy-mask-placeholders.json` (two-phase: pending entry
  fsynced before creation, then exact device, inode, mode, and mtime fsynced
  before launch), binds the temporary empty read-only mountpoint for the
  duration of the turn, and removes it on exit. On daemon startup and before
  every pre-turn scan, `yoke` sweeps stale ledgered placeholders only if they
  are still strictly unchanged (same device/inode, non-symlink, exact
  mode/mtime, empty dir or 0-byte regular file); any modified or non-ledgered
  path is never removed and fails closed as untrusted. `yoke`'s workspace
  scanner, snapshot, and diff ignore strictly unchanged ledgered placeholders;
  in a host-attached repository, these temporary mountpoints remain visible to
  host `git status` only while a turn is actively running. When
  `execution.agy.trust_workspace_extensions = true`, existing base-verified
  dotdirs are bound read-only (still unwritable inside the jail), while
  missing dotdirs, `plugins.json`, and `plugins.txt` remain masked read-only.
- **Pre-turn scan against Zone 1 baseline**: before every `agy` turn, `yoke`
  walks from `cwd` up to the VCS root without following symlinks and inspects
  all four extension dotdirs (including `agents/**` across all four spellings
  so workspace agent files cannot shadow yoke's custom main agent) plus
  `plugins.json` and `plugins.txt` in every walked directory. Base-file
  verification reads exclusively from Zone 1's verified private bare git store
  (never from the agent's own `.git` directory) with sanitized git environment
  variables, disabled hooks/fsmonitor, and cryptographic blob-digest
  verification; if the Zone 1 baseline cannot be resolved, verification fails
  closed. `plugins.json`, `plugins.txt`, and `agents/**` are always refused,
  even with opt-in. Any other extension file is allowed only when it is a
  regular file byte-identical to the verified Zone 1 baseline AND the spec
  explicitly sets `execution.agy.trust_workspace_extensions = true`.
  Agent-created, modified, uncommitted, or symlinked extension files are never
  trusted; any failure blocks the agent with
  `blocked_kind = "untrusted_harness_config"`. Note that when a spec opts in to
  `trust_workspace_extensions = true`, a trusted baseline `hooks.json` can still
  invoke helper scripts inside the workspace that an agent modifies during a
  turn.
- **Post-turn scan**: after every turn, `yoke` rescans the workspace and
  records a `harness.untrusted_config_detected` event if new or modified
  extension files appeared.
- **Isolated HOME allowlist and conversation DB scrub**: before every turn,
  `yoke` wipes the agent's isolated `$HOME` without following symlinks,
  preserving only
  `.gemini/antigravity-cli/conversations/<pinned-id>.db{,-wal,-shm}` before
  regenerating the per-conversation custom main agent and PreToolUse hook files.
  Before resuming an existing conversation DB, `yoke` opens it with
  `PRAGMA trusted_schema = OFF`, checkpoints WAL (`busy == 0`), pins every
  `sqlite_master` table and index DDL to the exact `agy 1.5.31`/`1.5.32`/`1.6.1` schema (identical across all three; failing
  closed on any trigger, view, virtual table, unexpected object, or altered
  DDL), verifies `trajectory_metadata_blob` row `'main'` against Zone 1's
  SHA-256 byte-pin and strict recursive protobuf allowlist, and scrubs
  `steps.permissions` to `NULL` before a final `busy == 0` WAL checkpoint.
  Session policy is written to a mode-`0600` `--settings` file outside both
  `$HOME` and the workspace.
- **Plan mode and subagent cost accounting**: when `permission_mode = "plan"`,
  `yoke` omits mutating tools from the main agent's whitelist AND compiles
  explicit `permissions.deny` rules blocking all mutating `agy` tools because
  `agy --mode plan` has no effect while slash commands are disabled. As defense
  in depth, if any subagent activity ever appears in the stream, `yoke` marks
  the turn's usage record `cost_untracked = true` (`subagent_usage_unreported`)
  because subagent gateway requests are not reported in the parent stream's
  step usage.
- **Diff and promote gate**: `yoke agents diff` labels matching extension paths
  (including `plugins.json`, `plugins.txt`, and `agents/**`) as
  `executable-harness-config`, and `yoke agents promote` refuses to promote
  while any labeled path is in the diff unless `--allow-harness-config` is
  explicitly passed.
- **Residual threats and uncovered surfaces**:
  - *Other conversation DB tables*: `yoke` pins the exact SQLite DDL of every
    table in `conversations/<id>.db`, scrubs `steps.permissions`, and strictly
    verifies `trajectory_metadata_blob` row `'main'`, but the contents of other
    conversation tables (`executor_metadata`, `gen_metadata`,
    `parent_references`, `battle_mode_infos`) are not content-checked.
  - *Files not covered by the extension scanner*: `codeium.yaml` /
    `.codeium.yml` (which `agy` searches upward to `/`), `.gemini/config.json`,
    and prompt/context directories `.agents/{skills,rules,workflows}` are not
    blocked by the executable extension gate (none executed shell commands
    during verification).
  - *Tool whitelist boundary*: without OS-level read-only masks (for example at
    I1 or in environments without `bwrap`), the custom main-agent whitelist and
    PreToolUse hook rely on `agy` honoring its own tool restrictions rather
    than kernel enforcement.
  - *Background-process race window and I1 limitation*: outside I2+ `bwrap`
    read-only masks, a detached background process left running from a previous
    turn could race the millisecond window between the pre-turn scan and `agy`
    startup to plant an extension file just before `agy` reads it. At I1 (no OS
    jail), a child detached via `setsid` survives process-group teardown and
    reopens this race window; any planted file is still caught by the post-turn
    scan, blocked on the next turn, and refused by `yoke agents promote`
    without `--allow-harness-config`.

## Remote Mode B In-Sandbox Policy Boundary

In remote Mode B (`claude-code`, `opencode`, and `agy` running inside an
`I3`/`I4` sandbox), an agent that has executed shell commands controls
everything owned by its UID inside that sandbox for the remainder of that
sandbox lifetime (including background processes, which Mode B preserves across
turns).

- **Sandbox lifetime is the trust boundary:** within a single live sandbox,
  in-sandbox harness policy enforcement is only as strong as the loosest
  earlier turn executed in that sandbox lifetime. When a turn's effective
  policy is tighter than any earlier turn in the current sandbox (such as
  newly denied tools, narrowed allowed tools, read-only/plan mode, or narrowed
  workspace paths) -- or when a persisted Mode B sandbox is reattached after a
  daemon restart with unknown prior history -- `yoke` snapshots after quiesce,
  destroys the sandbox, and wakes into a fresh sandbox before running the turn.
- **Remote `agy` tool-whitelist and filesystem security residual:** in remote
  Mode B, `agy` runs without OS-level `bwrap` read-only masks over workspace
  extension dotdirs or `$HOME/.gemini/antigravity-cli/worktrees`. With the
  custom main-agent `tools:` whitelist (`inheritCustomizations: false` plus
  explicit `hooks: ["<HOME>/.gemini/config"]`), the mounted `PreToolUse`
  subagent-deny and workspace-boundary write/edit guard hooks (`deny-subagent.sh`
  and `guard-write.sh`, blocking outside-workspace writes including plain files
  directly inside `/` -> `workDir` ancestor directories such as
  `<workDir>/../file`, `/proc/self/root/...` traversals, and symlink escapes),
  and per-turn re-enumerated sibling-directory `write_file(<dir>)`/`edit_file(<dir>)`
  denies (covering every directory outside the `/` -> `workDir` path chain),
  the remote in-sandbox boundary still relies on `agy` honoring its own tool
  whitelist, `PreToolUse` hooks, and `permissions.deny` rules rather than
  OS-level masks. In addition:
  - All in-sandbox Python and Node helpers execute via the shared hardened
    launcher (`cd /`, trusted absolute `/usr/bin/python3 -I -S -B` or
    `/usr/local/bin/python3 -I -S -B` and trusted absolute `/usr/local/bin/node`
    or `/usr/bin/node` with `PYTHON*`, `NODE_OPTIONS`, and `NODE_PATH` cleared
    and `PYTHONDONTWRITEBYTECODE=1`), preventing workspace-planted modules
    (`json.py`, `hashlib.py`, `sitecustomize.py`, etc.) from executing or
    leaving `__pycache__` artifacts. Note that the trusted interpreters
    themselves at those absolute paths are not SHA-256 hashed; they are
    protected by the outside-workspace write guards and the bash-deny posture
    (and an agent with a shell tool already controls everything owned by its
    UID inside the sandbox).
  - User `PreToolUse` hooks in `agy` fail open if the hook process cannot be
    executed at all (for example if the hook binary is missing or fails to
    exec). Inside `guard-write.sh`, both the interpreter script and the outer
    shell wrapper catch all runtime/parse errors and emit an explicit deny,
    and the fail-closed Layer 1 `settings.json` sibling-directory deny list
    (which refuses to launch `agy` rather than silently truncating if the
    enumeration cap is exceeded) acts as the backstop when a hook fails to
    execute.
  - Pulling `conversations/<id>.db` (and optional `.db-wal`) into Zone 1 avoids
    trusting an in-sandbox SQLite/protobuf parser, but within a single sandbox
    lifetime when a shell tool is enabled, a lingering same-UID process could
    still swap the DB, custom main agent file, `hooks.json`, `settings.json`,
    or `agy` binary in the window after `BeforeStart` verification (point-in-time
    check). A hard OS boundary inside the sandbox awaits per-process UID
    separation between the harness and agent tools; a non-root image
    (`execution.sandbox.root_policy`) narrows what that UID can modify but does
    not separate them. Zone 1 still enforces the pre-turn and
    post-turn remote workspace extension scan against the verified git
    baseline, the strict `conversations/<id>.db*` harness-home snapshot
    allowlist, and the Layer 4 pre-promote diff gate.
- **Tripwires vs real enforcement:** per-turn random `O_EXCL` config
  directories, `opencode.db` permission and `schedule` table scrubbing,
  `/etc/claude-code` managed-settings baseline verification, and pre-spawn
  binary SHA-256 verification (for both `claude-code` and `opencode`) are
  defense-in-depth hygiene and tamper tripwires, not cryptographic guarantees
  against a same-UID process inside a compromised sandbox. In particular:
  - These checks are point-in-time: there is an inherent hash-then-exec TOCTOU
    window between `BeforeStart` verifying the binary or `/etc/claude-code` and
    `proc.spawn` executing, and a lingering background job could plant and
    remove files between checks.
  - The in-sandbox verifiers execute via the sandbox's `python3` or `node`
    interpreter, and `/etc/claude-code` fingerprinting records symlink targets
    verbatim without following symlinks into target files.
  - A same-UID process can still locate a random config directory after
    creation.
  Real enforcement comes from the `I3`/`I4` sandbox isolation boundary, the
  external egress gateway policy, the absence of real credentials inside the
  sandbox, and host-side Zone 1 diff and promote gates.

## Remote Mode B Harness Home Isolation

For remote Mode B `claude-code` agents, the Zone 1 harness-home snapshot and
rehydration enforce a strict allowlist retaining only regular `*.jsonl` files
at any depth under `.claude/projects/<project>/` (plus their real directory
ancestors), and `BeforeStart` scrubs all other files under `/tmp/.yoke/home`
before every spawn or wake. On clean sandbox creation (never on reattached
sandboxes), `yoke` baselines:

- **Harness binary / npm package integrity:** if `realpath(bin)` is a native
  ELF binary, `yoke` hashes `realpath(bin)` directly. If `realpath(bin)` is a
  Node JS entry (`.js`/`.mjs`/`.cjs` or a `node` shebang), `yoke` locates the
  enclosing `package.json` (requiring a valid `version` and refusing any
  package root inside the harness home), queries the resolved `node` binary
  itself with `NODE_PATH=""` for `require('module').globalPaths` (covering
  `<node prefix>/lib/node`, `$HOME/.node_modules`, and `$HOME/.node_libraries`)
  plus `require('module')._nodeModulePaths(pkgRoot)`, computes a deterministic
  SHA-256 manifest of every regular file and symlink link target under the
  package root and every returned module-resolution directory (recording
  explicit absent markers so newly created directories trip verification, and
  failing closed on unreadable directories), and includes `realpath(node)` and
  its SHA-256. Symlinks in the manifest record only the link target string, not
  the target file's content. Any other shell or script wrapper fails closed at
  baseline. Mode B also strips caller `NODE_PATH`, sets `NODE_PATH=""` in the
  remote harness environment, and wipes `$HOME/.node_modules` and
  `$HOME/.node_libraries` (symlink-safely) in `BeforeStart`.
  - **Verification cost and Zone 1 stat-cache:** hashing large global
    `node_modules` trees from scratch on every turn would add per-turn I/O
    latency. At baseline, `yoke` records an in-memory Zone 1 per-file
    stat-cache `(dev, ino, size, mtime_ns, ctime_ns) -> sha256` on the live
    sandbox state (never persisted to or trusted from sandbox disk) and streams
    it via stdin to subsequent verifiers in the same sandbox lifetime. Regular
    files matching all five stat fields reuse the Zone 1 baseline digest
    without re-reading bytes; any overwrite, rename, `chmod`, or `utimes`
    backdating changes `ctime_ns` (or `ino`/`size`/`mtime_ns`) and forces a
    fresh read and hash check (failing closed with tamper on mismatch or
    error).
- **`/etc/claude-code` managed settings:** `yoke` computes a deterministic
  SHA-256 fingerprint of `/etc/claude-code` (recording only symlink link target
  strings without following symlinks into target files, and failing closed on
  unreadable directories) and emits a warning event
  (`remote.claude_managed_settings_writable_warning`) if `/etc/claude-code` or
  `/etc` is writable by the sandbox UID (or if the sandbox runs as root).

Both baselines are verified before every turn (`BeforeStart` on worker launch
or restart, and pre-turn verification when reusing an awake worker). A genuine
mismatch -- or a post-baseline `OSError` such as an unreadable (`0000`)
directory or file encountered during verification -- fails the current turn,
emits a tamper event, recycles the sandbox (snapshot-first) while preserving
queued inbox items for a fresh sandbox, and blocks the agent (`launch_failed`)
after 3 consecutive integrity failures across fresh sandboxes. Exec, transport,
and context errors are treated as transient retries with no tamper event and no
sandbox recycle.

Note on `/etc/claude-code` managed settings: Claude Code honors
`/etc/claude-code/managed-settings.json` (and `/etc/claude-code/managed-settings.d/`)
regardless of `--setting-sources ""`. Remote Mode B containers should run as a
non-root UID and/or never ship a writable `/etc/claude-code` directory so an
in-sandbox turn cannot plant system managed settings.

Note on auto-memory: Claude Code honours
`~/.claude/projects/<enc>/memory/MEMORY.md` regardless of `--setting-sources`.
Both the `BeforeStart` scrub and the snapshot allowlist drop it; it only
injects text into the agent's own context and grants no privilege.

For remote Mode B `opencode` agents, the Zone 1 harness-home snapshot (in both
in-sandbox walkers and host Go filtering) and rehydration enforce a strict
allowlist retaining only regular SQLite files `data/opencode/opencode.db`,
`data/opencode/opencode.db-wal`, and `data/opencode/opencode.db-shm` (plus
their real directory ancestors `data` and `data/opencode`), excluding
`data/opencode/snapshot/`, `data/opencode/shell/`, `state/`, `config/`,
`home/`, `cache/`, and all symlinks. Before every turn, `BeforeStart` scrubs
non-allowlisted paths under `/tmp/.yoke/home` (keeping a real
`data/opencode/shell/` directory unscrubbed within a single live sandbox
lifetime for background-job output retrieval, never across sleep/wake/recycle),
refuses symlinked DB or `-wal`/`-shm` sidecars, verifies the exact pinned
`opencode` SQLite `sqlite_master` schema DDL for `opencode v2.2.6` (any other
`opencode` version fails closed permanently as a `BadSpec` launch block with
`opencode_version_unsupported`, and any extra, missing, or altered table,
index, column, `DEFAULT` clause, `CHECK`/`GENERATED` definition, trigger, or
view fails closed), scrubs `opencode.db` permission grants and `schedule` table
rows fail-closed (with `PRAGMA trusted_schema = OFF`, verifying zero remaining
rows post-commit), and writes compiled policy into a fresh per-turn random
`O_EXCL` `XDG_CONFIG_HOME` directory outside the snapshot root. Across
sleep/wake and policy-tightening recycles, the `opencode.db` snapshot scrub
additionally executes `DELETE FROM job` and `DELETE FROM session_inbox` (with
the same pinned-schema check and post-commit zero-row verification) so stale
recovery jobs or queued session prompts cannot replay under a tightened policy.
If an agent carries a half-migrated or older-version `opencode.db` that fails
the pinned DDL check, `yoke` preserves the sandbox in `degraded` posture rather
than discarding work; operators recover with `yoke agents wake <id> --mode fresh`.

Residual on `opencode.db` content checking: while the exact DDL of all 24
tables and 21 indexes is pinned and `session_v2.permission`, `permission`,
`schedule`, and (on snapshot) `job` and `session_inbox` are actively scrubbed,
row contents in `project.commands`, `instruction_entry`, `instruction_state`,
`kv`, and `credential` are DDL-pinned only and not content-checked; real
enforcement for any text or metadata stored there comes from the sandbox
isolation boundary, egress gateway policy, and Zone 1 diff/promote gates.

For remote Mode B `agy` agents, the Zone 1 harness-home snapshot (in both
in-sandbox Python/Node walkers and host Go filtering) and rehydration enforce a
strict allowlist retaining only regular SQLite conversation files matching
`.gemini/antigravity-cli/conversations/<valid-id>.db`, `.db-wal`, and `.db-shm`
(plus their real directory ancestors), excluding `.gemini/config/`,
`hooks.json`, `agents/`, `worktrees/`, `brain/`, `cache/`, and all symlinks.
Before every turn, `BeforeStart` wipes all non-allowlisted paths under
`/tmp/.yoke/home`, re-enumerates outside-workspace sibling directories along
the `/` -> `workDir` chain, pulls the pinned conversation DB (and optional
`.db-wal`, never `.db-shm`) into Zone 1 for canonical Go
`ScrubAndVerifyConversationDB` verification against Zone 1's
`agy_conversation_guards` (`1.5.31`/`1.5.32`/`1.6.1` exact DDL pin, `PRAGMA quick_check`,
exact remote `IsoHome` agent-source URI pin, strict recursive protobuf
allowlist, `MainBlobSHA256` byte-pin, and `steps.permissions` scrub),
unconditionally pushes the verified DB bytes back atomically
(`O_CREAT|O_EXCL|O_NOFOLLOW`, unlinking `-wal`/`-shm` and verifying post-rename
size and SHA-256), writes compiled `settings.json` (with `<HOME>/.gemini` and
sibling-directory write/edit denies) and static `deny-subagent.sh` into a
fresh per-turn random `O_EXCL` directory outside `HOME` and the workspace,
regenerates the per-conversation custom main agent and `PreToolUse` deny hook,
verifies the `agy` binary SHA-256 baseline, and runs the remote workspace
extension scan against Zone 1's verified baseline. Missing `.db` when a Zone 1
guard exists or orphan `-wal`/`-shm` sidecars fail closed with
`untrusted_harness_config`. Note that within a single sandbox lifetime when a
shell tool is enabled, `BeforeStart` verification is point-in-time: a running
same-UID process could modify files after `BeforeStart` finishes; hard
in-sandbox OS isolation awaits per-process non-root UID support in the sandbox
driver.

Run `yoke doctor` to inspect the active local isolation level and see warnings
whenever the daemon falls back to I1 or has non-retired agents running at
I0/I1.
