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

- **Encoded path-segment rejection**: any request targeting `/v1/` whose raw
  path or request URI path contains an encoded slash (`%2F` / `%2f`) or encoded
  dot (`%2E` / `%2e`) is rejected with `400 Bad Request` before routing.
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
  `POST /ui/sessions/{id}/schedules`, and `DELETE /ui/schedules/{id}` reject
  all `agent:` callers (`403`) and require either `Authorization: Bearer` or a
  valid `yoke_ui_session` cookie paired with its matching per-login CSRF token.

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

## Remote Mode B In-Sandbox Policy Boundary

In remote Mode B (`claude-code` and `opencode` running inside an `I3`/`I4`
sandbox), an agent that has executed shell commands controls everything owned
by its UID inside that sandbox for the remainder of that sandbox lifetime
(including background processes, which Mode B preserves across turns).

- **Sandbox lifetime is the trust boundary:** within a single live sandbox,
  in-sandbox harness policy enforcement is only as strong as the loosest
  earlier turn executed in that sandbox lifetime. When a turn's effective
  policy is tighter than any earlier turn in the current sandbox (such as
  newly denied tools, narrowed allowed tools, read-only/plan mode, or narrowed
  workspace paths) -- or when a persisted Mode B sandbox is reattached after a
  daemon restart with unknown prior history -- `yoke` snapshots after quiesce,
  destroys the sandbox, and wakes into a fresh sandbox before running the turn.
- **Tripwires vs real enforcement:** per-turn random `O_EXCL` config
  directories, `opencode.db` permission scrubbing, and pre-spawn binary
  SHA-256 verification are defense-in-depth hygiene and tamper tripwires, not
  cryptographic guarantees against a same-UID process inside a compromised
  sandbox. In particular, there is an inherent hash-then-exec TOCTOU window
  between `BeforeStart` hashing the harness binary and `proc.spawn` executing
  it, and a same-UID process can still locate a random config directory after
  creation. Real enforcement comes from the `I3`/`I4` sandbox isolation
  boundary, the external egress gateway policy, the absence of real credentials
  inside the sandbox, and host-side Zone 1 diff and promote gates.

## Remote Mode B Harness Home Isolation

For remote Mode B `claude-code` agents, the Zone 1 harness-home snapshot and
rehydration enforce a strict allowlist retaining only regular `*.jsonl` files
at any depth under `.claude/projects/<project>/` (plus their real directory
ancestors), and `BeforeStart` scrubs all other files under `/tmp/.yoke/home`
before every spawn or wake.

Note on auto-memory: Claude Code honours
`~/.claude/projects/<enc>/memory/MEMORY.md` regardless of `--setting-sources`.
Both the `BeforeStart` scrub and the snapshot allowlist drop it; it only
injects text into the agent's own context and grants no privilege.

For remote Mode B `opencode` agents, the Zone 1 harness-home snapshot (in both
in-sandbox walkers and host Go filtering) and rehydration enforce a strict
allowlist retaining only regular SQLite files `data/opencode/opencode.db`,
`data/opencode/opencode.db-wal`, and `data/opencode/opencode.db-shm` (plus
their real directory ancestors `data` and `data/opencode`), excluding
`data/opencode/snapshot/`, `state/`, `config/`, `home/`, `cache/`, and all
symlinks. Before every turn, `BeforeStart` scrubs all non-allowlisted paths
under `/tmp/.yoke/home`, refuses symlinked DB or `-wal`/`-shm` sidecars,
scrubs `opencode.db` permission grants fail-closed, and writes compiled policy
into a fresh per-turn random `O_EXCL` `XDG_CONFIG_HOME` directory outside the
snapshot root.

Run `yoke doctor` to inspect the active local isolation level and see warnings
whenever the daemon falls back to I1 or has non-retired agents running at
I0/I1.
