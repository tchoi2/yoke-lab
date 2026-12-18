# `yoke-arp-driver` (`drivers/arp`)

Standalone nested Go module (`github.com/tchoi2/yoke/drivers/arp`) implementing
an out-of-process `yoke.sandbox.driver/v1` stdio NDJSON JSON-RPC 2.0 driver for
the ARP control plane and `sandboxd` data plane on top of
`github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go`.

## Module Isolation

- Root `github.com/tchoi2/yoke` has **zero** dependency on `drivers/arp` or any
  `github.com/scaleapi/...` module.
- `drivers/arp` imports only the stdlib-only public protocol package
  `github.com/tchoi2/yoke/pkg/sandboxdriver` via
  `replace github.com/tchoi2/yoke => ../..` (zero imports of root `internal/...`
  packages), so any protocol change that breaks the driver fails to compile
  while keeping wire types, NDJSON framing, and server shutdown semantics single-sourced.
- Non-test driver code talks through `*scalesandbox.Client` and
  `*scalesandbox.DataPlane`, with `proc.go` using the `dp.Clients().Process`
  escape hatch for `proc.spawn` bidirectional non-PTY streaming (zero direct
  `net/http` or `gen/cpapi` imports).

Sleep tier (suspend/resume) requirements for ARP: [`docs/sleep-tier-requirements.md`](docs/sleep-tier-requirements.md).

## Building

Requires access to private `github.com/scaleapi/*` Go modules:

```bash
cd drivers/arp
GOPRIVATE=github.com/scaleapi/* CGO_ENABLED=0 go build -o /tmp/yoke-arp-driver ./cmd/yoke-arp-driver
/tmp/yoke-arp-driver --version
```

Diagnostics are written strictly to `stderr`; `stdout` carries only NDJSON
JSON-RPC 2.0 frames. Stdin EOF, `SIGINT`, or `SIGTERM` triggers parallel
teardown of all active sandboxes created during the session (30 s budget).

## Advertised Capabilities and Fail-Closed Boundaries

- **Handshake:** `name: "arp"`, `protocol_version: "yoke.sandbox.driver/v1"`,
  `keepalive_interval_sec: 60`, `capabilities.exec/upload/download/manifest/sandbox_list/pty/proc_spawn: true`,
  `suspend_resume/push_state: false`, `path_policy: "none"` (enforces workspace
  containment `-32005`, not per-path `ro_paths`/`denied_paths`), and
  `git_workspace` omitted (`SupportsGitWorkspace() == true`).
- **Optional extensions:** `stream_resume` (`stream.attach` -> `-32002`) is
  unadvertised. `named_egress_profiles` and `egress_credential_injection` are
  advertised (`true`) **only** when at least one profile is configured via
  `YOKE_ARP_EGRESS_PROFILES` / `--egress-profiles` or
  `YOKE_ARP_EGRESS_PROFILES_FILE` / `--egress-profiles-file` (along with the
  sorted profile names in `HandshakeResp.egress_profiles`). With no profiles
  configured, both remain `false` and reject requests with `-32002`.
- **Egress policy:** `network.block_direct_egress` on a VM target and any
  non-empty `network.allowed_domains` are rejected fail-closed with `-32002`
  before any control-plane call. Named profiles attach pre-authored ARP
  OutboundPolicies through `external_access` (plus `egress_mode=node_gateway`
  for containers) and verify control-plane readback fail-closed before readiness
  succeeds.
- **In-sandbox git ergonomics:** The driver sets `GIT_TERMINAL_PROMPT=0` in the
  sandbox environment (create, exec, PTY, and `proc.spawn`) so unauthenticated
  git operations fail fast instead of hanging for interactive credentials. No
  git credential helper is configured inside the sandbox.
- **Process lifecycle on driver restart:** Active `proc.spawn` processes are
  terminated on `sandbox.destroy` and driver graceful shutdown; processes
  orphaned by an abrupt driver restart keep running inside the remote sandbox
  until that sandbox is destroyed.
- **Control-plane attestation:** Isolation tier and runtime are derived strictly
  from control-plane readback via `scalesandbox.AttestFromControlPlane` and
  `scalesandbox.Reattest` (zero guest probes). Separately, once attestation has
  succeeded and sandboxd is connected, `sandbox.create` runs one `id -u` probe and
  reports the result as `effective_uid` (parsed strictly as a non-negative
  integer; any failure or other output reports it as unknown; the value is produced by a binary
  the image controls, so it is a misconfiguration guard, not a defense against a hostile image). Containers require
  `security_profile=untrusted` (`I3`/`gvisor`); VMs require
  `guest_service=sandboxd` (`I4`/`kvm`).
- **Default `work_dir`:** `/workspace` for containers and
  `/home/sandbox/workspace` for Linux VMs (Linux VMs run `sandboxd` as non-root
  `sandbox`), overridable via `YOKE_ARP_WORK_DIR` / `--work-dir` or per-request
  `sandbox.create` `work_dir`.
- **Non-root images:** the container runs as the image `USER` (the control plane
  sets no `securityContext`), so images without a `USER` line, such as
  `node:22-bookworm` and `python:3.12`, run as `uid=0`. A non-root image
  (verified on staging: `cimg/node:22.12`, `uid=1001`) cannot create the default
  `/workspace`; `sandbox.create` then fails, reaps the sandbox, and names
  `YOKE_ARP_WORK_DIR`. Set it to a directory that user can write, for example
  `YOKE_ARP_IMAGE=cimg/node:22.12 YOKE_ARP_WORK_DIR=/home/circleci/workspace`.
  `HOME` and `/tmp` are writable for that user, and yoke's Mode B harness home
  and installs live under `/tmp/.yoke`. Pair it with
  `execution.sandbox.root_policy = "require_non_root"` to refuse root sandboxes.
  `defaultContainerImage` stays `python:3.12` for backwards compatibility.

## Environment Variables and CLI Flags

All backend endpoints and credentials are loaded strictly from host environment
variables or CLI flags and are never forwarded into sandboxes. There is no
built-in default control-plane URL (pass e.g.
`SANDBOX_BASE_URL=https://example.invalid/v0beta1/sandbox` or
`<control-plane-base-url>`). Passing `SANDBOX_AUTH_HEADER="x-jwt-payload: ..."`
fails fast at startup with exit code **2** without echoing the header value.

| Env var | CLI flag | Default | Notes |
| --- | --- | --- | --- |
| `SANDBOX_BASE_URL` | `--base-url` | *(required)* | Control-plane sandbox API base URL (`<control-plane-base-url>`) |
| `SANDBOX_API_TOKEN_FILE` | `--token-file` | *(unset)* | Rotating bearer token file (auth precedence 1); `--token-file` overrides env auth |
| `SANDBOX_API_KEY_FILE` | — | *(unset)* | Rotating API key file (auth precedence 2) |
| `SANDBOX_API_TOKEN` | — | *(unset)* | Static bearer token (auth precedence 3) |
| `SANDBOX_API_KEY` | — | *(unset)* | Static API key (auth precedence 4) |
| `SANDBOX_AUTH_HEADER` | — | *(unset)* | Custom static `Header-Name: value` (auth precedence 5); rejects forbidden headers such as `x-jwt-payload` with exit code **2** |
| `SANDBOX_ACCOUNT_ID` | — | *(unset)* | Sent as `x-selected-account-id` and `x-tenant-id` |
| `SANDBOX_TENANT_ID` | — | *(unset)* | Legacy fallback when `SANDBOX_ACCOUNT_ID` is unset |
| `SANDBOX_DATA_PLANE_BASE_URL` | — | *(unset)* | Optional scheme+host+port override for path-form `data_plane_url` values |
| `SANDBOX_DATA_PLANE_AUTH` | — | `false` | Forward auth and tenant headers to `sandboxd` when `1`/`true`/`yes` |
| `SANDBOXD_CA_BUNDLE` | — | *(unset)* | PEM CA bundle path for data-plane TLS verification |
| `SANDBOX_TEAM` | `--team` | *(required)* | Attribution team label attached to every sandbox; missing exits **2** |
| `SANDBOX_CUSTOMER` | `--customer` | *(required)* | Attribution customer label attached to every sandbox; missing exits **2** |
| `SANDBOX_PRODUCT` | `--product` | `yoke` | Attribution product label attached to every sandbox |
| `YOKE_ARP_SANDBOX_TYPE` | `--sandbox-type` | `container` (`auto` if VM image set) | Runtime mode: `container` (`["I3"]`), `vm` (`["I4"]`), or `auto` (`["I3","I4"]`) |
| `YOKE_ARP_IMAGE` | `--image` | `python:3.12` | Container image (should provide `/bin/sh`, `git`, and `python3`) |
| `YOKE_ARP_VM_IMAGE` | `--vm-image` | *(unset)* | Linux VM image enabling `I4` |
| `YOKE_ARP_WORK_DIR` | `--work-dir` | `/workspace` (containers), `/home/sandbox/workspace` (Linux VMs) | Default workspace directory created inside each sandbox |
| `YOKE_ARP_EGRESS_MODE` | `--egress-mode` | *(unset)* | Optional default container egress mode (`node_gateway`) |
| `YOKE_ARP_EGRESS_PROFILES` | `--egress-profiles` | *(unset)* | Named egress profile map (`profile=ref[,ref...]` entries separated by `;`; empty RHS = container deny-all, rejected on VMs) |
| `YOKE_ARP_EGRESS_PROFILES_FILE` | `--egress-profiles-file` | *(unset)* | JSON file mapping profile names to arrays of ARP OutboundPolicy refs (`{profile: [refs]}`) |
| `YOKE_ARP_GATEWAY_CA_PATH` | `--gateway-ca-path` | *(auto-discovered)* | Path inside sandbox to the egress gateway CA PEM bundle reported in `effective_egress.gateway_ca_path` (forwarded by `yoke` as `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, and `GIT_SSL_CAINFO` for Mode B harnesses and `GIT_SSL_CAINFO` for Mode A remote exec/shell) |
| `YOKE_ARP_TIMEOUT_SECONDS` | -- | `1800` | Driver `lifecycle.timeout_seconds` TTL (shorter than the 86400 s control-plane default) |
| `YOKE_ARP_READY_TIMEOUT_SECONDS` | — | `300` | Max seconds to wait for control-plane running + data-plane readiness |
| `YOKE_ARP_RUN_ID` | — | `run-<random>` | `yoke-driver-run` hygiene label value |
| `YOKE_ARP_REJECT_SECRET_ENV` | `--reject-secret-env` | `false` | Return `-32007` on forbidden env vars instead of scrubbing |
| — | `--version` | `false` | Print driver and protocol version to `stderr` and exit |

## Named Egress Profiles and Credential Injection

> **Status:** Named egress profiles (`external_access` attachment and in-sandbox gateway verification) are not yet verified live on ARP.

Credentialed egress for ARP sandboxes goes strictly through ARP's node gateway:
an operator-authored ARP Secret (`${secret.<name>}`) referenced by an
operator-authored OutboundPolicy attached at sandbox create via
`external_access`. `yoke` never sees, stores, or forwards credential values and
never authors policies or secrets.

### Configuration Format

Configure profile-to-policy mappings via env var / CLI flag or JSON file:

```bash
# Semicolon-separated profile=ref[,ref...] entries.
# An empty right-hand side defines an explicit deny-all profile for containers
# (external_access=[] + node_gateway); empty-ref profiles are rejected on VMs.
export YOKE_ARP_EGRESS_PROFILES="git-ro=my-git-ro@3,my-pkgs;offline="
```

Or point `YOKE_ARP_EGRESS_PROFILES_FILE` / `--egress-profiles-file` at a JSON
object mapping profile names to string arrays:

```json
{
  "git-ro": ["my-git-ro@3", "my-pkgs"],
  "offline": []
}
```

All entries and ARP policy refs (`name` or `name@rev`, where `rev` is a
positive integer) are parsed and validated at startup. Any malformed entry,
invalid ref, or duplicate profile/policy name exits immediately with code **2**.

### Fail-Closed Rules

- **Unknown profile:** Rejected with `-32002` (`ErrNotSupported`), naming the
  requested profile and listing configured profile names. Never falls back to
  bare egress.
- **Credential delegation:** `network.delegate_egress_credentials=true` requires
  a non-empty `network.egress_profile`; requests without one fail closed with
  `-32002`.
- **Dynamic allowlists:** Non-empty `network.allowed_domains` stays rejected
  with `-32002` because ARP requires pre-authored OutboundPolicies.
- **Deny-all profiles on VMs:** Empty-ref profiles (such as `offline=`) require
  container `egress_mode=node_gateway` to enforce deny-all; on a VM target
  (`vm` mode or `auto` mode at `I4`), attaching `external_access=[]` leaves the
  VM's default egress, so empty-ref profiles are rejected fail-closed with
  `-32002` before any control-plane call.
- **Post-ready readback:** After `WaitReady`, the driver reads back
  `external_access` and, for containers, `egress_mode == "node_gateway"`. ARP
  returns attached policies as qualified names (`<namespace>/<name>`) without a
  revision suffix, so readback matching is order-insensitive on the policy name
  after the last `/` (when a revision `@rev` is present on readback, pinned
  refs also require an exact revision match; missing, extra, empty, or
  malformed readback entries always fail closed). On any mismatch, the sandbox
  is immediately destroyed and a permanent `-32002` (`ErrNotSupported`) error
  is returned.
- **Control-plane 400/403 errors:** HTTP 400 (such as
  `outbound_policy_host_conflict` or missing gateway pool) and HTTP 403 (such as
  secret-read denied) surface ARP's scrubbed `code` and `reason` and are
  classified as definite/non-retryable errors.
- **Lifecycle and reattach:** The profile name persisted on the environment row
  is reapplied across wake, snapshot rehydrate, and driver-recovery auto-retry.
  Editing a profile while an agent sleeps takes effect on the next sandbox
  creation. On daemon-crash reattach (`sandbox.status` with `remote_ref` and
  `egress_profile`), the live sandbox's readback `external_access` (and
  `egress_mode` for containers) is verified against the profile's current refs;
  any mismatch marks the environment `degraded` with an explicit reason instead
  of silently adopting the sandbox.

### Recommended OutboundPolicy Shapes

All names below are generic placeholders; author your own secrets and policies
in ARP and map them to profile names in your host driver configuration.

1. **Read-only Git (`my-git-ro`):**
   - Domain rule for `github.com` (or your git host) with route matchers
     (`match_methods` + `match_paths`) allowing **only** `GET */info/refs` and
     `POST */git-upload-pack`.
   - Attach a `dynamic_credential` output header injecting `Authorization` from
     `${secret.<my-git-ro-secret>}` for private repos.
   - Sandboxes clone/fetch plain `https://github.com/<owner>/<repo>.git` with
     `GIT_TERMINAL_PROMPT=0` and no credential helper. Push (`git-receive-pack`)
     is refused at the gateway; pushing remains host-side through
     `yoke agents promote`.
2. **Package Registries (`my-pkgs`):**
   - Read-only domain rules for `proxy.golang.org`, `pypi.org` and
     `files.pythonhosted.org`, and `registry.npmjs.org` (`GET`/`HEAD`).
   - Note on scoped npm packages: npm clients encode `@scope/pkg` as
     `@scope%2Fpkg` in registry URLs, so use host-level scoping (or match rules
     that account for `%2F`) rather than path-segment prefix rules when allowing
     scoped npm packages.
3. **Model API (`my-model-api`):**
   - Domain rule for the model provider API host with a route output header
     (`x-api-key` or `authorization`) referencing `${secret.<my-model-secret>}`.
   - The harness inside the sandbox receives only a non-secret placeholder key
     value; the gateway overwrites the header at egress with the real secret.

## Own-403 Stderr Warnings and Per-Process Ownership

- `ARPDriver` routes `scalesandbox.ClientConfig.WarningLogger` to driver
  `stderr` with prefix `yoke-arp-driver: `. Under fine-grained access control,
  an HTTP 403 on `DELETE` for a sandbox owned by the current driver instance is
  treated as already gone while emitting an explicit warning on `stderr` (never
  echoing credentials or account IDs).
- Ownership is tracked **in-memory per process** (scoped to the live
  `*scalesandbox.Client` instance) and does **not** persist across driver
  restarts. After a restart, a `DELETE` returning HTTP 403 surfaces as an error
  rather than being swallowed, ensuring auth/account misconfigurations and
  foreign IDs fail loudly.

## CI and Testing

`drivers/arp` is intentionally excluded from `yoke`'s GitHub Actions CI because
fetching `github.com/scaleapi/*` requires private module credentials; root
`yoke` CI builds and tests with zero `scaleapi` credentials or dependencies.

Run the local verification gate (`gofmt`, `go vet`, and `go test -race`) from
the repository root:

```bash
GOPRIVATE=github.com/scaleapi/* just driver-arp-check
```

Or run checks directly inside `drivers/arp/`:

```bash
cd drivers/arp
GOPRIVATE=github.com/scaleapi/* go vet ./...
GOPRIVATE=github.com/scaleapi/* go test -race -count=1 ./...
```
