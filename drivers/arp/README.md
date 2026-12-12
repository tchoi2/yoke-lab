# `tawl-arp-driver` (`drivers/arp`)

Standalone nested Go module (`github.com/tchoi2/tawl/drivers/arp`) implementing
an out-of-process `tawl.sandbox.driver/v1` stdio NDJSON JSON-RPC 2.0 driver for
the ARP control plane and `sandboxd` data plane on top of
`github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go`.

## Module Isolation

- Root `github.com/tchoi2/tawl` has **zero** dependency on `drivers/arp` or any
  `github.com/scaleapi/...` module.
- `drivers/arp` imports only the stdlib-only public protocol package
  `github.com/tchoi2/tawl/pkg/sandboxdriver` via
  `replace github.com/tchoi2/tawl => ../..` (zero imports of root `internal/...`
  packages), so any protocol change that breaks the driver fails to compile
  while keeping wire types, NDJSON framing, and server shutdown semantics single-sourced.
- Non-test driver code talks exclusively through `*scalesandbox.Client` and
  `*scalesandbox.DataPlane` (zero direct `net/http`, `sandboxd-client-go`, or
  `gen/cpapi` imports).

## Building

Requires access to private `github.com/scaleapi/*` Go modules:

```bash
cd drivers/arp
GOPRIVATE=github.com/scaleapi/* CGO_ENABLED=0 go build -o /tmp/tawl-arp-driver ./cmd/tawl-arp-driver
/tmp/tawl-arp-driver --version
```

Diagnostics are written strictly to `stderr`; `stdout` carries only NDJSON
JSON-RPC 2.0 frames. Stdin EOF, `SIGINT`, or `SIGTERM` triggers parallel
teardown of all active sandboxes created during the session (30 s budget).

## Advertised Capabilities and Fail-Closed Boundaries

- **Handshake:** `name: "arp"`, `protocol_version: "tawl.sandbox.driver/v1"`,
  `keepalive_interval_sec: 60`, `capabilities.exec/upload/download/pty: true`,
  `suspend_resume/push_state: false`, `path_policy: "none"` (enforces workspace
  containment `-32005`, not per-path `ro_paths`/`denied_paths`), and
  `git_workspace` omitted (`SupportsGitWorkspace() == true`).
- **Unadvertised extensions:** `stream_resume` (`stream.attach` -> `-32002`),
  `named_egress_profiles` (`network.egress_profile` -> `-32002`), and
  `egress_credential_injection` (`network.delegate_egress_credentials` ->
  `-32002`) are intentionally unadvertised so conformance runs skip them
  cleanly.
- **Egress policy:** `network.block_direct_egress` on a VM target and any
  non-empty `network.allowed_domains` are rejected fail-closed with `-32002`
  before any control-plane call. Container `node_gateway` egress is verified
  against control-plane readback before readiness succeeds.
- **Control-plane attestation:** Isolation tier and runtime are derived strictly
  from control-plane readback via `scalesandbox.AttestFromControlPlane` and
  `scalesandbox.Reattest` (zero guest probes). Containers require
  `security_profile=untrusted` (`I3`/`gvisor`); VMs require
  `guest_service=sandboxd` (`I4`/`kvm`).
- **Default `work_dir`:** `/workspace` for containers and
  `/home/sandbox/workspace` for Linux VMs (Linux VMs run `sandboxd` as non-root
  `sandbox`), overridable via `TAWL_ARP_WORK_DIR` / `--work-dir` or per-request
  `sandbox.create` `work_dir`.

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
| `SANDBOX_PRODUCT` | `--product` | `tawl` | Attribution product label attached to every sandbox |
| `TAWL_ARP_SANDBOX_TYPE` | `--sandbox-type` | `container` (`auto` if VM image set) | Runtime mode: `container` (`["I3"]`), `vm` (`["I4"]`), or `auto` (`["I3","I4"]`) |
| `TAWL_ARP_IMAGE` | `--image` | `python:3.12` | Container image (should provide `/bin/sh`, `git`, and `python3`) |
| `TAWL_ARP_VM_IMAGE` | `--vm-image` | *(unset)* | Linux VM image enabling `I4` |
| `TAWL_ARP_WORK_DIR` | `--work-dir` | `/workspace` (containers), `/home/sandbox/workspace` (Linux VMs) | Default workspace directory created inside each sandbox |
| `TAWL_ARP_EGRESS_MODE` | `--egress-mode` | *(unset)* | Optional default container egress mode (`node_gateway`) |
| `TAWL_ARP_TIMEOUT_SECONDS` | — | `1800` | Driver `lifecycle.timeout_seconds` TTL (shorter than the 86400 s control-plane default) |
| `TAWL_ARP_READY_TIMEOUT_SECONDS` | — | `300` | Max seconds to wait for control-plane running + data-plane readiness |
| `TAWL_ARP_RUN_ID` | — | `run-<random>` | `tawl-driver-run` hygiene label value |
| `TAWL_ARP_REJECT_SECRET_ENV` | `--reject-secret-env` | `false` | Return `-32007` on forbidden env vars instead of scrubbing |
| — | `--version` | `false` | Print driver and protocol version to `stderr` and exit |

## Own-403 Stderr Warnings and Per-Process Ownership

- `ARPDriver` routes `scalesandbox.ClientConfig.WarningLogger` to driver
  `stderr` with prefix `tawl-arp-driver: `. Under fine-grained access control,
  an HTTP 403 on `DELETE` for a sandbox owned by the current driver instance is
  treated as already gone while emitting an explicit warning on `stderr` (never
  echoing credentials or account IDs).
- Ownership is tracked **in-memory per process** (scoped to the live
  `*scalesandbox.Client` instance) and does **not** persist across driver
  restarts. After a restart, a `DELETE` returning HTTP 403 surfaces as an error
  rather than being swallowed, ensuring auth/account misconfigurations and
  foreign IDs fail loudly.

## CI and Testing

`drivers/arp` is intentionally excluded from `tawl`'s GitHub Actions CI because
fetching `github.com/scaleapi/*` requires private module credentials; root
`tawl` CI builds and tests with zero `scaleapi` credentials or dependencies.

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
