---
type: design
title: Remote sandbox driver protocol (tawl.sandbox.driver/v1)
description: Published stdio NDJSON JSON-RPC 2.0 protocol for out-of-process remote sandbox drivers, fail-closed I3/I4 isolation enforcement, Zone 1 liveness supervision, zero-secret env boundary, and reusable conformance testing.
status: active
audience: eng
scope: public
drafted: 2026-12-09
---

# Remote sandbox driver protocol (`tawl.sandbox.driver/v1`)

`tawl` decouples Zone 1 control-plane supervision from remote container and microVM backends behind a published, versioned out-of-process driver protocol. External driver repositories depend strictly on the public `pkg/sandboxdriver` packages—using only the Go standard library and importing zero `internal/` packages—and run as standalone subprocesses managed by `internal/sandbox/remote`.

Related documents:
- Workspaces, checkpoints, `GitBundleStore` (C3), `WorkspaceExecutor` (C2), and four-layer trust model: [workspaces-and-security.md](./workspaces-and-security.md)
- Local Linux `I2` jail baseline: [local-jail-i2.md](./local-jail-i2.md)
- Architecture hub: [README.md](./README.md)

---

## 1. Public package boundary

| Package | Role | Dependency posture |
| --- | --- | --- |
| `pkg/sandboxdriver` | Wire protocol constants, typed requests/responses/notifications, NDJSON JSON-RPC 2.0 framing, `SanitizeSandboxEnv` / `ValidateSandboxEnv`, `Client`, and `Server`. | Go standard library only; zero `internal/` imports. |
| `pkg/sandboxdriver/conformance` | Reusable compliance suite (`Run` and `RunGoTest`) executable against any external driver binary. | Go standard library + `pkg/sandboxdriver` only. |
| `pkg/sandboxdriver/fakedriver` | Self-contained directory-backed fake driver with real command execution, file/bundle transfers, PTY streaming, keepalives, and deterministic fault-injection flags. | Go standard library + `pkg/sandboxdriver` only. |

Thin executable entrypoints are provided as `cmd/tawl-fake-sandbox-driver` and `tawl __fake-sandbox-driver` for subprocess integration testing without external infrastructure.

---

## 2. Transport and framing

- **Protocol version:** `ProtocolVersion = "tawl.sandbox.driver/v1"`.
- **Transport:** **NDJSON JSON-RPC 2.0 over stdio**. Every message is a single JSON object terminated by `\n` on the driver's `stdin` (control plane -> driver) and `stdout` (driver -> control plane).
- **Frame bounds & strict decoding:** Both `FrameReader` and `FrameWriter` enforce a configurable per-line ceiling (`DefaultMaxMessageBytes = 64 MiB`). `FrameReader` returns `ErrLimitExceeded` immediately once a frame exceeds the limit without waiting for a trailing `\n`, preventing stalled drivers from wedging the read loop. `Client` rejects missing or `null` JSON-RPC `result` payloads whenever a typed response is expected, and enforces bounded Zone 1 buffers for pending notifications and PTY streams.
- **Diagnostics (`stderr`):** Driver `stderr` is captured strictly in a bounded diagnostic buffer for logging and error context; `stderr` is never parsed as JSON-RPC.
- **Multiplexing:** Requests carry numeric JSON-RPC `id` values and execute concurrently on the driver `Server`. Server-to-client notifications omit `id` and are delivered in FIFO order on the client.

---

## 3. Methods and notifications

### Standard RPC methods

| Method | Purpose | Key fields / behaviour |
| --- | --- | --- |
| `driver.handshake` | Negotiate protocol version and capabilities. | Client sends `protocol_version`, `client_name`, `client_version`. Driver returns `protocol_version`, `name`, `driver_version`, `isolation_levels` (e.g. `["I3", "I4"]`), `capabilities` (`exec`, `upload`, `download`, `pty`, `suspend_resume`, `push_state`), and `keepalive_interval_sec`. Mismatched versions return `-32001` (`ErrUnsupportedVersion`). |
| `sandbox.create` | Provision a remote sandbox. | Accepts `sandbox_id`, `min_isolation`, `work_dir`, `ro_paths`, `denied_paths`, `limits`, `network`, and scrubbed `env`. Returns `sandbox_id`, `realized_isolation` (`"I3"`/`"I4"`), `state` (`"running"`), `remote_ref`, and `work_dir`. |
| `sandbox.status` | Query authoritative sandbox state. | Returns `sandbox_id`, `state` (`"running" \| "stopped" \| "crashed" \| "suspended" \| "unknown"`), optional `exit_code`, `detail`, and `observed_at`. |
| `sandbox.destroy` | Tear down a sandbox cleanly. | Strictly idempotent; returns `{sandbox_id, destroyed: true}` even when already destroyed. |
| `sandbox.suspend` / `sandbox.resume` | Optional sandbox suspension and resumption. | Returns `-32002` (`ErrNotSupported`) when `capabilities.suspend_resume` is `false`. |
| `exec.run` | Bounded C2 command execution. | Accepts `sandbox_id`, `argv`, `cwd`, scrubbed `env`, `timeout_ms`, `stdin_b64`, and `max_output_bytes`. Returns `exit_code`, `stdout_b64`, `stderr_b64`, `truncated`, and `duration_ms`. |
| `fs.read` / `fs.write` / `fs.edit` | Bounded C2 file operations. | Normalizes paths within the workspace root, rejects traversal and escaping symlinks (`-32005`), writes atomically, and rejects missing or ambiguous edits unless `replace_all` is set. |
| `fs.upload` | Bounded C2 file or git bundle upload. | Accepts `dest_path`, `data_b64`, `mode`, optional `sha256`, and `is_bundle`. Enforces path-traversal, symlink, and SHA-256 integrity checks. |
| `fs.download` | Bounded C2 file, working-tree snapshot, or git bundle download. | Supports `as_git_bundle: true` (returns `data_b64` + `sha256`, validating `base_ref` against CLI flag injection) and structured entry walks (`entries` + `sha256` without following symlinks, preserving modes, symlink targets, untracked/ignored files, and `.git/` internals when `include_git_internals: true`). Zone 1 independently enforces decoded byte limits and verifies `sha256` digests on every regular file (including empty files). |
| `pty.open` / `pty.write` / `pty.resize` / `pty.close` | Interactive C2 PTY streaming over RPC. | Routes interactive terminal sessions strictly through the driver RPC stream (never external `sshd`). |
| `stream.keepalive` | Application-level keepalive heartbeat. | Accepts `{seq, sent_at}` and returns `{seq, received_at}` to keep long-lived remote connections alive across network load balancers with fixed idle TCP timeouts. |

### Server-to-client notifications

| Notification | Payload | Purpose |
| --- | --- | --- |
| `pty.output` | `{sandbox_id, pty_id, data_b64}` | Ordered stdout/stderr chunks from an active PTY. |
| `pty.exit` | `{sandbox_id, pty_id, exit_code, error?}` | Terminal exit status for an active PTY. |
| `sandbox.state` | `{sandbox_id, state, exit_code?, detail?, observed_at}` | Authoritative state transitions pushed when `capabilities.push_state` is `true`. |
| `stream.keepalive` | `{seq, sent_at}` | Optional server-originated keepalive heartbeat. |

---

## 4. Error codes

| Code | Sentinel error | Meaning |
| --- | --- | --- |
| `-32700` | — | JSON parse error |
| `-32600` | — | Invalid JSON-RPC request |
| `-32601` | — | Method not found |
| `-32602` | — | Invalid method parameters |
| `-32603` | — | Internal driver error |
| `-32001` | `ErrUnsupportedVersion` | Protocol version mismatch during `driver.handshake` |
| `-32002` | `ErrNotSupported` | Optional method not supported by this driver |
| `-32003` | `ErrNotFound` | Referenced sandbox or PTY does not exist |
| `-32004` | `ErrInsufficientIsolation` | Driver cannot satisfy requested `min_isolation` |
| `-32005` | `ErrPathViolation` | Path traversal, escaping symlink, or forbidden path |
| `-32006` | `ErrLimitExceeded` | Transfer, frame, or output limit exceeded |
| `-32007` | `ErrSecretRejected` | Forbidden credential environment variable rejected |

`RPCError.Unwrap()` maps `-32001` through `-32007` back to the exported sentinel errors so `errors.Is` works transparently across the stdio process boundary.

---

## 5. Keepalives, isolation, supervision, and secret boundaries

### Application keepalives (60–120 s)

Production clients validate `KeepaliveInterval` within `[60s, 120s]` (`DefaultKeepaliveInterval = 60s`) via `ValidateKeepaliveInterval`. Once `driver.handshake` completes, `Client` periodically transmits `stream.keepalive` requests on the configured cadence so long-running `exec.run` and `pty.*` streams survive load-balancer idle timeouts. If consecutive keepalive probes fail or time out (`MaxMissedKeepalives`, default `2`), `Client` fails closed with `ErrDriverLost`, terminates the wedged driver subprocess tree, marks `remote.Provider` unhealthy, and transitions tracked sandboxes to `StateUnknown`. Short intervals require explicitly setting `AllowShortKeepaliveForTesting` in tests.

### Fail-closed isolation enforcement (`I3`/`I4`) and trust anchor

`internal/sandbox/remote.Provider` enforces a mandatory `I3`/`I4` floor (rejecting `MinIsolation` values `I0`, `I1`, or `I2` at construction) and reports `IsolationLevel() == "I0"` until a `Connect` handshake succeeds. Isolation is verified at **two** gates:
1. **Handshake (`Prerequisites` / `Connect`):** Confirms the driver advertises at least one valid isolation level whose rank satisfies the placement's `MinIsolation` (`I3` or `I4`).
2. **Creation (`CreateSandbox` / `Launch`):** Explicitly rejects empty `realized_isolation` strings and verifies `sandbox.IsolationRank(realized_isolation) >= sandbox.IsolationRank(requiredMin)`. If the driver reports an empty, lower, or unrecognized isolation level, Zone 1 immediately issues `sandbox.destroy` to reap any partially provisioned sandbox and fails closed with `sandbox.ErrInsufficientIsolation`.

**Security & isolation trust anchor:** Realized isolation (`I3`/`I4`) is **attested by the driver**. Zone 1 enforces the configured isolation floor against the levels the driver reports over JSON-RPC, rather than introspecting the remote hypervisor directly. The trust anchor is therefore the operator pinning the driver binary—an explicit executable path paired, ideally, with a verified content digest.

### Zone 1 supervisor of record

`internal/sandbox/remote.Provider` supervises every remote sandbox from Zone 1:
- Periodically polls `sandbox.status` whenever push `sandbox.state` notifications have not recently arrived.
- State validation (`IsValidState`) requires exact canonical state tokens (`"running"`, `"stopped"`, `"crashed"`, `"suspended"`, `"unknown"`) with no whitespace padding.
- If `sandbox.status` fails (RPC error, timeout, malformed state value, or driver loss), Zone 1 records and emits **`StateUnknown` (`"unknown"`)**—never `"running"`.
- `SuspendSandbox` requires `StateSuspended` and `ResumeSandbox` requires `StateRunning`; any empty, malformed, or unexpected state records and emits `StateUnknown` and returns an error.
- Duplicate `sandbox_id` collisions on `CreateSandbox` are rejected without overwriting existing pollers, push `sandbox.state` notifications for untracked `sandbox_id`s are ignored, and ephemeral sandboxes created via `Launch()` are destroyed automatically upon command completion.
- If the driver subprocess exits unexpectedly, closes stdio, emits an oversized frame, or misses consecutive keepalives, `Client` fails all in-flight and subsequent RPCs immediately with `ErrDriverLost`, marks the provider unhealthy, and transitions every tracked sandbox to `StateUnknown`.

### Zero-secret environment boundary

#### Driver subprocess environment isolation

Because a remote sandbox driver is a third-party, network-facing executable, `StartClient` **never** inherits the full parent daemon environment (`cmd.Env` is always set explicitly via `BuildDriverSubprocessEnv`):
- **Minimal parent allowlist:** Only safe runtime keys (`PATH`, `HOME`, `TMPDIR`, `LANG`, and `LC_*`) are copied from the parent process environment. Parent daemon API keys, cloud credentials, and unrelated environment variables are never inherited.
- **Explicit backend credentials:** Backend or provider credentials needed by the driver to provision remote infrastructure are passed exclusively through explicit `DriverEnv` (`ClientConfig.Env` / `remote.Config.DriverEnv`), which merges on top of and may override allowlisted runtime keys.
- **Control-plane authority stripping:** `tawl`'s own control-plane authority variables (`TAWL_AUTH_TOKEN`, `TAWL_TOKEN`, `TAWL_SOCKET`, `TAWL_INGEST_SOCKET`, `TAWL_CONFIG`, `TAWL_HOME`, `TAWL_DATA_DIR`, `TAWL_SERVER`, `TAWL_WSD_TOKEN`, `TAWL_WSD_INGEST_SOCKET`, `TAWL_API_KEY`, `TAWL_SECRET`, and `TAWL_AUTH_*`) are stripped case-insensitively **even when listed in explicit `DriverEnv`**. A driver binary never receives control-plane daemon authority.

#### Sandbox RPC environment scrubbing

Backend API credentials needed to provision remote infrastructure belong strictly in Zone 2 or in the driver subprocess's explicit `DriverEnv`—never inside any sandbox. `pkg/sandboxdriver.SanitizeSandboxEnv` strips (and `ValidateSandboxEnv` / `RejectSecretEnv` rejects with `ErrSecretRejected` without echoing secret values) both:
- **Forbidden key names:** host-auth and credential keys (`TAWL_AUTH_TOKEN`, `TAWL_TOKEN`, `AWS_*`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, `*_SECRET`, `*_PASSWORD`, `*_PRIVATE_KEY`, `*_ACCESS_KEY`, `KUBECONFIG`, `SSH_AUTH_SOCK`, plus concatenated, hyphenated, dotted, and trailing-digit variants such as `APIKEY`, `MYSECRET`, `MYTOKEN`, `AUTHORIZATION`, `*_PASSPHRASE`, `*_PWD` excluding `OLDPWD`, and `SECRET1`) while preserving safe runtime variables (`PATH`, `HOME`, `TMPDIR`, `PWD`, `OLDPWD`, `TOKENIZER_PARALLELISM`, `TAWL_WSD_*`, etc.).
- **Forbidden value patterns:** known credential prefixes and formats (`sk-*`, `ghp_*`/`gho_*`/`ghs_*`/`ghu_*`/`ghr_*`, `github_pat_*`, `glpat-*`, `AKIA`/`ASIA` key IDs, `AIza*`, `xox[baprs]-*`, PEM private key headers, case-insensitive `Bearer ` tokens, and credentialed URIs `scheme://user:pass@host`).

Scrubbing/rejection is enforced before `sandbox.create`, `exec.run`, or `pty.open` frames leave the control plane. Conformant drivers also isolate sandbox process environments from the driver host environment.

---

## 6. Running the driver conformance suite

External driver repositories import `pkg/sandboxdriver` to implement `Handler` + `Server` and import `pkg/sandboxdriver/conformance` in their test suite to validate compliance against their compiled driver binary:

```go
package driver_test

import (
	"testing"
	"time"

	"github.com/tchoi2/tawl/pkg/sandboxdriver/conformance"
)

func TestDriverConformance(t *testing.T) {
	conformance.RunGoTest(t, conformance.Config{
		DriverBin:         "/path/to/compiled-sandbox-driver",
		DriverArgs:        []string{"--mode", "test"},
		ExpectedIsolation: "I4",
		KeepaliveInterval: 150 * time.Millisecond,
		Timeout:           60 * time.Second,
	})
}
```

The conformance suite verifies six required compliance areas:
1. `handshake_version_compatibility`: version negotiation, metadata, keepalive window, and mismatched-version rejection (`ErrUnsupportedVersion`).
2. `sandbox_lifecycle_and_isolation`: `sandbox.create`, realized isolation floor, `sandbox.status`, optional `sandbox.suspend`/`sandbox.resume`, idempotent `sandbox.destroy`, and non-running post-destroy state.
3. `c2_exec_fs_upload_download_pty`: bounded `exec.run`, `fs.read`/`fs.write`/`fs.edit` with traversal rejection, `fs.upload`/`fs.download` with SHA-256 validation, and interactive `pty.open`/`write`/`resize`/`close` notifications.
4. `git_internals_download`: verifies `fs.download` with `include_git_internals: true` returns `.git` (`dir`), `.git/HEAD` (`file`), `.git/config` (`file`), and `.git/hooks/*` entries with valid contents and SHA-256 digests so Zone 1 tamper auditing cannot fail open.
5. `stream_keepalive`: explicit and periodic `stream.keepalive` heartbeats across active execution.
6. `secret_env_scrubbing`: confirms neither host-driver environment secrets nor request-supplied secrets appear inside the sandbox process environment.

---

## 7. Protocol compatibility policy (`tawl.sandbox.driver/v1`)

Within `tawl.sandbox.driver/v1`, wire changes are **additive only**:
- New optional request, response, or notification fields may be added; peers ignore unknown JSON fields.
- New RPC methods or notification types must be gated behind explicit feature flags advertised in `driver.handshake` `capabilities` (and return `-32002` `ErrNotSupported` when invoked against drivers that do not advertise the capability).
- Removing existing fields or methods, narrowing accepted values, or changing the semantics of any existing field is a breaking change and requires bumping the negotiated protocol version to `tawl.sandbox.driver/v2`.
