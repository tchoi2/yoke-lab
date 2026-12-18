---
type: design
title: Remote sandbox driver protocol (yoke.sandbox.driver/v1)
description: Published stdio NDJSON JSON-RPC 2.0 protocol for out-of-process remote sandbox drivers, fail-closed I3/I4 isolation enforcement, Zone 1 liveness supervision, zero-secret env boundary, and reusable conformance testing.
status: active
audience: eng
scope: public
drafted: 2026-12-09
---

# Remote sandbox driver protocol (`yoke.sandbox.driver/v1`)

`yoke` decouples Zone 1 control-plane supervision from remote container and microVM backends behind a published, versioned out-of-process driver protocol. External driver repositories depend strictly on the public `pkg/sandboxdriver` packages -- using only the Go standard library and importing zero `internal/` packages -- and run as standalone subprocesses managed by `internal/sandbox/remote`.

Related documents:
- Workspaces, checkpoints, `GitBundleStore` (C3), `WorkspaceExecutor` (C2), and four-layer trust model: [workspaces-and-security.md](./workspaces-and-security.md)
- Local Linux `I2` jail baseline: [local-jail-i2.md](./local-jail-i2.md)
- Architecture hub: [README.md](./README.md)

---

## 1. Public package boundary

| Package | Role | Dependency posture |
| --- | --- | --- |
| `pkg/sandboxdriver` | Wire protocol constants, exported protocol registry (`spec_registry.go`), committed OpenRPC 1.3.2 wire specification (`openrpc.json`), typed requests/responses/notifications, NDJSON JSON-RPC 2.0 framing, `SanitizeSandboxEnv` / `ValidateSandboxEnv`, `Client`, and `Server`. | Go standard library only; zero `internal/` imports. |
| `pkg/sandboxdriver/conformance` | Reusable compliance suite (`Run` and `RunGoTest`) executable against any external driver binary. | Go standard library + `pkg/sandboxdriver` only. |
| `pkg/sandboxdriver/fakedriver` | Self-contained directory-backed fake driver with real command execution, file/bundle transfers, PTY streaming, keepalives, and deterministic fault-injection flags. | Go standard library + `pkg/sandboxdriver` only. |

Thin executable entrypoints are provided as `cmd/yoke-fake-sandbox-driver` and `yoke __fake-sandbox-driver` for subprocess integration testing without external infrastructure.

---

## 2. Transport and framing

- **Protocol version:** `ProtocolVersion = "yoke.sandbox.driver/v1"`.
- **Transport:** **NDJSON JSON-RPC 2.0 over stdio**. Every message is a single JSON object terminated by `\n` on the driver's `stdin` (control plane -> driver) and `stdout` (driver -> control plane).
- **Frame bounds & strict decoding:** Both `FrameReader` and `FrameWriter` enforce a configurable per-line ceiling (`DefaultMaxMessageBytes = 64 MiB`). `FrameReader` returns `ErrLimitExceeded` immediately once a frame exceeds the limit without waiting for a trailing `\n`, preventing stalled drivers from wedging the read loop. `Client` rejects missing or `null` JSON-RPC `result` payloads whenever a typed response is expected, and enforces bounded Zone 1 buffers for pending notifications and PTY streams.
- **Diagnostics (`stderr`):** Driver `stderr` is captured strictly in a bounded diagnostic buffer for logging and error context; `stderr` is never parsed as JSON-RPC.
- **Multiplexing:** Requests carry numeric JSON-RPC `id` values and execute concurrently on the driver `Server`. Server-to-client notifications omit `id` and are delivered in FIFO order on the client.

---

## 3. Methods, notifications, and machine-readable wire spec

The canonical field-level wire contract for `yoke.sandbox.driver/v1` is published as an **OpenRPC 1.3.2** specification at [`pkg/sandboxdriver/openrpc.json`](../../pkg/sandboxdriver/openrpc.json) (usable directly by Go and non-Go driver implementations in Python, Rust, or TypeScript):

- **Single source of truth:** `pkg/sandboxdriver/openrpc.json` is generated code-first from `pkg/sandboxdriver`'s Go wire types (`protocol.go`, `codec.go`) and exported protocol registry (`ProtocolMethods`, `ProtocolNotifications`, `ProtocolErrors` in `pkg/sandboxdriver/spec_registry.go`) by the isolated nested module `tools/openrpcgen/` (leaving root `go.mod` / `go.sum` untouched and `pkg/sandboxdriver` 100% stdlib-only).
- **Wire surface:** Covers all 25 client-to-server RPC `methods` (`driver.handshake`, `sandbox.create/status/destroy/list/suspend/resume`, `exec.run`, `fs.read/write/edit/upload/download/manifest`, `pty.open/write/resize/close`, `proc.spawn/write/close_stdin/kill/credit`, `stream.attach`, `stream.keepalive`), 7 server-to-client `x-notifications` (`pty.output`, `pty.exit`, `proc.stdout`, `proc.stderr`, `proc.exit`, `sandbox.state`, `stream.keepalive`), 71 JSON Schemas in `components.schemas`, and 16 error entries in `components.errors`. Notifications are modeled under top-level `x-notifications` (with `x-direction: "server-to-client"`) to avoid the OpenRPC `methods` name collision on `stream.keepalive`, and schemas keep `additionalProperties` unrestricted for additive `v1` forward compatibility.
- **Zero-drift CI gate:** After changing wire types or registry entries in `pkg/sandboxdriver`, regenerate with `just openrpc-gen` (or `cd tools/openrpcgen && go run . --out ../../pkg/sandboxdriver/openrpc.json`). CI enforces completeness and byte-for-byte zero drift via `pkg/sandboxdriver/spec_registry_test.go` (`go/ast` constant coverage + `Server` dispatch coverage) and `just openrpc-check` (`cd tools/openrpcgen && go vet ./... && go test -count=1 ./...`).

Key per-method behavioral invariants (beyond the JSON Schema shapes in `pkg/sandboxdriver/openrpc.json`):

- **`driver.handshake`:** Mismatched protocol versions return `-32001` (`ErrUnsupportedVersion`); unrecognized `capabilities.path_policy` values fail closed on the client.
- **`sandbox.destroy` / `sandbox.suspend` / `sandbox.resume`:** `sandbox.destroy` is strictly idempotent and returns `{sandbox_id, destroyed: true}` even when already destroyed. Optional `sandbox.suspend` and `sandbox.resume` return `-32002` (`ErrNotSupported`) when `capabilities.suspend_resume` is `false`.
- **Sleep tiers (`capabilities.sleep_tiers`, optional and additive):** `sandbox.suspend` takes an optional `tier` (`hot`, `warm`, `cold`; omitted means driver default) and a tier the driver did not advertise returns `-32002`, never a substituted tier. Responses carry the tier actually entered (`tier`, equal to a non-empty request), `filesystem_generation_id`, `held_memory_bytes`, `held_disk_bytes`, `placement_key`, and `standby_slots_free`; `sandbox.resume` takes `expected_filesystem_generation_id` and `allow_fsck_recovery` and returns `resumed_from_tier`, the restored generation, `recovered_from_unclean_shutdown` (valid only when the request allowed repair, always `cold`, always a new generation), and optional clock, placement and standby attestations. `sandbox.status`, `sandbox.list` and `sandbox.state` report the same tier, generation, held-cost and placement fields plus announced demotion progress (`demotion_state` `in_progress` or `committed`, `demotion_target_tier`, `demotion_started_at`, and on `sandbox.state` a `reason` of `memory_pressure` or `node_drain`). Three typed errors, each with `data {tier, filesystem_generation_id, detail}`: `STATE_LOST` `-32009` (resume, suspend), `STATE_CORRUPT` `-32010` and `STATE_UNCLEAN` `-32011` (resume; an unclean filesystem is never repaired without `allow_fsck_recovery`). Generation IDs and placement keys are opaque printable-ASCII tokens bounded to 256 bytes; the client validates every sleep field and rejects a malformed `sleep_tiers` handshake or a malformed status, suspend or resume response, while a malformed `sandbox.list` entry or `sandbox.state` notification keeps its identity and state and drops only its sleep fields (one bad entry never fails the whole list). `STATE_*` error messages are rebuilt from a detail truncated to 1024 bytes, so the message is bounded as well as `data`. Zone 1 does not use any of this yet.
- **`fs.read` / `fs.write` / `fs.edit`:** Drivers normalize paths within the workspace root, reject traversal and escaping symlinks with `-32005` (`ErrPathViolation`), write atomically, and reject missing or ambiguous edits unless `replace_all` is set.
- **`fs.upload` / `fs.download`:** Drivers enforce path-traversal, symlink, and SHA-256 integrity checks. `fs.download` validates `base_ref` against CLI flag injection, never follows symlinks during structured entry walks (preserving modes, symlink targets, untracked/ignored files, and `.git/` internals when `include_git_internals: true`), and Zone 1 independently enforces decoded byte limits and verifies `sha256` digests on every regular file (including empty files).
- **`pty.*` / `stream.attach` / `stream.keepalive`:** Interactive terminal sessions route strictly through the driver RPC stream (never external `sshd`). `stream.keepalive` keeps long-lived remote connections alive across load balancers with fixed idle TCP timeouts.
- **`proc.*` (`capabilities.proc_spawn`):** Long-lived, binary-safe, non-PTY bidirectional stdio streams (`proc.spawn`, `proc.write`, `proc.close_stdin`, `proc.kill`, `proc.credit`) with per-process credit-window stdout backpressure (`proc.stdout`), bounded stderr (`proc.stderr`, capped at 64 KiB), and terminal `proc.exit` notifications. Spawned processes are terminated automatically on sandbox destroy and suspend, and are excluded from workspace snapshots.

---

## 4. Error codes and sentinel semantics

The canonical numeric error codes (`-32700`, `-32600`, `-32601`, `-32602`, `-32603`, and driver-specific `-32001` through `-32007`) and per-method error bindings are defined in `components.errors` of [`pkg/sandboxdriver/openrpc.json`](../../pkg/sandboxdriver/openrpc.json) and `ProtocolErrors()` in `pkg/sandboxdriver/spec_registry.go`.

Error-mapping semantics across the stdio process boundary:
- Standard JSON-RPC 2.0 transport/framing errors (`-32700` parse error, `-32600` invalid request, `-32601` method not found, `-32603` internal driver error) remain wire-level `RPCError` values without a specific domain sentinel.
- `RPCError.Unwrap()` and `ErrorToRPC()` bidirectionally map `-32602` (`ErrInvalidParams`) and `-32001` through `-32007` (`ErrUnsupportedVersion`, `ErrNotSupported`, `ErrNotFound`, `ErrInsufficientIsolation`, `ErrPathViolation`, `ErrLimitExceeded`, `ErrSecretRejected`) to exported Go sentinel errors so `errors.Is` works transparently across process boundaries.

---

## 5. Keepalives, isolation, supervision, and secret boundaries

### Application keepalives (60-120 s)

Production clients validate `KeepaliveInterval` within `[60s, 120s]` (`DefaultKeepaliveInterval = 60s`) via `ValidateKeepaliveInterval`. Once `driver.handshake` completes, `Client` periodically transmits `stream.keepalive` requests on the configured cadence so long-running `exec.run` and `pty.*` streams survive load-balancer idle timeouts. If consecutive keepalive probes fail or time out (`MaxMissedKeepalives`, default `2`), `Client` fails closed with `ErrDriverLost`, terminates the wedged driver subprocess tree, marks `remote.Provider` unhealthy, and transitions tracked sandboxes to `StateUnknown`. Short intervals require explicitly setting `AllowShortKeepaliveForTesting` in tests.

### Fail-closed isolation enforcement (`I3`/`I4`) and trust anchor

`internal/sandbox/remote.Provider` enforces a mandatory `I3`/`I4` floor (rejecting `MinIsolation` values `I0`, `I1`, or `I2` at construction) and reports `IsolationLevel() == "I0"` until a `Connect` handshake succeeds. Isolation is verified at **two** gates:
1. **Handshake (`Prerequisites` / `Connect`):** Confirms the driver advertises at least one valid isolation level whose rank satisfies the placement's `MinIsolation` (`I3` or `I4`).
2. **Creation (`CreateSandbox` / `Launch`):** Explicitly rejects empty `realized_isolation` strings and verifies `sandbox.IsolationRank(realized_isolation) >= sandbox.IsolationRank(requiredMin)`. If the driver reports an empty, lower, or unrecognized isolation level, Zone 1 immediately issues `sandbox.destroy` to reap any partially provisioned sandbox and fails closed with `sandbox.ErrInsufficientIsolation`.

**Security & isolation trust anchor:** Realized isolation (`I3`/`I4`) is **attested by the driver**. Zone 1 enforces the configured isolation floor against the levels the driver reports over JSON-RPC, rather than introspecting the remote hypervisor directly. The trust anchor is therefore the operator pinning the driver binary -- an explicit executable path paired, ideally, with a verified content digest.

### Additive `v1` capability and security extensions

`yoke.sandbox.driver/v1` provides seven optional, capability-gated additive extensions that preserve full source and wire compatibility with existing `v1` drivers and Go `sandboxdriver.Handler` implementations:

1. **Isolation attestation provenance (`attestation` + `require_attestation_source`):**
   - `sandbox.create` and `sandbox.status` may return an optional `attestation` object (`{source, tier?, runtime?, workload_ref?, verified_at?}`) where `source` is strictly `"control_plane"` (verified by a remote orchestration control plane) or `"driver_probe"` (verified by the driver probing the workload), and `tier` (when non-empty) is strictly a canonical isolation level (`"I0"` through `"I4"`). `Client.CreateSandbox` and `Client.SandboxStatus` fail closed on any invalid or whitespace-padded `source` or `tier`.
   - `remote.Config.RequireAttestationSource` enforces a placement attestation floor in Zone 1: `""` (default, accepts absent, `"driver_probe"`, or `"control_plane"`), `"driver_probe"` (accepts `"driver_probe"` or `"control_plane"`), or `"control_plane"` (requires exact `"control_plane"`). Invalid configuration values fail closed in `NewProvider`. Note that `attestation.source` is a claim reported by the pinned driver binary rather than cryptographically verified by Zone 1, so `require_attestation_source="control_plane"` trusts the pinned driver binary report.
   - Whenever `attestation.tier` is non-empty, Zone 1 verifies that its isolation rank satisfies both the required `min_isolation` and the sandbox's `realized_isolation` on both `CreateSandbox` and `PollStatus` (even when `RequireAttestationSource` is `""`). On `CreateSandbox` or `Launch` failure (insufficient source or contradictory/invalid tier), Zone 1 immediately issues `sandbox.destroy` to reap the provisioned sandbox and returns `sandbox.ErrInsufficientIsolation`.
   - During `PollStatus`, whenever `RequireAttestationSource != ""`, a `StateRunning` response with a `nil` `attestation` fails closed (`StateUnknown` + `sandbox.ErrInsufficientIsolation`); absent attestation is permitted only on non-running states (`"stopped"`, `"crashed"`, `"suspended"`, or `"unknown"`). Any attestation failure on `PollStatus` (missing required attestation on running state, insufficient `source`, or invalid/downgraded `tier`) latches an attestation-failure flag, records `StateUnknown`, and returns `sandbox.ErrInsufficientIsolation`. Unattested `sandbox.state` push notifications cannot overwrite `StateUnknown` back to non-terminal states (`"running"` or `"suspended"`), and push notifications never suppress periodic `sandbox.status` attestation polling when `RequireAttestationSource != ""` or while an attestation failure is latched.
2. **Resumable ordered PTY streams (`capabilities.stream_resume` + `stream.attach`):**
   - Drivers advertising `capabilities.stream_resume: true` return a `stream_id` from `pty.open`, attach `sandbox_id`, `pty_id`, `stream_id`, and a strictly monotonic per-stream `seq` to `pty.output` and `pty.exit` notifications, and implement `stream.attach {sandbox_id, stream_id, after_seq?}`.
   - `stream.attach` validates sandbox ownership and stream existence (`-32003` `ErrNotFound` on unknown or cross-sandbox streams), replays buffered notifications strictly matching `seq > after_seq` in order without loss or duplication, and explicitly sets `truncated: true` with `earliest_seq` whenever earlier events have been evicted from the driver's bounded replay ring buffer (never a silent gap).
   - `Client` installs an ordered attach barrier during `StreamAttach` (and `AttachStream`) so concurrent live notifications and replayed frames are filtered strictly to `seq > after_seq`, deduplicated, and delivered in monotonic ascending order regardless of subscription call order. `RemoteExecutor`'s PTY stream enforces `sandbox_id`, `stream_id`, and strictly monotonic `seq` validation before buffering output or closing on exit.
   - On the Go server side, `StreamResumeHandler` is an optional extension interface type-asserted by `Server`; existing `Handler` implementations keep compiling unmodified and automatically return `-32002` (`ErrNotSupported`) on `stream.attach`. `Server.dispatch` also enforces `!caps.StreamResume` fail-closed even when a handler embeds `StreamResumeHandler`.
3. **Named egress profiles (`network.egress_profile` + `capabilities.named_egress_profiles`):**
   - `sandbox.NetworkSpec.EgressProfile` flows through `remote.Provider.Launch` to `CreateSandboxReq.Network.EgressProfile`, kept strictly separate from `allowed_domains` (never silently translated between the two).
   - `ValidateEgressProfile` rejects control characters (C0/C1), invisible format runes, leading/trailing/interior whitespace, invalid UTF-8, and identifiers exceeding `MaxEgressProfileLen` with `ErrInvalidParams` (`-32602`). Both `Client.CreateSandbox` and `remote.Provider.CreateSandbox` validate `egress_profile` and fail closed with `ErrNotSupported` (`-32002`) before `sandbox.create` is sent if the driver does not advertise `capabilities.named_egress_profiles: true`.
4. **Informational path policy posture (`capabilities.path_policy`):**
   - Drivers may advertise `capabilities.path_policy` as `""` (omitted), `"none"`, `"ro_mounts"`, or `"enforced"`. `Client.Handshake` validates `IsValidPathPolicy` fail-closed and rejects unrecognized or whitespace-padded values.
   - `path_policy` is **strictly informational**. Zone 1's `GitBundleStore` pre-promote `Diff` gate remains 100% authoritative (`zone1_diff_gate_authoritative: true`) and never relaxes, skips, or downgrades `ro_paths`, `denied_paths`, symlink, or `.git/` internal checks regardless of what a driver advertises.
5. **Backward-compatible git workspace capability (`capabilities.git_workspace`):**
   - `Capabilities.GitWorkspace` is an optional `*bool` whose helper `SupportsGitWorkspace()` defaults to `true` when omitted (`nil`), preserving full compatibility with existing `v1` drivers.
   - Drivers that do not support git bundle/internals operations explicitly advertise `"git_workspace": false` and reject `fs.download(as_git_bundle: true)`, `fs.download(include_git_internals: true)`, and `fs.upload(is_bundle: true)` with `-32002` (`ErrNotSupported`). Zone 1's `Client`, `RemoteExecutor`, and `GitBundleStore` (plus `Server.dispatch`) fail closed with `ErrNotSupported` against `git_workspace: false` drivers instead of silently disabling `.git/` tamper auditing.
6. **Opt-in delegated Zone 2 egress credential injection (`capabilities.egress_credential_injection` + `network.delegate_egress_credentials`):**
   - By default (`network.delegate_egress_credentials: false`), `yoke`'s local/control-plane broker handles egress credentials (`egress_credential_boundary: "local_broker"`).
   - Enabling `network.delegate_egress_credentials: true` requires **both** explicit operator opt-in (`remote.Config.AllowDelegatedEgressCredentials: true`) **and** the driver advertising `capabilities.egress_credential_injection: true`; missing either fails closed with `ErrNotSupported` before `sandbox.create` is sent (with `Client.CreateSandbox` independently gating on the negotiated capability).
   - Zone 1 records the effective posture for every remote sandbox in `PlacementPolicyRecord` (`egress_credential_boundary`, `egress_profile`, `attestation_source`, `driver_path_policy`, and `zone1_diff_gate_authoritative: true`), queryable via `Provider.PolicyRecord(sandboxID)`. Full zero-secret Zone 3 environment scrubbing remains enforced unconditionally across `sandbox.create`, `exec.run`, `pty.open`, and `proc.spawn`.
7. **Bidirectional non-PTY process streams (`capabilities.proc_spawn` + `proc.*`):**
   - Drivers advertising `capabilities.proc_spawn: true` implement the optional Go `ProcSpawnHandler` extension interface (`proc.spawn`, `proc.write`, `proc.close_stdin`, `proc.kill`, `proc.credit`) and emit `proc.stdout`, `proc.stderr`, and `proc.exit` notifications via `ProcNotifier`.
   - Each spawned process maintains a byte-level stdout credit window (initialized by `initial_credits`, default 256 KiB). Once credits reach zero, the driver pauses reading stdout from the remote process until Zone 1 grants more credits via `proc.credit`, providing bounded backpressure without buffering unbounded output.
   - `proc.stderr` is capped at 64 KiB per process.
   - `proc.kill` with `SIGINT` or `SIGTERM` delivers the signal without stopping stdout/stderr forwarding so processes that trap `SIGINT` (interrupt-and-continue) or flush final output on `SIGTERM` keep streaming until exit; `SIGKILL` stops stdout forwarding immediately.
   - Drivers that do not advertise `capabilities.proc_spawn: true` (or do not implement `ProcSpawnHandler`) fail closed with `-32002` (`ErrNotSupported`) on both `Client` and `Server.dispatch`. Spawned processes are terminated on `sandbox.destroy` and `sandbox.suspend`. Note that processes orphaned by an unexpected driver restart keep running inside the remote sandbox until the sandbox itself is destroyed.
   - On the Zone 1 client side, `remote.Provider.OpenProc` returns a hardened `*remote.ProcStream` handle whose notification callbacks never block the shared driver `notifLoop` (overflow tears down only that process asynchronously), grants `proc.credit` strictly on `Read` consume (restoring uncredited bytes and retrying transient failures before tearing down on persistent failure), and bounds `Stdin().Write` with a per-write RPC deadline.

### Zone 1 supervisor of record

`internal/sandbox/remote.Provider` supervises every remote sandbox from Zone 1:
- Periodically polls `sandbox.status` whenever push `sandbox.state` notifications have not recently arrived, and unconditionally on every `PollInterval` when `RequireAttestationSource != ""` or an attestation failure is latched.
- State validation (`IsValidState`) requires exact canonical state tokens (`"running"`, `"stopped"`, `"crashed"`, `"suspended"`, `"unknown"`) with no whitespace padding.
- If `sandbox.status` fails (RPC error, timeout, malformed state value, or driver loss), Zone 1 records and emits **`StateUnknown` (`"unknown"`)** -- never `"running"`.
- `SuspendSandbox` requires `StateSuspended` and `ResumeSandbox` requires `StateRunning`; any empty, malformed, or unexpected state records and emits `StateUnknown` and returns an error.
- Duplicate `sandbox_id` collisions on `CreateSandbox` are rejected without overwriting existing pollers, push `sandbox.state` notifications for untracked `sandbox_id`s are ignored, and ephemeral sandboxes created via `Launch()` are destroyed automatically upon command completion.
- If the driver subprocess exits unexpectedly, closes stdio, emits an oversized frame, or misses consecutive keepalives, `Client` fails all in-flight and subsequent RPCs immediately with `ErrDriverLost`, marks the provider unhealthy, and transitions every tracked sandbox to `StateUnknown`.

### Zero-secret environment boundary

#### Driver subprocess environment isolation

Because a remote sandbox driver is a third-party, network-facing executable, `StartClient` **never** inherits the full parent daemon environment (`cmd.Env` is always set explicitly via `BuildDriverSubprocessEnv`):
- **Minimal parent allowlist:** Only safe runtime keys (`PATH`, `HOME`, `TMPDIR`, `LANG`, and `LC_*`) are copied from the parent process environment. Parent daemon API keys, cloud credentials, and unrelated environment variables are never inherited.
- **Explicit backend credentials:** Backend or provider credentials needed by the driver to provision remote infrastructure are passed exclusively through explicit `DriverEnv` (`ClientConfig.Env` / `remote.Config.DriverEnv`), which merges on top of and may override allowlisted runtime keys.
- **Control-plane authority stripping:** `yoke`'s own control-plane authority variables (`YOKE_AUTH_TOKEN`, `YOKE_TOKEN`, `YOKE_SOCKET`, `YOKE_INGEST_SOCKET`, `YOKE_CONFIG`, `YOKE_HOME`, `YOKE_DATA_DIR`, `YOKE_SERVER`, `YOKE_WSD_TOKEN`, `YOKE_WSD_INGEST_SOCKET`, `YOKE_API_KEY`, `YOKE_SECRET`, and `YOKE_AUTH_*`) are stripped case-insensitively **even when listed in explicit `DriverEnv`**. A driver binary never receives control-plane daemon authority.

#### Sandbox RPC environment scrubbing

Backend API credentials needed to provision remote infrastructure belong strictly in Zone 2 or in the driver subprocess's explicit `DriverEnv` -- never inside any sandbox. `pkg/sandboxdriver.SanitizeSandboxEnv` strips (and `ValidateSandboxEnv` / `RejectSecretEnv` rejects with `ErrSecretRejected` without echoing secret values) both:
- **Forbidden key names:** host-auth and credential keys (`YOKE_AUTH_TOKEN`, `YOKE_TOKEN`, `AWS_*`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, `*_SECRET`, `*_PASSWORD`, `*_PRIVATE_KEY`, `*_ACCESS_KEY`, `KUBECONFIG`, `SSH_AUTH_SOCK`, plus concatenated, hyphenated, dotted, and trailing-digit variants such as `APIKEY`, `MYSECRET`, `MYTOKEN`, `AUTHORIZATION`, `*_PASSPHRASE`, `*_PWD` excluding `OLDPWD`, and `SECRET1`) while preserving safe runtime variables (`PATH`, `HOME`, `TMPDIR`, `PWD`, `OLDPWD`, `TOKENIZER_PARALLELISM`, `YOKE_WSD_*`, etc.).
- **Forbidden value patterns:** known credential prefixes and formats (`sk-*`, `ghp_*`/`gho_*`/`ghs_*`/`ghu_*`/`ghr_*`, `github_pat_*`, `glpat-*`, `AKIA`/`ASIA` key IDs, `AIza*`, `xox[baprs]-*`, PEM private key headers, case-insensitive `Bearer ` tokens, and credentialed URIs `scheme://user:pass@host`).

Scrubbing/rejection is enforced before `sandbox.create`, `exec.run`, `pty.open`, or `proc.spawn` frames leave the control plane. Conformant drivers also isolate sandbox process environments from the driver host environment.

---

## 6. Running the driver conformance suite

External driver repositories import `pkg/sandboxdriver` to implement `Handler` + `Server` and import `pkg/sandboxdriver/conformance` in their test suite to validate compliance against their compiled driver binary:

```go
package driver_test

import (
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver/conformance"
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

The conformance suite verifies six core compliance areas plus four capability-gated additive checks (pre-existing `v1` drivers that omit optional capabilities pass all core checks while optional checks verify backward-compatible rejection or skip cleanly):
1. `handshake_version_compatibility`: version negotiation, metadata, keepalive window, `capabilities.path_policy` validation, and mismatched-version rejection (`ErrUnsupportedVersion`).
2. `sandbox_lifecycle_and_isolation`: `sandbox.create`, realized isolation floor, optional `attestation.source` and `attestation.tier` validation (including rejecting source or tier downgrades between `sandbox.create` and `sandbox.status`), `sandbox.status`, optional `sandbox.suspend`/`sandbox.resume`, idempotent `sandbox.destroy`, and non-running post-destroy state.
3. `c2_exec_fs_upload_download_pty`: bounded `exec.run`, `fs.read`/`fs.write`/`fs.edit` with traversal rejection, `fs.upload`/`fs.download` with SHA-256 validation, and interactive `pty.open`/`write`/`resize`/`close` notifications.
4. `git_internals_download`: when `capabilities.git_workspace` is omitted (`nil`) or `true`, verifies `fs.download` with `include_git_internals: true` returns `.git` (`dir`), `.git/HEAD` (`file`), `.git/config` (`file`), and `.git/hooks/*` entries with valid contents and SHA-256 digests so Zone 1 tamper auditing cannot fail open; when `capabilities.git_workspace` is explicitly `false`, verifies raw RPC rejection of `fs.download(include_git_internals: true)`, `fs.download(as_git_bundle: true)`, and `fs.upload(is_bundle: true)` with `ErrNotSupported` (`-32002`) and records a clean skip.
5. `stream_keepalive`: explicit and periodic `stream.keepalive` heartbeats across active execution.
6. `secret_env_scrubbing`: confirms neither host-driver environment secrets nor request-supplied secrets appear inside the sandbox process environment.
7. `stream_resume` (capability-gated): when `capabilities.stream_resume` is `true`, verifies `pty.open` returns `stream_id`, `pty.output`/`pty.exit` carry matching `sandbox_id`/`pty_id`/`stream_id` and strictly monotonic `seq`, `stream.attach {after_seq}` returns consistent `pty_id`/`next_seq` and replays strictly `seq > after_seq` with zero loss or duplication, and unknown or cross-sandbox `stream_id` requests return `ErrNotFound` (`-32003`); when `false`, verifies raw `stream.attach` returns either `ErrNotSupported` (`-32002`) or JSON-RPC Method Not Found (`-32601`), verifies `pty.open` omits `stream_id`, and records a clean skip.
8. `named_egress_profiles` (capability-gated): when `capabilities.named_egress_profiles` is `true`, verifies raw `sandbox.create` rejects malformed profiles (whitespace-only and control-character values) with `ErrInvalidParams` (`-32602`), rejects unknown profile names fail-closed (`ErrNotSupported` or `ErrNotFound`), and accepts a known profile (from `Config.KnownEgressProfile`, `HandshakeResp.egress_profiles`, or `"offline"`) returning its `effective_egress` (with non-nil `policy_refs`) in `sandbox.create` or `sandbox.status`; when `false`, records a clean skip so pre-existing `v1` drivers that ignore unknown JSON fields remain conformant (Zone 1 `Client`/`Provider` and updated `Server` enforce `-32002` fail-closed).
9. `egress_credential_injection` (capability-gated): when `capabilities.egress_credential_injection` is `true`, verifies `network.delegate_egress_credentials: true` without a non-empty `network.egress_profile` is rejected fail-closed (`ErrNotSupported` or `ErrInvalidParams`), then starts the driver with canary host secrets in `DriverEnv` and probes raw `sandbox.create` (with a known `egress_profile`) and `exec.run` with canary request secrets under `network.delegate_egress_credentials: true` to confirm zero host or request secrets leak into Zone 3 `env`; when `false`, records a clean skip so pre-existing `v1` drivers that ignore unknown JSON fields remain conformant (Zone 1 `Client`/`Provider` and updated `Server` enforce `-32002` fail-closed).
10. `proc_spawn` (capability-gated): when `capabilities.proc_spawn` is `true`, verifies binary-safe bidirectional `proc.spawn`/`proc.write`/`proc.close_stdin`/`proc.stdout`/`proc.exit`, separate `proc.stderr` and non-zero exit codes, credit-window stdout backpressure and `proc.credit` refill, and `proc.kill` termination; when `false`, verifies raw `proc.spawn` returns `-32002` (`ErrNotSupported`) or `-32601` (Method Not Found) and records a clean skip.

---

## 7. Protocol compatibility policy (`yoke.sandbox.driver/v1`)

Within `yoke.sandbox.driver/v1`, wire changes are **additive only**:
- New optional request, response, or notification fields may be added; peers ignore unknown JSON fields.
- New RPC methods or notification types must be gated behind explicit feature flags advertised in `driver.handshake` `capabilities` (and return `-32002` `ErrNotSupported`, or `-32601` Method Not Found on pre-existing drivers, when invoked against drivers that do not advertise the capability).
- Removing existing fields or methods, narrowing accepted values, or changing the semantics of any existing field is a breaking change and requires bumping the negotiated protocol version to `yoke.sandbox.driver/v2`.

---

## 8. Workspace snapshot & rehydrate semantics

Remote Mode A (`yoke-native`) workspaces snapshot at every completed turn boundary into Zone 1's private bare git store (`GitBundleStore`) and use one unified rehydrate path across idle sleep (`suspend_resume == false`), daemon restart, sandbox TTL expiry, and unexpected sandbox loss:

- **Git history (`HEAD`, local branches, and tags) is preserved:** Each snapshot captures a verified git bundle of `--branches --tags HEAD` (rejecting `refs/replace/*` or unexpected refs) alongside the working-tree snapshot tree OID. On rehydrate into a fresh sandbox, `HEAD` (symbolic branch or detached commit) and local branches/tags are restored intact rather than flattened into a single commit.
- **Uncommitted changes and untracked files stay uncommitted/untracked:** Working-tree differences relative to `HEAD^{tree}` (tracked edits, deletions, symlinks, and untracked files) are restored as a working-tree overlay on top of the checked-out `HEAD` -- never silently committed into `HEAD`.
- **Cryptographic verification before destroy:** Idle sleep and graceful shutdown verify that the pinned Zone 1 snapshot ref (`refs/yoke/snapshots/<snapshot_id>`) and its git tree object resolve in Zone 1's private store before destroying any sandbox. Degraded or unsnapshotted sandboxes are preserved rather than blindly destroyed.
- **Non-git system state does not survive sleep/restart:** State outside the git workspace directory (installed OS packages, background processes, files in `/tmp` or `$HOME`) is ephemeral and does not survive idle sleep, daemon restart, or sandbox replacement.

