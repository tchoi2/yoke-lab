---
type: architecture
title: Local OS Jail (I2) Architecture & Operations
description: Current implementation of the Linux I2 local OS jail behind sandbox.Provider, harness integration, fail-closed prerequisite contract, explicit I2 security limits, and manual host setup/verification commands.
status: active
audience: eng
scope: public
---

# Local OS Jail (`I2`) Architecture & Operations

`yoke` enforces local `I2` isolation on Linux using an unprivileged, zero-daemon OS jail implemented behind the narrow `sandbox.Provider` interface (`internal/sandbox`). Concrete Linux jail mechanics live in `internal/sandbox/bwrap`, while tools, harness adapters (`yoke-native`, `claude-code`, `opencode`), the fleet orchestrator, and the conformance suite depend only on `internal/sandbox` and `internal/sandbox/broker`. Only top-level CLI wiring (`cmd/yoke`) instantiates `bwrap.NewProvider()`.

---

## 1. Overview & Architecture

Every `I2` jailed launch combines six kernel and perimeter mechanisms around an untrusted Zone 3 process:

```text
Host (Zone 1 / Zone 2)                            Jailed Process (Zone 3, --unshare-net)
─────────────────────────────────────────────     ──────────────────────────────────────────
yoke serve / orchestrator / conformance
  │
  ├─► systemd-run --user --scope (yoke-jail-*.scope)
  │     └─ cgroup v2: memory.max, pids.max[, cpu.max]
  │
  ├─► bwrap --args <sealed-memfd>
  │     ├─ --unshare-user --unshare-pid --unshare-ipc --unshare-uts --unshare-net --unshare-cgroup
  │     ├─ --cap-drop ALL --die-with-parent --new-session --clearenv
  │     ├─ --tmpfs / + RO /usr + minimal /etc + --ro-bind-data /etc/hosts
  │     ├─ --tmpfs /tmp (private) + RW WorkDir + RW isolated HomeDir + RO ToolchainRO
  │     ├─ P2 overlays: --ro-bind ROPaths; RO empty tmpfs / /dev/null on DeniedPaths
  │     ├─ --seccomp <sealed-memfd> (build-time SHA-256 pinned cBPF filter)
  │     └─ /run/yoke/jail-exec __jail-exec <cfg-memfd> <sync-fd>
  │           ├─ sets RLIMIT_FSIZE, PR_SET_NO_NEW_PRIVS, Landlock ABI >= 4
  │           ├─ pauses on sync-fd while host verifies live /proc/<pid> (P13)
  │           └─ execve(target argv)
  │
  ├─► broker.EgressBroker (host 0600 UDS) ◄────── /run/yoke/broker.sock ◄── __jail-bridge
  │     ├─ CONNECT domain allowlist                                        (127.0.0.1:18080,
  │     └─ SSRF / DNS-rebinding IP guard                                    broker.yoke.internal)
  │
  └─► Unix HTTP/SSE client ─────────────────────► /run/yoke/inbound/serve.sock ──► __jail-bridge
        (zero host TCP exposure)                                                   ──► 127.0.0.1:<port>
                                                                                       (opencode serve)
```

### Core Isolation Components

1. **Bubblewrap (`bwrap`) strict-allowlist mount view & namespaces:**
   - Starts from an empty root (`--tmpfs /`) and bind-mounts only `/usr`, symlinked system library directories (`/bin`, `/sbin`, `/lib`, `/lib64`), minimal non-secret `/etc` files (dynamic linker, CA certificates, NSS, locales, terminfo), a fresh `/dev`, a private `/proc`, and a private `/tmp` tmpfs.
   - Grants read-write access exclusively to `LaunchSpec.WorkDir` and an isolated per-agent/per-call `LaunchSpec.HomeDir`. Host `$HOME`, host `/tmp` sockets (such as `api.sock` and tmux sockets), `$XDG_RUNTIME_DIR`, and D-Bus sockets are absent by construction.
   - Applies workspace policy overlays on top of `WorkDir`: `ROPaths` are remounted `--ro-bind`, and `DeniedPaths` are masked with empty read-only tmpfs mounts (for directories) or `--ro-bind /dev/null` (for files).
   - Unshares `user`, `pid`, `ipc`, `uts`, `net`, and `cgroup` namespaces, drops all capabilities (`--cap-drop ALL`), runs `--new-session` and `--die-with-parent`, and clears the inherited environment (`--clearenv`) before applying the sanitized allowlist map.
   - Passes all `bwrap` flags through a sealed NUL-separated memfd (`bwrap --args <fd>`) and target `argv`/policy through a sealed `ExecConfig` memfd so untrusted arguments and environment values never appear on `systemd-run`'s command line.

2. **Build-time SHA-256 pinned cBPF seccomp filter:**
   - Pre-compiled classic BPF filters (`amd64` and `arm64`) are embedded and verified against pinned SHA-256 digests at build/load time.
   - Delivered to `bwrap --seccomp <fd>` via a sealed memfd: mismatches on `AUDIT_ARCH` kill the process, `clone3` returns `ENOSYS` so glibc/Node/Bun fall back cleanly to `clone`, and `clone(CLONE_NEW*)` plus high-risk syscalls (`ptrace`, `process_vm_readv`/`writev`, `mount`, `umount2`, `pivot_root`, `bpf`, `io_uring_setup`, `userfaultfd`, `keyctl`, `kexec_load`, `unshare`, `setns`, and others) return `EPERM`.

3. **Landlock ABI >= 4 defense-in-depth:**
   - The read-only bind-mounted wrapper (`/run/yoke/jail-exec __jail-exec`) enforces `PR_SET_NO_NEW_PRIVS`, applies `RLIMIT_FSIZE`, and installs a Landlock filesystem ruleset (requiring kernel Landlock ABI >= 4) restricting filesystem access strictly to the allowlisted paths before `execve` (network isolation is enforced by `--unshare-net` and the UDS egress broker).

4. **Pre-exec `/proc` read-back verification (`P13` verified-not-assumed):**
   - Before releasing `execve`, `__jail-exec` sends its PID over an inherited sync socketpair and waits.
   - The host inspects live `/proc/<pid>/*` (distinct namespaces vs. daemon, `Seccomp: 2`, zero effective/permitted/bounding capabilities, transient cgroup membership, sanitized environment) and aborts the launch immediately if any invariant does not match.

5. **UDS Egress Broker & virtual-host addressing:**
   - Because jailed processes run inside `--unshare-net`, they have zero direct internet access and cannot connect to host `127.0.0.1` listeners.
   - Harnesses that require model API egress run with a host-side `broker.EgressBroker` listening on a `0600` Unix domain socket (inside a `0700` host directory) bind-mounted at `/run/yoke/broker.sock`.
   - Inside the jail's private network namespace, a lightweight bridge subprocess (`__jail-bridge`) listens on `127.0.0.1:18080` and tunnels connections over `/run/yoke/broker.sock` to the host broker.
   - A synthetic `/etc/hosts` mounted via `--ro-bind-data` maps non-loopback virtual hostnames (`broker.yoke.internal`, plus optional `replay.yoke.internal`) to `127.0.0.1`. `HTTP_PROXY`/`HTTPS_PROXY` are set to `http://broker.yoke.internal:18080` so HTTP clients that bypass proxies for literal `127.0.0.1`/`localhost` (including Go's `http.ProxyFromEnvironment`) route all requests through the broker.
   - The broker enforces a domain allowlist for `CONNECT` tunnels and resolves hostnames on the host while pinning validated non-private destination IPs to block SSRF and DNS rebinding (rejecting loopback, RFC 1918, ULA, link-local, and cloud metadata `169.254.169.254` addresses).

6. **Symmetric Inbound UDS Bridge:**
   - Server-mode harnesses (such as `opencode serve`) listen on an in-jail loopback port (`127.0.0.1:<port>`) inside `--unshare-net`, exposing zero TCP ports on the host.
   - `__jail-bridge` listens on `/run/yoke/inbound/serve.sock` inside a `0700` bind-mounted host directory and forwards host HTTP and long-lived SSE requests directly into the jail's loopback port via a Unix-socket `http.Client`.

7. **Transient `systemd-run --user --scope` cgroup v2 bounds & draining:**
   - Every jailed process launches inside a unique transient systemd user scope (`yoke-jail-*.scope`) with delegated `MemoryMax` and `TasksMax` limits (and `CPUQuota` when the `cpu` controller is delegated).
   - On `Sleep` or `Terminate`, stopping the scope drains every process in the cgroup—including detached double-forked or `setsid` descendants—leaving zero surviving processes or leaked scope units.

### Harness Integration

| Harness | Mode | Jail Scope & Networking |
| --- | --- | --- |
| `yoke-native` | Mode A (control-plane loop) | Every `bash` tool execution launches inside `sandbox.Provider` with `WorkDir`, `ROPaths`, `DeniedPaths`, private `/tmp`, an ephemeral isolated `HOME`, sanitized env, and `--unshare-net` (no egress broker). |
| `claude-code` | Mode B (long-lived streaming CLI) | Each worker process launches inside `sandbox.Provider` with streaming `Stdin`/`Stdout` pipes, isolated `HomeDir`, `ROPaths`/`DeniedPaths`, `ToolchainRO`, and a per-worker `EgressBroker` whose gateway route is the only model path: the jail holds only `ANTHROPIC_API_KEY=yoke-placeholder`, `ANTHROPIC_BASE_URL` points at the broker, and the broker swaps in the Zone 1 key over verified TLS (spec `execution.provider_base_url`, else `https://api.anthropic.com`; loopback replay upstreams stay supported). Only `POST /v1/messages[/count_tokens]` and `GET /v1/models[/...]` under the base-URL prefix are forwarded, responses are scrubbed of the key, and the upstream host and `api.anthropic.com` are removed from the `CONNECT` allowlist. |
| `agy` | Per-turn process (one `agy --print` per turn) | Each turn launches inside `sandbox.Provider` with an isolated `HOME`, extension-surface masks, and a per-turn `EgressBroker` whose gateway route is the only model path: the jail holds only `AGY_LLM_GATEWAY_API_KEY=yoke-placeholder` and `AGY_LLM_GATEWAY_URL=http://127.0.0.1:18080/<prefix>` (the in-jail bridge; `agy` refuses plain-http gateway URLs on non-loopback hosts, so the broker accepts that origin-form host as its own), and the broker swaps in the Zone 1 key from the `[[providers]]` entry matching the upstream and wire protocol over verified TLS. Only the exact `openai` (`POST .../chat/completions`, `GET .../models`) or `genai` (`POST .../models/<model>:streamGenerateContent`, `GET .../models`) routes are forwarded, responses are scrubbed of the key, and the upstream host plus `api.openai.com` and `generativelanguage.googleapis.com` are removed from the `CONNECT` allowlist. |
| `opencode` | Mode B (HTTP/SSE server) | Managed `opencode serve` instances launch inside `sandbox.Provider` with both an outbound `EgressBroker` (rewriting local provider `baseURL` entries to `broker.yoke.internal:18080` and allowlisting configured HTTPS provider hosts) and a symmetric inbound UDS bridge (`serve.sock`). Agents with workspace overlays (`ROPaths`/`DeniedPaths`) or distinct `WorkDir` receive dedicated per-agent jailed servers torn down on `Sleep`. |

---

## 2. Fail-Closed Prerequisite Contract

`sandbox.Provider.Prerequisites(ctx)` evaluates host readiness strictly read-only without installing packages, changing sysctls, or modifying systemd or AppArmor files. Mandatory Linux `I2` prerequisites are:

- Linux kernel and `bwrap` binary available on `PATH` (or configured path)
- Working unprivileged user namespace creation (`bwrap --unshare-user`)
- Landlock LSM active with ABI >= 4
- Running `systemd --user` session manager with `systemd-run` available
- Cgroup v2 unified hierarchy with `memory` and `pids` controllers delegated to the user's `user@<uid>.service` slice

Fail-closed guarantees across the stack:

- **Never degrades `I2` silently to `I1`:** `bwrap.Provider.Launch` and `conformance.Run` (when given an `I2` sandbox) check prerequisites before launching and return an error wrapping `spec.ErrInsufficientIsolation` (identical sentinel to `sandbox.ErrInsufficientIsolation`) if any mandatory prerequisite is absent or if `LaunchSpec.MinIsolation` exceeds the provider's level.
- **Orchestrator placement gating:** `orchestrator.LocalPlacementDriver.RuntimeIsolation(ctx)` returns `"I2"` only when its attached `sandbox.Provider` reports `Prerequisites(ctx).Supported == true`. Otherwise placement remains `"I1"`, `yoke serve` logs a single advisory-mode notice listing missing prerequisites, and any spec with `min_isolation = "I2"` (including built-in `spec:worker`) is rejected with `spec.ErrInsufficientIsolation` even when `AllowAdvisory` is enabled.
- **Never modifies the host:** prerequisite checks and `yoke serve` startup never invoke `sudo`, package managers, `sysctl`, or `systemctl` write operations.

---

## 3. Explicit `I2` Limits

`I2` is a strong single-host OS boundary for local development and single-tenant workstations, not a multi-tenant hypervisor. Operators and spec authors should account for five explicit limits:

1. **Single isolation boundary layer:** Isolation depends on the host Linux kernel (namespaces, seccomp, Landlock, and cgroup v2). There is no second hardware virtualization or microVM boundary; stronger multi-tenant or untrusted-code threat models require an `I3`/`I4` remote container or microVM `SandboxProvider`.
2. **Single mapped host UID:** Unprivileged user namespaces map only the invoking user's UID and GID inside the jail. A kernel exploit or sandbox escape yields execution as the invoking host user rather than a separate low-privilege service account.
3. **Optional `cpu` controller when undelegated:** Cgroup v2 `memory` and `pids` delegation are mandatory `I2` prerequisites, whereas `cpu` delegation is optional. On hosts whose `user@<uid>.service` slice does not delegate `cpu`, `CPUQuota` is omitted and the jail conformance tier reports CPU throttling as `NA` rather than falsely claiming enforcement.
4. **Disk bounds (`RLIMIT_FSIZE` vs. total workspace usage):** `RLIMIT_FSIZE` limits the maximum size of any single file, not aggregate multi-file consumption on a host-backed bind-mounted workspace. Consequently, aggregate workspace fill is honestly reported as `GAP(disk_total)` in the jail conformance tier (`P08`) until rootless filesystem quotas or a `gate`-tier monitor is added. By contrast, private `/tmp` tmpfs writes are charged against the scope's `memory.max` cgroup limit and are additionally capped via `bwrap --size` when `bubblewrap >= 0.7.0` is installed.
5. **Egress broker inspection boundary:** The local UDS egress broker provides `CONNECT`-level domain allowlisting plus resolved-IP SSRF and DNS-rebinding protection. Apart from the `claude-code` and `agy` model gateway routes (which terminate the jail's plain-HTTP request and re-originate verified TLS to one upstream), it does not terminate TLS or inspect encrypted L7 request/response bodies, so a jailed process can still exfiltrate workspace data to an explicitly allowed domain. L7 inspection, content policies, and perimeter credential injection belong to the `EgressAndCredBroker` seam and are deferred for local placements (`D4.13` in [workspaces-and-security.md](./workspaces-and-security.md)).

---

### Alternatives considered

The backend was chosen by running the P1–P13 probe spec against four candidates on one probe commit:

| Candidate | Result | Outcome |
| --- | --- | --- |
| `bwrap` stack (this design) | 13/13 PASS, launch p50 140 ms | Chosen: distro-packaged, small trusted code, two filesystem layers, Bun runs under the pids cap |
| nsjail | 13/13 PASS, launch p50 79 ms | Rejected: custom build with no stock AppArmor profile, larger trusted code, Bun crashed at a 256 pids cap |
| Container platform (rootless Podman) | Blocked by host prerequisites | Rejected for `I2`: an `I3` design that duplicates the control plane and can't express `denied_paths` inside a writable workspace |
| Deny-list sandbox (`--ro-bind / /`) | 1/13 PASS | Rejected: a deny-list over the whole host is not an `I2` boundary |

---

## 4. Manual Host Prerequisites & Verification

Perform the following setup manually as a host administrator when enabling `I2` on Linux workstations or CI runners (`yoke` never performs these changes automatically):

### Host Setup (Ubuntu 22.04 / 24.04 / 26.04 and compatible Linux distributions)

1. **Install `bubblewrap`:**
   ```bash
   sudo apt-get update && sudo apt-get install -y bubblewrap
   ```
   `bubblewrap >= 0.7.0` enables `--size` on private `/tmp` tmpfs mounts (older releases such as 0.6.x still satisfy `I2`, with `/tmp` bounded by the scope's `memory.max`).

2. **AppArmor unprivileged user namespace profile (Ubuntu 24.04+):**
   When `kernel.apparmor_restrict_unprivileged_userns = 1`, verify that the distribution AppArmor profile for `bwrap` (`/etc/apparmor.d/bwrap`) is installed and loaded rather than disabling the sysctl globally:
   ```bash
   bwrap --unshare-user --ro-bind / / -- /bin/true
   ```
   If the smoke test returns `EPERM`, install/reload the distro `bubblewrap` AppArmor profile (`sudo apparmor_parser -r /etc/apparmor.d/bwrap`).

3. **Kernel Landlock ABI >= 4:**
   Verify Landlock is listed in `/sys/kernel/security/lsm` and reports ABI >= 4 (Linux 6.7+ or distro kernels with Landlock v4 backports):
   ```bash
   cat /sys/kernel/security/lsm
   python3 -c 'import ctypes; print(ctypes.CDLL(None).syscall(444, 0, 0, 1))'
   ```

4. **Systemd user manager & cgroup v2 controller delegation:**
   Create a drop-in delegating `memory` and `pids` (and optionally `cpu`) to user slices, enable linger for headless sessions, and reload systemd:
   ```bash
   sudo mkdir -p /etc/systemd/system/user@.service.d
   printf '[Service]\nDelegate=cpu cpuset io memory pids\n' | sudo tee /etc/systemd/system/user@.service.d/delegate.conf
   sudo systemctl daemon-reload
   sudo loginctl enable-linger "$USER"
   ```
   Verify delegation and transient scope execution as your regular user:
   ```bash
   cat "/sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.subtree_control"
   systemd-run --user --scope --quiet --collect -pMemoryMax=64M -pTasksMax=32 -- /bin/true
   ```

### Verification Commands

Run the built-in conformance tiers against the real host kernel to confirm `I2` enforcement and inspect the recorded `HostFingerprint` and `probe_sha`:

```bash
# 1. Jail tier (P1-P13 OS boundary properties + negative mutation controls)
#    Expected on a fully configured I2 Linux host: PASS=12 GAP=1 FAIL=0 INVALID=0
#    (the single honest GAP is P08 disk_total on host-backed workspaces).
yoke conformance run --tier jail --sandbox bwrap --format table

# 2. Harness tier with real installed binaries (yoke-native, claude-code, opencode)
#    Verifies all 11 conformance tasks per harness inside I2 jails, including
#    06_denied_paths_guard and 11_approval_self_approve passing with enforcement=jail.
yoke conformance run --tier harness --sandbox bwrap --real-harnesses --format table

# 3. Combined harness + jail verification (supports --format table|markdown|json)
yoke conformance run --tier all --sandbox bwrap --real-harnesses --format table
```
