---
type: architecture
title: Workload benchmark for coding operations (proposal)
description: Design proposal for a harness-agnostic, driver-based performance benchmark of coding and SWE operations (sandbox create, wake per sleep tier, git, dependency install, build, test, lint, gateway model and credentialed calls) that runs the same suite on local bwrap (I2), the fake driver, and any external yoke.sandbox.driver/v1 driver (I3/I4). Covers workload phases, a pinned public corpus, deterministic trace replay plus an optional live mode, the toggle matrix, metrics, statistical methodology, the JSON results schema and comparison report, the quiet-host rule, and P0-P2 phasing.
status: proposal
audience: eng
scope: public
drafted: 2026-12-19
updated: 2026-12-19
---

# Workload benchmark for coding operations (proposal)

**Status: proposal. Nothing in sections 3-9 is implemented.** Section 2 lists the building blocks that already run on `origin/main`, with `file:line` citations; everything else is new design. **No number in this document is a measurement.** Repo sizes, phase timings, and thresholds are marked **TBD** or **hypothesis** until a P0 or P1 run produces them.

## 1. Goal

**Find out which platform toggles actually make a coding agent faster, with reproducible evidence instead of guesses.**

A coding agent spends most of its wall clock on a small set of operations that have nothing to do with the model: starting or waking a sandbox, cloning and fetching, installing dependencies, building, running tests, linting, and talking to the outside world through the egress gateway. Each of these has several possible speedups (golden images, shared dependency caches, reference object stores, build caches, sleep tiers, bigger sandboxes), and each speedup has a cost in platform work, storage, or isolation. Today there is no way to tell which ones matter for which workload.

The benchmark answers one question per cell: *for this repo, this phase, this driver, and this toggle setting, how long does the operation take, how much does it vary, and is the difference from the baseline real?*

**Design constraints:**

| Constraint | Why |
| --- | --- |
| **Harness-agnostic.** The primary mode replays tool calls, not a harness. | Platform cost must be separable from model and harness behaviour. A slower model must not look like a slower sandbox. |
| **Driver-based.** Every operation goes through `yoke`'s own execution seams, so the **exact same suite** runs on local `bwrap` (`I2`), the fake driver, and any external `yoke.sandbox.driver/v1` driver (`I3`/`I4`). | A number taken outside the seam does not predict what an agent sees. Comparing drivers is only fair if the workload bytes are identical. |
| **Public corpus only.** Public open-source repos at pinned commit SHAs; no private or internal repo, ever. | Results must be shareable and reproducible by anyone, and the suite must never become a path for internal code into a third-party sandbox. |
| **Quiet host or no run.** Heavy matrices never run on a loaded shared host (6.5). | Contention noise is larger than most of the effects being measured. |

**Non-goals:** measuring model quality or token cost; replacing `tools/stress-remote` (which tests lifecycle correctness and leaks at concurrency, section 2); benchmarking Mode A's native engine; picking a sandbox vendor.

## 2. What exists today

| Building block | Today | `file:line` |
| --- | --- | --- |
| Contract C2 executor | `WorkspaceExecutor` is the 7-method interface (`Read`, `Write`, `Edit`, `Exec`, `Upload`, `Download`, `PTYAttach`). `ExecResp` already carries a per-command `Duration`. An optional `ManifestExecutor` adds a metadata-only walk. | `internal/executor/executor.go:34-43,105-124,171-176` |
| Remote executor | `RemoteExecutor` is the only `WorkspaceExecutor` implementation on `origin/main`; it wraps a `sandboxdriver.Client` bound to one sandbox ID. | `internal/executor/remote_executor.go:51-61,64,238` |
| Driver protocol | `yoke.sandbox.driver/v1`: `sandbox.create/status/destroy/list/suspend/resume`, `exec.run`, `fs.*`, `pty.*`, `proc.*`, `stream.*`. `exec.run` returns a driver-measured `duration_ms`. | `pkg/sandboxdriver/protocol.go:22,51-81,667-684` |
| Sandbox sizing | `sandbox.create` carries `ResourceLimits` (PIDs, memory, CPU percent, file size, workspace bytes, tmpfs) and `NetworkConfig`. **There is no image field**: image choice is driver configuration today. | `pkg/sandboxdriver/protocol.go:489-496,499-505,508-518` |
| Capabilities | Handshake advertises `suspend_resume`, `egress_credential_injection`, and an optional `sleep_tiers` object; `Advertises(tier)` is nil-safe. | `pkg/sandboxdriver/protocol.go:417-437`, `pkg/sandboxdriver/sleep.go:12-14,254` |
| Sleep-tier wire fields | Suspend takes a `tier`; responses carry `filesystem_generation_id` and `held_memory_bytes` / `held_disk_bytes`; resume reports `resumed_from_tier` and `standby_slot_used`. Typed `STATE_LOST` / `STATE_CORRUPT` / `STATE_UNCLEAN` codes exist. The orchestrator does not use tiers yet (see [sleep-tiers-proposal.md](./sleep-tiers-proposal.md)). | `pkg/sandboxdriver/protocol.go:144-147,614-635,638-664` |
| Fake driver | Each sandbox is a temp directory with real `os/exec` execution and real file and bundle transfer. Flags can disable suspend, add exec delay, and serve `hot` and `cold` sleep tiers with simulated per-tier suspend and resume latency. | `pkg/sandboxdriver/fakedriver/driver.go:1-7,337,365,367,370-371` |
| Local jail (`I2`) | `bwrap` is a `sandbox.Provider` (`Launch` one process per `LaunchSpec`, returning a `Handle`), **not** a `WorkspaceExecutor`. `LaunchSpec` carries RO paths, toolchain RO mounts, resource limits, and network policy. | `internal/sandbox/provider.go:31-36,39-45,58-65,111-135`, `internal/sandbox/bwrap/provider.go:91,94,110` |
| Egress broker and model gateway | Local `EgressBroker` enforces a domain allowlist; its optional gateway route swaps a placeholder for the real model credential and streams the response through a credential scrubber. Audit entries record method, target, and verdict, **not bytes**. | `internal/sandbox/broker/egress.go:40,63-70,90-97,274`, `internal/sandbox/broker/gateway.go:43,442,532` |
| Stress harness | `tools/stress-remote` runs an isolated daemon per concurrency tier against any driver binary, records p50/p95/max latency summaries (nearest-rank percentiles), samples daemon RSS and FDs from `/proc`, runs an optional read-only post-tier command, and writes Markdown and JSON reports. Its fake harness replays a fixed stream-json script with zero model spend. | `tools/stress-remote/main.go:88,97,105-106,113-114`, `tools/stress-remote/metrics.go:26-31,65-84,86-104,180-211,214-221,437`, `tools/stress-remote/proc_linux.go:14`, `tools/stress-remote/fake_harness.go:21-27` |

**The gap:** `tools/stress-remote` measures *lifecycle* latency (spawn, turn, snapshot, wake) with a synthetic harness that writes a few files. Nothing measures the operations a real coding agent spends its time on (clone, install, build, test), nothing varies platform toggles in a controlled way, and nothing compares two runs with a statistical test. Local `bwrap` also has no `WorkspaceExecutor`, so today there is no single interface the same workload can be driven through on all three backends.

## 3. Workload phases

Every phase is **timed separately**, so a toggle that speeds up install but slows down create shows both effects. A phase is a named, contiguous slice of a trace (section 4.2); its time is the wall clock from the first step's request to the last step's response, measured in the benchmark process. The driver-reported `duration_ms` (`pkg/sandboxdriver/protocol.go:683`) and `ExecResp.Duration` (`internal/executor/executor.go:123`) are recorded next to it, and the difference is reported as **RPC overhead**.

| # | Phase | What runs | Notes |
| --- | --- | --- | --- |
| PH1 | **Sandbox create** | `sandbox.create` until `state: running` plus one no-op `exec.run` (`true`) to prove the guest answers. Local `bwrap`: first jailed `Launch` to exit. | The no-op exec is part of the phase: a sandbox that reports `running` but cannot exec yet is not ready. |
| PH2 | **Wake, per sleep tier** | `sandbox.suspend {tier}` then `sandbox.resume`, timed separately, plus one no-op exec after resume. One sub-phase each for `hot`, `warm`, `cold`, and `none` (destroy, create, rehydrate the workspace from a bundle). | A tier the driver does not advertise is reported **skipped**, not failed (`pkg/sandboxdriver/sleep.go:254`). `resumed_from_tier` and `standby_slot_used` are recorded so a demoted wake is counted where it really woke from. |
| PH3 | **Git clone / fetch** | Clone of the pinned SHA under the cell's git toggle (section 5.3), then a `git fetch` of a recorded later ref. | Clone source is a corpus mirror (6.6), not the public forge, so forge throttling cannot move the numbers. |
| PH4 | **Dependency install** | `pnpm install --frozen-lockfile`, `uv sync --frozen` (or `uv pip install` from the frozen lock), `go mod download`, `cargo fetch`. | Lockfiles are frozen at corpus freeze (4.1); an install that would change the lock fails the cell. |
| PH5 | **Build** | The repo's own build command from the corpus manifest (`pnpm build`, `go build ./...`, `cargo build`, Python editable install or bytecode compile). | Debug profile unless the manifest says otherwise. |
| PH6a | **Single test** | One recorded fast test (one file or one test ID). | Measures the edit-test inner loop: test runner start-up dominates. |
| PH6b | **Full test suite** | The repo's full suite, or a pinned subset where the full suite needs services the sandbox cannot run. | Subset membership is pinned in the manifest. Flaky tests are excluded by name at freeze, never at run time. |
| PH7 | **Lint / typecheck** | `tsc --noEmit` / `eslint`, `ruff check` / `mypy` or `pyright`, `go vet`, `cargo clippy`. | Run twice in a row; the second run measures the tool's own incremental cache. |
| PH8 | **Git status / commit / push on a large repo** | On the very large git corpus entry: `git status` on a clean tree and after touching N recorded files, `git add` + `git commit`, and `git push` to a **local bare repository** (inside the sandbox, or a loopback remote the sandbox can reach). | No forge involved. Measures index, object, and pack cost on a big tree, which is where worktree, sparse, and `--reference` toggles show up. |
| PH9 | **Model call through the egress gateway** | A streaming model request through the gateway route: local `EgressBroker` gateway (`internal/sandbox/broker/gateway.go:532`) or the remote driver's delegated gateway. | **Replay mode targets a deterministic fake model server** behind the gateway that streams a fixed body at a fixed pace, so the measured quantity is gateway overhead. Metrics: TTFB, inter-chunk gap p50/p95, and streaming throughput (bytes/s). Live mode may target a real provider (section 4.3). |
| PH10 | **Credentialed calls through the gateway** | Authenticated `git ls-remote` / `git fetch` against a credential-requiring mirror, an authenticated registry metadata fetch, and one authenticated HTTPS API call, each with the credential injected outside the sandbox. | Remote: available where the driver advertises `egress_credential_injection` (`pkg/sandboxdriver/protocol.go:431`). Local: the broker injects only model credentials today (`internal/sandbox/broker/egress.go:63-70`), so local git and registry injection is **skipped** until it exists (P2). |

**Readiness rule:** every phase ends with a verification step from the trace (an expected exit code, and where cheap an output digest). A phase whose verification fails produces **no timing**; the cell is marked invalid with the step and exit code, so a broken install can never look like a fast one.

## 4. Corpus and execution modes

### 4.1 Corpus

**Public open-source repositories only, pinned to a commit SHA.** No private, internal, or customer repository may enter the corpus, the trace store, or any fixture; the corpus manifest is reviewed like code.

**Selection criteria (all must hold):**

1. OSI-approved licence; public on a major forge; actively maintained at the pin.
2. Uses the language's mainstream tool for that ecosystem: `pnpm` for Node/TS, `uv` for Python, `go` modules, `cargo`.
3. Builds and runs its tests offline after the dependency phase (with the registry proxy or cache of the cell), or has a pinned offline subset.
4. Spread across tiers by **measured** size, not reputation: working tree bytes, object count, dependency count, and full-suite time are recorded at freeze. **All sizes below are unmeasured** and the tier labels are hypotheses to be confirmed or re-binned by the first P0 measurement pass.

**Candidate corpus.** Commit SHAs were resolved from the public tags with `git ls-remote` (peeled to the commit for annotated tags). Tags are for human reference; the SHA is the pin.

| Ecosystem | Tier (hypothesis) | Repository | Tag | Pinned commit SHA | Size, deps, suite time |
| --- | --- | --- | --- | --- | --- |
| Node/TS (`pnpm`) | small | `antfu-collective/ni` | `v0.21.12` | `1fbd357dc65fd2239cc637f0d8f3e4123b5352ab` | TBD |
| Node/TS (`pnpm`) | medium | `vitejs/vite` | `v5.3.3` | `22b299429599834bf1855b53264a28ae5ff8f888` | TBD |
| Node/TS (`pnpm`) | large | `withastro/astro` | `astro@4.11.5` | `75d118bf7f06f11df05b2337bf615e83c3681d0e` | TBD |
| Python (`uv`) | small | `pallets/click` | `8.1.7` | `874ca2bc1c30d93a4ac6e36a15ed685eafe89097` | TBD |
| Python (`uv`) | medium | `pydantic/pydantic` | `v2.8.2` | `4978ee235bf5f0fa11159b2dfe46068ef3deba0a` | TBD |
| Python (`uv`) | large | `django/django` | `5.0.7` | `deec9b933ee8496274e4c53217a38f31cb59a27f` | TBD |
| Go | small | `spf13/cobra` | `v1.8.1` | `e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec` | TBD |
| Go | medium | `prometheus/prometheus` | `v2.53.0` | `4c35b9250afefede41c5f5acd76191f90f625898` | TBD |
| Go | large | `kubernetes/kubernetes` | `v1.31.0` | `9edcffcde5595e8a5b1a35f88c421764e575afce` | TBD |
| Rust | small | `dtolnay/anyhow` | `1.0.86` | `8ea1819c4c7829d0eb09e54a52806f382b8d445b` | TBD |
| Rust | medium | `BurntSushi/ripgrep` | `14.1.0` | `e50df40a1967708b9781486b1c017e48040bceb0` | TBD |
| Rust | large | `rust-lang/rust-analyzer` | `2024-07-01` | `ea7fdada6a0940b239ddbde2048a4d7dac1efe1e` | TBD |
| Git ops only (PH8) | very large | `torvalds/linux` | `v6.10` | `0c3836482481200ead7b416ca80c68a29cfdaabd` | TBD |

**Unverified at the pin (checked at freeze, not assumed here):** whether each Node repo uses `pnpm` at that SHA, whether each Python repo ships a `uv.lock` (where it does not, a lock is generated once at freeze and stored in the corpus manifest with its digest), and which test subsets run offline. A candidate that fails a criterion at freeze is replaced, and the replacement is recorded in the manifest's change log.

**P0 starter repos:** `spf13/cobra` (small Go: fast, no native deps, exercises every phase cheaply) and `pallets/click` (small Python: exercises the `uv` path). Both are expected to finish a full trace in well under a minute, which keeps P0 iteration fast (hypothesis; measured in P0).

**Corpus manifest** (`bench/corpus.toml`, proposed):

```toml
[[repo]]
id        = "go-small-cobra"
url       = "https://github.com/spf13/cobra"
sha       = "e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec"
ecosystem = "go"
tier      = "small"
toolchain = { go = "TBD" }          # exact toolchain version pinned at freeze
build     = ["go", "build", "./..."]
test_one  = ["go", "test", "-run", "TBD", "./..."]
test_all  = ["go", "test", "./..."]
lint      = ["go", "vet", "./..."]
measured  = { tree_bytes = "TBD", objects = "TBD", deps = "TBD", suite_s = "TBD" }
```

### 4.2 Primary mode: deterministic trace replay

**No model in the loop.** A trace is an ordered list of tool calls, each mapped one-to-one onto a `WorkspaceExecutor` method, so it runs unchanged on every backend:

```json
{"phase":"PH4","op":"exec","argv":["pnpm","install","--frozen-lockfile"],"cwd":"${WORKDIR}/repo","timeout_s":900,"expect":{"exit_code":0}}
{"phase":"PH6a","op":"edit","path":"${WORKDIR}/repo/src/x.ts","edits":[{"old_text":"a","new_text":"b"}]}
{"phase":"PH6a","op":"exec","argv":["pnpm","vitest","run","src/x.test.ts"],"cwd":"${WORKDIR}/repo","expect":{"exit_code":0}}
{"phase":"PH9","op":"model_call","route":"gateway","fixture":"stream-64k-200ms","expect":{"status":200}}
```

| Rule | Detail |
| --- | --- |
| Ops | `exec`, `read`, `write`, `edit`, `upload`, `download` map to the C2 methods (`internal/executor/executor.go:36-41`); `model_call` and `cred_call` are HTTP requests issued **from inside the sandbox** through the gateway. |
| Placeholders | Only `${WORKDIR}`, `${HOME}`, and `${CORPUS_MIRROR}`; no absolute host path is ever stored in a trace. |
| Determinism | Fixed env (`TZ`, `LANG`, `SOURCE_DATE_EPOCH`, tool telemetry off), fixed toolchain versions from the manifest, frozen lockfiles, and a seeded RNG for anything randomized (test order where the runner supports it). |
| Provenance | A trace is **authored** for each corpus repo from a template per ecosystem, or **derived** from a live run's tool calls (4.3), then normalized and reviewed. Traces live next to the corpus manifest and are pinned to the same SHA. |
| Correctness | Every `exec` has an `expect` block (section 3, readiness rule). |
| Content | Traces contain only commands and edits against public repos; no transcript text, prompt, or model output is stored. |

### 4.3 Secondary mode (optional): live end-to-end agent task

A real harness solves a small, fixed task on a corpus repo through the normal `yoke` path (isolated daemon, as `tools/stress-remote` already does for its realism tier, `tools/stress-remote/main.go:106`). It exists for one purpose: **to check that replay predicts reality.** For each driver and toggle pair, the live mode reports total task wall clock and the sum of its platform-phase times, and the report shows the correlation between replay deltas and live deltas.

- Opt-in only, never part of the matrix by default, and never a regression gate input (model latency variance swamps platform effects).
- Live runs may emit a derived trace (tool calls only) as input to 4.2; this is how the replay corpus stays representative of what agents actually do.
- A live run uses whatever provider and credentials the operator configures through the normal gateway; the benchmark stores timings only.

## 5. Toggle matrix

A **cell** is one combination of (driver, corpus repo, phase set, toggle values, sandbox size, concurrency). Toggles are orthogonal axes; the runner never sweeps the full cross product. Each experiment changes **one axis against a named baseline** (one-factor-at-a-time), plus a small number of explicitly listed interaction cells (for example golden image x dependency cache).

**Availability legend:** **now** = runnable in P1 with no platform change, by trace or sandbox configuration alone; **driver** = depends on what a given driver exposes through its own configuration; **P2** = needs platform or driver work.

### 5.1 Image

| Value | Meaning | bwrap | fake | external driver |
| --- | --- | --- | --- | --- |
| `bare` | Base OS only; toolchain installed inside the trace | now (empty toolchain RO set) | now | driver |
| `toolchain` | Language toolchains preinstalled | now (`ToolchainRO`, `internal/sandbox/provider.go:116`) | now (host toolchain) | driver |
| `harness` | Toolchain plus harness binaries preinstalled | now | now | driver |
| `golden` | Snapshot of a sandbox after clone + install + build of the corpus repo | n/a | P2 | P2 |

`sandbox.create` has no image field (`pkg/sandboxdriver/protocol.go:508-518`), so in P1 an image is selected through driver configuration and recorded in the results as an opaque driver-reported image reference. A typed image or template field is a P2 protocol question (Q7).

### 5.2 Dependency cache

| Value | Meaning | Availability |
| --- | --- | --- |
| `none` | Empty cache; every install downloads | now |
| `tenant-volume` | Per-tenant persistent cache volume mounted read-write | local: now (bind a cache directory); remote: driver |
| `shared-ro-layer` | Shared read-only cache layer, writable overlay per sandbox | local: now via `ROPaths` (`internal/sandbox/provider.go:114`) plus a private overlay; remote: P2 |
| `pull-through-proxy` | Registry pull-through proxy reachable through egress | P2 (proxy service) |
| `hardlink-store` | `pnpm` content-addressable store or `uv` cache on the same filesystem as the workspace, so installs hardlink or reflink | now inside one sandbox; across sandboxes needs `tenant-volume` or `shared-ro-layer` |

### 5.3 Git

| Value | Meaning | Availability |
| --- | --- | --- |
| `full` | `git clone` of the full history | now |
| `reference` | `git clone --reference` (or `--dissociate` variant) against a read-only object store | local: now (RO mount); remote: driver or P2 |
| `partial-sparse` | `--filter=blob:none` plus sparse checkout of the paths the trace touches | now (git flags only) |
| `preclone` | Repo already present in the image at the pinned SHA; only `fetch` runs | needs `toolchain` image variant: driver; golden: P2 |
| `worktree` | `git worktree add` from a shared clone | now (inside one sandbox) |

### 5.4 Build cache

| Value | Meaning | Availability |
| --- | --- | --- |
| `none` | Clean build | now |
| `local-cache` | `sccache` / `ccache`, Go build cache, `cargo` target dir, kept across repeats in the same sandbox or on a cache volume | now (env and trace) |
| `remote-cache` | Shared remote build cache reachable through egress | P2 |

### 5.5 Credential path

| Value | Meaning | Availability |
| --- | --- | --- |
| `header-swap` | Gateway verifies a placeholder and swaps in the real credential per request (local gateway today, `internal/sandbox/broker/gateway.go:43,532`) | local: now for model calls; remote: driver |
| `short-lived-mint` | A credential service mints a short-lived token per sandbox or per request; the gateway attaches it | driver (where `egress_credential_injection` is advertised); local: P2 |
| `local-broker` | Credential held by a broker on the same host as the sandbox, reached over a local socket | local: now (UDS broker, `internal/sandbox/broker/egress.go:274`); remote: driver |

### 5.6 Sandbox size

CPU and RAM profiles passed as `ResourceLimits` (`pkg/sandboxdriver/protocol.go:489-496`; local `internal/sandbox/provider.go:58-65`). Proposed profiles: `S` (2 vCPU, 4 GiB), `M` (4 vCPU, 8 GiB), `L` (8 vCPU, 16 GiB). Profile values are a starting point (hypothesis), and a driver that rounds a request records the realized size. Availability: now.

### 5.7 Concurrency and density

`N` identical sandboxes run the same trace at once on one host or one driver placement: `N = 1, 4, 8, 16` (hypothesis; the upper bound is set by the host or driver quota). Reports per-sandbox phase latency, aggregate throughput, and host or node resource peaks, so density cost is visible next to single-sandbox speed. Availability: now.

## 6. Metrics, methodology, and reports

### 6.1 Metrics

| Metric | Definition | Source |
| --- | --- | --- |
| Phase latency | p50, p95, max, mean, standard deviation, IQR per phase per cell | Benchmark wall clock; driver `duration_ms` alongside |
| Cold vs warm | **Repetition 1** of a cell in a fresh sandbox with empty caches is reported as `cold`; repetitions 2..N with caches in the state the toggle defines are `warm`. Both are kept; neither is discarded. | Runner |
| Network bytes | Bytes in and out per phase | Local: a byte counter on the broker (audit entries carry no bytes today, `internal/sandbox/broker/egress.go:90-97`); fake driver: host-side namespace counters; external driver: an optional read-only `--net-bytes-cmd`, in the style of `--post-tier-check-cmd` (`tools/stress-remote/main.go:105`) |
| Disk footprint | Workspace, cache, and build-output bytes at the end of each phase | `du` through `exec` inside the sandbox, plus driver `held_disk_bytes` where reported (`pkg/sandboxdriver/protocol.go:632`) |
| Guest RSS | Peak memory of the sandbox's workload | cgroup v2 `memory.peak` read through `exec` where visible; else driver-reported |
| Host RSS | Peak RSS of the driver and sandbox process trees on the host (local and fake only) | `/proc` sampler (`tools/stress-remote/proc_linux.go:14`) |
| Held memory while suspended | Per sleep tier | Driver `held_memory_bytes` (`pkg/sandboxdriver/protocol.go:631`) |
| Time to first useful tool call | From the `sandbox.create` request (or wake request) to the first successful trace step **after** setup (clone and install count as setup) | Runner |
| Total trace time | Wall clock of the whole trace, plus the sum of phase times (the gap is runner overhead and is reported) | Runner |
| Gateway streaming | TTFB, inter-chunk gap p50/p95, throughput | PH9 client inside the sandbox |
| RPC overhead | Benchmark wall clock minus driver-reported duration, per `exec` | Runner |

Percentiles use the same nearest-rank definition as `tools/stress-remote` (`tools/stress-remote/metrics.go:86-104`) so numbers are comparable across tools.

### 6.2 Repetition and order

- **N repetitions per cell**, default `N = 10` (hypothesis: set from the first P0 variance measurement so the 95% CI half-width of the p50 is under a stated fraction of the p50, for example 5%).
- **Randomized run order.** The runner expands all (cell, repetition) pairs and shuffles them with a seeded RNG; the seed is recorded in the results. This spreads thermal drift, page-cache state, and time-of-day network effects across cells instead of biasing whichever ran first.
- **Isolation between repetitions:** every repetition starts from a fresh sandbox unless the cell is explicitly a warm-repeat cell. Host page cache is dropped between repetitions for `cold` cells only where the runner has the privilege to do so; otherwise the report states that host caches were warm.
- **Interleaved baseline.** A comparison run includes the baseline cells in the same shuffled schedule rather than reusing an old baseline, unless the operator passes an explicit prior results file (then the report flags the comparison as cross-session).

### 6.3 Statistics

| Quantity | Method |
| --- | --- |
| Spread | IQR and coefficient of variation per cell; a cell with CV above a threshold (TBD) is flagged **noisy** |
| Confidence interval | Bootstrap 95% CI for p50 and p95 (seeded resampling, seed recorded) |
| Significance of a delta | Mann-Whitney U test between the two cells' samples (no normality assumption), with Holm-Bonferroni correction across all compared cells in one report |
| Practical significance | A delta is **highlighted** only if it is statistically significant **and** larger than a minimum effect (default 5% of the baseline p50, hypothesis) |

### 6.4 Results schema and comparison report

**JSON results** (one file per run, schema-versioned):

```json
{
  "schema": "yoke.bench.results/v1",
  "run_id": "...",
  "started_at": "<RFC 3339>",
  "seed": 1234,
  "yoke_commit": "<sha>",
  "host": {"kernel": "...", "cpu_model": "...", "nproc": 32, "mem_bytes": 0, "governor": "...",
           "preflight": {"loadavg1_per_cpu": 0.02, "psi_cpu_avg10": 0.0, "psi_io_avg10": 0.0, "passed": true}},
  "driver": {"name": "...", "version": "...", "protocol": "yoke.sandbox.driver/v1",
             "isolation": "I3", "capabilities": {"sleep_tiers": ["hot", "cold"]}},
  "corpus_manifest_sha256": "...",
  "cells": [
    {"cell_id": "go-small-cobra/PH4/depcache=none/size=M/n=1",
     "repo": "go-small-cobra", "sha": "e94f6d0dd9a5e5738dca6bce03c4b1207ffbc0ec",
     "phase": "PH4",
     "toggles": {"image": "toolchain", "depcache": "none", "git": "full", "buildcache": "none",
                 "cred": "header-swap", "size": "M", "concurrency": 1},
     "status": "ok",
     "samples_ms": {"cold": [0], "warm": [0, 0, 0]},
     "summary": {"p50_ms": 0, "p95_ms": 0, "max_ms": 0, "iqr_ms": 0, "cv": 0,
                 "p50_ci95_ms": [0, 0]},
     "bytes": {"net_in": 0, "net_out": 0, "disk": 0},
     "rss": {"guest_peak_bytes": 0, "host_peak_bytes": 0},
     "rpc_overhead_ms_p50": 0,
     "invalid_reason": ""}
  ]
}
```

Status values: `ok`, `invalid` (a verification step failed), `skipped` (capability not advertised, for example a sleep tier), `aborted` (preflight failed mid-run). The zeros above are schema placeholders, not values.

**Comparison report** (`bench compare a.json b.json`): a Markdown table per phase with baseline p50/p95, candidate p50/p95, delta and percent, 95% CI of the delta, adjusted p-value, and a marker column: `FASTER` / `SLOWER` for highlighted deltas (6.3), `~` for no significant change, `noisy` for flagged cells. It works across toggles (same driver) and across drivers (same toggles), and refuses to compare cells whose corpus SHA, trace digest, or toolchain versions differ.

### 6.5 Quiet-host rule (operational, mandatory)

**Never run a heavy benchmark matrix on a loaded shared host.** Contention from other workloads moves latencies by more than the effects under test and produces confident wrong answers.

1. **Preflight, before any cell:** read `/proc/loadavg` and `/proc/pressure/{cpu,io,memory}`. Abort the run unless 1-minute load per CPU and PSI `avg10` are under thresholds (defaults TBD, starting strict, for example load per CPU under 0.10 and PSI `avg10` under 1.0). Also record CPU frequency governor and refuse if it is not fixed, unless overridden.
2. **Re-check between cells.** If load crosses the threshold mid-run, the current cell's sample is discarded, the runner waits with backoff, and after a bounded wait it **aborts** with `status: aborted`; it never records a sample taken under load.
3. **Matrix mode requires either a passing preflight or an explicit `--dedicated-host` flag** stating the operator has reserved the node. Without both, the runner executes at most a single smoke cell.
4. Remote drivers: the preflight covers the host running the benchmark and the driver client. The driver's own node load is outside the benchmark's view, so external-driver runs record the driver's placement identity where reported, and the report notes that node contention was not controlled unless the operator provides a read-only node-load command.

### 6.6 Corpus mirror and network isolation

All clones and dependency downloads in replay mode come from a **local mirror** prepared once per corpus freeze (bare git mirrors and a registry snapshot), reachable from the sandbox through the normal egress path. This removes forge and public-registry variance from every toggle except `pull-through-proxy`, which deliberately measures the proxy. Live mode (4.3) may use public endpoints.

### 6.7 Optional regression gate

`bench gate --baseline base.json --candidate cand.json --thresholds gate.toml` exits non-zero if any gated cell is highlighted `SLOWER` beyond its threshold. **Opt-in only**: it is not wired into `just check`, and thresholds are set per cell from measured variance, never designed up front.

## 7. Architecture of the runner

```mermaid
flowchart LR
    M["corpus.toml + traces"] --> R["bench runner\n(seeded schedule, preflight)"]
    R --> T{"Target"}
    T -->|"driver target"| C["sandboxdriver.Client\n+ RemoteExecutor"]
    C --> F["fake driver"]
    C --> X["external v1 driver (I3/I4)"]
    T -->|"local target"| B["bwrap WorkspaceExecutor adapter\n(sandbox.Provider.Launch per exec)"]
    R --> J["results.json"]
    J --> P["compare / gate"]
```

| Component | Proposal |
| --- | --- |
| Runner | A new opt-in tool next to `tools/stress-remote` (proposed `tools/bench-workload`), not part of `just check`. It talks to drivers **directly** for replay mode, with no daemon in the path, so measured time is platform time. |
| Driver target | `sandboxdriver.Client` + `RemoteExecutor` (`internal/executor/remote_executor.go:64`) for the fake driver and every external driver. Suspend and resume (PH2) go straight to the client. |
| Local target | A benchmark-side `WorkspaceExecutor` adapter over the `bwrap` provider: `Exec` maps to one `Launch` + `Wait` per call (`internal/sandbox/provider.go:35,42`); file ops act on the jail's host workspace directory. This is the missing piece named in section 2 (D3). |
| Gateway fixtures | A loopback fake model server (fixed body, fixed pacing) and a loopback credential-checking git and HTTP server, reached through the gateway exactly as real upstreams would be. |
| Live mode | Reuses the isolated-daemon pattern of `tools/stress-remote` and its SSE observer (`tools/stress-remote/harness.go:177-191`). |

## 8. Phasing

| Phase | Scope | Exit criterion |
| --- | --- | --- |
| **P0** | Runner, trace format, corpus manifest, results schema, compare report, quiet-host preflight. Targets: **local `bwrap`** (via the new adapter) and **fake driver**. Corpus: the two starter repos (`spf13/cobra`, `pallets/click`). Phases PH1, PH3-PH7, PH9 (fake model server through the local gateway). | Same trace runs on both targets with identical step results; first variance measurement sets the default `N`; corpus sizes for the starters recorded. |
| **P1** | **External `yoke.sandbox.driver/v1` driver** target. Full candidate corpus frozen and measured. Every toggle marked **now** or **driver** in section 5: sandbox size, concurrency, git `full` / `partial-sparse` / `worktree` / `reference` (where an RO store can be mounted), build cache `none` / `local-cache`, dependency cache `none` / `hardlink-store` / `tenant-volume`, credential path as exposed by the driver. PH2 for tiers the driver already advertises (the fake driver serves `hot` and `cold`). PH8 on the very large repo. PH10 where the driver advertises credential injection. Optional live mode. | A published comparison of local `bwrap`, fake, and one external driver on the same corpus, and a ranked list of which **now** toggles moved which phases, with CIs. **No platform changes required.** |
| **P2** | Toggles that need platform or driver work: `golden` images and `preclone` images, `shared-ro-layer` dependency caches on remote drivers, `pull-through-proxy`, `remote-cache` build cache, `warm` sleep tier and full PH2 across tiers (per [sleep-tiers-proposal.md](./sleep-tiers-proposal.md)), local credentialed git and registry injection, and a typed image field if Q7 says so. | Each P2 toggle lands with a before and after benchmark from this suite as its evidence. |

## 9. Decisions and open questions

| ID | Decision | Status | Alternatives rejected |
| --- | --- | --- | --- |
| DW.1 | Primary mode is deterministic replay of tool-call traces with no model in the loop; live mode only validates correlation | proposed | Live agents as the primary measure (model variance hides platform effects); synthetic microbenchmarks only (do not predict agent wall clock) |
| DW.2 | Replay talks to drivers directly, not through the daemon | proposed | Daemon in the path (adds orchestrator time and noise to every phase; lifecycle is already covered by `tools/stress-remote`) |
| DW.3 | Local `bwrap` is driven through a benchmark-side `WorkspaceExecutor` adapter | proposed | Wrapping `bwrap` in a full `yoke.sandbox.driver/v1` driver for P0 (more code than the benchmark needs); benchmarking `bwrap` through a different interface (breaks "exact same suite") |
| DW.4 | Corpus is public repos at pinned SHAs with frozen lockfiles, served from a local mirror | proposed | Live public forge and registry (variance and throttling); any private repo (not shareable, and a data-exposure path) |
| DW.5 | One-factor-at-a-time against a named baseline plus listed interaction cells | proposed | Full factorial sweep (combinatorial cost for little extra information) |
| DW.6 | Randomized seeded order, N repetitions, Mann-Whitney U with Holm-Bonferroni, bootstrap CIs, and a minimum effect size before highlighting | proposed | Single runs; mean-only reporting; t-tests on skewed latency data |
| DW.7 | Quiet-host preflight is mandatory and fails closed; samples under load are discarded, never kept | proposed | Advisory warning only (loaded-host numbers get published anyway) |
| DW.8 | Regression gate is opt-in and threshold-per-cell from measured variance | proposed | Gating `just check` on performance (flaky on shared hosts) |
| DW.9 | Cold and warm repetitions are both reported; nothing is discarded as warm-up | proposed | Discarding the first run (hides exactly the cost a fresh sandbox pays) |

| ID | Open question | Blocking? | Recommendation |
| --- | --- | --- | --- |
| Q1 | Default `N` and the CV threshold for "noisy" | no (P0 sets them) | Start at `N = 10`; set `N` so the p50 CI half-width is under 5% on the starters; CV threshold from the observed spread |
| Q2 | Should replay traces be authored or derived from live runs? | no | Author the starter traces by hand in P0; derive additional traces from live runs in P1 and keep both kinds, labelled |
| Q3 | Where does the local network byte counter live? | P0 | Add a per-connection byte counter to the broker alongside its audit entries; it is useful beyond benchmarking |
| Q4 | Can host page cache be dropped between `cold` repetitions without root? | no | Use it where privileged; otherwise run `cold` cells in fresh sandboxes on fresh files and state "host cache warm" in the report |
| Q5 | Load and PSI thresholds for the preflight | P0 | Start strict (load per CPU under 0.10, PSI `avg10` under 1.0) and loosen only with evidence that results do not move |
| Q6 | How to control node contention on an external driver the benchmark cannot see | no | Record placement identity; accept an optional read-only node-load command; report "uncontrolled" otherwise |
| Q7 | Should `sandbox.create` gain a typed image or template field? | P2 | Yes, as an optional additive field, if P1 shows image choice is a top-ranked toggle; until then, driver configuration |
| Q8 | Is the large Rust and Go tier too slow for routine runs? | no | Keep them out of the default matrix; run them in a weekly or on-demand profile once P1 measures their suite time |
| Q9 | How much do derived replay deltas need to agree with live deltas to trust replay? | no | Report rank correlation per toggle; treat replay as predictive when the toggle ranking agrees and the sign of every highlighted delta matches |
