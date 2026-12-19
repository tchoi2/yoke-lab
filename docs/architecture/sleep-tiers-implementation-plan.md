---
type: architecture
title: Sleep tiers implementation plan (yoke side)
description: Phased, PR-by-PR implementation plan for the yoke side of the sleep tiers proposal, proven end to end against the in-repo fake driver. Groups twelve mergeable phases into three provider deliveries (hot plus cold; warm with a fresh launcher start; sub-second warm), and fixes for every phase the files, wire types, SQLite schema, config keys, invariants, tests, docs updates, dependencies, and review model.
status: plan
audience: eng
scope: public
drafted: 2026-12-18
updated: 2026-12-18
---

# Sleep tiers implementation plan (yoke side)

**Status: plan. Nothing here is implemented.** This document turns [sleep-tiers-proposal.md](./sleep-tiers-proposal.md) (the "proposal", cited by section number) into a sequence of separately reviewable, separately mergeable pull requests on the `yoke` side. Every phase is proven against the in-repo fake driver (`pkg/sandboxdriver/fakedriver`) with no external dependency; any real driver that advertises sleep tiers is then validated by the same conformance suite and stress harness.

Every `file:line` anchor below was checked against `origin/main` at `26cb61f`. Anchors name the current code a phase changes or calls; line numbers drift as phases land, so each phase re-anchors before it starts.

---

## 1. Scope and ground rules

**In scope.** Protocol deltas and OpenRPC; fake-driver tier simulation and deterministic fault injection; driver conformance checks; Zone 1 persistence, wake verification, fallback, and the single-use generation fence; lease, credential, retire, reconcile, and orphan-scan rules; the sleep ladder, per-placement hot RAM cap, and demotion policy; observability across CLI, API, and Web UI; the stress-harness extension.

**Out of scope (explicitly deferred).**

| Deferred item | Why | Entry criterion for a later plan |
| --- | --- | --- |
| Harness process kept alive across `warm` (proposal 4.2) | `warm` restores a memory image into a new VMM process, so the harness's stream, the driver-side process handle, and the write-silence proof all cross a restore, not a pause. That needs its own design. (`hot` is covered by P4b.) | P4b has run in production on `hot`, and Delivery 3 numbers show the native-resume relaunch dominates `warm` wake latency. |
| `Hibernated` as a real agent state (proposal 4.1, QS.3) | The proposal leans to shipping tiers under `Sleeping` first. | `cold` has run a multi-day soak (M6) under `Sleeping`. |
| Golden clones (provider requirement P2.5) | Needs a separate proposal. | Never inside this plan. |
| Balloon free page reporting | Provider-side only; reaches `yoke` through `held_memory_bytes`. | None on the `yoke` side. |

**What this plan therefore delivers.** For `hot`, `warm`, and `cold`: the environment is preserved (installed packages, the rest of `HOME`, caches, and, for `hot` and `warm`, background processes the agent started), and no setup script or wake notice runs on a clean resume. For `hot` on an eligible driver and adapter, P4b also keeps the harness process alive, so a clean `hot` wake is the provider's unpause plus the manifest check, with no native-resume relaunch. For `warm`, and whenever P4b falls back, the harness is still relaunched with a native resume (about 1 s, proposal 4.2); Delivery 3 measures how far each step is from the target.

**Ground rules for every phase.**

1. **Ships disabled.** `[sandbox.sleep].tiers = []` is the default from the first phase that reads it until the last; with it, behaviour is byte-for-byte today's (proposal DS.11). No default duration or budget is invented: a key that a configured tier needs and that has no measured default fails validation (fail closed).
2. **No half-wired code.** Each phase is reachable from a test or a config path in the same PR. A wire field lands together with the fake-driver behaviour or the Zone 1 reader that exercises it, or with a wire round-trip test when it is a published protocol type.
3. **Docs move with code.** Each phase lists its `current-state.md` and `README.md` edits; `current-state.md` describes only merged behaviour with `file:line` anchors (decision D0.6 in [README.md](./README.md)).
4. **Local gate.** `just check` passes before every push, including `go test -race` on every touched package and `just openrpc-check` when protocol types move (`justfile:47-53`).
5. **Proof by running.** Each PR description carries real output from the fake driver end to end (conformance report, `yoke agents show` output, or stress report), not only test commands.

### 1.1 Delivery sequencing

Phases are grouped to match the three provider deliveries, so each delivery can be turned on in `yoke` as soon as the provider's matching items pass (proposal 4.7).

| Delivery | Provider delivers | `yoke` phases | Turns on |
| --- | --- | --- | --- |
| **Delivery 1: `hot` + `cold`** | Pause-in-place and durable-disk suspend/resume, typed lost/corrupt/unclean errors, actual tier, held cost, generation, and placement reporting, announced demotion; optionally `hot_keeps_procs` for harness-alive `hot` | P1 to P7, including P4b | `tiers = ["hot", "cold"]`; harness kept across `hot` where the driver and adapter support it |
| **Delivery 2: `warm` with a fresh launcher start** | Memory snapshot plus disk on node-local storage, acknowledged after fsync, consumed by its resume, guest `CLOCK_REALTIME` step before ready | P8, P9 | `tiers = ["hot", "warm", "cold"]`; `warm` reported as not sub-second |
| **Delivery 3: sub-second `warm`** | Standby-slot pool, snapshot-node-affinity scheduling, measured end-to-end `warm` SLO | P10, P11 | `warm` presented as sub-second where standby slots exist |

```
Delivery 1:  P1 protocol --> P2 fake hot/cold --> P3 conformance hot/cold
                 |                                     |
                 +--> P4 Zone 1 wake + fence (needs P2) +--> P4b harness alive across hot (needs P4, P3)
                                                       +--> P5 unclean, retire, reconcile
                                                       +--> P6 ladder, hot cap, demotion (needs P4)
                                                       +--> P7 observability (needs P4; P4b, P6 for their fields)
Delivery 2:  P8 fake + conformance warm (needs P3) --> P9 yoke warm (needs P5, P6, P8)
Delivery 3:  P10 standby + affinity (needs P9) --> P11 stress harness per tier (needs P7, P10)
```

### 1.2 Review model

| Phase | Worker model | Opus security review | Why |
| --- | --- | --- | --- |
| P1 protocol | Sonnet | **Yes** | Published wire contract; error-code and `data` shape are permanent in `v1`. |
| P2 fake hot/cold | Sonnet | No | Test double only. |
| P3 conformance hot/cold | Sonnet | No | Test suite; mutation tests prove it bites. |
| P4 Zone 1 wake + fence | Opus | **Yes** | Leader fence, generation fence, session-lease hold, fallback destroy. |
| P4b harness alive across `hot` | Opus | **Yes** | Live process kept in a frozen environment; write-silence proof gates input to it; stream reattach; fallback must never leave two harnesses. |
| P5 unclean, retire, reconcile | Sonnet | **Yes** | Workspace overwrite after repair; destroy paths; credential and egress rules. |
| P6 ladder and hot cap | Sonnet | No (Opus design review of the policy controller) | Policy, not trust boundary; races reviewed by `-race` and the S-series tests. |
| P7 observability | Sonnet | No | Read-only projections (including `harness_kept`); checked by the existing secret-redaction tests. |
| P8 fake + conformance warm | Sonnet | No | Test double and suite. |
| P9 yoke warm | Opus | **Yes** | Single-use restore, clock check gating credential expiry. |
| P10 standby + affinity | Sonnet | No | Accounting and admission classification. |
| P11 stress harness | Sonnet | No | Measurement tool. |

---

## 2. Cross-cutting contracts

These hold in every phase. Each phase's invariants refer back to them by ID.

### 2.1 Wire names

The task wording "actual tier" maps onto the proposal's wire names, which this plan keeps unchanged: the suspend response field `tier` (must equal the request) and the resume response field `resumed_from_tier` (never higher than requested). Error codes follow proposal 3.3 exactly: `STATE_LOST = -32009`, `STATE_CORRUPT = -32010`, `STATE_UNCLEAN = -32011`.

**Plan-introduced optional fields** (additive to the proposal's deltas; P1 adds them to the proposal 3.1 and 3.2 tables in the same PR so the proposal stays the design of record):

| Field | Where | Purpose |
| --- | --- | --- |
| `reports_placement`, `reports_held_cost` | `capabilities.sleep_tiers` | Lets policy pick byte cap vs count-only cap at handshake time instead of after the first suspend (proposal 4.3). |
| `clock_resynced` (bool), `clock_residual_skew_us` (int64) | `sandbox.resume` response | Driver attestation that the guest clock was stepped and verified before `running`, and the residual it measured (proposal 3.1, provider requirement P0.4). Informational; Zone 1 still probes (2.4). |
| `placement_key` | `sandbox.resume` response | Lets Zone 1 see a restore that landed on a different placement than recorded (Delivery 3 affinity check). |
| `standby_slot_used` (bool) | `sandbox.resume` response | Driver-reported "woke into a standby slot" (proposal section 7 scenario 2 row). |
| `held_memory_bytes`, `held_disk_bytes`, `placement_key` | `sandbox.state` notification | Keeps the hot cap exact after a provider-initiated demotion without a follow-up `sandbox.status`. |
| `demotion_state` (`in_progress` or `committed`), `demotion_target_tier`, `demotion_started_at` | `sandbox.state` notification, `sandbox.status`, `sandbox.list` | A provider-initiated demotion is not instant (a `warm` to `cold` upload of an 8 GiB guest can take minutes). The driver announces the start (`in_progress`, tier and generation unchanged) and later the commit (`committed`, new tier and generation). Provider requirement P2.2's 1 s bound is measured from the commit, not from the start of data movement. |
| `hot_keeps_procs` (capability); `stream_id` on `proc.spawn`; proc streams accepted by `stream.attach` | `capabilities.sleep_tiers`, `proc.spawn` response, `stream.attach` | Added in P4b (not P1): lets a `hot` suspend keep the harness process frozen with its stream, and lets Zone 1 reattach after a driver reconnect. |
| `held_memory_bytes`, `held_disk_bytes` | `sandbox.status` and `sandbox.list` for a **running** sandbox | After a `warm` `copyonwrite` resume the snapshot file stays privately mapped for the life of the running guest, so the sandbox still holds node disk while running. |

### 2.2 Single-use generation fence (Zone 1)

A `warm` memory image restored twice forks the sandbox (duplicate identities, sockets, and entropy; proposal 3.1 tier contracts). The driver promises at-most-once restore, but `yoke` must not depend on that promise alone. Zone 1 therefore enforces **at most one resume attempt per recorded generation, for every tier**, independent of the driver:

- **G1. One row per generation, never reused.** Every `filesystem_generation_id` a driver returns (suspend, demotion, repaired resume, or `sandbox.state` demotion) is inserted into `sleep_generations` with `UNIQUE(env_id, generation_id)`. A driver that returns a generation already present for that environment is treated as `STATE_LOST` (I3): the insert fails, nothing is adopted.
- **G2. Monotonic sequence.** Each environment carries `sleep_seq`, a strictly increasing integer advanced by one on every mint (suspend, demotion, recovery) **and on every resume attempt**. A generation row records the `sleep_seq` it was minted at; the expected generation is always the active row with the highest sequence.
- **G3. Consume before send.** Before any `sandbox.resume` RPC, Zone 1 runs one fenced compare-and-swap: `UPDATE sleep_generations SET state='consumed', consumed_seq=? WHERE env_id=? AND generation_id=? AND state='active'` together with the `sleep_seq` advance, under the leader fence. If the update does not change exactly one row, **no RPC is sent** and the wake takes the fallback path (I3). The resume request carries that generation as `expected_filesystem_generation_id`.
- **G4. A consumed generation is never retried.** Whatever happens after G3 (success, typed error, timeout, driver loss, daemon crash), the generation stays `consumed`. A later wake for the same environment finds no active generation and takes I3. A timeout therefore costs one rehydrate, never a second restore of the same image.
- **G5. Returned generation must match.** A clean resume must return exactly the consumed generation (proposal I2); a repaired resume must return a new generation that G1 accepts. Anything else is I3.
- **G6. Stale notifications cannot roll back.** A `sandbox.state` demotion is applied only if its generation is new (G1), its tier is strictly lower than the recorded tier, and the environment is still suspended with an active generation. Otherwise it is recorded as an ignored event and changes nothing.
- **G7. The record is the only authority.** "Consumed" is an explicit state on the generation row. It is never inferred from whether a snapshot file exists, was deleted, or is still mapped (after a `warm` `copyonwrite` resume the file stays mapped for the life of the running guest, section 2.1). Neither the fake driver nor Zone 1 uses file presence as a single-use signal.
- **G8. Clones are out of scope.** No protocol operation restores one image as a second sandbox; if one is ever added it needs its own fence.

G1 to G5, G7 and G8 land in P4 for all tiers. G6 lands with P6, alongside R3 and `TestStaleDemotionNotificationIgnored`, because P4 does not consume `sandbox.state` demotion notifications. P9 adds the `warm`-specific tests (double restore, replayed resume, replayed notification) on top.

### 2.3 Wake outcomes, setup script, and wake notice

One classifier, `classifyWake`, decides every wake (proposal I2 to I5). It is a pure function of the recorded environment, the resume outcome or error, and config, so every branch is table-tested without a driver.

| Outcome (`wake_path`) | Trigger | Setup script | Wake notice | Phase |
| --- | --- | --- | --- | --- |
| `hot_wake` | Clean resume, `resumed_from_tier = hot`, generation equal. Sub-flag `harness_kept` (P4b): `true` when the live harness was reattached, `false` with a reason (`write_silence`, `reattach`, `not_eligible`) when it was relaunched | Skipped | None | P4; P4b adds `harness_kept` |
| `warm_wake` | Clean resume, `resumed_from_tier = warm`, generation equal, clock check passed | Skipped | None | P9 |
| `cold_wake` | Clean resume, `resumed_from_tier = cold`, including an announced demotion from `hot` / `warm` (for example a `warm` snapshot lost with its node and served from the durable disk) | Skipped | Short "processes stopped" wording; when the requested tier was higher, the notice also says the agent "woke from durable storage after its node was lost or drained" | P4 |
| `unclean_recovered` | `STATE_UNCLEAN`, then one opt-in retry returning `recovered_from_unclean_shutdown = true` and a new generation | **Run** | Recovery wording | P5 |
| `rehydrate_fallback` | `STATE_LOST` (including `warm` state lost on node loss or power-off), `STATE_CORRUPT`, generation mismatch, fence refusal, resume timeout, tier no longer advertised, clock check failed, failed repair | **Run** | Today's "recreated" wording plus a one-line reason | P4 (P5 adds repair failure, P9 adds clock) |
| `fresh` | No tier configured or advertised (today's destroy-on-idle) | Run | Today's "recreated" wording | unchanged |

### 2.4 Clock verification (`warm`; `hot` checked only by conformance)

On every `warm` resume, before the harness starts, Zone 1 runs one bounded `exec.run` of the probe argv `sandboxdriver.GuestClockProbeArgv` (`date -u +%s%N`), records host time before and after, and computes `skew = guest - midpoint(host_before, host_after)`. The check passes when `|skew| <= clock_skew_max + (host_after - host_before) / 2`. A driver whose resume response says `clock_resynced: false`, or a probe that fails or exceeds the bound, makes the wake `rehydrate_fallback` with reason `clock`. `clock_skew_max` is the proposal's stated correctness bound (50 ms, proposal 3.1), not a tuned default.

---

## 3. Delivery 1: `hot` + `cold`

### P1. Protocol deltas, typed errors, and OpenRPC

**Goal and PR boundary.** Every wire change of proposal 3.1 to 3.4 plus the 2.1 additions, in `pkg/sandboxdriver` only, with the regenerated `openrpc.json`, registry, and wire tests. No caller changes behaviour: existing client methods keep their signatures, so the PR is reviewable as a pure contract change. Fields for all three tiers land here because tier names are an enum on one field; there is no `warm`-only wire type to defer.

**Files.**

| Action | Path | Change |
| --- | --- | --- |
| Modify | `pkg/sandboxdriver/protocol.go` | Types and constants below; sentinels next to `pkg/sandboxdriver/protocol.go:146-175`; codes after `pkg/sandboxdriver/protocol.go:142`; `RPCError.Unwrap` and `ErrorToRPC` cases (`pkg/sandboxdriver/protocol.go:197,226`). |
| Create | `pkg/sandboxdriver/sleep.go` | Tier helpers, validation, `StateError`, `GuestClockProbeArgv`. |
| Create | `pkg/sandboxdriver/sleep_test.go` | Unit and wire tests below. |
| Modify | `pkg/sandboxdriver/spec_registry.go` | Add the three error specs to `protocolErrors` (`pkg/sandboxdriver/spec_registry.go:317-331`); add `"StateLost", "StateCorrupt", "StateUnclean"` to `sandbox.resume` errors and `"StateLost", "LimitExceeded"` to `sandbox.suspend` errors (`pkg/sandboxdriver/spec_registry.go:89-105`); update the `sandbox.state` summary (`pkg/sandboxdriver/spec_registry.go:305`). |
| Modify | `pkg/sandboxdriver/spec_registry_test.go` | Extend the capabilities fixture (`pkg/sandboxdriver/spec_registry_test.go:298`) with a full `SleepTiers` object; the existing drift test (`pkg/sandboxdriver/spec_registry_test.go:519`) then covers the regenerated file. |
| Modify | `pkg/sandboxdriver/client.go` | Add `SuspendSandboxWith(ctx, SuspendSandboxReq)` and `ResumeSandboxWith(ctx, ResumeSandboxReq)`; keep `SuspendSandbox` / `ResumeSandbox` (`pkg/sandboxdriver/client.go:2047,2056`) as wrappers sending an empty tier. |
| Regenerate | `pkg/sandboxdriver/openrpc.json` | `just openrpc-gen` (`tools/openrpcgen/main.go:21`). |
| Modify | `docs/architecture/remote-sandbox-driver.md` | Wire-surface counts (`docs/architecture/remote-sandbox-driver.md:49`: 16 error entries) and the suspend/resume paragraph (`docs/architecture/remote-sandbox-driver.md:55`). |
| Modify | `docs/architecture/sleep-tiers-proposal.md` | Add the 2.1 plan-introduced fields to the 3.1 and 3.2 tables. |

**Types (exact names).**

```go
// Sleep tiers (proposal 3.1). Empty string on a request means "driver default".
const (
    SleepTierHot  = "hot"
    SleepTierWarm = "warm"
    SleepTierCold = "cold"
)
const (
    SurvivesDriverRestart = "driver_restart"
    SurvivesNodeReboot    = "node_reboot"
    SurvivesNodeLoss      = "node_loss"
)
const (
    DemotionReasonMemoryPressure = "memory_pressure"
    DemotionReasonNodeDrain      = "node_drain"
)
const (
    ErrCodeStateLost    = -32009
    ErrCodeStateCorrupt = -32010
    ErrCodeStateUnclean = -32011
)
var (
    ErrStateLost    = errors.New("sandbox suspended state lost")
    ErrStateCorrupt = errors.New("sandbox suspended state corrupt")
    ErrStateUnclean = errors.New("sandbox filesystem not cleanly sealed")
)

type SleepTierAdvert struct {
    Tier                  string         `json:"tier"`
    ResumeP50Ms           float64        `json:"resume_p50_ms,omitempty"`
    ResumeP95Ms           float64        `json:"resume_p95_ms,omitempty"`
    SuspendP50Ms          float64        `json:"suspend_p50_ms,omitempty"`
    HeldMemoryBytesPerGiB int64          `json:"held_memory_bytes_per_gib,omitempty"`
    HeldDiskBytesPerGiB   int64          `json:"held_disk_bytes_per_gib,omitempty"`
    Survives              string         `json:"survives,omitempty"`
    MeasuredAt            time.Time      `json:"measured_at,omitempty"`
    SampleCount           int            `json:"sample_count,omitempty"`
    Standby               *StandbyAdvert `json:"standby,omitempty"` // warm only
}
type StandbyAdvert struct {
    SlotsPerNode   int     `json:"slots_per_node"`
    ReplenishP50Ms float64 `json:"replenish_p50_ms,omitempty"`
}
type SleepTiersCapability struct {
    Tiers               []SleepTierAdvert `json:"tiers"`
    DemoteWithoutResume bool              `json:"demote_without_resume,omitempty"`
    DemotionFence       bool              `json:"demotion_fence,omitempty"`
    FSCKRecovery        bool              `json:"fsck_recovery,omitempty"`
    ClockResync         bool              `json:"clock_resync,omitempty"`
    ReportsPlacement    bool              `json:"reports_placement,omitempty"`
    ReportsHeldCost     bool              `json:"reports_held_cost,omitempty"`
}
// Capabilities (pkg/sandboxdriver/protocol.go:383-398) gains:
//   SleepTiers *SleepTiersCapability `json:"sleep_tiers,omitempty"`

// SuspendSandboxReq (pkg/sandboxdriver/protocol.go:552-554) gains:
//   Tier                           string `json:"tier,omitempty"`
//   ExpectedFilesystemGenerationID string `json:"expected_filesystem_generation_id,omitempty"`
// SuspendSandboxResp (pkg/sandboxdriver/protocol.go:557-560) gains:
//   Tier, FilesystemGenerationID string; HeldMemoryBytes, HeldDiskBytes int64;
//   PlacementKey string; StandbySlotsFree *int   (all omitempty)
// ResumeSandboxReq (pkg/sandboxdriver/protocol.go:563-565) gains:
//   ExpectedFilesystemGenerationID string `json:"expected_filesystem_generation_id,omitempty"`
//   AllowFSCKRecovery bool `json:"allow_fsck_recovery,omitempty"`
// ResumeSandboxResp (pkg/sandboxdriver/protocol.go:568-571) gains:
//   ResumedFromTier, FilesystemGenerationID string; RecoveredFromUncleanShutdown bool;
//   ClockResynced *bool; ClockResidualSkewUs *int64; PlacementKey string; StandbySlotUsed *bool
// StatusSandboxResp (pkg/sandboxdriver/protocol.go:507-515) and ListedSandbox (pkg/sandboxdriver/protocol.go:538-544) gain:
//   SleepTier string `json:"tier,omitempty"`; FilesystemGenerationID string;
//   HeldMemoryBytes, HeldDiskBytes int64; PlacementKey string; StandbySlotsFree *int
// SandboxStateNotif (pkg/sandboxdriver/protocol.go:806-812) gains:
//   SleepTier, FilesystemGenerationID, Reason, PlacementKey string;
//   HeldMemoryBytes, HeldDiskBytes int64;
//   DemotionState, DemotionTargetTier string; DemotionStartedAt time.Time
// StatusSandboxResp and ListedSandbox also gain the three demotion fields, and
// their held_* fields are valid for running sandboxes too (section 2.1).
const (
    DemotionStateInProgress = "in_progress"
    DemotionStateCommitted  = "committed"
)

type StateErrorData struct {
    Tier                   string `json:"tier,omitempty"`
    FilesystemGenerationID string `json:"filesystem_generation_id,omitempty"`
    Detail                 string `json:"detail,omitempty"`
}
// StateError wraps one of the three sentinels with its data. ErrorToRPC maps it
// to the matching code with Data set; RPCError.Unwrap maps the code back to the
// sentinel; DecodeStateErrorData(err) recovers the data on the client side.
type StateError struct { Kind error; Data StateErrorData }
```

Helpers in `sleep.go`: `IsValidSleepTier(string) bool`, `SleepTierRank(string) int` (`hot=3, warm=2, cold=1`), `(SleepTiersCapability) Advertises(tier) bool`, `ValidateSleepTiersCapability(*SleepTiersCapability) error` (known tiers, no duplicates, known `survives`, `standby` only on `warm`, non-negative numbers), `ValidateSuspendResp(req, resp) error` (tier equal to a non-empty request, non-empty generation, non-negative held values), `ValidateResumeResp(req, resp) error` (known `resumed_from_tier`; `recovered_from_unclean_shutdown` only when the request allowed repair), and `var GuestClockProbeArgv = []string{"date", "-u", "+%s%N"}`.

**Invariants.**

- P1-I1: A handshake without `sleep_tiers` decodes to `nil`, and every new response field is `omitempty`: a pre-tier driver's bytes round-trip unchanged (DS.1).
- P1-I2: `errors.Is(rpcErr, ErrStateLost)` holds across the process boundary for each of the three codes, and `DecodeStateErrorData` returns the exact `data` sent.
- P1-I3: `ValidateResumeResp` rejects `recovered_from_unclean_shutdown: true` when the request did not set `allow_fsck_recovery` (proposal 3.3: never repair silently).

**Tests.** `TestSleepTierWireRoundTrip` (every new field through `json.Marshal` and the NDJSON codec); `TestLegacyHandshakeOmitsSleepTiers` (golden bytes of today's fake handshake unchanged); `TestStateErrorCodesUnwrap` (table over the three codes, including `data`); `TestValidateSleepTiersCapability` and `TestValidateSuspendResumeResp` tables with one negative row per rule; `TestProtocolRegistryCoversProtocolConstants` (`pkg/sandboxdriver/spec_registry_test.go:132`) extended for the new codes; `TestServerDispatchesAllRegistryClientMethods` (`pkg/sandboxdriver/spec_registry_test.go:442`) unchanged and passing; `just openrpc-check` zero drift. Mutation check: dropping one `case` from `Unwrap` must fail `TestStateErrorCodesUnwrap`.

**Docs.** `current-state.md` section 6: protocol row gains "optional sleep-tier fields and three typed state errors, unused by Zone 1". `README.md`: none.

**Dependencies.** None. **Review:** Sonnet worker, Opus security review of the error and `data` shape.

### P2. Fake driver: `hot` and `cold` simulation with deterministic faults

**Goal and PR boundary.** The fake driver implements the `hot` and `cold` tier contracts (proposal 3.1) with generation tracking, placement keys, held cost, simulated latency, persisted sleep state, and every Delivery 1 fault, all driven by `Config` fields, CLI flags, and an in-process hook. `warm` stays unadvertised until P8. Today's `SuspendSandbox` only flips a state field and kills spawned processes (`pkg/sandboxdriver/fakedriver/driver.go:943-972`).

**Files.**

| Action | Path | Change |
| --- | --- | --- |
| Create | `pkg/sandboxdriver/fakedriver/sleep.go` | Tier state machine, generation minting, placement, held cost, persisted sleep journal, fault table. |
| Create | `pkg/sandboxdriver/fakedriver/sleep_test.go` | Unit tests below. |
| Modify | `pkg/sandboxdriver/fakedriver/driver.go` | `Config` fields (`pkg/sandboxdriver/fakedriver/driver.go:45-86`); flags in `RunCLI` (`pkg/sandboxdriver/fakedriver/driver.go:277`); advertise `SleepTiers` in `Handshake` (`pkg/sandboxdriver/fakedriver/driver.go:397,427`); route `SuspendSandbox` / `ResumeSandbox` (`pkg/sandboxdriver/fakedriver/driver.go:943,975`) through `sleep.go`; report tier fields in `SandboxStatus` and `ListSandboxes` (`pkg/sandboxdriver/fakedriver/driver.go:676,869`); `DestroySandbox` and `cleanupSandbox` remove every generation (`pkg/sandboxdriver/fakedriver/driver.go:786,918`); `ExecRun` (`pkg/sandboxdriver/fakedriver/driver.go:1030`) starts each command in its own process group so `cold` can stop background children. |
| Modify | `pkg/sandboxdriver/fakedriver/driver_test.go` | Keep `TestFakeDriverSymlinkEscapeAndUnsupportedSuspendAndGitBundleDownload` (`pkg/sandboxdriver/fakedriver/driver_test.go:53`) passing unchanged. |

**Config and flags.**

| `Config` field | Flag | Meaning |
| --- | --- | --- |
| `SleepTiers []string` | `--sleep-tiers hot,cold` | Tiers advertised and served; empty keeps today's tier-less suspend. |
| `SleepPlacementKeys int` | `--sleep-placement-keys N` | Number of simulated placements; sandboxes are assigned round-robin; keys are opaque (`pk-` plus 12 hex chars of a keyed hash), never a host name. |
| `SleepMemoryBytes int64` | `--sleep-memory-bytes` | Simulated guest memory per sandbox; `hot` reports it as `held_memory_bytes`. |
| `SleepResumeLatency map[string]time.Duration` | `--sleep-resume-latency hot=2ms,cold=300ms` | Deterministic sleep inside resume (simulated wake latency). |
| `SleepSuspendLatency map[string]time.Duration` | `--sleep-suspend-latency` | Same for suspend and demotion. |
| `SleepDemoteWithoutResume bool` | `--sleep-demote-without-resume` | Advertise and accept demotion. |
| `SleepFSCKRecovery bool` | `--sleep-fsck-recovery` | Advertise and honour `allow_fsck_recovery`. |
| `SleepClockResync bool` (default `true`) | `--sleep-no-clock-resync` | Advertise `clock_resync`. |
| `SleepFaultDir string` | `--sleep-fault-dir DIR` | One-shot fault files, below. |
| `SleepStateDir string` | defaults to `--root` (`pkg/sandboxdriver/fakedriver/driver.go:285`) | Where the sleep journal lives, so a restarted fake reports suspended sandboxes. |

**Tier behaviour.**

| Tier | Processes | Filesystem | `held_memory_bytes` | `held_disk_bytes` | Restore count |
| --- | --- | --- | --- | --- | --- |
| `hot` | Background process groups receive `SIGSTOP`, resumed with `SIGCONT`: same PIDs | Unchanged | `SleepMemoryBytes` | `0` | n/a |
| `cold` | Every tracked process group is killed | Kept in place (the fake's "durable disk") | `0` | size of the sandbox dir | Any, one at a time |

Spawned `proc.*` processes are still terminated on suspend at every tier, matching the existing contract (`docs/architecture/remote-sandbox-driver.md:59`).

**Generations and journal.** A generation is `g<seq>-<8 random hex>`, `seq` per sandbox and strictly increasing, never reused. After a successful suspend or demotion, the fake writes `<state_dir>/<sandbox_id>.sleep.json` (tier, generation, placement, `sealed: true`) by temp file, `fsync`, and rename, and only then answers. Resume compares `expected_filesystem_generation_id` (when set) with the journal and returns `STATE_LOST` with populated `data` on mismatch.

**Faults.** In-process: `(*Driver).InjectSleepFault(sandboxID string, f SleepFault)`. Out of process: a file `<SleepFaultDir>/<sandbox_id>.json` holding one `SleepFault`, read and deleted by the next suspend or resume of that sandbox (one-shot, deterministic). `SleepFault.Kind` values:

| Kind | Effect |
| --- | --- |
| `state_lost` | Next resume returns `STATE_LOST`; the journal is removed. |
| `state_corrupt` | Next resume returns `STATE_CORRUPT`; artefacts are kept, never resumed. |
| `state_unclean` | Journal marked `sealed: false`; resume without the opt-in returns `STATE_UNCLEAN` and changes no byte; with the opt-in it "repairs", mints a new generation, and answers `recovered_from_unclean_shutdown: true`, `resumed_from_tier: cold`. |
| `state_unclean_repair_fails` | As above, but the opt-in resume returns `STATE_CORRUPT`. |
| `stale_generation` | Next suspend or resume answers an older generation for this sandbox (rollback simulation). |
| `crash_mid_suspend` | Next suspend writes the temp journal, then calls `CrashFunc` (`pkg/sandboxdriver/fakedriver/driver.go:86`) before the rename: no generation is minted; a restarted fake serves the previous generation or `STATE_LOST`. |
| `demote` (with `to_tier`, `reason`, optional `duration`) | Provider-initiated demotion: emit `sandbox.state` with `demotion_state: in_progress` (tier and generation unchanged), wait `duration` (simulated data movement; default 0), then commit: mint a new generation, update the journal, and emit `sandbox.state` with `demotion_state: committed`, tier, generation, `reason`, held values, and placement within 1 s of the commit. A resume during the in-progress window either waits for the commit and answers `resumed_from_tier` equal to the target tier, or answers `STATE_LOST` (`--sleep-demote-resume-policy wait|lost`). |

Negative mutation flags for P3 (each makes the fake break one rule on purpose): `--fault-substitute-tier`, `--fault-reuse-generation`, `--fault-silent-fresh-sandbox` (answers `running` with an empty sandbox instead of `STATE_LOST`), `--fault-repair-without-optin`, `--fault-destroy-keeps-generation`.

**Invariants.** P2-I1: with `SleepTiers` empty, every existing fake-driver test and the existing conformance runs (`pkg/sandboxdriver/conformance/conformance_test.go:13,51`) pass unchanged. P2-I2: a suspend answer is sent only after the journal rename. P2-I3: the fake never returns `running` without the journal's generation or a fresh repair generation.

**Tests.** `TestFakeSleepHotKeepsPIDs`, `TestFakeSleepColdStopsProcessesKeepsFiles`, `TestFakeSleepGenerationNeverReused` (1000 cycles), `TestFakeSleepUnsupportedTierRefused` (`-32002`, state unchanged), `TestFakeSleepFaultTable` (one row per fault kind, both injection paths), `TestFakeSleepCrashMidSuspendRestart` (subprocess with `--sleep-state-dir`, killed by the fault, restarted, previous generation served), `TestFakeSleepDemotionNotification`, `TestFakeSleepDestroyRemovesAllGenerations`. All under `-race`.

**Docs.** `current-state.md` section 6: fake-driver row gains the tier flags. `README.md`: none.

**Dependencies.** P1. **Review:** Sonnet; no security review.

### P3. Conformance: `hot` and `cold` checks

**Goal and PR boundary.** Automated checks any driver advertising `sleep_tiers` must pass, added to `pkg/sandboxdriver/conformance`, run against the fake with tiers on, and proven to fail against each P2 mutation flag. A driver advertising no tiers skips every new check, so the legacy run (`pkg/sandboxdriver/conformance/conformance_test.go:108`) is unchanged.

**Files.**

| Action | Path | Change |
| --- | --- | --- |
| Create | `pkg/sandboxdriver/conformance/sleep_tiers.go` | Checks below. |
| Modify | `pkg/sandboxdriver/conformance/conformance.go` | `Config` gains `SleepFaultDir string`, `SleepTiersRequired []string`, `ClockSleep time.Duration`, `ClockBound time.Duration` (`pkg/sandboxdriver/conformance/conformance.go:25-48`); register checks in the list at `pkg/sandboxdriver/conformance/conformance.go:105-116`; the existing lifecycle check's suspend/resume block (`pkg/sandboxdriver/conformance/conformance.go:326-343`) stays as the tier-less path. |
| Modify | `pkg/sandboxdriver/conformance/conformance_test.go` | New tests below. |

**Checks.**

| Check | Runs when | Pass condition |
| --- | --- | --- |
| `sleep_tiers_advertisement` | `sleep_tiers` present | `ValidateSleepTiersCapability` passes; `hot` and `warm` advertised only with `clock_resync`; `cold` advertises `survives: node_loss`. |
| `sleep_tier_round_trip` | per advertised tier | 20 cycles: response `tier` equals request; non-empty new generation each time; `status` and `list` report the same tier, generation, and placement; resume with the expected generation answers `running`, equal generation, `resumed_from_tier` equal, not recovered; `cold` reports `held_memory_bytes == 0`; a `HOME` marker file survives; a background process (`sh -c 'sleep 600 & echo $!'`) keeps its PID for `hot` and is gone for `cold`. |
| `sleep_tier_unsupported_refused` | at least one tier not advertised | Suspend with it returns `-32002`; sandbox still `running`. |
| `sleep_generation_monotonic` | any tier | Generations across 50 cycles are pairwise distinct. |
| `sleep_stale_generation_refused` | any tier | Resume with a previous cycle's generation returns `STATE_LOST` with `data.filesystem_generation_id` set; the sandbox stays suspended at its current generation; a resume with the current one then succeeds. |
| `sleep_state_errors_fail_loud` | `SleepFaultDir` set (fault-capable driver) | For `state_lost`, `state_corrupt`, `state_unclean`: matching typed error with populated `data`, never `running`; `STATE_UNCLEAN` without the opt-in leaves an `fs.manifest` hash of the workspace and `HOME` identical; with the opt-in (when `fsck_recovery`) answers recovered, new generation, `resumed_from_tier: cold`. |
| `sleep_demotion` | `demote_without_resume` | `hot` to `cold` mints a new generation with new held values; promotion (`cold` to `hot` on a suspended sandbox) is refused. When `demotion_fence` is also advertised, wrong-generation and running-sandbox demotions pinned with `expected_filesystem_generation_id` must return `STATE_LOST` without disturbing sandbox state. Without `demote_without_resume`: `-32002`. |
| `sleep_state_notification` | `push_state` and `SleepFaultDir` | An injected `demote` arrives as `sandbox.state` with tier, generation, and `reason` within 1 s; the next resume returns that generation. |
| `sleep_destroy_all_tiers` | any tier | Destroying a suspended sandbox at each tier, then `status` returns `-32003` and `list` omits it. |

The `warm` rows (single-use and clock) are added in P8. Against a real driver without a fault hook, `sleep_state_errors_fail_loud` reports skipped with "needs fault hook"; the provider proves provider requirement P0.7 with its own soak.

**Tests.** `TestConformanceSleepTiersHotColdAgainstFakeDriver` (all checks pass, report lists each); one test per mutation flag, `TestConformanceSleepTiersFailsOn<Mutation>`, asserting the exact failing check name; `TestConformanceSuiteLegacyV1HandlerPassesUnmodified` unchanged.

**Docs.** `current-state.md` section 6: conformance row gains the sleep-tier checks. `README.md`: none.

**Dependencies.** P2. **Review:** Sonnet; no security review.

### P4. Zone 1: tiered suspend, verified resume, generation fence, and fallback (`hot`, `cold`)

**Goal and PR boundary.** With `[sandbox.sleep].tiers` set to one of `hot` or `cold` (a single target tier; the ladder is P6), idle sleep suspends at that tier and records the generation; wake consumes the generation (2.2), resumes, classifies (2.3), and either continues without setup script and with the right notice, or falls back to today's rehydrate path. The `hot` session-lease hold (proposal 6.1) lands here because `hot` leaves a frozen environment on the key. This is the largest phase; it is one PR because the schema, the fence, and its only writer and reader must merge together.

**Files.**

| Action | Path | Change |
| --- | --- | --- |
| Modify | `internal/store/orchestrator_store.go` | Migration below in `migrateOrchestratorSchema` (`internal/store/orchestrator_store.go:419`, alter list at `internal/store/orchestrator_store.go:459-472`); `scanEnvironment` (`internal/store/orchestrator_store.go:3324`) reads the new columns; new fenced methods next to `UpdateEnvironmentBindingFenced` (`internal/store/orchestrator_store.go:3424`). |
| Create | `internal/store/sleep_generations.go`, `internal/store/sleep_generations_test.go` | Fence table and methods. |
| Modify | `internal/store/registry_types.go` | `Environment` (`internal/store/registry_types.go:353-378`) gains the sleep fields. |
| Modify | `internal/config/config.go` | `SandboxConfig` (`internal/config/config.go:656-666`) gains `Sleep SandboxSleepConfig` (`toml:"sleep"`); `SandboxDriverConfig` (`internal/config/config.go:670`) gains `SleepTiers []string`; validation in `SandboxConfig.Validate` (`internal/config/config.go:875`). |
| Modify | `internal/sandbox/remote/provider.go` | `SuspendSandboxTier` and `ResumeSandboxVerified` beside `SuspendSandbox` / `ResumeSandbox` (`internal/sandbox/remote/provider.go:1142,1164`); `EffectiveSleepTiers()` from the cached handshake (`internal/sandbox/remote/provider.go:292`); `StateEvent` (`internal/sandbox/remote/provider.go:114`) gains the sleep fields from status and push (`internal/sandbox/remote/provider.go:1198,1683`). |
| Modify | `internal/orchestrator/remote.go` | Suspend branch of `sleepIdleRemoteAgent` (`internal/orchestrator/remote.go:2446-2470`); both resume sites in `ensureRemoteSandboxForTurn` (`internal/orchestrator/remote.go:1680-1681,1845-1847`); the wake-notice branch (`internal/orchestrator/remote.go:2247-2249`); `liveRemoteSandbox` (`internal/orchestrator/remote.go:112`) carries `wakePath`. |
| Modify | `internal/orchestrator/rewind.go` | Rewind's resume site (`internal/orchestrator/rewind.go:1134-1135`) goes through the same fenced resume. |
| Create | `internal/orchestrator/sleep_wake.go`, `internal/orchestrator/sleep_wake_test.go` | `classifyWake`, `consumeAndResume`, `fallbackFromSleep`, notice selection. |
| Modify | `internal/orchestrator/remote_setup.go` | `buildWakeNotice` (`internal/orchestrator/remote_setup.go:143`) gains outcome-specific wording (`cold` "processes stopped"; fallback reason line). |
| Modify | `internal/orchestrator/events.go` | `emitLifecyclePhase` (`internal/orchestrator/events.go:844`) payload gains `sleep_tier`, `filesystem_generation_id`, `wake_path`, `fallback_reason`. |
| Modify | `docs/configuration.md` | `[sandbox.sleep]` keys (next to `docs/configuration.md:167`). |

**SQLite schema (`daemon.db`).** Added through the existing idempotent alter list (duplicate-column tolerant):

```sql
ALTER TABLE environments ADD COLUMN sleep_tier TEXT NOT NULL DEFAULT '';            -- '' | hot | warm | cold
ALTER TABLE environments ADD COLUMN filesystem_generation_id TEXT NOT NULL DEFAULT ''; -- expected generation (mirror of the active row)
ALTER TABLE environments ADD COLUMN suspended_snapshot_id TEXT NOT NULL DEFAULT '';
ALTER TABLE environments ADD COLUMN suspended_at TEXT NOT NULL DEFAULT '';
ALTER TABLE environments ADD COLUMN tier_entered_at TEXT NOT NULL DEFAULT '';
ALTER TABLE environments ADD COLUMN held_memory_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE environments ADD COLUMN held_disk_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE environments ADD COLUMN placement_key TEXT NOT NULL DEFAULT '';
ALTER TABLE environments ADD COLUMN sleep_seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE environments ADD COLUMN last_wake_path TEXT NOT NULL DEFAULT '';
ALTER TABLE environments ADD COLUMN demotion_reason TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS sleep_generations (
    env_id        TEXT NOT NULL,
    generation_id TEXT NOT NULL,
    tier          TEXT NOT NULL CHECK (tier IN ('hot','warm','cold')),
    minted_seq    INTEGER NOT NULL,
    minted_by     TEXT NOT NULL CHECK (minted_by IN ('suspend','demote','notify','recover')),
    state         TEXT NOT NULL CHECK (state IN ('active','consumed','superseded','destroyed')),
    consumed_seq  INTEGER NOT NULL DEFAULT 0,
    minted_at     TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    PRIMARY KEY (env_id, generation_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sleep_generations_one_active
    ON sleep_generations(env_id) WHERE state = 'active';
```

Store methods (all take `LeaderFence`, all one transaction): `RecordSleepGenerationFenced(fence, envID, gen SleepGeneration, envUpdate SleepEnvUpdate) error` (inserts the row, supersedes the previous active row, advances `sleep_seq`, writes the environment columns; returns `ErrGenerationReused` on a primary-key conflict, G1); `ConsumeSleepGenerationFenced(fence, envID, generationID string, now) (seq int64, err error)` (G3; returns `ErrGenerationNotActive` unless exactly one row moved); `ClearSleepStateFenced(fence, envID, now)` (marks remaining rows `destroyed`, clears the columns); `ActiveSleepGeneration(envID)`.

**Config (P4 subset).**

```toml
[sandbox.sleep]
tiers = []                # P4 accepts at most one of "hot", "cold"; P6 accepts the ladder; P9 adds "warm"
resume_timeout = ""       # required when tiers is non-empty; on expiry the wake is rehydrate_fallback
[[sandbox.drivers]]
sleep_tiers = []          # optional narrowing; must be a subset of [sandbox.sleep].tiers
```

`SandboxSleepConfig{Tiers []string; ResumeTimeout string}` with `ResumeTimeoutDuration()`. Validation fails closed on unknown tiers, duplicates, a non-subset per-driver list, more than one tier in P4, and a missing or non-positive `resume_timeout` when `tiers` is non-empty.

**Effective tier.** `config tiers` intersected with the per-driver list and `Provider.EffectiveSleepTiers()`. A driver advertising `hot` without `clock_resync` has `hot` removed (proposal 3.2). No effective tier means today's destroy path, untouched.

**Suspend path.** After the existing gate (verified post-quiesce snapshot, `internal/orchestrator/remote.go:2372,2398,2437`), call `SuspendSandboxTier`. On success with `ValidateSuspendResp` passing, `RecordSleepGenerationFenced` stores the generation with `suspended_snapshot_id = env.LastSnapshotID` in the same write that sets the binding state to `suspended`, then `TransitionAgentState(... Sleeping ...)` (`internal/store/orchestrator_store.go:1626`). On `-32002` or `-32006`, fall to today's destroy. On any other error or an invalid response (an interrupted suspend), no generation is recorded; the sandbox is destroyed through the existing reap-pending path (`internal/orchestrator/remote.go:2483`), since a verified snapshot exists. A sandbox that later reports itself suspended with an unrecorded generation is never adopted (proposal I6).

**Session-lease hold (`hot`).** In the same transaction that records a `hot` generation, Zone 1 acquires an `orchestrator`-mode lease (`internal/store/leases.go:38-46,119`) on the agent's session key, holder `sleep:<agent_id>:<generation_id>`, renewed by the daemon leader while suspended. The resume path swaps it for the worker's `headless` lease with a new fence token before unpausing; a failed swap fails the wake closed (destroy, then `rehydrate_fallback`). `cold` takes no hold.

**Wake path.** At both resume sites: read the active generation; `ConsumeSleepGenerationFenced` (G3; refusal means `rehydrate_fallback` with reason `fence` and no RPC); `ResumeSandboxVerified` with `expected_filesystem_generation_id`, `allow_fsck_recovery: false`, bounded by `resume_timeout`; `classifyWake`; then:

- `hot_wake`: skip setup script and notice; mark the binding `running`.
- `cold_wake`: skip setup script; set the short notice on `liveRemoteSandbox.wakeNotice`.
- `rehydrate_fallback`: `fallbackFromSleep` destroys the remains (best effort, reap-pending on failure), `ClearSleepStateFenced`, and re-enters today's create-and-rehydrate path from `suspended_snapshot_id` (`internal/orchestrator/remote.go:1973,2106,2217`), where the setup script runs (`internal/orchestrator/remote.go:2236`) and the notice carries the reason.
- `STATE_UNCLEAN` is `rehydrate_fallback` in P4; P5 adds the opt-in retry.

**Invariants.** I1 (suspend only after the verified-snapshot gate); I2 and G1 to G5; I3; I5 rows for `hot`, `cold`, and fallback; I6 (every write carries the leader fence; a stale leader's consume fails); P4-I1: with `tiers = []`, no new column is written and no new RPC field is sent (golden test on the fake's received requests).

**Tests.**

- `sleep_wake_test.go`: `TestClassifyWakeTable` (every row of 2.3 plus every mismatch shape of proposal I2).
- `sleep_generations_test.go`: `TestConsumeIsSingleUse` (second consume returns `ErrGenerationNotActive`); `TestGenerationReuseRejected`; `TestOneActiveGenerationIndex`; `TestStaleFenceCannotConsume`; `TestConcurrentConsumeExactlyOneWins` (32 goroutines, `-race`).
- Orchestrator end to end against the compiled fake: `TestRemoteSleepHotWakeSkipsSetupAndNotice` (same sandbox ID, same background PID, `HOME` marker kept, 0 setup-script events, 0 notices); `TestRemoteSleepColdWakeShortNotice`; one fallback test per fake fault (`state_lost`, `state_corrupt`, `stale_generation`, `state_unclean`, `crash_mid_suspend` followed by driver restart, resume timeout via `--sleep-resume-latency` above `resume_timeout`): each ends in a completed turn with correct workspace content, exactly one setup-script run, exactly one notice with the matching reason, and no second resume RPC for the consumed generation (asserted on the fake's request log); `TestRemoteSleepHotLeaseHoldBlocksPTYOpen`; `TestRemoteSleepTiersEmptyIsToday` (P4-I1).
- Mutation checks: removing the consume step must fail the "no second resume RPC" assertions; skipping the generation comparison must fail the `stale_generation` test.
- `classifyWake` trust rules (the P1 client validators check shape only, not these): an empty or unequal `filesystem_generation_id` in a resume response is a generation mismatch and takes `rehydrate_fallback`, and a `resumed_from_tier` that the handshake did not advertise is never trusted (also `rehydrate_fallback`). `TestClassifyWakeTable` carries one row for each; mutation: trusting an empty generation must fail its row.

**Docs.** `current-state.md` section 5 (lifecycle) and section 6 (remote drivers): tiered suspend, generation fence, and wake classification with anchors; section 10 gap row narrowed. `docs/configuration.md`: `[sandbox.sleep]` subset. `README.md`: design-principle row "Separate identity from process" notes environment preservation on clean `hot` / `cold` resume.

**Dependencies.** P2 (P3 recommended first). **Review:** Opus worker; Opus security review (fence, lease hold, destroy-on-fallback).

### P4b. Harness alive across `hot`

**Goal and PR boundary.** Make a clean `hot` wake skip the harness relaunch. Today the native-resume relaunch (about 1 s, proposal 4.2) is nearly the whole wake, while the provider's unpause takes about 1 ms and a paused guest was measured to issue zero writes (proposal 4.5, QS.1). For an eligible agent, `hot` suspend skips the quiesce and harness stop (`internal/orchestrator/remote_modeb.go:3415`), proves on the `yoke` side that nothing wrote between the turn-boundary snapshot and the pause, reattaches the harness's `proc.*` stream on resume, and falls back to today's quiesce-and-relaunch path whenever the proof fails, the resume is not a clean `hot_wake`, or the reattach fails. `warm` stays on the quiesce path: it restores a memory image into a new VMM process, so harness-alive `warm` needs its own design (section 1). The phase is opt-in per driver capability and per adapter, and it lands with the fake-driver and conformance support that prove it.

**Files.**

| Action | Path | Change |
| --- | --- | --- |
| Modify | `pkg/sandboxdriver/protocol.go`, `pkg/sandboxdriver/sleep.go` | `SleepTiersCapability` gains `HotKeepsProcs bool` (`json:"hot_keeps_procs,omitempty"`). `ProcSpawnResp` (`pkg/sandboxdriver/protocol.go:843-845`) gains `StreamID string` (`omitempty`). `StreamAttachReq` / `StreamAttachResp` (`pkg/sandboxdriver/protocol.go:787-791,794-803`) accept a proc stream ID; the response gains `ProcID string` (`omitempty`). Gated by `stream_resume`. |
| Modify | `pkg/sandboxdriver/spec_registry.go`, `pkg/sandboxdriver/openrpc.json`, `docs/architecture/remote-sandbox-driver.md` | Registry and regenerated spec. The `proc.*` contract (`docs/architecture/remote-sandbox-driver.md:59,119`) changes from "terminated on suspend" to "terminated on suspend, except on a `hot` suspend by a driver advertising `hot_keeps_procs`, which keeps the process frozen with its stream, credits, and sequence intact". |
| Modify | `pkg/sandboxdriver/fakedriver/sleep.go`, `pkg/sandboxdriver/fakedriver/driver.go` | `--sleep-hot-keeps-procs`: a `hot` suspend sends `SIGSTOP` to spawned procs instead of closing them, and resume sends `SIGCONT`; `proc.spawn` returns a stream ID; `stream.attach` replays a proc stream after a seq. Faults: `hot_write_while_paused` (a write lands in the workspace between the pre-suspend manifest and the pause, simulating a broken freeze) and `hot_proc_lost` (the proc exits during the pause). |
| Modify | `pkg/sandboxdriver/conformance/sleep_tiers.go` | Check `sleep_hot_keeps_procs` (when advertised): a `proc.spawn`ed process keeps its PID and stream across 20 `hot` cycles; no stdout is delivered while paused; stdout written after resume arrives with contiguous seqs; `stream.attach` from the last seen seq after a client reconnect replays without gaps. |
| Modify | `internal/adapter/adapter.go` | Optional interface beside `HarnessAdapter` (`internal/adapter/adapter.go:182`): `HotSuspendAware { PrepareHotSuspend(ctx, agentID) (HotToken, error); ResumeAfterHot(ctx, agentID string, tok HotToken) error; AbandonHot(ctx, agentID string, tok HotToken) error }`. Adapters that do not implement it always take today's `Sleep` path (`internal/adapter/adapter.go:191`). |
| Modify | `internal/adapter/transport.go` | The remote proc transport (`internal/adapter/transport.go:89,249`) keeps the `RemoteProcStream` open across a `hot` suspend and gains `Reattach(ctx, afterSeq)` through `stream.attach`. |
| Modify | `internal/sandbox/remote/proc.go` | `ProcStream` (`internal/sandbox/remote/proc.go:79,84,171`) records `StreamID` and the last delivered seq; `Reattach` re-binds after a driver reconnect. |
| Modify | `internal/orchestrator/remote.go`, `internal/orchestrator/sleep_wake.go` | `hot` branch of the suspend path and the `hot_wake` branch of the wake path. |
| Create | `internal/orchestrator/hot_alive.go`, `internal/orchestrator/hot_alive_test.go` | Eligibility, the write-silence proof, reattach, and fallback. |
| Modify | the long-lived Mode B adapters | Implement `HotSuspendAware`; each adapter is a separate checkbox in this PR and may ship disabled. |

**Eligibility (all must hold, checked at the idle turn boundary).** The effective entry tier is `hot`; the driver advertises `hot_keeps_procs`, `stream_resume`, and `manifest`; the adapter implements `HotSuspendAware`; the existing sleep gate passes (`internal/orchestrator/remote.go:2372`: not degraded, no pending snapshot, no keep-awake lease); no exec, shell, or PTY is open; the adapter reports the turn complete with no tool call in flight. Otherwise the agent takes today's quiesce path into `hot` (P4).

**Write-silence proof (`yoke` side).** Proposal QS.1 asks for a verified snapshot taken at an idle turn boundary with nothing able to write before the pause. The proof brackets the pause with two manifest comparisons against that snapshot:

1. **S.** Take or reuse the turn-boundary verified snapshot S (`internal/orchestrator/remote.go:2311`) for the workspace and the harness-home allowlist, and record the snapshot coordinator's mutation sequence at S (`internal/orchestrator/snapshot_coord.go:63,257-258`).
2. **Prepare.** `PrepareHotSuspend` has the adapter stop accepting input and confirm the harness is idle on its stream. It does not stop the process.
3. **M1.** Take an `fs.manifest` (`internal/executor/remote_executor.go:430`) of the same paths S covers. M1 must equal S's manifest, and the mutation sequence must be unchanged. On a mismatch, call `AbandonHot` and take the quiesce path; nothing was suspended.
4. **Pause.** `SuspendSandboxTier(hot)`. The generation is recorded with `suspended_snapshot_id = S` and a new environment flag `harness_kept = 1` (P4b schema below), in the same fenced write as P4.
5. **M2, on wake.** After a clean resume and before the session-lease swap releases any input to the harness, take M2. M2 must equal S. A write that landed between M1 and the pause, or during the pause or resume, shows up here.

S is still the source of truth (proposal I1): nothing in the frozen guest is promoted unless it matches S, and the next turn-boundary snapshot captures whatever the harness writes after the wake, as today.

**Wake with the harness kept.** With `hot_wake` classified (2.3), M2 equal to S, and the lease swapped (P4): `ResumeAfterHot` reattaches the stream with `stream.attach` from the last delivered seq when the driver connection was replaced; on the same connection it only re-opens credit. The first turn is then delivered to the live harness with no native-resume relaunch, no setup script, and no notice. The lifecycle event and `last_wake_path` record `hot_wake` with `harness_kept: true`.

**Fallback (always to today's relaunch, never a silent keep).**

| Trigger | Action |
| --- | --- |
| Not eligible, or M1 differs from S | `AbandonHot`, then today's quiesce, post-quiesce snapshot, and `hot` suspend with the harness stopped (P4). |
| Wake is anything but a clean `hot_wake` (demoted to `cold`, any `STATE_*`, generation mismatch, timeout) | The P4 path for that outcome. The frozen process is gone with the sandbox or is killed with `proc.kill`; the harness is relaunched with a native resume. |
| M2 differs from S | `proc.kill` the kept harness, quiesce, take a post-quiesce verified snapshot of what is now in the sandbox (an ordinary turn-boundary capture under the Zone 1 diff gate), relaunch with a native resume. Recorded as `hot_wake` with `harness_kept: false`, reason `write_silence`. |
| Reattach fails, the stream reports the proc exited, or `ResumeAfterHot` errors | `proc.kill` (best effort), relaunch with a native resume. `harness_kept: false`, reason `reattach`. |
| Daemon restart while suspended | The `ProcStream` handle is gone from memory: on wake, try `stream.attach` from the persisted last seq; any failure is the reattach fallback. |

**Schema.** `ALTER TABLE environments ADD COLUMN harness_kept INTEGER NOT NULL DEFAULT 0;` and `ALTER TABLE environments ADD COLUMN harness_stream_id TEXT NOT NULL DEFAULT '';` and `ALTER TABLE environments ADD COLUMN harness_stream_seq INTEGER NOT NULL DEFAULT 0;` all written in the P4 fenced generation write and cleared by `ClearSleepStateFenced`.

**Invariants.**

- P4b-I1: The harness never receives input after a wake unless M2 equals S and the generation check passed.
- P4b-I2: The kept process is never left next to a relaunched one: every fallback kills it (or destroys its sandbox) before a native resume starts. The P4 session-lease hold stays in force until then.
- P4b-I3: Without `hot_keeps_procs`, or with an adapter that does not implement `HotSuspendAware`, behaviour is exactly P4.
- P4b-I4: `warm` and `cold` never take this path.
- P4b-I5 (precondition from P4): on a clean `hot` wake, P4 swaps the sleep hold for a temporary headless `wake-<generation>` lease and releases that lease when the wake returns. The worker then acquires its own lease. Between the two, the session key is unheld while the sandbox runs. In P4 that matches the idle period between turns today, because the harness was stopped before the suspend, and a PTY open in that window sees an idle sandbox. P4b keeps a live harness across the pause, so before P4b ships it must close this window: either hand the swapped lease directly to the worker (same holder, no release), or keep the key held until the reattached harness owns it. `TestHotAliveNeverTwoHarnesses` must also cover a PTY open attempted inside the window.

**Tests.** `TestHotAliveWakeSkipsRelaunch` (fake with `--sleep-hot-keeps-procs`: same harness PID across the wake, zero `StartOrWake` relaunches, wake latency recorded under the fake's configured `hot` resume latency plus a bound); `TestHotAliveM1MismatchTakesQuiescePath`; `TestHotAliveWriteWhilePausedFallsBack` (fault `hot_write_while_paused`: harness killed, fresh verified snapshot contains the planted write, native resume, `harness_kept: false`, reason `write_silence`); `TestHotAliveProcLostFallsBack` (fault `hot_proc_lost`); `TestHotAliveReattachAfterDriverRestart` (driver process killed during the pause and restarted: `stream.attach` replays from the persisted seq, or the reattach fallback runs); `TestHotAliveNotCleanWakeRelaunches` (one row per non-clean outcome); `TestHotAliveNeverTwoHarnesses` (request log: no `proc.spawn` of a harness before the kept one is killed); `TestHotAliveDisabledWithoutCapability` (P4b-I3). Conformance: `TestConformanceSleepHotKeepsProcsAgainstFakeDriver` and a mutation flag `--fault-hot-drops-proc-output` that must fail `sleep_hot_keeps_procs`. Mutation: removing the M2 comparison must fail `TestHotAliveWriteWhilePausedFallsBack`. All under `-race`.

**Docs.** `current-state.md` sections 4 (Mode B adapters) and 5: harness kept across a clean `hot` wake, with the fallback list. `docs/architecture/remote-sandbox-driver.md`: the `proc.*` contract change and `hot_keeps_procs`. `README.md`: design-principle row "Separate identity from process" notes the harness kept across `hot`.

**Dependencies.** P4 (P3 for the conformance file). P5 and P6 can proceed in parallel. **Review:** Opus worker; Opus security review (keeping a live process in a frozen environment, write-silence proof, reattach).

### P5. Unclean recovery, retire at every tier, reconcile, orphan scan, and credential rules

**Goal and PR boundary.** The rest of Delivery 1's correctness: proposal I4, 6.2, 6.4, and QS.5, on top of P4.

**Files.**

| Action | Path | Change |
| --- | --- | --- |
| Modify | `internal/orchestrator/sleep_wake.go` | I4 retry and workspace overwrite. |
| Modify | `internal/orchestrator/remote.go` | Overwrite through the existing materialize path (`internal/orchestrator/remote.go:1973,2106`) and harness-home rehydrate (`internal/orchestrator/remote.go:2217`) onto the kept sandbox; startup reconcile (`internal/orchestrator/remote.go:747,755`) reads tier fields. |
| Modify | `internal/orchestrator/remote_disposition.go` | `StateSuspended` case (`internal/orchestrator/remote_disposition.go:85`) compares reported tier and generation with the active row (I6). |
| Modify | `internal/orchestrator/orphan_scan.go` | `ScanOrphanSandboxesOnce` (`internal/orchestrator/orphan_scan.go:121`, list call at `internal/orchestrator/orphan_scan.go:382`) treats suspended sandboxes at any tier like running ones for ownership. |
| Modify | `internal/orchestrator/remote_setup.go` | Recovery wording. |
| Modify | `internal/config/config.go` | `SandboxSleepConfig.AllowFSCKRecovery *bool` (`toml:"allow_fsck_recovery"`; unset means `true`, proposal 4.4). |

**Behaviour.**

- **I4.** On `STATE_UNCLEAN`, if `allow_fsck_recovery` and the driver advertises `fsck_recovery`: a second consume is not possible (G4), so the retry is authorised by a dedicated fenced transition `consumed -> recovering` on the same row (allowed once, recorded with `sleep_seq` advance), then `ResumeSandboxVerified` with `allow_fsck_recovery: true`. On `recovered_from_unclean_shutdown: true` and a new generation accepted by G1 (`minted_by = recover`, immediately consumed): overwrite the workspace from `suspended_snapshot_id`, re-apply the harness-home allowlist, run the setup script, deliver the recovery notice. Any failure: `rehydrate_fallback` with reason `repair_failed`.
- **Retire.** Retire does not resume. It destroys the sandbox at its recorded tier with the existing ref-carrying destroy, marks all generation rows `destroyed`, and stays reap-pending until the driver answers success or typed not-found (proposal 6.4). Zone 1 private-store cleanup is unchanged (`internal/orchestrator/remote.go:2919`).
- **Reconcile and driver restart (QS.5).** On startup or reconnect, a sandbox reported `suspended` keeps its recorded tier and generation; if the tier is no longer advertised, or the reported generation differs, the next wake is `rehydrate_fallback` (reason `advert_lost` or `mismatch`); the sandbox is not resumed during reconcile.
- **Orphan scan.** A suspended sandbox with no owning environment row is reaped after the grace period exactly like a running one; one whose owner exists is kept.
- **Credential and egress rules (proposal 6.2).** `yoke` tracks no credential leases today; the gateway injects credentials. The plan's obligations: (a) no RPC other than `sandbox.status`, `sandbox.list`, `sandbox.destroy`, and demotion `sandbox.suspend` is ever sent for a suspended sandbox (enforced in `Provider`, asserted by a request-log test); (b) after every resume, before the first turn, the existing egress readback runs and a mismatch fails the wake closed as today (`internal/sandbox/remote/provider.go:1092`); (c) retire and every fallback destroy revoke through destroy.

**Invariants.** I4 (never two repair attempts; workspace equals `suspended_snapshot_id` after recovery); DS.10; P5-I1: no code path resumes a sandbox to destroy it.

**Tests.** `TestRemoteSleepUncleanRecoveredOverwritesWorkspace` (a post-snapshot file planted before the fault is gone; environment marker outside the workspace kept); `TestRemoteSleepUncleanWithoutOptInRehydrates` (fake reports 0 bytes modified); `TestRemoteSleepUncleanRepairFailsRehydrates`; `TestRetireAtEveryTierDestroysAll` (`hot`, `cold`; fake list empty, journal gone); `TestRetireSuspendedReapPendingRetries`; `TestReconcileKeepsSuspendedAcrossDaemonRestart`; `TestReconcileDriverRestartAdvertLost`; `TestOrphanScanReapsUnownedSuspended`; `TestSuspendedSandboxReceivesNoOtherRPC`; `TestResumeEgressMismatchFailsClosed`. Mutation: allowing a second repair must fail the first test's request-log assertion.

**Docs.** `current-state.md` sections 5 and 6; section 10 residual for credential tracking stays honest ("enforced by RPC allowlist and egress readback; no Zone 1 credential lease table"). `docs/configuration.md`: `allow_fsck_recovery`.

**Dependencies.** P4. **Review:** Sonnet worker; Opus security review.

### P6. Sleep ladder, per-placement hot RAM cap, LRU demotion, and provider demotion

**Goal and PR boundary.** The policy controller for `idle -> hot -> cold` (proposal 4.2, 4.3, 3.4), the full Delivery 1 config surface, spec pins, and race-free handling of provider `sandbox.state` demotions. `warm` joins the ladder in P9 with no structural change.

**Files.**

| Action | Path | Change |
| --- | --- | --- |
| Create | `internal/orchestrator/sleep_policy.go`, `internal/orchestrator/sleep_policy_test.go` | Controller, LRU, cap accounting. |
| Modify | `internal/orchestrator/remote.go` | `sleepIdleRemoteAgent` asks the controller for the entry tier and runs the pre-`hot` cap check. |
| Modify | `internal/orchestrator/auto_retry.go` | The existing global state subscription (`internal/orchestrator/auto_retry.go:610`) forwards demotion notifications to the controller. |
| Modify | `internal/config/config.go` | Remaining `[sandbox.sleep]` keys and validation. |
| Modify | `internal/spec/spec.go` | `LifecyclePolicy` (`internal/spec/spec.go:65-77`) gains `MinSleepTier`, `MaxSleepTier`; `ExecutionContract` gains `SleepPolicy` (`execution.sleep.cold_after`) for the explicit per-agent `cold_after` override (built-in presets' `lifecycle.sleep_to_hibernate` is not reused). |
| Modify | `docs/configuration.md` | Keys below. |

**Config.**

```toml
[sandbox.sleep]
tiers = ["hot", "cold"]
cold_after = ""                 # T3, required when cold follows another tier
warm_after = ""                 # T2, rejected until P9
hot_max_bytes_per_node = ""     # required with hot unless hot_max_per_node is set; size string ("16GiB")
hot_max_per_node = 0            # count backstop per placement_key; required with hot if bytes cap unset
advert_max_age = ""             # optional; handshake latency older than this is ignored for UI and policy
demote_timeout = ""             # required when any demotion can be sent; bounds one demotion RPC (minutes, not seconds)
```

Validation (fail closed): `hot` without any cap is rejected (no unbounded RAM); each enabled transition needs its duration; `warm_after` with `warm` absent is rejected; spec `min_sleep_tier` must not rank above `max_sleep_tier`.

**Schema (P6).** Added through the same idempotent alter list as P4, written only by the controller and the notification handler:

```sql
ALTER TABLE environments ADD COLUMN demotion_state TEXT NOT NULL DEFAULT '';              -- '' | in_progress
ALTER TABLE environments ADD COLUMN demotion_target_tier TEXT NOT NULL DEFAULT '';
ALTER TABLE environments ADD COLUMN demotion_started_at TEXT NOT NULL DEFAULT '';
ALTER TABLE environments ADD COLUMN demotion_generation_id TEXT NOT NULL DEFAULT '';      -- binds marker to active generation
ALTER TABLE environments ADD COLUMN demotion_in_progress_reason TEXT NOT NULL DEFAULT ''; -- keeps committed demotion_reason intact on clear
```

**Controller.** One goroutine on the leader, ticking with the existing 5 s scheduler loop. For each suspended environment it computes the due tier from `tier_entered_at` and the ladder, clamped by spec pins and the effective tier set, and issues demotion (`sandbox.suspend` with the lower tier and `expected_filesystem_generation_id`) only when the driver advertises both `demote_without_resume` and `demotion_fence`; otherwise it leaves the sandbox until the next wake (proposal 3.4). Per `placement_key` it keeps `sum(held_memory_bytes)` and the count over `hot` environments, rebuilt from the store on leader election. On `hot` admission it never blocks the reconcile loop on a cold upload: a sandbox that alone fits the cap enters `hot` optimistically, and the post-suspend cap pass (plus each reconcile tick) asynchronously demotes `hot` environments on that key in LRU order (oldest `environments.suspended_at` first; agent rows do not carry a separate `last_active_at` column, and under uniform idle grace `suspended_at = last_active_at + idle_warm_grace`, with `min_sleep_tier = "hot"` last) until under the cap; a `-32006` refusal starts an asynchronous demotion of one LRU peer and immediately enters the next lower tier. A driver that does not report placement or held cost gets the count cap only, with every sandbox treated as sharing one key.

**Race rules.** All controller actions take the per-agent lifecycle serialisation the wake path uses and the leader fence:

- R1. A demotion and a wake for the same agent never interleave: whichever takes the agent first wins; the other re-reads and no-ops. On the wire, a demotion `sandbox.suspend` carries `expected_filesystem_generation_id` (gated on `demotion_fence`) so a late demotion arriving after a wake is refused with `STATE_LOST` rather than freezing a running sandbox; as belt and braces, a superseded demotion also polls `sandbox.status` and routes any suspended-but-recorded-running environment to recovery.
- R2. A wake consumes the active generation (G3); a demotion response arriving after that consume is recorded as `superseded` and never becomes active.
- R3. A provider `sandbox.state` demotion is applied through G6 only; one arriving after retire or after a consume is ignored and logged. Note: commit lineage (a "demoted-from" generation ID) is not in the wire protocol; G6 relies on the current active generation plus strictly lower tier and a new generation ID.
- R4. Retire cancels and waits (bounded to 5 s, logging a warning if the wait times out) for pending controller work for the agent before destroying; drivers must serialize `sandbox.destroy` behind any in-flight demotion.
- R5. **Demotion is never assumed instant.** A `yoke`-initiated demotion RPC runs off the scheduler loop with its own bound (`demote_timeout`, required when `demote_without_resume` is used), and the environment shows `demoting` (target tier, in-progress reason `policy` or `hot_cap`, started at, bound to `demotion_generation_id`) until the response commits a new generation. A provider `in_progress` notification sets the same fields with the provider's reason (requiring a non-empty generation). Until a commit arrives, the expected generation stays the old one, the hot-cap accounting keeps counting the sandbox at its old tier, and a wake proceeds normally against the old generation: the driver's answer (old tier, target tier, or `STATE_LOST`) is classified by 2.3 like any other. Each `in_progress` marker carries a lease (`demotion_started_at + demote_timeout + grace`); after a timeout, crash, lost lock or stalled provider `in_progress`, yoke polls `sandbox.status` on leader acquire (skipping agents with a live run), on each tick and before starting a new demotion, adopting any committed lower tier through `CommitSleepDemotionFenced` (G1/G6), refreshing the marker stamped with yoke's time whenever the driver still reports `in_progress` for the same generation, or clearing the expired marker (I6).

**Tests.** `TestSleepPolicyLadderOrder` (fake clock); `TestHotCapLRUKeepsMostRecentK`; `TestHotCapPinnedHotLast`; `TestHotCapLimitExceededRetryOnce`; `TestHotCapCountOnlyWithoutPlacement`; `TestNoDemotionWithoutCapability`; `TestProviderDemotionNotificationApplied`; `TestStaleDemotionNotificationIgnored` (G6); `TestProviderDemotionInProgressThenCommitted` (fake `demote` with `duration=30s` on a fake clock: environment shows `demoting` for the whole window, accounting unchanged until commit); `TestWakeDuringProviderDemotion` (both `--sleep-demote-resume-policy` values: `cold_wake` with the node-lost wording, or `rehydrate_fallback` with a notice); `TestYokeDemotionTimeoutRecordsNothing`; `TestDemotionVsWakeRace`, `TestDemotionVsRetireRace`, `TestNotificationVsWakeRace` (each 200 iterations with injected latency, `-race`); `TestSleepConfigValidationFailsClosed` (one row per rule). Mutation: dropping the LRU sort must fail `TestHotCapLRUKeepsMostRecentK`.

**Docs.** `current-state.md` section 5: ladder and hot cap. `docs/configuration.md`: keys. `README.md`: roadmap Stage 3 row notes Delivery 1 tiers landed (when merged).

**Dependencies.** P4 (P5 recommended first). **Review:** Sonnet worker; Opus design review of R1 to R4; no security review.

### P7. Observability: CLI, API, and Web UI

**Goal and PR boundary.** Read-only projections of what P4 to P6 record. No new behaviour.

**Files.**

| Action | Path | Change |
| --- | --- | --- |
| Modify | `internal/api/api.go` | `handleStatus` (`internal/api/api.go:558`, route at `internal/api/api.go:247`) gains a `sleep` block; `handleListAgents` and `handleGetAgent` (`internal/api/api.go:2828,3006`, routes at `internal/api/api.go:277,279`) return the environment sleep fields (already carried by `AgentDetail.Environment`, `internal/store/registry_types.go:444`). |
| Create | `internal/orchestrator/sleep_metrics.go` | Daemon-lifetime atomic counters by `wake_path`, plus per-placement hot totals from the controller. |
| Modify | `cmd/yoke/agents.go` | `ls` (`cmd/yoke/agents.go:741`) gains a `TIER` column; the detail view (`inspect`, `cmd/yoke/agents.go:1532`, also reachable as `show`) prints tier, generation, held bytes, placement key, last wake path, demotion reason. |
| Modify | `cmd/yoke/main.go` | `cmdStatus` (`cmd/yoke/main.go:237`) prints the sleep block. |
| Modify | `internal/web/web.go`, `internal/web/templates/index.html` | Tier badge and held-memory figure next to the existing environment badge (`internal/web/templates/index.html:3885`). |

**Wire shapes.** `/v1/agents` and `/v1/agents/{id}`: `environment.sleep_tier`, `filesystem_generation_id`, `held_memory_bytes`, `held_disk_bytes`, `placement_key`, `last_wake_path`, `demotion_reason`, and `demotion` (`{state, target_tier, reason, started_at}`, present while a demotion is in progress). The CLI `TIER` column shows `warm->cold` while demoting; the detail view and the Web UI badge show the target, the reason (`memory_pressure`, `node_drain`, `policy`, `hot_cap`), and the elapsed time. `held_disk_bytes` is shown for running agents too (section 2.1). `/v1/status`:

```json
"sleep": {
  "tiers_enabled": ["hot", "cold"],
  "wake_paths": {"hot_wake": 0, "warm_wake": 0, "cold_wake": 0,
                 "rehydrate_fallback": 0, "unclean_recovered": 0},
  "placements": [{"placement_key": "pk-...", "hot_count": 0,
                  "hot_held_memory_bytes": 0, "hot_cap_bytes": 0}]
}
```

`placement_key` is shown as given (opaque); generation IDs are shown truncated in the table views and full in detail and JSON.

**Tests.** `TestAgentsAPISleepFields`, `TestStatusAPISleepBlock` (counters move after fake-driven wakes of each path); `TestAgentsAPIDemotionInProgress` (fake `demote` with a duration: `demotion.state = in_progress` until commit, then cleared and `demotion_reason` set); `TestAgentsLsTierColumn`, `TestAgentsShowSleepDetail`, `TestStatusPrintsSleep` (golden output); a Web UI test in `internal/web/web_test.go` for the badge; the existing secret-redaction and ownership tests unchanged.

**Docs.** `current-state.md` sections 8 and 9: new fields with anchors. `README.md`: none.

**Dependencies.** P4; P6 for `demotion_reason` and placements. **Review:** Sonnet; no security review.

**Delivery 1 exit.** P1 to P7, including P4b, merged; conformance green against the fake with `--sleep-tiers hot,cold`; a real driver enabled only after it passes P3's checks and the provider's P0 items for `hot` and `cold`.

---

## 4. Delivery 2: `warm` with a fresh launcher start

### P8. Fake driver and conformance: `warm`

**Goal and PR boundary.** `warm` in the fake (P2's structure, one more tier) plus the `warm` conformance rows, with mutation flags proving each row bites.

**Files.** `pkg/sandboxdriver/fakedriver/sleep.go`, `pkg/sandboxdriver/fakedriver/sleep_test.go`, `pkg/sandboxdriver/fakedriver/driver.go` (flags), `pkg/sandboxdriver/conformance/sleep_tiers.go`, `pkg/sandboxdriver/conformance/conformance_test.go`.

**Fake `warm`.** Processes stopped like `hot` (same PIDs), `held_memory_bytes = 0`, `held_disk_bytes` = simulated snapshot size (`SleepMemoryBytes` plus the sandbox dir). The journal also records a SHA-256 of a simulated snapshot file written with `fsync` before the answer. **Single use:** a successful resume marks the generation `consumed` in the journal record; a later resume naming it returns `STATE_LOST`. The single-use decision reads only that record (G7): the simulated snapshot file is kept while the sandbox runs (as a privately mapped `copyonwrite` file would be), so `sandbox.status` of the running sandbox keeps reporting a non-zero `held_disk_bytes` until the next suspend or destroy. **Node loss:** fault `warm_node_power_off` drops the node-local snapshot; the next resume returns `STATE_LOST`, or, with `--sleep-warm-node-loss announce-cold`, the fake first emits a committed demotion to `cold` (reason `node_drain`) and the resume answers `resumed_from_tier: cold`. **Clock:** each sandbox carries a virtual guest clock offset; `warm` resume steps it to zero and answers `clock_resynced: true` with a residual; the fake answers `exec.run` of exactly `sandboxdriver.GuestClockProbeArgv` from that virtual clock, so a skew can be simulated without waiting. `--sleep-simulated-elapsed 60s` makes a suspend look 60 s long.

New faults: `warm_snapshot_checksum` (flipped byte: `STATE_CORRUPT`), `crash_mid_warm_suspend` (crash after the snapshot write, before the journal rename), `warm_clock_not_stepped` (resume leaves the virtual clock at -68 s and still answers `clock_resynced: true`, the lying-driver case). Mutation flags: `--fault-warm-multi-restore`, `--fault-skip-clock-step`.

**Conformance rows.**

| Check | Pass condition |
| --- | --- |
| `sleep_warm_single_use` | Suspend `warm` (g1), resume (ok), suspend `warm` (g2), resume naming g1: `STATE_LOST` with `data`; sandbox still suspended at g2; resume naming g2 succeeds. A second resume naming g2 after it succeeded: `STATE_LOST`, 10 of 10. |
| `sleep_warm_clock_step` | Suspend `warm`, wait `ClockSleep` (default 60 s; the fake run uses 1 s plus simulated elapsed), resume, probe: within `ClockBound` (default 50 ms) plus half the probe round trip, on every attempt (proposal 3.1). Also run for `hot`. |
| `sleep_warm_durability` (fault hook) | `crash_mid_warm_suspend` then restart: resume serves the previous generation or `STATE_LOST`, never a partial image; `warm_snapshot_checksum`: `STATE_CORRUPT`; `warm_node_power_off`: `STATE_LOST` or an announced `cold` resume, never `running` from the lost image. |
| `sleep_warm_single_use_record` | After a clean `warm` resume, `status` of the running sandbox may report non-zero `held_disk_bytes`; a resume naming the consumed generation still returns `STATE_LOST` (single use does not depend on the file being gone). |

**Tests.** `TestConformanceSleepTiersWarmAgainstFakeDriver`; `TestConformanceSleepTiersFailsOnWarmMultiRestore`; `TestConformanceSleepTiersFailsOnSkipClockStep`; fake unit tests per new fault.

**Docs.** `current-state.md` section 6 rows for fake and conformance.

**Dependencies.** P3. **Review:** Sonnet; no security review.

### P9. Zone 1 `warm`: clock check, single-use enforcement, and ladder

**Goal and PR boundary.** Accept `warm` in `[sandbox.sleep].tiers`, add `warm_after` and `warm_max_bytes_per_node`, run the clock check (2.4) on every `warm` wake, and prove the Zone 1 fence (2.2) independently of the driver.

**Files.** `internal/config/config.go` (accept `warm`; `WarmAfter`, `WarmMaxBytesPerNode`, `ClockSkewMax` with value `"50ms"` from proposal 3.1, `ClockProbe *bool` default `true`); `internal/orchestrator/sleep_wake.go` (clock probe through the remote executor before the harness starts); `internal/orchestrator/sleep_policy.go` (three-step ladder; node-disk budget per placement for `warm`, demoting LRU `warm` to `cold` over budget); `docs/configuration.md`.

**Rules.**

- `warm` is in the effective set only when the driver advertises `warm` and `clock_resync`.
- Every `warm` wake runs the probe unless `clock_probe = false` is set explicitly (kept for drivers measured in their own conformance; documented as weakening defence in depth). Failure or `clock_resynced: false` is `rehydrate_fallback` with reason `clock`.
- Without `standby` in the advert (Delivery 2 providers), `warm` wakes are admitted as cold boots in the wake queue (`internal/orchestrator/wakequeue.go:146`) and the UI does not call them sub-second.
- After a clean `warm` resume, Zone 1 keeps updating `held_disk_bytes` from `sandbox.status` while the sandbox runs (the snapshot file stays mapped, section 2.1) and counts it against `warm_max_bytes_per_node`; it never counts toward the hot cap.
- `warm` lost with its node: `STATE_LOST` is `rehydrate_fallback` with a visible notice; an announced demotion to `cold` is `cold_wake` with the node-lost wording (2.3). Neither is ever a silent fresh sandbox.
- `warm` acknowledgement trust: Zone 1 records a `warm` generation only from a suspend response that passes `ValidateSuspendResp` with a non-empty generation; an interrupted `warm` suspend records nothing (P4 suspend path), so a restarted driver's partial artefacts can never become the expected generation.

**Tests.** `TestRemoteSleepWarmWakeSkipsSetupAndNotice`; `TestRemoteSleepWarmClockSkewFallsBack` (fake `warm_clock_not_stepped`: wake is `rehydrate_fallback`, reason `clock`, one notice); `TestRemoteSleepWarmClockResyncedFalseFallsBack`; `TestRemoteSleepWarmNodeLossStateLostRehydrates` (fake `warm_node_power_off`: `rehydrate_fallback`, one setup-script run, one visible notice naming the lost node-local state); `TestRemoteSleepWarmNodeLossAnnouncedColdWake` (announce-cold mode: `cold_wake` with the node-lost wording, no setup script); `TestRunningWarmHeldDiskTracked` (non-zero `held_disk_bytes` while running counts against `warm_max_bytes_per_node` and is shown by P7, but never against the hot cap); `TestWarmFenceIgnoresSnapshotFile` (deleting or keeping the fake's snapshot file changes nothing about which resumes Zone 1 sends); **fence tests independent of the driver:** `TestWarmDoubleRestoreBlockedByZone1` (fake started with `--fault-warm-multi-restore`, so the driver would restore twice; Zone 1 still sends exactly one resume per generation, and a replayed wake after a timeout rehydrates), `TestWarmReplayedResumeAfterDaemonCrash` (daemon killed between consume and RPC answer; on restart the generation is consumed and the wake rehydrates), `TestWarmReplayedDemotionNotificationIgnored`; `TestLadderHotWarmCold`; `TestWarmDiskBudgetDemotesLRU`; `TestWarmWithoutStandbyAdmittedAsColdBoot`.

**Docs.** `current-state.md` sections 5 and 6; `docs/configuration.md`; `README.md` roadmap note when merged.

**Dependencies.** P5, P6, P8. **Review:** Opus worker; Opus security review (single-use restore, clock gating credential expiry).

**Delivery 2 exit.** Conformance green with `--sleep-tiers hot,warm,cold`; a real driver enabled for `warm` only after P8's rows and the provider's `warm` P0 items pass through the real launcher.

---

## 5. Delivery 3: sub-second `warm`

### P10. Standby-slot accounting, admission, and affinity checks

**Goal and PR boundary.** Use the driver's standby-slot reporting for admission, policy, and observability (proposal 4.6, QS.6), and check affinity from the `yoke` side. `yoke` never chooses a node.

**Files.** `internal/sandbox/remote/provider.go` (cache `standby_slots_free` per `placement_key` from status, list, suspend responses); `internal/orchestrator/wakequeue.go` (`TryAcquire`, `internal/orchestrator/wakequeue.go:146`: a `warm` wake on a key with a free slot, and every `hot` wake, is charged against the active cap only); `internal/orchestrator/sleep_policy.go` (`warm_requires_standby`); `internal/orchestrator/sleep_metrics.go` and `internal/api/api.go` (slot gauges, `standby_slot_used` counts, affinity-miss counter); `cmd/yoke/main.go` status; `internal/config/config.go` (`WarmRequiresStandby *bool`, default `true`).

**Affinity check.** On a `warm` resume, if the response's `placement_key` differs from the recorded one, the wake still proceeds (the generation check governs correctness) but increments `warm_affinity_miss` and logs it: a cross-node memory copy on the wake path violates provider requirement P1.2. Policy never places on a key; it only prefers demoting `hot` to `warm` on keys whose advertised pool is non-zero when `warm_requires_standby` is on.

**Tests.** `TestWakeQueueWarmWithFreeSlotChargedActiveOnly`; `TestWakeQueueWarmNoSlotChargedColdBoot`; `TestStandbySlotsGaugeFromStatus`; `TestWarmAffinityMissCounted`; `TestWarmRequiresStandbyGatesSubSecondLabel`.

**Docs.** `current-state.md` sections 5 and 7; `docs/configuration.md`.

**Dependencies.** P9. **Review:** Sonnet; no security review.

### P11. Stress harness: per-tier wake, held RAM, cold-cache, and fault recovery

**Goal and PR boundary.** Proposal section 7 in `tools/stress-remote`, runnable against the fake with no external dependency and unchanged against any driver that advertises tiers.

**Files.** `tools/stress-remote/main.go` (flags next to `--tiers`, `--idle-timeout`, `--post-tier-check-cmd`: `tools/stress-remote/main.go:97,100,105`); `tools/stress-remote/harness.go` (scenario 2 per sleep tier; the fresh-sandbox assertion at `tools/stress-remote/harness.go:975-976` kept only for `none`); `tools/stress-remote/metrics.go` (`recordWake` at `tools/stress-remote/metrics.go:312` takes the sleep tier from the wake event's `resumed_from_tier`; `TierReport.WakeLatency` at `tools/stress-remote/metrics.go:197` kept as the aggregate, joined by `wake_latency_by_sleep_tier`; one wake column per sleep tier in the table at `tools/stress-remote/metrics.go:447`); `tools/stress-remote/proc_linux.go` (PSS of each paused sandbox's process tree beside `readProcSample`, `tools/stress-remote/proc_linux.go:14`); new `tools/stress-remote/scenario9_sleep_tiers.go`.

**Flags.** `--sleep-tiers hot,warm,cold,none`; `--warm-after`, `--cold-after`; `--hot-max-bytes-per-node`; `--node-mem-cmd` (read-only JSON node-memory probe); `--drop-caches-cmd` (optional command run before each wake, for cold host page cache runs against a real driver; reported as "not run" when unset); `--fault-matrix` (fake only: cycles every P2 and P8 fault).

**Scenarios.** Proposal section 7's scenario 2 table per tier; ladder descent; hot cap and LRU; fault injection (every case completes a turn; matching wake path, setup-script count, and notice wording; `STATE_UNCLEAN` never repaired without the opt-in); credential expiry across sleep (against a real driver only; skipped on the fake); `warm` clock resync; standby-pool exhaustion; retire at every tier. Each wake records phase timestamps (resume RPC returned, clock verified, generation verified, lease swapped, harness ready, first output); first repetitions are reported, not discarded.

**Report.** Wake p50 / p95 / max per sleep tier and concurrency tier, driver-reported vs observed held RAM per hot agent with the gap (pass fails above the configured tolerance, QS.7), slope of held RAM against N, fault-matrix outcomes, and the `none` pass as the section 1 baseline in the same report.

**Tests.** `metrics_test.go` additions for per-tier aggregation and the Markdown table; a short `//go:build stress_remote` run against the fake with `--sleep-tiers hot,warm,cold,none --tiers 5`.

**Docs.** `current-state.md` section 6 stress-harness row. `README.md`: none.

**Dependencies.** P7, P10. **Review:** Sonnet; no security review.

**Delivery 3 exit.** P11 report against a real driver shows provider requirement P1.3 (`warm` p50 under 1 s, p99 under 2 s, 8 GiB, cold page cache) for the resume RPC through clock verification; for `warm`, the remaining gap to an end-to-end sub-second wake is the native-resume relaunch, which the deferred harness-alive `warm` design (section 1) would remove; P11 reports `hot` wakes with and without `harness_kept` separately.

---

## 6. Verification summary per phase

| Phase | Unit | `-race` | Fault / mutation | Conformance | End to end against fake |
| --- | --- | --- | --- | --- | --- |
| P1 | wire and validation tables | yes | drop an `Unwrap` case | registry drift | n/a |
| P2 | tier and fault tables | yes | five mutation flags exist | legacy runs unchanged | subprocess crash and restart |
| P3 | n/a | yes | each mutation fails its named check | new checks | full run |
| P4 | `classifyWake`, fence store | yes (32-way consume) | remove consume; skip comparison | P3 green | every fallback fault |
| P4b | eligibility, proof | yes | remove M2 check; proc-output mutation flag | `sleep_hot_keeps_procs` | write while paused, proc lost, driver restart |
| P5 | I4 transitions | yes | second repair | P3 green | unclean, retire, reconcile |
| P6 | controller | yes (race tests R1 to R4) | drop LRU sort | n/a | ladder and cap |
| P7 | handlers, renderers | yes | n/a | n/a | counters after each wake path |
| P8 | fake `warm` | yes | two mutation flags | `warm` rows | crash mid `warm` suspend |
| P9 | clock probe | yes | driver double restore blocked by Zone 1 | P8 green | clock and fence |
| P10 | admission | yes | n/a | n/a | pool gauges |
| P11 | metrics | n/a | fault matrix | n/a | stress run |

## 7. Open items carried from the proposal

| Item | Where it lands |
| --- | --- |
| QS.1 harness alive across `hot` / `warm` | `hot`: P4b. `warm`: deferred (section 1). |
| QS.3 `Hibernated` state | Deferred (section 1). |
| QS.5 handshake advert lost while suspended | P5 reconcile. |
| QS.6 cheaper admission for `hot` / `warm` | P10. |
| QS.7 held-RAM tolerance | P11, set from the first M2 run. |
| QS.12, QS.13 wake-step costs through the real launcher | P11 phase timestamps against a real driver. |
| M1 to M7 measurements | P11; defaults enter `docs/configuration.md` only with their measurement (DS.11). |
