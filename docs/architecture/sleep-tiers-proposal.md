---
type: architecture
title: Sleep tiers for remote agents (proposal)
description: Design proposal for sub-second wake of remote agents through three driver-level sleep tiers (hot, warm, cold), covering the driver capability model, the mapping onto IdleWarm / Sleeping / Hibernated, correctness invariants, lease and snapshot interactions, and the stress-harness extension that sets the defaults, the Phase 1 raw-VMM measurements (including 8 GiB cold-cache restore and warm clock skew), the warm wake budget, the standby-slot pool that warm wake depends on, and a prioritized summary of what a sandbox provider must deliver.
status: proposal
audience: eng
scope: public
drafted: 2026-12-16
updated: 2026-12-18
---

# Sleep tiers for remote agents (proposal)

**Status: proposal. Nothing in sections 3-8 is implemented.** Section 2 lists what already runs on `origin/main`, with `file:line` citations; everything else is new design. Section 4.5 records the **Phase 1 measurements**, taken on raw Cloud Hypervisor v54 on a bare-metal Linux node, **outside the sandbox launcher and jail**: they bound what the VMM itself costs, not the full security-hardened path, and every Phase 1 number in this document carries that scope. The external sandbox provider grades them as supporting evidence, not merge evidence (4.5.3). Every config default is still **TBD by measurement** (section 4.4); no number below is a commitment unless it is cited as measured.

## 1. Goal

**Sub-second wake for remote agents**, without giving up the rule that a sleeping agent costs no compute.

Today a remote agent that goes idle is, on most drivers, snapshotted and then destroyed; wake builds a fresh sandbox and rehydrates it. Measured with `tools/stress-remote` against an external sandbox driver:

| Concurrency (agents woken together) | Wake p50 today | Note |
| --- | --- | --- |
| N = 5 | ~6.7 s | default wake admission |
| N = 25 | ~10.6 s | uncontended (wake admission raised so no wake queues behind another) |

That is too slow for an interactive surface: a user who focuses a window on a slept agent waits longer than a cold local harness start. It also resets everything outside the workspace (installed packages, the rest of `HOME`, caches, processes), which `docs/architecture/session-adoption-proposal.md` section 5.4 calls out as "reset on wake".

**Target:** p50 wake under 1 s from the cheapest tier, and no environment reset from any tier, with the trade between wake latency and held resources made explicit and tunable:

| Sleep tier | What the driver keeps | What it frees | Wake is | Failure domain |
| --- | --- | --- | --- | --- |
| `hot` | Sandbox paused in place: RAM held, disk in place | CPU | Unpause | Node (lost on node reboot) |
| `warm` | Memory + disk snapshot on node-local disk; a fixed per-node pool of standby VMM slots to restore into (4.6) | CPU and RAM | Restore memory snapshot into a standby slot | Node disk |
| `cold` | Durable disk only, stored off-node | CPU, RAM, node disk | Boot from the durable disk on any node | Durable store |
| (none) | Nothing; today's default | Everything | Fresh sandbox + rehydrate | n/a |

**Phase 1 result (section 4.5; raw VMM, outside launcher and jail).** The sub-second target is **met for `hot`**: `vm.pause` and `vm.resume` take about 1.1 ms each, and the guest heartbeat gap after resume is 0.17 ms at p50. It is **met for `warm`** whenever a pre-started standby VMM slot is free, **even for an 8 GiB guest from a cold host page cache**: copy-on-write restore reaches a running guest in about 4.5 ms with a warm cache and in 0.2-0.3 s from a cold cache at 8 GiB (one first-repetition outlier at about 913 ms), plus about 1 ms for the first packet over a freshly bound network namespace and tap. That leaves about 0.7 s of the 1 s budget for three unmeasured wake steps (4.5, wake budget). Eager `copy` restore is ruled out for `warm` (15.5-16.4 s for 2 GiB from a cold cache). Without a standby slot, a plain pod alone takes 3.3-4.3 s from create to Ready, which is why the standby-slot pool (4.6) is part of the `warm` design and not an optimization. **`warm` needs a guest clock step:** snapshot and restore leave the guest wall clock tens of seconds or more behind, so `clock_resync` is a hard requirement of every `warm` resume (3.1). **Still open:** full working-set fault-in after a lazy wake, the three unmeasured wake steps, balloon free page reporting, and every measurement through the real launcher.

**Non-goals:** changing local (non-remote) sleep; replacing Zone 1 snapshots with driver snapshots (section 5 keeps Zone 1 authoritative); requiring any driver to implement any tier (a driver that advertises none behaves exactly as today).

**Terminology.** "Sleep tier" always means `hot` / `warm` / `cold`. It is unrelated to the stress harness's *concurrency tiers* (N = 5, 10, 25) and to the isolation tier in `Attestation.Tier` (`pkg/sandboxdriver/protocol.go:413`).

## 2. What exists today

| Building block | Today | `file:line` |
| --- | --- | --- |
| Driver methods | `sandbox.suspend` and `sandbox.resume` are named methods of `yoke.sandbox.driver/v1`, gated by one boolean capability `suspend_resume`. | `pkg/sandboxdriver/protocol.go:22,57-58,391`, `pkg/sandboxdriver/openrpc.json:286,323` |
| Wire shape | Request is `{sandbox_id}`; response is `{sandbox_id, state}`. No tier, no generation, no cost data. | `pkg/sandboxdriver/protocol.go:552-554,557-560,563-565,568-571` |
| Client / server | `SuspendSandbox` / `ResumeSandbox` on the client; both are required `Handler` methods (a driver without support returns `-32002`). | `pkg/sandboxdriver/client.go:2047,2056`, `pkg/sandboxdriver/server.go:35-36`, `pkg/sandboxdriver/protocol.go:136` |
| Handshake | `driver.handshake` returns identity, isolation levels, and `Capabilities`; nothing about suspend cost or kinds. | `pkg/sandboxdriver/protocol.go:437-447` |
| Driver error codes | Eight driver-specific codes, `-32001` to `-32008`; none describes lost or damaged suspended state. | `pkg/sandboxdriver/protocol.go:135-142` |
| Idle sleep (remote) | After the idle timeout: verify Zone 1 snapshots, quiesce the harness, take a post-quiesce verified snapshot, then **suspend if the driver advertises it, else destroy**. A failed snapshot keeps the sandbox ("degraded"); it is never destroyed unverified. | `internal/orchestrator/remote.go:2363,2372,2398,2437,2455,2483`, `internal/orchestrator/remote_modeb.go:3415,3437,3559` |
| Wake (remote) | A sandbox reported `suspended` is resumed and reused. Otherwise a fresh sandbox is created, the workspace is materialized from the verified snapshot, and the harness-home transcript allowlist is rehydrated. | `internal/orchestrator/remote.go:1531,1681,1847,1973,2106,2217` |
| Provider wrapper | Resume is accepted only if the driver answers `running`, suspend only if `suspended`; anything else is recorded as `unknown`. | `internal/sandbox/remote/provider.go:1142,1164` |
| Lifecycle states | `idle_warm` and `sleeping` exist; there is no hibernated state. Both suspend and destroy end in `Sleeping`. | `internal/store/registry_types.go:35-36`, `internal/orchestrator/remote.go:2462,2498` |
| Lifecycle policy | The spec already carries `idle_warm_grace` and `sleep_to_hibernate`; only the first is acted on. Remote idle timeout defaults to 15 m. | `internal/spec/spec.go:66-67`, `internal/config/config.go:642,662`, `internal/orchestrator/remote.go:1470` |
| Setup script and wake notice | `execution.sandbox.setup_script` runs on every fresh create and every rehydrate, before the harness starts, and fails closed. A one-shot wake notice is built only when the sandbox was rehydrated from a snapshot, and is delivered as its own control-plane message on the first turn. Neither knows about suspend: a resumed sandbox takes a different code path and gets neither. | `internal/spec/spec.go:158`, `internal/orchestrator/remote.go:2236-2238,2247-2249`, `internal/orchestrator/remote_setup.go:44,143`, `internal/orchestrator/reconciler.go:1278-1288,1377-1378` |
| Snapshot coordinator | Per-agent coordinator tracks mutation sequence numbers and `snapshot_pending`, runs async snapshots under a keep-awake lease, and blocks idle sleep while anything is pending. | `internal/orchestrator/snapshot_coord.go:52,250,444,1348`, `internal/orchestrator/keepalive.go:121` |
| Session lease | One row per session key with a fence token and an absolute `expires_at`; three modes. | `internal/store/leases.go:38-46,119,172,200` |
| Wake admission | Wake queue with a global active cap (default 8). | `internal/orchestrator/wakequeue.go:146`, `internal/config/config.go:808,820-821` |
| Stress harness | Scenario 2 runs sleep/wake churn, records one wake-latency series per concurrency tier, and **asserts a fresh sandbox ID on every wake**. Its fake driver's suspend only flips a state field. | `tools/stress-remote/harness.go:850,936-937,975-976`, `tools/stress-remote/metrics.go:197,312`, `pkg/sandboxdriver/fakedriver/driver.go:943` |

**The gap:** the protocol can say "suspended" but not *how*. `yoke` cannot tell a driver that pauses in place from one that writes a snapshot, cannot detect that a resumed sandbox is stale or was rolled back, has no typed way to hear that suspended state was lost, and has no policy for trading RAM against wake latency. In practice the measured path is destroy-and-rehydrate.

## 3. Driver capability model

All changes are **additive to `yoke.sandbox.driver/v1`**: new optional fields and new error codes. A v1 driver that knows none of them keeps working, and `yoke` treats a missing advertisement as "no tiers".

### 3.1 Tier on suspend and resume

```
sandbox.suspend
  request : { sandbox_id, tier }                       tier = "hot" | "warm" | "cold"
  response: { sandbox_id, state: "suspended", tier,
              filesystem_generation_id,
              held_memory_bytes, held_disk_bytes }

sandbox.resume
  request : { sandbox_id,
              expected_filesystem_generation_id,
              allow_fsck_recovery }                    default false
  response: { sandbox_id, state: "running", resumed_from_tier,
              filesystem_generation_id,
              recovered_from_unclean_shutdown }        default false
```

| Field | Meaning | Rules |
| --- | --- | --- |
| `tier` (request) | The tier `yoke` wants. | An omitted tier means "driver default", which is what a pre-tier client sends. A driver that does not support the requested tier returns `-32002` (not supported); it must **not** substitute another tier. |
| `tier` (suspend response) | The tier actually entered. | Must equal the request. |
| `resumed_from_tier` | The tier the state was restored from. | May be *lower* than the tier last requested if the driver demoted under pressure (3.4); never higher. |
| `filesystem_generation_id` | Opaque driver-minted ID for one sealed state of the sandbox's writable filesystem. | Minted on every successful suspend and on every demotion. The resume response returns the generation that was actually restored. Unique per sandbox; never reused. |
| `expected_filesystem_generation_id` | The generation `yoke` recorded at suspend. | Lets the driver fail fast with `STATE_LOST`. `yoke` still compares the returned ID itself (5.2); the request field is an optimization, not the check. |
| `held_memory_bytes`, `held_disk_bytes` | What this suspended sandbox costs the node right now. | Feeds the hot cap (4.3) and the harness (section 7). Zero is a valid answer (`cold` holds no node memory). |
| `allow_fsck_recovery` | Opt-in permission to repair an uncleanly shut down filesystem during resume. | Default `false`. Without it the driver must return `STATE_UNCLEAN` and change nothing (3.3). |
| `recovered_from_unclean_shutdown` | The resume succeeded only after a repair. | When `true`, `filesystem_generation_id` is a **new** generation (the repaired one). |
| `clock_resynced`, `clock_residual_skew_us` (resume response) | Driver attestation that the guest clock was stepped and verified before `running`, and the residual it measured (provider requirement P0.4). | Informational; Zone 1 still probes the clock itself. |
| `placement_key`, `standby_slot_used` (resume response) | The placement the sandbox restored on, and whether it woke into a standby slot. | Lets Zone 1 see a restore that landed on a different placement than recorded. |
| `held_memory_bytes`, `held_disk_bytes` (status and list, running sandboxes) | Valid for **running** sandboxes too. | After a `warm` `copyonwrite` resume the snapshot file stays privately mapped for the life of the running guest, so the sandbox still holds node disk. |
| `demotion_state` (`in_progress` or `committed`), `demotion_target_tier`, `demotion_started_at` (status, list, `sandbox.state`) | A provider-initiated demotion is not instant (a `warm` to `cold` upload of an 8 GiB guest can take minutes). | The driver announces the start (`in_progress`, tier and generation unchanged, target strictly lower) and later the commit (`committed`, new tier equal to the target, new generation). Provider requirement P2.2 (1 s) is measured from the commit, not from the start of data movement. |
| `held_memory_bytes`, `held_disk_bytes`, `placement_key` (`sandbox.state`) | Keeps the hot cap exact after a provider-initiated demotion. | No follow-up `sandbox.status` needed. |

**Tier contracts a driver signs up to:**

| Tier | Processes after resume | Filesystem after resume | Restore count | Before sealing the generation |
| --- | --- | --- | --- | --- |
| `hot` | Same processes, same memory | Same | n/a (nothing is copied) | Nothing for write silence: Phase 1 measured a paused VM as write-silent with no pre-pause sync (QS.1, 4.5). A guest filesystem flush is still recommended so the on-disk image is consistent if RAM is later lost; without it, a node reboot while `hot` ends in `STATE_UNCLEAN` (I4) |
| `warm` | Same processes, same memory, **guest clock stepped to real time and verified before `running`** (3.1) | Same | **At most once per generation.** The snapshot is consumed by resume; a second resume of the same generation returns `STATE_LOST`. Restoring one memory image twice would fork the sandbox (duplicate identities, sockets, and entropy). | Flush the guest filesystem, so the disk image matches the memory image it is sealed with |
| `cold` | None; the sandbox boots | Full writable filesystem as sealed | Any number, one at a time | Clean shutdown of the guest filesystem |

A resumed guest must also have its **wall clock at real time** before the driver reports `running`. A guest whose clock stood still believes no time passed, which breaks every in-guest expiry check (6.2 depends on this).

- **`hot` (measured, Phase 1):** guest wall-clock skew was at most 0.65 ms across a 60 s pause. kvmclock restores the guest clock on resume, so a `hot` resume needs **no in-guest resync step**; the VMM's own behaviour satisfies the rule.
- **`warm` (measured, Phase 1): restore does not fix the clock.** After a 60 s sleep, snapshot then restore left the guest wall clock at **-68 s** with `copyonwrite` and **-145 s** with `copy`, and it **stayed wrong** after wake. The VMM's restore-time clock handling is therefore not enough, and guest `CLOCK_REALTIME` resync is a **hard requirement of the `warm` resume path**: the driver steps the clock inside the guest and verifies it **before** it reports the sandbox `running`, and it does not report `running` if the check fails.
- **`warm` test criterion (conformance and section 7):** suspend a `warm` sandbox, sleep 60 s, resume; before the driver reports ready, the guest wall clock must match host time within a tight stated bound (for example 50 ms). A driver that fails it must not advertise `warm` or `clock_resync`. The same check runs on every golden clone (memory-density proposal).

`sandbox.status` and `sandbox.list` (`pkg/sandboxdriver/protocol.go:507-515,538-544`) gain optional `tier`, `filesystem_generation_id`, and the two `held_*` fields for suspended sandboxes, plus `placement_key` and that key's `standby_slots_free` (4.6), so reconciliation after a daemon or driver restart, and the orphan scan (`internal/orchestrator/orphan_scan.go:121`), can see persisted state without resuming it.

### 3.2 Capability advertisement in `driver.handshake`

`Capabilities` (`pkg/sandboxdriver/protocol.go:383-398`) keeps `suspend_resume` and gains one optional object. An absent object means "no tier support".

```
capabilities.sleep_tiers = {
  "tiers": [
    { "tier": "hot",
      "resume_p50_ms": 1,    "resume_p95_ms": 5,
      "suspend_p50_ms": 1,
      "held_memory_bytes_per_gib": 1073741824,
      "held_disk_bytes_per_gib": 0,
      "survives": "driver_restart",
      "measured_at": "<RFC 3339>", "sample_count": 500 },
    { "tier": "warm", ... "survives": "node_reboot",
      "standby": { "slots_per_node": 4, "replenish_p50_ms": 3500 } },
    { "tier": "cold", ... "survives": "node_loss" }
  ],
  "demote_without_resume": true,
  "fsck_recovery": true,
  "clock_resync": true
}
```

(The numbers above show the shape only. The `hot` p50 latencies and the held-memory ratio are in line with the Phase 1 raw-VMM results in 4.5; every other value is a placeholder.)

| Field | Purpose |
| --- | --- |
| `tiers[].tier` | Which tiers this driver implements. `yoke` uses the intersection with its own config (4.4). |
| `resume_*_ms`, `suspend_*_ms` | **Measured** by the driver on its own fleet, not designed. With `measured_at` and `sample_count` so `yoke` can ignore stale or thin data. Used for policy defaults and for the UI ("wakes in about 0.2 s"); never for correctness. |
| `held_memory_bytes_per_gib`, `held_disk_bytes_per_gib` | Expected node cost per GiB of sandbox memory limit, for planning the hot cap before any sandbox is suspended. The per-sandbox `held_*` fields in 3.1 are the actual values. |
| `survives` | The largest failure the tier is designed to survive: `driver_restart`, `node_reboot`, or `node_loss`. |
| `demote_without_resume` | Whether `sandbox.suspend` with a lower tier is accepted on an already suspended sandbox (3.4). |
| `fsck_recovery` | Whether `allow_fsck_recovery` is honoured. If `false`, `STATE_UNCLEAN` always leads to rehydrate. |
| `tiers[].standby` | `warm` only: the driver's standby-slot pool (4.6). `slots_per_node` is the pool size per `placement_key`; `replenish_p50_ms` is how long a consumed slot takes to come back. Absent or `slots_per_node: 0` means every `warm` wake pays a fresh launcher start, and `yoke` does not treat that driver's `warm` as sub-second. |
| `reports_placement`, `reports_held_cost` | The driver reports `placement_key` and the `held_*` values, so `yoke` can pick a byte cap or a count-only cap at handshake time instead of after the first suspend (4.3). |
| `clock_resync` | The driver guarantees the guest wall clock is real time when it reports `running`. For `hot` this can be the VMM's own kvmclock behaviour (measured, 4.5). For `warm` it **must** be an explicit in-guest `CLOCK_REALTIME` step, verified before ready, because restore measurably leaves the clock wrong (3.1); advertising it means the driver passes the 60 s `warm` test criterion in 3.1. `yoke` refuses `hot` and `warm` on a driver that does not advertise it. |

Advertised numbers are informational, in the same way `path_policy` is (`pkg/sandboxdriver/protocol.go:90-92`): a driver that lies about latency gets worse policy, not a correctness bug.

### 3.3 Typed errors

Three new driver error codes, taking the next free values after `-32008` (`pkg/sandboxdriver/protocol.go:142`), each with a sentinel error like the existing ones:

| Name | Proposed code | Returned by | Means | Driver must |
| --- | --- | --- | --- | --- |
| `STATE_LOST` | `-32009` | `sandbox.resume`, `sandbox.suspend` (demotion) | The suspended state for this generation no longer exists: node gone, snapshot consumed or evicted, or the expected generation is not the one stored. | Not create an empty sandbox in its place. |
| `STATE_CORRUPT` | `-32010` | `sandbox.resume` | State exists but failed the driver's integrity check (snapshot checksum, disk image header, unrepairable filesystem). | Not attempt repair; keep or discard the artefact per its own retention, but never resume it. |
| `STATE_UNCLEAN` | `-32011` | `sandbox.resume` | The filesystem was not cleanly sealed (for example the node lost power while the sandbox was `hot`) and resuming needs a repair pass. | Change **nothing** unless `allow_fsck_recovery` was `true` in this request. **Never repair silently.** |

With `allow_fsck_recovery: true` the driver runs its repair (journal replay or `fsck`), and then either succeeds with `recovered_from_unclean_shutdown: true` plus a new generation ID, or fails with `STATE_CORRUPT`. Memory state is never recoverable this way: a repaired resume is always a boot from disk, and `resumed_from_tier` is `cold`.

Each error carries `data: { tier, filesystem_generation_id, detail }` so the wake notice (5.3) can say what happened.

### 3.4 Demotion

Demotion is `sandbox.suspend` with a lower tier on a sandbox that is already suspended. It mints a new generation and returns new `held_*` values. A driver without `demote_without_resume` returns `-32002`, and `yoke` then leaves the sandbox at its current tier until the next wake (it does not resume a sandbox only to re-suspend it).

Promotion (cold to hot without a turn) is not a protocol operation; it is a resume followed by a normal suspend, and is what a prewarm does (`internal/orchestrator/keepalive.go:248`).

**Driver-initiated demotion** is allowed in one direction only, for node memory pressure or node drain: the driver may move a sandbox down a tier on its own, must mint a new generation, and must announce it with a `sandbox.state` notification (`pkg/sandboxdriver/protocol.go:114`) carrying the new tier, the new generation, and an explicit `reason` (`memory_pressure` or `node_drain`). `yoke` records the new generation as expected. A driver must never promote, and never drop state, on its own.

## 4. Lifecycle mapping

### 4.1 States

The agent state machine keeps its existing states; sleep tiers are a property of the **environment**, not new agent states.

| Agent state | Environment | Sleep tier | Status |
| --- | --- | --- | --- |
| `IdleWarm` | Sandbox running, harness process alive | none | exists today |
| `Sleeping` | Sandbox suspended **on its node** | `hot` or `warm` | state exists; tier is new |
| `Hibernated` | No node holds anything for the agent | `cold`, or none (destroyed; verified snapshot only) | **new state**, defined in the target model and unbuilt |

The split follows the failure domain and the wake cost: `Sleeping` means "a specific node still holds this agent and wake needs no placement"; `Hibernated` means "wake provisions on any node". Today's destroy-on-idle, which is labelled `Sleeping` (`internal/orchestrator/remote.go:2498`), becomes `Hibernated` with no tier once that state exists; until then it keeps its label and only the environment record changes.

New environment fields (Zone 1, fenced like the existing binding update): `sleep_tier`, `filesystem_generation_id`, `suspended_snapshot_id` (the verified snapshot taken immediately before the suspend), `suspended_at`, `tier_entered_at`, `held_memory_bytes`, `held_disk_bytes`, and an opaque `placement_key` (4.3).

### 4.2 Policy ladder

```
                 T1               T2               T3
   IdleWarm ---------> hot ---------> warm ---------> cold
   (running)        (Sleeping)     (Sleeping)     (Hibernated)
       ^               |               |               |
       |    resume     |    resume     |  boot + native|
       +---------------+---------------+---- resume ---+
                 any wake trigger returns to Active

   hot cap exceeded on a node:  least recently active hot --> warm (early)
   tier unsupported or refused: skip to the next lower tier
   no tier left:                destroy after verified snapshot (today's path)
```

- **`T1`** is the existing idle grace: `idle_warm_grace` in the spec and `sandbox.idle_timeout` in config. It runs from the end of the last turn.
- **`T2`** and **`T3`** run from entry into the previous tier. `T3` is the existing spec field `sleep_to_hibernate`, which finally gets an implementation.
- Every step down is gated by the same checks idle sleep uses today (no active exec or shell, no pending snapshot, no keep-awake lease, not degraded). A demotion needs no new snapshot: nothing can mutate a suspended sandbox, so `suspended_snapshot_id` stays valid for the whole descent.
- A tier can be skipped per agent: a spec may pin `max_sleep_tier = "warm"` (never hold RAM) or `min_sleep_tier = "warm"` (never go off-node), and a driver may simply not offer one.
- Entering `hot` must not cost a harness relaunch on wake. Today's quiesce stops the harness process (`internal/orchestrator/remote_modeb.go:3415`), and a native resume alone costs about a second. The hot and warm paths need a quiesce that leaves the harness process alive but provably not writing. Phase 1 settled the VMM half of that (QS.1): a paused VM issues no disk writes at all, so the pause is itself the freeze. What remains is ordering the verified snapshot against the pause.

### 4.3 Per-node hot cap

Hot sandboxes hold RAM, and RAM is per node, so the cap must be per node. `yoke` does not know the driver's nodes and should not learn their names:

- The suspend response and `sandbox.status` return an opaque **`placement_key`**: equal for two sandboxes exactly when they share a RAM budget. `yoke` stores and compares it; it never interprets it.
- `yoke` keeps, per `placement_key`, the sum of `held_memory_bytes` over hot sandboxes and their count.
- Before a `hot` suspend, and whenever a response pushes a key over its cap, `yoke` demotes hot sandboxes on that key to `warm` in **LRU order** (oldest `last_active_at` first; pinned `min_sleep_tier = "hot"` agents last) until the key is under the cap.
- The driver stays the final authority on its own memory: it may refuse a `hot` suspend with `-32006` (limit exceeded, `pkg/sandboxdriver/protocol.go:140`), in which case `yoke` demotes one LRU sandbox on that key and retries once, then falls back to `warm` for the new one.
- **External-driver ask:** `placement_key` and the per-sandbox `held_memory_bytes` / `held_disk_bytes` can only come from the driver. `yoke` has no other way to learn which sandboxes share a node or what a paused sandbox really holds, so a driver that omits them gets the count cap only.
- The cap is expressed in bytes, with an optional count cap as a backstop for drivers that report `held_memory_bytes: 0`.
- **Measured (Phase 1):** a paused VM's RSS equals its running RSS; pausing frees no RAM. A `hot` sandbox holds its full resident guest memory, so the cap must be planned at running RSS. Shrinking what a paused VM holds is the subject of the companion memory-density proposal: balloon free page reporting is unmeasured, KSM is parked (the target node kernel has no KSM interface), and golden snapshot sharing is measured for density but conditional on verified per-clone reseed.

### 4.4 Config keys and measurement plan

Proposed keys. `sandbox.idle_timeout` and `orchestrator.max_active` already exist; the rest are new. **Every default is TBD by measurement**, and the feature ships with `tiers = []` (today's behaviour) until M1-M6 below have been run.

```toml
[sandbox]
idle_timeout = "TBD"            # T1: idle -> first sleep tier (exists; default 15m today)

[sandbox.sleep]
tiers = []                       # enabled tiers, e.g. ["hot", "warm", "cold"]; [] = today's behaviour
warm_after = "TBD"               # T2: time in hot before demotion to warm
cold_after = "TBD"               # T3: time in warm before demotion to cold
                                 #     (per-agent override: spec sleep_to_hibernate)
hot_max_bytes_per_node = "TBD"   # RAM budget per placement_key; 0 = no hot tier
hot_max_per_node = "TBD"         # count backstop per placement_key
warm_max_bytes_per_node = "TBD"  # node-local snapshot disk budget per placement_key
warm_requires_standby = true     # count warm as sub-second only where the driver advertises standby slots (4.6)
allow_fsck_recovery = true       # retry STATE_UNCLEAN once with opt-in repair (5.4)
resume_timeout = "TBD"           # per resume RPC; on expiry treat as STATE_LOST and rehydrate
advert_max_age = "TBD"           # ignore handshake latency data older than this

[[sandbox.drivers]]
name = "example"
sleep_tiers = ["warm", "cold"]   # optional per-driver narrowing of [sandbox.sleep].tiers
```

| # | Measure | How | Sets |
| --- | --- | --- | --- |
| M1 | Wake p50 / p95 / max per sleep tier, at N = 5, 10, 25, admission-limited and uncontended | Section 7, scenario 2 per sleep tier | Whether `hot` meets the sub-second goal at all; go / no-go for the proposal |
| M2 | RAM held per hot agent, and its slope against N | Section 7, RAM series | `hot_max_bytes_per_node`, `hot_max_per_node` |
| M3 | Suspend and demotion latency per tier, and node disk per warm agent | Section 7, tier-transition series | `warm_max_bytes_per_node`; lower bound on `warm_after` (demoting faster than a snapshot can be written is pointless) |
| M4 | Idle-gap distribution: time between the end of a turn and the next wake, from `agent_events` on a real workload | Offline query over existing events | `idle_timeout`, `warm_after`, `cold_after`: place each threshold where the marginal wake-latency saving stops paying for the held resource |
| M5 | Wake cost breakdown: resume RPC, generation check, lease, harness relaunch (if any), deliver, first output | Phase timestamps in the harness (section 7) | Whether QS.1 is required for sub-second; `resume_timeout` |
| M7 | Standby-slot pool: idle RSS and CPU per slot, replenishment time, and the fraction of `warm` wakes that find no free slot, at N = 5, 10, 25 woken together on one `placement_key` | Section 7, pool-exhaustion scenario, plus driver-side slot counters | The driver's `slots_per_node`; whether `warm` wakes beyond the pool are admitted as cold boots (4.6) |
| M6 | Fault rates: `STATE_LOST`, `STATE_CORRUPT`, `STATE_UNCLEAN`, generation mismatch, per tier, over a multi-day soak | Driver-side counters plus harness fault injection | Whether `allow_fsck_recovery` stays on by default; whether `warm` is worth its complexity next to `hot` + `cold` |

A default is written into `docs/configuration.md` only with the measurement that justifies it. The Phase 1 numbers in 4.5 are VMM-level inputs to M1, M3, and M5; they do not replace those control-plane runs.

### 4.5 Phase 1 measurements (raw VMM)

**Scope.** Raw Cloud Hypervisor v54 on a bare-metal Linux node, driven directly through the VMM API, **outside the sandbox launcher and jail**. No `yoke` control plane, no launcher pod, no seccomp or Landlock policy, no egress gateway. The numbers are a floor for what each tier can cost, not the wake latency a user will see; M1 and M5 still measure the end-to-end path. They are supporting evidence, not merge evidence (4.5.3).

**`hot` (pause in place).**

| Measure | Result |
| --- | --- |
| `vm.pause` | about 1.1 ms |
| `vm.resume` | about 1.1 ms |
| Guest heartbeat gap after resume | p50 0.17 ms |
| RAM held while paused | Paused RSS equals running RSS: pausing frees zero RAM |
| Write silence while paused (QS.1) | **Pass, 3 of 3 runs**: 0 bytes written by the VMM and 0 write syscalls while paused, disk image unchanged, no pre-pause sync needed |
| Guest wall clock across a 60 s pause in place | At most 0.65 ms of skew; kvmclock keeps it, so no in-guest resync is needed |

**`warm` (memory snapshot on node-local disk).**

| Measure | Result |
| --- | --- |
| Guest wall clock across a 60 s sleep, snapshot then restore | **-68 s** with `copyonwrite`, **-145 s** with `copy`; the clock **stays wrong** after wake. `clock_resync` is a hard `warm` requirement (3.1) |
| Snapshot (suspend), 1-2 GiB | 0.12-0.27 s to pause and dump, then 7-15 s to flush to disk |
| Snapshot (suspend), 8 GiB, local NVMe | 6.5 s to pause and dump, then 59 s to sync (about 140 MiB/s): **about 1 minute** to sleep an 8 GiB guest. Off the user's critical path, but it is the floor on `warm_after` and on how fast LRU demotion under hot-cap pressure can drain a node |
| Restore, `copyonwrite`, warm page cache, 1-2 GiB | about 4.5 ms to a running guest, pre-started standby VMM process |
| Restore, `copyonwrite`, **cold page cache, 8 GiB** | Restore API call 69-108 ms; guest running 190-235 ms after the restore call (0.2-0.3 s), with one first-repetition outlier at about 913 ms; wake RSS about 31-33 MiB (lazy fault-in from disk) |
| `copyonwrite` privileges | **Zero `userfaultfd` syscalls**; runs unprivileged |
| Restore, `copy` (eager) | 219 ms per GiB with a **warm** page cache; **15.5-16.4 s for 2 GiB from a cold page cache**. Ruled out for `warm` |
| Network rebind | New network namespace and tap, first ping about 1 ms |
| Plain pod create to Ready (no standby slot) | 3.3-4.3 s before a restore can even start |

**Host swap and KSM.** Neither is available. The node's kubelet runs with `failSwapOn=true`, so swap cannot back paused VM memory unless the cluster-wide node configuration changes, and the target node kernel exposes no KSM sysfs interface (`/sys/kernel/mm/ksm` is absent). Both are **parked** (DS.13) and play no part in the tier design.

**Against the target.** `hot` meets the sub-second goal by about three orders of magnitude. `warm` meets it whenever a standby slot is free, with a warm page cache (about 4.5 ms) and **with a cold page cache at 8 GiB** (0.2-0.3 s to a running guest), so cold page cache and guest size no longer block `warm`. Eager `copy` misses it from a cold cache even at 2 GiB, which is why `copyonwrite` is the only `warm` restore mode. A `warm` wake without a standby slot does **not** meet it.

**`warm` wake budget** (8 GiB, cold page cache, free standby slot):

| Wake step | Status | Cost |
| --- | --- | --- |
| Take a pre-started standby slot on the snapshot's node | prerequisite (4.5.2) | none on the wake path; the pod start (3.3-4.3 s) is paid in the background |
| `copyonwrite` restore to a running guest | measured (Phase 1) | 0.2-0.3 s (restore call 69-108 ms); one first-repetition outlier at about 913 ms |
| Network namespace and tap rebind | measured (Phase 1) | about 1 ms |
| Identity rebind (sandbox and gateway identity bound at wake time) | **unmeasured** | shares the remaining about 0.7 s |
| Guest `CLOCK_REALTIME` step and verification (3.1) | **unmeasured** | shares the remaining about 0.7 s |
| Admission verification (generation check I2, lease swap 6.1, credential check 6.2) | **unmeasured** | shares the remaining about 0.7 s |
| **Total** | | about 0.3 s measured; about **0.7 s of the 1 s budget remains** for the three unmeasured steps |

The first-repetition outlier alone would use most of the budget, so the harness reports first repetitions rather than discarding them, and the `warm` p95 depends on its cause (QS.12). Full working-set fault-in after the guest is running (time to the first real harness turn) is outside this table and is open.

#### 4.5.1 Not yet measured

| Open measurement | Why it matters |
| --- | --- |
| Full working-set fault-in after a cold lazy wake | The 0.2-0.3 s figure is "guest running" with about 31 MiB resident. The time until the first real harness turn, after the guest has faulted its working set in from disk, sets the user-visible `warm` latency. |
| Identity rebind, guest clock step, and admission verification | The three steps that share the remaining about 0.7 s of the wake budget. |
| Balloon free page reporting | The remaining memory-density mechanism for `hot` (companion proposal, M-B). Golden snapshot cloning is measured for density but stays conditional on verified per-clone reseed and identity-safe forking. |
| Standby-slot idle cost and replenishment under burst (M7) | Sets the pool size in 4.6. |
| Measurements through the real launcher, including the in-launcher `hot` path | Seccomp, Landlock, the launcher pod, and the egress gateway are all absent from Phase 1. The full security-hardened overhead on pause, resume, and restore is unknown. |
| Syscall attribution of `copyonwrite` restore | The exact syscall set the post-boot VMM allowlist must grant. Zero `userfaultfd` is measured; the rest is not. |

#### 4.5.2 Required before shipping `hot` or `warm` (sub-second prerequisites)

- **Standby slot pods (4.6).** Without a pre-started slot a `warm` wake costs a plain pod create to Ready, 3.3-4.3 s.
- **Snapshot-node-aware scheduling.** A `warm` wake runs on the node that holds its snapshot and draws only from that `placement_key`'s pool.
- **Identity bound at wake time.** Network, sandbox, and gateway identity are attached at restore, never carried in a slot or a snapshot.
- **Mandatory guest `CLOCK_REALTIME` step on wake**, verified before ready, with the 60 s test criterion in 3.1.
- **VMM API and syscall allowlist.** Pause, resume, snapshot, and restore after boot need calls the current post-boot VMM allowlist does not grant. The change needs its own security review.
- **Security review of snapshot-directory access.** A `warm` snapshot holds the full guest memory, including anything secret in it. Which process can read and write the snapshot directory, and the filesystem-sandbox (Landlock) rules that place it inside the sandbox boundary, must be reviewed before any snapshot is written outside a test node.

#### 4.5.3 External provider design note

The external sandbox provider has issued a design note for sub-second `warm` wake (standby-slot placement and identity binding) and a per-clone reseed list. It is a **design note only: nothing is built, and there is no delivery date**. The provider grades every Phase 1 number as supporting evidence, not merge evidence; before anything counts as merge evidence it must be measured through the real launcher, including the in-launcher `hot` path and syscall attribution of `copyonwrite`. Its prerequisites are folded into 4.5.2, and its reseed list into the companion memory-density proposal (golden clones and any shared-snapshot restore must pass it before use).

### 4.6 Warm standby-slot pool

A **standby slot** is a launcher pod on a node with a VMM process already started, its API socket open, and no guest loaded. A `warm` wake restores the agent's snapshot into a free slot instead of starting a pod. Phase 1 makes this mandatory, not optional: the restore itself takes about 4.5 ms with a warm cache and 0.2-0.3 s from a cold cache at 8 GiB, but a plain pod takes 3.3-4.3 s from create to Ready, so without a free slot `warm` misses the sub-second target by more than three times over.

```
   warm suspend:   running VM --snapshot--> node-local disk ; VMM process exits
   warm wake:      take free slot on the snapshot's node --> restore (copyonwrite) --> bind netns/tap --> running
   replenish:      start a new launcher pod + VMM in the background --> slot back in the pool (3.3-4.3 s)
```

**Ownership.** The pool belongs to the driver: it owns the pods, the VMM processes, and node capacity. `yoke` sees it through the `tiers[].standby` advertisement (3.2) and a per-`placement_key` `standby_slots_free` count in `sandbox.status` and `sandbox.list`, and uses those for policy only.

**Placement affinity.** A `warm` snapshot sits on node-local disk, so the restore must happen on that node: a slot on another node is useless to it. Slots are therefore counted per `placement_key`, and a wake draws only from its own key's pool. The driver should spread slots in proportion to where `warm` snapshots are, not evenly over nodes, and should not place a new `warm` snapshot on a node whose pool is configured to zero.

**Sizing against idle cost.** The pool is a fixed number of slots per node, **not** one per sleeping agent. That keeps `warm` honest about freeing the node: its standing cost does not grow with the number of sleeping agents. The size trades two things:

- **Too small:** a burst of wakes on one node empties the pool; every wake past it pays a fresh pod (3.3-4.3 s). A starting rule is Little's law over the replenishment window: `slots_per_node >= peak warm wakes per second on the node * replenishment time (about 4 s) + headroom`. The wake queue's global active cap (`internal/config/config.go:808`, default 8) already bounds how many wakes run at once across the fleet, which caps the burst any single node can see.
- **Too large:** every slot is an idle pod and an idle VMM process holding memory, a cgroup, and mounts. The per-slot cost is **not measured** (M7). It must be small next to one `hot` sandbox (a full guest RSS, 4.5) for a pool to be worth more than simply keeping agents `hot`.

**Replenishment.** When a slot is consumed, the driver starts its replacement immediately and in the background, so the pool refills within one replenishment time (3.3-4.3 s today). A slot that fails to start is retried with backoff and reported, not silently dropped; `standby_slots_free` always reports slots that are actually ready.

**Network identity.** A slot carries no network or sandbox identity; identity is bound at wake time (4.5.2). The agent's network namespace and tap are bound at restore time (Phase 1: first ping about 1 ms), so one pool can serve any agent on its node, and nothing from a previous occupant survives in it. A slot is used once: after the restored VM is destroyed or suspended again, its pod is torn down, not returned to the pool.

**What `yoke` does with it.**

- **Wake admission.** A `warm` wake on a `placement_key` with `standby_slots_free > 0` is charged against the active cap only, like a `hot` resume (QS.6). With no free slot it is charged as a cold boot, because that is what it costs.
- **Policy.** With `warm_requires_standby = true`, `yoke` uses the advertised `warm` latency for the UI and for `warm_after` only on drivers whose `slots_per_node` is above zero.
- **Prewarm.** A window-focus prewarm (6.5) on a `warm` agent consumes a slot early, so the user's first keystroke lands on a running sandbox.

### 4.7 Provider requirements (summary)

What a sandbox provider must deliver, in priority order. Every item is tested through the real launcher and jail, not a raw VMM. The reference provider-facing list, with a user outcome, an exact provider requirement, and a numeric acceptance criterion for every item, plus the per-item protocol deltas, is [`drivers/arp/docs/sleep-tier-requirements.md`](../../drivers/arp/docs/sleep-tier-requirements.md).

| Priority | Theme | Provider must deliver | Gate |
| --- | --- | --- | --- |
| **P0** | Correctness and durability | `hot` (pause in place) and `warm` (`copyonwrite` memory snapshot plus disk) suspend and resume in the real launcher (3.1); `warm` acknowledged only after snapshot and disk are fsynced, so a crash falls back to the last good state; a `cold` disk that survives node loss; the guest `CLOCK_REALTIME` step on every `warm` resume, before ready (3.1, DS.14); per-wake identity rebind and per-clone reseed (RNG and user-space DRBGs, `/etc/machine-id`, network leases and conntrack, in-sandbox tokens, wall clock); egress policy and credentials re-bound on wake, never extended (6.2); `STATE_LOST`, `STATE_CORRUPT`, `STATE_UNCLEAN` instead of a silent fresh sandbox (3.3) | No tier is enabled for a provider until its P0 items pass |
| **P1** | Latency and seamless UX | Standby slot pool (4.6); snapshot-node-affinity scheduling; measured end-to-end `warm` wake **p50 < 1 s and p99 < 2 s** at 8 GiB from a cold page cache, counting every step in the wake budget (4.5); `hot` wake under 10 ms; network ready at `running`, and long-lived connections reset with a clean RST or EOF instead of hanging | `warm` is presented as sub-second only when P1 passes |
| **P2** | Cheap idle and observability | Actual tier, `held_memory_bytes`, `held_disk_bytes`, `filesystem_generation_id`, and `placement_key` reported (3.1, 4.3); announced driver-initiated demotion with a `reason` (3.4); balloon free page reporting for `hot`; measured per-tier latency in `driver.handshake` (3.2); golden clones only after identity-safe forking and the full reseed list are verified | Improves cost and policy; blocks no tier |

## 5. Correctness invariants

**I1. Zone 1's verified snapshot is the source of truth for the workspace.** A driver tier is a cache of the *environment*. Nothing a driver stores, returns, or advertises is ever promoted, diffed, or exported; those read only verified Zone 1 snapshots, as today. Suspend at any tier happens only after the existing gate: verified snapshot objects in Zone 1, taken after quiesce (`internal/orchestrator/remote.go:2398,2437`). If that gate fails the sandbox stays running and degraded, exactly as now.

**I2. Generation check on every resume.** `yoke` records `filesystem_generation_id` from the suspend (or latest demotion) response together with `suspended_snapshot_id`, in one fenced write, before it considers the agent asleep. On resume it compares the returned ID with the recorded one:

| Returned generation | Meaning | Action |
| --- | --- | --- |
| Equal, `recovered_from_unclean_shutdown: false` | Clean resume of exactly the sealed state | Continue; environment trusted as preserved |
| New, `recovered_from_unclean_shutdown: true`, and the request allowed repair | Repaired resume | I4 |
| Anything else (older, unknown, empty, or new without the repair flag) | Stale or rolled-back state, or a driver bug | Treat as `STATE_LOST`: I3 |

The generation ID is a driver assertion, not proof of content. It catches rollback, double restore, and wrong-sandbox mistakes cheaply enough to sit on the wake path. Content is still never trusted: the next turn-boundary snapshot captures whatever is in the sandbox and the Zone 1 diff gate applies to it as to any other snapshot.

**I3. `STATE_LOST` and `STATE_CORRUPT` fall back cleanly.** `yoke` destroys whatever the driver still holds for that sandbox (best effort, with the existing reap-pending retry), then runs today's wake path unchanged: fresh sandbox, workspace materialized from `suspended_snapshot_id`, harness-home transcript allowlist rehydrated, native resume (`internal/orchestrator/remote.go:1973,2106,2217`). The first turn is prefixed with the wake notice. No user data is lost, because I1 guaranteed the verified snapshot before the suspend. The same path handles a resume timeout and a driver that no longer advertises the tier.

**I4. `STATE_UNCLEAN`: fail loud, then one opt-in repair.**

1. The first resume is always sent with `allow_fsck_recovery: false`. A driver that would need a repair must return `STATE_UNCLEAN` and touch nothing.
2. `yoke` records the event, and if `sandbox.sleep.allow_fsck_recovery` is on and the driver advertises `fsck_recovery`, retries **once** with `allow_fsck_recovery: true`.
3. On success (`recovered_from_unclean_shutdown: true`, new generation) the environment is kept (installed packages, `HOME`, caches), but nothing in it is trusted as current: `yoke` **overwrites the workspace directory from `suspended_snapshot_id`** and re-applies the verified harness-home transcript allowlist. Any write that happened after that snapshot is discarded, deliberately: it was never verified, and a repaired filesystem can hold torn files.
4. The agent then wakes with the wake notice ("recovered after an unclean shutdown; environment kept, workspace restored from the last verified snapshot, re-check running services").
5. If the retry fails for any reason, fall back to I3.

**I5. Setup script and wake notice follow what was actually lost, not the tier.** Both exist today for the rehydrate path: `execution.sandbox.setup_script` runs on every fresh create and rehydrate (`internal/spec/spec.go:158`, `internal/orchestrator/remote.go:2236-2238`), and the control-plane wake notice is built when a sandbox was recreated from a snapshot and delivered once, as its own message, on the first turn (`internal/orchestrator/remote.go:2247-2249`, `internal/orchestrator/remote_setup.go:143`, `internal/orchestrator/reconciler.go:1278-1288`). This proposal fixes what each resume outcome does with them:

| Wake outcome | Environment | Setup script | Wake notice |
| --- | --- | --- | --- |
| Clean `hot` resume | Preserved, processes alive | Skipped | **None** |
| Clean `warm` resume | Preserved, processes alive | Skipped | **None** |
| Clean `cold` resume | Filesystem preserved, **every process gone** | Skipped | **Delivered, short "processes stopped" wording** |
| Unclean recovery (I4) | Filesystem repaired, workspace overwritten | **Run** | **Delivered**, recovery wording |
| Rehydrate fallback (I3), or no tier | Recreated | **Run** | **Delivered**, today's "recreated" wording |

- **Why `cold` gets a notice.** The filesystem survives a cold resume, but dev servers, background shells, and MCP servers do not, and the resumed conversation still believes they are running. That is the mismatch the wake notice exists for. The wording is distinct and lighter than the recreated-environment one, for example: "[environment notice] Your sandbox was stopped while sleeping and has been started again. Files and installed software were preserved, but every process was stopped. Restart any services you need." It never claims anything was reset.
- **Why `cold` still skips the setup script.** Installs live on the preserved filesystem; re-running them buys nothing and costs wake time.
- **Why `hot` and `warm` get nothing.** Nothing observable changed. A notice on every wake would train agents and users to ignore it.
- **One mechanism, three wordings.** All three notices use the shipped one-shot delivery (own control-plane message, cleared after delivery); only the text differs by outcome. A `cold` resume that the driver reports as demoted from `hot` or `warm` (`resumed_from_tier: cold`) is a cold resume for this table.
- **Idempotence.** Because the script also runs after a repair, on an environment where it already ran, it must be idempotent; the spec documents that as a requirement.

**I6. One sandbox, one owner, one tier.** Every tier transition is a fenced Zone 1 write carrying the leader fence, as the binding update is today; a stale leader cannot suspend, demote, or resume. A sandbox that `sandbox.status` reports at a tier or generation other than the recorded one is reconciled by I2, never adopted as-is.

## 6. Interactions

### 6.1 Single-writer session lease

- The session lease (`internal/store/leases.go:38-46`) lives in Zone 1 and expires on wall-clock time. The worker's `headless` lease is **never carried across a suspend**: it is released at sleep at every tier, and a paused sandbox cannot keep it alive.
- `cold` and no-tier: no harness process exists, so nothing replaces the released lease, as today.
- `hot` and `warm`: a frozen harness process still exists and still has the transcript open. In the same transaction that releases the worker's lease, Zone 1 takes a separate `orchestrator`-mode hold on the same session key, holder `sleep:<agent>:<generation>`, renewed by the daemon leader (not by anything in the sandbox) while the sandbox stays suspended. That blocks every other writer on the key (a PTY open, an adoption, a second wake). The resume path is the only code allowed to swap the hold for a fresh `headless` lease, with a **new fence token**, and it does so before the sandbox is unpaused. If the swap fails (it should be impossible), the wake fails closed: destroy the suspended sandbox, then I3.
- `yoke agents open` on a sleeping agent resumes first, then performs the normal hold handoff; it never opens a second process next to a frozen one.

### 6.2 Credential leases

**A pause must never extend a credential.** Remote sandboxes hold placeholders; real credentials are injected at the driver's egress gateway under `delegate_egress_credentials` (`pkg/sandboxdriver/protocol.go:397,465`), and each such grant has an expiry.

- Expiry is absolute wall-clock time. Time spent suspended counts in full. Neither `yoke` nor the driver may renew, refresh, or re-issue a credential lease on behalf of a suspended sandbox.
- The driver must stop honouring a sandbox's gateway identity while it is suspended, and must not resurrect an expired grant on resume. A `warm` snapshot must not be a way to carry a live token past its expiry: tokens held in guest memory are bound by the same absolute expiry, which is why `clock_resync` is mandatory for `hot` and `warm` (3.2).
- On resume `yoke` checks every credential lease it tracks for the agent **before** delivering the turn. Expired: the agent goes through the normal path for a missing credential (a fresh grant with a new ID through the usual policy check, or `blocked: auth`), never a silent extension.
- Retire and I3 destroy revoke outstanding grants along with the sandbox.

### 6.3 Snapshot coordinator and turn-boundary snapshots

- Turn-boundary snapshots are unchanged (`internal/orchestrator/remote.go:2311`). Sleep tiers add no snapshot and remove none.
- The coordinator's existing rules decide *when* a suspend may happen: not while `snapshot_pending`, not while degraded, not while an async snapshot holds its keep-awake lease (`internal/orchestrator/snapshot_coord.go:444,1348`). Demotions need no coordinator involvement, since a suspended sandbox cannot mutate.
- After any resume, the coordinator's mutation sequence continues from the recorded value. After an I4 workspace overwrite, the workspace equals `suspended_snapshot_id` by construction, so nothing is marked pending.
- A sandbox in degraded snapshot posture is never suspended at any tier; it stays running until a snapshot verifies, as today.

### 6.4 Retire

Retire destroys persisted state **at every tier**. The contract for `sandbox.destroy` is extended in words, not in shape: destroying a suspended sandbox removes its paused memory, its node-local snapshot files, and its off-node durable disk, including generations left behind by demotions, and answers typed not-found once nothing remains.

- Retire does not resume first. The verified snapshot already exists (I1), and the retire-time snapshot path (`internal/orchestrator/remote.go:2575`) is a no-op for a suspended sandbox.
- A destroy that fails keeps the environment in the existing reap-pending state and is retried; the agent is not reported as cleanly retired until the driver confirms.
- The orphan scan (`internal/orchestrator/orphan_scan.go:121`) includes suspended sandboxes at any tier, using the new `sandbox.list` fields, so driver-side state with no owning agent is reaped rather than billed forever.
- Zone 1's own cleanup is unchanged and still runs: the private bundle store and harness-home snapshots for retired remote workspaces (`internal/orchestrator/remote.go:2919`), and local worktree cleanup (`internal/orchestrator/control.go:775`). The new environment fields are cleared in the same write.

### 6.5 `wt` flows

| Flow | Effect of sleep tiers |
| --- | --- |
| `wt-post-create` (`internal/orchestrator/wt.go:105`, `cmd/yoke/hook.go:34`) | None at spawn. A re-run on an existing sleeping agent may prewarm it (resume, no turn) so the window is live when the user arrives. |
| `wt-pre-remove` (`internal/orchestrator/wt.go:183`, `cmd/yoke/hook.go:36`) | Must not wake anything. Its checks already read Zone 1 only (snapshot state, and a diff against the last promoted snapshot, `internal/orchestrator/wt.go:337-345`), so they are correct at every tier. A clean agent is then retired through 6.4, which destroys all tiers. It stays fail-closed: an agent mid-transition between tiers counts as busy. |
| `promote` (`internal/orchestrator/remote.go:3022`) | Exports from the verified snapshot; needs no resume at any tier. Because suspend is always preceded by a verified post-quiesce snapshot, the promoted content equals the suspended workspace. |
| Window focus / `wt cd` | The trigger that makes sub-second wake visible. Focus sends a prewarm; from `hot` the sandbox is running before the user types. |

### 6.6 Session adoption

`docs/architecture/session-adoption-proposal.md` names disk-level suspend/resume as the dependency for its cloud track and offers the setup script and wake notice as interim mitigations. This proposal is that dependency:

- A driver with **any** tier satisfies "sleep frees compute but not state"; the cloud track's gate can be restated as "driver advertises at least `cold`".
- The two mitigations, which now exist for the rehydrate path, are not retired; I5 narrows the setup script to the paths where the environment really was recreated or repaired, and gives a clean `cold` resume its own short notice.
- The adoption proposal's "reset on wake" wording applies only to drivers with no tier. With a tier, the state is honestly "sleeping".
- Adopted agents commit straight to `Sleeping` with no sandbox; they enter the ladder only after their first turn.

## 7. Stress harness extension (`tools/stress-remote`)

The harness already measures wake latency from the wake request to the ready phase (`tools/stress-remote/harness.go:178,219`). The extension keeps that definition so new numbers are comparable with the section 1 baseline.

**New inputs.**

| Flag | Purpose |
| --- | --- |
| `--sleep-tiers hot,warm,cold,none` | Which sleep tiers to exercise. Each runs as its own pass over every concurrency tier (`--tiers`, `tools/stress-remote/main.go:97`). Tiers the driver does not advertise are reported as skipped, not failed. |
| `--warm-after`, `--cold-after` | Written into the isolated daemon's `[sandbox.sleep]`, next to the existing `--idle-timeout` (`tools/stress-remote/main.go:100`), so an agent settles on the pass's target tier within seconds. |
| `--hot-max-bytes-per-node` | Drives the LRU demotion scenario below. |
| `--node-mem-cmd` | Optional read-only command, in the spirit of `--post-tier-check-cmd` (`tools/stress-remote/main.go:105`), that prints node memory in use as JSON for an external driver. |

**Scenario 2, per sleep tier.** For each cycle: run a turn; wait for the lifecycle event that reports the target sleep tier (the sleeping event gains `sleep_tier` and `filesystem_generation_id`); wake; verify.

| Check | `hot` | `warm` | `cold` | `none` |
| --- | --- | --- | --- | --- |
| Sandbox ID after wake | Same | Same | Same | **Fresh** (today's assertion, `tools/stress-remote/harness.go:975-976`, kept only here) |
| Workspace files and transcript continuity | Yes | Yes | Yes | Yes |
| Marker file outside the workspace (in `HOME`) | Present | Present | Present | Absent |
| Background process started before sleep | Alive, same PID | Alive, same PID | Gone | Gone |
| Setup-script runs (`remote.setup_script` events) | 0 | 0 | 0 | 1 |
| Wake notices delivered | 0 | 0 | 1, "processes stopped" wording | 1, "recreated" wording |
| Returned generation equals recorded | Yes | Yes | Yes | n/a |
| Woke into a standby slot (driver-reported) | n/a | Yes, while the pool has a free slot | n/a | n/a |
| Guest wall clock vs host before ready, after a sleep of at least 60 s (3.1) | Within bound | **Within bound (hard requirement)** | Within bound | Within bound |

**Wake latency per tier.** `recordWake` (`tools/stress-remote/metrics.go:312`) takes the sleep tier, read from the wake event's `resumed_from_tier` (so a sandbox demoted mid-pass is counted where it really woke from). `TierReport.WakeLatency` (`tools/stress-remote/metrics.go:197`) is kept as the all-tiers aggregate and joined by `wake_latency_by_sleep_tier`; the Markdown table (`tools/stress-remote/metrics.go:447`) gets one wake column per sleep tier. Each wake also records phase timestamps (resume RPC returned, identity bound, clock stepped, generation verified, lease acquired, harness ready, first output) for M5, so the three unmeasured steps of the `warm` wake budget (4.5) are measured separately, and first repetitions are reported, not discarded.

**RAM held per hot agent.** Two independent sources, reported side by side:

1. **Driver-reported:** `held_memory_bytes` from each suspend response and from `sandbox.status`, summed per `placement_key`.
2. **Observed:** for the fake driver, PSS of each paused sandbox's process tree, extending the existing `/proc` sampler (`tools/stress-remote/proc_linux.go:14`); for an external driver, the `--node-mem-cmd` delta between "all N agents running idle" and "all N agents hot".

The report gives p50 / p95 / max bytes per hot agent, the per-node total against the cap, and the slope of total held RAM against N across the concurrency tiers. A gap of more than a stated tolerance between the two sources fails the pass, since the cap in 4.3 is only as good as the driver's reporting.

**New scenarios.**

| Scenario | What it does | Pass condition |
| --- | --- | --- |
| Ladder descent | Leave N agents idle past `T1 + T2 + T3`; sample tier and `held_*` at each step; wake one third from each tier | Tiers are entered in order; held RAM drops to zero at `warm`; node disk drops to zero at `cold`; suspend and demotion latencies recorded (M3) |
| Hot cap and LRU | Set the cap to hold k < N agents; idle all N in a known order | Exactly the k most recently active stay `hot`; the rest are `warm`; no wake fails |
| Fault injection | The fake driver, which today only flips a state field (`pkg/sandboxdriver/fakedriver/driver.go:943`), gains flags to return `STATE_LOST`, `STATE_CORRUPT`, `STATE_UNCLEAN` (with and without a successful repair), a stale generation, and a second resume of a consumed `warm` generation | Every case ends in a completed turn with correct workspace content; rehydrate and repair cases show exactly one setup-script run and one wake notice with the matching wording; `STATE_UNCLEAN` is never repaired without the opt-in retry; a post-snapshot write planted before the fault is gone after an I4 recovery |
| Credential expiry across sleep | Issue a short credential lease, suspend past its expiry, wake | The first post-wake request with the old grant is denied; the agent obtains a fresh grant or blocks on auth; no lease row shows an expiry later than the original |
| `warm` clock resync | Suspend `warm`, sleep 60 s, resume; read guest `CLOCK_REALTIME` against host time at the first exec after ready | Skew within the stated bound (for example 50 ms) on every wake; a driver that fails is not run as `warm` |
| Standby-pool exhaustion | Set the driver's `slots_per_node` to k; wake m > k `warm` agents on one `placement_key` together | The first k wakes land within the `warm` sub-second target; the rest are admitted as cold boots and complete after replenishment; no wake fails; `standby_slots_free` returns to k within one replenishment time (M7) |
| Retire at every tier | Retire agents while `hot`, `warm`, and `cold` | `sandbox.list` shows nothing for them; held RAM and disk return to baseline; no Zone 1 private store data remains |

All of it runs against the fake driver without any external dependency, and unchanged against any external driver that advertises tiers. The baseline numbers in section 1 are reproduced by the `none` pass and published in the same report as the per-tier numbers. Against a real driver the `hot` and `warm` passes are also the first measurement of the in-launcher jailed path: their results are reported next to the Phase 1 raw-VMM numbers in 4.5, and the gap between the two is the launcher and jail overhead.

## 8. Decisions and open questions

| ID | Decision | Status | Alternatives rejected |
| --- | --- | --- | --- |
| DS.1 | Tiers are additive optional fields on `yoke.sandbox.driver/v1`; no protocol version bump | proposed | A v2 protocol (forces every driver to move for an optional feature) |
| DS.2 | `yoke` chooses the tier; the driver never substitutes one on suspend, and may only demote on its own, announced | proposed | Driver-chosen tiers (policy and cost become invisible to the control plane) |
| DS.3 | Zone 1's verified snapshot stays the workspace source of truth; a tier is an environment cache | proposed | Trusting driver disk state as the workspace (moves verification into an untrusted boundary) |
| DS.4 | Resume is gated on a `filesystem_generation_id` match checked in Zone 1; any mismatch is `STATE_LOST` | proposed | Trusting `state: running` alone (cannot see rollback or double restore); full content verification on the wake path (too slow for sub-second) |
| DS.5 | `STATE_UNCLEAN` is never repaired silently; repair is one explicit opt-in retry, followed by a workspace overwrite from the verified snapshot | proposed | Auto-`fsck` in the driver (hides corruption); always rehydrating (throws away a recoverable environment) |
| DS.6 | The setup script is skipped on every clean resume and kept on rehydrate and unclean recovery. The wake notice is silent on clean `hot` / `warm`, a short "processes stopped" notice on clean `cold`, and the full notice on rehydrate and unclean recovery | proposed | Running both on every wake (re-runs installs and trains users to ignore the notice); no notice on `cold` (the conversation still believes its services are running) |
| DS.7 | Sleep tier is an environment property; `Sleeping` = on-node (`hot`, `warm`), `Hibernated` = off-node (`cold` or destroyed) | proposed | Three new agent states (multiplies every state-machine guard for no new behaviour) |
| DS.8 | Hot cap is per opaque `placement_key`, in bytes, enforced by LRU demotion in `yoke`, with the driver able to refuse | proposed | A global cap (ignores that RAM is per node); driver-only eviction (no LRU knowledge of agent activity) |
| DS.9 | Credential and session leases expire on wall-clock time across a suspend; nothing renews for a suspended sandbox; guest clock correctness on resume is mandatory for `hot` and `warm` (for `hot`, measured as provided by kvmclock; for `warm`, an explicit in-guest step, DS.14) | proposed | Freezing lease clocks during sleep (turns a pause into a credential extension) |
| DS.10 | Retire, and every fallback, destroys driver state at all tiers; the orphan scan covers suspended sandboxes | proposed | Leaving cold disks for manual cleanup |
| DS.11 | No default is set without a measurement; the feature ships disabled (`tiers = []`) | proposed | Designed defaults |
| DS.12 | A sub-second `warm` wake requires a driver-owned, fixed-size, per-node pool of standby VMM slots; a `warm` wake without a free slot is admitted and reported as a cold boot | proposed (Phase 1: restore about 4.5 ms warm cache, 0.2-0.3 s cold cache at 8 GiB; plain pod create to Ready 3.3-4.3 s) | Starting a pod per wake (3.3-4.3 s, misses the target); one standby per sleeping agent (standing cost grows with sleeping agents, so `warm` stops freeing the node) |
| DS.13 | Host swap and KSM are parked, not part of any tier | proposed (Phase 1: node kubelet runs with `failSwapOn=true`; target node kernel has no `/sys/kernel/mm/ksm`) | Swap-backed `hot` (needs a cluster-wide node configuration change outside any driver's control); KSM-backed `hot` (no kernel support on the target node) |
| DS.14 | Guest `CLOCK_REALTIME` resync (`clock_resync`) is a **hard requirement of the `warm` resume path**: the driver steps the guest clock in the guest and verifies it before reporting ready. Test criterion: sleep 60 s across a `warm` suspend and resume; the guest wall clock must match host time within a tight stated bound (for example 50 ms) before ready | proposed (Phase 1: restore left the clock at -68 s with `copyonwrite` and -145 s with `copy` after 60 s, still wrong after wake) | Relying on the VMM's restore-time clock handling (measured not to fix it); letting in-guest time sync converge after ready (expiry checks in 6.2 run wrong in the meantime) |
| DS.15 | `copyonwrite` is the only `warm` restore mode | proposed (Phase 1: 0.2-0.3 s to running at 8 GiB cold cache, unprivileged, zero `userfaultfd`) | Eager `copy` (15.5-16.4 s for 2 GiB from a cold cache; 219 ms per GiB only with a warm cache) |

| ID | Open question | Blocking? | Leaning |
| --- | --- | --- | --- |
| QS.1 | Sub-second from `hot` needs the harness process to survive the suspend, but today's quiesce stops it so the post-quiesce snapshot is exact. How is "alive but provably not writing" achieved? | **VMM side answered (Phase 1); `yoke` side still yes** | **Measured, 3 of 3 runs:** a paused VM issued 0 write bytes and 0 write syscalls from the VMM, the disk image was unchanged, and no pre-pause sync was needed. The pause is therefore the freeze for `hot`, and a `warm` snapshot is taken from that same paused state. Still open: take the verified Zone 1 snapshot at an idle turn boundary and pause with nothing able to write in between (a driver-side freeze of the workload processes, or a check that the mutation sequence did not move across the pause), and confirm write silence again on the in-launcher jailed path. |
| QS.2 | Is `warm` worth building, or do `hot` + `cold` cover the idle-gap distribution? | no | Phase 1 points to yes: `warm` frees all guest RAM and wakes in 0.2-0.3 s even for an 8 GiB guest from a cold page cache with a standby slot, while `hot` holds its full running RSS. Confirm with full working-set fault-in, the wake budget steps, M4, M6, and M7 before committing. |
| QS.3 | Should `Hibernated` land as a real agent state together with `cold`, or should `cold` ship first under `Sleeping`? | no | Ship `hot` under `Sleeping` first (largest win, no new state); add `Hibernated` with `cold`. |
| QS.4 | Can a driver demote `warm` to `cold` without resuming, given `cold` needs a cleanly sealed filesystem? | no | Require flush-and-freeze before sealing any generation (3.1) so the disk under a memory snapshot is already consistent; drivers that cannot do it advertise `demote_without_resume: false`. |
| QS.5 | What does `yoke` do when a driver restart loses the handshake advert while agents are suspended? | no | Keep the recorded tier and generation, re-handshake, and resume normally; if the tier is no longer advertised, I3. |
| QS.6 | Should the wake queue treat a `hot` resume as cheaper than a cold boot for admission (`internal/orchestrator/wakequeue.go:146`)? | no | Yes: charge `hot` and `warm` resumes against the active cap only, not the cold-boot bucket; confirm with M1 at N = 25. |
| QS.7 | Tolerance between driver-reported and observed held RAM before a pass fails (section 7) | no | Set from the first M2 run; start strict and loosen only with evidence. |
| QS.8 | Do in-guest long-lived connections (model gateway, language servers) recover after a long `hot` pause? | no | Suspend only at an idle turn boundary, so no request is in flight; verify reconnection in the scenario 2 `hot` pass with a pause longer than typical idle timeouts. |
| QS.9 | How large should the standby-slot pool be per node, and should the driver resize it from observed wake rates? | no | Start from the Little's-law rule in 4.6 with a fixed size per node; consider adaptive sizing only after M7 gives the per-slot idle cost. |
| QS.10 | Does a `warm` restore keep the guest clock correct without an explicit step? | **answered (Phase 1): no** | -68 s (`copyonwrite`) and -145 s (`copy`) after a 60 s sleep, still wrong after wake. Resolved by DS.14: a hard in-guest clock step with the 60 s test criterion. |
| QS.11 | What is `warm` wake latency from a cold host page cache, and for 8 GiB guests? | **answered (Phase 1)** | 8 GiB, cold cache: restore call 69-108 ms, guest running in 0.2-0.3 s (one first-repetition outlier at about 913 ms), wake RSS about 31-33 MiB. Inside the target with a standby slot. |
| QS.12 | How long is full working-set fault-in after a cold lazy wake, and do identity rebind, the clock step, and admission verification fit in the remaining about 0.7 s? What causes the first-repetition outlier? | **yes, for the `warm` p95** | Open. Measure each step through the real launcher (section 7 phase timestamps). If fault-in misses the target, keep recently suspended snapshot files resident or prefetch the hot set at wake. |
| QS.13 | What do the real launcher, the in-launcher `hot` path, and syscall attribution of `copyonwrite` add? | **yes, before anything counts as merge evidence** | Open. Run M1 and M5 against a real driver and report next to 4.5; the gap is the launcher and jail overhead. |
