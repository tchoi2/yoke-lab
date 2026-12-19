# ARP sleep tiers: provider requirements

**Status: requirements list. Nothing here is implemented.** The ARP driver
advertises `suspend_resume: false` today (see `../README.md`), so every idle
remote agent on ARP is snapshotted, destroyed, and rehydrated on wake.

This page is the provider-facing ask list for the sleep tiers design in
[`docs/architecture/sleep-tiers-proposal.md`](../../../docs/architecture/sleep-tiers-proposal.md)
(the "proposal" below, cited by section number). The proposal is the design and
defines `yoke`'s side; this page says what ARP (the control plane, the
sandbox launcher, and the node agent) must deliver for `yoke` to turn each tier
on, and how each item is tested.

Every item has three parts:

- **User outcome:** what the user or agent experiences when the item is met.
- **Provider requirement:** the exact behavior required from ARP.
- **Acceptance criterion:** an objective pass/fail test with a numeric threshold.
  Unless an item says otherwise, every criterion runs **through the real
  launcher and jail** (seccomp, Landlock, launcher pod, egress gateway), not on
  a raw VMM. Raw-VMM numbers (proposal 4.5) are supporting evidence only.

Priorities:

| Priority | Theme | Gate |
| --- | --- | --- |
| **P0** | Warm at all: correctness and durability | `yoke` enables no tier on ARP until every P0 item for that tier passes |
| **P1** | Sub-second and invisible: latency and seamless UX | `yoke` presents `warm` as sub-second only when P1 passes |
| **P2** | Cheap idle and observability | Improves cost and policy; no tier is blocked on P2 |

Tier names follow the proposal (section 1): **`hot`** = paused in place, RAM
held; **`warm`** = memory snapshot (`copyonwrite` restore) plus disk on
node-local storage; **`cold`** = durable disk only, off-node.

A P0 item gates only the tiers it names. The items ship in three deliveries
(see [Delivery sequencing](#delivery-sequencing)): `hot` and `cold` first,
then `warm` through a new pod, then sub-second `warm` through standby slots.

## P0 -- Warm at all (correctness and durability)

### P0.1a `suspend(hot)` and `resume` in the real launcher

- **User outcome:** a recently idle agent wakes with its processes, shells,
  installed packages, and `HOME` exactly as it left them, instead of a
  recreated environment and a "recreated" wake notice.
- **Provider requirement:**
  - `sandbox.suspend` accepts `tier: "hot"`: pause the VM in place (vCPUs
    stopped, RAM and disk kept). `sandbox.resume` unpauses it.
  - Both run inside the production launcher, under the production syscall
    allowlist and filesystem sandbox. Pause and resume need VMM calls the
    current post-boot allowlist does not grant; that change gets its own
    security review (proposal 4.5.2).
  - A tier the driver cannot serve is refused with `-32002`; the driver never
    substitutes another tier (proposal 3.1).
  - P0.1a does not depend on P0.1b: a driver may advertise `hot` (with `cold`,
    P0.3) before any `warm` work lands.
- **Acceptance criterion:** 100 consecutive `hot` suspend/resume cycles on
  one sandbox: **0 failures**; same `sandbox_id` after every wake; a
  background process started before the first suspend is alive with the
  **same PID** after the last wake; a marker file in `HOME` is present.

### P0.1b `suspend(warm)` and `resume` in the real launcher

- **User outcome:** an agent idle for longer than the `hot` window still wakes
  with its processes, shells, installed packages, and `HOME` exactly as it
  left them.
- **Provider requirement:**
  - `sandbox.suspend` accepts `tier: "warm"`: pause the VM, write a
    `copyonwrite`-restorable memory snapshot plus the disk state to node-local
    storage, and release the VMM process. `sandbox.resume` restores it.
  - Runs inside the production launcher, under the production syscall
    allowlist and filesystem sandbox. Snapshot and restore need VMM calls the
    current post-boot allowlist does not grant; that change and the
    snapshot-directory access rules get their own security review
    (proposal 4.5.2), separate from the P0.1a review.
  - Disk consistency: after `vm.pause` the vCPUs are stopped and no guest
    write is in flight, so the driver makes the disk image and memory image
    consistent with a **host `fsync`** of both files after the pause (P0.2).
    An in-guest filesystem freeze (`FIFREEZE`) is **not** required; a driver
    may add one, but it counts against suspend latency.
  - A tier the driver cannot serve is refused with `-32002`; the driver never
    substitutes another tier (proposal 3.1).
  - A `warm` generation is restored at most once (P0.8).
  - After a `copyonwrite` restore the snapshot file stays mapped privately as
    guest memory for the life of the running VM, so its node-local disk is
    still held while the sandbox runs; the driver reports it in
    `held_disk_bytes` (P2.1) until the VM stops or suspends again.
- **Acceptance criterion:** 100 consecutive `warm` suspend/resume cycles on
  one sandbox with a **1-2 GiB** guest (the same code path as 8 GiB, without
  hours of snapshot writes per run): **0 failures**; same `sandbox_id` after
  every wake; a background process started before the first suspend is alive
  with the **same PID** after the last wake; a marker file in `HOME` is
  present, and a file written and closed by the guest just before each
  suspend reads back with the same SHA-256 after each wake.

### P0.2 Durable sleep: acknowledge `warm` only after fsync

- **User outcome:** a node or process crash while an agent sleeps never wakes
  the agent into a half-written or mixed state. The worst case is a wake from
  the last good state with a visible notice.
- **Provider requirement:**
  - The `sandbox.suspend` response for `warm` (and any demotion to `warm` or
    `cold`) is sent **only after** the memory snapshot and the disk state are
    fsynced to the storage the tier claims, and the generation's metadata is
    written after them. The metadata is a **signed manifest** naming the
    generation and the integrity root of every artifact in it.
  - A suspend that fails or is interrupted mints no generation: the previous
    generation (if any) stays the one a resume restores, and the partial
    artifacts are never restored.
  - Integrity is checked **without hashing the whole image up front**: a
    full SHA-256 of an 8 GiB memory file before restore reads every byte
    (about 1.5-4 s) and breaks the sub-second `copyonwrite` wake (P1.3).
    Instead:
    - Before restore, the driver verifies the manifest signature and the
      manifest's generation against the expected one. This is constant cost,
      independent of guest size.
    - Memory and disk pages are verified **as they are read**, by fs-verity
      on the snapshot files or by per-block authenticated encryption (AEAD)
      bound to the generation. A page that fails verification is never handed
      to the guest.
  - A crash at any point leads to exactly one of: a clean resume of the last
    acknowledged generation, `STATE_LOST`, `STATE_CORRUPT`, or
    `STATE_UNCLEAN` (P0.7). Never a resume of a partial image.
  - `warm` lives on node-local, ephemeral storage and **does not survive node
    loss or node power-off**. It survives a crash of the VMM, the launcher,
    or the node agent, and a node reboot that keeps node-local storage. On
    node loss a `warm` resume returns `STATE_LOST`, or the sandbox was
    already demoted to an announced `cold` generation (P2.2). Durability
    across node power-off is a `cold` property, tested in P0.3.
  - The fsync before the acknowledgement is not free: at about 140 MiB/s an
    8 GiB snapshot takes about 59 s. That cost is surfaced as the `warm`
    tier's `suspend_p50_ms` (P2.4), never hidden by acknowledging early.
- **Acceptance criterion:** on a **1-2 GiB** guest, a fault-injection soak of
  **200** `warm` suspends with the VMM, the launcher, or the node agent
  killed (`SIGKILL`) at a random point during the suspend, plus **5-10**
  abrupt VM crashes while a `warm` snapshot is being written: **0** resumes
  report `running` with a filesystem or memory image other than the last
  acknowledged generation; **100%** of outcomes are a clean resume of that
  generation or a typed `STATE_*` error. After a forced node loss, **100%**
  of `warm` resumes on that node return `STATE_LOST` or resume the announced
  `cold` generation. The P0.7 corruption cases prove that verification fails
  loud.

### P0.3 Persistent workspace disk that survives node loss (`cold` durability)

- **User outcome:** an agent that has slept for hours or days wakes with its
  full filesystem (workspace, installed software, `HOME`), even after the node
  it ran on is gone.
- **Provider requirement:**
  - `cold` keeps the sandbox's full writable filesystem on durable storage
    off the node, sealed after a clean guest filesystem shutdown.
  - A `cold` resume boots that disk on **any** eligible node; it does not need
    the original node.
  - Retire (`sandbox.destroy`) removes the durable disk and every older
    generation left by demotion, serializes behind any in-flight demotion so
    teardown never races a demotion commit or leaks lower-tier artifacts, and
    returns typed not-found once nothing remains (proposal 6.4).
- **Acceptance criterion:** suspend **10** sandboxes to `cold`, permanently
  remove their node, resume all 10: **10 of 10** resume on another node;
  SHA-256 of every file in the workspace and of a 1 GiB marker file in `HOME`
  match pre-suspend values; `sandbox.destroy` followed by `sandbox.list` shows
  **0** remaining artifacts for them, and the durable store holds **0 bytes**
  for those sandboxes within 10 minutes. Separately, **5-10** abrupt node
  power-offs, each at a random point during a `cold` seal or immediately
  after its acknowledgement: every acknowledged `cold` suspend resumes on
  another node with matching SHA-256 (**5-10 of 5-10**), and every
  unacknowledged one resumes the previous generation or returns a typed
  `STATE_*` error (**0** partial images).

### P0.4 Mandatory guest `CLOCK_REALTIME` step on `warm` resume

- **User outcome:** after a wake, in-guest expiry checks, TLS validation,
  `make`, and timestamps behave as if the guest had kept real time.
- **Provider requirement:**
  - Every `warm` resume steps the guest `CLOCK_REALTIME` to host real time
    **inside the guest** and verifies it **before** reporting `running`. If the
    check fails, the driver does not report `running`.
  - Tenant processes do not hold `CAP_SYS_TIME`, so the step is done by a
    **provider-owned privileged guest component** (an init or agent with
    `CAP_SYS_TIME`, or a `ptp_kvm` clock source plus step) that ships in a
    pinned, security-reviewed guest image.
  - Raw-VMM restore was measured to leave the clock at -68 s (`copyonwrite`)
    after a 60 s sleep and **stay wrong** (proposal 3.1, 4.5), so relying on
    the VMM's restore-time clock handling or on in-guest time sync converging
    after ready does not meet this item.
  - `hot` pause/resume needs no step (kvmclock keeps it; measured at most
    0.65 ms skew across a 60 s pause), but must still meet the bound below.
- **Acceptance criterion:** suspend `warm`, sleep **60 s**, resume; at the
  first exec after ready, `|guest CLOCK_REALTIME - host CLOCK_REALTIME| <=
  50 ms`, where the host clock is the node's own NTP-synchronized
  `CLOCK_REALTIME` (not a remote client's clock), on
  **100 of 100** wakes. Same test for `hot`: `<= 50 ms` on 100 of 100. A
  driver that fails either must not advertise that tier or `clock_resync`.

### P0.5 Per-wake identity rebind and reseed

- **User outcome:** a woken agent never reuses kernel randomness, network
  identity, or credentials from before its sleep.
- **Provider requirement:**
  - **On every `warm` wake** (and every restore of any memory image):
    - Reseed the guest **kernel CRNG** (`getrandom()`) from host entropy, by
      exposing a VM generation identifier (`vmgenid`) that changes on every
      restore, so the guest kernel reseeds before it serves randomness.
    - Rebind network state: a fresh network namespace and tap, and no
      conntrack entry carried from the snapshot. The guest MAC and its
      link-local address on its private point-to-point tap are constant by
      design (there is no DHCP), so they are not identity and do not change.
    - Bind sandbox and gateway identity at wake time; never carry it in a
      standby slot or a snapshot (proposal 4.5.2, 4.6).
    - Invalidate in-sandbox agent tokens and credentials minted before the
      suspend; the gateway issues new ones bound to the new identity.
    - Regenerate `/etc/machine-id` where applicable: whenever an image comes
      up as a new sandbox identity. A wake of the same sandbox keeps it.
    - Step the wall clock (P0.4).
  - **Scope limit:** `vmgenid` reseeds the guest kernel CRNG. It does not
    reach random state already copied into the heap of an arbitrary
    user-space process (for example, a TLS library DRBG seeded before the
    suspend), and the provider cannot reseed that state. For a `warm` wake
    this is safe because a generation is restored at most once (P0.8), so no
    other live copy shares that heap. Full user-space DRBG cleanliness is a
    requirement of clones only and is met by capturing clone images before
    any workload starts (P2.5).
  - The list above is the complete per-wake reseed list the driver attests to.
    Any other identity-bearing state the provider discovers is added to it.
- **Acceptance criterion:** across **50** `warm` wakes: the first 32 bytes
  from `getrandom()` read after the wake differ from those read in a sibling
  restore of the same image (test-only harness that bypasses the P0.8 fence):
  **0 duplicates**; the VM generation identifier changes on **50 of 50**; a
  pre-suspend agent token is rejected by the gateway on **50 of 50**; the
  sandbox gets a new network namespace and tap and holds **0** conntrack
  entries from before the suspend on **50 of 50**; the gateway accepts only
  the identity bound at wake on **50 of 50**.

### P0.6 Egress policy and dynamic credentials re-bound on wake

- **User outcome:** a woken agent has exactly the egress it had before sleep,
  and a sleep never lets a credential outlive its expiry.
- **Provider requirement:**
  - While a sandbox is suspended at any tier, the gateway stops honouring its
    identity. Suspending and re-binding that identity touches the
    workload-identity mechanism that egress is bound to, and is reviewed with
    it.
  - On resume, the driver re-attaches the sandbox's OutboundPolicies and
    re-verifies them by control-plane readback before reporting `running`,
    with the same fail-closed rules as create (`../README.md`, Fail-Closed
    Rules).
  - Dynamic credential leases expire on absolute wall-clock time. Time spent
    suspended counts in full. The driver never renews, refreshes, or re-issues
    a lease on behalf of a suspended sandbox, and never resurrects an expired
    one on resume; a fresh lease goes through the normal policy check with a
    new ID (proposal 6.2).
- **Acceptance criterion:** issue a credential lease with a **120 s** TTL,
  suspend `hot` and `warm` for **180 s**, wake: the first request with the old
  grant is denied on **20 of 20** wakes per tier; **0** lease records show an
  expiry later than originally issued; policy readback after resume matches
  the profile on **100%** of wakes, and a deliberately detached policy makes
  the resume fail closed (**10 of 10**).

### P0.7 Explicit errors when persisted state is lost, corrupt, or unclean

- **User outcome:** when sleep state cannot be used, the agent still wakes,
  through today's rehydrate path, with a visible wake notice that says why.
  It never wakes silently into an empty sandbox.
- **Provider requirement:**
  - Return `STATE_LOST` (`-32009`) when the generation no longer exists (node
    gone, snapshot consumed or evicted, or not the expected generation).
  - Return `STATE_CORRUPT` (`-32010`) when state exists but fails integrity
    checks; never repair or resume it.
  - Return `STATE_UNCLEAN` (`-32011`) when the filesystem was not cleanly
    sealed, and change nothing unless the request sets
    `allow_fsck_recovery: true`. With it, repair and return
    `recovered_from_unclean_shutdown: true` with a **new**
    `filesystem_generation_id` and `resumed_from_tier: "cold"`, or fail with
    `STATE_CORRUPT`.
  - Each error carries `data: { tier, filesystem_generation_id, detail }`.
  - **Never** return `running` from a freshly created or empty sandbox in place
    of persisted state.
  - `yoke` side (for reference, proposal 5 I3/I4): on any of these, `yoke`
    destroys the remains, rehydrates from the last verified snapshot, and
    delivers the wake notice.
  - With read-time verification (P0.2), corruption in a memory page that the
    guest first touches after `running` is still fail-loud: the driver stops
    the VM before the page reaches the guest, emits a `sandbox.state`
    notification, and reports `STATE_CORRUPT` on the next `sandbox.status`
    or `sandbox.resume`. It never keeps the guest running on a page that
    failed verification.
- **Acceptance criterion:** inject each fault **20** times: deleted snapshot;
  a flipped byte in the generation manifest or metadata; a flipped byte in a
  memory page of the guest's working set (a page the guest reads during or
  right after wake); node power-off while `hot`; stale expected generation.
  **100%** return the matching typed error with populated `data`
  (`STATE_CORRUPT` for both flipped-byte cases); **0** return `running` for
  the manifest case, and **0** guests keep running after the corrupt
  working-set page is read; `STATE_UNCLEAN` without the opt-in modifies
  **0 bytes** on disk; every case ends in a completed `yoke` turn with correct
  workspace content and exactly **1** wake notice.

### P0.8 Single-use `warm` restore (at most once, generation-fenced)

- **User outcome:** a sleeping agent can never wake twice. There is never a
  second live copy of an agent running from the same memory image, sharing
  its heap secrets, in-flight work, and randomness.
- **Provider requirement:**
  - Every `warm` memory snapshot is restored **at most once**. The restore
    atomically consumes the generation (a fenced, single-use record on the
    node and in the control plane) before the restored VM runs any guest
    instruction. Consumption is enforced by that generation record, not by
    deleting the snapshot file (a `copyonwrite` restore keeps the file mapped
    as guest memory for the life of the VM).
  - Any later resume of a consumed generation, whether a retry, a
    concurrent duplicate request, a replay after a control-plane failover,
    or a request with a stale `expected_filesystem_generation_id`, fails
    closed with `STATE_LOST` (`-32009`, `detail` naming the consumed
    generation). It never boots a VM from that snapshot.
  - A restore that fails after consuming the generation does not un-consume
    it: the next resume returns `STATE_LOST` and `yoke` rehydrates (P0.7).
  - Only a clone (P2.5), never a resume, may restore one image more than
    once.
- **Acceptance criterion:** for **20** `warm` generations, after a successful
  resume issue a second `sandbox.resume` of the same generation: **20 of 20**
  fail with `STATE_LOST`; and for **20** more, send **2** resumes of the same
  generation concurrently: exactly **1** returns `running` and the other
  returns `STATE_LOST` in **20 of 20**. In all **40** cases the node shows
  **0** additional VMM processes and **0** additional guests booted from that
  snapshot (driver-reported and confirmed from the node process table).

## P1 -- Sub-second and invisible (latency and seamless UX)

### P1.1 Standby VMM slot pool

- **User outcome:** a `warm` wake does not pay a pod start.
- **Provider requirement:** keep a fixed number of pre-started standby slots
  per node (a launcher pod with a VMM process started, API socket open, no
  guest, no identity). A `warm` wake restores into a free slot; the consumed
  slot is replaced in the background; a slot is used once and torn down, never
  returned (proposal 4.6). A plain pod create to Ready took 3.3-4.3 s in
  Phase 1, which alone misses the target.
  Anonymous standby slots conflict with how a launcher pod is bound today:
  placement, network policy, tunnel ports, the pod's identity and lifecycle
  record, and exclusive-pool membership are all bound at pod creation. Slots
  need a wake-time identity binding design first, which is why this item
  starts Delivery 3 with a design, not code.
- **Acceptance criterion:** with `slots_per_node = k`, wake **k** `warm`
  agents on one node together: **k of k** wake with no pod create on the wake
  path (driver-reported); `standby_slots_free` regains a single consumed slot
  within **5 s p95**, and returns to k after all k are consumed together
  within **10 s p95**; per-slot idle RSS is reported and is **< 5%** of one 8 GiB
  `hot` sandbox's RSS.

### P1.2 Snapshot-node-affinity scheduling

- **User outcome:** a `warm` wake is fast because it lands where its snapshot is.
- **Provider requirement:** a `warm` resume is scheduled on the node holding
  the snapshot and draws only from that node's slot pool. The driver places
  new `warm` snapshots only on nodes with a non-zero pool and spreads slots in
  proportion to where `warm` snapshots are. If the node is gone, the resume
  returns `STATE_LOST` (or demotes to `cold`, announced, P2.2); it never
  copies a memory snapshot across nodes on the wake path. A node drain
  destroys the node-local `warm` snapshots on it, so before the drain grace
  period ends each `warm` sandbox there is demoted to `cold` with its disk
  uploaded (P2.2); at about 140 MiB/s that upload takes minutes for an
  8 GiB guest, and the drain grace period must allow for it.
- **Acceptance criterion:** over **500** `warm` wakes across at least 3
  nodes, **100%** restore on the snapshot's node; **0** cross-node memory
  snapshot copies on the wake path.

### P1.3 Measured end-to-end `warm` wake SLO

- **User outcome:** focusing a sleeping agent feels instant.
- **Provider requirement:** a `warm` wake, from the `sandbox.resume` request
  to the `running` response, counts **every** step: slot take, `copyonwrite`
  restore, manifest verification (P0.2), the P0.8 single-use fence, network
  rebind, identity rebind, clock step and verification (P0.4), and admission
  verification (generation check, credential and policy
  re-bind, P0.6). None may be deferred past `running`.
- **Acceptance criterion:** **8 GiB** guest, **cold host page cache** (caches
  dropped before each wake), free standby slot, real launcher: **p50 < 1 s**
  and **p99 < 2 s** over at least **500** wakes, with first repetitions
  included, not discarded. The driver reports per-step timestamps so the
  three steps unmeasured in Phase 1 (identity rebind, clock step, admission
  verification) are each visible.

### P1.4 `hot` wake: node-local under 10 ms, in-cluster under 150 ms

- **User outcome:** a recently idle agent is back before the user notices a
  pause.
- **Provider requirement:** a `hot` resume through the real launcher unpauses
  in place, with gateway identity and policy re-bind (P0.6), with no restore.
  The budget has two parts, because the control-plane path cannot fit in
  10 ms:
  - **Node-local unpause:** from the node receiving the resume to the guest
    running (VMM `vm.resume` plus guest ready).
  - **In-cluster end-to-end:** from `sandbox.resume` arriving at the control
    plane to the `running` response leaving it, including the control-plane
    REST call, database update, authorization, OutboundPolicy readback, and
    gateway rebind. Client WAN round-trip time is excluded.
  - The post-boot control channel this needs (control plane to node to
    launcher to VMM, for pause, resume, and snapshot) is new attack surface.
    It is under security review together with the syscall allowlist change
    (P0.1a, P0.1b).
- **Acceptance criterion:** over at least **500** wakes through the real
  launcher: node-local unpause **p50 < 10 ms** (Phase 1 raw VMM: about
  1.1 ms), and in-cluster end-to-end **p50 < 150 ms**, measured from a client
  inside the cluster. The driver reports both durations per wake.

### P1.5 Network ready on wake; long-lived connections reset with a clear signal

- **User outcome:** the first command after a wake can use the network, and a
  connection that cannot survive the sleep fails fast instead of hanging.
- **Provider requirement:**
  - Egress through the gateway works at the moment `running` is reported.
  - A TCP connection open across a sleep either keeps working (`hot` within
    the peer's timeout) or is reset with a clean RST or EOF on first use. A
    silent half-open connection is not acceptable: on `warm` resume the driver
    resets connections whose network identity changed.
- **Acceptance criterion:** first outbound HTTPS request through the gateway,
  to an **in-cluster HTTPS target** (so public internet latency is not
  measured), succeeds within **100 ms** of `running` on **99%** of 500 wakes per tier; for
  **100** TCP connections held open across a **10 minute** `warm` sleep,
  **100%** either succeed or fail with RST/EOF within **2 s** of first use;
  **0** hang longer than 2 s.

## P2 -- Cheap idle and observability

### P2.1 Report actual tier, held cost, generation, and placement

- **User outcome:** `yoke` shows the real sleep state and keeps per-node RAM
  within budget without guessing.
- **Provider requirement:** every suspend response, `sandbox.status`, and
  `sandbox.list` entry for a suspended sandbox reports the tier actually used,
  `held_memory_bytes`, `held_disk_bytes`, `filesystem_generation_id`, and an
  opaque `placement_key` that is **equal if and only if** two sandboxes share
  a RAM budget (proposal 3.1, 4.3). Every resume response reports the tier
  actually restored from as `resumed_from_tier`. A sandbox resumed from
  `warm` still holds its snapshot file while it runs (P0.1b), so
  `held_disk_bytes` is reported, and non-zero, for it in `sandbox.status`
  and `sandbox.list` while it is `running`.
  `placement_key` never contains a node name or other infrastructure detail.
- **Acceptance criterion:** across **50** suspended sandboxes on at least 3
  nodes, reported `held_memory_bytes` summed per `placement_key` is within
  **10%** of the summed cgroup `memory.current` of those sandboxes on that
  node, net of a baseline taken before they were created (not node-wide free
  memory); `placement_key` equality matches
  node co-location for **100%** of pairs; the reported tier equals the tier
  actually in effect for **100%** of samples.

### P2.2 Provider-initiated demotion with a notification

- **User outcome:** under node pressure, sleeping agents slow down rather than
  lose state, and `yoke` knows exactly what happened.
- **Provider requirement:** the driver may demote down only (`hot` to `warm`
  to `cold`), for memory pressure or node drain. Each demotion mints a new
  generation and emits a `sandbox.state` notification carrying the new
  `tier`, the new `filesystem_generation_id`, and an explicit `reason`
  (`memory_pressure` or `node_drain`). Never promote, never drop state on its
  own (proposal 3.4). A demotion commits only once the lower tier's data is
  durable (for `node_drain`, the `cold` upload inside the drain grace period,
  P1.2); the notification follows that commit. For `yoke`-initiated demotions
  (advertising both `demote_without_resume: true` and `demotion_fence: true`),
  `sandbox.suspend` accepts `expected_filesystem_generation_id` and must refuse
  with `STATE_LOST` (`-32009`, with populated `data`) unless the sandbox is
  currently `suspended` at that exact generation; in particular, a late
  demotion arriving after a wake resumed the sandbox must never suspend the
  running sandbox. Drivers must also serialize `sandbox.destroy` behind any
  in-flight demotion so teardown never races a demotion commit or leaves
  lower-tier artifacts behind.
- **Acceptance criterion:** forced memory pressure and a node drain each
  demote **20** sandboxes: **20 of 20** notifications arrive within **1 s** of
  the demotion commit (the 1 s covers notification delivery only, not data
  movement) with all three fields; each later resume returns the
  announced generation; **0** silent demotions (tier changed without a
  notification).

### P2.3 Balloon `free_page_reporting` for `hot`

- **User outcome:** more agents can stay `hot` per node.
- **Provider requirement:** enable virtio-balloon free page reporting so a
  `hot` sandbox's held memory tracks guest-used memory, not peak memory, and
  report the reduced value in `held_memory_bytes`. Phase 1 measured that
  pausing alone frees zero RAM; balloon reporting itself is not yet measured.
  Kernel same-page merging (KSM) is not an alternative: it is absent from the
  node kernel today, and merging pages across tenants is not allowed under
  any configuration.
- **Acceptance criterion:** a guest that touched 6 GiB then freed 4 GiB, then
  paused `hot`: held RSS is **<= guest-used memory + 15%** within **60 s**,
  and `held_memory_bytes` matches observed RSS within **10%**.

### P2.4 Expected wake latency per tier in `driver.handshake`

- **User outcome:** `yoke` can say "wakes in about 0.3 s" and pick sensible
  defaults.
- **Provider requirement:** advertise `capabilities.sleep_tiers.tiers[]` with
  measured `resume_p50_ms`, `resume_p95_ms`, `suspend_p50_ms`,
  `measured_at`, and `sample_count` from the provider's own fleet (proposal
  3.2). Numbers are informational, never used for correctness.
  `suspend_p50_ms` for `warm` includes the fsync before the acknowledgement
  (P0.2), which dominates for large guests.
- **Acceptance criterion:** advertised `resume_p50_ms` is within **20%** of
  the P1.3/P1.4 measured p50; the numbers are computed over a **rolling
  30-day window** of fleet wakes, or over a **benchmark sample window** for
  low-volume pools, and `measured_at` is the end of that window;
  `sample_count >= 500`.

### P2.5 Golden clones only after identity-safe forking is verified

- **User outcome:** new agents could start from a shared pre-booted image
  in well under a second, without ever sharing secrets or randomness.
- **Provider requirement:**
  - No clone (restore of one memory image into more than one sandbox) is
    offered until identity-safe forking is implemented and verified. This is
    the only exception to P0.8.
  - Every clone gets the P0.5 per-wake list plus a new `/etc/machine-id` and
    hostname.
  - Clone images are captured **before any workload starts** (a golden,
    pre-workload image), so no user-space process holds random state that a
    kernel reseed cannot reach (P0.5 scope limit). Every user-space CSPRNG
    and TLS DRBG in a clone is initialized after the clone's own reseed.
  - No protocol field is added for clones in this list; it would be a
    separate proposal.
- **Acceptance criterion:** across **1000** clones of one golden image,
  every item on the P0.5 per-wake list and the clone list above, plus the
  first 32 bytes from `getrandom()` and from a TLS library DRBG started after
  the clone, is pairwise distinct (**0 collisions**), and the P0.4 clock
  bound holds on **100%** of clones.

## Delivery sequencing

The P0, P1, and P2 items ship in three deliveries, so `yoke` can turn on
`hot` and `cold` without waiting for `warm` snapshot and restore or its
security review. Each delivery lands only when every item in it passes; a
tier is enabled in `yoke` only once its delivery has landed.

| Delivery | Tiers enabled in `yoke` | Items | Owners (roles) |
| --- | --- | --- | --- |
| **1: `hot` + `cold`** | `hot`, `cold` | P0.1a, P0.3, P0.6, P0.7, P1.4, P1.5, P2.1 | MicroVM runtime / launcher (pause, resume, `cold` seal and upload); Control plane (lifecycle, generation state, policy readback, API fields); Networking / gateway (identity suspend and rebind); Security review (post-boot allowlist and control channel) |
| **2: `warm` via a new pod (about 3.3-4.3 s wake)** | `warm` | P0.1b, P0.2, P0.4, P0.5, P0.8 (single-use, at-most-once `warm` restore fence) | MicroVM runtime / launcher (snapshot, restore, integrity, guest clock component); Control plane (generation fence, typed errors); Security review (snapshot directory access, guest image, reseed list) |
| **3: sub-second `warm` via standby slots** | `warm` presented as sub-second | P1.1, P1.2, P1.3; then the remaining P2 items (P2.2, P2.3, P2.4, P2.5) | MicroVM runtime / launcher (slot pool); Placement / scheduling (snapshot-node affinity, slot spread); Control plane (per-step timestamps); Security review (wake-time slot identity design) |

Delivery 1 also extends P0.6 and P0.7 to `warm` when Delivery 2 lands.
Delivery 3 starts with a design for wake-time identity binding of anonymous
slots (P1.1) before any implementation.

No delivery has a date yet. Every measurement so far, including Phase 1, was
taken in a single cloud environment; other environments (different
node-local storage and host security floors) are unmeasured, so delivery
windows will be set per cloud environment once each is measured through the
real launcher.

## Driver protocol deltas

All deltas are **additive optional fields** on `yoke.sandbox.driver/v1`
(`pkg/sandboxdriver/protocol.go:22`); no version bump (proposal DS.1). A
driver that omits them behaves as today. Line anchors are current
`pkg/sandboxdriver/protocol.go` on `main`.

| Surface | Today (`protocol.go`) | Delta | Required by |
| --- | --- | --- | --- |
| `driver.handshake` `Capabilities` | `suspend_resume` bool at `:391`; struct at `:383-398`; returned in `HandshakeResp` at `:437-447` | Set `suspend_resume: true`; add optional `sleep_tiers` object: `tiers[]` of `{ tier, resume_p50_ms, resume_p95_ms, suspend_p50_ms, held_memory_bytes_per_gib, held_disk_bytes_per_gib, survives, measured_at, sample_count }`, plus `standby: { slots_per_node, replenish_p50_ms }` on `warm`; and top-level `demote_without_resume`, `demotion_fence`, `fsck_recovery`, `clock_resync` | P0.1a, P0.1b (`tiers`), P0.3 (`survives: "node_loss"` on `cold`), P0.4 (`clock_resync`), P0.7 (`fsck_recovery`), P1.1 (`standby`), P2.2 (`demote_without_resume`, `demotion_fence`), P2.4 (latencies) |
| `sandbox.suspend` request | `SuspendSandboxReq{sandbox_id}` at `:552-554`; method at `:57` | Add `tier` (`"hot"`, `"warm"`, `"cold"`; omitted = driver default) and optional `expected_filesystem_generation_id` for fenced demotions. Unsupported tier: `-32002`, no substitution. Lower tier on a suspended sandbox = demotion; when `expected_filesystem_generation_id` is set (gated by `demotion_fence: true`), the driver must refuse with `STATE_LOST` (`-32009`, populated `data`) unless the sandbox is currently `suspended` at that exact generation (a late demotion must never suspend a running sandbox) | P0.1a, P0.1b, P0.3, P2.2 |
| `sandbox.suspend` response | `SuspendSandboxResp{sandbox_id, state}` at `:557-560` | Add `tier` (must equal request), `filesystem_generation_id`, `held_memory_bytes`, `held_disk_bytes`, `placement_key`. Sent only after fsync | P0.1a, P0.1b, P0.2, P2.1 |
| `sandbox.resume` request | `ResumeSandboxReq{sandbox_id}` at `:563-565`; method at `:58` | Add `expected_filesystem_generation_id`, `allow_fsck_recovery` (default `false`) | P0.2, P0.7, P0.8 |
| `sandbox.resume` response | `ResumeSandboxResp{sandbox_id, state}` at `:568-571` | Add `resumed_from_tier` (never higher than requested), `filesystem_generation_id`, `recovered_from_unclean_shutdown` (default `false`) | P0.7, P2.2 |
| `sandbox.status` response | `StatusSandboxResp` at `:507-515` | For suspended sandboxes add `tier`, `filesystem_generation_id`, `held_memory_bytes`, `held_disk_bytes`, `placement_key`, `standby_slots_free`; `held_disk_bytes` also for a running sandbox resumed from `warm` | P1.1, P2.1 |
| `sandbox.list` entry | `ListedSandbox` at `:538-544` | Same additions as `sandbox.status` | P2.1 |
| `sandbox.state` notification | `NotifySandboxState` at `:114`; `SandboxStateNotif` at `:806-812` | On provider-initiated demotion add `tier`, `filesystem_generation_id`, `reason` (`memory_pressure` or `node_drain`) | P2.2 |
| Error codes | `-32001`..`-32008` at `:135-142` (`-32002` not supported at `:136`, `-32006` limit exceeded at `:140`) | Add `STATE_LOST = -32009`, `STATE_CORRUPT = -32010`, `STATE_UNCLEAN = -32011`, each with a sentinel error and `data: { tier, filesystem_generation_id, detail }`. A resume of an already consumed `warm` generation returns `STATE_LOST`. `-32006` (`ErrLimitExceeded` at `:166`) on a `hot` suspend applies **only** when the node enforces a separate suspended-`hot` quota: `running` to `hot` allocates no new RAM, so with no such quota a `hot` suspend never returns `-32006` | P0.1a, P0.1b, P0.2, P0.7, P0.8 |
| Lifecycle states | `StateSuspended` at `:123` | Unchanged | -- |
| `sandbox.destroy` | `DestroySandboxReq` at `:518-524` | No shape change; contract: serializes behind any in-flight demotion and removes paused memory, node-local snapshots, durable disks, and all older generations | P0.3, P2.2 |

Items with **no wire delta**, delivered as behavior behind the fields above:
P0.4 (gated by `clock_resync`), P0.5 and P0.6 (preconditions of advertising
`hot` or `warm`), P1.2, P1.3, P1.4, P1.5, P2.3 (reported through
`held_memory_bytes`), and P2.5.
