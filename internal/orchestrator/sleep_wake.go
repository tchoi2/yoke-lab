package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// Sleep tiers (Zone 1 side). With [sandbox.sleep].tiers empty nothing in this
// file runs: idle sleep and wake keep today's tier-less behaviour byte for byte.
// With a tier configured and advertised, idle sleep suspends the sandbox into that
// tier and records the driver's filesystem generation in the single-use fence
// (store.sleep_generations); every wake consumes the generation in one fenced
// compare-and-swap before any resume RPC, resumes with the expected generation,
// and classifies the outcome with classifyWake. Anything but a clean, verified
// resume destroys the remains and rehydrates from the verified Zone 1 snapshot.

// Wake paths (sleep tiers plan, section 2.3).
const (
	WakePathHot               = "hot_wake"
	WakePathWarm              = "warm_wake"
	WakePathCold              = "cold_wake"
	WakePathUncleanRecovered  = "unclean_recovered"
	WakePathRehydrateFallback = "rehydrate_fallback"
	WakePathFresh             = "fresh"
)

// Fallback reasons recorded with WakePathRehydrateFallback.
const (
	FallbackStateLost            = "state_lost"
	FallbackStateCorrupt         = "state_corrupt"
	FallbackStateUnclean         = "state_unclean"
	FallbackGenerationMismatch   = "generation_mismatch"
	FallbackFence                = "fence"
	FallbackHoldLost             = "hold_lost"
	FallbackTimeout              = "timeout"
	FallbackTierNotAdvertised    = "tier_not_advertised"
	FallbackTierPromoted         = "tier_promoted"
	FallbackTierUnsupported      = "tier_unsupported"
	FallbackUnrequestedRepair    = "unrequested_repair"
	FallbackInvalidResponse      = "invalid_response"
	FallbackResumeError          = "resume_error"
	FallbackUnexpectedState      = "unexpected_state"
	FallbackUnrecordedGeneration = "unrecorded_generation"
	FallbackRecordFailed         = "record_failed"
	FallbackRepairFailed         = "repair_failed"
	FallbackAdvertLost           = "advert_lost"
	FallbackMismatch             = "mismatch"
	FallbackEgressMismatch       = "egress_mismatch"
)

const (
	// EventTypeRemoteSleepSuspend is the trusted event for a tiered idle suspend.
	EventTypeRemoteSleepSuspend = "remote.sleep_suspend"
	// EventTypeRemoteSleepWake is the trusted event for every tiered wake decision.
	EventTypeRemoteSleepWake = "remote.sleep_wake"
)

// wakeInput is everything classifyWake looks at. It never reads a driver-side
// file or the store: the decision is a pure function of the recorded state, the
// resume outcome, and the handshake.
type wakeInput struct {
	// RecordedTier and ExpectedGeneration come from the consumed generation row.
	RecordedTier       string
	ExpectedGeneration string
	// AdvertisedTiers are the tiers the driver's handshake advertised that Zone 1
	// may use (remote.Provider.EffectiveSleepTiers).
	AdvertisedTiers []string
	// AllowedRepair is whether the request set allow_fsck_recovery (true only on
	// the single fenced I4 retry after STATE_UNCLEAN).
	AllowedRepair bool

	Resp     sandboxdriver.ResumeSandboxResp
	Err      error
	TimedOut bool

	// Mutation checks only (set by tests to prove the tests bite): accept an
	// empty returned generation, or skip the generation comparison entirely.
	mutantTrustEmptyGeneration  bool
	mutantSkipGenerationCompare bool
}

// wakeDecision is classifyWake's verdict.
type wakeDecision struct {
	Path   string
	Reason string // set only for WakePathRehydrateFallback
	// Demoted marks a clean cold resume of a generation recorded at a higher tier
	// (the driver demoted it after its node was lost or drained).
	Demoted bool
}

func (d wakeDecision) clean() bool {
	return d.Path == WakePathHot || d.Path == WakePathCold
}

func (d wakeDecision) recovered() bool {
	return d.Path == WakePathUncleanRecovered
}

// runsSetupScript reports whether the declared setup script must run (I5): only
// when the environment was recreated or repaired, never on a clean resume.
func (d wakeDecision) runsSetupScript() bool {
	return !d.clean()
}

func fallback(reason string) wakeDecision {
	return wakeDecision{Path: WakePathRehydrateFallback, Reason: reason}
}

// classifyWake decides one tiered wake (plan section 2.3, proposal I2 to I5).
// Trust rules beyond the client's shape checks:
//   - an empty expected or returned generation, or any returned generation not
//     equal to the expected one, is a generation mismatch (never accepted);
//   - a resumed_from_tier that the handshake did not advertise is never trusted;
//   - a resumed_from_tier higher than the recorded tier is never trusted;
//   - a repair the request did not allow is never trusted;
//   - an authorized repair (AllowedRepair=true) is accepted only when the driver
//     answers running at cold (advertised), recovered_from_unclean_shutdown=true,
//     and a non-empty NEW filesystem_generation_id different from ExpectedGeneration;
//     any error or unexpected response on the repair retry is repair_failed.
//
// Every refusal and every error is rehydrate_fallback.
func classifyWake(in wakeInput) wakeDecision {
	if in.AllowedRepair {
		if in.Err != nil || in.TimedOut {
			return fallback(FallbackRepairFailed)
		}
		resp := in.Resp
		if resp.State != sandboxdriver.StateRunning || !resp.RecoveredFromUncleanShutdown {
			return fallback(FallbackRepairFailed)
		}
		if resp.FilesystemGenerationID == "" || resp.FilesystemGenerationID == in.ExpectedGeneration {
			return fallback(FallbackRepairFailed)
		}
		if resp.ResumedFromTier != sandboxdriver.SleepTierCold {
			return fallback(FallbackRepairFailed)
		}
		coldAdvertised := false
		for _, t := range in.AdvertisedTiers {
			if t == sandboxdriver.SleepTierCold {
				coldAdvertised = true
				break
			}
		}
		if !coldAdvertised {
			return fallback(FallbackRepairFailed)
		}
		return wakeDecision{Path: WakePathUncleanRecovered}
	}

	if in.Err != nil || in.TimedOut {
		switch {
		case in.TimedOut, errors.Is(in.Err, context.DeadlineExceeded), errors.Is(in.Err, sandboxdriver.ErrTimeout):
			return fallback(FallbackTimeout)
		case errors.Is(in.Err, sandboxdriver.ErrStateLost):
			return fallback(FallbackStateLost)
		case errors.Is(in.Err, sandboxdriver.ErrStateCorrupt):
			return fallback(FallbackStateCorrupt)
		case errors.Is(in.Err, sandboxdriver.ErrStateUnclean):
			return fallback(FallbackStateUnclean)
		case isTypedSandboxNotFound(in.Err):
			return fallback(FallbackStateLost)
		default:
			return fallback(FallbackResumeError)
		}
	}
	resp := in.Resp
	if resp.State != sandboxdriver.StateRunning {
		return fallback(FallbackInvalidResponse)
	}
	if resp.RecoveredFromUncleanShutdown {
		return fallback(FallbackUnrequestedRepair)
	}
	switch {
	case in.mutantSkipGenerationCompare:
	case in.mutantTrustEmptyGeneration && resp.FilesystemGenerationID == "":
	case in.ExpectedGeneration == "" || resp.FilesystemGenerationID == "" || resp.FilesystemGenerationID != in.ExpectedGeneration:
		return fallback(FallbackGenerationMismatch)
	}
	tier := resp.ResumedFromTier
	if tier == "" || !sandboxdriver.IsValidSleepTier(tier) {
		return fallback(FallbackInvalidResponse)
	}
	advertised := false
	for _, t := range in.AdvertisedTiers {
		if t == tier {
			advertised = true
			break
		}
	}
	if !advertised {
		return fallback(FallbackTierNotAdvertised)
	}
	if !sandboxdriver.IsValidSleepTier(in.RecordedTier) || sandboxdriver.SleepTierRank(tier) > sandboxdriver.SleepTierRank(in.RecordedTier) {
		return fallback(FallbackTierPromoted)
	}
	switch tier {
	case sandboxdriver.SleepTierHot:
		return wakeDecision{Path: WakePathHot}
	case sandboxdriver.SleepTierCold:
		return wakeDecision{Path: WakePathCold, Demoted: in.RecordedTier != sandboxdriver.SleepTierCold}
	default:
		// warm needs the single-use restore and clock checks that are not built
		// yet; until then a warm resume is never trusted.
		return fallback(FallbackTierUnsupported)
	}
}

// buildColdWakeNotice is the short "processes stopped" notice for a clean cold
// resume (proposal I5). It never claims anything was reset. ASCII only.
func buildColdWakeNotice(demoted bool) string {
	var b strings.Builder
	b.WriteString("[environment notice] Your sandbox was stopped while sleeping and has been started again. ")
	b.WriteString("Files and installed software were preserved, but every process was stopped. Restart any services you need.")
	if demoted {
		b.WriteString(" It woke from durable storage after its node was lost or drained.")
	}
	return b.String()
}

// coldWakeNoticeMeta is the structured form of buildColdWakeNotice: a cold
// tier wake that kept the filesystem, so nothing was restored from a snapshot
// and the setup script did not run. WakePath distinguishes it from a snapshot
// rehydrate fallback that also carries tier "cold".
func coldWakeNoticeMeta() adapter.NoticeMeta {
	return adapter.NoticeMeta{
		Subkind:          adapter.NoticeSubkindWake,
		Tier:             adapter.NoticeTierCold,
		WakePath:         WakePathCold,
		SnapshotRestored: false,
		SetupRan:         false,
	}
}

// buildRecoveryWakeNotice is the notice delivered after an opt-in unclean
// shutdown recovery (proposal I4, I5): the sandbox environment was kept, the
// workspace was overwritten from the last verified snapshot, and any services
// must be re-checked. ASCII only.
func buildRecoveryWakeNotice(snapshotIgnore []string, setupRan bool) string {
	var b strings.Builder
	b.WriteString("[environment notice] Your sandbox recovered after an unclean shutdown. ")
	b.WriteString("The sandbox environment was kept, your workspace was restored from the last verified snapshot")
	if len(snapshotIgnore) > 0 {
		b.WriteString(" (ignored directories such as ")
		b.WriteString(strings.Join(snapshotIgnore, ", "))
		b.WriteString(" were not in the snapshot)")
	}
	b.WriteString(", and all prior processes were stopped. Re-check any running services you need.")
	if setupRan {
		b.WriteString(" Your setup script has been re-run.")
	}
	return b.String()
}

// buildRecoveryWakeNoticeMeta is the structured form of buildRecoveryWakeNotice.
func buildRecoveryWakeNoticeMeta(snapshotIgnore []string, setupRan bool) adapter.NoticeMeta {
	return adapter.NoticeMeta{
		Subkind:          adapter.NoticeSubkindWake,
		Tier:             adapter.NoticeTierCold,
		WakePath:         WakePathUncleanRecovered,
		SnapshotRestored: true,
		SetupRan:         setupRan,
		IgnoredDirs:      append([]string(nil), snapshotIgnore...),
	}
}

// fallbackReasonLine is the one-line reason appended to the recreated notice.
func fallbackReasonLine(reason string) string {
	var why string
	switch reason {
	case FallbackStateLost:
		why = "the driver no longer had the sleeping sandbox's saved state"
	case FallbackStateCorrupt:
		why = "the sleeping sandbox's saved state failed the driver's integrity check"
	case FallbackStateUnclean:
		why = "the sleeping sandbox's filesystem was not cleanly sealed"
	case FallbackRepairFailed:
		why = "attempting to repair the sleeping sandbox's unclean filesystem failed"
	case FallbackAdvertLost:
		why = "the driver no longer advertises the sleep tier recorded at suspend"
	case FallbackMismatch:
		why = "the driver reported a different sleep tier or generation than recorded at suspend"
	case FallbackEgressMismatch:
		why = "the resumed sandbox failed egress policy verification"
	case FallbackGenerationMismatch, FallbackUnrecordedGeneration:
		why = "the driver returned a different saved state than the one recorded at sleep"
	case FallbackTimeout:
		why = "resuming the sleeping sandbox timed out"
	case FallbackTierNotAdvertised, FallbackTierUnsupported, FallbackTierPromoted:
		why = "the driver could not resume the sleeping sandbox from a supported sleep tier"
	case FallbackRecordFailed:
		why = "the control plane could not persist the sleep wake record"
	default:
		why = "the sleeping sandbox could not be resumed safely"
	}
	return "Reason: " + why + " (" + reason + ")."
}

// buildFallbackWakeNotice is today's recreated wording plus the reason line.
func buildFallbackWakeNotice(snapshotIgnore []string, setupRan bool, reason string) string {
	n := buildWakeNotice(snapshotIgnore, setupRan)
	if strings.TrimSpace(reason) == "" {
		return n
	}
	return n + " " + fallbackReasonLine(reason)
}

// buildFallbackWakeNoticeMeta is the structured form of buildFallbackWakeNotice.
// When reason is empty (plain snapshot rehydrate without sleep tiers), metadata
// matches buildWakeNoticeMeta unchanged; when reason is set, WakePath and
// FallbackReason distinguish a sleep fallback from a clean cold-tier wake.
func buildFallbackWakeNoticeMeta(snapshotIgnore []string, setupRan bool, reason string) adapter.NoticeMeta {
	meta := buildWakeNoticeMeta(snapshotIgnore, setupRan)
	if r := strings.TrimSpace(reason); r != "" {
		meta.WakePath = WakePathRehydrateFallback
		meta.FallbackReason = r
	}
	return meta
}

// validateSleepTierConfig fails closed on a sleep-tier configuration this
// release cannot drive: unknown or unsupported tiers, duplicates, more than one
// tiers out of ladder order, a missing resume timeout, or a per-driver list that
// is not a subset.
func validateSleepTierConfig(tiers []string, resumeTimeout time.Duration, drivers []RemoteDriverConfig) error {
	seen := map[string]bool{}
	for _, t := range tiers {
		if t != sandboxdriver.SleepTierHot && t != sandboxdriver.SleepTierCold {
			return fmt.Errorf("orchestrator: sleep tier %q is not supported (supported: %q, %q)", t, sandboxdriver.SleepTierHot, sandboxdriver.SleepTierCold)
		}
		if seen[t] {
			return fmt.Errorf("orchestrator: duplicate sleep tier %q", t)
		}
		seen[t] = true
	}
	for i := 1; i < len(tiers); i++ {
		if sandboxdriver.SleepTierRank(tiers[i]) >= sandboxdriver.SleepTierRank(tiers[i-1]) {
			return fmt.Errorf("orchestrator: sleep tiers must be listed highest first, got %v", tiers)
		}
	}
	if len(tiers) > 0 && resumeTimeout <= 0 {
		return fmt.Errorf("orchestrator: sleep resume timeout must be positive when sleep tiers are configured")
	}
	for _, d := range drivers {
		for _, t := range d.SleepTiers {
			if !seen[t] {
				return fmt.Errorf("orchestrator: driver %q sleep tier %q is not in the configured sleep tiers %v", d.Name, t, tiers)
			}
		}
	}
	return nil
}

// remoteSleepTier returns the single sleep tier Zone 1 uses for this driver, or
// "" when tiers are disabled, narrowed away for the driver, or not advertised by
// its handshake (then today's destroy path runs untouched).
func (o *Orchestrator) remoteSleepTier(entry *remoteDriverEntry) string {
	if entry == nil || entry.cfg.Provider == nil || len(o.cfg.SleepTiers) == 0 {
		return ""
	}
	allowed := o.configuredSleepTiers(entry)
	adv := entry.cfg.Provider.EffectiveSleepTiers()
	for _, t := range allowed {
		for _, a := range adv {
			if t == a {
				return t
			}
		}
	}
	return ""
}

// configuredSleepTiers is [sandbox.sleep].tiers narrowed by the driver's own list.
func (o *Orchestrator) configuredSleepTiers(entry *remoteDriverEntry) []string {
	if len(o.cfg.SleepTiers) == 0 {
		return nil
	}
	if entry == nil || len(entry.cfg.SleepTiers) == 0 {
		return append([]string(nil), o.cfg.SleepTiers...)
	}
	narrow := make(map[string]bool, len(entry.cfg.SleepTiers))
	for _, t := range entry.cfg.SleepTiers {
		narrow[t] = true
	}
	var out []string
	for _, t := range o.cfg.SleepTiers {
		if narrow[t] {
			out = append(out, t)
		}
	}
	return out
}

// sleepEnabledFor reports whether tiered sleep is configured for the driver at
// all (independent of the handshake). Only then are driver-reported generations
// on an unrecorded sandbox treated as untrusted (I6).
func (o *Orchestrator) sleepEnabledFor(entry *remoteDriverEntry) bool {
	return len(o.configuredSleepTiers(entry)) > 0
}

// sleepAllowFSCKRecovery reports whether opt-in unclean-shutdown repair is
// allowed by config (proposal I4). Nil (unset) defaults to true.
func (o *Orchestrator) sleepAllowFSCKRecovery() bool {
	if o.cfg.SleepAllowFSCKRecovery == nil {
		return true
	}
	return *o.cfg.SleepAllowFSCKRecovery
}

// sleepWakeTiers is the set classifyWake trusts: configured tiers the handshake
// advertises (with the clock_resync rule applied by the provider).
func (o *Orchestrator) sleepWakeTiers(entry *remoteDriverEntry) []string {
	if entry == nil || entry.cfg.Provider == nil {
		return nil
	}
	allowed := o.configuredSleepTiers(entry)
	adv := entry.cfg.Provider.EffectiveSleepTiers()
	var out []string
	for _, t := range allowed {
		for _, a := range adv {
			if t == a {
				out = append(out, t)
			}
		}
	}
	return out
}

func (o *Orchestrator) sleepHoldTTL() time.Duration {
	ttl := o.cfg.LeaseTTL
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	// The leader renews holds every reconcile tick; a hold outlives several
	// missed ticks so a busy daemon never drops it by accident.
	return 4 * ttl
}

// sleepHoldSessionKey mirrors the adapters' session-key resolution for the
// agent's active session, so the hold sits on the key the next worker leases.
func (o *Orchestrator) sleepHoldSessionKey(agt store.Agent) string {
	nsid := ""
	if ses, ok, err := o.cfg.Store.GetActiveAgentSession(agt.ID); err == nil && ok {
		nsid = strings.TrimSpace(ses.NativeSessionID)
	}
	if canonicalHarnessName(agt.Harness) == "yoke-native" && nsid != "" {
		return "yoke-native:" + nsid
	}
	return firstNonEmpty(nsid, strings.TrimSpace(agt.ActiveSessionID), agt.ID)
}

func (o *Orchestrator) emitSleepEvent(typ string, agt store.Agent, payload map[string]any) {
	if o.cfg.EventSink == nil {
		return
	}
	payload["agent_id"] = agt.ID
	o.cfg.EventSink.EmitEvent(adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     o.now(),
		Layer:         adapter.LayerWorkspace,
		Type:          typ,
		AgentID:       agt.ID,
		Harness:       agt.Harness,
		Trusted:       true,
		Payload:       payload,
	})
}

// suspendRemoteTiered suspends the live sandbox into tier and records the
// generation (fence rules G1, G2) in the same fenced write that marks the binding
// suspended; a hot generation also takes the session-lease hold in that write.
// It returns handled=false when the caller must fall through to today's destroy
// path: unsupported tier, limit exceeded, any other suspend error, an invalid
// response, a reused generation, or a refused hold. A verified snapshot exists
// (I1), so destroying is always safe. A lost leader fence returns handled=true
// with the error and touches nothing else. limited is true only when the driver
// refused the tier with a limit error (the hot-cap ladder then demotes a peer and
// retries once).
func (o *Orchestrator) suspendRemoteTiered(
	ctx context.Context,
	fence store.LeaderFence,
	agt store.Agent,
	env store.Environment,
	entry *remoteDriverEntry,
	live *liveRemoteSandbox,
	sandboxID, remoteRef, tier string,
	now time.Time,
) (handled, limited bool, err error) {
	req := sandboxdriver.SuspendSandboxReq{SandboxID: sandboxID, Tier: tier}
	resp, err := entry.cfg.Provider.SuspendSandboxTier(ctx, sandboxID, tier)
	if err == nil {
		// Defense in depth: the client validated already; never record a
		// generation from a response that does not match the request exactly.
		err = sandboxdriver.ValidateSuspendResp(req, resp)
		if err == nil && (resp.Tier != tier || resp.FilesystemGenerationID == "") {
			err = fmt.Errorf("suspend response tier %q generation %q does not match request tier %q", resp.Tier, resp.FilesystemGenerationID, tier)
		}
	}
	if err != nil {
		o.emitSleepEvent(EventTypeRemoteSleepSuspend, agt, map[string]any{
			"sandbox_id": sandboxID, "sleep_tier": tier, "status": "failed", "error": err.Error(),
			"not_supported": errors.Is(err, remote.ErrNotSupported) || errors.Is(err, sandboxdriver.ErrLimitExceeded),
		})
		return false, errors.Is(err, sandboxdriver.ErrLimitExceeded), nil
	}

	var hold *store.SleepHold
	if tier == sandboxdriver.SleepTierHot {
		hold = &store.SleepHold{
			SessionKey: o.sleepHoldSessionKey(agt),
			HolderID:   store.SleepHoldHolderID(agt.ID, resp.FilesystemGenerationID),
			TTL:        o.sleepHoldTTL(),
		}
	}
	seq, rerr := o.cfg.Store.RecordSleepGenerationFenced(fence, env.ID,
		store.SleepGeneration{GenerationID: resp.FilesystemGenerationID, Tier: resp.Tier, MintedBy: store.SleepMintedBySuspend},
		store.SleepEnvUpdate{
			SuspendedSnapshotID: env.LastSnapshotID,
			HeldMemoryBytes:     resp.HeldMemoryBytes,
			HeldDiskBytes:       resp.HeldDiskBytes,
			PlacementKey:        resp.PlacementKey,
			SandboxID:           sandboxID,
			RemoteRef:           remoteRef,
			BindingState:        "suspended",
		}, hold, now)
	if rerr != nil {
		if errors.Is(rerr, store.ErrLeaseLost) {
			o.checkLeaseLost(rerr)
			return true, false, rerr
		}
		// Reused generation (G1: treated as STATE_LOST), refused hold, or a store
		// error: nothing was recorded, so the suspended sandbox is never adopted.
		o.emitSleepEvent(EventTypeRemoteSleepSuspend, agt, map[string]any{
			"sandbox_id": sandboxID, "sleep_tier": tier, "status": "not_recorded", "error": rerr.Error(),
			"filesystem_generation_id": resp.FilesystemGenerationID,
		})
		return false, false, nil
	}

	o.mu.Lock()
	if cur := o.remoteSandboxes[agt.ID]; cur == live {
		cur.suspended = true
	}
	o.mu.Unlock()
	if terr := o.cfg.Store.TransitionAgentState(fence, agt.ID, store.AgentStateSleeping, "", nil, now); terr != nil {
		return true, false, terr
	}
	o.emitSleepEvent(EventTypeRemoteSleepSuspend, agt, map[string]any{
		"sandbox_id": sandboxID, "sleep_tier": resp.Tier, "status": "suspended",
		"filesystem_generation_id": resp.FilesystemGenerationID, "sleep_seq": seq,
		"held_memory_bytes": resp.HeldMemoryBytes, "held_disk_bytes": resp.HeldDiskBytes,
		"session_lease_hold": hold != nil,
	})
	o.emitSleepLifecycle(agt.ID, PhaseSleeping, fmt.Sprintf("remote sandbox suspended at tier %s on idle timeout", resp.Tier),
		store.AgentStateSleeping, "suspended", env.LastSnapshotID, sleepLifecycleFields{Tier: resp.Tier, Generation: resp.FilesystemGenerationID})
	return true, false, nil
}

// sleepMutantFlags are mutation-check switches set only by tests (export_test.go).
type sleepMutantFlags struct {
	skipConsume           bool
	trustEmptyGeneration  bool
	skipGenerationCompare bool
	skipStateMismatch     bool
	clearOnFallback       bool // the pre-fix behaviour: clear the record before the destroy
	noLRUSort             bool // P6: hot-cap eviction ignores LRU order

	// Test-only crash points: a non-nil hook returning an error makes the
	// operation stop there, as a daemon crash at that point would.
	beforeFinishWake      func(agentID string) error // clean wake, before FinishSleepWakeFenced
	fallbackBeforeDestroy func(agentID string) error // fallback decided, before the destroy
}

func (o *Orchestrator) sleepMutants() sleepMutantFlags {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.testSleepMutants
}

// sleepWakeOutcome is the result of tieredWake.
type sleepWakeOutcome struct {
	// handled is false when the environment has no tiered sleep state: the caller
	// keeps today's path unchanged.
	handled       bool
	decision      wakeDecision
	tier          string
	gen           string
	held          store.SleepHeld
	gatewayCAPath string
	swappedLease  store.SessionLease
}

// tieredWake runs the fenced wake for a sandbox that sandbox.status reports as
// suspended (statusEv). It returns handled=false only when tiered sleep is not
// configured for the driver, or the environment has no sleep record and the
// driver reports no generation for it (today's tier-less resume).
//
// Order of operations, all before the sandbox is unpaused:
//  1. honor any reconcile-marked fallback reason (advert_lost / mismatch) with
//     zero resume RPCs (QS.5);
//  2. read the active generation (the record is the only authority, G7);
//  3. refuse a tier that is no longer configured and advertised (no RPC);
//  4. G3: consume the generation under the leader fence, swapping a hot hold for
//     a headless lease with a new fence token in the same transaction; a refused
//     consume or a lost hold sends no RPC;
//  5. resume with expected_filesystem_generation_id and allow_fsck_recovery
//     false, bounded by resume_timeout;
//  6. on STATE_UNCLEAN, if allowRecovery && allow_fsck_recovery && driver
//     advertises fsck_recovery, authorize exactly ONE retry via
//     BeginSleepRecoveryFenced (consumed -> recovering), send
//     allow_fsck_recovery: true, and record the new generation under G1
//     (minted_by='recover', immediately consumed);
//  7. classifyWake;
//  8. on any accepted resume, run post-resume egress readback (proposal 6.2)
//     and fail closed on mismatch before FinishSleepWakeFenced or any turn.
//
// A clean decision records the wake (FinishSleepWakeFenced) and the binding as
// running. An unclean_recovered decision leaves the untrusted sleep marker and
// swapped lease in place for completeUncleanRecovery to finalize ONLY after
// workspace overwrite, Mode B harness-home allowlist re-application, and the
// setup script all succeed. Any other decision abandons generations so the
// caller destroys and rehydrates. The consumed generation is never retried (G4).
func (o *Orchestrator) tieredWake(
	ctx context.Context,
	fence store.LeaderFence,
	agt store.Agent,
	env store.Environment,
	entry *remoteDriverEntry,
	sandboxID, remoteRef string,
	statusEv remote.StateEvent,
	allowRecovery bool,
) (sleepWakeOutcome, error) {
	enabled := o.sleepEnabledFor(entry)
	hasRecord := envHasSleepRecord(env)
	if !enabled && !hasRecord {
		return sleepWakeOutcome{}, nil
	}
	if reason := strings.TrimSpace(env.SleepFallbackReason); reason != "" {
		out := sleepWakeOutcome{handled: true, decision: fallback(reason), tier: env.SleepTier, gen: env.FilesystemGenerationID}
		return out, o.finishSleepFallback(fence, agt, env, sandboxID, out)
	}
	gen, gerr := o.cfg.Store.ActiveSleepGeneration(env.ID)
	if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
		return sleepWakeOutcome{}, gerr
	}
	if gerr != nil { // no active generation
		reason := FallbackFence // recorded, but already consumed or abandoned: never retried (G4)
		if !hasRecord {
			// Sleep is enabled for this driver (checked above), and with sleep on
			// Zone 1 never suspends without recording a tier. A suspended sandbox
			// with no record is therefore one whose record write never happened
			// (for example a crash between sandbox.suspend and the fenced write),
			// whatever the status reports: never adopted, never resumed (I6).
			reason = FallbackUnrecordedGeneration
		}
		out := sleepWakeOutcome{handled: true, decision: fallback(reason), tier: env.SleepTier, gen: env.FilesystemGenerationID}
		return out, o.finishSleepFallback(fence, agt, env, sandboxID, out)
	}
	out := sleepWakeOutcome{handled: true, tier: gen.Tier, gen: gen.GenerationID}

	tiers := o.sleepWakeTiers(entry)
	tierOK := false
	for _, t := range tiers {
		if t == gen.Tier {
			tierOK = true
		}
	}
	if !tierOK {
		out.decision = fallback(FallbackTierNotAdvertised)
		return out, o.finishSleepFallback(fence, agt, env, sandboxID, out)
	}

	var swap *store.SleepHoldSwap
	if gen.HoldHolderID != "" {
		swap = &store.SleepHoldSwap{
			HolderID: store.FormatDaemonHeadlessHolderID(fence, agt.ID, "wake-"+gen.GenerationID),
			Role:     agt.Kind,
			TTL:      o.sleepHoldTTL(),
		}
	}
	mut := o.sleepMutants()
	var swapped store.SessionLease
	var cerr error
	if !mut.skipConsume { // the skip exists only as a mutation check
		_, swapped, cerr = o.cfg.Store.ConsumeSleepGenerationFenced(fence, env.ID, gen.GenerationID, swap, o.now())
	}
	releaseSwapped := false
	if swapped.HolderID != "" {
		// The swapped lease guards the key while the sandbox is unpaused and the
		// wake is classified. On a clean wake it is released when this returns and
		// the worker takes its own lease. On unclean_recovered, ownership moves to
		// completeUncleanRecovery (released only once FinishSleepWakeFenced commits).
		// On a fallback or an error it is kept and released only by the final
		// ClearSleepStateFenced after the sandbox is destroyed.
		defer func() {
			if releaseSwapped {
				_ = o.cfg.Store.ReleaseSessionLease(swapped.SessionKey, swapped.HolderID, swapped.FenceToken)
			}
		}()
	}
	switch {
	case cerr == nil:
	case errors.Is(cerr, store.ErrLeaseLost):
		o.checkLeaseLost(cerr)
		return sleepWakeOutcome{}, cerr
	case errors.Is(cerr, store.ErrGenerationNotActive):
		out.decision = fallback(FallbackFence)
		return out, o.finishSleepFallback(fence, agt, env, sandboxID, out)
	case errors.Is(cerr, store.ErrSleepHoldLost):
		out.decision = fallback(FallbackHoldLost)
		return out, o.finishSleepFallback(fence, agt, env, sandboxID, out)
	default:
		return sleepWakeOutcome{}, cerr
	}

	expected := gen.GenerationID
	timeout := o.cfg.SleepResumeTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	req := sandboxdriver.ResumeSandboxReq{SandboxID: sandboxID, ExpectedFilesystemGenerationID: expected, AllowFSCKRecovery: false}
	resp, rerr := entry.cfg.Provider.ResumeSandboxVerified(rctx, req)
	timedOut := errors.Is(rctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
	cancel()
	if rerr != nil && ctx.Err() != nil {
		// The caller gave up; the generation is consumed and will not be
		// retried, so the next wake takes the fallback path.
		return sleepWakeOutcome{}, fmt.Errorf("tiered resume of sandbox %q interrupted: %w", sandboxID, ctx.Err())
	}
	in := wakeInput{
		RecordedTier:       gen.Tier,
		ExpectedGeneration: expected,
		AdvertisedTiers:    tiers,
		Resp:               resp,
		Err:                rerr,
		TimedOut:           timedOut,

		mutantTrustEmptyGeneration:  mut.trustEmptyGeneration,
		mutantSkipGenerationCompare: mut.skipGenerationCompare,
	}
	out.decision = classifyWake(in)

	// Proposal I4: on STATE_UNCLEAN, authorize at most ONE opt-in repair retry
	// via consumed -> recovering on the same sleep_generations row when both
	// config allow_fsck_recovery and driver capability fsck_recovery are true.
	if allowRecovery && !timedOut && ctx.Err() == nil && errors.Is(rerr, sandboxdriver.ErrStateUnclean) &&
		o.sleepAllowFSCKRecovery() && entry.cfg.Provider.SupportsFSCKRecovery() {
		if _, berr := o.cfg.Store.BeginSleepRecoveryFenced(fence, env.ID, gen.GenerationID, o.now()); berr != nil {
			if errors.Is(berr, store.ErrLeaseLost) {
				o.checkLeaseLost(berr)
				return sleepWakeOutcome{}, berr
			}
			out.decision = fallback(FallbackRepairFailed)
			return out, o.finishSleepFallback(fence, agt, env, sandboxID, out)
		}
		rctx2, cancel2 := context.WithTimeout(ctx, timeout)
		req2 := sandboxdriver.ResumeSandboxReq{
			SandboxID:                      sandboxID,
			ExpectedFilesystemGenerationID: expected,
			AllowFSCKRecovery:              true,
		}
		resp2, rerr2 := entry.cfg.Provider.ResumeSandboxVerified(rctx2, req2)
		timedOut2 := errors.Is(rctx2.Err(), context.DeadlineExceeded) && ctx.Err() == nil
		cancel2()
		if rerr2 != nil && ctx.Err() != nil {
			return sleepWakeOutcome{}, fmt.Errorf("tiered recovery resume of sandbox %q interrupted: %w", sandboxID, ctx.Err())
		}
		out.decision = classifyWake(wakeInput{
			RecordedTier:       gen.Tier,
			ExpectedGeneration: expected,
			AdvertisedTiers:    entry.cfg.Provider.EffectiveSleepTiers(),
			AllowedRepair:      true,
			Resp:               resp2,
			Err:                rerr2,
			TimedOut:           timedOut2,
		})
		if !out.decision.recovered() {
			return out, o.finishSleepFallback(fence, agt, env, sandboxID, out)
		}
		if _, recErr := o.cfg.Store.RecordRecoveredSleepGenerationFenced(
			fence, env.ID, gen.GenerationID,
			store.SleepGeneration{
				GenerationID: resp2.FilesystemGenerationID,
				Tier:         resp2.ResumedFromTier,
				MintedBy:     store.SleepMintedByRecover,
			},
			o.now(),
		); recErr != nil {
			if errors.Is(recErr, store.ErrLeaseLost) {
				o.checkLeaseLost(recErr)
				return sleepWakeOutcome{}, recErr
			}
			out.decision = fallback(FallbackRepairFailed)
			return out, o.finishSleepFallback(fence, agt, env, sandboxID, out)
		}
		out.tier = resp2.ResumedFromTier
		out.gen = resp2.FilesystemGenerationID
		resp = resp2
	}

	if !out.decision.clean() && !out.decision.recovered() {
		return out, o.finishSleepFallback(fence, agt, env, sandboxID, out)
	}

	// Proposal 6.2(b): after EVERY resume before FinishSleepWakeFenced, any
	// workspace overwrite/setup, or the first turn, run egress readback via
	// sandbox.status with egress_profile and fail closed on mismatch.
	postEv, postErr := o.verifyPostResumeEgressTiered(ctx, fence, agt, env, entry, sandboxID, remoteRef, out)
	if postErr != nil {
		return sleepWakeOutcome{}, postErr
	}
	held := store.SleepHeld{PlacementKey: resp.PlacementKey}
	if postEv.State == sandboxdriver.StateRunning {
		held.MemoryBytes, held.DiskBytes = postEv.HeldMemoryBytes, postEv.HeldDiskBytes
		held.PlacementKey = firstNonEmpty(postEv.PlacementKey, held.PlacementKey)
		if held.MemoryBytes < 0 || held.DiskBytes < 0 {
			held.MemoryBytes, held.DiskBytes = 0, 0
		}
	}
	if postEv.EffectiveEgress != nil {
		out.gatewayCAPath = strings.TrimSpace(postEv.EffectiveEgress.GatewayCAPath)
	}
	out.held = held

	if out.decision.recovered() {
		// Leave the untrusted sleep marker and swapped lease intact until
		// completeUncleanRecovery finishes overwriting the workspace from
		// suspended_snapshot_id, re-applying the harness-home allowlist, and
		// running the setup script.
		out.swappedLease = swapped
		return out, nil
	}

	if hook := mut.beforeFinishWake; hook != nil {
		if herr := hook(agt.ID); herr != nil { // test-only crash point
			return sleepWakeOutcome{}, herr
		}
	}
	if ferr := o.cfg.Store.FinishSleepWakeFenced(fence, env.ID, out.decision.Path, held, o.now()); ferr != nil {
		if errors.Is(ferr, store.ErrLeaseLost) {
			o.checkLeaseLost(ferr)
			return sleepWakeOutcome{}, ferr
		}
		// Never run a turn on a sandbox whose environment still carries the
		// sleep marker (the untrusted-marker guard would refuse its snapshot).
		// Treat a failed finish write as a failed wake: abandon generations and
		// fall back so the caller destroys and rehydrates before any turn runs.
		fmt.Fprintf(os.Stderr, "yoke: WARNING: record clean sleep wake failed for agent %s (sandbox=%s generation=%s); falling back to rehydrate: %v\n",
			agt.ID, sandboxID, gen.GenerationID, ferr)
		out.decision = fallback(FallbackRecordFailed)
		return out, o.finishSleepFallback(fence, agt, env, sandboxID, out)
	}
	if uerr := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, sandboxID, remoteRef, "running", "", o.now()); uerr != nil {
		if errors.Is(uerr, store.ErrLeaseLost) {
			o.checkLeaseLost(uerr)
			return sleepWakeOutcome{}, uerr
		}
		// Non-lease binding update failures only warn: FinishSleepWakeFenced
		// has already cleared the sleep marker (so turn-boundary snapshots will
		// not be refused), the sandbox is already resumed and verified, and the
		// running binding state is re-derived on the next turn.
		fmt.Fprintf(os.Stderr, "yoke: WARNING: mark resumed environment running for agent %s (sandbox=%s): %v\n",
			agt.ID, sandboxID, uerr)
	}
	releaseSwapped = true
	o.emitSleepWakeEvent(agt, sandboxID, out)
	return out, nil
}

// verifyPostResumeEgressTiered enforces proposal 6.2(b) immediately after a
// tiered resume RPC: it runs sandbox.status with env.EgressProfile and fails
// closed on mismatch (or missing/failed readback when an egress profile is
// configured), revoking the resumed sandbox through destroy.
func (o *Orchestrator) verifyPostResumeEgressTiered(
	ctx context.Context,
	fence store.LeaderFence,
	agt store.Agent,
	env store.Environment,
	entry *remoteDriverEntry,
	sandboxID, remoteRef string,
	out sleepWakeOutcome,
) (remote.StateEvent, error) {
	ev, perr := entry.cfg.Provider.PollStatusWithProfile(ctx, sandboxID, env.EgressProfile)
	profile := strings.TrimSpace(env.EgressProfile)
	mismatchReason := ""
	switch {
	case perr == nil && ev.EffectiveEgress != nil && ev.EffectiveEgress.Mismatch:
		mismatchReason = firstNonEmpty(
			strings.TrimSpace(ev.EffectiveEgress.MismatchReason),
			strings.TrimSpace(ev.Detail),
			fmt.Sprintf("post-resume egress policy mismatch for profile %q", profile),
		)
	case profile != "" && perr != nil:
		mismatchReason = fmt.Sprintf("post-resume egress readback failed for profile %q: %v", profile, perr)
	case profile != "" && ev.EffectiveEgress == nil:
		mismatchReason = fmt.Sprintf("post-resume status omitted effective_egress readback for profile %q", profile)
	}
	if mismatchReason == "" {
		return ev, nil
	}

	failOut := out
	failOut.decision = fallback(FallbackEgressMismatch)
	if aerr := o.finishSleepFallback(fence, agt, env, sandboxID, failOut); aerr != nil && errors.Is(aerr, store.ErrLeaseLost) {
		return remote.StateEvent{}, aerr
	}

	o.mu.Lock()
	delete(o.sandboxToAgent, entry.name+":"+sandboxID)
	if cur := o.remoteSandboxes[agt.ID]; cur != nil && cur.sandboxID == sandboxID {
		delete(o.remoteSandboxes, agt.ID)
	}
	o.mu.Unlock()
	o.bindBundleExecutor(env.WorkspaceID, sandboxID, nil)

	destroyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	derr := entry.cfg.Provider.DestroySandboxWithRef(destroyCtx, sandboxID, remoteRef)
	cancel()
	now := o.now()
	if derr != nil && !isTypedSandboxNotFound(derr) {
		_ = o.cfg.Store.MarkRemoteEnvironmentReapPending(fence, agt.ID, env.ID, mismatchReason, now)
		o.notifyReap()
	} else {
		_ = o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, "", "", "sleeping", mismatchReason, now)
		_ = o.cfg.Store.ClearSleepStateFenced(fence, env.ID, WakePathRehydrateFallback, now)
	}
	o.emitLifecyclePhase(agt.ID, PhaseDegraded, mismatchReason, agt.State, "degraded", env.LastSnapshotID)
	return remote.StateEvent{}, fmt.Errorf("refusing to use resumed remote sandbox %q: %s: %w", sandboxID, mismatchReason, ErrEgressPolicyMismatch)
}

// verifyPostResumeEgressNonTiered enforces proposal 6.2(b) immediately after a
// tier-less ResumeSandbox RPC before any turn runs.
func (o *Orchestrator) verifyPostResumeEgressNonTiered(
	ctx context.Context,
	fence store.LeaderFence,
	agt store.Agent,
	env store.Environment,
	entry *remoteDriverEntry,
	sandboxID, remoteRef string,
) (remote.StateEvent, error) {
	ev, perr := entry.cfg.Provider.PollStatusWithProfile(ctx, sandboxID, env.EgressProfile)
	profile := strings.TrimSpace(env.EgressProfile)
	mismatchReason := ""
	switch {
	case perr == nil && ev.EffectiveEgress != nil && ev.EffectiveEgress.Mismatch:
		mismatchReason = firstNonEmpty(
			strings.TrimSpace(ev.EffectiveEgress.MismatchReason),
			strings.TrimSpace(ev.Detail),
			fmt.Sprintf("post-resume egress policy mismatch for profile %q", profile),
		)
	case profile != "" && perr != nil:
		mismatchReason = fmt.Sprintf("post-resume egress readback failed for profile %q: %v", profile, perr)
	case profile != "" && ev.EffectiveEgress == nil:
		mismatchReason = fmt.Sprintf("post-resume status omitted effective_egress readback for profile %q", profile)
	}
	if mismatchReason == "" {
		return ev, nil
	}
	if uerr := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, sandboxID, remoteRef, "degraded", mismatchReason, o.now()); uerr != nil {
		o.checkLeaseLost(uerr)
	}
	o.emitLifecyclePhase(agt.ID, PhaseDegraded, mismatchReason, agt.State, "degraded", env.LastSnapshotID)
	return remote.StateEvent{}, fmt.Errorf("refusing to use resumed remote sandbox %q: %s: %w", sandboxID, mismatchReason, ErrEgressPolicyMismatch)
}

// completeUncleanRecovery finishes proposal I4 step 4 on an uncleanly recovered
// sandbox before any turn runs: overwrite the workspace from
// suspended_snapshot_id, re-apply the Mode B harness-home allowlist, run the
// declared setup script, and only then commit FinishSleepWakeFenced and release
// the swapped lease. On any failure (other than ErrLeaseLost) it abandons the
// generations and returns fallbackReason = FallbackRepairFailed so the caller
// destroys the sandbox and takes rehydrate_fallback.
func (o *Orchestrator) completeUncleanRecovery(
	ctx context.Context,
	fence store.LeaderFence,
	agt store.Agent,
	env store.Environment,
	entry *remoteDriverEntry,
	sandboxID, remoteRef string,
	remoteExec *executor.RemoteExecutor,
	isModeB bool,
	execSpec spec.ExecutionContract,
	pathPol workspace.PathPolicy,
	harnessHomeDir string,
	sw sleepWakeOutcome,
) (setupRan bool, resolvedHomeDir string, fallbackReason string, err error) {
	failRepair := func(cause error) (bool, string, string, error) {
		fmt.Fprintf(os.Stderr, "yoke: WARNING: unclean recovery post-resume steps failed for agent %s (sandbox=%s): %v; falling back to rehydrate\n",
			agt.ID, sandboxID, cause)
		failOut := sw
		failOut.decision = fallback(FallbackRepairFailed)
		if ferr := o.finishSleepFallback(fence, agt, env, sandboxID, failOut); ferr != nil {
			return false, "", "", ferr
		}
		return false, "", FallbackRepairFailed, nil
	}

	snapID := firstNonEmpty(strings.TrimSpace(env.SuspendedSnapshotID), strings.TrimSpace(env.LastSnapshotID))
	if snapID == "" {
		return failRepair(errors.New("missing suspended_snapshot_id for unclean recovery workspace overwrite"))
	}
	prepReh, perr := o.cfg.BundleStore.PrepareRehydrate(ctx, workspace.RehydrateReq{
		WorkspaceID: env.WorkspaceID,
		EnvID:       sandboxID,
		SnapshotID:  snapID,
		Policy:      pathPol,
		SpecHash:    strings.TrimSpace(agt.SpecPin),
		Fence:       workspace.FromLeaderFence(fence),
	})
	if perr != nil {
		return failRepair(fmt.Errorf("prepare workspace overwrite from snapshot %q: %w", snapID, perr))
	}
	o.bindBundleExecutor(env.WorkspaceID, sandboxID, remoteExec)
	if _, oerr := o.cfg.BundleStore.OverwritePreparedRehydrate(ctx, prepReh, remoteExec); oerr != nil {
		return failRepair(fmt.Errorf("overwrite workspace from snapshot %q: %w", snapID, oerr))
	}

	resolvedHomeDir = strings.TrimSpace(harnessHomeDir)
	if isModeB {
		if strings.TrimSpace(env.EgressProfile) != "" {
			if cerr := validateGatewayCAPath(agt.ID, entry.name, env.EgressProfile, sw.gatewayCAPath); cerr != nil {
				return failRepair(cerr)
			}
		}
		if resolvedHomeDir == "" {
			hd, herr := o.cfg.BundleStore.ResolveRemoteHarnessHomeDir(ctx, remoteExec)
			if herr != nil {
				return failRepair(fmt.Errorf("resolve harness home on recovered sandbox %q: %w", sandboxID, herr))
			}
			resolvedHomeDir = hd
		}
		hhOpts := harnessHomeOptionsForHarness(agt.Harness)
		if _, rerr := o.cfg.BundleStore.InitOrRehydrateHarnessHome(ctx, agt.ID, remoteExec, resolvedHomeDir, hhOpts...); rerr != nil {
			return failRepair(fmt.Errorf("re-apply harness home allowlist on recovered sandbox %q: %w", sandboxID, rerr))
		}
	}

	if strings.TrimSpace(execSpec.Sandbox.SetupScript) != "" {
		o.emitLifecyclePhase(agt.ID, PhaseHydrating, "running sandbox setup script after unclean recovery", agt.State, "hydrating", snapID)
		ran, serr := o.runRemoteSetupScript(ctx, agt, remoteExec, sandboxID, execSpec.Sandbox, true)
		if serr != nil {
			return failRepair(fmt.Errorf("run setup script after unclean recovery: %w", serr))
		}
		setupRan = ran
	}

	if ferr := o.cfg.Store.FinishSleepWakeFenced(fence, env.ID, WakePathUncleanRecovered, sw.held, o.now()); ferr != nil {
		if errors.Is(ferr, store.ErrLeaseLost) {
			o.checkLeaseLost(ferr)
			return false, "", "", ferr
		}
		return failRepair(fmt.Errorf("finish unclean recovery wake record: %w", ferr))
	}
	if uerr := o.cfg.Store.UpdateEnvironmentBindingFenced(fence, env.ID, sandboxID, remoteRef, "running", "", o.now()); uerr != nil {
		if errors.Is(uerr, store.ErrLeaseLost) {
			o.checkLeaseLost(uerr)
			return false, "", "", uerr
		}
		fmt.Fprintf(os.Stderr, "yoke: WARNING: mark recovered environment running for agent %s (sandbox=%s): %v\n",
			agt.ID, sandboxID, uerr)
	}
	if sw.swappedLease.HolderID != "" {
		_ = o.cfg.Store.ReleaseSessionLease(sw.swappedLease.SessionKey, sw.swappedLease.HolderID, sw.swappedLease.FenceToken)
	}
	o.emitSleepWakeEvent(agt, sandboxID, sw)
	return setupRan, resolvedHomeDir, "", nil
}

// envHasSleepRecord reports whether the environment carries tiered sleep state
// (the mirror columns of the generation record; cleared only by a recorded clean
// wake or a fallback).
func envHasSleepRecord(env store.Environment) bool {
	return strings.TrimSpace(env.SleepTier) != "" || strings.TrimSpace(env.FilesystemGenerationID) != ""
}

// envHasUntrustedSleepMarker reports whether env carries a tiered sleep record
// with no active generation: the durable "untrusted, must destroy" marker left
// when a fallback abandons its generations (or a crash lands between consume
// and FinishSleepWakeFenced). While this marker is present, the bound sandbox
// must never be snapshotted (doing so would launder an untrusted filesystem
// into Zone 1's trusted workspace snapshots); only a plain destroy is allowed.
// If env is snapshot_pending or degraded, callers record work_lost on destroy.
func (o *Orchestrator) envHasUntrustedSleepMarker(env store.Environment) bool {
	if !envHasSleepRecord(env) {
		return false
	}
	if o.cfg.Store == nil {
		return true
	}
	_, err := o.cfg.Store.ActiveSleepGeneration(env.ID)
	return err != nil
}

// sleepRecordStateMismatch handles a sandbox that the environment records as
// asleep at a tier but that sandbox.status reports in another definite state
// (running, stopped, crashed) or as not found. Such a sandbox is never adopted
// as-is (I6): its generations are abandoned (the record stays as the "must
// destroy" marker) and the caller destroys and rehydrates.
// It returns the fallback reason, or "" when there is nothing to do (no record,
// still suspended, or an indefinite poll result the existing logic handles).
func (o *Orchestrator) sleepRecordStateMismatch(fence store.LeaderFence, agt store.Agent, env store.Environment, sandboxID string, statusEv remote.StateEvent, pollErr error) (string, error) {
	if !envHasSleepRecord(env) || o.sleepMutants().skipStateMismatch {
		return "", nil
	}
	reason := ""
	switch {
	case pollErr != nil && isTypedSandboxNotFound(pollErr):
		reason = firstNonEmpty(strings.TrimSpace(env.SleepFallbackReason), FallbackStateLost)
	case pollErr != nil:
		return "", nil
	case statusEv.State == sandboxdriver.StateSuspended || statusEv.State == sandboxdriver.StateUnknown:
		return "", nil
	default:
		reason = firstNonEmpty(strings.TrimSpace(env.SleepFallbackReason), FallbackUnexpectedState)
	}
	out := sleepWakeOutcome{handled: true, decision: fallback(reason), tier: env.SleepTier, gen: env.FilesystemGenerationID}
	if err := o.finishSleepFallback(fence, agt, env, sandboxID, out); err != nil {
		return "", err
	}
	return reason, nil
}

// finishSleepFallback is the first half of a rehydrate fallback, run before the
// caller destroys the untrusted remains: every remaining generation is marked
// destroyed so nothing can ever resume it, while the environment's sleep record
// and holds are kept as the durable "untrusted, must destroy" marker. Only the
// final ClearSleepStateFenced after a successful destroy (ensureRemoteSandboxForTurn
// before it creates the replacement, or rewind after its destroy) removes them,
// so a crash or an early return before the destroy makes the next wake fall back
// again instead of adopting the sandbox.
func (o *Orchestrator) finishSleepFallback(fence store.LeaderFence, agt store.Agent, env store.Environment, sandboxID string, out sleepWakeOutcome) error {
	abandon := o.cfg.Store.AbandonSleepGenerationsFenced
	if o.sleepMutants().clearOnFallback { // mutation check only
		abandon = func(f store.LeaderFence, id string, now time.Time) error {
			return o.cfg.Store.ClearSleepStateFenced(f, id, WakePathRehydrateFallback, now)
		}
	}
	if err := abandon(fence, env.ID, o.now()); err != nil {
		if errors.Is(err, store.ErrLeaseLost) {
			o.checkLeaseLost(err)
		}
		return err
	}
	o.emitSleepWakeEvent(agt, sandboxID, out)
	return nil
}

// sleepFallbackBeforeDestroy runs the test-only crash point between a fallback
// decision and the destroy.
func (o *Orchestrator) sleepFallbackBeforeDestroy(agentID string) error {
	if hook := o.sleepMutants().fallbackBeforeDestroy; hook != nil {
		return hook(agentID)
	}
	return nil
}

func (o *Orchestrator) emitSleepWakeEvent(agt store.Agent, sandboxID string, out sleepWakeOutcome) {
	o.sleepMetrics.recordWakePath(out.decision.Path)
	payload := map[string]any{
		"sandbox_id":               sandboxID,
		"sleep_tier":               out.tier,
		"filesystem_generation_id": out.gen,
		"wake_path":                out.decision.Path,
		"setup_script":             out.decision.runsSetupScript(),
	}
	if out.decision.Reason != "" {
		payload["fallback_reason"] = out.decision.Reason
	}
	if out.decision.Demoted {
		payload["demoted"] = true
	}
	o.emitSleepEvent(EventTypeRemoteSleepWake, agt, payload)
	phase, detail := PhaseReady, "resumed remote sandbox from sleep tier "+out.tier
	envState := "running"
	if out.decision.recovered() {
		detail = "recovered remote sandbox after unclean shutdown; workspace restored from snapshot"
	} else if !out.decision.clean() {
		phase, detail, envState = PhaseBooting, "sleep tier resume refused ("+out.decision.Reason+"); recreating from verified snapshot", "hydrating"
	}
	o.emitSleepLifecycle(agt.ID, phase, detail, agt.State, envState, "", sleepLifecycleFields{
		Tier: out.tier, Generation: out.gen, WakePath: out.decision.Path, FallbackReason: out.decision.Reason,
	})
}
