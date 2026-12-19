package sandboxdriver

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Sleep tiers. An empty string on a request means "driver default".
const (
	SleepTierHot  = "hot"
	SleepTierWarm = "warm"
	SleepTierCold = "cold"
)

// Failure domains a sleep tier is designed to survive (SleepTierAdvert.Survives).
const (
	SurvivesDriverRestart = "driver_restart"
	SurvivesNodeReboot    = "node_reboot"
	SurvivesNodeLoss      = "node_loss"
)

// Reasons a driver may give when it demotes a sandbox on its own initiative.
const (
	DemotionReasonMemoryPressure = "memory_pressure"
	DemotionReasonNodeDrain      = "node_drain"
)

// Demotion progress values carried by sandbox.state, sandbox.status and
// sandbox.list. A provider-initiated demotion is not instant, so it is announced
// when it starts (in_progress: tier and generation unchanged) and when it
// commits (committed: new tier and generation).
const (
	DemotionStateInProgress = "in_progress"
	DemotionStateCommitted  = "committed"
)

// Bounds on driver-supplied sleep-tier strings. Generation IDs and placement
// keys are opaque driver-minted tokens; they are length-bounded and restricted
// to printable ASCII so they are safe to store, log, and echo back.
const (
	MaxFilesystemGenerationIDLen = 256
	MaxPlacementKeyLen           = 256
	MaxStateErrorDetailLen       = 1024
	maxSleepTierAdverts          = 3
)

// GuestClockProbeArgv is the bounded exec.run probe a caller uses to read the
// guest wall clock in nanoseconds since the Unix epoch.
var GuestClockProbeArgv = []string{"date", "-u", "+%s%N"}

// SleepTierAdvert describes one sleep tier a driver implements. Latency and
// held-cost numbers are measured, informational, and never used for correctness.
type SleepTierAdvert struct {
	Tier                  string         `json:"tier"`
	ResumeP50Ms           float64        `json:"resume_p50_ms,omitempty"`
	ResumeP95Ms           float64        `json:"resume_p95_ms,omitempty"`
	SuspendP50Ms          float64        `json:"suspend_p50_ms,omitempty"`
	HeldMemoryBytesPerGiB int64          `json:"held_memory_bytes_per_gib,omitempty"`
	HeldDiskBytesPerGiB   int64          `json:"held_disk_bytes_per_gib,omitempty"`
	Survives              string         `json:"survives,omitempty"`
	MeasuredAt            time.Time      `json:"measured_at,omitempty,omitzero"`
	SampleCount           int            `json:"sample_count,omitempty"`
	Standby               *StandbyAdvert `json:"standby,omitempty"` // warm only
}

// StandbyAdvert describes the driver's warm standby-slot pool.
type StandbyAdvert struct {
	SlotsPerNode   int     `json:"slots_per_node"`
	ReplenishP50Ms float64 `json:"replenish_p50_ms,omitempty"`
}

// SleepTiersCapability is the optional capabilities.sleep_tiers object. A nil
// value (field absent on the wire) means "no tier support".
type SleepTiersCapability struct {
	Tiers               []SleepTierAdvert `json:"tiers"`
	DemoteWithoutResume bool              `json:"demote_without_resume,omitempty"`
	// DemotionFence reports that sandbox.suspend enforces
	// expected_filesystem_generation_id on demotion requests, refusing running
	// or mismatched-generation sandboxes with STATE_LOST instead of suspending
	// them. Zone 1 requires both demote_without_resume and demotion_fence before
	// issuing yoke-initiated demotions so older drivers that ignore unknown
	// fields cannot freeze a woken sandbox.
	DemotionFence    bool `json:"demotion_fence,omitempty"`
	FSCKRecovery     bool `json:"fsck_recovery,omitempty"`
	ClockResync      bool `json:"clock_resync,omitempty"`
	ReportsPlacement bool `json:"reports_placement,omitempty"`
	ReportsHeldCost  bool `json:"reports_held_cost,omitempty"`
}

// StateErrorData is the structured data payload of STATE_LOST, STATE_CORRUPT,
// and STATE_UNCLEAN errors.
type StateErrorData struct {
	Tier                   string `json:"tier,omitempty"`
	FilesystemGenerationID string `json:"filesystem_generation_id,omitempty"`
	Detail                 string `json:"detail,omitempty"`
}

// StateError wraps one of ErrStateLost, ErrStateCorrupt, or ErrStateUnclean with
// its structured data. ErrorToRPC maps it to the matching code with Data set.
type StateError struct {
	Kind error
	Data StateErrorData
}

func (e *StateError) Error() string {
	if e == nil || e.Kind == nil {
		return ""
	}
	if e.Data.Detail == "" {
		return e.Kind.Error()
	}
	return e.Kind.Error() + ": " + e.Data.Detail
}

// Unwrap returns the sentinel so errors.Is(err, ErrStateLost) and friends work.
func (e *StateError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Kind
}

// stateErrorCode maps a sentinel to its wire code; ok is false for any other error.
func stateErrorCode(kind error) (int, bool) {
	switch {
	case errors.Is(kind, ErrStateLost):
		return ErrCodeStateLost, true
	case errors.Is(kind, ErrStateCorrupt):
		return ErrCodeStateCorrupt, true
	case errors.Is(kind, ErrStateUnclean):
		return ErrCodeStateUnclean, true
	default:
		return 0, false
	}
}

func isStateErrorCode(code int) bool {
	switch code {
	case ErrCodeStateLost, ErrCodeStateCorrupt, ErrCodeStateUnclean:
		return true
	default:
		return false
	}
}

// stateErrorToRPC builds the wire error for a StateError. A StateError whose Kind
// is not one of the three sentinels is a programming error and maps to Internal
// without leaking data. The detail is bounded in both Data and Message (the
// message is rebuilt from the truncated detail), so a handler cannot emit an
// unbounded error.
func stateErrorToRPC(err error, se *StateError) *RPCError {
	code, ok := stateErrorCode(se.Kind)
	if !ok {
		return &RPCError{Code: ErrCodeInternal, Message: truncateString(err.Error(), MaxStateErrorDetailLen)}
	}
	data := se.Data
	data.Detail = truncateString(data.Detail, MaxStateErrorDetailLen)
	bounded := &StateError{Kind: se.Kind, Data: data}
	return &RPCError{Code: code, Message: bounded.Error(), Data: data}
}

// DecodeStateErrorData recovers the structured data of a STATE_LOST,
// STATE_CORRUPT, or STATE_UNCLEAN error on the client side. ok is false when err
// is not one of the three, carries no data, or carries data that is malformed
// (unknown tier, oversized or non-printable generation ID). The returned Detail
// is truncated to MaxStateErrorDetailLen.
func DecodeStateErrorData(err error) (StateErrorData, bool) {
	var se *StateError
	if errors.As(err, &se) {
		if _, ok := stateErrorCode(se.Kind); !ok {
			return StateErrorData{}, false
		}
		return sanitizeStateErrorData(se.Data)
	}
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr == nil || !isStateErrorCode(rpcErr.Code) || rpcErr.Data == nil {
		return StateErrorData{}, false
	}
	raw, merr := json.Marshal(rpcErr.Data)
	if merr != nil {
		return StateErrorData{}, false
	}
	var data StateErrorData
	if uerr := json.Unmarshal(raw, &data); uerr != nil {
		return StateErrorData{}, false
	}
	return sanitizeStateErrorData(data)
}

func sanitizeStateErrorData(d StateErrorData) (StateErrorData, bool) {
	if d.Tier != "" && !IsValidSleepTier(d.Tier) {
		return StateErrorData{}, false
	}
	if d.FilesystemGenerationID != "" && validateOpaqueID("filesystem_generation_id", d.FilesystemGenerationID, MaxFilesystemGenerationIDLen) != nil {
		return StateErrorData{}, false
	}
	d.Detail = truncateString(d.Detail, MaxStateErrorDetailLen)
	return d, true
}

func truncateString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	// Do not split a multi-byte UTF-8 sequence.
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut]
}

// IsValidSleepTier reports whether tier is exactly "hot", "warm", or "cold".
// Whitespace-padded, differently cased, and empty values are rejected.
func IsValidSleepTier(tier string) bool {
	switch tier {
	case SleepTierHot, SleepTierWarm, SleepTierCold:
		return true
	default:
		return false
	}
}

// SleepTierRank orders tiers by how much node state they hold: hot=3, warm=2,
// cold=1. An unknown tier ranks 0.
func SleepTierRank(tier string) int {
	switch tier {
	case SleepTierHot:
		return 3
	case SleepTierWarm:
		return 2
	case SleepTierCold:
		return 1
	default:
		return 0
	}
}

func isValidSurvives(s string) bool {
	switch s {
	case "", SurvivesDriverRestart, SurvivesNodeReboot, SurvivesNodeLoss:
		return true
	default:
		return false
	}
}

func isValidDemotionReason(s string) bool {
	switch s {
	case "", DemotionReasonMemoryPressure, DemotionReasonNodeDrain:
		return true
	default:
		return false
	}
}

// Advertises reports whether c advertises tier. It is safe on a nil receiver
// (no capability object means no tier).
func (c *SleepTiersCapability) Advertises(tier string) bool {
	if c == nil {
		return false
	}
	for _, t := range c.Tiers {
		if t.Tier == tier {
			return true
		}
	}
	return false
}

// validateOpaqueID checks a driver-minted opaque token: non-empty, bounded, and
// printable ASCII without spaces.
func validateOpaqueID(field, v string, max int) error {
	if v == "" {
		return fmt.Errorf("%s is empty", field)
	}
	if len(v) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= 0x20 || v[i] >= 0x7f {
			return fmt.Errorf("%s contains a non-printable or non-ASCII byte", field)
		}
	}
	return nil
}

// validateOptionalOpaqueID is validateOpaqueID that also accepts an empty value.
func validateOptionalOpaqueID(field, v string, max int) error {
	if v == "" {
		return nil
	}
	return validateOpaqueID(field, v, max)
}

func nonNegFloat(field string, v float64) error {
	// v != v is the NaN check; JSON cannot carry NaN or Inf, but programmatic
	// callers can.
	if v != v || v < 0 || v > 1e18 {
		return fmt.Errorf("%s must be a finite non-negative number", field)
	}
	return nil
}

// ValidateSleepTiersCapability checks a handshake sleep_tiers object. A nil
// object is valid (no tier support). Every rule fails closed: an unknown tier,
// duplicate tier, unknown survives value, a standby pool on a non-warm tier, or
// a negative number makes the whole capability malformed.
func ValidateSleepTiersCapability(c *SleepTiersCapability) error {
	if c == nil {
		return nil
	}
	if len(c.Tiers) > maxSleepTierAdverts {
		return fmt.Errorf("sleep_tiers.tiers has %d entries, max %d", len(c.Tiers), maxSleepTierAdverts)
	}
	seen := make(map[string]bool, len(c.Tiers))
	for i, t := range c.Tiers {
		if !IsValidSleepTier(t.Tier) {
			return fmt.Errorf("sleep_tiers.tiers[%d].tier %q is not a known sleep tier", i, t.Tier)
		}
		if seen[t.Tier] {
			return fmt.Errorf("sleep_tiers.tiers has duplicate tier %q", t.Tier)
		}
		seen[t.Tier] = true
		if !isValidSurvives(t.Survives) {
			return fmt.Errorf("sleep_tiers.tiers[%d].survives %q is not a known value", i, t.Survives)
		}
		if err := nonNegFloat(fmt.Sprintf("sleep_tiers.tiers[%d].resume_p50_ms", i), t.ResumeP50Ms); err != nil {
			return err
		}
		if err := nonNegFloat(fmt.Sprintf("sleep_tiers.tiers[%d].resume_p95_ms", i), t.ResumeP95Ms); err != nil {
			return err
		}
		if err := nonNegFloat(fmt.Sprintf("sleep_tiers.tiers[%d].suspend_p50_ms", i), t.SuspendP50Ms); err != nil {
			return err
		}
		if t.HeldMemoryBytesPerGiB < 0 || t.HeldDiskBytesPerGiB < 0 {
			return fmt.Errorf("sleep_tiers.tiers[%d] held bytes per GiB must be non-negative", i)
		}
		if t.SampleCount < 0 {
			return fmt.Errorf("sleep_tiers.tiers[%d].sample_count must be non-negative", i)
		}
		if t.Standby != nil {
			if t.Tier != SleepTierWarm {
				return fmt.Errorf("sleep_tiers.tiers[%d].standby is only valid on the warm tier", i)
			}
			if t.Standby.SlotsPerNode < 0 {
				return fmt.Errorf("sleep_tiers.tiers[%d].standby.slots_per_node must be non-negative", i)
			}
			if err := nonNegFloat(fmt.Sprintf("sleep_tiers.tiers[%d].standby.replenish_p50_ms", i), t.Standby.ReplenishP50Ms); err != nil {
				return err
			}
		}
	}
	return nil
}

func cloneSleepTiersCapability(c *SleepTiersCapability) *SleepTiersCapability {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Tiers = make([]SleepTierAdvert, len(c.Tiers))
	for i, t := range c.Tiers {
		cp.Tiers[i] = t
		if t.Standby != nil {
			sb := *t.Standby
			cp.Tiers[i].Standby = &sb
		}
	}
	return &cp
}

func validateCommonHeld(mem, disk int64, placement string, standbyFree *int) error {
	if mem < 0 || disk < 0 {
		return errors.New("held_memory_bytes and held_disk_bytes must be non-negative")
	}
	if err := validateOptionalOpaqueID("placement_key", placement, MaxPlacementKeyLen); err != nil {
		return err
	}
	if standbyFree != nil && *standbyFree < 0 {
		return errors.New("standby_slots_free must be non-negative")
	}
	return nil
}

// ValidateSuspendReq checks the request side of sandbox.suspend: an empty tier
// ("driver default") or exactly one known tier, and an optional bounded
// expected_filesystem_generation_id when used as a fenced demotion.
func ValidateSuspendReq(req SuspendSandboxReq) error {
	if req.Tier != "" && !IsValidSleepTier(req.Tier) {
		return fmt.Errorf("%w: unknown sleep tier %q", ErrInvalidParams, req.Tier)
	}
	if err := validateOptionalOpaqueID("expected_filesystem_generation_id", req.ExpectedFilesystemGenerationID, MaxFilesystemGenerationIDLen); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidParams, err)
	}
	return nil
}

// ValidateResumeReq checks the request side of sandbox.resume.
func ValidateResumeReq(req ResumeSandboxReq) error {
	if err := validateOptionalOpaqueID("expected_filesystem_generation_id", req.ExpectedFilesystemGenerationID, MaxFilesystemGenerationIDLen); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidParams, err)
	}
	return nil
}

// ValidateSuspendResp checks a sandbox.suspend response against its request. A
// legacy response (no tier, no generation) to a request with no tier is valid. A
// non-empty request tier requires the response to report exactly that tier (a
// driver must not substitute another) and a non-empty generation.
func ValidateSuspendResp(req SuspendSandboxReq, resp SuspendSandboxResp) error {
	if err := ValidateSuspendReq(req); err != nil {
		return err
	}
	if req.Tier != "" && resp.Tier == "" {
		return fmt.Errorf("sandbox.suspend response omitted tier for requested tier %q", req.Tier)
	}
	if resp.Tier != "" {
		if !IsValidSleepTier(resp.Tier) {
			return fmt.Errorf("sandbox.suspend response tier %q is not a known sleep tier", resp.Tier)
		}
		if req.Tier != "" && resp.Tier != req.Tier {
			return fmt.Errorf("sandbox.suspend response tier %q does not equal requested tier %q", resp.Tier, req.Tier)
		}
		if resp.State != StateSuspended {
			return fmt.Errorf("sandbox.suspend response state %q, want %q", resp.State, StateSuspended)
		}
		if err := validateOpaqueID("filesystem_generation_id", resp.FilesystemGenerationID, MaxFilesystemGenerationIDLen); err != nil {
			return fmt.Errorf("sandbox.suspend response: %w", err)
		}
	} else if err := validateOptionalOpaqueID("filesystem_generation_id", resp.FilesystemGenerationID, MaxFilesystemGenerationIDLen); err != nil {
		return fmt.Errorf("sandbox.suspend response: %w", err)
	}
	if err := validateCommonHeld(resp.HeldMemoryBytes, resp.HeldDiskBytes, resp.PlacementKey, resp.StandbySlotsFree); err != nil {
		return fmt.Errorf("sandbox.suspend response: %w", err)
	}
	return nil
}

// ValidateResumeResp checks a sandbox.resume response against its request. It
// never accepts a repair the request did not authorize: recovered_from_unclean_shutdown
// is valid only when the request set allow_fsck_recovery, and a repaired resume
// is always a boot from disk (resumed_from_tier cold) with a new generation.
func ValidateResumeResp(req ResumeSandboxReq, resp ResumeSandboxResp) error {
	if err := ValidateResumeReq(req); err != nil {
		return err
	}
	if resp.ResumedFromTier != "" {
		if !IsValidSleepTier(resp.ResumedFromTier) {
			return fmt.Errorf("sandbox.resume response resumed_from_tier %q is not a known sleep tier", resp.ResumedFromTier)
		}
		if resp.State != StateRunning {
			return fmt.Errorf("sandbox.resume response state %q, want %q", resp.State, StateRunning)
		}
	}
	if err := validateOptionalOpaqueID("filesystem_generation_id", resp.FilesystemGenerationID, MaxFilesystemGenerationIDLen); err != nil {
		return fmt.Errorf("sandbox.resume response: %w", err)
	}
	if err := validateOptionalOpaqueID("placement_key", resp.PlacementKey, MaxPlacementKeyLen); err != nil {
		return fmt.Errorf("sandbox.resume response: %w", err)
	}
	if resp.RecoveredFromUncleanShutdown {
		if !req.AllowFSCKRecovery {
			return errors.New("sandbox.resume response reports an unclean-shutdown repair the request did not allow")
		}
		if resp.ResumedFromTier != SleepTierCold {
			return fmt.Errorf("sandbox.resume repaired resume must report resumed_from_tier %q, got %q", SleepTierCold, resp.ResumedFromTier)
		}
		if resp.FilesystemGenerationID == "" {
			return errors.New("sandbox.resume repaired resume must report a new filesystem_generation_id")
		}
		if req.ExpectedFilesystemGenerationID != "" && resp.FilesystemGenerationID == req.ExpectedFilesystemGenerationID {
			return errors.New("sandbox.resume repaired resume reused the expected filesystem_generation_id")
		}
	}
	return nil
}

type sleepView struct {
	tier, generation, placement, reason string
	mem, disk                           int64
	standbyFree                         *int
	demotionState, demotionTarget       string
	demotionStarted                     time.Time
}

// validate applies the rules shared by sandbox.status, sandbox.list, and
// sandbox.state sleep fields. All fields are optional; a view with none set is valid.
func (v sleepView) validate() error {
	if v.tier != "" && !IsValidSleepTier(v.tier) {
		return fmt.Errorf("tier %q is not a known sleep tier", v.tier)
	}
	if err := validateOptionalOpaqueID("filesystem_generation_id", v.generation, MaxFilesystemGenerationIDLen); err != nil {
		return err
	}
	if err := validateCommonHeld(v.mem, v.disk, v.placement, v.standbyFree); err != nil {
		return err
	}
	if !isValidDemotionReason(v.reason) {
		return fmt.Errorf("reason %q is not a known demotion reason", v.reason)
	}
	switch v.demotionState {
	case "":
		if v.demotionTarget != "" || !v.demotionStarted.IsZero() {
			return errors.New("demotion_target_tier and demotion_started_at require demotion_state")
		}
	case DemotionStateInProgress, DemotionStateCommitted:
		if !IsValidSleepTier(v.demotionTarget) {
			return fmt.Errorf("demotion_target_tier %q is not a known sleep tier", v.demotionTarget)
		}
		if v.tier != "" {
			switch v.demotionState {
			case DemotionStateInProgress:
				// Tier and generation are unchanged while data moves; the target must be lower.
				if SleepTierRank(v.demotionTarget) >= SleepTierRank(v.tier) {
					return fmt.Errorf("demotion_target_tier %q is not lower than tier %q", v.demotionTarget, v.tier)
				}
			case DemotionStateCommitted:
				if v.demotionTarget != v.tier {
					return fmt.Errorf("committed demotion_target_tier %q does not equal tier %q", v.demotionTarget, v.tier)
				}
			}
		}
		if v.demotionState == DemotionStateInProgress && v.demotionStarted.IsZero() {
			return errors.New("in_progress demotion requires demotion_started_at")
		}
		if v.demotionState == DemotionStateInProgress && v.generation == "" {
			return errors.New("in_progress demotion requires filesystem_generation_id")
		}
		if v.demotionState == DemotionStateCommitted && v.generation == "" {
			return errors.New("committed demotion requires filesystem_generation_id")
		}
	default:
		return fmt.Errorf("demotion_state %q is not a known value", v.demotionState)
	}
	return nil
}

// ValidateStatusSandboxResp checks the optional sleep-tier fields of a
// sandbox.status response.
func ValidateStatusSandboxResp(resp StatusSandboxResp) error {
	err := sleepView{
		tier: resp.SleepTier, generation: resp.FilesystemGenerationID, placement: resp.PlacementKey,
		mem: resp.HeldMemoryBytes, disk: resp.HeldDiskBytes, standbyFree: resp.StandbySlotsFree,
		demotionState: resp.DemotionState, demotionTarget: resp.DemotionTargetTier, demotionStarted: resp.DemotionStartedAt,
	}.validate()
	if err != nil {
		return fmt.Errorf("sandbox.status response: %w", err)
	}
	return nil
}

// ValidateListedSandbox checks the optional sleep-tier fields of one sandbox.list entry.
func ValidateListedSandbox(l ListedSandbox) error {
	err := sleepView{
		tier: l.SleepTier, generation: l.FilesystemGenerationID, placement: l.PlacementKey,
		mem: l.HeldMemoryBytes, disk: l.HeldDiskBytes, standbyFree: l.StandbySlotsFree,
		demotionState: l.DemotionState, demotionTarget: l.DemotionTargetTier, demotionStarted: l.DemotionStartedAt,
	}.validate()
	if err != nil {
		return fmt.Errorf("sandbox.list entry %q: %w", l.SandboxID, err)
	}
	return nil
}

// ValidateSandboxStateNotif checks the optional sleep-tier fields of a
// sandbox.state notification.
func ValidateSandboxStateNotif(n SandboxStateNotif) error {
	err := sleepView{
		tier: n.SleepTier, generation: n.FilesystemGenerationID, placement: n.PlacementKey, reason: n.Reason,
		mem: n.HeldMemoryBytes, disk: n.HeldDiskBytes,
		demotionState: n.DemotionState, demotionTarget: n.DemotionTargetTier, demotionStarted: n.DemotionStartedAt,
	}.validate()
	if err != nil {
		return fmt.Errorf("sandbox.state notification: %w", err)
	}
	return nil
}

// stripListedSleepFields clears every optional sleep-tier field of a list entry.
func stripListedSleepFields(l ListedSandbox) ListedSandbox {
	l.SleepTier = ""
	l.FilesystemGenerationID = ""
	l.HeldMemoryBytes = 0
	l.HeldDiskBytes = 0
	l.PlacementKey = ""
	l.StandbySlotsFree = nil
	l.DemotionState = ""
	l.DemotionTargetTier = ""
	l.DemotionStartedAt = time.Time{}
	return l
}

// stripSleepFields clears every optional sleep-tier field of a notification,
// leaving the authoritative state transition intact.
func stripSleepFields(n SandboxStateNotif) SandboxStateNotif {
	n.SleepTier = ""
	n.FilesystemGenerationID = ""
	n.Reason = ""
	n.PlacementKey = ""
	n.HeldMemoryBytes = 0
	n.HeldDiskBytes = 0
	n.DemotionState = ""
	n.DemotionTargetTier = ""
	n.DemotionStartedAt = time.Time{}
	return n
}
