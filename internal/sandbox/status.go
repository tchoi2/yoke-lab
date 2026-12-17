package sandbox

import "time"

// Runtime isolation states reported by IsolationStatus.State.
const (
	// IsolationStateVerified: the local I2 jail's prerequisites were probed and
	// satisfied; jailed launches proceed.
	IsolationStateVerified = "verified"
	// IsolationStateUnverified: a probe could not complete (timeout or host-load
	// stall). The jail stays the active provider and jailed launches are REFUSED
	// fail-closed while a background re-probe retries; it never means I1.
	IsolationStateUnverified = "unverified"
	// IsolationStateUnavailable: the host deterministically lacks an I2 prerequisite
	// but the operator pinned the jail (require = "bwrap") or the daemon already
	// committed to it, so launches are refused fail-closed and re-probing continues.
	IsolationStateUnavailable = "unavailable"
	// IsolationStateAdvisory: no local jail is enforced (require = "none", or
	// require = "auto" on a host deterministically lacking I2); I1 advisory mode.
	IsolationStateAdvisory = "advisory"
)

// Prereq probe outcomes reported by PrereqProbeResult.Outcome.
const (
	ProbeOutcomeSupported     = "supported"
	ProbeOutcomeTransient     = "transient"
	ProbeOutcomeDeterministic = "deterministic"
)

// PrereqProbeResult is the last completed host prerequisite probe.
type PrereqProbeResult struct {
	At      time.Time `json:"at"`
	Outcome string    `json:"outcome"`
	Missing []string  `json:"missing,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

// IsolationStatus is the live local runtime isolation state of the daemon, surfaced
// by `yoke status`, GET /v1/status and the Web UI.
type IsolationStatus struct {
	// Require is the configured [sandbox] require mode: "auto", "bwrap" or "none".
	Require string `json:"require"`
	// State is one of the IsolationState* constants.
	State string `json:"state"`
	// Level is the placement isolation level this daemon commits to ("I2" while the
	// jail is the active provider, even when unverified; "I1" in advisory mode).
	Level string `json:"level"`
	// Summary is a short human label such as "I2 verified" or "I2 unverified (fail-closed)".
	Summary string `json:"summary"`
	// FailClosed is true while jailed launches are being refused.
	FailClosed bool `json:"fail_closed"`
	// Reason explains a non-verified state.
	Reason string `json:"reason,omitempty"`
	// LastProbe is the most recent completed prerequisite probe.
	LastProbe *PrereqProbeResult `json:"last_probe,omitempty"`
	// Probes counts completed prerequisite probes (startup plus background re-probes).
	Probes int `json:"probes"`
	// NextProbeAt is when the background re-probe runs next (unset when not re-probing).
	NextProbeAt *time.Time `json:"next_probe_at,omitempty"`
}
