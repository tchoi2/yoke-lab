package bwrap

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/redact"
	"github.com/tchoi2/yoke/internal/sandbox"
)

// Require modes accepted by GuardConfig.Require (the [sandbox] require setting).
const (
	RequireAuto  = "auto"
	RequireBwrap = "bwrap"
	RequireNone  = "none"
)

// Guard defaults.
const (
	// DefaultGuardStartupTimeout bounds the synchronous startup probe. Each check
	// has its own budget inside this bound; whatever does not finish is reported
	// transient and re-probed in the background instead of blocking startup.
	DefaultGuardStartupTimeout = 45 * time.Second
	// DefaultGuardReprobeTimeout bounds each background re-probe.
	DefaultGuardReprobeTimeout = 60 * time.Second
	// DefaultGuardBackoffInitial is the first delay before a background re-probe.
	DefaultGuardBackoffInitial = 2 * time.Second
	// DefaultGuardBackoffMax caps the re-probe delay after a transient failure.
	DefaultGuardBackoffMax = 60 * time.Second
	// DefaultGuardBackoffMaxDeterministic caps the re-probe delay while the host is
	// deterministically unsupported (changes there need operator action).
	DefaultGuardBackoffMaxDeterministic = 5 * time.Minute
)

// GuardConfig configures a Guard.
type GuardConfig struct {
	// Require is "auto" (default), "bwrap" or "none".
	Require string
	// Inner is the real jail provider (a *Provider in production, a fake in tests).
	Inner sandbox.Provider

	StartupTimeout          time.Duration
	ReprobeTimeout          time.Duration
	BackoffInitial          time.Duration
	BackoffMax              time.Duration
	BackoffMaxDeterministic time.Duration

	// Logf receives every isolation state transition; it defaults to stderr with a
	// "yoke serve: " prefix.
	Logf func(format string, args ...any)
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Guard owns the daemon's local I2 jail lifecycle. It probes host prerequisites at
// startup and classifies the result as supported, TRANSIENT (probe could not
// complete) or DETERMINISTIC (host lacks a prerequisite). A transient result never
// downgrades to I1: the Guard stays the active sandbox.Provider in an unverified
// state that refuses jailed launches fail-closed while a background loop re-probes
// with bounded exponential backoff until the jail verifies.
//
// Require semantics:
//   - "auto" (default): downgrade to advisory I1 ONLY when the startup probe is
//     deterministically unsupported; a transient result stays fail-closed.
//   - "bwrap": never downgrade; a deterministic failure leaves the jail unavailable
//     (fail-closed) and re-probing continues.
//   - "none": explicit advisory I1; nothing is probed.
//
// All methods are safe for concurrent use.
type Guard struct {
	cfg   GuardConfig
	inner sandbox.Provider

	mu      sync.RWMutex
	state   string
	reason  string
	report  sandbox.PrereqReport
	last    *sandbox.PrereqProbeResult
	probes  int
	nextAt  *time.Time
	started bool

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

var _ sandbox.Provider = (*Guard)(nil)

// NewGuard builds a Guard. Call Start before use and Close on shutdown.
func NewGuard(cfg GuardConfig) (*Guard, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Require))
	switch mode {
	case "":
		mode = RequireAuto
	case RequireAuto, RequireBwrap, RequireNone:
	default:
		return nil, fmt.Errorf("invalid sandbox require mode %q (expected auto, bwrap, or none)", cfg.Require)
	}
	cfg.Require = mode
	if mode != RequireNone && cfg.Inner == nil {
		return nil, fmt.Errorf("sandbox require=%s needs a bwrap provider", mode)
	}
	if cfg.StartupTimeout <= 0 {
		cfg.StartupTimeout = DefaultGuardStartupTimeout
	}
	if cfg.ReprobeTimeout <= 0 {
		cfg.ReprobeTimeout = DefaultGuardReprobeTimeout
	}
	if cfg.BackoffInitial <= 0 {
		cfg.BackoffInitial = DefaultGuardBackoffInitial
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = DefaultGuardBackoffMax
	}
	if cfg.BackoffMaxDeterministic <= 0 {
		cfg.BackoffMaxDeterministic = DefaultGuardBackoffMaxDeterministic
	}
	if cfg.Logf == nil {
		cfg.Logf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "yoke serve: "+format+"\n", args...)
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Guard{cfg: cfg, inner: cfg.Inner, state: sandbox.IsolationStateUnverified,
		reason: "sandbox prerequisites not probed yet"}, nil
}

func classifyReport(rep sandbox.PrereqReport) string {
	switch {
	case rep.Supported:
		return sandbox.ProbeOutcomeSupported
	case rep.Transient:
		return sandbox.ProbeOutcomeTransient
	default:
		return sandbox.ProbeOutcomeDeterministic
	}
}

func reportReason(rep sandbox.PrereqReport) string {
	missing := strings.Join(rep.Missing, ", ")
	detail := redact.ScrubLogSecrets(rep.Detail)
	if missing == "" {
		return detail
	}
	if detail == "" {
		return missing
	}
	return missing + ": " + detail
}

// reportBrief names only the failing prerequisites (full probe detail stays in
// IsolationStatus.LastProbe.Detail and in the transition logs).
func reportBrief(rep sandbox.PrereqReport) string {
	if len(rep.Missing) > 0 {
		return strings.Join(rep.Missing, ", ")
	}
	return redact.ScrubLogSecrets(rep.Detail)
}

// probe runs one bounded prerequisite probe and records it.
func (g *Guard) probe(ctx context.Context, bound time.Duration) (sandbox.PrereqReport, string, bool) {
	pctx, cancel := context.WithTimeout(ctx, bound)
	rep := g.inner.Prerequisites(pctx)
	cancel()
	if ctx.Err() != nil {
		// Shutting down: the result (typically a cancelled probe) is not a verdict.
		return rep, "", false
	}
	outcome := classifyReport(rep)
	now := g.cfg.Now()
	rep.Detail = redact.ScrubLogSecrets(rep.Detail)
	g.mu.Lock()
	g.report = rep
	g.probes++
	g.last = &sandbox.PrereqProbeResult{At: now, Outcome: outcome, Missing: append([]string(nil), rep.Missing...), Detail: rep.Detail}
	g.mu.Unlock()
	return rep, outcome, true
}

// Start runs the bounded startup probe synchronously, decides the initial state per
// the require mode, logs it, and (when verification is still pending) starts the
// background re-probe loop, which stops on ctx cancellation or Close.
func (g *Guard) Start(ctx context.Context) {
	g.mu.Lock()
	if g.started {
		g.mu.Unlock()
		return
	}
	g.started = true
	g.mu.Unlock()

	if g.cfg.Require == RequireNone {
		g.mu.Lock()
		g.state = sandbox.IsolationStateAdvisory
		g.reason = "sandbox.require=none: local jail enforcement explicitly disabled"
		g.mu.Unlock()
		g.cfg.Logf("isolation=I1 advisory mode (sandbox.require=none: explicit; no I2 jail enforced)")
		return
	}

	rep, outcome, ok := g.probe(ctx, g.cfg.StartupTimeout)
	if !ok {
		return
	}
	g.applyStartup(rep, outcome)

	g.mu.RLock()
	pending := g.state == sandbox.IsolationStateUnverified || g.state == sandbox.IsolationStateUnavailable
	g.mu.RUnlock()
	if !pending {
		return
	}
	lctx, cancel := context.WithCancel(ctx)
	g.mu.Lock()
	g.cancel = cancel
	g.mu.Unlock()
	g.wg.Add(1)
	go g.loop(lctx)
}

func (g *Guard) applyStartup(rep sandbox.PrereqReport, outcome string) {
	reason := reportReason(rep)
	g.mu.Lock()
	switch outcome {
	case sandbox.ProbeOutcomeSupported:
		g.state = sandbox.IsolationStateVerified
		g.reason = ""
		g.mu.Unlock()
		g.cfg.Logf("isolation=I2 sandbox=bwrap enabled (%s)", rep.Detail)
	case sandbox.ProbeOutcomeTransient:
		g.state = sandbox.IsolationStateUnverified
		g.reason = "transient prerequisite probe failure: " + reportBrief(rep)
		g.mu.Unlock()
		g.cfg.Logf("WARNING isolation=I2 UNVERIFIED (transient prerequisite probe failure, NOT downgrading to I1): %s; jailed launches are refused fail-closed until a background re-probe verifies the jail (require=%s)", reason, g.cfg.Require)
	default:
		if g.cfg.Require == RequireBwrap {
			g.state = sandbox.IsolationStateUnavailable
			g.reason = "I2 prerequisites unsupported: " + reportBrief(rep)
			g.mu.Unlock()
			g.cfg.Logf("ERROR sandbox.require=bwrap: I2 bwrap unavailable (%s); NOT downgrading to I1; jailed launches are refused fail-closed and the host is re-probed in the background", reason)
			return
		}
		g.state = sandbox.IsolationStateAdvisory
		g.reason = "I2 bwrap unsupported on this host: " + reportBrief(rep)
		g.mu.Unlock()
		g.cfg.Logf("isolation=I1 advisory mode (I2 bwrap unavailable: %s) [sandbox.require=auto: deterministic downgrade]", reason)
	}
}

func (g *Guard) loop(ctx context.Context) {
	defer g.wg.Done()
	delay := g.cfg.BackoffInitial
	for {
		maxDelay := g.cfg.BackoffMax
		g.mu.Lock()
		if g.state == sandbox.IsolationStateUnavailable {
			maxDelay = g.cfg.BackoffMaxDeterministic
		}
		if delay > maxDelay {
			delay = maxDelay
		}
		next := g.cfg.Now().Add(delay)
		g.nextAt = &next
		g.mu.Unlock()

		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}

		rep, outcome, ok := g.probe(ctx, g.cfg.ReprobeTimeout)
		if !ok {
			return
		}
		if g.applyReprobe(rep, outcome) {
			g.mu.Lock()
			g.nextAt = nil
			g.mu.Unlock()
			return
		}
		delay *= 2
	}
}

// applyReprobe records a background re-probe result and returns true once verified.
func (g *Guard) applyReprobe(rep sandbox.PrereqReport, outcome string) bool {
	reason := reportReason(rep)
	g.mu.Lock()
	prev := g.state
	switch outcome {
	case sandbox.ProbeOutcomeSupported:
		g.state = sandbox.IsolationStateVerified
		g.reason = ""
		n := g.probes
		g.mu.Unlock()
		g.cfg.Logf("isolation=I2 VERIFIED after background re-probe (probe #%d, was %s): jailed launches are enabled (%s)", n, prev, rep.Detail)
		return true
	case sandbox.ProbeOutcomeTransient:
		g.state = sandbox.IsolationStateUnverified
		g.reason = "transient prerequisite probe failure: " + reportBrief(rep)
		g.mu.Unlock()
		g.cfg.Logf("WARNING isolation=I2 still UNVERIFIED after re-probe (transient: %s); jailed launches remain refused fail-closed", reason)
	default:
		// The Guard is already the wired I2 provider, so a deterministic failure after
		// startup never silently becomes I1 (even under auto): it stays fail-closed
		// and visible until the host is fixed or the daemon is restarted.
		g.state = sandbox.IsolationStateUnavailable
		g.reason = "I2 prerequisites unsupported: " + reportBrief(rep)
		g.mu.Unlock()
		g.cfg.Logf("ERROR isolation=I2 UNAVAILABLE after re-probe (%s); NOT downgrading to I1; jailed launches remain refused fail-closed (restart with sandbox.require=none for explicit I1)", reason)
	}
	return false
}

// Close stops the background re-probe loop and waits for it to exit.
func (g *Guard) Close() {
	g.mu.Lock()
	cancel := g.cancel
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	g.wg.Wait()
}

// Sandbox returns the provider daemon components should be wired with: the Guard
// itself while the jail is committed (verified, unverified or unavailable), or nil
// in advisory I1 mode.
func (g *Guard) Sandbox() sandbox.Provider {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.state == sandbox.IsolationStateAdvisory {
		return nil
	}
	return g
}

// IsolationStatus returns a consistent snapshot of the live isolation state.
func (g *Guard) IsolationStatus() sandbox.IsolationStatus {
	g.mu.RLock()
	defer g.mu.RUnlock()
	st := sandbox.IsolationStatus{
		Require: g.cfg.Require,
		State:   g.state,
		Reason:  g.reason,
		Probes:  g.probes,
	}
	switch g.state {
	case sandbox.IsolationStateVerified:
		st.Level, st.Summary = "I2", "I2 verified"
	case sandbox.IsolationStateUnverified:
		st.Level, st.Summary, st.FailClosed = "I2", "I2 unverified (fail-closed)", true
	case sandbox.IsolationStateUnavailable:
		st.Level, st.Summary, st.FailClosed = "I2", "I2 unavailable (fail-closed)", true
	default:
		st.Level, st.Summary = "I1", "I1 advisory"
	}
	if g.last != nil {
		cp := *g.last
		cp.Missing = append([]string(nil), g.last.Missing...)
		st.LastProbe = &cp
	}
	if g.nextAt != nil && g.state != sandbox.IsolationStateVerified {
		n := *g.nextAt
		st.NextProbeAt = &n
	}
	return st
}

// Name implements sandbox.Provider.
func (g *Guard) Name() string { return "bwrap" }

// IsolationLevel implements sandbox.Provider. The Guard always commits to "I2"
// (the Guard is only wired in when the jail is the active provider), so adapters
// route every launch through Launch, which refuses until the jail is verified.
func (g *Guard) IsolationLevel() string { return "I2" }

// Prerequisites implements sandbox.Provider with the last probed report; it reports
// Supported only while the jail is verified.
func (g *Guard) Prerequisites(_ context.Context) sandbox.PrereqReport {
	g.mu.RLock()
	defer g.mu.RUnlock()
	rep := g.report
	if g.state != sandbox.IsolationStateVerified {
		rep.Supported = false
		if len(rep.Missing) == 0 {
			rep.Missing = []string{"sandbox_unverified"}
		}
		if rep.Detail == "" {
			rep.Detail = g.reason
		}
	}
	return rep
}

// Launch implements sandbox.Provider: it refuses fail-closed (ErrInsufficientIsolation)
// unless the jail is verified, then delegates to the real provider.
func (g *Guard) Launch(ctx context.Context, spec sandbox.LaunchSpec, argv []string) (sandbox.Handle, error) {
	st := g.IsolationStatus()
	if st.State != sandbox.IsolationStateVerified {
		last := "no probe completed"
		if st.LastProbe != nil {
			last = fmt.Sprintf("last probe %s at %s: %s", st.LastProbe.Outcome, st.LastProbe.At.UTC().Format(time.RFC3339), st.Reason)
		}
		return nil, fmt.Errorf("bwrap: sandbox prerequisites %s (require=%s; %s); refusing jailed launch fail-closed, no I1 fallback: %w: %w",
			st.State, st.Require, last, sandbox.ErrIsolationUnverified, sandbox.ErrInsufficientIsolation)
	}
	return g.inner.Launch(ctx, spec, argv)
}
