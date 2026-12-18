package bwrap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

// scriptedProvider is an injectable fake prerequisite runner and jail provider.
type scriptedProvider struct {
	mu       sync.Mutex
	probe    func(n int) sandbox.PrereqReport // n is the 1-based probe number
	probes   int
	launches int
}

func (s *scriptedProvider) Name() string           { return "bwrap" }
func (s *scriptedProvider) IsolationLevel() string { return "I2" }
func (s *scriptedProvider) Prerequisites(ctx context.Context) sandbox.PrereqReport {
	s.mu.Lock()
	s.probes++
	n := s.probes
	s.mu.Unlock()
	return s.probe(n)
}
func (s *scriptedProvider) Launch(context.Context, sandbox.LaunchSpec, []string) (sandbox.Handle, error) {
	s.mu.Lock()
	s.launches++
	s.mu.Unlock()
	return nil, nil
}
func (s *scriptedProvider) counts() (probes, launches int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.probes, s.launches
}

func okReport() sandbox.PrereqReport {
	return sandbox.PrereqReport{Supported: true, Detail: "all checks present"}
}

func transientReport() sandbox.PrereqReport {
	return sandbox.PrereqReport{Missing: []string{"systemd_user"}, Transient: true,
		Detail: "systemd_user=unverified(user manager probe timed out (unverified))"}
}

func deterministicReport() sandbox.PrereqReport {
	return sandbox.PrereqReport{Missing: []string{"bwrap_binary"}, Detail: "bwrap_binary=missing(not found)"}
}

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) logf(format string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, strings.TrimSpace(fmt.Sprintf(format, args...)))
	l.mu.Unlock()
}
func (l *logSink) joined() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// waitForLog blocks until a logged line contains sub. Guard logs transition lines
// after releasing its lock, so a state flip is visible before its log line is; tests
// that assert on a transition log must wait for it rather than read the sink right
// after waitForState returns.
func (l *logSink) waitForLog(t *testing.T, sub string) string {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		logs := l.joined()
		if strings.Contains(logs, sub) {
			return logs
		}
		if time.Now().After(deadline) {
			t.Fatalf("transition log never contained %q:\n%s", sub, logs)
		}
		time.Sleep(time.Millisecond)
	}
}

func newTestGuard(t *testing.T, require string, inner sandbox.Provider, sink *logSink) *Guard {
	t.Helper()
	g, err := NewGuard(GuardConfig{
		Require:                 require,
		Inner:                   inner,
		BackoffInitial:          time.Millisecond,
		BackoffMax:              2 * time.Millisecond,
		BackoffMaxDeterministic: 2 * time.Millisecond,
		Logf:                    sink.logf,
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	t.Cleanup(g.Close)
	return g
}

func waitForState(t *testing.T, g *Guard, want string) sandbox.IsolationStatus {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		st := g.IsolationStatus()
		if st.State == want {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("guard never reached state %q (now %+v)", want, st)
		}
		time.Sleep(time.Millisecond)
	}
}

func mustRefuse(t *testing.T, g *Guard, wantSub string) {
	t.Helper()
	h, err := g.Launch(context.Background(), sandbox.LaunchSpec{}, []string{"/bin/true"})
	if err == nil || h != nil {
		t.Fatalf("Launch while not verified = (%v, %v), want fail-closed refusal", h, err)
	}
	if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
		t.Fatalf("refusal %v does not wrap ErrInsufficientIsolation", err)
	}
	if !errors.Is(err, sandbox.ErrIsolationUnverified) {
		t.Fatalf("refusal %v does not wrap ErrIsolationUnverified (retryable)", err)
	}
	if !strings.Contains(err.Error(), wantSub) {
		t.Fatalf("refusal %q does not mention %q", err.Error(), wantSub)
	}
}

// (a) A timing-out (transient) probe never downgrades to I1: the jail stays the active
// provider, launches are refused fail-closed, and a background re-probe verifies it.
func TestGuardTransientProbeStaysFailClosedThenRecovers(t *testing.T) {
	release := make(chan struct{})
	inner := &scriptedProvider{}
	inner.probe = func(n int) sandbox.PrereqReport {
		if n < 3 {
			return transientReport()
		}
		<-release // hold the third probe until the test has observed the unverified state
		return okReport()
	}
	sink := &logSink{}
	g := newTestGuard(t, RequireAuto, inner, sink)
	g.Start(context.Background())

	if g.Sandbox() == nil {
		t.Fatal("transient startup probe downgraded to I1 (Sandbox() == nil); must stay the I2 provider")
	}
	st := g.IsolationStatus()
	if st.State != sandbox.IsolationStateUnverified || st.Level != "I2" || !st.FailClosed {
		t.Fatalf("status after transient startup = %+v, want I2 unverified fail-closed", st)
	}
	if st.LastProbe == nil || st.LastProbe.Outcome != sandbox.ProbeOutcomeTransient || len(st.LastProbe.Missing) != 1 {
		t.Fatalf("last probe = %+v, want transient with missing systemd_user", st.LastProbe)
	}
	if got := g.IsolationLevel(); got != "I2" {
		t.Fatalf("IsolationLevel = %q, want I2", got)
	}
	if rep := g.Prerequisites(context.Background()); rep.Supported {
		t.Fatalf("Prerequisites reported Supported while unverified: %+v", rep)
	}
	mustRefuse(t, g, "unverified")
	if _, launches := inner.counts(); launches != 0 {
		t.Fatalf("inner provider launched %d time(s) while unverified", launches)
	}

	close(release)
	st = waitForState(t, g, sandbox.IsolationStateVerified)
	if st.Level != "I2" || st.FailClosed || st.LastProbe.Outcome != sandbox.ProbeOutcomeSupported {
		t.Fatalf("status after recovery = %+v", st)
	}
	if _, err := g.Launch(context.Background(), sandbox.LaunchSpec{}, []string{"/bin/true"}); err != nil {
		t.Fatalf("Launch after recovery: %v", err)
	}
	if _, launches := inner.counts(); launches != 1 {
		t.Fatalf("inner launches = %d, want 1", launches)
	}
	// The VERIFIED line is logged after the state flips (outside the guard lock).
	sink.waitForLog(t, "VERIFIED after background re-probe")
	logs := sink.joined()
	for _, want := range []string{"UNVERIFIED", "NOT downgrading to I1", "VERIFIED after background re-probe"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("transition log missing %q:\n%s", want, logs)
		}
	}
}

// (b) A deterministic unsupported result under require=auto downgrades to I1.
func TestGuardAutoDeterministicDowngradesToAdvisory(t *testing.T) {
	inner := &scriptedProvider{probe: func(int) sandbox.PrereqReport { return deterministicReport() }}
	sink := &logSink{}
	g := newTestGuard(t, RequireAuto, inner, sink)
	g.Start(context.Background())

	if g.Sandbox() != nil {
		t.Fatal("auto + deterministic unsupported must yield no jail provider (I1)")
	}
	st := g.IsolationStatus()
	if st.State != sandbox.IsolationStateAdvisory || st.Level != "I1" || st.FailClosed {
		t.Fatalf("status = %+v, want I1 advisory", st)
	}
	if !strings.Contains(st.Reason, "bwrap_binary") {
		t.Fatalf("reason %q must name the missing check", st.Reason)
	}
	if st.LastProbe == nil || st.LastProbe.Outcome != sandbox.ProbeOutcomeDeterministic {
		t.Fatalf("last probe = %+v, want deterministic", st.LastProbe)
	}
	if st.NextProbeAt != nil {
		t.Fatal("advisory auto downgrade must not schedule re-probes")
	}
	if !strings.Contains(sink.joined(), "I1 advisory") {
		t.Fatalf("missing downgrade log:\n%s", sink.joined())
	}
	g.Close()
	if probes, _ := inner.counts(); probes != 1 {
		t.Fatalf("probes = %d, want exactly the startup probe", probes)
	}
}

// (c) require=bwrap never downgrades on a deterministic failure, refuses launches,
// keeps re-probing, and recovers when the prerequisite later becomes healthy.
func TestGuardRequireBwrapNeverDowngradesAndRecovers(t *testing.T) {
	healthy := make(chan struct{})
	inner := &scriptedProvider{}
	inner.probe = func(int) sandbox.PrereqReport {
		select {
		case <-healthy:
			return okReport()
		default:
			return deterministicReport()
		}
	}
	sink := &logSink{}
	g := newTestGuard(t, RequireBwrap, inner, sink)
	g.Start(context.Background())

	if g.Sandbox() == nil {
		t.Fatal("require=bwrap downgraded to I1")
	}
	st := g.IsolationStatus()
	if st.State != sandbox.IsolationStateUnavailable || st.Level != "I2" || !st.FailClosed || st.Require != "bwrap" {
		t.Fatalf("status = %+v, want I2 unavailable fail-closed", st)
	}
	mustRefuse(t, g, "unavailable")

	// It keeps re-probing while the host stays unsupported.
	deadline := time.Now().Add(30 * time.Second)
	for {
		if probes, _ := inner.counts(); probes >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background re-probe did not keep running under require=bwrap")
		}
		time.Sleep(time.Millisecond)
	}
	if g.Sandbox() == nil || g.IsolationStatus().State == sandbox.IsolationStateAdvisory {
		t.Fatal("deterministic re-probe downgraded to I1")
	}

	close(healthy)
	waitForState(t, g, sandbox.IsolationStateVerified)
	if _, err := g.Launch(context.Background(), sandbox.LaunchSpec{}, []string{"/bin/true"}); err != nil {
		t.Fatalf("Launch after recovery: %v", err)
	}
	if !strings.Contains(sink.joined(), "sandbox.require=bwrap") {
		t.Fatalf("missing explicit refusal log:\n%s", sink.joined())
	}
}

// A deterministic failure that appears AFTER the daemon wired the jail (auto, started
// unverified) stays fail-closed; it never silently becomes I1.
func TestGuardAutoLateDeterministicStaysFailClosed(t *testing.T) {
	inner := &scriptedProvider{}
	inner.probe = func(n int) sandbox.PrereqReport {
		if n == 1 {
			return transientReport()
		}
		return deterministicReport()
	}
	g := newTestGuard(t, RequireAuto, inner, &logSink{})
	g.Start(context.Background())
	st := waitForState(t, g, sandbox.IsolationStateUnavailable)
	if g.Sandbox() == nil || !st.FailClosed || st.Level != "I2" {
		t.Fatalf("late deterministic failure = %+v (sandbox nil=%v), want fail-closed I2", st, g.Sandbox() == nil)
	}
	mustRefuse(t, g, "unavailable")
}

// (d) require=none is explicit I1 and never probes.
func TestGuardRequireNoneIsExplicitAdvisory(t *testing.T) {
	sink := &logSink{}
	g := newTestGuard(t, RequireNone, nil, sink)
	g.Start(context.Background())
	if g.Sandbox() != nil {
		t.Fatal("require=none must not provide a jail")
	}
	st := g.IsolationStatus()
	if st.State != sandbox.IsolationStateAdvisory || st.Level != "I1" || st.Require != "none" || st.LastProbe != nil || st.Probes != 0 {
		t.Fatalf("status = %+v, want explicit I1 advisory without probes", st)
	}
	if !strings.Contains(sink.joined(), "sandbox.require=none") {
		t.Fatalf("missing explicit none log:\n%s", sink.joined())
	}
}

func TestGuardRejectsInvalidRequireFailClosed(t *testing.T) {
	if _, err := NewGuard(GuardConfig{Require: "maybe", Inner: &scriptedProvider{}}); err == nil {
		t.Fatal("NewGuard accepted an unknown require mode")
	}
	if _, err := NewGuard(GuardConfig{Require: RequireBwrap}); err == nil {
		t.Fatal("NewGuard accepted require=bwrap without a provider")
	}
}

// A supported startup probe verifies immediately and starts no background loop.
func TestGuardVerifiedAtStartupFastPath(t *testing.T) {
	inner := &scriptedProvider{probe: func(int) sandbox.PrereqReport { return okReport() }}
	g := newTestGuard(t, RequireAuto, inner, &logSink{})
	g.Start(context.Background())
	st := g.IsolationStatus()
	if st.State != sandbox.IsolationStateVerified || st.Summary != "I2 verified" || st.FailClosed || st.NextProbeAt != nil {
		t.Fatalf("status = %+v, want I2 verified", st)
	}
	if _, err := g.Launch(context.Background(), sandbox.LaunchSpec{}, []string{"/bin/true"}); err != nil {
		t.Fatalf("Launch: %v", err)
	}
	g.Close()
	if probes, _ := inner.counts(); probes != 1 {
		t.Fatalf("probes = %d, want 1", probes)
	}
}

// Shutdown cancels an in-flight background probe and Close returns (race-free).
func TestGuardCloseCancelsBackgroundLoop(t *testing.T) {
	entered := make(chan struct{}, 1)
	inner := &scriptedProvider{}
	inner.probe = func(n int) sandbox.PrereqReport {
		if n == 1 {
			return transientReport()
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		return transientReport()
	}
	g := newTestGuard(t, RequireAuto, inner, &logSink{})
	ctx, cancel := context.WithCancel(context.Background())
	g.Start(ctx)
	<-entered
	cancel()
	done := make(chan struct{})
	go func() { g.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Close did not return after daemon context cancellation")
	}
	probes, _ := inner.counts()
	time.Sleep(20 * time.Millisecond)
	if after, _ := inner.counts(); after != probes {
		t.Fatalf("probe loop still running after Close (%d -> %d)", probes, after)
	}
}

func TestGuardConcurrentStatusAndLaunch(t *testing.T) {
	inner := &scriptedProvider{}
	inner.probe = func(n int) sandbox.PrereqReport {
		if n < 5 {
			return transientReport()
		}
		return okReport()
	}
	g := newTestGuard(t, RequireAuto, inner, &logSink{})
	g.Start(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = g.IsolationStatus()
				_ = g.Prerequisites(context.Background())
				_, _ = g.Launch(context.Background(), sandbox.LaunchSpec{}, []string{"/bin/true"})
			}
		}()
	}
	wg.Wait()
	waitForState(t, g, sandbox.IsolationStateVerified)
}

// Probe detail and reasons are scrubbed before reaching status, Prerequisites or logs.
func TestGuardScrubsSecretsFromProbeDetail(t *testing.T) {
	const secret = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789"
	inner := &scriptedProvider{probe: func(int) sandbox.PrereqReport {
		return sandbox.PrereqReport{Missing: []string{"systemd_user"}, Transient: true,
			Detail: "systemd_user=unverified(env ANTHROPIC_API_KEY=" + secret + ")"}
	}}
	sink := &logSink{}
	g := newTestGuard(t, RequireAuto, inner, sink)
	g.Start(context.Background())
	st := g.IsolationStatus()
	blob := st.Reason + " " + st.LastProbe.Detail + " " + g.Prerequisites(context.Background()).Detail + " " + sink.joined()
	if strings.Contains(blob, secret) {
		t.Fatalf("secret leaked through isolation status/logs: %s", blob)
	}
}
