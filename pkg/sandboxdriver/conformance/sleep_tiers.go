package conformance

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// Sleep-tier conformance (hot, warm and cold). These checks run only when the
// driver advertises capabilities.sleep_tiers at handshake (see Run), so a driver
// without tiers sees exactly the legacy suite.

const (
	sleepRoundTripCycles     = 20
	sleepMonotonicCycles     = 50
	sleepWarmSingleUseTrials = 10
	sleepClockStepAttempts   = 3
	defaultClockSleep        = 60 * time.Second
	defaultClockBound        = 50 * time.Millisecond
	// sleepNotifyWithin bounds how long a provider-initiated demotion may take to
	// reach the client as a sandbox.state notification.
	sleepNotifyWithin = time.Second
)

func sleepTierChecks() []checkFn {
	return []checkFn{
		{"sleep_tiers_advertisement", checkSleepTiersAdvertisement},
		{"sleep_tier_round_trip", checkSleepTierRoundTrip},
		{"sleep_tier_unsupported_refused", checkSleepTierUnsupportedRefused},
		{"sleep_generation_monotonic", checkSleepGenerationMonotonic},
		{"sleep_stale_generation_refused", checkSleepStaleGenerationRefused},
		{"sleep_state_errors_fail_loud", checkSleepStateErrorsFailLoud},
		{"sleep_demotion", checkSleepDemotion},
		{"sleep_state_notification", checkSleepStateNotification},
		{"sleep_destroy_all_tiers", checkSleepDestroyAllTiers},
		{"sleep_warm_single_use", checkSleepWarmSingleUse},
		{"sleep_warm_clock_step", checkSleepWarmClockStep},
		{"sleep_warm_durability", checkSleepWarmDurability},
		{"sleep_warm_single_use_record", checkSleepWarmSingleUseRecord},
	}
}

// --- session helpers ---

type sleepSession struct {
	c    *sandboxdriver.Client
	hs   sandboxdriver.HandshakeResp
	caps *sandboxdriver.SleepTiersCapability
	cfg  Config
}

func (s *sleepSession) close() { _ = s.c.Close() }

func openSleepSession(ctx context.Context, cfg Config) (*sleepSession, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return nil, fmt.Errorf("start driver: %w", err)
	}
	hs, err := c.Handshake(ctx)
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("handshake: %w", err)
	}
	if hs.Capabilities.SleepTiers == nil {
		_ = c.Close()
		return nil, errors.New("driver no longer advertises capabilities.sleep_tiers")
	}
	return &sleepSession{c: c, hs: hs, caps: hs.Capabilities.SleepTiers, cfg: cfg}, nil
}

func (s *sleepSession) tiers() []string {
	out := make([]string, 0, len(s.caps.Tiers))
	for _, t := range s.caps.Tiers {
		out = append(out, t.Tier)
	}
	return out
}

// newSandbox creates a sandbox and returns its response and a destroy function.
func (s *sleepSession) newSandbox(ctx context.Context) (sandboxdriver.CreateSandboxResp, func(), error) {
	created, err := s.c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: s.cfg.ExpectedIsolation})
	if err != nil {
		return created, func() {}, fmt.Errorf("sandbox.create: %w", err)
	}
	id, ref := created.SandboxID, created.RemoteRef
	return created, func() {
		_, _ = s.c.DestroySandboxWithRef(context.Background(), id, ref)
	}, nil
}

// sh runs a shell script in the sandbox and returns trimmed stdout and the exit code.
func (s *sleepSession) sh(ctx context.Context, id, script string) (string, int, error) {
	resp, err := s.c.ExecRun(ctx, sandboxdriver.ExecRunReq{SandboxID: id, Argv: []string{"/bin/sh", "-c", script}})
	if err != nil {
		return "", 0, fmt.Errorf("exec.run: %w", err)
	}
	out, derr := base64.StdEncoding.DecodeString(resp.StdoutB64)
	if derr != nil {
		return "", 0, fmt.Errorf("exec.run stdout is not base64: %w", derr)
	}
	return strings.TrimSpace(string(out)), resp.ExitCode, nil
}

const sleepMarkerPath = `"$HOME/.yoke_conformance_marker"`

func (s *sleepSession) writeMarker(ctx context.Context, id, value string) error {
	_, code, err := s.sh(ctx, id, "printf %s "+shellQuote(value)+" > "+sleepMarkerPath)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("writing the HOME marker exited %d", code)
	}
	return nil
}

func (s *sleepSession) readMarker(ctx context.Context, id string) (string, error) {
	out, code, err := s.sh(ctx, id, "cat "+sleepMarkerPath)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", errors.New("the HOME marker file is gone")
	}
	return out, nil
}

// startBackground starts a long-lived background process and returns its PID.
func (s *sleepSession) startBackground(ctx context.Context, id string) (string, error) {
	out, code, err := s.sh(ctx, id, "sleep 600 >/dev/null 2>&1 & echo $!")
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("starting a background process exited %d", code)
	}
	if _, perr := strconv.Atoi(out); perr != nil {
		return "", fmt.Errorf("background process pid %q is not a number", out)
	}
	return out, nil
}

func (s *sleepSession) alive(ctx context.Context, id, pid string) (bool, error) {
	// A killed process can linger as a zombie until its (re-parented) parent
	// reaps it; a zombie is not alive.
	script := "kill -0 " + pid + " 2>/dev/null || exit 1; " +
		"if [ -r /proc/" + pid + "/status ] && grep -q '^State:[[:space:]]*[ZX]' /proc/" + pid + "/status; then exit 1; fi; exit 0"
	_, code, err := s.sh(ctx, id, script)
	if err != nil {
		return false, err
	}
	return code == 0, nil
}

// sleepKillSettle bounds how long a killed process may take to disappear: SIGKILL
// is delivered at once, but a starved host can take a moment to schedule the exit.
const sleepKillSettle = 10 * time.Second

// aliveSettled reports whether pid is alive. When wantGone is set it polls until
// the process is gone or sleepKillSettle passes, so only a process that really
// outlives a cold cycle is reported alive.
func (s *sleepSession) aliveSettled(ctx context.Context, id, pid string, wantGone bool) (bool, error) {
	deadline := time.Now().Add(sleepKillSettle)
	for {
		live, err := s.alive(ctx, id, pid)
		if err != nil || !live || !wantGone || time.Now().After(deadline) {
			return live, err
		}
		select {
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
			return live, ctx.Err()
		}
	}
}

func shellQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }

// listed returns the sandbox.list entry for id; found is false when absent. A
// driver without sandbox_list reports supported=false.
func (s *sleepSession) listed(ctx context.Context, id string) (entry sandboxdriver.ListedSandbox, found, supported bool, err error) {
	if !s.hs.Capabilities.SandboxList {
		return entry, false, false, nil
	}
	resp, err := s.c.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		return entry, false, true, fmt.Errorf("sandbox.list: %w", err)
	}
	for _, l := range resp.Sandboxes {
		if l.SandboxID == id {
			return l, true, true, nil
		}
	}
	return entry, false, true, nil
}

// suspendView compares what sandbox.suspend answered with sandbox.status and
// sandbox.list for the same suspended sandbox.
func (s *sleepSession) suspendView(ctx context.Context, id string, sus sandboxdriver.SuspendSandboxResp) error {
	if sus.FilesystemGenerationID == "" {
		return errors.New("sandbox.suspend returned an empty filesystem_generation_id")
	}
	if s.caps.ReportsPlacement && sus.PlacementKey == "" {
		return errors.New("driver advertises reports_placement but sandbox.suspend returned no placement_key")
	}
	st, err := s.c.SandboxStatus(ctx, id)
	if err != nil {
		return fmt.Errorf("sandbox.status: %w", err)
	}
	if err := sandboxdriver.ValidateStatusSandboxResp(st); err != nil {
		return err
	}
	if st.State != sandboxdriver.StateSuspended {
		return fmt.Errorf("sandbox.status state=%q after suspend, want suspended", st.State)
	}
	if st.SleepTier != sus.Tier || st.FilesystemGenerationID != sus.FilesystemGenerationID || st.PlacementKey != sus.PlacementKey {
		return fmt.Errorf("sandbox.status (tier=%q gen=%q placement=%q) disagrees with sandbox.suspend (tier=%q gen=%q placement=%q)",
			st.SleepTier, st.FilesystemGenerationID, st.PlacementKey, sus.Tier, sus.FilesystemGenerationID, sus.PlacementKey)
	}
	if st.HeldMemoryBytes != sus.HeldMemoryBytes || st.HeldDiskBytes != sus.HeldDiskBytes {
		return fmt.Errorf("sandbox.status held (mem=%d disk=%d) disagrees with sandbox.suspend (mem=%d disk=%d)",
			st.HeldMemoryBytes, st.HeldDiskBytes, sus.HeldMemoryBytes, sus.HeldDiskBytes)
	}
	if (sus.Tier == sandboxdriver.SleepTierCold || sus.Tier == sandboxdriver.SleepTierWarm) && (sus.HeldMemoryBytes != 0 || st.HeldMemoryBytes != 0) {
		return fmt.Errorf("%s reports held_memory_bytes=%d, want 0", sus.Tier, sus.HeldMemoryBytes)
	}
	l, found, supported, err := s.listed(ctx, id)
	if err != nil {
		return err
	}
	if !supported {
		return nil
	}
	if !found {
		return errors.New("sandbox.list omits a suspended sandbox")
	}
	if l.Status != sandboxdriver.StateSuspended {
		return fmt.Errorf("sandbox.list status=%q for a suspended sandbox", l.Status)
	}
	if l.SleepTier != sus.Tier || l.FilesystemGenerationID != sus.FilesystemGenerationID || l.PlacementKey != sus.PlacementKey ||
		l.HeldMemoryBytes != sus.HeldMemoryBytes || l.HeldDiskBytes != sus.HeldDiskBytes {
		return fmt.Errorf("sandbox.list entry (tier=%q gen=%q placement=%q held=%d/%d) disagrees with sandbox.suspend (tier=%q gen=%q placement=%q held=%d/%d)",
			l.SleepTier, l.FilesystemGenerationID, l.PlacementKey, l.HeldMemoryBytes, l.HeldDiskBytes,
			sus.Tier, sus.FilesystemGenerationID, sus.PlacementKey, sus.HeldMemoryBytes, sus.HeldDiskBytes)
	}
	return nil
}

// requireStateError checks err is the typed state error kind with populated data.
func requireStateError(err, kind error, what string) (sandboxdriver.StateErrorData, error) {
	if err == nil {
		return sandboxdriver.StateErrorData{}, fmt.Errorf("%s: resume answered success, want %v", what, kind)
	}
	if !errors.Is(err, kind) {
		return sandboxdriver.StateErrorData{}, fmt.Errorf("%s: want %v, got %v", what, kind, err)
	}
	data, ok := sandboxdriver.DecodeStateErrorData(err)
	if !ok {
		return data, fmt.Errorf("%s: %v carries no valid data payload", what, kind)
	}
	return data, nil
}

func (s *sleepSession) requireNotRunning(ctx context.Context, id, what string) error {
	st, err := s.c.SandboxStatus(ctx, id)
	if err == nil && st.State == sandboxdriver.StateRunning {
		return fmt.Errorf("%s: sandbox is running after a failed resume", what)
	}
	return nil
}

// writeFault drops a one-shot fault file for the driver's next suspend or resume
// of id. It writes through a temporary name so the driver never reads a partial file.
func (s *sleepSession) writeFault(id string, fault map[string]string) error {
	dir := s.cfg.SleepFaultDir
	if id == "" || strings.ContainsAny(id, `/\`) || id == "." || id == ".." {
		return fmt.Errorf("sandbox id %q cannot name a fault file", id)
	}
	raw, err := json.Marshal(fault)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".fault-*.tmp")
	if err != nil {
		return fmt.Errorf("write fault file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write fault file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("write fault file: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, id+".json")); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("write fault file: %w", err)
	}
	return nil
}

// suspendedSandbox creates a sandbox with a HOME marker, suspends it into tier and
// returns the id, generation and cleanup.
func (s *sleepSession) suspendedSandbox(ctx context.Context, tier, marker string) (string, string, func(), error) {
	created, cleanup, err := s.newSandbox(ctx)
	if err != nil {
		return "", "", cleanup, err
	}
	id := created.SandboxID
	if err := s.writeMarker(ctx, id, marker); err != nil {
		return id, "", cleanup, err
	}
	sus, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: tier})
	if err != nil {
		return id, "", cleanup, fmt.Errorf("sandbox.suspend tier=%s: %w", tier, err)
	}
	return id, sus.FilesystemGenerationID, cleanup, nil
}

// --- checks ---

func checkSleepTiersAdvertisement(ctx context.Context, cfg Config, rep *Report) (string, bool, error) {
	caps := rep.sleepCaps
	if caps == nil {
		if len(cfg.SleepTiersRequired) > 0 {
			return "", false, fmt.Errorf("required sleep tiers %v but driver advertises no sleep_tiers", cfg.SleepTiersRequired)
		}
		return "driver does not advertise sleep_tiers", true, nil
	}
	if err := sandboxdriver.ValidateSleepTiersCapability(caps); err != nil {
		return "", false, err
	}
	if len(caps.Tiers) == 0 {
		return "", false, errors.New("capabilities.sleep_tiers advertises no tier")
	}
	for _, want := range cfg.SleepTiersRequired {
		if !caps.Advertises(want) {
			return "", false, fmt.Errorf("required sleep tier %q is not advertised", want)
		}
	}
	names := make([]string, 0, len(caps.Tiers))
	for _, t := range caps.Tiers {
		names = append(names, t.Tier)
		switch t.Tier {
		case sandboxdriver.SleepTierHot, sandboxdriver.SleepTierWarm:
			if !caps.ClockResync {
				return "", false, fmt.Errorf("tier %q is advertised without clock_resync", t.Tier)
			}
		case sandboxdriver.SleepTierCold:
			if t.Survives != sandboxdriver.SurvivesNodeLoss {
				return "", false, fmt.Errorf("tier cold advertises survives=%q, want %q", t.Survives, sandboxdriver.SurvivesNodeLoss)
			}
		}
	}
	return fmt.Sprintf("tiers=%v demote_without_resume=%v demotion_fence=%v fsck_recovery=%v clock_resync=%v reports_placement=%v reports_held_cost=%v",
		names, caps.DemoteWithoutResume, caps.DemotionFence, caps.FSCKRecovery, caps.ClockResync, caps.ReportsPlacement, caps.ReportsHeldCost), false, nil
}

func checkSleepTierRoundTrip(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()

	for _, tier := range s.tiers() {
		if err := s.roundTripTier(ctx, tier); err != nil {
			return "", false, fmt.Errorf("tier %s: %w", tier, err)
		}
	}
	return fmt.Sprintf("%d suspend/resume cycles per tier over %v", sleepRoundTripCycles, s.tiers()), false, nil
}

func (s *sleepSession) roundTripTier(ctx context.Context, tier string) error {
	created, cleanup, err := s.newSandbox(ctx)
	defer cleanup()
	if err != nil {
		return err
	}
	id := created.SandboxID
	keepsProcs := tier == sandboxdriver.SleepTierHot || tier == sandboxdriver.SleepTierWarm
	var prevGen, keepPID, placement string
	for i := 0; i < sleepRoundTripCycles; i++ {
		if err := s.writeMarker(ctx, id, strconv.Itoa(i)); err != nil {
			return fmt.Errorf("cycle %d: %w", i, err)
		}
		pid := keepPID
		if !keepsProcs || i == 0 {
			if pid, err = s.startBackground(ctx, id); err != nil {
				return fmt.Errorf("cycle %d: %w", i, err)
			}
			if keepsProcs {
				keepPID = pid
			}
		}
		sus, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: tier})
		if err != nil {
			return fmt.Errorf("cycle %d: sandbox.suspend: %w", i, err)
		}
		if sus.Tier != tier {
			return fmt.Errorf("cycle %d: sandbox.suspend tier=%q, want %q", i, sus.Tier, tier)
		}
		if sus.State != sandboxdriver.StateSuspended {
			return fmt.Errorf("cycle %d: sandbox.suspend state=%q, want suspended", i, sus.State)
		}
		if sus.FilesystemGenerationID == prevGen {
			return fmt.Errorf("cycle %d: sandbox.suspend reused generation %q, want a new one", i, prevGen)
		}
		if err := s.suspendView(ctx, id, sus); err != nil {
			return fmt.Errorf("cycle %d: %w", i, err)
		}
		if placement != "" && sus.PlacementKey != placement {
			return fmt.Errorf("cycle %d: placement_key changed from %q to %q across suspend", i, placement, sus.PlacementKey)
		}
		placement = sus.PlacementKey

		res, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: sus.FilesystemGenerationID})
		if err != nil {
			return fmt.Errorf("cycle %d: sandbox.resume: %w", i, err)
		}
		if res.State != sandboxdriver.StateRunning {
			return fmt.Errorf("cycle %d: sandbox.resume state=%q, want running", i, res.State)
		}
		if res.FilesystemGenerationID != sus.FilesystemGenerationID {
			return fmt.Errorf("cycle %d: resume generation %q differs from the suspended generation %q", i, res.FilesystemGenerationID, sus.FilesystemGenerationID)
		}
		if res.ResumedFromTier != tier {
			return fmt.Errorf("cycle %d: resumed_from_tier=%q, want %q", i, res.ResumedFromTier, tier)
		}
		if res.RecoveredFromUncleanShutdown {
			return fmt.Errorf("cycle %d: clean resume reported recovered_from_unclean_shutdown", i)
		}
		if res.ClockResynced != nil && !*res.ClockResynced {
			return fmt.Errorf("cycle %d: resume reported clock_resynced=false", i)
		}
		if placement != "" && res.PlacementKey != "" && res.PlacementKey != placement {
			return fmt.Errorf("cycle %d: resume placement_key %q differs from %q", i, res.PlacementKey, placement)
		}
		prevGen = sus.FilesystemGenerationID

		got, err := s.readMarker(ctx, id)
		if err != nil {
			return fmt.Errorf("cycle %d: %w", i, err)
		}
		if got != strconv.Itoa(i) {
			return fmt.Errorf("cycle %d: HOME marker = %q, want %q", i, got, strconv.Itoa(i))
		}
		live, err := s.aliveSettled(ctx, id, pid, !keepsProcs)
		if err != nil {
			return fmt.Errorf("cycle %d: %w", i, err)
		}
		switch {
		case keepsProcs && !live:
			return fmt.Errorf("cycle %d: background process %s did not survive a %s cycle", i, pid, tier)
		case !keepsProcs && live:
			return fmt.Errorf("cycle %d: background process %s survived a %s cycle", i, pid, tier)
		}
	}
	return nil
}

func checkSleepTierUnsupportedRefused(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()

	var missing []string
	for _, t := range []string{sandboxdriver.SleepTierHot, sandboxdriver.SleepTierWarm, sandboxdriver.SleepTierCold} {
		if !s.caps.Advertises(t) {
			missing = append(missing, t)
		}
	}
	if len(missing) == 0 {
		return "every tier is advertised", true, nil
	}
	created, cleanup, err := s.newSandbox(ctx)
	defer cleanup()
	if err != nil {
		return "", false, err
	}
	for _, t := range missing {
		// Bypass the client's own advertisement guard: the driver must refuse.
		var resp sandboxdriver.SuspendSandboxResp
		err := s.c.Call(ctx, sandboxdriver.MethodSandboxSuspend, sandboxdriver.SuspendSandboxReq{SandboxID: created.SandboxID, Tier: t}, &resp)
		if err == nil {
			return "", false, fmt.Errorf("sandbox.suspend with unadvertised tier %q succeeded (entered tier %q)", t, resp.Tier)
		}
		if !errors.Is(err, sandboxdriver.ErrNotSupported) {
			return "", false, fmt.Errorf("sandbox.suspend with unadvertised tier %q: want -32002, got %v", t, err)
		}
		st, err := s.c.SandboxStatus(ctx, created.SandboxID)
		if err != nil {
			return "", false, fmt.Errorf("sandbox.status after refused suspend: %w", err)
		}
		if st.State != sandboxdriver.StateRunning {
			return "", false, fmt.Errorf("sandbox state=%q after a refused suspend of tier %q, want running", st.State, t)
		}
	}
	return fmt.Sprintf("refused with -32002: %v", missing), false, nil
}

func checkSleepGenerationMonotonic(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()

	created, cleanup, err := s.newSandbox(ctx)
	defer cleanup()
	if err != nil {
		return "", false, err
	}
	id := created.SandboxID
	tiers := s.tiers()
	seen := make(map[string]int, sleepMonotonicCycles)
	for i := 0; i < sleepMonotonicCycles; i++ {
		tier := tiers[i%len(tiers)]
		sus, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: tier})
		if err != nil {
			return "", false, fmt.Errorf("cycle %d: sandbox.suspend tier=%s: %w", i, tier, err)
		}
		if first, dup := seen[sus.FilesystemGenerationID]; dup {
			return "", false, fmt.Errorf("generation %q minted at cycle %d was already minted at cycle %d", sus.FilesystemGenerationID, i, first)
		}
		seen[sus.FilesystemGenerationID] = i
		if _, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: sus.FilesystemGenerationID}); err != nil {
			return "", false, fmt.Errorf("cycle %d: sandbox.resume: %w", i, err)
		}
	}
	return fmt.Sprintf("%d pairwise-distinct generations across tiers %v", len(seen), tiers), false, nil
}

func checkSleepStaleGenerationRefused(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()

	for _, tier := range s.tiers() {
		if err := s.staleGenerationTier(ctx, tier); err != nil {
			return "", false, fmt.Errorf("tier %s: %w", tier, err)
		}
	}
	return fmt.Sprintf("stale generation refused with STATE_LOST on %v", s.tiers()), false, nil
}

func (s *sleepSession) staleGenerationTier(ctx context.Context, tier string) error {
	created, cleanup, err := s.newSandbox(ctx)
	defer cleanup()
	if err != nil {
		return err
	}
	id := created.SandboxID
	suspend := func() (string, error) {
		sus, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: tier})
		return sus.FilesystemGenerationID, err
	}
	old, err := suspend()
	if err != nil {
		return fmt.Errorf("sandbox.suspend: %w", err)
	}
	if _, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: old}); err != nil {
		return fmt.Errorf("sandbox.resume: %w", err)
	}
	cur, err := suspend()
	if err != nil {
		return fmt.Errorf("second sandbox.suspend: %w", err)
	}
	_, err = s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: old})
	data, serr := requireStateError(err, sandboxdriver.ErrStateLost, "resume with a previous generation")
	if serr != nil {
		return serr
	}
	if data.FilesystemGenerationID == "" {
		return errors.New("STATE_LOST data carries no filesystem_generation_id")
	}
	st, err := s.c.SandboxStatus(ctx, id)
	if err != nil {
		return fmt.Errorf("sandbox.status after refused resume: %w", err)
	}
	if st.State != sandboxdriver.StateSuspended || st.FilesystemGenerationID != cur {
		return fmt.Errorf("after a refused stale resume the sandbox is state=%q generation=%q, want suspended at %q", st.State, st.FilesystemGenerationID, cur)
	}
	res, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: cur})
	if err != nil {
		return fmt.Errorf("resume with the current generation after a refusal: %w", err)
	}
	if res.State != sandboxdriver.StateRunning || res.FilesystemGenerationID != cur {
		return fmt.Errorf("resume with the current generation: state=%q generation=%q, want running at %q", res.State, res.FilesystemGenerationID, cur)
	}
	return nil
}

func checkSleepStateErrorsFailLoud(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	if cfg.SleepFaultDir == "" {
		return "needs fault hook (Config.SleepFaultDir is empty)", true, nil
	}
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()

	for _, tier := range s.tiers() {
		for _, kind := range []string{"state_lost", "state_corrupt"} {
			if err := s.typedStateFault(ctx, tier, kind); err != nil {
				return "", false, fmt.Errorf("tier %s fault %s: %w", tier, kind, err)
			}
		}
		if err := s.uncleanFault(ctx, tier); err != nil {
			return "", false, fmt.Errorf("tier %s fault state_unclean: %w", tier, err)
		}
	}
	return fmt.Sprintf("STATE_LOST, STATE_CORRUPT and STATE_UNCLEAN fail loud on %v (fsck_recovery=%v)", s.tiers(), s.caps.FSCKRecovery), false, nil
}

func (s *sleepSession) typedStateFault(ctx context.Context, tier, kind string) error {
	id, gen, cleanup, err := s.suspendedSandbox(ctx, tier, "fault-"+kind)
	defer cleanup()
	if err != nil {
		return err
	}
	if err := s.writeFault(id, map[string]string{"kind": kind}); err != nil {
		return err
	}
	want := sandboxdriver.ErrStateLost
	if kind == "state_corrupt" {
		want = sandboxdriver.ErrStateCorrupt
	}
	_, err = s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: gen})
	data, serr := requireStateError(err, want, "resume")
	if serr != nil {
		return serr
	}
	if data.Tier == "" || data.FilesystemGenerationID == "" {
		return fmt.Errorf("error data is not populated: %+v", data)
	}
	if err := s.requireNotRunning(ctx, id, "after "+kind); err != nil {
		return err
	}
	// A second attempt must not quietly succeed either.
	res, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: gen})
	if err == nil {
		return fmt.Errorf("a second resume after %s answered state=%q", kind, res.State)
	}
	return nil
}

// workspaceHash digests an fs.manifest walk of the workspace. ok is false when the
// driver has no manifest or refuses it in the current state.
func (s *sleepSession) workspaceHash(ctx context.Context, id string) (string, bool) {
	if !s.hs.Capabilities.Manifest {
		return "", false
	}
	resp, err := s.c.FSManifest(ctx, sandboxdriver.FSManifestReq{SandboxID: id})
	if err != nil || resp.Truncated {
		return "", false
	}
	lines := make([]string, 0, len(resp.Entries))
	for _, e := range resp.Entries {
		lines = append(lines, fmt.Sprintf("%s|%s|%o|%d|%s|%s", e.Path, e.Kind, e.Mode, e.Size, e.SHA256, e.SymlinkTarget))
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:]), true
}

func (s *sleepSession) uncleanFault(ctx context.Context, tier string) error {
	created, cleanup, err := s.newSandbox(ctx)
	defer cleanup()
	if err != nil {
		return err
	}
	id := created.SandboxID
	if err := s.writeMarker(ctx, id, "unclean"); err != nil {
		return err
	}
	if _, code, err := s.sh(ctx, id, "printf payload > unclean_payload.txt"); err != nil || code != 0 {
		return fmt.Errorf("writing a workspace file: exit=%d err=%v", code, err)
	}
	before, haveBefore := s.workspaceHash(ctx, id)
	sus, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: tier})
	if err != nil {
		return fmt.Errorf("sandbox.suspend: %w", err)
	}
	gen := sus.FilesystemGenerationID
	if err := s.writeFault(id, map[string]string{"kind": "state_unclean"}); err != nil {
		return err
	}
	// Without the opt-in the driver must refuse and change nothing.
	_, err = s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: gen})
	data, serr := requireStateError(err, sandboxdriver.ErrStateUnclean, "resume without allow_fsck_recovery")
	if serr != nil {
		return serr
	}
	if data.Tier == "" || data.FilesystemGenerationID == "" {
		return fmt.Errorf("STATE_UNCLEAN data is not populated: %+v", data)
	}
	if err := s.requireNotRunning(ctx, id, "after STATE_UNCLEAN"); err != nil {
		return err
	}
	if haveBefore {
		if after, ok := s.workspaceHash(ctx, id); ok && after != before {
			return errors.New("STATE_UNCLEAN changed the workspace (fs.manifest hash differs)")
		}
	}
	if !s.caps.FSCKRecovery {
		return nil
	}
	// With the opt-in the driver repairs: a new generation, booted from disk.
	res, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: gen, AllowFSCKRecovery: true})
	if err != nil {
		return fmt.Errorf("resume with allow_fsck_recovery: %w", err)
	}
	if res.State != sandboxdriver.StateRunning || !res.RecoveredFromUncleanShutdown {
		return fmt.Errorf("repaired resume: state=%q recovered=%v, want running and recovered", res.State, res.RecoveredFromUncleanShutdown)
	}
	if res.FilesystemGenerationID == "" || res.FilesystemGenerationID == gen {
		return fmt.Errorf("repaired resume generation %q must be new (was %q)", res.FilesystemGenerationID, gen)
	}
	if res.ResumedFromTier != sandboxdriver.SleepTierCold {
		return fmt.Errorf("repaired resume resumed_from_tier=%q, want cold", res.ResumedFromTier)
	}
	if got, err := s.readMarker(ctx, id); err != nil || got != "unclean" {
		return fmt.Errorf("HOME marker after repair = %q, err=%v", got, err)
	}
	if haveBefore {
		if after, ok := s.workspaceHash(ctx, id); ok && after != before {
			return errors.New("the repair changed the workspace (fs.manifest hash differs)")
		}
	}
	return nil
}

func checkSleepDemotion(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()

	if !s.caps.Advertises(sandboxdriver.SleepTierHot) || !s.caps.Advertises(sandboxdriver.SleepTierCold) {
		return "needs hot and cold advertised", true, nil
	}
	id, gen, cleanup, err := s.suspendedSandbox(ctx, sandboxdriver.SleepTierHot, "demote")
	defer cleanup()
	if err != nil {
		return "", false, err
	}
	if !s.caps.DemoteWithoutResume {
		req := sandboxdriver.SuspendSandboxReq{
			SandboxID: id,
			Tier:      sandboxdriver.SleepTierCold,
		}
		if s.caps.DemotionFence {
			req.ExpectedFilesystemGenerationID = gen
		}
		dem, err := s.c.SuspendSandboxWith(ctx, req)
		if !errors.Is(err, sandboxdriver.ErrNotSupported) {
			return "", false, fmt.Errorf("demotion without demote_without_resume: want -32002, got %v (resp %+v)", err, dem)
		}
		return "demotion refused with -32002 (demote_without_resume not advertised)", false, nil
	}
	if s.caps.DemotionFence {
		// A demotion pinned to a mismatched generation must be refused with STATE_LOST
		// and leave the suspended sandbox untouched.
		wrongGen := gen + "-wrong"
		if resp, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{
			SandboxID:                      id,
			Tier:                           sandboxdriver.SleepTierCold,
			ExpectedFilesystemGenerationID: wrongGen,
		}); !errors.Is(err, sandboxdriver.ErrStateLost) {
			return "", false, fmt.Errorf("demotion with wrong expected_filesystem_generation_id: want %v, got err=%v resp=%+v", sandboxdriver.ErrStateLost, err, resp)
		} else if data, ok := sandboxdriver.DecodeStateErrorData(err); !ok || data.Tier != sandboxdriver.SleepTierHot || data.FilesystemGenerationID != gen {
			return "", false, fmt.Errorf("demotion with wrong expected_filesystem_generation_id: bad StateErrorData ok=%v data=%+v (want tier=hot gen=%q)", ok, data, gen)
		}
		st, err := s.c.SandboxStatus(ctx, id)
		if err != nil {
			return "", false, fmt.Errorf("sandbox.status after refused wrong-generation demotion: %w", err)
		}
		if st.State != sandboxdriver.StateSuspended || st.SleepTier != sandboxdriver.SleepTierHot || st.FilesystemGenerationID != gen {
			return "", false, fmt.Errorf("refused wrong-generation demotion changed sandbox: state=%q tier=%q generation=%q", st.State, st.SleepTier, st.FilesystemGenerationID)
		}
	}

	// Demotion is a suspend to a lower tier on an already suspended sandbox;
	// fence it with expected_filesystem_generation_id when demotion_fence is advertised.
	demReq := sandboxdriver.SuspendSandboxReq{
		SandboxID: id,
		Tier:      sandboxdriver.SleepTierCold,
	}
	if s.caps.DemotionFence {
		demReq.ExpectedFilesystemGenerationID = gen
	}
	dem, err := s.c.SuspendSandboxWith(ctx, demReq)
	if err != nil {
		return "", false, fmt.Errorf("hot to cold demotion: %w", err)
	}
	if dem.Tier != sandboxdriver.SleepTierCold || dem.State != sandboxdriver.StateSuspended {
		return "", false, fmt.Errorf("demotion answered tier=%q state=%q, want cold and suspended", dem.Tier, dem.State)
	}
	if dem.FilesystemGenerationID == "" || dem.FilesystemGenerationID == gen {
		return "", false, fmt.Errorf("demotion generation %q must be new (was %q)", dem.FilesystemGenerationID, gen)
	}
	if err := s.suspendView(ctx, id, dem); err != nil {
		return "", false, fmt.Errorf("after demotion: %w", err)
	}
	// Promotion of a suspended sandbox is refused and changes nothing.
	if _, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: sandboxdriver.SleepTierHot}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		return "", false, fmt.Errorf("promotion cold to hot: want -32002, got %v", err)
	}
	st, err := s.c.SandboxStatus(ctx, id)
	if err != nil {
		return "", false, fmt.Errorf("sandbox.status after refused promotion: %w", err)
	}
	if st.State != sandboxdriver.StateSuspended || st.SleepTier != sandboxdriver.SleepTierCold || st.FilesystemGenerationID != dem.FilesystemGenerationID {
		return "", false, fmt.Errorf("refused promotion changed the sandbox: state=%q tier=%q generation=%q", st.State, st.SleepTier, st.FilesystemGenerationID)
	}
	res, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: dem.FilesystemGenerationID})
	if err != nil {
		return "", false, fmt.Errorf("resume after demotion: %w", err)
	}
	if res.ResumedFromTier != sandboxdriver.SleepTierCold || res.FilesystemGenerationID != dem.FilesystemGenerationID {
		return "", false, fmt.Errorf("resume after demotion: tier=%q generation=%q, want cold at %q", res.ResumedFromTier, res.FilesystemGenerationID, dem.FilesystemGenerationID)
	}
	if got, err := s.readMarker(ctx, id); err != nil || got != "demote" {
		return "", false, fmt.Errorf("HOME marker after demotion = %q, err=%v", got, err)
	}
	if !s.caps.DemotionFence {
		return "hot to cold demotion minted a new generation; promotion refused with -32002 (demotion_fence not advertised; fence checks skipped)", false, nil
	}
	// A late demotion pinned to an old generation arriving after resume must be
	// refused with STATE_LOST and must never suspend the running sandbox.
	if resp, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{
		SandboxID:                      id,
		Tier:                           sandboxdriver.SleepTierCold,
		ExpectedFilesystemGenerationID: dem.FilesystemGenerationID,
	}); !errors.Is(err, sandboxdriver.ErrStateLost) {
		return "", false, fmt.Errorf("late demotion on running sandbox: want %v, got err=%v resp=%+v", sandboxdriver.ErrStateLost, err, resp)
	} else if _, ok := sandboxdriver.DecodeStateErrorData(err); !ok {
		return "", false, fmt.Errorf("late demotion on running sandbox: missing StateErrorData on %v", err)
	}
	st, err = s.c.SandboxStatus(ctx, id)
	if err != nil {
		return "", false, fmt.Errorf("sandbox.status after refused late demotion: %w", err)
	}
	if st.State != sandboxdriver.StateRunning {
		return "", false, fmt.Errorf("refused late demotion altered running sandbox: state=%q tier=%q", st.State, st.SleepTier)
	}
	if got, err := s.readMarker(ctx, id); err != nil || got != "demote" {
		return "", false, fmt.Errorf("HOME marker after refused late demotion = %q, err=%v", got, err)
	}
	return "hot to cold demotion minted a new generation; wrong/late expected_filesystem_generation_id refused with STATE_LOST; promotion refused with -32002", false, nil
}

func checkSleepStateNotification(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	if cfg.SleepFaultDir == "" {
		return "needs fault hook (Config.SleepFaultDir is empty)", true, nil
	}
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()
	if !s.hs.Capabilities.PushState {
		return "driver does not advertise push_state", true, nil
	}
	if !s.caps.Advertises(sandboxdriver.SleepTierHot) || !s.caps.Advertises(sandboxdriver.SleepTierCold) {
		return "needs hot and cold advertised", true, nil
	}

	var mu sync.Mutex
	var notifs []sandboxdriver.SandboxStateNotif
	wake := make(chan struct{}, 1)
	unsub := s.c.SubscribeState(func(n sandboxdriver.SandboxStateNotif) {
		mu.Lock()
		notifs = append(notifs, n)
		mu.Unlock()
		select {
		case wake <- struct{}{}:
		default:
		}
	})
	defer unsub()

	created, cleanup, err := s.newSandbox(ctx)
	defer cleanup()
	if err != nil {
		return "", false, err
	}
	id := created.SandboxID
	if err := s.writeFault(id, map[string]string{"kind": "demote", "to_tier": "cold", "reason": sandboxdriver.DemotionReasonMemoryPressure}); err != nil {
		return "", false, err
	}
	sus, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: sandboxdriver.SleepTierHot})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.suspend hot: %w", err)
	}

	find := func() (sandboxdriver.SandboxStateNotif, bool, error) {
		mu.Lock()
		defer mu.Unlock()
		var committed sandboxdriver.SandboxStateNotif
		found := false
		for _, n := range notifs {
			if n.SandboxID != id || n.DemotionState == "" {
				continue
			}
			switch n.DemotionState {
			case sandboxdriver.DemotionStateInProgress:
				if n.SleepTier != sandboxdriver.SleepTierHot || n.FilesystemGenerationID != sus.FilesystemGenerationID {
					return committed, false, fmt.Errorf("in_progress demotion changed tier=%q generation=%q, want hot at %q", n.SleepTier, n.FilesystemGenerationID, sus.FilesystemGenerationID)
				}
			case sandboxdriver.DemotionStateCommitted:
				committed, found = n, true
			}
		}
		return committed, found, nil
	}
	timer := time.NewTimer(sleepNotifyWithin)
	defer timer.Stop()
	var committed sandboxdriver.SandboxStateNotif
	for {
		n, ok, err := find()
		if err != nil {
			return "", false, err
		}
		if ok {
			committed = n
			break
		}
		select {
		case <-wake:
		case <-timer.C:
			return "", false, fmt.Errorf("no committed demotion sandbox.state arrived within %s", sleepNotifyWithin)
		case <-ctx.Done():
			return "", false, ctx.Err()
		}
	}
	if committed.SleepTier != sandboxdriver.SleepTierCold || committed.Reason != sandboxdriver.DemotionReasonMemoryPressure {
		return "", false, fmt.Errorf("committed notification tier=%q reason=%q, want cold and memory_pressure", committed.SleepTier, committed.Reason)
	}
	if committed.FilesystemGenerationID == "" || committed.FilesystemGenerationID == sus.FilesystemGenerationID {
		return "", false, fmt.Errorf("committed notification generation %q must be new (was %q)", committed.FilesystemGenerationID, sus.FilesystemGenerationID)
	}
	if committed.HeldMemoryBytes != 0 {
		return "", false, fmt.Errorf("committed cold notification held_memory_bytes=%d, want 0", committed.HeldMemoryBytes)
	}
	res, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: committed.FilesystemGenerationID})
	if err != nil {
		return "", false, fmt.Errorf("resume with the announced generation: %w", err)
	}
	if res.FilesystemGenerationID != committed.FilesystemGenerationID || res.ResumedFromTier != sandboxdriver.SleepTierCold {
		return "", false, fmt.Errorf("resume after demotion notification: generation=%q tier=%q, want cold at %q", res.FilesystemGenerationID, res.ResumedFromTier, committed.FilesystemGenerationID)
	}
	return "hot to cold demotion announced as sandbox.state (in_progress then committed); resume returned the announced generation", false, nil
}

func checkSleepDestroyAllTiers(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()

	for _, tier := range s.tiers() {
		if err := s.destroyTier(ctx, tier); err != nil {
			return "", false, fmt.Errorf("tier %s: %w", tier, err)
		}
	}
	return fmt.Sprintf("destroying a suspended sandbox leaves nothing behind on %v, including across a driver restart", s.tiers()), false, nil
}

func (s *sleepSession) destroyTier(ctx context.Context, tier string) error {
	created, cleanup, err := s.newSandbox(ctx)
	defer cleanup()
	if err != nil {
		return err
	}
	id, ref := created.SandboxID, created.RemoteRef
	if _, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: tier}); err != nil {
		return fmt.Errorf("sandbox.suspend: %w", err)
	}
	if _, err := s.c.DestroySandboxWithRef(ctx, id, ref); err != nil {
		return fmt.Errorf("sandbox.destroy of a suspended sandbox: %w", err)
	}
	if err := s.requireGone(ctx, s.c, id, ref, "after destroy"); err != nil {
		return err
	}
	// A destroyed sandbox must not come back when the driver restarts.
	c2, err := startDriver(ctx, s.cfg, nil, true)
	if err != nil {
		return fmt.Errorf("restart driver: %w", err)
	}
	defer func() { _ = c2.Close() }()
	if _, err := c2.Handshake(ctx); err != nil {
		return fmt.Errorf("handshake after restart: %w", err)
	}
	return s.requireGone(ctx, c2, id, ref, "after a driver restart")
}

func (s *sleepSession) requireGone(ctx context.Context, c *sandboxdriver.Client, id, ref, when string) error {
	st, err := c.SandboxStatusWithRef(ctx, id, ref)
	switch {
	case err == nil:
		// A driver may keep a terminal tombstone (state stopped) for a destroyed
		// sandbox; it must never look live or suspended, nor carry tier state.
		if st.State != sandboxdriver.StateStopped || st.SleepTier != "" || st.FilesystemGenerationID != "" {
			return fmt.Errorf("sandbox.status %s answered state=%q tier=%q generation=%q, want -32003 or a stopped tombstone", when, st.State, st.SleepTier, st.FilesystemGenerationID)
		}
	case !errors.Is(err, sandboxdriver.ErrNotFound):
		return fmt.Errorf("sandbox.status %s: want -32003, got %w", when, err)
	}
	if !s.hs.Capabilities.SandboxList {
		return nil
	}
	resp, err := c.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		return fmt.Errorf("sandbox.list %s: %w", when, err)
	}
	for _, l := range resp.Sandboxes {
		if l.SandboxID == id {
			return fmt.Errorf("sandbox.list %s still reports the destroyed sandbox (status=%q tier=%q)", when, l.Status, l.SleepTier)
		}
	}
	return nil
}

func checkSleepWarmSingleUse(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()
	if !s.caps.Advertises(sandboxdriver.SleepTierWarm) {
		return "driver does not advertise warm", true, nil
	}

	created, cleanup, err := s.newSandbox(ctx)
	defer cleanup()
	if err != nil {
		return "", false, err
	}
	id := created.SandboxID

	// Suspend warm (g1), resume (ok), suspend warm (g2), resume naming g1:
	// STATE_LOST with data; sandbox stays suspended at g2; resume naming g2 succeeds.
	sus1, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: sandboxdriver.SleepTierWarm})
	if err != nil {
		return "", false, fmt.Errorf("first warm suspend: %w", err)
	}
	g1 := sus1.FilesystemGenerationID
	if g1 == "" {
		return "", false, errors.New("first warm suspend returned empty filesystem_generation_id")
	}
	if res1, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: g1}); err != nil {
		return "", false, fmt.Errorf("first warm resume: %w", err)
	} else if res1.State != sandboxdriver.StateRunning || res1.FilesystemGenerationID != g1 {
		return "", false, fmt.Errorf("first warm resume: state=%q gen=%q, want running at %q", res1.State, res1.FilesystemGenerationID, g1)
	}

	sus2, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: sandboxdriver.SleepTierWarm})
	if err != nil {
		return "", false, fmt.Errorf("second warm suspend: %w", err)
	}
	g2 := sus2.FilesystemGenerationID
	if g2 == "" || g2 == g1 {
		return "", false, fmt.Errorf("second warm suspend generation %q must be new (was %q)", g2, g1)
	}

	_, err = s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: g1})
	data, serr := requireStateError(err, sandboxdriver.ErrStateLost, "resume naming previous warm generation g1")
	if serr != nil {
		return "", false, serr
	}
	if data.FilesystemGenerationID == "" {
		return "", false, errors.New("STATE_LOST for g1 carries no filesystem_generation_id")
	}

	st, err := s.c.SandboxStatus(ctx, id)
	if err != nil {
		return "", false, fmt.Errorf("sandbox.status after refused g1 resume: %w", err)
	}
	if st.State != sandboxdriver.StateSuspended || st.SleepTier != sandboxdriver.SleepTierWarm || st.FilesystemGenerationID != g2 {
		return "", false, fmt.Errorf("after refused g1 resume sandbox is state=%q tier=%q gen=%q, want suspended warm at %q",
			st.State, st.SleepTier, st.FilesystemGenerationID, g2)
	}

	res2, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: g2})
	if err != nil {
		return "", false, fmt.Errorf("resume naming g2: %w", err)
	}
	if res2.State != sandboxdriver.StateRunning || res2.ResumedFromTier != sandboxdriver.SleepTierWarm || res2.FilesystemGenerationID != g2 {
		return "", false, fmt.Errorf("resume naming g2: state=%q tier=%q gen=%q, want running warm at %q",
			res2.State, res2.ResumedFromTier, res2.FilesystemGenerationID, g2)
	}

	// Second resume naming a consumed warm generation: STATE_LOST, 10 of 10.
	curGen := g2
	for trial := 0; trial < sleepWarmSingleUseTrials; trial++ {
		if trial > 0 {
			sus, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: sandboxdriver.SleepTierWarm})
			if err != nil {
				return "", false, fmt.Errorf("trial %d: warm suspend: %w", trial, err)
			}
			curGen = sus.FilesystemGenerationID
			res, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: curGen})
			if err != nil {
				return "", false, fmt.Errorf("trial %d: first warm resume of %s: %w", trial, curGen, err)
			}
			if res.State != sandboxdriver.StateRunning || res.FilesystemGenerationID != curGen {
				return "", false, fmt.Errorf("trial %d: first warm resume state=%q gen=%q, want running at %q", trial, res.State, res.FilesystemGenerationID, curGen)
			}
		}
		_, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: curGen})
		d, serr := requireStateError(err, sandboxdriver.ErrStateLost, fmt.Sprintf("trial %d second resume of consumed warm generation %s", trial, curGen))
		if serr != nil {
			return "", false, serr
		}
		if d.FilesystemGenerationID == "" {
			return "", false, fmt.Errorf("trial %d: STATE_LOST carries no filesystem_generation_id", trial)
		}
	}
	return fmt.Sprintf("stale warm generation refused without disturbing suspended state; consumed warm generation returned STATE_LOST %d/%d", sleepWarmSingleUseTrials, sleepWarmSingleUseTrials), false, nil
}

func checkSleepWarmClockStep(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()

	var tiers []string
	for _, tier := range []string{sandboxdriver.SleepTierWarm, sandboxdriver.SleepTierHot} {
		if s.caps.Advertises(tier) {
			tiers = append(tiers, tier)
		}
	}
	if len(tiers) == 0 {
		return "needs hot or warm advertised", true, nil
	}
	clockSleep := cfg.ClockSleep
	if clockSleep <= 0 {
		clockSleep = defaultClockSleep
	}
	clockBound := cfg.ClockBound
	if clockBound <= 0 {
		clockBound = defaultClockBound
	}

	var maxSkew time.Duration
	for _, tier := range tiers {
		skew, err := s.clockStepTier(ctx, tier, clockSleep, clockBound)
		if err != nil {
			return "", false, fmt.Errorf("tier %s: %w", tier, err)
		}
		if skew > maxSkew {
			maxSkew = skew
		}
	}
	return fmt.Sprintf("tiers=%v attempts=%d clock_sleep=%s clock_bound=%s max_abs_skew=%s",
		tiers, sleepClockStepAttempts, clockSleep, clockBound, maxSkew), false, nil
}

func (s *sleepSession) clockStepTier(ctx context.Context, tier string, clockSleep, clockBound time.Duration) (time.Duration, error) {
	created, cleanup, err := s.newSandbox(ctx)
	defer cleanup()
	if err != nil {
		return 0, err
	}
	id := created.SandboxID
	var maxAbs time.Duration
	for attempt := 0; attempt < sleepClockStepAttempts; attempt++ {
		sus, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: tier})
		if err != nil {
			return 0, fmt.Errorf("attempt %d: sandbox.suspend: %w", attempt, err)
		}
		timer := time.NewTimer(clockSleep)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return 0, ctx.Err()
		}
		res, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: sus.FilesystemGenerationID})
		if err != nil {
			return 0, fmt.Errorf("attempt %d: sandbox.resume: %w", attempt, err)
		}
		if res.State != sandboxdriver.StateRunning || res.ResumedFromTier != tier {
			return 0, fmt.Errorf("attempt %d: resume state=%q tier=%q, want running %s", attempt, res.State, res.ResumedFromTier, tier)
		}
		if res.ClockResynced != nil && !*res.ClockResynced {
			return 0, fmt.Errorf("attempt %d: resume reported clock_resynced=false", attempt)
		}

		t0 := time.Now()
		probe, err := s.c.ExecRun(ctx, sandboxdriver.ExecRunReq{SandboxID: id, Argv: sandboxdriver.GuestClockProbeArgv})
		t1 := time.Now()
		if err != nil {
			return 0, fmt.Errorf("attempt %d: clock probe exec.run: %w", attempt, err)
		}
		if probe.ExitCode != 0 {
			return 0, fmt.Errorf("attempt %d: clock probe exited %d", attempt, probe.ExitCode)
		}
		raw, derr := base64.StdEncoding.DecodeString(probe.StdoutB64)
		if derr != nil {
			return 0, fmt.Errorf("attempt %d: clock probe stdout not base64: %w", attempt, derr)
		}
		out := strings.TrimSpace(string(raw))
		ns, perr := strconv.ParseInt(out, 10, 64)
		if perr != nil {
			return 0, fmt.Errorf("attempt %d: clock probe stdout %q is not unix nanoseconds: %w", attempt, out, perr)
		}
		rtt := t1.Sub(t0)
		if rtt < 0 {
			rtt = 0
		}
		mid := t0.Add(rtt / 2)
		skew := time.Unix(0, ns).Sub(mid)
		absSkew := skew
		if absSkew < 0 {
			absSkew = -absSkew
		}
		limit := clockBound + rtt/2
		if absSkew > limit {
			return 0, fmt.Errorf("attempt %d: guest clock skew %s exceeds bound %s (clock_bound=%s + rtt/2=%s)",
				attempt, skew, limit, clockBound, rtt/2)
		}
		if absSkew > maxAbs {
			maxAbs = absSkew
		}
	}
	return maxAbs, nil
}

func checkSleepWarmDurability(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	if cfg.SleepFaultDir == "" {
		return "needs fault hook (Config.SleepFaultDir is empty)", true, nil
	}
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	if !s.caps.Advertises(sandboxdriver.SleepTierWarm) {
		s.close()
		return "driver does not advertise warm", true, nil
	}

	// 1. crash_mid_warm_suspend with a previous generation, then restart:
	// resume must serve the previous generation or STATE_LOST, never a partial image.
	prevTier := sandboxdriver.SleepTierWarm
	if s.caps.Advertises(sandboxdriver.SleepTierCold) {
		prevTier = sandboxdriver.SleepTierCold
	}
	created1, err := s.c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: s.cfg.ExpectedIsolation})
	if err != nil {
		s.close()
		return "", false, fmt.Errorf("crash_mid_warm_suspend create: %w", err)
	}
	id1, ref1 := created1.SandboxID, created1.RemoteRef
	if err := s.writeMarker(ctx, id1, "before-warm-crash"); err != nil {
		s.close()
		return "", false, fmt.Errorf("crash_mid_warm_suspend marker: %w", err)
	}
	prevSus, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id1, Tier: prevTier})
	if err != nil {
		s.close()
		return "", false, fmt.Errorf("crash_mid_warm_suspend previous %s suspend: %w", prevTier, err)
	}
	if _, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id1, ExpectedFilesystemGenerationID: prevSus.FilesystemGenerationID}); err != nil {
		s.close()
		return "", false, fmt.Errorf("crash_mid_warm_suspend previous resume: %w", err)
	}
	if err := s.writeFault(id1, map[string]string{"kind": "crash_mid_warm_suspend"}); err != nil {
		s.close()
		return "", false, err
	}
	if _, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id1, Tier: sandboxdriver.SleepTierWarm}); err == nil {
		s.close()
		return "", false, errors.New("crash_mid_warm_suspend: warm suspend succeeded instead of crashing")
	}
	s.close()

	s2, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, fmt.Errorf("restart after crash_mid_warm_suspend (with prior gen): %w", err)
	}
	defer func() {
		_, _ = s2.c.DestroySandboxWithRef(context.Background(), id1, ref1)
	}()
	res1, err := s2.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id1})
	if err != nil {
		if _, serr := requireStateError(err, sandboxdriver.ErrStateLost, "restart after crash_mid_warm_suspend"); serr != nil {
			s2.close()
			return "", false, serr
		}
		if rerr := s2.requireNotRunning(ctx, id1, "after crash_mid_warm_suspend STATE_LOST"); rerr != nil {
			s2.close()
			return "", false, rerr
		}
	} else {
		if res1.FilesystemGenerationID != prevSus.FilesystemGenerationID {
			s2.close()
			return "", false, fmt.Errorf("crash_mid_warm_suspend: restart served generation %q, want previous %q or STATE_LOST (partial image served)",
				res1.FilesystemGenerationID, prevSus.FilesystemGenerationID)
		}
		if got, rerr := s2.readMarker(ctx, id1); rerr != nil || got != "before-warm-crash" {
			s2.close()
			return "", false, fmt.Errorf("crash_mid_warm_suspend: HOME marker = %q, err=%v", got, rerr)
		}
	}
	_, _ = s2.c.DestroySandboxWithRef(ctx, id1, ref1)

	// 1b. crash_mid_warm_suspend on a sandbox with no prior generation -> STATE_LOST.
	created2, err := s2.c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: s2.cfg.ExpectedIsolation})
	if err != nil {
		s2.close()
		return "", false, fmt.Errorf("crash_mid_warm_suspend (fresh) create: %w", err)
	}
	id2, ref2 := created2.SandboxID, created2.RemoteRef
	if err := s2.writeFault(id2, map[string]string{"kind": "crash_mid_warm_suspend"}); err != nil {
		s2.close()
		return "", false, err
	}
	if _, err := s2.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id2, Tier: sandboxdriver.SleepTierWarm}); err == nil {
		s2.close()
		return "", false, errors.New("crash_mid_warm_suspend (fresh): warm suspend succeeded instead of crashing")
	}
	s2.close()

	s3, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, fmt.Errorf("restart after crash_mid_warm_suspend (fresh): %w", err)
	}
	defer s3.close()
	defer func() {
		_, _ = s3.c.DestroySandboxWithRef(context.Background(), id2, ref2)
	}()
	_, err = s3.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id2})
	if _, serr := requireStateError(err, sandboxdriver.ErrStateLost, "restart after first warm suspend crash"); serr != nil {
		return "", false, serr
	}
	if err := s3.requireNotRunning(ctx, id2, "after first warm suspend crash"); err != nil {
		return "", false, err
	}

	// 2. warm_snapshot_checksum -> STATE_CORRUPT (never resumed).
	chkID, chkGen, chkCleanup, err := s3.suspendedSandbox(ctx, sandboxdriver.SleepTierWarm, "warm-checksum")
	defer chkCleanup()
	if err != nil {
		return "", false, fmt.Errorf("warm_snapshot_checksum setup: %w", err)
	}
	if err := s3.writeFault(chkID, map[string]string{"kind": "warm_snapshot_checksum"}); err != nil {
		return "", false, err
	}
	_, err = s3.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: chkID, ExpectedFilesystemGenerationID: chkGen})
	chkData, serr := requireStateError(err, sandboxdriver.ErrStateCorrupt, "warm_snapshot_checksum")
	if serr != nil {
		return "", false, serr
	}
	if chkData.Tier == "" || chkData.FilesystemGenerationID == "" {
		return "", false, fmt.Errorf("warm_snapshot_checksum STATE_CORRUPT data not populated: %+v", chkData)
	}
	if err := s3.requireNotRunning(ctx, chkID, "after warm_snapshot_checksum"); err != nil {
		return "", false, err
	}
	if res, err := s3.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: chkID, ExpectedFilesystemGenerationID: chkGen}); err == nil {
		return "", false, fmt.Errorf("second resume after warm_snapshot_checksum answered state=%q", res.State)
	}

	// 3. warm_node_power_off -> STATE_LOST or announced cold resume, never running from the lost image.
	var mu sync.Mutex
	var notifs []sandboxdriver.SandboxStateNotif
	wake := make(chan struct{}, 1)
	unsub := s3.c.SubscribeState(func(n sandboxdriver.SandboxStateNotif) {
		mu.Lock()
		notifs = append(notifs, n)
		mu.Unlock()
		select {
		case wake <- struct{}{}:
		default:
		}
	})
	defer unsub()

	nlID, nlGen, nlCleanup, err := s3.suspendedSandbox(ctx, sandboxdriver.SleepTierWarm, "warm-node-loss")
	defer nlCleanup()
	if err != nil {
		return "", false, fmt.Errorf("warm_node_power_off setup: %w", err)
	}
	if err := s3.writeFault(nlID, map[string]string{"kind": "warm_node_power_off"}); err != nil {
		return "", false, err
	}
	nlRes, nlErr := s3.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: nlID, ExpectedFilesystemGenerationID: nlGen})
	nodeLossOutcome := "lost"
	if nlErr != nil {
		nlData, serr := requireStateError(nlErr, sandboxdriver.ErrStateLost, "warm_node_power_off")
		if serr != nil {
			return "", false, serr
		}
		if nlData.FilesystemGenerationID == "" {
			return "", false, fmt.Errorf("warm_node_power_off STATE_LOST data not populated: %+v", nlData)
		}
		if err := s3.requireNotRunning(ctx, nlID, "after warm_node_power_off"); err != nil {
			return "", false, err
		}
		if res, err := s3.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: nlID, ExpectedFilesystemGenerationID: nlGen}); err == nil {
			return "", false, fmt.Errorf("retry after warm_node_power_off answered state=%q", res.State)
		}
	} else {
		nodeLossOutcome = "announced-cold"
		if nlRes.ResumedFromTier != sandboxdriver.SleepTierCold {
			return "", false, fmt.Errorf("warm_node_power_off resumed from tier %q, want cold or STATE_LOST (never running from lost warm image)", nlRes.ResumedFromTier)
		}
		if nlRes.FilesystemGenerationID == "" || nlRes.FilesystemGenerationID == nlGen {
			return "", false, fmt.Errorf("warm_node_power_off cold fallback reused or omitted generation %q (was %q)", nlRes.FilesystemGenerationID, nlGen)
		}
		if s3.hs.Capabilities.PushState {
			findCommitted := func() bool {
				mu.Lock()
				defer mu.Unlock()
				for _, n := range notifs {
					if n.SandboxID == nlID &&
						n.DemotionState == sandboxdriver.DemotionStateCommitted &&
						n.SleepTier == sandboxdriver.SleepTierCold &&
						n.FilesystemGenerationID == nlRes.FilesystemGenerationID {
						return true
					}
				}
				return false
			}
			timer := time.NewTimer(sleepNotifyWithin)
			for !findCommitted() {
				select {
				case <-wake:
				case <-timer.C:
					return "", false, fmt.Errorf("warm_node_power_off resumed cold at %s without announcing a committed cold demotion within %s",
						nlRes.FilesystemGenerationID, sleepNotifyWithin)
				case <-ctx.Done():
					timer.Stop()
					return "", false, ctx.Err()
				}
			}
			timer.Stop()
		}
		if got, err := s3.readMarker(ctx, nlID); err != nil || got != "warm-node-loss" {
			return "", false, fmt.Errorf("warm_node_power_off cold fallback HOME marker = %q, err=%v", got, err)
		}
	}
	return fmt.Sprintf("crash_mid_warm_suspend clean across restart; warm_snapshot_checksum returned STATE_CORRUPT; warm_node_power_off=%s", nodeLossOutcome), false, nil
}

func checkSleepWarmSingleUseRecord(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	s, err := openSleepSession(ctx, cfg)
	if err != nil {
		return "", false, err
	}
	defer s.close()
	if !s.caps.Advertises(sandboxdriver.SleepTierWarm) {
		return "driver does not advertise warm", true, nil
	}

	created, cleanup, err := s.newSandbox(ctx)
	defer cleanup()
	if err != nil {
		return "", false, err
	}
	id := created.SandboxID
	if err := s.writeMarker(ctx, id, "cow-record"); err != nil {
		return "", false, err
	}
	sus, err := s.c.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: id, Tier: sandboxdriver.SleepTierWarm})
	if err != nil {
		return "", false, fmt.Errorf("warm suspend: %w", err)
	}
	gen := sus.FilesystemGenerationID
	res, err := s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: gen})
	if err != nil {
		return "", false, fmt.Errorf("warm resume: %w", err)
	}
	if res.State != sandboxdriver.StateRunning || res.ResumedFromTier != sandboxdriver.SleepTierWarm || res.FilesystemGenerationID != gen {
		return "", false, fmt.Errorf("warm resume: state=%q tier=%q gen=%q, want running warm at %q", res.State, res.ResumedFromTier, res.FilesystemGenerationID, gen)
	}

	// After a clean warm resume, status of the running sandbox may report
	// non-zero held_disk_bytes (snapshot file kept like MAP_PRIVATE copyonwrite).
	st, err := s.c.SandboxStatus(ctx, id)
	if err != nil {
		return "", false, fmt.Errorf("sandbox.status after warm resume: %w", err)
	}
	if err := sandboxdriver.ValidateStatusSandboxResp(st); err != nil {
		return "", false, fmt.Errorf("running status after warm resume invalid: %w", err)
	}
	if st.State != sandboxdriver.StateRunning || st.SleepTier != "" || st.HeldMemoryBytes != 0 {
		return "", false, fmt.Errorf("running status after warm resume: state=%q tier=%q held_mem=%d, want running/empty/0",
			st.State, st.SleepTier, st.HeldMemoryBytes)
	}

	// A resume naming the consumed generation still returns STATE_LOST even while
	// the snapshot file remains on disk (non-zero held_disk_bytes).
	_, err = s.c.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: id, ExpectedFilesystemGenerationID: gen})
	data, serr := requireStateError(err, sandboxdriver.ErrStateLost, "resume naming consumed warm generation while running")
	if serr != nil {
		return "", false, serr
	}
	if data.FilesystemGenerationID == "" {
		return "", false, errors.New("STATE_LOST for consumed warm generation carries no filesystem_generation_id")
	}

	// The refused second resume must leave the running sandbox intact.
	stAfter, err := s.c.SandboxStatus(ctx, id)
	if err != nil || stAfter.State != sandboxdriver.StateRunning {
		return "", false, fmt.Errorf("sandbox.status after refused second resume: %+v err=%v", stAfter, err)
	}
	if got, err := s.readMarker(ctx, id); err != nil || got != "cow-record" {
		return "", false, fmt.Errorf("HOME marker after refused second resume = %q, err=%v", got, err)
	}
	return fmt.Sprintf("running status held_disk_bytes=%d; consumed generation %s refused with STATE_LOST", st.HeldDiskBytes, gen), false, nil
}
