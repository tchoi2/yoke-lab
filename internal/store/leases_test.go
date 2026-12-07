package store

import (
	"errors"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTestDaemonStore(t *testing.T) *DaemonStore {
	t.Helper()
	ds, err := OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	return ds
}

func TestSessionLeaseLifecycleAndFencing(t *testing.T) {
	ds := openTestDaemonStore(t)
	t0 := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)

	// Missing lease returns ErrNotFound.
	if _, err := ds.GetSessionLease("ses-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetSessionLease(missing) err=%v, want ErrNotFound", err)
	}

	// Acquire initial headless lease.
	l1, err := ds.AcquireSessionLease("ses-1", "holder-a", "headless", 30*time.Second, t0)
	if err != nil {
		t.Fatalf("AcquireSessionLease initial: %v", err)
	}
	if l1.SessionKey != "ses-1" || l1.HolderID != "holder-a" || l1.Mode != "headless" || l1.FenceToken != 1 {
		t.Fatalf("unexpected initial lease: %+v", l1)
	}

	got, err := ds.GetSessionLease("ses-1")
	if err != nil {
		t.Fatalf("GetSessionLease: %v", err)
	}
	if got != l1 {
		t.Fatalf("GetSessionLease=%+v, want %+v", got, l1)
	}

	// Contention: another holder cannot acquire before expiry (including exact whole-second vs sub-second timestamp).
	tSub := t0.Add(500 * time.Millisecond)
	if _, err := ds.AcquireSessionLease("ses-1", "holder-b", "pty", 30*time.Second, tSub); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("contended acquire err=%v, want ErrLeaseHeld", err)
	}

	// Same holder can re-acquire (and switch mode), bumping fence token.
	l2, err := ds.AcquireSessionLease("ses-1", "holder-a", "headless", 30*time.Second, t0.Add(5*time.Second))
	if err != nil {
		t.Fatalf("re-acquire by same holder: %v", err)
	}
	if l2.FenceToken != 2 {
		t.Fatalf("re-acquire fence=%d, want 2", l2.FenceToken)
	}

	// Renew with stale fence fails with ErrLeaseLost.
	if _, err := ds.RenewSessionLease("ses-1", "holder-a", 1, 30*time.Second, t0.Add(10*time.Second)); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("renew stale fence err=%v, want ErrLeaseLost", err)
	}

	// Renew with current fence succeeds and extends expiry.
	l3, err := ds.RenewSessionLease("ses-1", "holder-a", 2, 30*time.Second, t0.Add(10*time.Second))
	if err != nil {
		t.Fatalf("renew current fence: %v", err)
	}
	if l3.FenceToken != 2 {
		t.Fatalf("renew changed fence=%d, want 2", l3.FenceToken)
	}
	exp3, err := time.Parse(time.RFC3339Nano, l3.ExpiresAt)
	if err != nil {
		t.Fatalf("parse ExpiresAt %q: %v", l3.ExpiresAt, err)
	}
	if !exp3.Equal(t0.Add(40 * time.Second)) {
		t.Fatalf("renewed expiry=%v, want %v", exp3, t0.Add(40*time.Second))
	}

	// Still held at exact expiry instant (expires_at < now is false).
	if _, err := ds.AcquireSessionLease("ses-1", "holder-b", "pty", 30*time.Second, t0.Add(40*time.Second)); !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("acquire at exact expiry err=%v, want ErrLeaseHeld", err)
	}

	// After expiry (even by 1ns), another holder steals the lease and bumps fence_token.
	l4, err := ds.AcquireSessionLease("ses-1", "holder-b", "pty", 30*time.Second, t0.Add(40*time.Second+time.Nanosecond))
	if err != nil {
		t.Fatalf("steal expired lease: %v", err)
	}
	if l4.HolderID != "holder-b" || l4.Mode != "pty" || l4.FenceToken != 3 {
		t.Fatalf("unexpected stolen lease: %+v", l4)
	}

	// Old holder releasing with stale fence MUST NOT clear holder-b's lease!
	if err := ds.ReleaseSessionLease("ses-1", "holder-a", 2); err != nil {
		t.Fatalf("stale release err=%v", err)
	}
	stillHeld, err := ds.GetSessionLease("ses-1")
	if err != nil || stillHeld.HolderID != "holder-b" || stillHeld.FenceToken != 3 {
		t.Fatalf("stale release clobbered replacement lease: got=%+v err=%v", stillHeld, err)
	}

	// Wrong fence by current holder also MUST NOT clear the lease.
	if err := ds.ReleaseSessionLease("ses-1", "holder-b", 2); err != nil {
		t.Fatalf("wrong-fence release err=%v", err)
	}
	if _, err := ds.GetSessionLease("ses-1"); err != nil {
		t.Fatalf("wrong-fence release deleted lease: %v", err)
	}

	// Exact (holderID, fenceToken) releases cleanly.
	if err := ds.ReleaseSessionLease("ses-1", "holder-b", 3); err != nil {
		t.Fatalf("valid release: %v", err)
	}
	if _, err := ds.GetSessionLease("ses-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after release GetSessionLease err=%v, want ErrNotFound", err)
	}
}

func TestSessionLeaseValidationAndSubsecondOrdering(t *testing.T) {
	ds := openTestDaemonStore(t)
	// Exact whole-second expiry vs sub-second check (guards against RFC3339Nano 'Z' > '.' lexicographic pitfall).
	tExact := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	if _, err := ds.AcquireSessionLease("ses-ord", "h1", "headless", time.Second, tExact); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	// Expires at 20:00:01.000000000Z. At 20:00:01.100000000Z it MUST be expired.
	if _, err := ds.AcquireSessionLease("ses-ord", "h2", "pty", time.Second, tExact.Add(1100*time.Millisecond)); err != nil {
		t.Fatalf("expected expired whole-second lease to be acquirable at +1.1s, got err=%v", err)
	}

	// Invalid mode rejected.
	if _, err := ds.AcquireSessionLease("ses-bad", "h1", "invalid", time.Second, tExact); err == nil {
		t.Fatalf("expected error for invalid mode")
	}
}

func TestSessionLeaseConcurrentAcquire(t *testing.T) {
	ds := openTestDaemonStore(t)
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)

	const workers = 12
	var wg sync.WaitGroup
	winners := make(chan SessionLease, workers)
	heldErrs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			holder := "holder-" + string(rune('a'+idx))
			l, err := ds.AcquireSessionLease("ses-race", holder, "headless", 30*time.Second, now)
			if err == nil {
				winners <- l
			} else if errors.Is(err, ErrLeaseHeld) {
				heldErrs <- err
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	close(winners)
	close(heldErrs)

	if len(winners) != 1 {
		t.Fatalf("got %d lease winners, want exactly 1", len(winners))
	}
	if len(heldErrs) != workers-1 {
		t.Fatalf("got %d ErrLeaseHeld, want %d", len(heldErrs), workers-1)
	}
}

func TestRecordCumulativeCostDeltaResetAndHarnessIsolation(t *testing.T) {
	ds := openTestDaemonStore(t)
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)

	assertNear := func(got, want float64, label string) {
		t.Helper()
		if math.Abs(got-want) > 1e-9 {
			t.Fatalf("%s: got %.9f, want %.9f", label, got, want)
		}
	}

	// Turn 1: no prior row -> delta = cur, reset = false.
	d1, r1, err := ds.RecordCumulativeCost("claude-code", "sid-1", 0.001186, now)
	if err != nil {
		t.Fatalf("turn 1: %v", err)
	}
	assertNear(d1, 0.001186, "turn 1 delta")
	if r1 {
		t.Fatalf("turn 1 reset=true, want false")
	}

	// Turn 2: cumulative increases -> delta = cur - prev, reset = false.
	d2, r2, err := ds.RecordCumulativeCost("claude-code", "sid-1", 0.001774, now.Add(time.Second))
	if err != nil {
		t.Fatalf("turn 2: %v", err)
	}
	assertNear(d2, 0.000588, "turn 2 delta")
	if r2 {
		t.Fatalf("turn 2 reset=true, want false")
	}

	// Turn 3 (same cumulative total) -> delta = 0, reset = false.
	d3, r3, err := ds.RecordCumulativeCost("claude-code", "sid-1", 0.001774, now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("turn 3: %v", err)
	}
	assertNear(d3, 0.0, "turn 3 delta")
	if r3 {
		t.Fatalf("turn 3 reset=true, want false")
	}

	// Turn 4: fresh process reset (cur < prev) -> delta = cur (NOT 0!), reset = true!
	d4, r4, err := ds.RecordCumulativeCost("claude-code", "sid-1", 0.000410, now.Add(3*time.Second))
	if err != nil {
		t.Fatalf("turn 4: %v", err)
	}
	assertNear(d4, 0.000410, "turn 4 reset delta")
	if !r4 {
		t.Fatalf("turn 4 reset=false, want true")
	}

	// Turn 5: continues accumulating from new watermark 0.000410.
	d5, r5, err := ds.RecordCumulativeCost("claude-code", "sid-1", 0.000910, now.Add(4*time.Second))
	if err != nil {
		t.Fatalf("turn 5: %v", err)
	}
	assertNear(d5, 0.000500, "turn 5 post-reset delta")
	if r5 {
		t.Fatalf("turn 5 reset=true, want false")
	}

	// Keyed by (harness, native_session_id): another harness with SAME sid-1 starts independently.
	do1, ro1, err := ds.RecordCumulativeCost("opencode", "sid-1", 0.000250, now.Add(5*time.Second))
	if err != nil {
		t.Fatalf("other harness: %v", err)
	}
	assertNear(do1, 0.000250, "other harness delta")
	if ro1 {
		t.Fatalf("other harness reset=true, want false (must not collide with claude-code watermark)")
	}

	// GetCostWatermark reports each harness's watermark independently.
	wCC, okCC, err := ds.GetCostWatermark("claude-code", "sid-1")
	if err != nil || !okCC {
		t.Fatalf("GetCostWatermark(claude-code): ok=%v err=%v", okCC, err)
	}
	assertNear(wCC, 0.000910, "claude-code watermark")

	wOC, okOC, err := ds.GetCostWatermark("opencode", "sid-1")
	if err != nil || !okOC {
		t.Fatalf("GetCostWatermark(opencode): ok=%v err=%v", okOC, err)
	}
	assertNear(wOC, 0.000250, "opencode watermark")

	// Negative input clamps to 0.
	dn, rn, err := ds.RecordCumulativeCost("claude-code", "sid-neg", -0.5, now)
	if err != nil {
		t.Fatalf("negative input: %v", err)
	}
	assertNear(dn, 0.0, "negative delta")
	if rn {
		t.Fatalf("negative initial reset=true, want false")
	}
}
