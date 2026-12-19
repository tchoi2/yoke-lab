package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func running(tier, gen string) sandboxdriver.ResumeSandboxResp {
	return sandboxdriver.ResumeSandboxResp{SandboxID: "sb", State: sandboxdriver.StateRunning, ResumedFromTier: tier, FilesystemGenerationID: gen}
}

func stateErr(kind error) error {
	return &sandboxdriver.StateError{Kind: kind, Data: sandboxdriver.StateErrorData{Tier: "hot", FilesystemGenerationID: "g1"}}
}

func TestClassifyWakeTable(t *testing.T) {
	both := []string{"hot", "cold"}
	cases := []struct {
		name   string
		in     wakeInput
		path   string
		reason string
		demote bool
	}{
		// Clean rows (plan 2.3).
		{"hot clean", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, Resp: running("hot", "g1")}, WakePathHot, "", false},
		{"cold clean", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, Resp: running("cold", "g1")}, WakePathCold, "", false},
		{"cold after announced demotion from hot", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g2", AdvertisedTiers: both, Resp: running("cold", "g2")}, WakePathCold, "", true},

		// P5 I4 opt-in unclean recovery rows (AllowedRepair == true).
		{"unclean recovered clean", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, AllowedRepair: true, Resp: func() sandboxdriver.ResumeSandboxResp {
			r := running("cold", "g2")
			r.RecoveredFromUncleanShutdown = true
			return r
		}()}, WakePathUncleanRecovered, "", false},
		{"unclean recovered from hot recorded tier", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, AllowedRepair: true, Resp: func() sandboxdriver.ResumeSandboxResp {
			r := running("cold", "g2")
			r.RecoveredFromUncleanShutdown = true
			return r
		}()}, WakePathUncleanRecovered, "", false},
		{"repair error", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, AllowedRepair: true, Err: stateErr(sandboxdriver.ErrStateCorrupt)}, WakePathRehydrateFallback, FallbackRepairFailed, false},
		{"repair timeout", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, AllowedRepair: true, TimedOut: true, Err: context.DeadlineExceeded}, WakePathRehydrateFallback, FallbackRepairFailed, false},
		{"repair missing recovered flag", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, AllowedRepair: true, Resp: running("cold", "g2")}, WakePathRehydrateFallback, FallbackRepairFailed, false},
		{"repair returned same generation", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, AllowedRepair: true, Resp: func() sandboxdriver.ResumeSandboxResp {
			r := running("cold", "g1")
			r.RecoveredFromUncleanShutdown = true
			return r
		}()}, WakePathRehydrateFallback, FallbackRepairFailed, false},
		{"repair returned empty generation", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, AllowedRepair: true, Resp: func() sandboxdriver.ResumeSandboxResp {
			r := running("cold", "")
			r.RecoveredFromUncleanShutdown = true
			return r
		}()}, WakePathRehydrateFallback, FallbackRepairFailed, false},
		{"repair returned hot instead of cold", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, AllowedRepair: true, Resp: func() sandboxdriver.ResumeSandboxResp {
			r := running("hot", "g2")
			r.RecoveredFromUncleanShutdown = true
			return r
		}()}, WakePathRehydrateFallback, FallbackRepairFailed, false},
		{"repair cold not advertised", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: []string{"hot"}, AllowedRepair: true, Resp: func() sandboxdriver.ResumeSandboxResp {
			r := running("cold", "g2")
			r.RecoveredFromUncleanShutdown = true
			return r
		}()}, WakePathRehydrateFallback, FallbackRepairFailed, false},
		{"repair not running", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, AllowedRepair: true, Resp: sandboxdriver.ResumeSandboxResp{State: sandboxdriver.StateSuspended, ResumedFromTier: "cold", FilesystemGenerationID: "g2", RecoveredFromUncleanShutdown: true}}, WakePathRehydrateFallback, FallbackRepairFailed, false},

		// Typed errors and transport outcomes.
		{"STATE_LOST", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, Err: stateErr(sandboxdriver.ErrStateLost)}, WakePathRehydrateFallback, FallbackStateLost, false},
		{"STATE_LOST over rpc", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, Err: &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeStateLost, Message: "lost"}}, WakePathRehydrateFallback, FallbackStateLost, false},
		{"STATE_CORRUPT", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, Err: stateErr(sandboxdriver.ErrStateCorrupt)}, WakePathRehydrateFallback, FallbackStateCorrupt, false},
		{"STATE_UNCLEAN is fallback in P4", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, Err: stateErr(sandboxdriver.ErrStateUnclean)}, WakePathRehydrateFallback, FallbackStateUnclean, false},
		{"timeout flag", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, TimedOut: true, Err: context.DeadlineExceeded}, WakePathRehydrateFallback, FallbackTimeout, false},
		{"driver timeout code", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, Err: fmt.Errorf("x: %w", sandboxdriver.ErrTimeout)}, WakePathRehydrateFallback, FallbackTimeout, false},
		{"not found", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, Err: sandboxdriver.ErrNotFound}, WakePathRehydrateFallback, FallbackStateLost, false},
		{"other error", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, Err: errors.New("boom")}, WakePathRehydrateFallback, FallbackResumeError, false},

		// Every I2 mismatch shape: older, unknown, empty returned, empty expected,
		// new without the repair flag, and a repair the request never allowed.
		{"older generation", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g2", AdvertisedTiers: both, Resp: running("hot", "g1")}, WakePathRehydrateFallback, FallbackGenerationMismatch, false},
		{"unknown generation", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g2", AdvertisedTiers: both, Resp: running("cold", "zz")}, WakePathRehydrateFallback, FallbackGenerationMismatch, false},
		{"empty returned generation", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, Resp: running("hot", "")}, WakePathRehydrateFallback, FallbackGenerationMismatch, false},
		{"empty expected generation", wakeInput{RecordedTier: "hot", ExpectedGeneration: "", AdvertisedTiers: both, Resp: running("hot", "")}, WakePathRehydrateFallback, FallbackGenerationMismatch, false},
		{"empty expected, non-empty returned", wakeInput{RecordedTier: "hot", ExpectedGeneration: "", AdvertisedTiers: both, Resp: running("hot", "g1")}, WakePathRehydrateFallback, FallbackGenerationMismatch, false},
		{"case-different generation", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, Resp: running("hot", "G1")}, WakePathRehydrateFallback, FallbackGenerationMismatch, false},
		{"new generation without repair flag", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, Resp: running("cold", "g3")}, WakePathRehydrateFallback, FallbackGenerationMismatch, false},
		{"repair not requested", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, Resp: func() sandboxdriver.ResumeSandboxResp {
			r := running("cold", "g3")
			r.RecoveredFromUncleanShutdown = true
			return r
		}()}, WakePathRehydrateFallback, FallbackUnrequestedRepair, false},

		// Tier trust rules.
		{"tier not advertised by handshake", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: []string{"cold"}, Resp: running("hot", "g1")}, WakePathRehydrateFallback, FallbackTierNotAdvertised, false},
		{"no advertised tiers at all", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", Resp: running("cold", "g1")}, WakePathRehydrateFallback, FallbackTierNotAdvertised, false},
		{"warm never trusted in P4", wakeInput{RecordedTier: "warm", ExpectedGeneration: "g1", AdvertisedTiers: []string{"hot", "warm", "cold"}, Resp: running("warm", "g1")}, WakePathRehydrateFallback, FallbackTierUnsupported, false},
		{"promoted above recorded tier", wakeInput{RecordedTier: "cold", ExpectedGeneration: "g1", AdvertisedTiers: both, Resp: running("hot", "g1")}, WakePathRehydrateFallback, FallbackTierPromoted, false},
		{"missing resumed_from_tier", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, Resp: running("", "g1")}, WakePathRehydrateFallback, FallbackInvalidResponse, false},
		{"unknown resumed_from_tier", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, Resp: running("lukewarm", "g1")}, WakePathRehydrateFallback, FallbackInvalidResponse, false},
		{"not running", wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: both, Resp: sandboxdriver.ResumeSandboxResp{State: sandboxdriver.StateSuspended, ResumedFromTier: "hot", FilesystemGenerationID: "g1"}}, WakePathRehydrateFallback, FallbackInvalidResponse, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := classifyWake(c.in)
			if got.Path != c.path || got.Reason != c.reason || got.Demoted != c.demote {
				t.Fatalf("classifyWake = %+v, want path=%s reason=%s demoted=%v", got, c.path, c.reason, c.demote)
			}
			// Setup script and notice follow the path (I5).
			if got.clean() == got.runsSetupScript() {
				t.Fatalf("clean=%v but runsSetupScript=%v", got.clean(), got.runsSetupScript())
			}
		})
	}
}

// TestClassifyWakeMutationsBite proves the generation rows of the table fail
// when the classifier is mutated to trust an empty generation or to skip the
// comparison.
func TestClassifyWakeMutationsBite(t *testing.T) {
	empty := wakeInput{RecordedTier: "hot", ExpectedGeneration: "g1", AdvertisedTiers: []string{"hot"}, Resp: running("hot", ""), mutantTrustEmptyGeneration: true}
	if got := classifyWake(empty); got.Path == WakePathRehydrateFallback {
		t.Fatalf("mutant trusting empty generation still falls back: the empty-generation row would not bite")
	}
	stale := wakeInput{RecordedTier: "hot", ExpectedGeneration: "g2", AdvertisedTiers: []string{"hot"}, Resp: running("hot", "g1"), mutantSkipGenerationCompare: true}
	if got := classifyWake(stale); got.Path == WakePathRehydrateFallback {
		t.Fatalf("mutant skipping comparison still falls back: the stale-generation row would not bite")
	}
}

func TestWakeNoticeWordings(t *testing.T) {
	cold := buildColdWakeNotice(false)
	if !strings.HasPrefix(cold, "[environment notice]") || !strings.Contains(cold, "every process was stopped") || strings.Contains(cold, "reset") || strings.Contains(cold, "durable storage") {
		t.Fatalf("cold notice = %q", cold)
	}
	if d := buildColdWakeNotice(true); !strings.Contains(d, "woke from durable storage after its node was lost or drained") {
		t.Fatalf("demoted cold notice = %q", d)
	}
	fb := buildFallbackWakeNotice([]string{"node_modules"}, true, FallbackStateCorrupt)
	if !strings.HasPrefix(fb, buildWakeNotice([]string{"node_modules"}, true)) || !strings.HasSuffix(fb, "(state_corrupt).") {
		t.Fatalf("fallback notice = %q", fb)
	}
	fbRec := buildFallbackWakeNotice([]string{"node_modules"}, true, FallbackRecordFailed)
	if !strings.HasPrefix(fbRec, buildWakeNotice([]string{"node_modules"}, true)) || !strings.HasSuffix(fbRec, "(record_failed).") {
		t.Fatalf("record_failed notice = %q", fbRec)
	}
	if got := buildFallbackWakeNotice(nil, false, ""); got != buildWakeNotice(nil, false) {
		t.Fatalf("no-tier recreated notice changed: %q", got)
	}
	for _, n := range []string{
		cold,
		buildColdWakeNotice(true),
		fb,
		fbRec,
		buildRecoveryWakeNotice([]string{"node_modules"}, true),
		buildRecoveryWakeNotice(nil, false),
		buildFallbackWakeNotice(nil, false, FallbackRepairFailed),
		buildFallbackWakeNotice(nil, false, FallbackAdvertLost),
		buildFallbackWakeNotice(nil, false, FallbackMismatch),
		buildFallbackWakeNotice(nil, false, FallbackEgressMismatch),
	} {
		for i := 0; i < len(n); i++ {
			if n[i] > 0x7e || (n[i] < 0x20 && n[i] != '\n') {
				t.Fatalf("notice not ASCII: %q", n)
			}
		}
	}
	rec := buildRecoveryWakeNotice([]string{"node_modules"}, true)
	if !strings.HasPrefix(rec, "[environment notice]") || !strings.Contains(rec, "unclean shutdown") || !strings.Contains(rec, "workspace was restored from the last verified snapshot") {
		t.Fatalf("recovery notice = %q", rec)
	}
	recMeta := buildRecoveryWakeNoticeMeta([]string{"node_modules"}, true)
	if recMeta.Subkind != "wake" || recMeta.Tier != "cold" || recMeta.WakePath != WakePathUncleanRecovered ||
		recMeta.FallbackReason != "" || !recMeta.SnapshotRestored || !recMeta.SetupRan ||
		len(recMeta.IgnoredDirs) != 1 || recMeta.IgnoredDirs[0] != "node_modules" {
		t.Fatalf("buildRecoveryWakeNoticeMeta = %+v", recMeta)
	}

	// Structured notice metadata must distinguish a real cold-tier wake from a
	// sleep rehydrate fallback and from a plain non-tiered snapshot wake.
	coldMeta := coldWakeNoticeMeta()
	if coldMeta.Subkind != "wake" || coldMeta.Tier != "cold" || coldMeta.WakePath != WakePathCold ||
		coldMeta.FallbackReason != "" || coldMeta.SnapshotRestored || coldMeta.SetupRan {
		t.Fatalf("coldWakeNoticeMeta = %+v", coldMeta)
	}
	fbMeta := buildFallbackWakeNoticeMeta([]string{"node_modules"}, true, FallbackStateCorrupt)
	if fbMeta.Subkind != "wake" || fbMeta.Tier != "cold" || fbMeta.WakePath != WakePathRehydrateFallback ||
		fbMeta.FallbackReason != FallbackStateCorrupt || !fbMeta.SnapshotRestored || !fbMeta.SetupRan ||
		len(fbMeta.IgnoredDirs) != 1 || fbMeta.IgnoredDirs[0] != "node_modules" {
		t.Fatalf("buildFallbackWakeNoticeMeta(fallback) = %+v", fbMeta)
	}
	plainMeta := buildFallbackWakeNoticeMeta([]string{"node_modules"}, false, "")
	if plainMeta.Subkind != "wake" || plainMeta.Tier != "cold" || plainMeta.WakePath != "" ||
		plainMeta.FallbackReason != "" || !plainMeta.SnapshotRestored || plainMeta.SetupRan {
		t.Fatalf("buildFallbackWakeNoticeMeta(plain) = %+v", plainMeta)
	}
}

func TestValidateSleepTierConfig(t *testing.T) {
	ok := []struct {
		tiers []string
		to    time.Duration
		drv   []RemoteDriverConfig
	}{
		{nil, 0, nil},
		{[]string{"hot"}, time.Second, nil},
		{[]string{"cold"}, time.Second, []RemoteDriverConfig{{Name: "a", SleepTiers: []string{"cold"}}}},
		{[]string{"hot", "cold"}, time.Second, nil},
	}
	for i, c := range ok {
		if err := validateSleepTierConfig(c.tiers, c.to, c.drv); err != nil {
			t.Fatalf("ok case %d: %v", i, err)
		}
	}
	bad := []struct {
		tiers []string
		to    time.Duration
		drv   []RemoteDriverConfig
	}{
		{[]string{"warm"}, time.Second, nil},
		{[]string{"lukewarm"}, time.Second, nil},
		{[]string{"cold", "hot"}, time.Second, nil},
		{[]string{"hot", "hot"}, time.Second, nil},
		{[]string{"hot"}, 0, nil},
		{[]string{"hot"}, time.Second, []RemoteDriverConfig{{Name: "a", SleepTiers: []string{"cold"}}}},
		{nil, 0, []RemoteDriverConfig{{Name: "a", SleepTiers: []string{"hot"}}}},
	}
	for i, c := range bad {
		if err := validateSleepTierConfig(c.tiers, c.to, c.drv); err == nil {
			t.Fatalf("bad case %d (%+v) accepted", i, c)
		}
	}
}

func TestReconcileSuspendedSleepCheck(t *testing.T) {
	active := store.SleepGeneration{GenerationID: "g1", Tier: "hot", State: store.SleepGenerationActive}
	both := []string{"hot", "cold"}
	cases := []struct {
		name           string
		active         store.SleepGeneration
		poll           remote.StateEvent
		effectiveTiers []string
		want           string
	}{
		{
			name:           "valid_hot",
			active:         active,
			poll:           remote.StateEvent{State: sandboxdriver.StateSuspended, SleepTier: "hot", FilesystemGenerationID: "g1"},
			effectiveTiers: both,
			want:           "",
		},
		{
			name:           "recorded_tier_advert_lost",
			active:         active,
			poll:           remote.StateEvent{State: sandboxdriver.StateSuspended, SleepTier: "hot", FilesystemGenerationID: "g1"},
			effectiveTiers: []string{"cold"},
			want:           FallbackAdvertLost,
		},
		{
			name:           "no_tiers_advertised",
			active:         active,
			poll:           remote.StateEvent{State: sandboxdriver.StateSuspended, SleepTier: "hot", FilesystemGenerationID: "g1"},
			effectiveTiers: nil,
			want:           FallbackAdvertLost,
		},
		{
			name:           "reported_tier_changed_after_driver_restart",
			active:         active,
			poll:           remote.StateEvent{State: sandboxdriver.StateSuspended, SleepTier: "cold", FilesystemGenerationID: "g1"},
			effectiveTiers: both,
			want:           FallbackMismatch,
		},
		{
			name:           "reported_generation_changed_after_driver_restart",
			active:         active,
			poll:           remote.StateEvent{State: sandboxdriver.StateSuspended, SleepTier: "hot", FilesystemGenerationID: "g2"},
			effectiveTiers: both,
			want:           FallbackMismatch,
		},
		{
			name:           "reported_generation_empty",
			active:         active,
			poll:           remote.StateEvent{State: sandboxdriver.StateSuspended, SleepTier: "hot", FilesystemGenerationID: ""},
			effectiveTiers: both,
			want:           FallbackMismatch,
		},
		{
			name:           "reported_tier_empty",
			active:         active,
			poll:           remote.StateEvent{State: sandboxdriver.StateSuspended, SleepTier: "", FilesystemGenerationID: "g1"},
			effectiveTiers: both,
			want:           FallbackMismatch,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := reconcileSuspendedSleepCheck(&tc.active, tc.poll, tc.effectiveTiers); got != tc.want {
				t.Fatalf("reconcileSuspendedSleepCheck = %q, want %q", got, tc.want)
			}
		})
	}
	if got := reconcileSuspendedSleepCheck(nil, remote.StateEvent{State: sandboxdriver.StateSuspended}, both); got != "" {
		t.Fatalf("reconcileSuspendedSleepCheck(nil) = %q, want empty", got)
	}
}
