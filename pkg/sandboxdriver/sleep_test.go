package sandboxdriver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func intPtr(v int) *int     { return &v }
func i64Ptr(v int64) *int64 { return &v }
func boolPtr(v bool) *bool  { return &v }
func fixedTime() time.Time  { return time.Date(2026, 12, 18, 1, 2, 3, 0, time.UTC) }

func fullSleepCap() *sandboxdriver.SleepTiersCapability {
	return &sandboxdriver.SleepTiersCapability{
		Tiers: []sandboxdriver.SleepTierAdvert{
			{Tier: "hot", ResumeP50Ms: 1, ResumeP95Ms: 5, SuspendP50Ms: 1, HeldMemoryBytesPerGiB: 1 << 30, Survives: sandboxdriver.SurvivesDriverRestart, MeasuredAt: fixedTime(), SampleCount: 10},
			{Tier: "warm", Survives: sandboxdriver.SurvivesNodeReboot, Standby: &sandboxdriver.StandbyAdvert{SlotsPerNode: 4, ReplenishP50Ms: 3500}},
			{Tier: "cold", Survives: sandboxdriver.SurvivesNodeLoss, HeldDiskBytesPerGiB: 1 << 20},
		},
		DemoteWithoutResume: true, DemotionFence: true, FSCKRecovery: true, ClockResync: true, ReportsPlacement: true, ReportsHeldCost: true,
	}
}

func roundTrip[T any](t *testing.T, in T) T {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip mismatch:\n in=%+v\nout=%+v\njson=%s", in, out, b)
	}
	return out
}

func TestSleepTierWireRoundTrip(t *testing.T) {
	roundTrip(t, sandboxdriver.Capabilities{Exec: true, SuspendResume: true, SleepTiers: fullSleepCap()})
	roundTrip(t, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "warm", ExpectedFilesystemGenerationID: "g1"})
	roundTrip(t, sandboxdriver.SuspendSandboxResp{SandboxID: "sb", State: "suspended", Tier: "hot", FilesystemGenerationID: "g1",
		HeldMemoryBytes: 10, HeldDiskBytes: 20, PlacementKey: "node-a", StandbySlotsFree: intPtr(0)})
	roundTrip(t, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: "g1", AllowFSCKRecovery: true})
	roundTrip(t, sandboxdriver.ResumeSandboxResp{SandboxID: "sb", State: "running", ResumedFromTier: "cold", FilesystemGenerationID: "g2",
		RecoveredFromUncleanShutdown: true, ClockResynced: boolPtr(false), ClockResidualSkewUs: i64Ptr(-12), PlacementKey: "node-b", StandbySlotUsed: boolPtr(true)})
	roundTrip(t, sandboxdriver.StatusSandboxResp{SandboxID: "sb", State: "suspended", ObservedAt: fixedTime(), SleepTier: "warm",
		FilesystemGenerationID: "g3", HeldMemoryBytes: 1, HeldDiskBytes: 2, PlacementKey: "p", StandbySlotsFree: intPtr(2),
		DemotionState: "in_progress", DemotionTargetTier: "cold", DemotionStartedAt: fixedTime()})
	roundTrip(t, sandboxdriver.ListedSandbox{SandboxID: "sb", RemoteRef: "r", Status: "running", CreatedAt: fixedTime(), SleepTier: "hot",
		FilesystemGenerationID: "g", HeldMemoryBytes: 5, PlacementKey: "p", DemotionState: "committed", DemotionTargetTier: "hot"})
	roundTrip(t, sandboxdriver.SandboxStateNotif{SandboxID: "sb", State: "suspended", ObservedAt: fixedTime(), SleepTier: "cold",
		FilesystemGenerationID: "g4", Reason: "node_drain", PlacementKey: "p", HeldMemoryBytes: 0, HeldDiskBytes: 9,
		DemotionState: "committed", DemotionTargetTier: "cold", DemotionStartedAt: fixedTime()})
	roundTrip(t, sandboxdriver.StateErrorData{Tier: "warm", FilesystemGenerationID: "g", Detail: "x"})
}

func TestSleepFieldsRoundTripThroughNDJSONCodec(t *testing.T) {
	var buf bytes.Buffer
	fw := sandboxdriver.NewFrameWriter(&buf, 1<<20)
	in := sandboxdriver.SuspendSandboxResp{SandboxID: "sb", State: "suspended", Tier: "warm", FilesystemGenerationID: "g9", HeldDiskBytes: 7}
	if err := fw.WriteResponse(json.RawMessage(`1`), in, nil); err != nil {
		t.Fatal(err)
	}
	msg, err := sandboxdriver.NewFrameReader(&buf, 1<<20).ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var out sandboxdriver.SuspendSandboxResp
	if err := json.Unmarshal(msg.Result, &out); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("codec round trip: %+v != %+v", out, in)
	}
}

// Pre-tier drivers and clients must see identical bytes: no new key may appear
// when no new field is set.
func TestLegacyWireOmitsSleepFields(t *testing.T) {
	cases := map[string]struct {
		v    any
		want string
	}{
		"handshake caps": {sandboxdriver.Capabilities{Exec: true}, `{"exec":true,"upload":false,"download":false,"pty":false,"suspend_resume":false,"push_state":false}`},
		"suspend req":    {sandboxdriver.SuspendSandboxReq{SandboxID: "s"}, `{"sandbox_id":"s"}`},
		"suspend resp":   {sandboxdriver.SuspendSandboxResp{SandboxID: "s", State: "suspended"}, `{"sandbox_id":"s","state":"suspended"}`},
		"resume req":     {sandboxdriver.ResumeSandboxReq{SandboxID: "s"}, `{"sandbox_id":"s"}`},
		"resume resp":    {sandboxdriver.ResumeSandboxResp{SandboxID: "s", State: "running"}, `{"sandbox_id":"s","state":"running"}`},
	}
	for name, c := range cases {
		b, err := json.Marshal(c.v)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != c.want {
			t.Errorf("%s: got %s want %s", name, b, c.want)
		}
	}
	for _, v := range []any{sandboxdriver.StatusSandboxResp{SandboxID: "s", State: "running"}, sandboxdriver.ListedSandbox{SandboxID: "s"}, sandboxdriver.SandboxStateNotif{SandboxID: "s", State: "running"}} {
		b, _ := json.Marshal(v)
		for _, k := range []string{"tier", "generation", "held_", "placement", "demotion", "reason", "standby"} {
			if strings.Contains(string(b), k) {
				t.Errorf("%T leaks %q when unset: %s", v, k, b)
			}
		}
	}
}

func TestLegacyHandshakeOmitsSleepTiers(t *testing.T) {
	legacy := []byte(`{"protocol_version":"` + sandboxdriver.ProtocolVersion + `","name":"old","driver_version":"1","isolation_levels":["I3"],"capabilities":{"exec":true,"upload":true,"download":true,"pty":true,"suspend_resume":true,"push_state":true},"keepalive_interval_sec":60}`)
	var hs sandboxdriver.HandshakeResp
	if err := json.Unmarshal(legacy, &hs); err != nil {
		t.Fatal(err)
	}
	if hs.Capabilities.SleepTiers != nil {
		t.Fatal("legacy handshake must decode SleepTiers to nil")
	}
	out, _ := json.Marshal(hs)
	if strings.Contains(string(out), "sleep_tiers") {
		t.Fatalf("re-encoded legacy handshake gained sleep_tiers: %s", out)
	}
	if hs.Capabilities.SleepTiers.Advertises("hot") {
		t.Fatal("nil capability must advertise nothing")
	}
}

func TestStateErrorCodesUnwrap(t *testing.T) {
	cases := []struct {
		code     int
		sentinel error
	}{
		{sandboxdriver.ErrCodeStateLost, sandboxdriver.ErrStateLost},
		{sandboxdriver.ErrCodeStateCorrupt, sandboxdriver.ErrStateCorrupt},
		{sandboxdriver.ErrCodeStateUnclean, sandboxdriver.ErrStateUnclean},
	}
	if sandboxdriver.ErrCodeStateLost != -32009 || sandboxdriver.ErrCodeStateCorrupt != -32010 || sandboxdriver.ErrCodeStateUnclean != -32011 {
		t.Fatal("state error code values are part of v1 and must not change")
	}
	want := sandboxdriver.StateErrorData{Tier: "warm", FilesystemGenerationID: "gen-1", Detail: "node gone"}
	for _, c := range cases {
		// Handler error -> wire -> JSON -> client RPCError.
		rpc := sandboxdriver.ErrorToRPC(&sandboxdriver.StateError{Kind: c.sentinel, Data: want})
		if rpc.Code != c.code {
			t.Fatalf("%v: code %d want %d", c.sentinel, rpc.Code, c.code)
		}
		b, err := json.Marshal(rpc)
		if err != nil {
			t.Fatal(err)
		}
		var wire sandboxdriver.RPCError
		if err := json.Unmarshal(b, &wire); err != nil {
			t.Fatal(err)
		}
		var err2 error = &wire
		for _, other := range cases {
			if got := errors.Is(err2, other.sentinel); got != (other.sentinel == c.sentinel) {
				t.Errorf("code %d: errors.Is(%v)=%v", c.code, other.sentinel, got)
			}
		}
		got, ok := sandboxdriver.DecodeStateErrorData(err2)
		if !ok || got != want {
			t.Errorf("code %d: DecodeStateErrorData = %+v ok=%v, want %+v", c.code, got, ok, want)
		}
		// A bare sentinel (no data) also maps to the right code.
		if r := sandboxdriver.ErrorToRPC(c.sentinel); r.Code != c.code || r.Data != nil {
			t.Errorf("bare sentinel %v -> %+v", c.sentinel, r)
		}
		if r := sandboxdriver.ErrorToRPC(errors.Join(errors.New("ctx"), c.sentinel)); r.Code != c.code {
			t.Errorf("wrapped sentinel %v -> code %d", c.sentinel, r.Code)
		}
	}
}

func TestDecodeStateErrorDataRejectsBadInput(t *testing.T) {
	long := strings.Repeat("a", sandboxdriver.MaxFilesystemGenerationIDLen+1)
	bad := []struct {
		name string
		err  error
	}{
		{"nil", nil},
		{"unrelated code", &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeNotFound, Data: map[string]any{"tier": "hot"}}},
		{"no data", &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeStateLost}},
		{"unknown tier", &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeStateLost, Data: map[string]any{"tier": "tepid"}}},
		{"oversized generation", &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeStateLost, Data: map[string]any{"filesystem_generation_id": long}}},
		{"control char generation", &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeStateLost, Data: map[string]any{"filesystem_generation_id": "g\n1"}}},
		{"wrong data shape", &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeStateLost, Data: "just a string"}},
		{"non-state StateError kind", &sandboxdriver.StateError{Kind: errors.New("x")}},
	}
	for _, c := range bad {
		if _, ok := sandboxdriver.DecodeStateErrorData(c.err); ok {
			t.Errorf("%s: DecodeStateErrorData accepted bad input", c.name)
		}
	}
	// Oversized detail is truncated, not rejected, and never splits UTF-8.
	d, ok := sandboxdriver.DecodeStateErrorData(&sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeStateCorrupt,
		Data: map[string]any{"detail": strings.Repeat("\u00e9", 2000)}})
	if !ok || len(d.Detail) > sandboxdriver.MaxStateErrorDetailLen || !strings.HasSuffix(d.Detail, "\u00e9") {
		t.Errorf("detail not truncated cleanly: ok=%v len=%d", ok, len(d.Detail))
	}
	// A StateError with a non-state Kind never gets a state code.
	if r := sandboxdriver.ErrorToRPC(&sandboxdriver.StateError{Kind: errors.New("x")}); r.Code != sandboxdriver.ErrCodeInternal {
		t.Errorf("bad kind mapped to %d", r.Code)
	}
	// Handler-side data is bounded on the way out too, in Data and in Message.
	for _, wrapped := range []error{
		&sandboxdriver.StateError{Kind: sandboxdriver.ErrStateLost, Data: sandboxdriver.StateErrorData{Detail: strings.Repeat("x", 5000)}},
		fmt.Errorf("resume: %w", &sandboxdriver.StateError{Kind: sandboxdriver.ErrStateLost, Data: sandboxdriver.StateErrorData{Detail: strings.Repeat("x", 5000)}}),
	} {
		r := sandboxdriver.ErrorToRPC(wrapped)
		if r.Code != sandboxdriver.ErrCodeStateLost {
			t.Fatalf("code %d", r.Code)
		}
		if got := r.Data.(sandboxdriver.StateErrorData); len(got.Detail) != sandboxdriver.MaxStateErrorDetailLen {
			t.Errorf("outgoing detail len %d", len(got.Detail))
		}
		if max := sandboxdriver.MaxStateErrorDetailLen + len(sandboxdriver.ErrStateLost.Error()) + 2; len(r.Message) > max {
			t.Errorf("message not bounded: len %d > %d", len(r.Message), max)
		}
	}
}

func TestSleepTierHelpers(t *testing.T) {
	for tier, rank := range map[string]int{"hot": 3, "warm": 2, "cold": 1, "": 0, "HOT": 0, " hot": 0} {
		if got := sandboxdriver.SleepTierRank(tier); got != rank {
			t.Errorf("rank(%q)=%d want %d", tier, got, rank)
		}
		if sandboxdriver.IsValidSleepTier(tier) != (rank > 0) {
			t.Errorf("IsValidSleepTier(%q) wrong", tier)
		}
	}
	c := fullSleepCap()
	if !c.Advertises("warm") || c.Advertises("tepid") || c.Advertises("") {
		t.Error("Advertises wrong")
	}
	if strings.Join(sandboxdriver.GuestClockProbeArgv, " ") != "date -u +%s%N" {
		t.Error("probe argv changed")
	}
}

func TestValidateSleepTiersCapability(t *testing.T) {
	if err := sandboxdriver.ValidateSleepTiersCapability(nil); err != nil {
		t.Fatalf("nil must be valid: %v", err)
	}
	if err := sandboxdriver.ValidateSleepTiersCapability(fullSleepCap()); err != nil {
		t.Fatalf("full capability must be valid: %v", err)
	}
	if err := sandboxdriver.ValidateSleepTiersCapability(&sandboxdriver.SleepTiersCapability{}); err != nil {
		t.Fatalf("empty tiers must be valid: %v", err)
	}
	mut := func(f func(c *sandboxdriver.SleepTiersCapability)) *sandboxdriver.SleepTiersCapability {
		c := fullSleepCap()
		f(c)
		return c
	}
	bad := map[string]*sandboxdriver.SleepTiersCapability{
		"unknown tier":     mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[0].Tier = "tepid" }),
		"empty tier":       mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[0].Tier = "" }),
		"padded tier":      mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[0].Tier = "hot " }),
		"duplicate tier":   mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[1].Tier = "hot"; c.Tiers[1].Standby = nil }),
		"too many tiers":   mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers = append(c.Tiers, c.Tiers[0]) }),
		"unknown survives": mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[0].Survives = "forever" }),
		"standby on hot": mut(func(c *sandboxdriver.SleepTiersCapability) {
			c.Tiers[0].Standby = &sandboxdriver.StandbyAdvert{SlotsPerNode: 1}
		}),
		"standby on cold":   mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[2].Standby = &sandboxdriver.StandbyAdvert{} }),
		"negative slots":    mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[1].Standby.SlotsPerNode = -1 }),
		"negative replen":   mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[1].Standby.ReplenishP50Ms = -1 }),
		"negative resume":   mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[0].ResumeP50Ms = -1 }),
		"negative p95":      mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[0].ResumeP95Ms = -0.5 }),
		"negative suspend":  mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[0].SuspendP50Ms = -1 }),
		"negative held mem": mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[0].HeldMemoryBytesPerGiB = -1 }),
		"negative held dsk": mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[2].HeldDiskBytesPerGiB = -1 }),
		"negative samples":  mut(func(c *sandboxdriver.SleepTiersCapability) { c.Tiers[0].SampleCount = -1 }),
	}
	for name, c := range bad {
		if err := sandboxdriver.ValidateSleepTiersCapability(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidateSuspendResumeResp(t *testing.T) {
	okSus := sandboxdriver.SuspendSandboxResp{SandboxID: "s", State: "suspended", Tier: "warm", FilesystemGenerationID: "g1"}
	susCases := []struct {
		name string
		req  sandboxdriver.SuspendSandboxReq
		resp sandboxdriver.SuspendSandboxResp
		ok   bool
	}{
		{"legacy", sandboxdriver.SuspendSandboxReq{SandboxID: "s"}, sandboxdriver.SuspendSandboxResp{SandboxID: "s", State: "suspended"}, true},
		{"tier match", sandboxdriver.SuspendSandboxReq{Tier: "warm"}, okSus, true},
		{"default tier reported", sandboxdriver.SuspendSandboxReq{}, okSus, true},
		{"unknown request tier", sandboxdriver.SuspendSandboxReq{Tier: "tepid"}, okSus, false},
		{"tier substituted", sandboxdriver.SuspendSandboxReq{Tier: "hot"}, okSus, false},
		{"tier omitted", sandboxdriver.SuspendSandboxReq{Tier: "warm"}, sandboxdriver.SuspendSandboxResp{State: "suspended"}, false},
		{"unknown resp tier", sandboxdriver.SuspendSandboxReq{}, func() sandboxdriver.SuspendSandboxResp { r := okSus; r.Tier = "x"; return r }(), false},
		{"missing generation", sandboxdriver.SuspendSandboxReq{Tier: "warm"}, func() sandboxdriver.SuspendSandboxResp { r := okSus; r.FilesystemGenerationID = ""; return r }(), false},
		{"bad generation chars", sandboxdriver.SuspendSandboxReq{Tier: "warm"}, func() sandboxdriver.SuspendSandboxResp { r := okSus; r.FilesystemGenerationID = "a b"; return r }(), false},
		{"not suspended", sandboxdriver.SuspendSandboxReq{Tier: "warm"}, func() sandboxdriver.SuspendSandboxResp { r := okSus; r.State = "running"; return r }(), false},
		{"negative held", sandboxdriver.SuspendSandboxReq{Tier: "warm"}, func() sandboxdriver.SuspendSandboxResp { r := okSus; r.HeldDiskBytes = -1; return r }(), false},
		{"negative standby", sandboxdriver.SuspendSandboxReq{Tier: "warm"}, func() sandboxdriver.SuspendSandboxResp { r := okSus; r.StandbySlotsFree = intPtr(-1); return r }(), false},
		{"bad placement", sandboxdriver.SuspendSandboxReq{Tier: "warm"}, func() sandboxdriver.SuspendSandboxResp { r := okSus; r.PlacementKey = "a\x00b"; return r }(), false},
		{"generation without tier bad", sandboxdriver.SuspendSandboxReq{}, sandboxdriver.SuspendSandboxResp{State: "suspended", FilesystemGenerationID: "a b"}, false},
		{"bad expected generation in request", sandboxdriver.SuspendSandboxReq{Tier: "cold", ExpectedFilesystemGenerationID: "g 1"}, sandboxdriver.SuspendSandboxResp{State: "suspended", Tier: "cold", FilesystemGenerationID: "g2"}, false},
	}
	for _, c := range susCases {
		if err := sandboxdriver.ValidateSuspendResp(c.req, c.resp); (err == nil) != c.ok {
			t.Errorf("suspend %s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}

	okRes := sandboxdriver.ResumeSandboxResp{SandboxID: "s", State: "running", ResumedFromTier: "hot", FilesystemGenerationID: "g1"}
	repaired := sandboxdriver.ResumeSandboxResp{SandboxID: "s", State: "running", ResumedFromTier: "cold", FilesystemGenerationID: "g2", RecoveredFromUncleanShutdown: true}
	allow := sandboxdriver.ResumeSandboxReq{ExpectedFilesystemGenerationID: "g1", AllowFSCKRecovery: true}
	deny := sandboxdriver.ResumeSandboxReq{ExpectedFilesystemGenerationID: "g1"}
	mutR := func(r sandboxdriver.ResumeSandboxResp, f func(*sandboxdriver.ResumeSandboxResp)) sandboxdriver.ResumeSandboxResp {
		f(&r)
		return r
	}
	resCases := []struct {
		name string
		req  sandboxdriver.ResumeSandboxReq
		resp sandboxdriver.ResumeSandboxResp
		ok   bool
	}{
		{"legacy", sandboxdriver.ResumeSandboxReq{}, sandboxdriver.ResumeSandboxResp{State: "running"}, true},
		{"clean", deny, okRes, true},
		{"repaired and allowed", allow, repaired, true},
		{"repair not allowed (I3)", deny, repaired, false},
		{"repair without opt-in field", sandboxdriver.ResumeSandboxReq{}, repaired, false},
		{"repair not cold", allow, mutR(repaired, func(r *sandboxdriver.ResumeSandboxResp) { r.ResumedFromTier = "hot" }), false},
		{"repair tier omitted", allow, mutR(repaired, func(r *sandboxdriver.ResumeSandboxResp) { r.ResumedFromTier = "" }), false},
		{"repair reused generation", allow, mutR(repaired, func(r *sandboxdriver.ResumeSandboxResp) { r.FilesystemGenerationID = "g1" }), false},
		{"repair no generation", allow, mutR(repaired, func(r *sandboxdriver.ResumeSandboxResp) { r.FilesystemGenerationID = "" }), false},
		{"unknown tier", deny, mutR(okRes, func(r *sandboxdriver.ResumeSandboxResp) { r.ResumedFromTier = "tepid" }), false},
		{"not running", deny, mutR(okRes, func(r *sandboxdriver.ResumeSandboxResp) { r.State = "suspended" }), false},
		{"bad generation", deny, mutR(okRes, func(r *sandboxdriver.ResumeSandboxResp) { r.FilesystemGenerationID = "g\t1" }), false},
		{"bad placement", deny, mutR(okRes, func(r *sandboxdriver.ResumeSandboxResp) { r.PlacementKey = strings.Repeat("p", 300) }), false},
		{"bad expected generation in request", sandboxdriver.ResumeSandboxReq{ExpectedFilesystemGenerationID: "g 1"}, okRes, false},
	}
	for _, c := range resCases {
		if err := sandboxdriver.ValidateResumeResp(c.req, c.resp); (err == nil) != c.ok {
			t.Errorf("resume %s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestValidateSleepViews(t *testing.T) {
	now := fixedTime()
	status := func(f func(*sandboxdriver.StatusSandboxResp)) sandboxdriver.StatusSandboxResp {
		r := sandboxdriver.StatusSandboxResp{SandboxID: "s", State: "suspended", SleepTier: "warm", FilesystemGenerationID: "g"}
		f(&r)
		return r
	}
	cases := []struct {
		name string
		r    sandboxdriver.StatusSandboxResp
		ok   bool
	}{
		{"none", sandboxdriver.StatusSandboxResp{State: "running"}, true},
		{"running with held", status(func(r *sandboxdriver.StatusSandboxResp) { r.State = "running"; r.HeldDiskBytes = 5 }), true},
		{"in progress", status(func(r *sandboxdriver.StatusSandboxResp) {
			r.DemotionState = "in_progress"
			r.DemotionTargetTier = "cold"
			r.DemotionStartedAt = now
		}), true},
		{"committed", status(func(r *sandboxdriver.StatusSandboxResp) {
			r.SleepTier = "cold"
			r.DemotionState = "committed"
			r.DemotionTargetTier = "cold"
		}), true},
		{"unknown tier", status(func(r *sandboxdriver.StatusSandboxResp) { r.SleepTier = "x" }), false},
		{"negative held", status(func(r *sandboxdriver.StatusSandboxResp) { r.HeldMemoryBytes = -1 }), false},
		{"unknown demotion state", status(func(r *sandboxdriver.StatusSandboxResp) { r.DemotionState = "later" }), false},
		{"target without state", status(func(r *sandboxdriver.StatusSandboxResp) { r.DemotionTargetTier = "cold" }), false},
		{"started without state", status(func(r *sandboxdriver.StatusSandboxResp) { r.DemotionStartedAt = now }), false},
		{"promotion in progress", status(func(r *sandboxdriver.StatusSandboxResp) {
			r.DemotionState = "in_progress"
			r.DemotionTargetTier = "hot"
			r.DemotionStartedAt = now
		}), false},
		{"same-tier in progress", status(func(r *sandboxdriver.StatusSandboxResp) {
			r.DemotionState = "in_progress"
			r.DemotionTargetTier = "warm"
			r.DemotionStartedAt = now
		}), false},
		{"in progress no start", status(func(r *sandboxdriver.StatusSandboxResp) {
			r.DemotionState = "in_progress"
			r.DemotionTargetTier = "cold"
		}), false},
		{"in progress no generation", status(func(r *sandboxdriver.StatusSandboxResp) {
			r.FilesystemGenerationID = ""
			r.DemotionState = "in_progress"
			r.DemotionTargetTier = "cold"
			r.DemotionStartedAt = now
		}), false},
		{"committed target != tier", status(func(r *sandboxdriver.StatusSandboxResp) { r.DemotionState = "committed"; r.DemotionTargetTier = "cold" }), false},
		{"committed no generation", status(func(r *sandboxdriver.StatusSandboxResp) {
			r.FilesystemGenerationID = ""
			r.DemotionState = "committed"
			r.DemotionTargetTier = "warm"
		}), false},
		{"demotion bad target", status(func(r *sandboxdriver.StatusSandboxResp) {
			r.DemotionState = "in_progress"
			r.DemotionTargetTier = "?"
			r.DemotionStartedAt = now
		}), false},
	}
	for _, c := range cases {
		if err := sandboxdriver.ValidateStatusSandboxResp(c.r); (err == nil) != c.ok {
			t.Errorf("status %s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}
	if err := sandboxdriver.ValidateListedSandbox(sandboxdriver.ListedSandbox{SandboxID: "s", SleepTier: "nope"}); err == nil {
		t.Error("list entry with unknown tier accepted")
	}
	if err := sandboxdriver.ValidateListedSandbox(sandboxdriver.ListedSandbox{SandboxID: "s", SleepTier: "hot", FilesystemGenerationID: "g"}); err != nil {
		t.Errorf("good list entry rejected: %v", err)
	}
	n := sandboxdriver.SandboxStateNotif{SandboxID: "s", State: "suspended", SleepTier: "cold", FilesystemGenerationID: "g", Reason: "memory_pressure"}
	if err := sandboxdriver.ValidateSandboxStateNotif(n); err != nil {
		t.Errorf("good notif rejected: %v", err)
	}
	n.Reason = "because"
	if err := sandboxdriver.ValidateSandboxStateNotif(n); err == nil {
		t.Error("unknown reason accepted")
	}
}

func TestValidateRequestsBounds(t *testing.T) {
	if err := sandboxdriver.ValidateSuspendReq(sandboxdriver.SuspendSandboxReq{Tier: "Hot"}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
		t.Errorf("case-variant tier: %v", err)
	}
	if err := sandboxdriver.ValidateSuspendReq(sandboxdriver.SuspendSandboxReq{Tier: "cold", ExpectedFilesystemGenerationID: strings.Repeat("a", 257)}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
		t.Errorf("oversized suspend expected generation: %v", err)
	}
	if err := sandboxdriver.ValidateSuspendReq(sandboxdriver.SuspendSandboxReq{Tier: "cold", ExpectedFilesystemGenerationID: "g 1"}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
		t.Errorf("whitespace suspend expected generation: %v", err)
	}
	if err := sandboxdriver.ValidateResumeReq(sandboxdriver.ResumeSandboxReq{ExpectedFilesystemGenerationID: strings.Repeat("a", 257)}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
		t.Errorf("oversized expected generation: %v", err)
	}
}

// ---- end-to-end over the real Server and Client ----

type tierHandler struct {
	*stubServerHandler
	caps    sandboxdriver.Capabilities
	suspend func(sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error)
	resume  func(sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error)
	status  func() (sandboxdriver.StatusSandboxResp, error)
	list    func() (sandboxdriver.ListSandboxesResp, error)
	notif   *sandboxdriver.SandboxStateNotif
	gotSus  *sandboxdriver.SuspendSandboxReq
	gotRes  *sandboxdriver.ResumeSandboxReq
}

func (h *tierHandler) Handshake(context.Context, sandboxdriver.HandshakeReq) (sandboxdriver.HandshakeResp, error) {
	return sandboxdriver.HandshakeResp{ProtocolVersion: sandboxdriver.ProtocolVersion, Name: "tier", DriverVersion: "1", IsolationLevels: []string{"I3"}, Capabilities: h.caps, KeepaliveIntervalSec: 60}, nil
}
func (h *tierHandler) SuspendSandbox(_ context.Context, r sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	h.gotSus = &r
	return h.suspend(r)
}
func (h *tierHandler) ResumeSandbox(_ context.Context, r sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
	h.gotRes = &r
	return h.resume(r)
}
func (h *tierHandler) SandboxStatus(context.Context, sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
	return h.status()
}
func (h *tierHandler) ListSandboxes(context.Context, sandboxdriver.ListSandboxesReq) (sandboxdriver.ListSandboxesResp, error) {
	return h.list()
}
func (h *tierHandler) CreateSandbox(_ context.Context, _ sandboxdriver.CreateSandboxReq, n sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	if h.notif != nil {
		_ = n.NotifySandboxState(*h.notif)
	}
	return sandboxdriver.CreateSandboxResp{SandboxID: "sb-1", RealizedIsolation: "I3", State: sandboxdriver.StateRunning}, nil
}

func startTier(t *testing.T, h *tierHandler, opts ...sandboxdriver.ServerOption) *sandboxdriver.Client {
	t.Helper()
	if h.stubServerHandler == nil {
		h.stubServerHandler = &stubServerHandler{}
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	srv := sandboxdriver.NewServer(h, opts...)
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx, inR, outW); close(done) }()
	cli, err := sandboxdriver.NewClientFromStreams(outR, inW, sandboxdriver.ClientConfig{ClientName: "test", ClientVersion: "1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cli.Close()
		cancel()
		_ = inW.Close()
		_ = outW.Close()
		<-done
	})
	return cli
}

func tierCaps() sandboxdriver.Capabilities {
	return sandboxdriver.Capabilities{Exec: true, SuspendResume: true, PushState: true, SandboxList: true,
		SleepTiers: &sandboxdriver.SleepTiersCapability{Tiers: []sandboxdriver.SleepTierAdvert{{Tier: "hot"}, {Tier: "cold"}}, FSCKRecovery: true}}
}

func TestClientServerSuspendResumeTiers(t *testing.T) {
	h := &tierHandler{caps: tierCaps()}
	h.suspend = func(r sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
		return sandboxdriver.SuspendSandboxResp{SandboxID: r.SandboxID, State: "suspended", Tier: r.Tier, FilesystemGenerationID: "g1", HeldMemoryBytes: 42}, nil
	}
	h.resume = func(r sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
		return sandboxdriver.ResumeSandboxResp{SandboxID: r.SandboxID, State: "running", ResumedFromTier: "hot", FilesystemGenerationID: r.ExpectedFilesystemGenerationID}, nil
	}
	cli := startTier(t, h)
	ctx := context.Background()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	hs, _ := cli.HandshakeInfo()
	if !hs.Capabilities.SleepTiers.Advertises("cold") {
		t.Fatal("handshake sleep_tiers lost over the wire")
	}
	// Returned info is a deep copy: mutating it must not affect the cache.
	hs.Capabilities.SleepTiers.Tiers[0].Tier = "mutated"
	if hs2, _ := cli.HandshakeInfo(); !hs2.Capabilities.SleepTiers.Advertises("hot") {
		t.Fatal("HandshakeInfo aliases cached sleep_tiers")
	}

	resp, err := cli.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"})
	if err != nil || resp.Tier != "hot" || resp.FilesystemGenerationID != "g1" || resp.HeldMemoryBytes != 42 {
		t.Fatalf("suspend: %+v %v", resp, err)
	}
	if h.gotSus.Tier != "hot" {
		t.Fatalf("tier not delivered: %+v", h.gotSus)
	}
	rr, err := cli.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: "g1"})
	if err != nil || rr.ResumedFromTier != "hot" || rr.FilesystemGenerationID != "g1" {
		t.Fatalf("resume: %+v %v", rr, err)
	}
	if h.gotRes.ExpectedFilesystemGenerationID != "g1" || h.gotRes.AllowFSCKRecovery {
		t.Fatalf("resume req not delivered: %+v", h.gotRes)
	}

	// Legacy wrappers send an empty tier and no expected generation.
	if _, err := cli.SuspendSandbox(ctx, "sb"); err != nil {
		t.Fatal(err)
	}
	if h.gotSus.Tier != "" {
		t.Fatalf("legacy SuspendSandbox sent tier %q", h.gotSus.Tier)
	}
	if _, err := cli.ResumeSandbox(ctx, "sb"); err != nil {
		t.Fatal(err)
	}
	if h.gotRes.ExpectedFilesystemGenerationID != "" || h.gotRes.AllowFSCKRecovery {
		t.Fatalf("legacy ResumeSandbox sent %+v", h.gotRes)
	}
}

func TestClientRefusesUnadvertisedAndInvalidTier(t *testing.T) {
	h := &tierHandler{caps: tierCaps()}
	h.suspend = func(r sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
		return sandboxdriver.SuspendSandboxResp{SandboxID: r.SandboxID, State: "suspended", Tier: r.Tier, FilesystemGenerationID: "g"}, nil
	}
	// Count suspend requests that reach the server: the client must refuse these
	// itself, so the server (which would also refuse) never sees them.
	var suspendDispatched atomic.Int32
	cli := startTier(t, h, sandboxdriver.WithBeforeDispatch(func(m string) {
		if m == sandboxdriver.MethodSandboxSuspend {
			suspendDispatched.Add(1)
		}
	}))
	ctx := context.Background()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "warm"}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("unadvertised tier: %v", err)
	}
	if _, err := cli.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "bogus"}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
		t.Fatalf("invalid tier: %v", err)
	}
	if n := suspendDispatched.Load(); n != 0 {
		t.Fatalf("%d suspend request(s) reached the server; the client must refuse locally", n)
	}
	if h.gotSus != nil {
		t.Fatal("a refused request reached the driver")
	}
	// Sanity: an advertised tier does dispatch, so the counter is live.
	if _, err := cli.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"}); err != nil {
		t.Fatal(err)
	}
	if suspendDispatched.Load() != 1 {
		t.Fatal("dispatch counter did not observe the advertised-tier request")
	}
}

// The server enforces the same rule independently of the client.
func TestServerRefusesUnadvertisedAndInvalidTier(t *testing.T) {
	h := &tierHandler{caps: tierCaps()}
	h.suspend = func(r sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
		return sandboxdriver.SuspendSandboxResp{}, nil
	}
	h.resume = func(r sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
		return sandboxdriver.ResumeSandboxResp{}, nil
	}
	cli := startTier(t, h)
	ctx := context.Background()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	var out sandboxdriver.SuspendSandboxResp
	err := cli.Call(ctx, sandboxdriver.MethodSandboxSuspend, map[string]any{"sandbox_id": "sb", "tier": "warm"}, &out)
	if !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("unadvertised tier at server: %v", err)
	}
	err = cli.Call(ctx, sandboxdriver.MethodSandboxSuspend, map[string]any{"sandbox_id": "sb", "tier": "WARM"}, &out)
	if !errors.Is(err, sandboxdriver.ErrInvalidParams) {
		t.Fatalf("invalid tier at server: %v", err)
	}
	var rout sandboxdriver.ResumeSandboxResp
	err = cli.Call(ctx, sandboxdriver.MethodSandboxResume, map[string]any{"sandbox_id": "sb", "expected_filesystem_generation_id": "bad id"}, &rout)
	if !errors.Is(err, sandboxdriver.ErrInvalidParams) {
		t.Fatalf("invalid expected generation at server: %v", err)
	}
	if h.gotSus != nil || h.gotRes != nil {
		t.Fatal("refused request reached the handler")
	}
	// A driver with no sleep_tiers refuses every explicit tier.
	h2 := &tierHandler{caps: sandboxdriver.Capabilities{SuspendResume: true}}
	h2.suspend = h.suspend
	cli2 := startTier(t, h2)
	if _, err := cli2.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	err = cli2.Call(ctx, sandboxdriver.MethodSandboxSuspend, map[string]any{"sandbox_id": "sb", "tier": "hot"}, &out)
	if !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("no capability, tier requested: %v", err)
	}
	// ...but a tier-less request still reaches a legacy driver untouched.
	if err := cli2.Call(ctx, sandboxdriver.MethodSandboxSuspend, map[string]any{"sandbox_id": "sb"}, &out); err != nil {
		t.Fatalf("legacy suspend: %v", err)
	}
}

func TestClientRejectsMalformedDriverResponses(t *testing.T) {
	h := &tierHandler{caps: tierCaps()}
	h.suspend = func(r sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
		// A lying driver: substitutes a different tier.
		return sandboxdriver.SuspendSandboxResp{SandboxID: r.SandboxID, State: "suspended", Tier: "cold", FilesystemGenerationID: "g"}, nil
	}
	h.resume = func(r sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
		// Claims an unclean repair nobody asked for.
		return sandboxdriver.ResumeSandboxResp{SandboxID: r.SandboxID, State: "running", ResumedFromTier: "cold", FilesystemGenerationID: "g2", RecoveredFromUncleanShutdown: true}, nil
	}
	h.status = func() (sandboxdriver.StatusSandboxResp, error) {
		return sandboxdriver.StatusSandboxResp{SandboxID: "sb", State: "suspended", ObservedAt: time.Now(), SleepTier: "lukewarm"}, nil
	}
	h.list = nil
	cli := startTier(t, h)
	ctx := context.Background()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.SuspendSandboxWith(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: "sb", Tier: "hot"}); err == nil {
		t.Error("substituted tier accepted")
	}
	if _, err := cli.ResumeSandboxWith(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: "sb", ExpectedFilesystemGenerationID: "g1"}); err == nil {
		t.Error("unauthorized repair accepted")
	}
	if _, err := cli.SandboxStatus(ctx, "sb"); err == nil {
		t.Error("malformed status accepted")
	}
}

// One malformed entry must not fail the whole list (that would blind the orphan
// scan); only that entry's optional sleep fields are dropped.
func TestListSandboxesStripsMalformedSleepFieldsPerEntry(t *testing.T) {
	h := &tierHandler{caps: tierCaps()}
	h.list = func() (sandboxdriver.ListSandboxesResp, error) {
		return sandboxdriver.ListSandboxesResp{Sandboxes: []sandboxdriver.ListedSandbox{
			{SandboxID: "good", RemoteRef: "r1", Status: "suspended", SleepTier: "warm", FilesystemGenerationID: "g1", HeldDiskBytes: 5},
			{SandboxID: "bad", RemoteRef: "r2", Status: "running", Labels: map[string]string{"k": "v"}, SleepTier: "lukewarm", FilesystemGenerationID: "g2", HeldDiskBytes: -3, StandbySlotsFree: intPtr(1), PlacementKey: "p"},
			{SandboxID: "plain", RemoteRef: "r3", Status: "running"},
		}}, nil
	}
	cli := startTier(t, h)
	ctx := context.Background()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	resp, err := cli.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("one bad entry failed the whole list: %v", err)
	}
	if len(resp.Sandboxes) != 3 {
		t.Fatalf("entries dropped: %+v", resp.Sandboxes)
	}
	if g := resp.Sandboxes[0]; g.SleepTier != "warm" || g.FilesystemGenerationID != "g1" || g.HeldDiskBytes != 5 {
		t.Errorf("valid entry altered: %+v", g)
	}
	b := resp.Sandboxes[1]
	if b.SandboxID != "bad" || b.RemoteRef != "r2" || b.Status != "running" || b.Labels["k"] != "v" {
		t.Errorf("identity of malformed entry lost: %+v", b)
	}
	if b.SleepTier != "" || b.FilesystemGenerationID != "" || b.HeldDiskBytes != 0 || b.PlacementKey != "" || b.StandbySlotsFree != nil {
		t.Errorf("malformed sleep fields not stripped: %+v", b)
	}
}

func TestClientMapsStateErrorsEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		kind error
		code int
	}{
		{sandboxdriver.ErrStateLost, -32009}, {sandboxdriver.ErrStateCorrupt, -32010}, {sandboxdriver.ErrStateUnclean, -32011},
	} {
		want := sandboxdriver.StateErrorData{Tier: "warm", FilesystemGenerationID: "g7", Detail: "gone"}
		h := &tierHandler{caps: tierCaps()}
		h.resume = func(sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
			return sandboxdriver.ResumeSandboxResp{}, &sandboxdriver.StateError{Kind: tc.kind, Data: want}
		}
		cli := startTier(t, h)
		_, err := cli.ResumeSandboxWith(context.Background(), sandboxdriver.ResumeSandboxReq{SandboxID: "sb"})
		if !errors.Is(err, tc.kind) {
			t.Fatalf("code %d: errors.Is(%v) false: %v", tc.code, tc.kind, err)
		}
		var rpc *sandboxdriver.RPCError
		if !errors.As(err, &rpc) || rpc.Code != tc.code {
			t.Fatalf("code %d: rpc=%+v", tc.code, rpc)
		}
		if got, ok := sandboxdriver.DecodeStateErrorData(err); !ok || got != want {
			t.Fatalf("code %d: data %+v ok=%v", tc.code, got, ok)
		}
	}
}

func TestHandshakeRejectsMalformedSleepTiers(t *testing.T) {
	caps := tierCaps()
	caps.SleepTiers.Tiers = append(caps.SleepTiers.Tiers, sandboxdriver.SleepTierAdvert{Tier: "hot"})
	cli := startTier(t, &tierHandler{caps: caps})
	if _, err := cli.Handshake(context.Background()); err == nil || !strings.Contains(err.Error(), "sleep_tiers") {
		t.Fatalf("malformed sleep_tiers accepted: %v", err)
	}
}

func TestLegacyDriverStillWorksUnchanged(t *testing.T) {
	h := &tierHandler{caps: sandboxdriver.Capabilities{SuspendResume: true}}
	h.suspend = func(r sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
		return sandboxdriver.SuspendSandboxResp{SandboxID: r.SandboxID, State: "suspended"}, nil
	}
	h.resume = func(r sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
		return sandboxdriver.ResumeSandboxResp{SandboxID: r.SandboxID, State: "running"}, nil
	}
	cli := startTier(t, h)
	ctx := context.Background()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	if hs, _ := cli.HandshakeInfo(); hs.Capabilities.SleepTiers != nil {
		t.Fatal("legacy handshake gained SleepTiers")
	}
	if _, err := cli.SuspendSandbox(ctx, "sb"); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.ResumeSandbox(ctx, "sb"); err != nil {
		t.Fatal(err)
	}
}

func TestStateNotifSleepFieldsDeliveredAndSanitized(t *testing.T) {
	run := func(n sandboxdriver.SandboxStateNotif) sandboxdriver.SandboxStateNotif {
		h := &tierHandler{caps: tierCaps(), notif: &n}
		cli := startTier(t, h)
		got := make(chan sandboxdriver.SandboxStateNotif, 1)
		cli.SubscribeState(func(x sandboxdriver.SandboxStateNotif) { got <- x })
		if _, err := cli.Handshake(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := cli.CreateSandbox(context.Background(), sandboxdriver.CreateSandboxReq{}); err != nil {
			t.Fatal(err)
		}
		select {
		case x := <-got:
			return x
		case <-time.After(3 * time.Second):
			t.Fatal("no state notification")
		}
		return sandboxdriver.SandboxStateNotif{}
	}
	good := sandboxdriver.SandboxStateNotif{SandboxID: "sb", State: "suspended", ObservedAt: fixedTime(), SleepTier: "cold",
		FilesystemGenerationID: "g5", Reason: "node_drain", PlacementKey: "p", HeldDiskBytes: 8,
		DemotionState: "committed", DemotionTargetTier: "cold", DemotionStartedAt: fixedTime()}
	if got := run(good); !reflect.DeepEqual(got, good) {
		t.Fatalf("valid notification altered:\n got=%+v\nwant=%+v", got, good)
	}
	bad := good
	bad.Reason = "because"
	got := run(bad)
	if got.State != "suspended" || got.SandboxID != "sb" {
		t.Fatalf("state transition lost: %+v", got)
	}
	if got.SleepTier != "" || got.FilesystemGenerationID != "" || got.Reason != "" || got.DemotionState != "" || got.HeldDiskBytes != 0 {
		t.Fatalf("malformed sleep fields were not dropped: %+v", got)
	}
}

func TestOpenRPCDocumentsSleepSurface(t *testing.T) {
	raw, err := os.ReadFile("openrpc.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Methods []struct {
			Name   string `json:"name"`
			Errors []struct {
				Ref string `json:"$ref"`
			} `json:"errors"`
		} `json:"methods"`
		Components struct {
			Errors  map[string]struct{ Code int } `json:"errors"`
			Schemas map[string]struct {
				Properties map[string]json.RawMessage `json:"properties"`
				Required   []string                   `json:"required"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for name, code := range map[string]int{"StateLost": -32009, "StateCorrupt": -32010, "StateUnclean": -32011} {
		if doc.Components.Errors[name].Code != code {
			t.Errorf("components.errors.%s = %d want %d", name, doc.Components.Errors[name].Code, code)
		}
	}
	refs := map[string]map[string]bool{}
	for _, m := range doc.Methods {
		refs[m.Name] = map[string]bool{}
		for _, e := range m.Errors {
			refs[m.Name][e.Ref[strings.LastIndex(e.Ref, "/")+1:]] = true
		}
	}
	for _, n := range []string{"StateLost", "StateCorrupt", "StateUnclean"} {
		if !refs["sandbox.resume"][n] {
			t.Errorf("sandbox.resume missing %s", n)
		}
	}
	for _, n := range []string{"StateLost", "LimitExceeded"} {
		if !refs["sandbox.suspend"][n] {
			t.Errorf("sandbox.suspend missing %s", n)
		}
	}
	// Every new field is optional: none may be added to a schema's required list.
	for schema, props := range map[string][]string{
		"SuspendSandboxResp": {"tier", "filesystem_generation_id", "held_memory_bytes"},
		"ResumeSandboxResp":  {"resumed_from_tier", "clock_resynced", "standby_slot_used"},
		"SandboxStateNotif":  {"tier", "reason", "demotion_state", "demotion_started_at"},
		"StatusSandboxResp":  {"tier", "demotion_target_tier", "demotion_started_at"},
		"ListedSandbox":      {"tier", "demotion_started_at"},
		"Capabilities":       {"sleep_tiers"},
	} {
		s, ok := doc.Components.Schemas[schema]
		if !ok {
			t.Errorf("schema %s missing", schema)
			continue
		}
		for _, p := range props {
			if _, ok := s.Properties[p]; !ok {
				t.Errorf("%s missing property %s", schema, p)
			}
			for _, r := range s.Required {
				if r == p {
					t.Errorf("%s: new field %s is required", schema, p)
				}
			}
		}
	}
}

// The server must not share its recorded capabilities with the handler: a
// handler that mutates the object it returned cannot widen what the server enforces.
func TestServerHandshakeCapsAreDeepCopied(t *testing.T) {
	h := &tierHandler{caps: tierCaps()}
	h.suspend = func(r sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
		return sandboxdriver.SuspendSandboxResp{SandboxID: r.SandboxID, State: "suspended", Tier: r.Tier, FilesystemGenerationID: "g"}, nil
	}
	cli := startTier(t, h)
	ctx := context.Background()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	// Handler mutates its own advertised object after the handshake.
	h.caps.SleepTiers.Tiers[0].Tier = "warm"
	h.caps.SleepTiers.Tiers = append(h.caps.SleepTiers.Tiers, sandboxdriver.SleepTierAdvert{Tier: "warm"})
	var out sandboxdriver.SuspendSandboxResp
	if err := cli.Call(ctx, sandboxdriver.MethodSandboxSuspend, map[string]any{"sandbox_id": "sb", "tier": "hot"}, &out); err != nil {
		t.Fatalf("originally advertised tier refused after handler mutation: %v", err)
	}
	err := cli.Call(ctx, sandboxdriver.MethodSandboxSuspend, map[string]any{"sandbox_id": "sb", "tier": "warm"}, &out)
	if !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("tier added by handler mutation was enforced as advertised: %v", err)
	}
}
