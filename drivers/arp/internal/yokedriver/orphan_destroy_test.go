package yokedriver

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/drivers/arp/internal/testfake"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func TestARPDriverListSandboxesScopedAndFiltered(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())

	drv := newTestDriver(t, cp, func(cfg *Config) {
		cfg.Team = "team-alpha"
		cfg.Customer = "cust-one"
		cfg.Product = "yoke-test"
		cfg.RunID = "run-aabb1122"
	})
	t.Cleanup(func() { _ = drv.Close() })

	hs, err := drv.Handshake(ctx, sandboxdriver.HandshakeReq{ProtocolVersion: sandboxdriver.ProtocolVersion})
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if !hs.Capabilities.SandboxList {
		t.Fatalf("Handshake must advertise Capabilities.SandboxList=true")
	}
	if hs.DriverRunID != "run-aabb1122" {
		t.Fatalf("Handshake DriverRunID = %q, want run-aabb1122", hs.DriverRunID)
	}
	if hs.DriverRunIDOrigin != sandboxdriver.DriverRunIDOriginConfigured {
		t.Fatalf("Handshake DriverRunIDOrigin = %q, want %q when cfg.RunID is set", hs.DriverRunIDOrigin, sandboxdriver.DriverRunIDOriginConfigured)
	}

	// Verify auto-generated RunID advertises origin="generated" (S3).
	drvGen := newTestDriver(t, cp, func(cfg *Config) {
		cfg.Team = "team-alpha"
		cfg.Customer = "cust-one"
		cfg.Product = "yoke-test"
		cfg.RunID = ""
	})
	t.Cleanup(func() { _ = drvGen.Close() })
	hsGen, err := drvGen.Handshake(ctx, sandboxdriver.HandshakeReq{ProtocolVersion: sandboxdriver.ProtocolVersion})
	if err != nil {
		t.Fatalf("Handshake(generated): %v", err)
	}
	if hsGen.DriverRunID == "" || hsGen.DriverRunIDOrigin != sandboxdriver.DriverRunIDOriginGenerated {
		t.Fatalf("generated Handshake = (run=%q origin=%q), want non-empty + %q", hsGen.DriverRunID, hsGen.DriverRunIDOrigin, sandboxdriver.DriverRunIDOriginGenerated)
	}

	created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I3",
		Labels: map[string]string{
			"yoke-agent-id":     "agt_11112222-3333-4444-5555-666677778888",
			"yoke-workspace-id": "ws_agt_11112222-3333-4444-5555-666677778888",
			"yoke-env-id":       "env_agt_11112222-3333-4444-5555-666677778888",
			"yoke-driver":       "false", // must NOT overwrite core ownership label
		},
	}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	t0 := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	// Same scope, different run ID -> MUST be listed.
	cp.SeedSandbox(testfake.SandboxRecord{
		ID:        "arp:sandbox:ctr-other-run",
		Name:      "yoke-other",
		Status:    "running",
		CreatedAt: t0,
		Labels: map[string]string{
			"team":            "team-alpha",
			"customer":        "cust-one",
			"product":         "yoke-test",
			"yoke-driver":     "true",
			"yoke-driver-run": "run-other999",
			"yoke-sandbox-id": "arp-sb-other1",
		},
	})
	// Wrong team -> MUST be excluded.
	cp.SeedSandbox(testfake.SandboxRecord{
		ID:        "arp:sandbox:ctr-wrong-team",
		Name:      "yoke-wrong-team",
		Status:    "running",
		CreatedAt: t0,
		Labels: map[string]string{
			"team":            "team-beta",
			"customer":        "cust-one",
			"product":         "yoke-test",
			"yoke-driver":     "true",
			"yoke-driver-run": "run-aabb1122",
			"yoke-sandbox-id": "arp-sb-wrongteam",
		},
	})
	// Missing yoke-driver=true -> MUST be excluded.
	cp.SeedSandbox(testfake.SandboxRecord{
		ID:        "arp:sandbox:ctr-non-yoke",
		Name:      "plain-sandbox",
		Status:    "running",
		CreatedAt: t0,
		Labels: map[string]string{
			"team":     "team-alpha",
			"customer": "cust-one",
			"product":  "yoke-test",
		},
	})
	// Wrong product -> MUST be excluded.
	cp.SeedSandbox(testfake.SandboxRecord{
		ID:        "arp:sandbox:ctr-wrong-prod",
		Name:      "yoke-wrong-prod",
		Status:    "completed",
		CreatedAt: t0,
		Labels: map[string]string{
			"team":            "team-alpha",
			"customer":        "cust-one",
			"product":         "other-prod",
			"yoke-driver":     "true",
			"yoke-driver-run": "run-aabb1122",
			"yoke-sandbox-id": "arp-sb-wrongprod",
		},
	})

	resp, err := drv.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	if len(resp.Sandboxes) != 2 {
		t.Fatalf("ListSandboxes returned %d sandboxes, want 2: %+v", len(resp.Sandboxes), resp.Sandboxes)
	}
	// Sorted by CreatedAt ASC: seeded t0 first, then freshly created.
	if resp.Sandboxes[0].RemoteRef != "arp:sandbox:ctr-other-run" || resp.Sandboxes[0].SandboxID != "arp-sb-other1" {
		t.Fatalf("Sandboxes[0] = %+v, want arp-sb-other1 / arp:sandbox:ctr-other-run", resp.Sandboxes[0])
	}
	if resp.Sandboxes[1].RemoteRef != created.RemoteRef || resp.Sandboxes[1].SandboxID != created.SandboxID {
		t.Fatalf("Sandboxes[1] = %+v, want %s / %s", resp.Sandboxes[1], created.SandboxID, created.RemoteRef)
	}
	if resp.Sandboxes[1].Status != sandboxdriver.StateRunning {
		t.Fatalf("Sandboxes[1].Status = %q, want running", resp.Sandboxes[1].Status)
	}
	if resp.Sandboxes[1].Labels["yoke-driver-run"] != "run-aabb1122" {
		t.Fatalf("Sandboxes[1].Labels = %+v, missing yoke-driver-run", resp.Sandboxes[1].Labels)
	}
	// SF1: verify allowlisted metadata labels are stamped and core ownership labels cannot be spoofed.
	if resp.Sandboxes[1].Labels["yoke-driver"] != "true" {
		t.Fatalf("yoke-driver label was overwritten: %+v", resp.Sandboxes[1].Labels)
	}
	if resp.Sandboxes[1].Labels["yoke-agent-id"] != "agt_11112222-3333-4444-5555-666677778888" ||
		resp.Sandboxes[1].Labels["yoke-workspace-id"] != "ws_agt_11112222-3333-4444-5555-666677778888" ||
		resp.Sandboxes[1].Labels["yoke-env-id"] != "env_agt_11112222-3333-4444-5555-666677778888" {
		t.Fatalf("SF1 metadata labels missing/mismatched: %+v", resp.Sandboxes[1].Labels)
	}

	// Filter by label.
	filtered, err := drv.ListSandboxes(ctx, sandboxdriver.ListSandboxesReq{
		Labels: map[string]string{"yoke-driver-run": "run-aabb1122"},
	})
	if err != nil {
		t.Fatalf("ListSandboxes(filtered): %v", err)
	}
	if len(filtered.Sandboxes) != 1 || filtered.Sandboxes[0].SandboxID != created.SandboxID {
		t.Fatalf("filtered sandboxes = %+v, want only %s", filtered.Sandboxes, created.SandboxID)
	}
}

func TestARPDriverDestroySandboxWithRemoteRefOnFreshDriver(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())

	// 1. Driver 1 creates two sandboxes (one left running, one transitioned to completed).
	drv1 := newTestDriver(t, cp, func(cfg *Config) {
		cfg.Team = "team-alpha"
		cfg.Customer = "cust-one"
		cfg.Product = "yoke-test"
		cfg.RunID = "run-orig"
	})
	sbRunning, err := drv1.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox(running): %v", err)
	}
	sbTerminal, err := drv1.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox(terminal): %v", err)
	}
	cp.MutateSandbox(sbTerminal.RemoteRef, func(rec *testfake.SandboxRecord) {
		rec.Status = "completed"
	})

	// Seed a foreign sandbox (not owned by yoke-driver / wrong sandbox id) to verify ownership refusal.
	cp.SeedSandbox(testfake.SandboxRecord{
		ID:     "arp:sandbox:ctr-foreign",
		Name:   "foreign",
		Status: "running",
		Labels: map[string]string{
			"team":     "team-alpha",
			"customer": "cust-one",
			"product":  "yoke-test",
		},
	})
	cp.SeedSandbox(testfake.SandboxRecord{
		ID:     "arp:sandbox:ctr-wrong-sbid",
		Name:   "wrong-sbid",
		Status: "running",
		Labels: map[string]string{
			"team":            "team-alpha",
			"customer":        "cust-one",
			"product":         "yoke-test",
			"yoke-driver":     "true",
			"yoke-driver-run": "run-orig",
			"yoke-sandbox-id": "arp-sb-actual",
		},
	})

	// 2. Fresh Driver 2 (simulating daemon restart with empty in-memory map).
	drv2 := newTestDriver(t, cp, func(cfg *Config) {
		cfg.Team = "team-alpha"
		cfg.Customer = "cust-one"
		cfg.Product = "yoke-test"
		cfg.RunID = "run-restarted"
	})
	t.Cleanup(func() { _ = drv2.Close() })

	// Destroy running sandbox via RemoteRef on fresh driver -> MUST actually delete from CP!
	resp, err := drv2.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{
		SandboxID: sbRunning.SandboxID,
		RemoteRef: sbRunning.RemoteRef,
	})
	if err != nil || !resp.Destroyed {
		t.Fatalf("fresh DestroySandbox(running): resp=%+v err=%v", resp, err)
	}
	// Destroy terminal-state ("completed") sandbox via RemoteRef on fresh driver -> MUST delete from CP!
	resp, err = drv2.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{
		SandboxID: sbTerminal.SandboxID,
		RemoteRef: sbTerminal.RemoteRef,
	})
	if err != nil || !resp.Destroyed {
		t.Fatalf("fresh DestroySandbox(terminal): resp=%+v err=%v", resp, err)
	}
	// Repeat destroy is idempotent.
	if resp, err := drv2.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{
		SandboxID: sbTerminal.SandboxID,
		RemoteRef: sbTerminal.RemoteRef,
	}); err != nil || !resp.Destroyed {
		t.Fatalf("repeat DestroySandbox(terminal): resp=%+v err=%v", resp, err)
	}
	// Destroy of already-404 remoteRef returns idempotent Destroyed=true.
	if resp, err := drv2.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{
		SandboxID: "arp-sb-gone",
		RemoteRef: "arp:sandbox:ctr-missing-404",
	}); err != nil || !resp.Destroyed {
		t.Fatalf("DestroySandbox(404): resp=%+v err=%v", resp, err)
	}

	// Ownership guard: MUST refuse to delete foreign sandbox (missing yoke-driver=true).
	if _, err := drv2.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{
		SandboxID: "arp-sb-foreign",
		RemoteRef: "arp:sandbox:ctr-foreign",
	}); err == nil || !strings.Contains(err.Error(), "ownership label mismatch") {
		t.Fatalf("expected ownership mismatch refusal for foreign sandbox, got: %v", err)
	}
	// Ownership guard: MUST refuse when yoke-sandbox-id does not match requested SandboxID.
	if _, err := drv2.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{
		SandboxID: "arp-sb-spoofed",
		RemoteRef: "arp:sandbox:ctr-wrong-sbid",
	}); err == nil || !strings.Contains(err.Error(), "ownership label mismatch") {
		t.Fatalf("expected ownership mismatch refusal for mismatched yoke-sandbox-id, got: %v", err)
	}
	// Nit: legacy arp: SandboxID with empty RemoteRef MUST ALSO enforce ownership labels!
	if _, err := drv2.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{
		SandboxID: "arp:sandbox:ctr-foreign",
	}); err == nil || !strings.Contains(err.Error(), "ownership label mismatch") {
		t.Fatalf("expected ownership mismatch refusal for legacy arp: destroy without RemoteRef, got: %v", err)
	}
	// Nit: when RemoteRef matches a locally tracked sandbox under a DIFFERENT SandboxID, refuse!
	trackedSB, err := drv2.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox(tracked): %v", err)
	}
	if _, err := drv2.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{
		SandboxID: "arp-sb-wrong-id-for-tracked-ref",
		RemoteRef: trackedSB.RemoteRef,
	}); err == nil || !strings.Contains(err.Error(), "is tracked under sandbox_id") {
		t.Fatalf("expected refusal when RemoteRef matches a tracked sandbox under a different SandboxID, got: %v", err)
	}
	// Cleanup trackedSB cleanly.
	if resp, err := drv2.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{
		SandboxID: trackedSB.SandboxID,
		RemoteRef: trackedSB.RemoteRef,
	}); err != nil || !resp.Destroyed {
		t.Fatalf("cleanup trackedSB: resp=%+v err=%v", resp, err)
	}

	// Exactly the 2 protected sandboxes must still exist on CP (all owned sandboxes deleted).
	if cp.ActiveCount() != 2 {
		t.Fatalf("expected 2 remaining active sandboxes (foreign + wrong-sbid), got %d", cp.ActiveCount())
	}
}
