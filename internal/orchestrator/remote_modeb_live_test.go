package orchestrator_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// Opt-in live proofs against a real sandbox driver. Skipped unless YOKE_LIVE_DRIVER_BIN is set
// (plus YOKE_LIVE_DRIVER_ARGS / YOKE_LIVE_DRIVER_ENV, newline-separated KEY=VALUE, for the
// driver's own configuration). Never runs in the default test suite.
func requireLiveDriver(t *testing.T) {
	t.Helper()
	if strings.TrimSpace(os.Getenv("YOKE_LIVE_DRIVER_BIN")) == "" {
		t.Skip("YOKE_LIVE_DRIVER_BIN not set; live driver proof skipped")
	}
}

func liveSpawn(t *testing.T, h *modeBTestHarness, id string) string {
	t.Helper()
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: id, Name: id, SpecRef: "remote-cc", Harness: "claude-code",
		DriverName: "cloud", EgressProfile: liveEgressProfile(), WorkDir: h.repo, Prompt: "hello",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	return sp.Detail.Agent.ID
}

// A root image under require_non_root must be rejected after create and destroyed.
func TestLiveDriver_RequireNonRootRejectsRootImageAndLeaksNothing(t *testing.T) {
	requireLiveDriver(t)
	spec := strings.Replace(remoteModeBCCSpec, `"2.1.72"`, `"2.1.104"`, 1) + "[execution.sandbox]\nroot_policy = \"require_non_root\"\n"
	h := newRemoteModeBHarnessWithTimeout(t, 180*time.Second, map[string]string{"remote-cc.toml": spec}, nil,
		func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) { rdc.RemoteClaudeBinary = "" })
	aid := liveSpawn(t, h, "agt_live_root")
	waitForModeB(t, 150*time.Second, func() bool {
		det, err := h.ds.GetAgentDetail(aid)
		return err == nil && det.Environment != nil && strings.Contains(det.Environment.LastError, "effective uid 0")
	}, "root sandbox rejected")
	det, _ := h.ds.GetAgentDetail(aid)
	t.Logf("fail-closed: %s", det.Environment.LastError)
	if det.Environment.SandboxID != "" || h.orch.LiveRemoteSandboxID(aid) != "" {
		t.Fatalf("rejected sandbox must not be retained: %+v", det.Environment)
	}
	listed, err := h.prov.ListSandboxes(h.ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	t.Logf("driver-tracked sandboxes after fail-closed: %d", len(listed.Sandboxes))
}

// A non-root image passes require_non_root; the timing event shows where setup time goes.
func TestLiveDriver_NonRootImagePassesAndReportsSetupTiming(t *testing.T) {
	requireLiveDriver(t)
	spec := strings.Replace(remoteModeBCCSpec, `"2.1.72"`, `"2.1.104"`, 1) + "[execution.sandbox]\nroot_policy = \"require_non_root\"\n"
	h := newRemoteModeBHarnessWithTimeout(t, 400*time.Second, map[string]string{"remote-cc.toml": spec}, nil,
		func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) { rdc.RemoteClaudeBinary = "" })
	got := make(chan adapter.Event, 1)
	h.sink.setOnEvent(func(ev adapter.Event) {
		if ev.Type == orchestrator.EventTypeRemoteSetupTiming {
			select {
			case got <- ev:
			default:
			}
		}
	})
	aid := liveSpawn(t, h, "agt_live_nonroot")
	select {
	case ev := <-got:
		t.Logf("live setup timing (claude-code npm fallback): create=%vms workspace_upload=%vms harness_install=%vms harness_home=%vms setup_script=%vms total=%vms",
			ev.Payload["create_ms"], ev.Payload["workspace_upload_ms"], ev.Payload["harness_install_ms"], ev.Payload["harness_home_ms"], ev.Payload["setup_script_ms"], ev.Payload["total_ms"])
	case <-time.After(350 * time.Second):
		det, _ := h.ds.GetAgentDetail(aid)
		t.Fatalf("no setup timing event; environment=%+v", det.Environment)
	}
}

// liveEgressProfile returns the first profile name configured in YOKE_LIVE_DRIVER_ENV's
// YOKE_ARP_EGRESS_PROFILES (profile=ref[,ref];...), or "" when none is configured.
func liveEgressProfile() string {
	for _, line := range strings.Split(os.Getenv("YOKE_LIVE_DRIVER_ENV"), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "YOKE_ARP_EGRESS_PROFILES="); ok {
			name, _, _ := strings.Cut(strings.Split(v, ";")[0], "=")
			return strings.TrimSpace(name)
		}
	}
	return ""
}
