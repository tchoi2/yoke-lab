package orchestrator_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func rootPolicySpec(policy string) string {
	if policy == "" {
		return remoteModeBCCSpec
	}
	return remoteModeBCCSpec + "[execution.sandbox]\nroot_policy = \"" + policy + "\"\n"
}

func spawnRootPolicyAgent(t *testing.T, h *modeBTestHarness) string {
	t.Helper()
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_rootpol", Name: "rootpol", SpecRef: "remote-cc", Harness: "claude-code",
		DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
		Prompt: "WRITE:a.txt:turn1",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	return sp.Detail.Agent.ID
}

func rootPolicyDriverArgs(uid string) []string {
	args := []string{
		"--isolation", "I3", "--no-suspend",
		"--egress-profiles", "anthropic-model=pol-anthropic;npm-only=pol-npm",
		"--gateway-ca-path", "/etc/ssl/certs/yoke-test-gateway-ca.pem",
	}
	if uid != "" {
		args = append(args, "--effective-uid", uid)
	}
	return args
}

// require_non_root + reported uid 0 must fail closed AND leave zero live sandboxes.
func TestRemoteModeB_RootPolicyRequireNonRootFailsClosedAndDestroysSandbox(t *testing.T) {
	orchestrator.ParallelTest(t)
	h := newRemoteModeBHarnessWithDriverArgs(t, map[string]string{"remote-cc.toml": rootPolicySpec("require_non_root")}, rootPolicyDriverArgs("0"), nil)
	aid := spawnRootPolicyAgent(t, h)
	waitForModeB(t, 20*time.Second, func() bool {
		det, err := h.ds.GetAgentDetail(aid)
		return err == nil && det.Environment != nil && strings.Contains(det.Environment.LastError, "effective uid 0")
	}, "root sandbox rejected")
	if live := h.orch.LiveRemoteSandboxID(aid); live != "" {
		t.Fatalf("rejected sandbox must not be live: %q", live)
	}
	det, _ := h.ds.GetAgentDetail(aid)
	if det.Environment.SandboxID != "" || det.Environment.RemoteRef != "" {
		t.Fatalf("rejected sandbox must be destroyed, not retained: %+v", det.Environment)
	}
	listed, err := h.prov.ListSandboxes(h.ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	if len(listed.Sandboxes) != 0 {
		t.Fatalf("driver still holds %d sandboxes after fail-closed", len(listed.Sandboxes))
	}
}

// require_non_root must fail closed (and destroy) when the driver reports no UID at all.
func TestRemoteModeB_RootPolicyRequireNonRootRefusesUnreportedUID(t *testing.T) {
	orchestrator.ParallelTest(t)
	h := newRemoteModeBHarnessWithDriverArgs(t, map[string]string{"remote-cc.toml": rootPolicySpec("require_non_root")}, rootPolicyDriverArgs(""), nil)
	aid := spawnRootPolicyAgent(t, h)
	waitForModeB(t, 20*time.Second, func() bool {
		det, err := h.ds.GetAgentDetail(aid)
		return err == nil && det.Environment != nil && strings.Contains(det.Environment.LastError, "effective uid unknown")
	}, "unreported uid rejected")
	if live := h.orch.LiveRemoteSandboxID(aid); live != "" {
		t.Fatalf("rejected sandbox must not be live: %q", live)
	}
	listed, err := h.prov.ListSandboxes(h.ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil || len(listed.Sandboxes) != 0 {
		t.Fatalf("driver sandboxes after refusal = %d err=%v", len(listed.Sandboxes), err)
	}
}

// Non-root, warn and allow_root all proceed to a normal first turn.
func TestRemoteModeB_RootPolicyProceedsWhenNonRootUnknownOrTolerated(t *testing.T) {
	orchestrator.ParallelTest(t)
	for _, tc := range []struct{ name, policy, uid string }{
		{"require_nonroot_uid1000", "require_non_root", "1000"},
		{"default_warn_root", "", "0"},
		{"allow_root", "allow_root", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRemoteModeBHarnessWithDriverArgs(t, map[string]string{"remote-cc.toml": rootPolicySpec(tc.policy)}, rootPolicyDriverArgs(tc.uid), nil)
			aid := spawnRootPolicyAgent(t, h)
			waitForTaskCount(t, h.ds, aid, 1, 20*time.Second)
			waitForModeB(t, 20*time.Second, func() bool {
				a, err := h.ds.GetAgent(aid)
				return err == nil && a.State != store.AgentStateRetired && h.orch.LiveRemoteSandboxID(aid) != ""
			}, "sandbox live")
		})
	}
}
