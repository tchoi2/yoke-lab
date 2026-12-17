package orchestrator_test

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

// rootEntrypointHarness is a Mode B harness whose remote provider is an in-process fake driver
// that reports effective uid 0 and counts sandbox.create calls.
type rootEntrypointHarness struct {
	*modeBTestHarness
	creates *atomic.Int32
	fakeDrv *fakedriver.Driver
}

func newRootEntrypointHarness(t *testing.T, policy string) *rootEntrypointHarness {
	t.Helper()
	var creates atomic.Int32
	var fakeDrv *fakedriver.Driver
	opts := func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		uid := 0
		dcfg := fakedriver.DefaultConfig()
		dcfg.DriverName = "fake-root-drv"
		dcfg.IsolationLevels = []string{"I3"}
		dcfg.SupportSuspendResume = false
		dcfg.EffectiveUID = &uid
		dcfg.EgressProfiles = map[string][]string{"anthropic-model": {"pol-anthropic"}, "npm-only": {"pol-npm"}}
		dcfg.GatewayCAPath = "/etc/ssl/certs/yoke-test-gateway-ca.pem"
		drv, err := fakedriver.New(dcfg)
		if err != nil {
			t.Fatalf("fakedriver.New: %v", err)
		}
		fakeDrv = drv
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		srv := sandboxdriver.NewServer(&countingHandler{Handler: drv, creates: &creates})
		srvCtx, srvCancel := context.WithCancel(context.Background())
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			_ = srv.Serve(srvCtx, c2sR, s2cW)
		}()
		cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
		if err != nil {
			srvCancel()
			t.Fatalf("NewClientFromStreams: %v", err)
		}
		prov, err := remote.NewProviderWithClient(remote.Config{
			Name: "cloud", MinIsolation: "I3", DisableKeepalive: true, PollInterval: 200 * time.Millisecond,
		}, cli)
		if err != nil {
			_ = cli.Close()
			srvCancel()
			t.Fatalf("NewProviderWithClient: %v", err)
		}
		t.Cleanup(func() {
			_ = prov.Close()
			srvCancel()
			_ = c2sR.Close()
			_ = c2sW.Close()
			_ = s2cR.Close()
			_ = s2cW.Close()
			<-srvDone
		})
		rdc.Provider = prov
	}
	h := newRemoteModeBHarnessWithDriverArgs(t, map[string]string{"remote-cc.toml": rootPolicySpec(policy)}, nil, opts)
	return &rootEntrypointHarness{modeBTestHarness: h, creates: &creates, fakeDrv: fakeDrv}
}

// spawnIdleRootPolicyAgent spawns a Mode B agent with no prompt so no turn runs and the
// sandbox creation entrypoint under test is the first thing to touch the driver.
func spawnIdleRootPolicyAgent(t *testing.T, h *rootEntrypointHarness) string {
	t.Helper()
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_rootep", Name: "rootep", SpecRef: "remote-cc", Harness: "claude-code",
		DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	return sp.Detail.Agent.ID
}

func listFakeSandboxes(t *testing.T, h *rootEntrypointHarness) int {
	t.Helper()
	prov := h.fakeDrv
	resp, err := prov.ListSandboxes(h.ctx, sandboxdriver.ListSandboxesReq{})
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	return len(resp.Sandboxes)
}

func requireLaunchFailedBlock(t *testing.T, h *rootEntrypointHarness, aid string) {
	t.Helper()
	waitForModeB(t, 10*time.Second, func() bool {
		a, err := h.ds.GetAgent(aid)
		return err == nil && a.Blocked && a.BlockedKind == "launch_failed"
	}, "launch_failed block recorded")
	a, _ := h.ds.GetAgent(aid)
	if !strings.Contains(a.BlockedPayloadJSON, `"permanent":true`) {
		t.Fatalf("block must be non-retryable (permanent): %s", a.BlockedPayloadJSON)
	}
	if !strings.Contains(a.BlockedPayloadJSON, orchestrator.LaunchCauseBadSpecForTest) {
		t.Fatalf("block cause must be %q: %s", orchestrator.LaunchCauseBadSpecForTest, a.BlockedPayloadJSON)
	}
	if live := h.orch.LiveRemoteSandboxID(aid); live != "" {
		t.Fatalf("refused sandbox must not be live: %q", live)
	}
	if n := listFakeSandboxes(t, h); n != 0 {
		t.Fatalf("driver still holds %d sandboxes after fail-closed", n)
	}
}

func TestRemoteModeB_RootPolicyRefusalBlocksShellExec(t *testing.T) {
	orchestrator.ParallelTest(t)
	h := newRootEntrypointHarness(t, "require_non_root")
	aid := spawnIdleRootPolicyAgent(t, h)

	_, err := h.orch.ExecAgent(h.ctx, orchestrator.ExecAgentRequest{AgentID: aid, Command: "true"})
	if !errors.Is(err, orchestrator.ErrRemoteRootPolicyViolation) {
		t.Fatalf("first exec err = %v, want ErrRemoteRootPolicyViolation", err)
	}
	if got := h.creates.Load(); got != 1 {
		t.Fatalf("first exec CreateSandbox calls = %d, want 1", got)
	}
	requireLaunchFailedBlock(t, h, aid)

	for i := 0; i < 3; i++ {
		_, err = h.orch.ExecAgent(h.ctx, orchestrator.ExecAgentRequest{AgentID: aid, Command: "true"})
		if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("retry exec %d err = %v, want ErrConflict", i, err)
		}
	}
	if got := h.creates.Load(); got != 1 {
		t.Fatalf("retries must not create sandboxes: CreateSandbox calls = %d, want 1", got)
	}
}

func TestRemoteModeB_RootPolicyRefusalBlocksPTYOpen(t *testing.T) {
	orchestrator.ParallelTest(t)
	h := newRootEntrypointHarness(t, "require_non_root")
	aid := spawnIdleRootPolicyAgent(t, h)

	_, err := h.orch.OpenAgentShell(h.ctx, orchestrator.OpenShellRequest{AgentID: aid}, orchestrator.ShellCallbacks{})
	if !errors.Is(err, orchestrator.ErrRemoteRootPolicyViolation) {
		t.Fatalf("first shell open err = %v, want ErrRemoteRootPolicyViolation", err)
	}
	if got := h.creates.Load(); got != 1 {
		t.Fatalf("first shell open CreateSandbox calls = %d, want 1", got)
	}
	requireLaunchFailedBlock(t, h, aid)

	for i := 0; i < 3; i++ {
		_, err = h.orch.OpenAgentShell(h.ctx, orchestrator.OpenShellRequest{AgentID: aid}, orchestrator.ShellCallbacks{})
		if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("retry shell open %d err = %v, want ErrConflict", i, err)
		}
	}
	if got := h.creates.Load(); got != 1 {
		t.Fatalf("retries must not create sandboxes: CreateSandbox calls = %d, want 1", got)
	}
}

func TestRemoteModeB_RootPolicyRefusalBlocksPrewarm(t *testing.T) {
	orchestrator.ParallelTest(t)
	h := newRootEntrypointHarness(t, "require_non_root")
	aid := spawnIdleRootPolicyAgent(t, h)

	// Prewarm is asynchronous: the first call is accepted and the refusal lands in the background.
	if _, err := h.orch.PrewarmRemoteAgent(h.ctx, aid); err != nil {
		t.Fatalf("first prewarm: %v", err)
	}
	requireLaunchFailedBlock(t, h, aid)
	if got := h.creates.Load(); got != 1 {
		t.Fatalf("first prewarm CreateSandbox calls = %d, want 1", got)
	}

	for i := 0; i < 3; i++ {
		_, err := h.orch.PrewarmRemoteAgent(h.ctx, aid)
		if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("retry prewarm %d err = %v, want ErrConflict", i, err)
		}
	}
	// Give any (incorrect) background create a chance to show up before asserting.
	time.Sleep(200 * time.Millisecond)
	if got := h.creates.Load(); got != 1 {
		t.Fatalf("retries must not create sandboxes: CreateSandbox calls = %d, want 1", got)
	}
}

// A non-root-policy failure must not park the agent: only root-policy refusals are recorded.
func TestRemoteModeB_RootPolicyBlockNotRecordedWhenPolicyAllowsRoot(t *testing.T) {
	orchestrator.ParallelTest(t)
	h := newRootEntrypointHarness(t, "allow_root")
	aid := spawnIdleRootPolicyAgent(t, h)
	if _, err := h.orch.ExecAgent(h.ctx, orchestrator.ExecAgentRequest{AgentID: aid, Command: "true"}); err != nil {
		t.Fatalf("exec under allow_root: %v", err)
	}
	if a, _ := h.ds.GetAgent(aid); a.Blocked {
		t.Fatalf("agent must not be blocked under allow_root: %+v", a)
	}
}

// R1: an unresolvable pinned spec is a spec error, not a root_policy violation, and fails fast
// as a bad-spec launch failure whether or not root_policy is configured.
func TestRemoteModeB_UnresolvablePinnedSpecIsSpecErrorNotRootPolicy(t *testing.T) {
	orchestrator.ParallelTest(t)
	for _, tc := range []struct{ name, policy string }{
		{"root_policy_unset", ""},
		{"root_policy_set", "require_non_root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRootEntrypointHarness(t, tc.policy)
			aid := spawnIdleRootPolicyAgent(t, h)

			rawDB, err := sql.Open("sqlite", filepath.Join(h.tmp, "daemon.db")+"?_pragma=busy_timeout(5000)")
			if err != nil {
				t.Fatalf("open daemon.db: %v", err)
			}
			bogus := "spec:remote-cc@" + strings.Repeat("0", 64)
			if _, err := rawDB.Exec(`UPDATE agents SET spec_pin = ? WHERE id = ?`, bogus, aid); err != nil {
				_ = rawDB.Close()
				t.Fatalf("set bogus spec_pin: %v", err)
			}
			_ = rawDB.Close()

			_, err = h.orch.ExecAgent(h.ctx, orchestrator.ExecAgentRequest{AgentID: aid, Command: "true"})
			if err == nil {
				t.Fatalf("exec with unresolvable pinned spec must fail")
			}
			if errors.Is(err, orchestrator.ErrRemoteRootPolicyViolation) {
				t.Fatalf("unresolvable pin must not be reported as a root_policy violation: %v", err)
			}
			if !errors.Is(err, spec.ErrInvalidSpec) {
				t.Fatalf("err = %v, want spec.ErrInvalidSpec", err)
			}
			if !strings.Contains(err.Error(), "cannot resolve pinned spec") {
				t.Fatalf("message should name the pin failure: %v", err)
			}
			cause, permanent := orchestrator.ClassifyPreTurnErrorForTest(err)
			if cause != orchestrator.LaunchCauseBadSpecForTest || !permanent {
				t.Fatalf("classify = (%q, %v), want (%q, true)", cause, permanent, orchestrator.LaunchCauseBadSpecForTest)
			}
			if got := h.creates.Load(); got != 0 {
				t.Fatalf("unresolvable pin must fail before CreateSandbox, got %d creates", got)
			}
		})
	}
}
