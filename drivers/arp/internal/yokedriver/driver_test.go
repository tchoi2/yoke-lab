package yokedriver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	sandboxv1 "github.com/scaleapi/agent-resource-plane/packages/sandboxd-client-go/gen/sandbox/v1"
	scalesandbox "github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go"
	"github.com/tchoi2/yoke/drivers/arp/internal/testfake"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	testDriverToken     = "test-driver-token-not-for-sandbox"
	testDriverAccountID = "acct-test-42"
)

type recordNotifier struct {
	mu     sync.Mutex
	exitCh chan sandboxdriver.PTYExitNotif
	outBuf bytes.Buffer
}

func newRecordNotifier() *recordNotifier {
	return &recordNotifier{exitCh: make(chan sandboxdriver.PTYExitNotif, 4)}
}

func (n *recordNotifier) NotifyPTYOutput(p sandboxdriver.PTYOutputNotif) error {
	if raw, err := base64.StdEncoding.DecodeString(p.DataB64); err == nil {
		n.mu.Lock()
		n.outBuf.Write(raw)
		n.mu.Unlock()
	}
	return nil
}

func (n *recordNotifier) NotifyPTYExit(p sandboxdriver.PTYExitNotif) error {
	select {
	case n.exitCh <- p:
	default:
	}
	return nil
}

func (n *recordNotifier) NotifySandboxState(sandboxdriver.SandboxStateNotif) error { return nil }

func (n *recordNotifier) NotifyKeepalive(sandboxdriver.KeepaliveNotif) error { return nil }

func (n *recordNotifier) Output() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.outBuf.String()
}

func newTestDriver(t *testing.T, cp *testfake.FakeCP, mut func(*Config)) *ARPDriver {
	t.Helper()
	cfg := Config{
		ClientConfig: scalesandbox.ClientConfig{
			BaseURL:  cp.SandboxBaseURL(),
			TenantID: testDriverAccountID,
			Auth:     scalesandbox.Bearer(testDriverToken),
			Retry: scalesandbox.RetryConfig{
				MaxAttempts: 2,
				BaseDelay:   5 * time.Millisecond,
				MaxDelay:    20 * time.Millisecond,
			},
		},
		Team:         "test-team",
		Customer:     "test-customer",
		RunID:        "run-unit-1",
		PollInterval: 10 * time.Millisecond,
		ReadyTimeout: 5 * time.Second,
		Stderr:       io.Discard,
	}
	if mut != nil {
		mut(&cfg)
	}
	drv, err := NewARPDriver(cfg)
	if err != nil {
		t.Fatalf("NewARPDriver: %v", err)
	}
	t.Cleanup(func() { _ = drv.Close() })
	return drv
}

func recordedCreateBodies(t *testing.T, cp *testfake.FakeCP) []scalesandbox.SandboxCreateBody {
	t.Helper()
	var out []scalesandbox.SandboxCreateBody
	for _, r := range cp.Requests() {
		if r.Method == http.MethodPost && (r.Path == "/v0beta1/sandbox/" || r.Path == "/v0beta1/sandbox") {
			var body scalesandbox.SandboxCreateBody
			if err := json.Unmarshal(r.Body, &body); err != nil {
				t.Fatalf("unmarshal recorded create body: %v", err)
			}
			out = append(out, body)
		}
	}
	return out
}

func recordedContainerCreates(t *testing.T, cp *testfake.FakeCP) []scalesandbox.ContainerSandboxCreate {
	t.Helper()
	bodies := recordedCreateBodies(t, cp)
	out := make([]scalesandbox.ContainerSandboxCreate, 0, len(bodies))
	for _, b := range bodies {
		disc, err := b.Discriminator()
		if err != nil || scalesandbox.SandboxType(disc) != scalesandbox.SandboxTypeContainer {
			t.Fatalf("recorded create discriminator = %q (err=%v), want %q", disc, err, scalesandbox.SandboxTypeContainer)
		}
		req, err := b.AsContainerSandboxCreate()
		if err != nil {
			t.Fatalf("AsContainerSandboxCreate: %v", err)
		}
		out = append(out, req)
	}
	return out
}

func recordedVMCreates(t *testing.T, cp *testfake.FakeCP) []scalesandbox.VMSandboxCreate {
	t.Helper()
	bodies := recordedCreateBodies(t, cp)
	out := make([]scalesandbox.VMSandboxCreate, 0, len(bodies))
	for _, b := range bodies {
		disc, err := b.Discriminator()
		if err != nil || scalesandbox.SandboxType(disc) != scalesandbox.SandboxTypeVM {
			t.Fatalf("recorded create discriminator = %q (err=%v), want %q", disc, err, scalesandbox.SandboxTypeVM)
		}
		req, err := b.AsVMSandboxCreate()
		if err != nil {
			t.Fatalf("AsVMSandboxCreate: %v", err)
		}
		out = append(out, req)
	}
	return out
}

func recordedDeleteCount(cp *testfake.FakeCP) int {
	n := 0
	for _, r := range cp.Requests() {
		if r.Method == http.MethodDelete && strings.HasPrefix(r.Path, "/v0beta1/sandbox/") {
			n++
		}
	}
	return n
}

func assertOwnDestroy403Warning(t *testing.T, stderrOut, remoteRef string) {
	t.Helper()
	wantSubstr := fmt.Sprintf("yoke-arp-driver: DELETE %s returned HTTP 403; treating sandbox created by this client as destroyed", remoteRef)
	if !strings.Contains(stderrOut, wantSubstr) {
		t.Fatalf("expected stderr warning containing %q, got %q", wantSubstr, stderrOut)
	}
	if strings.Contains(stderrOut, "yoke-arp-driver: scalesandbox:") {
		t.Fatalf("stderr warning has double prefix: %q", stderrOut)
	}
	if !strings.Contains(stderrOut, "lifecycle.timeout_seconds") {
		t.Fatalf("expected stderr warning to mention lifecycle.timeout_seconds, got %q", stderrOut)
	}
	for _, secret := range []string{testDriverToken, testDriverAccountID} {
		if strings.Contains(stderrOut, secret) {
			t.Fatalf("stderr warning leaked sensitive config value %q: %q", secret, stderrOut)
		}
	}
}

// ---------------------------------------------------------------------------
// Carried & Extended Tests
// ---------------------------------------------------------------------------

func TestHandshakeAndVersionMismatch(t *testing.T) {
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	hs, err := drv.Handshake(context.Background(), sandboxdriver.HandshakeReq{
		ProtocolVersion: sandboxdriver.ProtocolVersion,
		ClientName:      "unit",
	})
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if hs.Name != DriverName || hs.ProtocolVersion != sandboxdriver.ProtocolVersion || hs.KeepaliveIntervalSec != DefaultKeepaliveIntervalSec {
		t.Fatalf("unexpected handshake: %+v", hs)
	}
	if len(hs.IsolationLevels) != 1 || hs.IsolationLevels[0] != "I3" {
		t.Fatalf("container-only isolation_levels = %v, want [I3]", hs.IsolationLevels)
	}
	if !hs.Capabilities.Exec || !hs.Capabilities.Upload || !hs.Capabilities.Download || !hs.Capabilities.PTY ||
		hs.Capabilities.SuspendResume || hs.Capabilities.PushState ||
		hs.Capabilities.StreamResume || hs.Capabilities.NamedEgressProfiles || hs.Capabilities.EgressCredentialInjection ||
		hs.Capabilities.PathPolicy != sandboxdriver.PathPolicyNone || !hs.Capabilities.SupportsGitWorkspace() {
		t.Fatalf("unexpected capabilities: %+v", hs.Capabilities)
	}

	_, err = drv.Handshake(context.Background(), sandboxdriver.HandshakeReq{ProtocolVersion: "yoke.sandbox.driver/v999"})
	if !errors.Is(err, sandboxdriver.ErrUnsupportedVersion) {
		t.Fatalf("version mismatch: want ErrUnsupportedVersion, got %v", err)
	}
	if sandboxdriver.ErrorToRPC(err).Code != sandboxdriver.ErrCodeUnsupportedVersion {
		t.Fatalf("code = %d, want %d", sandboxdriver.ErrorToRPC(err).Code, sandboxdriver.ErrCodeUnsupportedVersion)
	}

	// Auto mode with VM image advertises ["I3", "I4"].
	autoDrv := newTestDriver(t, cp, func(c *Config) {
		c.SandboxType = "auto"
		c.VMImage = "ubuntu-2204"
	})
	ahs, err := autoDrv.Handshake(context.Background(), sandboxdriver.HandshakeReq{ProtocolVersion: sandboxdriver.ProtocolVersion})
	if err != nil || len(ahs.IsolationLevels) != 2 || ahs.IsolationLevels[0] != "I3" || ahs.IsolationLevels[1] != "I4" {
		t.Fatalf("auto handshake = %+v err=%v", ahs, err)
	}
	if ahs.Capabilities.PathPolicy != sandboxdriver.PathPolicyNone {
		t.Fatalf("auto handshake path_policy = %q, want %q", ahs.Capabilities.PathPolicy, sandboxdriver.PathPolicyNone)
	}
}

func TestRealizedIsolationFailClosed(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)

	t.Run("I4_requested_on_container_only_fails_before_create", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
		if !errors.Is(err, sandboxdriver.ErrInsufficientIsolation) {
			t.Fatalf("want ErrInsufficientIsolation, got %v", err)
		}
		if len(cp.Requests()) != 0 {
			t.Fatalf("expected 0 CP calls, got %d", len(cp.Requests()))
		}
	})

	t.Run("container_attested_from_control_plane_with_zero_guest_probes", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, func(c *Config) {
			c.Now = func() time.Time { return fixedNow }
		})

		resp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(container): %v", err)
		}
		// Attestation is control-plane only; the single Process.Start is the post-attestation
		// `id -u` effective-UID probe.
		if got := dp.StartCalls(); got != 1 {
			t.Fatalf("CreateSandbox MUST execute exactly one Process.Start (the id -u UID probe), got %d", got)
		}
		if resp.EffectiveUID == nil || *resp.EffectiveUID != os.Getuid() {
			t.Fatalf("EffectiveUID = %v, want %d", resp.EffectiveUID, os.Getuid())
		}
		if resp.RealizedIsolation != "I3" || resp.State != sandboxdriver.StateRunning {
			t.Fatalf("unexpected container create resp: %+v", resp)
		}
		if resp.Attestation == nil ||
			resp.Attestation.Source != sandboxdriver.AttestationSourceControlPlane ||
			resp.Attestation.Tier != "I3" ||
			resp.Attestation.Runtime != "gvisor" ||
			resp.Attestation.WorkloadRef != resp.RemoteRef ||
			!resp.Attestation.VerifiedAt.Equal(fixedNow) {
			t.Fatalf("unexpected container attestation: %+v", resp.Attestation)
		}
	})

	t.Run("non_untrusted_security_profile_destroys_sandbox_and_returns_32004", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		empty := ""
		cp.OverrideProfile = &empty
		drv := newTestDriver(t, cp, nil)

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if !errors.Is(err, sandboxdriver.ErrInsufficientIsolation) {
			t.Fatalf("non-untrusted profile: want ErrInsufficientIsolation, got %v", err)
		}
		if sandboxdriver.ErrorToRPC(err).Code != sandboxdriver.ErrCodeInsufficientIsolation {
			t.Fatalf("code = %d, want -32004", sandboxdriver.ErrorToRPC(err).Code)
		}
		if cp.ActiveCount() != 0 || cp.DeletedCount() != 1 {
			t.Fatalf("non-untrusted sandbox MUST be destroyed immediately (active=%d deleted=%d)", cp.ActiveCount(), cp.DeletedCount())
		}
		if got := dp.StartCalls(); got != 0 {
			t.Fatalf("expected 0 Process.Start calls, got %d", got)
		}
	})

	t.Run("vm_sandbox_type_downgrade_destroys_sandbox_and_returns_32004", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		ctr := "container"
		untrusted := "untrusted"
		cp.OverrideSandboxType = &ctr
		cp.OverrideProfile = &untrusted
		drv := newTestDriver(t, cp, func(c *Config) {
			c.SandboxType = "vm"
			c.VMImage = "ubuntu-2204"
		})

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
		if !errors.Is(err, sandboxdriver.ErrInsufficientIsolation) {
			t.Fatalf("VM downgraded to container: want ErrInsufficientIsolation, got %v", err)
		}
		if sandboxdriver.ErrorToRPC(err).Code != sandboxdriver.ErrCodeInsufficientIsolation {
			t.Fatalf("code = %d, want -32004", sandboxdriver.ErrorToRPC(err).Code)
		}
		if cp.ActiveCount() != 0 || cp.DeletedCount() != 1 {
			t.Fatalf("downgraded VM MUST be destroyed immediately (active=%d deleted=%d)", cp.ActiveCount(), cp.DeletedCount())
		}
		if got := dp.StartCalls(); got != 0 {
			t.Fatalf("expected 0 Process.Start calls, got %d", got)
		}
	})

	t.Run("vm_non_sandboxd_guest_service_destroys_sandbox_and_returns_32004", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		other := "ssh"
		cp.OverrideGuestSvc = &other
		drv := newTestDriver(t, cp, func(c *Config) {
			c.SandboxType = "vm"
			c.VMImage = "ubuntu-2204"
		})

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
		if !errors.Is(err, sandboxdriver.ErrInsufficientIsolation) {
			t.Fatalf("non-sandboxd VM: want ErrInsufficientIsolation, got %v", err)
		}
		if sandboxdriver.ErrorToRPC(err).Code != sandboxdriver.ErrCodeInsufficientIsolation {
			t.Fatalf("code = %d, want -32004", sandboxdriver.ErrorToRPC(err).Code)
		}
		if cp.ActiveCount() != 0 || cp.DeletedCount() != 1 {
			t.Fatalf("unverified VM MUST be destroyed immediately (active=%d deleted=%d)", cp.ActiveCount(), cp.DeletedCount())
		}
		if got := dp.StartCalls(); got != 0 {
			t.Fatalf("expected 0 Process.Start calls, got %d", got)
		}
	})

	t.Run("vm_attested_from_control_plane_with_zero_guest_probes", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, func(c *Config) {
			c.SandboxType = "auto"
			c.VMImage = "ubuntu-2204"
			c.Now = func() time.Time { return fixedNow }
		})

		resp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
		if err != nil {
			t.Fatalf("VM CreateSandbox: %v", err)
		}
		if got := dp.StartCalls(); got != 1 {
			t.Fatalf("VM CreateSandbox MUST execute exactly one Process.Start (the id -u UID probe), got %d", got)
		}
		if resp.RealizedIsolation != "I4" || resp.State != sandboxdriver.StateRunning {
			t.Fatalf("unexpected VM create resp: %+v", resp)
		}
		if resp.Attestation == nil ||
			resp.Attestation.Source != sandboxdriver.AttestationSourceControlPlane ||
			resp.Attestation.Tier != "I4" ||
			resp.Attestation.Runtime != "kvm" ||
			resp.Attestation.WorkloadRef != resp.RemoteRef ||
			!resp.Attestation.VerifiedAt.Equal(fixedNow) {
			t.Fatalf("unexpected VM attestation: %+v", resp.Attestation)
		}
		creates := recordedVMCreates(t, cp)
		if len(creates) != 1 || creates[0].GuestService == nil || *creates[0].GuestService != scalesandbox.GuestServiceSandboxd {
			t.Fatalf("unexpected VM create payload: %+v", creates)
		}
	})
}

func TestNetworkFailClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("block_direct_egress_readback_mismatch_destroys_sandbox", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		empty := ""
		cp.OverrideEgress = &empty
		drv := newTestDriver(t, cp, nil)

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{BlockDirectEgress: true},
		}, nil)
		if err == nil {
			t.Fatal("expected error when CP did not realize egress_mode=node_gateway")
		}
		if cp.ActiveCount() != 0 || cp.DeletedCount() != 1 {
			t.Fatalf("sandbox MUST be destroyed on egress mismatch (active=%d deleted=%d)", cp.ActiveCount(), cp.DeletedCount())
		}
		creates := recordedContainerCreates(t, cp)
		if len(creates) != 1 || creates[0].EgressMode == nil || *creates[0].EgressMode != scalesandbox.ContainerEgressModeNodeGateway {
			t.Fatalf("expected request egress_mode=node_gateway, got %+v", creates)
		}
	})

	t.Run("block_direct_egress_verified_node_gateway_succeeds", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		resp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{BlockDirectEgress: true},
		}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox with verified node_gateway failed: %v", err)
		}
		if resp.RealizedIsolation != "I3" {
			t.Fatalf("realized=%q, want I3", resp.RealizedIsolation)
		}
		creates := recordedContainerCreates(t, cp)
		if len(creates) != 1 {
			t.Fatalf("expected 1 create request, got %d", len(creates))
		}
		req := creates[0]
		if req.EgressMode == nil || *req.EgressMode != scalesandbox.ContainerEgressModeNodeGateway ||
			req.Scaling == nil || req.Scaling.MinReplicas == nil || *req.Scaling.MinReplicas != 1 ||
			req.Scaling.MaxReplicas == nil || *req.Scaling.MaxReplicas != 1 ||
			req.Stateful == nil || !*req.Stateful {
			t.Fatalf("unexpected ARP create request: %+v", req)
		}
	})

	t.Run("allowed_domains_fails_closed_before_create", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{BlockDirectEgress: true, AllowedDomains: []string{"api.github.com"}},
		}, nil)
		if !errors.Is(err, sandboxdriver.ErrNotSupported) || sandboxdriver.ErrorToRPC(err).Code != sandboxdriver.ErrCodeNotSupported {
			t.Fatalf("want ErrNotSupported (-32002), got %v", err)
		}
		if len(cp.Requests()) != 0 {
			t.Fatalf("allowed_domains must fail closed with 0 CP requests, got %d", len(cp.Requests()))
		}
	})

	t.Run("egress_profile_fails_closed_before_create", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "offline"},
		}, nil)
		if !errors.Is(err, sandboxdriver.ErrNotSupported) || sandboxdriver.ErrorToRPC(err).Code != sandboxdriver.ErrCodeNotSupported {
			t.Fatalf("egress_profile: want ErrNotSupported (-32002), got %v", err)
		}
		if len(cp.Requests()) != 0 {
			t.Fatalf("egress_profile must fail closed with 0 CP requests, got %d", len(cp.Requests()))
		}
	})

	t.Run("delegate_egress_credentials_fails_closed_before_create", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{DelegateEgressCredentials: true},
		}, nil)
		if !errors.Is(err, sandboxdriver.ErrNotSupported) || sandboxdriver.ErrorToRPC(err).Code != sandboxdriver.ErrCodeNotSupported {
			t.Fatalf("delegate_egress_credentials: want ErrNotSupported (-32002), got %v", err)
		}
		if len(cp.Requests()) != 0 {
			t.Fatalf("delegate_egress_credentials must fail closed with 0 CP requests, got %d", len(cp.Requests()))
		}
	})

	t.Run("vm_block_direct_egress_fails_closed_before_create", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, func(c *Config) {
			c.SandboxType = "vm"
			c.VMImage = "ubuntu-2204"
		})

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network:      sandboxdriver.NetworkConfig{BlockDirectEgress: true},
		}, nil)
		if !errors.Is(err, sandboxdriver.ErrNotSupported) || sandboxdriver.ErrorToRPC(err).Code != sandboxdriver.ErrCodeNotSupported {
			t.Fatalf("VM block_direct_egress: want ErrNotSupported (-32002), got %v", err)
		}
		if len(cp.Requests()) != 0 {
			t.Fatalf("VM block_direct_egress must fail closed with 0 CP requests, got %d", len(cp.Requests()))
		}
	})
}

func TestFullLifecycleExecFSUploadDownloadPTYAndTeardown(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	cp.PollsBeforeRunning = 2
	drv := newTestDriver(t, cp, nil)

	// 1. Create sandbox with benign + secret env (secrets MUST be scrubbed before ARP & sandboxd!).
	created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I3",
		Env: map[string]string{
			"YOKE_CONFORMANCE_OK":   "yes",
			"ANTHROPIC_API_KEY":     "sk-" + "ant-" + "should-be-scrubbed",
			"AWS_SECRET_ACCESS_KEY": "aws-secret-should-be-scrubbed",
			"BENIGN_WITH_PAT":       "ghp" + "_" + "1234567890abcdefghij",
		},
	}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	sbID := created.SandboxID

	// Verify ARP headers + attribution + run labels + TTL + scrubbed create env.
	reqs := cp.Requests()
	if len(reqs) == 0 {
		t.Fatal("expected recorded CP requests")
	}
	hdrs := reqs[0].Header
	if hdrs.Get("x-selected-account-id") != testDriverAccountID || hdrs.Get("x-tenant-id") != testDriverAccountID {
		t.Fatalf("missing account/tenant headers: %v", hdrs)
	}
	if hdrs.Get("Authorization") != "Bearer "+testDriverToken {
		t.Fatalf("missing auth header: %v", hdrs)
	}
	creates := recordedContainerCreates(t, cp)
	if len(creates) != 1 {
		t.Fatalf("expected 1 create request, got %d", len(creates))
	}
	creq := creates[0]
	if creq.Labels == nil || (*creq.Labels)["team"] != "test-team" || (*creq.Labels)["customer"] != "test-customer" ||
		(*creq.Labels)["product"] != "yoke" || (*creq.Labels)["yoke-driver"] != "true" ||
		(*creq.Labels)["yoke-driver-run"] != "run-unit-1" {
		t.Fatalf("unexpected labels: %v", creq.Labels)
	}
	if creq.Lifecycle == nil || creq.Lifecycle.TimeoutSeconds == nil || *creq.Lifecycle.TimeoutSeconds != defaultTimeoutSeconds {
		t.Fatalf("expected default driver lifecycle.timeout_seconds=%d, got %+v", defaultTimeoutSeconds, creq.Lifecycle)
	}
	if creq.Env == nil || (*creq.Env)["YOKE_CONFORMANCE_OK"] != "yes" || (*creq.Env)["GIT_TERMINAL_PROMPT"] != "0" || len(*creq.Env) != 2 {
		t.Fatalf("expected scrubbed create env with YOKE_CONFORMANCE_OK and GIT_TERMINAL_PROMPT=0, got %v", creq.Env)
	}

	// 2. Status mapping across running / completed / failed / inconsistent / suspend / resume.
	st, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: sbID})
	if err != nil || st.State != sandboxdriver.StateRunning || st.ObservedAt.IsZero() || st.Attestation == nil ||
		st.Attestation.Source != sandboxdriver.AttestationSourceControlPlane || st.Attestation.Tier != "I3" || st.Attestation.Runtime != "gvisor" {
		t.Fatalf("status running: resp=%+v err=%v", st, err)
	}
	setStatus := func(status string) {
		cp.MutateSandbox(created.RemoteRef, func(rec *testfake.SandboxRecord) { rec.Status = status })
	}
	setStatus("completed")
	if st, _ := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: sbID}); st.State != sandboxdriver.StateStopped {
		t.Fatalf("completed -> %q, want stopped", st.State)
	}
	setStatus("failed")
	if st, _ := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: sbID}); st.State != sandboxdriver.StateCrashed {
		t.Fatalf("failed -> %q, want crashed", st.State)
	}
	setStatus("inconsistent")
	if st, _ := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: sbID}); st.State != sandboxdriver.StateUnknown {
		t.Fatalf("inconsistent -> %q, want unknown", st.State)
	}
	setStatus("running")

	if _, err := drv.SuspendSandbox(ctx, sandboxdriver.SuspendSandboxReq{SandboxID: sbID}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("suspend: want ErrNotSupported, got %v", err)
	}
	if _, err := drv.ResumeSandbox(ctx, sandboxdriver.ResumeSandboxReq{SandboxID: sbID}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("resume: want ErrNotSupported, got %v", err)
	}

	// 3. ExecRun: stdout/stderr, stdin, output cap, timeout_ms, env scrubbing, cwd traversal.
	exResp, err := drv.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", "cat; printf 'ERR' >&2"},
		StdinB64:  base64.StdEncoding.EncodeToString([]byte("hello-stdin")),
	})
	if err != nil || exResp.ExitCode != 0 {
		t.Fatalf("exec stdin: resp=%+v err=%v", exResp, err)
	}
	outBytes, _ := base64.StdEncoding.DecodeString(exResp.StdoutB64)
	errBytes, _ := base64.StdEncoding.DecodeString(exResp.StderrB64)
	if string(outBytes) != "hello-stdin" || string(errBytes) != "ERR" {
		t.Fatalf("exec output mismatch: out=%q err=%q", string(outBytes), string(errBytes))
	}

	truncResp, err := drv.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID:      sbID,
		Argv:           []string{"/bin/sh", "-c", "head -c 2048 /dev/zero | tr '\\0' 'X'"},
		MaxOutputBytes: 64,
	})
	if err != nil || !truncResp.Truncated {
		t.Fatalf("exec cap: resp=%+v err=%v", truncResp, err)
	}
	tb, _ := base64.StdEncoding.DecodeString(truncResp.StdoutB64)
	if len(tb) != 64 {
		t.Fatalf("exec cap len=%d, want 64", len(tb))
	}

	toResp, err := drv.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", "sleep 10"},
		TimeoutMS: 150,
	})
	if err != nil || toResp.ExitCode == 0 {
		t.Fatalf("exec timeout: expected non-zero killed exit, got resp=%+v err=%v", toResp, err)
	}

	syntheticOpenAI := "sk-" + "1234567890abcdef"
	envResp, err := drv.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", "env"},
		Env: map[string]string{
			"BENIGN_EXEC": "1",
			"DB_PASSWORD": "must-not-appear-dbpass",
			"OPENAI_KEY":  syntheticOpenAI,
		},
	})
	if err != nil {
		t.Fatalf("exec env: %v", err)
	}
	envBytes, _ := base64.StdEncoding.DecodeString(envResp.StdoutB64)
	envStr := string(envBytes)
	if !strings.Contains(envStr, "YOKE_CONFORMANCE_OK=yes") || !strings.Contains(envStr, "BENIGN_EXEC=1") {
		t.Fatalf("missing benign env: %s", envStr)
	}
	for _, leaked := range []string{"must-not-appear", syntheticOpenAI, testDriverToken, "ANTHROPIC_API_KEY", "DB_PASSWORD"} {
		if strings.Contains(envStr, leaked) {
			t.Fatalf("secret leaked in exec env (%q): %s", leaked, envStr)
		}
	}

	if _, err := drv.ExecRun(ctx, sandboxdriver.ExecRunReq{SandboxID: sbID, Argv: []string{"pwd"}, Cwd: "../etc"}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("cwd traversal: want ErrPathViolation, got %v", err)
	}

	// 4. fs.write, fs.read, fs.edit, fs.upload, escaping symlink rejection.
	orig := "line1\nline2\nline3\n"
	wResp, err := drv.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID:  sbID,
		Path:       "src/app.txt",
		DataB64:    base64.StdEncoding.EncodeToString([]byte(orig)),
		Mode:       0o644,
		CreateDirs: true,
	})
	if err != nil || wResp.BytesWritten != int64(len(orig)) {
		t.Fatalf("fs.write: resp=%+v err=%v", wResp, err)
	}
	rResp, err := drv.FSRead(ctx, sandboxdriver.FSReadReq{SandboxID: sbID, Path: "src/app.txt", Offset: 6, Limit: 5})
	if err != nil || !rResp.Truncated || rResp.Size != int64(len(orig)) {
		t.Fatalf("fs.read: resp=%+v err=%v", rResp, err)
	}
	rb, _ := base64.StdEncoding.DecodeString(rResp.DataB64)
	if string(rb) != "line2" {
		t.Fatalf("fs.read slice=%q, want line2", string(rb))
	}

	eResp, err := drv.FSEdit(ctx, sandboxdriver.FSEditReq{
		SandboxID: sbID,
		Path:      "src/app.txt",
		Edits:     []sandboxdriver.FSEditOp{{OldText: "line2", NewText: "LINE2"}},
	})
	if err != nil || eResp.Replacements != 1 {
		t.Fatalf("fs.edit: resp=%+v err=%v", eResp, err)
	}

	// Escaping symlink inside workspace MUST fail with -32005!
	outsideFile := filepath.Join(t.TempDir(), "outside-secret.txt")
	_ = os.WriteFile(outsideFile, []byte("top-secret"), 0o600)
	_ = os.Symlink(outsideFile, filepath.Join(dp.HostPath("/workspace"), "escape-link"))
	if _, err := drv.FSRead(ctx, sandboxdriver.FSReadReq{SandboxID: sbID, Path: "escape-link"}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("escaping symlink fs.read: want ErrPathViolation, got %v", err)
	}
	if _, err := drv.FSEdit(ctx, sandboxdriver.FSEditReq{SandboxID: sbID, Path: "escape-link", Edits: []sandboxdriver.FSEditOp{{OldText: "a", NewText: "b"}}}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("escaping symlink fs.edit: want ErrPathViolation, got %v", err)
	}
	_ = os.Remove(filepath.Join(dp.HostPath("/workspace"), "escape-link"))

	// fs.upload digest check + valid upload.
	upPayload := []byte("uploaded-bytes-42\n")
	upSum := sha256.Sum256(upPayload)
	upHex := hex.EncodeToString(upSum[:])
	if _, err := drv.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: sbID,
		DestPath:  "uploads/f.txt",
		DataB64:   base64.StdEncoding.EncodeToString(upPayload),
		SHA256:    strings.Repeat("0", 64),
	}); err == nil {
		t.Fatal("fs.upload accepted mismatched sha256")
	}
	uResp, err := drv.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: sbID,
		DestPath:  "uploads/f.txt",
		DataB64:   base64.StdEncoding.EncodeToString(upPayload),
		Mode:      0o644,
		SHA256:    upHex,
	})
	if err != nil || uResp.SHA256 != upHex {
		t.Fatalf("fs.upload: resp=%+v err=%v", uResp, err)
	}

	// 5. fs.download with symlinks, empty file SHA-256, ignore_dirs, and include_git_internals=true.
	_, err = drv.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sbID,
		Argv: []string{"/bin/sh", "-c",
			`mkdir -p .git/hooks .git/objects/info ignored_dir && ` +
				`printf 'ref: refs/heads/main\n' > .git/HEAD && ` +
				`printf '[core]\n\trepositoryformatversion = 0\n' > .git/config && ` +
				`printf '#!/bin/sh\necho hook\n' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit && ` +
				`printf '/evil/objects\n' > .git/objects/info/alternates && ` +
				`touch empty.txt && ln -s ../src/app.txt uploads/rel-link && echo skip > ignored_dir/x.txt`,
		},
	})
	if err != nil {
		t.Fatalf("setup git internals: %v", err)
	}

	dlResp, err := drv.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:           sbID,
		IncludeGitInternals: true,
		IgnoreDirs:          []string{"ignored_dir"},
	})
	if err != nil {
		t.Fatalf("fs.download: %v", err)
	}
	byPath := make(map[string]sandboxdriver.DownloadEntry, len(dlResp.Entries))
	for _, e := range dlResp.Entries {
		byPath[e.Path] = e
	}
	if _, leaked := byPath["ignored_dir/x.txt"]; leaked {
		t.Fatal("ignored_dir entry was not skipped")
	}
	if sym, ok := byPath["uploads/rel-link"]; !ok || sym.Kind != "symlink" || sym.SymlinkTarget != "../src/app.txt" {
		t.Fatalf("symlink entry mismatch: %+v", sym)
	}
	emptySHA := hex.EncodeToString(sha256.New().Sum(nil))
	if ef, ok := byPath["empty.txt"]; !ok || ef.Kind != "file" || ef.SHA256 != emptySHA {
		t.Fatalf("empty file sha256 mismatch: %+v want %s", ef, emptySHA)
	}
	for _, gitPath := range []string{".git", ".git/HEAD", ".git/config", ".git/hooks/pre-commit", ".git/objects/info/alternates"} {
		if _, ok := byPath[gitPath]; !ok {
			t.Fatalf("missing git internal entry %q", gitPath)
		}
	}

	// 6. PTY open / resize / write / output / exit / idempotent close.
	notif := newRecordNotifier()
	ptyResp, err := drv.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh"},
		Cols:      80,
		Rows:      24,
	}, notif)
	if err != nil || ptyResp.PTYID == "" {
		t.Fatalf("pty.open: resp=%+v err=%v", ptyResp, err)
	}
	if ptyResp.StreamID != "" {
		t.Fatalf("pty.open must omit stream_id when stream_resume=false, got %q", ptyResp.StreamID)
	}
	if _, err := drv.PTYResize(ctx, sandboxdriver.PTYResizeReq{SandboxID: sbID, PTYID: ptyResp.PTYID, Cols: 120, Rows: 40}); err != nil {
		t.Fatalf("pty.resize: %v", err)
	}
	if dp.LastCols() != 120 || dp.LastRows() != 40 {
		t.Fatalf("resize not forwarded: cols=%d rows=%d", dp.LastCols(), dp.LastRows())
	}
	if _, err := drv.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
		SandboxID: sbID,
		PTYID:     ptyResp.PTYID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte("echo MOCK_PTY_OK\nexit 0\n")),
	}); err != nil {
		t.Fatalf("pty.write: %v", err)
	}
	select {
	case ex := <-notif.exitCh:
		if ex.ExitCode != 0 {
			t.Fatalf("pty.exit code=%d err=%q", ex.ExitCode, ex.Error)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for pty.exit")
	}
	if !strings.Contains(notif.Output(), "MOCK_PTY_OK") {
		t.Fatalf("pty.output missing sentinel: %q", notif.Output())
	}
	if _, err := drv.PTYClose(ctx, sandboxdriver.PTYCloseReq{SandboxID: sbID, PTYID: ptyResp.PTYID}); err != nil {
		t.Fatalf("idempotent pty.close after exit failed: %v", err)
	}

	// 7. Keepalive.
	ka, err := drv.Keepalive(ctx, sandboxdriver.KeepaliveReq{Seq: 7, SentAt: time.Now().UTC()})
	if err != nil || ka.Seq != 7 || ka.ReceivedAt.IsZero() {
		t.Fatalf("keepalive: resp=%+v err=%v", ka, err)
	}

	// 8. Idempotent destroy & post-destroy -> ErrNotFound.
	if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: sbID}); err != nil {
		t.Fatalf("first destroy: %v", err)
	}
	if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: sbID}); err != nil {
		t.Fatalf("second idempotent destroy: %v", err)
	}
	if _, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: sbID}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		t.Fatalf("post-destroy status: want ErrNotFound, got %v", err)
	}
	if cp.ActiveCount() != 0 {
		t.Fatalf("expected 0 active sandboxes after destroy, got %d", cp.ActiveCount())
	}
}

func TestServerEOFAndCloseTearsDownActiveSandboxes(t *testing.T) {
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	srv := sandboxdriver.NewServer(drv, sandboxdriver.WithMaxMessageBytes(1024*1024))
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), inR, outW)
		_ = outW.Close()
	}()

	reader := bufio.NewReader(outR)
	sendAndRecv := func(id int, method string, params any) sandboxdriver.WireMessage {
		t.Helper()
		rawP, _ := json.Marshal(params)
		rawID, _ := json.Marshal(id)
		line, _ := json.Marshal(sandboxdriver.WireMessage{JSONRPC: "2.0", ID: rawID, Method: method, Params: rawP})
		if _, err := inW.Write(append(line, '\n')); err != nil {
			t.Fatalf("write req: %v", err)
		}
		respLine, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read resp: %v", err)
		}
		var env sandboxdriver.WireMessage
		if err := json.Unmarshal(respLine, &env); err != nil {
			t.Fatalf("unmarshal resp: %v", err)
		}
		return env
	}

	hsEnv := sendAndRecv(1, sandboxdriver.MethodDriverHandshake, sandboxdriver.HandshakeReq{ProtocolVersion: sandboxdriver.ProtocolVersion})
	if hsEnv.Error != nil {
		t.Fatalf("handshake error: %+v", hsEnv.Error)
	}
	crEnv := sendAndRecv(2, sandboxdriver.MethodSandboxCreate, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if crEnv.Error != nil {
		t.Fatalf("create error: %+v", crEnv.Error)
	}
	if cp.ActiveCount() != 1 {
		t.Fatalf("expected 1 active sandbox before EOF, got %d", cp.ActiveCount())
	}

	// Close stdin WITHOUT calling sandbox.destroy — Server.Serve MUST invoke Handler.Close() and reap!
	_ = inW.Close()
	if err := <-srvDone; err != nil {
		t.Fatalf("Server.Serve returned error: %v", err)
	}
	if cp.ActiveCount() != 0 || cp.DeletedCount() != 1 {
		t.Fatalf("Server EOF teardown leaked sandboxes! active=%d deleted=%d", cp.ActiveCount(), cp.DeletedCount())
	}
}

func TestDownloadAsGitBundle(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	_, err = drv.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: created.SandboxID,
		Argv: []string{"/bin/sh", "-c",
			`git init -q && git config user.email test@example.com && git config user.name test && ` +
				`echo hello > README.md && git add README.md && git commit -q -m init`,
		},
	})
	if err != nil {
		t.Fatalf("git init in fake sandbox: %v", err)
	}

	// Flag-injection base_ref MUST be rejected.
	if _, err := drv.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:   created.SandboxID,
		AsGitBundle: true,
		BaseRef:     "--upload-pack=pwn",
	}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
		t.Fatalf("bad base_ref: want ErrInvalidParams, got %v", err)
	}

	dl, err := drv.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:   created.SandboxID,
		AsGitBundle: true,
		BaseRef:     "HEAD",
	})
	if err != nil || dl.Truncated || dl.DataB64 == "" || dl.SHA256 == "" {
		t.Fatalf("git bundle download failed: resp=%+v err=%v", dl, err)
	}
	raw, err := base64.StdEncoding.DecodeString(dl.DataB64)
	if err != nil {
		t.Fatalf("decode bundle: %v", err)
	}
	if !strings.HasPrefix(string(raw), "# v2 git bundle") && !strings.HasPrefix(string(raw), "# v3 git bundle") {
		hdr := string(raw)
		if len(hdr) > 40 {
			hdr = hdr[:40]
		}
		t.Fatalf("unexpected bundle header: %q", hdr)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != dl.SHA256 {
		t.Fatal("bundle sha256 mismatch")
	}
}

func TestFSEditEdgeCasesAndDownloadLimits(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	sbID := created.SandboxID

	// fs.write with create_dirs=false fails when parent dir is missing.
	if _, err := drv.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID:  sbID,
		Path:       "missing_parent/file.txt",
		DataB64:    base64.StdEncoding.EncodeToString([]byte("hi")),
		CreateDirs: false,
	}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		t.Fatalf("fs.write(create_dirs=false): want ErrNotFound, got %v", err)
	}

	if _, err := drv.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID:  sbID,
		Path:       "dup.txt",
		DataB64:    base64.StdEncoding.EncodeToString([]byte("foo bar foo\n")),
		CreateDirs: true,
	}); err != nil {
		t.Fatalf("fs.write dup.txt: %v", err)
	}

	// Ambiguous old_text without replace_all MUST fail.
	if _, err := drv.FSEdit(ctx, sandboxdriver.FSEditReq{
		SandboxID: sbID,
		Path:      "dup.txt",
		Edits:     []sandboxdriver.FSEditOp{{OldText: "foo", NewText: "baz"}},
	}); err == nil {
		t.Fatal("expected ambiguous fs.edit error")
	}

	// Missing old_text MUST fail.
	if _, err := drv.FSEdit(ctx, sandboxdriver.FSEditReq{
		SandboxID: sbID,
		Path:      "dup.txt",
		Edits:     []sandboxdriver.FSEditOp{{OldText: "nonexistent", NewText: "baz"}},
	}); err == nil {
		t.Fatal("expected missing old_text error")
	}

	// replace_all=true succeeds and counts all replacements.
	ed, err := drv.FSEdit(ctx, sandboxdriver.FSEditReq{
		SandboxID: sbID,
		Path:      "dup.txt",
		Edits:     []sandboxdriver.FSEditOp{{OldText: "foo", NewText: "baz", ReplaceAll: true}},
	})
	if err != nil || ed.Replacements != 2 {
		t.Fatalf("replace_all: resp=%+v err=%v", ed, err)
	}

	// fs.download max_bytes truncation.
	big := bytes.Repeat([]byte("A"), 512)
	if _, err := drv.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID: sbID,
		Path:      "big.bin",
		DataB64:   base64.StdEncoding.EncodeToString(big),
	}); err != nil {
		t.Fatalf("fs.write big.bin: %v", err)
	}
	dl, err := drv.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID: sbID,
		MaxBytes:  100,
	})
	if err != nil || !dl.Truncated {
		t.Fatalf("expected truncated=true for max_bytes=100, got resp=%+v err=%v", dl, err)
	}
}

func TestServerErrorsAndConcurrentKeepalive(t *testing.T) {
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	srv := sandboxdriver.NewServer(drv, sandboxdriver.WithMaxMessageBytes(4096))
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), inR, outW)
		_ = outW.Close()
	}()

	reader := bufio.NewReader(outR)
	writeRaw := func(s string) {
		t.Helper()
		if _, err := io.WriteString(inW, s+"\n"); err != nil {
			t.Fatalf("write raw: %v", err)
		}
	}
	readEnv := func() sandboxdriver.WireMessage {
		t.Helper()
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read resp: %v", err)
		}
		var env sandboxdriver.WireMessage
		if err := json.Unmarshal(line, &env); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return env
	}

	// Parse error (-32700)
	writeRaw("{bad json")
	if env := readEnv(); env.Error == nil || env.Error.Code != sandboxdriver.ErrCodeParse {
		t.Fatalf("parse error: got %+v", env)
	}

	// Unknown method (-32601)
	writeRaw(`{"jsonrpc":"2.0","id":10,"method":"no.such.method"}`)
	if env := readEnv(); env.Error == nil || env.Error.Code != sandboxdriver.ErrCodeMethodNotFound {
		t.Fatalf("unknown method: got %+v", env)
	}

	// Unadvertised stream.attach (-32002 ErrNotSupported)
	writeRaw(`{"jsonrpc":"2.0","id":14,"method":"stream.attach","params":{"sandbox_id":"sb-1","stream_id":"str-1"}}`)
	if env := readEnv(); env.Error == nil || env.Error.Code != sandboxdriver.ErrCodeNotSupported {
		t.Fatalf("stream.attach: want -32002, got %+v", env)
	}

	// Create sandbox, then run slow exec concurrently with keepalive -> keepalive MUST reply first!
	writeRaw(`{"jsonrpc":"2.0","id":11,"method":"sandbox.create","params":{"min_isolation":"I3"}}`)
	crEnv := readEnv()
	if crEnv.Error != nil {
		t.Fatalf("create: %+v", crEnv.Error)
	}
	var cr sandboxdriver.CreateSandboxResp
	_ = json.Unmarshal(crEnv.Result, &cr)

	execParams, _ := json.Marshal(sandboxdriver.ExecRunReq{SandboxID: cr.SandboxID, Argv: []string{"/bin/sh", "-c", "sleep 0.3 && echo DONE"}})
	writeRaw(fmt.Sprintf(`{"jsonrpc":"2.0","id":12,"method":"exec.run","params":%s}`, execParams))
	writeRaw(`{"jsonrpc":"2.0","id":13,"method":"stream.keepalive","params":{"seq":99,"sent_at":"2026-12-09T09:00:00Z"}}`)

	first := readEnv()
	second := readEnv()
	if string(first.ID) != "13" || first.Error != nil {
		t.Fatalf("expected concurrent keepalive (id=13) to reply before slow exec (id=12); first=%s second=%s", string(first.ID), string(second.ID))
	}
	if string(second.ID) != "12" || second.Error != nil {
		t.Fatalf("expected exec (id=12) second; got %+v", second)
	}

	// Oversized frame -> -32006
	writeRaw(strings.Repeat("x", 5000))
	if env := readEnv(); env.Error == nil || env.Error.Code != sandboxdriver.ErrCodeLimitExceeded {
		t.Fatalf("oversized frame: want -32006, got %+v", env)
	}
	_ = inW.Close()
	<-srvDone
}

func TestDownloadEntriesFailsClosedWithoutPython3AndZeroBudget(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	sbID := created.SandboxID

	if _, err := drv.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID: sbID,
		Path:      "empty.txt",
		DataB64:   "",
	}); err != nil {
		t.Fatalf("FSWrite empty.txt: %v", err)
	}
	if _, err := drv.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID: sbID,
		Path:      "nonempty.txt",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("abc")),
	}); err != nil {
		t.Fatalf("FSWrite nonempty.txt: %v", err)
	}

	sb, err := drv.lookupSandbox(sbID)
	if err != nil {
		t.Fatalf("lookupSandbox: %v", err)
	}
	data, trunc, err := downloadFileBounded(ctx, sb.dp, "/workspace/nonempty.txt", 0)
	if err != nil || !trunc || len(data) != 0 {
		t.Fatalf("downloadFileBounded(nonempty, 0) = (%q, trunc=%v, err=%v), want (empty, trunc=true, nil)", string(data), trunc, err)
	}
	data, trunc, err = downloadFileBounded(ctx, sb.dp, "/workspace/empty.txt", 0)
	if err != nil || trunc || len(data) != 0 {
		t.Fatalf("downloadFileBounded(empty, 0) = (%q, trunc=%v, err=%v), want (empty, trunc=false, nil)", string(data), trunc, err)
	}

	// Simulate python3 missing (exit 127): FSDownload MUST fail closed and NEVER call FileService.Download!
	dlBefore := dp.DownloadCalls()
	dp.FailPython3Exit.Store(true)
	_, err = drv.FSDownload(ctx, sandboxdriver.FSDownloadReq{SandboxID: sbID})
	if err == nil || !strings.Contains(err.Error(), "python3") {
		t.Fatalf("FSDownload without python3: want fail-closed error mentioning python3, got %v", err)
	}
	if got := dp.DownloadCalls(); got != dlBefore {
		t.Fatalf("FSDownload without python3 must not fall back to FileService.Download (before=%d after=%d)", dlBefore, got)
	}
}

func TestSymlinkContainmentExit44FailsClosed(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	sbID := created.SandboxID

	if _, err := drv.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID: sbID,
		Path:      "ok.txt",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("hello")),
	}); err != nil {
		t.Fatalf("initial FSWrite: %v", err)
	}

	// Simulate neither python3 nor realpath -m available (exit 44).
	dp.FailSymlinkExit.Store(true)
	if _, err := drv.FSRead(ctx, sandboxdriver.FSReadReq{SandboxID: sbID, Path: "ok.txt"}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("FSRead on exit 44: want ErrPathViolation, got %v", err)
	}
	if _, err := drv.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID: sbID,
		Path:      "blocked.txt",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("nope")),
	}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("FSWrite on exit 44: want ErrPathViolation, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dp.HostPath("/workspace"), "blocked.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("blocked.txt MUST NOT be created when symlink check fails closed (statErr=%v)", statErr)
	}
}

func TestDestroySandboxTransientFailurePreservesTrackingAndCloseCleanup(t *testing.T) {
	ctx := context.Background()

	t.Run("retry_after_500_succeeds_then_idempotent", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		cp.SetFailNextDeletes(1, http.StatusInternalServerError)

		// 1st destroy fails with 500 -> MUST keep sandbox tracked.
		if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: created.SandboxID}); err == nil {
			t.Fatal("first DestroySandbox should return error on HTTP 500")
		}
		if cp.ActiveCount() != 1 {
			t.Fatal("sandbox should still be active on CP after 500")
		}

		// 2nd destroy retries CP delete and succeeds.
		resp, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: created.SandboxID})
		if err != nil || !resp.Destroyed {
			t.Fatalf("second DestroySandbox: resp=%+v err=%v", resp, err)
		}
		if cp.ActiveCount() != 0 {
			t.Fatal("expected 0 active sandboxes after retry delete")
		}

		attemptsBeforeThird := recordedDeleteCount(cp)

		// 3rd destroy is idempotent without calling CP again.
		resp, err = drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: created.SandboxID})
		if err != nil || !resp.Destroyed {
			t.Fatalf("third DestroySandbox: resp=%+v err=%v", resp, err)
		}
		if attemptsAfterThird := recordedDeleteCount(cp); attemptsAfterThird != attemptsBeforeThird {
			t.Fatalf("third DestroySandbox should not call CP again (before=%d after=%d)", attemptsBeforeThird, attemptsAfterThird)
		}
	})

	t.Run("close_retries_delete_after_transient_500", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		cp.SetFailNextDeletes(1, http.StatusInternalServerError)

		if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: created.SandboxID}); err == nil {
			t.Fatal("DestroySandbox should fail on transient 500")
		}
		if err := drv.Close(); err != nil {
			t.Fatalf("Close() failed to delete still-tracked sandbox: %v", err)
		}
		if cp.ActiveCount() != 0 || cp.DeletedCount() != 1 {
			t.Fatalf("Close() MUST tear down sandbox whose earlier DestroySandbox failed (active=%d deleted=%d)", cp.ActiveCount(), cp.DeletedCount())
		}
	})
}

func TestPTYCloseEscalatesSIGTERMToSIGKILL(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	dp.IgnoreSIGTERM.Store(true)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, func(c *Config) {
		c.PTYCloseGrace = 100 * time.Millisecond
	})

	created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	notif := newRecordNotifier()
	ptyResp, err := drv.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
		SandboxID: created.SandboxID,
		Argv:      []string{"/bin/sh", "-c", `trap '' TERM; echo READY; while true; do sleep 0.05; done`},
	}, notif)
	if err != nil {
		t.Fatalf("PTYOpen: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(notif.Output(), "READY") {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for PTY READY, got %q", notif.Output())
		}
		time.Sleep(15 * time.Millisecond)
	}

	if _, err := drv.PTYClose(ctx, sandboxdriver.PTYCloseReq{
		SandboxID: created.SandboxID,
		PTYID:     ptyResp.PTYID,
	}); err != nil {
		t.Fatalf("PTYClose: %v", err)
	}

	sigs := dp.SignalsSent()
	hasTerm := false
	hasKillAfterTerm := false
	for _, s := range sigs {
		if s == sandboxv1.Signal_SIGNAL_SIGTERM {
			hasTerm = true
		} else if hasTerm && s == sandboxv1.Signal_SIGNAL_SIGKILL {
			hasKillAfterTerm = true
		}
	}
	if !hasTerm || !hasKillAfterTerm {
		t.Fatalf("expected SIGTERM followed by SIGKILL escalation, got signals=%v", sigs)
	}

	select {
	case <-notif.exitCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected pty.exit notification after SIGKILL escalation")
	}
}

func TestBuildARPComputeBoundsAndCanonicalFields(t *testing.T) {
	def, err := buildARPCompute(sandboxdriver.ResourceLimits{}, scalesandbox.SandboxTypeContainer)
	if err != nil || derefString(def.CPU) != "1000m" || derefString(def.Memory) != "2Gi" || def.StorageGB != nil {
		t.Fatalf("default compute = %+v err=%v, want cpu=1000m memory=2Gi storage_gb=nil", def, err)
	}

	low, err := buildARPCompute(sandboxdriver.ResourceLimits{
		MaxCPUPercent:  10,
		MaxMemoryBytes: 256 << 20,
	}, scalesandbox.SandboxTypeContainer)
	if err != nil || derefString(low.CPU) != "100m" || derefString(low.Memory) != "256Mi" {
		t.Fatalf("low limits compute = %+v err=%v, want cpu=100m memory=256Mi", low, err)
	}

	exact, err := buildARPCompute(sandboxdriver.ResourceLimits{
		MaxMemoryBytes: 300_000_000,
	}, scalesandbox.SandboxTypeContainer)
	if err != nil || derefString(exact.Memory) != "300000000" {
		t.Fatalf("exact bytes compute = %+v err=%v, want memory=300000000", exact, err)
	}

	floored, err := buildARPCompute(sandboxdriver.ResourceLimits{
		MaxWorkspaceBytes: (3 << 30) + (512 << 20),
	}, scalesandbox.SandboxTypeContainer)
	if err != nil || floored.StorageGB == nil || *floored.StorageGB != 3 {
		t.Fatalf("floored storage = %+v err=%v, want storage_gb=3", floored, err)
	}

	if _, err := buildARPCompute(sandboxdriver.ResourceLimits{MaxWorkspaceBytes: 512 << 20}, scalesandbox.SandboxTypeContainer); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("sub-GiB workspace bound: want ErrNotSupported, got %v", err)
	}

	for _, lim := range []sandboxdriver.ResourceLimits{
		{MaxCPUPercent: -1},
		{MaxMemoryBytes: -1024},
		{MaxWorkspaceBytes: -1},
		{MaxPIDs: -1},
		{MaxFileSizeBytes: -1},
		{TmpfsSizeBytes: -1},
	} {
		if _, err := buildARPCompute(lim, scalesandbox.SandboxTypeContainer); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
			t.Fatalf("negative limit %+v: want ErrInvalidParams, got %v", lim, err)
		}
	}

	unsupportedLimits := []struct {
		name string
		lim  sandboxdriver.ResourceLimits
	}{
		{name: "sub_gib_workspace", lim: sandboxdriver.ResourceLimits{MaxWorkspaceBytes: 512 << 20}},
		{name: "max_pids", lim: sandboxdriver.ResourceLimits{MaxPIDs: 64}},
		{name: "max_file_size_bytes", lim: sandboxdriver.ResourceLimits{MaxFileSizeBytes: 1 << 20}},
		{name: "tmpfs_size_bytes", lim: sandboxdriver.ResourceLimits{TmpfsSizeBytes: 1 << 20}},
	}
	for _, tc := range unsupportedLimits {
		t.Run("unsupported_"+tc.name, func(t *testing.T) {
			if _, err := buildARPCompute(tc.lim, scalesandbox.SandboxTypeContainer); !errors.Is(err, sandboxdriver.ErrNotSupported) || sandboxdriver.ErrorToRPC(err).Code != sandboxdriver.ErrCodeNotSupported {
				t.Fatalf("buildARPCompute(%s): want ErrNotSupported (-32002), got %v", tc.name, err)
			}

			dp := testfake.NewFakeSandboxd(t)
			cp := testfake.NewFakeCP(t, dp.URL())
			drv := newTestDriver(t, cp, nil)
			if _, err := drv.CreateSandbox(context.Background(), sandboxdriver.CreateSandboxReq{
				MinIsolation: "I3",
				Limits:       tc.lim,
			}, nil); !errors.Is(err, sandboxdriver.ErrNotSupported) || sandboxdriver.ErrorToRPC(err).Code != sandboxdriver.ErrCodeNotSupported {
				t.Fatalf("CreateSandbox(%s): want ErrNotSupported (-32002), got %v", tc.name, err)
			}
			if len(cp.Requests()) != 0 {
				t.Fatalf("unsupported limit %s MUST fail before calling ARP CP (requests=%d)", tc.name, len(cp.Requests()))
			}
		})
	}
}

func TestDestroySandboxOverlappingWithReplacementCreate(t *testing.T) {
	runScenario := func(t *testing.T, cleanupViaClose bool) {
		t.Helper()
		ctx := context.Background()
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		const reusedID = "sb-reused-overlap"

		// 1. Create initial sandbox sb1.
		sb1, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			SandboxID:    reusedID,
			MinIsolation: "I3",
		}, nil)
		if err != nil {
			t.Fatalf("create sb1: %v", err)
		}

		// Pause ONLY the first DELETE for sb1 on FakeCP (through the real SDK client!).
		var blocked atomic.Bool
		startedCh := make(chan struct{})
		releaseCh := make(chan struct{})
		cp.SetHandler(func(_ http.ResponseWriter, r *http.Request, _ []byte) bool {
			if r.Method == http.MethodDelete && r.URL.Path == "/v0beta1/sandbox/"+sb1.RemoteRef && blocked.CompareAndSwap(false, true) {
				close(startedCh)
				<-releaseCh
			}
			return false
		})

		// 2. Start first DestroySandbox (blocks inside CP DELETE for sb1).
		firstDone := make(chan error, 1)
		go func() {
			_, derr := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: reusedID})
			firstDone <- derr
		}()
		<-startedCh

		// 3. Overlapping second DestroySandbox completes deleting sb1 and removes sb1 from d.sandboxes.
		if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: reusedID}); err != nil {
			close(releaseCh)
			t.Fatalf("second DestroySandbox(sb1): %v", err)
		}

		// 4. Replacement CreateSandbox reuses the same sandbox_id -> sb2 (distinct remoteRef).
		sb2, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			SandboxID:    reusedID,
			MinIsolation: "I3",
		}, nil)
		if err != nil {
			close(releaseCh)
			t.Fatalf("replacement CreateSandbox(sb2): %v", err)
		}
		if sb2.RemoteRef == sb1.RemoteRef {
			close(releaseCh)
			t.Fatalf("expected distinct remote refs: sb1=%s sb2=%s", sb1.RemoteRef, sb2.RemoteRef)
		}

		// 5. Release first DestroySandbox(sb1); it MUST NOT forget replacement sb2!
		close(releaseCh)
		if err := <-firstDone; err != nil {
			t.Fatalf("first DestroySandbox(sb1) returned error: %v", err)
		}

		// 6. Verify replacement sb2 is still tracked and healthy.
		st, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: reusedID})
		if err != nil || st.State != sandboxdriver.StateRunning {
			t.Fatalf("replacement sb2 was forgotten by stale DestroySandbox! status=%+v err=%v", st, err)
		}
		if cp.ActiveCount() != 1 {
			t.Fatalf("expected replacement sb2 active on CP, got %d", cp.ActiveCount())
		}

		// 7. Verify replacement sb2 is cleanly deleted via DestroySandbox or Close.
		if cleanupViaClose {
			if err := drv.Close(); err != nil {
				t.Fatalf("Close() failed: %v", err)
			}
		} else {
			if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: reusedID}); err != nil {
				t.Fatalf("DestroySandbox(sb2): %v", err)
			}
		}
		if cp.ActiveCount() != 0 {
			t.Fatalf("replacement sb2 leaked on CP (active=%d)", cp.ActiveCount())
		}
	}

	t.Run("replacement_deleted_by_destroy", func(t *testing.T) { runScenario(t, false) })
	t.Run("replacement_deleted_by_close", func(t *testing.T) { runScenario(t, true) })
}

func TestStatusSandboxControlPlaneAttestationAndFailClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("container_status_refreshes_attestation_and_fails_closed_on_profile_downgrade", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())

		var clockMu sync.Mutex
		now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
		drv := newTestDriver(t, cp, func(c *Config) {
			c.Now = func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return now
			}
		})

		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		t2 := now.Add(30 * time.Second)
		clockMu.Lock()
		now = t2
		clockMu.Unlock()

		st, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID})
		if err != nil {
			t.Fatalf("StatusSandbox(running): %v", err)
		}
		if st.State != sandboxdriver.StateRunning || !st.ObservedAt.Equal(t2) {
			t.Fatalf("unexpected running status: %+v", st)
		}
		if st.Attestation == nil ||
			st.Attestation.Source != sandboxdriver.AttestationSourceControlPlane ||
			st.Attestation.Tier != "I3" ||
			st.Attestation.Runtime != "gvisor" ||
			st.Attestation.WorkloadRef != created.RemoteRef ||
			!st.Attestation.VerifiedAt.Equal(t2) {
			t.Fatalf("unexpected running attestation: %+v", st.Attestation)
		}

		// Terminal state with valid CP sandbox_type/profile still attaches attestation.
		cp.MutateSandbox(created.RemoteRef, func(sb *testfake.SandboxRecord) { sb.Status = "completed" })
		st, err = drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID})
		if err != nil || st.State != sandboxdriver.StateStopped || st.Attestation == nil || st.Attestation.Source != sandboxdriver.AttestationSourceControlPlane {
			t.Fatalf("expected StateStopped with valid attestation, got %+v err=%v", st, err)
		}

		// Downgrade security_profile while CP reports running -> MUST fail closed to StateUnknown!
		cp.MutateSandbox(created.RemoteRef, func(sb *testfake.SandboxRecord) {
			sb.Status = "running"
			sb.SecurityProfile = "trusted"
		})
		st, err = drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID})
		if err != nil {
			t.Fatalf("StatusSandbox(downgraded): unexpected RPC error: %v", err)
		}
		if st.State != sandboxdriver.StateUnknown {
			t.Fatalf("StatusSandbox MUST fail closed to StateUnknown on security_profile downgrade, got %q", st.State)
		}
		if st.Attestation != nil {
			t.Fatalf("expected nil attestation on failed attestation status, got %+v", st.Attestation)
		}
		if !strings.Contains(st.Detail, "security_profile") {
			t.Fatalf("expected failure detail mentioning security_profile, got %q", st.Detail)
		}
	})

	t.Run("vm_status_attaches_I4_attestation_and_fails_closed_on_type_downgrade", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		fixedNow := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
		drv := newTestDriver(t, cp, func(c *Config) {
			c.SandboxType = "vm"
			c.VMImage = "ubuntu-2204"
			c.Now = func() time.Time { return fixedNow }
		})

		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(vm): %v", err)
		}

		st, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID})
		if err != nil || st.State != sandboxdriver.StateRunning {
			t.Fatalf("VM StatusSandbox(running): resp=%+v err=%v", st, err)
		}
		if st.Attestation == nil ||
			st.Attestation.Source != sandboxdriver.AttestationSourceControlPlane ||
			st.Attestation.Tier != "I4" ||
			st.Attestation.Runtime != "kvm" ||
			st.Attestation.WorkloadRef != created.RemoteRef ||
			!st.Attestation.VerifiedAt.Equal(fixedNow) {
			t.Fatalf("unexpected VM status attestation: %+v", st.Attestation)
		}

		// CP downgrades sandbox_type from vm -> container while status=running -> MUST fail closed to StateUnknown!
		cp.MutateSandbox(created.RemoteRef, func(sb *testfake.SandboxRecord) {
			sb.SandboxType = "container"
			sb.SecurityProfile = "untrusted"
		})
		st, err = drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID})
		if err != nil {
			t.Fatalf("VM StatusSandbox(downgraded): unexpected RPC error: %v", err)
		}
		if st.State != sandboxdriver.StateUnknown || st.Attestation != nil {
			t.Fatalf("VM StatusSandbox MUST fail closed to StateUnknown on sandbox_type downgrade, got %+v", st)
		}

		// CP restores sandbox_type=vm but drops guest_service -> MUST still fail closed to StateUnknown!
		cp.MutateSandbox(created.RemoteRef, func(sb *testfake.SandboxRecord) {
			sb.SandboxType = "vm"
			sb.GuestService = ""
		})
		st, err = drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID})
		if err != nil {
			t.Fatalf("VM StatusSandbox(missing guest_service): unexpected RPC error: %v", err)
		}
		if st.State != sandboxdriver.StateUnknown || st.Attestation != nil {
			t.Fatalf("VM StatusSandbox MUST fail closed to StateUnknown on missing guest_service, got %+v", st)
		}
	})
}

func TestDestroy403OwnIdempotencyAndForeignErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("tracked_driver_created_sandbox_403_treated_as_destroyed_warns_and_idempotent", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		var stderr bytes.Buffer
		drv := newTestDriver(t, cp, func(c *Config) { c.Stderr = &stderr })

		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		cp.DeleteDirect(created.RemoteRef)
		cp.SetForbidMissingDelete(true)

		resp, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: created.SandboxID})
		if err != nil || !resp.Destroyed || resp.SandboxID != created.SandboxID {
			t.Fatalf("DestroySandbox on tracked own sandbox with 403: resp=%+v err=%v", resp, err)
		}
		assertOwnDestroy403Warning(t, stderr.String(), created.RemoteRef)

		if _, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID}); !errors.Is(err, sandboxdriver.ErrNotFound) {
			t.Fatalf("post-403-destroy StatusSandbox: want ErrNotFound, got %v", err)
		}

		attemptsAfterFirst := recordedDeleteCount(cp)
		resp, err = drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: created.SandboxID})
		if err != nil || !resp.Destroyed {
			t.Fatalf("second DestroySandbox: resp=%+v err=%v", resp, err)
		}
		if attemptsAfterSecond := recordedDeleteCount(cp); attemptsAfterSecond != attemptsAfterFirst {
			t.Fatalf("second DestroySandbox should not call CP again (before=%d after=%d)", attemptsAfterFirst, attemptsAfterSecond)
		}
	})

	t.Run("tracked_sandbox_401_stays_tracked_and_clean_destroy_succeeds", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		cp.SetFailNextDeletes(1, http.StatusUnauthorized)

		if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: created.SandboxID}); err == nil {
			t.Fatal("expected error on HTTP 401 delete")
		}
		st, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID})
		if err != nil || st.State != sandboxdriver.StateRunning {
			t.Fatalf("sandbox should remain tracked after 401 delete error: status=%+v err=%v", st, err)
		}

		if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: created.SandboxID}); err != nil {
			t.Fatalf("retry DestroySandbox: %v", err)
		}
	})

	t.Run("previously_owned_remote_ref_after_status_404_getting_403_warns_and_caches", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		var stderr bytes.Buffer
		drv := newTestDriver(t, cp, func(c *Config) { c.Stderr = &stderr })

		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			SandboxID:    "local-sb-alias",
			MinIsolation: "I3",
		}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		cp.DeleteDirect(created.RemoteRef)
		if _, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID}); !errors.Is(err, sandboxdriver.ErrNotFound) {
			t.Fatalf("StatusSandbox on missing sandbox: want ErrNotFound, got %v", err)
		}

		cp.SetForbidMissingDelete(true)

		resp, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: created.RemoteRef})
		if err != nil || !resp.Destroyed || resp.SandboxID != created.RemoteRef {
			t.Fatalf("DestroySandbox on previously-owned remoteRef with 403: resp=%+v err=%v", resp, err)
		}
		assertOwnDestroy403Warning(t, stderr.String(), created.RemoteRef)

		attemptsAfterFirst := recordedDeleteCount(cp)
		resp, err = drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: created.RemoteRef})
		if err != nil || !resp.Destroyed {
			t.Fatalf("repeat DestroySandbox on previously-owned remoteRef: resp=%+v err=%v", resp, err)
		}
		if attemptsAfterSecond := recordedDeleteCount(cp); attemptsAfterSecond != attemptsAfterFirst {
			t.Fatalf("repeat DestroySandbox should be cached as destroyed (before=%d after=%d)", attemptsAfterFirst, attemptsAfterSecond)
		}
	})

	t.Run("foreign_unowned_arp_id_403_surfaces_as_error_and_not_marked_destroyed", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		cp.SetForbidMissingDelete(true)
		var stderr bytes.Buffer
		drv := newTestDriver(t, cp, func(c *Config) { c.Stderr = &stderr })

		const foreignID = "arp:foreign-sandbox-999"

		if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: foreignID}); !scalesandbox.IsForbidden(err) {
			t.Fatalf("first DestroySandbox(foreign 403): want IsForbidden, got %v", err)
		}
		if stderr.Len() != 0 {
			t.Fatalf("foreign 403 must not emit own-destroy warning, got stderr=%q", stderr.String())
		}

		attemptsBeforeSecond := recordedDeleteCount(cp)
		if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: foreignID}); !scalesandbox.IsForbidden(err) {
			t.Fatalf("second DestroySandbox(foreign 403): want IsForbidden (not cached destroyed), got %v", err)
		}
		if attemptsAfterSecond := recordedDeleteCount(cp); attemptsAfterSecond != attemptsBeforeSecond+1 {
			t.Fatalf("expected second foreign destroy to call CP again (before=%d after=%d)", attemptsBeforeSecond, attemptsAfterSecond)
		}
	})

	t.Run("foreign_unowned_arp_id_404_remains_idempotent", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		resp, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: "arp:foreign-sandbox-404"})
		if err != nil || !resp.Destroyed {
			t.Fatalf("foreign 404 destroy: resp=%+v err=%v", resp, err)
		}
	})

	t.Run("close_receiving_403_on_driver_owned_sandbox_warns_and_succeeds", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		var stderr bytes.Buffer
		drv := newTestDriver(t, cp, func(c *Config) { c.Stderr = &stderr })

		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		cp.DeleteDirect(created.RemoteRef)
		cp.SetForbidMissingDelete(true)

		if err := drv.Close(); err != nil {
			t.Fatalf("Close() on driver-owned sandbox returning 403 MUST return nil, got %v", err)
		}
		assertOwnDestroy403Warning(t, stderr.String(), created.RemoteRef)
	})

	t.Run("close_clean_204_emits_no_warning", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		var stderr bytes.Buffer
		drv := newTestDriver(t, cp, func(c *Config) { c.Stderr = &stderr })

		if _, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil); err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		if err := drv.Close(); err != nil {
			t.Fatalf("Close(): %v", err)
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr on clean Close(): %q", stderr.String())
		}
	})

	t.Run("create_reap_defer_receiving_403_warns", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		empty := ""
		cp.OverrideProfile = &empty
		const expectedRemote = "arp:sandbox:ctr-fake-1"
		cp.SetForbidDelete(expectedRemote, true)

		var stderr bytes.Buffer
		drv := newTestDriver(t, cp, func(c *Config) { c.Stderr = &stderr })

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if !errors.Is(err, sandboxdriver.ErrInsufficientIsolation) {
			t.Fatalf("want ErrInsufficientIsolation, got %v", err)
		}
		assertOwnDestroy403Warning(t, stderr.String(), expectedRemote)
	})

	t.Run("create_reap_defer_clean_204_emits_no_warning", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		empty := ""
		cp.OverrideProfile = &empty

		var stderr bytes.Buffer
		drv := newTestDriver(t, cp, func(c *Config) { c.Stderr = &stderr })

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if !errors.Is(err, sandboxdriver.ErrInsufficientIsolation) {
			t.Fatalf("want ErrInsufficientIsolation, got %v", err)
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr on clean defer reap: %q", stderr.String())
		}
	})

	t.Run("non_destroy_403_never_swallowed", func(t *testing.T) {
		t.Run("create_post_403", func(t *testing.T) {
			dp := testfake.NewFakeSandboxd(t)
			cp := testfake.NewFakeCP(t, dp.URL())
			cp.ForbidCreate = true
			drv := newTestDriver(t, cp, nil)

			_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
			if !scalesandbox.IsForbidden(err) {
				t.Fatalf("CreateSandbox POST 403: want IsForbidden, got %v", err)
			}
		})

		t.Run("wait_ready_get_403", func(t *testing.T) {
			dp := testfake.NewFakeSandboxd(t)
			cp := testfake.NewFakeCP(t, dp.URL())
			cp.SetForbidGet("arp:sandbox:ctr-fake-1", true)
			drv := newTestDriver(t, cp, nil)

			_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
			if !scalesandbox.IsForbidden(err) {
				t.Fatalf("WaitReady GET 403: want IsForbidden, got %v", err)
			}
			if cp.ActiveCount() != 0 || cp.DeletedCount() != 1 {
				t.Fatalf("sandbox MUST be reaped on WaitReady 403 (active=%d deleted=%d)", cp.ActiveCount(), cp.DeletedCount())
			}
		})

		t.Run("status_get_403_returns_unknown_and_keeps_tracked", func(t *testing.T) {
			dp := testfake.NewFakeSandboxd(t)
			cp := testfake.NewFakeCP(t, dp.URL())
			drv := newTestDriver(t, cp, nil)

			created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
			if err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}

			cp.SetForbidGet(created.RemoteRef, true)
			st, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID})
			if err != nil {
				t.Fatalf("StatusSandbox GET 403 should return StateUnknown (not ErrNotFound): err=%v", err)
			}
			if st.State != sandboxdriver.StateUnknown || !strings.Contains(st.Detail, "403") || st.Attestation != nil {
				t.Fatalf("StatusSandbox GET 403: want StateUnknown with 403 detail and nil attestation, got %+v", st)
			}

			// Clearing 403 confirms the sandbox was NOT forgotten.
			cp.SetForbidGet(created.RemoteRef, false)
			st, err = drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: created.SandboxID})
			if err != nil || st.State != sandboxdriver.StateRunning {
				t.Fatalf("sandbox should remain tracked after transient status 403: status=%+v err=%v", st, err)
			}
		})
	})
}

func TestDestroySandbox403ConcurrentWithReplacementCreate(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	cp.SetForbidMissingDelete(true)

	var stderr bytes.Buffer
	drv := newTestDriver(t, cp, func(c *Config) { c.Stderr = &stderr })

	const reusedID = "sb-reused-403-cas"

	// 1. Create initial sandbox sb1.
	sb1, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		SandboxID:    reusedID,
		MinIsolation: "I3",
	}, nil)
	if err != nil {
		t.Fatalf("create sb1: %v", err)
	}

	// Externally remove sb1 so DELETE returns FGAC 403 (own-403 warning fires!).
	cp.DeleteDirect(sb1.RemoteRef)

	var blocked atomic.Bool
	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	cp.SetHandler(func(_ http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.Method == http.MethodDelete && r.URL.Path == "/v0beta1/sandbox/"+sb1.RemoteRef && blocked.CompareAndSwap(false, true) {
			close(startedCh)
			<-releaseCh
		}
		return false
	})

	// 2. Start first DestroySandbox (blocks inside CP DELETE for sb1).
	firstDone := make(chan error, 1)
	go func() {
		_, derr := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: reusedID})
		firstDone <- derr
	}()
	<-startedCh

	// 3. Second DestroySandbox hits CP (403 on own sb1), warns, and untracks sb1.
	if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: reusedID}); err != nil {
		close(releaseCh)
		t.Fatalf("second DestroySandbox(sb1): %v", err)
	}

	// 4. Replacement CreateSandbox reuses reusedID -> sb2 (distinct remoteRef).
	sb2, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		SandboxID:    reusedID,
		MinIsolation: "I3",
	}, nil)
	if err != nil {
		close(releaseCh)
		t.Fatalf("replacement CreateSandbox(sb2): %v", err)
	}
	if sb2.RemoteRef == sb1.RemoteRef {
		close(releaseCh)
		t.Fatalf("expected distinct remote refs: sb1=%s sb2=%s", sb1.RemoteRef, sb2.RemoteRef)
	}

	// 5. Release first DestroySandbox(sb1): CP returns 403; SDK treats it as
	//    AlreadyDestroyed, and driver CAS pointer-identity preserves replacement sb2!
	close(releaseCh)
	if err := <-firstDone; err != nil {
		t.Fatalf("first DestroySandbox(sb1) with 403 returned error: %v", err)
	}
	assertOwnDestroy403Warning(t, stderr.String(), sb1.RemoteRef)

	// 6. Verify replacement sb2 is still tracked and healthy with its own attestation.
	st, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: reusedID})
	if err != nil || st.State != sandboxdriver.StateRunning || st.Attestation == nil || st.Attestation.WorkloadRef != sb2.RemoteRef {
		t.Fatalf("replacement sb2 was corrupted by concurrent 403 DestroySandbox! status=%+v err=%v", st, err)
	}
	if cp.ActiveCount() != 1 {
		t.Fatalf("expected replacement sb2 active on CP, got %d", cp.ActiveCount())
	}

	// 7. Clean teardown of sb2.
	if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: reusedID}); err != nil {
		t.Fatalf("DestroySandbox(sb2): %v", err)
	}
	if cp.ActiveCount() != 0 {
		t.Fatalf("replacement sb2 leaked on CP (active=%d)", cp.ActiveCount())
	}
}

func TestPythonWalkScriptDirectEmptyDirAndNoFollow(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}

	workDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("outside-secret-never-read"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}

	emptyDir := filepath.Join(workDir, "emptydir")
	if err := os.Mkdir(emptyDir, 0o750); err != nil {
		t.Fatalf("mkdir emptydir: %v", err)
	}
	if err := os.Chmod(emptyDir, 0o750); err != nil {
		t.Fatalf("chmod emptydir: %v", err)
	}

	subDir := filepath.Join(workDir, "sub")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "hello.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatalf("write sub/hello.txt: %v", err)
	}

	// Prepare .git internals.
	gitHooks := filepath.Join(workDir, ".git", "hooks")
	if err := os.MkdirAll(gitHooks, 0o755); err != nil {
		t.Fatalf("mkdir .git/hooks: %v", err)
	}
	headBytes := []byte("ref: refs/heads/main\n")
	cfgBytes := []byte("[core]\n\trepositoryformatversion = 0\n")
	hookBytes := []byte("#!/bin/sh\necho hook\n")
	if err := os.WriteFile(filepath.Join(workDir, ".git", "HEAD"), headBytes, 0o644); err != nil {
		t.Fatalf("write .git/HEAD: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, ".git", "config"), cfgBytes, 0o644); err != nil {
		t.Fatalf("write .git/config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitHooks, "pre-commit"), hookBytes, 0o755); err != nil {
		t.Fatalf("write .git/hooks/pre-commit: %v", err)
	}

	// Escaping symlinks: ancestor dir symlink and leaf file symlink.
	if err := os.Symlink(outsideDir, filepath.Join(workDir, "escape_dir")); err != nil {
		t.Fatalf("symlink escape_dir: %v", err)
	}
	if err := os.Symlink(outsideSecret, filepath.Join(workDir, "escape_file")); err != nil {
		t.Fatalf("symlink escape_file: %v", err)
	}

	runWalk := func(t *testing.T, incGit bool, reqPaths []string) walkManifest {
		t.Helper()
		outPath := filepath.Join(t.TempDir(), "manifest.json")
		inc := "0"
		if incGit {
			inc = "1"
		}
		if reqPaths == nil {
			reqPaths = []string{}
		}
		pathsJSON, err := json.Marshal(reqPaths)
		if err != nil {
			t.Fatalf("marshal paths: %v", err)
		}
		cmd := exec.Command("python3", "-c", pythonWalkScript,
			workDir, outPath, inc, "0", string(pathsJSON), "[]",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("python3 walk failed: %v\n%s", err, string(out))
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read manifest: %v", err)
		}
		var m walkManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal manifest: %v (raw=%s)", err, string(raw))
		}
		return m
	}

	// 1. Direct empty directory request emits the directory itself with exact mode 0o750,
	//    and overlapping requests produce zero duplicate entries.
	t.Run("direct_empty_dir_preserves_mode_and_deduplicates", func(t *testing.T) {
		m := runWalk(t, false, []string{"emptydir"})
		if m.Error != "" || len(m.Entries) != 1 {
			t.Fatalf("emptydir walk = %+v, want exactly 1 entry without error", m)
		}
		e := m.Entries[0]
		if e.Path != "emptydir" || e.Kind != "dir" || e.Mode != 0o750 {
			t.Fatalf("emptydir entry = %+v, want path=emptydir kind=dir mode=0750", e)
		}

		// Overlapping ["." , "emptydir"] and ["emptydir", "emptydir"] MUST NOT duplicate emptydir.
		for _, paths := range [][]string{{".", "emptydir"}, {"emptydir", "emptydir"}} {
			om := runWalk(t, false, paths)
			if om.Error != "" {
				t.Fatalf("walk(%v) error: %+v", paths, om)
			}
			count := 0
			for _, ent := range om.Entries {
				if ent.Path == "emptydir" {
					count++
					if ent.Kind != "dir" || ent.Mode != 0o750 {
						t.Fatalf("walk(%v) emptydir entry = %+v", paths, ent)
					}
				}
			}
			if count != 1 {
				t.Fatalf("walk(%v) emitted emptydir %d times, want 1", paths, count)
			}
		}

		// Direct non-empty dir emits both dir and child; direct file emits only file.
		sm := runWalk(t, false, []string{"sub"})
		if sm.Error != "" || len(sm.Entries) != 2 || sm.Entries[0].Path != "sub" || sm.Entries[0].Kind != "dir" || sm.Entries[1].Path != "sub/hello.txt" {
			t.Fatalf("walk([sub]) = %+v, want [sub(dir), sub/hello.txt(file)]", sm)
		}
		fm := runWalk(t, false, []string{"sub/hello.txt"})
		if fm.Error != "" || len(fm.Entries) != 1 || fm.Entries[0].Path != "sub/hello.txt" || fm.Entries[0].Kind != "file" {
			t.Fatalf("walk([sub/hello.txt]) = %+v, want single file entry", fm)
		}
	})

	// 2. Full walk with include_git_internals=true emits .git internals with SHA-256 digests
	//    and never follows escaping symlinks.
	t.Run("full_walk_with_git_internals_and_symlinks_unfollowed", func(t *testing.T) {
		m := runWalk(t, true, nil)
		if m.Error != "" {
			t.Fatalf("full walk error: %+v", m)
		}
		byPath := make(map[string]sandboxdriver.DownloadEntry, len(m.Entries))
		for _, e := range m.Entries {
			byPath[e.Path] = e
		}
		if dg, ok := byPath[".git"]; !ok || dg.Kind != "dir" {
			t.Fatalf("missing .git dir entry: %+v", dg)
		}
		for p, wantBytes := range map[string][]byte{
			".git/HEAD":             headBytes,
			".git/config":           cfgBytes,
			".git/hooks/pre-commit": hookBytes,
		} {
			e, ok := byPath[p]
			if !ok || e.Kind != "file" {
				t.Fatalf("missing %s file entry: %+v", p, e)
			}
			gotRaw, err := base64.StdEncoding.DecodeString(e.DataB64)
			if err != nil || !bytes.Equal(gotRaw, wantBytes) {
				t.Fatalf("%s content mismatch: got=%q err=%v", p, string(gotRaw), err)
			}
			sum := sha256.Sum256(wantBytes)
			if e.SHA256 != hex.EncodeToString(sum[:]) {
				t.Fatalf("%s sha256 = %q, want %q", p, e.SHA256, hex.EncodeToString(sum[:]))
			}
		}
		// Leaf escaping symlinks are recorded as symlinks without reading outside data.
		if ef, ok := byPath["escape_file"]; !ok || ef.Kind != "symlink" || ef.SymlinkTarget != outsideSecret || ef.DataB64 != "" {
			t.Fatalf("escape_file MUST be unfollowed symlink entry, got %+v", ef)
		}
		if ed, ok := byPath["escape_dir"]; !ok || ed.Kind != "symlink" || ed.SymlinkTarget != outsideDir {
			t.Fatalf("escape_dir MUST be unfollowed symlink entry, got %+v", ed)
		}
		if _, escaped := byPath["escape_dir/secret.txt"]; escaped {
			t.Fatal("walk MUST NOT traverse through escape_dir symlink outside work_dir")
		}
	})

	// 3. Explicit path through symlink ancestor fails closed with path_violation,
	//    and explicit leaf symlink emits symlink metadata without following.
	t.Run("symlink_ancestor_fails_closed_with_path_violation", func(t *testing.T) {
		m := runWalk(t, false, []string{"escape_dir/secret.txt"})
		if m.ErrorCode != "path_violation" {
			t.Fatalf("symlink ancestor: error_code=%q err=%q, want path_violation", m.ErrorCode, m.Error)
		}
		leaf := runWalk(t, false, []string{"escape_file"})
		if leaf.Error != "" || len(leaf.Entries) != 1 || leaf.Entries[0].Kind != "symlink" || leaf.Entries[0].DataB64 != "" {
			t.Fatalf("direct leaf symlink: want unfollowed symlink entry, got %+v", leaf)
		}
	})
}

type pipeWriteObserver struct {
	w       io.Writer
	entered chan struct{}
	once    sync.Once
}

func (p *pipeWriteObserver) Write(b []byte) (int, error) {
	p.once.Do(func() { close(p.entered) })
	return p.w.Write(b)
}

func TestServerBlockedStdoutStillCallsHandlerClose(t *testing.T) {
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	// Create an active sandbox that Handler.Close() must reap on shutdown.
	if _, err := drv.CreateSandbox(context.Background(), sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil); err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if cp.ActiveCount() != 1 {
		t.Fatalf("expected 1 active sandbox, got %d", cp.ActiveCount())
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	t.Cleanup(func() {
		// Unblock any orphaned WriteResponse goroutine cleanly when the test ends.
		_ = outR.Close()
		_ = outW.Close()
		_ = inW.Close()
	})

	obs := &pipeWriteObserver{
		w:       outW,
		entered: make(chan struct{}),
	}
	srv := sandboxdriver.NewServer(
		drv,
		sandboxdriver.WithMaxMessageBytes(4096),
		sandboxdriver.WithShutdownDrainGrace(50*time.Millisecond),
	)

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), inR, obs)
	}()

	// Send a keepalive whose response will block forever on the un-drained outW pipe.
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"stream.keepalive","params":{"seq":1}}`+"\n"); err != nil {
		t.Fatalf("write keepalive: %v", err)
	}
	select {
	case <-obs.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for response goroutine to enter blocked stdout Write")
	}

	// Close stdin (EOF): Serve MUST NOT deadlock on blocked stdout and MUST invoke Handler.Close().
	_ = inW.Close()
	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("Server.Serve returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Serve deadlocked waiting on blocked stdout instead of bounding drain and calling Handler.Close()")
	}

	if cp.ActiveCount() != 0 || cp.DeletedCount() != 1 {
		t.Fatalf("Handler.Close() failed to reap active sandbox under blocked stdout (active=%d deleted=%d)", cp.ActiveCount(), cp.DeletedCount())
	}
}

func TestServerShutdownWaitsForPendingCreateCleanupWithBlockedStdout(t *testing.T) {
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	// 1. Create an already-active sandbox (sb1) that Handler.Close() must delete.
	sb1, err := drv.CreateSandbox(context.Background(), sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox(sb1): %v", err)
	}
	if cp.ActiveCount() != 1 {
		t.Fatalf("expected 1 active sandbox, got %d", cp.ActiveCount())
	}

	// 2. Make the second sandbox (sb2) stay pending in WaitReady until EOF cancels
	//    serveCtx, and make its deferred DeleteSandbox reap take 150ms (5x drainGrace).
	const (
		testDrainGrace  = 30 * time.Millisecond
		pendingReapTime = 150 * time.Millisecond
		expectedSB2Ref  = "arp:sandbox:ctr-fake-2"
	)
	cp.PollsBeforeRunning = 1000

	waitPollingCh := make(chan struct{})
	var pollingOnce sync.Once
	var reapFinished atomic.Bool

	cp.SetHandler(func(_ http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.Method == http.MethodGet && r.URL.Path == "/v0beta1/sandbox/"+expectedSB2Ref {
			pollingOnce.Do(func() { close(waitPollingCh) })
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/v0beta1/sandbox/"+expectedSB2Ref {
			time.Sleep(pendingReapTime)
			reapFinished.Store(true)
		}
		return false
	})

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	t.Cleanup(func() {
		_ = outR.Close()
		_ = outW.Close()
		_ = inW.Close()
	})

	obs := &pipeWriteObserver{
		w:       outW,
		entered: make(chan struct{}),
	}
	srv := sandboxdriver.NewServer(
		drv,
		sandboxdriver.WithMaxMessageBytes(4096),
		sandboxdriver.WithShutdownDrainGrace(testDrainGrace),
	)

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), inR, obs)
	}()

	// 3. Wedge stdout on a keepalive response (held under writeWG only).
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"stream.keepalive","params":{"seq":1}}`+"\n"); err != nil {
		t.Fatalf("write keepalive: %v", err)
	}
	select {
	case <-obs.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for keepalive response to block on stdout")
	}

	// 4. Start an in-flight sandbox.create (sb2) and wait until it is created and polling.
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"sandbox.create","params":{"min_isolation":"I3"}}`+"\n"); err != nil {
		t.Fatalf("write sandbox.create: %v", err)
	}
	select {
	case <-waitPollingCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pending sandbox.create to reach WaitReady polling")
	}
	if cp.ActiveCount() != 2 {
		t.Fatalf("expected 2 active sandboxes (sb1=%s + pending sb2=%s), got %d", sb1.RemoteRef, expectedSB2Ref, cp.ActiveCount())
	}

	// 5. Close stdin (EOF): Serve MUST wait unconditionally for sb2's 150ms deferred
	//    reap (handlerWG), bound the wedged stdout wait to 30ms (writeWG), and run
	//    Handler.Close() to reap sb1 before returning!
	shutdownStart := time.Now()
	_ = inW.Close()
	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("Server.Serve returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Server.Serve deadlocked during shutdown with pending create + blocked stdout")
	}
	elapsed := time.Since(shutdownStart)

	if !reapFinished.Load() {
		t.Fatalf("Server.Serve returned after %v BEFORE pending CreateSandbox deferred DeleteSandbox completed", elapsed)
	}
	if elapsed < pendingReapTime {
		t.Fatalf("Server.Serve returned in %v (< %v pending reap duration)", elapsed, pendingReapTime)
	}
	if cp.ActiveCount() != 0 || cp.DeletedCount() != 2 {
		t.Fatalf("expected both sb1 and pending sb2 reaped before Serve returned (active=%d deleted=%d)", cp.ActiveCount(), cp.DeletedCount())
	}
}

func TestDefaultWorkDirForContainerAndVM(t *testing.T) {
	ctx := context.Background()

	assertHostDir := func(t *testing.T, dp *testfake.FakeSandboxd, sandboxPath string) {
		t.Helper()
		info, err := os.Stat(dp.HostPath(sandboxPath))
		if err != nil {
			t.Fatalf("expected directory %q to be created on sandboxd: %v", sandboxPath, err)
		}
		if !info.IsDir() {
			t.Fatalf("expected %q to be a directory", sandboxPath)
		}
	}

	t.Run("container_defaults_to_workspace", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		resp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(container): %v", err)
		}
		if resp.WorkDir != "/workspace" {
			t.Fatalf("container WorkDir = %q, want %q", resp.WorkDir, "/workspace")
		}
		assertHostDir(t, dp, "/workspace")
	})

	t.Run("vm_mode_defaults_to_home_sandbox_workspace", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, func(c *Config) {
			c.SandboxType = "vm"
			c.VMImage = "ubuntu-2204"
		})

		resp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(vm): %v", err)
		}
		if resp.WorkDir != "/home/sandbox/workspace" {
			t.Fatalf("vm WorkDir = %q, want %q", resp.WorkDir, "/home/sandbox/workspace")
		}
		assertHostDir(t, dp, "/home/sandbox/workspace")
	})

	t.Run("auto_mode_picks_runtime_appropriate_default_workdir", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, func(c *Config) {
			c.SandboxType = "auto"
			c.VMImage = "ubuntu-2204"
		})

		ctrResp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(auto I3): %v", err)
		}
		if ctrResp.WorkDir != "/workspace" {
			t.Fatalf("auto I3 WorkDir = %q, want %q", ctrResp.WorkDir, "/workspace")
		}
		assertHostDir(t, dp, "/workspace")

		vmResp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(auto I4): %v", err)
		}
		if vmResp.WorkDir != "/home/sandbox/workspace" {
			t.Fatalf("auto I4 WorkDir = %q, want %q", vmResp.WorkDir, "/home/sandbox/workspace")
		}
		assertHostDir(t, dp, "/home/sandbox/workspace")
	})

	t.Run("explicit_config_and_request_workdir_override_defaults", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, func(c *Config) {
			c.SandboxType = "auto"
			c.VMImage = "ubuntu-2204"
			c.WorkDir = "/tmp/custom-cfg-wd/"
		})

		// Config.WorkDir overrides both container and VM defaults.
		ctrResp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(container cfg override): %v", err)
		}
		if ctrResp.WorkDir != "/tmp/custom-cfg-wd" {
			t.Fatalf("container cfg override WorkDir = %q, want %q", ctrResp.WorkDir, "/tmp/custom-cfg-wd")
		}
		assertHostDir(t, dp, "/tmp/custom-cfg-wd")

		vmResp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(vm cfg override): %v", err)
		}
		if vmResp.WorkDir != "/tmp/custom-cfg-wd" {
			t.Fatalf("vm cfg override WorkDir = %q, want %q", vmResp.WorkDir, "/tmp/custom-cfg-wd")
		}

		// CreateSandboxReq.WorkDir overrides Config.WorkDir on both runtimes.
		ctrReqResp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3", WorkDir: "/tmp/custom-req-ctr/"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(container req override): %v", err)
		}
		if ctrReqResp.WorkDir != "/tmp/custom-req-ctr" {
			t.Fatalf("container req override WorkDir = %q, want %q", ctrReqResp.WorkDir, "/tmp/custom-req-ctr")
		}
		assertHostDir(t, dp, "/tmp/custom-req-ctr")

		vmReqResp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4", WorkDir: "/tmp/custom-req-vm/"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(vm req override): %v", err)
		}
		if vmReqResp.WorkDir != "/tmp/custom-req-vm" {
			t.Fatalf("vm req override WorkDir = %q, want %q", vmReqResp.WorkDir, "/tmp/custom-req-vm")
		}
		assertHostDir(t, dp, "/tmp/custom-req-vm")
	})

	t.Run("invalid_explicit_config_workdir_fails_fast", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		_, err := NewARPDriver(Config{
			ClientConfig: scalesandbox.ClientConfig{
				BaseURL: cp.SandboxBaseURL(),
				Auth:    scalesandbox.Bearer(testDriverToken),
			},
			Team:     "test-team",
			Customer: "test-customer",
			WorkDir:  "/workspace/../etc",
			Stderr:   io.Discard,
		})
		if !errors.Is(err, sandboxdriver.ErrPathViolation) {
			t.Fatalf("NewARPDriver(invalid WorkDir): want ErrPathViolation, got %v", err)
		}
	})
}

func TestNewARPDriverRequiresTeamAndCustomer(t *testing.T) {
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	baseClientCfg := scalesandbox.ClientConfig{
		BaseURL: cp.SandboxBaseURL(),
		Auth:    scalesandbox.Bearer(testDriverToken),
	}

	for _, tc := range []struct {
		name     string
		team     string
		customer string
		wantEnv  string
	}{
		{name: "missing_team", team: "", customer: "test-customer", wantEnv: "SANDBOX_TEAM"},
		{name: "whitespace_team", team: "   \t ", customer: "test-customer", wantEnv: "SANDBOX_TEAM"},
		{name: "missing_customer", team: "test-team", customer: "", wantEnv: "SANDBOX_CUSTOMER"},
		{name: "whitespace_customer", team: "test-team", customer: " \n\t ", wantEnv: "SANDBOX_CUSTOMER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewARPDriver(Config{
				ClientConfig: baseClientCfg,
				Team:         tc.team,
				Customer:     tc.customer,
				Stderr:       io.Discard,
			})
			if err == nil {
				t.Fatalf("NewARPDriver(%s): expected error naming %s, got nil", tc.name, tc.wantEnv)
			}
			if !strings.Contains(err.Error(), tc.wantEnv) {
				t.Fatalf("NewARPDriver(%s): error %q does not name %s", tc.name, err.Error(), tc.wantEnv)
			}
		})
	}

	t.Run("default_product_is_yoke", func(t *testing.T) {
		for _, rawProd := range []string{"", "  \t "} {
			drv, err := NewARPDriver(Config{
				ClientConfig: baseClientCfg,
				Team:         "  test-team  ",
				Customer:     "  test-customer  ",
				Product:      rawProd,
				Stderr:       io.Discard,
			})
			if err != nil {
				t.Fatalf("NewARPDriver(product=%q): unexpected error: %v", rawProd, err)
			}
			t.Cleanup(func() { _ = drv.Close() })
			if drv.cfg.Team != "test-team" || drv.cfg.Customer != "test-customer" || drv.cfg.Product != "yoke" {
				t.Fatalf("attribution = (%q, %q, %q), want (%q, %q, %q)",
					drv.cfg.Team, drv.cfg.Customer, drv.cfg.Product,
					"test-team", "test-customer", "yoke")
			}
		}
	})
}

func TestARPDriver_FSManifestAndPythonWalkManifestMode(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}

	// 1. Handshake advertises Capabilities.Manifest == true.
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)
	hs, err := drv.Handshake(context.Background(), sandboxdriver.HandshakeReq{
		ProtocolVersion: sandboxdriver.ProtocolVersion,
		ClientName:      "yoke-test",
	})
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if !hs.Capabilities.Manifest {
		t.Fatalf("expected ARPDriver Handshake Capabilities.Manifest=true, got %+v", hs.Capabilities)
	}

	// 2. Direct pythonWalkScript in manifest_only=1 mode: emits sha256 + metadata with ZERO data_b64,
	//    honors max_entries truncation, supports @stdin req_paths, and fails closed on symlink escape.
	workDir := t.TempDir()
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	bodyA := []byte("alpha file content\n")
	bodyB := []byte("beta file content\n")
	if err := os.WriteFile(filepath.Join(workDir, "src", "a.txt"), bodyA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "src", "b.txt"), bodyB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	headBytes := []byte("ref: refs/heads/main\n")
	if err := os.WriteFile(filepath.Join(workDir, ".git", "HEAD"), headBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	runManifestWalk := func(t *testing.T, incGit bool, reqPaths []string, maxEntries int, viaStdin bool) (walkMetadataManifest, []byte) {
		t.Helper()
		outPath := filepath.Join(t.TempDir(), "manifest.json")
		inc := "0"
		if incGit {
			inc = "1"
		}
		if reqPaths == nil {
			reqPaths = []string{}
		}
		pathsJSON, err := json.Marshal(reqPaths)
		if err != nil {
			t.Fatal(err)
		}
		pathsArg := string(pathsJSON)
		if viaStdin {
			pathsArg = "@stdin"
		}
		cmd := exec.Command("python3", "-c", pythonWalkScript,
			workDir, outPath, inc, "0", pathsArg, "[]", "1", fmt.Sprintf("%d", maxEntries),
		)
		if viaStdin {
			cmd.Stdin = bytes.NewReader(pathsJSON)
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("python3 manifest walk failed: %v\n%s", err, string(out))
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		var m walkMetadataManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal manifest: %v (raw=%s)", err, string(raw))
		}
		return m, raw
	}

	m, raw := runManifestWalk(t, true, nil, 0, false)
	if m.Error != "" || m.Truncated {
		t.Fatalf("manifest walk error=%q truncated=%v", m.Error, m.Truncated)
	}
	if bytes.Contains(raw, []byte("data_b64")) {
		t.Fatalf("manifest_only=1 JSON must NOT include data_b64, got:\n%s", string(raw))
	}
	sumA := sha256.Sum256(bodyA)
	wantHashA := hex.EncodeToString(sumA[:])
	foundA := false
	foundGitHead := false
	for _, ent := range m.Entries {
		if ent.Path == "src/a.txt" {
			foundA = true
			if ent.Kind != "file" || ent.SHA256 != wantHashA || ent.Size != int64(len(bodyA)) {
				t.Fatalf("src/a.txt entry = %+v, want sha256=%s size=%d", ent, wantHashA, len(bodyA))
			}
		}
		if ent.Path == ".git/HEAD" {
			foundGitHead = true
			sumH := sha256.Sum256(headBytes)
			if ent.SHA256 != hex.EncodeToString(sumH[:]) {
				t.Fatalf(".git/HEAD sha256 = %q, want %x", ent.SHA256, sumH)
			}
		}
	}
	if !foundA || !foundGitHead {
		t.Fatalf("missing expected entries: foundA=%v foundGitHead=%v entries=%+v", foundA, foundGitHead, m.Entries)
	}

	// @stdin req_paths selective walk returns ONLY requested path.
	ms, _ := runManifestWalk(t, false, []string{"src/b.txt"}, 0, true)
	if ms.Error != "" || len(ms.Entries) != 1 || ms.Entries[0].Path != "src/b.txt" {
		t.Fatalf("@stdin manifest walk = %+v, want single entry [src/b.txt]", ms)
	}

	// max_entries truncation sets Truncated=true and stops cleanly.
	mt, _ := runManifestWalk(t, false, nil, 1, false)
	if !mt.Truncated || len(mt.Entries) != 1 {
		t.Fatalf("max_entries=1 manifest walk: truncated=%v len=%d, want true and 1", mt.Truncated, len(mt.Entries))
	}
}

func TestARPDriver_SandboxStatusReattachesByRemoteRefAfterRestart(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())

	// Driver #1 creates a sandbox.
	drv1 := newTestDriver(t, cp, nil)
	cr, err := drv1.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, newRecordNotifier())
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if cr.SandboxID == "" || cr.RemoteRef == "" {
		t.Fatalf("expected non-empty SandboxID and RemoteRef, got %+v", cr)
	}

	// Simulate fresh Driver #2 starting after a hard daemon crash (empty in-memory map,
	// while the remote sandbox is still alive on the control plane).
	drv2 := newTestDriver(t, cp, nil)
	// Without RemoteRef, unknown SandboxID still returns ErrNotFound.
	if _, err := drv2.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{SandboxID: cr.SandboxID}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		t.Fatalf("SandboxStatus without RemoteRef = %v, want ErrNotFound", err)
	}
	// With RemoteRef, Driver #2 queries CP, attests, connects DataPlane, and tracks cr.SandboxID!
	st, err := drv2.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
		SandboxID: cr.SandboxID,
		RemoteRef: cr.RemoteRef,
	})
	if err != nil {
		t.Fatalf("SandboxStatus with RemoteRef: %v", err)
	}
	if st.State != sandboxdriver.StateRunning || st.Attestation == nil {
		t.Fatalf("reattached status = %+v, want StateRunning with attestation", st)
	}
	// Subsequent DestroySandbox on Driver #2 tears down the remote sandbox cleanly via tracked remoteRef.
	if _, err := drv2.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: cr.SandboxID}); err != nil {
		t.Fatalf("DestroySandbox after reattach: %v", err)
	}
	if recordedDeleteCount(cp) < 1 {
		t.Fatalf("expected DestroySandbox after reattach to delete remoteRef on CP")
	}
}

// TestARPDriver_R7_ReattachVerifiesOwnershipLabelsAndPersistedWorkDir pins R7:
//  1. Missing/mismatched yoke-driver or yoke-sandbox-id ownership labels -> StateUnknown, NOT registered!
//  2. Missing/corrupt yoke-workdir label -> StateUnknown, NOT registered!
//  3. Valid labels with custom workDir surviving a cfg.WorkDir change across restart -> reattaches
//     with the ORIGINAL persisted workDir, NOT the new cfg.WorkDir!
//
// Set YOKE_TEST_R7_MUTANT=1 to skip ownership label check (ownership subtest MUST FAIL!).
func TestARPDriver_R7_ReattachVerifiesOwnershipLabelsAndPersistedWorkDir(t *testing.T) {
	ctx := context.Background()
	mutant := os.Getenv("YOKE_TEST_R7_MUTANT") == "1"

	t.Run("ownership_label_mismatch_refused", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv1 := newTestDriver(t, cp, nil)
		cr, err := drv1.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, newRecordNotifier())
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		// Case A: wrong SandboxID against valid remoteRef (mismatched yoke-sandbox-id).
		drv2 := newTestDriver(t, cp, nil)
		drv2.testMutantSkipReattachLabels = mutant
		st, err := drv2.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
			SandboxID: "arp-sb-wrong-owner-id",
			RemoteRef: cr.RemoteRef,
		})
		if err != nil {
			t.Fatalf("SandboxStatus(wrong sbID) unexpected rpc err: %v", err)
		}
		if st.State != sandboxdriver.StateUnknown {
			t.Fatalf("R7 FAILURE: mismatched yoke-sandbox-id attached with state=%q (want StateUnknown, mutant=%v)", st.State, mutant)
		}
		if _, lerr := drv2.lookupSandbox("arp-sb-wrong-owner-id"); !errors.Is(lerr, sandboxdriver.ErrNotFound) {
			t.Fatalf("R7 FAILURE: mismatched sandbox was registered in d.sandboxes! lookup err=%v", lerr)
		}

		// Case B: missing/tampered yoke-driver label.
		cp.MutateSandbox(cr.RemoteRef, func(rec *testfake.SandboxRecord) {
			delete(rec.Labels, "yoke-driver")
		})
		drv3 := newTestDriver(t, cp, nil)
		drv3.testMutantSkipReattachLabels = mutant
		st3, err := drv3.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
			SandboxID: cr.SandboxID,
			RemoteRef: cr.RemoteRef,
		})
		if err != nil {
			t.Fatalf("SandboxStatus(missing yoke-driver) unexpected rpc err: %v", err)
		}
		if st3.State != sandboxdriver.StateUnknown {
			t.Fatalf("R7 FAILURE: missing yoke-driver label attached with state=%q (want StateUnknown, mutant=%v)", st3.State, mutant)
		}
		if _, lerr := drv3.lookupSandbox(cr.SandboxID); !errors.Is(lerr, sandboxdriver.ErrNotFound) {
			t.Fatalf("R7 FAILURE: foreign sandbox without yoke-driver was registered! lookup err=%v", lerr)
		}
	})

	t.Run("missing_or_corrupt_workdir_label_refused", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv1 := newTestDriver(t, cp, nil)
		cr, err := drv1.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, newRecordNotifier())
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		for _, badVal := range []string{"", "not-base64", "w!!!0"} {
			cp.MutateSandbox(cr.RemoteRef, func(rec *testfake.SandboxRecord) {
				if badVal == "" {
					delete(rec.Labels, "yoke-workdir")
				} else {
					rec.Labels["yoke-workdir"] = badVal
				}
			})
			drv2 := newTestDriver(t, cp, nil)
			st, err := drv2.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
				SandboxID: cr.SandboxID,
				RemoteRef: cr.RemoteRef,
			})
			if err != nil {
				t.Fatalf("SandboxStatus(bad workdir %q): %v", badVal, err)
			}
			if st.State != sandboxdriver.StateUnknown {
				t.Fatalf("R7: bad yoke-workdir %q returned state=%q, want StateUnknown", badVal, st.State)
			}
			if _, lerr := drv2.lookupSandbox(cr.SandboxID); !errors.Is(lerr, sandboxdriver.ErrNotFound) {
				t.Fatalf("R7: sandbox with bad yoke-workdir %q must NOT be registered", badVal)
			}
		}
	})

	t.Run("persisted_workdir_survives_changed_cfg_workdir", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv1 := newTestDriver(t, cp, func(cfg *Config) {
			cfg.WorkDir = "/app/original-ws"
		})
		cr, err := drv1.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, newRecordNotifier())
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		if cr.WorkDir != "/app/original-ws" {
			t.Fatalf("CreateSandbox WorkDir = %q, want /app/original-ws", cr.WorkDir)
		}

		// Driver #2 starts with a DIFFERENT cfg.WorkDir!
		drv2 := newTestDriver(t, cp, func(cfg *Config) {
			cfg.WorkDir = "/different/new-ws"
		})
		st, err := drv2.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
			SandboxID: cr.SandboxID,
			RemoteRef: cr.RemoteRef,
		})
		if err != nil || st.State != sandboxdriver.StateRunning {
			t.Fatalf("reattach with changed cfg.WorkDir: state=%q err=%v", st.State, err)
		}
		sb, err := drv2.lookupSandbox(cr.SandboxID)
		if err != nil {
			t.Fatalf("lookupSandbox after reattach: %v", err)
		}
		if sb.workDir != "/app/original-ws" {
			t.Fatalf("R7: reattached workDir = %q, want original persisted /app/original-ws (NOT changed cfg.WorkDir)", sb.workDir)
		}
		if sb.dp == nil {
			t.Fatalf("R7: reattached sandbox MUST have non-nil DataPlane client")
		}
	})
}

// TestARPDriver_Q3_WorkDirOver45BytesFailsLoudly pins Q3:
// a 46-byte work_dir cannot fit inside the K8s 63-char yoke-workdir label (`w` + rawurl-b64 + `0`),
// so BOTH NewARPDriver (config load) and CreateSandbox MUST fail loudly instead of silently
// omitting the label and bricking cross-restart reattach.
func TestARPDriver_Q3_WorkDirOver45BytesFailsLoudly(t *testing.T) {
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())

	// 45-byte path MUST succeed; 46-byte path MUST fail loudly!
	path45 := "/" + strings.Repeat("a", 44)
	path46 := "/" + strings.Repeat("a", 45)
	if len(path45) != 45 || len(path46) != 46 {
		t.Fatalf("path lengths = (%d, %d), want (45, 46)", len(path45), len(path46))
	}

	// 1. Config load (NewARPDriver): 46-byte default WorkDir fails loudly.
	_, err := NewARPDriver(Config{
		ClientConfig: scalesandbox.ClientConfig{
			BaseURL:  cp.SandboxBaseURL(),
			TenantID: testDriverAccountID,
			Auth:     scalesandbox.Bearer(testDriverToken),
		},
		Team:     "test-team",
		Customer: "test-customer",
		WorkDir:  path46,
		Stderr:   io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "45-byte") {
		t.Fatalf("NewARPDriver(46-byte WorkDir): expected loud 45-byte label limit error, got: %v", err)
	}

	// 2. CreateSandbox: 46-byte per-request WorkDir fails loudly BEFORE provisioning any sandbox!
	drv := newTestDriver(t, cp, nil)
	_, err = drv.CreateSandbox(context.Background(), sandboxdriver.CreateSandboxReq{
		MinIsolation: "I3",
		WorkDir:      path46,
	}, newRecordNotifier())
	if !errors.Is(err, sandboxdriver.ErrInvalidParams) || !strings.Contains(err.Error(), "45-byte") {
		t.Fatalf("CreateSandbox(46-byte WorkDir): expected ErrInvalidParams naming 45-byte limit, got: %v", err)
	}
	if cp.ActiveCount() != 0 {
		t.Fatalf("CreateSandbox(46-byte WorkDir) must fail before provisioning; active=%d", cp.ActiveCount())
	}

	// 3. 45-byte WorkDir succeeds and round-trips losslessly through yoke-workdir label!
	cr, err := drv.CreateSandbox(context.Background(), sandboxdriver.CreateSandboxReq{
		MinIsolation: "I3",
		WorkDir:      path45,
	}, newRecordNotifier())
	if err != nil {
		t.Fatalf("CreateSandbox(45-byte WorkDir): unexpected error: %v", err)
	}
	drv2 := newTestDriver(t, cp, nil)
	st, err := drv2.SandboxStatus(context.Background(), sandboxdriver.StatusSandboxReq{
		SandboxID: cr.SandboxID,
		RemoteRef: cr.RemoteRef,
	})
	if err != nil || st.State != sandboxdriver.StateRunning {
		t.Fatalf("reattach 45-byte WorkDir failed: state=%q err=%v", st.State, err)
	}
	sb, err := drv2.lookupSandbox(cr.SandboxID)
	if err != nil || sb.workDir != path45 {
		t.Fatalf("reattached 45-byte workDir = %q (err=%v), want %q", sb.workDir, err, path45)
	}
}

func TestParseUID(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
		ok   bool
	}{
		{"0\n", 0, true}, {"1000\n", 1000, true}, {"1000", 1000, true},
		{"", 0, false}, {"\n", 0, false}, {"-1\n", 0, false}, {"root\n", 0, false},
		{" 5\n", 0, false}, {"5\n\n", 0, false}, {"1 2\n", 0, false}, {"99999999999\n", 0, false},
	} {
		got := parseUID(tc.in)
		if tc.ok != (got != nil) || (got != nil && *got != tc.want) {
			t.Errorf("parseUID(%q) = %v, want ok=%v val=%d", tc.in, got, tc.ok, tc.want)
		}
	}
}

func TestCreateSandboxEffectiveUIDProbe(t *testing.T) {
	ctx := context.Background()
	script := func(stdout string, exit int32) testfake.StartHook {
		return func(_ context.Context, _ *connect.Request[sandboxv1.StartRequest], stream *connect.ServerStream[sandboxv1.ProcessEvent]) error {
			_ = stream.Send(&sandboxv1.ProcessEvent{Event: &sandboxv1.ProcessEvent_Start{Start: &sandboxv1.StartEvent{Pid: 7}}})
			_ = stream.Send(&sandboxv1.ProcessEvent{Event: &sandboxv1.ProcessEvent_Data{Data: &sandboxv1.DataEvent{Source: sandboxv1.DataEvent_STDOUT, Data: []byte(stdout)}}})
			_ = stream.Send(&sandboxv1.ProcessEvent{Event: &sandboxv1.ProcessEvent_End{End: &sandboxv1.EndEvent{ExitCode: exit}}})
			return nil
		}
	}
	for _, tc := range []struct {
		name   string
		out    string
		exit   int32
		want   int
		wantOK bool
	}{
		{"root", "0\n", 0, 0, true},
		{"nonroot", "1000\n", 0, 1000, true},
		{"garbage_is_unknown", "uid=1000(node)\n", 0, 0, false},
		{"failed_probe_is_unknown", "", 127, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := testfake.NewFakeSandboxd(t)
			dp.SetStartHook(script(tc.out, tc.exit))
			cp := testfake.NewFakeCP(t, dp.URL())
			drv := newTestDriver(t, cp, nil)
			resp, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
			if err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}
			if tc.wantOK != (resp.EffectiveUID != nil) || (resp.EffectiveUID != nil && *resp.EffectiveUID != tc.want) {
				t.Fatalf("EffectiveUID = %v, want ok=%v val=%d", resp.EffectiveUID, tc.wantOK, tc.want)
			}
		})
	}
}

func TestWorkDirPermissionHint(t *testing.T) {
	if h := workDirPermissionHint(errors.New("internal: mkdir /workspace: permission denied"), "/workspace"); !strings.Contains(h, "YOKE_ARP_WORK_DIR") || !strings.Contains(h, "/workspace") {
		t.Fatalf("hint = %q", h)
	}
	if h := workDirPermissionHint(errors.New("connection refused"), "/workspace"); h != "" {
		t.Fatalf("unrelated error must not get a hint: %q", h)
	}
	if h := workDirPermissionHint(nil, "/workspace"); h != "" {
		t.Fatalf("nil error hint = %q", h)
	}
}
