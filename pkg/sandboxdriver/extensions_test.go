package sandboxdriver_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

// legacyV1OnlyHandler implements ONLY the original 18 sandboxdriver.Handler
// methods without implementing StreamResumeHandler or knowing about any v1
// additive extension fields. This acts as a compile-time and runtime backward
// compatibility proof.
type legacyV1OnlyHandler struct {
	inner *fakedriver.Driver
}

var _ sandboxdriver.Handler = (*legacyV1OnlyHandler)(nil)

func (h *legacyV1OnlyHandler) Handshake(ctx context.Context, req sandboxdriver.HandshakeReq) (sandboxdriver.HandshakeResp, error) {
	if strings.TrimSpace(req.ProtocolVersion) != sandboxdriver.ProtocolVersion {
		return sandboxdriver.HandshakeResp{}, sandboxdriver.ErrUnsupportedVersion
	}
	return sandboxdriver.HandshakeResp{
		ProtocolVersion: sandboxdriver.ProtocolVersion,
		Name:            "legacy-v1-handler",
		DriverVersion:   "1.0.0",
		IsolationLevels: []string{"I3", "I4"},
		Capabilities: sandboxdriver.Capabilities{
			Exec:          true,
			Upload:        true,
			Download:      true,
			PTY:           true,
			SuspendResume: true,
			PushState:     true,
		},
		KeepaliveIntervalSec: 60,
	}, nil
}

func (h *legacyV1OnlyHandler) CreateSandbox(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	return h.inner.CreateSandbox(ctx, req, notify)
}
func (h *legacyV1OnlyHandler) SandboxStatus(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
	return h.inner.SandboxStatus(ctx, req)
}
func (h *legacyV1OnlyHandler) DestroySandbox(ctx context.Context, req sandboxdriver.DestroySandboxReq) (sandboxdriver.DestroySandboxResp, error) {
	return h.inner.DestroySandbox(ctx, req)
}
func (h *legacyV1OnlyHandler) SuspendSandbox(ctx context.Context, req sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	return h.inner.SuspendSandbox(ctx, req)
}
func (h *legacyV1OnlyHandler) ResumeSandbox(ctx context.Context, req sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
	return h.inner.ResumeSandbox(ctx, req)
}
func (h *legacyV1OnlyHandler) ExecRun(ctx context.Context, req sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) {
	return h.inner.ExecRun(ctx, req)
}
func (h *legacyV1OnlyHandler) FSRead(ctx context.Context, req sandboxdriver.FSReadReq) (sandboxdriver.FSReadResp, error) {
	return h.inner.FSRead(ctx, req)
}
func (h *legacyV1OnlyHandler) FSWrite(ctx context.Context, req sandboxdriver.FSWriteReq) (sandboxdriver.FSWriteResp, error) {
	return h.inner.FSWrite(ctx, req)
}
func (h *legacyV1OnlyHandler) FSEdit(ctx context.Context, req sandboxdriver.FSEditReq) (sandboxdriver.FSEditResp, error) {
	return h.inner.FSEdit(ctx, req)
}
func (h *legacyV1OnlyHandler) FSUpload(ctx context.Context, req sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error) {
	return h.inner.FSUpload(ctx, req)
}
func (h *legacyV1OnlyHandler) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	return h.inner.FSDownload(ctx, req)
}
func (h *legacyV1OnlyHandler) PTYOpen(ctx context.Context, req sandboxdriver.PTYOpenReq, notify sandboxdriver.Notifier) (sandboxdriver.PTYOpenResp, error) {
	return h.inner.PTYOpen(ctx, req, notify)
}
func (h *legacyV1OnlyHandler) PTYWrite(ctx context.Context, req sandboxdriver.PTYWriteReq) (sandboxdriver.PTYWriteResp, error) {
	return h.inner.PTYWrite(ctx, req)
}
func (h *legacyV1OnlyHandler) PTYResize(ctx context.Context, req sandboxdriver.PTYResizeReq) (sandboxdriver.PTYResizeResp, error) {
	return h.inner.PTYResize(ctx, req)
}
func (h *legacyV1OnlyHandler) PTYClose(ctx context.Context, req sandboxdriver.PTYCloseReq) (sandboxdriver.PTYCloseResp, error) {
	return h.inner.PTYClose(ctx, req)
}
func (h *legacyV1OnlyHandler) Keepalive(ctx context.Context, req sandboxdriver.KeepaliveReq) (sandboxdriver.KeepaliveResp, error) {
	return h.inner.Keepalive(ctx, req)
}
func (h *legacyV1OnlyHandler) Close() error { return h.inner.Close() }

func TestProtocolValidationHelpers(t *testing.T) {
	// 1. IsValidAttestationSource: exact tokens only.
	for _, valid := range []string{sandboxdriver.AttestationSourceControlPlane, sandboxdriver.AttestationSourceDriverProbe} {
		if !sandboxdriver.IsValidAttestationSource(valid) {
			t.Errorf("IsValidAttestationSource(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", " control_plane", "control_plane ", "CONTROL_PLANE", "driver_probe\n", "unknown"} {
		if sandboxdriver.IsValidAttestationSource(invalid) {
			t.Errorf("IsValidAttestationSource(%q) = true, want false", invalid)
		}
	}

	// 2. IsValidPathPolicy: exact tokens only.
	for _, valid := range []string{"", sandboxdriver.PathPolicyNone, sandboxdriver.PathPolicyROMounts, sandboxdriver.PathPolicyEnforced} {
		if !sandboxdriver.IsValidPathPolicy(valid) {
			t.Errorf("IsValidPathPolicy(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{" none", "none ", "ENFORCED", "ro", "strict", "none\n"} {
		if sandboxdriver.IsValidPathPolicy(invalid) {
			t.Errorf("IsValidPathPolicy(%q) = true, want false", invalid)
		}
	}

	// 3. ValidateEgressProfile (including C1 controls, invisible format runes, interior whitespace, invalid UTF-8, length cap).
	for _, valid := range []string{"", "offline", "package-install", "git-pr", "dev-cluster", strings.Repeat("a", sandboxdriver.MaxEgressProfileLen)} {
		if err := sandboxdriver.ValidateEgressProfile(valid); err != nil {
			t.Errorf("ValidateEgressProfile(%q) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []string{
		" ", "   ", "\t", " offline", "offline ",
		"offline allow-all", "offline\u00a0evil",
		"a\nb", "a\rb", "a\x00b", "a\x7fb",
		"csi\u009b31m", "nel\u0085break",
		"\u200b", "\ufeff", "zero\u200bwidth",
		string([]byte{0xff, 0xfe}),
		strings.Repeat("x", sandboxdriver.MaxEgressProfileLen+1),
	} {
		if err := sandboxdriver.ValidateEgressProfile(invalid); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
			t.Errorf("ValidateEgressProfile(%q) = %v, want ErrInvalidParams", invalid, err)
		}
	}

	// 3b. IsValidIsolationLevel: exact canonical I0..I4 only.
	for _, valid := range []string{"I0", "I1", "I2", "I3", "I4"} {
		if !sandboxdriver.IsValidIsolationLevel(valid) {
			t.Errorf("IsValidIsolationLevel(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "i4", " I4", "I4 ", "I5", "I-1", "bogus", "I4\n"} {
		if sandboxdriver.IsValidIsolationLevel(invalid) {
			t.Errorf("IsValidIsolationLevel(%q) = true, want false", invalid)
		}
	}

	// 4. Capabilities.SupportsGitWorkspace and JSON round-trip.
	var omitted sandboxdriver.Capabilities
	if !omitted.SupportsGitWorkspace() {
		t.Fatalf("omitted GitWorkspace (nil) must default to true")
	}
	bOmit, err := json.Marshal(omitted)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bOmit), "git_workspace") {
		t.Fatalf("nil GitWorkspace should be omitted in JSON, got %s", string(bOmit))
	}

	explicitFalse := sandboxdriver.Capabilities{GitWorkspace: sandboxdriver.BoolPtr(false)}
	if explicitFalse.SupportsGitWorkspace() {
		t.Fatalf("explicit false GitWorkspace must return false")
	}
	bFalse, err := json.Marshal(explicitFalse)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bFalse), `"git_workspace":false`) {
		t.Fatalf("expected git_workspace:false in JSON, got %s", string(bFalse))
	}

	explicitTrue := sandboxdriver.Capabilities{GitWorkspace: sandboxdriver.BoolPtr(true)}
	if !explicitTrue.SupportsGitWorkspace() {
		t.Fatalf("explicit true GitWorkspace must return true")
	}

	// 5. ErrInvalidParams RPC mapping round-trip.
	rpcErr := sandboxdriver.ErrorToRPC(sandboxdriver.ErrInvalidParams)
	if rpcErr == nil || rpcErr.Code != sandboxdriver.ErrCodeInvalidParams {
		t.Fatalf("ErrorToRPC(ErrInvalidParams) = %+v", rpcErr)
	}
	if !errors.Is(rpcErr, sandboxdriver.ErrInvalidParams) {
		t.Fatalf("RPCError(-32602) must unwrap to ErrInvalidParams")
	}
}

func TestLegacyHandlerBackwardCompatibility(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := fakedriver.DefaultConfig()
	cfg.DisableStreamResume = true
	base, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := &legacyV1OnlyHandler{inner: base}
	srv := sandboxdriver.NewServer(h)

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx, c2sR, s2cW)
		_ = s2cW.Close()
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cli.Close()
		<-srvDone
	}()

	hs, err := cli.Handshake(ctx)
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if !hs.Capabilities.SupportsGitWorkspace() {
		t.Fatalf("legacy handler omitting git_workspace must support git workspace")
	}
	if hs.Capabilities.StreamResume || hs.Capabilities.NamedEgressProfiles || hs.Capabilities.EgressCredentialInjection {
		t.Fatalf("legacy handler capabilities should default to false: %+v", hs.Capabilities)
	}

	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	// Server.dispatch MUST return ErrNotSupported (-32002) when Handler does not implement StreamResumeHandler.
	if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: sb.SandboxID,
		StreamID:  "str_any",
	}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("StreamAttach on legacy Handler: want ErrNotSupported, got %v", err)
	}

	// Server.dispatch MUST return ErrNotSupported (-32002) for disabled named_egress_profiles / egress_credential_injection.
	if _, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I4",
		Network:      sandboxdriver.NetworkConfig{EgressProfile: "offline"},
	}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("CreateSandbox(egress_profile) on legacy Handler: want ErrNotSupported, got %v", err)
	}
	if _, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I4",
		Network:      sandboxdriver.NetworkConfig{DelegateEgressCredentials: true},
	}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("CreateSandbox(delegate_egress_credentials) on legacy Handler: want ErrNotSupported, got %v", err)
	}
}

func TestClientFailClosedOnMalformedExtensions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Invalid capabilities.path_policy fails Handshake closed.
	t.Run("handshake_invalid_path_policy", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.PathPolicy = " enforced " // whitespace-padded -> invalid
		drv, err := fakedriver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		srv := drv.NewServer()
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.Serve(ctx, c2sR, s2cW)
			_ = s2cW.Close()
		}()
		cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = cli.Close()
			<-done
		}()
		if _, err := cli.Handshake(ctx); err == nil {
			t.Fatalf("expected Handshake to fail closed on whitespace-padded path_policy")
		}
		if _, ok := cli.HandshakeInfo(); ok {
			t.Fatalf("failed Handshake must not cache HandshakeInfo")
		}
	})

	// 2. Malformed attestation on CreateSandbox and SandboxStatus fails Client closed.
	t.Run("malformed_attestation_create_and_status", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.AttestationSource = "bogus_source"
		drv, err := fakedriver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		srv := drv.NewServer()
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.Serve(ctx, c2sR, s2cW)
			_ = s2cW.Close()
		}()
		cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = cli.Close()
			<-done
		}()
		if _, err := cli.Handshake(ctx); err != nil {
			t.Fatal(err)
		}
		resp, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
		if err == nil {
			t.Fatalf("CreateSandbox accepted malformed attestation source: %+v", resp)
		}
		// Status on that created sandbox also fails closed due to invalid attestation source.
		if _, err := cli.SandboxStatus(ctx, resp.SandboxID); err == nil {
			t.Fatalf("SandboxStatus accepted malformed attestation source")
		}
	})

	// 3. StreamAttach request and malformed response validation.
	t.Run("stream_attach_validation", func(t *testing.T) {
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		defer c2sR.Close()
		defer s2cW.Close()

		var nextResp sandboxdriver.StreamAttachResp
		var mu sync.Mutex
		go func() {
			fr := sandboxdriver.NewFrameReader(c2sR, 0)
			fw := sandboxdriver.NewFrameWriter(s2cW, 0)
			for {
				msg, err := fr.ReadMessage()
				if err != nil {
					return
				}
				if msg.Method == sandboxdriver.MethodStreamAttach {
					mu.Lock()
					r := nextResp
					mu.Unlock()
					_ = fw.WriteResponse(msg.ID, r, nil)
				}
			}
		}()

		cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = s2cW.Close()
			_ = cli.Close()
		}()

		// Empty request fields rejected client-side.
		if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{SandboxID: "", StreamID: "str_1"}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
			t.Fatalf("empty sandbox_id: want ErrInvalidParams, got %v", err)
		}
		if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{SandboxID: "sb_1", StreamID: "  "}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
			t.Fatalf("whitespace stream_id: want ErrInvalidParams, got %v", err)
		}

		badResps := []struct {
			name string
			resp sandboxdriver.StreamAttachResp
		}{
			{"wrong_sandbox_id", sandboxdriver.StreamAttachResp{SandboxID: "sb_other", StreamID: "str_1"}},
			{"wrong_stream_id", sandboxdriver.StreamAttachResp{SandboxID: "sb_1", StreamID: "str_other"}},
			{"truncated_without_earliest", sandboxdriver.StreamAttachResp{SandboxID: "sb_1", StreamID: "str_1", Truncated: true, EarliestSeq: 0}},
			{"earliest_gt_next", sandboxdriver.StreamAttachResp{SandboxID: "sb_1", StreamID: "str_1", EarliestSeq: 10, NextSeq: 5}},
		}
		for _, tc := range badResps {
			mu.Lock()
			nextResp = tc.resp
			mu.Unlock()
			if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{SandboxID: "sb_1", StreamID: "str_1"}); err == nil {
				t.Errorf("%s: expected malformed StreamAttachResp to fail closed", tc.name)
			}
		}
	})

	// 4. HandshakeInfo deep-copies GitWorkspace pointer.
	t.Run("handshake_info_clones_git_workspace_ptr", func(t *testing.T) {
		drv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		srv := drv.NewServer()
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.Serve(ctx, c2sR, s2cW)
			_ = s2cW.Close()
		}()
		cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = cli.Close()
			<-done
		}()
		if _, err := cli.Handshake(ctx); err != nil {
			t.Fatal(err)
		}
		hs1, ok := cli.HandshakeInfo()
		if !ok || hs1.Capabilities.GitWorkspace == nil || !*hs1.Capabilities.GitWorkspace {
			t.Fatalf("unexpected HandshakeInfo: ok=%v hs=%+v", ok, hs1)
		}
		*hs1.Capabilities.GitWorkspace = false
		hs2, _ := cli.HandshakeInfo()
		if !hs2.Capabilities.SupportsGitWorkspace() {
			t.Fatalf("mutating returned HandshakeInfo.Capabilities.GitWorkspace mutated cached state")
		}
	})
}

func TestSubscribeStreamEarlyReplayAndLiveOrder(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = s2cW.Close()
		_ = cli.Close()
	}()

	fw := sandboxdriver.NewFrameWriter(s2cW, 0)
	// Emit two early notifications before SubscribeStream is called.
	for i := uint64(1); i <= 2; i++ {
		_ = fw.WriteNotification(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
			SandboxID: "sb_1",
			PTYID:     "pty_1",
			StreamID:  "str_1",
			Seq:       i,
			DataB64:   base64.StdEncoding.EncodeToString([]byte("msg")),
		})
	}
	sentinel := make(chan struct{})
	unsubSt := cli.SubscribeState(func(n sandboxdriver.SandboxStateNotif) {
		if n.SandboxID == "sync" {
			close(sentinel)
		}
	})
	_ = fw.WriteNotification(sandboxdriver.NotifySandboxState, sandboxdriver.SandboxStateNotif{
		SandboxID: "sync",
		State:     sandboxdriver.StateRunning,
	})
	<-sentinel
	unsubSt()

	var mu sync.Mutex
	var gotSeqs []uint64
	exitCh := make(chan sandboxdriver.PTYExitNotif, 1)
	unsub := cli.SubscribeStream(
		"str_1",
		func(n sandboxdriver.PTYOutputNotif) {
			mu.Lock()
			gotSeqs = append(gotSeqs, n.Seq)
			mu.Unlock()
		},
		func(n sandboxdriver.PTYExitNotif) {
			exitCh <- n
		},
		nil,
	)
	defer unsub()

	// Emit a third live notification and exit after subscription.
	_ = fw.WriteNotification(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
		SandboxID: "sb_1",
		PTYID:     "pty_1",
		StreamID:  "str_1",
		Seq:       3,
		DataB64:   base64.StdEncoding.EncodeToString([]byte("msg3")),
	})
	_ = fw.WriteNotification(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
		SandboxID: "sb_1",
		PTYID:     "pty_1",
		StreamID:  "str_1",
		Seq:       4,
		ExitCode:  0,
	})

	select {
	case ex := <-exitCh:
		if ex.Seq != 4 || ex.StreamID != "str_1" {
			t.Fatalf("unexpected exit notif: %+v", ex)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for exit notif")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotSeqs) != 3 || gotSeqs[0] != 1 || gotSeqs[1] != 2 || gotSeqs[2] != 3 {
		t.Fatalf("expected FIFO seqs [1 2 3], got %v", gotSeqs)
	}
}

func TestClientAttestationTierFailClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	var tierMu sync.Mutex
	badTier := "I99"
	go func() {
		fr := sandboxdriver.NewFrameReader(c2sR, 0)
		fw := sandboxdriver.NewFrameWriter(s2cW, 0)
		for {
			msg, err := fr.ReadMessage()
			if err != nil {
				return
			}
			tierMu.Lock()
			tier := badTier
			tierMu.Unlock()
			switch msg.Method {
			case sandboxdriver.MethodDriverHandshake:
				_ = fw.WriteResponse(msg.ID, sandboxdriver.HandshakeResp{
					ProtocolVersion:      sandboxdriver.ProtocolVersion,
					Name:                 "bad-tier-driver",
					DriverVersion:        "1.0.0",
					IsolationLevels:      []string{"I4"},
					KeepaliveIntervalSec: 60,
				}, nil)
			case sandboxdriver.MethodSandboxCreate:
				_ = fw.WriteResponse(msg.ID, sandboxdriver.CreateSandboxResp{
					SandboxID:         "sb_tier",
					RealizedIsolation: "I4",
					State:             sandboxdriver.StateRunning,
					Attestation: &sandboxdriver.Attestation{
						Source:     sandboxdriver.AttestationSourceControlPlane,
						Tier:       tier,
						VerifiedAt: time.Now().UTC(),
					},
				}, nil)
			case sandboxdriver.MethodSandboxStatus:
				_ = fw.WriteResponse(msg.ID, sandboxdriver.StatusSandboxResp{
					SandboxID:  "sb_tier",
					State:      sandboxdriver.StateRunning,
					ObservedAt: time.Now().UTC(),
					Attestation: &sandboxdriver.Attestation{
						Source:     sandboxdriver.AttestationSourceControlPlane,
						Tier:       tier,
						VerifiedAt: time.Now().UTC(),
					},
				}, nil)
			}
		}
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = s2cW.Close()
		_ = cli.Close()
	}()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}

	for _, tier := range []string{"I99", "i4", " I4 ", "bogus"} {
		tierMu.Lock()
		badTier = tier
		tierMu.Unlock()

		resp, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
		if err == nil {
			t.Errorf("CreateSandbox(attestation.tier=%q): expected error, got %+v", tier, resp)
		}
		if resp.SandboxID != "sb_tier" {
			t.Errorf("CreateSandbox(attestation.tier=%q): expected resp.SandboxID returned for reaping, got %+v", tier, resp)
		}
		st, err := cli.SandboxStatus(ctx, "sb_tier")
		if err == nil {
			t.Errorf("SandboxStatus(attestation.tier=%q): expected error, got %+v", tier, st)
		}
		if st.Attestation == nil || st.Attestation.Tier != tier {
			t.Errorf("SandboxStatus(attestation.tier=%q): expected resp.Attestation preserved on error, got %+v", tier, st)
		}
	}
}

func TestClientDirectCapabilityAndProfileGates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	// Raw-wire non-enforcing driver that advertises all optional capabilities as false
	// (including explicit git_workspace: false) yet blindly succeeds on every RPC!
	var rpcHits atomic.Int32
	go func() {
		fr := sandboxdriver.NewFrameReader(c2sR, 0)
		fw := sandboxdriver.NewFrameWriter(s2cW, 0)
		for {
			msg, err := fr.ReadMessage()
			if err != nil {
				return
			}
			switch msg.Method {
			case sandboxdriver.MethodDriverHandshake:
				_ = fw.WriteResponse(msg.ID, sandboxdriver.HandshakeResp{
					ProtocolVersion: sandboxdriver.ProtocolVersion,
					Name:            "permissive-legacy-wire",
					DriverVersion:   "1.0.0",
					IsolationLevels: []string{"I4"},
					Capabilities: sandboxdriver.Capabilities{
						Exec:                      true,
						Upload:                    true,
						Download:                  true,
						PTY:                       true,
						StreamResume:              false,
						NamedEgressProfiles:       false,
						EgressCredentialInjection: false,
						GitWorkspace:              sandboxdriver.BoolPtr(false),
					},
					KeepaliveIntervalSec: 60,
				}, nil)
			default:
				rpcHits.Add(1)
				_ = fw.WriteResponse(msg.ID, map[string]any{"sandbox_id": "sb_1", "state": "running", "realized_isolation": "I4"}, nil)
			}
		}
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = s2cW.Close()
		_ = cli.Close()
	}()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I4",
		Network:      sandboxdriver.NetworkConfig{EgressProfile: "bad\nprofile"},
	}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
		t.Fatalf("CreateSandbox(malformed profile): want ErrInvalidParams, got %v", err)
	}
	if _, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I4",
		Network:      sandboxdriver.NetworkConfig{EgressProfile: "strict-offline"},
	}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("CreateSandbox(egress_profile without cap): want ErrNotSupported, got %v", err)
	}
	if _, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I4",
		Network:      sandboxdriver.NetworkConfig{DelegateEgressCredentials: true},
	}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("CreateSandbox(delegate_egress_credentials without cap): want ErrNotSupported, got %v", err)
	}
	if _, err := cli.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: "sb_1",
		DestPath:  "repo.bundle",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("x")),
		IsBundle:  true,
	}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("FSUpload(IsBundle without git_workspace): want ErrNotSupported, got %v", err)
	}
	if _, err := cli.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:   "sb_1",
		AsGitBundle: true,
	}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("FSDownload(AsGitBundle without git_workspace): want ErrNotSupported, got %v", err)
	}
	if _, err := cli.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:           "sb_1",
		IncludeGitInternals: true,
	}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("FSDownload(IncludeGitInternals without git_workspace): want ErrNotSupported, got %v", err)
	}
	if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: "sb_1",
		StreamID:  "str_1",
	}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("StreamAttach(without stream_resume): want ErrNotSupported, got %v", err)
	}
	if got := rpcHits.Load(); got != 0 {
		t.Fatalf("expected 0 RPCs transmitted on fail-closed client gates, got %d", got)
	}
}

type capGatingHandler struct {
	*fakedriver.Driver
	caps sandboxdriver.Capabilities
}

func (h *capGatingHandler) Handshake(ctx context.Context, req sandboxdriver.HandshakeReq) (sandboxdriver.HandshakeResp, error) {
	resp, err := h.Driver.Handshake(ctx, req)
	if err == nil {
		resp.Capabilities = h.caps
	}
	return resp, err
}

func (h *capGatingHandler) StreamAttach(_ context.Context, req sandboxdriver.StreamAttachReq, _ sandboxdriver.Notifier) (sandboxdriver.StreamAttachResp, error) {
	return sandboxdriver.StreamAttachResp{SandboxID: req.SandboxID, StreamID: req.StreamID}, nil
}

func (h *capGatingHandler) FSUpload(_ context.Context, req sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error) {
	return sandboxdriver.FSUploadResp{DestPath: req.DestPath, BytesWritten: 1}, nil
}

func (h *capGatingHandler) FSDownload(_ context.Context, _ sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	return sandboxdriver.FSDownloadResp{}, nil
}

func TestServerDispatchPreHandshakeAndCapabilityGating(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	base, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	h := &capGatingHandler{
		Driver: base,
		caps: sandboxdriver.Capabilities{
			Exec:                      true,
			Upload:                    true,
			Download:                  true,
			PTY:                       true,
			StreamResume:              false,
			NamedEgressProfiles:       false,
			EgressCredentialInjection: false,
			GitWorkspace:              sandboxdriver.BoolPtr(false),
		},
	}
	srv := sandboxdriver.NewServer(h)
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(ctx, c2sR, s2cW)
		_ = s2cW.Close()
	}()
	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cli.Close()
		<-srvDone
	}()

	// 1. Pre-handshake: Server.dispatch MUST fail closed with ErrNotSupported on extension RPCs/fields.
	var createResp sandboxdriver.CreateSandboxResp
	if err := cli.Call(ctx, sandboxdriver.MethodSandboxCreate, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I4",
		Network:      sandboxdriver.NetworkConfig{EgressProfile: "offline"},
	}, &createResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("pre-handshake sandbox.create(egress_profile): want ErrNotSupported, got %v", err)
	}
	if err := cli.Call(ctx, sandboxdriver.MethodSandboxCreate, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I4",
		Network:      sandboxdriver.NetworkConfig{DelegateEgressCredentials: true},
	}, &createResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("pre-handshake sandbox.create(delegate_egress_credentials): want ErrNotSupported, got %v", err)
	}
	var attachResp sandboxdriver.StreamAttachResp
	if err := cli.Call(ctx, sandboxdriver.MethodStreamAttach, sandboxdriver.StreamAttachReq{
		SandboxID: "sb_1",
		StreamID:  "str_1",
	}, &attachResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("pre-handshake stream.attach: want ErrNotSupported, got %v", err)
	}

	// 2. Post-handshake: Server.dispatch MUST enforce StreamResume=false and GitWorkspace=false even when Handler implements them.
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if err := cli.Call(ctx, sandboxdriver.MethodStreamAttach, sandboxdriver.StreamAttachReq{
		SandboxID: "sb_1",
		StreamID:  "str_1",
	}, &attachResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("post-handshake stream.attach(StreamResume=false): want ErrNotSupported, got %v", err)
	}
	var upResp sandboxdriver.FSUploadResp
	if err := cli.Call(ctx, sandboxdriver.MethodFSUpload, sandboxdriver.FSUploadReq{
		SandboxID: "sb_1",
		DestPath:  "repo.bundle",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("x")),
		IsBundle:  true,
	}, &upResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("post-handshake fs.upload(IsBundle, GitWorkspace=false): want ErrNotSupported, got %v", err)
	}
	var dlResp sandboxdriver.FSDownloadResp
	if err := cli.Call(ctx, sandboxdriver.MethodFSDownload, sandboxdriver.FSDownloadReq{
		SandboxID:   "sb_1",
		AsGitBundle: true,
	}, &dlResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("post-handshake fs.download(AsGitBundle, GitWorkspace=false): want ErrNotSupported, got %v", err)
	}
	if err := cli.Call(ctx, sandboxdriver.MethodFSDownload, sandboxdriver.FSDownloadReq{
		SandboxID:           "sb_1",
		IncludeGitInternals: true,
	}, &dlResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("post-handshake fs.download(IncludeGitInternals, GitWorkspace=false): want ErrNotSupported, got %v", err)
	}
}

func TestClientStreamAttachConcurrentLiveNoDuplicatesOrReordering(t *testing.T) {
	modes := []string{"subscribe_then_attach", "attach_then_subscribe", "atomic_attach_stream"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			defer c2sR.Close()
			defer s2cW.Close()

			fw := sandboxdriver.NewFrameWriter(s2cW, 0)
			var fwMu sync.Mutex
			writeNotif := func(method string, params any) {
				fwMu.Lock()
				_ = fw.WriteNotification(method, params)
				fwMu.Unlock()
			}
			writeResp := func(id json.RawMessage, res any) {
				fwMu.Lock()
				_ = fw.WriteResponse(id, res, nil)
				fwMu.Unlock()
			}

			const totalChunks = 60
			const afterSeq = uint64(5)
			startStorm := make(chan struct{})
			stormDone := make(chan struct{})

			// Live storm continuously emits seq 1..totalChunks + exit on the wire.
			go func() {
				defer close(stormDone)
				<-startStorm
				for s := uint64(1); s <= totalChunks; s++ {
					writeNotif(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
						SandboxID: "sb_live",
						PTYID:     "pty_live",
						StreamID:  "str_live",
						Seq:       s,
						DataB64:   base64.StdEncoding.EncodeToString([]byte("x")),
					})
					time.Sleep(2 * time.Millisecond)
				}
				writeNotif(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
					SandboxID: "sb_live",
					PTYID:     "pty_live",
					StreamID:  "str_live",
					Seq:       totalChunks + 1,
					ExitCode:  0,
				})
			}()

			go func() {
				fr := sandboxdriver.NewFrameReader(c2sR, 0)
				for {
					msg, err := fr.ReadMessage()
					if err != nil {
						return
					}
					switch msg.Method {
					case sandboxdriver.MethodDriverHandshake:
						writeResp(msg.ID, sandboxdriver.HandshakeResp{
							ProtocolVersion:      sandboxdriver.ProtocolVersion,
							Name:                 "live-storm-driver",
							DriverVersion:        "1.0.0",
							IsolationLevels:      []string{"I4"},
							Capabilities:         sandboxdriver.Capabilities{PTY: true, StreamResume: true},
							KeepaliveIntervalSec: 60,
						})
					case sandboxdriver.MethodPTYOpen:
						writeResp(msg.ID, sandboxdriver.PTYOpenResp{
							PTYID:    "pty_live",
							StreamID: "str_live",
						})
					case sandboxdriver.MethodStreamAttach:
						var req sandboxdriver.StreamAttachReq
						_ = json.Unmarshal(msg.Params, &req)
						// Delay slightly so live storm overlaps the in-flight RPC RTT, then replay 6..30.
						time.Sleep(25 * time.Millisecond)
						for s := req.AfterSeq + 1; s <= 30; s++ {
							writeNotif(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
								SandboxID: "sb_live",
								PTYID:     "pty_live",
								StreamID:  "str_live",
								Seq:       s,
								DataB64:   base64.StdEncoding.EncodeToString([]byte("x")),
							})
						}
						writeResp(msg.ID, sandboxdriver.StreamAttachResp{
							SandboxID:   "sb_live",
							StreamID:    "str_live",
							PTYID:       "pty_live",
							EarliestSeq: 1,
							NextSeq:     31,
						})
					}
				}
			}()

			cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = s2cW.Close()
				_ = cli.Close()
			}()
			if _, err := cli.Handshake(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := cli.PTYOpen(ctx, sandboxdriver.PTYOpenReq{SandboxID: "sb_live", Argv: []string{"/bin/sh"}}); err != nil {
				t.Fatal(err)
			}

			// Simulate earlier attach & detach at seq=5 before live storm starts overlapping.
			unsubInit := cli.SubscribeStream("str_live", nil, nil, nil)
			unsubInit()
			close(startStorm)
			time.Sleep(30 * time.Millisecond) // let live chunks fly while detached

			var mu sync.Mutex
			var gotSeqs []uint64
			exitCh := make(chan sandboxdriver.PTYExitNotif, 1)
			onOut := func(n sandboxdriver.PTYOutputNotif) {
				mu.Lock()
				gotSeqs = append(gotSeqs, n.Seq)
				mu.Unlock()
			}
			onExit := func(n sandboxdriver.PTYExitNotif) {
				select {
				case exitCh <- n:
				default:
				}
			}

			var unsub func()
			switch mode {
			case "subscribe_then_attach":
				unsub = cli.SubscribeStream("str_live", onOut, onExit, nil)
				if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
					SandboxID: "sb_live",
					StreamID:  "str_live",
					AfterSeq:  afterSeq,
				}); err != nil {
					unsub()
					t.Fatalf("StreamAttach: %v", err)
				}
			case "attach_then_subscribe":
				if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
					SandboxID: "sb_live",
					StreamID:  "str_live",
					AfterSeq:  afterSeq,
				}); err != nil {
					t.Fatalf("StreamAttach: %v", err)
				}
				unsub = cli.SubscribeStream("str_live", onOut, onExit, nil)
			case "atomic_attach_stream":
				_, unsub, err = cli.AttachStream(ctx, sandboxdriver.StreamAttachReq{
					SandboxID: "sb_live",
					StreamID:  "str_live",
					AfterSeq:  afterSeq,
				}, onOut, onExit, nil)
				if err != nil {
					t.Fatalf("AttachStream: %v", err)
				}
			}
			defer unsub()

			select {
			case ex := <-exitCh:
				if ex.Seq != totalChunks+1 {
					t.Fatalf("exit seq=%d, want %d", ex.Seq, totalChunks+1)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for exit")
			}
			<-stormDone

			mu.Lock()
			seqs := append([]uint64(nil), gotSeqs...)
			mu.Unlock()
			if len(seqs) == 0 {
				t.Fatalf("expected non-empty replayed+live sequence")
			}
			prev := afterSeq
			for i, s := range seqs {
				if s <= prev {
					t.Fatalf("mode=%s duplicate or out-of-order seq at idx=%d: seq=%d prev=%d all=%v", mode, i, s, prev, seqs)
				}
				prev = s
			}
			if prev != totalChunks {
				t.Fatalf("mode=%s missed tail chunks: last seq=%d, want %d", mode, prev, totalChunks)
			}
		})
	}
}

func TestClientStreamAttachAfterEarlyPTYUnsubBeforeOutput(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	fw := sandboxdriver.NewFrameWriter(s2cW, 0)
	go func() {
		fr := sandboxdriver.NewFrameReader(c2sR, 0)
		for {
			msg, err := fr.ReadMessage()
			if err != nil {
				return
			}
			switch msg.Method {
			case sandboxdriver.MethodDriverHandshake:
				_ = fw.WriteResponse(msg.ID, sandboxdriver.HandshakeResp{
					ProtocolVersion:      sandboxdriver.ProtocolVersion,
					Name:                 "early-unsub-driver",
					DriverVersion:        "1.0.0",
					IsolationLevels:      []string{"I4"},
					Capabilities:         sandboxdriver.Capabilities{PTY: true, StreamResume: true},
					KeepaliveIntervalSec: 60,
				}, nil)
			case sandboxdriver.MethodPTYOpen:
				_ = fw.WriteResponse(msg.ID, sandboxdriver.PTYOpenResp{
					PTYID:    "pty_early",
					StreamID: "str_early",
				}, nil)
			case sandboxdriver.MethodStreamAttach:
				_ = fw.WriteNotification(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
					SandboxID: "sb_1",
					PTYID:     "pty_early",
					StreamID:  "str_early",
					Seq:       1,
					DataB64:   base64.StdEncoding.EncodeToString([]byte("REPLAY_OK")),
				})
				_ = fw.WriteNotification(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
					SandboxID: "sb_1",
					PTYID:     "pty_early",
					StreamID:  "str_early",
					Seq:       2,
					ExitCode:  0,
				})
				_ = fw.WriteResponse(msg.ID, sandboxdriver.StreamAttachResp{
					SandboxID:   "sb_1",
					StreamID:    "str_early",
					PTYID:       "pty_early",
					EarliestSeq: 1,
					NextSeq:     3,
					Exited:      true,
				}, nil)
			}
		}
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = s2cW.Close()
		_ = cli.Close()
	}()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	ptyResp, err := cli.PTYOpen(ctx, sandboxdriver.PTYOpenReq{SandboxID: "sb_1", Argv: []string{"/bin/sh"}})
	if err != nil {
		t.Fatal(err)
	}

	// Subscribe & immediately unsubscribe via PTYID BEFORE any wire output has arrived!
	unsubPTY := cli.SubscribePTY(ptyResp.PTYID, nil, nil, nil)
	unsubPTY()

	// Resume via StreamAttach -> SubscribeStream MUST NOT drop the replayed frames!
	if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: "sb_1",
		StreamID:  ptyResp.StreamID,
		AfterSeq:  0,
	}); err != nil {
		t.Fatalf("StreamAttach: %v", err)
	}

	gotOut := make(chan string, 1)
	gotExit := make(chan uint64, 1)
	unsubStr := cli.SubscribeStream(
		ptyResp.StreamID,
		func(n sandboxdriver.PTYOutputNotif) {
			raw, _ := base64.StdEncoding.DecodeString(n.DataB64)
			gotOut <- string(raw)
		},
		func(n sandboxdriver.PTYExitNotif) {
			gotExit <- n.Seq
		},
		nil,
	)
	defer unsubStr()

	select {
	case out := <-gotOut:
		if out != "REPLAY_OK" {
			t.Fatalf("replayed output = %q, want REPLAY_OK", out)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("replayed frame was silently dropped after early PTY unsubscribe")
	}
	select {
	case seq := <-gotExit:
		if seq != 2 {
			t.Fatalf("replayed exit seq = %d, want 2", seq)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("replayed exit was silently dropped")
	}
}

func TestClientSubscribeCallbackUnsubNoDeadlock(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatal(err)
	}
	fw := sandboxdriver.NewFrameWriter(s2cW, 0)

	var unsubStream func()
	streamDone := make(chan struct{})
	unsubStream = cli.SubscribeStream("str_cb", func(n sandboxdriver.PTYOutputNotif) {
		unsubStream()
		close(streamDone)
	}, nil, nil)

	var unsubPTY func()
	ptyDone := make(chan struct{})
	unsubPTY = cli.SubscribePTY("pty_cb", nil, func(n sandboxdriver.PTYExitNotif) {
		unsubPTY()
		close(ptyDone)
	}, nil)

	_ = fw.WriteNotification(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
		SandboxID: "sb_1",
		PTYID:     "pty_stream_only",
		StreamID:  "str_cb",
		Seq:       1,
		DataB64:   base64.StdEncoding.EncodeToString([]byte("hi")),
	})
	_ = fw.WriteNotification(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
		SandboxID: "sb_1",
		PTYID:     "pty_cb",
		ExitCode:  0,
	})

	select {
	case <-streamDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("calling unsub() inside SubscribeStream callback deadlocked")
	}
	select {
	case <-ptyDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("calling unsub() inside SubscribePTY callback deadlocked")
	}

	closeDone := make(chan error, 1)
	go func() {
		_ = s2cW.Close()
		closeDone <- cli.Close()
	}()
	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("Client.Close() deadlocked after callback unsub()")
	}
}
