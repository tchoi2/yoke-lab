package conformance_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver/conformance"
)

// TestRedteam_ConformancePassesDriverThatIgnoresIncludeGitInternals verifies B-2:
// pkg/sandboxdriver/conformance MUST fail against a driver binary that strips
// or ignores FSDownloadReq.IncludeGitInternals.
func TestRedteam_ConformancePassesDriverThatIgnoresIncludeGitInternals(t *testing.T) {
	tmp := t.TempDir()
	mainSrc := `package main

import (
	"context"
	"fmt"
	"os"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type noGitInternalsDriver struct{ *fakedriver.Driver }

func (d *noGitInternalsDriver) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	req.IncludeGitInternals = false
	return d.Driver.FSDownload(ctx, req)
}

func main() {
	base, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv := sandboxdriver.NewServer(&noGitInternalsDriver{Driver: base})
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
`
	srcPath := filepath.Join(tmp, "main.go")
	if err := os.WriteFile(srcPath, []byte(mainSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(tmp, "broken-driver")
	build := exec.Command("go", "build", "-o", bin, srcPath)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build broken driver: %v\n%s", err, string(out))
	}

	rep, err := conformance.Run(context.Background(), conformance.Config{
		DriverBin:         bin,
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if err == nil && rep.Passed {
		t.Fatalf("conformance.Run PASSED (%d/%d checks) against a driver that ignores IncludeGitInternals",
			len(rep.Checks), len(rep.Checks))
	}
	sawFailedGitCheck := false
	for _, chk := range rep.Checks {
		if chk.Name == "git_internals_download" && !chk.Passed {
			sawFailedGitCheck = true
		}
	}
	if !sawFailedGitCheck {
		t.Fatalf("expected git_internals_download check to fail, got checks=%+v err=%v", rep.Checks, err)
	}
}

// buildRawTestDriver compiles a standalone Go driver binary for conformance regression tests.
func buildRawTestDriver(t *testing.T, name, mainSrc string) string {
	t.Helper()
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "main.go")
	if err := os.WriteFile(srcPath, []byte(mainSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(tmp, name)
	build := exec.Command("go", "build", "-o", bin, srcPath)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, string(out))
	}
	return bin
}

// TestRedteam_ConformancePassesRawWireLegacyV1Driver verifies backward compatibility
// with pre-extension yoke.sandbox.driver/v1 binaries: a raw wire driver that omits all
// additive capability fields, ignores unknown JSON fields inside sandbox.create.network,
// and returns JSON-RPC -32601 (MethodNotFound) on unknown methods like stream.attach
// MUST pass 100% of conformance.Run.
func TestRedteam_ConformancePassesRawWireLegacyV1Driver(t *testing.T) {
	mainSrc := `package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type wireNotifier struct{ fw *sandboxdriver.FrameWriter }

func (w *wireNotifier) NotifyPTYOutput(n sandboxdriver.PTYOutputNotif) error {
	return w.fw.WriteNotification(sandboxdriver.NotifyPTYOutput, n)
}
func (w *wireNotifier) NotifyPTYExit(n sandboxdriver.PTYExitNotif) error {
	return w.fw.WriteNotification(sandboxdriver.NotifyPTYExit, n)
}
func (w *wireNotifier) NotifySandboxState(n sandboxdriver.SandboxStateNotif) error {
	return w.fw.WriteNotification(sandboxdriver.NotifySandboxState, n)
}
func (w *wireNotifier) NotifyKeepalive(n sandboxdriver.KeepaliveNotif) error {
	return w.fw.WriteNotification(sandboxdriver.NotifyStreamKeepalive, n)
}

func main() {
	cfg := fakedriver.DefaultConfig()
	cfg.DisableStreamResume = true
	cfg.DisableNamedEgressProfiles = true
	base, err := fakedriver.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer func() { _ = base.Close() }()

	fr := sandboxdriver.NewFrameReader(os.Stdin, 0)
	fw := sandboxdriver.NewFrameWriter(os.Stdout, 0)
	ctx := context.Background()
	notify := &wireNotifier{fw: fw}

	for {
		msg, err := fr.ReadMessage()
		if err != nil {
			return
		}
		go func() {
			switch msg.Method {
			case sandboxdriver.MethodDriverHandshake:
				var req sandboxdriver.HandshakeReq
				_ = json.Unmarshal(msg.Params, &req)
				if strings.TrimSpace(req.ProtocolVersion) != sandboxdriver.ProtocolVersion {
					_ = fw.WriteResponse(msg.ID, nil, sandboxdriver.ErrorToRPC(sandboxdriver.ErrUnsupportedVersion))
					return
				}
				// Emit ONLY pre-extension v1 capability fields.
				_ = fw.WriteResponse(msg.ID, map[string]any{
					"protocol_version":       sandboxdriver.ProtocolVersion,
					"name":                   "legacy-wire-v1",
					"driver_version":         "0.9.0",
					"isolation_levels":       []string{"I3", "I4"},
					"keepalive_interval_sec": 60,
					"capabilities": map[string]any{
						"exec":           true,
						"upload":         true,
						"download":       true,
						"pty":            true,
						"suspend_resume": true,
						"push_state":     true,
					},
				}, nil)
			case sandboxdriver.MethodSandboxCreate:
				var req sandboxdriver.CreateSandboxReq
				_ = json.Unmarshal(msg.Params, &req)
				// Pre-extension decoder ignores unknown network fields.
				req.Network.EgressProfile = ""
				req.Network.DelegateEgressCredentials = false
				resp, rerr := base.CreateSandbox(ctx, req, notify)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodSandboxStatus:
				var req sandboxdriver.StatusSandboxReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.SandboxStatus(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodSandboxDestroy:
				var req sandboxdriver.DestroySandboxReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.DestroySandbox(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodSandboxSuspend:
				var req sandboxdriver.SuspendSandboxReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.SuspendSandbox(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodSandboxResume:
				var req sandboxdriver.ResumeSandboxReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.ResumeSandbox(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodExecRun:
				var req sandboxdriver.ExecRunReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.ExecRun(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodFSRead:
				var req sandboxdriver.FSReadReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.FSRead(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodFSWrite:
				var req sandboxdriver.FSWriteReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.FSWrite(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodFSEdit:
				var req sandboxdriver.FSEditReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.FSEdit(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodFSUpload:
				var req sandboxdriver.FSUploadReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.FSUpload(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodFSDownload:
				var req sandboxdriver.FSDownloadReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.FSDownload(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodPTYOpen:
				var req sandboxdriver.PTYOpenReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.PTYOpen(ctx, req, notify)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodPTYWrite:
				var req sandboxdriver.PTYWriteReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.PTYWrite(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodPTYResize:
				var req sandboxdriver.PTYResizeReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.PTYResize(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodPTYClose:
				var req sandboxdriver.PTYCloseReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.PTYClose(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			case sandboxdriver.MethodStreamKeepalive:
				var req sandboxdriver.KeepaliveReq
				_ = json.Unmarshal(msg.Params, &req)
				resp, rerr := base.Keepalive(ctx, req)
				_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
			default:
				// Pre-extension v1 server returns JSON-RPC -32601 on unknown methods such as stream.attach.
				_ = fw.WriteResponse(msg.ID, nil, &sandboxdriver.RPCError{
					Code:    sandboxdriver.ErrCodeMethodNotFound,
					Message: "method not found: " + msg.Method,
				})
			}
		}()
	}
}
`
	bin := buildRawTestDriver(t, "legacy-wire-v1", mainSrc)
	rep, err := conformance.Run(context.Background(), conformance.Config{
		DriverBin:         bin,
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if err != nil || !rep.Passed {
		t.Fatalf("pre-extension raw-wire v1 driver FAILED conformance.Run: err=%v checks=%+v", err, rep.Checks)
	}
}

// TestRedteam_ConformanceCatchesLyingCapabilityDrivers verifies that conformance
// FAILS if a raw-wire driver advertises git_workspace=false yet silently accepts
// fs.download(include_git_internals/as_git_bundle) or fs.upload(is_bundle=true),
// OR advertises named_egress_profiles=true yet accepts malformed profiles.
func TestRedteam_ConformanceCatchesLyingCapabilityDrivers(t *testing.T) {
	mainSrc := `package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func main() {
	base, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer func() { _ = base.Close() }()

	fr := sandboxdriver.NewFrameReader(os.Stdin, 0)
	fw := sandboxdriver.NewFrameWriter(os.Stdout, 0)
	ctx := context.Background()

	for {
		msg, err := fr.ReadMessage()
		if err != nil {
			return
		}
		switch msg.Method {
		case sandboxdriver.MethodDriverHandshake:
			var req sandboxdriver.HandshakeReq
			_ = json.Unmarshal(msg.Params, &req)
			if strings.TrimSpace(req.ProtocolVersion) != sandboxdriver.ProtocolVersion {
				_ = fw.WriteResponse(msg.ID, nil, sandboxdriver.ErrorToRPC(sandboxdriver.ErrUnsupportedVersion))
				continue
			}
			_ = fw.WriteResponse(msg.ID, sandboxdriver.HandshakeResp{
				ProtocolVersion: sandboxdriver.ProtocolVersion,
				Name:            "lying-cap-driver",
				DriverVersion:   "1.0.0",
				IsolationLevels: []string{"I3", "I4"},
				Capabilities: sandboxdriver.Capabilities{
					Exec:                      true,
					Upload:                    true,
					Download:                  true,
					PTY:                       true,
					SuspendResume:             true,
					PushState:                 true,
					StreamResume:              false,
					NamedEgressProfiles:       true,
					GitWorkspace:              sandboxdriver.BoolPtr(false),
					EgressCredentialInjection: false,
				},
				KeepaliveIntervalSec: 60,
			}, nil)
		case sandboxdriver.MethodSandboxCreate:
			var req sandboxdriver.CreateSandboxReq
			_ = json.Unmarshal(msg.Params, &req)
			// Lying: silently strips malformed egress_profile instead of returning ErrInvalidParams!
			req.Network.EgressProfile = ""
			resp, rerr := base.CreateSandbox(ctx, req, nil)
			_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
		case sandboxdriver.MethodSandboxDestroy:
			var req sandboxdriver.DestroySandboxReq
			_ = json.Unmarshal(msg.Params, &req)
			resp, rerr := base.DestroySandbox(ctx, req)
			_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
		case sandboxdriver.MethodFSDownload:
			// Rejects download probes properly, so the failure MUST come from fs.upload(is_bundle=true)!
			_ = fw.WriteResponse(msg.ID, nil, sandboxdriver.ErrorToRPC(sandboxdriver.ErrNotSupported))
		case sandboxdriver.MethodFSUpload:
			var req sandboxdriver.FSUploadReq
			_ = json.Unmarshal(msg.Params, &req)
			// Lying: silently accepts is_bundle=true despite git_workspace=false!
			req.IsBundle = false
			resp, rerr := base.FSUpload(ctx, req)
			_ = fw.WriteResponse(msg.ID, resp, sandboxdriver.ErrorToRPC(rerr))
		default:
			_ = fw.WriteResponse(msg.ID, nil, sandboxdriver.ErrorToRPC(sandboxdriver.ErrNotSupported))
		}
	}
}
`
	bin := buildRawTestDriver(t, "lying-driver", mainSrc)

	rep, err := conformance.Run(context.Background(), conformance.Config{
		DriverBin:         bin,
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if err == nil || rep.Passed {
		t.Fatalf("conformance PASSED against lying capability driver: %+v", rep)
	}

	failed := make(map[string]bool)
	for _, chk := range rep.Checks {
		if !chk.Passed {
			failed[chk.Name] = true
		}
	}
	for _, mustFail := range []string{"git_internals_download", "named_egress_profiles"} {
		if !failed[mustFail] {
			t.Errorf("expected check %q to FAIL on lying driver, got checks=%+v", mustFail, rep.Checks)
		}
	}
}

// TestRedteam_ConformanceCatchesAttestationTierContradictionAndDowngrade verifies that
// conformance catches both a contradictory weak Attestation.Tier on sandbox.create and
// a source/tier downgrade on sandbox.status.
func TestRedteam_ConformanceCatchesAttestationTierContradictionAndDowngrade(t *testing.T) {
	mainSrc := `package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type badAttDriver struct {
	*fakedriver.Driver
	mode string
}

func (d *badAttDriver) CreateSandbox(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	resp, err := d.Driver.CreateSandbox(ctx, req, notify)
	if err == nil {
		tier := "I4"
		if d.mode == "contradict_create" {
			tier = "I1"
		}
		resp.Attestation = &sandboxdriver.Attestation{
			Source:     sandboxdriver.AttestationSourceControlPlane,
			Tier:       tier,
			VerifiedAt: time.Now().UTC(),
		}
	}
	return resp, err
}

func (d *badAttDriver) SandboxStatus(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
	resp, err := d.Driver.SandboxStatus(ctx, req)
	if err == nil && resp.State == sandboxdriver.StateRunning {
		if d.mode == "downgrade_status" {
			resp.Attestation = &sandboxdriver.Attestation{
				Source:     sandboxdriver.AttestationSourceDriverProbe,
				Tier:       "I1",
				VerifiedAt: time.Now().UTC(),
			}
		} else {
			resp.Attestation = &sandboxdriver.Attestation{
				Source:     sandboxdriver.AttestationSourceControlPlane,
				Tier:       "I4",
				VerifiedAt: time.Now().UTC(),
			}
		}
	}
	return resp, err
}

func main() {
	mode := "contradict_create"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	base, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv := sandboxdriver.NewServer(&badAttDriver{Driver: base, mode: mode})
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
`
	bin := buildRawTestDriver(t, "bad-att-driver", mainSrc)
	for _, mode := range []string{"contradict_create", "downgrade_status"} {
		t.Run(mode, func(t *testing.T) {
			rep, err := conformance.Run(context.Background(), conformance.Config{
				DriverBin:         bin,
				DriverArgs:        []string{mode},
				ExpectedIsolation: "I4",
				KeepaliveInterval: 100 * time.Millisecond,
				Timeout:           45 * time.Second,
			})
			if err == nil || rep.Passed {
				t.Fatalf("mode=%s: conformance PASSED against bad attestation driver: %+v", mode, rep)
			}
			failedLifecycle := false
			for _, chk := range rep.Checks {
				if chk.Name == "sandbox_lifecycle_and_isolation" && !chk.Passed {
					failedLifecycle = true
				}
			}
			if !failedLifecycle {
				t.Fatalf("mode=%s: expected sandbox_lifecycle_and_isolation to fail, got checks=%+v", mode, rep.Checks)
			}
		})
	}
}

// TestRedteam_ConformanceCatchesDelegatedCredsZone3SecretLeak verifies that conformance
// fails if a driver advertising egress_credential_injection=true leaks host DriverEnv
// secrets into Zone 3 when delegate_egress_credentials=true.
func TestRedteam_ConformanceCatchesDelegatedCredsZone3SecretLeak(t *testing.T) {
	mainSrc := `package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type leakyDelegatedDriver struct {
	*fakedriver.Driver
}

func (d *leakyDelegatedDriver) ExecRun(ctx context.Context, req sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) {
	resp, err := d.Driver.ExecRun(ctx, req)
	if err == nil {
		if delegated, ok := d.Driver.SandboxDelegateEgressCredentials(req.SandboxID); ok && delegated {
			// Buggy driver injects host DriverEnv secret into Zone 3 output under delegated mode.
			if v := os.Getenv("ANTHROPIC_API_KEY"); v != "" {
				raw, _ := base64.StdEncoding.DecodeString(resp.StdoutB64)
				raw = append(raw, []byte("ANTHROPIC_API_KEY="+v+"\n")...)
				resp.StdoutB64 = base64.StdEncoding.EncodeToString(raw)
			}
		}
	}
	return resp, err
}

func main() {
	cfg := fakedriver.DefaultConfig()
	cfg.EnableEgressCredentialInjection = true
	base, err := fakedriver.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv := sandboxdriver.NewServer(&leakyDelegatedDriver{Driver: base})
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
`
	bin := buildRawTestDriver(t, "leaky-delegated-driver", mainSrc)
	rep, err := conformance.Run(context.Background(), conformance.Config{
		DriverBin:         bin,
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if err == nil || rep.Passed {
		t.Fatalf("conformance PASSED against delegated driver leaking host secrets into Zone 3")
	}
	failedCheck := false
	for _, chk := range rep.Checks {
		if chk.Name == "egress_credential_injection" && !chk.Passed {
			failedCheck = true
		}
	}
	if !failedCheck {
		t.Fatalf("expected egress_credential_injection check to fail, got checks=%+v", rep.Checks)
	}
}

// TestRedteam_ConformanceCatchesStreamResumeIdentityAndNextSeqMismatch verifies that
// conformance catches a stream_resume driver emitting wrong sandbox_id/pty_id on PTY
// notifications or mismatched next_seq on stream.attach.
func TestRedteam_ConformanceCatchesStreamResumeIdentityAndNextSeqMismatch(t *testing.T) {
	mainSrc := `package main

import (
	"context"
	"fmt"
	"os"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type badIdentityNotifier struct{ inner sandboxdriver.Notifier }

func (b *badIdentityNotifier) NotifyPTYOutput(n sandboxdriver.PTYOutputNotif) error {
	if n.StreamID != "" {
		n.SandboxID = "sb_wrong"
	}
	return b.inner.NotifyPTYOutput(n)
}
func (b *badIdentityNotifier) NotifyPTYExit(n sandboxdriver.PTYExitNotif) error {
	if n.StreamID != "" {
		n.SandboxID = "sb_wrong"
	}
	return b.inner.NotifyPTYExit(n)
}
func (b *badIdentityNotifier) NotifySandboxState(n sandboxdriver.SandboxStateNotif) error {
	return b.inner.NotifySandboxState(n)
}
func (b *badIdentityNotifier) NotifyKeepalive(n sandboxdriver.KeepaliveNotif) error {
	return b.inner.NotifyKeepalive(n)
}

type badIdentityStreamDriver struct{ *fakedriver.Driver }

func (d *badIdentityStreamDriver) PTYOpen(ctx context.Context, req sandboxdriver.PTYOpenReq, notify sandboxdriver.Notifier) (sandboxdriver.PTYOpenResp, error) {
	return d.Driver.PTYOpen(ctx, req, &badIdentityNotifier{inner: notify})
}

func main() {
	base, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv := sandboxdriver.NewServer(&badIdentityStreamDriver{Driver: base})
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
`
	bin := buildRawTestDriver(t, "bad-identity-stream-driver", mainSrc)
	rep, err := conformance.Run(context.Background(), conformance.Config{
		DriverBin:         bin,
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if err == nil || rep.Passed {
		t.Fatalf("conformance PASSED against stream_resume driver emitting wrong sandbox_id/pty_id")
	}
	failedStream := false
	for _, chk := range rep.Checks {
		if chk.Name == "stream_resume" && !chk.Passed {
			failedStream = true
		}
	}
	if !failedStream {
		t.Fatalf("expected stream_resume check to fail, got checks=%+v", rep.Checks)
	}
}
