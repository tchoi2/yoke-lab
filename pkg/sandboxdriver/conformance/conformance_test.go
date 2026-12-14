package conformance_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver/conformance"
)

func TestConformanceSuiteAgainstCompiledFakeDriver(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}

	rep := conformance.RunGoTest(t, conformance.Config{
		DriverBin:         bin,
		DriverArgs:        []string{"--isolation", "I3,I4"},
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if !rep.Passed {
		t.Fatalf("expected conformance report Passed=true, got %+v", rep)
	}
	if len(rep.Checks) != 10 {
		t.Fatalf("expected 10 conformance checks, got %d", len(rep.Checks))
	}
	byName := make(map[string]conformance.CheckResult, len(rep.Checks))
	for _, c := range rep.Checks {
		byName[c.Name] = c
	}
	if byName["stream_resume"].Skipped || !byName["stream_resume"].Passed {
		t.Fatalf("expected stream_resume to run and pass on default fake driver, got %+v", byName["stream_resume"])
	}
	if byName["named_egress_profiles"].Skipped || !byName["named_egress_profiles"].Passed {
		t.Fatalf("expected named_egress_profiles to run and pass on default fake driver, got %+v", byName["named_egress_profiles"])
	}
	if !byName["egress_credential_injection"].Skipped || !byName["egress_credential_injection"].Passed {
		t.Fatalf("expected egress_credential_injection to skip cleanly on default fake driver, got %+v", byName["egress_credential_injection"])
	}
	if byName["proc_spawn"].Skipped || !byName["proc_spawn"].Passed {
		t.Fatalf("expected proc_spawn to run and pass on default fake driver, got %+v", byName["proc_spawn"])
	}
}

func TestConformanceSuiteWithAllOptionalCapabilitiesEnabled(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}

	rep := conformance.RunGoTest(t, conformance.Config{
		DriverBin: bin,
		DriverArgs: []string{
			"--isolation", "I3,I4",
			"--attestation-source", "control_plane",
			"--path-policy", "enforced",
			"--enable-egress-credential-injection",
		},
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if !rep.Passed {
		t.Fatalf("expected Passed=true, got %+v", rep)
	}
	for _, chk := range rep.Checks {
		if chk.Skipped {
			t.Errorf("expected 0 skipped checks when all capabilities enabled, but %s was skipped: %s", chk.Name, chk.Detail)
		}
	}
}

func TestConformanceSuiteWithGitWorkspaceExplicitlyDisabled(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}

	rep, err := conformance.Run(t.Context(), conformance.Config{
		DriverBin:         bin,
		DriverArgs:        []string{"--isolation", "I3,I4", "--disable-git-workspace"},
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if err != nil || !rep.Passed {
		t.Fatalf("expected git_workspace=false honest driver to pass conformance, got err=%v rep=%+v", err, rep)
	}
	foundSkip := false
	for _, chk := range rep.Checks {
		if chk.Name == "git_internals_download" && chk.Skipped && chk.Passed {
			foundSkip = true
		}
	}
	if !foundSkip {
		t.Fatalf("expected git_internals_download to be skipped cleanly when git_workspace=false, got %+v", rep.Checks)
	}
}

func TestConformanceSuiteLegacyV1HandlerPassesUnmodified(t *testing.T) {
	tmp := t.TempDir()
	// Compile a pure legacy v1 driver implementing ONLY the original 18 Handler methods
	// (no StreamResumeHandler, nil GitWorkspace, empty PathPolicy, all new caps false).
	mainSrc := `package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type legacyDriver struct {
	inner *fakedriver.Driver
}

func (d *legacyDriver) Handshake(_ context.Context, req sandboxdriver.HandshakeReq) (sandboxdriver.HandshakeResp, error) {
	if strings.TrimSpace(req.ProtocolVersion) != sandboxdriver.ProtocolVersion {
		return sandboxdriver.HandshakeResp{}, sandboxdriver.ErrUnsupportedVersion
	}
	return sandboxdriver.HandshakeResp{
		ProtocolVersion: sandboxdriver.ProtocolVersion,
		Name:            "legacy-v1-driver",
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
func (d *legacyDriver) CreateSandbox(ctx context.Context, req sandboxdriver.CreateSandboxReq, n sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	return d.inner.CreateSandbox(ctx, req, n)
}
func (d *legacyDriver) SandboxStatus(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
	return d.inner.SandboxStatus(ctx, req)
}
func (d *legacyDriver) DestroySandbox(ctx context.Context, req sandboxdriver.DestroySandboxReq) (sandboxdriver.DestroySandboxResp, error) {
	return d.inner.DestroySandbox(ctx, req)
}
func (d *legacyDriver) SuspendSandbox(ctx context.Context, req sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	return d.inner.SuspendSandbox(ctx, req)
}
func (d *legacyDriver) ResumeSandbox(ctx context.Context, req sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
	return d.inner.ResumeSandbox(ctx, req)
}
func (d *legacyDriver) ExecRun(ctx context.Context, req sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) {
	return d.inner.ExecRun(ctx, req)
}
func (d *legacyDriver) FSRead(ctx context.Context, req sandboxdriver.FSReadReq) (sandboxdriver.FSReadResp, error) {
	return d.inner.FSRead(ctx, req)
}
func (d *legacyDriver) FSWrite(ctx context.Context, req sandboxdriver.FSWriteReq) (sandboxdriver.FSWriteResp, error) {
	return d.inner.FSWrite(ctx, req)
}
func (d *legacyDriver) FSEdit(ctx context.Context, req sandboxdriver.FSEditReq) (sandboxdriver.FSEditResp, error) {
	return d.inner.FSEdit(ctx, req)
}
func (d *legacyDriver) FSUpload(ctx context.Context, req sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error) {
	return d.inner.FSUpload(ctx, req)
}
func (d *legacyDriver) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	return d.inner.FSDownload(ctx, req)
}
func (d *legacyDriver) PTYOpen(ctx context.Context, req sandboxdriver.PTYOpenReq, n sandboxdriver.Notifier) (sandboxdriver.PTYOpenResp, error) {
	return d.inner.PTYOpen(ctx, req, n)
}
func (d *legacyDriver) PTYWrite(ctx context.Context, req sandboxdriver.PTYWriteReq) (sandboxdriver.PTYWriteResp, error) {
	return d.inner.PTYWrite(ctx, req)
}
func (d *legacyDriver) PTYResize(ctx context.Context, req sandboxdriver.PTYResizeReq) (sandboxdriver.PTYResizeResp, error) {
	return d.inner.PTYResize(ctx, req)
}
func (d *legacyDriver) PTYClose(ctx context.Context, req sandboxdriver.PTYCloseReq) (sandboxdriver.PTYCloseResp, error) {
	return d.inner.PTYClose(ctx, req)
}
func (d *legacyDriver) Keepalive(ctx context.Context, req sandboxdriver.KeepaliveReq) (sandboxdriver.KeepaliveResp, error) {
	return d.inner.Keepalive(ctx, req)
}
func (d *legacyDriver) Close() error { return d.inner.Close() }

func main() {
	cfg := fakedriver.DefaultConfig()
	cfg.DisableStreamResume = true
	base, err := fakedriver.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv := sandboxdriver.NewServer(&legacyDriver{inner: base})
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
`
	srcPath := filepath.Join(tmp, "main.go")
	if err := writeTestFile(srcPath, mainSrc); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(tmp, "legacy-driver")
	build := exec.Command("go", "build", "-o", bin, srcPath)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build legacy driver: %v\n%s", err, string(out))
	}

	rep, err := conformance.Run(t.Context(), conformance.Config{
		DriverBin:         bin,
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
	})
	if err != nil || !rep.Passed {
		t.Fatalf("expected legacy v1 driver to pass conformance 100%%, got err=%v rep=%+v", err, rep)
	}
	byName := make(map[string]conformance.CheckResult, len(rep.Checks))
	for _, c := range rep.Checks {
		byName[c.Name] = c
	}
	for _, core := range []string{
		"handshake_version_compatibility",
		"sandbox_lifecycle_and_isolation",
		"c2_exec_fs_upload_download_pty",
		"git_internals_download",
		"stream_keepalive",
		"secret_env_scrubbing",
	} {
		if !byName[core].Passed || byName[core].Skipped {
			t.Errorf("core check %s on legacy driver: want Passed=true Skipped=false, got %+v", core, byName[core])
		}
	}
	for _, opt := range []string{"stream_resume", "named_egress_profiles", "egress_credential_injection", "proc_spawn"} {
		if !byName[opt].Passed || !byName[opt].Skipped {
			t.Errorf("optional check %s on legacy driver: want Passed=true Skipped=true, got %+v", opt, byName[opt])
		}
	}
}

func TestConformanceSuiteFailsOnInvalidPathPolicyAndAttestation(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}

	t.Run("invalid_path_policy", func(t *testing.T) {
		rep, err := conformance.Run(t.Context(), conformance.Config{
			DriverBin:         bin,
			DriverArgs:        []string{"--isolation", "I4", "--path-policy", "invalid_policy"},
			ExpectedIsolation: "I4",
			KeepaliveInterval: 100 * time.Millisecond,
			Timeout:           30 * time.Second,
		})
		if err == nil || rep.Passed {
			t.Fatalf("conformance passed despite invalid capabilities.path_policy: %+v", rep)
		}
	})

	t.Run("invalid_attestation_source", func(t *testing.T) {
		rep, err := conformance.Run(t.Context(), conformance.Config{
			DriverBin:         bin,
			DriverArgs:        []string{"--isolation", "I4", "--attestation-source", "corrupt_source"},
			ExpectedIsolation: "I4",
			KeepaliveInterval: 100 * time.Millisecond,
			Timeout:           30 * time.Second,
		})
		if err == nil || rep.Passed {
			t.Fatalf("conformance passed despite invalid attestation.source: %+v", rep)
		}
	})
}

func TestConformanceSuiteWithCustomEgressProfiles(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}

	rep, err := conformance.Run(t.Context(), conformance.Config{
		DriverBin: bin,
		DriverArgs: []string{
			"--isolation", "I3,I4",
			"--egress-profiles", "git-ro=my-git-ro@3,my-pkgs;offline=",
			"--enable-egress-credential-injection",
		},
		ExpectedIsolation:  "I4",
		KnownEgressProfile: "git-ro",
		KeepaliveInterval:  100 * time.Millisecond,
		Timeout:            45 * time.Second,
	})
	if err != nil || !rep.Passed {
		t.Fatalf("conformance with custom --egress-profiles failed: err=%v rep=%+v", err, rep)
	}
	byName := make(map[string]conformance.CheckResult, len(rep.Checks))
	for _, c := range rep.Checks {
		byName[c.Name] = c
	}
	if byName["named_egress_profiles"].Skipped || !byName["named_egress_profiles"].Passed {
		t.Fatalf("named_egress_profiles check failed: %+v", byName["named_egress_profiles"])
	}
	if byName["egress_credential_injection"].Skipped || !byName["egress_credential_injection"].Passed {
		t.Fatalf("egress_credential_injection check failed: %+v", byName["egress_credential_injection"])
	}
}

func writeTestFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}
