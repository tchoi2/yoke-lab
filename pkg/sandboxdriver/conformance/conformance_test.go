package conformance_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// buildFakeDriver compiles the fake driver binary for a test.
func buildFakeDriver(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}
	return bin
}

// sleepFakeConfig returns a conformance config for a fake driver serving hot and
// cold with every optional sleep capability on, a persistent root (so a driver
// restart sees earlier state) and a fault directory. extra driver flags (for
// example a negative mutation flag) are appended.
func sleepFakeConfig(t *testing.T, bin string, extra ...string) conformance.Config {
	t.Helper()
	dir := t.TempDir()
	faultDir := filepath.Join(dir, "faults")
	if err := os.MkdirAll(faultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--isolation", "I3,I4",
		"--root", filepath.Join(dir, "root"),
		"--sleep-tiers", "hot,cold",
		"--sleep-placement-keys", "2",
		"--sleep-memory-bytes", "1048576",
		"--sleep-demote-without-resume",
		"--sleep-fsck-recovery",
		"--sleep-simulated-elapsed", "60s",
		"--sleep-fault-dir", faultDir,
	}
	return conformance.Config{
		DriverBin:         bin,
		DriverArgs:        append(args, extra...),
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           90 * time.Second,
		SleepFaultDir:     faultDir,
		ClockSleep:        time.Second,
		ClockBound:        50 * time.Millisecond,
	}
}

func sleepWarmFakeConfig(t *testing.T, bin string, extra ...string) conformance.Config {
	t.Helper()
	dir := t.TempDir()
	faultDir := filepath.Join(dir, "faults")
	if err := os.MkdirAll(faultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--isolation", "I3,I4",
		"--root", filepath.Join(dir, "root"),
		"--sleep-tiers", "hot,warm,cold",
		"--sleep-placement-keys", "2",
		"--sleep-memory-bytes", "1048576",
		"--sleep-demote-without-resume",
		"--sleep-fsck-recovery",
		"--sleep-simulated-elapsed", "60s",
		"--sleep-fault-dir", faultDir,
	}
	return conformance.Config{
		DriverBin:         bin,
		DriverArgs:        append(args, extra...),
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           90 * time.Second,
		SleepFaultDir:     faultDir,
		ClockSleep:        time.Second,
		ClockBound:        50 * time.Millisecond,
	}
}

var legacyCheckNames = []string{
	"handshake_version_compatibility",
	"sandbox_lifecycle_and_isolation",
	"c2_exec_fs_upload_download_pty",
	"git_internals_download",
	"stream_keepalive",
	"secret_env_scrubbing",
	"stream_resume",
	"named_egress_profiles",
	"egress_credential_injection",
	"proc_spawn",
}

var sleepCheckNames = []string{
	"sleep_tiers_advertisement",
	"sleep_tier_round_trip",
	"sleep_tier_unsupported_refused",
	"sleep_generation_monotonic",
	"sleep_stale_generation_refused",
	"sleep_state_errors_fail_loud",
	"sleep_demotion",
	"sleep_state_notification",
	"sleep_destroy_all_tiers",
	"sleep_warm_single_use",
	"sleep_warm_clock_step",
	"sleep_warm_durability",
	"sleep_warm_single_use_record",
}

var warmOnlyCheckNames = map[string]bool{
	"sleep_warm_single_use":        true,
	"sleep_warm_durability":        true,
	"sleep_warm_single_use_record": true,
}

func checksByName(rep conformance.Report) map[string]conformance.CheckResult {
	m := make(map[string]conformance.CheckResult, len(rep.Checks))
	for _, c := range rep.Checks {
		m[c.Name] = c
	}
	return m
}

func TestConformanceSleepTiersHotColdAgainstFakeDriver(t *testing.T) {
	bin := buildFakeDriver(t)
	rep, err := conformance.Run(t.Context(), sleepFakeConfig(t, bin))
	if err != nil || !rep.Passed {
		t.Fatalf("expected the hot+cold fake to pass every check, err=%v rep=%+v", err, rep)
	}
	if want := len(legacyCheckNames) + len(sleepCheckNames); len(rep.Checks) != want {
		t.Fatalf("expected %d checks, got %d: %+v", want, len(rep.Checks), rep.Checks)
	}
	byName := checksByName(rep)
	for _, name := range sleepCheckNames {
		c, ok := byName[name]
		if !ok {
			t.Fatalf("report lacks check %s", name)
		}
		if warmOnlyCheckNames[name] {
			if !c.Passed || !c.Skipped {
				t.Errorf("warm-only check %s on hot+cold: want Passed=true Skipped=true, got %+v", name, c)
			}
			continue
		}
		if !c.Passed || c.Skipped {
			t.Errorf("check %s: want Passed=true Skipped=false, got %+v", name, c)
		}
		t.Logf("%s: %s", name, c.Detail)
	}
}

func TestConformanceSleepTiersWarmAgainstFakeDriver(t *testing.T) {
	bin := buildFakeDriver(t)
	for _, tc := range []struct {
		name            string
		extra           []string
		wantNodeLossStr string
	}{
		{name: "node_loss_lost", extra: nil, wantNodeLossStr: "warm_node_power_off=lost"},
		{name: "node_loss_announce_cold", extra: []string{"--sleep-warm-node-loss", "announce-cold"}, wantNodeLossStr: "warm_node_power_off=announced-cold"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := sleepWarmFakeConfig(t, bin, tc.extra...)
			cfg.SleepTiersRequired = []string{"hot", "warm", "cold"}
			rep, err := conformance.Run(t.Context(), cfg)
			if err != nil || !rep.Passed {
				t.Fatalf("expected hot+warm+cold fake to pass every check, err=%v rep=%+v", err, rep)
			}
			if want := len(legacyCheckNames) + len(sleepCheckNames); len(rep.Checks) != want {
				t.Fatalf("expected %d checks, got %d: %+v", want, len(rep.Checks), rep.Checks)
			}
			byName := checksByName(rep)
			for _, name := range sleepCheckNames {
				c, ok := byName[name]
				if !ok {
					t.Fatalf("report lacks check %s", name)
				}
				if name == "sleep_tier_unsupported_refused" {
					if !c.Passed || !c.Skipped {
						t.Errorf("check %s when all tiers advertised: want Passed=true Skipped=true, got %+v", name, c)
					}
					continue
				}
				if !c.Passed || c.Skipped {
					t.Errorf("check %s: want Passed=true Skipped=false, got %+v", name, c)
				}
				t.Logf("%s: %s", name, c.Detail)
			}
			rec := byName["sleep_warm_single_use_record"]
			if strings.Contains(rec.Detail, "held_disk_bytes=0;") {
				t.Errorf("sleep_warm_single_use_record should observe non-zero running held_disk_bytes on fake: %s", rec.Detail)
			}
			dur := byName["sleep_warm_durability"]
			if !strings.Contains(dur.Detail, tc.wantNodeLossStr) {
				t.Errorf("sleep_warm_durability detail = %q, want %q", dur.Detail, tc.wantNodeLossStr)
			}
		})
	}
}

func TestConformanceSleepTiersColdOnlyAndNoFaultHook(t *testing.T) {
	bin := buildFakeDriver(t)
	cfg := sleepFakeConfig(t, bin)
	cfg.SleepFaultDir = "" // a driver without a fault hook
	cfg.DriverArgs = append([]string(nil), cfg.DriverArgs...)
	for i, a := range cfg.DriverArgs {
		if a == "hot,cold" {
			cfg.DriverArgs[i] = "cold"
		}
	}
	cfg.SleepTiersRequired = []string{"cold"}
	rep, err := conformance.Run(t.Context(), cfg)
	if err != nil || !rep.Passed {
		t.Fatalf("expected a cold-only fake to pass, err=%v rep=%+v", err, rep)
	}
	byName := checksByName(rep)
	for _, name := range []string{"sleep_state_errors_fail_loud", "sleep_state_notification", "sleep_demotion", "sleep_warm_single_use", "sleep_warm_clock_step", "sleep_warm_durability", "sleep_warm_single_use_record"} {
		if !byName[name].Skipped || !byName[name].Passed {
			t.Errorf("check %s on a cold-only driver without a fault hook: want skipped, got %+v", name, byName[name])
		}
	}
	if !strings.Contains(byName["sleep_state_errors_fail_loud"].Detail, "needs fault hook") {
		t.Errorf("sleep_state_errors_fail_loud skip reason = %q", byName["sleep_state_errors_fail_loud"].Detail)
	}
	for _, name := range []string{"sleep_tier_round_trip", "sleep_tier_unsupported_refused", "sleep_generation_monotonic", "sleep_stale_generation_refused", "sleep_destroy_all_tiers"} {
		if byName[name].Skipped || !byName[name].Passed {
			t.Errorf("check %s: want it to run and pass, got %+v", name, byName[name])
		}
	}
}

func TestConformanceSleepTiersRequiredTierMissing(t *testing.T) {
	bin := buildFakeDriver(t)
	cfg := sleepFakeConfig(t, bin)
	cfg.SleepTiersRequired = []string{"warm"}
	rep, err := conformance.Run(t.Context(), cfg)
	if err == nil || rep.Passed {
		t.Fatalf("expected a missing required tier to fail, got err=%v passed=%v", err, rep.Passed)
	}
	if c := checksByName(rep)["sleep_tiers_advertisement"]; c.Passed || !strings.Contains(c.Error, `"warm"`) {
		t.Fatalf("sleep_tiers_advertisement should fail naming warm, got %+v", c)
	}
}

func TestConformanceSleepTiersHotWithoutClockResyncFails(t *testing.T) {
	bin := buildFakeDriver(t)
	rep, err := conformance.Run(t.Context(), sleepFakeConfig(t, bin, "--sleep-no-clock-resync"))
	if err == nil || rep.Passed {
		t.Fatalf("expected hot without clock_resync to fail, got err=%v passed=%v", err, rep.Passed)
	}
	if c := checksByName(rep)["sleep_tiers_advertisement"]; c.Passed || !strings.Contains(c.Error, "clock_resync") {
		t.Fatalf("sleep_tiers_advertisement should fail on clock_resync, got %+v", c)
	}
}

// TestConformanceSuiteTierlessFakeKeepsLegacyReport pins that a driver
// advertising no tiers gets exactly the ten legacy checks and no sleep check.
func TestConformanceSuiteTierlessFakeKeepsLegacyReport(t *testing.T) {
	bin := buildFakeDriver(t)
	rep, err := conformance.Run(t.Context(), conformance.Config{
		DriverBin:         bin,
		DriverArgs:        []string{"--isolation", "I3,I4"},
		ExpectedIsolation: "I4",
		KeepaliveInterval: 100 * time.Millisecond,
		Timeout:           45 * time.Second,
		// The fault directory is inert for a driver without tiers.
		SleepFaultDir: t.TempDir(),
	})
	if err != nil || !rep.Passed {
		t.Fatalf("tier-less fake should pass the legacy suite, err=%v rep=%+v", err, rep)
	}
	if len(rep.Checks) != len(legacyCheckNames) {
		t.Fatalf("want exactly %d legacy checks, got %d: %+v", len(legacyCheckNames), len(rep.Checks), rep.Checks)
	}
	for i, c := range rep.Checks {
		if c.Name != legacyCheckNames[i] {
			t.Fatalf("check %d = %s, want %s", i, c.Name, legacyCheckNames[i])
		}
		if strings.HasPrefix(c.Name, "sleep_") {
			t.Fatalf("unexpected sleep check %s on a tier-less driver", c.Name)
		}
	}
}

// failingChecks returns the names of failed checks, in report order.
func failingChecks(rep conformance.Report) []string {
	var out []string
	for _, c := range rep.Checks {
		if !c.Passed {
			out = append(out, c.Name)
		}
	}
	return out
}

// requireMutationKilled runs the conformance suite against the fake with one
// negative mutation flag and requires the named check to fail with the expected
// reason, while every legacy check still passes (the mutation breaks a sleep
// rule only).
func requireMutationKilled(t *testing.T, flag, check, reason string) {
	t.Helper()
	bin := buildFakeDriver(t)
	rep, err := conformance.Run(t.Context(), sleepFakeConfig(t, bin, flag))
	if err == nil || rep.Passed {
		t.Fatalf("mutation %s was not caught: err=%v passed=%v", flag, err, rep.Passed)
	}
	byName := checksByName(rep)
	got, ok := byName[check]
	if !ok {
		t.Fatalf("report lacks check %s", check)
	}
	if got.Passed || got.Skipped {
		t.Fatalf("mutation %s: check %s should fail, got %+v (failing: %v)", flag, check, got, failingChecks(rep))
	}
	if !strings.Contains(got.Error, reason) {
		t.Fatalf("mutation %s: check %s failed for the wrong reason: %q (want it to mention %q)", flag, check, got.Error, reason)
	}
	for _, name := range legacyCheckNames {
		if !byName[name].Passed {
			t.Errorf("mutation %s broke legacy check %s: %+v", flag, name, byName[name])
		}
	}
	t.Logf("mutation %s killed by %s: %s (all failing checks: %v)", flag, check, got.Error, failingChecks(rep))
}

func TestConformanceSleepTiersFailsOnSubstituteTier(t *testing.T) {
	requireMutationKilled(t, "--fault-substitute-tier", "sleep_tier_round_trip", "does not equal requested tier")
}

func TestConformanceSleepTiersFailsOnReuseGeneration(t *testing.T) {
	requireMutationKilled(t, "--fault-reuse-generation", "sleep_generation_monotonic", "was already minted")
}

func TestConformanceSleepTiersFailsOnSilentFreshSandbox(t *testing.T) {
	requireMutationKilled(t, "--fault-silent-fresh-sandbox", "sleep_state_errors_fail_loud", "want sandbox suspended state lost")
}

func TestConformanceSleepTiersFailsOnRepairWithoutOptIn(t *testing.T) {
	requireMutationKilled(t, "--fault-repair-without-optin", "sleep_state_errors_fail_loud", "unclean-shutdown repair the request did not allow")
}

func TestConformanceSleepTiersFailsOnDestroyKeepsGeneration(t *testing.T) {
	requireMutationKilled(t, "--fault-destroy-keeps-generation", "sleep_destroy_all_tiers", "after a driver restart")
}

func TestConformanceSleepTiersFailsOnDemoteIgnoresExpectedGeneration(t *testing.T) {
	requireMutationKilled(t, "--fault-demote-ignores-expected-generation", "sleep_demotion", "expected_filesystem_generation_id")
}

func requireWarmMutationKilled(t *testing.T, flag, check, reason string) {
	t.Helper()
	bin := buildFakeDriver(t)
	rep, err := conformance.Run(t.Context(), sleepWarmFakeConfig(t, bin, flag))
	if err == nil || rep.Passed {
		t.Fatalf("warm mutation %s was not caught: err=%v passed=%v", flag, err, rep.Passed)
	}
	byName := checksByName(rep)
	got, ok := byName[check]
	if !ok {
		t.Fatalf("report lacks check %s", check)
	}
	if got.Passed || got.Skipped {
		t.Fatalf("warm mutation %s: check %s should fail, got %+v (failing: %v)", flag, check, got, failingChecks(rep))
	}
	if !strings.Contains(got.Error, reason) {
		t.Fatalf("warm mutation %s: check %s failed for the wrong reason: %q (want it to mention %q)", flag, check, got.Error, reason)
	}
	for _, name := range legacyCheckNames {
		if !byName[name].Passed {
			t.Errorf("warm mutation %s broke legacy check %s: %+v", flag, name, byName[name])
		}
	}
	t.Logf("warm mutation %s killed by %s: %s (all failing checks: %v)", flag, check, got.Error, failingChecks(rep))
}

func TestConformanceSleepTiersFailsOnWarmMultiRestore(t *testing.T) {
	requireWarmMutationKilled(t, "--fault-warm-multi-restore", "sleep_warm_single_use", "want sandbox suspended state lost")
}

func TestConformanceSleepTiersFailsOnSkipClockStep(t *testing.T) {
	requireWarmMutationKilled(t, "--fault-skip-clock-step", "sleep_warm_clock_step", "exceeds bound")
	t.Run("hot_only", func(t *testing.T) {
		requireMutationKilled(t, "--fault-skip-clock-step", "sleep_warm_clock_step", "exceeds bound")
	})
}

// TestConformanceSleepTiersDemotionFenceGatedOnCapability verifies that a
// pre-fence driver advertising demote_without_resume without demotion_fence
// still passes sleep_demotion (fence checks are gated on demotion_fence),
// while advertising demotion_fence=true enforces the fence.
func TestConformanceSleepTiersDemotionFenceGatedOnCapability(t *testing.T) {
	bin := buildFakeDriver(t)
	rep, err := conformance.Run(t.Context(), sleepFakeConfig(t, bin, "--sleep-no-demotion-fence", "--fault-demote-ignores-expected-generation"))
	if err != nil || !rep.Passed {
		t.Fatalf("expected pre-fence driver (demotion_fence=false) to pass sleep_demotion with fence checks gated, err=%v rep=%+v", err, rep)
	}
	byName := checksByName(rep)
	adv := byName["sleep_tiers_advertisement"]
	if !adv.Passed || !strings.Contains(adv.Detail, "demotion_fence=false") {
		t.Fatalf("sleep_tiers_advertisement should report demotion_fence=false, got %+v", adv)
	}
	dem := byName["sleep_demotion"]
	if !dem.Passed || dem.Skipped || !strings.Contains(dem.Detail, "demotion_fence not advertised") {
		t.Fatalf("sleep_demotion should pass with fence checks skipped when demotion_fence=false, got %+v", dem)
	}
}

// TestConformanceSleepTiersRequiredButNotAdvertisedFails pins that requiring tiers
// from a driver that advertises none fails, instead of passing as a legacy run.
func TestConformanceSleepTiersRequiredButNotAdvertisedFails(t *testing.T) {
	bin := buildFakeDriver(t)
	rep, err := conformance.Run(t.Context(), conformance.Config{
		DriverBin:          bin,
		DriverArgs:         []string{"--isolation", "I3,I4"},
		ExpectedIsolation:  "I4",
		KeepaliveInterval:  100 * time.Millisecond,
		Timeout:            45 * time.Second,
		SleepTiersRequired: []string{"hot", "cold"},
	})
	if err == nil || rep.Passed {
		t.Fatalf("required tiers with no advertisement must fail, got err=%v passed=%v", err, rep.Passed)
	}
	if got := failingChecks(rep); len(got) != 1 || got[0] != "sleep_tiers_advertisement" {
		t.Fatalf("want exactly sleep_tiers_advertisement failing, got %v", got)
	}
	c := checksByName(rep)["sleep_tiers_advertisement"]
	if !strings.Contains(c.Error, "advertises no sleep_tiers") || !strings.Contains(c.Error, "hot") {
		t.Fatalf("unexpected failure text %q", c.Error)
	}
	if len(rep.Checks) != len(legacyCheckNames)+1 {
		t.Fatalf("want legacy checks plus the advertisement failure, got %d checks", len(rep.Checks))
	}
}
