package remote_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func TestRemoteProviderAttestationProvenanceEnforcement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bin := buildFakeDriverBin(t)

	// 1. Invalid RequireAttestationSource fails closed in NewProvider.
	for _, bad := range []string{"bogus", " control_plane ", "CONTROL_PLANE", "driver_probe\n"} {
		if _, err := remote.NewProvider(remote.Config{
			DriverBin:                bin,
			MinIsolation:             "I4",
			RequireAttestationSource: bad,
			DisableKeepalive:         true,
		}); !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Errorf("NewProvider(RequireAttestationSource=%q): want ErrInvalidSpec, got %v", bad, err)
		}
	}

	// 2. Default ("") accepts absent, driver_probe, and control_plane.
	for _, src := range []string{"", sandboxdriver.AttestationSourceDriverProbe, sandboxdriver.AttestationSourceControlPlane} {
		t.Run("default_accepts_"+src, func(t *testing.T) {
			args := []string{"--isolation", "I4"}
			if src != "" {
				args = append(args, "--attestation-source", src)
			}
			prov, err := remote.NewProvider(remote.Config{
				DriverBin:        bin,
				DriverArgs:       args,
				MinIsolation:     "I4",
				DisableKeepalive: true,
			})
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
			defer func() { _ = prov.Close() }()

			sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
			if err != nil {
				t.Fatalf("CreateSandbox(src=%q): %v", src, err)
			}
			if src == "" && sb.Attestation != nil {
				t.Fatalf("expected nil Attestation, got %+v", sb.Attestation)
			}
			if src != "" && (sb.Attestation == nil || sb.Attestation.Source != src) {
				t.Fatalf("expected Attestation.Source=%q, got %+v", src, sb.Attestation)
			}
			rec, ok := prov.PolicyRecord(sb.SandboxID)
			if !ok || rec.AttestationSource != src || !rec.Zone1DiffGateAuthoritative {
				t.Fatalf("unexpected PolicyRecord: ok=%v rec=%+v", ok, rec)
			}
		})
	}

	// 3. RequireAttestationSource="driver_probe": rejects absent (and reaps!), accepts driver_probe and control_plane.
	t.Run("require_driver_probe_rejects_absent_and_reaps", func(t *testing.T) {
		root := t.TempDir()
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:                bin,
			DriverArgs:               []string{"--root", root, "--isolation", "I4"},
			MinIsolation:             "I4",
			RequireAttestationSource: sandboxdriver.AttestationSourceDriverProbe,
			DisableKeepalive:         true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = prov.Close() }()

		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			SandboxID:    "sb_reap_missing_att",
			MinIsolation: "I4",
		}); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
			t.Fatalf("CreateSandbox(absent att): want ErrInsufficientIsolation, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(root, "sb_reap_missing_att")); !os.IsNotExist(statErr) {
			t.Fatalf("expected rejected sandbox to be reaped immediately, statErr=%v", statErr)
		}
	})

	// 4. RequireAttestationSource="control_plane": rejects driver_probe on CreateSandbox AND Launch (and reaps!).
	t.Run("require_control_plane_rejects_driver_probe_and_reaps", func(t *testing.T) {
		root := t.TempDir()
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:                bin,
			DriverArgs:               []string{"--root", root, "--isolation", "I4", "--attestation-source", "driver_probe"},
			MinIsolation:             "I4",
			RequireAttestationSource: sandboxdriver.AttestationSourceControlPlane,
			DisableKeepalive:         true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = prov.Close() }()

		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			SandboxID:    "sb_reap_driver_probe",
			MinIsolation: "I4",
		}); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
			t.Fatalf("CreateSandbox(driver_probe for control_plane): want ErrInsufficientIsolation, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(root, "sb_reap_driver_probe")); !os.IsNotExist(statErr) {
			t.Fatalf("expected rejected sandbox to be reaped immediately, statErr=%v", statErr)
		}

		if _, err := prov.Launch(ctx, sandbox.LaunchSpec{MinIsolation: "I4"}, []string{"/bin/sh", "-c", "echo hi"}); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
			t.Fatalf("Launch(driver_probe for control_plane): want ErrInsufficientIsolation, got %v", err)
		}
		entries, err := os.ReadDir(root)
		if err != nil || len(entries) != 0 {
			t.Fatalf("Launch must not leave orphaned sandboxes after attestation failure: entries=%d err=%v", len(entries), err)
		}
	})

	// 5. RequireAttestationSource="control_plane": PollStatus downgrading to driver_probe or malformed -> StateUnknown + error!
	for _, tc := range []struct {
		name      string
		statusSrc string
	}{
		{"downgrade_to_driver_probe", "driver_probe"},
		{"malformed_status_source", "invalid_source"},
	} {
		t.Run("poll_status_"+tc.name, func(t *testing.T) {
			prov, err := remote.NewProvider(remote.Config{
				DriverBin: bin,
				DriverArgs: []string{
					"--isolation", "I4",
					"--no-push-state",
					"--attestation-source", "control_plane",
					"--fault-status-attestation-source", tc.statusSrc,
				},
				MinIsolation:             "I4",
				RequireAttestationSource: sandboxdriver.AttestationSourceControlPlane,
				DisableKeepalive:         true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = prov.Close() }()

			sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
			if err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}
			if sb.Attestation == nil || sb.Attestation.Source != sandboxdriver.AttestationSourceControlPlane {
				t.Fatalf("unexpected initial attestation: %+v", sb.Attestation)
			}

			ev, pollErr := prov.PollStatus(ctx, sb.SandboxID)
			if pollErr == nil {
				t.Fatalf("expected PollStatus error for %s", tc.name)
			}
			if ev.State != sandboxdriver.StateUnknown || prov.SandboxState(sb.SandboxID) != sandboxdriver.StateUnknown {
				t.Fatalf("PollStatus(%s): want StateUnknown, got ev=%q cached=%q",
					tc.name, ev.State, prov.SandboxState(sb.SandboxID))
			}
		})
	}

	// 6. Malformed attestation on CreateSandbox fails closed AND immediately reaps orphan sandbox!
	t.Run("malformed_create_attestation_reaps_orphan", func(t *testing.T) {
		root := t.TempDir()
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:                bin,
			DriverArgs:               []string{"--root", root, "--isolation", "I4", "--attestation-source", "corrupt_source"},
			MinIsolation:             "I4",
			RequireAttestationSource: sandboxdriver.AttestationSourceControlPlane,
			DisableKeepalive:         true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = prov.Close() }()

		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			SandboxID:    "sb_malformed_att",
			MinIsolation: "I4",
		}); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
			t.Fatalf("CreateSandbox(malformed att): want ErrInsufficientIsolation, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(root, "sb_malformed_att")); !os.IsNotExist(statErr) {
			t.Fatalf("expected malformed-attestation sandbox to be reaped, statErr=%v", statErr)
		}
	})
}

func TestRemoteProviderNamedEgressProfilesCapabilityGating(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Whitespace-only or control-char EgressProfile fails closed with ErrInvalidParams BEFORE sandbox.create.
	t.Run("invalid_egress_profile_rejected_before_create", func(t *testing.T) {
		baseDrv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		var createCalls atomic.Int32
		h := &mockHandler{
			Driver: baseDrv,
			onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
				createCalls.Add(1)
				return baseDrv.CreateSandbox(ctx, req, notify)
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I4"})
		defer cleanup()

		for _, bad := range []string{"   ", "\t", " offline", "bad\nprofile", "bad\x00profile"} {
			if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
				MinIsolation: "I4",
				Network:      sandboxdriver.NetworkConfig{EgressProfile: bad},
			}); !errors.Is(err, remote.ErrInvalidParams) {
				t.Errorf("CreateSandbox(EgressProfile=%q): want ErrInvalidParams, got %v", bad, err)
			}
		}
		if createCalls.Load() != 0 {
			t.Fatalf("invalid egress_profile must fail BEFORE sandbox.create, got %d calls", createCalls.Load())
		}
	})

	// 2. Driver without NamedEgressProfiles fails closed BEFORE sandbox.create.
	t.Run("unsupported_driver_rejected_before_create", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.DisableNamedEgressProfiles = true
		baseDrv, err := fakedriver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var createCalls atomic.Int32
		h := &mockHandler{
			Driver: baseDrv,
			onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
				createCalls.Add(1)
				return baseDrv.CreateSandbox(ctx, req, notify)
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I4"})
		defer cleanup()

		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "package-install"},
		}); !errors.Is(err, remote.ErrNotSupported) {
			t.Fatalf("CreateSandbox with unsupported named_egress_profiles: want ErrNotSupported, got %v", err)
		}
		if _, err := prov.Launch(ctx, sandbox.LaunchSpec{
			MinIsolation: "I4",
			Network:      sandbox.NetworkSpec{EgressProfile: "package-install"},
		}, []string{"/bin/sh", "-c", "echo hi"}); !errors.Is(err, remote.ErrNotSupported) {
			t.Fatalf("Launch with unsupported named_egress_profiles: want ErrNotSupported, got %v", err)
		}
		if createCalls.Load() != 0 {
			t.Fatalf("expected 0 sandbox.create calls when driver lacks named_egress_profiles, got %d", createCalls.Load())
		}
	})

	// 3. Launch wires EgressProfile and keeps AllowedDomains strictly separate.
	t.Run("launch_forwards_egress_profile_separate_from_allowed_domains", func(t *testing.T) {
		baseDrv, err := fakedriver.New(fakedriver.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		var captured sandboxdriver.NetworkConfig
		h := &mockHandler{
			Driver: baseDrv,
			onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
				captured = req.Network
				return baseDrv.CreateSandbox(ctx, req, notify)
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I4"})
		defer cleanup()

		// Launch with VirtualHosts ONLY -> EgressProfile MUST remain empty (never silently translated!).
		h1, err := prov.Launch(ctx, sandbox.LaunchSpec{
			MinIsolation: "I4",
			Network: sandbox.NetworkSpec{
				VirtualHosts: []string{"api.example.com"},
			},
		}, []string{"/bin/sh", "-c", "echo ok"})
		if err != nil {
			t.Fatalf("Launch(VirtualHosts only): %v", err)
		}
		if _, err := h1.Wait(ctx); err != nil {
			t.Fatal(err)
		}
		if captured.EgressProfile != "" || len(captured.AllowedDomains) != 1 || captured.AllowedDomains[0] != "api.example.com" {
			t.Fatalf("VirtualHosts must stay separate from EgressProfile: got %+v", captured)
		}

		// Launch with EgressProfile + VirtualHosts -> both preserved independently.
		h2, err := prov.Launch(ctx, sandbox.LaunchSpec{
			MinIsolation: "I4",
			Network: sandbox.NetworkSpec{
				EgressProfile: "git-pr",
				VirtualHosts:  []string{"api.example.com"},
			},
		}, []string{"/bin/sh", "-c", "echo ok"})
		if err != nil {
			t.Fatalf("Launch(EgressProfile + VirtualHosts): %v", err)
		}
		if _, err := h2.Wait(ctx); err != nil {
			t.Fatal(err)
		}
		if captured.EgressProfile != "git-pr" || len(captured.AllowedDomains) != 1 {
			t.Fatalf("expected EgressProfile=git-pr and AllowedDomains=[api.example.com], got %+v", captured)
		}
	})
}

func TestRemoteProviderDelegatedEgressCredentialInjectionAndPolicyRecord(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Default posture: local_broker; requesting delegated without AllowDelegatedEgressCredentials fails BEFORE create.
	t.Run("requires_operator_opt_in_before_create", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.EnableEgressCredentialInjection = true
		cfg.PathPolicy = sandboxdriver.PathPolicyEnforced
		baseDrv, err := fakedriver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var createCalls atomic.Int32
		h := &mockHandler{
			Driver: baseDrv,
			onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
				createCalls.Add(1)
				return baseDrv.CreateSandbox(ctx, req, notify)
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{
			MinIsolation:                    "I4",
			AllowDelegatedEgressCredentials: false, // default
		})
		defer cleanup()

		// Delegated request fails closed BEFORE sandbox.create!
		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network:      sandboxdriver.NetworkConfig{DelegateEgressCredentials: true},
		}); !errors.Is(err, remote.ErrNotSupported) {
			t.Fatalf("delegated without operator opt-in: want ErrNotSupported, got %v", err)
		}
		if createCalls.Load() != 0 {
			t.Fatalf("expected 0 sandbox.create calls without AllowDelegatedEgressCredentials, got %d", createCalls.Load())
		}

		// Default non-delegated request succeeds and records local_broker + Zone1DiffGateAuthoritative=true.
		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
		if err != nil {
			t.Fatalf("CreateSandbox default: %v", err)
		}
		rec, ok := prov.PolicyRecord(sb.SandboxID)
		if !ok {
			t.Fatalf("missing PolicyRecord for %s", sb.SandboxID)
		}
		if rec.EgressCredentialBoundary != remote.EgressCredentialBoundaryLocalBroker ||
			rec.DriverPathPolicy != sandboxdriver.PathPolicyEnforced ||
			!rec.Zone1DiffGateAuthoritative {
			t.Fatalf("unexpected default PolicyRecord: %+v", rec)
		}
	})

	// 2. Operator opt-in set, but driver does NOT advertise egress_credential_injection -> fails closed BEFORE create.
	t.Run("requires_driver_capability_before_create", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.EnableEgressCredentialInjection = false
		baseDrv, err := fakedriver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var createCalls atomic.Int32
		h := &mockHandler{
			Driver: baseDrv,
			onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
				createCalls.Add(1)
				return baseDrv.CreateSandbox(ctx, req, notify)
			},
		}
		prov, cleanup := startInProcProvider(t, h, remote.Config{
			MinIsolation:                    "I4",
			AllowDelegatedEgressCredentials: true,
		})
		defer cleanup()

		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network:      sandboxdriver.NetworkConfig{DelegateEgressCredentials: true},
		}); !errors.Is(err, remote.ErrNotSupported) {
			t.Fatalf("delegated without driver capability: want ErrNotSupported, got %v", err)
		}
		if createCalls.Load() != 0 {
			t.Fatalf("expected 0 sandbox.create calls without driver capability, got %d", createCalls.Load())
		}
	})

	// 3. Both operator opt-in and driver capability hold -> records delegated AND still scrubs secrets!
	t.Run("both_opt_in_and_capability_records_delegated_and_scrubs_secrets", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.EnableEgressCredentialInjection = true
		cfg.AttestationSource = sandboxdriver.AttestationSourceControlPlane
		cfg.PathPolicy = sandboxdriver.PathPolicyROMounts
		baseDrv, err := fakedriver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		prov, cleanup := startInProcProvider(t, baseDrv, remote.Config{
			MinIsolation:                    "I4",
			AllowDelegatedEgressCredentials: true,
			RequireAttestationSource:        sandboxdriver.AttestationSourceControlPlane,
		})
		defer cleanup()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network: sandboxdriver.NetworkConfig{
				EgressProfile:             "dev-cluster",
				DelegateEgressCredentials: true,
			},
			Env: map[string]string{
				"SAFE_DELEGATED":        "yes",
				"ANTHROPIC_API_KEY":     "secret-must-not-enter-zone3-create",
				"AWS_SECRET_ACCESS_KEY": "secret-aws-create",
			},
		})
		if err != nil {
			t.Fatalf("CreateSandbox(delegated): %v", err)
		}
		if sb.PolicyRecord.EgressCredentialBoundary != remote.EgressCredentialBoundaryDelegated ||
			sb.PolicyRecord.EgressProfile != "dev-cluster" ||
			sb.PolicyRecord.AttestationSource != sandboxdriver.AttestationSourceControlPlane ||
			sb.PolicyRecord.DriverPathPolicy != sandboxdriver.PathPolicyROMounts ||
			!sb.PolicyRecord.Zone1DiffGateAuthoritative {
			t.Fatalf("unexpected delegated PolicyRecord: %+v", sb.PolicyRecord)
		}
		rec, ok := prov.PolicyRecord(sb.SandboxID)
		if !ok || rec != sb.PolicyRecord {
			t.Fatalf("Provider.PolicyRecord mismatch: ok=%v got=%+v want=%+v", ok, rec, sb.PolicyRecord)
		}

		// Verify zero-secret env boundary still holds on exec.run and pty.open!
		ex, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := ex.Exec(ctx, executor.ExecReq{
			Argv: []string{"/bin/sh", "-c", "env"},
			Env: map[string]string{
				"OPENAI_API_KEY": "secret-must-not-enter-zone3-exec",
			},
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("Exec env: res=%+v err=%v", res, err)
		}
		if !strings.Contains(res.Stdout, "SAFE_DELEGATED=yes") {
			t.Fatalf("expected SAFE_DELEGATED=yes in sandbox env, got %q", res.Stdout)
		}
		for _, secret := range []string{"secret-must-not-enter-zone3", "secret-aws-create", "ANTHROPIC_API_KEY=", "OPENAI_API_KEY="} {
			if strings.Contains(res.Stdout, secret) {
				t.Fatalf("secret leaked into Zone 3 under delegated egress credentials: matched %q", secret)
			}
		}

		// Launch path with DelegateEgressCredentials=true also works cleanly.
		h, err := prov.Launch(ctx, sandbox.LaunchSpec{
			MinIsolation: "I4",
			Network: sandbox.NetworkSpec{
				EgressProfile:             "git-pr",
				DelegateEgressCredentials: true,
			},
			Env: map[string]string{"GITHUB_TOKEN": "ghp_must_not_enter_zone3"},
		}, []string{"/bin/sh", "-c", "env"})
		if err != nil {
			t.Fatalf("Launch(delegated): %v", err)
		}
		lres, err := h.Wait(ctx)
		if err != nil || lres.ExitCode != 0 {
			t.Fatalf("Launch Wait: res=%+v err=%v", lres, err)
		}
		if strings.Contains(lres.Stdout, "ghp_must_not_enter_zone3") || strings.Contains(lres.Stdout, "GITHUB_TOKEN=") {
			t.Fatalf("Launch(delegated) leaked secret into Zone 3")
		}
	})
}

func TestRemoteProviderInvalidPathPolicyAndGitWorkspaceCapability(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bin := buildFakeDriverBin(t)

	// 1. Invalid path_policy fails Connect/Prerequisites closed.
	t.Run("invalid_path_policy_fails_connect", func(t *testing.T) {
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:        bin,
			DriverArgs:       []string{"--isolation", "I4", "--path-policy", "bogus_policy"},
			MinIsolation:     "I4",
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = prov.Close() }()

		if _, err := prov.Connect(ctx); err == nil {
			t.Fatalf("expected Connect to fail closed on invalid capabilities.path_policy")
		}
		if rep := prov.Prerequisites(ctx); rep.Supported {
			t.Fatalf("expected Prerequisites Supported=false on invalid path_policy")
		}
	})

	// 2. SupportsGitWorkspace reflects nil (true), true, and false accurately.
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"default_true", []string{"--isolation", "I4"}, true},
		{"omitted_nil_defaults_true", []string{"--isolation", "I4", "--omit-git-workspace"}, true},
		{"explicit_false", []string{"--isolation", "I4", "--disable-git-workspace"}, false},
	} {
		t.Run("git_workspace_"+tc.name, func(t *testing.T) {
			prov, err := remote.NewProvider(remote.Config{
				DriverBin:        bin,
				DriverArgs:       tc.args,
				MinIsolation:     "I4",
				DisableKeepalive: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = prov.Close() }()

			if _, err := prov.Connect(ctx); err != nil {
				t.Fatalf("Connect: %v", err)
			}
			if got := prov.SupportsGitWorkspace(); got != tc.want {
				t.Fatalf("SupportsGitWorkspace() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRemoteProviderAttestationPointerIsolationUnderRace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := fakedriver.DefaultConfig()
	cfg.AttestationSource = sandboxdriver.AttestationSourceControlPlane
	baseDrv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	prov, cleanup := startInProcProvider(t, baseDrv, remote.Config{
		MinIsolation:             "I4",
		RequireAttestationSource: sandboxdriver.AttestationSourceControlPlane,
	})
	defer cleanup()

	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if sb.Attestation == nil || sb.Attestation.Source != sandboxdriver.AttestationSourceControlPlane {
		t.Fatalf("unexpected initial attestation: %+v", sb.Attestation)
	}

	// Mutate the returned Attestation concurrently with Provider.SandboxInstance reads.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			sb.Attestation.Source = "TAMPERED_SOURCE"
			sb.Attestation.Tier = "I0"
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			snap, ok := prov.SandboxInstance(sb.SandboxID)
			if !ok || snap.Attestation == nil {
				t.Errorf("SandboxInstance missing attestation: ok=%v snap=%+v", ok, snap)
				return
			}
			if snap.Attestation.Source != sandboxdriver.AttestationSourceControlPlane || snap.Attestation.Tier != "I4" {
				t.Errorf("caller mutation corrupted Provider tracked attestation: %+v", snap.Attestation)
				return
			}
		}
	}()
	wg.Wait()
}

func TestRemoteProviderAttestationTierValidationAndDowngrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Contradictory Tier ("I1" on I4) or malformed Tier ("I99") on CreateSandbox reaps & fails closed.
	for _, tc := range []struct {
		name string
		tier string
	}{
		{"weaker_tier_I1_on_I4", "I1"},
		{"weaker_tier_I3_on_I4", "I3"},
		{"malformed_tier_I99", "I99"},
		{"lowercase_tier_i4", "i4"},
	} {
		t.Run("create_"+tc.name, func(t *testing.T) {
			root := t.TempDir()
			cfg := fakedriver.DefaultConfig()
			cfg.RootDir = root
			baseDrv, err := fakedriver.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			h := &mockHandler{
				Driver: baseDrv,
				onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
					resp, err := baseDrv.CreateSandbox(ctx, req, notify)
					if err == nil {
						resp.Attestation = &sandboxdriver.Attestation{
							Source:     sandboxdriver.AttestationSourceControlPlane,
							Tier:       tc.tier,
							VerifiedAt: time.Now().UTC(),
						}
					}
					return resp, err
				},
			}
			prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I4"})
			defer cleanup()

			if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
				SandboxID:    "sb_bad_tier",
				MinIsolation: "I4",
			}); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
				t.Fatalf("CreateSandbox(%s): want ErrInsufficientIsolation, got %v", tc.name, err)
			}
			if _, statErr := os.Stat(filepath.Join(root, "sb_bad_tier")); !os.IsNotExist(statErr) {
				t.Fatalf("expected sandbox with bad attestation.tier to be reaped, statErr=%v", statErr)
			}
		})
	}

	// 2. PollStatus downgrading Tier I4 -> I1 or malformed Tier fails closed even when RequireAttestationSource == "".
	for _, badTier := range []string{"I1", "I3", "I99"} {
		t.Run("poll_status_downgrade_"+badTier, func(t *testing.T) {
			cfg := fakedriver.DefaultConfig()
			cfg.AttestationSource = sandboxdriver.AttestationSourceControlPlane
			baseDrv, err := fakedriver.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			h := &mockHandler{
				Driver: baseDrv,
				onStatus: func(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
					resp, err := baseDrv.SandboxStatus(ctx, req)
					if err == nil {
						resp.Attestation = &sandboxdriver.Attestation{
							Source:     sandboxdriver.AttestationSourceControlPlane,
							Tier:       badTier,
							VerifiedAt: time.Now().UTC(),
						}
					}
					return resp, err
				},
			}
			// Explicitly leave RequireAttestationSource == "" to verify unconditional tier validation.
			prov, cleanup := startInProcProvider(t, h, remote.Config{MinIsolation: "I4"})
			defer cleanup()

			sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
			if err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}
			ev, err := prov.PollStatus(ctx, sb.SandboxID)
			if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
				t.Fatalf("PollStatus(tier=%q): want ErrInsufficientIsolation, got %v", badTier, err)
			}
			if ev.State != sandboxdriver.StateUnknown || prov.SandboxState(sb.SandboxID) != sandboxdriver.StateUnknown {
				t.Fatalf("PollStatus(tier=%q): want StateUnknown, got ev=%q cached=%q", badTier, ev.State, prov.SandboxState(sb.SandboxID))
			}
		})
	}
}

func TestRemoteProviderPollStatusNilAttestationOnRunningFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := fakedriver.DefaultConfig()
	cfg.AttestationSource = sandboxdriver.AttestationSourceControlPlane
	baseDrv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	var statusMode atomic.Int32 // 0 = running with nil attestation, 1 = stopped with nil attestation
	h := &mockHandler{
		Driver: baseDrv,
		onStatus: func(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
			resp, err := baseDrv.SandboxStatus(ctx, req)
			if err != nil {
				return resp, err
			}
			resp.Attestation = nil
			if statusMode.Load() == 1 {
				resp.State = sandboxdriver.StateStopped
			} else {
				resp.State = sandboxdriver.StateRunning
			}
			return resp, nil
		},
	}
	prov, cleanup := startInProcProvider(t, h, remote.Config{
		MinIsolation:             "I4",
		RequireAttestationSource: sandboxdriver.AttestationSourceControlPlane,
	})
	defer cleanup()

	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	// Running state with omitted attestation MUST fail closed.
	ev, err := prov.PollStatus(ctx, sb.SandboxID)
	if !errors.Is(err, sandbox.ErrInsufficientIsolation) {
		t.Fatalf("PollStatus(running, att=nil): want ErrInsufficientIsolation, got %v", err)
	}
	if ev.State != sandboxdriver.StateUnknown || prov.SandboxState(sb.SandboxID) != sandboxdriver.StateUnknown {
		t.Fatalf("PollStatus(running, att=nil): want StateUnknown, got ev=%q cached=%q", ev.State, prov.SandboxState(sb.SandboxID))
	}

	// Terminal stopped state with omitted attestation is permitted.
	statusMode.Store(1)
	ev2, err := prov.PollStatus(ctx, sb.SandboxID)
	if err != nil {
		t.Fatalf("PollStatus(stopped, att=nil): unexpected error %v", err)
	}
	if ev2.State != sandboxdriver.StateStopped || prov.SandboxState(sb.SandboxID) != sandboxdriver.StateStopped {
		t.Fatalf("PollStatus(stopped, att=nil): want StateStopped, got ev=%q cached=%q", ev2.State, prov.SandboxState(sb.SandboxID))
	}
}

func TestRemoteProviderPushStateCannotOverrideAttestationFailureOrSuppressPoll(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := fakedriver.DefaultConfig()
	cfg.AttestationSource = sandboxdriver.AttestationSourceControlPlane
	baseDrv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	var statusPolls atomic.Int32
	var returnValidAtt atomic.Bool
	var pushNotify sandboxdriver.Notifier
	var notifyMu sync.Mutex

	h := &mockHandler{
		Driver: baseDrv,
		onCreate: func(ctx context.Context, req sandboxdriver.CreateSandboxReq, notify sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
			notifyMu.Lock()
			pushNotify = notify
			notifyMu.Unlock()
			return baseDrv.CreateSandbox(ctx, req, notify)
		},
		onStatus: func(ctx context.Context, req sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
			statusPolls.Add(1)
			resp, err := baseDrv.SandboxStatus(ctx, req)
			if err == nil {
				if returnValidAtt.Load() {
					resp.Attestation = &sandboxdriver.Attestation{
						Source:     sandboxdriver.AttestationSourceControlPlane,
						Tier:       "I4",
						VerifiedAt: time.Now().UTC(),
					}
				} else {
					// Downgrade attestation source to trigger attestation failure.
					resp.Attestation = &sandboxdriver.Attestation{
						Source:     sandboxdriver.AttestationSourceDriverProbe,
						Tier:       "I4",
						VerifiedAt: time.Now().UTC(),
					}
				}
			}
			return resp, err
		},
	}

	prov, cleanup := startInProcProvider(t, h, remote.Config{
		MinIsolation:             "I4",
		RequireAttestationSource: sandboxdriver.AttestationSourceControlPlane,
		PollInterval:             50 * time.Millisecond,
	})
	defer cleanup()

	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	// 1. PollStatus fails attestation -> StateUnknown.
	ev, err := prov.PollStatus(ctx, sb.SandboxID)
	if !errors.Is(err, sandbox.ErrInsufficientIsolation) || ev.State != sandboxdriver.StateUnknown {
		t.Fatalf("PollStatus downgrade: want ErrInsufficientIsolation/StateUnknown, got ev=%+v err=%v", ev, err)
	}

	// 2. Flood unattested sandbox.state(running) pushes faster than PollInterval.
	pollsBefore := statusPolls.Load()
	for i := 0; i < 12; i++ {
		notifyMu.Lock()
		n := pushNotify
		notifyMu.Unlock()
		if n != nil {
			_ = n.NotifySandboxState(sandboxdriver.SandboxStateNotif{
				SandboxID:  sb.SandboxID,
				State:      sandboxdriver.StateRunning,
				ObservedAt: time.Now().UTC(),
			})
		}
		time.Sleep(20 * time.Millisecond)
		if got := prov.SandboxState(sb.SandboxID); got != sandboxdriver.StateUnknown {
			t.Fatalf("unattested push state clobbered StateUnknown back to %q", got)
		}
	}

	// 3. Verify pollLoop STILL executed periodic sandbox.status polls despite continuous pushes.
	if statusPolls.Load() <= pollsBefore {
		t.Fatalf("continuous sandbox.state pushes suppressed pollLoop (polls before=%d after=%d)", pollsBefore, statusPolls.Load())
	}

	// 4. Subsequent valid attested PollStatus clears latch and recovers StateRunning.
	returnValidAtt.Store(true)
	evOK, err := prov.PollStatus(ctx, sb.SandboxID)
	if err != nil || evOK.State != sandboxdriver.StateRunning || prov.SandboxState(sb.SandboxID) != sandboxdriver.StateRunning {
		t.Fatalf("expected recovery after valid attested PollStatus, got ev=%+v cached=%q err=%v", evOK, prov.SandboxState(sb.SandboxID), err)
	}
}
