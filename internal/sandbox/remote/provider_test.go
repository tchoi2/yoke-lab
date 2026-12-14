package remote_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func buildFakeDriverBin(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/yoke-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}
	return bin
}

func TestRemoteProviderIsolationFailClosedI3AndI4(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bin := buildFakeDriverBin(t)

	// 1. Handshake reports max I2 when placement requires I3 -> fails closed with ErrInsufficientIsolation.
	t.Run("handshake_i2_rejected_for_i3_min", func(t *testing.T) {
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:        bin,
			DriverArgs:       []string{"--isolation", "I2"},
			MinIsolation:     "I3",
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		t.Cleanup(func() { _ = prov.Close() })

		prereqs := prov.Prerequisites(ctx)
		if prereqs.Supported {
			t.Fatalf("expected Prerequisites Supported=false for I2 driver when I3 required")
		}
		if _, err := prov.Connect(ctx); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
			t.Fatalf("Connect: want sandbox.ErrInsufficientIsolation, got %v", err)
		}
		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
			t.Fatalf("CreateSandbox: want sandbox.ErrInsufficientIsolation, got %v", err)
		}
	})

	// 2. Handshake reports max I3 when placement requires I4 -> fails closed with ErrInsufficientIsolation.
	t.Run("handshake_i3_rejected_for_i4_min", func(t *testing.T) {
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:        bin,
			DriverArgs:       []string{"--isolation", "I3"},
			MinIsolation:     "I4",
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		t.Cleanup(func() { _ = prov.Close() })

		if _, err := prov.Launch(ctx, sandbox.LaunchSpec{MinIsolation: "I4"}, []string{"/bin/sh", "-c", "echo hi"}); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
			t.Fatalf("Launch(I4 on I3 driver): want sandbox.ErrInsufficientIsolation, got %v", err)
		}
	})

	// 3. Driver advertises I4 at handshake but sandbox.create cheats and reports realized I2 ->
	//    Zone 1 MUST fail closed with ErrInsufficientIsolation AND immediately destroy the created sandbox!
	t.Run("create_realized_i2_rejected_and_destroyed", func(t *testing.T) {
		rootDir := t.TempDir()
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:        bin,
			DriverArgs:       []string{"--root", rootDir, "--isolation", "I3,I4", "--reported-isolation", "I2"},
			MinIsolation:     "I3",
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		t.Cleanup(func() { _ = prov.Close() })

		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			SandboxID:    "sb_must_be_destroyed",
			MinIsolation: "I3",
		}); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
			t.Fatalf("CreateSandbox(realized I2): want sandbox.ErrInsufficientIsolation, got %v", err)
		}
		// Verify partially created sandbox directory was immediately destroyed.
		if _, statErr := os.Stat(filepath.Join(rootDir, "sb_must_be_destroyed")); !os.IsNotExist(statErr) {
			t.Fatalf("expected partially created sandbox dir to be destroyed, statErr=%v", statErr)
		}
	})

	// 4. Driver advertises I4 at handshake but sandbox.create reports realized I3 when I4 is required ->
	//    fails closed with ErrInsufficientIsolation and destroys sandbox!
	t.Run("create_realized_i3_rejected_for_i4_min", func(t *testing.T) {
		rootDir := t.TempDir()
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:        bin,
			DriverArgs:       []string{"--root", rootDir, "--isolation", "I3,I4", "--reported-isolation", "I3"},
			MinIsolation:     "I4",
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		t.Cleanup(func() { _ = prov.Close() })

		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			SandboxID:    "sb_i3_not_i4",
			MinIsolation: "I4",
		}); !errors.Is(err, sandbox.ErrInsufficientIsolation) {
			t.Fatalf("CreateSandbox(realized I3 for I4): want sandbox.ErrInsufficientIsolation, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(rootDir, "sb_i3_not_i4")); !os.IsNotExist(statErr) {
			t.Fatalf("expected partially created I3 sandbox to be destroyed, statErr=%v", statErr)
		}
	})
}

func TestRemoteProviderStatusUnreadableReturnsUnknownNeverRunning(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bin := buildFakeDriverBin(t)

	for _, tc := range []struct {
		name string
		flag string
	}{
		{"rpc_error", "--fault-status-error"},
		{"malformed_state", "--fault-status-malformed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prov, err := remote.NewProvider(remote.Config{
				DriverBin:        bin,
				DriverArgs:       []string{"--isolation", "I4", "--no-push-state", tc.flag},
				MinIsolation:     "I4",
				PollInterval:     40 * time.Millisecond,
				DisableKeepalive: true,
			})
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
			t.Cleanup(func() { _ = prov.Close() })

			subCh, unsub := prov.SubscribeState("")
			defer unsub()

			sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
			if err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}

			ev, pollErr := prov.PollStatus(ctx, sb.SandboxID)
			if pollErr == nil {
				t.Fatalf("expected PollStatus error under %s", tc.flag)
			}
			if ev.State != sandboxdriver.StateUnknown {
				t.Fatalf("PollStatus state=%q, want %q (NEVER running)", ev.State, sandboxdriver.StateUnknown)
			}
			if got := prov.SandboxState(sb.SandboxID); got != sandboxdriver.StateUnknown {
				t.Fatalf("SandboxState=%q, want %q", got, sandboxdriver.StateUnknown)
			}

			// Verify Zone 1 supervisor emitted StateUnknown to subscribers.
			foundUnknown := false
			deadline := time.After(2 * time.Second)
			for !foundUnknown {
				select {
				case sev := <-subCh:
					if sev.SandboxID == sb.SandboxID && sev.State == sandboxdriver.StateUnknown {
						foundUnknown = true
					}
				case <-deadline:
					t.Fatalf("timed out waiting for StateUnknown event under %s", tc.flag)
				}
			}
		})
	}
}

func TestRemoteProviderSIGKILLMarksUnhealthyAndFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bin := buildFakeDriverBin(t)

	prov, err := remote.NewProvider(remote.Config{
		DriverBin:                     bin,
		DriverArgs:                    []string{"--isolation", "I4"},
		MinIsolation:                  "I4",
		KeepaliveInterval:             100 * time.Millisecond,
		AllowShortKeepaliveForTesting: true,
		PollInterval:                  100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	if rep := prov.Prerequisites(ctx); !rep.Supported {
		t.Fatalf("Prerequisites failed: %+v", rep)
	}
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	subCh, unsub := prov.SubscribeState(sb.SandboxID)
	defer unsub()

	pid := prov.Client().PID()
	if pid <= 0 {
		t.Fatalf("expected positive driver PID")
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL driver pid %d: %v", pid, err)
	}

	// Wait for Zone 1 supervisor to emit StateUnknown with source="driver_lost".
	gotLostUnknown := false
	deadline := time.After(3 * time.Second)
	for !gotLostUnknown {
		select {
		case ev := <-subCh:
			if ev.State == sandboxdriver.StateUnknown && ev.Source == "driver_lost" {
				gotLostUnknown = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for driver_lost StateUnknown event")
		}
	}

	if prov.Healthy() {
		t.Fatalf("Provider.Healthy() must be false after driver SIGKILL")
	}
	if got := prov.SandboxState(sb.SandboxID); got != sandboxdriver.StateUnknown {
		t.Fatalf("SandboxState after SIGKILL = %q, want unknown", got)
	}
	if _, err := prov.Executor(sb.SandboxID); !errors.Is(err, remote.ErrDriverLost) {
		t.Fatalf("Executor after SIGKILL: want ErrDriverLost, got %v", err)
	}
	if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}); !errors.Is(err, remote.ErrDriverLost) {
		t.Fatalf("CreateSandbox after SIGKILL: want ErrDriverLost, got %v", err)
	}
	if rep := prov.Prerequisites(ctx); rep.Supported {
		t.Fatalf("Prerequisites after SIGKILL must be Supported=false")
	}
}

func TestRemoteProviderLaunchAndZeroSecretEnvBoundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bin := buildFakeDriverBin(t)

	// Host driver process holds backend secrets in its own environment — they MUST NEVER reach the sandbox.
	driverEnv := append(os.Environ(),
		"ANTHROPIC_API_KEY=host-driver-only-secret-1",
		"AWS_SECRET_ACCESS_KEY=host-driver-only-secret-2",
		"YOKE_AUTH_TOKEN=host-driver-only-secret-3",
	)

	prov, err := remote.NewProvider(remote.Config{
		DriverBin:                     bin,
		DriverArgs:                    []string{"--isolation", "I3,I4"},
		DriverEnv:                     driverEnv,
		MinIsolation:                  "I4",
		KeepaliveInterval:             80 * time.Millisecond,
		AllowShortKeepaliveForTesting: true,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	// Launch via sandbox.Provider interface attempting to pass forbidden credentials + benign env.
	h, err := prov.Launch(ctx, sandbox.LaunchSpec{
		MinIsolation: "I4",
		Env: map[string]string{
			"BENIGN_VAR":            "allowed-value",
			"ANTHROPIC_API_KEY":     "caller-secret-anthropic",
			"AWS_SECRET_ACCESS_KEY": "caller-secret-aws",
			"YOKE_AUTH_TOKEN":       "caller-secret-yoke",
			"GITHUB_TOKEN":          "caller-secret-gh",
		},
	}, []string{"/bin/sh", "-c", "sleep 0.25 && env"})
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	t.Cleanup(func() { _ = h.Terminate(context.Background()) })

	res, err := h.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("Launch exit_code=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "BENIGN_VAR=allowed-value") {
		t.Fatalf("expected BENIGN_VAR in sandbox env, got %q", res.Stdout)
	}
	for _, forbidden := range []string{
		"host-driver-only-secret",
		"caller-secret-",
		"ANTHROPIC_API_KEY=",
		"AWS_SECRET_ACCESS_KEY=",
		"YOKE_AUTH_TOKEN=",
		"GITHUB_TOKEN=",
	} {
		if strings.Contains(res.Stdout, forbidden) {
			t.Fatalf("secret leaked into remote sandbox via Launch (matched %q)", forbidden)
		}
	}
	if ka := prov.Client().KeepaliveCount(); ka < 1 {
		t.Fatalf("expected periodic keepalive to fire during Launch exec, got %d", ka)
	}

	// Also confirm direct RemoteExecutor works on a newly created sandbox and supports zero-secret exec.
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() { _ = prov.DestroySandbox(context.Background(), sb.SandboxID) })

	ex, err := prov.Executor(sb.SandboxID)
	if err != nil {
		t.Fatalf("Executor: %v", err)
	}
	execRes, err := ex.Exec(ctx, executor.ExecReq{
		Argv: []string{"/bin/sh", "-c", "env"},
		Env: map[string]string{
			"CLEAN_KEY":       "clean-val",
			"OPENAI_API_KEY":  "secret-openai",
			"YOKE_AUTH_TOKEN": "secret-yoke",
		},
	})
	if err != nil || execRes.ExitCode != 0 {
		t.Fatalf("Executor.Exec: res=%+v err=%v", execRes, err)
	}
	if !strings.Contains(execRes.Stdout, "CLEAN_KEY=clean-val") {
		t.Fatalf("missing CLEAN_KEY in stdout: %q", execRes.Stdout)
	}
	if strings.Contains(execRes.Stdout, "secret-openai") || strings.Contains(execRes.Stdout, "secret-yoke") {
		t.Fatalf("secret leaked via Executor.Exec: %q", execRes.Stdout)
	}
}

func TestRemoteProviderReconnectAndProbeHealthAfterCrash(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bin := buildFakeDriverBin(t)

	prov, err := remote.NewProvider(remote.Config{
		DriverBin:        bin,
		DriverArgs:       []string{"--isolation", "I3,I4"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	defer func() { _ = prov.Close() }()

	if !prov.CanReconnect() {
		t.Fatalf("expected CanReconnect() == true for DriverBin provider")
	}

	subCh, unsub := prov.SubscribeState("")
	defer unsub()

	if _, err := prov.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	oldPID := prov.Client().PID()
	if oldPID <= 0 {
		t.Fatalf("expected positive old driver PID")
	}

	// Kill driver with 0 tracked sandboxes: driver_lost must still be emitted to subscribers.
	if err := syscall.Kill(oldPID, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL old driver pid %d: %v", oldPID, err)
	}

	gotDriverLost := false
	deadline := time.After(3 * time.Second)
	for !gotDriverLost {
		select {
		case ev := <-subCh:
			if ev.Source == "driver_lost" && ev.State == sandboxdriver.StateUnknown {
				gotDriverLost = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for driver_lost event with 0 tracked sandboxes")
		}
	}

	// Regular CreateSandbox MUST still fail closed with ErrDriverLost prior to ProbeHealth/Reconnect.
	if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}); !errors.Is(err, remote.ErrDriverLost) {
		t.Fatalf("CreateSandbox before Reconnect: want ErrDriverLost, got %v", err)
	}

	// ProbeHealth respawns the driver subprocess cleanly.
	if err := prov.ProbeHealth(ctx); err != nil {
		t.Fatalf("ProbeHealth after crash: %v", err)
	}
	if !prov.Healthy() {
		t.Fatalf("expected Provider.Healthy() == true after ProbeHealth reconnect")
	}
	newPID := prov.Client().PID()
	if newPID <= 0 || newPID == oldPID {
		t.Fatalf("expected fresh driver PID != %d, got %d", oldPID, newPID)
	}

	// Subsequent CreateSandbox succeeds on the reconnected driver.
	sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox after ProbeHealth reconnect: %v", err)
	}
	_ = prov.DestroySandbox(ctx, sb.SandboxID)
}

func TestRemoteProvider_ExecutorInjectsGitSSLCAInfoFromEffectiveEgress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bin := buildFakeDriverBin(t)

	t.Run("with_gateway_ca_path_create_and_reattach", func(t *testing.T) {
		const caPath = "/run/yoke-test/provider-gateway-ca.pem"
		prov, err := remote.NewProvider(remote.Config{
			DriverBin: bin,
			DriverArgs: []string{
				"--isolation", "I3",
				"--egress-profiles", "git-ro=pol-git",
				"--gateway-ca-path", caPath,
			},
			MinIsolation:     "I3",
			DisableKeepalive: true,
			PollInterval:     200 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		defer func() { _ = prov.Close() }()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "git-ro"},
		})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		ex, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatalf("Executor: %v", err)
		}
		res, err := ex.Exec(ctx, executor.ExecReq{
			Argv: []string{"/bin/sh", "-c", "printf 'CA=%s\n' \"$GIT_SSL_CAINFO\""},
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("Exec: res=%+v err=%v", res, err)
		}
		if strings.TrimSpace(res.Stdout) != "CA="+caPath {
			t.Fatalf("expected GIT_SSL_CAINFO=%q after CreateSandbox, got %q", caPath, res.Stdout)
		}

		// Detach and reattach via AttachSandboxWithProfile: Executor must still receive GIT_SSL_CAINFO.
		prov.DetachSandbox(sb.SandboxID)
		if _, err := prov.AttachSandboxWithProfile(ctx, sb.SandboxID, sb.RemoteRef, "git-ro"); err != nil {
			t.Fatalf("AttachSandboxWithProfile: %v", err)
		}
		ex2, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatalf("Executor after reattach: %v", err)
		}
		res2, err := ex2.Exec(ctx, executor.ExecReq{
			Argv: []string{"/bin/sh", "-c", "printf 'CA=%s\n' \"$GIT_SSL_CAINFO\""},
		})
		if err != nil || res2.ExitCode != 0 {
			t.Fatalf("Exec after reattach: res=%+v err=%v", res2, err)
		}
		if strings.TrimSpace(res2.Stdout) != "CA="+caPath {
			t.Fatalf("expected GIT_SSL_CAINFO=%q after AttachSandboxWithProfile, got %q", caPath, res2.Stdout)
		}
		_ = prov.DestroySandbox(ctx, sb.SandboxID)
	})

	t.Run("without_gateway_ca_path_omits_git_ssl_cainfo", func(t *testing.T) {
		prov, err := remote.NewProvider(remote.Config{
			DriverBin:        bin,
			DriverArgs:       []string{"--isolation", "I3"},
			MinIsolation:     "I3",
			DisableKeepalive: true,
			PollInterval:     200 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		defer func() { _ = prov.Close() }()

		sb, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		ex, err := prov.Executor(sb.SandboxID)
		if err != nil {
			t.Fatalf("Executor: %v", err)
		}
		res, err := ex.Exec(ctx, executor.ExecReq{
			Argv: []string{"/bin/sh", "-c", "printf 'CA=%s\n' \"$GIT_SSL_CAINFO\""},
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("Exec: res=%+v err=%v", res, err)
		}
		if strings.TrimSpace(res.Stdout) != "CA=" {
			t.Fatalf("expected empty GIT_SSL_CAINFO when driver reports no GatewayCAPath, got %q", res.Stdout)
		}
		_ = prov.DestroySandbox(ctx, sb.SandboxID)
	})
}
