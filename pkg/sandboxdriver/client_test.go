package sandboxdriver_test

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func TestSanitizeSandboxEnvAndValidation(t *testing.T) {
	input := map[string]string{
		"PATH":                  "/usr/bin:/bin",
		"LANG":                  "C",
		"YOKE_SANDBOX_ID":       "sb_123",
		"TOKENIZER_PARALLELISM": "false",
		"YOKE_AUTH_TOKEN":       "secret-1",
		"YOKE_TOKEN":            "secret-2",
		"AWS_ACCESS_KEY_ID":     "AKIA_TEST",
		"AWS_SECRET_ACCESS_KEY": "aws-secret",
		"AWS_SESSION_TOKEN":     "aws-session",
		"ANTHROPIC_API_KEY":     "sk-ant-test",
		"OPENAI_API_KEY":        "sk-openai-test",
		"GEMINI_API_KEY":        "gem-test",
		"GOOGLE_API_KEY":        "goog-test",
		"GITHUB_TOKEN":          "ghp_test",
		"GH_TOKEN":              "gho_test",
		"APP_SECRET":            "s",
		"DB_PASSWORD":           "p",
		"DEPLOY_PRIVATE_KEY":    "k",
		"SERVICE_ACCESS_KEY":    "a",
		"KUBECONFIG":            "/home/user/.kube/config",
		"SSH_AUTH_SOCK":         "/tmp/ssh-agent.sock",
		"MY_CUSTOM_API_KEY":     "custom",
		"BEARER_CRED":           "b",
	}

	clean, stripped := sandboxdriver.SanitizeSandboxEnv(input)
	if len(clean) != 4 {
		t.Fatalf("clean env has %d entries (%v), want 4 benign keys", len(clean), clean)
	}
	for _, want := range []string{"PATH", "LANG", "YOKE_SANDBOX_ID", "TOKENIZER_PARALLELISM"} {
		if _, ok := clean[want]; !ok {
			t.Errorf("benign env key %q was unexpectedly stripped", want)
		}
	}
	if len(stripped) != len(input)-4 {
		t.Fatalf("stripped %d keys (%v), want %d", len(stripped), stripped, len(input)-4)
	}

	err := sandboxdriver.ValidateSandboxEnv(input)
	if !errors.Is(err, sandboxdriver.ErrSecretRejected) {
		t.Fatalf("ValidateSandboxEnv: want ErrSecretRejected, got %v", err)
	}
	// Secret values must NEVER appear in the error message.
	for _, val := range []string{"secret-1", "sk-ant-test", "aws-secret", "ghp_test"} {
		if strings.Contains(err.Error(), val) {
			t.Fatalf("ValidateSandboxEnv leaked secret value %q into error: %v", val, err)
		}
	}
}

func TestKeepaliveIntervalValidation(t *testing.T) {
	if err := sandboxdriver.ValidateKeepaliveInterval(60 * time.Second); err != nil {
		t.Fatalf("60s should be valid: %v", err)
	}
	if err := sandboxdriver.ValidateKeepaliveInterval(120 * time.Second); err != nil {
		t.Fatalf("120s should be valid: %v", err)
	}
	for _, bad := range []time.Duration{0, 10 * time.Second, 59 * time.Second, 121 * time.Second} {
		if err := sandboxdriver.ValidateKeepaliveInterval(bad); !errors.Is(err, sandboxdriver.ErrInvalidKeepaliveInterval) {
			t.Fatalf("ValidateKeepaliveInterval(%s): want ErrInvalidKeepaliveInterval, got %v", bad, err)
		}
	}

	// Client constructor rejects out-of-window production keepalive intervals by default.
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	if _, err := sandboxdriver.NewClientFromStreams(r, w, sandboxdriver.ClientConfig{
		KeepaliveInterval: 5 * time.Second,
	}); !errors.Is(err, sandboxdriver.ErrInvalidKeepaliveInterval) {
		t.Fatalf("NewClientFromStreams(5s): want ErrInvalidKeepaliveInterval, got %v", err)
	}
}

func TestInProcessClientServerMultiplexingAndRejectSecrets(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	srv := drv.NewServer()

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx, c2sR, s2cW)
		_ = s2cW.Close()
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		KeepaliveInterval:             50 * time.Millisecond,
		AllowShortKeepaliveForTesting: true,
		RejectSecretEnv:               true,
	})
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
	if hs.ProtocolVersion != sandboxdriver.ProtocolVersion {
		t.Fatalf("ProtocolVersion=%q", hs.ProtocolVersion)
	}

	// RejectSecretEnv=true must fail closed with ErrSecretRejected before touching the wire.
	if _, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I3",
		Env:          map[string]string{"ANTHROPIC_API_KEY": "must-fail"},
	}); !errors.Is(err, sandboxdriver.ErrSecretRejected) {
		t.Fatalf("CreateSandbox with RejectSecretEnv: want ErrSecretRejected, got %v", err)
	}

	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	// Concurrent multiplexed exec.run calls under -race.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			resp, rerr := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
				SandboxID: sb.SandboxID,
				Argv:      []string{"/bin/sh", "-c", "echo ok"},
			})
			if rerr != nil || resp.ExitCode != 0 {
				errs <- errors.New("concurrent exec failed")
				return
			}
			out, _ := base64.StdEncoding.DecodeString(resp.StdoutB64)
			if strings.TrimSpace(string(out)) != "ok" {
				errs <- errors.New("unexpected stdout: " + string(out))
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}

	// Wait for periodic keepalives to fire.
	deadline := time.Now().Add(2 * time.Second)
	for cli.KeepaliveCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if cli.KeepaliveCount() < 2 {
		t.Fatalf("expected >= 2 keepalives, got %d", cli.KeepaliveCount())
	}
}

func TestSubprocessDriverCrashFailsClosedOnInFlightAndSubsequentCalls(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/yoke-fake-sandbox-driver")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver: %v\n%s", err, string(out))
	}

	// Driver crashes mid-flight when exec.run is called!
	cli, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
		Command:          bin,
		Args:             []string{"--fault-crash-on-method", "exec.run"},
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("StartClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	_, err = cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"/bin/sh", "-c", "echo hi"},
	})
	if !errors.Is(err, sandboxdriver.ErrDriverLost) {
		t.Fatalf("in-flight ExecRun on driver crash: want ErrDriverLost, got %v", err)
	}
	if cli.Alive() {
		t.Fatalf("client Alive() must be false after driver crash")
	}

	// Subsequent calls MUST fail closed immediately with ErrDriverLost.
	if _, err := cli.SandboxStatus(ctx, sb.SandboxID); !errors.Is(err, sandboxdriver.ErrDriverLost) {
		t.Fatalf("subsequent SandboxStatus after crash: want ErrDriverLost, got %v", err)
	}
}
