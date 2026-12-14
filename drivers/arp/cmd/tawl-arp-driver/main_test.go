package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/drivers/arp/internal/tawldriver"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

func buildDriverBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "tawl-arp-driver")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build tawl-arp-driver: %v\n%s", err, string(out))
	}
	return bin
}

func TestMainVersionFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"--version"}, strings.NewReader(""), &stdout, &stderr)
	if code != exitCodeOK {
		t.Fatalf("--version exit code = %d, want %d (stderr=%q)", code, exitCodeOK, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("--version must not write to stdout, got %q", stdout.String())
	}
	want := "tawl-arp-driver " + tawldriver.DefaultDriverVersion + " (" + sandboxdriver.ProtocolVersion + ")"
	if !strings.Contains(stderr.String(), want) {
		t.Fatalf("--version stderr = %q, want substring %q", stderr.String(), want)
	}
}

func TestMainRejectsJWTPayloadAuthHeaderWithExitCode2(t *testing.T) {
	bin := buildDriverBinary(t)
	const secretJWT = "eyJzdWIiOiJkbS1zZWNyZXQtdG9rZW4tc2VudGluZWwifQ"

	cmd := exec.Command(bin)
	cmd.Stdin = strings.NewReader("")
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"SANDBOX_BASE_URL=https://sandbox.example.com/v0beta1/sandbox",
		"SANDBOX_AUTH_HEADER=x-jwt-payload: " + secretJWT,
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected non-zero *exec.ExitError, got err=%v stderr=%q", err, stderr.String())
	}
	if exitErr.ExitCode() != exitCodeConfigError {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", exitErr.ExitCode(), exitCodeConfigError, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("config error must not write to stdout, got %q", stdout.String())
	}
	errText := stderr.String()
	if !strings.Contains(strings.ToLower(errText), "x-jwt-payload") {
		t.Fatalf("expected stderr to name forbidden header x-jwt-payload, got %q", errText)
	}
	if strings.Contains(errText, secretJWT) {
		t.Fatalf("stderr MUST NOT echo secret header value, got %q", errText)
	}
}

func TestMainTokenFileFlagAndHandshake(t *testing.T) {
	bin := buildDriverBinary(t)

	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("file-token-abc\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	reqLine := `{"jsonrpc":"2.0","id":1,"method":"driver.handshake","params":{"protocol_version":"tawl.sandbox.driver/v1"}}` + "\n"
	cmd := exec.Command(bin,
		"--base-url", "https://sandbox.example.com/v0beta1/sandbox",
		"--token-file", tokFile,
	)
	cmd.Stdin = strings.NewReader(reqLine)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"SANDBOX_TEAM=test-team",
		"SANDBOX_CUSTOMER=test-customer",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		t.Fatalf("driver handshake with --token-file failed: %v (stderr=%q)", err, stderr.String())
	}

	var env sandboxdriver.WireMessage
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &env); err != nil {
		t.Fatalf("unmarshal handshake envelope: %v (raw=%q)", err, stdout.String())
	}
	if env.Error != nil {
		t.Fatalf("handshake returned RPC error: %+v", env.Error)
	}
	if !strings.Contains(string(env.Result), `"path_policy":"none"`) {
		t.Fatalf("handshake result missing \"path_policy\":\"none\": %s", string(env.Result))
	}
}

func TestMainRejectsMissingAttributionEnvWithExitCode2(t *testing.T) {
	bin := buildDriverBinary(t)

	for _, tc := range []struct {
		name    string
		env     []string
		wantEnv string
	}{
		{
			name: "missing_sandbox_team",
			env: []string{
				"PATH=" + os.Getenv("PATH"),
				"SANDBOX_BASE_URL=https://sandbox.example.com/v0beta1/sandbox",
				"SANDBOX_CUSTOMER=test-customer",
			},
			wantEnv: "SANDBOX_TEAM",
		},
		{
			name: "missing_sandbox_customer",
			env: []string{
				"PATH=" + os.Getenv("PATH"),
				"SANDBOX_BASE_URL=https://sandbox.example.com/v0beta1/sandbox",
				"SANDBOX_TEAM=test-team",
			},
			wantEnv: "SANDBOX_CUSTOMER",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bin)
			cmd.Stdin = strings.NewReader("")
			cmd.Env = tc.env
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			err := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("expected non-zero *exec.ExitError, got err=%v stderr=%q", err, stderr.String())
			}
			if exitErr.ExitCode() != exitCodeConfigError {
				t.Fatalf("exit code = %d, want %d (stderr=%q)", exitErr.ExitCode(), exitCodeConfigError, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("config error must not write to stdout, got %q", stdout.String())
			}
			if !strings.Contains(stderr.String(), tc.wantEnv) {
				t.Fatalf("expected stderr to name %s, got %q", tc.wantEnv, stderr.String())
			}
		})
	}
}

func TestMainEgressProfilesFlagsAndValidation(t *testing.T) {
	bin := buildDriverBinary(t)

	t.Run("valid_egress_profiles_file_advertises_capabilities", func(t *testing.T) {
		profFile := filepath.Join(t.TempDir(), "profiles.json")
		if err := os.WriteFile(profFile, []byte(`{"git-ro":["my-git-ro@3"],"offline":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		reqLine := `{"jsonrpc":"2.0","id":1,"method":"driver.handshake","params":{"protocol_version":"tawl.sandbox.driver/v1"}}` + "\n"
		cmd := exec.Command(bin,
			"--base-url", "https://sandbox.example.com/v0beta1/sandbox",
			"--egress-profiles-file", profFile,
		)
		cmd.Stdin = strings.NewReader(reqLine)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"SANDBOX_TEAM=test-team",
			"SANDBOX_CUSTOMER=test-customer",
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("driver handshake with --egress-profiles-file failed: %v (stderr=%q)", err, stderr.String())
		}
		var env sandboxdriver.WireMessage
		if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &env); err != nil {
			t.Fatalf("unmarshal handshake: %v", err)
		}
		var hs sandboxdriver.HandshakeResp
		if err := json.Unmarshal(env.Result, &hs); err != nil {
			t.Fatalf("unmarshal handshake result: %v", err)
		}
		if !hs.Capabilities.NamedEgressProfiles || !hs.Capabilities.EgressCredentialInjection {
			t.Fatalf("expected named_egress_profiles and egress_credential_injection=true, got %+v", hs.Capabilities)
		}
		if strings.Join(hs.EgressProfiles, ",") != "git-ro,offline" {
			t.Fatalf("EgressProfiles = %v, want [git-ro offline]", hs.EgressProfiles)
		}
	})

	t.Run("malformed_egress_profiles_exits_2", func(t *testing.T) {
		cmd := exec.Command(bin,
			"--base-url", "https://sandbox.example.com/v0beta1/sandbox",
			"--egress-profiles", "git-ro=bad@0",
		)
		cmd.Stdin = strings.NewReader("")
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"SANDBOX_TEAM=test-team",
			"SANDBOX_CUSTOMER=test-customer",
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != exitCodeConfigError {
			t.Fatalf("malformed --egress-profiles: want exit code %d, got err=%v stderr=%q", exitCodeConfigError, err, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("config error must not write to stdout, got %q", stdout.String())
		}
	})
}
