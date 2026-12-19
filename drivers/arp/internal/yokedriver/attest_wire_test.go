package yokedriver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	scalesandbox "github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go"
	"github.com/tchoi2/yoke/drivers/arp/internal/testfake"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func TestAttestationJSONSchema(t *testing.T) {
	ts := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	att := &sandboxdriver.Attestation{
		Source:      sandboxdriver.AttestationSourceControlPlane,
		Tier:        "I3",
		Runtime:     "gvisor",
		WorkloadRef: "arp:sandbox:ctr-99",
		VerifiedAt:  ts,
	}

	raw, err := json.Marshal(sandboxdriver.CreateSandboxResp{
		SandboxID:         "sb-1",
		RealizedIsolation: "I3",
		State:             sandboxdriver.StateRunning,
		RemoteRef:         "arp:sandbox:ctr-99",
		WorkDir:           "/workspace",
		Attestation:       att,
	})
	if err != nil {
		t.Fatalf("marshal CreateSandboxResp: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	attObj, ok := m["attestation"].(map[string]any)
	if !ok {
		t.Fatalf("missing attestation object in JSON: %s", string(raw))
	}
	if attObj["source"] != "control_plane" ||
		attObj["tier"] != "I3" ||
		attObj["runtime"] != "gvisor" ||
		attObj["workload_ref"] != "arp:sandbox:ctr-99" ||
		attObj["verified_at"] != "2026-12-10T06:00:00Z" {
		t.Fatalf("unexpected attestation JSON fields: %+v", attObj)
	}
}

func TestHandshakePathPolicyNoneAndWireShape(t *testing.T) {
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	hs, err := drv.Handshake(context.Background(), sandboxdriver.HandshakeReq{
		ProtocolVersion: sandboxdriver.ProtocolVersion,
		ClientName:      "conformance-unit",
	})
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}

	raw, err := json.Marshal(hs)
	if err != nil {
		t.Fatalf("marshal HandshakeResp: %v", err)
	}
	if !strings.Contains(string(raw), `"path_policy":"none"`) {
		t.Fatalf("handshake JSON MUST pin \"path_policy\":\"none\", got: %s", string(raw))
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal HandshakeResp: %v", err)
	}
	caps, ok := decoded["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("missing capabilities object: %s", string(raw))
	}
	if caps["path_policy"] != sandboxdriver.PathPolicyNone {
		t.Fatalf("capabilities.path_policy = %v, want %q", caps["path_policy"], sandboxdriver.PathPolicyNone)
	}
	// git_workspace MUST be omitted (nil -> SupportsGitWorkspace == true).
	if _, present := caps["git_workspace"]; present {
		t.Fatalf("capabilities.git_workspace should be omitted (nil), got %v", caps["git_workspace"])
	}
	if !hs.Capabilities.SupportsGitWorkspace() {
		t.Fatal("SupportsGitWorkspace() = false, want true")
	}
	// Unadvertised optional capabilities MUST remain false / omitted for the 3 clean conformance SKIPs.
	for _, unadvertised := range []string{"stream_resume", "named_egress_profiles", "egress_credential_injection"} {
		if v, present := caps[unadvertised]; present && v != false {
			t.Fatalf("capabilities.%s = %v, want omitted/false", unadvertised, v)
		}
	}
	if hs.Capabilities.StreamResume || hs.Capabilities.NamedEgressProfiles || hs.Capabilities.EgressCredentialInjection {
		t.Fatalf("unadvertised capabilities must be false: %+v", hs.Capabilities)
	}
}

func TestDriverImportBoundaries(t *testing.T) {
	const (
		forbiddenSandboxdPrefix = "github.com/scaleapi/agent-resource-plane/packages/sandboxd-client-go"
		forbiddenCPAPIPrefix    = "github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go/gen/cpapi"
		rootYokeModule          = "github.com/tchoi2/yoke"
		allowedProtocolPkg      = "github.com/tchoi2/yoke/pkg/sandboxdriver"
		arpDriverModule         = "github.com/tchoi2/yoke/drivers/arp"
	)

	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob *.go: %v", err)
	}
	fset := token.NewFileSet()
	nonTestCount := 0
	for _, name := range matches {
		isTest := strings.HasSuffix(name, "_test.go")
		if !isTest {
			nonTestCount++
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse imports of %s: %v", name, err)
		}
		for _, imp := range f.Imports {
			pathVal := strings.Trim(imp.Path.Value, `"`)
			if (pathVal == rootYokeModule || strings.HasPrefix(pathVal, rootYokeModule+"/")) &&
				pathVal != allowedProtocolPkg &&
				pathVal != arpDriverModule && !strings.HasPrefix(pathVal, arpDriverModule+"/") {
				t.Errorf("%s imports forbidden root yoke package %q (only %s is allowed)", name, pathVal, allowedProtocolPkg)
			}
			if !isTest {
				if pathVal == "net/http" || strings.HasPrefix(pathVal, "net/http/") {
					t.Errorf("%s must not import %q (all CP HTTP goes through scalesandbox)", name, pathVal)
				}
				if pathVal == forbiddenSandboxdPrefix || strings.HasPrefix(pathVal, forbiddenSandboxdPrefix+"/") {
					// proc.go is the explicit dp.Clients().Process escape hatch for proc.spawn.
					if !(name == "proc.go" && pathVal == forbiddenSandboxdPrefix+"/gen/sandbox/v1") {
						t.Errorf("%s must not import %q (all DP RPCs go through *scalesandbox.DataPlane)", name, pathVal)
					}
				}
				if pathVal == forbiddenCPAPIPrefix || strings.HasPrefix(pathVal, forbiddenCPAPIPrefix+"/") {
					t.Errorf("%s must not import %q directly (use root scalesandbox aliases)", name, pathVal)
				}
			}
		}
	}
	if nonTestCount == 0 {
		t.Fatal("expected non-test files in internal/yokedriver")
	}
}

func TestConfigFromEnvRotatingAuthAndForbiddenHeader(t *testing.T) {
	clearEnv := func(t *testing.T) {
		t.Helper()
		for _, k := range []string{
			"SANDBOX_BASE_URL", "SANDBOX_ACCOUNT_ID", "SANDBOX_TENANT_ID",
			"SANDBOX_API_TOKEN_FILE", "SANDBOX_API_KEY_FILE",
			"SANDBOX_API_TOKEN", "SANDBOX_API_KEY", "SANDBOX_AUTH_HEADER",
			"SANDBOX_DATA_PLANE_BASE_URL", "SANDBOX_DATA_PLANE_AUTH",
			"SANDBOX_TEAM", "SANDBOX_CUSTOMER", "SANDBOX_PRODUCT",
			"YOKE_ARP_RUN_ID", "YOKE_ARP_SANDBOX_TYPE",
			"YOKE_ARP_IMAGE", "YOKE_ARP_VM_IMAGE", "YOKE_ARP_WORK_DIR",
			"YOKE_ARP_EGRESS_MODE", "YOKE_ARP_EGRESS_PROFILES",
			"YOKE_ARP_EGRESS_PROFILES_FILE", "YOKE_ARP_GATEWAY_CA_PATH",
			"YOKE_ARP_TIMEOUT_SECONDS", "YOKE_ARP_READY_TIMEOUT_SECONDS",
			"YOKE_ARP_REJECT_SECRET_ENV",
		} {
			t.Setenv(k, "")
			if err := os.Unsetenv(k); err != nil {
				t.Fatalf("unsetenv %s: %v", k, err)
			}
		}
	}

	t.Run("rotating_token_file_and_data_plane_auth", func(t *testing.T) {
		clearEnv(t)
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())

		tokPath := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(tokPath, []byte("tok-v1\n"), 0o600); err != nil {
			t.Fatalf("write token v1: %v", err)
		}
		t.Setenv("SANDBOX_BASE_URL", cp.SandboxBaseURL())
		t.Setenv("SANDBOX_ACCOUNT_ID", "acct-rot")
		t.Setenv("SANDBOX_API_TOKEN_FILE", tokPath)
		t.Setenv("SANDBOX_DATA_PLANE_AUTH", "1")
		t.Setenv("SANDBOX_TEAM", "test-team")
		t.Setenv("SANDBOX_CUSTOMER", "test-customer")
		t.Setenv("YOKE_ARP_TIMEOUT_SECONDS", "900")

		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatalf("ConfigFromEnv: %v", err)
		}
		if cfg.TimeoutSeconds != 900 || !cfg.ClientConfig.SendAuthToDataPlane {
			t.Fatalf("unexpected env config: timeout=%d dpAuth=%v", cfg.TimeoutSeconds, cfg.ClientConfig.SendAuthToDataPlane)
		}
		cfg.PollInterval = 10 * time.Millisecond
		cfg.ReadyTimeout = 5 * time.Second
		var stderr bytes.Buffer
		cfg.Stderr = &stderr

		drv, err := NewARPDriver(cfg)
		if err != nil {
			t.Fatalf("NewARPDriver: %v", err)
		}
		t.Cleanup(func() { _ = drv.Close() })

		sb, err := drv.CreateSandbox(context.Background(), sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		reqs := cp.Requests()
		if len(reqs) == 0 || reqs[0].Header.Get("Authorization") != "Bearer tok-v1" {
			t.Fatalf("expected Authorization Bearer tok-v1, got %v", reqs)
		}

		// Rotate token file on disk and verify next SandboxStatus sends tok-v2.
		if err := os.WriteFile(tokPath, []byte("tok-v2-rotated\n"), 0o600); err != nil {
			t.Fatalf("write token v2: %v", err)
		}
		cp.ResetRequests()
		if _, err := drv.SandboxStatus(context.Background(), sandboxdriver.StatusSandboxReq{SandboxID: sb.SandboxID}); err != nil {
			t.Fatalf("SandboxStatus after rotate: %v", err)
		}
		last, ok := cp.LastRequest()
		if !ok || last.Header.Get("Authorization") != "Bearer tok-v2-rotated" {
			t.Fatalf("expected rotated Authorization Bearer tok-v2-rotated, got %+v", last.Header)
		}
	})

	t.Run("forbidden_x_jwt_payload_fails_fast_without_echoing_value", func(t *testing.T) {
		clearEnv(t)
		const secretJWT = "eyJzdWIiOiJzZWNyZXQtand0LXBheWxvYWQifQ"
		t.Setenv("SANDBOX_BASE_URL", "https://cp.example.com/v0beta1/sandbox")
		t.Setenv("SANDBOX_AUTH_HEADER", "x-jwt-payload: "+secretJWT)

		_, err := ConfigFromEnv()
		if !errors.Is(err, scalesandbox.ErrForbiddenAuthHeader) {
			t.Fatalf("ConfigFromEnv(x-jwt-payload): want ErrForbiddenAuthHeader, got %v", err)
		}
		if strings.Contains(err.Error(), secretJWT) {
			t.Fatalf("error leaked secret header value: %s", err.Error())
		}
	})
}
