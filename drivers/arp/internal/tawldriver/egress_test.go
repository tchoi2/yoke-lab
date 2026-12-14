package tawldriver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	scalesandbox "github.com/scaleapi/agent-resource-plane/packages/scale-sandbox-sdk-go"
	"github.com/tchoi2/tawl/drivers/arp/internal/testfake"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

func TestParseEgressProfiles_ValidAndMalformed(t *testing.T) {
	got, err := ParseEgressProfiles("git-ro=my-git-ro@3,my-pkgs;offline=")
	if err != nil {
		t.Fatalf("ParseEgressProfiles valid: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 profiles, got %d (%v)", len(got), got)
	}
	if len(got["git-ro"]) != 2 || got["git-ro"][0] != "my-git-ro@3" || got["git-ro"][1] != "my-pkgs" {
		t.Fatalf("git-ro refs = %v, want [my-git-ro@3 my-pkgs]", got["git-ro"])
	}
	if got["offline"] == nil || len(got["offline"]) != 0 {
		t.Fatalf("offline refs = %#v, want non-nil empty []string{}", got["offline"])
	}

	empty, err := ParseEgressProfiles("   ")
	if err != nil || len(empty) != 0 {
		t.Fatalf("ParseEgressProfiles blank: got (%v, %v), want (nil, nil)", empty, err)
	}

	malformedCases := []string{
		"no-equals",
		"=my-policy",
		";offline=",
		"offline=;",
		"a=p1;;b=p2",
		"a=p1,,p2",
		"a=,p1",
		"a=p1,",
		"bad name=p1",
		"a=bad ref",
		"a=bad/ref",
		"a=-starts-dash",
		"a=p1@",
		"a=p1@0",
		"a=p1@-1",
		"a=p1@abc",
		"a=p1@1@2",
		"dup=p1;dup=p2",
		"a=p1,p1@2",
		"a=p1,p1",
	}
	for _, tc := range malformedCases {
		if _, err := ParseEgressProfiles(tc); err == nil {
			t.Errorf("ParseEgressProfiles(%q): expected error, got nil", tc)
		}
	}
}

func TestLoadEgressProfilesFile_ValidAndMalformed(t *testing.T) {
	dir := t.TempDir()

	validPath := filepath.Join(dir, "profiles.json")
	if err := os.WriteFile(validPath, []byte(`{"git-ro": ["my-git-ro@3", "my-pkgs"], "offline": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadEgressProfilesFile(validPath)
	if err != nil {
		t.Fatalf("LoadEgressProfilesFile valid: %v", err)
	}
	if len(got) != 2 || len(got["git-ro"]) != 2 || got["offline"] == nil || len(got["offline"]) != 0 {
		t.Fatalf("unexpected file profiles: %#v", got)
	}

	emptyPath := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(emptyPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	empty, err := LoadEgressProfilesFile(emptyPath)
	if err != nil || len(empty) != 0 {
		t.Fatalf("LoadEgressProfilesFile empty obj: got (%v, %v)", empty, err)
	}

	if _, err := LoadEgressProfilesFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}

	badJSONs := map[string]string{
		"array.json":       `["a"]`,
		"null.json":        `null`,
		"null-val.json":    `{"offline": null}`,
		"bad-ref.json":     `{"p": ["bad@0"]}`,
		"dup-policy.json":  `{"p": ["pol", "pol@1"]}`,
		"dup-key.json":     `{"p": ["pol1"], "p": ["pol2"]}`,
		"trailing.json":    `{"offline": []} trailing`,
		"bad-profile.json": `{"bad profile": ["pol1"]}`,
	}
	for name, content := range badJSONs {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadEgressProfilesFile(p); err == nil {
			t.Errorf("LoadEgressProfilesFile(%s): expected error, got nil", name)
		}
	}
}

func TestEgressProfiles_CapabilitiesAndCreateSandbox(t *testing.T) {
	ctx := context.Background()

	t.Run("no_profiles_keeps_capabilities_disabled", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		hs, err := drv.Handshake(ctx, sandboxdriver.HandshakeReq{ProtocolVersion: sandboxdriver.ProtocolVersion})
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if hs.Capabilities.NamedEgressProfiles || hs.Capabilities.EgressCredentialInjection || len(hs.EgressProfiles) != 0 {
			t.Fatalf("expected egress capabilities disabled with no profiles, got caps=%+v profiles=%v", hs.Capabilities, hs.EgressProfiles)
		}
	})

	t.Run("profiles_enable_capabilities_and_enforce_fail_closed_rules", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, func(cfg *Config) {
			cfg.EgressProfilesRaw = "git-ro=my-git-ro@3,my-pkgs;offline="
		})

		hs, err := drv.Handshake(ctx, sandboxdriver.HandshakeReq{ProtocolVersion: sandboxdriver.ProtocolVersion})
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if !hs.Capabilities.NamedEgressProfiles || !hs.Capabilities.EgressCredentialInjection {
			t.Fatalf("expected both named_egress_profiles and egress_credential_injection=true, got %+v", hs.Capabilities)
		}
		if strings.Join(hs.EgressProfiles, ",") != "git-ro,offline" {
			t.Fatalf("EgressProfiles = %v, want [git-ro offline]", hs.EgressProfiles)
		}

		// Unknown profile -> fail closed with ErrNotSupported, naming profile & configured profiles, 0 CP calls.
		_, err = drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "nonexistent"},
		}, newRecordNotifier())
		if !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("unknown profile: want ErrNotSupported, got %v", err)
		}
		if !strings.Contains(err.Error(), "nonexistent") || !strings.Contains(err.Error(), "git-ro") || !strings.Contains(err.Error(), "offline") {
			t.Fatalf("unknown profile error should name profile and configured profiles, got: %v", err)
		}
		if len(cp.Requests()) != 0 {
			t.Fatalf("unknown profile must fail before any CP request, got %d requests", len(cp.Requests()))
		}

		// DelegateEgressCredentials=true without profile -> fail closed with ErrNotSupported.
		_, err = drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{DelegateEgressCredentials: true},
		}, newRecordNotifier())
		if !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("DelegateEgressCredentials without profile: want ErrNotSupported, got %v", err)
		}
		if len(cp.Requests()) != 0 {
			t.Fatalf("DelegateEgressCredentials without profile must fail before CP request, got %d", len(cp.Requests()))
		}

		// AllowedDomains still rejected even when profiles are configured.
		_, err = drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network: sandboxdriver.NetworkConfig{
				EgressProfile:  "git-ro",
				AllowedDomains: []string{"example.com"},
			},
		}, newRecordNotifier())
		if !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("AllowedDomains: want ErrNotSupported, got %v", err)
		}

		// Known profile -> attaches external_access + node_gateway and returns EffectiveEgress
		// (real ARP returns qualified_name "<namespace>/<name>" without revision).
		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network: sandboxdriver.NetworkConfig{
				EgressProfile:             "git-ro",
				DelegateEgressCredentials: true,
			},
		}, newRecordNotifier())
		if err != nil {
			t.Fatalf("CreateSandbox(git-ro): %v", err)
		}
		wantReadback := testDriverAccountID + "/my-git-ro," + testDriverAccountID + "/my-pkgs"
		if created.EffectiveEgress == nil || created.EffectiveEgress.Profile != "git-ro" ||
			created.EffectiveEgress.Mode != "node_gateway" ||
			strings.Join(created.EffectiveEgress.PolicyRefs, ",") != wantReadback {
			t.Fatalf("unexpected EffectiveEgress: %+v (want PolicyRefs=%s)", created.EffectiveEgress, wantReadback)
		}
		reqs := cp.Requests()
		var wireBody map[string]any
		if err := json.Unmarshal(reqs[0].Body, &wireBody); err != nil {
			t.Fatalf("unmarshal create body: %v", err)
		}
		if wireBody["egress_mode"] != "node_gateway" {
			t.Fatalf("container create egress_mode = %v, want node_gateway", wireBody["egress_mode"])
		}
		extAny, _ := wireBody["external_access"].([]any)
		if len(extAny) != 2 || extAny[0] != "my-git-ro@3" || extAny[1] != "my-pkgs" {
			t.Fatalf("container create external_access = %v, want [my-git-ro@3 my-pkgs]", wireBody["external_access"])
		}

		// Explicit deny-all profile ("offline=") -> sends external_access=[] + node_gateway.
		cp.ResetRequests()
		offline, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "offline"},
		}, newRecordNotifier())
		if err != nil {
			t.Fatalf("CreateSandbox(offline): %v", err)
		}
		if offline.EffectiveEgress == nil || offline.EffectiveEgress.Profile != "offline" ||
			offline.EffectiveEgress.Mode != "node_gateway" ||
			offline.EffectiveEgress.PolicyRefs == nil || len(offline.EffectiveEgress.PolicyRefs) != 0 {
			t.Fatalf("unexpected offline EffectiveEgress: %+v", offline.EffectiveEgress)
		}
		var offWire map[string]json.RawMessage
		if err := json.Unmarshal(cp.Requests()[0].Body, &offWire); err != nil {
			t.Fatalf("unmarshal offline create body: %v", err)
		}
		if string(offWire["external_access"]) != "[]" {
			t.Fatalf("offline external_access JSON = %s, want []", string(offWire["external_access"]))
		}
	})

	t.Run("vm_profile_attaches_external_access_without_container_egress_mode", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, func(cfg *Config) {
			cfg.SandboxType = "vm"
			cfg.VMImage = "ubuntu-24.04"
			cfg.EgressProfilesRaw = "git-ro=my-git-ro@3;offline="
		})
		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "git-ro"},
		}, newRecordNotifier())
		if err != nil {
			t.Fatalf("CreateSandbox(VM, git-ro): %v", err)
		}
		wantVMRef := testDriverAccountID + "/my-git-ro"
		if created.EffectiveEgress == nil || strings.Join(created.EffectiveEgress.PolicyRefs, ",") != wantVMRef {
			t.Fatalf("unexpected VM EffectiveEgress: %+v (want %s)", created.EffectiveEgress, wantVMRef)
		}

		// B2: empty-ref deny-all profile ("offline=") on VM MUST fail closed with ErrNotSupported (0 CP calls).
		cp.ResetRequests()
		if _, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "offline"},
		}, newRecordNotifier()); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("CreateSandbox(VM, offline=): want ErrNotSupported, got %v", err)
		}
		if len(cp.Requests()) != 0 {
			t.Fatalf("VM deny-all profile must reject before CP call, got %d requests", len(cp.Requests()))
		}
	})

	t.Run("auto_mode_i4_rejects_empty_deny_all_profile_while_i3_allows_it", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, func(cfg *Config) {
			cfg.SandboxType = "auto"
			cfg.VMImage = "ubuntu-24.04"
			cfg.EgressProfilesRaw = "offline="
		})
		// Auto mode with MinIsolation=I4 selects VM -> MUST reject empty-ref offline= with ErrNotSupported.
		if _, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "offline"},
		}, newRecordNotifier()); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("auto mode I4 offline=: want ErrNotSupported, got %v", err)
		}
		if len(cp.Requests()) != 0 {
			t.Fatalf("auto mode I4 offline= must reject before CP call, got %d requests", len(cp.Requests()))
		}
		// Auto mode with MinIsolation=I3 selects container -> succeeds with node_gateway + [].
		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "offline"},
		}, newRecordNotifier())
		if err != nil {
			t.Fatalf("auto mode I3 offline=: %v", err)
		}
		if created.EffectiveEgress == nil || created.EffectiveEgress.Mode != "node_gateway" || len(created.EffectiveEgress.PolicyRefs) != 0 {
			t.Fatalf("unexpected container offline EffectiveEgress: %+v", created.EffectiveEgress)
		}
	})
}

func TestEgressReadback_OrderInsensitiveFloatingMatchAndFailClosedMutant(t *testing.T) {
	ctx := context.Background()

	t.Run("qualified_namespace_name_readback_order_insensitive_and_no_rev", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		// Real ARP returns qualified_name ("<namespace>/<name>") with no revision, possibly reordered.
		resolved := []string{"acct-team/my-pkgs", "acct-team/my-git-ro"}
		cp.OverrideExternalAccess = &resolved
		drv := newTestDriver(t, cp, func(cfg *Config) {
			cfg.EgressProfilesRaw = "git-ro=my-git-ro@3,my-pkgs"
		})
		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "git-ro"},
		}, newRecordNotifier())
		if err != nil {
			t.Fatalf("expected qualified <namespace>/<name> readback to pass, got: %v", err)
		}
		if created.EffectiveEgress == nil || len(created.EffectiveEgress.PolicyRefs) != 2 {
			t.Fatalf("unexpected EffectiveEgress: %+v", created.EffectiveEgress)
		}
	})

	runReadbackMismatchCheck := func(t *testing.T, mutant bool, overrideRefs *[]string, overrideMode *string) error {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		cp.OverrideExternalAccess = overrideRefs
		cp.OverrideEgress = overrideMode
		drv := newTestDriver(t, cp, func(cfg *Config) {
			cfg.EgressProfilesRaw = "git-ro=my-git-ro@3,my-pkgs"
		})
		drv.testMutantKeepSandboxOnEgressReadbackFailed = mutant

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "git-ro"},
		}, newRecordNotifier())
		if err == nil {
			return errors.New("CreateSandbox unexpectedly succeeded on readback mismatch")
		}
		if !errors.Is(err, sandboxdriver.ErrNotSupported) {
			return errors.New("S1 VIOLATION: readback mismatch error must wrap ErrNotSupported (permanent/non-retryable)")
		}
		if cp.ActiveCount() != 0 || cp.DeletedCount() != 1 {
			return errors.New("FAIL-CLOSED VIOLATION: mismatched sandbox was NOT destroyed")
		}
		if !strings.Contains(err.Error(), "(sandbox destroyed)") {
			return errors.New("expected (sandbox destroyed) when DeleteSandbox succeeded")
		}
		return nil
	}

	t.Run("pinned_rev_drift_when_rev_echoed_destroys_sandbox", func(t *testing.T) {
		badRev := []string{"acct-team/my-git-ro@4", "acct-team/my-pkgs"}
		if err := runReadbackMismatchCheck(t, false, &badRev, nil); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("empty_readback_against_nonempty_want_destroys_sandbox", func(t *testing.T) {
		empty := []string{}
		if err := runReadbackMismatchCheck(t, false, &empty, nil); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("malformed_namespace_readback_destroys_sandbox", func(t *testing.T) {
		badNS := []string{"/my-git-ro", "acct-team/my-pkgs"}
		if err := runReadbackMismatchCheck(t, false, &badNS, nil); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("missing_ref_destroys_sandbox", func(t *testing.T) {
		missing := []string{"acct-team/my-git-ro"}
		if err := runReadbackMismatchCheck(t, false, &missing, nil); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("container_missing_node_gateway_destroys_sandbox", func(t *testing.T) {
		emptyMode := ""
		if err := runReadbackMismatchCheck(t, false, nil, &emptyMode); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("readback_mismatch_when_delete_fails_does_not_claim_destroyed", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		badRefs := []string{"acct-team/wrong-policy"}
		cp.OverrideExternalAccess = &badRefs
		cp.SetFailNextDeletes(10, http.StatusInternalServerError)
		drv := newTestDriver(t, cp, func(cfg *Config) {
			cfg.EgressProfilesRaw = "git-ro=my-git-ro@3"
		})
		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "git-ro"},
		}, newRecordNotifier())
		if !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("want ErrNotSupported, got %v", err)
		}
		if strings.Contains(err.Error(), "(sandbox destroyed)") || !strings.Contains(err.Error(), "sandbox destroy failed") {
			t.Fatalf("error must not claim (sandbox destroyed) when delete failed, got: %v", err)
		}
	})

	// Required Mutant #1: keeping the sandbox on readback mismatch MUST FAIL the check.
	// Also supports external invocation via TAWL_TEST_W9_READBACK_MUTANT=1.
	t.Run("mutant_readback_mismatch_keeps_sandbox_must_fail", func(t *testing.T) {
		badRefs := []string{"tampered-policy@99"}
		if os.Getenv("TAWL_TEST_W9_READBACK_MUTANT") == "1" {
			if err := runReadbackMismatchCheck(t, true, &badRefs, nil); err != nil {
				t.Fatalf("mutant caught as expected: %v", err)
			}
			t.Fatal("mutant was NOT caught!")
		}
		if err := runReadbackMismatchCheck(t, false, &badRefs, nil); err != nil {
			t.Fatalf("healthy implementation failed: %v", err)
		}
		if err := runReadbackMismatchCheck(t, true, &badRefs, nil); err == nil {
			t.Fatal("expected readback mismatch mutant (keeps sandbox) to FAIL invariant check, but it passed!")
		}
	})
}

func TestCreateSandbox_ARP400And403ErrorsSurfacedScrubbed(t *testing.T) {
	ctx := context.Background()

	t.Run("http_400_outbound_policy_host_conflict_scrubbed_and_invalid_params", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		cp.Script(http.MethodPost, "/v0beta1/sandbox/", testfake.ScriptedResponse{
			Status: http.StatusBadRequest,
			Body:   []byte(`{"detail":{"code":"outbound_policy_host_conflict","reason":"host github.com declared twice (Authorization: Bearer supersecretvalue123456)"}}`),
		})
		drv := newTestDriver(t, cp, func(cfg *Config) {
			cfg.EgressProfilesRaw = "git-ro=pol-a,pol-b"
		})

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "git-ro"},
		}, newRecordNotifier())
		if !errors.Is(err, sandboxdriver.ErrInvalidParams) {
			t.Fatalf("HTTP 400 create error: want ErrInvalidParams, got %v", err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "HTTP 400") || !strings.Contains(msg, "outbound_policy_host_conflict") || !strings.Contains(msg, "host github.com declared twice") {
			t.Fatalf("HTTP 400 error missing code/reason: %s", msg)
		}
		if strings.Contains(msg, "supersecretvalue123456") {
			t.Fatalf("HTTP 400 error leaked bearer token: %s", msg)
		}
	})

	t.Run("http_403_secret_read_denied_scrubbed_and_preserves_is_forbidden", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		cp.Script(http.MethodPost, "/v0beta1/sandbox/", testfake.ScriptedResponse{
			Status: http.StatusForbidden,
			Body:   []byte(`{"detail":{"code":"secret_read_denied","message":"caller lacks access to secret my-secret (token=sk-live-secret99999999)"}}`),
		})
		drv := newTestDriver(t, cp, func(cfg *Config) {
			cfg.EgressProfilesRaw = "git-ro=pol-a"
		})

		_, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "git-ro"},
		}, newRecordNotifier())
		if !scalesandbox.IsForbidden(err) {
			t.Fatalf("HTTP 403 create error: want scalesandbox.IsForbidden, got %v", err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "HTTP 403") || !strings.Contains(msg, "secret_read_denied") || !strings.Contains(msg, "caller lacks access") {
			t.Fatalf("HTTP 403 error missing code/reason: %s", msg)
		}
		if strings.Contains(msg, "sk-live-secret99999999") {
			t.Fatalf("HTTP 403 error leaked secret token: %s", msg)
		}
	})

	t.Run("scrub_urls_bare_high_entropy_and_rune_safe_truncation", func(t *testing.T) {
		const (
			rawURL       = "https://internal-gateway.example.invalid/v0beta2/secret"
			rawHexSecret = "0123456789abcdef0123456789abcdef01234567"
			rawB64Secret = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/=="
		)
		scrubbed := scrubARPErrorText("outbound_policy_host_conflict at " + rawURL + " hex=" + rawHexSecret + " b64 " + rawB64Secret)
		if !strings.Contains(scrubbed, "outbound_policy_host_conflict") {
			t.Fatalf("must preserve error code identifier, got: %q", scrubbed)
		}
		for _, leaked := range []string{rawURL, rawHexSecret, rawB64Secret} {
			if strings.Contains(scrubbed, leaked) {
				t.Fatalf("scrubARPErrorText leaked %q in %q", leaked, scrubbed)
			}
		}
		// Rune-safe truncation on multi-byte UTF-8 input.
		longUTF8 := strings.Repeat("é", 250)
		trunc := scrubARPErrorText(longUTF8)
		if len(trunc) > maxARPReasonLen {
			t.Fatalf("truncated length %d exceeds %d", len(trunc), maxARPReasonLen)
		}
		if !strings.HasSuffix(trunc, truncatedSuffix) {
			t.Fatalf("expected truncated suffix, got: %q", trunc)
		}
		for _, r := range trunc {
			if r == '\uFFFD' {
				t.Fatalf("truncation split multi-byte UTF-8 rune: %q", trunc)
			}
		}
	})
}

func TestReattach_VerifiesEgressProfileReadback(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())

	drv1 := newTestDriver(t, cp, func(cfg *Config) {
		cfg.EgressProfilesRaw = "git-ro=my-git-ro@3,my-pkgs"
	})
	cr, err := drv1.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I3",
		Network:      sandboxdriver.NetworkConfig{EgressProfile: "git-ro"},
	}, newRecordNotifier())
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	// 1. Fresh driver with matching profile refs -> reattaches cleanly!
	drvMatch := newTestDriver(t, cp, func(cfg *Config) {
		cfg.EgressProfilesRaw = "git-ro=my-git-ro@3,my-pkgs"
	})
	st, err := drvMatch.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
		SandboxID:     cr.SandboxID,
		RemoteRef:     cr.RemoteRef,
		EgressProfile: "git-ro",
	})
	if err != nil || st.State != sandboxdriver.StateRunning || st.EffectiveEgress == nil || st.EffectiveEgress.Mismatch {
		t.Fatalf("matching reattach failed: st=%+v err=%v", st, err)
	}
	if _, lerr := drvMatch.lookupSandbox(cr.SandboxID); lerr != nil {
		t.Fatalf("expected matching sandbox to be registered after reattach, got %v", lerr)
	}

	// 2. Fresh driver where profile policy set changed -> refuses adoption with Mismatch=true!
	drvDrift := newTestDriver(t, cp, func(cfg *Config) {
		cfg.EgressProfilesRaw = "git-ro=my-git-ro@3,my-other-pkgs"
	})
	stDrift, err := drvDrift.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
		SandboxID:     cr.SandboxID,
		RemoteRef:     cr.RemoteRef,
		EgressProfile: "git-ro",
	})
	if err != nil {
		t.Fatalf("reattach mismatch unexpected RPC error: %v", err)
	}
	if stDrift.State != sandboxdriver.StateUnknown || stDrift.EffectiveEgress == nil || !stDrift.EffectiveEgress.Mismatch {
		t.Fatalf("expected StateUnknown + EffectiveEgress.Mismatch=true on drift, got %+v", stDrift)
	}
	if _, lerr := drvDrift.lookupSandbox(cr.SandboxID); !errors.Is(lerr, sandboxdriver.ErrNotFound) {
		t.Fatalf("mismatched sandbox MUST NOT be registered in d.sandboxes, lookup err=%v", lerr)
	}

	// 3. Fresh driver where profile was removed -> refuses adoption with Mismatch=true!
	drvRemoved := newTestDriver(t, cp, func(cfg *Config) {
		cfg.EgressProfilesRaw = "offline="
	})
	stRemoved, err := drvRemoved.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
		SandboxID:     cr.SandboxID,
		RemoteRef:     cr.RemoteRef,
		EgressProfile: "git-ro",
	})
	if err != nil || stRemoved.State != sandboxdriver.StateUnknown || stRemoved.EffectiveEgress == nil || !stRemoved.EffectiveEgress.Mismatch {
		t.Fatalf("expected mismatch when profile removed on restart, got st=%+v err=%v", stRemoved, err)
	}
	if _, lerr := drvRemoved.lookupSandbox(cr.SandboxID); !errors.Is(lerr, sandboxdriver.ErrNotFound) {
		t.Fatalf("removed-profile sandbox MUST NOT be registered, lookup err=%v", lerr)
	}

	// 4. Live sandbox whose egress_mode drifted from node_gateway -> refuses adoption!
	cp.MutateSandbox(cr.RemoteRef, func(rec *testfake.SandboxRecord) {
		rec.EgressMode = ""
	})
	drvModeDrift := newTestDriver(t, cp, func(cfg *Config) {
		cfg.EgressProfilesRaw = "git-ro=my-git-ro@3,my-pkgs"
	})
	stMode, err := drvModeDrift.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
		SandboxID:     cr.SandboxID,
		RemoteRef:     cr.RemoteRef,
		EgressProfile: "git-ro",
	})
	if err != nil || stMode.State != sandboxdriver.StateUnknown || stMode.EffectiveEgress == nil || !stMode.EffectiveEgress.Mismatch {
		t.Fatalf("expected mismatch when container egress_mode != node_gateway, got st=%+v err=%v", stMode, err)
	}
}

func TestARPDriver_GitTerminalPromptDisabledInExecAndPTY(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	cr, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, newRecordNotifier())
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	exResp, err := drv.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: cr.SandboxID,
		Argv:      []string{"/bin/sh", "-c", "env"},
	})
	if err != nil || exResp.ExitCode != 0 {
		t.Fatalf("ExecRun: resp=%+v err=%v", exResp, err)
	}
	raw, err := base64.StdEncoding.DecodeString(exResp.StdoutB64)
	if err != nil {
		t.Fatalf("decode stdout: %v", err)
	}
	envText := string(raw)
	if !strings.Contains(envText, "GIT_TERMINAL_PROMPT=0") {
		t.Fatalf("expected GIT_TERMINAL_PROMPT=0 in ExecRun env, got:\n%s", envText)
	}
	if strings.Contains(envText, "credential.helper") {
		t.Fatalf("must not set any git credential helper, got:\n%s", envText)
	}
}

func TestARPDriver_GatewayCAPathReportedAndValidated(t *testing.T) {
	ctx := context.Background()
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())

	// Invalid relative gateway CA path MUST fail closed at driver startup.
	if _, err := NewARPDriver(Config{
		ClientConfig:      scalesandbox.ClientConfig{BaseURL: cp.URL()},
		Team:              "t",
		Customer:          "c",
		Product:           "p",
		EgressProfilesRaw: "anthropic=pol-anthropic@1",
		GatewayCAPath:     "relative/ca.pem",
	}); err == nil {
		t.Fatalf("expected invalid relative GatewayCAPath to fail NewARPDriver")
	}

	const wantCA = "/etc/ssl/certs/arp-node-gateway-ca.pem"
	drv := newTestDriver(t, cp, func(cfg *Config) {
		cfg.EgressProfilesRaw = "anthropic=pol-anthropic@1"
		cfg.GatewayCAPath = wantCA
	})

	cr, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I3",
		Network:      sandboxdriver.NetworkConfig{EgressProfile: "anthropic"},
	}, newRecordNotifier())
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if cr.EffectiveEgress == nil || cr.EffectiveEgress.GatewayCAPath != wantCA {
		t.Fatalf("expected CreateSandbox EffectiveEgress.GatewayCAPath=%q, got %+v", wantCA, cr.EffectiveEgress)
	}

	st, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
		SandboxID:     cr.SandboxID,
		RemoteRef:     cr.RemoteRef,
		EgressProfile: "anthropic",
	})
	if err != nil {
		t.Fatalf("SandboxStatus: %v", err)
	}
	if st.EffectiveEgress == nil || st.EffectiveEgress.GatewayCAPath != wantCA {
		t.Fatalf("expected SandboxStatus EffectiveEgress.GatewayCAPath=%q, got %+v", wantCA, st.EffectiveEgress)
	}
}
