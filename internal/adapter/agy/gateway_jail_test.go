package agy

import (
	"bufio"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/agentproc"
)

const (
	testZone1Key   = "sk-zone1-agy-provider-key-0123456789abcdef"
	testStaleAgyKy = "stale-agy-gateway-key-0123456789abcdef"
)

type credCall struct{ upstream, kind string }

// withResolver installs a [[providers]]-style resolver that answers for exactly
// one (normalized base_url, kind) pair and records every lookup.
func withResolver(adp *Adapter, base, kind, key string, matched bool) *[]credCall {
	var (
		mu    sync.Mutex
		calls []credCall
	)
	adp.cfg.GatewayCredential = func(upstream, k string) (string, string, bool) {
		mu.Lock()
		calls = append(calls, credCall{upstream, k})
		mu.Unlock()
		if strings.TrimSuffix(upstream, "/") == strings.TrimSuffix(base, "/") && k == kind {
			return key, "gw", matched
		}
		return "", "", false
	}
	return &calls
}

func clearAgyHostEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"AGY_LLM_GATEWAY_API_KEY", "AGY_LLM_GATEWAY_URL", "AGY_LLM_GATEWAY_WIRE_PROTOCOL", "AGY_LLM_GATEWAY_MODELS"} {
		t.Setenv(k, "")
	}
}

func envDump(env map[string]string) string {
	var sb strings.Builder
	for k, v := range env {
		sb.WriteString(k + "=" + v + "\n")
	}
	return sb.String()
}

func TestJailedAgyGatewayPlaceholderAndRewrittenURL(t *testing.T) {
	clearAgyHostEnv(t)
	setCanaryDaemonEnv(t)
	adp := newCanaryAdapter(t)
	calls := withResolver(adp, "https://gw.example.com/pfx", "openai", testZone1Key, true)

	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{
		SpecProviderBaseURLEnv:          "https://gw.example.com/pfx/",
		"AGY_LLM_GATEWAY_URL":           "https://ignored.example.com", // spec URL wins
		"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
		"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
		"AGY_LLM_GATEWAY_MODELS":        "m1,m2",
	}, nil, "agt_1", "tok_1", false)
	if err != nil {
		t.Fatalf("prepareJailedLaunch: %v", err)
	}
	defer pj.cleanup()
	env := pj.spec.Env
	want := map[string]string{
		"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
		"AGY_LLM_GATEWAY_URL":           "http://127.0.0.1:18080/pfx",
		"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
		"AGY_LLM_GATEWAY_MODELS":        "m1,m2",
	}
	for k, v := range want {
		if env[k] != v {
			t.Errorf("jail %s = %q, want %q", k, env[k], v)
		}
	}
	if _, ok := env[SpecProviderBaseURLEnv]; ok {
		t.Errorf("%s reached the jail env", SpecProviderBaseURLEnv)
	}
	dump := envDump(env)
	if strings.Contains(dump, testZone1Key) || strings.Contains(dump, "gw.example.com") {
		t.Fatalf("jail env carries the Zone 1 key or the real upstream")
	}
	assertNoCanary(t, "launch spec env", dump)
	if len(*calls) != 1 || (*calls)[0].kind != "openai" {
		t.Fatalf("resolver calls = %+v, want one openai lookup", *calls)
	}
}

func TestJailedAgyGatewayKindFollowsWireProtocol(t *testing.T) {
	clearAgyHostEnv(t)
	adp := newCanaryAdapter(t)
	for _, tc := range []struct{ wp, kind, wantWP string }{
		{"genai", "gemini", "genai"}, {"GenAI", "gemini", "genai"}, {"openai", "openai", "openai"}, {"", "openai", "openai"},
	} {
		calls := withResolver(adp, "https://gw.example.com", tc.kind, testZone1Key, true)
		pe := map[string]string{SpecProviderBaseURLEnv: "https://gw.example.com"}
		if tc.wp != "" {
			pe["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = tc.wp
		}
		pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, pe, nil, "agt_1", "tok_1", false)
		if err != nil {
			t.Fatalf("wp=%q: %v", tc.wp, err)
		}
		if got := pj.spec.Env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"]; got != tc.wantWP {
			t.Errorf("wp=%q: jail wire protocol %q, want %q", tc.wp, got, tc.wantWP)
		}
		pj.cleanup()
		if len(*calls) != 1 || (*calls)[0].kind != tc.kind {
			t.Fatalf("wp=%q: resolver calls %+v, want kind %q", tc.wp, *calls, tc.kind)
		}
	}
	// A gemini key never serves the openai wire protocol and vice versa.
	withResolver(adp, "https://gw.example.com", "gemini", testZone1Key, true)
	if _, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{SpecProviderBaseURLEnv: "https://gw.example.com", "AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai"}, nil, "agt_1", "tok_1", false); err == nil {
		t.Fatal("gemini-kind key accepted for the openai wire protocol")
	}
	// An invalid wire protocol is refused on its own (the resolver would answer).
	withResolver(adp, "https://gw.example.com", "openai", testZone1Key, true)
	for _, bad := range []string{"bogus", "gemini", "anthropic"} {
		for _, src := range []string{"policy", "daemon"} {
			pe := map[string]string{SpecProviderBaseURLEnv: "https://gw.example.com"}
			t.Setenv("AGY_LLM_GATEWAY_WIRE_PROTOCOL", "")
			if src == "policy" {
				pe["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] = bad
			} else {
				t.Setenv("AGY_LLM_GATEWAY_WIRE_PROTOCOL", bad)
			}
			_, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, pe, nil, "agt_1", "tok_1", false)
			if err == nil || !strings.Contains(err.Error(), "AGY_LLM_GATEWAY_WIRE_PROTOCOL") {
				t.Fatalf("%s wire protocol %q: err = %v", src, bad, err)
			}
		}
	}
	t.Setenv("AGY_LLM_GATEWAY_WIRE_PROTOCOL", "")
}

// The architect's migration rule: a user who still exports a real
// AGY_LLM_GATEWAY_API_KEY with no matching [[providers]] entry gets a clear
// fail-closed error naming the fix, never a silent unauthenticated turn.
func TestJailedAgyRealGatewayKeyWithoutProviderFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		hostKey   string
		policyKey string
		url       string
	}{
		{"daemon env key, https gateway", testStaleAgyKy, "", "https://gw.example.com/v1"},
		{"daemon env key, loopback gateway", testStaleAgyKy, "", "http://127.0.0.1:9/v1"},
		{"daemon env key, no gateway url", testStaleAgyKy, "", ""},
		{"policy env key, https gateway", "", testStaleAgyKy, "https://gw.example.com/v1"},
		{"policy env key, loopback gateway", "", testStaleAgyKy, "http://127.0.0.1:9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearAgyHostEnv(t)
			t.Setenv("AGY_LLM_GATEWAY_API_KEY", tc.hostKey)
			t.Setenv("AGY_LLM_GATEWAY_URL", tc.url)
			adp := newCanaryAdapter(t)
			withResolver(adp, "https://unrelated.example.com", "openai", testZone1Key, true)
			pe := map[string]string{}
			if tc.policyKey != "" {
				pe["AGY_LLM_GATEWAY_API_KEY"] = tc.policyKey
			}
			_, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, pe, nil, "agt_1", "tok_1", false)
			if err == nil {
				t.Fatal("real AGY_LLM_GATEWAY_API_KEY without a [[providers]] key must fail closed")
			}
			msg := err.Error()
			for _, want := range []string{"[[providers]]", "AGY_LLM_GATEWAY_API_KEY", "api_key_env", "kind = \"openai\""} {
				if !strings.Contains(msg, want) {
					t.Errorf("error %q does not name %q", msg, want)
				}
			}
			if strings.Contains(msg, testStaleAgyKy) || strings.Contains(msg, testZone1Key) {
				t.Fatalf("error leaks a key value: %q", msg)
			}
		})
	}
	// Without any resolver (nil GatewayCredential) the env key is never a credential.
	clearAgyHostEnv(t)
	t.Setenv("AGY_LLM_GATEWAY_API_KEY", testStaleAgyKy)
	adp := newCanaryAdapter(t)
	if _, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{SpecProviderBaseURLEnv: "https://gw.example.com"}, nil, "agt_1", "tok_1", false); err == nil {
		t.Fatal("nil resolver + env key must fail closed")
	}
}

func TestJailedAgyNoCredentialForRemoteUpstreamFailsClosed(t *testing.T) {
	clearAgyHostEnv(t)
	adp := newCanaryAdapter(t)
	withResolver(adp, "https://other.example.com", "openai", testZone1Key, true)
	_, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{SpecProviderBaseURLEnv: "https://gw.example.com/x/"}, nil, "agt_1", "tok_1", false)
	if err == nil {
		t.Fatal("non-loopback upstream without a Zone 1 key must fail closed")
	}
	for _, want := range []string{"[[providers]]", `kind = "openai"`, `base_url = "https://gw.example.com/x"`, "api_key_env", "openai_api_key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}

func TestJailedAgyMatchedProviderWithoutKeyFailsClosed(t *testing.T) {
	clearAgyHostEnv(t)
	adp := newCanaryAdapter(t)
	// Matched entry with an unset api_key_env: no fallback, even for loopback.
	for _, u := range []string{"https://gw.example.com", "http://127.0.0.1:9"} {
		withResolver(adp, u, "openai", "", true)
		_, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{SpecProviderBaseURLEnv: u}, nil, "agt_1", "tok_1", false)
		if err == nil || !strings.Contains(err.Error(), `[[providers]] entry "gw"`) || !strings.Contains(err.Error(), "resolved no key") {
			t.Fatalf("%s: matched keyless provider: err = %v", u, err)
		}
	}
}

func TestJailedAgyLoopbackWithoutCredentialUsesPlaceholderOnly(t *testing.T) {
	clearAgyHostEnv(t)
	adp := newCanaryAdapter(t)
	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{
		"AGY_LLM_GATEWAY_URL":     "http://127.0.0.1:9/pfx",
		"AGY_LLM_GATEWAY_API_KEY": adapter.RemotePlaceholderAPIKey,
	}, nil, "agt_1", "tok_1", false)
	if err != nil {
		t.Fatalf("loopback placeholder-only flow refused: %v", err)
	}
	defer pj.cleanup()
	if pj.spec.Env["AGY_LLM_GATEWAY_URL"] != "http://127.0.0.1:18080/pfx" || pj.spec.Env["AGY_LLM_GATEWAY_API_KEY"] != adapter.RemotePlaceholderAPIKey {
		t.Fatalf("jail gateway env = %q / %q", pj.spec.Env["AGY_LLM_GATEWAY_URL"], pj.spec.Env["AGY_LLM_GATEWAY_API_KEY"])
	}
}

func TestJailedAgyStaleEnvKeyWithProviderKeyNeverReachesJail(t *testing.T) {
	clearAgyHostEnv(t)
	t.Setenv("AGY_LLM_GATEWAY_API_KEY", testStaleAgyKy)
	setCanaryDaemonEnv(t)
	adp := newCanaryAdapter(t)
	withResolver(adp, "https://gw.example.com", "openai", testZone1Key, true)
	pe := map[string]string{SpecProviderBaseURLEnv: "https://gw.example.com"}
	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, pe, nil, "agt_1", "tok_1", false)
	if err != nil {
		t.Fatalf("provider key present: %v", err)
	}
	dump := envDump(pj.spec.Env)
	pj.cleanup()
	if strings.Contains(dump, testStaleAgyKy) || strings.Contains(dump, testZone1Key) {
		t.Fatal("a real key reached the jail env")
	}
	// The Zone 1 key or the stale env key under any other variable is refused.
	for _, v := range []string{testZone1Key, "x" + testStaleAgyKy, canaryProviderKey} {
		pe2 := map[string]string{SpecProviderBaseURLEnv: "https://gw.example.com", "FOO_MISC": v}
		_, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, pe2, nil, "agt_1", "tok_1", false)
		if err == nil || !strings.Contains(err.Error(), "FOO_MISC") || strings.Contains(err.Error(), v) {
			t.Fatalf("secret smuggled via Policy.Env: err = %v", err)
		}
	}
}

func TestJailedAgyGatewayUpstreamValidation(t *testing.T) {
	clearAgyHostEnv(t)
	adp := newCanaryAdapter(t)
	for _, u := range []string{
		"http://gw.example.com", "http://localhost:9", "ftp://gw.example.com", "https://user:pw@gw.example.com",
		"https://gw.example.com/a?x=1", "https://gw.example.com/a#f", "https://gw.example.com/a/../b",
		"https://gw.example.com/a%2fb", "https://gw.example.com/a;b", "not a url",
	} {
		withResolver(adp, u, "openai", testZone1Key, true)
		if _, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{SpecProviderBaseURLEnv: u}, nil, "agt_1", "tok_1", false); err == nil {
			t.Errorf("upstream %q accepted", u)
		}
	}
}

func TestJailedAgyNoGatewayConfiguredHasNoGatewayEnv(t *testing.T) {
	clearAgyHostEnv(t)
	adp := newCanaryAdapter(t)
	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, nil, nil, "agt_1", "tok_1", false)
	if err != nil {
		t.Fatalf("prepareJailedLaunch: %v", err)
	}
	defer pj.cleanup()
	for _, k := range []string{"AGY_LLM_GATEWAY_URL", "AGY_LLM_GATEWAY_API_KEY", "AGY_LLM_GATEWAY_WIRE_PROTOCOL"} {
		if _, ok := pj.spec.Env[k]; ok {
			t.Errorf("%s set without a configured gateway", k)
		}
	}
}

func TestVerifyZeroSecretJailEnvAgyPlaceholder(t *testing.T) {
	if err := verifyZeroSecretJailEnv(map[string]string{"AGY_LLM_GATEWAY_API_KEY": adapter.RemotePlaceholderAPIKey}, nil); err != nil {
		t.Fatalf("placeholder refused: %v", err)
	}
	if err := verifyZeroSecretJailEnv(map[string]string{}, nil); err != nil {
		t.Fatalf("absent key refused: %v", err)
	}
	for _, v := range []string{"", "yoke-placeholderx", "sk-anything", adapter.RemotePlaceholderAPIKey + " "} {
		if err := verifyZeroSecretJailEnv(map[string]string{"AGY_LLM_GATEWAY_API_KEY": v}, nil); err == nil {
			t.Errorf("AGY_LLM_GATEWAY_API_KEY=%q accepted", v)
		}
	}
	// No exemptions: the secret is refused in every variable, including the gateway key var.
	sec := "zone1-secret-value-0123456789"
	for _, k := range []string{"AGY_LLM_GATEWAY_API_KEY", "AGY_LLM_GATEWAY_URL", "OTHER"} {
		env := map[string]string{"AGY_LLM_GATEWAY_API_KEY": adapter.RemotePlaceholderAPIKey, k: "x" + sec}
		if err := verifyZeroSecretJailEnv(env, []string{sec}); err == nil {
			t.Errorf("secret in %s accepted", k)
		}
	}
	_ = agentproc.MinSecretLen
}

// brokerRoundTrip sends one raw HTTP request to the launch's real broker socket
// (exactly the path the in-jail loopback bridge forwards to) and returns the
// status line.
func brokerRoundTrip(t *testing.T, pj *preparedJail, raw string) string {
	t.Helper()
	conn, err := net.DialTimeout("unix", pj.spec.Network.BrokerSocket, 3*time.Second)
	if err != nil {
		t.Fatalf("dial broker: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(conn).ReadString('\n')
	return strings.TrimSpace(line)
}

func TestJailedAgyLoopbackS1GuardThroughRealBroker(t *testing.T) {
	clearAgyHostEnv(t)
	var (
		mu    sync.Mutex
		auths []string
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	req := "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nAuthorization: Bearer " + adapter.RemotePlaceholderAPIKey + "\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"

	for _, optIn := range []bool{false, true} {
		adp := newCanaryAdapter(t)
		withResolver(adp, srv.URL, "openai", testZone1Key, true)
		adp.cfg.GatewayRootCAs = pool
		adp.cfg.GatewayAllowInsecureCredential = optIn
		pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{SpecProviderBaseURLEnv: srv.URL}, nil, "agt_1", "tok_1", false)
		if err != nil {
			t.Fatalf("optIn=%v: %v", optIn, err)
		}
		if st := brokerRoundTrip(t, pj, req); !strings.Contains(st, "200") {
			t.Fatalf("optIn=%v: status %q", optIn, st)
		}
		pj.cleanup()
		mu.Lock()
		got := auths[len(auths)-1]
		mu.Unlock()
		want := "Bearer " + adapter.RemotePlaceholderAPIKey
		if optIn {
			want = "Bearer " + testZone1Key
		}
		if got != want {
			t.Fatalf("optIn=%v: loopback upstream got %q, want %q", optIn, redact(got), redact(want))
		}
	}
}

func redact(v string) string { return strings.ReplaceAll(v, testZone1Key, "<zone1>") }

func TestJailedAgyConnectToUpstreamAndVendorHostsRefused(t *testing.T) {
	clearAgyHostEnv(t)
	adp := newCanaryAdapter(t)
	adp.cfg.AllowDomains = []string{"gw.example.com", "api.openai.com", "generativelanguage.googleapis.com", "*.googleapis.com"}
	withResolver(adp, "https://gw.example.com", "openai", testZone1Key, true)
	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, map[string]string{SpecProviderBaseURLEnv: "https://gw.example.com"}, nil, "agt_1", "tok_1", false)
	if err != nil {
		t.Fatal(err)
	}
	defer pj.cleanup()
	for _, h := range []string{"gw.example.com:443", "api.openai.com:443", "generativelanguage.googleapis.com:443"} {
		if st := brokerRoundTrip(t, pj, "CONNECT "+h+" HTTP/1.1\r\nHost: "+h+"\r\n\r\n"); !strings.Contains(st, "403") {
			t.Fatalf("CONNECT %s: %q, want 403", h, st)
		}
	}
	// Wrong placeholder through the bridge alias is refused and audited.
	st := brokerRoundTrip(t, pj, "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nAuthorization: Bearer nope\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
	if !strings.Contains(st, "403") {
		t.Fatalf("wrong placeholder: %q", st)
	}
}
