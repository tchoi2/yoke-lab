package claudecode

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/testutil/testenv"
)

func TestIsLocalUpstreamURLRejectsNonLoopbackHTTP(t *testing.T) {
	localCases := []string{
		"http://127.0.0.1:45678",
		"http://127.0.0.1:8080/v1",
		"http://[::1]:8080",
		"https://127.0.0.1:8443",
	}
	for _, raw := range localCases {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if !isLocalUpstreamURL(u) {
			t.Errorf("isLocalUpstreamURL(%q) = false, want true", raw)
		}
	}

	nonLocalCases := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5:8080",
		"http://192.168.1.1/v1",
		"http://api.example.com/v1",
		"http://localhost:8080",
		"http://sub.localhost:9000",
		"https://api.anthropic.com",
		"https://api.example.com:8443/v1",
	}
	for _, raw := range nonLocalCases {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if isLocalUpstreamURL(u) {
			t.Errorf("isLocalUpstreamURL(%q) = true, want false (must never bypass SSRF guard)", raw)
		}
	}
}

const (
	testRealKey = "sk-ant-zone1-real-key-0123456789abcdef"
	testPH      = adapter.RemotePlaceholderAPIKey
)

func newJailTestAdapter(t *testing.T, cred string, pool *x509.CertPool, allow []string, optIn ...bool) *Adapter {
	t.Helper()
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	adp, err := New(Config{
		Binary:            "/bin/sh",
		Store:             ds,
		Sandbox:           bwrap.NewProvider(),
		AllowDomains:      allow,
		GatewayCredential: func(string) string { return cred },
		GatewayRootCAs:    pool,

		GatewayAllowInsecureCredential: len(optIn) > 0 && optIn[0],
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return adp
}

func brokerStatus(t *testing.T, sock, raw string) (string, string) {
	t.Helper()
	conn, err := net.DialTimeout("unix", sock, 3*time.Second)
	if err != nil {
		t.Fatalf("dial broker: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, raw)
	body, _ := io.ReadAll(conn)
	text := string(body)
	line, _, _ := strings.Cut(text, "\r\n")
	return line, text
}

func TestPrepareJailedLaunchNeverPutsRealCredentialInJailEnv(t *testing.T) {
	testenv.ClearClaudeGateway(t)
	t.Setenv("ANTHROPIC_API_KEY", testRealKey)
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "auth-token-secret-xyz")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "oauth-token-secret-xyz")
	adp := newJailTestAdapter(t, testRealKey, nil, nil)

	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", map[string]string{
		"ANTHROPIC_API_KEY":       testRealKey, // policy env must not smuggle the key either
		"ANTHROPIC_AUTH_TOKEN":    "auth-token-secret-xyz",
		"CLAUDE_CODE_OAUTH_TOKEN": "oauth-token-secret-xyz",
	}, nil, "agt_1", "tok_1")
	if err != nil {
		t.Fatalf("prepareJailedLaunch: %v", err)
	}
	defer pj.cleanup()

	env := pj.spec.Env
	if env["ANTHROPIC_API_KEY"] != testPH {
		t.Fatalf("ANTHROPIC_API_KEY = %q, want placeholder", env["ANTHROPIC_API_KEY"])
	}
	for _, k := range []string{"ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", SpecProviderBaseURLEnv} {
		if _, ok := env[k]; ok {
			t.Fatalf("%s must not be present in jail env", k)
		}
	}
	for k, v := range env {
		for _, secret := range []string{testRealKey, "auth-token-secret-xyz", "oauth-token-secret-xyz"} {
			if strings.Contains(v, secret) {
				t.Fatalf("jail env %s contains a real secret", k)
			}
		}
	}
	if want := "http://broker.yoke.internal:18080"; env["ANTHROPIC_BASE_URL"] != want {
		t.Fatalf("ANTHROPIC_BASE_URL = %q, want %q (default Anthropic API via gateway)", env["ANTHROPIC_BASE_URL"], want)
	}
	if env["HTTPS_PROXY"] == "" {
		t.Fatalf("proxy env missing")
	}
}

func TestPrepareJailedLaunchModelHostNotConnectable(t *testing.T) {
	testenv.ClearClaudeGateway(t)
	// Operator allowlist even names the default API host; it must still be refused.
	adp := newJailTestAdapter(t, testRealKey, nil, []string{"api.anthropic.com", "example.org"})
	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, nil, "agt_1", "tok_1")
	if err != nil {
		t.Fatalf("prepareJailedLaunch: %v", err)
	}
	defer pj.cleanup()
	sock := pj.spec.Network.BrokerSocket
	status, _ := brokerStatus(t, sock, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT api.anthropic.com: %q, want 403", status)
	}
	status, _ = brokerStatus(t, sock, "CONNECT broker.yoke.internal:443 HTTP/1.1\r\nHost: broker.yoke.internal:443\r\n\r\n")
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT broker host: %q, want 403", status)
	}
}

func TestPrepareJailedLaunchSpecProviderBaseURLOverridesDaemonEnv(t *testing.T) {
	var specGot, daemonGot atomic.Value
	handler := func(dst *atomic.Value) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dst.Store(r.Header.Get("X-Api-Key") + "|" + r.URL.Path)
			_, _ = io.WriteString(w, "{}")
		})
	}
	specSrv := httptest.NewTLSServer(handler(&specGot))
	defer specSrv.Close()
	daemonSrv := httptest.NewServer(handler(&daemonGot))
	defer daemonSrv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(specSrv.Certificate())

	testenv.ClearClaudeGateway(t)
	t.Setenv("ANTHROPIC_BASE_URL", daemonSrv.URL)
	adp := newJailTestAdapter(t, testRealKey, pool, nil, true)
	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", map[string]string{
		SpecProviderBaseURLEnv: specSrv.URL + "/prefix",
	}, nil, "agt_1", "tok_1")
	if err != nil {
		t.Fatalf("prepareJailedLaunch: %v", err)
	}
	defer pj.cleanup()
	if want := "http://broker.yoke.internal:18080/prefix"; pj.spec.Env["ANTHROPIC_BASE_URL"] != want {
		t.Fatalf("ANTHROPIC_BASE_URL = %q, want %q", pj.spec.Env["ANTHROPIC_BASE_URL"], want)
	}
	raw := "POST /prefix/v1/messages HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nx-api-key: " + testPH + "\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
	status, _ := brokerStatus(t, pj.spec.Network.BrokerSocket, raw)
	if !strings.Contains(status, "200") {
		t.Fatalf("gateway status = %q", status)
	}
	// Out-of-prefix and non-Claude paths are refused by the broker allowlist.
	for _, bad := range []string{"POST /v1/messages", "POST /prefix/debug/echo", "DELETE /prefix/v1/messages"} {
		rawBad := bad + " HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nx-api-key: " + testPH + "\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
		if st, _ := brokerStatus(t, pj.spec.Network.BrokerSocket, rawBad); !strings.Contains(st, "403") {
			t.Fatalf("%s: status %q, want 403", bad, st)
		}
	}
	if got, _ := specGot.Load().(string); got != testRealKey+"|/prefix/v1/messages" {
		t.Fatalf("spec upstream received %q, want Zone 1 key on /prefix/v1/messages", got)
	}
	if got := daemonGot.Load(); got != nil {
		t.Fatalf("daemon ANTHROPIC_BASE_URL upstream must not be contacted, got %v", got)
	}
}

func TestPrepareJailedLaunchFailsClosed(t *testing.T) {
	testenv.ClearClaudeGateway(t)
	tmpBefore := globJailTmp(t)

	cases := []struct {
		name   string
		cred   string
		policy map[string]string
		want   string
	}{
		{"no zone1 credential for default upstream", "", nil, "no Zone 1 credential"},
		{"refusal names providers and anthropic key", "", nil, "[[providers]]"},
		{"refusal names kind anthropic", "", nil, "anthropic_api_key"},
		{"credential equals placeholder", testPH, nil, "must not equal"},
		{"plain http remote upstream", testRealKey, map[string]string{SpecProviderBaseURLEnv: "http://gw.example.test"}, "must use https"},
		{"userinfo upstream", testRealKey, map[string]string{SpecProviderBaseURLEnv: "https://u:p@gw.example.test"}, "userinfo"},
		{"non http scheme", testRealKey, map[string]string{SpecProviderBaseURLEnv: "ftp://gw.example.test"}, "http(s)"},
	}
	for _, tc := range cases {
		adp := newJailTestAdapter(t, tc.cred, nil, nil)
		pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", tc.policy, nil, "agt_1", "tok_1")
		if err == nil {
			pj.cleanup()
			t.Fatalf("%s: expected refusal", tc.name)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: error %q does not contain %q", tc.name, err, tc.want)
		}
		if strings.Contains(err.Error(), testRealKey) {
			t.Fatalf("%s: error leaks credential", tc.name)
		}
	}
	if after := globJailTmp(t); len(after) != len(tmpBefore) {
		t.Fatalf("refused launches leaked jail temp dirs: before=%d after=%d", len(tmpBefore), len(after))
	}
}

func globJailTmp(t *testing.T) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(os.TempDir(), "yoke-cc-jail-*"))
	return m
}

func TestPrepareJailedLaunchLoopbackReplayWithoutCredential(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("X-Api-Key"))
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	testenv.ClearClaudeGateway(t)
	t.Setenv("ANTHROPIC_BASE_URL", srv.URL)
	adp := newJailTestAdapter(t, "", nil, nil)
	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", nil, nil, "agt_1", "tok_1")
	if err != nil {
		t.Fatalf("loopback replay without credential must still launch: %v", err)
	}
	defer pj.cleanup()
	if pj.spec.Env["ANTHROPIC_API_KEY"] != testPH {
		t.Fatalf("jail key must be placeholder")
	}
	raw := "POST /v1/messages HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nx-api-key: " + testPH + "\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
	if status, _ := brokerStatus(t, pj.spec.Network.BrokerSocket, raw); !strings.Contains(status, "200") {
		t.Fatalf("status = %q", status)
	}
	if v, _ := got.Load().(string); v != testPH {
		t.Fatalf("replay upstream saw %q, want only the placeholder", v)
	}
}

func TestVerifyZeroSecretJailEnv(t *testing.T) {
	good := func() map[string]string {
		return map[string]string{"ANTHROPIC_API_KEY": testPH, "ANTHROPIC_BASE_URL": "http://broker.yoke.internal:18080", "HOME": "/h"}
	}
	if err := verifyZeroSecretJailEnv(good(), []string{testRealKey}); err != nil {
		t.Fatalf("good env refused: %v", err)
	}
	bad := map[string]func(map[string]string){
		"real api key":      func(m map[string]string) { m["ANTHROPIC_API_KEY"] = testRealKey },
		"empty api key":     func(m map[string]string) { m["ANTHROPIC_API_KEY"] = "" },
		"missing api key":   func(m map[string]string) { delete(m, "ANTHROPIC_API_KEY") },
		"auth token":        func(m map[string]string) { m["ANTHROPIC_AUTH_TOKEN"] = "anything" },
		"oauth token":       func(m map[string]string) { m["CLAUDE_CODE_OAUTH_TOKEN"] = "anything" },
		"key in other var":  func(m map[string]string) { m["SOME_OTHER"] = "x" + testRealKey },
		"key in base url":   func(m map[string]string) { m["ANTHROPIC_BASE_URL"] = "http://h/?k=" + testRealKey },
		"placeholder+extra": func(m map[string]string) { m["ANTHROPIC_API_KEY"] = testPH + "x" },
	}
	for name, mut := range bad {
		m := good()
		mut(m)
		err := verifyZeroSecretJailEnv(m, []string{testRealKey})
		if err == nil {
			t.Fatalf("%s: expected refusal", name)
		}
		if strings.Contains(err.Error(), testRealKey) {
			t.Fatalf("%s: error leaks credential: %v", name, err)
		}
	}
}

func TestPrepareJailedLaunchLoopbackUpstreamNeverGetsRealKeyWithoutOptIn(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Header.Get("X-Api-Key"))
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	testenv.ClearClaudeGateway(t)
	t.Setenv("ANTHROPIC_API_KEY", testRealKey)
	raw := "POST /v1/messages HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nx-api-key: " + testPH + "\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"

	// Real key configured, loopback http upstream, no opt-in: upstream sees only the placeholder.
	adp := newJailTestAdapter(t, testRealKey, nil, nil)
	pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", map[string]string{SpecProviderBaseURLEnv: srv.URL}, nil, "agt_1", "tok_1")
	if err != nil {
		t.Fatalf("prepareJailedLaunch: %v", err)
	}
	if st, _ := brokerStatus(t, pj.spec.Network.BrokerSocket, raw); !strings.Contains(st, "200") {
		t.Fatalf("status %q", st)
	}
	pj.cleanup()
	if v, _ := got.Load().(string); v != testPH || strings.Contains(v, testRealKey) {
		t.Fatalf("loopback upstream without opt-in received %q, want only the placeholder", v)
	}

	// With the explicit opt-in the real key is injected.
	adp = newJailTestAdapter(t, testRealKey, nil, nil, true)
	pj, err = adp.prepareJailedLaunch(t.TempDir(), "{}", map[string]string{SpecProviderBaseURLEnv: srv.URL}, nil, "agt_1", "tok_1")
	if err != nil {
		t.Fatalf("prepareJailedLaunch(opt-in): %v", err)
	}
	defer pj.cleanup()
	if st, _ := brokerStatus(t, pj.spec.Network.BrokerSocket, raw); !strings.Contains(st, "200") {
		t.Fatalf("status %q", st)
	}
	if v, _ := got.Load().(string); v != testRealKey {
		t.Fatalf("opt-in upstream did not receive the Zone 1 key")
	}
}

func TestPrepareJailedLaunchRejectsUnsafeUpstreamPaths(t *testing.T) {
	testenv.ClearClaudeGateway(t)
	adp := newJailTestAdapter(t, testRealKey, nil, nil)
	for _, base := range []string{
		"https://gw.example.test/a/../b",
		"https://gw.example.test/a%2fb",
		"https://gw.example.test//x",
		"https://gw.example.test/a;x=1",
		"https://localhost/v1", // names resolve via DNS and hit the SSRF guard, never trusted as loopback
	} {
		pj, err := adp.prepareJailedLaunch(t.TempDir(), "{}", map[string]string{SpecProviderBaseURLEnv: base}, nil, "agt_1", "tok_1")
		if strings.HasSuffix(base, "localhost/v1") {
			if err != nil {
				t.Fatalf("%s: launch should succeed (broker enforces SSRF at request time): %v", base, err)
			}
			if isLocalUpstreamURL(mustParse(t, base)) {
				t.Fatalf("localhost name must not be loopback-trusted")
			}
			pj.cleanup()
			continue
		}
		if err == nil {
			pj.cleanup()
			t.Fatalf("%s: expected refusal", base)
		}
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestAttachPTYRefusedWhenJailConfigured(t *testing.T) {
	adp := newJailTestAdapter(t, testRealKey, nil, nil)
	err := adp.AttachPTY(context.Background(), adapter.AttachPTYReq{AgentID: "a", NativeSessionID: "n"})
	if err == nil || !strings.Contains(err.Error(), "jail is configured") {
		t.Fatalf("AttachPTY with jail configured: err = %v, want refusal", err)
	}
}
