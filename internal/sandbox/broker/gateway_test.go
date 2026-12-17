package broker

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const (
	testPlaceholder = "yoke-placeholder"
	testRealCred    = "sk-ant-zone1-test-credential-0123456789"
)

type gwCapture struct {
	mu   sync.Mutex
	reqs []http.Header
	path []string
}

func (c *gwCapture) add(r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reqs = append(c.reqs, r.Header.Clone())
	c.path = append(c.path, r.URL.RequestURI())
}

func (c *gwCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.reqs)
}

func startFakeTLSGateway(t *testing.T) (*httptest.Server, *x509.CertPool, *gwCapture) {
	t.Helper()
	cap := &gwCapture{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		cap.add(r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool, cap
}

func startGatewayBroker(t *testing.T, cfg Config) (*EgressBroker, string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "sock", "broker.sock")
	cfg.SocketPath = sock
	b, err := StartEgressBroker(cfg)
	if err != nil {
		t.Fatalf("StartEgressBroker: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b, sock
}

func gwRequest(path string, headers ...string) string {
	var sb strings.Builder
	sb.WriteString("POST " + path + " HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nContent-Length: 2\r\nConnection: close\r\n")
	for _, h := range headers {
		sb.WriteString(h + "\r\n")
	}
	sb.WriteString("\r\n{}")
	return sb.String()
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestGatewaySwapsPlaceholderForCredential(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	b, sock := startGatewayBroker(t, Config{Gateway: &GatewayConfig{
		Upstream:              mustURL(t, srv.URL),
		Placeholder:           testPlaceholder,
		Credential:            testRealCred,
		AllowLoopbackUpstream: true, AllowInsecureCredential: true,
		RootCAs: pool,
	}})

	status, full := sendRawOverUnix(t, sock, gwRequest("/v1/messages?beta=true", "x-api-key: "+testPlaceholder, "anthropic-version: 2023-06-01", "Proxy-Authorization: Basic abc"))
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q, full=%s", status, full)
	}
	if cap.count() != 1 {
		t.Fatalf("upstream requests = %d, want 1", cap.count())
	}
	h := cap.reqs[0]
	if got := h.Get("X-Api-Key"); got != testRealCred {
		t.Fatalf("upstream x-api-key = %q, want Zone 1 credential", got)
	}
	if h.Get("Authorization") != "" || h.Get("Proxy-Authorization") != "" {
		t.Fatalf("unexpected Authorization/Proxy-Authorization upstream: %v", h)
	}
	if h.Get("Anthropic-Version") != "2023-06-01" {
		t.Fatalf("anthropic-version not forwarded: %v", h)
	}
	if cap.path[0] != "/v1/messages?beta=true" {
		t.Fatalf("upstream path = %q", cap.path[0])
	}
	if strings.Contains(full, testRealCred) {
		t.Fatalf("real credential leaked into jail-facing response")
	}
	for _, e := range b.AuditLog() {
		if strings.Contains(e.Target+e.Reason, testRealCred) || strings.Contains(e.Target+e.Reason, testPlaceholder) {
			t.Fatalf("audit entry contains credential material: %+v", e)
		}
	}
}

func TestGatewayBearerAndAbsoluteForm(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	_, sock := startGatewayBroker(t, Config{Gateway: &GatewayConfig{
		Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder, Credential: testRealCred,
		AllowLoopbackUpstream: true, AllowInsecureCredential: true, RootCAs: pool,
	}})
	raw := "POST http://broker.yoke.internal:18080/v1/messages HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nAuthorization: Bearer " + testPlaceholder + "\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
	status, _ := sendRawOverUnix(t, sock, raw)
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q", status)
	}
	if got := cap.reqs[0].Get("Authorization"); got != "Bearer "+testRealCred {
		t.Fatalf("upstream Authorization = %q", got)
	}
	if cap.reqs[0].Get("X-Api-Key") != "" {
		t.Fatalf("x-api-key must not be set for bearer swap")
	}
}

func TestGatewayDeniesNonPlaceholderAndAudits(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	var sinkMu sync.Mutex
	var sink []AuditEntry
	b, sock := startGatewayBroker(t, Config{
		OnAudit: func(e AuditEntry) { sinkMu.Lock(); sink = append(sink, e); sinkMu.Unlock() },
		Gateway: &GatewayConfig{
			Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder, Credential: testRealCred,
			AllowLoopbackUpstream: true, AllowInsecureCredential: true, RootCAs: pool,
		},
	})
	wrongKey := "sk-ant-attacker-supplied-key"
	cases := []struct {
		name    string
		headers []string
		reason  string
	}{
		{"wrong key", []string{"x-api-key: " + wrongKey}, "not the exact placeholder"},
		{"empty key", []string{"x-api-key: "}, "not the exact placeholder"},
		{"missing", nil, "missing credential"},
		{"prefix of placeholder", []string{"x-api-key: yoke-placeholde"}, "not the exact placeholder"},
		{"placeholder plus suffix", []string{"x-api-key: yoke-placeholder-x"}, "not the exact placeholder"},
		{"wrong bearer", []string{"Authorization: Bearer " + wrongKey}, "not the exact placeholder"},
		{"mixed valid and wrong", []string{"x-api-key: " + testPlaceholder, "Authorization: Bearer " + wrongKey}, "not the exact placeholder"},
		{"duplicate key headers", []string{"x-api-key: " + testPlaceholder, "x-api-key: " + testPlaceholder}, "not the exact placeholder"},
		{"basic scheme", []string{"Authorization: Basic " + testPlaceholder}, "not the exact placeholder"},
	}
	for i, tc := range cases {
		before := b.DeniedCount()
		status, full := sendRawOverUnix(t, sock, gwRequest("/v1/messages", tc.headers...))
		if !strings.Contains(status, "403") {
			t.Fatalf("%s: status = %q, want 403", tc.name, status)
		}
		if strings.Contains(full, wrongKey) || strings.Contains(full, testRealCred) {
			t.Fatalf("%s: response leaked credential material", tc.name)
		}
		if b.DeniedCount() != before+1 {
			t.Fatalf("%s: denied counter not incremented", tc.name)
		}
		audit := b.AuditLog()
		last := audit[len(audit)-1]
		if last.Allowed || last.Route != "gateway" || !strings.Contains(last.Reason, tc.reason) {
			t.Fatalf("%s: audit entry = %+v", tc.name, last)
		}
		if strings.Contains(last.Reason+last.Target, wrongKey) {
			t.Fatalf("%s: audit entry contains credential", tc.name)
		}
		sinkMu.Lock()
		n := len(sink)
		sinkMu.Unlock()
		if n != i+1 {
			t.Fatalf("%s: OnAudit calls = %d, want %d", tc.name, n, i+1)
		}
	}
	if cap.count() != 0 {
		t.Fatalf("upstream received %d requests from denied callers, want 0", cap.count())
	}
}

func TestGatewayRefusesOtherOriginFormHostsAndConnect(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	host := "127.0.0.1"
	_, sock := startGatewayBroker(t, Config{
		// Even an operator allowlist entry for the upstream host must not make it CONNECT-able.
		AllowDomains: []string{host, "other.example.com"},
		Gateway: &GatewayConfig{
			Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder, Credential: testRealCred,
			AllowLoopbackUpstream: true, AllowInsecureCredential: true, RootCAs: pool,
		},
	})
	_, port, _ := net.SplitHostPort(mustURL(t, srv.URL).Host)

	status, _ := sendRawOverUnix(t, sock, "CONNECT "+host+":"+port+" HTTP/1.1\r\nHost: "+host+":"+port+"\r\n\r\n")
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT to gateway upstream host: status = %q, want 403", status)
	}
	status, _ = sendRawOverUnix(t, sock, "POST http://"+host+":"+port+"/v1/messages HTTP/1.1\r\nHost: "+host+"\r\nx-api-key: "+testPlaceholder+"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
	if !strings.Contains(status, "403") {
		t.Fatalf("proxy-form to gateway upstream host: status = %q, want 403", status)
	}
	status, _ = sendRawOverUnix(t, sock, "POST /v1/messages HTTP/1.1\r\nHost: evil.example.com\r\nx-api-key: "+testPlaceholder+"\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
	if !strings.Contains(status, "403") {
		t.Fatalf("origin-form foreign Host: status = %q, want 403", status)
	}
	if cap.count() != 0 {
		t.Fatalf("upstream reached via a non-gateway path: %d", cap.count())
	}
}

func TestGatewayVerifiesUpstreamTLS(t *testing.T) {
	srv, _, cap := startFakeTLSGateway(t)
	// No RootCAs: the httptest certificate is not trusted, so the request must fail
	// closed instead of falling back to InsecureSkipVerify.
	_, sock := startGatewayBroker(t, Config{Gateway: &GatewayConfig{
		Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder, Credential: testRealCred,
		AllowLoopbackUpstream: true, AllowInsecureCredential: true,
	}})
	status, full := sendRawOverUnix(t, sock, gwRequest("/v1/messages", "x-api-key: "+testPlaceholder))
	if !strings.Contains(status, "502") {
		t.Fatalf("status = %q, want 502", status)
	}
	if strings.Contains(full, testRealCred) {
		t.Fatalf("error response leaked credential")
	}
	if cap.count() != 0 {
		t.Fatalf("upstream handler ran despite untrusted certificate")
	}
}

func TestGatewaySSRFGuardOnNonLoopbackUpstream(t *testing.T) {
	var dialed bool
	b, sock := startGatewayBroker(t, Config{
		Gateway: &GatewayConfig{
			Upstream: mustURL(t, "https://gateway.example.test"), Placeholder: testPlaceholder, Credential: testRealCred,
		},
		lookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil // DNS rebinding to loopback
		},
		dialAddr: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = true
			return nil, fmt.Errorf("must not dial")
		},
	})
	status, _ := sendRawOverUnix(t, sock, gwRequest("/v1/messages", "x-api-key: "+testPlaceholder))
	if !strings.Contains(status, "403") {
		t.Fatalf("status = %q, want 403 SSRF denial", status)
	}
	if dialed {
		t.Fatalf("broker dialed a forbidden address")
	}
	last := b.AuditLog()
	if r := last[len(last)-1].Reason; !strings.Contains(r, "SSRF") {
		t.Fatalf("last audit reason = %q", r)
	}
}

func TestGatewayLoopbackReplayWithoutCredentialForwardsPlaceholderOnly(t *testing.T) {
	cap := &gwCapture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.add(r)
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	_, sock := startGatewayBroker(t, Config{Gateway: &GatewayConfig{
		Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder, AllowLoopbackUpstream: true,
	}})
	status, _ := sendRawOverUnix(t, sock, gwRequest("/v1/messages", "x-api-key: "+testPlaceholder))
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q", status)
	}
	if got := cap.reqs[0].Get("X-Api-Key"); got != testPlaceholder {
		t.Fatalf("replay upstream x-api-key = %q", got)
	}
	status, _ = sendRawOverUnix(t, sock, gwRequest("/v1/messages", "x-api-key: nope"))
	if !strings.Contains(status, "403") {
		t.Fatalf("wrong key on replay route: status = %q, want 403", status)
	}
}

func TestGatewayConfigValidation(t *testing.T) {
	start := func(g *GatewayConfig, mod func(*Config)) error {
		cfg := Config{SocketPath: filepath.Join(t.TempDir(), "s", "b.sock"), Gateway: g}
		if mod != nil {
			mod(&cfg)
		}
		b, err := StartEgressBroker(cfg)
		if err == nil {
			_ = b.Close()
		}
		return err
	}
	ok := func() *GatewayConfig {
		return &GatewayConfig{Upstream: mustURL(t, "https://api.anthropic.com"), Placeholder: testPlaceholder, Credential: testRealCred}
	}
	if err := start(ok(), nil); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	for name, mut := range map[string]func(*GatewayConfig){
		"missing credential":     func(g *GatewayConfig) { g.Credential = "" },
		"missing placeholder":    func(g *GatewayConfig) { g.Placeholder = "" },
		"credential=placeholder": func(g *GatewayConfig) { g.Credential = g.Placeholder },
		"plain http remote":      func(g *GatewayConfig) { g.Upstream = mustURL(t, "http://api.anthropic.com") },
		"userinfo":               func(g *GatewayConfig) { g.Upstream = mustURL(t, "https://u:p@api.anthropic.com") },
		"nil upstream":           func(g *GatewayConfig) { g.Upstream = nil },
	} {
		g := ok()
		mut(g)
		if err := start(g, nil); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
	if err := start(ok(), func(c *Config) { c.DefaultUpstream = mustURL(t, "http://127.0.0.1:1") }); err == nil {
		t.Fatalf("gateway + DefaultUpstream must be rejected")
	}
}

func TestGatewayProtectedHostsNotConnectable(t *testing.T) {
	srv, pool, _ := startFakeTLSGateway(t)
	_, sock := startGatewayBroker(t, Config{
		AllowDomains: []string{"api.anthropic.com", "*.anthropic.com", "keep.example.com"},
		Gateway: &GatewayConfig{
			Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder, Credential: testRealCred,
			AllowLoopbackUpstream: true, AllowInsecureCredential: true, RootCAs: pool, ProtectedHosts: []string{"api.anthropic.com"},
		},
		lookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		dialAddr: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, fmt.Errorf("dial refused in test")
		},
	})
	status, _ := sendRawOverUnix(t, sock, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT protected host: %q, want 403 allowlist denial", status)
	}
	// A non-protected allowlisted host still reaches the dial stage (502 = dial failed, not 403).
	status, _ = sendRawOverUnix(t, sock, "CONNECT keep.example.com:443 HTTP/1.1\r\nHost: keep.example.com:443\r\n\r\n")
	if !strings.Contains(status, "502") {
		t.Fatalf("CONNECT keep.example.com: %q, want 502 (allowed, dial failed)", status)
	}
}

func TestDropRulesCoveringHost(t *testing.T) {
	var rules []domainRule
	for _, raw := range []string{"api.anthropic.com", "api.anthropic.com:8443", "*.anthropic.com", "keep.example.com"} {
		r, err := parseDomainRule(raw)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	got := dropRulesCoveringHost(rules, "api.anthropic.com")
	if len(got) != 1 || got[0].host != "keep.example.com" {
		t.Fatalf("remaining rules = %+v", got)
	}
}
