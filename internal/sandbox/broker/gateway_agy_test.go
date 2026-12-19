package broker

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The openai / genai gateway protocols serve agy. Their route tables below are
// the exact HTTP surface real agy 1.6.1 was observed to call (see
// docs/security.md); everything else must be refused with 403 and audited.

const agyRealCred = "sk-zone1-agy-test-credential-0123456789"

// bearerReflectingUpstream echoes the upstream Authorization value in headers
// and body (raw, Bearer and base64 forms) to model a hostile or sloppy gateway.
func bearerReflectingUpstream(t *testing.T) (*httptest.Server, *x509.CertPool, *gwCapture) {
	t.Helper()
	cap := &gwCapture{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		cap.add(r)
		auth := r.Header.Get("Authorization")
		key := strings.TrimPrefix(auth, "Bearer ")
		w.Header().Set("X-Debug-Auth", auth)
		w.Header().Set("X-Debug-Key-B64", base64.StdEncoding.EncodeToString([]byte(key)))
		w.Header().Set("X-Debug-Key-B64URL", base64.RawURLEncoding.EncodeToString([]byte(key)))
		_, _ = fmt.Fprintf(w, "echo method=%s path=%s auth=%s b64=%s\n", r.Method, r.URL.RequestURI(), auth,
			base64.StdEncoding.EncodeToString([]byte(auth)))
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool, cap
}

func agyBroker(t *testing.T, proto GatewayProtocol, upstream string, pool *x509.CertPool, prefix string) (*EgressBroker, string) {
	t.Helper()
	return startGatewayBroker(t, Config{Gateway: &GatewayConfig{
		Upstream: mustURL(t, upstream), Placeholder: testPlaceholder, Credential: agyRealCred,
		AllowLoopbackUpstream: true, AllowInsecureCredential: true, RootCAs: pool, PathPrefix: prefix,
		Protocol: proto, AcceptLoopbackBridgeHost: true,
	}})
}

// agyReq builds an origin-form request as agy sends it to the in-jail loopback
// bridge (Host 127.0.0.1:18080, Authorization: Bearer <placeholder>).
func agyReq(method, target string, extra ...string) string {
	return agyReqHost("127.0.0.1:18080", method, target, append([]string{"Authorization: Bearer " + testPlaceholder}, extra...)...)
}

func agyReqHost(host, method, target string, extra ...string) string {
	var sb strings.Builder
	sb.WriteString(method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 2\r\nConnection: close\r\n")
	for _, h := range extra {
		sb.WriteString(h + "\r\n")
	}
	sb.WriteString("\r\n{}")
	return sb.String()
}

func assertDeniedAudited(t *testing.T, b *EgressBroker, status, what string) {
	t.Helper()
	if !strings.Contains(status, "403") {
		t.Fatalf("%s: status %q, want 403", what, status)
	}
	log := b.AuditLog()
	if len(log) == 0 {
		t.Fatalf("%s: no audit entry", what)
	}
	last := log[len(log)-1]
	if last.Allowed || last.Route != "gateway" {
		t.Fatalf("%s: last audit entry %+v, want a gateway denial", what, last)
	}
	if strings.Contains(last.Reason+last.Target, agyRealCred) {
		t.Fatalf("%s: audit entry leaks the credential", what)
	}
}

func TestAgyGatewayRouteAllowlist(t *testing.T) {
	type route struct{ method, target string }
	cases := []struct {
		proto   GatewayProtocol
		prefix  string
		allowed []route
		denied  []route
	}{
		{
			proto: GatewayProtocolOpenAI, prefix: "",
			allowed: []route{{"POST", "/v1/chat/completions"}, {"GET", "/v1/models"}},
			denied: []route{
				{"GET", "/v1/chat/completions"}, {"POST", "/v1/models"}, {"PUT", "/v1/chat/completions"},
				{"DELETE", "/v1/chat/completions"}, {"TRACE", "/v1/chat/completions"}, {"PATCH", "/v1/models"},
				{"OPTIONS", "/v1/chat/completions"}, {"HEAD", "/v1/models"},
				{"POST", "/chat/completions"}, {"POST", "/v1/v1/chat/completions"}, {"POST", "/v1/completions"},
				{"POST", "/v1/embeddings"}, {"POST", "/v1/responses"}, {"GET", "/v1/models/gpt-x"},
				{"POST", "/v1/chat/completions/"}, {"POST", "//v1/chat/completions"}, {"POST", "/v1//chat/completions"},
				{"POST", "/v1/./chat/completions"}, {"POST", "/v1/x/../chat/completions"}, {"POST", "/v1/chat%2fcompletions"},
				{"POST", "/v1/chat/completions;x"}, {"POST", "/V1/chat/completions"}, {"POST", "/v1/messages"},
			},
		},
		{
			proto: GatewayProtocolOpenAI, prefix: "/pfx",
			allowed: []route{{"POST", "/pfx/v1/chat/completions"}, {"GET", "/pfx/v1/models"}},
			denied: []route{
				{"POST", "/v1/chat/completions"}, {"POST", "/pfx/chat/completions"}, {"POST", "/other/v1/chat/completions"},
				{"POST", "/pfx/../v1/chat/completions"}, {"POST", "/pfxx/v1/chat/completions"}, {"POST", "/pfx%2fv1/chat/completions"},
			},
		},
		{
			proto: GatewayProtocolOpenAI, prefix: "/pfx/v1",
			allowed: []route{{"POST", "/pfx/v1/chat/completions"}, {"GET", "/pfx/v1/models"}},
			denied:  []route{{"POST", "/pfx/v1/v1/chat/completions"}, {"GET", "/pfx/v1/v1/models"}},
		},
		{
			proto: GatewayProtocolGenAI, prefix: "",
			allowed: []route{
				{"POST", "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"},
				{"POST", "/v1beta/models/fake_model.v2:streamGenerateContent"},
				{"GET", "/v1beta/models?pageSize=1000"}, {"GET", "/v1beta/models"},
			},
			denied: []route{
				{"POST", "/v1beta/models/m:generateContent"}, {"POST", "/v1beta/models/m:countTokens"},
				{"POST", "/v1beta/models/m:embedContent"}, {"POST", "/v1beta/models/:streamGenerateContent"},
				{"POST", "/v1beta/models/a/b:streamGenerateContent"}, {"POST", "/v1beta/models/.x:streamGenerateContent"},
				{"POST", "/v1beta/models/m:streamGenerateContentX"}, {"POST", "/v1beta/models/m%3AstreamGenerateContent"},
				{"POST", "/v1beta/models/m:streamGenerateContent/"}, {"GET", "/v1beta/models/m"},
				{"GET", "/v1beta/models/m:streamGenerateContent"}, {"DELETE", "/v1beta/models"}, {"PUT", "/v1beta/models"},
				{"TRACE", "/v1beta/models"}, {"POST", "/v1/models/m:streamGenerateContent"}, {"GET", "/v1beta/files"},
				{"POST", "/v1beta/tunedModels/m:streamGenerateContent"}, {"POST", "/v1beta/cachedContents"},
				{"POST", "/v1beta/v1beta/models/m:streamGenerateContent"}, {"POST", "//v1beta/models/m:streamGenerateContent"},
			},
		},
		{
			proto: GatewayProtocolGenAI, prefix: "/pfx/v1beta",
			allowed: []route{{"POST", "/pfx/v1beta/models/m:streamGenerateContent?alt=sse"}, {"GET", "/pfx/v1beta/models"}},
			denied:  []route{{"POST", "/pfx/v1beta/v1beta/models/m:streamGenerateContent"}, {"POST", "/v1beta/models/m:streamGenerateContent"}},
		},
	}
	for _, tc := range cases {
		srv, pool, cap := startFakeTLSGateway(t)
		b, sock := agyBroker(t, tc.proto, srv.URL, pool, tc.prefix)
		for _, r := range tc.allowed {
			status, full := sendRawOverUnix(t, sock, agyReq(r.method, r.target))
			if !strings.Contains(status, "200") {
				t.Fatalf("%s prefix=%q %s %s: status %q (%s)", tc.proto, tc.prefix, r.method, r.target, status, full)
			}
		}
		if cap.count() != len(tc.allowed) {
			t.Fatalf("%s: upstream saw %d requests, want %d", tc.proto, cap.count(), len(tc.allowed))
		}
		for _, r := range tc.denied {
			status, _ := sendRawOverUnix(t, sock, agyReq(r.method, r.target))
			assertDeniedAudited(t, b, status, fmt.Sprintf("%s prefix=%q %s %s", tc.proto, tc.prefix, r.method, r.target))
		}
		if cap.count() != len(tc.allowed) {
			t.Fatalf("%s: a denied route reached the upstream (%d requests)", tc.proto, cap.count())
		}
	}
}

func TestAgyGatewayBearerPlaceholderOnly(t *testing.T) {
	for _, proto := range []GatewayProtocol{GatewayProtocolOpenAI, GatewayProtocolGenAI} {
		target := "/v1/chat/completions"
		if proto == GatewayProtocolGenAI {
			target = "/v1beta/models/m:streamGenerateContent?alt=sse"
		}
		srv, pool, cap := startFakeTLSGateway(t)
		b, sock := agyBroker(t, proto, srv.URL, pool, "")
		bad := map[string][]string{
			"missing":            nil,
			"empty bearer":       {"Authorization: Bearer "},
			"wrong bearer":       {"Authorization: Bearer sk-wrong"},
			"placeholder prefix": {"Authorization: Bearer " + testPlaceholder + "x"},
			"placeholder suffix": {"Authorization: Bearer x" + testPlaceholder},
			"no scheme":          {"Authorization: " + testPlaceholder},
			"basic scheme":       {"Authorization: Basic " + testPlaceholder},
			"duplicate auth":     {"Authorization: Bearer " + testPlaceholder, "Authorization: Bearer " + testPlaceholder},
			"x-api-key alone":    {"x-api-key: " + testPlaceholder},
			"extra x-api-key":    {"Authorization: Bearer " + testPlaceholder, "x-api-key: " + testPlaceholder},
			"extra goog key":     {"Authorization: Bearer " + testPlaceholder, "x-goog-api-key: " + testPlaceholder},
			"extra api-key":      {"Authorization: Bearer " + testPlaceholder, "api-key: " + testPlaceholder},
			"goog key alone":     {"x-goog-api-key: " + testPlaceholder},
			"real key bearer":    {"Authorization: Bearer " + agyRealCred},
		}
		for name, hdrs := range bad {
			status, _ := sendRawOverUnix(t, sock, agyReqHost("127.0.0.1:18080", "POST", target, hdrs...))
			assertDeniedAudited(t, b, status, string(proto)+" "+name)
		}
		if cap.count() != 0 {
			t.Fatalf("%s: a non-placeholder request reached the upstream", proto)
		}
		// Exact placeholder, case-insensitive scheme: swapped for the Zone 1 key.
		for _, scheme := range []string{"Bearer ", "bearer "} {
			status, full := sendRawOverUnix(t, sock, agyReqHost("127.0.0.1:18080", "POST", target, "Authorization: "+scheme+testPlaceholder))
			if !strings.Contains(status, "200") {
				t.Fatalf("%s good: status %q %s", proto, status, full)
			}
		}
		for i, h := range cap.reqs {
			if got := h.Get("Authorization"); got != "Bearer "+agyRealCred {
				t.Fatalf("%s upstream[%d] Authorization = %q, want swapped Zone 1 key", proto, i, got)
			}
			for k, vs := range h {
				for _, v := range vs {
					if strings.Contains(v, testPlaceholder) {
						t.Fatalf("%s: placeholder reached upstream in %s", proto, k)
					}
				}
			}
			for _, k := range []string{"X-Api-Key", "X-Goog-Api-Key", "Api-Key"} {
				if h.Get(k) != "" {
					t.Fatalf("%s: %s reached upstream", proto, k)
				}
			}
		}
	}
}

func TestAgyGatewayQueryFilter(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	_, sock := agyBroker(t, GatewayProtocolOpenAI, srv.URL, pool, "")
	for _, target := range []string{"/v1/chat/completions?key=x&beta=true", "/v1/models?limit=5&x=/admin"} {
		method := "POST"
		if strings.HasPrefix(target, "/v1/models") {
			method = "GET"
		}
		if status, _ := sendRawOverUnix(t, sock, agyReq(method, target)); !strings.Contains(status, "200") {
			t.Fatalf("%s: %q", target, status)
		}
	}
	if cap.path[0] != "/v1/chat/completions" || cap.path[1] != "/v1/models" {
		t.Fatalf("openai query not dropped: %q", cap.path)
	}

	srv2, pool2, cap2 := startFakeTLSGateway(t)
	_, sock2 := agyBroker(t, GatewayProtocolGenAI, srv2.URL, pool2, "")
	for _, tc := range []struct{ method, target, want string }{
		{"POST", "/v1beta/models/m:streamGenerateContent?alt=sse&key=AIzaX&x=1", "/v1beta/models/m:streamGenerateContent?alt=sse"},
		{"POST", "/v1beta/models/m:streamGenerateContent?alt=json", "/v1beta/models/m:streamGenerateContent"},
		{"POST", "/v1beta/models/m:streamGenerateContent?pageSize=5", "/v1beta/models/m:streamGenerateContent"},
		{"GET", "/v1beta/models?pageSize=1000&key=AIzaX&alt=sse", "/v1beta/models?pageSize=1000"},
		{"GET", "/v1beta/models?pageSize=10000", "/v1beta/models"},
		{"GET", "/v1beta/models?pageSize=-1", "/v1beta/models"},
		{"GET", "/v1beta/models?pageSize=5&pageToken=abc_DEF-1.2", "/v1beta/models?pageSize=5&pageToken=abc_DEF-1.2"},
		{"GET", "/v1beta/models?pageToken=../../x", "/v1beta/models"},
		{"GET", "/v1beta/models?pageToken=%2Fadmin", "/v1beta/models"},
	} {
		n := cap2.count()
		if status, _ := sendRawOverUnix(t, sock2, agyReq(tc.method, tc.target)); !strings.Contains(status, "200") {
			t.Fatalf("%s: %q", tc.target, status)
		}
		if got := cap2.path[n]; got != tc.want {
			t.Fatalf("genai %s %s forwarded as %q, want %q", tc.method, tc.target, got, tc.want)
		}
	}
}

func TestAgyGatewayStripsMethodOverrideAndRejectsUpgrade(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	b, sock := agyBroker(t, GatewayProtocolOpenAI, srv.URL, pool, "")
	status, _ := sendRawOverUnix(t, sock, agyReq("POST", "/v1/chat/completions",
		"X-HTTP-Method-Override: DELETE", "X-HTTP-Method: PUT", "X-Method-Override: TRACE",
		"Proxy-Authorization: Basic abc", "Forwarded: for=1.2.3.4", "X-Forwarded-For: 1.2.3.4"))
	if !strings.Contains(status, "200") {
		t.Fatalf("status %q", status)
	}
	for _, k := range []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override", "Proxy-Authorization", "Forwarded"} {
		if cap.reqs[0].Get(k) != "" {
			t.Fatalf("%s reached upstream", k)
		}
	}
	if ae := cap.reqs[0].Get("Accept-Encoding"); ae != "identity" {
		t.Fatalf("Accept-Encoding upstream = %q, want identity (agy sends gzip)", ae)
	}
	for _, up := range [][]string{{"Upgrade: websocket", "Connection: Upgrade"}, {"Connection: keep-alive, upgrade"}, {"Upgrade: h2c"}} {
		st, _ := sendRawOverUnix(t, sock, agyReq("GET", "/v1/models", up...))
		assertDeniedAudited(t, b, st, "upgrade "+strings.Join(up, ","))
	}
	if cap.count() != 1 {
		t.Fatalf("upgrade reached upstream")
	}
}

func TestAgyGatewayScrubsReflectionHeadersBodySSEAndTrailers(t *testing.T) {
	srv, pool, _ := bearerReflectingUpstream(t)
	b, sock := agyBroker(t, GatewayProtocolOpenAI, srv.URL, pool, "")
	status, raw := sendRawOverUnix(t, sock, agyReq("POST", "/v1/chat/completions"))
	if !strings.Contains(status, "200") {
		t.Fatalf("status %q", status)
	}
	hdr, body := decodeResp(t, raw)
	full := flatten(hdr, body)
	for _, f := range keyForms(agyRealCred) {
		if strings.Contains(full, f) || strings.Contains(raw, f) {
			t.Fatalf("response leaked key form %q", f)
		}
	}
	scrubAudit := 0
	for _, e := range b.AuditLog() {
		if strings.Contains(e.Reason, "scrubbed") {
			scrubAudit++
		}
	}
	if scrubAudit < 2 {
		t.Fatalf("want header + body scrub audit entries, got %d", scrubAudit)
	}

	// Streaming SSE (genai shape) with the key split across flushes, plus trailers.
	sse := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Trailer", "X-K")
		fl := w.(http.Flusher)
		write := func(s string) { _, _ = io.WriteString(w, s); fl.Flush() }
		half := len(key) / 2
		enc := base64.RawURLEncoding.EncodeToString([]byte("Bearer " + key))
		write("data: {\"candidates\":[{\"t\":\"" + key[:half])
		write(key[half:] + "\"}]}\r\n\r\n")
		write("data: " + enc[:7])
		write(enc[7:] + "\r\n\r\n")
		write("data: {\"done\":true}\r\n\r\n")
		w.Header().Set("X-K", key)
	}))
	defer sse.Close()
	pool2 := x509.NewCertPool()
	pool2.AddCert(sse.Certificate())
	_, sock2 := agyBroker(t, GatewayProtocolGenAI, sse.URL, pool2, "")
	status, raw = sendRawOverUnix(t, sock2, agyReq("POST", "/v1beta/models/m:streamGenerateContent?alt=sse"))
	if !strings.Contains(status, "200") {
		t.Fatalf("sse status %q", status)
	}
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	if err != nil {
		t.Fatal(err)
	}
	sb, _ := io.ReadAll(resp.Body)
	all := string(sb) + flatten(resp.Header, "") + flatten(resp.Trailer, "")
	for _, f := range keyForms(agyRealCred) {
		if strings.Contains(all, f) || strings.Contains(raw, f) {
			t.Fatalf("SSE/trailer leaked key form %q", f)
		}
	}
	if !strings.Contains(string(sb), `{"done":true}`) {
		t.Fatalf("stream tail lost: %s", sb)
	}
}

func TestAgyGatewayDrops1xx(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		auth := r.Header.Get("Authorization")
		w.Header().Set("Link", "</x>; rel=preload; k="+auth)
		w.Header().Set("X-Early", auth)
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Del("X-Early")
		_, _ = io.WriteString(w, "final")
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	_, sock := agyBroker(t, GatewayProtocolOpenAI, srv.URL, pool, "")
	status, raw := sendRawOverUnix(t, sock, agyReq("POST", "/v1/chat/completions"))
	if !strings.Contains(status, "200") {
		t.Fatalf("status %q", status)
	}
	for _, f := range keyForms(agyRealCred) {
		if strings.Contains(raw, f) {
			t.Fatalf("1xx leaked key form %q", f)
		}
	}
	if strings.Contains(raw, "103 ") || strings.Contains(raw, "Early") || strings.Contains(raw, "Link:") {
		t.Fatalf("1xx forwarded:\n%s", raw)
	}
}

func TestAgyGatewayLoopbackBridgeHostOptIn(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	// Without the opt-in, origin-form Host 127.0.0.1 is not the gateway.
	b, sock := startGatewayBroker(t, Config{Gateway: &GatewayConfig{
		Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder, Credential: agyRealCred,
		AllowLoopbackUpstream: true, AllowInsecureCredential: true, RootCAs: pool, Protocol: GatewayProtocolOpenAI,
	}})
	status, _ := sendRawOverUnix(t, sock, agyReq("POST", "/v1/chat/completions"))
	if !strings.Contains(status, "403") || cap.count() != 0 {
		t.Fatalf("127.0.0.1 origin-form without opt-in: status %q upstream=%d", status, cap.count())
	}
	_ = b
	// With the opt-in only the exact IPv4 loopback literal is an alias; other
	// loopback spellings and names are refused.
	b2, sock2 := agyBroker(t, GatewayProtocolOpenAI, srv.URL, pool, "")
	for _, host := range []string{"localhost:18080", "127.0.0.2:18080", "[::1]:18080", "127.1:18080", "0x7f000001:18080", "evil.example.com"} {
		st, _ := sendRawOverUnix(t, sock2, agyReqHost(host, "POST", "/v1/chat/completions", "Authorization: Bearer "+testPlaceholder))
		if !strings.Contains(st, "403") {
			t.Fatalf("Host %s: status %q, want 403", host, st)
		}
	}
	for _, host := range []string{"127.0.0.1:18080", "127.0.0.1", "broker.yoke.internal:18080"} {
		st, _ := sendRawOverUnix(t, sock2, agyReqHost(host, "POST", "/v1/chat/completions", "Authorization: Bearer "+testPlaceholder))
		if !strings.Contains(st, "200") {
			t.Fatalf("Host %s: status %q, want 200", host, st)
		}
	}
	// Proxy-form to the bridge alias still takes the gateway (all checks apply).
	st, _ := sendRawOverUnix(t, sock2, agyReqHost("127.0.0.1:18080", "POST", "http://127.0.0.1:18080/v1/chat/completions", "Authorization: Bearer wrong"))
	assertDeniedAudited(t, b2, st, "proxy-form bridge alias with wrong key")
}

func TestAgyGatewayConnectToUpstreamAndVendorHostsRefused(t *testing.T) {
	srv, pool, _ := startFakeTLSGateway(t)
	up := mustURL(t, srv.URL)
	_, sock := startGatewayBroker(t, Config{
		AllowDomains: []string{"127.0.0.1", "api.openai.com", "*.googleapis.com", "example.com"},
		Gateway: &GatewayConfig{
			Upstream: up, Placeholder: testPlaceholder, Credential: agyRealCred,
			AllowLoopbackUpstream: true, AllowInsecureCredential: true, RootCAs: pool,
			Protocol: GatewayProtocolOpenAI, AcceptLoopbackBridgeHost: true,
			ProtectedHosts: []string{"api.openai.com", "generativelanguage.googleapis.com"},
		},
	})
	for _, target := range []string{up.Host, "api.openai.com:443", "generativelanguage.googleapis.com:443"} {
		st, _ := sendRawOverUnix(t, sock, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
		if !strings.Contains(st, "403") {
			t.Fatalf("CONNECT %s: status %q, want 403", target, st)
		}
	}
}

func TestAgyGatewayLoopbackNeverGetsRealKeyByDefault(t *testing.T) {
	// The Zone 1 key toward a loopback upstream requires the explicit opt-in.
	srv, pool, cap := startFakeTLSGateway(t)
	_, err := StartEgressBroker(Config{SocketPath: privSock(t), Gateway: &GatewayConfig{
		Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder, Credential: agyRealCred,
		AllowLoopbackUpstream: true, RootCAs: pool, Protocol: GatewayProtocolOpenAI,
	}})
	if err == nil || !strings.Contains(err.Error(), "AllowInsecureCredential") {
		t.Fatalf("want refusal without AllowInsecureCredential, got %v", err)
	}
	// Without a credential the loopback upstream sees only the placeholder.
	_, sock := startGatewayBroker(t, Config{Gateway: &GatewayConfig{
		Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder,
		AllowLoopbackUpstream: true, RootCAs: pool, Protocol: GatewayProtocolGenAI, AcceptLoopbackBridgeHost: true,
	}})
	n := cap.count()
	if st, _ := sendRawOverUnix(t, sock, agyReq("POST", "/v1beta/models/m:streamGenerateContent?alt=sse")); !strings.Contains(st, "200") {
		t.Fatalf("status %q", st)
	}
	if got := cap.reqs[n].Get("Authorization"); got != "Bearer "+testPlaceholder {
		t.Fatalf("loopback upstream without credential got Authorization %q, want the placeholder", got)
	}
	// Wrong placeholder is still refused in no-credential mode.
	if st, _ := sendRawOverUnix(t, sock, agyReqHost("127.0.0.1:18080", "POST", "/v1beta/models/m:streamGenerateContent", "Authorization: Bearer nope")); !strings.Contains(st, "403") {
		t.Fatalf("wrong placeholder in no-credential mode: %q", st)
	}
}

func privSock(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "s")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(d, "b.sock")
}

func TestAgyGatewayConfigValidation(t *testing.T) {
	srv, pool, _ := startFakeTLSGateway(t)
	for _, p := range []GatewayProtocol{"OpenAI", "gemini", "anthropic", "x"} {
		_, err := StartEgressBroker(Config{SocketPath: privSock(t), Gateway: &GatewayConfig{
			Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder, Credential: agyRealCred,
			AllowLoopbackUpstream: true, AllowInsecureCredential: true, RootCAs: pool, Protocol: p,
		}})
		if err == nil || !strings.Contains(err.Error(), "not supported") {
			t.Fatalf("protocol %q: want unsupported error, got %v", p, err)
		}
	}
	// A plain-http non-loopback upstream is refused for every protocol.
	for _, p := range []GatewayProtocol{GatewayProtocolOpenAI, GatewayProtocolGenAI} {
		_, err := StartEgressBroker(Config{SocketPath: privSock(t), Gateway: &GatewayConfig{
			Upstream: mustURL(t, "http://gw.example.com"), Placeholder: testPlaceholder, Credential: agyRealCred, Protocol: p,
		}})
		if err == nil {
			t.Fatalf("%s: plain-http upstream accepted", p)
		}
	}
}

func TestVersionRoot(t *testing.T) {
	for _, tc := range []struct{ prefix, version, want string }{
		{"", "/v1", "/v1"}, {"/pfx", "/v1", "/pfx/v1"}, {"/pfx/v1", "/v1", "/pfx/v1"},
		{"/pfx/v2", "/v1", "/pfx/v2/v1"}, {"/v1beta", "/v1beta", "/v1beta"}, {"/a", "/v1beta", "/a/v1beta"},
	} {
		if got := versionRoot(tc.prefix, tc.version); got != tc.want {
			t.Fatalf("versionRoot(%q,%q) = %q, want %q", tc.prefix, tc.version, got, tc.want)
		}
	}
}

// The clean-path check is what keeps a dot segment out of the single model-id
// segment on the Anthropic GET {prefix}/v1/models/{id} route (the openai and genai
// routes are exact matches and reject these on their own as well).
func TestGatewayModelsIDDotSegmentsRejected(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	_, sock := hardenedBroker(t, srv.URL, pool, "/anthropic")
	for _, target := range []string{"/anthropic/v1/models/..", "/anthropic/v1/models/.", "/anthropic/v1/models/%2e%2e"} {
		if status, _ := sendRawOverUnix(t, sock, rawReq("GET", target)); !strings.Contains(status, "403") {
			t.Fatalf("GET %s: status %q, want 403", target, status)
		}
	}
	if cap.count() != 0 {
		t.Fatalf("dot-segment model id reached upstream")
	}
}

// A non-loopback gateway upstream named on the operator allowlist is still not
// reachable through CONNECT: the broker strips every rule covering it, so the
// only path to it is the credential-injecting route. The resolver and dialer are
// stubbed so the allowlist decision is the only thing that can refuse.
func TestAgyGatewayNonLoopbackUpstreamNotConnectable(t *testing.T) {
	_, sock := startGatewayBroker(t, Config{
		AllowDomains: []string{"gw.example.com", "other.example.com"},
		lookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		dialAddr: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, c2) }()
			return c1, nil
		},
		Gateway: &GatewayConfig{
			Upstream: mustURL(t, "https://gw.example.com/openai"), Placeholder: testPlaceholder, Credential: agyRealCred,
			Protocol: GatewayProtocolOpenAI, AcceptLoopbackBridgeHost: true,
		},
	})
	for _, h := range []string{"gw.example.com:443", "GW.Example.com:443", "gw.example.com:8443"} {
		st, _ := sendRawOverUnix(t, sock, "CONNECT "+h+" HTTP/1.1\r\nHost: "+h+"\r\n\r\n")
		if !strings.Contains(st, "403") {
			t.Fatalf("CONNECT %s: status %q, want 403", h, st)
		}
	}
	// Control: another allowlisted host is still connectable through the same broker.
	if st, _ := sendRawOverUnix(t, sock, "CONNECT other.example.com:443 HTTP/1.1\r\nHost: other.example.com:443\r\n\r\n"); !strings.Contains(st, "200") {
		t.Fatalf("control CONNECT other.example.com: status %q, want 200", st)
	}
}
