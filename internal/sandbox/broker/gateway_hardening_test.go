package broker

import (
	"bufio"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// reflectingUpstream models a hostile or sloppy gateway that echoes request
// headers in the body and a base64 copy of the key in a response header.
func reflectingUpstream(t *testing.T) (*httptest.Server, *x509.CertPool, *gwCapture) {
	t.Helper()
	cap := &gwCapture{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		cap.add(r)
		key := r.Header.Get("X-Api-Key")
		w.Header().Set("X-Debug-Key-B64", base64.StdEncoding.EncodeToString([]byte(key)))
		w.Header().Set("X-Debug-Key-B64URL", base64.RawURLEncoding.EncodeToString([]byte(key)))
		w.Header().Set("X-Debug-Auth", "Bearer "+key)
		_, _ = fmt.Fprintf(w, "echo method=%s path=%s x-api-key=%s b64=%s auth=Bearer %s\n",
			r.Method, r.URL.Path, key, base64.StdEncoding.EncodeToString([]byte(key)), key)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool, cap
}

func hardenedBroker(t *testing.T, upstream string, pool *x509.CertPool, prefix string) (*EgressBroker, string) {
	t.Helper()
	return startGatewayBroker(t, Config{Gateway: &GatewayConfig{
		Upstream: mustURL(t, upstream), Placeholder: testPlaceholder, Credential: testRealCred,
		AllowLoopbackUpstream: true, AllowInsecureCredential: true, RootCAs: pool, PathPrefix: prefix,
	}})
}

func rawReq(method, target string, extra ...string) string {
	var sb strings.Builder
	sb.WriteString(method + " " + target + " HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nx-api-key: " + testPlaceholder + "\r\nContent-Length: 2\r\nConnection: close\r\n")
	for _, h := range extra {
		sb.WriteString(h + "\r\n")
	}
	sb.WriteString("\r\n{}")
	return sb.String()
}

func TestGatewayPoCTraceAndOutOfPrefixReflectNothing(t *testing.T) {
	srv, pool, cap := reflectingUpstream(t)
	b, sock := hardenedBroker(t, srv.URL, pool, "/anthropic")
	for _, tc := range []struct{ method, target string }{
		{"TRACE", "/anthropic/v1/messages"},
		{"TRACK", "/anthropic/v1/messages"},
		{"PUT", "/anthropic/v1/messages"},
		{"DELETE", "/anthropic/v1/files/file_123"},
		{"OPTIONS", "/anthropic/v1/messages"},
		{"POST", "/debug/echo"},
		{"POST", "/v1/messages"}, // inside the host but outside the prefix
		{"POST", "/anthropic/debug/echo"},
		{"GET", "/anthropic/v1/messages"},
		{"POST", "/anthropic/v1/models"},
		{"POST", "/anthropic/v1/messagesX"},
		{"POST", "/anthropic/v1/messages/extra"},
	} {
		status, full := sendRawOverUnix(t, sock, rawReq(tc.method, tc.target))
		if !strings.Contains(status, "403") {
			t.Fatalf("%s %s: status %q, want 403", tc.method, tc.target, status)
		}
		if strings.Contains(full, testRealCred) {
			t.Fatalf("%s %s: key reflected", tc.method, tc.target)
		}
	}
	if cap.count() != 0 {
		t.Fatalf("upstream reached by %d disallowed requests", cap.count())
	}
	if b.DeniedCount() != 12 {
		t.Fatalf("denied = %d, want 12", b.DeniedCount())
	}
	last := b.AuditLog()
	if e := last[len(last)-1]; e.Allowed || e.Route != "gateway" {
		t.Fatalf("last audit = %+v", e)
	}
}

func TestGatewayPathNormalizationRejects(t *testing.T) {
	srv, pool, cap := reflectingUpstream(t)
	_, sock := hardenedBroker(t, srv.URL, pool, "/anthropic")
	for _, target := range []string{
		"/anthropic/v1/../v1/messages",
		"/anthropic/v1/messages/../messages",
		"/anthropic//v1/messages",
		"//anthropic/v1/messages",
		"/anthropic/v1//messages",
		"/anthropic%2fv1/messages",
		"/anthropic%2Fv1/messages",
		"/anthropic/v1%2fmessages",
		"/anthropic/v1/messages%2f..%2fmodels",
		"/anthropic/v1/%6dessages",
		"/anthropic/./v1/messages",
		"/anthropic/v1/messages/",
		"/anthropic/v1/messages;x=1",
		"/anthropic/v1/messages%5c",
		"/anthropic/v1/messages/%2e%2e/models",
	} {
		status, _ := sendRawOverUnix(t, sock, rawReq("POST", target))
		if !strings.Contains(status, "403") {
			t.Fatalf("POST %s: status %q, want 403", target, status)
		}
	}
	if cap.count() != 0 {
		t.Fatalf("upstream reached via non-normalized path: %d", cap.count())
	}
}

func TestGatewayAllowedRoutesForwarded(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	_, sock := hardenedBroker(t, srv.URL, pool, "/anthropic")
	for _, tc := range []struct{ method, target string }{
		{"POST", "/anthropic/v1/messages"},
		{"POST", "/anthropic/v1/messages?beta=true"},
		{"POST", "/anthropic/v1/messages/count_tokens"},
		{"GET", "/anthropic/v1/models"},
		{"GET", "/anthropic/v1/models?limit=5"},
		{"GET", "/anthropic/v1/models/claude-sonnet-4-6"},
	} {
		status, _ := sendRawOverUnix(t, sock, rawReq(tc.method, tc.target))
		if !strings.Contains(status, "200") {
			t.Fatalf("%s %s: status %q, want 200", tc.method, tc.target, status)
		}
	}
	if cap.count() != 6 {
		t.Fatalf("upstream requests = %d, want 6", cap.count())
	}
	for _, p := range cap.path {
		if !strings.HasPrefix(p, "/anthropic/v1/") {
			t.Fatalf("upstream path %q lost the prefix", p)
		}
	}
}

func TestGatewayRejectsUpgrade(t *testing.T) {
	srv, pool, cap := reflectingUpstream(t)
	_, sock := hardenedBroker(t, srv.URL, pool, "")
	status, _ := sendRawOverUnix(t, sock, rawReq("POST", "/v1/messages", "Connection: Upgrade", "Upgrade: websocket"))
	if !strings.Contains(status, "403") {
		t.Fatalf("Upgrade request: status %q, want 403", status)
	}
	status, _ = sendRawOverUnix(t, sock, rawReq("POST", "/v1/messages", "Upgrade: h2c"))
	if !strings.Contains(status, "403") {
		t.Fatalf("Upgrade header alone: status %q, want 403", status)
	}
	if cap.count() != 0 {
		t.Fatalf("upgrade reached upstream")
	}
}

func keyForms(key string) []string {
	forms := []string{key, "Bearer " + key}
	for _, in := range []string{key, "Bearer " + key} {
		b := []byte(in)
		forms = append(forms,
			base64.StdEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b),
			base64.URLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b))
	}
	return forms
}

func TestGatewayScrubsReflectedKeyInHeadersAndBody(t *testing.T) {
	srv, pool, cap := reflectingUpstream(t)
	b, sock := hardenedBroker(t, srv.URL, pool, "")
	status, raw := sendRawOverUnix(t, sock, rawReq("POST", "/v1/messages"))
	if !strings.Contains(status, "200") {
		t.Fatalf("status %q", status)
	}
	if cap.count() != 1 {
		t.Fatalf("upstream requests = %d", cap.count())
	}
	hdr, body := decodeResp(t, raw)
	full := flatten(hdr, body)
	for _, f := range keyForms(testRealCred) {
		if strings.Contains(full, f) {
			t.Fatalf("response to jail contains key form %q", f)
		}
	}
	if !strings.Contains(full, "[redacted]") {
		t.Fatalf("expected redaction marker in body: %s", full)
	}
	found := false
	for _, e := range b.AuditLog() {
		if e.Route == "gateway" && strings.Contains(e.Reason, "scrubbed") {
			found = true
		}
		if strings.Contains(e.Reason+e.Target, testRealCred) {
			t.Fatalf("audit leaks key")
		}
	}
	if !found {
		t.Fatalf("no scrub audit entry")
	}
}

func TestGatewayScrubsSSESplitAcrossChunks(t *testing.T) {
	var once sync.Once
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		once.Do(func() {})
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		half := len(testRealCred) / 2
		enc := base64.StdEncoding.EncodeToString([]byte(testRealCred))
		write := func(s string) { _, _ = io.WriteString(w, s); fl.Flush() }
		write("event: a\ndata: {\"t\":\"" + testRealCred[:half])
		write(testRealCred[half:] + "\"}\n\n")
		write("event: b\ndata: " + enc[:10])
		write(enc[10:] + "\n\n")
		write("event: c\ndata: Bearer " + testRealCred[:5])
		write(testRealCred[5:] + "\n\n")
		write("event: done\ndata: ok\n\n")
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	_, sock := hardenedBroker(t, srv.URL, pool, "")
	status, raw := sendRawOverUnix(t, sock, rawReq("POST", "/v1/messages"))
	if !strings.Contains(status, "200") {
		t.Fatalf("status %q", status)
	}
	hdr, body := decodeResp(t, raw)
	full := flatten(hdr, body)
	for _, f := range keyForms(testRealCred) {
		if strings.Contains(full, f) {
			t.Fatalf("split SSE reflection leaked key form %q", f)
		}
	}
	if !strings.Contains(full, "event: done") {
		t.Fatalf("stream tail lost: %s", full)
	}
}

func TestGatewayScrubsEmbeddedBase64Alignments(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		for _, pad := range []string{"", "a", "ab", "abc"} {
			_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString([]byte(pad+testRealCred+"tail"))+"\n")
			_, _ = io.WriteString(w, base64.RawURLEncoding.EncodeToString([]byte(pad+testRealCred+"tail"))+"\n")
		}
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	_, sock := hardenedBroker(t, srv.URL, pool, "")
	_, raw := sendRawOverUnix(t, sock, rawReq("POST", "/v1/messages"))
	hdr, body := decodeResp(t, raw)
	full := flatten(hdr, body)
	for _, pad := range []string{"", "a", "ab", "abc"} {
		for _, enc := range []string{
			base64.StdEncoding.EncodeToString([]byte(pad + testRealCred + "tail")),
			base64.RawURLEncoding.EncodeToString([]byte(pad + testRealCred + "tail")),
		} {
			// The middle of every encoding (independent of alignment) must be gone.
			mid := enc[6 : len(enc)-6]
			if strings.Contains(full, mid) {
				t.Fatalf("alignment-shifted base64 of key survived (pad=%q)", pad)
			}
		}
	}
}

func TestGatewayRejectsCompressedResponses(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = io.WriteString(w, "not really gzip")
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	_, sock := hardenedBroker(t, srv.URL, pool, "")
	status, full := sendRawOverUnix(t, sock, rawReq("POST", "/v1/messages"))
	if !strings.Contains(status, "502") {
		t.Fatalf("compressed response: status %q, want 502 (cannot be scrubbed)", status)
	}
	if strings.Contains(full, "not really gzip") {
		t.Fatalf("unscrubbable body forwarded")
	}
}

func TestGatewayRefusesRealKeyToLoopbackWithoutOptIn(t *testing.T) {
	srv, pool, _ := startFakeTLSGateway(t)
	cfg := Config{SocketPath: filepath.Join(t.TempDir(), "s", "b.sock"), Gateway: &GatewayConfig{
		Upstream: mustURL(t, srv.URL), Placeholder: testPlaceholder, Credential: testRealCred,
		AllowLoopbackUpstream: true, RootCAs: pool,
	}}
	if b, err := StartEgressBroker(cfg); err == nil {
		_ = b.Close()
		t.Fatalf("real credential toward loopback without AllowInsecureCredential must be refused")
	}
	cfg.SocketPath = filepath.Join(t.TempDir(), "s", "b.sock")
	cfg.Gateway.AllowInsecureCredential = true
	b, err := StartEgressBroker(cfg)
	if err != nil {
		t.Fatalf("with explicit opt-in: %v", err)
	}
	_ = b.Close()
}

// decodeResp parses a raw HTTP response (undoing chunked framing, which would
// otherwise hide a key split across chunk boundaries) into headers + body.
func decodeResp(t *testing.T, full string) (http.Header, string) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(full)), nil)
	if err != nil {
		t.Fatalf("parse response: %v\n%s", err, full)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.Header, string(body)
}

func flatten(h http.Header, body string) string {
	var sb strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			sb.WriteString(k + ": " + v + "\n")
		}
	}
	return sb.String() + body
}

func TestGatewayDropsTrailersCarryingKey(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Trailer", "X-K, X-Auth")
		_, _ = io.WriteString(w, "body")
		w.Header().Set("X-K", r.Header.Get("X-Api-Key"))
		w.Header().Set("X-Auth", base64.StdEncoding.EncodeToString([]byte(r.Header.Get("X-Api-Key"))))
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	_, sock := hardenedBroker(t, srv.URL, pool, "")
	status, raw := sendRawOverUnix(t, sock, rawReq("POST", "/v1/messages"))
	if !strings.Contains(status, "200") {
		t.Fatalf("status %q", status)
	}
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	all := string(body) + flatten(resp.Header, "") + flatten(resp.Trailer, "")
	for _, f := range keyForms(testRealCred) {
		if strings.Contains(all, f) || strings.Contains(raw, f) {
			t.Fatalf("trailer leaked key form %q", f)
		}
	}
	if len(resp.Trailer) != 0 {
		for k, v := range resp.Trailer {
			if len(v) > 0 && v[0] != "" {
				t.Fatalf("trailer %s forwarded to jail", k)
			}
		}
	}
}

func TestGatewayStripsMethodOverrideHeaders(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	_, sock := hardenedBroker(t, srv.URL, pool, "")
	status, _ := sendRawOverUnix(t, sock, rawReq("POST", "/v1/messages",
		"X-HTTP-Method-Override: DELETE", "X-HTTP-Method: PUT", "X-Method-Override: TRACE"))
	if !strings.Contains(status, "200") {
		t.Fatalf("status %q", status)
	}
	h := cap.reqs[0]
	for _, k := range []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"} {
		if h.Get(k) != "" {
			t.Fatalf("%s reached upstream", k)
		}
	}
}

func TestGatewayQueryOnlyBetaTrue(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	_, sock := hardenedBroker(t, srv.URL, pool, "")
	for _, target := range []string{"/v1/messages?x=/admin", "/v1/messages?beta=true&x=/admin&debug=1", "/v1/messages?beta=false", "/v1/messages?beta=true"} {
		if status, _ := sendRawOverUnix(t, sock, rawReq("POST", target)); !strings.Contains(status, "200") {
			t.Fatalf("%s: status %q", target, status)
		}
	}
	want := []string{"/v1/messages", "/v1/messages?beta=true", "/v1/messages", "/v1/messages?beta=true"}
	for i, w := range want {
		if cap.path[i] != w {
			t.Fatalf("upstream path[%d] = %q, want %q", i, cap.path[i], w)
		}
	}
}

func TestGatewayModelsSingleSegmentOnly(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	_, sock := hardenedBroker(t, srv.URL, pool, "")
	for _, target := range []string{"/v1/models/a/b/c", "/v1/models/a/b", "/v1/models/"} {
		if status, _ := sendRawOverUnix(t, sock, rawReq("GET", target)); !strings.Contains(status, "403") {
			t.Fatalf("GET %s: status %q, want 403", target, status)
		}
	}
	if cap.count() != 0 {
		t.Fatalf("deep models path reached upstream")
	}
	if status, _ := sendRawOverUnix(t, sock, rawReq("GET", "/v1/models/claude-sonnet-4-6")); !strings.Contains(status, "200") {
		t.Fatalf("single segment status %q", status)
	}
}

func TestGatewayDrops1xxInformationalResponses(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		key := r.Header.Get("X-Api-Key")
		w.Header().Set("Link", "</x>; rel=preload; k="+key)
		w.Header().Set("X-Early", key)
		w.Header().Set("X-Early-B64", base64.StdEncoding.EncodeToString([]byte(key)))
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Del("X-Early")
		w.Header().Del("X-Early-B64")
		_, _ = io.WriteString(w, "final")
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	_, sock := hardenedBroker(t, srv.URL, pool, "")
	status, raw := sendRawOverUnix(t, sock, rawReq("POST", "/v1/messages"))
	if !strings.Contains(status, "200") {
		t.Fatalf("final status %q (the 103 must be dropped, not forwarded)", status)
	}
	for _, f := range keyForms(testRealCred) {
		if strings.Contains(raw, f) {
			t.Fatalf("1xx response leaked key form %q", f)
		}
	}
	if strings.Contains(raw, "103 ") || strings.Contains(raw, "Early") || strings.Contains(raw, "Link:") {
		t.Fatalf("informational response forwarded to the jail:\n%s", raw)
	}
	if !strings.Contains(raw, "final") {
		t.Fatalf("final body missing")
	}
}

func TestGatewayModelsQueryParams(t *testing.T) {
	srv, pool, cap := startFakeTLSGateway(t)
	_, sock := hardenedBroker(t, srv.URL, pool, "")
	for _, target := range []string{
		"/v1/models?limit=5&after_id=model_a&before_id=model_b&x=/admin&beta=true",
		"/v1/models?limit=%2Fadmin",
		"/v1/models?after_id=../../x",
	} {
		if status, _ := sendRawOverUnix(t, sock, rawReq("GET", target)); !strings.Contains(status, "200") {
			t.Fatalf("%s: status %q", target, status)
		}
	}
	got := cap.path
	if got[0] != "/v1/models?after_id=model_a&before_id=model_b&limit=5" {
		t.Fatalf("models query = %q", got[0])
	}
	if got[1] != "/v1/models" || got[2] != "/v1/models" {
		t.Fatalf("unsafe models params forwarded: %q %q", got[1], got[2])
	}
}
