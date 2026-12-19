package broker

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateVirtualHost(t *testing.T) {
	valid := []string{
		DefaultVirtualHost,
		"replay.yoke.internal",
		"api-broker.yoke.internal",
		"Broker.YOKE.Internal",
		"a1.b2.internal",
		"broker.yoke.internal.",
	}
	for _, h := range valid {
		if err := ValidateVirtualHost(h); err != nil {
			t.Errorf("ValidateVirtualHost(%q) = %v, want nil", h, err)
		}
	}

	invalid := []string{
		"",
		" ",
		"127.0.0.1",
		"127.0.0.2",
		"127.255.255.254",
		"127.1",
		"::1",
		"[::1]",
		"0.0.0.0",
		"::",
		"10.0.0.1",
		"169.254.169.254",
		"93.184.216.34",
		"2130706433",
		"0x7f000001",
		"localhost",
		"LOCALHOST",
		"localhost.",
		"sub.localhost",
		"a.b.localhost",
		"ip6-localhost",
		"ip6-loopback",
		"broker host",
		" broker.yoke.internal",
		"broker.yoke.internal ",
		"broker\nhost",
		"broker\thost",
		"broker.yoke.internal:18080",
		"http://broker.yoke.internal",
		"-bad.yoke.internal",
		"bad-.yoke.internal",
		"a..b.internal",
		".leading.internal",
	}
	for _, h := range invalid {
		if err := ValidateVirtualHost(h); err == nil {
			t.Errorf("ValidateVirtualHost(%q) = nil, want error", h)
		}
	}
}

func TestProxyEnv(t *testing.T) {
	env, err := ProxyEnv("", 0)
	if err != nil {
		t.Fatalf("ProxyEnv default: %v", err)
	}
	wantURL := "http://broker.yoke.internal:18080"
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if env[k] != wantURL {
			t.Fatalf("env[%q] = %q, want %q", k, env[k], wantURL)
		}
	}
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		v, ok := env[k]
		if !ok || v != "" {
			t.Fatalf("env[%q] = (%q, %v), want (\"\", true)", k, v, ok)
		}
	}

	custom, err := ProxyEnv("Custom.Yoke.Internal", 19090)
	if err != nil {
		t.Fatalf("ProxyEnv custom: %v", err)
	}
	if custom["HTTP_PROXY"] != "http://custom.yoke.internal:19090" {
		t.Fatalf("custom HTTP_PROXY = %q", custom["HTTP_PROXY"])
	}

	for _, bad := range []struct {
		host string
		port int
	}{
		{"127.0.0.1", 18080},
		{"localhost", 18080},
		{"::1", 18080},
		{"broker.yoke.internal", 70000},
		{"broker.yoke.internal", -1},
	} {
		if _, err := ProxyEnv(bad.host, bad.port); err == nil {
			t.Fatalf("ProxyEnv(%q, %d) = nil, want error", bad.host, bad.port)
		}
	}
}

// sendRawOverUnix sends a raw HTTP request directly over the broker Unix socket
// and returns the HTTP status line + full response text.
func sendRawOverUnix(t *testing.T, sockPath, rawReq string) (string, string) {
	t.Helper()
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		t.Fatalf("dial unix %s: %v", sockPath, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write raw req: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	rest, _ := io.ReadAll(br)
	return strings.TrimSpace(statusLine), statusLine + string(rest)
}

func TestEgressBrokerAllowlistVirtualRoutesAndStreaming(t *testing.T) {
	// 1. Local echo TCP server for CONNECT tunnel tests.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				data, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte("ECHO:"), data...))
			}(c)
		}
	}()

	// 2. Local HTTP + SSE upstream server.
	chunkGate := make(chan struct{})
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: chunk1\n\n")
			if fl != nil {
				fl.Flush()
			}
			<-chunkGate
			_, _ = io.WriteString(w, "data: chunk2\n\n")
			if fl != nil {
				fl.Flush()
			}
		default:
			w.Header().Set("X-Upstream-Path", r.URL.Path)
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "ok:%s:%s", r.Method, r.URL.Path)
		}
	}))
	defer httpSrv.Close()
	httpUpURL, _ := url.Parse(httpSrv.URL)

	// Map fake public IPs to our local test listeners so the REAL SSRF guard
	// runs unmodified while remaining 100% offline.
	fakePubEcho := netip.MustParseAddr("93.184.216.34")
	fakePubHTTP := netip.MustParseAddr("93.184.216.35")
	httpSrvAddr := httpUpURL.Host
	echoAddr := echoLn.Addr().String()

	sockPath := filepath.Join(t.TempDir(), "sock", "broker.sock")
	b, err := StartEgressBroker(Config{
		SocketPath: sockPath,
		AllowDomains: []string{
			"api.anthropic.com",
			"pinned.example.com:8443",
			"*.allowed.example",
		},
		DefaultUpstream: httpUpURL,
		VirtualRoutes: map[string]*url.URL{
			"replay.yoke.internal": httpUpURL,
		},
		lookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "api.anthropic.com":
				return []netip.Addr{fakePubHTTP}, nil
			case "pinned.example.com", "sub.allowed.example", "a.b.allowed.example":
				return []netip.Addr{fakePubEcho}, nil
			default:
				return nil, fmt.Errorf("unexpected lookup %q", host)
			}
		},
		dialAddr: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, _, _ := net.SplitHostPort(addr)
			switch h {
			case fakePubEcho.String():
				return (&net.Dialer{}).DialContext(ctx, "tcp", echoAddr)
			case fakePubHTTP.String():
				return (&net.Dialer{}).DialContext(ctx, "tcp", httpSrvAddr)
			default:
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
		},
	})
	if err != nil {
		t.Fatalf("StartEgressBroker: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Verify 0600 permissions on Unix socket.
	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %#o, want 0600", fi.Mode().Perm())
	}

	// (a) Forward HTTP to VirtualRoute (replay.yoke.internal).
	status, full := sendRawOverUnix(t, sockPath, "POST http://replay.yoke.internal/v1/chat/completions HTTP/1.1\r\nHost: replay.yoke.internal\r\nConnection: close\r\n\r\n")
	if !strings.Contains(status, "200") || !strings.Contains(full, "ok:POST:/v1/chat/completions") {
		t.Fatalf("virtual route forward failed: status=%q full=%q", status, full)
	}

	// (b) Origin-form HTTP with Host matching VirtualRoute.
	status, full = sendRawOverUnix(t, sockPath, "GET /v1/models HTTP/1.1\r\nHost: replay.yoke.internal\r\nConnection: close\r\n\r\n")
	if !strings.Contains(status, "200") || !strings.Contains(full, "ok:GET:/v1/models") {
		t.Fatalf("virtual route origin-form failed: status=%q full=%q", status, full)
	}

	// (c) Origin-form HTTP targeting broker DefaultUpstream directly.
	status, full = sendRawOverUnix(t, sockPath, "POST /v1/messages HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nConnection: close\r\n\r\n")
	if !strings.Contains(status, "200") || !strings.Contains(full, "ok:POST:/v1/messages") {
		t.Fatalf("default upstream origin-form failed: status=%q full=%q", status, full)
	}

	// (d) Absolute-form HTTP targeting broker's own virtual host routes to DefaultUpstream.
	status, full = sendRawOverUnix(t, sockPath, "POST http://broker.yoke.internal:18080/v1/messages HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nConnection: close\r\n\r\n")
	if !strings.Contains(status, "200") || !strings.Contains(full, "ok:POST:/v1/messages") {
		t.Fatalf("default upstream absolute-form failed: status=%q full=%q", status, full)
	}

	// (e) Forward HTTP to exact AllowDomains entry ("api.anthropic.com").
	status, full = sendRawOverUnix(t, sockPath, "GET http://api.anthropic.com/v1/health HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\n\r\n")
	if !strings.Contains(status, "200") || !strings.Contains(full, "ok:GET:/v1/health") {
		t.Fatalf("exact allowlist forward HTTP failed: status=%q full=%q", status, full)
	}

	// (f) CONNECT allowlist: host:port pinned, wildcard match, and half-close echo.
	testConnectEcho := func(target string) {
		t.Helper()
		c, err := net.DialTimeout("unix", sockPath, 3*time.Second)
		if err != nil {
			t.Fatalf("dial unix: %v", err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "200") {
			t.Fatalf("CONNECT %s status = %q err=%v", target, line, err)
		}
		for {
			hdr, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("CONNECT %s hdr read: %v", target, err)
			}
			if hdr == "\r\n" {
				break
			}
		}
		if _, err := io.WriteString(c, "hello-tunnel"); err != nil {
			t.Fatalf("write tunnel: %v", err)
		}
		_ = c.(*net.UnixConn).CloseWrite()
		got, err := io.ReadAll(br)
		if err != nil {
			t.Fatalf("read tunnel: %v", err)
		}
		if string(got) != "ECHO:hello-tunnel" {
			t.Fatalf("CONNECT %s echo = %q, want ECHO:hello-tunnel", target, string(got))
		}
	}
	testConnectEcho("pinned.example.com:8443")
	testConnectEcho("sub.allowed.example:443")
	testConnectEcho("a.b.allowed.example:443")

	// (g) Denied CONNECT & forward HTTP (wrong port, apex vs wildcard, unlisted domain).
	deniedCases := []string{
		"CONNECT pinned.example.com:443 HTTP/1.1\r\nHost: pinned.example.com:443\r\n\r\n",
		"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n",
		"CONNECT evilallowed.example:443 HTTP/1.1\r\nHost: evilallowed.example:443\r\n\r\n",
		"CONNECT unlisted.example.com:443 HTTP/1.1\r\nHost: unlisted.example.com:443\r\n\r\n",
		"GET http://unlisted.example.com/secret HTTP/1.1\r\nHost: unlisted.example.com\r\nConnection: close\r\n\r\n",
	}
	for _, raw := range deniedCases {
		st, _ := sendRawOverUnix(t, sockPath, raw)
		if !strings.Contains(st, "403") {
			t.Fatalf("expected 403 for %q, got %q", strings.Split(raw, "\r\n")[0], st)
		}
	}

	// (h) Unbuffered SSE streaming through broker (chunk1 must arrive BEFORE chunkGate closes).
	sseClient := NewUnixHTTPClient(sockPath, 0)
	req, err := http.NewRequest(http.MethodGet, "http://replay.yoke.internal/sse", nil)
	if err != nil {
		t.Fatalf("new sse req: %v", err)
	}
	resp, err := sseClient.Do(req)
	if err != nil {
		t.Fatalf("sse do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sse status = %d", resp.StatusCode)
	}
	br := bufio.NewReader(resp.Body)
	firstLineCh := make(chan string, 1)
	go func() {
		line, _ := br.ReadString('\n')
		firstLineCh <- line
	}()
	select {
	case l := <-firstLineCh:
		if strings.TrimSpace(l) != "data: chunk1" {
			t.Fatalf("first SSE line = %q, want data: chunk1", l)
		}
	case <-time.After(2 * time.Second):
		close(chunkGate)
		t.Fatal("SSE chunk1 was buffered instead of flushed immediately (FlushInterval: -1 broken)")
	}
	close(chunkGate)
	rem, _ := io.ReadAll(br)
	if !strings.Contains(string(rem), "data: chunk2") {
		t.Fatalf("missing SSE chunk2 in %q", string(rem))
	}

	if b.AllowedCount() < 9 {
		t.Fatalf("AllowedCount = %d, want >= 9", b.AllowedCount())
	}
	if b.DeniedCount() != int64(len(deniedCases)) {
		t.Fatalf("DeniedCount = %d, want %d", b.DeniedCount(), len(deniedCases))
	}
	if len(b.AuditLog()) < int(b.AllowedCount()+b.DeniedCount()) {
		t.Fatalf("AuditLog len = %d, want >= %d", len(b.AuditLog()), b.AllowedCount()+b.DeniedCount())
	}
}

func TestEgressBrokerDefaultDenyWithoutDefaultUpstream(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "sock", "broker.sock")
	b, err := StartEgressBroker(Config{
		SocketPath: sockPath,
	})
	if err != nil {
		t.Fatalf("StartEgressBroker: %v", err)
	}
	defer func() { _ = b.Close() }()

	st, _ := sendRawOverUnix(t, sockPath, "GET /v1/messages HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nConnection: close\r\n\r\n")
	if !strings.Contains(st, "403") {
		t.Fatalf("origin-form without DefaultUpstream: got %q, want 403", st)
	}
	if b.DeniedCount() != 1 {
		t.Fatalf("DeniedCount = %d, want 1", b.DeniedCount())
	}
}

func TestEgressBrokerSocketPermissionsDirValidationAndPeerUID(t *testing.T) {
	// 1. Reject pre-existing group/world-writable parent directory (mode & 0022 != 0).
	for _, mode := range []os.FileMode{0o775, 0o777} {
		dir := filepath.Join(t.TempDir(), fmt.Sprintf("open-%o", mode))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := StartEgressBroker(Config{SocketPath: filepath.Join(dir, "broker.sock")}); err == nil {
			t.Fatalf("expected StartEgressBroker to reject mode %04o parent directory", mode)
		}
	}

	// 2. Reject symlinked parent directory and symlinked socket path.
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(base, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatal(err)
	}
	if _, err := StartEgressBroker(Config{SocketPath: filepath.Join(symDir, "broker.sock")}); err == nil {
		t.Fatalf("expected StartEgressBroker to reject symlinked parent directory")
	}
	symSock := filepath.Join(realDir, "sym.sock")
	if err := os.Symlink(filepath.Join(realDir, "target.sock"), symSock); err != nil {
		t.Fatal(err)
	}
	if _, err := StartEgressBroker(Config{SocketPath: symSock}); err == nil {
		t.Fatalf("expected StartEgressBroker to reject symlinked socket path")
	}

	// 3. Missing parent dir is created 0700 and socket is 0600; real SO_PEERCRED allows same UID.
	var upstreamHits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer up.Close()
	upURL, _ := url.Parse(up.URL)

	goodDir := filepath.Join(t.TempDir(), "priv")
	goodSock := filepath.Join(goodDir, "broker.sock")
	bGood, err := StartEgressBroker(Config{
		SocketPath:      goodSock,
		DefaultUpstream: upURL,
	})
	if err != nil {
		t.Fatalf("StartEgressBroker good: %v", err)
	}
	defer func() { _ = bGood.Close() }()

	if di, err := os.Lstat(goodDir); err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("private socket dir mode = %v (err=%v), want 0700", di, err)
	}
	if si, err := os.Lstat(goodSock); err != nil || si.Mode().Perm() != 0o600 {
		t.Fatalf("broker socket mode = %v (err=%v), want 0600", si, err)
	}
	st, body := sendRawOverUnix(t, goodSock, "GET /ok HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nConnection: close\r\n\r\n")
	if !strings.Contains(st, "200") || !strings.Contains(body, "upstream-ok") {
		t.Fatalf("same-UID peer failed: status=%q body=%q", st, body)
	}

	// 4. Mismatched peer UID (simulating another local user on shared host) MUST be closed immediately
	//    before any HTTP response, with zero upstream hits and zero audit entries.
	upstreamHits.Store(0)
	rejSock := filepath.Join(t.TempDir(), "rej", "broker.sock")
	bRej, err := StartEgressBroker(Config{
		SocketPath:      rejSock,
		DefaultUpstream: upURL,
		verifyPeerUID: func(_ net.Conn) error {
			return fmt.Errorf("simulated foreign UID 65534")
		},
	})
	if err != nil {
		t.Fatalf("StartEgressBroker rej: %v", err)
	}
	defer func() { _ = bRej.Close() }()

	c, err := net.DialTimeout("unix", rejSock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial rejSock: %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c, "GET /secret HTTP/1.1\r\nHost: broker.yoke.internal:18080\r\nConnection: close\r\n\r\n")
	rawResp, _ := io.ReadAll(c)
	if len(rawResp) != 0 {
		t.Fatalf("expected immediate close with 0 bytes for foreign UID peer, got %q", string(rawResp))
	}
	if upstreamHits.Load() != 0 || bRej.AllowedCount() != 0 || bRej.DeniedCount() != 0 {
		t.Fatalf("foreign UID peer reached broker handler: upstreamHits=%d allowed=%d denied=%d",
			upstreamHits.Load(), bRej.AllowedCount(), bRej.DeniedCount())
	}
}

func TestEgressBrokerSSRFAndDNSRebindingBlocked(t *testing.T) {
	var dialAttempts atomic.Int32
	sockPath := filepath.Join(t.TempDir(), "sock", "broker.sock")

	rebindMap := map[string][]netip.Addr{
		"rebind-imds.example":     {netip.MustParseAddr("169.254.169.254")},
		"rebind-loopback.example": {netip.MustParseAddr("127.0.0.1")},
		"rebind-rfc1918.example":  {netip.MustParseAddr("10.0.0.5")},
		"rebind-rfc1918b.example": {netip.MustParseAddr("172.16.4.2")},
		"rebind-rfc1918c.example": {netip.MustParseAddr("192.168.1.10")},
		"rebind-ula.example":      {netip.MustParseAddr("fc00::1")},
		"rebind-v6loop.example":   {netip.MustParseAddr("::1")},
		"rebind-v6ll.example":     {netip.MustParseAddr("fe80::1")},
		"rebind-mapped.example":   {netip.MustParseAddr("::ffff:169.254.169.254")},
		"rebind-unspec.example":   {netip.MustParseAddr("0.0.0.0")},
		"rebind-nat64.example":    {netip.MustParseAddr("64:ff9b::169.254.169.254")},
		"rebind-compat6.example":  {netip.MustParseAddr("::127.0.0.1")},
		"rebind-mixed.example":    {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254")},
	}

	// Intentionally allowlist BOTH the rebind domains AND raw private IPs to prove
	// the SSRF guard STILL blocks every private/loopback/IMDS/ULA IP with 403.
	b, err := StartEgressBroker(Config{
		SocketPath: sockPath,
		AllowDomains: []string{
			"*.example",
			"169.254.169.254",
			"127.0.0.1",
			"10.0.0.1",
		},
		lookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if ips, ok := rebindMap[host]; ok {
				return ips, nil
			}
			return nil, fmt.Errorf("no record for %q", host)
		},
		dialAddr: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialAttempts.Add(1)
			return nil, fmt.Errorf("dial should never be invoked for blocked IP %s", addr)
		},
	})
	if err != nil {
		t.Fatalf("StartEgressBroker: %v", err)
	}
	defer func() { _ = b.Close() }()

	// Direct IP SSRF probes (both CONNECT and forward HTTP).
	for _, target := range []string{
		"169.254.169.254:80",
		"127.0.0.1:7070",
		"10.0.0.1:443",
		"[::1]:8080",
		"[fe80::1]:80",
		"[fc00::1]:443",
		"[::ffff:169.254.169.254]:80",
		"[64:ff9b::169.254.169.254]:80",
		"0.0.0.0:80",
	} {
		st, _ := sendRawOverUnix(t, sockPath, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target))
		if !strings.Contains(st, "403") {
			t.Fatalf("CONNECT %s: got %q, want 403", target, st)
		}
		st, _ = sendRawOverUnix(t, sockPath, fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, target))
		if !strings.Contains(st, "403") {
			t.Fatalf("GET http://%s/: got %q, want 403", target, st)
		}
	}

	// DNS rebinding SSRF probes (even when allowlisted via *.example!).
	for host := range rebindMap {
		st, _ := sendRawOverUnix(t, sockPath, fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host))
		if !strings.Contains(st, "403") {
			t.Fatalf("CONNECT %s:443: got %q, want 403", host, st)
		}
		st, _ = sendRawOverUnix(t, sockPath, fmt.Sprintf("GET http://%s/latest/meta-data/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host, host))
		if !strings.Contains(st, "403") {
			t.Fatalf("GET http://%s/: got %q, want 403", host, st)
		}
	}

	if dialAttempts.Load() != 0 {
		t.Fatalf("SSRF guard leaked %d dial attempt(s) to forbidden IPs", dialAttempts.Load())
	}
	if b.AllowedCount() != 0 {
		t.Fatalf("AllowedCount = %d, want 0", b.AllowedCount())
	}
}

func TestInboundUnixClientStreamingAndWaitReady(t *testing.T) {
	// Ensure broken HTTP_PROXY env vars never interfere with NewUnixHTTPClient.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	sockPath := filepath.Join(t.TempDir(), "serve.sock")
	gate := make(chan struct{})
	var srvReady atomic.Bool

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/health":
				if !srvReady.Load() {
					http.Error(w, "warming", http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"ok":true}`)
			case "/stream":
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				fl, _ := w.(http.Flusher)
				_, _ = io.WriteString(w, "event: ping\ndata: first\n\n")
				if fl != nil {
					fl.Flush()
				}
				<-gate
				_, _ = io.WriteString(w, "event: ping\ndata: second\n\n")
				if fl != nil {
					fl.Flush()
				}
			default:
				body, _ := io.ReadAll(r.Body)
				w.Header().Set("X-Inbound", "ok")
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, "echo:%s:%s", r.URL.Path, string(body))
			}
		}),
	}

	// Start listener asynchronously so WaitInboundReady genuinely polls.
	var ln net.Listener
	var lnMu sync.Mutex
	go func() {
		time.Sleep(60 * time.Millisecond)
		l, err := net.Listen("unix", sockPath)
		if err != nil {
			return
		}
		lnMu.Lock()
		ln = l
		lnMu.Unlock()
		go func() { _ = srv.Serve(l) }()
		time.Sleep(60 * time.Millisecond)
		srvReady.Store(true)
	}()
	defer func() {
		_ = srv.Close()
		lnMu.Lock()
		if ln != nil {
			_ = ln.Close()
		}
		lnMu.Unlock()
	}()

	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := WaitInboundReady(waitCtx, sockPath, "http://inbound.yoke.internal/health"); err != nil {
		t.Fatalf("WaitInboundReady: %v", err)
	}

	cli := NewUnixHTTPClient(sockPath, 5*time.Second)
	resp, err := cli.Post("http://inbound.yoke.internal/api/test", "text/plain", strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("Post over unix: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Inbound") != "ok" || string(raw) != "echo:/api/test:payload" {
		t.Fatalf("unexpected unix response: status=%d hdr=%q body=%q", resp.StatusCode, resp.Header.Get("X-Inbound"), string(raw))
	}

	// Verify streaming with timeout == 0.
	sseCli := NewUnixHTTPClient(sockPath, 0)
	sresp, err := sseCli.Get("http://inbound.yoke.internal/stream")
	if err != nil {
		t.Fatalf("Get stream over unix: %v", err)
	}
	defer func() { _ = sresp.Body.Close() }()
	br := bufio.NewReader(sresp.Body)
	lineCh := make(chan string, 1)
	go func() {
		l1, _ := br.ReadString('\n')
		l2, _ := br.ReadString('\n')
		lineCh <- l1 + l2
	}()
	select {
	case got := <-lineCh:
		if !strings.Contains(got, "data: first") {
			t.Fatalf("unexpected first SSE frame: %q", got)
		}
	case <-time.After(2 * time.Second):
		close(gate)
		t.Fatal("inbound unix transport buffered SSE frame")
	}
	close(gate)
	tail, _ := io.ReadAll(br)
	if !strings.Contains(string(tail), "data: second") {
		t.Fatalf("missing second SSE frame in %q", string(tail))
	}

	// Verify WaitInboundReady fails cleanly on timeout when socket does not exist.
	toCtx, toCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer toCancel()
	if err := WaitInboundReady(toCtx, filepath.Join(t.TempDir(), "missing.sock"), ""); err == nil {
		t.Fatal("expected timeout error for missing inbound socket")
	}
}

func TestEgressBrokerByteCounters(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("echo:"))
		_, _ = w.Write(body)
	}))
	defer upstream.Close()
	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	sock := filepath.Join(t.TempDir(), "sock", "broker.sock")
	b, err := StartEgressBroker(Config{
		SocketPath: sock,
		VirtualRoutes: map[string]*url.URL{
			"mirror.yoke.internal": upURL,
		},
	})
	if err != nil {
		t.Fatalf("StartEgressBroker: %v", err)
	}
	defer func() { _ = b.Close() }()

	cli := NewUnixHTTPClient(sock, 5*time.Second)
	payload := "hello-workload-bench"
	resp, err := cli.Post("http://mirror.yoke.internal/data", "text/plain", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("Post through broker: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotBody) != "echo:"+payload {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(gotBody))
	}
	if b.BytesOut() != int64(len(payload)) {
		t.Fatalf("BytesOut=%d, want %d", b.BytesOut(), len(payload))
	}
	if b.BytesIn() != int64(len("echo:"+payload)) {
		t.Fatalf("BytesIn=%d, want %d", b.BytesIn(), len("echo:"+payload))
	}
}
