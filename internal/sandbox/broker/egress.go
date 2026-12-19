package broker

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultDialTimeout     = 10 * time.Second
	defaultMaxAuditEntries = 4096
)

var (
	errSSRFBlocked      = errors.New("destination IP forbidden by SSRF policy")
	cgnatPrefix         = netip.MustParsePrefix("100.64.0.0/10")
	thisNetPrefix       = netip.MustParsePrefix("0.0.0.0/8")
	ietfProtoPrefix     = netip.MustParsePrefix("192.0.0.0/24")
	ipv4BroadcastPrefix = netip.MustParsePrefix("255.255.255.255/32")
	nat64WellKnown      = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local          = netip.MustParsePrefix("64:ff9b:1::/48")
	ipv4CompatV6        = netip.MustParsePrefix("::/96")
)

// Config configures a host-side UDS HTTP/CONNECT egress broker.
type Config struct {
	// SocketPath is the host Unix domain socket path listened on exclusively (0600).
	SocketPath string

	// VirtualHost is the broker's own non-loopback virtual hostname (default
	// DefaultVirtualHost). Used when DefaultUpstream handles proxy-form requests
	// directed at the broker's own virtual address.
	VirtualHost string

	// AllowDomains is the explicit destination allowlist supporting exact
	// ("api.anthropic.com"), host:port ("api.example.com:8443"), and wildcard
	// ("*.example.com" or "*.example.com:443") rules.
	AllowDomains []string

	// DefaultUpstream optionally sets a reverse-proxy upstream for origin-form
	// HTTP requests targeting the broker directly (e.g. ANTHROPIC_BASE_URL).
	DefaultUpstream *url.URL

	// VirtualRoutes maps non-loopback virtual hostnames (e.g. "replay.yoke.internal")
	// to explicitly authorized host upstreams (e.g. http://127.0.0.1:<replayPort>).
	// Only registered VirtualRoutes and DefaultUpstream may reach local host upstreams.
	VirtualRoutes map[string]*url.URL

	// Gateway optionally enables the credential-injecting model gateway route.
	// When set, jail requests addressed to the broker itself (origin-form, or
	// proxy-form for the broker virtual host) are terminated here, the placeholder
	// credential is verified and swapped for the Zone 1 credential, and the request
	// is forwarded over verified TLS. Gateway mode replaces DefaultUpstream and
	// VirtualRoutes for model traffic, and the gateway upstream host is removed
	// from the CONNECT allowlist so model traffic cannot bypass the route.
	Gateway *GatewayConfig

	// OnAudit optionally receives every audit entry as it is recorded (called
	// synchronously outside the broker lock; must not block). Entries never contain
	// credential values.
	OnAudit func(AuditEntry)

	// DialTimeout bounds outbound TCP dials (default 10s).
	DialTimeout time.Duration

	// MaxAuditEntries caps retained audit log entries (default 4096).
	MaxAuditEntries int

	// Package-internal test hooks (nil in production).
	lookupIP      func(ctx context.Context, host string) ([]netip.Addr, error)
	dialAddr      func(ctx context.Context, network, addr string) (net.Conn, error)
	verifyPeerUID func(net.Conn) error
}

// AuditEntry records one policy evaluation made by EgressBroker.
type AuditEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Method    string    `json:"method"`
	Target    string    `json:"target"`
	Allowed   bool      `json:"allowed"`
	Route     string    `json:"route,omitempty"`
	Reason    string    `json:"reason,omitempty"`
}

type domainRule struct {
	wildcard bool   // true for "*.suffix"
	host     string // normalized exact host or suffix (without "*.")
	port     string // optional explicit port ("" matches any valid port)
}

func parseDomainRule(raw string) (domainRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return domainRule{}, fmt.Errorf("empty allow_domains entry")
	}
	if strings.ContainsAny(s, " \t\r\n/@?#") {
		return domainRule{}, fmt.Errorf("invalid allow_domains entry %q", raw)
	}

	hostPart := s
	portPart := ""
	if strings.Contains(s, ":") {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return domainRule{}, fmt.Errorf("invalid allow_domains host:port %q: %w", raw, err)
		}
		if _, err := parseValidPort(p); err != nil {
			return domainRule{}, fmt.Errorf("invalid allow_domains port in %q: %w", raw, err)
		}
		hostPart = h
		portPart = p
	}

	hostPart = NormalizeHost(hostPart)
	if hostPart == "" {
		return domainRule{}, fmt.Errorf("empty host in allow_domains entry %q", raw)
	}

	if strings.HasPrefix(hostPart, "*.") {
		suffix := strings.TrimPrefix(hostPart, "*.")
		if suffix == "" || strings.Contains(suffix, "*") || strings.HasPrefix(suffix, ".") || strings.Contains(suffix, "..") {
			return domainRule{}, fmt.Errorf("invalid wildcard allow_domains entry %q", raw)
		}
		return domainRule{wildcard: true, host: suffix, port: portPart}, nil
	}
	if strings.Contains(hostPart, "*") {
		return domainRule{}, fmt.Errorf("invalid wildcard placement in allow_domains entry %q", raw)
	}
	return domainRule{wildcard: false, host: hostPart, port: portPart}, nil
}

func (r domainRule) matches(host, port string) bool {
	if r.port != "" && r.port != port {
		return false
	}
	if r.wildcard {
		return len(host) > len(r.host)+1 && strings.HasSuffix(host, "."+r.host)
	}
	return host == r.host
}

func parseValidPort(p string) (int, error) {
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
		return 0, fmt.Errorf("invalid TCP port %q", p)
	}
	return n, nil
}

func cloneUpstreamURL(u *url.URL, label string) (*url.URL, error) {
	if u == nil {
		return nil, fmt.Errorf("%s upstream URL must not be nil", label)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%s upstream URL %q must use http or https scheme", label, u.String())
	}
	if strings.TrimSpace(u.Host) == "" {
		return nil, fmt.Errorf("%s upstream URL %q missing host", label, u.String())
	}
	cp := *u
	cp.Scheme = scheme
	return &cp, nil
}

// isForbiddenAddr returns true for any IP address that non-VirtualRoute outbound
// traffic must NEVER reach (loopback, link-local / IMDS, RFC1918 private, ULA,
// unspecified, multicast, CGNAT, broadcast, and IPv4-mapped IPv6 equivalents).
func isForbiddenAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	if addr.Is4() {
		if thisNetPrefix.Contains(addr) ||
			cgnatPrefix.Contains(addr) ||
			ietfProtoPrefix.Contains(addr) ||
			ipv4BroadcastPrefix.Contains(addr) {
			return true
		}
	} else if addr.Is6() {
		if nat64WellKnown.Contains(addr) ||
			nat64Local.Contains(addr) ||
			ipv4CompatV6.Contains(addr) {
			return true
		}
	}
	return false
}

// EgressBroker is a host-side HTTP / HTTP-CONNECT domain-allowlist proxy
// listening exclusively on a Unix domain socket (0600). It enforces default-deny
// domain matching, virtual-host routing for authorized local upstreams, and
// SSRF / DNS-rebinding IP validation on all general outbound connections.
type EgressBroker struct {
	sockPath        string
	virtualHost     string
	ln              net.Listener
	srv             *http.Server
	rules           []domainRule
	defaultUpstream *url.URL
	virtualRoutes   map[string]*url.URL
	gw              *gateway
	onAudit         func(AuditEntry)
	dialTimeout     time.Duration
	maxAuditEntries int

	localTransport   *http.Transport
	forwardTransport *http.Transport

	lookupIPFn func(ctx context.Context, host string) ([]netip.Addr, error)
	dialAddrFn func(ctx context.Context, network, addr string) (net.Conn, error)

	allowed  atomic.Int64
	denied   atomic.Int64
	bytesIn  atomic.Int64
	bytesOut atomic.Int64

	mu          sync.Mutex
	audit       []AuditEntry
	activeConns map[net.Conn]struct{}
	closed      bool
}

type validatedIPsCtxKey struct{}

// peerUIDListener wraps a Unix domain socket listener and rejects any peer
// connection whose OS peer UID does not match the broker process UID before
// any HTTP bytes are read.
type peerUIDListener struct {
	net.Listener
	verify func(net.Conn) error
}

func (l *peerUIDListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.verify != nil {
			if verr := l.verify(c); verr != nil {
				_ = c.Close()
				continue
			}
		}
		return c, nil
	}
}

// StartEgressBroker validates cfg, binds a 0600 Unix domain socket at
// cfg.SocketPath, and starts serving HTTP/CONNECT egress requests.
func StartEgressBroker(cfg Config) (*EgressBroker, error) {
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return nil, fmt.Errorf("egress broker requires non-empty SocketPath")
	}
	absSock, err := filepath.Abs(sockPath)
	if err != nil {
		return nil, fmt.Errorf("resolve egress broker socket path %q: %w", sockPath, err)
	}
	sockPath = filepath.Clean(absSock)
	if err := ensurePrivateSocketDir(filepath.Dir(sockPath)); err != nil {
		return nil, err
	}

	vHost := cfg.VirtualHost
	if vHost == "" {
		vHost = DefaultVirtualHost
	}
	if err := ValidateVirtualHost(vHost); err != nil {
		return nil, fmt.Errorf("invalid broker VirtualHost: %w", err)
	}
	vHost = NormalizeHost(vHost)

	rules := make([]domainRule, 0, len(cfg.AllowDomains))
	for _, raw := range cfg.AllowDomains {
		r, err := parseDomainRule(raw)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}

	var defaultUp *url.URL
	if cfg.DefaultUpstream != nil {
		u, err := cloneUpstreamURL(cfg.DefaultUpstream, "default")
		if err != nil {
			return nil, err
		}
		defaultUp = u
	}

	vRoutes := make(map[string]*url.URL, len(cfg.VirtualRoutes))
	for k, v := range cfg.VirtualRoutes {
		if err := ValidateVirtualHost(k); err != nil {
			return nil, fmt.Errorf("invalid VirtualRoutes key %q: %w", k, err)
		}
		u, err := cloneUpstreamURL(v, "virtual route "+k)
		if err != nil {
			return nil, err
		}
		vRoutes[NormalizeHost(k)] = u
	}

	if cfg.Gateway != nil {
		if defaultUp != nil || len(vRoutes) > 0 {
			return nil, fmt.Errorf("egress broker gateway is mutually exclusive with DefaultUpstream and VirtualRoutes")
		}
		gwUp, gerr := cloneUpstreamURL(cfg.Gateway.Upstream, "gateway")
		if gerr != nil {
			return nil, gerr
		}
		rules = dropRulesCoveringHost(rules, NormalizeHost(gwUp.Hostname()))
		for _, h := range cfg.Gateway.ProtectedHosts {
			if nh := NormalizeHost(h); nh != "" {
				rules = dropRulesCoveringHost(rules, nh)
			}
		}
	}

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	maxAudit := cfg.MaxAuditEntries
	if maxAudit <= 0 {
		maxAudit = defaultMaxAuditEntries
	}

	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("egress broker refusing symlink socket path %q", sockPath)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("egress broker socket path %q exists and is not a socket", sockPath)
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, fmt.Errorf("remove stale egress broker socket %q: %w", sockPath, err)
		}
	}

	rawLn, err := listenUnixPrivate(sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen egress broker unix %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = rawLn.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod egress broker socket %q: %w", sockPath, err)
	}
	verifyPeer := cfg.verifyPeerUID
	if verifyPeer == nil {
		verifyPeer = verifyUnixPeerSameUID
	}
	ln := &peerUIDListener{
		Listener: rawLn,
		verify:   verifyPeer,
	}

	baseDialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}

	b := &EgressBroker{
		sockPath:        sockPath,
		virtualHost:     vHost,
		ln:              ln,
		rules:           rules,
		defaultUpstream: defaultUp,
		virtualRoutes:   vRoutes,
		dialTimeout:     dialTimeout,
		maxAuditEntries: maxAudit,
		onAudit:         cfg.OnAudit,
		lookupIPFn:      cfg.lookupIP,
		dialAddrFn:      cfg.dialAddr,
		activeConns:     make(map[net.Conn]struct{}),
	}
	if b.lookupIPFn == nil {
		b.lookupIPFn = defaultLookupIPs
	}
	if b.dialAddrFn == nil {
		b.dialAddrFn = baseDialer.DialContext
	}
	if cfg.Gateway != nil {
		gw, gerr := newGateway(cfg.Gateway, b)
		if gerr != nil {
			_ = rawLn.Close()
			_ = os.Remove(sockPath)
			return nil, fmt.Errorf("egress broker gateway: %w", gerr)
		}
		b.gw = gw
	}

	b.localTransport = &http.Transport{
		Proxy:                 nil, // NEVER recurse through host HTTP_PROXY.
		DialContext:           b.dialAddrFn,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}
	b.forwardTransport = &http.Transport{
		Proxy:                 nil, // NEVER recurse through host HTTP_PROXY.
		DialContext:           b.dialValidatedExternal,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}

	b.srv = &http.Server{
		Handler:           http.HandlerFunc(b.serveHTTP),
		ReadHeaderTimeout: 30 * time.Second,
	}

	go func() {
		_ = b.srv.Serve(ln)
	}()

	return b, nil
}

func defaultLookupIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	ipAddrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ipAddrs))
	for _, ipa := range ipAddrs {
		if a, ok := netip.AddrFromSlice(ipa.IP); ok {
			out = append(out, a.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %q", host)
	}
	return out, nil
}

func (b *EgressBroker) resolveSafeIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if isForbiddenAddr(addr) {
			return nil, fmt.Errorf("%w: %s", errSSRFBlocked, addr)
		}
		return []netip.Addr{addr}, nil
	}
	addrs, err := b.lookupIPFn(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %q", host)
	}
	// Fail closed if ANY resolved IP falls into a forbidden range to defeat
	// split-horizon / multi-record DNS rebinding attempts.
	safe := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		u := a.Unmap()
		if isForbiddenAddr(u) {
			return nil, fmt.Errorf("%w: %s resolved to %s", errSSRFBlocked, host, u)
		}
		safe = append(safe, u)
	}
	return safe, nil
}

func (b *EgressBroker) dialSafeIPs(ctx context.Context, addrs []netip.Addr, port string) (net.Conn, error) {
	var lastErr error
	for _, a := range addrs {
		dctx, cancel := context.WithTimeout(ctx, b.dialTimeout)
		conn, err := b.dialAddrFn(dctx, "tcp", net.JoinHostPort(a.String(), port))
		cancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no validated upstream addresses to dial")
	}
	return nil, lastErr
}

func (b *EgressBroker) dialValidatedExternal(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	if cached, ok := ctx.Value(validatedIPsCtxKey{}).([]netip.Addr); ok && len(cached) > 0 {
		addrs = cached
	} else {
		addrs, err = b.resolveSafeIPs(ctx, host)
		if err != nil {
			return nil, err
		}
	}
	return b.dialSafeIPs(ctx, addrs, port)
}

func (b *EgressBroker) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		b.handleConnect(w, r)
		return
	}
	if r.URL.IsAbs() {
		b.handleForwardHTTP(w, r)
		return
	}
	b.handleOriginHTTP(w, r)
}

func (b *EgressBroker) isDomainAllowed(host, port string) bool {
	h := NormalizeHost(host)
	for _, rule := range b.rules {
		if rule.matches(h, port) {
			return true
		}
	}
	return false
}

func (b *EgressBroker) recordAudit(entry AuditEntry) {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	b.mu.Lock()
	if len(b.audit) >= b.maxAuditEntries {
		// Retain the newest entries within the ring bound.
		copy(b.audit, b.audit[1:])
		b.audit[len(b.audit)-1] = entry
	} else {
		b.audit = append(b.audit, entry)
	}
	b.mu.Unlock()
	if b.onAudit != nil {
		b.onAudit(entry)
	}
}

func (b *EgressBroker) deny(w http.ResponseWriter, method, target, reason string) {
	b.denied.Add(1)
	b.recordAudit(AuditEntry{
		Method:  method,
		Target:  target,
		Allowed: false,
		Route:   "denied",
		Reason:  reason,
	})
	http.Error(w, "egress broker: "+reason, http.StatusForbidden)
}

func upstreamHostPort(u *url.URL) string {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func (b *EgressBroker) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.Host)
	if target == "" {
		target = strings.TrimSpace(r.URL.Host)
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || strings.TrimSpace(host) == "" {
		b.deny(w, http.MethodConnect, target, "invalid CONNECT authority")
		return
	}
	if _, err := parseValidPort(port); err != nil {
		b.deny(w, http.MethodConnect, target, "invalid CONNECT port")
		return
	}
	normHost := NormalizeHost(host)

	var (
		upConn net.Conn
		route  string
	)
	if vUp, ok := b.virtualRoutes[normHost]; ok {
		route = "virtual_route"
		dctx, cancel := context.WithTimeout(r.Context(), b.dialTimeout)
		upConn, err = b.dialAddrFn(dctx, "tcp", upstreamHostPort(vUp))
		cancel()
		if err != nil {
			b.recordAudit(AuditEntry{
				Method:  http.MethodConnect,
				Target:  target,
				Allowed: true,
				Route:   route,
				Reason:  "upstream dial failed: " + err.Error(),
			})
			http.Error(w, "egress broker: virtual upstream dial failed", http.StatusBadGateway)
			return
		}
	} else {
		if !b.isDomainAllowed(normHost, port) {
			b.deny(w, http.MethodConnect, target, "destination forbidden by domain allowlist")
			return
		}
		safeIPs, rerr := b.resolveSafeIPs(r.Context(), normHost)
		if rerr != nil {
			if errors.Is(rerr, errSSRFBlocked) {
				b.deny(w, http.MethodConnect, target, "destination IP forbidden by SSRF policy")
				return
			}
			http.Error(w, "egress broker: upstream DNS lookup failed", http.StatusBadGateway)
			return
		}
		route = "allowlist"
		upConn, err = b.dialSafeIPs(r.Context(), safeIPs, port)
		if err != nil {
			b.recordAudit(AuditEntry{
				Method:  http.MethodConnect,
				Target:  target,
				Allowed: true,
				Route:   route,
				Reason:  "upstream dial failed: " + err.Error(),
			})
			http.Error(w, "egress broker: upstream dial failed", http.StatusBadGateway)
			return
		}
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upConn.Close()
		http.Error(w, "egress broker: hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, brw, err := hj.Hijack()
	if err != nil {
		_ = upConn.Close()
		return
	}

	b.allowed.Add(1)
	b.recordAudit(AuditEntry{
		Method:  http.MethodConnect,
		Target:  target,
		Allowed: true,
		Route:   route,
	})

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = upConn.Close()
		_ = clientConn.Close()
		return
	}

	b.trackConn(clientConn)
	b.trackConn(upConn)
	go func() {
		defer b.untrackConn(clientConn)
		defer b.untrackConn(upConn)
		tunnelWithBufferedReader(clientConn, brw, upConn, &b.bytesIn, &b.bytesOut)
	}()
}

func (b *EgressBroker) handleForwardHTTP(w http.ResponseWriter, r *http.Request) {
	scheme := strings.ToLower(strings.TrimSpace(r.URL.Scheme))
	if scheme != "http" && scheme != "https" {
		b.deny(w, r.Method, r.URL.String(), "unsupported proxy URI scheme")
		return
	}
	reqHost := NormalizeHost(r.URL.Hostname())
	if reqHost == "" {
		b.deny(w, r.Method, r.URL.String(), "missing target host")
		return
	}
	reqPort := r.URL.Port()
	if reqPort == "" {
		if scheme == "https" {
			reqPort = "443"
		} else {
			reqPort = "80"
		}
	} else if _, err := parseValidPort(reqPort); err != nil {
		b.deny(w, r.Method, r.URL.String(), "invalid target port")
		return
	}

	// 1. Explicit VirtualRoutes match (e.g. http://replay.yoke.internal/v1/...).
	if vUp, ok := b.virtualRoutes[reqHost]; ok {
		b.allowed.Add(1)
		b.recordAudit(AuditEntry{
			Method:  r.Method,
			Target:  r.URL.String(),
			Allowed: true,
			Route:   "virtual_route",
		})
		b.proxyToUpstream(w, r, vUp, b.localTransport)
		return
	}

	// 1b. Gateway route: proxy-form request addressed to the broker's own virtual host.
	if b.gw != nil && b.gw.servesHost(reqHost, b.virtualHost) {
		b.serveGateway(w, r)
		return
	}

	// 2. Proxy-form request targeting the broker's own virtual host when DefaultUpstream is configured
	// (e.g. client sets both ANTHROPIC_BASE_URL=http://broker.yoke.internal:18080 and HTTP_PROXY=http://broker.yoke.internal:18080).
	if b.defaultUpstream != nil && reqHost == b.virtualHost {
		b.allowed.Add(1)
		b.recordAudit(AuditEntry{
			Method:  r.Method,
			Target:  r.URL.String(),
			Allowed: true,
			Route:   "default_upstream",
		})
		b.proxyToUpstream(w, r, b.defaultUpstream, b.localTransport)
		return
	}

	// 3. Domain allowlist + SSRF/DNS-rebinding IP guard.
	if !b.isDomainAllowed(reqHost, reqPort) {
		b.deny(w, r.Method, r.URL.String(), "destination forbidden by domain allowlist")
		return
	}
	safeIPs, err := b.resolveSafeIPs(r.Context(), reqHost)
	if err != nil {
		if errors.Is(err, errSSRFBlocked) {
			b.deny(w, r.Method, r.URL.String(), "destination IP forbidden by SSRF policy")
			return
		}
		http.Error(w, "egress broker: upstream DNS lookup failed", http.StatusBadGateway)
		return
	}

	b.allowed.Add(1)
	b.recordAudit(AuditEntry{
		Method:  r.Method,
		Target:  r.URL.String(),
		Allowed: true,
		Route:   "allowlist",
	})

	canonHost := reqHost
	if (scheme == "http" && reqPort != "80") || (scheme == "https" && reqPort != "443") {
		canonHost = net.JoinHostPort(reqHost, reqPort)
	}
	targetOrigin := &url.URL{
		Scheme: scheme,
		Host:   canonHost,
	}
	reqWithIPs := r.WithContext(context.WithValue(r.Context(), validatedIPsCtxKey{}, safeIPs))
	b.proxyToUpstream(w, reqWithIPs, targetOrigin, b.forwardTransport)
}

func (b *EgressBroker) handleOriginHTTP(w http.ResponseWriter, r *http.Request) {
	host := NormalizeHost(extractHostOnly(r.Host))

	if b.gw != nil {
		if b.gw.servesHost(host, b.virtualHost) {
			b.serveGateway(w, r)
			return
		}
		b.deny(w, r.Method, host+r.URL.RequestURI(), "origin-form destination forbidden (gateway serves only the broker virtual host)")
		return
	}

	if host != "" {
		if vUp, ok := b.virtualRoutes[host]; ok {
			b.allowed.Add(1)
			b.recordAudit(AuditEntry{
				Method:  r.Method,
				Target:  host + r.URL.RequestURI(),
				Allowed: true,
				Route:   "virtual_route",
			})
			b.proxyToUpstream(w, r, vUp, b.localTransport)
			return
		}
	}

	if b.defaultUpstream != nil {
		b.allowed.Add(1)
		b.recordAudit(AuditEntry{
			Method:  r.Method,
			Target:  r.URL.RequestURI(),
			Allowed: true,
			Route:   "default_upstream",
		})
		b.proxyToUpstream(w, r, b.defaultUpstream, b.localTransport)
		return
	}

	target := r.URL.RequestURI()
	if host != "" {
		target = host + target
	}
	b.deny(w, r.Method, target, "origin-form destination forbidden (no matching virtual route or default upstream)")
}

func (b *EgressBroker) proxyToUpstream(w http.ResponseWriter, r *http.Request, target *url.URL, tr *http.Transport) {
	if r.Body != nil && r.Body != http.NoBody {
		r = r.Clone(r.Context())
		r.Body = &countingReadCloser{rc: r.Body, counter: &b.bytesOut}
	}
	cw := &countingResponseWriter{ResponseWriter: w, counter: &b.bytesIn}
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1, // Unbuffered streaming for SSE responses.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Header.Del("Proxy-Authorization")
			pr.Out.Header.Del("Proxy-Connection")
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			if errors.Is(err, errSSRFBlocked) {
				b.deny(rw, req.Method, req.URL.String(), "destination IP forbidden by SSRF policy")
				return
			}
			http.Error(rw, "egress broker: upstream request failed", http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(cw, r)
}

func extractHostOnly(hostPort string) string {
	s := strings.TrimSpace(hostPort)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	// Handle bracketed IPv6 without port or plain hostname without port.
	return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
}

type closeWriter interface {
	CloseWrite() error
}

type countingReader struct {
	r       io.Reader
	counter *atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 && c.counter != nil {
		c.counter.Add(int64(n))
	}
	return n, err
}

type countingReadCloser struct {
	rc      io.ReadCloser
	counter *atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 && c.counter != nil {
		c.counter.Add(int64(n))
	}
	return n, err
}

func (c *countingReadCloser) Close() error { return c.rc.Close() }

type countingResponseWriter struct {
	http.ResponseWriter
	counter *atomic.Int64
}

func (w *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if n > 0 && w.counter != nil {
		w.counter.Add(int64(n))
	}
	return n, err
}

func (w *countingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *countingResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func tunnelWithBufferedReader(clientConn net.Conn, brw *bufio.ReadWriter, upConn net.Conn, bytesIn, bytesOut *atomic.Int64) {
	defer func() {
		_ = upConn.Close()
		_ = clientConn.Close()
	}()

	var clientSrc io.Reader = clientConn
	if brw != nil && brw.Reader != nil && brw.Reader.Buffered() > 0 {
		clientSrc = io.MultiReader(io.LimitReader(brw.Reader, int64(brw.Reader.Buffered())), clientConn)
	}
	clientSrc = &countingReader{r: clientSrc, counter: bytesOut}
	upSrc := &countingReader{r: upConn, counter: bytesIn}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upConn, clientSrc)
		if cw, ok := upConn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upSrc)
		if cw, ok := clientConn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (b *EgressBroker) trackConn(c net.Conn) {
	b.mu.Lock()
	closed := b.closed
	if !closed {
		b.activeConns[c] = struct{}{}
	}
	b.mu.Unlock()
	if closed {
		_ = c.Close()
	}
}

func (b *EgressBroker) untrackConn(c net.Conn) {
	b.mu.Lock()
	delete(b.activeConns, c)
	b.mu.Unlock()
}

// SocketPath returns the host Unix domain socket path bound by the broker.
func (b *EgressBroker) SocketPath() string { return b.sockPath }

// AllowedCount returns the total number of allowed proxy/CONNECT requests.
func (b *EgressBroker) AllowedCount() int64 { return b.allowed.Load() }

// DeniedCount returns the total number of denied (403) requests.
func (b *EgressBroker) DeniedCount() int64 { return b.denied.Load() }

// BytesIn returns total payload bytes forwarded from upstreams to clients.
func (b *EgressBroker) BytesIn() int64 { return b.bytesIn.Load() }

// BytesOut returns total payload bytes forwarded from clients to upstreams.
func (b *EgressBroker) BytesOut() int64 { return b.bytesOut.Load() }

// AuditLog returns a snapshot copy of the broker's policy decision audit log.
func (b *EgressBroker) AuditLog() []AuditEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]AuditEntry, len(b.audit))
	copy(out, b.audit)
	return out
}

// Close stops the HTTP server, terminates active CONNECT tunnels, closes the
// Unix listener, and removes the socket file. It is safe to call multiple times.
func (b *EgressBroker) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	conns := make([]net.Conn, 0, len(b.activeConns))
	for c := range b.activeConns {
		conns = append(conns, c)
	}
	b.activeConns = nil
	b.mu.Unlock()

	err := b.srv.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	_ = b.ln.Close()
	b.localTransport.CloseIdleConnections()
	b.forwardTransport.CloseIdleConnections()
	if b.gw != nil {
		b.gw.transport.CloseIdleConnections()
	}
	_ = os.Remove(b.sockPath)
	return err
}

// dropRulesCoveringHost removes every allowlist rule (any port) that matches host,
// so a gateway upstream host can never be reached through CONNECT or proxy-form
// forwarding.
func dropRulesCoveringHost(rules []domainRule, host string) []domainRule {
	out := make([]domainRule, 0, len(rules))
	for _, r := range rules {
		if r.matches(host, r.port) {
			continue
		}
		out = append(out, r)
	}
	return out
}
