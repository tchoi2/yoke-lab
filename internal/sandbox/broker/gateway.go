package broker

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	pathpkg "path"
	"strings"
	"time"
)

// GatewayProtocol selects the model API surface the gateway route serves: the
// method + path allowlist, the accepted credential headers and the query filter.
type GatewayProtocol string

const (
	// GatewayProtocolAnthropic (the zero value) is the Anthropic Messages API as
	// used by Claude Code: x-api-key or Authorization: Bearer.
	GatewayProtocolAnthropic GatewayProtocol = ""
	// GatewayProtocolOpenAI is the OpenAI Chat Completions surface used by agy with
	// AGY_LLM_GATEWAY_WIRE_PROTOCOL=openai: Authorization: Bearer only.
	GatewayProtocolOpenAI GatewayProtocol = "openai"
	// GatewayProtocolGenAI is the Gemini generateContent surface used by agy with
	// AGY_LLM_GATEWAY_WIRE_PROTOCOL=genai: Authorization: Bearer only.
	GatewayProtocolGenAI GatewayProtocol = "genai"
)

// GatewayConfig configures the credential-injecting model gateway route of an
// EgressBroker. The jail only ever holds Placeholder; the real credential lives
// in this struct (Zone 1, broker memory) and is swapped into the upstream
// request only when the jail presented exactly Placeholder.
type GatewayConfig struct {
	// Upstream is the model API origin (scheme + host[:port]); any path on it is
	// ignored because the request path is preserved from the jail request.
	// Examples: https://api.anthropic.com, https://gateway.example.com.
	Upstream *url.URL

	// Placeholder is the exact non-secret value the jail must present in its
	// auth header(s). Required.
	Placeholder string

	// Credential is the real Zone 1 secret. It is swapped in place of Placeholder.
	// It may be empty ONLY when AllowLoopbackUpstream is true and Upstream is a
	// loopback host (scripted replay / fake-gateway flows): the request is then
	// forwarded with the placeholder after verification and nothing real is sent.
	Credential string

	// AllowLoopbackUpstream explicitly authorizes a loopback Upstream (used by the
	// caller when the spec itself points provider_base_url at a local server). When
	// false a loopback/private upstream is refused by the SSRF guard.
	AllowLoopbackUpstream bool

	// PathPrefix is the base-URL path prefix of the upstream (for example "/anthropic");
	// "" for none. Only the Protocol's routes under it are forwarded:
	//   anthropic: POST {prefix}/v1/messages, POST {prefix}/v1/messages/count_tokens,
	//              GET {prefix}/v1/models[/{id}]
	//   openai:    POST {root}/chat/completions, GET {root}/models
	//   genai:     POST {root}/models/{id}:streamGenerateContent, GET {root}/models
	// where {root} is the prefix itself when it already ends in the protocol's
	// version segment ("/v1" for openai, "/v1beta" for genai) and the prefix plus
	// that segment otherwise (the exact URL construction of agy 1.6.1).
	PathPrefix string

	// Protocol selects the served API surface; the zero value is Anthropic.
	Protocol GatewayProtocol

	// AcceptLoopbackBridgeHost additionally routes origin-form requests whose Host
	// is the IPv4 loopback literal 127.0.0.1 to the gateway. Inside the jail that
	// address is the loopback bridge listener, which forwards exclusively to this
	// broker's socket, so it names the broker itself. It is needed by clients that
	// refuse plain-http base URLs on non-loopback hostnames (agy). The request still
	// passes every gateway check; nothing else is reachable through that name.
	AcceptLoopbackBridgeHost bool

	// AllowInsecureCredential is a separate explicit opt-in that permits injecting
	// the real Credential toward a loopback upstream. It is refused by default
	// because another local user could bind a loopback port.
	AllowInsecureCredential bool

	// ProtectedHosts are additional model API hosts (e.g. the default Anthropic API
	// host) that must never be reachable through CONNECT or proxy-form forwarding in
	// this broker, even if an operator allowlist entry names or wildcards them. The
	// Upstream host is always protected.
	ProtectedHosts []string

	// RootCAs optionally replaces the system roots for upstream TLS verification
	// (test CA injection). Certificate verification is never disabled.
	RootCAs *x509.CertPool
}

type gateway struct {
	upstream    *url.URL
	placeholder string
	credential  string
	prefix      string
	protocol    GatewayProtocol
	apiRoot     string // version root under prefix for openai/genai
	bridgeHost  bool
	needles     [][]byte
	loopbackOK  bool
	transport   *http.Transport
}

const redactedMarker = "[redacted]"

func newGateway(cfg *GatewayConfig, b *EgressBroker) (*gateway, error) {
	up, err := cloneUpstreamURL(cfg.Upstream, "gateway")
	if err != nil {
		return nil, err
	}
	if up.User != nil {
		return nil, fmt.Errorf("gateway upstream URL must not contain userinfo")
	}
	if cfg.Placeholder == "" {
		return nil, fmt.Errorf("gateway requires a non-empty placeholder")
	}
	if strings.EqualFold(up.Scheme, "http") && !cfg.AllowLoopbackUpstream {
		return nil, fmt.Errorf("gateway upstream must use https unless a loopback upstream is explicitly allowed")
	}
	if cfg.Credential == "" && !cfg.AllowLoopbackUpstream {
		return nil, fmt.Errorf("gateway requires a Zone 1 credential")
	}
	if cfg.Credential == cfg.Placeholder {
		return nil, fmt.Errorf("gateway credential must differ from the placeholder")
	}
	if cfg.Credential != "" && isLoopbackHostPort(upstreamHostPort(up)) && !cfg.AllowInsecureCredential {
		return nil, fmt.Errorf("gateway refuses to send the real credential to a loopback upstream without AllowInsecureCredential")
	}
	prefix := strings.TrimSuffix(cfg.PathPrefix, "/")
	if prefix != "" {
		if !strings.HasPrefix(prefix, "/") || !cleanGatewayPath(prefix) {
			return nil, fmt.Errorf("gateway path prefix is not a clean absolute path")
		}
	}
	apiRoot := ""
	switch cfg.Protocol {
	case GatewayProtocolAnthropic:
	case GatewayProtocolOpenAI:
		apiRoot = versionRoot(prefix, "/v1")
	case GatewayProtocolGenAI:
		apiRoot = versionRoot(prefix, "/v1beta")
	default:
		return nil, fmt.Errorf("gateway protocol %q is not supported", cfg.Protocol)
	}
	// Strip path/query: the jail request path (under the prefix) is preserved verbatim.
	origin := &url.URL{Scheme: up.Scheme, Host: up.Host}

	g := &gateway{
		upstream:    origin,
		placeholder: cfg.Placeholder,
		credential:  cfg.Credential,
		prefix:      prefix,
		protocol:    cfg.Protocol,
		apiRoot:     apiRoot,
		bridgeHost:  cfg.AcceptLoopbackBridgeHost,
		needles:     credentialNeedles(cfg.Credential),
		loopbackOK:  cfg.AllowLoopbackUpstream,
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs}
	g.transport = &http.Transport{
		Proxy:                 nil, // NEVER recurse through host HTTP_PROXY.
		DialContext:           g.dial(b),
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   b.dialTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}
	return g, nil
}

// versionRoot mirrors agy's base URL handling: the version segment is appended
// unless the base path already ends with it.
func versionRoot(prefix, version string) string {
	if strings.HasSuffix(prefix, version) {
		return prefix
	}
	return prefix + version
}

// servesHost reports whether an origin-form Host names this gateway.
func (g *gateway) servesHost(host, virtualHost string) bool {
	return host == virtualHost || (g.bridgeHost && host == "127.0.0.1")
}

// dial applies SSRF / DNS-rebinding validation to the upstream unless the
// operator explicitly authorized a loopback upstream.
func (g *gateway) dial(b *EgressBroker) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if g.loopbackOK && isLoopbackHostPort(addr) {
			return b.dialAddrFn(ctx, network, addr)
		}
		return b.dialValidatedExternal(ctx, network, addr)
	}
}

func isLoopbackHostPort(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	// IP literals only: names such as "localhost" go through the system resolver
	// and the SSRF guard instead of being trusted as loopback.
	a, err := netip.ParseAddr(NormalizeHost(host))
	return err == nil && a.Unmap().IsLoopback()
}

// gatewayAuth classifies the credential headers presented by the jail.
type gatewayAuth int

const (
	authMissing gatewayAuth = iota
	authInvalid
	authAPIKey
	authBearer
)

func ctEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// classify inspects the credential headers. Every present credential header must
// equal the placeholder; absent or empty headers are not credentials. The openai
// and genai protocols accept exactly one Authorization: Bearer <placeholder> and
// refuse any other credential-bearing header (x-api-key, x-goog-api-key, api-key).
func (g *gateway) classify(h http.Header) gatewayAuth {
	if g.protocol != GatewayProtocolAnthropic {
		for _, k := range []string{"X-Api-Key", "X-Goog-Api-Key", "Api-Key"} {
			if len(h.Values(k)) > 0 {
				return authInvalid
			}
		}
		auths := h.Values("Authorization")
		switch {
		case len(auths) == 0:
			return authMissing
		case len(auths) > 1:
			return authInvalid
		}
		const prefix = "Bearer "
		v := auths[0]
		if len(v) < len(prefix) || !strings.EqualFold(v[:len(prefix)], prefix) || !ctEqual(v[len(prefix):], g.placeholder) {
			return authInvalid
		}
		return authBearer
	}
	keys := h.Values("X-Api-Key")
	auths := h.Values("Authorization")
	if len(keys) == 0 && len(auths) == 0 {
		return authMissing
	}
	if len(keys) > 1 || len(auths) > 1 {
		return authInvalid
	}
	kind := authMissing
	if len(keys) == 1 {
		if !ctEqual(keys[0], g.placeholder) {
			return authInvalid
		}
		kind = authAPIKey
	}
	if len(auths) == 1 {
		const prefix = "Bearer "
		v := auths[0]
		if len(v) < len(prefix) || !strings.EqualFold(v[:len(prefix)], prefix) || !ctEqual(v[len(prefix):], g.placeholder) {
			return authInvalid
		}
		if kind == authMissing {
			kind = authBearer
		}
	}
	return kind
}

func (b *EgressBroker) gatewayDeny(w http.ResponseWriter, r *http.Request, reason string) {
	b.denied.Add(1)
	b.recordAudit(AuditEntry{
		Method:  r.Method,
		Target:  r.URL.RequestURI(),
		Allowed: false,
		Route:   "gateway",
		Reason:  reason,
	})
	http.Error(w, "egress broker: gateway "+reason, http.StatusForbidden)
}

// cleanGatewayPath reports whether an escaped URL path is already in canonical
// form: absolute, no percent-encoding, no "." / ".." / empty segments, no
// backslash, semicolon or control characters, and no trailing slash.
func cleanGatewayPath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '%' || c == '\\' || c == ';' || c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return pathpkg.Clean(p) == p
}

// routeAllowed enforces the method + path allowlist under the base-URL prefix.
func (g *gateway) routeAllowed(r *http.Request) bool {
	if r.URL.Opaque != "" || !cleanGatewayPath(r.URL.EscapedPath()) {
		return false
	}
	p := r.URL.EscapedPath()
	if !strings.HasPrefix(p, g.prefix) {
		return false
	}
	switch g.protocol {
	case GatewayProtocolOpenAI:
		switch r.Method {
		case http.MethodPost:
			return p == g.apiRoot+"/chat/completions"
		case http.MethodGet:
			return p == g.apiRoot+"/models"
		}
		return false
	case GatewayProtocolGenAI:
		switch r.Method {
		case http.MethodPost:
			id, ok := strings.CutPrefix(p, g.apiRoot+"/models/")
			if !ok {
				return false
			}
			id, ok = strings.CutSuffix(id, ":streamGenerateContent")
			return ok && genaiModelID(id)
		case http.MethodGet:
			return p == g.apiRoot+"/models"
		}
		return false
	}
	rest := p[len(g.prefix):]
	switch r.Method {
	case http.MethodPost:
		return rest == "/v1/messages" || rest == "/v1/messages/count_tokens"
	case http.MethodGet:
		if rest == "/v1/models" {
			return true
		}
		// Exactly one non-empty path segment after /v1/models/.
		id, ok := strings.CutPrefix(rest, "/v1/models/")
		return ok && id != "" && !strings.Contains(id, "/")
	}
	return false
}

// genaiModelID accepts one non-empty path segment of model-name characters.
func genaiModelID(id string) bool {
	if id == "" || len(id) > 128 || id[0] == '.' {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func hasUpgrade(h http.Header) bool {
	if h.Get("Upgrade") != "" {
		return true
	}
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

// credentialNeedles returns the byte strings whose presence in an upstream response
// means the credential is being reflected: the raw key, "Bearer <key>", and their
// base64 (std/url, padded/unpadded) forms, including the alignment-independent
// middle of the encoding when the key is embedded at any offset in a longer string.
func credentialNeedles(cred string) [][]byte {
	if cred == "" {
		return nil
	}
	seen := map[string]bool{}
	var out [][]byte
	add := func(s string) {
		if len(s) >= 8 && !seen[s] {
			seen[s] = true
			out = append(out, []byte(s))
		}
	}
	for _, in := range []string{cred, "Bearer " + cred} {
		add(in)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			add(enc.EncodeToString([]byte(in)))
		}
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			for shift := 1; shift <= 2; shift++ {
				e := enc.EncodeToString(append(make([]byte, shift), in...))
				e = e[(shift*8+5)/6+1:] // drop chars touched by the prefix bytes
				if (shift+len(in))%3 != 0 {
					e = e[:len(e)-2] // drop the partial trailing group
				}
				add(e)
			}
			if len(in)%3 != 0 {
				e := enc.EncodeToString([]byte(in))
				add(e[:len(e)-2])
			}
		}
	}
	return out
}

func (g *gateway) containsNeedle(b []byte) bool {
	for _, n := range g.needles {
		if bytes.Contains(b, n) {
			return true
		}
	}
	return false
}

// scrubReader redacts credential needles from a streamed body. It holds back only
// a trailing fragment that could still grow into a needle, so a key split across
// reads (SSE chunks) is caught without delaying ordinary events.
type scrubReader struct {
	resp    *http.Response // trailers are cleared on EOF and Close
	src     io.ReadCloser
	needles [][]byte
	onHit   func()
	pending []byte // bytes read but not yet emitted
	out     []byte // scrubbed bytes ready to emit
	eof     bool
	err     error
}

func (s *scrubReader) heldTail(b []byte) int {
	max := 0
	for _, n := range s.needles {
		k := len(n) - 1
		if k > len(b) {
			k = len(b)
		}
		for ; k > max; k-- {
			if bytes.HasSuffix(b, n[:k]) {
				max = k
				break
			}
		}
	}
	return max
}

func (s *scrubReader) redact(b []byte) []byte {
	hit := false
	for _, n := range s.needles {
		if bytes.Contains(b, n) {
			hit = true
			b = bytes.ReplaceAll(b, n, []byte(redactedMarker))
		}
	}
	if hit && s.onHit != nil {
		s.onHit()
	}
	return b
}

func (s *scrubReader) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.eof {
			return 0, s.err
		}
		buf := make([]byte, 32*1024)
		n, err := s.src.Read(buf)
		s.pending = append(s.pending, buf[:n]...)
		if err != nil {
			s.dropTrailers()
			s.eof, s.err = true, err
			s.out = s.redact(s.pending)
			s.pending = nil
			continue
		}
		red := s.redact(s.pending)
		// redact may have shortened; re-evaluate held tail on the redacted bytes.
		hold := s.heldTail(red)
		s.out = append([]byte(nil), red[:len(red)-hold]...)
		s.pending = append([]byte(nil), red[len(red)-hold:]...)
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

// dropTrailers empties resp.Trailer. The transport fills it at body EOF, after
// ModifyResponse, and ReverseProxy copies it to the jail after the body is closed,
// so it must be cleared here; no upstream trailer ever reaches the jail.
func (s *scrubReader) dropTrailers() {
	if s.resp == nil {
		return
	}
	for k := range s.resp.Trailer {
		delete(s.resp.Trailer, k)
	}
}

func (s *scrubReader) Close() error {
	err := s.src.Close()
	s.dropTrailers()
	return err
}

// serveGateway terminates a jail request on the gateway route: enforces the
// method/path allowlist, verifies the placeholder credential (constant time),
// swaps in the Zone 1 credential, reverse-proxies to the verified-TLS upstream and
// scrubs any reflection of the credential from the response.
func (b *EgressBroker) serveGateway(w http.ResponseWriter, r *http.Request) {
	g := b.gw
	if hasUpgrade(r.Header) {
		b.gatewayDeny(w, r, "denied: upgrade requests are not allowed")
		return
	}
	if !g.routeAllowed(r) {
		b.gatewayDeny(w, r, "denied: method or path not allowed")
		return
	}
	kind := g.classify(r.Header)
	switch kind {
	case authMissing:
		b.gatewayDeny(w, r, "denied: missing credential header")
		return
	case authInvalid:
		b.gatewayDeny(w, r, "denied: credential is not the exact placeholder")
		return
	}

	b.allowed.Add(1)
	b.recordAudit(AuditEntry{
		Method:  r.Method,
		Target:  r.URL.RequestURI(),
		Allowed: true,
		Route:   "gateway",
		Reason:  "placeholder verified; credential swapped",
	})

	target := g.upstream
	rp := &httputil.ReverseProxy{
		Transport:     g.transport,
		FlushInterval: -1, // Unbuffered streaming for SSE responses.
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Reduce an absolute-form proxy request to path + query on the upstream.
			pr.Out.URL.Scheme = ""
			pr.Out.URL.Host = ""
			pr.SetURL(target)
			h := pr.Out.Header
			h.Del("Proxy-Authorization")
			h.Del("Proxy-Connection")
			h.Del("X-HTTP-Method-Override")
			h.Del("X-HTTP-Method")
			h.Del("X-Method-Override")
			// Only the harness's own query parameters survive.
			pr.Out.URL.RawQuery = g.filterQuery(r.Method, pr.Out.URL.EscapedPath(), pr.Out.URL.Query())
			h.Del("Forwarded")
			h.Del("X-Forwarded-For")
			h.Del("X-Forwarded-Host")
			h.Del("X-Forwarded-Proto")
			// Responses must be scrubbable, so never negotiate compression.
			h.Set("Accept-Encoding", "identity")
			if g.credential == "" {
				return // loopback replay: placeholder is forwarded unchanged.
			}
			h.Del("X-Api-Key")
			h.Del("X-Goog-Api-Key")
			h.Del("Api-Key")
			h.Del("Authorization")
			if kind == authBearer {
				h.Set("Authorization", "Bearer "+g.credential)
			} else {
				h.Set("X-Api-Key", g.credential)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if g.credential == "" {
				return nil
			}
			if ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))); ce != "" && ce != "identity" {
				return errors.New("compressed upstream response cannot be scrubbed")
			}
			scrubbed := false
			for k, vals := range resp.Header {
				for _, v := range vals {
					if g.containsNeedle([]byte(v)) {
						resp.Header.Del(k)
						scrubbed = true
						break
					}
				}
			}
			// Trailers are dropped entirely: they cannot be scrubbed incrementally.
			resp.Trailer = nil
			resp.Header.Del("Trailer")
			// Body length may change when a reflection is redacted.
			resp.Header.Del("Content-Length")
			resp.ContentLength = -1
			resp.Body = &scrubReader{resp: resp, src: resp.Body, needles: g.needles, onHit: func() {
				b.recordAudit(AuditEntry{Method: r.Method, Target: r.URL.RequestURI(), Allowed: true, Route: "gateway", Reason: "response body scrubbed of reflected credential"})
			}}
			if scrubbed {
				b.recordAudit(AuditEntry{Method: r.Method, Target: r.URL.RequestURI(), Allowed: true, Route: "gateway", Reason: "response header scrubbed of reflected credential"})
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			if errors.Is(err, errSSRFBlocked) {
				b.gatewayDeny(rw, req, "denied: upstream IP forbidden by SSRF policy")
				return
			}
			// Deliberately generic: never echo err (it can embed request details).
			http.Error(rw, "egress broker: gateway upstream request failed", http.StatusBadGateway)
		},
	}
	if r.Body != nil && r.Body != http.NoBody {
		r = r.Clone(r.Context())
		r.Body = &countingReadCloser{rc: r.Body, counter: &b.bytesOut}
	}
	cw := &countingResponseWriter{
		ResponseWriter: &noInformationalWriter{ResponseWriter: w},
		counter:        &b.bytesIn,
	}
	rp.ServeHTTP(cw, r)
}

// filterQuery keeps only the query parameters the protocol's client sends on the
// (already allowlisted) route: none for openai; pageSize/pageToken on the genai
// model listing and alt=sse on streamGenerateContent; and the Anthropic set below.
func (g *gateway) filterQuery(method, escapedPath string, q url.Values) string {
	switch g.protocol {
	case GatewayProtocolOpenAI:
		return ""
	case GatewayProtocolGenAI:
		out := url.Values{}
		if method == http.MethodGet {
			if v := q.Get("pageSize"); v != "" && len(v) <= 4 && allDigits(v) {
				out.Set("pageSize", v)
			}
			if v := q.Get("pageToken"); v != "" && len(v) <= 512 && simpleToken(v) {
				out.Set("pageToken", v)
			}
		} else if q.Get("alt") == "sse" {
			out.Set("alt", "sse")
		}
		return out.Encode()
	}
	modelsRoute := false
	if rest, ok := strings.CutPrefix(escapedPath, g.prefix); ok {
		modelsRoute = strings.HasPrefix(rest, "/v1/models")
	}
	return filterGatewayQuery(modelsRoute, q)
}

func allDigits(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return v != ""
}

// filterGatewayQuery keeps only the query parameters Claude Code uses: beta=true on
// message routes and limit/after_id/before_id (simple tokens) on model listing.
func filterGatewayQuery(models bool, q url.Values) string {
	out := url.Values{}
	if models {
		for _, k := range []string{"limit", "after_id", "before_id"} {
			if v := q.Get(k); v != "" && len(v) <= 128 && simpleToken(v) {
				out.Set(k, v)
			}
		}
	} else if q.Get("beta") == "true" {
		out.Set("beta", "true")
	}
	return out.Encode()
}

func simpleToken(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' && i > 0 && i < len(v)-1) {
			return false
		}
	}
	return !strings.Contains(v, "..")
}

// noInformationalWriter drops 1xx informational responses (for example 103 Early
// Hints). ReverseProxy forwards those straight from the transport, bypassing
// ModifyResponse, so their upstream headers could carry the credential. The header
// map is cleared on every dropped 1xx so nothing leaks into the final response.
type noInformationalWriter struct {
	http.ResponseWriter
}

func (w *noInformationalWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		h := w.ResponseWriter.Header()
		for k := range h {
			delete(h, k)
		}
		return
	}
	if code == http.StatusSwitchingProtocols {
		return // upgrades are rejected earlier; never forward a 101
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *noInformationalWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *noInformationalWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
