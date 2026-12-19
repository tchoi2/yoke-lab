package agy

import (
	"crypto/subtle"
	"crypto/x509"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	pathpkg "path"
	"strings"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
)

const (
	// SpecProviderBaseURLEnv carries the spec's execution.provider_base_url through
	// Policy.Env to the local jail launcher (Zone 1). It never reaches the jail.
	SpecProviderBaseURLEnv = "YOKE_PROVIDER_BASE_URL"

	// defaultJailWireProtocol matches remote Mode B: a configured gateway speaks
	// the OpenAI wire protocol unless the spec or operator says otherwise.
	defaultJailWireProtocol = "openai"
)

// agyVendorHosts are the default model API hosts of both agy wire protocols.
// They are never reachable through CONNECT while the gateway route is active,
// so model traffic can only take the credential-injecting route.
var agyVendorHosts = []string{"api.openai.com", "generativelanguage.googleapis.com"}

// jailGateway is the Zone 1 resolution of the jailed agy model gateway.
type jailGateway struct {
	brokerConfig *broker.GatewayConfig // nil: no gateway configured
	jailURL      string                // AGY_LLM_GATEWAY_URL inside the jail
	wireProtocol string                // AGY_LLM_GATEWAY_WIRE_PROTOCOL inside the jail
	realCred     string                // Zone 1 key, "" when none (never enters the jail)
}

// providerKindForWireProtocol maps an agy wire protocol to the [[providers]]
// kind whose entry supplies the Zone 1 key.
func providerKindForWireProtocol(wp string) (kind string, proto broker.GatewayProtocol) {
	if wp == "genai" {
		return "gemini", broker.GatewayProtocolGenAI
	}
	return "openai", broker.GatewayProtocolOpenAI
}

// resolveJailGateway resolves the model upstream, wire protocol and Zone 1 key
// for a jailed agy launch. Precedence for the upstream: the spec's
// execution.provider_base_url (SpecProviderBaseURLEnv), then Policy.Env
// AGY_LLM_GATEWAY_URL, then the daemon AGY_LLM_GATEWAY_URL.
//
// It fails closed when:
//   - a matching [[providers]] entry resolves to no key (no fallback to any
//     other credential);
//   - no key is configured for a non-loopback upstream;
//   - the operator still supplies a real AGY_LLM_GATEWAY_API_KEY (daemon env or
//     Policy.Env) and no [[providers]] key backs it: that key is never forwarded
//     into the jail, so the turn would otherwise run unauthenticated.
func (a *Adapter) resolveJailGateway(policyEnv map[string]string, caPath string) (jailGateway, error) {
	suppliedRealKey := false
	for _, v := range []string{policyEnv["AGY_LLM_GATEWAY_API_KEY"], os.Getenv("AGY_LLM_GATEWAY_API_KEY")} {
		if v = strings.TrimSpace(v); v != "" && v != adapter.RemotePlaceholderAPIKey {
			suppliedRealKey = true
		}
	}

	upstreamRaw := strings.TrimSpace(policyEnv[SpecProviderBaseURLEnv])
	if upstreamRaw == "" {
		upstreamRaw = strings.TrimSpace(policyEnv["AGY_LLM_GATEWAY_URL"])
	}
	if upstreamRaw == "" {
		upstreamRaw = strings.TrimSpace(os.Getenv("AGY_LLM_GATEWAY_URL"))
	}
	if upstreamRaw == "" {
		if suppliedRealKey {
			return jailGateway{}, fmt.Errorf("agy jail refused: AGY_LLM_GATEWAY_API_KEY is set but a real key is never forwarded into the jail; " +
				"set execution.provider_base_url (or AGY_LLM_GATEWAY_URL) to the model gateway and add a [[providers]] entry " +
				"with kind = \"openai\" (or \"gemini\" for the genai wire protocol), a matching base_url, and api_key or api_key_env")
		}
		return jailGateway{}, nil
	}

	wp, err := resolveJailWireProtocol(policyEnv)
	if err != nil {
		return jailGateway{}, err
	}
	kind, proto := providerKindForWireProtocol(wp)

	upstream, err := parseGatewayUpstream(upstreamRaw)
	if err != nil {
		return jailGateway{}, err
	}
	loopback := isLoopbackIPURL(upstream)
	baseForMsg := strings.TrimSuffix(upstream.Scheme+"://"+upstream.Host+upstream.EscapedPath(), "/")

	realCred, provName, matched := a.gatewayCredential(upstream.String(), kind)
	realCred = strings.TrimSpace(realCred)
	switch {
	case realCred == "" && matched:
		return jailGateway{}, fmt.Errorf("agy jail refused: [[providers]] entry %q (kind = %q, base_url = %q) matches the model upstream but resolved no key; "+
			"set its api_key, or export the variable named by its api_key_env in the daemon environment (no other credential is ever used for this upstream)",
			provName, kind, baseForMsg)
	case realCred == "" && (!loopback || suppliedRealKey):
		hint := ""
		if suppliedRealKey {
			hint = " AGY_LLM_GATEWAY_API_KEY is no longer forwarded into the jail; move that key into the [[providers]] entry."
		}
		return jailGateway{}, fmt.Errorf("agy jail refused: no Zone 1 credential configured for broker gateway injection: "+
			"add a [[providers]] entry with kind = %q, base_url = %q, and api_key or api_key_env "+
			"(top-level openai_api_key / gemini_api_key are never sent to a gateway upstream).%s", kind, baseForMsg, hint)
	case realCred != "" && realCred == adapter.RemotePlaceholderAPIKey:
		return jailGateway{}, fmt.Errorf("agy jail refused: Zone 1 credential must not equal the in-jail placeholder")
	}

	// Never send the real key to a loopback upstream (another local user could bind
	// the port) unless explicitly opted in; it then receives only the placeholder.
	brokerCred := realCred
	insecureOK := loopback && a.cfg.GatewayAllowInsecureCredential
	if loopback && !insecureOK {
		brokerCred = ""
	}

	rootCAs := a.cfg.GatewayRootCAs
	if rootCAs == nil && caPath != "" {
		// The broker, not agy, now terminates TLS to the gateway: trust the
		// operator's gateway CA in addition to the system roots.
		pem, rerr := os.ReadFile(caPath)
		if rerr != nil {
			return jailGateway{}, fmt.Errorf("agy jail refused: read gateway CA %q: %w", caPath, rerr)
		}
		pool, perr := x509.SystemCertPool()
		if perr != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return jailGateway{}, fmt.Errorf("agy jail refused: gateway CA %q holds no PEM certificate", caPath)
		}
		rootCAs = pool
	}

	prefix := strings.TrimSuffix(upstream.EscapedPath(), "/")
	return jailGateway{
		brokerConfig: &broker.GatewayConfig{
			Upstream:                 &url.URL{Scheme: upstream.Scheme, Host: upstream.Host},
			Placeholder:              adapter.RemotePlaceholderAPIKey,
			Credential:               brokerCred,
			AllowLoopbackUpstream:    loopback,
			AllowInsecureCredential:  insecureOK,
			PathPrefix:               prefix,
			Protocol:                 proto,
			AcceptLoopbackBridgeHost: true,
			ProtectedHosts:           agyVendorHosts,
			RootCAs:                  rootCAs,
		},
		// agy ignores a plain-http gateway URL on a non-loopback hostname, so it is
		// pointed at the jail's loopback bridge listener, which forwards only to the
		// broker socket (the broker accepts that Host as its own name).
		jailURL:      fmt.Sprintf("http://127.0.0.1:%d%s", broker.DefaultBridgePort, prefix),
		wireProtocol: wp,
		realCred:     realCred,
	}, nil
}

// resolveJailWireProtocol picks the wire protocol from Policy.Env (the spec's
// execution.agy.gateway_wire_protocol), then the daemon env, then the default.
func resolveJailWireProtocol(policyEnv map[string]string) (string, error) {
	raw := strings.TrimSpace(policyEnv["AGY_LLM_GATEWAY_WIRE_PROTOCOL"])
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("AGY_LLM_GATEWAY_WIRE_PROTOCOL"))
	}
	if raw == "" {
		return defaultJailWireProtocol, nil
	}
	wp := strings.ToLower(raw)
	if wp != "openai" && wp != "genai" {
		return "", fmt.Errorf("agy jail refused: AGY_LLM_GATEWAY_WIRE_PROTOCOL %q must be \"openai\" or \"genai\"", raw)
	}
	return wp, nil
}

// gatewayCredential returns the Zone 1 key for the upstream from [[providers]].
// Without a configured resolver there is no credential: the daemon's
// AGY_LLM_GATEWAY_API_KEY is never used as one.
func (a *Adapter) gatewayCredential(upstream, kind string) (key, providerName string, matched bool) {
	if a.cfg.GatewayCredential == nil {
		return "", "", false
	}
	return a.cfg.GatewayCredential(upstream, kind)
}

// parseGatewayUpstream validates the model upstream the broker gateway will talk to.
func parseGatewayUpstream(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("agy jail refused: invalid model gateway base URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("agy jail refused: model gateway base URL must be http(s)")
	}
	if u.User != nil {
		return nil, fmt.Errorf("agy jail refused: model gateway base URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("agy jail refused: model gateway base URL must not contain a query or fragment")
	}
	if p := strings.TrimSuffix(u.EscapedPath(), "/"); p != "" {
		if strings.ContainsAny(p, "%\\;") || pathpkg.Clean(p) != p || p[0] != '/' {
			return nil, fmt.Errorf("agy jail refused: model gateway base URL path must be a clean absolute path")
		}
	}
	if u.Scheme == "http" && !isLoopbackIPURL(u) {
		return nil, fmt.Errorf("agy jail refused: non-loopback model gateway must use https")
	}
	return u, nil
}

// isLoopbackIPURL reports a loopback IP-literal host. Names (including
// "localhost") are resolved by the system resolver and not trusted as loopback.
func isLoopbackIPURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(u.Hostname()))
	return err == nil && addr.Unmap().IsLoopback()
}

// verifyZeroSecretJailEnv fails closed if the jail env could carry a real model
// credential: AGY_LLM_GATEWAY_API_KEY, when set, must be exactly the
// placeholder, and no env value may contain any daemon secret or the gateway
// credential (no exemptions). It never includes any value in the error.
func verifyZeroSecretJailEnv(env map[string]string, secrets []string) error {
	if v, ok := env["AGY_LLM_GATEWAY_API_KEY"]; ok && subtle.ConstantTimeCompare([]byte(v), []byte(adapter.RemotePlaceholderAPIKey)) != 1 {
		return fmt.Errorf("agy jail refused: AGY_LLM_GATEWAY_API_KEY in jail env is not the placeholder")
	}
	return agentproc.VerifyZeroSecretEnv("agy", env, secrets, nil)
}

// logGatewayDenial surfaces gateway denials to the daemon log. It never prints
// credential values (broker audit entries do not contain them).
func logGatewayDenial(e broker.AuditEntry) {
	if e.Route != "gateway" || e.Allowed {
		return
	}
	fmt.Fprintf(os.Stderr, "yoke: agy broker gateway audit: denied %s %s: %s\n", e.Method, e.Target, e.Reason)
}
