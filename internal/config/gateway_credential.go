package config

import (
	"net/url"
	"strings"
)

// normalizeBaseURL reduces a base URL to a comparable canonical form: lowercase
// scheme and host, default port dropped, trailing slashes trimmed. It returns
// "" for anything that is not a plain http(s) origin+path (userinfo, query and
// fragment are rejected so they can never match). Matching is exact on the
// result: different hosts, ports or paths never match.
func normalizeBaseURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/")
}

// GatewayCredentialForUpstream returns the Zone 1 model credential the local
// egress broker may inject for the given upstream base URL.
//
// Only [[providers]] entries with kind = "anthropic" (case-insensitive) are
// considered; entries of any other kind (empty, openai, gemini, ...) never
// supply this key even when their base_url matches.
//
// A kind = "anthropic" entry whose normalized base_url equals the normalized
// upstream is authoritative for that origin: its resolved key (api_key, else
// the value of api_key_env) is returned, and when it resolved to nothing the
// result is empty so the caller fails closed. In particular the default
// anthropic_api_key is never sent to an origin the operator explicitly
// configured with its own provider entry. Only when no provider matches does
// the top-level anthropic_api_key apply. The second result names the
// matching provider ("" when none matched) for error messages; it never
// carries a credential value.
func (c Config) GatewayCredentialForUpstream(upstream string) (key, providerName string) {
	k, name, matched := c.ProviderCredentialForUpstream(upstream, "anthropic")
	if matched {
		return k, name
	}
	return strings.TrimSpace(c.AnthropicAPIKey), ""
}

// ProviderCredentialForUpstream returns the Zone 1 key of the [[providers]] entry
// whose kind equals kind (case-insensitive, surrounding space ignored) and whose
// normalized base_url equals the normalized upstream. It never consults a
// top-level key or any other kind.
//
// matched reports whether at least one entry of that kind names the upstream.
// A matched entry is authoritative: when its api_key (or the value of
// api_key_env) is empty the key is "" and matched is true, so the caller fails
// closed instead of trying another credential. providerName names the first
// matching entry for error messages; it never carries a credential value.
func (c Config) ProviderCredentialForUpstream(upstream, kind string) (key, providerName string, matched bool) {
	want := normalizeBaseURL(upstream)
	wantKind := strings.ToLower(strings.TrimSpace(kind))
	if want == "" || wantKind == "" {
		return "", "", false
	}
	for _, p := range c.Providers {
		if strings.ToLower(strings.TrimSpace(p.Kind)) != wantKind || normalizeBaseURL(p.BaseURL) != want {
			continue
		}
		if !matched {
			matched = true
			providerName = p.Name
		}
		if k := strings.TrimSpace(p.APIKey); k != "" {
			return k, p.Name, true
		}
	}
	return "", providerName, matched
}

// NormalizeProviderBaseURL exposes the canonical base URL form used for
// [[providers]] matching (for error messages); "" when raw is not a plain
// http(s) origin+path.
func NormalizeProviderBaseURL(raw string) string { return normalizeBaseURL(raw) }
