package broker

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"
)

const (
	// DefaultVirtualHost is the non-loopback virtual hostname mapped to jail-local
	// 127.0.0.1 inside /etc/hosts. Using a non-loopback hostname prevents Go's
	// http.ProxyFromEnvironment (and other runtimes) from bypassing HTTP_PROXY.
	DefaultVirtualHost = "broker.tawl.internal"

	// DefaultBridgePort is the in-jail loopback port bound by the egress relay.
	DefaultBridgePort = 18080

	// InJailBrokerSocket is the bind-mount destination of the host egress broker UDS
	// inside the jailed mount namespace.
	InJailBrokerSocket = "/run/tawl/broker.sock"

	// InJailInboundDir is the bind-mount destination of the host inbound socket
	// directory inside the jailed mount namespace.
	InJailInboundDir = "/run/tawl/inbound"

	// DefaultInboundSocketName is the default Unix socket filename created inside
	// InJailInboundDir for the symmetric inbound UDS->TCP bridge.
	DefaultInboundSocketName = "serve.sock"
)

// ValidateVirtualHost enforces non-loopback virtual host addressing: it rejects
// empty strings, whitespace/control characters, host:port or URL syntax, raw IP
// literals (IPv4, IPv6, integer/hex/octal IP forms), and loopback hostnames
// ("localhost", "*.localhost", "127.*", "ip6-localhost", "ip6-loopback").
func ValidateVirtualHost(host string) error {
	if host == "" {
		return fmt.Errorf("virtual host must not be empty")
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7f || r > 0x7f || unicode.IsSpace(r) {
			return fmt.Errorf("virtual host %q contains forbidden whitespace or control character", host)
		}
		switch r {
		case ':', '/', '@', '?', '#', '[', ']', '\\':
			return fmt.Errorf("virtual host %q contains forbidden character %q", host, r)
		}
	}

	low := strings.ToLower(host)
	if strings.HasPrefix(low, ".") || strings.Contains(low, "..") {
		return fmt.Errorf("virtual host %q has invalid dot placement", host)
	}
	norm := strings.TrimSuffix(low, ".")
	if norm == "" || len(norm) > 253 {
		return fmt.Errorf("virtual host %q has invalid length", host)
	}

	if net.ParseIP(host) != nil || net.ParseIP(norm) != nil {
		return fmt.Errorf("virtual host %q must not be an IP literal", host)
	}
	if norm == "localhost" || strings.HasSuffix(norm, ".localhost") ||
		norm == "ip6-localhost" || norm == "ip6-loopback" ||
		strings.HasPrefix(norm, "127.") {
		return fmt.Errorf("virtual host %q must not be a loopback hostname", host)
	}

	labels := strings.Split(norm, ".")
	allNumeric := true
	for i, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("virtual host %q has invalid label %q", host, lbl)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("virtual host %q label %q must not start or end with '-'", host, lbl)
		}
		for j := 0; j < len(lbl); j++ {
			c := lbl[j]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("virtual host %q contains invalid hostname character %q", host, c)
			}
		}
		if !isNumericOrHexLabel(lbl) {
			allNumeric = false
		}
		if i == len(labels)-1 && isAllDigits(lbl) {
			return fmt.Errorf("virtual host %q must not have an all-numeric final label", host)
		}
	}
	if allNumeric {
		return fmt.Errorf("virtual host %q must not be a numeric IP literal", host)
	}
	return nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isNumericOrHexLabel(s string) bool {
	if isAllDigits(s) {
		return true
	}
	if strings.HasPrefix(s, "0x") && len(s) > 2 {
		for i := 2; i < len(s); i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}
	return false
}

// NormalizeHost canonicalizes a hostname to lowercase without any trailing dot.
func NormalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	return strings.TrimSuffix(h, ".")
}

// ProxyURL formats "http://<brokerHost>:<brokerPort>" after applying defaults
// (DefaultVirtualHost / DefaultBridgePort) and enforcing ValidateVirtualHost.
func ProxyURL(brokerHost string, brokerPort int) (string, error) {
	host := brokerHost
	if host == "" {
		host = DefaultVirtualHost
	}
	if err := ValidateVirtualHost(host); err != nil {
		return "", err
	}
	port := brokerPort
	if port == 0 {
		port = DefaultBridgePort
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("broker port %d out of range [1, 65535]", port)
	}
	return "http://" + net.JoinHostPort(NormalizeHost(host), strconv.Itoa(port)), nil
}

// ProxyEnv returns HTTP_PROXY, HTTPS_PROXY, http_proxy, https_proxy pointing to
// http://<brokerHost>:<brokerPort>, with NO_PROXY and no_proxy cleared to "".
// It fails closed if brokerHost is loopback, an IP literal, or malformed.
func ProxyEnv(brokerHost string, brokerPort int) (map[string]string, error) {
	u, err := ProxyURL(brokerHost, brokerPort)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"HTTP_PROXY":  u,
		"HTTPS_PROXY": u,
		"http_proxy":  u,
		"https_proxy": u,
		"NO_PROXY":    "",
		"no_proxy":    "",
	}, nil
}
