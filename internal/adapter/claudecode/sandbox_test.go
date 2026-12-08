package claudecode

import (
	"net/url"
	"testing"
)

func TestIsLocalUpstreamURLRejectsNonLoopbackHTTP(t *testing.T) {
	localCases := []string{
		"http://127.0.0.1:45678",
		"http://127.0.0.1:8080/v1",
		"http://localhost:8080",
		"http://sub.localhost:9000",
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
