package opencode

import (
	"net/url"
	"testing"
)

func TestRewriteOpencodeForBrokerRejectsSSRFBypassOnNonLoopbackHTTP(t *testing.T) {
	nonLocalCfg := []byte(`{"providers":{"openai":{"settings":{"baseURL":"http://169.254.169.254/v1"}}}}`)
	_, _, bcfg, err := rewriteOpencodeForBroker(nonLocalCfg, nil, nil)
	if err != nil {
		t.Fatalf("rewriteOpencodeForBroker: %v", err)
	}
	if bcfg.DefaultUpstream != nil {
		t.Fatalf("non-loopback HTTP URL unexpectedly set DefaultUpstream = %v (would bypass SSRF guard)", bcfg.DefaultUpstream)
	}
	if len(bcfg.VirtualRoutes) != 0 {
		t.Fatalf("non-loopback HTTP URL unexpectedly set VirtualRoutes = %v", bcfg.VirtualRoutes)
	}

	loopbackCfg := []byte(`{"providers":{"openai":{"settings":{"baseURL":"http://127.0.0.1:41234/v1"}}}}`)
	rwCfg, _, lbCfg, err := rewriteOpencodeForBroker(loopbackCfg, nil, nil)
	if err != nil {
		t.Fatalf("rewriteOpencodeForBroker loopback: %v", err)
	}
	if lbCfg.DefaultUpstream == nil || lbCfg.DefaultUpstream.Host != "127.0.0.1:41234" {
		t.Fatalf("loopback DefaultUpstream = %v, want 127.0.0.1:41234", lbCfg.DefaultUpstream)
	}
	if got := string(rwCfg); got == string(loopbackCfg) {
		t.Fatalf("expected loopback baseURL to be rewritten to broker virtual host, got %s", got)
	}

	u, _ := url.Parse("http://10.0.0.5:8080")
	if isLocalUpstreamURL(u) {
		t.Fatalf("isLocalUpstreamURL(http://10.0.0.5:8080) = true, want false")
	}
}
