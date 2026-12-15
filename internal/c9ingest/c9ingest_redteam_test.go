package c9ingest

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Regression test (F4): Per-token rate limiting MUST charge immediately after authentication
// before parsing request bodies, serving /health, or handling keepalives, AND oversized batches
// MUST cap OversizedDropped increment at 1 per rejected batch instead of attacker-controlled len(events).
func TestRedTeam_C9Ingest_RateLimitBypassMalformedOversizedAndHealth(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	srv := NewServer(Config{
		RateLimitPerSec: 1,
		RateLimitBurst:  1,
		Now:             func() time.Time { return now },
	})
	tok, err := srv.Tokens().Issue("ws-1", "ses-1", "agt-1")
	if err != nil {
		t.Fatal(err)
	}

	hugeArray := `{"events":[` + strings.Repeat("0,", 25000) + `0]}`
	malEvent := `{"seq":0,"type":"hook.Bad","payload":{"a":{"b":{"c":"` + strings.Repeat("x", 1800) + `"}}}}`
	malBatch := `{"events":[` + strings.TrimSuffix(strings.Repeat(malEvent+",", 32), ",") + `]}`

	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"health_flood", http.MethodGet, "/v1/c9/health", ""},
		{"malformed_json_64k", http.MethodPost, "/v1/c9/sessions/ses-1/events", "{" + strings.Repeat(" ", 60000)},
		{"all_malformed_32_events", http.MethodPost, "/v1/c9/sessions/ses-1/events", malBatch},
		{"oversized_25k_item_array", http.MethodPost, "/v1/c9/sessions/ses-1/events", hugeArray},
		{"oversized_body_gt_64k", http.MethodPost, "/v1/c9/sessions/ses-1/events", strings.Repeat("a", DefaultMaxRequestBytes+100)},
		{"malformed_keepalive", http.MethodPost, "/v1/c9/keepalive", "{bad"},
	}

	var bypasses []string
	for _, tc := range cases {
		// Refill exactly 1 token so the first request hits the endpoint (verifying
		// bounded decoding/counters) and the remaining 49 hit HTTP 429.
		now = now.Add(2 * time.Second)
		beforeOversized := srv.Stats().OversizedDropped
		got429 := 0
		for i := 0; i < 50; i++ {
			rec := doJSONReq(srv.Handler(), tc.method, tc.path, tok, tc.body)
			if rec.Code == http.StatusTooManyRequests {
				got429++
			}
		}
		if got429 == 0 {
			bypasses = append(bypasses, fmt.Sprintf("%s: 50 requests fired with burst=1, rate=1/s -> 0 HTTP 429s", tc.name))
		}
		if tc.name == "oversized_25k_item_array" {
			if delta := srv.Stats().OversizedDropped - beforeOversized; delta != 1 {
				bypasses = append(bypasses, fmt.Sprintf("%s: OversizedDropped delta=%d, want 1", tc.name, delta))
			}
		}
	}

	if len(bypasses) > 0 {
		t.Fatalf("rate-limit/amplification regression (Stats=%+v):\n  %s", srv.Stats(), strings.Join(bypasses, "\n  "))
	}
}

// Regression test (F6): Distinct relay_session_id tracking MUST NOT FIFO-evict active relay
// high-water marks to enable replay, and MUST fail closed with 429 once the per-token cap is full.
func TestRedTeam_C9Ingest_AckSeqFIFOEvictionReplayBypass(t *testing.T) {
	spy := &spyRecorder{}
	srv := NewServer(Config{
		Recorder:        spy,
		RateLimitPerSec: 1000,
		RateLimitBurst:  1000,
	})
	tok, err := srv.Tokens().Issue("ws-1", "ses-1", "agt-1")
	if err != nil {
		t.Fatal(err)
	}

	rec := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok,
		`{"relay_session_id":"relay-main","events":[{"seq":1,"type":"hook.Original"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial ingest failed: %d %s", rec.Code, rec.Body.String())
	}

	// 16 other relay IDs (previously evicted relay-main) MUST NOT evict relay-main.
	for i := 0; i < 16; i++ {
		body := fmt.Sprintf(`{"relay_session_id":"emit-relay-%d","events":[{"seq":1,"type":"hook.Emit"}]}`, i)
		r := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok, body)
		if r.Code != http.StatusOK {
			t.Fatalf("emit %d failed: %d %s", i, r.Code, r.Body.String())
		}
	}

	// Exhausting all remaining slots up to maxRelaySessionsPerToken+5 MUST reject overflow with 429
	// and STILL NEVER evict relay-main.
	gotOverflow429 := false
	for i := 16; i < maxRelaySessionsPerToken+5; i++ {
		body := fmt.Sprintf(`{"relay_session_id":"emit-relay-%d","events":[{"seq":1,"type":"hook.Emit"}]}`, i)
		r := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok, body)
		if r.Code == http.StatusTooManyRequests {
			gotOverflow429 = true
		} else if r.Code != http.StatusOK {
			t.Fatalf("emit %d unexpected status=%d body=%s", i, r.Code, r.Body.String())
		}
	}
	if !gotOverflow429 {
		t.Fatalf("expected HTTP 429 once >%d distinct relay_session_id values were submitted", maxRelaySessionsPerToken)
	}

	replay := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok,
		`{"relay_session_id":"relay-main","events":[{"seq":1,"type":"hook.Original"}]}`)
	if replay.Code != http.StatusOK {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}

	origCount := 0
	for _, ev := range spy.Events() {
		if ev.Type == "hook.Original" {
			origCount++
		}
	}
	if origCount != 1 {
		t.Fatalf("dedupe bypass: (relay-main, seq=1) was recorded %d times (resp=%s)",
			origCount, strings.TrimSpace(replay.Body.String()))
	}
}

// Regression test (F8): In-flight token revocation TOCTOU MUST re-check revocation before
// committing events (and keepalives) and return 403 Forbidden with 0 events stored.
func TestRedTeam_C9Ingest_InFlightRevocationTOCTOU(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "s", "ingest.sock")
	spy := &spyRecorder{}
	srv := NewServer(Config{
		SocketPath: sock,
		Recorder:   spy,
	})
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	tok, err := srv.Tokens().Issue("ws-toctou", "ses-toctou", "agt-toctou")
	if err != nil {
		t.Fatal(err)
	}

	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	body := `{"relay_session_id":"r1","events":[{"seq":1,"type":"hook.AfterRevoke"}]}`
	reqHead := fmt.Sprintf("POST /v1/c9/sessions/ses-toctou/events HTTP/1.1\r\nHost: c9.local\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		tok, len(body), body[:1])
	if _, err := conn.Write([]byte(reqHead)); err != nil {
		t.Fatal(err)
	}

	time.Sleep(100 * time.Millisecond)

	if !srv.Tokens().Revoke(tok) {
		t.Fatal("Revoke returned false")
	}
	if srv.Tokens().ActiveCount() != 0 {
		t.Fatalf("expected 0 active tokens, got %d", srv.Tokens().ActiveCount())
	}

	if _, err := conn.Write([]byte(body[1:])); err != nil {
		t.Fatal(err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden || len(spy.Events()) != 0 {
		t.Fatalf("revocation TOCTOU: token accepted after Revoke()! status=%d recorded=%d body=%s",
			resp.StatusCode, len(spy.Events()), strings.TrimSpace(string(respBody)))
	}
}

// Regression test (F5): StartUnixSocket MUST reject symlinked parent directories colliding
// with ControlPlaneSocketPath BEFORE unlinking or replacing the live control-plane socket.
func TestRedTeam_C9Ingest_StartUnixSocketSymlinkParentDestroysControlPlaneSocket(t *testing.T) {
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cpSock := filepath.Join(runDir, "daemon.sock")
	cpLn, err := net.Listen("unix", cpSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cpLn.Close() })

	symDir := filepath.Join(dir, "alias")
	if err := os.Symlink(runDir, symDir); err != nil {
		t.Fatal(err)
	}
	aliasSock := filepath.Join(symDir, "daemon.sock")

	srv := NewServer(Config{
		SocketPath:             aliasSock,
		ControlPlaneSocketPath: cpSock,
	})
	if err := srv.StartUnixSocket(); err == nil {
		_ = srv.Close()
		t.Fatalf("StartUnixSocket(%q) failed to detect symlink-parent collision with ControlPlaneSocketPath %q",
			aliasSock, cpSock)
	}
	// Verify control-plane socket is still intact and dialable.
	c, derr := net.DialTimeout("unix", cpSock, time.Second)
	if derr != nil {
		t.Fatalf("control-plane socket damaged after rejected StartUnixSocket: %v", derr)
	}
	_ = c.Close()
}

// Regression test (F15): Duplicate or case-variant session_id/agent_id JSON keys MUST
// be rejected with 403 Forbidden rather than letting a later empty variant mask the spoof.
func TestRedTeam_C9Ingest_DuplicateJSONKeysBypass403SpoofRejection(t *testing.T) {
	spy := &spyRecorder{}
	srv := NewServer(Config{Recorder: spy})
	tok, err := srv.Tokens().Issue("ws-a", "ses-a", "agt-a")
	if err != nil {
		t.Fatal(err)
	}

	body := `{"events":[{"seq":1,"type":"hook.Sneaky","session_id":"ses-victim","Session_ID":"","agent_id":"agt-victim","AGENT_ID":""}]}`
	rec := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-a/events", tok, body)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("duplicate/case-variant session_id/agent_id returned HTTP %d (want 403; ForbiddenRejected=%d, body=%s)",
			rec.Code, srv.Stats().ForbiddenRejected, strings.TrimSpace(rec.Body.String()))
	}
	if len(spy.Events()) != 0 {
		t.Fatalf("expected 0 recorded events, got %d", len(spy.Events()))
	}
}

// Regression test (F16): Concurrent SocketPath() reads with StartUnixSocket() MUST be race-free.
func TestRedTeam_C9Ingest_SocketPathDataRace(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s", "ingest.sock")
	srv := NewServer(Config{SocketPath: sock})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			_ = srv.SocketPath()
		}
	}()
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	<-done
	_ = srv.Close()
}

// Regression test (F14): Token TTL expiry MUST be enforced automatically on ingest requests
// (returning 403 Forbidden) and swept cleanly by RevokeExpired.
func TestRedTeam_C9Ingest_TokenTTLExpiryAndRevokeExpired(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	reg := NewTokenRegistry(WithRegistryClock(func() time.Time { return now }), WithTokenTTL(10*time.Minute))
	spy := &spyRecorder{}
	srv := NewServer(Config{
		Tokens:   reg,
		Recorder: spy,
		Now:      func() time.Time { return now },
	})

	tok, err := reg.Issue("ws-ttl", "ses-ttl", "agt-ttl")
	if err != nil {
		t.Fatal(err)
	}
	b, ok := reg.Validate(tok)
	if !ok || b.ExpiresAt.IsZero() {
		t.Fatalf("expected active binding with ExpiresAt set, got ok=%v binding=%+v", ok, b)
	}

	// Valid before TTL expires.
	rec1 := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-ttl/events", tok,
		`{"relay_session_id":"r1","events":[{"seq":1,"type":"hook.BeforeExpiry"}]}`)
	if rec1.Code != http.StatusOK {
		t.Fatalf("before expiry: status=%d body=%s", rec1.Code, rec1.Body.String())
	}

	// Advance clock past TTL -> MUST reject with 403 Forbidden and NOT record event!
	now = now.Add(11 * time.Minute)
	rec2 := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-ttl/events", tok,
		`{"relay_session_id":"r1","events":[{"seq":2,"type":"hook.AfterExpiry"}]}`)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("after TTL expiry: got HTTP %d, want 403 (body=%s)", rec2.Code, rec2.Body.String())
	}
	if len(spy.Events()) != 1 {
		t.Fatalf("expected only 1 recorded event before expiry, got %d", len(spy.Events()))
	}

	// RevokeExpired purges expired entries cleanly.
	if purged := reg.RevokeExpired(); purged != 1 {
		t.Fatalf("RevokeExpired()=%d, want 1", purged)
	}
	if reg.ActiveCount() != 0 {
		t.Fatalf("ActiveCount()=%d after RevokeExpired, want 0", reg.ActiveCount())
	}
}
