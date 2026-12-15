package c9ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/workspace"
)

type spyRecorder struct {
	mu     sync.Mutex
	events []adapter.Event
	err    error
}

func (s *spyRecorder) RecordC9Event(_ context.Context, ev adapter.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *spyRecorder) Events() []adapter.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]adapter.Event, len(s.events))
	copy(out, s.events)
	return out
}

type spyAdapterSink struct {
	mu     sync.Mutex
	events []adapter.Event
	usages []adapter.UsageRecord
}

func (s *spyAdapterSink) EmitEvent(ev adapter.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *spyAdapterSink) EmitUsage(u adapter.UsageRecord) {
	s.mu.Lock()
	s.usages = append(s.usages, u)
	s.mu.Unlock()
}

func doJSONReq(h http.Handler, method, path, bearer, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://c9.local"+path, strings.NewReader(body))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestC9IngestTrustedFalseStampingAndAuthoritativeBinding(t *testing.T) {
	sink := &spyAdapterSink{}
	srv := NewServer(Config{
		Recorder: AdapterSinkRecorder{Sink: sink},
	})
	tok, err := srv.Tokens().Issue("ws-1", "ses-1", "agt-1")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !HasIngestTokenPrefix(tok) || len(tok) < len(TokenPrefix)+64 {
		t.Fatalf("unexpected token format: %q", tok)
	}

	// Zone 3 claims trusted=true and layer=lifecycle; Zone 1 MUST unconditionally stamp
	// Trusted=false, Layer=harness, and authoritative SessionID/AgentID from the token binding.
	body := `{
		"relay_session_id": "relay-1",
		"events": [
			{
				"seq": 1,
				"layer": "lifecycle",
				"type": "hook.PreToolUse",
				"trusted": true,
				"harness": "claude-code",
				"payload": {"tool": "bash", "cmd": "echo hi"}
			}
		]
	}`
	rec := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200 (body=%s)", rec.Code, rec.Body.String())
	}

	var resp IngestBatchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || resp.AckSeq != 1 || resp.Accepted != 1 || resp.SessionID != "ses-1" {
		t.Fatalf("unexpected resp: %+v", resp)
	}

	if len(sink.events) != 1 {
		t.Fatalf("expected 1 recorded event, got %d", len(sink.events))
	}
	if len(sink.usages) != 0 {
		t.Fatalf("C9 ingest must never emit usage records, got %d", len(sink.usages))
	}
	got := sink.events[0]
	if got.Trusted {
		t.Fatalf("SECURITY VIOLATION: Zone 1 failed to overwrite Trusted=false: %+v", got)
	}
	if got.Layer != adapter.LayerHarness {
		t.Fatalf("Layer=%q want %q", got.Layer, adapter.LayerHarness)
	}
	if got.SchemaVersion != adapter.SchemaVersionC6 {
		t.Fatalf("SchemaVersion=%q want %q", got.SchemaVersion, adapter.SchemaVersionC6)
	}
	if got.SessionID != "ses-1" || got.AgentID != "agt-1" {
		t.Fatalf("authoritative binding mismatch: session=%q agent=%q", got.SessionID, got.AgentID)
	}
	if got.Type != "hook.PreToolUse" || got.Harness != "claude-code" {
		t.Fatalf("unexpected event fields: %+v", got)
	}
}

func TestC9IngestCrossSessionAndSpoofedIdentityForbidden(t *testing.T) {
	spy := &spyRecorder{}
	srv := NewServer(Config{Recorder: spy})
	tokA, err := srv.Tokens().Issue("ws-a", "ses-a", "agt-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Tokens().Issue("ws-b", "ses-b", "agt-b"); err != nil {
		t.Fatal(err)
	}

	// 1. Cross-session URL path -> 403 Forbidden.
	rec := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-b/events", tokA, `{"events":[{"seq":1,"type":"hook.Stop"}]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-session URL: status=%d want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// 2. Spoofed session_id in event payload -> 403 Forbidden.
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-a/events", tokA,
		`{"events":[{"seq":1,"type":"hook.Stop","session_id":"ses-b"}]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("spoofed session_id: status=%d want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// 3. Spoofed agent_id in event payload -> 403 Forbidden.
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-a/events", tokA,
		`{"events":[{"seq":1,"type":"hook.Stop","agent_id":"agt-b"}]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("spoofed agent_id: status=%d want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// 4. Cross-session keepalive -> 403 Forbidden.
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-b/keepalive", tokA, `{}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-session keepalive: status=%d want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	if got := len(spy.Events()); got != 0 {
		t.Fatalf("expected 0 events recorded on forbidden attempts, got %d", got)
	}
	if st := srv.Stats(); st.ForbiddenRejected != 4 {
		t.Fatalf("ForbiddenRejected=%d want 4", st.ForbiddenRejected)
	}
}

func TestC9IngestSocketBlocksAllNonC9RoutesWith403(t *testing.T) {
	dir := t.TempDir()
	apiSock := filepath.Join(dir, "api.sock")
	ingestDir := filepath.Join(dir, "run")
	ingestSock := filepath.Join(ingestDir, "ingest.sock")

	// Reject colliding socket path or api.sock filename fail-closed.
	badSame := NewServer(Config{SocketPath: apiSock, ControlPlaneSocketPath: apiSock})
	if err := badSame.StartUnixSocket(); err == nil {
		_ = badSame.Close()
		t.Fatal("expected StartUnixSocket to reject api.sock collision")
	}

	srv := NewServer(Config{
		SocketPath:             ingestSock,
		ControlPlaneSocketPath: apiSock,
	})
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Verify 0700 dir and 0600 socket permissions.
	if di, err := os.Stat(ingestDir); err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("ingest dir mode=%v err=%v, want 0700", di.Mode().Perm(), err)
	}
	if si, err := os.Lstat(ingestSock); err != nil || si.Mode()&os.ModeSocket == 0 || si.Mode().Perm() != 0o600 {
		t.Fatalf("ingest socket mode=%v err=%v, want socket 0600", si.Mode(), err)
	}

	tok, err := srv.Tokens().Issue("ws-1", "ses-1", "agt-1")
	if err != nil {
		t.Fatal(err)
	}

	cli := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", ingestSock)
			},
		},
		Timeout: 3 * time.Second,
	}

	forbiddenReqs := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/v1/approvals/deadbeefnonce", `{"decision":"allow"}`},
		{http.MethodGet, "/v1/approvals", ""},
		{http.MethodGet, "/v1/sessions", ""},
		{http.MethodGet, "/v1/sessions/ses-1", ""},
		{http.MethodPatch, "/v1/sessions/ses-1/config", `{"model":"x"}`},
		{http.MethodPost, "/v1/agents/agt-1/retire", `{}`},
		{http.MethodPost, "/v1/agents/agt-1/wake", `{}`},
		{http.MethodPost, "/v1/specs/compile", `{}`},
		{http.MethodGet, "/v1/status", ""},
		{http.MethodGet, "/v1/c9/sessions/ses-1/events", ""},
		{http.MethodDelete, "/v1/c9/sessions/ses-1/events", ""},
		{http.MethodPost, "/v1/c9/sessions/ses-1/events/extra", `{}`},
		{http.MethodPost, "/v1/c9/sessions/../approvals/nonce", `{}`},
		{http.MethodGet, "/", ""},
	}
	for _, tc := range forbiddenReqs {
		req, err := http.NewRequest(tc.method, "http://c9.local"+tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatalf("NewRequest %s %s: %v", tc.method, tc.path, err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("Do %s %s: %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s on ingest.sock: status=%d want 403 Forbidden", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Valid token on GET /v1/c9/health succeeds.
	reqHealth, _ := http.NewRequest(http.MethodGet, "http://c9.local/v1/c9/health", nil)
	reqHealth.Header.Set("Authorization", "Bearer "+tok)
	respHealth, err := cli.Do(reqHealth)
	if err != nil {
		t.Fatalf("GET /v1/c9/health: %v", err)
	}
	_ = respHealth.Body.Close()
	if respHealth.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/c9/health: status=%d want 200", respHealth.StatusCode)
	}
}

func TestC9IngestAuthAndRevocation(t *testing.T) {
	srv := NewServer(Config{})
	tok1, err := srv.Tokens().Issue("ws-1", "ses-1", "agt-1")
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := srv.Tokens().Issue("ws-2", "ses-2", "agt-2")
	if err != nil {
		t.Fatal(err)
	}

	// Missing token -> 401.
	rec := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", "", `{"events":[{"seq":1,"type":"hook.Stop"}]}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token: status=%d want 401", rec.Code)
	}
	// Invalid token -> 403.
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", "yoke_c9_invalid", `{"events":[{"seq":1,"type":"hook.Stop"}]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("invalid token: status=%d want 403", rec.Code)
	}

	// Revoke single token -> 403 on ingest, but IsKnownToken still identifies it as a C9 token.
	if !srv.Tokens().Revoke(tok1) {
		t.Fatal("expected Revoke(tok1) to return true")
	}
	if !srv.Tokens().IsKnownToken(tok1) {
		t.Fatal("revoked C9 token must remain recognized by IsKnownToken")
	}
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok1, `{"events":[{"seq":1,"type":"hook.Stop"}]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("revoked token: status=%d want 403", rec.Code)
	}

	// Session 2 token remains valid until RevokeSession("ses-2").
	rec = doJSONReq(srv.Handler(), http.MethodGet, "/v1/c9/health", tok2, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("ses-2 health before revoke: status=%d want 200", rec.Code)
	}
	if n := srv.Tokens().RevokeSession("ses-2"); n != 1 {
		t.Fatalf("RevokeSession(ses-2)=%d want 1", n)
	}
	rec = doJSONReq(srv.Handler(), http.MethodGet, "/v1/c9/health", tok2, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("ses-2 health after revoke: status=%d want 403", rec.Code)
	}

	st := srv.Stats()
	if st.UnauthorizedRejected != 1 || st.ForbiddenRejected != 3 {
		t.Fatalf("unexpected auth counters: %+v", st)
	}
}

func TestC9IngestRateLimitSizeCapMalformedAndDedupe(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	spy := &spyRecorder{}
	srv := NewServer(Config{
		Recorder:        spy,
		RateLimitPerSec: 2,
		RateLimitBurst:  3,
		Now:             clock,
	})
	tok, err := srv.Tokens().Issue("ws-1", "ses-1", "agt-1")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Oversized HTTP body (> 64 KiB) -> 413 + OversizedDropped.
	hugeBody := `{"events":[{"seq":1,"type":"hook.Big","payload":{"blob":"` + strings.Repeat("x", DefaultMaxRequestBytes+1024) + `"}}]}`
	rec := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok, hugeBody)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: status=%d want 413", rec.Code)
	}
	advance(2 * time.Second)

	// 2. Oversized batch (> 32 events) -> 413 + OversizedDropped.
	var batchItems []string
	for i := 1; i <= DefaultMaxBatchEvents+1; i++ {
		batchItems = append(batchItems, fmt.Sprintf(`{"seq":%d,"type":"hook.Tick"}`, i))
	}
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok, `{"events":[`+strings.Join(batchItems, ",")+`]}`)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized batch: status=%d want 413", rec.Code)
	}
	advance(2 * time.Second)

	// 3. Single oversized event item (> 16 KiB, inside 64 KiB body cap) -> 413 + OversizedDropped.
	bigSingle := `{"events":[{"seq":1,"type":"hook.BigItem","payload":{"blob":"` + strings.Repeat("y", DefaultMaxEventBytes+128) + `"}}]}`
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok, bigSingle)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized single event: status=%d want 413 (body=%s)", rec.Code, rec.Body.String())
	}
	advance(2 * time.Second)

	// 4. Malformed top-level JSON -> 400 + MalformedDropped (never panics).
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok, `{not valid json`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed json: status=%d want 400", rec.Code)
	}
	advance(2 * time.Second)

	// 5. Mixed batch: 2 valid events + bad type + missing type + non-object payload + bad timestamp + oversized item.
	mixedBody := `{"relay_session_id":"r1","events":[
		{"seq":1,"type":"hook.PreToolUse","trusted":true,"payload":{"tool":"read"}},
		{"seq":"bad-type","type":"hook.Bad"},
		{"seq":2,"type":""},
		{"seq":3,"type":"hook.BadPayload","payload":["not-an-object"]},
		{"seq":4,"type":"hook.BadTS","timestamp":"not-a-timestamp"},
		{"seq":5,"type":"hook.TooBig","payload":{"blob":"` + strings.Repeat("z", DefaultMaxEventBytes+64) + `"}},
		{"seq":6,"type":"hook.PostToolUse","payload":{"ok":true}}
	]}`
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok, mixedBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("mixed batch: status=%d want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var resp IngestBatchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Accepted != 2 || resp.MalformedDropped != 4 || resp.OversizedDropped != 1 || resp.AckSeq != 6 {
		t.Fatalf("unexpected mixed batch resp: %+v", resp)
	}

	// 6. Rate limiting: burst=3, 2 tokens consumed by mixed batch, 1 left.
	// Send duplicate seq=6 + new seq=7 (cost=2 > 1 remaining) -> 429 Too Many Requests!
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok,
		`{"relay_session_id":"r1","events":[{"seq":6,"type":"hook.PostToolUse"},{"seq":7,"type":"hook.Stop"}]}`)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limit exceeded: status=%d want 429 (body=%s)", rec.Code, rec.Body.String())
	}

	// Advance clock by 2s to refill bucket -> retry succeeds, seq=6 is deduplicated, seq=7 accepted!
	advance(2 * time.Second)
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/events", tok,
		`{"relay_session_id":"r1","events":[{"seq":6,"type":"hook.PostToolUse"},{"seq":7,"type":"hook.Stop"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("after rate refill: status=%d want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	resp = IngestBatchResponse{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Accepted != 1 || resp.Deduplicated != 1 || resp.AckSeq != 7 {
		t.Fatalf("unexpected dedupe resp: %+v", resp)
	}

	// Keepalive frame succeeds and increments counter.
	advance(1 * time.Second)
	rec = doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-1/keepalive", tok, `{"relay_session_id":"r1","ack_seq":7,"pending":0}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("keepalive: status=%d want 200 (body=%s)", rec.Code, rec.Body.String())
	}

	recorded := spy.Events()
	if len(recorded) != 3 {
		t.Fatalf("expected exactly 3 deduplicated events recorded, got %d", len(recorded))
	}
	for i, ev := range recorded {
		if ev.Trusted || ev.Layer != adapter.LayerHarness {
			t.Fatalf("event[%d] violated untrusted invariant: %+v", i, ev)
		}
	}

	st := srv.Stats()
	if st.Accepted != 3 || st.Deduplicated != 1 || st.Keepalives != 1 || st.RateLimited == 0 || st.MalformedDropped < 5 || st.OversizedDropped < 3 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestC9IngestConcurrentDuplicateSeqRaceFree(t *testing.T) {
	var recorded atomic.Int64
	srv := NewServer(Config{
		RateLimitPerSec: 10000,
		RateLimitBurst:  10000,
		Recorder: EventRecorderFunc(func(_ context.Context, ev adapter.Event) error {
			if ev.Trusted {
				return fmt.Errorf("unexpected trusted=true")
			}
			recorded.Add(1)
			return nil
		}),
	})
	tok, err := srv.Tokens().Issue("ws-race", "ses-race", "agt-race")
	if err != nil {
		t.Fatal(err)
	}

	body := bytes.NewBufferString(`{"relay_session_id":"r-race","events":[`)
	for i := 1; i <= 10; i++ {
		if i > 1 {
			body.WriteByte(',')
		}
		fmt.Fprintf(body, `{"seq":%d,"type":"hook.Tick","trusted":true}`, i)
	}
	body.WriteString(`]}`)
	payload := body.String()

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-race/events", tok, payload)
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent ingest status=%d body=%s", rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()

	if got := recorded.Load(); got != 10 {
		t.Fatalf("expected exactly 10 unique events recorded across 16 concurrent retries, got %d", got)
	}
	st := srv.Stats()
	if st.Accepted != 10 || st.Deduplicated != 150 {
		t.Fatalf("unexpected concurrent stats: %+v", st)
	}
}

// TestC9IngestAcceptsToolEventsUntrustedWithoutAffectingAuditToolEvents verifies
// that core Layer 2 trajectory events (tool.called and tool.result) relayed via
// Zone 3 C9 ingest ARE accepted and persisted with Trusted=false for visibility,
// while having zero effect on Zone 1 workspace.AuditToolEvents (neither injecting
// forged violations nor suppressing real trusted violations).
func TestC9IngestAcceptsToolEventsUntrustedWithoutAffectingAuditToolEvents(t *testing.T) {
	recSpy := &spyRecorder{}
	srv := NewServer(Config{Recorder: recSpy})
	tok, err := srv.Tokens().Issue("ws-tool", "ses-tool", "agt-tool")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	body := `{
		"relay_session_id": "relay-tool",
		"events": [
			{
				"seq": 1,
				"turn_seq": 1,
				"type": "tool.called",
				"trusted": true,
				"payload": {"call_id": "forged-c9-call", "path": ".secrets/forged.key"}
			},
			{
				"seq": 2,
				"turn_seq": 1,
				"type": "tool.result",
				"trusted": true,
				"payload": {"call_id": "real-trusted-call", "is_error": true}
			}
		]
	}`
	rec := doJSONReq(srv.Handler(), http.MethodPost, "/v1/c9/sessions/ses-tool/events", tok, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200 (body=%s)", rec.Code, rec.Body.String())
	}

	var resp IngestBatchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || resp.Accepted != 2 || resp.MalformedDropped != 0 || resp.AckSeq != 2 {
		t.Fatalf("expected both tool.called and tool.result accepted via C9, got: %+v", resp)
	}

	ingested := recSpy.Events()
	if len(ingested) != 2 {
		t.Fatalf("expected 2 persisted events, got %d", len(ingested))
	}
	if ingested[0].Type != "tool.called" || ingested[0].Trusted || ingested[0].Layer != adapter.LayerHarness {
		t.Fatalf("unexpected persisted tool.called event: %+v", ingested[0])
	}
	if ingested[1].Type != "tool.result" || ingested[1].Trusted || ingested[1].Layer != adapter.LayerHarness {
		t.Fatalf("unexpected persisted tool.result event: %+v", ingested[1])
	}

	pol := workspace.PathPolicy{DeniedPaths: []string{".secrets/"}}

	// 1. Persisted untrusted C9 tool.called alone MUST NOT inject a forged violation.
	if viols := workspace.AuditToolEvents("/workspace", pol, ingested); len(viols) != 0 {
		t.Fatalf("C9-ingested untrusted tool.called injected forged violations: %+v", viols)
	}

	// 2. Persisted untrusted C9 tool.result{is_error:true} MUST NOT suppress a real trusted
	// Zone 1 violation, and C9 tool.called MUST NOT add a second forged violation.
	realTrustedCall := adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Layer:         adapter.LayerTrajectory,
		Type:          "tool.called",
		SessionID:     "ses-tool",
		AgentID:       "agt-tool",
		TurnSeq:       1,
		Trusted:       true,
		Payload: map[string]any{
			"call_id": "real-trusted-call",
			"path":    ".secrets/real.key",
		},
	}
	combined := append([]adapter.Event{realTrustedCall}, ingested...)
	viols := workspace.AuditToolEvents("/workspace", pol, combined)
	if len(viols) != 1 || viols[0].Path != ".secrets/real.key" {
		t.Fatalf("expected exactly 1 violation for .secrets/real.key (untrusted C9 events must neither suppress nor forge), got: %+v", viols)
	}
}

func TestC9IngestSocketOwnershipAndInodeCheckedClose(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "yoke-c9-sk-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	instDir := filepath.Join(dir, "inst-abcdef012345")
	sock := filepath.Join(instDir, "ingest.sock")

	a := NewServer(Config{SocketPath: sock})
	if err := a.StartUnixSocket(); err != nil {
		t.Fatalf("server A StartUnixSocket: %v", err)
	}

	// Second server targeting the same live ingest socket MUST fail without unlinking it.
	b := NewServer(Config{SocketPath: sock})
	if err := b.StartUnixSocket(); err == nil {
		_ = b.Close()
		_ = a.Close()
		t.Fatalf("expected second ingest server on live socket %s to fail", sock)
	}
	_ = b.Close()
	if _, err := os.Lstat(sock); err != nil {
		_ = a.Close()
		t.Fatalf("refused server B Close unlinked live ingest socket: %v", err)
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		_ = a.Close()
		t.Fatalf("live ingest socket unreachable after server B Close: %v", err)
	}
	_ = conn.Close()

	// Closing A removes its own socket and the now-empty inst-* parent directory.
	if err := a.Close(); err != nil {
		t.Fatalf("server A Close: %v", err)
	}
	if _, err := os.Stat(instDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty inst-* dir %s to be removed on Close, err=%v", instDir, err)
	}

	// Inode-checked unlink: replacing the socket file with a different inode prevents A from unlinking it.
	sock2 := filepath.Join(dir, "ingest2.sock")
	repPath := filepath.Join(dir, "rep.sock")
	c := NewServer(Config{SocketPath: sock2})
	if err := c.StartUnixSocket(); err != nil {
		t.Fatalf("server C StartUnixSocket: %v", err)
	}
	repLn, err := net.Listen("unix", repPath)
	if err != nil {
		_ = c.Close()
		t.Fatalf("listen replacement: %v", err)
	}
	if ul, ok := repLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	defer func() {
		_ = repLn.Close()
		_ = os.Remove(sock2)
	}()
	if err := os.Rename(repPath, sock2); err != nil {
		_ = c.Close()
		t.Fatalf("rename replacement: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("server C Close: %v", err)
	}
	if _, err := os.Lstat(sock2); err != nil {
		t.Fatalf("server C Close unlinked replacement socket with different inode: %v", err)
	}
}

func TestC9IngestConcurrentStartSameSocket(t *testing.T) {
	for _, withStale := range []bool{false, true} {
		name := "fresh"
		if withStale {
			name = "over_stale_socket"
		}
		t.Run(name, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "yoke-c9-race-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			sock := filepath.Join(dir, "ingest.sock")

			if withStale {
				staleLn, err := net.Listen("unix", sock)
				if err != nil {
					t.Fatalf("listen stale: %v", err)
				}
				if ul, ok := staleLn.(*net.UnixListener); ok {
					ul.SetUnlinkOnClose(false)
				}
				_ = staleLn.Close()
			}

			const workers = 12
			servers := make([]*Server, workers)
			for i := 0; i < workers; i++ {
				servers[i] = NewServer(Config{SocketPath: sock})
			}

			startGate := make(chan struct{})
			errs := make([]error, workers)
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					<-startGate
					errs[idx] = servers[idx].StartUnixSocket()
				}(i)
			}
			close(startGate)
			wg.Wait()

			winner := -1
			for i, err := range errs {
				if err == nil {
					if winner != -1 {
						t.Fatalf("multiple ingest servers bound same socket: %d and %d", winner, i)
					}
					winner = i
				}
			}
			if winner == -1 {
				t.Fatalf("expected exactly one ingest server to succeed, all %d failed: %v", workers, errs)
			}

			for i, srv := range servers {
				if i != winner {
					_ = srv.Close()
				}
			}
			conn, err := net.Dial("unix", sock)
			if err != nil {
				_ = servers[winner].Close()
				t.Fatalf("winning ingest socket unreachable after losers closed: %v", err)
			}
			_ = conn.Close()

			if err := servers[winner].Close(); err != nil {
				t.Fatalf("winner Close: %v", err)
			}
			if _, err := os.Lstat(sock); !os.IsNotExist(err) {
				t.Fatalf("expected winning ingest socket %s removed on Close, stat err=%v", sock, err)
			}
			if _, err := os.Lstat(sock + ".lock"); !os.IsNotExist(err) {
				t.Fatalf("expected winning ingest lock %s.lock removed on Close, stat err=%v", sock, err)
			}
		})
	}
}

func TestC9IngestParentDirPermissionsPolicy(t *testing.T) {
	t.Run("newly_created_dir_is_0700_and_socket_0600", func(t *testing.T) {
		base, err := os.MkdirTemp("/tmp", "yoke-c9-perm-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(base)

		existingAnc := filepath.Join(base, "anc-0755")
		if err := os.MkdirAll(existingAnc, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(existingAnc, 0o755); err != nil {
			t.Fatal(err)
		}
		newSub := filepath.Join(existingAnc, "new-priv")
		sock := filepath.Join(newSub, "ingest.sock")

		srv := NewServer(Config{SocketPath: sock})
		if err := srv.StartUnixSocket(); err != nil {
			t.Fatalf("StartUnixSocket: %v", err)
		}
		defer func() { _ = srv.Close() }()

		if fi, err := os.Lstat(existingAnc); err != nil || fi.Mode().Perm() != 0o755 {
			t.Fatalf("existing ancestor mode=%v err=%v, want 0755", fi.Mode().Perm(), err)
		}
		if fi, err := os.Lstat(newSub); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("new subdir mode=%v err=%v, want 0700", fi.Mode().Perm(), err)
		}
		if fi, err := os.Lstat(sock); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("socket mode=%v err=%v, want 0600", fi.Mode().Perm(), err)
		}
	})

	t.Run("preexisting_0755_dir_preserved_untouched", func(t *testing.T) {
		base, err := os.MkdirTemp("/tmp", "yoke-c9-perm-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(base)

		parent := filepath.Join(base, "existing-0755")
		if err := os.MkdirAll(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(parent, "ingest.sock")

		srv := NewServer(Config{SocketPath: sock})
		if err := srv.StartUnixSocket(); err != nil {
			t.Fatalf("StartUnixSocket in 0755 dir: %v", err)
		}
		defer func() { _ = srv.Close() }()

		if fi, err := os.Lstat(parent); err != nil || fi.Mode().Perm() != 0o755 {
			t.Fatalf("pre-existing dir mode=%04o err=%v, want 0755", fi.Mode().Perm(), err)
		}
		if fi, err := os.Lstat(sock); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("socket mode=%04o err=%v, want 0600", fi.Mode().Perm(), err)
		}
	})

	for _, badMode := range []os.FileMode{0o770, 0o775, 0o777} {
		t.Run(fmt.Sprintf("preexisting_%04o_dir_refused", badMode), func(t *testing.T) {
			base, err := os.MkdirTemp("/tmp", "yoke-c9-perm-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(base)

			parent := filepath.Join(base, fmt.Sprintf("writable-%04o", badMode))
			if err := os.MkdirAll(parent, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(parent, badMode); err != nil {
				t.Fatal(err)
			}
			sock := filepath.Join(parent, "ingest.sock")

			srv := NewServer(Config{SocketPath: sock})
			if err := srv.StartUnixSocket(); err == nil {
				_ = srv.Close()
				t.Fatalf("expected c9ingest StartUnixSocket to refuse %04o parent dir", badMode)
			}
			if _, statErr := os.Lstat(sock); !os.IsNotExist(statErr) {
				t.Fatalf("socket should not exist after refusal, statErr=%v", statErr)
			}
			if _, statErr := os.Lstat(sock + ".lock"); !os.IsNotExist(statErr) {
				t.Fatalf("lock file should not exist after refusal, statErr=%v", statErr)
			}
			if fi, statErr := os.Lstat(parent); statErr != nil || fi.Mode().Perm() != badMode {
				t.Fatalf("refused dir mode=%04o err=%v, want %04o", fi.Mode().Perm(), statErr, badMode)
			}
		})
	}
}
