package opencode

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/testutil/fakeopencode"
)

func TestSSEReaderKeepaliveMultilineAndBound(t *testing.T) {
	stream := strings.Join([]string{
		": keepalive comment",
		"",
		"event: custom",
		"id: 42",
		"data: {\"type\":\"test\",",
		"data: \"properties\":{\"k\":\"v\"}}",
		"",
		": another keepalive",
		"data: {\"type\":\"done\",\"properties\":{}}",
		"",
	}, "\n")

	sr := NewSSEReader(strings.NewReader(stream))

	ev1, err := sr.Next()
	if err != nil {
		t.Fatalf("Next 1: %v", err)
	}
	if ev1.Event != "custom" || ev1.ID != "42" {
		t.Fatalf("ev1 metadata mismatch: %+v", ev1)
	}
	we1, err := DecodeWireEvent(ev1.Data)
	if err != nil || we1.Type != "test" {
		t.Fatalf("DecodeWireEvent 1: we=%+v err=%v", we1, err)
	}

	ev2, err := sr.Next()
	if err != nil {
		t.Fatalf("Next 2: %v", err)
	}
	we2, err := DecodeWireEvent(ev2.Data)
	if err != nil || we2.Type != "done" {
		t.Fatalf("DecodeWireEvent 2: we=%+v err=%v", we2, err)
	}

	if _, err := sr.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}

	// Verify bounded line reader rejects lines exceeding limit.
	oversized := "data: " + strings.Repeat("x", 200) + "\n\n"
	bounded := NewSSEReaderBounded(strings.NewReader(oversized), 64)
	if _, err := bounded.Next(); !errors.Is(err, ErrSSELineTooLong) {
		t.Fatalf("expected ErrSSELineTooLong, got %v", err)
	}

	// Verify 128 KiB line succeeds under default 16 MiB bound (would fail 64 KiB bufio.Scanner!).
	large := "data: {\"type\":\"big\",\"properties\":{\"blob\":\"" + strings.Repeat("z", 128*1024) + "\"}}\n\n"
	srLarge := NewSSEReader(strings.NewReader(large))
	evLarge, err := srLarge.Next()
	if err != nil {
		t.Fatalf("128 KiB SSE line failed: %v", err)
	}
	weLarge, err := DecodeWireEvent(evLarge.Data)
	if err != nil || weLarge.Type != "big" {
		t.Fatalf("decode 128 KiB event: we=%+v err=%v", weLarge, err)
	}
}

func TestClientHealthFallbackAndEndpoints(t *testing.T) {
	// Test /health fallback when /global/health returns 404.
	fallbackTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer fallbackTS.Close()

	c := NewClient(nil)
	if err := c.Health(context.Background(), fallbackTS.URL); err != nil {
		t.Fatalf("Health fallback failed: %v", err)
	}

	// Test full endpoints against fakeopencode server.
	srv, err := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := c.Health(ctx, ts.URL); err != nil {
		t.Fatalf("Health: %v", err)
	}

	ses, err := c.CreateSession(ctx, ts.URL, CreateSessionReq{ID: "ses-client-1", Title: "client test"})
	if err != nil || ses.ID != "ses-client-1" {
		t.Fatalf("CreateSession: ses=%+v err=%v", ses, err)
	}
	got, err := c.GetSession(ctx, ts.URL, "ses-client-1", "")
	if err != nil || got.ID != "ses-client-1" {
		t.Fatalf("GetSession: got=%+v err=%v", got, err)
	}
	if _, err := c.GetSession(ctx, ts.URL, "missing-id", ""); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("GetSession missing: err=%v, want ErrSessionNotFound", err)
	}

	es, err := c.SubscribeEvents(ctx, ts.URL, "")
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer func() { _ = es.Close() }()

	if err := c.PostMessage(ctx, ts.URL, "ses-client-1", "", PostMessageReq{
		Parts: []MessagePart{{Type: "text", Text: "hello client"}},
	}); err != nil {
		t.Fatalf("PostMessage: %v", err)
	}

	sawIdle := false
	for {
		ev, err := es.NextEvent()
		if err != nil {
			t.Fatalf("NextEvent: %v", err)
		}
		we, err := DecodeWireEvent(ev.Data)
		if err != nil {
			continue
		}
		if we.Type == "session.idle" {
			var props map[string]any
			_ = json.Unmarshal(we.Properties, &props)
			if props["sessionID"] == "ses-client-1" {
				sawIdle = true
				break
			}
		}
	}
	if !sawIdle {
		t.Fatalf("did not observe session.idle")
	}

	forked, err := c.ForkSession(ctx, ts.URL, "ses-client-1", "", ForkSessionReq{ID: "ses-client-fork"})
	if err != nil || forked.ID != "ses-client-fork" {
		t.Fatalf("ForkSession: forked=%+v err=%v", forked, err)
	}
}
