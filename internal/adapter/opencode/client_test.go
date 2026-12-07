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
		"event: message",
		"id: 42",
		"data: {\"id\":\"evt_1\",\"type\":\"test\",",
		"data: \"data\":{\"k\":\"v\"}}",
		"",
		": another keepalive",
		"data: {\"id\":\"evt_2\",\"type\":\"done\",\"data\":{}}",
		"",
	}, "\n")

	sr := NewSSEReader(strings.NewReader(stream))

	ev1, err := sr.Next()
	if err != nil {
		t.Fatalf("Next 1: %v", err)
	}
	if ev1.Event != "message" || ev1.ID != "42" {
		t.Fatalf("ev1 metadata mismatch: %+v", ev1)
	}
	we1, err := DecodeWireEvent(ev1.Data)
	if err != nil || we1.Type != "test" || we1.ID != "evt_1" {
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

	oversized := "data: " + strings.Repeat("x", 200) + "\n\n"
	bounded := NewSSEReaderBounded(strings.NewReader(oversized), 64)
	if _, err := bounded.Next(); !errors.Is(err, ErrSSELineTooLong) {
		t.Fatalf("expected ErrSSELineTooLong, got %v", err)
	}

	large := "data: {\"id\":\"evt_big\",\"type\":\"big\",\"data\":{\"blob\":\"" + strings.Repeat("z", 128*1024) + "\"}}\n\n"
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

func TestClientV2InfoRejectsHTMLAndAuthenticatesEndpoints(t *testing.T) {
	// Reject HTML SPA fallback on /api/info.
	spaTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><html><body>SPA</body></html>"))
	}))
	defer spaTS.Close()

	c := NewClient(nil)
	if err := c.Health(context.Background(), spaTS.URL, ""); err == nil {
		t.Fatalf("Health must reject HTML SPA fallback")
	}

	const pw = "client-test-secret"
	srv, err := fakeopencode.NewServer(fakeopencode.Options{
		StateDir: t.TempDir(),
		Password: pw,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unauthenticated must fail with ErrUnauthorized.
	if err := c.Health(ctx, ts.URL, ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unauth Health: got %v, want ErrUnauthorized", err)
	}
	if err := c.Health(ctx, ts.URL, "wrong-password"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong password Health: got %v, want ErrUnauthorized", err)
	}

	// Authenticated /api/info succeeds.
	info, err := c.Info(ctx, ts.URL, pw)
	if err != nil || info.Version == "" || info.PID <= 0 {
		t.Fatalf("Info: info=%+v err=%v", info, err)
	}

	ses, err := c.CreateSession(ctx, ts.URL, pw, CreateSessionReq{
		ID:    "ses_client_1",
		Title: "client test",
		Permissions: []PermissionRule{
			{Action: "*", Resource: "*", Effect: "allow"},
		},
	})
	if err != nil || ses.ID != "ses_client_1" {
		t.Fatalf("CreateSession: ses=%+v err=%v", ses, err)
	}
	got, err := c.GetSession(ctx, ts.URL, pw, "ses_client_1")
	if err != nil || got.ID != "ses_client_1" {
		t.Fatalf("GetSession: got=%+v err=%v", got, err)
	}
	if _, err := c.GetSession(ctx, ts.URL, pw, "ses_missing"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("GetSession missing: err=%v, want ErrSessionNotFound", err)
	}

	es, err := c.SubscribeEvents(ctx, ts.URL, pw)
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer func() { _ = es.Close() }()

	pResp, err := c.PostPrompt(ctx, ts.URL, pw, "ses_client_1", PostPromptReq{
		Text:     "hello client",
		Delivery: "queue",
	})
	if err != nil || pResp.SessionID != "ses_client_1" {
		t.Fatalf("PostPrompt: resp=%+v err=%v", pResp, err)
	}

	sawSucceeded := false
	for {
		ev, err := es.NextEvent()
		if err != nil {
			t.Fatalf("NextEvent: %v", err)
		}
		we, err := DecodeWireEvent(ev.Data)
		if err != nil {
			continue
		}
		if we.Type == "session.execution.succeeded" {
			var data map[string]any
			_ = json.Unmarshal(we.Data, &data)
			if data["sessionID"] == "ses_client_1" {
				sawSucceeded = true
				break
			}
		}
	}
	if !sawSucceeded {
		t.Fatalf("did not observe session.execution.succeeded")
	}

	forked, err := c.ForkSession(ctx, ts.URL, pw, "ses_client_1", ForkSessionReq{})
	if err != nil || !strings.HasPrefix(forked.ID, "ses_") || forked.ID == "ses_client_1" {
		t.Fatalf("ForkSession: forked=%+v err=%v", forked, err)
	}
}
