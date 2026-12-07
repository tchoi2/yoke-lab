package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tchoi2/tawl/internal/engine"
	"github.com/tchoi2/tawl/internal/store"
)

func TestRemoteClientSendsBearerAndUsesBaseURL(t *testing.T) {
	var gotAuth, gotPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode([]store.SessionIndexRow{{ID: "abc", Title: "t"}})
	}))
	defer ts.Close()

	cli := NewRemoteClient(ts.URL+"/", "tok123")
	rows, err := cli.ListSessions(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok123" {
		t.Fatalf("Authorization=%q", gotAuth)
	}
	if gotPath != "/v1/sessions" {
		t.Fatalf("path=%q", gotPath)
	}
	if len(rows) != 1 || rows[0].ID != "abc" {
		t.Fatalf("rows=%+v", rows)
	}
	if cli.Target() != ts.URL {
		t.Fatalf("Target=%q", cli.Target())
	}
}

func TestRemoteClientSSEUsesBaseURL(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sessions/s1/events" || r.Header.Get("Authorization") != "Bearer k" {
			http.Error(w, "bad", 400)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"type\":\"x\"}\n\n"))
	}))
	defer ts.Close()

	n := 0
	err := NewRemoteClient(ts.URL, "k").StreamEvents(context.Background(), "s1", func(ev engine.Event) { n++ })
	if err != nil || n != 1 {
		t.Fatalf("err=%v n=%d", err, n)
	}
}
