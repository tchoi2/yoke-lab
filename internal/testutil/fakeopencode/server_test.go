package fakeopencode

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFakeOpenCodeServerPersistenceAndFork(t *testing.T) {
	stateDir := t.TempDir()

	srv1, err := NewServer(Options{StateDir: stateDir})
	if err != nil {
		t.Fatalf("NewServer 1: %v", err)
	}
	ts1 := httptest.NewServer(srv1.Handler())

	// Health check
	resp, err := http.Get(ts1.URL + "/global/health")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("health: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// Create session
	resp, err = http.Post(ts1.URL+"/session", "application/json", strings.NewReader(`{"id":"ses-1","title":"demo"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("create session: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// Subscribe to SSE before posting message
	sseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts1.URL+"/event", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("subscribe SSE: err=%v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()

	// Post REMEMBER message
	body := `{"parts":[{"type":"text","text":"REMEMBER:NOVA-42"}]}`
	resp, err = http.Post(ts1.URL+"/session/ses-1/message", "application/json", strings.NewReader(body))
	if err != nil || (resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK) {
		t.Fatalf("post message: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// Read until session.idle
	sc := bufio.NewScanner(sseResp.Body)
	sawIdle := false
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var ev struct {
			Type       string         `json:"type"`
			Properties map[string]any `json:"properties"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &ev) == nil {
			if ev.Type == "session.idle" {
				sawIdle = true
				break
			}
		}
	}
	if !sawIdle {
		t.Fatalf("did not observe session.idle on SSE stream")
	}

	// Fork without mutating source
	forkBody := bytes.NewBufferString(`{"id":"ses-fork-1","prompt":"REMEMBER:FORK-ONLY"}`)
	resp, err = http.Post(ts1.URL+"/session/ses-1/fork", "application/json", forkBody)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("fork: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// Restart server pointing at same stateDir and verify persistence & non-mutation
	cancel()
	srv1.Close()
	ts1.Close()

	srv2, err := NewServer(Options{StateDir: stateDir})
	if err != nil {
		t.Fatalf("NewServer 2: %v", err)
	}
	defer srv2.Close()
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	getSession := func(id string) SessionState {
		r, gerr := http.Get(ts2.URL + "/session/" + id)
		if gerr != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("get session %s: err=%v", id, gerr)
		}
		defer func() { _ = r.Body.Close() }()
		var st SessionState
		if derr := json.NewDecoder(r.Body).Decode(&st); derr != nil {
			t.Fatalf("decode session %s: %v", id, derr)
		}
		return st
	}

	src := getSession("ses-1")
	if src.Memory != "NOVA-42" || src.TotalCostUSD <= 0 {
		t.Fatalf("source session mutated or lost after restart: %+v", src)
	}
	forked := getSession("ses-fork-1")
	if forked.Memory != "FORK-ONLY" || forked.ParentID != "ses-1" {
		t.Fatalf("forked session mismatch: %+v", forked)
	}
}
