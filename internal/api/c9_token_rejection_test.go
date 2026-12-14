package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/c9ingest"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestC9IngestTokenRejectedWith403AcrossControlPlaneAPI(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "ses-victim",
		Title: "Victim Session",
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:api-c9-test", "orchestrator", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:      "agt-victim",
		Name:    "victim",
		Kind:    "worker",
		Harness: "yoke-native",
		State:   store.AgentStateActive,
	}, "", tmp, now); err != nil {
		t.Fatal(err)
	}
	createdApp, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID:          "agt-victim",
		AdapterRequestID: "req-api-c9",
		Kind:             "approval",
		Summary:          "Approve action?",
		MintApproval:     true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	nonce := createdApp.Nonce

	reg := c9ingest.NewTokenRegistry()
	c9Tok, err := reg.Issue("ws-other", "ses-other", "agt-other")
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(mgr, cfg.SocketPath)
	srv.SetIngestTokenChecker(reg.IsKnownToken)
	h := srv.Handler()

	cases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/v1/approvals/" + nonce, `{"decision":"allow"}`},
		{http.MethodGet, "/v1/approvals", ""},
		{http.MethodGet, "/v1/sessions/ses-victim", ""},
		{http.MethodPatch, "/v1/sessions/ses-victim/config", `{"model":"gpt-x"}`},
		{http.MethodPost, "/v1/specs/compile", `{"spec_ref":"worker","harness":"yoke-native"}`},
		{http.MethodPost, "/v1/agents/agt-victim/retire", `{}`},
		{http.MethodPost, "/v1/agents/agt-victim/wake", `{}`},
		{http.MethodGet, "/v1/status", ""},
	}

	for _, tc := range cases {
		// 1. Authorization: Bearer <c9_token>
		req := httptest.NewRequest(tc.method, "http://yoke.local"+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+c9Tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Bearer C9 token on %s %s: status=%d want 403 (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}

		// 2. X-Yoke-Wsd-Token header
		reqHdr := httptest.NewRequest(tc.method, "http://yoke.local"+tc.path, strings.NewReader(tc.body))
		reqHdr.Header.Set("X-Yoke-Wsd-Token", c9Tok)
		recHdr := httptest.NewRecorder()
		h.ServeHTTP(recHdr, reqHdr)
		if recHdr.Code != http.StatusForbidden {
			t.Fatalf("X-Yoke-Wsd-Token on %s %s: status=%d want 403", tc.method, tc.path, recHdr.Code)
		}

		// 3. ?token=<c9_token> query parameter
		reqQ := httptest.NewRequest(tc.method, "http://yoke.local"+tc.path+"?token="+c9Tok, strings.NewReader(tc.body))
		recQ := httptest.NewRecorder()
		h.ServeHTTP(recQ, reqQ)
		if recQ.Code != http.StatusForbidden {
			t.Fatalf("query token on %s %s: status=%d want 403", tc.method, tc.path, recQ.Code)
		}
	}

	// Verify pending approval and agent state were completely untouched.
	app, err := ds.GetApproval(nonce)
	if err != nil {
		t.Fatal(err)
	}
	if app.ResolvedAt != "" || app.Decision != "" {
		t.Fatalf("approval mutated despite 403: %+v", app)
	}
	agt, err := ds.GetAgent("agt-victim")
	if err != nil {
		t.Fatal(err)
	}
	if agt.State != store.AgentStateActive {
		t.Fatalf("agent state mutated despite 403: %q", agt.State)
	}
}
