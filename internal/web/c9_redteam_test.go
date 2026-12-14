package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/c9ingest"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

// Regression test (F1): C9 ingest tokens MUST be rejected with 403 Forbidden on web.Server
// (including loopback requests and /v1/approvals/{nonce}) regardless of Bearer scheme casing
// ("bearer", "BEARER", "Bearer\t") or multi-value Authorization / X-Yoke-Wsd-Token / ?token= /
// yoke_auth cookies.
func TestRedTeam_Web_C9TokenBypassCaseAndMultiHeaderOnLoopbackAndApprovals(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.ListenAddr = "0.0.0.0:7070"
	cfg.AuthToken = "admin-control-plane-token"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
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
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:redteam-web", "orchestrator", time.Hour, now)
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
	app, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID:          "agt-victim",
		AdapterRequestID: "req-rt-web",
		Kind:             "approval",
		Summary:          "Approve action?",
		MintApproval:     true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	reg := c9ingest.NewTokenRegistry()
	c9Tok, err := reg.Issue("ws-1", "ses-1", "agt-1")
	if err != nil {
		t.Fatal(err)
	}

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	apiSrv.SetIngestTokenChecker(reg.IsKnownToken)
	webSrv, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	h := webSrv.Handler()

	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/sessions/ses-victim", ""},
		{http.MethodPatch, "/v1/sessions/ses-victim/config", `{"model":"gpt-pwned"}`},
		{http.MethodPost, "/v1/agents/agt-victim/retire", `{}`},
		{http.MethodPost, "/v1/approvals/" + app.Nonce, `{"decision":"allow"}`},
		{http.MethodPost, "/v1/c9/../approvals/" + app.Nonce, `{"decision":"allow"}`},
	}

	var bypasses []string
	for _, tc := range routes {
		// Lowercase "bearer" from loopback.
		req := httptest.NewRequest(tc.method, "http://127.0.0.1:7070"+tc.path, strings.NewReader(tc.body))
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("Authorization", "bearer "+c9Tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			bypasses = append(bypasses, fmt.Sprintf("loopback lowercase bearer %s %s -> HTTP %d (want 403)", tc.method, tc.path, rec.Code))
		}

		// Duplicate Authorization header from loopback.
		req2 := httptest.NewRequest(tc.method, "http://127.0.0.1:7070"+tc.path, strings.NewReader(tc.body))
		req2.RemoteAddr = "127.0.0.1:54321"
		req2.Header.Add("Authorization", "Basic ZHVtbXk6ZHVtbXk=")
		req2.Header.Add("Authorization", "Bearer "+c9Tok)
		req2.Header.Set("Content-Type", "application/json")
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusForbidden {
			bypasses = append(bypasses, fmt.Sprintf("loopback dup Authorization %s %s -> HTTP %d (want 403)", tc.method, tc.path, rec2.Code))
		}

		// Duplicate X-Yoke-Wsd-Token header + duplicate ?token= query param + duplicate cookie.
		req3 := httptest.NewRequest(tc.method, "http://127.0.0.1:7070"+tc.path+"?token=benign&token="+c9Tok, strings.NewReader(tc.body))
		req3.RemoteAddr = "127.0.0.1:54321"
		req3.Header.Add("X-Yoke-Wsd-Token", "benign")
		req3.Header.Add("X-Yoke-Wsd-Token", c9Tok)
		req3.AddCookie(&http.Cookie{Name: "yoke_auth", Value: "benign"})
		req3.AddCookie(&http.Cookie{Name: "yoke_auth", Value: c9Tok})
		req3.Header.Set("Content-Type", "application/json")
		rec3 := httptest.NewRecorder()
		h.ServeHTTP(rec3, req3)
		if rec3.Code != http.StatusForbidden {
			bypasses = append(bypasses, fmt.Sprintf("loopback dup query/header/cookie %s %s -> HTTP %d (want 403)", tc.method, tc.path, rec3.Code))
		}
	}

	agtAfter, _ := ds.GetAgent("agt-victim")
	if agtAfter.State != store.AgentStateActive {
		bypasses = append(bypasses, fmt.Sprintf("agt-victim state mutated from active -> %q", agtAfter.State))
	}

	if len(bypasses) > 0 {
		t.Fatalf("web.Server C9 token bypass:\n  %s", strings.Join(bypasses, "\n  "))
	}
}
