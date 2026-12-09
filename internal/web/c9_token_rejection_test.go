package web

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/c9ingest"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
)

func TestC9IngestTokenRejectedWith403OnWebServer(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	const adminSecret = "admin-control-plane-token"
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.ListenAddr = "0.0.0.0:7070"
	cfg.AuthToken = adminSecret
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
		ID:    "ses-other",
		Title: "Other Session",
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:web-c9-test", "orchestrator", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:      "agt-other",
		Name:    "other",
		Kind:    "worker",
		Harness: "tawl-native",
		State:   store.AgentStateActive,
	}, "", tmp, now); err != nil {
		t.Fatal(err)
	}
	createdApp, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID:          "agt-other",
		AdapterRequestID: "req-web-c9",
		Kind:             "approval",
		Summary:          "Approve action?",
		MintApproval:     true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	nonce := createdApp.Nonce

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
		{http.MethodPost, "/v1/approvals/" + nonce, `{"decision":"allow"}`},
		{http.MethodGet, "/v1/approvals", ""},
		{http.MethodGet, "/v1/sessions/ses-other", ""},
		{http.MethodPatch, "/v1/sessions/ses-other/config", `{"model":"gpt-x"}`},
		{http.MethodPost, "/v1/specs/compile", `{"spec_ref":"worker","harness":"tawl-native"}`},
		{http.MethodPost, "/v1/agents/agt-other/retire", `{}`},
		{http.MethodPost, "/v1/agents/agt-other/wake", `{}`},
		{http.MethodGet, "/", ""},
	}

	// Both loopback (127.0.0.1) and remote (10.1.2.3) requests carrying a C9 ingest token MUST get 403!
	for _, remoteAddr := range []string{"127.0.0.1:54321", "10.1.2.3:54321"} {
		for _, tc := range routes {
			req := httptest.NewRequest(tc.method, "http://127.0.0.1:7070"+tc.path, strings.NewReader(tc.body))
			req.RemoteAddr = remoteAddr
			req.Header.Set("Authorization", "Bearer "+c9Tok)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("remote=%s %s %s with C9 token: status=%d want 403 Forbidden (body=%s)",
					remoteAddr, tc.method, tc.path, rec.Code, rec.Body.String())
			}
		}
	}

	// Confirm the real admin bearer token still resolves the approval cleanly (200 OK).
	reqAdmin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/v1/approvals/"+nonce, strings.NewReader(`{"decision":"allow"}`))
	reqAdmin.RemoteAddr = "127.0.0.1:54321"
	reqAdmin.Header.Set("Authorization", "Bearer "+adminSecret)
	reqAdmin.Header.Set("Content-Type", "application/json")
	recAdmin := httptest.NewRecorder()
	h.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK {
		t.Fatalf("valid admin bearer POST /v1/approvals: status=%d want 200 (body=%s)", recAdmin.Code, recAdmin.Body.String())
	}
}
