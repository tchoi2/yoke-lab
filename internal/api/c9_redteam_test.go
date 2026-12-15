package api

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/c9ingest"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

// Regression test (F1): C9 ingest tokens MUST be rejected with 403 Forbidden regardless
// of Bearer scheme casing ("bearer", "BEARER", "Bearer\t"), duplicate Authorization /
// X-Yoke-Wsd-Token headers, duplicate ?token= query params, or duplicate yoke_auth cookies,
// over both HTTP handlers and live Unix domain sockets.
func TestRedTeam_API_C9TokenBypassCaseAndMultiHeaderResolvesApproval(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "s", "api.sock")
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
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:redteam-api", "orchestrator", time.Hour, now)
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

	reg := c9ingest.NewTokenRegistry()
	c9Tok, err := reg.Issue("ws-attacker", "ses-attacker", "agt-attacker")
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(mgr, cfg.SocketPath)
	srv.SetIngestTokenChecker(reg.IsKnownToken)
	h := srv.Handler()

	vectors := []struct {
		name  string
		apply func(req *http.Request)
	}{
		{
			name: "lowercase_bearer_scheme",
			apply: func(req *http.Request) {
				req.Header.Set("Authorization", "bearer "+c9Tok)
			},
		},
		{
			name: "uppercase_BEARER_scheme",
			apply: func(req *http.Request) {
				req.Header.Set("Authorization", "BEARER "+c9Tok)
			},
		},
		{
			name: "tab_after_Bearer",
			apply: func(req *http.Request) {
				req.Header.Set("Authorization", "Bearer\t"+c9Tok)
			},
		},
		{
			name: "duplicate_Authorization_header",
			apply: func(req *http.Request) {
				req.Header.Add("Authorization", "Basic ZHVtbXk6ZHVtbXk=")
				req.Header.Add("Authorization", "Bearer "+c9Tok)
			},
		},
		{
			name: "duplicate_X_Yoke_Wsd_Token_header",
			apply: func(req *http.Request) {
				req.Header.Add("X-Yoke-Wsd-Token", "not-a-c9-token")
				req.Header.Add("X-Yoke-Wsd-Token", c9Tok)
			},
		},
		{
			name: "duplicate_query_token",
			apply: func(req *http.Request) {
				req.URL.RawQuery = "token=benign&token=" + c9Tok
			},
		},
		{
			name: "duplicate_yoke_auth_cookie",
			apply: func(req *http.Request) {
				req.AddCookie(&http.Cookie{Name: "yoke_auth", Value: "benign"})
				req.AddCookie(&http.Cookie{Name: "yoke_auth", Value: c9Tok})
			},
		},
	}

	var bypasses []string
	for idx, vec := range vectors {
		createdApp, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
			AgentID:          "agt-victim",
			AdapterRequestID: "req-rt-" + vec.name,
			Kind:             "approval",
			Summary:          "Approve dangerous action?",
			MintApproval:     true,
		}, now.Add(time.Duration(idx)*time.Second))
		if err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodPost, "http://yoke.local/v1/approvals/"+createdApp.Nonce, strings.NewReader(`{"decision":"allow"}`))
		req.Header.Set("Content-Type", "application/json")
		vec.apply(req)

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		appAfter, _ := ds.GetApproval(createdApp.Nonce)
		if rec.Code != http.StatusForbidden || appAfter.Decision != "" {
			bypasses = append(bypasses, vec.name+": status="+http.StatusText(rec.Code)+" decision="+appAfter.Decision)
		}
	}

	// Verify agent caller detection also inspects multi-value headers and case-insensitive Bearer schemes.
	agentTok := agentproc.GenerateToken()
	agentproc.RegisterToken(agentTok, "agt-caller-rt")
	t.Cleanup(func() { agentproc.UnregisterToken(agentTok) })
	dupAgentReq := httptest.NewRequest(http.MethodPost, "http://yoke.local/v1/approvals/nonexistent", nil)
	dupAgentReq.Header.Add("Authorization", "Basic ZHVtbXk6ZHVtbXk=")
	dupAgentReq.Header.Add("Authorization", "bearer "+agentTok)
	if _, _, isAgent := srv.detectAgentCaller(dupAgentReq, PeerInfo{Transport: "tcp"}); !isAgent {
		bypasses = append(bypasses, "detectAgentCaller_duplicate_lowercase_bearer_missed")
	}

	// Verify over a live Unix socket listener (api.sock) with SO_PEERCRED.
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	udsApp, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID:          "agt-victim",
		AdapterRequestID: "req-rt-uds",
		Kind:             "approval",
		Summary:          "UDS approval?",
		MintApproval:     true,
	}, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	udsCli := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", cfg.SocketPath)
			},
		},
		Timeout: 3 * time.Second,
	}
	udsReq, _ := http.NewRequest(http.MethodPost, "http://yoke.local/v1/approvals/"+udsApp.Nonce, strings.NewReader(`{"decision":"allow"}`))
	udsReq.Header.Set("Authorization", "bearer "+c9Tok)
	udsReq.Header.Set("Content-Type", "application/json")
	udsResp, err := udsCli.Do(udsReq)
	if err != nil {
		t.Fatalf("UDS Do: %v", err)
	}
	_ = udsResp.Body.Close()
	udsAppAfter, _ := ds.GetApproval(udsApp.Nonce)
	if udsResp.StatusCode != http.StatusForbidden || udsAppAfter.Decision != "" {
		bypasses = append(bypasses, "live_uds_lowercase_bearer: status="+http.StatusText(udsResp.StatusCode)+" decision="+udsAppAfter.Decision)
	}

	if len(bypasses) > 0 {
		t.Fatalf("C9 ingest token bypassed control-plane 403 rejection:\n  %s",
			strings.Join(bypasses, "\n  "))
	}
}
