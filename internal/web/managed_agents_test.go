package web_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/authz"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/web"
)

func TestWebUI_ManagedAgentsSidebarDetailXSSAndRedaction(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()

	prov := provider.NewRouter(cfg)
	mgr, err := sessionmanager.New(cfg, ds, prov)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	defer mgr.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "holder-web-test", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatalf("AcquireSessionLease: %v", err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	// Spawn a remote managed agent with XSS payload in name + last_error.
	remDet, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_web_rem1",
			Name:    `rem-<script>alert(1)</script>`,
			Origin:  store.AgentOriginManaged,
			Kind:    "worker",
			State:   store.AgentStateIdleWarm,
			Harness: "tawl-native",
		},
		WorkDir:         tmp,
		EnvironmentKind: store.EnvKindRemoteSandbox,
		DriverName:      "staging-drv",
		WorkspaceID:     "ws_web_1",
		IsolationLevel:  "I3",
		AccessMode:      "rw",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent(remote): %v", err)
	}
	if remDet.Environment == nil {
		t.Fatalf("expected remote environment created")
	}
	if err := ds.UpdateEnvironmentLastSnapshot(fence, remDet.Environment.ID, "snap_web_42", now); err != nil {
		t.Fatalf("UpdateEnvironmentLastSnapshot: %v", err)
	}
	if err := ds.UpdateEnvironmentBindingFenced(fence, remDet.Environment.ID, "sb_web_1", "remote://staging/sb_web_1", "error", `<img src=x onerror=alert(2)> sk-ant-api03-WEBERRORSECRET999 Bearer webtok123456`, now); err != nil {
		t.Fatalf("UpdateEnvironmentBindingFenced: %v", err)
	}
	if err := ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID: remDet.Agent.ID,
		State:   store.AgentStateIdleWarm,
		Task: &store.Task{
			ID:          "tsk_web_scrub",
			AgentID:     remDet.Agent.ID,
			Prompt:      "check API_KEY=topsecretpromptval",
			Status:      store.TaskStatusCompleted,
			Outcome:     "completed",
			Report:      "done with sk-ant-api03-REPORTSECRET777",
			CompletedAt: now.Format(time.RFC3339Nano),
		},
	}, now); err != nil {
		t.Fatalf("CommitTurnOutcome: %v", err)
	}

	// Spawn a held local managed agent (verify hold_id never leaks in HTML!).
	_, err = ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_web_held1",
			Name:    "held-local",
			Origin:  store.AgentOriginManaged,
			Kind:    "worker",
			State:   store.AgentStateSleeping,
			Harness: "claude-code",
		},
		WorkDir:         tmp,
		EnvironmentKind: "local_dir",
		IsolationLevel:  "I2",
		AccessMode:      "rw",
	}, now)
	if err != nil {
		t.Fatalf("SpawnManagedAgent(local): %v", err)
	}
	if _, err := ds.AcquireAgentHold(fence, store.AgentHold{
		AgentID:         "agt_web_held1",
		HoldID:          "hld_super_secret_token_999",
		WrapperPID:      12345,
		NativeSessionID: "11111111-1111-1111-1111-111111111111",
		WorkDir:         tmp,
		TTLSeconds:      30,
	}, now); err != nil {
		t.Fatalf("AcquireAgentHold: %v", err)
	}

	apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}
	h := webSrv.Handler()

	// Sign in via one-time login nonce.
	maNonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	loginReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+maNonce.LoginPath, nil)
	loginReq.RemoteAddr = "127.0.0.1:4242"
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther || len(loginRec.Result().Cookies()) == 0 {
		t.Fatalf("GET /ui/login status=%d", loginRec.Code)
	}
	uiCookie := loginRec.Result().Cookies()[0]

	// 1. Sidebar GET / lists both managed agents with placement badges and held/error badges.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	req.RemoteAddr = "127.0.0.1:4242"
	req.AddCookie(uiCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Managed Agents",
		"/?agent=" + remDet.Agent.ID,
		"[remote:staging-drv I3]",
		"/?agent=agt_web_held1",
		"[local I2]",
		">held<",
		">error<",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET / missing %q", want)
		}
	}
	// XSS & hold_id redaction checks!
	for _, forbidden := range []string{`<script>alert(1)</script>`, `<img src=x onerror=alert(2)>`, `hld_super_secret_token_999`} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("GET / leaked unescaped/secret string %q", forbidden)
		}
	}

	// 2. Selecting managed agent GET /?agent=<id> loads live SSE view, diff button, interrupt button, escaped last_error.
	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/?agent="+remDet.Agent.ID, nil)
	req2.RemoteAddr = "127.0.0.1:4242"
	req2.AddCookie(uiCookie)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /?agent=... status=%d", rec2.Code)
	}
	body2 := rec2.Body.String()
	for _, want := range []string{
		`EventSource('/v1/agents/' + encodeURIComponent(AGENT_ID) + '/events')`,
		`toggleManagedAgentDiff()`,
		`interruptManagedAgent()`,
		`snap: snap_web_42`,
		`&lt;img src=x onerror=alert(2)&gt;`,
	} {
		if !strings.Contains(body2, want) {
			t.Fatalf("GET /?agent=... missing %q", want)
		}
	}
	if strings.Contains(body2, `<img src=x onerror=alert(2)>`) || strings.Contains(body2, `<script>alert(1)</script>`) {
		t.Fatalf("GET /?agent=... leaked raw XSS payload")
	}
	for _, secret := range []string{"WEBERRORSECRET999", "webtok123456", "topsecretpromptval", "REPORTSECRET777"} {
		if strings.Contains(body2, secret) {
			t.Fatalf("GET /?agent=... leaked unredacted secret %q in Web UI HTML", secret)
		}
	}
	if !strings.Contains(body2, "[redacted]") {
		t.Fatalf("GET /?agent=... missing [redacted] marker")
	}

	// 3. HTMX sidebar partial /ui/sessions-list includes managed agents too.
	req3 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/ui/sessions-list?active_agent="+remDet.Agent.ID, nil)
	req3.RemoteAddr = "127.0.0.1:4242"
	req3.AddCookie(uiCookie)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), "[remote:staging-drv I3]") {
		t.Fatalf("GET /ui/sessions-list failed: code=%d body=%s", rec3.Code, rec3.Body.String())
	}
}

func TestWebServer_B2_ExecAndShellRequireBearerTokenEvenOnLoopbackAndTrustedCIDR(t *testing.T) {
	for _, tc := range []struct {
		name      string
		authToken string
		remoteIP  string
	}{
		{name: "loopback_no_token_configured", authToken: "", remoteIP: "127.0.0.1:5000"},
		{name: "loopback_with_token_configured", authToken: "secret-web-bearer", remoteIP: "127.0.0.1:5000"},
		{name: "trusted_cidr_with_token_configured", authToken: "secret-web-bearer", remoteIP: "10.0.0.5:5000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			cfg := config.Default()
			cfg.DataDir = tmp
			cfg.ListenAddr = "127.0.0.1:0"
			cfg.AuthToken = tc.authToken
			cfg.TrustedCIDRs = []string{"10.0.0.0/24"}
			cfg.Normalize()

			ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
			if err != nil {
				t.Fatalf("OpenDaemonStore: %v", err)
			}
			defer ds.Close()

			prov := provider.NewRouter(cfg)
			mgr, err := sessionmanager.New(cfg, ds, prov)
			if err != nil {
				t.Fatalf("sessionmanager.New: %v", err)
			}
			defer mgr.Close()

			apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
			apiSrv.SetAuthToken(cfg.AuthToken)
			webSrv, err := web.NewServer(cfg, mgr, apiSrv)
			if err != nil {
				t.Fatalf("web.NewServer: %v", err)
			}
			h := webSrv.Handler()

			for _, path := range []string{"/v1/agents/agt_1/exec", "/v1/agents/agt_1/shell"} {
				// 1. Missing Authorization header -> MUST be 401 Unauthorized!
				req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(`{"command":"id"}`))
				req.RemoteAddr = tc.remoteIP
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("POST %s without Bearer (remote=%s tokenSet=%v): got %d, want 401 (body=%s)",
						path, tc.remoteIP, tc.authToken != "", rec.Code, rec.Body.String())
				}

				// 2. Wrong Bearer token -> MUST be 401 Unauthorized!
				reqWrong := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(`{"command":"id"}`))
				reqWrong.RemoteAddr = tc.remoteIP
				reqWrong.Header.Set("Authorization", "Bearer wrong-token")
				recWrong := httptest.NewRecorder()
				h.ServeHTTP(recWrong, reqWrong)
				if recWrong.Code != http.StatusUnauthorized {
					t.Fatalf("POST %s wrong Bearer: got %d, want 401", path, recWrong.Code)
				}

				// 3. Valid Bearer token (when configured) passes auth middleware (reaches handler -> 503 no orchestrator, NOT 401!).
				if tc.authToken != "" {
					reqOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(`{"command":"id"}`))
					reqOK.RemoteAddr = tc.remoteIP
					reqOK.Header.Set("Authorization", "Bearer "+tc.authToken)
					recOK := httptest.NewRecorder()
					h.ServeHTTP(recOK, reqOK)
					if recOK.Code == http.StatusUnauthorized {
						t.Fatalf("POST %s valid Bearer unexpectedly got 401: %s", path, recOK.Body.String())
					}
				}
			}
		})
	}
}
