package web

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestStrictBearerTCPPathsForSchedulesAndProviderKeys(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.AuthToken = "w10-bearer-secret"

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "ses-sched-tcp",
		Title: "Sched TCP",
		Cwd:   tmp,
	}, false); err != nil {
		t.Fatal(err)
	}

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	webSrv, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}

	// Real TCP loopback server so RemoteAddr is 127.0.0.1:<port> (loopback bypass would apply if not strict!).
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "schedules_post",
			path: "/v1/schedules",
			body: `{"name":"tcp-sched","session_id":"ses-sched-tcp","every_sec":300,"prompt":"ping"}`,
		},
		{
			name: "provider_keys_post",
			path: "/v1/providers/keys",
			body: `{"provider":"openai","api_key":"sk-test-invalid"}`,
		},
		{
			name: "web_login_nonce_post",
			path: "/v1/web/login-nonce",
			body: `{}`,
		},
	} {
		t.Run(tc.name+"_no_bearer_rejected", func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, ts.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("POST %s over loopback TCP without Bearer = %d, want 401", tc.path, resp.StatusCode)
			}
		})

		t.Run(tc.name+"_with_bearer_passes_guard", func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, ts.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+cfg.AuthToken)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				t.Fatalf("POST %s over loopback TCP WITH Bearer unexpectedly rejected with %d", tc.path, resp.StatusCode)
			}
		})
	}
}

func TestUIAuthzAndHumanBrowserMutations(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg"))
	t.Setenv("HOME", tmp)

	// Explicitly test with EMPTY AuthToken + loopback ListenAddr + a trusted_cidrs entry
	// to prove B3/C1 is completely closed while `yoke web` nonce login works out of the box!
	sockDir, err := os.MkdirTemp("", "yoke-b3-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(sockDir, "api.sock")
	cfg.ListenAddr = "127.0.0.1:7070"
	cfg.AuthToken = ""
	cfg.TrustedCIDRs = []string{"10.42.0.0/16"}

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ownerA := authz.DaemonOwner()
	ownerB := "local:uid=999999"
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID: "ses-ui-A", Title: "Human Session A", Cwd: tmp, OwnerPrincipal: ownerA,
	}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID: "ses-ui-C", Title: "Other Owner Secret C", Cwd: tmp, OwnerPrincipal: ownerB, Visibility: "private",
	}, false); err != nil {
		t.Fatal(err)
	}
	// Seed a cross-owner schedule for SF4 DELETE /ui/schedules/{id} test.
	if err := ds.AddSchedule(store.Schedule{
		ID:             "sch-other-owner",
		Name:           "other-owner-sched",
		SessionID:      "ses-ui-C",
		OwnerPrincipal: ownerB,
		TargetMode:     "fixed",
		EverySec:       300,
		Prompt:         "private",
		Enabled:        true,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	tokA := "w10-ui-agent-tok-" + t.Name()
	agentproc.RegisterToken(tokA, "ses-ui-A")
	t.Cleanup(func() { agentproc.UnregisterToken(tokA) })

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	webSrv, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	if err := apiSrv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = apiSrv.Close() })

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	webSrv.SetClockForTest(func() time.Time { return now })

	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Flipped C1 PoC: unmarked GET / NEVER issues a cookie and shows NO workspace data.
	plainResp, err := noRedirect.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	plainBody, _ := io.ReadAll(plainResp.Body)
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusOK {
		t.Fatalf("unmarked GET / = %d, want 200 sign-in page", plainResp.StatusCode)
	}
	if len(plainResp.Cookies()) != 0 {
		t.Fatalf("C1 regression: unmarked GET / issued cookies: %+v", plainResp.Cookies())
	}
	if !strings.Contains(string(plainBody), "yoke web") {
		t.Fatalf("unmarked GET / missing 'yoke web' sign-in hint")
	}
	for _, forbidden := range []string{"Human Session A", "Other Owner Secret C", "YOKE_UI_CSRF"} {
		if strings.Contains(string(plainBody), forbidden) {
			t.Fatalf("C1 regression: unmarked GET / leaked %q", forbidden)
		}
	}

	// 2. trusted_cidrs caller without Bearer NEVER gets a UI session or data.
	h := webSrv.Handler()
	trReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/", nil)
	trReq.RemoteAddr = "10.42.1.5:55555"
	trRec := httptest.NewRecorder()
	h.ServeHTTP(trRec, trReq)
	if len(trRec.Result().Cookies()) != 0 || strings.Contains(trRec.Body.String(), "Human Session A") {
		t.Fatalf("trusted_cidrs GET / must not issue cookie or data: cookies=%v", trRec.Result().Cookies())
	}
	trLogin := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/ui/login", nil)
	trLogin.RemoteAddr = "10.42.1.5:55555"
	trLoginRec := httptest.NewRecorder()
	h.ServeHTTP(trLoginRec, trLogin)
	if trLoginRec.Code != http.StatusUnauthorized || len(trLoginRec.Result().Cookies()) != 0 {
		t.Fatalf("trusted_cidrs GET /ui/login without nonce/Bearer = %d cookies=%v, want 401 & no cookie", trLoginRec.Code, trLoginRec.Result().Cookies())
	}

	// 3. DNS-rebinding Host header check (both evil domain and non-loopback IP when ListenAddr is loopback).
	for _, badHost := range []string{"evil-rebind.attacker.com:7070", "192.168.1.99:7070"} {
		badReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/", nil)
		badReq.Host = badHost
		badReq.RemoteAddr = "127.0.0.1:55555"
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusForbidden {
			t.Fatalf("Host=%q returned %d, want 403", badHost, badRec.Code)
		}
	}

	// 4. Raw loopback /ui/* mutations WITHOUT session cookie -> 401.
	rawForm := url.Values{
		"name":      {"pwn-sched"},
		"every":     {"15m"},
		"check_cmd": {"id > /tmp/should-not-run"},
		"prompt":    {"pwn"},
	}
	resp, err := noRedirect.PostForm(ts.URL+"/ui/sessions/ses-ui-A/schedules", rawForm)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("B3 raw loopback POST /ui/sessions/ses-ui-A/schedules = %d, want 401", resp.StatusCode)
	}
	if scheds, _ := ds.ListSchedules("ses-ui-A"); len(scheds) != 0 {
		t.Fatalf("B3 schedule was created despite 401: %+v", scheds)
	}

	// 5. Agent CANNOT mint a login nonce over Unix socket (403 agent_forbidden).
	agUnixReq := httptest.NewRequest(http.MethodPost, "http://yoke.sock/v1/web/login-nonce", nil)
	agUnixReq.Header.Set(api.HeaderAgentToken, tokA)
	agUnixReq = agUnixReq.WithContext(api.WithPeerInfo(agUnixReq.Context(), api.PeerInfo{
		Transport:   "unix",
		HasPeerCred: true,
		UID:         os.Getuid(),
		PID:         os.Getpid(),
	}))
	agUnixRec := httptest.NewRecorder()
	apiSrv.Handler().ServeHTTP(agUnixRec, agUnixReq)
	if agUnixRec.Code != http.StatusForbidden || !strings.Contains(agUnixRec.Body.String(), "agent_forbidden") {
		t.Fatalf("agent POST /v1/web/login-nonce over UDS = %d (%s), want 403 agent_forbidden", agUnixRec.Code, agUnixRec.Body.String())
	}

	// 6. Human mints a single-use 60s login nonce over the real Unix socket (`yoke web` path!).
	unixCli := api.NewClient(cfg.SocketPath)
	nonce1, err := unixCli.MintWebLoginNonce(context.Background())
	if err != nil {
		t.Fatalf("MintWebLoginNonce over UDS: %v", err)
	}
	if len(nonce1.Nonce) != 64 || nonce1.TTLSec != 60 {
		t.Fatalf("unexpected nonce metadata: %+v", nonce1)
	}

	// Consume nonce1 via GET /ui/login?nonce=... -> 303 + HttpOnly SameSite=Strict cookie!
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	loginResp, err := browser.Get(ts.URL + nonce1.LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET /ui/login?nonce=... = %d, want 303", loginResp.StatusCode)
	}
	var sessionCookie1 *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == uiSessionCookieName {
			sessionCookie1 = c
		}
	}
	if sessionCookie1 == nil || !sessionCookie1.HttpOnly || sessionCookie1.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict yoke_ui_session cookie, got %+v", sessionCookie1)
	}

	// Replay of the SAME consumed nonce1 MUST fail with 401 and set NO cookie!
	replayResp, err := noRedirect.Get(ts.URL + nonce1.LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized || len(replayResp.Cookies()) != 0 {
		t.Fatalf("replayed nonce GET /ui/login = %d cookies=%v, want 401 & no cookie", replayResp.StatusCode, replayResp.Cookies())
	}

	// Expired nonce (>60s) MUST fail with 401 and set NO cookie!
	nonceExp, err := unixCli.MintWebLoginNonce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * time.Second)
	expResp, err := noRedirect.Get(ts.URL + nonceExp.LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = expResp.Body.Close()
	if expResp.StatusCode != http.StatusUnauthorized || len(expResp.Cookies()) != 0 {
		t.Fatalf("expired nonce GET /ui/login = %d cookies=%v, want 401 & no cookie", expResp.StatusCode, expResp.Cookies())
	}

	// Verify TLS sets Secure flag on cookie AND second login gets a distinct cookie value!
	nonce2, err := unixCli.MintWebLoginNonce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tlsLoginReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070"+nonce2.LoginPath, nil)
	tlsLoginReq.RemoteAddr = "127.0.0.1:55555"
	tlsLoginReq.Header.Set("X-Forwarded-Proto", "https")
	tlsLoginRec := httptest.NewRecorder()
	h.ServeHTTP(tlsLoginRec, tlsLoginReq)
	if tlsLoginRec.Code != http.StatusSeeOther || len(tlsLoginRec.Result().Cookies()) == 0 {
		t.Fatalf("TLS login failed: code=%d", tlsLoginRec.Code)
	}
	sessionCookie2 := tlsLoginRec.Result().Cookies()[0]
	if !sessionCookie2.Secure {
		t.Fatalf("expected Secure flag on TLS login cookie, got %+v", sessionCookie2)
	}
	if sessionCookie2.Value == sessionCookie1.Value {
		t.Fatalf("expected distinct per-login cookie values, both were %q", sessionCookie1.Value)
	}

	// 7. Signed-in human browser: GET /?session=ses-ui-A renders data + per-login CSRF, hides C!
	idxResp, err := browser.Get(ts.URL + "/?session=ses-ui-A")
	if err != nil {
		t.Fatal(err)
	}
	idxBody, _ := io.ReadAll(idxResp.Body)
	_ = idxResp.Body.Close()
	if idxResp.StatusCode != http.StatusOK {
		t.Fatalf("signed-in human GET /?session=ses-ui-A = %d, want 200", idxResp.StatusCode)
	}
	if strings.Contains(string(idxBody), "Other Owner Secret C") {
		t.Fatalf("human GET / leaked cross-owner private session C")
	}
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	m := reCSRF.FindSubmatch(idxBody)
	if len(m) != 2 {
		t.Fatalf("expected window.YOKE_UI_CSRF token in rendered signed-in index.html")
	}
	csrfTok := string(m[1])

	// Human browser creates schedule -> 303 & persisted!
	humanForm := url.Values{
		"ui_csrf": {csrfTok},
		"name":    {"human-ui-sched"},
		"every":   {"15m"},
		"prompt":  {"check status"},
	}
	schedResp, err := browser.PostForm(ts.URL+"/ui/sessions/ses-ui-A/schedules", humanForm)
	if err != nil {
		t.Fatal(err)
	}
	_ = schedResp.Body.Close()
	if schedResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("B4 human browser POST /ui/sessions/ses-ui-A/schedules = %d, want 303", schedResp.StatusCode)
	}
	scheds, err := ds.ListSchedules("ses-ui-A")
	if err != nil || len(scheds) != 1 || scheds[0].OwnerPrincipal != ownerA {
		t.Fatalf("B4 expected 1 schedule owned by %s, got %+v err=%v", ownerA, scheds, err)
	}
	createdSchedID := scheds[0].ID

	// Human browser saves provider keys -> 200 OK!
	keyReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/ui/providers/keys", strings.NewReader(`{"skip_verify":true}`))
	keyReq.Header.Set("Content-Type", "application/json")
	keyReq.Header.Set("X-Yoke-UI-CSRF", csrfTok)
	keyResp, err := browser.Do(keyReq)
	if err != nil {
		t.Fatal(err)
	}
	keyBody, _ := io.ReadAll(keyResp.Body)
	_ = keyResp.Body.Close()
	if keyResp.StatusCode != http.StatusOK {
		t.Fatalf("B4 human browser POST /ui/providers/keys = %d (%s), want 200", keyResp.StatusCode, string(keyBody))
	}

	// SF4: Signed-in human browser CANNOT delete another owner's schedule -> 403 & preserved in DB!
	crossDelReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/ui/schedules/sch-other-owner", nil)
	crossDelReq.Header.Set("X-Yoke-UI-CSRF", csrfTok)
	crossDelResp, err := browser.Do(crossDelReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = crossDelResp.Body.Close()
	if crossDelResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SF4 cross-owner DELETE /ui/schedules/sch-other-owner = %d, want 403", crossDelResp.StatusCode)
	}
	if _, gerr := ds.GetSchedule("sch-other-owner"); gerr != nil {
		t.Fatalf("SF4 cross-owner schedule was deleted despite 403: %v", gerr)
	}

	// R3-S2 (CSRF mutant killer): Valid signed-in session cookie with MISSING or WRONG CSRF
	// MUST return 401 on ALL three sensitive UI mutations (schedule create, provider keys, schedule delete).
	for _, badCSRF := range []string{"", "wrong-csrf-token-value"} {
		// 1. POST /ui/sessions/ses-ui-A/schedules
		badSchedForm := url.Values{
			"name":   {"bad-csrf-sched"},
			"every":  {"15m"},
			"prompt": {"should fail"},
		}
		if badCSRF != "" {
			badSchedForm.Set("ui_csrf", badCSRF)
		}
		bsResp, err := browser.PostForm(ts.URL+"/ui/sessions/ses-ui-A/schedules", badSchedForm)
		if err != nil {
			t.Fatal(err)
		}
		_ = bsResp.Body.Close()
		if bsResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("R3-S2 POST /ui/sessions/ses-ui-A/schedules with csrf=%q = %d, want 401", badCSRF, bsResp.StatusCode)
		}
		// 2. POST /ui/providers/keys
		bkReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/ui/providers/keys", strings.NewReader(`{"skip_verify":true}`))
		bkReq.Header.Set("Content-Type", "application/json")
		if badCSRF != "" {
			bkReq.Header.Set("X-Yoke-UI-CSRF", badCSRF)
		}
		bkResp, err := browser.Do(bkReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = bkResp.Body.Close()
		if bkResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("R3-S2 POST /ui/providers/keys with csrf=%q = %d, want 401", badCSRF, bkResp.StatusCode)
		}
		// 3. DELETE /ui/schedules/<own>
		bdReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/ui/schedules/"+createdSchedID, nil)
		if badCSRF != "" {
			bdReq.Header.Set("X-Yoke-UI-CSRF", badCSRF)
		}
		bdResp, err := browser.Do(bdReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = bdResp.Body.Close()
		if bdResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("R3-S2 DELETE /ui/schedules/%s with csrf=%q = %d, want 401", createdSchedID, badCSRF, bdResp.StatusCode)
		}
	}
	if _, gerr := ds.GetSchedule(createdSchedID); gerr != nil {
		t.Fatalf("R3-S2 own schedule was deleted despite missing/wrong CSRF: %v", gerr)
	}

	// Human browser deletes own schedule with valid CSRF -> 200 OK!
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/ui/schedules/"+createdSchedID, nil)
	delReq.Header.Set("X-Yoke-UI-CSRF", csrfTok)
	delResp, err := browser.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("B4 human browser DELETE /ui/schedules/%s = %d, want 200", createdSchedID, delResp.StatusCode)
	}
	if after, _ := ds.ListSchedules("ses-ui-A"); len(after) != 0 {
		t.Fatalf("B4 schedule was not deleted: %+v", after)
	}

	// 8. Agent caller with valid cookie + CSRF STILL refused (403) on all sensitive UI mutations!
	for _, tc := range []struct {
		method string
		path   string
		ct     string
		body   string
	}{
		{http.MethodPost, "/ui/sessions/ses-ui-A/schedules", "application/x-www-form-urlencoded", "ui_csrf=" + csrfTok + "&name=ag-sched&every=15m&prompt=pwn"},
		{http.MethodDelete, "/ui/schedules/sch-fake", "", ""},
		{http.MethodPost, "/ui/providers/keys", "application/json", `{"skip_verify":true}`},
	} {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, strings.NewReader(tc.body))
		if tc.ct != "" {
			req.Header.Set("Content-Type", tc.ct)
		}
		req.Header.Set("X-Yoke-UI-CSRF", csrfTok)
		req.Header.Set("X-Yoke-Agent-Token", tokA)
		r, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("agent %s %s (even with browser cookie+CSRF) = %d, want 403", tc.method, tc.path, r.StatusCode)
		}
	}

	// 9. Session revocation via POST /ui/logout invalidates the session server-side immediately.
	logoutResp, err := browser.Post(ts.URL+"/ui/logout", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = logoutResp.Body.Close()
	revokedReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/ui/providers/keys", strings.NewReader(`{"skip_verify":true}`))
	revokedReq.Header.Set("Content-Type", "application/json")
	revokedReq.Header.Set("X-Yoke-UI-CSRF", csrfTok)
	revokedReq.AddCookie(sessionCookie1)
	revokedResp, err := noRedirect.Do(revokedReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked session POST /ui/providers/keys = %d, want 401", revokedResp.StatusCode)
	}

	// 10. R3-S2 (12h idle expiry mutant killer): capture sessionCookie2's VALID CSRF first,
	//     then advance clock 13h and send the VALID CSRF so idle expiry is the ONLY failing condition!
	s2IdxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/?session=ses-ui-A", nil)
	s2IdxReq.RemoteAddr = "127.0.0.1:55555"
	s2IdxReq.AddCookie(sessionCookie2)
	s2IdxRec := httptest.NewRecorder()
	h.ServeHTTP(s2IdxRec, s2IdxReq)
	m2 := reCSRF.FindSubmatch(s2IdxRec.Body.Bytes())
	if len(m2) != 2 {
		t.Fatalf("expected CSRF token for sessionCookie2")
	}
	csrfTok2 := string(m2[1])

	now = now.Add(13 * time.Hour)
	idleReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/ui/providers/keys", strings.NewReader(`{"skip_verify":true}`))
	idleReq.RemoteAddr = "127.0.0.1:55555"
	idleReq.Header.Set("Content-Type", "application/json")
	idleReq.Header.Set("X-Yoke-UI-CSRF", csrfTok2)
	idleReq.AddCookie(sessionCookie2)
	idleRec := httptest.NewRecorder()
	h.ServeHTTP(idleRec, idleReq)
	if idleRec.Code != http.StatusUnauthorized {
		t.Fatalf("R3-S2 idle-expired session (with valid CSRF) POST /ui/providers/keys = %d, want 401", idleRec.Code)
	}

	// 11. R3-S2 (7d absolute expiry mutant killer): keep a fresh session active every 6h (< 12h idle!)
	//     past 7 days (29 * 6h = 174h > 168h) and send its VALID CSRF -> MUST return 401!
	nonceAbs, err := unixCli.MintWebLoginNonce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	absLoginReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070"+nonceAbs.LoginPath, nil)
	absLoginReq.RemoteAddr = "127.0.0.1:55555"
	absLoginRec := httptest.NewRecorder()
	h.ServeHTTP(absLoginRec, absLoginReq)
	if absLoginRec.Code != http.StatusSeeOther || len(absLoginRec.Result().Cookies()) == 0 {
		t.Fatalf("abs login failed: code=%d", absLoginRec.Code)
	}
	absCookie := absLoginRec.Result().Cookies()[0]

	absIdxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/?session=ses-ui-A", nil)
	absIdxReq.RemoteAddr = "127.0.0.1:55555"
	absIdxReq.AddCookie(absCookie)
	absIdxRec := httptest.NewRecorder()
	h.ServeHTTP(absIdxRec, absIdxReq)
	mAbs := reCSRF.FindSubmatch(absIdxRec.Body.Bytes())
	if len(mAbs) != 2 {
		t.Fatalf("expected CSRF token for absCookie")
	}
	absCSRF := string(mAbs[1])

	// Touch session every 6h for 27 steps (162h < 168h): MUST stay valid at 162h!
	for step := 0; step < 27; step++ {
		now = now.Add(6 * time.Hour)
		touchReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/ui/status", nil)
		touchReq.RemoteAddr = "127.0.0.1:55555"
		touchReq.AddCookie(absCookie)
		touchRec := httptest.NewRecorder()
		h.ServeHTTP(touchRec, touchReq)
		if touchRec.Code != http.StatusOK {
			t.Fatalf("session unexpectedly expired before 7d at step %d (%dh): code=%d", step, (step+1)*6, touchRec.Code)
		}
	}
	// Advance 7 more hours (169h > 7d, while idle is only 7h < 12h!): MUST now be rejected (401)!
	now = now.Add(7 * time.Hour)
	absExpReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/ui/providers/keys", strings.NewReader(`{"skip_verify":true}`))
	absExpReq.RemoteAddr = "127.0.0.1:55555"
	absExpReq.Header.Set("Content-Type", "application/json")
	absExpReq.Header.Set("X-Yoke-UI-CSRF", absCSRF)
	absExpReq.AddCookie(absCookie)
	absExpRec := httptest.NewRecorder()
	h.ServeHTTP(absExpRec, absExpReq)
	if absExpRec.Code != http.StatusUnauthorized {
		t.Fatalf("R3-S2 7d absolute-expired session (idle=7h, valid CSRF) POST /ui/providers/keys = %d, want 401", absExpRec.Code)
	}
}
