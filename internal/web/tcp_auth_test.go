package web

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func setupTCPAuthTestServer(t *testing.T, authToken string, trustedCIDRs []string) (*Server, *api.Server, *sessionmanager.Manager, string) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg"))

	sockDir, err := os.MkdirTemp("", "yoke-tcp-auth-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(sockDir, "api.sock")
	cfg.ListenAddr = "127.0.0.1:7070"
	cfg.AuthToken = authToken
	cfg.TrustedCIDRs = trustedCIDRs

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

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	apiSrv.SetAuthToken(cfg.AuthToken)
	if err := apiSrv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = apiSrv.Close() })

	webSrv, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	return webSrv, apiSrv, mgr, tmp
}

var routeParamRE = regexp.MustCompile(`\{([^}]+)\}`)

func materializeRoutePattern(pattern string) string {
	return routeParamRE.ReplaceAllStringFunc(pattern, func(tok string) string {
		name := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(tok, "{"), "}"), "...")
		switch name {
		case "subID":
			return "1"
		case "staging_id":
			return "exp_test1"
		case "nonce":
			return "nonce_test1"
		case "linkID":
			return "lnk_test1"
		case "tag":
			return "team/core"
		case "ref":
			return "worker"
		default:
			return "test-id"
		}
	})
}

func TestAllRegisteredV1RoutesRejectUnauthenticatedLoopbackTCP(t *testing.T) {
	for _, tc := range []struct {
		name      string
		authToken string
	}{
		{name: "no_auth_token", authToken: ""},
		{name: "with_auth_token", authToken: "tcp-enum-secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			webSrv, apiSrv, _, _ := setupTCPAuthTestServer(t, tc.authToken, []string{"10.77.0.0/16"})
			h := webSrv.Handler()

			routes := apiSrv.RegisteredRoutes()
			if len(routes) < 60 {
				t.Fatalf("expected >= 60 registered /v1 routes, got %d", len(routes))
			}

			clientAddrs := []string{
				"127.0.0.1:54321",
				"[::1]:54321",
				"10.77.1.9:54321", // explicit trusted_cidrs must NOT bypass /v1 auth either
			}

			for _, rt := range routes {
				concretePath := materializeRoutePattern(rt.Pattern)
				if !strings.HasPrefix(concretePath, "/v1/") {
					t.Fatalf("unexpected non-/v1 route in api.Server: %s %s", rt.Method, rt.Pattern)
				}
				for _, addr := range clientAddrs {
					var body io.Reader
					if rt.Method == http.MethodPost || rt.Method == http.MethodPatch || rt.Method == http.MethodPut {
						body = strings.NewReader(`{}`)
					}
					req := httptest.NewRequest(rt.Method, "http://127.0.0.1:7070"+concretePath, body)
					req.RemoteAddr = addr
					if body != nil {
						req.Header.Set("Content-Type", "application/json")
					}
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					if rec.Code != http.StatusUnauthorized {
						t.Fatalf("unauth TCP %s %s (pattern %s, remote %s): status=%d want 401 (body=%q)",
							rt.Method, concretePath, rt.Pattern, addr, rec.Code, rec.Body.String())
					}
				}
			}

			// Every data-rendering /ui/* route and /ui/login (without nonce) MUST also reject loopback with 401.
			uiProtected := []struct {
				method string
				path   string
			}{
				{http.MethodGet, "/ui/login"},
				{http.MethodGet, "/ui/status"},
				{http.MethodGet, "/ui/sessions-list"},
				{http.MethodPost, "/ui/sessions/create"},
				{http.MethodPost, "/ui/sessions/s1/send"},
				{http.MethodPost, "/ui/sessions/s1/read"},
				{http.MethodPost, "/ui/sessions/s1/archive"},
				{http.MethodPost, "/ui/sessions/s1/schedules"},
				{http.MethodDelete, "/ui/schedules/sch1"},
				{http.MethodPost, "/ui/providers/keys"},
				{http.MethodPost, "/ui/agents/a1/exec"},
				{http.MethodPost, "/ui/agents/a1/rewind"},
				{http.MethodPost, "/ui/agents/a1/rewind/undo"},
			}
			for _, u := range uiProtected {
				req := httptest.NewRequest(u.method, "http://127.0.0.1:7070"+u.path, nil)
				req.RemoteAddr = "127.0.0.1:54321"
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("unauth loopback %s %s: status=%d want 401 (body=%q)", u.method, u.path, rec.Code, rec.Body.String())
				}
			}

			// Static assets and zero-data sign-in page stay public without leaking workspace data or minting cookies.
			staticReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/static/topology.js", nil)
			staticReq.RemoteAddr = "127.0.0.1:54321"
			staticRec := httptest.NewRecorder()
			h.ServeHTTP(staticRec, staticReq)
			if staticRec.Code != http.StatusOK {
				t.Fatalf("GET /static/topology.js status=%d want 200", staticRec.Code)
			}

			idxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/", nil)
			idxReq.RemoteAddr = "127.0.0.1:54321"
			idxRec := httptest.NewRecorder()
			h.ServeHTTP(idxRec, idxReq)
			if idxRec.Code != http.StatusOK || len(idxRec.Result().Cookies()) != 0 || !strings.Contains(idxRec.Body.String(), "yoke web login") {
				t.Fatalf("unauth GET / must serve zero-data sign-in page with no cookie: code=%d cookies=%v", idxRec.Code, idxRec.Result().Cookies())
			}
		})
	}
}

func TestEncodedSlashInV1PathRejectedBeforeRouting(t *testing.T) {
	const secret = "slash-guard-secret"
	webSrv, _, _, _ := setupTCPAuthTestServer(t, secret, nil)

	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	// Sign in a human browser session so we can test both unauthenticated and authenticated encoded-slash probes.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	nonceResp, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	loginResp, err := browser.Get(ts.URL + nonceResp.LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	m := reCSRF.FindSubmatch(loginBody)
	if len(m) != 2 {
		t.Fatalf("missing CSRF token in signed-in page")
	}
	csrfTok := string(m[1])
	var uiCookieVal string
	for _, c := range jar.Cookies(loginResp.Request.URL) {
		if c.Name == uiSessionCookieName {
			uiCookieVal = c.Value
		}
	}

	rawPaths := []struct {
		method  string
		rawPath string
	}{
		{http.MethodPost, "/v1/agents/a%2Fb/wake"},
		{http.MethodPost, "/v1/agents/a%2fb/exec"},
		{http.MethodGet, "/v1/agents/a%2Fb"},
		{http.MethodGet, "/v1/sessions/s%2F1"},
		{http.MethodPost, "/v1/sessions/s%2f1/submissions"},
		{http.MethodPost, "/v1/sessions/s%2F1/export"},
		{http.MethodPost, "/v1%2Fagents/a/wake"},
	}

	// Send real raw HTTP/1.1 requests over TCP so Go's http.Client never rewrites RequestURI.
	hostAddr := strings.TrimPrefix(ts.URL, "http://")
	sendRaw := func(t *testing.T, method, rawURI string, headers []string) int {
		t.Helper()
		conn, err := net.Dial("tcp", hostAddr)
		if err != nil {
			t.Fatalf("dial %s: %v", hostAddr, err)
		}
		defer conn.Close()
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", method, rawURI, hostAddr))
		for _, hdr := range headers {
			sb.WriteString(hdr + "\r\n")
		}
		if method == http.MethodPost {
			sb.WriteString("Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
		} else {
			sb.WriteString("\r\n")
		}
		if _, err := io.WriteString(conn, sb.String()); err != nil {
			t.Fatalf("write raw request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read raw response for %s %s: %v", method, rawURI, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	for _, tc := range rawPaths {
		// Unauthenticated -> 400 Bad Request (before auth & routing)
		if code := sendRaw(t, tc.method, tc.rawPath, nil); code != http.StatusBadRequest {
			t.Fatalf("unauth raw %s %s: status=%d want 400", tc.method, tc.rawPath, code)
		}
		// Valid Bearer -> STILL 400 Bad Request (never reaches inner mux)
		if code := sendRaw(t, tc.method, tc.rawPath, []string{"Authorization: Bearer " + secret}); code != http.StatusBadRequest {
			t.Fatalf("bearer raw %s %s: status=%d want 400", tc.method, tc.rawPath, code)
		}
		// Valid UI cookie + CSRF -> STILL 400 Bad Request
		if code := sendRaw(t, tc.method, tc.rawPath, []string{
			"Cookie: " + uiSessionCookieName + "=" + uiCookieVal,
			"X-Yoke-UI-CSRF: " + csrfTok,
		}); code != http.StatusBadRequest {
			t.Fatalf("cookie+csrf raw %s %s: status=%d want 400", tc.method, tc.rawPath, code)
		}
	}

	// Legitimate encoded slash inside a query parameter (NOT path) must still be accepted with valid auth.
	if code := sendRaw(t, http.MethodGet, "/v1/sessions?cwd=%2Ftmp%2Fdemo", []string{"Authorization: Bearer " + secret}); code != http.StatusOK {
		t.Fatalf("legitimate query %%2F GET /v1/sessions?cwd=%%2Ftmp%%2Fdemo: status=%d want 200", code)
	}
}

func TestTCPV1UISessionCookieAndCSRF(t *testing.T) {
	const secret = "cookie-csrf-secret"
	webSrv, _, _, tmp := setupTCPAuthTestServer(t, secret, nil)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	// Mint and consume one-time login nonce via browser cookie jar.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	nonceResp, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	loginResp, err := browser.Get(ts.URL + nonceResp.LoginPath)
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: resp=%v err=%v", loginResp, err)
	}
	body, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()

	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	m := reCSRF.FindSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("missing window.YOKE_UI_CSRF in rendered page")
	}
	csrfTok := string(m[1])

	// 1. Safe GET /v1/sessions works with UI session cookie alone (no CSRF header needed).
	getResp, err := browser.Get(ts.URL + "/v1/sessions")
	if err != nil {
		t.Fatal(err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("signed-in GET /v1/sessions = %d, want 200", getResp.StatusCode)
	}

	// 2. POST /v1/sessions with cookie and MISSING or WRONG X-Yoke-UI-CSRF -> 401 Unauthorized.
	for _, badCSRF := range []string{"", "wrong-csrf-header"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/sessions", strings.NewReader(`{"id":"csrf-fail","title":"Should Fail","cwd":"`+tmp+`"}`))
		req.Header.Set("Content-Type", "application/json")
		if badCSRF != "" {
			req.Header.Set("X-Yoke-UI-CSRF", badCSRF)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("POST /v1/sessions with csrf=%q = %d, want 401", badCSRF, resp.StatusCode)
		}
	}

	// 3. POST /v1/sessions with cookie and VALID X-Yoke-UI-CSRF -> 201 Created!
	createReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/sessions", strings.NewReader(`{"id":"csrf-ok","title":"Browser Created","cwd":"`+tmp+`"}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-Yoke-UI-CSRF", csrfTok)
	createResp, err := browser.Do(createReq)
	if err != nil {
		t.Fatal(err)
	}
	createBody, _ := io.ReadAll(createResp.Body)
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/sessions with valid cookie+CSRF = %d (%s), want 201", createResp.StatusCode, string(createBody))
	}

	// 4. PATCH /v1/sessions/csrf-ok without CSRF -> 401; with valid CSRF -> 200!
	patchBad, _ := http.NewRequest(http.MethodPatch, ts.URL+"/v1/sessions/csrf-ok", strings.NewReader(`{"title":"No CSRF"}`))
	patchBad.Header.Set("Content-Type", "application/json")
	pBadResp, err := browser.Do(patchBad)
	if err != nil {
		t.Fatal(err)
	}
	_ = pBadResp.Body.Close()
	if pBadResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("PATCH /v1/sessions/csrf-ok without CSRF = %d, want 401", pBadResp.StatusCode)
	}

	patchGood, _ := http.NewRequest(http.MethodPatch, ts.URL+"/v1/sessions/csrf-ok", strings.NewReader(`{"title":"Renamed With CSRF"}`))
	patchGood.Header.Set("Content-Type", "application/json")
	patchGood.Header.Set("X-Yoke-UI-CSRF", csrfTok)
	pGoodResp, err := browser.Do(patchGood)
	if err != nil {
		t.Fatal(err)
	}
	_ = pGoodResp.Body.Close()
	if pGoodResp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /v1/sessions/csrf-ok with valid CSRF = %d, want 200", pGoodResp.StatusCode)
	}

	// 5. Strict Bearer routes MUST STILL reject UI session cookie + CSRF with 401!
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/v1/approvals/fake-nonce", `{"decision":"allow"}`},
		{http.MethodPost, "/v1/agents/agt_1/exec", `{"command":"id"}`},
		{http.MethodPost, "/v1/schedules", `{"name":"s","session_id":"csrf-ok","every_sec":300,"prompt":"hi"}`},
		{http.MethodPost, "/v1/web/login-nonce", `{}`},
	} {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Yoke-UI-CSRF", csrfTok)
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("strict Bearer route %s %s with cookie+CSRF = %d, want 401", tc.method, tc.path, resp.StatusCode)
		}
	}
}

func TestTCPV1AgentPrincipalWithCookieGets403(t *testing.T) {
	webSrv, _, mgr, tmp := setupTCPAuthTestServer(t, "admin-secret", nil)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	ownerA := authz.DaemonOwner()
	ownerB := "local:uid=888888"
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID: "ses-agent-own", Title: "Own Session", Cwd: tmp, OwnerPrincipal: ownerA,
	}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID: "ses-agent-other", Title: "Other Owner Secret", Cwd: tmp, OwnerPrincipal: ownerB, Visibility: "private",
	}, false); err != nil {
		t.Fatal(err)
	}

	agentTok := agentproc.GenerateToken()
	agentproc.RegisterToken(agentTok, "ses-agent-own")
	t.Cleanup(func() { agentproc.UnregisterToken(agentTok) })

	// Sign in a legitimate human browser session.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	nonceResp, err := webSrv.MintLoginNonce(ownerA)
	if err != nil {
		t.Fatal(err)
	}
	loginResp, err := browser.Get(ts.URL + nonceResp.LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	csrfTok := string(reCSRF.FindSubmatch(loginBody)[1])

	// 1. Agent principal presenting the human UI session cookie (via X-Yoke-Agent-Token,
	//    X-Yoke-Agent-Process, or minted agent Bearer) MUST get 403 Forbidden!
	agentHeaders := []struct {
		name string
		key  string
		val  string
	}{
		{name: "header_agent_token", key: api.HeaderAgentToken, val: agentTok},
		{name: "header_agent_process", key: api.HeaderAgentProcess, val: "1"},
		{name: "bearer_agent_token", key: "Authorization", val: "Bearer " + agentTok},
	}
	for _, ah := range agentHeaders {
		for _, tc := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodGet, "/v1/sessions", ""},
			{http.MethodPost, "/v1/sessions", `{"id":"pwn","title":"pwn","cwd":"` + tmp + `"}`},
			{http.MethodGet, "/v1/agents", ""},
			{http.MethodGet, "/ui/status", ""},
		} {
			req, _ := http.NewRequest(tc.method, ts.URL+tc.path, strings.NewReader(tc.body))
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			req.Header.Set("X-Yoke-UI-CSRF", csrfTok)
			req.Header.Set(ah.key, ah.val)
			resp, err := browser.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("agent (%s) with UI cookie on %s %s = %d, want 403", ah.name, tc.method, tc.path, resp.StatusCode)
			}
		}
	}

	// 2. Agent principal presenting ONLY its minted Bearer token (NO cookie) works per agent ownership rules!
	agReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/sessions", nil)
	agReq.Header.Set("Authorization", "Bearer "+agentTok)
	agResp, err := http.DefaultClient.Do(agReq)
	if err != nil {
		t.Fatal(err)
	}
	agBody, _ := io.ReadAll(agResp.Body)
	_ = agResp.Body.Close()
	if agResp.StatusCode != http.StatusOK {
		t.Fatalf("agent Bearer (no cookie) GET /v1/sessions = %d (%s), want 200", agResp.StatusCode, string(agBody))
	}
	var rows []store.SessionIndexRow
	if err := json.Unmarshal(agBody, &rows); err != nil {
		t.Fatalf("decode sessions: %v", err)
	}
	sawOwn := false
	for _, r := range rows {
		if r.ID == "ses-agent-own" {
			sawOwn = true
		}
		if r.ID == "ses-agent-other" {
			t.Fatalf("agent Bearer leaked cross-owner private session ses-agent-other")
		}
	}
	if !sawOwn {
		t.Fatalf("agent Bearer did not see own session ses-agent-own: %+v", rows)
	}
}

func TestTCPV1ValidBearerWorksAndUnixSocketNeedsNoToken(t *testing.T) {
	const secret = "valid-bearer-secret"
	webSrv, _, _, tmp := setupTCPAuthTestServer(t, secret, nil)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	// 1. Valid Bearer works on TCP GET and POST /v1/sessions.
	tcpCli := api.NewRemoteClient(ts.URL, secret)
	created, err := tcpCli.CreateSession(context.Background(), sessionmanager.CreateSessionReq{
		ID:    "tcp-bearer-sess",
		Title: "Created via Bearer",
		Cwd:   tmp,
	})
	if err != nil || created.ID != "tcp-bearer-sess" {
		t.Fatalf("TCP Bearer CreateSession failed: meta=%+v err=%v", created, err)
	}
	rows, err := tcpCli.ListSessions(context.Background(), false)
	if err != nil || len(rows) != 1 || rows[0].ID != "tcp-bearer-sess" {
		t.Fatalf("TCP Bearer ListSessions failed: rows=%+v err=%v", rows, err)
	}

	// 2. Unix socket continues working with NO token at all.
	unixCli := api.NewClient(webSrv.cfg.SocketPath)
	unixCreated, err := unixCli.CreateSession(context.Background(), sessionmanager.CreateSessionReq{
		ID:    "unix-no-token-sess",
		Title: "Created via Unix Socket",
		Cwd:   tmp,
	})
	if err != nil || unixCreated.ID != "unix-no-token-sess" {
		t.Fatalf("Unix socket CreateSession failed: meta=%+v err=%v", unixCreated, err)
	}
	unixRows, err := unixCli.ListSessions(context.Background(), false)
	if err != nil || len(unixRows) != 2 {
		t.Fatalf("Unix socket ListSessions failed: rows=%+v err=%v", unixRows, err)
	}
}

func TestWebUITemplateNonGetV1FetchesSendCSRF(t *testing.T) {
	raw, err := templateFS.ReadFile("templates/index.html")
	if err != nil {
		t.Fatalf("ReadFile templates/index.html: %v", err)
	}
	src := string(raw)

	// Every non-GET fetch(...) call in index.html must include yokeCSRFHeaders or X-Yoke-UI-CSRF.
	reFetch := regexp.MustCompile(`(?s)fetch\(([^;]{0,400})\)`)
	matches := reFetch.FindAllStringSubmatch(src, -1)
	if len(matches) < 15 {
		t.Fatalf("expected >= 15 fetch calls in index.html, found %d", len(matches))
	}
	for _, m := range matches {
		call := m[1]
		isMutation := strings.Contains(call, "POST") || strings.Contains(call, "PATCH") ||
			strings.Contains(call, "PUT") || strings.Contains(call, "DELETE")
		if !isMutation {
			continue
		}
		if !strings.Contains(call, "yokeCSRFHeaders") && !strings.Contains(call, "X-Yoke-UI-CSRF") {
			t.Fatalf("non-GET fetch in index.html missing CSRF header: %q", call)
		}
	}

	// Every POST <form> in index.html must include hidden ui_csrf input.
	reForm := regexp.MustCompile(`(?s)<form\b[^>]*method="POST"[^>]*>.*?</form>`)
	forms := reForm.FindAllString(src, -1)
	if len(forms) < 3 {
		t.Fatalf("expected >= 3 POST forms in index.html, found %d", len(forms))
	}
	for i, f := range forms {
		if !strings.Contains(f, `name="ui_csrf"`) {
			t.Fatalf("POST form #%d in index.html missing hidden ui_csrf input", i)
		}
	}
}

func sendRawHTTP11(t *testing.T, hostAddr, method, rawURI string, headers []string) int {
	t.Helper()
	conn, err := net.Dial("tcp", hostAddr)
	if err != nil {
		t.Fatalf("dial %s: %v", hostAddr, err)
	}
	defer conn.Close()
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", method, rawURI, hostAddr))
	for _, hdr := range headers {
		sb.WriteString(hdr + "\r\n")
	}
	if method == http.MethodPost || method == http.MethodPatch || method == http.MethodPut {
		sb.WriteString("Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
	} else {
		sb.WriteString("\r\n")
	}
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		t.Fatalf("write raw request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read raw response for %s %s: %v", method, rawURI, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestEncodedDotBypassBlockedPreAuthAndAtMatchedRoute(t *testing.T) {
	const secret = "dot-guard-secret"
	webSrv, apiSrv, mgr, tmp := setupTCPAuthTestServer(t, secret, nil)

	owner := authz.DaemonOwner()
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID: "ses-dot-agent", Title: "Dot Agent", Cwd: tmp, OwnerPrincipal: owner,
	}, false); err != nil {
		t.Fatal(err)
	}
	agentTok := agentproc.GenerateToken()
	agentproc.RegisterToken(agentTok, "ses-dot-agent")
	t.Cleanup(func() { agentproc.UnregisterToken(agentTok) })

	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	// Sign in a human browser session to obtain a valid UI cookie + CSRF token.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	nonceResp, err := webSrv.MintLoginNonce(owner)
	if err != nil {
		t.Fatal(err)
	}
	loginResp, err := browser.Get(ts.URL + nonceResp.LoginPath)
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: resp=%v err=%v", loginResp, err)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	csrfTok := string(reCSRF.FindSubmatch(loginBody)[1])
	var uiCookieVal string
	for _, c := range jar.Cookies(loginResp.Request.URL) {
		if c.Name == uiSessionCookieName {
			uiCookieVal = c.Value
		}
	}

	// Build encoded-dot probe variants for explicit regression targets AND every strict route.
	type probe struct {
		method  string
		rawPath string
	}
	probes := []probe{
		{http.MethodDelete, "/v1/schedules/%2e%2e"},
		{http.MethodDelete, "/v1/schedules/%2E%2E"},
		{http.MethodDelete, "/v1/schedules/.%2e"},
		{http.MethodDelete, "/v1/schedules/%2e."},
		{http.MethodDelete, "/v1/schedules/%2e"},
		{http.MethodPost, "/v1/approvals/%2e%2e"},
		{http.MethodPost, "/v1/approvals/%2e"},
		{http.MethodGet, "/%2e/v1/approvals"},
		{http.MethodGet, "/a/%2e%2e/v1/schedules"},
	}

	var strictRoutes []api.Route
	for _, rt := range apiSrv.RegisteredRoutes() {
		if !rt.StrictTCPBearer {
			continue
		}
		strictRoutes = append(strictRoutes, rt)
		if routeParamRE.MatchString(rt.Pattern) {
			for _, dotSeg := range []string{"%2e%2e", "%2E%2E", "%2e"} {
				p := routeParamRE.ReplaceAllString(rt.Pattern, dotSeg)
				probes = append(probes, probe{rt.Method, p})
			}
		} else {
			probes = append(probes,
				probe{rt.Method, "/%2e" + rt.Pattern},
				probe{rt.Method, rt.Pattern + "/%2e%2e"},
			)
		}
	}
	if len(strictRoutes) < 10 {
		t.Fatalf("expected >= 10 strict routes in RegisteredRoutes(), got %d", len(strictRoutes))
	}

	hostAddr := strings.TrimPrefix(ts.URL, "http://")
	credSets := []struct {
		name    string
		headers []string
	}{
		{name: "unauth", headers: nil},
		{name: "admin_bearer", headers: []string{"Authorization: Bearer " + secret}},
		{name: "agent_bearer", headers: []string{"Authorization: Bearer " + agentTok}},
		{name: "human_cookie_csrf", headers: []string{
			"Cookie: " + uiSessionCookieName + "=" + uiCookieVal,
			"X-Yoke-UI-CSRF: " + csrfTok,
		}},
	}

	// 1. Pre-auth guard MUST reject every encoded-dot /v1/ path with 400 Bad Request.
	for _, pr := range probes {
		for _, cs := range credSets {
			if code := sendRawHTTP11(t, hostAddr, pr.method, pr.rawPath, cs.headers); code != http.StatusBadRequest {
				t.Fatalf("pre-auth %s %s (%s): status=%d want 400", pr.method, pr.rawPath, cs.name, code)
			}
		}
	}

	// Legitimate literal dot in path and %2e in query param MUST NOT get 400.
	if code := sendRawHTTP11(t, hostAddr, http.MethodGet, "/v1/sessions?q=%2e%2e", []string{"Authorization: Bearer " + secret}); code != http.StatusOK {
		t.Fatalf("query %%2e GET /v1/sessions?q=%%2e%%2e: status=%d want 200", code)
	}
	if code := sendRawHTTP11(t, hostAddr, http.MethodGet, "/v1/sessions/my.dotted.id", []string{"Authorization: Bearer " + secret}); code == http.StatusBadRequest {
		t.Fatalf("literal dot path GET /v1/sessions/my.dotted.id unexpectedly returned 400")
	}

	// 2. Structural defense: invoke api.Server.Handler() DIRECTLY (bypassing hostAndPreAuthGuard)
	//    with TCP PeerInfo{AuthenticatedBearer: false} on every strict route (including %2e%2e/%2e
	//    escaped path variants). Matched-route StrictTCPBearer enforcement MUST return 401!
	apiH := apiSrv.Handler()
	invokeDirectMux := func(method, rawTarget, bearer string) int {
		var body io.Reader
		if method == http.MethodPost || method == http.MethodPatch || method == http.MethodPut {
			body = strings.NewReader(`{}`)
		}
		req := httptest.NewRequest(method, "http://127.0.0.1:7070"+rawTarget, body)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		req = req.WithContext(api.WithPeerInfo(req.Context(), api.PeerInfo{
			Transport:           "tcp",
			UID:                 -1,
			GID:                 -1,
			RemoteAddr:          "127.0.0.1:54321",
			AuthenticatedBearer: false,
		}))
		rec := httptest.NewRecorder()
		apiH.ServeHTTP(rec, req)
		return rec.Code
	}

	for _, rt := range strictRoutes {
		targets := []string{materializeRoutePattern(rt.Pattern)}
		if routeParamRE.MatchString(rt.Pattern) {
			targets = append(targets,
				routeParamRE.ReplaceAllString(rt.Pattern, "%2e%2e"),
				routeParamRE.ReplaceAllString(rt.Pattern, "%2e"),
			)
		}
		for _, target := range targets {
			// Human cookie (no admin bearer) -> 401
			if code := invokeDirectMux(rt.Method, target, ""); code != http.StatusUnauthorized {
				t.Fatalf("direct mux %s %s (pattern %s, no bearer): status=%d want 401", rt.Method, target, rt.Pattern, code)
			}
			// Agent bearer token -> 401
			if code := invokeDirectMux(rt.Method, target, agentTok); code != http.StatusUnauthorized {
				t.Fatalf("direct mux %s %s (pattern %s, agent bearer): status=%d want 401", rt.Method, target, rt.Pattern, code)
			}
		}
	}

	// Non-strict GET /v1/agents/{id}/rewind-points must NOT be rejected with 401 by the strict wrapper.
	if code := invokeDirectMux(http.MethodGet, "/v1/agents/test-id/rewind-points", agentTok); code == http.StatusUnauthorized {
		t.Fatalf("direct mux GET /v1/agents/test-id/rewind-points unexpectedly returned 401")
	}
}

func TestRemoteDisallowedCheckedBeforeSessionCookieWhenNoAuthToken(t *testing.T) {
	// Listen on non-loopback address with auth_token unset and no trusted_cidrs.
	webSrv, _, _, tmp := setupTCPAuthTestServer(t, "", nil)
	webSrv.cfg.ListenAddr = "0.0.0.0:7070"
	webSrv.loopbackListen = false
	h := webSrv.Handler()

	// Mint a legitimate UI session cookie via loopback.
	nonceResp, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	loginReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070"+nonceResp.LoginPath, nil)
	loginReq.RemoteAddr = "127.0.0.1:54321"
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther || len(loginRec.Result().Cookies()) == 0 {
		t.Fatalf("loopback login failed: code=%d cookies=%v", loginRec.Code, loginRec.Result().Cookies())
	}
	uiCookie := loginRec.Result().Cookies()[0]

	// Verify the cookie genuinely works from loopback and grab its CSRF token.
	idxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/", nil)
	idxReq.RemoteAddr = "127.0.0.1:54321"
	idxReq.AddCookie(uiCookie)
	idxRec := httptest.NewRecorder()
	h.ServeHTTP(idxRec, idxReq)
	if idxRec.Code != http.StatusOK {
		t.Fatalf("loopback GET / with valid cookie = %d, want 200", idxRec.Code)
	}
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	m := reCSRF.FindSubmatch(idxRec.Body.Bytes())
	if len(m) != 2 {
		t.Fatalf("missing CSRF token on signed-in loopback page")
	}
	csrfTok := string(m[1])

	// Now present the SAME valid session cookie + CSRF token from a non-loopback IP.
	// Because auth_token is unset, remoteDisallowed MUST refuse with 403 BEFORE accepting the cookie.
	cases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/", ""},
		{http.MethodGet, "/ui/status", ""},
		{http.MethodGet, "/ui/sessions-list", ""},
		{http.MethodGet, "/ui/login", ""},
		{http.MethodGet, "/static/topology.js", ""},
		{http.MethodPost, "/ui/sessions/create", "title=stolen&cwd=" + tmp},
		{http.MethodGet, "/v1/sessions", ""},
		{http.MethodPost, "/v1/sessions", `{"id":"stolen","title":"Stolen","cwd":"` + tmp + `"}`},
	}
	for _, tc := range cases {
		var rdr io.Reader
		if tc.body != "" {
			rdr = strings.NewReader(tc.body)
		}
		req := httptest.NewRequest(tc.method, "http://127.0.0.1:7070"+tc.path, rdr)
		req.RemoteAddr = "198.51.100.7:54321"
		req.AddCookie(uiCookie)
		if tc.method == http.MethodPost {
			if strings.HasPrefix(tc.path, "/v1/") {
				req.Header.Set("Content-Type", "application/json")
			} else {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			req.Header.Set("X-Yoke-UI-CSRF", csrfTok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("remote (auth_token unset) with valid cookie on %s %s: status=%d want 403 (body=%q)",
				tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestAgentBearerTokenStrictRoutes401AndWebUI403(t *testing.T) {
	webSrv, apiSrv, mgr, tmp := setupTCPAuthTestServer(t, "admin-bearer-secret", nil)
	h := webSrv.Handler()

	owner := authz.DaemonOwner()
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID: "ses-agent-only", Title: "Agent Owned", Cwd: tmp, OwnerPrincipal: owner,
	}, false); err != nil {
		t.Fatal(err)
	}
	agentTok := agentproc.GenerateToken()
	agentproc.RegisterToken(agentTok, "ses-agent-only")
	t.Cleanup(func() { agentproc.UnregisterToken(agentTok) })

	// 1. Every strict /v1 route MUST reject an agent Bearer token with 401 Unauthorized.
	strictCount := 0
	for _, rt := range apiSrv.RegisteredRoutes() {
		if !rt.StrictTCPBearer {
			continue
		}
		strictCount++
		concretePath := materializeRoutePattern(rt.Pattern)
		var body io.Reader
		if rt.Method == http.MethodPost || rt.Method == http.MethodPatch || rt.Method == http.MethodPut {
			body = strings.NewReader(`{}`)
		}
		req := httptest.NewRequest(rt.Method, "http://127.0.0.1:7070"+concretePath, body)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("Authorization", "Bearer "+agentTok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("agent Bearer on strict route %s %s (pattern %s): status=%d want 401 (body=%q)",
				rt.Method, concretePath, rt.Pattern, rec.Code, rec.Body.String())
		}
	}
	if strictCount < 10 {
		t.Fatalf("expected >= 10 strict routes, tested %d", strictCount)
	}

	// Non-strict GET /v1/agents/{id}/rewind-points must NOT return 401 for an agent Bearer token.
	rpReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/v1/agents/ses-agent-only/rewind-points", nil)
	rpReq.RemoteAddr = "127.0.0.1:54321"
	rpReq.Header.Set("Authorization", "Bearer "+agentTok)
	rpRec := httptest.NewRecorder()
	h.ServeHTTP(rpRec, rpReq)
	if rpRec.Code == http.StatusUnauthorized {
		t.Fatalf("agent Bearer on non-strict GET /v1/agents/ses-agent-only/rewind-points returned 401")
	}

	// 2. Every /ui/* route, /ui/login (with and without valid nonce), and / MUST reject an agent Bearer token with 403 Forbidden.
	freshNonce, err := webSrv.MintLoginNonce(owner)
	if err != nil {
		t.Fatal(err)
	}
	uiRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/ui/login"},
		{http.MethodGet, freshNonce.LoginPath},
		{http.MethodGet, "/ui/status"},
		{http.MethodGet, "/ui/sessions-list"},
		{http.MethodPost, "/ui/sessions/create"},
		{http.MethodPost, "/ui/sessions/ses-agent-only/send"},
		{http.MethodPost, "/ui/sessions/ses-agent-only/read"},
		{http.MethodPost, "/ui/sessions/ses-agent-only/archive"},
		{http.MethodPost, "/ui/sessions/ses-agent-only/schedules"},
		{http.MethodDelete, "/ui/schedules/sch1"},
		{http.MethodPost, "/ui/providers/keys"},
		{http.MethodPost, "/ui/agents/a1/exec"},
		{http.MethodPost, "/ui/agents/a1/rewind"},
		{http.MethodPost, "/ui/agents/a1/rewind/undo"},
	}
	for _, u := range uiRoutes {
		req := httptest.NewRequest(u.method, "http://127.0.0.1:7070"+u.path, nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("Authorization", "Bearer "+agentTok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("agent Bearer on Web UI %s %s: status=%d want 403 (body=%q)", u.method, u.path, rec.Code, rec.Body.String())
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Fatalf("agent Bearer on %s %s must not mint cookies: %v", u.method, u.path, rec.Result().Cookies())
		}
	}
}

func TestMarkReadRequiresPostWithCSRFNotGetQuery(t *testing.T) {
	webSrv, _, mgr, tmp := setupTCPAuthTestServer(t, "read-csrf-secret", nil)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	owner := authz.DaemonOwner()
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID: "ses-unread", Title: "Unread Session", Cwd: tmp, OwnerPrincipal: owner,
	}, false); err != nil {
		t.Fatal(err)
	}
	tr := true
	if _, err := mgr.UpdateSessionMeta("ses-unread", sessionmanager.SessionMetaPatch{Unread: &tr}); err != nil {
		t.Fatal(err)
	}

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	nonceResp, err := webSrv.MintLoginNonce(owner)
	if err != nil {
		t.Fatal(err)
	}
	loginResp, err := browser.Get(ts.URL + nonceResp.LoginPath)
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: resp=%v err=%v", loginResp, err)
	}
	body, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	csrfTok := string(reCSRF.FindSubmatch(body)[1])

	// 1. GET /?session=ses-unread&read=1 MUST NOT mutate Unread state.
	getResp, err := browser.Get(ts.URL + "/?session=ses-unread&read=1")
	if err != nil {
		t.Fatal(err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /?session=ses-unread&read=1 = %d, want 200", getResp.StatusCode)
	}
	row, err := mgr.DaemonStore().GetSessionIndex("ses-unread")
	if err != nil {
		t.Fatal(err)
	}
	if !row.Unread {
		t.Fatalf("GET /?session=ses-unread&read=1 mutated Unread to false; GET must stay read-only")
	}

	// 2. POST /ui/sessions/ses-unread/read without CSRF -> 401, Unread stays true.
	postNoCSRF, _ := http.NewRequest(http.MethodPost, ts.URL+"/ui/sessions/ses-unread/read", nil)
	noCSRFResp, err := browser.Do(postNoCSRF)
	if err != nil {
		t.Fatal(err)
	}
	_ = noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /ui/sessions/ses-unread/read without CSRF = %d, want 401", noCSRFResp.StatusCode)
	}
	row, _ = mgr.DaemonStore().GetSessionIndex("ses-unread")
	if !row.Unread {
		t.Fatalf("Unread cleared despite missing CSRF")
	}

	// 3. POST /ui/sessions/ses-unread/read with valid CSRF -> 204, Unread becomes false.
	postOK, _ := http.NewRequest(http.MethodPost, ts.URL+"/ui/sessions/ses-unread/read", nil)
	postOK.Header.Set("X-Yoke-UI-CSRF", csrfTok)
	okResp, err := browser.Do(postOK)
	if err != nil {
		t.Fatal(err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /ui/sessions/ses-unread/read with valid CSRF = %d, want 204", okResp.StatusCode)
	}
	row, _ = mgr.DaemonStore().GetSessionIndex("ses-unread")
	if row.Unread {
		t.Fatalf("expected POST /ui/sessions/ses-unread/read to clear Unread")
	}
}

func TestWebAndAPIShareSingleAuthTokenSource(t *testing.T) {
	// Whitespace-only cfg.AuthToken must be treated as unset consistently across both
	// remoteDisallowed and api.Server's strict-Bearer wrapper.
	webSrv, apiSrv, _, _ := setupTCPAuthTestServer(t, "   ", nil)
	webSrv.cfg.ListenAddr = "0.0.0.0:7070"
	webSrv.loopbackListen = false
	h := webSrv.Handler()

	// Untrusted remote IP must get 403 from remoteDisallowed when token is blank/whitespace.
	reqRemote := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/v1/schedules", nil)
	reqRemote.RemoteAddr = "203.0.113.10:40000"
	recRemote := httptest.NewRecorder()
	h.ServeHTTP(recRemote, reqRemote)
	if recRemote.Code != http.StatusForbidden {
		t.Fatalf("whitespace auth_token remote IP status=%d, want 403", recRemote.Code)
	}

	// Loopback strict-Bearer route without Bearer must get 401.
	reqLocal := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/v1/schedules", nil)
	reqLocal.RemoteAddr = "127.0.0.1:40001"
	recLocal := httptest.NewRecorder()
	h.ServeHTTP(recLocal, reqLocal)
	if recLocal.Code != http.StatusUnauthorized {
		t.Fatalf("whitespace auth_token loopback /v1/schedules status=%d, want 401", recLocal.Code)
	}

	// Updating the single source via apiSrv.SetAuthToken must take effect simultaneously
	// in both web.Server (remoteDisallowed + checkTCPBearer) and api.Server (strict-Bearer).
	apiSrv.SetAuthToken("single-source-tok-987")

	reqRemoteAuth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/v1/schedules", nil)
	reqRemoteAuth.RemoteAddr = "203.0.113.10:40002"
	reqRemoteAuth.Header.Set("Authorization", "Bearer single-source-tok-987")
	recRemoteAuth := httptest.NewRecorder()
	h.ServeHTTP(recRemoteAuth, reqRemoteAuth)
	if recRemoteAuth.Code != http.StatusOK {
		t.Fatalf("single-source updated token remote /v1/schedules status=%d body=%q, want 200", recRemoteAuth.Code, recRemoteAuth.Body.String())
	}

	// Clearing the single source reverts remoteDisallowed back to 403 immediately.
	apiSrv.SetAuthToken("")
	reqRemoteCleared := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/v1/schedules", nil)
	reqRemoteCleared.RemoteAddr = "203.0.113.10:40003"
	reqRemoteCleared.Header.Set("Authorization", "Bearer single-source-tok-987")
	recRemoteCleared := httptest.NewRecorder()
	h.ServeHTTP(recRemoteCleared, reqRemoteCleared)
	if recRemoteCleared.Code != http.StatusForbidden {
		t.Fatalf("cleared single-source token remote /v1/schedules status=%d, want 403", recRemoteCleared.Code)
	}
}
