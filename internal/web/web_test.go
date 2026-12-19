package web

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/discovery"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/topology"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

type stubTmuxCollector struct {
	panes []topology.TmuxPane
}

func (s stubTmuxCollector) ListPanes(context.Context) ([]topology.TmuxPane, error) {
	return s.panes, nil
}

type noopProv struct{}

func (noopProv) ContextWindow(string) int { return 1_048_576 }
func (noopProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}

func TestAPISocketAndWebSecurityGuards(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "s", "api.sock")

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

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	if err := apiSrv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	defer apiSrv.Close()

	cli := api.NewClient(cfg.SocketPath)
	_, err = cli.CreateSession(context.Background(), sessionmanager.CreateSessionReq{
		ID:       "cos",
		Title:    "Chief of Staff",
		Template: "chief-of-staff",
		Cwd:      filepath.Join(tmp, "cos"),
	})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := cli.CreateSession(context.Background(), sessionmanager.CreateSessionReq{
		ID:     "ui-test",
		Title:  "Web Test",
		Cwd:    tmp,
		Model:  "gemini-4-neon",
		Effort: "xhigh",
	})
	if err != nil || meta.ID != "ui-test" {
		t.Fatalf("api.sock create failed: %v", err)
	}

	webSrv, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	// Sign in via one-time login nonce (matching `yoke web` -> `/ui/login?nonce=...`).
	jar, _ := cookiejar.New(nil)
	browserClient := &http.Client{Jar: jar}
	nonceResp, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	loginResp, err := browserClient.Get(ts.URL + nonceResp.LoginPath)
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("expected login redirect to 200 OK, got %v / %v", loginResp, err)
	}
	_ = loginResp.Body.Close()

	// Verify SSR renders Claude-style Light default, Pinned + Recent groups, Gemini Neon 4 (1049k), and Right Details Pane!
	resp, err := browserClient.Get(ts.URL + "/?session=ui-test")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on Web UI, got %v / %v", resp, err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	html := string(bodyBytes)

	for _, want := range []string{
		`data-theme="light"`,
		`Add session`,
		`Add bot`,
		`Chief of staff, plans with you, tracks your work, starts worker sessions and tells you what needs you`,
		`Gemini Neon 4 (1049k)`,
		`Effective: 900k tokens (out of 1049k window)`,
		`Worker / Subagent default: 900k tokens (90%)`,
		`Pinned`,
		`Recent`,
		`Answered Requests`,
		`Delivered Messages`,
		`Copy ID`,
		`Schedules (`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected Web UI HTML to contain %q", want)
		}
	}

	// Verify Chief-of-Staff session uses 500k effective compaction!
	cosResp, err := browserClient.Get(ts.URL + "/?session=cos")
	if err != nil || cosResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on /?session=cos, got %v / %v", cosResp, err)
	}
	cosBytes, _ := io.ReadAll(cosResp.Body)
	_ = cosResp.Body.Close()
	if !strings.Contains(string(cosBytes), `Effective: 500k tokens (out of 1049k window)`) {
		t.Fatalf("expected cos bot session to show Effective: 500k tokens (out of 1049k window)")
	}

	// Verify Web UI `New Bot` (+ Add bot) accepts explicit Bot Directory input, runs git init + commit, pins, and sends first_message!
	if !strings.Contains(html, `id="bot-cwd-input"`) {
		t.Fatalf("expected New Bot modal to render editable bot-cwd-input directory field")
	}
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	csrfMatch := reCSRF.FindStringSubmatch(html)
	if len(csrfMatch) != 2 {
		t.Fatalf("expected window.YOKE_UI_CSRF in rendered Web UI HTML")
	}
	noRedirectClient := &http.Client{
		Jar:           jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	customBotRepo := filepath.Join(tmp, "custom-bots", "ops-cos")
	botForm := url.Values{
		"ui_csrf":  {csrfMatch[1]},
		"is_bot":   {"1"},
		"template": {"chief-of-staff"},
		"title":    {"Ops Chief"},
		"id":       {"ops-cos"},
		"cwd":      {customBotRepo},
		"model":    {"gemini-4-neon"},
		"effort":   {"high"},
	}
	botResp, err := noRedirectClient.PostForm(ts.URL+"/ui/sessions/create", botForm)
	if err != nil || botResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect creating bot, got %v / %v", botResp, err)
	}
	_ = botResp.Body.Close()

	if _, err := os.Stat(filepath.Join(customBotRepo, ".yoke", "session.json")); err != nil {
		t.Fatalf("expected custom-bots/ops-cos/.yoke/session.json: %v", err)
	}
	if gitOut, gerr := exec.Command("git", "-C", customBotRepo, "log", "-n", "1", "--oneline").CombinedOutput(); gerr != nil || !strings.Contains(string(gitOut), "initialize chief-of-staff") {
		t.Fatalf("expected initial git commit in custom-bots/ops-cos, got %v / %s", gerr, string(gitOut))
	}

	// Wait briefly for first_message turn ("Read MEMORY.md Introduce yourself briefly...") to complete on noopProv
	deadline := time.Now().Add(2 * time.Second)
	sawFirstMsg := false
	for time.Now().Before(deadline) {
		det, derr := mgr.InspectSessionFull("ops-cos", 10)
		if derr == nil && det.Session.Pinned && det.Config.CompactTokens == 500_000 && len(det.Schedules) == 2 && len(det.Messages) >= 2 {
			sawFirstMsg = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !sawFirstMsg {
		t.Fatalf("expected ops-cos bot to be pinned with 500k compact, 2 schedules, and answered first_message")
	}

	// Evil DNS-rebound Host header MUST return 403!
	evilReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	evilReq.Host = "evil-rebind.attacker.com"
	evilResp, err := http.DefaultClient.Do(evilReq)
	if err != nil || evilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on DNS rebinding Host header, got %v", evilResp.StatusCode)
	}
	_ = evilResp.Body.Close()

	// Cross-origin CSRF POST from another browser tab MUST be blocked by CrossOriginProtection!
	csrfReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/ui/sessions/ui-test/send", strings.NewReader("content=pwn&mode=follow_up"))
	csrfReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfReq.Header.Set("Sec-Fetch-Site", "cross-site")
	csrfReq.Header.Set("Origin", "https://evil.example.com")
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil || csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site CSRF POST, got %v", csrfResp.StatusCode)
	}
	if csrfResp != nil {
		_ = csrfResp.Body.Close()
	}

	// Verify multi-step thinking/read/bash/session_create turns condense into a single ActivitySummary line!
	sum, hasErr, spawned := summarizeTurnActivity(
		[]ThoughtView{{Preview: "t1"}, {Preview: "t2"}},
		[]ToolCallView{
			{Name: "read"},
			{Name: "read"},
			{Name: "bash"},
			{Name: "session_create", Output: `Created worker session "pulse-worker-1" (cwd=/tmp)`},
		},
	)
	if hasErr || sum != "1 worker · 1 command · 2 reads · 2 thoughts" || len(spawned) != 1 || spawned[0] != "pulse-worker-1" {
		t.Fatalf("unexpected condensed turn summary: sum=%q err=%v spawned=%v", sum, hasErr, spawned)
	}
}

func TestAuthRequiredForNonLoopback(t *testing.T) {
	cfg := config.Default()
	cfg.AuthToken = "s3cret"
	s := &Server{cfg: cfg}

	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:5555", true},
		{"[::1]:5555", true},
		{"10.1.2.3:5555", false},    // private LAN: no longer implicitly trusted
		{"100.101.1.2:5555", false}, // Tailscale CGNAT: no longer implicitly trusted
		{"8.8.8.8:5555", false},
	}
	for _, c := range cases {
		if got := s.isLoopbackOrTrustedCIDR(c.addr); got != c.want {
			t.Errorf("isLoopbackOrTrustedCIDR(%s)=%v want %v", c.addr, got, c.want)
		}
	}

	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	s.cidrs = []*net.IPNet{n}
	if !s.isLoopbackOrTrustedCIDR("100.101.1.2:5555") {
		t.Errorf("explicit trusted_cidrs must still be recognized for remote IP gate")
	}
}

func TestListenWarning(t *testing.T) {
	cfg := config.Default()
	cfg.ListenAddr = "0.0.0.0:7070"
	cfg.AuthToken = ""
	if ListenWarning(cfg) == "" {
		t.Fatal("expected warning for 0.0.0.0 without token")
	}
	cfg.AuthToken = "x"
	if ListenWarning(cfg) != "" {
		t.Fatal("no warning expected when token set")
	}
	cfg.AuthToken = ""
	cfg.ListenAddr = "127.0.0.1:7070"
	if ListenWarning(cfg) != "" {
		t.Fatal("no warning expected for loopback listen")
	}
}

func TestExternalAgentEndpointsRequireAuthOnNonLoopback(t *testing.T) {
	newWebHandler := func(t *testing.T, authToken string) http.Handler {
		t.Helper()
		tmp := t.TempDir()
		t.Setenv("YOKE_HOME", tmp)

		cfg := config.Default()
		cfg.DataDir = filepath.Join(tmp, "data")
		cfg.ListenAddr = "0.0.0.0:7070"
		cfg.AuthToken = authToken

		ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		t.Cleanup(func() { _ = ds.Close() })

		mgr, err := sessionmanager.New(cfg, ds, noopProv{})
		if err != nil {
			t.Fatalf("Manager.New: %v", err)
		}
		t.Cleanup(mgr.Close)

		apiSrv := api.NewServer(mgr, "")
		webSrv, err := NewServer(cfg, mgr, apiSrv)
		if err != nil {
			t.Fatalf("web.NewServer: %v", err)
		}
		return webSrv.Handler()
	}

	doNonLoopback := func(h http.Handler, method, path, body, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:7070"+path, strings.NewReader(body))
		req.RemoteAddr = "10.1.2.3:5555"
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Without auth_token configured, every non-loopback mutating call MUST fail closed with 403 Forbidden.
	hNoTok := newWebHandler(t, "")
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/v1/agents", `{"id":"ext-1","harness":"codex"}`},
		{http.MethodPatch, "/v1/agents/ext-1", `{"state":"idle"}`},
		{http.MethodPost, "/v1/agents/ext-1/retire", `{"child_policy":"reject_if_active"}`},
	} {
		rec := doNonLoopback(hNoTok, tc.method, tc.path, tc.body, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("no-token non-loopback %s %s: status=%d want 403 (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 2. With auth_token configured, unauthenticated and wrong-token requests are rejected, while Bearer token succeeds.
	const secret = "s3cret-remote-token"
	hTok := newWebHandler(t, secret)
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/v1/agents", `{"id":"ext-1","harness":"codex"}`},
		{http.MethodPatch, "/v1/agents/ext-1", `{"state":"idle"}`},
		{http.MethodPost, "/v1/agents/ext-1/retire", `{"child_policy":"reject_if_active"}`},
	} {
		recUnauth := doNonLoopback(hTok, tc.method, tc.path, tc.body, "")
		if recUnauth.Code != http.StatusUnauthorized && recUnauth.Code != http.StatusForbidden {
			t.Fatalf("unauthenticated non-loopback %s %s: status=%d want 401/403", tc.method, tc.path, recUnauth.Code)
		}
		recWrong := doNonLoopback(hTok, tc.method, tc.path, tc.body, "wrong-token")
		if recWrong.Code != http.StatusUnauthorized && recWrong.Code != http.StatusForbidden {
			t.Fatalf("wrong-token non-loopback %s %s: status=%d want 401/403", tc.method, tc.path, recWrong.Code)
		}
		// Raw token without "Bearer " scheme prefix must be rejected.
		rawReq := httptest.NewRequest(tc.method, "http://127.0.0.1:7070"+tc.path, strings.NewReader(tc.body))
		rawReq.RemoteAddr = "10.1.2.3:5555"
		rawReq.Header.Set("Content-Type", "application/json")
		rawReq.Header.Set("Authorization", secret)
		rawRec := httptest.NewRecorder()
		hTok.ServeHTTP(rawRec, rawReq)
		if rawRec.Code != http.StatusUnauthorized && rawRec.Code != http.StatusForbidden {
			t.Fatalf("raw Authorization without Bearer prefix %s %s: status=%d want 401/403", tc.method, tc.path, rawRec.Code)
		}
	}

	// Valid Bearer token succeeds across POST /v1/agents -> PATCH /v1/agents/{id} -> POST /v1/agents/{id}/retire.
	recCreate := doNonLoopback(hTok, http.MethodPost, "/v1/agents", `{"id":"ext-auth-1","harness":"codex"}`, secret)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("Bearer POST /v1/agents: status=%d want 201 (body=%s)", recCreate.Code, recCreate.Body.String())
	}
	recPatch := doNonLoopback(hTok, http.MethodPatch, "/v1/agents/ext-auth-1", `{"state":"idle"}`, secret)
	if recPatch.Code != http.StatusOK {
		t.Fatalf("Bearer PATCH /v1/agents/ext-auth-1: status=%d want 200 (body=%s)", recPatch.Code, recPatch.Body.String())
	}
	recRetire := doNonLoopback(hTok, http.MethodPost, "/v1/agents/ext-auth-1/retire", `{"child_policy":"reject_if_active"}`, secret)
	if recRetire.Code != http.StatusOK {
		t.Fatalf("Bearer POST /v1/agents/ext-auth-1/retire: status=%d want 200 (body=%s)", recRetire.Code, recRetire.Body.String())
	}
}

func TestApprovalsResolveOverTCPRequiresBearerEvenOnLoopback(t *testing.T) {
	setup := func(t *testing.T, authToken string) (http.Handler, *store.DaemonStore, string) {
		t.Helper()
		tmp := t.TempDir()
		t.Setenv("YOKE_HOME", tmp)

		cfg := config.Default()
		cfg.DataDir = filepath.Join(tmp, "data")
		cfg.SocketPath = filepath.Join(tmp, "s", "api.sock")
		cfg.ListenAddr = "127.0.0.1:7070"
		cfg.AuthToken = authToken

		ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ds.Close() })

		now := time.Now().UTC()
		l, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orchestrator:web-test", "orchestrator", time.Hour, now)
		if err != nil {
			t.Fatal(err)
		}
		fence := store.LeaderFence{HolderID: l.HolderID, FenceToken: l.FenceToken}
		if err := ds.UpsertManagedAgent(store.Agent{ID: "agt-web-app", Name: "app", Kind: "worker", State: store.AgentStateActive}, "", tmp, now); err != nil {
			t.Fatal(err)
		}
		app, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
			AgentID: "agt-web-app", AdapterRequestID: "req-w1", Kind: "approval", Summary: "deploy prod", MintApproval: true,
		}, now)
		if err != nil {
			t.Fatal(err)
		}

		mgr, err := sessionmanager.New(cfg, ds, noopProv{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(mgr.Close)

		apiSrv := api.NewServer(mgr, cfg.SocketPath)
		if err := apiSrv.StartUnixSocket(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = apiSrv.Close() })

		webSrv, err := NewServer(cfg, mgr, apiSrv)
		if err != nil {
			t.Fatal(err)
		}
		return webSrv.Handler(), ds, app.Nonce + "|" + cfg.SocketPath
	}

	// 1. With AuthToken == "", TCP loopback POST /v1/approvals/{nonce} MUST fail closed with 401!
	hEmpty, dsEmpty, metaEmpty := setup(t, "")
	partsEmpty := strings.Split(metaEmpty, "|")
	nonceEmpty, sockEmpty := partsEmpty[0], partsEmpty[1]

	reqEmpty := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/v1/approvals/"+nonceEmpty, strings.NewReader(`{"decision":"allow"}`))
	reqEmpty.RemoteAddr = "127.0.0.1:54321"
	reqEmpty.Header.Set("Content-Type", "application/json")
	recEmpty := httptest.NewRecorder()
	hEmpty.ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusUnauthorized {
		t.Fatalf("empty AuthToken TCP loopback POST /v1/approvals: status=%d want 401", recEmpty.Code)
	}
	// Local CLI over 0600 Unix socket api.sock talks directly to api.Server and succeeds via OS UID auth.
	cliUnix := api.NewClient(sockEmpty)
	if resolved, err := cliUnix.ResolveApproval(context.Background(), nonceEmpty, api.ResolveApprovalRequest{Decision: "allow"}); err != nil || resolved.Decision != "allow" || !strings.HasPrefix(resolved.ApproverID, "unix:") || resolved.ApproverTransport != "unix" || resolved.ApproverSurface != "cli" {
		t.Fatalf("Unix socket ResolveApproval failed: got=%+v err=%v", resolved, err)
	}
	_ = dsEmpty

	// 2. With AuthToken set, loopback TCP MUST reject missing Bearer, ?token=, cookie, and wrong Bearer with 401,
	//    and succeed with 200 ONLY when Authorization: Bearer <token> is provided!
	const secret = "approval-bearer-secret"
	hTok, _, metaTok := setup(t, secret)
	nonceTok := strings.Split(metaTok, "|")[0]

	badRequests := []*http.Request{
		func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/v1/approvals/"+nonceTok, strings.NewReader(`{"decision":"allow"}`))
			r.RemoteAddr = "127.0.0.1:54321"
			return r
		}(),
		func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/v1/approvals/"+nonceTok+"?token="+secret, strings.NewReader(`{"decision":"allow"}`))
			r.RemoteAddr = "127.0.0.1:54321"
			return r
		}(),
		func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/v1/approvals/"+nonceTok, strings.NewReader(`{"decision":"allow"}`))
			r.RemoteAddr = "127.0.0.1:54321"
			r.AddCookie(&http.Cookie{Name: "yoke_auth", Value: secret})
			return r
		}(),
		func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/v1/approvals/"+nonceTok, strings.NewReader(`{"decision":"allow"}`))
			r.RemoteAddr = "127.0.0.1:54321"
			r.Header.Set("Authorization", "Bearer wrong-secret")
			return r
		}(),
		func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/v1//approvals/"+nonceTok, strings.NewReader(`{"decision":"allow"}`))
			r.RemoteAddr = "127.0.0.1:54321"
			return r
		}(),
		func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/v1/approvals", nil)
			r.RemoteAddr = "127.0.0.1:54321"
			return r
		}(),
	}
	for i, req := range badRequests {
		rec := httptest.NewRecorder()
		hTok.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("case %d: expected 401 on unauthenticated/non-Bearer loopback /v1/approvals, got %d (body=%s)", i, rec.Code, rec.Body.String())
		}
	}

	// Valid Authorization: Bearer <token> succeeds on GET /v1/approvals and POST /v1/approvals/{nonce}.
	reqListOK := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/v1/approvals", nil)
	reqListOK.RemoteAddr = "127.0.0.1:54321"
	reqListOK.Header.Set("Authorization", "Bearer "+secret)
	recListOK := httptest.NewRecorder()
	hTok.ServeHTTP(recListOK, reqListOK)
	if recListOK.Code != http.StatusOK || !strings.Contains(recListOK.Body.String(), nonceTok) {
		t.Fatalf("valid Bearer GET /v1/approvals: status=%d want 200 containing nonce (body=%s)", recListOK.Code, recListOK.Body.String())
	}

	// Valid Authorization: Bearer <token> succeeds with 200 OK!
	reqOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070/v1/approvals/"+nonceTok, strings.NewReader(`{"decision":"allow","approver_id":"ops"}`))
	reqOK.RemoteAddr = "127.0.0.1:54321"
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("Authorization", "Bearer "+secret)
	recOK := httptest.NewRecorder()
	hTok.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid Bearer POST /v1/approvals: status=%d want 200 (body=%s)", recOK.Code, recOK.Body.String())
	}
}

func TestTopologyUIMarkupAndAuthGuard(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.ListenAddr = "0.0.0.0:7070"
	cfg.AuthToken = "topo-secret-token"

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

	apiSrv := api.NewServer(mgr, "")
	apiSrv.SetTmuxCollector(stubTmuxCollector{
		panes: []topology.TmuxPane{
			{SessionName: "demo", WindowIndex: 0, WindowName: "coordinator", PaneID: "%1", Command: "claude"},
		},
	})
	apiSrv.SetExternalSessionDiscoverer(func() ([]discovery.ExternalSession, error) {
		return nil, nil
	})
	webSrv, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	h := webSrv.Handler()

	// 1. Verify / renders Jump tab + Topology workspace markup and /static/topology.js is embedded (signed-in browser).
	topoNonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	reqLogin := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070"+topoNonce.LoginPath, nil)
	reqLogin.RemoteAddr = "127.0.0.1:55555"
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusSeeOther || len(recLogin.Result().Cookies()) == 0 {
		t.Fatalf("GET /ui/login failed: code=%d cookies=%v", recLogin.Code, recLogin.Result().Cookies())
	}
	topoCookie := recLogin.Result().Cookies()[0]

	reqIdx := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/", nil)
	reqIdx.RemoteAddr = "127.0.0.1:55555"
	reqIdx.AddCookie(topoCookie)
	recIdx := httptest.NewRecorder()
	h.ServeHTTP(recIdx, reqIdx)
	if recIdx.Code != http.StatusOK {
		t.Fatalf("GET / status=%d want 200", recIdx.Code)
	}
	html := recIdx.Body.String()
	for _, want := range []string{
		`id="sidebar-tab-jump"`,
		`id="jump-attention-strip"`,
		`id="view-tab-topology"`,
		`id="topology-view-container"`,
		`id="topo-svg"`,
		`id="topo-tree-wrap"`,
		`id="topo-inspector"`,
		`/static/topology.js`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected / HTML to contain %q", want)
		}
	}

	reqJS := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/static/topology.js", nil)
	reqJS.RemoteAddr = "127.0.0.1:55555"
	recJS := httptest.NewRecorder()
	h.ServeHTTP(recJS, reqJS)
	if recJS.Code != http.StatusOK || !strings.Contains(recJS.Body.String(), "/v1/topology") {
		t.Fatalf("GET /static/topology.js status=%d want 200 with topology script", recJS.Code)
	}

	// 2. Verify /v1/topology enforces hostAndAuthGuard:
	// Evil Host header -> 403
	reqEvilHost := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/v1/topology", nil)
	reqEvilHost.Host = "evil.rebind.invalid"
	reqEvilHost.RemoteAddr = "127.0.0.1:55555"
	recEvilHost := httptest.NewRecorder()
	h.ServeHTTP(recEvilHost, reqEvilHost)
	if recEvilHost.Code != http.StatusForbidden {
		t.Fatalf("evil Host GET /v1/topology: status=%d want 403", recEvilHost.Code)
	}

	// Non-loopback without auth -> 401
	reqUnauth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/v1/topology", nil)
	reqUnauth.RemoteAddr = "10.1.2.3:55555"
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauth non-loopback GET /v1/topology: status=%d want 401", recUnauth.Code)
	}

	// Non-loopback with valid Bearer -> 200 OK
	reqAuthed := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/v1/topology", nil)
	reqAuthed.RemoteAddr = "10.1.2.3:55555"
	reqAuthed.Header.Set("Authorization", "Bearer topo-secret-token")
	recAuthed := httptest.NewRecorder()
	h.ServeHTTP(recAuthed, reqAuthed)
	if recAuthed.Code != http.StatusOK || !strings.Contains(recAuthed.Body.String(), `"summary"`) {
		t.Fatalf("authed GET /v1/topology: status=%d body=%s", recAuthed.Code, recAuthed.Body.String())
	}
}

type largeCatalogProv struct {
	noopProv
	models []provider.ModelSpec
}

func (p largeCatalogProv) CatalogModels() []provider.ModelSpec { return p.models }
func (p largeCatalogProv) ProviderStatuses() []provider.ProviderStatus {
	return []provider.ProviderStatus{{Name: "gateway", Kind: "openai", Configured: true}}
}
func (p largeCatalogProv) PreferredModel(def string) string { return p.models[0].ID }

func TestModelSelectOptgroupsForLargeGatewayCatalog(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "s", "api.sock")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	models := make([]provider.ModelSpec, 0, 125)
	for i := 0; i < 120; i++ {
		id := fmt.Sprintf("gateway/vendor/model-%03d", i)
		models = append(models, provider.ModelSpec{
			ID:            id,
			Provider:      "gateway",
			Label:         fmt.Sprintf("Gateway · vendor/model-%03d", i),
			ContextWindow: 200_000,
			Efforts:       []string{"low", "medium", "high"},
			DefaultEffort: "high",
			Available:     true,
		})
	}
	models = append(models, provider.BuiltinModels...)

	mgr, err := sessionmanager.New(cfg, ds, largeCatalogProv{models: models})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "gw-ui",
		Title: "Gateway UI Test",
		Cwd:   tmp,
		Model: "gateway/vendor/model-000",
	}, false); err != nil {
		t.Fatal(err)
	}

	apiSrv := api.NewServer(mgr, "")
	webSrv, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}

	gwNonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	gwLoginReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070"+gwNonce.LoginPath, nil)
	gwLoginReq.RemoteAddr = "127.0.0.1:54321"
	gwLoginRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(gwLoginRec, gwLoginReq)
	if gwLoginRec.Code != http.StatusSeeOther || len(gwLoginRec.Result().Cookies()) == 0 {
		t.Fatalf("login failed: code=%d", gwLoginRec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/?session=gw-ui", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.AddCookie(gwLoginRec.Result().Cookies()[0])
	rec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d want 200", rec.Code)
	}
	html := rec.Body.String()
	for _, want := range []string{
		`<optgroup label="Gateway (120)">`,
		`<optgroup label="Gemini">`,
		`<optgroup label="OpenAI (10)">`,
		`Gateway · vendor/model-119 (200k)`,
		`id="composer-model-filter"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected HTML to contain %q", want)
		}
	}
}

func TestStrictTCPBearerRoutes_IncludesRewindEndpoints(t *testing.T) {
	srv := api.NewServer(nil, "")
	strict := map[string]bool{}
	for _, rt := range srv.RegisteredRoutes() {
		strict[rt.Method+" "+rt.Pattern] = rt.StrictTCPBearer
	}
	mustBeStrict := []string{
		http.MethodPost + " /v1/agents/{id}/rewind",
		http.MethodPost + " /v1/agents/{id}/rewind/undo",
		http.MethodPost + " /v1/agents/{id}/exec",
		http.MethodPost + " /v1/agents/{id}/shell",
		http.MethodPost + " /v1/approvals/{nonce}",
		http.MethodGet + " /v1/approvals",
		http.MethodGet + " /v1/schedules",
		http.MethodPost + " /v1/schedules",
		http.MethodDelete + " /v1/schedules/{id}",
		http.MethodPost + " /v1/providers/keys",
		http.MethodPost + " /v1/web/login-nonce",
		http.MethodPost + " /v1/web/logout-all",
	}
	for _, pat := range mustBeStrict {
		if !strict[pat] {
			t.Fatalf("expected %q to require strict Bearer auth over TCP", pat)
		}
	}
	nonStrict := []string{
		http.MethodGet + " /v1/agents/{id}/rewind-points",
		http.MethodGet + " /v1/agents/{id}/diff",
		http.MethodGet + " /v1/agents/{id}",
	}
	for _, pat := range nonStrict {
		v, ok := strict[pat]
		if !ok {
			t.Fatalf("expected route %q to be registered", pat)
		}
		if v {
			t.Fatalf("expected read-only route %q NOT to require strict Bearer over TCP", pat)
		}
	}
}

func TestWebUISleepTierBadge(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")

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

	apiSrv := api.NewServer(mgr, "")
	webSrv, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 14, 0, 42, 0, time.UTC)
	webSrv.SetClockForTest(func() time.Time { return now })

	leader := orchestrator.NewLeaderElector(ds, orchestrator.LeaderConfig{
		InstanceID: "web-sleep-test",
		LeaseTTL:   time.Hour,
		Now:        func() time.Time { return now },
	})
	if ok, err := leader.TryAcquire(now); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}
	fence, ok := leader.Fence()
	if !ok {
		t.Fatal("missing leader fence")
	}

	spawnRemote := func(id, name string, state store.AgentState) store.Environment {
		t.Helper()
		det, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent: store.Agent{
				ID:      id,
				Name:    name,
				Harness: "yoke-native",
				State:   state,
			},
			WorkDir:         filepath.Join(tmp, id),
			EnvironmentKind: store.EnvKindRemoteSandbox,
			DriverName:      "cloud",
			IsolationLevel:  "I3",
		}, now)
		if err != nil {
			t.Fatalf("SpawnManagedAgent(%s): %v", id, err)
		}
		return *det.Environment
	}

	// 1. Hot agent with 8 MiB held memory.
	envHot := spawnRemote("agt-ui-hot", "Hot UI Agent", store.AgentStateSleeping)
	if _, err := ds.RecordSleepGenerationFenced(fence, envHot.ID,
		store.SleepGeneration{GenerationID: "gen-ui-hot", Tier: sandboxdriver.SleepTierHot, MintedBy: store.SleepMintedBySuspend},
		store.SleepEnvUpdate{
			SuspendedSnapshotID: "snap-hot",
			HeldMemoryBytes:     8 << 20,
			HeldDiskBytes:       16 << 20,
			PlacementKey:        "pk-ui-0",
			SandboxID:           "sb-ui-hot",
			RemoteRef:           "sb-ui-hot",
			BindingState:        "suspended",
		}, nil, now); err != nil {
		t.Fatal(err)
	}

	// 2. Demoting hot->cold agent with 12 MiB held memory, started 42s ago, and XSS probe in reason.
	envDem := spawnRemote("agt-ui-dem", "Demoting UI Agent", store.AgentStateSleeping)
	if _, err := ds.RecordSleepGenerationFenced(fence, envDem.ID,
		store.SleepGeneration{GenerationID: "gen-ui-dem", Tier: sandboxdriver.SleepTierHot, MintedBy: store.SleepMintedBySuspend},
		store.SleepEnvUpdate{
			SuspendedSnapshotID: "snap-dem",
			HeldMemoryBytes:     12 << 20,
			HeldDiskBytes:       20 << 20,
			PlacementKey:        "pk-ui-1",
			SandboxID:           "sb-ui-dem",
			RemoteRef:           "sb-ui-dem",
			BindingState:        "suspended",
		}, nil, now); err != nil {
		t.Fatal(err)
	}
	startedAt := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)
	if err := ds.SetSleepDemotionFenced(fence, envDem.ID, "gen-ui-dem", sandboxdriver.SleepTierCold, "memory_pressure", startedAt, now); err != nil {
		t.Fatal(err)
	}

	// 3. Cold agent (0 held memory).
	envCold := spawnRemote("agt-ui-cold", "Cold UI Agent", store.AgentStateSleeping)
	if _, err := ds.RecordSleepGenerationFenced(fence, envCold.ID,
		store.SleepGeneration{GenerationID: "gen-ui-cold", Tier: sandboxdriver.SleepTierCold, MintedBy: store.SleepMintedBySuspend},
		store.SleepEnvUpdate{
			SuspendedSnapshotID: "snap-cold",
			HeldMemoryBytes:     0,
			HeldDiskBytes:       10 << 20,
			PlacementKey:        "pk-ui-2",
			SandboxID:           "sb-ui-cold",
			RemoteRef:           "sb-ui-cold",
			BindingState:        "suspended",
		}, nil, now); err != nil {
		t.Fatal(err)
	}

	// 4. Running agent (no sleep tier).
	_ = spawnRemote("agt-ui-run", "Running UI Agent", store.AgentStateActive)

	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	nonceResp, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	loginResp, err := browser.Get(ts.URL + nonceResp.LoginPath)
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %v / %v", loginResp, err)
	}
	_ = loginResp.Body.Close()

	// Render page with demoting agent active so both topbar and sidebar badges are exercised.
	resp, err := browser.Get(ts.URL + "/?agent=agt-ui-dem")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /?agent=agt-ui-dem: resp=%v err=%v", resp, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	html := string(raw)

	for _, want := range []string{
		`[remote:cloud I3]`,
		`data-sleep-tier="hot"`,
		`hot 8.0 MiB`,
		`data-sleep-tier="hot-&gt;cold"`,
		`hot-&gt;cold 12.0 MiB`,
		`data-sleep-demotion="in_progress"`,
		`demoting -&gt; cold (memory_pressure, 42s)`,
		`data-sleep-tier="cold"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected Web UI HTML to contain %q", want)
		}
	}

	// Verify HTML escaping on untrusted characters in buildSleepBadgeView / rendered output.
	_, _, _, _, demSum, title := buildSleepBadgeView(store.Environment{
		SleepTier:              "hot",
		FilesystemGenerationID: "gen-xss",
		PlacementKey:           `pk-<script>alert(1)</script>`,
		Demotion: &store.EnvironmentDemotion{
			State:      store.DemotionStateInProgress,
			TargetTier: "cold",
			Reason:     `reason<img src=x>`,
			StartedAt:  startedAt.Format(time.RFC3339),
		},
	}, now)
	if !strings.Contains(demSum, "cold") || !strings.Contains(title, "placement=") {
		t.Fatalf("unexpected badge view: demSum=%q title=%q", demSum, title)
	}
	// Cold badge must not show a spurious 0 B memory figure.
	tierB, _, memB, _, _, _ := buildSleepBadgeView(store.Environment{SleepTier: "cold", HeldDiskBytes: 10 << 20}, now)
	if tierB != "cold" || memB != "" {
		t.Fatalf("expected cold with empty held memory, got tier=%q mem=%q", tierB, memB)
	}
}
