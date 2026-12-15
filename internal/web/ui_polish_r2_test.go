package web_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/web"
)

func TestWebUI_PersistentHashedSessionsAcrossRestartAndExpiryAndRevocation(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")

	newStack := func(clock func() time.Time) (*store.DaemonStore, *sessionmanager.Manager, *web.Server) {
		cfg := config.Default()
		cfg.DataDir = tmp
		cfg.ListenAddr = "127.0.0.1:0"
		cfg.Normalize()

		ds, err := store.OpenDaemonStore(dbPath)
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		prov := provider.NewRouter(cfg)
		mgr, err := sessionmanager.New(cfg, ds, prov)
		if err != nil {
			_ = ds.Close()
			t.Fatalf("sessionmanager.New: %v", err)
		}
		apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
		webSrv, err := web.NewServer(cfg, mgr, apiSrv)
		if err != nil {
			mgr.Close()
			_ = ds.Close()
			t.Fatalf("web.NewServer: %v", err)
		}
		if clock != nil {
			webSrv.SetClockForTest(clock)
		}
		return ds, mgr, webSrv
	}

	curTime := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	// 1. First daemon lifecycle: sign in and obtain session cookie + CSRF token.
	ds1, mgr1, web1 := newStack(nowFn)
	h1 := web1.Handler()

	nonce, err := web1.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatalf("MintLoginNonce: %v", err)
	}
	loginReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+nonce.LoginPath, nil)
	loginReq.RemoteAddr = "127.0.0.1:4242"
	loginRec := httptest.NewRecorder()
	h1.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusSeeOther || len(loginRec.Result().Cookies()) == 0 {
		t.Fatalf("GET /ui/login status=%d cookies=%d", loginRec.Code, len(loginRec.Result().Cookies()))
	}
	uiCookie := loginRec.Result().Cookies()[0]

	idxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	idxReq.RemoteAddr = "127.0.0.1:4242"
	idxReq.AddCookie(uiCookie)
	idxRec := httptest.NewRecorder()
	h1.ServeHTTP(idxRec, idxReq)
	if idxRec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", idxRec.Code)
	}
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	m := reCSRF.FindSubmatch(idxRec.Body.Bytes())
	if len(m) != 2 {
		t.Fatalf("missing window.YOKE_UI_CSRF in signed-in HTML")
	}
	csrfTok := string(m[1])

	// Also mint a second session that we will test for idle expiry and a third for absolute expiry.
	mintCookie := func(ws *web.Server) *http.Cookie {
		n, merr := ws.MintLoginNonce(authz.DaemonOwner())
		if merr != nil {
			t.Fatal(merr)
		}
		rq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+n.LoginPath, nil)
		rq.RemoteAddr = "127.0.0.1:4242"
		rc := httptest.NewRecorder()
		ws.Handler().ServeHTTP(rc, rq)
		if rc.Code != http.StatusSeeOther || len(rc.Result().Cookies()) == 0 {
			t.Fatalf("login failed: %d", rc.Code)
		}
		return rc.Result().Cookies()[0]
	}
	idleCookie := mintCookie(web1)
	absCookie := mintCookie(web1)

	// Close daemon #1 completely (simulating yoke.service restart).
	mgr1.Close()
	if err := ds1.Close(); err != nil {
		t.Fatalf("ds1.Close: %v", err)
	}

	// Verify daemon.db NEVER stores plaintext cookie token or plaintext CSRF token!
	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile(daemon.db): %v", err)
	}
	if strings.Contains(string(rawDB), uiCookie.Value) {
		t.Fatalf("daemon.db leaked plaintext UI session cookie token!")
	}
	if strings.Contains(string(rawDB), csrfTok) {
		t.Fatalf("daemon.db leaked plaintext UI CSRF token!")
	}

	// 2. Reopen fresh daemon #2 on the same daemon.db.
	ds2, mgr2, web2 := newStack(nowFn)
	h2 := web2.Handler()

	// Existing cookie MUST still authenticate GET /ui/status and GET /v1/status!
	stReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/ui/status", nil)
	stReq.RemoteAddr = "127.0.0.1:4242"
	stReq.AddCookie(uiCookie)
	stRec := httptest.NewRecorder()
	h2.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /ui/status after restart = %d (%s), want 200", stRec.Code, stRec.Body.String())
	}

	// Existing cookie + pre-restart CSRF token MUST still authorize mutating POST /v1/sessions!
	postBody := fmt.Sprintf(`{"title":"post-restart","cwd":%q}`, tmp)
	postReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/sessions", strings.NewReader(postBody))
	postReq.RemoteAddr = "127.0.0.1:4242"
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("X-Yoke-UI-CSRF", csrfTok)
	postReq.AddCookie(uiCookie)
	postRec := httptest.NewRecorder()
	h2.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/sessions with pre-restart cookie+CSRF = %d (%s), want 201", postRec.Code, postRec.Body.String())
	}

	// Wrong CSRF token MUST still be rejected with 401!
	badCSRFReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/sessions", strings.NewReader(postBody))
	badCSRFReq.RemoteAddr = "127.0.0.1:4242"
	badCSRFReq.Header.Set("Content-Type", "application/json")
	badCSRFReq.Header.Set("X-Yoke-UI-CSRF", "deadbeef")
	badCSRFReq.AddCookie(uiCookie)
	badCSRFRec := httptest.NewRecorder()
	h2.ServeHTTP(badCSRFRec, badCSRFReq)
	if badCSRFRec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /v1/sessions with wrong CSRF after restart = %d, want 401", badCSRFRec.Code)
	}

	// 3. Explicit logout/revocation MUST invalidate session even across another restart!
	logoutReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/ui/logout", nil)
	logoutReq.RemoteAddr = "127.0.0.1:4242"
	logoutReq.AddCookie(uiCookie)
	logoutRec := httptest.NewRecorder()
	h2.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /ui/logout = %d, want 303", logoutRec.Code)
	}

	mgr2.Close()
	_ = ds2.Close()

	// 4. Daemon #3: revoked session fails; idle expiry fails after 12h+1m; absolute expiry fails after 7d+1m.
	ds3, mgr3, web3 := newStack(nowFn)
	defer func() {
		mgr3.Close()
		_ = ds3.Close()
	}()
	h3 := web3.Handler()

	checkStatus := func(c *http.Cookie) int {
		rq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/ui/status", nil)
		rq.RemoteAddr = "127.0.0.1:4242"
		rq.AddCookie(c)
		rc := httptest.NewRecorder()
		h3.ServeHTTP(rc, rq)
		return rc.Code
	}

	if code := checkStatus(uiCookie); code != http.StatusUnauthorized {
		t.Fatalf("revoked cookie after restart = %d, want 401", code)
	}

	// Keep absCookie alive while letting idleCookie expire after 12h+1m.
	advance(6 * time.Hour)
	if code := checkStatus(absCookie); code != http.StatusOK {
		t.Fatalf("absCookie at +6h = %d, want 200", code)
	}
	advance(6*time.Hour + time.Minute)
	if code := checkStatus(idleCookie); code != http.StatusUnauthorized {
		t.Fatalf("idleCookie at +12h1m without activity = %d, want 401", code)
	}
	if code := checkStatus(absCookie); code != http.StatusOK {
		t.Fatalf("absCookie refreshed at +6h should still work at +12h1m, got %d", code)
	}

	// Slide absCookie up to 164h1m (under 7d = 168h), then cross 168h and assert 401.
	for i := 0; i < 19; i++ {
		advance(8 * time.Hour)
		if code := checkStatus(absCookie); code != http.StatusOK {
			t.Fatalf("absCookie prematurely expired at step %d: status=%d", i, code)
		}
	}
	advance(8 * time.Hour) // 172h1m > 168h absolute TTL
	if code := checkStatus(absCookie); code != http.StatusUnauthorized {
		t.Fatalf("absCookie past 7d absolute TTL = %d, want 401", code)
	}
}

func TestWebUI_PersistentSessionAbsoluteExpiryBoundary(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")

	curTime := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return curTime }

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(dbPath)
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer ds.Close()
	mgr, err := sessionmanager.New(cfg, ds, provider.NewRouter(cfg))
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	defer mgr.Close()
	apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}
	webSrv.SetClockForTest(nowFn)
	h := webSrv.Handler()

	nonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	lreq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+nonce.LoginPath, nil)
	lreq.RemoteAddr = "127.0.0.1:4242"
	lrec := httptest.NewRecorder()
	h.ServeHTTP(lrec, lreq)
	cookie := lrec.Result().Cookies()[0]

	check := func() int {
		rq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/ui/status", nil)
		rq.RemoteAddr = "127.0.0.1:4242"
		rq.AddCookie(cookie)
		rc := httptest.NewRecorder()
		h.ServeHTTP(rc, rq)
		return rc.Code
	}

	// Refresh every 10h up to 160h (still under 168h = 7d).
	for i := 1; i <= 16; i++ {
		curTime = curTime.Add(10 * time.Hour)
		if code := check(); code != http.StatusOK {
			t.Fatalf("expected 200 at +%dh, got %d", i*10, code)
		}
	}
	// Advance 9h more (total 169h > 7d absolute TTL, though <12h since last seen) -> MUST fail 401!
	curTime = curTime.Add(9 * time.Hour)
	if code := check(); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 past 7d absolute TTL (+169h), got %d", code)
	}
}

func TestWebUI_PolishR2_ToolbarDedupBadgesRetireCopyComposerAnd401SSE(t *testing.T) {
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

	mgr, err := sessionmanager.New(cfg, ds, provider.NewRouter(cfg))
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	defer mgr.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "holder-r2", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}

	det, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      "agt_r2_deg",
			Name:    "remote-d",
			Origin:  store.AgentOriginManaged,
			Kind:    "worker",
			State:   store.AgentStateIdleWarm,
			Harness: "yoke-native",
		},
		WorkDir:         tmp,
		EnvironmentKind: store.EnvKindRemoteSandbox,
		DriverName:      "fake3",
		WorkspaceID:     "ws_r2",
		IsolationLevel:  "I3",
		AccessMode:      "rw",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := ds.UpdateEnvironmentBindingFenced(fence, det.Environment.ID, "sb_r2_1", "remote://fake3/sb_r2_1", "degraded", "capture remote working tree: outage", now); err != nil {
		t.Fatal(err)
	}
	if err := ds.SetEnvironmentSnapshotPendingFenced(fence, det.Environment.ID, true, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID:     det.Agent.ID,
		State:       store.AgentStateIdleWarm,
		Blocked:     true,
		BlockedKind: "snapshot_failed",
	}, now); err != nil {
		t.Fatal(err)
	}

	apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	h := webSrv.Handler()

	nonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	lreq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+nonce.LoginPath, nil)
	lreq.RemoteAddr = "127.0.0.1:4242"
	lrec := httptest.NewRecorder()
	h.ServeHTTP(lrec, lreq)
	cookie := lrec.Result().Cookies()[0]

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/?agent="+det.Agent.ID, nil)
	req.RemoteAddr = "127.0.0.1:4242"
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /?agent=... status=%d", rec.Code)
	}
	html := rec.Body.String()

	// Finding #2: single-row top bar + overflow menu (<details id="agent-more-menu">).
	for _, want := range []string{
		`flex-wrap: nowrap;`,
		`<details class="topbar-menu" id="agent-more-menu">`,
		`id="agent-logs-btn"`,
		`id="agent-diff-btn"`,
		`id="agent-retire-btn"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("HTML missing topbar polish marker %q", want)
		}
	}

	// Finding #3: deduplicated Degraded / Unsnapshotted / Blocked badges in main stage (each appears ONCE!).
	stageIdx := strings.Index(html, `<main class="chat-stage">`)
	if stageIdx < 0 {
		t.Fatalf("missing <main class=\"chat-stage\">")
	}
	stageHTML := html[stageIdx:]
	reDegradedBadge := regexp.MustCompile(`<span class="badge[^"]*"[^>]*>[Dd]egraded</span>`)
	if matches := reDegradedBadge.FindAllString(stageHTML, -1); len(matches) != 1 {
		t.Fatalf("expected degraded badge exactly once in main stage, got %d (%v)", len(matches), matches)
	}
	if got := strings.Count(stageHTML, ">Unsnapshotted<"); got != 1 {
		t.Fatalf("expected >Unsnapshotted< badge exactly once in main stage, got %d", got)
	}
	if got := strings.Count(stageHTML, "Blocked: snapshot_failed"); got != 1 {
		t.Fatalf("expected Blocked: snapshot_failed badge exactly once in main stage, got %d", got)
	}

	// Finding #3 & #4: 409 retire message deduplicated and uses UI wording (not CLI --discard-unsnapshotted copy).
	for _, want := range []string{
		`setActionStatus('', '');`,
		`This agent has unsnapshotted changes. Click 'Discard changes & retire' to retire anyway and record work lost.`,
		`retireConfirmBtn.textContent = 'Discard changes & retire';`,
		`cleanRetireConflictReason`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("HTML missing retire confirm polish marker %q", want)
		}
	}

	// Finding #5: full-width composer textarea CSS for #agent-prompt-input / .composer-input / .composer-box.
	for _, want := range []string{
		`#agent-prompt-input`,
		`.composer-input`,
		`width: 100%;`,
		`box-sizing: border-box;`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("HTML missing composer width CSS %q", want)
		}
	}

	// Finding #1 frontend + browser polish: 401 probe on SSE error, es.close(), signed-out cleanup,
	// toolbar height parity, no duplicate buttons in error banner, Env SSE sync, and title tooltips.
	for _, want := range []string{
		`id="agent-signed-out-banner"`,
		`yoke web login`,
		`if (resp.status === 401)`,
		`markSignedOut()`,
		`setSSEHealth('signed_out')`,
		`es.close()`,
		`window.yokeEnterSignedOutState`,
		`htmx:responseError`,
		`id="agent-connected-live-note"`,
		`height: 30px;`,
		`id="agent-env-state-wrap"`,
		`updateEnvState(`,
		`syncAgentStateFromAPI()`,
		`class="topbar-title" title="remote-d"`,
		`class="sess-title-txt" title="remote-d"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("HTML missing polish marker %q", want)
		}
	}

	// Verify #agent-error-banner has NO duplicate action buttons (buttons live in toolbar/menu only).
	errBannerStart := strings.Index(stageHTML, `id="agent-error-banner"`)
	if errBannerStart < 0 {
		t.Fatalf("missing #agent-error-banner")
	}
	errBannerEnd := strings.Index(stageHTML[errBannerStart:], `id="agent-action-status"`)
	if errBannerEnd < 0 {
		t.Fatalf("missing #agent-action-status after error banner")
	}
	errBannerHTML := stageHTML[errBannerStart : errBannerStart+errBannerEnd]
	if strings.Contains(errBannerHTML, "<button") {
		t.Fatalf("#agent-error-banner must not repeat toolbar action buttons, got: %s", errBannerHTML)
	}
}

type gatedIncrementalTestLLM struct {
	chunks      []string
	sentAll     chan struct{}
	releaseTurn chan struct{}
	sentOnce    sync.Once
}

func (g *gatedIncrementalTestLLM) Name() string             { return "gated-incremental-llm" }
func (g *gatedIncrementalTestLLM) ContextWindow(string) int { return 64000 }
func (g *gatedIncrementalTestLLM) Generate(_ context.Context, _ provider.GenerateRequest) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: strings.Join(g.chunks, "")}}}, nil
}
func (g *gatedIncrementalTestLLM) GenerateStream(ctx context.Context, _ provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error) {
	for _, c := range g.chunks {
		if cb.OnTextDelta != nil {
			cb.OnTextDelta(c)
		}
		time.Sleep(15 * time.Millisecond)
	}
	g.sentOnce.Do(func() { close(g.sentAll) })
	select {
	case <-g.releaseTurn:
	case <-ctx.Done():
		return provider.GenerateResult{}, ctx.Err()
	}
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: strings.Join(g.chunks, "")}}}, nil
}

func TestWebUI_ManagedAgentIncrementalTextDeltaArrivesBeforeRunEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Model = "test-model"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	llm := &gatedIncrementalTestLLM{
		chunks: []string{
			"segment one streaming incremental output ",
			"segment two streaming incremental output ",
			"segment three streaming incremental output ",
			"segment four streaming incremental output ",
			"segment five streaming incremental output ",
			"segment six final tail ",
		},
		sentAll:     make(chan struct{}),
		releaseTurn: make(chan struct{}),
	}
	t.Cleanup(func() {
		select {
		case <-llm.releaseTurn:
		default:
			close(llm.releaseTurn)
		}
	})

	mgr, err := sessionmanager.New(cfg, ds, llm)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    llm,
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	pdrv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           pdrv,
		SpecIndex:        mgr.SpecIndex(),
		Descriptors:      spec.DefaultDescriptorCatalog(),
		RuntimeIsolation: "I2",
		TickInterval:     30 * time.Millisecond,
		MemoryRootDir:    filepath.Join(tmp, "memory"),
		ProcAlive:        func(pid int, _ uint64) bool { return pid == 999999 },
		SessionProcAlive: func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	octx, ocancel := context.WithCancel(context.Background())
	orch.Start(octx)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})

	readyDL := time.Now().Add(5 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(readyDL) {
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:             "agt_inc_stream",
		Name:           "inc-stream-worker",
		SpecRef:        "worker",
		Harness:        "yoke-native",
		WorkDir:        tmp,
		OwnerPrincipal: authz.DaemonOwner(),
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agID := spawned.Detail.Agent.ID

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	apiSrv.SetOrchestrator(orch)
	t.Cleanup(func() { _ = apiSrv.Close() })
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}
	ts := httptest.NewServer(webSrv.Handler())
	t.Cleanup(ts.Close)

	nonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	loginResp, err := noRedirect.Get(ts.URL + nonce.LoginPath)
	if err != nil || loginResp.StatusCode != http.StatusSeeOther || len(loginResp.Cookies()) == 0 {
		t.Fatalf("GET /ui/login failed: resp=%v err=%v", loginResp, err)
	}
	_ = loginResp.Body.Close()
	uiCookie := loginResp.Cookies()[0]

	// Extract CSRF token from GET /?agent=<id>.
	pageReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/?agent="+agID, nil)
	pageReq.AddCookie(uiCookie)
	pageResp, err := http.DefaultClient.Do(pageReq)
	if err != nil || pageResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /?agent=%s failed: %v", agID, err)
	}
	pageBytes, _ := io.ReadAll(pageResp.Body)
	_ = pageResp.Body.Close()
	reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
	cm := reCSRF.FindSubmatch(pageBytes)
	if len(cm) != 2 {
		t.Fatalf("missing CSRF token in rendered page")
	}
	csrfTok := string(cm[1])

	// Connect SSE BEFORE starting the turn.
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	sseURL := fmt.Sprintf("%s/v1/agents/%s/events", ts.URL, url.PathEscape(agID))
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, sseURL, nil)
	sseReq.AddCookie(uiCookie)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("GET SSE failed: resp=%v err=%v", sseResp, err)
	}
	defer sseResp.Body.Close()

	evCh := make(chan orchestrator.AgentStreamEvent, 64)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var ev orchestrator.AgentStreamEvent
			if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &ev) == nil {
				evCh <- ev
			}
		}
	}()

	// Submit a prompt via the Web UI /v1/agents/{id}/inbox route.
	inboxReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/agents/"+agID+"/inbox",
		strings.NewReader(`{"sender_id":"web","mode":"follow_up","urgency":"immediate","body":"count slowly"}`))
	inboxReq.AddCookie(uiCookie)
	inboxReq.Header.Set("Content-Type", "application/json")
	inboxReq.Header.Set("X-Yoke-UI-CSRF", csrfTok)
	inboxResp, err := http.DefaultClient.Do(inboxReq)
	if err != nil || (inboxResp.StatusCode != http.StatusAccepted && inboxResp.StatusCode != http.StatusOK) {
		t.Fatalf("POST /inbox failed: resp=%v err=%v", inboxResp, err)
	}
	_ = inboxResp.Body.Close()

	// Wait for incremental text_delta events (exceeding the fixed 128B redactor holdback window)
	// to arrive STRICTLY BEFORE we release the LLM gate (so run_end cannot have happened yet!).
	var liveBuf strings.Builder
	deltaCount := 0
	dl := time.After(10 * time.Second)
	for deltaCount < 2 || !strings.Contains(liveBuf.String(), "segment one streaming incremental output ") {
		select {
		case ev := <-evCh:
			if ev.Type == orchestrator.StreamEventRunEnd {
				t.Fatalf("received run_end BEFORE incremental text_delta events arrived! liveBuf=%q", liveBuf.String())
			}
			if ev.Type == orchestrator.StreamEventTextDelta {
				deltaCount++
				liveBuf.WriteString(ev.Text)
			}
		case <-dl:
			t.Fatalf("timed out waiting for incremental text_delta before run_end; got %d deltas: %q", deltaCount, liveBuf.String())
		}
	}

	// Now release the turn gate and confirm remaining tail + run_end arrive cleanly!
	close(llm.releaseTurn)
	endDL := time.After(5 * time.Second)
	for {
		select {
		case ev := <-evCh:
			if ev.Type == orchestrator.StreamEventTextDelta {
				liveBuf.WriteString(ev.Text)
			}
			if ev.Type == orchestrator.StreamEventRunEnd {
				wantAll := strings.Join(llm.chunks, "")
				if liveBuf.String() != wantAll {
					t.Fatalf("final streamed text = %q, want %q", liveBuf.String(), wantAll)
				}
				return
			}
		case <-endDL:
			t.Fatalf("timed out waiting for run_end after releasing LLM gate")
		}
	}
}

type countingTouchDaemonStore struct {
	store.Store
	mu         sync.Mutex
	touchCalls int
}

func (c *countingTouchDaemonStore) TouchUISession(tokenHash string, lastSeenAt, expiresAt time.Time) error {
	c.mu.Lock()
	c.touchCalls++
	c.mu.Unlock()
	return c.Store.TouchUISession(tokenHash, lastSeenAt, expiresAt)
}

func (c *countingTouchDaemonStore) touches() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.touchCalls
}

func TestWebUI_ValidateSessionThrottlesLastSeenWrites(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Normalize()

	baseDS, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer baseDS.Close()
	ds := &countingTouchDaemonStore{Store: baseDS}

	mgr, err := sessionmanager.New(cfg, ds, provider.NewRouter(cfg))
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	defer mgr.Close()

	apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatalf("web.NewServer: %v", err)
	}

	cur := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	webSrv.SetClockForTest(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	})
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	h := webSrv.Handler()
	nonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	lreq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+nonce.LoginPath, nil)
	lreq.RemoteAddr = "127.0.0.1:4242"
	lrec := httptest.NewRecorder()
	h.ServeHTTP(lrec, lreq)
	cookie := lrec.Result().Cookies()[0]

	hit := func() {
		rq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/ui/status", nil)
		rq.RemoteAddr = "127.0.0.1:4242"
		rq.AddCookie(cookie)
		rc := httptest.NewRecorder()
		h.ServeHTTP(rc, rq)
		if rc.Code != http.StatusOK {
			t.Fatalf("GET /ui/status = %d, want 200", rc.Code)
		}
	}

	// Repeated requests within < 1 minute MUST NOT call TouchUISession!
	for _, step := range []time.Duration{0, 5 * time.Second, 10 * time.Second, 20 * time.Second, 24 * time.Second} {
		advance(step)
		hit()
	}
	if got := ds.touches(); got != 0 {
		t.Fatalf("expected 0 TouchUISession writes within 59s, got %d", got)
	}

	// Crossing 1 minute triggers exactly ONE TouchUISession write even across multiple rapid requests.
	advance(2 * time.Second) // total 61s >= 1m
	hit()
	advance(5 * time.Second)
	hit()
	advance(10 * time.Second)
	hit()
	if got := ds.touches(); got != 1 {
		t.Fatalf("expected 1 TouchUISession write after crossing 1m, got %d", got)
	}

	// Crossing a second 1-minute interval triggers exactly one more TouchUISession write.
	advance(50 * time.Second) // 65s since last touch
	hit()
	hit()
	if got := ds.touches(); got != 2 {
		t.Fatalf("expected 2 TouchUISession writes after second minute, got %d", got)
	}
}

func TestWebUI_AuthTokenChangeWipesPersistedSessionsOnRestart(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "daemon.db")

	startStack := func(authToken string) (*store.DaemonStore, *sessionmanager.Manager, *web.Server) {
		cfg := config.Default()
		cfg.DataDir = tmp
		cfg.ListenAddr = "127.0.0.1:0"
		cfg.AuthToken = authToken
		cfg.Normalize()

		ds, err := store.OpenDaemonStore(dbPath)
		if err != nil {
			t.Fatalf("OpenDaemonStore: %v", err)
		}
		mgr, err := sessionmanager.New(cfg, ds, provider.NewRouter(cfg))
		if err != nil {
			_ = ds.Close()
			t.Fatalf("sessionmanager.New: %v", err)
		}
		apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
		apiSrv.SetAuthToken(cfg.AuthToken)
		webSrv, err := web.NewServer(cfg, mgr, apiSrv)
		if err != nil {
			mgr.Close()
			_ = ds.Close()
			t.Fatalf("web.NewServer: %v", err)
		}
		return ds, mgr, webSrv
	}

	mintCookie := func(ws *web.Server) *http.Cookie {
		n, err := ws.MintLoginNonce(authz.DaemonOwner())
		if err != nil {
			t.Fatal(err)
		}
		rq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+n.LoginPath, nil)
		rq.RemoteAddr = "127.0.0.1:4242"
		rc := httptest.NewRecorder()
		ws.Handler().ServeHTTP(rc, rq)
		if rc.Code != http.StatusSeeOther || len(rc.Result().Cookies()) == 0 {
			t.Fatalf("login failed: %d", rc.Code)
		}
		return rc.Result().Cookies()[0]
	}

	check := func(ws *web.Server, c *http.Cookie) int {
		rq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/ui/status", nil)
		rq.RemoteAddr = "127.0.0.1:4242"
		rq.AddCookie(c)
		rc := httptest.NewRecorder()
		ws.Handler().ServeHTTP(rc, rq)
		return rc.Code
	}

	// 1. Start with token-alpha and mint a session.
	const tokAlpha = "secret-auth-token-alpha-999"
	ds1, mgr1, web1 := startStack(tokAlpha)
	c1 := mintCookie(web1)
	if code := check(web1, c1); code != http.StatusOK {
		t.Fatalf("initial check = %d, want 200", code)
	}
	mgr1.Close()
	_ = ds1.Close()

	// Verify daemon.db never stores plaintext auth_token!
	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawDB), tokAlpha) {
		t.Fatalf("daemon.db leaked plaintext auth_token!")
	}

	// 2. Restart with SAME auth_token -> session MUST be preserved.
	ds2, mgr2, web2 := startStack(tokAlpha)
	if code := check(web2, c1); code != http.StatusOK {
		t.Fatalf("same auth_token restart = %d, want 200", code)
	}
	mgr2.Close()
	_ = ds2.Close()

	// 3. Restart with CHANGED auth_token -> persisted sessions MUST be wiped!
	const tokBeta = "secret-auth-token-beta-888"
	ds3, mgr3, web3 := startStack(tokBeta)
	if code := check(web3, c1); code != http.StatusUnauthorized {
		t.Fatalf("changed auth_token restart = %d, want 401", code)
	}
	c2 := mintCookie(web3)
	if code := check(web3, c2); code != http.StatusOK {
		t.Fatalf("new session under tokBeta = %d, want 200", code)
	}
	mgr3.Close()
	_ = ds3.Close()

	// 4. Restart with CLEARED auth_token ("") -> persisted sessions MUST also be wiped!
	ds4, mgr4, web4 := startStack("")
	defer func() {
		mgr4.Close()
		_ = ds4.Close()
	}()
	if code := check(web4, c2); code != http.StatusUnauthorized {
		t.Fatalf("cleared auth_token restart = %d, want 401", code)
	}
}

func TestWebUI_LogoutAllUnixSocketOnlyAndRefusesTCP(t *testing.T) {
	tmp := t.TempDir()
	sockDir, err := os.MkdirTemp("", "yoke-logout-all-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	const adminTok = "admin-bearer-for-logout-test"
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(sockDir, "api.sock")
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.AuthToken = adminTok
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	mgr, err := sessionmanager.New(cfg, ds, provider.NewRouter(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	apiSrv.SetAuthToken(cfg.AuthToken)
	if err := apiSrv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	defer apiSrv.Close()

	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	mintCookie := func() *http.Cookie {
		n, merr := webSrv.MintLoginNonce(authz.DaemonOwner())
		if merr != nil {
			t.Fatal(merr)
		}
		resp, gerr := noRedirect.Get(ts.URL + n.LoginPath)
		if gerr != nil || resp.StatusCode != http.StatusSeeOther || len(resp.Cookies()) == 0 {
			t.Fatalf("login failed: resp=%v err=%v", resp, gerr)
		}
		_ = resp.Body.Close()
		return resp.Cookies()[0]
	}
	cookie1 := mintCookie()
	cookie2 := mintCookie()

	checkCookie := func(c *http.Cookie) int {
		rq, _ := http.NewRequest(http.MethodGet, ts.URL+"/ui/status", nil)
		rq.AddCookie(c)
		resp, derr := http.DefaultClient.Do(rq)
		if derr != nil {
			t.Fatal(derr)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if checkCookie(cookie1) != http.StatusOK || checkCookie(cookie2) != http.StatusOK {
		t.Fatalf("expected both freshly minted cookies to authenticate")
	}

	// 1. TCP unauthenticated -> 401.
	tcpUnauth, err := http.Post(ts.URL+"/v1/web/logout-all", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = tcpUnauth.Body.Close()
	if tcpUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("TCP unauthenticated POST /v1/web/logout-all = %d, want 401", tcpUnauth.StatusCode)
	}

	// 2. TCP with valid Admin Bearer token -> STILL REFUSED (403 unix_socket_required)!
	tcpBearerReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/web/logout-all", strings.NewReader("{}"))
	tcpBearerReq.Header.Set("Authorization", "Bearer "+adminTok)
	tcpBearerResp, err := http.DefaultClient.Do(tcpBearerReq)
	if err != nil {
		t.Fatal(err)
	}
	tcpBearerBody, _ := io.ReadAll(tcpBearerResp.Body)
	_ = tcpBearerResp.Body.Close()
	if tcpBearerResp.StatusCode != http.StatusForbidden || !strings.Contains(string(tcpBearerBody), "unix_socket_required") {
		t.Fatalf("TCP Bearer POST /v1/web/logout-all = %d (%s), want 403 unix_socket_required", tcpBearerResp.StatusCode, string(tcpBearerBody))
	}

	// Sessions MUST still be active after refused TCP calls.
	if checkCookie(cookie1) != http.StatusOK || checkCookie(cookie2) != http.StatusOK {
		t.Fatalf("refused TCP logout-all unexpectedly revoked active sessions")
	}

	// 2b. Agent caller over the real Unix socket MUST be rejected with 403 agent_forbidden!
	agTok := agentproc.GenerateToken()
	agentproc.RegisterToken(agTok, "agt_unix_logout_denied")
	t.Cleanup(func() { agentproc.UnregisterToken(agTok) })
	unixHTTP := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", cfg.SocketPath)
			},
		},
	}
	agUnixReq, _ := http.NewRequest(http.MethodPost, "http://yoke.sock/v1/web/logout-all", strings.NewReader("{}"))
	agUnixReq.Header.Set("Authorization", "Bearer "+agTok)
	agUnixResp, err := unixHTTP.Do(agUnixReq)
	if err != nil {
		t.Fatalf("agent Unix POST /v1/web/logout-all failed: %v", err)
	}
	agUnixBody, _ := io.ReadAll(agUnixResp.Body)
	_ = agUnixResp.Body.Close()
	if agUnixResp.StatusCode != http.StatusForbidden || !strings.Contains(string(agUnixBody), "agent_forbidden") {
		t.Fatalf("agent Unix POST /v1/web/logout-all = %d (%s), want 403 agent_forbidden", agUnixResp.StatusCode, string(agUnixBody))
	}
	if checkCookie(cookie1) != http.StatusOK || checkCookie(cookie2) != http.StatusOK {
		t.Fatalf("refused agent Unix logout-all unexpectedly revoked active sessions")
	}

	// 3. Local Unix socket -> SUCCEEDS and revokes BOTH sessions immediately!
	unixCli := api.NewClient(cfg.SocketPath)
	res, err := unixCli.RevokeAllWebSessions(context.Background())
	if err != nil {
		t.Fatalf("Unix RevokeAllWebSessions failed: %v", err)
	}
	if res.Revoked != 2 {
		t.Fatalf("RevokeAllWebSessions revoked=%d, want 2", res.Revoked)
	}
	if code := checkCookie(cookie1); code != http.StatusUnauthorized {
		t.Fatalf("cookie1 after Unix logout-all = %d, want 401", code)
	}
	if code := checkCookie(cookie2); code != http.StatusUnauthorized {
		t.Fatalf("cookie2 after Unix logout-all = %d, want 401", code)
	}
}

func TestWebUI_OpenSSEStreamTerminatesOnLogoutAllAndExpiry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tmp := t.TempDir()
	sockDir, err := os.MkdirTemp("", "yoke-sse-revoke-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(sockDir, "api.sock")
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()
	mgr, err := sessionmanager.New(cfg, ds, provider.NewRouter(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	pdrv := orchestrator.NewLocalPlacementDriver(ds, tmp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           pdrv,
		SpecIndex:        mgr.SpecIndex(),
		Descriptors:      spec.DefaultDescriptorCatalog(),
		RuntimeIsolation: "I2",
		TickInterval:     50 * time.Millisecond,
		MemoryRootDir:    filepath.Join(tmp, "memory"),
		ProcAlive:        func(pid int, _ uint64) bool { return pid == 999999 },
		SessionProcAlive: func(string) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	octx, ocancel := context.WithCancel(context.Background())
	orch.Start(octx)
	t.Cleanup(func() {
		ocancel()
		orch.Stop()
	})
	readyDL := time.Now().Add(5 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(readyDL) {
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	spawned, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:             "agt_sse_rev",
		Name:           "sse-revoke-agent",
		SpecRef:        "worker",
		Harness:        "yoke-native",
		WorkDir:        tmp,
		OwnerPrincipal: authz.DaemonOwner(),
	})
	if err != nil {
		t.Fatal(err)
	}
	agID := spawned.Detail.Agent.ID

	sessMeta, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:             "ses_sse_rev",
		Title:          "SSE Revoke Session",
		Cwd:            tmp,
		OwnerPrincipal: authz.DaemonOwner(),
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	apiSrv.SetOrchestrator(orch)
	if err := apiSrv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	defer apiSrv.Close()

	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	cur := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	webSrv.SetClockForTest(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	})
	webSrv.SetStreamExpiryCheckIntervalForTest(20 * time.Millisecond)

	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	mintCookie := func() *http.Cookie {
		n, merr := webSrv.MintLoginNonce(authz.DaemonOwner())
		if merr != nil {
			t.Fatal(merr)
		}
		resp, gerr := noRedirect.Get(ts.URL + n.LoginPath)
		if gerr != nil || resp.StatusCode != http.StatusSeeOther || len(resp.Cookies()) == 0 {
			t.Fatalf("login failed: resp=%v err=%v", resp, gerr)
		}
		_ = resp.Body.Close()
		return resp.Cookies()[0]
	}

	openSSE := func(path string, cookie *http.Cookie) (doneCh <-chan error, closeFn func()) {
		reqCtx, reqCancel := context.WithCancel(ctx)
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, ts.URL+path, nil)
		req.AddCookie(cookie)
		resp, derr := http.DefaultClient.Do(req)
		if derr != nil || resp.StatusCode != http.StatusOK {
			reqCancel()
			t.Fatalf("GET %s failed: resp=%v err=%v", path, resp, derr)
		}
		// Read first line to confirm stream is open and streaming.
		br := bufio.NewReader(resp.Body)
		if _, rerr := br.ReadString('\n'); rerr != nil {
			_ = resp.Body.Close()
			reqCancel()
			t.Fatalf("failed reading initial SSE line from %s: %v", path, rerr)
		}
		ch := make(chan error, 1)
		go func() {
			_, rerr := io.Copy(io.Discard, br)
			_ = resp.Body.Close()
			ch <- rerr
		}()
		return ch, func() {
			reqCancel()
			_ = resp.Body.Close()
		}
	}

	// 1. Both open agent SSE and open session SSE MUST terminate immediately on `logout --all`!
	c1 := mintCookie()
	agentDone, agentClose := openSSE("/v1/agents/"+agID+"/events", c1)
	defer agentClose()
	sessDone, sessClose := openSSE("/v1/sessions/"+sessMeta.ID+"/events", c1)
	defer sessClose()

	unixCli := api.NewClient(cfg.SocketPath)
	res, err := unixCli.RevokeAllWebSessions(ctx)
	if err != nil || res.Revoked < 1 {
		t.Fatalf("RevokeAllWebSessions failed: res=%+v err=%v", res, err)
	}

	select {
	case <-agentDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("open /v1/agents/{id}/events SSE stream did not close after logout --all")
	}
	select {
	case <-sessDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("open /v1/sessions/{id}/events SSE stream did not close after logout --all")
	}

	// 2. Open agent SSE stream MUST also terminate cleanly once its UI session expires!
	c2 := mintCookie()
	expDone, expClose := openSSE("/v1/agents/"+agID+"/events", c2)
	defer expClose()

	clockMu.Lock()
	cur = cur.Add(web.UISessionIdleTTL + time.Minute)
	clockMu.Unlock()

	select {
	case <-expDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("open /v1/agents/{id}/events SSE stream did not close after UI session expiry")
	}

	// 3. Rendered managed-agent UI page includes plain per-epoch seq dedup so
	// replayed SSE frames on reconnect never double-render tool blocks or text.
	c3 := mintCookie()
	pageReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/?agent="+agID, nil)
	pageReq.AddCookie(c3)
	pageResp, err := http.DefaultClient.Do(pageReq)
	if err != nil {
		t.Fatalf("GET managed agent page: %v", err)
	}
	pageBody, _ := io.ReadAll(pageResp.Body)
	_ = pageResp.Body.Close()
	if pageResp.StatusCode != http.StatusOK {
		t.Fatalf("GET managed agent page status=%d, want 200", pageResp.StatusCode)
	}
	html := string(pageBody)
	for _, needle := range []string{
		"shouldSkipDuplicateSeq",
		"sseLastSeq",
		"if (seq <= 0) return false;",
		"markRetiredSSE",
		"sseRetired",
		"setSSEHealth('retired')",
	} {
		if !strings.Contains(html, needle) {
			t.Fatalf("managed agent UI page missing SSE reconnect/retire helper %q", needle)
		}
	}
}
