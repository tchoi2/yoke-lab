package web_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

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

type scrollFixture struct {
	h      http.Handler
	cookie *http.Cookie
	sessID string
	idleID string
	liveID string
}

func (f *scrollFixture) get(t *testing.T, path string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
	req.RemoteAddr = "127.0.0.1:4242"
	req.AddCookie(f.cookie)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: status=%d body=%s", path, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func newScrollFixture(t *testing.T) *scrollFixture {
	t.Helper()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, provider.NewRouter(cfg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	orch, err := orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           orchestrator.NewLocalPlacementDriver(ds, tmp),
		SpecIndex:        mgr.SpecIndex(),
		Descriptors:      spec.DefaultDescriptorCatalog(),
		RuntimeIsolation: "I2",
		MemoryRootDir:    filepath.Join(tmp, "memory"),
	})
	if err != nil {
		t.Fatal(err)
	}

	meta, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:             "scroll-sess",
		Title:          "Scroll Test Session",
		Cwd:            tmp,
		OwnerPrincipal: authz.DaemonOwner(),
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "holder-scroll", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	for id, st := range map[string]store.AgentState{
		"agt_scroll_idle": store.AgentStateIdleWarm,
		"agt_scroll_live": store.AgentStateActive,
	} {
		if _, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: id, Name: id, Origin: store.AgentOriginManaged, Kind: "worker", State: st, Harness: "claude-code"},
			WorkDir:         tmp,
			EnvironmentKind: "local_dir",
			IsolationLevel:  "I2",
			AccessMode:      "rw",
		}, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := orch.PublishAgentEvent(orchestrator.AgentStreamEvent{
		AgentID:   "agt_scroll_live",
		TaskID:    "tsk_scroll_1",
		TurnSeq:   1,
		Type:      orchestrator.StreamEventToolStart,
		CallID:    "call_scroll_1",
		ToolName:  "bash",
		ToolArgs:  `{"command":"echo hi"}`,
		Timestamp: now.Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	apiSrv := api.NewServer(mgr, filepath.Join(tmp, "api.sock"))
	apiSrv.SetOrchestrator(orch)
	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	h := webSrv.Handler()
	n, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	lr := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+n.LoginPath, nil)
	lr.RemoteAddr = "127.0.0.1:4242"
	lrec := httptest.NewRecorder()
	h.ServeHTTP(lrec, lr)
	if lrec.Code != http.StatusSeeOther || len(lrec.Result().Cookies()) == 0 {
		t.Fatalf("login failed: status=%d", lrec.Code)
	}

	return &scrollFixture{
		h:      h,
		cookie: lrec.Result().Cookies()[0],
		sessID: meta.ID,
		idleID: "agt_scroll_idle",
		liveID: "agt_scroll_live",
	}
}

func TestWebUI_TranscriptScrollControllerPresentAndSafe(t *testing.T) {
	f := newScrollFixture(t)
	unconditionalScrollRe := regexp.MustCompile(`pane\.scrollTop\s*=\s*pane\.scrollHeight`)

	// 1. Session view: initPane must run AFTER .js-md markdown rendering and ACTIVE_STEPS_INIT,
	// and there must be zero unconditional pane.scrollTop = pane.scrollHeight writes.
	sessHTML := f.get(t, "/?session="+f.sessID)
	for _, want := range []string{
		`id="messages-pane"`,
		`window.yokeTranscriptScroll`,
		`htmx:beforeSwap`,
		`htmx:afterSwap`,
		`htmx:afterSettle`,
		`htmx:swapError`,
		`DOMContentLoaded`,
		`overflow-anchor: none`,
		`window.yokeTranscriptScroll.initPane(pane)`,
		`window.yokeTranscriptScroll.withStickyScroll(pane`,
		`window.yokeTranscriptScroll.onContentUpdate(el)`,
		`closestTranscriptPane`,
		`wasNearBottom`,
		`setScrollTop(pane, snap.scrollTop, false)`,
	} {
		if !strings.Contains(sessHTML, want) {
			t.Errorf("session view missing %q", want)
		}
	}
	if unconditionalScrollRe.MatchString(sessHTML) {
		t.Fatalf("session view still contains unconditional pane.scrollTop = pane.scrollHeight")
	}
	mdIdx := strings.Index(sessHTML, `document.querySelectorAll('.js-md')`)
	stepsIdx := strings.Index(sessHTML, `Array.isArray(ACTIVE_STEPS_INIT)`)
	initIdx := strings.Index(sessHTML, `window.yokeTranscriptScroll.initPane(pane)`)
	if mdIdx < 0 || stepsIdx < 0 || initIdx < 0 {
		t.Fatalf("expected markdown, ACTIVE_STEPS_INIT, and initPane hooks in session view")
	}
	if initIdx < mdIdx || initIdx < stepsIdx {
		t.Fatalf("session initPane (%d) must execute after markdown rendering (%d) and ACTIVE_STEPS_INIT (%d)", initIdx, mdIdx, stepsIdx)
	}

	// 2. Managed-agent views (both idle and active): initPane must run unconditionally (not only
	// when active), SSE mutations must use withStickyScroll, and active agent trace must poll
	// inside #agent-messages-pane with scroll-preservation hooks active.
	for _, agentID := range []string{f.idleID, f.liveID} {
		body := f.get(t, "/?agent="+agentID)
		for _, want := range []string{
			`id="agent-messages-pane"`,
			`window.yokeTranscriptScroll`,
			`htmx:beforeSwap`,
			`htmx:afterSwap`,
			`htmx:afterSettle`,
			`window.yokeTranscriptScroll.initPane(pane)`,
			`window.yokeTranscriptScroll.withStickyScroll(pane`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("agent %s view missing %q", agentID, want)
			}
		}
		if unconditionalScrollRe.MatchString(body) {
			t.Fatalf("agent %s view still contains unconditional pane.scrollTop = pane.scrollHeight", agentID)
		}
		// Ensure initPane sits outside the `if (window.yokeAgentActive)` guard so idle/sleeping/retired
		// agents also land at the bottom on load.
		activeGuard := "if (window.yokeAgentActive) {\n        startLiveWorking('Working...');\n      }\n      window.yokeTranscriptScroll.initPane(pane);"
		if !strings.Contains(body, activeGuard) {
			t.Fatalf("agent %s view must call initPane unconditionally after the active guard", agentID)
		}
	}

	liveHTML := f.get(t, "/?agent="+f.liveID)
	if !strings.Contains(liveHTML, `id="agent-trace"`) || !strings.Contains(liveHTML, `hx-trigger="every 2s"`) || !strings.Contains(liveHTML, `hx-swap="outerHTML"`) {
		t.Fatalf("active agent view missing 2s outerHTML polling #agent-trace")
	}
	// Trace fragment itself must remain pure markup (no inline script resetting scroll on every swap).
	traceFrag := f.get(t, "/ui/agents/"+f.liveID+"/trace")
	if strings.Contains(traceFrag, "<script") {
		t.Fatalf("agent-trace partial must not embed inline script tags: %s", traceFrag)
	}
}
