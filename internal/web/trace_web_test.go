package web_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

type traceFixture struct {
	h      http.Handler
	cookie *http.Cookie
	orch   *orchestrator.Orchestrator
}

func (f *traceFixture) get(t *testing.T, path string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
	req.RemoteAddr = "127.0.0.1:4242"
	req.AddCookie(f.cookie)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func (f *traceFixture) publish(t *testing.T, ev orchestrator.AgentStreamEvent) {
	t.Helper()
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if _, err := f.orch.PublishAgentEvent(ev); err != nil {
		t.Fatalf("PublishAgentEvent: %v", err)
	}
}

// newTraceFixture boots the web UI with an orchestrator and two managed agents: an idle one
// (agt_trace_idle) and a running one (agt_trace_live).
func newTraceFixture(t *testing.T) *traceFixture {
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
		Store: ds, Driver: orchestrator.NewLocalPlacementDriver(ds, tmp), SpecIndex: mgr.SpecIndex(),
		Descriptors: spec.DefaultDescriptorCatalog(), RuntimeIsolation: "I2", MemoryRootDir: filepath.Join(tmp, "memory"),
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "holder-trace", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	for id, st := range map[string]store.AgentState{"agt_trace_idle": store.AgentStateIdleWarm, "agt_trace_live": store.AgentStateActive} {
		if _, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
			Agent:           store.Agent{ID: id, Name: id, Origin: store.AgentOriginManaged, Kind: "worker", State: st, Harness: "claude-code"},
			WorkDir:         tmp,
			EnvironmentKind: "local_dir", IsolationLevel: "I2", AccessMode: "rw",
		}, now); err != nil {
			t.Fatal(err)
		}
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
	if len(lrec.Result().Cookies()) == 0 {
		t.Fatalf("login failed: %d", lrec.Code)
	}
	return &traceFixture{h: h, cookie: lrec.Result().Cookies()[0], orch: orch}
}

func TestWebUI_AgentTraceRendersThinkingToolCardsAndRedactsSecrets(t *testing.T) {
	f := newTraceFixture(t)
	const id = "agt_trace_idle"
	base := orchestrator.AgentStreamEvent{AgentID: id, TaskID: "tsk_t1", TurnSeq: 1}
	ev := func(typ orchestrator.AgentStreamEventType, mod func(*orchestrator.AgentStreamEvent)) {
		e := base
		e.Type = typ
		mod(&e)
		f.publish(t, e)
	}
	ev(orchestrator.StreamEventRunStart, func(e *orchestrator.AgentStreamEvent) {})
	ev(orchestrator.StreamEventThoughtDelta, func(e *orchestrator.AgentStreamEvent) { e.Text = "Let me check the config. " })
	ev(orchestrator.StreamEventThoughtDelta, func(e *orchestrator.AgentStreamEvent) { e.Text = "key is sk-ant-api03-THINKSECRET111 ok" })
	ev(orchestrator.StreamEventToolStart, func(e *orchestrator.AgentStreamEvent) {
		e.CallID, e.ToolName = "call_ok", "bash"
		e.ToolArgs = `{"command":"curl -H 'Authorization: Bearer ARGSECRETtoken1234567890' https://example.test sk-ant-api03-ARGSECRET222"}`
	})
	ev(orchestrator.StreamEventToolEnd, func(e *orchestrator.AgentStreamEvent) {
		e.CallID, e.ToolName, e.DurationMs = "call_ok", "bash", 1200
		e.Text = "HTTP 200 token sk-ant-api03-RESULTSECRET333 " + strings.Repeat("x", 600)
	})
	ev(orchestrator.StreamEventToolStart, func(e *orchestrator.AgentStreamEvent) {
		e.CallID, e.ToolName, e.ToolArgs = "call_bad", "read", `{"path":"/etc/nope"}`
	})
	ev(orchestrator.StreamEventToolEnd, func(e *orchestrator.AgentStreamEvent) {
		e.CallID, e.ToolName, e.IsError, e.Text = "call_bad", "read", true, "no such file; Bearer RESULTSECRETbearer99887766"
	})
	ev(orchestrator.StreamEventError, func(e *orchestrator.AgentStreamEvent) {
		e.IsError, e.Text = true, "provider failed with sk-ant-api03-ERRSECRET444"
	})

	if out := os.Getenv("YOKE_PROOF_HTML_OUT"); out != "" {
		frag := f.get(t, "/ui/agents/"+id+"/trace")
		if err := os.WriteFile(out, []byte(frag), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/?agent=" + id, "/ui/agents/" + id + "/trace"} {
		body := f.get(t, path)
		for _, want := range []string{
			`<details class="trace-thinking">`, `class="badge accent">thinking`,
			`data-call-id="call_ok"`, `badge green">ok`, `1.2s`, `<strong>bash</strong>`,
			`class="trace-tool trace-error" data-call-id="call_bad"`, `badge red">error`,
			`<div class="trace-error">`, `<details class="trace-full">`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: trace HTML missing %q", path, want)
			}
		}
		for _, secret := range []string{"THINKSECRET111", "ARGSECRET222", "ARGSECRETtoken1234567890", "RESULTSECRET333", "RESULTSECRETbearer99887766", "ERRSECRET444"} {
			if strings.Contains(body, secret) {
				t.Fatalf("%s: secret %q leaked into rendered trace HTML", path, secret)
			}
		}
		if !strings.Contains(body, "[redacted]") && !strings.Contains(body, "REDACTED") && !strings.Contains(strings.ToLower(body), "redacted") {
			t.Errorf("%s: expected a redaction placeholder in the trace", path)
		}
	}
}

func TestWebUI_AgentTracePollsOnlyWhileRunning(t *testing.T) {
	f := newTraceFixture(t)
	for _, id := range []string{"agt_trace_idle", "agt_trace_live"} {
		f.publish(t, orchestrator.AgentStreamEvent{AgentID: id, TaskID: "tsk_p", TurnSeq: 1, Type: orchestrator.StreamEventToolStart, CallID: "c", ToolName: "bash", ToolArgs: `{"command":"ls"}`})
	}
	live := f.get(t, "/ui/agents/agt_trace_live/trace")
	if !strings.Contains(live, `hx-get="/ui/agents/agt_trace_live/trace"`) || !strings.Contains(live, `hx-trigger="every 2s"`) || !strings.Contains(live, `hx-swap="outerHTML"`) {
		t.Fatalf("running agent trace must poll itself via htmx:\n%s", live)
	}
	if !strings.Contains(live, `badge amber">running`) {
		t.Fatalf("running tool/turn must be badged running")
	}
	// An idle agent with an unfinished tool event still renders the card, but never polls.
	idle := f.get(t, "/ui/agents/agt_trace_idle/trace")
	if strings.Contains(idle, "hx-trigger") || strings.Contains(idle, "hx-get=\"/ui/agents/agt_trace_idle/trace\" ") || strings.Contains(idle, `badge amber">running`) {
		t.Fatalf("idle agent must neither poll nor show a running turn even with an unfinished tool event:\n%s", idle)
	}
	// The full page includes the polling container for the running agent.
	page := f.get(t, "/?agent=agt_trace_live")
	if !strings.Contains(page, `id="agent-trace"`) || !strings.Contains(page, `hx-trigger="every 2s"`) {
		t.Fatalf("agent page must embed the polling trace container")
	}
}

func TestWebUI_AgentTraceCollapsesLongTurns(t *testing.T) {
	f := newTraceFixture(t)
	const id = "agt_trace_idle"
	for i := 0; i < 120; i++ {
		cid := fmt.Sprintf("c%03d", i)
		f.publish(t, orchestrator.AgentStreamEvent{AgentID: id, TaskID: "tsk_long", TurnSeq: 1, Type: orchestrator.StreamEventToolStart, CallID: cid, ToolName: "bash", ToolArgs: `{"command":"echo ` + cid + `"}`})
		f.publish(t, orchestrator.AgentStreamEvent{AgentID: id, TaskID: "tsk_long", TurnSeq: 1, Type: orchestrator.StreamEventToolEnd, CallID: cid, ToolName: "bash", Text: "out " + cid, DurationMs: 5})
	}
	short := f.get(t, "/ui/agents/"+id+"/trace")
	n := strings.Count(short, `<details class="trace-tool`)
	if n == 0 || n > 40 {
		t.Fatalf("default view must show at most 40 cards, got %d", n)
	}
	if !strings.Contains(short, "earlier items hidden") || !strings.Contains(short, `hx-get="/ui/agents/`+id+`/trace?all=1"`) {
		t.Fatalf("collapsed view must offer to load the rest")
	}
	full := f.get(t, "/ui/agents/"+id+"/trace?all=1")
	if m := strings.Count(full, `<details class="trace-tool`); m <= n {
		t.Fatalf("all=1 must load more cards than the collapsed view (%d <= %d)", m, n)
	}
}
