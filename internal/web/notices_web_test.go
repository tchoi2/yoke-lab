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
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/web"
)

// noticeUIFixture boots a web server whose managed agent has one completed task (a real
// user prompt) and one recorded wake notice carrying a planted secret.
func noticeUIFixture(t *testing.T) (h http.Handler, cookie *http.Cookie, agentID string) {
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

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "holder-notice", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	agentID = "agt_notice_ui"
	if _, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent:           store.Agent{ID: agentID, Name: "notice-ui", Origin: store.AgentOriginManaged, Kind: "worker", State: store.AgentStateIdleWarm, Harness: "claude-code"},
		WorkDir:         tmp,
		EnvironmentKind: "local_dir", IsolationLevel: "I2", AccessMode: "rw",
	}, now); err != nil {
		t.Fatal(err)
	}
	if err := ds.CommitTurnOutcome(fence, store.CommitTurnOutcomeReq{
		AgentID: agentID, State: store.AgentStateIdleWarm,
		Task: &store.Task{ID: "tsk_notice_1", AgentID: agentID, Prompt: "please fix the flaky test", Status: store.TaskStatusCompleted, Outcome: "completed", Report: "fixed", CompletedAt: now.Format(time.RFC3339Nano)},
	}, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ds.RecordAgentNotice(store.AgentNotice{
		AgentID: agentID, Kind: "environment_notice", Subkind: "wake", Sender: "control_plane", TaskID: "tsk_notice_1",
		Text: "[environment notice] Your sandbox was recreated from your last workspace snapshot. token sk-ant-api03-NOTICESECRET123 here.",
		Tier: "cold", SnapshotRestored: true, SetupRan: true, IgnoredDirs: []string{"node_modules", ".venv"},
	}, now); err != nil {
		t.Fatal(err)
	}

	webSrv, err := web.NewServer(cfg, mgr, api.NewServer(mgr, filepath.Join(tmp, "api.sock")))
	if err != nil {
		t.Fatal(err)
	}
	h = webSrv.Handler()
	n, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	lr := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+n.LoginPath, nil)
	lr.RemoteAddr = "127.0.0.1:4242"
	lrec := httptest.NewRecorder()
	h.ServeHTTP(lrec, lr)
	if lrec.Code != http.StatusSeeOther || len(lrec.Result().Cookies()) == 0 {
		t.Fatalf("login status=%d", lrec.Code)
	}
	return h, lrec.Result().Cookies()[0], agentID
}

func TestWebUI_WakeNoticeRendersAsSystemChipNotUserBubble(t *testing.T) {
	h, cookie, agentID := noticeUIFixture(t)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/?agent="+agentID, nil)
	req.RemoteAddr = "127.0.0.1:4242"
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	body := rec.Body.String()

	chip := regexp.MustCompile(`(?s)<details class="msg-notice" data-notice-kind="environment_notice">.*?</details>`).FindString(body)
	if chip == "" {
		t.Fatalf("no system notice chip rendered")
	}
	for _, want := range []string{
		`<span class="badge accent">system</span>`,
		"Sandbox recreated (cold wake)",
		"<dt>kind</dt><dd>environment_notice</dd>",
		"<dt>sender</dt><dd>control_plane</dd>",
		"<dt>tier</dt><dd>cold</dd>",
		"<dt>snapshot_restored</dt><dd>true</dd>",
		"<dt>setup_ran</dt><dd>true</dd>",
		"node_modules, .venv",
		"[environment notice] Your sandbox was recreated",
	} {
		if !strings.Contains(chip, want) {
			t.Errorf("chip missing %q\n%s", want, chip)
		}
	}
	// Secret redaction is preserved inside the expanded text.
	if strings.Contains(body, "NOTICESECRET123") {
		t.Fatalf("secret leaked into rendered HTML")
	}
	// The notice never appears inside a user bubble; the real prompt still does.
	for _, m := range regexp.MustCompile(`(?s)<div class="msg-user">(.*?)</div>`).FindAllStringSubmatch(body, -1) {
		if strings.Contains(m[1], "environment notice") || strings.Contains(m[1], "yoke-notice") {
			t.Fatalf("notice leaked into a user bubble: %q", m[1])
		}
	}
	if !strings.Contains(body, `<div class="msg-user">please fix the flaky test</div>`) {
		t.Fatalf("expected the real user prompt in its own bubble")
	}
	// The chip precedes the task it was delivered with.
	if strings.Index(body, `data-notice-kind="environment_notice"`) > strings.Index(body, "please fix the flaky test") {
		t.Fatalf("notice chip must precede the user prompt of its turn")
	}
}

func TestAgentLogsAPIReturnsStructuredNoticesRedacted(t *testing.T) {
	n := []store.AgentNotice{
		{ID: 2, Text: "later sk-ant-api03-LOGSECRET1", IgnoredDirs: []string{"a"}},
		{ID: 1, Text: "earlier", IgnoredDirs: nil},
	}
	got := api.RedactAgentNotices(n)
	if len(got) != 2 || got[0].ID != 1 || got[1].ID != 2 {
		t.Fatalf("notices must be returned oldest first: %+v", got)
	}
	if strings.Contains(got[1].Text, "LOGSECRET1") {
		t.Fatalf("secret not redacted: %q", got[1].Text)
	}
	if got[0].IgnoredDirs == nil {
		t.Fatalf("ignored_dirs must serialize as [] not null")
	}
}
