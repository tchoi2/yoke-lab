package orchestrator_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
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
	"github.com/tchoi2/yoke/internal/web"
)

// TestWebUIShowsRealWakeNoticeAsChipAfterSleepWake drives a real sleep -> wake of a remote
// managed agent (fake sandbox driver, scripted native harness) and renders the agent in the
// Web UI. The wake notice must appear as its own system chip, never inside the user bubble of
// the turn it preceded. Set YOKE_PROOF_HTML_OUT to also dump the rendered agent view.
func TestWebUIShowsRealWakeNoticeAsChipAfterSleepWake(t *testing.T) {
	specTOML := specWithSections("notice-ui", `[execution.sandbox]
setup_script = """
echo run >> .setup_runs
mkdir -p node_modules/dep
"""
setup_timeout = "30s"
`)
	s := newSnapshotControlsStack(t, "notice-ui", specTOML, setupProbe, false)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	const agentID = "agt_notice-ui"

	s.runTurn(t, ctx, agentID, 1, true, "turn one")
	s.adv(3 * time.Minute)
	if err := s.orch.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce(sleep): %v", err)
	}
	s.runTurn(t, ctx, agentID, 2, false, "please rebuild the project")
	if _, n := s.out(2); n != 1 {
		t.Fatalf("expected the wake notice in the harness context exactly once, got %d", n)
	}

	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Normalize()
	mgr, err := sessionmanager.New(cfg, s.ds, provider.NewRouter(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	webSrv, err := web.NewServer(cfg, mgr, api.NewServer(mgr, filepath.Join(tmp, "api.sock")))
	if err != nil {
		t.Fatal(err)
	}
	h := webSrv.Handler()
	nonce, err := webSrv.MintLoginNonce(authz.DaemonOwner())
	if err != nil {
		t.Fatal(err)
	}
	lr := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+nonce.LoginPath, nil)
	lr.RemoteAddr = "127.0.0.1:4242"
	lrec := httptest.NewRecorder()
	h.ServeHTTP(lrec, lr)
	if len(lrec.Result().Cookies()) == 0 {
		t.Fatalf("login failed: %d", lrec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/?agent="+agentID, nil)
	req.RemoteAddr = "127.0.0.1:4242"
	req.AddCookie(lrec.Result().Cookies()[0])
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET agent view: %d", rec.Code)
	}
	body := rec.Body.String()

	chip := regexp.MustCompile(`(?s)<details class="msg-notice" data-notice-kind="environment_notice">.*?</details>`).FindString(body)
	if chip == "" {
		t.Fatalf("no wake notice chip in the agent view")
	}
	for _, want := range []string{"Sandbox recreated (cold wake)", "<dt>tier</dt><dd>cold</dd>", "<dt>snapshot_restored</dt><dd>true</dd>", "<dt>setup_ran</dt><dd>true</dd>", "<dt>sender</dt><dd>control_plane</dd>"} {
		if !strings.Contains(chip, want) {
			t.Errorf("chip missing %q", want)
		}
	}
	for _, m := range regexp.MustCompile(`(?s)<div class="msg-user">(.*?)</div>`).FindAllStringSubmatch(body, -1) {
		if strings.Contains(m[1], "environment notice") || strings.Contains(m[1], "yoke-notice") {
			t.Fatalf("notice leaked into a user bubble: %q", m[1])
		}
	}
	if !strings.Contains(body, `<div class="msg-user">please rebuild the project</div>`) {
		t.Fatalf("expected the real user prompt in its own bubble")
	}
	if strings.Index(body, "data-notice-kind=") > strings.Index(body, `<div class="msg-user">please rebuild the project</div>`) {
		t.Fatalf("chip must precede the user prompt of the turn it was delivered with")
	}

	if out := os.Getenv("YOKE_PROOF_HTML_OUT"); out != "" {
		i := strings.Index(body, `<details class="msg-notice"`)
		j := strings.Index(body, `<div class="msg-user">please rebuild the project</div>`)
		if i >= 0 && j > i {
			snippet := body[i : j+len(`<div class="msg-user">please rebuild the project</div>`)]
			if err := os.WriteFile(out, []byte(snippet+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
