package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
)

type noopProv struct{}

func (noopProv) ContextWindow(string) int { return 1_048_576 }
func (noopProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}

func TestAPISocketAndWebSecurityGuards(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")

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

	// Verify SSR renders Claude-style Light default, Pinned + Recent groups, Gemini Neon 4 (1049k), and Right Details Pane!
	resp, err := http.Get(ts.URL + "/?session=ui-test")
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
	cosResp, err := http.Get(ts.URL + "/?session=cos")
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
	noRedirectClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	customBotRepo := filepath.Join(tmp, "custom-bots", "ops-cos")
	botForm := url.Values{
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

	if _, err := os.Stat(filepath.Join(customBotRepo, ".tawl", "session.json")); err != nil {
		t.Fatalf("expected custom-bots/ops-cos/.tawl/session.json: %v", err)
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
