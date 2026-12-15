package tui

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/web"
)

func TestWrapVisualLinesAndCommitViewport(t *testing.T) {
	lines := WrapVisualLines("abcdefghij\n123", 4)
	if len(lines) != 4 || lines[0] != "abcd" || lines[2] != "ij" || lines[3] != "123" {
		t.Fatalf("unexpected wrapped lines: %+v", lines)
	}

	var buf bytes.Buffer
	vp := NewInlineViewport(&buf)
	vp.AppendDelta("hello ")
	vp.AppendDelta("stream")
	vp.FlushAll()
	if !strings.Contains(buf.String(), "hello stream") {
		t.Fatalf("expected non-tty passthrough output, got %q", buf.String())
	}
}

type syncStubProvider struct{}

func (syncStubProvider) ContextWindow(string) int { return 200_000 }
func (syncStubProvider) GenerateStream(_ context.Context, _ provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error) {
	reply := "SYNCED REPLY OK"
	if cb.OnTextDelta != nil {
		cb.OnTextDelta(reply)
	}
	return provider.GenerateResult{
		Parts:        []store.MessagePart{{Text: reply}},
		InputTokens:  25,
		OutputTokens: 8,
		CostUSD:      0.0002,
	}, nil
}

func TestWebUIAndTUISessionSync(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_CONFIG", filepath.Join(tmp, "config.toml"))
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "s", "api.sock")
	cfg.ListenAddr = "127.0.0.1:0"

	dstore, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer dstore.Close()

	mgr, err := sessionmanager.New(cfg, dstore, syncStubProvider{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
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

	// 1. Sign in via one-time login nonce (matching `yoke web`) and create a session via Web UI HTTP form.
	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{
		Jar:           jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	loginNonce, err := api.NewClient(cfg.SocketPath).MintWebLoginNonce(context.Background())
	if err != nil {
		t.Fatalf("MintWebLoginNonce: %v", err)
	}
	respLogin, err := httpClient.Get(ts.URL + loginNonce.LoginPath)
	if err != nil || respLogin.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET /ui/login failed: %v / %v", respLogin, err)
	}
	_ = respLogin.Body.Close()

	respHome, err := httpClient.Get(ts.URL + "/")
	if err != nil || respHome.StatusCode != http.StatusOK {
		t.Fatalf("GET / after login failed: %v / %v", respHome, err)
	}
	homeBody, _ := io.ReadAll(respHome.Body)
	_ = respHome.Body.Close()
	csrfMatch := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`).FindSubmatch(homeBody)
	if len(csrfMatch) != 2 {
		t.Fatalf("expected window.YOKE_UI_CSRF in signed-in Web UI HTML")
	}
	csrfTok := string(csrfMatch[1])

	createForm := url.Values{
		"ui_csrf": {csrfTok},
		"id":      {"web-proj"},
		"title":   {"Web Created Project"},
		"cwd":     {tmp},
	}
	reqCreate, _ := http.NewRequest(http.MethodPost, ts.URL+"/ui/sessions/create", strings.NewReader(createForm.Encode()))
	reqCreate.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCreate.Header.Set("Sec-Fetch-Site", "same-origin")
	respCreate, err := httpClient.Do(reqCreate)
	if err != nil {
		t.Fatal(err)
	}
	_ = respCreate.Body.Close()
	if respCreate.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect from Web UI session create, got %d", respCreate.StatusCode)
	}

	// 2. Park a note in that session via the Web UI
	parkForm := url.Values{
		"ui_csrf": {csrfTok},
		"content": {"remember web note"},
		"mode":    {"park"},
	}
	reqPark, _ := http.NewRequest(http.MethodPost, ts.URL+"/ui/sessions/web-proj/send", strings.NewReader(parkForm.Encode()))
	reqPark.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPark.Header.Set("Sec-Fetch-Site", "same-origin")
	respPark, err := httpClient.Do(reqPark)
	if err != nil {
		t.Fatal(err)
	}
	_ = respPark.Body.Close()

	// 3. Open `yoke` TUI (with empty SessionID, just like typing `yoke`) -> must auto-sync `web-proj`,
	// display the parked note from Web UI, send a TUI message, stream the reply, and exit cleanly!
	cli := api.NewClient(cfg.SocketPath)
	var tuiOut bytes.Buffer
	tuiInput := strings.NewReader("/sessions\nhello from synced tui\n/exit\n")
	if err := RunSyncedTUI(context.Background(), cli, SyncedTUIOptions{
		Cwd:       tmp,
		ModeLabel: "systemd: yoke.service",
		SockPath:  cfg.SocketPath,
		WebURLs:   []string{ts.URL},
		In:        tuiInput,
		Out:       &tuiOut,
	}); err != nil {
		t.Fatalf("RunSyncedTUI failed: %v", err)
	}

	gotTUI := tuiOut.String()
	for _, want := range []string{"web-proj", "Web Created Project", "remember web note", "SYNCED REPLY OK"} {
		if !strings.Contains(gotTUI, want) {
			t.Fatalf("expected TUI output to contain %q, got:\n%s", want, gotTUI)
		}
	}

	// 4. Fetch the Web UI HTML and verify the TUI turn + model response are synced back in the browser!
	respIndex, err := httpClient.Get(ts.URL + "/?session=web-proj")
	if err != nil {
		t.Fatal(err)
	}
	defer respIndex.Body.Close()
	htmlBytes, _ := io.ReadAll(respIndex.Body)
	html := string(htmlBytes)
	for _, want := range []string{"hello from synced tui", "SYNCED REPLY OK"} {
		if !strings.Contains(html, want) {
			t.Fatalf("expected Web UI HTML to contain synced TUI turn %q, got:\n%s", want, html)
		}
	}
}

func TestSplitScreenVimBindingsAndWebUIMirrorLayout(t *testing.T) {
	app := NewSplitApp("/tmp/demo", []string{"http://127.0.0.1:7070"})
	var submittedText string
	var submittedMode store.DeliveryMode
	app.onAsync = func(fn func()) { fn() }

	sessions := []store.SessionIndexRow{
		{
			SessionMeta:  store.SessionMeta{ID: "cos", Title: "Chief of Staff", Kind: store.KindBot, Pinned: true, Cwd: "/home/user/yoke/bots/cos"},
			Model:        "gemini-4-neon",
			Effort:       "high",
			ActiveStatus: "idle",
			IsSettled:    true,
		},
		{
			SessionMeta:  store.SessionMeta{ID: "wrk-1", Title: "Refactor Auth", Kind: store.KindWorker, Cwd: "/home/user/repos/app"},
			Model:        "local/qwen3.8-27b",
			Effort:       "high",
			ActiveStatus: "idle",
			IsSettled:    true,
		},
	}
	app.SetSnapshot(sessions, sessionmanager.ManagerStatus{ModelInFlight: 1, ModelLimit: 8, ToolLimit: 16, TodaySpendUSD: 0.454}, []provider.ModelSpec{
		{ID: "gemini-4-neon", Provider: "gemini", Label: "Gemini Neon 4", ContextWindow: 1048576, Efforts: []string{"low", "medium", "high", "xhigh"}, Available: true},
	}, nil)
	app.SetActiveDetails(api.InspectResponse{
		Session:          sessions[0],
		SessionDBPath:    "/home/user/.local/share/yoke/sessions/cos/session.db",
		Config:           store.DefaultSessionConfig("gemini-4-neon"),
		ContextWindow:    1048576,
		EffectiveCompact: 500000,
		Messages: []store.Message{
			{Role: "user", Parts: []store.MessagePart{{Text: "Fetch my HSA overview"}}},
			{Role: "model", Parts: []store.MessagePart{
				{Thought: true, Text: "Checking HSA vault"},
				{FunctionCall: &store.FunctionCall{ID: "c1", Name: "bash", Args: []byte(`{"command":"ls -la ~/data"}`)}},
			}},
			{Role: "user", Parts: []store.MessagePart{{FunctionResponse: &store.FunctionResponse{ID: "c1", Name: "bash", Response: map[string]any{"output": "hsa_vault"}}}}},
			{Role: "model", Parts: []store.MessagePart{{Text: "| Year | Pool |\n| :--- | ---: |\n| 2026 | $1,983.98 |"}}},
		},
	}, true)

	// 1. Render split-pane layout (Sidebar + Main Chat) and verify condensed 1-line activity summary by default!
	frame := app.Render(120, 32)
	for _, want := range []string{
		"PINNED (1)",
		"Chief of Staff",
		"RECENT (1)",
		"Refactor Auth",
		"[+n Session]",
		"[+B Bot]",
		"Fetch my HSA overview",
		"Worked · 1 command · 1 thought",
		"$1,983.98",
		"[m Model: gemini-4-neon 1049k]",
		"[e Effort: high]",
		"-- NORMAL [CHAT] --",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("expected split-pane TUI frame to contain %q, got:\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "ls -la ~/data") {
		t.Fatalf("expected raw bash args to be condensed by default until 'z' is pressed")
	}
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'z'})
	expandedFrame := app.Render(120, 32)
	if !strings.Contains(expandedFrame, "ls -la ~/data") {
		t.Fatalf("expected 'z' to expand tool call details, got:\n%s", expandedFrame)
	}
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'z'})

	// 2. Press 'd' to toggle Right Session Details Drawer (3-pane Web UI mirror!)
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'd'})
	frameWithDetails := app.Render(130, 32)
	if !strings.Contains(frameWithDetails, "Session Details") || !strings.Contains(frameWithDetails, "Effective: 500k / 1049k window") {
		t.Fatalf("expected Details drawer in 3-pane frame, got:\n%s", frameWithDetails)
	}

	// 3. Vim navigation: 'h' focuses Sidebar, 'j' moves down to wrk-1, 'l' activates wrk-1 & focuses Chat!
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'h'})
	if app.focus != FocusSidebar {
		t.Fatalf("expected 'h' to focus Sidebar, got %v", app.focus)
	}
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'j'})
	if app.sidebarCursor != 1 {
		t.Fatalf("expected 'j' in Sidebar to move cursor to index 1, got %d", app.sidebarCursor)
	}
	// 'gg' jumps back to index 0, 'G' jumps to bottom index 1
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'g'})
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'g'})
	if app.sidebarCursor != 0 {
		t.Fatalf("expected 'gg' to jump to top session 0, got %d", app.sidebarCursor)
	}
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'G'})
	if app.sidebarCursor != 1 {
		t.Fatalf("expected 'G' to jump to bottom session 1, got %d", app.sidebarCursor)
	}
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'l'})
	if app.activeID != "wrk-1" || app.focus != FocusChat {
		t.Fatalf("expected 'l' to open wrk-1 and focus Chat, got active=%s focus=%v", app.activeID, app.focus)
	}

	// 4. 'i' enters INSERT mode, types text, 'Esc' returns to NORMAL preserving draft, 'Ctrl+D' exits TUI!
	app.HandleKey(KeyEvent{Kind: KeyRune, Rune: 'i'})
	if app.mode != ModeInsert {
		t.Fatalf("expected 'i' to enter INSERT mode")
	}
	for _, r := range "ship it" {
		app.HandleKey(KeyEvent{Kind: KeyRune, Rune: r})
	}
	app.HandleKey(KeyEvent{Kind: KeyEsc})
	if app.mode != ModeNormal || string(app.composerRunes) != "ship it" {
		t.Fatalf("expected Esc to return to NORMAL preserving draft, got mode=%s draft=%q", app.mode, string(app.composerRunes))
	}
	_ = submittedText
	_ = submittedMode

	if !app.HandleKey(KeyEvent{Kind: KeyCtrlD}) {
		t.Fatalf("expected Ctrl+D to exit TUI cleanly")
	}
}
