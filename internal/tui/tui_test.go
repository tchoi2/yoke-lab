package tui

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/web"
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
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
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

	// 1. Create a session via the Web UI HTTP form (simulating browser user)
	httpClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	createForm := url.Values{
		"id":    {"web-proj"},
		"title": {"Web Created Project"},
		"cwd":   {tmp},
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

	// 3. Open `tawl` TUI (with empty SessionID, just like typing `tawl`) -> must auto-sync `web-proj`,
	// display the parked note from Web UI, send a TUI message, stream the reply, and exit cleanly!
	cli := api.NewClient(cfg.SocketPath)
	var tuiOut bytes.Buffer
	tuiInput := strings.NewReader("/sessions\nhello from synced tui\n/exit\n")
	if err := RunSyncedTUI(context.Background(), cli, SyncedTUIOptions{
		Cwd:       tmp,
		ModeLabel: "systemd: tawl.service",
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
	respIndex, err := http.Get(ts.URL + "/?session=web-proj")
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
