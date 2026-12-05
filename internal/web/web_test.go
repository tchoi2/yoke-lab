package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
)

type noopProv struct{}

func (noopProv) ContextWindow(string) int { return 200_000 }
func (noopProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}

func TestAPISocketAndWebSecurityGuards(t *testing.T) {
	tmp := t.TempDir()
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

	// 1. Test api.sock Client round-trip
	cli := api.NewClient(cfg.SocketPath)
	meta, err := cli.CreateSession(context.Background(), sessionmanager.CreateSessionReq{
		ID:    "ui-test",
		Title: "Web Test",
		Cwd:   tmp,
	})
	if err != nil || meta.ID != "ui-test" {
		t.Fatalf("api.sock create failed: %v", err)
	}

	// 2. Test Web UI SSR + DNS Rebinding Host Guard + Cross-Origin CSRF Protection!
	webSrv, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	// Valid localhost GET / renders session!
	resp, err := http.Get(ts.URL + "/?session=ui-test")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on Web UI, got %v / %v", resp, err)
	}
	_ = resp.Body.Close()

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
	_ = csrfResp.Body.Close()
}
