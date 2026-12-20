package web

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func TestAILabStaticAssetsEmbedded(t *testing.T) {
	cfg := config.Default()
	apiSrv := api.NewServer(nil, "")
	ws, err := NewServer(cfg, nil, apiSrv)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := ws.UnixHandler()

	for _, p := range []string{
		"/static/ailab/ailab_hud.css",
		"/static/ailab/ailab_hud.js",
		"/static/ailab/ailab_uploads.js",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("expected 200 non-empty for %s, got %d (%d bytes)", p, rec.Code, rec.Body.Len())
		}
	}

	// Verify 15%/7.5% quota guard copy is present in ailab_hud.js.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/ailab/ailab_hud.js", nil))
	if !strings.Contains(rec.Body.String(), "BG PAUSED") || !strings.Contains(rec.Body.String(), "quota_reserve_floor") {
		t.Fatalf("ailab_hud.js missing expected quota guard UI markers")
	}
}

func TestUnixGatewayRendersWorkspaceWithoutSignInPage(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.SocketPath = filepath.Join(runDir, "api.sock")
	cfg.ListenAddr = "none"
	cfg.AILab = config.AILabConfig{
		Enabled:           true,
		Owner:             "tomas",
		TrustedGatewayUID: os.Getuid(),
	}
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
	apiSrv.SetTrustedGatewayUID(os.Getuid())
	ws, err := NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	apiSrv.SetUnixHandler(ws.UnixHandler())
	if err := apiSrv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	defer apiSrv.Close()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", cfg.SocketPath)
			},
		},
	}
	resp, err := client.Get("http://localhost/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	s := string(body)
	if strings.Contains(s, "Sign in to YOKE") {
		t.Fatalf("got Sign in to YOKE page over trusted Unix gateway socket! body=%s", s[:min(300, len(s))])
	}
	if !strings.Contains(s, "ailab_hud.js") {
		t.Fatalf("expected full workspace HTML with ailab_hud.js, got: %s", s[:min(300, len(s))])
	}
}
