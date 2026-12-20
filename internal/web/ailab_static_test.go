package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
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
