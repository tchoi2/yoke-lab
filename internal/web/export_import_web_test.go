package web

import (
	"net/http"
	"testing"

	"github.com/tchoi2/yoke/internal/api"
)

func TestStrictBearerTCPPathsIncludeExportImport(t *testing.T) {
	srv := api.NewServer(nil, "")
	strict := map[string]bool{}
	for _, rt := range srv.RegisteredRoutes() {
		if rt.StrictTCPBearer {
			strict[rt.Method+" "+rt.Pattern] = true
		}
	}
	mustRequire := []string{
		http.MethodPost + " /v1/sessions/{id}/export",
		http.MethodPost + " /v1/sessions/exports/{staging_id}/confirm",
		http.MethodPost + " /v1/sessions/import",
	}
	for _, pat := range mustRequire {
		if !strict[pat] {
			t.Fatalf("RegisteredRoutes strict flag for %q = false, want true", pat)
		}
	}
}
