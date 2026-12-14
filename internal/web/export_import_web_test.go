package web

import "testing"

func TestStrictBearerTCPPathsIncludeExportImport(t *testing.T) {
	mustRequire := []string{
		"/v1/sessions/my-sess/export",
		"/v1/sessions/exports/exp_0123456789abcdef01234567/confirm",
		"/v1/sessions/import",
	}
	for _, p := range mustRequire {
		if !isStrictBearerTCPPath(p) {
			t.Fatalf("isStrictBearerTCPPath(%q) = false, want true", p)
		}
	}
}
