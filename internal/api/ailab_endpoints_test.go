package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

type stubCatalogProvider struct{}

func (stubCatalogProvider) GenerateStream(_ context.Context, _ provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{}, nil
}

func (stubCatalogProvider) ContextWindow(_ string) int { return 131072 }

func (stubCatalogProvider) CatalogModels() []provider.ModelSpec {
	return []provider.ModelSpec{
		{ID: "local/qwen3-moe", Provider: "local", Available: true},
		{ID: "local/qwen3-coder", Provider: "local", Available: true},
		{ID: "gemini-4-neon", Provider: "gemini", Available: true},
	}
}

func (stubCatalogProvider) ProviderStatuses() []provider.ProviderStatus { return nil }
func (stubCatalogProvider) PreferredModel(d string) string              { return d }

func newAILabTestServer(t *testing.T, labToolsURL string, localOnly bool) (*Server, *sessionmanager.Manager, string) {
	t.Helper()
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "vault.key")
	if err := os.WriteFile(keyPath, []byte("test-user-vault-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	attDir := filepath.Join(tmp, "attachments")
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.Model = "local/qwen3-moe"
	cfg.AILab = config.AILabConfig{
		Enabled:           true,
		Owner:             "tomas",
		TrustedGatewayUID: 9999,
		LocalOnly:         localOnly,
		LabToolsURL:       labToolsURL,
		VaultKeyFile:      keyPath,
		AttachmentsDir:    attDir,
		AllowedVaults:     []string{"tax_vault", "research_datasets"},
		Reserve5h:         0.15,
		ReserveWeekly:     0.075,
	}
	if localOnly {
		cfg.AILab.AllowedVaults = nil
		cfg.AILab.VaultKeyFile = ""
	}
	dstore, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = dstore.Close() })
	mgr, err := sessionmanager.New(cfg, dstore, stubCatalogProvider{})
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(func() { mgr.Close() })
	srv := NewServer(mgr, cfg.SocketPath)
	return srv, mgr, attDir
}

func TestAILabModelLockHTTP403AndEnclaveSeal(t *testing.T) {
	srv, mgr, _ := newAILabTestServer(t, "http://127.0.0.1:1", false)
	h := srv.Handler()

	// 1. Create a local_only_airlock session bound to tax_vault.
	body := `{"id":"tax-2025","title":"2025 Tax Review","cwd":"` + t.TempDir() + `","vault_ids":["tax_vault"],"engine_class":"local_only_airlock","model":"local/qwen3-moe"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/sessions", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create local_only_airlock session failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. PATCH config trying to switch to a cloud model MUST return HTTP 403.
	req = httptest.NewRequest(http.MethodPatch, "/v1/sessions/tax-2025/config", bytes.NewBufferString(`{"model":"gemini-4-neon"}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cloud model PATCH on local_only_airlock, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. PATCH config trying to mutate vault_ids or engine_class MUST return HTTP 403.
	req = httptest.NewRequest(http.MethodPatch, "/v1/sessions/tax-2025/config", bytes.NewBufferString(`{"engine_class":"cloud_agy"}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for engine_class mutation, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. POST submission trying to override model to cloud MUST return HTTP 403 (not swallowed!).
	req = httptest.NewRequest(http.MethodPost, "/v1/sessions/tax-2025/submissions", bytes.NewBufferString(`{"content":"leak this","delivery_mode":"follow_up","model":"gemini-4-neon"}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cloud model override on submit, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Child of local_only_airlock session cannot downgrade to cloud_agy (HTTP 403).
	childBad := `{"id":"tax-child-bad","title":"Bad Child","parent_session_id":"tax-2025","cwd":"` + t.TempDir() + `","engine_class":"cloud_agy","model":"gemini-4-neon"}`
	req = httptest.NewRequest(http.MethodPost, "/v1/sessions", bytes.NewBufferString(childBad))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for child downgrading local_only_airlock, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Create an independent cloud_agy session and verify two-way enclave seal.
	cloudBody := `{"id":"cloud-chat","title":"Cloud Chat","cwd":"` + t.TempDir() + `","engine_class":"cloud_agy","model":"gemini-4-neon"}`
	req = httptest.NewRequest(http.MethodPost, "/v1/sessions", bytes.NewBufferString(cloudBody))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create cloud_agy session failed: %d %s", rec.Code, rec.Body.String())
	}

	if err := mgr.CheckSessionEnclaveAccess("cloud-chat", store.EngineClassCloudAgy, "tax-2025"); !errors.Is(err, store.ErrPolicyViolation) {
		t.Fatalf("cloud->enclave must be blocked with ErrPolicyViolation, got %v", err)
	}
	if err := mgr.CheckSessionEnclaveAccess("tax-2025", store.EngineClassLocalOnlyAirlock, "cloud-chat"); !errors.Is(err, store.ErrPolicyViolation) {
		t.Fatalf("enclave->cloud must be blocked with ErrPolicyViolation, got %v", err)
	}
	if err := mgr.CheckSessionEnclaveAccess("tax-2025", store.EngineClassLocalOnlyAirlock, "tax-2025"); err != nil {
		t.Fatalf("self access should succeed, got %v", err)
	}
}

func TestAILabUploadPreStageBlockHTTP422(t *testing.T) {
	mockLabTools := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/attachments/scan" {
			if r.Header.Get("X-Lab-User-Key") != "test-user-vault-key" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"status":"blocked","code":"sensitive_doc_blocked_from_cloud","reason":"Detected Form W-2 / SSN"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockLabTools.Close()

	srv, _, attDir := newAILabTestServer(t, mockLabTools.URL, false)
	h := srv.Handler()

	// Create cloud session and local session.
	for _, payload := range []string{
		`{"id":"cloud-up","title":"Cloud","cwd":"` + t.TempDir() + `","engine_class":"cloud_agy","model":"gemini-4-neon"}`,
		`{"id":"local-up","title":"Local","cwd":"` + t.TempDir() + `","vault_ids":["tax_vault"],"engine_class":"local_only_airlock","model":"local/qwen3-moe"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/v1/sessions", bytes.NewBufferString(payload))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create session failed: %d %s", rec.Code, rec.Body.String())
		}
	}

	// Upload sensitive PDF to cloud_agy session -> MUST return HTTP 422 AND delete staged temp file!
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, _ := mw.CreateFormFile("file", "2025_W2.pdf")
	_, _ = part.Write([]byte("%PDF-1.4 Fake W-2 Wage and Tax Statement SSN 123-45-6789"))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/sessions/cloud-up/attachments", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected HTTP 422 on sensitive cloud upload, got %d: %s", rec.Code, rec.Body.String())
	}
	entries, _ := os.ReadDir(filepath.Join(attDir, "cloud-up"))
	if len(entries) != 0 {
		t.Fatalf("expected 0 staged files after HTTP 422 block, found %d", len(entries))
	}

	// Upload PNG image to local_only_airlock session -> succeeds (HTTP 201) and stores blob_sha256 in session.db.
	var imgBuf bytes.Buffer
	mw2 := multipart.NewWriter(&imgBuf)
	part2, _ := mw2.CreateFormFile("file", "receipt.png")
	// Minimal PNG header
	_, _ = part2.Write([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"))
	_ = mw2.Close()

	req = httptest.NewRequest(http.MethodPost, "/v1/sessions/local-up/attachments", &imgBuf)
	req.Header.Set("Content-Type", mw2.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected HTTP 201 on local image upload, got %d: %s", rec.Code, rec.Body.String())
	}
	var upResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &upResp); err != nil {
		t.Fatal(err)
	}
	if upResp["blob_sha256"] == "" {
		t.Fatalf("expected non-empty blob_sha256 for PNG upload: %+v", upResp)
	}
}

func TestAILabTreePolicyAndTrustedGatewayUID(t *testing.T) {
	srv, _, _ := newAILabTestServer(t, "http://127.0.0.1:1", false)
	h := srv.Handler()

	// Create parent + child sessions.
	for _, payload := range []string{
		`{"id":"cos-root","title":"Chief of Staff","cwd":"` + t.TempDir() + `","vault_ids":["tax_vault"],"engine_class":"local_only_airlock","model":"local/qwen3-moe"}`,
		`{"id":"cos-worker","title":"Tax Audit Worker","parent_session_id":"cos-root","cwd":"` + t.TempDir() + `","model":"local/qwen3-moe"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/v1/sessions", bytes.NewBufferString(payload))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create session failed: %d %s", rec.Code, rec.Body.String())
		}
	}

	// Verify /v1/ailab/tree nests cos-worker under cos-root with inherited local_only_airlock badge.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/ailab/tree", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/ailab/tree failed: %d %s", rec.Code, rec.Body.String())
	}
	var treeResp struct {
		Roots []AILabTreeNode `json:"roots"`
		Total int             `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &treeResp); err != nil {
		t.Fatal(err)
	}
	if treeResp.Total != 2 || len(treeResp.Roots) != 1 || len(treeResp.Roots[0].Children) != 1 {
		t.Fatalf("unexpected tree structure: %+v", treeResp)
	}
	child := treeResp.Roots[0].Children[0]
	if child.Depth != 1 || child.EngineClass != store.EngineClassLocalOnlyAirlock || child.Badge != "🔒 LOCAL + AIRLOCK" {
		t.Fatalf("child failed to inherit enclave badge: %+v", child)
	}

	// Verify /v1/ailab/policy exposes 15% / 7.5% reserve floor hints.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/ailab/policy", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/ailab/policy failed: %d", rec.Code)
	}
	var pol map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &pol)
	if pol["reserve_5h"] != 0.15 || pol["reserve_weekly"] != 0.075 {
		t.Fatalf("unexpected policy reserve values: %+v", pol)
	}

	// Verify trusted gateway UID mapping via deriveRequestPrincipal even when
	// peer.PID is cross-UID/unreadable in /proc/<pid>/environ (must NOT classify as agent!).
	r := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	ctx := context.WithValue(r.Context(), peerInfoCtxKey{}, PeerInfo{
		Transport:   "unix",
		HasPeerCred: true,
		UID:         9999,
		GID:         9999,
		PID:         999999999, // unreadable/non-existent PID simulating cross-UID /proc/environ EACCES
	})
	p := srv.deriveRequestPrincipal(r.WithContext(ctx))
	if p.IsAgent() {
		t.Fatalf("trusted gateway UID must never be misclassified as agent: got %s", p)
	}
	if p.String() != authz.LocalUID(os.Getuid()).String() {
		t.Fatalf("expected trusted gateway UID 9999 to map to daemon UID %s, got %s", authz.LocalUID(os.Getuid()), p)
	}
}
