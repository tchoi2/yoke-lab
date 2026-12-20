package gateway

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func startUnixEchoServer(t *testing.T, sockPath, label string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"daemon":        label,
				"path":          r.URL.Path,
				"spoof_cleared": r.Header.Get("X-Lab-Tools-Key"),
			})
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
}

func TestGatewayAuthCSRFIsolationAndProxies(t *testing.T) {
	tmp := t.TempDir()
	yokeRun := filepath.Join(tmp, "yoke")
	agyRun := filepath.Join(tmp, "agy")
	startUnixEchoServer(t, filepath.Join(yokeRun, "tomas", "api.sock"), "yoke-tomas")
	startUnixEchoServer(t, filepath.Join(yokeRun, "lingnan", "api.sock"), "yoke-lingnan")
	startUnixEchoServer(t, filepath.Join(yokeRun, "michael", "api.sock"), "yoke-michael")
	startUnixEchoServer(t, filepath.Join(agyRun, "tomas.sock"), "agy-tomas")

	mockSched := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"sched_key": r.Header.Get("X-Lab-Scheduler-Key"),
			"path":      r.URL.Path,
		})
	}))
	defer mockSched.Close()

	mockTools := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"gw_key":    r.Header.Get("X-Yoke-Gateway-Key"),
			"principal": r.Header.Get("X-Yoke-Principal"),
			"path":      r.URL.Path,
		})
	}))
	defer mockTools.Close()

	hashT, err := HashPassword("tomas-secret-pw")
	if err != nil {
		t.Fatal(err)
	}
	hashL, _ := HashPassword("lingnan-secret-pw")
	// Simulate Michael's imported Open WebUI bcrypt hash
	hashMBytes, err := bcrypt.GenerateFromPassword([]byte("michael-existing-owui-pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	hashM := string(hashMBytes)

	gw := New(Config{
		YokeRunDir:    yokeRun,
		AgyRunDir:     agyRun,
		LabToolsURL:   mockTools.URL,
		SchedulerURL:  mockSched.URL,
		GatewaySecret: "gw-top-secret",
		SchedulerKeys: map[string]string{
			"tomas":   "sk-tomas-p0",
			"lingnan": "sk-lingnan-p1",
			"michael": "sk-michael-p2",
		},
		Users: map[string]UserRecord{
			"tomas":   {Username: "tomas", Role: "admin", Priority: "P0", PasswordHash: hashT, AgyEnabled: true},
			"lingnan": {Username: "lingnan", Role: "member", Priority: "P1", PasswordHash: hashL, AgyEnabled: true},
			"michael": {Username: "michael", Email: "michael2choi@gmail.com", Role: "guest", Priority: "P2", PasswordHash: hashM, LocalOnly: true},
		},
	})
	h := gw.Handler()

	// 1. Unauthenticated /v1/status returns 401.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth, got %d", rec.Code)
	}

	login := func(user, pw string) (*http.Cookie, string) {
		req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"username":"`+user+`","password":"`+pw+`"}`))
		req.Header.Set("Content-Type", "application/json")
		r := httptest.NewRecorder()
		h.ServeHTTP(r, req)
		if r.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", user, r.Code, r.Body.String())
		}
		var body map[string]string
		_ = json.Unmarshal(r.Body.Bytes(), &body)
		for _, c := range r.Result().Cookies() {
			if c.Name == SessionCookieName {
				return c, body["csrf_token"]
			}
		}
		t.Fatalf("missing session cookie for %s", user)
		return nil, ""
	}

	tomasCookie, tomasCSRF := login("tomas", "tomas-secret-pw")
	lingnanCookie, _ := login("lingnan", "lingnan-secret-pw")
	// Verify Michael can sign in using his Open WebUI email + existing bcrypt password!
	michaelCookie, _ := login("michael2choi@gmail.com", "michael-existing-owui-pw")

	// 2. Tomas routes ONLY to yoke-tomas and spoofed X-Lab-Tools-Key is stripped.
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.AddCookie(tomasCookie)
	req.Header.Set("X-Lab-Tools-Key", "evil-spoof")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["daemon"] != "yoke-tomas" || out["spoof_cleared"] != "" {
		t.Fatalf("tomas proxy mismatch: %+v", out)
	}

	// 3. Lingnan routes ONLY to yoke-lingnan.
	req = httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.AddCookie(lingnanCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	out = map[string]string{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["daemon"] != "yoke-lingnan" {
		t.Fatalf("lingnan proxy mismatch: %+v", out)
	}

	// 4. POST without X-Yoke-CSRF or wrong Origin is rejected with 403.
	req = httptest.NewRequest(http.MethodPost, "/v1/sessions", bytes.NewBufferString(`{}`))
	req.Host = "192.168.1.157:4000"
	req.AddCookie(tomasCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 missing CSRF, got %d", rec.Code)
	}

	// 5. POST with matching Origin + X-Yoke-CSRF succeeds.
	req = httptest.NewRequest(http.MethodPost, "/v1/sessions", bytes.NewBufferString(`{}`))
	req.Host = "192.168.1.157:4000"
	req.Header.Set("Origin", "http://192.168.1.157:4000")
	req.Header.Set("X-Yoke-CSRF", tomasCSRF)
	req.AddCookie(tomasCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid CSRF, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. /btop-api/status injects user's own scheduler key.
	req = httptest.NewRequest(http.MethodGet, "/btop-api/status", nil)
	req.AddCookie(michaelCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	out = map[string]string{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["sched_key"] != "sk-michael-p2" {
		t.Fatalf("expected sk-michael-p2, got %+v", out)
	}

	// 7. /airlock-ui/pending injects gateway secret + user principal.
	req = httptest.NewRequest(http.MethodGet, "/airlock-ui/pending", nil)
	req.AddCookie(lingnanCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	out = map[string]string{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["gw_key"] != "gw-top-secret" || out["principal"] != "lingnan" {
		t.Fatalf("airlock proxy header mismatch: %+v", out)
	}

	// 8. Michael gets disabled=true on /api/agy/usage (never reaches Tomas's runner!).
	req = httptest.NewRequest(http.MethodGet, "/api/agy/usage", nil)
	req.AddCookie(michaelCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var mUsage map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &mUsage)
	if mUsage["disabled"] != true {
		t.Fatalf("expected disabled=true for Michael agy usage, got %+v", mUsage)
	}
}
