package gateway

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Config struct {
	ListenAddr     string
	YokeRunDir     string // e.g. /run/yoke-lab  (<dir>/<user>/api.sock)
	AgyRunDir      string // e.g. /run/yoke-agy  (<dir>/<user>.sock)
	LabToolsURL    string // default http://127.0.0.1:8002
	SchedulerURL   string // default http://127.0.0.1:8000
	GatewaySecret  string // X-Yoke-Gateway-Key for /airlock/pending*
	SchedulerKeys  map[string]string
	Users          map[string]UserRecord
	Reserve5h      float64
	ReserveWeekly  float64
}

type Server struct {
	cfg      Config
	sessions *SessionStore
	limiter  *loginRateLimiter

	proxyMu     sync.Mutex
	yokeProxies map[string]*httputil.ReverseProxy
	agyClients  map[string]*http.Client
	httpClient  *http.Client
}

func New(cfg Config) *Server {
	if strings.TrimSpace(cfg.LabToolsURL) == "" {
		cfg.LabToolsURL = "http://127.0.0.1:8002"
	}
	cfg.LabToolsURL = strings.TrimRight(cfg.LabToolsURL, "/")
	if strings.TrimSpace(cfg.SchedulerURL) == "" {
		cfg.SchedulerURL = "http://127.0.0.1:8000"
	}
	cfg.SchedulerURL = strings.TrimRight(cfg.SchedulerURL, "/")
	if cfg.Reserve5h <= 0 {
		cfg.Reserve5h = 0.15
	}
	if cfg.ReserveWeekly <= 0 {
		cfg.ReserveWeekly = 0.075
	}
	return &Server{
		cfg:         cfg,
		sessions:    NewSessionStore(),
		limiter:     newLoginRateLimiter(12, 5*time.Minute),
		yokeProxies: make(map[string]*httputil.ReverseProxy),
		agyClients:  make(map[string]*http.Client),
		httpClient:  &http.Client{Timeout: 60 * time.Second},
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("POST /logout", s.requireAuth(s.requireCSRF(s.handleLogout)))
	mux.HandleFunc("GET /api/me", s.requireAuth(s.handleMe))
	mux.HandleFunc("GET /api/agy/usage", s.requireAuth(s.handleAgyUsage))
	mux.HandleFunc("POST /api/agy/login/start", s.requireAuth(s.requireCSRF(s.handleAgyLoginProxy("/login/start"))))
	mux.HandleFunc("POST /api/agy/login/complete", s.requireAuth(s.requireCSRF(s.handleAgyLoginProxy("/login/complete"))))
	mux.HandleFunc("/btop-api/", s.requireAuth(s.handleBtopProxy))
	mux.HandleFunc("/airlock-ui/", s.requireAuth(s.handleAirlockProxy))
	mux.HandleFunc("/", s.requireAuth(s.handleYokeProxy))
	return mux
}

type sessCtxKey struct{}

func sessionFromCtx(ctx context.Context) (Session, bool) {
	sess, ok := ctx.Value(sessCtxKey{}).(Session)
	return sess, ok
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(SessionCookieName)
		if err != nil {
			s.denyUnauth(w, r)
			return
		}
		sess, ok := s.sessions.Get(c.Value)
		if !ok {
			s.denyUnauth(w, r)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessCtxKey{}, sess)))
	}
}

func (s *Server) denyUnauth(w http.ResponseWriter, r *http.Request) {
	accept := strings.ToLower(r.Header.Get("Accept"))
	isAPI := strings.HasPrefix(r.URL.Path, "/api/") ||
		strings.HasPrefix(r.URL.Path, "/v1/") ||
		strings.HasPrefix(r.URL.Path, "/btop-api/") ||
		strings.HasPrefix(r.URL.Path, "/airlock-ui/") ||
		strings.HasPrefix(r.URL.Path, "/ui/")
	if !isAPI && strings.Contains(accept, "text/html") {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{
		"status": "unauthorized",
		"error":  "Authentication required — sign in at /login.",
	})
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func originMatchesRequestHost(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		// Allow same-origin requests with valid Sec-Fetch-Site when Origin omitted.
		sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
		if sfs == "same-origin" {
			return true
		}
		ref := strings.TrimSpace(r.Header.Get("Referer"))
		if ref == "" {
			return false
		}
		origin = ref
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	reqHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if reqHost == "" {
		reqHost = strings.TrimSpace(r.Host)
	}
	return strings.EqualFold(u.Host, reqHost)
}

func (s *Server) checkCSRF(r *http.Request, sess Session) error {
	if !isMutatingMethod(r.Method) {
		return nil
	}
	if !originMatchesRequestHost(r) {
		return fmt.Errorf("CSRF origin mismatch (Origin must match Host)")
	}
	tok := strings.TrimSpace(r.Header.Get("X-Yoke-CSRF"))
	if tok == "" {
		return fmt.Errorf("missing X-Yoke-CSRF header")
	}
	if subtle.ConstantTimeCompare([]byte(tok), []byte(sess.CSRFToken)) != 1 {
		return fmt.Errorf("invalid X-Yoke-CSRF token")
	}
	return nil
}

func (s *Server) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := sessionFromCtx(r.Context())
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if err := s.checkCSRF(r, sess); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error(), "code": "csrf_rejected"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "yoke-gateway"})
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookieName); err == nil {
		if _, ok := s.sessions.Get(c.Value); ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	}
	errMsg := strings.TrimSpace(r.URL.Query().Get("err"))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, renderLoginHTML(errMsg))
}

func (s *Server) lookupUser(identifier string) (UserRecord, bool) {
	id := strings.ToLower(strings.TrimSpace(identifier))
	if id == "" {
		return UserRecord{}, false
	}
	if u, ok := s.cfg.Users[id]; ok {
		return u, true
	}
	for _, u := range s.cfg.Users {
		if u.Email != "" && strings.EqualFold(strings.TrimSpace(u.Email), id) {
			return u, true
		}
	}
	return UserRecord{}, false
}

func (s *Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	clientIP := clientIPFromRequest(r)
	if !s.limiter.Allow("ip:" + clientIP) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many login attempts; wait 5 minutes."})
		return
	}
	var username, password string
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		username = body.Username
		password = body.Password
	} else {
		_ = r.ParseForm()
		username = r.FormValue("username")
		password = r.FormValue("password")
	}
	username = strings.ToLower(strings.TrimSpace(username))
	if !s.limiter.Allow("user:" + username) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many login attempts for account; wait 5 minutes."})
		return
	}
	user, exists := s.lookupUser(username)
	if !exists || !VerifyPassword(password, user.PasswordHash) {
		if strings.Contains(ct, "application/json") {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid username or password."})
			return
		}
		http.Redirect(w, r, "/login?err=Invalid+username+or+password", http.StatusSeeOther)
		return
	}

	sess := s.sessions.Create(user)
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sess.Token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(SessionTTL.Seconds()),
	})
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    sess.CSRFToken,
		Path:     "/",
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(SessionTTL.Seconds()),
	})
	if strings.Contains(ct, "application/json") {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "ok",
			"username":   user.Username,
			"role":       user.Role,
			"priority":   user.Priority,
			"csrf_token": sess.CSRFToken,
		})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookieName); err == nil {
		s.sessions.Delete(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookieName, Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: CSRFCookieName, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromCtx(r.Context())
	u := sess.User
	display := u.DisplayName
	if display == "" {
		display = u.Username
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":       u.Username,
		"display_name":   display,
		"role":           u.Role,
		"priority":       u.Priority,
		"local_only":     u.LocalOnly,
		"agy_enabled":    u.AgyEnabled && !u.LocalOnly,
		"allowed_vaults": u.AllowedVaults,
		"csrf_token":     sess.CSRFToken,
		"reserve_5h":     s.cfg.Reserve5h,
		"reserve_weekly": s.cfg.ReserveWeekly,
	})
}

func (s *Server) agyClientForUser(username string) (*http.Client, string, bool) {
	sock := filepath.Join(s.cfg.AgyRunDir, username+".sock")
	if _, err := os.Stat(sock); err != nil {
		return nil, sock, false
	}
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	if c, ok := s.agyClients[username]; ok {
		return c, sock, true
	}
	c := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	s.agyClients[username] = c
	return c, sock, true
}

func (s *Server) handleAgyUsage(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromCtx(r.Context())
	u := sess.User
	if u.LocalOnly || !u.AgyEnabled {
		writeJSON(w, http.StatusOK, map[string]any{
			"disabled":       true,
			"local_only":     true,
			"owner":          u.Username,
			"reserve_5h":     s.cfg.Reserve5h,
			"reserve_weekly": s.cfg.ReserveWeekly,
			"message":        "Local Dual-R9700 only account (no Google AI Ultra cloud runner).",
		})
		return
	}
	client, _, ok := s.agyClientForUser(u.Username)
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":         "offline",
			"owner":          u.Username,
			"reserve_5h":     s.cfg.Reserve5h,
			"reserve_weekly": s.cfg.ReserveWeekly,
			"error":          "Personal agy-runner daemon is offline.",
		})
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://unix/usage", nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
}

func (s *Server) handleAgyLoginProxy(targetPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := sessionFromCtx(r.Context())
		u := sess.User
		if u.LocalOnly || !u.AgyEnabled {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Cloud AI Ultra login is disabled for this local-only account."})
			return
		}
		client, _, ok := s.agyClientForUser(u.Username)
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Personal agy-runner daemon is offline."})
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://unix"+targetPath, io.LimitReader(r.Body, 64*1024))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
	}
}

func (s *Server) handleBtopProxy(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromCtx(r.Context())
	if isMutatingMethod(r.Method) {
		if err := s.checkCSRF(r, sess); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error(), "code": "csrf_rejected"})
			return
		}
		if sess.User.Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Admin role required for scheduler control actions."})
			return
		}
	}
	subPath := strings.TrimPrefix(r.URL.Path, "/btop-api")
	if subPath == "" {
		subPath = "/status"
	}
	target := s.cfg.SchedulerURL + subPath
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	}
	if skey := strings.TrimSpace(s.cfg.SchedulerKeys[sess.User.Username]); skey != "" {
		upReq.Header.Set("X-Lab-Scheduler-Key", skey)
		upReq.Header.Set("Authorization", "Bearer "+skey)
	}
	resp, err := s.httpClient.Do(upReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4<<20))
}

func (s *Server) handleAirlockProxy(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromCtx(r.Context())
	if isMutatingMethod(r.Method) {
		if err := s.checkCSRF(r, sess); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error(), "code": "csrf_rejected"})
			return
		}
	}
	subPath := strings.TrimPrefix(r.URL.Path, "/airlock-ui")
	if subPath != "/pending" && !(strings.HasPrefix(subPath, "/pending/") && strings.HasSuffix(subPath, "/resolve")) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "Route not permitted on /airlock-ui."})
		return
	}
	target := s.cfg.LabToolsURL + "/airlock" + subPath
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, io.LimitReader(r.Body, 64*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		upReq.Header.Set("Content-Type", ct)
	}
	upReq.Header.Set("X-Yoke-Gateway-Key", s.cfg.GatewaySecret)
	upReq.Header.Set("X-Yoke-Principal", sess.User.Username)
	resp, err := s.httpClient.Do(upReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
}

func (s *Server) yokeProxyForUser(username string) *httputil.ReverseProxy {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	if p, ok := s.yokeProxies[username]; ok {
		return p
	}
	sockPath := filepath.Join(s.cfg.YokeRunDir, username, "api.sock")
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 0, // allow long-lived SSE & model turns
	}
	rp := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // immediate SSE flush
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&url.URL{Scheme: "http", Host: "localhost"})
			pr.Out.Host = "localhost"
			// Strip any spoofable internal auth headers from browser clients.
			for _, hdr := range []string{
				"X-Lab-Tools-Key", "X-Lab-User-Key", "X-Yoke-Gateway-Key",
				"X-Yoke-Principal", "X-Lab-Scheduler-Key", "X-Agy-Lease-Key",
			} {
				pr.Out.Header.Del(hdr)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"status": "error",
				"error":  fmt.Sprintf("yoke-lab daemon for %s unavailable: %v", username, err),
			})
		},
	}
	s.yokeProxies[username] = rp
	return rp
}

func (s *Server) handleYokeProxy(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromCtx(r.Context())
	if isMutatingMethod(r.Method) {
		if err := s.checkCSRF(r, sess); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error(), "code": "csrf_rejected"})
			return
		}
	}
	rp := s.yokeProxyForUser(sess.User.Username)
	rp.ServeHTTP(w, r)
}

func clientIPFromRequest(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		return strings.TrimSpace(first)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func renderLoginHTML(errMsg string) string {
	errBlock := ""
	if errMsg != "" {
		errBlock = `<div class="err">` + html.EscapeString(errMsg) + `</div>`
	}
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>yoke-lab — Sign In</title>
<style>
  :root{--bg:#FAF9F5;--panel:#F3F1EA;--card:#FFFFFF;--border:#E2DED3;--border-strong:#CFC9BA;--text:#1F1E1D;--muted:#6E6A63;--accent:#C96442;--accent-hover:#B55636;--red:#C0392B;--red-soft:#FBEAE8;}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--text);font-family:ui-sans-serif,-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",Roboto,sans-serif}
  .card{width:min(390px,92vw);background:var(--card);border:1px solid var(--border);border-radius:14px;padding:28px 30px;box-shadow:0 4px 20px rgba(31,30,29,.08)}
  h1{margin:0 0 6px;font-family:Georgia,"Iowan Old Style","Times New Roman",serif;font-size:22px;display:flex;align-items:center;gap:8px;color:var(--text)}
  p{margin:0 0 18px;color:var(--muted);font-size:13px;line-height:1.5}
  label{display:block;font-size:12px;font-weight:500;color:var(--muted);margin:12px 0 6px}
  input{width:100%;padding:10px 12px;border-radius:9px;border:1px solid var(--border-strong);background:var(--bg);color:var(--text);font-size:14px}
  input:focus{outline:none;border-color:var(--accent)}
  button{margin-top:18px;width:100%;padding:11px;border:0;border-radius:9px;background:var(--accent);color:#fff;font-weight:600;font-size:14px;cursor:pointer}
  button:hover{background:var(--accent-hover)}
  .err{margin-bottom:14px;padding:10px 12px;border-radius:8px;background:var(--red-soft);border:1px solid var(--red);color:var(--red);font-size:13px}
  .foot{margin-top:16px;font-size:11.5px;color:var(--muted);text-align:center}
</style>
</head>
<body>
  <form class="card" method="POST" action="/login">
    <h1>⚡ yoke-lab</h1>
    <p>Isolated per-user workspace for Dual-R9700 local models, 3-Gate Airlock vaults, and personal Google AI Ultra quotas.</p>
    ` + errBlock + `
    <label for="u">Username or Email</label>
    <input id="u" name="username" autocomplete="username" placeholder="tomas / lingnan / michael or email" required autofocus>
    <label for="p">Password</label>
    <input id="p" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">Sign In</button>
    <div class="foot">Staging · Isolated OS Daemons · 15% 5h / 7.5% Weekly Quota Guard</div>
  </form>
</body>
</html>`
}
