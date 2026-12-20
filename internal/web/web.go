package web

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/agentcmd"
	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/c9ingest"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/templates"
	"github.com/tchoi2/yoke/internal/tools"
)

//go:embed templates/*.html static
var templateFS embed.FS

type Server struct {
	cfg            config.Config
	mgr            *sessionmanager.Manager
	apiSrv         *api.Server
	tmpl           *template.Template
	cidrs          []*net.IPNet
	hosts          map[string]bool
	loopbackListen bool
	httpSrv        *http.Server
	auth           *uiAuthStore
	now            func() time.Time
}

// MintLoginNonce mints a single-use 60s Web UI login nonce bound to ownerPrincipal.
func (s *Server) MintLoginNonce(ownerPrincipal string) (api.WebLoginNonce, error) {
	return s.auth.MintLoginNonce(ownerPrincipal)
}

// RevokeUISession revokes an active Web UI browser session server-side.
func (s *Server) RevokeUISession(sessionID string) {
	s.auth.RevokeSession(sessionID)
}

// RevokeAllUISessions revokes all active Web UI browser sessions server-side.
func (s *Server) RevokeAllUISessions() (int64, error) {
	return s.auth.RevokeAllSessions()
}

// SetClockForTest overrides the UI auth store and view clock (intended for deterministic tests).
func (s *Server) SetClockForTest(fn func() time.Time) {
	s.auth.mu.Lock()
	if fn == nil {
		s.auth.now = time.Now
		s.now = time.Now
	} else {
		s.auth.now = fn
		s.now = fn
	}
	s.auth.mu.Unlock()
}

func (s *Server) nowTime() time.Time {
	if s != nil && s.auth != nil {
		s.auth.mu.Lock()
		fn := s.now
		s.auth.mu.Unlock()
		if fn != nil {
			return fn().UTC()
		}
	}
	return time.Now().UTC()
}

// SetStreamExpiryCheckIntervalForTest overrides how frequently open SSE streams check session expiry.
func (s *Server) SetStreamExpiryCheckIntervalForTest(d time.Duration) {
	s.auth.mu.Lock()
	s.auth.streamExpiryCheckInterval = d
	s.auth.mu.Unlock()
}

func formatK(tokens int) string {
	if tokens >= 1000 {
		return fmt.Sprintf("%dk", int(math.Round(float64(tokens)/1000.0)))
	}
	return fmt.Sprintf("%d", tokens)
}

func NewServer(cfg config.Config, mgr *sessionmanager.Manager, apiSrv *api.Server) (*Server, error) {
	funcs := template.FuncMap{
		"fmtK": formatK,
		"add":  func(a, b int) int { return a + b },
		"json": func(v any) template.JS {
			b, _ := json.Marshal(v)
			return template.JS(b)
		},
		"dictRow": func(r store.SessionIndexRow, activeID string, showArch bool) map[string]any {
			return map[string]any{"Row": r, "ActiveID": activeID, "ShowArchived": showArch}
		},
	}
	t, err := template.New("").Funcs(funcs).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	var uiStore store.Store
	if mgr != nil {
		uiStore = mgr.DaemonStore()
	}
	cfg.AuthToken = strings.TrimSpace(cfg.AuthToken)
	if apiSrv != nil && cfg.AuthToken != "" && apiSrv.AuthToken() == "" {
		apiSrv.SetAuthToken(cfg.AuthToken)
	}
	s := &Server{
		cfg:    cfg,
		mgr:    mgr,
		apiSrv: apiSrv,
		tmpl:   t,
		hosts:  make(map[string]bool),
		auth:   newUIAuthStore(uiStore),
	}
	if err := s.auth.SyncAuthTokenHash(s.authToken()); err != nil {
		return nil, fmt.Errorf("sync web auth token metadata: %w", err)
	}
	if apiSrv != nil {
		apiSrv.SetWebLoginNonceMinter(s.auth.MintLoginNonce)
		apiSrv.SetWebSessionRevoker(s.auth.RevokeAllSessions)
	}
	// Always allow loopback hosts.
	s.hosts["localhost"] = true
	s.hosts["127.0.0.1"] = true
	s.hosts["::1"] = true
	for _, h := range cfg.AllowedHosts {
		if lh := strings.ToLower(strings.TrimSpace(h)); lh != "" {
			s.hosts[lh] = true
		}
	}
	if listenHost, _, err := net.SplitHostPort(cfg.ListenAddr); err == nil && listenHost != "" {
		lh := strings.ToLower(strings.Trim(listenHost, "[]"))
		if lh == "localhost" || (net.ParseIP(lh) != nil && net.ParseIP(lh).IsLoopback()) {
			s.loopbackListen = true
		}
		if lh != "0.0.0.0" && lh != "::" {
			s.hosts[lh] = true
		}
	}
	if !s.loopbackListen {
		if hn, err := os.Hostname(); err == nil && hn != "" {
			s.hosts[strings.ToLower(hn)] = true
			s.hosts[strings.ToLower(hn)+".lan"] = true
		}
	}
	for _, cidrStr := range cfg.TrustedCIDRs {
		if _, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidrStr)); err == nil {
			s.cidrs = append(s.cidrs, ipnet)
		}
	}
	return s, nil
}

func (s *Server) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.FileServerFS(templateFS))
	mux.Handle("/v1/", s.apiSrv.Handler())
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /ui/login", s.handleUILogin)
	mux.HandleFunc("POST /ui/logout", s.handleUILogout)
	mux.HandleFunc("GET /ui/status", s.handleStatusPartial)
	mux.HandleFunc("GET /ui/sessions-list", s.handleSessionsPartial)
	mux.HandleFunc("GET /ui/agents/{id}/trace", s.handleAgentTracePartial)
	mux.HandleFunc("POST /ui/agents/{id}/exec", s.handleUIAgentExec)
	mux.HandleFunc("POST /ui/agents/{id}/rewind", s.handleUIAgentRewind)
	mux.HandleFunc("POST /ui/agents/{id}/rewind/undo", s.handleUIAgentRewindUndo)
	mux.HandleFunc("POST /ui/sessions/create", s.handleUICreate)
	mux.HandleFunc("POST /ui/sessions/{id}/send", s.handleUISend)
	mux.HandleFunc("POST /ui/sessions/{id}/read", s.handleUIMarkRead)
	mux.HandleFunc("POST /ui/sessions/{id}/archive", s.handleUIArchive)
	mux.HandleFunc("POST /ui/sessions/{id}/schedules", s.handleUIAddSchedule)
	mux.HandleFunc("DELETE /ui/schedules/{id}", s.handleUIDeleteSchedule)
	mux.HandleFunc("POST /ui/providers/keys", s.handleUISaveProviderKeys)
	return mux
}

func (s *Server) Handler() http.Handler {
	mux := s.buildMux()
	cop := http.NewCrossOriginProtection()
	var h http.Handler = mux
	if s.apiSrv != nil {
		h = s.apiSrv.DerivePrincipalMiddleware(h)
	}
	return s.hostAndPreAuthGuard(cop.Handler(s.tcpAuthGuard(h)))
}

// UnixHandler serves the Web UI (/, /ui/*, /static/*) over the daemon's SO_PEERCRED-protected
// Unix domain socket when fronted by yoke-gateway (which handles Argon2id auth, Host, and CSRF).
func (s *Server) UnixHandler() http.Handler {
	mux := s.buildMux()
	var h http.Handler = mux
	if s.apiSrv != nil {
		h = s.apiSrv.DerivePrincipalMiddleware(h)
	}
	return h
}

func (s *Server) Start() error {
	s.httpSrv = &http.Server{
		Addr:    s.cfg.ListenAddr,
		Handler: s.Handler(),
	}
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("web listen %s: %w", s.cfg.ListenAddr, err)
	}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return nil
}

func (s *Server) Close() error {
	if s.httpSrv != nil {
		return s.httpSrv.Close()
	}
	return nil
}

func isCGNAT(ip net.IP) bool {
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

func (s *Server) isLoopbackOrTrustedCIDR(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, n := range s.cidrs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ListenWarning returns a human warning when the server listens beyond loopback
// without an auth token (every non-loopback request will then get 403).
func ListenWarning(cfg config.Config) string {
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return ""
	}
	if host == "localhost" || strings.TrimSpace(cfg.AuthToken) != "" || len(cfg.TrustedCIDRs) > 0 {
		return ""
	}
	return fmt.Sprintf("WARNING: listening on %s with no auth_token: remote clients will be refused. Set YOKE_AUTH_TOKEN (or auth_token in config) to allow remote access.", cfg.ListenAddr)
}

func rawRequestURIPath(rawURI string) string {
	if rawURI == "" {
		return ""
	}
	p, _, _ := strings.Cut(rawURI, "?")
	p, _, _ = strings.Cut(p, "#")
	if idx := strings.Index(p, "://"); idx >= 0 {
		rest := p[idx+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			p = rest[slash:]
		} else {
			p = ""
		}
	}
	return p
}

// hasDisallowedV1PathEncoding reports whether r targets any /v1/ path while containing
// an encoded slash (%2F / %2f) or encoded dot (%2E / %2e) in r.URL.RawPath or the path
// portion of r.RequestURI. Rejecting both before routing prevents path-segment
// normalization discrepancies between middleware and http.ServeMux.
func hasDisallowedV1PathEncoding(r *http.Request) (string, bool) {
	if r == nil || r.URL == nil {
		return "", false
	}
	cleanPath := path.Clean(r.URL.Path)
	rawPath := r.URL.RawPath
	reqURIPath := rawRequestURIPath(r.RequestURI)

	rawLower := strings.ToLower(rawPath)
	uriLower := strings.ToLower(reqURIPath)
	isV1 := cleanPath == "/v1" || strings.HasPrefix(cleanPath, "/v1/") ||
		r.URL.Path == "/v1" || strings.HasPrefix(r.URL.Path, "/v1/") ||
		strings.HasPrefix(rawLower, "/v1/") || strings.HasPrefix(rawLower, "/v1%2f") ||
		strings.HasPrefix(uriLower, "/v1/") || strings.HasPrefix(uriLower, "/v1%2f")
	if !isV1 {
		return "", false
	}
	if strings.Contains(rawLower, "%2f") || strings.Contains(uriLower, "%2f") {
		return "encoded slash is not permitted in /v1/ paths", true
	}
	if strings.Contains(rawLower, "%2e") || strings.Contains(uriLower, "%2e") {
		return "encoded dot is not permitted in /v1/ paths", true
	}
	return "", false
}

// hasDisallowedUIAgentPathEncoding rejects encoded slashes (%2F / %2f) and encoded dots
// (%2E / %2e) in /ui/agents/ paths before routing or authorization.
func hasDisallowedUIAgentPathEncoding(r *http.Request) (string, bool) {
	if r == nil || r.URL == nil {
		return "", false
	}
	cleanPath := path.Clean(r.URL.Path)
	rawLower := strings.ToLower(r.URL.RawPath)
	uriLower := strings.ToLower(rawRequestURIPath(r.RequestURI))
	isUIAgents := cleanPath == "/ui/agents" || strings.HasPrefix(cleanPath, "/ui/agents/") ||
		r.URL.Path == "/ui/agents" || strings.HasPrefix(r.URL.Path, "/ui/agents/") ||
		strings.HasPrefix(rawLower, "/ui/agents/") || strings.HasPrefix(rawLower, "/ui%2fagents") ||
		strings.HasPrefix(uriLower, "/ui/agents/") || strings.HasPrefix(uriLower, "/ui%2fagents")
	if !isUIAgents {
		return "", false
	}
	if strings.Contains(rawLower, "%2f") || strings.Contains(uriLower, "%2f") {
		return "encoded slash is not permitted in /ui/agents/ paths", true
	}
	if strings.Contains(rawLower, "%2e") || strings.Contains(uriLower, "%2e") {
		return "encoded dot is not permitted in /ui/agents/ paths", true
	}
	return "", false
}

func isSafeHTTPMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func isSSERequest(r *http.Request, cleanPath string) bool {
	if r == nil || r.Method != http.MethodGet {
		return false
	}
	if strings.HasSuffix(cleanPath, "/events") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
}

func checkUICSRF(r *http.Request, expected string) bool {
	csrf := strings.TrimSpace(r.Header.Get("X-Yoke-UI-CSRF"))
	if csrf == "" {
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if ct == "" || strings.HasPrefix(ct, "application/x-www-form-urlencoded") || strings.HasPrefix(ct, "multipart/form-data") {
			_ = r.ParseForm()
			csrf = strings.TrimSpace(r.FormValue("ui_csrf"))
		}
	}
	return csrfMatches(expected, csrf)
}

// authToken returns the single canonical configured auth token shared across
// Web TCP guards (remoteDisallowed, Bearer checks) and api.Server's strict-Bearer
// route wrapper.
func (s *Server) authToken() string {
	if s.apiSrv != nil {
		return s.apiSrv.AuthToken()
	}
	return strings.TrimSpace(s.cfg.AuthToken)
}

func checkTCPBearer(r *http.Request, authTok string) (adminBearer bool, agentBearer bool) {
	for _, auth := range r.Header.Values("Authorization") {
		fields := strings.Fields(strings.TrimSpace(auth))
		if len(fields) == 2 && strings.EqualFold(fields[0], "bearer") {
			tok := fields[1]
			if authTok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(authTok)) == 1 {
				adminBearer = true
			}
			if _, ok := agentproc.LookupToken(tok); ok {
				agentBearer = true
			}
		}
	}
	return adminBearer, agentBearer
}

func (s *Server) hostAndPreAuthGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqHost := r.Host
		if h, _, err := net.SplitHostPort(reqHost); err == nil {
			reqHost = h
		}
		reqHost = strings.ToLower(strings.Trim(reqHost, "[]"))
		if !s.hosts[reqHost] {
			ip := net.ParseIP(reqHost)
			allowedIP := ip != nil && (ip.IsLoopback() || (!s.loopbackListen && (ip.IsPrivate() || isCGNAT(ip))))
			if !allowedIP {
				http.Error(w, "Forbidden Host header (DNS rebinding guard)", http.StatusForbidden)
				return
			}
		}

		// Zone 3 per-workspace C9 ingest tokens are strictly scoped to the dedicated
		// ingest-only UDS and MUST be rejected with 403 Forbidden on every control-plane
		// HTTP/Web route (including loopback and approvals).
		if s.isIngestTokenRequest(r) {
			http.Error(w, "Forbidden (C9 ingest token is not valid on control-plane endpoints)", http.StatusForbidden)
			return
		}

		// Reject encoded slashes (%2F / %2f) and encoded dots (%2E / %2e) in /v1/ and /ui/agents/ paths
		// before any routing or auth matching.
		if reason, bad := hasDisallowedV1PathEncoding(r); bad {
			http.Error(w, "Bad Request: "+reason, http.StatusBadRequest)
			return
		}
		if reason, bad := hasDisallowedUIAgentPathEncoding(r); bad {
			http.Error(w, "Bad Request: "+reason, http.StatusBadRequest)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// tcpAuthGuard is the single outer authentication middleware for all TCP requests,
// executing before any mux routing. Loopback and trusted_cidrs are NEVER implicitly
// trusted to access /v1/* or data-rendering /ui/* routes.
func (s *Server) tcpAuthGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authTok := s.authToken()
		authedAdminBearer, authedAgentBearer := checkTCPBearer(r, authTok)

		r = r.WithContext(api.WithPeerInfo(r.Context(), api.PeerInfo{
			Transport:           "tcp",
			UID:                 -1,
			GID:                 -1,
			RemoteAddr:          r.RemoteAddr,
			AuthenticatedBearer: authedAdminBearer,
		}))

		p := s.principalForUI(r)
		if s.apiSrv != nil {
			r = r.WithContext(authz.WithPrincipal(r.Context(), p))
		}

		cleanPath := path.Clean(r.URL.Path)
		if r.URL.Path == "/" {
			cleanPath = "/"
		}
		isV1 := cleanPath == "/v1" || strings.HasPrefix(cleanPath, "/v1/") ||
			r.URL.Path == "/v1" || strings.HasPrefix(r.URL.Path, "/v1/")
		isStatic := (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			(cleanPath == "/static" || strings.HasPrefix(cleanPath, "/static/"))
		isPublicUIPage := (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			(r.URL.Path == "/" || cleanPath == "/ui/login")
		isLogout := r.Method == http.MethodPost && cleanPath == "/ui/logout"

		remoteDisallowed := !s.isLoopbackOrTrustedCIDR(r.RemoteAddr) && authTok == ""
		if remoteDisallowed {
			http.Error(w, "Forbidden untrusted client IP", http.StatusForbidden)
			return
		}

		uiCookie, uiCookieErr := r.Cookie(uiSessionCookieName)
		hasUICookie := uiCookieErr == nil && strings.TrimSpace(uiCookie.Value) != ""
		sess, hasValidUISession := s.validUISession(r)

		if isV1 {
			if hasUICookie && p.IsAgent() {
				http.Error(w, "Forbidden: agent callers cannot use Web UI session cookies", http.StatusForbidden)
				return
			}
			if authedAdminBearer || authedAgentBearer {
				next.ServeHTTP(w, r)
				return
			}
			if hasValidUISession {
				if !isSafeHTTPMethod(r.Method) {
					csrf := strings.TrimSpace(r.Header.Get("X-Yoke-UI-CSRF"))
					if !csrfMatches(sess.CSRFToken, csrf) {
						http.Error(w, "Unauthorized: missing or invalid X-Yoke-UI-CSRF header", http.StatusUnauthorized)
						return
					}
				}
				if isSSERequest(r, cleanPath) {
					streamCtx, releaseStream := s.auth.RegisterSessionContext(r.Context(), sess.ID)
					defer releaseStream()
					r = r.WithContext(streamCtx)
				}
				next.ServeHTTP(w, r)
				return
			}
			http.Error(w, "Unauthorized: TCP /v1 API requires Authorization: Bearer <token> or a signed-in Web UI session (run 'yoke web login')", http.StatusUnauthorized)
			return
		}

		if isStatic || isPublicUIPage || isLogout {
			next.ServeHTTP(w, r)
			return
		}

		if hasUICookie && p.IsAgent() {
			http.Error(w, "Forbidden: agent callers cannot use Web UI session cookies", http.StatusForbidden)
			return
		}
		if authedAdminBearer {
			next.ServeHTTP(w, r)
			return
		}
		if hasValidUISession {
			if !isSafeHTTPMethod(r.Method) && !checkUICSRF(r, sess.CSRFToken) {
				http.Error(w, "Unauthorized: missing or invalid UI CSRF token", http.StatusUnauthorized)
				return
			}
			if isSSERequest(r, cleanPath) {
				streamCtx, releaseStream := s.auth.RegisterSessionContext(r.Context(), sess.ID)
				defer releaseStream()
				r = r.WithContext(streamCtx)
			}
			next.ServeHTTP(w, r)
			return
		}
		if p.IsAgent() {
			http.Error(w, "Forbidden: agent callers cannot access Web UI without authorization", http.StatusForbidden)
			return
		}
		http.Error(w, "Unauthorized: run 'yoke web login' to sign in", http.StatusUnauthorized)
	})
}

func (s *Server) isIngestTokenRequest(r *http.Request) bool {
	if s.apiSrv != nil && s.apiSrv.IsIngestTokenRequest(r) {
		return true
	}
	return c9ingest.RequestHasIngestToken(r, nil)
}

type ThoughtView struct {
	Preview string
	Text    string
}

type ToolCallView struct {
	ID         string
	Name       string
	Icon       string
	Summary    string
	ArgsPretty string
	Output     string
	HasOutput  bool
	IsError    bool
}

// NoticeView is a control-plane notice rendered as a compact system chip, never a user bubble.
type NoticeView struct {
	Kind             string
	Subkind          string
	Sender           string
	TaskID           string
	CreatedAt        string
	Label            string // one-line summary
	Text             string // full (redacted) text
	Tier             string
	WakePath         string
	FallbackReason   string
	SnapshotRestored bool
	SetupRan         bool
	IgnoredDirs      []string
}

type TranscriptBlock struct {
	Kind            string // "user" | "summary" | "model" | "notice"
	Notice          *NoticeView
	CreatedAt       string
	RunID           string
	UserTexts       []string
	FailedError     string
	SummaryText     string
	Thoughts        []ThoughtView
	Tools           []ToolCallView
	ActivitySummary string
	HasErrors       bool
	SpawnedWorkers  []string
	ModelTexts      []string
}

func pluralCount(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func summarizeTurnActivity(thoughts []ThoughtView, tools []ToolCallView) (summary string, hasErrors bool, spawned []string) {
	var reads, cmds, edits, workers, subs, other int
	seenSpawned := map[string]bool{}
	for _, tc := range tools {
		if tc.IsError {
			hasErrors = true
		}
		switch tc.Name {
		case "read", "view_image":
			reads++
		case "bash":
			cmds++
		case "edit", "write":
			edits++
		case "session_create":
			workers++
			const marker = `Created worker session "`
			if idx := strings.Index(tc.Output, marker); idx >= 0 {
				rest := tc.Output[idx+len(marker):]
				if end := strings.IndexByte(rest, '"'); end > 0 {
					wid := rest[:end]
					if !seenSpawned[wid] {
						seenSpawned[wid] = true
						spawned = append(spawned, wid)
					}
				}
			}
		case "spawn_agent":
			subs++
		default:
			other++
		}
	}
	var parts []string
	if workers > 0 {
		parts = append(parts, pluralCount(workers, "worker", "workers"))
	}
	if subs > 0 {
		parts = append(parts, pluralCount(subs, "subagent", "subagents"))
	}
	if edits > 0 {
		parts = append(parts, pluralCount(edits, "edit", "edits"))
	}
	if cmds > 0 {
		parts = append(parts, pluralCount(cmds, "command", "commands"))
	}
	if reads > 0 {
		parts = append(parts, pluralCount(reads, "read", "reads"))
	}
	if other > 0 {
		parts = append(parts, pluralCount(other, "action", "actions"))
	}
	if len(thoughts) > 0 {
		parts = append(parts, pluralCount(len(thoughts), "thought", "thoughts"))
	}
	return strings.Join(parts, " · "), hasErrors, spawned
}

func summarizeToolCall(name string, raw json.RawMessage) (icon string, summary string, pretty string) {
	icon = "🔧"
	switch name {
	case "bash":
		icon = "⚡"
	case "read":
		icon = "📄"
	case "write":
		icon = "📝"
	case "edit":
		icon = "✏️"
	case "view_image":
		icon = "🖼️"
	case "spawn_agent":
		icon = "🤖"
	case "session_create":
		icon = "🌿"
	case "session_list", "session_read", "session_inspect", "session_send", "session_message", "session_followup", "session_stop", "session_cancel", "session_archive":
		icon = "🔗"
	}

	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		if b, err := json.MarshalIndent(m, "", "  "); err == nil {
			pretty = string(b)
		}
		clip := func(s string, max int) string {
			s = strings.Join(strings.Fields(s), " ")
			if len(s) > max {
				return s[:max] + "…"
			}
			return s
		}
		switch name {
		case "bash":
			if cmd, ok := m["command"].(string); ok && cmd != "" {
				summary = clip(cmd, 88)
			}
		case "read", "write", "edit", "view_image":
			if p, ok := m["path"].(string); ok && p != "" {
				summary = p
				if sl, ok1 := m["start_line"].(float64); ok1 && sl > 0 {
					if el, ok2 := m["end_line"].(float64); ok2 && el > 0 {
						summary = fmt.Sprintf("%s (L%d–%d)", p, int(sl), int(el))
					} else {
						summary = fmt.Sprintf("%s (from L%d)", p, int(sl))
					}
				}
			}
		case "spawn_agent":
			role, _ := m["role"].(string)
			pr, _ := m["prompt"].(string)
			if role != "" && pr != "" {
				summary = fmt.Sprintf("[%s] %s", role, clip(pr, 74))
			} else if role != "" {
				summary = "[" + role + "]"
			} else {
				summary = clip(pr, 84)
			}
		case "session_create":
			t, _ := m["title"].(string)
			c, _ := m["cwd"].(string)
			if t != "" && c != "" {
				summary = fmt.Sprintf("%s (%s)", t, c)
			} else {
				summary = t
			}
		default:
			if sid, ok := m["session_id"].(string); ok && sid != "" {
				summary = sid
			}
		}
	}
	if pretty == "" {
		pretty = string(raw)
	}
	return icon, summary, pretty
}

func oneLineThoughtPreview(s string) string {
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		l := strings.TrimSpace(strings.TrimLeft(line, "#*- "))
		if l != "" {
			if len(l) > 84 {
				return l[:84] + "…"
			}
			return l
		}
	}
	return ""
}

// buildTranscript turns stored messages into display blocks. stripNotices removes yoke-emitted
// <yoke-notice> blocks and is set only for managed-agent transcripts, the only place yoke
// injects them; plain session messages are shown verbatim so user text is never hidden.
func buildTranscript(msgs []store.Message, failedRuns map[string]string, stripNotices bool) []TranscriptBlock {
	var blocks []TranscriptBlock
	toolIdx := map[string]*struct{ bIdx, tIdx int }{}

	for _, m := range msgs {
		switch m.Role {
		case "compaction_summary":
			var sb strings.Builder
			for _, p := range m.Parts {
				if p.Text != "" {
					sb.WriteString(p.Text)
				}
			}
			blocks = append(blocks, TranscriptBlock{
				Kind:        "summary",
				CreatedAt:   m.CreatedAt,
				SummaryText: sb.String(),
			})

		case "user":
			var userTexts []string
			for _, p := range m.Parts {
				if p.FunctionResponse != nil {
					outStr := ""
					if v, ok := p.FunctionResponse.Response["output"].(string); ok {
						outStr = v
					} else if v, ok := p.FunctionResponse.Response["error"].(string); ok {
						outStr = v
					}
					isErr, _ := p.FunctionResponse.Response["is_error"].(bool)
					if ref, exists := toolIdx[p.FunctionResponse.ID]; exists {
						tc := &blocks[ref.bIdx].Tools[ref.tIdx]
						tc.Output = outStr
						tc.HasOutput = true
						tc.IsError = isErr
					}
				} else if strings.TrimSpace(p.Text) != "" {
					// Strip internal <memory_reloaded> wrapper if present so user chat bubble stays clean
					txt := p.Text
					if idx := strings.LastIndex(txt, "</memory_reloaded>"); idx >= 0 {
						txt = strings.TrimSpace(txt[idx+len("</memory_reloaded>"):])
					}
					// A control-plane notice delimiter must never leak into a user bubble.
					if stripNotices {
						txt = adapter.StripNoticeBlocks(txt)
					}
					if txt != "" {
						userTexts = append(userTexts, txt)
					}
				}
			}
			if len(userTexts) > 0 {
				errStr := ""
				if failedRuns != nil {
					errStr = failedRuns[m.RunID]
				}
				blocks = append(blocks, TranscriptBlock{
					Kind:        "user",
					CreatedAt:   m.CreatedAt,
					RunID:       m.RunID,
					UserTexts:   userTexts,
					FailedError: errStr,
				})
			}

		case "model":
			// Merge consecutive model steps of the same turn so multi-step tool runs read as one cohesive turn!
			var target *TranscriptBlock
			if len(blocks) > 0 && blocks[len(blocks)-1].Kind == "model" && blocks[len(blocks)-1].RunID == m.RunID {
				target = &blocks[len(blocks)-1]
			} else {
				blocks = append(blocks, TranscriptBlock{
					Kind:      "model",
					CreatedAt: m.CreatedAt,
					RunID:     m.RunID,
				})
				target = &blocks[len(blocks)-1]
			}
			bIdx := len(blocks) - 1

			for _, p := range m.Parts {
				if p.Thought && strings.TrimSpace(p.Text) != "" {
					target.Thoughts = append(target.Thoughts, ThoughtView{
						Preview: oneLineThoughtPreview(p.Text),
						Text:    strings.TrimSpace(p.Text),
					})
				} else if p.FunctionCall != nil {
					ic, sum, pretty := summarizeToolCall(p.FunctionCall.Name, p.FunctionCall.Args)
					target.Tools = append(target.Tools, ToolCallView{
						ID:         p.FunctionCall.ID,
						Name:       p.FunctionCall.Name,
						Icon:       ic,
						Summary:    sum,
						ArgsPretty: pretty,
					})
					tIdx := len(target.Tools) - 1
					toolIdx[p.FunctionCall.ID] = &struct{ bIdx, tIdx int }{bIdx: bIdx, tIdx: tIdx}
				} else if !p.Thought && strings.TrimSpace(p.Text) != "" {
					target.ModelTexts = append(target.ModelTexts, p.Text)
				}
			}
		}
	}
	for i := range blocks {
		if blocks[i].Kind == "model" && (len(blocks[i].Thoughts) > 0 || len(blocks[i].Tools) > 0) {
			blocks[i].ActivitySummary, blocks[i].HasErrors, blocks[i].SpawnedWorkers = summarizeTurnActivity(blocks[i].Thoughts, blocks[i].Tools)
		}
	}
	return blocks
}

type ModelGroup struct {
	Provider string
	Label    string
	Models   []provider.ModelSpec
}

func formatProviderGroupLabel(prov string, count int) string {
	key := strings.ToLower(strings.TrimSpace(prov))
	var base string
	switch key {
	case "":
		base = "Other"
	case "openai":
		base = "OpenAI"
	case "gemini":
		base = "Gemini"
	case "anthropic":
		base = "Anthropic"
	case "local":
		base = "Local"
	case "agy":
		base = "Antigravity CLI"
	default:
		var b strings.Builder
		b.Grow(len(key))
		capNext := true
		for _, r := range key {
			if r == '-' || r == '_' || unicode.IsSpace(r) {
				b.WriteRune(r)
				capNext = true
				continue
			}
			if capNext {
				b.WriteRune(unicode.ToUpper(r))
				capNext = false
			} else {
				b.WriteRune(r)
			}
		}
		base = b.String()
	}
	if count >= 10 {
		return fmt.Sprintf("%s (%d)", base, count)
	}
	return base
}

func groupModelsByProvider(models []provider.ModelSpec) []ModelGroup {
	var groups []ModelGroup
	idxByProv := make(map[string]int)
	for _, m := range models {
		key := strings.ToLower(strings.TrimSpace(m.Provider))
		idx, ok := idxByProv[key]
		if !ok {
			idx = len(groups)
			idxByProv[key] = idx
			groups = append(groups, ModelGroup{Provider: key})
		}
		groups[idx].Models = append(groups[idx].Models, m)
	}
	for i := range groups {
		groups[i].Label = formatProviderGroupLabel(groups[i].Provider, len(groups[i].Models))
	}
	return groups
}

type ManagedAgentView struct {
	ID                 string
	Name               string
	State              string
	Phase              string
	StreamEpoch        string
	LastStreamSeq      int64
	Harness            string
	PlacementBadge     string
	IsRemote           bool
	SleepTierBadge     string
	SleepTierClass     string
	SleepHeldMemory    string
	SleepDemoting      bool
	SleepDemoteSummary string
	SleepTitle         string
	IsHeld             bool
	HasError           bool
	IsDegraded         bool
	Blocked            bool
	BlockedKind        string
	EnvState           string
	SnapshotPending    bool
	LastError          string
	SnapshotID         string
	SandboxID          string
	TotalCostUSD       float64
	Detail             store.AgentDetail
}

type indexViewData struct {
	Status                sessionmanager.ManagerStatus
	Sessions              []store.SessionIndexRow
	Groups                store.SidebarGroups
	ArchivedList          []store.SessionIndexRow
	ShowArchived          bool
	ActiveID              string
	Details               *sessionmanager.FullSessionDetails
	Transcript            []TranscriptBlock
	ManagedAgents         []ManagedAgentView
	ActiveAgentID         string
	ActiveAgent           *ManagedAgentView
	AgentTranscript       []TranscriptBlock
	AgentTasks            []store.Task
	AgentNotices          []NoticeView
	AgentTrace            *AgentTrace
	AgentTaskNotices      map[string][]NoticeView
	AgentCommands         []agentcmd.CommandSpec
	AgentSyntax           []agentcmd.SyntaxSpec
	Models                []provider.ModelSpec
	ModelGroups           []ModelGroup
	Templates             []templates.TemplateInfo
	TemplatesDir          string
	BotsDir               string
	SubagentCompactTokens int
	Providers             []provider.ProviderStatus
	AnyProviderReady      bool
	AnyCloudKeySet        bool
	DefaultCwd            string
	UICSRFToken           string
}

func (s *Server) buildManagedAgentView(d store.AgentDetail) ManagedAgentView {
	if d.Hold != nil {
		h := *d.Hold
		h.HoldID = ""
		d.Hold = &h
	}
	d.Agent.BlockedPayloadJSON = ""
	name := strings.TrimSpace(d.Agent.Name)
	if name == "" {
		name = d.Agent.ID
	}
	iso := ""
	if d.Mount != nil {
		iso = strings.TrimSpace(d.Mount.IsolationLevel)
	}
	isRemote := d.Environment != nil && (d.Environment.Kind == store.EnvKindRemoteSandbox || strings.TrimSpace(d.Environment.DriverName) != "")
	badge := "local"
	if isRemote {
		drv := strings.TrimSpace(d.Environment.DriverName)
		if drv == "" {
			drv = "remote"
		}
		if iso == "" {
			iso = "I3"
		}
		badge = fmt.Sprintf("remote:%s %s", drv, iso)
	} else if iso != "" {
		badge = fmt.Sprintf("local %s", iso)
	}
	phase := orchestrator.DeriveLifecyclePhaseFromDetail(d)
	var (
		streamEpoch   string
		lastStreamSeq int64
	)
	if s.apiSrv != nil && s.apiSrv.Orchestrator() != nil {
		phase = s.apiSrv.Orchestrator().CurrentLifecyclePhase(d.Agent.ID)
		streamEpoch = s.apiSrv.Orchestrator().StreamEpoch()
		lastStreamSeq = s.apiSrv.Orchestrator().LastAgentEventSeq(d.Agent.ID)
	}
	lastErr := ""
	snapID := ""
	sbID := ""
	envState := ""
	snapshotPending := false
	sleepTierBadge := ""
	sleepTierClass := ""
	sleepHeldMemory := ""
	sleepDemoting := false
	sleepDemoteSummary := ""
	sleepTitle := ""
	blocked := d.Agent.Blocked
	blockedKind := api.ScrubLogSecrets(strings.TrimSpace(d.Agent.BlockedKind))
	hasErr := d.Agent.Blocked && (d.Agent.BlockedKind == "launch_failed" || d.Agent.BlockedKind == "untrusted_harness_config" || d.Agent.BlockedKind == "rollover_failed")
	isDeg := d.Agent.Blocked && d.Agent.BlockedKind == "snapshot_failed"
	if d.Environment != nil {
		lastErr = api.ScrubLogSecrets(d.Environment.LastError)
		snapID = d.Environment.LastSnapshotID
		sbID = d.Environment.SandboxID
		envState = strings.TrimSpace(d.Environment.State)
		snapshotPending = d.Environment.SnapshotPending
		if d.Environment.State == "error" || lastErr != "" {
			hasErr = true
		}
		if d.Environment.State == "degraded" {
			isDeg = true
		}
		sleepTierBadge, sleepTierClass, sleepHeldMemory, sleepDemoting, sleepDemoteSummary, sleepTitle = buildSleepBadgeView(*d.Environment, s.nowTime())
	}
	return ManagedAgentView{
		ID:                 d.Agent.ID,
		Name:               name,
		State:              string(d.Agent.State),
		Phase:              string(phase),
		StreamEpoch:        streamEpoch,
		LastStreamSeq:      lastStreamSeq,
		Harness:            d.Agent.Harness,
		PlacementBadge:     badge,
		IsRemote:           isRemote,
		SleepTierBadge:     sleepTierBadge,
		SleepTierClass:     sleepTierClass,
		SleepHeldMemory:    sleepHeldMemory,
		SleepDemoting:      sleepDemoting,
		SleepDemoteSummary: sleepDemoteSummary,
		SleepTitle:         sleepTitle,
		IsHeld:             d.Agent.State == store.AgentStateHeld || d.Hold != nil,
		HasError:           hasErr,
		IsDegraded:         isDeg,
		Blocked:            blocked,
		BlockedKind:        blockedKind,
		EnvState:           envState,
		SnapshotPending:    snapshotPending,
		LastError:          lastErr,
		SnapshotID:         snapID,
		SandboxID:          sbID,
		TotalCostUSD:       d.Agent.TotalCostUSD,
		Detail:             d,
	}
}

func formatSleepBytesUI(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)
	switch {
	case b >= tib:
		return fmt.Sprintf("%.1f TiB", float64(b)/float64(tib))
	case b >= gib:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatSleepElapsedUI(raw string, now time.Time) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		ts, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return ""
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	d := now.Sub(ts)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

func buildSleepBadgeView(env store.Environment, now time.Time) (tierBadge, tierClass, heldMem string, demoting bool, demoteSummary, title string) {
	tier := strings.TrimSpace(env.SleepTier)
	dem := env.EffectiveDemotion()
	if dem != nil && tier != "" && strings.TrimSpace(dem.TargetTier) != "" {
		target := strings.TrimSpace(dem.TargetTier)
		demoting = true
		tierBadge = tier + "->" + target
		tierClass = "amber"
		var meta []string
		if reason := api.ScrubLogSecrets(strings.TrimSpace(dem.Reason)); reason != "" {
			meta = append(meta, reason)
		}
		if elapsed := formatSleepElapsedUI(dem.StartedAt, now); elapsed != "" {
			meta = append(meta, elapsed)
		}
		if len(meta) > 0 {
			demoteSummary = fmt.Sprintf("demoting -> %s (%s)", target, strings.Join(meta, ", "))
		} else {
			demoteSummary = "demoting -> " + target
		}
	} else if tier != "" {
		tierBadge = tier
		switch tier {
		case "hot":
			tierClass = "green"
		case "warm":
			tierClass = "accent"
		default:
			tierClass = ""
		}
	}
	if env.HeldMemoryBytes > 0 {
		heldMem = formatSleepBytesUI(env.HeldMemoryBytes)
	}

	var parts []string
	if tierBadge != "" {
		parts = append(parts, "tier="+tierBadge)
	}
	if gen := strings.TrimSpace(env.FilesystemGenerationID); gen != "" {
		parts = append(parts, "gen="+gen)
	}
	if env.HeldMemoryBytes > 0 {
		parts = append(parts, "mem="+heldMem)
	}
	if env.HeldDiskBytes > 0 {
		parts = append(parts, "disk="+formatSleepBytesUI(env.HeldDiskBytes))
	}
	if pk := strings.TrimSpace(env.PlacementKey); pk != "" {
		parts = append(parts, "placement="+pk)
	}
	if wp := strings.TrimSpace(env.LastWakePath); wp != "" {
		parts = append(parts, "last_wake="+wp)
	}
	if dr := api.ScrubLogSecrets(strings.TrimSpace(env.DemotionReason)); dr != "" {
		parts = append(parts, "demotion_reason="+dr)
	}
	title = strings.Join(parts, " | ")
	return tierBadge, tierClass, heldMem, demoting, demoteSummary, title
}

// noticeLabel is the one-line chip summary for a notice.
func noticeLabel(n store.AgentNotice) string {
	switch n.Kind {
	case adapter.MessageKindEnvironmentNotice:
		var parts []string
		switch n.WakePath {
		case "cold_wake":
			parts = []string{"Sandbox resumed (cold_wake)", "processes stopped"}
		case "rehydrate_fallback":
			head := "Sandbox recreated (rehydrate_fallback"
			if n.FallbackReason != "" {
				head += ": " + n.FallbackReason
			}
			head += ")"
			parts = []string{head}
		default:
			head := "Sandbox recreated"
			if n.Tier != "" {
				head += " (" + n.Tier + " wake)"
			}
			parts = []string{head}
		}
		if n.SnapshotRestored {
			parts = append(parts, "snapshot restored")
		}
		if n.SetupRan {
			parts = append(parts, "setup re-run")
		}
		if len(n.IgnoredDirs) > 0 {
			parts = append(parts, pluralCount(len(n.IgnoredDirs), "dir", "dirs")+" not restored")
		}
		return strings.Join(parts, " - ")
	case adapter.MessageKindRolloverNotice:
		return "Session rolled over - prior context supplied as untrusted summary"
	default:
		return "System notice"
	}
}

// buildNoticeViews converts stored notices (already redacted) into chip views, oldest first.
func buildNoticeViews(notices []store.AgentNotice) []NoticeView {
	notices = api.RedactAgentNotices(notices)
	out := make([]NoticeView, 0, len(notices))
	for _, n := range notices {
		out = append(out, NoticeView{
			Kind: n.Kind, Subkind: n.Subkind, Sender: n.Sender, TaskID: n.TaskID, CreatedAt: n.CreatedAt,
			Label: noticeLabel(n), Text: n.Text, Tier: n.Tier, WakePath: n.WakePath, FallbackReason: n.FallbackReason,
			SnapshotRestored: n.SnapshotRestored, SetupRan: n.SetupRan, IgnoredDirs: n.IgnoredDirs,
		})
	}
	return out
}

func parseBlockTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	return t, err == nil
}

// mergeNoticeBlocks interleaves notice chips into blocks chronologically: each notice goes
// before the first block created strictly after it (notices are recorded just before the turn
// they precede). Blocks with unparseable times keep their order; notices that fit nowhere
// trail the transcript.
func mergeNoticeBlocks(blocks []TranscriptBlock, notices []NoticeView) []TranscriptBlock {
	if len(notices) == 0 {
		return blocks
	}
	out := make([]TranscriptBlock, 0, len(blocks)+len(notices))
	ni := 0
	for _, b := range blocks {
		bt, bok := parseBlockTime(b.CreatedAt)
		for bok && ni < len(notices) {
			nt, nok := parseBlockTime(notices[ni].CreatedAt)
			if !nok || nt.After(bt) {
				break
			}
			nv := notices[ni]
			out = append(out, TranscriptBlock{Kind: "notice", Notice: &nv, CreatedAt: nv.CreatedAt})
			ni++
		}
		out = append(out, b)
	}
	for ; ni < len(notices); ni++ {
		nv := notices[ni]
		out = append(out, TranscriptBlock{Kind: "notice", Notice: &nv, CreatedAt: nv.CreatedAt})
	}
	return out
}

func scrubTranscriptBlocks(blocks []TranscriptBlock) []TranscriptBlock {
	for i := range blocks {
		blocks[i].FailedError = api.ScrubLogSecrets(blocks[i].FailedError)
		blocks[i].SummaryText = api.ScrubLogSecrets(blocks[i].SummaryText)
		for j := range blocks[i].UserTexts {
			blocks[i].UserTexts[j] = api.ScrubLogSecrets(blocks[i].UserTexts[j])
		}
		for j := range blocks[i].ModelTexts {
			blocks[i].ModelTexts[j] = api.ScrubLogSecrets(blocks[i].ModelTexts[j])
		}
		for j := range blocks[i].Thoughts {
			blocks[i].Thoughts[j].Preview = api.ScrubLogSecrets(blocks[i].Thoughts[j].Preview)
			blocks[i].Thoughts[j].Text = api.ScrubLogSecrets(blocks[i].Thoughts[j].Text)
		}
		for j := range blocks[i].Tools {
			blocks[i].Tools[j].Summary = api.ScrubLogSecrets(blocks[i].Tools[j].Summary)
			blocks[i].Tools[j].ArgsPretty = api.ScrubLogSecrets(blocks[i].Tools[j].ArgsPretty)
			blocks[i].Tools[j].Output = api.ScrubLogSecrets(blocks[i].Tools[j].Output)
		}
	}
	return blocks
}

func scrubAgentTasks(tasks []store.Task) []store.Task {
	for i := range tasks {
		tasks[i].Prompt = api.ScrubLogSecrets(tasks[i].Prompt)
		tasks[i].Report = api.ScrubLogSecrets(tasks[i].Report)
	}
	return tasks
}

func (s *Server) principalForUI(r *http.Request) authz.Principal {
	if s.apiSrv != nil {
		return s.apiSrv.PrincipalFromRequest(r)
	}
	return authz.LocalUID(os.Getuid())
}

func (s *Server) filterSessionsForPrincipal(p authz.Principal, rows []store.SessionIndexRow) []store.SessionIndexRow {
	out := make([]store.SessionIndexRow, 0, len(rows))
	for _, row := range rows {
		if authz.Can(p, authz.VerbRead, authz.Object{
			Kind:           "session",
			ID:             row.ID,
			OwnerPrincipal: row.OwnerPrincipal,
			Visibility:     row.Visibility,
		}) == nil {
			out = append(out, row)
		}
	}
	return out
}

func (s *Server) listManagedAgentViewsForPrincipal(p authz.Principal) []ManagedAgentView {
	details, err := s.mgr.ListManagedAgentDetails(false)
	if err != nil || len(details) == 0 {
		return nil
	}
	out := make([]ManagedAgentView, 0, len(details))
	for _, d := range details {
		if authz.Can(p, authz.VerbRead, authz.Object{
			Kind:           "agent",
			ID:             d.Agent.ID,
			OwnerPrincipal: d.Agent.OwnerPrincipal,
			Visibility:     d.Agent.Visibility,
		}) == nil {
			out = append(out, s.buildManagedAgentView(d))
		}
	}
	return out
}

func (s *Server) validUISession(r *http.Request) (uiSessionRecord, bool) {
	if s.auth == nil || r == nil {
		return uiSessionRecord{}, false
	}
	cookie, err := r.Cookie(uiSessionCookieName)
	if err != nil {
		return uiSessionRecord{}, false
	}
	return s.auth.ValidateSession(cookie.Value)
}

func (s *Server) isAuthenticatedBearer(r *http.Request) bool {
	peer, hasPeer := api.PeerInfoFromContext(r.Context())
	return hasPeer && peer.AuthenticatedBearer
}

func (s *Server) isTrustedUnixGateway(r *http.Request) bool {
	if s == nil || s.apiSrv == nil || r == nil {
		return false
	}
	gwUID := s.apiSrv.TrustedGatewayUID()
	if gwUID < 0 {
		return false
	}
	peer, hasPeer := api.PeerInfoFromContext(r.Context())
	return hasPeer && peer.Transport == "unix" && peer.HasPeerCred && peer.UID == gwUID
}

func (s *Server) isRequestTLS(r *http.Request) bool {
	return r != nil && (r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https"))
}

// requireUISessionOrBearer enforces that a /ui/* request comes from either a signed-in
// human browser session (minted via /ui/login?nonce=... or Bearer) or a Bearer-authenticated client.
// Plain loopback and trusted_cidrs requests without a session or Bearer are rejected with 401.
func (s *Server) requireUISessionOrBearer(w http.ResponseWriter, r *http.Request) (authz.Principal, *uiSessionRecord, bool) {
	p := s.principalForUI(r)
	if p.IsAgent() {
		if s.isAuthenticatedBearer(r) {
			return p, nil, true
		}
		http.Error(w, "Forbidden: agent callers cannot access Web UI without authorization", http.StatusForbidden)
		return p, nil, false
	}
	if s.isAuthenticatedBearer(r) || s.isTrustedUnixGateway(r) {
		return p, nil, true
	}
	if sess, ok := s.validUISession(r); ok {
		return p, &sess, true
	}
	http.Error(w, "Unauthorized: run 'yoke web' to sign in", http.StatusUnauthorized)
	return p, nil, false
}

// authorizeSensitiveUIHuman guards sensitive human-only Web UI mutations (schedules, provider keys):
//   - Always rejects agent principals with 403 Forbidden.
//   - Requires EITHER valid Bearer auth OR a valid per-login browser UI session cookie paired with
//     its matching per-login CSRF token (minted only via /ui/login?nonce=... or Bearer).
func (s *Server) authorizeSensitiveUIHuman(w http.ResponseWriter, r *http.Request) (authz.Principal, bool) {
	p := s.principalForUI(r)
	if p.IsAgent() {
		http.Error(w, "Forbidden: agent callers cannot perform this operation", http.StatusForbidden)
		return p, false
	}
	if s.isAuthenticatedBearer(r) || s.isTrustedUnixGateway(r) {
		return p, true
	}
	sess, ok := s.validUISession(r)
	if !ok {
		http.Error(w, "Unauthorized: run 'yoke web' to sign in", http.StatusUnauthorized)
		return p, false
	}
	csrf := strings.TrimSpace(r.Header.Get("X-Yoke-UI-CSRF"))
	if csrf == "" {
		_ = r.ParseForm()
		csrf = strings.TrimSpace(r.FormValue("ui_csrf"))
	}
	if !csrfMatches(sess.CSRFToken, csrf) {
		http.Error(w, "Unauthorized: missing or invalid UI CSRF token", http.StatusUnauthorized)
		return p, false
	}
	return p, true
}

func (s *Server) handleUILogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p := s.principalForUI(r)
	if p.IsAgent() {
		http.Error(w, "Forbidden: agent callers cannot sign in to Web UI", http.StatusForbidden)
		return
	}

	var owner string
	if nonce := strings.TrimSpace(r.URL.Query().Get("nonce")); nonce != "" {
		var ok bool
		owner, ok = s.auth.ConsumeLoginNonce(nonce)
		if !ok {
			http.Error(w, "Unauthorized: login nonce is invalid, already used, or expired (run 'yoke web' for a fresh link)", http.StatusUnauthorized)
			return
		}
	} else if s.isAuthenticatedBearer(r) {
		owner = p.EffectiveOwner()
	} else {
		http.Error(w, "Unauthorized: missing login nonce (run 'yoke web' in your terminal to sign in)", http.StatusUnauthorized)
		return
	}
	if owner == "" {
		http.Error(w, "Forbidden: unable to resolve owner principal", http.StatusForbidden)
		return
	}

	sess, err := s.auth.CreateSession(owner)
	if err != nil {
		http.Error(w, "failed to create UI session", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     uiSessionCookieName,
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isRequestTLS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(UISessionAbsoluteTTL.Seconds()),
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleUILogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if cookie, err := r.Cookie(uiSessionCookieName); err == nil {
		s.auth.RevokeSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     uiSessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isRequestTLS(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

const signInPageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sign in to YOKE</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #FAF9F5; color: #1E1D1B; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
    .card { background: #FFFFFF; border: 1px solid #E5E2DA; border-radius: 14px; padding: 28px 32px; max-width: 440px; box-shadow: 0 4px 18px rgba(0,0,0,0.06); }
    h1 { margin: 0 0 10px 0; font-size: 20px; }
    p { margin: 0 0 14px 0; font-size: 14px; line-height: 1.5; color: #57534E; }
    code { background: #F3F1EA; border: 1px solid #E5E2DA; border-radius: 6px; padding: 3px 7px; font-size: 13px; color: #1E1D1B; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Sign in to YOKE</h1>
    <p>Web UI sessions are minted over the local Unix socket to protect your workspace from unauthenticated local processes.</p>
    <p>Run <code>yoke web login</code> (or <code>yoke ui</code>) in your terminal and open the single-use login URL it prints (valid for 60 seconds).</p>
  </div>
</body>
</html>
`

func (s *Server) listManagedAgentViews() []ManagedAgentView {
	return s.listManagedAgentViewsForPrincipal(authz.LocalUID(os.Getuid()))
}

func splitArchived(rows []store.SessionIndexRow) (active []store.SessionIndexRow, archived []store.SessionIndexRow) {
	for _, r := range rows {
		if r.Archived {
			archived = append(archived, r)
		} else {
			active = append(active, r)
		}
	}
	return active, archived
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	p := s.principalForUI(r)
	// GET / NEVER issues a cookie. Without a valid signed-in UI session (minted via `yoke web` ->
	// `/ui/login?nonce=...` or Bearer), render a zero-data sign-in page.
	if p.IsAgent() {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(signInPageHTML))
		return
	}
	sess, hasSession := s.validUISession(r)
	if !hasSession && !s.isAuthenticatedBearer(r) && !s.isTrustedUnixGateway(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(signInPageHTML))
		return
	}

	showArch := r.URL.Query().Get("archived") == "1"
	activeID := strings.TrimSpace(r.URL.Query().Get("session"))
	activeAgentRef := strings.TrimSpace(r.URL.Query().Get("agent"))

	// Enforce authorization on explicitly requested ?session= or ?agent= targets.
	if activeID != "" && s.apiSrv != nil {
		if _, ok := s.apiSrv.ResolveSession(w, r, activeID, authz.VerbRead); !ok {
			return
		}
	}

	rawSessions, _ := s.mgr.ListSessions(showArch)
	allSessions := s.filterSessionsForPrincipal(p, rawSessions)
	activeList, archivedList := splitArchived(allSessions)
	groups := store.GroupSessionsForSidebar(activeList)
	managedAgents := s.listManagedAgentViewsForPrincipal(p)

	var (
		activeAgent   *ManagedAgentView
		activeAgentID string
		agentBlocks   []TranscriptBlock
		agentTasks    []store.Task
		agentNotices  []NoticeView
		taskNotices   map[string][]NoticeView
	)
	if activeAgentRef != "" {
		if s.apiSrv != nil {
			resolvedID, ok := s.apiSrv.ResolveAgentID(w, r, activeAgentRef, false, authz.VerbRead)
			if !ok {
				return
			}
			activeAgentRef = resolvedID
		}
		if agt, aerr := s.mgr.ResolveAgentTarget(activeAgentRef, store.ResolveAgentTargetOpts{}); aerr == nil {
			if det, derr := s.mgr.GetAgentDetail(agt.ID); derr == nil {
				v := s.buildManagedAgentView(det)
				activeAgent = &v
				activeAgentID = agt.ID
				activeID = ""
				if ns, nerr := s.mgr.DaemonStore().ListAgentNotices(agt.ID, 50); nerr == nil {
					agentNotices = buildNoticeViews(ns)
				}
				if rawMsgs, _, merr := s.mgr.ReadAgentSessionTranscript(agt.ID, 150); merr == nil {
					agentBlocks = scrubTranscriptBlocks(buildTranscript(rawMsgs, nil, true))
					if len(agentBlocks) > 0 {
						agentBlocks = mergeNoticeBlocks(agentBlocks, agentNotices)
					}
				}
				taskNotices = map[string][]NoticeView{}
				for _, nv := range agentNotices {
					taskNotices[nv.TaskID] = append(taskNotices[nv.TaskID], nv)
				}
				if tasks, terr := s.mgr.ListTasks(store.TaskFilter{AgentID: agt.ID, Limit: 25}); terr == nil {
					agentTasks = scrubAgentTasks(store.SortTasksChronological(tasks))
				}
			}
		}
	}

	var agentTrace *AgentTrace
	if activeAgent != nil && s.apiSrv != nil {
		tr := s.buildAgentTrace(activeAgentID, activeAgent.State == string(store.AgentStateActive), false)
		agentTrace = &tr
	}

	if activeID == "" && activeAgent == nil {
		switch {
		case len(groups.Pinned) > 0:
			activeID = groups.Pinned[0].ID
		case len(groups.NeedsAttention) > 0:
			activeID = groups.NeedsAttention[0].ID
		case len(groups.Running) > 0:
			activeID = groups.Running[0].ID
		case len(groups.Recent) > 0:
			activeID = groups.Recent[0].ID
		}
	}

	cwd, _ := os.Getwd()
	provs := s.mgr.ProviderStatuses()
	anyReady, anyCloud := false, false
	for _, p := range provs {
		if p.Configured {
			anyReady = true
			if p.Name != "local" {
				anyCloud = true
			}
		}
	}
	subCompact := s.cfg.SubagentCompactTokens
	if subCompact <= 0 {
		subCompact = 900_000
	}
	uiCSRF := ""
	if hasSession {
		uiCSRF = sess.CSRFToken
	}
	st := s.mgr.Status()
	st.ActiveSessions = len(activeList)
	models := s.mgr.CatalogModels()
	data := indexViewData{
		Status:                st,
		Sessions:              activeList,
		Groups:                groups,
		ArchivedList:          archivedList,
		ShowArchived:          showArch,
		ActiveID:              activeID,
		ManagedAgents:         managedAgents,
		ActiveAgentID:         activeAgentID,
		ActiveAgent:           activeAgent,
		AgentTranscript:       agentBlocks,
		AgentTasks:            agentTasks,
		AgentNotices:          agentNotices,
		AgentTrace:            agentTrace,
		AgentTaskNotices:      taskNotices,
		AgentCommands:         agentcmd.CommandsForSurface(agentcmd.SurfaceWeb),
		AgentSyntax:           agentcmd.SyntaxForSurface(agentcmd.SurfaceWeb),
		Models:                models,
		ModelGroups:           groupModelsByProvider(models),
		Templates:             s.mgr.ListTemplates(),
		TemplatesDir:          templates.UserTemplatesDir(),
		BotsDir:               templates.UserBotsDir(),
		SubagentCompactTokens: subCompact,
		Providers:             provs,
		AnyProviderReady:      anyReady,
		AnyCloudKeySet:        anyCloud,
		DefaultCwd:            cwd,
		UICSRFToken:           uiCSRF,
	}
	if activeID != "" {
		if det, err := s.mgr.InspectSessionFull(activeID, 150); err == nil {
			data.Details = &det
			data.Transcript = buildTranscript(det.Messages, det.FailedRuns, false)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.ExecuteTemplate(w, "index.html", data)
}

func (s *Server) handleStatusPartial(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.requireUISessionOrBearer(w, r)
	if !ok {
		return
	}
	st := s.mgr.Status()
	if rawSessions, err := s.mgr.ListSessions(false); err == nil {
		st.ActiveSessions = len(s.filterSessionsForPrincipal(p, rawSessions))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.ExecuteTemplate(w, "status_partial", st)
}

func (s *Server) handleSessionsPartial(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.requireUISessionOrBearer(w, r)
	if !ok {
		return
	}
	showArch := r.URL.Query().Get("archived") == "1"
	rawSessions, _ := s.mgr.ListSessions(showArch)
	allSessions := s.filterSessionsForPrincipal(p, rawSessions)
	activeList, archivedList := splitArchived(allSessions)
	data := indexViewData{
		Sessions:      activeList,
		Groups:        store.GroupSessionsForSidebar(activeList),
		ArchivedList:  archivedList,
		ShowArchived:  showArch,
		ActiveID:      r.URL.Query().Get("active"),
		ManagedAgents: s.listManagedAgentViewsForPrincipal(p),
		ActiveAgentID: r.URL.Query().Get("active_agent"),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.ExecuteTemplate(w, "sessions_partial", data)
}

func (s *Server) handleUICreate(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.requireUISessionOrBearer(w, r)
	if !ok {
		return
	}
	if !p.IsSystem() && p.EffectiveOwner() == "" {
		http.Error(w, "Forbidden: unresolved agent principal cannot create sessions", http.StatusForbidden)
		return
	}
	_ = r.ParseForm()
	isBot := r.FormValue("is_bot") == "1"
	harness := strings.ToLower(strings.TrimSpace(r.FormValue("harness")))
	if !isBot && harness != "" && harness != "yoke" && harness != "native" {
		resp, err := s.mgr.SpawnManagedWorker(r.Context(), tools.CrossHarnessWorkerReq{
			ID:              strings.TrimSpace(r.FormValue("id")),
			Title:           strings.TrimSpace(r.FormValue("title")),
			Cwd:             strings.TrimSpace(r.FormValue("cwd")),
			Prompt:          strings.TrimSpace(r.FormValue("prompt")),
			Harness:         harness,
			OwnerPrincipal:  p.EffectiveOwner(),
			SenderPrincipal: p.String(),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/?agent="+resp.AgentID, http.StatusSeeOther)
		return
	}
	req := sessionmanager.CreateSessionReq{
		ID:               strings.TrimSpace(r.FormValue("id")),
		Title:            strings.TrimSpace(r.FormValue("title")),
		Cwd:              strings.TrimSpace(r.FormValue("cwd")),
		Template:         strings.TrimSpace(r.FormValue("template")),
		Model:            strings.TrimSpace(r.FormValue("model")),
		Effort:           strings.TrimSpace(r.FormValue("effort")),
		Worktree:         !isBot && r.FormValue("worktree") == "1",
		InitialPrompt:    strings.TrimSpace(r.FormValue("prompt")),
		SendFirstMessage: isBot,
		OwnerPrincipal:   p.EffectiveOwner(),
		SenderPrincipal:  p.String(),
	}
	if isBot {
		req.Kind = store.KindBot
		if req.Template == "" {
			req.Template = "chief-of-staff"
		}
	}
	meta, err := s.mgr.CreateSession(req, false)
	if err != nil {
		if errors.Is(err, sessionmanager.ErrSessionExists) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/?session="+meta.ID, http.StatusSeeOther)
}

func (s *Server) handleUISend(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.requireUISessionOrBearer(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if s.apiSrv != nil {
		if _, ok := s.apiSrv.ResolveSession(w, r, id, authz.VerbWrite); !ok {
			return
		}
	}
	_ = r.ParseForm()
	content := strings.TrimSpace(r.FormValue("content"))
	mode := store.DeliveryMode(r.FormValue("mode"))
	if mode != store.DeliverySteer && mode != store.DeliveryPark {
		mode = store.DeliveryFollowUp
	}
	mdl := strings.TrimSpace(r.FormValue("model"))
	eff := strings.TrimSpace(r.FormValue("effort"))
	if mdl != "" || eff != "" {
		var patch sessionmanager.SessionConfigPatch
		if mdl != "" {
			patch.Model = &mdl
		}
		if eff != "" {
			patch.Effort = &eff
		}
		_, _ = s.mgr.UpdateSessionConfig(id, patch)
	}

	var subRes sessionmanager.SubmitResult
	if content != "" {
		var err error
		subRes, err = s.mgr.SubmitWithResult(id, sessionmanager.SubmitOptions{
			Mode:            mode,
			Source:          "web",
			SenderPrincipal: p.String(),
			Content:         content,
			IdempotencyKey:  strings.TrimSpace(r.FormValue("idempotency_key")),
			DedupeKey:       strings.TrimSpace(r.FormValue("dedupe_key")),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if r.Header.Get("HX-Request") == "true" || strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"submission_id":  subRes.SubmissionID,
			"inbox_item_id":  subRes.InboxItemID,
			"mode":           string(mode),
			"effective_mode": string(subRes.EffectiveMode),
		})
		return
	}
	http.Redirect(w, r, "/?session="+id, http.StatusSeeOther)
}

func (s *Server) handleUIMarkRead(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.requireUISessionOrBearer(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if s.apiSrv != nil {
		if _, ok := s.apiSrv.ResolveSession(w, r, id, authz.VerbRead); !ok {
			return
		}
	}
	// On shared read-only sessions, skip the unread-clear instead of returning 403.
	canClear := true
	if row, rerr := s.mgr.DaemonStore().GetSessionIndex(id); rerr == nil {
		if authz.Can(p, authz.VerbWrite, authz.Object{
			Kind:           "session",
			ID:             row.ID,
			OwnerPrincipal: row.OwnerPrincipal,
			Visibility:     row.Visibility,
		}) != nil {
			canClear = false
		}
	}
	if canClear {
		f := false
		_, _ = s.mgr.UpdateSessionMeta(id, sessionmanager.SessionMetaPatch{Unread: &f})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUIArchive(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireUISessionOrBearer(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	if s.apiSrv != nil {
		if _, ok := s.apiSrv.ResolveSession(w, r, id, authz.VerbWrite); !ok {
			return
		}
	}
	if err := s.mgr.ArchiveSession(id); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleUIAddSchedule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authorizeSensitiveUIHuman(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if s.apiSrv != nil {
		sesRow, sok := s.apiSrv.ResolveSession(w, r, id, authz.VerbWrite)
		if !sok {
			return
		}
		id = sesRow.ID
	}
	_ = r.ParseForm()
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = "heartbeat"
	}
	everyStr := strings.TrimSpace(r.FormValue("every"))
	dur, err := time.ParseDuration(everyStr)
	if err != nil || dur < 5*time.Minute {
		dur = 15 * time.Minute
	}
	_ = s.mgr.DaemonStore().AddSchedule(store.Schedule{
		ID:             "sch_" + strings.ReplaceAll(uuid.NewString()[:8], "-", ""),
		SessionID:      id,
		OwnerPrincipal: p.EffectiveOwner(),
		Name:           name,
		EverySec:       int(dur.Seconds()),
		HoursWindow:    strings.TrimSpace(r.FormValue("hours")),
		CheckCmd:       strings.TrimSpace(r.FormValue("check_cmd")),
		TargetMode:     strings.TrimSpace(r.FormValue("target_mode")),
		Prompt:         strings.TrimSpace(r.FormValue("prompt")),
		Enabled:        true,
	})
	http.Redirect(w, r, "/?session="+id, http.StatusSeeOther)
}

func (s *Server) handleUIDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authorizeSensitiveUIHuman(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if sc, err := s.mgr.DaemonStore().GetSchedule(id); err == nil {
		if aerr := authz.Can(p, authz.VerbWrite, authz.Object{
			Kind:           "schedule",
			ID:             sc.ID,
			OwnerPrincipal: sc.OwnerPrincipal,
			Visibility:     authz.VisibilityPrivate,
		}); aerr != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := s.mgr.DaemonStore().DeleteSchedule(id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "deleted"})
}

func (s *Server) handleUISaveProviderKeys(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorizeSensitiveUIHuman(w, r); !ok {
		return
	}
	if s.apiSrv == nil {
		http.Error(w, "api server unavailable", http.StatusServiceUnavailable)
		return
	}
	s.apiSrv.HandleSaveProviderKeys(w, r)
}
