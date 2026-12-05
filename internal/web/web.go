package web

import (
	"crypto/subtle"
	"embed"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

type Server struct {
	cfg     config.Config
	mgr     *sessionmanager.Manager
	apiSrv  *api.Server
	tmpl    *template.Template
	cidrs   []*net.IPNet
	hosts   map[string]bool
	httpSrv *http.Server
}

func NewServer(cfg config.Config, mgr *sessionmanager.Manager, apiSrv *api.Server) (*Server, error) {
	t, err := template.ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:    cfg,
		mgr:    mgr,
		apiSrv: apiSrv,
		tmpl:   t,
		hosts:  make(map[string]bool),
	}
	for _, h := range cfg.AllowedHosts {
		s.hosts[strings.ToLower(strings.TrimSpace(h))] = true
	}
	if listenHost, _, err := net.SplitHostPort(cfg.ListenAddr); err == nil && listenHost != "" && listenHost != "0.0.0.0" && listenHost != "::" {
		s.hosts[strings.ToLower(listenHost)] = true
	}
	if hn, err := os.Hostname(); err == nil && hn != "" {
		s.hosts[strings.ToLower(hn)] = true
		s.hosts[strings.ToLower(hn)+".lan"] = true
	}
	for _, cidrStr := range cfg.TrustedCIDRs {
		if _, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidrStr)); err == nil {
			s.cidrs = append(s.cidrs, ipnet)
		}
	}
	return s, nil
}

// Handler returns the HTTP handler wrapped in DNS-Rebinding Host guard, Go CrossOriginProtection (CSRF), and optional token/CIDR auth.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/v1/", s.apiSrv.Handler())
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /ui/status", s.handleStatusPartial)
	mux.HandleFunc("GET /ui/sessions-list", s.handleSessionsPartial)
	mux.HandleFunc("POST /ui/sessions/create", s.handleUICreate)
	mux.HandleFunc("POST /ui/sessions/{id}/send", s.handleUISend)
	mux.HandleFunc("POST /ui/sessions/{id}/archive", s.handleUIArchive)

	cop := http.NewCrossOriginProtection()
	return s.hostAndAuthGuard(cop.Handler(mux))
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

func (s *Server) isTrustedIP(remoteAddr string) bool {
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
	if len(s.cidrs) == 0 && (ip.IsPrivate() || isCGNAT(ip)) {
		return true
	}
	for _, n := range s.cidrs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) hostAndAuthGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Strict Host header validation (blocks DNS rebinding attacks!)
		reqHost := r.Host
		if h, _, err := net.SplitHostPort(reqHost); err == nil {
			reqHost = h
		}
		reqHost = strings.ToLower(strings.Trim(reqHost, "[]"))
		if !s.hosts[reqHost] {
			// Also allow direct private/WireGuard/Tailscale IP literals when connecting by IP
			if ip := net.ParseIP(reqHost); ip == nil || (!ip.IsLoopback() && !ip.IsPrivate() && !isCGNAT(ip)) {
				http.Error(w, "Forbidden Host header (DNS rebinding guard)", http.StatusForbidden)
				return
			}
		}

		// 2. Network boundary & AuthToken enforcement
		if !s.isTrustedIP(r.RemoteAddr) {
			if s.cfg.AuthToken == "" {
				http.Error(w, "Forbidden untrusted client IP", http.StatusForbidden)
				return
			}
			if qTok := r.URL.Query().Get("token"); qTok != "" && subtle.ConstantTimeCompare([]byte(qTok), []byte(s.cfg.AuthToken)) == 1 {
				http.SetCookie(w, &http.Cookie{
					Name:     "tawl_auth",
					Value:    s.cfg.AuthToken,
					Path:     "/",
					HttpOnly: true,
					SameSite: http.SameSiteLaxMode,
				})
			} else {
				cookie, cerr := r.Cookie("tawl_auth")
				bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				validCookie := cerr == nil && subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.cfg.AuthToken)) == 1
				validBearer := bearer != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(s.cfg.AuthToken)) == 1
				if !validCookie && !validBearer {
					http.Error(w, "Unauthorized (provide ?token=... or Authorization: Bearer)", http.StatusUnauthorized)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

type indexViewData struct {
	Status       sessionmanager.ManagerStatus
	Sessions     []store.SessionIndexRow
	ShowArchived bool
	ActiveID     string
	Selected     *store.SessionIndexRow
	Messages     []store.Message
	Pending      []store.Submission
	Schedules    []store.Schedule
	DefaultCwd   string
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	showArch := r.URL.Query().Get("archived") == "1"
	sessions, _ := s.mgr.ListSessions(showArch)
	activeID := r.URL.Query().Get("session")
	if activeID == "" && len(sessions) > 0 {
		activeID = sessions[0].ID
	}

	cwd, _ := os.Getwd()
	data := indexViewData{
		Status:       s.mgr.Status(),
		Sessions:     sessions,
		ShowArchived: showArch,
		ActiveID:     activeID,
		DefaultCwd:   cwd,
	}
	if activeID != "" {
		if row, msgs, err := s.mgr.InspectSession(activeID, 120); err == nil {
			data.Selected = &row
			data.Messages = msgs
			data.Pending = s.mgr.PendingSubmissions(activeID)
			data.Schedules, _ = s.mgr.DaemonStore().ListSchedules(activeID)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.ExecuteTemplate(w, "index.html", data)
}

func (s *Server) handleStatusPartial(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.ExecuteTemplate(w, "status_partial", s.mgr.Status())
}

func (s *Server) handleSessionsPartial(w http.ResponseWriter, r *http.Request) {
	showArch := r.URL.Query().Get("archived") == "1"
	sessions, _ := s.mgr.ListSessions(showArch)
	data := indexViewData{
		Sessions:     sessions,
		ShowArchived: showArch,
		ActiveID:     r.URL.Query().Get("active"),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.ExecuteTemplate(w, "sessions_partial", data)
}

func (s *Server) handleUICreate(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	meta, err := s.mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:            strings.TrimSpace(r.FormValue("id")),
		Title:         strings.TrimSpace(r.FormValue("title")),
		Cwd:           strings.TrimSpace(r.FormValue("cwd")),
		Template:      strings.TrimSpace(r.FormValue("template")),
		Worktree:      r.FormValue("worktree") == "1",
		InitialPrompt: strings.TrimSpace(r.FormValue("prompt")),
	}, false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/?session="+meta.ID, http.StatusSeeOther)
}

func (s *Server) handleUISend(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_ = r.ParseForm()
	content := strings.TrimSpace(r.FormValue("content"))
	mode := store.DeliveryMode(r.FormValue("mode"))
	if mode != store.DeliverySteer && mode != store.DeliveryPark {
		mode = store.DeliveryFollowUp
	}
	if content != "" {
		if err := s.mgr.Submit(id, mode, "web", content, nil); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUIArchive(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_ = s.mgr.ArchiveSession(id)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
