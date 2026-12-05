package web

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/templates"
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

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/v1/", s.apiSrv.Handler())
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /ui/status", s.handleStatusPartial)
	mux.HandleFunc("GET /ui/sessions-list", s.handleSessionsPartial)
	mux.HandleFunc("POST /ui/sessions/create", s.handleUICreate)
	mux.HandleFunc("POST /ui/sessions/{id}/send", s.handleUISend)
	mux.HandleFunc("POST /ui/sessions/{id}/archive", s.handleUIArchive)
	mux.HandleFunc("POST /ui/sessions/{id}/schedules", s.handleUIAddSchedule)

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
		reqHost := r.Host
		if h, _, err := net.SplitHostPort(reqHost); err == nil {
			reqHost = h
		}
		reqHost = strings.ToLower(strings.Trim(reqHost, "[]"))
		if !s.hosts[reqHost] {
			if ip := net.ParseIP(reqHost); ip == nil || (!ip.IsLoopback() && !ip.IsPrivate() && !isCGNAT(ip)) {
				http.Error(w, "Forbidden Host header (DNS rebinding guard)", http.StatusForbidden)
				return
			}
		}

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
	Status                sessionmanager.ManagerStatus
	Sessions              []store.SessionIndexRow
	Groups                store.SidebarGroups
	ArchivedList          []store.SessionIndexRow
	ShowArchived          bool
	ActiveID              string
	Details               *sessionmanager.FullSessionDetails
	Models                []provider.ModelSpec
	Templates             []templates.TemplateInfo
	TemplatesDir          string
	BotsDir               string
	SubagentCompactTokens int
	Providers             []provider.ProviderStatus
	AnyProviderReady      bool
	AnyCloudKeySet        bool
	DefaultCwd            string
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
	showArch := r.URL.Query().Get("archived") == "1"
	activeID := r.URL.Query().Get("session")

	// Clear unread badge when clicking into an unread session from the sidebar (?read=1)
	if activeID != "" && r.URL.Query().Get("read") == "1" {
		f := false
		_, _ = s.mgr.UpdateSessionMeta(activeID, sessionmanager.SessionMetaPatch{Unread: &f})
	}

	allSessions, _ := s.mgr.ListSessions(showArch)
	activeList, archivedList := splitArchived(allSessions)
	groups := store.GroupSessionsForSidebar(activeList)

	if activeID == "" {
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
	data := indexViewData{
		Status:                s.mgr.Status(),
		Sessions:              activeList,
		Groups:                groups,
		ArchivedList:          archivedList,
		ShowArchived:          showArch,
		ActiveID:              activeID,
		Models:                s.mgr.CatalogModels(),
		Templates:             s.mgr.ListTemplates(),
		TemplatesDir:          templates.UserTemplatesDir(),
		BotsDir:               templates.UserBotsDir(),
		SubagentCompactTokens: subCompact,
		Providers:             provs,
		AnyProviderReady:      anyReady,
		AnyCloudKeySet:        anyCloud,
		DefaultCwd:            cwd,
	}
	if activeID != "" {
		if det, err := s.mgr.InspectSessionFull(activeID, 150); err == nil {
			data.Details = &det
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
	allSessions, _ := s.mgr.ListSessions(showArch)
	activeList, archivedList := splitArchived(allSessions)
	data := indexViewData{
		Sessions:     activeList,
		Groups:       store.GroupSessionsForSidebar(activeList),
		ArchivedList: archivedList,
		ShowArchived: showArch,
		ActiveID:     r.URL.Query().Get("active"),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.ExecuteTemplate(w, "sessions_partial", data)
}

func (s *Server) handleUICreate(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	isBot := r.FormValue("is_bot") == "1"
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
	}
	if isBot {
		req.Kind = store.KindBot
		if req.Template == "" {
			req.Template = "chief-of-staff"
		}
	}
	meta, err := s.mgr.CreateSession(req, false)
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

	var subID int64
	if content != "" {
		var err error
		subID, err = s.mgr.Submit(id, mode, "web", content, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if r.Header.Get("HX-Request") == "true" || strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"submission_id": subID, "mode": string(mode)})
		return
	}
	http.Redirect(w, r, "/?session="+id, http.StatusSeeOther)
}

func (s *Server) handleUIArchive(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.mgr.ArchiveSession(id); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleUIAddSchedule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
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
		ID:          "sch_" + strings.ReplaceAll(uuid.NewString()[:8], "-", ""),
		SessionID:   id,
		Name:        name,
		EverySec:    int(dur.Seconds()),
		HoursWindow: strings.TrimSpace(r.FormValue("hours")),
		CheckCmd:    strings.TrimSpace(r.FormValue("check_cmd")),
		TargetMode:  strings.TrimSpace(r.FormValue("target_mode")),
		Prompt:      strings.TrimSpace(r.FormValue("prompt")),
		Enabled:     true,
	})
	http.Redirect(w, r, "/?session="+id, http.StatusSeeOther)
}
