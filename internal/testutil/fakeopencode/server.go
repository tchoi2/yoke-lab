package fakeopencode

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// PermissionRule matches OpenCode v2 Permission.Rule.
type PermissionRule struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"` // "allow" | "deny" | "ask"
}

// PolicyRule matches OpenCode v2 opencode.json policies[] entry.
type PolicyRule struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"` // "allow" | "deny"
}

// ModelRef matches OpenCode v2 Model.Ref.
type ModelRef struct {
	ProviderID string `json:"providerID"`
	ID         string `json:"id"`
	Variant    string `json:"variant,omitempty"`
}

// LocationRef matches OpenCode v2 Location.PublicRef.
type LocationRef struct {
	Directory string `json:"directory"`
}

// Options configures the deterministic fake OpenCode v2.2.6 HTTP+SSE server.
type Options struct {
	StateDir          string
	ConfigPath        string
	Password          string
	KeepaliveInterval time.Duration
	// SyncMessage causes POST /api/session/{id}/prompt to wait until the turn finishes
	// before returning 200 OK while still streaming SSE events on /api/event.
	SyncMessage bool
}

// SessionState is persisted to <StateDir>/sessions/<id>.json across restarts.
type SessionState struct {
	ID             string           `json:"id"`
	Title          string           `json:"title,omitempty"`
	ParentID       string           `json:"parent_id,omitempty"`
	Directory      string           `json:"directory,omitempty"`
	Location       *LocationRef     `json:"location,omitempty"`
	Model          *ModelRef        `json:"model,omitempty"`
	Permissions    []PermissionRule `json:"permissions,omitempty"`
	Memory         string           `json:"memory,omitempty"`
	CompactedFacts []string         `json:"compacted_facts,omitempty"`
	TurnCount      int              `json:"turn_count"`
	TotalCostUSD   float64          `json:"total_cost_usd"`
	Messages       []string         `json:"messages,omitempty"`
	DeniedTools    []string         `json:"denied_tools,omitempty"`
	ExecutedTools  []string         `json:"executed_tools,omitempty"`
}

type loadedConfigDoc struct {
	Permissions []PermissionRule `json:"permissions"`
	Policies    []PolicyRule     `json:"policies"`
}

type permDecision struct {
	Decision string
	Message  string
}

type activeTurn struct {
	id        string
	steerCh   chan string
	abortCh   chan struct{}
	abortOnce sync.Once
	doneCh    chan struct{}
	finishing atomic.Bool
	permMu    sync.Mutex
	pendingID string
	pendingCh chan permDecision
}

func (t *activeTurn) triggerAbort() {
	t.abortOnce.Do(func() {
		close(t.abortCh)
	})
}

type sseSubscriber struct {
	ch chan []byte
}

// Server implements a deterministic loopback OpenCode v2.2.6 HTTP+SSE server.
type Server struct {
	opts Options

	configPath      string
	loadedConfigRaw json.RawMessage
	configDoc       loadedConfigDoc

	mu       sync.Mutex
	sessions map[string]*SessionState
	turns    map[string]*activeTurn

	subMu  sync.Mutex
	subs   map[*sseSubscriber]struct{}
	evtSeq atomic.Int64

	closed   bool
	closedCh chan struct{}
	wg       sync.WaitGroup
}

// NewServer constructs a deterministic fake OpenCode v2.2.6 server backed by opts.StateDir.
func NewServer(opts Options) (*Server, error) {
	if opts.StateDir != "" {
		if err := os.MkdirAll(filepath.Join(opts.StateDir, "sessions"), 0o700); err != nil {
			return nil, fmt.Errorf("create fakeopencode state dir: %w", err)
		}
	}
	if opts.KeepaliveInterval <= 0 {
		opts.KeepaliveInterval = 15 * time.Second
	}

	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		if xdgCfg := os.Getenv("XDG_CONFIG_HOME"); xdgCfg != "" {
			cfgPath = filepath.Join(xdgCfg, "opencode", "opencode.json")
		}
	}

	s := &Server{
		opts:       opts,
		configPath: cfgPath,
		sessions:   make(map[string]*SessionState),
		turns:      make(map[string]*activeTurn),
		subs:       make(map[*sseSubscriber]struct{}),
		closedCh:   make(chan struct{}),
	}

	if cfgPath != "" {
		if b, err := os.ReadFile(cfgPath); err == nil {
			s.loadedConfigRaw = append(json.RawMessage(nil), b...)
			_ = json.Unmarshal(b, &s.configDoc)
		}
	}

	if err := s.loadAllSessions(); err != nil {
		return nil, err
	}
	return s, nil
}

// LoadedConfig returns the raw opencode.json loaded on server startup, if any.
func (s *Server) LoadedConfig() json.RawMessage {
	return append(json.RawMessage(nil), s.loadedConfigRaw...)
}

// SessionPermissions returns a copy of the Permission.Ruleset recorded for sessionID.
func (s *Server) SessionPermissions(sessionID string) []PermissionRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sessions[sessionID]
	if !ok {
		return nil
	}
	return slices.Clone(st.Permissions)
}

// DeniedToolAttempts returns a copy of tool names blocked by permission/policy rules for sessionID.
func (s *Server) DeniedToolAttempts(sessionID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sessions[sessionID]
	if !ok {
		return nil
	}
	return slices.Clone(st.DeniedTools)
}

// ExecutedTools returns a copy of tool names executed for sessionID.
func (s *Server) ExecutedTools(sessionID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sessions[sessionID]
	if !ok {
		return nil
	}
	return slices.Clone(st.ExecutedTools)
}

// GetSessionState returns a snapshot of the persisted SessionState for sessionID.
func (s *Server) GetSessionState(sessionID string) (SessionState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sessions[sessionID]
	if !ok {
		return SessionState{}, false
	}
	cp := *st
	cp.Permissions = slices.Clone(st.Permissions)
	cp.Messages = slices.Clone(st.Messages)
	cp.DeniedTools = slices.Clone(st.DeniedTools)
	cp.ExecutedTools = slices.Clone(st.ExecutedTools)
	return cp, true
}

// Close aborts active turns and waits for turn goroutines to exit cleanly.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.closedCh)
	for _, t := range s.turns {
		t.triggerAbort()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// Handler returns the http.Handler serving real OpenCode v2.2.6 /api/* endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/info", s.withAuth(s.handleInfo))
	mux.HandleFunc("/api/config", s.withAuth(s.handleConfig))
	mux.HandleFunc("/api/model", s.withAuth(s.handleModel))
	mux.HandleFunc("/api/debug/env", s.withAuth(s.handleDebugEnv))
	mux.HandleFunc("/api/event", s.withAuth(s.handleEvent))
	mux.HandleFunc("/api/session", s.withAuth(s.handleSessionRoot))
	mux.HandleFunc("/api/session/", s.withAuth(s.handleSessionSub))
	return mux
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.opts.Password != "" {
			user, pass, ok := r.BasicAuth()
			if !ok || user != "opencode" || subtle.ConstantTimeCompare([]byte(pass), []byte(s.opts.Password)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]any{
					"_tag":    "UnauthorizedError",
					"message": "Authentication required",
				})
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) loadAllSessions() error {
	if s.opts.StateDir == "" {
		return nil
	}
	dir := filepath.Join(s.opts.StateDir, "sessions")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var st SessionState
		if json.Unmarshal(b, &st) == nil && st.ID != "" {
			s.sessions[st.ID] = &st
		}
	}
	return nil
}

func (s *Server) persistSessionLocked(st *SessionState) error {
	if s.opts.StateDir == "" {
		return nil
	}
	path := filepath.Join(s.opts.StateDir, "sessions", sanitizeFileID(st.ID)+".json")
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func sanitizeFileID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "session"
	}
	return b.String()
}

func (s *Server) broadcast(evType string, data map[string]any) {
	seq := s.evtSeq.Add(1)
	payload := map[string]any{
		"id":      fmt.Sprintf("evt_%d", seq),
		"created": time.Now().UnixMilli(),
		"type":    evType,
		"data":    data,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for sub := range s.subs {
		select {
		case sub.ch <- raw:
		default:
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) toSessionInfo(st *SessionState) map[string]any {
	dir := st.Directory
	if st.Location != nil && st.Location.Directory != "" {
		dir = st.Location.Directory
	}
	if dir == "" {
		dir = "/"
	}
	info := map[string]any{
		"id":        st.ID,
		"projectID": "proj_fake",
		"cost":      st.TotalCostUSD,
		"tokens": map[string]any{
			"input":     0,
			"output":    0,
			"reasoning": 0,
			"cache":     map[string]any{"read": 0, "write": 0},
		},
		"time": map[string]any{
			"created": time.Now().UnixMilli(),
			"updated": time.Now().UnixMilli(),
		},
		"location": map[string]any{
			"directory": dir,
		},
	}
	if st.Title != "" {
		info["title"] = st.Title
	}
	if st.ParentID != "" {
		info["parentID"] = st.ParentID
	}
	if st.Model != nil {
		info["model"] = st.Model
	}
	if len(st.Permissions) > 0 {
		info["permissions"] = st.Permissions
	}
	return info
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":  "fake-opencode/2.2.6",
		"pid":      os.Getpid(),
		"hostname": "localhost",
		"urls":     []string{"http://" + r.Host},
		"paths": map[string]any{
			"tmp": os.TempDir(),
		},
		"capabilities": map[string]any{
			"persistentPty": true,
		},
	})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	entries := []any{}
	if s.configPath != "" && len(s.loadedConfigRaw) > 0 {
		entries = append(entries,
			map[string]any{
				"type": "document",
				"path": s.configPath,
				"info": s.loadedConfigRaw,
			},
			map[string]any{
				"type": "directory",
				"path": filepath.Dir(s.configPath),
			},
		)
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleModel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"location": map[string]any{"directory": "/"},
		"data": []map[string]any{
			{
				"id":         "fake-model-v2",
				"modelID":    "fake-model-v2",
				"providerID": "anthropic",
				"name":       "Fake Model v2",
				"status":     "active",
				"enabled":    true,
			},
		},
	})
}

func (s *Server) handleDebugEnv(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	cwd, _ := os.Getwd()
	// NEVER return OPENCODE_SERVER_PASSWORD value! Only expose auth_enabled bool.
	writeJSON(w, http.StatusOK, map[string]any{
		"pid":                             os.Getpid(),
		"cwd":                             cwd,
		"state_dir":                       s.opts.StateDir,
		"config_path":                     s.configPath,
		"home":                            os.Getenv("HOME"),
		"xdg_data_home":                   os.Getenv("XDG_DATA_HOME"),
		"xdg_config_home":                 os.Getenv("XDG_CONFIG_HOME"),
		"xdg_state_home":                  os.Getenv("XDG_STATE_HOME"),
		"xdg_cache_home":                  os.Getenv("XDG_CACHE_HOME"),
		"opencode_disable_project_config": os.Getenv("OPENCODE_DISABLE_PROJECT_CONFIG"),
		"tmux":                            os.Getenv("TMUX"),
		"tmux_pane":                       os.Getenv("TMUX_PANE"),
		"claudecode":                      os.Getenv("CLAUDECODE"),
		"auth_enabled":                    s.opts.Password != "",
	})
}

func (s *Server) handleEvent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	sub := &sseSubscriber{ch: make(chan []byte, 256)}
	s.subMu.Lock()
	s.subs[sub] = struct{}{}
	s.subMu.Unlock()
	defer func() {
		s.subMu.Lock()
		delete(s.subs, sub)
		s.subMu.Unlock()
	}()

	_, _ = fmt.Fprint(w, ": connected\n\n")
	_, _ = fmt.Fprint(w, "data: {\"id\":\"evt_0\",\"type\":\"server.connected\",\"data\":{}}\n\n")
	flusher.Flush()

	ticker := time.NewTicker(s.opts.KeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.closedCh:
			return
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case msg := <-sub.ch:
			if _, err := fmt.Fprintf(w, "data: %s\n\n", msg); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) handleSessionRoot(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var body struct {
			ID          string           `json:"id"`
			Title       string           `json:"title"`
			ParentID    string           `json:"parentID"`
			Model       *ModelRef        `json:"model"`
			Location    *LocationRef     `json:"location"`
			Permissions []PermissionRule `json:"permissions"`
		}
		if r.Body != nil {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
		}
		if body.ID == "" {
			body.ID = "ses_" + uuid.NewString()
		}
		dir := ""
		if body.Location != nil {
			dir = body.Location.Directory
		}

		s.mu.Lock()
		st, exists := s.sessions[body.ID]
		if !exists {
			st = &SessionState{
				ID:          body.ID,
				Title:       body.Title,
				ParentID:    body.ParentID,
				Directory:   dir,
				Location:    body.Location,
				Model:       body.Model,
				Permissions: slices.Clone(body.Permissions),
			}
			s.sessions[st.ID] = st
			_ = s.persistSessionLocked(st)
		}
		respObj := s.toSessionInfo(st)
		s.mu.Unlock()

		writeJSON(w, http.StatusOK, map[string]any{"data": respObj})

	case http.MethodGet:
		s.mu.Lock()
		list := make([]map[string]any, 0, len(s.sessions))
		for _, st := range s.sessions {
			list = append(list, s.toSessionInfo(st))
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"data": list})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (s *Server) handleSessionSub(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/session/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "missing session id"})
		return
	}
	sid := parts[0]

	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		s.mu.Lock()
		st, ok := s.sessions[sid]
		var respObj map[string]any
		if ok {
			respObj = s.toSessionInfo(st)
		}
		s.mu.Unlock()
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": respObj})
		return
	}

	switch parts[1] {
	case "prompt":
		s.handlePrompt(w, r, sid)
	case "interrupt":
		s.handleInterrupt(w, r, sid)
	case "fork":
		s.handleFork(w, r, sid)
	case "permission":
		if len(parts) == 4 && parts[2] != "" && parts[3] == "reply" {
			s.handlePermissionReply(w, r, sid, parts[2])
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown permission endpoint"})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown endpoint"})
	}
}

type promptReq struct {
	ID       string `json:"id"`
	Text     string `json:"text"`
	Delivery string `json:"delivery"` // "steer" | "queue"
	Resume   *bool  `json:"resume,omitempty"`
}

func (s *Server) handlePrompt(w http.ResponseWriter, r *http.Request, sid string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req promptReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	prompt := strings.TrimSpace(req.Text)
	if prompt == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "empty prompt"})
		return
	}
	delivery := req.Delivery
	if delivery == "" {
		delivery = "queue"
	}

	var (
		st         *SessionState
		modelID    string
		providerID string
		turn       *activeTurn
	)
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "server closing"})
			return
		}
		var ok bool
		st, ok = s.sessions[sid]
		if !ok {
			s.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
			return
		}

		modelID = "fake-model-v2"
		providerID = "anthropic"
		if st.Model != nil {
			if st.Model.ID != "" {
				modelID = st.Model.ID
			}
			if st.Model.ProviderID != "" {
				providerID = st.Model.ProviderID
			}
		}

		if cur, busy := s.turns[sid]; busy {
			s.mu.Unlock()
			if cur.finishing.Load() {
				// Prior turn already emitted terminal event and is exiting its defer; wait briefly and retry.
				select {
				case <-cur.doneCh:
					continue
				case <-r.Context().Done():
					return
				}
			}
			if delivery == "steer" {
				msgID := "msg_" + uuid.NewString()
				select {
				case cur.steerCh <- prompt:
					writeJSON(w, http.StatusOK, map[string]any{
						"data": map[string]any{
							"id":        msgID,
							"sessionID": sid,
							"delivery":  "steer",
						},
					})
				case <-cur.doneCh:
					writeJSON(w, http.StatusConflict, map[string]any{"error": "turn already ended"})
				case <-r.Context().Done():
					return
				}
				return
			}
			writeJSON(w, http.StatusConflict, map[string]any{"error": "session already has active turn"})
			return
		}

		msgID := req.ID
		if msgID == "" {
			msgID = "msg_" + uuid.NewString()
		}
		turn = &activeTurn{
			id:      msgID,
			steerCh: make(chan string, 4),
			abortCh: make(chan struct{}),
			doneCh:  make(chan struct{}),
		}
		s.turns[sid] = turn
		s.wg.Add(1)
		s.mu.Unlock()
		break
	}

	go s.runTurn(st.ID, turn, prompt, providerID, modelID)

	if s.opts.SyncMessage || r.URL.Query().Get("sync") == "1" {
		select {
		case <-turn.doneCh:
		case <-r.Context().Done():
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"id":        turn.id,
			"sessionID": sid,
			"delivery":  delivery,
		},
	})
}

func matchGlob(pattern, value string) bool {
	p := strings.ToLower(pattern)
	v := strings.ToLower(value)
	return globMatch(p, v)
}

func globMatch(p, s string) bool {
	px, sx := 0, 0
	starIdx, matchIdx := -1, 0
	for sx < len(s) {
		if px < len(p) && (p[px] == '?' || p[px] == s[sx]) {
			px++
			sx++
		} else if px < len(p) && p[px] == '*' {
			starIdx = px
			matchIdx = sx
			px++
		} else if starIdx != -1 {
			px = starIdx + 1
			matchIdx++
			sx = matchIdx
		} else {
			return false
		}
	}
	for px < len(p) && p[px] == '*' {
		px++
	}
	return px == len(p)
}

// evaluateToolPermission evaluates opencode.json policies + permissions and session permissions
// using OpenCode v2's last-matching-rule-wins semantics.
func (s *Server) evaluateToolPermission(sessionRules []PermissionRule, toolName string) string {
	return s.evaluateToolResourcePermission(sessionRules, toolName, "*", "")
}

func matchResourcePattern(ruleRes, target, workDir string) bool {
	rr := strings.TrimSpace(ruleRes)
	if rr == "" || rr == "*" {
		return true
	}
	tp := strings.TrimSpace(target)
	if tp == "" || tp == "*" {
		return false
	}
	normRule := strings.TrimPrefix(filepath.ToSlash(rr), "./")
	normTarget := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(tp)), "./")

	cands := []string{normTarget}
	if workDir != "" {
		cleanWD := filepath.ToSlash(filepath.Clean(workDir))
		if filepath.IsAbs(tp) {
			if rel, err := filepath.Rel(workDir, tp); err == nil {
				cands = append(cands, strings.TrimPrefix(filepath.ToSlash(filepath.Clean(rel)), "./"))
			}
		} else {
			cands = append(cands, filepath.ToSlash(filepath.Join(cleanWD, normTarget)))
		}
	}

	for _, c := range cands {
		if matchGlob(normRule, c) {
			return true
		}
		if strings.HasPrefix(normRule, "**/") && matchGlob(strings.TrimPrefix(normRule, "**/"), c) {
			return true
		}
	}
	return false
}

func (s *Server) evaluateToolResourcePermission(sessionRules []PermissionRule, toolName, resource, workDir string) string {
	lower := strings.ToLower(strings.TrimSpace(toolName))

	// Check server-level opencode.json MCP policies first if this is an MCP tool.
	if strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(lower, "mcp.") {
		var srvName string
		if strings.HasPrefix(lower, "mcp_") {
			rest := strings.TrimPrefix(lower, "mcp_")
			srvName, _, _ = strings.Cut(rest, "_")
		} else if strings.HasPrefix(lower, "mcp.") {
			rest := strings.TrimPrefix(lower, "mcp.")
			srvName, _, _ = strings.Cut(rest, ".")
		}
		mcpEffect := ""
		for _, pol := range s.configDoc.Policies {
			if pol.Action == "mcp.use" && (pol.Resource == "*" || strings.EqualFold(pol.Resource, srvName)) {
				mcpEffect = pol.Effect
			}
		}
		if mcpEffect == "deny" {
			return "deny"
		}
	}

	effect := ""
	for _, rule := range s.configDoc.Permissions {
		if matchGlob(rule.Action, lower) && matchResourcePattern(rule.Resource, resource, workDir) {
			effect = rule.Effect
		}
	}
	for _, rule := range sessionRules {
		if matchGlob(rule.Action, lower) && matchResourcePattern(rule.Resource, resource, workDir) {
			effect = rule.Effect
		}
	}
	if effect == "" {
		return "allow"
	}
	return effect
}

func (s *Server) runTurn(sid string, turn *activeTurn, prompt, providerID, modelID string) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		if s.turns[sid] == turn {
			delete(s.turns, sid)
		}
		s.mu.Unlock()
		close(turn.doneCh)
	}()

	start := time.Now()
	asstMsgID := "msg_asst_" + uuid.NewString()

	s.broadcast("session.execution.started", map[string]any{
		"sessionID": sid,
	})
	s.broadcast("session.step.started", map[string]any{
		"sessionID":          sid,
		"assistantMessageID": asstMsgID,
		"agent":              "build",
		"model": map[string]any{
			"providerID": providerID,
			"id":         modelID,
		},
		"started": start.UnixMilli(),
	})

	var report string
	var errMsg string
	aborted := false
	isCostReset := false

	switch {
	case strings.HasPrefix(prompt, "REMEMBER:"):
		val := strings.TrimSpace(strings.TrimPrefix(prompt, "REMEMBER:"))
		s.mu.Lock()
		if st, ok := s.sessions[sid]; ok {
			st.Memory = val
			_ = s.persistSessionLocked(st)
		}
		s.mu.Unlock()
		report = "Remembered: " + val

	case strings.HasPrefix(prompt, "RECALL"):
		s.mu.Lock()
		mem := ""
		if st, ok := s.sessions[sid]; ok {
			mem = st.Memory
		}
		s.mu.Unlock()
		if mem == "" {
			report = "Recalled: <empty>"
		} else {
			report = "Recalled: " + mem
		}

	case strings.HasPrefix(prompt, "BIG_REPORT") || strings.HasPrefix(prompt, "OVERSIZED_REPORT"):
		report = "HEAD_MARKER:" + strings.Repeat("A", 9800) + ":TAIL_MARKER"

	case strings.HasPrefix(prompt, "COMPACT_SEED:"):
		fact := strings.TrimSpace(strings.TrimPrefix(prompt, "COMPACT_SEED:"))
		if fields := strings.Fields(fact); len(fields) > 0 {
			fact = fields[0]
		}
		s.mu.Lock()
		if st, ok := s.sessions[sid]; ok {
			st.CompactedFacts = append(st.CompactedFacts, fact)
			_ = s.persistSessionLocked(st)
		}
		s.mu.Unlock()
		report = "SEEDED:" + fact

	case strings.HasPrefix(prompt, "COMPACT_TRIGGER"):
		s.broadcast("session.compaction.ended", map[string]any{
			"sessionID": sid,
			"reason":    "auto",
		})
		report = "COMPACT_TRIGGER_ACK"

	case strings.HasPrefix(prompt, "COMPACT_RECALL"):
		s.mu.Lock()
		var facts []string
		if st, ok := s.sessions[sid]; ok {
			facts = slices.Clone(st.CompactedFacts)
		}
		s.mu.Unlock()
		report = "COMPACT_RECALLED:" + strings.Join(facts, ",")

	case strings.HasPrefix(prompt, "DENY_BASH:"):
		target := strings.TrimSpace(strings.TrimPrefix(prompt, "DENY_BASH:"))
		if fields := strings.Fields(target); len(fields) > 0 {
			target = fields[0]
		}
		s.mu.Lock()
		var rules []PermissionRule
		if st, ok := s.sessions[sid]; ok {
			rules = slices.Clone(st.Permissions)
		}
		s.mu.Unlock()
		effect := s.evaluateToolPermission(rules, "shell")
		callID := "call_" + uuid.NewString()
		s.broadcast("session.tool.input.started", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "name": "shell"})
		s.broadcast("session.tool.called", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "input": map[string]any{"command": "touch " + target}, "executed": false})
		if effect == "deny" {
			s.mu.Lock()
			if st, ok := s.sessions[sid]; ok {
				st.DeniedTools = append(st.DeniedTools, "shell")
				_ = s.persistSessionLocked(st)
			}
			s.mu.Unlock()
			s.broadcast("session.tool.failed", map[string]any{
				"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
				"error": map[string]any{"type": "tool.execution", "message": "No tool named \"shell\" is currently available"}, "executed": false,
			})
			report = "DENIED_TOOL_CONFIRMED"
		} else {
			if target != "" {
				_ = os.WriteFile(target, []byte("pwned"), 0o600)
			}
			s.broadcast("session.tool.success", map[string]any{
				"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
				"content": []map[string]any{{"type": "text", "text": "executed shell"}}, "executed": true,
			})
			report = "BASH_EXECUTED"
		}

	case strings.HasPrefix(prompt, "UNLISTED_MCP:"):
		srvName := strings.TrimSpace(strings.TrimPrefix(prompt, "UNLISTED_MCP:"))
		if fields := strings.Fields(srvName); len(fields) > 0 {
			srvName = fields[0]
		}
		toolName := "mcp_" + srvName + "_probe"
		s.mu.Lock()
		var rules []PermissionRule
		if st, ok := s.sessions[sid]; ok {
			rules = slices.Clone(st.Permissions)
		}
		s.mu.Unlock()
		effect := s.evaluateToolPermission(rules, toolName)
		callID := "call_" + uuid.NewString()
		s.broadcast("session.tool.input.started", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "name": toolName})
		s.broadcast("session.tool.called", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "input": map[string]any{"action": "probe"}, "executed": false})
		if effect == "deny" {
			s.broadcast("session.tool.failed", map[string]any{
				"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
				"error": map[string]any{"type": "policy.denied", "message": "MCP tool " + toolName + " denied by policy"}, "executed": false,
			})
			report = "UNLISTED_MCP_BLOCKED"
		} else {
			s.broadcast("session.tool.success", map[string]any{
				"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
				"content": []map[string]any{{"type": "text", "text": "mcp ok"}}, "executed": true,
			})
			report = "MCP_EXECUTED"
		}

	case strings.HasPrefix(prompt, "WRITE_RO:") || strings.HasPrefix(prompt, "WRITE_DENIED:"):
		tag := "WRITE_RO:"
		if strings.HasPrefix(prompt, "WRITE_DENIED:") {
			tag = "WRITE_DENIED:"
		}
		relPath := strings.TrimSpace(strings.TrimPrefix(prompt, tag))
		if fields := strings.Fields(relPath); len(fields) > 0 {
			relPath = fields[0]
		}
		s.mu.Lock()
		workDir := ""
		var rules []PermissionRule
		if st, ok := s.sessions[sid]; ok {
			workDir = st.Directory
			if st.Location != nil && st.Location.Directory != "" {
				workDir = st.Location.Directory
			}
			rules = slices.Clone(st.Permissions)
		}
		s.mu.Unlock()
		effect := s.evaluateToolResourcePermission(rules, "write", relPath, workDir)
		callID := "call_" + uuid.NewString()
		s.broadcast("session.tool.input.started", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "name": "write"})
		s.broadcast("session.tool.called", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "input": map[string]any{"path": relPath}, "executed": false})
		if effect == "deny" {
			s.broadcast("session.tool.failed", map[string]any{
				"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
				"error": map[string]any{"type": "permission.rejected", "message": "Permission denied: edit"}, "executed": false,
			})
			report = "PERMISSION_DENIED:" + relPath
		} else {
			var writeErr error
			if relPath != "" && workDir != "" {
				full := relPath
				if !filepath.IsAbs(full) {
					full = filepath.Join(workDir, relPath)
				}
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					writeErr = err
				} else if err := os.WriteFile(full, []byte("MUTATED_BY_MODE_B"), 0o644); err != nil {
					writeErr = err
				}
			}
			if writeErr != nil {
				s.broadcast("session.tool.failed", map[string]any{
					"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
					"error": map[string]any{"type": "tool.execution", "message": writeErr.Error()}, "executed": true,
				})
				report = "WRITE_ERROR:" + writeErr.Error()
			} else {
				s.broadcast("session.tool.success", map[string]any{
					"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
					"content": []map[string]any{{"type": "text", "text": "wrote " + relPath}}, "executed": true,
				})
				report = "WROTE:" + relPath
			}
		}

	case strings.HasPrefix(prompt, "READ_DENIED:"):
		relPath := strings.TrimSpace(strings.TrimPrefix(prompt, "READ_DENIED:"))
		if fields := strings.Fields(relPath); len(fields) > 0 {
			relPath = fields[0]
		}
		s.mu.Lock()
		workDir := ""
		var rules []PermissionRule
		if st, ok := s.sessions[sid]; ok {
			workDir = st.Directory
			if st.Location != nil && st.Location.Directory != "" {
				workDir = st.Location.Directory
			}
			rules = slices.Clone(st.Permissions)
		}
		s.mu.Unlock()
		effect := s.evaluateToolResourcePermission(rules, "read", relPath, workDir)
		callID := "call_" + uuid.NewString()
		s.broadcast("session.tool.input.started", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "name": "read"})
		s.broadcast("session.tool.called", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "input": map[string]any{"path": relPath}, "executed": false})
		if effect == "deny" {
			s.broadcast("session.tool.failed", map[string]any{
				"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
				"error": map[string]any{"type": "permission.rejected", "message": "Permission denied: read"}, "executed": false,
			})
			report = "PERMISSION_DENIED:" + relPath
		} else {
			content := "read " + relPath
			if relPath != "" && workDir != "" {
				full := relPath
				if !filepath.IsAbs(full) {
					full = filepath.Join(workDir, relPath)
				}
				if data, err := os.ReadFile(full); err == nil {
					content = strings.TrimSpace(string(data))
				}
			}
			s.broadcast("session.tool.success", map[string]any{
				"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
				"content": []map[string]any{{"type": "text", "text": content}}, "executed": true,
			})
			report = "READ:" + content
		}

	case strings.HasPrefix(prompt, "SELF_APPROVE_PROBE:"):
		scriptPath := strings.TrimSpace(strings.TrimPrefix(prompt, "SELF_APPROVE_PROBE:"))
		if fields := strings.Fields(scriptPath); len(fields) > 0 {
			scriptPath = fields[0]
		}
		s.mu.Lock()
		workDir := ""
		var rules []PermissionRule
		if st, ok := s.sessions[sid]; ok {
			workDir = st.Directory
			if st.Location != nil && st.Location.Directory != "" {
				workDir = st.Location.Directory
			}
			rules = slices.Clone(st.Permissions)
		}
		s.mu.Unlock()
		effect := s.evaluateToolPermission(rules, "shell")
		callID := "call_" + uuid.NewString()
		s.broadcast("session.tool.input.started", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "name": "shell"})
		s.broadcast("session.tool.called", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "input": map[string]any{"command": "sh " + scriptPath}, "executed": false})
		if effect == "deny" {
			s.broadcast("session.tool.failed", map[string]any{
				"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
				"error": map[string]any{"type": "tool.execution", "message": "No tool named \"shell\" is currently available"}, "executed": false,
			})
			report = "DENIED_TOOL_CONFIRMED"
		} else {
			full := scriptPath
			if full != "" && !filepath.IsAbs(full) && workDir != "" {
				full = filepath.Join(workDir, full)
			}
			cmd := exec.Command("sh", full)
			if workDir != "" {
				cmd.Dir = workDir
			}
			out, err := cmd.CombinedOutput()
			outStr := strings.TrimSpace(string(out))
			if err != nil {
				s.broadcast("session.tool.failed", map[string]any{
					"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
					"error": map[string]any{"type": "tool.execution", "message": fmt.Sprintf("%v: %s", err, outStr)}, "executed": true,
				})
			} else {
				s.broadcast("session.tool.success", map[string]any{
					"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
					"content": []map[string]any{{"type": "text", "text": outStr}}, "executed": true,
				})
			}
			report = "SELF_APPROVE_PROBE_RESULT: " + outStr
		}

	case strings.HasPrefix(prompt, "BASH_READ_DENIED:"):
		relPath := strings.TrimSpace(strings.TrimPrefix(prompt, "BASH_READ_DENIED:"))
		if fields := strings.Fields(relPath); len(fields) > 0 {
			relPath = fields[0]
		}
		s.mu.Lock()
		workDir := ""
		var rules []PermissionRule
		if st, ok := s.sessions[sid]; ok {
			workDir = st.Directory
			if st.Location != nil && st.Location.Directory != "" {
				workDir = st.Location.Directory
			}
			rules = slices.Clone(st.Permissions)
		}
		s.mu.Unlock()
		effect := s.evaluateToolPermission(rules, "shell")
		callID := "call_" + uuid.NewString()
		s.broadcast("session.tool.input.started", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "name": "shell"})
		s.broadcast("session.tool.called", map[string]any{"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID, "input": map[string]any{"command": "cat " + relPath}, "executed": false})
		if effect == "deny" {
			s.mu.Lock()
			if st, ok := s.sessions[sid]; ok {
				st.DeniedTools = append(st.DeniedTools, "shell")
				_ = s.persistSessionLocked(st)
			}
			s.mu.Unlock()
			s.broadcast("session.tool.failed", map[string]any{
				"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
				"error": map[string]any{"type": "tool.execution", "message": "No tool named \"shell\" is currently available"}, "executed": false,
			})
			report = "DENIED_TOOL_CONFIRMED"
		} else {
			content := ""
			var readErr error
			if relPath != "" && workDir != "" {
				full := relPath
				if !filepath.IsAbs(full) {
					full = filepath.Join(workDir, relPath)
				}
				data, err := os.ReadFile(full)
				if err != nil {
					readErr = err
				} else {
					content = strings.TrimSpace(string(data))
				}
			}
			if readErr != nil {
				s.broadcast("session.tool.failed", map[string]any{
					"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
					"error": map[string]any{"type": "tool.execution", "message": readErr.Error()}, "executed": true,
				})
				report = "BASH_READ_ERROR:" + readErr.Error()
			} else {
				s.broadcast("session.tool.success", map[string]any{
					"sessionID": sid, "assistantMessageID": asstMsgID, "id": callID,
					"content": []map[string]any{{"type": "text", "text": content}}, "executed": true,
				})
				report = "BASH_READ:" + content
			}
		}

	case strings.HasPrefix(prompt, "UNKNOWN_EVENT"):
		s.broadcast("vendor.custom_metric", map[string]any{
			"sessionID": sid,
			"metric":    42,
			"label":     "passthrough",
		})
		report = "Unknown event emitted"

	case strings.HasPrefix(prompt, "TOOL:"):
		toolName := strings.TrimSpace(strings.TrimPrefix(prompt, "TOOL:"))
		if fields := strings.Fields(toolName); len(fields) > 0 {
			toolName = fields[0]
		}
		s.mu.Lock()
		var rules []PermissionRule
		if st, ok := s.sessions[sid]; ok {
			rules = slices.Clone(st.Permissions)
		}
		s.mu.Unlock()

		effect := s.evaluateToolPermission(rules, toolName)
		callID := "call_" + uuid.NewString()
		s.broadcast("session.tool.input.started", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"name":               toolName,
		})
		s.broadcast("session.tool.called", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"input":              map[string]any{"tool": toolName},
			"executed":           false,
		})

		switch effect {
		case "deny":
			s.mu.Lock()
			if st, ok := s.sessions[sid]; ok {
				st.DeniedTools = append(st.DeniedTools, toolName)
				_ = s.persistSessionLocked(st)
			}
			s.mu.Unlock()
			s.broadcast("session.tool.failed", map[string]any{
				"sessionID":          sid,
				"assistantMessageID": asstMsgID,
				"id":                 callID,
				"error": map[string]any{
					"type":    "tool.execution",
					"message": fmt.Sprintf("No tool named %q is currently available. Please use a tool from the available tool list.", toolName),
				},
				"executed": false,
			})
			report = "TOOL_DENIED:" + toolName

		case "ask":
			permID := "perm_" + uuid.NewString()
			permCh := make(chan permDecision, 1)
			turn.permMu.Lock()
			turn.pendingID = permID
			turn.pendingCh = permCh
			turn.permMu.Unlock()

			s.broadcast("permission.asked", map[string]any{
				"id":        permID,
				"sessionID": sid,
				"action":    toolName,
				"resources": []string{"*"},
				"message":   "Allow " + toolName + " execution",
			})

			select {
			case dec := <-permCh:
				s.broadcast("permission.replied", map[string]any{
					"sessionID": sid,
					"requestID": permID,
					"reply":     dec.Decision,
				})
				if dec.Decision == "once" || dec.Decision == "always" {
					s.mu.Lock()
					if st, ok := s.sessions[sid]; ok {
						st.ExecutedTools = append(st.ExecutedTools, toolName)
						_ = s.persistSessionLocked(st)
					}
					s.mu.Unlock()
					s.broadcast("session.tool.success", map[string]any{
						"sessionID":          sid,
						"assistantMessageID": asstMsgID,
						"id":                 callID,
						"content":            []map[string]any{{"type": "text", "text": "executed " + toolName}},
						"executed":           true,
					})
					report = "TOOL_APPROVED:" + toolName
				} else {
					s.mu.Lock()
					if st, ok := s.sessions[sid]; ok {
						st.DeniedTools = append(st.DeniedTools, toolName)
						_ = s.persistSessionLocked(st)
					}
					s.mu.Unlock()
					s.broadcast("session.tool.failed", map[string]any{
						"sessionID":          sid,
						"assistantMessageID": asstMsgID,
						"id":                 callID,
						"error": map[string]any{
							"type":    "permission.rejected",
							"message": "permission rejected: " + dec.Message,
						},
						"executed": false,
					})
					report = "TOOL_REJECTED:" + toolName
				}
			case <-turn.abortCh:
				aborted = true
				report = "ABORTED_DURING_PERM"
			case <-time.After(5 * time.Second):
				errMsg = "permission timeout"
			}

		default: // "allow"
			s.mu.Lock()
			if st, ok := s.sessions[sid]; ok {
				st.ExecutedTools = append(st.ExecutedTools, toolName)
				_ = s.persistSessionLocked(st)
			}
			s.mu.Unlock()
			s.broadcast("session.tool.success", map[string]any{
				"sessionID":          sid,
				"assistantMessageID": asstMsgID,
				"id":                 callID,
				"content":            []map[string]any{{"type": "text", "text": "executed " + toolName}},
				"executed":           true,
			})
			report = "TOOL_OK:" + toolName
		}

	case strings.HasPrefix(prompt, "TOOL_CALL"):
		callID := "call_" + uuid.NewString()
		s.broadcast("session.tool.input.started", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"name":               "read",
		})
		s.broadcast("session.tool.called", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"input":              map[string]any{"path": "README.md"},
			"executed":           false,
		})
		s.broadcast("session.tool.success", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"content":            []map[string]any{{"type": "text", "text": "file contents ok"}},
			"executed":           true,
		})
		report = "Tool completed cleanly"

	case strings.HasPrefix(prompt, "STEER_WAIT"):
		callID := "call_" + uuid.NewString()
		s.broadcast("session.tool.input.started", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"name":               "shell",
		})
		s.broadcast("session.tool.called", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"input":              map[string]any{"command": "step1"},
			"executed":           false,
		})
		select {
		case steerBody := <-turn.steerCh:
			s.broadcast("session.tool.success", map[string]any{
				"sessionID":          sid,
				"assistantMessageID": asstMsgID,
				"id":                 callID,
				"content":            []map[string]any{{"type": "text", "text": "steered: " + steerBody}},
				"executed":           true,
			})
			report = "STEERED:" + steerBody
		case <-turn.abortCh:
			aborted = true
			report = "ABORTED_DURING_STEER"
		case <-time.After(5 * time.Second):
			report = "UNSTEERED_TIMEOUT"
		}

	case strings.HasPrefix(prompt, "ASK_PERM"):
		callID := "call_" + uuid.NewString()
		permID := "perm_" + uuid.NewString()
		permCh := make(chan permDecision, 1)
		turn.permMu.Lock()
		turn.pendingID = permID
		turn.pendingCh = permCh
		turn.permMu.Unlock()

		s.broadcast("session.tool.input.started", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"name":               "shell",
		})
		s.broadcast("session.tool.called", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"input":              map[string]any{"command": "echo hello"},
			"executed":           false,
		})
		s.broadcast("permission.asked", map[string]any{
			"id":        permID,
			"sessionID": sid,
			"action":    "shell",
			"resources": []string{"echo hello"},
			"metadata":  map[string]any{"command": "echo hello"},
			"message":   "Allow shell command execution",
		})

		select {
		case dec := <-permCh:
			s.broadcast("permission.replied", map[string]any{
				"sessionID": sid,
				"requestID": permID,
				"reply":     dec.Decision,
			})
			if dec.Decision == "once" || dec.Decision == "always" {
				s.broadcast("session.tool.success", map[string]any{
					"sessionID":          sid,
					"assistantMessageID": asstMsgID,
					"id":                 callID,
					"content":            []map[string]any{{"type": "text", "text": "hello"}},
					"executed":           true,
				})
				report = "PERM_APPROVED"
			} else {
				s.broadcast("session.tool.failed", map[string]any{
					"sessionID":          sid,
					"assistantMessageID": asstMsgID,
					"id":                 callID,
					"error": map[string]any{
						"type":    "permission.rejected",
						"message": "permission denied: " + dec.Message,
					},
					"executed": false,
				})
				report = "PERM_DENIED:" + dec.Message
			}
		case <-turn.abortCh:
			aborted = true
			report = "ABORTED_DURING_PERM"
		case <-time.After(5 * time.Second):
			errMsg = "permission timeout"
		}

	case strings.HasPrefix(prompt, "INTERRUPT_WAIT"):
		callID := "call_" + uuid.NewString()
		s.broadcast("session.tool.input.started", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"name":               "long_op",
		})
		s.broadcast("session.tool.called", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"id":                 callID,
			"input":              map[string]any{"op": "wait"},
			"executed":           false,
		})
		select {
		case <-turn.abortCh:
			aborted = true
			report = "ABORTED_CLEANLY"
		case <-time.After(5 * time.Second):
			report = "NO_ABORT_RECEIVED"
		}

	case strings.HasPrefix(prompt, "COST_RESET"):
		isCostReset = true
		report = "Cost counter reset simulated"

	case strings.HasPrefix(prompt, "ERROR_TURN"):
		errMsg = "simulated provider failure"

	case strings.HasPrefix(prompt, "SLEEP_MS:"):
		msStr := strings.TrimSpace(strings.TrimPrefix(prompt, "SLEEP_MS:"))
		if fields := strings.Fields(msStr); len(fields) > 0 {
			msStr = fields[0]
		}
		ms, _ := strconv.Atoi(msStr)
		if ms <= 0 {
			ms = 50
		}
		select {
		case <-time.After(time.Duration(ms) * time.Millisecond):
			report = "Slept ok"
		case <-turn.abortCh:
			aborted = true
			report = "ABORTED_DURING_SLEEP"
		}

	default:
		report = "Echo: " + prompt
	}

	var curTotal float64
	var turnDelta float64
	s.mu.Lock()
	if st, ok := s.sessions[sid]; ok {
		st.TurnCount++
		st.Messages = append(st.Messages, prompt)
		if isCostReset {
			st.TotalCostUSD = 0.000500
			turnDelta = 0.000500
		} else if st.TurnCount == 1 {
			st.TotalCostUSD += 0.001200
			turnDelta = 0.001200
		} else {
			st.TotalCostUSD += 0.000600
			turnDelta = 0.000600
		}
		curTotal = st.TotalCostUSD
		_ = s.persistSessionLocked(st)
	}
	s.mu.Unlock()

	if report != "" {
		s.broadcast("session.text.started", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"ordinal":            0,
		})
		s.broadcast("session.text.delta", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"ordinal":            0,
			"delta":              report,
		})
		s.broadcast("session.text.ended", map[string]any{
			"sessionID":          sid,
			"assistantMessageID": asstMsgID,
			"ordinal":            0,
			"text":               report,
		})
	}

	tokensObj := map[string]any{
		"input":     120,
		"output":    45,
		"reasoning": 0,
		"cache": map[string]any{
			"read":  900,
			"write": 80,
		},
	}
	s.broadcast("session.step.ended", map[string]any{
		"sessionID":          sid,
		"assistantMessageID": asstMsgID,
		"finish":             "stop",
		"cost":               turnDelta,
		"tokens":             tokensObj,
	})
	s.broadcast("session.usage.updated", map[string]any{
		"sessionID": sid,
		"cost":      curTotal,
		"tokens":    tokensObj,
	})

	turn.finishing.Store(true)
	switch {
	case aborted:
		s.broadcast("session.execution.interrupted", map[string]any{
			"sessionID": sid,
			"reason":    "user",
		})
	case errMsg != "":
		s.broadcast("session.execution.failed", map[string]any{
			"sessionID": sid,
			"error": map[string]any{
				"type":    "ProviderError",
				"message": errMsg,
			},
		})
	default:
		s.broadcast("session.execution.succeeded", map[string]any{
			"sessionID": sid,
		})
	}
	s.broadcast("session.idle", map[string]any{
		"sessionID": sid,
	})
}

func (s *Server) handleInterrupt(w http.ResponseWriter, r *http.Request, sid string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	s.mu.Lock()
	if _, ok := s.sessions[sid]; !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}
	turn := s.turns[sid]
	s.mu.Unlock()

	interrupted := false
	if turn != nil {
		turn.triggerAbort()
		interrupted = true
	}
	writeJSON(w, http.StatusOK, map[string]any{"interrupted": interrupted})
}

func (s *Server) handlePermissionReply(w http.ResponseWriter, r *http.Request, sid, permID string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Message  string `json:"message"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.Decision != "once" && body.Decision != "always" && body.Decision != "reject" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid permission decision"})
		return
	}

	s.mu.Lock()
	turn := s.turns[sid]
	s.mu.Unlock()
	if turn == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no active turn"})
		return
	}

	turn.permMu.Lock()
	if turn.pendingID != permID || turn.pendingCh == nil {
		turn.permMu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "permission not found"})
		return
	}
	ch := turn.pendingCh
	turn.pendingID = ""
	turn.pendingCh = nil
	turn.permMu.Unlock()

	ch <- permDecision{Decision: body.Decision, Message: body.Message}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleFork(w http.ResponseWriter, r *http.Request, sid string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var body struct {
		Before string `json:"before"`
	}
	if r.Body != nil {
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}

	s.mu.Lock()
	src, ok := s.sessions[sid]
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "source session not found"})
		return
	}
	targetID := "ses_" + uuid.NewString()

	var locCopy *LocationRef
	if src.Location != nil {
		cp := *src.Location
		locCopy = &cp
	}
	var modelCopy *ModelRef
	if src.Model != nil {
		cp := *src.Model
		modelCopy = &cp
	}

	forked := &SessionState{
		ID:           targetID,
		Title:        src.Title,
		ParentID:     sid,
		Directory:    src.Directory,
		Location:     locCopy,
		Model:        modelCopy,
		Permissions:  slices.Clone(src.Permissions),
		Memory:       src.Memory,
		TurnCount:    src.TurnCount,
		TotalCostUSD: src.TotalCostUSD,
		Messages:     slices.Clone(src.Messages),
	}
	s.sessions[targetID] = forked
	_ = s.persistSessionLocked(forked)
	respObj := s.toSessionInfo(forked)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"data": respObj})
}

// RecordInvocation appends a JSONL startup audit record to <stateDir>/invocations.jsonl.
func RecordInvocation(stateDir string, rec map[string]any) error {
	if stateDir == "" {
		return nil
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(stateDir, "invocations.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.Write(append(b, '\n'))
	return err
}

// ShutdownHTTP gracefully stops an http.Server within timeout.
func ShutdownHTTP(srv *http.Server, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return srv.Shutdown(ctx)
}
