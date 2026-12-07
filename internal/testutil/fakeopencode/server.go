package fakeopencode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Options configures the deterministic fake opencode HTTP+SSE server.
type Options struct {
	StateDir          string
	KeepaliveInterval time.Duration
	// SyncMessage causes POST /session/{id}/message to wait until the turn finishes
	// before returning 200 OK (matching blocking opencode server behavior) while still
	// streaming SSE events on /event. When false (default), POST returns 202 immediately.
	SyncMessage bool
}

// SessionState is persisted to <StateDir>/sessions/<id>.json across restarts.
type SessionState struct {
	ID           string   `json:"id"`
	Title        string   `json:"title,omitempty"`
	ParentID     string   `json:"parent_id,omitempty"`
	Directory    string   `json:"directory,omitempty"`
	Memory       string   `json:"memory,omitempty"`
	TurnCount    int      `json:"turn_count"`
	TotalCostUSD float64  `json:"total_cost_usd"`
	Messages     []string `json:"messages,omitempty"`
}

type permDecision struct {
	Response string
	Reason   string
}

type activeTurn struct {
	id         string
	steerCh    chan string
	abortCh    chan struct{}
	abortOnce  sync.Once
	doneCh     chan struct{}
	permMu     sync.Mutex
	pendingID  string
	pendingCh  chan permDecision
}

func (t *activeTurn) triggerAbort() {
	t.abortOnce.Do(func() {
		close(t.abortCh)
	})
}

type sseSubscriber struct {
	ch chan []byte
}

// Server implements a deterministic loopback opencode v2 HTTP+SSE server.
type Server struct {
	opts Options

	mu       sync.Mutex
	sessions map[string]*SessionState
	turns    map[string]*activeTurn

	subMu sync.Mutex
	subs  map[*sseSubscriber]struct{}

	closed   bool
	closedCh chan struct{}
	wg       sync.WaitGroup
}

// NewServer constructs a deterministic fake opencode server backed by opts.StateDir.
func NewServer(opts Options) (*Server, error) {
	if opts.StateDir != "" {
		if err := os.MkdirAll(filepath.Join(opts.StateDir, "sessions"), 0o700); err != nil {
			return nil, fmt.Errorf("create fakeopencode state dir: %w", err)
		}
	}
	if opts.KeepaliveInterval <= 0 {
		opts.KeepaliveInterval = 15 * time.Second
	}
	s := &Server{
		opts:     opts,
		sessions: make(map[string]*SessionState),
		turns:    make(map[string]*activeTurn),
		subs:     make(map[*sseSubscriber]struct{}),
		closedCh: make(chan struct{}),
	}
	if err := s.loadAllSessions(); err != nil {
		return nil, err
	}
	return s, nil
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

// Handler returns the http.Handler serving opencode v2 endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/global/health", s.handleHealth)
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/event", s.handleEvent)
	mux.HandleFunc("/session", s.handleSessionRoot)
	mux.HandleFunc("/session/", s.handleSessionSub)
	return mux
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

func (s *Server) broadcast(evType string, props map[string]any) {
	payload := map[string]any{
		"type":       evType,
		"properties": props,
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
			// Slow subscriber drop protection.
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"healthy":         true,
		"version":         "fake-opencode/2.0",
		"pid":             os.Getpid(),
		"state_dir":       s.opts.StateDir,
		"home":            os.Getenv("HOME"),
		"xdg_data_home":   os.Getenv("XDG_DATA_HOME"),
		"xdg_config_home": os.Getenv("XDG_CONFIG_HOME"),
		"xdg_state_home":  os.Getenv("XDG_STATE_HOME"),
		"tmux":            os.Getenv("TMUX"),
		"tmux_pane":       os.Getenv("TMUX_PANE"),
		"claudecode":      os.Getenv("CLAUDECODE"),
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

	// Send initial keepalive comment + server.connected event and flush immediately.
	_, _ = fmt.Fprint(w, ": connected\n\n")
	_, _ = fmt.Fprint(w, "data: {\"type\":\"server.connected\",\"properties\":{}}\n\n")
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
			ID        string `json:"id"`
			Title     string `json:"title"`
			ParentID  string `json:"parentID"`
			Directory string `json:"directory"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		if body.ID == "" {
			body.ID = "ses_" + uuid.NewString()
		}
		if body.Directory == "" {
			body.Directory = r.URL.Query().Get("directory")
		}

		s.mu.Lock()
		st, exists := s.sessions[body.ID]
		if !exists {
			st = &SessionState{
				ID:        body.ID,
				Title:     body.Title,
				ParentID:  body.ParentID,
				Directory: body.Directory,
			}
			s.sessions[st.ID] = st
			_ = s.persistSessionLocked(st)
		}
		copySt := *st
		s.mu.Unlock()

		writeJSON(w, http.StatusOK, copySt)
	case http.MethodGet:
		s.mu.Lock()
		list := make([]SessionState, 0, len(s.sessions))
		for _, st := range s.sessions {
			list = append(list, *st)
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, list)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (s *Server) handleSessionSub(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/session/")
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
		var copySt SessionState
		if ok {
			copySt = *st
		}
		s.mu.Unlock()
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
			return
		}
		writeJSON(w, http.StatusOK, copySt)
		return
	}

	switch parts[1] {
	case "message":
		s.handleMessage(w, r, sid)
	case "abort":
		s.handleAbort(w, r, sid)
	case "fork":
		s.handleFork(w, r, sid)
	case "permissions":
		if len(parts) < 3 || parts[2] == "" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "missing permission id"})
			return
		}
		s.handlePermission(w, r, sid, parts[2])
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown endpoint"})
	}
}

type messagePart struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type messageReq struct {
	Parts []messagePart `json:"parts"`
	Text  string        `json:"text"`
	Steer bool          `json:"steer"`
	Model *struct {
		ProviderID string `json:"providerID"`
		ModelID    string `json:"modelID"`
	} `json:"model,omitempty"`
}

func extractPromptText(req messageReq) string {
	if len(req.Parts) > 0 {
		var sb strings.Builder
		for i, p := range req.Parts {
			if p.Text == "" {
				continue
			}
			if i > 0 && sb.Len() > 0 {
				sb.WriteByte('\n')
			}
			sb.WriteString(p.Text)
		}
		if sb.Len() > 0 {
			return sb.String()
		}
	}
	return req.Text
}

func (s *Server) handleMessage(w http.ResponseWriter, r *http.Request, sid string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req messageReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	prompt := strings.TrimSpace(extractPromptText(req))
	if prompt == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "empty message"})
		return
	}

	modelID := "fake-model-v2"
	providerID := "anthropic"
	if req.Model != nil {
		if req.Model.ModelID != "" {
			modelID = req.Model.ModelID
		}
		if req.Model.ProviderID != "" {
			providerID = req.Model.ProviderID
		}
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "server closing"})
		return
	}
	st, ok := s.sessions[sid]
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}
	if cur, busy := s.turns[sid]; busy {
		s.mu.Unlock()
		if req.Steer {
			select {
			case cur.steerCh <- prompt:
				writeJSON(w, http.StatusOK, map[string]any{"steered": true, "sessionID": sid})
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

	turn := &activeTurn{
		id:      "msg_" + uuid.NewString(),
		steerCh: make(chan string, 4),
		abortCh: make(chan struct{}),
		doneCh:  make(chan struct{}),
	}
	s.turns[sid] = turn
	s.wg.Add(1)
	s.mu.Unlock()

	go s.runTurn(st.ID, turn, prompt, providerID, modelID)

	if s.opts.SyncMessage || r.URL.Query().Get("sync") == "1" {
		select {
		case <-turn.doneCh:
			writeJSON(w, http.StatusOK, map[string]any{"sessionID": sid, "messageID": turn.id})
		case <-r.Context().Done():
			return
		}
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]any{"sessionID": sid, "messageID": turn.id})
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
	s.broadcast("session.status", map[string]any{
		"sessionID": sid,
		"status":    map[string]any{"type": "busy"},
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

	case strings.HasPrefix(prompt, "BIG_REPORT"):
		report = "HEAD_MARKER:" + strings.Repeat("A", 9800) + ":TAIL_MARKER"

	case strings.HasPrefix(prompt, "UNKNOWN_EVENT"):
		s.broadcast("vendor.custom_metric", map[string]any{
			"sessionID": sid,
			"metric":    42,
			"label":     "passthrough",
		})
		report = "Unknown event emitted"

	case strings.HasPrefix(prompt, "TOOL_CALL"):
		callID := "call_" + uuid.NewString()
		s.broadcast("message.part.updated", map[string]any{
			"part": map[string]any{
				"id":        "prt_" + callID,
				"sessionID": sid,
				"messageID": turn.id,
				"type":      "tool",
				"tool":      "read_file",
				"callID":    callID,
				"state": map[string]any{
					"status": "running",
					"input":  map[string]any{"path": "README.md"},
				},
			},
		})
		s.broadcast("message.part.updated", map[string]any{
			"part": map[string]any{
				"id":        "prt_" + callID,
				"sessionID": sid,
				"messageID": turn.id,
				"type":      "tool",
				"tool":      "read_file",
				"callID":    callID,
				"state": map[string]any{
					"status": "completed",
					"output": "file contents ok",
				},
			},
		})
		report = "Tool completed cleanly"

	case strings.HasPrefix(prompt, "STEER_WAIT"):
		callID := "call_" + uuid.NewString()
		s.broadcast("message.part.updated", map[string]any{
			"part": map[string]any{
				"id":        "prt_" + callID,
				"sessionID": sid,
				"messageID": turn.id,
				"type":      "tool",
				"tool":      "shell",
				"callID":    callID,
				"state": map[string]any{
					"status": "running",
					"input":  map[string]any{"command": "step1"},
				},
			},
		})
		select {
		case steerBody := <-turn.steerCh:
			s.broadcast("message.part.updated", map[string]any{
				"part": map[string]any{
					"id":        "prt_" + callID,
					"sessionID": sid,
					"messageID": turn.id,
					"type":      "tool",
					"tool":      "shell",
					"callID":    callID,
					"state": map[string]any{
						"status": "completed",
						"output": "steered: " + steerBody,
					},
				},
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

		s.broadcast("message.part.updated", map[string]any{
			"part": map[string]any{
				"id":        "prt_" + callID,
				"sessionID": sid,
				"messageID": turn.id,
				"type":      "tool",
				"tool":      "bash",
				"callID":    callID,
				"state": map[string]any{
					"status": "running",
					"input":  map[string]any{"command": "echo hello"},
				},
			},
		})
		s.broadcast("permission.updated", map[string]any{
			"id":         permID,
			"sessionID":  sid,
			"title":      "Allow bash command execution",
			"permission": "bash",
			"metadata":   map[string]any{"command": "echo hello"},
		})

		select {
		case dec := <-permCh:
			s.broadcast("permission.replied", map[string]any{
				"sessionID":    sid,
				"permissionID": permID,
				"response":     dec.Response,
			})
			if dec.Response == "once" || dec.Response == "always" {
				s.broadcast("message.part.updated", map[string]any{
					"part": map[string]any{
						"id":        "prt_" + callID,
						"sessionID": sid,
						"messageID": turn.id,
						"type":      "tool",
						"tool":      "bash",
						"callID":    callID,
						"state": map[string]any{
							"status": "completed",
							"output": "hello",
						},
					},
				})
				report = "PERM_APPROVED"
			} else {
				s.broadcast("message.part.updated", map[string]any{
					"part": map[string]any{
						"id":        "prt_" + callID,
						"sessionID": sid,
						"messageID": turn.id,
						"type":      "tool",
						"tool":      "bash",
						"callID":    callID,
						"state": map[string]any{
							"status": "error",
							"error":  "permission denied: " + dec.Reason,
						},
					},
				})
				report = "PERM_DENIED:" + dec.Reason
			}
		case <-turn.abortCh:
			aborted = true
			report = "ABORTED_DURING_PERM"
		case <-time.After(5 * time.Second):
			errMsg = "permission timeout"
		}

	case strings.HasPrefix(prompt, "INTERRUPT_WAIT"):
		callID := "call_" + uuid.NewString()
		s.broadcast("message.part.updated", map[string]any{
			"part": map[string]any{
				"id":        "prt_" + callID,
				"sessionID": sid,
				"messageID": turn.id,
				"type":      "tool",
				"tool":      "long_op",
				"callID":    callID,
				"state": map[string]any{
					"status": "running",
					"input":  map[string]any{"op": "wait"},
				},
			},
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
		s.broadcast("session.error", map[string]any{
			"sessionID": sid,
			"error": map[string]any{
				"name":    "ProviderError",
				"message": errMsg,
			},
		})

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

	// Update persisted cumulative cost + turn count.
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
		s.broadcast("message.part.updated", map[string]any{
			"part": map[string]any{
				"id":        "prt_txt_" + turn.id,
				"sessionID": sid,
				"messageID": turn.id,
				"type":      "text",
				"text":      report,
			},
		})
	}

	latencyMS := time.Since(start).Milliseconds()
	if latencyMS <= 0 {
		latencyMS = 1
	}

	s.broadcast("message.updated", map[string]any{
		"info": map[string]any{
			"id":         turn.id,
			"sessionID":  sid,
			"role":       "assistant",
			"providerID": providerID,
			"modelID":    modelID,
			"cost":       turnDelta,
			"tokens": map[string]any{
				"input":  120,
				"output": 45,
				"cache": map[string]any{
					"read":  900,
					"write": 80,
				},
			},
			"time": map[string]any{
				"created":   start.UnixMilli(),
				"completed": time.Now().UnixMilli(),
			},
		},
	})

	idleProps := map[string]any{
		"sessionID":      sid,
		"total_cost_usd": curTotal,
		"latency_ms":     latencyMS,
		"aborted":        aborted,
		"report":         report,
	}
	if errMsg != "" {
		idleProps["error"] = errMsg
	}
	s.broadcast("session.status", map[string]any{
		"sessionID": sid,
		"status":    map[string]any{"type": "idle"},
	})
	s.broadcast("session.idle", idleProps)
}

func (s *Server) handleAbort(w http.ResponseWriter, r *http.Request, sid string) {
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

	if turn != nil {
		turn.triggerAbort()
	}
	writeJSON(w, http.StatusOK, map[string]any{"aborted": true})
}

func (s *Server) handlePermission(w http.ResponseWriter, r *http.Request, sid, permID string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var body struct {
		Response string `json:"response"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.Response != "once" && body.Response != "always" && body.Response != "reject" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid permission response"})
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

	ch <- permDecision{Response: body.Response, Reason: body.Reason}
	writeJSON(w, http.StatusOK, map[string]any{"resolved": true})
}

func (s *Server) handleFork(w http.ResponseWriter, r *http.Request, sid string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var body struct {
		ID     string `json:"id"`
		Prompt string `json:"prompt"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}

	s.mu.Lock()
	src, ok := s.sessions[sid]
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "source session not found"})
		return
	}
	targetID := body.ID
	if targetID == "" {
		targetID = "ses_" + uuid.NewString()
	}
	if targetID == sid {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "target id equals source id"})
		return
	}
	if _, exists := s.sessions[targetID]; exists {
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "target session already exists"})
		return
	}

	msgsCopy := append([]string(nil), src.Messages...)
	forked := &SessionState{
		ID:           targetID,
		Title:        src.Title,
		ParentID:     sid,
		Directory:    src.Directory,
		Memory:       src.Memory,
		TurnCount:    src.TurnCount,
		TotalCostUSD: src.TotalCostUSD,
		Messages:     msgsCopy,
	}
	if strings.HasPrefix(body.Prompt, "REMEMBER:") {
		forked.Memory = strings.TrimSpace(strings.TrimPrefix(body.Prompt, "REMEMBER:"))
	}
	s.sessions[targetID] = forked
	_ = s.persistSessionLocked(forked)
	copyFork := *forked
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, copyFork)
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

// WaitForShutdown helper allows callers to gracefully stop an http.Server.
func ShutdownHTTP(srv *http.Server, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return srv.Shutdown(ctx)
}
