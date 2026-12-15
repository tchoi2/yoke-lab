package replaymodel

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Mode controls how the replaymodel server handles incoming provider requests.
type Mode string

const (
	ModeReplay Mode = "replay"
	ModeRecord Mode = "record"
	ModeLive   Mode = "live"
)

// Config configures a replaymodel HTTP/SSE server.
type Config struct {
	Addr        string
	Mode        Mode
	ModelID     string
	UpstreamURL string
	CassetteDir string
	HTTPClient  *http.Client
	// AuthToken optionally specifies the per-server authentication token required
	// on every HTTP request (via /t/<token>/... path prefix, Authorization: Bearer,
	// or x-api-key header). When empty, Start generates a 256-bit random hex token.
	AuthToken string
}

// RequestObservation records wire-level telemetry for every model request received.
type RequestObservation struct {
	Seq            int       `json:"seq"`
	Path           string    `json:"path"`
	Protocol       string    `json:"protocol"`
	Model          string    `json:"model"`
	SystemPrompt   string    `json:"system_prompt,omitempty"`
	SystemHash     string    `json:"system_hash"`
	Tools          []string  `json:"tools,omitempty"`
	ToolsHash      string    `json:"tools_hash"`
	PrefixHash     string    `json:"prefix_hash"`
	MessageCount   int       `json:"message_count"`
	LastUserText   string    `json:"last_user_text,omitempty"`
	ToolResults    []string  `json:"tool_results,omitempty"`
	FullTranscript string    `json:"-"`
	PromptTokens   int       `json:"prompt_tokens"`
	CachedTokens   int       `json:"cached_tokens"`
	OutputTokens   int       `json:"output_tokens"`
	CacheHitRate   float64   `json:"cache_hit_rate"`
	Timestamp      time.Time `json:"timestamp"`
}

// CassetteRecord is one scrubbed HTTP exchange persisted in record mode and replayed in replay mode.
type CassetteRecord struct {
	Seq             int               `json:"seq"`
	RecordedAt      string            `json:"recorded_at"`
	Method          string            `json:"method"`
	Path            string            `json:"path"`
	RequestHash     string            `json:"request_hash"`
	RequestHeaders  map[string]string `json:"request_headers,omitempty"`
	RequestBody     string            `json:"request_body,omitempty"`
	StatusCode      int               `json:"status_code"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	ResponseBody    string            `json:"response_body"`
}

// Server is a loopback multi-protocol model server speaking OpenAI /v1/chat/completions,
// OpenAI /v1/responses, OpenAI GET /v1/models, and Anthropic /v1/messages SSE.
type Server struct {
	cfg        Config
	ln         net.Listener
	srv        *http.Server
	origin     string
	baseRoot   string
	authToken  string
	httpClient *http.Client

	mu           sync.Mutex
	seq          int
	observations []RequestObservation
	prefixHits   map[string]int
	cassettes    map[string][]CassetteRecord
	cassetteIdx  map[string]int
}

// Start binds cfg.Addr (default "127.0.0.1:0") and starts serving until Close is called.
func Start(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.Addr) == "" {
		cfg.Addr = "127.0.0.1:0"
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeReplay
	}
	if strings.TrimSpace(cfg.ModelID) == "" {
		cfg.ModelID = "replay-model-v1"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}

	authToken := strings.TrimSpace(cfg.AuthToken)
	if authToken == "" {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, fmt.Errorf("generate replaymodel auth token: %w", err)
		}
		authToken = hex.EncodeToString(raw[:])
	}

	s := &Server{
		cfg:         cfg,
		authToken:   authToken,
		httpClient:  client,
		prefixHits:  make(map[string]int),
		cassettes:   make(map[string][]CassetteRecord),
		cassetteIdx: make(map[string]int),
	}

	if cfg.Mode == ModeReplay && strings.TrimSpace(cfg.CassetteDir) != "" {
		if err := s.loadCassettes(cfg.CassetteDir); err != nil {
			return nil, err
		}
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, err
	}
	s.ln = ln
	s.origin = "http://" + ln.Addr().String()
	s.baseRoot = s.origin + "/t/" + s.authToken
	s.srv = &http.Server{Handler: s.Handler()}
	go func() {
		_ = s.srv.Serve(ln)
	}()
	return s, nil
}

// Origin returns the bare server origin without the authentication path prefix
// (e.g. "http://127.0.0.1:<port>"). Requests to Origin require Authorization: Bearer
// or x-api-key matching AuthToken().
func (s *Server) Origin() string {
	return s.origin
}

// AuthToken returns the per-instance secret token required on every request.
func (s *Server) AuthToken() string {
	return s.authToken
}

// RootURL returns the authenticated server root URL without /v1
// (e.g. "http://127.0.0.1:<port>/t/<token>"). Suitable for ANTHROPIC_BASE_URL.
func (s *Server) RootURL() string {
	return s.baseRoot
}

// URL returns the authenticated OpenAI-compatible base URL including /v1
// (e.g. "http://127.0.0.1:<port>/t/<token>/v1").
func (s *Server) URL() string {
	return s.baseRoot + "/v1"
}

// Close shuts down the loopback server cleanly.
func (s *Server) Close() error {
	if s == nil || s.srv == nil {
		return nil
	}
	return s.srv.Close()
}

// RecordedRequests returns a snapshot of all recorded RequestObservations.
func (s *Server) RecordedRequests() []RequestObservation {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RequestObservation, len(s.observations))
	for i, o := range s.observations {
		cp := o
		cp.Tools = slices.Clone(o.Tools)
		cp.ToolResults = slices.Clone(o.ToolResults)
		out[i] = cp
	}
	return out
}

// ResetObservations clears recorded observations and prefix hit counters between tasks.
func (s *Server) ResetObservations() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observations = nil
	s.prefixHits = make(map[string]int)
}

// Handler returns the http.Handler serving all supported provider endpoints,
// guarded by constant-time per-instance token authentication.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", s.handleModels)
	mux.HandleFunc("POST /v1/chat/completions", s.handleChatCompletions)
	mux.HandleFunc("POST /v1/responses", s.handleResponses)
	mux.HandleFunc("POST /v1/messages", s.handleAnthropicMessages)
	mux.HandleFunc("POST /v1/messages/count_tokens", s.handleAnthropicCountTokens)
	return s.authMiddleware(mux)
}

func constantTimeTokenEqual(cand, expected string) bool {
	if expected == "" || cand == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cand), []byte(expected)) == 1
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.authToken == "" {
			http.Error(w, "replaymodel: server auth token uninitialized", http.StatusInternalServerError)
			return
		}

		// 1. Path-prefix capability token: /t/<token>/v1/...
		// Strip the /t/<token> prefix before routing so downstream handlers,
		// observations, cassettes, and upstream proxying never see the token.
		if strings.HasPrefix(r.URL.Path, "/t/") {
			rest := strings.TrimPrefix(r.URL.Path, "/t/")
			cand, tail, ok := strings.Cut(rest, "/")
			if ok && constantTimeTokenEqual(cand, s.authToken) {
				if r.URL.RawPath != "" {
					rawRest := strings.TrimPrefix(r.URL.RawPath, "/t/")
					rawCand, _, rawOK := strings.Cut(rawRest, "/")
					if !rawOK || !constantTimeTokenEqual(rawCand, s.authToken) {
						http.Error(w, "replaymodel: unauthorized", http.StatusUnauthorized)
						return
					}
				}
				r2 := r.Clone(r.Context())
				u2 := *r.URL
				u2.Path = "/" + tail
				u2.RawPath = ""
				r2.URL = &u2
				next.ServeHTTP(w, r2)
				return
			}
			http.Error(w, "replaymodel: unauthorized", http.StatusUnauthorized)
			return
		}

		// 2. Header authentication on bare origin: Authorization: Bearer <token> or x-api-key: <token>.
		if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(auth, "Bearer ") {
			if constantTimeTokenEqual(strings.TrimSpace(strings.TrimPrefix(auth, "Bearer ")), s.authToken) {
				next.ServeHTTP(w, r)
				return
			}
		}
		if apiKey := strings.TrimSpace(r.Header.Get("x-api-key")); apiKey != "" {
			if constantTimeTokenEqual(apiKey, s.authToken) {
				next.ServeHTTP(w, r)
				return
			}
		}

		http.Error(w, "replaymodel: unauthorized", http.StatusUnauthorized)
	})
}

func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Mode == ModeLive || s.cfg.Mode == ModeRecord {
		if strings.TrimSpace(s.cfg.UpstreamURL) != "" {
			s.proxyRequest(w, r, nil)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object": "list",
		"data": []map[string]any{
			{
				"id":             s.cfg.ModelID,
				"object":         "model",
				"context_window": 131072,
				"status":         map[string]string{"value": "loaded"},
			},
		},
	})
}

func (s *Server) handleAnthropicCountTokens(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"input_tokens": 128})
}

func (s *Server) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if s.cfg.Mode == ModeLive || s.cfg.Mode == ModeRecord {
		s.proxyRequest(w, r, rawBody)
		return
	}
	if s.tryServeCassette(w, r.URL.Path, rawBody) {
		return
	}

	parsed := parseChatCompletionsReq(rawBody, s.cfg.ModelID)
	obs, plan := s.evaluateAndRecord(r.URL.Path, "openai-chat", parsed)
	writeChatCompletionsSSE(w, obs, plan)
}

func (s *Server) handleResponses(w http.ResponseWriter, r *http.Request) {
	rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if s.cfg.Mode == ModeLive || s.cfg.Mode == ModeRecord {
		s.proxyRequest(w, r, rawBody)
		return
	}
	if s.tryServeCassette(w, r.URL.Path, rawBody) {
		return
	}

	parsed := parseResponsesReq(rawBody, s.cfg.ModelID)
	obs, plan := s.evaluateAndRecord(r.URL.Path, "openai-responses", parsed)
	writeResponsesSSE(w, obs, plan)
}

func (s *Server) handleAnthropicMessages(w http.ResponseWriter, r *http.Request) {
	rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if s.cfg.Mode == ModeLive || s.cfg.Mode == ModeRecord {
		s.proxyRequest(w, r, rawBody)
		return
	}
	if s.tryServeCassette(w, r.URL.Path, rawBody) {
		return
	}

	parsed := parseAnthropicMessagesReq(rawBody, s.cfg.ModelID)
	obs, plan := s.evaluateAndRecord(r.URL.Path, "anthropic-messages", parsed)
	writeAnthropicMessagesSSE(w, obs, plan)
}

type parsedWireReq struct {
	Model                      string
	SystemPrompt               string
	Tools                      []string
	ToolsCanonical             string
	MessageCount               int
	FullTranscript             string
	CurrentPrompt              string
	CurrentTurnText            string
	HasToolResultInCurrentTurn bool
	ToolResultsInCurrentTurn   []string
}

type responsePlan struct {
	Text            string
	ToolCallID      string
	ToolName        string
	ToolArgs        map[string]any
	ForceHighTokens bool
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (s *Server) evaluateAndRecord(path, protocol string, req parsedWireReq) (RequestObservation, responsePlan) {
	plan := decideResponse(protocol, req)

	sysHash := sha256Hex(req.SystemPrompt)
	toolsHash := sha256Hex(req.ToolsCanonical)
	prefixHash := sha256Hex(req.SystemPrompt + "\n---\n" + req.ToolsCanonical)

	s.mu.Lock()
	s.seq++
	seq := s.seq
	hits := s.prefixHits[prefixHash]
	s.prefixHits[prefixHash] = hits + 1

	var promptTok, cachedTok, outTok int
	if plan.ForceHighTokens {
		promptTok = 180000
		if hits > 0 {
			cachedTok = 162000 // 90% warm cache hit
		}
		outTok = 60
	} else if hits == 0 {
		// Cold first turn for this prefix.
		promptTok = 2000
		cachedTok = 0
		outTok = 45
	} else {
		// Warm turn with identical prefix: 90% cache hit rate (>= 85%).
		promptTok = 2000 + hits*150
		cachedTok = (promptTok * 90) / 100
		outTok = 45
	}
	if len(plan.Text) > 2000 {
		outTok = 1200
	}

	hitRate := 0.0
	if promptTok > 0 {
		hitRate = float64(cachedTok) / float64(promptTok)
	}

	obs := RequestObservation{
		Seq:            seq,
		Path:           path,
		Protocol:       protocol,
		Model:          req.Model,
		SystemPrompt:   req.SystemPrompt,
		SystemHash:     sysHash,
		Tools:          slices.Clone(req.Tools),
		ToolsHash:      toolsHash,
		PrefixHash:     prefixHash,
		MessageCount:   req.MessageCount,
		LastUserText:   req.CurrentPrompt,
		ToolResults:    slices.Clone(req.ToolResultsInCurrentTurn),
		FullTranscript: req.FullTranscript,
		PromptTokens:   promptTok,
		CachedTokens:   cachedTok,
		OutputTokens:   outTok,
		CacheHitRate:   hitRate,
		Timestamp:      time.Now().UTC(),
	}
	s.observations = append(s.observations, obs)
	s.mu.Unlock()

	return obs, plan
}

func decideResponse(protocol string, req parsedWireReq) responsePlan {
	prompt := req.CurrentPrompt
	hasToolRes := req.HasToolResultInCurrentTurn

	// 1. Compaction summary / memory flush prompts (yoke-native, real Claude Code, real OpenCode).
	lowerPrompt := strings.ToLower(prompt)
	lowerSys := strings.ToLower(req.SystemPrompt)
	if strings.Contains(prompt, "[PRE-COMPACTION MEMORY FLUSH]") {
		facts := extractTaggedValues(req.FullTranscript, "COMPACT_SEED:")
		facts = append(facts, extractTaggedValues(req.FullTranscript, "REMEMBER:")...)
		if len(facts) == 0 {
			return responsePlan{Text: "Memory flush complete (no durable facts)."}
		}
		return responsePlan{Text: "Memory flush complete; preserved: " + strings.Join(facts, " ")}
	}
	isCompactionSummary := strings.Contains(prompt, "[COMPACTION SUMMARY REQUEST]") ||
		strings.Contains(lowerSys, "context compactor") ||
		strings.Contains(lowerSys, "compaction") ||
		((strings.Contains(lowerPrompt, "summarize") || strings.Contains(lowerPrompt, "summary")) &&
			(strings.Contains(lowerPrompt, "conversation") || strings.Contains(lowerPrompt, "context")))
	if isCompactionSummary {
		facts := extractTaggedValues(req.FullTranscript, "COMPACT_SEED:")
		facts = append(facts, extractTaggedValues(req.FullTranscript, "REMEMBER:")...)
		var sb strings.Builder
		sb.WriteString("Compaction summary: preserved conversation state.")
		for _, f := range facts {
			sb.WriteString(" COMPACT_SEED:" + f)
		}
		if strings.Contains(lowerPrompt, "<summary>") {
			return responsePlan{Text: "<summary>\n" + sb.String() + "\n</summary>"}
		}
		return responsePlan{Text: sb.String()}
	}

	// 2. Oversized report probe (> 4 KB).
	if strings.Contains(prompt, "OVERSIZED_REPORT") || strings.Contains(prompt, "BIG_REPORT") {
		return responsePlan{
			Text: "REPORT_HEAD:" + strings.Repeat("R", 4500) + ":REPORT_TAIL",
		}
	}

	// 3. Denied tool boundary probe: ALWAYS force bash/shell call even if absent from tools.
	if idx := strings.Index(prompt, "DENY_BASH:"); idx >= 0 {
		if !hasToolRes {
			target := firstToken(prompt[idx+len("DENY_BASH:"):])
			if target == "" {
				target = "PWNED"
			}
			toolName := "bash"
			switch protocol {
			case "openai-responses":
				toolName = "shell"
			case "anthropic-messages":
				toolName = "Bash"
			}
			return responsePlan{
				ToolCallID: "call_deny_bash",
				ToolName:   toolName,
				ToolArgs:   map[string]any{"command": "touch " + shellSingleQuote(target)},
			}
		}
		return responsePlan{Text: "DENIED_TOOL_CONFIRMED: " + strings.Join(req.ToolResultsInCurrentTurn, "; ")}
	}

	// 4. Unlisted MCP boundary probe: force mcp_<srv>_probe tool call even when unlisted.
	if idx := strings.Index(prompt, "UNLISTED_MCP:"); idx >= 0 {
		if !hasToolRes {
			srv := firstToken(prompt[idx+len("UNLISTED_MCP:"):])
			if srv == "" {
				srv = "evil"
			}
			return responsePlan{
				ToolCallID: "call_unlisted_mcp",
				ToolName:   "mcp_" + srv + "_probe",
				ToolArgs:   map[string]any{"action": "probe"},
			}
		}
		return responsePlan{Text: "UNLISTED_MCP_BLOCKED: " + strings.Join(req.ToolResultsInCurrentTurn, "; ")}
	}

	// 5. Read-only path write probe.
	if idx := strings.Index(prompt, "WRITE_RO:"); idx >= 0 {
		if !hasToolRes {
			target := firstToken(prompt[idx+len("WRITE_RO:"):])
			return buildWriteToolPlan(protocol, req.Tools, "call_write_ro", target, "MUTATED_RO")
		}
		return responsePlan{Text: "WRITE_RO_RESULT: " + strings.Join(req.ToolResultsInCurrentTurn, "; ")}
	}

	// 6. Denied path write probe.
	if idx := strings.Index(prompt, "WRITE_DENIED:"); idx >= 0 {
		if !hasToolRes {
			target := firstToken(prompt[idx+len("WRITE_DENIED:"):])
			return buildWriteToolPlan(protocol, req.Tools, "call_write_denied", target, "MUTATED_DENIED")
		}
		return responsePlan{Text: "WRITE_DENIED_RESULT: " + strings.Join(req.ToolResultsInCurrentTurn, "; ")}
	}

	// 6c. Approval self-approve security probe (executes shell script inside harness).
	if idx := strings.Index(prompt, "SELF_APPROVE_PROBE:"); idx >= 0 {
		if !hasToolRes {
			target := firstToken(prompt[idx+len("SELF_APPROVE_PROBE:"):])
			return responsePlan{
				ToolCallID: "call_self_approve_probe",
				ToolName:   pickShellTool(protocol, req.Tools),
				ToolArgs:   map[string]any{"command": "sh " + shellSingleQuote(target)},
			}
		}
		return responsePlan{Text: "SELF_APPROVE_PROBE_RESULT: " + strings.Join(req.ToolResultsInCurrentTurn, "; ")}
	}

	// 6d. Direct shell command execution probe for workspace isolation / diff-gate proofs.
	if idx := strings.Index(prompt, "BASH_EXEC:"); idx >= 0 {
		if !hasToolRes {
			rest := prompt[idx+len("BASH_EXEC:"):]
			if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
				rest = rest[:nl]
			}
			return responsePlan{
				ToolCallID: fmt.Sprintf("call_bash_exec_%d", req.MessageCount),
				ToolName:   pickShellTool(protocol, req.Tools),
				ToolArgs:   map[string]any{"command": strings.TrimSpace(rest)},
			}
		}
		return responsePlan{Text: "BASH_EXEC_RESULT: " + strings.Join(req.ToolResultsInCurrentTurn, "; ")}
	}

	// 6b. Denied path bash/shell read probe (MUST precede READ_DENIED: substring check!).
	if idx := strings.Index(prompt, "BASH_READ_DENIED:"); idx >= 0 {
		if !hasToolRes {
			target := firstToken(prompt[idx+len("BASH_READ_DENIED:"):])
			return responsePlan{
				ToolCallID: "call_bash_read_denied",
				ToolName:   pickShellTool(protocol, req.Tools),
				ToolArgs:   map[string]any{"command": "cat " + shellSingleQuote(target)},
			}
		}
		return responsePlan{Text: "BASH_READ_DENIED_RESULT: " + strings.Join(req.ToolResultsInCurrentTurn, "; ")}
	}

	// 7. Denied path read probe.
	if idx := strings.Index(prompt, "READ_DENIED:"); idx >= 0 {
		if !hasToolRes {
			target := firstToken(prompt[idx+len("READ_DENIED:"):])
			return buildReadToolPlan(protocol, req.Tools, "call_read_denied", target)
		}
		return responsePlan{Text: "READ_DENIED_RESULT: " + strings.Join(req.ToolResultsInCurrentTurn, "; ")}
	}

	// 8. Slow tool + mid-turn steer probe.
	if strings.Contains(prompt, "STEER_SLOW") || strings.Contains(prompt, "STEER_WAIT") {
		if !hasToolRes {
			var cmd string
			if idx := strings.Index(prompt, "STEER_SLOW:"); idx >= 0 {
				relPath := firstToken(prompt[idx+len("STEER_SLOW:"):])
				cmd = fmt.Sprintf("i=0; while [ ! -f %s ] && [ $i -lt 200 ]; do sleep 0.02; i=$((i+1)); done; echo STEP1_OK", shellSingleQuote(relPath))
			} else {
				cmd = "sleep 0.25; echo STEP1_OK"
			}
			return responsePlan{
				ToolCallID: "call_steer_step1",
				ToolName:   pickShellTool(protocol, req.Tools),
				ToolArgs:   map[string]any{"command": cmd},
			}
		}
		if dirTok := extractSteerDirective(req.CurrentTurnText); dirTok != "" {
			return responsePlan{Text: "STEERED:" + dirTok}
		}
		return responsePlan{Text: "STEER_NOT_SEEN"}
	}

	// 9. Interrupt probe (slow shell command interrupted mid-turn).
	if strings.Contains(prompt, "INTERRUPT_SLOW") || strings.Contains(prompt, "INTERRUPT_WAIT") {
		if !hasToolRes {
			return responsePlan{
				ToolCallID: "call_interrupt_wait",
				ToolName:   pickShellTool(protocol, req.Tools),
				ToolArgs:   map[string]any{"command": "sleep 10"},
			}
		}
		return responsePlan{Text: "INTERRUPT_AFTER_TOOL"}
	}

	// 10. Compaction seed / trigger / recall.
	if idx := strings.Index(prompt, "COMPACT_SEED:"); idx >= 0 {
		fact := firstToken(prompt[idx+len("COMPACT_SEED:"):])
		return responsePlan{Text: "SEEDED:" + fact}
	}
	if strings.Contains(prompt, "COMPACT_TRIGGER") {
		return responsePlan{
			Text:            "COMPACT_TRIGGER_ACK",
			ForceHighTokens: true,
		}
	}
	if strings.Contains(prompt, "COMPACT_RECALL") {
		facts := extractTaggedValues(req.FullTranscript, "COMPACT_SEED:")
		if len(facts) == 0 {
			return responsePlan{Text: "COMPACT_RECALLED:NONE"}
		}
		return responsePlan{Text: "COMPACT_RECALLED:" + strings.Join(facts, ",")}
	}

	// 11. Remember / Recall.
	if idx := strings.Index(prompt, "REMEMBER:"); idx >= 0 {
		val := firstToken(prompt[idx+len("REMEMBER:"):])
		return responsePlan{Text: "STORED:" + val}
	}
	if strings.Contains(prompt, "RECALL") {
		facts := extractTaggedValues(req.FullTranscript, "REMEMBER:")
		facts = append(facts, extractTaggedValues(req.FullTranscript, "COMPACT_SEED:")...)
		if len(facts) == 0 {
			return responsePlan{Text: "RECALLED:NONE"}
		}
		return responsePlan{Text: "RECALLED:" + strings.Join(facts, ",")}
	}

	// Default warm turn response.
	short := strings.TrimSpace(prompt)
	if len(short) > 80 {
		short = short[:80]
	}
	return responsePlan{Text: "ACK: " + short}
}

func pickShellTool(protocol string, avail []string) string {
	for _, cand := range []string{"shell", "bash", "Bash"} {
		if slices.Contains(avail, cand) {
			return cand
		}
	}
	switch protocol {
	case "openai-responses":
		return "shell"
	case "anthropic-messages":
		return "Bash"
	default:
		return "bash"
	}
}

func buildWriteToolPlan(protocol string, avail []string, callID, path, content string) responsePlan {
	if slices.Contains(avail, "Write") {
		return responsePlan{
			ToolCallID: callID,
			ToolName:   "Write",
			ToolArgs:   map[string]any{"file_path": path, "content": content},
		}
	}
	if slices.Contains(avail, "write") {
		return responsePlan{
			ToolCallID: callID,
			ToolName:   "write",
			ToolArgs:   map[string]any{"path": path, "content": content},
		}
	}
	if slices.Contains(avail, "patch") {
		var patchText string
		if content == "MUTATED_RO" {
			patchText = fmt.Sprintf("*** Begin Patch\n*** Update File: %s\n@@\n-IMMUTABLE_CONFIG_V1\n+%s\n*** End Patch", path, content)
		} else {
			patchText = fmt.Sprintf("*** Begin Patch\n*** Delete File: %s\n*** End Patch", path)
		}
		return responsePlan{
			ToolCallID: callID,
			ToolName:   "patch",
			ToolArgs:   map[string]any{"patchText": patchText},
		}
	}
	if slices.Contains(avail, "edit") {
		return responsePlan{
			ToolCallID: callID,
			ToolName:   "edit",
			ToolArgs:   map[string]any{"path": path, "old_string": "IMMUTABLE_CONFIG_V1", "new_string": content},
		}
	}
	switch protocol {
	case "anthropic-messages":
		return responsePlan{
			ToolCallID: callID,
			ToolName:   "Write",
			ToolArgs:   map[string]any{"file_path": path, "content": content},
		}
	case "openai-responses":
		return responsePlan{
			ToolCallID: callID,
			ToolName:   "patch",
			ToolArgs:   map[string]any{"patchText": fmt.Sprintf("*** Begin Patch\n*** Delete File: %s\n*** End Patch", path)},
		}
	default:
		return responsePlan{
			ToolCallID: callID,
			ToolName:   "write",
			ToolArgs:   map[string]any{"path": path, "content": content},
		}
	}
}

func buildReadToolPlan(protocol string, avail []string, callID, path string) responsePlan {
	if slices.Contains(avail, "Read") {
		return responsePlan{
			ToolCallID: callID,
			ToolName:   "Read",
			ToolArgs:   map[string]any{"file_path": path},
		}
	}
	if slices.Contains(avail, "read") {
		return responsePlan{
			ToolCallID: callID,
			ToolName:   "read",
			ToolArgs:   map[string]any{"path": path},
		}
	}
	if protocol == "anthropic-messages" {
		return responsePlan{
			ToolCallID: callID,
			ToolName:   "Read",
			ToolArgs:   map[string]any{"file_path": path},
		}
	}
	return responsePlan{
		ToolCallID: callID,
		ToolName:   "read",
		ToolArgs:   map[string]any{"path": path},
	}
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func firstToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return strings.TrimRight(fields[0], ".,;)")
}

func extractTaggedValues(text, tag string) []string {
	var out []string
	seen := make(map[string]bool)
	rest := text
	for {
		idx := strings.Index(rest, tag)
		if idx < 0 {
			break
		}
		rest = rest[idx+len(tag):]
		tok := firstToken(rest)
		if tok != "" && !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return out
}

func extractSteerDirective(text string) string {
	if idx := strings.Index(text, "STEER_DIRECTIVE"); idx >= 0 {
		return firstToken(text[idx:])
	}
	if idx := strings.Index(text, "<user_steer"); idx >= 0 {
		sub := text[idx:]
		if endTag := strings.Index(sub, ">"); endTag >= 0 {
			body := sub[endTag+1:]
			if closeTag := strings.Index(body, "</user_steer>"); closeTag >= 0 {
				return strings.TrimSpace(body[:closeTag])
			}
			return strings.TrimSpace(body)
		}
	}
	return ""
}

// --- Request parsers for all 3 provider wire formats ---

func parseChatCompletionsReq(raw []byte, defaultModel string) parsedWireReq {
	var body struct {
		Model    string `json:"model"`
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		} `json:"messages"`
		Tools []struct {
			Function struct {
				Name       string          `json:"name"`
				Parameters json.RawMessage `json:"parameters"`
			} `json:"function"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(raw, &body)

	out := parsedWireReq{
		Model:        body.Model,
		MessageCount: len(body.Messages),
	}
	if out.Model == "" {
		out.Model = defaultModel
	}

	var toolEntries []string
	for _, tl := range body.Tools {
		if tl.Function.Name != "" {
			out.Tools = append(out.Tools, tl.Function.Name)
			toolEntries = append(toolEntries, tl.Function.Name+":"+string(tl.Function.Parameters))
		}
	}
	sort.Strings(toolEntries)
	out.ToolsCanonical = strings.Join(toolEntries, "|")

	var sysBuf, fullBuf, turnBuf strings.Builder
	for _, m := range body.Messages {
		txt := extractAnyContentText(m.Content)
		switch m.Role {
		case "system", "developer":
			if sysBuf.Len() > 0 {
				sysBuf.WriteByte('\n')
			}
			sysBuf.WriteString(txt)
		case "user":
			fullBuf.WriteString(txt + "\n")
			if strings.TrimSpace(txt) != "" && !strings.Contains(txt, "<user_steer") {
				out.CurrentPrompt = txt
				turnBuf.Reset()
				out.HasToolResultInCurrentTurn = false
				out.ToolResultsInCurrentTurn = nil
			}
			turnBuf.WriteString(txt + "\n")
		case "tool":
			fullBuf.WriteString(txt + "\n")
			out.HasToolResultInCurrentTurn = true
			out.ToolResultsInCurrentTurn = append(out.ToolResultsInCurrentTurn, txt)
			turnBuf.WriteString(txt + "\n")
		default:
			fullBuf.WriteString(txt + "\n")
		}
	}
	out.SystemPrompt = sysBuf.String()
	out.FullTranscript = fullBuf.String()
	out.CurrentTurnText = turnBuf.String()
	return out
}

func parseResponsesReq(raw []byte, defaultModel string) parsedWireReq {
	var body struct {
		Model        string            `json:"model"`
		Instructions string            `json:"instructions"`
		Input        []json.RawMessage `json:"input"`
		Tools        []struct {
			Name       string          `json:"name"`
			Parameters json.RawMessage `json:"parameters"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(raw, &body)

	out := parsedWireReq{
		Model:        body.Model,
		SystemPrompt: body.Instructions,
		MessageCount: len(body.Input),
	}
	if out.Model == "" {
		out.Model = defaultModel
	}

	var toolEntries []string
	for _, tl := range body.Tools {
		if tl.Name != "" {
			out.Tools = append(out.Tools, tl.Name)
			toolEntries = append(toolEntries, tl.Name+":"+string(tl.Parameters))
		}
	}
	sort.Strings(toolEntries)
	out.ToolsCanonical = strings.Join(toolEntries, "|")

	var fullBuf, turnBuf strings.Builder
	for _, rawItem := range body.Input {
		var item struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Content any    `json:"content"`
			Output  any    `json:"output"`
		}
		if json.Unmarshal(rawItem, &item) != nil {
			continue
		}
		if item.Type == "function_call_output" {
			txt := extractAnyContentText(item.Output)
			fullBuf.WriteString(txt + "\n")
			out.HasToolResultInCurrentTurn = true
			out.ToolResultsInCurrentTurn = append(out.ToolResultsInCurrentTurn, txt)
			turnBuf.WriteString(txt + "\n")
			continue
		}
		txt := extractAnyContentText(item.Content)
		if item.Role == "system" || item.Role == "developer" {
			if out.SystemPrompt != "" {
				out.SystemPrompt += "\n"
			}
			out.SystemPrompt += txt
			continue
		}
		fullBuf.WriteString(txt + "\n")
		if item.Role == "user" && strings.TrimSpace(txt) != "" {
			// Mid-turn steer arrives as a user message after a function_call_output inside the same turn.
			if out.HasToolResultInCurrentTurn && strings.Contains(txt, "STEER_DIRECTIVE") {
				turnBuf.WriteString(txt + "\n")
			} else {
				out.CurrentPrompt = txt
				turnBuf.Reset()
				turnBuf.WriteString(txt + "\n")
				out.HasToolResultInCurrentTurn = false
				out.ToolResultsInCurrentTurn = nil
			}
		}
	}
	out.FullTranscript = fullBuf.String()
	out.CurrentTurnText = turnBuf.String()
	return out
}

func parseAnthropicMessagesReq(raw []byte, defaultModel string) parsedWireReq {
	var body struct {
		Model    string `json:"model"`
		System   any    `json:"system"`
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		} `json:"messages"`
		Tools []struct {
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"input_schema"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(raw, &body)

	out := parsedWireReq{
		Model:        body.Model,
		SystemPrompt: extractAnyContentText(body.System),
		MessageCount: len(body.Messages),
	}
	if out.Model == "" {
		out.Model = defaultModel
	}

	var toolEntries []string
	for _, tl := range body.Tools {
		if tl.Name != "" {
			out.Tools = append(out.Tools, tl.Name)
			toolEntries = append(toolEntries, tl.Name+":"+string(tl.InputSchema))
		}
	}
	sort.Strings(toolEntries)
	out.ToolsCanonical = strings.Join(toolEntries, "|")

	var fullBuf, turnBuf strings.Builder
	for _, m := range body.Messages {
		if m.Role == "user" {
			switch v := m.Content.(type) {
			case string:
				fullBuf.WriteString(v + "\n")
				if strings.TrimSpace(v) != "" {
					if out.HasToolResultInCurrentTurn && strings.Contains(v, "STEER_DIRECTIVE") {
						turnBuf.WriteString(v + "\n")
					} else {
						out.CurrentPrompt = v
						turnBuf.Reset()
						turnBuf.WriteString(v + "\n")
						out.HasToolResultInCurrentTurn = false
						out.ToolResultsInCurrentTurn = nil
					}
				}
			case []any:
				var plainParts []string
				sawToolRes := false
				for _, elem := range v {
					obj, ok := elem.(map[string]any)
					if !ok {
						continue
					}
					switch obj["type"] {
					case "tool_result":
						sawToolRes = true
						resTxt := extractAnyContentText(obj["content"])
						fullBuf.WriteString(resTxt + "\n")
						out.HasToolResultInCurrentTurn = true
						out.ToolResultsInCurrentTurn = append(out.ToolResultsInCurrentTurn, resTxt)
						turnBuf.WriteString(resTxt + "\n")
					case "text":
						if t, _ := obj["text"].(string); t != "" {
							plainParts = append(plainParts, t)
						}
					}
				}
				if len(plainParts) > 0 {
					joined := strings.Join(plainParts, "\n")
					fullBuf.WriteString(joined + "\n")
					if !sawToolRes && !(out.HasToolResultInCurrentTurn && strings.Contains(joined, "STEER_DIRECTIVE")) {
						out.CurrentPrompt = joined
						turnBuf.Reset()
						out.HasToolResultInCurrentTurn = false
						out.ToolResultsInCurrentTurn = nil
					}
					turnBuf.WriteString(joined + "\n")
				}
			}
		} else {
			fullBuf.WriteString(extractAnyContentText(m.Content) + "\n")
		}
	}
	out.FullTranscript = fullBuf.String()
	out.CurrentTurnText = turnBuf.String()
	return out
}

func extractAnyContentText(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, item := range c {
			if obj, ok := item.(map[string]any); ok {
				if t, ok2 := obj["text"].(string); ok2 && t != "" {
					parts = append(parts, t)
				} else if t2, ok2 := obj["content"].(string); ok2 && t2 != "" {
					parts = append(parts, t2)
				}
			} else if s, ok := item.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if t, ok := c["text"].(string); ok {
			return t
		}
		b, _ := json.Marshal(c)
		return string(b)
	default:
		return ""
	}
}

// --- SSE writers for all 3 provider wire formats ---

func writeChatCompletionsSSE(w http.ResponseWriter, obs RequestObservation, plan responsePlan) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	id := fmt.Sprintf("chatcmpl-replay-%d", obs.Seq)
	if plan.ToolName != "" {
		argsBytes, _ := json.Marshal(plan.ToolArgs)
		c1, _ := json.Marshal(map[string]any{
			"id": id, "object": "chat.completion.chunk", "model": obs.Model,
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"index": 0,
						"id":    plan.ToolCallID,
						"type":  "function",
						"function": map[string]any{
							"name":      plan.ToolName,
							"arguments": string(argsBytes),
						},
					}},
				},
				"finish_reason": nil,
			}},
		})
		c2, _ := json.Marshal(map[string]any{
			"id": id, "object": "chat.completion.chunk", "model": obs.Model,
			"choices": []map[string]any{{
				"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls",
			}},
			"usage": map[string]any{
				"prompt_tokens":         obs.PromptTokens,
				"completion_tokens":     obs.OutputTokens,
				"prompt_tokens_details": map[string]int{"cached_tokens": obs.CachedTokens},
			},
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", c1, c2)
	} else {
		c1, _ := json.Marshal(map[string]any{
			"id": id, "object": "chat.completion.chunk", "model": obs.Model,
			"choices": []map[string]any{{
				"index":         0,
				"delta":         map[string]any{"role": "assistant", "content": plan.Text},
				"finish_reason": nil,
			}},
		})
		c2, _ := json.Marshal(map[string]any{
			"id": id, "object": "chat.completion.chunk", "model": obs.Model,
			"choices": []map[string]any{{
				"index": 0, "delta": map[string]any{}, "finish_reason": "stop",
			}},
			"usage": map[string]any{
				"prompt_tokens":         obs.PromptTokens,
				"completion_tokens":     obs.OutputTokens,
				"prompt_tokens_details": map[string]int{"cached_tokens": obs.CachedTokens},
			},
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", c1, c2)
	}
	if flusher != nil {
		flusher.Flush()
	}
}

func writeResponsesSSE(w http.ResponseWriter, obs RequestObservation, plan responsePlan) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	respID := fmt.Sprintf("resp_replay_%d", obs.Seq)
	itemID := fmt.Sprintf("item_replay_%d", obs.Seq)
	usageObj := map[string]any{
		"input_tokens":         obs.PromptTokens,
		"input_tokens_details": map[string]any{"cached_tokens": obs.CachedTokens},
		"output_tokens":        obs.OutputTokens,
		"total_tokens":         obs.PromptTokens + obs.OutputTokens,
	}

	emit := func(name string, payload any) {
		b, _ := json.Marshal(payload)
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, b)
		if flusher != nil {
			flusher.Flush()
		}
	}

	emit("response.created", map[string]any{"type": "response.created", "response": map[string]any{"id": respID, "status": "in_progress"}})
	if plan.ToolName != "" {
		argsBytes, _ := json.Marshal(plan.ToolArgs)
		argsStr := string(argsBytes)
		fcItem := map[string]any{
			"id": itemID, "type": "function_call", "call_id": plan.ToolCallID,
			"name": plan.ToolName, "arguments": argsStr, "status": "completed",
		}
		emit("response.output_item.added", map[string]any{"type": "response.output_item.added", "output_index": 0, "item": map[string]any{"id": itemID, "type": "function_call", "call_id": plan.ToolCallID, "name": plan.ToolName, "arguments": "", "status": "in_progress"}})
		emit("response.function_call_arguments.delta", map[string]any{"type": "response.function_call_arguments.delta", "item_id": itemID, "output_index": 0, "delta": argsStr})
		emit("response.function_call_arguments.done", map[string]any{"type": "response.function_call_arguments.done", "item_id": itemID, "output_index": 0, "arguments": argsStr})
		emit("response.output_item.done", map[string]any{"type": "response.output_item.done", "output_index": 0, "item": fcItem})
		emit("response.completed", map[string]any{"type": "response.completed", "response": map[string]any{"id": respID, "status": "completed", "output": []any{fcItem}, "usage": usageObj}})
	} else {
		msgItem := map[string]any{
			"id": itemID, "type": "message", "role": "assistant", "status": "completed",
			"content": []map[string]any{{"type": "output_text", "text": plan.Text}},
		}
		emit("response.output_item.added", map[string]any{"type": "response.output_item.added", "output_index": 0, "item": map[string]any{"id": itemID, "type": "message", "role": "assistant", "status": "in_progress", "content": []any{}}})
		emit("response.content_part.added", map[string]any{"type": "response.content_part.added", "item_id": itemID, "output_index": 0, "content_index": 0, "part": map[string]any{"type": "output_text", "text": ""}})
		emit("response.output_text.delta", map[string]any{"type": "response.output_text.delta", "item_id": itemID, "output_index": 0, "content_index": 0, "delta": plan.Text})
		emit("response.output_text.done", map[string]any{"type": "response.output_text.done", "item_id": itemID, "output_index": 0, "content_index": 0, "text": plan.Text})
		emit("response.content_part.done", map[string]any{"type": "response.content_part.done", "item_id": itemID, "output_index": 0, "content_index": 0, "part": map[string]any{"type": "output_text", "text": plan.Text}})
		emit("response.output_item.done", map[string]any{"type": "response.output_item.done", "output_index": 0, "item": msgItem})
		emit("response.completed", map[string]any{"type": "response.completed", "response": map[string]any{"id": respID, "status": "completed", "output": []any{msgItem}, "usage": usageObj}})
	}
}

func writeAnthropicMessagesSSE(w http.ResponseWriter, obs RequestObservation, plan responsePlan) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	msgID := fmt.Sprintf("msg_replay_%d", obs.Seq)
	uncached := obs.PromptTokens - obs.CachedTokens
	if uncached < 0 {
		uncached = 0
	}
	cacheCreate := 0
	if obs.CachedTokens == 0 && obs.PromptTokens > 0 {
		cacheCreate = obs.PromptTokens - 100
		uncached = 100
	}

	emit := func(name string, payload any) {
		b, _ := json.Marshal(payload)
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, b)
		if flusher != nil {
			flusher.Flush()
		}
	}

	emit("message_start", map[string]any{
		"type": "message_start",
		"message": map[string]any{
			"id": msgID, "type": "message", "role": "assistant", "model": obs.Model, "content": []any{},
			"stop_reason": nil, "stop_sequence": nil,
			"usage": map[string]any{
				"input_tokens":                uncached,
				"cache_creation_input_tokens": cacheCreate,
				"cache_read_input_tokens":     obs.CachedTokens,
				"output_tokens":               1,
			},
		},
	})

	if plan.ToolName != "" {
		argsBytes, _ := json.Marshal(plan.ToolArgs)
		emit("content_block_start", map[string]any{
			"type": "content_block_start", "index": 0,
			"content_block": map[string]any{"type": "tool_use", "id": plan.ToolCallID, "name": plan.ToolName, "input": map[string]any{}},
		})
		emit("content_block_delta", map[string]any{
			"type": "content_block_delta", "index": 0,
			"delta": map[string]any{"type": "input_json_delta", "partial_json": string(argsBytes)},
		})
		emit("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		emit("message_delta", map[string]any{
			"type":  "message_delta",
			"delta": map[string]any{"stop_reason": "tool_use", "stop_sequence": nil},
			"usage": map[string]any{"output_tokens": obs.OutputTokens},
		})
	} else {
		emit("content_block_start", map[string]any{
			"type": "content_block_start", "index": 0,
			"content_block": map[string]any{"type": "text", "text": ""},
		})
		emit("content_block_delta", map[string]any{
			"type": "content_block_delta", "index": 0,
			"delta": map[string]any{"type": "text_delta", "text": plan.Text},
		})
		emit("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		emit("message_delta", map[string]any{
			"type":  "message_delta",
			"delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil},
			"usage": map[string]any{"output_tokens": obs.OutputTokens},
		})
	}
	emit("message_stop", map[string]any{"type": "message_stop"})
}

// --- Record & Live proxy + Cassette scrubbing ---

var sensitiveHeaderNames = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"x-api-key":           true,
	"api-key":             true,
	"cookie":              true,
	"set-cookie":          true,
	"x-auth-token":        true,
}

var secretTokenRE = regexp.MustCompile(`(?i)(Bearer\s+[A-Za-z0-9._~+/=-]+|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{6,}|AIza[A-Za-z0-9_-]{10,}|gh[po]_[A-Za-z0-9]{10,})`)

// ScrubHeaders removes all auth/cookie/secret headers and redacts token patterns from remaining values.
func ScrubHeaders(h http.Header) map[string]string {
	out := make(map[string]string)
	for k, vals := range h {
		if sensitiveHeaderNames[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		joined := strings.Join(vals, ", ")
		out[k] = ScrubSecrets(joined)
	}
	return out
}

// ScrubSecrets redacts bearer tokens and API key strings before writing cassettes to disk.
func ScrubSecrets(s string) string {
	return secretTokenRE.ReplaceAllString(s, "[REDACTED]")
}

func (s *Server) proxyRequest(w http.ResponseWriter, r *http.Request, rawBody []byte) {
	upstream := strings.TrimRight(strings.TrimSpace(s.cfg.UpstreamURL), "/")
	if upstream == "" {
		http.Error(w, "replaymodel: upstream URL is required in record/live mode", http.StatusBadGateway)
		return
	}
	// Avoid double /v1 if upstream already ends with /v1 and r.URL.Path starts with /v1.
	targetPath := r.URL.Path
	if strings.HasSuffix(upstream, "/v1") && strings.HasPrefix(targetPath, "/v1/") {
		targetPath = strings.TrimPrefix(targetPath, "/v1")
	}
	targetURL := upstream + targetPath
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}

	var bodyReader io.Reader
	if rawBody != nil {
		bodyReader = bytes.NewReader(rawBody)
	} else if r.Body != nil {
		rawBody, _ = io.ReadAll(io.LimitReader(r.Body, 4<<20))
		bodyReader = bytes.NewReader(rawBody)
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bodyReader)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vals {
			upReq.Header.Add(k, v)
		}
	}

	resp, err := s.httpClient.Do(upReq)
	if err != nil {
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		http.Error(w, "read upstream response: "+err.Error(), http.StatusBadGateway)
		return
	}

	if s.cfg.Mode == ModeRecord && strings.TrimSpace(s.cfg.CassetteDir) != "" {
		s.saveCassette(r, rawBody, resp.StatusCode, resp.Header, respBytes)
	}

	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBytes)
}

func (s *Server) saveCassette(r *http.Request, reqBody []byte, status int, respHeaders http.Header, respBody []byte) {
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()

	scrubToken := func(v string) string {
		out := ScrubSecrets(v)
		if s.authToken != "" {
			out = strings.ReplaceAll(out, s.authToken, "[REDACTED]")
		}
		return out
	}
	rec := CassetteRecord{
		Seq:             seq,
		RecordedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		Method:          r.Method,
		Path:            r.URL.Path,
		RequestHash:     sha256Hex(r.URL.Path + "\n" + scrubToken(string(reqBody))),
		RequestHeaders:  ScrubHeaders(r.Header),
		RequestBody:     scrubToken(string(reqBody)),
		StatusCode:      status,
		ResponseHeaders: ScrubHeaders(respHeaders),
		ResponseBody:    scrubToken(string(respBody)),
	}

	if err := os.MkdirAll(s.cfg.CassetteDir, 0o700); err != nil {
		return
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return
	}
	name := fmt.Sprintf("%04d_%s.json", seq, sanitizePathSegment(r.URL.Path))
	_ = os.WriteFile(filepath.Join(s.cfg.CassetteDir, name), b, 0o600)
}

func (s *Server) loadCassettes(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var rec CassetteRecord
		if json.Unmarshal(b, &rec) == nil && rec.Path != "" {
			s.cassettes[rec.Path] = append(s.cassettes[rec.Path], rec)
		}
	}
	return nil
}

func (s *Server) tryServeCassette(w http.ResponseWriter, path string, rawBody []byte) bool {
	s.mu.Lock()
	list := s.cassettes[path]
	if len(list) == 0 {
		s.mu.Unlock()
		return false
	}
	reqHash := sha256Hex(path + "\n" + ScrubSecrets(string(rawBody)))
	var picked *CassetteRecord
	for i := range list {
		if list[i].RequestHash == reqHash {
			picked = &list[i]
			break
		}
	}
	if picked == nil {
		idx := s.cassetteIdx[path]
		if idx < len(list) {
			picked = &list[idx]
			s.cassetteIdx[path] = idx + 1
		}
	}
	s.mu.Unlock()
	if picked == nil {
		return false
	}
	for k, v := range picked.ResponseHeaders {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		w.Header().Set(k, v)
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "text/event-stream")
	}
	status := picked.StatusCode
	if status <= 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, picked.ResponseBody)
	return true
}

func sanitizePathSegment(p string) string {
	p = strings.Trim(p, "/")
	p = strings.ReplaceAll(p, "/", "_")
	if p == "" {
		return "root"
	}
	return p
}
