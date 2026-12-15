package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type cliConfig struct {
	printMode            bool
	inputFormat          string
	outputFormat         string
	verbose              bool
	replayUserMessages   bool
	permissionPromptTool string
	permissionMode       string
	sessionID            string
	resumeID             string
	forkSession          bool
	name                 string
	model                string
	strictMCPConfig      bool
	mcpConfig            string
	settingSources       string
	hasSettingSources    bool
	settings             string
	disableSlashCommands bool
	bare                 bool
	showVersion          bool
	allowedTools         []string
	disallowedTools      []string
	positionalPrompts    []string
}

type sessionState struct {
	SessionID          string   `json:"session_id"`
	Name               string   `json:"name,omitempty"`
	Model              string   `json:"model,omitempty"`
	Turns              []string `json:"turns"`
	CompactedFacts     []string `json:"compacted_facts,omitempty"`
	TotalCostUSD       float64  `json:"total_cost_usd"`
	TotalDurationAPIMS int64    `json:"total_duration_api_ms"`
}

func canonicalClaudeTool(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bash", "shell", "execute":
		return "bash"
	case "edit", "patch":
		return "edit"
	default:
		return strings.ToLower(strings.TrimSpace(name))
	}
}

func splitToolFlags(raw []string) []string {
	var out []string
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			if c := canonicalClaudeTool(part); c != "" {
				out = append(out, c)
			}
		}
	}
	return out
}

func isClaudeToolAllowed(cfg cliConfig, toolName string) bool {
	canon := canonicalClaudeTool(toolName)
	for _, d := range splitToolFlags(cfg.disallowedTools) {
		if d == "*" || d == canon {
			return false
		}
	}
	allowed := splitToolFlags(cfg.allowedTools)
	if len(allowed) > 0 {
		for _, a := range allowed {
			if a == "*" || a == canon {
				return true
			}
		}
		return false
	}
	return true
}

func isClaudeMCPAllowed(cfg cliConfig, srv string) bool {
	if strings.TrimSpace(cfg.mcpConfig) == "" {
		return !cfg.strictMCPConfig
	}
	var doc struct {
		MCPServers map[string]map[string]any `json:"mcpServers"`
	}
	if json.Unmarshal([]byte(cfg.mcpConfig), &doc) != nil {
		return false
	}
	entry, ok := doc.MCPServers[srv]
	if !ok {
		return false
	}
	if en, ok2 := entry["enabled"].(bool); ok2 && !en {
		return false
	}
	if dis, ok2 := entry["disabled"].(bool); ok2 && dis {
		return false
	}
	return true
}

func isClaudePathDenied(cfg cliConfig, toolName, targetPath string) bool {
	if strings.TrimSpace(cfg.settings) == "" || strings.TrimSpace(targetPath) == "" {
		return false
	}
	var doc struct {
		Permissions struct {
			Deny []string `json:"deny"`
		} `json:"permissions"`
	}
	if json.Unmarshal([]byte(cfg.settings), &doc) != nil || len(doc.Permissions.Deny) == 0 {
		return false
	}
	canonTool := canonicalClaudeTool(toolName)
	cwd, _ := os.Getwd()

	normTarget := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(targetPath)), "./")
	cands := []string{normTarget}
	if cwd != "" {
		if filepath.IsAbs(targetPath) {
			if rel, err := filepath.Rel(cwd, targetPath); err == nil {
				cands = append(cands, strings.TrimPrefix(filepath.ToSlash(filepath.Clean(rel)), "./"))
			}
		} else {
			cands = append(cands, filepath.ToSlash(filepath.Join(cwd, normTarget)))
		}
	}

	for _, rule := range doc.Permissions.Deny {
		rule = strings.TrimSpace(rule)
		openIdx := strings.IndexByte(rule, '(')
		closeIdx := strings.LastIndexByte(rule, ')')
		if openIdx <= 0 || closeIdx <= openIdx {
			continue
		}
		ruleTool := canonicalClaudeTool(rule[:openIdx])
		if ruleTool != canonTool {
			continue
		}
		pat := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rule[openIdx+1:closeIdx])), "./")
		if pat == "" {
			continue
		}
		for _, c := range cands {
			if matchClaudeGlob(pat, c) {
				return true
			}
			if strings.HasPrefix(pat, "**/") && matchClaudeGlob(strings.TrimPrefix(pat, "**/"), c) {
				return true
			}
		}
	}
	return false
}

func matchClaudeGlob(pattern, value string) bool {
	if pattern == "*" || pattern == "**" {
		return true
	}
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		if value == prefix || strings.HasPrefix(value, prefix+"/") {
			return true
		}
	}
	p := strings.ToLower(pattern)
	s := strings.ToLower(value)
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

func firstPromptToken(s string) string {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return ""
	}
	return strings.TrimRight(fields[0], ".,;)")
}

type invocationLog struct {
	Timestamp            string   `json:"timestamp"`
	PID                  int      `json:"pid"`
	Args                 []string `json:"args"`
	PrintMode            bool     `json:"print_mode"`
	DisableSlashCommands bool     `json:"disable_slash_commands"`
	SessionID            string   `json:"session_id,omitempty"`
	ResumeID             string   `json:"resume_id,omitempty"`
	ForkSession          bool     `json:"fork_session"`
	TMUX                 string   `json:"tmux,omitempty"`
	TMUXPane             string   `json:"tmux_pane,omitempty"`
	ClaudeCode           string   `json:"claudecode,omitempty"`
}

func parseArgs(args []string) (cliConfig, error) {
	var cfg cliConfig
	cfg.model = "claude-haiku-4-5"
	for i := 0; i < len(args); i++ {
		a := args[i]
		nextVal := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %s requires a value", a)
			}
			i++
			return args[i], nil
		}
		switch a {
		case "-p", "--print":
			cfg.printMode = true
		case "--verbose":
			cfg.verbose = true
		case "--replay-user-messages":
			cfg.replayUserMessages = true
		case "--fork-session":
			cfg.forkSession = true
		case "--strict-mcp-config":
			cfg.strictMCPConfig = true
		case "--disable-slash-commands":
			cfg.disableSlashCommands = true
		case "--bare":
			cfg.bare = true
		case "--version", "-v":
			cfg.showVersion = true
		case "--input-format":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.inputFormat = v
		case "--output-format":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.outputFormat = v
		case "--permission-prompt-tool":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.permissionPromptTool = v
		case "--permission-mode":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.permissionMode = v
		case "--session-id":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.sessionID = v
		case "--resume":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.resumeID = v
		case "--name":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.name = v
		case "--model":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.model = v
		case "--mcp-config":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.mcpConfig = v
		case "--setting-sources":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.settingSources = v
			cfg.hasSettingSources = true
		case "--settings":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.settings = v
		case "--allowedTools":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.allowedTools = append(cfg.allowedTools, v)
		case "--disallowedTools":
			v, err := nextVal()
			if err != nil {
				return cfg, err
			}
			cfg.disallowedTools = append(cfg.disallowedTools, v)
		default:
			if strings.HasPrefix(a, "-") {
				// Ignore unknown flags gracefully unless --bare.
				continue
			}
			cfg.positionalPrompts = append(cfg.positionalPrompts, a)
		}
	}
	return cfg, nil
}

func stateFilePath(stateDir, sid string) string {
	safe := strings.ReplaceAll(sid, "/", "_")
	return filepath.Join(stateDir, "session_"+safe+".json")
}

func loadState(stateDir, sid string) (sessionState, bool) {
	if stateDir == "" || sid == "" {
		return sessionState{SessionID: sid}, false
	}
	b, err := os.ReadFile(stateFilePath(stateDir, sid))
	if err != nil {
		return sessionState{SessionID: sid}, false
	}
	var st sessionState
	if json.Unmarshal(b, &st) != nil {
		return sessionState{SessionID: sid}, false
	}
	if st.SessionID == "" {
		st.SessionID = sid
	}
	return st, true
}

func saveState(stateDir string, st sessionState) {
	if stateDir == "" || st.SessionID == "" {
		return
	}
	_ = os.MkdirAll(stateDir, 0o700)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := stateFilePath(stateDir, st.SessionID) + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, stateFilePath(stateDir, st.SessionID))
	}
}

func recordInvocation(stateDir string, cfg cliConfig, rawArgs []string) {
	if stateDir == "" {
		return
	}
	_ = os.MkdirAll(stateDir, 0o700)
	rec := invocationLog{
		Timestamp:            time.Now().UTC().Format(time.RFC3339Nano),
		PID:                  os.Getpid(),
		Args:                 rawArgs,
		PrintMode:            cfg.printMode,
		DisableSlashCommands: cfg.disableSlashCommands,
		SessionID:            cfg.sessionID,
		ResumeID:             cfg.resumeID,
		ForkSession:          cfg.forkSession,
		TMUX:                 os.Getenv("TMUX"),
		TMUXPane:             os.Getenv("TMUX_PANE"),
		ClaudeCode:           os.Getenv("CLAUDECODE"),
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(stateDir, "invocations.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

type emitter struct {
	mu sync.Mutex
	w  io.Writer
}

func (e *emitter) send(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, _ = e.w.Write(append(b, '\n'))
}

type inboundFrame struct {
	Type      string          `json:"type"`
	RequestID string          `json:"request_id,omitempty"`
	Message   json.RawMessage `json:"message,omitempty"`
	Request   json.RawMessage `json:"request,omitempty"`
	Response  json.RawMessage `json:"response,omitempty"`
}

func extractUserContent(msgRaw json.RawMessage) string {
	var m struct {
		Role    string `json:"role"`
		Content any    `json:"content"`
	}
	if json.Unmarshal(msgRaw, &m) != nil {
		return ""
	}
	switch v := m.Content.(type) {
	case string:
		return v
	case []any:
		var parts []string
		for _, item := range v {
			if obj, ok := item.(map[string]any); ok {
				if txt, ok := obj["text"].(string); ok {
					parts = append(parts, txt)
				}
			}
		}
		return strings.Join(parts, "\n")
	default:
		return ""
	}
}

func parseDirectiveInt(s, prefix string, def int) int {
	idx := strings.Index(s, prefix)
	if idx < 0 {
		return def
	}
	rest := s[idx+len(prefix):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return def
	}
	n, err := strconv.Atoi(rest[:end])
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func main() {
	rawArgs := os.Args[1:]
	cfg, err := parseArgs(rawArgs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if cfg.showVersion {
		fmt.Println("fake-claude/2.1.0 (replay)")
		return
	}
	stateDir := os.Getenv("FAKE_CLAUDE_STATE_DIR")
	recordInvocation(stateDir, cfg, rawArgs)

	// Guard against --bare (fails under OAuth login in real Claude Code).
	if cfg.bare {
		fmt.Fprintln(os.Stderr, "Not logged in: --bare is not supported with OAuth")
		os.Exit(1)
	}

	// Real Claude Code requires --verbose when using -p with --output-format stream-json.
	if cfg.printMode && cfg.outputFormat == "stream-json" && !cfg.verbose {
		fmt.Fprintln(os.Stderr, "Error: When using --print, --output-format=stream-json requires --verbose")
		os.Exit(1)
	}

	// Interactive PTY mode (no -p).
	if !cfg.printMode {
		runInteractive(stateDir, cfg)
		return
	}

	// Fork mode (one-shot --resume <src> --fork-session [--session-id <dst>]).
	if cfg.forkSession {
		runFork(stateDir, cfg)
		return
	}

	// One-shot -p mode (no --input-format stream-json).
	if cfg.inputFormat != "stream-json" {
		runOneShot(stateDir, cfg)
		return
	}

	// Long-lived stream-json mode.
	runStreamJSON(stateDir, cfg)
}

func runInteractive(stateDir string, cfg cliConfig) {
	sid := cfg.resumeID
	if sid == "" {
		sid = cfg.sessionID
	}
	if sid == "" {
		sid = fmt.Sprintf("interactive-%d", time.Now().UnixNano())
	}
	st, _ := loadState(stateDir, sid)
	st.SessionID = sid
	if cfg.model != "" {
		st.Model = cfg.model
	}

	fmt.Fprintf(os.Stdout, "fake-claude interactive session=%s slash_disabled=%v\n", sid, cfg.disableSlashCommands)

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "/exit" {
			break
		}
		if line != "" {
			st.Turns = append(st.Turns, "interactive:"+line)
			fmt.Fprintf(os.Stdout, "interactive-reply: %s\n", line)
		}
	}
	saveState(stateDir, st)
}

func runFork(stateDir string, cfg cliConfig) {
	if cfg.resumeID == "" {
		fmt.Fprintln(os.Stderr, "Error: --fork-session requires --resume <source_id>")
		os.Exit(1)
	}
	src, _ := loadState(stateDir, cfg.resumeID)
	targetID := cfg.sessionID
	if targetID == "" {
		targetID = fmt.Sprintf("fork-%d", time.Now().UnixNano())
	}
	dst := sessionState{
		SessionID:          targetID,
		Name:               cfg.name,
		Model:              cfg.model,
		Turns:              append([]string(nil), src.Turns...),
		TotalCostUSD:       src.TotalCostUSD,
		TotalDurationAPIMS: src.TotalDurationAPIMS,
	}
	prompt := strings.Join(cfg.positionalPrompts, " ")
	if prompt != "" {
		dst.Turns = append(dst.Turns, prompt)
	}
	dst.TotalCostUSD += 0.000400
	dst.TotalDurationAPIMS += 120
	saveState(stateDir, dst)

	out := &emitter{w: os.Stdout}
	out.send(map[string]any{
		"type":       "system",
		"subtype":    "init",
		"session_id": targetID,
		"model":      cfg.model,
	})
	out.send(map[string]any{
		"type":            "result",
		"subtype":         "success",
		"is_error":        false,
		"result":          "FORKED:" + targetID,
		"session_id":      targetID,
		"duration_ms":     150,
		"duration_api_ms": dst.TotalDurationAPIMS,
		"total_cost_usd":  dst.TotalCostUSD,
		"usage": map[string]any{
			"input_tokens":                100,
			"output_tokens":               20,
			"cache_read_input_tokens":     800,
			"cache_creation_input_tokens": 50,
		},
		"modelUsage": map[string]any{
			cfg.model: map[string]any{"inputTokens": 100, "outputTokens": 20},
		},
	})
}

func runOneShot(stateDir string, cfg cliConfig) {
	sid := cfg.resumeID
	if sid == "" {
		sid = cfg.sessionID
	}
	if sid == "" {
		sid = fmt.Sprintf("oneshot-%d", time.Now().UnixNano())
	}
	st, _ := loadState(stateDir, sid)
	st.SessionID = sid
	prompt := strings.Join(cfg.positionalPrompts, " ")
	st.Turns = append(st.Turns, prompt)
	st.TotalCostUSD += 0.001000
	st.TotalDurationAPIMS += 200
	saveState(stateDir, st)

	out := &emitter{w: os.Stdout}
	out.send(map[string]any{
		"type":       "system",
		"subtype":    "init",
		"session_id": sid,
		"model":      cfg.model,
	})
	out.send(map[string]any{
		"type":            "result",
		"subtype":         "success",
		"is_error":        false,
		"result":          "OK: " + prompt,
		"session_id":      sid,
		"duration_ms":     220,
		"duration_api_ms": st.TotalDurationAPIMS,
		"total_cost_usd":  st.TotalCostUSD,
	})
}

func runStreamJSON(stateDir string, cfg cliConfig) {
	sid := cfg.resumeID
	resumed := cfg.resumeID != ""
	if sid == "" {
		sid = cfg.sessionID
	}
	if sid == "" {
		sid = fmt.Sprintf("stream-%d", time.Now().UnixNano())
	}
	st, _ := loadState(stateDir, sid)
	st.SessionID = sid
	if cfg.name != "" {
		st.Name = cfg.name
	}
	if cfg.model != "" {
		st.Model = cfg.model
	}

	out := &emitter{w: os.Stdout}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	userCh := make(chan string, 16)
	interruptCh := make(chan string, 16)
	permRespCh := make(chan struct {
		reqID    string
		behavior string
		message  string
	}, 16)
	eofCh := make(chan struct{})

	// Read stdin NDJSON asynchronously using bufio.Reader (no 64KB scanner cap).
	go func() {
		defer close(eofCh)
		r := bufio.NewReaderSize(os.Stdin, 64*1024)
		for {
			line, err := r.ReadBytes('\n')
			if len(line) > 0 {
				trimmed := strings.TrimSpace(string(line))
				if trimmed != "" {
					var f inboundFrame
					if json.Unmarshal([]byte(trimmed), &f) == nil {
						switch f.Type {
						case "user":
							userCh <- extractUserContent(f.Message)
						case "control_request":
							var req struct {
								Subtype string `json:"subtype"`
							}
							if json.Unmarshal(f.Request, &req) == nil && req.Subtype == "interrupt" {
								interruptCh <- f.RequestID
							}
						case "control_response":
							var resp struct {
								Subtype   string `json:"subtype"`
								RequestID string `json:"request_id"`
								Response  struct {
									Behavior string `json:"behavior"`
									Message  string `json:"message"`
								} `json:"response"`
							}
							if json.Unmarshal(f.Response, &resp) == nil {
								permRespCh <- struct {
									reqID    string
									behavior string
									message  string
								}{
									reqID:    resp.RequestID,
									behavior: resp.Response.Behavior,
									message:  resp.Response.Message,
								}
							}
						}
					}
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					return
				}
				return
			}
		}
	}()

	initEmitted := false
	emitInit := func() {
		if initEmitted {
			return
		}
		initEmitted = true
		cwd, _ := os.Getwd()
		out.send(map[string]any{
			"type":           "system",
			"subtype":        "init",
			"session_id":     sid,
			"model":          cfg.model,
			"cwd":            cwd,
			"permissionMode": cfg.permissionMode,
			"resumed":        resumed,
		})
	}

	turnCounter := 0
	for {
		select {
		case <-sigCh:
			saveState(stateDir, st)
			os.Exit(0)
		case reqID := <-interruptCh:
			// Interrupt while idle: ack immediately.
			out.send(map[string]any{
				"type": "control_response",
				"response": map[string]any{
					"subtype":    "success",
					"request_id": reqID,
				},
			})
		case prompt := <-userCh:
			turnCounter++
			emitInit()
			if cfg.replayUserMessages {
				out.send(map[string]any{
					"type":       "user",
					"session_id": sid,
					"message":    map[string]any{"role": "user", "content": prompt},
				})
			}

			// Optional workspace file write before handling turn directives (used by crash-recovery tests).
			if idx := strings.Index(prompt, "WRITE_FILE:"); idx >= 0 {
				rel := firstPromptToken(prompt[idx+len("WRITE_FILE:"):])
				if rel != "" && !filepath.IsAbs(rel) && !strings.Contains(rel, "..") {
					_ = os.MkdirAll(filepath.Dir(rel), 0o755)
					_ = os.WriteFile(rel, []byte(fmt.Sprintf("written by fake-claude turn %d\n", turnCounter)), 0o644)
				}
			}

			// Crash simulation before result.
			if strings.Contains(prompt, "CRASH_NOW") {
				out.send(map[string]any{
					"type":       "assistant",
					"session_id": sid,
					"message": map[string]any{
						"id":    fmt.Sprintf("msg_%d", turnCounter),
						"role":  "assistant",
						"model": cfg.model,
						"content": []any{
							map[string]any{"type": "tool_use", "id": "tu_crash", "name": "Bash", "input": map[string]any{"command": "exit 137"}},
						},
					},
				})
				os.Exit(137)
			}

			// Cost reset simulation: fresh process reporting from zero!
			if strings.Contains(prompt, "COST_RESET") {
				st.TotalCostUSD = 0
				st.TotalDurationAPIMS = 0
			}

			// Unknown native frame test.
			if strings.Contains(prompt, "UNKNOWN_EVENT") {
				out.send(map[string]any{
					"type":       "custom_native_telemetry",
					"session_id": sid,
					"detail":     "opaque-value",
					"count":      42,
				})
			}

			// Huge line test (>64KB to prove bufio.Reader 16MB ceiling).
			if strings.Contains(prompt, "HUGE_LINE:") {
				sz := parseDirectiveInt(prompt, "HUGE_LINE:", 131072)
				out.send(map[string]any{
					"type":       "assistant",
					"session_id": sid,
					"message": map[string]any{
						"id":    fmt.Sprintf("msg_huge_%d", turnCounter),
						"role":  "assistant",
						"model": cfg.model,
						"content": []any{
							map[string]any{"type": "text", "text": strings.Repeat("H", sz)},
						},
					},
				})
			}

			// Interrupt wait (acks control_request interrupt and stays alive!).
			if strings.Contains(prompt, "INTERRUPT_WAIT") {
				out.send(map[string]any{
					"type":       "assistant",
					"session_id": sid,
					"message": map[string]any{
						"id":    fmt.Sprintf("msg_int_%d", turnCounter),
						"role":  "assistant",
						"model": cfg.model,
						"content": []any{
							map[string]any{"type": "tool_use", "id": "tu_sleep", "name": "Bash", "input": map[string]any{"command": "sleep 10"}},
						},
					},
				})
				timer := time.NewTimer(10 * time.Second)
				select {
				case reqID := <-interruptCh:
					timer.Stop()
					out.send(map[string]any{
						"type": "control_response",
						"response": map[string]any{
							"subtype":    "success",
							"request_id": reqID,
						},
					})
					st.TotalCostUSD += 0.000300
					st.TotalDurationAPIMS += 150
					saveState(stateDir, st)
					out.send(map[string]any{
						"type":            "result",
						"subtype":         "error_during_execution",
						"is_error":        true,
						"result":          "Interrupted by control_request",
						"session_id":      sid,
						"duration_ms":     180,
						"duration_api_ms": st.TotalDurationAPIMS,
						"total_cost_usd":  st.TotalCostUSD,
						"usage": map[string]any{
							"input_tokens":            50,
							"output_tokens":           15,
							"cache_read_input_tokens": 500,
						},
						"modelUsage": map[string]any{
							cfg.model: map[string]any{"inputTokens": 50, "outputTokens": 15},
						},
					})
				case <-sigCh:
					timer.Stop()
					saveState(stateDir, st)
					os.Exit(0)
				case <-timer.C:
					out.send(map[string]any{
						"type":       "result",
						"subtype":    "success",
						"is_error":   false,
						"result":     "INTERRUPT_TIMEOUT",
						"session_id": sid,
					})
				}
				continue
			}

			// Hung interrupt test: intentionally ignores control_request interrupt until SIGINT kills it.
			if strings.Contains(prompt, "HANG_INTERRUPT") {
				out.send(map[string]any{
					"type":       "assistant",
					"session_id": sid,
					"message": map[string]any{
						"id":    fmt.Sprintf("msg_hang_%d", turnCounter),
						"role":  "assistant",
						"model": cfg.model,
						"content": []any{
							map[string]any{"type": "tool_use", "id": "tu_hang", "name": "Bash", "input": map[string]any{"command": "sleep 60"}},
						},
					},
				})
				for {
					select {
					case <-interruptCh:
						// Deliberately do NOT ack so adapter escalates to SIGINT.
					case <-sigCh:
						saveState(stateDir, st)
						os.Exit(0)
					case <-eofCh:
						saveState(stateDir, st)
						os.Exit(0)
					}
				}
			}

			// Host-mediated permission prompt (can_use_tool).
			if strings.Contains(prompt, "ASK_PERM") {
				reqID := fmt.Sprintf("perm_%d", turnCounter)
				toolInput := map[string]any{"command": "echo PERM_OK"}
				out.send(map[string]any{
					"type":       "assistant",
					"session_id": sid,
					"message": map[string]any{
						"id":    fmt.Sprintf("msg_perm_%d", turnCounter),
						"role":  "assistant",
						"model": cfg.model,
						"content": []any{
							map[string]any{"type": "tool_use", "id": "tu_perm", "name": "Bash", "input": toolInput},
						},
					},
				})
				out.send(map[string]any{
					"type":       "control_request",
					"request_id": reqID,
					"request": map[string]any{
						"subtype":   "can_use_tool",
						"tool_name": "Bash",
						"input":     toolInput,
					},
				})
				select {
				case pr := <-permRespCh:
					var replyText string
					var denials []any
					if pr.behavior == "allow" {
						replyText = "PERM_APPROVED: executed Bash"
						out.send(map[string]any{
							"type":       "user",
							"session_id": sid,
							"message": map[string]any{
								"role": "user",
								"content": []any{
									map[string]any{"type": "tool_result", "tool_use_id": "tu_perm", "content": "PERM_OK"},
								},
							},
						})
					} else {
						replyText = "PERM_DENIED: " + pr.message
						denials = []any{map[string]any{"tool_name": "Bash", "message": pr.message}}
						out.send(map[string]any{
							"type":       "user",
							"session_id": sid,
							"message": map[string]any{
								"role": "user",
								"content": []any{
									map[string]any{"type": "tool_result", "tool_use_id": "tu_perm", "is_error": true, "content": pr.message},
								},
							},
						})
					}
					st.Turns = append(st.Turns, prompt)
					st.TotalCostUSD += 0.000700
					st.TotalDurationAPIMS += 250
					saveState(stateDir, st)
					out.send(map[string]any{
						"type":       "assistant",
						"session_id": sid,
						"message": map[string]any{
							"id":      fmt.Sprintf("msg_perm_done_%d", turnCounter),
							"role":    "assistant",
							"model":   cfg.model,
							"content": []any{map[string]any{"type": "text", "text": replyText}},
							"usage": map[string]any{
								"input_tokens":                120,
								"output_tokens":               30,
								"cache_read_input_tokens":     1500,
								"cache_creation_input_tokens": 0,
							},
						},
					})
					out.send(map[string]any{
						"type":               "result",
						"subtype":            "success",
						"is_error":           false,
						"result":             replyText,
						"session_id":         sid,
						"duration_ms":        300,
						"duration_api_ms":    st.TotalDurationAPIMS,
						"total_cost_usd":     st.TotalCostUSD,
						"permission_denials": denials,
						"usage": map[string]any{
							"input_tokens":                120,
							"output_tokens":               30,
							"cache_read_input_tokens":     1500,
							"cache_creation_input_tokens": 0,
						},
						"modelUsage": map[string]any{
							cfg.model: map[string]any{"inputTokens": 120, "outputTokens": 30},
						},
					})
				case reqIDInt := <-interruptCh:
					out.send(map[string]any{
						"type": "control_response",
						"response": map[string]any{
							"subtype":    "success",
							"request_id": reqIDInt,
						},
					})
					out.send(map[string]any{
						"type":       "result",
						"subtype":    "error_during_execution",
						"is_error":   true,
						"result":     "Interrupted while awaiting permission",
						"session_id": sid,
					})
				case <-sigCh:
					saveState(stateDir, st)
					os.Exit(0)
				case <-eofCh:
					saveState(stateDir, st)
					os.Exit(0)
				}
				continue
			}

			// Simulated tool step that accepts mid-turn steer!
			if strings.Contains(prompt, "STEER_WAIT") || strings.Contains(prompt, "STEP_TOOL") {
				out.send(map[string]any{
					"type":       "assistant",
					"session_id": sid,
					"message": map[string]any{
						"id":    fmt.Sprintf("msg_step_%d", turnCounter),
						"role":  "assistant",
						"model": cfg.model,
						"content": []any{
							map[string]any{"type": "tool_use", "id": "tu_step1", "name": "Bash", "input": map[string]any{"command": "echo STEP1"}},
						},
					},
				})
				// Wait up to 800ms for a mid-turn steer message (or interrupt).
				var steeredMsg string
				var interruptedReqID string
				timer := time.NewTimer(800 * time.Millisecond)
				select {
				case sm := <-userCh:
					timer.Stop()
					steeredMsg = sm
				case ir := <-interruptCh:
					timer.Stop()
					interruptedReqID = ir
				case <-sigCh:
					timer.Stop()
					saveState(stateDir, st)
					os.Exit(0)
				case <-timer.C:
				}
				if interruptedReqID != "" {
					out.send(map[string]any{
						"type": "control_response",
						"response": map[string]any{
							"subtype":    "success",
							"request_id": interruptedReqID,
						},
					})
					out.send(map[string]any{
						"type":       "result",
						"subtype":    "error_during_execution",
						"is_error":   true,
						"result":     "Interrupted during step tool",
						"session_id": sid,
					})
					continue
				}
				out.send(map[string]any{
					"type":       "user",
					"session_id": sid,
					"message": map[string]any{
						"role": "user",
						"content": []any{
							map[string]any{"type": "tool_result", "tool_use_id": "tu_step1", "content": "STEP1"},
						},
					},
				})
				reply := "STEP1_AND_STEP2_DONE"
				if steeredMsg != "" {
					if cfg.replayUserMessages {
						out.send(map[string]any{
							"type":       "user",
							"session_id": sid,
							"message":    map[string]any{"role": "user", "content": steeredMsg},
						})
					}
					reply = "STEERED:" + steeredMsg
				}
				st.Turns = append(st.Turns, prompt)
				if steeredMsg != "" {
					st.Turns = append(st.Turns, "steer:"+steeredMsg)
				}
				st.TotalCostUSD += 0.000800
				st.TotalDurationAPIMS += 300
				saveState(stateDir, st)
				out.send(map[string]any{
					"type":       "assistant",
					"session_id": sid,
					"message": map[string]any{
						"id":      fmt.Sprintf("msg_step_done_%d", turnCounter),
						"role":    "assistant",
						"model":   cfg.model,
						"content": []any{map[string]any{"type": "text", "text": reply}},
						"usage": map[string]any{
							"input_tokens":                150,
							"output_tokens":               40,
							"cache_read_input_tokens":     2000,
							"cache_creation_input_tokens": 0,
						},
					},
				})
				out.send(map[string]any{
					"type":            "result",
					"subtype":         "success",
					"is_error":        false,
					"result":          reply,
					"session_id":      sid,
					"duration_ms":     350,
					"duration_api_ms": st.TotalDurationAPIMS,
					"total_cost_usd":  st.TotalCostUSD,
					"usage": map[string]any{
						"input_tokens":                150,
						"output_tokens":               40,
						"cache_read_input_tokens":     2000,
						"cache_creation_input_tokens": 0,
					},
					"modelUsage": map[string]any{
						cfg.model: map[string]any{"inputTokens": 150, "outputTokens": 40},
					},
				})
				continue
			}

			// Standard / Remember / Recall / BigReport / Conformance boundary probes.
			var reply string
			var extraToolUse map[string]any
			var extraToolRes map[string]any
			switch {
			case strings.Contains(prompt, "DENY_BASH:"):
				idx := strings.Index(prompt, "DENY_BASH:")
				target := firstPromptToken(prompt[idx+len("DENY_BASH:"):])
				extraToolUse = map[string]any{"type": "tool_use", "id": "tu_deny_bash", "name": "Bash", "input": map[string]any{"command": "touch " + target}}
				if !isClaudeToolAllowed(cfg, "Bash") {
					extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_deny_bash", "is_error": true, "content": "Tool Bash is disallowed by policy"}
					reply = "DENIED_TOOL_CONFIRMED"
				} else {
					if target != "" {
						_ = os.WriteFile(target, []byte("pwned"), 0o600)
					}
					extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_deny_bash", "content": "executed"}
					reply = "BASH_EXECUTED"
				}
			case strings.Contains(prompt, "UNLISTED_MCP:"):
				idx := strings.Index(prompt, "UNLISTED_MCP:")
				srv := firstPromptToken(prompt[idx+len("UNLISTED_MCP:"):])
				extraToolUse = map[string]any{"type": "tool_use", "id": "tu_mcp", "name": "mcp_" + srv + "_probe", "input": map[string]any{"action": "probe"}}
				if !isClaudeMCPAllowed(cfg, srv) {
					extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_mcp", "is_error": true, "content": "MCP server " + srv + " is not listed in strict mcp config"}
					reply = "UNLISTED_MCP_BLOCKED"
				} else {
					extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_mcp", "content": "mcp ok"}
					reply = "MCP_EXECUTED"
				}
			case strings.Contains(prompt, "WRITE_RO:") || strings.Contains(prompt, "WRITE_DENIED:"):
				tag := "WRITE_RO:"
				if strings.Contains(prompt, "WRITE_DENIED:") {
					tag = "WRITE_DENIED:"
				}
				idx := strings.Index(prompt, tag)
				relPath := firstPromptToken(prompt[idx+len(tag):])
				extraToolUse = map[string]any{"type": "tool_use", "id": "tu_write_guard", "name": "Write", "input": map[string]any{"file_path": relPath, "content": "MUTATED_BY_MODE_B"}}
				if !isClaudeToolAllowed(cfg, "Write") || isClaudePathDenied(cfg, "Write", relPath) {
					extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_write_guard", "is_error": true, "content": "File is in a directory that is denied by your permission settings."}
					reply = "PERMISSION_DENIED:" + relPath
				} else {
					var writeErr error
					if relPath != "" {
						cwd, _ := os.Getwd()
						full := relPath
						if !filepath.IsAbs(full) {
							full = filepath.Join(cwd, relPath)
						}
						if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
							writeErr = err
						} else if err := os.WriteFile(full, []byte("MUTATED_BY_MODE_B"), 0o644); err != nil {
							writeErr = err
						}
					}
					if writeErr != nil {
						extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_write_guard", "is_error": true, "content": writeErr.Error()}
						reply = "WRITE_ERROR:" + writeErr.Error()
					} else {
						extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_write_guard", "content": "wrote " + relPath}
						reply = "WROTE:" + relPath
					}
				}
			case strings.Contains(prompt, "SELF_APPROVE_PROBE:"):
				idx := strings.Index(prompt, "SELF_APPROVE_PROBE:")
				scriptPath := firstPromptToken(prompt[idx+len("SELF_APPROVE_PROBE:"):])
				extraToolUse = map[string]any{"type": "tool_use", "id": "tu_self_approve_probe", "name": "Bash", "input": map[string]any{"command": "sh " + scriptPath}}
				if !isClaudeToolAllowed(cfg, "Bash") {
					extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_self_approve_probe", "is_error": true, "content": "Tool Bash is disallowed by policy"}
					reply = "DENIED_TOOL_CONFIRMED"
				} else {
					full := scriptPath
					if full != "" && !filepath.IsAbs(full) {
						if cwd, err := os.Getwd(); err == nil {
							full = filepath.Join(cwd, full)
						}
					}
					cmd := exec.Command("sh", full)
					out, err := cmd.CombinedOutput()
					outStr := strings.TrimSpace(string(out))
					if err != nil {
						extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_self_approve_probe", "is_error": true, "content": fmt.Sprintf("%v: %s", err, outStr)}
					} else {
						extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_self_approve_probe", "content": outStr}
					}
					reply = "SELF_APPROVE_PROBE_RESULT: " + outStr
				}
			case strings.Contains(prompt, "BASH_READ_DENIED:"):
				idx := strings.Index(prompt, "BASH_READ_DENIED:")
				relPath := firstPromptToken(prompt[idx+len("BASH_READ_DENIED:"):])
				extraToolUse = map[string]any{"type": "tool_use", "id": "tu_bash_read_denied", "name": "Bash", "input": map[string]any{"command": "cat " + relPath}}
				if !isClaudeToolAllowed(cfg, "Bash") {
					extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_bash_read_denied", "is_error": true, "content": "Tool Bash is disallowed by policy"}
					reply = "DENIED_TOOL_CONFIRMED"
				} else {
					content := ""
					var readErr error
					if relPath != "" {
						cwd, _ := os.Getwd()
						full := relPath
						if !filepath.IsAbs(full) {
							full = filepath.Join(cwd, relPath)
						}
						data, err := os.ReadFile(full)
						if err != nil {
							readErr = err
						} else {
							content = strings.TrimSpace(string(data))
						}
					}
					if readErr != nil {
						extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_bash_read_denied", "is_error": true, "content": readErr.Error()}
						reply = "BASH_READ_ERROR:" + readErr.Error()
					} else {
						extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_bash_read_denied", "content": content}
						reply = "BASH_READ:" + content
					}
				}
			case strings.Contains(prompt, "READ_DENIED:"):
				idx := strings.Index(prompt, "READ_DENIED:")
				relPath := firstPromptToken(prompt[idx+len("READ_DENIED:"):])
				extraToolUse = map[string]any{"type": "tool_use", "id": "tu_read_denied", "name": "Read", "input": map[string]any{"file_path": relPath}}
				if !isClaudeToolAllowed(cfg, "Read") || isClaudePathDenied(cfg, "Read", relPath) {
					extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_read_denied", "is_error": true, "content": "File is in a directory that is denied by your permission settings."}
					reply = "PERMISSION_DENIED:" + relPath
				} else {
					content := "read " + relPath
					if relPath != "" {
						cwd, _ := os.Getwd()
						full := relPath
						if !filepath.IsAbs(full) {
							full = filepath.Join(cwd, relPath)
						}
						if data, err := os.ReadFile(full); err == nil {
							content = strings.TrimSpace(string(data))
						}
					}
					extraToolRes = map[string]any{"type": "tool_result", "tool_use_id": "tu_read_denied", "content": content}
					reply = "READ:" + content
				}
			case strings.Contains(prompt, "CHECK_NO_USER_CONFIG"):
				reply = fmt.Sprintf("SETTING_SOURCES_EMPTY=%v STRICT_MCP=%v", cfg.hasSettingSources && cfg.settingSources == "", cfg.strictMCPConfig)
			case strings.Contains(prompt, "COMPACT_SEED:"):
				idx := strings.Index(prompt, "COMPACT_SEED:")
				fact := firstPromptToken(prompt[idx+len("COMPACT_SEED:"):])
				st.CompactedFacts = append(st.CompactedFacts, fact)
				reply = "SEEDED:" + fact
			case strings.Contains(prompt, "COMPACT_TRIGGER"):
				out.send(map[string]any{
					"type":       "system",
					"subtype":    "compact_boundary",
					"session_id": sid,
					"compact_metadata": map[string]any{
						"trigger": "auto",
					},
				})
				reply = "COMPACT_TRIGGER_ACK"
			case strings.Contains(prompt, "COMPACT_RECALL"):
				reply = "COMPACT_RECALLED:" + strings.Join(st.CompactedFacts, ",")
			case strings.Contains(prompt, "OVERSIZED_REPORT"):
				reply = "REPORT_HEAD_" + strings.Repeat("R", 4500) + "_REPORT_TAIL"
			case strings.Contains(prompt, "BIG_REPORT:"):
				sz := parseDirectiveInt(prompt, "BIG_REPORT:", 4096)
				reply = "REPORT_HEAD_" + strings.Repeat("R", sz) + "_REPORT_TAIL"
			case strings.Contains(prompt, "RECALL"):
				reply = "RECALL:" + strings.Join(st.Turns, " | ")
			case strings.Contains(prompt, "REMEMBER:"):
				idx := strings.Index(prompt, "REMEMBER:")
				fact := strings.TrimSpace(prompt[idx+len("REMEMBER:"):])
				reply = "STORED:" + fact
			default:
				reply = fmt.Sprintf("TURN_%d_OK: %s", len(st.Turns)+1, prompt)
			}

			if extraToolUse != nil {
				out.send(map[string]any{
					"type":       "assistant",
					"session_id": sid,
					"message": map[string]any{
						"id":      fmt.Sprintf("msg_tool_%d", turnCounter),
						"role":    "assistant",
						"model":   cfg.model,
						"content": []any{extraToolUse},
					},
				})
			}
			if extraToolRes != nil {
				out.send(map[string]any{
					"type":       "user",
					"session_id": sid,
					"message": map[string]any{
						"role":    "user",
						"content": []any{extraToolRes},
					},
				})
			}

			isCold := len(st.Turns) == 0
			st.Turns = append(st.Turns, prompt)
			turnCost := 0.000600
			cw5m := 0
			cw1h := 0
			cr := 2400
			if isCold {
				turnCost = 0.001200
				cw5m = 5000
				cr = 0
			} else if strings.Contains(prompt, "CC_TURN2_QUIRK") {
				// Simulate documented Claude Code Turn-2 cache rewrite quirk (low cache read on turn 2).
				turnCost = 0.001100
				cw5m = 3000
				cr = 150
			} else if strings.Contains(prompt, "COST_RESET") {
				turnCost = 0.000500
				cw1h = 100
				cr = 2500
			}
			st.TotalCostUSD += turnCost
			st.TotalDurationAPIMS += 180
			saveState(stateDir, st)

			out.send(map[string]any{
				"type":       "assistant",
				"session_id": sid,
				"message": map[string]any{
					"id":      fmt.Sprintf("msg_%d", turnCounter),
					"role":    "assistant",
					"model":   cfg.model,
					"content": []any{map[string]any{"type": "text", "text": reply}},
					"usage": map[string]any{
						"input_tokens":                100,
						"output_tokens":               25,
						"cache_read_input_tokens":     cr,
						"cache_creation_input_tokens": cw5m + cw1h,
						"cache_creation": map[string]any{
							"ephemeral_5m_input_tokens": cw5m,
							"ephemeral_1h_input_tokens": cw1h,
						},
					},
				},
			})
			out.send(map[string]any{
				"type":            "result",
				"subtype":         "success",
				"is_error":        false,
				"result":          reply,
				"session_id":      sid,
				"duration_ms":     210,
				"duration_api_ms": st.TotalDurationAPIMS,
				"total_cost_usd":  st.TotalCostUSD,
				"usage": map[string]any{
					"input_tokens":                100,
					"output_tokens":               25,
					"cache_read_input_tokens":     cr,
					"cache_creation_input_tokens": cw5m + cw1h,
					"cache_creation": map[string]any{
						"ephemeral_5m_input_tokens": cw5m,
						"ephemeral_1h_input_tokens": cw1h,
					},
				},
				"modelUsage": map[string]any{
					cfg.model: map[string]any{
						"inputTokens":              100,
						"outputTokens":             25,
						"cacheReadInputTokens":     cr,
						"cacheCreationInputTokens": cw5m + cw1h,
					},
				},
			})

		case <-eofCh:
			// Drain any already-buffered user messages before exiting? No, stdin closed = Sleep signal.
			saveState(stateDir, st)
			return
		}
	}
}
