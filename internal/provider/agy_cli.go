package provider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/store"
)

// AgyBuiltinModels are the subscription-backed models exposed under provider "agy"
// when AgyUseHostOAuth is enabled and the host has a valid Antigravity CLI OAuth token.
var AgyBuiltinModels = []ModelSpec{
	{
		ID:               "agy/gemini-4-neon",
		Provider:         "agy",
		Label:            "AGY · Gemini Neon 4",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
		Available:        true,
		Billing:          "capacity",
		CapacityBilled:   true,
	},
	{
		ID:               "agy/gemini-4-carbon",
		Provider:         "agy",
		Label:            "AGY · Gemini Carbon 4",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "high",
		Available:        true,
		Billing:          "capacity",
		CapacityBilled:   true,
	},
	{
		ID:               "agy/gemini-4-hydrogen",
		Provider:         "agy",
		Label:            "AGY · Gemini Hydrogen 4",
		ContextWindow:    1_048_576,
		DefaultMaxOutput: 65_536,
		Efforts:          []string{"low", "medium", "high", "xhigh"},
		DefaultEffort:    "high",
		Available:        true,
		Billing:          "capacity",
		CapacityBilled:   true,
	},
	{
		ID:               "agy/claude-sonnet-5-5",
		Provider:         "agy",
		Label:            "AGY · Claude Sonnet 5.5",
		ContextWindow:    200_000,
		DefaultMaxOutput: 32_000,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "high",
		Available:        true,
		Billing:          "capacity",
		CapacityBilled:   true,
	},
	{
		ID:               "agy/claude-opus-5-5",
		Provider:         "agy",
		Label:            "AGY · Claude Opus 5.5",
		ContextWindow:    200_000,
		DefaultMaxOutput: 32_000,
		Efforts:          []string{"low", "medium", "high"},
		DefaultEffort:    "high",
		Available:        true,
		Billing:          "capacity",
		CapacityBilled:   true,
	},
}

// AgyCLIProvider executes YOKE model turns over headless `agy -p=` using the host's
// Antigravity subscription OAuth credentials inside an ephemeral isolated HOME.
type AgyCLIProvider struct {
	BinaryFn       func() string
	HostHomeDirFn  func() string
	EnabledFn      func() bool
	RunnerSocketFn func() string // optional isolated agy-runner Unix socket (/run/yoke-agy/<user>.sock)
}

func NewAgyCLIProvider(enabledFn func() bool) *AgyCLIProvider {
	return &AgyCLIProvider{
		EnabledFn: enabledFn,
	}
}

func (p *AgyCLIProvider) resolveBinary() string {
	if p != nil && p.BinaryFn != nil {
		if b := strings.TrimSpace(p.BinaryFn()); b != "" {
			return b
		}
	}
	if b := strings.TrimSpace(os.Getenv("YOKE_AGY_BIN")); b != "" {
		return b
	}
	if home := p.resolveHostHome(); home != "" {
		cand := filepath.Join(home, ".local", "bin", "agy")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand
		}
	}
	if lp, err := exec.LookPath("agy"); err == nil {
		return lp
	}
	return ""
}

func (p *AgyCLIProvider) resolveHostHome() string {
	if p != nil && p.HostHomeDirFn != nil {
		if h := strings.TrimSpace(p.HostHomeDirFn()); h != "" {
			return h
		}
	}
	h, _ := os.UserHomeDir()
	return strings.TrimSpace(h)
}

// IsReady reports whether headless agy OAuth mode is enabled, the agy binary is
// executable, and a non-empty regular OAuth token file exists under host HOME.
func (p *AgyCLIProvider) IsReady() (bool, string) {
	if p == nil {
		return false, "disabled"
	}
	if p.EnabledFn != nil && !p.EnabledFn() {
		return false, "disabled (set agy_use_host_oauth = true)"
	}
	if sock := p.resolveRunnerSocket(); sock != "" {
		return p.isRunnerReady(sock)
	}
	bin := p.resolveBinary()
	if bin == "" {
		return false, "agy binary not found"
	}
	home := p.resolveHostHome()
	if home == "" {
		return false, "host HOME unavailable"
	}
	tokPath := filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	data, err := readAgyRegularFile(tokPath, 64*1024)
	if err != nil || len(strings.TrimSpace(string(data))) == 0 {
		return false, "oauth token missing (run 'agy login')"
	}
	return true, "ready (" + bin + ")"
}

func (p *AgyCLIProvider) ClassifyModelPricing(_ context.Context, _ string) (PricingKind, string) {
	return PricingCapacityBilled, "agy_subscription_quota"
}

func (p *AgyCLIProvider) ContextWindow(model string) int {
	for _, m := range AgyBuiltinModels {
		if strings.EqualFold(m.ID, strings.TrimSpace(model)) {
			return m.ContextWindow
		}
	}
	if strings.Contains(strings.ToLower(model), "claude") {
		return 200_000
	}
	return 1_048_576
}

func mapToAgyWireModel(model, effort string) string {
	m := strings.TrimSpace(model)
	if strings.HasPrefix(strings.ToLower(m), "agy/") {
		m = strings.TrimSpace(m[4:])
	}
	low := strings.ToLower(m)
	eff := strings.ToLower(strings.TrimSpace(effort))
	switch eff {
	case "minimal", "none":
		eff = "low"
	case "med":
		eff = "medium"
	case "extra", "max":
		eff = "xhigh"
	}

	clampLMH := func(def string) string {
		switch eff {
		case "low", "medium", "high":
			return eff
		case "xhigh":
			return "high"
		default:
			return def
		}
	}
	clampNeon := func(def string) string {
		switch eff {
		case "low", "medium", "high", "xhigh":
			return eff
		default:
			return def
		}
	}

	switch low {
	case "", "neon", "gemini-4-neon":
		return "gemini-4-neon-" + clampNeon("high")
	case "carbon", "gemini-4-carbon":
		return "gemini-4-carbon-" + clampLMH("high")
	case "hydrogen", "gemini-4-hydrogen":
		return "gemini-4-hydrogen-" + clampNeon("high")
	case "helium", "gemini-helium":
		return "gemini-helium-" + clampNeon("high")
	case "claude-sonnet-5-5", "sonnet":
		return "claude-sonnet-5-5-" + clampLMH("high")
	case "claude-opus-5-5", "opus":
		return "claude-opus-5-5-" + clampLMH("high")
	case "orchestrator-neon", "gemini-pro-orchestrator-neon":
		return "gemini-pro-orchestrator-neon"
	case "orchestrator-carbon", "orchestrator", "gemini-pro-orchestrator":
		return "gemini-pro-orchestrator"
	default:
		return m
	}
}

type agyStreamLine struct {
	Event      string `json:"event"`
	StepUpdate *struct {
		State     string `json:"state"`
		StepType  string `json:"step_type"`
		TextDelta string `json:"text_delta"`
	} `json:"step_update,omitempty"`
	Result *struct {
		Status           string          `json:"status"`
		Response         string          `json:"response"`
		Error            string          `json:"error"`
		StructuredOutput json.RawMessage `json:"structured_output,omitempty"`
		Usage            *struct {
			InputTokens     int `json:"input_tokens"`
			OutputTokens    int `json:"output_tokens"`
			ThinkingTokens  int `json:"thinking_tokens"`
			CacheReadTokens int `json:"cache_read_tokens"`
		} `json:"usage,omitempty"`
	} `json:"result,omitempty"`
}

type agyToolEnvelope struct {
	Text      string `json:"text"`
	ToolCalls []struct {
		Name          string `json:"name"`
		ArgumentsJSON string `json:"arguments_json"`
	} `json:"tool_calls"`
}

func (p *AgyCLIProvider) GenerateStream(ctx context.Context, req GenerateRequest, cb StreamCallbacks) (GenerateResult, error) {
	ok, detail := p.IsReady()
	if !ok {
		return GenerateResult{}, fmt.Errorf("agy provider unavailable: %s", detail)
	}
	if sock := p.resolveRunnerSocket(); sock != "" {
		return p.generateViaRunnerSocket(ctx, sock, req, cb)
	}
	bin := p.resolveBinary()
	hostHome := p.resolveHostHome()

	timeout := 600 * time.Second
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tmpRoot, err := os.MkdirTemp("", "yoke-agy-llm-*")
	if err != nil {
		return GenerateResult{}, fmt.Errorf("agy temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpRoot) }()

	isoHome := filepath.Join(tmpRoot, "home")
	wsDir := filepath.Join(tmpRoot, "ws")
	if err := prepareEphemeralAgyHome(hostHome, isoHome, wsDir); err != nil {
		return GenerateResult{}, err
	}
	defer func() { _ = syncBackEphemeralAgyToken(hostHome, isoHome) }()

	useToolsEnvelope := len(req.Tools) > 0
	useRawSchema := !useToolsEnvelope && len(bytes.TrimSpace(req.OutputSchema)) > 0
	useFinishTool := useToolsEnvelope || useRawSchema

	agentBody := buildAgyAgentInstructions(req.SystemPrompt, req.Tools, useToolsEnvelope)
	agentTools := "[]"
	if useFinishTool {
		agentTools = "[finish]"
	}
	agentMD := fmt.Sprintf(
		"---\nname: yoke_llm_bridge\ndescription: YOKE stateless LLM bridge\nmainAgent: true\ntools: %s\ninheritCustomizations: false\n---\n%s\n",
		agentTools,
		agentBody,
	)
	agentPath := filepath.Join(isoHome, ".gemini", "config", "agents", "yoke_llm_bridge.md")
	if err := os.WriteFile(agentPath, []byte(agentMD), 0o400); err != nil {
		return GenerateResult{}, fmt.Errorf("write agy bridge agent: %w", err)
	}

	wireModel := mapToAgyWireModel(req.Model, req.Effort)
	args := []string{
		"--no-server",
		"-p=",
		"--input-format", "stream-json",
		"--output-format", "stream-json",
		"--disable-slash-commands",
		"--agent", "yoke_llm_bridge",
		"--model", wireModel,
	}

	if useToolsEnvelope {
		schemaBytes, serr := buildToolEnvelopeJSONSchema(req.Tools)
		if serr != nil {
			return GenerateResult{}, serr
		}
		args = append(args, "--json-schema", string(schemaBytes))
	} else if useRawSchema {
		args = append(args, "--json-schema", string(bytes.TrimSpace(req.OutputSchema)))
	}

	userPrompt := formatTranscriptForAgy(req.Messages, useToolsEnvelope)
	inputFrame, err := json.Marshal(struct {
		Event   string `json:"event"`
		Message struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"message"`
	}{
		Event: "user",
		Message: struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		}{Role: "user", Content: userPrompt},
	})
	if err != nil {
		return GenerateResult{}, err
	}
	inputFrame = append(inputFrame, '\n')

	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Dir = wsDir
	cmd.Env = buildAgyBridgeEnv(isoHome)
	cmd.Stdin = bytes.NewReader(inputFrame)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return GenerateResult{}, err
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return GenerateResult{}, fmt.Errorf("start agy: %w", err)
	}

	sc := bufio.NewScanner(stdoutPipe)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var (
		streamedText strings.Builder
		gotResult    bool
		finalLine    agyStreamLine
	)

	for sc.Scan() {
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var ev agyStreamLine
		if jerr := json.Unmarshal(raw, &ev); jerr != nil {
			continue
		}
		switch ev.Event {
		case "step_update":
			if ev.StepUpdate != nil && ev.StepUpdate.StepType == "agent_response" && ev.StepUpdate.TextDelta != "" {
				streamedText.WriteString(ev.StepUpdate.TextDelta)
				if !useFinishTool && cb.OnTextDelta != nil {
					cb.OnTextDelta(ev.StepUpdate.TextDelta)
				}
			}
		case "result":
			gotResult = true
			finalLine = ev
		}
	}
	scanErr := sc.Err()
	waitErr := cmd.Wait()

	if !gotResult {
		errMsg := strings.TrimSpace(stderrBuf.String())
		if scanErr != nil {
			return GenerateResult{}, fmt.Errorf("agy stream read failed: %w (%s)", scanErr, errMsg)
		}
		if waitErr != nil {
			return GenerateResult{}, fmt.Errorf("agy exited without result: %w (%s)", waitErr, errMsg)
		}
		return GenerateResult{}, errors.New("agy exited without emitting result frame")
	}

	if !strings.EqualFold(finalLine.Result.Status, "SUCCESS") {
		msg := strings.TrimSpace(finalLine.Result.Error)
		if msg == "" {
			msg = strings.TrimSpace(stderrBuf.String())
		}
		if msg == "" {
			msg = "agy returned status " + finalLine.Result.Status
		}
		return GenerateResult{}, fmt.Errorf("agy error: %s", msg)
	}

	res := GenerateResult{
		CostUSD:     0,
		PricingKind: PricingCapacityBilled,
	}
	if u := finalLine.Result.Usage; u != nil {
		res.InputTokens = u.InputTokens
		res.CachedTokens = u.CacheReadTokens
		res.OutputTokens = u.OutputTokens + u.ThinkingTokens
	}

	if useToolsEnvelope {
		parts, perr := parseToolEnvelopeParts(finalLine.Result.StructuredOutput, finalLine.Result.Response, streamedText.String(), cb)
		if perr != nil {
			return GenerateResult{}, perr
		}
		res.Parts = parts
		return res, nil
	}

	if useRawSchema {
		outJSON := strings.TrimSpace(string(finalLine.Result.StructuredOutput))
		if outJSON == "" || outJSON == "null" {
			outJSON = strings.TrimSpace(finalLine.Result.Response)
		}
		if outJSON != "" && cb.OnTextDelta != nil {
			cb.OnTextDelta(outJSON)
		}
		res.Parts = []store.MessagePart{{Text: outJSON}}
		return res, nil
	}

	finalText := streamedText.String()
	if finalText == "" {
		finalText = finalLine.Result.Response
		if finalText != "" && cb.OnTextDelta != nil {
			cb.OnTextDelta(finalText)
		}
	}
	res.Parts = []store.MessagePart{{Text: finalText}}
	return res, nil
}

func parseToolEnvelopeParts(structured json.RawMessage, fallbackResp, fallbackStream string, cb StreamCallbacks) ([]store.MessagePart, error) {
	var env agyToolEnvelope
	parsed := false
	if raw := bytes.TrimSpace(structured); len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &env); err == nil {
			parsed = true
		}
	}
	if !parsed {
		for _, cand := range []string{fallbackResp, fallbackStream} {
			if extracted := extractFirstJSONObject(cand); extracted != "" {
				if err := json.Unmarshal([]byte(extracted), &env); err == nil {
					parsed = true
					break
				}
			}
		}
	}
	if !parsed {
		txt := strings.TrimSpace(fallbackResp)
		if txt == "" {
			txt = strings.TrimSpace(fallbackStream)
		}
		if txt != "" && cb.OnTextDelta != nil {
			cb.OnTextDelta(txt)
		}
		return []store.MessagePart{{Text: txt}}, nil
	}

	var parts []store.MessagePart
	if env.Text != "" {
		if cb.OnTextDelta != nil {
			cb.OnTextDelta(env.Text)
		}
		parts = append(parts, store.MessagePart{Text: env.Text})
	}
	for _, tc := range env.ToolCalls {
		name := strings.TrimSpace(tc.Name)
		if name == "" {
			continue
		}
		argStr := strings.TrimSpace(tc.ArgumentsJSON)
		if argStr == "" {
			argStr = "{}"
		}
		rawArgs := json.RawMessage(argStr)
		if !json.Valid(rawArgs) {
			return nil, fmt.Errorf("agy returned invalid JSON arguments for tool %q: %s", name, argStr)
		}
		parts = append(parts, store.MessagePart{
			FunctionCall: &store.FunctionCall{
				ID:   "call_" + strings.ReplaceAll(uuid.NewString()[:12], "-", ""),
				Name: name,
				Args: rawArgs,
			},
		})
	}
	if len(parts) == 0 {
		parts = append(parts, store.MessagePart{Text: ""})
	}
	return parts, nil
}

func extractFirstJSONObject(s string) string {
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return ""
}

func buildToolEnvelopeJSONSchema(tools []ToolSpec) ([]byte, error) {
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		if n := strings.TrimSpace(t.Name); n != "" {
			names = append(names, n)
		}
	}
	nameProp := map[string]any{"type": "string"}
	if len(names) > 0 {
		nameProp["enum"] = names
	}
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"text": map[string]any{
				"type":        "string",
				"description": "Assistant text reply to show the user (may be empty if only invoking tools).",
			},
			"tool_calls": map[string]any{
				"type":        "array",
				"description": "Zero or more YOKE tool invocations to execute next. Empty array when answering directly.",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"name": nameProp,
						"arguments_json": map[string]any{
							"type":        "string",
							"description": "Valid JSON object string matching the tool's parameters schema (e.g. \"{\\\"path\\\":\\\"MEMORY.md\\\"}\").",
						},
					},
					"required": []string{"name", "arguments_json"},
				},
			},
		},
		"required": []string{"text", "tool_calls"},
	}
	return json.Marshal(schema)
}

func buildAgyAgentInstructions(systemPrompt string, tools []ToolSpec, useToolsEnvelope bool) string {
	var b strings.Builder
	if strings.TrimSpace(systemPrompt) != "" {
		b.WriteString(strings.TrimSpace(systemPrompt))
		b.WriteString("\n\n")
	} else {
		b.WriteString("You are a helpful AI assistant.\n\n")
	}
	if !useToolsEnvelope {
		return b.String()
	}
	b.WriteString("# YOKE Host Tool Calling Bridge\n")
	b.WriteString("You are acting as the reasoning engine for a YOKE session. Call the `finish` tool once with `{ \"text\": \"...\", \"tool_calls\": [...] }`.\n")
	b.WriteString("- If you need one or more YOKE tools below, populate `tool_calls` with each tool's exact `name` and a valid JSON object string in `arguments_json`.\n")
	b.WriteString("- If no tool call is needed, set `tool_calls` to `[]` and put your full response in `text`.\n\n")
	b.WriteString("## Available YOKE Tools\n")
	for _, t := range tools {
		params := strings.TrimSpace(string(t.Parameters))
		if params == "" {
			params = "{}"
		}
		fmt.Fprintf(&b, "- `%s`: %s\n  Parameters JSON Schema: `%s`\n", t.Name, strings.TrimSpace(t.Description), params)
	}
	return b.String()
}

func formatTranscriptForAgy(msgs []store.Message, useToolsEnvelope bool) string {
	if len(msgs) == 0 {
		return "(empty prompt)"
	}
	var b strings.Builder
	if len(msgs) > 1 {
		b.WriteString("<conversation_history>\n")
		for i := 0; i < len(msgs)-1; i++ {
			writeMessageForAgy(&b, msgs[i])
		}
		b.WriteString("</conversation_history>\n\n")
	}
	last := msgs[len(msgs)-1]
	b.WriteString("<current_turn>\n")
	writeMessageForAgy(&b, last)
	b.WriteString("</current_turn>")
	if useToolsEnvelope {
		b.WriteString("\n\nRespond by calling `finish` matching the required JSON schema (`text` and `tool_calls`).")
	}
	return b.String()
}

func writeMessageForAgy(b *strings.Builder, m store.Message) {
	role := strings.ToUpper(strings.TrimSpace(m.Role))
	if role == "" {
		role = "USER"
	}
	for _, p := range m.Parts {
		if p.Thought {
			continue
		}
		if p.Text != "" {
			fmt.Fprintf(b, "[%s]: %s\n", role, p.Text)
		}
		if p.FunctionCall != nil {
			fmt.Fprintf(b, "[ASSISTANT_TOOL_CALL id=%s name=%s]: %s\n", p.FunctionCall.ID, p.FunctionCall.Name, string(p.FunctionCall.Args))
		}
		if p.FunctionResponse != nil {
			raw, _ := json.Marshal(p.FunctionResponse.Response)
			fmt.Fprintf(b, "[TOOL_RESULT id=%s name=%s]: %s\n", p.FunctionResponse.ID, p.FunctionResponse.Name, string(raw))
		}
	}
}

func prepareEphemeralAgyHome(hostHome, isoHome, wsDir string) error {
	for _, d := range []string{
		filepath.Join(isoHome, ".gemini", "antigravity-cli", "conversations"),
		filepath.Join(isoHome, ".gemini", "config", "agents"),
		filepath.Join(isoHome, ".xdg_config"),
		filepath.Join(isoHome, ".xdg_cache"),
		wsDir,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("prepare agy temp home: %w", err)
		}
	}
	_ = os.WriteFile(filepath.Join(isoHome, ".gemini", "antigravity-cli", "telemetry_force_disabled"), nil, 0o600)

	srcDir := filepath.Join(hostHome, ".gemini", "antigravity-cli")
	dstDir := filepath.Join(isoHome, ".gemini", "antigravity-cli")
	for _, item := range []struct {
		name     string
		required bool
	}{
		{"antigravity-oauth-token", true},
		{"installation_id", false},
		{"jetski_state.pbtxt", false},
	} {
		data, err := readAgyRegularFile(filepath.Join(srcDir, item.name), 64*1024)
		if err != nil {
			if os.IsNotExist(err) && !item.required {
				continue
			}
			return fmt.Errorf("seed agy oauth (%s): %w", item.name, err)
		}
		if err := os.WriteFile(filepath.Join(dstDir, item.name), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func syncBackEphemeralAgyToken(hostHome, isoHome string) error {
	isoTok := filepath.Join(isoHome, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	newBytes, err := readAgyRegularFile(isoTok, 64*1024)
	if err != nil || len(strings.TrimSpace(string(newBytes))) == 0 {
		return nil
	}
	hostDir := filepath.Join(hostHome, ".gemini", "antigravity-cli")
	hostTok := filepath.Join(hostDir, "antigravity-oauth-token")
	if linfo, lerr := os.Lstat(hostTok); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	if oldBytes, rerr := readAgyRegularFile(hostTok, 64*1024); rerr == nil && string(oldBytes) == string(newBytes) {
		return nil
	}
	tmp, err := os.CreateTemp(hostDir, ".antigravity-oauth-token.tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(newBytes); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, hostTok); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readAgyRegularFile(p string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular non-symlink file: %s", p)
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds max size: %s", p)
	}
	return os.ReadFile(p)
}

func buildAgyBridgeEnv(isoHome string) []string {
	blocked := map[string]bool{
		"GEMINI_API_KEY":           true,
		"GOOGLE_API_KEY":           true,
		"OPENAI_API_KEY":           true,
		"ANTHROPIC_API_KEY":        true,
		"ANTHROPIC_AUTH_TOKEN":     true,
		"CLAUDE_CODE_OAUTH_TOKEN":  true,
		"LOCAL_API_KEY":            true,
		"YOKE_AUTH_TOKEN":          true,
		"YOKE_AUTH_TOKEN_FILE":     true,
		"ANTIGRAVITY_OTEL_ENABLED": true,
		"HOME":                     true,
		"XDG_CONFIG_HOME":          true,
		"XDG_CACHE_HOME":           true,
	}
	out := make([]string, 0, 24)
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || blocked[k] {
			continue
		}
		out = append(out, kv)
	}
	out = append(out,
		"HOME="+isoHome,
		"XDG_CONFIG_HOME="+filepath.Join(isoHome, ".xdg_config"),
		"XDG_CACHE_HOME="+filepath.Join(isoHome, ".xdg_cache"),
		"AGY_CLI_DISABLE_AUTO_UPDATE=true",
		"ANTIGRAVITY_SENTRY_SAMPLE_RATE=0",
	)
	return out
}
