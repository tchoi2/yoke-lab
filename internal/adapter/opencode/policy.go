package opencode

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/tchoi2/yoke/internal/adapter"
)

// ErrPolicyMismatchSharedServer is returned when StartOrWake targets an already-running
// managed shared opencode server with a different server-level configuration hash
// (compiled MCP servers or SettingsJSON). Use Standalone: true for distinct server-level configs.
var ErrPolicyMismatchSharedServer = errors.New("opencode shared server policy mismatch: use standalone mode for distinct server-level MCP or settings configs")

var compactionPercentRe = regexp.MustCompile(`^([1-9]\d?(\.\d+)?)%$`)

// PermissionRule is a single OpenCode v2 Permission.Rule entry evaluated last-matching-rule-wins.
type PermissionRule struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"` // "allow" | "deny" | "ask"
}

// PolicyRule is a single OpenCode v2 opencode.json policies[] entry.
type PolicyRule struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"` // "allow" | "deny"
}

// CompiledPolicy holds the compiled yoke-owned opencode.json document, its canonical
// SHA-256 hash for shared-server compatibility enforcement, and per-session policy fields.
type CompiledPolicy struct {
	ConfigJSON         []byte
	ServerConfigHash   string
	SessionPermissions []PermissionRule
	SessionModel       *ModelRef
	ReportCapBytes     int
}

type opencodeConfigDoc struct {
	Update      string            `json:"update"`
	Share       string            `json:"share"`
	Permissions []PermissionRule  `json:"permissions,omitempty"`
	Policies    []PolicyRule      `json:"policies,omitempty"`
	ToolOutput  *toolOutputConfig `json:"tool_output,omitempty"`
	Compaction  *compactionConfig `json:"compaction,omitempty"`
	MCP         *mcpConfigDoc     `json:"mcp,omitempty"`
	Providers   map[string]any    `json:"providers,omitempty"`
}

type toolOutputConfig struct {
	MaxLines int `json:"max_lines,omitempty"`
	MaxBytes int `json:"max_bytes,omitempty"`
}

type compactionKeepConfig struct {
	Tokens int64 `json:"tokens"`
}

type compactionConfig struct {
	Auto   *bool                 `json:"auto,omitempty"`
	Keep   *compactionKeepConfig `json:"keep,omitempty"`
	Buffer any                   `json:"buffer,omitempty"` // string ("20%") or int64
}

type mcpConfigDoc struct {
	Servers map[string]any `json:"servers"`
}

type mcpLocalServer struct {
	Type        string            `json:"type"`
	Command     []string          `json:"command"`
	Cwd         string            `json:"cwd,omitempty"`
	Environment map[string]string `json:"environment,omitempty"`
}

type mcpRemoteServer struct {
	Type    string            `json:"type"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
}

var (
	readOnlyTools = map[string]bool{
		"read": true,
		"glob": true,
		"grep": true,
	}
	editTools = map[string]bool{
		"patch": true,
		"edit":  true,
		"write": true,
	}
	mutatingTools = []string{"shell", "bash", "patch", "edit", "write", "execute"}
	mutatingSet   = map[string]bool{
		"shell":   true,
		"bash":    true,
		"patch":   true,
		"edit":    true,
		"write":   true,
		"execute": true,
	}
)

// MapCanonicalToolNames maps a canonical/yoke tool name (case-insensitive) to the
// OpenCode v2.2.6 tool names it governs (e.g. Bash -> shell + bash, Edit/Write -> patch + edit + write).
func MapCanonicalToolNames(name string) []string {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return nil
	}
	switch norm {
	case "bash", "shell":
		return []string{"shell", "bash"}
	case "edit", "write", "patch":
		return []string{"patch", "edit", "write"}
	case "read":
		return []string{"read"}
	case "glob":
		return []string{"glob"}
	case "grep":
		return []string{"grep"}
	case "webfetch":
		return []string{"webfetch"}
	case "websearch":
		return []string{"websearch"}
	case "subagent", "agent", "task":
		return []string{"subagent"}
	default:
		return []string{norm}
	}
}

func expandToolList(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(names)*2)
	out := make([]string, 0, len(names)*2)
	for _, raw := range names {
		for _, mapped := range MapCanonicalToolNames(raw) {
			if !seen[mapped] {
				seen[mapped] = true
				out = append(out, mapped)
			}
		}
	}
	return out
}

type workspacePolicySettings struct {
	RWPaths     []string `json:"rw_paths"`
	ROPaths     []string `json:"ro_paths"`
	DeniedPaths []string `json:"denied_paths"`
}

// CompilePolicy compiles a Zone 1 PolicyProfile into a yoke-owned OpenCode v2.2.6
// opencode.json document, deterministic server config hash, and per-session Permission.Ruleset.
// Malformed MCPConfigJSON, SettingsJSON, or unknown PermissionMode fail closed.
func CompilePolicy(p adapter.PolicyProfile) (CompiledPolicy, error) {
	return CompilePolicyForWorkDir(p, "")
}

// CompilePolicyForWorkDir compiles a Zone 1 PolicyProfile for a specific session workDir,
// emitting relative AND absolute path rules in Permission.Ruleset for workspace_policy
// ro_paths and denied_paths while stripping workspace_policy from server-level opencode.json.
func CompilePolicyForWorkDir(p adapter.PolicyProfile, workDir string) (CompiledPolicy, error) {
	return compilePolicyInternal(p, workDir, false, "", "")
}

// CompilePolicyForRemoteRun compiles a Zone 1 PolicyProfile into a per-agent opencode.json
// for non-interactive `opencode run --standalone` inside a remote sandbox. Unlike shared
// `opencode serve` (which applies per-session permissions via HTTP POST /api/session),
// `opencode run` evaluates `permissions[]` directly from opencode.json, so this embeds the
// compiled session permissions (tool allow/deny, MCP boundaries, and workspace_policy
// ro_paths/denied_paths) directly into the config document. When providerBaseURL is non-empty,
// it configures providers.<providerID>.settings.baseURL (never forwarding host daemon defaults)
// and registers the session model ID under providers.<providerID>.models so an ID that is not in
// opencode's built-in catalog (a custom model served by the gateway) is accepted instead of
// failing with "Model unavailable".
func CompilePolicyForRemoteRun(p adapter.PolicyProfile, workDir, providerID, providerBaseURL string) (CompiledPolicy, error) {
	return compilePolicyInternal(p, workDir, true, providerID, providerBaseURL)
}

func compilePolicyInternal(p adapter.PolicyProfile, workDir string, embedSessionPerms bool, providerID, providerBaseURL string) (CompiledPolicy, error) {
	mcpServers, allowedMCP, err := compileMCPConfig(p.MCPConfigJSON, p.Trimmed)
	if err != nil {
		return CompiledPolicy{}, fmt.Errorf("compile opencode policy mcp: %w", err)
	}

	compCfg, toolOutCfg, providers, wpCfg, err := compileSettingsJSON(p.SettingsJSON)
	if err != nil {
		return CompiledPolicy{}, fmt.Errorf("compile opencode policy settings: %w", err)
	}

	sessionPerms, err := compileSessionPermissions(p.PermissionMode, p.AllowedTools, p.DisallowedTools, allowedMCP, wpCfg, workDir)
	if err != nil {
		return CompiledPolicy{}, fmt.Errorf("compile opencode policy permissions: %w", err)
	}

	policies := make([]PolicyRule, 0, 1+len(allowedMCP))
	policies = append(policies, PolicyRule{
		Action:   "mcp.use",
		Resource: "*",
		Effect:   "deny",
	})
	for _, name := range allowedMCP {
		policies = append(policies, PolicyRule{
			Action:   "mcp.use",
			Resource: name,
			Effect:   "allow",
		})
	}

	if mcpServers == nil {
		mcpServers = map[string]any{}
	}

	docPerms := []PermissionRule{
		{Action: "*", Resource: "*", Effect: "ask"},
	}
	if embedSessionPerms {
		docPerms = sessionPerms
	}

	if pid := strings.TrimSpace(providerID); pid != "" && strings.TrimSpace(providerBaseURL) != "" {
		providers = applyRemoteProviderBaseURL(providers, pid, strings.TrimSpace(providerBaseURL), remoteSessionModelID(p.Model))
	}

	doc := opencodeConfigDoc{
		Update:      "disable",
		Share:       "disabled",
		Permissions: docPerms,
		Policies:    policies,
		ToolOutput:  toolOutCfg,
		Compaction:  compCfg,
		MCP:         &mcpConfigDoc{Servers: mcpServers},
		Providers:   providers,
	}

	cfgBytes, err := json.Marshal(doc)
	if err != nil {
		return CompiledPolicy{}, fmt.Errorf("marshal opencode config: %w", err)
	}
	sum := sha256.Sum256(cfgBytes)

	return CompiledPolicy{
		ConfigJSON:         cfgBytes,
		ServerConfigHash:   hex.EncodeToString(sum[:]),
		SessionPermissions: sessionPerms,
		SessionModel:       parseModelRef(p.Model),
		ReportCapBytes:     p.ReportCapBytes,
	}, nil
}

// remoteSessionModelID returns the bare model ID from a "provider/model[#variant]" reference
// (or a bare "model[#variant]"), or "" when none is present.
func remoteSessionModelID(model string) string {
	id := strings.TrimSpace(model)
	if _, rest, ok := strings.Cut(id, "/"); ok {
		id = rest
	}
	if i := strings.Index(id, "#"); i >= 0 {
		id = id[:i]
	}
	return strings.TrimSpace(id)
}

func applyRemoteProviderBaseURL(existing map[string]any, providerID, baseURL, modelID string) map[string]any {
	out := make(map[string]any, len(existing)+1)
	for k, v := range existing {
		out[k] = v
	}
	provDoc := map[string]any{}
	if prev, ok := out[providerID].(map[string]any); ok {
		for k, v := range prev {
			provDoc[k] = v
		}
	}
	settings := map[string]any{}
	if prevSet, ok := provDoc["settings"].(map[string]any); ok {
		for k, v := range prevSet {
			settings[k] = v
		}
	}
	settings["baseURL"] = normalizeOpencodeProviderBaseURL(providerID, baseURL)
	if strings.EqualFold(providerID, "openai") {
		if _, hasTransport := settings["transport"]; !hasTransport {
			settings["transport"] = "http"
		}
	}
	provDoc["settings"] = settings
	if modelID != "" {
		// opencode rejects a model ID missing from its catalog ("Model unavailable"). An empty
		// entry registers a custom ID with defaults and merges into (does not replace) a
		// built-in entry, so catalog capabilities are preserved. Never overwrite an entry that
		// settings_json already defines.
		models := map[string]any{}
		if prevModels, ok := provDoc["models"].(map[string]any); ok {
			for k, v := range prevModels {
				models[k] = v
			}
		}
		if _, exists := models[modelID]; !exists {
			models[modelID] = map[string]any{}
		}
		provDoc["models"] = models
	}
	out[providerID] = provDoc
	return out
}

func normalizeOpencodeProviderBaseURL(providerID, raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(providerID)) {
	case "anthropic", "openai":
		if idx := strings.Index(s, "://"); idx >= 0 {
			rest := s[idx+3:]
			if !strings.Contains(rest, "/") {
				return s + "/v1"
			}
		}
	}
	return s
}

func compileSessionPermissions(modeRaw string, allowedRaw, disallowedRaw, allowedMCP []string, wp *workspacePolicySettings, workDir string) ([]PermissionRule, error) {
	mode := strings.TrimSpace(modeRaw)
	allowed := expandToolList(allowedRaw)
	disallowed := expandToolList(disallowedRaw)

	var rules []PermissionRule
	addRule := func(action, resource, effect string) {
		rules = append(rules, PermissionRule{
			Action:   action,
			Resource: resource,
			Effect:   effect,
		})
	}

	var mcpAllowEffect string
	switch mode {
	case "bypassPermissions", "dontAsk":
		mcpAllowEffect = "allow"
		if len(allowed) == 0 {
			addRule("*", "*", "allow")
		} else {
			addRule("*", "*", "deny")
			for _, tool := range allowed {
				addRule(tool, "*", "allow")
			}
		}

	case "acceptEdits":
		mcpAllowEffect = "ask"
		if len(allowed) == 0 {
			addRule("*", "*", "ask")
			for _, tool := range []string{"read", "glob", "grep", "patch", "edit", "write"} {
				addRule(tool, "*", "allow")
			}
		} else {
			addRule("*", "*", "deny")
			for _, tool := range allowed {
				if readOnlyTools[tool] || editTools[tool] {
					addRule(tool, "*", "allow")
				} else {
					addRule(tool, "*", "ask")
				}
			}
		}

	case "plan":
		mcpAllowEffect = "ask"
		addRule("*", "*", "deny")
		if len(allowed) == 0 {
			for _, tool := range []string{"read", "glob", "grep"} {
				addRule(tool, "*", "allow")
			}
		} else {
			for _, tool := range allowed {
				if mutatingSet[tool] {
					continue
				}
				addRule(tool, "*", "allow")
			}
		}
		// Plan mode ALWAYS denies mutating tools regardless of AllowedTools.
		for _, tool := range mutatingTools {
			addRule(tool, "*", "deny")
		}

	case "", "default":
		mcpAllowEffect = "ask"
		if len(allowed) == 0 {
			addRule("*", "*", "ask")
			for _, tool := range []string{"read", "glob", "grep"} {
				addRule(tool, "*", "allow")
			}
		} else {
			addRule("*", "*", "deny")
			for _, tool := range allowed {
				if readOnlyTools[tool] {
					addRule(tool, "*", "allow")
				} else {
					addRule(tool, "*", "ask")
				}
			}
		}

	default:
		return nil, fmt.Errorf("unsupported permission_mode %q", mode)
	}

	// Enforce MCP tool boundaries in the session ruleset as well as opencode.json policies.
	addRule("mcp.use", "*", "deny")
	addRule("mcp.*", "*", "deny")
	addRule("mcp_*", "*", "deny")
	for _, srv := range allowedMCP {
		addRule("mcp.use", srv, mcpAllowEffect)
		addRule("mcp."+srv+".*", "*", mcpAllowEffect)
		addRule("mcp_"+srv+"_*", "*", mcpAllowEffect)
	}

	// Per-session workspace_policy path-deny rules are appended AFTER tool allow rules so
	// deny ALWAYS wins under OpenCode v2's last-matching-rule-wins evaluator.
	if wp != nil {
		for _, raw := range wp.DeniedPaths {
			for _, res := range opencodePathResources(raw, workDir) {
				for _, act := range []string{"read", "patch", "edit", "write", "glob", "grep"} {
					addRule(act, res, "deny")
				}
			}
		}
		for _, raw := range wp.ROPaths {
			for _, res := range opencodePathResources(raw, workDir) {
				for _, act := range []string{"patch", "edit", "write"} {
					addRule(act, res, "deny")
				}
			}
		}
	}

	// Explicit DisallowedTools are ALWAYS appended LAST so deny always wins under
	// OpenCode v2's last-matching-rule-wins evaluator.
	for _, tool := range disallowed {
		addRule(tool, "*", "deny")
	}

	return rules, nil
}

func opencodePathResources(rawPat, workDir string) []string {
	p := strings.TrimSpace(rawPat)
	if p == "" {
		return nil
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return nil
	}

	var bases []string
	if wd := strings.TrimSpace(workDir); wd != "" {
		if abs, err := filepath.Abs(wd); err == nil {
			absSlash := filepath.ToSlash(filepath.Clean(abs))
			bases = append(bases, absSlash)
			if eval, err := filepath.EvalSymlinks(abs); err == nil {
				evalSlash := filepath.ToSlash(filepath.Clean(eval))
				if evalSlash != absSlash {
					bases = append(bases, evalSlash)
				}
			}
		}
	}

	var out []string
	seen := make(map[string]bool)
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}

	if p == "." || p == "*" || p == "**" {
		add("*")
		for _, base := range bases {
			add(base)
			add(base + "/*")
			add(base + "/**")
		}
		return out
	}

	add(p)
	add(p + "/*")
	add(p + "/**")
	if !strings.HasPrefix(p, "**/") && !strings.HasPrefix(p, "/") {
		add("**/" + p)
		add("**/" + p + "/*")
		add("**/" + p + "/**")
	}
	if !strings.HasPrefix(p, "/") {
		for _, base := range bases {
			absTarget := filepath.ToSlash(filepath.Join(base, p))
			add(absTarget)
			add(absTarget + "/*")
			add(absTarget + "/**")
		}
	}
	return out
}

func compileMCPConfig(raw string, trimmed bool) (map[string]any, []string, error) {
	servers := map[string]any{}
	trimmedRaw := strings.TrimSpace(raw)
	if trimmedRaw == "" {
		return servers, nil, nil
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmedRaw), &top); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if top == nil {
		return nil, nil, fmt.Errorf("MCPConfigJSON must be a JSON object")
	}
	if len(top) == 0 {
		return servers, nil, nil
	}

	rawServers, ok := top["mcpServers"]
	if !ok {
		return nil, nil, fmt.Errorf("MCPConfigJSON missing mcpServers object")
	}
	var srvMap map[string]json.RawMessage
	if err := json.Unmarshal(rawServers, &srvMap); err != nil || srvMap == nil {
		return nil, nil, fmt.Errorf("mcpServers must be a JSON object")
	}
	if len(srvMap) == 0 {
		return servers, nil, nil
	}

	names := make([]string, 0, len(srvMap))
	for name := range srvMap {
		names = append(names, name)
	}
	sort.Strings(names)

	var allowedNames []string
	for _, name := range names {
		if strings.TrimSpace(name) == "" {
			return nil, nil, fmt.Errorf("mcpServers contains empty server name")
		}
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(srvMap[name], &entry); err != nil || entry == nil {
			return nil, nil, fmt.Errorf("mcpServers[%q] must be a JSON object", name)
		}

		// Respect explicit enabled:false / disabled:true flags.
		if rawEnabled, hasEnabled := entry["enabled"]; hasEnabled {
			var enabled bool
			if err := json.Unmarshal(rawEnabled, &enabled); err != nil {
				return nil, nil, fmt.Errorf("mcpServers[%q].enabled: %w", name, err)
			}
			if !enabled {
				continue
			}
		}
		if rawDisabled, hasDisabled := entry["disabled"]; hasDisabled {
			var disabled bool
			if err := json.Unmarshal(rawDisabled, &disabled); err != nil {
				return nil, nil, fmt.Errorf("mcpServers[%q].disabled: %w", name, err)
			}
			if disabled {
				continue
			}
		}

		allowedNames = append(allowedNames, name)

		if rawCmd, hasCmd := entry["command"]; hasCmd {
			cmdSlice, err := parseStringOrSlice(rawCmd)
			if err != nil || len(cmdSlice) == 0 {
				return nil, nil, fmt.Errorf("mcpServers[%q].command must be non-empty string or []string", name)
			}
			if rawArgs, hasArgs := entry["args"]; hasArgs {
				var args []string
				if err := json.Unmarshal(rawArgs, &args); err != nil {
					return nil, nil, fmt.Errorf("mcpServers[%q].args: %w", name, err)
				}
				cmdSlice = append(cmdSlice, args...)
			}
			var cwd string
			if rawCwd, hasCwd := entry["cwd"]; hasCwd {
				if err := json.Unmarshal(rawCwd, &cwd); err != nil {
					return nil, nil, fmt.Errorf("mcpServers[%q].cwd: %w", name, err)
				}
			}
			envMap, err := parseOptionalStringMap(entry, "environment", "env")
			if err != nil {
				return nil, nil, fmt.Errorf("mcpServers[%q].env: %w", name, err)
			}
			servers[name] = mcpLocalServer{
				Type:        "local",
				Command:     cmdSlice,
				Cwd:         cwd,
				Environment: envMap,
			}
		} else if rawURL, hasURL := entry["url"]; hasURL {
			var urlStr string
			if err := json.Unmarshal(rawURL, &urlStr); err != nil || strings.TrimSpace(urlStr) == "" {
				return nil, nil, fmt.Errorf("mcpServers[%q].url must be a non-empty string", name)
			}
			headers, err := parseOptionalStringMap(entry, "headers")
			if err != nil {
				return nil, nil, fmt.Errorf("mcpServers[%q].headers: %w", name, err)
			}
			servers[name] = mcpRemoteServer{
				Type:    "remote",
				URL:     urlStr,
				Headers: headers,
			}
		}
		// Entries like {"enabled": true} emitted by internal/spec/compiler.go are allowed in
		// policies/permissions without synthesizing a bogus server command/url entry.
	}

	_ = trimmed
	return servers, allowedNames, nil
}

func parseStringOrSlice(raw json.RawMessage) ([]string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, fmt.Errorf("empty string")
		}
		return []string{s}, nil
	}
	var sl []string
	if err := json.Unmarshal(raw, &sl); err == nil {
		if len(sl) == 0 {
			return nil, fmt.Errorf("empty slice")
		}
		return sl, nil
	}
	return nil, fmt.Errorf("expected string or []string")
}

func parseOptionalStringMap(obj map[string]json.RawMessage, keys ...string) (map[string]string, error) {
	for _, k := range keys {
		raw, ok := obj[k]
		if !ok {
			continue
		}
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		if len(m) == 0 {
			return nil, nil
		}
		return m, nil
	}
	return nil, nil
}

func compileSettingsJSON(raw string) (*compactionConfig, *toolOutputConfig, map[string]any, *workspacePolicySettings, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil, nil, nil, nil
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &top); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if top == nil {
		return nil, nil, nil, nil, fmt.Errorf("SettingsJSON must be a JSON object")
	}

	var compCfg *compactionConfig
	if rawComp, ok := top["compaction"]; ok {
		var compMap map[string]json.RawMessage
		if err := json.Unmarshal(rawComp, &compMap); err != nil || compMap == nil {
			return nil, nil, nil, nil, fmt.Errorf("settings.compaction must be a JSON object")
		}
		cc := &compactionConfig{}
		hasField := false

		if rawAuto, ok := compMap["auto"]; ok {
			var b bool
			if err := json.Unmarshal(rawAuto, &b); err != nil {
				return nil, nil, nil, nil, fmt.Errorf("settings.compaction.auto: %w", err)
			}
			cc.Auto = &b
			hasField = true
		}
		if rawCompactAt, ok := compMap["compact_at"]; ok {
			bufVal, err := translateCompactAtToBuffer(rawCompactAt)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("settings.compaction.compact_at: %w", err)
			}
			if cc.Auto == nil {
				t := true
				cc.Auto = &t
			}
			cc.Buffer = bufVal
			hasField = true
		} else if rawBuf, ok := compMap["buffer"]; ok {
			bufVal, err := parseCompactionBuffer(rawBuf)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("settings.compaction.buffer: %w", err)
			}
			cc.Buffer = bufVal
			hasField = true
		}

		if rawKeepTail, ok := compMap["keep_tail"]; ok {
			toks, err := parseTokenCountJSON(rawKeepTail)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("settings.compaction.keep_tail: %w", err)
			}
			cc.Keep = &compactionKeepConfig{Tokens: toks}
			hasField = true
		} else if rawKeep, ok := compMap["keep"]; ok {
			var keepObj struct {
				Tokens int64 `json:"tokens"`
			}
			if err := json.Unmarshal(rawKeep, &keepObj); err != nil || keepObj.Tokens < 0 {
				return nil, nil, nil, nil, fmt.Errorf("settings.compaction.keep: invalid keep object")
			}
			cc.Keep = &compactionKeepConfig{Tokens: keepObj.Tokens}
			hasField = true
		}

		if hasField {
			compCfg = cc
		}
	}

	var toolOutCfg *toolOutputConfig
	if rawTO, ok := top["tool_output"]; ok {
		var toMap map[string]json.RawMessage
		if err := json.Unmarshal(rawTO, &toMap); err != nil || toMap == nil {
			return nil, nil, nil, nil, fmt.Errorf("settings.tool_output must be a JSON object")
		}
		tc := &toolOutputConfig{}
		hasField := false

		if rawMaxBytes, ok := toMap["max_bytes"]; ok {
			var n int
			if err := json.Unmarshal(rawMaxBytes, &n); err != nil || n <= 0 {
				return nil, nil, nil, nil, fmt.Errorf("settings.tool_output.max_bytes must be a positive integer")
			}
			tc.MaxBytes = n
			hasField = true
		} else if rawShellBytes, ok := toMap["shell_bytes"]; ok {
			var n int
			if err := json.Unmarshal(rawShellBytes, &n); err != nil || n <= 0 {
				return nil, nil, nil, nil, fmt.Errorf("settings.tool_output.shell_bytes must be a positive integer")
			}
			tc.MaxBytes = n
			hasField = true
		}
		if rawMaxLines, ok := toMap["max_lines"]; ok {
			var n int
			if err := json.Unmarshal(rawMaxLines, &n); err != nil || n <= 0 {
				return nil, nil, nil, nil, fmt.Errorf("settings.tool_output.max_lines must be a positive integer")
			}
			tc.MaxLines = n
			hasField = true
		}
		if hasField {
			toolOutCfg = tc
		}
	}

	var providers map[string]any
	if rawProv, ok := top["providers"]; ok {
		var pm map[string]any
		if err := json.Unmarshal(rawProv, &pm); err != nil || pm == nil {
			return nil, nil, nil, nil, fmt.Errorf("settings.providers must be a JSON object")
		}
		if len(pm) > 0 {
			providers = pm
		}
	}

	var wpCfg *workspacePolicySettings
	if rawWP, ok := top["workspace_policy"]; ok {
		var wp workspacePolicySettings
		if err := json.Unmarshal(rawWP, &wp); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("settings.workspace_policy must be a JSON object: %w", err)
		}
		if len(wp.RWPaths) > 0 || len(wp.ROPaths) > 0 || len(wp.DeniedPaths) > 0 {
			wpCfg = &wp
		}
	}

	return compCfg, toolOutCfg, providers, wpCfg, nil
}

func translateCompactAtToBuffer(raw json.RawMessage) (any, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		s = strings.TrimSpace(s)
		if strings.HasSuffix(s, "%") {
			pctStr := strings.TrimSpace(strings.TrimSuffix(s, "%"))
			pct, err := strconv.ParseFloat(pctStr, 64)
			if err != nil || pct <= 0 || pct >= 100 {
				return nil, fmt.Errorf("invalid percentage %q (must be between 1%% and 99%%)", s)
			}
			buf := math.Round((100.0-pct)*10000) / 10000
			bufStr := strconv.FormatFloat(buf, 'f', -1, 64) + "%"
			if !compactionPercentRe.MatchString(bufStr) {
				return nil, fmt.Errorf("computed buffer %q does not match OpenCode percent format", bufStr)
			}
			return bufStr, nil
		}
		return parseTokenCountString(s)
	}
	return parseTokenCountJSON(raw)
}

func parseCompactionBuffer(raw json.RawMessage) (any, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		s = strings.TrimSpace(s)
		if !compactionPercentRe.MatchString(s) {
			return nil, fmt.Errorf("buffer %q must match %s", s, compactionPercentRe.String())
		}
		return s, nil
	}
	return parseTokenCountJSON(raw)
}

func parseTokenCountJSON(raw json.RawMessage) (int64, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return parseTokenCountString(s)
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		if n < 0 {
			return 0, fmt.Errorf("negative token count %d", n)
		}
		return n, nil
	}
	return 0, fmt.Errorf("expected token count string or non-negative integer")
}

func parseTokenCountString(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty token count")
	}
	lower := strings.ToLower(s)
	mult := float64(1)
	switch {
	case strings.HasSuffix(lower, "k"):
		mult = 1000
		lower = strings.TrimSpace(strings.TrimSuffix(lower, "k"))
	case strings.HasSuffix(lower, "m"):
		mult = 1000 * 1000
		lower = strings.TrimSpace(strings.TrimSuffix(lower, "m"))
	}
	v, err := strconv.ParseFloat(lower, 64)
	if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("invalid token count %q", s)
	}
	return int64(math.Round(v * mult)), nil
}
