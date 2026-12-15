package agy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/tchoi2/yoke/internal/adapter"
)

const (
	// PreToolUseDenyMatcher matches every agy tool capable of spawning a nested
	// session, reloading workspace extensions mid-turn, scheduling background
	// triggers, or messaging across agents.
	PreToolUseDenyMatcher = "define_subagent|invoke_subagent|manage_subagents|browser_subagent|swarm|run_workflow|schedule|send_message"

	// PreToolUseDenyScriptBody is a static, input-free shell hook that always
	// emits an explicit deny JSON response (since user PreToolUse hooks fail
	// open on execution errors).
	PreToolUseDenyScriptBody = "#!/bin/sh\ncat >/dev/null\nprintf '{\"decision\":\"deny\",\"reason\":\"yoke: subagent, swarm, and workflow tools are disabled\"}\\n'\n"
)

// ToolWhitelistOptions controls optional tools that may be included in the
// yoke-generated custom main agent's tool whitelist.
type ToolWhitelistOptions struct {
	// AllowWebSearch permits adding search_web when policy egress allows it.
	AllowWebSearch bool
	// Interactive permits adding ask_question for interactive turns (false in headless print mode).
	Interactive bool
}

// forbiddenAgyWhitelistTools lists tools that MUST NEVER be included in a
// yoke-generated agy main agent whitelist.
var forbiddenAgyWhitelistTools = map[string]bool{
	"define_subagent":  true,
	"invoke_subagent":  true,
	"manage_subagents": true,
	"browser_subagent": true,
	"swarm":            true,
	"run_workflow":     true,
	"manage_task":      true,
	"schedule":         true,
	"send_message":     true,
}

// GenerateRandomAgentName returns a fresh 32-character lowercase hex agent name
// for yoke's per-turn custom main agent file.
func GenerateRandomAgentName() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate random agy agent name: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// CompileToolWhitelist compiles a minimal, policy-enforced native agy tool
// whitelist for yoke's per-turn custom main agent. It starts from the smallest
// set (read_file, write_file, edit_file, run_command, update_steps), drops
// run_command when command(*) is denied, drops write_file and edit_file in plan
// mode (or when write/edit is denied), optionally adds search_web/ask_question
// only when explicitly permitted, keeps manage_task out, and NEVER includes
// define_subagent, invoke_subagent, manage_subagents, swarm, or run_workflow.
func CompileToolWhitelist(profile adapter.PolicyProfile, opts ToolWhitelistOptions) []string {
	denyRead := false
	denyWrite := false
	denyEdit := false
	denyCommand := false
	denyWebSearch := false
	denyAsk := false
	denyUpdateSteps := false

	if strings.EqualFold(strings.TrimSpace(profile.PermissionMode), "plan") {
		denyWrite = true
		denyEdit = true
		denyCommand = true
	}

	for _, raw := range profile.DisallowedTools {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" {
			continue
		}
		if low == "*" {
			denyWrite = true
			denyEdit = true
			denyCommand = true
			continue
		}
		// Extract bare tool/rule prefix if unified syntax like "command(*)" is passed.
		prefix := low
		arg := "*"
		if idx := strings.IndexByte(low, '('); idx > 0 && strings.HasSuffix(low, ")") {
			prefix = strings.TrimSpace(low[:idx])
			arg = strings.TrimSpace(low[idx+1 : len(low)-1])
		}
		// Only drop a tool from the whitelist when the deny rule covers all invocations (* or **),
		// leaving path-scoped denies to permissions.deny.
		isGlobalDeny := arg == "" || arg == "*" || arg == "**"
		if !isGlobalDeny {
			continue
		}
		switch prefix {
		case "bash", "shell", "execute", "command", "run_command":
			denyCommand = true
		case "write", "write_file", "write_to_file":
			denyWrite = true
			denyEdit = true
		case "edit", "edit_file", "replace_file_content", "multi_replace_file_content", "sed_file":
			denyEdit = true
		case "read", "read_file", "view_file":
			denyRead = true
		case "search_web", "web_search", "web":
			denyWebSearch = true
		case "ask_question":
			denyAsk = true
		case "update_steps":
			denyUpdateSteps = true
		}
	}

	var allowSet map[string]bool
	if len(profile.AllowedTools) > 0 {
		allowSet = make(map[string]bool)
		for _, raw := range profile.AllowedTools {
			low := strings.ToLower(strings.TrimSpace(raw))
			if low == "" {
				continue
			}
			prefix := low
			if idx := strings.IndexByte(low, '('); idx > 0 && strings.HasSuffix(low, ")") {
				prefix = strings.TrimSpace(low[:idx])
			}
			switch prefix {
			case "*":
				allowSet["read_file"] = true
				allowSet["write_file"] = true
				allowSet["edit_file"] = true
				allowSet["run_command"] = true
				allowSet["update_steps"] = true
				allowSet["search_web"] = true
				allowSet["ask_question"] = true
			case "read", "read_file", "view_file", "grep", "glob", "find_by_name", "grep_search", "list_dir":
				allowSet["read_file"] = true
			case "write", "write_file", "write_to_file":
				allowSet["write_file"] = true
			case "edit", "edit_file", "replace_file_content", "multi_replace_file_content", "sed_file":
				allowSet["edit_file"] = true
			case "bash", "shell", "execute", "command", "run_command":
				allowSet["run_command"] = true
			case "update_steps":
				allowSet["update_steps"] = true
			case "search_web", "web_search", "web":
				allowSet["search_web"] = true
			case "ask_question":
				allowSet["ask_question"] = true
			}
		}
		// Keep update_steps available for structured progress reporting unless explicitly disallowed.
		allowSet["update_steps"] = true
	}

	allowed := func(tool string) bool {
		if forbiddenAgyWhitelistTools[tool] {
			return false
		}
		if allowSet != nil && !allowSet[tool] {
			return false
		}
		return true
	}

	var out []string
	if !denyRead && allowed("read_file") {
		out = append(out, "read_file")
	}
	if !denyWrite && allowed("write_file") {
		out = append(out, "write_file")
	}
	if !denyEdit && allowed("edit_file") {
		out = append(out, "edit_file")
	}
	if !denyCommand && allowed("run_command") {
		out = append(out, "run_command")
	}
	if !denyUpdateSteps && allowed("update_steps") {
		out = append(out, "update_steps")
	}
	if opts.AllowWebSearch && !denyWebSearch && allowed("search_web") {
		out = append(out, "search_web")
	}
	if opts.Interactive && !denyAsk && allowed("ask_question") {
		out = append(out, "ask_question")
	}
	return out
}

// RenderCustomMainAgentMarkdown renders the YAML frontmatter and body for
// yoke's per-turn custom main agent file (`<HOME>/.gemini/config/agents/<name>.md`).
func RenderCustomMainAgentMarkdown(agentName string, tools []string) string {
	cleanTools := make([]string, 0, len(tools))
	for _, t := range tools {
		nt := strings.TrimSpace(t)
		if nt == "" || forbiddenAgyWhitelistTools[nt] {
			continue
		}
		cleanTools = append(cleanTools, nt)
	}
	return fmt.Sprintf(
		"---\nname: %s\ndescription: yoke policy-compiled main agent\nmainAgent: true\ntools: [%s]\ninheritCustomizations: false\n---\n# Instructions\nFollow the user's instructions within your configured tool permissions.\n",
		strings.TrimSpace(agentName),
		strings.Join(cleanTools, ", "),
	)
}

// RenderPreToolUseDenyHooksJSON renders the global PreToolUse deny hook config
// written to `<HOME>/.gemini/config/hooks.json` before every turn.
func RenderPreToolUseDenyHooksJSON(scriptPath string) (string, error) {
	sp := strings.TrimSpace(scriptPath)
	if sp == "" {
		return "", fmt.Errorf("pre-tool deny script path is required")
	}
	doc := map[string]any{
		"yoke-guard": map[string]any{
			"PreToolUse": []map[string]any{
				{
					"matcher": PreToolUseDenyMatcher,
					"hooks": []map[string]any{
						{
							"type":    "command",
							"command": sp,
						},
					},
				},
			},
		},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("marshal agy PreToolUse deny hooks: %w", err)
	}
	return string(b) + "\n", nil
}

// allowedAgySettingsKeys is the exact set of top-level keys accepted by `agy --settings`.
// Any key outside this set causes `agy` to exit with "unknown setting".
var allowedAgySettingsKeys = map[string]bool{
	"permissions":             true,
	"toolPermission":          true,
	"allowNonWorkspaceAccess": true,
	"statusLine":              true,
	"model":                   true,
	"enableTerminalSandbox":   true,
	"sandboxProxy":            true,
	"disableSlashCommands":    true,
}

// CompileSettingsJSON compiles a Zone 1 PolicyProfile into a strictly validated
// JSON object containing only keys recognized by `agy --settings`.
func CompileSettingsJSON(profile adapter.PolicyProfile) (string, error) {
	return CompileSettingsJSONForHome(profile, "")
}

// CompileSettingsJSONForHome compiles a Zone 1 PolicyProfile into a strictly
// validated JSON object containing only keys recognized by `agy --settings`.
// When homeDir is non-empty, it also emits literal-directory deny rules for
// `<homeDir>/.gemini` (without `/**`, which agy does not match on HOME paths).
func CompileSettingsJSONForHome(profile adapter.PolicyProfile, homeDir string) (string, error) {
	settings := map[string]any{
		"allowNonWorkspaceAccess": false,
		"disableSlashCommands":    true,
	}

	roPaths, deniedPaths := extractWorkspacePolicyPaths(profile.SettingsJSON)
	denyRules := compileDenyRules(profile.PermissionMode, profile.DisallowedTools, roPaths, deniedPaths, homeDir)
	allowRules := compileAllowRules(profile.AllowedTools)

	if len(denyRules) > 0 || len(allowRules) > 0 {
		perms := map[string]any{}
		if len(denyRules) > 0 {
			perms["deny"] = denyRules
		}
		if len(allowRules) > 0 {
			perms["allow"] = allowRules
		}
		settings["permissions"] = perms
	}

	if err := ValidateSettingsMap(settings); err != nil {
		return "", err
	}
	b, err := json.Marshal(settings)
	if err != nil {
		return "", fmt.Errorf("marshal agy settings: %w", err)
	}
	return string(b), nil
}

// ValidateSettingsMap ensures every top-level key in m is accepted by `agy --settings`.
func ValidateSettingsMap(m map[string]any) error {
	for k := range m {
		if !allowedAgySettingsKeys[k] {
			return fmt.Errorf("unsupported agy --settings key %q", k)
		}
	}
	return nil
}

// MapPermissionMode maps a yoke spec permission_mode to agy's --mode flag and
// whether --dangerously-skip-permissions should be passed alongside yoke's
// own jail + workspace policy + permissions.deny enforcement.
func MapPermissionMode(specMode string) (agyMode string, skipPermissions bool) {
	switch strings.ToLower(strings.TrimSpace(specMode)) {
	case "plan":
		return "plan", false
	case "acceptedits", "accept-edits", "accept_edits":
		return "accept-edits", true
	case "auto", "bypasspermissions", "dontask", "":
		return "auto", true
	default:
		// Headless print mode cannot answer interactive permission prompts;
		// enforce safety through yoke's jail, workspace policy, and permissions.deny.
		return "auto", true
	}
}

// planModeDenyRules blocks all mutating agy tools when permission_mode == "plan".
// agy's --mode plan has no effect when --disable-slash-commands is enabled, so
// read-only plan mode is enforced explicitly through permissions.deny.
var planModeDenyRules = []string{
	"command(*)",
	"manage_task(*)",
	"write_file(*)",
	"edit_file(*)",
	"write_to_file(*)",
	"replace_file_content(*)",
	"multi_replace_file_content(*)",
	"sed_file(*)",
	"notebook_edit(*)",
	"notebook_execution(*)",
	"delete_knowledge(*)",
	"run_command(*)",
	"run_workflow(*)",
	"schedule(*)",
}

func compileDenyRules(permissionMode string, disallowedTools, roPaths, deniedPaths []string, homeDir string) []string {
	var rules []string
	if strings.EqualFold(strings.TrimSpace(permissionMode), "plan") {
		rules = append(rules, planModeDenyRules...)
	}
	if cleanHome := cleanAbsPath(homeDir); cleanHome != "" && cleanHome != "/" {
		geminiDir := filepath.Join(cleanHome, ".gemini")
		// Literal directory paths (no /** glob): agy enforces literal-dir denies
		// against HOME writes even when --dangerously-skip-permissions is set.
		rules = append(rules,
			fmt.Sprintf("write_file(%s)", geminiDir),
			fmt.Sprintf("edit_file(%s)", geminiDir),
		)
	}
	for _, raw := range disallowedTools {
		rules = append(rules, mapToolToAgyRules(raw)...)
	}
	// Whenever command(*) is denied, also deny manage_task(*) in settings.json.
	for _, r := range rules {
		if strings.EqualFold(strings.TrimSpace(r), "command(*)") {
			rules = append(rules, "manage_task(*)")
			break
		}
	}
	for _, raw := range deniedPaths {
		for _, pat := range agyPathGlobs(raw) {
			rules = append(rules,
				fmt.Sprintf("write_file(%s)", pat),
				fmt.Sprintf("view_file(%s)", pat),
				fmt.Sprintf("read_file(%s)", pat),
			)
		}
	}
	for _, raw := range roPaths {
		for _, pat := range agyPathGlobs(raw) {
			rules = append(rules, fmt.Sprintf("write_file(%s)", pat))
		}
	}
	return dedupePreserveOrder(rules)
}

func compileAllowRules(allowedTools []string) []string {
	var rules []string
	for _, raw := range allowedTools {
		rules = append(rules, mapToolToAgyRules(raw)...)
	}
	return dedupePreserveOrder(rules)
}

// mapToolToAgyRules translates yoke/canonical tool names into agy's unified
// rule syntax `<rule>(<glob>)` (e.g. `command(*)`, `write_file(*)`).
func mapToolToAgyRules(raw string) []string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return nil
	}
	// Preserve explicit unified rules such as "command(*)" or "write_file(src/**)".
	if idx := strings.IndexByte(t, '('); idx > 0 && strings.HasSuffix(t, ")") {
		return []string{t}
	}
	switch strings.ToLower(t) {
	case "*":
		return []string{"command(*)", "write_file(*)"}
	case "bash", "shell", "execute", "command", "run_command":
		return []string{"command(*)"}
	case "write", "write_file", "write_to_file":
		return []string{"write_file(*)"}
	case "edit", "replace_file_content", "multi_replace_file_content", "sed_file":
		return []string{"write_file(*)"}
	case "read", "read_file", "view_file":
		return []string{"view_file(*)", "read_file(*)"}
	default:
		return []string{t + "(*)"}
	}
}

func agyPathGlobs(raw string) []string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return nil
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	if p == "." || p == "*" || p == "**" {
		return []string{"*"}
	}
	var out []string
	if strings.HasSuffix(p, "/") {
		base := strings.TrimSuffix(p, "/")
		if base == "" {
			return []string{"*"}
		}
		out = append(out, base+"/**")
		if !strings.HasPrefix(base, "**/") && !strings.HasPrefix(base, "/") {
			out = append(out, "**/"+base+"/**")
		}
		return dedupePreserveOrder(out)
	}
	out = append(out, p)
	if !strings.HasPrefix(p, "**/") && !strings.HasPrefix(p, "/") {
		out = append(out, "**/"+p)
	}
	if !strings.ContainsAny(p, "*?[") {
		out = append(out, p+"/**")
		if !strings.HasPrefix(p, "**/") && !strings.HasPrefix(p, "/") {
			out = append(out, "**/"+p+"/**")
		}
	}
	return dedupePreserveOrder(out)
}

func dedupePreserveOrder(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
