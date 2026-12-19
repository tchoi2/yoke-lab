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

	// PreToolUseWriteGuardMatcher matches every agy file-mutating tool so the
	// remote Mode B PreToolUse write guard denies writes/edits outside the
	// workspace (including plain files in ancestor directories such as
	// `<workDir>/../file`, `/proc/self/root/...` traversals, and symlinks
	// escaping the workspace) even when `--dangerously-skip-permissions` is active.
	PreToolUseWriteGuardMatcher = "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|sed_file|notebook_edit"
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
// only when explicitly permitted, omits manage_task from the agent frontmatter
// (note: agy 1.5.31/1.5.32/1.6.1 still offers its internal manage_task tool alongside
// run_command, where it is inert and also denied in settings.json whenever
// plan mode or command(*) deny is active), and NEVER includes define_subagent,
// invoke_subagent, manage_subagents, swarm, or run_workflow.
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
	return RenderCustomMainAgentMarkdownWithHooks(agentName, tools, nil)
}

// RenderCustomMainAgentMarkdownWithHooks renders the YAML frontmatter and body
// for yoke's per-turn custom main agent file, keeping `inheritCustomizations: false`
// (so workspace `.agents/` customizations are never loaded) while optionally
// mounting explicit yoke-owned hook directories (e.g. `<HOME>/.gemini/config`)
// via the `hooks:` frontmatter field so yoke's own PreToolUse hooks fire.
func RenderCustomMainAgentMarkdownWithHooks(agentName string, tools []string, hooksDirs []string) string {
	cleanTools := make([]string, 0, len(tools))
	for _, t := range tools {
		nt := strings.TrimSpace(t)
		if nt == "" || forbiddenAgyWhitelistTools[nt] {
			continue
		}
		cleanTools = append(cleanTools, nt)
	}
	var hooksLine string
	cleanHooks := make([]string, 0, len(hooksDirs))
	for _, h := range hooksDirs {
		ch := cleanAbsPath(h)
		if ch != "" && ch != "/" {
			if q, err := json.Marshal(ch); err == nil {
				cleanHooks = append(cleanHooks, string(q))
			}
		}
	}
	if len(cleanHooks) > 0 {
		hooksLine = fmt.Sprintf("hooks: [%s]\n", strings.Join(cleanHooks, ", "))
	}
	return fmt.Sprintf(
		"---\nname: %s\ndescription: yoke policy-compiled main agent\nmainAgent: true\ntools: [%s]\ninheritCustomizations: false\n%s---\n# Instructions\nFollow the user's instructions within your configured tool permissions.\n",
		strings.TrimSpace(agentName),
		strings.Join(cleanTools, ", "),
		hooksLine,
	)
}

// RenderPreToolUseDenyHooksJSON renders the global PreToolUse deny hook config
// written to `<HOME>/.gemini/config/hooks.json` before every turn.
func RenderPreToolUseDenyHooksJSON(scriptPath string) (string, error) {
	return RenderPreToolUseGuardHooksJSON(scriptPath, "")
}

// RenderPreToolUseGuardHooksJSON renders `<HOME>/.gemini/config/hooks.json`
// combining yoke's unconditional subagent/swarm/workflow PreToolUse deny hook
// with an optional PreToolUse workspace-boundary write/edit guard hook.
func RenderPreToolUseGuardHooksJSON(denySubagentScriptPath, writeGuardScriptPath string) (string, error) {
	sp := strings.TrimSpace(denySubagentScriptPath)
	if sp == "" {
		return "", fmt.Errorf("pre-tool deny script path is required")
	}
	entries := []map[string]any{
		{
			"matcher": PreToolUseDenyMatcher,
			"hooks": []map[string]any{
				{
					"type":    "command",
					"command": sp,
				},
			},
		},
	}
	if wp := strings.TrimSpace(writeGuardScriptPath); wp != "" {
		entries = append(entries, map[string]any{
			"matcher": PreToolUseWriteGuardMatcher,
			"hooks": []map[string]any{
				{
					"type":    "command",
					"command": wp,
				},
			},
		})
	}
	doc := map[string]any{
		"yoke-guard": map[string]any{
			"PreToolUse": entries,
		},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("marshal agy PreToolUse deny hooks: %w", err)
	}
	return string(b) + "\n", nil
}

const preToolUseWriteGuardPy = `
import json, os, sys

def deny(reason):
    sys.stdout.write(json.dumps({"decision": "deny", "reason": reason}) + "\n")
    sys.stdout.flush()
    sys.exit(0)

def inside(cand, root):
    return bool(root) and root != "/" and (cand == root or cand.startswith(root + os.sep))

try:
    if len(sys.argv) < 3:
        deny("yoke: write guard error (fail closed)")
    abs_ws_raw = sys.argv[1]
    real_ws_raw = sys.argv[2]
    if not abs_ws_raw or not os.path.isabs(abs_ws_raw):
        deny("yoke: write guard error (fail closed)")
    abs_ws = os.path.normpath(abs_ws_raw)
    real_ws = os.path.realpath(real_ws_raw)
    if abs_ws == "/" or not real_ws or real_ws == "/":
        deny("yoke: write guard error (fail closed)")
    gemini_dir = os.path.normpath(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] else ""

    raw_stdin = sys.stdin.read()
    ev = json.loads(raw_stdin)
    if not isinstance(ev, dict):
        deny("yoke: invalid PreToolUse payload")
    tc = ev.get("toolCall")
    if not isinstance(tc, dict):
        deny("yoke: invalid PreToolUse toolCall")
    args = tc.get("args")
    if not isinstance(args, dict):
        deny("yoke: invalid PreToolUse toolCall args")

    path_keys = ("Path", "path", "TargetFile", "target_file", "FilePath", "file_path", "NotebookPath", "notebook_path")
    raw = ""
    for key in path_keys:
        if key in args and args[key] is not None:
            v = args[key]
            if not isinstance(v, str):
                deny("yoke: non-string file path in write tool call")
            if "\x00" in v:
                deny("yoke: NUL byte in file path")
            sv = v.strip()
            if sv:
                raw = sv
                break
    if not raw:
        deny("yoke: missing file path in write tool call")
    if "\x00" in raw:
        deny("yoke: NUL byte in file path")

    p = raw if os.path.isabs(raw) else os.path.join(abs_ws, raw)
    p_norm = os.path.normpath(p)
    p_real = os.path.realpath(p)
    if not p_real or "\x00" in p_real:
        deny("yoke: write guard error (fail closed)")

    if gemini_dir and (inside(p_norm, gemini_dir) or inside(p_real, gemini_dir)):
        deny("yoke: write to harness home .gemini is denied")

    norm_ok = (p_norm.startswith(abs_ws + os.sep) or p_norm.startswith(real_ws + os.sep))
    real_ok = p_real.startswith(real_ws + os.sep)
    if not (norm_ok and real_ok):
        deny("yoke: write outside workspace is denied")

    sys.stdout.write(json.dumps({"decision": "allow"}) + "\n")
    sys.stdout.flush()
except SystemExit:
    raise
except BaseException:
    deny("yoke: write guard error (fail closed)")
`

const preToolUseWriteGuardNode = `
const fs = require('fs');
const path = require('path');

function deny(reason) {
  process.stdout.write(JSON.stringify({ decision: 'deny', reason }) + '\n');
  process.exit(0);
}

function inside(cand, root) {
  return Boolean(root) && root !== '/' && (cand === root || cand.startsWith(root + path.sep));
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function resolveRealPath(target) {
  const norm = path.normalize(target);
  const parts = [];
  let cur = norm;
  while (true) {
    try {
      const rp = fs.realpathSync(cur);
      return parts.length ? path.join(rp, ...parts.reverse()) : rp;
    } catch (e) {
      if (!e || (e.code !== 'ENOENT' && e.code !== 'ENOTDIR')) {
        throw e;
      }
      const parent = path.dirname(cur);
      if (parent === cur) return norm;
      parts.push(path.basename(cur));
      cur = parent;
    }
  }
}

try {
  const absWSRaw = process.argv[1] || '';
  const realWSRaw = process.argv[2] || absWSRaw;
  if (!absWSRaw || !path.isAbsolute(absWSRaw)) {
    deny('yoke: write guard error (fail closed)');
  }
  const absWS = path.normalize(absWSRaw);
  const realWS = fs.realpathSync(realWSRaw);
  if (absWS === '/' || !realWS || realWS === '/') {
    deny('yoke: write guard error (fail closed)');
  }
  const geminiDir = process.argv[3] ? path.normalize(process.argv[3]) : '';

  const ev = JSON.parse(fs.readFileSync(0, 'utf8'));
  if (!isPlainObject(ev)) deny('yoke: invalid PreToolUse payload');
  const tc = ev.toolCall;
  if (!isPlainObject(tc)) deny('yoke: invalid PreToolUse toolCall');
  const args = tc.args;
  if (!isPlainObject(args)) deny('yoke: invalid PreToolUse toolCall args');

  const pathKeys = ['Path', 'path', 'TargetFile', 'target_file', 'FilePath', 'file_path', 'NotebookPath', 'notebook_path'];
  let raw = '';
  for (const key of pathKeys) {
    if (Object.prototype.hasOwnProperty.call(args, key) && args[key] !== undefined && args[key] !== null) {
      const v = args[key];
      if (typeof v !== 'string') deny('yoke: non-string file path in write tool call');
      if (v.includes('\0')) deny('yoke: NUL byte in file path');
      const sv = v.trim();
      if (sv) {
        raw = sv;
        break;
      }
    }
  }
  if (!raw) deny('yoke: missing file path in write tool call');
  if (raw.includes('\0')) deny('yoke: NUL byte in file path');

  const p = path.isAbsolute(raw) ? raw : path.join(absWS, raw);
  const pNorm = path.normalize(p);
  const pReal = resolveRealPath(p);
  if (!pReal || pReal.includes('\0')) {
    deny('yoke: write guard error (fail closed)');
  }

  if (geminiDir && (inside(pNorm, geminiDir) || inside(pReal, geminiDir))) {
    deny('yoke: write to harness home .gemini is denied');
  }
  const normOK = pNorm.startsWith(absWS + path.sep) || pNorm.startsWith(realWS + path.sep);
  const realOK = pReal.startsWith(realWS + path.sep);
  if (!(normOK && realOK)) {
    deny('yoke: write outside workspace is denied');
  }
  process.stdout.write(JSON.stringify({ decision: 'allow' }) + '\n');
} catch (_) {
  deny('yoke: write guard error (fail closed)');
}
`

// RenderPreToolUseWriteGuardScript renders a hardened POSIX shell PreToolUse
// hook script that enforces workspace-only write/edit boundaries even when
// `--dangerously-skip-permissions` is active. It pins cwd to "/", clears
// Python/Node import-hijack env vars, dispatches strictly to trusted absolute
// interpreter paths (Python 3 `-I -S -B` or Node `--no-warnings`), wraps both
// interpreter bodies and the outer shell wrapper in a fail-closed deny handler,
// and rejects any lexical (`..`, `/proc/self/root/...`), NUL-byte, malformed
// payload, or symlink escape outside workDir.
func RenderPreToolUseWriteGuardScript(absWorkDir, realWorkDir, homeDir string) (string, error) {
	absWD := cleanAbsPath(absWorkDir)
	realWD := cleanAbsPath(realWorkDir)
	if absWD == "" || absWD == "/" {
		return "", fmt.Errorf("write guard requires non-root absolute workdir, got %q", absWorkDir)
	}
	if realWD == "" || realWD == "/" {
		realWD = absWD
	}
	geminiDir := ""
	if cleanHome := cleanAbsPath(homeDir); cleanHome != "" && cleanHome != "/" {
		geminiDir = filepath.Join(cleanHome, ".gemini")
	}
	shQuote := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("deny_fc() {\n")
	b.WriteString("  printf '{\"decision\":\"deny\",\"reason\":\"yoke: write guard error (fail closed)\"}\\n'\n")
	b.WriteString("  exit 0\n")
	b.WriteString("}\n")
	b.WriteString("cd / || deny_fc\n")
	b.WriteString("unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT PYTHONWARNINGS PYTHONOPTIMIZE PYTHONNOUSERSITE NODE_OPTIONS NODE_PATH\n")
	b.WriteString("export NODE_PATH=\"\"\n")
	b.WriteString("export PYTHONDONTWRITEBYTECODE=1\n")
	b.WriteString("if [ -x /usr/bin/python3 ]; then\n")
	fmt.Fprintf(&b, "  out=$(/usr/bin/python3 -I -S -B -c %s %s %s %s 2>/dev/null) || deny_fc\n",
		shQuote(preToolUseWriteGuardPy), shQuote(absWD), shQuote(realWD), shQuote(geminiDir))
	b.WriteString("elif [ -x /usr/local/bin/python3 ]; then\n")
	fmt.Fprintf(&b, "  out=$(/usr/local/bin/python3 -I -S -B -c %s %s %s %s 2>/dev/null) || deny_fc\n",
		shQuote(preToolUseWriteGuardPy), shQuote(absWD), shQuote(realWD), shQuote(geminiDir))
	b.WriteString("elif [ -x /usr/local/bin/node ]; then\n")
	fmt.Fprintf(&b, "  out=$(/usr/local/bin/node --no-warnings -e %s %s %s %s 2>/dev/null) || deny_fc\n",
		shQuote(preToolUseWriteGuardNode), shQuote(absWD), shQuote(realWD), shQuote(geminiDir))
	b.WriteString("elif [ -x /usr/bin/node ]; then\n")
	fmt.Fprintf(&b, "  out=$(/usr/bin/node --no-warnings -e %s %s %s %s 2>/dev/null) || deny_fc\n",
		shQuote(preToolUseWriteGuardNode), shQuote(absWD), shQuote(realWD), shQuote(geminiDir))
	b.WriteString("else\n")
	b.WriteString("  cat >/dev/null\n")
	b.WriteString("  deny_fc\n")
	b.WriteString("fi\n")
	b.WriteString("[ -n \"$out\" ] || deny_fc\n")
	b.WriteString("printf '%s\\n' \"$out\"\n")
	return b.String(), nil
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
	return CompileSettingsJSONForHomeAndDenyDirs(profile, homeDir, nil)
}

// CompileSettingsJSONForHomeAndDenyDirs compiles a Zone 1 PolicyProfile into a
// strictly validated JSON object for `agy --settings`, emitting literal-dir
// `write_file(<dir>)` and `edit_file(<dir>)` deny rules for `<homeDir>/.gemini`
// AND every absolute directory in extraDenyDirs (such as all outside-workspace
// sibling directories along the `/` -> `workDir` chain so writes outside the
// workspace are denied even when `--dangerously-skip-permissions` is active).
func CompileSettingsJSONForHomeAndDenyDirs(profile adapter.PolicyProfile, homeDir string, extraDenyDirs []string) (string, error) {
	settings := map[string]any{
		"allowNonWorkspaceAccess": false,
		"disableSlashCommands":    true,
	}

	roPaths, deniedPaths := extractWorkspacePolicyPaths(profile.SettingsJSON)
	denyRules := compileDenyRules(profile.PermissionMode, profile.DisallowedTools, roPaths, deniedPaths, homeDir, extraDenyDirs)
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

func compileDenyRules(permissionMode string, disallowedTools, roPaths, deniedPaths []string, homeDir string, extraDenyDirs []string) []string {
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
	for _, rawDir := range extraDenyDirs {
		if cleanDir := cleanAbsPath(rawDir); cleanDir != "" && cleanDir != "/" {
			rules = append(rules,
				fmt.Sprintf("write_file(%s)", cleanDir),
				fmt.Sprintf("edit_file(%s)", cleanDir),
			)
		}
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
