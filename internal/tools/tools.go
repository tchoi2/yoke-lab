package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// SubagentRunner executes an isolated child subagent loop inside the same session.db.
type SubagentRunner interface {
	RunSubagent(ctx context.Context, role, prompt, model, effort string, readOnly bool) (string, error)
}

// CrossHarnessWorkerReq describes a cross-harness managed worker delegation request.
type CrossHarnessWorkerReq struct {
	ID              string
	ParentID        string
	Title           string
	Cwd             string
	Prompt          string
	Harness         string
	SpecRef         string
	BudgetUSD       float64
	OwnerPrincipal  string
	SenderPrincipal string
}

// CrossHarnessWorkerResp describes a managed worker spawned by CrossHarnessController.
type CrossHarnessWorkerResp struct {
	AgentID        string
	Harness        string
	SpecPin        string
	FoundingTaskID string
}

// CrossHarnessController is optionally implemented by SessionController to delegate
// workers across harnesses through Zone 1 Orchestrator.SpawnManagedAgent guardrails.
type CrossHarnessController interface {
	SpawnManagedWorker(ctx context.Context, req CrossHarnessWorkerReq) (CrossHarnessWorkerResp, error)
}

// SessionController provides cross-session worker orchestration (via SessionManager or api.sock).
// Every read/mutate method accepts callerSessionID so Zone 1 enforces owner-based authorization.
type SessionController interface {
	CreateWorkerSession(ctx context.Context, parentID, title, cwd, prompt, template, model, effort string, worktree bool) (store.SessionMeta, error)
	AvailableModelsHint() string
	SendToSession(ctx context.Context, callerSessionID, sessionID, message string, mode store.DeliveryMode) error
	ListSessionsSummary(ctx context.Context, callerSessionID string, includeArchived bool) (string, error)
	InspectSessionSummary(ctx context.Context, callerSessionID, sessionID string, tailMessages int) (string, error)
	CancelSessionRun(ctx context.Context, callerSessionID, sessionID string) error
	ArchiveTargetSession(ctx context.Context, callerSessionID, sessionID string) error
}

// ExecOutput captures the result of a single tool call.
type ExecOutput struct {
	OutputText  string
	SpillPath   string
	IsTruncated bool
	IsError     bool
	ExtraParts  []store.MessagePart // e.g. BlobRef for view_image
}

// Registry binds session-scoped state (cwd, read-hash tracker, blob store, optional controllers) to tool execution.
type Registry struct {
	SessionID   string
	Cwd         string
	ReadOnly    bool // True for observer subagents & KindHeartbeat: hides write/edit/orchestration tools while keeping bash for UNIX inspection
	FlushOnly   bool // True during Stage 1 memory flush (allows ONLY read, write, edit; disables bash)
	Store       *store.SessionStore
	Subagents   SubagentRunner
	Sessions    SessionController
	OnBashChunk func(callID, chunk string)

	// Optional Zone 1 policy fields (zero-value preserves 100% existing behavior).
	AllowedTools      []string
	DisallowedTools   []string
	ROPaths           []string
	DeniedPaths       []string
	OutputCapBytes    int
	StrictMCP         bool
	AllowedMCPServers []string
	Sandbox           sandbox.Provider
	Executor          executor.WorkspaceExecutor // Optional Contract C2 remote executor; when non-nil, OS tools execute strictly through Executor.
	PermissionPrompt  func(ctx context.Context, toolName string, args json.RawMessage) (allow bool, reason string, err error)

	// yoke-lab Vault MCP & two-way sealed enclave hooks
	VaultMCP           *VaultMCPClient
	SessionEgress      string
	CheckEnclaveAccess func(targetSessionID string) error

	mu              sync.Mutex
	readHashes      map[string]string
	hasModelHint    bool
	modelHintFP     string
	cachedModelHint string
}

// CanonicalToolName normalizes tool names case-insensitively to canonical yoke tool identifiers.
func CanonicalToolName(name string) string {
	norm := strings.ToLower(strings.TrimSpace(name))
	switch norm {
	case "bash", "shell", "execute":
		return "bash"
	case "read":
		return "read"
	case "write":
		return "write"
	case "edit", "patch":
		return "edit"
	case "view_image":
		return "view_image"
	case "glob":
		return "glob"
	case "grep":
		return "grep"
	default:
		return norm
	}
}

func isMutatingTool(canon string) bool {
	switch canon {
	case "write", "edit", "bash":
		return true
	default:
		return false
	}
}

func (r *Registry) checkToolPolicy(name string) error {
	canon := CanonicalToolName(name)
	for _, d := range r.DisallowedTools {
		cd := CanonicalToolName(d)
		if cd == "" {
			continue
		}
		if cd == "*" || cd == canon {
			return fmt.Errorf("tool %q is disallowed by policy", name)
		}
	}
	if strings.HasPrefix(canon, "mcp_") || strings.HasPrefix(canon, "mcp.") {
		if r.StrictMCP || len(r.AllowedMCPServers) > 0 {
			var srv string
			if strings.HasPrefix(canon, "mcp_") {
				srv, _, _ = strings.Cut(strings.TrimPrefix(canon, "mcp_"), "_")
			} else {
				srv, _, _ = strings.Cut(strings.TrimPrefix(canon, "mcp."), ".")
			}
			allowed := false
			for _, s := range r.AllowedMCPServers {
				if strings.EqualFold(strings.TrimSpace(s), srv) {
					allowed = true
					break
				}
			}
			if !allowed {
				return fmt.Errorf("mcp tool %q (server %q) is blocked by mcp_config policy", name, srv)
			}
		}
	}
	if len(r.AllowedTools) > 0 {
		allowed := false
		for _, a := range r.AllowedTools {
			ca := CanonicalToolName(a)
			if ca == "" {
				continue
			}
			if ca == "*" || ca == canon {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("tool %q is not in allowed_tools policy", name)
		}
	}
	return nil
}

// resolveCanonicalPath cleans p and resolves symlinks on the deepest existing ancestor
// so "../" traversal and symlinks pointing into denied/RO directories cannot escape checks.
func resolveCanonicalPath(p string) string {
	clean := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved)
	}
	// Walk upward until an existing ancestor resolves through symlinks, then reattach tail.
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
	return clean
}

func (r *Registry) workspaceRelativeCandidates(absPath string) []string {
	var cands []string
	addCand := func(base, target string) {
		if base == "" || target == "" {
			return
		}
		rel, err := filepath.Rel(base, target)
		if err != nil {
			return
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		rel = strings.TrimPrefix(rel, "./")
		for _, ex := range cands {
			if ex == rel {
				return
			}
		}
		cands = append(cands, rel)
	}

	cwdClean := filepath.Clean(r.Cwd)
	cwdCanon := resolveCanonicalPath(cwdClean)
	targetClean := filepath.Clean(absPath)
	targetCanon := resolveCanonicalPath(targetClean)

	addCand(cwdClean, targetClean)
	addCand(cwdCanon, targetCanon)
	addCand(cwdClean, targetCanon)
	addCand(cwdCanon, targetClean)
	return cands
}

// MatchWorkspacePath reports whether workspace-relative path rel matches any pattern in patterns.
func MatchWorkspacePath(rel string, patterns []string) bool {
	rel = filepath.ToSlash(filepath.Clean(rel))
	rel = strings.TrimPrefix(rel, "./")
	outside := rel == ".." || strings.HasPrefix(rel, "../")
	for _, rawPat := range patterns {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			continue
		}
		pat = filepath.ToSlash(pat)
		pat = strings.TrimPrefix(pat, "./")

		if pat == "." || pat == "*" || pat == "**" {
			if !outside {
				return true
			}
			continue
		}

		// Trailing slash denotes a directory prefix (e.g. "readonly/", ".secrets/").
		if strings.HasSuffix(pat, "/") {
			dir := strings.TrimSuffix(pat, "/")
			if rel == dir || strings.HasPrefix(rel, dir+"/") {
				return true
			}
			continue
		}

		if strings.Contains(pat, "**") {
			if matchDoubleStar(pat, rel) {
				return true
			}
			continue
		}

		if strings.ContainsAny(pat, "*?[") {
			if ok, _ := filepath.Match(pat, rel); ok {
				return true
			}
			if !strings.Contains(pat, "/") {
				if ok, _ := filepath.Match(pat, filepath.Base(rel)); ok {
					return true
				}
			}
			// Match against any parent directory prefix if pattern targets a directory glob.
			if ok, _ := filepath.Match(pat+"/*", rel); ok {
				return true
			}
			continue
		}

		// Exact file or directory prefix match (e.g. "readonly" matches "readonly/config.txt").
		if rel == pat || strings.HasPrefix(rel, pat+"/") {
			return true
		}
	}
	return false
}

func matchDoubleStar(pattern, path string) bool {
	patSegs := strings.Split(pattern, "/")
	pathSegs := strings.Split(path, "/")
	return matchSegs(patSegs, pathSegs)
}

func matchSegs(pat, path []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for len(pat) > 1 && pat[1] == "**" {
				pat = pat[1:]
			}
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(path); i++ {
				if matchSegs(pat[1:], path[i:]) {
					return true
				}
			}
			return false
		}
		if len(path) == 0 {
			return false
		}
		ok, err := filepath.Match(pat[0], path[0])
		if err != nil || !ok {
			return false
		}
		pat = pat[1:]
		path = path[1:]
	}
	return len(path) == 0
}

func (r *Registry) checkPathPolicy(rawPath, absPath string, isWrite bool) error {
	if len(r.DeniedPaths) == 0 && (!isWrite || len(r.ROPaths) == 0) {
		return nil
	}
	cands := r.workspaceRelativeCandidates(absPath)
	if len(r.DeniedPaths) > 0 {
		for _, rel := range cands {
			if MatchWorkspacePath(rel, r.DeniedPaths) {
				return fmt.Errorf("path %q is denied by workspace_policy", rawPath)
			}
		}
	}
	if isWrite && len(r.ROPaths) > 0 {
		for _, rel := range cands {
			if MatchWorkspacePath(rel, r.ROPaths) {
				return fmt.Errorf("path %q is read-only by workspace_policy", rawPath)
			}
		}
	}
	return nil
}

// normalizeRemoteRelPath strictly validates and normalizes a workspace-relative path
// BEFORE any remote WorkspaceExecutor call (Layer 1 containment ahead of driver-side
// -32005 checks). It rejects NUL bytes, backslashes, home expansion (~), absolute paths
// (/... or Windows drive prefixes), and any ".." traversal segment.
func normalizeRemoteRelPath(raw string, allowRootDot bool) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: empty path", executor.ErrPathViolation)
	}
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("%w: path contains NUL byte", executor.ErrPathViolation)
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: path %q must not contain backslashes", executor.ErrPathViolation, raw)
	}
	if strings.HasPrefix(raw, "~") {
		return "", fmt.Errorf("%w: home expansion path %q is not allowed in remote workspace", executor.ErrPathViolation, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: absolute path %q is not allowed in remote workspace", executor.ErrPathViolation, raw)
	}
	if len(raw) >= 2 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) && raw[1] == ':' {
		return "", fmt.Errorf("%w: drive-prefixed path %q is not allowed in remote workspace", executor.ErrPathViolation, raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal %q is not allowed in remote workspace", executor.ErrPathViolation, raw)
		}
	}
	cleaned := path.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: path %q escapes remote workspace", executor.ErrPathViolation, raw)
	}
	if cleaned == "." {
		if !allowRootDot {
			return "", fmt.Errorf("%w: path %q must refer to a file within the remote workspace", executor.ErrPathViolation, raw)
		}
		return "", nil
	}
	return cleaned, nil
}

func (r *Registry) checkRemotePathPolicy(rawPath, relPath string, isWrite bool) error {
	if len(r.DeniedPaths) == 0 && (!isWrite || len(r.ROPaths) == 0) {
		return nil
	}
	target := relPath
	if target == "" {
		target = "."
	}
	if len(r.DeniedPaths) > 0 && MatchWorkspacePath(target, r.DeniedPaths) {
		return fmt.Errorf("path %q is denied by workspace_policy", rawPath)
	}
	if isWrite && len(r.ROPaths) > 0 && MatchWorkspacePath(target, r.ROPaths) {
		return fmt.Errorf("path %q is read-only by workspace_policy", rawPath)
	}
	return nil
}

func formatReadOutput(displayPath string, data []byte, startLine, endLine, outputCapBytes int) ExecOutput {
	lines := strings.Split(string(data), "\n")
	total := len(lines)
	start := startLine
	if start < 1 {
		start = 1
	}
	if start > total {
		return ExecOutput{OutputText: fmt.Sprintf("File %s has %d lines (requested start_line=%d).", displayPath, total, start)}
	}
	end := endLine
	if end < start || end > total {
		end = total
	}
	if end-start+1 > 2000 {
		end = start + 1999
	}

	readLimit := MaxOutputBytes
	if outputCapBytes > 0 && outputCapBytes < readLimit {
		readLimit = outputCapBytes
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("File: %s (lines %d-%d of %d)\n", displayPath, start, end, total))
	for i := start; i <= end; i++ {
		sb.WriteString(fmt.Sprintf("%5d | %s\n", i, lines[i-1]))
		if sb.Len() > readLimit {
			sb.WriteString(fmt.Sprintf("... [capped at %dB on line %d of %d; pass start_line=%d to read further] ...\n", readLimit, i, total, i+1))
			return ExecOutput{OutputText: sb.String(), IsTruncated: true}
		}
	}
	return ExecOutput{OutputText: sb.String()}
}

func imageMimeFromExt(ext string) (string, error) {
	switch strings.ToLower(ext) {
	case ".png":
		return "image/png", nil
	case ".jpg", ".jpeg":
		return "image/jpeg", nil
	case ".webp":
		return "image/webp", nil
	case ".gif":
		return "image/gif", nil
	default:
		return "", fmt.Errorf("unsupported image extension %q (use png/jpg/webp/gif)", strings.ToLower(ext))
	}
}

// providerKeyFingerprinter is optionally implemented by SessionController so Registry freezes
// tool schemas across 15s local /v1/models polls while still refreshing if cloud API keys are added in Settings.
type providerKeyFingerprinter interface {
	ProviderKeyFingerprint() string
}

func (r *Registry) resolveModelHint() string {
	r.mu.Lock()
	defer r.mu.Unlock()

	fp := "static"
	if pf, ok := r.Sessions.(providerKeyFingerprinter); ok {
		fp = pf.ProviderKeyFingerprint()
	}
	if r.hasModelHint && r.modelHintFP == fp {
		return r.cachedModelHint
	}

	hint := "Omit 'model' to inherit this parent session's model & effort."
	if r.Sessions != nil {
		if h := strings.TrimSpace(r.Sessions.AvailableModelsHint()); h != "" {
			hint = "Omit 'model' to inherit parent's model & effort, or choose from ready models: " + h
		}
	}
	r.cachedModelHint = hint
	r.modelHintFP = fp
	r.hasModelHint = true
	return hint
}

func NewRegistry(sessionID, cwd string, st *store.SessionStore) *Registry {
	return &Registry{
		SessionID:  sessionID,
		Cwd:        cwd,
		Store:      st,
		readHashes: make(map[string]string),
	}
}

// IsLeafOSTool returns true strictly for the 5 OS I/O tools (which acquire tool_limit).
// Virtual orchestration tools (spawn_agent, session_*) NEVER acquire tool_limit to prevent deadlocks!
func IsLeafOSTool(name string) bool {
	switch name {
	case "read", "write", "edit", "bash", "view_image":
		return true
	default:
		return false
	}
}

// Specs returns the compact tool schema declarations exposed to Gemini.
func (r *Registry) Specs() []provider.ToolSpec {
	var specs []provider.ToolSpec

	specs = append(specs, provider.ToolSpec{
		Name:        "read",
		Description: "Read numbered lines from a file (capped at 2000 lines / 32KB). Always read before editing.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"File path (relative to cwd or absolute)"},"start_line":{"type":"integer","description":"1-based start line (optional)"},"end_line":{"type":"integer","description":"1-based inclusive end line (optional)"}},"required":["path"]}`),
	})

	if !r.ReadOnly {
		specs = append(specs,
			provider.ToolSpec{
				Name:        "write",
				Description: "Create a new file or overwrite an existing file (must read existing file first).",
				Parameters:  json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}`),
			},
			provider.ToolSpec{
				Name:        "edit",
				Description: "Replace old_text with new_text in an existing file previously read in this session.",
				Parameters:  json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"old_text":{"type":"string"},"new_text":{"type":"string"},"replace_all":{"type":"boolean"}},"required":["path","old_text","new_text"]}`),
			},
		)
	}

	if !r.FlushOnly {
		specs = append(specs,
			provider.ToolSpec{
				Name:        "bash",
				Description: "Execute a bash command in cwd. Output is bounded to 32KB / 2048 lines.",
				Parameters:  json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"},"timeout_sec":{"type":"integer","description":"Timeout in seconds (default 120, max 600)"},"cwd":{"type":"string","description":"Optional subdirectory"}},"required":["command"]}`),
			},
			provider.ToolSpec{
				Name:        "view_image",
				Description: "Load a PNG/JPEG/WEBP/GIF image file into visual context.",
				Parameters:  json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`),
			},
		)

		modelHint := r.resolveModelHint()

		if r.Subagents != nil && !r.ReadOnly {
			subParams, _ := json.Marshal(map[string]any{
				"type": "object",
				"properties": map[string]any{
					"role":      map[string]any{"type": "string"},
					"prompt":    map[string]any{"type": "string"},
					"read_only": map[string]any{"type": "boolean", "description": "Observer mode (default true): hides write, edit, and session-mutation tools; bash remains available for read-only inspection (rg, find, git status/diff/log)."},
					"model":     map[string]any{"type": "string", "description": modelHint},
					"effort":    map[string]any{"type": "string", "description": "Optional reasoning effort (minimal|low|medium|high|xhigh); omit to inherit parent"},
				},
				"required": []string{"role", "prompt"},
			})
			specs = append(specs, provider.ToolSpec{
				Name:        "spawn_agent",
				Description: "Run an ephemeral in-session helper subagent (does NOT create a visible sidebar session or separate DB; defaults to parent's model & effort) and return its concise final answer (<=8KB). Prefer session_create when spawning standalone workers, architecture reviews, or coding tasks that should appear as sessions in the sidebar.",
				Parameters:  subParams,
			})
		}

		if r.Sessions != nil {
			specs = append(specs,
				provider.ToolSpec{
					Name:        "session_list",
					Description: "List active (and optionally archived) sessions managed by YOKE.",
					Parameters:  json.RawMessage(`{"type":"object","properties":{"include_archived":{"type":"boolean"}}}`),
				},
				provider.ToolSpec{
					Name:        "session_read",
					Description: "Read status and recent messages/logs of another session (<=16KB).",
					Parameters:  json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"},"tail_messages":{"type":"integer"}},"required":["session_id"]}`),
				},
				provider.ToolSpec{
					Name:        "session_inspect",
					Description: "Inspect status and recent messages of another session (<=16KB).",
					Parameters:  json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"},"tail_messages":{"type":"integer"}},"required":["session_id"]}`),
				},
			)
		}

		if r.Sessions != nil && !r.ReadOnly {
			createParams, _ := json.Marshal(map[string]any{
				"type": "object",
				"properties": map[string]any{
					"title":      map[string]any{"type": "string"},
					"cwd":        map[string]any{"type": "string"},
					"prompt":     map[string]any{"type": "string"},
					"worktree":   map[string]any{"type": "boolean", "description": "Default true for git repos"},
					"template":   map[string]any{"type": "string"},
					"model":      map[string]any{"type": "string", "description": modelHint},
					"effort":     map[string]any{"type": "string", "description": "Optional reasoning effort (minimal|low|medium|high|xhigh); omit to inherit parent"},
					"harness":    map[string]any{"type": "string", "enum": []string{"yoke-native", "claude-code", "opencode", "agy"}, "description": "Optional target harness for cross-harness managed worker delegation"},
					"spec_ref":   map[string]any{"type": "string", "description": "Optional AgentSpec ref (e.g. 'worker', 'scout', 'reviewer') for managed worker delegation"},
					"budget_usd": map[string]any{"type": "number", "description": "Optional USD budget carved from parent for managed worker delegation"},
				},
				"required": []string{"title", "prompt"},
			})
			specs = append(specs,
				provider.ToolSpec{
					Name:        "session_create",
					Description: "Spawn an independent child worker session (defaults to parent's model & effort unless 'model' is specified; creates isolated SQLite DB and git worktree when cwd is a git repo). Delivers a <=2KB completion notice back when finished.",
					Parameters:  createParams,
				},
				provider.ToolSpec{
					Name:        "session_send",
					Description: "Send a message to another session using mode: follow_up, steer, or park.",
					Parameters:  json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"},"message":{"type":"string"},"mode":{"type":"string","enum":["follow_up","steer","park"]}},"required":["session_id","message"]}`),
				},
				provider.ToolSpec{
					Name:        "session_message",
					Description: "Deliver a non-starting note (park) or mid-turn steer (steer=true) to another session without starting an extra idle turn.",
					Parameters:  json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"},"message":{"type":"string"},"steer":{"type":"boolean","description":"If true, interrupt/steer active run; default false (park)"}},"required":["session_id","message"]}`),
				},
				provider.ToolSpec{
					Name:        "session_followup",
					Description: "Queue a follow-up request on another session that wakes/starts a new turn.",
					Parameters:  json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"},"message":{"type":"string"}},"required":["session_id","message"]}`),
				},
				provider.ToolSpec{
					Name:        "session_stop",
					Description: "Stop/cancel the active run of a session.",
					Parameters:  json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"}},"required":["session_id"]}`),
				},
				provider.ToolSpec{
					Name:        "session_cancel",
					Description: "Cancel the active run of a session.",
					Parameters:  json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"}},"required":["session_id"]}`),
				},
				provider.ToolSpec{
					Name:        "session_archive",
					Description: "Archive a settled worker session (refuses if any run/step/submission is still active or paused).",
					Parameters:  json.RawMessage(`{"type":"object","properties":{"session_id":{"type":"string"}},"required":["session_id"]}`),
				},
			)
		}
	}

	if r.VaultMCP != nil {
		if mcpSpecs, err := r.VaultMCP.ListTools(context.Background()); err == nil && len(mcpSpecs) > 0 {
			specs = append(specs, mcpSpecs...)
		}
	}

	if len(r.AllowedTools) == 0 && len(r.DisallowedTools) == 0 {
		return specs
	}
	filtered := make([]provider.ToolSpec, 0, len(specs))
	for _, s := range specs {
		if r.checkToolPolicy(s.Name) == nil {
			filtered = append(filtered, s)
		}
	}
	return filtered
}

func (r *Registry) resolvePath(p string) string {
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(h, p[2:])
		}
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Clean(filepath.Join(r.Cwd, p))
}

func hashBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (r *Registry) recordReadHash(absPath string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.readHashes[absPath] = hashBytes(data)
}

func (r *Registry) verifyReadHash(absPath string, currentDisk []byte) error {
	r.mu.Lock()
	prev, ok := r.readHashes[absPath]
	r.mu.Unlock()
	if !ok {
		return fmt.Errorf("safety check: file %s already exists and has not been read in this session yet; call `read` on it first", absPath)
	}
	if prev != hashBytes(currentDisk) {
		return fmt.Errorf("safety check: file %s changed on disk since you last read it; call `read` again to refresh before modifying", absPath)
	}
	return nil
}

// Execute dispatches a single tool call and returns a bounded ExecOutput.
func (r *Registry) Execute(ctx context.Context, callID, name string, rawArgs json.RawMessage) ExecOutput {
	out, err := r.executeInner(ctx, callID, name, rawArgs)
	if err != nil {
		b := BoundOutputWithLimit("ERROR: "+err.Error(), "", r.OutputCapBytes)
		return ExecOutput{
			OutputText:  b.Text,
			IsTruncated: b.IsTruncated,
			IsError:     true,
		}
	}
	if r.OutputCapBytes > 0 && len(out.OutputText) > r.OutputCapBytes {
		b := BoundOutputWithLimit(out.OutputText, callID, r.OutputCapBytes)
		out.OutputText = b.Text
		if b.SpillPath != "" {
			out.SpillPath = b.SpillPath
		}
		out.IsTruncated = true
	}
	return out
}

func (r *Registry) executeInner(ctx context.Context, callID, name string, rawArgs json.RawMessage) (ExecOutput, error) {
	if err := r.checkToolPolicy(name); err != nil {
		return ExecOutput{}, err
	}
	canon := CanonicalToolName(name)
	switch canon {
	case "read":
		var args struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
			EndLine   int    `json:"end_line"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Path == "" {
			return ExecOutput{}, errors.New("read requires a non-empty 'path'")
		}
		if r.Executor != nil {
			rel, err := normalizeRemoteRelPath(args.Path, false)
			if err != nil {
				return ExecOutput{}, err
			}
			if err := r.checkRemotePathPolicy(args.Path, rel, false); err != nil {
				return ExecOutput{}, err
			}
			resp, err := r.Executor.Read(ctx, executor.ReadReq{Path: rel})
			if err != nil {
				return ExecOutput{}, err
			}
			r.recordReadHash(rel, resp.Data)
			return formatReadOutput(rel, resp.Data, args.StartLine, args.EndLine, r.OutputCapBytes), nil
		}
		abs := r.resolvePath(args.Path)
		if err := r.checkPathPolicy(args.Path, abs, false); err != nil {
			return ExecOutput{}, err
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return ExecOutput{}, err
		}
		r.recordReadHash(abs, data)
		return formatReadOutput(abs, data, args.StartLine, args.EndLine, r.OutputCapBytes), nil

	case "write":
		if r.ReadOnly {
			return ExecOutput{}, errors.New("write is disabled in read-only mode")
		}
		var args struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Path == "" {
			return ExecOutput{}, errors.New("write requires 'path' and 'content'")
		}
		if r.Executor != nil {
			rel, err := normalizeRemoteRelPath(args.Path, false)
			if err != nil {
				return ExecOutput{}, err
			}
			if err := r.checkRemotePathPolicy(args.Path, rel, true); err != nil {
				return ExecOutput{}, err
			}
			if r.PermissionPrompt != nil {
				allow, reason, err := r.PermissionPrompt(ctx, "write", rawArgs)
				if err != nil {
					return ExecOutput{}, err
				}
				if !allow {
					if reason == "" {
						reason = "rejected by approval policy"
					}
					return ExecOutput{}, fmt.Errorf("permission denied for write: %s", reason)
				}
			}
			existing, rerr := r.Executor.Read(ctx, executor.ReadReq{Path: rel})
			if rerr == nil {
				if verr := r.verifyReadHash(rel, existing.Data); verr != nil {
					return ExecOutput{}, verr
				}
			} else if !errors.Is(rerr, sandboxdriver.ErrNotFound) && !errors.Is(rerr, os.ErrNotExist) {
				return ExecOutput{}, rerr
			}
			if _, err := r.Executor.Write(ctx, executor.WriteReq{
				Path:       rel,
				Data:       []byte(args.Content),
				Mode:       0o644,
				CreateDirs: true,
			}); err != nil {
				return ExecOutput{}, err
			}
			r.recordReadHash(rel, []byte(args.Content))
			return ExecOutput{OutputText: fmt.Sprintf("Wrote %d bytes to %s", len(args.Content), rel)}, nil
		}
		abs := r.resolvePath(args.Path)
		if err := r.checkPathPolicy(args.Path, abs, true); err != nil {
			return ExecOutput{}, err
		}
		if r.PermissionPrompt != nil {
			allow, reason, err := r.PermissionPrompt(ctx, "write", rawArgs)
			if err != nil {
				return ExecOutput{}, err
			}
			if !allow {
				if reason == "" {
					reason = "rejected by approval policy"
				}
				return ExecOutput{}, fmt.Errorf("permission denied for write: %s", reason)
			}
		}
		if existing, err := os.ReadFile(abs); err == nil {
			if verr := r.verifyReadHash(abs, existing); verr != nil {
				return ExecOutput{}, verr
			}
		}
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			return ExecOutput{}, err
		}
		if err := atomicWriteFile(abs, []byte(args.Content), 0o644); err != nil {
			return ExecOutput{}, err
		}
		r.recordReadHash(abs, []byte(args.Content))
		return ExecOutput{OutputText: fmt.Sprintf("Wrote %d bytes to %s", len(args.Content), abs)}, nil

	case "edit":
		if r.ReadOnly {
			return ExecOutput{}, errors.New("edit is disabled in read-only mode")
		}
		var args struct {
			Path       string `json:"path"`
			OldText    string `json:"old_text"`
			NewText    string `json:"new_text"`
			ReplaceAll bool   `json:"replace_all"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Path == "" {
			return ExecOutput{}, errors.New("edit requires 'path', 'old_text', and 'new_text'")
		}
		if r.Executor != nil {
			rel, err := normalizeRemoteRelPath(args.Path, false)
			if err != nil {
				return ExecOutput{}, err
			}
			if err := r.checkRemotePathPolicy(args.Path, rel, true); err != nil {
				return ExecOutput{}, err
			}
			if r.PermissionPrompt != nil {
				allow, reason, err := r.PermissionPrompt(ctx, "edit", rawArgs)
				if err != nil {
					return ExecOutput{}, err
				}
				if !allow {
					if reason == "" {
						reason = "rejected by approval policy"
					}
					return ExecOutput{}, fmt.Errorf("permission denied for edit: %s", reason)
				}
			}
			origResp, err := r.Executor.Read(ctx, executor.ReadReq{Path: rel})
			if err != nil {
				return ExecOutput{}, err
			}
			if verr := r.verifyReadHash(rel, origResp.Data); verr != nil {
				return ExecOutput{}, verr
			}
			updated, count, err := applyEdit(string(origResp.Data), args.OldText, args.NewText, args.ReplaceAll)
			if err != nil {
				return ExecOutput{}, err
			}
			perm := origResp.Mode
			if perm == 0 {
				perm = 0o644
			}
			if _, err := r.Executor.Write(ctx, executor.WriteReq{
				Path: rel,
				Data: []byte(updated),
				Mode: perm,
			}); err != nil {
				return ExecOutput{}, err
			}
			r.recordReadHash(rel, []byte(updated))
			return ExecOutput{OutputText: fmt.Sprintf("Edited %s (%d replacement(s))", rel, count)}, nil
		}
		abs := r.resolvePath(args.Path)
		if err := r.checkPathPolicy(args.Path, abs, true); err != nil {
			return ExecOutput{}, err
		}
		if r.PermissionPrompt != nil {
			allow, reason, err := r.PermissionPrompt(ctx, "edit", rawArgs)
			if err != nil {
				return ExecOutput{}, err
			}
			if !allow {
				if reason == "" {
					reason = "rejected by approval policy"
				}
				return ExecOutput{}, fmt.Errorf("permission denied for edit: %s", reason)
			}
		}
		origBytes, err := os.ReadFile(abs)
		if err != nil {
			return ExecOutput{}, err
		}
		if verr := r.verifyReadHash(abs, origBytes); verr != nil {
			return ExecOutput{}, verr
		}

		updated, count, err := applyEdit(string(origBytes), args.OldText, args.NewText, args.ReplaceAll)
		if err != nil {
			return ExecOutput{}, err
		}
		info, _ := os.Stat(abs)
		perm := os.FileMode(0o644)
		if info != nil {
			perm = info.Mode().Perm()
		}
		if err := atomicWriteFile(abs, []byte(updated), perm); err != nil {
			return ExecOutput{}, err
		}
		r.recordReadHash(abs, []byte(updated))
		return ExecOutput{OutputText: fmt.Sprintf("Edited %s (%d replacement(s))", abs, count)}, nil

	case "bash":
		if r.FlushOnly {
			return ExecOutput{}, errors.New("bash is disabled during pre-compaction memory flush")
		}
		var args struct {
			Command    string `json:"command"`
			TimeoutSec int    `json:"timeout_sec"`
			Cwd        string `json:"cwd"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Command) == "" {
			return ExecOutput{}, errors.New("bash requires non-empty 'command'")
		}
		timeout := args.TimeoutSec
		if timeout <= 0 {
			timeout = 120
		}
		if timeout > 600 {
			timeout = 600
		}
		if r.Executor != nil {
			relCwd := ""
			if args.Cwd != "" {
				normCwd, err := normalizeRemoteRelPath(args.Cwd, true)
				if err != nil {
					return ExecOutput{}, err
				}
				if err := r.checkRemotePathPolicy(args.Cwd, normCwd, false); err != nil {
					return ExecOutput{}, err
				}
				relCwd = normCwd
			}
			if r.PermissionPrompt != nil {
				allow, reason, err := r.PermissionPrompt(ctx, "bash", rawArgs)
				if err != nil {
					return ExecOutput{}, err
				}
				if !allow {
					if reason == "" {
						reason = "rejected by approval policy"
					}
					return ExecOutput{}, fmt.Errorf("permission denied for bash: %s", reason)
				}
			}
			return r.runBashRemote(ctx, callID, args.Command, relCwd, time.Duration(timeout)*time.Second)
		}
		workDir := r.Cwd
		if args.Cwd != "" {
			workDir = r.resolvePath(args.Cwd)
			if err := r.checkPathPolicy(args.Cwd, workDir, false); err != nil {
				return ExecOutput{}, err
			}
		}
		if r.PermissionPrompt != nil {
			allow, reason, err := r.PermissionPrompt(ctx, "bash", rawArgs)
			if err != nil {
				return ExecOutput{}, err
			}
			if !allow {
				if reason == "" {
					reason = "rejected by approval policy"
				}
				return ExecOutput{}, fmt.Errorf("permission denied for bash: %s", reason)
			}
		}
		rawOut, exitCode, timedOut, err := r.runBashBounded(ctx, callID, args.Command, workDir, time.Duration(timeout)*time.Second)
		if err != nil && rawOut == "" {
			return ExecOutput{}, err
		}
		header := ""
		if timedOut {
			header = fmt.Sprintf("[TIMEOUT after %ds — process group terminated]\n", timeout)
		} else if exitCode != 0 {
			header = fmt.Sprintf("[exit code: %d]\n", exitCode)
		}
		b := BoundOutputWithLimit(header+rawOut, callID, r.OutputCapBytes)
		return ExecOutput{
			OutputText:  b.Text,
			SpillPath:   b.SpillPath,
			IsTruncated: b.IsTruncated,
			IsError:     exitCode != 0 || timedOut,
		}, nil

	case "view_image":
		var args struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Path == "" {
			return ExecOutput{}, errors.New("view_image requires 'path'")
		}
		if r.Executor != nil {
			rel, err := normalizeRemoteRelPath(args.Path, false)
			if err != nil {
				return ExecOutput{}, err
			}
			if err := r.checkRemotePathPolicy(args.Path, rel, false); err != nil {
				return ExecOutput{}, err
			}
			mime, err := imageMimeFromExt(path.Ext(rel))
			if err != nil {
				return ExecOutput{}, err
			}
			const maxImgBytes = 10 * 1024 * 1024
			resp, err := r.Executor.Read(ctx, executor.ReadReq{
				Path:  rel,
				Limit: maxImgBytes + 1,
			})
			if err != nil {
				return ExecOutput{}, err
			}
			if resp.Truncated || resp.Size > maxImgBytes || len(resp.Data) > maxImgBytes {
				sz := resp.Size
				if int64(len(resp.Data)) > sz {
					sz = int64(len(resp.Data))
				}
				return ExecOutput{}, fmt.Errorf("image %s exceeds 10MB cap (%d bytes)", rel, sz)
			}
			if r.Store == nil {
				return ExecOutput{}, errors.New("session store unavailable for blob storage")
			}
			sha, err := r.Store.PutBlob(mime, resp.Data)
			if err != nil {
				return ExecOutput{}, err
			}
			return ExecOutput{
				OutputText: fmt.Sprintf("Loaded image %s (%s, %d bytes)", rel, mime, len(resp.Data)),
				ExtraParts: []store.MessagePart{{
					BlobRef: &store.InlineBlobRef{MimeType: mime, SHA256: sha},
				}},
			}, nil
		}
		abs := r.resolvePath(args.Path)
		if err := r.checkPathPolicy(args.Path, abs, false); err != nil {
			return ExecOutput{}, err
		}
		info, err := os.Stat(abs)
		if err != nil {
			return ExecOutput{}, err
		}
		if info.Size() > 10*1024*1024 {
			return ExecOutput{}, fmt.Errorf("image %s exceeds 10MB cap (%d bytes)", abs, info.Size())
		}
		mime, err := imageMimeFromExt(filepath.Ext(abs))
		if err != nil {
			return ExecOutput{}, err
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return ExecOutput{}, err
		}
		if r.Store == nil {
			return ExecOutput{}, errors.New("session store unavailable for blob storage")
		}
		sha, err := r.Store.PutBlob(mime, data)
		if err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{
			OutputText: fmt.Sprintf("Loaded image %s (%s, %d bytes)", abs, mime, len(data)),
			ExtraParts: []store.MessagePart{{
				BlobRef: &store.InlineBlobRef{MimeType: mime, SHA256: sha},
			}},
		}, nil

	case "spawn_agent":
		if r.Subagents == nil {
			return ExecOutput{}, errors.New("spawn_agent is unavailable in this context")
		}
		var args struct {
			Role     string `json:"role"`
			Prompt   string `json:"prompt"`
			Model    string `json:"model"`
			Effort   string `json:"effort"`
			ReadOnly *bool  `json:"read_only"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Prompt == "" {
			return ExecOutput{}, errors.New("spawn_agent requires 'role' and 'prompt'")
		}
		ro := true
		if args.ReadOnly != nil {
			ro = *args.ReadOnly
		}
		ans, err := r.Subagents.RunSubagent(ctx, args.Role, args.Prompt, args.Model, args.Effort, ro)
		if err != nil {
			return ExecOutput{}, err
		}
		if len(ans) > 8192 {
			ans = ans[:8000] + "\n...[subagent response capped at 8KB]"
		}
		return ExecOutput{OutputText: ans}, nil

	case "session_create":
		if r.ReadOnly {
			return ExecOutput{}, errors.New("session_create is disabled in read-only mode")
		}
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_create requires an active YOKE server")
		}
		var args struct {
			Title     string  `json:"title"`
			Cwd       string  `json:"cwd"`
			Prompt    string  `json:"prompt"`
			Worktree  *bool   `json:"worktree"`
			Template  string  `json:"template"`
			Model     string  `json:"model"`
			Effort    string  `json:"effort"`
			Harness   string  `json:"harness"`
			SpecRef   string  `json:"spec_ref"`
			BudgetUSD float64 `json:"budget_usd"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Prompt == "" {
			return ExecOutput{}, errors.New("session_create requires 'title' and 'prompt'")
		}
		if r.SessionEgress == store.EngineClassLocalOnlyAirlock {
			h := strings.ToLower(strings.TrimSpace(args.Harness))
			if (h != "" && h != "yoke" && h != "native") || (strings.TrimSpace(args.Model) != "" && !store.IsLocalModelID(args.Model)) {
				return ExecOutput{}, errors.New("sealed local_only_airlock sessions cannot spawn cloud workers; use ask_cloud_counsel (3-Gate Privacy Airlock)")
			}
		}
		wt := true
		if args.Worktree != nil {
			wt = *args.Worktree
		}
		targetCwd := r.Cwd
		if args.Cwd != "" {
			targetCwd = r.resolvePath(args.Cwd)
		}
		harness := strings.TrimSpace(args.Harness)
		specRef := strings.TrimSpace(args.SpecRef)
		if harness == "" && specRef == "" && args.Template == "" {
			if liveCfg, cerr := config.Load(""); cerr == nil {
				defH := strings.ToLower(strings.TrimSpace(liveCfg.DefaultWorkerHarness))
				if defH != "" && defH != "yoke" && defH != "native" && defH != "yoke-native" {
					harness = defH
				}
			}
		}
		if strings.EqualFold(harness, "yoke") || strings.EqualFold(harness, "native") {
			harness = ""
		}
		if harness != "" || specRef != "" {
			chc, ok := r.Sessions.(CrossHarnessController)
			if !ok {
				return ExecOutput{}, errors.New("cross-harness delegation requires an active orchestrator")
			}
			resp, err := chc.SpawnManagedWorker(ctx, CrossHarnessWorkerReq{
				ParentID:  r.SessionID,
				Title:     args.Title,
				Cwd:       targetCwd,
				Prompt:    args.Prompt,
				Harness:   harness,
				SpecRef:   specRef,
				BudgetUSD: args.BudgetUSD,
			})
			if err != nil {
				return ExecOutput{}, err
			}
			return ExecOutput{
				OutputText: fmt.Sprintf("Created managed worker %q (harness=%s, spec_pin=%s, task=%s). You will receive a <=2KB [WORKER COMPLETED] notice automatically when its run finishes.", resp.AgentID, resp.Harness, resp.SpecPin, resp.FoundingTaskID),
			}, nil
		}
		meta, err := r.Sessions.CreateWorkerSession(ctx, r.SessionID, args.Title, targetCwd, args.Prompt, args.Template, args.Model, args.Effort, wt)
		if err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{
			OutputText: fmt.Sprintf("Created worker session %q (cwd=%s, branch=%s). You will receive a <=2KB [WORKER COMPLETED] notice automatically when its run finishes.", meta.ID, meta.Cwd, meta.WorktreeBranch),
		}, nil

	case "session_send":
		if r.ReadOnly {
			return ExecOutput{}, errors.New("session_send is disabled in read-only mode")
		}
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_send requires an active YOKE server")
		}
		var args struct {
			SessionID string `json:"session_id"`
			Message   string `json:"message"`
			Mode      string `json:"mode"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" || args.Message == "" {
			return ExecOutput{}, errors.New("session_send requires 'session_id' and 'message'")
		}
		if r.CheckEnclaveAccess != nil {
			if err := r.CheckEnclaveAccess(args.SessionID); err != nil {
				return ExecOutput{}, err
			}
		}
		mode := store.DeliveryFollowUp
		if args.Mode == string(store.DeliverySteer) {
			mode = store.DeliverySteer
		} else if args.Mode == string(store.DeliveryPark) {
			mode = store.DeliveryPark
		}
		if err := r.Sessions.SendToSession(ctx, r.SessionID, args.SessionID, args.Message, mode); err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: fmt.Sprintf("Delivered (%s) message to session %s", mode, args.SessionID)}, nil

	case "session_message":
		if r.ReadOnly {
			return ExecOutput{}, errors.New("session_message is disabled in read-only mode")
		}
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_message requires an active YOKE server")
		}
		var args struct {
			SessionID string `json:"session_id"`
			Message   string `json:"message"`
			Steer     bool   `json:"steer"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" || args.Message == "" {
			return ExecOutput{}, errors.New("session_message requires 'session_id' and 'message'")
		}
		if r.CheckEnclaveAccess != nil {
			if err := r.CheckEnclaveAccess(args.SessionID); err != nil {
				return ExecOutput{}, err
			}
		}
		mode := store.DeliveryPark
		if args.Steer {
			mode = store.DeliverySteer
		}
		if err := r.Sessions.SendToSession(ctx, r.SessionID, args.SessionID, args.Message, mode); err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: fmt.Sprintf("Delivered (%s) message to session %s", mode, args.SessionID)}, nil

	case "session_followup":
		if r.ReadOnly {
			return ExecOutput{}, errors.New("session_followup is disabled in read-only mode")
		}
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_followup requires an active YOKE server")
		}
		var args struct {
			SessionID string `json:"session_id"`
			Message   string `json:"message"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" || args.Message == "" {
			return ExecOutput{}, errors.New("session_followup requires 'session_id' and 'message'")
		}
		if r.CheckEnclaveAccess != nil {
			if err := r.CheckEnclaveAccess(args.SessionID); err != nil {
				return ExecOutput{}, err
			}
		}
		if err := r.Sessions.SendToSession(ctx, r.SessionID, args.SessionID, args.Message, store.DeliveryFollowUp); err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: fmt.Sprintf("Queued follow_up request on session %s", args.SessionID)}, nil

	case "session_list":
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_list requires an active YOKE server")
		}
		var args struct {
			IncludeArchived bool `json:"include_archived"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		txt, err := r.Sessions.ListSessionsSummary(ctx, r.SessionID, args.IncludeArchived)
		if err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: txt}, nil

	case "session_inspect", "session_read":
		if r.Sessions == nil {
			return ExecOutput{}, fmt.Errorf("%s requires an active YOKE server", name)
		}
		var args struct {
			SessionID    string `json:"session_id"`
			TailMessages int    `json:"tail_messages"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" {
			return ExecOutput{}, fmt.Errorf("%s requires 'session_id'", name)
		}
		if r.CheckEnclaveAccess != nil {
			if err := r.CheckEnclaveAccess(args.SessionID); err != nil {
				return ExecOutput{}, err
			}
		}
		if args.TailMessages <= 0 {
			args.TailMessages = 5
		}
		if args.TailMessages > 20 {
			args.TailMessages = 20
		}
		txt, err := r.Sessions.InspectSessionSummary(ctx, r.SessionID, args.SessionID, args.TailMessages)
		if err != nil {
			return ExecOutput{}, err
		}
		if len(txt) > 16384 {
			txt = txt[:16200] + "\n...[capped at 16KB]"
		}
		return ExecOutput{OutputText: txt}, nil

	case "session_cancel", "session_stop":
		if r.ReadOnly {
			return ExecOutput{}, fmt.Errorf("%s is disabled in read-only mode", name)
		}
		if r.Sessions == nil {
			return ExecOutput{}, fmt.Errorf("%s requires an active YOKE server", name)
		}
		var args struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" {
			return ExecOutput{}, fmt.Errorf("%s requires 'session_id'", name)
		}
		if r.CheckEnclaveAccess != nil {
			if err := r.CheckEnclaveAccess(args.SessionID); err != nil {
				return ExecOutput{}, err
			}
		}
		if err := r.Sessions.CancelSessionRun(ctx, r.SessionID, args.SessionID); err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: fmt.Sprintf("Stopped active run on session %s", args.SessionID)}, nil

	case "session_archive":
		if r.ReadOnly {
			return ExecOutput{}, errors.New("session_archive is disabled in read-only mode")
		}
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_archive requires an active YOKE server")
		}
		var args struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" {
			return ExecOutput{}, errors.New("session_archive requires 'session_id'")
		}
		if err := r.Sessions.ArchiveTargetSession(ctx, r.SessionID, args.SessionID); err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: fmt.Sprintf("Archived settled session %s", args.SessionID)}, nil

	default:
		if r.VaultMCP != nil && r.VaultMCP.HasTool(ctx, name) {
			return r.VaultMCP.CallTool(ctx, name, rawArgs)
		}
		return ExecOutput{}, fmt.Errorf("unknown tool %q", name)
	}
}

// runBashRemote executes bash strictly through r.Executor (Contract C2) without ever
// invoking host exec.Command or runBashJailed, preserving local timeout, output bounds,
// host spill-file handling, and environment scrubbing parity.
func (r *Registry) runBashRemote(ctx context.Context, callID, command, relCwd string, timeout time.Duration) (ExecOutput, error) {
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawEnv := map[string]string{
		"LANG":                    "C.UTF-8",
		agentproc.EnvAgentProcess: "1",
	}
	if r.SessionID != "" {
		rawEnv["YOKE_SESSION_ID"] = r.SessionID
		rawEnv["AWL_SESSION_ID"] = r.SessionID
		rawEnv[agentproc.EnvAgentID] = r.SessionID
	}
	// Never inherit host os.Environ() into remote sandboxes; sanitize strictly via
	// sandboxdriver.SanitizeSandboxEnv so no credential keys or secret value patterns leak.
	cleanEnv, _ := sandboxdriver.SanitizeSandboxEnv(rawEnv)

	capBytes := r.OutputCapBytes
	if capBytes <= 0 {
		capBytes = MaxOutputBytes
	}
	safeSpillID := ""
	if IsValidSpillID(callID) {
		safeSpillID = callID
	}

	resp, err := r.Executor.Exec(execCtx, executor.ExecReq{
		Argv:           []string{"bash", "-c", command},
		Cwd:            relCwd,
		Env:            cleanEnv,
		Timeout:        timeout,
		MaxOutputBytes: capBytes,
		SpillID:        safeSpillID,
	})

	timedOut := false
	if err != nil {
		if ctx.Err() == nil && (errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, sandboxdriver.ErrTimeout) ||
			errors.Is(execCtx.Err(), context.DeadlineExceeded)) {
			timedOut = true
		} else if ctx.Err() == nil {
			var rpcErr *sandboxdriver.RPCError
			if errors.As(err, &rpcErr) && rpcErr.Code == sandboxdriver.ErrCodeTimeout {
				timedOut = true
			}
		}
		if !timedOut {
			return ExecOutput{}, err
		}
	}

	combined := resp.Stdout
	if resp.Stderr != "" {
		if combined != "" && !strings.HasSuffix(combined, "\n") {
			combined += "\n"
		}
		combined += resp.Stderr
	}
	if r.OnBashChunk != nil && combined != "" {
		r.OnBashChunk(callID, combined)
	}

	header := ""
	if timedOut {
		timeoutSec := int(timeout.Seconds())
		if timeoutSec < 1 {
			timeoutSec = 1
		}
		header = fmt.Sprintf("[TIMEOUT after %ds — process group terminated]\n", timeoutSec)
	} else if resp.ExitCode != 0 {
		header = fmt.Sprintf("[exit code: %d]\n", resp.ExitCode)
	}

	fullOut := header + combined
	// If the executor already spilled the full raw output to resp.SpillPath, keep that
	// spill file intact rather than overwriting it with already-bounded output.
	spillArg := safeSpillID
	if resp.SpillPath != "" {
		spillArg = ""
	}
	b := BoundOutputWithLimit(fullOut, spillArg, r.OutputCapBytes)
	spillPath := b.SpillPath
	if resp.SpillPath != "" {
		spillPath = resp.SpillPath
	}
	return ExecOutput{
		OutputText:  b.Text,
		SpillPath:   spillPath,
		IsTruncated: resp.Truncated || b.IsTruncated,
		IsError:     resp.ExitCode != 0 || timedOut,
	}, nil
}

// runBashBounded runs bash in its own process group with an explicit OS pipe + 200ms post-leader-exit drain,
// so backgrounded child processes (`./server &`) NEVER hang cmd.Wait()!
// When r.Sandbox provides I2+ OS isolation, bash executes inside the sandbox provider instead.
func (r *Registry) runBashBounded(ctx context.Context, callID, command, cwd string, timeout time.Duration) (output string, exitCode int, timedOut bool, err error) {
	if r.Sandbox != nil {
		if rank, ok := sandbox.IsolationRank(r.Sandbox.IsolationLevel()); ok && rank >= 2 {
			return r.runBashJailed(ctx, callID, command, cwd, timeout)
		}
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	pr, pw, err := os.Pipe()
	if err != nil {
		return "", -1, false, err
	}

	cmd := exec.Command("bash", "-c", command)
	cmd.Dir = cwd
	var extraEnv map[string]string
	if r.SessionID != "" {
		extraEnv = map[string]string{
			"YOKE_SESSION_ID": r.SessionID,
			"AWL_SESSION_ID":  r.SessionID,
		}
	}
	agentToken := agentproc.GenerateToken()
	agentKey := r.SessionID
	if agentKey == "" {
		agentKey = "native-bash"
	}
	cmd.Env = agentproc.SanitizeHarnessEnv(os.Environ(), extraEnv, agentproc.CrossHarnessCredEnvVars, agentKey, agentToken)
	cmd.Stdout = pw
	cmd.Stderr = pw
	configureProcessGroup(cmd)

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return "", -1, false, err
	}
	pid := cmd.Process.Pid
	agentproc.RegisterPID(pid, agentKey)
	agentproc.RegisterToken(agentToken, agentKey)
	defer func() {
		agentproc.UnregisterPID(pid)
		agentproc.UnregisterToken(agentToken)
	}()
	_ = pw.Close() // Parent closes write end immediately

	var buf strings.Builder
	var bufMu sync.Mutex
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		tmp := make([]byte, 4096)
		for {
			n, rerr := pr.Read(tmp)
			if n > 0 {
				chunk := string(tmp[:n])
				bufMu.Lock()
				// Cap in-memory capture at 2MB (spilled/bounded down to 32KB afterward) so a `yes` bomb can't OOM Go!
				if buf.Len() < 2*1024*1024 {
					buf.WriteString(chunk)
				}
				bufMu.Unlock()
				if r.OnBashChunk != nil {
					r.OnBashChunk(callID, chunk)
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var werr error
	select {
	case werr = <-waitCh:
		// Leader bash exited! Give pipe reader up to 200ms to drain buffered bytes, then close pr to unblock grandchild FD leaks.
		select {
		case <-readDone:
		case <-time.After(200 * time.Millisecond):
			_ = pr.Close()
			<-readDone
		}
	case <-tctx.Done():
		timedOut = errors.Is(tctx.Err(), context.DeadlineExceeded)
		killProcessGroup(pid)
		_ = pr.Close()
		<-readDone
		werr = <-waitCh
	}
	_ = pr.Close()

	if werr != nil {
		var exitErr *exec.ExitError
		if errors.As(werr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	bufMu.Lock()
	outStr := buf.String()
	bufMu.Unlock()
	return outStr, exitCode, timedOut, nil
}

func resolveSandboxPaths(baseDir string, rawPaths []string) []string {
	if len(rawPaths) == 0 {
		return nil
	}
	absBase := strings.TrimSpace(baseDir)
	if absBase != "" {
		if a, err := filepath.Abs(absBase); err == nil {
			absBase = filepath.Clean(a)
		}
	}
	seen := make(map[string]bool, len(rawPaths))
	out := make([]string, 0, len(rawPaths))
	add := func(p string) {
		c := filepath.Clean(strings.TrimSpace(p))
		if c == "" || c == "." || c == "/" || seen[c] {
			return
		}
		seen[c] = true
		out = append(out, c)
	}
	for _, raw := range rawPaths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		p = strings.ReplaceAll(p, "\\", "/")
		p = strings.TrimPrefix(p, "./")
		for strings.HasSuffix(p, "/**") || strings.HasSuffix(p, "/*") || strings.HasSuffix(p, "/") {
			p = strings.TrimSuffix(p, "/**")
			p = strings.TrimSuffix(p, "/*")
			p = strings.TrimSuffix(p, "/")
		}
		if p == "" || p == "." || p == "*" || p == "**" {
			continue
		}
		if strings.ContainsAny(p, "*?[") {
			pat := p
			if !filepath.IsAbs(pat) && absBase != "" {
				pat = filepath.Join(absBase, filepath.FromSlash(pat))
			}
			if matches, err := filepath.Glob(pat); err == nil {
				for _, m := range matches {
					if abs, err := filepath.Abs(m); err == nil {
						add(abs)
					}
				}
			}
			continue
		}
		full := filepath.FromSlash(p)
		if !filepath.IsAbs(full) && absBase != "" {
			full = filepath.Join(absBase, full)
		}
		if abs, err := filepath.Abs(full); err == nil {
			add(abs)
		} else {
			add(full)
		}
	}
	return out
}

func (r *Registry) runBashJailed(ctx context.Context, callID, command, cwd string, timeout time.Duration) (output string, exitCode int, timedOut bool, err error) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	isoHome, err := os.MkdirTemp("", "yoke-bash-home-*")
	if err != nil {
		return "", -1, false, fmt.Errorf("create isolated bash home: %w", err)
	}
	defer func() { _ = os.RemoveAll(isoHome) }()

	pr, pw, err := os.Pipe()
	if err != nil {
		return "", -1, false, err
	}

	var extraEnv map[string]string
	if r.SessionID != "" {
		extraEnv = map[string]string{
			"YOKE_SESSION_ID": r.SessionID,
			"AWL_SESSION_ID":  r.SessionID,
		}
	}
	agentToken := agentproc.GenerateToken()
	agentKey := r.SessionID
	if agentKey == "" {
		agentKey = "native-bash"
	}
	baseEnv := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + isoHome,
		"TMPDIR=/tmp",
		"LANG=C.UTF-8",
	}
	sanitized := agentproc.SanitizeHarnessEnv(baseEnv, extraEnv, agentproc.CrossHarnessCredEnvVars, agentKey, agentToken)
	envMap := make(map[string]string, len(sanitized)+3)
	for _, kv := range sanitized {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	envMap["HOME"] = isoHome
	envMap["TMPDIR"] = "/tmp"
	envMap["LANG"] = "C.UTF-8"

	anchorDir := r.Cwd
	if strings.TrimSpace(anchorDir) == "" {
		anchorDir = cwd
	}
	launchSpec := sandbox.LaunchSpec{
		WorkDir:     cwd,
		HomeDir:     isoHome,
		ROPaths:     resolveSandboxPaths(anchorDir, r.ROPaths),
		DeniedPaths: resolveSandboxPaths(anchorDir, r.DeniedPaths),
		PrivateTmp:  true,
		Env:         envMap,
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
		},
		Seccomp: sandbox.SeccompSpec{
			Enabled:             true,
			ExpectedFilterCount: 1,
		},
		MinIsolation: r.Sandbox.IsolationLevel(),
		Stdout:       pw,
		Stderr:       pw,
	}

	h, err := r.Sandbox.Launch(tctx, launchSpec, []string{"bash", "-c", command})
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return "", -1, false, err
	}

	pid := h.PID()
	agentproc.RegisterPID(pid, agentKey)
	agentproc.RegisterToken(agentToken, agentKey)
	defer func() {
		agentproc.UnregisterPID(pid)
		agentproc.UnregisterToken(agentToken)
	}()

	var buf strings.Builder
	var bufMu sync.Mutex
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		tmp := make([]byte, 4096)
		for {
			n, rerr := pr.Read(tmp)
			if n > 0 {
				chunk := string(tmp[:n])
				bufMu.Lock()
				if buf.Len() < 2*1024*1024 {
					buf.WriteString(chunk)
				}
				bufMu.Unlock()
				if r.OnBashChunk != nil {
					r.OnBashChunk(callID, chunk)
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	res, werr := h.Wait(tctx)
	if tctx.Err() != nil {
		timedOut = errors.Is(tctx.Err(), context.DeadlineExceeded)
		_ = h.Terminate(context.Background())
	}
	_ = pw.Close()

	select {
	case <-readDone:
	case <-time.After(200 * time.Millisecond):
		_ = pr.Close()
		<-readDone
	}
	_ = pr.Close()

	if res.ExitCode != 0 {
		exitCode = res.ExitCode
	} else if werr != nil && !timedOut && tctx.Err() == nil {
		exitCode = 1
	}

	bufMu.Lock()
	outStr := buf.String()
	bufMu.Unlock()
	return outStr, exitCode, timedOut, nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".yoke-write-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

var lineNumPrefixRE = regexp.MustCompile(`(?m)^[ \t]*\d+\s*\|\s?`)

func applyEdit(content, oldText, newText string, replaceAll bool) (string, int, error) {
	if oldText == "" {
		return "", 0, errors.New("old_text must not be empty")
	}
	hasCRLF := strings.Contains(content, "\r\n")
	normContent := strings.ReplaceAll(content, "\r\n", "\n")
	normOld := strings.ReplaceAll(oldText, "\r\n", "\n")
	normNew := strings.ReplaceAll(newText, "\r\n", "\n")

	cnt := strings.Count(normContent, normOld)
	if cnt == 0 {
		// Fallback: strip accidental "  42 | " line-number prefixes if unique!
		stripped := lineNumPrefixRE.ReplaceAllString(normOld, "")
		if stripped != normOld && stripped != "" && strings.Count(normContent, stripped) == 1 {
			normOld = stripped
			cnt = 1
		} else {
			return "", 0, errors.New("old_text not found in file; call `read` to inspect exact whitespace")
		}
	}
	if cnt > 1 && !replaceAll {
		return "", 0, fmt.Errorf("old_text matched %d locations; provide more surrounding lines or set replace_all=true", cnt)
	}

	var replaced string
	if replaceAll {
		replaced = strings.ReplaceAll(normContent, normOld, normNew)
	} else {
		replaced = strings.Replace(normContent, normOld, normNew, 1)
		cnt = 1
	}
	if hasCRLF {
		replaced = strings.ReplaceAll(replaced, "\n", "\r\n")
	}
	return replaced, cnt, nil
}
