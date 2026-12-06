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
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
)

// SubagentRunner executes an isolated child subagent loop inside the same session.db.
type SubagentRunner interface {
	RunSubagent(ctx context.Context, role, prompt, model, effort string, readOnly bool) (string, error)
}

// SessionController provides cross-session worker orchestration (via SessionManager or api.sock).
type SessionController interface {
	CreateWorkerSession(ctx context.Context, parentID, title, cwd, prompt, template, model, effort string, worktree bool) (store.SessionMeta, error)
	AvailableModelsHint() string
	SendToSession(ctx context.Context, sessionID, message string, mode store.DeliveryMode) error
	ListSessionsSummary(ctx context.Context, includeArchived bool) (string, error)
	InspectSessionSummary(ctx context.Context, sessionID string, tailMessages int) (string, error)
	CancelSessionRun(ctx context.Context, sessionID string) error
	ArchiveTargetSession(ctx context.Context, sessionID string) error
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

	mu              sync.Mutex
	readHashes      map[string]string
	hasModelHint    bool
	modelHintFP     string
	cachedModelHint string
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
					Description: "List active (and optionally archived) sessions managed by TAWL.",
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
					"title":    map[string]any{"type": "string"},
					"cwd":      map[string]any{"type": "string"},
					"prompt":   map[string]any{"type": "string"},
					"worktree": map[string]any{"type": "boolean", "description": "Default true for git repos"},
					"template": map[string]any{"type": "string"},
					"model":    map[string]any{"type": "string", "description": modelHint},
					"effort":   map[string]any{"type": "string", "description": "Optional reasoning effort (minimal|low|medium|high|xhigh); omit to inherit parent"},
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

	return specs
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
		b := BoundOutput("ERROR: "+err.Error(), "")
		return ExecOutput{
			OutputText:  b.Text,
			IsTruncated: b.IsTruncated,
			IsError:     true,
		}
	}
	return out
}

func (r *Registry) executeInner(ctx context.Context, callID, name string, rawArgs json.RawMessage) (ExecOutput, error) {
	switch name {
	case "read":
		var args struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
			EndLine   int    `json:"end_line"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Path == "" {
			return ExecOutput{}, errors.New("read requires a non-empty 'path'")
		}
		abs := r.resolvePath(args.Path)
		data, err := os.ReadFile(abs)
		if err != nil {
			return ExecOutput{}, err
		}
		r.recordReadHash(abs, data)

		lines := strings.Split(string(data), "\n")
		total := len(lines)
		start := args.StartLine
		if start < 1 {
			start = 1
		}
		if start > total {
			return ExecOutput{OutputText: fmt.Sprintf("File %s has %d lines (requested start_line=%d).", abs, total, start)}, nil
		}
		end := args.EndLine
		if end < start || end > total {
			end = total
		}
		if end-start+1 > 2000 {
			end = start + 1999
		}

		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("File: %s (lines %d-%d of %d)\n", abs, start, end, total))
		for i := start; i <= end; i++ {
			sb.WriteString(fmt.Sprintf("%5d | %s\n", i, lines[i-1]))
			if sb.Len() > MaxOutputBytes {
				sb.WriteString(fmt.Sprintf("... [capped at 32KB on line %d of %d; pass start_line=%d to read further] ...\n", i, total, i+1))
				return ExecOutput{OutputText: sb.String(), IsTruncated: true}, nil
			}
		}
		return ExecOutput{OutputText: sb.String()}, nil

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
		abs := r.resolvePath(args.Path)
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
		abs := r.resolvePath(args.Path)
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
		workDir := r.Cwd
		if args.Cwd != "" {
			workDir = r.resolvePath(args.Cwd)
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
		b := BoundOutput(header+rawOut, callID)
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
		abs := r.resolvePath(args.Path)
		info, err := os.Stat(abs)
		if err != nil {
			return ExecOutput{}, err
		}
		if info.Size() > 10*1024*1024 {
			return ExecOutput{}, fmt.Errorf("image %s exceeds 10MB cap (%d bytes)", abs, info.Size())
		}
		ext := strings.ToLower(filepath.Ext(abs))
		mime := ""
		switch ext {
		case ".png":
			mime = "image/png"
		case ".jpg", ".jpeg":
			mime = "image/jpeg"
		case ".webp":
			mime = "image/webp"
		case ".gif":
			mime = "image/gif"
		default:
			return ExecOutput{}, fmt.Errorf("unsupported image extension %q (use png/jpg/webp/gif)", ext)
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
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_create requires an active TAWL server")
		}
		var args struct {
			Title    string `json:"title"`
			Cwd      string `json:"cwd"`
			Prompt   string `json:"prompt"`
			Worktree *bool  `json:"worktree"`
			Template string `json:"template"`
			Model    string `json:"model"`
			Effort   string `json:"effort"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Prompt == "" {
			return ExecOutput{}, errors.New("session_create requires 'title' and 'prompt'")
		}
		wt := true
		if args.Worktree != nil {
			wt = *args.Worktree
		}
		targetCwd := r.Cwd
		if args.Cwd != "" {
			targetCwd = r.resolvePath(args.Cwd)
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
			return ExecOutput{}, errors.New("session_send requires an active TAWL server")
		}
		var args struct {
			SessionID string `json:"session_id"`
			Message   string `json:"message"`
			Mode      string `json:"mode"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" || args.Message == "" {
			return ExecOutput{}, errors.New("session_send requires 'session_id' and 'message'")
		}
		mode := store.DeliveryFollowUp
		if args.Mode == string(store.DeliverySteer) {
			mode = store.DeliverySteer
		} else if args.Mode == string(store.DeliveryPark) {
			mode = store.DeliveryPark
		}
		if err := r.Sessions.SendToSession(ctx, args.SessionID, args.Message, mode); err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: fmt.Sprintf("Delivered (%s) message to session %s", mode, args.SessionID)}, nil

	case "session_message":
		if r.ReadOnly {
			return ExecOutput{}, errors.New("session_message is disabled in read-only mode")
		}
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_message requires an active TAWL server")
		}
		var args struct {
			SessionID string `json:"session_id"`
			Message   string `json:"message"`
			Steer     bool   `json:"steer"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" || args.Message == "" {
			return ExecOutput{}, errors.New("session_message requires 'session_id' and 'message'")
		}
		mode := store.DeliveryPark
		if args.Steer {
			mode = store.DeliverySteer
		}
		if err := r.Sessions.SendToSession(ctx, args.SessionID, args.Message, mode); err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: fmt.Sprintf("Delivered (%s) message to session %s", mode, args.SessionID)}, nil

	case "session_followup":
		if r.ReadOnly {
			return ExecOutput{}, errors.New("session_followup is disabled in read-only mode")
		}
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_followup requires an active TAWL server")
		}
		var args struct {
			SessionID string `json:"session_id"`
			Message   string `json:"message"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" || args.Message == "" {
			return ExecOutput{}, errors.New("session_followup requires 'session_id' and 'message'")
		}
		if err := r.Sessions.SendToSession(ctx, args.SessionID, args.Message, store.DeliveryFollowUp); err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: fmt.Sprintf("Queued follow_up request on session %s", args.SessionID)}, nil

	case "session_list":
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_list requires an active TAWL server")
		}
		var args struct {
			IncludeArchived bool `json:"include_archived"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		txt, err := r.Sessions.ListSessionsSummary(ctx, args.IncludeArchived)
		if err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: txt}, nil

	case "session_inspect", "session_read":
		if r.Sessions == nil {
			return ExecOutput{}, fmt.Errorf("%s requires an active TAWL server", name)
		}
		var args struct {
			SessionID    string `json:"session_id"`
			TailMessages int    `json:"tail_messages"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" {
			return ExecOutput{}, fmt.Errorf("%s requires 'session_id'", name)
		}
		if args.TailMessages <= 0 {
			args.TailMessages = 5
		}
		if args.TailMessages > 20 {
			args.TailMessages = 20
		}
		txt, err := r.Sessions.InspectSessionSummary(ctx, args.SessionID, args.TailMessages)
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
			return ExecOutput{}, fmt.Errorf("%s requires an active TAWL server", name)
		}
		var args struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" {
			return ExecOutput{}, fmt.Errorf("%s requires 'session_id'", name)
		}
		if err := r.Sessions.CancelSessionRun(ctx, args.SessionID); err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: fmt.Sprintf("Stopped active run on session %s", args.SessionID)}, nil

	case "session_archive":
		if r.ReadOnly {
			return ExecOutput{}, errors.New("session_archive is disabled in read-only mode")
		}
		if r.Sessions == nil {
			return ExecOutput{}, errors.New("session_archive requires an active TAWL server")
		}
		var args struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.SessionID == "" {
			return ExecOutput{}, errors.New("session_archive requires 'session_id'")
		}
		if err := r.Sessions.ArchiveTargetSession(ctx, args.SessionID); err != nil {
			return ExecOutput{}, err
		}
		return ExecOutput{OutputText: fmt.Sprintf("Archived settled session %s", args.SessionID)}, nil

	default:
		return ExecOutput{}, fmt.Errorf("unknown tool %q", name)
	}
}

// runBashBounded runs bash in its own process group with an explicit OS pipe + 200ms post-leader-exit drain,
// so backgrounded child processes (`./server &`) NEVER hang cmd.Wait()!
func (r *Registry) runBashBounded(ctx context.Context, callID, command, cwd string, timeout time.Duration) (output string, exitCode int, timedOut bool, err error) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	pr, pw, err := os.Pipe()
	if err != nil {
		return "", -1, false, err
	}

	cmd := exec.Command("bash", "-c", command)
	cmd.Dir = cwd
	if r.SessionID != "" {
		cmd.Env = append(os.Environ(), "TAWL_SESSION_ID="+r.SessionID, "AWL_SESSION_ID="+r.SessionID)
	}
	cmd.Stdout = pw
	cmd.Stderr = pw
	configureProcessGroup(cmd)

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return "", -1, false, err
	}
	pid := cmd.Process.Pid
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

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tawl-write-*")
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
