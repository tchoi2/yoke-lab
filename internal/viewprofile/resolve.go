package viewprofile

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/store"
)

// C5Reader is the strictly read-only subset of the C5 API client used by ViewProfiles.
// View clients NEVER open SQLite directly or invoke mutating C5 endpoints.
type C5Reader interface {
	ResolveRef(ctx context.Context, ref string) (store.ResolvedRef, error)
	GetAgent(ctx context.Context, id string) (store.AgentDetail, error)
	ListAgents(ctx context.Context, f store.AgentFilter) ([]store.Agent, error)
	InspectSession(ctx context.Context, id string, tail int) (api.InspectResponse, error)
}

// ResolveOptions configures C5 reference resolution for ViewProfile rendering.
type ResolveOptions struct {
	AgentMode       string // "" | "none" (agentless layout)
	WorkDirFallback string // used when target has no registered workspace root path
	ServerURL       string // optional C5 HTTP(S) server URL
	SocketPath      string // optional C5 Unix domain socket path
}

// ResolvedTarget holds the validated, read-only C5 target metadata interpolated into a RenderPlan.
type ResolvedTarget struct {
	Ref           string `json:"ref"`
	CanonicalRef  string `json:"canonical_ref"`
	Kind          string `json:"kind"` // agent | session | tag | workspace | task | link | none
	Agentless     bool   `json:"agentless"`
	AgentID       string `json:"agent_id,omitempty"`
	AgentName     string `json:"agent_name,omitempty"`
	SessionID     string `json:"session_id,omitempty"`
	WorkDir       string `json:"work_dir"`
	WorkspaceID   string `json:"workspace_id,omitempty"`
	WorkspaceName string `json:"workspace_name,omitempty"`
	Tag           string `json:"tag,omitempty"`
	ServerURL     string `json:"server_url,omitempty"`
	SocketPath    string `json:"socket_path,omitempty"`
	TargetLabel   string `json:"target_label"`
}

// ValidateTargetValues ensures every interpolated field on ResolvedTarget is free of
// control characters, shell metacharacters, flag-injection prefixes, and URL credentials.
func ValidateTargetValues(t ResolvedTarget) error {
	if err := ValidateRefInput(t.Ref); err != nil {
		return err
	}
	if err := ValidateRefInput(t.CanonicalRef); err != nil {
		return err
	}
	if err := ValidateInterpIdentifier("agent_id", t.AgentID); err != nil {
		return err
	}
	if err := ValidateInterpIdentifier("session_id", t.SessionID); err != nil {
		return err
	}
	if err := ValidateInterpIdentifier("workspace_id", t.WorkspaceID); err != nil {
		return err
	}
	if err := ValidateInterpIdentifier("tag", t.Tag); err != nil {
		return err
	}
	if err := ValidateInterpPath("work_dir", t.WorkDir); err != nil {
		return err
	}
	if err := ValidateInterpPath("socket_path", t.SocketPath); err != nil {
		return err
	}
	if err := ValidateInterpServerURL(t.ServerURL); err != nil {
		return err
	}
	if err := ValidateInterpLabel("agent_name", t.AgentName); err != nil {
		return err
	}
	if err := ValidateInterpLabel("workspace_name", t.WorkspaceName); err != nil {
		return err
	}
	if err := ValidateInterpLabel("target_label", t.TargetLabel); err != nil {
		return err
	}
	return nil
}

// ResolveTarget resolves <ref> (agent:<id>, tag:<name>, ws:<id-or-path>, bare agent/session ID, or "none")
// strictly through read-only C5 API calls without touching SQLite directly.
func ResolveTarget(ctx context.Context, client C5Reader, ref string, opts ResolveOptions) (ResolvedTarget, error) {
	ref = strings.TrimSpace(ref)
	agentMode := strings.ToLower(strings.TrimSpace(opts.AgentMode))
	if agentMode != "" && agentMode != "none" {
		return ResolvedTarget{}, fmt.Errorf("%w: unsupported --agent value %q (only \"none\" is supported)", ErrInvalidProfile, opts.AgentMode)
	}
	agentless := agentMode == "none"

	if ref == "" && agentless {
		ref = "none"
	}
	if ref == "" {
		return ResolvedTarget{}, fmt.Errorf("target ref is required (pass agent:<id>, tag:<name>, ws:<id-or-path>, bare id, or \"none\")")
	}
	if err := ValidateRefInput(ref); err != nil {
		return ResolvedTarget{}, err
	}
	if err := ValidateInterpServerURL(strings.TrimSpace(opts.ServerURL)); err != nil {
		return ResolvedTarget{}, err
	}
	if err := ValidateInterpPath("socket_path", strings.TrimSpace(opts.SocketPath)); err != nil {
		return ResolvedTarget{}, err
	}

	target := ResolvedTarget{
		Ref:        ref,
		ServerURL:  strings.TrimSpace(opts.ServerURL),
		SocketPath: strings.TrimSpace(opts.SocketPath),
		Agentless:  agentless,
	}

	// Explicit agentless target ("none").
	if strings.EqualFold(ref, "none") {
		target.Ref = "none"
		target.CanonicalRef = "none"
		target.Kind = "none"
		target.Agentless = true
		finalizeTarget(&target, opts.WorkDirFallback)
		if err := ValidateTargetValues(target); err != nil {
			return ResolvedTarget{}, err
		}
		return target, nil
	}

	// Handle ws:<path> fallback when client is nil or C5 has no registered workspace for a local directory path.
	if strings.HasPrefix(ref, "ws:") {
		body := strings.TrimSpace(strings.TrimPrefix(ref, "ws:"))
		if body == "" {
			return ResolvedTarget{}, fmt.Errorf("empty workspace ref %q", ref)
		}
		if client != nil {
			res, err := client.ResolveRef(ctx, ref)
			if err == nil {
				if err := populateFromResolvedRef(ctx, client, res, &target, agentless); err != nil {
					return ResolvedTarget{}, err
				}
				finalizeTarget(&target, opts.WorkDirFallback)
				if err := ValidateTargetValues(target); err != nil {
					return ResolvedTarget{}, err
				}
				return target, nil
			}
			// If C5 didn't recognize it, allow an existing local directory path for ws:<path>.
			if dirPath, ok := resolveExistingLocalDir(body); ok {
				target.CanonicalRef = "ws:" + dirPath
				target.Kind = "workspace"
				target.WorkDir = dirPath
				target.WorkspaceID = filepath.Base(dirPath)
				target.WorkspaceName = filepath.Base(dirPath)
				target.Agentless = true
				finalizeTarget(&target, opts.WorkDirFallback)
				if err := ValidateTargetValues(target); err != nil {
					return ResolvedTarget{}, err
				}
				return target, nil
			}
			return ResolvedTarget{}, fmt.Errorf("resolve %q via C5: %w", ref, err)
		}
		if dirPath, ok := resolveExistingLocalDir(body); ok {
			target.CanonicalRef = "ws:" + dirPath
			target.Kind = "workspace"
			target.WorkDir = dirPath
			target.WorkspaceID = filepath.Base(dirPath)
			target.WorkspaceName = filepath.Base(dirPath)
			target.Agentless = true
			finalizeTarget(&target, opts.WorkDirFallback)
			if err := ValidateTargetValues(target); err != nil {
				return ResolvedTarget{}, err
			}
			return target, nil
		}
		return ResolvedTarget{}, fmt.Errorf("C5 client is required to resolve workspace %q", ref)
	}

	if client == nil {
		return ResolvedTarget{}, fmt.Errorf("C5 client is required to resolve ref %q", ref)
	}

	res, err := client.ResolveRef(ctx, ref)
	if err != nil {
		// For tag:<name>, if ResolveRef fails because the tag table isn't populated on a mock,
		// fall back to read-only GET /v1/agents?tag=<name>.
		if strings.HasPrefix(ref, "tag:") {
			tagName := strings.TrimSpace(strings.TrimPrefix(ref, "tag:"))
			if tagName != "" {
				agents, lerr := client.ListAgents(ctx, store.AgentFilter{Tag: tagName})
				if lerr == nil && len(agents) > 0 {
					summaries := make([]store.AgentSummary, len(agents))
					for i, a := range agents {
						summaries[i] = store.AgentSummary{ID: a.ID, Name: a.Name, State: a.State}
					}
					res = store.ResolvedRef{
						Ref:       ref,
						Kind:      "tag",
						ID:        tagName,
						Canonical: "tag:" + tagName,
						Tag:       &store.Tag{Name: tagName},
						Agents:    summaries,
					}
					err = nil
				}
			}
		}
		if err != nil {
			return ResolvedTarget{}, fmt.Errorf("resolve %q via C5: %w", ref, err)
		}
	}

	if err := populateFromResolvedRef(ctx, client, res, &target, agentless); err != nil {
		return ResolvedTarget{}, err
	}
	finalizeTarget(&target, opts.WorkDirFallback)
	if err := ValidateTargetValues(target); err != nil {
		return ResolvedTarget{}, err
	}
	return target, nil
}

func populateFromResolvedRef(ctx context.Context, client C5Reader, res store.ResolvedRef, target *ResolvedTarget, agentless bool) error {
	target.Kind = res.Kind
	target.CanonicalRef = res.Canonical
	if target.CanonicalRef == "" {
		target.CanonicalRef = res.Ref
	}

	switch res.Kind {
	case "agent":
		if agentless {
			// Still inspect workspace directory read-only so agentless view opens in the right cwd.
			if detail, err := client.GetAgent(ctx, res.ID); err == nil {
				applyAgentWorkspaceOnly(detail, target)
			}
			return nil
		}
		detail, err := client.GetAgent(ctx, res.ID)
		if err != nil {
			return fmt.Errorf("inspect agent %q via C5: %w", res.ID, err)
		}
		applyAgentDetail(ctx, client, detail, target)

	case "session":
		insp, err := client.InspectSession(ctx, res.ID, 1)
		if err != nil {
			return fmt.Errorf("inspect session %q via C5: %w", res.ID, err)
		}
		if !agentless {
			target.SessionID = insp.Session.ID
		}
		if insp.Session.WorktreePath != "" {
			target.WorkDir = insp.Session.WorktreePath
		} else if insp.Session.Cwd != "" {
			target.WorkDir = insp.Session.Cwd
		}
		if detail, aerr := client.GetAgent(ctx, res.ID); aerr == nil {
			if agentless {
				applyAgentWorkspaceOnly(detail, target)
			} else {
				applyAgentDetail(ctx, client, detail, target)
			}
		}
		if target.AgentName == "" && !agentless {
			target.AgentName = insp.Session.Title
		}

	case "tag":
		tagName := res.ID
		if res.Tag != nil && res.Tag.Name != "" {
			tagName = res.Tag.Name
		}
		target.Tag = tagName
		candidates := res.Agents
		if len(candidates) == 0 && client != nil {
			if agents, err := client.ListAgents(ctx, store.AgentFilter{Tag: tagName}); err == nil {
				for _, a := range agents {
					candidates = append(candidates, store.AgentSummary{ID: a.ID, Name: a.Name, State: a.State})
				}
			}
		}
		if primary := pickPrimaryAgent(candidates); primary != "" {
			if detail, err := client.GetAgent(ctx, primary); err == nil {
				if agentless {
					applyAgentWorkspaceOnly(detail, target)
				} else {
					applyAgentDetail(ctx, client, detail, target)
					target.Tag = tagName
				}
			}
		}
		if target.AgentID == "" && target.SessionID == "" {
			target.Agentless = true
		}

	case "workspace":
		if res.Workspace != nil {
			target.WorkspaceID = res.Workspace.ID
			target.WorkspaceName = res.Workspace.Name
			if res.Workspace.RootPath != "" {
				target.WorkDir = res.Workspace.RootPath
			}
		} else {
			target.WorkspaceID = res.ID
		}
		if primary := pickPrimaryAgent(res.Agents); primary != "" {
			if detail, err := client.GetAgent(ctx, primary); err == nil {
				if agentless {
					applyAgentWorkspaceOnly(detail, target)
				} else {
					applyAgentDetail(ctx, client, detail, target)
				}
			}
		}
		if target.AgentID == "" && target.SessionID == "" {
			target.Agentless = true
		}

	case "task":
		if res.Task != nil && res.Task.AgentID != "" {
			if detail, err := client.GetAgent(ctx, res.Task.AgentID); err == nil {
				if agentless {
					applyAgentWorkspaceOnly(detail, target)
				} else {
					applyAgentDetail(ctx, client, detail, target)
				}
			}
		}
		if target.AgentID == "" && target.SessionID == "" {
			target.Agentless = true
		}

	case "link":
		if res.Agent != nil {
			if detail, err := client.GetAgent(ctx, res.Agent.ID); err == nil {
				if agentless {
					applyAgentWorkspaceOnly(detail, target)
				} else {
					applyAgentDetail(ctx, client, detail, target)
				}
			}
		}
		if target.AgentID == "" && target.SessionID == "" {
			target.Agentless = true
		}

	default:
		return fmt.Errorf("ref %q resolved to unsupported view target kind %q", res.Ref, res.Kind)
	}
	return nil
}

func applyAgentWorkspaceOnly(detail store.AgentDetail, target *ResolvedTarget) {
	if target.WorkDir == "" {
		if detail.Session != nil {
			if detail.Session.WorktreePath != "" {
				target.WorkDir = detail.Session.WorktreePath
			} else if detail.Session.Cwd != "" {
				target.WorkDir = detail.Session.Cwd
			}
		}
		if target.WorkDir == "" && detail.Mount != nil && detail.Mount.RootPath != "" {
			target.WorkDir = detail.Mount.RootPath
		}
	}
	if target.WorkspaceID == "" && detail.Mount != nil {
		target.WorkspaceID = detail.Mount.WorkspaceID
	}
	if target.Tag == "" && len(detail.Tags) > 0 {
		target.Tag = detail.Tags[0].Name
	}
}

func applyAgentDetail(ctx context.Context, client C5Reader, detail store.AgentDetail, target *ResolvedTarget) {
	target.AgentID = detail.Agent.ID
	target.AgentName = detail.Agent.Name
	if detail.Session != nil && detail.Session.ID != "" {
		target.SessionID = detail.Session.ID
	} else if detail.Agent.ActiveSessionID != "" && client != nil {
		// Verify session exists before advertising it as attachable (never implicitly create a session).
		if insp, err := client.InspectSession(ctx, detail.Agent.ActiveSessionID, 1); err == nil && insp.Session.ID != "" {
			target.SessionID = insp.Session.ID
			if target.WorkDir == "" {
				if insp.Session.WorktreePath != "" {
					target.WorkDir = insp.Session.WorktreePath
				} else if insp.Session.Cwd != "" {
					target.WorkDir = insp.Session.Cwd
				}
			}
		}
	}
	applyAgentWorkspaceOnly(detail, target)
}

func pickPrimaryAgent(agents []store.AgentSummary) string {
	if len(agents) == 0 {
		return ""
	}
	for _, a := range agents {
		if a.State == store.AgentStateActive {
			return a.ID
		}
	}
	for _, a := range agents {
		if a.State == store.AgentStateIdle || a.State == store.AgentStateIdleWarm {
			return a.ID
		}
	}
	for _, a := range agents {
		if a.State != store.AgentStateRetired {
			return a.ID
		}
	}
	return agents[0].ID
}

func resolveExistingLocalDir(raw string) (string, bool) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", false
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				p = home
			} else {
				p = filepath.Join(home, p[2:])
			}
		}
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", false
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return "", false
	}
	return abs, true
}

func finalizeTarget(target *ResolvedTarget, fallbackDir string) {
	if target.Agentless {
		target.AgentID = ""
		target.AgentName = ""
		target.SessionID = ""
	}
	if strings.TrimSpace(target.WorkDir) == "" {
		if strings.TrimSpace(fallbackDir) != "" {
			target.WorkDir = fallbackDir
		} else if wd, err := os.Getwd(); err == nil {
			target.WorkDir = wd
		}
	}
	if target.WorkDir != "" {
		if abs, err := filepath.Abs(target.WorkDir); err == nil {
			target.WorkDir = abs
		}
	}
	if target.WorkspaceName == "" {
		if target.WorkDir != "" {
			target.WorkspaceName = filepath.Base(target.WorkDir)
		} else if target.WorkspaceID != "" {
			target.WorkspaceName = target.WorkspaceID
		} else {
			target.WorkspaceName = "workspace"
		}
	}
	if target.TargetLabel == "" {
		switch {
		case target.AgentID != "":
			target.TargetLabel = target.AgentID
		case target.SessionID != "":
			target.TargetLabel = target.SessionID
		case target.Tag != "":
			target.TargetLabel = target.Tag
		case target.WorkspaceName != "":
			target.TargetLabel = target.WorkspaceName
		default:
			target.TargetLabel = "view"
		}
	}
	if target.CanonicalRef == "" {
		target.CanonicalRef = target.Ref
	}
}
