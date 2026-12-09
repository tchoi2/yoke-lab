package viewprofile

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// RenderOptions configures concrete RenderPlan construction.
type RenderOptions struct {
	TawlBin     string // default "tawl"
	SessionName string // optional tmux session name override
	ServerURL   string // optional --server URL override (overrides target.ServerURL)
	SocketPath  string // optional --socket path override (overrides target.SocketPath)
	ShellBin    string // optional interactive shell binary (default $SHELL or /bin/sh)
}

// PlannedPane is one concrete, validated pane in a RenderPlan with direct argv (never sh -c).
type PlannedPane struct {
	ID             string            `json:"id"`
	Title          string            `json:"title"`
	Kind           PaneKind          `json:"kind"`
	Cwd            string            `json:"cwd"`
	Argv           []string          `json:"argv"`
	Env            map[string]string `json:"env,omitempty"`
	Split          string            `json:"split,omitempty"`
	Size           string            `json:"size,omitempty"`
	Focus          bool              `json:"focus,omitempty"`
	Skipped        bool              `json:"skipped,omitempty"`
	Degraded       bool              `json:"degraded,omitempty"`
	DegradedReason string            `json:"degraded_reason,omitempty"`
}

// RenderPlan is a concrete, deterministic multiplexer execution plan derived from a ViewProfile and ResolvedTarget.
type RenderPlan struct {
	ProfileName   string         `json:"profile_name"`
	ProfileHash   string         `json:"profile_hash,omitempty"`
	ProfileSource string         `json:"profile_source,omitempty"`
	SessionName   string         `json:"session_name"`
	WindowName    string         `json:"window_name"`
	Layout        string         `json:"layout"`
	Target        ResolvedTarget `json:"target"`
	Panes         []PlannedPane  `json:"panes"`
}

// ActivePanes returns the non-skipped panes in execution order.
func (p RenderPlan) ActivePanes() []PlannedPane {
	out := make([]PlannedPane, 0, len(p.Panes))
	for _, pane := range p.Panes {
		if !pane.Skipped {
			out = append(out, pane)
		}
	}
	return out
}

// Render validates the profile and resolved target, then produces a concrete RenderPlan
// using direct argv slices with zero shell interpolation of untrusted ref strings.
func Render(entry IndexedProfile, target ResolvedTarget, opts RenderOptions) (RenderPlan, error) {
	vp := entry.Profile.Clone()
	vp.Normalize()
	if err := vp.Validate(); err != nil {
		return RenderPlan{}, err
	}

	if strings.TrimSpace(opts.ServerURL) != "" {
		target.ServerURL = strings.TrimSpace(opts.ServerURL)
	}
	if strings.TrimSpace(opts.SocketPath) != "" {
		target.SocketPath = strings.TrimSpace(opts.SocketPath)
	}
	if target.WorkDir == "" {
		finalizeTarget(&target, "")
	}
	if err := ValidateTargetValues(target); err != nil {
		return RenderPlan{}, err
	}

	tawlBin := strings.TrimSpace(opts.TawlBin)
	if tawlBin == "" {
		tawlBin = "tawl"
	}
	if err := ValidateInterpPath("tawl_bin", tawlBin); err != nil {
		return RenderPlan{}, err
	}

	shellBin := resolveSafeShellBin(opts.ShellBin)
	if err := ValidateInterpPath("shell_bin", shellBin); err != nil {
		return RenderPlan{}, err
	}
	if strings.ContainsAny(shellBin, " \t") {
		return RenderPlan{}, fmt.Errorf("%w: shell_bin %q must not contain whitespace", ErrUnsafeInterpolation, shellBin)
	}

	vars := templateVarsMap(target)
	connFlags := buildConnFlags(target)

	sessionName := strings.TrimSpace(opts.SessionName)
	if sessionName == "" {
		sessionName = fmt.Sprintf("tawl-%s-%s", vp.Metadata.Name, target.TargetLabel)
	}
	sessionName = sanitizeTmuxName(sessionName)
	if sessionName == "" {
		sessionName = "tawl-view"
	}

	windowName := vp.Metadata.Name
	if vp.WindowName != "" {
		windowName = interpolate(vp.WindowName, vars)
	}
	windowName = sanitizeTmuxWindowName(windowName)
	if windowName == "" {
		windowName = vp.Metadata.Name
	}

	plan := RenderPlan{
		ProfileName:   vp.Metadata.Name,
		ProfileHash:   entry.Hash,
		ProfileSource: entry.Source,
		SessionName:   sessionName,
		WindowName:    windowName,
		Layout:        vp.Layout,
		Target:        target,
		Panes:         make([]PlannedPane, 0, len(vp.Panes)),
	}

	for _, pane := range vp.Panes {
		title := pane.ID
		if pane.Title != "" {
			title = interpolate(pane.Title, vars)
		}
		title = sanitizePaneTitle(title)
		if title == "" {
			title = pane.ID
		}

		mergedEnv, err := mergeAndInterpolateEnv(vp.Env, pane.Env, vars)
		if err != nil {
			return RenderPlan{}, fmt.Errorf("pane %q: %w", pane.ID, err)
		}

		planned := PlannedPane{
			ID:    pane.ID,
			Title: title,
			Kind:  pane.Kind,
			Cwd:   target.WorkDir,
			Env:   mergedEnv,
			Split: pane.Split,
			Size:  pane.Size,
			Focus: pane.Focus,
		}

		switch pane.Kind {
		case PaneKindC5Read:
			argv, degraded, reason, err := buildC5ReadArgv(tawlBin, pane.C5Read, target, vars, connFlags)
			if err != nil {
				return RenderPlan{}, fmt.Errorf("pane %q: %w", pane.ID, err)
			}
			planned.Argv = argv
			planned.Degraded = degraded
			planned.DegradedReason = reason

		case PaneKindAttach:
			mode := "inline"
			onNoAgent := "skip"
			if pane.Attach != nil {
				if pane.Attach.Mode != "" {
					mode = pane.Attach.Mode
				}
				if pane.Attach.OnNoAgent != "" {
					onNoAgent = pane.Attach.OnNoAgent
				}
			}
			switch {
			case target.Agentless || (target.SessionID == "" && target.AgentID == ""):
				switch onNoAgent {
				case "skip":
					planned.Skipped = true
					planned.Degraded = true
					planned.DegradedReason = "no target agent/session (agentless layout)"
				case "shell":
					planned.Argv = []string{shellBin}
					planned.Degraded = true
					planned.DegradedReason = "no target agent/session; opened workspace shell"
				case "placeholder":
					argv := append([]string{tawlBin, "view", "read", ViewStatus, "--interval", "5s"}, connFlags...)
					planned.Argv = argv
					planned.Degraded = true
					planned.DegradedReason = "no target agent/session; showing C5 status"
				}
			case target.SessionID != "":
				argv := []string{tawlBin, "sessions", "attach", target.SessionID}
				if mode != "split" {
					argv = append(argv, "--inline")
				}
				argv = append(argv, connFlags...)
				planned.Argv = argv
			default:
				// Agent exists in C5 registry without an attachable tawl sessions_index row.
				argv := append([]string{tawlBin, "view", "read", ViewAgentsInspect, "--agent", target.AgentID, "--interval", "2s"}, connFlags...)
				planned.Argv = argv
				planned.Degraded = true
				planned.DegradedReason = "agent has no attachable tawl session; showing live C5 inspect"
			}

		case PaneKindShell:
			if pane.Shell != nil && pane.Shell.Cwd != "" {
				cwd := strings.TrimSpace(interpolate(pane.Shell.Cwd, vars))
				if cwd != "" {
					if err := ValidateInterpPath("shell.cwd", cwd); err != nil {
						return RenderPlan{}, fmt.Errorf("pane %q: %w", pane.ID, err)
					}
					planned.Cwd = cwd
				}
			}
			if cmd := pane.Shell.EffectiveStartupCommand(); len(cmd) > 0 {
				interpCmd := make([]string, len(cmd))
				for i, tok := range cmd {
					interpCmd[i] = interpolate(tok, vars)
				}
				// Re-validate interpolated argv fail-closed so target values can never smuggle forbidden verbs/metachars.
				if err := ValidateStartupCommand(interpCmd); err != nil {
					return RenderPlan{}, fmt.Errorf("pane %q: %w", pane.ID, err)
				}
				argv := append([]string{tawlBin, "view", "shell-exec", "--"}, interpCmd...)
				planned.Argv = argv
			} else {
				planned.Argv = []string{shellBin}
			}
		}

		plan.Panes = append(plan.Panes, planned)
	}

	activeCount := 0
	hasFocus := false
	firstActiveIdx := -1
	for i := range plan.Panes {
		if plan.Panes[i].Skipped {
			plan.Panes[i].Focus = false
			continue
		}
		if firstActiveIdx == -1 {
			firstActiveIdx = i
		}
		activeCount++
		if plan.Panes[i].Focus {
			hasFocus = true
		}
	}
	if activeCount == 0 {
		return RenderPlan{}, fmt.Errorf("%w: profile %q rendered 0 active panes for ref %q", ErrInvalidProfile, vp.Metadata.Name, target.Ref)
	}
	if !hasFocus && firstActiveIdx >= 0 {
		plan.Panes[firstActiveIdx].Focus = true
	}

	return plan, nil
}

func buildC5ReadArgv(tawlBin string, spec *C5ReadSpec, target ResolvedTarget, vars map[string]string, connFlags []string) ([]string, bool, string, error) {
	view := spec.View
	degraded := false
	reason := ""

	refArg := target.CanonicalRef
	if spec.Ref != "" {
		refArg = strings.TrimSpace(interpolate(spec.Ref, vars))
		if err := ValidateRefInput(refArg); err != nil {
			return nil, false, "", err
		}
	}
	tagArg := target.Tag
	if spec.Tag != "" {
		tagArg = strings.TrimSpace(interpolate(spec.Tag, vars))
		if err := ValidateInterpIdentifier("c5_read.tag", tagArg); err != nil {
			return nil, false, "", err
		}
	}

	// Graceful read-only degradation for tag/workspace/agentless targets.
	switch view {
	case ViewAgentsTree:
		if target.AgentID == "" {
			view = ViewAgentsList
			degraded = true
			reason = "no target agent_id; showing agents.list"
		}
	case ViewAgentsInspect:
		if target.AgentID == "" {
			if tagArg != "" {
				view = ViewAgentsList
				degraded = true
				reason = "no target agent_id; showing agents.list for tag"
			} else {
				view = ViewStatus
				degraded = true
				reason = "no target agent_id; showing C5 status"
			}
		}
	case ViewSessionsInspect, ViewSessionsEvents:
		if target.SessionID == "" {
			view = ViewStatus
			degraded = true
			reason = "no target session_id; showing C5 status"
		}
	case ViewResolve:
		if refArg == "" || refArg == "none" {
			view = ViewStatus
			degraded = true
			reason = "no resolvable ref; showing C5 status"
		}
	}

	argv := []string{tawlBin, "view", "read", view}
	switch view {
	case ViewAgentsInspect:
		argv = append(argv, "--agent", target.AgentID)
	case ViewAgentsTree:
		argv = append(argv, "--agent", target.AgentID)
		if spec.Depth > 0 {
			argv = append(argv, "--depth", strconv.Itoa(spec.Depth))
		}
	case ViewAgentsList:
		if tagArg != "" {
			argv = append(argv, "--tag", tagArg)
		}
	case ViewSessionsInspect:
		argv = append(argv, "--session", target.SessionID)
		if spec.Tail > 0 {
			argv = append(argv, "--tail", strconv.Itoa(spec.Tail))
		}
	case ViewSessionsEvents:
		argv = append(argv, "--session", target.SessionID)
	case ViewTasksList:
		if target.AgentID != "" {
			argv = append(argv, "--agent", target.AgentID)
		}
		if spec.Limit > 0 {
			argv = append(argv, "--limit", strconv.Itoa(spec.Limit))
		}
	case ViewResolve:
		argv = append(argv, "--ref", refArg)
	case ViewStatus:
		// No target-specific flags required.
	}

	if spec.Interval != "" && view != ViewSessionsEvents {
		argv = append(argv, "--interval", spec.Interval)
	}
	if spec.Format != "" {
		argv = append(argv, "--format", spec.Format)
	}
	argv = append(argv, connFlags...)
	return argv, degraded, reason, nil
}

func buildConnFlags(target ResolvedTarget) []string {
	if target.ServerURL != "" {
		return []string{"--server", target.ServerURL}
	}
	if target.SocketPath != "" {
		return []string{"--socket", target.SocketPath}
	}
	return nil
}

func templateVarsMap(t ResolvedTarget) map[string]string {
	return map[string]string{
		"ref":            t.Ref,
		"canonical_ref":  t.CanonicalRef,
		"agent_id":       t.AgentID,
		"agent_name":     t.AgentName,
		"session_id":     t.SessionID,
		"work_dir":       t.WorkDir,
		"workspace_id":   t.WorkspaceID,
		"workspace_name": t.WorkspaceName,
		"tag":            t.Tag,
		"server_url":     t.ServerURL,
		"target_label":   t.TargetLabel,
	}
}

func interpolate(tmpl string, vars map[string]string) string {
	return placeholderRe.ReplaceAllStringFunc(tmpl, func(match string) string {
		key := strings.TrimSpace(match[2 : len(match)-2])
		if val, ok := vars[key]; ok {
			return val
		}
		return ""
	})
}

func mergeAndInterpolateEnv(profileEnv, paneEnv map[string]string, vars map[string]string) (map[string]string, error) {
	if len(profileEnv) == 0 && len(paneEnv) == 0 {
		return nil, nil
	}
	merged := make(map[string]string, len(profileEnv)+len(paneEnv))
	for k, v := range profileEnv {
		merged[k] = interpolate(v, vars)
	}
	for k, v := range paneEnv {
		merged[k] = interpolate(v, vars)
	}
	if err := ValidateEnv(merged); err != nil {
		return nil, err
	}
	return merged, nil
}

func resolveSafeShellBin(override string) string {
	if s := strings.TrimSpace(override); s != "" {
		return s
	}
	if s := strings.TrimSpace(os.Getenv("SHELL")); s != "" && filepath.IsAbs(s) && !containsControlChar(s) && !containsShellMeta(s) && !strings.ContainsAny(s, " \t") {
		return s
	}
	return "/bin/sh"
}

func sanitizeTmuxName(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 48 {
		out = strings.TrimRight(out[:48], "-")
	}
	return out
}

func sanitizeTmuxWindowName(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 0x20 && c < 0x7f && c != ':' && c != '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 40 {
		out = strings.TrimSpace(out[:40])
	}
	return out
}

func sanitizePaneTitle(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 64 {
		out = strings.TrimSpace(out[:64])
	}
	return out
}
