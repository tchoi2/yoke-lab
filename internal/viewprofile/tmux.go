package viewprofile

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTmuxCmdTimeout = 10 * time.Second
	defaultTmuxWidth      = 200
	defaultTmuxHeight     = 60
)

// TmuxRenderer executes a RenderPlan against a tmux server (configurable via SocketPath / SocketName).
type TmuxRenderer struct {
	TmuxBin    string        // default "tmux"
	SocketPath string        // passed via `-S <SocketPath>` when non-empty
	SocketName string        // passed via `-L <SocketName>` when SocketPath is empty
	ConfigFile string        // optional `-f <ConfigFile>` (e.g. "/dev/null" for isolated tests)
	Attach     bool          // if true, attach/switch client after creating the window
	Width      int           // detached session width (default 200)
	Height     int           // detached session height (default 60)
	Timeout    time.Duration // per tmux command timeout (default 10s)
	Env        []string      // optional environment override for tmux server/commands
}

// TmuxPaneResult records one created tmux pane.
type TmuxPaneResult struct {
	ID      string   `json:"id"`
	PaneID  string   `json:"pane_id"`
	Title   string   `json:"title"`
	Kind    PaneKind `json:"kind"`
	Cwd     string   `json:"cwd"`
	Argv    []string `json:"argv"`
	Focused bool     `json:"focused,omitempty"`
}

// TmuxOpenResult describes the session, window, and panes created by TmuxRenderer.Open.
type TmuxOpenResult struct {
	SocketPath  string           `json:"socket_path,omitempty"`
	SocketName  string           `json:"socket_name,omitempty"`
	SessionName string           `json:"session_name"`
	WindowID    string           `json:"window_id"`
	WindowName  string           `json:"window_name"`
	Layout      string           `json:"layout"`
	Panes       []TmuxPaneResult `json:"panes"`
}

// Open materializes plan in tmux using direct exec argv invocations (never sh -c).
func (r TmuxRenderer) Open(ctx context.Context, plan RenderPlan) (TmuxOpenResult, error) {
	active := plan.ActivePanes()
	if len(active) == 0 {
		return TmuxOpenResult{}, fmt.Errorf("%w: render plan has 0 active panes", ErrInvalidProfile)
	}

	width := r.Width
	if width <= 0 {
		width = defaultTmuxWidth
	}
	height := r.Height
	if height <= 0 {
		height = defaultTmuxHeight
	}

	sessionExists := r.hasSession(ctx, plan.SessionName)
	first := active[0]

	var (
		sessionName string
		windowID    string
		firstPaneID string
	)

	if sessionExists {
		// Append a trailing ':' (with '=' exact session match) so tmux allocates the next
		// free window index in plan.SessionName instead of colliding with its active window index.
		args := []string{
			"new-window", "-d",
			"-t", "=" + plan.SessionName + ":",
			"-n", plan.WindowName,
			"-c", first.Cwd,
		}
		args = appendEnvFlags(args, first.Env)
		args = append(args, "-P", "-F", "#{pane_id} #{window_id} #{session_name}")
		args = appendCommandArgv(args, first.Argv)

		out, err := r.runTmux(ctx, args...)
		if err != nil {
			return TmuxOpenResult{}, fmt.Errorf("tmux new-window: %w", err)
		}
		sessionName, windowID, firstPaneID, err = parseCreatedTriple(out)
		if err != nil {
			return TmuxOpenResult{}, fmt.Errorf("parse tmux new-window output %q: %w", out, err)
		}
	} else {
		args := []string{
			"new-session", "-d",
			"-s", plan.SessionName,
			"-n", plan.WindowName,
			"-x", strconv.Itoa(width),
			"-y", strconv.Itoa(height),
			"-c", first.Cwd,
		}
		args = appendEnvFlags(args, first.Env)
		args = append(args, "-P", "-F", "#{pane_id} #{window_id} #{session_name}")
		args = appendCommandArgv(args, first.Argv)

		out, err := r.runTmux(ctx, args...)
		if err != nil {
			return TmuxOpenResult{}, fmt.Errorf("tmux new-session: %w", err)
		}
		sessionName, windowID, firstPaneID, err = parseCreatedTriple(out)
		if err != nil {
			return TmuxOpenResult{}, fmt.Errorf("parse tmux new-session output %q: %w", out, err)
		}
	}

	// Keep pane titles stable against shell prompt OSC title escapes.
	_, _ = r.runTmux(ctx, "set-option", "-w", "-t", windowID, "allow-rename", "off")
	_, _ = r.runTmux(ctx, "set-option", "-w", "-t", windowID, "automatic-rename", "off")

	if _, err := r.runTmux(ctx, "select-pane", "-t", firstPaneID, "-T", first.Title); err != nil {
		return TmuxOpenResult{}, fmt.Errorf("set pane title %q: %w", first.Title, err)
	}

	result := TmuxOpenResult{
		SocketPath:  r.SocketPath,
		SocketName:  r.SocketName,
		SessionName: sessionName,
		WindowID:    windowID,
		WindowName:  plan.WindowName,
		Layout:      plan.Layout,
		Panes: []TmuxPaneResult{
			{
				ID:      first.ID,
				PaneID:  firstPaneID,
				Title:   first.Title,
				Kind:    first.Kind,
				Cwd:     first.Cwd,
				Argv:    append([]string(nil), first.Argv...),
				Focused: first.Focus,
			},
		},
	}

	focusPaneID := firstPaneID
	if first.Focus {
		focusPaneID = firstPaneID
	}

	prevPaneID := firstPaneID
	for i := 1; i < len(active); i++ {
		pane := active[i]
		splitFlag := "-v"
		switch {
		case pane.Split == "horizontal":
			splitFlag = "-h"
		case pane.Split == "vertical":
			splitFlag = "-v"
		case i == 1 && (plan.Layout == LayoutMainVertical || plan.Layout == LayoutEvenHorizontal || plan.Layout == LayoutTiled):
			splitFlag = "-h"
		}

		args := []string{
			"split-window", "-d",
			splitFlag,
			"-t", prevPaneID,
			"-c", pane.Cwd,
		}
		if pane.Size != "" {
			args = append(args, "-l", pane.Size)
		}
		args = appendEnvFlags(args, pane.Env)
		args = append(args, "-P", "-F", "#{pane_id}")
		args = appendCommandArgv(args, pane.Argv)

		out, err := r.runTmux(ctx, args...)
		if err != nil {
			return TmuxOpenResult{}, fmt.Errorf("tmux split-window for pane %q: %w", pane.ID, err)
		}
		paneID := strings.TrimSpace(out)
		if paneID == "" {
			return TmuxOpenResult{}, fmt.Errorf("tmux split-window returned empty pane id for %q", pane.ID)
		}

		if _, err := r.runTmux(ctx, "select-pane", "-t", paneID, "-T", pane.Title); err != nil {
			return TmuxOpenResult{}, fmt.Errorf("set pane title %q: %w", pane.Title, err)
		}

		// Rebalance with tiled after each split for standard layouts so subsequent splits never run out of space.
		if plan.Layout != LayoutCustom && i < len(active)-1 {
			_, _ = r.runTmux(ctx, "select-layout", "-t", windowID, LayoutTiled)
		}

		result.Panes = append(result.Panes, TmuxPaneResult{
			ID:      pane.ID,
			PaneID:  paneID,
			Title:   pane.Title,
			Kind:    pane.Kind,
			Cwd:     pane.Cwd,
			Argv:    append([]string(nil), pane.Argv...),
			Focused: pane.Focus,
		})
		if pane.Focus {
			focusPaneID = paneID
		}
		prevPaneID = paneID
	}

	if plan.Layout != "" && plan.Layout != LayoutCustom {
		if _, err := r.runTmux(ctx, "select-layout", "-t", windowID, plan.Layout); err != nil {
			return TmuxOpenResult{}, fmt.Errorf("tmux select-layout %q: %w", plan.Layout, err)
		}
	}

	if focusPaneID != "" {
		_, _ = r.runTmux(ctx, "select-pane", "-t", focusPaneID)
	}

	if r.Attach {
		if err := r.attachOrSwitch(ctx, sessionName, windowID); err != nil {
			return result, err
		}
	}

	return result, nil
}

// KillServer kills the targeted tmux server. Only permitted when SocketPath or SocketName is set
// so callers can never accidentally kill the user's default tmux server.
func (r TmuxRenderer) KillServer(ctx context.Context) error {
	if strings.TrimSpace(r.SocketPath) == "" && strings.TrimSpace(r.SocketName) == "" {
		return fmt.Errorf("refusing to kill default tmux server without explicit SocketPath or SocketName")
	}
	_, err := r.runTmux(ctx, "kill-server")
	return err
}

func (r TmuxRenderer) hasSession(ctx context.Context, name string) bool {
	_, err := r.runTmux(ctx, "has-session", "-t", "="+name)
	return err == nil
}

func (r TmuxRenderer) attachOrSwitch(ctx context.Context, sessionName, windowID string) error {
	target := sessionName
	if windowID != "" {
		target = windowID
	}
	inOuterTmux := os.Getenv("TMUX") != "" && strings.TrimSpace(r.SocketPath) == "" && strings.TrimSpace(r.SocketName) == ""
	var sub []string
	if inOuterTmux {
		sub = []string{"switch-client", "-t", target}
	} else {
		sub = []string{"attach-session", "-t", sessionName}
	}
	cmd := r.buildCmd(ctx, sub...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (r TmuxRenderer) runTmux(ctx context.Context, subArgs ...string) (string, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultTmuxCmdTimeout
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := r.buildCmd(tctx, subArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return "", fmt.Errorf("%w: %s", err, msg)
		}
		return "", err
	}
	return strings.TrimRight(stdout.String(), "\r\n"), nil
}

func (r TmuxRenderer) buildCmd(ctx context.Context, subArgs ...string) *exec.Cmd {
	bin := strings.TrimSpace(r.TmuxBin)
	if bin == "" {
		bin = "tmux"
	}
	args := make([]string, 0, len(subArgs)+4)
	if cf := strings.TrimSpace(r.ConfigFile); cf != "" {
		args = append(args, "-f", cf)
	}
	if sp := strings.TrimSpace(r.SocketPath); sp != "" {
		args = append(args, "-S", sp)
	} else if sn := strings.TrimSpace(r.SocketName); sn != "" {
		args = append(args, "-L", sn)
	}
	args = append(args, subArgs...)

	cmd := exec.CommandContext(ctx, bin, args...)
	// When targeting an explicit socket, strip TMUX/TMUX_PANE so we never interact with a parent tmux server.
	if len(r.Env) > 0 {
		cmd.Env = stripTmuxEnv(r.Env)
	} else if strings.TrimSpace(r.SocketPath) != "" || strings.TrimSpace(r.SocketName) != "" {
		cmd.Env = stripTmuxEnv(os.Environ())
	}
	return cmd
}

func stripTmuxEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if k == "TMUX" || k == "TMUX_PANE" {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func appendEnvFlags(args []string, env map[string]string) []string {
	if len(env) == 0 {
		return args
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "-e", k+"="+env[k])
	}
	return args
}

func appendCommandArgv(args, argv []string) []string {
	if len(argv) == 0 {
		return args
	}
	args = append(args, "--")
	args = append(args, argv...)
	return args
}

func parseCreatedTriple(out string) (sessionName, windowID, paneID string, err error) {
	line := strings.TrimSpace(out)
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", fmt.Errorf("expected 3 space-separated fields (pane_id window_id session_name), got %d (%q)", len(parts), line)
	}
	return parts[2], parts[1], parts[0], nil
}
