package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tchoi2/tawl/internal/config"
)

const defaultTmuxWindowTimeout = 10 * time.Second

type tmuxWindowOptions struct {
	AgentID     string
	AgentName   string
	WorkDir     string
	SessionName string
	Focus       bool
	Idempotent  bool
	TawlBin     string
	TmuxBin     string
	SocketPath  string
	ServerURL   string
	DataDir     string
	AuthToken   string

	// Unexported test-only seam for T1 mutant verification (never exposed via CLI).
	testMutantLeakAuthTokenInArgv bool
}

type tmuxWindowResult struct {
	Opened        bool   `json:"opened"`
	Reused        bool   `json:"reused,omitempty"`
	OutsideTmux   bool   `json:"outside_tmux,omitempty"`
	SessionName   string `json:"session_name,omitempty"`
	WindowID      string `json:"window_id,omitempty"`
	WindowIndex   string `json:"window_index,omitempty"`
	WindowName    string `json:"window_name,omitempty"`
	PaneID        string `json:"pane_id,omitempty"`
	AttachCommand string `json:"attach_command"`
}

func validateTmuxSessionName(name string) error {
	s := strings.TrimSpace(name)
	if s == "" {
		return fmt.Errorf("tmux session name must not be empty")
	}
	if strings.HasPrefix(s, "-") {
		return fmt.Errorf("tmux session name %q must not start with '-'", s)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == ':' || r == '.' {
			return fmt.Errorf("tmux session name %q contains invalid character %q", s, r)
		}
	}
	return nil
}

func sanitizeTmuxWindowName(name, fallbackID string) string {
	raw := sanitizeForTerminal(strings.TrimSpace(name))
	var b strings.Builder
	prevDash := false
	for _, r := range raw {
		switch {
		case r < 0x20 || r == 0x7f:
			continue
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if !prevDash && b.Len() > 0 {
				b.WriteByte('-')
				prevDash = true
			}
		default:
			b.WriteRune(r)
			prevDash = false
		}
	}
	out := strings.TrimLeft(strings.TrimSpace(b.String()), "-")
	out = strings.TrimRight(out, "-")
	runes := []rune(out)
	if len(runes) > 64 {
		out = string(runes[:64])
	}
	if out == "" {
		fb := strings.TrimLeft(sanitizeForTerminal(strings.TrimSpace(fallbackID)), "-")
		if fb == "" {
			return "tawl-agent"
		}
		return fb
	}
	return out
}

func validateAgentIDForTmux(agentID string) (string, error) {
	id := strings.TrimSpace(agentID)
	if id == "" {
		return "", fmt.Errorf("agent ID is required to open tmux window")
	}
	if strings.HasPrefix(id, "-") {
		return "", fmt.Errorf("invalid agent ID %q for tmux attach", id)
	}
	for _, r := range id {
		if r <= 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid agent ID %q for tmux attach", id)
		}
	}
	return id, nil
}

func runTmuxWindowCmd(ctx context.Context, tmuxBin string, args ...string) (string, error) {
	bin := strings.TrimSpace(tmuxBin)
	if bin == "" {
		bin = "tmux"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tctx, cancel := context.WithTimeout(ctx, defaultTmuxWindowTimeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, bin, args...)
	cmd.Env = os.Environ()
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

// writeTmuxAuthTokenFile persists token into a 0600 file inside a 0700 runtime directory
// under stateDir (reused per serverURL) using atomic create+rename so the token never
// appears in tmux argv (/proc/*/cmdline) and never exists on disk with wider permissions.
func writeTmuxAuthTokenFile(stateDir, serverURL, token string) (string, error) {
	base := strings.TrimSpace(stateDir)
	if base == "" {
		base = config.Default().DataDir
	}
	tokenDir := filepath.Join(base, "auth-tokens")
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return "", fmt.Errorf("create auth token dir %q: %w", tokenDir, err)
	}
	if err := os.Chmod(tokenDir, 0o700); err != nil {
		return "", fmt.Errorf("chmod auth token dir %q: %w", tokenDir, err)
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(serverURL)))
	finalPath := filepath.Join(tokenDir, "server-"+hex.EncodeToString(sum[:8])+".token")

	f, err := os.CreateTemp(tokenDir, ".server-token-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temp auth token file in %q: %w", tokenDir, err)
	}
	tmpPath := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("chmod auth token file %q: %w", tmpPath, err)
	}
	if _, err := f.WriteString(strings.TrimSpace(token) + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("write auth token file %q: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close auth token file %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("install auth token file %q: %w", finalPath, err)
	}
	if err := os.Chmod(finalPath, 0o600); err != nil {
		return "", fmt.Errorf("chmod auth token file %q: %w", finalPath, err)
	}
	return finalPath, nil
}

// tmuxAttachEnvFlags builds `-e KEY=VAL` flags for `tmux new-window`/`new-session`.
// It NEVER puts TAWL_AUTH_TOKEN values in tmux argv (which would leak in ps and /proc/*/cmdline).
// For remote/TCP servers with an auth token, it writes a 0600 file and passes only
// TAWL_AUTH_TOKEN_FILE=<path>. For Unix-socket attaches, all auth-token env flags are omitted.
func tmuxAttachEnvFlags(opts tmuxWindowOptions) ([]string, error) {
	envMap := make(map[string]string)
	for _, key := range []string{"TAWL_HOME", "TAWL_SOCKET", "TAWL_SERVER", "TAWL_CONFIG"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			envMap[key] = v
		}
	}
	if srv := strings.TrimSpace(opts.ServerURL); srv != "" && envMap["TAWL_SERVER"] == "" {
		envMap["TAWL_SERVER"] = srv
	}
	if sp := strings.TrimSpace(opts.SocketPath); sp != "" && envMap["TAWL_SOCKET"] == "" && envMap["TAWL_SERVER"] == "" {
		envMap["TAWL_SOCKET"] = sp
	}

	serverURL := strings.TrimSpace(envMap["TAWL_SERVER"])
	if serverURL != "" {
		token := strings.TrimSpace(opts.AuthToken)
		if token == "" {
			token = strings.TrimSpace(os.Getenv("TAWL_AUTH_TOKEN"))
		}
		if opts.testMutantLeakAuthTokenInArgv && token != "" {
			envMap["TAWL_AUTH_TOKEN"] = token
		} else if existingFile := strings.TrimSpace(os.Getenv("TAWL_AUTH_TOKEN_FILE")); existingFile != "" {
			fileTok, err := config.ReadAuthTokenFile(existingFile)
			if err != nil {
				return nil, err
			}
			if token == "" || token == fileTok {
				envMap["TAWL_AUTH_TOKEN_FILE"] = existingFile
			} else {
				stateDir := firstNonEmptyCLI(opts.DataDir, envMap["TAWL_HOME"])
				tokPath, werr := writeTmuxAuthTokenFile(stateDir, serverURL, token)
				if werr != nil {
					return nil, werr
				}
				envMap["TAWL_AUTH_TOKEN_FILE"] = tokPath
			}
		} else if token != "" {
			stateDir := firstNonEmptyCLI(opts.DataDir, envMap["TAWL_HOME"])
			tokPath, werr := writeTmuxAuthTokenFile(stateDir, serverURL, token)
			if werr != nil {
				return nil, werr
			}
			envMap["TAWL_AUTH_TOKEN_FILE"] = tokPath
		}
	}

	if len(envMap) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	flags := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		flags = append(flags, "-e", k+"="+envMap[k])
	}
	return flags, nil
}

func buildOpenWindowArgs(opts tmuxWindowOptions, sessionName, windowName, agentID, tawlBin, workDir string, sessionExists bool) ([]string, error) {
	envFlags, err := tmuxAttachEnvFlags(opts)
	if err != nil {
		return nil, err
	}
	var args []string
	if sessionExists {
		args = append(args, "new-window")
		if !opts.Focus {
			args = append(args, "-d")
		}
		// Trailing ':' with '=' exact session match lets tmux allocate the next free window index.
		args = append(args, "-t", "="+sessionName+":", "-n", windowName)
	} else {
		args = append(args, "new-session", "-d", "-s", sessionName, "-n", windowName)
	}
	if workDir != "" {
		args = append(args, "-c", workDir)
	}
	args = append(args, envFlags...)
	args = append(args, "-P", "-F", "#{pane_id}\t#{window_id}\t#{window_index}\t#{session_name}")
	args = append(args, "--", tawlBin, "attach", agentID)
	return args, nil
}

// openAgentTmuxWindow opens (or idempotently reuses) a tmux window running `tawl attach <id>`.
// Inside tmux with no SessionName, it targets the current session; outside tmux with no
// SessionName, it returns OutsideTmux=true with the exact attach command and nil error.
// It inherits os.Environ() so $TMUX (e.g. `tmux -L tawlproof`) and $TMUX_TMPDIR work naturally.
func openAgentTmuxWindow(ctx context.Context, opts tmuxWindowOptions) (tmuxWindowResult, error) {
	agentID, err := validateAgentIDForTmux(opts.AgentID)
	if err != nil {
		return tmuxWindowResult{}, err
	}
	attachCmd := "tawl attach " + agentID

	sessionName := strings.TrimSpace(opts.SessionName)
	if sessionName == "" {
		if strings.TrimSpace(os.Getenv("TMUX")) == "" {
			return tmuxWindowResult{
				Opened:        false,
				OutsideTmux:   true,
				AttachCommand: attachCmd,
			}, nil
		}
		dmArgs := []string{"display-message"}
		if pane := strings.TrimSpace(os.Getenv("TMUX_PANE")); pane != "" {
			dmArgs = append(dmArgs, "-t", pane)
		}
		dmArgs = append(dmArgs, "-p", "#{session_name}")
		out, derr := runTmuxWindowCmd(ctx, opts.TmuxBin, dmArgs...)
		if derr != nil {
			return tmuxWindowResult{}, fmt.Errorf("detect current tmux session: %w", derr)
		}
		sessionName = strings.TrimSpace(out)
	}

	if err := validateTmuxSessionName(sessionName); err != nil {
		return tmuxWindowResult{}, err
	}
	windowName := sanitizeTmuxWindowName(opts.AgentName, agentID)

	_, hasErr := runTmuxWindowCmd(ctx, opts.TmuxBin, "has-session", "-t", "="+sessionName)
	sessionExists := hasErr == nil

	if opts.Idempotent && sessionExists {
		listOut, lerr := runTmuxWindowCmd(ctx, opts.TmuxBin,
			"list-windows", "-t", "="+sessionName,
			"-F", "#{window_id}\t#{window_index}\t#{window_name}\t#{@tawl_agent_id}",
		)
		if lerr == nil {
			for _, line := range strings.Split(listOut, "\n") {
				parts := strings.SplitN(strings.TrimRight(line, "\r"), "\t", 4)
				if len(parts) == 4 && parts[3] == agentID && parts[0] != "" {
					if opts.Focus {
						_, _ = runTmuxWindowCmd(ctx, opts.TmuxBin, "select-window", "-t", parts[0])
					}
					return tmuxWindowResult{
						Opened:        true,
						Reused:        true,
						SessionName:   sessionName,
						WindowID:      parts[0],
						WindowIndex:   parts[1],
						WindowName:    parts[2],
						AttachCommand: attachCmd,
					}, nil
				}
			}
		}
	}

	tawlBin := strings.TrimSpace(opts.TawlBin)
	if tawlBin == "" {
		if envBin := strings.TrimSpace(os.Getenv("TAWL_BIN")); envBin != "" {
			tawlBin = envBin
		} else {
			tawlBin = resolveTawlBinary()
		}
	}

	workDir := strings.TrimSpace(opts.WorkDir)
	if workDir != "" {
		if st, serr := os.Stat(workDir); serr != nil || !st.IsDir() {
			workDir = ""
		}
	}

	args, err := buildOpenWindowArgs(opts, sessionName, windowName, agentID, tawlBin, workDir, sessionExists)
	if err != nil {
		return tmuxWindowResult{}, err
	}

	out, err := runTmuxWindowCmd(ctx, opts.TmuxBin, args...)
	if err != nil {
		return tmuxWindowResult{}, fmt.Errorf("tmux open window: %w", err)
	}
	parts := strings.SplitN(strings.TrimSpace(out), "\t", 4)
	if len(parts) != 4 || parts[0] == "" || parts[1] == "" {
		return tmuxWindowResult{}, fmt.Errorf("unexpected tmux window output %q", out)
	}
	paneID, windowID, windowIdx, createdSession := parts[0], parts[1], parts[2], parts[3]

	_, _ = runTmuxWindowCmd(ctx, opts.TmuxBin, "set-option", "-w", "-t", windowID, "allow-rename", "off")
	_, _ = runTmuxWindowCmd(ctx, opts.TmuxBin, "set-option", "-w", "-t", windowID, "automatic-rename", "off")
	_, _ = runTmuxWindowCmd(ctx, opts.TmuxBin, "set-option", "-w", "-t", windowID, "@tawl_agent_id", agentID)

	return tmuxWindowResult{
		Opened:        true,
		SessionName:   createdSession,
		WindowID:      windowID,
		WindowIndex:   windowIdx,
		WindowName:    windowName,
		PaneID:        paneID,
		AttachCommand: attachCmd,
	}, nil
}
