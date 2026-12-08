package topology

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTmuxTimeout = 2 * time.Second
	tmuxFieldSep       = "\x1f"
	tmuxListPanesFmt   = "#{session_name}\x1f#{window_index}\x1f#{window_name}\x1f#{window_active}\x1f#{pane_id}\x1f#{pane_active}\x1f#{pane_pid}\x1f#{pane_current_command}\x1f#{pane_current_path}\x1f#{pane_title}"
)

// ExecTmuxCollector runs read-only `tmux list-panes -a -F ...` with a short timeout.
type ExecTmuxCollector struct {
	TmuxBin string
	Timeout time.Duration
}

// ListPanes executes a single strictly read-only tmux metadata query.
func (c ExecTmuxCollector) ListPanes(ctx context.Context) ([]TmuxPane, error) {
	bin := strings.TrimSpace(c.TmuxBin)
	if bin == "" {
		bin = "tmux"
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultTmuxTimeout
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, bin, "list-panes", "-a", "-F", tmuxListPanesFmt)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return ParseTmuxPanes(stdout.String()), nil
}

// ParseTmuxPanes parses unit-separator-delimited lines from `tmux list-panes -a -F`.
func ParseTmuxPanes(raw string) []TmuxPane {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	lines := strings.Split(raw, "\n")
	out := make([]TmuxPane, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, tmuxFieldSep, 10)
		if len(parts) < 10 {
			continue
		}
		winIdx, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
		pid, _ := strconv.Atoi(strings.TrimSpace(parts[6]))
		out = append(out, TmuxPane{
			SessionName:  parts[0],
			WindowIndex:  winIdx,
			WindowName:   parts[2],
			WindowActive: parts[3] == "1",
			PaneID:       strings.TrimSpace(parts[4]),
			PaneActive:   parts[5] == "1",
			PanePID:      pid,
			Command:      strings.TrimSpace(parts[7]),
			Cwd:          strings.TrimSpace(parts[8]),
			Title:        strings.TrimSpace(parts[9]),
		})
	}
	return out
}

func isASCIIAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ExtractPaneID normalizes tmux target strings like "%42", "tmux:%42", or
// "sess:@1.%42" into canonical "%42". Returns "" if no pane ID is present.
func ExtractPaneID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "tmux:")
	if strings.HasPrefix(s, "%") && isASCIIAllDigits(s[1:]) {
		return s
	}
	if i := strings.LastIndex(s, ".%"); i >= 0 {
		id := s[i+2:]
		if isASCIIAllDigits(id) {
			return "%" + id
		}
	}
	return ""
}
