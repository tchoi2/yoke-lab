// Package discovery finds sessions run by other harnesses, read-only.
package discovery

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type ExternalSession struct {
	Harness    string    `json:"harness"`
	ID         string    `json:"id"`
	PID        int       `json:"pid"`
	Name       string    `json:"name"`
	Cwd        string    `json:"cwd"`
	Status     string    `json:"status"`
	WaitingFor string    `json:"waiting_for,omitempty"`
	Kind       string    `json:"kind"`
	Entrypoint string    `json:"entrypoint,omitempty"`
	Headless   bool      `json:"headless,omitempty"`
	TmuxTarget string    `json:"tmux_target"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type ccSessionFile struct {
	PID        int    `json:"pid"`
	SessionID  string `json:"sessionId"`
	Cwd        string `json:"cwd"`
	Kind       string `json:"kind"`
	Entrypoint string `json:"entrypoint"`
	Tmux       string `json:"tmux"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	WaitingFor string `json:"waitingFor"`
	StartedAt  int64  `json:"startedAt"`
	UpdatedAt  int64  `json:"updatedAt"`
}

func isHeadless(entrypoint, kind string) bool {
	ep := strings.ToLower(strings.TrimSpace(entrypoint))
	if ep == "sdk-cli" || strings.HasPrefix(ep, "sdk-") {
		return true
	}
	k := strings.ToLower(strings.TrimSpace(kind))
	return k != "" && k != "interactive"
}

func procAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err == nil
}

// DiscoverClaudeCode lists live Claude Code sessions from <home>/.claude/sessions/*.json.
// alive reports whether a pid is running; pass nil for the /proc-based default.
func DiscoverClaudeCode(home string, alive func(pid int) bool) ([]ExternalSession, error) {
	if alive == nil {
		alive = procAlive
	}
	// Only *.json; the sibling *.key files hold secrets and must never be opened.
	matches, err := filepath.Glob(filepath.Join(home, ".claude", "sessions", "*.json"))
	if err != nil {
		return nil, err
	}
	out := []ExternalSession{}
	for _, p := range matches {
		b, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue // raced with session exit
			}
			continue
		}
		var f ccSessionFile
		if json.Unmarshal(b, &f) != nil || f.SessionID == "" || !alive(f.PID) {
			continue
		}
		ts := f.UpdatedAt
		if ts == 0 {
			ts = f.StartedAt
		}
		var updatedAt time.Time
		if ts > 0 {
			updatedAt = time.UnixMilli(ts).UTC()
		}
		out = append(out, ExternalSession{
			Harness:    "claude-code",
			ID:         f.SessionID,
			PID:        f.PID,
			Name:       f.Name,
			Cwd:        f.Cwd,
			Status:     f.Status,
			WaitingFor: f.WaitingFor,
			Kind:       f.Kind,
			Entrypoint: f.Entrypoint,
			Headless:   isHeadless(f.Entrypoint, f.Kind),
			TmuxTarget: f.Tmux,
			UpdatedAt:  updatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out, nil
}
