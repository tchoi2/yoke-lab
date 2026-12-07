// Package jumpfeed renders tawl + external sessions as tab-separated lines for tmux session-jump.
package jumpfeed

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/discovery"
	"github.com/tchoi2/tawl/internal/store"
)

const (
	BadgeTawl       = "◆"
	BadgeClaudeCode = "✳"
)

type Line struct {
	Badge, Label, Target, Status, Host string
	UpdatedAt                          time.Time
}

var clean = strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")

func (l Line) String() string {
	return strings.Join([]string{clean.Replace(l.Badge), clean.Replace(l.Label), clean.Replace(l.Target), clean.Replace(l.Status), clean.Replace(l.Host)}, "\t")
}

func FromTawl(host string, rows []store.SessionIndexRow) []Line {
	out := make([]Line, 0, len(rows))
	for _, r := range rows {
		label := r.Title
		if label == "" {
			label = r.ID
		}
		if r.WorktreeBranch != "" {
			label += " [" + r.WorktreeBranch + "]"
		}
		ts, _ := time.Parse(time.RFC3339Nano, r.UpdatedAt)
		out = append(out, Line{Badge: BadgeTawl, Label: label, Target: "tawl:" + host + ":" + r.ID, Status: r.ActiveStatus, Host: host, UpdatedAt: ts})
	}
	return out
}

func isDigits(s string) bool {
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

func tmuxJumpTarget(raw string) string {
	if i := strings.LastIndex(raw, ".%"); i >= 0 {
		pane := raw[i+2:]
		if isDigits(pane) {
			return "tmux:%" + pane
		}
	}
	if i := strings.LastIndex(raw, ":@"); i >= 0 {
		win := raw[i+2:]
		if dot := strings.IndexByte(win, '.'); dot >= 0 {
			win = win[:dot]
		}
		if isDigits(win) {
			return "tmux:@" + win
		}
		return "tmux:" + raw[:i]
	}
	return "tmux:" + raw
}

// Options tunes external session filtering in FromExternal and Collect.
type Options struct {
	IncludeHeadless bool
}

func resolveOptions(opts []Options) Options {
	var o Options
	for _, opt := range opts {
		if opt.IncludeHeadless {
			o.IncludeHeadless = true
		}
	}
	return o
}

func externalStatus(e discovery.ExternalSession) string {
	if e.Headless {
		return "headless"
	}
	if e.Status == "waiting" {
		if wf := strings.TrimSpace(e.WaitingFor); wf != "" {
			return "waiting:" + wf
		}
	}
	return e.Status
}

func FromExternal(host string, rows []discovery.ExternalSession, opts ...Options) []Line {
	cfg := resolveOptions(opts)
	out := make([]Line, 0, len(rows))
	for _, e := range rows {
		if e.Headless && !cfg.IncludeHeadless {
			continue
		}
		label := e.Name
		if label == "" {
			if e.Cwd != "" {
				label = filepath.Base(e.Cwd)
			} else {
				label = e.ID
			}
		}
		target := "cc:" + host + ":" + e.ID
		if !e.Headless && e.TmuxTarget != "" {
			target = tmuxJumpTarget(e.TmuxTarget)
		}
		out = append(out, Line{
			Badge:     BadgeClaudeCode,
			Label:     label,
			Target:    target,
			Status:    externalStatus(e),
			Host:      host,
			UpdatedAt: e.UpdatedAt,
		})
	}
	return out
}

type Source struct {
	Host   string
	Client *api.Client
}

func Collect(ctx context.Context, sources []Source, timeout time.Duration, opts ...Options) ([]Line, map[string]error) {
	cfg := resolveOptions(opts)
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		lines []Line
		errs  = map[string]error{}
	)
	for _, src := range sources {
		wg.Add(1)
		go func(src Source) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			rows, err := src.Client.ListSessions(cctx, false)
			if err != nil {
				mu.Lock()
				errs[src.Host] = err
				mu.Unlock()
				return
			}
			got := FromTawl(src.Host, rows)
			if ext, err := src.Client.ListExternalSessions(cctx); err == nil {
				got = append(got, FromExternal(src.Host, ext, cfg)...)
			} else {
				mu.Lock()
				errs[src.Host] = err
				mu.Unlock()
			}
			mu.Lock()
			lines = append(lines, got...)
			mu.Unlock()
		}(src)
	}
	wg.Wait()
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].UpdatedAt.After(lines[j].UpdatedAt) })
	return lines, errs
}
