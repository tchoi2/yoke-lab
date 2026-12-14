// Package jumpfeed renders yoke + external sessions as tab-separated lines for tmux session-jump.
package jumpfeed

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/discovery"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/topology"
)

const (
	BadgeYoke       = "◆"
	BadgeClaudeCode = "✳"
	BadgeExternal   = "◇"
)

type Line struct {
	Badge, Label, Target, Status, Host string
	UpdatedAt                          time.Time
}

var clean = strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")

func (l Line) String() string {
	return strings.Join([]string{clean.Replace(l.Badge), clean.Replace(l.Label), clean.Replace(l.Target), clean.Replace(l.Status), clean.Replace(l.Host)}, "\t")
}

func FromYoke(host string, rows []store.SessionIndexRow) []Line {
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
		out = append(out, Line{Badge: BadgeYoke, Label: label, Target: "yoke:" + host + ":" + r.ID, Status: r.ActiveStatus, Host: host, UpdatedAt: ts})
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

// Options tunes external session filtering and tmux pane location enrichment
// in FromExternal, FromExternalAgents, and Collect.
type Options struct {
	IncludeHeadless     bool
	PaneLocations       map[string]string
	EnrichPaneLocations bool
}

func resolveOptions(opts []Options) Options {
	var o Options
	for _, opt := range opts {
		if opt.IncludeHeadless {
			o.IncludeHeadless = true
		}
		if opt.EnrichPaneLocations {
			o.EnrichPaneLocations = true
		}
		if len(opt.PaneLocations) > 0 {
			o.PaneLocations = opt.PaneLocations
		}
	}
	return o
}

// FormatPaneLocation builds a compact tmux breadcrumb like "<session> ▸ #<idx>:<window_name>".
func FormatPaneLocation(session string, windowIndex int, windowName string) string {
	sess := strings.TrimSpace(session)
	win := strings.TrimSpace(windowName)
	if sess == "" && win == "" {
		return ""
	}
	if win == "" {
		return fmt.Sprintf("%s ▸ #%d", sess, windowIndex)
	}
	if sess == "" {
		return fmt.Sprintf("#%d:%s", windowIndex, win)
	}
	return fmt.Sprintf("%s ▸ #%d:%s", sess, windowIndex, win)
}

// PaneLocationsFromPanes maps canonical pane IDs ("%42") to breadcrumbs.
func PaneLocationsFromPanes(panes []topology.TmuxPane) map[string]string {
	if len(panes) == 0 {
		return nil
	}
	out := make(map[string]string, len(panes))
	for _, p := range panes {
		pid := topology.ExtractPaneID(p.PaneID)
		if pid == "" {
			continue
		}
		if loc := FormatPaneLocation(p.SessionName, p.WindowIndex, p.WindowName); loc != "" {
			out[pid] = loc
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// PaneLocationsFromSnapshot extracts pane ID -> breadcrumb mappings from a topology Snapshot.
func PaneLocationsFromSnapshot(snap topology.Snapshot) map[string]string {
	if !snap.TmuxAvailable || len(snap.Nodes) == 0 {
		return nil
	}
	out := make(map[string]string)
	for _, n := range snap.Nodes {
		if n.Kind != topology.KindPane || n.TmuxTarget == "" {
			continue
		}
		pid := topology.ExtractPaneID(n.TmuxTarget)
		if pid == "" {
			continue
		}
		if loc := FormatPaneLocation(n.TmuxSession, n.TmuxWindowIndex, n.TmuxWindow); loc != "" {
			out[pid] = loc
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func enrichLabelWithPaneLocation(label, target string, locs map[string]string) string {
	if len(locs) == 0 {
		return label
	}
	paneID, ok := strings.CutPrefix(target, "tmux:")
	if !ok || !strings.HasPrefix(paneID, "%") {
		return label
	}
	loc := strings.TrimSpace(locs[paneID])
	if loc == "" {
		return label
	}
	lbl := strings.TrimSpace(label)
	if lbl == "" || strings.EqualFold(lbl, loc) {
		return loc
	}
	if idx := strings.LastIndex(loc, ":"); idx >= 0 {
		winName := strings.TrimSpace(loc[idx+1:])
		if winName != "" && strings.EqualFold(lbl, winName) {
			return loc
		}
	}
	return lbl + " (" + loc + ")"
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
		label = enrichLabelWithPaneLocation(label, target, cfg.PaneLocations)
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

func isLocalExternalHost(procHost, sourceHost string) bool {
	ph := strings.TrimSpace(procHost)
	if ph == "" {
		return true
	}
	sh := strings.TrimSpace(sourceHost)
	if strings.EqualFold(ph, sh) {
		return true
	}
	if sh == "127.0.0.1" || strings.EqualFold(sh, "localhost") {
		if hn, err := os.Hostname(); err == nil && hn != "" && strings.EqualFold(ph, strings.TrimSpace(hn)) {
			return true
		}
	}
	return false
}

// FromExternalAgents converts active externally-registered agents into jumpfeed lines.
// Local processes with a tmux_target emit tmux:<target>; remote or non-tmux processes emit <harness>:<host>:<id>.
func FromExternalAgents(host string, rows []store.ExternalProcessView, opts ...Options) []Line {
	cfg := resolveOptions(opts)
	out := make([]Line, 0, len(rows))
	for _, v := range rows {
		if v.State == store.AgentStateRetired {
			continue
		}
		badge := BadgeExternal
		if strings.EqualFold(strings.TrimSpace(v.Harness), "claude-code") {
			badge = BadgeClaudeCode
		}
		label := v.Name
		if label == "" {
			if v.Cwd != "" {
				label = filepath.Base(v.Cwd)
			} else {
				label = v.AgentID
			}
		}
		if v.WorktreeBranch != "" {
			label += " [" + v.WorktreeBranch + "]"
		}
		displayHost := strings.TrimSpace(v.Host)
		if displayHost == "" {
			displayHost = host
		}
		target := v.Harness + ":" + displayHost + ":" + v.AgentID
		if isLocalExternalHost(v.Host, host) && strings.TrimSpace(v.TmuxTarget) != "" {
			rawTmux := strings.TrimPrefix(strings.TrimSpace(v.TmuxTarget), "tmux:")
			target = tmuxJumpTarget(rawTmux)
		}
		label = enrichLabelWithPaneLocation(label, target, cfg.PaneLocations)
		status := string(v.State)
		if status == "" {
			status = string(store.AgentStateActive)
		}
		var ts time.Time
		for _, rawTS := range []string{v.LastSeenAt, v.UpdatedAt, v.StartedAt} {
			if rawTS == "" {
				continue
			}
			if parsed, err := time.Parse(time.RFC3339Nano, rawTS); err == nil {
				ts = parsed
				break
			}
		}
		out = append(out, Line{
			Badge:     badge,
			Label:     label,
			Target:    target,
			Status:    status,
			Host:      displayHost,
			UpdatedAt: ts,
		})
	}
	return out
}

// DedupeExternalSessions filters discovered sessions strictly by (harness, native_session_id)
// against active externally-registered processes so a session registered in the control plane
// is not emitted twice.
func DedupeExternalSessions(discovered []discovery.ExternalSession, registered []store.ExternalProcessView) []discovery.ExternalSession {
	if len(discovered) == 0 || len(registered) == 0 {
		return discovered
	}
	seen := make(map[[2]string]struct{}, len(registered))
	for _, r := range registered {
		nid := strings.TrimSpace(r.NativeSessionID)
		if nid == "" {
			continue
		}
		key := [2]string{strings.ToLower(strings.TrimSpace(r.Harness)), nid}
		seen[key] = struct{}{}
	}
	if len(seen) == 0 {
		return discovered
	}
	out := make([]discovery.ExternalSession, 0, len(discovered))
	for _, d := range discovered {
		did := strings.TrimSpace(d.ID)
		if did != "" {
			key := [2]string{strings.ToLower(strings.TrimSpace(d.Harness)), did}
			if _, dup := seen[key]; dup {
				continue
			}
		}
		out = append(out, d)
	}
	return out
}

type Source struct {
	Host          string
	Client        *api.Client
	PaneLocations map[string]string
}

// FromManagedAgents converts non-retired managed agents (remote and local) into jumpfeed lines
// with placement metadata and yoke:<host>:<agent-id> targets so tmux pickers jump via `yoke attach`.
func FromManagedAgents(host string, details []store.AgentDetail) []Line {
	out := make([]Line, 0, len(details))
	for _, d := range details {
		if d.Agent.State == store.AgentStateRetired {
			continue
		}
		label := strings.TrimSpace(d.Agent.Name)
		if label == "" {
			label = d.Agent.ID
		}
		iso := ""
		if d.Mount != nil {
			iso = strings.TrimSpace(d.Mount.IsolationLevel)
		}
		if d.Environment != nil && (d.Environment.Kind == store.EnvKindRemoteSandbox || strings.TrimSpace(d.Environment.DriverName) != "") {
			drv := strings.TrimSpace(d.Environment.DriverName)
			if drv == "" {
				drv = "remote"
			}
			if iso == "" {
				iso = "I3"
			}
			label += fmt.Sprintf(" [remote:%s %s]", drv, iso)
		} else if iso != "" {
			label += fmt.Sprintf(" [local %s]", iso)
		} else {
			label += " [local]"
		}
		status := string(d.Agent.State)
		if status == "" {
			status = string(store.AgentStateSleeping)
		}
		if d.Environment != nil && (d.Environment.State == "error" || d.Environment.State == "degraded") {
			status += ":" + d.Environment.State
		}
		var ts time.Time
		for _, rawTS := range []string{d.Agent.UpdatedAt, d.Agent.CreatedAt} {
			if rawTS == "" {
				continue
			}
			if parsed, err := time.Parse(time.RFC3339Nano, rawTS); err == nil {
				ts = parsed
				break
			}
		}
		out = append(out, Line{
			Badge:     BadgeYoke,
			Label:     label,
			Target:    "yoke:" + host + ":" + d.Agent.ID,
			Status:    status,
			Host:      host,
			UpdatedAt: ts,
		})
	}
	return out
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
			srcOpts := cfg
			if len(src.PaneLocations) > 0 {
				srcOpts.PaneLocations = src.PaneLocations
			} else if cfg.EnrichPaneLocations && len(srcOpts.PaneLocations) == 0 {
				if snap, terr := src.Client.GetTopology(cctx, false, false, false); terr == nil {
					srcOpts.PaneLocations = PaneLocationsFromSnapshot(snap)
				}
			}
			var managedDetails []store.AgentDetail
			if md, merr := src.Client.ListManagedAgentDetails(cctx, false); merr == nil {
				managedDetails = md
			}
			ownedSessionIDs := make(map[string]struct{}, len(managedDetails)*2)
			for _, md := range managedDetails {
				if md.Agent.State == store.AgentStateRetired {
					continue
				}
				if md.Agent.ID != "" {
					ownedSessionIDs[md.Agent.ID] = struct{}{}
				}
				if md.Agent.ActiveSessionID != "" {
					ownedSessionIDs[md.Agent.ActiveSessionID] = struct{}{}
				}
			}
			filteredRows := rows
			if len(ownedSessionIDs) > 0 {
				filteredRows = make([]store.SessionIndexRow, 0, len(rows))
				for _, r := range rows {
					if _, owned := ownedSessionIDs[r.ID]; !owned {
						filteredRows = append(filteredRows, r)
					}
				}
			}
			got := FromYoke(src.Host, filteredRows)
			if len(managedDetails) > 0 {
				got = append(got, FromManagedAgents(src.Host, managedDetails)...)
			}
			var regExt []store.ExternalProcessView
			if extAgents, err := src.Client.ListActiveExternalProcesses(cctx); err == nil {
				regExt = extAgents
				got = append(got, FromExternalAgents(src.Host, extAgents, srcOpts)...)
			}
			if ext, err := src.Client.ListExternalSessions(cctx); err == nil {
				deduped := DedupeExternalSessions(ext, regExt)
				got = append(got, FromExternal(src.Host, deduped, srcOpts)...)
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
