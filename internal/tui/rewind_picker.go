package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/orchestrator"
	"github.com/tchoi2/tawl/internal/store"
)

const rewindEscDoubleWindow = 400 * time.Millisecond

type rewindPickerState struct {
	open         bool
	loading      bool
	executing    bool
	errMsg       string
	points       []orchestrator.RewindPoint
	latestUndo   *store.RewindCheckpoint
	latestUndone *store.RewindCheckpoint
	selected     int
	mode         orchestrator.RewindMode
}

// rowCount returns the number of selectable turn rows (N4: newest turn is always default
// selection at index 0; Undo and Redo use dedicated keys U and R so Enter never triggers undo).
func (p *rewindPickerState) rowCount() int {
	return len(p.points)
}

func (p *rewindPickerState) selectedPoint() (orchestrator.RewindPoint, bool) {
	if p.selected < 0 || p.selected >= len(p.points) {
		return orchestrator.RewindPoint{}, false
	}
	return p.points[p.selected], true
}

func (p *rewindPickerState) clampSelection() {
	n := p.rowCount()
	if n == 0 {
		p.selected = 0
		return
	}
	if p.selected < 0 {
		p.selected = 0
	}
	if p.selected >= n {
		p.selected = n - 1
	}
}

func cycleRewindMode(cur orchestrator.RewindMode, delta int) orchestrator.RewindMode {
	order := []orchestrator.RewindMode{
		orchestrator.RewindModeBoth,
		orchestrator.RewindModeCode,
		orchestrator.RewindModeConversation,
	}
	idx := 0
	for i, m := range order {
		if m == cur {
			idx = i
			break
		}
	}
	idx = (idx + delta + len(order)) % len(order)
	return order[idx]
}

func formatAttachRelativeTime(raw string, now time.Time) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		ts, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return safeTerm(s)
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	d := now.Sub(ts)
	if d < 0 {
		if -d < 2*time.Second {
			return "just now"
		}
		return ts.UTC().Format("2006-01-02 15:04Z")
	}
	switch {
	case d < time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	case d < 30*24*time.Hour:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	default:
		return ts.UTC().Format("2006-01-02")
	}
}

func formatRewindPointsInline(resp orchestrator.RewindPointsResponse, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Rewind points for %s:", safeTerm(resp.AgentID))
	if resp.LatestUndoable != nil {
		u := resp.LatestUndoable
		fmt.Fprintf(&b, "\n  [undo] mode=%s target=turn:%d (%s) — run /rewind undo",
			safeTerm(u.Mode), u.TargetTurn, formatAttachRelativeTime(u.CreatedAt, now))
	}
	if resp.LatestUndone != nil && strings.TrimSpace(resp.LatestUndone.PreUndoSnapshotID) != "" {
		r := resp.LatestUndone
		fmt.Fprintf(&b, "\n  [redo] pre-undo snap:%s (%s) — run /rewind snap:%s --code",
			safeTerm(r.PreUndoSnapshotID), formatAttachRelativeTime(r.UndoneAt, now), safeTerm(r.PreUndoSnapshotID))
	} else if resp.LatestUndone != nil && strings.TrimSpace(resp.LatestUndone.ToSessionID) != "" {
		r := resp.LatestUndone
		if r.TargetTurn > 0 {
			fmt.Fprintf(&b, "\n  [redo] undone conversation rewind (session:%s, %s) — run /rewind turn:%d --conversation",
				safeTerm(r.ToSessionID), formatAttachRelativeTime(r.UndoneAt, now), r.TargetTurn)
		} else {
			fmt.Fprintf(&b, "\n  [redo] undone conversation rewind (session:%s, %s)",
				safeTerm(r.ToSessionID), formatAttachRelativeTime(r.UndoneAt, now))
		}
	}
	if len(resp.Points) == 0 {
		b.WriteString("\n  (no completed turns recorded yet)")
	} else {
		for _, pt := range resp.Points {
			snapBadge := "no snap"
			if pt.SnapshotVerified {
				snapBadge = "snap ✓"
			} else if pt.SnapshotID != "" {
				snapBadge = "snap unverified"
			}
			preview := strings.ReplaceAll(safeTerm(pt.PromptPreview), "\n", " ")
			preview = strings.ReplaceAll(preview, "\r", " ")
			fmt.Fprintf(&b, "\n  turn:%d  [%s]  %s  %s",
				pt.TurnNumber, snapBadge, formatAttachRelativeTime(pt.CreatedAt, now), preview)
		}
	}
	b.WriteString("\nUsage: /rewind turn:N [--code|--conversation|--both]  or  /rewind undo")
	return b.String()
}

func formatRewindOutcomeLine(res orchestrator.RewindResult) string {
	var parts []string
	if res.Undone {
		parts = append(parts, fmt.Sprintf("Undid rewind %s (mode=%s)", safeTerm(res.Checkpoint.ID), safeTerm(res.Checkpoint.Mode)))
	} else {
		target := ""
		if res.Checkpoint.TargetTurn > 0 {
			target = fmt.Sprintf(" to turn:%d", res.Checkpoint.TargetTurn)
		} else if res.Checkpoint.TargetSnapshotID != "" {
			target = " to " + safeTerm(res.Checkpoint.TargetSnapshotID)
		}
		parts = append(parts, fmt.Sprintf("Rewound (%s)%s", safeTerm(res.Checkpoint.Mode), target))
	}
	if res.RestoredSnapshotID != "" {
		parts = append(parts, "snap="+safeTerm(res.RestoredSnapshotID))
	}
	if res.RestoredSessionID != "" {
		parts = append(parts, "session="+safeTerm(res.RestoredSessionID))
	}
	if res.RecycledSandboxID != "" {
		parts = append(parts, "recycled="+safeTerm(res.RecycledSandboxID))
	}
	if res.PreUndoSnapshotID != "" {
		parts = append(parts, "pre_undo_snap="+safeTerm(res.PreUndoSnapshotID))
	} else if res.Undone && strings.TrimSpace(res.Checkpoint.ToSessionID) != "" {
		if res.Checkpoint.TargetTurn > 0 {
			parts = append(parts, fmt.Sprintf("pre_undo_session=%s (redo: /rewind turn:%d --conversation)",
				safeTerm(res.Checkpoint.ToSessionID), res.Checkpoint.TargetTurn))
		} else {
			parts = append(parts, "pre_undo_session="+safeTerm(res.Checkpoint.ToSessionID))
		}
	}
	if res.WorkLostRecorded {
		parts = append(parts, "WARNING:work_lost=true")
	}
	for _, w := range res.Warnings {
		parts = append(parts, "WARNING:"+safeTerm(w))
	}
	return strings.Join(parts, "  ")
}

func executeRewindSlashCommand(ctx context.Context, cli *api.Client, aid, rawArgs string) managedCommandOutcome {
	fields := strings.Fields(strings.TrimSpace(rawArgs))
	if len(fields) == 0 {
		pts, err := cli.ListRewindPoints(ctx, aid, 50)
		if err != nil {
			return managedCommandOutcome{Output: "Rewind error: " + safeTerm(err.Error()), IsError: true}
		}
		return managedCommandOutcome{Output: formatRewindPointsInline(pts, time.Now().UTC())}
	}

	var (
		isUndo        bool
		target        string
		mode          orchestrator.RewindMode
		modeSet       int
		discardUnsnap bool
	)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		switch f {
		case "undo", "--undo":
			isUndo = true
		case "--code":
			mode = orchestrator.RewindModeCode
			modeSet++
		case "--conversation":
			mode = orchestrator.RewindModeConversation
			modeSet++
		case "--both":
			mode = orchestrator.RewindModeBoth
			modeSet++
		case "--discard-unsnapshotted":
			discardUnsnap = true
		case "--to":
			if i+1 >= len(fields) {
				return managedCommandOutcome{Output: "Usage: /rewind <turn:N|snap:ID> [--code|--conversation|--both] | /rewind undo", IsError: true}
			}
			i++
			target = fields[i]
		default:
			if strings.HasPrefix(f, "--to=") {
				target = strings.TrimPrefix(f, "--to=")
			} else if strings.HasPrefix(f, "-") {
				return managedCommandOutcome{Output: fmt.Sprintf("Unknown /rewind option %q", safeTerm(f)), IsError: true}
			} else if target == "" {
				target = f
			} else {
				return managedCommandOutcome{Output: "Usage: /rewind <turn:N|snap:ID> [--code|--conversation|--both] | /rewind undo", IsError: true}
			}
		}
	}
	if modeSet > 1 {
		return managedCommandOutcome{Output: "Specify at most one of --code, --conversation, or --both", IsError: true}
	}
	if isUndo {
		res, err := cli.UndoRewindAgent(ctx, aid, orchestrator.UndoRewindRequest{
			DiscardUnsnapshotted: discardUnsnap,
			Actor:                "tui",
		})
		if err != nil {
			return managedCommandOutcome{Output: "Rewind undo error: " + safeTerm(err.Error()), IsError: true}
		}
		return managedCommandOutcome{
			Output:     formatRewindOutcomeLine(res),
			Refresh:    true,
			ReloadLogs: true,
		}
	}
	if target == "" {
		return managedCommandOutcome{Output: "Usage: /rewind <turn:N|snap:ID> [--code|--conversation|--both] | /rewind undo", IsError: true}
	}
	res, err := cli.RewindAgent(ctx, aid, orchestrator.RewindRequest{
		Target:               target,
		Mode:                 mode,
		DiscardUnsnapshotted: discardUnsnap,
		Actor:                "tui",
	})
	if err != nil {
		return managedCommandOutcome{Output: "Rewind error: " + safeTerm(err.Error()), IsError: true}
	}
	return managedCommandOutcome{
		Output:     formatRewindOutcomeLine(res),
		Refresh:    true,
		ReloadLogs: true,
	}
}

func (a *AgentAttachApp) now() time.Time {
	if a.nowFn != nil {
		return a.nowFn()
	}
	return time.Now()
}

// SetNowFunc overrides the clock used for Esc Esc double-press timing and relative timestamps in tests.
func (a *AgentAttachApp) SetNowFunc(fn func() time.Time) {
	a.mu.Lock()
	a.nowFn = fn
	a.mu.Unlock()
}

// RewindPickerOpen reports whether the Rewind picker overlay is currently open.
func (a *AgentAttachApp) RewindPickerOpen() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.rewindPicker != nil && a.rewindPicker.open
}

// RewindPickerMode returns the currently selected mode in the Rewind picker overlay.
func (a *AgentAttachApp) RewindPickerMode() orchestrator.RewindMode {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rewindPicker == nil {
		return ""
	}
	return a.rewindPicker.mode
}

func (a *AgentAttachApp) hasOpenOverlayLocked() bool {
	return a.rewindPicker != nil && a.rewindPicker.open
}

func (a *AgentAttachApp) openRewindPickerLocked(pendingAsync *func()) {
	a.lastNormalEscAt = time.Time{}
	a.mode = ModeNormal
	a.rewindPicker = &rewindPickerState{
		open:    true,
		loading: a.cli != nil,
		mode:    orchestrator.RewindModeBoth,
	}
	cli := a.cli
	aid := a.detail.Agent.ID
	baseCtx := a.parentCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if cli == nil {
		return
	}
	*pendingAsync = func() {
		reqCtx, cancel := context.WithTimeout(baseCtx, 5*time.Second)
		pts, err := cli.ListRewindPoints(reqCtx, aid, 50)
		cancel()
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.rewindPicker == nil || !a.rewindPicker.open {
			return
		}
		a.rewindPicker.loading = false
		if err != nil {
			a.rewindPicker.errMsg = safeTerm(err.Error())
			return
		}
		a.rewindPicker.errMsg = ""
		a.rewindPicker.points = pts.Points
		a.rewindPicker.latestUndo = pts.LatestUndoable
		a.rewindPicker.latestUndone = pts.LatestUndone
		a.rewindPicker.selected = 0
		a.rewindPicker.clampSelection()
	}
}

func (a *AgentAttachApp) handleRewindPickerKeyLocked(k KeyEvent, pendingAsync *func()) bool {
	p := a.rewindPicker
	if p == nil || !p.open {
		return false
	}
	switch k.Kind {
	case KeyEsc:
		p.open = false
		a.lastNormalEscAt = time.Time{}
		return false
	case KeyUp:
		if p.selected > 0 {
			p.selected--
		}
		return false
	case KeyDown:
		if p.selected+1 < p.rowCount() {
			p.selected++
		}
		return false
	case KeyTab, KeyRight:
		p.mode = cycleRewindMode(p.mode, 1)
		return false
	case KeyLeft:
		p.mode = cycleRewindMode(p.mode, -1)
		return false
	case KeyEnter:
		if p.loading || p.executing || p.rowCount() == 0 {
			return false
		}
		pt, hasPt := p.selectedPoint()
		if !hasPt {
			return false
		}
		a.launchPickerActionLocked(pendingAsync, func(baseCtx context.Context, cli *api.Client, aid string) (orchestrator.RewindResult, error) {
			return cli.RewindAgent(baseCtx, aid, orchestrator.RewindRequest{
				Target: fmt.Sprintf("turn:%d", pt.TurnNumber),
				Mode:   p.mode,
			})
		})
		return false
	case KeyRune:
		switch k.Rune {
		case 'q':
			p.open = false
			a.lastNormalEscAt = time.Time{}
		case 'j':
			if p.selected+1 < p.rowCount() {
				p.selected++
			}
		case 'k':
			if p.selected > 0 {
				p.selected--
			}
		case 'u', 'U':
			// N4: Distinct key for Undo (never the default Enter selection).
			if p.loading || p.executing || p.latestUndo == nil {
				return false
			}
			a.launchPickerActionLocked(pendingAsync, func(baseCtx context.Context, cli *api.Client, aid string) (orchestrator.RewindResult, error) {
				return cli.UndoRewindAgent(baseCtx, aid, orchestrator.UndoRewindRequest{})
			})
		case 'r', 'R':
			// S5: Distinct key for Redo (restore persisted pre_undo_snapshot_id, or redo conversation-only undo).
			if p.loading || p.executing || p.latestUndone == nil {
				return false
			}
			if redoSnap := strings.TrimSpace(p.latestUndone.PreUndoSnapshotID); redoSnap != "" {
				a.launchPickerActionLocked(pendingAsync, func(baseCtx context.Context, cli *api.Client, aid string) (orchestrator.RewindResult, error) {
					return cli.RewindAgent(baseCtx, aid, orchestrator.RewindRequest{
						Target: "snap:" + redoSnap,
						Mode:   orchestrator.RewindModeCode,
					})
				})
			} else if strings.TrimSpace(p.latestUndone.ToSessionID) != "" && p.latestUndone.TargetTurn > 0 {
				redoTurn := p.latestUndone.TargetTurn
				a.launchPickerActionLocked(pendingAsync, func(baseCtx context.Context, cli *api.Client, aid string) (orchestrator.RewindResult, error) {
					return cli.RewindAgent(baseCtx, aid, orchestrator.RewindRequest{
						Target: fmt.Sprintf("turn:%d", redoTurn),
						Mode:   orchestrator.RewindModeConversation,
					})
				})
			} else {
				return false
			}
		case 'm', 'l':
			p.mode = cycleRewindMode(p.mode, 1)
		case 'h':
			p.mode = cycleRewindMode(p.mode, -1)
		case '1':
			p.mode = orchestrator.RewindModeCode
		case '2':
			p.mode = orchestrator.RewindModeConversation
		case '3':
			p.mode = orchestrator.RewindModeBoth
		}
	}
	return false
}

func (a *AgentAttachApp) launchPickerActionLocked(
	pendingAsync *func(),
	action func(ctx context.Context, cli *api.Client, aid string) (orchestrator.RewindResult, error),
) {
	p := a.rewindPicker
	if p == nil {
		return
	}
	cli := a.cli
	aid := a.detail.Agent.ID
	baseCtx := a.parentCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if cli == nil {
		p.open = false
		return
	}
	p.executing = true
	p.errMsg = ""
	*pendingAsync = func() {
		res, err := action(baseCtx, cli, aid)
		if err != nil {
			a.mu.Lock()
			if a.rewindPicker != nil && a.rewindPicker.open {
				a.rewindPicker.executing = false
				a.rewindPicker.errMsg = safeTerm(err.Error())
			}
			a.setToastLocked("Rewind failed: "+err.Error(), true)
			a.mu.Unlock()
			return
		}
		line := formatRewindOutcomeLine(res)
		fresh, gerr := cli.GetAgent(baseCtx, aid)
		logs, lerr := cli.GetAgentLogs(baseCtx, aid, 50)
		a.mu.Lock()
		if a.rewindPicker != nil {
			a.rewindPicker.open = false
			a.rewindPicker.executing = false
		}
		if gerr == nil {
			a.detail = fresh
			a.busy = fresh.Agent.State == store.AgentStateActive
		}
		a.mu.Unlock()
		if lerr == nil {
			a.LoadHistory(logs)
		}
		a.mu.Lock()
		a.appendEntryLocked("system", line)
		a.setToastLocked(line, false)
		a.mu.Unlock()
	}
}

func (a *AgentAttachApp) renderRewindPickerLinesLocked(cols int) []string {
	singleLine := func(s string) string {
		s = strings.ReplaceAll(s, "\r\n", " ")
		s = strings.ReplaceAll(s, "\n", " ")
		s = strings.ReplaceAll(s, "\r", " ")
		return s
	}
	p := a.rewindPicker
	now := a.now().UTC()

	modeBadge := func(m orchestrator.RewindMode, label string) string {
		if p.mode == m {
			return ansiBgModeI + " " + label + " " + ansiReset
		}
		return ansiDim + " " + label + " " + ansiReset
	}
	var lines []string
	lines = append(lines, ansiCyan+"─── Rewind Picker (j/k:select  Tab/1-3:mode  Enter:rewind  U:undo  R:redo  Esc:close) ───"+ansiReset)
	lines = append(lines, fmt.Sprintf("  Mode: %s %s %s",
		modeBadge(orchestrator.RewindModeCode, "1:Code"),
		modeBadge(orchestrator.RewindModeConversation, "2:Conversation"),
		modeBadge(orchestrator.RewindModeBoth, "3:Both"),
	))
	if p.errMsg != "" {
		lines = append(lines, ansiRed+"  ⚠ "+singleLine(safeTerm(p.errMsg))+ansiReset)
	}
	if p.loading {
		lines = append(lines, ansiDim+"  Loading turn checkpoints..."+ansiReset)
		return lines
	}
	if p.executing {
		lines = append(lines, ansiYellow+"  Applying rewind..."+ansiReset)
		return lines
	}
	if p.latestUndo != nil {
		u := p.latestUndo
		when := formatAttachRelativeTime(u.CreatedAt, now)
		lines = append(lines, singleLine(fmt.Sprintf("  %s[U] Undo%s latest %s rewind (turn:%d, %s)",
			ansiYellow, ansiReset, safeTerm(u.Mode), u.TargetTurn, when)))
	}
	if p.latestUndone != nil && strings.TrimSpace(p.latestUndone.PreUndoSnapshotID) != "" {
		r := p.latestUndone
		when := formatAttachRelativeTime(r.UndoneAt, now)
		lines = append(lines, singleLine(fmt.Sprintf("  %s[R] Redo%s pre-undo snapshot %s (%s)",
			ansiCyan, ansiReset, safeTerm(r.PreUndoSnapshotID), when)))
	} else if p.latestUndone != nil && strings.TrimSpace(p.latestUndone.ToSessionID) != "" {
		r := p.latestUndone
		when := formatAttachRelativeTime(r.UndoneAt, now)
		if r.TargetTurn > 0 {
			lines = append(lines, singleLine(fmt.Sprintf("  %s[R] Redo%s conversation rewind turn:%d (session %s, %s)",
				ansiCyan, ansiReset, r.TargetTurn, safeTerm(r.ToSessionID), when)))
		} else {
			lines = append(lines, singleLine(fmt.Sprintf("  %s[Redo]%s undone conversation session %s (%s)",
				ansiCyan, ansiReset, safeTerm(r.ToSessionID), when)))
		}
	}
	if p.rowCount() == 0 {
		lines = append(lines, ansiDim+"  (no completed turns recorded yet)"+ansiReset)
		return lines
	}

	for rowIdx, pt := range p.points {
		cursor := "  "
		if p.selected == rowIdx {
			cursor = ansiCyan + "▸ " + ansiReset
		}
		snapBadge := ansiDim + "[no snap]" + ansiReset
		if pt.SnapshotVerified {
			snapBadge = ansiGreen + "[snap ✓]" + ansiReset
		} else if pt.SnapshotID != "" {
			snapBadge = ansiYellow + "[snap ?]" + ansiReset
		}
		when := formatAttachRelativeTime(pt.CreatedAt, now)
		preview := singleLine(safeTerm(pt.PromptPreview))
		maxPreview := cols - 34
		if maxPreview < 16 {
			maxPreview = 16
		}
		if r := []rune(preview); len(r) > maxPreview {
			preview = string(r[:maxPreview-3]) + "..."
		}
		lines = append(lines, fmt.Sprintf("%sturn:%-3d %s %-8s %s", cursor, pt.TurnNumber, snapBadge, when, preview))
	}
	return lines
}
