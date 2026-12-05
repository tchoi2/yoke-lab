package tui

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/term"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/engine"
	"github.com/tchoi2/tawl/internal/store"
)

const (
	ansiSyncStart = "\x1b[?2026h"
	ansiSyncEnd   = "\x1b[?2026l"
	ansiClearEOS  = "\x1b[J"
	ansiDim       = "\x1b[2m"
	ansiBold      = "\x1b[1m"
	ansiCyan      = "\x1b[36m"
	ansiGreen     = "\x1b[32m"
	ansiYellow    = "\x1b[33m"
	ansiRed       = "\x1b[31m"
	ansiReset     = "\x1b[0m"
)

// InlineViewport implements TAWL's "Commit-Above-Viewport" scrollback-preserving renderer.
// Whenever a streaming block wraps past maxLiveLines (rows - 4), the top overflow lines are
// permanently flushed into native terminal scrollback so ANSI cursor-up never corrupts history!
type InlineViewport struct {
	out        io.Writer
	isTTY      bool
	mu         sync.Mutex
	cols       int
	rows       int
	drawnLines int
	liveText   strings.Builder
	statusLine string
}

func NewInlineViewport(out io.Writer) *InlineViewport {
	v := &InlineViewport{out: out, cols: 100, rows: 30}
	if f, ok := out.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		v.isTTY = true
		if c, r, err := term.GetSize(int(f.Fd())); err == nil && c > 20 && r > 8 {
			v.cols, v.rows = c, r
		}
	}
	return v
}

func (v *InlineViewport) RefreshSize() {
	if !v.isTTY {
		return
	}
	if f, ok := v.out.(*os.File); ok {
		if c, r, err := term.GetSize(int(f.Fd())); err == nil && c > 20 && r > 8 {
			v.mu.Lock()
			v.cols, v.rows = c, r
			v.mu.Unlock()
		}
	}
}

// WrapVisualLines splits text into visual terminal rows accounting for column wrapping.
func WrapVisualLines(text string, cols int) []string {
	if cols <= 0 {
		cols = 80
	}
	rawLines := strings.Split(text, "\n")
	var visual []string
	for _, ln := range rawLines {
		if len(ln) == 0 {
			visual = append(visual, "")
			continue
		}
		for len(ln) > cols {
			visual = append(visual, ln[:cols])
			ln = ln[cols:]
		}
		visual = append(visual, ln)
	}
	return visual
}

func (v *InlineViewport) clearLiveLocked() {
	if !v.isTTY || v.drawnLines == 0 {
		return
	}
	if v.drawnLines > 1 {
		_, _ = fmt.Fprintf(v.out, "\r\x1b[%dA%s", v.drawnLines-1, ansiClearEOS)
	} else {
		_, _ = fmt.Fprintf(v.out, "\r%s", ansiClearEOS)
	}
	v.drawnLines = 0
}

func (v *InlineViewport) AppendDelta(delta string) {
	if !v.isTTY {
		_, _ = io.WriteString(v.out, delta)
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.liveText.WriteString(delta)
	v.redrawLocked()
}

func (v *InlineViewport) SetStatus(status string) {
	if !v.isTTY {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.statusLine = status
	v.redrawLocked()
}

func (v *InlineViewport) PrintCommittedLine(line string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.isTTY {
		_, _ = io.WriteString(v.out, ansiSyncStart)
		v.clearLiveLocked()
		_, _ = fmt.Fprintln(v.out, line)
		v.redrawinnerLocked()
		_, _ = io.WriteString(v.out, ansiSyncEnd)
	} else {
		_, _ = fmt.Fprintln(v.out, line)
	}
}

func (v *InlineViewport) FlushAll() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.isTTY {
		if v.liveText.Len() > 0 {
			_, _ = fmt.Fprintln(v.out)
			v.liveText.Reset()
		}
		return
	}
	_, _ = io.WriteString(v.out, ansiSyncStart)
	v.clearLiveLocked()
	if txt := v.liveText.String(); txt != "" {
		_, _ = fmt.Fprintln(v.out, txt)
	}
	v.liveText.Reset()
	v.statusLine = ""
	_, _ = io.WriteString(v.out, ansiSyncEnd)
}

func (v *InlineViewport) redrawLocked() {
	_, _ = io.WriteString(v.out, ansiSyncStart)
	v.clearLiveLocked()
	v.redrawinnerLocked()
	_, _ = io.WriteString(v.out, ansiSyncEnd)
}

func (v *InlineViewport) redrawinnerLocked() {
	maxLive := v.rows - 4
	if maxLive < 4 {
		maxLive = 4
	}

	txt := v.liveText.String()
	var tailLines []string
	if txt != "" {
		vlines := WrapVisualLines(txt, v.cols)
		if len(vlines) > maxLive {
			// Commit-Above-Viewport: permanently flush overflow top lines into native scrollback!
			overflow := len(vlines) - maxLive
			for _, fl := range vlines[:overflow] {
				_, _ = fmt.Fprintln(v.out, fl)
			}
			tailLines = vlines[overflow:]
			v.liveText.Reset()
			v.liveText.WriteString(strings.Join(tailLines, "\n"))
		} else {
			tailLines = vlines
		}
	}

	var frame []string
	frame = append(frame, tailLines...)
	if v.statusLine != "" {
		st := v.statusLine
		if len(st) > v.cols-2 {
			st = st[:v.cols-2]
		}
		frame = append(frame, ansiDim+st+ansiReset)
	}
	if len(frame) == 0 {
		v.drawnLines = 0
		return
	}
	_, _ = io.WriteString(v.out, strings.Join(frame, "\n"))
	v.drawnLines = len(frame)
}

func renderEventToViewport(vp *InlineViewport, ev engine.Event, model string) {
	switch ev.Type {
	case engine.EventRunStart:
		vp.SetStatus(fmt.Sprintf("⚡ [%s] thinking...", model))
	case engine.EventThoughtDelta:
		vp.SetStatus(fmt.Sprintf("💭 [%s] reasoning...", model))
	case engine.EventTextDelta:
		vp.SetStatus(fmt.Sprintf("✍️  [%s] streaming...", model))
		vp.AppendDelta(ev.Text)
	case engine.EventToolStart:
		argPreview := strings.ReplaceAll(ev.ToolArgs, "\n", " ")
		if len(argPreview) > 72 {
			argPreview = argPreview[:72] + "..."
		}
		vp.PrintCommittedLine(fmt.Sprintf("%s🔧 %s%s %s%s%s", ansiCyan, ev.ToolName, ansiReset, ansiDim, argPreview, ansiReset))
		vp.SetStatus(fmt.Sprintf("▶ running %s...", ev.ToolName))
	case engine.EventToolEnd:
		icon := ansiGreen + "✓" + ansiReset
		if ev.IsError {
			icon = ansiRed + "✗" + ansiReset
		}
		vp.PrintCommittedLine(fmt.Sprintf("  %s %s completed", icon, ev.ToolName))
		vp.SetStatus(fmt.Sprintf("⚡ [%s] continuing...", model))
	case engine.EventCompact:
		vp.PrintCommittedLine(fmt.Sprintf("%s📦 %s%s", ansiYellow, ev.Text, ansiReset))
	case engine.EventRunEnd:
		vp.FlushAll()
		vp.PrintCommittedLine(fmt.Sprintf("%s[in:%d cached:%d out:%d cost:$%.4f]%s\n",
			ansiDim, ev.InputTokens, ev.CachedTokens, ev.OutputTokens, ev.CostUSD, ansiReset))
	case engine.EventError:
		vp.FlushAll()
		vp.PrintCommittedLine(fmt.Sprintf("%s✗ Error: %s%s\n", ansiRed, ev.Text, ansiReset))
	}
}

// RunLocalREPL runs the interactive inline scrollback-preserving TUI directly against an in-process Engine.
func RunLocalREPL(ctx context.Context, eng *engine.Engine, st *store.SessionStore, meta store.SessionMeta) error {
	vp := NewInlineViewport(os.Stdout)
	sigWinch := make(chan os.Signal, 1)
	signal.Notify(sigWinch, syscall.SIGWINCH)
	defer signal.Stop(sigWinch)
	go func() {
		for range sigWinch {
			vp.RefreshSize()
		}
	}()

	eng.OnEvent = func(ev engine.Event) {
		renderEventToViewport(vp, ev, eng.Cfg.Model)
	}

	fmt.Printf("%s⚡ TAWL Inline REPL%s — session %s%s%s (%s)\n", ansiBold, ansiReset, ansiCyan, meta.ID, ansiReset, meta.Cwd)
	fmt.Printf("%sCommands: /steer <msg>, /park <msg>, /compact, /status, /exit (Ctrl+C cancels active turn)%s\n\n", ansiDim, ansiReset)

	var activeMu sync.Mutex
	var cancelActive context.CancelFunc

	sigInt := make(chan os.Signal, 1)
	signal.Notify(sigInt, os.Interrupt)
	defer signal.Stop(sigInt)
	go func() {
		for range sigInt {
			activeMu.Lock()
			c := cancelActive
			activeMu.Unlock()
			if c != nil {
				c()
			} else {
				fmt.Print("\n(Press Ctrl+D or type /exit to quit)\n> ")
			}
		}
	}()

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for {
		fmt.Printf("%s> %s", ansiBold, ansiReset)
		if !scanner.Scan() {
			fmt.Println()
			return nil
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		switch {
		case line == "/exit" || line == "/quit":
			return nil
		case line == "/status":
			runs, cost := st.SessionTotals()
			fmt.Printf("Session: %s | CWD: %s | Model: %s | Runs: %d | Total Cost: $%.4f\n\n", meta.ID, meta.Cwd, eng.Cfg.Model, runs, cost)
			continue
		case line == "/compact":
			_ = eng.CompactNow(ctx, "", eng.Cfg.CompactMode, 0)
			continue
		case strings.HasPrefix(line, "/park ") || strings.HasPrefix(line, "/message "):
			msg := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "/park "), "/message "))
			_, _ = st.EnqueueSubmission(store.DeliveryPark, "tui", msg, nil)
			fmt.Printf("%s(Parked message for next run — 0 tokens spent)%s\n\n", ansiDim, ansiReset)
			continue
		case strings.HasPrefix(line, "/steer "):
			line = strings.TrimSpace(strings.TrimPrefix(line, "/steer "))
		}

		_, _ = st.EnqueueSubmission(store.DeliveryFollowUp, "tui", line, nil)
		runCtx, cancel := context.WithCancel(ctx)
		activeMu.Lock()
		cancelActive = cancel
		activeMu.Unlock()

		_, _ = eng.RunRootTurn(runCtx, engine.TurnParams{TriggerSource: "tui"})
		cancel()

		activeMu.Lock()
		cancelActive = nil
		activeMu.Unlock()
	}
}

// RunAttachREPL attaches the inline TUI live to a daemon-managed session over api.sock SSE,
// supporting real-time concurrent typing (`Enter` = follow_up, `/steer <msg>` or `!<msg>` = live mid-turn steer!).
func RunAttachREPL(ctx context.Context, cli *api.Client, sessionID string) error {
	info, err := cli.InspectSession(ctx, sessionID, 10)
	if err != nil {
		return err
	}
	vp := NewInlineViewport(os.Stdout)
	fmt.Printf("%s⚡ Attached to TAWL Session %s%s (%s | model=%s)\n", ansiBold, info.Session.ID, ansiReset, info.Session.Cwd, info.Session.Model)
	fmt.Printf("%sLive mid-turn input: Enter = queue follow_up | !<text> or /steer <text> = steer next step | /park <text> | /cancel | /detach%s\n\n", ansiDim, ansiReset)

	sseCtx, cancelSSE := context.WithCancel(ctx)
	defer cancelSSE()
	go func() {
		_ = cli.StreamEvents(sseCtx, sessionID, func(ev engine.Event) {
			renderEventToViewport(vp, ev, info.Session.Model)
		})
	}()

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if line == "/detach" || line == "/exit" || line == "/quit" {
			return nil
		}
		if line == "/cancel" {
			_ = cli.Cancel(ctx, sessionID)
			continue
		}
		if line == "/compact" {
			_ = cli.Compact(ctx, sessionID, "")
			continue
		}
		mode := store.DeliveryFollowUp
		content := line
		if strings.HasPrefix(line, "!") {
			mode = store.DeliverySteer
			content = strings.TrimSpace(line[1:])
		} else if strings.HasPrefix(line, "/steer ") {
			mode = store.DeliverySteer
			content = strings.TrimSpace(strings.TrimPrefix(line, "/steer "))
		} else if strings.HasPrefix(line, "/park ") {
			mode = store.DeliveryPark
			content = strings.TrimSpace(strings.TrimPrefix(line, "/park "))
		}
		if err := cli.Submit(ctx, sessionID, mode, "tui_attach", content); err != nil {
			vp.PrintCommittedLine(fmt.Sprintf("%sSubmit error: %v%s", ansiRed, err, ansiReset))
		} else {
			vp.PrintCommittedLine(fmt.Sprintf("%s↳ [%s] %s%s", ansiDim, mode, content, ansiReset))
		}
	}
	return nil
}
