package tui

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/engine"
	"github.com/tchoi2/tawl/internal/sessionmanager"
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
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.isTTY {
		_, _ = io.WriteString(v.out, delta)
		return
	}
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

func summarizeToolArgsTUI(name, raw string) string {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) == nil {
		for _, k := range []string{"command", "path", "role", "title", "session_id", "prompt"} {
			if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
				s := strings.ReplaceAll(strings.TrimSpace(v), "\n", " ")
				if len(s) > 76 {
					s = s[:76] + "..."
				}
				if name == "spawn_agent" && k == "role" {
					if p, pok := m["prompt"].(string); pok && p != "" {
						ps := strings.ReplaceAll(strings.TrimSpace(p), "\n", " ")
						if len(ps) > 56 {
							ps = ps[:56] + "..."
						}
						return fmt.Sprintf("[%s] %s", s, ps)
					}
				}
				return s
			}
		}
	}
	s := strings.ReplaceAll(raw, "\n", " ")
	if len(s) > 76 {
		s = s[:76] + "..."
	}
	return s
}

func renderEventToViewport(vp *InlineViewport, ev engine.Event, model string) {
	switch ev.Type {
	case engine.EventSubmission:
		if ev.Source != "tui" {
			tag := fmt.Sprintf("👤 [%s • %s]", ev.Source, ev.DeliveryMode)
			if ev.DeliveryMode == string(store.DeliveryPark) {
				tag = fmt.Sprintf("📌 [parked via %s]", ev.Source)
			}
			vp.PrintCommittedLine(fmt.Sprintf("%s%s%s %s", ansiCyan, tag, ansiReset, ev.Text))
		}
	case engine.EventRunStart:
		vp.SetStatus(fmt.Sprintf("⚡ [%s] thinking...", model))
	case engine.EventThoughtDelta:
		vp.SetStatus(fmt.Sprintf("💭 [%s] reasoning...", model))
	case engine.EventTextDelta:
		vp.SetStatus(fmt.Sprintf("✍️  [%s] streaming...", model))
		vp.AppendDelta(ev.Text)
	case engine.EventToolStart:
		prefix := ""
		if ev.AgentRole != "" {
			prefix = fmt.Sprintf("%s  ↳ [%s]%s ", ansiDim, ev.AgentRole, ansiReset)
		}
		argPreview := summarizeToolArgsTUI(ev.ToolName, ev.ToolArgs)
		vp.PrintCommittedLine(fmt.Sprintf("%s%s🔧 %s%s %s%s%s", prefix, ansiCyan, ev.ToolName, ansiReset, ansiDim, argPreview, ansiReset))
		if ev.AgentRole != "" {
			vp.SetStatus(fmt.Sprintf("▶ [%s] %s %s", ev.AgentRole, ev.ToolName, argPreview))
		} else {
			vp.SetStatus(fmt.Sprintf("▶ %s %s", ev.ToolName, argPreview))
		}
	case engine.EventToolEnd:
		prefix := "  "
		if ev.AgentRole != "" {
			prefix = fmt.Sprintf("    %s[%s]%s ", ansiDim, ev.AgentRole, ansiReset)
		}
		icon := ansiGreen + "✓" + ansiReset
		if ev.IsError {
			icon = ansiRed + "✗" + ansiReset
		}
		durStr := ""
		if ev.DurationMs > 0 {
			durStr = fmt.Sprintf(" (%dms)", ev.DurationMs)
		}
		vp.PrintCommittedLine(fmt.Sprintf("%s%s %s%s", prefix, icon, ev.ToolName, durStr))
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

// RunSetupWizard walks a user through connecting Google Gemini, Anthropic Claude, or OpenAI API keys,
// verifying each key (0 tokens) and saving to ~/.config/tawl/env (0600).
func RunSetupWizard(ctx context.Context, cli *api.Client, in io.Reader, out io.Writer) error {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	isTTY := false
	var ttyFd int
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		isTTY = true
		ttyFd = int(f.Fd())
	}
	var lineReader *bufio.Reader
	if !isTTY {
		lineReader = bufio.NewReader(in)
	}

	readSecret := func(prompt string) string {
		_, _ = fmt.Fprint(out, prompt)
		if isTTY {
			b, err := term.ReadPassword(ttyFd)
			_, _ = fmt.Fprintln(out)
			if err != nil {
				return ""
			}
			return strings.TrimSpace(string(b))
		}
		ln, _ := lineReader.ReadString('\n')
		return strings.TrimSpace(ln)
	}

	_, _ = fmt.Fprintf(out, "\n%s🔑 TAWL Provider & API Key Setup%s\n", ansiBold, ansiReset)
	_, _ = fmt.Fprintf(out, "%sKeys are verified (0 tokens) and saved locally with 0600 permissions in %s%s\n\n", ansiDim, config.DefaultEnvPath(), ansiReset)

	if provs, err := cli.ListProviders(ctx); err == nil {
		for _, p := range provs {
			badge := ansiYellow + "○ no key" + ansiReset
			if p.Configured {
				badge = ansiGreen + "● ready " + ansiReset
			}
			detail := p.BaseURL
			if p.Detail != "" {
				detail = p.Detail
			}
			_, _ = fmt.Fprintf(out, "  %s  %-11s %s%s%s\n", badge, p.Name, ansiDim, detail, ansiReset)
		}
		_, _ = fmt.Fprintln(out)
	}

	gem := readSecret("  Google Gemini API Key (aistudio.google.com/apikey) [Enter to skip]: ")
	ant := readSecret("  Anthropic Claude API Key (console.anthropic.com)   [Enter to skip]: ")
	oai := readSecret("  OpenAI API Key (platform.openai.com/api-keys)      [Enter to skip]: ")

	if gem == "" && ant == "" && oai == "" {
		_, _ = fmt.Fprintf(out, "%s(No keys entered — skipped)%s\n\n", ansiDim, ansiReset)
		return nil
	}

	_, _ = fmt.Fprintf(out, "%sVerifying with provider(s)...%s ", ansiDim, ansiReset)
	resp, err := cli.SaveProviderKeys(ctx, api.SaveProviderKeysRequest{
		GeminiAPIKey:    gem,
		AnthropicAPIKey: ant,
		OpenAIAPIKey:    oai,
	})
	if err != nil {
		_, _ = fmt.Fprintf(out, "\n%s✗ %v%s\n\n", ansiRed, err, ansiReset)
		return err
	}
	_, _ = fmt.Fprintf(out, "%s✓ Verified & saved (%s)!%s\n\n", ansiGreen, strings.Join(resp.Verified, ", "), ansiReset)
	return nil
}

type SyncedTUIOptions struct {
	SessionID       string
	Cwd             string
	Model           string
	ModeLabel       string
	SockPath        string
	WebURLs         []string
	Inline          bool
	HideSidebar     bool
	SkipSetupWizard bool
	In              io.Reader
	Out             io.Writer
}

func formatSessionTable(out io.Writer, rows []store.SessionIndexRow, activeID string) []store.SessionIndexRow {
	groups := store.GroupSessionsForSidebar(rows)
	var ordered []store.SessionIndexRow

	printBucket := func(header, color string, list []store.SessionIndexRow) {
		if len(list) == 0 {
			return
		}
		_, _ = fmt.Fprintf(out, "%s%s (%d):%s\n", color, header, len(list), ansiReset)
		for _, r := range list {
			ordered = append(ordered, r)
			idx := len(ordered)
			marker := "  "
			rowBold, rowEnd := "", ""
			if r.ID == activeID {
				marker = ansiGreen + "▶ " + ansiReset
				rowBold, rowEnd = ansiBold, ansiReset
			}
			title := r.Title
			if title == "" {
				title = r.ID
			}
			badges := ""
			if r.Pinned {
				badges += " 📌"
			}
			if r.Unread {
				badges += " ●unread"
			}
			if r.ParentSessionID != "" {
				badges += fmt.Sprintf(" %s(←%s)%s", ansiDim, r.ParentSessionID, ansiReset)
			}
			if r.WorktreeBranch != "" {
				badges += fmt.Sprintf(" %s[%s]%s", ansiGreen, r.WorktreeBranch, ansiReset)
			}
			_, _ = fmt.Fprintf(out, "%s[%d] %s%-18s%s %-8s %-8s %-14s $%-7.4f %s%s\n",
				marker, idx, rowBold, r.ID, rowEnd, r.Kind, r.ActiveStatus, r.Model+"/"+r.Effort, r.TotalCostUSD, title, badges)
		}
	}

	printBucket("📌 Pinned", ansiBold, groups.Pinned)
	printBucket("⚠  Needs Attention", ansiYellow, groups.NeedsAttention)
	printBucket("▶  Running", ansiGreen, groups.Running)
	printBucket("🕒 Recent", ansiBold, groups.Recent)
	if len(ordered) == 0 {
		_, _ = fmt.Fprintf(out, "%sNo active sessions.%s\n", ansiDim, ansiReset)
	}
	return ordered
}

func renderTranscriptCatchup(out io.Writer, info api.InspectResponse) {
	s := info.Session
	title := s.Title
	if title == "" {
		title = s.ID
	}
	settledStr := "settled"
	if !s.IsSettled {
		settledStr = "unsettled"
	}
	_, _ = fmt.Fprintf(out, "\n%s━━━ Session: %s (%s) • kind=%s • state=%s (%s) • model=%s (%s) • cwd=%s ━━━%s\n",
		ansiCyan, s.ID, title, s.Kind, s.ActiveStatus, settledStr, info.Config.Model, info.Config.Effort, s.Cwd, ansiReset)
	if s.ActiveStatus == "paused" {
		_, _ = fmt.Fprintf(out, "%s⏸ Session is PAUSED with unfinished run/steps after restart. Type /resume to continue or /cancel to settle.%s\n", ansiYellow, ansiReset)
	}

	if len(info.Messages) == 0 && len(info.Pending) == 0 {
		_, _ = fmt.Fprintf(out, "%s(Empty session — messages sent here or in Web UI sync live in real time)%s\n", ansiDim, ansiReset)
	}
	for _, m := range info.Messages {
		switch m.Role {
		case "user":
			for _, p := range m.Parts {
				if p.Text != "" {
					_, _ = fmt.Fprintf(out, "%s👤 user:%s %s\n", ansiBold, ansiReset, p.Text)
				}
			}
		case "compaction_summary":
			for _, p := range m.Parts {
				if p.Text != "" {
					_, _ = fmt.Fprintf(out, "%s📦 [compacted context summary]%s\n", ansiYellow, ansiReset)
				}
			}
		case "model":
			for _, p := range m.Parts {
				if p.FunctionCall != nil {
					argPreview := strings.ReplaceAll(string(p.FunctionCall.Args), "\n", " ")
					if len(argPreview) > 68 {
						argPreview = argPreview[:68] + "..."
					}
					_, _ = fmt.Fprintf(out, "%s🔧 %s%s %s%s%s\n", ansiCyan, p.FunctionCall.Name, ansiReset, ansiDim, argPreview, ansiReset)
				} else if !p.Thought && strings.TrimSpace(p.Text) != "" {
					_, _ = fmt.Fprintf(out, "%s🤖 assistant:%s %s\n", ansiGreen, ansiReset, p.Text)
				}
			}
		}
	}
	for _, sub := range info.Pending {
		_, _ = fmt.Fprintf(out, "%s📌 [queued %s via %s]:%s %s\n", ansiYellow, sub.DeliveryMode, sub.Source, ansiReset, sub.Content)
	}
	_, _ = fmt.Fprintln(out)
}

// RunSyncedTUI connects the inline TUI directly to the persistent TAWL daemon over api.sock,
// keeping sessions, history, parked notes, and live token streams 100% synced with the Web UI.
func RunSyncedTUI(ctx context.Context, cli *api.Client, opts SyncedTUIOptions) error {
	in := opts.In
	if in == nil {
		in = os.Stdin
	}
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}

	// Launch the full Web-UI-mirroring Split-Pane Vim TUI whenever connected to an interactive terminal!
	if !opts.Inline {
		if inFile, okIn := in.(*os.File); okIn {
			if outFile, okOut := out.(*os.File); okOut {
				if term.IsTerminal(int(inFile.Fd())) && term.IsTerminal(int(outFile.Fd())) && os.Getenv("TAWL_LINE_TUI") == "" {
					return RunSplitScreenTUI(ctx, cli, opts, inFile, outFile)
				}
			}
		}
	}

	vp := NewInlineViewport(out)

	sigWinch := make(chan os.Signal, 1)
	signal.Notify(sigWinch, syscall.SIGWINCH)
	defer signal.Stop(sigWinch)
	go func() {
		for range sigWinch {
			vp.RefreshSize()
		}
	}()

	cwd := opts.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}

	modeLbl := opts.ModeLabel
	if modeLbl == "" {
		modeLbl = "daemon connected"
	}
	_, _ = fmt.Fprintf(out, "%s⚡ TAWL Control Plane%s (%s)\n", ansiBold, ansiReset, modeLbl)
	if len(opts.WebURLs) > 0 {
		_, _ = fmt.Fprintf(out, "   %sWeb UI :%s %s\n", ansiDim, ansiReset, strings.Join(opts.WebURLs, "  •  "))
	}
	if opts.SockPath != "" {
		_, _ = fmt.Fprintf(out, "   %sSocket :%s %s\n", ansiDim, ansiReset, opts.SockPath)
	}
	_, _ = fmt.Fprintf(out, "   %sCommands: /keys, /model, /sessions, /switch <id|#>, /new [title], /worktree, /steer, /park, /details, /exit%s\n", ansiDim, ansiReset)

	// First-time onboarding: if 0 providers are ready on an interactive TTY, launch setup wizard automatically!
	// If local GPU is ready but cloud keys aren't set yet, show a friendly 1-line setup hint.
	if provs, perr := cli.ListProviders(ctx); perr == nil {
		anyReady, anyCloud := false, false
		for _, p := range provs {
			if p.Configured {
				anyReady = true
				if p.Name != "local" {
					anyCloud = true
				}
			}
		}
		if !opts.SkipSetupWizard {
			if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) && !anyReady {
				_, _ = fmt.Fprintf(out, "\n%sWelcome to TAWL! No model provider is configured yet — let's connect one:%s\n", ansiYellow, ansiReset)
				_ = RunSetupWizard(ctx, cli, in, out)
			} else if !anyCloud {
				_, _ = fmt.Fprintf(out, "   %s🔑 Tip :%s Type %s/keys%s (or run %stawl setup%s, or click %s🔑 Add API Keys%s in Web UI) to add Gemini/Claude/OpenAI keys.\n",
					ansiDim, ansiReset, ansiBold, ansiReset, ansiBold, ansiReset, ansiBold, ansiReset)
			}
		}
	}
	_, _ = fmt.Fprintln(out)

	sessions, err := cli.ListSessions(ctx, false)
	if err != nil {
		return err
	}

	targetID := strings.TrimSpace(opts.SessionID)
	if targetID != "" {
		found := false
		for _, s := range sessions {
			if s.ID == targetID {
				found = true
				break
			}
		}
		if !found {
			meta, cerr := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
				ID:    targetID,
				Title: filepath.Base(cwd),
				Cwd:   cwd,
				Model: opts.Model,
			})
			if cerr != nil {
				return cerr
			}
			targetID = meta.ID
			sessions, _ = cli.ListSessions(ctx, false)
		}
	} else {
		if len(sessions) > 0 {
			targetID = sessions[0].ID
		} else {
			meta, cerr := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
				Title: filepath.Base(cwd),
				Cwd:   cwd,
				Model: opts.Model,
			})
			if cerr != nil {
				return cerr
			}
			targetID = meta.ID
			sessions, _ = cli.ListSessions(ctx, false)
		}
	}

	ordered := formatSessionTable(out, sessions, targetID)
	if targetID == "" && len(ordered) > 0 {
		targetID = ordered[0].ID
	}

	var stateMu sync.Mutex
	var sseWG sync.WaitGroup
	activeID := targetID
	activeModel := opts.Model
	var cancelSSE context.CancelFunc
	streamGen := 0
	runActive := false
	var runDoneCh chan struct{}

	switchTo := func(id string) error {
		info, ierr := cli.InspectSession(ctx, id, 30)
		if ierr != nil {
			return ierr
		}
		stateMu.Lock()
		prevCancel := cancelSSE
		cancelSSE = nil
		stateMu.Unlock()
		if prevCancel != nil {
			prevCancel()
			sseWG.Wait()
		}

		stateMu.Lock()
		streamGen++
		myGen := streamGen
		activeID = info.Session.ID
		activeModel = info.Session.Model
		runActive = info.Session.ActiveStatus == "running"
		sCtx, sCancel := context.WithCancel(ctx)
		cancelSSE = sCancel
		stateMu.Unlock()

		renderTranscriptCatchup(out, info)

		readyCh := make(chan struct{})
		var readyOnce sync.Once
		markReady := func() { readyOnce.Do(func() { close(readyCh) }) }

		sseWG.Add(1)
		go func() {
			defer sseWG.Done()
			for {
				err := cli.StreamEventsReady(sCtx, id, markReady, func(ev engine.Event) {
					stateMu.Lock()
					if myGen != streamGen {
						stateMu.Unlock()
						return
					}
					mdl := activeModel
					if ev.Type == engine.EventRunStart {
						runActive = true
					}
					stateMu.Unlock()

					// Always flush output to viewport BEFORE closing runDoneCh!
					renderEventToViewport(vp, ev, mdl)

					if ev.Type == engine.EventRunEnd || ev.Type == engine.EventError {
						stateMu.Lock()
						runActive = false
						if runDoneCh != nil {
							select {
							case <-runDoneCh:
							default:
								close(runDoneCh)
							}
						}
						stateMu.Unlock()
					}
				})
				markReady()
				if sCtx.Err() != nil || err == nil {
					return
				}
				time.Sleep(250 * time.Millisecond)
			}
		}()

		select {
		case <-readyCh:
		case <-time.After(500 * time.Millisecond):
		case <-ctx.Done():
		}
		return nil
	}

	defer func() {
		stateMu.Lock()
		c := cancelSSE
		cancelSSE = nil
		stateMu.Unlock()
		if c != nil {
			c()
		}
		sseWG.Wait()
	}()

	if err := switchTo(targetID); err != nil {
		return err
	}

	if in == os.Stdin {
		sigInt := make(chan os.Signal, 1)
		signal.Notify(sigInt, os.Interrupt)
		defer signal.Stop(sigInt)
		go func() {
			for range sigInt {
				stateMu.Lock()
				aid := activeID
				busy := runActive
				stateMu.Unlock()
				if busy && aid != "" {
					_ = cli.Cancel(ctx, aid)
					vp.PrintCommittedLine(fmt.Sprintf("%s⏹ Sent cancel to session %s%s", ansiYellow, aid, ansiReset))
				} else {
					_, _ = fmt.Fprintf(out, "\n%s(Type /exit or Ctrl+D to close TUI; tawl.service keeps running)%s\n[%s]> ", ansiDim, ansiReset, aid)
				}
			}
		}()
	}

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for {
		stateMu.Lock()
		curID := activeID
		stateMu.Unlock()
		_, _ = fmt.Fprintf(out, "%s[%s]> %s", ansiBold, curID, ansiReset)
		if !scanner.Scan() {
			_, _ = fmt.Fprintln(out)
			return nil
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		switch {
		case line == "/exit" || line == "/quit" || line == "/detach":
			return nil

		case line == "/help":
			_, _ = fmt.Fprintf(out, "%sCommands:\n  /keys [prov key]        Interactive API key setup wizard (or `/keys gemini AIza...`)\n  /sessions (/ls)         List Pinned, Needs Attention, Running & Recent sessions\n  /switch <id|#> (/s)     Switch active session by ID or [number]\n  /new [title]            Create new session synced with Web UI (900k compact)\n  /add-bot [slug] [tmpl]  Create new bot in ~/tawl/bots/<slug> (git init + first message)\n  /worktree [title]       Create git-worktree isolated session\n  /bot                    Switch to Chief-of-Staff (cos) bot\n  /model <id> [effort]    Change model & effort (e.g. /model gemini-4-neon xhigh)\n  /effort <lvl>           Change effort (minimal|low|medium|high|xhigh)\n  /details (/inbox)       Show session Usage, Inbox, Limits & Effective Compaction\n  /rename <title>         Rename current session\n  /pin | /unpin | /unread Pin, unpin, or mark session unread\n  /resume                 Resume a paused session\n  /steer [msg]            Promote queued message to steer (or send mid-turn steer)\n  /park <msg>             Park 0-token note for next run\n  /cancel                 Stop active run / settle paused session\n  /compact                Run 2-stage MEMORY.md flush + compaction\n  /archive                Archive current settled session\n  /web                    Print Web UI URL for current session\n  /status                 Show daemon semaphores & daily spend\n  /exit                   Close TUI (daemon & Web UI stay running)%s\n\n", ansiDim, ansiReset)
			continue

		case line == "/keys" || line == "/setup" || line == "/auth":
			_ = RunSetupWizard(ctx, cli, in, out)
			continue

		case strings.HasPrefix(line, "/keys "):
			parts := strings.Fields(strings.TrimPrefix(line, "/keys "))
			if len(parts) == 2 {
				req := api.SaveProviderKeysRequest{}
				switch strings.ToLower(parts[0]) {
				case "gemini", "google":
					req.GeminiAPIKey = parts[1]
				case "anthropic", "claude":
					req.AnthropicAPIKey = parts[1]
				case "openai":
					req.OpenAIAPIKey = parts[1]
				case "local":
					req.LocalAPIKey = parts[1]
				}
				if resp, serr := cli.SaveProviderKeys(ctx, req); serr != nil {
					vp.PrintCommittedLine(fmt.Sprintf("%s✗ %v%s", ansiRed, serr, ansiReset))
				} else {
					vp.PrintCommittedLine(fmt.Sprintf("%s✓ Verified & saved (%s)!%s", ansiGreen, strings.Join(resp.Verified, ", "), ansiReset))
				}
			} else {
				vp.PrintCommittedLine("Usage: /keys  (interactive wizard) OR /keys <gemini|anthropic|openai> <API_KEY>")
			}
			continue

		case line == "/sessions" || line == "/ls":
			fresh, lerr := cli.ListSessions(ctx, false)
			if lerr != nil {
				vp.PrintCommittedLine(fmt.Sprintf("%sError: %v%s", ansiRed, lerr, ansiReset))
				continue
			}
			sessions = fresh
			ordered = formatSessionTable(out, sessions, curID)
			_, _ = fmt.Fprintln(out)
			continue

		case strings.HasPrefix(line, "/switch ") || strings.HasPrefix(line, "/s "):
			arg := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "/switch "), "/s "))
			fresh, lerr := cli.ListSessions(ctx, false)
			if lerr == nil {
				sessions = fresh
				ordered = storeFlattenSidebar(sessions)
			}
			pick := arg
			if idx, nerr := strconv.Atoi(arg); nerr == nil && idx >= 1 && idx <= len(ordered) {
				pick = ordered[idx-1].ID
			}
			if serr := switchTo(pick); serr != nil {
				vp.PrintCommittedLine(fmt.Sprintf("%sSwitch failed: %v%s", ansiRed, serr, ansiReset))
			}
			continue

		case strings.HasPrefix(line, "/model "):
			fields := strings.Fields(strings.TrimPrefix(line, "/model "))
			if len(fields) >= 1 {
				mdl := fields[0]
				patch := sessionmanager.SessionConfigPatch{Model: &mdl}
				if len(fields) >= 2 {
					eff := fields[1]
					patch.Effort = &eff
				}
				if sc, perr := cli.PatchSessionConfig(ctx, curID, patch); perr == nil {
					stateMu.Lock()
					activeModel = sc.Model
					stateMu.Unlock()
					vp.PrintCommittedLine(fmt.Sprintf("%s✓ Updated model=%s effort=%s%s", ansiGreen, sc.Model, sc.Effort, ansiReset))
				}
			}
			continue

		case strings.HasPrefix(line, "/effort "):
			eff := strings.TrimSpace(strings.TrimPrefix(line, "/effort "))
			if sc, perr := cli.PatchSessionConfig(ctx, curID, sessionmanager.SessionConfigPatch{Effort: &eff}); perr == nil {
				vp.PrintCommittedLine(fmt.Sprintf("%s✓ Updated effort=%s (model=%s)%s", ansiGreen, sc.Effort, sc.Model, ansiReset))
			}
			continue

		case strings.HasPrefix(line, "/rename "):
			title := strings.TrimSpace(strings.TrimPrefix(line, "/rename "))
			if _, perr := cli.PatchSessionMeta(ctx, curID, sessionmanager.SessionMetaPatch{Title: &title}); perr == nil {
				vp.PrintCommittedLine(fmt.Sprintf("%s✓ Renamed to %q%s", ansiGreen, title, ansiReset))
			}
			continue

		case line == "/pin" || line == "/unpin":
			p := line == "/pin"
			_, _ = cli.PatchSessionMeta(ctx, curID, sessionmanager.SessionMetaPatch{Pinned: &p})
			vp.PrintCommittedLine(fmt.Sprintf("%s✓ Pinned=%v%s", ansiGreen, p, ansiReset))
			continue

		case line == "/unread":
			u := true
			_, _ = cli.PatchSessionMeta(ctx, curID, sessionmanager.SessionMetaPatch{Unread: &u})
			vp.PrintCommittedLine(fmt.Sprintf("%s✓ Marked unread%s", ansiGreen, ansiReset))
			continue

		case line == "/details" || line == "/inbox" || line == "/usage":
			if info, ierr := cli.InspectSession(ctx, curID, 5); ierr == nil {
				_, _ = fmt.Fprintf(out, "%sUsage:%s runs=%d | in=%d | out=%d | cache_read=%d | cost=$%.4f\n",
					ansiBold, ansiReset, info.Usage.TotalRuns, info.Usage.InputTokens, info.Usage.OutputTokens, info.Usage.CachedTokens, info.Usage.TotalCostUSD)
				_, _ = fmt.Fprintf(out, "%sSettings:%s model=%s effort=%s | compact=%s (%d tok / %d%% -> Effective: %dk out of %dk) | rounds=%d timeout=%ds max_out=%d\n",
					ansiBold, ansiReset, info.Config.Model, info.Config.Effort, info.Config.CompactMode, info.Config.CompactTokens, info.Config.CompactPercent,
					info.EffectiveCompact/1000, (info.ContextWindow+500)/1000, info.Config.MaxToolRounds, info.Config.ProviderTimeoutSec, info.Config.MaxOutputTokens)
				_, _ = fmt.Fprintf(out, "%sLimits:%s depth=%d | agents=%d | leaf=%d | state=%s (settled=%v)\n",
					ansiBold, ansiReset, info.Config.MaxDepth, info.Config.MaxAgents, info.Config.MaxLeafTools, info.Derived.UIState, info.Derived.IsSettled)
				_, _ = fmt.Fprintf(out, "%sInbox:%s queued=%d | answered_requests=%d | delivered_messages=%d\n\n",
					ansiBold, ansiReset, len(info.Inbox.Queued), len(info.Inbox.AnsweredRequests), len(info.Inbox.DeliveredMessages))
			}
			continue

		case line == "/resume":
			if rerr := cli.Resume(ctx, curID); rerr != nil {
				vp.PrintCommittedLine(fmt.Sprintf("%sResume error: %v%s", ansiRed, rerr, ansiReset))
			} else {
				vp.PrintCommittedLine(fmt.Sprintf("%s▶ Resumed session %s%s", ansiGreen, curID, ansiReset))
			}
			continue

		case line == "/steer":
			// Promote most recent queued submission into an immediate mid-turn steer!
			if info, ierr := cli.InspectSession(ctx, curID, 1); ierr == nil && len(info.Inbox.Queued) > 0 {
				lastSub := info.Inbox.Queued[len(info.Inbox.Queued)-1]
				if serr := cli.PromoteSteer(ctx, curID, lastSub.ID); serr == nil {
					vp.PrintCommittedLine(fmt.Sprintf("%s⚡ Steered queued message #%d into active turn%s", ansiGreen, lastSub.ID, ansiReset))
				}
			}
			continue

		case line == "/new" || strings.HasPrefix(line, "/new "):
			title := strings.TrimSpace(strings.TrimPrefix(line, "/new"))
			if title == "" {
				title = filepath.Base(cwd)
			}
			meta, cerr := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
				Title: title,
				Cwd:   cwd,
				Model: opts.Model,
			})
			if cerr != nil {
				vp.PrintCommittedLine(fmt.Sprintf("%sCreate failed: %v%s", ansiRed, cerr, ansiReset))
				continue
			}
			sessions, _ = cli.ListSessions(ctx, false)
			_ = switchTo(meta.ID)
			continue

		case line == "/worktree" || strings.HasPrefix(line, "/worktree "):
			title := strings.TrimSpace(strings.TrimPrefix(line, "/worktree"))
			if title == "" {
				title = "worker-" + filepath.Base(cwd)
			}
			meta, cerr := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
				Title:    title,
				Cwd:      cwd,
				Model:    opts.Model,
				Worktree: true,
			})
			if cerr != nil {
				vp.PrintCommittedLine(fmt.Sprintf("%sWorktree create failed: %v%s", ansiRed, cerr, ansiReset))
				continue
			}
			sessions, _ = cli.ListSessions(ctx, false)
			_ = switchTo(meta.ID)
			continue

		case line == "/add-bot" || strings.HasPrefix(line, "/add-bot "):
			parts := strings.Fields(strings.TrimPrefix(line, "/add-bot"))
			slug := ""
			botDir := ""
			tmpl := "chief-of-staff"
			if len(parts) >= 1 {
				slug = parts[0]
			}
			if len(parts) >= 2 {
				if strings.Contains(parts[1], "/") || strings.HasPrefix(parts[1], "~") || strings.HasPrefix(parts[1], ".") {
					botDir = parts[1]
					if len(parts) >= 3 {
						tmpl = parts[2]
					}
				} else {
					tmpl = parts[1]
				}
			}
			meta, cerr := cli.CreateSession(ctx, sessionmanager.CreateSessionReq{
				ID:               slug,
				Cwd:              botDir,
				Kind:             store.KindBot,
				Template:         tmpl,
				Model:            opts.Model,
				SendFirstMessage: true,
			})
			if cerr != nil {
				vp.PrintCommittedLine(fmt.Sprintf("%sCreate bot failed: %v%s", ansiRed, cerr, ansiReset))
				continue
			}
			vp.PrintCommittedLine(fmt.Sprintf("%s✓ Provisioned bot %s in %s (git init + initial commit + first message)%s", ansiGreen, meta.ID, meta.Cwd, ansiReset))
			sessions, _ = cli.ListSessions(ctx, false)
			_ = switchTo(meta.ID)
			continue

		case line == "/bot":
			if serr := switchTo("cos"); serr != nil {
				vp.PrintCommittedLine(fmt.Sprintf("%sSwitch to cos failed: %v%s", ansiRed, serr, ansiReset))
			}
			continue

		case line == "/web":
			for _, u := range opts.WebURLs {
				_, _ = fmt.Fprintf(out, "🌐 %s/?session=%s\n", strings.TrimRight(u, "/"), curID)
			}
			_, _ = fmt.Fprintln(out)
			continue

		case line == "/status":
			st, serr := cli.Status(ctx)
			if serr != nil {
				vp.PrintCommittedLine(fmt.Sprintf("%sStatus error: %v%s", ansiRed, serr, ansiReset))
				continue
			}
			_, _ = fmt.Fprintf(out, "LLM slots: %d/%d | Bot share: %d/%d | Leaf tools: %d/%d | Active sessions: %d | Today spend: $%.4f\n\n",
				st.ModelInFlight, st.ModelLimit, st.APIShareUsed, st.APIModelShare, st.ToolInFlight, st.ToolLimit, st.ActiveSessions, st.TodaySpendUSD)
			continue

		case line == "/cancel":
			_ = cli.Cancel(ctx, curID)
			continue

		case line == "/compact":
			_ = cli.Compact(ctx, curID, "")
			continue

		case line == "/archive":
			if aerr := cli.Archive(ctx, curID); aerr != nil {
				vp.PrintCommittedLine(fmt.Sprintf("%sArchive error: %v%s", ansiRed, aerr, ansiReset))
				continue
			}
			vp.PrintCommittedLine(fmt.Sprintf("%sArchived session %s%s", ansiDim, curID, ansiReset))
			sessions, _ = cli.ListSessions(ctx, false)
			if len(sessions) > 0 {
				_ = switchTo(sessions[0].ID)
			} else {
				return nil
			}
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
		} else if strings.HasPrefix(line, "/park ") || strings.HasPrefix(line, "/message ") {
			mode = store.DeliveryPark
			content = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "/park "), "/message "))
		}

		stateMu.Lock()
		wasBusy := runActive
		var waitCh chan struct{}
		if mode == store.DeliveryFollowUp && !wasBusy {
			waitCh = make(chan struct{})
			runDoneCh = waitCh
		}
		stateMu.Unlock()

		if err := cli.Submit(ctx, curID, mode, "tui", content); err != nil {
			vp.PrintCommittedLine(fmt.Sprintf("%sSubmit error: %v%s", ansiRed, err, ansiReset))
			continue
		}
		if mode == store.DeliveryPark {
			vp.PrintCommittedLine(fmt.Sprintf("%s📌 Parked for next run (synced to Web UI — 0 tokens spent)%s\n", ansiDim, ansiReset))
			continue
		}
		if mode == store.DeliverySteer && wasBusy {
			vp.PrintCommittedLine(fmt.Sprintf("%s↳ [steer queued for next step]%s", ansiDim, ansiReset))
			continue
		}
		if waitCh != nil {
			select {
			case <-waitCh:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

func storeFlattenSidebar(rows []store.SessionIndexRow) []store.SessionIndexRow {
	g := store.GroupSessionsForSidebar(rows)
	var out []store.SessionIndexRow
	out = append(out, g.Pinned...)
	out = append(out, g.NeedsAttention...)
	out = append(out, g.Running...)
	out = append(out, g.Recent...)
	return out
}

// RunAttachREPL attaches the TUI live to a daemon-managed session over C5.
func RunAttachREPL(ctx context.Context, cli *api.Client, sessionID string) error {
	return RunAttachREPLWithOptions(ctx, cli, SyncedTUIOptions{SessionID: sessionID})
}

// RunAttachREPLWithOptions attaches to an existing daemon-managed session with optional inline mode.
func RunAttachREPLWithOptions(ctx context.Context, cli *api.Client, opts SyncedTUIOptions) error {
	opts.SkipSetupWizard = true
	opts.HideSidebar = true
	return RunSyncedTUI(ctx, cli, opts)
}
