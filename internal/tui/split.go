package tui

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/engine"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/templates"
)

const (
	ansiAltEnter = "\x1b[?1049h"
	ansiAltExit  = "\x1b[?1049l"
	ansiHideCur  = "\x1b[?25l"
	ansiShowCur  = "\x1b[?25h"
	ansiMouseOn  = "\x1b[?1000h\x1b[?1006h"
	ansiMouseOff = "\x1b[?1000l\x1b[?1006l"
	ansiHome     = "\x1b[H"
	ansiAccent   = "\x1b[38;5;173m" // Claude warm terracotta
	ansiBgSel    = "\x1b[48;5;236m"
	ansiBgBar    = "\x1b[48;5;235m"
	ansiBgModeN  = "\x1b[48;5;60m\x1b[97m"
	ansiBgModeI  = "\x1b[48;5;166m\x1b[97m"
	ansiBgUser   = "\x1b[48;5;237m"
	ansiFgMuted  = "\x1b[38;5;245m"
	ansiFgBright = "\x1b[97m"
)

type VimMode string

const (
	ModeNormal      VimMode = "NORMAL"
	ModeInsert      VimMode = "INSERT"
	ModePrompt      VimMode = "PROMPT"
	ModeModelPicker VimMode = "MODELS"
	ModeHelp        VimMode = "HELP"
)

type PaneFocus int

const (
	FocusSidebar PaneFocus = iota
	FocusChat
	FocusDetails
)

type PromptKind int

const (
	PromptNone PromptKind = iota
	PromptCommand
	PromptFilter
	PromptNewSession
	PromptNewWorktree
	PromptRename
	PromptAddBotTemplate
	PromptAddBotSlug
	PromptAddBotDir
)

type KeyKind int

const (
	KeyRune KeyKind = iota
	KeyEnter
	KeyAltEnter
	KeyEsc
	KeyTab
	KeyBacktab
	KeyBackspace
	KeyDelete
	KeyUp
	KeyDown
	KeyLeft
	KeyRight
	KeyPgUp
	KeyPgDn
	KeyHome
	KeyEnd
	KeyCtrlC
	KeyCtrlD
	KeyCtrlF
	KeyCtrlB
	KeyCtrlU
	KeyCtrlW
	KeyCtrlS
	KeyCtrlP
	KeyCtrlA
	KeyCtrlE
	KeyWheelUp
	KeyWheelDown
)

type KeyEvent struct {
	Kind KeyKind
	Rune rune
}

type liveToolItem struct {
	CallID     string
	AgentID    string
	AgentRole  string
	Name       string
	Summary    string
	Status     string // "running" | "ok" | "err"
	DurationMs int64
	Output     string
}

// SplitApp holds the full state of the Web-UI-mirroring Split-Pane Vim TUI.
type SplitApp struct {
	mu sync.Mutex

	cli     *api.Client
	cwd     string
	webURLs []string
	botsDir string
	tmpls   []templates.TemplateInfo
	models  []provider.ModelSpec
	status  sessionmanager.ManagerStatus

	sessions     []store.SessionIndexRow
	ordered      []store.SessionIndexRow
	showArchived bool
	filterQuery  string

	activeID      string
	details       api.InspectResponse
	hasDetails    bool
	sidebarCursor int

	mode          VimMode
	focus         PaneFocus
	insertModeSub store.DeliveryMode // follow_up | steer | park
	showSidebar   bool
	showDetails   bool
	expandTools   bool
	pendingG      bool

	chatScrollFromBottom int // 0 = pinned to live bottom
	detailsScroll        int
	modelCursor          int

	// Composer state
	composerRunes []rune
	composerPos   int

	// Inline prompt bar state (:command, /filter, +Add session, +Add bot wizard)
	promptKind   PromptKind
	promptLabel  string
	promptRunes  []rune
	promptPos    int
	botDraftTmpl string
	botDraftSlug string

	// Live streaming state for active session
	runActive      bool
	liveStatus     string
	liveThought    string
	liveText       string
	liveTools      []liveToolItem
	runStartedAt   time.Time
	toastMsg       string
	toastIsErr     bool
	toastExpiresAt time.Time

	onAsync func(fn func())
}

func NewSplitApp(cwd string, webURLs []string) *SplitApp {
	return NewSplitAppWithOptions(cwd, webURLs, false)
}

func NewSplitAppWithOptions(cwd string, webURLs []string, hideSidebar bool) *SplitApp {
	return &SplitApp{
		cwd:           cwd,
		webURLs:       webURLs,
		botsDir:       templates.UserBotsDir(),
		tmpls:         templates.ListTemplates(),
		mode:          ModeNormal,
		focus:         FocusChat,
		insertModeSub: store.DeliveryFollowUp,
		showSidebar:   !hideSidebar,
		showDetails:   false,
	}
}

func (a *SplitApp) setToastLocked(msg string, isErr bool) {
	a.toastMsg = msg
	a.toastIsErr = isErr
	a.toastExpiresAt = time.Now().Add(4 * time.Second)
}

func (a *SplitApp) rebuildOrderedLocked() {
	var filtered []store.SessionIndexRow
	q := strings.ToLower(strings.TrimSpace(a.filterQuery))
	for _, s := range a.sessions {
		if !a.showArchived && s.Archived {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(s.ID), q) && !strings.Contains(strings.ToLower(s.Title), q) {
			continue
		}
		filtered = append(filtered, s)
	}
	g := store.GroupSessionsForSidebar(filtered)
	var ord []store.SessionIndexRow
	ord = append(ord, g.Pinned...)
	ord = append(ord, g.NeedsAttention...)
	ord = append(ord, g.Running...)
	ord = append(ord, g.Recent...)
	if a.showArchived {
		for _, s := range filtered {
			if s.Archived {
				ord = append(ord, s)
			}
		}
	}
	a.ordered = ord
	if len(a.ordered) == 0 {
		a.sidebarCursor = 0
	} else if a.sidebarCursor >= len(a.ordered) {
		a.sidebarCursor = len(a.ordered) - 1
	}
}

func (a *SplitApp) syncCursorToActiveLocked() {
	for i, r := range a.ordered {
		if r.ID == a.activeID {
			a.sidebarCursor = i
			return
		}
	}
}

func (a *SplitApp) SetSnapshot(sessions []store.SessionIndexRow, st sessionmanager.ManagerStatus, models []provider.ModelSpec, tmpls []templates.TemplateInfo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if sessions != nil {
		a.sessions = sessions
		a.rebuildOrderedLocked()
	}
	a.status = st
	if len(models) > 0 {
		a.models = models
	}
	if len(tmpls) > 0 {
		a.tmpls = tmpls
	}
}

func (a *SplitApp) SetActiveDetails(det api.InspectResponse, syncCursor bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.activeID = det.Session.ID
	a.details = det
	a.hasDetails = true
	a.runActive = det.Session.ActiveStatus == "running"
	if a.runActive {
		if det.ActiveRunStart != "" {
			if t, err := time.Parse(time.RFC3339Nano, det.ActiveRunStart); err == nil {
				a.runStartedAt = t
			}
		}
		if a.runStartedAt.IsZero() {
			a.runStartedAt = time.Now()
		}
		a.liveTools = nil
		for _, st := range det.ActiveSteps {
			status := "running"
			if st.Status == "COMPLETED" {
				status = "ok"
			} else if st.Status == "ERROR" {
				status = "err"
			}
			a.liveTools = append(a.liveTools, liveToolItem{
				CallID:     st.CallID,
				AgentID:    st.AgentID,
				AgentRole:  st.AgentRole,
				Name:       st.ToolName,
				Summary:    summarizeToolArgsTUI(st.ToolName, st.ArgsJSON),
				Status:     status,
				DurationMs: st.DurationMs,
				Output:     st.OutputText,
			})
			if status == "running" {
				pref := ""
				if st.AgentRole != "" && st.AgentRole != "root" {
					pref = "[" + st.AgentRole + "] "
				}
				a.liveStatus = fmt.Sprintf("Running %s%s: %s", pref, st.ToolName, summarizeToolArgsTUI(st.ToolName, st.ArgsJSON))
			}
		}
		if a.liveStatus == "" {
			a.liveStatus = "Working..."
		}
	} else {
		a.liveStatus = ""
		a.liveThought = ""
		a.liveText = ""
		a.liveTools = nil
		a.runStartedAt = time.Time{}
	}
	if syncCursor {
		a.syncCursorToActiveLocked()
	}
}

func (a *SplitApp) ApplySSE(ev engine.Event) (needReloadDetails bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ev.SessionID != "" && ev.SessionID != a.activeID {
		return false
	}

	switch ev.Type {
	case engine.EventSubmission:
		return true
	case engine.EventRunStart:
		a.runActive = true
		a.runStartedAt = time.Now()
		a.liveStatus = "Thinking..."
		a.liveThought = ""
		a.liveText = ""
		a.liveTools = nil
	case engine.EventThoughtDelta:
		a.runActive = true
		if a.runStartedAt.IsZero() {
			a.runStartedAt = time.Now()
		}
		a.liveThought += ev.Text
		pref := ""
		if ev.AgentRole != "" {
			pref = "[" + ev.AgentRole + "] "
		}
		a.liveStatus = pref + "thinking..."
	case engine.EventTextDelta:
		a.runActive = true
		a.liveStatus = "Writing response..."
		a.liveText += ev.Text
	case engine.EventToolStart:
		a.runActive = true
		sum := summarizeToolArgsTUI(ev.ToolName, ev.ToolArgs)
		pref := ""
		if ev.AgentRole != "" {
			pref = "[" + ev.AgentRole + "] "
		}
		a.liveStatus = fmt.Sprintf("Running %s%s: %s", pref, ev.ToolName, sum)
		a.liveTools = append(a.liveTools, liveToolItem{
			CallID:    ev.CallID,
			AgentID:   ev.AgentID,
			AgentRole: ev.AgentRole,
			Name:      ev.ToolName,
			Summary:   sum,
			Status:    "running",
		})
	case engine.EventToolChunk:
		for i := range a.liveTools {
			if a.liveTools[i].CallID == ev.CallID {
				if len(a.liveTools[i].Output) < 2048 {
					a.liveTools[i].Output += ev.Text
				}
				break
			}
		}
	case engine.EventToolEnd:
		for i := range a.liveTools {
			if a.liveTools[i].CallID == ev.CallID {
				if ev.IsError {
					a.liveTools[i].Status = "err"
				} else {
					a.liveTools[i].Status = "ok"
				}
				a.liveTools[i].DurationMs = ev.DurationMs
				if ev.Text != "" {
					a.liveTools[i].Output = ev.Text
				}
				break
			}
		}
		a.liveStatus = fmt.Sprintf("Completed %s — thinking...", ev.ToolName)
	case engine.EventRunEnd, engine.EventError:
		a.runActive = false
		a.liveStatus = ""
		a.liveThought = ""
		a.liveText = ""
		a.liveTools = nil
		return true
	}
	return false
}

func (a *SplitApp) scheduleAsync(fn func()) {
	if a.onAsync != nil {
		a.onAsync(fn)
	}
}

func (a *SplitApp) openPromptLocked(kind PromptKind, label, initial string) {
	a.mode = ModePrompt
	a.promptKind = kind
	a.promptLabel = label
	a.promptRunes = []rune(initial)
	a.promptPos = len(a.promptRunes)
}

func editRuneBuffer(buf []rune, pos int, k KeyEvent, allowNewline bool) ([]rune, int, bool) {
	switch k.Kind {
	case KeyRune:
		out := make([]rune, 0, len(buf)+1)
		out = append(out, buf[:pos]...)
		out = append(out, k.Rune)
		out = append(out, buf[pos:]...)
		return out, pos + 1, true
	case KeyAltEnter:
		if allowNewline {
			out := make([]rune, 0, len(buf)+1)
			out = append(out, buf[:pos]...)
			out = append(out, '\n')
			out = append(out, buf[pos:]...)
			return out, pos + 1, true
		}
	case KeyBackspace:
		if pos > 0 {
			out := append(buf[:pos-1], buf[pos:]...)
			return out, pos - 1, true
		}
	case KeyDelete:
		if pos < len(buf) {
			out := append(buf[:pos], buf[pos+1:]...)
			return out, pos, true
		}
	case KeyLeft:
		if pos > 0 {
			return buf, pos - 1, true
		}
	case KeyRight:
		if pos < len(buf) {
			return buf, pos + 1, true
		}
	case KeyHome, KeyCtrlA:
		return buf, 0, true
	case KeyEnd, KeyCtrlE:
		return buf, len(buf), true
	case KeyCtrlU:
		return buf[pos:], 0, true
	case KeyCtrlW:
		if pos > 0 {
			i := pos - 1
			for i > 0 && unicode.IsSpace(buf[i]) {
				i--
			}
			for i > 0 && !unicode.IsSpace(buf[i-1]) {
				i--
			}
			out := append(buf[:i], buf[pos:]...)
			return out, i, true
		}
	}
	return buf, pos, false
}

// HandleKey processes a single KeyEvent and returns quit=true when the user exits (Ctrl+D, :q, or q in Normal mode).
func (a *SplitApp) HandleKey(k KeyEvent) (quit bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Universal Ctrl+D -> clean exit from TUI (daemon & Web UI stay running!)
	if k.Kind == KeyCtrlD {
		return true
	}

	// Mouse wheel scrolling works in any mode!
	if k.Kind == KeyWheelUp || k.Kind == KeyWheelDown {
		delta := 3
		if k.Kind == KeyWheelDown {
			delta = -3
		}
		if a.focus == FocusSidebar && len(a.ordered) > 0 {
			a.sidebarCursor -= delta / 3
			if a.sidebarCursor < 0 {
				a.sidebarCursor = 0
			}
			if a.sidebarCursor >= len(a.ordered) {
				a.sidebarCursor = len(a.ordered) - 1
			}
		} else if a.focus == FocusDetails {
			a.detailsScroll -= delta
			if a.detailsScroll < 0 {
				a.detailsScroll = 0
			}
		} else {
			a.chatScrollFromBottom += delta
			if a.chatScrollFromBottom < 0 {
				a.chatScrollFromBottom = 0
			}
		}
		return false
	}

	switch a.mode {
	case ModeHelp:
		if k.Kind == KeyEsc || k.Kind == KeyEnter || (k.Kind == KeyRune && (k.Rune == '?' || k.Rune == 'q')) {
			a.mode = ModeNormal
		}
		return false

	case ModeModelPicker:
		switch k.Kind {
		case KeyEsc:
			a.mode = ModeNormal
		case KeyDown:
			if a.modelCursor+1 < len(a.models) {
				a.modelCursor++
			}
		case KeyUp:
			if a.modelCursor > 0 {
				a.modelCursor--
			}
		case KeyRune:
			switch k.Rune {
			case 'j':
				if a.modelCursor+1 < len(a.models) {
					a.modelCursor++
				}
			case 'k':
				if a.modelCursor > 0 {
					a.modelCursor--
				}
			case 'g':
				a.modelCursor = 0
			case 'G':
				if len(a.models) > 0 {
					a.modelCursor = len(a.models) - 1
				}
			case 'q':
				a.mode = ModeNormal
			}
		case KeyEnter:
			if a.modelCursor >= 0 && a.modelCursor < len(a.models) {
				pick := a.models[a.modelCursor]
				a.mode = ModeNormal
				if !pick.Available {
					a.setToastLocked(fmt.Sprintf("%s needs %s API key — run `tawl setup` or use Web UI 🔑 Add API Keys", pick.Label, strings.ToUpper(pick.Provider)), true)
				} else {
					sid := a.activeID
					mdl := pick.ID
					a.scheduleAsync(func() {
						if a.cli != nil && sid != "" {
							_, _ = a.cli.PatchSessionConfig(context.Background(), sid, sessionmanager.SessionConfigPatch{Model: &mdl})
						}
					})
					a.setToastLocked("Switched model to "+pick.Label, false)
				}
			}
		}
		return false

	case ModePrompt:
		if k.Kind == KeyEsc || k.Kind == KeyCtrlC {
			a.mode = ModeNormal
			a.promptKind = PromptNone
			return false
		}
		if k.Kind == KeyEnter {
			val := strings.TrimSpace(string(a.promptRunes))
			kind := a.promptKind
			a.mode = ModeNormal
			a.promptKind = PromptNone
			return a.submitPromptLocked(kind, val)
		}
		a.promptRunes, a.promptPos, _ = editRuneBuffer(a.promptRunes, a.promptPos, k, false)
		if a.promptKind == PromptFilter {
			a.filterQuery = string(a.promptRunes)
			a.rebuildOrderedLocked()
		}
		return false

	case ModeInsert:
		if k.Kind == KeyEsc {
			a.mode = ModeNormal
			a.insertModeSub = store.DeliveryFollowUp
			return false
		}
		if k.Kind == KeyCtrlC {
			if len(a.composerRunes) > 0 {
				a.composerRunes = nil
				a.composerPos = 0
				a.setToastLocked("Cleared draft (Esc for NORMAL, Ctrl+D to exit)", false)
			} else {
				a.mode = ModeNormal
			}
			return false
		}
		if k.Kind == KeyCtrlS {
			return a.sendComposerLocked(store.DeliverySteer)
		}
		if k.Kind == KeyCtrlP {
			return a.sendComposerLocked(store.DeliveryPark)
		}
		if k.Kind == KeyEnter {
			return a.sendComposerLocked(a.insertModeSub)
		}
		a.composerRunes, a.composerPos, _ = editRuneBuffer(a.composerRunes, a.composerPos, k, true)
		return false
	}

	// --- NORMAL MODE VIM BINDINGS ---
	if k.Kind == KeyRune && k.Rune == 'g' {
		if a.pendingG {
			a.pendingG = false
			// gg -> jump to top!
			if a.focus == FocusSidebar {
				a.sidebarCursor = 0
			} else if a.focus == FocusDetails {
				a.detailsScroll = 0
			} else {
				a.chatScrollFromBottom = 999999
			}
			return false
		}
		a.pendingG = true
		return false
	}
	a.pendingG = false

	switch k.Kind {
	case KeyCtrlC:
		sid := a.activeID
		if sid != "" {
			a.scheduleAsync(func() {
				if a.cli != nil {
					_ = a.cli.Cancel(context.Background(), sid)
				}
			})
			a.setToastLocked("Sent stop/cancel to "+sid, false)
		}
		return false

	case KeyTab:
		if a.focus == FocusSidebar {
			a.focus = FocusChat
		} else if a.focus == FocusChat && a.showDetails {
			a.focus = FocusDetails
		} else {
			if !a.showSidebar {
				a.showSidebar = true
			}
			a.focus = FocusSidebar
		}
		return false

	case KeyBacktab:
		if a.focus == FocusDetails {
			a.focus = FocusChat
		} else if a.focus == FocusChat && a.showSidebar {
			a.focus = FocusSidebar
		} else if a.showDetails {
			a.focus = FocusDetails
		}
		return false

	case KeyLeft:
		if a.focus == FocusDetails {
			a.focus = FocusChat
		} else {
			a.showSidebar = true
			a.focus = FocusSidebar
		}
		return false

	case KeyRight:
		if a.focus == FocusSidebar {
			a.focus = FocusChat
		} else if a.focus == FocusChat && a.showDetails {
			a.focus = FocusDetails
		}
		return false

	case KeyDown:
		a.vimMoveVerticalLocked(1)
		return false

	case KeyUp:
		a.vimMoveVerticalLocked(-1)
		return false

	case KeyPgDn, KeyCtrlF:
		a.vimMoveVerticalLocked(10)
		return false

	case KeyPgUp, KeyCtrlB:
		a.vimMoveVerticalLocked(-10)
		return false

	case KeyEnter:
		if a.focus == FocusSidebar {
			a.activateHighlightedSessionLocked(false)
		} else {
			a.mode = ModeInsert
			a.focus = FocusChat
			a.insertModeSub = store.DeliveryFollowUp
		}
		return false

	case KeyRune:
		switch k.Rune {
		case 'q':
			return true
		case '?':
			a.mode = ModeHelp
		case 'h':
			if a.focus == FocusDetails {
				a.focus = FocusChat
			} else {
				a.showSidebar = true
				a.focus = FocusSidebar
			}
		case 'l':
			if a.focus == FocusSidebar {
				a.activateHighlightedSessionLocked(false)
				a.focus = FocusChat
			} else if a.focus == FocusChat && a.showDetails {
				a.focus = FocusDetails
			}
		case 'j':
			a.vimMoveVerticalLocked(1)
		case 'k':
			a.vimMoveVerticalLocked(-1)
		case 'J':
			a.vimMoveVerticalLocked(8)
		case 'K':
			a.vimMoveVerticalLocked(-8)
		case 'G':
			if a.focus == FocusSidebar && len(a.ordered) > 0 {
				a.sidebarCursor = len(a.ordered) - 1
			} else {
				a.chatScrollFromBottom = 0
			}
		case 'i', 'a', 'o':
			if a.focus == FocusSidebar {
				a.activateHighlightedSessionLocked(true)
			} else {
				a.focus = FocusChat
				a.mode = ModeInsert
				a.insertModeSub = store.DeliveryFollowUp
			}
		case 's':
			// If a queued message exists while running -> promote it to ⚡ Steer immediately! Otherwise open Steer insert.
			if a.hasDetails && len(a.details.Inbox.Queued) > 0 && a.runActive {
				lastSub := a.details.Inbox.Queued[len(a.details.Inbox.Queued)-1]
				sid := a.activeID
				subID := lastSub.ID
				a.scheduleAsync(func() {
					if a.cli != nil {
						_ = a.cli.PromoteSteer(context.Background(), sid, subID)
					}
				})
				a.setToastLocked(fmt.Sprintf("⚡ Promoted queued message #%d to immediate mid-turn Steer!", subID), false)
			} else {
				a.focus = FocusChat
				a.mode = ModeInsert
				a.insertModeSub = store.DeliverySteer
			}
		case 'P':
			a.focus = FocusChat
			a.mode = ModeInsert
			a.insertModeSub = store.DeliveryPark
		case '[':
			a.showSidebar = !a.showSidebar
			if !a.showSidebar && a.focus == FocusSidebar {
				a.focus = FocusChat
			}
		case 'd', ']':
			a.showDetails = !a.showDetails
			if !a.showDetails && a.focus == FocusDetails {
				a.focus = FocusChat
			}
		case 'z':
			a.expandTools = !a.expandTools
			if a.expandTools {
				a.setToastLocked("Expanded full tool I/O & thinking blocks (press z to collapse)", false)
			} else {
				a.setToastLocked("Collapsed tool I/O to compact summaries (press z to expand)", false)
			}
		case 'm':
			if len(a.models) > 0 {
				for i, m := range a.models {
					if m.ID == a.details.Config.Model {
						a.modelCursor = i
						break
					}
				}
				a.mode = ModeModelPicker
			}
		case 'e':
			a.cycleEffortLocked()
		case 'n':
			a.openPromptLocked(PromptNewSession, "+ Add session title: ", filepath.Base(a.cwd))
		case 'w':
			a.openPromptLocked(PromptNewWorktree, "+ Add git-worktree session title: ", "worker-"+filepath.Base(a.cwd))
		case 'B':
			defTmpl := "chief-of-staff"
			if len(a.tmpls) > 0 {
				defTmpl = a.tmpls[0].ID
			}
			a.openPromptLocked(PromptAddBotTemplate, "+ Add bot (1/3) template: ", defTmpl)
		case 'p':
			sid := a.targetSessionForActionLocked()
			if sid != "" {
				curPinned := a.isSessionPinnedLocked(sid)
				next := !curPinned
				a.scheduleAsync(func() {
					if a.cli != nil {
						_, _ = a.cli.PatchSessionMeta(context.Background(), sid, sessionmanager.SessionMetaPatch{Pinned: &next})
					}
				})
				a.setToastLocked(fmt.Sprintf("Pinned=%v on %s", next, sid), false)
			}
		case 'u':
			sid := a.targetSessionForActionLocked()
			if sid != "" {
				next := true
				a.scheduleAsync(func() {
					if a.cli != nil {
						_, _ = a.cli.PatchSessionMeta(context.Background(), sid, sessionmanager.SessionMetaPatch{Unread: &next})
					}
				})
				a.setToastLocked("Marked "+sid+" unread", false)
			}
		case 'r':
			sid := a.targetSessionForActionLocked()
			if sid != "" {
				a.openPromptLocked(PromptRename, fmt.Sprintf("Rename %s: ", sid), a.sessionTitleLocked(sid))
			}
		case 'x':
			sid := a.targetSessionForActionLocked()
			if sid != "" {
				a.scheduleAsync(func() {
					if a.cli == nil {
						return
					}
					if err := a.cli.Archive(context.Background(), sid); err != nil {
						a.mu.Lock()
						a.setToastLocked(err.Error(), true)
						a.mu.Unlock()
					} else {
						a.mu.Lock()
						a.setToastLocked("Archived session "+sid, false)
						a.mu.Unlock()
					}
				})
			}
		case 'A':
			a.showArchived = !a.showArchived
			a.setToastLocked(fmt.Sprintf("Show archived = %v", a.showArchived), false)
			a.scheduleAsync(func() {}) // triggers immediate sidebar refresh
		case 'R':
			sid := a.activeID
			if sid != "" {
				a.scheduleAsync(func() {
					if a.cli != nil {
						_ = a.cli.Resume(context.Background(), sid)
					}
				})
				a.setToastLocked("Resumed "+sid, false)
			}
		case 'c':
			sid := a.activeID
			if sid != "" {
				a.scheduleAsync(func() {
					if a.cli != nil {
						_ = a.cli.Cancel(context.Background(), sid)
					}
				})
				a.setToastLocked("Stopped/cancelled "+sid, false)
			}
		case 'C':
			sid := a.activeID
			if sid != "" {
				a.scheduleAsync(func() {
					if a.cli != nil {
						_ = a.cli.Compact(context.Background(), sid, "")
					}
				})
				a.setToastLocked("Compacting "+sid+"...", false)
			}
		case '/':
			a.openPromptLocked(PromptFilter, "/ Filter sessions: ", a.filterQuery)
		case ':':
			a.openPromptLocked(PromptCommand, ":", "")
		}
	}
	return false
}

func (a *SplitApp) vimMoveVerticalLocked(delta int) {
	switch a.focus {
	case FocusSidebar:
		if len(a.ordered) == 0 {
			return
		}
		a.sidebarCursor += delta
		if a.sidebarCursor < 0 {
			a.sidebarCursor = 0
		}
		if a.sidebarCursor >= len(a.ordered) {
			a.sidebarCursor = len(a.ordered) - 1
		}
	case FocusDetails:
		a.detailsScroll += delta
		if a.detailsScroll < 0 {
			a.detailsScroll = 0
		}
	default:
		// In Chat: j (+1) scrolls down (reduces scrollFromBottom); k (-1) scrolls up (increases scrollFromBottom)
		a.chatScrollFromBottom -= delta
		if a.chatScrollFromBottom < 0 {
			a.chatScrollFromBottom = 0
		}
	}
}

func (a *SplitApp) targetSessionForActionLocked() string {
	if a.focus == FocusSidebar && a.sidebarCursor >= 0 && a.sidebarCursor < len(a.ordered) {
		return a.ordered[a.sidebarCursor].ID
	}
	return a.activeID
}

func (a *SplitApp) isSessionPinnedLocked(id string) bool {
	for _, s := range a.sessions {
		if s.ID == id {
			return s.Pinned
		}
	}
	return false
}

func (a *SplitApp) sessionTitleLocked(id string) string {
	for _, s := range a.sessions {
		if s.ID == id {
			return s.Title
		}
	}
	return ""
}

func (a *SplitApp) activateHighlightedSessionLocked(enterInsert bool) {
	if a.sidebarCursor < 0 || a.sidebarCursor >= len(a.ordered) {
		return
	}
	pick := a.ordered[a.sidebarCursor]
	a.activeID = pick.ID
	a.chatScrollFromBottom = 0
	if enterInsert {
		a.focus = FocusChat
		a.mode = ModeInsert
		a.insertModeSub = store.DeliveryFollowUp
	}
	sid := pick.ID
	wasUnread := pick.Unread
	a.scheduleAsync(func() {
		if a.cli == nil {
			return
		}
		if wasUnread {
			f := false
			_, _ = a.cli.PatchSessionMeta(context.Background(), sid, sessionmanager.SessionMetaPatch{Unread: &f})
		}
	})
}

func (a *SplitApp) cycleEffortLocked() {
	if !a.hasDetails || a.activeID == "" {
		return
	}
	efforts := []string{"low", "medium", "high", "xhigh"}
	for _, m := range a.models {
		if m.ID == a.details.Config.Model && len(m.Efforts) > 0 {
			efforts = m.Efforts
			break
		}
	}
	cur := a.details.Config.Effort
	next := efforts[0]
	for i, e := range efforts {
		if e == cur {
			next = efforts[(i+1)%len(efforts)]
			break
		}
	}
	a.details.Config.Effort = next
	sid := a.activeID
	eff := next
	a.scheduleAsync(func() {
		if a.cli != nil {
			_, _ = a.cli.PatchSessionConfig(context.Background(), sid, sessionmanager.SessionConfigPatch{Effort: &eff})
		}
	})
	a.setToastLocked("Effort -> "+next, false)
}

func (a *SplitApp) sendComposerLocked(mode store.DeliveryMode) bool {
	text := strings.TrimSpace(string(a.composerRunes))
	if text == "" {
		a.mode = ModeNormal
		return false
	}
	// Allow quick slash commands typed inside Insert mode too (/exit, /new, etc.)
	if text == "/exit" || text == "/quit" || text == ":q" {
		return true
	}
	sid := a.activeID
	a.composerRunes = nil
	a.composerPos = 0
	a.chatScrollFromBottom = 0
	a.insertModeSub = store.DeliveryFollowUp
	if sid == "" {
		return false
	}
	a.scheduleAsync(func() {
		if a.cli != nil {
			_ = a.cli.Submit(context.Background(), sid, mode, "tui", text)
		}
	})
	if mode == store.DeliverySteer {
		a.setToastLocked("⚡ Sent mid-turn Steer!", false)
	} else if mode == store.DeliveryPark {
		a.setToastLocked("📌 Parked note (0 wake tokens)", false)
	}
	return false
}

func (a *SplitApp) submitPromptLocked(kind PromptKind, val string) (quit bool) {
	switch kind {
	case PromptFilter:
		a.filterQuery = val
		a.rebuildOrderedLocked()
		return false

	case PromptNewSession, PromptNewWorktree:
		if val == "" {
			return false
		}
		wt := kind == PromptNewWorktree
		cwd := a.cwd
		a.scheduleAsync(func() {
			if a.cli == nil {
				return
			}
			meta, err := a.cli.CreateSession(context.Background(), sessionmanager.CreateSessionReq{
				Title:    val,
				Cwd:      cwd,
				Worktree: wt,
			})
			if err != nil {
				a.mu.Lock()
				a.setToastLocked("Create failed: "+err.Error(), true)
				a.mu.Unlock()
				return
			}
			a.mu.Lock()
			a.activeID = meta.ID
			a.focus = FocusChat
			a.setToastLocked("Created session "+meta.ID, false)
			a.mu.Unlock()
		})
		return false

	case PromptRename:
		sid := a.targetSessionForActionLocked()
		if sid != "" && val != "" {
			title := val
			a.scheduleAsync(func() {
				if a.cli != nil {
					_, _ = a.cli.PatchSessionMeta(context.Background(), sid, sessionmanager.SessionMetaPatch{Title: &title})
				}
			})
			a.setToastLocked("Renamed to "+val, false)
		}
		return false

	case PromptAddBotTemplate:
		if val == "" {
			val = "chief-of-staff"
		}
		a.botDraftTmpl = val
		a.openPromptLocked(PromptAddBotSlug, "+ Add bot (2/3) slug: ", val)
		return false

	case PromptAddBotSlug:
		if val == "" {
			val = a.botDraftTmpl
		}
		a.botDraftSlug = val
		defaultDir := filepath.Join(a.botsDir, val)
		a.openPromptLocked(PromptAddBotDir, "+ Add bot (3/3) directory: ", defaultDir)
		return false

	case PromptAddBotDir:
		tmpl := a.botDraftTmpl
		slug := a.botDraftSlug
		dir := val
		a.scheduleAsync(func() {
			if a.cli == nil {
				return
			}
			meta, err := a.cli.CreateSession(context.Background(), sessionmanager.CreateSessionReq{
				ID:               slug,
				Cwd:              dir,
				Kind:             store.KindBot,
				Template:         tmpl,
				SendFirstMessage: true,
			})
			if err != nil {
				a.mu.Lock()
				a.setToastLocked("Bot create failed: "+err.Error(), true)
				a.mu.Unlock()
				return
			}
			a.mu.Lock()
			a.activeID = meta.ID
			a.focus = FocusChat
			a.setToastLocked(fmt.Sprintf("Created bot %s in %s (+ sent first message)", meta.ID, meta.Cwd), false)
			a.mu.Unlock()
		})
		return false

	case PromptCommand:
		cmd := strings.TrimSpace(strings.TrimPrefix(val, ":"))
		switch {
		case cmd == "q" || cmd == "quit" || cmd == "wq" || cmd == "exit":
			return true
		case cmd == "help" || cmd == "h":
			a.mode = ModeHelp
		case cmd == "details":
			a.showDetails = !a.showDetails
		case cmd == "sidebar":
			a.showSidebar = !a.showSidebar
		case cmd == "new" || strings.HasPrefix(cmd, "new "):
			t := strings.TrimSpace(strings.TrimPrefix(cmd, "new"))
			if t == "" {
				t = filepath.Base(a.cwd)
			}
			return a.submitPromptLocked(PromptNewSession, t)
		case cmd == "worktree" || strings.HasPrefix(cmd, "worktree "):
			t := strings.TrimSpace(strings.TrimPrefix(cmd, "worktree"))
			if t == "" {
				t = "worker-" + filepath.Base(a.cwd)
			}
			return a.submitPromptLocked(PromptNewWorktree, t)
		case cmd == "bot" || strings.HasPrefix(cmd, "bot "):
			parts := strings.Fields(strings.TrimPrefix(cmd, "bot"))
			slug := "cos-bot"
			dir := ""
			tmpl := "chief-of-staff"
			if len(parts) >= 1 {
				slug = parts[0]
			}
			if len(parts) >= 2 {
				dir = parts[1]
			}
			if len(parts) >= 3 {
				tmpl = parts[2]
			}
			a.botDraftTmpl = tmpl
			a.botDraftSlug = slug
			if dir == "" {
				dir = filepath.Join(a.botsDir, slug)
			}
			return a.submitPromptLocked(PromptAddBotDir, dir)
		case strings.HasPrefix(cmd, "keys "):
			parts := strings.Fields(strings.TrimPrefix(cmd, "keys "))
			if len(parts) == 2 {
				prov, key := strings.ToLower(parts[0]), parts[1]
				a.scheduleAsync(func() {
					if a.cli == nil {
						return
					}
					req := api.SaveProviderKeysRequest{}
					switch prov {
					case "gemini", "google":
						req.GeminiAPIKey = key
					case "anthropic", "claude":
						req.AnthropicAPIKey = key
					case "openai":
						req.OpenAIAPIKey = key
					case "local":
						req.LocalAPIKey = key
					}
					if _, err := a.cli.SaveProviderKeys(context.Background(), req); err != nil {
						a.mu.Lock()
						a.setToastLocked("Key error: "+err.Error(), true)
						a.mu.Unlock()
					} else {
						a.mu.Lock()
						a.setToastLocked("Verified & saved "+prov+" API key!", false)
						a.mu.Unlock()
					}
				})
			} else {
				a.setToastLocked("Usage: :keys <gemini|anthropic|openai> <API_KEY> (or run `tawl setup`)", true)
			}
		case cmd == "archive":
			sid := a.activeID
			if sid != "" {
				a.scheduleAsync(func() {
					if a.cli != nil {
						if err := a.cli.Archive(context.Background(), sid); err != nil {
							a.mu.Lock()
							a.setToastLocked(err.Error(), true)
							a.mu.Unlock()
						}
					}
				})
			}
		case cmd == "compact":
			sid := a.activeID
			if sid != "" {
				a.scheduleAsync(func() {
					if a.cli != nil {
						_ = a.cli.Compact(context.Background(), sid, "")
					}
				})
				a.setToastLocked("Compacting "+sid+"...", false)
			}
		case cmd == "resume":
			sid := a.activeID
			if sid != "" {
				a.scheduleAsync(func() {
					if a.cli != nil {
						_ = a.cli.Resume(context.Background(), sid)
					}
				})
			}
		case cmd == "cancel" || cmd == "stop":
			sid := a.activeID
			if sid != "" {
				a.scheduleAsync(func() {
					if a.cli != nil {
						_ = a.cli.Cancel(context.Background(), sid)
					}
				})
			}
		default:
			if cmd != "" {
				a.setToastLocked("Unknown command :"+cmd+" (press ? for help)", true)
			}
		}
	}
	return false
}

// --- ANSI-Safe Visual Cell Layout Helpers ---

func runeCellWidth(r rune) int {
	if r < 32 || (r >= 0x7f && r < 0xa0) {
		return 0
	}
	// Wide CJK & fullwidth/emoji ranges
	if (r >= 0x1100 && r <= 0x115F) ||
		(r >= 0x2E80 && r <= 0xA4CF && r != 0x303F) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0x1F300 && r <= 0x1FAFF) {
		return 2
	}
	return 1
}

// fitANSICells truncates or right-pads an ANSI-styled string to an exact visual column width.
func fitANSICells(s string, width int) string {
	if width <= 0 {
		return ""
	}
	var out strings.Builder
	vis := 0
	i := 0
	sawANSI := false
	for i < len(s) {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			sawANSI = true
			j := i + 2
			for j < len(s) && !((s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= 'a' && s[j] <= 'z')) {
				j++
			}
			if j < len(s) {
				j++
			}
			out.WriteString(s[i:j])
			i = j
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		w := runeCellWidth(r)
		if vis+w > width {
			break
		}
		out.WriteRune(r)
		vis += w
		i += sz
	}
	if sawANSI {
		out.WriteString(ansiReset)
	}
	if vis < width {
		out.WriteString(strings.Repeat(" ", width-vis))
	}
	return out.String()
}

func wrapPlainWidth(s string, width int) []string {
	if width < 8 {
		width = 8
	}
	cellLen := func(str string) int {
		n := 0
		for _, r := range str {
			n += runeCellWidth(r)
		}
		return n
	}
	var out []string
	for _, raw := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		raw = strings.ReplaceAll(raw, "\t", "  ")
		if raw == "" {
			out = append(out, "")
			continue
		}
		// Preserve leading indentation
		leadSpaces := len(raw) - len(strings.TrimLeft(raw, " "))
		if leadSpaces > width/2 {
			leadSpaces = 0
		}
		prefix := strings.Repeat(" ", leadSpaces)
		words := strings.Fields(raw)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}

		cur := prefix
		curW := leadSpaces
		for _, word := range words {
			wLen := cellLen(word)
			// Hard-break words longer than line width (e.g. long paths/URLs)
			if wLen > width-leadSpaces {
				if curW > leadSpaces {
					out = append(out, cur)
					cur = prefix
					curW = leadSpaces
				}
				var chunk strings.Builder
				chunk.WriteString(prefix)
				chunkW := leadSpaces
				for _, r := range word {
					rw := runeCellWidth(r)
					if chunkW+rw > width {
						out = append(out, chunk.String())
						chunk.Reset()
						chunk.WriteString(prefix)
						chunkW = leadSpaces
					}
					chunk.WriteRune(r)
					chunkW += rw
				}
				cur = chunk.String()
				curW = chunkW
				continue
			}

			sep := ""
			sepW := 0
			if curW > leadSpaces {
				sep = " "
				sepW = 1
			}
			if curW+sepW+wLen > width {
				out = append(out, cur)
				cur = prefix + word
				curW = leadSpaces + wLen
			} else {
				cur += sep + word
				curW += sepW + wLen
			}
		}
		if cur != "" {
			out = append(out, cur)
		}
	}
	return out
}

func formatMarkdownForTUI(raw string, width int) []string {
	if width < 16 {
		width = 16
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var out []string
	inCode := false
	var tableRows [][]string

	flushTable := func() {
		if len(tableRows) == 0 {
			return
		}
		cols := 0
		for _, r := range tableRows {
			if len(r) > cols {
				cols = len(r)
			}
		}
		colW := make([]int, cols)
		var dataRows [][]string
		for idx, r := range tableRows {
			if idx == 1 && len(r) > 0 && strings.Trim(r[0], ":- ") == "" {
				continue // GFM separator row
			}
			dataRows = append(dataRows, r)
			for c := 0; c < len(r); c++ {
				if len(r[c]) > colW[c] {
					colW[c] = len(r[c])
				}
			}
		}
		maxPerCol := (width - (cols * 3)) / maxInt(1, cols)
		if maxPerCol < 8 {
			maxPerCol = 8
		}
		for c := range colW {
			if colW[c] > maxPerCol {
				colW[c] = maxPerCol
			}
		}
		for rIdx, r := range dataRows {
			var sb strings.Builder
			sb.WriteString("  ")
			for c := 0; c < cols; c++ {
				val := ""
				if c < len(r) {
					val = strings.ReplaceAll(r[c], "**", "")
					val = strings.ReplaceAll(val, "`", "")
				}
				cell := fitANSICells(val, colW[c])
				if rIdx == 0 {
					sb.WriteString(ansiBold + cell + ansiReset)
				} else {
					sb.WriteString(cell)
				}
				if c+1 < cols {
					sb.WriteString(ansiFgMuted + " │ " + ansiReset)
				}
			}
			out = append(out, sb.String())
			if rIdx == 0 && len(dataRows) > 1 {
				var sep strings.Builder
				sep.WriteString("  " + ansiFgMuted)
				for c := 0; c < cols; c++ {
					sep.WriteString(strings.Repeat("─", colW[c]))
					if c+1 < cols {
						sep.WriteString("─┼─")
					}
				}
				sep.WriteString(ansiReset)
				out = append(out, sep.String())
			}
		}
		tableRows = nil
	}

	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "```") {
			flushTable()
			inCode = !inCode
			if inCode {
				lang := strings.TrimSpace(strings.TrimPrefix(trimmed, "```"))
				if lang != "" {
					out = append(out, ansiFgMuted+"  ┌── "+lang+" ──"+ansiReset)
				}
			} else {
				out = append(out, ansiFgMuted+"  └────────"+ansiReset)
			}
			continue
		}
		if inCode {
			for _, w := range wrapPlainWidth(ln, width-6) {
				out = append(out, ansiFgMuted+"  │ "+ansiReset+ansiCyan+w+ansiReset)
			}
			continue
		}
		if strings.HasPrefix(trimmed, "|") && strings.HasSuffix(trimmed, "|") {
			rawCells := strings.Split(strings.Trim(trimmed, "|"), "|")
			row := make([]string, len(rawCells))
			for i, c := range rawCells {
				row[i] = strings.TrimSpace(c)
			}
			tableRows = append(tableRows, row)
			continue
		}
		flushTable()

		if trimmed == "" {
			out = append(out, "")
			continue
		}
		if trimmed == "---" || trimmed == "***" {
			out = append(out, "  "+ansiFgMuted+strings.Repeat("─", minInt(width-4, 48))+ansiReset)
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			h := strings.TrimLeft(trimmed, "# ")
			h = strings.ReplaceAll(h, "**", "")
			out = append(out, "  "+ansiBold+ansiAccent+h+ansiReset)
			continue
		}

		// Clean inline **bold** and `code` markers lightly while wrapping
		indent := len(ln) - len(strings.TrimLeft(ln, " "))
		bullet := ""
		body := trimmed
		if strings.HasPrefix(body, "* ") || strings.HasPrefix(body, "- ") {
			if indent >= 2 {
				bullet = "    ◦ "
			} else {
				bullet = "  • "
			}
			body = strings.TrimSpace(body[2:])
		}
		clean := strings.ReplaceAll(body, "**", "")
		wrapped := wrapPlainWidth(clean, width-len(bullet)-3)
		for i, wl := range wrapped {
			if i == 0 && bullet != "" {
				out = append(out, ansiAccent+bullet+ansiReset+wl)
			} else if bullet != "" {
				out = append(out, strings.Repeat(" ", utf8.RuneCountInString(bullet))+wl)
			} else {
				out = append(out, "  "+wl)
			}
		}
	}
	flushTable()
	return out
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Render builds the complete full-screen split-pane frame matching the Web UI layout.
func (a *SplitApp) Render(cols, rows int) string {
	a.mu.Lock()
	defer a.mu.Unlock()

	if cols < 40 {
		cols = 40
	}
	if rows < 12 {
		rows = 12
	}

	if a.mode == ModeHelp {
		return a.renderHelpScreenLocked(cols, rows)
	}
	if a.mode == ModeModelPicker {
		return a.renderModelPickerLocked(cols, rows)
	}

	sideW := 0
	if a.showSidebar && cols >= 68 {
		sideW = 30
		if cols >= 120 {
			sideW = 34
		}
	}
	detW := 0
	if a.showDetails && cols >= 104 {
		detW = 34
		if cols >= 140 {
			detW = 38
		}
	}
	seps := 0
	if sideW > 0 {
		seps++
	}
	if detW > 0 {
		seps++
	}
	chatW := cols - sideW - detW - seps
	if chatW < 24 {
		detW = 0
		seps = 0
		if sideW > 0 {
			seps = 1
		}
		chatW = cols - sideW - seps
	}

	bodyRows := rows - 1 // bottom row = Vim status / command bar
	sideLines := a.renderSidebarPaneLocked(sideW, bodyRows)
	chatLines := a.renderChatPaneLocked(chatW, bodyRows)
	detLines := a.renderDetailsPaneLocked(detW, bodyRows)

	var out strings.Builder
	sepSide := ansiFgMuted + "│" + ansiReset
	if a.focus == FocusSidebar {
		sepSide = ansiAccent + "┃" + ansiReset
	}
	sepDet := ansiFgMuted + "│" + ansiReset
	if a.focus == FocusDetails {
		sepDet = ansiAccent + "┃" + ansiReset
	}

	for r := 0; r < bodyRows; r++ {
		var rowBuilder strings.Builder
		if sideW > 0 {
			rowBuilder.WriteString(fitANSICells(sideLines[r], sideW))
			rowBuilder.WriteString(sepSide)
		}
		if detW > 0 {
			rowBuilder.WriteString(fitANSICells(chatLines[r], chatW))
			rowBuilder.WriteString(sepDet)
			rowBuilder.WriteString(fitANSICells(detLines[r], detW-1))
		} else {
			rowBuilder.WriteString(fitANSICells(chatLines[r], chatW-1))
		}
		out.WriteString(rowBuilder.String())
		out.WriteString("\x1b[K\n")
	}
	out.WriteString(fitANSICells(a.renderStatusBarLocked(cols-1), cols-1))
	out.WriteString("\x1b[K")
	return out.String()
}

func (a *SplitApp) renderSidebarPaneLocked(w, h int) []string {
	if w <= 0 {
		return nil
	}
	lines := make([]string, 0, h)

	// Header + [+ Add session] [+ Add bot] buttons (matching Web UI!)
	hdrFocus := ""
	if a.focus == FocusSidebar {
		hdrFocus = ansiAccent + "● " + ansiReset
	}
	lines = append(lines, " "+hdrFocus+ansiBold+ansiAccent+"✶ TAWL"+ansiReset+ansiFgMuted+"  ([ hide)"+ansiReset)
	lines = append(lines, " "+ansiCyan+"[+n Session]"+ansiReset+" "+ansiAccent+"[+B Bot]"+ansiReset)
	if a.filterQuery != "" {
		lines = append(lines, " "+ansiYellow+"Filter: "+a.filterQuery+ansiReset)
	} else {
		lines = append(lines, " "+ansiFgMuted+strings.Repeat("─", maxInt(1, w-2))+ansiReset)
	}

	footerH := 3
	listH := h - len(lines) - footerH
	if listH < 2 {
		listH = 2
	}

	// Partition sessions into the exact 4 Web UI buckets: Pinned, Needs Attention, Running, Recent
	var filtered []store.SessionIndexRow
	q := strings.ToLower(strings.TrimSpace(a.filterQuery))
	for _, s := range a.sessions {
		if !a.showArchived && s.Archived {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(s.ID), q) && !strings.Contains(strings.ToLower(s.Title), q) {
			continue
		}
		filtered = append(filtered, s)
	}
	groups := store.GroupSessionsForSidebar(filtered)

	type navItem struct {
		line    string
		sessIdx int
	}
	var items []navItem
	curOrdIdx := 0

	appendGroup := func(label, color string, list []store.SessionIndexRow) {
		if len(list) == 0 && label != "RECENT" {
			return
		}
		if len(items) > 0 {
			items = append(items, navItem{line: "", sessIdx: -1})
		}
		items = append(items, navItem{
			line:    fmt.Sprintf(" %s%s (%d)%s", color, label, len(list), ansiReset),
			sessIdx: -1,
		})
		if len(list) == 0 {
			items = append(items, navItem{line: "  " + ansiFgMuted + "(none)" + ansiReset, sessIdx: -1})
			return
		}
		for _, r := range list {
			idx := curOrdIdx
			curOrdIdx++
			isCursor := a.focus == FocusSidebar && idx == a.sidebarCursor
			isActive := r.ID == a.activeID

			prefix := "  "
			if isCursor {
				prefix = ansiAccent + "▶ " + ansiReset
			} else if isActive {
				prefix = ansiGreen + "• " + ansiReset
			}

			dot := ""
			if r.Unread {
				dot = ansiAccent + "● " + ansiReset
			} else if r.ActiveStatus == "running" {
				dot = ansiGreen + "● " + ansiReset
			} else if r.ActiveStatus == "paused" {
				dot = ansiYellow + "⏸ " + ansiReset
			}

			title := r.Title
			if title == "" {
				title = r.ID
			}
			tag := ""
			if r.Kind == store.KindBot {
				tag = " [CoS]"
			} else if r.Kind == store.KindWorker {
				tag = " [wrk]"
			}

			row1 := prefix + dot + title + tag
			if isActive || isCursor {
				row1 = prefix + dot + ansiBold + title + ansiReset + ansiFgMuted + tag + ansiReset
			}
			if isCursor {
				row1 = ansiBgSel + fitANSICells(row1, w) + ansiReset
			}
			items = append(items, navItem{line: row1, sessIdx: idx})

			sub := fmt.Sprintf("    %s%s·%s%s", ansiFgMuted, r.Model, r.Effort, ansiReset)
			if isCursor {
				sub = ansiBgSel + fitANSICells(sub, w) + ansiReset
			}
			items = append(items, navItem{line: sub, sessIdx: idx})
		}
	}

	appendGroup("PINNED", ansiBold, groups.Pinned)
	appendGroup("NEEDS ATTENTION", ansiYellow, groups.NeedsAttention)
	appendGroup("RUNNING", ansiGreen, groups.Running)
	appendGroup("RECENT", ansiFgMuted, groups.Recent)
	if a.showArchived {
		var arch []store.SessionIndexRow
		for _, s := range filtered {
			if s.Archived {
				arch = append(arch, s)
			}
		}
		appendGroup("ARCHIVED", ansiFgMuted, arch)
	}

	// Keep highlighted session scrolled in view inside listH
	cursorLine := 0
	for i, it := range items {
		if it.sessIdx == a.sidebarCursor {
			cursorLine = i
			break
		}
	}
	start := 0
	if cursorLine >= listH-1 {
		start = cursorLine - (listH - 2)
	}
	if start+listH > len(items) && len(items) > listH {
		start = len(items) - listH
	}
	if start < 0 {
		start = 0
	}

	for i := 0; i < listH; i++ {
		pos := start + i
		if pos < len(items) {
			lines = append(lines, items[pos].line)
		} else {
			lines = append(lines, "")
		}
	}

	// Footer: daemon semaphores & spend (matching Web UI bottom-left strip!)
	lines = append(lines, " "+ansiFgMuted+strings.Repeat("─", maxInt(1, w-2))+ansiReset)
	lines = append(lines, fmt.Sprintf(" %sLLM %d/%d · Tools %d/%d%s",
		ansiFgMuted, a.status.ModelInFlight, a.status.ModelLimit, a.status.ToolInFlight, a.status.ToolLimit, ansiReset))
	webHint := ""
	if len(a.webURLs) > 0 {
		webHint = " · " + strings.TrimPrefix(a.webURLs[0], "http://")
	}
	lines = append(lines, fmt.Sprintf(" %s$%.3f%s%s", ansiAccent, a.status.TodaySpendUSD, ansiFgMuted+webHint, ansiReset))

	for len(lines) < h {
		lines = append(lines, "")
	}
	return lines[:h]
}

func (a *SplitApp) renderChatPaneLocked(w, h int) []string {
	lines := make([]string, 0, h)

	// 1. Top Bar (Title, Kind, State, Branch, [d] Details, [?] Help)
	title := a.activeID
	kind := ""
	statusBadge := ""
	branchBadge := ""
	if a.hasDetails {
		if a.details.Session.Title != "" {
			title = a.details.Session.Title
		}
		kind = fmt.Sprintf(" [%s]", a.details.Session.Kind)
		switch {
		case a.runActive || a.details.Session.ActiveStatus == "running":
			statusBadge = " " + ansiGreen + "● running" + ansiReset
		case a.details.Session.ActiveStatus == "paused":
			statusBadge = " " + ansiYellow + "⏸ paused (R resume)" + ansiReset
		case a.details.Session.IsSettled:
			statusBadge = " " + ansiFgMuted + "settled" + ansiReset
		}
		if a.details.Session.WorktreeBranch != "" {
			branchBadge = " " + ansiGreen + "🌿 " + a.details.Session.WorktreeBranch + ansiReset
		}
	}
	focusDot := ""
	if a.focus == FocusChat {
		focusDot = ansiAccent + "● " + ansiReset
	}
	topBar := fmt.Sprintf(" %s%s%s%s%s%s%s   %s[d Details] [? Help]%s",
		focusDot, ansiBold, title, ansiReset, ansiFgMuted+kind+ansiReset, statusBadge, branchBadge, ansiFgMuted, ansiReset)
	lines = append(lines, topBar)
	lines = append(lines, ansiFgMuted+strings.Repeat("─", w)+ansiReset)

	composerH := 5
	msgH := h - len(lines) - composerH
	if msgH < 3 {
		msgH = 3
	}

	// 2. Build scrollable transcript lines
	var chatStream []string
	innerW := maxInt(20, w-4)

	if !a.hasDetails || (len(a.details.Messages) == 0 && !a.runActive && len(a.details.Inbox.Queued) == 0) {
		chatStream = append(chatStream,
			"",
			"  "+ansiBold+ansiAccent+"✶ "+title+ansiReset,
			"  "+ansiFgMuted+"Press 'i' to type a message, 'h'/'l' to switch panes, 'j'/'k' to navigate, Ctrl+D to exit."+ansiReset,
		)
	} else {
		// Pair tool outputs onto tool calls cleanly (same logic as Web UI!)
		toolOut := map[string]struct {
			out   string
			isErr bool
		}{}
		for _, m := range a.details.Messages {
			if m.Role == "user" {
				for _, p := range m.Parts {
					if p.FunctionResponse != nil {
						o, _ := p.FunctionResponse.Response["output"].(string)
						if o == "" {
							o, _ = p.FunctionResponse.Response["error"].(string)
						}
						isErr, _ := p.FunctionResponse.Response["is_error"].(bool)
						toolOut[p.FunctionResponse.ID] = struct {
							out   string
							isErr bool
						}{out: o, isErr: isErr}
					}
				}
			}
		}

		type tuiTurnBlock struct {
			kind      string // "user" | "summary" | "model"
			runID     string
			userTexts []string
			thoughts  []string
			tools     []store.FunctionCall
			texts     []string
		}
		var blocks []tuiTurnBlock
		for _, m := range a.details.Messages {
			switch m.Role {
			case "compaction_summary":
				blocks = append(blocks, tuiTurnBlock{kind: "summary", runID: m.RunID})
			case "user":
				var uTexts []string
				for _, p := range m.Parts {
					if p.FunctionResponse == nil && strings.TrimSpace(p.Text) != "" {
						txt := p.Text
						if idx := strings.LastIndex(txt, "</memory_reloaded>"); idx >= 0 {
							txt = strings.TrimSpace(txt[idx+len("</memory_reloaded>"):])
						}
						if txt != "" {
							uTexts = append(uTexts, txt)
						}
					}
				}
				if len(uTexts) > 0 {
					blocks = append(blocks, tuiTurnBlock{kind: "user", runID: m.RunID, userTexts: uTexts})
				}
			case "model":
				var cur *tuiTurnBlock
				if len(blocks) > 0 && blocks[len(blocks)-1].kind == "model" && blocks[len(blocks)-1].runID == m.RunID {
					cur = &blocks[len(blocks)-1]
				} else {
					blocks = append(blocks, tuiTurnBlock{kind: "model", runID: m.RunID})
					cur = &blocks[len(blocks)-1]
				}
				for _, p := range m.Parts {
					if p.Thought && strings.TrimSpace(p.Text) != "" {
						cur.thoughts = append(cur.thoughts, strings.TrimSpace(p.Text))
					} else if p.FunctionCall != nil {
						cur.tools = append(cur.tools, *p.FunctionCall)
					} else if !p.Thought && strings.TrimSpace(p.Text) != "" {
						cur.texts = append(cur.texts, p.Text)
					}
				}
			}
		}

		pluralTUI := func(n int, s, pl string) string {
			if n == 1 {
				return fmt.Sprintf("1 %s", s)
			}
			return fmt.Sprintf("%d %s", n, pl)
		}

		for _, blk := range blocks {
			switch blk.kind {
			case "user":
				for _, ut := range blk.userTexts {
					chatStream = append(chatStream, "")
					for i, wl := range wrapPlainWidth(ut, innerW-6) {
						lbl := "       "
						if i == 0 {
							lbl = ansiBold + ansiAccent + "▶ You: " + ansiReset
						}
						chatStream = append(chatStream, lbl+ansiBold+wl+ansiReset)
					}
					if a.details.FailedRuns != nil {
						if errMsg := a.details.FailedRuns[blk.runID]; errMsg != "" {
							for _, el := range wrapPlainWidth("⚠ Turn failed: "+errMsg, innerW-4) {
								chatStream = append(chatStream, "  "+ansiRed+el+ansiReset)
							}
						}
					}
				}

			case "summary":
				chatStream = append(chatStream, "", "  "+ansiYellow+"[Compacted Context Summary]"+ansiReset)

			case "model":
				if len(blk.thoughts) > 0 || len(blk.tools) > 0 {
					if !a.expandTools {
						var reads, cmds, edits, workers, other, errs int
						for _, fc := range blk.tools {
							if res, ok := toolOut[fc.ID]; ok && res.isErr {
								errs++
							}
							switch fc.Name {
							case "read", "view_image":
								reads++
							case "bash":
								cmds++
							case "edit", "write":
								edits++
							case "session_create":
								workers++
							default:
								other++
							}
						}
						var sumParts []string
						if workers > 0 {
							sumParts = append(sumParts, pluralTUI(workers, "worker", "workers"))
						}
						if edits > 0 {
							sumParts = append(sumParts, pluralTUI(edits, "edit", "edits"))
						}
						if cmds > 0 {
							sumParts = append(sumParts, pluralTUI(cmds, "command", "commands"))
						}
						if reads > 0 {
							sumParts = append(sumParts, pluralTUI(reads, "read", "reads"))
						}
						if other > 0 {
							sumParts = append(sumParts, pluralTUI(other, "action", "actions"))
						}
						if len(blk.thoughts) > 0 {
							sumParts = append(sumParts, pluralTUI(len(blk.thoughts), "thought", "thoughts"))
						}
						errTag := ""
						if errs > 0 {
							errTag = fmt.Sprintf(" %s[%d err]%s", ansiRed, errs, ansiFgMuted)
						}
						chatStream = append(chatStream, fmt.Sprintf("  %s▸ Worked · %s%s  (z expand)%s",
							ansiFgMuted, strings.Join(sumParts, " · "), errTag, ansiReset))
					} else {
						chatStream = append(chatStream, fmt.Sprintf("  %s▾ Worked (z collapse)%s", ansiFgMuted, ansiReset))
						for _, th := range blk.thoughts {
							firstLine := strings.Split(th, "\n")[0]
							if len(firstLine) > innerW-18 {
								firstLine = firstLine[:innerW-18] + "…"
							}
							chatStream = append(chatStream, fmt.Sprintf("    %s◆ Thinking — %s%s", ansiFgMuted, firstLine, ansiReset))
							for _, tl := range wrapPlainWidth(th, innerW-8) {
								chatStream = append(chatStream, "      "+ansiFgMuted+tl+ansiReset)
							}
						}
						for _, fc := range blk.tools {
							sum := summarizeToolArgsTUI(fc.Name, string(fc.Args))
							res, hasRes := toolOut[fc.ID]
							mark := ansiAccent + "◌" + ansiReset
							if hasRes {
								if res.isErr {
									mark = ansiRed + "✗" + ansiReset
								} else {
									mark = ansiGreen + "✓" + ansiReset
								}
							}
							chatStream = append(chatStream, fmt.Sprintf("    %s %s%s%s %s%s%s",
								mark, ansiCyan, fc.Name, ansiReset, ansiFgMuted, sum, ansiReset))
							if hasRes && strings.TrimSpace(res.out) != "" {
								preview := res.out
								if len(preview) > 600 {
									preview = preview[:600] + "\n...[truncated]..."
								}
								for _, ol := range wrapPlainWidth(preview, innerW-10) {
									chatStream = append(chatStream, "        "+ansiFgMuted+ol+ansiReset)
								}
							}
						}
					}
				}
				for _, txt := range blk.texts {
					chatStream = append(chatStream, "")
					chatStream = append(chatStream, formatMarkdownForTUI(txt, innerW)...)
				}
			}
		}
	}

	// Live streaming block (condensed 1-line step ticker by default; press 'z' to expand live tool steps!)
	if a.runActive {
		chatStream = append(chatStream, "")
		elapsed := ""
		if !a.runStartedAt.IsZero() {
			sec := int(time.Since(a.runStartedAt).Seconds())
			if sec >= 0 {
				elapsed = fmt.Sprintf(" (%ds)", sec)
			}
		}
		st := a.liveStatus
		if st == "" {
			st = "Working..."
		}
		chatStream = append(chatStream, fmt.Sprintf("  %s✶ %s%s%s  %s[c Stop]%s", ansiAccent+ansiBold, st, elapsed, ansiReset, ansiFgMuted, ansiReset))
		if !a.expandTools {
			if len(a.liveTools) > 0 || strings.TrimSpace(a.liveThought) != "" {
				var reads, cmds, edits, other int
				for _, lt := range a.liveTools {
					switch lt.Name {
					case "read", "view_image":
						reads++
					case "bash":
						cmds++
					case "edit", "write":
						edits++
					default:
						other++
					}
				}
				var lp []string
				if edits > 0 {
					lp = append(lp, fmt.Sprintf("%d edit", edits))
				}
				if cmds > 0 {
					lp = append(lp, fmt.Sprintf("%d cmd", cmds))
				}
				if reads > 0 {
					lp = append(lp, fmt.Sprintf("%d read", reads))
				}
				if other > 0 {
					lp = append(lp, fmt.Sprintf("%d action", other))
				}
				if strings.TrimSpace(a.liveThought) != "" {
					lp = append(lp, "thinking")
				}
				chatStream = append(chatStream, fmt.Sprintf("    %s▸ Steps · %s  (z expand)%s", ansiFgMuted, strings.Join(lp, " · "), ansiReset))
			}
		} else {
			if strings.TrimSpace(a.liveThought) != "" {
				tLines := strings.Split(strings.TrimSpace(a.liveThought), "\n")
				last := strings.TrimSpace(tLines[len(tLines)-1])
				if len(last) > innerW-16 {
					last = last[:innerW-16] + "…"
				}
				chatStream = append(chatStream, fmt.Sprintf("    %s◆ Thinking — %s%s", ansiFgMuted, last, ansiReset))
			}
			for _, lt := range a.liveTools {
				indent := "    "
				roleTag := ""
				if lt.AgentRole != "" && lt.AgentRole != "root" {
					indent = "      ↳ "
					roleTag = "[" + lt.AgentRole + "] "
				}
				mark := ansiAccent + "◌" + ansiReset
				if lt.Status == "ok" {
					mark = ansiGreen + "✓" + ansiReset
				} else if lt.Status == "err" {
					mark = ansiRed + "✗" + ansiReset
				}
				dur := ""
				if lt.DurationMs > 0 {
					dur = fmt.Sprintf(" (%dms)", lt.DurationMs)
				}
				chatStream = append(chatStream, fmt.Sprintf("%s%s %s%s%s%s %s%s%s",
					indent, mark, ansiFgMuted+roleTag+ansiReset, ansiCyan, lt.Name, ansiReset, ansiFgMuted, lt.Summary+dur, ansiReset))
			}
		}
		if strings.TrimSpace(a.liveText) != "" {
			chatStream = append(chatStream, formatMarkdownForTUI(a.liveText, innerW)...)
		}
	}

	// Queued / Parked items (with ⚡ Steer hint!)
	if a.hasDetails {
		for _, q := range a.details.Inbox.Queued {
			if q.State == store.SubStateQueued {
				badge := "⏳ Queued"
				hint := " (press 's' to ⚡ Steer)"
				if q.DeliveryMode == store.DeliverySteer {
					badge = "⚡ Steered (next step)"
					hint = ""
				} else if q.DeliveryMode == store.DeliveryPark {
					badge = "📌 Parked note"
					hint = ""
				}
				chatStream = append(chatStream, fmt.Sprintf("  %s%s:%s %s%s", ansiYellow, badge, ansiReset, q.Content, ansiAccent+hint+ansiReset))
			}
		}
	}

	// Apply vertical scroll window
	maxScroll := maxInt(0, len(chatStream)-msgH)
	if a.chatScrollFromBottom > maxScroll {
		a.chatScrollFromBottom = maxScroll
	}
	end := len(chatStream) - a.chatScrollFromBottom
	start := maxInt(0, end-msgH)
	for i := 0; i < msgH; i++ {
		idx := start + i
		if idx < end {
			lines = append(lines, chatStream[idx])
		} else {
			lines = append(lines, "")
		}
	}

	// 3. Bottom Composer Box (Model + Effort left of Send, matching Web UI!)
	sepColor := ansiFgMuted
	if a.mode == ModeInsert {
		sepColor = ansiAccent
	}
	scrollTag := ""
	if a.chatScrollFromBottom > 0 {
		scrollTag = fmt.Sprintf(" ↑ scrolled +%d lines (G for bottom) ", a.chatScrollFromBottom)
	}
	lines = append(lines, sepColor+strings.Repeat("─", maxInt(1, w-len(scrollTag)))+ansiYellow+scrollTag+ansiReset)

	// Composer input lines (2 lines)
	draft := string(a.composerRunes)
	var compLines []string
	if a.mode == ModeInsert {
		before := string(a.composerRunes[:a.composerPos])
		after := string(a.composerRunes[a.composerPos:])
		withCur := before + "█" + after
		compLines = wrapPlainWidth(withCur, maxInt(12, w-5))
	} else if draft != "" {
		compLines = wrapPlainWidth(draft, maxInt(12, w-5))
	} else {
		compLines = []string{ansiFgMuted + "Press 'i' to reply (Enter send, Alt+Enter newline, Esc normal, ^D exit)..." + ansiReset}
	}
	if len(compLines) > 2 {
		compLines = compLines[len(compLines)-2:]
	}
	for i := 0; i < 2; i++ {
		pref := " > "
		if i > 0 {
			pref = "   "
		}
		if i < len(compLines) {
			lines = append(lines, pref+compLines[i])
		} else {
			lines = append(lines, "")
		}
	}

	// Model / Context + Effort + Send bar (mirrors Web UI composer bar!)
	mdlLabel := a.details.Config.Model
	ctxK := ""
	if a.details.ContextWindow > 0 {
		ctxK = fmt.Sprintf(" %dk", (a.details.ContextWindow+500)/1000)
	}
	effLabel := a.details.Config.Effort
	sendLbl := "Send ↵"
	if a.insertModeSub == store.DeliverySteer {
		sendLbl = "⚡ Steer ↵"
	} else if a.insertModeSub == store.DeliveryPark {
		sendLbl = "📌 Park ↵"
	} else if a.runActive {
		sendLbl = "Queue ↵ (^S Steer)"
	}
	lines = append(lines, fmt.Sprintf(" %s[m Model: %s%s]%s  %s[e Effort: %s]%s   %s[^P Park]%s  %s[%s]%s",
		ansiCyan, mdlLabel, ctxK, ansiReset,
		ansiCyan, effLabel, ansiReset,
		ansiFgMuted, ansiReset,
		ansiBold+ansiAccent, sendLbl, ansiReset))
	lines = append(lines, "")

	return lines[:h]
}

func (a *SplitApp) renderDetailsPaneLocked(w, h int) []string {
	if w <= 0 {
		return nil
	}
	var all []string
	hdrDot := ""
	if a.focus == FocusDetails {
		hdrDot = ansiAccent + "● " + ansiReset
	}
	all = append(all, " "+hdrDot+ansiBold+"Session Details"+ansiReset+ansiFgMuted+" (d close)"+ansiReset)
	all = append(all, " "+ansiFgMuted+strings.Repeat("─", maxInt(1, w-2))+ansiReset)

	if a.hasDetails {
		d := a.details
		all = append(all, fmt.Sprintf(" %sID:%s %s", ansiBold, ansiReset, d.Session.ID))
		all = append(all, fmt.Sprintf(" %sPinned:%s %v (p) · %sUnread:%s %v (u)", ansiBold, ansiReset, d.Session.Pinned, ansiBold, ansiReset, d.Session.Unread))
		for _, dl := range wrapPlainWidth("Dir: "+d.Session.Cwd, w-2) {
			all = append(all, " "+ansiFgMuted+dl+ansiReset)
		}
		if d.SessionDBPath != "" {
			for _, sl := range wrapPlainWidth("DB: "+d.SessionDBPath, w-2) {
				all = append(all, " "+ansiFgMuted+sl+ansiReset)
			}
		}

		all = append(all, "", " "+ansiBold+ansiAccent+"USAGE"+ansiReset)
		all = append(all, fmt.Sprintf(" Runs: %d · Cost: $%.4f", d.Usage.TotalRuns, d.Usage.TotalCostUSD))
		all = append(all, fmt.Sprintf(" In/Out: %d / %d", d.Usage.InputTokens, d.Usage.OutputTokens))
		all = append(all, fmt.Sprintf(" Cache Read: %d", d.Usage.CachedTokens))

		all = append(all, "", " "+ansiBold+ansiAccent+"COMPACTION & LIMITS"+ansiReset)
		all = append(all, fmt.Sprintf(" Mode: %s (%d tok / %d%%)", d.Config.CompactMode, d.Config.CompactTokens, d.Config.CompactPercent))
		all = append(all, fmt.Sprintf(" %sEffective: %dk / %dk window%s", ansiAccent, d.EffectiveCompact/1000, (d.ContextWindow+500)/1000, ansiReset))
		all = append(all, fmt.Sprintf(" Reload: %v · Mem: %s", d.Config.ReloadPrompt, d.Config.MemoryFile))
		all = append(all, fmt.Sprintf(" Limits: depth=%d agents=%d leaf=%d", d.Config.MaxDepth, d.Config.MaxAgents, d.Config.MaxLeafTools))
		all = append(all, fmt.Sprintf(" Rounds: %d · Timeout: %ds", d.Config.MaxToolRounds, d.Config.ProviderTimeoutSec))

		all = append(all, "", fmt.Sprintf(" %s%sINBOX%s (ans:%d deliv:%d)", ansiBold, ansiAccent, ansiReset, len(d.Inbox.AnsweredRequests), len(d.Inbox.DeliveredMessages)))
		for i, req := range d.Inbox.AnsweredRequests {
			if i >= 3 {
				break
			}
			all = append(all, fmt.Sprintf(" • #%d [%s] %s", req.ID, req.State, req.Content))
		}

		all = append(all, "", fmt.Sprintf(" %s%sSCHEDULES (%d)%s", ansiBold, ansiAccent, len(d.Schedules), ansiReset))
		for _, sc := range d.Schedules {
			all = append(all, fmt.Sprintf(" • %s (%ds -> %s)", sc.Name, sc.EverySec, sc.TargetMode))
		}
	}

	if a.detailsScroll >= len(all) {
		a.detailsScroll = maxInt(0, len(all)-1)
	}
	out := make([]string, 0, h)
	for i := 0; i < h; i++ {
		idx := a.detailsScroll + i
		if idx < len(all) {
			out = append(out, all[idx])
		} else {
			out = append(out, "")
		}
	}
	return out
}

func (a *SplitApp) renderStatusBarLocked(cols int) string {
	if a.mode == ModePrompt {
		before := string(a.promptRunes[:a.promptPos])
		after := string(a.promptRunes[a.promptPos:])
		return ansiBgBar + " " + ansiBold + ansiAccent + a.promptLabel + ansiReset + ansiBgBar + before + "█" + after + ansiReset
	}

	focusName := "CHAT"
	if a.focus == FocusSidebar {
		focusName = "SESSIONS"
	} else if a.focus == FocusDetails {
		focusName = "DETAILS"
	}

	modeBadge := fmt.Sprintf("%s -- %s [%s] -- %s", ansiBgModeN+ansiBold, a.mode, focusName, ansiReset)
	if a.mode == ModeInsert {
		sub := ""
		if a.insertModeSub == store.DeliverySteer {
			sub = ":STEER"
		} else if a.insertModeSub == store.DeliveryPark {
			sub = ":PARK"
		}
		modeBadge = fmt.Sprintf("%s -- INSERT%s -- %s", ansiBgModeI+ansiBold, sub, ansiReset)
	}

	if a.toastMsg != "" && time.Now().Before(a.toastExpiresAt) {
		c := ansiGreen
		if a.toastIsErr {
			c = ansiRed
		}
		return modeBadge + " " + c + a.toastMsg + ansiReset
	}

	if a.mode == ModeInsert {
		return modeBadge + ansiFgMuted + " Enter send · Alt+Enter newline · ^S steer · ^P park · ^W/^U edit · Esc normal · ^D exit" + ansiReset
	}
	if a.focus == FocusSidebar {
		return modeBadge + ansiFgMuted + " j/k move · Enter/l open · i chat · n new · B bot · p pin · r rename · x archive · / filter · ^D exit" + ansiReset
	}
	return modeBadge + ansiFgMuted + " h/l panes · j/k/J/K/gg/G scroll · i insert · s steer · m/e model · z expand · d details · ? help · ^D exit" + ansiReset
}

func (a *SplitApp) renderModelPickerLocked(cols, rows int) string {
	var lines []string
	lines = append(lines, "", "  "+ansiBold+ansiAccent+"✶ Select Model (j/k move, Enter select, Esc cancel)"+ansiReset, "")
	for i, m := range a.models {
		cur := "   "
		if i == a.modelCursor {
			cur = ansiAccent + " ▶ " + ansiReset
		}
		ready := ansiGreen + "ready" + ansiReset
		if !m.Available {
			ready = ansiYellow + "key needed" + ansiReset
		}
		ln := fmt.Sprintf("%s%-28s  %-10s  %5dk  [%s]  %s", cur, m.ID, m.Provider, (m.ContextWindow+500)/1000, ready, m.Label)
		if i == a.modelCursor {
			ln = ansiBgSel + fitANSICells(ln, cols-2) + ansiReset
		}
		lines = append(lines, ln)
	}
	for len(lines) < rows-1 {
		lines = append(lines, "")
	}
	lines = append(lines[:rows-1], fitANSICells(a.renderStatusBarLocked(cols), cols))
	return strings.Join(lines, "\n")
}

func (a *SplitApp) renderHelpScreenLocked(cols, rows int) string {
	help := []string{
		"",
		"  " + ansiBold + ansiAccent + "✶ TAWL Split-Pane Vim Keybindings (Press ? or Esc to close)" + ansiReset,
		"  " + ansiFgMuted + strings.Repeat("─", minInt(cols-4, 68)) + ansiReset,
		"  " + ansiBold + "Global & Panes" + ansiReset,
		"    Ctrl+D / q / :q      Exit TUI cleanly (tawl.service & Web UI stay running)",
		"    h / l / Tab          Move focus across Sessions Sidebar <-> Chat <-> Details",
		"    [  or  d             Toggle Left Sidebar ([) / Toggle Right Details Drawer (d)",
		"",
		"  " + ansiBold + "Vim Navigation (Sessions Sidebar & Chat)" + ansiReset,
		"    j / k                Move down / up (sessions in Sidebar; scroll lines in Chat)",
		"    J / K  (or ^F / ^B)  Half-page down / up",
		"    gg / G               Jump to top / Jump to live bottom",
		"    z                    Expand / collapse full tool I/O & Thinking blocks",
		"    /                    Live filter sessions in Sidebar",
		"",
		"  " + ansiBold + "Actions & Messaging" + ansiReset,
		"    i / a / Enter        Enter INSERT mode in composer (Enter opens session in Sidebar)",
		"    s                    ⚡ Steer active turn (promotes queued msg or opens Steer insert)",
		"    P                    📌 Park non-starting note (0 wake tokens)",
		"    m / e                Select Model (m) / Cycle Reasoning Effort (e)",
		"    n / w / B            + Add session (n) · + Add worktree (w) · + Add bot wizard (B)",
		"    p / u / r / x        Pin/Unpin (p) · Mark unread (u) · Rename (r) · Archive settled (x)",
		"    c / R / C            Stop active run (c) · Resume paused (R) · Compact now (C)",
		"    :                    Command bar (:new, :bot, :keys <prov> <key>, :compact, :archive, :q)",
	}
	for len(help) < rows-1 {
		help = append(help, "")
	}
	out := make([]string, rows)
	for i := 0; i < rows-1; i++ {
		out[i] = fitANSICells(help[i], cols)
	}
	out[rows-1] = fitANSICells(a.renderStatusBarLocked(cols), cols)
	return strings.Join(out, "\n")
}

// --- Raw TTY Event Loop & Live Daemon Sync ---

func readRawKeys(in *os.File, stop <-chan struct{}, out chan<- KeyEvent) {
	byteCh := make(chan byte, 512)
	go func() {
		defer close(byteCh)
		buf := make([]byte, 64)
		for {
			n, err := in.Read(buf)
			for i := 0; i < n; i++ {
				select {
				case byteCh <- buf[i]:
				case <-stop:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	nextByteTimeout := func(d time.Duration) (byte, bool) {
		select {
		case b, ok := <-byteCh:
			return b, ok
		case <-time.After(d):
			return 0, false
		case <-stop:
			return 0, false
		}
	}

	for {
		var b byte
		var ok bool
		select {
		case b, ok = <-byteCh:
			if !ok {
				select {
				case out <- KeyEvent{Kind: KeyCtrlD}:
				case <-stop:
				}
				return
			}
		case <-stop:
			return
		}

		if b == 0x1b {
			b2, ok2 := nextByteTimeout(25 * time.Millisecond)
			if !ok2 {
				out <- KeyEvent{Kind: KeyEsc}
				continue
			}
			if b2 == '\r' || b2 == '\n' {
				out <- KeyEvent{Kind: KeyAltEnter}
				continue
			}
			if b2 == '[' {
				b3, ok3 := nextByteTimeout(25 * time.Millisecond)
				if !ok3 {
					continue
				}
				if b3 == '<' {
					var seq strings.Builder
					for {
						bx, okx := nextByteTimeout(25 * time.Millisecond)
						if !okx || bx == 'M' || bx == 'm' {
							break
						}
						seq.WriteByte(bx)
					}
					s := seq.String()
					if strings.HasPrefix(s, "64;") {
						out <- KeyEvent{Kind: KeyWheelUp}
					} else if strings.HasPrefix(s, "65;") {
						out <- KeyEvent{Kind: KeyWheelDown}
					}
					continue
				}
				switch b3 {
				case 'A':
					out <- KeyEvent{Kind: KeyUp}
				case 'B':
					out <- KeyEvent{Kind: KeyDown}
				case 'C':
					out <- KeyEvent{Kind: KeyRight}
				case 'D':
					out <- KeyEvent{Kind: KeyLeft}
				case 'Z':
					out <- KeyEvent{Kind: KeyBacktab}
				case 'H':
					out <- KeyEvent{Kind: KeyHome}
				case 'F':
					out <- KeyEvent{Kind: KeyEnd}
				case '1', '3', '4', '5', '6':
					if b4, ok4 := nextByteTimeout(25 * time.Millisecond); ok4 && b4 == '~' {
						switch b3 {
						case '1':
							out <- KeyEvent{Kind: KeyHome}
						case '3':
							out <- KeyEvent{Kind: KeyDelete}
						case '4':
							out <- KeyEvent{Kind: KeyEnd}
						case '5':
							out <- KeyEvent{Kind: KeyPgUp}
						case '6':
							out <- KeyEvent{Kind: KeyPgDn}
						}
					}
				}
			}
			continue
		}

		switch b {
		case 0x04:
			out <- KeyEvent{Kind: KeyCtrlD}
		case 0x03:
			out <- KeyEvent{Kind: KeyCtrlC}
		case '\r', '\n':
			out <- KeyEvent{Kind: KeyEnter}
		case '\t':
			out <- KeyEvent{Kind: KeyTab}
		case 0x7f, 0x08:
			out <- KeyEvent{Kind: KeyBackspace}
		case 0x06:
			out <- KeyEvent{Kind: KeyCtrlF}
		case 0x02:
			out <- KeyEvent{Kind: KeyCtrlB}
		case 0x15:
			out <- KeyEvent{Kind: KeyCtrlU}
		case 0x17:
			out <- KeyEvent{Kind: KeyCtrlW}
		case 0x13:
			out <- KeyEvent{Kind: KeyCtrlS}
		case 0x10:
			out <- KeyEvent{Kind: KeyCtrlP}
		case 0x01:
			out <- KeyEvent{Kind: KeyCtrlA}
		case 0x05:
			out <- KeyEvent{Kind: KeyCtrlE}
		case 0x0c: // Ctrl+L -> focus right pane
			out <- KeyEvent{Kind: KeyRight}
		default:
			if b < 0x80 {
				if b >= 32 {
					out <- KeyEvent{Kind: KeyRune, Rune: rune(b)}
				}
			} else {
				utfBuf := []byte{b}
				for !utf8.FullRune(utfBuf) && len(utfBuf) < 4 {
					bx, okx := nextByteTimeout(25 * time.Millisecond)
					if !okx {
						break
					}
					utfBuf = append(utfBuf, bx)
				}
				r, _ := utf8.DecodeRune(utfBuf)
				if r != utf8.RuneError && r >= 32 {
					out <- KeyEvent{Kind: KeyRune, Rune: r}
				}
			}
		}
	}
}

func RunSplitScreenTUI(ctx context.Context, cli *api.Client, opts SyncedTUIOptions, inFile, outFile *os.File) error {
	cwd := opts.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}

	// If zero providers are ready on first launch, run the clean interactive key setup wizard BEFORE entering raw mode!
	if !opts.SkipSetupWizard {
		if provs, perr := cli.ListProviders(ctx); perr == nil {
			anyReady := false
			for _, p := range provs {
				if p.Configured {
					anyReady = true
					break
				}
			}
			if !anyReady {
				_, _ = fmt.Fprintf(outFile, "\n%sWelcome to TAWL! Let's connect a model provider first:%s\n", ansiYellow, ansiReset)
				_ = RunSetupWizard(ctx, cli, inFile, outFile)
			}
		}
	}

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
	} else if len(sessions) > 0 {
		g := store.GroupSessionsForSidebar(sessions)
		switch {
		case len(g.Pinned) > 0:
			targetID = g.Pinned[0].ID
		case len(g.NeedsAttention) > 0:
			targetID = g.NeedsAttention[0].ID
		case len(g.Running) > 0:
			targetID = g.Running[0].ID
		case len(g.Recent) > 0:
			targetID = g.Recent[0].ID
		default:
			targetID = sessions[0].ID
		}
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

	app := NewSplitAppWithOptions(cwd, opts.WebURLs, opts.HideSidebar)
	app.cli = cli

	st, _ := cli.Status(ctx)
	models, _ := cli.ListModels(ctx)
	tmpls, _ := cli.ListTemplates(ctx)
	app.SetSnapshot(sessions, st, models, tmpls)
	if det, ierr := cli.InspectSession(ctx, targetID, 120); ierr == nil {
		app.SetActiveDetails(det, true)
	}

	// Enter raw terminal mode + alternate screen + mouse wheel support (guaranteed restore on exit!)
	oldState, err := term.MakeRaw(int(inFile.Fd()))
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.WriteString(outFile, ansiMouseOff+ansiShowCur+ansiAltExit)
		_ = term.Restore(int(inFile.Fd()), oldState)
		_, _ = fmt.Fprintf(outFile, "%sDetached from TAWL TUI — tawl.service & Web UI remain running.%s\n", ansiDim, ansiReset)
	}()
	_, _ = io.WriteString(outFile, ansiAltEnter+ansiHideCur+ansiMouseOn)

	redrawCh := make(chan struct{}, 1)
	triggerRedraw := func() {
		select {
		case redrawCh <- struct{}{}:
		default:
		}
	}

	refreshAll := func(syncCur bool) {
		app.mu.Lock()
		incArch := app.showArchived
		aid := app.activeID
		app.mu.Unlock()

		sList, _ := cli.ListSessions(ctx, incArch)
		stNow, _ := cli.Status(ctx)
		mdls, _ := cli.ListModels(ctx)
		app.SetSnapshot(sList, stNow, mdls, nil)
		if aid != "" {
			if det, derr := cli.InspectSession(ctx, aid, 120); derr == nil {
				app.SetActiveDetails(det, syncCur)
			}
		}
		triggerRedraw()
	}

	app.onAsync = func(fn func()) {
		go func() {
			fn()
			refreshAll(false)
		}()
	}

	// Maintain live SSE stream attached to whichever session is currently active!
	uiCtx, cancelUI := context.WithCancel(ctx)
	defer cancelUI()

	go func() {
		var curStreamID string
		var cancelStream context.CancelFunc
		checkTick := time.NewTicker(150 * time.Millisecond)
		defer checkTick.Stop()
		defer func() {
			if cancelStream != nil {
				cancelStream()
			}
		}()

		for {
			select {
			case <-uiCtx.Done():
				return
			case <-checkTick.C:
				app.mu.Lock()
				wantID := app.activeID
				app.mu.Unlock()
				if wantID != "" && wantID != curStreamID {
					if cancelStream != nil {
						cancelStream()
					}
					curStreamID = wantID
					if det, derr := cli.InspectSession(uiCtx, wantID, 120); derr == nil {
						app.SetActiveDetails(det, false)
						triggerRedraw()
					}
					sCtx, sCancel := context.WithCancel(uiCtx)
					cancelStream = sCancel
					go func(sid string, streamCtx context.Context) {
						for streamCtx.Err() == nil {
							_ = cli.StreamEvents(streamCtx, sid, func(ev engine.Event) {
								if app.ApplySSE(ev) {
									if det, derr := cli.InspectSession(streamCtx, sid, 120); derr == nil {
										app.SetActiveDetails(det, false)
									}
									if sList, lerr := cli.ListSessions(streamCtx, false); lerr == nil {
										stNow, _ := cli.Status(streamCtx)
										app.SetSnapshot(sList, stNow, nil, nil)
									}
								}
								triggerRedraw()
							})
							time.Sleep(250 * time.Millisecond)
						}
					}(wantID, sCtx)
				}
			}
		}
	}()

	// Background 2s poll so sessions created/updated in Web UI or spawned by CoS appear automatically in Sidebar!
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-uiCtx.Done():
				return
			case <-t.C:
				app.mu.Lock()
				incArch := app.showArchived
				running := app.runActive
				app.mu.Unlock()
				if sList, lerr := cli.ListSessions(uiCtx, incArch); lerr == nil {
					stNow, _ := cli.Status(uiCtx)
					app.SetSnapshot(sList, stNow, nil, nil)
					triggerRedraw()
				} else if running {
					triggerRedraw()
				}
			}
		}
	}()

	sigWinch := make(chan os.Signal, 1)
	signal.Notify(sigWinch, syscall.SIGWINCH)
	defer signal.Stop(sigWinch)
	go func() {
		for {
			select {
			case <-uiCtx.Done():
				return
			case <-sigWinch:
				triggerRedraw()
			}
		}
	}()

	drawNow := func() {
		cols, rows, err := term.GetSize(int(outFile.Fd()))
		if err != nil || cols < 20 || rows < 8 {
			cols, rows = 100, 30
		}
		frame := app.Render(cols, rows)
		// Convert \n -> \r\n for raw terminal mode inside DEC 2026 synchronized update!
		rawFrame := strings.ReplaceAll(frame, "\n", "\r\n")
		_, _ = io.WriteString(outFile, ansiSyncStart+ansiHome+rawFrame+ansiSyncEnd)
	}

	keyCh := make(chan KeyEvent, 64)
	stopKeys := make(chan struct{})
	defer close(stopKeys)
	go readRawKeys(inFile, stopKeys, keyCh)

	drawNow()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-redrawCh:
			drawNow()
		case k := <-keyCh:
			if app.HandleKey(k) {
				return nil
			}
			drawNow()
		}
	}
}
