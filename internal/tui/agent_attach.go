package tui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/termutil"
	"github.com/tchoi2/yoke/internal/workspace"
)

// ManagedAgentAttachOptions configures live streaming attach to a managed agent.
type ManagedAgentAttachOptions struct {
	Target              string
	Inline              bool
	KeepAwake           bool
	KeepAliveTTLSeconds int
	In                  io.Reader
	Out                 io.Writer
}

func safeTerm(s string) string {
	return termutil.SanitizeForTerminal(s)
}

func formatAgentPlacement(d store.AgentDetail) string {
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
		return fmt.Sprintf("remote:%s %s", safeTerm(drv), safeTerm(iso))
	}
	if iso != "" {
		return fmt.Sprintf("local %s", safeTerm(iso))
	}
	return "local"
}

func formatAgentDisplayName(a store.Agent) string {
	if strings.TrimSpace(a.Name) != "" && a.Name != a.ID {
		return fmt.Sprintf("%s (%s)", safeTerm(a.Name), safeTerm(a.ID))
	}
	return safeTerm(a.ID)
}

func formatDetachLine(a store.Agent) string {
	return fmt.Sprintf("Detached from %s; agent continues running in yoke serve", formatAgentDisplayName(a))
}

func formatManagedAgentStatusSummary(d store.AgentDetail, phase orchestrator.AgentLifecyclePhase, keepAlive bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Agent:     %s\n", formatAgentDisplayName(d.Agent))
	fmt.Fprintf(&b, "Placement: %s  Harness: %s  State: %s  Phase: %s  Cost: $%.4f\n",
		formatAgentPlacement(d), safeTerm(d.Agent.Harness), d.Agent.State, phase, d.Agent.TotalCostUSD)
	if d.Agent.ActiveSessionID != "" {
		fmt.Fprintf(&b, "Session:   %s\n", safeTerm(d.Agent.ActiveSessionID))
	}
	if d.Environment != nil {
		env := d.Environment
		fmt.Fprintf(&b, "Env:       kind=%s state=%s", safeTerm(env.Kind), safeTerm(env.State))
		if env.SandboxID != "" {
			fmt.Fprintf(&b, " sandbox=%s", safeTerm(env.SandboxID))
		}
		if env.LastSnapshotID != "" {
			fmt.Fprintf(&b, " snapshot=%s", safeTerm(env.LastSnapshotID))
		}
		b.WriteByte('\n')
		if env.LastError != "" {
			fmt.Fprintf(&b, "LastError: %s\n", safeTerm(env.LastError))
		}
	}
	if d.Agent.Blocked {
		fmt.Fprintf(&b, "Blocked:   %s\n", safeTerm(d.Agent.BlockedKind))
	}
	if keepAlive {
		b.WriteString("KeepAlive: on (TTL heartbeat lease active)\n")
	} else {
		b.WriteString("KeepAlive: off (sleeps after configured idle_timeout)\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func formatManagedAgentDiff(rep workspace.DiffReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Workspace: %s  Base: %s  Candidate: %s  Blocked: %v\n",
		safeTerm(rep.WorkspaceID), safeTerm(rep.BaseSnapshotID), safeTerm(rep.CandidateSnapshotID), rep.Blocked)
	if len(rep.Changes) == 0 {
		b.WriteString("  (no changes)\n")
	} else {
		for _, ch := range rep.Changes {
			switch ch.Action {
			case "add":
				fmt.Fprintf(&b, "  A  %s\n", safeTerm(ch.Path))
			case "modify":
				fmt.Fprintf(&b, "  M  %s\n", safeTerm(ch.Path))
			case "delete":
				fmt.Fprintf(&b, "  D  %s\n", safeTerm(ch.Path))
			case "rename":
				fmt.Fprintf(&b, "  R  %s -> %s\n", safeTerm(ch.OldPath), safeTerm(ch.Path))
			default:
				fmt.Fprintf(&b, "  %s  %s\n", safeTerm(ch.Action), safeTerm(ch.Path))
			}
		}
	}
	for _, v := range rep.Violations {
		fmt.Fprintf(&b, "  VIOLATION [%s] %s %s %s\n", safeTerm(v.Policy), safeTerm(v.Action), safeTerm(v.Path), safeTerm(v.Detail))
	}
	if rep.Patch != "" {
		b.WriteByte('\n')
		b.WriteString(safeTerm(rep.Patch))
		if !strings.HasSuffix(rep.Patch, "\n") {
			b.WriteByte('\n')
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// keepAliveController owns an optional daemon-backed TTL heartbeat keep-awake lease for one attach session.
type keepAliveController struct {
	cli     *api.Client
	agentID string
	ttlSec  int

	mu      sync.Mutex
	active  bool
	leaseID string
	cancel  context.CancelFunc
	doneCh  chan struct{}
}

func newKeepAliveController(cli *api.Client, agentID string, ttlSec int) *keepAliveController {
	if ttlSec <= 0 {
		ttlSec = orchestrator.DefaultKeepAliveTTLSeconds
	}
	return &keepAliveController{
		cli:     cli,
		agentID: agentID,
		ttlSec:  ttlSec,
	}
}

func (k *keepAliveController) Active() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.active
}

func (k *keepAliveController) Enable(parentCtx context.Context) (orchestrator.KeepAliveLease, error) {
	k.mu.Lock()
	if k.active && k.leaseID != "" {
		lid := k.leaseID
		k.mu.Unlock()
		return k.cli.HeartbeatAgentKeepAlive(parentCtx, k.agentID, api.KeepAliveRequest{
			LeaseID:    lid,
			Owner:      "tui-attach",
			TTLSeconds: k.ttlSec,
		})
	}
	k.mu.Unlock()

	lease, err := k.cli.HeartbeatAgentKeepAlive(parentCtx, k.agentID, api.KeepAliveRequest{
		Owner:      "tui-attach",
		TTLSeconds: k.ttlSec,
	})
	if err != nil {
		return orchestrator.KeepAliveLease{}, err
	}

	hbCtx, cancel := context.WithCancel(parentCtx)
	doneCh := make(chan struct{})
	k.mu.Lock()
	k.active = true
	k.leaseID = lease.LeaseID
	k.cancel = cancel
	k.doneCh = doneCh
	ttl := lease.TTLSeconds
	if ttl <= 0 {
		ttl = k.ttlSec
	}
	k.mu.Unlock()

	interval := time.Duration(ttl) * time.Second / 3
	if interval < 2*time.Second {
		interval = 2 * time.Second
	}
	go func(lid string) {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				reqCtx, reqCancel := context.WithTimeout(hbCtx, 5*time.Second)
				_, _ = k.cli.HeartbeatAgentKeepAlive(reqCtx, k.agentID, api.KeepAliveRequest{
					LeaseID:    lid,
					Owner:      "tui-attach",
					TTLSeconds: ttl,
				})
				reqCancel()
			}
		}
	}(lease.LeaseID)

	return lease, nil
}

func (k *keepAliveController) Disable() {
	k.mu.Lock()
	cancel := k.cancel
	done := k.doneCh
	lid := k.leaseID
	wasActive := k.active
	k.active = false
	k.leaseID = ""
	k.cancel = nil
	k.doneCh = nil
	k.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	if wasActive && lid != "" && k.cli != nil {
		relCtx, relCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = k.cli.ReleaseAgentKeepAlive(relCtx, k.agentID, lid)
		relCancel()
	}
}

type managedCommandOutcome struct {
	Output     string
	IsError    bool
	Detach     bool
	Retired    bool
	Refresh    bool
	ReloadLogs bool
}

const managedAttachHelpText = `Managed-agent attach commands:
  /status               Show agent, placement, sandbox, snapshot, cost, and error summary
  /diff                 Show read-only verified snapshot diff + patch
  /promote [branch]     Promote verified snapshot to host git branch (exact canonical ID)
  /rewind [turn:N|undo] Open rewind picker or rewind Code/Conversation/Both (Normal: u or Esc Esc)
  /steer <msg>          Steer active turn at next tool boundary
  /interrupt | /cancel  Interrupt active turn
  /keepalive [on|off]   Toggle TTL heartbeat keep-awake lease
  /retire               Retire agent and exit attach
  /detach | /quit       Detach safely (agent keeps running in yoke serve)
  !<cmd>                Run a one-shot command in the remote sandbox (sanitized; never steers)
  /help                 Show this help
Tip: typing + Enter while a turn is busy steers at the next tool boundary; !<cmd> runs an independent sandbox exec.`

func executeManagedAgentLine(
	ctx context.Context,
	cli *api.Client,
	detail store.AgentDetail,
	phase orchestrator.AgentLifecyclePhase,
	busy bool,
	expectedTurn int,
	ka *keepAliveController,
	rawLine string,
) managedCommandOutcome {
	line := strings.TrimSpace(rawLine)
	if line == "" {
		return managedCommandOutcome{}
	}

	aid := detail.Agent.ID

	// !<cmd> runs a separate daemon POST /v1/agents/{id}/exec call (using the exact canonical
	// agent ID) with sanitized output; it is NEVER a steer and does not interrupt active turns.
	if strings.HasPrefix(line, "!") {
		cmdStr := strings.TrimSpace(strings.TrimPrefix(line, "!"))
		if cmdStr == "" {
			return managedCommandOutcome{Output: "Usage: !<command>", IsError: true}
		}
		res, err := cli.ExecAgent(ctx, aid, orchestrator.ExecAgentRequest{
			Actor:   "tui",
			Command: cmdStr,
		})
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return managedCommandOutcome{Output: "Exec cancelled: $ " + safeTerm(cmdStr), IsError: true}
			}
			return managedCommandOutcome{Output: "Exec error: " + safeTerm(err.Error()), IsError: true}
		}
		var b strings.Builder
		if res.ActiveTurnWarning != "" {
			fmt.Fprintf(&b, "%s\n", safeTerm(res.ActiveTurnWarning))
		}
		fmt.Fprintf(&b, "$ %s", safeTerm(cmdStr))
		if res.Stdout != "" {
			b.WriteByte('\n')
			b.WriteString(strings.TrimRight(safeTerm(res.Stdout), "\n"))
		}
		if res.Stderr != "" {
			b.WriteByte('\n')
			b.WriteString("stderr: ")
			b.WriteString(strings.TrimRight(safeTerm(res.Stderr), "\n"))
		}
		if res.ExitCode != 0 {
			fmt.Fprintf(&b, "\n[exit %d]", res.ExitCode)
		}
		return managedCommandOutcome{
			Output:  b.String(),
			IsError: res.ExitCode != 0,
			Refresh: true,
		}
	}

	switch {
	case line == "/quit" || line == "/exit" || line == "/detach":
		return managedCommandOutcome{Detach: true}

	case line == "/help":
		return managedCommandOutcome{Output: managedAttachHelpText}

	case line == "/status":
		fresh, err := cli.GetAgent(ctx, aid)
		if err != nil {
			return managedCommandOutcome{Output: "Status error: " + safeTerm(err.Error()), IsError: true}
		}
		return managedCommandOutcome{
			Output:  formatManagedAgentStatusSummary(fresh, phase, ka != nil && ka.Active()),
			Refresh: true,
		}

	case line == "/diff":
		rep, err := cli.DiffAgentWorkspaceWithOptions(ctx, aid, true)
		if err != nil {
			return managedCommandOutcome{Output: "Diff error: " + safeTerm(err.Error()), IsError: true}
		}
		return managedCommandOutcome{Output: formatManagedAgentDiff(rep)}

	case line == "/promote" || strings.HasPrefix(line, "/promote "):
		branch := strings.TrimSpace(strings.TrimPrefix(line, "/promote"))
		res, err := cli.PromoteAgentWorkspace(ctx, aid, api.PromoteAgentRequest{
			Branch: branch,
			Format: workspace.ExportFormatBranch,
		})
		if err != nil {
			return managedCommandOutcome{Output: "Promote error: " + safeTerm(err.Error()), IsError: true}
		}
		return managedCommandOutcome{
			Output:  fmt.Sprintf("Promoted workspace %s -> %s (commit %s, %d file(s))", safeTerm(res.WorkspaceID), safeTerm(res.TargetRef), safeTerm(res.CommitOID), len(res.Diff.Changes)),
			Refresh: true,
		}

	case line == "/rewind" || strings.HasPrefix(line, "/rewind "):
		return executeRewindSlashCommand(ctx, cli, aid, strings.TrimPrefix(line, "/rewind"))

	case line == "/interrupt" || line == "/cancel":
		if err := cli.InterruptAgent(ctx, aid, expectedTurn); err != nil {
			return managedCommandOutcome{Output: "Interrupt error: " + safeTerm(err.Error()), IsError: true}
		}
		return managedCommandOutcome{Output: "Interrupted active turn on " + safeTerm(aid), Refresh: true}

	case line == "/keepalive" || strings.HasPrefix(line, "/keepalive "):
		if ka == nil {
			return managedCommandOutcome{Output: "KeepAlive controller unavailable", IsError: true}
		}
		arg := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "/keepalive")))
		wantOn := !ka.Active()
		switch arg {
		case "":
		case "on", "true", "1":
			wantOn = true
		case "off", "false", "0":
			wantOn = false
		default:
			return managedCommandOutcome{Output: "Usage: /keepalive [on|off]", IsError: true}
		}
		if wantOn {
			lease, err := ka.Enable(ctx)
			if err != nil {
				return managedCommandOutcome{Output: "KeepAlive error: " + safeTerm(err.Error()), IsError: true}
			}
			return managedCommandOutcome{
				Output: fmt.Sprintf("KeepAlive ON (lease %s, TTL %ds; auto-renews while attached and expires if disconnected)", safeTerm(lease.LeaseID), lease.TTLSeconds),
			}
		}
		ka.Disable()
		return managedCommandOutcome{Output: "KeepAlive OFF (agent will sleep after configured idle_timeout)"}

	case line == "/retire":
		if _, err := cli.RetireAgent(ctx, aid, store.RetireRejectIfActive); err != nil {
			return managedCommandOutcome{Output: "Retire error: " + safeTerm(err.Error()), IsError: true}
		}
		return managedCommandOutcome{
			Output:  fmt.Sprintf("Retired agent %s", formatAgentDisplayName(detail.Agent)),
			Detach:  true,
			Retired: true,
		}

	case strings.HasPrefix(line, "/steer "):
		msg := strings.TrimSpace(strings.TrimPrefix(line, "/steer "))
		if msg == "" {
			return managedCommandOutcome{Output: "Usage: /steer <message>", IsError: true}
		}
		res, err := cli.SteerAgent(ctx, aid, "tui", msg, "")
		if err != nil {
			return managedCommandOutcome{Output: "Steer error: " + safeTerm(err.Error()), IsError: true}
		}
		if res.DeliveredMidTurn {
			return managedCommandOutcome{Output: "↳ [steered active turn at next tool boundary]"}
		}
		return managedCommandOutcome{Output: fmt.Sprintf("↳ [queued as %s; waking agent]", safeTerm(res.EffectiveMode))}

	case strings.HasPrefix(line, "/"):
		return managedCommandOutcome{Output: fmt.Sprintf("Unknown command %q (type /help for commands)", safeTerm(line)), IsError: true}
	}

	// Regular prompt input:
	// - While a turn is busy -> steer at the next tool boundary (POST /v1/agents/{id}/steer).
	// - When idle/sleeping -> deliver normally (POST /v1/agents/{id}/inbox, auto-rehydrating if sleeping).
	if busy {
		res, err := cli.SteerAgent(ctx, aid, "tui", line, "")
		if err != nil {
			return managedCommandOutcome{Output: "Steer error: " + safeTerm(err.Error()), IsError: true}
		}
		if res.DeliveredMidTurn {
			return managedCommandOutcome{Output: "↳ [steered active turn at next tool boundary]"}
		}
		return managedCommandOutcome{Output: fmt.Sprintf("↳ [queued as %s]", safeTerm(res.EffectiveMode))}
	}
	if _, err := cli.DeliverAgentInbox(ctx, aid, orchestrator.InboxDeliverRequest{
		SenderID: "tui",
		Mode:     "follow_up",
		Urgency:  "immediate",
		Body:     line,
	}); err != nil {
		return managedCommandOutcome{Output: "Send error: " + safeTerm(err.Error()), IsError: true}
	}
	return managedCommandOutcome{}
}

// --- Full-Screen Vim Modal Managed-Agent Attach TUI ---

type agentAttachEntry struct {
	Kind string // "user" | "assistant" | "tool" | "system" | "error"
	Text string
}

// AgentAttachApp implements the Vim modal full-screen TUI for attaching to a managed agent.
// Keybinding invariants (user-locked):
//   - Vim modal mode: Esc -> NORMAL, i/a/o/Enter -> INSERT, j/k/gg/G scroll, q/Ctrl-D detach
//   - Ctrl-C in NORMAL -> interrupt active turn; Ctrl-C in INSERT -> clear draft or drop to NORMAL
//   - Enter while busy -> steer at next tool boundary; Enter while idle/sleeping -> inbox follow-up
//   - !<cmd> is NOT aliased to steer (reserved for shell exec)
//   - Ctrl-S and Ctrl-P are NOT bound to steer/park
type AgentAttachApp struct {
	mu sync.Mutex

	cli         *api.Client
	ka          *keepAliveController
	detail      store.AgentDetail
	phase       orchestrator.AgentLifecyclePhase
	busy        bool
	retired     bool
	turnSeq     int
	streamEpoch string
	lastSeq     int64

	mode            VimMode
	showSidebar     bool
	pendingG        bool
	lastNormalEscAt time.Time
	rewindPicker    *rewindPickerState
	scroll          int // lines scrolled up from bottom
	nowFn           func() time.Time

	composerRunes []rune
	composerPos   int

	entries     []agentAttachEntry
	liveText    string
	liveThought string
	liveStatus  string

	toastMsg       string
	toastIsErr     bool
	toastExpiresAt time.Time

	parentCtx   context.Context
	execGen     uint64
	execCancels map[uint64]context.CancelFunc

	onAsync func(fn func())
}

// NewAgentAttachApp creates a Vim modal managed-agent attach UI state machine.
func NewAgentAttachApp(cli *api.Client, detail store.AgentDetail, ka *keepAliveController) *AgentAttachApp {
	phase := orchestrator.DeriveLifecyclePhaseFromDetail(detail)
	return &AgentAttachApp{
		cli:         cli,
		ka:          ka,
		detail:      detail,
		phase:       phase,
		busy:        detail.Agent.State == store.AgentStateActive,
		turnSeq:     detail.CurrentTurnSeq,
		mode:        ModeInsert,
		showSidebar: false,
		nowFn:       time.Now,
		parentCtx:   context.Background(),
		execCancels: make(map[uint64]context.CancelFunc),
	}
}

// SetContext sets the parent context for asynchronous TUI operations (such as !<cmd> exec).
func (a *AgentAttachApp) SetContext(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	a.mu.Lock()
	a.parentCtx = ctx
	a.mu.Unlock()
}

// cancelActiveExecsLocked cancels all in-flight !<cmd> exec contexts and returns how many were cancelled.
func (a *AgentAttachApp) cancelActiveExecsLocked() int {
	n := len(a.execCancels)
	for id, cancel := range a.execCancels {
		cancel()
		delete(a.execCancels, id)
	}
	return n
}

// CancelActiveExecs cancels any in-flight !<cmd> exec requests.
func (a *AgentAttachApp) CancelActiveExecs() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cancelActiveExecsLocked()
}

func (a *AgentAttachApp) ShowSidebar() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.showSidebar
}

func (a *AgentAttachApp) Mode() VimMode {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.mode
}

func (a *AgentAttachApp) Phase() orchestrator.AgentLifecyclePhase {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.phase
}

func (a *AgentAttachApp) IsBusy() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.busy
}

func (a *AgentAttachApp) TurnSeq() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.turnSeq
}

func (a *AgentAttachApp) ComposerText() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return string(a.composerRunes)
}

func (a *AgentAttachApp) setToastLocked(msg string, isErr bool) {
	a.toastMsg = safeTerm(msg)
	a.toastIsErr = isErr
	a.toastExpiresAt = time.Now().Add(4 * time.Second)
}

func (a *AgentAttachApp) appendEntryLocked(kind, text string) {
	txt := safeTerm(text)
	if strings.TrimSpace(txt) == "" {
		return
	}
	a.entries = append(a.entries, agentAttachEntry{Kind: kind, Text: txt})
	if len(a.entries) > 500 {
		a.entries = a.entries[len(a.entries)-500:]
	}
}

func (a *AgentAttachApp) LoadHistory(logs api.AgentLogsResponse) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if logs.LifecyclePhase.Valid() {
		a.phase = logs.LifecyclePhase
	}
	if logs.StreamEpoch != "" && logs.StreamEpoch != a.streamEpoch {
		a.streamEpoch = logs.StreamEpoch
		a.lastSeq = logs.LastStreamSeq
	} else if logs.LastStreamSeq > a.lastSeq {
		a.lastSeq = logs.LastStreamSeq
	}
	a.entries = nil
	for _, m := range logs.Messages {
		kind := "assistant"
		if strings.EqualFold(m.Role, "user") {
			kind = "user"
		}
		a.appendEntryLocked(kind, m.Text)
	}
	if len(a.entries) == 0 && len(logs.Tasks) > 0 {
		for _, tk := range store.SortTasksChronological(logs.Tasks) {
			if strings.TrimSpace(tk.Prompt) != "" {
				a.appendEntryLocked("user", tk.Prompt)
			}
			if strings.TrimSpace(tk.Report) != "" {
				kind := "assistant"
				if tk.Status == store.TaskStatusFailed {
					kind = "error"
				}
				a.appendEntryLocked(kind, tk.Report)
			}
		}
	}
}

func (a *AgentAttachApp) UpdateDetail(d store.AgentDetail) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.detail = d
	a.busy = d.Agent.State == store.AgentStateActive
	if d.CurrentTurnSeq > 0 {
		a.turnSeq = d.CurrentTurnSeq
	}
	if d.Agent.State == store.AgentStateRetired {
		a.phase = orchestrator.PhaseRetired
		a.retired = true
	}
}

type gapResyncAction struct {
	Reason         string
	Epoch          string
	MissedAfterSeq int64
	CurrentSeq     int64
}

func formatGapMarkerLine(reason string, missedAfterSeq, currentSeq int64, shownCount int) string {
	switch reason {
	case orchestrator.GapReasonReset:
		return fmt.Sprintf("[stream reset (reason=reset) — showing last %d item(s)]", shownCount)
	case orchestrator.GapReasonEvicted:
		missed := currentSeq - missedAfterSeq
		if missed < 0 {
			missed = 0
		}
		return fmt.Sprintf("[%d events missed (reason=evicted) — showing last %d item(s)]", missed, shownCount)
	default:
		missed := currentSeq - missedAfterSeq
		if missed < 0 {
			missed = 0
		}
		return fmt.Sprintf("[%d events missed (reason=%s) — showing last %d item(s)]", missed, safeTerm(reason), shownCount)
	}
}

// ApplyStreamEvent ingests a redacted SSE event and returns any gap resync action and whether detail refresh is needed.
func (a *AgentAttachApp) ApplyStreamEvent(ev orchestrator.AgentStreamEvent) (gap *gapResyncAction, needRefreshDetail bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ev.Type == orchestrator.StreamEventGap {
		if ev.Reason == orchestrator.GapReasonReset {
			a.streamEpoch = ev.Epoch
			a.lastSeq = ev.CurrentSeq
		} else if ev.Epoch != "" {
			a.streamEpoch = ev.Epoch
			if ev.CurrentSeq > a.lastSeq {
				a.lastSeq = ev.CurrentSeq
			}
		}
		reason := ev.Reason
		if reason == "" {
			reason = orchestrator.GapReasonOverflow
		}
		a.appendEntryLocked("system", fmt.Sprintf("↻ gap (%s): resyncing (%d..%d)...", reason, ev.MissedAfterSeq, ev.CurrentSeq))
		return &gapResyncAction{
			Reason:         reason,
			Epoch:          ev.Epoch,
			MissedAfterSeq: ev.MissedAfterSeq,
			CurrentSeq:     ev.CurrentSeq,
		}, true
	}
	// M3: Only advance seq cursor for real sequenced events (seq > 0), never on seq=0 initial snapshots!
	if ev.Epoch != "" && a.streamEpoch == "" {
		a.streamEpoch = ev.Epoch
	}
	if ev.Seq > 0 && (ev.Epoch == "" || ev.Epoch == a.streamEpoch) && ev.Seq > a.lastSeq {
		a.lastSeq = ev.Seq
	}
	if ev.TurnSeq > 0 {
		a.turnSeq = ev.TurnSeq
	}
	switch ev.Type {
	case orchestrator.StreamEventLifecycle:
		if ev.Phase.Valid() {
			a.phase = ev.Phase
		}
		if ev.AgentState != "" {
			a.detail.Agent.State = ev.AgentState
			a.busy = ev.AgentState == store.AgentStateActive
		}
		if ev.SnapshotID != "" && a.detail.Environment != nil {
			a.detail.Environment.LastSnapshotID = ev.SnapshotID
		}
		if ev.EnvState != "" && a.detail.Environment != nil {
			a.detail.Environment.State = ev.EnvState
		}
		switch ev.Phase {
		case orchestrator.PhaseBooting, orchestrator.PhaseHydrating, orchestrator.PhaseRehydrating, orchestrator.PhaseSnapshotting:
			a.liveStatus = string(ev.Phase) + "..."
		case orchestrator.PhaseReady, orchestrator.PhaseIdleWarm:
			a.liveStatus = ""
			needRefreshDetail = true
		case orchestrator.PhaseSleeping:
			a.busy = false
			a.liveStatus = ""
			needRefreshDetail = true
		case orchestrator.PhaseError, orchestrator.PhaseDegraded:
			a.busy = false
			a.liveStatus = ""
			if ev.Text != "" {
				a.appendEntryLocked("error", fmt.Sprintf("[%s] %s", ev.Phase, ev.Text))
			}
			needRefreshDetail = true
		case orchestrator.PhaseRetired:
			a.busy = false
			a.retired = true
			a.appendEntryLocked("system", "Agent retired.")
		}
	case orchestrator.StreamEventSubmission:
		prefix := ""
		if ev.DeliveryMode == "steer" {
			prefix = "[steer] "
		}
		a.appendEntryLocked("user", prefix+ev.Text)
	case orchestrator.StreamEventRunStart:
		a.busy = true
		a.phase = orchestrator.PhaseActive
		a.liveText = ""
		a.liveThought = ""
		a.liveStatus = "thinking..."
	case orchestrator.StreamEventThoughtDelta:
		a.busy = true
		a.liveThought += safeTerm(ev.Text)
		a.liveStatus = "reasoning..."
	case orchestrator.StreamEventTextDelta:
		a.busy = true
		a.liveText += safeTerm(ev.Text)
		a.liveStatus = "streaming..."
	case orchestrator.StreamEventToolStart:
		a.busy = true
		preview := safeTerm(summarizeToolArgsTUI(ev.ToolName, ev.ToolArgs))
		a.appendEntryLocked("tool", fmt.Sprintf("▶ %s %s", safeTerm(ev.ToolName), preview))
		a.liveStatus = fmt.Sprintf("running %s", safeTerm(ev.ToolName))
	case orchestrator.StreamEventToolEnd:
		mark := "✓"
		if ev.IsError {
			mark = "✗"
		}
		dur := ""
		if ev.DurationMs > 0 {
			dur = fmt.Sprintf(" (%dms)", ev.DurationMs)
		}
		a.appendEntryLocked("tool", fmt.Sprintf("  %s %s%s", mark, safeTerm(ev.ToolName), dur))
		a.liveStatus = "continuing..."
	case orchestrator.StreamEventCompact:
		a.appendEntryLocked("system", "📦 "+ev.Text)
	case orchestrator.StreamEventRunEnd:
		if strings.TrimSpace(a.liveText) != "" {
			a.appendEntryLocked("assistant", a.liveText)
		}
		a.liveText = ""
		a.liveThought = ""
		a.liveStatus = ""
		a.busy = false
		if ev.IsError && ev.Text != "" {
			a.appendEntryLocked("error", ev.Text)
		}
		needRefreshDetail = true
	case orchestrator.StreamEventError:
		if strings.TrimSpace(a.liveText) != "" {
			a.appendEntryLocked("assistant", a.liveText)
			a.liveText = ""
		}
		a.appendEntryLocked("error", ev.Text)
		a.liveStatus = ""
		needRefreshDetail = true
	case orchestrator.StreamEventBlocked:
		a.appendEntryLocked("system", "⚠ blocked: "+ev.Text)
		needRefreshDetail = true
	}
	return nil, needRefreshDetail
}

func (a *AgentAttachApp) scheduleAsync(fn func()) {
	if a.onAsync != nil {
		a.onAsync(fn)
	}
}

// HandleKey processes one KeyEvent under Vim modal semantics.
// Returns quit=true when the user detaches or retires the agent.
func (a *AgentAttachApp) HandleKey(k KeyEvent) (quit bool) {
	var pendingAsync func()
	quit = a.handleKeyLocked(k, &pendingAsync)
	if pendingAsync != nil {
		a.scheduleAsync(pendingAsync)
	}
	return quit
}

func (a *AgentAttachApp) handleKeyLocked(k KeyEvent, pendingAsync *func()) (quit bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if k.Kind == KeyCtrlD {
		return true
	}
	if k.Kind == KeyWheelUp {
		a.scroll += 3
		return false
	}
	if k.Kind == KeyWheelDown {
		a.scroll -= 3
		if a.scroll < 0 {
			a.scroll = 0
		}
		return false
	}

	if a.hasOpenOverlayLocked() {
		return a.handleRewindPickerKeyLocked(k, pendingAsync)
	}

	if a.mode == ModeInsert {
		switch k.Kind {
		case KeyEsc:
			a.mode = ModeNormal
			a.lastNormalEscAt = time.Time{}
			return false
		case KeyCtrlC:
			if len(a.composerRunes) > 0 {
				a.composerRunes = nil
				a.composerPos = 0
				a.setToastLocked("Cleared draft (Esc for NORMAL, Ctrl-D to detach)", false)
			} else if a.cancelActiveExecsLocked() > 0 {
				a.setToastLocked("Cancelled running !<cmd>", false)
			} else {
				a.mode = ModeNormal
				a.lastNormalEscAt = time.Time{}
			}
			return false
		case KeyCtrlS, KeyCtrlP:
			// Explicitly do NOT bind Ctrl-S or Ctrl-P in managed-agent attach!
			return false
		case KeyEnter:
			text := strings.TrimSpace(string(a.composerRunes))
			a.composerRunes = nil
			a.composerPos = 0
			a.scroll = 0
			if text == "" {
				return false
			}
			if text == "/quit" || text == "/exit" || text == "/detach" {
				return true
			}
			if text == "/rewind" {
				a.openRewindPickerLocked(pendingAsync)
				return false
			}
			isExec := strings.HasPrefix(text, "!")
			baseCtx := a.parentCtx
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			var (
				cmdCtx    = baseCtx
				cmdCancel context.CancelFunc
				execID    uint64
			)
			if isExec {
				a.setToastLocked("Running "+text+" (Ctrl-C to cancel)...", false)
				cmdCtx, cmdCancel = context.WithCancel(baseCtx)
				a.execGen++
				execID = a.execGen
				if a.execCancels == nil {
					a.execCancels = make(map[uint64]context.CancelFunc)
				}
				a.execCancels[execID] = cmdCancel
			}
			det := a.detail
			ph := a.phase
			busy := a.busy
			expectedTurn := a.turnSeq
			cli := a.cli
			ka := a.ka
			*pendingAsync = func() {
				if isExec {
					defer func() {
						a.mu.Lock()
						delete(a.execCancels, execID)
						a.mu.Unlock()
						cmdCancel()
					}()
				}
				if cli == nil {
					return
				}
				res := executeManagedAgentLine(cmdCtx, cli, det, ph, busy, expectedTurn, ka, text)
				a.mu.Lock()
				if res.Output != "" {
					kind := "system"
					if res.IsError {
						kind = "error"
					}
					a.appendEntryLocked(kind, res.Output)
				}
				if res.Retired {
					a.retired = true
				}
				a.mu.Unlock()
				if res.ReloadLogs {
					if logs, lerr := cli.GetAgentLogs(baseCtx, det.Agent.ID, 50); lerr == nil {
						a.LoadHistory(logs)
						if res.Output != "" {
							a.mu.Lock()
							a.appendEntryLocked("system", res.Output)
							a.mu.Unlock()
						}
					}
				}
				if res.Refresh {
					if fresh, err := cli.GetAgent(baseCtx, det.Agent.ID); err == nil {
						a.UpdateDetail(fresh)
					}
				}
			}
			return text == "/retire"
		default:
			a.composerRunes, a.composerPos, _ = editRuneBuffer(a.composerRunes, a.composerPos, k, true)
			return false
		}
	}

	// NORMAL MODE (Vim)
	if k.Kind == KeyEsc {
		a.pendingG = false
		now := a.now()
		if !a.lastNormalEscAt.IsZero() && now.Sub(a.lastNormalEscAt) <= rewindEscDoubleWindow {
			a.lastNormalEscAt = time.Time{}
			a.openRewindPickerLocked(pendingAsync)
			return false
		}
		a.lastNormalEscAt = now
		return false
	}
	a.lastNormalEscAt = time.Time{}

	if k.Kind == KeyRune && k.Rune == 'g' {
		if a.pendingG {
			a.pendingG = false
			a.scroll = 999999
			return false
		}
		a.pendingG = true
		return false
	}
	a.pendingG = false

	switch k.Kind {
	case KeyCtrlC:
		if a.cancelActiveExecsLocked() > 0 {
			a.setToastLocked("Cancelled running !<cmd>", false)
			return false
		}
		aid := a.detail.Agent.ID
		expectedTurn := a.turnSeq
		cli := a.cli
		a.setToastLocked("Interrupting active turn on "+aid+"...", false)
		*pendingAsync = func() {
			if cli == nil {
				return
			}
			if err := cli.InterruptAgent(context.Background(), aid, expectedTurn); err != nil {
				if fresh, gerr := cli.GetAgent(context.Background(), aid); gerr == nil {
					a.UpdateDetail(fresh)
				}
				a.mu.Lock()
				a.setToastLocked("Interrupt: "+safeTerm(err.Error()), true)
				a.mu.Unlock()
			} else {
				a.mu.Lock()
				a.setToastLocked("Interrupted active turn", false)
				a.mu.Unlock()
			}
		}
		return false
	case KeyCtrlS, KeyCtrlP:
		// Explicitly do NOT bind Ctrl-S or Ctrl-P in managed-agent attach!
		return false
	case KeyUp:
		a.scroll++
		return false
	case KeyDown:
		if a.scroll > 0 {
			a.scroll--
		}
		return false
	case KeyPgUp, KeyCtrlB:
		a.scroll += 10
		return false
	case KeyPgDn, KeyCtrlF:
		a.scroll -= 10
		if a.scroll < 0 {
			a.scroll = 0
		}
		return false
	case KeyEnter:
		a.mode = ModeInsert
		return false
	case KeyRune:
		switch k.Rune {
		case 'q':
			return true
		case 'i', 'a', 'o':
			a.mode = ModeInsert
		case 'k':
			a.scroll++
		case 'j':
			if a.scroll > 0 {
				a.scroll--
			}
		case 'K':
			a.scroll += 8
		case 'J':
			a.scroll -= 8
			if a.scroll < 0 {
				a.scroll = 0
			}
		case 'G':
			a.scroll = 0
		case '[':
			a.showSidebar = !a.showSidebar
		case 'u':
			a.openRewindPickerLocked(pendingAsync)
		}
	}
	return false
}

// Render renders the full-screen Vim managed-agent attach view for a terminal of cols x rows.
func (a *AgentAttachApp) Render(cols, rows int) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if cols < 10 {
		cols = 10
	}
	if rows < 5 {
		rows = 5
	}

	singleLine := func(s string) string {
		s = strings.ReplaceAll(s, "\r\n", " ")
		s = strings.ReplaceAll(s, "\n", " ")
		s = strings.ReplaceAll(s, "\r", " ")
		return s
	}

	snapStr := "none"
	lastErr := ""
	if a.detail.Environment != nil {
		if a.detail.Environment.LastSnapshotID != "" {
			snapStr = singleLine(safeTerm(a.detail.Environment.LastSnapshotID))
		}
		lastErr = safeTerm(a.detail.Environment.LastError)
	}
	kaTag := ""
	if a.ka != nil && a.ka.Active() {
		kaTag = " | keepalive:ON"
	}
	header := singleLine(fmt.Sprintf(" %s | %s | phase:%s | snap:%s | $%.4f%s",
		formatAgentDisplayName(a.detail.Agent),
		formatAgentPlacement(a.detail),
		a.phase,
		snapStr,
		a.detail.Agent.TotalCostUSD,
		kaTag,
	))

	wrapW := cols - 4
	if wrapW < 8 {
		wrapW = 8
	}

	var body []string
	if a.rewindPicker != nil && a.rewindPicker.open {
		body = append(body, a.renderRewindPickerLinesLocked(cols)...)
	} else {
		if a.showSidebar {
			body = append(body, ansiCyan+"─── Agent Info (press [ to hide) ───"+ansiReset)
			for _, ln := range strings.Split(formatManagedAgentStatusSummary(a.detail, a.phase, a.ka != nil && a.ka.Active()), "\n") {
				body = append(body, ansiDim+"  "+singleLine(ln)+ansiReset)
			}
			body = append(body, ansiCyan+"────────────────────────────────────"+ansiReset)
		}
		if lastErr != "" {
			for idx, ln := range wrapPlainWidth(lastErr, wrapW) {
				if idx == 0 {
					body = append(body, ansiRed+"⚠ last_error: "+singleLine(ln)+ansiReset)
				} else {
					body = append(body, ansiRed+"  "+singleLine(ln)+ansiReset)
				}
			}
		}
		if len(a.entries) == 0 && a.liveText == "" {
			body = append(body, ansiDim+"(Attached live — type a prompt and press Enter; /help for commands; Ctrl-D or /detach to leave running)"+ansiReset)
		}
		for _, e := range a.entries {
			var prefix string
			switch e.Kind {
			case "user":
				prefix = ansiCyan + "you> " + ansiReset
			case "assistant":
				prefix = ansiGreen + "agent> " + ansiReset
			case "tool":
				prefix = ansiDim
			case "error":
				prefix = ansiRed + "err> " + ansiReset
			default:
				prefix = ansiYellow + "• " + ansiReset
			}
			wrapped := wrapPlainWidth(e.Text, wrapW)
			for idx, ln := range wrapped {
				if idx == 0 {
					body = append(body, prefix+singleLine(ln)+ansiReset)
				} else {
					body = append(body, "  "+singleLine(ln))
				}
			}
		}
		if a.liveText != "" {
			for idx, ln := range wrapPlainWidth(a.liveText, wrapW) {
				if idx == 0 {
					body = append(body, ansiGreen+"agent> "+ansiReset+singleLine(ln))
				} else {
					body = append(body, "  "+singleLine(ln))
				}
			}
		}
		if a.liveStatus != "" {
			body = append(body, ansiDim+"… "+singleLine(safeTerm(a.liveStatus))+ansiReset)
		}
	}

	// Reserve 1 header row, 1 divider, 1 composer row, 1 status bar row.
	viewH := rows - 4
	if viewH < 1 {
		viewH = 1
	}
	maxScroll := len(body) - viewH
	if maxScroll < 0 {
		maxScroll = 0
	}
	if a.scroll > maxScroll {
		a.scroll = maxScroll
	}
	end := len(body) - a.scroll
	start := end - viewH
	if start < 0 {
		start = 0
	}
	visible := body[start:end]

	var sb strings.Builder
	sb.WriteString(ansiSyncStart)
	sb.WriteString(ansiHome)
	sb.WriteString(ansiBgBar + ansiFgBright + fitANSICells(header, cols) + ansiReset + "\n")
	for i := 0; i < viewH; i++ {
		if i < len(visible) {
			sb.WriteString(fitANSICells(visible[i], cols))
		} else {
			sb.WriteString(strings.Repeat(" ", cols))
		}
		sb.WriteByte('\n')
	}
	sb.WriteString(ansiDim + strings.Repeat("─", cols) + ansiReset + "\n")

	promptHint := "> "
	if a.busy {
		promptHint = "steer> "
	}
	comp := singleLine(promptHint + safeTerm(string(a.composerRunes)))
	sb.WriteString(fitANSICells(comp, cols) + "\n")

	modeBg := ansiBgModeN
	if a.mode == ModeInsert {
		modeBg = ansiBgModeI
	}
	hint := "Esc:NORMAL  Enter:send/steer  Ctrl-D:detach  /rewind  /help"
	if a.rewindPicker != nil && a.rewindPicker.open {
		hint = "j/k:select  Tab/1/2/3:mode  Enter:rewind  Esc:close"
	} else if a.mode == ModeNormal {
		hint = "i:INSERT  u/Esc Esc:rewind  [:info  j/k:scroll  Ctrl-C:interrupt  q/Ctrl-D:detach"
	}
	if a.toastMsg != "" && time.Now().Before(a.toastExpiresAt) {
		hint = singleLine(a.toastMsg)
	}
	statusBar := fmt.Sprintf("%s %s %s %s", modeBg, string(a.mode), ansiReset+ansiBgBar+ansiFgMuted, hint)
	sb.WriteString(fitANSICells(statusBar, cols) + ansiReset)
	sb.WriteString(ansiSyncEnd)
	return sb.String()
}

// formatRawTTYFrame converts LF line endings to CRLF for terminals running in
// raw mode (where ONLCR is disabled), avoiding staircasing and flicker.
func formatRawTTYFrame(frame string) string {
	normalized := strings.ReplaceAll(frame, "\r\n", "\n")
	return strings.ReplaceAll(normalized, "\n", "\r\n")
}

// rawTTYFrameWriter writes full-screen frames to a raw-mode TTY while skipping
// identical consecutive frames unless force is set (e.g. on SIGWINCH).
type rawTTYFrameWriter struct {
	out       io.Writer
	lastFrame string
	lastCols  int
	lastRows  int
}

func (w *rawTTYFrameWriter) WriteFrame(frame string, cols, rows int, force bool) (bool, error) {
	rawFrame := formatRawTTYFrame(frame)
	if !force && cols == w.lastCols && rows == w.lastRows && rawFrame == w.lastFrame {
		return false, nil
	}
	if _, err := io.WriteString(w.out, rawFrame); err != nil {
		return false, err
	}
	w.lastFrame = rawFrame
	w.lastCols = cols
	w.lastRows = rows
	return true, nil
}

// RunManagedAgentAttach connects the interactive TUI (full-screen Vim mode by default,
// or scrollback-preserving --inline mode) live to a managed agent via GET /v1/agents/{id}/events.
func RunManagedAgentAttach(ctx context.Context, cli *api.Client, opts ManagedAgentAttachOptions) error {
	in := opts.In
	if in == nil {
		in = os.Stdin
	}
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		return fmt.Errorf("agent target is required")
	}

	detail, err := cli.GetAgent(ctx, target)
	if err != nil {
		return err
	}
	logsResp, _ := cli.GetAgentLogs(ctx, detail.Agent.ID, 50)

	ka := newKeepAliveController(cli, detail.Agent.ID, opts.KeepAliveTTLSeconds)
	defer ka.Disable()
	if opts.KeepAwake {
		if _, kerr := ka.Enable(ctx); kerr != nil {
			_, _ = fmt.Fprintf(out, "%s⚠ keepalive failed: %s%s\n", ansiYellow, safeTerm(kerr.Error()), ansiReset)
		}
	}

	if !opts.Inline {
		if inFile, okIn := in.(*os.File); okIn {
			if outFile, okOut := out.(*os.File); okOut {
				if term.IsTerminal(int(inFile.Fd())) && term.IsTerminal(int(outFile.Fd())) && os.Getenv("YOKE_LINE_TUI") == "" {
					return runManagedAgentSplitTUI(ctx, cli, detail, logsResp, ka, inFile, outFile)
				}
			}
		}
	}
	return runManagedAgentInline(ctx, cli, detail, logsResp, ka, in, out)
}

func runManagedAgentSplitTUI(
	ctx context.Context,
	cli *api.Client,
	detail store.AgentDetail,
	logsResp api.AgentLogsResponse,
	ka *keepAliveController,
	inFile, outFile *os.File,
) error {
	app := NewAgentAttachApp(cli, detail, ka)
	app.LoadHistory(logsResp)

	oldState, err := term.MakeRaw(int(inFile.Fd()))
	if err != nil {
		return runManagedAgentInline(ctx, cli, detail, logsResp, ka, inFile, outFile)
	}
	defer func() {
		_, _ = io.WriteString(outFile, ansiMouseOff+ansiShowCur+ansiAltExit)
		_ = term.Restore(int(inFile.Fd()), oldState)
		app.mu.Lock()
		retired := app.retired
		agt := app.detail.Agent
		app.mu.Unlock()
		if !retired {
			_, _ = fmt.Fprintln(outFile, formatDetachLine(agt))
		}
	}()

	_, _ = io.WriteString(outFile, ansiAltEnter+ansiHideCur+ansiMouseOn)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	app.SetContext(runCtx)
	defer app.CancelActiveExecs()

	redrawCh := make(chan struct{}, 1)
	triggerRedraw := func() {
		select {
		case redrawCh <- struct{}{}:
		default:
		}
	}
	app.onAsync = func(fn func()) {
		go func() {
			fn()
			triggerRedraw()
		}()
	}

	// Stream live SSE events with epoch-aware cursor, hub ring replay on overflow,
	// and /logs tail refetch on evicted/reset gaps.
	go func() {
		curEpoch := logsResp.StreamEpoch
		curSeq := logsResp.LastStreamSeq
		for runCtx.Err() == nil {
			connCtx, connCancel := context.WithCancel(runCtx)
			reconnectImmediate := false
			_ = cli.StreamAgentEventsWithCursor(connCtx, detail.Agent.ID, curEpoch, curSeq, nil, func(ev orchestrator.AgentStreamEvent) {
				if ev.Type != orchestrator.StreamEventGap {
					if ev.Epoch != "" && curEpoch == "" {
						curEpoch = ev.Epoch
					}
					if ev.Seq > 0 && (ev.Epoch == "" || ev.Epoch == curEpoch) && ev.Seq > curSeq {
						curSeq = ev.Seq
					}
				}
				gap, refresh := app.ApplyStreamEvent(ev)
				if gap != nil {
					switch gap.Reason {
					case orchestrator.GapReasonOverflow:
						// Reconnect once using hub ring history from missed_after_seq!
						if gap.Epoch != "" {
							curEpoch = gap.Epoch
						}
						curSeq = gap.MissedAfterSeq
						reconnectImmediate = true
						connCancel()
						return
					case orchestrator.GapReasonReset, orchestrator.GapReasonEvicted:
						curEpoch = gap.Epoch
						curSeq = gap.CurrentSeq
						if resynced, rerr := cli.GetAgentLogs(runCtx, detail.Agent.ID, 50); rerr == nil {
							app.LoadHistory(resynced)
							shown := len(resynced.Messages)
							if shown == 0 {
								shown = len(resynced.Tasks)
							}
							app.mu.Lock()
							app.appendEntryLocked("system", formatGapMarkerLine(gap.Reason, gap.MissedAfterSeq, gap.CurrentSeq, shown))
							app.mu.Unlock()
							if resynced.StreamEpoch != "" {
								curEpoch = resynced.StreamEpoch
								if resynced.LastStreamSeq > curSeq {
									curSeq = resynced.LastStreamSeq
								}
							}
						}
					}
				}
				if refresh {
					if fresh, gerr := cli.GetAgent(runCtx, detail.Agent.ID); gerr == nil {
						app.UpdateDetail(fresh)
					}
				}
				triggerRedraw()
			})
			connCancel()
			if reconnectImmediate {
				continue
			}
			select {
			case <-runCtx.Done():
				return
			case <-time.After(1 * time.Second):
			}
		}
	}()

	keyCh := make(chan KeyEvent, 64)
	stopKeys := make(chan struct{})
	defer close(stopKeys)
	go readRawKeys(inFile, stopKeys, keyCh)

	sigWinch := make(chan os.Signal, 1)
	signal.Notify(sigWinch, syscall.SIGWINCH)
	defer signal.Stop(sigWinch)

	frameWriter := &rawTTYFrameWriter{out: outFile}
	renderNow := func(force bool) {
		cols, rows, err := term.GetSize(int(outFile.Fd()))
		if err != nil || cols <= 0 || rows <= 0 {
			cols, rows = 100, 30
		}
		_, _ = frameWriter.WriteFrame(app.Render(cols, rows), cols, rows, force)
	}
	renderNow(true)

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-runCtx.Done():
			return nil
		case <-sigWinch:
			renderNow(true)
		case <-redrawCh:
			renderNow(false)
		case <-ticker.C:
			renderNow(false)
		case k := <-keyCh:
			if app.HandleKey(k) {
				return nil
			}
			renderNow(false)
		}
	}
}

func runManagedAgentInline(
	ctx context.Context,
	cli *api.Client,
	detail store.AgentDetail,
	logsResp api.AgentLogsResponse,
	ka *keepAliveController,
	in io.Reader,
	out io.Writer,
) error {
	vp := NewInlineViewport(out)
	sigWinch := make(chan os.Signal, 1)
	signal.Notify(sigWinch, syscall.SIGWINCH)
	defer signal.Stop(sigWinch)
	go func() {
		for range sigWinch {
			vp.RefreshSize()
		}
	}()

	var (
		stateMu    sync.Mutex
		curDet     = detail
		curPhase   = orchestrator.DeriveLifecyclePhaseFromDetail(detail)
		busy       = detail.Agent.State == store.AgentStateActive
		curTurnSeq = detail.CurrentTurnSeq
		retired    = false
		curEpoch   = logsResp.StreamEpoch
		lastSeq    = logsResp.LastStreamSeq
	)
	if logsResp.LifecyclePhase.Valid() {
		curPhase = logsResp.LifecyclePhase
	}

	snapLabel := "none"
	if detail.Environment != nil && detail.Environment.LastSnapshotID != "" {
		snapLabel = safeTerm(detail.Environment.LastSnapshotID)
	}
	_, _ = fmt.Fprintf(out, "%s━━━ Agent: %s • %s • phase=%s • snap=%s • cost=$%.4f ━━━%s\n",
		ansiCyan, formatAgentDisplayName(detail.Agent), formatAgentPlacement(detail), curPhase, snapLabel, detail.Agent.TotalCostUSD, ansiReset)
	if detail.Environment != nil && detail.Environment.LastError != "" {
		_, _ = fmt.Fprintf(out, "%s⚠ last_error: %s%s\n", ansiRed, safeTerm(detail.Environment.LastError), ansiReset)
	}
	for _, m := range logsResp.Messages {
		roleLabel := "assistant"
		roleColor := ansiGreen
		if strings.EqualFold(m.Role, "user") {
			roleLabel = "user"
			roleColor = ansiBold
		}
		_, _ = fmt.Fprintf(out, "%s%s:%s %s\n", roleColor, roleLabel, ansiReset, safeTerm(m.Text))
	}
	if len(logsResp.Messages) == 0 && len(logsResp.Tasks) > 0 {
		for _, tk := range store.SortTasksChronological(logsResp.Tasks) {
			if strings.TrimSpace(tk.Prompt) != "" {
				_, _ = fmt.Fprintf(out, "%suser:%s %s\n", ansiBold, ansiReset, safeTerm(tk.Prompt))
			}
			if strings.TrimSpace(tk.Report) != "" {
				_, _ = fmt.Fprintf(out, "%sassistant:%s %s\n", ansiGreen, ansiReset, safeTerm(tk.Report))
			}
		}
	}
	_, _ = fmt.Fprintf(out, "%sCommands: /status /diff /promote /rewind /steer /interrupt /keepalive /retire /detach !<cmd> /help%s\n", ansiDim, ansiReset)

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	printResyncedLogsTail := func(reason string, missedAfter, currentSeq int64, resynced api.AgentLogsResponse) {
		shown := len(resynced.Messages)
		if shown == 0 {
			shown = len(resynced.Tasks)
		}
		vp.FlushAll()
		vp.PrintCommittedLine(fmt.Sprintf("%s%s%s", ansiYellow, formatGapMarkerLine(reason, missedAfter, currentSeq, shown), ansiReset))
		if len(resynced.Messages) > 0 {
			for _, m := range resynced.Messages {
				roleLabel := "assistant"
				roleColor := ansiGreen
				if strings.EqualFold(m.Role, "user") {
					roleLabel = "user"
					roleColor = ansiBold
				}
				vp.PrintCommittedLine(fmt.Sprintf("%s%s:%s %s", roleColor, roleLabel, ansiReset, safeTerm(m.Text)))
			}
			return
		}
		for _, tk := range store.SortTasksChronological(resynced.Tasks) {
			if strings.TrimSpace(tk.Prompt) != "" {
				vp.PrintCommittedLine(fmt.Sprintf("%suser:%s %s", ansiBold, ansiReset, safeTerm(tk.Prompt)))
			}
			if strings.TrimSpace(tk.Report) != "" {
				vp.PrintCommittedLine(fmt.Sprintf("%sassistant:%s %s", ansiGreen, ansiReset, safeTerm(tk.Report)))
			}
		}
	}

	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		for streamCtx.Err() == nil {
			stateMu.Lock()
			ep := curEpoch
			after := lastSeq
			stateMu.Unlock()

			connCtx, connCancel := context.WithCancel(streamCtx)
			reconnectImmediate := false
			_ = cli.StreamAgentEventsWithCursor(connCtx, detail.Agent.ID, ep, after, nil, func(ev orchestrator.AgentStreamEvent) {
				stateMu.Lock()
				if ev.Type != orchestrator.StreamEventGap {
					if ev.Epoch != "" && curEpoch == "" {
						curEpoch = ev.Epoch
					}
					// M3: Never jump cursor on seq=0 initial snapshot!
					if ev.Seq > 0 && (ev.Epoch == "" || ev.Epoch == curEpoch) && ev.Seq > lastSeq {
						lastSeq = ev.Seq
					}
					if ev.TurnSeq > 0 {
						curTurnSeq = ev.TurnSeq
					}
				}
				switch ev.Type {
				case orchestrator.StreamEventLifecycle:
					if ev.Phase.Valid() {
						curPhase = ev.Phase
					}
					if ev.AgentState != "" {
						curDet.Agent.State = ev.AgentState
						busy = ev.AgentState == store.AgentStateActive
					}
				case orchestrator.StreamEventRunStart:
					busy = true
					curPhase = orchestrator.PhaseActive
				case orchestrator.StreamEventRunEnd:
					busy = false
				}
				stateMu.Unlock()

				switch ev.Type {
				case orchestrator.StreamEventLifecycle:
					if ev.Phase == orchestrator.PhaseBooting || ev.Phase == orchestrator.PhaseHydrating ||
						ev.Phase == orchestrator.PhaseRehydrating || ev.Phase == orchestrator.PhaseReady ||
						ev.Phase == orchestrator.PhaseSnapshotting || ev.Phase == orchestrator.PhaseSleeping ||
						ev.Phase == orchestrator.PhaseError || ev.Phase == orchestrator.PhaseDegraded {
						detailSuffix := ""
						if ev.Text != "" {
							detailSuffix = " — " + safeTerm(ev.Text)
						}
						vp.PrintCommittedLine(fmt.Sprintf("%s[%s]%s%s", ansiDim, ev.Phase, ansiReset, detailSuffix))
					}
				case orchestrator.StreamEventTextDelta:
					vp.AppendDelta(safeTerm(ev.Text))
				case orchestrator.StreamEventToolStart:
					vp.PrintCommittedLine(fmt.Sprintf("%s🔧 %s%s %s%s%s", ansiCyan, safeTerm(ev.ToolName), ansiReset, ansiDim, safeTerm(summarizeToolArgsTUI(ev.ToolName, ev.ToolArgs)), ansiReset))
				case orchestrator.StreamEventToolEnd:
					icon := ansiGreen + "✓" + ansiReset
					if ev.IsError {
						icon = ansiRed + "✗" + ansiReset
					}
					vp.PrintCommittedLine(fmt.Sprintf("  %s %s", icon, safeTerm(ev.ToolName)))
				case orchestrator.StreamEventRunEnd:
					vp.FlushAll()
					if ev.CostUSD > 0 || ev.InputTokens > 0 || ev.OutputTokens > 0 {
						vp.PrintCommittedLine(fmt.Sprintf("%s[in:%d cached:%d out:%d cost:$%.4f]%s", ansiDim, ev.InputTokens, ev.CachedTokens, ev.OutputTokens, ev.CostUSD, ansiReset))
					}
				case orchestrator.StreamEventError:
					vp.FlushAll()
					vp.PrintCommittedLine(fmt.Sprintf("%s✗ %s%s", ansiRed, safeTerm(ev.Text), ansiReset))
				case orchestrator.StreamEventGap:
					reason := ev.Reason
					if reason == "" {
						reason = orchestrator.GapReasonOverflow
					}
					if reason == orchestrator.GapReasonOverflow {
						// M1/M4: Reconnect to hub ring history at missed_after_seq to replay missed events
						// (if evicted from the ring, the hub replies with gap(reason=evicted) -> full tail refetch).
						stateMu.Lock()
						if ev.Epoch != "" {
							curEpoch = ev.Epoch
						}
						lastSeq = ev.MissedAfterSeq
						stateMu.Unlock()
						reconnectImmediate = true
						connCancel()
						return
					}
					// M2/M4: On reset or evicted gap, reset cursor to (ev.Epoch, ev.CurrentSeq), refetch /logs tail,
					// and visibly render both the gap marker and the sanitized refetched tail!
					stateMu.Lock()
					curEpoch = ev.Epoch
					lastSeq = ev.CurrentSeq
					stateMu.Unlock()
					if resynced, rerr := cli.GetAgentLogs(streamCtx, detail.Agent.ID, 25); rerr == nil {
						stateMu.Lock()
						if resynced.StreamEpoch != "" {
							curEpoch = resynced.StreamEpoch
							if resynced.LastStreamSeq > lastSeq {
								lastSeq = resynced.LastStreamSeq
							}
						}
						stateMu.Unlock()
						printResyncedLogsTail(reason, ev.MissedAfterSeq, ev.CurrentSeq, resynced)
					} else {
						vp.PrintCommittedLine(fmt.Sprintf("%s%s%s", ansiYellow, formatGapMarkerLine(reason, ev.MissedAfterSeq, ev.CurrentSeq, 0), ansiReset))
					}
				}
			})
			connCancel()
			if reconnectImmediate {
				continue
			}
			select {
			case <-streamCtx.Done():
				return
			case <-time.After(1 * time.Second):
			}
		}
	}()

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		stateMu.Lock()
		detSnap := curDet
		phaseSnap := curPhase
		busySnap := busy
		turnSeqSnap := curTurnSeq
		stateMu.Unlock()

		var res managedCommandOutcome
		if strings.HasPrefix(line, "!") {
			// Give !<cmd> its own cancellable context so SIGINT/Ctrl-C cancels only the
			// running shell escape and never interrupts an active agent turn.
			execCtx, execCancel := context.WithCancel(ctx)
			sigInt := make(chan os.Signal, 1)
			signal.Notify(sigInt, os.Interrupt)
			doneSig := make(chan struct{})
			go func() {
				select {
				case <-sigInt:
					execCancel()
				case <-doneSig:
				}
			}()
			res = executeManagedAgentLine(execCtx, cli, detSnap, phaseSnap, busySnap, turnSeqSnap, ka, line)
			close(doneSig)
			signal.Stop(sigInt)
			execCancel()
		} else {
			res = executeManagedAgentLine(ctx, cli, detSnap, phaseSnap, busySnap, turnSeqSnap, ka, line)
		}
		if res.Output != "" {
			if res.IsError {
				vp.PrintCommittedLine(ansiRed + res.Output + ansiReset)
			} else {
				vp.PrintCommittedLine(res.Output)
			}
		}
		if res.Refresh {
			if fresh, gerr := cli.GetAgent(ctx, detSnap.Agent.ID); gerr == nil {
				stateMu.Lock()
				curDet = fresh
				busy = fresh.Agent.State == store.AgentStateActive
				if fresh.CurrentTurnSeq > 0 {
					curTurnSeq = fresh.CurrentTurnSeq
				}
				stateMu.Unlock()
			}
		}
		if res.Retired {
			stateMu.Lock()
			retired = true
			stateMu.Unlock()
		}
		if res.Detach {
			break
		}
	}
	vp.FlushAll()
	cancelStream()
	<-streamDone

	stateMu.Lock()
	wasRetired := retired
	agt := curDet.Agent
	stateMu.Unlock()
	if !wasRetired {
		_, _ = fmt.Fprintln(out, formatDetachLine(agt))
	}
	return nil
}
