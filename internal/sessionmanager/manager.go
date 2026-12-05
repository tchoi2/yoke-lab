package sessionmanager

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/engine"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/templates"
)

const MaxNoticeBytes = 2048

var ErrDailyBudgetExceeded = errors.New("daily non-interactive USD budget exceeded")

type CreateSessionReq struct {
	ID              string            `json:"id,omitempty"`
	Title           string            `json:"title"`
	Kind            store.SessionKind `json:"kind,omitempty"`
	ParentSessionID string            `json:"parent_session_id,omitempty"`
	Template        string            `json:"template,omitempty"`
	Cwd             string            `json:"cwd"`
	Model           string            `json:"model,omitempty"`
	Worktree        bool              `json:"worktree"`
	InitialPrompt   string            `json:"prompt,omitempty"`
}

type ManagerStatus struct {
	ListenAddr     string   `json:"listen_addr,omitempty"`
	WebURLs        []string `json:"web_urls,omitempty"`
	ModelInFlight  int      `json:"model_in_flight"`
	ModelLimit     int      `json:"model_limit"`
	APIShareUsed   int      `json:"api_share_used"`
	APIModelShare  int      `json:"api_model_share"`
	ToolInFlight   int      `json:"tool_in_flight"`
	ToolLimit      int      `json:"tool_limit"`
	TodaySpendUSD  float64  `json:"today_spend_usd"`
	DailyBudgetUSD float64  `json:"daily_budget_usd"`
	ActiveSessions int      `json:"active_sessions"`
}

type sessionActor struct {
	meta   store.SessionMeta
	store  *store.SessionStore
	eng    *engine.Engine
	wakeCh chan struct{}

	mu         sync.Mutex
	running    bool
	cancelRun  context.CancelFunc
	lastOutcome engine.TurnOutcome
	subs       map[chan engine.Event]struct{}
}

// Manager orchestrates multiple durable session actors, semaphores, schedules, git worktrees, and notices.
type Manager struct {
	cfg      config.Config
	daemon   *store.DaemonStore
	prov     provider.Provider
	holderID string

	modelSem    chan struct{}
	apiShareSem chan struct{}
	leafToolSem chan struct{}

	mu     sync.Mutex
	actors map[string]*sessionActor
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func New(cfg config.Config, daemon *store.DaemonStore, prov provider.Provider) (*Manager, error) {
	cfg.Normalize()
	if err := os.MkdirAll(cfg.SessionsDir(), 0o700); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		cfg:         cfg,
		daemon:      daemon,
		prov:        prov,
		holderID:    "mgr_" + uuid.NewString(),
		modelSem:    make(chan struct{}, cfg.ModelLimit),
		apiShareSem: make(chan struct{}, cfg.APIModelShare),
		leafToolSem: make(chan struct{}, cfg.ToolLimit),
		actors:      make(map[string]*sessionActor),
		ctx:         ctx,
		cancel:      cancel,
	}
	if err := m.recoverExistingSessions(); err != nil {
		cancel()
		return nil, err
	}
	m.wg.Add(1)
	go m.schedulerLoop()
	return m, nil
}

func (m *Manager) Close() {
	m.cancel()
	m.wg.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.actors {
		_ = a.store.ReleaseLease(m.holderID)
		_ = a.store.Close()
	}
}

func (m *Manager) Status() ManagerStatus {
	m.mu.Lock()
	actCnt := len(m.actors)
	m.mu.Unlock()
	return ManagerStatus{
		ListenAddr:     m.cfg.ListenAddr,
		WebURLs:        m.cfg.WebURLs(),
		ModelInFlight:  len(m.modelSem),
		ModelLimit:     m.cfg.ModelLimit,
		APIShareUsed:   len(m.apiShareSem),
		APIModelShare:  m.cfg.APIModelShare,
		ToolInFlight:   len(m.leafToolSem),
		ToolLimit:      m.cfg.ToolLimit,
		TodaySpendUSD:  m.daemon.TodaySpendUSD(false),
		DailyBudgetUSD: m.cfg.DailyBudgetUSD,
		ActiveSessions: actCnt,
	}
}

func (m *Manager) acquireModelSlot(ctx context.Context, nonInteractive bool) (func(), error) {
	if nonInteractive {
		if m.cfg.DailyBudgetUSD > 0 && m.daemon.TodaySpendUSD(true) >= m.cfg.DailyBudgetUSD {
			return nil, ErrDailyBudgetExceeded
		}
		select {
		case m.apiShareSem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		select {
		case m.modelSem <- struct{}{}:
			return func() {
				<-m.modelSem
				<-m.apiShareSem
			}, nil
		case <-ctx.Done():
			<-m.apiShareSem
			return nil, ctx.Err()
		}
	}

	select {
	case m.modelSem <- struct{}{}:
		return func() { <-m.modelSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *Manager) acquireLeafToolSlot(ctx context.Context) (func(), error) {
	select {
	case m.leafToolSem <- struct{}{}:
		return func() { <-m.leafToolSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *Manager) recoverExistingSessions() error {
	rows, err := m.daemon.ListSessions(false)
	if err != nil {
		return err
	}
	for _, r := range rows {
		_, _ = m.ensureActor(r.ID)
	}
	return nil
}

func (m *Manager) ensureActor(id string) (*sessionActor, error) {
	m.mu.Lock()
	if a, ok := m.actors[id]; ok {
		m.mu.Unlock()
		return a, nil
	}
	m.mu.Unlock()

	dbPath := m.cfg.SessionDBPath(id)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("session %q not found", id)
	}
	st, err := store.OpenSessionStore(dbPath)
	if err != nil {
		return nil, err
	}
	if err := st.AcquireLease(m.holderID, "serve", 30*time.Second); err != nil {
		_ = st.Close()
		return nil, err
	}
	// Passive Crash Recovery: never replay side-effecting IN_FLIGHT tools!
	recovered, _ := st.RecoverInterruptedRuns()
	meta, err := st.GetMeta()
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	return m.registerActor(meta, st, recovered > 0), nil
}

func (m *Manager) registerActor(meta store.SessionMeta, st *store.SessionStore, wasInterrupted bool) *sessionActor {
	m.mu.Lock()
	if existing, ok := m.actors[meta.ID]; ok {
		m.mu.Unlock()
		_ = st.Close()
		return existing
	}

	sessCfg := m.cfg
	if meta.Model != "" {
		sessCfg.Model = meta.Model
	}
	act := &sessionActor{
		meta:   meta,
		store:  st,
		wakeCh: make(chan struct{}, 1),
		subs:   make(map[chan engine.Event]struct{}),
	}
	eng := engine.New(meta.ID, meta.Cwd, meta.Kind, sessCfg, st, m.prov, m)
	eng.Hooks = engine.SemaphoreHooks{
		AcquireModelSlot:    m.acquireModelSlot,
		AcquireLeafToolSlot: m.acquireLeafToolSlot,
	}
	eng.OnEvent = act.broadcast
	act.eng = eng
	m.actors[meta.ID] = act
	m.mu.Unlock()

	initStatus := "idle"
	if wasInterrupted {
		initStatus = "interrupted"
	}
	runs, cost := st.SessionTotals()
	_ = m.daemon.UpsertSessionIndex(store.SessionIndexRow{
		SessionMeta:  meta,
		ActiveStatus: initStatus,
		TotalRuns:    runs,
		TotalCostUSD: cost,
	})

	m.wg.Add(1)
	go m.runActorLoop(act)

	// Only auto-wake if NOT passively interrupted (passive recovery waits for explicit user/schedule input)
	if !wasInterrupted && st.HasPendingFollowUp() {
		act.wake()
	}
	return act
}

func (a *sessionActor) wake() {
	select {
	case a.wakeCh <- struct{}{}:
	default:
	}
}

func (a *sessionActor) broadcast(ev engine.Event) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for ch := range a.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (m *Manager) Subscribe(sessionID string) (chan engine.Event, func(), error) {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return nil, nil, err
	}
	ch := make(chan engine.Event, 128)
	act.mu.Lock()
	act.subs[ch] = struct{}{}
	act.mu.Unlock()
	unsub := func() {
		act.mu.Lock()
		delete(act.subs, ch)
		close(ch)
		act.mu.Unlock()
	}
	return ch, unsub, nil
}

func (m *Manager) runActorLoop(act *sessionActor) {
	defer m.wg.Done()
	leaseTicker := time.NewTicker(10 * time.Second)
	defer leaseTicker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case <-leaseTicker.C:
			_ = act.store.AcquireLease(m.holderID, "serve", 30*time.Second)
		case <-act.wakeCh:
			for act.store.HasPendingFollowUp() && m.ctx.Err() == nil {
				runCtx, cancelRun := context.WithCancel(m.ctx)
				act.mu.Lock()
				act.running = true
				act.cancelRun = cancelRun
				act.mu.Unlock()

				runs, cost := act.store.SessionTotals()
				_ = m.daemon.UpdateSessionStatus(act.meta.ID, "running", runs, cost)

				outcome, err := act.eng.RunRootTurn(runCtx, engine.TurnParams{})
				cancelRun()

				act.mu.Lock()
				act.running = false
				act.cancelRun = nil
				act.lastOutcome = outcome
				act.mu.Unlock()

				runs, cost = act.store.SessionTotals()
				endStatus := "idle"
				if err != nil && !errors.Is(err, context.Canceled) {
					endStatus = "failed"
				}
				_ = m.daemon.UpdateSessionStatus(act.meta.ID, endStatus, runs, cost)

				if outcome.InputTokens > 0 || outcome.OutputTokens > 0 {
					_ = m.daemon.RecordUsage(store.UsageRecord{
						SessionID:       act.meta.ID,
						ParentSessionID: act.meta.ParentSessionID,
						Kind:            act.meta.Kind,
						Model:           act.meta.Model,
						InputTokens:     outcome.InputTokens,
						CachedTokens:    outcome.CachedTokens,
						OutputTokens:    outcome.OutputTokens,
						CostUSD:         outcome.CostUSD,
					})
				}

				// Deliver <= 2KB worker completion notice when a worker turn finishes!
				if act.meta.Kind == store.KindWorker && act.meta.ParentSessionID != "" && outcome.RunID != "" {
					m.deliverWorkerNotice(act.meta, outcome, err)
				}
			}
		}
	}
}

// FormatBoundedNotice enforces TAWL's <= 2KB cross-session notice invariant using head (600B) + tail (1100B) preservation.
func FormatBoundedNotice(header, sessionID, body string) string {
	full := strings.TrimSpace(header + "\n" + strings.TrimSpace(body))
	if len(full) <= MaxNoticeBytes {
		return full
	}
	marker := fmt.Sprintf("\n...[truncated — call session_inspect(%q) for full output]...\n", sessionID)
	budget := MaxNoticeBytes - len(header) - len(marker) - 8
	if budget < 200 {
		return full[:MaxNoticeBytes]
	}
	headLen := budget / 3
	tailLen := budget - headLen
	trimmed := strings.TrimSpace(body)
	return header + "\n" + trimmed[:headLen] + marker + trimmed[len(trimmed)-tailLen:]
}

func (m *Manager) deliverWorkerNotice(meta store.SessionMeta, outcome engine.TurnOutcome, runErr error) {
	statusLabel := "COMPLETED"
	body := outcome.FinalText
	if runErr != nil {
		statusLabel = "FAILED"
		body = fmt.Sprintf("Error: %v\n%s", runErr, body)
	}
	branchInfo := ""
	if meta.WorktreeBranch != "" {
		branchInfo = " | branch: " + meta.WorktreeBranch
	}
	header := fmt.Sprintf("[WORKER %s: %s (%s%s)]", statusLabel, meta.ID, meta.Title, branchInfo)
	notice := FormatBoundedNotice(header, meta.ID, body)
	_ = m.Submit(meta.ParentSessionID, store.DeliveryFollowUp, "worker_notice", notice, nil)
}

var nonSlugRE = regexp.MustCompile(`[^a-z0-9-]+`)

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = nonSlugRE.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 28 {
		s = s[:28]
	}
	if s == "" {
		s = "ses"
	}
	return s
}

func (m *Manager) CreateSession(req CreateSessionReq, fromAgentAPI bool) (store.SessionMeta, error) {
	if fromAgentAPI {
		if err := m.daemon.CheckAndRecordRate("api_create", m.cfg.APICreateLimitHourly); err != nil {
			return store.SessionMeta{}, err
		}
	}

	id := req.ID
	if id == "" {
		prefix := slugify(req.Title)
		id = fmt.Sprintf("%s-%s", prefix, strings.ReplaceAll(uuid.NewString()[:6], "-", ""))
	}
	cwd := req.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	absCwd, err := filepath.Abs(cwd)
	if err == nil {
		cwd = absCwd
	}

	var defaultSchedules []templates.DefaultSchedule
	if req.Template != "" {
		scheds, terr := templates.Stamp(req.Template, cwd)
		if terr != nil {
			return store.SessionMeta{}, terr
		}
		defaultSchedules = scheds
	}

	kind := req.Kind
	if kind == "" {
		kind = templates.KindForTemplate(req.Template)
	}
	model := req.Model
	if model == "" {
		model = m.cfg.Model
	}

	// Automatic git worktree isolation for parallel coding workers!
	wtPath, wtBranch := "", ""
	if req.Worktree {
		if p, br, werr := m.createGitWorktree(cwd, id); werr == nil {
			wtPath = p
			wtBranch = br
			cwd = wtPath
		}
	}

	if err := os.MkdirAll(cwd, 0o755); err != nil {
		return store.SessionMeta{}, err
	}

	st, err := store.OpenSessionStore(m.cfg.SessionDBPath(id))
	if err != nil {
		return store.SessionMeta{}, err
	}
	if err := st.AcquireLease(m.holderID, "serve", 30*time.Second); err != nil {
		_ = st.Close()
		return store.SessionMeta{}, err
	}

	meta, err := st.InitOrLoadMeta(store.SessionMeta{
		ID:              id,
		Title:           req.Title,
		Kind:            kind,
		ParentSessionID: req.ParentSessionID,
		Template:        req.Template,
		Cwd:             cwd,
		WorktreePath:    wtPath,
		WorktreeBranch:  wtBranch,
		Model:           model,
	})
	if err != nil {
		_ = st.Close()
		return store.SessionMeta{}, err
	}

	act := m.registerActor(meta, st, false)

	for _, ds := range defaultSchedules {
		_ = m.daemon.AddSchedule(store.Schedule{
			ID:         "sch_" + strings.ReplaceAll(uuid.NewString()[:8], "-", ""),
			SessionID:  meta.ID,
			Name:       ds.Name,
			EverySec:   ds.EverySec,
			CheckCmd:   ds.CheckCmd,
			TargetMode: ds.TargetMode,
			Prompt:     ds.Prompt,
			Enabled:    true,
		})
	}

	if strings.TrimSpace(req.InitialPrompt) != "" {
		_, _ = act.store.EnqueueSubmission(store.DeliveryFollowUp, "create", req.InitialPrompt, nil)
		act.wake()
	}
	return meta, nil
}

func (m *Manager) createGitWorktree(repoDir, sessionID string) (string, string, error) {
	topCmd := exec.Command("git", "rev-parse", "--show-toplevel")
	topCmd.Dir = repoDir
	out, err := topCmd.Output()
	if err != nil {
		return "", "", err
	}
	repoRoot := strings.TrimSpace(string(out))
	// Ensure repository has at least one commit
	if err := exec.Command("git", "-C", repoRoot, "rev-parse", "--verify", "HEAD").Run(); err != nil {
		return "", "", err
	}

	wtDir := filepath.Join(m.cfg.WorktreesDir(), sessionID)
	if err := os.MkdirAll(filepath.Dir(wtDir), 0o755); err != nil {
		return "", "", err
	}
	branch := "tawl/" + sessionID
	addCmd := exec.Command("git", "-C", repoRoot, "worktree", "add", "-b", branch, wtDir, "HEAD")
	if out, err := addCmd.CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("git worktree add: %s: %w", string(out), err)
	}
	return wtDir, branch, nil
}

func (m *Manager) Submit(sessionID string, mode store.DeliveryMode, source, content string, attachments []string) error {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return err
	}
	if mode == "" {
		mode = store.DeliveryFollowUp
	}
	act.mu.Lock()
	busy := act.running
	act.mu.Unlock()

	// If session is idle and user sends --steer, treat it asfollow_up so a run starts immediately!
	effectiveMode := mode
	if mode == store.DeliverySteer && !busy {
		effectiveMode = store.DeliveryFollowUp
	}

	if _, err := act.store.EnqueueSubmission(effectiveMode, source, content, attachments); err != nil {
		return err
	}
	act.meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	runs, cost := act.store.SessionTotals()
	stStr := "idle"
	if busy {
		stStr = "running"
	}
	_ = m.daemon.UpsertSessionIndex(store.SessionIndexRow{
		SessionMeta:  act.meta,
		ActiveStatus: stStr,
		TotalRuns:    runs,
		TotalCostUSD: cost,
	})
	act.broadcast(engine.Event{
		Type:         engine.EventSubmission,
		SessionID:    sessionID,
		Source:       source,
		DeliveryMode: string(effectiveMode),
		Text:         content,
		Timestamp:    act.meta.UpdatedAt,
	})
	if effectiveMode == store.DeliveryFollowUp {
		act.wake()
	}
	return nil
}

func (m *Manager) CancelRun(sessionID string) error {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return err
	}
	act.mu.Lock()
	cancel := act.cancelRun
	act.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

func (m *Manager) CompactSession(ctx context.Context, sessionID, mode string) error {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return err
	}
	if mode == "" {
		mode = m.cfg.CompactMode
	}
	return act.eng.CompactNow(ctx, "", mode, 0)
}

func (m *Manager) ArchiveSession(sessionID string) error {
	act, err := m.ensureActor(sessionID)
	if err == nil {
		_ = m.CancelRun(sessionID)
		_ = act.store.SetArchived(true)
		if act.meta.WorktreePath != "" {
			pruneCleanWorktree(act.meta.WorktreePath)
		}
		_ = act.store.ReleaseLease(m.holderID)
		_ = act.store.Close()
		m.mu.Lock()
		delete(m.actors, sessionID)
		m.mu.Unlock()
	}
	return m.daemon.SetSessionArchived(sessionID, true)
}

func pruneCleanWorktree(wtPath string) {
	stCmd := exec.Command("git", "-C", wtPath, "status", "--porcelain")
	out, err := stCmd.Output()
	if err != nil || len(bytes.TrimSpace(out)) != 0 {
		return // Keep dirty worktrees untouched so uncommitted work is never lost!
	}
	commonCmd := exec.Command("git", "-C", wtPath, "rev-parse", "--git-common-dir")
	cOut, err := commonCmd.Output()
	if err != nil {
		return
	}
	gitCommon := filepath.Dir(strings.TrimSpace(string(cOut)))
	_ = exec.Command("git", "-C", gitCommon, "worktree", "remove", wtPath).Run()
}

func (m *Manager) ListSessions(includeArchived bool) ([]store.SessionIndexRow, error) {
	return m.daemon.ListSessions(includeArchived)
}

func (m *Manager) InspectSession(sessionID string, tail int) (store.SessionIndexRow, []store.Message, error) {
	row, err := m.daemon.GetSessionIndex(sessionID)
	if err != nil {
		return store.SessionIndexRow{}, nil, err
	}
	m.mu.Lock()
	act, ok := m.actors[sessionID]
	m.mu.Unlock()
	if ok {
		msgs, merr := act.store.ListRecentMessages("root", tail)
		return row, msgs, merr
	}
	st, err := store.OpenSessionStore(m.cfg.SessionDBPath(sessionID))
	if err != nil {
		return row, nil, err
	}
	defer st.Close()
	msgs, merr := st.ListRecentMessages("root", tail)
	return row, msgs, merr
}

func (m *Manager) PendingSubmissions(sessionID string) []store.Submission {
	m.mu.Lock()
	act, ok := m.actors[sessionID]
	m.mu.Unlock()
	if ok {
		subs, _ := act.store.ListPendingSubmissions()
		return subs
	}
	st, err := store.OpenSessionStore(m.cfg.SessionDBPath(sessionID))
	if err != nil {
		return nil
	}
	defer st.Close()
	subs, _ := st.ListPendingSubmissions()
	return subs
}

func (m *Manager) DaemonStore() *store.DaemonStore { return m.daemon }

// --- tools.SessionController Implementation ---

func (m *Manager) CreateWorkerSession(ctx context.Context, parentID, title, cwd, prompt, template, model string, worktree bool) (store.SessionMeta, error) {
	return m.CreateSession(CreateSessionReq{
		Title:           title,
		Kind:            store.KindWorker,
		ParentSessionID: parentID,
		Template:        template,
		Cwd:             cwd,
		Model:           model,
		Worktree:        worktree,
		InitialPrompt:   prompt,
	}, true)
}

func (m *Manager) SendToSession(ctx context.Context, sessionID, message string, mode store.DeliveryMode) error {
	if err := m.daemon.CheckAndRecordRate("api_message", m.cfg.APIMessageLimitHourly); err != nil {
		return err
	}
	return m.Submit(sessionID, mode, "session_send", message, nil)
}

func (m *Manager) ListSessionsSummary(ctx context.Context, includeArchived bool) (string, error) {
	rows, err := m.ListSessions(includeArchived)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Sessions (%d):\n", len(rows)))
	for _, r := range rows {
		sb.WriteString(fmt.Sprintf("- %s | kind=%s | status=%s | runs=%d | cost=$%.4f | title=%q | branch=%s | updated=%s\n",
			r.ID, r.Kind, r.ActiveStatus, r.TotalRuns, r.TotalCostUSD, r.Title, r.WorktreeBranch, r.UpdatedAt))
	}
	return sb.String(), nil
}

func (m *Manager) InspectSessionSummary(ctx context.Context, sessionID string, tailMessages int) (string, error) {
	row, msgs, err := m.InspectSession(sessionID, tailMessages)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Session %s (%s) — kind=%s status=%s cwd=%s branch=%s runs=%d cost=$%.4f\n",
		row.ID, row.Title, row.Kind, row.ActiveStatus, row.Cwd, row.WorktreeBranch, row.TotalRuns, row.TotalCostUSD))
	for _, msg := range msgs {
		sb.WriteString(fmt.Sprintf("\n[%s @ %s]\n", msg.Role, msg.CreatedAt))
		for _, p := range msg.Parts {
			if p.FunctionCall != nil {
				sb.WriteString(fmt.Sprintf("  call %s(%s)\n", p.FunctionCall.Name, string(p.FunctionCall.Args)))
			} else if p.FunctionResponse != nil {
				sb.WriteString(fmt.Sprintf("  result %s: %v\n", p.FunctionResponse.Name, p.FunctionResponse.Response["output"]))
			} else if !p.Thought && p.Text != "" {
				sb.WriteString(p.Text + "\n")
			}
		}
	}
	return sb.String(), nil
}

func (m *Manager) CancelSessionRun(ctx context.Context, sessionID string) error {
	return m.CancelRun(sessionID)
}

// --- Cheap Scheduler Loop (check.sh 0-token gate + --target fresh HEARTBEAT_OK silent archive) ---

func (m *Manager) schedulerLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.evalSchedulesOnce(time.Now())
		}
	}
}

func withinHoursWindow(now time.Time, window string) bool {
	window = strings.TrimSpace(window)
	if window == "" {
		return true
	}
	parts := strings.Split(window, "-")
	if len(parts) != 2 {
		return true
	}
	parseHM := func(s string) (int, bool) {
		hm := strings.Split(strings.TrimSpace(s), ":")
		if len(hm) != 2 {
			return 0, false
		}
		h, err1 := strconv.Atoi(hm[0])
		mn, err2 := strconv.Atoi(hm[1])
		if err1 != nil || err2 != nil {
			return 0, false
		}
		return h*60 + mn, true
	}
	startM, ok1 := parseHM(parts[0])
	endM, ok2 := parseHM(parts[1])
	if !ok1 || !ok2 {
		return true
	}
	curM := now.Hour()*60 + now.Minute()
	if startM <= endM {
		return curM >= startM && curM <= endM
	}
	return curM >= startM || curM <= endM
}

// TriggerScheduleNow executes a single schedule evaluation (used by schedulerLoop and tests).
func (m *Manager) TriggerScheduleNow(sc store.Schedule) {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)

	// 1. Single-flight check: skip if previous active_session_id is still running
	if sc.ActiveSessionID != "" {
		m.mu.Lock()
		hbAct, ok := m.actors[sc.ActiveSessionID]
		m.mu.Unlock()
		if ok {
			hbAct.mu.Lock()
			busy := hbAct.running
			hbAct.mu.Unlock()
			if busy {
				return
			}
		}
	}

	parentIdx, err := m.daemon.GetSessionIndex(sc.SessionID)
	if err != nil || parentIdx.Archived {
		return
	}

	// 2. Shell gate (--check CMD): empty stdout == 0 LLM tokens spent!
	checkStdout := ""
	if strings.TrimSpace(sc.CheckCmd) != "" {
		cctx, cancel := context.WithTimeout(m.ctx, 30*time.Second)
		cmd := exec.CommandContext(cctx, "bash", "-c", sc.CheckCmd)
		cmd.Dir = parentIdx.Cwd
		out, _ := cmd.CombinedOutput()
		cancel()
		checkStdout = strings.TrimSpace(string(out))
		if checkStdout == "" {
			_ = m.daemon.UpdateScheduleState(sc.ID, "", nowStr, "empty_ok (0 tokens)")
			return
		}
	}

	promptText := strings.TrimSpace(sc.Prompt)
	if promptText == "" {
		promptText = "Read HEARTBEAT.md and MEMORY.md. Reply exact HEARTBEAT_OK if nothing requires reporting."
	}
	if checkStdout != "" {
		promptText += "\n\n<check_output>\n" + checkStdout + "\n</check_output>"
	}

	if sc.TargetMode == "main" {
		_ = m.Submit(sc.SessionID, store.DeliveryFollowUp, "schedule:"+sc.Name, promptText, nil)
		_ = m.daemon.UpdateScheduleState(sc.ID, "", nowStr, "queued_main")
		return
	}

	// 3. --target fresh: Parent-Idle Gate! Skip/defer if parent CoS is currently running or already has pending follow_ups!
	if parentAct, perr := m.ensureActor(sc.SessionID); perr == nil {
		parentAct.mu.Lock()
		parentBusy := parentAct.running
		parentAct.mu.Unlock()
		if parentBusy || parentAct.store.HasPendingFollowUp() {
			_ = m.daemon.UpdateScheduleState(sc.ID, "", nowStr, "deferred_parent_busy")
			return
		}
	}

	hbID := fmt.Sprintf("hb-%s-%s", slugify(sc.Name), strings.ReplaceAll(uuid.NewString()[:6], "-", ""))
	_ = m.daemon.UpdateScheduleState(sc.ID, hbID, nowStr, "running_fresh")

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		hbMeta, cerr := m.CreateSession(CreateSessionReq{
			ID:              hbID,
			Title:           "Heartbeat: " + sc.Name,
			Kind:            store.KindHeartbeat,
			ParentSessionID: sc.SessionID,
			Cwd:             parentIdx.Cwd,
			Model:           parentIdx.Model,
			Worktree:        false,
		}, false)
		if cerr != nil {
			_ = m.daemon.UpdateScheduleState(sc.ID, "", nowStr, "error: "+cerr.Error())
			return
		}
		hbAct, aerr := m.ensureActor(hbMeta.ID)
		if aerr != nil {
			return
		}

		outcome, rerr := hbAct.eng.RunRootTurn(m.ctx, engine.TurnParams{
			TriggerSource: "schedule:" + sc.Name,
			DirectPrompt:  promptText,
		})
		if outcome.InputTokens > 0 || outcome.OutputTokens > 0 {
			_ = m.daemon.RecordUsage(store.UsageRecord{
				SessionID:       hbMeta.ID,
				ParentSessionID: sc.SessionID,
				Kind:            store.KindHeartbeat,
				Model:           hbMeta.Model,
				InputTokens:     outcome.InputTokens,
				CachedTokens:    outcome.CachedTokens,
				OutputTokens:    outcome.OutputTokens,
				CostUSD:         outcome.CostUSD,
			})
		}
		// Always auto-archive throwaway heartbeat session!
		_ = m.ArchiveSession(hbMeta.ID)

		if rerr != nil {
			_ = m.daemon.UpdateScheduleState(sc.ID, "", time.Now().UTC().Format(time.RFC3339Nano), "error: "+rerr.Error())
			return
		}
		reply := strings.TrimSpace(outcome.FinalText)
		if reply == "HEARTBEAT_OK" || reply == "" {
			// Silent discard — 0 bytes injected into main CoS session!
			_ = m.daemon.UpdateScheduleState(sc.ID, "", time.Now().UTC().Format(time.RFC3339Nano), "HEARTBEAT_OK (0 CoS tokens)")
			return
		}

		notice := FormatBoundedNotice(fmt.Sprintf("[HEARTBEAT NOTICE: %s]", sc.Name), hbMeta.ID, reply)
		_ = m.Submit(sc.SessionID, store.DeliveryFollowUp, "heartbeat_notice", notice, nil)
		_ = m.daemon.UpdateScheduleState(sc.ID, "", time.Now().UTC().Format(time.RFC3339Nano), "notified_parent")
	}()
}

func (m *Manager) evalSchedulesOnce(now time.Time) {
	scheds, err := m.daemon.ListSchedules("")
	if err != nil {
		return
	}
	for _, sc := range scheds {
		if !sc.Enabled || !withinHoursWindow(now, sc.HoursWindow) {
			continue
		}
		if sc.LastRunAt != "" {
			if lastT, perr := time.Parse(time.RFC3339Nano, sc.LastRunAt); perr == nil {
				if now.Sub(lastT) < time.Duration(sc.EverySec)*time.Second {
					continue
				}
			}
		}
		m.TriggerScheduleNow(sc)
	}
}
