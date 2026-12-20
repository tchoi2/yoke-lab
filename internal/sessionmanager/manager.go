package sessionmanager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/authz"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/engine"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/redact"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/templates"
	"github.com/tchoi2/yoke/internal/tools"
	"github.com/tchoi2/yoke/internal/tracker"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const MaxNoticeBytes = 2048

var (
	ErrDailyBudgetExceeded = errors.New("daily non-interactive USD budget exceeded")
	ErrSessionArchived     = errors.New("session is archived")
	ErrSessionExists       = errors.New("session already exists")
)

type CreateSessionReq struct {
	ID                     string            `json:"id,omitempty"`
	Title                  string            `json:"title"`
	Kind                   store.SessionKind `json:"kind,omitempty"`
	ParentSessionID        string            `json:"parent_session_id,omitempty"`
	Template               string            `json:"template,omitempty"`
	Cwd                    string            `json:"cwd"`
	Model                  string            `json:"model,omitempty"`
	Effort                 string            `json:"effort,omitempty"`
	Pinned                 *bool             `json:"pinned,omitempty"`
	Worktree               bool              `json:"worktree"`
	InitialPrompt          string            `json:"prompt,omitempty"`
	SendFirstMessage       bool              `json:"send_first_message,omitempty"`
	MaxDepth               int               `json:"max_depth,omitempty"`
	MaxAgents              int               `json:"max_agents,omitempty"`
	MaxLeafTools           int               `json:"max_leaf_tools,omitempty"`
	MaxToolRounds          int               `json:"max_tool_rounds,omitempty"`
	ProviderTimeoutSec     int               `json:"provider_timeout_sec,omitempty"`
	MaxOutputTokens        int               `json:"max_output_tokens,omitempty"`
	CompactMode            string            `json:"compact_mode,omitempty"`
	CompactTokens          int               `json:"compact_tokens,omitempty"`
	CompactPercent         int               `json:"compact_percent,omitempty"`
	VaultIDs               []string          `json:"vault_ids,omitempty"`
	EngineClass            string            `json:"engine_class,omitempty"`
	OwnerPrincipal         string            `json:"-"` // server-derived only
	Visibility             string            `json:"visibility,omitempty"`
	SenderPrincipal        string            `json:"-"` // server-derived only
	Origin                 string            `json:"-"` // server-derived only (default "native"; "import" on bundle import)
	ExistingWorktreePath   string            `json:"-"` // server-derived only (pre-validated import worktree)
	ExistingWorktreeBranch string            `json:"-"` // server-derived only (pre-validated import worktree branch)
}

type SessionMetaPatch struct {
	Title  *string `json:"title,omitempty"`
	Pinned *bool   `json:"pinned,omitempty"`
	Unread *bool   `json:"unread,omitempty"`
}

type SessionConfigPatch struct {
	Model              *string `json:"model,omitempty"`
	Effort             *string `json:"effort,omitempty"`
	CompactMode        *string `json:"compact_mode,omitempty"`
	CompactTokens      *int    `json:"compact_tokens,omitempty"`
	CompactPercent     *int    `json:"compact_percent,omitempty"`
	ReloadPrompt       *bool   `json:"reload_prompt,omitempty"`
	MemoryFile         *string `json:"memory_file,omitempty"`
	CompactPromptPath  *string `json:"compact_prompt_path,omitempty"`
	MaxToolRounds      *int    `json:"max_tool_rounds,omitempty"`
	ProviderTimeoutSec *int    `json:"provider_timeout_sec,omitempty"`
	MaxOutputTokens    *int    `json:"max_output_tokens,omitempty"`
	MaxDepth           *int      `json:"max_depth,omitempty"`
	MaxAgents          *int      `json:"max_agents,omitempty"`
	MaxLeafTools       *int      `json:"max_leaf_tools,omitempty"`
	VaultIDs           *[]string `json:"vault_ids,omitempty"`
	EngineClass        *string   `json:"engine_class,omitempty"`
}

// SandboxDriverStatus summarizes one configured remote sandbox driver's lazy
// connection state and advertised capabilities for GET /v1/status.
type SandboxDriverStatus struct {
	Name         string                      `json:"name"`
	State        string                      `json:"state"` // "unconnected" | "ok" | "error"
	MinIsolation string                      `json:"min_isolation,omitempty"`
	MaxIsolation string                      `json:"max_isolation,omitempty"`
	Error        string                      `json:"error,omitempty"`
	Capabilities *sandboxdriver.Capabilities `json:"capabilities,omitempty"`
}

// ReapPendingEnvironment summarizes a remote sandbox environment currently
// awaiting asynchronous teardown retries (including retired agents).
type ReapPendingEnvironment struct {
	AgentID    string `json:"agent_id"`
	AgentState string `json:"agent_state,omitempty"`
	EnvID      string `json:"env_id"`
	DriverName string `json:"driver_name,omitempty"`
	SandboxID  string `json:"sandbox_id,omitempty"`
	RemoteRef  string `json:"remote_ref,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

// RemoteEnvironmentError summarizes a remote environment with a persisted
// last_error (error, degraded, or sleeping after a failed turn/launch) for GET /v1/status.
type RemoteEnvironmentError struct {
	AgentID       string                `json:"agent_id"`
	AgentName     string                `json:"agent_name,omitempty"`
	AgentState    string                `json:"agent_state,omitempty"`
	EnvID         string                `json:"env_id"`
	EnvState      string                `json:"env_state"`
	DegradedSince string                `json:"degraded_since,omitempty"`
	DriverName    string                `json:"driver_name,omitempty"`
	SandboxID     string                `json:"sandbox_id,omitempty"`
	LastError     string                `json:"last_error"`
	UpdatedAt     string                `json:"updated_at,omitempty"`
	AutoRetry     *store.AgentAutoRetry `json:"auto_retry,omitempty"`
}

type HeldAgentStatus struct {
	AgentID     string `json:"agent_id"`
	AgentName   string `json:"agent_name,omitempty"`
	State       string `json:"state"`
	WrapperPID  int    `json:"wrapper_pid,omitempty"`
	ChildPID    int    `json:"child_pid,omitempty"`
	HeldAt      string `json:"held_at"`
	HeartbeatAt string `json:"heartbeat_at"`
	TTLSeconds  int    `json:"ttl_seconds"`
}

type SleepWakePathCounts struct {
	HotWake           int64 `json:"hot_wake"`
	WarmWake          int64 `json:"warm_wake"`
	ColdWake          int64 `json:"cold_wake"`
	RehydrateFallback int64 `json:"rehydrate_fallback"`
	UncleanRecovered  int64 `json:"unclean_recovered"`
}

type SleepPlacementStatus struct {
	PlacementKey       string `json:"placement_key"`
	HotCount           int    `json:"hot_count"`
	HotHeldMemoryBytes int64  `json:"hot_held_memory_bytes"`
	HotCapBytes        int64  `json:"hot_cap_bytes"`
}

type SleepStatus struct {
	TiersEnabled []string               `json:"tiers_enabled"`
	WakePaths    SleepWakePathCounts    `json:"wake_paths"`
	Placements   []SleepPlacementStatus `json:"placements"`
}

type ManagerStatus struct {
	ListenAddr              string                   `json:"listen_addr,omitempty"`
	WebURLs                 []string                 `json:"web_urls,omitempty"`
	ArchiveAfter            string                   `json:"archive_after,omitempty"`
	ModelInFlight           int                      `json:"model_in_flight"`
	ModelLimit              int                      `json:"model_limit"`
	APIShareUsed            int                      `json:"api_share_used"`
	APIModelShare           int                      `json:"api_model_share"`
	ToolInFlight            int                      `json:"tool_in_flight"`
	ToolLimit               int                      `json:"tool_limit"`
	TodaySpendUSD           float64                  `json:"today_spend_usd"`
	CostCapacityBilled      bool                     `json:"cost_capacity_billed,omitempty"`
	CostCapacityModels      []string                 `json:"cost_capacity_models,omitempty"`
	CostUntracked           bool                     `json:"cost_untracked,omitempty"`
	CostUntrackedModels     []string                 `json:"cost_untracked_models,omitempty"`
	DailyBudgetUSD          float64                  `json:"daily_budget_usd"`
	ActiveSessions          int                      `json:"active_sessions"`
	HeldAgents              []HeldAgentStatus        `json:"held_agents,omitempty"`
	SandboxDrivers          []SandboxDriverStatus    `json:"sandbox_drivers,omitempty"`
	ReapPendingEnvironments []ReapPendingEnvironment `json:"reap_pending_environments,omitempty"`
	RemoteEnvironmentErrors []RemoteEnvironmentError `json:"remote_environment_errors,omitempty"`
	WorkLostCount           int                      `json:"work_lost_count,omitempty"`
	WorkLostNotices         []store.WorkLostNotice   `json:"work_lost_notices,omitempty"`
	LocalIsolation          string                   `json:"local_isolation,omitempty"`
	I1AgentCount            int                      `json:"i1_agent_count,omitempty"`
	Goroutines              int                      `json:"goroutines,omitempty"`
	// SandboxIsolation is the live local runtime isolation state: configured
	// [sandbox] require mode, verified/unverified/advisory state, and the last
	// host prerequisite probe (timestamp, outcome, missing checks).
	SandboxIsolation *sandbox.IsolationStatus `json:"sandbox_isolation,omitempty"`
	// Sleep holds read-only tiered sleep counters and per-placement hot totals
	// when tiered sleep is enabled or has recorded activity.
	Sleep *SleepStatus `json:"sleep,omitempty"`
}

type FullSessionDetails struct {
	Session          store.SessionIndexRow     `json:"session"`
	SessionDBPath    string                    `json:"session_db_path"`
	Config           store.SessionConfig       `json:"config"`
	Derived          store.DerivedSessionState `json:"derived"`
	Usage            store.SessionUsage        `json:"usage"`
	Inbox            store.SessionInbox        `json:"inbox"`
	Schedules        []store.Schedule          `json:"schedules"`
	Messages         []store.Message           `json:"messages"`
	ActiveSteps      []store.ActiveToolStep    `json:"active_steps,omitempty"`
	ActiveRunStart   string                    `json:"active_run_start,omitempty"`
	FailedRuns       map[string]string         `json:"failed_runs,omitempty"`
	Models           []provider.ModelSpec      `json:"models"`
	Providers        []provider.ProviderStatus `json:"providers"`
	ContextWindow    int                       `json:"context_window"`
	EffectiveCompact int                       `json:"effective_compact"`
}

type sessionActor struct {
	meta      store.SessionMeta
	store     *store.SessionStore
	eng       *engine.Engine
	wakeCh    chan struct{}
	stopCh    chan struct{}
	doneCh    chan struct{}
	closedCh  chan struct{}
	stopOnce  sync.Once
	closeOnce sync.Once
	trajWG    sync.WaitGroup

	mu          sync.Mutex
	running     bool
	closing     bool
	lastActive  time.Time
	cancelRun   context.CancelFunc
	lastOutcome engine.TurnOutcome
	subs        map[chan engine.Event]struct{}
}

func (a *sessionActor) markClosed() {
	a.closeOnce.Do(func() {
		close(a.closedCh)
	})
}

func (a *sessionActor) touch() {
	a.mu.Lock()
	a.lastActive = time.Now()
	a.mu.Unlock()
}

func (a *sessionActor) stop() {
	a.stopOnce.Do(func() {
		close(a.stopCh)
	})
	a.mu.Lock()
	for ch := range a.subs {
		delete(a.subs, ch)
		close(ch)
	}
	a.mu.Unlock()
}

func (a *sessionActor) isStopped() bool {
	select {
	case <-a.stopCh:
		return true
	default:
		return false
	}
}

func (a *sessionActor) isClosing() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closing || a.isStopped()
}

func (a *sessionActor) isRunning() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.running
}

func (a *sessionActor) snapshotMeta() store.SessionMeta {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.meta
}

// pinTrajectoryAccess increments trajWG if the actor is not closing/stopped
// (and, when rejectArchived is true, not archived), preventing concurrent
// ArchiveSession/CloseIdleActors/Close from closing a.store while a trajectory
// read or write is in flight.
func (a *sessionActor) pinTrajectoryAccess(rejectArchived bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closing || a.isStopped() {
		return false
	}
	if rejectArchived && a.meta.Archived {
		return false
	}
	a.trajWG.Add(1)
	return true
}

type Manager struct {
	cfg         config.Config
	daemon      store.Store
	prov        provider.Provider
	tracker     tracker.TrackerLink
	specIndex   *spec.Index
	descriptors *spec.DescriptorCatalog
	holderID    string

	modelSem    chan struct{}
	apiShareSem chan struct{}
	leafToolSem chan struct{}

	mu                  sync.Mutex
	retireMu            sync.Mutex
	unloadedSessionMu   sync.Mutex
	actors              map[string]*sessionActor
	ctx                 context.Context
	cancel              context.CancelFunc
	wg                  sync.WaitGroup
	localHost           string
	pidAlive            func(int) bool
	nowFn               func() time.Time
	crossHarnessSpawner func(ctx context.Context, req tools.CrossHarnessWorkerReq) (tools.CrossHarnessWorkerResp, error)
	sessionTokenRevoker func(sessionID string) int
	sandbox             sandbox.Provider
	isolationStatus     func() sandbox.IsolationStatus
	remoteCheckRunner   RemoteCheckCmdRunner

	// Optional hooks for deterministic concurrency & crash-recovery tests (nil in production).
	testAfterStopHook           func(id string)
	testAfterSubmitEnsureHook   func(id string)
	testBeforeRunTurnHook       func(id string)
	testBeforeSessionInsertHook func(sessionID string, inboxItemID int64) error
	testBeforeMarkDeliveredHook func(sessionID string, inboxItemID, subID int64) error
}

func defaultPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	if idx := bytes.LastIndexByte(b, ')'); idx >= 0 && idx+2 < len(b) {
		if b[idx+2] == 'Z' || b[idx+2] == 'X' {
			return false
		}
	}
	return true
}

func New(cfg config.Config, daemon store.Store, prov provider.Provider) (*Manager, error) {
	cfg.Normalize()
	_ = templates.EnsureBuiltinTemplatesOnDisk()
	if err := os.MkdirAll(cfg.SessionsDir(), 0o700); err != nil {
		return nil, err
	}
	specIdx, err := spec.NewIndexWithBlobStore(cfg.SpecsDir, daemon)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		cfg:         cfg,
		daemon:      daemon,
		prov:        prov,
		tracker:     tracker.Noop{},
		specIndex:   specIdx,
		descriptors: spec.DefaultDescriptorCatalog(),
		holderID:    "mgr_" + uuid.NewString(),
		modelSem:    make(chan struct{}, cfg.ModelLimit),
		apiShareSem: make(chan struct{}, cfg.APIModelShare),
		leafToolSem: make(chan struct{}, cfg.ToolLimit),
		actors:      make(map[string]*sessionActor),
		ctx:         ctx,
		cancel:      cancel,
		localHost:   strings.TrimSpace(host),
		pidAlive:    defaultPIDAlive,
		nowFn:       time.Now,
	}
	if err := m.recoverExistingSessions(); err != nil {
		cancel()
		return nil, err
	}
	if err := m.ReconcilePendingInbox(); err != nil {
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
	actors := make([]*sessionActor, 0, len(m.actors))
	for _, a := range m.actors {
		a.mu.Lock()
		a.closing = true
		a.mu.Unlock()
		actors = append(actors, a)
	}
	m.mu.Unlock()
	for _, a := range actors {
		a.stop()
		a.trajWG.Wait()
		_ = a.store.ReleaseLease(m.holderID)
		_ = a.store.Close()
		m.mu.Lock()
		if cur, ok := m.actors[a.meta.ID]; ok && cur == a {
			delete(m.actors, a.meta.ID)
		}
		m.mu.Unlock()
		a.markClosed()
	}
}

// SetSessionTokenRevoker registers a callback (typically c9ingest.TokenRegistry.RevokeSession)
// invoked automatically when a session is archived or its owning agent is retired.
func (m *Manager) SetSessionTokenRevoker(fn func(sessionID string) int) {
	m.mu.Lock()
	m.sessionTokenRevoker = fn
	m.mu.Unlock()
}

func (m *Manager) revokeSessionTokens(sessionID string) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return
	}
	m.mu.Lock()
	fn := m.sessionTokenRevoker
	m.mu.Unlock()
	if fn != nil {
		fn(sid)
	}
}

func (m *Manager) CatalogModels() []provider.ModelSpec {
	if cp, ok := m.prov.(provider.CatalogProvider); ok {
		return cp.CatalogModels()
	}
	return provider.BuiltinModels
}

func (m *Manager) ListTemplates() []templates.TemplateInfo {
	return templates.ListTemplates()
}

func (m *Manager) ProviderStatuses() []provider.ProviderStatus {
	if cp, ok := m.prov.(provider.CatalogProvider); ok {
		return cp.ProviderStatuses()
	}
	return nil
}

func (m *Manager) preferredDefaultModel() string {
	if cp, ok := m.prov.(provider.CatalogProvider); ok {
		return cp.PreferredModel(m.cfg.Model)
	}
	return m.cfg.Model
}

func (m *Manager) Status() ManagerStatus {
	m.mu.Lock()
	actCnt := len(m.actors)
	m.mu.Unlock()
	untrackedModels := m.daemon.TodayUntrackedModels()
	capacityModels := m.daemon.TodayCapacityBilledModels()
	var iso *sandbox.IsolationStatus
	m.mu.Lock()
	isoFn := m.isolationStatus
	m.mu.Unlock()
	if isoFn != nil {
		st := isoFn()
		iso = &st
	}
	return ManagerStatus{
		SandboxIsolation:    iso,
		ListenAddr:          m.cfg.ListenAddr,
		WebURLs:             m.cfg.WebURLs(),
		ArchiveAfter:        m.cfg.ArchiveAfter,
		ModelInFlight:       len(m.modelSem),
		ModelLimit:          m.cfg.ModelLimit,
		APIShareUsed:        len(m.apiShareSem),
		APIModelShare:       m.cfg.APIModelShare,
		ToolInFlight:        len(m.leafToolSem),
		ToolLimit:           m.cfg.ToolLimit,
		TodaySpendUSD:       m.daemon.TodaySpendUSD(false),
		CostCapacityBilled:  len(capacityModels) > 0,
		CostCapacityModels:  capacityModels,
		CostUntracked:       len(untrackedModels) > 0,
		CostUntrackedModels: untrackedModels,
		DailyBudgetUSD:      m.cfg.DailyBudgetUSD,
		ActiveSessions:      actCnt,
		Goroutines:          runtime.NumGoroutine(),
	}
}

func (m *Manager) effectiveBudgetReason(sessionID, parentID string) string {
	if m.cfg.DailyBudgetUSD > 0 {
		return fmt.Sprintf("daily_budget_usd=$%.4f", m.cfg.DailyBudgetUSD)
	}
	if m.daemon == nil {
		return ""
	}
	cur := strings.TrimSpace(sessionID)
	if cur != "" {
		if agt, err := m.daemon.GetAgent(cur); err == nil && agt.BudgetUSD > 0 {
			return fmt.Sprintf("agent budget_usd=$%.4f", agt.BudgetUSD)
		}
	}
	ancID := strings.TrimSpace(parentID)
	if ancID == "" && cur != "" {
		if pid, err := m.daemon.GetAgentParentID(cur); err == nil {
			ancID = strings.TrimSpace(pid)
		}
	}
	visited := make(map[string]bool)
	for hop := 0; ancID != "" && hop < 32 && !visited[ancID]; hop++ {
		visited[ancID] = true
		if anc, err := m.daemon.GetAgent(ancID); err == nil && anc.BudgetUSD > 0 {
			return fmt.Sprintf("ancestor %s budget_usd=$%.4f", anc.ID, anc.BudgetUSD)
		}
		pid, err := m.daemon.GetAgentParentID(ancID)
		if err != nil {
			break
		}
		ancID = strings.TrimSpace(pid)
	}
	return ""
}

func (m *Manager) checkUntrackedModelBudget(ctx context.Context, sessionID, parentID, model string, perTurn bool) error {
	mod := strings.TrimSpace(model)
	if mod == "" {
		return nil
	}
	kind, _ := provider.ClassifyModelPricing(ctx, m.prov, mod)
	if kind != provider.PricingUntracked {
		return nil
	}
	budgetReason := m.effectiveBudgetReason(sessionID, parentID)
	if budgetReason == "" {
		return nil
	}
	if !m.cfg.AllowUntrackedCost {
		return fmt.Errorf("model %q has unknown pricing and cannot run under configured budget (%s); set allow_untracked_cost = true to opt in: %w",
			mod, budgetReason, store.ErrUntrackedModelBudgetBlocked)
	}
	if perTurn {
		warn := fmt.Sprintf("model %q has unknown pricing running under configured budget (%s) with allow_untracked_cost=true", mod, budgetReason)
		fmt.Fprintf(os.Stderr, "yoke: WARNING: session %s: %s\n", sessionID, warn)
		if m.daemon != nil && strings.TrimSpace(sessionID) != "" {
			_, _ = m.daemon.RecordAgentEvent(sessionID, "untracked_cost.warning", warn, time.Now().UTC())
		}
	}
	return nil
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

func (m *Manager) buildActorIndexRow(act *sessionActor) store.SessionIndexRow {
	meta, err := act.store.GetMeta()
	if err == nil {
		act.mu.Lock()
		act.meta = meta
		act.mu.Unlock()
	} else {
		meta = act.snapshotMeta()
	}
	sc, _ := act.store.GetSessionConfig()
	ds := act.store.DeriveState(act.isRunning())
	usage := act.store.UsageTotals()
	failed := act.store.LastRunFailed()

	return store.SessionIndexRow{
		SessionMeta:   meta,
		Model:         sc.Model,
		Effort:        sc.Effort,
		ActiveStatus:  ds.UIState,
		IsSettled:     ds.IsSettled,
		LastRunFailed: failed,
		TotalRuns:     usage.TotalRuns,
		InputTokens:   usage.InputTokens,
		CachedTokens:  usage.CachedTokens,
		OutputTokens:  usage.OutputTokens,
		TotalCostUSD:  usage.TotalCostUSD,
	}
}

func (m *Manager) syncActorIndex(act *sessionActor) store.SessionIndexRow {
	row := m.buildActorIndexRow(act)
	_ = m.daemon.UpsertSessionIndex(row)
	_ = m.daemon.SyncSessionState(row)
	return row
}

func (m *Manager) recoverExistingSessions() error {
	rows, err := m.daemon.ListSessions(false)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if r.IsSettled && r.ActiveStatus == "idle" {
			dbPath := m.cfg.SessionDBPath(r.ID)
			if _, statErr := os.Stat(dbPath); statErr != nil {
				continue
			}
			st, oerr := store.OpenSessionStore(dbPath)
			if oerr != nil {
				continue
			}
			ds := st.DeriveState(false)
			hasPending := st.HasPendingFollowUp()
			_ = st.Close()
			if ds.IsSettled && ds.UIState == "idle" && !hasPending {
				continue
			}
		}
		_, _ = m.ensureActor(r.ID)
	}
	return nil
}

func (m *Manager) ensureActor(id string) (*sessionActor, error) {
	for {
		for {
			m.mu.Lock()
			a, ok := m.actors[id]
			m.mu.Unlock()
			if !ok {
				break
			}
			if a.isClosing() {
				<-a.closedCh
				continue
			}
			a.touch()
			return a, nil
		}

		m.unloadedSessionMu.Lock()
		m.mu.Lock()
		if a, ok := m.actors[id]; ok {
			m.mu.Unlock()
			m.unloadedSessionMu.Unlock()
			if a.isClosing() {
				<-a.closedCh
				continue
			}
			a.touch()
			return a, nil
		}
		m.mu.Unlock()

		dbPath := m.cfg.SessionDBPath(id)
		if _, err := os.Stat(dbPath); err != nil {
			m.unloadedSessionMu.Unlock()
			return nil, fmt.Errorf("session %q not found", id)
		}
		st, err := store.OpenSessionStore(dbPath)
		if err != nil {
			m.unloadedSessionMu.Unlock()
			return nil, err
		}
		if err := st.AcquireLease(m.holderID, "serve", 30*time.Second); err != nil {
			_ = st.Close()
			m.unloadedSessionMu.Unlock()
			return nil, err
		}
		meta, err := st.GetMeta()
		if err != nil {
			_ = st.Close()
			m.unloadedSessionMu.Unlock()
			return nil, err
		}
		if meta.Archived {
			_ = st.ReleaseLease(m.holderID)
			_ = st.Close()
			m.unloadedSessionMu.Unlock()
			return nil, fmt.Errorf("%w: %s", ErrSessionArchived, id)
		}

		// Note: Do NOT auto-replay or auto-wipe unfinished runs/steps on startup!
		// If liveRuns > 0 or openSteps > 0 with no runner, DeriveState(false) == "paused" -> awaits explicit Resume!
		act := m.registerActor(meta, st)
		m.unloadedSessionMu.Unlock()
		if act.isClosing() {
			<-act.closedCh
			continue
		}
		return act, nil
	}
}

func (m *Manager) registerActor(meta store.SessionMeta, st *store.SessionStore) *sessionActor {
	m.mu.Lock()
	if existing, ok := m.actors[meta.ID]; ok {
		m.mu.Unlock()
		_ = st.Close()
		return existing
	}

	sc, _ := st.GetSessionConfig()
	sessCfg := m.cfg
	if sc.Model != "" {
		sessCfg.Model = sc.Model
	}
	if sc.Effort != "" {
		sessCfg.Effort = sc.Effort
	}

	act := &sessionActor{
		meta:       meta,
		store:      st,
		wakeCh:     make(chan struct{}, 1),
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
		closedCh:   make(chan struct{}),
		lastActive: time.Now(),
		subs:       make(map[chan engine.Event]struct{}),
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

	row := m.syncActorIndex(act)

	m.wg.Add(1)
	go m.runActorLoop(act)

	// Only auto-wake if session is 'idle' (NOT 'paused' awaiting explicit Resume!)
	if row.ActiveStatus == "idle" && st.HasPendingFollowUp() {
		act.wake()
	}
	return act
}

func (a *sessionActor) wake() {
	if a.isClosing() {
		return
	}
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
	for {
		act, err := m.ensureActor(sessionID)
		if err != nil {
			return nil, nil, err
		}
		ch := make(chan engine.Event, 128)
		act.mu.Lock()
		if act.closing || act.isStopped() {
			closedCh := act.closedCh
			act.mu.Unlock()
			<-closedCh
			continue
		}
		act.subs[ch] = struct{}{}
		act.lastActive = time.Now()
		act.mu.Unlock()
		unsub := func() {
			act.mu.Lock()
			if _, ok := act.subs[ch]; ok {
				delete(act.subs, ch)
				close(ch)
			}
			act.lastActive = time.Now()
			act.mu.Unlock()
		}
		return ch, unsub, nil
	}
}

func (m *Manager) runActorLoop(act *sessionActor) {
	defer close(act.doneCh)
	defer m.wg.Done()
	leaseTicker := time.NewTicker(10 * time.Second)
	defer leaseTicker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case <-act.stopCh:
			return
		case <-leaseTicker.C:
			_ = act.store.AcquireLease(m.holderID, "serve", 30*time.Second)
		case <-act.wakeCh:
			for m.ctx.Err() == nil && !act.isStopped() {
				// Never start a new turn if session has paused/orphaned runs awaiting Resume!
				if ds := act.store.DeriveState(false); ds.UIState == "paused" {
					m.syncActorIndex(act)
					break
				}
				if !act.store.HasPendingFollowUp() {
					break
				}

				runCtx, cancelRun := context.WithCancel(m.ctx)
				act.mu.Lock()
				act.running = true
				act.lastActive = time.Now()
				act.cancelRun = cancelRun
				act.mu.Unlock()

				sc, _ := act.store.GetSessionConfig()
				row := m.syncActorIndex(act)
				row.ActiveStatus = "running"
				_ = m.daemon.UpsertSessionIndex(row)
				_ = m.daemon.SyncSessionState(row)

				meta := act.snapshotMeta()
				var activeFoundingTask *store.Task
				if agt, aerr := m.daemon.GetAgent(meta.ID); aerr == nil && agt.FoundingTaskID != "" {
					if ft, terr := m.daemon.GetTask(agt.FoundingTaskID); terr == nil && (ft.Status == store.TaskStatusQueued || ft.Status == store.TaskStatusRunning) {
						ft.Status = store.TaskStatusRunning
						ft.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
						_ = m.daemon.UpsertTask(ft)
						activeFoundingTask = &ft
					}
				}

				if m.testBeforeRunTurnHook != nil {
					m.testBeforeRunTurnHook(meta.ID)
				}
				var (
					outcome engine.TurnOutcome
					err     error
				)
				if berr := m.checkUntrackedModelBudget(runCtx, meta.ID, meta.ParentSessionID, sc.Model, true); berr != nil {
					err = berr
					// Withdraw queued submissions so the actor does not spin-loop on a permanent budget block.
					if sub, serr := act.store.ListPendingSubmissions(); serr == nil {
						for _, s := range sub {
							if s.State == store.SubStateQueued {
								_ = act.store.WithdrawSubmission(s.ID)
							}
						}
					}
					act.broadcast(engine.Event{Type: engine.EventError, Text: berr.Error(), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)})
				} else {
					outcome, err = act.eng.RunRootTurn(runCtx, engine.TurnParams{})
				}
				wasCanceled := errors.Is(err, context.Canceled) || errors.Is(runCtx.Err(), context.Canceled)
				cancelRun()

				if outcome.InputTokens > 0 || outcome.OutputTokens > 0 || outcome.CostCapacityBilled || outcome.CostUntracked {
					_ = m.daemon.RecordUsage(store.UsageRecord{
						SessionID:           meta.ID,
						ParentSessionID:     meta.ParentSessionID,
						Kind:                meta.Kind,
						Model:               sc.Model,
						InputTokens:         outcome.InputTokens,
						CachedTokens:        outcome.CachedTokens,
						OutputTokens:        outcome.OutputTokens,
						CostUSD:             outcome.CostUSD,
						CostCapacityBilled:  outcome.CostCapacityBilled,
						CostUntracked:       outcome.CostUntracked,
						CostUntrackedReason: outcome.CostUntrackedReason,
					})
				}

				act.mu.Lock()
				act.running = false
				act.lastActive = time.Now()
				act.cancelRun = nil
				act.lastOutcome = outcome
				act.mu.Unlock()

				m.syncActorIndex(act)
				meta = act.snapshotMeta()

				if activeFoundingTask != nil && !wasCanceled && (outcome.RunID != "" || err != nil) {
					completedAt := time.Now().UTC().Format(time.RFC3339Nano)
					evType := "task.completed"
					activeFoundingTask.Status = store.TaskStatusCompleted
					activeFoundingTask.Outcome = "completed"
					activeFoundingTask.Report = FormatBoundedNotice("", meta.ID, outcome.FinalText)
					if err != nil {
						evType = "task.failed"
						activeFoundingTask.Status = store.TaskStatusFailed
						activeFoundingTask.Outcome = "failed"
						activeFoundingTask.Report = FormatBoundedNotice("", meta.ID, fmt.Sprintf("Error: %v\n%s", err, outcome.FinalText))
					}
					activeFoundingTask.UpdatedAt = completedAt
					activeFoundingTask.CompletedAt = completedAt

					donePayload, _ := json.Marshal(map[string]any{
						"run_id":        outcome.RunID,
						"outcome":       activeFoundingTask.Outcome,
						"input_tokens":  outcome.InputTokens,
						"cached_tokens": outcome.CachedTokens,
						"output_tokens": outcome.OutputTokens,
						"cost_usd":      outcome.CostUSD,
					})
					_, _ = act.store.AppendTrajectoryEvent(store.TrajectoryEvent{
						Layer:       store.LayerLifecycle,
						Type:        evType,
						AgentID:     meta.ID,
						TaskID:      activeFoundingTask.ID,
						SessionID:   meta.ID,
						Harness:     "yoke",
						Trusted:     true,
						PayloadJSON: string(donePayload),
					})
					_ = m.emitTrackerEvent(tracker.DomainEvent{
						Type:      evType,
						AgentID:   meta.ID,
						TaskID:    activeFoundingTask.ID,
						SessionID: meta.ID,
						Outcome:   activeFoundingTask.Outcome,
						Report:    activeFoundingTask.Report,
					})
					_ = m.daemon.UpsertTask(*activeFoundingTask)
				}

				if meta.Kind == store.KindWorker && meta.ParentSessionID != "" && outcome.RunID != "" {
					m.deliverWorkerNotice(meta, outcome, err)
				}
			}
		}
	}
}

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
	_, _ = m.SubmitTyped(meta.ParentSessionID, store.SubKindReport, store.DeliveryReport, "worker_notice:"+meta.ID, notice, nil)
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

	isBot := req.Kind == store.KindBot || (req.Kind == "" && strings.TrimSpace(req.Template) != "")

	id := strings.TrimSpace(req.ID)
	if id != "" {
		// Never allow CreateSession to hijack, re-initialize, or widen visibility on an existing ID.
		m.mu.Lock()
		_, actorExists := m.actors[id]
		m.mu.Unlock()
		if actorExists {
			return store.SessionMeta{}, fmt.Errorf("%w: %s", ErrSessionExists, id)
		}
		if _, err := m.daemon.GetSessionIndex(id); err == nil {
			return store.SessionMeta{}, fmt.Errorf("%w: %s", ErrSessionExists, id)
		}
		if _, err := m.daemon.GetAgent(id); err == nil {
			return store.SessionMeta{}, fmt.Errorf("%w: %s", ErrSessionExists, id)
		}
		if _, err := os.Stat(m.cfg.SessionDBPath(id)); err == nil {
			return store.SessionMeta{}, fmt.Errorf("%w: %s", ErrSessionExists, id)
		}
	} else {
		if isBot {
			base := req.Title
			if strings.TrimSpace(base) == "" {
				base = req.Template
			}
			candidate := slugify(base)
			_, dbErr := os.Stat(m.cfg.SessionDBPath(candidate))
			_, dirErr := os.Stat(filepath.Join(templates.UserBotsDir(), candidate))
			if os.IsNotExist(dbErr) && os.IsNotExist(dirErr) {
				id = candidate
			} else {
				id = fmt.Sprintf("%s-%s", candidate, strings.ReplaceAll(uuid.NewString()[:6], "-", ""))
			}
		} else {
			prefix := slugify(req.Title)
			id = fmt.Sprintf("%s-%s", prefix, strings.ReplaceAll(uuid.NewString()[:6], "-", ""))
		}
	}

	cwd := strings.TrimSpace(req.Cwd)
	if cwd == "" {
		if isBot {
			cwd = filepath.Join(templates.UserBotsDir(), id)
		} else {
			cwd, _ = os.Getwd()
		}
	} else if strings.HasPrefix(cwd, "~/") {
		if home, herr := os.UserHomeDir(); herr == nil {
			cwd = filepath.Join(home, cwd[2:])
		}
	}
	if absCwd, err := filepath.Abs(cwd); err == nil {
		cwd = absCwd
	}

	var defaultSchedules []templates.DefaultSchedule
	var botManifest *templates.SessionManifest
	if isBot || strings.TrimSpace(req.Template) != "" {
		tmplName := strings.TrimSpace(req.Template)
		if tmplName == "" {
			tmplName = "chief-of-staff"
		}
		req.Template = tmplName
		manifest, scheds, terr := templates.ProvisionBot(tmplName, cwd)
		if terr != nil {
			return store.SessionMeta{}, terr
		}
		botManifest = &manifest
		defaultSchedules = scheds
		if strings.TrimSpace(req.Title) == "" {
			req.Title = manifest.Name
		}
	}

	kind := req.Kind
	if kind == "" {
		kind = templates.KindForTemplate(req.Template)
	}

	// Bots (e.g. Chief-of-Staff) are pinned by default per .yoke/session.json!
	pinned := kind == store.KindBot || req.Template == "chief-of-staff" || id == "cos"
	if botManifest != nil {
		pinned = botManifest.Pinned
	}
	if req.Pinned != nil {
		pinned = *req.Pinned
	}

	catalog := m.CatalogModels()
	parentModel, parentEffort := "", ""
	parentEngineClass := ""
	var parentVaultIDs []string
	if req.ParentSessionID != "" {
		if psc, perr := m.GetSessionConfig(req.ParentSessionID); perr == nil {
			parentModel = psc.Model
			parentEffort = psc.Effort
			parentEngineClass = psc.EngineClass
			parentVaultIDs = psc.VaultIDs
		}
		if parentModel == "" {
			if pRow, perr := m.daemon.GetSessionIndex(req.ParentSessionID); perr == nil {
				parentModel = pRow.Model
				parentEffort = pRow.Effort
			}
		}
	}

	vaultIDs := store.NormalizeVaultIDs(req.VaultIDs)
	engineClass := strings.ToLower(strings.TrimSpace(req.EngineClass))
	if parentEngineClass == store.EngineClassLocalOnlyAirlock {
		// Child sessions spawned from a local_only_airlock enclave MUST remain sealed inside the enclave.
		if engineClass != "" && engineClass != store.EngineClassLocalOnlyAirlock {
			return store.SessionMeta{}, fmt.Errorf("%w: child of local_only_airlock session cannot downgrade engine_class to %q", store.ErrPolicyViolation, engineClass)
		}
		engineClass = store.EngineClassLocalOnlyAirlock
		if len(vaultIDs) == 0 && len(parentVaultIDs) > 0 {
			vaultIDs = append([]string(nil), parentVaultIDs...)
		}
	}
	if m.cfg.AILab.Enabled {
		if len(vaultIDs) > 0 {
			if err := m.validateAllowedVaults(vaultIDs); err != nil {
				return store.SessionMeta{}, err
			}
			if engineClass == "" {
				engineClass = store.EngineClassLocalOnlyAirlock
			}
			if engineClass == store.EngineClassCloudAgy {
				return store.SessionMeta{}, fmt.Errorf("%w: vault-bound sessions cannot use engine_class %q; use local_only_airlock or local_default", store.ErrPolicyViolation, engineClass)
			}
		}
		if m.cfg.AILab.LocalOnly {
			if engineClass == store.EngineClassCloudAgy {
				return store.SessionMeta{}, fmt.Errorf("%w: cloud_agy engine_class is disabled for this local-only account", store.ErrPolicyViolation)
			}
			if engineClass == "" {
				engineClass = store.EngineClassLocalDefault
			}
		}
	}

	model := strings.TrimSpace(req.Model)
	if model == "" {
		if parentModel != "" {
			model = parentModel // Child sessions inherit parent's model unless specified!
		} else {
			model = m.preferredDefaultModel()
		}
		if (engineClass == store.EngineClassLocalOnlyAirlock || m.cfg.AILab.LocalOnly) && !store.IsLocalModelID(model) {
			model = m.preferredLocalModel(catalog)
		}
	} else {
		model = provider.ResolveModelID(model, catalog)
		if fromAgentAPI {
			for _, spec := range catalog {
				if strings.EqualFold(spec.ID, model) && !spec.Available {
					return store.SessionMeta{}, fmt.Errorf("cannot create session with model %q: %s API key is not configured yet (add via Web UI 🔑 Add API Keys or `yoke setup`)", model, strings.ToUpper(spec.Provider))
				}
			}
		}
	}
	if m.cfg.AILab.Enabled || engineClass != "" {
		if err := store.ValidateModelForEngineClass(engineClass, model, m.cfg.AILab.LocalOnly); err != nil {
			return store.SessionMeta{}, err
		}
	}

	if err := m.checkUntrackedModelBudget(m.ctx, id, req.ParentSessionID, model, false); err != nil {
		return store.SessionMeta{}, err
	}

	rawEffort := strings.TrimSpace(req.Effort)
	if rawEffort == "" {
		if req.ParentSessionID != "" && parentEffort != "" && (strings.TrimSpace(req.Model) == "" || model == parentModel) {
			rawEffort = parentEffort // Inherit parent's effort when matching parent's model
		} else if strings.TrimSpace(req.Model) == "" && m.cfg.Effort != "" {
			rawEffort = m.cfg.Effort
		}
	}
	effort := provider.NormalizeEffort(model, rawEffort, catalog)

	scfg := store.DefaultSessionConfig(model)
	scfg.Effort = effort
	scfg.CompactMode = m.cfg.CompactMode
	scfg.CompactPercent = m.cfg.CompactPercent
	scfg.CompactTokens = m.cfg.CompactTokens
	scfg.ReloadPrompt = m.cfg.ReloadPrompt
	scfg.MemoryFile = m.cfg.MemoryFile

	// Apply .yoke/session.json settings when creating a bot from template
	if botManifest != nil {
		scfg.ReloadPrompt = botManifest.ReloadPrompt
		if len(botManifest.MemoryFiles) > 0 {
			scfg.MemoryFile = strings.Join(botManifest.MemoryFiles, ",")
		}
		if botManifest.CompactTokens > 0 {
			scfg.CompactTokens = botManifest.CompactTokens
		}
		if botManifest.CompactPercent > 0 {
			scfg.CompactPercent = botManifest.CompactPercent
		}
		if botManifest.CompactionMode != "" {
			scfg.CompactMode = botManifest.CompactionMode
		}
	}

	if req.CompactMode != "" {
		scfg.CompactMode = req.CompactMode
	}
	if req.CompactTokens > 0 {
		scfg.CompactTokens = req.CompactTokens
	}
	if req.CompactPercent > 0 {
		scfg.CompactPercent = req.CompactPercent
	}
	if req.MaxDepth > 0 {
		scfg.MaxDepth = req.MaxDepth
	}
	if req.MaxAgents > 0 {
		scfg.MaxAgents = req.MaxAgents
	}
	if req.MaxLeafTools > 0 {
		scfg.MaxLeafTools = req.MaxLeafTools
	}
	if req.MaxToolRounds > 0 {
		scfg.MaxToolRounds = req.MaxToolRounds
	}
	if req.ProviderTimeoutSec > 0 {
		scfg.ProviderTimeoutSec = req.ProviderTimeoutSec
	}
	if req.MaxOutputTokens > 0 {
		scfg.MaxOutputTokens = req.MaxOutputTokens
	}
	scfg.VaultIDs = vaultIDs
	scfg.EngineClass = engineClass
	scfg.Normalize()

	wtPath, wtBranch := strings.TrimSpace(req.ExistingWorktreePath), strings.TrimSpace(req.ExistingWorktreeBranch)
	if wtPath == "" && req.Worktree && !isBot {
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

	// Children always inherit their parent's owner_principal; a spawner can never pick a different owner.
	ownerPrincipal := strings.TrimSpace(req.OwnerPrincipal)
	if req.ParentSessionID != "" {
		if parentRow, perr := m.daemon.GetSessionIndex(req.ParentSessionID); perr == nil && strings.TrimSpace(parentRow.OwnerPrincipal) != "" {
			ownerPrincipal = strings.TrimSpace(parentRow.OwnerPrincipal)
		} else if parentAgt, aerr := m.daemon.GetAgent(req.ParentSessionID); aerr == nil && strings.TrimSpace(parentAgt.OwnerPrincipal) != "" {
			ownerPrincipal = strings.TrimSpace(parentAgt.OwnerPrincipal)
		}
	}
	if ownerPrincipal == "" {
		ownerPrincipal = authz.DaemonOwner()
	}
	visibility := authz.NormalizeVisibility(req.Visibility)

	origin := strings.TrimSpace(req.Origin)
	if origin == "" {
		origin = "native"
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
		OwnerPrincipal:  ownerPrincipal,
		Visibility:      visibility,
		Origin:          origin,
		Pinned:          pinned,
	}, scfg)
	if err != nil {
		_ = st.Close()
		return store.SessionMeta{}, err
	}

	senderPrincipal := strings.TrimSpace(req.SenderPrincipal)
	if senderPrincipal == "" {
		if meta.ParentSessionID != "" {
			senderPrincipal = "agent:" + meta.ParentSessionID
		} else {
			senderPrincipal = ownerPrincipal
		}
	}

	var foundingTask *store.Task
	if meta.Kind == store.KindWorker {
		if brief := strings.TrimSpace(req.InitialPrompt); brief != "" {
			foundingTask = &store.Task{
				ID:                 "tsk_" + uuid.NewString(),
				AgentID:            meta.ID,
				SessionID:          meta.ID,
				RequesterID:        meta.ParentSessionID,
				RequesterPrincipal: senderPrincipal,
				Prompt:             brief,
				Status:             store.TaskStatusQueued,
			}
		}
	}

	// Sync initial session + agent row BEFORE launching the background actor goroutine so
	// owner_principal and visibility are persisted atomically on the initial INSERT.
	scNow, _ := st.GetSessionConfig()
	dsNow := st.DeriveState(false)
	usageNow := st.UsageTotals()
	meta.OwnerPrincipal = ownerPrincipal
	meta.Visibility = visibility
	initRow := store.SessionIndexRow{
		SessionMeta:   meta,
		Model:         scNow.Model,
		Effort:        scNow.Effort,
		ActiveStatus:  dsNow.UIState,
		IsSettled:     dsNow.IsSettled,
		LastRunFailed: st.LastRunFailed(),
		TotalRuns:     usageNow.TotalRuns,
		InputTokens:   usageNow.InputTokens,
		CachedTokens:  usageNow.CachedTokens,
		OutputTokens:  usageNow.OutputTokens,
		TotalCostUSD:  usageNow.TotalCostUSD,
	}
	if serr := m.daemon.SyncSessionCreated(initRow, foundingTask); serr != nil {
		_ = st.Close()
		return store.SessionMeta{}, fmt.Errorf("sync session created: %w", serr)
	}

	act := m.registerActor(meta, st)
	m.syncActorIndex(act)

	foundingTaskID := ""
	if foundingTask != nil {
		foundingTaskID = foundingTask.ID
	}
	spawnPayload, _ := json.Marshal(map[string]any{
		"kind":              string(meta.Kind),
		"parent_session_id": meta.ParentSessionID,
		"founding_task_id":  foundingTaskID,
		"cwd":               meta.Cwd,
		"worktree_branch":   meta.WorktreeBranch,
	})
	_, _ = st.AppendTrajectoryEvent(store.TrajectoryEvent{
		Layer:       store.LayerLifecycle,
		Type:        "agent.spawned",
		AgentID:     meta.ID,
		TaskID:      foundingTaskID,
		SessionID:   meta.ID,
		Harness:     "yoke",
		Trusted:     true,
		PayloadJSON: string(spawnPayload),
	})
	_ = m.emitTrackerEvent(tracker.DomainEvent{
		Type:      "agent.spawned",
		AgentID:   meta.ID,
		TaskID:    foundingTaskID,
		SessionID: meta.ID,
	})

	for _, ds := range defaultSchedules {
		_ = m.daemon.AddSchedule(store.Schedule{
			ID:             "sch_" + strings.ReplaceAll(uuid.NewString()[:8], "-", ""),
			SessionID:      meta.ID,
			OwnerPrincipal: ownerPrincipal,
			Name:           ds.Name,
			EverySec:       ds.EverySec,
			HoursWindow:    ds.HoursWindow,
			CheckCmd:       ds.CheckCmd,
			TargetMode:     ds.TargetMode,
			Prompt:         ds.Prompt,
			Enabled:        true,
		})
	}

	firstPrompt := strings.TrimSpace(req.InitialPrompt)
	src := "create"
	if firstPrompt == "" && req.SendFirstMessage && botManifest != nil && strings.TrimSpace(botManifest.FirstMessage) != "" {
		firstPrompt = strings.TrimSpace(botManifest.FirstMessage)
		src = "bot_first_message"
	}
	if firstPrompt != "" {
		_, _ = m.SubmitWithOptions(meta.ID, SubmitOptions{
			Mode:            store.DeliveryFollowUp,
			Source:          src,
			SenderPrincipal: senderPrincipal,
			Content:         firstPrompt,
		})
	} else {
		m.syncActorIndex(act)
	}
	return meta, nil
}

func gitEnvC() []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+4)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "LC_ALL", "LANG", "LANGUAGE", "LC_MESSAGES":
			continue
		default:
			out = append(out, kv)
		}
	}
	return append(out, "GIT_TERMINAL_PROMPT=0", "LC_ALL=C", "LANG=C", "LANGUAGE=C")
}

func (m *Manager) createGitWorktree(repoDir, sessionID string) (string, string, error) {
	env := gitEnvC()
	topCmd := exec.Command("git", "rev-parse", "--show-toplevel")
	topCmd.Dir = repoDir
	topCmd.Env = env
	out, err := topCmd.Output()
	if err != nil {
		return "", "", err
	}
	repoRoot := strings.TrimSpace(string(out))
	headCmd := exec.Command("git", "-C", repoRoot, "rev-parse", "--verify", "HEAD")
	headCmd.Env = env
	if err := headCmd.Run(); err != nil {
		return "", "", err
	}

	wtDir := filepath.Join(m.cfg.WorktreesDir(), sessionID)
	if err := os.MkdirAll(filepath.Dir(wtDir), 0o755); err != nil {
		return "", "", err
	}
	branch := "yoke/" + sessionID
	var addOut []byte
	err = workspace.WithRepoWorktreeLock(repoRoot, func() error {
		addCmd := exec.Command("git", "-C", repoRoot, "worktree", "add", "-b", branch, wtDir, "HEAD")
		addCmd.Env = env
		var cerr error
		addOut, cerr = addCmd.CombinedOutput()
		return cerr
	})
	if err != nil {
		return "", "", fmt.Errorf("git worktree add: %s: %w", string(addOut), err)
	}
	return wtDir, branch, nil
}

type SubmitOptions struct {
	ExplicitKind    store.SubmissionKind
	Mode            store.DeliveryMode
	Source          string
	SenderPrincipal string
	Content         string
	Attachments     []string
	IdempotencyKey  string
	DedupeKey       string
	Urgency         string
	Debounce        time.Duration
}

// SubmitResult captures the durable inbox ID, harness submission ID, and normalized effective delivery mode.
type SubmitResult struct {
	SubmissionID  int64              `json:"submission_id"`
	InboxItemID   int64              `json:"inbox_item_id,omitempty"`
	EffectiveMode store.DeliveryMode `json:"effective_mode"`
}

func normalizeDeliveryMode(mode store.DeliveryMode) store.DeliveryMode {
	switch mode {
	case store.DeliverySteer, store.DeliveryFollowUp, store.DeliveryPark, store.DeliveryReport:
		return mode
	default:
		return store.DeliveryFollowUp
	}
}

func (m *Manager) Submit(sessionID string, mode store.DeliveryMode, source, content string, attachments []string) (int64, error) {
	return m.SubmitTyped(sessionID, "", mode, source, content, attachments)
}

func (m *Manager) SubmitTyped(sessionID string, explicitKind store.SubmissionKind, mode store.DeliveryMode, source, content string, attachments []string) (int64, error) {
	return m.SubmitWithOptions(sessionID, SubmitOptions{
		ExplicitKind: explicitKind,
		Mode:         mode,
		Source:       source,
		Content:      content,
		Attachments:  attachments,
	})
}

// SubmitWithOptions routes every submission through the single durable daemon.db inbox table
// FIRST (0ms debounce, immediate urgency for direct human input; D2.8), before handing Mode A
// sessions into their harness-internal session.db submissions queue.
func (m *Manager) SubmitWithOptions(sessionID string, opts SubmitOptions) (int64, error) {
	res, err := m.SubmitWithResult(sessionID, opts)
	if err != nil {
		return 0, err
	}
	return res.SubmissionID, nil
}

// SubmitWithResult performs the at-least-once, inbox_item_id-deduped two-DB handoff from
// daemon.db inbox -> session.db submissions and returns the effective delivery mode.
func (m *Manager) SubmitWithResult(sessionID string, opts SubmitOptions) (SubmitResult, error) {
	normalizedMode := normalizeDeliveryMode(opts.Mode)
	urgency := strings.TrimSpace(opts.Urgency)
	if urgency == "" {
		if normalizedMode == store.DeliveryPark {
			urgency = "passive"
		} else {
			urgency = "immediate"
		}
	}

	for {
		act, err := m.ensureActor(sessionID)
		if err != nil {
			if errors.Is(err, ErrSessionArchived) {
				return SubmitResult{}, err
			}
			// Non-Mode-A managed agents live in daemon.db without a local session.db actor:
			// enqueue directly into the single inbox for the orchestrator reconciler to wake & drain.
			if agt, aerr := m.daemon.GetAgent(sessionID); aerr == nil {
				if agt.State == store.AgentStateRetired {
					return SubmitResult{}, ErrSessionArchived
				}
				effectiveMode := normalizedMode
				if effectiveMode == store.DeliverySteer && agt.State != store.AgentStateActive {
					effectiveMode = store.DeliveryFollowUp
				}
				item, ierr := m.daemon.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
					AgentID:         sessionID,
					SenderID:        opts.Source,
					SenderPrincipal: opts.SenderPrincipal,
					Mode:            string(effectiveMode),
					Urgency:         urgency,
					IdempotencyKey:  opts.IdempotencyKey,
					DedupeKey:       opts.DedupeKey,
					Body:            opts.Content,
					Debounce:        opts.Debounce,
				}, m.now())
				if ierr != nil {
					return SubmitResult{}, ierr
				}
				return SubmitResult{
					SubmissionID:  item.ID,
					InboxItemID:   item.ID,
					EffectiveMode: normalizeDeliveryMode(store.DeliveryMode(item.Mode)),
				}, nil
			}
			return SubmitResult{}, err
		}
		if m.testAfterSubmitEnsureHook != nil {
			m.testAfterSubmitEnsureHook(sessionID)
		}

		// Guarantee every native session has an agents row in daemon.db before inbox ingress
		// so no Mode A submission can ever bypass the single daemon.db inbox.
		if _, aerr := m.daemon.GetAgent(sessionID); aerr != nil {
			if !errors.Is(aerr, store.ErrNotFound) {
				return SubmitResult{}, fmt.Errorf("lookup agent %s: %w", sessionID, aerr)
			}
			row := m.syncActorIndex(act)
			if serr := m.daemon.SyncSessionCreated(row, nil); serr != nil {
				return SubmitResult{}, fmt.Errorf("register native session agent %s: %w", sessionID, serr)
			}
		}

		act.mu.Lock()
		if act.closing || act.isStopped() {
			closedCh := act.closedCh
			act.mu.Unlock()
			<-closedCh
			continue
		}
		act.lastActive = time.Now()
		busy := act.running
		effectiveMode := normalizedMode
		if effectiveMode == store.DeliverySteer && !busy {
			effectiveMode = store.DeliveryFollowUp
		}

		// Single inbox source of truth (D2.8) with crash-safe at-least-once + deduped handoff:
		// 1. Persist queued item in daemon.db inbox (0ms debounce for direct human input).
		// 2. Insert into session.db submissions FIRST, keyed by unique inbox_item_id (ON CONFLICT DO NOTHING).
		// 3. Mark daemon.db inbox item delivered AFTER session.db insert succeeds.
		// On crash between (1)-(2) or (2)-(3), ReconcilePendingInbox replays queued items on restart.
		now := m.now()
		inboxItem, ierr := m.daemon.EnqueueInboxAndScheduleWake(store.EnqueueInboxReq{
			AgentID:         sessionID,
			SenderID:        opts.Source,
			SenderPrincipal: opts.SenderPrincipal,
			Mode:            string(effectiveMode),
			Urgency:         urgency,
			IdempotencyKey:  opts.IdempotencyKey,
			DedupeKey:       opts.DedupeKey,
			Body:            opts.Content,
			Debounce:        opts.Debounce,
		}, now)
		if ierr != nil {
			act.mu.Unlock()
			return SubmitResult{}, ierr
		}
		if inboxItem.State == "delivered" {
			subID := inboxItem.ID
			if existingSubID, found, gerr := act.store.GetSubmissionIDByInboxItemID(inboxItem.ID); gerr == nil && found {
				subID = existingSubID
			}
			act.mu.Unlock()
			return SubmitResult{
				SubmissionID:  subID,
				InboxItemID:   inboxItem.ID,
				EffectiveMode: normalizeDeliveryMode(store.DeliveryMode(inboxItem.Mode)),
			}, nil
		}

		if m.testBeforeSessionInsertHook != nil {
			if herr := m.testBeforeSessionInsertHook(sessionID, inboxItem.ID); herr != nil {
				act.mu.Unlock()
				return SubmitResult{}, herr
			}
		}

		// Clear unread when user actively submits from web/tui/cli
		if opts.Source == "web" || opts.Source == "tui" || opts.Source == "cli" {
			f := false
			_, _ = act.store.UpdateMetaFields(nil, nil, &f)
		} else if strings.HasPrefix(opts.Source, "session_send") || strings.HasPrefix(opts.Source, "worker_notice") || strings.HasPrefix(opts.Source, "heartbeat_notice") {
			t := true
			_, _ = act.store.UpdateMetaFields(nil, nil, &t)
		}

		subID, inserted, err := act.store.EnqueueTypedSubmissionWithInboxID("root", opts.ExplicitKind, effectiveMode, opts.Source, opts.Content, opts.Attachments, inboxItem.ID)
		if err != nil {
			act.mu.Unlock()
			return SubmitResult{}, err
		}

		if m.testBeforeMarkDeliveredHook != nil {
			if herr := m.testBeforeMarkDeliveredHook(sessionID, inboxItem.ID, subID); herr != nil {
				act.mu.Unlock()
				return SubmitResult{}, herr
			}
		}

		if _, cerr := m.daemon.MarkInboxItemDelivered(inboxItem.ID, now); cerr != nil {
			act.mu.Unlock()
			return SubmitResult{}, cerr
		}
		act.mu.Unlock()

		row := m.syncActorIndex(act)
		meta := act.snapshotMeta()
		if meta.Kind == store.KindWorker {
			if brief := strings.TrimSpace(opts.Content); brief != "" {
				if agt, aerr := m.daemon.GetAgent(meta.ID); aerr == nil && agt.FoundingTaskID == "" {
					ft := &store.Task{
						ID:          "tsk_" + uuid.NewString(),
						AgentID:     meta.ID,
						SessionID:   meta.ID,
						RequesterID: meta.ParentSessionID,
						Prompt:      brief,
						Status:      store.TaskStatusQueued,
					}
					_ = m.daemon.SyncSessionCreated(row, ft)
				}
			}
		}
		if inserted {
			act.broadcast(engine.Event{
				Type:         engine.EventSubmission,
				SessionID:    sessionID,
				SubmissionID: subID,
				Source:       opts.Source,
				DeliveryMode: string(effectiveMode),
				Text:         opts.Content,
				Timestamp:    now.Format(time.RFC3339Nano),
			})
		}

		if effectiveMode == store.DeliveryFollowUp || effectiveMode == store.DeliveryReport {
			act.wake()
		}
		return SubmitResult{
			SubmissionID:  subID,
			InboxItemID:   inboxItem.ID,
			EffectiveMode: effectiveMode,
		}, nil
	}
}

// ReconcilePendingInbox replays any queued daemon.db inbox items belonging to local Mode A
// sessions into their session.db submissions table (deduped by unique inbox_item_id) and marks
// them delivered. Called on Manager startup to recover cleanly from crashes mid-handoff.
func (m *Manager) ReconcilePendingInbox() error {
	rows, err := m.daemon.ListSessions(false)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if err := m.ReconcileAgentPendingInbox(r.ID); err != nil {
			return err
		}
	}
	return nil
}

// ReconcileAgentPendingInbox immediately reconciles queued daemon.db inbox items for a single
// local Mode A session into its session.db submissions queue and wakes its actor.
// No-ops cleanly if sessionID does not correspond to a local Mode A session.
func (m *Manager) ReconcileAgentPendingInbox(sessionID string) error {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" || !m.hasActiveSessionDB(sessionID) {
		return nil
	}
	items, lerr := m.daemon.ListAgentInbox(sessionID, "queued", 256)
	if lerr != nil || len(items) == 0 {
		return nil
	}
	act, aerr := m.ensureActor(sessionID)
	if aerr != nil {
		return nil
	}
	woke := false
	now := m.now()
	for _, item := range items {
		act.mu.Lock()
		if act.closing || act.isStopped() {
			act.mu.Unlock()
			break
		}
		dm := normalizeDeliveryMode(store.DeliveryMode(item.Mode))
		if dm == store.DeliverySteer && !act.running {
			dm = store.DeliveryFollowUp
		}
		subID, inserted, serr := act.store.EnqueueTypedSubmissionWithInboxID(
			"root", "", dm, item.SenderID, item.Body, nil, item.ID,
		)
		act.mu.Unlock()
		if serr != nil {
			return serr
		}
		if _, merr := m.daemon.MarkInboxItemDelivered(item.ID, now); merr != nil {
			return merr
		}
		if inserted {
			m.syncActorIndex(act)
			act.broadcast(engine.Event{
				Type:         engine.EventSubmission,
				SessionID:    sessionID,
				SubmissionID: subID,
				Source:       item.SenderID,
				DeliveryMode: string(dm),
				Text:         item.Body,
				Timestamp:    now.Format(time.RFC3339Nano),
			})
			if dm == store.DeliveryFollowUp || dm == store.DeliveryReport {
				woke = true
			}
		} else if act.store.HasPendingFollowUp() {
			woke = true
		}
	}
	if woke {
		act.wake()
	}
	return nil
}

// PromoteSubmissionToSteer converts an already-queued message into a mid-turn steer when user clicks "Steer"!
func (m *Manager) PromoteSubmissionToSteer(sessionID string, subID int64) error {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return err
	}
	if act.isRunning() {
		if err := act.store.PromoteSubmissionToSteer(subID); err != nil {
			return err
		}
	}
	m.syncActorIndex(act)
	act.broadcast(engine.Event{
		Type:         engine.EventSubmission,
		SessionID:    sessionID,
		SubmissionID: subID,
		Source:       "steer_promote",
		DeliveryMode: string(store.DeliverySteer),
		Text:         "Promoted queued message to immediate mid-turn Steer",
	})
	if !act.isRunning() {
		act.wake()
	}
	return nil
}

func (m *Manager) WithdrawSubmission(sessionID string, subID int64) error {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return err
	}
	if err := act.store.WithdrawSubmission(subID); err != nil {
		return err
	}
	m.syncActorIndex(act)
	return nil
}

func (m *Manager) UpdateSessionMeta(sessionID string, patch SessionMetaPatch) (store.SessionIndexRow, error) {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return store.SessionIndexRow{}, err
	}
	if _, err := act.store.UpdateMetaFields(patch.Title, patch.Pinned, patch.Unread); err != nil {
		return store.SessionIndexRow{}, err
	}
	return m.syncActorIndex(act), nil
}

func (m *Manager) UpdateSessionConfig(sessionID string, patch SessionConfigPatch) (store.SessionConfig, error) {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return store.SessionConfig{}, err
	}
	catalog := m.CatalogModels()
	existing, _ := act.store.GetSessionConfig()
	cur := existing
	if patch.Model != nil && strings.TrimSpace(*patch.Model) != "" {
		cur.Model = provider.ResolveModelID(strings.TrimSpace(*patch.Model), catalog)
	}
	if patch.Effort != nil && strings.TrimSpace(*patch.Effort) != "" {
		cur.Effort = provider.NormalizeEffort(cur.Model, *patch.Effort, catalog)
	} else {
		cur.Effort = provider.NormalizeEffort(cur.Model, cur.Effort, catalog)
	}
	if patch.EngineClass != nil {
		cur.EngineClass = strings.ToLower(strings.TrimSpace(*patch.EngineClass))
	}
	if patch.VaultIDs != nil {
		cur.VaultIDs = store.NormalizeVaultIDs(*patch.VaultIDs)
	}
	if err := store.ValidateImmutableVaultBinding(existing, cur); err != nil {
		return store.SessionConfig{}, err
	}
	if m.cfg.AILab.Enabled || cur.EngineClass != "" {
		if err := store.ValidateModelForEngineClass(cur.EngineClass, cur.Model, m.cfg.AILab.LocalOnly); err != nil {
			return store.SessionConfig{}, err
		}
	}
	if patch.CompactMode != nil {
		cur.CompactMode = *patch.CompactMode
	}
	if patch.CompactTokens != nil && *patch.CompactTokens > 0 {
		cur.CompactTokens = *patch.CompactTokens
	}
	if patch.CompactPercent != nil && *patch.CompactPercent > 0 {
		cur.CompactPercent = *patch.CompactPercent
	}
	if patch.ReloadPrompt != nil {
		cur.ReloadPrompt = *patch.ReloadPrompt
	}
	if patch.MemoryFile != nil {
		cur.MemoryFile = strings.TrimSpace(*patch.MemoryFile)
	}
	if patch.CompactPromptPath != nil {
		cur.CompactPromptPath = strings.TrimSpace(*patch.CompactPromptPath)
	}
	if patch.MaxToolRounds != nil && *patch.MaxToolRounds > 0 {
		cur.MaxToolRounds = *patch.MaxToolRounds
	}
	if patch.ProviderTimeoutSec != nil && *patch.ProviderTimeoutSec >= 5 {
		cur.ProviderTimeoutSec = *patch.ProviderTimeoutSec
	}
	if patch.MaxOutputTokens != nil && *patch.MaxOutputTokens >= 256 {
		cur.MaxOutputTokens = *patch.MaxOutputTokens
	}
	if patch.MaxDepth != nil && *patch.MaxDepth >= 0 {
		cur.MaxDepth = *patch.MaxDepth
	}
	if patch.MaxAgents != nil && *patch.MaxAgents >= 1 {
		cur.MaxAgents = *patch.MaxAgents
	}
	if patch.MaxLeafTools != nil && *patch.MaxLeafTools >= 1 {
		cur.MaxLeafTools = *patch.MaxLeafTools
	}
	if err := act.store.SaveSessionConfig(cur); err != nil {
		return store.SessionConfig{}, err
	}
	m.syncActorIndex(act)
	return cur, nil
}

// ResumeSession explicitly repairs/fences paused runs & open steps and resumes execution!
func (m *Manager) ResumeSession(sessionID string) error {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return err
	}
	if act.isRunning() {
		return nil
	}
	if _, err := act.store.SettlePausedOrInterrupted(true); err != nil {
		return err
	}
	m.syncActorIndex(act)
	act.wake()
	return nil
}

// CancelRun cancels a live run or settles a paused/queued session so it can reach settled state.
func (m *Manager) CancelRun(sessionID string) error {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return err
	}
	act.mu.Lock()
	cancel := act.cancelRun
	busy := act.running
	act.mu.Unlock()
	if busy && cancel != nil {
		cancel()
		return nil
	}
	// If session was in 'paused' state (unfinished DB run/step with no runner), settle it cleanly!
	_, _ = act.store.SettlePausedOrInterrupted(false)
	m.syncActorIndex(act)
	return nil
}

func (m *Manager) CompactSession(ctx context.Context, sessionID, mode string) error {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		return err
	}
	if mode == "" {
		sc, _ := act.store.GetSessionConfig()
		mode = sc.CompactMode
	}
	err = act.eng.CompactNow(ctx, "", mode, 0)
	m.syncActorIndex(act)
	return err
}

// ArchiveSession enforces the strict Settled invariant: refuses with ErrArchiveRequiresSettled if ANY work is live, paused, or queued!
func (m *Manager) ArchiveSession(sessionID string) error {
	act, err := m.ensureActor(sessionID)
	if err != nil {
		if errors.Is(err, ErrSessionArchived) {
			m.revokeSessionTokens(sessionID)
			return m.daemon.SyncSessionArchived(sessionID)
		}
		return err
	}

	act.mu.Lock()
	if act.running || act.closing {
		act.mu.Unlock()
		return store.ErrArchiveRequiresSettled
	}
	ds := act.store.DeriveState(false)
	if !ds.IsSettled {
		act.mu.Unlock()
		return store.ErrArchiveRequiresSettled
	}
	act.closing = true
	act.mu.Unlock()
	m.revokeSessionTokens(sessionID)

	defer func() {
		m.mu.Lock()
		if cur, ok := m.actors[sessionID]; ok && cur == act {
			delete(m.actors, sessionID)
		}
		m.mu.Unlock()
		act.markClosed()
	}()

	// Stop and join runActorLoop BEFORE mutating/closing session.db or pruning the git worktree
	// so zero concurrent ticks or wakeups can race with worktree removal or DB close.
	// Keep act in m.actors until SetArchived, ReleaseLease, Close, and SyncSessionArchived all
	// finish so concurrent ensureActor callers block on act.closedCh instead of resurrecting it.
	act.stop()
	<-act.doneCh
	act.trajWG.Wait()
	if m.testAfterStopHook != nil {
		m.testAfterStopHook(sessionID)
	}

	if err := act.store.SetArchived(true); err != nil {
		_ = act.store.ReleaseLease(m.holderID)
		_ = act.store.Close()
		return err
	}
	meta := act.snapshotMeta()
	if meta.WorktreePath != "" {
		pruneCleanWorktree(meta.WorktreePath)
	}
	_ = act.store.ReleaseLease(m.holderID)
	_ = act.store.Close()
	return m.daemon.SyncSessionArchived(sessionID)
}

func pruneCleanWorktree(wtPath string) {
	env := gitEnvC()
	stCmd := exec.Command("git", "-C", wtPath, "status", "--porcelain")
	stCmd.Env = env
	out, err := stCmd.Output()
	if err != nil || len(bytes.TrimSpace(out)) != 0 {
		return
	}
	commonCmd := exec.Command("git", "-C", wtPath, "rev-parse", "--git-common-dir")
	commonCmd.Env = env
	cOut, err := commonCmd.Output()
	if err != nil {
		return
	}
	gitCommonDir := strings.TrimSpace(string(cOut))
	if !filepath.IsAbs(gitCommonDir) {
		gitCommonDir = filepath.Join(wtPath, gitCommonDir)
	}
	repoRoot := filepath.Clean(filepath.Dir(gitCommonDir))
	_ = workspace.WithRepoWorktreeLock(repoRoot, func() error {
		rmCmd := exec.Command("git", "-C", repoRoot, "worktree", "remove", wtPath)
		rmCmd.Env = env
		return rmCmd.Run()
	})
}

func (m *Manager) ListSessions(includeArchived bool) ([]store.SessionIndexRow, error) {
	return m.daemon.ListSessions(includeArchived)
}

func (m *Manager) InspectSession(sessionID string, tail int) (store.SessionIndexRow, []store.Message, error) {
	d, err := m.InspectSessionFull(sessionID, tail)
	if err != nil {
		return store.SessionIndexRow{}, nil, err
	}
	return d.Session, d.Messages, nil
}

func (m *Manager) InspectSessionFull(sessionID string, tail int) (FullSessionDetails, error) {
	if tail <= 0 {
		tail = 120
	}
	row, err := m.daemon.GetSessionIndex(sessionID)
	if err != nil {
		return FullSessionDetails{}, err
	}

	var st *store.SessionStore
	closeAfter := false
	hasRunner := false

	m.mu.Lock()
	act, ok := m.actors[sessionID]
	m.mu.Unlock()
	if ok && !act.isClosing() {
		act.touch()
		st = act.store
		hasRunner = act.isRunning()
		row = m.syncActorIndex(act)
	} else {
		if ok {
			<-act.closedCh
		}
		opened, oerr := store.OpenSessionStore(m.cfg.SessionDBPath(sessionID))
		if oerr != nil {
			return FullSessionDetails{}, oerr
		}
		st = opened
		closeAfter = true
	}
	if closeAfter {
		defer st.Close()
	}

	sc, _ := st.GetSessionConfig()
	derived := st.DeriveState(hasRunner)
	usage := st.UsageTotals()
	inbox := st.GetInbox(25)
	msgs, _ := st.ListRecentMessages("root", tail)
	if msgs == nil {
		msgs = []store.Message{}
	}
	scheds, _ := m.daemon.ListSchedules(sessionID)
	if scheds == nil {
		scheds = []store.Schedule{}
	}
	win := m.prov.ContextWindow(sc.Model)
	effTok := provider.EffectiveCompactTokens(win, sc.CompactPercent, sc.CompactTokens)
	activeSteps, activeStart := st.ActiveToolSteps()

	return FullSessionDetails{
		Session:          row,
		SessionDBPath:    m.cfg.SessionDBPath(sessionID),
		Config:           sc,
		Derived:          derived,
		Usage:            usage,
		Inbox:            inbox,
		Schedules:        scheds,
		Messages:         msgs,
		ActiveSteps:      activeSteps,
		ActiveRunStart:   activeStart,
		FailedRuns:       st.FailedRunErrors(),
		Models:           m.CatalogModels(),
		Providers:        m.ProviderStatuses(),
		ContextWindow:    win,
		EffectiveCompact: effTok,
	}, nil
}

func (m *Manager) PendingSubmissions(sessionID string) []store.Submission {
	d, err := m.InspectSessionFull(sessionID, 1)
	if err != nil {
		return nil
	}
	return d.Inbox.Queued
}

func (m *Manager) DaemonStore() store.Store { return m.daemon }

func (m *Manager) DataDir() string { return m.cfg.DataDir }

// RecordUntrustedTrajectoryEvent appends an untrusted Zone 3 C9 event to the target
// session's trajectory_events log for visibility ONLY. It unconditionally stamps
// Layer=harness and Trusted=false and NEVER wakes actors or mutates agent liveness,
// policy, approvals, or spend ledgers.
func (m *Manager) RecordUntrustedTrajectoryEvent(ev adapter.Event) error {
	sid := strings.TrimSpace(ev.SessionID)
	if sid == "" || sid == "." || sid == ".." || strings.ContainsAny(sid, "/\\\x00") {
		return fmt.Errorf("invalid session_id %q", ev.SessionID)
	}
	payloadJSON := "{}"
	if len(ev.Payload) > 0 {
		if b, err := json.Marshal(ev.Payload); err == nil {
			payloadJSON = string(b)
		}
	} else if len(ev.RawPayload) > 0 {
		payloadJSON = string(ev.RawPayload)
	}
	ts := ""
	if !ev.Timestamp.IsZero() {
		ts = ev.Timestamp.UTC().Format(time.RFC3339Nano)
	}
	harness := strings.TrimSpace(ev.Harness)
	if harness == "" {
		harness = "wsd"
	}

	rec := store.TrajectoryEvent{
		SchemaVersion: store.TrajectorySchemaVersion,
		Timestamp:     ts,
		Layer:         store.LayerHarness,
		Type:          strings.TrimSpace(ev.Type),
		AgentID:       strings.TrimSpace(ev.AgentID),
		TaskID:        strings.TrimSpace(ev.TaskID),
		SessionID:     sid,
		TurnSeq:       ev.TurnSeq,
		Harness:       harness,
		NativeRef:     strings.TrimSpace(ev.NativeRef),
		Trusted:       false,
		PayloadJSON:   payloadJSON,
	}

	for {
		if err := m.ctx.Err(); err != nil {
			return err
		}
		m.mu.Lock()
		act, ok := m.actors[sid]
		m.mu.Unlock()
		if ok {
			if act.pinTrajectoryAccess(true) {
				defer act.trajWG.Done()
				if meta, merr := act.store.GetMeta(); merr == nil && meta.Archived {
					return ErrSessionArchived
				}
				_, err := act.store.AppendTrajectoryEvent(rec)
				return err
			}
			if act.snapshotMeta().Archived {
				return ErrSessionArchived
			}
			<-act.closedCh
			continue
		}

		m.unloadedSessionMu.Lock()
		m.mu.Lock()
		_, loadedNow := m.actors[sid]
		m.mu.Unlock()
		if loadedNow {
			m.unloadedSessionMu.Unlock()
			continue
		}

		err := func() error {
			defer m.unloadedSessionMu.Unlock()
			row, err := m.daemon.GetSessionIndex(sid)
			if err != nil {
				return fmt.Errorf("session %q not found: %w", sid, err)
			}
			if row.Archived {
				return ErrSessionArchived
			}
			dbPath := m.cfg.SessionDBPath(sid)
			if _, statErr := os.Stat(dbPath); statErr != nil {
				if os.IsNotExist(statErr) {
					return fmt.Errorf("session %q db not found: %w", sid, store.ErrNotFound)
				}
				return statErr
			}
			st, err := store.OpenSessionStore(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()
			meta, merr := st.GetMeta()
			if merr != nil {
				return merr
			}
			if meta.Archived {
				return ErrSessionArchived
			}
			_, err = st.AppendTrajectoryEvent(rec)
			return err
		}()
		return err
	}
}

// ListTrajectoryEvents reads append-only C6 trajectory_events for sessionID without
// starting or waking a session actor.
func (m *Manager) ListTrajectoryEvents(sessionID, layer string, afterSeq int64, limit int) ([]store.TrajectoryEvent, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" || sid == "." || sid == ".." || strings.ContainsAny(sid, "/\\\x00") {
		return nil, fmt.Errorf("invalid session_id %q", sessionID)
	}
	for {
		if err := m.ctx.Err(); err != nil {
			return nil, err
		}
		m.mu.Lock()
		act, ok := m.actors[sid]
		m.mu.Unlock()
		if ok {
			if act.pinTrajectoryAccess(false) {
				defer act.trajWG.Done()
				return act.store.ListTrajectoryEvents(layer, afterSeq, limit)
			}
			<-act.closedCh
			continue
		}
		dbPath := m.cfg.SessionDBPath(sid)
		if _, statErr := os.Stat(dbPath); statErr != nil {
			if os.IsNotExist(statErr) {
				return nil, fmt.Errorf("session %q db not found: %w", sid, store.ErrNotFound)
			}
			return nil, statErr
		}
		st, err := store.OpenSessionStore(dbPath)
		if err != nil {
			return nil, err
		}
		defer st.Close()
		return st.ListTrajectoryEvents(layer, afterSeq, limit)
	}
}

// --- tools.SessionController Implementation ---

func (m *Manager) AvailableModelsHint() string {
	var ready []string
	for _, spec := range m.CatalogModels() {
		if spec.Available {
			ready = append(ready, spec.ID)
		}
	}
	sort.Strings(ready)
	return strings.Join(ready, ", ")
}

// ProviderKeyFingerprint tracks configured non-local provider keys so tool schemas remain frozen
// across 15s local /v1/models polls while refreshing automatically if keys are added in Settings.
func (m *Manager) ProviderKeyFingerprint() string {
	var parts []string
	for _, ps := range m.ProviderStatuses() {
		if ps.Name == "local" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%v", ps.Name, ps.Configured))
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

func (m *Manager) CreateWorkerSession(ctx context.Context, parentID, title, cwd, prompt, template, model, effort string, worktree bool) (store.SessionMeta, error) {
	return m.CreateSession(CreateSessionReq{
		Title:           title,
		Kind:            store.KindWorker,
		ParentSessionID: parentID,
		Template:        template,
		Cwd:             cwd,
		Model:           model,
		Effort:          effort,
		Worktree:        worktree,
		InitialPrompt:   prompt,
	}, true)
}

var _ tools.CrossHarnessController = (*Manager)(nil)

// SetCrossHarnessSpawner configures the Zone 1 orchestrator hook used by session_create
// when delegating a managed worker to another harness or AgentSpec.
func (m *Manager) SetCrossHarnessSpawner(fn func(ctx context.Context, req tools.CrossHarnessWorkerReq) (tools.CrossHarnessWorkerResp, error)) {
	m.mu.Lock()
	m.crossHarnessSpawner = fn
	m.mu.Unlock()
}

// SpawnManagedWorker delegates a cross-harness worker spawn through Orchestrator.SpawnManagedAgent.
func (m *Manager) SpawnManagedWorker(ctx context.Context, req tools.CrossHarnessWorkerReq) (tools.CrossHarnessWorkerResp, error) {
	m.mu.Lock()
	fn := m.crossHarnessSpawner
	m.mu.Unlock()
	if fn == nil {
		return tools.CrossHarnessWorkerResp{}, fmt.Errorf("cross-harness orchestrator is not configured")
	}
	return fn(ctx, req)
}

func (m *Manager) principalForCallerSession(callerSessionID string) authz.Principal {
	cid := strings.TrimSpace(callerSessionID)
	if cid == "" {
		return authz.Agent("", "", "session_tool")
	}
	if row, err := m.daemon.GetSessionIndex(cid); err == nil {
		return authz.Agent(cid, row.OwnerPrincipal, "session_tool")
	}
	if agt, err := m.daemon.GetAgent(cid); err == nil {
		return authz.Agent(cid, agt.OwnerPrincipal, "session_tool")
	}
	return authz.Agent(cid, "", "session_tool")
}

func (m *Manager) authorizeSessionToolTarget(callerSessionID, targetSessionID string, verb authz.Verb) (authz.Principal, error) {
	caller := m.principalForCallerSession(callerSessionID)
	tid := strings.TrimSpace(targetSessionID)
	var obj authz.Object
	if row, err := m.daemon.GetSessionIndex(tid); err == nil {
		obj = authz.Object{
			Kind:           "session",
			ID:             row.ID,
			OwnerPrincipal: row.OwnerPrincipal,
			Visibility:     row.Visibility,
		}
	} else if agt, aerr := m.daemon.GetAgent(tid); aerr == nil {
		obj = authz.Object{
			Kind:           "agent",
			ID:             agt.ID,
			OwnerPrincipal: agt.OwnerPrincipal,
			Visibility:     agt.Visibility,
		}
	} else {
		return caller, fmt.Errorf("session %q not found", targetSessionID)
	}
	if err := authz.Can(caller, verb, obj); err != nil {
		return caller, err
	}
	return caller, nil
}

func (m *Manager) SendToSession(ctx context.Context, callerSessionID, sessionID, message string, mode store.DeliveryMode) error {
	caller, err := m.authorizeSessionToolTarget(callerSessionID, sessionID, authz.VerbWrite)
	if err != nil {
		return err
	}
	if err := m.daemon.CheckAndRecordRate("api_message", m.cfg.APIMessageLimitHourly); err != nil {
		return err
	}
	_, err = m.SubmitWithOptions(sessionID, SubmitOptions{
		Mode:            mode,
		Source:          "session_send",
		SenderPrincipal: caller.String(),
		Content:         message,
	})
	return err
}

func (m *Manager) ListSessionsSummary(ctx context.Context, callerSessionID string, includeArchived bool) (string, error) {
	caller := m.principalForCallerSession(callerSessionID)
	rows, err := m.ListSessions(includeArchived)
	if err != nil {
		return "", err
	}
	visible := make([]store.SessionIndexRow, 0, len(rows))
	for _, r := range rows {
		if authz.Can(caller, authz.VerbRead, authz.Object{
			Kind:           "session",
			ID:             r.ID,
			OwnerPrincipal: r.OwnerPrincipal,
			Visibility:     r.Visibility,
		}) == nil {
			visible = append(visible, r)
		}
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Sessions (%d):\n", len(visible)))
	for _, r := range visible {
		sb.WriteString(fmt.Sprintf("- %s | kind=%s | status=%s | settled=%v | model=%s(%s) | runs=%d | cost=$%.4f | title=%q | branch=%s\n",
			r.ID, r.Kind, r.ActiveStatus, r.IsSettled, r.Model, r.Effort, r.TotalRuns, r.TotalCostUSD, r.Title, r.WorktreeBranch))
	}
	return sb.String(), nil
}

func (m *Manager) InspectSessionSummary(ctx context.Context, callerSessionID, sessionID string, tailMessages int) (string, error) {
	if _, err := m.authorizeSessionToolTarget(callerSessionID, sessionID, authz.VerbRead); err != nil {
		return "", err
	}
	row, msgs, err := m.InspectSession(sessionID, tailMessages)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Session %s (%s) — kind=%s status=%s settled=%v cwd=%s branch=%s runs=%d cost=$%.4f\n",
		row.ID, redact.ScrubLogSecrets(row.Title), row.Kind, row.ActiveStatus, row.IsSettled, redact.ScrubLogSecrets(row.Cwd), row.WorktreeBranch, row.TotalRuns, row.TotalCostUSD))
	for _, msg := range msgs {
		sb.WriteString(fmt.Sprintf("\n[%s @ %s]\n", msg.Role, msg.CreatedAt))
		for _, p := range msg.Parts {
			if p.FunctionCall != nil {
				sb.WriteString(fmt.Sprintf("  call %s(%s)\n", p.FunctionCall.Name, redact.RedactPayloadJSON(string(p.FunctionCall.Args))))
			} else if p.FunctionResponse != nil {
				outVal := p.FunctionResponse.Response["output"]
				if s, ok := outVal.(string); ok {
					sb.WriteString(fmt.Sprintf("  result %s: %s\n", p.FunctionResponse.Name, redact.ScrubLogSecrets(s)))
				} else {
					sb.WriteString(fmt.Sprintf("  result %s: %v\n", p.FunctionResponse.Name, redact.RedactValue(outVal)))
				}
			} else if !p.Thought && p.Text != "" {
				sb.WriteString(redact.ScrubLogSecrets(p.Text) + "\n")
			}
		}
	}
	return sb.String(), nil
}

func (m *Manager) CancelSessionRun(ctx context.Context, callerSessionID, sessionID string) error {
	if _, err := m.authorizeSessionToolTarget(callerSessionID, sessionID, authz.VerbWrite); err != nil {
		return err
	}
	return m.CancelRun(sessionID)
}

func (m *Manager) ArchiveTargetSession(ctx context.Context, callerSessionID, sessionID string) error {
	if _, err := m.authorizeSessionToolTarget(callerSessionID, sessionID, authz.VerbWrite); err != nil {
		return err
	}
	return m.ArchiveSession(sessionID)
}

// --- Cheap Scheduler & Idle Auto-Archive Loop (-archive-after default 720h = 30d) ---

func (m *Manager) schedulerLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case now := <-ticker.C:
			m.evalSchedulesOnce(now)
			_ = m.CloseIdleActors(now)
			_ = m.RunIdleAutoArchive(now)
			_, _ = m.SweepStaleExternalProcesses(m.now())
		}
	}
}

func (m *Manager) LoadedActorCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.actors)
}

func (m *Manager) CloseIdleActors(now time.Time) int {
	idleAfter := m.cfg.IdleCloseAfterDuration()
	if idleAfter <= 0 {
		return 0
	}

	m.mu.Lock()
	candidates := make([]*sessionActor, 0, len(m.actors))
	for _, a := range m.actors {
		candidates = append(candidates, a)
	}
	m.mu.Unlock()

	closedCount := 0
	for _, act := range candidates {
		act.mu.Lock()
		if act.running || act.closing || len(act.subs) > 0 || now.Sub(act.lastActive) < idleAfter {
			act.mu.Unlock()
			continue
		}
		ds := act.store.DeriveState(false)
		if !ds.IsSettled || act.store.HasPendingFollowUp() {
			act.mu.Unlock()
			continue
		}
		act.closing = true
		id := act.meta.ID
		act.mu.Unlock()

		// Keep act registered in m.actors until ReleaseLease and Close complete so any
		// concurrent ensureActor waits on act.closedCh instead of acquiring a lease that
		// the old teardown would then clobber.
		act.stop()
		<-act.doneCh
		act.trajWG.Wait()
		if m.testAfterStopHook != nil {
			m.testAfterStopHook(id)
		}
		hasPending := act.store.HasPendingFollowUp()
		_ = act.store.ReleaseLease(m.holderID)
		_ = act.store.Close()

		m.mu.Lock()
		if cur, ok := m.actors[id]; ok && cur == act {
			delete(m.actors, id)
		}
		m.mu.Unlock()
		act.markClosed()

		if hasPending {
			_, _ = m.ensureActor(id)
			continue
		}
		closedCount++
	}
	return closedCount
}

// RunIdleAutoArchive archives unpinned, settled sessions that have had zero activity for >= cfg.ArchiveAfterDuration().
func (m *Manager) RunIdleAutoArchive(now time.Time) int {
	maxIdle := m.cfg.ArchiveAfterDuration()
	if maxIdle <= 0 {
		return 0
	}
	rows, err := m.daemon.ListSessions(false)
	if err != nil {
		return 0
	}
	cutoff := now.Add(-maxIdle)
	archivedCount := 0
	for _, r := range rows {
		if r.Pinned {
			continue
		}
		ts, perr := time.Parse(time.RFC3339Nano, r.UpdatedAt)
		if perr != nil {
			continue
		}
		if ts.After(cutoff) {
			continue
		}
		// ArchiveSession strictly checks DeriveState().IsSettled and refuses if anything is live, paused, or queued!
		if err := m.ArchiveSession(r.ID); err == nil {
			archivedCount++
		}
	}
	return archivedCount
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

func (m *Manager) TriggerScheduleNow(sc store.Schedule) {
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)

	if sc.ActiveSessionID != "" {
		m.mu.Lock()
		hbAct, ok := m.actors[sc.ActiveSessionID]
		m.mu.Unlock()
		if ok && hbAct.isRunning() {
			return
		}
	}

	parentIdx, err := m.daemon.GetSessionIndex(sc.SessionID)
	if err != nil {
		_ = m.daemon.UpdateScheduleState(sc.ID, "", nowStr, fmt.Sprintf("refused: owning session unavailable (%v)", err))
		return
	}
	if parentIdx.Archived {
		_ = m.daemon.UpdateScheduleState(sc.ID, "", nowStr, "refused: owning session is archived")
		return
	}

	checkStdout := ""
	if strings.TrimSpace(sc.CheckCmd) != "" {
		cctx, cancel := context.WithTimeout(m.ctx, 30*time.Second)
		out, refused, refuseReason, cmdErr := m.runScheduleCheckCmd(cctx, sc, parentIdx)
		cancel()
		if refused {
			_ = m.daemon.UpdateScheduleState(sc.ID, "", nowStr, "refused: "+refuseReason)
			return
		}
		checkStdout = out
		if cmdErr != nil {
			failPrompt := fmt.Sprintf("Check %q failed (%v).\n\n<check_output>\n%s\n</check_output>", sc.Name, cmdErr, checkStdout)
			_, _ = m.SubmitWithOptions(sc.SessionID, SubmitOptions{
				Mode:            store.DeliveryFollowUp,
				Source:          "schedule:" + sc.Name,
				SenderPrincipal: authz.System().String(),
				Content:         failPrompt,
			})
			_ = m.daemon.UpdateScheduleState(sc.ID, "", nowStr, "check_failed")
			return
		}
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
		_, _ = m.Submit(sc.SessionID, store.DeliveryFollowUp, "schedule:"+sc.Name, promptText, nil)
		_ = m.daemon.UpdateScheduleState(sc.ID, "", nowStr, "queued_main")
		return
	}

	if parentAct, perr := m.ensureActor(sc.SessionID); perr == nil {
		if parentAct.isRunning() || parentAct.store.HasPendingFollowUp() {
			_ = m.daemon.UpdateScheduleState(sc.ID, "", nowStr, "deferred_parent_busy")
			return
		}
	}

	hbID := fmt.Sprintf("hb-%s-%s", slugify(sc.Name), strings.ReplaceAll(uuid.NewString()[:6], "-", ""))
	_ = m.daemon.UpdateScheduleState(sc.ID, hbID, nowStr, "running_fresh")

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		f := false
		hbMeta, cerr := m.CreateSession(CreateSessionReq{
			ID:              hbID,
			Title:           "Heartbeat: " + sc.Name,
			Kind:            store.KindHeartbeat,
			ParentSessionID: sc.SessionID,
			Cwd:             parentIdx.Cwd,
			Model:           parentIdx.Model,
			Effort:          parentIdx.Effort,
			Pinned:          &f,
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

		hbAct.mu.Lock()
		hbAct.running = true
		hbAct.mu.Unlock()
		var (
			outcome engine.TurnOutcome
			rerr    error
		)
		if berr := m.checkUntrackedModelBudget(m.ctx, hbMeta.ID, sc.SessionID, parentIdx.Model, true); berr != nil {
			rerr = berr
		} else {
			outcome, rerr = hbAct.eng.RunRootTurn(m.ctx, engine.TurnParams{
				TriggerSource: "schedule:" + sc.Name,
				DirectPrompt:  promptText,
			})
		}
		hbAct.mu.Lock()
		hbAct.running = false
		hbAct.mu.Unlock()

		if outcome.InputTokens > 0 || outcome.OutputTokens > 0 || outcome.CostCapacityBilled || outcome.CostUntracked {
			_ = m.daemon.RecordUsage(store.UsageRecord{
				SessionID:           hbMeta.ID,
				ParentSessionID:     sc.SessionID,
				Kind:                store.KindHeartbeat,
				Model:               parentIdx.Model,
				InputTokens:         outcome.InputTokens,
				CachedTokens:        outcome.CachedTokens,
				OutputTokens:        outcome.OutputTokens,
				CostUSD:             outcome.CostUSD,
				CostCapacityBilled:  outcome.CostCapacityBilled,
				CostUntracked:       outcome.CostUntracked,
				CostUntrackedReason: outcome.CostUntrackedReason,
			})
		}

		// Every --target fresh scheduled run is auto-archived immediately when it ends (settled)!
		_ = m.ArchiveSession(hbMeta.ID)

		if rerr != nil {
			_ = m.daemon.UpdateScheduleState(sc.ID, "", time.Now().UTC().Format(time.RFC3339Nano), "error: "+rerr.Error())
			return
		}
		reply := strings.TrimSpace(outcome.FinalText)
		if reply == "HEARTBEAT_OK" || reply == "" {
			_ = m.daemon.UpdateScheduleState(sc.ID, "", time.Now().UTC().Format(time.RFC3339Nano), "HEARTBEAT_OK (0 CoS tokens)")
			return
		}

		notice := FormatBoundedNotice(fmt.Sprintf("[HEARTBEAT NOTICE: %s]", sc.Name), hbMeta.ID, reply)
		_, _ = m.SubmitTyped(sc.SessionID, store.SubKindReport, store.DeliveryReport, "heartbeat_notice:"+sc.Name, notice, nil)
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
		refTimeStr := sc.LastRunAt
		if refTimeStr == "" {
			refTimeStr = sc.CreatedAt
		}
		if refTimeStr != "" {
			last, perr := time.Parse(time.RFC3339Nano, refTimeStr)
			if perr == nil && now.Sub(last) < time.Duration(sc.EverySec)*time.Second {
				continue
			}
		}
		m.TriggerScheduleNow(sc)
	}
}

func (m *Manager) SetTracker(t tracker.TrackerLink) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t == nil {
		m.tracker = tracker.Noop{}
		return
	}
	m.tracker = t
}

func (m *Manager) emitTrackerEvent(ev tracker.DomainEvent) error {
	m.mu.Lock()
	tr := m.tracker
	m.mu.Unlock()
	if tr == nil {
		return nil
	}
	if detail, err := m.daemon.GetAgentDetail(ev.AgentID); err == nil {
		ev.ExternalLinks = detail.ExternalLinks
	}
	return tr.OnEvent(m.ctx, ev)
}

func (m *Manager) now() time.Time {
	m.mu.Lock()
	fn := m.nowFn
	m.mu.Unlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

// SetPIDAlive overrides the local PID liveness probe (useful for deterministic tests).
func (m *Manager) SetPIDAlive(fn func(int) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn == nil {
		m.pidAlive = defaultPIDAlive
		return
	}
	m.pidAlive = fn
}

// SweepStaleExternalProcesses marks expired heartbeats and dead local external PIDs unknown.
func (m *Manager) SweepStaleExternalProcesses(now time.Time) (int, error) {
	m.mu.Lock()
	localHost := m.localHost
	pidAlive := m.pidAlive
	m.mu.Unlock()
	if now.IsZero() {
		now = m.now()
	}
	return m.daemon.SweepStaleExternalProcesses(localHost, m.cfg.ExternalHeartbeatTTLDuration(), pidAlive, now)
}

func (m *Manager) RegisterExternalAgent(req store.RegisterExternalAgentReq) (store.AgentDetail, error) {
	if strings.TrimSpace(req.ParentID) != "" {
		m.retireMu.Lock()
		detail, err := m.daemon.RegisterExternalAgent(req, m.now())
		m.retireMu.Unlock()
		if err != nil {
			return store.AgentDetail{}, err
		}
		_ = m.emitTrackerEvent(tracker.DomainEvent{
			Type:    "agent.spawned",
			AgentID: detail.Agent.ID,
		})
		return detail, nil
	}
	detail, err := m.daemon.RegisterExternalAgent(req, m.now())
	if err != nil {
		return store.AgentDetail{}, err
	}
	_ = m.emitTrackerEvent(tracker.DomainEvent{
		Type:    "agent.spawned",
		AgentID: detail.Agent.ID,
	})
	return detail, nil
}

func (m *Manager) UpdateExternalAgent(id string, patch store.ExternalAgentPatch) (store.AgentDetail, error) {
	return m.daemon.UpdateExternalAgent(id, patch, m.now())
}

func collectNonRetiredSubtree(node *store.AgentTreeNode, out *[]store.Agent) {
	if node == nil {
		return
	}
	for _, ch := range node.Children {
		collectNonRetiredSubtree(ch, out)
	}
	if node.Agent.State != store.AgentStateRetired {
		*out = append(*out, node.Agent)
	}
}

func (m *Manager) hasActiveSessionDB(sessionID string) bool {
	if sessionID == "" {
		return false
	}
	_, err := os.Stat(m.cfg.SessionDBPath(sessionID))
	return err == nil
}

func (m *Manager) isSessionSettled(sessionID string) bool {
	m.mu.Lock()
	act, ok := m.actors[sessionID]
	m.mu.Unlock()
	if ok {
		act.mu.Lock()
		busy := act.running || act.closing
		settled := !busy && act.store.DeriveState(false).IsSettled
		act.mu.Unlock()
		return settled
	}
	st, err := store.OpenSessionStore(m.cfg.SessionDBPath(sessionID))
	if err != nil {
		return true
	}
	defer st.Close()
	meta, merr := st.GetMeta()
	if merr == nil && meta.Archived {
		return true
	}
	return st.DeriveState(false).IsSettled
}

func collectSubtreeAgents(node *store.AgentTreeNode, out *[]store.Agent) {
	if node == nil {
		return
	}
	for _, ch := range node.Children {
		collectSubtreeAgents(ch, out)
	}
	*out = append(*out, node.Agent)
}

// archiveManagedSession archives a managed session's session.db and prunes any clean git worktree.
// For loaded actors it delegates to ArchiveSession; for lazily-unloaded sessions it updates session.db
// directly under an exclusive archive lease without registering an actor or overwriting daemon.db.
func (m *Manager) archiveManagedSession(sessionID string) error {
	for {
		m.mu.Lock()
		act, ok := m.actors[sessionID]
		m.mu.Unlock()
		if ok {
			if act.isClosing() {
				<-act.closedCh
				continue
			}
			return m.ArchiveSession(sessionID)
		}

		dbPath := m.cfg.SessionDBPath(sessionID)
		if _, err := os.Stat(dbPath); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		st, err := store.OpenSessionStore(dbPath)
		if err != nil {
			return err
		}
		archiveHolder := m.holderID + ":archive:" + uuid.NewString()
		if err := st.AcquireLease(archiveHolder, "archive", 30*time.Second); err != nil {
			_ = st.Close()
			if errors.Is(err, store.ErrLeaseHeld) {
				m.mu.Lock()
				_, loaded := m.actors[sessionID]
				m.mu.Unlock()
				if loaded {
					continue
				}
			}
			return err
		}
		meta, err := st.GetMeta()
		if err != nil {
			_ = st.ReleaseLease(archiveHolder)
			_ = st.Close()
			return err
		}
		if meta.Archived {
			_ = st.ReleaseLease(archiveHolder)
			_ = st.Close()
			m.revokeSessionTokens(sessionID)
			return nil
		}
		if !st.DeriveState(false).IsSettled {
			_ = st.ReleaseLease(archiveHolder)
			_ = st.Close()
			return store.ErrArchiveRequiresSettled
		}
		if err := st.SetArchived(true); err != nil {
			_ = st.ReleaseLease(archiveHolder)
			_ = st.Close()
			return err
		}
		m.revokeSessionTokens(sessionID)
		if meta.WorktreePath != "" {
			pruneCleanWorktree(meta.WorktreePath)
		}
		_ = st.ReleaseLease(archiveHolder)
		_ = st.Close()
		return nil
	}
}

func (m *Manager) RetireAgent(id string, childPolicy store.RetireChildPolicy) (store.Agent, error) {
	policy, err := store.ValidateRetireChildPolicy(childPolicy)
	if err != nil {
		return store.Agent{}, err
	}

	m.retireMu.Lock()
	agt, err := m.daemon.GetAgent(id)
	if err != nil {
		m.retireMu.Unlock()
		return store.Agent{}, err
	}

	var newlyRetired []store.Agent
	switch policy {
	case store.RetireRejectIfActive:
		tree, terr := m.daemon.GetAgentTree(id, 1)
		if terr != nil {
			m.retireMu.Unlock()
			return store.Agent{}, terr
		}
		for _, ch := range tree.Children {
			if ch.Agent.State != store.AgentStateRetired {
				m.retireMu.Unlock()
				return store.Agent{}, fmt.Errorf("agent %q has active children: %w", id, store.ErrActiveChildren)
			}
		}
		if agt.State != store.AgentStateRetired {
			newlyRetired = append(newlyRetired, agt)
		}

	case store.RetireReparentGrandparent:
		if agt.State != store.AgentStateRetired {
			newlyRetired = append(newlyRetired, agt)
		}

	case store.RetireCascade:
		tree, terr := m.daemon.GetAgentTree(id, 1000)
		if terr != nil {
			m.retireMu.Unlock()
			return store.Agent{}, terr
		}
		collectNonRetiredSubtree(tree, &newlyRetired)
	}

	// Verify all managed sessions in the retire set are settled BEFORE mutating daemon.db or any session.db.
	for _, target := range newlyRetired {
		if target.Origin != store.AgentOriginExternal && m.hasActiveSessionDB(target.ActiveSessionID) {
			if !m.isSessionSettled(target.ActiveSessionID) {
				m.retireMu.Unlock()
				return store.Agent{}, store.ErrArchiveRequiresSettled
			}
		}
	}

	// Atomically enforce child_policy and retire in daemon.db FIRST so a concurrent child spawn
	// failing with ErrActiveChildren never leaves any session.db prematurely archived.
	retired, err := m.daemon.RetireAgent(id, policy, m.now())
	if err != nil {
		m.retireMu.Unlock()
		return store.Agent{}, err
	}

	// Build the complete set of retired managed sessions to archive (including any managed descendant
	// in a cascade subtree that may have attached concurrently before daemon.RetireAgent).
	managedSeen := map[string]bool{}
	var managedTargets []store.Agent
	addManaged := func(a store.Agent) {
		if a.Origin == store.AgentOriginExternal || a.ActiveSessionID == "" || managedSeen[a.ActiveSessionID] {
			return
		}
		managedSeen[a.ActiveSessionID] = true
		managedTargets = append(managedTargets, a)
	}
	for _, target := range newlyRetired {
		addManaged(target)
	}
	if policy == store.RetireCascade {
		if postTree, perr := m.daemon.GetAgentTree(id, 1000); perr == nil {
			var allPost []store.Agent
			collectSubtreeAgents(postTree, &allPost)
			for _, target := range allPost {
				if target.State == store.AgentStateRetired {
					addManaged(target)
				}
			}
		}
	}

	var archiveErr error
	revokedSessions := map[string]bool{}
	revokeOnce := func(sid string) {
		if sid == "" || revokedSessions[sid] {
			return
		}
		revokedSessions[sid] = true
		m.revokeSessionTokens(sid)
	}
	for _, target := range newlyRetired {
		revokeOnce(target.ActiveSessionID)
	}
	for _, target := range managedTargets {
		revokeOnce(target.ActiveSessionID)
		if m.hasActiveSessionDB(target.ActiveSessionID) {
			if aerr := m.archiveManagedSession(target.ActiveSessionID); aerr != nil && archiveErr == nil {
				archiveErr = fmt.Errorf("archive managed session %q: %w", target.ActiveSessionID, aerr)
			}
		}
	}
	m.retireMu.Unlock()

	for _, target := range newlyRetired {
		_ = m.emitTrackerEvent(tracker.DomainEvent{
			Type:      "agent.retired",
			AgentID:   target.ID,
			SessionID: target.ActiveSessionID,
		})
	}
	if archiveErr != nil {
		return store.Agent{}, archiveErr
	}
	return retired, nil
}

func (m *Manager) ListActiveExternalProcesses() ([]store.ExternalProcessView, error) {
	_, _ = m.SweepStaleExternalProcesses(m.now())
	return m.daemon.ListActiveExternalProcesses()
}

func (m *Manager) ListAgents(f store.AgentFilter) ([]store.Agent, error) {
	_, _ = m.SweepStaleExternalProcesses(m.now())
	return m.daemon.ListAgents(f)
}

func (m *Manager) GetAgentDetail(id string) (store.AgentDetail, error) {
	_, _ = m.SweepStaleExternalProcesses(m.now())
	return m.daemon.GetAgentDetail(id)
}

func (m *Manager) GetAgentTree(rootID string, depth int) (*store.AgentTreeNode, error) {
	_, _ = m.SweepStaleExternalProcesses(m.now())
	return m.daemon.GetAgentTree(rootID, depth)
}

func (m *Manager) ListTasks(f store.TaskFilter) ([]store.Task, error) {
	return m.daemon.ListTasks(f)
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// isValidNativeSessionID validates NativeSessionID strictly before constructing any filesystem path:
// accepts RFC 4122 UUIDs, `nat_<16..32 hex>`, or `ses_<UUID>`. Rejects any path separator or `..`.
func isValidNativeSessionID(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "/\\\x00") || strings.Contains(s, "..") {
		return false
	}
	if _, err := uuid.Parse(s); err == nil && len(s) == 36 {
		return true
	}
	if strings.HasPrefix(s, "nat_") {
		hexPart := s[4:]
		return len(hexPart) >= 16 && len(hexPart) <= 32 && isHexString(hexPart)
	}
	if strings.HasPrefix(s, "ses_") {
		rest := s[4:]
		_, err := uuid.Parse(rest)
		return err == nil && len(rest) == 36
	}
	return false
}

// isSafeSessionDirID validates an internal session/agent directory name (no path separators, dots, or traversal).
func isSafeSessionDirID(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 128 || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// ReadAgentSessionTranscript reads recent root messages and trajectory events for agentID
// from its existing session.db strictly read-only (never creates directories, files, or runs DDL).
func (m *Manager) ReadAgentSessionTranscript(agentID string, tail int) ([]store.Message, []store.TrajectoryEvent, error) {
	if tail <= 0 {
		tail = 50
	}
	agt, err := m.daemon.GetAgent(agentID)
	if err != nil {
		return nil, nil, err
	}
	var candidates []string
	seen := make(map[string]bool)
	addNativeCand := func(raw string) {
		s := strings.TrimSpace(raw)
		if !isValidNativeSessionID(s) || seen[s] {
			return
		}
		seen[s] = true
		candidates = append(candidates, s)
	}
	addInternalCand := func(raw string) {
		s := strings.TrimSpace(raw)
		if !isSafeSessionDirID(s) || seen[s] {
			return
		}
		seen[s] = true
		candidates = append(candidates, s)
	}
	if activeSess, ok, _ := m.daemon.GetActiveAgentSession(agt.ID); ok {
		addNativeCand(activeSess.NativeSessionID)
		addInternalCand(activeSess.ID)
	}
	if sessions, serr := m.daemon.ListAgentSessions(agt.ID, 5); serr == nil {
		for _, s := range sessions {
			addNativeCand(s.NativeSessionID)
			addInternalCand(s.ID)
		}
	}
	addInternalCand(agt.ActiveSessionID)
	addInternalCand(agt.ID)

	sessionsRoot := filepath.Clean(m.cfg.SessionsDir())
	for _, sid := range candidates {
		m.mu.Lock()
		act, hasAct := m.actors[sid]
		m.mu.Unlock()
		if hasAct && act.pinTrajectoryAccess(false) {
			msgs, _ := act.store.ListRecentMessages("root", tail)
			evs, _ := act.store.ListRecentTrajectoryEvents("", tail)
			act.trajWG.Done()
			return msgs, evs, nil
		}
		dbPath := filepath.Clean(m.cfg.SessionDBPath(sid))
		rel, rerr := filepath.Rel(sessionsRoot, dbPath)
		if rerr != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			continue
		}
		st, oerr := store.OpenSessionStoreReadOnly(dbPath)
		if oerr != nil {
			continue
		}
		msgs, _ := st.ListRecentMessages("root", tail)
		evs, _ := st.ListRecentTrajectoryEvents("", tail)
		_ = st.Close()
		return msgs, evs, nil
	}
	return nil, nil, nil
}

// ListManagedAgentDetails returns enriched details (including Environment, Mount, Hold)
// for managed agents for sidebar, jumpfeed, and API consumers.
func (m *Manager) ListManagedAgentDetails(includeRetired bool) ([]store.AgentDetail, error) {
	agents, err := m.daemon.ListAgents(store.AgentFilter{
		Origin:         store.AgentOriginManaged,
		IncludeRetired: includeRetired,
	})
	if err != nil {
		return nil, err
	}
	out := make([]store.AgentDetail, 0, len(agents))
	for _, a := range agents {
		if det, derr := m.daemon.GetAgentDetail(a.ID); derr == nil {
			out = append(out, det)
		} else {
			out = append(out, store.AgentDetail{Agent: a})
		}
	}
	return out, nil
}

func (m *Manager) ResolveAgentTarget(ref string, opts store.ResolveAgentTargetOpts) (store.Agent, error) {
	_, _ = m.SweepStaleExternalProcesses(m.now())
	return m.daemon.ResolveAgentTarget(ref, opts)
}

func (m *Manager) ResolveRef(ref string) (store.ResolvedRef, error) {
	trimmed := strings.TrimSpace(ref)
	if strings.HasPrefix(trimmed, "spec:") {
		if err := m.specIndex.Reload(); err != nil {
			return store.ResolvedRef{}, err
		}
		idxSpec, err := m.specIndex.Resolve(trimmed, false)
		if err != nil {
			if errors.Is(err, spec.ErrNotFound) {
				return store.ResolvedRef{}, fmt.Errorf("spec %q: %w", trimmed, store.ErrNotFound)
			}
			if errors.Is(err, spec.ErrAmbiguousHash) {
				return store.ResolvedRef{}, fmt.Errorf("spec %q: %w", trimmed, store.ErrAmbiguousRef)
			}
			return store.ResolvedRef{}, err
		}
		return store.ResolvedRef{
			Ref:       trimmed,
			Kind:      "spec",
			ID:        idxSpec.Name + "@" + idxSpec.Hash,
			Canonical: idxSpec.Ref,
			Spec: &store.SpecSummary{
				Ref:          idxSpec.Ref,
				Name:         idxSpec.Name,
				Hash:         idxSpec.Hash,
				Description:  idxSpec.Spec.Metadata.Description,
				Dirty:        idxSpec.Dirty,
				Harnesses:    append([]string(nil), idxSpec.Spec.Execution.Harnesses...),
				MinIsolation: idxSpec.Spec.Execution.MinIsolation,
				MaySpawn:     idxSpec.Spec.Execution.MaySpawn,
			},
		}, nil
	}
	_, _ = m.SweepStaleExternalProcesses(m.now())
	return m.daemon.ResolveRef(ref)
}

func (m *Manager) DescriptorCatalog() *spec.DescriptorCatalog {
	return m.descriptors
}

func (m *Manager) SpecIndex() *spec.Index {
	return m.specIndex
}

func (m *Manager) ListSpecs() ([]spec.IndexedSpec, error) {
	if err := m.specIndex.Reload(); err != nil {
		return nil, err
	}
	return m.specIndex.List(), nil
}

func (m *Manager) GetSpec(ref string) (spec.IndexedSpec, error) {
	if err := m.specIndex.Reload(); err != nil {
		return spec.IndexedSpec{}, err
	}
	return m.specIndex.Resolve(ref, false)
}

func (m *Manager) CompileSpec(req spec.CompileRequest) (spec.CompiledPolicy, error) {
	if strings.TrimSpace(req.SpecRef) == "" {
		return spec.CompiledPolicy{}, fmt.Errorf("spec_ref is required: %w", spec.ErrInvalidSpec)
	}
	if strings.TrimSpace(req.Harness) == "" {
		return spec.CompiledPolicy{}, fmt.Errorf("harness is required: %w", spec.ErrInvalidSpec)
	}
	if err := m.specIndex.Reload(); err != nil {
		return spec.CompiledPolicy{}, err
	}
	sp, err := m.specIndex.Resolve(req.SpecRef, req.Remote)
	if err != nil {
		return spec.CompiledPolicy{}, err
	}
	desc, ok := m.descriptors.Get(req.Harness)
	if !ok {
		return spec.CompiledPolicy{}, fmt.Errorf("harness %q: %w", req.Harness, spec.ErrUnknownHarness)
	}
	return spec.Compile(sp, desc, req.Overrides, spec.CompileOptions{
		RemotePlacement:  req.Remote,
		RuntimeIsolation: req.RuntimeIsolation,
		AgentIdle:        req.AgentIdle,
		StrictSecurity:   req.StrictSecurity,
		AllowAdvisory:    req.AllowAdvisory,
		AgentID:          req.AgentID,
		SessionID:        req.SessionID,
		Now:              m.now(),
	})
}

func (m *Manager) AddAgentTag(agentID, tagName, contextMD string) error {
	return m.daemon.AddAgentTag(agentID, tagName, contextMD)
}

func (m *Manager) RemoveAgentTag(agentID, tagName string) error {
	return m.daemon.RemoveAgentTag(agentID, tagName)
}

func (m *Manager) AddExternalLink(l store.ExternalLink) (store.ExternalLink, error) {
	return m.daemon.AddExternalLink(l)
}

func (m *Manager) RemoveExternalLink(agentID, linkID string) error {
	return m.daemon.RemoveExternalLink(agentID, linkID)
}
