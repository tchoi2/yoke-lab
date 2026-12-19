package native

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/engine"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/tools"
)

const defaultLeaseTTL = 30 * time.Second

// Config configures the Mode A native Go C1 HarnessAdapter.
type Config struct {
	Store       store.Store
	Provider    provider.Provider
	BaseConfig  config.Config
	SessionsDir string
	LeaseTTL    time.Duration
	Sandbox     sandbox.Provider
	Now         func() time.Time
	// PTYRunner optionally overrides interactive PTY execution for testability.
	PTYRunner func(ctx context.Context, req adapter.AttachPTYReq, sess *store.SessionStore) error
}

// Adapter wraps yoke's Mode A native Go engine behind Contract C1 (adapter.HarnessAdapter).
type Adapter struct {
	cfg Config

	mu         sync.Mutex
	workers    map[string]*worker
	agentLocks map[string]*sync.Mutex
	openStores atomic.Int32
}

var _ adapter.HarnessAdapter = (*Adapter)(nil)

// New constructs a Mode A native HarnessAdapter.
func New(cfg Config) (*Adapter, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("native adapter: store is required")
	}
	if cfg.Provider == nil {
		return nil, fmt.Errorf("native adapter: provider is required")
	}
	if cfg.BaseConfig.Model == "" && cfg.BaseConfig.DataDir == "" {
		cfg.BaseConfig = config.Default()
	} else {
		cfg.BaseConfig.Normalize()
	}
	if strings.TrimSpace(cfg.SessionsDir) == "" {
		cfg.SessionsDir = filepath.Join(cfg.BaseConfig.DataDir, "sessions")
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = defaultLeaseTTL
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.PTYRunner == nil {
		cfg.PTYRunner = defaultPTYRunner
	}
	return &Adapter{
		cfg:        cfg,
		workers:    make(map[string]*worker),
		agentLocks: make(map[string]*sync.Mutex),
	}, nil
}

func defaultPTYRunner(ctx context.Context, req adapter.AttachPTYReq, _ *store.SessionStore) error {
	if req.Stdout != nil {
		_, _ = fmt.Fprintf(req.Stdout, "yoke-native interactive session=%s\n", req.NativeSessionID)
	}
	<-ctx.Done()
	return nil
}

// Descriptor returns the canonical yoke-native HarnessDescriptor.
func (a *Adapter) Descriptor() adapter.HarnessDescriptor {
	return Descriptor()
}

// OpenStoreCount returns the exact number of currently open per-session SQLite stores.
// Sleep and Close guarantee this drops to 0.
func (a *Adapter) OpenStoreCount() int {
	return int(a.openStores.Load())
}

func (a *Adapter) now() time.Time {
	return a.cfg.Now().UTC()
}

func (a *Adapter) agentLock(agentID string) *sync.Mutex {
	a.mu.Lock()
	defer a.mu.Unlock()
	m, ok := a.agentLocks[agentID]
	if !ok {
		m = &sync.Mutex{}
		a.agentLocks[agentID] = m
	}
	return m
}

func (a *Adapter) sessionDBPath(nativeSID string) string {
	return filepath.Join(a.cfg.SessionsDir, sanitizeSessionID(nativeSID), "session.db")
}

func sanitizeSessionID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "session"
	}
	return b.String()
}

type parsedNativePolicy struct {
	model           string
	permissionMode  string
	allowedTools    []string
	disallowedTools []string
	roPaths         []string
	deniedPaths     []string
	rwPaths         []string
	outputCapBytes  int
	compactTokens   int
	compactPercent  int
	memoryFlush     *bool
	strictMCP       bool
	allowedMCP      []string
	trimmed         bool
	reportCapBytes  int
}

func parseNativePolicy(p adapter.PolicyProfile) (parsedNativePolicy, error) {
	mode := strings.TrimSpace(p.PermissionMode)
	switch mode {
	case "", "default", "ask", "manual", "plan", "bypassPermissions", "dontAsk", "acceptEdits":
	default:
		return parsedNativePolicy{}, fmt.Errorf("native adapter: unsupported permission_mode %q", mode)
	}

	out := parsedNativePolicy{
		model:           strings.TrimSpace(p.Model),
		permissionMode:  mode,
		allowedTools:    append([]string(nil), p.AllowedTools...),
		disallowedTools: append([]string(nil), p.DisallowedTools...),
		trimmed:         p.Trimmed,
		reportCapBytes:  p.ReportCapBytes,
	}

	if rawMCP := strings.TrimSpace(p.MCPConfigJSON); rawMCP != "" {
		out.strictMCP = true
		var top map[string]json.RawMessage
		if err := json.Unmarshal([]byte(rawMCP), &top); err != nil || top == nil {
			return parsedNativePolicy{}, fmt.Errorf("native adapter: invalid mcp_config_json: %w", err)
		}
		if rawSrvs, ok := top["mcpServers"]; ok {
			var srvMap map[string]json.RawMessage
			if err := json.Unmarshal(rawSrvs, &srvMap); err != nil || srvMap == nil {
				return parsedNativePolicy{}, fmt.Errorf("native adapter: mcpServers must be a JSON object")
			}
			for name, rawEntry := range srvMap {
				var entry struct {
					Enabled  *bool `json:"enabled"`
					Disabled *bool `json:"disabled"`
				}
				if err := json.Unmarshal(rawEntry, &entry); err != nil {
					return parsedNativePolicy{}, fmt.Errorf("native adapter: mcpServers[%q]: %w", name, err)
				}
				if entry.Enabled != nil && !*entry.Enabled {
					continue
				}
				if entry.Disabled != nil && *entry.Disabled {
					continue
				}
				out.allowedMCP = append(out.allowedMCP, name)
			}
		}
	} else if p.Trimmed {
		out.strictMCP = true
	}

	if rawSet := strings.TrimSpace(p.SettingsJSON); rawSet != "" {
		var top map[string]json.RawMessage
		if err := json.Unmarshal([]byte(rawSet), &top); err != nil || top == nil {
			return parsedNativePolicy{}, fmt.Errorf("native adapter: invalid settings_json: %w", err)
		}
		if rawComp, ok := top["compaction"]; ok {
			var comp struct {
				CompactAt   json.RawMessage `json:"compact_at"`
				KeepTail    json.RawMessage `json:"keep_tail"`
				MemoryFlush *bool           `json:"memory_flush"`
			}
			if err := json.Unmarshal(rawComp, &comp); err != nil {
				return parsedNativePolicy{}, fmt.Errorf("native adapter: settings.compaction: %w", err)
			}
			out.memoryFlush = comp.MemoryFlush
			if len(comp.CompactAt) > 0 && string(comp.CompactAt) != "null" {
				pct, toks, err := parseCompactAt(comp.CompactAt)
				if err != nil {
					return parsedNativePolicy{}, fmt.Errorf("native adapter: settings.compaction.compact_at: %w", err)
				}
				out.compactPercent = pct
				out.compactTokens = toks
			}
		}
		if rawTO, ok := top["tool_output"]; ok {
			var to struct {
				ShellBytes int `json:"shell_bytes"`
				MaxBytes   int `json:"max_bytes"`
			}
			if err := json.Unmarshal(rawTO, &to); err != nil {
				return parsedNativePolicy{}, fmt.Errorf("native adapter: settings.tool_output: %w", err)
			}
			if to.MaxBytes > 0 {
				out.outputCapBytes = to.MaxBytes
			} else if to.ShellBytes > 0 {
				out.outputCapBytes = to.ShellBytes
			}
		}
		if rawWP, ok := top["workspace_policy"]; ok {
			var wp struct {
				RWPaths     []string `json:"rw_paths"`
				ROPaths     []string `json:"ro_paths"`
				DeniedPaths []string `json:"denied_paths"`
			}
			if err := json.Unmarshal(rawWP, &wp); err != nil {
				return parsedNativePolicy{}, fmt.Errorf("native adapter: settings.workspace_policy: %w", err)
			}
			out.rwPaths = append([]string(nil), wp.RWPaths...)
			out.roPaths = append([]string(nil), wp.ROPaths...)
			out.deniedPaths = append([]string(nil), wp.DeniedPaths...)
		}
	}

	return out, nil
}

func parseCompactAt(raw json.RawMessage) (percent int, tokens int, err error) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, 0, nil
		}
		if strings.HasSuffix(s, "%") {
			v, perr := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, "%")), 64)
			if perr != nil || v < 10 || v > 100 || math.IsNaN(v) {
				return 0, 0, fmt.Errorf("invalid compact_at percentage %q", s)
			}
			return int(math.Round(v)), 0, nil
		}
		low := strings.ToLower(s)
		mult := 1.0
		switch {
		case strings.HasSuffix(low, "k"):
			mult = 1000
			low = strings.TrimSpace(strings.TrimSuffix(low, "k"))
		case strings.HasSuffix(low, "m"):
			mult = 1000 * 1000
			low = strings.TrimSpace(strings.TrimSuffix(low, "m"))
		}
		v, perr := strconv.ParseFloat(low, 64)
		if perr != nil || v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, 0, fmt.Errorf("invalid compact_at tokens %q", s)
		}
		tok := int(math.Round(v * mult))
		if tok < 4096 {
			tok = 4096
		}
		return 0, tok, nil
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil && n > 0 {
		if n < 4096 {
			n = 4096
		}
		return 0, n, nil
	}
	return 0, 0, fmt.Errorf("expected compact_at string or positive integer")
}

type pendingPerm struct {
	requestID string
	toolName  string
	inputJSON json.RawMessage
	ch        chan adapter.PermissionDecision
}

type worker struct {
	adapter *Adapter

	agentID         string
	sessionID       string
	nativeSessionID string
	sessionKey      string
	holderID        string
	fenceToken      int64
	workDir         string
	policy          adapter.PolicyProfile
	parsedPolicy    parsedNativePolicy

	storeMu   sync.RWMutex
	sessStore *store.SessionStore
	eng       *engine.Engine

	mu              sync.Mutex
	turnActive      bool
	turnSeq         int
	currentTaskID   string
	turnCancel      context.CancelFunc
	turnCanceled    bool
	turnInterrupted bool
	turnDoneCh      chan struct{}
	currentSink     adapter.EventSink
	pendingPerms    map[string]*pendingPerm
	closed          bool

	renewStopOnce sync.Once
	renewStopCh   chan struct{}
	renewDoneCh   chan struct{}

	storeCloseOnce sync.Once
	releaseOnce    sync.Once
}

func (w *worker) stopRenewer() {
	w.renewStopOnce.Do(func() {
		close(w.renewStopCh)
	})
	<-w.renewDoneCh
}

func (w *worker) closeStore() {
	w.storeCloseOnce.Do(func() {
		w.storeMu.Lock()
		st := w.sessStore
		w.sessStore = nil
		w.eng = nil
		w.storeMu.Unlock()
		if st != nil {
			_ = st.Close()
			w.adapter.openStores.Add(-1)
		}
	})
}

func (w *worker) releaseLease() {
	w.releaseOnce.Do(func() {
		_ = w.adapter.cfg.Store.ReleaseSessionLease(w.sessionKey, w.holderID, w.fenceToken)
	})
}

func (w *worker) cancelPendingPermsLocked(reason string) {
	for id, p := range w.pendingPerms {
		select {
		case p.ch <- adapter.PermissionDecision{
			AgentID:   w.agentID,
			RequestID: id,
			Behavior:  adapter.PermissionDeny,
			Reason:    reason,
		}:
		default:
		}
		delete(w.pendingPerms, id)
	}
}

func (w *worker) runRenewer() {
	defer close(w.renewDoneCh)
	interval := w.adapter.cfg.LeaseTTL / 3
	if interval < 25*time.Millisecond {
		interval = 25 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-w.renewStopCh:
			return
		case <-ticker.C:
			_, err := w.adapter.cfg.Store.RenewSessionLease(
				w.sessionKey, w.holderID, w.fenceToken,
				w.adapter.cfg.LeaseTTL, w.adapter.now(),
			)
			if errors.Is(err, store.ErrLeaseLost) {
				// Lost lease authority: immediately stop active work and close session.db.
				w.mu.Lock()
				w.closed = true
				cancel := w.turnCancel
				done := w.turnDoneCh
				w.cancelPendingPermsLocked("session lease lost")
				w.mu.Unlock()
				if cancel != nil {
					cancel()
				}
				if done != nil {
					<-done
				}
				w.closeStore()
				w.adapter.removeWorker(w)
				return
			}
		}
	}
}

func (w *worker) handlePermissionPrompt(ctx context.Context, toolName string, rawArgs json.RawMessage) (bool, string, error) {
	reqID := "perm_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	ch := make(chan adapter.PermissionDecision, 1)

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return false, "worker closed", adapter.ErrNotAwake
	}
	sink := w.currentSink
	taskID := w.currentTaskID
	turnSeq := w.turnSeq
	w.pendingPerms[reqID] = &pendingPerm{
		requestID: reqID,
		toolName:  toolName,
		inputJSON: append(json.RawMessage(nil), rawArgs...),
		ch:        ch,
	}
	w.mu.Unlock()

	if sink != nil {
		var inputObj any
		if len(rawArgs) > 0 {
			_ = json.Unmarshal(rawArgs, &inputObj)
		}
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     w.adapter.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          "agent.blocked",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     w.sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     w.nativeSessionID,
			Trusted:       true,
			Payload: map[string]any{
				"kind":       "approval",
				"request_id": reqID,
				"tool_name":  toolName,
				"input":      inputObj,
			},
		})
	}

	select {
	case dec := <-ch:
		if dec.Behavior == adapter.PermissionAllow {
			return true, "", nil
		}
		reason := strings.TrimSpace(dec.Reason)
		if reason == "" {
			reason = "denied by host permission response"
		}
		return false, reason, nil
	case <-ctx.Done():
		w.mu.Lock()
		delete(w.pendingPerms, reqID)
		w.mu.Unlock()
		return false, "canceled", ctx.Err()
	}
}

func (a *Adapter) getWorker(agentID string) *worker {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.workers[agentID]
}

func (a *Adapter) removeWorker(w *worker) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if cur, ok := a.workers[w.agentID]; ok && cur == w {
		delete(a.workers, w.agentID)
	}
}

func (a *Adapter) findWorkerBySession(sessionKey, nativeSID string) *worker {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, w := range a.workers {
		if (sessionKey != "" && w.sessionKey == sessionKey) ||
			(nativeSID != "" && w.nativeSessionID == nativeSID) {
			return w
		}
	}
	return nil
}

// StartOrWake acquires the single-writer headless lease, opens session.db lazily, and configures
// the Mode A Engine and tools.Registry according to req.Policy.
func (a *Adapter) StartOrWake(ctx context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	if strings.TrimSpace(req.AgentID) == "" {
		return adapter.StartOrWakeResp{}, fmt.Errorf("native StartOrWake: agent_id is required")
	}
	parsedPol, err := parseNativePolicy(req.Policy)
	if err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	lock := a.agentLock(req.AgentID)
	lock.Lock()
	defer lock.Unlock()

	if existing := a.getWorker(req.AgentID); existing != nil {
		existing.mu.Lock()
		isClosed := existing.closed
		existingNative := existing.nativeSessionID
		existingKey := existing.sessionKey
		existingFence := existing.fenceToken
		existing.mu.Unlock()
		if !isClosed {
			if req.NativeSessionID == "" || req.NativeSessionID == existingNative {
				return adapter.StartOrWakeResp{
					NativeSessionID: existingNative,
					SessionKey:      existingKey,
					LeaseToken:      existingFence,
					PID:             os.Getpid(),
					Resumed:         true,
				}, nil
			}
			_ = a.sleepLocked(ctx, existing)
		}
	}

	nativeSID := strings.TrimSpace(req.NativeSessionID)
	if nativeSID == "" {
		if strings.TrimSpace(req.SessionID) != "" {
			nativeSID = strings.TrimSpace(req.SessionID)
		} else {
			nativeSID = "nat_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
		}
	}

	dbPath := a.sessionDBPath(nativeSID)
	_, statErr := os.Stat(dbPath)
	dbExists := statErr == nil

	mode := req.WakeMode
	if mode == "" {
		mode = adapter.WakeModeAuto
	}
	resumed := false
	switch mode {
	case adapter.WakeModeResume:
		if !dbExists {
			return adapter.StartOrWakeResp{}, fmt.Errorf("native StartOrWake: session %q not found for resume: %w", nativeSID, store.ErrNotFound)
		}
		resumed = true
	case adapter.WakeModeFresh:
		resumed = false
	case adapter.WakeModeAuto:
		resumed = dbExists
	default:
		return adapter.StartOrWakeResp{}, fmt.Errorf("native StartOrWake: invalid wake_mode %q", mode)
	}

	sessionKey := strings.TrimSpace(req.SessionKey)
	if sessionKey == "" {
		sessionKey = HarnessID + ":" + nativeSID
	}
	holderID := strings.TrimSpace(req.HolderID)
	if holderID == "" {
		holderID = "native-" + uuid.NewString()
	}

	// Acquire single-writer headless lease in store.Store BEFORE opening session.db.
	lease, err := a.cfg.Store.AcquireSessionLeaseWithRole(sessionKey, holderID, "headless", req.Role, a.cfg.LeaseTTL, a.now())
	if err != nil {
		return adapter.StartOrWakeResp{}, err
	}

	sessStore, err := store.OpenSessionStore(dbPath)
	if err != nil {
		_ = a.cfg.Store.ReleaseSessionLease(sessionKey, holderID, lease.FenceToken)
		return adapter.StartOrWakeResp{}, err
	}
	a.openStores.Add(1)

	cleanupOnErr := func() {
		_ = sessStore.Close()
		a.openStores.Add(-1)
		_ = a.cfg.Store.ReleaseSessionLease(sessionKey, holderID, lease.FenceToken)
	}

	_, _ = sessStore.RecoverInterruptedRuns()

	workDir := strings.TrimSpace(req.WorkDir)
	if req.Executor == nil {
		if workDir == "" {
			workDir, _ = os.Getwd()
		}
		workDir, _ = filepath.Abs(workDir)
	} else if workDir == "" {
		workDir = "."
	}

	scfg := store.DefaultSessionConfig(a.cfg.BaseConfig.Model)
	scfg.Effort = a.cfg.BaseConfig.Effort
	scfg.CompactMode = a.cfg.BaseConfig.CompactMode
	scfg.CompactPercent = a.cfg.BaseConfig.CompactPercent
	scfg.CompactTokens = a.cfg.BaseConfig.CompactTokens
	scfg.ReloadPrompt = a.cfg.BaseConfig.ReloadPrompt
	scfg.MemoryFile = a.cfg.BaseConfig.MemoryFile
	scfg.MaxLeafTools = a.cfg.BaseConfig.PerSessionConcurrency
	if existingCfg, cerr := sessStore.GetSessionConfig(); cerr == nil {
		scfg = existingCfg
	}

	if parsedPol.model != "" {
		scfg.Model = parsedPol.model
	}
	if parsedPol.compactPercent > 0 {
		scfg.CompactPercent = parsedPol.compactPercent
	}
	if parsedPol.compactTokens > 0 {
		scfg.CompactTokens = parsedPol.compactTokens
	}
	if parsedPol.memoryFlush != nil {
		if *parsedPol.memoryFlush {
			scfg.CompactMode = "harness"
		} else {
			scfg.CompactMode = "native"
		}
	} else if parsedPol.trimmed {
		scfg.CompactMode = "native"
		scfg.ReloadPrompt = false
	}
	scfg.Normalize()

	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = req.AgentID
	}
	ownerPrincipal := ""
	if a.cfg.Store != nil && strings.TrimSpace(req.AgentID) != "" {
		if agt, aerr := a.cfg.Store.GetAgent(req.AgentID); aerr == nil {
			ownerPrincipal = agt.OwnerPrincipal
		}
	}
	if _, err := sessStore.InitOrLoadMeta(store.SessionMeta{
		ID:             nativeSID,
		Title:          title,
		Kind:           store.KindStandard,
		Cwd:            workDir,
		OwnerPrincipal: ownerPrincipal,
		Origin:         "native",
	}, scfg); err != nil {
		cleanupOnErr()
		return adapter.StartOrWakeResp{}, err
	}
	if err := sessStore.SaveSessionConfig(scfg); err != nil {
		cleanupOnErr()
		return adapter.StartOrWakeResp{}, err
	}

	engCfg := a.cfg.BaseConfig
	engCfg.Model = scfg.Model
	engCfg.CompactMode = scfg.CompactMode
	engCfg.CompactPercent = scfg.CompactPercent
	engCfg.CompactTokens = scfg.CompactTokens
	engCfg.ReloadPrompt = scfg.ReloadPrompt

	var engOpts []engine.Option
	if req.Executor != nil {
		engOpts = append(engOpts, engine.WithExecutor(req.Executor))
	}
	if strings.TrimSpace(req.MemoryDir) != "" {
		engOpts = append(engOpts, engine.WithMemoryDir(req.MemoryDir))
	}
	eng := engine.New(nativeSID, workDir, store.KindStandard, engCfg, sessStore, a.cfg.Provider, nil, engOpts...)
	if parsedPol.trimmed {
		eng.SetTrimmed(true)
	}

	w := &worker{
		adapter:         a,
		agentID:         req.AgentID,
		sessionID:       req.SessionID,
		nativeSessionID: nativeSID,
		sessionKey:      sessionKey,
		holderID:        holderID,
		fenceToken:      lease.FenceToken,
		workDir:         workDir,
		policy:          req.Policy,
		parsedPolicy:    parsedPol,
		sessStore:       sessStore,
		eng:             eng,
		pendingPerms:    make(map[string]*pendingPerm),
		renewStopCh:     make(chan struct{}),
		renewDoneCh:     make(chan struct{}),
	}
	if w.sessionID == "" {
		w.sessionID = nativeSID
	}

	// Apply Zone 1 policy faithfully to Engine's tool registry.
	eng.ConfigurePolicy(func(reg *tools.Registry) {
		reg.AllowedTools = append([]string(nil), parsedPol.allowedTools...)
		reg.DisallowedTools = append([]string(nil), parsedPol.disallowedTools...)
		reg.ROPaths = append([]string(nil), parsedPol.roPaths...)
		reg.DeniedPaths = append([]string(nil), parsedPol.deniedPaths...)
		reg.OutputCapBytes = parsedPol.outputCapBytes
		reg.StrictMCP = parsedPol.strictMCP
		reg.AllowedMCPServers = append([]string(nil), parsedPol.allowedMCP...)
		if req.Executor != nil {
			reg.Executor = req.Executor
		} else {
			reg.Sandbox = a.cfg.Sandbox
		}

		switch parsedPol.permissionMode {
		case "plan":
			reg.ReadOnly = true
			reg.DisallowedTools = append(reg.DisallowedTools, "write", "edit", "bash")
			reg.PermissionPrompt = nil
		case "bypassPermissions", "dontAsk":
			reg.PermissionPrompt = nil
		case "acceptEdits":
			reg.PermissionPrompt = func(pCtx context.Context, toolName string, rawArgs json.RawMessage) (bool, string, error) {
				if tools.CanonicalToolName(toolName) == "bash" {
					return w.handlePermissionPrompt(pCtx, toolName, rawArgs)
				}
				return true, "", nil
			}
		default: // "", "default", "ask", "manual"
			reg.PermissionPrompt = w.handlePermissionPrompt
		}
	})

	a.mu.Lock()
	a.workers[req.AgentID] = w
	a.mu.Unlock()

	go w.runRenewer()

	return adapter.StartOrWakeResp{
		NativeSessionID: nativeSID,
		SessionKey:      sessionKey,
		LeaseToken:      lease.FenceToken,
		PID:             os.Getpid(),
		Resumed:         resumed,
	}, nil
}

func buildPromptFromRunReq(req adapter.RunTaskReq) string {
	var notices, parts []string
	if p := strings.TrimSpace(req.Prompt); p != "" {
		parts = append(parts, adapter.NeutralizeNoticeTags(p))
	}
	for _, msg := range req.InboxBatch {
		b := strings.TrimSpace(msg.Body)
		if b == "" {
			continue
		}
		if msg.IsNotice() {
			// The engine takes one prompt string, so a notice is a clearly delimited prefix.
			notices = append(notices, adapter.RenderNoticeBlock(msg.NoticeSubkind(), b))
			continue
		}
		parts = append(parts, adapter.NeutralizeNoticeTags(b))
	}
	return strings.Join(append(notices, parts...), "\n\n")
}

// RunTask executes one root turn on an awake Mode A worker, emitting C6 trajectory/lifecycle events
// and C8 delta usage records, enforcing ReportCapBytes.
func (a *Adapter) RunTask(ctx context.Context, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	w := a.getWorker(req.AgentID)
	if w == nil {
		return adapter.TaskOutcome{}, adapter.ErrNotAwake
	}
	prompt := buildPromptFromRunReq(req)
	if prompt == "" {
		return adapter.TaskOutcome{}, fmt.Errorf("native RunTask: prompt or inbox_batch is required")
	}

	turnCtx, turnCancel := context.WithCancel(ctx)
	turnDone := make(chan struct{})

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		turnCancel()
		return adapter.TaskOutcome{}, adapter.ErrNotAwake
	}
	if w.turnActive {
		w.mu.Unlock()
		turnCancel()
		return adapter.TaskOutcome{}, adapter.ErrTurnActive
	}
	w.turnActive = true
	w.turnSeq++
	turnSeq := w.turnSeq
	w.currentTaskID = req.TaskID
	w.turnCancel = turnCancel
	w.turnCanceled = false
	w.turnInterrupted = false
	w.turnDoneCh = turnDone
	w.currentSink = sink
	sessionID := req.SessionID
	if sessionID == "" {
		sessionID = w.sessionID
	}
	nativeSID := w.nativeSessionID
	w.mu.Unlock()

	defer func() {
		turnCancel()
		w.mu.Lock()
		w.cancelPendingPermsLocked("turn ended")
		w.turnActive = false
		w.currentTaskID = ""
		w.turnCancel = nil
		w.currentSink = nil
		w.turnDoneCh = nil
		w.mu.Unlock()
		close(turnDone)
	}()

	emit := func(layer adapter.EventLayer, evType string, payload map[string]any) {
		if sink == nil {
			return
		}
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     a.now(),
			Layer:         layer,
			Type:          evType,
			AgentID:       w.agentID,
			TaskID:        req.TaskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload:       payload,
		})
	}

	w.storeMu.RLock()
	eng := w.eng
	sessStore := w.sessStore
	if eng == nil || sessStore == nil {
		w.storeMu.RUnlock()
		return adapter.TaskOutcome{}, adapter.ErrNotAwake
	}

	emit(adapter.LayerLifecycle, "turn.started", map[string]any{
		"native_session_id": nativeSID,
	})

	eng.OnEvent = func(ev engine.Event) {
		switch ev.Type {
		case engine.EventRunStart:
			emit(adapter.LayerLifecycle, "turn.run_started", map[string]any{
				"run_id":     ev.RunID,
				"agent_role": ev.AgentRole,
			})
		case engine.EventThoughtDelta:
			emit(adapter.LayerTrajectory, "llm.thought", map[string]any{
				"delta":      ev.Text,
				"agent_role": ev.AgentRole,
			})
		case engine.EventTextDelta:
			emit(adapter.LayerTrajectory, "llm.response", map[string]any{
				"delta":      ev.Text,
				"agent_role": ev.AgentRole,
			})
		case engine.EventToolStart:
			var argsObj any = ev.ToolArgs
			if strings.TrimSpace(ev.ToolArgs) != "" {
				var parsed any
				if json.Unmarshal([]byte(ev.ToolArgs), &parsed) == nil {
					argsObj = parsed
				}
			}
			emit(adapter.LayerTrajectory, "tool.called", map[string]any{
				"call_id":    ev.CallID,
				"tool_name":  ev.ToolName,
				"tool_args":  ev.ToolArgs,
				"input":      argsObj,
				"agent_role": ev.AgentRole,
			})
		case engine.EventToolChunk:
			emit(adapter.LayerTrajectory, "tool.output_chunk", map[string]any{
				"call_id":    ev.CallID,
				"tool_name":  ev.ToolName,
				"delta":      ev.Text,
				"agent_role": ev.AgentRole,
			})
		case engine.EventToolEnd:
			emit(adapter.LayerTrajectory, "tool.result", map[string]any{
				"call_id":     ev.CallID,
				"tool_name":   ev.ToolName,
				"content":     ev.Text,
				"is_error":    ev.IsError,
				"duration_ms": ev.DurationMs,
				"agent_role":  ev.AgentRole,
			})
		case engine.EventCompact:
			emit(adapter.LayerHarness, "session.compaction", map[string]any{
				"text":          ev.Text,
				"input_tokens":  ev.InputTokens,
				"output_tokens": ev.OutputTokens,
				"cost_usd":      ev.CostUSD,
			})
		case engine.EventRunEnd:
			emit(adapter.LayerLifecycle, "turn.run_completed", map[string]any{
				"input_tokens":  ev.InputTokens,
				"cached_tokens": ev.CachedTokens,
				"output_tokens": ev.OutputTokens,
				"cost_usd":      ev.CostUSD,
			})
		case engine.EventError:
			emit(adapter.LayerHarness, "session.error", map[string]any{
				"error": ev.Text,
			})
		}
	}

	t0 := time.Now()
	engOut, runErr := eng.RunRootTurn(turnCtx, engine.TurnParams{
		TriggerSource: "adapter",
		DirectPrompt:  prompt,
	})
	latencyMS := time.Since(t0).Milliseconds()
	if latencyMS < 0 {
		latencyMS = 0
	}

	cumUSD := sessStore.UsageTotals().TotalCostUSD
	modelID := w.policy.Model
	if scfg, cerr := sessStore.GetSessionConfig(); cerr == nil && scfg.Model != "" {
		modelID = scfg.Model
	}
	w.storeMu.RUnlock()

	if cumUSD == 0 && engOut.CostUSD > 0 {
		cumUSD = engOut.CostUSD
	}

	prevWM, hadPrev, _ := a.cfg.Store.GetCostWatermark(HarnessID, nativeSID)
	deltaUSD, reset, wmErr := a.cfg.Store.RecordCumulativeCost(HarnessID, nativeSID, cumUSD, a.now())
	if wmErr != nil {
		deltaUSD = engOut.CostUSD
	}
	if wmErr == nil && reset {
		emit(adapter.LayerHarness, "cost.watermark_reset", map[string]any{
			"native_session_id": nativeSID,
			"prev_total_usd":    prevWM,
			"had_prev":          hadPrev,
			"cur_total_usd":     cumUSD,
			"delta_usd":         deltaUSD,
		})
	}

	usageRec := adapter.UsageRecord{
		SchemaVersion:       adapter.SchemaVersionC8,
		CostSource:          adapter.CostSourceAdapter,
		AgentID:             w.agentID,
		TaskID:              req.TaskID,
		SessionID:           sessionID,
		TurnSeq:             turnSeq,
		InputTokens:         int64(engOut.InputTokens),
		OutputTokens:        int64(engOut.OutputTokens),
		CacheReadTokens:     int64(engOut.CachedTokens),
		CostUSD:             deltaUSD,
		CostCapacityBilled:  engOut.CostCapacityBilled,
		CostUntracked:       engOut.CostUntracked,
		CostUntrackedReason: engOut.CostUntrackedReason,
		LatencyMS:           latencyMS,
		Harness:             HarnessID,
		Model:               modelID,
	}
	if sink != nil {
		sink.EmitUsage(usageRec)
	}

	report, truncated := adapter.CapReport(engOut.FinalText, w.policy.ReportCapBytes)

	w.mu.Lock()
	wasCanceled := w.turnCanceled
	wasInterrupted := w.turnInterrupted
	w.mu.Unlock()

	outcome := adapter.TaskOutcome{
		Status:          adapter.TaskCompleted,
		Report:          report,
		ReportTruncated: truncated,
		UsageDelta:      usageRec,
		TurnSeq:         turnSeq,
		NativeSessionID: nativeSID,
	}

	var retErr error
	evType := "task.completed"
	if runErr != nil {
		outcome.Error = runErr.Error()
		if wasCanceled || wasInterrupted || errors.Is(runErr, context.Canceled) {
			outcome.Status = adapter.TaskCanceled
			evType = "task.canceled"
			if ctx.Err() != nil {
				retErr = ctx.Err()
			}
		} else {
			outcome.Status = adapter.TaskFailed
			evType = "task.failed"
			retErr = runErr
		}
	}

	emit(adapter.LayerLifecycle, evType, map[string]any{
		"status":           string(outcome.Status),
		"interrupted":      wasInterrupted,
		"report_truncated": truncated,
		"cost_delta_usd":   deltaUSD,
		"error":            outcome.Error,
	})

	return outcome, retErr
}

// Deliver enforces the D2.8 active-turn guard and writes ModeSteer directly into the worker's
// live session.db submissions table (leaving Phase 2's unified inbox separate).
func (a *Adapter) Deliver(_ context.Context, req adapter.DeliverReq) error {
	w := a.getWorker(req.AgentID)
	if w == nil {
		return adapter.ErrNotAwake
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return adapter.ErrNotAwake
	}
	active := w.turnActive
	w.mu.Unlock()

	if active {
		switch req.Mode {
		case adapter.ModeSteer:
			w.storeMu.RLock()
			st := w.sessStore
			if st == nil {
				w.storeMu.RUnlock()
				return adapter.ErrNotAwake
			}
			_, _, err := st.EnqueueTypedSubmissionWithInboxID("root", store.SubKindMessage, store.DeliverySteer, "steer", req.Body, nil, req.InboxItemID)
			w.storeMu.RUnlock()
			return err
		case adapter.ModeFollowUp, adapter.ModePark:
			return adapter.ErrTurnActive
		default:
			return fmt.Errorf("native Deliver: unsupported delivery mode %q", req.Mode)
		}
	}

	// Awake and idle: enqueue into session.db submissions cleanly.
	var kind store.SubmissionKind
	var dm store.DeliveryMode
	switch req.Mode {
	case adapter.ModeSteer:
		kind = store.SubKindMessage
		dm = store.DeliverySteer
	case adapter.ModeFollowUp:
		kind = store.SubKindRequest
		dm = store.DeliveryFollowUp
	case adapter.ModePark:
		kind = store.SubKindMessage
		dm = store.DeliveryPark
	default:
		return fmt.Errorf("native Deliver: unsupported delivery mode %q", req.Mode)
	}
	w.storeMu.RLock()
	st := w.sessStore
	if st == nil {
		w.storeMu.RUnlock()
		return adapter.ErrNotAwake
	}
	_, _, err := st.EnqueueTypedSubmissionWithInboxID("root", kind, dm, string(req.Mode), req.Body, nil, req.InboxItemID)
	w.storeMu.RUnlock()
	return err
}

// Interrupt cancels the active turn's context if expectedTurn matches (0 or current TurnSeq),
// keeping session.db open and lease held so the worker stays awake for subsequent turns.
func (a *Adapter) Interrupt(_ context.Context, agentID string, expectedTurn int) error {
	w := a.getWorker(agentID)
	if w == nil {
		return adapter.ErrNotAwake
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return adapter.ErrNotAwake
	}
	if !w.turnActive {
		w.mu.Unlock()
		return nil
	}
	if expectedTurn != 0 && expectedTurn != w.turnSeq {
		w.mu.Unlock()
		return nil
	}
	w.turnInterrupted = true
	cancel := w.turnCancel
	w.cancelPendingPermsLocked("turn interrupted")
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	return nil
}

// CancelTask marks the active task canceled and interrupts it cleanly while keeping the worker awake.
func (a *Adapter) CancelTask(_ context.Context, agentID, taskID string) error {
	w := a.getWorker(agentID)
	if w == nil {
		return adapter.ErrNotAwake
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return adapter.ErrNotAwake
	}
	if !w.turnActive {
		w.mu.Unlock()
		return nil
	}
	if taskID != "" && w.currentTaskID != "" && w.currentTaskID != taskID {
		w.mu.Unlock()
		return nil
	}
	w.turnCanceled = true
	cancel := w.turnCancel
	w.cancelPendingPermsLocked("task canceled")
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	return nil
}

// RespondPermission resolves a pending host-mediated tool permission prompt and emits C6 agent.resumed.
func (a *Adapter) RespondPermission(_ context.Context, dec adapter.PermissionDecision) error {
	if dec.Behavior != adapter.PermissionAllow && dec.Behavior != adapter.PermissionDeny {
		return fmt.Errorf("native RespondPermission: invalid behavior %q", dec.Behavior)
	}
	w := a.getWorker(dec.AgentID)
	if w == nil {
		return adapter.ErrNotAwake
	}
	w.mu.Lock()
	p, ok := w.pendingPerms[dec.RequestID]
	if !ok {
		w.mu.Unlock()
		return adapter.ErrPermissionNotFound
	}
	delete(w.pendingPerms, dec.RequestID)
	sink := w.currentSink
	taskID := w.currentTaskID
	turnSeq := w.turnSeq
	sessionID := w.sessionID
	nativeSID := w.nativeSessionID
	w.mu.Unlock()

	select {
	case p.ch <- dec:
	default:
	}

	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     a.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          "agent.resumed",
			AgentID:       w.agentID,
			TaskID:        taskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"request_id": dec.RequestID,
				"tool_name":  p.toolName,
				"behavior":   string(dec.Behavior),
				"reason":     dec.Reason,
			},
		})
	}
	return nil
}

func (a *Adapter) sleepLocked(ctx context.Context, w *worker) error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	w.closed = true
	cancel := w.turnCancel
	done := w.turnDoneCh
	w.cancelPendingPermsLocked("worker sleeping")
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			<-done
		}
	}
	w.stopRenewer()
	w.closeStore()
	w.releaseLease()
	a.removeWorker(w)
	return nil
}

// Sleep stops any active turn, closes session.db cleanly (0 open stores), stops the lease renewer,
// and releases the lease with exact (holderID, fenceToken).
func (a *Adapter) Sleep(ctx context.Context, agentID string) error {
	lock := a.agentLock(agentID)
	lock.Lock()
	defer lock.Unlock()
	w := a.getWorker(agentID)
	if w == nil {
		return nil
	}
	return a.sleepLocked(ctx, w)
}

// Terminate force-cancels any active turn, closes session.db, stops the renewer, and releases the lease.
func (a *Adapter) Terminate(ctx context.Context, agentID string) error {
	return a.Sleep(ctx, agentID)
}

// AttachPTY stops any headless worker on the same session, acquires a fenced "pty" lease with
// background renewal, opens session.db, invokes PTYRunner, then closes session.db and releases the lease.
func (a *Adapter) AttachPTY(ctx context.Context, req adapter.AttachPTYReq) error {
	nativeSID := strings.TrimSpace(req.NativeSessionID)
	if nativeSID == "" {
		nativeSID = strings.TrimSpace(req.SessionID)
	}
	if nativeSID == "" {
		return fmt.Errorf("native AttachPTY: native_session_id is required")
	}
	sessionKey := strings.TrimSpace(req.SessionKey)
	if sessionKey == "" {
		sessionKey = HarnessID + ":" + nativeSID
	}

	// Stop same-agent or same-session headless worker cleanly before acquiring "pty" lease.
	if req.AgentID != "" {
		if err := a.Sleep(ctx, req.AgentID); err != nil {
			return err
		}
	}
	if other := a.findWorkerBySession(sessionKey, nativeSID); other != nil {
		if err := a.Sleep(ctx, other.agentID); err != nil {
			return err
		}
	}

	holderID := strings.TrimSpace(req.HolderID)
	if holderID == "" {
		holderID = "native-pty-" + uuid.NewString()
	}
	lease, err := a.cfg.Store.AcquireSessionLease(sessionKey, holderID, "pty", a.cfg.LeaseTTL, a.now())
	if err != nil {
		return err
	}
	defer func() {
		_ = a.cfg.Store.ReleaseSessionLease(sessionKey, holderID, lease.FenceToken)
	}()

	dbPath := a.sessionDBPath(nativeSID)
	sessStore, err := store.OpenSessionStore(dbPath)
	if err != nil {
		return err
	}
	a.openStores.Add(1)
	defer func() {
		_ = sessStore.Close()
		a.openStores.Add(-1)
	}()

	ptyCtx, ptyCancel := context.WithCancel(ctx)
	defer ptyCancel()

	renewStop := make(chan struct{})
	renewDone := make(chan struct{})
	go func() {
		defer close(renewDone)
		interval := a.cfg.LeaseTTL / 3
		if interval < 25*time.Millisecond {
			interval = 25 * time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-renewStop:
				return
			case <-ticker.C:
				_, rerr := a.cfg.Store.RenewSessionLease(sessionKey, holderID, lease.FenceToken, a.cfg.LeaseTTL, a.now())
				if errors.Is(rerr, store.ErrLeaseLost) {
					ptyCancel()
					return
				}
			}
		}
	}()

	runErr := a.cfg.PTYRunner(ptyCtx, req, sessStore)
	close(renewStop)
	<-renewDone
	return runErr
}

// Fork creates an isolated copy of source session.db at target without mutating source.
// Works safely whether source is sleeping or currently awake.
func (a *Adapter) Fork(_ context.Context, req adapter.ForkReq) (adapter.ForkResp, error) {
	srcID := strings.TrimSpace(req.SourceNativeID)
	dstID := strings.TrimSpace(req.TargetNativeID)
	if srcID == "" || dstID == "" {
		return adapter.ForkResp{}, fmt.Errorf("native Fork: source_native_id and target_native_id are required")
	}
	if srcID == dstID {
		return adapter.ForkResp{}, fmt.Errorf("native Fork: target_native_id must differ from source_native_id")
	}

	srcPath := a.sessionDBPath(srcID)
	if _, err := os.Stat(srcPath); err != nil {
		return adapter.ForkResp{}, fmt.Errorf("native Fork: source session %q not found: %w", srcID, err)
	}

	dstPath := a.sessionDBPath(dstID)
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return adapter.ForkResp{}, fmt.Errorf("native Fork: create target dir: %w", err)
	}
	// VACUUM INTO requires the destination file not to exist.
	_ = os.Remove(dstPath)
	_ = os.Remove(dstPath + "-wal")
	_ = os.Remove(dstPath + "-shm")

	// If source is currently awake, run VACUUM INTO directly on its live connection (WAL-safe!).
	if live := a.findWorkerBySession("", srcID); live != nil {
		live.storeMu.RLock()
		if live.sessStore != nil {
			_, err := live.sessStore.DB().Exec(`VACUUM INTO ?`, dstPath)
			live.storeMu.RUnlock()
			if err != nil {
				return adapter.ForkResp{}, fmt.Errorf("native Fork: vacuum live session: %w", err)
			}
		} else {
			live.storeMu.RUnlock()
			if err := vacuumSessionFile(srcPath, dstPath); err != nil {
				return adapter.ForkResp{}, err
			}
		}
	} else {
		if err := vacuumSessionFile(srcPath, dstPath); err != nil {
			return adapter.ForkResp{}, err
		}
	}

	// Update session_meta.id (and truncate turns > AtTurn when requested) in the isolated forked copy
	// without ever mutating the source session.db.
	if req.AtTurn > 0 {
		if err := store.TruncateForkedSessionDBAtTurn(dstPath, dstID, req.AtTurn); err != nil {
			_ = os.RemoveAll(filepath.Dir(dstPath))
			return adapter.ForkResp{}, fmt.Errorf("native Fork at turn %d: %w", req.AtTurn, err)
		}
	}
	dstStore, err := store.OpenSessionStore(dstPath)
	if err != nil {
		_ = os.RemoveAll(filepath.Dir(dstPath))
		return adapter.ForkResp{}, fmt.Errorf("native Fork: open target session: %w", err)
	}
	_, _ = dstStore.DB().Exec(`UPDATE session_meta SET id = ?, origin = ?`, dstID, "fork:"+srcID)
	_ = dstStore.Close()

	return adapter.ForkResp{NativeSessionID: dstID}, nil
}

func vacuumSessionFile(srcPath, dstPath string) error {
	srcStore, err := store.OpenSessionStore(srcPath)
	if err != nil {
		return fmt.Errorf("native Fork: open source session: %w", err)
	}
	defer func() { _ = srcStore.Close() }()
	if _, err := srcStore.DB().Exec(`VACUUM INTO ?`, dstPath); err != nil {
		return fmt.Errorf("native Fork: vacuum source session: %w", err)
	}
	return nil
}

// Close sleeps all awake workers cleanly so OpenStoreCount() returns to 0.
func (a *Adapter) Close() error {
	a.mu.Lock()
	ids := make([]string, 0, len(a.workers))
	for id := range a.workers {
		ids = append(ids, id)
	}
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, id := range ids {
		_ = a.Sleep(ctx, id)
	}
	return nil
}
