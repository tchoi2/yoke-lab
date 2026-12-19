package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// Canonical pre-turn launch_failed cause labels recorded in blocked_payload_json.
const (
	LaunchCauseDriverUnavailable     = "driver_unavailable"
	LaunchCauseLeaseHeld             = "lease_held"
	LaunchCauseTransient             = "transient"
	LaunchCausePermanent             = "permanent"
	LaunchCauseBadSpec               = "bad_spec"
	LaunchCauseInvalidParams         = "invalid_params"
	LaunchCauseAuth                  = "auth"
	LaunchCauseQuota                 = "quota"
	LaunchCauseBudgetBlocked         = "budget_blocked"
	LaunchCauseAgyVersionUnsupported = "agy_version_unsupported"
	// LaunchCauseSandboxUnverified marks a launch refused fail-closed because the local
	// I2 jail is not (yet) verified; it is retried with backoff and succeeds once the
	// background re-probe verifies the jail.
	LaunchCauseSandboxUnverified = "sandbox_unverified"
)

const (
	defaultAutoRetryBaseBackoff      = 30 * time.Second
	defaultAutoRetryMaxBackoff       = 15 * time.Minute
	defaultAutoRetryMaxAttempts      = 5
	defaultDriverHealthProbeInterval = 15 * time.Second

	autoRetryTimerDedupePrefix = "auto_retry:"
)

type launchFailedPayload struct {
	Kind      string `json:"kind"`
	Permanent bool   `json:"permanent"`
	Cause     string `json:"cause"`
	Driver    string `json:"driver,omitempty"`
	AgentID   string `json:"agent_id,omitempty"`
	TaskID    string `json:"task_id,omitempty"`
	Error     string `json:"error,omitempty"`
}

type agentAutoRetryState struct {
	attempts    int
	maxAttempts int
	nextRetryAt time.Time
	cause       string
	driverName  string
	inProgress  bool
}

// classifyPreTurnError classifies a pre-turn launch error into a canonical cause
// string and whether it is a definite/permanent failure that MUST NEVER be retried.
func classifyPreTurnError(err error) (cause string, permanent bool) {
	if err == nil || errors.Is(err, ErrRemoteReapPending) {
		return "", false
	}
	if errors.Is(err, store.ErrLeaseHeld) {
		return LaunchCauseLeaseHeld, false
	}
	switch {
	case errors.Is(err, sandbox.ErrIsolationUnverified):
		// Must precede the ErrInsufficientIsolation case: the same error wraps both.
		return LaunchCauseSandboxUnverified, false

	case errors.Is(err, workspace.ErrUntrustedHarnessConfig):
		return workspace.BlockedKindUntrustedHarnessConfig, true

	case errors.Is(err, agy.ErrAgyVersionUnsupported):
		return LaunchCauseAgyVersionUnsupported, true

	case errors.Is(err, store.ErrUntrackedModelBudgetBlocked),
		errors.Is(err, store.ErrBudgetExceeded):
		return LaunchCauseBudgetBlocked, true

	case errors.Is(err, sandboxdriver.ErrLimitExceeded),
		errors.Is(err, store.ErrRateLimitExceeded):
		return LaunchCauseQuota, true

	case errors.Is(err, sandbox.ErrInvalidSpec),
		errors.Is(err, sandbox.ErrInsufficientIsolation),
		errors.Is(err, spec.ErrInvalidSpec),
		errors.Is(err, spec.ErrInsufficientIsolation),
		errors.Is(err, spec.ErrUnsupportedRemoteHarness),
		errors.Is(err, spec.ErrHarnessNotAllowed),
		errors.Is(err, spec.ErrUnknownHarness),
		errors.Is(err, spec.ErrDirtySpecRemote),
		errors.Is(err, sandboxdriver.ErrInsufficientIsolation),
		errors.Is(err, sandboxdriver.ErrUnsupportedVersion),
		errors.Is(err, sandboxdriver.ErrNotSupported),
		errors.Is(err, executor.ErrNotSupported),
		errors.Is(err, ErrUnenforcedDeniedPaths),
		errors.Is(err, ErrRemoteDriverNotFound),
		errors.Is(err, ErrEgressPolicyMismatch),
		errors.Is(err, ErrRemoteRootPolicyViolation),
		errors.Is(err, ErrRemoteModeBEgressProfileRequired),
		errors.Is(err, ErrRemoteModeBGatewayCARequired),
		errors.Is(err, ErrUnpinnedHarnessInstall),
		errors.Is(err, ErrHarnessVersionMismatch),
		errors.Is(err, ErrOpencodeVersionUnsupported):
		return LaunchCauseBadSpec, true

	case errors.Is(err, sandboxdriver.ErrInvalidParams),
		errors.Is(err, sandboxdriver.ErrPathViolation),
		errors.Is(err, sandboxdriver.ErrSecretRejected):
		return LaunchCauseInvalidParams, true

	case errors.Is(err, workspace.ErrObjectFormatMismatch),
		errors.Is(err, workspace.ErrGitVersionUnsupported),
		errors.Is(err, workspace.ErrRepoNotFound),
		errors.Is(err, workspace.ErrInvalidRef),
		errors.Is(err, workspace.ErrUnsafeRestore),
		errors.Is(err, workspace.ErrInvalidRequest),
		errors.Is(err, workspace.ErrPolicyUnbound),
		errors.Is(err, workspace.ErrPolicyMismatch),
		errors.Is(err, workspace.ErrSnapshotNotFound),
		errors.Is(err, workspace.ErrWorkspaceNotFound),
		errors.Is(err, ErrGitRepoRequired),
		errors.Is(err, ErrInvalidRepoRef):
		return LaunchCausePermanent, true
	}

	if isAuthPreTurnError(err) {
		return LaunchCauseAuth, true
	}
	if isEgressReadbackPreTurnError(err) {
		return LaunchCauseBadSpec, true
	}
	if isBadRequestPreTurnError(err) {
		return LaunchCauseInvalidParams, true
	}
	if isQuotaPreTurnError(err) {
		return LaunchCauseQuota, true
	}
	if isDriverUnavailablePreTurnError(err) {
		return LaunchCauseDriverUnavailable, false
	}
	return LaunchCauseTransient, false
}

func isAuthPreTurnError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, needle := range []string{
		"http 401",
		"status 401",
		"status=401",
		"401 unauthorized",
		"unauthorized",
		"http 403",
		"status 403",
		"status=403",
		"403 forbidden",
		"forbidden",
		"authentication failed",
		"invalid api key",
		"invalid token",
		"invalid credentials",
		"access denied",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

var badRequestStatusPattern = regexp.MustCompile(`(?i)(?:\b(?:http|status)[ =]400\b|\b400 bad request\b)`)

func isEgressReadbackPreTurnError(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "network egress fail-closed")
}

func isBadRequestPreTurnError(err error) bool {
	if err == nil {
		return false
	}
	return badRequestStatusPattern.MatchString(err.Error())
}

func isQuotaPreTurnError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, needle := range []string{
		"quota exceeded",
		"quota_exceeded",
		"insufficient quota",
		"out of quota",
		"sandbox quota",
		"resource quota",
		"billing limit",
		"daily non-interactive usd budget exceeded",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isDriverUnavailablePreTurnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sandboxdriver.ErrDriverLost) ||
		errors.Is(err, sandboxdriver.ErrTimeout) ||
		errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	lower := strings.ToLower(err.Error())
	for _, needle := range []string{
		"connect remote driver",
		"reconnect remote sandbox driver",
		"driver process lost",
		"connection refused",
		"no such host",
		"dial tcp",
		"network is unreachable",
		"broken pipe",
		"unexpected eof",
		"http 502",
		"http 503",
		"http 504",
		"status 502",
		"status 503",
		"status 504",
		"bad gateway",
		"service unavailable",
		"gateway timeout",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func parseLaunchFailedPayload(raw string) launchFailedPayload {
	var p launchFailedPayload
	if strings.TrimSpace(raw) == "" {
		return p
	}
	_ = json.Unmarshal([]byte(raw), &p)
	return p
}

// canAutoRetryLaunchFailed decides whether a blocked_kind="launch_failed" payload is
// eligible for automatic retry after driver recovery. Definite/permanent errors
// (bad_spec, auth, quota, invalid_params, budget_blocked, permanent) are NEVER retried.
func (o *Orchestrator) canAutoRetryLaunchFailed(payload launchFailedPayload) bool {
	if o.testMutantAutoRetryDefiniteError {
		return true
	}
	if payload.Permanent {
		return false
	}
	switch strings.TrimSpace(payload.Cause) {
	case LaunchCauseTransient, LaunchCauseDriverUnavailable:
	default:
		return false
	}
	if payload.Error != "" {
		errObj := errors.New(payload.Error)
		if strings.Contains(strings.ToLower(payload.Error), strings.ToLower(store.ErrUntrackedModelBudgetBlocked.Error())) ||
			isAuthPreTurnError(errObj) ||
			isQuotaPreTurnError(errObj) {
			return false
		}
	}
	return true
}

func (o *Orchestrator) autoRetryBackoff(attempts int) time.Duration {
	base := o.cfg.AutoRetryBaseBackoff
	maxB := o.cfg.AutoRetryMaxBackoff
	if base <= 0 {
		base = defaultAutoRetryBaseBackoff
	}
	if maxB <= 0 {
		maxB = defaultAutoRetryMaxBackoff
	}
	if maxB < base {
		maxB = base
	}
	if attempts < 0 {
		attempts = 0
	}
	shift := min(attempts, 20)
	delay := base
	for i := 0; i < shift; i++ {
		if delay >= maxB/2 {
			delay = maxB
			break
		}
		delay *= 2
	}
	if delay > maxB {
		delay = maxB
	}
	return delay
}

func (o *Orchestrator) autoRetryMaxAttempts() int {
	if o.cfg.AutoRetryMaxAttempts <= 0 {
		return defaultAutoRetryMaxAttempts
	}
	return o.cfg.AutoRetryMaxAttempts
}

// AgentAutoRetryStatus returns a snapshot of the agent's current auto-retry backoff
// state for API and `yoke agents inspect` visibility, or nil when not applicable.
func (o *Orchestrator) AgentAutoRetryStatus(agentID string) *store.AgentAutoRetry {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return nil
	}
	o.mu.Lock()
	st := o.autoRetries[aid]
	if st == nil || st.maxAttempts <= 0 {
		o.mu.Unlock()
		return nil
	}
	cp := &store.AgentAutoRetry{
		Attempts:    st.attempts,
		MaxAttempts: st.maxAttempts,
		Cause:       st.cause,
		DriverName:  st.driverName,
	}
	if !st.nextRetryAt.IsZero() {
		cp.NextRetryAt = st.nextRetryAt.UTC().Format(time.RFC3339Nano)
	}
	o.mu.Unlock()
	return cp
}

// resetAutoRetry clears the per-agent auto-retry counter and scheduled next-retry
// state (called on successful launch/turn, new user message, permanent failure, or retire).
func (o *Orchestrator) resetAutoRetry(agentID string) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return
	}
	o.mu.Lock()
	delete(o.autoRetries, aid)
	o.mu.Unlock()
}

// cancelAutoRetrySchedule clears any pending scheduled auto-retry wake timer while
// preserving the attempt count (e.g. while an agent is placed on hold).
func (o *Orchestrator) cancelAutoRetrySchedule(agentID string) {
	aid := strings.TrimSpace(agentID)
	if aid == "" {
		return
	}
	o.mu.Lock()
	if st := o.autoRetries[aid]; st != nil {
		st.nextRetryAt = time.Time{}
		st.inProgress = false
	}
	o.mu.Unlock()
}

func (o *Orchestrator) markRemoteDriverUnavailable(entry *remoteDriverEntry, reason string) {
	if entry == nil {
		return
	}
	entry.mu.Lock()
	entry.unavailable = true
	entry.state = "error"
	if msg := strings.TrimSpace(reason); msg != "" {
		entry.lastErr = msg
	}
	entry.mu.Unlock()
}

func (o *Orchestrator) markRemoteDriverUnavailableByName(driverName, reason string) {
	name := strings.TrimSpace(driverName)
	if name == "" {
		return
	}
	if entry, ok := o.remoteDrivers[name]; ok {
		o.markRemoteDriverUnavailable(entry, reason)
	}
}

// recordRemoteDriverRPCSuccess records a successful real RPC against entry. If entry
// was previously unavailable, it transitions back to healthy and schedules bounded
// auto-retries for eligible launch_failed agents on that driver.
func (o *Orchestrator) recordRemoteDriverRPCSuccess(entry *remoteDriverEntry) {
	if entry == nil {
		return
	}
	entry.mu.Lock()
	wasUnavail := entry.unavailable || entry.state == "error"
	if !wasUnavail {
		entry.mu.Unlock()
		return
	}
	if entry.cfg.Provider == nil || !entry.cfg.Provider.Healthy() {
		entry.mu.Unlock()
		return
	}
	entry.unavailable = false
	entry.state = "ok"
	entry.lastErr = ""
	var runID, runIDOrigin string
	if hs, ok := entry.cfg.Provider.Handshake(); ok {
		hsCopy := hs
		if hsCopy.Capabilities.GitWorkspace != nil {
			hsCopy.Capabilities.GitWorkspace = sandboxdriver.BoolPtr(*hsCopy.Capabilities.GitWorkspace)
		}
		entry.handshake = &hsCopy
		runID = strings.TrimSpace(hs.DriverRunID)
		runIDOrigin = hs.DriverRunIDOrigin
	}
	entry.mu.Unlock()

	if runID != "" && o.cfg.Store != nil {
		_ = o.cfg.Store.RecordDriverRun(entry.name, runID, runIDOrigin, o.now())
	}

	if !o.leader.IsReady() {
		return
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return
	}
	o.scheduleAutoRetriesForDriver(fence, entry.name, "rpc_success")
	o.spawnTracked(func() {
		rctx := o.ctx
		if rctx == nil {
			rctx = context.Background()
		}
		o.reconcileSuspendedAgentsForDriver(rctx, fence, entry)
	})
}

// seedUnavailableDriversOnAcquire runs under leader OnAcquire so that if the daemon
// restarted with persisted retryable launch_failed remote agents, their driver is
// marked unavailable and eligible for health-probe recovery.
func (o *Orchestrator) seedUnavailableDriversOnAcquire() {
	if len(o.remoteDrivers) == 0 {
		return
	}
	agents, err := o.cfg.Store.ListAgents(store.AgentFilter{IncludeRetired: false})
	if err != nil {
		return
	}
	probeDrivers := make(map[string]struct{})
	defer func() { o.probeDriversForSnapshotRecovery(probeDrivers) }()
	for _, agt := range agents {
		if agt.Blocked && agt.BlockedKind == "snapshot_failed" && agt.State != store.AgentStateRetired && agt.State != store.AgentStateHeld {
			if env, isRemote, eerr := o.agentRemoteEnv(agt.ID); eerr == nil && isRemote && o.agentNeedsDriverLostSnapshotRecovery(agt, env) {
				// Probe (never blindly mark unavailable): the driver may be perfectly healthy.
				if drvName := strings.TrimSpace(env.DriverName); drvName != "" {
					probeDrivers[drvName] = struct{}{}
				}
			}
			continue
		}
		if !agt.Blocked || agt.BlockedKind != "launch_failed" {
			continue
		}
		if agt.State == store.AgentStateRetired || agt.State == store.AgentStateHeld {
			continue
		}
		payload := parseLaunchFailedPayload(agt.BlockedPayloadJSON)
		if !o.canAutoRetryLaunchFailed(payload) {
			continue
		}
		env, isRemote, eerr := o.agentRemoteEnv(agt.ID)
		if eerr != nil || !isRemote {
			continue
		}
		drvName := strings.TrimSpace(env.DriverName)
		if drvName == "" {
			continue
		}
		o.markRemoteDriverUnavailableByName(drvName, firstNonEmpty(env.LastError, payload.Error, "driver unavailable before restart"))
		o.mu.Lock()
		if _, exists := o.autoRetries[agt.ID]; !exists {
			o.autoRetries[agt.ID] = &agentAutoRetryState{
				maxAttempts: o.autoRetryMaxAttempts(),
				cause:       payload.Cause,
				driverName:  drvName,
			}
		}
		o.mu.Unlock()
	}
}

// runDriverHealthProbeLoop periodically probes unavailable remote drivers and triggers
// auto-retry scheduling when a driver recovers.
func (o *Orchestrator) runDriverHealthProbeLoop(ctx context.Context) {
	interval := o.cfg.DriverHealthProbeInterval
	if interval <= 0 {
		interval = defaultDriverHealthProbeInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = o.ProbeRemoteDriversOnce(ctx)
		}
	}
}

// ProbeRemoteDriversOnce probes every currently unavailable or unhealthy remote driver
// under the active leader fence. Drivers that transition back to healthy schedule
// bounded auto-retries for eligible launch_failed agents.
func (o *Orchestrator) ProbeRemoteDriversOnce(ctx context.Context) (int, error) {
	if !o.leader.IsReady() {
		return 0, nil
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(o.remoteDrivers) == 0 {
		return 0, nil
	}

	names := make([]string, 0, len(o.remoteDrivers))
	for name := range o.remoteDrivers {
		names = append(names, name)
	}
	sort.Strings(names)

	recovered := 0
	for _, name := range names {
		entry := o.remoteDrivers[name]
		if entry == nil || entry.cfg.Provider == nil {
			continue
		}
		provHealthy := entry.cfg.Provider.Healthy()
		entry.mu.Lock()
		if entry.state == "ok" && !provHealthy {
			entry.unavailable = true
			entry.state = "error"
			if perr := entry.cfg.Provider.Err(); perr != nil {
				entry.lastErr = perr.Error()
			} else if entry.lastErr == "" {
				entry.lastErr = sandboxdriver.ErrDriverLost.Error()
			}
		}
		shouldProbe := entry.unavailable || entry.state == "error"
		entry.mu.Unlock()

		if !shouldProbe {
			continue
		}

		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		perr := entry.cfg.Provider.ProbeHealth(probeCtx)
		cancel()
		if perr != nil {
			o.markRemoteDriverUnavailable(entry, perr.Error())
			continue
		}

		o.ensureDriverWatchAttached(entry)
		o.refreshConnectedDriverHandshake(entry)

		o.reconcileSuspendedAgentsForDriver(ctx, fence, entry)
		o.scheduleAutoRetriesForDriver(fence, entry.name, "health_probe")
		recovered++
	}
	return recovered, nil
}

func (o *Orchestrator) refreshConnectedDriverHandshake(entry *remoteDriverEntry) {
	if entry == nil || entry.cfg.Provider == nil {
		return
	}
	var runID, runIDOrigin string
	entry.mu.Lock()
	if hs, hasHS := entry.cfg.Provider.Handshake(); hasHS {
		hsCopy := hs
		if hsCopy.Capabilities.GitWorkspace != nil {
			hsCopy.Capabilities.GitWorkspace = sandboxdriver.BoolPtr(*hsCopy.Capabilities.GitWorkspace)
		}
		entry.handshake = &hsCopy
		runID = strings.TrimSpace(hs.DriverRunID)
		runIDOrigin = hs.DriverRunIDOrigin
	}
	entry.unavailable = false
	entry.state = "ok"
	entry.lastErr = ""
	entry.mu.Unlock()
	if runID != "" && o.cfg.Store != nil {
		_ = o.cfg.Store.RecordDriverRun(entry.name, runID, runIDOrigin, o.now())
	}
}

func (o *Orchestrator) ensureDriverWatchAttached(entry *remoteDriverEntry) {
	if entry == nil || entry.cfg.Provider == nil {
		return
	}
	entry.mu.Lock()
	if entry.watching {
		entry.mu.Unlock()
		return
	}
	ch, unsub := entry.cfg.Provider.SubscribeState("")
	stopCh := make(chan struct{})
	entry.watching = true
	entry.unsubState = unsub
	entry.stopWatchCh = stopCh
	entry.mu.Unlock()

	o.remoteWatchWG.Add(1)
	go o.watchDriverState(entry, ch, stopCh)
}

func (o *Orchestrator) scheduleAutoRetriesForDriver(fence store.LeaderFence, driverName, trigger string) int {
	drvName := strings.TrimSpace(driverName)
	if drvName == "" {
		return 0
	}
	agents, err := o.cfg.Store.ListAgents(store.AgentFilter{IncludeRetired: false})
	if err != nil {
		return 0
	}
	now := o.now()
	maxAttempts := o.autoRetryMaxAttempts()
	scheduled := 0

	for _, agt := range agents {
		if agt.State == store.AgentStateRetired ||
			agt.State == store.AgentStateHeld ||
			agt.State == store.AgentStateActive {
			continue
		}
		if o.isHeld(agt.ID) || o.isInFlight(agt.ID) {
			continue
		}
		if agt.Blocked && agt.BlockedKind == "snapshot_failed" {
			// Transient driver-loss snapshot block: re-run a verified snapshot against the
			// preserved sandbox now that the driver is back (no queued inbox required).
			if env, isRemote, eerr := o.agentRemoteEnv(agt.ID); eerr == nil && isRemote && strings.TrimSpace(env.DriverName) == drvName {
				if o.startDriverLostSnapshotRecovery(agt, env, drvName) {
					scheduled++
				}
			}
			continue
		}
		if !agt.Blocked || agt.BlockedKind != "launch_failed" {
			continue
		}
		env, isRemote, eerr := o.agentRemoteEnv(agt.ID)
		if eerr != nil || !isRemote || strings.TrimSpace(env.DriverName) != drvName {
			continue
		}
		if env.State == "reap_pending" || env.State == "retired" || (env.State == "degraded" && !o.envDegradedByDriverLoss(env)) {
			continue
		}
		payload := parseLaunchFailedPayload(agt.BlockedPayloadJSON)
		if !o.canAutoRetryLaunchFailed(payload) {
			continue
		}
		if !o.testMutantAutoRetryDefiniteError {
			if cnt, cerr := o.cfg.Store.CountQueuedInbox(agt.ID); cerr != nil || cnt == 0 {
				continue
			}
		}

		o.mu.Lock()
		st := o.autoRetries[agt.ID]
		if st == nil {
			st = &agentAutoRetryState{maxAttempts: maxAttempts}
			o.autoRetries[agt.ID] = st
		}
		st.maxAttempts = maxAttempts
		if st.inProgress || st.attempts >= maxAttempts {
			o.mu.Unlock()
			continue
		}
		if !st.nextRetryAt.IsZero() && now.Before(st.nextRetryAt) {
			o.mu.Unlock()
			continue
		}
		delay := o.autoRetryBackoff(st.attempts)
		nextAt := now.Add(delay)
		cause := firstNonEmpty(strings.TrimSpace(payload.Cause), st.cause, LaunchCauseTransient)
		st.nextRetryAt = nextAt
		st.cause = cause
		st.driverName = drvName
		o.mu.Unlock()

		timerPayload, _ := json.Marshal(map[string]any{
			"auto_retry": true,
			"cause":      cause,
			"driver":     drvName,
			"trigger":    trigger,
		})
		if serr := o.cfg.Store.ScheduleWakeTimer(
			fence,
			agt.ID,
			"wake",
			autoRetryTimerDedupePrefix+agt.ID,
			string(timerPayload),
			nextAt,
			now,
		); serr != nil {
			o.mu.Lock()
			if cur := o.autoRetries[agt.ID]; cur != nil && cur.nextRetryAt.Equal(nextAt) {
				cur.nextRetryAt = time.Time{}
			}
			o.mu.Unlock()
			if o.checkLeaseLost(serr) {
				return scheduled
			}
			continue
		}
		scheduled++
	}
	if scheduled > 0 {
		o.Notify()
	}
	return scheduled
}

// prepareAutoRetryWake validates and activates a due auto_retry wake timer inside
// ReconcileOnce. It enforces all eligibility/cap invariants, increments the attempt
// counter, and emits the C6 agent.auto_retry event.
func (o *Orchestrator) prepareAutoRetryWake(tm store.WakeTimer, now time.Time) bool {
	aid := strings.TrimSpace(tm.AgentID)
	if aid == "" || o.isHeld(aid) || o.isInFlight(aid) {
		return false
	}
	agt, err := o.cfg.Store.GetAgent(aid)
	if err != nil {
		return false
	}
	if agt.State == store.AgentStateRetired ||
		agt.State == store.AgentStateHeld ||
		agt.State == store.AgentStateActive {
		o.resetAutoRetry(aid)
		return false
	}
	if !agt.Blocked || agt.BlockedKind != "launch_failed" {
		o.resetAutoRetry(aid)
		return false
	}
	env, isRemote, eerr := o.agentRemoteEnv(aid)
	if eerr != nil || !isRemote {
		return false
	}
	if env.State == "reap_pending" || env.State == "retired" || (env.State == "degraded" && !o.envDegradedByDriverLoss(env)) {
		o.cancelAutoRetrySchedule(aid)
		return false
	}
	payload := parseLaunchFailedPayload(agt.BlockedPayloadJSON)
	if !o.canAutoRetryLaunchFailed(payload) {
		o.resetAutoRetry(aid)
		return false
	}
	if !o.testMutantAutoRetryDefiniteError {
		if cnt, cerr := o.cfg.Store.CountQueuedInbox(aid); cerr != nil || cnt == 0 {
			o.cancelAutoRetrySchedule(aid)
			return false
		}
	}

	maxAttempts := o.autoRetryMaxAttempts()
	o.mu.Lock()
	st := o.autoRetries[aid]
	if st == nil {
		st = &agentAutoRetryState{maxAttempts: maxAttempts}
		o.autoRetries[aid] = st
	}
	st.maxAttempts = maxAttempts
	if st.inProgress || st.attempts >= maxAttempts {
		st.nextRetryAt = time.Time{}
		o.mu.Unlock()
		return false
	}
	st.attempts++
	attempt := st.attempts
	cause := firstNonEmpty(strings.TrimSpace(payload.Cause), st.cause, LaunchCauseTransient)
	drvName := firstNonEmpty(strings.TrimSpace(env.DriverName), st.driverName)
	st.cause = cause
	st.driverName = drvName
	st.nextRetryAt = time.Time{}
	st.inProgress = true
	o.mu.Unlock()

	if o.cfg.EventSink != nil {
		o.cfg.EventSink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     now,
			Layer:         adapter.LayerLifecycle,
			Type:          "agent.auto_retry",
			AgentID:       agt.ID,
			SessionID:     agt.ActiveSessionID,
			Harness:       agt.Harness,
			Trusted:       true,
			Payload: map[string]any{
				"attempt":      attempt,
				"max_attempts": maxAttempts,
				"cause":        cause,
				"driver":       drvName,
			},
		})
	}
	_, _ = o.cfg.Store.RecordAgentEvent(
		agt.ID,
		"agent.auto_retry",
		fmt.Sprintf("auto-retry %d/%d (%s)", attempt, maxAttempts, cause),
		now,
	)
	_, _ = o.PublishAgentEvent(AgentStreamEvent{
		Type:       StreamEventAudit,
		AgentID:    agt.ID,
		SessionID:  agt.ActiveSessionID,
		AgentState: agt.State,
		EnvState:   env.State,
		Reason:     "agent.auto_retry",
		Text:       fmt.Sprintf("auto-retry %d/%d (%s)", attempt, maxAttempts, cause),
	})
	return true
}

// probeDriversForSnapshotRecovery health-probes each named driver once, in the background,
// after leadership is ready; a healthy driver immediately schedules recovery for agents
// parked on a transient driver-loss snapshot block.
func (o *Orchestrator) probeDriversForSnapshotRecovery(names map[string]struct{}) {
	if len(names) == 0 {
		return
	}
	o.spawnTracked(func() {
		for i := 0; i < 60 && !o.leader.IsReady(); i++ {
			select {
			case <-o.ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
		fence, ok := o.leader.Fence()
		if !ok {
			return
		}
		for name := range names {
			entry := o.remoteDrivers[name]
			if entry == nil || entry.cfg.Provider == nil {
				continue
			}
			pctx, cancel := context.WithTimeout(o.ctx, 10*time.Second)
			perr := entry.cfg.Provider.ProbeHealth(pctx)
			cancel()
			if perr != nil {
				o.markRemoteDriverUnavailable(entry, perr.Error())
				continue
			}
			o.ensureDriverWatchAttached(entry)
			o.refreshConnectedDriverHandshake(entry)
			o.reconcileSuspendedAgentsForDriver(o.ctx, fence, entry)
			o.scheduleAutoRetriesForDriver(fence, name, "startup_probe")
		}
	})
}
