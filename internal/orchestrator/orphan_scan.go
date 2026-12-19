package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const orphanScanDriverTimeout = 30 * time.Second

// OrphanSandbox describes one unreferenced remote sandbox observed by the
// leftover-sandbox scan (either reported for operator visibility or reaped).
type OrphanSandbox struct {
	DriverName string            `json:"driver"`
	SandboxID  string            `json:"sandbox_id"`
	RemoteRef  string            `json:"remote_ref"`
	Status     string            `json:"status"`
	SleepTier  string            `json:"sleep_tier,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
	AgeSeconds int64             `json:"age_seconds"`
	RunID      string            `json:"run_id,omitempty"`
	OwnRun     bool              `json:"own_run"`
	Eligible   bool              `json:"eligible_for_reap"`
	Reason     string            `json:"reason"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// OrphanDriverError records a per-driver error encountered during an orphan scan.
type OrphanDriverError struct {
	DriverName string `json:"driver"`
	Error      string `json:"error"`
}

// OrphanScanReport summarizes the output of a leftover-sandbox scan or read-only inspection.
type OrphanScanReport struct {
	ScannedAt   time.Time           `json:"scanned_at"`
	GracePeriod string              `json:"grace_period"`
	KnownRunIDs []string            `json:"known_run_ids,omitempty"`
	Orphans     []OrphanSandbox     `json:"orphans"`
	Reaped      []OrphanSandbox     `json:"reaped,omitempty"`
	Errors      []OrphanDriverError `json:"errors,omitempty"`
	LastScanAt  *time.Time          `json:"last_scan_at,omitempty"`
	LastReaped  int                 `json:"last_reaped,omitempty"`
}

func (o *Orchestrator) orphanScanInterval() time.Duration {
	if o.cfg.OrphanScanInterval > 0 {
		return o.cfg.OrphanScanInterval
	}
	return config.DefaultSandboxOrphanScanInterval
}

func (o *Orchestrator) orphanGracePeriod() time.Duration {
	if o.cfg.OrphanGracePeriod > 0 {
		return o.cfg.OrphanGracePeriod
	}
	return config.DefaultSandboxOrphanGracePeriod
}

func (o *Orchestrator) notifyOrphanScan() {
	select {
	case o.orphanScanNotifyCh <- struct{}{}:
	default:
	}
}

// runOrphanScanLoop runs the leader-only leftover-sandbox cleanup scan once on startup
// immediately after leader-acquire reconcile completes (triggered via OnReady) and then
// periodically every OrphanScanInterval (default 10m).
func (o *Orchestrator) runOrphanScanLoop(ctx context.Context) {
	if o.cfg.DisableOrphanScan {
		return
	}
	var tickerC <-chan time.Time
	var ticker *time.Ticker
	if interval := o.orphanScanInterval(); interval > 0 {
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
		tickerC = ticker.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-o.orphanScanNotifyCh:
			if o.leader.IsReady() {
				if fence, ok := o.leader.Fence(); ok {
					_, _ = o.scanOrphanSandboxesWithFence(ctx, fence, true, true)
				}
			}
		case <-tickerC:
			if o.leader.IsReady() {
				if fence, ok := o.leader.Fence(); ok {
					_, _ = o.scanOrphanSandboxesWithFence(ctx, fence, true, true)
				}
			}
		}
	}
}

// ScanOrphanSandboxesOnce performs one leader-only, fenced leftover-sandbox cleanup scan
// across all configured remote drivers supporting capabilities.sandbox_list.
//
// A listed sandbox is destroyed ONLY when ALL three conditions hold:
//  1. NO environment row (any state, including retired, reap_pending, degraded, or
//     snapshot_pending), NO in-memory live/creating/provider-tracked sandbox, and NO
//     degraded/snapshot_pending label mapping references it.
//  2. It has a non-zero created_at timestamp and is at least OrphanGracePeriod old (default 15m).
//  3. Its yoke-driver-run label is in this daemon's persisted set of randomly generated
//     ("generated") own run IDs (operator-configured run IDs are reported only, never reaped).
//
// Every other unreferenced sandbox is reported in report.Orphans and NEVER destroyed.
func (o *Orchestrator) ScanOrphanSandboxesOnce(ctx context.Context) (OrphanScanReport, error) {
	if !o.leader.IsReady() {
		return OrphanScanReport{}, store.ErrLeaseLost
	}
	fence, ok := o.leader.Fence()
	if !ok {
		return OrphanScanReport{}, store.ErrLeaseLost
	}
	return o.scanOrphanSandboxesWithFence(ctx, fence, true, false)
}

// InspectOrphanSandboxes performs a strictly read-only leftover-sandbox listing across
// configured remote drivers (for `yoke sandboxes orphans`, `yoke doctor`, and HTTP API).
// It NEVER destroys any sandbox.
func (o *Orchestrator) InspectOrphanSandboxes(ctx context.Context) (OrphanScanReport, error) {
	report, err := o.scanOrphanSandboxesWithFence(ctx, store.LeaderFence{}, false, false)
	if err != nil {
		return report, err
	}
	o.mu.Lock()
	if !o.lastOrphanScanAt.IsZero() {
		ts := o.lastOrphanScanAt
		report.LastScanAt = &ts
		report.LastReaped = o.lastOrphanReaped
	}
	o.mu.Unlock()
	return report, nil
}

type referencedSandboxSnapshot struct {
	refs               map[string]bool
	protectedAgents    map[string]bool
	protectedWorkspace map[string]bool
	protectedEnvs      map[string]bool
}

func (o *Orchestrator) collectReferencedSandboxKeys() (referencedSandboxSnapshot, error) {
	envs, err := o.cfg.Store.ListAllRemoteEnvironments()
	if err != nil {
		return referencedSandboxSnapshot{}, err
	}
	snap := referencedSandboxSnapshot{
		refs:               make(map[string]bool, len(envs)*2),
		protectedAgents:    make(map[string]bool),
		protectedWorkspace: make(map[string]bool),
		protectedEnvs:      make(map[string]bool),
	}
	for _, env := range envs {
		if id := strings.TrimSpace(env.SandboxID); id != "" {
			snap.refs[id] = true
		}
		if ref := strings.TrimSpace(env.RemoteRef); ref != "" {
			snap.refs[ref] = true
		}
		// B1 defense in depth: never reap any sandbox whose labels map to a degraded or
		// snapshot_pending environment, agent, or workspace.
		if (env.State == "degraded" || env.SnapshotPending) && !o.testMutantUnbindOnDriverLost {
			if id := strings.TrimSpace(env.ID); id != "" {
				snap.protectedEnvs[id] = true
			}
			if wid := strings.TrimSpace(env.WorkspaceID); wid != "" {
				snap.protectedWorkspace[wid] = true
			}
		}
	}
	if len(snap.protectedEnvs) > 0 {
		var (
			rows []store.RemoteAgentEnvironment
			rerr error
		)
		if hookPtr := o.testListRemoteAgentsForReconcileErrHook.Load(); hookPtr != nil && *hookPtr != nil {
			rerr = (*hookPtr)()
		}
		if rerr == nil {
			rows, rerr = o.cfg.Store.ListRemoteAgentsForReconcile()
		}
		if rerr != nil {
			if !o.testMutantSwallowCollectRefAgentsErr {
				// SF1: fail closed on store error — never proceed with an incomplete protected set.
				return referencedSandboxSnapshot{}, fmt.Errorf("list remote agents for orphan scan: %w", rerr)
			}
			rows = nil
		}
		for _, row := range rows {
			if snap.protectedEnvs[strings.TrimSpace(row.Environment.ID)] {
				if aid := strings.TrimSpace(row.Agent.ID); aid != "" {
					snap.protectedAgents[aid] = true
				}
			}
		}
	}
	o.mu.Lock()
	for _, lr := range o.remoteSandboxes {
		if lr == nil {
			continue
		}
		if id := strings.TrimSpace(lr.sandboxID); id != "" {
			snap.refs[id] = true
		}
		if ref := strings.TrimSpace(lr.remoteRef); ref != "" {
			snap.refs[ref] = true
		}
	}
	if !o.testMutantSkipCreatingRemoteRef {
		// S1: include sandboxes mid-create (between CreateSandbox and binding commit)
		// and all sandboxes currently tracked in memory by each remote Provider.
		for _, cr := range o.creatingSandboxRefs {
			if id := strings.TrimSpace(cr.sandboxID); id != "" {
				snap.refs[id] = true
			}
			if ref := strings.TrimSpace(cr.remoteRef); ref != "" {
				snap.refs[ref] = true
			}
		}
	}
	o.mu.Unlock()

	if !o.testMutantSkipCreatingRemoteRef {
		for _, entry := range o.remoteDrivers {
			if entry == nil || entry.cfg.Provider == nil {
				continue
			}
			for _, ref := range entry.cfg.Provider.TrackedSandboxRefs() {
				if r := strings.TrimSpace(ref); r != "" {
					snap.refs[r] = true
				}
			}
		}
	}
	return snap, nil
}

func isSandboxReferenced(snap referencedSandboxSnapshot, sbID, remoteRef string, labels map[string]string) bool {
	if sbID != "" && snap.refs[sbID] {
		return true
	}
	if remoteRef != "" && snap.refs[remoteRef] {
		return true
	}
	if len(labels) > 0 {
		if id := strings.TrimSpace(labels["yoke-sandbox-id"]); id != "" && snap.refs[id] {
			return true
		}
		if aid := strings.TrimSpace(labels["yoke-agent-id"]); aid != "" && snap.protectedAgents[aid] {
			return true
		}
		if wid := strings.TrimSpace(labels["yoke-workspace-id"]); wid != "" && snap.protectedWorkspace[wid] {
			return true
		}
		if eid := strings.TrimSpace(labels["yoke-env-id"]); eid != "" && snap.protectedEnvs[eid] {
			return true
		}
	}
	return false
}

// verifyLeaderFenceInDB re-verifies the singleton orchestrator leader lease directly against
// SQLite (holder_id, fence_token, and non-expired expires_at) right before each orphan destroy
// so a paused or stale ex-leader whose in-memory lease hasn't noticed expiry yet can NEVER reap (S2).
func (o *Orchestrator) verifyLeaderFenceInDB(fence store.LeaderFence, now time.Time) error {
	curFence, hasFence := o.leader.Fence()
	if !hasFence || curFence.FenceToken != fence.FenceToken || curFence.HolderID != fence.HolderID {
		return store.ErrLeaseLost
	}
	lease, err := o.cfg.Store.GetSessionLease(fence.LeaseKey)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			o.leader.MarkLost()
			return store.ErrLeaseLost
		}
		return fmt.Errorf("verify leader lease in db: %w", err)
	}
	nowStr := now.UTC().Format(tsLayout)
	if lease.HolderID != fence.HolderID || lease.FenceToken != fence.FenceToken || lease.ExpiresAt <= nowStr {
		o.leader.MarkLost()
		return store.ErrLeaseLost
	}
	return nil
}

func (o *Orchestrator) scanOrphanSandboxesWithFence(
	ctx context.Context,
	fence store.LeaderFence,
	allowReap bool,
	onlyActiveOrKnownRuns bool,
) (OrphanScanReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return OrphanScanReport{}, err
	}

	o.orphanScanMu.Lock()
	defer o.orphanScanMu.Unlock()

	now := o.now()
	grace := o.orphanGracePeriod()
	report := OrphanScanReport{
		ScannedAt:   now,
		GracePeriod: grace.String(),
		Orphans:     []OrphanSandbox{},
	}

	if allRuns, rerr := o.cfg.Store.ListDriverRuns(""); rerr == nil && len(allRuns) > 0 {
		report.KnownRunIDs = allRuns
	}

	names := make([]string, 0, len(o.remoteDrivers))
	for name := range o.remoteDrivers {
		names = append(names, name)
	}
	sort.Strings(names)

	knownAllSet := make(map[string]bool, len(report.KnownRunIDs))
	for _, rid := range report.KnownRunIDs {
		knownAllSet[rid] = true
	}

	for _, drvName := range names {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		entry := o.remoteDrivers[drvName]
		if entry == nil || entry.cfg.Provider == nil {
			continue
		}

		// Preserve lazy driver startup on background scheduled scans: if this daemon has
		// never connected to drvName (neither live now nor any persisted reapable driver_runs row),
		// skip eagerly spawning its subprocess since it has zero own-run sandboxes to reap.
		if onlyActiveOrKnownRuns {
			entry.mu.Lock()
			isUnconnected := entry.state == "unconnected"
			entry.mu.Unlock()
			if isUnconnected && !entry.cfg.Provider.Healthy() {
				if prevRuns, rerr := o.cfg.Store.ListReapableDriverRuns(drvName); rerr == nil && len(prevRuns) == 0 {
					continue
				}
			}
		}

		opCtx, cancel := context.WithTimeout(ctx, orphanScanDriverTimeout)
		hs, cerr := o.ensureDriverConnected(opCtx, entry)
		if cerr != nil {
			cancel()
			report.Errors = append(report.Errors, OrphanDriverError{
				DriverName: drvName,
				Error:      cerr.Error(),
			})
			continue
		}
		if runID := strings.TrimSpace(hs.DriverRunID); runID != "" && !knownAllSet[runID] {
			knownAllSet[runID] = true
			report.KnownRunIDs = append(report.KnownRunIDs, runID)
		}
		if !hs.Capabilities.SandboxList {
			cancel()
			continue
		}

		listResp, lerr := entry.cfg.Provider.ListSandboxes(opCtx, sandboxdriver.ListSandboxesReq{})
		if lerr != nil {
			cancel()
			if errors.Is(lerr, sandboxdriver.ErrNotSupported) {
				continue
			}
			report.Errors = append(report.Errors, OrphanDriverError{
				DriverName: drvName,
				Error:      lerr.Error(),
			})
			continue
		}

		refs, rerr := o.collectReferencedSandboxKeys()
		if rerr != nil {
			cancel()
			return report, fmt.Errorf("list remote environments for orphan scan: %w", rerr)
		}

		drvRuns, drerr := o.cfg.Store.ListDriverRuns(drvName)
		if drerr != nil {
			cancel()
			return report, fmt.Errorf("list persisted driver runs for %q: %w", drvName, drerr)
		}
		reapableRuns, rrer := o.cfg.Store.ListReapableDriverRuns(drvName)
		if rrer != nil {
			cancel()
			return report, fmt.Errorf("list reapable driver runs for %q: %w", drvName, rrer)
		}
		allDrvRunSet := make(map[string]bool, len(drvRuns)+1)
		for _, rid := range drvRuns {
			allDrvRunSet[rid] = true
		}
		reapableRunSet := make(map[string]bool, len(reapableRuns)+1)
		for _, rid := range reapableRuns {
			reapableRunSet[rid] = true
		}
		if runID := strings.TrimSpace(hs.DriverRunID); runID != "" {
			allDrvRunSet[runID] = true
			if strings.TrimSpace(hs.DriverRunIDOrigin) == sandboxdriver.DriverRunIDOriginGenerated {
				reapableRunSet[runID] = true
			}
		}

		for _, sb := range listResp.Sandboxes {
			sbID := strings.TrimSpace(sb.SandboxID)
			remoteRef := strings.TrimSpace(sb.RemoteRef)
			if sbID == "" && remoteRef == "" {
				continue
			}
			// Rule 1: NEVER touch any sandbox referenced by ANY environment row (any state,
			// including retired, reap_pending, degraded, snapshot_pending), any live/creating/
			// provider-tracked sandbox, or any degraded/snapshot_pending label mapping.
			if isSandboxReferenced(refs, sbID, remoteRef, sb.Labels) {
				continue
			}

			runID := ""
			if len(sb.Labels) > 0 {
				runID = strings.TrimSpace(sb.Labels["yoke-driver-run"])
			}
			// Rule 3 (S3): yoke-driver-run MUST be in this daemon's persisted set of randomly
			// generated ("generated") own run IDs. Operator-configured run IDs can collide across
			// daemons, so they are reported only and NEVER reaped.
			ownRun := runID != "" && reapableRunSet[runID]
			configuredOwnRun := !ownRun && runID != "" && allDrvRunSet[runID]
			if o.testMutantSkipOrphanRunIDCheck {
				ownRun = true
			}

			// Rule 2: MUST be older than grace period (default 15m) to protect in-flight creates.
			var age time.Duration
			if !sb.CreatedAt.IsZero() {
				age = now.Sub(sb.CreatedAt)
				if age < 0 {
					age = 0
				}
			}
			oldEnough := !sb.CreatedAt.IsZero() && now.Sub(sb.CreatedAt) >= grace
			if o.testMutantSkipOrphanGraceCheck {
				oldEnough = true
			}

			eligible := ownRun && oldEnough
			var reasons []string
			if !ownRun {
				if configuredOwnRun {
					reasons = append(reasons, "configured_run_id_not_reapable")
				} else {
					reasons = append(reasons, "unknown_run_id")
				}
			}
			if sb.CreatedAt.IsZero() {
				reasons = append(reasons, "missing_created_at")
			} else if !oldEnough {
				reasons = append(reasons, "within_grace_period")
			}
			reason := strings.Join(reasons, ",")
			if reason == "" {
				reason = "eligible"
			}

			var lbls map[string]string
			if len(sb.Labels) > 0 {
				lbls = maps.Clone(sb.Labels)
			}
			item := OrphanSandbox{
				DriverName: drvName,
				SandboxID:  sbID,
				RemoteRef:  remoteRef,
				Status:     sb.Status,
				SleepTier:  sb.SleepTier,
				CreatedAt:  sb.CreatedAt.UTC(),
				AgeSeconds: int64(age / time.Second),
				RunID:      runID,
				OwnRun:     ownRun,
				Eligible:   eligible,
				Reason:     reason,
				Labels:     lbls,
			}

			if !allowReap || !eligible {
				report.Orphans = append(report.Orphans, item)
				continue
			}

			// S2: Re-verify leader fence directly against SQLite (holder, token, expiry) and
			// re-read environment/in-flight references right before every destroy so neither a
			// paused/stale ex-leader nor a concurrent in-flight create can race destroy.
			if lerr := o.verifyLeaderFenceInDB(fence, o.now()); lerr != nil {
				cancel()
				return report, lerr
			}
			freshRefs, ferr := o.collectReferencedSandboxKeys()
			if ferr != nil {
				cancel()
				return report, fmt.Errorf("re-verify remote environments before orphan reap: %w", ferr)
			}
			if isSandboxReferenced(freshRefs, sbID, remoteRef, sb.Labels) {
				continue
			}

			derr := entry.cfg.Provider.DestroySandboxWithRef(opCtx, sbID, remoteRef)
			if derr != nil && !isTypedSandboxNotFound(derr) {
				item.Reason = "reap_failed: " + derr.Error()
				report.Orphans = append(report.Orphans, item)
				report.Errors = append(report.Errors, OrphanDriverError{
					DriverName: drvName,
					Error:      fmt.Sprintf("reap orphan %s (%s): %v", sbID, remoteRef, derr),
				})
				continue
			}

			item.Reason = "reaped"
			report.Reaped = append(report.Reaped, item)
			if o.cfg.EventSink != nil {
				o.cfg.EventSink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     now,
					Layer:         adapter.LayerLifecycle,
					Type:          "sandbox.reaped_orphan",
					Trusted:       true,
					Payload: map[string]any{
						"driver":      drvName,
						"sandbox_id":  sbID,
						"remote_ref":  remoteRef,
						"run_id":      runID,
						"status":      sb.Status,
						"sleep_tier":  sb.SleepTier,
						"created_at":  sb.CreatedAt.UTC().Format(time.RFC3339Nano),
						"age_seconds": item.AgeSeconds,
						"labels":      lbls,
					},
				})
			}
		}
		cancel()
	}

	sort.Strings(report.KnownRunIDs)
	if allowReap {
		o.mu.Lock()
		o.lastOrphanScanAt = now
		o.lastOrphanReaped = len(report.Reaped)
		o.mu.Unlock()
		ts := now
		report.LastScanAt = &ts
		report.LastReaped = len(report.Reaped)
	}
	return report, nil
}
