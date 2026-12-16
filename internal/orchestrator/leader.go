package orchestrator

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/store"
)

// LeaderLeaseKey is the singleton session_leases key held by the active orchestrator.
const LeaderLeaseKey = store.LeaderLeaseKey

// LeaderConfig configures singleton orchestrator leadership election.
type LeaderConfig struct {
	InstanceID    string
	LeaseTTL      time.Duration
	RenewInterval time.Duration
	RetryInterval time.Duration
	Now           func() time.Time
	OnAcquire     func(fence store.LeaderFence, activeByRole map[string]int)
	OnReady       func()
	OnLose        func()
}

// LeaderElector acquires and renews the singleton orchestrator:leader lease in store.Store.
// Instances that fail to hold the lease remain in API-only standby without running reconciler ticks.
type LeaderElector struct {
	st       store.Store
	cfg      LeaderConfig
	holderID string

	releaseMu sync.Mutex

	mu         sync.RWMutex
	isLeader   bool
	acquiring  bool
	fenceToken int64
}

// NewLeaderElector constructs a singleton leader elector backed by st.
func NewLeaderElector(st store.Store, cfg LeaderConfig) *LeaderElector {
	if strings.TrimSpace(cfg.InstanceID) == "" {
		cfg.InstanceID = uuid.NewString()
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = 15 * time.Second
	}
	if cfg.RenewInterval <= 0 {
		cfg.RenewInterval = cfg.LeaseTTL / 3
		if cfg.RenewInterval <= 0 {
			cfg.RenewInterval = time.Second
		}
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = cfg.RenewInterval
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &LeaderElector{
		st:       st,
		cfg:      cfg,
		holderID: "orchestrator:" + strings.TrimSpace(cfg.InstanceID),
	}
}

// HolderID returns the unique lease holder identity for this orchestrator instance.
func (l *LeaderElector) HolderID() string { return l.holderID }

// IsLeader reports whether this instance currently holds the singleton leader lease.
func (l *LeaderElector) IsLeader() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.isLeader
}

// IsReady reports whether this instance holds leadership AND has completed OnAcquire
// startup reconciliation (S1: ReconcileOnce must not schedule wakes while OnAcquire runs).
func (l *LeaderElector) IsReady() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.isLeader && !l.acquiring
}

// Fence returns the current active leader fence token, or (zero, false) when in standby.
func (l *LeaderElector) Fence() (store.LeaderFence, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if !l.isLeader || l.fenceToken <= 0 {
		return store.LeaderFence{}, false
	}
	return store.LeaderFence{
		LeaseKey:   LeaderLeaseKey,
		HolderID:   l.holderID,
		FenceToken: l.fenceToken,
	}, true
}

// TryAcquire attempts to acquire the singleton orchestrator:leader lease and immediately
// derives active role slot counts from session_leases before invoking OnAcquire.
func (l *LeaderElector) TryAcquire(now time.Time) (bool, error) {
	if now.IsZero() {
		now = l.cfg.Now().UTC()
	}
	lease, err := l.st.AcquireSessionLease(LeaderLeaseKey, l.holderID, "orchestrator", l.cfg.LeaseTTL, now)
	if errors.Is(err, store.ErrLeaseHeld) {
		l.MarkLost()
		return false, nil
	}
	if err != nil {
		return false, err
	}

	counts, cerr := l.st.CountActiveLeasesByRole(now)
	if cerr != nil {
		_ = l.st.ReleaseSessionLease(LeaderLeaseKey, l.holderID, lease.FenceToken)
		return false, cerr
	}

	fence := store.LeaderFence{
		LeaseKey:   LeaderLeaseKey,
		HolderID:   l.holderID,
		FenceToken: lease.FenceToken,
	}
	l.mu.Lock()
	l.isLeader = true
	l.acquiring = true
	l.fenceToken = lease.FenceToken
	l.mu.Unlock()

	if l.cfg.OnAcquire != nil {
		l.cfg.OnAcquire(fence, counts)
	}

	becameReady := false
	l.mu.Lock()
	l.acquiring = false
	if l.isLeader && l.fenceToken == lease.FenceToken {
		becameReady = true
	}
	l.mu.Unlock()
	if becameReady && l.cfg.OnReady != nil {
		l.cfg.OnReady()
	}
	return true, nil
}

// Renew extends the active leader lease, dropping back to standby on ErrLeaseLost.
func (l *LeaderElector) Renew(now time.Time) (bool, error) {
	if now.IsZero() {
		now = l.cfg.Now().UTC()
	}
	l.mu.RLock()
	leading := l.isLeader
	tok := l.fenceToken
	l.mu.RUnlock()
	if !leading || tok <= 0 {
		return l.TryAcquire(now)
	}

	_, err := l.st.RenewSessionLease(LeaderLeaseKey, l.holderID, tok, l.cfg.LeaseTTL, now)
	if errors.Is(err, store.ErrLeaseLost) {
		l.MarkLost()
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Step performs one acquire (if standby) or renew (if leader) cycle.
func (l *LeaderElector) Step(now time.Time) (bool, error) {
	if l.IsLeader() {
		return l.Renew(now)
	}
	return l.TryAcquire(now)
}

// MarkLost drops leadership immediately (e.g., when a fenced store write returns ErrLeaseLost).
func (l *LeaderElector) MarkLost() {
	l.mu.Lock()
	wasLeader := l.isLeader
	l.isLeader = false
	l.acquiring = false
	l.fenceToken = 0
	l.mu.Unlock()
	if wasLeader && l.cfg.OnLose != nil {
		l.cfg.OnLose()
	}
}

// MarkLostIfFence drops leadership ONLY when the current active leader fence token matches
// expectedToken, preventing an already-superseded background worker from an earlier epoch
// from spuriously dropping a newly acquired leader lease.
func (l *LeaderElector) MarkLostIfFence(expectedToken int64) bool {
	if expectedToken <= 0 {
		return false
	}
	l.mu.Lock()
	if !l.isLeader || l.fenceToken != expectedToken {
		l.mu.Unlock()
		return false
	}
	l.isLeader = false
	l.acquiring = false
	l.fenceToken = 0
	l.mu.Unlock()
	if l.cfg.OnLose != nil {
		l.cfg.OnLose()
	}
	return true
}

// Release voluntarily gives up leadership and deletes our lease row if we still hold it.
// Concurrent callers (for example Run's deferred Release racing an explicit Release) are
// serialized so the store lease row is guaranteed released before any Release call returns.
func (l *LeaderElector) Release() error {
	l.releaseMu.Lock()
	l.mu.Lock()
	wasLeader := l.isLeader
	tok := l.fenceToken
	l.isLeader = false
	l.acquiring = false
	l.fenceToken = 0
	l.mu.Unlock()

	if !wasLeader {
		l.releaseMu.Unlock()
		return nil
	}
	err := l.st.ReleaseSessionLease(LeaderLeaseKey, l.holderID, tok)
	l.releaseMu.Unlock()

	if l.cfg.OnLose != nil {
		l.cfg.OnLose()
	}
	return err
}

// Run maintains singleton leadership until ctx is canceled, releasing the lease cleanly on exit.
func (l *LeaderElector) Run(ctx context.Context) {
	_, _ = l.Step(l.cfg.Now().UTC())
	interval := l.cfg.RenewInterval
	if l.cfg.RetryInterval > 0 && l.cfg.RetryInterval < interval {
		interval = l.cfg.RetryInterval
	}
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	defer func() { _ = l.Release() }()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = l.Step(l.cfg.Now().UTC())
		}
	}
}
