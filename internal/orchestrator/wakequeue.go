package orchestrator

import (
	"math"
	"math/rand/v2"
	"strings"
	"sync"
	"time"
)

// RoleTier orders concurrency priority: interactive > owner > worker.
type RoleTier int

const (
	TierWorker      RoleTier = 1
	TierOwner       RoleTier = 2
	TierInteractive RoleTier = 3
)

// TierForRole maps an agent kind/role string to its priority tier.
func TierForRole(role string) RoleTier {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "coordinator", "standard", "interactive":
		return TierInteractive
	case "owner", "steward":
		return TierOwner
	default:
		return TierWorker
	}
}

// WakeQueueConfig configures startup boot rate-limiting and role-priority concurrency caps.
type WakeQueueConfig struct {
	ColdBootsPerSec     float64
	Burst               int
	Jitter              time.Duration
	MaxActive           int
	ReservedInteractive int
	Now                 func() time.Time
}

// WakeQueue enforces startup cold-boot token bucket throttling and role-priority
// concurrency caps with reserved interactive slots, seeded from DB session_leases.
type WakeQueue struct {
	cfg WakeQueueConfig

	mu           sync.Mutex
	tokens       float64
	lastRefill   time.Time
	activeByTier map[RoleTier]int
	coldBoots    int64
}

// NewWakeQueue constructs a WakeQueue with sensible production defaults.
func NewWakeQueue(cfg WakeQueueConfig) *WakeQueue {
	if cfg.ColdBootsPerSec <= 0 {
		cfg.ColdBootsPerSec = 4.0
	}
	if cfg.Burst <= 0 {
		cfg.Burst = 6
	}
	if cfg.MaxActive <= 0 {
		cfg.MaxActive = 8
	}
	if cfg.ReservedInteractive < 0 {
		cfg.ReservedInteractive = 0
	}
	if cfg.ReservedInteractive > cfg.MaxActive {
		cfg.ReservedInteractive = cfg.MaxActive
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &WakeQueue{
		cfg:          cfg,
		tokens:       float64(cfg.Burst),
		lastRefill:   cfg.Now().UTC(),
		activeByTier: make(map[RoleTier]int, 3),
	}
}

// SeedActiveCounts initializes role concurrency counts from active DB session_leases.
func (q *WakeQueue) SeedActiveCounts(counts map[string]int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.activeByTier = make(map[RoleTier]int, 3)
	for role, cnt := range counts {
		if cnt <= 0 {
			continue
		}
		q.activeByTier[TierForRole(role)] += cnt
	}
}

// ActiveCounts returns a snapshot of currently occupied slots by priority tier.
func (q *WakeQueue) ActiveCounts() map[RoleTier]int {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make(map[RoleTier]int, len(q.activeByTier))
	for k, v := range q.activeByTier {
		if v > 0 {
			out[k] = v
		}
	}
	return out
}

// TotalActive returns the total number of currently occupied active slots across all tiers.
func (q *WakeQueue) TotalActive() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.totalActiveLocked()
}

// ColdBootCount returns the number of cold boots admitted by the wake queue.
func (q *WakeQueue) ColdBootCount() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.coldBoots
}

func (q *WakeQueue) totalActiveLocked() int {
	return q.activeByTier[TierInteractive] + q.activeByTier[TierOwner] + q.activeByTier[TierWorker]
}

func (q *WakeQueue) refillLocked(now time.Time) {
	if now.After(q.lastRefill) {
		elapsed := now.Sub(q.lastRefill).Seconds()
		q.tokens = math.Min(float64(q.cfg.Burst), q.tokens+elapsed*q.cfg.ColdBootsPerSec)
		q.lastRefill = now
	}
}

func (q *WakeQueue) withJitter(d time.Duration) time.Duration {
	if d <= 0 {
		d = 20 * time.Millisecond
	}
	if q.cfg.Jitter > 0 {
		d += time.Duration(rand.Int64N(int64(q.cfg.Jitter)))
	}
	return d
}

// TryAcquire attempts to acquire an active concurrency slot (and a cold-boot token when coldBoot is true).
// Non-interactive tiers respect ReservedInteractive so worker storms can never starve interactive owners.
func (q *WakeQueue) TryAcquire(role string, coldBoot bool) (bool, time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()

	now := q.cfg.Now().UTC()
	q.refillLocked(now)

	tier := TierForRole(role)
	total := q.totalActiveLocked()
	if total >= q.cfg.MaxActive {
		return false, q.withJitter(50 * time.Millisecond)
	}

	if tier != TierInteractive {
		nonInteractiveCap := q.cfg.MaxActive - q.cfg.ReservedInteractive
		nonInteractiveUsed := q.activeByTier[TierOwner] + q.activeByTier[TierWorker]
		if nonInteractiveUsed >= nonInteractiveCap {
			return false, q.withJitter(50 * time.Millisecond)
		}
	}

	if coldBoot {
		if q.tokens >= 1.0 {
			q.tokens -= 1.0
		} else if tier != TierInteractive {
			// Workers/owners wait for the cold-boot token bucket; interactive agents
			// bypass worker boot backpressure when an interactive slot is free.
			waitSec := (1.0 - q.tokens) / q.cfg.ColdBootsPerSec
			wait := time.Duration(math.Ceil(waitSec * float64(time.Second)))
			if wait < 10*time.Millisecond {
				wait = 10 * time.Millisecond
			}
			return false, q.withJitter(wait)
		}
		q.coldBoots++
	}

	q.activeByTier[tier]++
	return true, 0
}

// Release frees one active concurrency slot for role.
func (q *WakeQueue) Release(role string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	tier := TierForRole(role)
	if q.activeByTier[tier] > 0 {
		q.activeByTier[tier]--
	}
}
