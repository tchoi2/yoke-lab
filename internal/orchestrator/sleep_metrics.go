package orchestrator

import (
	"sort"
	"strings"
	"sync/atomic"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

// SleepWakePathCounts holds daemon-lifetime counters for each tiered sleep wake
// outcome recorded by the orchestrator.
type SleepWakePathCounts struct {
	HotWake           int64 `json:"hot_wake"`
	WarmWake          int64 `json:"warm_wake"`
	ColdWake          int64 `json:"cold_wake"`
	RehydrateFallback int64 `json:"rehydrate_fallback"`
	UncleanRecovered  int64 `json:"unclean_recovered"`
}

func (c SleepWakePathCounts) total() int64 {
	return c.HotWake + c.WarmWake + c.ColdWake + c.RehydrateFallback + c.UncleanRecovered
}

// SleepPlacementStatus reports current hot-tier occupancy and configured byte
// cap for a placement bucket tracked by the sleep policy controller.
type SleepPlacementStatus struct {
	PlacementKey       string `json:"placement_key"`
	HotCount           int    `json:"hot_count"`
	HotHeldMemoryBytes int64  `json:"hot_held_memory_bytes"`
	HotCapBytes        int64  `json:"hot_cap_bytes"`
}

// SleepStatus is the read-only projection exposed via /v1/status under "sleep".
type SleepStatus struct {
	TiersEnabled []string               `json:"tiers_enabled"`
	WakePaths    SleepWakePathCounts    `json:"wake_paths"`
	Placements   []SleepPlacementStatus `json:"placements"`
}

// sleepMetrics tracks daemon-lifetime atomic wake-path counters.
type sleepMetrics struct {
	hotWake           atomic.Int64
	warmWake          atomic.Int64
	coldWake          atomic.Int64
	rehydrateFallback atomic.Int64
	uncleanRecovered  atomic.Int64
}

func (m *sleepMetrics) recordWakePath(path string) {
	if m == nil {
		return
	}
	switch path {
	case WakePathHot:
		m.hotWake.Add(1)
	case WakePathWarm:
		m.warmWake.Add(1)
	case WakePathCold:
		m.coldWake.Add(1)
	case WakePathRehydrateFallback:
		m.rehydrateFallback.Add(1)
	case WakePathUncleanRecovered:
		m.uncleanRecovered.Add(1)
	}
}

func (m *sleepMetrics) snapshot() SleepWakePathCounts {
	if m == nil {
		return SleepWakePathCounts{}
	}
	return SleepWakePathCounts{
		HotWake:           m.hotWake.Load(),
		WarmWake:          m.warmWake.Load(),
		ColdWake:          m.coldWake.Load(),
		RehydrateFallback: m.rehydrateFallback.Load(),
		UncleanRecovered:  m.uncleanRecovered.Load(),
	}
}

// SleepStatus returns the read-only observability snapshot of tiered sleep
// configuration, daemon-lifetime wake path counters, and per-placement hot
// totals from the sleep policy controller. It returns nil when tiered sleep is
// disabled and no wake counts or hot placements exist.
func (o *Orchestrator) SleepStatus() *SleepStatus {
	if o == nil {
		return nil
	}
	tiers := make([]string, 0, len(o.cfg.SleepTiers))
	for _, t := range o.cfg.SleepTiers {
		if tt := strings.TrimSpace(t); tt != "" {
			tiers = append(tiers, tt)
		}
	}
	wakes := o.sleepMetrics.snapshot()
	placements := o.sleepPlacementTotals()
	if len(tiers) == 0 && wakes.total() == 0 && len(placements) == 0 {
		return nil
	}
	if placements == nil {
		placements = []SleepPlacementStatus{}
	}
	return &SleepStatus{
		TiersEnabled: tiers,
		WakePaths:    wakes,
		Placements:   placements,
	}
}

func (o *Orchestrator) sleepPlacementTotals() []SleepPlacementStatus {
	if o == nil || o.cfg.Store == nil {
		return []SleepPlacementStatus{}
	}
	list, err := o.cfg.Store.ListSleepingEnvironments()
	if err != nil || len(list) == 0 {
		return []SleepPlacementStatus{}
	}

	o.mu.Lock()
	drivers := make(map[string]*remoteDriverEntry, len(o.remoteDrivers))
	for k, v := range o.remoteDrivers {
		drivers[k] = v
	}
	o.mu.Unlock()

	byKey := make(map[string]*SleepPlacementStatus)
	for _, se := range list {
		env := se.Env
		if env.SleepTier != sandboxdriver.SleepTierHot {
			continue
		}
		drvName := strings.TrimSpace(env.DriverName)
		entry := drivers[drvName]
		capCfg, keyed := o.sleepHotCapFor(entry)

		pk := ""
		if keyed || strings.TrimSpace(env.PlacementKey) != "" {
			pk = strings.TrimSpace(env.PlacementKey)
		}
		if pk == "" {
			pk = drvName
		}

		agg, ok := byKey[pk]
		if !ok {
			agg = &SleepPlacementStatus{PlacementKey: pk}
			byKey[pk] = agg
		}
		agg.HotCount++
		if env.HeldMemoryBytes > 0 {
			agg.HotHeldMemoryBytes += env.HeldMemoryBytes
		}
		if capCfg.bytesEnforced && capCfg.bytes > agg.HotCapBytes {
			agg.HotCapBytes = capCfg.bytes
		}
	}

	out := make([]SleepPlacementStatus, 0, len(byKey))
	for _, v := range byKey {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].PlacementKey < out[j].PlacementKey
	})
	return out
}
