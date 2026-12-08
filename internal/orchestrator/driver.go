package orchestrator

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/sandbox"
	"github.com/tchoi2/tawl/internal/store"
)

// PlacementDriver is the narrow Zone 1 seam between the fleet orchestrator and
// concrete harness adapters (local Phase 1 C1 adapters in M2; remote workers in M3).
type PlacementDriver interface {
	AdapterFor(harness string) (adapter.HarnessAdapter, error)
	ResolveWorkDir(agent store.Agent) (string, error)
	ActiveAgents() []string
	TrackActive(agentID string, active bool)
}

// LocalPlacementDriver routes local (P1) harness IDs ("tawl-native", "claude-code", "opencode")
// directly to registered Phase 1 Contract C1 adapters.
type LocalPlacementDriver struct {
	st             store.Store
	defaultWorkDir string

	mu       sync.RWMutex
	adapters map[string]adapter.HarnessAdapter
	active   map[string]struct{}
	sandbox  sandbox.Provider
}

var _ PlacementDriver = (*LocalPlacementDriver)(nil)

// NewLocalPlacementDriver constructs a local PlacementDriver wrapping one or more C1 adapters.
func NewLocalPlacementDriver(st store.Store, defaultWorkDir string, adapters ...adapter.HarnessAdapter) *LocalPlacementDriver {
	d := &LocalPlacementDriver{
		st:             st,
		defaultWorkDir: strings.TrimSpace(defaultWorkDir),
		adapters:       make(map[string]adapter.HarnessAdapter, len(adapters)+1),
		active:         make(map[string]struct{}),
	}
	for _, a := range adapters {
		if a == nil {
			continue
		}
		d.Register(a.Descriptor().HarnessID, a)
	}
	return d
}

// Register binds a HarnessAdapter to a canonical harness ID.
func (d *LocalPlacementDriver) Register(harness string, a adapter.HarnessAdapter) {
	if a == nil {
		return
	}
	key := strings.TrimSpace(harness)
	if key == "" {
		key = strings.TrimSpace(a.Descriptor().HarnessID)
	}
	if key == "" {
		return
	}
	d.mu.Lock()
	d.adapters[key] = a
	if key == "tawl-native" {
		if _, exists := d.adapters["tawl"]; !exists {
			d.adapters["tawl"] = a
		}
	}
	d.mu.Unlock()
}

// AdapterFor looks up the HarnessAdapter bound to harness (empty defaults to "tawl-native").
func (d *LocalPlacementDriver) AdapterFor(harness string) (adapter.HarnessAdapter, error) {
	key := strings.TrimSpace(harness)
	if key == "" {
		key = "tawl-native"
	}
	d.mu.RLock()
	a, ok := d.adapters[key]
	d.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("placement driver: no adapter registered for harness %q", key)
	}
	return a, nil
}

// ResolveWorkDir returns the local workspace root for agent, falling back to defaultWorkDir.
func (d *LocalPlacementDriver) ResolveWorkDir(agent store.Agent) (string, error) {
	if d.st != nil {
		if dir, err := d.st.GetAgentWorkDir(agent.ID); err == nil && strings.TrimSpace(dir) != "" {
			return dir, nil
		}
	}
	return d.defaultWorkDir, nil
}

// TrackActive records whether an agent currently has a live warm/active handle on this driver.
func (d *LocalPlacementDriver) TrackActive(agentID string, active bool) {
	d.mu.Lock()
	if active {
		d.active[agentID] = struct{}{}
	} else {
		delete(d.active, agentID)
	}
	d.mu.Unlock()
}

// SetSandbox attaches a sandbox.Provider to this local placement driver.
func (d *LocalPlacementDriver) SetSandbox(p sandbox.Provider) {
	d.mu.Lock()
	d.sandbox = p
	d.mu.Unlock()
}

// Sandbox returns the currently attached sandbox.Provider, if any.
func (d *LocalPlacementDriver) Sandbox() sandbox.Provider {
	d.mu.RLock()
	p := d.sandbox
	d.mu.RUnlock()
	return p
}

// RuntimeIsolation returns the verified OS isolation level supported by this driver.
// When an attached sandbox.Provider reports Prerequisites(ctx).Supported == true, its
// IsolationLevel() (e.g. "I2") is returned. Otherwise "I1" is returned so specs
// requiring I2 fail closed with spec.ErrInsufficientIsolation rather than silently
// degrading.
func (d *LocalPlacementDriver) RuntimeIsolation(ctx context.Context) string {
	p := d.Sandbox()
	if p == nil {
		return "I1"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !p.Prerequisites(ctx).Supported {
		return "I1"
	}
	level := strings.TrimSpace(p.IsolationLevel())
	if level == "" {
		return "I1"
	}
	return level
}

// ActiveAgents returns a sorted snapshot of live/warm agent IDs tracked by this driver.
func (d *LocalPlacementDriver) ActiveAgents() []string {
	d.mu.RLock()
	out := make([]string, 0, len(d.active))
	for id := range d.active {
		out = append(out, id)
	}
	d.mu.RUnlock()
	sort.Strings(out)
	return out
}
