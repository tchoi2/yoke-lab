package adapter

import (
	"fmt"
	"sort"
	"sync"
)

// Registry indexes registered HarnessAdapters and their HarnessDescriptors by harness_id.
type Registry struct {
	mu          sync.RWMutex
	adapters    map[string]HarnessAdapter
	descriptors map[string]HarnessDescriptor
}

// NewRegistry creates an empty adapter registry.
func NewRegistry() *Registry {
	return &Registry{
		adapters:    make(map[string]HarnessAdapter),
		descriptors: make(map[string]HarnessDescriptor),
	}
}

// Register adds a HarnessAdapter and its HarnessDescriptor to the registry.
func (r *Registry) Register(a HarnessAdapter) error {
	if a == nil {
		return fmt.Errorf("register adapter: nil adapter")
	}
	d := a.Descriptor()
	if err := d.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.adapters[d.HarnessID]; exists {
		return fmt.Errorf("register adapter: duplicate harness_id %q", d.HarnessID)
	}
	r.adapters[d.HarnessID] = a
	if _, hasDesc := r.descriptors[d.HarnessID]; !hasDesc {
		r.descriptors[d.HarnessID] = d.Clone()
	}
	return nil
}

// RegisterDescriptor registers or replaces a pure-data HarnessDescriptor (e.g., local override Q3.1).
func (r *Registry) RegisterDescriptor(d HarnessDescriptor) error {
	if err := d.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.descriptors[d.HarnessID] = d.Clone()
	return nil
}

// Adapter looks up a registered HarnessAdapter by harness_id.
func (r *Registry) Adapter(harnessID string) (HarnessAdapter, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.adapters[harnessID]
	return a, ok
}

// Descriptor looks up a HarnessDescriptor by harness_id.
func (r *Registry) Descriptor(harnessID string) (HarnessDescriptor, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.descriptors[harnessID]
	if !ok {
		return HarnessDescriptor{}, false
	}
	return d.Clone(), true
}

// ListDescriptors returns all known descriptors sorted by harness_id.
func (r *Registry) ListDescriptors() []HarnessDescriptor {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.descriptors))
	for id := range r.descriptors {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]HarnessDescriptor, 0, len(ids))
	for _, id := range ids {
		out = append(out, r.descriptors[id].Clone())
	}
	return out
}

// ListHarnessIDs returns sorted harness_ids for all registered adapters.
func (r *Registry) ListHarnessIDs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.adapters))
	for id := range r.adapters {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
