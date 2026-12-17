package main

import (
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/config"
)

// newDaemonSecretSource returns a loader for agentproc.SetDaemonSecretSource that
// re-reads the config at most every few seconds and falls back to base on error.
func newDaemonSecretSource(base config.Config) func() agentproc.DaemonSecrets {
	const ttl = 3 * time.Second
	var (
		mu     sync.Mutex
		last   time.Time
		cached = base.DaemonSecrets()
	)
	return func() agentproc.DaemonSecrets {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(last) < ttl {
			return cached
		}
		last = time.Now()
		if fresh, err := config.Load(""); err == nil {
			cached = fresh.DaemonSecrets()
		}
		return cached
	}
}
