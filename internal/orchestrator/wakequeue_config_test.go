package orchestrator

import (
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/store"
)

func admitCold(q *WakeQueue, n int) int {
	admitted := 0
	for i := 0; i < n; i++ {
		if ok, _ := q.TryAcquire("worker", true); ok {
			admitted++
		}
	}
	return admitted
}

// A configured MaxActive governs how many cold boots the orchestrator's wake
// queue admits concurrently, and a matching burst keeps the token bucket from
// serializing a full wave.
func TestConfiguredMaxActiveGovernsOrchestratorWakeQueue(t *testing.T) {
	ParallelTest(t)
	for _, tc := range []struct {
		name  string
		cfg   WakeQueueConfig
		tries int
		want  int
	}{
		{"max25-full-wave", WakeQueueConfig{MaxActive: 25, ColdBootsPerSec: 4, Burst: 25}, 40, 25},
		{"max8-baseline", WakeQueueConfig{MaxActive: 8, ColdBootsPerSec: 4, Burst: 8}, 40, 8},
		{"max25-default-burst-throttles", WakeQueueConfig{MaxActive: 25, ColdBootsPerSec: 4, Burst: 6}, 40, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer ds.Close()
			orch, err := New(Config{Store: ds, Driver: NewLocalPlacementDriver(ds, t.TempDir()), WakeQueue: tc.cfg})
			if err != nil {
				t.Fatal(err)
			}
			if got := admitCold(orch.WakeQueue(), tc.tries); got != tc.want {
				t.Fatalf("admitted %d cold boots, want %d", got, tc.want)
			}
		})
	}
}
