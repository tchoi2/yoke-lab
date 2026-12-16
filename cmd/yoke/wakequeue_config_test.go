package main

import (
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
)

func TestWakeQueueConfigFromOrchestratorSection(t *testing.T) {
	def := wakeQueueConfig(config.OrchestratorConfig{})
	if def.MaxActive != 8 || def.ColdBootsPerSec != 4 || def.Burst != 8 {
		t.Fatalf("default = %+v", def)
	}
	for _, maxActive := range []int{8, 25} {
		wq := wakeQueueConfig(config.OrchestratorConfig{MaxActive: maxActive})
		ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
		if err != nil {
			t.Fatal(err)
		}
		orch, err := orchestrator.New(orchestrator.Config{
			Store:     ds,
			Driver:    orchestrator.NewLocalPlacementDriver(ds, t.TempDir()),
			WakeQueue: wq,
		})
		if err != nil {
			t.Fatal(err)
		}
		admitted := 0
		for i := 0; i < 40; i++ {
			if ok, _ := orch.WakeQueue().TryAcquire("worker", true); ok {
				admitted++
			}
		}
		_ = ds.Close()
		if admitted != maxActive {
			t.Fatalf("max_active=%d: orchestrator admitted %d cold boots", maxActive, admitted)
		}
	}
}
