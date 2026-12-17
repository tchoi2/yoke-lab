package orchestrator_test

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
)

// The agy remote proof prints one line splitting wall time into create / upload / install /
// first_turn. The setup phases come from the orchestrator's remote.setup_timing event; first_turn
// is the time from the sandbox-ready event to the first completed task.
func TestRemoteModeBAgy_SetupTimingBreakdown(t *testing.T) {
	fakeAgy := writeFakeAgyBinary(t, "1.5.31")
	h := newRemoteModeBAgyHarness(t, map[string]string{"remote-agy.toml": remoteModeBAgySpec},
		func(rdc *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config) {
			rdc.RemoteAgyBinary = fakeAgy
			rdc.AllowUnenforcedDeniedPaths = true
		})
	var (
		mu    sync.Mutex
		ready time.Time
	)
	h.sink.setOnEvent(func(ev adapter.Event) {
		if ev.Type == orchestrator.EventTypeRemoteSetupTiming {
			mu.Lock()
			ready = time.Now()
			mu.Unlock()
		}
	})
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_agy_timing", Name: "agy-timing", SpecRef: "remote-agy", Harness: "agy",
		DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
		Prompt: "WRITE:proof.txt:hello-agy",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(agy): %v", err)
	}
	tasks := waitForTaskCount(t, h.ds, sp.Detail.Agent.ID, 1, 20*time.Second)
	done := time.Now()
	if tasks[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks[0].Report)
	}

	var timing *adapter.Event
	evs := h.sink.snapshotEvents()
	for i := range evs {
		if evs[i].Type == orchestrator.EventTypeRemoteSetupTiming {
			timing = &evs[i]
			break
		}
	}
	if timing == nil {
		t.Fatalf("no %s event emitted", orchestrator.EventTypeRemoteSetupTiming)
	}
	ms := func(k string) int64 {
		v, ok := timing.Payload[k].(int64)
		if !ok {
			t.Fatalf("payload %q = %#v, want int64", k, timing.Payload[k])
		}
		return v
	}
	var sum int64
	for _, k := range []string{"create_ms", "workspace_upload_ms", "harness_install_ms", "harness_home_ms", "setup_script_ms", "other_ms"} {
		if ms(k) < 0 {
			t.Fatalf("%s negative", k)
		}
		sum += ms(k)
	}
	if total := ms("total_ms"); sum != total {
		t.Fatalf("phase sum %dms != total %dms", sum, total)
	}
	if timing.Payload["mode_b"] != true || timing.Payload["kind"] != "fresh" {
		t.Fatalf("payload = %v", timing.Payload)
	}
	mu.Lock()
	firstTurn := done.Sub(ready)
	mu.Unlock()
	t.Logf("agy remote setup timing: %s",
		fmt.Sprintf("create=%dms upload=%dms install=%dms harness_home=%dms setup_script=%dms first_turn=%dms total_setup=%dms",
			ms("create_ms"), ms("workspace_upload_ms"), ms("harness_install_ms"), ms("harness_home_ms"), ms("setup_script_ms"), firstTurn.Milliseconds(), ms("total_ms")))
}
