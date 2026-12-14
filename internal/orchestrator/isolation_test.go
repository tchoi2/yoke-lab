package orchestrator_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
)

func TestMain(m *testing.M) {
	bwrap.MaybeRunJailExec()
	os.Exit(m.Run())
}

type stubSandboxProvider struct {
	name      string
	level     string
	supported bool
	missing   []string
	detail    string
}

func (s *stubSandboxProvider) Name() string           { return s.name }
func (s *stubSandboxProvider) IsolationLevel() string { return s.level }
func (s *stubSandboxProvider) Prerequisites(_ context.Context) sandbox.PrereqReport {
	return sandbox.PrereqReport{
		Supported: s.supported,
		Missing:   append([]string(nil), s.missing...),
		Detail:    s.detail,
	}
}
func (s *stubSandboxProvider) Launch(_ context.Context, _ sandbox.LaunchSpec, _ []string) (sandbox.Handle, error) {
	return nil, errors.New("stub launch not implemented")
}

type noopAdapter struct {
	harnessID string
}

func (a *noopAdapter) Descriptor() adapter.HarnessDescriptor {
	return adapter.HarnessDescriptor{
		HarnessID:    a.harnessID,
		LoopLocation: adapter.LoopLocationWorkspace,
		Slots: map[string]adapter.PolicySlotLevel{
			"compact_at":     adapter.SlotNative,
			"output_cap":     adapter.SlotNative,
			"report_cap":     adapter.SlotNative,
			"tool_allowlist": adapter.SlotNative,
			"model_override": adapter.SlotNative,
		},
	}
}

func (a *noopAdapter) StartOrWake(_ context.Context, req adapter.StartOrWakeReq) (adapter.StartOrWakeResp, error) {
	return adapter.StartOrWakeResp{NativeSessionID: "ns_" + req.AgentID, SessionKey: a.harnessID + ":" + req.AgentID}, nil
}
func (a *noopAdapter) RunTask(_ context.Context, _ adapter.RunTaskReq, _ adapter.EventSink) (adapter.TaskOutcome, error) {
	return adapter.TaskOutcome{Status: adapter.TaskCompleted, Report: "ok"}, nil
}
func (a *noopAdapter) Deliver(_ context.Context, _ adapter.DeliverReq) error { return nil }
func (a *noopAdapter) Interrupt(_ context.Context, _ string, _ int) error    { return nil }
func (a *noopAdapter) CancelTask(_ context.Context, _, _ string) error       { return nil }
func (a *noopAdapter) Sleep(_ context.Context, _ string) error               { return nil }
func (a *noopAdapter) Terminate(_ context.Context, _ string) error           { return nil }
func (a *noopAdapter) RespondPermission(_ context.Context, _ adapter.PermissionDecision) error {
	return nil
}
func (a *noopAdapter) AttachPTY(_ context.Context, _ adapter.AttachPTYReq) error { return nil }
func (a *noopAdapter) Fork(_ context.Context, req adapter.ForkReq) (adapter.ForkResp, error) {
	return adapter.ForkResp{NativeSessionID: req.TargetNativeID}, nil
}

func TestLocalPlacementDriverIsolationI2UnlockAndFailClosed(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. I2-capable driver unlocks built-in spec:worker (min_isolation: I2).
	t.Run("i2_capable_unlocks_worker_spec", func(t *testing.T) {
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "i2-ok.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer ds.Close()

		idx, err := spec.NewIndexWithBlobStore("", ds)
		if err != nil {
			t.Fatal(err)
		}

		drv := orchestrator.NewLocalPlacementDriver(ds, tmp, &noopAdapter{harnessID: "yoke-native"})
		drv.SetSandbox(&stubSandboxProvider{
			name:      "bwrap",
			level:     "I2",
			supported: true,
			detail:    "all I2 prerequisites met",
		})
		if got := drv.RuntimeIsolation(ctx); got != "I2" {
			t.Fatalf("drv.RuntimeIsolation() = %q, want I2", got)
		}

		// Leave RuntimeIsolation empty so orchestrator.New probes drv.RuntimeIsolation automatically.
		o, err := orchestrator.New(orchestrator.Config{
			Store:     ds,
			Driver:    drv,
			SpecIndex: idx,
			Leader:    orchestrator.LeaderConfig{InstanceID: "i2-ok", LeaseTTL: time.Hour},
		})
		if err != nil {
			t.Fatalf("orchestrator.New: %v", err)
		}
		defer o.Stop()
		if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("acquire leader: ok=%v err=%v", ok, err)
		}

		if got := o.RuntimeIsolation(); got != "I2" {
			t.Fatalf("orchestrator.RuntimeIsolation() = %q, want I2", got)
		}

		spawned, err := o.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			ID:      "agt-worker-i2",
			SpecRef: "worker",
			Harness: "yoke-native",
			WorkDir: tmp,
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent(spec:worker) at I2 failed: %v", err)
		}
		if spawned.Detail.Agent.ID != "agt-worker-i2" {
			t.Fatalf("unexpected agent ID %q", spawned.Detail.Agent.ID)
		}
	})

	// 2. Missing any I2 prerequisite keeps placement at I1 and fails closed on spec:worker
	//    with spec.ErrInsufficientIsolation even when AllowAdvisory is true.
	t.Run("missing_prereq_stays_i1_and_fails_closed", func(t *testing.T) {
		ds, err := store.OpenDaemonStore(filepath.Join(tmp, "i2-missing.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer ds.Close()

		idx, err := spec.NewIndexWithBlobStore("", ds)
		if err != nil {
			t.Fatal(err)
		}

		drv := orchestrator.NewLocalPlacementDriver(ds, tmp, &noopAdapter{harnessID: "yoke-native"})
		drv.SetSandbox(&stubSandboxProvider{
			name:      "bwrap",
			level:     "I2",
			supported: false,
			missing:   []string{"landlock_abi>=4"},
			detail:    "landlock ABI 0 < 4",
		})
		if got := drv.RuntimeIsolation(ctx); got != "I1" {
			t.Fatalf("drv.RuntimeIsolation() with missing prereq = %q, want I1", got)
		}

		o, err := orchestrator.New(orchestrator.Config{
			Store:     ds,
			Driver:    drv,
			SpecIndex: idx,
			Leader:    orchestrator.LeaderConfig{InstanceID: "i2-missing", LeaseTTL: time.Hour},
		})
		if err != nil {
			t.Fatalf("orchestrator.New: %v", err)
		}
		defer o.Stop()
		if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
			t.Fatalf("acquire leader: ok=%v err=%v", ok, err)
		}

		if got := o.RuntimeIsolation(); got != "I1" {
			t.Fatalf("orchestrator.RuntimeIsolation() = %q, want I1", got)
		}

		_, err = o.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
			ID:      "agt-worker-blocked",
			SpecRef: "worker",
			Harness: "yoke-native",
			WorkDir: tmp,
		})
		if !errors.Is(err, spec.ErrInsufficientIsolation) {
			t.Fatalf("SpawnManagedAgent(spec:worker) with missing I2 prereq: want ErrInsufficientIsolation, got %v", err)
		}

		// Explicitly confirm AllowAdvisory=true STILL fails closed on min_isolation=I2 at I1.
		workerSpec, err := idx.Resolve("worker", false)
		if err != nil {
			t.Fatalf("Resolve(worker): %v", err)
		}
		desc, ok := spec.DefaultDescriptorCatalog().Get("yoke-native")
		if !ok {
			t.Fatalf("missing yoke-native descriptor")
		}
		_, err = spec.Compile(workerSpec, desc, spec.BoundedOverrides{}, spec.CompileOptions{
			RuntimeIsolation: o.RuntimeIsolation(),
			StrictSecurity:   true,
			AllowAdvisory:    true,
		})
		if !errors.Is(err, spec.ErrInsufficientIsolation) {
			t.Fatalf("spec.Compile(worker, AllowAdvisory=true) at I1: want ErrInsufficientIsolation, got %v", err)
		}
	})
}

func TestOrchestratorRealKernelBwrapPlacementI2(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real-kernel bwrap placement test requires Linux")
	}
	ctx := context.Background()
	prov := bwrap.NewProvider()
	prereqs := prov.Prerequisites(ctx)
	if !prereqs.Supported {
		msg := "host lacks Linux I2 prerequisites: " + prereqs.Detail
		if os.Getenv("YOKE_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}

	tmp := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "real-i2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	idx, err := spec.NewIndexWithBlobStore("", ds)
	if err != nil {
		t.Fatal(err)
	}

	// Real host bwrap provider -> auto-detected I2 placement unlocks spec:worker.
	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, &noopAdapter{harnessID: "yoke-native"})
	drv.SetSandbox(prov)

	o, err := orchestrator.New(orchestrator.Config{
		Store:     ds,
		Driver:    drv,
		SpecIndex: idx,
		Leader:    orchestrator.LeaderConfig{InstanceID: "real-i2", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	defer o.Stop()
	if ok, err := o.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("acquire leader: ok=%v err=%v", ok, err)
	}

	if got := o.RuntimeIsolation(); got != "I2" {
		t.Fatalf("real-kernel orchestrator.RuntimeIsolation() = %q, want I2", got)
	}
	if _, err := o.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt-real-worker",
		SpecRef: "worker",
		Harness: "yoke-native",
		WorkDir: tmp,
	}); err != nil {
		t.Fatalf("real-kernel SpawnManagedAgent(spec:worker) failed: %v", err)
	}
	_ = o.Leader().Release()

	// Real bwrap provider with one missing prerequisite -> stays I1 and fails closed on spec:worker.
	degradedProv := bwrap.NewProvider(bwrap.WithPrereqFunc(func(_ context.Context) sandbox.PrereqReport {
		return sandbox.PrereqReport{
			Supported: false,
			Missing:   []string{"cgroup_v2_pids"},
			Detail:    "simulated missing pids controller",
		}
	}))
	drvDegraded := orchestrator.NewLocalPlacementDriver(ds, tmp, &noopAdapter{harnessID: "yoke-native"})
	drvDegraded.SetSandbox(degradedProv)

	oDegraded, err := orchestrator.New(orchestrator.Config{
		Store:     ds,
		Driver:    drvDegraded,
		SpecIndex: idx,
		Leader:    orchestrator.LeaderConfig{InstanceID: "real-i2-degraded", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatalf("orchestrator.New (degraded): %v", err)
	}
	defer oDegraded.Stop()
	if ok, err := oDegraded.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("acquire degraded leader: ok=%v err=%v", ok, err)
	}

	if got := oDegraded.RuntimeIsolation(); got != "I1" {
		t.Fatalf("degraded bwrap RuntimeIsolation() = %q, want I1", got)
	}
	if _, err := oDegraded.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		ID:      "agt-degraded-worker",
		SpecRef: "worker",
		Harness: "yoke-native",
		WorkDir: tmp,
	}); !errors.Is(err, spec.ErrInsufficientIsolation) {
		t.Fatalf("degraded bwrap SpawnManagedAgent(spec:worker): want ErrInsufficientIsolation, got %v", err)
	}
}
