package opencode

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/store"
)

// TestLiveOpenCodeServerHealthAndSession is an opt-in live test gated behind TAWL_LIVE_OPENCODE_TEST=1.
// It skips cleanly when unset or when the `opencode` binary is unavailable.
func TestLiveOpenCodeServerHealthAndSession(t *testing.T) {
	if os.Getenv("TAWL_LIVE_OPENCODE_TEST") != "1" {
		t.Skip("set TAWL_LIVE_OPENCODE_TEST=1 to run live opencode integration test")
	}
	bin, err := exec.LookPath("opencode")
	if err != nil {
		t.Skipf("opencode binary not found in PATH: %v", err)
	}

	dir := t.TempDir()
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	adp, err := New(Config{
		Binary:         bin,
		Standalone:     true,
		Store:          ds,
		LeaseTTL:       15 * time.Second,
		StartupTimeout: 15 * time.Second,
		SleepTimeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New live opencode adapter: %v", err)
	}
	defer func() { _ = adp.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	resp, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "live-smoke",
		WorkDir:  dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   adapter.PolicyProfile{ReportCapBytes: 2048},
	})
	if err != nil {
		t.Fatalf("live StartOrWake: %v", err)
	}
	if resp.NativeSessionID == "" || resp.PID <= 0 {
		t.Fatalf("unexpected live StartOrWake resp: %+v", resp)
	}

	if err := adp.Sleep(ctx, "live-smoke"); err != nil {
		t.Fatalf("live Sleep: %v", err)
	}
	if pids := adp.OwnedPIDs(); len(pids) != 0 {
		t.Fatalf("expected 0 owned PIDs after live Sleep, got %v", pids)
	}
}
