package remote_test

import (
	"context"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func countOpenFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("/proc/self/fd unavailable: %v", err)
	}
	return len(ents)
}

// settledFDs waits until the open fd count stops changing so transient goroutine-owned
// descriptors (reaping children, closing pipes) do not skew the measurement.
func settledFDs(t *testing.T) int {
	t.Helper()
	prev := -1
	stable := 0
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		n := countOpenFDs(t)
		if n == prev {
			stable++
			if stable >= 5 {
				return n
			}
		} else {
			stable = 0
			prev = n
		}
		time.Sleep(40 * time.Millisecond)
	}
	return prev
}

// TestProviderDriverSIGKILLReconnectDoesNotLeakFDs proves repeated driver SIGKILL +
// reconnect cycles keep the process descriptor count flat, both while the driver is
// down (before reconnect) and after each reconnect.
func TestProviderDriverSIGKILLReconnectDoesNotLeakFDs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires /proc/self/fd")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	bin := buildFakeDriverBin(t)

	prov, err := remote.NewProvider(remote.Config{
		DriverBin:        bin,
		DriverArgs:       []string{"--isolation", "I3"},
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	if _, err := prov.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}); err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	cycle := func() (down int) {
		pid := prov.Client().PID()
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			t.Fatalf("SIGKILL %d: %v", pid, err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for prov.Healthy() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if prov.Healthy() {
			t.Fatalf("provider still healthy after SIGKILL")
		}
		down = settledFDs(t)
		if err := prov.ProbeHealth(ctx); err != nil {
			t.Fatalf("ProbeHealth reconnect: %v", err)
		}
		if _, err := prov.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}); err != nil {
			t.Fatalf("CreateSandbox after reconnect: %v", err)
		}
		return down
	}

	// Warm up once so one-time lazily opened descriptors are excluded from the baseline.
	cycle()
	baseline := settledFDs(t)
	var maxDown int
	for i := 0; i < 8; i++ {
		if d := cycle(); d > maxDown {
			maxDown = d
		}
	}
	after := settledFDs(t)
	if after > baseline {
		t.Fatalf("fd leak across SIGKILL+reconnect cycles: baseline=%d after=%d", baseline, after)
	}
	// A live driver client holds 3 pipe descriptors (stdin/stdout/stderr). While the driver
	// is down, the lost client must have released all of them (including the stdin write
	// end) instead of holding them until a later Close/reconnect.
	if maxDown > baseline-3 {
		t.Fatalf("lost driver client still holds fds before reconnect: baseline=%d down=%d (want <= %d)", baseline, maxDown, baseline-3)
	}
}
