package sandboxdriver_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func openFDCount(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("/proc/self/fd unavailable: %v", err)
	}
	return len(ents)
}

func settledOpenFDs(t *testing.T) int {
	t.Helper()
	prev, stable := -1, 0
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		n := openFDCount(t)
		if n == prev {
			if stable++; stable >= 5 {
				return n
			}
		} else {
			prev, stable = n, 0
		}
		time.Sleep(30 * time.Millisecond)
	}
	return prev
}

// TestClientReleasesPipesOnDriverSIGKILLWithoutClose proves a client whose driver process
// was SIGKILLed holds no pipe descriptors even before anyone calls Close (the provider
// only closes the lost client on a later reconnect, which may be arbitrarily far away).
func TestClientReleasesPipesOnDriverSIGKILLWithoutClose(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires /proc/self/fd")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	bin := filepath.Join(t.TempDir(), "yoke-fake-sandbox-driver")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/yoke-fake-sandbox-driver").CombinedOutput(); err != nil {
		t.Fatalf("build fake driver: %v\n%s", err, string(out))
	}

	before := settledOpenFDs(t)
	for i := 0; i < 5; i++ {
		cli, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{Command: bin, Args: []string{"--isolation", "I3"}, DisableKeepalive: true})
		if err != nil {
			t.Fatalf("StartClient: %v", err)
		}
		if _, err := cli.Handshake(ctx); err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if err := syscall.Kill(cli.PID(), syscall.SIGKILL); err != nil {
			t.Fatalf("SIGKILL: %v", err)
		}
		select {
		case <-cli.Lost():
		case <-time.After(5 * time.Second):
			t.Fatalf("client never observed driver loss")
		}
		// Deliberately NOT calling cli.Close(): the lost client must already be fd-free.
		if got := settledOpenFDs(t); got > before {
			t.Fatalf("cycle %d: lost client still holds %d fd(s) without Close (before=%d got=%d)", i, got-before, before, got)
		}
		_ = cli.Close()
	}
}
