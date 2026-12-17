//go:build linux

package bwrap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

// TestLauncherEnvOmitsDaemonSecretsRealKernel launches a real I2 jail while the daemon
// environment holds secret canaries and proves the systemd-run / bwrap launcher
// process (cmd.Env and the kernel's /proc/<pid>/environ) never received them, while
// the launch itself still works with the minimal environment.
func TestLauncherEnvOmitsDaemonSecretsRealKernel(t *testing.T) {
	const canary = "canary-daemon-secret-7f3a91c2d8e04b65"
	t.Setenv("FOO_SECRET", canary)
	t.Setenv("ANTHROPIC_API_KEY", canary)
	t.Setenv("AWS_SECRET_ACCESS_KEY", canary)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	prov := NewProvider()
	if pr := prov.Prerequisites(ctx); !pr.Supported {
		if os.Getenv("YOKE_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatalf("missing I2 prereqs: %s", pr.Detail)
		}
		t.Skip(pr.Detail)
	}

	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	home := filepath.Join(root, "home")
	for _, d := range []string{ws, home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	spec := sandbox.LaunchSpec{
		WorkDir:      ws,
		HomeDir:      home,
		PrivateTmp:   true,
		MinIsolation: "I2",
		Network:      sandbox.NetworkSpec{BlockDirectEgress: true, BlockHostLoopback: true},
		Seccomp:      sandbox.SeccompSpec{Enabled: true, ExpectedFilterCount: 1},
		Env:          map[string]string{"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home},
	}
	h, err := prov.Launch(ctx, spec, []string{"/bin/sh", "-c", "sleep 30"})
	if err != nil {
		t.Fatalf("Launch with minimal launcher env failed: %v", err)
	}
	t.Cleanup(func() { _ = h.Terminate(context.Background()) })
	bh, ok := h.(*bwrapHandle)
	if !ok || bh.cmd == nil || bh.cmd.Process == nil {
		t.Fatalf("unexpected handle %T", h)
	}

	if bh.cmd.Env == nil {
		t.Fatal("launcher cmd.Env is nil: the child would inherit the full daemon environment")
	}
	for _, kv := range bh.cmd.Env {
		if strings.Contains(kv, canary) || strings.HasPrefix(kv, "FOO_SECRET=") {
			t.Fatalf("launcher cmd.Env carries a daemon secret: %q", strings.SplitN(kv, "=", 2)[0])
		}
	}

	// Kernel view: the launcher's and the jail init's /proc/<pid>/environ. Each is
	// either unreadable with an explicit permission-class errno, or readable and
	// canary-free. Nothing is skipped silently.
	for name, pid := range map[string]int{"launcher": bh.cmd.Process.Pid, "jail-init": bh.childPID} {
		b, rerr := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
		switch {
		case rerr == nil:
			if strings.Contains(string(b), canary) || strings.Contains(string(b), "FOO_SECRET=") {
				t.Errorf("%s (pid %d) /proc/<pid>/environ holds a daemon secret", name, pid)
			}
			t.Logf("%s pid %d environ readable and canary-free (%d bytes)", name, pid, len(b))
		case errors.Is(rerr, syscall.EACCES) || errors.Is(rerr, syscall.EPERM) || errors.Is(rerr, syscall.ENOENT) || errors.Is(rerr, syscall.ESRCH):
			t.Logf("%s pid %d environ unreadable: %v", name, pid, rerr)
		default:
			t.Errorf("%s pid %d environ read failed unexpectedly: %v", name, pid, rerr)
		}
	}
}
