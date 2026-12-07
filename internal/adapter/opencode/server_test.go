package opencode

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func buildFakeOpenCodeBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "fake-opencode")
	cmd := exec.Command("go", "build", "-o", bin, "../../../scripts/fake-opencode")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build fake-opencode: %v\n%s", err, string(out))
	}
	return bin
}

func TestManagedServerEnvHygieneStandaloneIsolationAndTeardown(t *testing.T) {
	bin := buildFakeOpenCodeBinary(t)
	isoRoot := filepath.Join(t.TempDir(), "isolated-agent")

	t.Setenv("TMUX", "/tmp/tmux-leak/default,1,0")
	t.Setenv("TMUX_PANE", "%888")
	t.Setenv("CLAUDECODE", "1")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ms, err := startManagedServer(ctx, serverSpawnSpec{
		Binary:         bin,
		WorkDir:        t.TempDir(),
		IsolatedRoot:   isoRoot,
		StartupTimeout: 5 * time.Second,
		ExtraEnv: map[string]string{
			"TMUX":       "override-attempt",
			"CLAUDECODE": "override-attempt",
		},
	})
	if err != nil {
		t.Fatalf("startManagedServer: %v", err)
	}
	defer ms.Stop(2 * time.Second)

	if ms.PID() <= 0 || ms.Exited() {
		t.Fatalf("expected live server PID, got pid=%d exited=%v", ms.PID(), ms.Exited())
	}

	// Inspect /global/health to verify env hygiene and isolated XDG dirs.
	resp, err := http.Get(ms.URL() + "/global/health")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /global/health: err=%v resp=%v", err, resp)
	}
	defer func() { _ = resp.Body.Close() }()

	var health map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	for _, k := range []string{"tmux", "tmux_pane", "claudecode"} {
		if v, _ := health[k].(string); v != "" {
			t.Fatalf("headless server leaked %s=%q", k, v)
		}
	}
	for _, k := range []string{"home", "xdg_data_home", "xdg_config_home", "xdg_state_home"} {
		v, _ := health[k].(string)
		if !strings.HasPrefix(v, isoRoot) {
			t.Fatalf("standalone %s=%q is not inside isolatedRoot %q", k, v, isoRoot)
		}
	}

	pid := ms.PID()
	ms.Stop(2 * time.Second)
	if !ms.Exited() {
		t.Fatalf("managed server did not exit after Stop")
	}

	// Verify OS process is gone.
	dead := false
	for i := 0; i < 30; i++ {
		if _, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid))); err != nil {
			dead = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !dead {
		t.Fatalf("standalone server PID %d still alive in /proc after Stop", pid)
	}
}
