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

	"github.com/tchoi2/yoke/internal/adapter"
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

func TestManagedServerAuthSealedIsolationAndTeardown(t *testing.T) {
	bin := buildFakeOpenCodeBinary(t)
	isoRoot := filepath.Join(t.TempDir(), "isolated-agent")

	t.Setenv("TMUX", "/tmp/tmux-leak/default,1,0")
	t.Setenv("TMUX_PANE", "%888")
	t.Setenv("CLAUDECODE", "1")

	compiled, err := CompilePolicy(adapter.PolicyProfile{
		Trimmed:      true,
		SettingsJSON: `{"tool_output":{"shell_bytes":16384}}`,
	})
	if err != nil {
		t.Fatalf("CompilePolicy: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ms, err := startManagedServer(ctx, serverSpawnSpec{
		Binary:         bin,
		IsolatedRoot:   isoRoot,
		ConfigJSON:     compiled.ConfigJSON,
		StartupTimeout: 5 * time.Second,
		ExtraEnv: map[string]string{
			"TMUX":                            "override-attempt",
			"CLAUDECODE":                      "override-attempt",
			"HOME":                            "/escape/attempt",
			"OPENCODE_DISABLE_PROJECT_CONFIG": "false",
			"OPENCODE_SERVER_PASSWORD":        "caller-override-attempt",
		},
	})
	if err != nil {
		t.Fatalf("startManagedServer: %v", err)
	}
	defer ms.Stop(2 * time.Second)

	if ms.PID() <= 0 || ms.Exited() {
		t.Fatalf("expected live server PID, got pid=%d exited=%v", ms.PID(), ms.Exited())
	}
	if len(ms.password) != 64 || ms.password == "caller-override-attempt" {
		t.Fatalf("expected random 64-hex server password, got len=%d", len(ms.password))
	}

	// 1. Unauthenticated /api/info MUST return 401!
	unauthResp, err := http.Get(ms.URL() + "/api/info")
	if err != nil {
		t.Fatalf("unauth GET /api/info: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated on /api/info, got %d", unauthResp.StatusCode)
	}

	// 2. Password MUST NOT appear in cmd.Args!
	for _, arg := range ms.cmd.Args {
		if strings.Contains(arg, ms.password) {
			t.Fatalf("server password leaked in subprocess argv: %v", ms.cmd.Args)
		}
	}

	// 3. Authenticated /api/debug/env verifies env hygiene, isolated XDG_* + cache,
	//    OPENCODE_DISABLE_PROJECT_CONFIG=true, and cmd.Dir inside isolatedRoot!
	req, _ := http.NewRequest(http.MethodGet, ms.URL()+"/api/debug/env", nil)
	req.SetBasicAuth("opencode", ms.password)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/debug/env: err=%v resp=%v", err, resp)
	}
	defer func() { _ = resp.Body.Close() }()

	var dbg map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&dbg); err != nil {
		t.Fatalf("decode debug env: %v", err)
	}
	for _, k := range []string{"tmux", "tmux_pane", "claudecode"} {
		if v, _ := dbg[k].(string); v != "" {
			t.Fatalf("headless server leaked %s=%q", k, v)
		}
	}
	for _, k := range []string{"home", "xdg_data_home", "xdg_config_home", "xdg_state_home", "xdg_cache_home", "cwd"} {
		v, _ := dbg[k].(string)
		if !strings.HasPrefix(v, isoRoot) {
			t.Fatalf("isolated %s=%q is not inside isolatedRoot %q", k, v, isoRoot)
		}
	}
	if v, _ := dbg["opencode_disable_project_config"].(string); v != "true" {
		t.Fatalf("expected OPENCODE_DISABLE_PROJECT_CONFIG=true, got %q", v)
	}
	if auth, _ := dbg["auth_enabled"].(bool); !auth {
		t.Fatalf("expected auth_enabled=true")
	}

	// 4. Verify /api/config returns ONLY yoke's isolated opencode.json.
	c := NewClient(nil)
	entries, err := c.GetConfig(ctx, ms.URL(), ms.password, "")
	if err != nil || len(entries) == 0 {
		t.Fatalf("GetConfig: entries=%+v err=%v", entries, err)
	}
	if !strings.HasPrefix(entries[0].Path, isoRoot) {
		t.Fatalf("config path %q outside isolatedRoot %q", entries[0].Path, isoRoot)
	}

	// 5. Stop tears down process cleanly.
	pid := ms.PID()
	ms.Stop(2 * time.Second)
	if !ms.Exited() {
		t.Fatalf("managed server did not exit after Stop")
	}

	dead := false
	for i := 0; i < 30; i++ {
		if _, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid))); err != nil {
			dead = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !dead {
		t.Fatalf("managed server PID %d still alive in /proc after Stop", pid)
	}
}
