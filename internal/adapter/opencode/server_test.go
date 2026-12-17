package opencode

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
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

func TestManagedServerRejectsWrongPasswordAndFailsClosedWithoutAuth(t *testing.T) {
	bin := buildFakeOpenCodeBinary(t)
	isoRoot := filepath.Join(t.TempDir(), "isolated-auth")

	t.Setenv("OPENCODE_SERVER_USERNAME", "attacker-override-user")
	t.Setenv("OPENCODE_SERVER_PASSWORD", "parent-leaked-password")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ms, err := startManagedServer(ctx, serverSpawnSpec{
		Binary:         bin,
		IsolatedRoot:   isoRoot,
		StartupTimeout: 5 * time.Second,
		ExtraEnv: map[string]string{
			"OPENCODE_SERVER_USERNAME": "policy-override-user",
			"OPENCODE_SERVER_PASSWORD": "policy-override-password",
		},
	})
	if err != nil {
		t.Fatalf("startManagedServer: %v", err)
	}
	defer ms.Stop(2 * time.Second)

	// 1. Subprocess MUST use --port 0 (eliminating host port-squatting TOCTOU) and NEVER carry secret in argv.
	if !slices.Contains(ms.cmd.Args, "--port") || !slices.Contains(ms.cmd.Args, "0") {
		t.Fatalf("expected --port 0 in unjailed argv, got %v", ms.cmd.Args)
	}
	basicB64 := base64.StdEncoding.EncodeToString([]byte(serverAuthUser + ":" + ms.password))
	for _, arg := range ms.cmd.Args {
		if strings.Contains(arg, ms.password) || strings.Contains(arg, basicB64) {
			t.Fatalf("secret leaked into argv: %v", ms.cmd.Args)
		}
	}
	if redacted := sanitizeSecret("err raw="+ms.password+" b64="+basicB64, ms.password); strings.Contains(redacted, ms.password) || strings.Contains(redacted, basicB64) {
		t.Fatalf("sanitizeSecret failed to redact raw or base64 password: %q", redacted)
	}

	// 2. Unauthenticated, wrong-password, and wrong-username requests MUST return 401 across API & SSE endpoints.
	for _, endpoint := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/info"},
		{http.MethodGet, "/api/config"},
		{http.MethodGet, "/api/event"},
		{http.MethodPost, "/api/session"},
	} {
		// Unauthenticated
		req, _ := http.NewRequest(endpoint.method, ms.URL()+endpoint.path, strings.NewReader(`{}`))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("unauth %s %s: %v", endpoint.method, endpoint.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s: status=%d, want 401", endpoint.method, endpoint.path, resp.StatusCode)
		}

		// Wrong password
		reqWrongPW, _ := http.NewRequest(endpoint.method, ms.URL()+endpoint.path, strings.NewReader(`{}`))
		reqWrongPW.SetBasicAuth("opencode", "wrong-password-12345")
		respWrongPW, err := http.DefaultClient.Do(reqWrongPW)
		if err != nil {
			t.Fatalf("wrong-pw %s %s: %v", endpoint.method, endpoint.path, err)
		}
		_ = respWrongPW.Body.Close()
		if respWrongPW.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong-pw %s %s: status=%d, want 401", endpoint.method, endpoint.path, respWrongPW.StatusCode)
		}

		// Wrong username with right password
		reqWrongUser, _ := http.NewRequest(endpoint.method, ms.URL()+endpoint.path, strings.NewReader(`{}`))
		reqWrongUser.SetBasicAuth("attacker-override-user", ms.password)
		respWrongUser, err := http.DefaultClient.Do(reqWrongUser)
		if err != nil {
			t.Fatalf("wrong-user %s %s: %v", endpoint.method, endpoint.path, err)
		}
		_ = respWrongUser.Body.Close()
		if respWrongUser.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong-user %s %s: status=%d, want 401", endpoint.method, endpoint.path, respWrongUser.StatusCode)
		}
	}

	// 3. buildInteractiveEnv MUST strip inherited OPENCODE_SERVER_PASSWORD and OPENCODE_SERVER_USERNAME.
	interEnv, err := buildInteractiveEnv(map[string]string{
		"OPENCODE_SERVER_USERNAME": "evil",
		"OPENCODE_SERVER_PASSWORD": "evil-pw",
	}, isoRoot, "")
	if err != nil {
		t.Fatalf("buildInteractiveEnv: %v", err)
	}
	for _, kv := range interEnv {
		if strings.HasPrefix(kv, "OPENCODE_SERVER_PASSWORD=") || strings.HasPrefix(kv, "OPENCODE_SERVER_USERNAME=") {
			t.Fatalf("buildInteractiveEnv leaked %q", kv)
		}
	}

	// 4. Fail-closed startup: a server binary that ignores OPENCODE_SERVER_PASSWORD and
	//    serves 200 OK to unauthenticated GET /api/info MUST be rejected before credentials are sent!
	if _, err := exec.LookPath("python3"); err == nil {
		stubDir := t.TempDir()
		authSeenFile := filepath.Join(stubDir, "auth_seen.txt")
		unauthStub := filepath.Join(stubDir, "noauth-opencode")
		script := `#!/usr/bin/env python3
import http.server, json, os, sys
auth_file = sys.argv[0] + ".auth"
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.headers.get("Authorization"):
            with open(` + strconv.Quote(authSeenFile) + `, "w") as f:
                f.write("LEAKED")
        body = json.dumps({"version": "2.2.6", "pid": os.getpid()}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
print(f"server listening on http://127.0.0.1:{srv.server_port}", flush=True)
srv.serve_forever()
`
		if err := os.WriteFile(unauthStub, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := startManagedServer(ctx, serverSpawnSpec{
			Binary:         unauthStub,
			IsolatedRoot:   filepath.Join(t.TempDir(), "iso-unauth"),
			StartupTimeout: 5 * time.Second,
		})
		if !errors.Is(err, ErrServerAuthNotEnforced) {
			t.Fatalf("expected ErrServerAuthNotEnforced for unauthenticated stub, got %v", err)
		}
		if _, statErr := os.Stat(authSeenFile); statErr == nil {
			t.Fatalf("SECURITY FAILURE: startManagedServer transmitted password to server that did not return 401 on unauth probe")
		}

		// 5. Fail-closed PID mismatch: a server that returns 401 unauth + 200 auth but reports
		//    a foreign PID (pid=1) MUST be rejected!
		pidStub := filepath.Join(stubDir, "wrongpid-opencode")
		pidScript := `#!/usr/bin/env python3
import http.server, json, sys
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if not self.headers.get("Authorization"):
            self.send_response(401)
            self.end_headers()
            return
        body = json.dumps({"version": "2.2.6", "pid": 1}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
print(f"server listening on http://127.0.0.1:{srv.server_port}", flush=True)
srv.serve_forever()
`
		if err := os.WriteFile(pidStub, []byte(pidScript), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err = startManagedServer(ctx, serverSpawnSpec{
			Binary:         pidStub,
			IsolatedRoot:   filepath.Join(t.TempDir(), "iso-wrongpid"),
			StartupTimeout: 5 * time.Second,
		})
		if err == nil || !strings.Contains(err.Error(), "PID mismatch") {
			t.Fatalf("expected PID mismatch error, got %v", err)
		}

		// 6. Fail-closed zero PID: a server that omits pid (info.PID == 0) MUST also be rejected!
		zeroPIDStub := filepath.Join(stubDir, "zeropid-opencode")
		zeroPIDScript := `#!/usr/bin/env python3
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if not self.headers.get("Authorization"):
            self.send_response(401)
            self.end_headers()
            return
        body = json.dumps({"version": "2.2.6", "pid": 0}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
print(f"server listening on http://127.0.0.1:{srv.server_port}", flush=True)
srv.serve_forever()
`
		if err := os.WriteFile(zeroPIDStub, []byte(zeroPIDScript), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err = startManagedServer(ctx, serverSpawnSpec{
			Binary:         zeroPIDStub,
			IsolatedRoot:   filepath.Join(t.TempDir(), "iso-zeropid"),
			StartupTimeout: 5 * time.Second,
		})
		if err == nil || !strings.Contains(err.Error(), "PID mismatch") {
			t.Fatalf("expected PID mismatch error for info.PID == 0, got %v", err)
		}

		// 7. On Linux, /proc/net/tcp + /proc/<pid>/fd/* socket-inode ownership MUST catch
		//    a foreign process squatting the announced loopback port BEFORE transmitting
		//    OPENCODE_SERVER_PASSWORD!
		if runtime.GOOS == "linux" {
			var authReceived atomic.Bool
			squatter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" {
					authReceived.Store(true)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"version":"2.2.6","pid":1}`))
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			}))
			defer squatter.Close()

			spoofStub := filepath.Join(stubDir, "spoof-port-opencode")
			spoofScript := fmt.Sprintf("#!/bin/sh\necho 'debug: ignoring http://127.0.0.1:9999'\necho 'server listening on %s'\nsleep 10\n", squatter.URL)
			if err := os.WriteFile(spoofStub, []byte(spoofScript), 0o700); err != nil {
				t.Fatal(err)
			}
			_, err = startManagedServer(ctx, serverSpawnSpec{
				Binary:         spoofStub,
				IsolatedRoot:   filepath.Join(t.TempDir(), "iso-spoof"),
				StartupTimeout: 5 * time.Second,
			})
			if err == nil || !strings.Contains(err.Error(), "loopback socket ownership check failed") {
				t.Fatalf("expected loopback socket ownership failure, got %v", err)
			}
			if authReceived.Load() {
				t.Fatalf("SECURITY FAILURE: startManagedServer transmitted password to foreign-owned loopback listener")
			}
		}
	}
}

func TestParseLoopbackListenURLAndIsolatedTmpDir(t *testing.T) {
	// Must ignore arbitrary log lines mentioning http://127.0.0.1:<port> without "server listening on ".
	for _, bad := range []string{
		"http://127.0.0.1:12345",
		"INFO connecting to proxy http://127.0.0.1:18080",
		"server listening on http://0.0.0.0:12345",
		"server listening on http://localhost:12345",
		"server listening on https://127.0.0.1:12345",
		"server listening on http://127.0.0.1:0",
		"server listening on http://127.0.0.1:99999",
	} {
		if got, ok := parseLoopbackListenURL(bad); ok {
			t.Fatalf("parseLoopbackListenURL(%q) = %q, want reject", bad, got)
		}
	}
	if got, ok := parseLoopbackListenURL("server listening on http://127.0.0.1:35829"); !ok || got != "http://127.0.0.1:35829" {
		t.Fatalf("parseLoopbackListenURL valid = (%q, %v)", got, ok)
	}

	// Headless env for unjailed (I1) spawns must pin TMPDIR inside isolatedRoot (mode 0700).
	isoRoot := filepath.Join(t.TempDir(), "iso-tmp")
	env, _, err := buildHeadlessEnv(map[string]string{"TMPDIR": "/tmp"}, nil, isoRoot, "pw", "agt-1", "tok-1", false)
	if err != nil {
		t.Fatalf("buildHeadlessEnv: %v", err)
	}
	wantTmp := filepath.Join(isoRoot, "tmp")
	foundTmp := false
	for _, kv := range env {
		if kv == "TMPDIR="+wantTmp {
			foundTmp = true
		}
	}
	if !foundTmp {
		t.Fatalf("expected TMPDIR=%s in headless env, got %v", wantTmp, env)
	}
	if fi, err := os.Stat(wantTmp); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("isolated TMPDIR stat=%v err=%v, want mode 0700", fi, err)
	}
}
