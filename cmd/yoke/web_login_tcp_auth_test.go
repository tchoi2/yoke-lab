package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/web"
)

func startIsolatedWebAndUnixDaemon(t *testing.T, authToken string) (sockPath string, tcpURL string, tmp string) {
	t.Helper()
	tmp = t.TempDir()
	sockDir, err := os.MkdirTemp("", "yoke-cli-web-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.SocketPath = filepath.Join(sockDir, "api.sock")
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.AuthToken = authToken

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, provider.NewRouter(cfg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mgr.Close)

	apiSrv := api.NewServer(mgr, cfg.SocketPath)
	apiSrv.SetAuthToken(cfg.AuthToken)
	if err := apiSrv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = apiSrv.Close() })

	webSrv, err := web.NewServer(cfg, mgr, apiSrv)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(webSrv.Handler())
	t.Cleanup(ts.Close)

	return cfg.SocketPath, ts.URL, tmp
}

func TestWebLoginAndUIAliasMintNonceOverUnixSocket(t *testing.T) {
	sockPath, tcpURL, tmp := startIsolatedWebAndUnixDaemon(t, "")
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg"))
	t.Setenv("YOKE_HOME", filepath.Join(tmp, "data"))
	t.Setenv("YOKE_SOCKET", sockPath)
	t.Setenv("YOKE_SERVER", "")
	t.Setenv("YOKE_AUTH_TOKEN", "")
	t.Setenv("YOKE_AUTH_TOKEN_FILE", "")

	// 1. `yoke web login --no-open --json` and `yoke ui --no-open --json` and `yoke web --no-open --json`
	//    all mint valid single-use login nonces over the Unix socket.
	for _, argv := range [][]string{
		{"web", "login", "--no-open", "--json"},
		{"ui", "--no-open", "--json"},
		{"web", "--no-open", "--json"},
	} {
		out, err := captureStdout(t, func() error {
			return run(argv)
		})
		if err != nil {
			t.Fatalf("run(%v) failed: %v", argv, err)
		}
		var payload struct {
			LoginPath string `json:"login_path"`
			Nonce     string `json:"nonce"`
			TTLSec    int    `json:"ttl_sec"`
		}
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("unmarshal %v output (%q): %v", argv, out, err)
		}
		if !strings.HasPrefix(payload.LoginPath, "/ui/login?nonce=") || len(payload.Nonce) != 64 || payload.TTLSec != 60 {
			t.Fatalf("unexpected login payload for %v: %+v", argv, payload)
		}

		// Consume the minted login URL against the real TCP web server -> sets cookie & authenticates /v1/sessions!
		jar, _ := cookiejar.New(nil)
		browser := &http.Client{Jar: jar}
		resp, err := browser.Get(tcpURL + payload.LoginPath)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: resp=%v err=%v", payload.LoginPath, resp, err)
		}
		htmlBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		reCSRF := regexp.MustCompile(`window\.YOKE_UI_CSRF\s*=\s*"([0-9a-f]+)"`)
		m := reCSRF.FindSubmatch(htmlBytes)
		if len(m) != 2 {
			t.Fatalf("expected CSRF token in Web UI after %v login", argv)
		}

		// Replaying the same nonce MUST return 401.
		replayResp, err := http.Get(tcpURL + payload.LoginPath)
		if err != nil {
			t.Fatal(err)
		}
		_ = replayResp.Body.Close()
		if replayResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("replayed nonce status=%d want 401", replayResp.StatusCode)
		}
	}

	// 2. Agent process running `yoke web login` over Unix socket MUST be refused (403).
	t.Run("agent_process_refused", func(t *testing.T) {
		agTok := agentproc.GenerateToken()
		agentproc.RegisterToken(agTok, "agt-test-cli-web")
		t.Cleanup(func() { agentproc.UnregisterToken(agTok) })
		t.Setenv(agentproc.EnvAgentProcess, "1")
		t.Setenv(agentproc.EnvAgentToken, agTok)

		err := run([]string{"web", "login", "--no-open"})
		if err == nil {
			t.Fatal("expected agent process running `yoke web login` to be refused")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "forbidden") && !strings.Contains(strings.ToLower(err.Error()), "agent") {
			t.Fatalf("unexpected error for agent `yoke web login`: %v", err)
		}
	})
}

func TestCLIOverTCPRequiresTokenWithActionableErrors(t *testing.T) {
	const secret = "cli-tcp-secret-123"
	sockPath, tcpURL, tmp := startIsolatedWebAndUnixDaemon(t, secret)
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg"))
	t.Setenv("YOKE_HOME", filepath.Join(tmp, "data"))
	t.Setenv("YOKE_SOCKET", sockPath)

	// 1. Missing token with `--server http://...` -> fails closed with actionable setup instructions.
	t.Run("missing_token_fails_with_hint", func(t *testing.T) {
		t.Setenv("YOKE_SERVER", "")
		t.Setenv("YOKE_AUTH_TOKEN", "")
		t.Setenv("YOKE_AUTH_TOKEN_FILE", "")

		err := run([]string{"--server", tcpURL, "sessions", "ls"})
		if err == nil {
			t.Fatal("expected error when --server is passed without an auth token")
		}
		msg := err.Error()
		for _, want := range []string{"YOKE_AUTH_TOKEN", "YOKE_AUTH_TOKEN_FILE", "auth_token"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("missing-token error %q should mention %q", msg, want)
			}
		}
	})

	// 2. Wrong token with `--server http://...` -> server returns 401 and CLI surfaces actionable guidance.
	t.Run("wrong_token_401_fails_with_hint", func(t *testing.T) {
		t.Setenv("YOKE_SERVER", "")
		t.Setenv("YOKE_AUTH_TOKEN", "wrong-token")
		t.Setenv("YOKE_AUTH_TOKEN_FILE", "")

		err := run([]string{"--server", tcpURL, "sessions", "ls"})
		if err == nil {
			t.Fatal("expected 401 error when --server is passed with wrong token")
		}
		msg := err.Error()
		for _, want := range []string{"YOKE_AUTH_TOKEN", "YOKE_AUTH_TOKEN_FILE", "auth_token"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("401 error %q should mention %q", msg, want)
			}
		}
	})

	// 3. Valid token via YOKE_AUTH_TOKEN -> succeeds over TCP!
	t.Run("valid_env_token_succeeds", func(t *testing.T) {
		t.Setenv("YOKE_SERVER", "")
		t.Setenv("YOKE_AUTH_TOKEN", secret)
		t.Setenv("YOKE_AUTH_TOKEN_FILE", "")

		if _, err := captureStdout(t, func() error {
			return run([]string{"--server", tcpURL, "sessions", "ls"})
		}); err != nil {
			t.Fatalf("--server with valid YOKE_AUTH_TOKEN failed: %v", err)
		}
	})

	// 4. Valid token via 0600 YOKE_AUTH_TOKEN_FILE -> succeeds over TCP!
	t.Run("valid_token_file_succeeds", func(t *testing.T) {
		tokFile := filepath.Join(tmp, "token")
		if err := os.WriteFile(tokFile, []byte(secret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("YOKE_SERVER", "")
		t.Setenv("YOKE_AUTH_TOKEN", "")
		t.Setenv("YOKE_AUTH_TOKEN_FILE", tokFile)

		if _, err := captureStdout(t, func() error {
			return run([]string{"--server", tcpURL, "sessions", "ls"})
		}); err != nil {
			t.Fatalf("--server with valid YOKE_AUTH_TOKEN_FILE failed: %v", err)
		}
	})

	// 5. Local Unix socket (no --server, no token) still works cleanly!
	t.Run("unix_socket_needs_no_token", func(t *testing.T) {
		t.Setenv("YOKE_SERVER", "")
		t.Setenv("YOKE_AUTH_TOKEN", "")
		t.Setenv("YOKE_AUTH_TOKEN_FILE", "")

		if _, err := captureStdout(t, func() error {
			return run([]string{"sessions", "ls"})
		}); err != nil {
			t.Fatalf("local Unix socket sessions ls failed: %v", err)
		}
	})
}

func TestWebLogoutAllCLIUnixSocketOnly(t *testing.T) {
	const secret = "cli-logout-all-secret"
	sockPath, tcpURL, tmp := startIsolatedWebAndUnixDaemon(t, secret)
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg"))
	t.Setenv("YOKE_HOME", filepath.Join(tmp, "data"))
	t.Setenv("YOKE_SOCKET", sockPath)
	t.Setenv("YOKE_SERVER", "")
	t.Setenv("YOKE_AUTH_TOKEN", "")
	t.Setenv("YOKE_AUTH_TOKEN_FILE", "")

	// Mint and establish two separate browser sessions.
	loginSession := func() *http.Client {
		out, err := captureStdout(t, func() error {
			return run([]string{"web", "login", "--no-open", "--json"})
		})
		if err != nil {
			t.Fatalf("web login failed: %v", err)
		}
		var payload struct {
			LoginPath string `json:"login_path"`
		}
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatal(err)
		}
		jar, _ := cookiejar.New(nil)
		browser := &http.Client{Jar: jar}
		resp, err := browser.Get(tcpURL + payload.LoginPath)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET login URL failed: resp=%v err=%v", resp, err)
		}
		_ = resp.Body.Close()
		return browser
	}

	b1 := loginSession()
	b2 := loginSession()

	checkStatus := func(c *http.Client) int {
		resp, err := c.Get(tcpURL + "/ui/status")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if checkStatus(b1) != http.StatusOK || checkStatus(b2) != http.StatusOK {
		t.Fatalf("expected both browser sessions to be signed in")
	}

	// 1. Missing --all flag is rejected with usage hint.
	if err := run([]string{"web", "logout"}); err == nil || !strings.Contains(err.Error(), "--all") {
		t.Fatalf("expected --all usage error, got %v", err)
	}

	// 2. TCP (--server) MUST be refused even with valid YOKE_AUTH_TOKEN.
	t.Run("tcp_refused", func(t *testing.T) {
		t.Setenv("YOKE_SERVER", "")
		t.Setenv("YOKE_AUTH_TOKEN", secret)
		err := run([]string{"--server", tcpURL, "web", "logout", "--all"})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "unix socket") {
			t.Fatalf("expected Unix-socket-only refusal over TCP, got %v", err)
		}
	})

	// 3. Agent process over Unix socket MUST be refused (403).
	t.Run("agent_refused", func(t *testing.T) {
		agTok := agentproc.GenerateToken()
		agentproc.RegisterToken(agTok, "agt-test-logout-all")
		t.Cleanup(func() { agentproc.UnregisterToken(agTok) })
		t.Setenv(agentproc.EnvAgentProcess, "1")
		t.Setenv(agentproc.EnvAgentToken, agTok)

		err := run([]string{"web", "logout", "--all"})
		if err == nil || (!strings.Contains(strings.ToLower(err.Error()), "forbidden") && !strings.Contains(strings.ToLower(err.Error()), "agent")) {
			t.Fatalf("expected agent refusal, got %v", err)
		}
	})

	// 4. Local Unix socket `yoke web logout --all --json` revokes all active browser sessions!
	out, err := captureStdout(t, func() error {
		return run([]string{"web", "logout", "--all", "--json"})
	})
	if err != nil {
		t.Fatalf("yoke web logout --all --json failed: %v", err)
	}
	var res struct {
		Revoked int64 `json:"revoked"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("unmarshal logout output (%q): %v", out, err)
	}
	if res.Revoked != 2 {
		t.Fatalf("expected 2 revoked sessions, got %d", res.Revoked)
	}
	if code := checkStatus(b1); code != http.StatusUnauthorized {
		t.Fatalf("browser 1 after logout --all = %d, want 401", code)
	}
	if code := checkStatus(b2); code != http.StatusUnauthorized {
		t.Fatalf("browser 2 after logout --all = %d, want 401", code)
	}
}
