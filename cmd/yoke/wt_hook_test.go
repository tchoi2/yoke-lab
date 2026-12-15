package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter/native"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

type wtTestProvider struct{}

func (wtTestProvider) Name() string             { return "wt-cli-test" }
func (wtTestProvider) ContextWindow(string) int { return 64000 }
func (wtTestProvider) Generate(_ context.Context, _ provider.GenerateRequest) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}
func (p wtTestProvider) GenerateStream(ctx context.Context, req provider.GenerateRequest, _ provider.StreamCallbacks) (provider.GenerateResult, error) {
	return p.Generate(ctx, req)
}

func runGitCLITest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"LC_ALL=C",
		"LANG=C",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v in %s: %v\n%s", args, dir, err, string(out))
	}
}

func startCLITestDaemon(t *testing.T) (serverURL string, ds *store.DaemonStore, orch *orchestrator.Orchestrator, tmp string) {
	t.Helper()
	tmp = t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Model = "test-model"
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, wtTestProvider{})
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	natAdp, err := native.New(native.Config{
		Store:       ds,
		Provider:    wtTestProvider{},
		BaseConfig:  cfg,
		SessionsDir: filepath.Join(tmp, "sessions"),
	})
	if err != nil {
		t.Fatalf("native.New: %v", err)
	}
	t.Cleanup(func() { _ = natAdp.Close() })

	drv := orchestrator.NewLocalPlacementDriver(ds, tmp, natAdp)
	orch, err = orchestrator.New(orchestrator.Config{
		Store:            ds,
		Driver:           drv,
		SpecIndex:        mgr.SpecIndex(),
		RuntimeIsolation: "I2",
		MemoryRootDir:    filepath.Join(tmp, "mem"),
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	t.Cleanup(func() { orch.Stop() })
	if ok, err := orch.Leader().TryAcquire(time.Now().UTC()); err != nil || !ok {
		t.Fatalf("TryAcquire: ok=%v err=%v", ok, err)
	}

	srv := api.NewServer(mgr, "")
	srv.SetOrchestrator(orch)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")
	return ts.URL, ds, orch, tmp
}

func makeCLITestWorktree(t *testing.T, baseDir, name, branch string) string {
	t.Helper()
	repoDir := filepath.Join(baseDir, "repo-"+name)
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitCLITest(t, repoDir, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCLITest(t, repoDir, "add", ".")
	runGitCLITest(t, repoDir, "commit", "-q", "-m", "init")
	wtDir := filepath.Join(baseDir, "wt-"+name)
	runGitCLITest(t, repoDir, "worktree", "add", "-q", "-b", branch, wtDir)
	return wtDir
}

func TestTmuxSanitizationHelpers(t *testing.T) {
	if got := sanitizeTmuxWindowName("--bad\nname \x1b[31mred\x1b[0m", "agt_1"); strings.HasPrefix(got, "-") || strings.ContainsAny(got, "\n\r\x1b") {
		t.Fatalf("unsafe window name: %q", got)
	}
	if got := sanitizeTmuxWindowName("   ", "agt_fallback"); got != "agt_fallback" {
		t.Fatalf("expected fallback agt_fallback, got %q", got)
	}
	for _, bad := range []string{"", "-flag", "a:b", "a.b", "a\nb"} {
		if err := validateTmuxSessionName(bad); err == nil {
			t.Fatalf("expected validateTmuxSessionName(%q) error", bad)
		}
	}
	if err := validateTmuxSessionName("my-work_1"); err != nil {
		t.Fatalf("unexpected error for valid session name: %v", err)
	}
}

func TestCLISpawnWorktreeAndWindowOutsideTmux(t *testing.T) {
	_, ds, _, tmp := startCLITestDaemon(t)
	wtDir := makeCLITestWorktree(t, tmp, "outside", "feat/outside")
	plainDir := filepath.Join(tmp, "plain")
	if err := os.MkdirAll(plainDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Ensure outside tmux.
	t.Setenv("TMUX", "")
	t.Setenv("TMUX_PANE", "")

	// 1. --worktree rejects non-worktree path.
	if _, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "spawn", "--spec", "worker", "--worktree", plainDir})
	}); err == nil {
		t.Fatal("expected error when spawning with non-worktree path")
	}

	// 2. Conflicting --worktree and --work-dir rejected.
	if _, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "spawn", "--spec", "worker", "--worktree", wtDir, "--work-dir", plainDir})
	}); err == nil {
		t.Fatal("expected error for conflicting --worktree and --work-dir")
	}

	// 3. --worktree + --window outside tmux prints exact `yoke attach <id>` and exits 0 cleanly!
	so, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "spawn", "--spec", "worker", "--name", "wt-out-agent", "--worktree", wtDir, "--window"})
	})
	if err != nil {
		t.Fatalf("spawn --worktree --window outside tmux failed: %v\nout:\n%s", err, so)
	}
	agents, err := ds.ListAgents(store.AgentFilter{})
	if err != nil || len(agents) != 1 {
		t.Fatalf("expected 1 spawned agent, got %+v err=%v", agents, err)
	}
	wantAttach := "yoke attach " + agents[0].ID
	if !strings.Contains(so, wantAttach) {
		t.Fatalf("expected stdout to contain %q, got:\n%s", wantAttach, so)
	}

	// 4. `yoke hook wt-post-create --spawn --window` outside tmux prints ONLY agent ID on stdout
	// and exact `yoke attach <id>` on stderr, exiting 0.
	wtDir2 := makeCLITestWorktree(t, tmp, "outside-hook", "feat/outside-hook")
	hOut, hErr, err := captureStdoutStderr(t, func() error {
		return run([]string{"hook", "wt-post-create", wtDir2, "--spawn", "worker", "--window"})
	})
	if err != nil {
		t.Fatalf("wt-post-create --window outside tmux failed: %v", err)
	}
	hid := strings.TrimSpace(hOut)
	if hid == "" || strings.Contains(hid, "\n") {
		t.Fatalf("expected clean single-line agent ID on stdout, got %q", hOut)
	}
	if !strings.Contains(hErr, "yoke attach "+hid) {
		t.Fatalf("expected stderr to contain exact attach command, got %q", hErr)
	}
}

func TestCLISpawnWindowAndWTHooksInIsolatedTmux(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux binary not installed")
	}

	_, ds, orch, tmp := startCLITestDaemon(t)
	wtDir := makeCLITestWorktree(t, tmp, "tmux-demo", "feat/tmux-demo")
	wtDir2 := makeCLITestWorktree(t, tmp, "tmux-hook", "feat/tmux-hook")

	// Build a lightweight stub binary for YOKE_BIN so `yoke attach <id>` inside the tmux pane
	// stays alive cleanly without needing a TTY/TUI loop in unit tests.
	stubBin := filepath.Join(tmp, "yoke-stub")
	stubScript := "#!/bin/sh\necho \"STUB_ATTACH:$*\"\nsleep 30\n"
	if err := os.WriteFile(stubBin, []byte(stubScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("YOKE_BIN", stubBin)

	// Start a completely isolated throwaway tmux server using TMUX_TMPDIR + unique -L label.
	tmuxTmpDir := t.TempDir()
	t.Setenv("TMUX_TMPDIR", tmuxTmpDir)
	socketLabel := fmt.Sprintf("yokewt%d", time.Now().UnixNano()%1000000)

	runIsoTmux := func(args ...string) string {
		t.Helper()
		full := append([]string{"-f", "/dev/null", "-L", socketLabel}, args...)
		cmd := exec.Command("tmux", full...)
		env := make([]string, 0, len(os.Environ()))
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "TMUX=") || strings.HasPrefix(kv, "TMUX_PANE=") {
				continue
			}
			env = append(env, kv)
		}
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("tmux %v: %v\n%s", args, err, string(out))
		}
		return strings.TrimRight(string(out), "\r\n")
	}
	t.Cleanup(func() {
		cmd := exec.Command("tmux", "-f", "/dev/null", "-L", socketLabel, "kill-server")
		cmd.Env = append(os.Environ(), "TMUX_TMPDIR="+tmuxTmpDir)
		_ = cmd.Run()
	})

	// Create base session "proof" with initial window "base" (index 0) and discover its socket+pid+pane.
	runIsoTmux("new-session", "-d", "-s", "proof", "-n", "base", "sleep", "60")
	info := runIsoTmux("list-panes", "-t", "=proof", "-F", "#{socket_path},#{pid},0\t#{pane_id}")
	parts := strings.SplitN(strings.TrimSpace(info), "\t", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		t.Fatalf("unexpected tmux list-panes output: %q", info)
	}
	t.Setenv("TMUX", parts[0])
	t.Setenv("TMUX_PANE", parts[1])

	// 1. `yoke agents spawn --worktree <wt> --window` inside tmux (detached by default, tmux-chosen index).
	so, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "spawn", "--spec", "worker", "--name", "agent-detached", "--worktree", wtDir, "--window"})
	})
	if err != nil {
		t.Fatalf("spawn --window (detached): %v\nout:\n%s", err, so)
	}
	winList := runIsoTmux("list-windows", "-t", "=proof", "-F", "#{window_index}\t#{window_name}\t#{window_active}")
	if !strings.Contains(winList, "\tagent-detached\t0") {
		t.Fatalf("expected detached window 'agent-detached' (active=0), got:\n%s", winList)
	}
	if !strings.Contains(winList, "\tbase\t1") {
		t.Fatalf("expected original window 'base' to stay active (1), got:\n%s", winList)
	}

	// 2. `yoke agents spawn --worktree <wt> --window --focus` opens focused window (active=1).
	so, _, err = captureStdoutStderr(t, func() error {
		return run([]string{"agents", "spawn", "--spec", "worker", "--name", "agent-focused", "--worktree", wtDir, "--window", "--focus"})
	})
	if err != nil {
		t.Fatalf("spawn --window --focus: %v\nout:\n%s", err, so)
	}
	winList = runIsoTmux("list-windows", "-t", "=proof", "-F", "#{window_index}\t#{window_name}\t#{window_active}")
	if !strings.Contains(winList, "\tagent-focused\t1") {
		t.Fatalf("expected focused window 'agent-focused' (active=1), got:\n%s", winList)
	}

	// 3. `yoke hook wt-post-create <wt2> --spawn worker --window` run TWICE -> identical agent ID, 0 duplicate agents, 0 duplicate windows!
	out1, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"hook", "wt-post-create", wtDir2, "--spawn", "worker", "--window"})
	})
	if err != nil {
		t.Fatalf("wt-post-create #1: %v\nout:\n%s", err, out1)
	}
	agentID1 := strings.TrimSpace(out1)
	if agentID1 == "" || strings.Contains(agentID1, "\n") {
		t.Fatalf("expected single clean agent ID on stdout, got %q", out1)
	}
	windowsAfter1 := strings.Split(strings.TrimSpace(runIsoTmux("list-windows", "-t", "=proof", "-F", "#{window_id}\t#{window_name}\t#{@yoke_agent_id}")), "\n")

	out2, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"hook", "wt-post-create", wtDir2, "--spawn", "worker", "--window"})
	})
	if err != nil {
		t.Fatalf("wt-post-create #2: %v\nout:\n%s", err, out2)
	}
	agentID2 := strings.TrimSpace(out2)
	if agentID2 != agentID1 {
		t.Fatalf("idempotency failed: #1=%q #2=%q", agentID1, agentID2)
	}
	windowsAfter2 := strings.Split(strings.TrimSpace(runIsoTmux("list-windows", "-t", "=proof", "-F", "#{window_id}\t#{window_name}\t#{@yoke_agent_id}")), "\n")
	if len(windowsAfter2) != len(windowsAfter1) {
		t.Fatalf("duplicate tmux window created! before=%d after=%d\n%v", len(windowsAfter1), len(windowsAfter2), windowsAfter2)
	}

	// Verify pane actually ran `<stubBin> attach <agentID1>`.
	var hookWinID string
	for _, line := range windowsAfter2 {
		p := strings.Split(line, "\t")
		if len(p) == 3 && p[2] == agentID1 {
			hookWinID = p[0]
			break
		}
	}
	if hookWinID == "" {
		t.Fatalf("expected tmux window tagged @yoke_agent_id=%s in:\n%v", agentID1, windowsAfter2)
	}
	deadline := time.Now().Add(5 * time.Second)
	var captured string
	for time.Now().Before(deadline) {
		captured = runIsoTmux("capture-pane", "-p", "-t", hookWinID)
		if strings.Contains(captured, "STUB_ATTACH:attach "+agentID1) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(captured, "STUB_ATTACH:attach "+agentID1) {
		t.Fatalf("expected pane to run attach %s, captured:\n%s", agentID1, captured)
	}

	// 4. `yoke hook wt-pre-remove <wt2>`: refuses while active, succeeds after retire, and --force-retire works.
	fence, _ := orch.Leader().Fence()
	if err := ds.TransitionAgentState(fence, agentID1, store.AgentStateActive, "", nil, time.Now().UTC()); err != nil {
		t.Fatalf("TransitionAgentState(active): %v", err)
	}
	_, _, err = captureStdoutStderr(t, func() error {
		return run([]string{"hook", "wt-pre-remove", wtDir2})
	})
	if err == nil || !strings.Contains(err.Error(), agentID1) {
		t.Fatalf("expected wt-pre-remove refusal naming %s, got %v", agentID1, err)
	}

	// Force-retire retires the active agent and exits 0.
	_, _, err = captureStdoutStderr(t, func() error {
		return run([]string{"hook", "wt-pre-remove", wtDir2, "--force-retire"})
	})
	if err != nil {
		t.Fatalf("wt-pre-remove --force-retire failed: %v", err)
	}
	// Now pre-remove without --force-retire exits 0.
	if _, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"hook", "wt-pre-remove", wtDir2})
	}); err != nil {
		t.Fatalf("wt-pre-remove after retire failed: %v", err)
	}

	// 5. Outside tmux ($TMUX unset) with explicit --tmux-session respects TMUX_TMPDIR.
	t.Setenv("TMUX", "")
	t.Setenv("TMUX_PANE", "")
	defTmuxDir := t.TempDir()
	t.Setenv("TMUX_TMPDIR", defTmuxDir)
	t.Cleanup(func() {
		cmd := exec.Command("tmux", "-f", "/dev/null", "kill-server")
		env := make([]string, 0, len(os.Environ()))
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "TMUX=") || strings.HasPrefix(kv, "TMUX_PANE=") {
				continue
			}
			env = append(env, kv)
		}
		cmd.Env = append(env, "TMUX_TMPDIR="+defTmuxDir)
		_ = cmd.Run()
	})
	if _, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "spawn", "--spec", "worker", "--name", "ext-sess-agent", "--worktree", wtDir, "--window", "--tmux-session", "explicit-sess"})
	}); err != nil {
		t.Fatalf("spawn --window --tmux-session outside tmux failed: %v", err)
	}
	chkCmd := exec.Command("tmux", "-f", "/dev/null", "list-windows", "-t", "=explicit-sess", "-F", "#{window_name}")
	chkCmd.Env = append(os.Environ(), "TMUX_TMPDIR="+defTmuxDir)
	chkOut, chkErr := chkCmd.CombinedOutput()
	if chkErr != nil || !strings.Contains(string(chkOut), "ext-sess-agent") {
		t.Fatalf("expected window ext-sess-agent in explicit-sess under TMUX_TMPDIR, got out=%q err=%v", string(chkOut), chkErr)
	}
}

func checkTmuxWindowAuthTokenSecurity(t *testing.T, mutant bool) error {
	t.Helper()
	const sentinelToken = "sentinel-secret-tok-t1-987654321"
	stateDir := t.TempDir()

	t.Setenv("YOKE_AUTH_TOKEN", sentinelToken)
	t.Setenv("YOKE_AUTH_TOKEN_FILE", "")
	t.Setenv("YOKE_SERVER", "")
	t.Setenv("YOKE_SOCKET", "")

	// 1. Remote/TCP server with auth token: token MUST NEVER appear in tmux argv;
	// only YOKE_AUTH_TOKEN_FILE pointing to a 0600 file inside a 0700 dir may be passed.
	remoteArgs, err := buildOpenWindowArgs(tmuxWindowOptions{
		AgentID:                       "agt_t1_remote",
		AgentName:                     "t1-remote",
		ServerURL:                     "http://127.0.0.1:47171",
		DataDir:                       stateDir,
		AuthToken:                     sentinelToken,
		testMutantLeakAuthTokenInArgv: mutant,
	}, "dev", "t1-remote", "agt_t1_remote", "/usr/bin/yoke", "", true)
	if err != nil {
		return fmt.Errorf("buildOpenWindowArgs(remote): %w", err)
	}

	var tokenFilePath string
	for _, a := range remoteArgs {
		if strings.Contains(a, sentinelToken) {
			return fmt.Errorf("SECURITY LEAK: sentinel auth token appeared in tmux argv element %q", a)
		}
		if strings.HasPrefix(a, "YOKE_AUTH_TOKEN=") {
			return fmt.Errorf("SECURITY LEAK: YOKE_AUTH_TOKEN= flag appeared in tmux argv: %q", a)
		}
		if strings.HasPrefix(a, "YOKE_AUTH_TOKEN_FILE=") {
			tokenFilePath = strings.TrimPrefix(a, "YOKE_AUTH_TOKEN_FILE=")
		}
	}
	if tokenFilePath == "" {
		return fmt.Errorf("expected YOKE_AUTH_TOKEN_FILE=<path> in remote tmux argv, got %v", remoteArgs)
	}
	dirInfo, err := os.Stat(filepath.Dir(tokenFilePath))
	if err != nil {
		return fmt.Errorf("stat token dir: %w", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		return fmt.Errorf("token dir mode = %04o, want 0700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(tokenFilePath)
	if err != nil {
		return fmt.Errorf("stat token file: %w", err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		return fmt.Errorf("token file mode = %04o, want 0600", fileInfo.Mode().Perm())
	}
	gotTok, err := config.ReadAuthTokenFile(tokenFilePath)
	if err != nil {
		return fmt.Errorf("ReadAuthTokenFile(%q): %w", tokenFilePath, err)
	}
	if gotTok != sentinelToken {
		return fmt.Errorf("token file content = %q, want %q", gotTok, sentinelToken)
	}

	// 2. Unix-socket attach (no ServerURL): MUST omit both YOKE_AUTH_TOKEN and YOKE_AUTH_TOKEN_FILE
	// completely, even if YOKE_AUTH_TOKEN is present in the caller's environment.
	udsArgs, err := buildOpenWindowArgs(tmuxWindowOptions{
		AgentID:                       "agt_t1_uds",
		AgentName:                     "t1-uds",
		SocketPath:                    filepath.Join(stateDir, "api.sock"),
		DataDir:                       stateDir,
		AuthToken:                     sentinelToken,
		testMutantLeakAuthTokenInArgv: mutant,
	}, "dev", "t1-uds", "agt_t1_uds", "/usr/bin/yoke", "", true)
	if err != nil {
		return fmt.Errorf("buildOpenWindowArgs(uds): %w", err)
	}
	for _, a := range udsArgs {
		if strings.Contains(a, sentinelToken) ||
			strings.HasPrefix(a, "YOKE_AUTH_TOKEN=") ||
			strings.HasPrefix(a, "YOKE_AUTH_TOKEN_FILE=") {
			return fmt.Errorf("Unix-socket tmux argv must omit auth token flags, found %q in %v", a, udsArgs)
		}
	}
	return nil
}

// TestTmuxWindowAuthTokenFileAndNoArgvLeak proves T1:
//   - sentinel auth token never appears anywhere in tmux argv;
//   - remote/TCP attach writes a 0600 YOKE_AUTH_TOKEN_FILE inside a 0700 dir;
//   - Unix-socket attach omits auth token env flags completely;
//   - CLI client rejects a 0644 YOKE_AUTH_TOKEN_FILE and authenticates cleanly with a 0600 one.
//
// Set YOKE_TEST_T1_MUTANT=1 to verify this test FAILS when the mutant leaks YOKE_AUTH_TOKEN into argv.
func TestTmuxWindowAuthTokenFileAndNoArgvLeak(t *testing.T) {
	mutant := os.Getenv("YOKE_TEST_T1_MUTANT") == "1"
	if err := checkTmuxWindowAuthTokenSecurity(t, mutant); err != nil {
		t.Fatal(err)
	}

	// Verify CLI client rejects a 0644 YOKE_AUTH_TOKEN_FILE and authenticates with a 0600 file.
	const wantTok = "bearer-tok-from-0600-file"
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if gotAuth != "Bearer "+wantTok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode([]store.Agent{})
	}))
	defer ts.Close()

	tmp := t.TempDir()
	tokFile := filepath.Join(tmp, "auth.token")
	if err := os.WriteFile(tokFile, []byte(" "+wantTok+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "")
	t.Setenv("YOKE_AUTH_TOKEN_FILE", tokFile)

	// 0644 must be rejected fail-closed!
	if err := run([]string{"agents", "ls"}); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
		t.Fatalf("expected CLI to reject 0644 YOKE_AUTH_TOKEN_FILE, got %v", err)
	}

	// 0600 succeeds and sends Bearer token from file!
	if err := os.Chmod(tokFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "ls"})
	}); err != nil {
		t.Fatalf("expected CLI to succeed with 0600 YOKE_AUTH_TOKEN_FILE, got %v", err)
	}
	if gotAuth != "Bearer "+wantTok {
		t.Fatalf("Authorization header = %q, want %q", gotAuth, "Bearer "+wantTok)
	}
}

// TestTmuxWindowAuthTokenLeakMutantIsCaught proves that putting YOKE_AUTH_TOKEN back into
// tmux argv is immediately caught by checkTmuxWindowAuthTokenSecurity.
func TestTmuxWindowAuthTokenLeakMutantIsCaught(t *testing.T) {
	err := checkTmuxWindowAuthTokenSecurity(t, true)
	if err == nil {
		t.Fatal("expected mutant (leaking YOKE_AUTH_TOKEN into tmux argv) to FAIL security check, but it passed")
	}
	if !strings.Contains(err.Error(), "SECURITY LEAK") {
		t.Fatalf("expected SECURITY LEAK error from mutant, got: %v", err)
	}
}
