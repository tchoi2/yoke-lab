package viewprofile

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
)

func buildTestYokeBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "yoke")
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/yoke")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("go build cmd/yoke failed: %v\n%s", err, out.String())
	}
	return bin
}

func makeIsolatedSocketPath(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "s")
	if len(filepath.Join(dir, name)) < 95 {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		return filepath.Join(dir, name)
	}
	shortDir, err := os.MkdirTemp("/tmp", "yoke-vp-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
	return filepath.Join(shortDir, name)
}

func isolatedTmuxEnv(tmpHome string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "TMUX", "TMUX_PANE", "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "YOKE_HOME", "YOKE_CONFIG", "YOKE_SOCKET", "YOKE_SERVER", "YOKE_AUTH_TOKEN", "YOKE_AUTH_TOKEN_FILE":
			continue
		default:
			env = append(env, kv)
		}
	}
	env = append(env,
		"HOME="+tmpHome,
		"XDG_CONFIG_HOME="+filepath.Join(tmpHome, "config"),
		"XDG_DATA_HOME="+filepath.Join(tmpHome, "data"),
		"YOKE_HOME="+filepath.Join(tmpHome, "yoke-home"),
		"YOKE_AUTH_TOKEN=test-viewprofile-token",
		"SHELL=/bin/sh",
	)
	return env
}

func runThrowawayTmux(t *testing.T, sock string, env []string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	full := append([]string{"-f", "/dev/null", "-S", sock}, args...)
	cmd := exec.CommandContext(ctx, "tmux", full...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("tmux %v failed: %v (stderr=%s)", full, err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimRight(stdout.String(), "\r\n")
}

func waitForPaneOutput(t *testing.T, sock string, env []string, paneID string, wantSubstrings ...string) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		cmd := exec.CommandContext(ctx, "tmux", "-f", "/dev/null", "-S", sock, "capture-pane", "-p", "-J", "-S", "-", "-t", paneID)
		cmd.Env = env
		out, err := cmd.Output()
		cancel()
		if err == nil {
			last = string(out)
			allOK := true
			for _, sub := range wantSubstrings {
				if !strings.Contains(last, sub) {
					allOK = false
					break
				}
			}
			if allOK {
				return last
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for pane %s to contain %q; last capture:\n%s", paneID, wantSubstrings, last)
	return last
}

func TestLiveThrowawayTmuxSupervisorViewProfile(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux binary not installed")
	}

	yokeBin := buildTestYokeBinary(t)
	ts, cli, mgr, ds := newTestC5Server(t)
	ctx := context.Background()

	workDir := filepath.Join(t.TempDir(), "svc-alpha")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Register a real managed lead agent + child worker + tag + task + parked message via C5.
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "sup-lead",
		Title: "Supervisor Lead",
		Kind:  store.KindStandard,
		Cwd:   workDir,
	}, false); err != nil {
		t.Fatalf("CreateSession sup-lead: %v", err)
	}
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:              "sup-worker-1",
		Title:           "Telemetry Worker",
		Kind:            store.KindWorker,
		ParentSessionID: "sup-lead",
		Cwd:             workDir,
		InitialPrompt:   "audit metrics pipeline",
	}, false); err != nil {
		t.Fatalf("CreateSession sup-worker-1: %v", err)
	}
	if err := cli.AddAgentTag(ctx, "sup-lead", "ops/supervisor", "Supervisor view proof"); err != nil {
		t.Fatalf("AddAgentTag: %v", err)
	}
	if err := cli.Submit(ctx, "sup-lead", store.DeliveryPark, "cli", "live supervisor heartbeat ready"); err != nil {
		t.Fatalf("Submit park: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if err := ds.UpsertTask(store.Task{
		ID:        "tsk-sup-1",
		AgentID:   "sup-lead",
		SessionID: "sup-lead",
		Prompt:    "supervise telemetry worker rollout",
		Status:    store.TaskStatusRunning,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertTask: %v", err)
	}

	idx, err := NewIndex("")
	if err != nil {
		t.Fatalf("NewIndex: %v", err)
	}
	supEntry, err := idx.Resolve("supervisor")
	if err != nil {
		t.Fatalf("Resolve(supervisor): %v", err)
	}

	target, err := ResolveTarget(ctx, cli, "agent:sup-lead", ResolveOptions{
		ServerURL: ts.URL,
	})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}

	plan, err := Render(supEntry, target, RenderOptions{
		YokeBin:     yokeBin,
		SessionName: "vp-supervisor-proof",
		ServerURL:   ts.URL,
		ShellBin:    "/bin/sh",
	})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	tmuxSock := makeIsolatedSocketPath(t, "tmux.sock")
	isoHome := t.TempDir()
	isoEnv := isolatedTmuxEnv(isoHome)

	renderer := TmuxRenderer{
		SocketPath: tmuxSock,
		ConfigFile: "/dev/null",
		Width:      200,
		Height:     60,
		Env:        isoEnv,
	}
	t.Cleanup(func() {
		killCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = renderer.KillServer(killCtx)
	})

	opened, err := renderer.Open(ctx, plan)
	if err != nil {
		t.Fatalf("TmuxRenderer.Open: %v", err)
	}
	if len(opened.Panes) != 5 {
		t.Fatalf("expected 5 supervisor panes, got %d (%+v)", len(opened.Panes), opened.Panes)
	}

	paneByID := make(map[string]TmuxPaneResult, len(opened.Panes))
	for _, p := range opened.Panes {
		paneByID[p.ID] = p
	}

	// Capture live C5 output from every rendered C5/attach pane before asserting list-panes.
	attachCap := waitForPaneOutput(t, tmuxSock, isoEnv, paneByID["agent"].PaneID, "sup-lead", "Supervisor Lead", "live supervisor heartbeat ready")
	treeCap := waitForPaneOutput(t, tmuxSock, isoEnv, paneByID["tree"].PaneID, "sup-lead", "sup-worker-1")
	inspectCap := waitForPaneOutput(t, tmuxSock, isoEnv, paneByID["inspect"].PaneID, "Agent:   sup-lead", "ops/supervisor")
	tasksCap := waitForPaneOutput(t, tmuxSock, isoEnv, paneByID["tasks"].PaneID, "tsk-sup-1", "supervise telemetry worker rollout")
	shellCap := runThrowawayTmux(t, tmuxSock, isoEnv, "capture-pane", "-p", "-J", "-S", "-", "-t", paneByID["shell"].PaneID)

	// Query and assert list-panes metadata on the throwaway tmux server.
	paneList := runThrowawayTmux(t, tmuxSock, isoEnv,
		"list-panes", "-a", "-F",
		"#{session_name} #{window_name} #{pane_index} #{pane_title} #{pane_current_path} #{pane_current_command}",
	)
	t.Logf("throwaway tmux list-panes:\n%s", paneList)

	lines := strings.Split(strings.TrimSpace(paneList), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 pane lines in list-panes, got %d:\n%s", len(lines), paneList)
	}

	wantTitles := []string{
		"agent:sup-lead",
		"tree:sup-lead",
		"inspect:sup-lead",
		"tasks:sup-lead",
		"shell:svc-alpha",
	}
	for _, wantTitle := range wantTitles {
		if !strings.Contains(paneList, wantTitle) {
			t.Fatalf("list-panes missing expected title %q:\n%s", wantTitle, paneList)
		}
	}
	for i, ln := range lines {
		if !strings.Contains(ln, "vp-supervisor-proof") {
			t.Fatalf("pane line %d missing session name: %q", i, ln)
		}
		if !strings.Contains(ln, workDir) {
			t.Fatalf("pane line %d missing workDir %q: %q", i, workDir, ln)
		}
		if i < 4 && !strings.HasSuffix(ln, " yoke") {
			t.Fatalf("pane line %d expected command yoke: %q", i, ln)
		}
		if i == 4 && !strings.HasSuffix(ln, " sh") {
			t.Fatalf("pane line %d expected command sh: %q", i, ln)
		}
	}

	t.Logf("--- capture-pane [agent (%s)] ---\n%s", paneByID["agent"].PaneID, strings.TrimSpace(attachCap))
	t.Logf("--- capture-pane [tree (%s)] ---\n%s", paneByID["tree"].PaneID, strings.TrimSpace(treeCap))
	t.Logf("--- capture-pane [inspect (%s)] ---\n%s", paneByID["inspect"].PaneID, strings.TrimSpace(inspectCap))
	t.Logf("--- capture-pane [tasks (%s)] ---\n%s", paneByID["tasks"].PaneID, strings.TrimSpace(tasksCap))
	t.Logf("--- capture-pane [shell (%s)] ---\n%s", paneByID["shell"].PaneID, strings.TrimSpace(shellCap))
}

func TestLiveThrowawayTmuxCLIViewOpenEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux binary not installed")
	}

	yokeBin := buildTestYokeBinary(t)
	ts, _, mgr, _ := newTestC5Server(t)

	workDir := filepath.Join(t.TempDir(), "ui-app")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "ui-dev",
		Title: "UI Dev Agent",
		Kind:  store.KindStandard,
		Cwd:   workDir,
	}, false); err != nil {
		t.Fatalf("CreateSession ui-dev: %v", err)
	}

	tmuxSock := makeIsolatedSocketPath(t, "tmux-cli.sock")
	isoHome := t.TempDir()
	isoEnv := isolatedTmuxEnv(isoHome)

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "tmux", "-f", "/dev/null", "-S", tmuxSock, "kill-server")
		cmd.Env = isoEnv
		_ = cmd.Run()
	})

	// Launch via the compiled `yoke view open` CLI against the throwaway tmux socket.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cliCmd := exec.CommandContext(ctx, yokeBin,
		"view", "open", "ui", "agent:ui-dev",
		"--tmux-socket", tmuxSock,
		"--session", "vp-cli-ui",
		"--server", ts.URL,
	)
	cliCmd.Env = isoEnv
	var cliOut bytes.Buffer
	cliCmd.Stdout = &cliOut
	cliCmd.Stderr = &cliOut
	if err := cliCmd.Run(); err != nil {
		t.Fatalf("yoke view open failed: %v\n%s", err, cliOut.String())
	}
	t.Logf("yoke view open stdout:\n%s", cliOut.String())

	paneList := runThrowawayTmux(t, tmuxSock, isoEnv,
		"list-panes", "-a", "-F",
		"#{session_name} #{window_name} #{pane_index} #{pane_title} #{pane_current_path} #{pane_current_command}",
	)
	lines := strings.Split(strings.TrimSpace(paneList), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 ui panes, got %d:\n%s", len(lines), paneList)
	}
	for _, want := range []string{"vp-cli-ui", "agent:ui-dev", "events:ui-dev", "shell:ui-app", workDir} {
		if !strings.Contains(paneList, want) {
			t.Fatalf("CLI tmux list-panes missing %q:\n%s", want, paneList)
		}
	}

	// Verify the events pane rendered live C5 session events header.
	eventsCap := waitForPaneOutput(t, tmuxSock, isoEnv, "vp-cli-ui:0.1", "sessions.events", "session=ui-dev")
	t.Logf("CLI ui events pane capture:\n%s", strings.TrimSpace(eventsCap))

	// Verify agentless `--agent none` CLI open on a second window in the same throwaway tmux server.
	cliAgentless := exec.CommandContext(ctx, yokeBin,
		"view", "open", "ui", "ws:"+workDir,
		"--agent", "none",
		"--tmux-socket", tmuxSock,
		"--session", "vp-cli-ui",
		"--server", ts.URL,
	)
	cliAgentless.Env = isoEnv
	var agentlessOut bytes.Buffer
	cliAgentless.Stdout = &agentlessOut
	cliAgentless.Stderr = &agentlessOut
	if err := cliAgentless.Run(); err != nil {
		t.Fatalf("yoke view open --agent none failed: %v\n%s", err, agentlessOut.String())
	}
	allPanes := runThrowawayTmux(t, tmuxSock, isoEnv, "list-panes", "-a", "-F", "#{session_name} #{window_index} #{pane_title}")
	// 3 panes in window 0 + 2 panes in window 1 (attach pane skipped when --agent none) = 5 total.
	if got := len(strings.Split(strings.TrimSpace(allPanes), "\n")); got != 5 {
		t.Fatalf("expected 5 total panes across 2 windows (3 + 2 agentless), got %d:\n%s", got, allPanes)
	}
	_ = fmt.Sprintf("%s", allPanes)
}

func TestLiveThrowawayTmuxOverUnixSocketC5(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux binary not installed")
	}

	yokeBin := buildTestYokeBinary(t)
	tmp := t.TempDir()
	t.Setenv("YOKE_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	apiSock := makeIsolatedSocketPath(t, "api.sock")

	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, testNoopProv{})
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	srv := api.NewServer(mgr, apiSock)
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	workDir := filepath.Join(t.TempDir(), "infra-uds")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "uds-ops",
		Title: "UDS Ops Agent",
		Kind:  store.KindStandard,
		Cwd:   workDir,
	}, false); err != nil {
		t.Fatalf("CreateSession uds-ops: %v", err)
	}

	tmuxSock := makeIsolatedSocketPath(t, "tmux-uds.sock")
	isoEnv := isolatedTmuxEnv(t.TempDir())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "tmux", "-f", "/dev/null", "-S", tmuxSock, "kill-server")
		cmd.Env = isoEnv
		_ = cmd.Run()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cliCmd := exec.CommandContext(ctx, yokeBin,
		"view", "open", "infra", "agent:uds-ops",
		"--tmux-socket", tmuxSock,
		"--session", "vp-uds-infra",
		"--socket", apiSock,
	)
	cliCmd.Env = isoEnv
	var out bytes.Buffer
	cliCmd.Stdout = &out
	cliCmd.Stderr = &out
	if err := cliCmd.Run(); err != nil {
		t.Fatalf("yoke view open over UDS failed: %v\n%s", err, out.String())
	}

	treeCap := waitForPaneOutput(t, tmuxSock, isoEnv, "vp-uds-infra:0.1", "uds-ops", "UDS Ops Agent")
	t.Logf("UDS infra tree pane capture:\n%s", strings.TrimSpace(treeCap))
}

func TestTmuxRendererNewWindowUsesTrailingColonTarget(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "tmux-args.log")
	fakeTmux := filepath.Join(t.TempDir(), "fake-tmux")
	script := fmt.Sprintf(`#!/bin/sh
echo "$*" >> %q
for arg in "$@"; do
  case "$arg" in
    has-session) exit 0 ;;
    new-window) printf '%%s %%s %%s\n' '%%11' '@9' 'my-sess'; exit 0 ;;
  esac
done
exit 0
`, logPath)
	if err := os.WriteFile(fakeTmux, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake tmux: %v", err)
	}
	renderer := TmuxRenderer{
		TmuxBin:    fakeTmux,
		SocketPath: filepath.Join(t.TempDir(), "unused.sock"),
	}
	plan := RenderPlan{
		SessionName: "my-sess",
		WindowName:  "win-a",
		Layout:      LayoutMainVertical,
		Panes: []PlannedPane{
			{ID: "main", Kind: PaneKindShell, Title: "Main", Cwd: t.TempDir(), Argv: []string{"/bin/sh"}},
		},
	}
	res, err := renderer.Open(context.Background(), plan)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if res.WindowID != "@9" {
		t.Fatalf("WindowID = %q, want @9", res.WindowID)
	}
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read tmux args log: %v", err)
	}
	if !strings.Contains(string(rawLog), "new-window -d -t =my-sess: -n win-a") {
		t.Fatalf("expected new-window to target =my-sess: (next free window index), got:\n%s", string(rawLog))
	}
}

func TestLiveThrowawayTmuxMultipleViewOpenInSameSession(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux binary not installed")
	}

	tmuxSock := makeIsolatedSocketPath(t, "tmux-multi.sock")
	isoEnv := isolatedTmuxEnv(t.TempDir())
	renderer := TmuxRenderer{
		SocketPath: tmuxSock,
		ConfigFile: "/dev/null",
		Env:        isoEnv,
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = renderer.KillServer(ctx)
	})

	workDir := t.TempDir()
	ctx := context.Background()

	// Pre-create the session with an existing window so every subsequent Open takes the new-window path,
	// and open 3 consecutive views into the exact same session.
	seenWinIDs := make(map[string]bool)
	for i := 1; i <= 3; i++ {
		plan := RenderPlan{
			SessionName: "shared-views",
			WindowName:  fmt.Sprintf("view-%d", i),
			Layout:      LayoutEvenHorizontal,
			Panes: []PlannedPane{
				{ID: "p1", Kind: PaneKindShell, Title: fmt.Sprintf("Pane %d", i), Cwd: workDir, Argv: []string{"/bin/sh", "-c", "sleep 30"}},
			},
		}
		res, err := renderer.Open(ctx, plan)
		if err != nil {
			t.Fatalf("consecutive Open #%d into same session failed: %v", i, err)
		}
		if res.WindowID == "" {
			t.Fatalf("Open #%d returned empty WindowID", i)
		}
		if seenWinIDs[res.WindowID] {
			t.Fatalf("Open #%d collided on WindowID %q (seen=%v)", i, res.WindowID, seenWinIDs)
		}
		seenWinIDs[res.WindowID] = true
	}

	winList := runThrowawayTmux(t, tmuxSock, isoEnv, "list-windows", "-t", "=shared-views", "-F", "#{window_index}:#{window_id}:#{window_name}")
	lines := strings.Split(strings.TrimSpace(winList), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 windows in shared-views, got %d:\n%s", len(lines), winList)
	}
}
