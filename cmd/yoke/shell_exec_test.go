package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox/remote"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func TestParseAgentExecArgs(t *testing.T) {
	cases := []struct {
		name       string
		args       []string
		wantTarget string
		wantRaw    bool
		wantJSON   bool
		wantCwd    string
		wantCmd    []string
	}{
		{
			name:       "target flags double-dash multi-arg",
			args:       []string{"my-agent", "--raw", "--cwd", "sub", "--", "ls", "-la", "--color=always"},
			wantTarget: "my-agent",
			wantRaw:    true,
			wantCwd:    "sub",
			wantCmd:    []string{"ls", "-la", "--color=always"},
		},
		{
			name:       "flags before target double-dash single string",
			args:       []string{"--json", "--timeout=30s", "agt_123", "--", "echo hi && ls"},
			wantTarget: "agt_123",
			wantJSON:   true,
			wantCmd:    []string{"echo hi && ls"},
		},
		{
			name:       "no double-dash with command flags",
			args:       []string{"my-agent", "ls", "-la"},
			wantTarget: "my-agent",
			wantCmd:    []string{"ls", "-la"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, opts, cmdArgs, err := parseAgentExecArgs(tc.args)
			if err != nil {
				t.Fatalf("parseAgentExecArgs(%v): %v", tc.args, err)
			}
			if target != tc.wantTarget || opts.raw != tc.wantRaw || opts.asJSON != tc.wantJSON || opts.cwd != tc.wantCwd {
				t.Fatalf("got target=%q opts=%+v", target, opts)
			}
			if !reflect.DeepEqual(cmdArgs, tc.wantCmd) {
				t.Fatalf("cmdArgs=%v, want %v", cmdArgs, tc.wantCmd)
			}
		})
	}
}

func setupShellExecCLITestDaemon(t *testing.T) (*api.Client, *orchestrator.Orchestrator, string, func()) {
	t.Helper()
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.SocketPath = filepath.Join(tmp, "api.sock")
	cfg.Normalize()

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	prov := provider.NewRouter(cfg)
	mgr, err := sessionmanager.New(cfg, ds, prov)
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	fakeDrv, err := fakedriver.New(fakedriver.Config{
		DriverName:      "fake-cli-drv",
		IsolationLevels: []string{"I3"},
	})
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	drvSrv := sandboxdriver.NewServer(fakeDrv)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = drvSrv.Serve(srvCtx, c2sR, s2cW)
	}()
	drvCli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	remProv, err := remote.NewProviderWithClient(remote.Config{
		Name:             "fake-remote",
		MinIsolation:     "I3",
		DisableKeepalive: true,
		PollInterval:     200 * time.Millisecond,
	}, drvCli)
	if err != nil {
		t.Fatalf("NewProviderWithClient: %v", err)
	}

	bundleStore := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   filepath.Join(tmp, "shadows"),
		PrivateStoreDir: filepath.Join(tmp, "objects"),
		FenceValidator:  workspace.NewStoreFenceValidator(ds),
	})

	pdrv := orchestrator.NewLocalPlacementDriver(ds, tmp)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:               ds,
		Driver:              pdrv,
		SpecIndex:           mgr.SpecIndex(),
		Descriptors:         spec.DefaultDescriptorCatalog(),
		RuntimeIsolation:    "I2",
		TickInterval:        50 * time.Millisecond,
		BundleStore:         bundleStore,
		MemoryRootDir:       filepath.Join(tmp, "memory"),
		DefaultRemoteDriver: "fake-remote",
		RemoteIdleTimeout:   10 * time.Minute,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{
			{
				Name:                       "fake-remote",
				Provider:                   remProv,
				MinIsolation:               "I3",
				AllowUnenforcedDeniedPaths: true,
			},
		},
		ProcAlive:        func(pid int, _ uint64) bool { return pid == 999999 },
		SessionProcAlive: func(string) bool { return false },
	})
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	octx, ocancel := context.WithCancel(context.Background())
	orch.Start(octx)
	dl := time.Now().Add(5 * time.Second)
	for !orch.Leader().IsReady() {
		if time.Now().After(dl) {
			t.Fatalf("orchestrator not ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	srv := api.NewServer(mgr, cfg.SocketPath)
	srv.SetOrchestrator(orch)
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}

	cleanup := func() {
		_ = srv.Close()
		ocancel()
		orch.Stop()
		_ = bundleStore.Close(context.Background())
		_ = remProv.Close()
		srvCancel()
		_ = c2sR.Close()
		_ = c2sW.Close()
		_ = s2cR.Close()
		_ = s2cW.Close()
		<-srvDone
		mgr.Close()
		_ = ds.Close()
	}
	return api.NewClient(cfg.SocketPath), orch, repo, cleanup
}

func TestCLI_AgentsExecSanitizationRawJSONExitCodeAndShell(t *testing.T) {
	cli, orch, repo, cleanup := setupShellExecCLITestDaemon(t)
	defer cleanup()
	ctx := context.Background()

	remSpawn, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:       "cli-remote-agent",
		SpecRef:    "worker",
		Harness:    "yoke-native",
		WorkDir:    repo,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("spawn remote: %v", err)
	}
	remID := remSpawn.Detail.Agent.ID

	// 1. Default `agents exec` MUST escape ANSI/OSC/bidi sequences (zero raw ESC)!
	var outBuf, errBuf bytes.Buffer
	ansiCmd := `printf '\033[31mRED\033[0m\033]52;c;YQ==\007\n'`
	if err := runAgentExec(ctx, cli, []string{"cli-remote-agent", "--", ansiCmd}, &outBuf, &errBuf); err != nil {
		t.Fatalf("runAgentExec sanitized: %v", err)
	}
	if strings.Contains(outBuf.String(), "\x1b") || strings.Contains(outBuf.String(), "\x07") {
		t.Fatalf("default agents exec leaked raw ESC/BEL: %q", outBuf.String())
	}
	if !strings.Contains(outBuf.String(), `\x1b[31mRED\x1b[0m`) {
		t.Fatalf("default agents exec missing escaped ANSI: %q", outBuf.String())
	}

	// 2. `--raw` opts out of sanitization and outputs raw ESC bytes!
	outBuf.Reset()
	errBuf.Reset()
	if err := runAgentExec(ctx, cli, []string{"cli-remote-agent", "--raw", "--", ansiCmd}, &outBuf, &errBuf); err != nil {
		t.Fatalf("runAgentExec --raw: %v", err)
	}
	if !strings.Contains(outBuf.String(), "\x1b[31mRED\x1b[0m") {
		t.Fatalf("--raw did not preserve raw ESC sequence: %q", outBuf.String())
	}

	// 3. `--json` preserves raw JSON-escaped bytes and propagates non-zero exit code via *exitError!
	outBuf.Reset()
	errBuf.Reset()
	err = runAgentExec(ctx, cli, []string{"cli-remote-agent", "--json", "--", ansiCmd + "; exit 5"}, &outBuf, &errBuf)
	var ee *exitError
	if !errors.As(err, &ee) || ee.code != 5 {
		t.Fatalf("expected exitError code 5, got %v", err)
	}
	var parsed orchestrator.ExecAgentResult
	if jerr := json.Unmarshal(outBuf.Bytes(), &parsed); jerr != nil {
		t.Fatalf("unmarshal --json exec output: %v (%s)", jerr, outBuf.String())
	}
	if parsed.ExitCode != 5 || !strings.Contains(parsed.Stdout, "\x1b[31mRED\x1b[0m") {
		t.Fatalf("unexpected --json parsed result: %+v", parsed)
	}

	// 4. Unique ID prefix target refused (HTTP 400).
	outBuf.Reset()
	errBuf.Reset()
	err = runAgentExec(ctx, cli, []string{remID[:12], "--", "echo hi"}, &outBuf, &errBuf)
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("prefix exec err=%v, want HTTP 400", err)
	}

	// 5. Held local agent refused (HTTP 409).
	localSpawn, err := orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "cli-local-held",
		SpecRef: "coordinator",
		Harness: "claude-code",
		WorkDir: repo,
	})
	if err != nil {
		t.Fatalf("spawn local: %v", err)
	}
	holdRes, err := orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{
		AgentID:    localSpawn.Detail.Agent.ID,
		WrapperPID: 999999,
		TTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("AcquireAgentHold: %v", err)
	}
	defer func() { _, _ = orch.ReleaseAgentHold(ctx, localSpawn.Detail.Agent.ID, holdRes.HoldID, false) }()

	err = runAgentExec(ctx, cli, []string{"cli-local-held", "--", "echo hi"}, &outBuf, &errBuf)
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("held local exec err=%v, want HTTP 409", err)
	}

	// 6. `agents shell` via piped stdin edits a file, closes, snapshots -> diff & promote succeed!
	outBuf.Reset()
	errBuf.Reset()
	inPipe := bytes.NewBufferString("echo 'from-cli-shell' > cli_shell_edit.txt\nexit\n")
	if err := runAgentShell(ctx, cli, []string{remID, "--cols", "80", "--rows", "24"}, inPipe, &outBuf, &errBuf); err != nil {
		t.Fatalf("runAgentShell: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "snapshot ") {
		t.Fatalf("expected snapshot confirmation on stderr, got %q", errBuf.String())
	}
	diffRep, err := cli.DiffAgentWorkspace(ctx, remID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after cli shell: %v", err)
	}
	found := false
	for _, ch := range diffRep.Changes {
		if ch.Path == "cli_shell_edit.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("cli_shell_edit.txt missing from diff: %+v", diffRep.Changes)
	}
	if _, err := cli.PromoteAgentWorkspace(ctx, remID, api.PromoteAgentRequest{
		TargetRef: "yoke/cli-shell-promoted",
	}); err != nil {
		t.Fatalf("PromoteAgentWorkspace: %v", err)
	}
}
