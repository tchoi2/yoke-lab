package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/orchestrator"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sandbox/remote"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/spec"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/workspace"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
	"github.com/tchoi2/tawl/pkg/sandboxdriver/fakedriver"
)

type shellExecAPITestEnv struct {
	unixCli *api.Client
	tcpCli  *api.Client
	srv     *api.Server
	orch    *orchestrator.Orchestrator
	ds      *store.DaemonStore
	repoDir string
	ts      *httptest.Server
	cleanup func()
}

func initShellExecAPIGitRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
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
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")
	return repo
}

func setupShellExecAPITestEnv(t *testing.T) *shellExecAPITestEnv {
	t.Helper()
	tmp := t.TempDir()
	repo := initShellExecAPIGitRepo(t)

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
		ds.Close()
		t.Fatalf("sessionmanager.New: %v", err)
	}

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	fakeDrv, err := fakedriver.New(fakedriver.Config{
		DriverName:      "fake-api-drv",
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
		Store:                       ds,
		Driver:                      pdrv,
		SpecIndex:                   mgr.SpecIndex(),
		Descriptors:                 spec.DefaultDescriptorCatalog(),
		RuntimeIsolation:            "I2",
		TickInterval:                50 * time.Millisecond,
		BundleStore:                 bundleStore,
		MemoryRootDir:               filepath.Join(tmp, "memory"),
		DefaultRemoteDriver:         "fake-remote",
		RemoteIdleTimeout:           10 * time.Minute,
		MaxConcurrentShellsPerAgent: 2,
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
			t.Fatalf("orchestrator did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	srv := api.NewServer(mgr, cfg.SocketPath)
	srv.SetOrchestrator(orch)
	srv.SetAuthToken("test-shell-bearer")
	srv.SetIngestTokenChecker(func(tok string) bool { return tok == "c9-ingest-tok" })
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatalf("StartUnixSocket: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())

	cleanup := func() {
		ts.Close()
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

	return &shellExecAPITestEnv{
		unixCli: api.NewClient(cfg.SocketPath),
		tcpCli:  api.NewRemoteClient(ts.URL, "test-shell-bearer"),
		srv:     srv,
		orch:    orch,
		ds:      ds,
		repoDir: repo,
		ts:      ts,
		cleanup: cleanup,
	}
}

func TestAgentShellExecAPI_ExactTargetHeldLocalAndIngestToken(t *testing.T) {
	env := setupShellExecAPITestEnv(t)
	defer env.cleanup()
	ctx := context.Background()

	remSpawn, err := env.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:       "alpha-remote-api",
		SpecRef:    "worker",
		Harness:    "tawl-native",
		WorkDir:    env.repoDir,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("spawn remote: %v", err)
	}
	remID := remSpawn.Detail.Agent.ID

	localSpawn, err := env.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:    "beta-local-api",
		SpecRef: "coordinator",
		Harness: "claude-code",
		WorkDir: env.repoDir,
	})
	if err != nil {
		t.Fatalf("spawn local: %v", err)
	}
	localID := localSpawn.Detail.Agent.ID

	// 1. Unique ID prefix targets MUST be rejected with 400 (ErrExactTargetRequired) on BOTH /exec and /shell!
	idPrefix := remID[:12]
	_, err = env.unixCli.ExecAgent(ctx, idPrefix, orchestrator.ExecAgentRequest{Command: "echo hi"})
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("prefix exec err=%v, want HTTP 400", err)
	}
	_, err = env.unixCli.OpenAgentShell(ctx, idPrefix, api.ShellOpenRequest{})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("prefix shell err=%v, want HTTP 400", err)
	}

	// 2. Shell without Upgrade header (with valid Bearer token) returns 426 Upgrade Required.
	reqNoUp, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/v1/agents/"+remID+"/shell", strings.NewReader("{}"))
	reqNoUp.Header.Set("Content-Type", "application/json")
	reqNoUp.Header.Set("Authorization", "Bearer test-shell-bearer")
	resp, err := http.DefaultClient.Do(reqNoUp)
	if err != nil {
		t.Fatalf("POST /shell without upgrade: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("POST /shell without upgrade status=%d, want 426", resp.StatusCode)
	}

	// 3. C9 ingest token rejected with 403 on both /exec and /shell!
	ingestCli := api.NewRemoteClient(env.ts.URL, "c9-ingest-tok")
	_, err = ingestCli.ExecAgent(ctx, remID, orchestrator.ExecAgentRequest{Command: "echo hi"})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("ingest token exec err=%v, want HTTP 403", err)
	}
	_, err = ingestCli.OpenAgentShell(ctx, remID, api.ShellOpenRequest{})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("ingest token shell err=%v, want HTTP 403", err)
	}

	// 4. Held local agent returns 409 Conflict ("agent is held...").
	holdRes, err := env.orch.AcquireAgentHold(ctx, orchestrator.AcquireHoldRequest{
		AgentID:    localID,
		WrapperPID: 999999,
		TTLSeconds: 60,
	})
	if err != nil {
		t.Fatalf("AcquireAgentHold: %v", err)
	}
	_, err = env.unixCli.ExecAgent(ctx, localID, orchestrator.ExecAgentRequest{Command: "echo hi"})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || !strings.Contains(apiErr.Error(), "held") {
		t.Fatalf("held local exec err=%v, want HTTP 409 held", err)
	}
	_, err = env.unixCli.OpenAgentShell(ctx, localID, api.ShellOpenRequest{})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || !strings.Contains(apiErr.Error(), "held") {
		t.Fatalf("held local shell err=%v, want HTTP 409 held", err)
	}
	_, _ = env.orch.ReleaseAgentHold(ctx, localID, holdRes.HoldID, false)

	// Unheld local agent returns 400 Bad Request with clear local refusal.
	_, err = env.unixCli.ExecAgent(ctx, "beta-local-api", orchestrator.ExecAgentRequest{Command: "echo hi"})
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || !strings.Contains(apiErr.Error(), "remote sandbox") {
		t.Fatalf("unheld local exec err=%v, want HTTP 400 remote-only refusal", err)
	}

	// 5. Exact name AND exact ID succeed for /exec (and async snapshot completes cleanly)!
	resByName, err := env.unixCli.ExecAgent(ctx, "alpha-remote-api", orchestrator.ExecAgentRequest{
		Command: "printf 'ok-by-name'",
	})
	if err != nil || resByName.Stdout != "ok-by-name" {
		t.Fatalf("exec by exact name failed: res=%+v err=%v", resByName, err)
	}
	if _, err := env.unixCli.DiffAgentWorkspace(ctx, remID); err != nil {
		t.Fatalf("DiffAgentWorkspace after exec (waits for async snapshot): %v", err)
	}
	if det, err := env.unixCli.GetAgent(ctx, remID); err != nil || det.Environment == nil || det.Environment.LastSnapshotID == "" {
		t.Fatalf("expected verified LastSnapshotID after exec async snapshot, got det=%+v err=%v", det.Environment, err)
	}
	resByID, err := env.tcpCli.ExecAgent(ctx, remID, orchestrator.ExecAgentRequest{
		Argv: []string{"/bin/sh", "-c", "printf 'ok-by-id'"},
	})
	if err != nil || resByID.Stdout != "ok-by-id" {
		t.Fatalf("exec by exact ID over TCP failed: res=%+v err=%v", resByID, err)
	}
}

func TestAgentShellAPI_UnixAndTCP_PTYRoundTripResizeDisconnectAndNoGoroutineLeak(t *testing.T) {
	env := setupShellExecAPITestEnv(t)
	defer env.cleanup()
	ctx := context.Background()

	remSpawn, err := env.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:       "pty-roundtrip",
		SpecRef:    "worker",
		Harness:    "tawl-native",
		WorkDir:    env.repoDir,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("spawn remote: %v", err)
	}
	remID := remSpawn.Detail.Agent.ID

	// Test interactive PTY over BOTH Unix socket AND TCP!
	for _, tc := range []struct {
		label string
		cli   *api.Client
		file  string
	}{
		{label: "unix", cli: env.unixCli, file: "unix_shell.txt"},
		{label: "tcp", cli: env.tcpCli, file: "tcp_shell.txt"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			st, err := tc.cli.OpenAgentShell(ctx, remID, api.ShellOpenRequest{
				Argv:        []string{"/bin/sh"},
				Cols:        90,
				Rows:        28,
				LeaseTTLSec: 15,
			})
			if err != nil {
				t.Fatalf("OpenAgentShell(%s): %v", tc.label, err)
			}
			if st.Ready.SandboxID == "" || st.Ready.LeaseID == "" {
				t.Fatalf("incomplete ready frame: %+v", st.Ready)
			}

			// Invalid resize must produce an error frame without killing the shell.
			if err := st.SendResize(999, 10); err != nil {
				t.Fatalf("SendResize invalid: %v", err)
			}
			if err := st.SendResize(100, 32); err != nil {
				t.Fatalf("SendResize valid: %v", err)
			}
			if err := st.SendHeartbeat(); err != nil {
				t.Fatalf("SendHeartbeat: %v", err)
			}
			if err := st.SendStdin([]byte("echo 'hello-" + tc.label + "' > " + tc.file + " && echo DONE_" + tc.label + "\n")); err != nil {
				t.Fatalf("SendStdin: %v", err)
			}

			var out bytes.Buffer
			var gotResizeErr, gotHBAck bool
			deadline := time.Now().Add(5 * time.Second)
			for !strings.Contains(out.String(), "DONE_"+tc.label) || !gotResizeErr || !gotHBAck {
				if time.Now().After(deadline) {
					t.Fatalf("timed out waiting for PTY frames (out=%q resizeErr=%v hbAck=%v)", out.String(), gotResizeErr, gotHBAck)
				}
				f, rerr := st.Recv()
				if rerr != nil {
					t.Fatalf("Recv: %v", rerr)
				}
				switch f.Type {
				case "stdout":
					raw, _ := base64.StdEncoding.DecodeString(f.DataB64)
					out.Write(raw)
				case "error":
					if strings.Contains(f.Error, "out of bounds") {
						gotResizeErr = true
					}
				case "heartbeat_ack":
					gotHBAck = true
				}
			}

			if err := st.SendClose(); err != nil {
				t.Fatalf("SendClose: %v", err)
			}
			var exitFrame api.ShellFrame
			for {
				f, rerr := st.Recv()
				if rerr != nil {
					t.Fatalf("Recv waiting for exit: %v", rerr)
				}
				if f.Type == "exit" {
					exitFrame = f
					break
				}
			}
			_ = st.Close()
			if exitFrame.Reason != "client_close" {
				t.Fatalf("expected client_close exit frame, got %+v", exitFrame)
			}

			diffRep, err := tc.cli.DiffAgentWorkspace(ctx, remID)
			if err != nil {
				t.Fatalf("DiffAgentWorkspace: %v", err)
			}
			if diffRep.CandidateSnapshotID == "" {
				t.Fatalf("expected verified candidate snapshot after shell close async snapshot, got %+v", diffRep)
			}
			found := false
			for _, ch := range diffRep.Changes {
				if ch.Path == tc.file {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %s in diff after %s shell close, got %+v", tc.file, tc.label, diffRep.Changes)
			}
		})
	}

	// Abrupt client disconnect: must close remote PTY, snapshot edits BEFORE releasing lease,
	// and clean up all handler/shell goroutines cleanly!
	baseGoroutines := runtime.NumGoroutine()
	stDisc, err := env.unixCli.OpenAgentShell(ctx, remID, api.ShellOpenRequest{
		Argv:        []string{"/bin/sh"},
		LeaseTTLSec: 30,
	})
	if err != nil {
		t.Fatalf("OpenAgentShell disconnect test: %v", err)
	}
	if err := stDisc.SendStdin([]byte("echo 'abrupt-disc' > disc_edit.txt && echo DISC_WRITTEN\n")); err != nil {
		t.Fatalf("SendStdin disconnect: %v", err)
	}
	var discOut bytes.Buffer
	for !strings.Contains(discOut.String(), "DISC_WRITTEN") {
		f, rerr := stDisc.Recv()
		if rerr != nil {
			t.Fatalf("Recv disconnect: %v", rerr)
		}
		if f.Type == "stdout" {
			raw, _ := base64.StdEncoding.DecodeString(f.DataB64)
			discOut.Write(raw)
		}
	}
	// Close socket abruptly WITHOUT sending "close" frame!
	_ = stDisc.Close()

	dl := time.Now().Add(5 * time.Second)
	for env.orch.ActiveShellCount(remID) > 0 {
		if time.Now().After(dl) {
			t.Fatalf("active shell count did not drop to 0 after abrupt client disconnect")
		}
		time.Sleep(25 * time.Millisecond)
	}
	diffDisc, err := env.unixCli.DiffAgentWorkspace(ctx, remID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after disconnect: %v", err)
	}
	hasDisc := false
	for _, ch := range diffDisc.Changes {
		if ch.Path == "disc_edit.txt" {
			hasDisc = true
		}
	}
	if !hasDisc {
		t.Fatalf("disc_edit.txt lost on abrupt client disconnect! diff=%+v", diffDisc.Changes)
	}

	// Verify goroutine count returns near baseline (no handler/watchdog/PTY leak).
	time.Sleep(100 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+4 {
		t.Fatalf("possible goroutine leak on shell disconnect: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
}

func TestAgentShellExecAPI_B2_TCPBearerAuthAndUnixPeerCredActor(t *testing.T) {
	env := setupShellExecAPITestEnv(t)
	defer env.cleanup()
	ctx := context.Background()

	remSpawn, err := env.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:       "b2-auth-agent",
		SpecRef:    "worker",
		Harness:    "tawl-native",
		WorkDir:    env.repoDir,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("spawn remote: %v", err)
	}
	remID := remSpawn.Detail.Agent.ID

	var apiErr *api.APIError

	// 1. Unauthenticated loopback TCP /exec & /shell MUST return 401 Unauthorized!
	unauthCli := api.NewRemoteClient(env.ts.URL, "")
	if _, err := unauthCli.ExecAgent(ctx, remID, orchestrator.ExecAgentRequest{Command: "echo no"}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth TCP exec err=%v, want 401", err)
	}
	if _, err := unauthCli.OpenAgentShell(ctx, remID, api.ShellOpenRequest{}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth TCP shell err=%v, want 401", err)
	}

	// 2. Wrong Bearer token over TCP MUST return 401 Unauthorized!
	wrongCli := api.NewRemoteClient(env.ts.URL, "wrong-bearer-token")
	if _, err := wrongCli.ExecAgent(ctx, remID, orchestrator.ExecAgentRequest{Command: "echo no"}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong bearer TCP exec err=%v, want 401", err)
	}
	if _, err := wrongCli.OpenAgentShell(ctx, remID, api.ShellOpenRequest{}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong bearer TCP shell err=%v, want 401", err)
	}

	// 3. Even when server has NO auth_token configured, TCP /exec and /shell MUST still reject (401)!
	env.srv.SetAuthToken("")
	if _, err := unauthCli.ExecAgent(ctx, remID, orchestrator.ExecAgentRequest{Command: "echo no"}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unset-token TCP exec err=%v, want 401", err)
	}
	if _, err := unauthCli.OpenAgentShell(ctx, remID, api.ShellOpenRequest{}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unset-token TCP shell err=%v, want 401", err)
	}
	env.srv.SetAuthToken("test-shell-bearer")

	// 4. Valid Bearer token over TCP succeeds and ignores spoofed actor in request JSON -> actor="bearer-token"!
	if _, err := env.tcpCli.ExecAgent(ctx, remID, orchestrator.ExecAgentRequest{
		Actor:   "spoofed-tcp-admin",
		Command: "printf tcp-ok",
	}); err != nil {
		t.Fatalf("valid bearer TCP exec: %v", err)
	}

	// 5. Unix socket succeeds without Bearer token and ignores spoofed actor -> actor="unix:<uid>" (SO_PEERCRED)!
	if _, err := env.unixCli.ExecAgent(ctx, remID, orchestrator.ExecAgentRequest{
		Actor:   "spoofed-unix-admin",
		Command: "printf unix-ok",
	}); err != nil {
		t.Fatalf("unix socket exec: %v", err)
	}
	st, err := env.unixCli.OpenAgentShell(ctx, remID, api.ShellOpenRequest{
		Actor:       "spoofed-unix-shell",
		Argv:        []string{"/bin/sh"},
		LeaseTTLSec: 15,
	})
	if err != nil {
		t.Fatalf("unix socket shell: %v", err)
	}
	_ = st.SendClose()
	for {
		f, rerr := st.Recv()
		if rerr != nil || f.Type == "exit" {
			break
		}
	}
	_ = st.Close()

	wantUnixActor := fmt.Sprintf("unix:%d", os.Getuid())
	events, err := env.ds.ListAgentEvents(remID, 30)
	if err != nil {
		t.Fatalf("ListAgentEvents: %v", err)
	}
	var sawBearerExec, sawUnixExec, sawUnixShellOpen, sawUnixShellClose bool
	for _, ev := range events {
		if strings.Contains(ev.Summary, "spoofed-") {
			t.Fatalf("audit event accepted spoofed actor: %s", ev.Summary)
		}
		var m map[string]any
		if json.Unmarshal([]byte(ev.Summary), &m) != nil {
			continue
		}
		actor, _ := m["actor"].(string)
		switch ev.Kind {
		case "exec":
			if actor == "bearer-token" {
				sawBearerExec = true
			} else if actor == wantUnixActor {
				sawUnixExec = true
			}
		case "shell.open":
			if actor == wantUnixActor {
				sawUnixShellOpen = true
			}
		case "shell.close":
			if actor == wantUnixActor {
				sawUnixShellClose = true
			}
		}
	}
	if !sawBearerExec || !sawUnixExec || !sawUnixShellOpen || !sawUnixShellClose {
		t.Fatalf("missing verified actors (bearer=%v unixExec=%v unixOpen=%v unixClose=%v wantUnix=%s) in %+v",
			sawBearerExec, sawUnixExec, sawUnixShellOpen, sawUnixShellClose, wantUnixActor, events)
	}
}

func TestAgentShellAPI_S4_BackpressureNoSilentDropsAndSlowClientClose(t *testing.T) {
	env := setupShellExecAPITestEnv(t)
	defer env.cleanup()
	ctx := context.Background()

	remSpawn, err := env.orch.SpawnManagedAgent(ctx, orchestrator.SpawnRequest{
		Name:       "s4-backpressure",
		SpecRef:    "worker",
		Harness:    "tawl-native",
		WorkDir:    env.repoDir,
		Remote:     true,
		DriverName: "fake-remote",
	})
	if err != nil {
		t.Fatalf("spawn remote: %v", err)
	}
	remID := remSpawn.Detail.Agent.ID

	// 1. Burst output (~256 KiB) with small queue & generous backpressure wait: ZERO silent byte drops!
	env.srv.SetShellBackpressureConfig(8, 10*time.Second)

	// Prepare a deterministic 256 KiB ASCII file in the sandbox and compute its SHA-256 via exec.
	genRes, err := env.unixCli.ExecAgent(ctx, remID, orchestrator.ExecAgentRequest{
		Command: `awk 'BEGIN { for (i = 0; i < 4096; i++) printf "%06d_0123456789abcdef0123456789abcdef0123456789abcdef01234\n", i }' > burst.txt && sha256sum burst.txt | awk '{print $1}'`,
	})
	if err != nil || genRes.ExitCode != 0 {
		t.Fatalf("generate burst.txt: res=%+v err=%v", genRes, err)
	}
	wantSHA := strings.TrimSpace(genRes.Stdout)
	if len(wantSHA) != 64 {
		t.Fatalf("unexpected sha256: %q", wantSHA)
	}

	st, err := env.unixCli.OpenAgentShell(ctx, remID, api.ShellOpenRequest{
		Argv:        []string{"/bin/sh", "-c", "stty -onlcr 2>/dev/null || true; printf '<<<START>>>'; cat burst.txt; printf '<<<END>>>'"},
		LeaseTTLSec: 30,
	})
	if err != nil {
		t.Fatalf("OpenAgentShell burst: %v", err)
	}
	var got bytes.Buffer
	for {
		f, rerr := st.Recv()
		if rerr != nil {
			t.Fatalf("Recv burst: %v", rerr)
		}
		if f.Type == "stdout" {
			raw, _ := base64.StdEncoding.DecodeString(f.DataB64)
			got.Write(raw)
			time.Sleep(1 * time.Millisecond) // mild consumer lag exercises backpressure without timing out
		} else if f.Type == "exit" {
			if f.Reason == "slow_client" {
				t.Fatalf("unexpected slow_client during mildly slow burst: %+v", f)
			}
			break
		}
	}
	_ = st.Close()

	rawStr := got.String()
	startIdx := strings.Index(rawStr, "<<<START>>>")
	endIdx := strings.Index(rawStr, "<<<END>>>")
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatalf("missing start/end markers in burst PTY output (len=%d)", len(rawStr))
	}
	payload := rawStr[startIdx+len("<<<START>>>") : endIdx]
	// Normalize any PTY \r\n if stty wasn't applied.
	payload = strings.ReplaceAll(payload, "\r\n", "\n")
	sum := sha256.Sum256([]byte(payload))
	gotSHA := hex.EncodeToString(sum[:])
	if gotSHA != wantSHA {
		t.Fatalf("S4 burst byte loss/corruption: got len=%d sha=%s want sha=%s", len(payload), gotSHA, wantSHA)
	}

	// 2. Completely stalled client with tight backpressure timeout -> MUST close explicitly with reason="slow_client"!
	env.srv.SetShellBackpressureConfig(2, 150*time.Millisecond)
	stSlow, err := env.unixCli.OpenAgentShell(ctx, remID, api.ShellOpenRequest{
		Argv:        []string{"/bin/sh", "-c", "for i in $(seq 1 200); do cat burst.txt; done"},
		LeaseTTLSec: 30,
	})
	if err != nil {
		t.Fatalf("OpenAgentShell slow: %v", err)
	}
	// Deliberately stall reading longer than backpressureWait so server triggers explicit slow_client teardown!
	time.Sleep(600 * time.Millisecond)

	var exitFrame api.ShellFrame
	foundExit := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f, rerr := stSlow.Recv()
		if rerr != nil {
			break
		}
		if f.Type == "exit" {
			exitFrame = f
			foundExit = true
			break
		}
	}
	_ = stSlow.Close()
	if !foundExit || exitFrame.Reason != "slow_client" || !strings.Contains(exitFrame.Error, "client too slow") {
		t.Fatalf("expected explicit exit frame with reason=slow_client, got found=%v frame=%+v", foundExit, exitFrame)
	}

	dl := time.Now().Add(5 * time.Second)
	for env.orch.ActiveShellCount(remID) > 0 {
		if time.Now().After(dl) {
			t.Fatalf("active shell did not clean up after slow_client close")
		}
		time.Sleep(25 * time.Millisecond)
	}
}
