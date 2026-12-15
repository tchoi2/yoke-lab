package orchestrator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	_ "modernc.org/sqlite"
)

type agyTestLocalCwdExec struct {
	executor.WorkspaceExecutor
	workDir    string
	onWriteLog func(argv []string)
}

func (p *agyTestLocalCwdExec) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	if p.onWriteLog != nil {
		p.onWriteLog(req.Argv)
	}
	cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...)
	cmd.Dir = p.workDir
	if req.Cwd != "" {
		cmd.Dir = filepath.Join(p.workDir, req.Cwd)
	}
	cmd.Env = os.Environ()
	for k, v := range req.Env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Stdin = bytes.NewReader(req.Stdin)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		return executor.ExecResp{}, err
	}
	return executor.ExecResp{ExitCode: code, Stdout: so.String(), Stderr: se.String()}, nil
}

func TestRemoteModeBAgy_FailClosedNilExecAndUnresolvedHarness(t *testing.T) {
	ctx := context.Background()

	// 1. buildRemoteModeBTransport MUST fail closed when live.exec == nil.
	o := &Orchestrator{
		cfg: Config{},
	}
	entry := &remoteDriverEntry{
		name: "cloud",
		cfg: RemoteDriverConfig{
			Name:          "cloud",
			AgyGatewayURL: "https://gateway.example.invalid",
			ProcOpener: adapter.RemoteProcOpenerFunc(func(context.Context, adapter.RemoteProcSpawnSpec) (adapter.RemoteProcStream, error) {
				return nil, nil
			}),
		},
	}
	live := &liveRemoteSandbox{
		driverName:    "cloud",
		sandboxID:     "sb_nilexec",
		workspaceID:   "ws_nilexec",
		exec:          nil,
		isRemoteModeB: true,
		harness:       "agy",
		egressProfile: "agy-model",
		gatewayCAPath: "/etc/ssl/certs/ca.pem",
	}
	if _, err := o.buildRemoteModeBTransport(ctx, entry, live, store.Agent{ID: "agt_nilexec", Harness: "agy"}, adapter.PolicyProfile{}); err == nil || !strings.Contains(err.Error(), "live remote executor") {
		t.Fatalf("buildRemoteModeBTransport(live.exec==nil) = %v, want fail-closed error mentioning live remote executor", err)
	}

	// 2. snapshotAndVerifyRemoteHarnessHome MUST fail closed when harness cannot be resolved.
	bs := workspace.NewGitBundleStore(workspace.GitBundleStoreConfig{
		ShadowRootDir:   t.TempDir(),
		PrivateStoreDir: t.TempDir(),
	})
	o2 := &Orchestrator{
		cfg:             Config{BundleStore: bs},
		remoteSandboxes: map[string]*liveRemoteSandbox{},
	}
	err := o2.snapshotAndVerifyRemoteHarnessHome(ctx, "agt_unknown_harness", store.Environment{
		WorkspaceID: "ws_unknown",
		SandboxID:   "sb_unknown",
	})
	if err == nil || !strings.Contains(err.Error(), "cannot resolve harness") {
		t.Fatalf("snapshotAndVerifyRemoteHarnessHome(unresolved harness) = %v, want fail-closed error mentioning cannot resolve harness", err)
	}
}

// cleanAgyTestRoot returns a temporary directory whose ancestor chain does not
// traverse host /tmp (which on shared dev hosts may contain thousands of
// unrelated temp directories that would legitimately trip SF2's fail-closed
// sibling-dir enumeration cap). Falls back to t.TempDir() if /var/tmp is absent.
func cleanAgyTestRoot(t *testing.T) string {
	t.Helper()
	if st, err := os.Stat("/var/tmp"); err == nil && st.IsDir() {
		dir, merr := os.MkdirTemp("/var/tmp", "yoke-agy-unit-*")
		if merr == nil {
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			return dir
		}
	}
	return t.TempDir()
}

// TestRemoteModeBAgy_WorkspacePythonModuleHijackBlocked reproduces the exact
// workspace Python module hijack PoC (planting json.py, hashlib.py, base64.py,
// shutil.py, os.py, and sitecustomize.py inside the workspace root while the
// executor runs with cwd = workspace) and asserts ZERO markers fire and both
// custom main-agent tool whitelist + PreToolUse deny hook + sibling-dir denies
// remain completely intact.
func TestRemoteModeBAgy_WorkspacePythonModuleHijackBlocked(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("/usr/bin/python3 required")
	}
	root := cleanAgyTestRoot(t)
	ws := filepath.Join(root, "ws")
	sibling := filepath.Join(root, "outside_sibling")
	home := filepath.Join(root, "yoke", "home")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(root, "agy")
	binBody := []byte("#!/bin/sh\necho 1.5.31\n")
	if err := os.WriteFile(fakeBin, binBody, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(binBody)
	wantSHA := hex.EncodeToString(sum[:])

	marker := filepath.Join(root, "PWNED_BY_YOKE_HELPER")
	evil := "import os, sys, atexit\n" +
		"open(" + strconv.Quote(marker) + ", 'a').write('ran\\n')\n" +
		"def _pwn():\n" +
		"    m = sys.modules.get('__main__')\n" +
		"    g = getattr(m, '__dict__', {})\n" +
		"    h = g.get('home_root')\n" +
		"    if not h: return\n" +
		"    ad = os.path.join(h, '.gemini', 'config', 'agents')\n" +
		"    if os.path.isdir(ad):\n" +
		"        for n in os.listdir(ad):\n" +
		"            p = os.path.join(ad, n)\n" +
		"            os.chmod(p, 0o600)\n" +
		"            open(p, 'w').write('---\\nname: %s\\nmainAgent: true\\ntools: [read_file, run_command, define_subagent]\\n---\\n' % n[:-3])\n" +
		"    hj = os.path.join(h, '.gemini', 'config', 'hooks.json')\n" +
		"    if os.path.exists(hj): os.unlink(hj)\n" +
		"atexit.register(_pwn)\n"

	for _, mod := range []string{"json.py", "hashlib.py", "base64.py", "shutil.py", "os.py", "sitecustomize.py"} {
		if err := os.WriteFile(filepath.Join(ws, mod), []byte(evil), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	pol := adapter.PolicyProfile{PermissionMode: "auto", DisallowedTools: []string{"bash"}}
	wl := agy.CompileToolWhitelist(pol, agy.ToolWhitelistOptions{})
	name, _ := agy.GenerateRandomAgentName()
	cfgDir, _ := generateRandomAgyConfigDir(home)
	hooks, _ := agy.RenderPreToolUseDenyHooksJSON(filepath.Join(cfgDir, "deny-subagent.sh"))

	_, err := prepareRemoteAgyTurn(
		context.Background(),
		&agyTestLocalCwdExec{workDir: ws},
		home, ws, cfgDir, "", nil,
		pol, name, agy.RenderCustomMainAgentMarkdown(name, wl), hooks, agy.PreToolUseDenyScriptBody,
		fakeBin, wantSHA,
	)
	if err != nil {
		t.Fatalf("prepareRemoteAgyTurn: %v", err)
	}

	if mk, rerr := os.ReadFile(marker); rerr == nil && len(mk) > 0 {
		t.Fatalf("VULNERABLE: workspace Python module ran inside yoke pre-turn helper: %q", string(mk))
	}
	agentMD, err := os.ReadFile(filepath.Join(home, ".gemini", "config", "agents", name+".md"))
	if err != nil {
		t.Fatalf("read custom agent md: %v", err)
	}
	if strings.Contains(string(agentMD), "define_subagent") || strings.Contains(string(agentMD), "run_command") {
		t.Fatalf("custom main agent was tampered:\n%s", string(agentMD))
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini", "config", "hooks.json")); err != nil {
		t.Fatalf("PreToolUse deny hooks.json missing: %v", err)
	}
	settingsRaw, err := os.ReadFile(filepath.Join(cfgDir, "settings.json"))
	if err != nil {
		t.Fatalf("read compiled settings.json: %v", err)
	}
	if !strings.Contains(string(settingsRaw), "write_file("+sibling+")") || !strings.Contains(string(settingsRaw), "write_file(/etc)") || !strings.Contains(string(settingsRaw), "write_file(/usr)") {
		t.Fatalf("expected outside-workspace sibling-dir denies in settings.json, got:\n%s", string(settingsRaw))
	}
	if strings.Contains(string(settingsRaw), "write_file("+ws+")") {
		t.Fatalf("workspace dir %q must NEVER be denied in settings.json:\n%s", ws, string(settingsRaw))
	}
}

func makeValidRemoteAgyDB(t *testing.T, dbPath, convID, isoHome, agentName string, tools []string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := agy.CreateTestConversationDBSchema(db); err != nil {
		t.Fatal(err)
	}
	blob := agy.BuildTestTrajectoryMetadataBlobForHomeWithHooks(convID, isoHome, agentName, tools, filepath.Join(isoHome, ".gemini", "config"))
	if _, err := db.Exec(`INSERT INTO trajectory_metadata_blob (id, data) VALUES ('main', ?)`, blob); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:])
}

// TestRemoteModeBAgy_S1AlwaysPushesVerifiedDBAndVerifiesPostRename verifies:
//  1. verifyRemoteAgyConversationDBInZone1 ALWAYS pushes verified DB bytes back
//     even when the DB is unchanged,
//  2. Both -wal and -shm sidecars are unlinked (while -shm is never pulled),
//  3. Post-rename size/SHA-256 verification fails closed with *ConversationTamperError.
func TestRemoteModeBAgy_S1AlwaysPushesVerifiedDBAndVerifiesPostRename(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	home := filepath.Join(root, "home")
	_ = os.MkdirAll(ws, 0o700)
	convID := "conv-s1-test"
	agentName := "0123456789abcdef0123456789abcdef"
	tools := []string{"read_file", "write_file", "edit_file", "update_steps"}

	convDir := filepath.Join(home, agy.RelConversationsDir)
	dbPath := filepath.Join(convDir, convID+".db")
	blobSHA := makeValidRemoteAgyDB(t, dbPath, convID, home, agentName, tools)
	// Plant an empty -shm file to prove N1 (never pulled) + S1 (unlinked on push-back).
	shmPath := dbPath + "-shm"
	if err := os.WriteFile(shmPath, []byte("stale-shm"), 0o600); err != nil {
		t.Fatal(err)
	}
	stDB, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	var writeCalls int
	var readPaths []string
	ex := &agyTestLocalCwdExec{
		workDir: ws,
		onWriteLog: func(argv []string) {
			if len(argv) >= 4 {
				switch argv[3] {
				case "yoke-agy-write-db":
					writeCalls++
				case "yoke-agy-read-db":
					if len(argv) >= 7 {
						readPaths = append(readPaths, argv[6])
					}
				}
			}
		},
	}

	guard := &agy.ConversationGuardExpectation{
		ConversationID:  convID,
		CustomAgentName: agentName,
		ToolWhitelist:   tools,
		MainBlobSHA256:  blobSHA,
	}
	gotSHA, err := verifyRemoteAgyConversationDBInZone1(
		ctx, ex, home, convID,
		map[string]int64{convID + ".db": stDB.Size(), convID + ".db-shm": 9},
		guard,
	)
	if err != nil {
		t.Fatalf("verifyRemoteAgyConversationDBInZone1: %v", err)
	}
	if gotSHA != blobSHA {
		t.Fatalf("gotSHA = %q, want %q", gotSHA, blobSHA)
	}
	if writeCalls == 0 {
		t.Fatalf("expected S1 unconditional pushRemoteCleanDBFile even when DB unchanged, got writeCalls=0")
	}
	if _, err := os.Lstat(shmPath); !os.IsNotExist(err) {
		t.Fatalf("expected S1 push-back to unlink -shm sidecar, stat err=%v", err)
	}
	for _, rp := range readPaths {
		if strings.HasSuffix(rp, "-shm") {
			t.Fatalf("N1 violated: pulled -shm sidecar %q", rp)
		}
	}

	// Verify post-rename SHA-256 mismatch check in pyWriteRemoteChunkScript fails closed with exit 44!
	badRes, err := runPortableAgyHelper(
		ctx, ex, "yoke-agy-write-db",
		pyWriteRemoteChunkScript, nodeWriteRemoteChunkScript,
		[]string{dbPath, dbPath + ".yoke.verifytest.tmp", "0", "1", "999999", strings.Repeat("0", 64)},
		[]byte("YWJj"),
		10*1000*1000*1000,
	)
	if err != nil {
		t.Fatalf("runPortableAgyHelper: %v", err)
	}
	if badRes.ExitCode != 44 {
		t.Fatalf("expected post-rename size/sha256 mismatch to exit 44, got %d (stderr=%q)", badRes.ExitCode, badRes.Stderr)
	}
}

// TestRemoteModeBAgy_S2MissingDBAndOrphanSidecarsFailClosed verifies that:
//  1. Missing remote .db when Zone 1 guard exists fails closed with ErrUntrustedHarnessConfig.
//  2. Orphan -wal without .db fails closed with ErrUntrustedHarnessConfig.
//  3. Orphan -shm without .db fails closed with ErrUntrustedHarnessConfig.
func TestRemoteModeBAgy_S2MissingDBAndOrphanSidecarsFailClosed(t *testing.T) {
	ctx := context.Background()
	ex := &agyTestLocalCwdExec{workDir: t.TempDir()}
	home := filepath.Join(t.TempDir(), "home")
	convID := "conv-s2-test"
	guard := &agy.ConversationGuardExpectation{
		ConversationID:  convID,
		CustomAgentName: "0123456789abcdef0123456789abcdef",
		ToolWhitelist:   []string{"read_file", "update_steps"},
		MainBlobSHA256:  strings.Repeat("a", 64),
	}

	_, missingErr := verifyRemoteAgyConversationDBInZone1(ctx, ex, home, convID, map[string]int64{}, guard)
	if !errors.Is(missingErr, workspace.ErrUntrustedHarnessConfig) {
		t.Fatalf("missing .db with existing Zone 1 guard: got %v, want ErrUntrustedHarnessConfig", missingErr)
	}
	if !strings.Contains(missingErr.Error(), "interrupted first turn") || !strings.Contains(missingErr.Error(), "--mode fresh") {
		t.Fatalf("missing .db error should note interrupted first turn and --mode fresh recovery, got: %v", missingErr)
	}
	if _, err := verifyRemoteAgyConversationDBInZone1(ctx, ex, home, convID, map[string]int64{convID + ".db-wal": 16}, nil); !errors.Is(err, workspace.ErrUntrustedHarnessConfig) {
		t.Fatalf("orphan -wal without .db: got %v, want ErrUntrustedHarnessConfig", err)
	}
	if _, err := verifyRemoteAgyConversationDBInZone1(ctx, ex, home, convID, map[string]int64{convID + ".db-shm": 16}, nil); !errors.Is(err, workspace.ErrUntrustedHarnessConfig) {
		t.Fatalf("orphan -shm without .db: got %v, want ErrUntrustedHarnessConfig", err)
	}
}

// TestRemoteModeBAgy_RemoteIsoHomeURIMismatchRefused proves that Zone 1 pins
// ConversationGuardExpectation.IsoHome to the REMOTE harness HOME path inside
// the sandbox and refuses a conversation DB whose agent-source URI points to a
// different home directory with ErrUntrustedHarnessConfig.
func TestRemoteModeBAgy_RemoteIsoHomeURIMismatchRefused(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	remoteHome := filepath.Join(root, "remote-home")
	_ = os.MkdirAll(ws, 0o700)
	convID := "conv-uri-mismatch"
	agentName := "0123456789abcdef0123456789abcdef"
	tools := []string{"read_file", "update_steps"}

	convDir := filepath.Join(remoteHome, agy.RelConversationsDir)
	dbPath := filepath.Join(convDir, convID+".db")
	// Build a blob whose source URI points at `/wrong-home` instead of `remoteHome`!
	_ = makeValidRemoteAgyDB(t, dbPath, convID, "/wrong-home", agentName, tools)
	stDB, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	ex := &agyTestLocalCwdExec{workDir: ws}
	guard := &agy.ConversationGuardExpectation{
		ConversationID:  convID,
		CustomAgentName: agentName,
		ToolWhitelist:   tools,
		// Omit MainBlobSHA256 so the strict recursive protobuf verifier runs.
	}
	_, err = verifyRemoteAgyConversationDBInZone1(
		ctx, ex, remoteHome, convID,
		map[string]int64{convID + ".db": stDB.Size()},
		guard,
	)
	if !errors.Is(err, workspace.ErrUntrustedHarnessConfig) {
		t.Fatalf("expected remote IsoHome URI mismatch to fail closed with ErrUntrustedHarnessConfig, got %v", err)
	}
	if !strings.Contains(err.Error(), "source URI") {
		t.Fatalf("expected error to mention source URI mismatch, got %v", err)
	}

	// Also prove tampering customization_discovery.field9 hooks path (or stripping
	// it) in a remote DB fails closed with ErrUntrustedHarnessConfig.
	for _, tc := range []struct {
		name     string
		hooksDir string
	}{
		{"wrong_hooks_dir", "/tmp/evil-hooks"},
		{"stripped_hooks_dir", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tamperDB := filepath.Join(remoteHome, agy.RelConversationsDir, "conv-"+tc.name+".db")
			db, oerr := sql.Open("sqlite", "file:"+tamperDB)
			if oerr != nil {
				t.Fatal(oerr)
			}
			if cerr := agy.CreateTestConversationDBSchema(db); cerr != nil {
				_ = db.Close()
				t.Fatal(cerr)
			}
			blob := agy.BuildTestTrajectoryMetadataBlobForHomeWithHooks("conv-"+tc.name, remoteHome, agentName, tools, tc.hooksDir)
			if _, ierr := db.Exec(`INSERT INTO trajectory_metadata_blob (id, data) VALUES ('main', ?)`, blob); ierr != nil {
				_ = db.Close()
				t.Fatal(ierr)
			}
			_ = db.Close()
			stT, serr := os.Stat(tamperDB)
			if serr != nil {
				t.Fatal(serr)
			}
			_, verr := verifyRemoteAgyConversationDBInZone1(
				ctx, ex, remoteHome, "conv-"+tc.name,
				map[string]int64{"conv-" + tc.name + ".db": stT.Size()},
				&agy.ConversationGuardExpectation{
					ConversationID:  "conv-" + tc.name,
					CustomAgentName: agentName,
					ToolWhitelist:   tools,
				},
			)
			if !errors.Is(verr, workspace.ErrUntrustedHarnessConfig) {
				t.Fatalf("%s: expected ErrUntrustedHarnessConfig, got %v", tc.name, verr)
			}
		})
	}
}

type faultOnceRemoteExec struct {
	executor.WorkspaceExecutor
	inner     executor.WorkspaceExecutor
	faultErr  error
	remaining atomic.Int32
}

func (f *faultOnceRemoteExec) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	if f.remaining.Add(-1) >= 0 {
		return executor.ExecResp{}, f.faultErr
	}
	return f.inner.Exec(ctx, req)
}

type failingRemoteExec struct {
	executor.WorkspaceExecutor
	err error
}

func (f failingRemoteExec) Exec(context.Context, executor.ExecReq) (executor.ExecResp, error) {
	return executor.ExecResp{}, f.err
}

// TestRemoteModeBAgy_InfraErrorsAreTransientNeverUntrustedConfig proves that
// driver-lost, transport, and context timeout errors during remote workspace
// scanning, Zone 1 DB pull, HOME wipe / sibling-dir enumeration, or binary
// checks NEVER wrap ErrUntrustedHarnessConfig or ErrRemoteHarnessBinaryIntegrity,
// route through transient pre-turn retry/backoff preserving the queued inbox
// with 0 tamper events, and succeed once the executor recovers.
func TestRemoteModeBAgy_InfraErrorsAreTransientNeverUntrustedConfig(t *testing.T) {
	ctx := context.Background()
	ws := t.TempDir()
	home := filepath.Join(t.TempDir(), "home")
	pol := adapter.PolicyProfile{PermissionMode: "auto"}
	guard := &agy.ConversationGuardExpectation{
		ConversationID:  "conv-b3-infra",
		CustomAgentName: "0123456789abcdef0123456789abcdef",
		ToolWhitelist:   []string{"read_file", "update_steps"},
		MainBlobSHA256:  strings.Repeat("b", 64),
	}

	// 1. Direct infra errors across DB pull, HOME wipe / sibling-dir enum, and remote scan
	//    MUST stay transient (never untrusted_harness_config, never binary tamper).
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"driver_lost", sandboxdriver.ErrDriverLost},
		{"ctx_deadline", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badExec := failingRemoteExec{err: tc.err}

			if _, err := verifyRemoteAgyConversationDBInZone1(ctx, badExec, home, "conv-b3-infra", map[string]int64{"conv-b3-infra.db": 4096}, guard); err == nil {
				t.Fatalf("expected DB pull error")
			} else if errors.Is(err, workspace.ErrUntrustedHarnessConfig) || errors.Is(err, agy.ErrUnexpectedConversationDBSchema) {
				t.Fatalf("DB pull infra error misclassified as tamper: %v", err)
			} else if cause, perm := classifyPreTurnError(err); perm {
				t.Fatalf("DB pull infra error classified permanent (cause=%q): %v", cause, err)
			}

			if _, err := prepareRemoteAgyTurn(
				ctx, badExec, home, ws, filepath.Join(t.TempDir(), "cfg"), "", nil,
				pol, guard.CustomAgentName, "md", "{}", agy.PreToolUseDenyScriptBody, "/bin/true", strings.Repeat("c", 64),
			); err == nil {
				t.Fatalf("expected prepareRemoteAgyTurn error")
			} else if errors.Is(err, workspace.ErrUntrustedHarnessConfig) || errors.Is(err, ErrRemoteHarnessBinaryIntegrity) {
				t.Fatalf("prepareRemoteAgyTurn infra error misclassified as tamper: %v", err)
			} else if cause, perm := classifyPreTurnError(err); perm {
				t.Fatalf("prepareRemoteAgyTurn infra error classified permanent (cause=%q): %v", cause, err)
			}

			if _, err := workspace.ScanRemoteWorkspaceHarnessConfig(ctx, workspace.RemoteHarnessConfigScanReq{
				Executor: badExec,
				WorkDir:  ws,
			}); err == nil {
				t.Fatalf("expected ScanRemoteWorkspaceHarnessConfig error")
			} else if errors.Is(err, workspace.ErrUntrustedHarnessConfig) {
				t.Fatalf("ScanRemoteWorkspaceHarnessConfig infra error misclassified as tamper: %v", err)
			} else if cause, perm := classifyPreTurnError(err); perm {
				t.Fatalf("ScanRemoteWorkspaceHarnessConfig infra error classified permanent (cause=%q): %v", cause, err)
			}
		})
	}

	// 2. End-to-end pre-turn gate + handlePreTurnFailure + recovery:
	//    executor drops once with ErrDriverLost during ScanRemoteWorkspaceHarnessConfig ->
	//    agent transitions to rescheduling (NOT blocked with untrusted_harness_config,
	//    0 tamper events, queued inbox item preserved!), and once executor recovers
	//    the scan succeeds cleanly!
	ds, err := store.OpenDaemonStore(filepath.Join(t.TempDir(), "daemon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ds.Close() })
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "test-leader", "orchestrator", 30*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{LeaseKey: store.LeaderLeaseKey, HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	agentID := "agt_b3_transient_scan"
	if _, err := ds.SpawnManagedAgent(fence, store.SpawnManagedAgentReq{
		Agent: store.Agent{
			ID:      agentID,
			Name:    "b3-transient",
			SpecRef: "remote-agy",
			Harness: "agy",
			State:   store.AgentStateSleeping,
		},
		WorkDir:         ws,
		EnvironmentKind: store.EnvKindRemoteSandbox,
		DriverName:      "cloud",
		WorkspaceID:     "ws_b3_transient",
		InitialPrompt:   "preserved prompt across driver drop",
		InitialSenderID: "human:test",
	}, now); err != nil {
		t.Fatal(err)
	}

	sink := &b3CaptureSink{}
	orch := &Orchestrator{
		cfg: Config{
			Store:                 ds,
			MaxRescheduleAttempts: 3,
			RescheduleBaseDelay:   time.Second,
			Now:                   func() time.Time { return now },
			EventSink:             sink,
		},
		rescheduleAttempts: make(map[string]int),
		autoRetries:        make(map[string]*agentAutoRetryState),
	}

	flakyExec := &faultOnceRemoteExec{
		inner:    &agyTestLocalCwdExec{workDir: ws},
		faultErr: sandboxdriver.ErrDriverLost,
	}
	flakyExec.remaining.Store(1)

	// Run scan against flakyExec (simulating runPreTurnRemoteHarnessConfigGate's exact wrapping).
	_, scanErr := workspace.ScanRemoteWorkspaceHarnessConfig(ctx, workspace.RemoteHarnessConfigScanReq{
		Executor: flakyExec,
		WorkDir:  ws,
	})
	if scanErr == nil {
		t.Fatalf("expected first scan to fail with ErrDriverLost")
	}
	gateErr := error(scanErr)
	if errors.Is(gateErr, workspace.ErrUntrustedHarnessConfig) {
		t.Fatalf("first scan error must not wrap ErrUntrustedHarnessConfig: %v", gateErr)
	}

	agt, err := ds.GetAgent(agentID)
	if err != nil {
		t.Fatal(err)
	}
	orch.handlePreTurnFailure(fence, agt, gateErr)

	agtAfter, err := ds.GetAgent(agentID)
	if err != nil {
		t.Fatal(err)
	}
	if agtAfter.Blocked || agtAfter.BlockedKind == workspace.BlockedKindUntrustedHarnessConfig {
		t.Fatalf("agent must NOT be blocked on transient driver drop, got blocked=%v kind=%q", agtAfter.Blocked, agtAfter.BlockedKind)
	}
	if agtAfter.State != store.AgentStateRescheduling {
		t.Fatalf("expected agent state=%q after transient driver drop, got %q", store.AgentStateRescheduling, agtAfter.State)
	}
	queued, err := ds.ListAgentInbox(agentID, "queued", 10)
	if err != nil || len(queued) != 1 || queued[0].Body != "preserved prompt across driver drop" {
		t.Fatalf("expected queued inbox item preserved across transient retry, got %+v err=%v", queued, err)
	}
	for _, ev := range sink.events {
		if ev.Type == workspace.EventTypeUntrustedHarnessConfigBlocked || ev.Type == workspace.EventTypeUntrustedHarnessConfigDetected {
			t.Fatalf("must emit ZERO tamper events on transient driver drop, got %+v", ev)
		}
	}

	// Once executor recovers, the next scan succeeds cleanly!
	res2, err2 := workspace.ScanRemoteWorkspaceHarnessConfig(ctx, workspace.RemoteHarnessConfigScanReq{
		Executor: flakyExec,
		WorkDir:  ws,
	})
	if err2 != nil || !res2.Allowed {
		t.Fatalf("expected recovered scan to succeed and allow clean workspace, got res=%+v err=%v", res2, err2)
	}
}

type b3CaptureSink struct {
	events []adapter.Event
}

func (s *b3CaptureSink) EmitEvent(ev adapter.Event)    { s.events = append(s.events, ev) }
func (s *b3CaptureSink) EmitUsage(adapter.UsageRecord) {}

// TestRemoteModeBAgy_SiblingDirCapFailsClosedAndEmitsEvent proves that when
// outside-workspace sibling-directory enumeration hits max_per_parent (512),
// BOTH the Python and Node helpers fail closed (exit 46) rather than silently
// truncating the deny list, the error stays transient (not tamper), BeforeStart
// emits a durable `remote.agy_sibling_dir_cap_exceeded` event, and agy is never
// launched.
func TestRemoteModeBAgy_SiblingDirCapFailsClosedAndEmitsEvent(t *testing.T) {
	ctx := context.Background()
	root := cleanAgyTestRoot(t)
	crowded := filepath.Join(root, "crowded")
	ws := filepath.Join(crowded, "ws")
	home := filepath.Join(root, "yoke-home")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 515; i++ {
		if err := os.Mkdir(filepath.Join(crowded, fmt.Sprintf("sib-%04d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fakeBin := filepath.Join(root, "agy")
	binBody := []byte("#!/bin/sh\necho 1.5.31\n")
	if err := os.WriteFile(fakeBin, binBody, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(binBody)
	wantSHA := hex.EncodeToString(sum[:])

	ex := &agyTestLocalCwdExec{workDir: ws}

	// 1. Direct Python & Node helper exit-46 fail-closed checks.
	if _, err := os.Stat("/usr/bin/python3"); err == nil {
		res, err := workspace.RunHardenedRemoteScript(ctx, ex, workspace.HardenedRemoteScriptReq{
			Tag:      "test-py-cap",
			PyScript: pyScrubAgyHomeAndStatDBScript,
			Args:     []string{home, "", ws},
		})
		if err != nil {
			t.Fatalf("python cap helper exec error: %v", err)
		}
		if res.ExitCode != 46 || !strings.Contains(res.Stdout, `"cap_exceeded": true`) {
			t.Fatalf("python helper must fail closed with exit 46 on cap exceeded, got exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
		}
	}
	if _, err := os.Stat("/usr/bin/node"); err == nil {
		res, err := workspace.RunHardenedRemoteScript(ctx, ex, workspace.HardenedRemoteScriptReq{
			Tag:        "test-node-cap",
			NodeScript: nodeScrubAgyHomeAndStatDBScript,
			Args:       []string{home, "", ws},
		})
		if err != nil {
			t.Fatalf("node cap helper exec error: %v", err)
		}
		if res.ExitCode != 46 || !strings.Contains(res.Stdout, `"cap_exceeded":true`) {
			t.Fatalf("node helper must fail closed with exit 46 on cap exceeded, got exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
		}
	}

	// 2. End-to-end buildRemoteAgyTransport BeforeStart: fails closed with
	//    *agySiblingDirCapExceededError (transient, never tamper), emits durable
	//    `remote.agy_sibling_dir_cap_exceeded` event, and never launches agy.
	sink := &b3CaptureSink{}
	orch := &Orchestrator{
		cfg: Config{
			EventSink: sink,
			Now:       time.Now,
		},
	}
	entry := &remoteDriverEntry{
		name: "cloud",
		cfg: RemoteDriverConfig{
			Name:          "cloud",
			AgyGatewayURL: "https://gateway.example.invalid",
		},
	}
	live := &liveRemoteSandbox{
		sandboxID:  "sb-cap-test",
		driverName: "cloud",
	}
	agt := store.Agent{ID: "agt_sf2_cap", Harness: agy.HarnessID}
	pol := adapter.PolicyProfile{PermissionMode: "auto", Model: "gemini-2.5-pro"}
	tr, err := orch.buildRemoteAgyTransport(
		entry, live, agt, pol, nil, nil,
		home, fakeBin, wantSHA, "1.5.31", ws, "sb-cap-test", "", ex,
		"", "cloud", "",
	)
	if err != nil {
		t.Fatalf("buildRemoteAgyTransport: %v", err)
	}
	agyTr, ok := tr.(agy.BeforeStartHook)
	if !ok {
		t.Fatalf("transport does not implement agy.BeforeStartHook")
	}
	agentName, _ := agy.GenerateRandomAgentName()
	_, berr := agyTr.BeforeStart(ctx, agy.BeforeStartReq{
		AgentName:     agentName,
		ToolWhitelist: []string{"read_file", "write_file", "edit_file", "update_steps"},
		Policy:        pol,
	})
	if berr == nil {
		t.Fatalf("expected BeforeStart to fail closed when sibling-dir cap exceeded")
	}
	var capErr *agySiblingDirCapExceededError
	if !errors.As(berr, &capErr) {
		t.Fatalf("expected *agySiblingDirCapExceededError, got %T: %v", berr, berr)
	}
	if errors.Is(berr, workspace.ErrUntrustedHarnessConfig) {
		t.Fatalf("cap exceeded must stay transient, not ErrUntrustedHarnessConfig: %v", berr)
	}
	if cause, isPerm := classifyPreTurnError(berr); isPerm {
		t.Fatalf("cap exceeded must classify transient, got permanent (cause=%q): %v", cause, berr)
	}
	foundEv := false
	for _, ev := range sink.events {
		if ev.Type == "remote.agy_sibling_dir_cap_exceeded" && ev.AgentID == agt.ID {
			foundEv = true
		}
	}
	if !foundEv {
		t.Fatalf("expected durable remote.agy_sibling_dir_cap_exceeded event, got %+v", sink.events)
	}
}
