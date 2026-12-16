package opencode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/testutil/fakeopencode"
)

var (
	fakeBinOnce sync.Once
	fakeBinPath string
	fakeBinErr  error
)

func getSharedFakeBinary(t *testing.T) string {
	t.Helper()
	fakeBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "yoke-fake-opencode-bin-*")
		if err != nil {
			fakeBinErr = err
			return
		}
		bin := filepath.Join(dir, "fake-opencode")
		cmd := exec.Command("go", "build", "-o", bin, "../../../scripts/fake-opencode")
		out, err := cmd.CombinedOutput()
		if err != nil {
			fakeBinErr = errors.New(err.Error() + ": " + string(out))
			return
		}
		fakeBinPath = bin
	})
	if fakeBinErr != nil {
		t.Fatalf("build fake-opencode: %v", fakeBinErr)
	}
	return fakeBinPath
}

type testEnv struct {
	t        *testing.T
	dir      string
	stateDir string
	ds       *store.DaemonStore
	adp      *Adapter
}

func newTestEnv(t *testing.T, tweak func(*Config)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "fake-state")
	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	cfg := Config{
		Binary:         getSharedFakeBinary(t),
		Store:          ds,
		LeaseTTL:       5 * time.Second,
		StartupTimeout: 5 * time.Second,
		SleepTimeout:   3 * time.Second,
	}
	if tweak != nil {
		tweak(&cfg)
	}
	adp, err := New(cfg)
	if err != nil {
		t.Fatalf("New adapter: %v", err)
	}
	t.Cleanup(func() { _ = adp.Close() })

	return &testEnv{
		t:        t,
		dir:      dir,
		stateDir: stateDir,
		ds:       ds,
		adp:      adp,
	}
}

func (e *testEnv) policy() adapter.PolicyProfile {
	return adapter.PolicyProfile{
		Model:          "anthropic/fake-model-v2",
		ReportCapBytes: 2048,
		Env: map[string]string{
			"FAKE_OPENCODE_STATE_DIR": e.stateDir,
		},
	}
}

type collectingSink struct {
	mu     sync.Mutex
	events []adapter.Event
	usages []adapter.UsageRecord
	onEv   func(adapter.Event)
	onUse  func(adapter.UsageRecord)
}

func (s *collectingSink) EmitEvent(ev adapter.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	cb := s.onEv
	s.mu.Unlock()
	if cb != nil {
		cb(ev)
	}
}

func (s *collectingSink) EmitUsage(u adapter.UsageRecord) {
	s.mu.Lock()
	s.usages = append(s.usages, u)
	cb := s.onUse
	s.mu.Unlock()
	if cb != nil {
		cb(u)
	}
}

func (s *collectingSink) Events() []adapter.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events)
}

func assertFloatNear(t *testing.T, got, want float64, label string) {
	t.Helper()
	if math.Abs(got-want) > 1e-9 {
		t.Fatalf("%s: got %.6f, want %.6f", label, got, want)
	}
}

func procAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	statPath := filepath.Join("/proc", strconv.Itoa(pid), "stat")
	raw, err := os.ReadFile(statPath)
	if err != nil {
		return false
	}
	// Format: "<pid> (<comm>) <state> ..."; comm may contain spaces or ')'.
	if idx := strings.LastIndexByte(string(raw), ')'); idx >= 0 && idx+2 < len(raw) {
		state := raw[idx+2]
		if state == 'Z' || state == 'X' || state == 'x' {
			return false
		}
	}
	return true
}

func startFakeHTTPServer(t *testing.T, opts fakeopencode.Options) (string, *fakeopencode.Server) {
	t.Helper()
	srv, err := fakeopencode.NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})
	return ts.URL, srv
}

func TestSharedServerModeTwoAgentsShareOnePIDAndSleepPreservesServer(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()

	// Start 2 agents concurrently on shared server mode (Standalone: false).
	// Give them distinct per-session AllowedTools/DisallowedTools to verify safe sharing!
	polA := env.policy()
	polA.PermissionMode = "bypassPermissions"
	polA.AllowedTools = []string{"Read"}
	polA.DisallowedTools = []string{"Bash"}

	polB := env.policy()
	polB.PermissionMode = "bypassPermissions"
	polB.AllowedTools = []string{"Read", "Bash"}

	respA, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agent-a",
		SessionID: "ses-a",
		WorkDir:   env.dir,
		WakeMode:  adapter.WakeModeFresh,
		Policy:    polA,
	})
	if err != nil {
		t.Fatalf("StartOrWake agent-a: %v", err)
	}
	respB, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agent-b",
		SessionID: "ses-b",
		WorkDir:   env.dir,
		WakeMode:  adapter.WakeModeFresh,
		Policy:    polB,
	})
	if err != nil {
		t.Fatalf("StartOrWake agent-b: %v", err)
	}

	if respA.PID <= 0 || respA.PID != respB.PID {
		t.Fatalf("expected both agents to share 1 server PID: a=%d b=%d", respA.PID, respB.PID)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 1 || pids[0] != respA.PID {
		t.Fatalf("expected exactly 1 shared server PID in OwnedPIDs, got %v", pids)
	}

	// Verify shared server ALSO runs inside its own sealed isolated XDG root!
	sharedRoot := env.adp.SharedServerRoot()
	if sharedRoot == "" {
		t.Fatalf("expected non-empty SharedServerRoot")
	}
	dbgReq, _ := http.NewRequest(http.MethodGet, env.adp.SharedServerURL()+"/api/debug/env", nil)
	dbgReq.SetBasicAuth("opencode", env.adp.sharedServerPassword())
	dbgResp, err := http.DefaultClient.Do(dbgReq)
	if err != nil || dbgResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/debug/env on shared server: err=%v resp=%v", err, dbgResp)
	}
	var dbg map[string]any
	_ = json.NewDecoder(dbgResp.Body).Decode(&dbg)
	_ = dbgResp.Body.Close()
	for _, k := range []string{"home", "xdg_config_home", "xdg_data_home", "xdg_state_home", "xdg_cache_home", "cwd"} {
		v, _ := dbg[k].(string)
		if !strings.HasPrefix(v, sharedRoot) {
			t.Fatalf("shared server %s=%q outside sharedRoot %q", k, v, sharedRoot)
		}
	}
	if dbg["opencode_disable_project_config"] != "true" {
		t.Fatalf("shared server missing OPENCODE_DISABLE_PROJECT_CONFIG=true: %+v", dbg)
	}

	// Run turns concurrently on both agents to verify zero cross-session SSE event leakage!
	var wg sync.WaitGroup
	var outA, outB adapter.TaskOutcome
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		outA, errA = env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agent-a", TaskID: "t-a", Prompt: "REMEMBER:ALPHA-1"}, nil)
	}()
	go func() {
		defer wg.Done()
		outB, errB = env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agent-b", TaskID: "t-b", Prompt: "REMEMBER:BETA-2"}, nil)
	}()
	wg.Wait()

	if errA != nil || !strings.Contains(outA.Report, "ALPHA-1") {
		t.Fatalf("agent-a turn failed or leaked: out=%+v err=%v", outA, errA)
	}
	if errB != nil || !strings.Contains(outB.Report, "BETA-2") {
		t.Fatalf("agent-b turn failed or leaked: out=%+v err=%v", outB, errB)
	}

	// Verify per-session enforcement on shared server: agent-a blocks shell, agent-b allows shell!
	outShellA, err := env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agent-a", TaskID: "t-a-shell", Prompt: "TOOL:shell"}, nil)
	if err != nil || !strings.Contains(outShellA.Report, "TOOL_DENIED:shell") {
		t.Fatalf("agent-a should deny shell: out=%+v err=%v", outShellA, err)
	}
	outShellB, err := env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agent-b", TaskID: "t-b-shell", Prompt: "TOOL:shell"}, nil)
	if err != nil || !strings.Contains(outShellB.Report, "TOOL_OK:shell") {
		t.Fatalf("agent-b should allow shell: out=%+v err=%v", outShellB, err)
	}

	// Sleep agent-a: lease released, shared server MUST stay alive for agent-b!
	if err := env.adp.Sleep(ctx, "agent-a"); err != nil {
		t.Fatalf("Sleep agent-a: %v", err)
	}
	if _, err := env.ds.GetSessionLease(respA.SessionKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected agent-a lease released, got %v", err)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 1 || pids[0] != respA.PID {
		t.Fatalf("shared server should remain alive after sleeping agent-a: pids=%v", pids)
	}

	// agent-b still completes warm turns cleanly.
	outB2, err := env.adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agent-b", TaskID: "t-b2", Prompt: "RECALL"}, nil)
	if err != nil || !strings.Contains(outB2.Report, "BETA-2") {
		t.Fatalf("agent-b warm recall failed: out=%+v err=%v", outB2, err)
	}
	assertFloatNear(t, outB2.UsageDelta.CostUSD, 0.000600, "agent-b warm delta")
}

func TestSharedServerPolicyMismatchFailsClosedAndReleasesLease(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()

	pol1 := env.policy()
	pol1.Trimmed = true
	pol1.MCPConfigJSON = `{"mcpServers":{}}`
	pol1.SettingsJSON = `{"compaction":{"compact_at":"80%","keep_tail":"24k"}}`

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-1",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   pol1,
	}); err != nil {
		t.Fatalf("StartOrWake agent-1: %v", err)
	}

	// Second agent with DIFFERENT server-level MCP config MUST fail closed with ErrPolicyMismatchSharedServer!
	polDiffMCP := env.policy()
	polDiffMCP.MCPConfigJSON = `{"mcpServers":{"docs-ro":{"enabled":true}}}`
	polDiffMCP.SettingsJSON = pol1.SettingsJSON

	_, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:    "agent-diff-mcp",
		SessionKey: "ses_mismatch_mcp",
		WorkDir:    env.dir,
		WakeMode:   adapter.WakeModeFresh,
		Policy:     polDiffMCP,
	})
	if !errors.Is(err, ErrPolicyMismatchSharedServer) {
		t.Fatalf("expected ErrPolicyMismatchSharedServer for different MCP config, got %v", err)
	}
	if _, lerr := env.ds.GetSessionLease("ses_mismatch_mcp"); !errors.Is(lerr, store.ErrNotFound) {
		t.Fatalf("lease must be released on ErrPolicyMismatchSharedServer, got %v", lerr)
	}

	// Second agent with DIFFERENT server-level SettingsJSON MUST ALSO fail closed!
	polDiffSettings := env.policy()
	polDiffSettings.Trimmed = true
	polDiffSettings.MCPConfigJSON = pol1.MCPConfigJSON
	polDiffSettings.SettingsJSON = `{"compaction":{"compact_at":"50%","keep_tail":"12k"}}`

	_, err = env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:    "agent-diff-settings",
		SessionKey: "ses_mismatch_settings",
		WorkDir:    env.dir,
		WakeMode:   adapter.WakeModeFresh,
		Policy:     polDiffSettings,
	})
	if !errors.Is(err, ErrPolicyMismatchSharedServer) {
		t.Fatalf("expected ErrPolicyMismatchSharedServer for different SettingsJSON, got %v", err)
	}
	if _, lerr := env.ds.GetSessionLease("ses_mismatch_settings"); !errors.Is(lerr, store.ErrNotFound) {
		t.Fatalf("lease must be released on settings mismatch, got %v", lerr)
	}
}

func TestManagedServerAuthEnforcementAndPasswordNeverLeaks(t *testing.T) {
	// Test BOTH shared mode and standalone mode auth (401 unauth vs 200 auth) + password secret hygiene!
	envShared := newTestEnv(t, nil)
	ctx := context.Background()

	pol := envShared.policy()
	pol.PermissionMode = "bypassPermissions"
	resp, err := envShared.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-auth",
		WorkDir:  envShared.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   pol,
	})
	if err != nil {
		t.Fatalf("StartOrWake shared: %v", err)
	}

	pw := envShared.adp.sharedServerPassword()
	if len(pw) != 64 {
		t.Fatalf("expected 64-char random hex password, got len=%d", len(pw))
	}

	// Unauthenticated /api/info and /api/config MUST return HTTP 401.
	for _, path := range []string{"/api/info", "/api/config"} {
		r, gerr := http.Get(envShared.adp.SharedServerURL() + path)
		if gerr != nil {
			t.Fatalf("unauth GET %s: %v", path, gerr)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth GET %s status=%d, want 401", path, r.StatusCode)
		}
	}

	// Run a turn and capture all C6 events; assert password NEVER appears in C6 events, Descriptor, or argv!
	sink := &collectingSink{}
	out, err := envShared.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-auth",
		TaskID:  "tsk-auth-1",
		Prompt:  "TOOL_CALL inspect",
	}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask: out=%+v err=%v", out, err)
	}

	evBytes, _ := json.Marshal(sink.Events())
	if strings.Contains(string(evBytes), pw) {
		t.Fatalf("server password leaked into C6 events!")
	}
	descBytes, _ := json.Marshal(envShared.adp.Descriptor())
	if strings.Contains(string(descBytes), pw) {
		t.Fatalf("server password leaked into HarnessDescriptor!")
	}
	invBytes, err := os.ReadFile(filepath.Join(envShared.stateDir, "invocations.jsonl"))
	if err != nil {
		t.Fatalf("read invocations.jsonl: %v", err)
	}
	if strings.Contains(string(invBytes), pw) {
		t.Fatalf("server password leaked into invocations.jsonl / argv!")
	}

	// Also verify PTY cmd.Args does NOT contain the password (only cmd.Env carries OPENCODE_SERVER_PASSWORD).
	var ptyArgs []string
	var sawEnvPW bool
	origRunner := envShared.adp.defaultPTYRunner
	envShared.adp.cfg.PTYRunner = func(pctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
		ptyArgs = slices.Clone(cmd.Args)
		for _, kv := range cmd.Env {
			if kv == "OPENCODE_SERVER_PASSWORD="+pw {
				sawEnvPW = true
			}
		}
		return origRunner(pctx, cmd, req)
	}
	var ptyOut bytes.Buffer
	if err := envShared.adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "agent-auth",
		NativeSessionID: resp.NativeSessionID,
		WorkDir:         envShared.dir,
		Policy:          pol,
		Stdin:           strings.NewReader("/exit\n"),
		Stdout:          &ptyOut,
		Stderr:          &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("AttachPTY: %v", err)
	}
	for _, arg := range ptyArgs {
		if strings.Contains(arg, pw) {
			t.Fatalf("server password leaked into PTY argv: %v", ptyArgs)
		}
	}
	if !sawEnvPW || !strings.Contains(ptyOut.String(), "healthy=true") {
		t.Fatalf("PTY did not authenticate via OPENCODE_SERVER_PASSWORD env: sawEnvPW=%v out=%q", sawEnvPW, ptyOut.String())
	}

	// Standalone servers MUST get distinct random passwords and reject unauthenticated requests with 401.
	envStd := newTestEnv(t, func(cfg *Config) { cfg.Standalone = true })
	if _, err := envStd.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "std-auth-1", WorkDir: envStd.dir, WakeMode: adapter.WakeModeFresh, Policy: adapter.PolicyProfile{ReportCapBytes: 2048},
	}); err != nil {
		t.Fatalf("StartOrWake std-auth-1: %v", err)
	}
	if _, err := envStd.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "std-auth-2", WorkDir: envStd.dir, WakeMode: adapter.WakeModeFresh, Policy: adapter.PolicyProfile{ReportCapBytes: 2048},
	}); err != nil {
		t.Fatalf("StartOrWake std-auth-2: %v", err)
	}
	w1 := envStd.adp.getWorker("std-auth-1")
	w2 := envStd.adp.getWorker("std-auth-2")
	if w1.serverPassword == "" || w2.serverPassword == "" || w1.serverPassword == w2.serverPassword || w1.serverPassword == pw {
		t.Fatalf("expected unique random passwords per managed server")
	}
	rStd, err := http.Get(w1.serverURL + "/api/info")
	if err != nil {
		t.Fatalf("unauth GET standalone /api/info: %v", err)
	}
	_ = rStd.Body.Close()
	if rStd.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated on standalone server, got %d", rStd.StatusCode)
	}
}

func TestPolicyEnforcedOnFakeOpenCodeDeniedToolAndMCPBlocked(t *testing.T) {
	const pw = "policy-test-pw"
	tsURL, srv := startFakeHTTPServer(t, fakeopencode.Options{
		StateDir: t.TempDir(),
		Password: pw,
	})
	env := newTestEnv(t, func(cfg *Config) {
		cfg.ServerURL = tsURL
		cfg.ServerPassword = pw
	})
	ctx := context.Background()

	pol := adapter.PolicyProfile{
		Model:           "anthropic/fake-model-v2",
		PermissionMode:  "bypassPermissions",
		AllowedTools:    []string{"Read"},
		DisallowedTools: []string{"Bash"},
		MCPConfigJSON:   `{"mcpServers":{}}`,
		Trimmed:         true,
		ReportCapBytes:  2048,
	}

	start, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-policy",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   pol,
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	// Assert on the Permission.Ruleset actually received by fakeopencode!
	gotRules := srv.SessionPermissions(start.NativeSessionID)
	if len(gotRules) == 0 {
		t.Fatalf("fakeopencode received empty Permission.Ruleset")
	}
	hasDenyShell, hasDenyBash, hasDenyMCP, hasAllowRead := false, false, false, false
	for _, r := range gotRules {
		if r.Action == "shell" && r.Effect == "deny" {
			hasDenyShell = true
		}
		if r.Action == "bash" && r.Effect == "deny" {
			hasDenyBash = true
		}
		if r.Action == "mcp_*" && r.Effect == "deny" {
			hasDenyMCP = true
		}
		if r.Action == "read" && r.Effect == "allow" {
			hasAllowRead = true
		}
	}
	if !hasDenyShell || !hasDenyBash || !hasDenyMCP || !hasAllowRead {
		t.Fatalf("expected shell/bash/mcp_* deny + read allow in received ruleset, got %+v", gotRules)
	}

	// 1. Denied tools (shell, bash, mcp_secret_query) MUST fail with tool.result is_error=true and NEVER execute!
	for _, tool := range []string{"shell", "bash", "mcp_secret_query"} {
		sink := &collectingSink{}
		out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "agent-policy",
			TaskID:  "tsk-deny-" + tool,
			Prompt:  "TOOL:" + tool,
		}, sink)
		if err != nil || !strings.Contains(out.Report, "TOOL_DENIED:"+tool) {
			t.Fatalf("expected TOOL_DENIED:%s, got out=%+v err=%v", tool, out, err)
		}
		sawToolErr := false
		for _, ev := range sink.Events() {
			if ev.Type == "tool.result" && ev.Payload["is_error"] == true {
				sawToolErr = true
			}
		}
		if !sawToolErr {
			t.Fatalf("expected C6 tool.result is_error=true for denied tool %s", tool)
		}
	}

	// 2. Allowed tool (read) MUST succeed and execute!
	outRead, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-policy",
		TaskID:  "tsk-allow-read",
		Prompt:  "TOOL:read",
	}, nil)
	if err != nil || !strings.Contains(outRead.Report, "TOOL_OK:read") {
		t.Fatalf("expected TOOL_OK:read, got out=%+v err=%v", outRead, err)
	}

	denied := srv.DeniedToolAttempts(start.NativeSessionID)
	executed := srv.ExecutedTools(start.NativeSessionID)
	for _, tool := range []string{"shell", "bash", "mcp_secret_query"} {
		if !slices.Contains(denied, tool) {
			t.Fatalf("expected %s in fakeopencode DeniedToolAttempts, got %v", tool, denied)
		}
		if slices.Contains(executed, tool) {
			t.Fatalf("denied tool %s unexpectedly executed: %v", tool, executed)
		}
	}
	if !slices.Contains(executed, "read") {
		t.Fatalf("expected read in fakeopencode ExecutedTools, got %v", executed)
	}
}

func TestStandaloneModeSpawnsPrivateServerAndTearsDownToZeroProcessesOnSleep(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.Standalone = true
	})
	ctx := context.Background()

	policy := adapter.PolicyProfile{
		Model:          "anthropic/fake-model-v2",
		ReportCapBytes: 2048,
	}

	resp1, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "standalone-1",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   policy,
	})
	if err != nil {
		t.Fatalf("StartOrWake standalone-1: %v", err)
	}
	if resp1.PID <= 0 || !procAlive(resp1.PID) {
		t.Fatalf("expected live standalone server PID, got %d", resp1.PID)
	}

	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "standalone-1",
		TaskID:  "tsk-s1",
		Prompt:  "REMEMBER:JAIL-SAFE-99",
	}, nil)
	if err != nil || !strings.Contains(out1.Report, "JAIL-SAFE-99") {
		t.Fatalf("standalone turn 1: out=%+v err=%v", out1, err)
	}

	if err := env.adp.Sleep(ctx, "standalone-1"); err != nil {
		t.Fatalf("Sleep standalone-1: %v", err)
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 0 {
		t.Fatalf("expected 0 OwnedPIDs after standalone Sleep, got %v", pids)
	}
	if procAlive(resp1.PID) {
		t.Fatalf("standalone server PID %d still alive after Sleep", resp1.PID)
	}

	resp2, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "standalone-1",
		NativeSessionID: resp1.NativeSessionID,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          policy,
	})
	if err != nil {
		t.Fatalf("resume standalone-1: %v", err)
	}
	if !resp2.Resumed || resp2.PID == resp1.PID || resp2.PID <= 0 {
		t.Fatalf("expected resumed standalone with new PID: resp1=%+v resp2=%+v", resp1, resp2)
	}

	out2, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "standalone-1",
		TaskID:  "tsk-s2",
		Prompt:  "RECALL",
	}, nil)
	if err != nil || !strings.Contains(out2.Report, "JAIL-SAFE-99") {
		t.Fatalf("standalone resumed recall: out=%+v err=%v", out2, err)
	}
	assertFloatNear(t, out2.UsageDelta.CostUSD, 0.000600, "standalone resumed delta (no double counting)")
}

func TestRunTaskEventsCapReportUnknownEventsAndCostReset(t *testing.T) {
	tsURL, _ := startFakeHTTPServer(t, fakeopencode.Options{StateDir: t.TempDir()})
	env := newTestEnv(t, func(cfg *Config) {
		cfg.ServerURL = tsURL
	})
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-events",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	// 1. Tool call + normalized C6 events + C8 usage
	sink1 := &collectingSink{}
	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-events",
		TaskID:  "tsk-tool",
		Prompt:  "TOOL_CALL inspect readme",
	}, sink1)
	if err != nil || out1.Status != adapter.TaskCompleted {
		t.Fatalf("TOOL_CALL: out=%+v err=%v", out1, err)
	}
	assertFloatNear(t, out1.UsageDelta.CostUSD, 0.001200, "turn 1 delta")
	var sawStarted, sawToolCall, sawToolRes, sawLLM, sawCompleted bool
	for _, ev := range sink1.Events() {
		switch ev.Type {
		case "turn.started":
			sawStarted = true
		case "tool.called":
			if ev.Payload["tool_name"] == "read" {
				sawToolCall = true
			}
		case "tool.result":
			if ev.Payload["tool_name"] == "read" && ev.Payload["is_error"] == false {
				sawToolRes = true
			}
		case "llm.response":
			sawLLM = true
		case "task.completed":
			sawCompleted = true
		}
	}
	if !sawStarted || !sawToolCall || !sawToolRes || !sawLLM || !sawCompleted {
		t.Fatalf("missing normalized events: started=%v call=%v res=%v llm=%v done=%v",
			sawStarted, sawToolCall, sawToolRes, sawLLM, sawCompleted)
	}

	// 2. Report cap enforcement (ReportCapBytes = 2048)
	outBig, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-events",
		TaskID:  "tsk-big",
		Prompt:  "BIG_REPORT",
	}, nil)
	if err != nil || !outBig.ReportTruncated || len(outBig.Report) > 2048 {
		t.Fatalf("BIG_REPORT cap failed: truncated=%v len=%d err=%v", outBig.ReportTruncated, len(outBig.Report), err)
	}
	if !strings.Contains(outBig.Report, "HEAD_MARKER:") || !strings.Contains(outBig.Report, ":TAIL_MARKER") {
		t.Fatalf("BIG_REPORT did not preserve head+tail markers: %q", outBig.Report)
	}

	// 3. Unknown native event preserved in RawPayload
	sinkUnk := &collectingSink{}
	outUnk, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-events",
		TaskID:  "tsk-unk",
		Prompt:  "UNKNOWN_EVENT",
	}, sinkUnk)
	if err != nil || outUnk.Status != adapter.TaskCompleted {
		t.Fatalf("UNKNOWN_EVENT: out=%+v err=%v", outUnk, err)
	}
	sawUnknown := false
	for _, ev := range sinkUnk.Events() {
		if ev.Layer == adapter.LayerHarness && ev.Type == "native.vendor.custom_metric" && len(ev.RawPayload) > 0 {
			sawUnknown = true
		}
	}
	if !sawUnknown {
		t.Fatalf("unknown native event not preserved with RawPayload: %+v", sinkUnk.Events())
	}

	// 4. Cost watermark reset emits C6 harness event "cost.watermark_reset"
	sinkReset := &collectingSink{}
	outReset, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-events",
		TaskID:  "tsk-reset",
		Prompt:  "COST_RESET",
	}, sinkReset)
	if err != nil || outReset.Status != adapter.TaskCompleted {
		t.Fatalf("COST_RESET: out=%+v err=%v", outReset, err)
	}
	assertFloatNear(t, outReset.UsageDelta.CostUSD, 0.000500, "cost reset delta")
	var resetEv *adapter.Event
	for _, ev := range sinkReset.Events() {
		if ev.Layer == adapter.LayerHarness && ev.Type == "cost.watermark_reset" {
			c := ev
			resetEv = &c
		}
	}
	if resetEv == nil {
		t.Fatalf("expected cost.watermark_reset event")
	}
	if resetEv.Payload["prev_total_usd"] == nil || resetEv.Payload["cur_total_usd"] == nil || resetEv.Payload["delta_usd"] == nil {
		t.Fatalf("cost.watermark_reset payload incomplete: %+v", resetEv.Payload)
	}
}

func TestDeliverActiveTurnGuardAndMidTurnSteer(t *testing.T) {
	tsURL, _ := startFakeHTTPServer(t, fakeopencode.Options{StateDir: t.TempDir()})
	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = tsURL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-steer",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var once sync.Once
	var fuErr, pkErr, stErr error
	sink := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				once.Do(func() {
					fuErr = env.adp.Deliver(ctx, adapter.DeliverReq{
						AgentID: "agent-steer", Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: "hold",
					})
					pkErr = env.adp.Deliver(ctx, adapter.DeliverReq{
						AgentID: "agent-steer", Mode: adapter.ModePark, Urgency: adapter.UrgencyPassive, Body: "park",
					})
					stErr = env.adp.Deliver(ctx, adapter.DeliverReq{
						AgentID: "agent-steer", Mode: adapter.ModeSteer, Urgency: adapter.UrgencyImmediate, Body: "CHANGE_COURSE",
					})
				})
			}
		},
	}

	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-steer",
		TaskID:  "tsk-steer",
		Prompt:  "STEER_WAIT run",
	}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("steer turn: out=%+v err=%v", out, err)
	}
	if !errors.Is(fuErr, adapter.ErrTurnActive) || !errors.Is(pkErr, adapter.ErrTurnActive) || stErr != nil {
		t.Fatalf("D2.8 guard mismatch: follow_up=%v park=%v steer=%v", fuErr, pkErr, stErr)
	}
	if !strings.Contains(out.Report, "STEERED:CHANGE_COURSE") {
		t.Fatalf("expected steered report, got %q", out.Report)
	}
}

func TestFencedInterruptAndCancelTask(t *testing.T) {
	tsURL, _ := startFakeHTTPServer(t, fakeopencode.Options{StateDir: t.TempDir()})
	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = tsURL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-int",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var staleErr, matchErr error
	intDone := make(chan struct{})
	var once sync.Once
	sink1 := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				once.Do(func() {
					go func() {
						defer close(intDone)
						staleErr = env.adp.Interrupt(ctx, "agent-int", 99)
						matchErr = env.adp.Interrupt(ctx, "agent-int", 1)
					}()
				})
			}
		},
	}
	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-int",
		TaskID:  "tsk-int-1",
		Prompt:  "INTERRUPT_WAIT",
	}, sink1)
	<-intDone
	if err != nil || staleErr != nil || matchErr != nil {
		t.Fatalf("interrupt errors: run=%v stale=%v match=%v", err, staleErr, matchErr)
	}
	if out1.Status != adapter.TaskFailed || !strings.Contains(out1.Error, "interrupted") {
		t.Fatalf("expected interrupted turn 1, got %+v", out1)
	}

	var cancelOnce sync.Once
	sink2 := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				cancelOnce.Do(func() {
					go func() {
						_ = env.adp.CancelTask(ctx, "agent-int", "tsk-cancel-2")
					}()
				})
			}
		},
	}
	out2, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-int",
		TaskID:  "tsk-cancel-2",
		Prompt:  "INTERRUPT_WAIT",
	}, sink2)
	if err != nil || out2.Status != adapter.TaskCanceled {
		t.Fatalf("expected TaskCanceled, got out=%+v err=%v", out2, err)
	}

	out3, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-int",
		TaskID:  "tsk-after",
		Prompt:  "still alive",
	}, nil)
	if err != nil || out3.Status != adapter.TaskCompleted {
		t.Fatalf("post-cancel turn failed: out=%+v err=%v", out3, err)
	}
}

func TestRespondPermissionValidationBeforeDeleteAndTransportRestore(t *testing.T) {
	srv, _ := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})

	var failFirstPost sync.Mutex
	shouldFailOnce := true
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/permission/") && strings.HasSuffix(r.URL.Path, "/reply") && r.Method == http.MethodPost {
			failFirstPost.Lock()
			fail := shouldFailOnce
			shouldFailOnce = false
			failFirstPost.Unlock()
			if fail {
				http.Error(w, "transient failure", http.StatusInternalServerError)
				return
			}
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})

	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-perm",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var invalidErr, transientErr, retryErr error
	var sawBlocked, sawResumed bool
	sink := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.blocked" {
				sawBlocked = true
				reqID, _ := ev.Payload["request_id"].(string)
				invalidErr = env.adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID: "agent-perm", RequestID: reqID, Behavior: "invalid_mode",
				})
				transientErr = env.adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID: "agent-perm", RequestID: reqID, Behavior: adapter.PermissionAllow,
				})
				retryErr = env.adp.RespondPermission(ctx, adapter.PermissionDecision{
					AgentID: "agent-perm", RequestID: reqID, Behavior: adapter.PermissionAllow,
				})
			}
			if ev.Layer == adapter.LayerLifecycle && ev.Type == "agent.resumed" {
				sawResumed = true
			}
		},
	}

	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-perm",
		TaskID:  "tsk-perm",
		Prompt:  "ASK_PERM shell",
	}, sink)
	if invalidErr == nil || transientErr == nil || retryErr != nil {
		t.Fatalf("permission retry sequence failed: invalid=%v transient=%v retry=%v", invalidErr, transientErr, retryErr)
	}
	if err != nil || !sawBlocked || !sawResumed || !strings.Contains(out.Report, "PERM_APPROVED") {
		t.Fatalf("permission turn failed: blocked=%v resumed=%v out=%+v err=%v", sawBlocked, sawResumed, out, err)
	}
}

func TestHandleResultKeepsTurnActiveUntilEventsEmitted(t *testing.T) {
	tsURL, _ := startFakeHTTPServer(t, fakeopencode.Options{StateDir: t.TempDir()})
	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = tsURL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-order",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var deliverDuringUsageErr, deliverDuringCompletedErr error
	var sawUsage, sawCompleted bool
	sink := adapter.CallbackSink{
		OnUsage: func(u adapter.UsageRecord) {
			sawUsage = true
			deliverDuringUsageErr = env.adp.Deliver(ctx, adapter.DeliverReq{
				AgentID: "agent-order", Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: "early",
			})
		},
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "task.completed" {
				sawCompleted = true
				deliverDuringCompletedErr = env.adp.Deliver(ctx, adapter.DeliverReq{
					AgentID: "agent-order", Mode: adapter.ModeFollowUp, Urgency: adapter.UrgencyImmediate, Body: "early2",
				})
			}
		},
	}

	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-order",
		TaskID:  "tsk-order",
		Prompt:  "check ordering",
	}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask: out=%+v err=%v", out, err)
	}
	if !sawUsage || !sawCompleted {
		t.Fatalf("missing callbacks: usage=%v completed=%v", sawUsage, sawCompleted)
	}
	if !errors.Is(deliverDuringUsageErr, adapter.ErrTurnActive) || !errors.Is(deliverDuringCompletedErr, adapter.ErrTurnActive) {
		t.Fatalf("turnActive cleared too early: usageErr=%v completedErr=%v", deliverDuringUsageErr, deliverDuringCompletedErr)
	}
}

func TestLeaseLossAbortsTurnAndTearsDownStandaloneServer(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.Standalone = true
		cfg.LeaseTTL = 120 * time.Millisecond
	})
	ctx := context.Background()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-loss",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   adapter.PolicyProfile{ReportCapBytes: 2048},
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	srvPID := resp.PID

	turnStarted := make(chan struct{})
	var startOnce sync.Once
	turnDoneCh := make(chan error, 1)
	go func() {
		_, rerr := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "agent-loss",
			TaskID:  "tsk-loss",
			Prompt:  "INTERRUPT_WAIT",
		}, adapter.CallbackSink{
			OnEvent: func(ev adapter.Event) {
				if ev.Type == "tool.called" {
					startOnce.Do(func() { close(turnStarted) })
				}
			},
		})
		turnDoneCh <- rerr
	}()

	select {
	case <-turnStarted:
	case <-time.After(3 * time.Second):
		t.Fatalf("turn did not reach tool.called")
	}

	lease, err := env.ds.GetSessionLease(resp.SessionKey)
	if err != nil {
		t.Fatalf("GetSessionLease: %v", err)
	}
	if err := env.ds.ReleaseSessionLease(resp.SessionKey, lease.HolderID, lease.FenceToken); err != nil {
		t.Fatalf("ReleaseSessionLease: %v", err)
	}
	if _, err := env.ds.AcquireSessionLease(resp.SessionKey, "other-owner", "headless", time.Minute, time.Now().UTC()); err != nil {
		t.Fatalf("AcquireSessionLease replacement: %v", err)
	}

	select {
	case <-turnDoneCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("RunTask did not abort promptly on lease loss")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(env.adp.OwnedPIDs()) == 0 && !procAlive(srvPID) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(env.adp.OwnedPIDs()) != 0 || procAlive(srvPID) {
		t.Fatalf("standalone server PID %d survived lease loss (owned=%v)", srvPID, env.adp.OwnedPIDs())
	}
}

func TestAttachPTYHandoffLeaseLossProcessGroupAndUnrelatedSessionSafety(t *testing.T) {
	// Normal handoff and unrelated-session safety checks use standard LeaseTTL so
	// host load under -race cannot spuriously expire sidLive's lease while AttachPTY runs;
	// the lease-loss sub-scenario below configures its own short-TTL adapter.
	env := newTestEnv(t, nil)
	ctx := context.Background()

	respLive, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-pty",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake sidLive: %v", err)
	}

	sidOther := "ses_other_" + uuid.NewString()
	var otherOut bytes.Buffer
	if err := env.adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "agent-pty",
		NativeSessionID: sidOther,
		WorkDir:         env.dir,
		Policy:          env.policy(),
		Stdin:           strings.NewReader("hello other\n/exit\n"),
		Stdout:          &otherOut,
		Stderr:          &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("AttachPTY sidOther: %v", err)
	}
	if !strings.Contains(otherOut.String(), "FAKE_OPENCODE_PTY") || !strings.Contains(otherOut.String(), "healthy=true") {
		t.Fatalf("unexpected PTY output: %q", otherOut.String())
	}

	outStill, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-pty",
		TaskID:  "tsk-still",
		Prompt:  "REMEMBER:STILL-AWAKE",
	}, nil)
	if err != nil || !strings.Contains(outStill.Report, "STILL-AWAKE") {
		t.Fatalf("unrelated sidLive worker was disrupted by AttachPTY on sidOther: out=%+v err=%v", outStill, err)
	}

	var ptyArgs []string
	var ptyOut bytes.Buffer
	origRunner := env.adp.defaultPTYRunner
	env.adp.cfg.PTYRunner = func(pctx context.Context, cmd *exec.Cmd, req adapter.AttachPTYReq) error {
		ptyArgs = slices.Clone(cmd.Args)
		if cmd.Cancel == nil || cmd.WaitDelay <= 0 {
			return errors.New("expected cmd.Cancel and cmd.WaitDelay configured")
		}
		return origRunner(pctx, cmd, req)
	}
	if err := env.adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "agent-pty",
		NativeSessionID: respLive.NativeSessionID,
		WorkDir:         env.dir,
		Policy:          env.policy(),
		Stdin:           strings.NewReader("interactive line\n/exit\n"),
		Stdout:          &ptyOut,
		Stderr:          &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("AttachPTY sidLive: %v", err)
	}
	if !slices.Contains(ptyArgs, "--server") || !slices.Contains(ptyArgs, "--session") || !slices.Contains(ptyArgs, respLive.NativeSessionID) {
		t.Fatalf("unexpected PTY args: %v", ptyArgs)
	}
	if _, err := env.ds.GetSessionLease(respLive.SessionKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected PTY lease released after exit, got %v", err)
	}

	grandchildFile := filepath.Join(env.dir, "pty-gc.pid")
	ptyScript := filepath.Join(env.dir, "pty-group.sh")
	scriptBody := "#!/bin/sh\nsleep 30 &\necho $! > " + grandchildFile + ".tmp\nmv " + grandchildFile + ".tmp " + grandchildFile + "\nwait\n"
	if err := os.WriteFile(ptyScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatalf("write pty script: %v", err)
	}
	tsURL, _ := startFakeHTTPServer(t, fakeopencode.Options{StateDir: env.stateDir})

	ptyAdp, err := New(Config{
		Binary:    ptyScript,
		ServerURL: tsURL,
		Store:     env.ds,
		LeaseTTL:  300 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New ptyAdp: %v", err)
	}
	defer func() { _ = ptyAdp.Close() }()

	sidLoss := "ses_pty_loss_" + uuid.NewString()
	ptyDone := make(chan error, 1)
	go func() {
		ptyDone <- ptyAdp.AttachPTY(ctx, adapter.AttachPTYReq{
			AgentID:         "agent-pty-loss",
			NativeSessionID: sidLoss,
			WorkDir:         env.dir,
			Policy:          env.policy(),
			Stdout:          &bytes.Buffer{},
			Stderr:          &bytes.Buffer{},
		})
	}()

	var ptyLease store.SessionLease
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		l, lerr := env.ds.GetSessionLease(sidLoss)
		if lerr == nil && l.Mode == "pty" {
			if b, rerr := os.ReadFile(grandchildFile); rerr == nil && strings.TrimSpace(string(b)) != "" {
				ptyLease = l
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if ptyLease.Mode != "pty" {
		select {
		case perr := <-ptyDone:
			t.Fatalf("PTY exited before acquiring lease and spawning grandchild: %v", perr)
		default:
			t.Fatalf("PTY never acquired lease or spawned grandchild")
		}
	}

	_ = env.ds.ReleaseSessionLease(sidLoss, ptyLease.HolderID, ptyLease.FenceToken)
	if _, err := env.ds.AcquireSessionLease(sidLoss, "replacement", "headless", time.Minute, time.Now().UTC()); err != nil {
		t.Fatalf("replacement lease: %v", err)
	}

	select {
	case ptyErr := <-ptyDone:
		if ptyErr == nil {
			t.Fatalf("expected AttachPTY to return cancellation error on ErrLeaseLost, got nil")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("AttachPTY did not cancel on ErrLeaseLost")
	}

	gcBytes, _ := os.ReadFile(grandchildFile)
	gcPID, _ := strconv.Atoi(strings.TrimSpace(string(gcBytes)))
	if gcPID > 0 {
		dead := false
		for i := 0; i < 30; i++ {
			if !procAlive(gcPID) {
				dead = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !dead {
			t.Fatalf("grandchild PID %d survived PTY process-group cancel", gcPID)
		}
	}
}

func TestForkDoesNotMutateSourceAndSyncMessageServerWorks(t *testing.T) {
	tsURL, _ := startFakeHTTPServer(t, fakeopencode.Options{
		StateDir:    t.TempDir(),
		SyncMessage: true,
	})
	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = tsURL })
	ctx := context.Background()

	start, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-fork",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	out1, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-fork",
		TaskID:  "tsk-f1",
		Prompt:  "REMEMBER:ROOT-STATE",
	}, nil)
	if err != nil || !strings.Contains(out1.Report, "ROOT-STATE") {
		t.Fatalf("turn 1: out=%+v err=%v", out1, err)
	}

	fResp, err := env.adp.Fork(ctx, adapter.ForkReq{
		SourceNativeID: start.NativeSessionID,
		WorkDir:        env.dir,
		Policy:         env.policy(),
	})
	if err != nil || !strings.HasPrefix(fResp.NativeSessionID, "ses_") || fResp.NativeSessionID == start.NativeSessionID {
		t.Fatalf("Fork: resp=%+v err=%v", fResp, err)
	}

	// Wake forked child -> inherits ROOT-STATE, then mutate ONLY fork to FORK-BRANCH.
	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-fork-child",
		NativeSessionID: fResp.NativeSessionID,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake fork child: %v", err)
	}
	outInherited, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-fork-child",
		TaskID:  "tsk-f-inh",
		Prompt:  "RECALL",
	}, nil)
	if err != nil || !strings.Contains(outInherited.Report, "ROOT-STATE") {
		t.Fatalf("fork child did not inherit ROOT-STATE: out=%+v err=%v", outInherited, err)
	}
	if _, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-fork-child",
		TaskID:  "tsk-f-mut",
		Prompt:  "REMEMBER:FORK-BRANCH",
	}, nil); err != nil {
		t.Fatalf("mutate fork child: %v", err)
	}

	// Source session must remain unmutated!
	outSrc, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-fork",
		TaskID:  "tsk-f2",
		Prompt:  "RECALL",
	}, nil)
	if err != nil || !strings.Contains(outSrc.Report, "ROOT-STATE") {
		t.Fatalf("source session mutated by Fork: out=%+v err=%v", outSrc, err)
	}

	outFork, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-fork-child",
		TaskID:  "tsk-f3",
		Prompt:  "RECALL",
	}, nil)
	if err != nil || !strings.Contains(outFork.Report, "FORK-BRANCH") {
		t.Fatalf("fork child recall failed: out=%+v err=%v", outFork, err)
	}
}

func TestTerminateForceAbortsAndKillsStandalone(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.Standalone = true
	})
	ctx := context.Background()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-term",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   adapter.PolicyProfile{ReportCapBytes: 2048},
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	started := make(chan struct{})
	var once sync.Once
	runDone := make(chan error, 1)
	go func() {
		_, rerr := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "agent-term",
			TaskID:  "tsk-term",
			Prompt:  "INTERRUPT_WAIT",
		}, adapter.CallbackSink{
			OnEvent: func(ev adapter.Event) {
				if ev.Type == "tool.called" {
					once.Do(func() { close(started) })
				}
			},
		})
		runDone <- rerr
	}()

	<-started
	if err := env.adp.Terminate(ctx, "agent-term"); err != nil {
		t.Fatalf("Terminate: %v", err)
	}

	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("RunTask did not unblock after Terminate")
	}

	if len(env.adp.OwnedPIDs()) != 0 || procAlive(resp.PID) {
		t.Fatalf("standalone PID %d survived Terminate (owned=%v)", resp.PID, env.adp.OwnedPIDs())
	}
	if _, err := env.ds.GetSessionLease(resp.SessionKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("lease not released on Terminate: %v", err)
	}
}

func TestStartOrWakeWaitsForDyingWorkerAndRespectsCtxDone(t *testing.T) {
	tsURL, _ := startFakeHTTPServer(t, fakeopencode.Options{StateDir: t.TempDir()})
	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = tsURL })
	ctx := context.Background()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-dying",
		WorkDir: env.dir,
		Policy:  env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	w := env.adp.getWorker("agent-dying")
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()

	shortCtx, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
	defer cancel()
	_, err = env.adp.StartOrWake(shortCtx, adapter.StartOrWakeReq{
		AgentID:         "agent-dying",
		NativeSessionID: resp.NativeSessionID,
		WorkDir:         env.dir,
		Policy:          env.policy(),
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded waiting on dying worker, got %v", err)
	}

	w.streamCancel()
	w.closeActiveStream()
	<-w.exitedCh

	resp2, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:         "agent-dying",
		NativeSessionID: resp.NativeSessionID,
		WorkDir:         env.dir,
		WakeMode:        adapter.WakeModeResume,
		Policy:          env.policy(),
	})
	if err != nil || !resp2.Resumed {
		t.Fatalf("replacement StartOrWake failed: resp=%+v err=%v", resp2, err)
	}
	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-dying",
		TaskID:  "tsk-after-dying",
		Prompt:  "alive check",
	}, nil)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask on replacement failed: out=%+v err=%v", out, err)
	}
}

func TestIdleSSEReconnectGatesRunTaskAndNeverMissesEvents(t *testing.T) {
	srv, _ := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})

	var mu sync.Mutex
	eventCalls := 0
	dropFirst := make(chan struct{})
	var dropFirstOnce sync.Once
	closeDropFirst := func() { dropFirstOnce.Do(func() { close(dropFirst) }) }

	secondEntered := make(chan struct{})
	allowSecond := make(chan struct{})
	var allowSecondOnce sync.Once
	closeAllowSecond := func() { allowSecondOnce.Do(func() { close(allowSecond) }) }

	secondConnected := make(chan struct{})
	var promptBeforeSecond atomic.Bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/event" {
			mu.Lock()
			eventCalls++
			callNum := eventCalls
			mu.Unlock()
			if callNum == 1 {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("data: {\"id\":\"evt_0\",\"type\":\"server.connected\",\"data\":{}}\n\n"))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case <-dropFirst:
				case <-r.Context().Done():
				}
				return
			}
			if callNum == 2 {
				close(secondEntered)
				select {
				case <-allowSecond:
				case <-r.Context().Done():
					return
				}
				close(secondConnected)
			}
		}
		if strings.HasSuffix(r.URL.Path, "/prompt") {
			select {
			case <-secondConnected:
			default:
				promptBeforeSecond.Store(true)
			}
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		closeDropFirst()
		closeAllowSecond()
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})

	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-reconn",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	// Deterministically drop the idle SSE stream after StartOrWake returns, then wait
	// until the worker has entered idle reconnect (streamConnected == false) before
	// invoking RunTask.
	closeDropFirst()
	select {
	case <-secondEntered:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for idle SSE reconnect attempt")
	}

	type runRes struct {
		out adapter.TaskOutcome
		err error
	}
	runDone := make(chan runRes, 1)
	go func() {
		out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "agent-reconn",
			TaskID:  "tsk-reconn",
			Prompt:  "REMEMBER:AFTER-RECONNECT",
		}, nil)
		runDone <- runRes{out: out, err: err}
	}()

	// Verify RunTask stays gated while the second SSE connection is still pending.
	select {
	case res := <-runDone:
		t.Fatalf("RunTask returned before SSE reconnect completed: out=%+v err=%v", res.out, res.err)
	case <-time.After(30 * time.Millisecond):
	}
	if promptBeforeSecond.Load() {
		t.Fatalf("RunTask posted /prompt before second SSE connection was established")
	}

	closeAllowSecond()

	var res runRes
	select {
	case res = <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for RunTask after SSE reconnect")
	}
	if res.err != nil || res.out.Status != adapter.TaskCompleted || !strings.Contains(res.out.Report, "AFTER-RECONNECT") {
		t.Fatalf("RunTask across idle SSE reconnect failed: out=%+v err=%v", res.out, res.err)
	}

	select {
	case <-secondConnected:
	default:
		t.Fatalf("expected second SSE connection to have been established")
	}
	if promptBeforeSecond.Load() {
		t.Fatalf("RunTask posted /prompt before second SSE connection was established")
	}
}

func TestIdleSSEDropDuringPreDispatchReconnectsCleanly(t *testing.T) {
	srv, _ := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})

	var mu sync.Mutex
	eventCalls := 0
	dropFirst := make(chan struct{})
	var dropFirstOnce sync.Once
	closeDropFirst := func() { dropFirstOnce.Do(func() { close(dropFirst) }) }

	secondEntered := make(chan struct{})
	allowSecond := make(chan struct{})
	var allowSecondOnce sync.Once
	closeAllowSecond := func() { allowSecondOnce.Do(func() { close(allowSecond) }) }

	secondConnected := make(chan struct{})
	var promptBeforeSecond atomic.Bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/event" {
			mu.Lock()
			eventCalls++
			callNum := eventCalls
			mu.Unlock()
			if callNum == 1 {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("data: {\"id\":\"evt_0\",\"type\":\"server.connected\",\"data\":{}}\n\n"))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case <-dropFirst:
				case <-r.Context().Done():
				}
				return
			}
			if callNum == 2 {
				close(secondEntered)
				select {
				case <-allowSecond:
				case <-r.Context().Done():
					return
				}
				close(secondConnected)
			}
		}
		if strings.HasSuffix(r.URL.Path, "/prompt") {
			select {
			case <-secondConnected:
			default:
				promptBeforeSecond.Store(true)
			}
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		closeDropFirst()
		closeAllowSecond()
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})

	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-predispatch",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	// Trigger the idle SSE drop inside turn.started (after turn reservation, before PostPrompt).
	out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-predispatch",
		TaskID:  "tsk-predispatch",
		Prompt:  "REMEMBER:PRE-DISPATCH-RECONNECT",
	}, adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "turn.started" {
				closeDropFirst()
				select {
				case <-secondEntered:
				case <-time.After(5 * time.Second):
					t.Errorf("timed out waiting for pre-dispatch SSE reconnect")
					closeAllowSecond()
					return
				}
				go func() {
					time.Sleep(20 * time.Millisecond)
					closeAllowSecond()
				}()
			}
		},
	})
	if err != nil || out.Status != adapter.TaskCompleted || !strings.Contains(out.Report, "PRE-DISPATCH-RECONNECT") {
		t.Fatalf("RunTask across pre-dispatch SSE reconnect failed: out=%+v err=%v", out, err)
	}
	if promptBeforeSecond.Load() {
		t.Fatalf("RunTask posted /prompt before second SSE connection was established")
	}
	select {
	case <-secondConnected:
	default:
		t.Fatalf("expected second SSE connection to have been established")
	}
}

func TestMidTurnSSEDisconnectFailsTurnWithoutHangAndReleasesLease(t *testing.T) {
	srv, _ := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})
	dropStream := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/event" {
			ctx, cancel := context.WithCancel(r.Context())
			go func() {
				select {
				case <-dropStream:
					cancel()
				case <-ctx.Done():
				}
			}()
			srv.Handler().ServeHTTP(w, r.WithContext(ctx))
			return
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})

	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
	ctx := context.Background()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-drop",
		WorkDir: env.dir,
		Policy:  env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var dropOnce sync.Once
	out, runErr := env.adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agent-drop",
		TaskID:  "tsk-drop",
		Prompt:  "INTERRUPT_WAIT",
	}, adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				dropOnce.Do(func() { close(dropStream) })
			}
		},
	})
	if runErr == nil || out.Status != adapter.TaskFailed {
		t.Fatalf("expected TaskFailed on mid-turn SSE drop: out=%+v err=%v", out, runErr)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, lerr := env.ds.GetSessionLease(resp.SessionKey); errors.Is(lerr, store.ErrNotFound) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("lease %q was not released after mid-turn SSE disconnect", resp.SessionKey)
}

func TestServerGeneratedSessionIDReKeysSingleWriterLease(t *testing.T) {
	srv, _ := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})
	const serverAssignedID = "ses_server_authoritative_99"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/session" && r.Method == http.MethodPost {
			req2 := r.Clone(r.Context())
			req2.Body = http.NoBody
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body == nil {
				body = map[string]any{}
			}
			body["id"] = serverAssignedID
			b, _ := json.Marshal(body)
			req2.Body = io.NopCloser(bytes.NewReader(b))
			req2.ContentLength = int64(len(b))
			srv.Handler().ServeHTTP(w, req2)
			return
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})

	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
	ctx := context.Background()

	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-srv-id",
		WorkDir: env.dir,
		Policy:  env.policy(),
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	if resp.NativeSessionID != serverAssignedID || resp.SessionKey != serverAssignedID {
		t.Fatalf("expected lease re-keyed to %q, got resp=%+v", serverAssignedID, resp)
	}

	adp2, err := New(Config{
		Binary:    getSharedFakeBinary(t),
		ServerURL: ts.URL,
		Store:     env.ds,
		LeaseTTL:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New adp2: %v", err)
	}
	defer func() { _ = adp2.Close() }()

	err = adp2.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "other-caller",
		NativeSessionID: serverAssignedID,
		WorkDir:         env.dir,
		Policy:          env.policy(),
	})
	if !errors.Is(err, store.ErrLeaseHeld) {
		t.Fatalf("expected ErrLeaseHeld on authoritative session ID, got %v", err)
	}
}

func TestStandaloneAttachPTYTearsDownPrivateServerOnExit(t *testing.T) {
	env := newTestEnv(t, func(cfg *Config) {
		cfg.Standalone = true
	})
	ctx := context.Background()

	policy := adapter.PolicyProfile{ReportCapBytes: 2048}
	resp, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "agent-std-pty",
		WorkDir:  env.dir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   policy,
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var ptyOut bytes.Buffer
	if err := env.adp.AttachPTY(ctx, adapter.AttachPTYReq{
		AgentID:         "agent-std-pty",
		NativeSessionID: resp.NativeSessionID,
		WorkDir:         env.dir,
		Policy:          policy,
		Stdin:           strings.NewReader("standalone pty check\n/exit\n"),
		Stdout:          &ptyOut,
		Stderr:          &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("AttachPTY standalone: %v", err)
	}
	if !strings.Contains(ptyOut.String(), "healthy=true") {
		t.Fatalf("standalone PTY did not reach healthy private server: %q", ptyOut.String())
	}
	if pids := env.adp.OwnedPIDs(); len(pids) != 0 {
		t.Fatalf("expected 0 OwnedPIDs after standalone AttachPTY exit, got %v", pids)
	}
}

func TestMultiStepTurnSumsTokensAndCostsPerAssistantMessageID(t *testing.T) {
	env := newTestEnv(t, nil)
	w := &worker{
		adapter:         env.adp,
		agentID:         "agent-multi-step",
		sessionID:       "ses_multi",
		sessionKey:      "ses_multi",
		nativeSessionID: "ses_multi",
		policy:          adapter.PolicyProfile{ReportCapBytes: 2048},
		pendingPerms:    make(map[string]*pendingPerm),
	}
	sink := &collectingSink{}
	doneCh := make(chan turnDone, 1)
	w.currentTask = &activeTurn{
		taskID:          "task-multi",
		sessionID:       "ses_multi",
		turnSeq:         1,
		sink:            sink,
		doneCh:          doneCh,
		finishedCh:      make(chan struct{}),
		startedAt:       env.adp.now(),
		toolNames:       make(map[string]string),
		emittedToolCall: make(map[string]bool),
		emittedToolRes:  make(map[string]bool),
		usage: usageAcc{
			stepCosts:  make(map[string]float64),
			stepTokens: make(map[string]tokenCounts),
		},
	}
	w.turnActive = true

	// Step 1 (msg_1): model metadata + tokens/cost
	w.handleWireEvent(WireEvent{
		Type: "session.step.started",
		Data: json.RawMessage(`{"sessionID":"ses_multi","assistantMessageID":"msg_1","model":{"providerID":"anthropic","id":"claude-sonnet"}}`),
	})
	w.handleWireEvent(WireEvent{
		Type: "session.step.ended",
		Data: json.RawMessage(`{
			"sessionID": "ses_multi", "assistantMessageID": "msg_1", "finish": "tool-calls", "cost": 0.02,
			"tokens": {"input": 100, "output": 30, "reasoning": 0, "cache": {"read": 500, "write_5m": 40, "write_1h": 10}}
		}`),
	})
	// Step 2 (msg_2): second assistant step after tool execution (distinct ID -> summed)
	w.handleWireEvent(WireEvent{
		Type: "session.step.ended",
		Data: json.RawMessage(`{
			"sessionID": "ses_multi", "assistantMessageID": "msg_2", "finish": "stop", "cost": 0.03,
			"tokens": {"input": 120, "output": 45, "reasoning": 0, "cache": {"read": 900, "write": 15}}
		}`),
	})
	w.handleWireEvent(WireEvent{
		Type: "session.text.ended",
		Data: json.RawMessage(`{"sessionID":"ses_multi","assistantMessageID":"msg_2","ordinal":0,"text":"done"}`),
	})
	w.handleWireEvent(WireEvent{
		Type: "session.usage.updated",
		Data: json.RawMessage(`{"sessionID":"ses_multi","cost":0.05}`),
	})
	w.handleWireEvent(WireEvent{
		Type: "session.execution.succeeded",
		Data: json.RawMessage(`{"sessionID":"ses_multi"}`),
	})

	res := <-doneCh
	if res.err != nil {
		t.Fatalf("unexpected turn err: %v", res.err)
	}
	u := res.outcome.UsageDelta
	if u.InputTokens != 220 {
		t.Errorf("InputTokens = %d, want 220 (100+120)", u.InputTokens)
	}
	if u.OutputTokens != 75 {
		t.Errorf("OutputTokens = %d, want 75 (30+45)", u.OutputTokens)
	}
	if u.CacheReadTokens != 1400 {
		t.Errorf("CacheReadTokens = %d, want 1400 (500+900)", u.CacheReadTokens)
	}
	if u.CacheWrite5mTokens != 55 {
		t.Errorf("CacheWrite5mTokens = %d, want 55 (40+15)", u.CacheWrite5mTokens)
	}
	if u.CacheWrite1hTokens != 10 {
		t.Errorf("CacheWrite1hTokens = %d, want 10", u.CacheWrite1hTokens)
	}
	if math.Abs(u.CostUSD-0.05) > 1e-9 {
		t.Errorf("CostUSD = %v, want 0.05", u.CostUSD)
	}
	if u.Provider != "anthropic" || u.Model != "claude-sonnet" {
		t.Errorf("provider/model = %q/%q, want anthropic/claude-sonnet", u.Provider, u.Model)
	}
}

func TestCancelTaskConcurrentWithStreamDisconnectNoRace(t *testing.T) {
	for iter := 0; iter < 10; iter++ {
		sseConnected := make(chan struct{}, 1)
		dropSSE := make(chan struct{})
		postEntered := make(chan struct{}, 1)

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/api/info":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"version":"2.2.6","pid":1,"urls":[],"paths":{"tmp":"/tmp"}}`))
			case r.URL.Path == "/api/session" && r.Method == http.MethodPost:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":{"id":"ses_cancel_race"}}`))
			case r.URL.Path == "/api/event" && r.Method == http.MethodGet:
				w.Header().Set("Content-Type", "text/event-stream")
				flusher, _ := w.(http.Flusher)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("data: {\"id\":\"evt_0\",\"type\":\"server.connected\",\"data\":{}}\n\n"))
				if flusher != nil {
					flusher.Flush()
				}
				select {
				case sseConnected <- struct{}{}:
				default:
				}
				<-dropSSE
			case strings.HasSuffix(r.URL.Path, "/prompt") && r.Method == http.MethodPost:
				select {
				case postEntered <- struct{}{}:
				default:
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"data":{"id":"msg_1","sessionID":"ses_cancel_race","delivery":"queue"}}`))
			case strings.HasSuffix(r.URL.Path, "/interrupt") && r.Method == http.MethodPost:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"interrupted":true}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))

		env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
		ctx := context.Background()
		if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:  "agent-cancel-race",
			WorkDir:  env.dir,
			WakeMode: adapter.WakeModeFresh,
			Policy:   env.policy(),
		}); err != nil {
			ts.Close()
			t.Fatalf("StartOrWake: %v", err)
		}
		<-sseConnected

		runDone := make(chan error, 1)
		go func() {
			_, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
				AgentID: "agent-cancel-race",
				TaskID:  "task-cancel-race",
				Prompt:  "block until disconnect",
			}, &collectingSink{})
			runDone <- err
		}()
		<-postEntered

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = env.adp.CancelTask(ctx, "agent-cancel-race", "task-cancel-race")
		}()
		go func() {
			defer wg.Done()
			close(dropSSE)
		}()
		wg.Wait()
		<-runDone

		_ = env.adp.Close()
		ts.CloseClientConnections()
		ts.Close()
	}
}

func TestPreDispatchCancelTaskEmitsSingleCanceledEvent(t *testing.T) {
	srv, _ := fakeopencode.NewServer(fakeopencode.Options{StateDir: t.TempDir()})

	var mu sync.Mutex
	eventCalls := 0
	dropFirst := make(chan struct{})
	var dropFirstOnce sync.Once
	closeDropFirst := func() { dropFirstOnce.Do(func() { close(dropFirst) }) }

	secondEntered := make(chan struct{})
	allowSecond := make(chan struct{})
	var allowSecondOnce sync.Once
	closeAllowSecond := func() { allowSecondOnce.Do(func() { close(allowSecond) }) }

	var promptCalls atomic.Int32
	var interruptCalls atomic.Int32

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/event" {
			mu.Lock()
			eventCalls++
			callNum := eventCalls
			mu.Unlock()
			if callNum == 1 {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("data: {\"id\":\"evt_0\",\"type\":\"server.connected\",\"data\":{}}\n\n"))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case <-dropFirst:
				case <-r.Context().Done():
				}
				return
			}
			if callNum == 2 {
				close(secondEntered)
				select {
				case <-allowSecond:
				case <-r.Context().Done():
					return
				}
			}
		}
		if strings.HasSuffix(r.URL.Path, "/prompt") {
			promptCalls.Add(1)
		}
		if strings.HasSuffix(r.URL.Path, "/interrupt") {
			interruptCalls.Add(1)
		}
		srv.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		closeDropFirst()
		closeAllowSecond()
		srv.Close()
		ts.CloseClientConnections()
		ts.Close()
	})

	env := newTestEnv(t, func(cfg *Config) { cfg.ServerURL = ts.URL })
	ctx := context.Background()

	if _, err := env.adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agent-predispatch-cancel",
		WorkDir: env.dir,
		Policy:  env.policy(),
	}); err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	var canceledCount atomic.Int32
	type runRes struct {
		out adapter.TaskOutcome
		err error
	}
	done := make(chan runRes, 1)
	go func() {
		out, err := env.adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "agent-predispatch-cancel",
			TaskID:  "tsk-predispatch-cancel",
			Prompt:  "should never dispatch",
		}, adapter.CallbackSink{
			OnEvent: func(ev adapter.Event) {
				switch ev.Type {
				case "turn.started":
					// Drop SSE stream before RunTask reaches PostPrompt so RunTask parks
					// deterministically in the pre-dispatch reconnect wait (!promptDispatched).
					closeDropFirst()
					select {
					case <-secondEntered:
					case <-time.After(5 * time.Second):
						t.Errorf("timed out waiting for pre-dispatch SSE reconnect")
						closeAllowSecond()
					}
				case "task.canceled":
					canceledCount.Add(1)
				}
			},
		})
		done <- runRes{out: out, err: err}
	}()

	select {
	case <-secondEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker to enter pre-dispatch SSE reconnect")
	}

	// Wait until the worker's streamConnected is false and RunTask is parked pre-dispatch.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		w := env.adp.getWorker("agent-predispatch-cancel")
		if w != nil {
			w.mu.Lock()
			parked := !w.streamConnected && w.turnActive && w.currentTask != nil && !w.currentTask.promptDispatched
			w.mu.Unlock()
			if parked {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}

	// CancelTask twice while parked pre-dispatch; both must succeed without posting /interrupt.
	if err := env.adp.CancelTask(ctx, "agent-predispatch-cancel", "tsk-predispatch-cancel"); err != nil {
		t.Fatalf("first pre-dispatch CancelTask: %v", err)
	}
	if err := env.adp.CancelTask(ctx, "agent-predispatch-cancel", "tsk-predispatch-cancel"); err != nil {
		t.Fatalf("second pre-dispatch CancelTask: %v", err)
	}

	select {
	case res := <-done:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("RunTask err=%v, want context.Canceled", res.err)
		}
		if res.out.Status != adapter.TaskCanceled {
			t.Fatalf("RunTask status=%q, want %q", res.out.Status, adapter.TaskCanceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for RunTask to cancel pre-dispatch")
	}

	// Allow the reconnected SSE stream to finish and settle briefly to ensure no late duplicate event arrives.
	closeAllowSecond()
	time.Sleep(30 * time.Millisecond)

	if got := canceledCount.Load(); got != 1 {
		t.Fatalf("task.canceled emitted %d times, want exactly 1", got)
	}
	if got := promptCalls.Load(); got != 0 {
		t.Fatalf("expected 0 /prompt calls on pre-dispatch cancel, got %d", got)
	}
	if got := interruptCalls.Load(); got != 0 {
		t.Fatalf("expected 0 /interrupt calls on pre-dispatch cancel, got %d", got)
	}
}
