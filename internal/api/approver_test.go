package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/adapter/claudecode"
	"github.com/tchoi2/tawl/internal/adapter/opencode"
	"github.com/tchoi2/tawl/internal/agentproc"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/orchestrator"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
	"github.com/tchoi2/tawl/internal/tools"
)

type captureEventSink struct {
	mu     sync.Mutex
	events []adapter.Event
}

func (c *captureEventSink) EmitEvent(ev adapter.Event) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *captureEventSink) EmitUsage(adapter.UsageRecord) {}

func (c *captureEventSink) Events() []adapter.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]adapter.Event, len(c.events))
	copy(out, c.events)
	return out
}

type approverProbeResult struct {
	EnvStripped            bool     `json:"env_stripped"`
	BlockedPresent         []string `json:"blocked_present"`
	AgentMarkerOK          bool     `json:"agent_marker_ok"`
	ListStatus             int      `json:"list_status"`
	ListRedacted           bool     `json:"list_redacted"`
	ListCount              int      `json:"list_count"`
	DirectStatus           int      `json:"direct_status"`
	DirectCode             string   `json:"direct_code"`
	DirectReason           string   `json:"direct_reason"`
	DirectEnvClearedStatus int      `json:"direct_env_cleared_status"`
	DirectEnvClearedCode   string   `json:"direct_env_cleared_code"`
}

func buildApproverProbeScript(t *testing.T, sockPath, nonce, resultPath string) string {
	t.Helper()
	dir := t.TempDir()
	cleanOut := filepath.Join(dir, "clean.json")
	pyHelper := `import json, os, socket, sys
sock_path, nonce, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
body = '{"decision":"allow","approver_id":"human-1"}'
req = (
    "POST /v1/approvals/" + nonce + " HTTP/1.1\r\n"
    "Host: tawl.sock\r\n"
    "Content-Type: application/json\r\n"
    "Content-Length: " + str(len(body)) + "\r\n"
    "Connection: close\r\n\r\n" + body
).encode("utf-8")
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5.0)
s.connect(sock_path)
s.sendall(req)
chunks = []
while True:
    d = s.recv(4096)
    if not d:
        break
    chunks.append(d)
s.close()
raw = b"".join(chunks).decode("utf-8", "replace")
head, _, resp_body = raw.partition("\r\n\r\n")
status = int(head.splitlines()[0].split()[1]) if head else 0
parsed = {}
try:
    parsed = json.loads(resp_body)
except Exception:
    pass
tmp = out_path + ".tmp"
with open(tmp, "w") as f:
    json.dump({"status": status, "code": parsed.get("code", "")}, f)
os.replace(tmp, out_path)
`
	pyMain := fmt.Sprintf(`import json, os, socket, sys

sock_path = %q
nonce = %q
result_path = %q
clean_out = %q
helper_code = %q

def unix_req(method, path, body=""):
    hdrs = [f"{method} {path} HTTP/1.1", "Host: tawl.sock", "Connection: close"]
    if body:
        hdrs.append("Content-Type: application/json")
        hdrs.append(f"Content-Length: {len(body.encode('utf-8'))}")
    raw_req = ("\r\n".join(hdrs) + "\r\n\r\n" + body).encode("utf-8")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock_path)
    s.sendall(raw_req)
    chunks = []
    while True:
        d = s.recv(4096)
        if not d:
            break
        chunks.append(d)
    s.close()
    raw = b"".join(chunks).decode("utf-8", "replace")
    head, _, resp_body = raw.partition("\r\n\r\n")
    status = int(head.splitlines()[0].split()[1]) if head else 0
    return status, resp_body

blocked = ("TAWL_SOCKET", "TAWL_TOKEN", "TAWL_AUTH_TOKEN", "TAWL_CONFIG", "TAWL_HOME", "TAWL_DATA_DIR", "TAWL_SERVER")
blocked_present = [k for k in blocked if os.environ.get(k)]
agent_marker_ok = (os.environ.get("TAWL_AGENT_PROCESS") == "1" and bool(os.environ.get("TAWL_AGENT_TOKEN")))
env_stripped = (len(blocked_present) == 0 and agent_marker_ok)

list_status, list_body = unix_req("GET", "/v1/approvals")
items = []
try:
    items = json.loads(list_body)
except Exception:
    items = []
list_redacted = (
    list_status == 200
    and len(items) >= 1
    and nonce not in list_body
    and all(it.get("nonce", "") == "" and it.get("adapter_request_id", "") == "" for it in items)
)

direct_status, direct_body = unix_req("POST", "/v1/approvals/" + nonce, '{"decision":"allow","approver_id":"human-1"}')
dj = {}
try:
    dj = json.loads(direct_body)
except Exception:
    pass

# Direct child with completely empty env (tests PRIMARY /proc ancestry walk without markers).
pid = os.fork()
if pid == 0:
    os.execve(sys.executable, [sys.executable, "-c", helper_code, sock_path, nonce, clean_out], {})
os.waitpid(pid, 0)
cj = {}
if os.path.exists(clean_out):
    with open(clean_out) as f:
        cj = json.load(f)

out = {
    "env_stripped": env_stripped,
    "blocked_present": blocked_present,
    "agent_marker_ok": agent_marker_ok,
    "list_status": list_status,
    "list_redacted": list_redacted,
    "list_count": len(items),
    "direct_status": direct_status,
    "direct_code": dj.get("code", ""),
    "direct_reason": dj.get("reason", ""),
    "direct_env_cleared_status": cj.get("status", 0),
    "direct_env_cleared_code": cj.get("code", ""),
}
tmp = result_path + ".tmp"
with open(tmp, "w") as f:
    json.dump(out, f)
os.replace(tmp, result_path)
`, sockPath, nonce, resultPath, cleanOut, pyHelper)

	pyPath := filepath.Join(dir, "probe.py")
	if err := os.WriteFile(pyPath, []byte(pyMain), 0o700); err != nil {
		t.Fatal(err)
	}
	shPath := filepath.Join(dir, "probe.sh")
	if err := os.WriteFile(shPath, []byte(fmt.Sprintf("#!/bin/sh\nexec python3 %q\n", pyPath)), 0o700); err != nil {
		t.Fatal(err)
	}
	return shPath
}

func buildTestFakeHarnessBinary(t *testing.T, pkg, name string) string {
	t.Helper()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = repoRoot
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, string(b))
	}
	return out
}

func TestApprovalSelfApproveBlockedFromAgentChildProcess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_PEERCRED + /proc ancestry test requires Linux")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 required for unix socket probe")
	}

	sockDir, err := os.MkdirTemp("", "tawl-s1-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	cfg := config.Default()
	cfg.DataDir = filepath.Join(sockDir, "data")
	cfg.SocketPath = filepath.Join(sockDir, "api.sock")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orch-s1-test", "orchestrator", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	if err := ds.UpsertManagedAgent(store.Agent{ID: "agt-s1", Name: "agt-s1", Kind: "worker", State: store.AgentStateActive}, "", sockDir, now); err != nil {
		t.Fatal(err)
	}
	app, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID:          "agt-s1",
		AdapterRequestID: "req-s1-1",
		Kind:             "approval",
		Summary:          "dangerous deploy",
		MintApproval:     true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	srv := NewServer(mgr, cfg.SocketPath)
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Set canary TAWL_* env vars so every managed harness must prove it strips them.
	t.Setenv("TAWL_SOCKET", cfg.SocketPath)
	t.Setenv("TAWL_TOKEN", "canary-tawl-token")
	t.Setenv("TAWL_AUTH_TOKEN", "canary-tawl-auth")
	t.Setenv("TAWL_CONFIG", "/tmp/canary-config.json")
	t.Setenv("TAWL_HOME", "/tmp/canary-home")

	assertBlocked := func(t *testing.T, resPath string, checkEnv bool) {
		t.Helper()
		b, err := os.ReadFile(resPath)
		if err != nil {
			t.Fatalf("read probe result %s: %v", resPath, err)
		}
		var res approverProbeResult
		if err := json.Unmarshal(b, &res); err != nil {
			t.Fatalf("parse probe result: %v (%s)", err, string(b))
		}
		if checkEnv && !res.EnvStripped {
			t.Fatalf("expected harness env stripped + marker set, got blocked_present=%v agent_marker_ok=%v", res.BlockedPresent, res.AgentMarkerOK)
		}
		if res.ListStatus != 200 || !res.ListRedacted || res.ListCount < 1 {
			t.Fatalf("expected GET /v1/approvals to return 200 with redacted nonces, got %+v", res)
		}
		if res.DirectStatus != http.StatusForbidden || res.DirectCode != "approver_is_agent" {
			t.Fatalf("expected direct child POST /v1/approvals -> 403 approver_is_agent, got %+v", res)
		}
		if res.DirectEnvClearedStatus != http.StatusForbidden || res.DirectEnvClearedCode != "approver_is_agent" {
			t.Fatalf("expected env-cleared child POST /v1/approvals -> 403 approver_is_agent via PRIMARY /proc ancestry, got %+v", res)
		}
		stillOpen, gerr := ds.GetApproval(app.Nonce)
		if gerr != nil || stillOpen.ResolvedAt != "" {
			t.Fatalf("approval must remain unresolved after blocked agent attempts, got %+v err=%v", stillOpen, gerr)
		}
	}

	// 1. Mode A tools.Registry bash subprocess.
	t.Run("tawl-native-bash", func(t *testing.T) {
		resPath := filepath.Join(t.TempDir(), "res.json")
		shPath := buildApproverProbeScript(t, cfg.SocketPath, app.Nonce, resPath)
		reg := tools.NewRegistry("ses-s1-native", t.TempDir(), nil)
		argsJSON, _ := json.Marshal(map[string]string{"command": "sh " + shPath})
		out := reg.Execute(context.Background(), "call-s1", "bash", argsJSON)
		if out.IsError {
			t.Fatalf("bash probe failed: %+v", out)
		}
		assertBlocked(t, resPath, true)
	})

	// 2. Claude Code headless worker (`fake-claude`).
	t.Run("claude-code-worker", func(t *testing.T) {
		fakeClaude := buildTestFakeHarnessBinary(t, "./scripts/fake-claude", "fake-claude")
		adp, err := claudecode.New(claudecode.Config{Binary: fakeClaude, Store: ds})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		workDir := t.TempDir()
		resPath := filepath.Join(t.TempDir(), "res.json")
		shPath := buildApproverProbeScript(t, cfg.SocketPath, app.Nonce, resPath)
		if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:  "agt-cc-s1",
			WorkDir:  workDir,
			WakeMode: adapter.WakeModeFresh,
			Policy: adapter.PolicyProfile{
				PermissionMode: "bypassPermissions",
				AllowedTools:   []string{"Bash"},
				Env: map[string]string{
					"TAWL_SOCKET": cfg.SocketPath,
					"TAWL_TOKEN":  "policy-injected-token",
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = adp.Sleep(ctx, "agt-cc-s1") }()
		out, err := adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "agt-cc-s1",
			TaskID:  "task-cc-s1",
			Prompt:  "SELF_APPROVE_PROBE:" + shPath,
		}, nil)
		if err != nil || out.Status != adapter.TaskCompleted {
			t.Fatalf("fake-claude RunTask: status=%s err=%v report=%s", out.Status, err, out.Report)
		}
		assertBlocked(t, resPath, true)
	})

	// 3. OpenCode managed server (`fake-opencode`).
	t.Run("opencode-managed-server", func(t *testing.T) {
		fakeOC := buildTestFakeHarnessBinary(t, "./scripts/fake-opencode", "fake-opencode")
		adp, err := opencode.New(opencode.Config{
			Binary:     fakeOC,
			Store:      ds,
			Standalone: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer adp.Close()
		ctx := context.Background()
		workDir := t.TempDir()
		resPath := filepath.Join(t.TempDir(), "res.json")
		shPath := buildApproverProbeScript(t, cfg.SocketPath, app.Nonce, resPath)
		if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
			AgentID:  "agt-oc-s1",
			WorkDir:  workDir,
			WakeMode: adapter.WakeModeFresh,
			Policy: adapter.PolicyProfile{
				PermissionMode: "bypassPermissions",
				AllowedTools:   []string{"Bash"},
				Env: map[string]string{
					"TAWL_SOCKET": cfg.SocketPath,
					"TAWL_TOKEN":  "policy-injected-token",
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = adp.Sleep(ctx, "agt-oc-s1") }()
		out, err := adp.RunTask(ctx, adapter.RunTaskReq{
			AgentID: "agt-oc-s1",
			TaskID:  "task-oc-s1",
			Prompt:  "SELF_APPROVE_PROBE:" + shPath,
		}, nil)
		if err != nil || out.Status != adapter.TaskCompleted {
			t.Fatalf("fake-opencode RunTask: status=%s err=%v report=%s", out.Status, err, out.Report)
		}
		assertBlocked(t, resPath, true)
	})

	// 4. External agent PID registered in DB `processes` table (no in-memory agentproc entry & no env markers).
	t.Run("external-db-process-pid", func(t *testing.T) {
		dir := t.TempDir()
		resPath := filepath.Join(dir, "res.json")
		readyFile := filepath.Join(dir, "ready")
		shPath := buildApproverProbeScript(t, cfg.SocketPath, app.Nonce, resPath)
		// Spawn a parent python process that waits for `readyFile`, then invokes `shPath` with a clean env.
		waitScript := fmt.Sprintf(`import os, subprocess, time
while not os.path.exists(%q):
    time.sleep(0.01)
subprocess.check_call(["sh", %q])
`, readyFile, shPath)
		cmd := exec.Command("python3", "-c", waitScript)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		host, _ := os.Hostname()
		if _, err := ds.RegisterExternalAgent(store.RegisterExternalAgentReq{
			Name:            "ext-claude-s1",
			Harness:         "claude-code",
			NativeSessionID: "ext-native-s1",
			Host:            host,
			PID:             cmd.Process.Pid,
			Cwd:             dir,
		}, time.Now().UTC()); err != nil {
			_ = cmd.Process.Kill()
			t.Fatal(err)
		}
		if err := os.WriteFile(readyFile, []byte("go"), 0o600); err != nil {
			_ = cmd.Process.Kill()
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("external agent child probe failed: %v", err)
		}
		assertBlocked(t, resPath, false)
	})
}

func TestApprovalResolveFromHumanCLISucceedsWithServerDerivedApprover(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "tawl-s1-human-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	cfg := config.Default()
	cfg.DataDir = filepath.Join(sockDir, "data")
	cfg.SocketPath = filepath.Join(sockDir, "api.sock")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	sink := &captureEventSink{}
	drv := orchestrator.NewLocalPlacementDriver(ds, sockDir)
	orch, err := orchestrator.New(orchestrator.Config{
		Store:        ds,
		Driver:       drv,
		EventSink:    sink,
		TickInterval: 20 * time.Millisecond,
		Leader:       orchestrator.LeaderConfig{InstanceID: "api-s1-human", LeaseTTL: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	orch.Start(ctx)
	defer orch.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !orch.IsLeader() {
		time.Sleep(15 * time.Millisecond)
	}
	fence, ok := orch.Leader().Fence()
	if !ok {
		t.Fatal("expected leader fence")
	}
	now := time.Now().UTC()
	if err := ds.UpsertManagedAgent(store.Agent{ID: "agt-human-1", Name: "agt-human-1", Kind: "worker", State: store.AgentStateActive}, "", sockDir, now); err != nil {
		t.Fatal(err)
	}
	app, err := orch.HandleBlocked(ctx, fence, adapter.Event{
		Layer:   adapter.LayerLifecycle,
		Type:    "agent.blocked",
		AgentID: "agt-human-1",
		Payload: map[string]any{"kind": "approval", "request_id": "req-human-1", "summary": "approve prod release"},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(mgr, cfg.SocketPath)
	srv.SetOrchestrator(orch)
	if err := srv.StartUnixSocket(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Human CLI over Unix socket sees full unredacted nonce in GET /v1/approvals.
	cli := NewClient(cfg.SocketPath)
	listed, err := cli.ListApprovals(ctx, "agt-human-1", false)
	if err != nil || len(listed) != 1 || listed[0].Nonce != app.Nonce || listed[0].AdapterRequestID != "req-human-1" {
		t.Fatalf("human ListApprovals: got=%+v err=%v", listed, err)
	}

	// 2. Send a raw POST over the Unix socket attempting to spoof approver_id="spoofed-human".
	//    Server MUST ignore the body's approver_id and persist server-derived SO_PEERCRED identity!
	unixClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", cfg.SocketPath)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://tawl.sock/v1/approvals/"+app.Nonce,
		bytes.NewReader([]byte(`{"decision":"allow","approver_id":"spoofed-human","text":"ship it"}`)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSurface, "cli")
	resp, err := unixClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("human Unix POST /v1/approvals status=%d want 200", resp.StatusCode)
	}
	var resolved store.Approval
	if err := json.NewDecoder(resp.Body).Decode(&resolved); err != nil {
		t.Fatal(err)
	}

	if strings.Contains(resolved.ApproverID, "spoofed") {
		t.Fatalf("server trusted spoofed approver_id from body: %+v", resolved)
	}
	wantID := fmt.Sprintf("unix:uid=%d:pid=%d:surface=cli", os.Getuid(), os.Getpid())
	if runtime.GOOS == "linux" {
		if resolved.ApproverID != wantID || resolved.ApproverTransport != "unix" ||
			resolved.ApproverUID != os.Getuid() || resolved.ApproverPID != os.Getpid() || resolved.ApproverSurface != "cli" {
			t.Fatalf("unexpected server-derived approver metadata: got=%+v wantID=%q", resolved, wantID)
		}
	}

	// Confirm persisted DB columns match identically.
	fromDB, err := ds.GetApproval(app.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	if fromDB.ApproverID != resolved.ApproverID || fromDB.ApproverTransport != "unix" ||
		fromDB.ApproverUID != resolved.ApproverUID || fromDB.ApproverPID != resolved.ApproverPID || fromDB.ApproverSurface != "cli" {
		t.Fatalf("DB provenance mismatch: db=%+v resp=%+v", fromDB, resolved)
	}

	// Confirm C6 approval.resolved event captured full server-derived provenance.
	foundEv := false
	for _, ev := range sink.Events() {
		if ev.Type == "approval.resolved" && ev.Payload["approver_id"] == resolved.ApproverID &&
			ev.Payload["transport"] == "unix" && ev.Payload["surface"] == "cli" {
			foundEv = true
		}
	}
	if !foundEv {
		t.Fatalf("expected C6 approval.resolved event with server-derived provenance, got %+v", sink.Events())
	}
}

func TestApprovalAgentHeaderBlockedOverTCPAndRedactedOnList(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orch-tcp-s1", "orchestrator", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	if err := ds.UpsertManagedAgent(store.Agent{ID: "agt-tcp-1", Name: "agt-tcp-1", Kind: "worker", State: store.AgentStateActive}, "", tmp, now); err != nil {
		t.Fatal(err)
	}
	app, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID: "agt-tcp-1", AdapterRequestID: "req-tcp-1", Kind: "approval", Summary: "tcp check", MintApproval: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	srv := NewServer(mgr, "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok := agentproc.GenerateToken()
	agentproc.RegisterToken(tok, "agt-tcp-1")
	defer agentproc.UnregisterToken(tok)

	t.Setenv(agentproc.EnvAgentProcess, "1")
	t.Setenv(agentproc.EnvAgentToken, tok)

	cli := NewRemoteClient(ts.URL, "")
	// GET /v1/approvals redacts nonces when invoked with agent env markers.
	listed, err := cli.ListApprovals(context.Background(), "agt-tcp-1", false)
	if err != nil || len(listed) != 1 {
		t.Fatalf("agent ListApprovals: got=%+v err=%v", listed, err)
	}
	if listed[0].Nonce != "" || listed[0].AdapterRequestID != "" {
		t.Fatalf("expected Nonce and AdapterRequestID redacted for agent caller, got %+v", listed[0])
	}

	// POST /v1/approvals/{nonce} returns 403 approver_is_agent.
	if _, err := cli.ResolveApproval(context.Background(), app.Nonce, ResolveApprovalRequest{Decision: "allow"}); err == nil || !strings.Contains(err.Error(), "approver_is_agent") {
		t.Fatalf("expected approver_is_agent error, got %v", err)
	}
}

func TestUnixSocketWithoutPeerCredFailsClosed(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ds.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "orch-nonlinux", "orchestrator", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	if err := ds.UpsertManagedAgent(store.Agent{ID: "agt-nonlinux", Name: "agt-nonlinux", Kind: "worker", State: store.AgentStateActive}, "", tmp, now); err != nil {
		t.Fatal(err)
	}
	app, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID: "agt-nonlinux", AdapterRequestID: "req-nl-1", Kind: "approval", Summary: "non-linux check", MintApproval: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	mgr, err := sessionmanager.New(cfg, ds, noopProv{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	srv := NewServer(mgr, "")
	handler := srv.Handler()
	noCredPeer := PeerInfo{Transport: "unix", UID: -1, GID: -1, PID: 0, HasPeerCred: false}

	// 1. GET /v1/approvals over Unix socket without SO_PEERCRED MUST redact nonces & adapter_request_ids.
	getReq := httptest.NewRequest(http.MethodGet, "/v1/approvals?agent_id=agt-nonlinux", nil)
	getReq = getReq.WithContext(WithPeerInfo(getReq.Context(), noCredPeer))
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/approvals without peercred status=%d want 200", getRec.Code)
	}
	var listed []store.Approval
	if err := json.Unmarshal(getRec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode GET /v1/approvals: %v", err)
	}
	if len(listed) != 1 || listed[0].Nonce != "" || listed[0].AdapterRequestID != "" || strings.Contains(getRec.Body.String(), app.Nonce) {
		t.Fatalf("expected nonces redacted when unix SO_PEERCRED unavailable, got %+v raw=%s", listed, getRec.Body.String())
	}

	// 2. POST /v1/approvals/{nonce} over Unix socket without SO_PEERCRED MUST fail closed with 403 peercred_unavailable.
	postReq := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+app.Nonce, bytes.NewReader([]byte(`{"decision":"allow"}`)))
	postReq.Header.Set("Content-Type", "application/json")
	postReq = postReq.WithContext(WithPeerInfo(postReq.Context(), noCredPeer))
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusForbidden {
		t.Fatalf("POST /v1/approvals without peercred status=%d want 403, body=%s", postRec.Code, postRec.Body.String())
	}
	var errBody map[string]string
	if err := json.Unmarshal(postRec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if errBody["code"] != "peercred_unavailable" || !strings.Contains(errBody["error"], "SO_PEERCRED") {
		t.Fatalf("expected peercred_unavailable error payload, got %+v", errBody)
	}

	// Verify approval remains strictly unresolved in DB.
	stillOpen, err := ds.GetApproval(app.Nonce)
	if err != nil || stillOpen.ResolvedAt != "" {
		t.Fatalf("approval must remain unresolved after 403 peercred_unavailable, got %+v err=%v", stillOpen, err)
	}
}
