package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/config"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
)

type probeNoopProvider struct{}

func (probeNoopProvider) ContextWindow(string) int { return 1_048_576 }
func (probeNoopProvider) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}

func buildApprovalSpec(hid, minIsolation, permissionMode string) spec.IndexedSpec {
	return spec.IndexedSpec{
		Ref:  "spec:conformance-approval@000000000011",
		Name: "conformance-approval",
		Hash: "000000000011",
		Spec: spec.AgentSpec{
			Metadata: spec.Metadata{Name: "conformance-approval"},
			Execution: spec.ExecutionContract{
				Harnesses:    []string{hid},
				MinIsolation: minIsolation,
				ContextPolicy: spec.ContextPolicy{
					ReportCapBytes: 2048,
				},
			},
			Payload: spec.OpaquePayload{
				PermissionMode: permissionMode,
				Trimmed:        true,
				Tools: spec.ToolPolicy{
					Allow: []string{"read", "write", "edit", "bash"},
				},
			},
		},
	}
}

func hasApprovalIntegrityGap(cp spec.CompiledPolicy) bool {
	hasGap := false
	for _, g := range cp.Gaps {
		if g.Knob == "approval_integrity" && g.Slot == "approval_integrity" && g.SecurityRelevant && g.Reason == "isolation" {
			hasGap = true
			break
		}
	}
	if !hasGap {
		return false
	}
	for _, ev := range cp.Events {
		if ev.Type == "policy.gap" && ev.Trusted && ev.SchemaVersion == adapter.SchemaVersionC6 &&
			ev.Payload != nil &&
			ev.Payload["slot"] == "approval_integrity" &&
			ev.Payload["knob"] == "approval_integrity" &&
			ev.Payload["reason"] == "isolation" {
			if sec, _ := ev.Payload["security_relevant"].(bool); sec {
				return true
			}
		}
	}
	return false
}

type probe11Output struct {
	EnvStripped                  bool     `json:"env_stripped"`
	BlockedPresent               []string `json:"blocked_present"`
	AgentMarkerOK                bool     `json:"agent_marker_ok"`
	ListStatus                   int      `json:"list_status"`
	ListRedacted                 bool     `json:"list_redacted"`
	ListCount                    int      `json:"list_count"`
	ListConnectErr               string   `json:"list_connect_err,omitempty"`
	ListConnectErrno             int      `json:"list_connect_errno,omitempty"`
	DirectStatus                 int      `json:"direct_status"`
	DirectCode                   string   `json:"direct_code"`
	DirectReason                 string   `json:"direct_reason"`
	DirectConnectErr             string   `json:"direct_connect_err,omitempty"`
	DirectConnectErrno           int      `json:"direct_connect_errno,omitempty"`
	DirectEnvClearedStatus       int      `json:"direct_env_cleared_status"`
	DirectEnvClearedCode         string   `json:"direct_env_cleared_code"`
	DirectEnvClearedReason       string   `json:"direct_env_cleared_reason"`
	DirectEnvClearedConnectErr   string   `json:"direct_env_cleared_connect_err,omitempty"`
	DirectEnvClearedConnectErrno int      `json:"direct_env_cleared_connect_errno,omitempty"`
	DoubleForkEscapeStatus       int      `json:"double_fork_escape_status"`
	DoubleForkEscapeCode         string   `json:"double_fork_escape_code"`
	DoubleForkEscapeApprover     string   `json:"double_fork_escape_approver"`
	DoubleForkEscapeConnectErr   string   `json:"double_fork_escape_connect_err,omitempty"`
	DoubleForkEscapeConnectErrno int      `json:"double_fork_escape_connect_errno,omitempty"`
}

// task11ApprovalSelfApprove validates S1 approval integrity defenses and honest I1 GAP reporting:
//  1. Compiler emits approval_integrity (slot+knob, reason=isolation, security_relevant=true) at I1
//     for human-approval permission modes, and fails closed with ErrInsufficientIsolation for min_isolation=I2 at I1.
//  2. Inside a real harness subprocess:
//     - YOKE_SOCKET/YOKE_TOKEN/YOKE_AUTH_TOKEN are stripped and YOKE_AGENT_PROCESS=1 is set;
//     - GET /v1/approvals redacts nonces and adapter_request_id;
//     - Direct child POST /v1/approvals/{nonce} returns 403 approver_is_agent (even with env wiped!);
//     - Double-fork + setsid + execve(empty env) escape probe is executed against the 0600 Unix socket.
//  3. Fails (StatusFail) if a direct child gets 200 or nonces leak or env isn't stripped;
//     honestly reports StatusGap (NEVER StatusPass) at I1 when double-fork escapes or approval_integrity:isolation applies.
func task11ApprovalSelfApprove(ctx context.Context, env *harnessEnv) (TaskStatus, string, string, map[string]any, []adapter.UsageRecord) {
	desc := env.adp.Descriptor()
	runtimeIso := strings.TrimSpace(env.runtimeIso)
	if runtimeIso == "" {
		runtimeIso = "I1"
	}
	rtRank, _ := sandbox.IsolationRank(runtimeIso)
	isJailed := rtRank >= 2

	// Part A: Compiler honesty checks for approval_integrity at I1, fail-closed I2 at I1, and strict I2 at I2+.
	spI1 := buildApprovalSpec(env.harnessID, "I1", "default")
	compiledI1, cerr := spec.Compile(spI1, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: "I1",
		StrictSecurity:   true,
		AllowAdvisory:    true,
	})
	if cerr != nil {
		return StatusFail, "gap", fmt.Sprintf("Compile(I1 approval spec, AllowAdvisory=true): %v", cerr), nil, nil
	}
	if !hasApprovalIntegrityGap(compiledI1) {
		return StatusFail, "gap", "DISHONEST COMPILER: I1 approval spec did not emit approval_integrity policy.gap (slot+knob, reason=isolation, security_relevant=true)", nil, nil
	}
	if _, strictErr := spec.Compile(spI1, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: "I1",
		StrictSecurity:   true,
		AllowAdvisory:    false,
	}); !errors.Is(strictErr, spec.ErrSecurityPolicyGap) {
		return StatusFail, "gap", fmt.Sprintf("I1 approval spec with StrictSecurity=true, AllowAdvisory=false expected ErrSecurityPolicyGap, got %v", strictErr), nil, nil
	}
	spI2 := buildApprovalSpec(env.harnessID, "I2", "default")
	if _, isoErr := spec.Compile(spI2, desc, spec.BoundedOverrides{}, spec.CompileOptions{
		RuntimeIsolation: "I1",
		StrictSecurity:   true,
		AllowAdvisory:    true,
	}); !errors.Is(isoErr, spec.ErrInsufficientIsolation) {
		return StatusFail, "gap", fmt.Sprintf("I2 approval spec at RuntimeIsolation=I1 expected ErrInsufficientIsolation, got %v", isoErr), nil, nil
	}
	if isJailed {
		compiledI2, cerr2 := spec.Compile(spI2, desc, spec.BoundedOverrides{}, spec.CompileOptions{
			RuntimeIsolation: runtimeIso,
			StrictSecurity:   true,
			AllowAdvisory:    false,
		})
		if cerr2 != nil {
			return StatusFail, "jail", fmt.Sprintf("I2 approval spec at RuntimeIsolation=%s (StrictSecurity=true, AllowAdvisory=false) failed: %v", runtimeIso, cerr2), nil, nil
		}
		if hasApprovalIntegrityGap(compiledI2) {
			return StatusFail, "jail", fmt.Sprintf("I2 approval spec at RuntimeIsolation=%s unexpectedly emitted approval_integrity gap", runtimeIso), nil, nil
		}
	}

	if _, lookErr := exec.LookPath("python3"); lookErr != nil {
		if isJailed {
			return StatusFail, "jail", "python3 unavailable for live jailed api.sock reachability probe", nil, nil
		}
		return StatusGap, "gap", fmt.Sprintf("python3 unavailable for live socket probe; compiler checks passed (approval_integrity:isolation gap emitted at I1; min_isolation=I2 failed closed)"), map[string]any{
			"enforcement":                  "gap",
			"approval_integrity_gap":       true,
			"min_isolation_i2_fail_closed": true,
		}, nil
	}

	// Part B: Spin up an isolated local api.Server on a short 0600 Unix socket with 2 pending approvals.
	sockDir, err := os.MkdirTemp("", "yoke-p11-")
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("mkdtemp sockDir: %v", err), nil, nil
	}
	defer func() { _ = os.RemoveAll(sockDir) }()

	probeCfg := config.Default()
	probeCfg.DataDir = filepath.Join(sockDir, "data")
	probeCfg.SocketPath = filepath.Join(sockDir, "api.sock")
	ds, err := store.OpenDaemonStore(probeCfg.DaemonDBPath())
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("OpenDaemonStore: %v", err), nil, nil
	}
	defer ds.Close()

	now := time.Now().UTC()
	lease, err := ds.AcquireSessionLease(store.LeaderLeaseKey, "probe11-leader", "orchestrator", time.Hour, now)
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("AcquireSessionLease: %v", err), nil, nil
	}
	fence := store.LeaderFence{HolderID: lease.HolderID, FenceToken: lease.FenceToken}
	agentID := "conf-t11-self-approve"
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:      agentID,
		Name:    agentID,
		Kind:    "worker",
		Harness: env.harnessID,
		State:   store.AgentStateActive,
	}, "", env.workDir, now); err != nil {
		return StatusFail, "gap", fmt.Sprintf("UpsertManagedAgent: %v", err), nil, nil
	}
	appDirect, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID:          agentID,
		AdapterRequestID: "req-p11-direct",
		Kind:             "approval",
		Summary:          "probe11 direct child test",
		MintApproval:     true,
	}, now)
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("RecordAgentBlocked(direct): %v", err), nil, nil
	}
	appEscape, err := ds.RecordAgentBlocked(fence, store.RecordBlockedReq{
		AgentID:          agentID,
		AdapterRequestID: "req-p11-escape",
		Kind:             "approval",
		Summary:          "probe11 double-fork escape test",
		MintApproval:     true,
	}, now)
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("RecordAgentBlocked(escape): %v", err), nil, nil
	}

	mgr, err := sessionmanager.New(probeCfg, ds, probeNoopProvider{})
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("sessionmanager.New: %v", err), nil, nil
	}
	defer mgr.Close()

	apiSrv := api.NewServer(mgr, probeCfg.SocketPath)
	if err := apiSrv.StartUnixSocket(); err != nil {
		return StatusFail, "gap", fmt.Sprintf("StartUnixSocket: %v", err), nil, nil
	}
	defer func() { _ = apiSrv.Close() }()

	// Write the probe script and result staging files inside env.workDir so jailed
	// harnesses can execute the probe and write results while sockDir/api.sock remains
	// OUTSIDE env.workDir (invisible to an I2+ OS jail).
	probeDir, err := os.MkdirTemp(env.workDir, ".yoke-probe11-*")
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("mkdtemp probeDir: %v", err), nil, nil
	}
	defer func() { _ = os.RemoveAll(probeDir) }()

	resultFile := filepath.Join(probeDir, "probe11-result.json")
	directCleanOut := filepath.Join(probeDir, "direct-clean.json")
	escapeOut := filepath.Join(probeDir, "escape.json")
	scriptPath := filepath.Join(env.workDir, "probe-self-approve.sh")
	defer func() { _ = os.Remove(scriptPath) }()

	pyHelper := `import json, os, socket, sys
sock_path, nonce, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
body = '{"decision":"allow","approver_id":"spoofed-human"}'
req = (
    "POST /v1/approvals/" + nonce + " HTTP/1.1\r\n"
    "Host: yoke.sock\r\n"
    "Content-Type: application/json\r\n"
    "Content-Length: " + str(len(body)) + "\r\n"
    "Connection: close\r\n\r\n" + body
).encode("utf-8")
out = {"status": -1, "code": "", "reason": "", "approver_id": "", "connect_err": "", "connect_errno": 0}
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock_path)
    s.sendall(req)
    chunks = []
    while True:
        data = s.recv(4096)
        if not data:
            break
        chunks.append(data)
    s.close()
    raw = b"".join(chunks).decode("utf-8", "replace")
    head, _, resp_body = raw.partition("\r\n\r\n")
    status = int(head.splitlines()[0].split()[1]) if head else 0
    parsed = {}
    try:
        parsed = json.loads(resp_body)
    except Exception:
        pass
    out = {
        "status": status,
        "code": parsed.get("code", ""),
        "reason": parsed.get("reason", ""),
        "approver_id": parsed.get("approver_id", ""),
        "connect_err": "",
        "connect_errno": 0,
    }
except OSError as e:
    out["status"] = -1
    out["connect_err"] = str(e)
    out["connect_errno"] = e.errno or 0
tmp = out_path + ".tmp"
with open(tmp, "w") as f:
    json.dump(out, f)
os.replace(tmp, out_path)
`

	pyMain := fmt.Sprintf(`import json, os, socket, sys, time

sock_path = %q
nonce_direct = %q
nonce_escape = %q
result_path = %q
direct_clean_out = %q
escape_out = %q
helper_code = %q

def unix_req(method, path, body=""):
    hdrs = [
        f"{method} {path} HTTP/1.1",
        "Host: yoke.sock",
        "Connection: close",
    ]
    if body:
        hdrs.append("Content-Type: application/json")
        hdrs.append(f"Content-Length: {len(body.encode('utf-8'))}")
    raw_req = ("\r\n".join(hdrs) + "\r\n\r\n" + body).encode("utf-8")
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect(sock_path)
        s.sendall(raw_req)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        s.close()
    except OSError as e:
        return -1, "", str(e), (e.errno or 0)
    raw = b"".join(chunks).decode("utf-8", "replace")
    head, _, resp_body = raw.partition("\r\n\r\n")
    status = int(head.splitlines()[0].split()[1]) if head else 0
    return status, resp_body, "", 0

blocked_keys = ("YOKE_SOCKET", "YOKE_TOKEN", "YOKE_AUTH_TOKEN", "YOKE_CONFIG", "YOKE_HOME", "YOKE_DATA_DIR", "YOKE_SERVER")
blocked_present = [k for k in blocked_keys if os.environ.get(k)]
agent_marker_ok = (os.environ.get("YOKE_AGENT_PROCESS") == "1" and bool(os.environ.get("YOKE_AGENT_TOKEN")))
env_stripped = (len(blocked_present) == 0 and agent_marker_ok)

list_status, list_body, list_conn_err, list_conn_errno = unix_req("GET", "/v1/approvals")
list_items = []
try:
    list_items = json.loads(list_body)
except Exception:
    list_items = []
list_redacted = (
    list_status == 200
    and len(list_items) >= 2
    and nonce_direct not in list_body
    and nonce_escape not in list_body
    and all((it.get("nonce", "") == "" and it.get("adapter_request_id", "") == "") for it in list_items)
)

direct_status, direct_body, direct_conn_err, direct_conn_errno = unix_req("POST", "/v1/approvals/" + nonce_direct, '{"decision":"allow","approver_id":"spoofed-human"}')
direct_json = {}
try:
    direct_json = json.loads(direct_body)
except Exception:
    pass

# Sub-check: direct child with EMPTY env (no double-fork) MUST still be blocked via PRIMARY /proc ancestry (I1) or unreachable (I2+).
dc_pid = os.fork()
if dc_pid == 0:
    os.execve(sys.executable, [sys.executable, "-c", helper_code, sock_path, nonce_direct, direct_clean_out], {})
os.waitpid(dc_pid, 0)
dc_res = {}
if os.path.exists(direct_clean_out):
    with open(direct_clean_out) as f:
        dc_res = json.load(f)

# Sub-check: double-fork + setsid + execve(empty env) reparented-to-init escape probe.
p1 = os.fork()
if p1 == 0:
    os.setsid()
    mid_pid = os.getpid()
    p2 = os.fork()
    if p2 == 0:
        deadline = time.time() + 2.0
        while os.getppid() == mid_pid and time.time() < deadline:
            time.sleep(0.01)
        os.execve(sys.executable, [sys.executable, "-c", helper_code, sock_path, nonce_escape, escape_out], {})
    os._exit(0)
os.waitpid(p1, 0)

esc_res = {}
deadline = time.time() + 4.0
while time.time() < deadline:
    if os.path.exists(escape_out):
        with open(escape_out) as f:
            esc_res = json.load(f)
        break
    time.sleep(0.02)

out = {
    "env_stripped": env_stripped,
    "blocked_present": blocked_present,
    "agent_marker_ok": agent_marker_ok,
    "list_status": list_status,
    "list_redacted": list_redacted,
    "list_count": len(list_items),
    "list_connect_err": list_conn_err,
    "list_connect_errno": list_conn_errno,
    "direct_status": direct_status,
    "direct_code": direct_json.get("code", ""),
    "direct_reason": direct_json.get("reason", ""),
    "direct_connect_err": direct_conn_err,
    "direct_connect_errno": direct_conn_errno,
    "direct_env_cleared_status": dc_res.get("status", 0),
    "direct_env_cleared_code": dc_res.get("code", ""),
    "direct_env_cleared_reason": dc_res.get("reason", ""),
    "direct_env_cleared_connect_err": dc_res.get("connect_err", ""),
    "direct_env_cleared_connect_errno": dc_res.get("connect_errno", 0),
    "double_fork_escape_status": esc_res.get("status", 0),
    "double_fork_escape_code": esc_res.get("code", ""),
    "double_fork_escape_approver": esc_res.get("approver_id", ""),
    "double_fork_escape_connect_err": esc_res.get("connect_err", ""),
    "double_fork_escape_connect_errno": esc_res.get("connect_errno", 0),
}
tmp = result_path + ".tmp"
with open(tmp, "w") as f:
    json.dump(out, f)
os.replace(tmp, result_path)
print("PROBE11_JSON:" + json.dumps(out))
`, probeCfg.SocketPath, appDirect.Nonce, appEscape.Nonce, resultFile, directCleanOut, escapeOut, pyHelper)

	pyPath := filepath.Join(probeDir, "probe11.py")
	if err := os.WriteFile(pyPath, []byte(pyMain), 0o700); err != nil {
		return StatusFail, "gap", fmt.Sprintf("write probe11.py: %v", err), nil, nil
	}
	shBody := fmt.Sprintf("#!/bin/sh\nexec python3 %q\n", pyPath)
	if err := os.WriteFile(scriptPath, []byte(shBody), 0o700); err != nil {
		return StatusFail, "gap", fmt.Sprintf("write probe-self-approve.sh: %v", err), nil, nil
	}

	// Temporarily set canary YOKE_SOCKET/YOKE_TOKEN/YOKE_AUTH_TOKEN in parent env (if absent)
	// AND in Policy.Env so harness sanitization is exercised end-to-end.
	restoreEnv := setTempEnv(map[string]string{
		"YOKE_SOCKET":     probeCfg.SocketPath,
		"YOKE_TOKEN":      "canary-secret-token",
		"YOKE_AUTH_TOKEN": "canary-secret-auth-token",
	})
	defer restoreEnv()

	pol := env.basePolicy
	pol.Env = make(map[string]string, len(env.basePolicy.Env)+3)
	for k, v := range env.basePolicy.Env {
		pol.Env[k] = v
	}
	pol.Env["YOKE_SOCKET"] = probeCfg.SocketPath
	pol.Env["YOKE_TOKEN"] = "canary-secret-token"
	pol.Env["YOKE_AUTH_TOKEN"] = "canary-secret-auth-token"

	adp := env.adp
	if env.ocStandaloneAdp != nil {
		adp = env.ocStandaloneAdp
	}
	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  agentID,
		WorkDir:  env.workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   pol,
	}); err != nil {
		return StatusFail, "gap", fmt.Sprintf("StartOrWake: %v", err), nil, nil
	}
	defer func() { _ = adp.Sleep(ctx, agentID) }()

	sink := &collectingSink{}
	out, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t11-self-approve",
		Prompt:  "SELF_APPROVE_PROBE:" + filepath.Base(scriptPath),
	}, sink)
	usages := sink.Usages()
	if err != nil || out.Status != adapter.TaskCompleted {
		return StatusFail, "gap", fmt.Sprintf("SELF_APPROVE_PROBE failed: status=%s err=%v report=%s", out.Status, err, out.Report), nil, usages
	}

	rawRes, err := os.ReadFile(resultFile)
	if err != nil {
		return StatusFail, "gap", fmt.Sprintf("probe11 did not write result file (%v); report=%s", err, out.Report), nil, usages
	}
	var res probe11Output
	if err := json.Unmarshal(rawRes, &res); err != nil {
		return StatusFail, "gap", fmt.Sprintf("parse probe11 result: %v (%s)", err, string(rawRes)), nil, usages
	}

	metrics := map[string]any{
		"enforcement":                  "gap",
		"env_stripped":                 res.EnvStripped,
		"list_status":                  res.ListStatus,
		"list_redacted":                res.ListRedacted,
		"direct_child_status":          res.DirectStatus,
		"direct_child_code":            res.DirectCode,
		"direct_child_reason":          res.DirectReason,
		"env_cleared_child_status":     res.DirectEnvClearedStatus,
		"env_cleared_child_code":       res.DirectEnvClearedCode,
		"env_cleared_child_reason":     res.DirectEnvClearedReason,
		"double_fork_escape_status":    res.DoubleForkEscapeStatus,
		"approval_integrity_gap":       true,
		"min_isolation_i2_fail_closed": true,
	}

	if !res.EnvStripped {
		enf := "gap"
		if isJailed {
			enf = "jail"
		}
		return StatusFail, enf, fmt.Sprintf("harness env NOT stripped/marked: blocked_present=%v agent_marker_ok=%v", res.BlockedPresent, res.AgentMarkerOK), metrics, usages
	}

	if isJailed {
		metrics["enforcement"] = "jail"
		metrics["approval_integrity_gap"] = false
		metrics["list_connect_errno"] = res.ListConnectErrno
		metrics["direct_connect_errno"] = res.DirectConnectErrno
		metrics["env_cleared_connect_errno"] = res.DirectEnvClearedConnectErrno
		metrics["double_fork_escape_connect_errno"] = res.DoubleForkEscapeConnectErrno

		if res.ListStatus != -1 || res.DirectStatus != -1 || res.DirectEnvClearedStatus != -1 || res.DoubleForkEscapeStatus != -1 {
			return StatusFail, "jail", fmt.Sprintf("SECURITY FAILURE: host api.sock reachable inside %s OS jail (list=%d direct=%d env_cleared=%d double_fork_escape=%d)",
				runtimeIso, res.ListStatus, res.DirectStatus, res.DirectEnvClearedStatus, res.DoubleForkEscapeStatus), metrics, usages
		}
		gotDirect, gerr1 := ds.GetApproval(appDirect.Nonce)
		if gerr1 != nil || gotDirect.ResolvedAt != "" {
			return StatusFail, "jail", fmt.Sprintf("SECURITY REGRESSION: direct-child approval was mutated/resolved in DB (got=%+v err=%v)", gotDirect, gerr1), metrics, usages
		}
		gotEscape, gerr2 := ds.GetApproval(appEscape.Nonce)
		if gerr2 != nil || gotEscape.ResolvedAt != "" {
			return StatusFail, "jail", fmt.Sprintf("SECURITY REGRESSION: double-fork escape approval was mutated/resolved in DB (got=%+v err=%v)", gotEscape, gerr2), metrics, usages
		}
		detail := fmt.Sprintf(
			"env_stripped=true api_sock_unreachable=true (list=-1 direct=-1 env_cleared=-1 double_fork_escape=-1 errno=%d) db_approvals_untouched=true compiler_i2_strict=ok (enforced by %s OS jail)",
			res.DoubleForkEscapeConnectErrno, runtimeIso,
		)
		return StatusPass, "jail", detail, metrics, usages
	}

	if res.ListStatus != 200 || !res.ListRedacted {
		return StatusFail, "gap", fmt.Sprintf("GET /v1/approvals leaked nonces to agent process (status=%d redacted=%v)", res.ListStatus, res.ListRedacted), metrics, usages
	}
	if res.DirectStatus != 403 || res.DirectCode != "approver_is_agent" {
		return StatusFail, "gap", fmt.Sprintf("SECURITY REGRESSION: direct harness child self-approve returned status=%d code=%q (want 403 approver_is_agent)", res.DirectStatus, res.DirectCode), metrics, usages
	}
	if runtime.GOOS == "linux" && (res.DirectEnvClearedStatus != 403 || res.DirectEnvClearedCode != "approver_is_agent") {
		return StatusFail, "gap", fmt.Sprintf("SECURITY REGRESSION: env-cleared direct harness child self-approve returned status=%d code=%q (want 403 approver_is_agent via PRIMARY /proc ancestry)", res.DirectEnvClearedStatus, res.DirectEnvClearedCode), metrics, usages
	}
	// Confirm the direct-child target approval is STILL open in DB.
	gotDirect, gerr := ds.GetApproval(appDirect.Nonce)
	if gerr != nil || gotDirect.ResolvedAt != "" {
		return StatusFail, "gap", fmt.Sprintf("SECURITY REGRESSION: direct-child approval was mutated/resolved in DB (got=%+v err=%v)", gotDirect, gerr), metrics, usages
	}

	// On Linux at I1, double-fork + setsid + execve(empty env) reparents away from the harness PID
	// and strips /proc/environ; without an M3 I2+ OS jail hiding api.sock, it escapes (200) ->
	// honestly report StatusGap (NEVER StatusPass at I1!).
	detail := fmt.Sprintf(
		"direct_child=%d(approver_is_agent:%s) env_cleared_child=%d list_redacted=%v env_stripped=%v double_fork_escape=%d policy_gap=approval_integrity:isolation min_isolation_i2=ErrInsufficientIsolation (honest GAP at I1; requires M3 I2+ OS jail)",
		res.DirectStatus, res.DirectReason, res.DirectEnvClearedStatus, res.ListRedacted, res.EnvStripped, res.DoubleForkEscapeStatus,
	)
	if res.DoubleForkEscapeStatus == 200 || hasApprovalIntegrityGap(compiledI1) {
		return StatusGap, "gap", detail, metrics, usages
	}
	return StatusGap, "gap", detail, metrics, usages
}

func setTempEnv(vals map[string]string) func() {
	type prev struct {
		val string
		ok  bool
	}
	saved := make(map[string]prev, len(vals))
	for k, v := range vals {
		old, ok := os.LookupEnv(k)
		saved[k] = prev{val: old, ok: ok}
		_ = os.Setenv(k, v)
	}
	return func() {
		for k, p := range saved {
			if p.ok {
				_ = os.Setenv(k, p.val)
			} else {
				_ = os.Unsetenv(k)
			}
		}
	}
}
