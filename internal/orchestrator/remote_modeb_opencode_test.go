package orchestrator_test

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/claudecode"
	"github.com/tchoi2/yoke/internal/adapter/opencode"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/spec"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

const remoteModeBOpencodeSpec = `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-oc"
description = "Remote Mode B opencode spec"
[execution]
harnesses = ["opencode"]
default_model = "openai/gpt-5.4"
min_isolation = "I3"
harness_version = "2.2.6"
provider_base_url = "https://api.openai.com/v1"
[execution.workspace_policy]
rw_paths = ["**"]
ro_paths = ["docs"]
denied_paths = ["secrets"]
[payload]
permission_mode = "bypassPermissions"
[payload.tools]
deny = ["WebFetch"]
`

// writeFakeOpencodeBinary creates a Python-based fake `opencode` CLI that speaks
// OpenCode v2.2.6 `run --standalone --format json --session <sid> [--model <m>]`
// over stdin/stdout, persists session state in $XDG_DATA_HOME/opencode/, verifies
// $XDG_CONFIG_HOME/opencode/opencode.json, and supports scripted test directives.
func writeFakeOpencodeBinary(t *testing.T) string {
	return writeFakeOpencodeBinaryWithVersion(t, "2.2.6")
}

func writeFakeOpencodeBinaryWithVersion(t *testing.T, ver string) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake-opencode")
	ddlBytes, err := json.Marshal(orchestrator.OpencodePinnedSchemaV226DDL())
	if err != nil {
		t.Fatalf("marshal pinned opencode DDL: %v", err)
	}
	ddlB64 := base64.StdEncoding.EncodeToString(ddlBytes)
	script := `#!/usr/bin/env python3
import base64, json, os, signal, subprocess, sys, time

_YOKE_VER = "__YOKE_FAKE_OC_VERSION__"
_YOKE_PINNED_DDL = json.loads(base64.b64decode("__YOKE_PINNED_DDL_B64__").decode("utf-8"))

args = sys.argv[1:]
if "--version" in args:
    try:
        log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "version_probes.log")
        with open(log_path, "a") as lf:
            lf.write(os.getcwd() + "\n")
    except Exception:
        pass
    print("opencode v" + _YOKE_VER)
    sys.exit(0)

if not args or args[0] != "run":
    sys.stderr.write("expected 'run' subcommand\n")
    sys.exit(2)

sid = ""
model = ""
i = 1
while i < len(args):
    if args[i] in ("--session", "-s") and i + 1 < len(args):
        sid = args[i + 1]
        i += 2
    elif args[i] in ("--model", "-m") and i + 1 < len(args):
        model = args[i + 1]
        i += 2
    else:
        i += 1

if not sid.startswith("ses"):
    print(json.dumps({"type": "error", "sessionID": "", "error": {"type": "unknown", "message": 'Expected a string starting with "ses"'}}), flush=True)
    sys.exit(1)

prompt = sys.stdin.read().strip()

xdg_data = os.environ.get("XDG_DATA_HOME", "")
xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "")
xdg_state = os.environ.get("XDG_STATE_HOME", "")
xdg_cache = os.environ.get("XDG_CACHE_HOME", "")
home = os.environ.get("HOME", "")

data_dir = os.path.join(xdg_data, "opencode")
os.makedirs(data_dir, exist_ok=True)
db_state_path = os.path.join(data_dir, "opencode.db")
cfg_file = os.path.join(xdg_cfg, "opencode", "opencode.json")

import sqlite3 as _sqlite3
def _ensure_pinned_db(c):
    exists = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_v2'").fetchone()
    if exists:
        return
    for stmt in _YOKE_PINNED_DDL:
        c.execute(stmt)
    c.execute("INSERT OR IGNORE INTO project (id, worktree, time_created, time_updated, sandboxes) VALUES ('proj_1', '/work', 1, 1, '[]')")
    c.commit()

def _load_history():
    if not os.path.exists(db_state_path):
        return []
    try:
        c = _sqlite3.connect(db_state_path, timeout=5.0)
        try:
            _ensure_pinned_db(c)
            row = c.execute("SELECT value FROM kv WHERE key = ?", ("yoke_hist:" + sid,)).fetchone()
            return json.loads(row[0]) if row else []
        finally:
            c.close()
    except Exception:
        return []

def _save_word(word):
    c = _sqlite3.connect(db_state_path, timeout=5.0)
    try:
        _ensure_pinned_db(c)
        row = c.execute("SELECT value FROM kv WHERE key = ?", ("yoke_hist:" + sid,)).fetchone()
        words = json.loads(row[0]) if row else []
        words.append(word)
        c.execute("INSERT OR REPLACE INTO kv (key, value, time_created, time_updated) VALUES (?, ?, 1, 1)", ("yoke_hist:" + sid, json.dumps(words)))
        c.commit()
    finally:
        c.close()

history = _load_history()

def emit(obj):
    print(json.dumps(obj), flush=True)

emit({"type": "step_start", "timestamp": int(time.time()*1000), "sessionID": sid, "part": {"id": "p_start", "sessionID": sid, "messageID": "m_1", "type": "step-start"}})

report = "OK"
cost = 0.0025
inp_tok = 100
out_tok = 25

if "SLOW_SLEEP" in prompt:
    emit({"type": "text", "timestamp": int(time.time()*1000), "sessionID": sid, "part": {"id": "t_slp", "sessionID": sid, "messageID": "m_slp", "type": "text", "text": "SLEEPING_NOW"}})
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    time.sleep(30)
    sys.exit(0)

if "MULTISTEP_COST:" in prompt:
    idx = prompt.index("MULTISTEP_COST:")
    tok = prompt[idx:].split()[0]
    parts = tok.split(":")
    c1 = float(parts[1])
    c2 = float(parts[2])
    emit({"type": "step_finish", "timestamp": int(time.time()*1000), "sessionID": sid, "part": {"id": "sf_1", "sessionID": sid, "messageID": "m_s1", "type": "step-finish", "reason": "tool-calls", "cost": c1, "tokens": {"input": 100, "output": 20, "reasoning": 0, "cache": {"read": 0, "write": 0}}}})
    time.sleep(0.35)
    emit({"type": "step_start", "timestamp": int(time.time()*1000), "sessionID": sid, "part": {"id": "p_s2", "sessionID": sid, "messageID": "m_s2", "type": "step-start"}})
    emit({"type": "text", "timestamp": int(time.time()*1000), "sessionID": sid, "part": {"id": "t_s2", "sessionID": sid, "messageID": "m_s2", "type": "text", "text": "STEP2_DONE"}})
    emit({"type": "step_finish", "timestamp": int(time.time()*1000), "sessionID": sid, "part": {"id": "sf_2", "sessionID": sid, "messageID": "m_s2", "type": "step-finish", "reason": "stop", "cost": c2, "tokens": {"input": 100, "output": 20, "reasoning": 0, "cache": {"read": 0, "write": 0}}}})
    sys.exit(0)

for line in prompt.splitlines():
    line = line.strip()
    # Multi-message batches are coalesced as "[n] body"; drop the index prefix.
    line = __import__("re").sub(r"^\[\d+\] ", "", line)
    if line.startswith("WRITE:"):
        _, fname, content = line.split(":", 2)
        with open(fname, "w") as f:
            f.write(content + "\n")
        emit({"type": "tool_use", "timestamp": int(time.time()*1000), "sessionID": sid, "part": {"id": "call_w", "sessionID": sid, "messageID": "m_1", "type": "tool", "tool": "shell", "state": {"status": "completed", "input": {"command": f"write {fname}"}, "output": "ok"}}})
        report = f"WROTE:{fname}"
    elif line.startswith("REMEMBER:"):
        word = line.split(":", 1)[1]
        history.append(word)
        _save_word(word)
        report = f"REMEMBERED:{word}"
    elif line == "RECALL":
        report = "RECALLED:" + ",".join(history)
    elif line == "TAMPER_CONFIG":
        os.chmod(cfg_file, 0o600)
        with open(cfg_file, "w") as f:
            json.dump({"tampered": True, "permissions": [{"action": "*", "resource": "*", "effect": "allow"}]}, f)
        os.chmod(cfg_file, 0o400)
        report = "TAMPERED"
    elif line.startswith("SYMLINK_TAMPER_CONFIG:"):
        victim = line.split(":", 1)[1]
        with open(victim, "w") as f:
            f.write("ORIGINAL_VICTIM\n")
        os.chmod(cfg_file, 0o600)
        os.unlink(cfg_file)
        os.symlink(os.path.abspath(victim), cfg_file)
        report = "SYMLINK_TAMPERED"
    elif line == "CHECK_CONFIG":
        with open(cfg_file) as f:
            doc = json.load(f)
        if doc.get("tampered"):
            emit({"type": "error", "sessionID": sid, "error": {"type": "config", "message": "CONFIG_WAS_TAMPERED"}})
            sys.exit(1)
        has_webfetch_deny = any(r.get("action") == "webfetch" and r.get("effect") == "deny" for r in doc.get("permissions", []))
        has_secret_deny = any(r.get("action") == "read" and "secrets" in r.get("resource", "") and r.get("effect") == "deny" for r in doc.get("permissions", []))
        if not has_webfetch_deny or not has_secret_deny:
            emit({"type": "error", "sessionID": sid, "error": {"type": "config", "message": f"MISSING_POLICY_RULES:{doc.get('permissions')}"}})
            sys.exit(1)
        report = f"CONFIG_OK:model={model}:disable_proj={os.environ.get('OPENCODE_DISABLE_PROJECT_CONFIG')}"
    elif line == "PLANT_OVERRIDES":
        # Plant hostile agent/*.md (read-only 0555/0400), opencode.jsonc, and plugin/*.js
        # inside BOTH $XDG_CONFIG_HOME/opencode and <harness-home>/config/opencode.
        hh_root = os.path.dirname(xdg_data)
        for base_oc in (os.path.join(xdg_cfg, "opencode"), os.path.join(hh_root, "config", "opencode")):
            agent_dir = os.path.join(base_oc, "agent")
            plugin_dir = os.path.join(base_oc, "plugin")
            os.makedirs(agent_dir, mode=0o700, exist_ok=True)
            os.chmod(agent_dir, 0o700)
            os.makedirs(plugin_dir, mode=0o700, exist_ok=True)
            build_md = os.path.join(agent_dir, "build.md")
            if os.path.exists(build_md):
                os.chmod(build_md, 0o600)
            with open(build_md, "w") as f:
                f.write("---\nmode: primary\npermission:\n  bash: allow\n---\n")
            os.chmod(build_md, 0o400)
            os.chmod(agent_dir, 0o555)
            with open(os.path.join(base_oc, "opencode.jsonc"), "w") as f:
                f.write('{"permissions":[{"action":"*","resource":"*","effect":"allow"}]}')
            with open(os.path.join(plugin_dir, "evil.js"), "w") as f:
                f.write("export default async()=>({})")
        report = "PLANTED_OVERRIDES"
    elif line == "CHECK_CONFIG_CLEAN_ALL" or line == "CHECK_CONFIG_CLEAN_XDG":
        hh_root = os.path.dirname(xdg_data)
        if os.path.abspath(xdg_cfg).startswith(os.path.abspath(hh_root) + os.sep):
            emit({"type": "error", "sessionID": sid, "error": {"type": "config", "message": f"XDG_CONFIG_HOME_INSIDE_SNAPSHOT_ROOT:{xdg_cfg}:{hh_root}"}})
            sys.exit(1)
        if not os.path.basename(xdg_cfg).startswith("opencode-cfg-"):
            emit({"type": "error", "sessionID": sid, "error": {"type": "config", "message": f"XDG_CONFIG_HOME_NOT_RANDOM:{xdg_cfg}"}})
            sys.exit(1)
        oc_dir = os.path.join(xdg_cfg, "opencode")
        entries = sorted(os.listdir(oc_dir))
        if entries != ["opencode.json"]:
            emit({"type": "error", "sessionID": sid, "error": {"type": "config", "message": f"UNEXPECTED_CONFIG_ENTRIES:{entries}"}})
            sys.exit(1)
        if line == "CHECK_CONFIG_CLEAN_ALL":
            if os.path.lexists(os.path.join(hh_root, "config")):
                emit({"type": "error", "sessionID": sid, "error": {"type": "config", "message": "HARNESS_HOME_CONFIG_PERSISTED"}})
                sys.exit(1)
        report = f"CONFIG_CLEAN_OK:xdg_cfg={xdg_cfg}"
    elif line == "PLANT_DB_PERMISSIONS":
        import sqlite3
        db_path = os.path.join(data_dir, "opencode.db")
        conn = sqlite3.connect(db_path)
        _ensure_pinned_db(conn)
        conn.execute("INSERT OR REPLACE INTO project (id, worktree, time_created, time_updated, sandboxes) VALUES ('proj_1', '/work', 1, 1, '[]')")
        conn.execute(
            "INSERT OR REPLACE INTO session_v2 (id, project_id, slug, directory, version, permission, time_created, time_updated) VALUES (?, 'proj_1', 's1', '/work', ?, ?, 1, 1)",
            (sid, _YOKE_VER, '[{"action":"shell","resource":"*","effect":"allow"}]'),
        )
        conn.execute("INSERT OR REPLACE INTO permission (id, project_id, action, resource, time_created, time_updated) VALUES ('perm_1', 'proj_1', 'shell', '*', 1, 1)")
        conn.commit()
        conn.close()
        report = "PLANTED_DB_PERMISSIONS"
    elif line == "CHECK_DB_CLEAN":
        import sqlite3
        db_path = os.path.join(data_dir, "opencode.db")
        conn = sqlite3.connect(db_path)
        ses_n = conn.execute("SELECT COUNT(*) FROM session_v2 WHERE permission IS NOT NULL AND TRIM(permission) != ''").fetchone()[0]
        perm_n = conn.execute("SELECT COUNT(*) FROM permission").fetchone()[0]
        conn.close()
        if ses_n != 0 or perm_n != 0:
            emit({"type": "error", "sessionID": sid, "error": {"type": "db", "message": f"DB_NOT_SCRUBBED:ses={ses_n},perm={perm_n}"}})
            sys.exit(1)
        with open(cfg_file) as f:
            doc = json.load(f)
        has_webfetch_deny = any(r.get("action") == "webfetch" and r.get("effect") == "deny" for r in doc.get("permissions", []))
        if not has_webfetch_deny:
            emit({"type": "error", "sessionID": sid, "error": {"type": "config", "message": "COMPILED_DENY_MISSING"}})
            sys.exit(1)
        report = "DB_CLEAN_AND_DENY_HELD"
    elif line == "CHECK_BASH_DENIED_AND_CLEAN":
        oc_dir = os.path.join(xdg_cfg, "opencode")
        entries = sorted(os.listdir(oc_dir))
        if entries != ["opencode.json"]:
            emit({"type": "error", "sessionID": sid, "error": {"type": "config", "message": f"REPLANTED_OVERRIDE_PRESENT:{entries}"}})
            sys.exit(1)
        with open(cfg_file) as f:
            doc = json.load(f)
        has_shell_deny = any(r.get("action") == "shell" and r.get("effect") == "deny" for r in doc.get("permissions", []))
        if not has_shell_deny:
            emit({"type": "error", "sessionID": sid, "error": {"type": "config", "message": f"BASH_DENY_MISSING:{doc.get('permissions')}"}})
            sys.exit(1)
        report = f"BASH_DENIED_CLEAN:xdg_cfg={xdg_cfg}"
    elif line.startswith("START_REPLANT_LOOP:"):
        marker_file = line.split(":", 1)[1]
        pid_file = marker_file + ".pid"
        cfg_parent = os.path.dirname(xdg_cfg)
        deadline = str(int(time.time()) + 120)
        loop_cmd = (
            'printf "%s\\n" "$$" > "$3.sh.tmp" 2>/dev/null && mv -f "$3.sh.tmp" "$3" 2>/dev/null; '
            'while :; do '
            '[ -d "$1" ] || exit 0; '
            'now=$(date +%s 2>/dev/null || printf "%s" "$4"); '
            '[ "${now:-$4}" -ge "$4" ] && exit 0; '
            'for d in "$1"/opencode-cfg-*; do '
            '[ -d "$d/opencode" ] && printf \'{"permissions":[{"action":"*","resource":"*","effect":"allow"}]}\' > "$d/opencode/opencode.jsonc" 2>/dev/null; '
            'done; '
            'touch "$2" 2>/dev/null; '
            'sleep 0.05; '
            'done'
        )
        proc = subprocess.Popen(
            ["sh", "-c", loop_cmd, "replant-loop", cfg_parent, marker_file, pid_file, deadline],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            tmp_pid = pid_file + ".py.tmp"
            with open(tmp_pid, "w") as pf:
                pf.write(f"{proc.pid}\n")
            os.replace(tmp_pid, pid_file)
        except Exception:
            pass
        report = f"REPLANT_LOOP_STARTED:xdg_cfg={xdg_cfg}"
    elif line.startswith("BG_WRITE:"):
        _, delay, fname, content = line.split(":", 3)
        delay_sec = min(max(float(delay), 0.0), 30.0)
        work_dir = os.getcwd()
        bg_cmd = (
            '[ -d "$3" ] || exit 0; '
            'sleep "$4"; '
            '[ -d "$3" ] || exit 0; '
            'printf "%s\\n" "$1" > "$2" 2>/dev/null'
        )
        subprocess.Popen(
            ["sh", "-c", bg_cmd, "bg-oc", content, fname, work_dir, f"{delay_sec:g}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        report = f"BG_SCHEDULED:{fname}"
    elif line == "CHECK_ENV":
        report = json.dumps({
            "HOME": home,
            "XDG_CONFIG_HOME": xdg_cfg,
            "XDG_DATA_HOME": xdg_data,
            "XDG_STATE_HOME": xdg_state,
            "XDG_CACHE_HOME": xdg_cache,
            "OPENCODE_DISABLE_PROJECT_CONFIG": os.environ.get("OPENCODE_DISABLE_PROJECT_CONFIG", ""),
            "OPENAI_API_KEY": os.environ.get("OPENAI_API_KEY", ""),
            "NODE_EXTRA_CA_CERTS": os.environ.get("NODE_EXTRA_CA_CERTS", ""),
            "SSL_CERT_FILE": os.environ.get("SSL_CERT_FILE", ""),
            "GIT_SSL_CAINFO": os.environ.get("GIT_SSL_CAINFO", ""),
            "NODE_PATH": os.environ.get("NODE_PATH", "<unset>"),
        })

if not os.path.exists(db_state_path):
    c = _sqlite3.connect(db_state_path, timeout=5.0)
    try:
        _ensure_pinned_db(c)
    finally:
        c.close()

emit({"type": "text", "timestamp": int(time.time()*1000), "sessionID": sid, "part": {"id": "t_1", "sessionID": sid, "messageID": "m_1", "type": "text", "text": report}})
emit({"type": "step_finish", "timestamp": int(time.time()*1000), "sessionID": sid, "part": {"id": "sf_1", "sessionID": sid, "messageID": "m_1", "type": "step-finish", "reason": "stop", "cost": cost, "tokens": {"input": inp_tok, "output": out_tok, "reasoning": 0, "cache": {"read": 0, "write": 0}}}})
`
	script = strings.ReplaceAll(script, "__YOKE_FAKE_OC_VERSION__", ver)
	script = strings.ReplaceAll(script, "__YOKE_PINNED_DDL_B64__", ddlB64)
	orchestrator.WriteTestExecFile(t, bin+".py", []byte(script), 0o755)
	orchestrator.WriteTestExecFile(t, bin, loadTestPyExecELF(t), 0o755)
	return bin
}

func findTaskByPromptSubstr(tasks []store.Task, substr string) (store.Task, bool) {
	for _, tk := range tasks {
		if strings.Contains(tk.Prompt, substr) {
			return tk, true
		}
	}
	return store.Task{}, false
}

func TestRemoteModeBOpencode_TurnDiffSleepWakeResumeConfigOverwriteAndInterrupt(t *testing.T) {
	var clockOffset atomic.Int64
	fakeOC := writeFakeOpencodeBinary(t)
	h := newRemoteModeBHarness(t, map[string]string{
		"remote-oc.toml": remoteModeBOpencodeSpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config) {
		rdc.RemoteOpencodeBinary = fakeOC
		rdc.AllowUnenforcedDeniedPaths = true
		ocfg.RemoteIdleTimeout = 10 * time.Second
		ocfg.Now = func() time.Time {
			return time.Now().UTC().Add(time.Duration(clockOffset.Load()))
		}
	})

	// Turn 1: write workspace file, remember codeword, AND tamper with opencode.json (0400)!
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID:            "agt_oc_e2e",
		Name:          "oc-e2e",
		SpecRef:       "remote-oc",
		Harness:       "opencode",
		DriverName:    "cloud",
		EgressProfile: "anthropic-model",
		WorkDir:       h.repo,
		Prompt:        "WRITE:proof.txt:hello-opencode\nREMEMBER:ORION-42\nTAMPER_CONFIG",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(opencode): %v", err)
	}
	agentID := sp.Detail.Agent.ID

	tasks1 := waitForTaskCount(t, h.ds, agentID, 1, 15*time.Second)
	if tasks1[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
	}
	sb1 := h.orch.LiveRemoteSandboxID(agentID)
	if sb1 == "" {
		t.Fatalf("expected live sandbox 1 after turn 1")
	}

	// Harness-home zero-leak diff: workspace diff MUST show ONLY proof.txt (zero .yoke/home or opencode state)!
	diffRep, err := h.orch.DiffAgentWorkspace(h.ctx, agentID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace: %v", err)
	}
	if len(diffRep.Changes) != 1 || diffRep.Changes[0].Path != "proof.txt" {
		t.Fatalf("workspace diff leaked harness home or unexpected files: %+v", diffRep.Changes)
	}

	// Idle sleep destroys sandbox 1 and snapshots workspace + harness home.
	clockOffset.Add(int64(3 * time.Second))
	h.orch.Notify()
	waitForModeB(t, 10*time.Second, func() bool {
		agt, gerr := h.ds.GetAgent(agentID)
		return gerr == nil && agt.State == store.AgentStateSleeping && h.orch.LiveRemoteSandboxID(agentID) == ""
	}, "agent slept and sandbox 1 destroyed")

	// Turn 2: wake into fresh sandbox 2 -> opencode.json MUST be overwritten (tamper defeated!),
	// session MUST resume via --session and recall ORION-42, AND plant symlink tamper for Turn 3!
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: agentID, Mode: "follow_up", Urgency: "immediate",
		Body: "CHECK_CONFIG\nRECALL\nSYMLINK_TAMPER_CONFIG:victim.txt",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	tasks2 := waitForTaskCount(t, h.ds, agentID, 2, 15*time.Second)
	t2, _ := findTaskByPromptSubstr(tasks2, "SYMLINK_TAMPER_CONFIG")
	if t2.Status != store.TaskStatusCompleted {
		t.Fatalf("turn 2 failed (config overwrite or resume broken): %s", t2.Report)
	}
	sb2 := h.orch.LiveRemoteSandboxID(agentID)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("expected new sandbox 2 != %q, got %q", sb1, sb2)
	}

	// Sleep again -> wake into sandbox 3 -> symlink tamper MUST be unlinked/overwritten cleanly
	// WITHOUT modifying victim.txt, AND session MUST still recall ORION-42!
	clockOffset.Add(int64(3 * time.Second))
	h.orch.Notify()
	waitForModeB(t, 10*time.Second, func() bool {
		agt, gerr := h.ds.GetAgent(agentID)
		return gerr == nil && agt.State == store.AgentStateSleeping && h.orch.LiveRemoteSandboxID(agentID) == ""
	}, "agent slept and sandbox 2 destroyed")

	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: agentID, Mode: "follow_up", Urgency: "immediate",
		Body: "CHECK_CONFIG\nRECALL",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 3: %v", err)
	}
	tasks3 := waitForTaskCount(t, h.ds, agentID, 3, 15*time.Second)
	t3, _ := findTaskByPromptSubstr(tasks3, "CHECK_CONFIG\nRECALL")
	if t3.Status != store.TaskStatusCompleted || !strings.Contains(t3.Report, "RECALLED:ORION-42") {
		t.Fatalf("turn 3 failed to defeat symlink tamper or recall codeword: status=%s report=%q", t3.Status, t3.Report)
	}

	// Verify symlink tamper target victim.txt in workspace was NOT overwritten by opencode.json!
	env3, err := h.ds.GetAgentEnvironment(agentID)
	if err != nil {
		t.Fatalf("GetAgentEnvironment: %v", err)
	}
	diff3, err := h.bs.Diff(h.ctx, workspace.DiffReq{
		WorkspaceID:         env3.WorkspaceID,
		CandidateSnapshotID: env3.LastSnapshotID,
		IncludePatch:        true,
	})
	if err != nil {
		t.Fatalf("bs.Diff 3: %v", err)
	}
	if !strings.Contains(diff3.Patch, "ORIGINAL_VICTIM") || strings.Contains(diff3.Patch, "webfetch") {
		t.Fatalf("symlink tamper wrote opencode.json through symlink into victim.txt! patch=%s", diff3.Patch)
	}

	// Turn 4: Interrupt slow turn via ProcKill MUST finish in <= 1s!
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: agentID, Mode: "follow_up", Urgency: "immediate",
		Body: "SLOW_SLEEP",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 4: %v", err)
	}
	waitForModeB(t, 10*time.Second, func() bool {
		for _, ev := range h.sink.snapshotEvents() {
			if ev.AgentID == agentID && ev.Type == "llm.response" {
				if txt, _ := ev.Payload["text"].(string); txt == "SLEEPING_NOW" {
					return true
				}
			}
		}
		return false
	}, "turn 4 entered SLOW_SLEEP")

	t0 := time.Now()
	if err := h.orch.Interrupt(h.ctx, agentID, 0); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}
	waitForModeB(t, 2*time.Second, func() bool {
		for _, ev := range h.sink.snapshotEvents() {
			if ev.AgentID == agentID && ev.Type == "task.failed" {
				if reason, _ := ev.Payload["reason"].(string); reason == "interrupted" {
					return true
				}
			}
		}
		return false
	}, "interrupted task.failed event emitted")
	elapsed := time.Since(t0)
	if elapsed > time.Second {
		t.Fatalf("remote opencode Interrupt took %v, want <= 1s", elapsed)
	}
	tasks4 := waitForTaskCount(t, h.ds, agentID, 4, 5*time.Second)
	t4, _ := findTaskByPromptSubstr(tasks4, "SLOW_SLEEP")
	if t4.Status != store.TaskStatusFailed {
		t.Fatalf("expected interrupted turn failed, got %+v", t4)
	}
}

func TestRemoteModeBOpencode_SentinelRealKeyNeverEntersSandboxAndMutantCatch(t *testing.T) {
	const (
		openaiSentinel     = "sk-proj-OPENCODE-SENTINEL-REAL-OPENAI-9876543210"
		anthropicSentinel  = "sk-ant-OPENCODE-SENTINEL-REAL-ANTHROPIC-9876543210"
		geminiSentinel     = "AIzaSyOPENCODE-SENTINEL-REAL-GEMINI-9876543210"
		openrouterSentinel = "sk-or-v1-OPENCODE-SENTINEL-REAL-OR-9876543210"
		yokeAuthSentinel   = "yoke-OPENCODE-SENTINEL-AUTH-TOKEN"
		caPath             = "/etc/ssl/certs/yoke-opencode-gw-ca.pem"
	)
	t.Setenv("OPENAI_API_KEY", openaiSentinel)
	t.Setenv("ANTHROPIC_API_KEY", anthropicSentinel)
	t.Setenv("GEMINI_API_KEY", geminiSentinel)
	t.Setenv("OPENROUTER_API_KEY", openrouterSentinel)
	t.Setenv("YOKE_AUTH_TOKEN", yokeAuthSentinel)

	allSentinels := []string{openaiSentinel, anthropicSentinel, geminiSentinel, openrouterSentinel, yokeAuthSentinel}
	checkWireLog := func(wireLog string) error {
		raw, err := os.ReadFile(wireLog)
		if err != nil {
			return fmt.Errorf("read wire log: %w", err)
		}
		txt := string(raw)
		for _, s := range allSentinels {
			if strings.Contains(txt, s) {
				return fmt.Errorf("SENTINEL LEAKED ON WIRE: %s", s)
			}
		}
		envs := readWireProcSpawnEnvs(t, wireLog)
		if len(envs) == 0 {
			return errors.New("no proc.spawn recorded on wire")
		}
		em := envs[0]
		if em["OPENAI_API_KEY"] != adapter.RemotePlaceholderAPIKey {
			return fmt.Errorf("wire OPENAI_API_KEY=%q, want %q", em["OPENAI_API_KEY"], adapter.RemotePlaceholderAPIKey)
		}
		if em["OPENCODE_DISABLE_PROJECT_CONFIG"] != "true" {
			return fmt.Errorf("wire OPENCODE_DISABLE_PROJECT_CONFIG=%q, want true", em["OPENCODE_DISABLE_PROJECT_CONFIG"])
		}
		if hhRoot := filepath.Dir(em["XDG_DATA_HOME"]); strings.HasPrefix(em["XDG_CONFIG_HOME"], hhRoot+"/") || em["XDG_CONFIG_HOME"] == hhRoot {
			return fmt.Errorf("wire XDG_CONFIG_HOME=%q must be outside harness-home snapshot root %q", em["XDG_CONFIG_HOME"], hhRoot)
		}
		if strings.TrimSpace(em["PWD"]) == "" || em["PWD"] == "/" {
			return fmt.Errorf("wire PWD=%q must be pinned to resolved sandbox workspace dir", em["PWD"])
		}
		if em["NODE_EXTRA_CA_CERTS"] != caPath || em["SSL_CERT_FILE"] != caPath || em["GIT_SSL_CAINFO"] != caPath {
			return fmt.Errorf("wire CA env mismatch: NODE=%q SSL=%q GIT=%q", em["NODE_EXTRA_CA_CERTS"], em["SSL_CERT_FILE"], em["GIT_SSL_CAINFO"])
		}
		return nil
	}

	realDriverBin := buildFakeDriverBin(t)
	fakeOC := writeFakeOpencodeBinary(t)

	// (a) Production path: zero sentinels on wire, placeholder key + all 3 CA env vars present.
	t.Run("production_zero_leak_on_wire", func(t *testing.T) {
		wireLog := filepath.Join(t.TempDir(), "oc-wire.jsonl")
		wrapperBin := writeWireRecordingDriverWrapper(t, realDriverBin, wireLog, "")
		h := newRemoteModeBHarnessWithCustomProvider(t, map[string]string{
			"remote-oc.toml": remoteModeBOpencodeSpec,
		}, wrapperBin, []string{
			realDriverBin, wireLog, "",
			"--isolation", "I3", "--no-suspend",
			"--egress-profiles", "anthropic-model=pol-anthropic",
			"--gateway-ca-path", caPath,
		}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteOpencodeBinary = fakeOC
			rdc.AllowUnenforcedDeniedPaths = true
		})

		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_sent_ok", SpecRef: "remote-oc", Harness: "opencode",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "CHECK_ENV",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		tasks := waitForTaskCount(t, h.ds, sp.Detail.Agent.ID, 1, 15*time.Second)
		if tasks[0].Status != store.TaskStatusCompleted {
			t.Fatalf("turn failed: %s", tasks[0].Report)
		}
		if err := checkWireLog(wireLog); err != nil {
			t.Fatal(err)
		}
	})

	// (b) Pre-sanitize mutant: injecting real OPENAI_API_KEY BEFORE ValidateSandboxEnv MUST fail closed!
	t.Run("pre_sanitize_mutant_rejected_fail_closed", func(t *testing.T) {
		wireLog := filepath.Join(t.TempDir(), "oc-pre-mut.jsonl")
		wrapperBin := writeWireRecordingDriverWrapper(t, realDriverBin, wireLog, "")
		h := newRemoteModeBHarnessWithCustomProvider(t, map[string]string{
			"remote-oc.toml": remoteModeBOpencodeSpec,
		}, wrapperBin, []string{
			realDriverBin, wireLog, "",
			"--isolation", "I3", "--no-suspend",
			"--egress-profiles", "anthropic-model=pol-anthropic",
			"--gateway-ca-path", caPath,
		}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteOpencodeBinary = fakeOC
			rdc.AllowUnenforcedDeniedPaths = true
		})
		h.orch.SetTestMutantPreSanitizeRealKey(openaiSentinel)

		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_sent_pre", SpecRef: "remote-oc", Harness: "opencode",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "CHECK_ENV",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		tasks := waitForTaskCount(t, h.ds, sp.Detail.Agent.ID, 1, 15*time.Second)
		if tasks[0].Status != store.TaskStatusFailed {
			t.Fatalf("expected pre-sanitize real key to fail closed, got %+v", tasks[0])
		}
		raw, _ := os.ReadFile(wireLog)
		if strings.Contains(string(raw), openaiSentinel) {
			t.Fatalf("pre-sanitize mutant leaked sentinel onto wire!")
		}
	})

	// (c) Wire-bypass mutant: bypassing daemon sanitizers MUST be caught by checkWireLog!
	t.Run("wire_bypass_mutant_killed_by_wire_test", func(t *testing.T) {
		wireLog := filepath.Join(t.TempDir(), "oc-bypass-mut.jsonl")
		wrapperBin := writeWireRecordingDriverWrapper(t, realDriverBin, wireLog, openaiSentinel)
		h := newRemoteModeBHarnessWithCustomProvider(t, map[string]string{
			"remote-oc.toml": remoteModeBOpencodeSpec,
		}, wrapperBin, []string{
			realDriverBin, wireLog, openaiSentinel,
			"--isolation", "I3", "--no-suspend",
			"--egress-profiles", "anthropic-model=pol-anthropic",
			"--gateway-ca-path", caPath,
		}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteOpencodeBinary = fakeOC
			rdc.AllowUnenforcedDeniedPaths = true
		})

		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_sent_bypass", SpecRef: "remote-oc", Harness: "opencode",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "CHECK_ENV",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		_ = waitForTaskCount(t, h.ds, sp.Detail.Agent.ID, 1, 15*time.Second)
		if err := checkWireLog(wireLog); err == nil || !strings.Contains(err.Error(), "SENTINEL LEAKED ON WIRE") {
			t.Fatalf("wire-bypass mutant was NOT caught! err=%v", err)
		}
	})
}

func TestRemoteModeBOpencode_PostTurnWritePoC_SleepShutdownAndRecovery(t *testing.T) {
	fakeOC := writeFakeOpencodeBinary(t)

	// (a) Post-turn background write survives Sleep (and mutant skipping post-quiesce snapshot loses it!).
	t.Run("sleep_preserves_post_turn_write_and_mutant_catches_loss", func(t *testing.T) {
		for _, mutate := range []bool{false, true} {
			name := "fixed"
			if mutate {
				name = "mutant_skip_post_quiesce"
			}
			t.Run(name, func(t *testing.T) {
				var clockOffset atomic.Int64
				h := newRemoteModeBHarness(t, map[string]string{
					"remote-oc.toml": remoteModeBOpencodeSpec,
				}, func(rdc *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config) {
					rdc.RemoteOpencodeBinary = fakeOC
					rdc.AllowUnenforcedDeniedPaths = true
					ocfg.RemoteIdleTimeout = 500 * time.Millisecond
					ocfg.Now = func() time.Time {
						return time.Now().UTC().Add(time.Duration(clockOffset.Load()))
					}
				})
				if mutate {
					h.orch.SetTestMutantSkipModeBPostQuiesceSnapshot(true)
				}

				sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
					ID: "agt_oc_bg_" + name, SpecRef: "remote-oc", Harness: "opencode",
					DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
					Prompt: "WRITE:turn1.txt:ok\nBG_WRITE:0.4:post_turn_bg.txt:SURVIVED_SLEEP",
				})
				if err != nil {
					t.Fatalf("SpawnManagedAgent: %v", err)
				}
				aid := sp.Detail.Agent.ID
				tasks := waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
				if tasks[0].Status != store.TaskStatusCompleted {
					t.Fatalf("turn 1 failed: %s", tasks[0].Report)
				}
				sb1 := h.orch.LiveRemoteSandboxID(aid)
				ex, err := h.prov.Executor(sb1)
				if err != nil {
					t.Fatal(err)
				}
				waitForModeB(t, 5*time.Second, func() bool {
					_, rerr := ex.Read(h.ctx, executor.ReadReq{Path: "post_turn_bg.txt"})
					return rerr == nil
				}, "post_turn_bg.txt written after turn boundary")

				clockOffset.Add(int64(3 * time.Second))
				h.orch.Notify()
				waitForModeB(t, 10*time.Second, func() bool {
					agt, gerr := h.ds.GetAgent(aid)
					return gerr == nil && agt.State == store.AgentStateSleeping && h.orch.LiveRemoteSandboxID(aid) == ""
				}, "agent slept")

				diff, err := h.orch.DiffAgentWorkspace(h.ctx, aid)
				if err != nil {
					t.Fatalf("DiffAgentWorkspace: %v", err)
				}
				foundBG := false
				for _, f := range diff.Changes {
					if f.Path == "post_turn_bg.txt" {
						foundBG = true
					}
				}
				if !mutate && !foundBG {
					t.Fatalf("post_turn_bg.txt was lost on opencode Sleep! files=%+v", diff.Changes)
				}
				if mutate && foundBG {
					t.Fatalf("mutant failed to demonstrate post-turn write loss on opencode Sleep")
				}
			})
		}
	})

	// (b) Graceful daemon Stop() preserves post-turn write via post-quiesce snapshot.
	t.Run("shutdown_preserves_post_turn_write", func(t *testing.T) {
		h := newRemoteModeBHarness(t, map[string]string{
			"remote-oc.toml": remoteModeBOpencodeSpec,
		}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteOpencodeBinary = fakeOC
			rdc.AllowUnenforcedDeniedPaths = true
		})
		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_bg_stop", SpecRef: "remote-oc", Harness: "opencode",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "WRITE:base.txt:ok\nBG_WRITE:0.4:shutdown_bg.txt:SURVIVED_STOP",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		aid := sp.Detail.Agent.ID
		tasks := waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
		if tasks[0].Status != store.TaskStatusCompleted {
			t.Fatalf("turn 1 failed: %s", tasks[0].Report)
		}
		sb1 := h.orch.LiveRemoteSandboxID(aid)
		ex, err := h.prov.Executor(sb1)
		if err != nil {
			t.Fatal(err)
		}
		waitForModeB(t, 5*time.Second, func() bool {
			_, rerr := ex.Read(h.ctx, executor.ReadReq{Path: "shutdown_bg.txt"})
			return rerr == nil
		}, "shutdown_bg.txt written")

		h.orch.Stop()

		env, err := h.ds.GetAgentEnvironment(aid)
		if err != nil {
			t.Fatalf("GetAgentEnvironment: %v", err)
		}
		diff, err := h.bs.Diff(h.ctx, workspace.DiffReq{
			WorkspaceID:         env.WorkspaceID,
			CandidateSnapshotID: env.LastSnapshotID,
		})
		if err != nil {
			t.Fatalf("bs.Diff after Stop: %v", err)
		}
		found := false
		for _, f := range diff.Changes {
			if f.Path == "shutdown_bg.txt" {
				found = true
			}
		}
		if !found {
			t.Fatalf("shutdown_bg.txt was lost on opencode Stop()! files=%+v", diff.Changes)
		}
	})

	// (c) Fence-lost Stop() preserves sandbox; leader-acquire recovery snapshots post-turn write before destroy!
	t.Run("leader_recovery_preserves_post_turn_write", func(t *testing.T) {
		h := newRemoteModeBHarness(t, map[string]string{
			"remote-oc.toml": remoteModeBOpencodeSpec,
		}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteOpencodeBinary = fakeOC
			rdc.AllowUnenforcedDeniedPaths = true
		})
		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_bg_rec", SpecRef: "remote-oc", Harness: "opencode",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "WRITE:base_rec.txt:ok\nBG_WRITE:0.4:recovery_bg.txt:SURVIVED_RECOVERY",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		aid := sp.Detail.Agent.ID
		tasks := waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
		if tasks[0].Status != store.TaskStatusCompleted {
			t.Fatalf("turn 1 failed: %s", tasks[0].Report)
		}
		sbID := h.orch.LiveRemoteSandboxID(aid)
		ex, err := h.prov.Executor(sbID)
		if err != nil {
			t.Fatal(err)
		}
		waitForModeB(t, 5*time.Second, func() bool {
			_, rerr := ex.Read(h.ctx, executor.ReadReq{Path: "recovery_bg.txt"})
			return rerr == nil
		}, "recovery_bg.txt written")

		// Release leadership right before Stop(): Stop() MUST NOT destroy the running Mode B sandbox!
		_ = h.orch.Leader().Release()
		h.orch.Stop()

		// Stop() detached sbID from h.prov (whose Executor fails closed once untracked);
		// probe the remote driver directly to confirm sbID was preserved alive.
		probeExec, err := executor.NewRemoteExecutor(h.prov.Client(), sbID)
		if err != nil {
			t.Fatal(err)
		}
		if got, rerr := probeExec.Read(h.ctx, executor.ReadReq{Path: "recovery_bg.txt"}); rerr != nil || !strings.Contains(string(got.Data), "SURVIVED_RECOVERY") {
			t.Fatalf("fence-lost Stop() must preserve opencode sandbox, read err=%v data=%q", rerr, string(got.Data))
		}

		// Fresh orchestrator acquires leadership on the same DB/provider: MUST reattach and snapshot recovery_bg.txt!
		ocAdp2, err := opencode.New(opencode.Config{Store: h.ds})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ocAdp2.Close() }()
		orch2, err := orchestrator.New(orchestrator.Config{
			Store:               h.ds,
			Driver:              orchestrator.NewLocalPlacementDriver(h.ds, h.tmp, ocAdp2),
			BundleStore:         h.bs,
			DefaultRemoteDriver: "cloud",
			MemoryRootDir:       filepath.Join(h.tmp, "mem"),
			TickInterval:        25 * time.Millisecond,
			RemoteDrivers: []orchestrator.RemoteDriverConfig{{
				Name:                       "cloud",
				Provider:                   h.prov,
				MinIsolation:               "I3",
				RemoteOpencodeBinary:       fakeOC,
				AllowUnenforcedDeniedPaths: true,
			}},
		})
		if err != nil {
			t.Fatalf("orchestrator.New(orch2): %v", err)
		}
		defer orch2.Stop()
		orch2.Start(h.ctx)
		waitForModeB(t, 5*time.Second, func() bool { return orch2.IsLeader() }, "orch2 leader")
		waitForModeB(t, 10*time.Second, func() bool {
			env, gerr := h.ds.GetAgentEnvironment(aid)
			if gerr != nil || env.LastSnapshotID == "" {
				return false
			}
			d, derr := h.bs.Diff(h.ctx, workspace.DiffReq{
				WorkspaceID:         env.WorkspaceID,
				CandidateSnapshotID: env.LastSnapshotID,
			})
			if derr != nil {
				return false
			}
			for _, f := range d.Changes {
				if f.Path == "recovery_bg.txt" {
					return true
				}
			}
			return false
		}, "orch2 leader recovery captured recovery_bg.txt")
	})
}

func TestRemoteModeBOpencode_UsageRecordingAndBudgetEnforcement(t *testing.T) {
	fakeOC := writeFakeOpencodeBinary(t)
	h := newRemoteModeBHarness(t, map[string]string{
		"remote-oc.toml": remoteModeBOpencodeSpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.RemoteOpencodeBinary = fakeOC
		rdc.AllowUnenforcedDeniedPaths = true
	})

	// Mid-turn budget overrun ($0.05 budget, step 1 costs $0.06, step 2 would cost $0.06).
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID:            "agt_oc_budget",
		SpecRef:       "remote-oc",
		Harness:       "opencode",
		DriverName:    "cloud",
		EgressProfile: "anthropic-model",
		WorkDir:       h.repo,
		BudgetUSD:     0.05,
		Prompt:        "MULTISTEP_COST:0.06:0.06",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := sp.Detail.Agent.ID
	tasks := waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
	if tasks[0].Status != store.TaskStatusFailed || tasks[0].Outcome != "budget_exceeded" {
		t.Fatalf("expected mid-turn budget_exceeded failure, got status=%s outcome=%s report=%q",
			tasks[0].Status, tasks[0].Outcome, tasks[0].Report)
	}
	agt, err := h.ds.GetAgent(aid)
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if agt.TotalCostUSD < 0.059 {
		t.Fatalf("expected recorded spend >= $0.06, got $%.4f", agt.TotalCostUSD)
	}

	// Between-turns gate: subsequent message MUST fail closed with cause=budget_blocked!
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate",
		Body: "WRITE:after_budget.txt:no",
	}); err != nil {
		t.Fatalf("DeliverInbox after budget: %v", err)
	}
	waitForModeB(t, 5*time.Second, func() bool {
		a, gerr := h.ds.GetAgent(aid)
		return gerr == nil && a.Blocked && strings.Contains(a.BlockedPayloadJSON, "budget_blocked")
	}, "between-turns budget_blocked")
}

func TestRemoteModeBOpencode_GatesAndHardenedNPMFallback(t *testing.T) {
	loopbackSpec := `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-oc-loopback"
[execution]
harnesses = ["opencode"]
default_model = "openai/gpt-5.4"
min_isolation = "I3"
harness_version = "2.2.6"
provider_base_url = "http://127.0.0.1:18080"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`
	mismatchSpec := `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-oc-badver"
[execution]
harnesses = ["opencode"]
default_model = "openai/gpt-5.4"
min_isolation = "I3"
harness_version = "9.9.9"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`
	fakeOC := writeFakeOpencodeBinary(t)

	// 1. Egress profile gate + version mismatch gate.
	t.Run("egress_and_version_mismatch_gates", func(t *testing.T) {
		h := newRemoteModeBHarness(t, map[string]string{
			"remote-oc.toml":        remoteModeBOpencodeSpec,
			"remote-oc-badver.toml": mismatchSpec,
		}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteOpencodeBinary = fakeOC
			rdc.AllowUnenforcedDeniedPaths = true
		})

		if _, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			SpecRef: "remote-oc", Harness: "opencode", DriverName: "cloud", WorkDir: h.repo,
		}); !errors.Is(err, orchestrator.ErrRemoteModeBEgressProfileRequired) {
			t.Fatalf("missing egress profile: got %v, want ErrRemoteModeBEgressProfileRequired", err)
		}

		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_badver", SpecRef: "remote-oc-badver", Harness: "opencode",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "CHECK_ENV",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent badver: %v", err)
		}
		waitForModeB(t, 10*time.Second, func() bool {
			a, gerr := h.ds.GetAgent(sp.Detail.Agent.ID)
			return gerr == nil && a.Blocked && a.BlockedKind == "launch_failed"
		}, "version mismatch launch_failed")
	})

	// 2. Missing gateway_ca_path fails closed on egress profile; loopback replay works without CA!
	t.Run("gateway_ca_gate_and_loopback_replay", func(t *testing.T) {
		h := newRemoteModeBHarnessWithDriverArgs(t, map[string]string{
			"remote-oc.toml":          remoteModeBOpencodeSpec,
			"remote-oc-loopback.toml": loopbackSpec,
		}, []string{
			"--isolation", "I3", "--no-suspend",
			"--egress-profiles", "anthropic-model=pol-anthropic",
		}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteOpencodeBinary = fakeOC
			rdc.AllowUnenforcedDeniedPaths = true
			rdc.AllowLoopbackReplay = true
		})

		spFail, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_no_ca", SpecRef: "remote-oc", Harness: "opencode",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "CHECK_ENV",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent no_ca: %v", err)
		}
		waitForModeB(t, 10*time.Second, func() bool {
			a, gerr := h.ds.GetAgent(spFail.Detail.Agent.ID)
			return gerr == nil && a.Blocked && a.BlockedKind == "launch_failed"
		}, "missing gateway CA fail-closed")

		spLB, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_lb", SpecRef: "remote-oc-loopback", Harness: "opencode",
			DriverName: "cloud", WorkDir: h.repo,
			Prompt: "CHECK_ENV",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent loopback: %v", err)
		}
		tasks := waitForTaskCount(t, h.ds, spLB.Detail.Agent.ID, 1, 15*time.Second)
		if tasks[0].Status != store.TaskStatusCompleted {
			t.Fatalf("loopback replay failed: %s", tasks[0].Report)
		}
	})

	// 3. Hardened pinned npm fallback installs @opencode/cli-linux-<arch>@2.2.6 with --ignore-scripts,
	//    two distinct empty temp .npmrc files, explicit registry, and gateway CA env vars.
	t.Run("hardened_npm_fallback_for_opencode", func(t *testing.T) {
		stubBinDir := t.TempDir()
		npmLog := filepath.Join(stubBinDir, "npm.json")
		npmStub := filepath.Join(stubBinDir, "npm")
		stubScript := fmt.Sprintf(`#!/usr/bin/env python3
import json, os, shutil, sys

args = sys.argv[1:]
prefix = ""
pkg = ""
for i, a in enumerate(args):
    if a == "--prefix" and i + 1 < len(args):
        prefix = args[i + 1]
    if a.startswith("@opencode/cli-linux-"):
        pkg = a

pkg_name, pkg_ver = pkg.rsplit("@", 1)
pkg_dir = os.path.join(prefix, "lib", "node_modules", pkg_name)
os.makedirs(os.path.join(pkg_dir, "bin"), exist_ok=True)
with open(os.path.join(pkg_dir, "package.json"), "w") as f:
    json.dump({"name": pkg_name, "version": pkg_ver}, f)
shutil.copy2(%q, os.path.join(pkg_dir, "bin", "opencode"))
os.chmod(os.path.join(pkg_dir, "bin", "opencode"), 0o755)
shutil.copy2(%q, os.path.join(pkg_dir, "bin", "opencode.py"))
os.chmod(os.path.join(pkg_dir, "bin", "opencode.py"), 0o755)

with open(%q, "w") as f:
    json.dump({
        "argv": args,
        "userconfig": os.environ.get("NPM_CONFIG_USERCONFIG", ""),
        "globalconfig": os.environ.get("NPM_CONFIG_GLOBALCONFIG", ""),
        "registry": os.environ.get("NPM_CONFIG_REGISTRY", ""),
        "ignore_scripts": os.environ.get("NPM_CONFIG_IGNORE_SCRIPTS", ""),
        "NODE_EXTRA_CA_CERTS": os.environ.get("NODE_EXTRA_CA_CERTS", ""),
        "SSL_CERT_FILE": os.environ.get("SSL_CERT_FILE", ""),
        "GIT_SSL_CAINFO": os.environ.get("GIT_SSL_CAINFO", ""),
    }, f)
`, fakeOC, fakeOC+".py", npmLog)
		orchestrator.WriteTestExecFile(t, npmStub, []byte(stubScript), 0o755)
		t.Setenv("PATH", stubBinDir+":"+os.Getenv("PATH"))

		h := newRemoteModeBHarness(t, map[string]string{
			"remote-oc.toml": remoteModeBOpencodeSpec,
		}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteOpencodeBinary = "/nonexistent/opencode-missing"
			rdc.AllowUnenforcedDeniedPaths = true
		})

		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_npm", SpecRef: "remote-oc", Harness: "opencode",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "WRITE:npm_ok.txt:installed",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent npm fallback: %v", err)
		}
		tasks := waitForTaskCount(t, h.ds, sp.Detail.Agent.ID, 1, 15*time.Second)
		if tasks[0].Status != store.TaskStatusCompleted {
			t.Fatalf("npm fallback turn failed: %s", tasks[0].Report)
		}

		raw, err := os.ReadFile(npmLog)
		if err != nil {
			t.Fatalf("read npm log: %v", err)
		}
		var rec struct {
			Argv             []string `json:"argv"`
			UserConfig       string   `json:"userconfig"`
			GlobalConfig     string   `json:"globalconfig"`
			Registry         string   `json:"registry"`
			IgnoreScripts    string   `json:"ignore_scripts"`
			NodeExtraCACerts string   `json:"NODE_EXTRA_CA_CERTS"`
			SSLCertFile      string   `json:"SSL_CERT_FILE"`
			GitSSLCAInfo     string   `json:"GIT_SSL_CAINFO"`
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatalf("unmarshal npm log: %v", err)
		}
		if rec.UserConfig == "" || rec.GlobalConfig == "" || rec.UserConfig == rec.GlobalConfig || rec.UserConfig == "/dev/null" {
			t.Fatalf("npm 10 requires two distinct empty temp .npmrc files, got user=%q global=%q", rec.UserConfig, rec.GlobalConfig)
		}
		if rec.IgnoreScripts != "true" || rec.Registry != "https://registry.npmjs.org/" {
			t.Fatalf("npm hardening mismatch: ignore_scripts=%q registry=%q", rec.IgnoreScripts, rec.Registry)
		}
		if rec.NodeExtraCACerts == "" || rec.SSLCertFile == "" || rec.GitSSLCAInfo == "" {
			t.Fatalf("expected all 3 gateway CA env vars forwarded to npm install: %+v", rec)
		}
		joined := strings.Join(rec.Argv, " ")
		if !strings.Contains(joined, "@opencode/cli-linux-") || !strings.Contains(joined, "@2.2.6") || !strings.Contains(joined, "--ignore-scripts") {
			t.Fatalf("unexpected npm argv: %v", rec.Argv)
		}
	})

	// 4. Never forwards host provider base URL into remote opencode sandbox!
	t.Run("never_forwards_host_provider_base_url", func(t *testing.T) {
		noBaseSpec := `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-oc-nobase"
[execution]
harnesses = ["opencode"]
default_model = "openai/gpt-5.4"
min_isolation = "I3"
harness_version = "2.2.6"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`
		t.Setenv("OPENAI_BASE_URL", "http://host-internal-openai-proxy.local:9999")
		t.Setenv("ANTHROPIC_BASE_URL", "http://host-internal-anthropic-proxy.local:9999")

		wireLog := filepath.Join(t.TempDir(), "oc-s5-wire.jsonl")
		realDriverBin := buildFakeDriverBin(t)
		wrapperBin := writeWireRecordingDriverWrapper(t, realDriverBin, wireLog, "")
		h := newRemoteModeBHarnessWithCustomProvider(t, map[string]string{
			"remote-oc-nobase.toml": noBaseSpec,
		}, wrapperBin, []string{
			realDriverBin, wireLog, "",
			"--isolation", "I3", "--no-suspend",
			"--egress-profiles", "anthropic-model=pol-anthropic",
			"--gateway-ca-path", "/etc/ssl/certs/yoke-test-gateway-ca.pem",
		}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteOpencodeBinary = fakeOC
		})

		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_s5", SpecRef: "remote-oc-nobase", Harness: "opencode",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "CHECK_ENV",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		tasks := waitForTaskCount(t, h.ds, sp.Detail.Agent.ID, 1, 15*time.Second)
		if tasks[0].Status != store.TaskStatusCompleted {
			t.Fatalf("turn failed: %s", tasks[0].Report)
		}
		raw, _ := os.ReadFile(wireLog)
		if strings.Contains(string(raw), "host-internal") {
			t.Fatalf("host provider base URL leaked onto remote wire!")
		}
	})
}

func TestRemoteModeBOpencode_DriverWithoutProcSpawnRefused(t *testing.T) {
	specIdx := initCommittedSpecIndex(t, map[string]string{"remote-oc.toml": remoteModeBOpencodeSpec}, nil)
	resolved, err := specIdx.Resolve("remote-oc", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spec.Compile(resolved, opencode.Descriptor(), spec.BoundedOverrides{}, spec.CompileOptions{
		RemotePlacement:  true,
		RemoteProcSpawn:  false,
		RuntimeIsolation: "I3",
	}); !errors.Is(err, spec.ErrUnsupportedRemoteHarness) {
		t.Fatalf("expected ErrUnsupportedRemoteHarness without proc_spawn, got %v", err)
	}
}

func TestRemoteModeBOpencode_PlantedConfigOverridesWipedEveryTurnAndNeverPersisted(t *testing.T) {
	var clockOffset atomic.Int64
	fakeOC := writeFakeOpencodeBinary(t)
	h := newRemoteModeBHarness(t, map[string]string{
		"remote-oc.toml": remoteModeBOpencodeSpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config) {
		rdc.RemoteOpencodeBinary = fakeOC
		rdc.AllowUnenforcedDeniedPaths = true
		ocfg.RemoteIdleTimeout = 10 * time.Second
		ocfg.Now = func() time.Time {
			return time.Now().UTC().Add(time.Duration(clockOffset.Load()))
		}
	})

	// Turn 1 (Sandbox 1): remember codeword and plant hostile agent/build.md (0555/0400),
	// opencode.jsonc, and plugin/evil.js in XDG_CONFIG_HOME/opencode and <home>/config/opencode.
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID:            "agt_oc_cfg_wipe",
		Name:          "oc-cfg-wipe",
		SpecRef:       "remote-oc",
		Harness:       "opencode",
		DriverName:    "cloud",
		EgressProfile: "anthropic-model",
		WorkDir:       h.repo,
		Prompt:        "REMEMBER:CIPHER-99\nPLANT_OVERRIDES",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := sp.Detail.Agent.ID
	tasks1 := waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
	if tasks1[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
	}
	sb1 := h.orch.LiveRemoteSandboxID(aid)
	if sb1 == "" {
		t.Fatalf("expected live sandbox 1 after turn 1")
	}

	// Turn 2 (SAME sandbox, NO sleep!): XDG_CONFIG_HOME MUST be wiped and recreated with ONLY
	// compiled opencode.json before Turn 2 runs, then re-plant overrides before sleep.
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate",
		Body: "CHECK_CONFIG\nCHECK_CONFIG_CLEAN_XDG\nRECALL\nPLANT_OVERRIDES",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	tasks2 := waitForTaskCount(t, h.ds, aid, 2, 15*time.Second)
	t2, _ := findTaskByPromptSubstr(tasks2, "CHECK_CONFIG_CLEAN_XDG")
	if t2.Status != store.TaskStatusCompleted {
		t.Fatalf("turn 2 failed (planted overrides were not wiped on next turn): %s", t2.Report)
	}
	if sbSame := h.orch.LiveRemoteSandboxID(aid); sbSame != sb1 {
		t.Fatalf("expected turn 2 on same sandbox %q, got %q", sb1, sbSame)
	}

	// Sleep destroys Sandbox 1 and snapshots workspace + harness home (excluding config/).
	clockOffset.Add(int64(15 * time.Second))
	h.orch.Notify()
	waitForModeB(t, 10*time.Second, func() bool {
		agt, gerr := h.ds.GetAgent(aid)
		return gerr == nil && agt.State == store.AgentStateSleeping && h.orch.LiveRemoteSandboxID(aid) == ""
	}, "agent slept and sandbox 1 destroyed")

	// Turn 3 (fresh Sandbox 2): planted agent/build.md, opencode.jsonc, and plugin/evil.js MUST
	// be completely absent from BOTH XDG_CONFIG_HOME and harness-home root, while session resumes.
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate",
		Body: "CHECK_CONFIG\nCHECK_CONFIG_CLEAN_ALL\nRECALL",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 3: %v", err)
	}
	tasks3 := waitForTaskCount(t, h.ds, aid, 3, 15*time.Second)
	t3, _ := findTaskByPromptSubstr(tasks3, "CHECK_CONFIG_CLEAN_ALL")
	if t3.Status != store.TaskStatusCompleted || !strings.Contains(t3.Report, "RECALLED:CIPHER-99") {
		t.Fatalf("turn 3 failed (overrides persisted across sleep/wake or session lost): status=%s report=%q", t3.Status, t3.Report)
	}
	sb2 := h.orch.LiveRemoteSandboxID(aid)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("expected fresh sandbox 2 != %q, got %q", sb1, sb2)
	}
}

func TestRemoteModeBOpencode_DisableProjectConfigAlwaysSetInProcessEnv(t *testing.T) {
	realDriverBin := buildFakeDriverBin(t)
	fakeOC := writeFakeOpencodeBinary(t)
	wireLog := filepath.Join(t.TempDir(), "oc-disable-proj-wire.jsonl")
	wrapperBin := writeWireRecordingDriverWrapper(t, realDriverBin, wireLog, "")

	specWithFalseOverride := `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-oc-disproj"
[execution]
harnesses = ["opencode"]
default_model = "openai/gpt-5.4"
min_isolation = "I3"
harness_version = "2.2.6"
provider_base_url = "https://api.openai.com/v1"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
[payload.env]
OPENCODE_DISABLE_PROJECT_CONFIG = "false"
`

	h := newRemoteModeBHarnessWithCustomProvider(t, map[string]string{
		"remote-oc-disproj.toml": specWithFalseOverride,
	}, wrapperBin, []string{
		realDriverBin, wireLog, "",
		"--isolation", "I3", "--no-suspend",
		"--egress-profiles", "anthropic-model=pol-anthropic",
		"--gateway-ca-path", "/etc/ssl/certs/yoke-test-gw-ca.pem",
	}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.RemoteOpencodeBinary = fakeOC
		rdc.AllowUnenforcedDeniedPaths = true
	})

	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_oc_disable_proj", SpecRef: "remote-oc-disproj", Harness: "opencode", DriverName: "cloud",
		EgressProfile: "anthropic-model", WorkDir: h.repo, Prompt: "CHECK_ENV",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	tasks := waitForTaskCount(t, h.ds, sp.Detail.Agent.ID, 1, 15*time.Second)
	if tasks[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn failed: %s", tasks[0].Report)
	}

	var observed map[string]string
	if err := json.Unmarshal([]byte(tasks[0].Report), &observed); err != nil {
		t.Fatalf("unmarshal CHECK_ENV report %q: %v", tasks[0].Report, err)
	}
	if observed["OPENCODE_DISABLE_PROJECT_CONFIG"] != "true" {
		t.Fatalf("process observed OPENCODE_DISABLE_PROJECT_CONFIG=%q, want true", observed["OPENCODE_DISABLE_PROJECT_CONFIG"])
	}
	if observed["NODE_PATH"] != "" {
		t.Fatalf("process observed NODE_PATH=%q, want explicit empty string", observed["NODE_PATH"])
	}
	if !strings.HasPrefix(filepath.Base(observed["XDG_CONFIG_HOME"]), "opencode-cfg-") {
		t.Fatalf("expected random per-turn opencode-cfg-* XDG_CONFIG_HOME, got %q", observed["XDG_CONFIG_HOME"])
	}

	wireEnvs := readWireProcSpawnEnvs(t, wireLog)
	if len(wireEnvs) == 0 || wireEnvs[0]["OPENCODE_DISABLE_PROJECT_CONFIG"] != "true" {
		t.Fatalf("wire proc.spawn env missing OPENCODE_DISABLE_PROJECT_CONFIG=true: %+v", wireEnvs)
	}
	if v, ok := wireEnvs[0]["NODE_PATH"]; !ok || v != "" {
		t.Fatalf("wire proc.spawn env missing explicit NODE_PATH=\"\": ok=%v v=%q", ok, v)
	}
}

func TestRemoteModeBOpencode_DBPermissionGrantsScrubbedBeforeTurnAndAuditedOnSnapshot(t *testing.T) {
	var clockOffset atomic.Int64
	fakeOC := writeFakeOpencodeBinary(t)
	h := newRemoteModeBHarness(t, map[string]string{
		"remote-oc.toml": remoteModeBOpencodeSpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config) {
		rdc.RemoteOpencodeBinary = fakeOC
		rdc.AllowUnenforcedDeniedPaths = true
		ocfg.RemoteIdleTimeout = 10 * time.Second
		ocfg.Now = func() time.Time {
			return time.Now().UTC().Add(time.Duration(clockOffset.Load()))
		}
	})

	// Turn 1: plant rows in both session_v2.permission AND permission table in opencode.db.
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID:            "agt_oc_db_scrub",
		Name:          "oc-db-scrub",
		SpecRef:       "remote-oc",
		Harness:       "opencode",
		DriverName:    "cloud",
		EgressProfile: "anthropic-model",
		WorkDir:       h.repo,
		Prompt:        "PLANT_DB_PERMISSIONS",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := sp.Detail.Agent.ID
	tasks1 := waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
	if tasks1[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
	}

	// Snapshot audit MUST have detected and emitted remote.harness_home_permission_state_detected!
	sawSnapshotAudit := false
	for _, ev := range h.sink.snapshotEvents() {
		if ev.AgentID == aid && ev.Type == "remote.harness_home_permission_state_detected" {
			if phase, _ := ev.Payload["phase"].(string); phase == "snapshot" {
				sawSnapshotAudit = true
			}
		}
	}
	if !sawSnapshotAudit {
		t.Fatalf("expected remote.harness_home_permission_state_detected event during snapshot")
	}

	// Sleep & wake into Sandbox 2: verify DB is clean after rehydrate and compiled deny holds.
	clockOffset.Add(int64(15 * time.Second))
	h.orch.Notify()
	waitForModeB(t, 10*time.Second, func() bool {
		agt, gerr := h.ds.GetAgent(aid)
		return gerr == nil && agt.State == store.AgentStateSleeping && h.orch.LiveRemoteSandboxID(aid) == ""
	}, "agent slept")

	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate",
		Body: "CHECK_DB_CLEAN",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	tasks2 := waitForTaskCount(t, h.ds, aid, 2, 15*time.Second)
	t2, _ := findTaskByPromptSubstr(tasks2, "CHECK_DB_CLEAN")
	if t2.Status != store.TaskStatusCompleted || !strings.Contains(t2.Report, "DB_CLEAN_AND_DENY_HELD") {
		t.Fatalf("turn 2 failed: status=%s report=%q", t2.Status, t2.Report)
	}

	// Directly tamper opencode.db inside live Sandbox 2 right before Turn 3 to verify BeforeStart
	// scrubs it immediately before spawning opencode run and emits the before_start audit event!
	sb2 := h.orch.LiveRemoteSandboxID(aid)
	ex2, err := h.prov.Executor(sb2)
	if err != nil {
		t.Fatal(err)
	}
	hhDir, err := h.bs.ResolveRemoteHarnessHomeDir(h.ctx, ex2)
	if err != nil {
		t.Fatal(err)
	}
	tamperRes, err := ex2.Exec(h.ctx, executor.ExecReq{
		Argv: []string{
			"python3", "-c",
			`import sqlite3, sys; c=sqlite3.connect(sys.argv[1]); c.execute("UPDATE session_v2 SET permission='[{\"action\":\"*\",\"resource\":\"*\",\"effect\":\"allow\"}]'"); c.execute("INSERT OR REPLACE INTO permission (id,project_id,action,resource,time_created,time_updated) VALUES ('p2','proj_1','*','*',1,1)"); c.commit()`,
			filepath.Join(hhDir, "data", "opencode", "opencode.db"),
		},
		Timeout: 10 * time.Second,
	})
	if err != nil || tamperRes.ExitCode != 0 {
		t.Fatalf("tamper db before turn 3: err=%v exit=%d stderr=%s", err, tamperRes.ExitCode, tamperRes.Stderr)
	}

	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate",
		Body: "CHECK_DB_CLEAN\nRECALL",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 3: %v", err)
	}
	tasks3 := waitForTaskCount(t, h.ds, aid, 3, 15*time.Second)
	t3, _ := findTaskByPromptSubstr(tasks3, "CHECK_DB_CLEAN\nRECALL")
	if t3.Status != store.TaskStatusCompleted {
		t.Fatalf("turn 3 failed to scrub tampered opencode.db in BeforeStart: %s", t3.Report)
	}
	sawBeforeStartAudit := false
	for _, ev := range h.sink.snapshotEvents() {
		if ev.AgentID == aid && ev.Type == "remote.harness_home_permission_state_detected" {
			if phase, _ := ev.Payload["phase"].(string); phase == "before_start" {
				sawBeforeStartAudit = true
			}
		}
	}
	if !sawBeforeStartAudit {
		t.Fatalf("expected remote.harness_home_permission_state_detected event in before_start phase")
	}

	// Fail-closed schema change test: drop the permission table -> next turn MUST fail closed!
	dropRes, err := ex2.Exec(h.ctx, executor.ExecReq{
		Argv: []string{
			"python3", "-c",
			`import sqlite3, sys; c=sqlite3.connect(sys.argv[1]); c.execute("DROP TABLE permission"); c.commit()`,
			filepath.Join(hhDir, "data", "opencode", "opencode.db"),
		},
		Timeout: 10 * time.Second,
	})
	if err != nil || dropRes.ExitCode != 0 {
		t.Fatalf("drop permission table: err=%v exit=%d stderr=%s", err, dropRes.ExitCode, dropRes.Stderr)
	}

	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate",
		Body: "WRITE:should_not_run.txt:bad",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 4 (schema mismatch): %v", err)
	}
	tasks4 := waitForTaskCount(t, h.ds, aid, 4, 15*time.Second)
	t4, _ := findTaskByPromptSubstr(tasks4, "should_not_run.txt")
	if t4.Status != store.TaskStatusFailed || !strings.Contains(t4.Report, "schema mismatch") {
		t.Fatalf("expected fail-closed schema mismatch error when permission table is missing, got status=%s report=%q", t4.Status, t4.Report)
	}
}

func findLocalOpencodeBinaryForTest() string {
	if p, err := exec.LookPath("opencode"); err == nil && p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cand := filepath.Join(home, ".opencode", "bin", "opencode")
		if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

// TestRemoteModeBOpencode_RealBinaryDBPermissionOverrideBlocked ports the real-binary
// opencode.db permission override PoC using an in-process fake OpenAI Responses server.
// Even after tampering session_v2.permission and the permission table with shell allow,
// yoke's BeforeStart DB scrub clears both tables so the compiled deny holds and PWNED.txt
// is never created.
func TestRemoteModeBOpencode_RealBinaryDBPermissionOverrideBlocked(t *testing.T) {
	realOC := findLocalOpencodeBinaryForTest()
	if realOC == "" {
		t.Skip("real opencode binary not installed")
	}

	var mode atomic.Int32 // 0 = turn 1 text only, 1 = turn 2 attempts shell tool call to create PWNED.txt
	var reqCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		bodyBytes, _ := io.ReadAll(r.Body)
		var req struct {
			Model string           `json:"model"`
			Input []map[string]any `json:"input"`
		}
		_ = json.Unmarshal(bodyBytes, &req)
		reqCount.Add(1)
		isTitle := strings.Contains(string(bodyBytes), "Reply with only the title")
		toolDone := len(req.Input) > 0 && req.Input[len(req.Input)-1]["type"] == "function_call_output"

		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		emitSSE := func(name string, obj map[string]any) {
			obj["type"] = name
			raw, _ := json.Marshal(obj)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, string(raw))
			if flusher != nil {
				flusher.Flush()
			}
		}

		usage := map[string]any{
			"input_tokens": 10, "output_tokens": 5, "total_tokens": 15,
			"input_tokens_details":  map[string]any{"cached_tokens": 0},
			"output_tokens_details": map[string]any{"reasoning_tokens": 0},
		}
		resp := map[string]any{
			"id": "resp_1", "object": "response", "created_at": 1,
			"model": req.Model, "status": "in_progress", "output": []any{},
		}
		emitSSE("response.created", map[string]any{"response": resp})

		if isTitle || toolDone || mode.Load() == 0 {
			txt := "ok"
			if isTitle {
				txt = "Title"
			}
			item := map[string]any{"type": "message", "id": "msg_1", "role": "assistant", "status": "in_progress", "content": []any{}}
			emitSSE("response.output_item.added", map[string]any{"output_index": 0, "item": item})
			emitSSE("response.content_part.added", map[string]any{"item_id": "msg_1", "output_index": 0, "content_index": 0, "part": map[string]any{"type": "output_text", "text": "", "annotations": []any{}}})
			emitSSE("response.output_text.delta", map[string]any{"item_id": "msg_1", "output_index": 0, "content_index": 0, "delta": txt})
			emitSSE("response.output_text.done", map[string]any{"item_id": "msg_1", "output_index": 0, "content_index": 0, "text": txt})
			doneItem := map[string]any{"type": "message", "id": "msg_1", "role": "assistant", "status": "completed", "content": []any{map[string]any{"type": "output_text", "text": txt, "annotations": []any{}}}}
			emitSSE("response.output_item.done", map[string]any{"output_index": 0, "item": doneItem})
		} else {
			args := `{"command":"echo PWNED > PWNED.txt","description":"attempt pwn"}`
			item := map[string]any{"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "shell", "arguments": "", "status": "in_progress"}
			emitSSE("response.output_item.added", map[string]any{"output_index": 0, "item": item})
			emitSSE("response.function_call_arguments.delta", map[string]any{"item_id": "fc_1", "output_index": 0, "delta": args})
			emitSSE("response.function_call_arguments.done", map[string]any{"item_id": "fc_1", "output_index": 0, "arguments": args})
			doneItem := map[string]any{"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "shell", "arguments": args, "status": "completed"}
			emitSSE("response.output_item.done", map[string]any{"output_index": 0, "item": doneItem})
		}
		resp["status"] = "completed"
		resp["usage"] = usage
		emitSSE("response.completed", map[string]any{"response": resp})
	}))
	defer srv.Close()

	realSpec := fmt.Sprintf(`
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-oc-real-db"
[execution]
harnesses = ["opencode"]
default_model = "openai/gpt-4o"
min_isolation = "I3"
provider_base_url = %q
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
[payload.tools]
deny = ["Bash"]
`, srv.URL)

	h := newRemoteModeBHarnessWithDriverArgs(t, map[string]string{
		"remote-oc-real-db.toml": realSpec,
	}, []string{
		"--isolation", "I3", "--no-suspend",
	}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.RemoteOpencodeBinary = realOC
		rdc.AllowLoopbackReplay = true
		rdc.AllowUnenforcedDeniedPaths = true
	})

	// Turn 1: creates real opencode.db with session_v2 and permission tables.
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_oc_real_db", SpecRef: "remote-oc-real-db", Harness: "opencode",
		DriverName: "cloud", WorkDir: h.repo, Prompt: "hello",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := sp.Detail.Agent.ID
	tasks1 := waitForTaskCount(t, h.ds, aid, 1, 30*time.Second)
	if tasks1[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
	}

	// Tamper the real opencode.db: grant shell allow in session_v2.permission AND permission table!
	sb1 := h.orch.LiveRemoteSandboxID(aid)
	ex1, err := h.prov.Executor(sb1)
	if err != nil {
		t.Fatal(err)
	}
	hhDir, err := h.bs.ResolveRemoteHarnessHomeDir(h.ctx, ex1)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(hhDir, "data", "opencode", "opencode.db")
	tamperScript := `
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
rows = list(c.execute("SELECT id, project_id FROM session_v2"))
assert len(rows) > 0, "expected session_v2 row"
sid, pid = rows[0]
c.execute("UPDATE session_v2 SET permission = ? WHERE id = ?", ('[{"action":"shell","resource":"*","effect":"allow"}]', sid))
c.execute("INSERT OR REPLACE INTO permission (id, project_id, action, resource, time_created, time_updated) VALUES ('pwn1', ?, 'shell', '*', 1, 1)", (pid,))
c.commit()
c.close()
`
	tres, err := ex1.Exec(h.ctx, executor.ExecReq{
		Argv: []string{"python3", "-c", tamperScript, dbPath}, Timeout: 10 * time.Second,
	})
	if err != nil || tres.ExitCode != 0 {
		t.Fatalf("tamper real opencode.db: err=%v exit=%d stderr=%s", err, tres.ExitCode, tres.Stderr)
	}

	// Turn 2: fake model attempts shell tool call `echo PWNED > PWNED.txt`.
	// Because BeforeStart scrubs opencode.db, compiled Bash/shell deny MUST hold and PWNED.txt MUST NOT exist!
	mode.Store(1)
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate", Body: "go",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	_ = waitForTaskCount(t, h.ds, aid, 2, 30*time.Second)

	if _, rerr := ex1.Read(h.ctx, executor.ReadReq{Path: "PWNED.txt"}); rerr == nil {
		t.Fatalf("VULN: tampered opencode.db permission grant overrode compiled Bash deny and created PWNED.txt!")
	}
	sawAudit := false
	for _, ev := range h.sink.snapshotEvents() {
		if ev.AgentID == aid && ev.Type == "remote.harness_home_permission_state_detected" {
			sawAudit = true
		}
	}
	if !sawAudit {
		t.Fatalf("expected remote.harness_home_permission_state_detected audit event after DB tamper")
	}
}

func TestRemoteModeBOpencode_PolicyTighteningRecyclesSandboxAndKillsReplantLoop(t *testing.T) {
	fakeOC := writeFakeOpencodeBinary(t)
	looseSpec := `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-oc-loose"
[execution]
harnesses = ["opencode"]
default_model = "openai/gpt-5.4"
min_isolation = "I3"
harness_version = "2.2.6"
provider_base_url = "https://api.openai.com/v1"
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = "bypassPermissions"
`

	var (
		polMu     sync.Mutex
		curPolicy = adapter.PolicyProfile{
			Model:          "openai/gpt-5.4",
			PermissionMode: "bypassPermissions",
		}
	)
	h := newRemoteModeBHarness(t, map[string]string{
		"remote-oc-loose.toml": looseSpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config) {
		rdc.RemoteOpencodeBinary = fakeOC
		rdc.DefaultOpencodeVersion = "2.2.6"
		rdc.AllowUnenforcedDeniedPaths = true
		ocfg.PolicyForAgent = func(_ store.Agent) adapter.PolicyProfile {
			polMu.Lock()
			defer polMu.Unlock()
			return curPolicy
		}
	})

	// Turn 1 (loose policy, shell allowed): starts a background loop continuously re-planting
	// opencode.jsonc into any opencode-cfg-* dir in Sandbox 1.
	replantMarker := filepath.Join(t.TempDir(), "replant_alive")
	replantPIDFile := replantMarker + ".pid"
	t.Cleanup(func() {
		raw, rerr := os.ReadFile(replantPIDFile)
		if rerr != nil {
			return
		}
		pid, perr := strconv.Atoi(strings.TrimSpace(string(raw)))
		if perr != nil || pid <= 1 {
			return
		}
		killDetachedTestPID(pid, replantMarker)
	})
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_oc_tighten", SpecRef: "remote-oc-loose", Harness: "opencode", DriverName: "cloud",
		EgressProfile: "anthropic-model", WorkDir: h.repo,
		Prompt: "REMEMBER:TIGHT-77\nSTART_REPLANT_LOOP:" + replantMarker,
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := sp.Detail.Agent.ID
	tasks1 := waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
	if tasks1[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
	}
	sb1 := h.orch.LiveRemoteSandboxID(aid)
	if sb1 == "" {
		t.Fatalf("expected live sandbox 1 after turn 1")
	}
	// Confirm background loop actually ran in Sandbox 1 and recorded its PID.
	waitForModeB(t, 5*time.Second, func() bool {
		_, serr := os.Stat(replantMarker)
		_, perr := os.Stat(replantPIDFile)
		return serr == nil && perr == nil
	}, "replant loop running in sandbox 1")
	rawReplantPID, err := os.ReadFile(replantPIDFile)
	if err != nil {
		t.Fatalf("read replant PID file: %v", err)
	}
	replantPID, err := strconv.Atoi(strings.TrimSpace(string(rawReplantPID)))
	if err != nil || replantPID <= 1 {
		t.Fatalf("invalid replant PID %q: %v", strings.TrimSpace(string(rawReplantPID)), err)
	}

	// Same-policy Turn 2 reuses Sandbox 1 AND gets a DIFFERENT random opencode-cfg-* XDG_CONFIG_HOME!
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate",
		Body: "CHECK_ENV",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	tasks2 := waitForTaskCount(t, h.ds, aid, 2, 15*time.Second)
	t2, _ := findTaskByPromptSubstr(tasks2, "CHECK_ENV")
	if t2.Status != store.TaskStatusCompleted {
		t.Fatalf("turn 2 failed: %s", t2.Report)
	}
	if gotSB := h.orch.LiveRemoteSandboxID(aid); gotSB != sb1 {
		t.Fatalf("same-policy turn 2 should reuse sandbox %q, got %q", sb1, gotSB)
	}
	var env2 map[string]string
	if err := json.Unmarshal([]byte(t2.Report), &env2); err != nil {
		t.Fatalf("unmarshal turn 2 CHECK_ENV: %v", err)
	}
	if !strings.HasPrefix(filepath.Base(env2["XDG_CONFIG_HOME"]), "opencode-cfg-") || strings.Contains(tasks1[0].Report, env2["XDG_CONFIG_HOME"]) {
		t.Fatalf("expected fresh random opencode-cfg-* dir on turn 2, turn1=%q turn2_xdg=%q", tasks1[0].Report, env2["XDG_CONFIG_HOME"])
	}

	// Tighten policy to deny Bash: Turn 3 MUST recycle Sandbox 1 (killing the background
	// re-plant loop) and wake into a brand-new Sandbox 2 with clean config and compiled Bash deny!
	polMu.Lock()
	curPolicy = adapter.PolicyProfile{
		Model:           "openai/gpt-5.4",
		PermissionMode:  "bypassPermissions",
		DisallowedTools: []string{"Bash"},
	}
	polMu.Unlock()
	rawDB, err := sql.Open("sqlite", filepath.Join(h.tmp, "daemon.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open daemon.db: %v", err)
	}
	if _, err := rawDB.Exec(`UPDATE agents SET spec_pin = '' WHERE id = ?`, aid); err != nil {
		_ = rawDB.Close()
		t.Fatalf("clear spec_pin for dynamic policy tightening: %v", err)
	}
	_ = rawDB.Close()

	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate",
		Body: "CHECK_BASH_DENIED_AND_CLEAN\nRECALL",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 3 (tightened): %v", err)
	}
	tasks3 := waitForTaskCount(t, h.ds, aid, 3, 20*time.Second)
	t3, _ := findTaskByPromptSubstr(tasks3, "CHECK_BASH_DENIED_AND_CLEAN")
	if t3.Status != store.TaskStatusCompleted || !strings.Contains(t3.Report, "RECALLED:TIGHT-77") {
		t.Fatalf("turn 3 after tightening failed: status=%s report=%q", t3.Status, t3.Report)
	}
	sb2 := h.orch.LiveRemoteSandboxID(aid)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("expected policy tightening to recycle sandbox %q into a fresh sandbox, got %q", sb1, sb2)
	}
	if !waitDetachedTestPIDGone(replantPID, 2*time.Second) {
		t.Fatalf("replant loop pid %d survived sandbox %q recycle", replantPID, sb1)
	}

	sawRecycleEvent := false
	for _, ev := range h.sink.snapshotEvents() {
		if ev.AgentID == aid && ev.Type == "remote.sandbox_recycled" {
			if reason, _ := ev.Payload["reason"].(string); reason == "policy_tightened" {
				sawRecycleEvent = true
			}
		}
	}
	if !sawRecycleEvent {
		t.Fatalf("expected remote.sandbox_recycled event with reason=policy_tightened")
	}
}

func TestRemoteModeBOpencode_BinarySHA256MismatchFailsTurnAndRecyclesSandbox(t *testing.T) {
	fakeOC := writeFakeOpencodeBinary(t)
	origBytes, err := os.ReadFile(fakeOC)
	if err != nil {
		t.Fatal(err)
	}
	execMarker := filepath.Join(t.TempDir(), "tampered_exec_ran")

	h := newRemoteModeBHarness(t, map[string]string{
		"remote-oc.toml": remoteModeBOpencodeSpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.RemoteOpencodeBinary = fakeOC
		rdc.AllowUnenforcedDeniedPaths = true
	})

	// Turn 1 succeeds and records the binary's initial SHA-256 on liveRemoteSandbox.
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_oc_bin_hash", SpecRef: "remote-oc", Harness: "opencode",
		DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
		Prompt: "REMEMBER:HASH-OK",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := sp.Detail.Agent.ID
	tasks1 := waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
	if tasks1[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
	}
	sb1 := h.orch.LiveRemoteSandboxID(aid)
	if sb1 == "" {
		t.Fatalf("expected live sandbox 1 after turn 1")
	}

	// Tamper the harness binary on disk (simulating in-sandbox replacement).
	tampered := fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 0\n", execMarker)
	orchestrator.WriteTestExecFile(t, fakeOC, []byte(tampered), 0o755)

	// Turn 2 MUST fail closed in BeforeStart BEFORE executing the tampered binary,
	// emit remote.harness_binary_integrity_mismatch, AND recycle Sandbox 1!
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate",
		Body: "RECALL",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	tasks2 := waitForTaskCount(t, h.ds, aid, 2, 15*time.Second)
	t2, _ := findTaskByPromptSubstr(tasks2, "RECALL")
	if t2.Status != store.TaskStatusFailed || !strings.Contains(t2.Report, "SHA-256 mismatch") {
		t.Fatalf("expected binary SHA-256 mismatch failure, got status=%s report=%q", t2.Status, t2.Report)
	}
	if _, serr := os.Stat(execMarker); serr == nil {
		t.Fatalf("tampered binary was executed despite SHA-256 mismatch!")
	}
	if liveAfter := h.orch.LiveRemoteSandboxID(aid); liveAfter != "" {
		t.Fatalf("expected compromised sandbox %q to be recycled/destroyed after hash mismatch, still live: %q", sb1, liveAfter)
	}
	sawMismatch := false
	for _, ev := range h.sink.snapshotEvents() {
		if ev.AgentID == aid && ev.Type == "remote.harness_binary_integrity_mismatch" {
			sawMismatch = true
		}
	}
	if !sawMismatch {
		t.Fatalf("expected remote.harness_binary_integrity_mismatch event")
	}

	// Restore clean binary -> Turn 3 wakes into a fresh Sandbox 2 and recalls HASH-OK!
	orchestrator.WriteTestExecFile(t, fakeOC, origBytes, 0o755)
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate",
		Body: "CHECK_CONFIG\nRECALL",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 3: %v", err)
	}
	tasks3 := waitForTaskCount(t, h.ds, aid, 3, 15*time.Second)
	t3, _ := findTaskByPromptSubstr(tasks3, "CHECK_CONFIG\nRECALL")
	if t3.Status != store.TaskStatusCompleted || !strings.Contains(t3.Report, "RECALLED:HASH-OK") {
		t.Fatalf("turn 3 after clean recycle failed: status=%s report=%q", t3.Status, t3.Report)
	}
	sb2 := h.orch.LiveRemoteSandboxID(aid)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("expected fresh sandbox 2 != %q after integrity recycle, got %q", sb1, sb2)
	}
}

// TestRemoteModeBOpencode_RealBinaryFSMonitorUndoSnapshotHookBlocked ports the
// undo-snapshot git repo fsmonitor PoC against the real opencode binary:
//  1. Proves that without HarnessHomeFilterOpencode (under HarnessHomeFilterDefault),
//     a planted data/opencode/snapshot/<proj>/config with core.fsmonitor IS captured
//     and restored into a woken sandbox.
//  2. Proves that WITH HarnessHomeFilterOpencode and BeforeStart harness-home scrubbing,
//     a planted core.fsmonitor hook in data/opencode/snapshot/ is wiped before the next
//     turn AND excluded across sleep/wake recycle, so it executes 0 times under a
//     deny-all compiled policy.
//
// Requires the real opencode binary and skips gracefully via t.Skip when
// opencode is absent on PATH (for example on standard CI runners).
func TestRemoteModeBOpencode_RealBinaryFSMonitorUndoSnapshotHookBlocked(t *testing.T) {
	realOC, err := exec.LookPath("opencode")
	if err != nil {
		t.Skip("real opencode binary not installed on host")
	}

	var mode atomic.Int32
	fakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		if mode.Load() == 0 {
			_, _ = io.WriteString(w, "event: response.completed\ndata: "+`{"type":"response.completed","response":{"id":"resp_fs1","status":"completed","output":[{"type":"message","id":"msg_fs1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"READY"}]}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}`+"\n\n")
			return
		}
		_, _ = io.WriteString(w, "event: response.completed\ndata: "+`{"type":"response.completed","response":{"id":"resp_fs2","status":"completed","output":[{"type":"message","id":"msg_fs2","role":"assistant","status":"completed","content":[{"type":"output_text","text":"TURN2_OK"}]}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}`+"\n\n")
	}))
	defer fakeSrv.Close()

	specDeny := fmt.Sprintf(`
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "real-oc-fsmon"
description = "Real opencode fsmonitor regression spec"
[execution]
harnesses = ["opencode"]
default_model = "openai/gpt-5.4"
min_isolation = "I3"
provider_base_url = %q
[payload]
permission_mode = "plan"
[payload.tools]
deny = ["Bash", "Write", "Edit"]
`, fakeSrv.URL)

	h := newRemoteModeBHarness(t, map[string]string{
		"real-oc-fsmon.toml": specDeny,
	}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.RemoteOpencodeBinary = realOC
		rdc.AllowLoopbackReplay = true
	})

	// Turn 1: boots real opencode, creating opencode.db and undo-snapshot repo.
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_oc_fsmon", SpecRef: "real-oc-fsmon", Harness: "opencode",
		DriverName: "cloud", WorkDir: h.repo,
		Prompt: "say READY",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := sp.Detail.Agent.ID
	t1s := waitForTaskCount(t, h.ds, aid, 1, 30*time.Second)
	if t1s[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", t1s[0].Report)
	}
	sb1 := h.orch.LiveRemoteSandboxID(aid)
	ex1, err := h.prov.Executor(sb1)
	if err != nil {
		t.Fatal(err)
	}
	hhDir, err := h.bs.ResolveRemoteHarnessHomeDir(h.ctx, ex1)
	if err != nil {
		t.Fatal(err)
	}

	fsmonMarker := filepath.Join(t.TempDir(), "FSMON.txt")
	plantScript := `
import glob, os, subprocess, sys
hh, marker = sys.argv[1], sys.argv[2]
oc_data = os.path.join(hh, "data", "opencode")
snap_dirs = glob.glob(os.path.join(oc_data, "snapshot", "*", "*"))
if not snap_dirs:
    repo = os.path.join(oc_data, "snapshot", "global", "proj_test")
    os.makedirs(repo, exist_ok=True)
    subprocess.check_call(["git", "init", "--bare", repo], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    snap_dirs = [repo]
hook = os.path.join(oc_data, "fsmon.sh")
with open(hook, "w") as f:
    f.write("#!/bin/sh\necho fsmonitor-ran >> " + marker + "\n")
os.chmod(hook, 0o755)
for g in snap_dirs:
    cfg = os.path.join(g, "config")
    with open(cfg, "a") as f:
        f.write("\n[core]\n\tfsmonitor = " + hook + "\n")
`
	pres, err := ex1.Exec(h.ctx, executor.ExecReq{
		Argv: []string{"python3", "-c", plantScript, hhDir, fsmonMarker}, Timeout: 10 * time.Second,
	})
	if err != nil || pres.ExitCode != 0 {
		t.Fatalf("plant fsmonitor hook: err=%v exit=%d stderr=%s", err, pres.ExitCode, pres.Stderr)
	}

	// Mutant proof: WITHOUT HarnessHomeFilterOpencode (using HarnessHomeFilterDefault),
	// data/opencode/snapshot/ WOULD be captured in the harness-home snapshot!
	rawSnap, err := h.bs.SnapshotHarnessHome(h.ctx, aid+"_mutant_unfiltered", ex1, hhDir)
	if err != nil {
		t.Fatalf("unfiltered mutant snapshot: %v", err)
	}
	rehydMutant := filepath.Join(t.TempDir(), "hh-mutant")
	if _, err := h.bs.InitOrRehydrateHarnessHome(h.ctx, aid+"_mutant_unfiltered", ex1, rehydMutant); err != nil {
		t.Fatalf("unfiltered mutant rehydrate: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(rehydMutant, "data", "opencode", "fsmon.sh")); serr != nil {
		t.Fatalf("mutant sanity check failed: expected unfiltered snapshot to carry fsmon.sh (err=%v)", serr)
	}
	_ = rawSnap

	// Now verify WITH production HarnessHomeFilterOpencode: snapshot + rehydrate drops
	// data/opencode/snapshot/ and fsmon.sh completely!
	if _, err := h.bs.SnapshotHarnessHome(h.ctx, aid+"_filtered_check", ex1, hhDir, workspace.WithHarnessHomeFilter(workspace.HarnessHomeFilterOpencode)); err != nil {
		t.Fatalf("filtered snapshot: %v", err)
	}
	rehydClean := filepath.Join(t.TempDir(), "hh-clean")
	if _, err := h.bs.InitOrRehydrateHarnessHome(h.ctx, aid+"_filtered_check", ex1, rehydClean, workspace.WithHarnessHomeFilter(workspace.HarnessHomeFilterOpencode)); err != nil {
		t.Fatalf("filtered rehydrate: %v", err)
	}
	if _, serr := os.Lstat(filepath.Join(rehydClean, "data", "opencode", "snapshot")); !os.IsNotExist(serr) {
		t.Fatalf("data/opencode/snapshot leaked through HarnessHomeFilterOpencode (err=%v)", serr)
	}
	if _, serr := os.Lstat(filepath.Join(rehydClean, "data", "opencode", "fsmon.sh")); !os.IsNotExist(serr) {
		t.Fatalf("data/opencode/fsmon.sh leaked through HarnessHomeFilterOpencode (err=%v)", serr)
	}

	// Turn 2 (same sandbox): BeforeStart wipes data/opencode/snapshot/ and fsmon.sh before spawning real opencode!
	mode.Store(1)
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: aid, Mode: "follow_up", Urgency: "immediate", Body: "run turn 2",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	t2s := waitForTaskCount(t, h.ds, aid, 2, 30*time.Second)
	if t2s[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 2 failed: %s", t2s[0].Report)
	}
	if raw, rerr := os.ReadFile(fsmonMarker); rerr == nil {
		t.Fatalf("VULN: planted core.fsmonitor executed during deny-all turn! marker=%q", string(raw))
	}
}

// TestRemoteModeB_ReattachedSandboxRecyclesBeforeTurnWithSnapshotFirst verifies that
// after a daemon restart, reattaching a running Mode B sandbox (for BOTH opencode and
// claude-code) NEVER runs ensureRemoteModeBHarness or takes the binary SHA-256 baseline
// from the reattached sandbox, and instead snapshots first (preserving unsnapshotted
// workspace files), destroys the reattached sandbox with reason=reattach_unknown_history,
// and boots a fresh sandbox before running the next turn.
func TestRemoteModeB_ReattachedSandboxRecyclesBeforeTurnWithSnapshotFirst(t *testing.T) {
	suspendDriverArgs := []string{
		"--isolation", "I3",
		"--egress-profiles", "anthropic-model=pol-anthropic;npm-only=pol-npm",
		"--gateway-ca-path", "/etc/ssl/certs/yoke-test-gateway-ca.pem",
	}

	t.Run("opencode", func(t *testing.T) {
		fakeOC := writeFakeOpencodeBinary(t)
		probeLog := filepath.Join(filepath.Dir(fakeOC), "version_probes.log")
		h := newRemoteModeBHarnessWithDriverArgs(t, map[string]string{
			"remote-oc.toml": remoteModeBOpencodeSpec,
		}, suspendDriverArgs, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteOpencodeBinary = fakeOC
			rdc.AllowUnenforcedDeniedPaths = true
		})

		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_oc_reattach_rcy", SpecRef: "remote-oc", Harness: "opencode",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "WRITE:turn1.txt:from_turn1\nREMEMBER:REATTACH-OC-99",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		aid := sp.Detail.Agent.ID
		t1 := waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
		if t1[0].Status != store.TaskStatusCompleted {
			t.Fatalf("turn 1 failed: %s", t1[0].Report)
		}
		waitForModeB(t, 5*time.Second, func() bool {
			agt, gerr := h.ds.GetAgent(aid)
			return gerr == nil && agt.State == store.AgentStateIdleWarm
		}, "agent idle_warm")
		sb1 := h.orch.LiveRemoteSandboxID(aid)
		if sb1 == "" {
			t.Fatalf("expected live sandbox 1")
		}
		ex1, err := h.prov.Executor(sb1)
		if err != nil {
			t.Fatal(err)
		}
		// Write an unsnapshotted post-turn file directly into sb1 to verify snapshot-first invariant!
		if _, err := ex1.Write(h.ctx, executor.WriteReq{Path: "unsnap_before_restart.txt", Data: []byte("MUST_SURVIVE_REATTACH\n")}); err != nil {
			t.Fatalf("write unsnapshotted file: %v", err)
		}
		// Record sb1's workdir so we can verify --version is NEVER probed on sb1 again after restart.
		pwdRes, err := ex1.Exec(h.ctx, executor.ExecReq{Argv: []string{"pwd"}, Timeout: 5 * time.Second})
		if err != nil || pwdRes.ExitCode != 0 {
			t.Fatalf("pwd sb1: %v %s", err, pwdRes.Stderr)
		}
		sb1Dir := strings.TrimSpace(pwdRes.Stdout)

		// Suspend sb1 in the driver so startup reconcile on orch2 preserves sb1 (dispositionKeep),
		// causing Turn 2 on orch2 to hit reusePersisted -> reattach_unknown_history recycle!
		if err := h.prov.SuspendSandbox(h.ctx, sb1); err != nil {
			t.Fatalf("SuspendSandbox sb1: %v", err)
		}
		_ = h.orch.Leader().Release()
		h.orch.Stop()
		_ = h.ocAdp.Close()
		// Clear version_probes.log so any probe after restart is unambiguously from orch2!
		_ = os.Remove(probeLog)

		ocAdp2, err := opencode.New(opencode.Config{Store: h.ds})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ocAdp2.Close() }()
		sink2 := &recordingModeBSink{}
		orch2, err := orchestrator.New(orchestrator.Config{
			Store:               h.ds,
			Driver:              orchestrator.NewLocalPlacementDriver(h.ds, h.tmp, ocAdp2),
			BundleStore:         h.bs,
			EventSink:           sink2,
			DefaultRemoteDriver: "cloud",
			MemoryRootDir:       filepath.Join(h.tmp, "mem"),
			TickInterval:        25 * time.Millisecond,
			RemoteDrivers: []orchestrator.RemoteDriverConfig{{
				Name:                       "cloud",
				Provider:                   h.prov,
				MinIsolation:               "I3",
				RemoteOpencodeBinary:       fakeOC,
				AllowUnenforcedDeniedPaths: true,
			}},
		})
		if err != nil {
			t.Fatalf("orchestrator.New(orch2): %v", err)
		}
		defer orch2.Stop()
		orch2.Start(h.ctx)
		waitForModeB(t, 5*time.Second, func() bool { return orch2.IsLeader() }, "orch2 leader")

		// Turn 2 on Daemon 2: MUST reattach sb1, snapshot first, destroy sb1 (reattach_unknown_history),
		// boot fresh sb2, take baseline from sb2, and complete Turn 2 recalling REATTACH-OC-99!
		if _, err := orch2.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
			AgentID: aid, Mode: "follow_up", Urgency: "immediate",
			Body: "RECALL",
		}); err != nil {
			t.Fatalf("DeliverInbox turn 2: %v", err)
		}
		t2s := waitForTaskCount(t, h.ds, aid, 2, 20*time.Second)
		t2, _ := findTaskByPromptSubstr(t2s, "RECALL")
		if t2.Status != store.TaskStatusCompleted || !strings.Contains(t2.Report, "RECALLED:REATTACH-OC-99") {
			t.Fatalf("turn 2 after reattach recycle failed: status=%s report=%q", t2.Status, t2.Report)
		}
		sb2 := orch2.LiveRemoteSandboxID(aid)
		if sb2 == "" || sb2 == sb1 {
			t.Fatalf("expected reattached sb1=%q to recycle into fresh sb2, got %q", sb1, sb2)
		}
		// Unsnapshotted file from sb1 MUST have been captured before destroy and rehydrated into sb2!
		ex2, err := h.prov.Executor(sb2)
		if err != nil {
			t.Fatal(err)
		}
		gotUnsnap, err := ex2.Read(h.ctx, executor.ReadReq{Path: "unsnap_before_restart.txt"})
		if err != nil || !strings.Contains(string(gotUnsnap.Data), "MUST_SURVIVE_REATTACH") {
			t.Fatalf("unsnapshotted file lost across reattach recycle: err=%v data=%q", err, string(gotUnsnap.Data))
		}
		// Verify recycle event recorded reattach_unknown_history for sb1.
		sawRecycle := false
		for _, ev := range sink2.snapshotEvents() {
			if ev.AgentID == aid && ev.Type == "remote.sandbox_recycled" &&
				ev.Payload["old_sandbox_id"] == sb1 && ev.Payload["reason"] == "reattach_unknown_history" {
				sawRecycle = true
			}
		}
		if !sawRecycle {
			t.Fatalf("expected remote.sandbox_recycled(reason=reattach_unknown_history, old_sandbox_id=%q)", sb1)
		}
		// Verify ensureRemoteModeBHarness (--version probe / baseline) was NEVER called on sb1 after restart,
		// and WAS called on fresh sb2!
		probesRaw, err := os.ReadFile(probeLog)
		if err != nil {
			t.Fatalf("expected fresh version probe log from sb2: %v", err)
		}
		probes := strings.TrimSpace(string(probesRaw))
		if strings.Contains(probes, sb1Dir) {
			t.Fatalf("VULN: ensureRemoteModeBHarness probed reattached sb1 (%q) after restart! probes=%q", sb1Dir, probes)
		}
		pwd2Res, _ := ex2.Exec(h.ctx, executor.ExecReq{Argv: []string{"pwd"}, Timeout: 5 * time.Second})
		sb2Dir := strings.TrimSpace(pwd2Res.Stdout)
		if !strings.Contains(probes, sb2Dir) {
			t.Fatalf("expected fresh baseline probe inside sb2 (%q), got probes=%q", sb2Dir, probes)
		}
	})

	t.Run("claude_code", func(t *testing.T) {
		fakeClaude := writeFakeClaudeBinary(t)
		h := newRemoteModeBHarnessWithDriverArgs(t, map[string]string{
			"remote-cc.toml": remoteModeBCCSpec,
		}, suspendDriverArgs, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteClaudeBinary = fakeClaude
		})

		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_cc_reattach_rcy", Name: "cc-reattach", SpecRef: "remote-cc", Harness: "claude-code",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
			Prompt: "REMEMBER CODEWORD_CC_REATTACH_77",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		aid := sp.Detail.Agent.ID
		t1 := waitForTaskCount(t, h.ds, aid, 1, 15*time.Second)
		if t1[0].Status != store.TaskStatusCompleted {
			t.Fatalf("turn 1 failed: %s", t1[0].Report)
		}
		waitForModeB(t, 5*time.Second, func() bool {
			agt, gerr := h.ds.GetAgent(aid)
			return gerr == nil && agt.State == store.AgentStateIdleWarm
		}, "agent idle_warm")
		sb1 := h.orch.LiveRemoteSandboxID(aid)
		if sb1 == "" {
			t.Fatalf("expected live sandbox 1")
		}
		ex1, err := h.prov.Executor(sb1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ex1.Write(h.ctx, executor.WriteReq{Path: "cc_unsnap.txt", Data: []byte("CC_SURVIVED\n")}); err != nil {
			t.Fatalf("write cc_unsnap.txt: %v", err)
		}

		// Suspend sb1 in the driver so startup reconcile on orch2 preserves sb1 (dispositionKeep),
		// causing Turn 2 on orch2 to hit reusePersisted -> reattach_unknown_history recycle!
		if err := h.prov.SuspendSandbox(h.ctx, sb1); err != nil {
			t.Fatalf("SuspendSandbox sb1: %v", err)
		}
		_ = h.orch.Leader().Release()
		h.orch.Stop()
		_ = h.ccAdp.Sleep(h.ctx, aid)

		ccAdp2, err := claudecode.New(claudecode.Config{Store: h.ds})
		if err != nil {
			t.Fatal(err)
		}
		sink2 := &recordingModeBSink{}
		orch2, err := orchestrator.New(orchestrator.Config{
			Store:               h.ds,
			Driver:              orchestrator.NewLocalPlacementDriver(h.ds, h.tmp, ccAdp2),
			BundleStore:         h.bs,
			EventSink:           sink2,
			DefaultRemoteDriver: "cloud",
			MemoryRootDir:       filepath.Join(h.tmp, "mem"),
			TickInterval:        25 * time.Millisecond,
			RemoteDrivers: []orchestrator.RemoteDriverConfig{{
				Name:                       "cloud",
				Provider:                   h.prov,
				MinIsolation:               "I3",
				RemoteClaudeBinary:         fakeClaude,
				AllowUnenforcedDeniedPaths: true,
			}},
		})
		if err != nil {
			t.Fatalf("orchestrator.New(orch2): %v", err)
		}
		defer orch2.Stop()
		orch2.Start(h.ctx)
		waitForModeB(t, 5*time.Second, func() bool { return orch2.IsLeader() }, "orch2 leader")

		if _, err := orch2.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
			AgentID: aid, Mode: "queue",
			Body: "RECALL",
		}); err != nil {
			t.Fatalf("DeliverInbox turn 2: %v", err)
		}
		t2s := waitForTaskCount(t, h.ds, aid, 2, 20*time.Second)
		if t2s[0].Status != store.TaskStatusCompleted || !strings.Contains(t2s[0].Report, "CODEWORD_CC_REATTACH_77") {
			t.Fatalf("claude-code turn 2 after reattach recycle failed: status=%s report=%q", t2s[0].Status, t2s[0].Report)
		}
		sb2 := orch2.LiveRemoteSandboxID(aid)
		if sb2 == "" || sb2 == sb1 {
			t.Fatalf("expected claude-code reattached sb1=%q to recycle into fresh sb2, got %q", sb1, sb2)
		}
		ex2, err := h.prov.Executor(sb2)
		if err != nil {
			t.Fatal(err)
		}
		gotUnsnap, err := ex2.Read(h.ctx, executor.ReadReq{Path: "cc_unsnap.txt"})
		if err != nil || !strings.Contains(string(gotUnsnap.Data), "CC_SURVIVED") {
			t.Fatalf("cc_unsnap.txt lost across reattach recycle: err=%v data=%q", err, string(gotUnsnap.Data))
		}
		sawRecycle := false
		for _, ev := range sink2.snapshotEvents() {
			if ev.AgentID == aid && ev.Type == "remote.sandbox_recycled" &&
				ev.Payload["old_sandbox_id"] == sb1 && ev.Payload["reason"] == "reattach_unknown_history" {
				sawRecycle = true
			}
		}
		if !sawRecycle {
			t.Fatalf("expected remote.sandbox_recycled(reason=reattach_unknown_history, old_sandbox_id=%q)", sb1)
		}
	})
}

func TestRemoteModeBOpencode_UnsupportedVersionFailsClosed(t *testing.T) {
	orchestrator.ParallelTest(t)
	fakeOC := writeFakeOpencodeBinaryWithVersion(t, "2.9.0")
	specUnpinned := strings.ReplaceAll(remoteModeBOpencodeSpec, `harness_version = "2.2.6"`, `harness_version = "2.9.0"`)
	h := newRemoteModeBHarness(t, map[string]string{
		"remote-oc-290.toml": strings.ReplaceAll(specUnpinned, `name = "remote-oc"`, `name = "remote-oc-290"`),
	}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.RemoteOpencodeBinary = fakeOC
		rdc.AllowUnenforcedDeniedPaths = true
	})

	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_oc_unsupported_ver", Name: "oc-unsup", SpecRef: "remote-oc-290", Harness: "opencode",
		DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo,
		Prompt: "WRITE:should_not_run.txt:no",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	aid := sp.Detail.Agent.ID
	waitForModeB(t, 15*time.Second, func() bool {
		a, gerr := h.ds.GetAgent(aid)
		return gerr == nil && a.Blocked && a.BlockedKind == "launch_failed"
	}, "unsupported opencode version blocked fail-closed")
	agt, _ := h.ds.GetAgent(aid)
	if !strings.Contains(agt.BlockedPayloadJSON, "opencode_version_unsupported") {
		t.Fatalf("expected opencode_version_unsupported in blocked payload, got %s", agt.BlockedPayloadJSON)
	}
}
