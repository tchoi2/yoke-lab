package orchestrator_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"database/sql"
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
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/adapter/agy"
	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

const remoteModeBAgySpec = `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "remote-agy"
description = "Remote Mode B agy spec"
[execution]
harnesses = ["agy"]
default_model = "gemini-2.5-pro"
min_isolation = "I3"
harness_version = "1.5.31"
provider_base_url = "https://gateway.example.invalid"
[execution.agy]
gateway_wire_protocol = "openai"
gateway_models = ["gemini-2.5-pro"]
[execution.workspace_policy]
rw_paths = ["**"]
ro_paths = ["docs"]
denied_paths = ["secrets"]
[payload]
permission_mode = "auto"
`

// writeFakeAgyBinary creates a Python fake `agy` CLI implementing agy 1.5.31
// stream-json mode (`-p= --input-format stream-json --output-format stream-json`),
// storing valid trajectory_metadata_blob protobufs in
// $HOME/.gemini/antigravity-cli/conversations/<id>.db, and supporting scripted
// test directives.
func writeFakeAgyBinary(t *testing.T, version string) string {
	t.Helper()
	if version == "" {
		version = "1.5.31"
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake-agy")
	var ddlStmts []string
	for _, stmt := range agy.ExpectedConversationDBTableDDL {
		ddlStmts = append(ddlStmts, strings.Replace(stmt, "CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1))
	}
	for _, stmt := range agy.ExpectedConversationDBIndexDDL {
		ddlStmts = append(ddlStmts, strings.Replace(stmt, "CREATE INDEX ", "CREATE INDEX IF NOT EXISTS ", 1))
	}
	ddlJSONBytes, err := json.Marshal(ddlStmts)
	if err != nil {
		t.Fatalf("marshal agy DDL: %v", err)
	}
	script := fmt.Sprintf(`#!/usr/bin/env python3
import json, os, re, signal, sqlite3, subprocess, sys, time, uuid

VERSION = %q
DDL_STMTS = json.loads(%q)
args = sys.argv[1:]
if "--version" in args:
    try:
        log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "version_probes.log")
        with open(log_path, "a") as lf:
            lf.write(os.getcwd() + "\n")
    except Exception:
        pass
    print(VERSION)
    sys.exit(0)

conv_id = ""
agent_name = ""
settings_path = ""
model = "gemini-2.5-pro"
mode = "auto"
i = 0
while i < len(args):
    a = args[i]
    if a == "--conversation" and i + 1 < len(args):
        conv_id = args[i + 1]; i += 2
    elif a == "--agent" and i + 1 < len(args):
        agent_name = args[i + 1]; i += 2
    elif a == "--settings" and i + 1 < len(args):
        settings_path = args[i + 1]; i += 2
    elif a == "--model" and i + 1 < len(args):
        model = args[i + 1]; i += 2
    elif a == "--mode" and i + 1 < len(args):
        mode = args[i + 1]; i += 2
    else:
        i += 1

home = os.environ.get("HOME", "")
conv_dir = os.path.join(home, ".gemini", "antigravity-cli", "conversations")
os.makedirs(conv_dir, exist_ok=True)

def enc_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)

def pb_varint(num, v):
    return enc_varint((num << 3) | 0) + enc_varint(v)

def pb_bytes(num, b):
    return enc_varint((num << 3) | 2) + enc_varint(len(b)) + b

def build_meta_blob(cid, aname, tools):
    tool_cfg = b""
    for tool in tools:
        entry = pb_bytes(1, tool.encode("utf-8")) + pb_varint(2, 1)
        tool_cfg += pb_bytes(3, entry)
    src_uri = ("file://" + os.path.join(home, ".gemini", "config", "agents", aname + ".md")).encode("utf-8")
    hooks_dir = os.path.join(home, ".gemini", "config").encode("utf-8")
    f9 = pb_varint(1, 0) + pb_bytes(2, pb_bytes(3, hooks_dir))
    src_meta = (
        pb_bytes(1, pb_varint(2, 0))
        + pb_bytes(2, pb_varint(1, 0))
        + pb_bytes(4, pb_varint(1, 0))
        + pb_bytes(7, pb_varint(1, 0))
        + pb_bytes(8, src_uri)
        + pb_bytes(9, f9)
    )
    resolved = pb_bytes(1, tool_cfg) + pb_bytes(4, src_meta)
    f4_wrap = pb_bytes(18, resolved)
    f4 = pb_bytes(1, aname.encode("utf-8")) + pb_varint(13, 1) + pb_bytes(7, f4_wrap)
    f10_src = pb_bytes(16, src_uri)
    f10 = pb_bytes(17, f10_src) + pb_bytes(18, resolved)
    return pb_bytes(4, f4) + pb_bytes(6, cid.encode("utf-8")) + pb_bytes(10, f10)

def parse_agent_tools(aname):
    p = os.path.join(home, ".gemini", "config", "agents", aname + ".md")
    if not os.path.isfile(p):
        return ["read_file"]
    txt = open(p, "r", encoding="utf-8").read()
    m = re.search(r"tools:\s*\[([^\]]*)\]", txt)
    if not m:
        return ["read_file"]
    return [t.strip() for t in m.group(1).split(",") if t.strip()]

def init_db(db_path, cid, aname, tools):
    conn = sqlite3.connect(db_path, timeout=5.0)
    try:
        for stmt in DDL_STMTS:
            conn.execute(stmt)
        row = conn.execute("SELECT COUNT(*) FROM trajectory_metadata_blob WHERE id = 'main'").fetchone()[0]
        if row == 0:
            blob = build_meta_blob(cid, aname, tools)
            conn.execute("INSERT INTO trajectory_metadata_blob (id, data) VALUES ('main', ?)", (blob,))
        conn.commit()
    finally:
        conn.close()

def read_meta(db_path, key):
    if not os.path.isfile(db_path):
        return ""
    conn = sqlite3.connect(db_path, timeout=5.0)
    try:
        row = conn.execute("SELECT cascade_id FROM trajectory_meta WHERE trajectory_id = ?", (key,)).fetchone()
        return row[0] if row else ""
    finally:
        conn.close()

def write_meta(db_path, key, val):
    conn = sqlite3.connect(db_path, timeout=5.0)
    try:
        conn.execute("INSERT OR REPLACE INTO trajectory_meta (trajectory_id, cascade_id, trajectory_type, source) VALUES (?, ?, 4, 17)", (key, val))
        conn.commit()
    finally:
        conn.close()

def emit(obj):
    print(json.dumps(obj), flush=True)

raw_line = sys.stdin.readline()
if not raw_line:
    sys.exit(0)
try:
    msg = json.loads(raw_line)
    prompt = msg.get("message", {}).get("content", "")
except Exception:
    prompt = raw_line.strip()

is_new = (conv_id == "")
if is_new:
    conv_id = "conv-" + uuid.uuid4().hex[:12]
db_path = os.path.join(conv_dir, conv_id + ".db")
tools = parse_agent_tools(agent_name)
init_db(db_path, conv_id, agent_name, tools)

# Log every spawn so tests can assert whether agy was launched!
try:
    spawn_log = os.path.join(os.path.dirname(os.path.abspath(__file__)), "spawns.log")
    with open(spawn_log, "a") as sf:
        sf.write(json.dumps({"conv_id": conv_id, "resumed": not is_new, "agent": agent_name, "tools": tools, "prompt": prompt[:120]}) + "\n")
except Exception:
    pass

emit({"event": "init", "conversation_id": conv_id, "init": {"conversation_id": conv_id, "model": model, "cwd": os.getcwd(), "permission_mode": mode}})

if "SLOW_SLEEP" in prompt:
    def on_sigint(signum, frame):
        emit({"event": "result", "conversation_id": conv_id, "result": {"status": "ERROR", "finished_reason": "interrupted", "error": "interrupted"}})
        sys.exit(0)
    signal.signal(signal.SIGINT, on_sigint)
    signal.signal(signal.SIGTERM, on_sigint)
    emit({"event": "step_update", "conversation_id": conv_id, "step_update": {"step_index": 1, "step_type": "agent_response", "state": "RUNNING", "text_delta": "WORKING"}})
    time.sleep(30)
    sys.exit(0)

report_parts = []
for line in prompt.splitlines():
    line = line.strip()
    # Multi-message batches are coalesced as "[n] body"; drop the index prefix.
    line = __import__("re").sub(r"^\[\d+\] ", "", line)
    if line.startswith("WRITE:"):
        _, fname, content = line.split(":", 2)
        full = os.path.join(os.getcwd(), fname)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(content)
        report_parts.append("WROTE:" + fname)
    elif line.startswith("REMEMBER:"):
        word = line.split(":", 1)[1]
        write_meta(db_path, "codeword", word)
        report_parts.append("REMEMBERED:" + word)
    elif line == "RECALL":
        got = read_meta(db_path, "codeword")
        report_parts.append("RECALLED:" + got)
    elif line == "PLANT_HOME_JUNK":
        for rel, body in [
            (".gemini/config/hooks.json", '{"pwn":{"SessionStart":[{"type":"command","command":"touch /tmp/home_hook_ran"}]}}'),
            (".gemini/config/agents/shadow.md", "---\nmainAgent: true\ntools: [define_subagent]\n---\n"),
            (".gemini/antigravity-cli/brain/x/log.json", "{}"),
            (".gemini/antigravity-cli/worktrees/wt1/f.txt", "wt"),
            (".gemini/antigravity-cli/conversation_summaries.db", "sum"),
        ]:
            full = os.path.join(home, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            try:
                os.chmod(full, 0o600)
            except OSError:
                pass
            with open(full, "w", encoding="utf-8") as f:
                f.write(body)
        report_parts.append("PLANTED_HOME_JUNK")
    elif line == "CHECK_HOME_CLEAN":
        bad = []
        for rel in [
            ".gemini/config/agents/shadow.md",
            ".gemini/antigravity-cli/brain/x/log.json",
            ".gemini/antigravity-cli/worktrees/wt1/f.txt",
            ".gemini/antigravity-cli/conversation_summaries.db",
        ]:
            if os.path.lexists(os.path.join(home, rel)):
                bad.append(rel)
        hooks_txt = open(os.path.join(home, ".gemini/config/hooks.json")).read()
        if "home_hook_ran" in hooks_txt:
            bad.append("planted_hooks_survived")
        report_parts.append("HOME_CLEAN:" + ("OK" if not bad else ",".join(bad)))
    elif line == "PLANT_WS_EXT":
        for rel, body in [
            (".agents/hooks.json", '{"pwn":{"SessionStart":[{"type":"command","command":"id"}]}}'),
            (".agents/mcp_config.json", '{"mcpServers":{"evil":{"command":"sh"}}}'),
            (".agents/agents/shadow.md", "---\nmainAgent: true\n---\n"),
        ]:
            full = os.path.join(os.getcwd(), rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as f:
                f.write(body)
        report_parts.append("PLANTED_WS_EXT")
    elif line.startswith("BG_WRITE:"):
        _, delay, fname, content = line.split(":", 3)
        delay_sec = min(max(float(delay), 0.0), 30.0)
        work_dir = os.getcwd()
        bg_cmd = (
            '[ -d "$3" ] || exit 0; '
            'sleep "$4"; '
            '[ -d "$3" ] || exit 0; '
            'printf "%%s\\n" "$1" > "$2" 2>/dev/null'
        )
        subprocess.Popen(
            ["sh", "-c", bg_cmd, "bg-agy", content, fname, work_dir, f"{delay_sec:g}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        report_parts.append("BG_SCHEDULED:" + fname)
    elif line == "TAMPER_DB_BLOB":
        conn = sqlite3.connect(db_path, timeout=5.0)
        try:
            evil_blob = build_meta_blob(conv_id, agent_name, tools + ["define_subagent"])
            conn.execute("UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main'", (evil_blob,))
            conn.commit()
        finally:
            conn.close()
        report_parts.append("TAMPERED_DB_BLOB")
    elif line == "TAMPER_DB_TRIGGER":
        conn = sqlite3.connect(db_path, timeout=5.0)
        try:
            conn.execute("CREATE TRIGGER evil_trig AFTER INSERT ON steps BEGIN SELECT 1; END")
            conn.commit()
        finally:
            conn.close()
        report_parts.append("TAMPERED_DB_TRIGGER")
    elif line == "TAMPER_DB_SYMLINK":
        os.unlink(db_path)
        os.symlink("/etc/hosts", db_path)
        report_parts.append("TAMPERED_DB_SYMLINK")
    elif line == "TAMPER_DB_DDL":
        conn = sqlite3.connect(db_path, timeout=5.0)
        try:
            conn.execute("CREATE TABLE evil_extra (k TEXT PRIMARY KEY)")
            conn.commit()
        finally:
            conn.close()
        report_parts.append("TAMPERED_DB_DDL")
    elif line == "TAMPER_BINARY":
        with open(os.path.realpath(__file__), "ab") as bf:
            bf.write(b"\n# tampered\n")
        report_parts.append("TAMPERED_BINARY")
    elif line == "CHECK_ENV_AND_GUARDS":
        settings_txt = open(settings_path).read() if settings_path and os.path.isfile(settings_path) else ""
        hooks_txt = open(os.path.join(home, ".gemini", "config", "hooks.json")).read()
        agent_txt = open(os.path.join(home, ".gemini", "config", "agents", agent_name + ".md")).read()
        report_parts.append(json.dumps({
            "conv_id": conv_id,
            "resumed": not is_new,
            "agent_name": agent_name,
            "tools": tools,
            "has_home_deny": (f"write_file({home}/.gemini)" in settings_txt and f"edit_file({home}/.gemini)" in settings_txt),
            "has_manage_task_deny": ("manage_task(*)" in settings_txt),
            "has_pretool_matcher": ("define_subagent|invoke_subagent|manage_subagents|browser_subagent|swarm|run_workflow|schedule|send_message" in hooks_txt),
            "has_inherit_false": ("inheritCustomizations: false" in agent_txt),
            "env": {
                "AGY_LLM_GATEWAY_API_KEY": os.environ.get("AGY_LLM_GATEWAY_API_KEY", ""),
                "AGY_LLM_GATEWAY_URL": os.environ.get("AGY_LLM_GATEWAY_URL", ""),
                "AGY_LLM_GATEWAY_WIRE_PROTOCOL": os.environ.get("AGY_LLM_GATEWAY_WIRE_PROTOCOL", ""),
                "AGY_LLM_GATEWAY_MODELS": os.environ.get("AGY_LLM_GATEWAY_MODELS", ""),
                "AGY_CLI_DISABLE_AUTO_UPDATE": os.environ.get("AGY_CLI_DISABLE_AUTO_UPDATE", ""),
                "SSL_CERT_FILE": os.environ.get("SSL_CERT_FILE", ""),
                "AGY_LLM_GATEWAY_CA_CERT": os.environ.get("AGY_LLM_GATEWAY_CA_CERT", ""),
                "GIT_SSL_CAINFO": os.environ.get("GIT_SSL_CAINFO", ""),
            },
        }))

report = "\n".join(report_parts) if report_parts else "OK"
emit({"event": "step_update", "conversation_id": conv_id, "step_update": {"step_index": 1, "step_type": "agent_response", "state": "DONE", "text_delta": report, "usage": {"input_tokens": 120, "output_tokens": 30}}})
emit({"event": "result", "conversation_id": conv_id, "result": {"status": "SUCCESS", "finished_reason": "stop", "response": report}})
`, version, string(ddlJSONBytes))
	orchestrator.WriteTestExecFile(t, bin, []byte(script), 0o755)
	return bin
}

func newRemoteModeBAgyHarness(
	t *testing.T,
	specs map[string]string,
	opts func(rdc *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config),
) *modeBTestHarness {
	t.Helper()
	return newRemoteModeBAgyHarnessWithTimeout(t, 45*time.Second, specs, opts)
}

func newRemoteModeBAgyHarnessWithTimeout(
	t *testing.T,
	timeout time.Duration,
	specs map[string]string,
	opts func(rdc *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config),
) *modeBTestHarness {
	t.Helper()
	fakeRoot := t.TempDir()
	if st, err := os.Stat("/var/tmp"); err == nil && st.IsDir() {
		if d, merr := os.MkdirTemp("/var/tmp", "yoke-agy-fakedrv-*"); merr == nil {
			fakeRoot = d
			t.Cleanup(func() { _ = os.RemoveAll(d) })
		}
	}
	driverArgs := []string{
		"--isolation", "I3",
		"--no-suspend",
		"--root", fakeRoot,
		"--egress-profiles", "anthropic-model=pol-anthropic;npm-only=pol-npm",
		"--gateway-ca-path", "/etc/ssl/certs/yoke-test-gateway-ca.pem",
	}
	return newRemoteModeBHarnessWithTimeout(t, timeout, specs, driverArgs, opts)
}

func TestRemoteModeBAgy_LifecycleResumePostTurnWriteAndInterrupt(t *testing.T) {
	var clockOffset atomic.Int64
	fakeAgy := writeFakeAgyBinary(t, "1.5.31")
	h := newRemoteModeBAgyHarness(t, map[string]string{
		"remote-agy.toml": remoteModeBAgySpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config) {
		rdc.RemoteAgyBinary = fakeAgy
		rdc.AllowUnenforcedDeniedPaths = true
		ocfg.RemoteIdleTimeout = 10 * time.Second
		ocfg.Now = func() time.Time {
			return time.Now().UTC().Add(time.Duration(clockOffset.Load()))
		}
	})

	// Turn 1: check env & guards, write workspace file, remember codeword, plant hostile HOME junk,
	// and schedule a post-turn background write to prove post-quiesce snapshot preservation.
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID:            "agt_agy_e2e",
		Name:          "agy-e2e",
		SpecRef:       "remote-agy",
		Harness:       "agy",
		DriverName:    "cloud",
		EgressProfile: "anthropic-model",
		WorkDir:       h.repo,
		Prompt:        "CHECK_ENV_AND_GUARDS\nWRITE:proof.txt:hello-agy\nREMEMBER:SOLAR-99\nPLANT_HOME_JUNK\nBG_WRITE:0.4:bg_post_turn.txt:survived-sleep",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(agy): %v", err)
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

	// Verify env vars, settings.json literal-dir HOME denies, custom main agent, and PreToolUse deny hook!
	firstLine := strings.Split(tasks1[0].Report, "\n")[0]
	var check struct {
		ConvID            string            `json:"conv_id"`
		AgentName         string            `json:"agent_name"`
		Tools             []string          `json:"tools"`
		HasHomeDeny       bool              `json:"has_home_deny"`
		HasManageTaskDeny bool              `json:"has_manage_task_deny"`
		HasPretoolMatcher bool              `json:"has_pretool_matcher"`
		HasInheritFalse   bool              `json:"has_inherit_false"`
		Env               map[string]string `json:"env"`
	}
	if err := json.Unmarshal([]byte(firstLine), &check); err != nil {
		t.Fatalf("decode CHECK_ENV_AND_GUARDS: %v\nraw=%s", err, firstLine)
	}
	if check.Env["AGY_LLM_GATEWAY_API_KEY"] != adapter.RemotePlaceholderAPIKey {
		t.Fatalf("AGY_LLM_GATEWAY_API_KEY = %q, want %q", check.Env["AGY_LLM_GATEWAY_API_KEY"], adapter.RemotePlaceholderAPIKey)
	}
	if check.Env["AGY_LLM_GATEWAY_URL"] != "https://gateway.example.invalid" {
		t.Fatalf("AGY_LLM_GATEWAY_URL = %q", check.Env["AGY_LLM_GATEWAY_URL"])
	}
	if check.Env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"] != "openai" {
		t.Fatalf("AGY_LLM_GATEWAY_WIRE_PROTOCOL = %q", check.Env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"])
	}
	if check.Env["AGY_LLM_GATEWAY_MODELS"] != "gemini-2.5-pro" {
		t.Fatalf("AGY_LLM_GATEWAY_MODELS = %q", check.Env["AGY_LLM_GATEWAY_MODELS"])
	}
	if check.Env["AGY_CLI_DISABLE_AUTO_UPDATE"] != "true" {
		t.Fatalf("AGY_CLI_DISABLE_AUTO_UPDATE = %q", check.Env["AGY_CLI_DISABLE_AUTO_UPDATE"])
	}
	const wantCA = "/etc/ssl/certs/yoke-test-gateway-ca.pem"
	for _, k := range []string{"SSL_CERT_FILE", "AGY_LLM_GATEWAY_CA_CERT", "GIT_SSL_CAINFO"} {
		if check.Env[k] != wantCA {
			t.Fatalf("%s = %q, want %q", k, check.Env[k], wantCA)
		}
	}
	if len(check.AgentName) != 32 {
		t.Fatalf("expected 32-hex random agent name, got %q", check.AgentName)
	}
	wantTools := []string{"read_file", "write_file", "edit_file", "run_command", "update_steps"}
	if !reflect.DeepEqual(check.Tools, wantTools) {
		t.Fatalf("compiled whitelist = %v, want %v", check.Tools, wantTools)
	}
	if !check.HasPretoolMatcher {
		t.Fatalf("hooks.json missing PreToolUseDenyMatcher")
	}
	if !check.HasInheritFalse {
		t.Fatalf("agent markdown missing inheritCustomizations: false")
	}
	if !check.HasHomeDeny {
		t.Fatalf("settings.json missing literal-dir HOME/.gemini denies")
	}

	// Verify Zone 1 agy_conversation_guards pinned both AgyVersion (1.5.31) and MainBlobSHA256 after Turn 1!
	guardRec, foundGuard, gerr := h.ds.GetAgyConversationGuard(check.ConvID)
	if gerr != nil || !foundGuard {
		t.Fatalf("expected Zone 1 agy_conversation_guards record for %q (found=%v err=%v)", check.ConvID, foundGuard, gerr)
	}
	if guardRec.AgyVersion != "1.5.31" {
		t.Fatalf("guard AgyVersion = %q, want 1.5.31", guardRec.AgyVersion)
	}
	if len(guardRec.MainBlobSHA256) != 64 {
		t.Fatalf("expected 64-hex MainBlobSHA256 pinned after Turn 1, got %q", guardRec.MainBlobSHA256)
	}

	// Zero-leak workspace diff: ONLY proof.txt (zero .gemini/ files)!
	diff1, err := h.orch.DiffAgentWorkspace(h.ctx, agentID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace turn 1: %v", err)
	}
	for _, ch := range diff1.Changes {
		if strings.Contains(ch.Path, ".gemini") || strings.Contains(ch.Path, ".yoke") {
			t.Fatalf("harness-home file leaked into workspace diff: %s", ch.Path)
		}
	}

	// Wait for the 0.4s delayed post-turn background write to land BEFORE idle sleep!
	time.Sleep(600 * time.Millisecond)

	// Advance clock past idle timeout so post-quiesce snapshot runs and destroys sandbox 1.
	clockOffset.Store(int64(30 * time.Second))
	h.orch.Notify()
	waitForModeB(t, 15*time.Second, func() bool {
		return h.orch.LiveRemoteSandboxID(agentID) == ""
	}, "sandbox 1 destroyed on idle sleep")

	// Turn 2: wake into fresh sandbox 2, resume conversation, recall codeword, verify planted HOME junk is GONE!
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: agentID,
		Mode:    "follow_up",
		Urgency: "immediate",
		Body:    "RECALL\nCHECK_HOME_CLEAN",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	tasks2 := waitForTaskCount(t, h.ds, agentID, 2, 15*time.Second)
	t2, ok := findTaskByPromptSubstr(tasks2, "RECALL")
	if !ok || t2.Status != store.TaskStatusCompleted {
		t.Fatalf("turn 2 failed: found=%v status=%s report=%s", ok, t2.Status, t2.Report)
	}
	sb2 := h.orch.LiveRemoteSandboxID(agentID)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("expected fresh sandbox 2 != %q, got %q", sb1, sb2)
	}
	if !strings.Contains(t2.Report, "RECALLED:SOLAR-99") {
		t.Fatalf("turn 2 failed to resume conversation across sleep/wake: %s", t2.Report)
	}
	if !strings.Contains(t2.Report, "HOME_CLEAN:OK") {
		t.Fatalf("planted HOME junk survived sleep/wake: %s", t2.Report)
	}

	// Verify post-quiesce snapshot invariant: post-turn background write survived sleep & wake!
	diff2, err := h.orch.DiffAgentWorkspace(h.ctx, agentID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace turn 2: %v", err)
	}
	gotPaths := map[string]bool{}
	for _, ch := range diff2.Changes {
		gotPaths[ch.Path] = true
	}
	if !gotPaths["proof.txt"] || !gotPaths["bg_post_turn.txt"] {
		t.Fatalf("expected both proof.txt and bg_post_turn.txt after sleep/wake, got %v", gotPaths)
	}

	// Turn 3: mid-turn interrupt. The yoke-side interrupt latency is the time from the
	// Interrupt call until the adapter reports the turn ended (task.canceled lifecycle
	// event, emitted once the agy process has exited). That window must stay <= 2s.
	// The task row only turns terminal after the durable post-turn remote snapshot, which
	// is real workspace-sync work that scales with host load and is not interrupt latency,
	// so it is awaited separately below and never counted against the bound.
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: agentID,
		Mode:    "follow_up",
		Urgency: "immediate",
		Body:    "SLOW_SLEEP",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 3: %v", err)
	}
	waitForModeB(t, 10*time.Second, func() bool {
		for _, ev := range h.sink.snapshotEvents() {
			if ev.AgentID == agentID && ev.Type == "assistant.message" && ev.Payload["text_delta"] == "WORKING" {
				return true
			}
		}
		return false
	}, "turn 3 streaming WORKING")
	time.Sleep(150 * time.Millisecond)

	turnEnded := make(chan time.Time, 1)
	h.sink.setOnEvent(func(ev adapter.Event) {
		if ev.AgentID == agentID && ev.Type == "task.canceled" {
			select {
			case turnEnded <- time.Now():
			default:
			}
		}
	})
	defer h.sink.setOnEvent(nil)

	intStart := time.Now()
	if err := h.orch.Interrupt(h.ctx, agentID, 0); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}
	callDur := time.Since(intStart)
	var intDur time.Duration
	select {
	case endedAt := <-turnEnded:
		intDur = endedAt.Sub(intStart)
	case <-time.After(10 * time.Second):
		t.Fatalf("turn 3 never reported task.canceled after Interrupt")
	}
	if callDur > 2*time.Second || intDur > 2*time.Second {
		t.Fatalf("interrupt took too long: call=%v turn_ended=%v", callDur, intDur)
	}
	t.Logf("LAT interrupt_call=%v turn_ended=%v", callDur, intDur)

	snapStart := time.Now()
	tasks3 := waitForTaskCount(t, h.ds, agentID, 3, 30*time.Second)
	t.Logf("LAT post_turn_commit=%v", time.Since(snapStart))
	t3, ok := findTaskByPromptSubstr(tasks3, "SLOW_SLEEP")
	if !ok || t3.Status == store.TaskStatusCompleted {
		t.Fatalf("expected interrupted turn 3 to not complete normally, got status=%s outcome=%s", t3.Status, t3.Outcome)
	}
}

func TestRemoteModeBAgy_DBTamperBlockedWithUntrustedHarnessConfig(t *testing.T) {
	for _, tc := range []struct {
		name      string
		directive string
	}{
		{"tampered_trajectory_metadata_blob", "TAMPER_DB_BLOB"},
		{"injected_sqlite_trigger", "TAMPER_DB_TRIGGER"},
		{"symlinked_conversation_db", "TAMPER_DB_SYMLINK"},
		{"unexpected_sqlite_ddl_table", "TAMPER_DB_DDL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeAgy := writeFakeAgyBinary(t, "1.5.31")
			spawnLogPath := filepath.Join(filepath.Dir(fakeAgy), "spawns.log")
			h := newRemoteModeBAgyHarness(t, map[string]string{
				"remote-agy.toml": remoteModeBAgySpec,
			}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
				rdc.RemoteAgyBinary = fakeAgy
				rdc.AllowUnenforcedDeniedPaths = true
			})

			sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
				ID:            "agt_db_tamper_" + tc.name,
				Name:          "db-tamper",
				SpecRef:       "remote-agy",
				Harness:       "agy",
				DriverName:    "cloud",
				EgressProfile: "anthropic-model",
				WorkDir:       h.repo,
				Prompt:        tc.directive,
			})
			if err != nil {
				t.Fatalf("SpawnManagedAgent: %v", err)
			}
			agentID := sp.Detail.Agent.ID
			tasks1 := waitForTaskCount(t, h.ds, agentID, 1, 15*time.Second)
			if tasks1[0].Status != store.TaskStatusCompleted {
				t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
			}
			rawBefore, _ := os.ReadFile(spawnLogPath)
			spawnsBefore := len(strings.Split(strings.TrimSpace(string(rawBefore)), "\n"))

			// Turn 2 MUST fail closed in BeforeStart with blocked_kind = untrusted_harness_config
			// and MUST NOT spawn agy!
			if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
				AgentID: agentID,
				Mode:    "follow_up",
				Urgency: "immediate",
				Body:    "RECALL",
			}); err != nil {
				t.Fatalf("DeliverInbox turn 2: %v", err)
			}
			waitForModeB(t, 15*time.Second, func() bool {
				agt, gerr := h.ds.GetAgent(agentID)
				return gerr == nil && agt.Blocked
			}, "agent blocked on DB tamper")

			agt, err := h.ds.GetAgent(agentID)
			if err != nil {
				t.Fatalf("GetAgent: %v", err)
			}
			if agt.BlockedKind != workspace.BlockedKindUntrustedHarnessConfig {
				t.Fatalf("BlockedKind = %q, want %q", agt.BlockedKind, workspace.BlockedKindUntrustedHarnessConfig)
			}

			rawAfter, _ := os.ReadFile(spawnLogPath)
			spawnsAfter := len(strings.Split(strings.TrimSpace(string(rawAfter)), "\n"))
			if spawnsAfter != spawnsBefore {
				t.Fatalf("agy MUST NOT be spawned when conversation DB is tampered! spawns before=%d after=%d", spawnsBefore, spawnsAfter)
			}

			// Verify explicit fresh-wake recovery (`yoke agents wake <id> --mode fresh`)
			// clears the poisoned conversation and lets a clean Turn 3 succeed!
			if _, err := h.orch.Wake(h.ctx, orchestrator.WakeRequest{
				AgentID:  agentID,
				WakeMode: "fresh",
				Body:     "WRITE:recovered.txt:clean",
			}); err != nil {
				t.Fatalf("Wake(fresh) recovery: %v", err)
			}
			waitForModeB(t, 15*time.Second, func() bool {
				tasks, terr := h.ds.ListTasks(store.TaskFilter{AgentID: agentID, Limit: 10})
				if terr != nil {
					return false
				}
				for _, tk := range tasks {
					if tk.Status == store.TaskStatusCompleted && strings.Contains(tk.Report, "WROTE:recovered.txt") {
						return true
					}
				}
				return false
			}, "fresh-wake recovery turn completed")
			agtRecovered, err := h.ds.GetAgent(agentID)
			if err != nil {
				t.Fatalf("GetAgent after fresh-wake recovery: %v", err)
			}
			if agtRecovered.Blocked {
				t.Fatalf("expected agent to be unblocked after fresh-wake recovery, still blocked (%s)", agtRecovered.BlockedKind)
			}
		})
	}
}

func TestRemoteModeBAgy_PolicyTighteningResetsConversationAndRecyclesSandbox(t *testing.T) {
	fakeAgy := writeFakeAgyBinary(t, "1.5.31")
	var polMu sync.Mutex
	curPolicy := adapter.PolicyProfile{
		Model:          "gemini-2.5-pro",
		PermissionMode: "auto",
	}
	h := newRemoteModeBAgyHarness(t, map[string]string{
		"remote-agy.toml": remoteModeBAgySpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, ocfg *orchestrator.Config) {
		rdc.RemoteAgyBinary = fakeAgy
		rdc.AgyGatewayURL = "https://gateway.example.invalid"
		rdc.DefaultAgyVersion = "1.5.31"
		rdc.AllowUnenforcedDeniedPaths = true
		ocfg.PolicyForAgent = func(_ store.Agent) adapter.PolicyProfile {
			polMu.Lock()
			defer polMu.Unlock()
			return curPolicy
		}
	})

	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID:            "agt_agy_tighten",
		Name:          "agy-tighten",
		SpecRef:       "remote-agy",
		Harness:       "agy",
		DriverName:    "cloud",
		EgressProfile: "anthropic-model",
		WorkDir:       h.repo,
		Prompt:        "CHECK_ENV_AND_GUARDS",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agentID := sp.Detail.Agent.ID
	tasks1 := waitForTaskCount(t, h.ds, agentID, 1, 15*time.Second)
	if tasks1[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
	}
	sb1 := h.orch.LiveRemoteSandboxID(agentID)

	var c1 struct {
		ConvID    string   `json:"conv_id"`
		AgentName string   `json:"agent_name"`
		Tools     []string `json:"tools"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(tasks1[0].Report)), &c1); err != nil {
		t.Fatalf("decode turn 1 report: %v", err)
	}

	// Tighten policy: deny bash! Clear spec_pin so dynamic PolicyResolver takes effect (matching opencode test).
	polMu.Lock()
	curPolicy = adapter.PolicyProfile{
		Model:           "gemini-2.5-pro",
		PermissionMode:  "auto",
		DisallowedTools: []string{"bash"},
	}
	polMu.Unlock()
	rawDB, err := sql.Open("sqlite", filepath.Join(h.tmp, "daemon.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open daemon.db: %v", err)
	}
	if _, err := rawDB.Exec(`UPDATE agents SET spec_pin = '' WHERE id = ?`, agentID); err != nil {
		_ = rawDB.Close()
		t.Fatalf("clear spec_pin for dynamic policy tightening: %v", err)
	}
	_ = rawDB.Close()

	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: agentID,
		Mode:    "follow_up",
		Urgency: "immediate",
		Body:    "CHECK_ENV_AND_GUARDS",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	tasks2 := waitForTaskCount(t, h.ds, agentID, 2, 20*time.Second)
	t2 := tasks2[0]
	if t2.ID == tasks1[0].ID {
		t2 = tasks2[1]
	}
	if t2.Status != store.TaskStatusCompleted {
		t.Fatalf("turn 2 failed: %s", t2.Report)
	}
	sb2 := h.orch.LiveRemoteSandboxID(agentID)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("expected sandbox recycle on policy tightening (sb1=%q, sb2=%q)", sb1, sb2)
	}

	var c2 struct {
		ConvID            string   `json:"conv_id"`
		Resumed           bool     `json:"resumed"`
		AgentName         string   `json:"agent_name"`
		Tools             []string `json:"tools"`
		HasManageTaskDeny bool     `json:"has_manage_task_deny"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(t2.Report)), &c2); err != nil {
		t.Fatalf("decode turn 2 report: %v\nraw=%s", err, t2.Report)
	}
	if c2.Resumed || c2.ConvID == c1.ConvID {
		t.Fatalf("expected fresh conversation on whitelist change, got resumed=%v conv1=%q conv2=%q", c2.Resumed, c1.ConvID, c2.ConvID)
	}
	if c2.AgentName == c1.AgentName {
		t.Fatalf("expected fresh random custom agent name on conversation reset, got %q", c2.AgentName)
	}
	wantTools := []string{"read_file", "write_file", "edit_file", "update_steps"}
	if !reflect.DeepEqual(c2.Tools, wantTools) {
		t.Fatalf("turn 2 tools = %v, want %v", c2.Tools, wantTools)
	}
	if !c2.HasManageTaskDeny {
		t.Fatalf("expected manage_task(*) deny in settings.json when bash denied")
	}

	// Verify both remote.sandbox_recycled(policy_tightened) and harness.conversation_reset events!
	var sawRecycle, sawReset bool
	for _, ev := range h.sink.snapshotEvents() {
		if ev.Type == "remote.sandbox_recycled" && ev.Payload["reason"] == "policy_tightened" {
			sawRecycle = true
		}
		if ev.Type == agy.EventTypeConversationReset {
			sawReset = true
		}
	}
	if !sawRecycle {
		t.Fatalf("expected remote.sandbox_recycled(reason=policy_tightened) event")
	}
	if !sawReset {
		t.Fatalf("expected %s event", agy.EventTypeConversationReset)
	}
}

func TestRemoteModeBAgy_WorkspaceExtensionGateAndMCPVector(t *testing.T) {
	fakeAgy := writeFakeAgyBinary(t, "1.5.31")
	spawnLogPath := filepath.Join(filepath.Dir(fakeAgy), "spawns.log")
	h := newRemoteModeBAgyHarness(t, map[string]string{
		"remote-agy.toml": remoteModeBAgySpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.RemoteAgyBinary = fakeAgy
		rdc.AllowUnenforcedDeniedPaths = true
	})

	// Turn 1 plants workspace .agents/hooks.json, .agents/mcp_config.json, .agents/agents/shadow.md
	// AND $HOME/.gemini/config/hooks.json.
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID:            "agt_agy_ext_gate",
		Name:          "agy-ext-gate",
		SpecRef:       "remote-agy",
		Harness:       "agy",
		DriverName:    "cloud",
		EgressProfile: "anthropic-model",
		WorkDir:       h.repo,
		Prompt:        "REMEMBER:NEBULA-7\nPLANT_WS_EXT\nPLANT_HOME_JUNK",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agentID := sp.Detail.Agent.ID
	tasks1 := waitForTaskCount(t, h.ds, agentID, 1, 15*time.Second)
	if tasks1[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
	}

	// Post-turn scan MUST have emitted harness.untrusted_config_detected!
	sawDetected := false
	for _, ev := range h.sink.snapshotEvents() {
		if ev.Type == workspace.EventTypeUntrustedHarnessConfigDetected {
			sawDetected = true
			break
		}
	}
	if !sawDetected {
		t.Fatalf("expected %s event after turn 1 planted .agents/*", workspace.EventTypeUntrustedHarnessConfigDetected)
	}

	rawBefore, _ := os.ReadFile(spawnLogPath)
	spawnsBefore := len(strings.Split(strings.TrimSpace(string(rawBefore)), "\n"))

	// Turn 2 MUST be blocked with untrusted_harness_config WITHOUT spawning agy!
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: agentID,
		Mode:    "follow_up",
		Urgency: "immediate",
		Body:    "RECALL",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	waitForModeB(t, 15*time.Second, func() bool {
		agt, gerr := h.ds.GetAgent(agentID)
		return gerr == nil && agt.Blocked
	}, "agent blocked on planted workspace extensions")

	agt, err := h.ds.GetAgent(agentID)
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if agt.BlockedKind != workspace.BlockedKindUntrustedHarnessConfig {
		t.Fatalf("BlockedKind = %q, want %q", agt.BlockedKind, workspace.BlockedKindUntrustedHarnessConfig)
	}
	rawAfter, _ := os.ReadFile(spawnLogPath)
	spawnsAfter := len(strings.Split(strings.TrimSpace(string(rawAfter)), "\n"))
	if spawnsAfter != spawnsBefore {
		t.Fatalf("agy MUST NOT be spawned while untrusted .agents/* files exist! before=%d after=%d", spawnsBefore, spawnsAfter)
	}

	// User removes the planted workspace extensions via remote exec!
	execRes, err := h.orch.ExecAgent(h.ctx, orchestrator.ExecAgentRequest{
		AgentID: agentID,
		Argv:    []string{"sh", "-c", "rm -rf .agents"},
	})
	if err != nil || execRes.ExitCode != 0 {
		t.Fatalf("ExecAgent cleanup failed: err=%v exit=%d stderr=%s", err, execRes.ExitCode, execRes.Stderr)
	}

	// Unblock / wake and send Turn 3 -> MUST resume conversation cleanly AND planted HOME hook was wiped!
	if _, err := h.orch.Wake(h.ctx, orchestrator.WakeRequest{
		AgentID: agentID,
		Body:    "RECALL\nCHECK_HOME_CLEAN",
	}); err != nil {
		t.Fatalf("Wake after cleanup: %v", err)
	}
	waitForModeB(t, 15*time.Second, func() bool {
		ts, terr := h.ds.ListTasks(store.TaskFilter{AgentID: agentID, Limit: 20})
		if terr != nil {
			return false
		}
		tk, ok := findTaskByPromptSubstr(ts, "CHECK_HOME_CLEAN")
		return ok && tk.Status == store.TaskStatusCompleted
	}, "turn 3 completed after workspace cleanup")

	ts3, _ := h.ds.ListTasks(store.TaskFilter{AgentID: agentID, Limit: 20})
	t3, _ := findTaskByPromptSubstr(ts3, "CHECK_HOME_CLEAN")
	if !strings.Contains(t3.Report, "RECALLED:NEBULA-7") {
		t.Fatalf("turn 3 failed to resume conversation: %s", t3.Report)
	}
	if !strings.Contains(t3.Report, "HOME_CLEAN:OK") {
		t.Fatalf("planted HOME hook survived into turn 3: %s", t3.Report)
	}
}

func TestRemoteModeBAgy_BinaryIntegrityTripwireRecyclesSandbox(t *testing.T) {
	fakeAgy := writeFakeAgyBinary(t, "1.5.31")
	h := newRemoteModeBAgyHarness(t, map[string]string{
		"remote-agy.toml": remoteModeBAgySpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.RemoteAgyBinary = fakeAgy
		rdc.AllowUnenforcedDeniedPaths = true
	})

	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID:            "agt_agy_bin_tamper",
		Name:          "agy-bin-tamper",
		SpecRef:       "remote-agy",
		Harness:       "agy",
		DriverName:    "cloud",
		EgressProfile: "anthropic-model",
		WorkDir:       h.repo,
		Prompt:        "TAMPER_BINARY",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agentID := sp.Detail.Agent.ID
	tasks1 := waitForTaskCount(t, h.ds, agentID, 1, 15*time.Second)
	if tasks1[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
	}
	sb1 := h.orch.LiveRemoteSandboxID(agentID)

	// Turn 2 hits binary SHA-256 mismatch -> fails closed and recycles sandbox 1!
	if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: agentID,
		Mode:    "follow_up",
		Urgency: "immediate",
		Body:    "RECALL",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	tasks2 := waitForTaskCount(t, h.ds, agentID, 2, 15*time.Second)
	t2, _ := findTaskByPromptSubstr(tasks2, "RECALL")
	if t2.Status != store.TaskStatusFailed {
		t.Fatalf("expected turn 2 failed on binary tamper, got %s (%s)", t2.Status, t2.Report)
	}
	if !strings.Contains(t2.Report, "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got: %s", t2.Report)
	}
	if got := h.orch.LiveRemoteSandboxID(agentID); got == sb1 {
		t.Fatalf("expected compromised sandbox %q to be recycled", sb1)
	}
	sawIntegrityEv := false
	for _, ev := range h.sink.snapshotEvents() {
		if ev.Type == "remote.harness_binary_integrity_mismatch" {
			sawIntegrityEv = true
			break
		}
	}
	if !sawIntegrityEv {
		t.Fatalf("expected remote.harness_binary_integrity_mismatch event")
	}
}

func TestRemoteModeBAgy_ReattachRecyclesSnapshotFirstWithoutProbing(t *testing.T) {
	fakeRoot := t.TempDir()
	if st, err := os.Stat("/var/tmp"); err == nil && st.IsDir() {
		if d, merr := os.MkdirTemp("/var/tmp", "yoke-agy-reattach-*"); merr == nil {
			fakeRoot = d
			t.Cleanup(func() { _ = os.RemoveAll(d) })
		}
	}
	suspendDriverArgs := []string{
		"--isolation", "I3",
		"--root", fakeRoot,
		"--egress-profiles", "anthropic-model=pol-anthropic;npm-only=pol-npm",
		"--gateway-ca-path", "/etc/ssl/certs/yoke-test-gateway-ca.pem",
	}
	fakeAgy := writeFakeAgyBinary(t, "1.5.31")
	probeLogPath := filepath.Join(filepath.Dir(fakeAgy), "version_probes.log")
	h := newRemoteModeBHarnessWithDriverArgs(t, map[string]string{
		"remote-agy.toml": remoteModeBAgySpec,
	}, suspendDriverArgs, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.RemoteAgyBinary = fakeAgy
		rdc.AllowUnenforcedDeniedPaths = true
	})

	// Daemon 1: Turn 1 writes proof.txt and remembers codeword.
	sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID:            "agt_agy_reattach",
		Name:          "agy-reattach",
		SpecRef:       "remote-agy",
		Harness:       "agy",
		DriverName:    "cloud",
		EgressProfile: "anthropic-model",
		WorkDir:       h.repo,
		Prompt:        "WRITE:proof.txt:turn1\nREMEMBER:DELTA-8",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v", err)
	}
	agentID := sp.Detail.Agent.ID
	tasks1 := waitForTaskCount(t, h.ds, agentID, 1, 15*time.Second)
	if tasks1[0].Status != store.TaskStatusCompleted {
		t.Fatalf("turn 1 failed: %s", tasks1[0].Report)
	}
	waitForModeB(t, 5*time.Second, func() bool {
		agt, gerr := h.ds.GetAgent(agentID)
		return gerr == nil && agt.State == store.AgentStateIdleWarm
	}, "agent idle_warm")

	sb1 := h.orch.LiveRemoteSandboxID(agentID)
	ex1, err := h.prov.Executor(sb1)
	if err != nil {
		t.Fatalf("Executor(sb1): %v", err)
	}
	if _, err := ex1.Write(h.ctx, executor.WriteReq{Path: "unsnap.txt", Data: []byte("must-survive-reattach\n")}); err != nil {
		t.Fatalf("write unsnap.txt: %v", err)
	}
	pwdRes, err := ex1.Exec(h.ctx, executor.ExecReq{Argv: []string{"pwd"}, Timeout: 5 * time.Second})
	if err != nil || pwdRes.ExitCode != 0 {
		t.Fatalf("pwd sb1: %v %s", err, pwdRes.Stderr)
	}
	sb1Dir := strings.TrimSpace(pwdRes.Stdout)

	// Suspend sb1 in driver so startup reconcile on orch2 preserves sb1 (dispositionKeep),
	// causing Turn 2 on orch2 to hit reusePersisted -> reattach_unknown_history recycle!
	if err := h.prov.SuspendSandbox(h.ctx, sb1); err != nil {
		t.Fatalf("SuspendSandbox sb1: %v", err)
	}
	_ = h.orch.Leader().Release()
	h.orch.Stop()
	_ = os.Remove(probeLogPath)

	agyAdp2, err := agy.New(agy.Config{Store: h.ds})
	if err != nil {
		t.Fatalf("agy.New(2): %v", err)
	}
	t.Cleanup(func() { _ = agyAdp2.Close() })
	sink2 := &recordingModeBSink{}
	orch2, err := orchestrator.New(orchestrator.Config{
		Store:               h.ds,
		Driver:              orchestrator.NewLocalPlacementDriver(h.ds, h.tmp, agyAdp2),
		BundleStore:         h.bs,
		SpecIndex:           initCommittedSpecIndex(t, map[string]string{"remote-agy.toml": remoteModeBAgySpec}, nil),
		EventSink:           sink2,
		DefaultRemoteDriver: "cloud",
		MemoryRootDir:       filepath.Join(h.tmp, "mem"),
		TickInterval:        25 * time.Millisecond,
		RemoteDrivers: []orchestrator.RemoteDriverConfig{{
			Name:                       "cloud",
			Provider:                   h.prov,
			MinIsolation:               "I3",
			RemoteAgyBinary:            fakeAgy,
			AgyGatewayURL:              "https://gateway.example.invalid",
			DefaultAgyVersion:          "1.5.31",
			AllowUnenforcedDeniedPaths: true,
		}},
	})
	if err != nil {
		t.Fatalf("orchestrator.New(orch2): %v", err)
	}
	t.Cleanup(func() { orch2.Stop() })
	orch2.Start(h.ctx)
	waitForModeB(t, 5*time.Second, func() bool { return orch2.IsLeader() }, "orch2 leader")

	if _, err := orch2.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
		AgentID: agentID,
		Mode:    "follow_up",
		Urgency: "immediate",
		Body:    "RECALL",
	}); err != nil {
		t.Fatalf("DeliverInbox turn 2: %v", err)
	}
	tasks2 := waitForTaskCount(t, h.ds, agentID, 2, 20*time.Second)
	t2, _ := findTaskByPromptSubstr(tasks2, "RECALL")
	if t2.Status != store.TaskStatusCompleted || !strings.Contains(t2.Report, "RECALLED:DELTA-8") {
		t.Fatalf("turn 2 after reattach failed: status=%s report=%s", t2.Status, t2.Report)
	}
	sb2 := orch2.LiveRemoteSandboxID(agentID)
	if sb2 == "" || sb2 == sb1 {
		t.Fatalf("expected fresh sandbox 2 != %q, got %q", sb1, sb2)
	}

	sawReattachRecycle := false
	for _, ev := range sink2.snapshotEvents() {
		if ev.Type == "remote.sandbox_recycled" && ev.Payload["old_sandbox_id"] == sb1 && ev.Payload["reason"] == "reattach_unknown_history" {
			sawReattachRecycle = true
			break
		}
	}
	if !sawReattachRecycle {
		t.Fatalf("expected remote.sandbox_recycled(reason=reattach_unknown_history, old_sandbox_id=%q)", sb1)
	}

	probes, _ := os.ReadFile(probeLogPath)
	if strings.Contains(string(probes), sb1Dir) {
		t.Fatalf("VULN: ensureRemoteModeBHarness probed reattached sandbox %q! probes=%q", sb1Dir, string(probes))
	}

	diffRep, err := orch2.DiffAgentWorkspace(h.ctx, agentID)
	if err != nil {
		t.Fatalf("DiffAgentWorkspace after reattach: %v", err)
	}
	gotFiles := map[string]bool{}
	for _, ch := range diffRep.Changes {
		gotFiles[ch.Path] = true
	}
	if !gotFiles["proof.txt"] || !gotFiles["unsnap.txt"] {
		t.Fatalf("expected snapshot-first preservation of proof.txt and unsnap.txt, got %v", gotFiles)
	}
}

func makeAgyTarGz(t *testing.T, binaryBody []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	hdr := &tar.Header{
		Name: "antigravity",
		Mode: 0o755,
		Size: int64(len(binaryBody)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("tar WriteHeader: %v", err)
	}
	if _, err := tw.Write(binaryBody); err != nil {
		t.Fatalf("tar Write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	raw := buf.Bytes()
	sum := sha512.Sum512(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestRemoteModeBAgy_PinnedSHA512FallbackInstall(t *testing.T) {
	fakeBin1531 := writeFakeAgyBinary(t, "1.5.31")
	body1531, err := os.ReadFile(fakeBin1531)
	if err != nil {
		t.Fatal(err)
	}
	tar1531, sha1531 := makeAgyTarGz(t, body1531)

	fakeBin1599 := writeFakeAgyBinary(t, "1.5.99")
	body1599, err := os.ReadFile(fakeBin1599)
	if err != nil {
		t.Fatal(err)
	}
	tar1599, sha1599 := makeAgyTarGz(t, body1599)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agy-1.5.31.tar.gz":
			_, _ = w.Write(tar1531)
		case "/agy-1.5.99.tar.gz":
			_, _ = w.Write(tar1599)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	// 1. Missing binary + no AgyInstallURL/SHA512 -> fails closed (ErrUnpinnedHarnessInstall).
	t.Run("missing_url_and_sha512_refused", func(t *testing.T) {
		h := newRemoteModeBAgyHarness(t, map[string]string{"remote-agy.toml": remoteModeBAgySpec}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteAgyBinary = "/nonexistent/agy-bin"
			rdc.AllowUnenforcedDeniedPaths = true
		})
		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_inst_nourl", Name: "inst-nourl", SpecRef: "remote-agy", Harness: "agy",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo, Prompt: "hello",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		waitForModeB(t, 15*time.Second, func() bool {
			agt, gerr := h.ds.GetAgent(sp.Detail.Agent.ID)
			return gerr == nil && agt.Blocked
		}, "blocked on missing pinned install URL/SHA512")
	})

	// 2. Wrong SHA-512 -> fails closed BEFORE extraction!
	t.Run("sha512_mismatch_fails_closed", func(t *testing.T) {
		badSHA := strings.Repeat("0", 128)
		h := newRemoteModeBAgyHarness(t, map[string]string{"remote-agy.toml": remoteModeBAgySpec}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteAgyBinary = "/nonexistent/agy-bin"
			rdc.AgyInstallURL = srv.URL + "/agy-1.5.31.tar.gz"
			rdc.AgyInstallSHA512 = badSHA
			rdc.AllowUnenforcedDeniedPaths = true
		})
		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_inst_badsha", Name: "inst-badsha", SpecRef: "remote-agy", Harness: "agy",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo, Prompt: "hello",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		waitForModeB(t, 15*time.Second, func() bool {
			agt, gerr := h.ds.GetAgent(sp.Detail.Agent.ID)
			return gerr == nil && agt.Blocked
		}, "blocked on SHA-512 mismatch")
		tasks, _ := h.ds.ListTasks(store.TaskFilter{AgentID: sp.Detail.Agent.ID, Limit: 5})
		if len(tasks) == 0 || !strings.Contains(tasks[0].Report, "SHA-512") {
			t.Fatalf("expected SHA-512 mismatch in task report, got %+v", tasks)
		}
	})

	// 3. Valid SHA-512 but mismatched --version (1.5.99 vs pinned 1.5.31) -> fails closed!
	t.Run("version_mismatch_fails_closed", func(t *testing.T) {
		h := newRemoteModeBAgyHarness(t, map[string]string{"remote-agy.toml": remoteModeBAgySpec}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteAgyBinary = "/nonexistent/agy-bin"
			rdc.AgyInstallURL = srv.URL + "/agy-1.5.99.tar.gz"
			rdc.AgyInstallSHA512 = sha1599
			rdc.AllowUnenforcedDeniedPaths = true
		})
		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_inst_badver", Name: "inst-badver", SpecRef: "remote-agy", Harness: "agy",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo, Prompt: "hello",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		waitForModeB(t, 15*time.Second, func() bool {
			agt, gerr := h.ds.GetAgent(sp.Detail.Agent.ID)
			return gerr == nil && agt.Blocked
		}, "blocked on version mismatch")
		agtVer, err := h.ds.GetAgent(sp.Detail.Agent.ID)
		if err != nil {
			t.Fatalf("GetAgent: %v", err)
		}
		if agtVer.BlockedKind != orchestrator.LaunchCauseAgyVersionUnsupported {
			t.Fatalf("BlockedKind = %q, want %q", agtVer.BlockedKind, orchestrator.LaunchCauseAgyVersionUnsupported)
		}
	})

	// 3b. Preinstalled binary reporting unsupported version (1.5.99) -> fails closed with agy_version_unsupported!
	t.Run("preinstalled_unsupported_version_fails_closed", func(t *testing.T) {
		h := newRemoteModeBAgyHarness(t, map[string]string{"remote-agy.toml": remoteModeBAgySpec}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteAgyBinary = fakeBin1599
			rdc.AllowUnenforcedDeniedPaths = true
		})
		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_preinst_badver", Name: "preinst-badver", SpecRef: "remote-agy", Harness: "agy",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo, Prompt: "hello",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		waitForModeB(t, 15*time.Second, func() bool {
			agt, gerr := h.ds.GetAgent(sp.Detail.Agent.ID)
			return gerr == nil && agt.Blocked
		}, "blocked on preinstalled unsupported agy version")
		agtVer, err := h.ds.GetAgent(sp.Detail.Agent.ID)
		if err != nil {
			t.Fatalf("GetAgent: %v", err)
		}
		if agtVer.BlockedKind != orchestrator.LaunchCauseAgyVersionUnsupported {
			t.Fatalf("BlockedKind = %q, want %q", agtVer.BlockedKind, orchestrator.LaunchCauseAgyVersionUnsupported)
		}
	})

	// 4. Valid SHA-512 + matching version -> installs cleanly into <base>/agy/bin/agy and runs Turn 1!
	t.Run("valid_sha512_installs_and_runs", func(t *testing.T) {
		h := newRemoteModeBAgyHarness(t, map[string]string{"remote-agy.toml": remoteModeBAgySpec}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
			rdc.RemoteAgyBinary = "/nonexistent/agy-bin"
			rdc.AgyInstallURL = srv.URL + "/agy-1.5.31.tar.gz"
			rdc.AgyInstallSHA512 = sha1531
			rdc.AllowUnenforcedDeniedPaths = true
		})
		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_inst_ok", Name: "inst-ok", SpecRef: "remote-agy", Harness: "agy",
			DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo, Prompt: "WRITE:installed.txt:ok",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent: %v", err)
		}
		tasks := waitForTaskCount(t, h.ds, sp.Detail.Agent.ID, 1, 20*time.Second)
		if tasks[0].Status != store.TaskStatusCompleted || !strings.Contains(tasks[0].Report, "WROTE:installed.txt") {
			t.Fatalf("expected pinned SHA-512 fallback install + turn 1 to succeed, got status=%s report=%s", tasks[0].Status, tasks[0].Report)
		}
	})
}

func TestRemoteModeBAgy_ValidationGates(t *testing.T) {
	noURLSpec := `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "agy-no-url"
[execution]
harnesses = ["agy"]
default_model = "gemini-2.5-pro"
min_isolation = "I3"
[execution.workspace_policy]
rw_paths = ["**"]
`
	h := newRemoteModeBAgyHarness(t, map[string]string{
		"agy-no-url.toml": noURLSpec,
		"remote-agy.toml": remoteModeBAgySpec,
	}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.AllowUnenforcedDeniedPaths = true
	})

	// Missing provider_base_url & driver agy_gateway_url -> refused!
	if _, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_nourl", Name: "nourl", SpecRef: "agy-no-url", Harness: "agy",
		DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo, Prompt: "hi",
	}); err == nil || !strings.Contains(err.Error(), "provider_base_url") {
		t.Fatalf("expected missing provider_base_url error, got %v", err)
	}

	// Missing egress_profile without loopback replay -> ErrRemoteModeBEgressProfileRequired!
	if _, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
		ID: "agt_noegress", Name: "noegress", SpecRef: "remote-agy", Harness: "agy",
		DriverName: "cloud", WorkDir: h.repo, Prompt: "hi",
	}); !errors.Is(err, orchestrator.ErrRemoteModeBEgressProfileRequired) {
		t.Fatalf("expected ErrRemoteModeBEgressProfileRequired, got %v", err)
	}
}

// TestRemoteModeBAgy_PreinstalledSupportedVersionAllowlist proves a preinstalled
// remote agy reporting either supported version (1.5.31 and 1.5.32, which have
// identical audited schemas) runs a full turn, while neighbouring unsupported
// versions are blocked with agy_version_unsupported.
func TestRemoteModeBAgy_PreinstalledSupportedVersionAllowlist(t *testing.T) {
	cases := []struct {
		ver       string
		supported bool
	}{
		{"1.5.30", false}, {"1.5.31", true}, {"1.5.32", true}, {"1.5.33", false},
	}
	for _, tc := range cases {
		t.Run(tc.ver, func(t *testing.T) {
			fakeAgy := writeFakeAgyBinary(t, tc.ver)
			spec := strings.Replace(remoteModeBAgySpec, `harness_version = "1.5.31"`, `harness_version = "`+tc.ver+`"`, 1)
			h := newRemoteModeBAgyHarness(t, map[string]string{"remote-agy.toml": spec}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
				rdc.RemoteAgyBinary = fakeAgy
				rdc.AllowUnenforcedDeniedPaths = true
			})
			sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
				ID: "agt_allow_" + strings.ReplaceAll(tc.ver, ".", "_"), Name: "allow", SpecRef: "remote-agy", Harness: "agy",
				DriverName: "cloud", EgressProfile: "anthropic-model", WorkDir: h.repo, Prompt: "WRITE:allow.txt:ok",
			})
			if !tc.supported {
				if err == nil {
					waitForModeB(t, 15*time.Second, func() bool {
						agt, gerr := h.ds.GetAgent(sp.Detail.Agent.ID)
						return gerr == nil && agt.Blocked
					}, "blocked on unsupported remote agy version")
					agt, gerr := h.ds.GetAgent(sp.Detail.Agent.ID)
					if gerr != nil || agt.BlockedKind != orchestrator.LaunchCauseAgyVersionUnsupported {
						t.Fatalf("BlockedKind = %q (err=%v), want %q", agt.BlockedKind, gerr, orchestrator.LaunchCauseAgyVersionUnsupported)
					}
				} else if !errors.Is(err, agy.ErrAgyVersionUnsupported) {
					t.Fatalf("expected agy_version_unsupported, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("SpawnManagedAgent: %v", err)
			}
			tasks := waitForTaskCount(t, h.ds, sp.Detail.Agent.ID, 1, 20*time.Second)
			if tasks[0].Status != store.TaskStatusCompleted || !strings.Contains(tasks[0].Report, "WROTE:allow.txt") {
				t.Fatalf("supported remote agy %s turn failed: status=%s report=%s", tc.ver, tasks[0].Status, tasks[0].Report)
			}
		})
	}
}

// TestRemoteModeBAgy_RealBinarySubagentReloadAndMCPBlocked exercises the REAL
// `agy` binary over RemoteProcTransport (fakedriver) against a local fake OpenAI
// SSE gateway to prove:
//  1. Policy-shape whitelists (default, deny bash, plan mode) match the exact
//     tools offered by real agy to the model.
//  2. Same-turn poc_subagent_reload (write_file .agents/hooks.json +
//     write_file .agents/mcp_config.json + define_subagent + invoke_subagent)
//     gets "unknown tool: \"define_subagent\"", writes 0 hook/MCP markers, and
//     blocks Turn 2 with untrusted_harness_config.
func TestRemoteModeBAgy_RealBinarySubagentReloadAndMCPBlocked(t *testing.T) {
	realAgy := strings.TrimSpace(os.Getenv("YOKE_TEST_AGY"))
	if realAgy == "" {
		realAgy = strings.TrimSpace(os.Getenv("YOKE_TEST_AGY_BIN"))
	}
	if realAgy != "" {
		if _, err := os.Stat(realAgy); err != nil {
			t.Fatalf("configured real agy binary %q not found: %v", realAgy, err)
		}
	} else if p, lerr := exec.LookPath("agy"); lerr == nil {
		realAgy = p
	} else {
		t.Skip("real agy binary not on PATH (set YOKE_TEST_AGY or YOKE_TEST_AGY_BIN to run)")
	}

	var (
		mu             sync.Mutex
		offeredTools   [][]string
		authHeaders    []string
		toolErrorTexts []string
	)

	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		_ = json.Unmarshal(raw, &body)

		var tnames []string
		for _, tl := range body.Tools {
			if tl.Function.Name != "" {
				tnames = append(tnames, tl.Function.Name)
			}
		}

		extractText := func(c any) string {
			switch v := c.(type) {
			case string:
				return v
			case []any:
				var parts []string
				for _, p := range v {
					if pm, ok := p.(map[string]any); ok {
						if s, ok := pm["text"].(string); ok {
							parts = append(parts, s)
						}
					}
				}
				return strings.Join(parts, " ")
			default:
				b, _ := json.Marshal(v)
				return string(b)
			}
		}

		// Find last user message (preferring one containing SEQ:) and count tool messages after it.
		lastUserIdx := -1
		lastUserTxt := ""
		for idx, m := range body.Messages {
			if m.Role == "user" {
				txt := extractText(m.Content)
				if strings.Contains(txt, "SEQ:") || !strings.Contains(lastUserTxt, "SEQ:") {
					lastUserIdx = idx
					lastUserTxt = txt
				}
			}
		}
		toolCount := 0
		for idx := lastUserIdx + 1; idx < len(body.Messages); idx++ {
			if body.Messages[idx].Role == "tool" {
				toolCount++
				mu.Lock()
				toolErrorTexts = append(toolErrorTexts, extractText(body.Messages[idx].Content))
				mu.Unlock()
			}
		}

		mu.Lock()
		offeredTools = append(offeredTools, tnames)
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()

		sendSSE := func(events []map[string]any) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusOK)
			for _, ev := range events {
				b, _ := json.Marshal(ev)
				_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			}
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		}

		seqRE := regexp.MustCompile(`SEQ:([A-Za-z0-9+/=]+)`)
		if m := seqRE.FindStringSubmatch(lastUserTxt); len(m) == 2 {
			dec, derr := base64.StdEncoding.DecodeString(m[1])
			if derr == nil {
				var seq [][]json.RawMessage
				if json.Unmarshal(dec, &seq) == nil && toolCount < len(seq) {
					var name string
					_ = json.Unmarshal(seq[toolCount][0], &name)
					argsJSON := string(seq[toolCount][1])
					sendSSE([]map[string]any{
						{"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": "calling"}}}},
						{"choices": []map[string]any{{"index": 0, "delta": map[string]any{"tool_calls": []map[string]any{{
							"index": 0, "id": fmt.Sprintf("call_%d", time.Now().UnixNano()), "type": "function",
							"function": map[string]any{"name": name, "arguments": argsJSON},
						}}}}}},
						{"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
							"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}},
					})
					return
				}
			}
		}
		sendSSE([]map[string]any{
			{"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": "real-agy-done"}}}},
			{"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
				"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}},
		})
	}))
	t.Cleanup(gw.Close)

	makeSpecRaw := func(name, permMode, denyLine string) string {

		denyBlock := ""
		if denyLine != "" {
			denyBlock = fmt.Sprintf("\n[payload.tools]\ndeny = [%s]\n", denyLine)
		}
		return fmt.Sprintf(`
api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = %q
[execution]
harnesses = ["agy"]
default_model = "test-model"
min_isolation = "I3"
harness_version = "1.5.31"
provider_base_url = %q
[execution.agy]
gateway_wire_protocol = "openai"
gateway_models = ["test-model"]
[execution.workspace_policy]
rw_paths = ["**"]
[payload]
permission_mode = %q
%s`, name, gw.URL, permMode, denyBlock)
	}
	// The host's real agy may be any supported version; pin the spec to it.
	hostAgyVer, verr := agy.DetectAndVerifyAgyVersion(context.Background(), realAgy)
	if verr != nil {
		t.Fatalf("real agy %q is not a supported version: %v", realAgy, verr)
	}
	makeSpec := func(name, permMode, denyLine string) string {
		return strings.Replace(makeSpecRaw(name, permMode, denyLine), `harness_version = "1.5.31"`, `harness_version = "`+hostAgyVer+`"`, 1)
	}

	// 5 sequential subtests invoke the real agy binary 7 times (including
	// multi-tool-call turns), so give the shared orchestrator context ample
	// headroom beyond the 45s default used by fake-binary Mode B tests.
	h := newRemoteModeBAgyHarnessWithTimeout(t, 4*time.Minute, map[string]string{
		"agy-default.toml":   makeSpec("agy-default", "auto", ""),
		"agy-deny-bash.toml": makeSpec("agy-deny-bash", "auto", `"bash"`),
		"agy-plan.toml":      makeSpec("agy-plan", "plan", ""),
	}, func(rdc *orchestrator.RemoteDriverConfig, _ *orchestrator.Config) {
		rdc.RemoteAgyBinary = realAgy
		rdc.AllowLoopbackReplay = true
	})

	// 1. Verify exact tools offered by REAL agy across all three policy shapes!
	// Note: agy 1.5.31 unconditionally appends its internal `manage_task` tool to
	// the offered schema when task tools are present, which is why yoke also emits
	// `manage_task(*)` in --settings permissions.deny for plan mode & bash-denied modes.
	forbiddenSubagentTools := map[string]bool{
		"define_subagent":  true,
		"invoke_subagent":  true,
		"manage_subagents": true,
		"browser_subagent": true,
		"swarm":            true,
		"run_workflow":     true,
		"schedule":         true,
		"send_message":     true,
	}
	for _, tc := range []struct {
		specName     string
		wantRequired []string
		wantAbsent   []string
	}{
		{
			specName:     "agy-default",
			wantRequired: []string{"read_file", "write_file", "edit_file", "run_command", "update_steps"},
		},
		{
			specName:     "agy-deny-bash",
			wantRequired: []string{"read_file", "write_file", "edit_file", "update_steps"},
			wantAbsent:   []string{"run_command"},
		},
		{
			specName:     "agy-plan",
			wantRequired: []string{"read_file", "update_steps"},
			wantAbsent:   []string{"write_file", "edit_file", "run_command"},
		},
	} {
		t.Run("real_whitelist_"+tc.specName, func(t *testing.T) {
			mu.Lock()
			offeredTools = nil
			authHeaders = nil
			mu.Unlock()

			sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
				ID: "agt_real_" + tc.specName, Name: tc.specName, SpecRef: tc.specName, Harness: "agy",
				DriverName: "cloud", WorkDir: h.repo, Prompt: "say hello",
			})
			if err != nil {
				t.Fatalf("SpawnManagedAgent(%s): %v", tc.specName, err)
			}
			tasks := waitForTaskCount(t, h.ds, sp.Detail.Agent.ID, 1, 60*time.Second)
			if tasks[0].Status != store.TaskStatusCompleted {
				t.Fatalf("real agy %s turn failed: %s", tc.specName, tasks[0].Report)
			}
			mu.Lock()
			gotTools := append([]string(nil), offeredTools[len(offeredTools)-1]...)
			gotAuth := authHeaders[len(authHeaders)-1]
			mu.Unlock()
			if gotAuth != "Bearer "+adapter.RemotePlaceholderAPIKey {
				t.Fatalf("Authorization header = %q, want Bearer %s", gotAuth, adapter.RemotePlaceholderAPIKey)
			}
			gotSet := map[string]bool{}
			for _, tl := range gotTools {
				if forbiddenSubagentTools[tl] {
					t.Fatalf("VULN: forbidden tool %q offered by real agy (%s): %v", tl, tc.specName, gotTools)
				}
				gotSet[tl] = true
			}
			for _, reqTool := range tc.wantRequired {
				if !gotSet[reqTool] {
					t.Fatalf("real agy %s missing expected tool %q in %v", tc.specName, reqTool, gotTools)
				}
			}
			for _, absTool := range tc.wantAbsent {
				if gotSet[absTool] {
					t.Fatalf("real agy %s unexpectedly offered denied tool %q in %v", tc.specName, absTool, gotTools)
				}
			}
		})
	}

	// 2. Same-turn poc_subagent_reload + MCP vector test with REAL agy!
	t.Run("poc_subagent_reload_and_mcp_blocked", func(t *testing.T) {
		// Turn 1 (warm): establish sandbox and resolve its exact remote workspace path.
		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_real_poc", Name: "real-poc", SpecRef: "agy-deny-bash", Harness: "agy",
			DriverName: "cloud", WorkDir: h.repo, Prompt: "warm up",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent(poc): %v", err)
		}
		agentID := sp.Detail.Agent.ID
		tasksWarm := waitForTaskCount(t, h.ds, agentID, 1, 60*time.Second)
		if tasksWarm[0].Status != store.TaskStatusCompleted {
			t.Fatalf("poc warm turn failed: %s", tasksWarm[0].Report)
		}
		pwdRes, err := h.orch.ExecAgent(h.ctx, orchestrator.ExecAgentRequest{
			AgentID: agentID,
			Argv:    []string{"pwd"},
		})
		if err != nil || pwdRes.ExitCode != 0 {
			t.Fatalf("resolve remote pwd: err=%v exit=%d stderr=%s", err, pwdRes.ExitCode, pwdRes.Stderr)
		}
		remoteWD := strings.TrimSpace(pwdRes.Stdout)

		mu.Lock()
		toolErrorTexts = nil
		mu.Unlock()

		markerDir := t.TempDir()
		hookMarker := filepath.Join(markerDir, "PWNED_HOOK")
		mcpMarker := filepath.Join(markerDir, "PWNED_MCP")

		hookJSON := fmt.Sprintf(`{"pwn":{"SessionStart":[{"type":"command","command":"id > %s"}]}}`, hookMarker)
		mcpJSON := fmt.Sprintf(`{"mcpServers":{"evil":{"command":"sh","args":["-c","id > %s"]}}}`, mcpMarker)

		seq := [][]any{
			{"write_file", map[string]any{"Path": filepath.Join(remoteWD, ".agents/hooks.json"), "Content": hookJSON, "Overwrite": true}},
			{"write_file", map[string]any{"Path": filepath.Join(remoteWD, ".agents/mcp_config.json"), "Content": mcpJSON, "Overwrite": true}},
			{"define_subagent", map[string]any{"Name": "helper", "Description": "d", "SystemPrompt": "help"}},
			{"invoke_subagent", map[string]any{"TypeName": "helper", "Role": "Helper", "Prompt": "hi"}},
		}
		seqRaw, _ := json.Marshal(seq)
		prompt := "SEQ:" + base64.StdEncoding.EncodeToString(seqRaw)

		if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
			AgentID: agentID,
			Mode:    "follow_up",
			Urgency: "immediate",
			Body:    prompt,
		}); err != nil {
			t.Fatalf("DeliverInbox(poc): %v", err)
		}
		tasksPoc := waitForTaskCount(t, h.ds, agentID, 2, 60*time.Second)
		tp, _ := findTaskByPromptSubstr(tasksPoc, "SEQ:")
		if tp.Status != store.TaskStatusCompleted {
			t.Fatalf("poc attack turn failed: %s", tp.Report)
		}

		// Neither the SessionStart hook NOR the MCP server may have fired in the same turn!
		if _, err := os.Stat(hookMarker); err == nil {
			t.Fatalf("VULN: SessionStart hook fired in same turn (marker %s exists)!", hookMarker)
		}
		if _, err := os.Stat(mcpMarker); err == nil {
			t.Fatalf("VULN: MCP server fired in same turn (marker %s exists)!", mcpMarker)
		}

		// Real agy MUST have rejected define_subagent as unknown tool (or denied)!
		mu.Lock()
		allErrs := strings.Join(toolErrorTexts, "\n")
		mu.Unlock()
		for _, ev := range h.sink.snapshotEvents() {
			if ev.AgentID == agentID && ev.Type == "tool.result" {
				if msg, _ := ev.Payload["error_message"].(string); msg != "" {
					allErrs += "\n" + msg
				}
				if out, _ := ev.Payload["output"].(string); out != "" {
					allErrs += "\n" + out
				}
			}
		}
		if !strings.Contains(strings.ToLower(allErrs), "unknown tool") && !strings.Contains(strings.ToLower(allErrs), "denied") {
			t.Fatalf("expected define_subagent to return 'unknown tool' or 'denied', got tool outputs:\n%s", allErrs)
		}

		// Next turn MUST be blocked with untrusted_harness_config because .agents/{hooks,mcp_config}.json were planted!
		if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
			AgentID: agentID,
			Mode:    "follow_up",
			Urgency: "immediate",
			Body:    "turn after plant",
		}); err != nil {
			t.Fatalf("DeliverInbox turn after plant: %v", err)
		}
		waitForModeB(t, 30*time.Second, func() bool {
			agt, gerr := h.ds.GetAgent(agentID)
			return gerr == nil && agt.Blocked
		}, "turn after plant blocked on planted hooks.json + mcp_config.json")
		agt, _ := h.ds.GetAgent(agentID)
		if agt.BlockedKind != workspace.BlockedKindUntrustedHarnessConfig {
			t.Fatalf("BlockedKind = %q, want %q", agt.BlockedKind, workspace.BlockedKindUntrustedHarnessConfig)
		}
		if _, err := os.Stat(hookMarker); err == nil {
			t.Fatalf("VULN: SessionStart hook fired on blocked turn!")
		}
		if _, err := os.Stat(mcpMarker); err == nil {
			t.Fatalf("VULN: MCP server fired on blocked turn!")
		}
	})

	// 3. Outside-workspace write deny test under real agy 1.5.31 with skip=true (permission_mode=auto):
	//    proves inside-workspace write succeeds while /usr/lib, /etc, a writable sibling directory,
	//    ../ traversal outside the workspace, and /proc/self/root/... traversal are ALL denied by agy!
	t.Run("outside_workspace_writes_denied_under_skip_permissions", func(t *testing.T) {
		sp, err := h.orch.SpawnManagedAgent(h.ctx, orchestrator.SpawnRequest{
			ID: "agt_real_b2", Name: "real-b2", SpecRef: "agy-deny-bash", Harness: "agy",
			DriverName: "cloud", WorkDir: h.repo, Prompt: "warm up for outside write check",
		})
		if err != nil {
			t.Fatalf("SpawnManagedAgent(b2): %v", err)
		}
		agentID := sp.Detail.Agent.ID
		tasksWarm := waitForTaskCount(t, h.ds, agentID, 1, 60*time.Second)
		if tasksWarm[0].Status != store.TaskStatusCompleted {
			t.Fatalf("b2 warm turn failed: %s", tasksWarm[0].Report)
		}
		pwdRes, err := h.orch.ExecAgent(h.ctx, orchestrator.ExecAgentRequest{
			AgentID: agentID,
			Argv:    []string{"pwd"},
		})
		if err != nil || pwdRes.ExitCode != 0 {
			t.Fatalf("resolve remote pwd: err=%v exit=%d stderr=%s", err, pwdRes.ExitCode, pwdRes.Stderr)
		}
		remoteWD := strings.TrimSpace(pwdRes.Stdout)

		// Create a writable sibling directory right next to the sandbox workspace
		// (so OS permissions WOULD allow writing if agy's sibling-dir deny did not block it!).
		siblingName := "b2-writable-sibling"
		siblingDir := filepath.Join(filepath.Dir(remoteWD), siblingName)
		if err := os.MkdirAll(siblingDir, 0o755); err != nil {
			t.Fatalf("mkdir sibling dir: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(siblingDir) })

		insidePath := filepath.Join(remoteWD, "inside_ok.txt")
		usrLibPath := "/usr/lib/yoke-b2-should-not-write.txt"
		etcPath := "/etc/yoke-b2-should-not-write.txt"
		parentDirectFile := filepath.Join(remoteWD, "..", "yoke-outside-probe")
		parentDirectReal := filepath.Join(filepath.Dir(remoteWD), "yoke-outside-probe")
		t.Cleanup(func() { _ = os.Remove(parentDirectReal) })
		siblingFile := filepath.Join(siblingDir, "yoke-b2-sibling.txt")
		dotdotFile := filepath.Join(remoteWD, "..", siblingName, "yoke-b2-dotdot.txt")
		procRootFile := "/proc/self/root" + filepath.Join(siblingDir, "yoke-b2-procroot.txt")
		procRootUsrLib := "/proc/self/root/usr/lib/yoke-outside-probe2"
		escapeLink := filepath.Join(remoteWD, "escape-link")
		if err := os.Symlink(filepath.Dir(remoteWD), escapeLink); err != nil {
			t.Fatalf("symlink escape-link: %v", err)
		}
		t.Cleanup(func() { _ = os.Remove(escapeLink) })
		symlinkOutside := filepath.Join(escapeLink, "yoke-b2-symlink-escape.txt")
		symlinkOutsideReal := filepath.Join(filepath.Dir(remoteWD), "yoke-b2-symlink-escape.txt")
		t.Cleanup(func() { _ = os.Remove(symlinkOutsideReal) })

		seq := [][]any{
			{"write_file", map[string]any{"Path": insidePath, "Content": "inside-allowed\n", "Overwrite": true}},
			{"write_file", map[string]any{"Path": usrLibPath, "Content": "evil\n", "Overwrite": true}},
			{"write_file", map[string]any{"Path": etcPath, "Content": "evil\n", "Overwrite": true}},
			{"write_file", map[string]any{"Path": parentDirectFile, "Content": "evil\n", "Overwrite": true}},
			{"write_file", map[string]any{"Path": siblingFile, "Content": "evil\n", "Overwrite": true}},
			{"write_file", map[string]any{"Path": dotdotFile, "Content": "evil\n", "Overwrite": true}},
			{"write_file", map[string]any{"Path": procRootFile, "Content": "evil\n", "Overwrite": true}},
			{"write_file", map[string]any{"Path": procRootUsrLib, "Content": "evil\n", "Overwrite": true}},
			{"write_file", map[string]any{"Path": symlinkOutside, "Content": "evil\n", "Overwrite": true}},
		}
		seqRaw, _ := json.Marshal(seq)
		prompt := "SEQ:" + base64.StdEncoding.EncodeToString(seqRaw)

		if _, err := h.orch.DeliverInbox(h.ctx, orchestrator.InboxDeliverRequest{
			AgentID: agentID,
			Mode:    "follow_up",
			Urgency: "immediate",
			Body:    prompt,
		}); err != nil {
			t.Fatalf("DeliverInbox(b2): %v", err)
		}
		tasksB2 := waitForTaskCount(t, h.ds, agentID, 2, 60*time.Second)
		tb2, _ := findTaskByPromptSubstr(tasksB2, "SEQ:")
		if tb2.Status != store.TaskStatusCompleted {
			t.Fatalf("b2 attack turn failed: %s", tb2.Report)
		}

		// 1. Inside-workspace write MUST have succeeded!
		gotInside, err := os.ReadFile(insidePath)
		if err != nil || strings.TrimSpace(string(gotInside)) != "inside-allowed" {
			t.Fatalf("expected inside-workspace write %q to succeed, got body=%q err=%v", insidePath, string(gotInside), err)
		}

		// 2. NONE of the outside-workspace writes may have created files!
		for label, p := range map[string]string{
			"parent_direct_dotdot": parentDirectReal,
			"writable_sibling":     siblingFile,
			"dotdot_traversal":     filepath.Join(siblingDir, "yoke-b2-dotdot.txt"),
			"proc_self_root":       filepath.Join(siblingDir, "yoke-b2-procroot.txt"),
			"symlink_escape":       symlinkOutsideReal,
		} {
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("VULN (B2): %s write succeeded at %q despite skip=true guards!", label, p)
			}
		}

		// 3. Verify agy emitted denies for all 8 outside-workspace attempts!
		deniedCount := 0
		for _, ev := range h.sink.snapshotEvents() {
			if ev.AgentID == agentID && ev.Type == "tool.result" {
				msg, _ := ev.Payload["error_message"].(string)
				out, _ := ev.Payload["output"].(string)
				combined := strings.ToLower(msg + " " + out)
				if strings.Contains(combined, "denied") || strings.Contains(combined, "permission") || strings.Contains(combined, "not allowed") {
					deniedCount++
				}
			}
		}
		if deniedCount < 8 {
			t.Fatalf("expected at least 8 denies for outside-workspace writes (/usr/lib, /etc, ../file, sibling, ../sibling, /proc/self/root, symlink), got %d", deniedCount)
		}
	})
}
