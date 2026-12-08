package agentproc

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSanitizeHarnessEnvStripsSecretsAndInjectsMarkers(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"TAWL_SOCKET=/run/user/1000/tawl/api.sock",
		"TAWL_TOKEN=secret-tok",
		"TAWL_AUTH_TOKEN=secret-auth",
		"TAWL_CONFIG=/tmp/cfg.toml",
		"TAWL_HOME=/tmp/home",
		"TAWL_DATA_DIR=/tmp/data",
		"TAWL_SERVER=http://127.0.0.1:7070",
		"TMUX=/tmp/tmux",
		"TMUX_PANE=%1",
		"CLAUDECODE=1",
		"OPENCODE_SERVER_PASSWORD=oldpw",
		"KEEP_ME=yes",
	}
	// Policy.Env attempting to smuggle TAWL_SOCKET or clear TAWL_AGENT_PROCESS must be blocked/overridden.
	extra := map[string]string{
		"TAWL_SOCKET":        "/evil.sock",
		"TAWL_AGENT_PROCESS": "0",
		"TAWL_AGENT_TOKEN":   "spoof",
		"CUSTOM_KEY":         "val1",
	}
	got := SanitizeHarnessEnv(base, extra, []string{"OPENCODE_SERVER_PASSWORD"}, "agt-1", "real-tok-123")
	envMap := map[string]string{}
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}

	for _, stripped := range []string{
		"TAWL_SOCKET", "TAWL_TOKEN", "TAWL_AUTH_TOKEN", "TAWL_CONFIG",
		"TAWL_HOME", "TAWL_DATA_DIR", "TAWL_SERVER", "TMUX", "TMUX_PANE",
		"CLAUDECODE", "OPENCODE_SERVER_PASSWORD",
	} {
		if _, exists := envMap[stripped]; exists {
			t.Fatalf("expected %s to be stripped, got %q", stripped, envMap[stripped])
		}
	}
	if envMap["KEEP_ME"] != "yes" || envMap["CUSTOM_KEY"] != "val1" {
		t.Fatalf("expected benign env vars preserved, got %+v", envMap)
	}
	if envMap[EnvAgentProcess] != "1" || envMap[EnvAgentToken] != "real-tok-123" || envMap[EnvAgentID] != "agt-1" {
		t.Fatalf("expected authoritative agent markers injected, got %+v", envMap)
	}
}

func TestStripCrossHarnessCredsRemovesProviderAndDaemonSecrets(t *testing.T) {
	in := map[string]string{
		"OPENCODE_SERVER_PASSWORD": "oc-pw",
		"ANTHROPIC_API_KEY":        "sk-ant-1",
		"OPENAI_API_KEY":           "sk-openai-1",
		"GEMINI_API_KEY":           "AIza-1",
		"GOOGLE_API_KEY":           "AIza-2",
		"LOCAL_API_KEY":            "local-1",
		"TAWL_TOKEN":               "tok-1",
		"TAWL_AUTH_TOKEN":          "auth-1",
		"TAWL_SOCKET":              "/tmp/api.sock",
		"TAWL_AGENT_TOKEN":         "atok-1",
		"TAWL_AGENT_PROCESS":       "1",
		"TAWL_CONFIG":              "/tmp/cfg.toml",
		"TAWL_HOME":                "/tmp/home",
		"TAWL_DATA_DIR":            "/tmp/data",
		"TAWL_SERVER":              "http://127.0.0.1:7070",
		"TAWL_SPEC_REF":            "spec:worker@abc",
		"SAFE_VAR":                 "keep",
	}
	got := StripCrossHarnessCreds(in)
	for _, k := range CrossHarnessCredEnvVars {
		if _, ok := got[k]; ok {
			t.Fatalf("expected %s stripped from cross-harness env, got %+v", k, got)
		}
	}
	if got["TAWL_SPEC_REF"] != "spec:worker@abc" || got["SAFE_VAR"] != "keep" {
		t.Fatalf("expected non-secret policy vars preserved, got %+v", got)
	}
	if StripCrossHarnessCreds(nil) != nil {
		t.Fatal("expected nil for nil input")
	}
}

func TestIsAgentProcessAncestryAndPeerCredLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux SO_PEERCRED + /proc ancestry test")
	}

	// 1. Real Unix domain socket SO_PEERCRED test.
	sockPath := filepath.Join(t.TempDir(), "cred.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	credCh := make(chan PeerCred, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		cred, _ := ReadUnixPeerCred(conn)
		credCh <- cred
	}()

	cliConn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	select {
	case cred := <-credCh:
		if !cred.Valid || cred.PID != os.Getpid() || int(cred.UID) != os.Getuid() {
			t.Fatalf("unexpected SO_PEERCRED: %+v (want pid=%d uid=%d)", cred, os.Getpid(), os.Getuid())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SO_PEERCRED")
	}

	// 2. Primary ancestry test: parent sh spawns grandchild sleep with EMPTY env (no marker!).
	//    PID ancestry MUST still detect grandchild even without any env marker!
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	cmd := exec.Command("sh", "-c", "env -i sleep 30 & echo $! > "+pidFile+"; wait")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	RegisterPID(cmd.Process.Pid, "agt-lineage")
	defer UnregisterPID(cmd.Process.Pid)

	var gcPID int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(pidFile); err == nil {
			if n, perr := strconv.Atoi(strings.TrimSpace(string(b))); perr == nil && n > 0 {
				gcPID = n
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if gcPID == 0 {
		t.Fatal("grandchild PID never written")
	}

	// Direct match on parent PID.
	if aid, rsn, ok := IsAgentProcess(cmd.Process.Pid, nil); !ok || aid != "agt-lineage" || rsn != "pid_match" {
		t.Fatalf("direct PID match failed: aid=%q rsn=%q ok=%v", aid, rsn, ok)
	}
	// Ancestor match on grandchild with completely wiped env (env -i)!
	if aid, rsn, ok := IsAgentProcess(gcPID, nil); !ok || aid != "agt-lineage" || rsn != "pid_ancestor" {
		t.Fatalf("grandchild ancestor walk failed (even with env -i): aid=%q rsn=%q ok=%v", aid, rsn, ok)
	}

	// 3. DB processes table PID match (for externally-registered agents).
	UnregisterPID(cmd.Process.Pid)
	if aid, rsn, ok := IsAgentProcess(gcPID, map[int]string{cmd.Process.Pid: "ext-codex"}); !ok || aid != "ext-codex" || rsn != "pid_ancestor" {
		t.Fatalf("DB process PID ancestor walk failed: aid=%q rsn=%q ok=%v", aid, rsn, ok)
	}

	// 4. Secondary /proc/<pid>/environ marker test (untracked PID carrying TAWL_AGENT_TOKEN).
	tok := GenerateToken()
	RegisterToken(tok, "agt-env-only")
	defer UnregisterToken(tok)
	envCmd := exec.Command("sleep", "30")
	envCmd.Env = []string{"PATH=/usr/bin:/bin", EnvAgentProcess + "=1", EnvAgentToken + "=" + tok}
	if err := envCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = envCmd.Process.Kill()
		_ = envCmd.Wait()
	}()
	if aid, rsn, ok := IsAgentProcess(envCmd.Process.Pid, nil); !ok || aid != "agt-env-only" || rsn != "proc_environ_token" {
		t.Fatalf("proc environ token check failed: aid=%q rsn=%q ok=%v", aid, rsn, ok)
	}

	// 5. Normal user process (our own test PID, not registered, no marker) -> NOT an agent.
	if _, _, ok := IsAgentProcess(os.Getpid(), nil); ok {
		t.Fatal("expected current non-agent process not to be flagged as agent")
	}
}
