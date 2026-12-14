package agentproc

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestSanitizeHarnessEnvStripsSecretsAndInjectsMarkers(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"YOKE_SOCKET=/run/user/1000/yoke/api.sock",
		"YOKE_TOKEN=secret-tok",
		"YOKE_AUTH_TOKEN=secret-auth",
		"YOKE_CONFIG=/tmp/cfg.toml",
		"YOKE_HOME=/tmp/home",
		"YOKE_DATA_DIR=/tmp/data",
		"YOKE_SERVER=http://127.0.0.1:7070",
		"TMUX=/tmp/tmux",
		"TMUX_PANE=%1",
		"CLAUDECODE=1",
		"OPENCODE_SERVER_PASSWORD=oldpw",
		"KEEP_ME=yes",
	}
	// Policy.Env attempting to smuggle YOKE_SOCKET or clear YOKE_AGENT_PROCESS must be blocked/overridden.
	extra := map[string]string{
		"YOKE_SOCKET":        "/evil.sock",
		"YOKE_AGENT_PROCESS": "0",
		"YOKE_AGENT_TOKEN":   "spoof",
		"CUSTOM_KEY":         "val1",
	}
	got := SanitizeHarnessEnv(base, extra, []string{"OPENCODE_SERVER_PASSWORD"}, "agt-1", "real-tok-123")
	envMap := map[string]string{}
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}

	for _, stripped := range []string{
		"YOKE_SOCKET", "YOKE_TOKEN", "YOKE_AUTH_TOKEN", "YOKE_CONFIG",
		"YOKE_HOME", "YOKE_DATA_DIR", "YOKE_SERVER", "TMUX", "TMUX_PANE",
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
		"YOKE_TOKEN":               "tok-1",
		"YOKE_AUTH_TOKEN":          "auth-1",
		"YOKE_SOCKET":              "/tmp/api.sock",
		"YOKE_AGENT_TOKEN":         "atok-1",
		"YOKE_AGENT_PROCESS":       "1",
		"YOKE_CONFIG":              "/tmp/cfg.toml",
		"YOKE_HOME":                "/tmp/home",
		"YOKE_DATA_DIR":            "/tmp/data",
		"YOKE_SERVER":              "http://127.0.0.1:7070",
		"YOKE_SPEC_REF":            "spec:worker@abc",
		"SAFE_VAR":                 "keep",
	}
	got := StripCrossHarnessCreds(in)
	for _, k := range CrossHarnessCredEnvVars {
		if _, ok := got[k]; ok {
			t.Fatalf("expected %s stripped from cross-harness env, got %+v", k, got)
		}
	}
	if got["YOKE_SPEC_REF"] != "spec:worker@abc" || got["SAFE_VAR"] != "keep" {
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

	type peerCredResult struct {
		cred PeerCred
		ok   bool
		err  error
	}
	credCh := make(chan peerCredResult, 1)
	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		conn, aerr := ln.Accept()
		if aerr != nil {
			credCh <- peerCredResult{err: aerr}
			return
		}
		defer conn.Close()
		cred, ok := ReadUnixPeerCred(conn)
		credCh <- peerCredResult{cred: cred, ok: ok}
	}()
	defer func() {
		_ = ln.Close()
		acceptWG.Wait()
	}()

	cliConn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	res := <-credCh
	if res.err != nil {
		t.Fatalf("unix socket accept failed: %v", res.err)
	}
	if !res.ok || !res.cred.Valid || res.cred.PID != os.Getpid() || int(res.cred.UID) != os.Getuid() {
		t.Fatalf("unexpected SO_PEERCRED: %+v ok=%v (want pid=%d uid=%d)", res.cred, res.ok, os.Getpid(), os.Getuid())
	}

	// 2. Primary ancestry test: parent sh spawns grandchild sleep with EMPTY env (no marker!).
	//    PID ancestry MUST still detect grandchild even without any env marker!
	//    Synchronize explicitly via an inherited readiness pipe (fd 3): the grandchild runs
	//    `env -i` first, writes its own PID to fd 3, closes fd 3, and execs sleep. Both parent
	//    and grandchild close fd 3 so io.ReadAll returns deterministically with zero sleeps,
	//    zero polling, and zero partial-write races.
	shBin, err := exec.LookPath("sh")
	if err != nil {
		t.Fatalf("locate sh: %v", err)
	}
	envBin, err := exec.LookPath("env")
	if err != nil {
		t.Fatalf("locate env: %v", err)
	}
	sleepBin, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatalf("locate sleep: %v", err)
	}

	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatalf("create grandchild ready pipe: %v", err)
	}
	defer readyR.Close()

	cmd := exec.Command(
		shBin, "-c",
		`"$1" -i "$2" -c 'printf "%s\n" "$$" >&3; exec 3>&-; "$1" 300' _ "$3" & exec 3>&-; wait`,
		"_", envBin, shBin, sleepBin,
	)
	cmd.ExtraFiles = []*os.File{readyW}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = readyW.Close()
		t.Fatal(err)
	}
	_ = readyW.Close()
	defer func() {
		// Kill the entire process group so neither parent sh nor grandchild sleep leaks.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	}()

	RegisterPID(cmd.Process.Pid, "agt-lineage")
	defer UnregisterPID(cmd.Process.Pid)

	rawPID, err := io.ReadAll(readyR)
	if err != nil {
		t.Fatalf("read grandchild PID from ready pipe: %v", err)
	}
	gcPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || gcPID <= 0 {
		t.Fatalf("invalid grandchild PID from ready pipe %q: %v", string(rawPID), err)
	}
	if rawEnv, rerr := os.ReadFile(fmt.Sprintf("/proc/%d/environ", gcPID)); rerr != nil {
		t.Fatalf("read /proc/%d/environ: %v", gcPID, rerr)
	} else if strings.Contains(string(rawEnv), EnvAgentProcess) || strings.Contains(string(rawEnv), EnvAgentToken) {
		t.Fatalf("expected env -i grandchild %d to have no agent marker env vars, got %q", gcPID, string(rawEnv))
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

	// 4. Secondary /proc/<pid>/environ marker test (untracked PID carrying YOKE_AGENT_TOKEN).
	tok := GenerateToken()
	RegisterToken(tok, "agt-env-only")
	defer UnregisterToken(tok)
	envReadyR, envReadyW, err := os.Pipe()
	if err != nil {
		t.Fatalf("create env child ready pipe: %v", err)
	}
	defer envReadyR.Close()
	envCmd := exec.Command(
		shBin, "-c",
		`printf ready >&3; exec 3>&-; "$1" 300`,
		"_", sleepBin,
	)
	envCmd.ExtraFiles = []*os.File{envReadyW}
	envCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	envCmd.Env = []string{"PATH=/usr/bin:/bin", EnvAgentProcess + "=1", EnvAgentToken + "=" + tok}
	if err := envCmd.Start(); err != nil {
		_ = envReadyW.Close()
		t.Fatal(err)
	}
	_ = envReadyW.Close()
	defer func() {
		_ = syscall.Kill(-envCmd.Process.Pid, syscall.SIGKILL)
		_ = envCmd.Wait()
	}()
	readyMsg, err := io.ReadAll(envReadyR)
	if err != nil {
		t.Fatalf("read env child ready pipe: %v", err)
	}
	if string(readyMsg) != "ready" {
		t.Fatalf("unexpected env child ready payload: %q", string(readyMsg))
	}
	if aid, rsn, ok := IsAgentProcess(envCmd.Process.Pid, nil); !ok || aid != "agt-env-only" || rsn != "proc_environ_token" {
		t.Fatalf("proc environ token check failed: aid=%q rsn=%q ok=%v", aid, rsn, ok)
	}

	// 5. Normal user process (our own test PID, not registered, no marker) -> NOT an agent.
	if _, _, ok := IsAgentProcess(os.Getpid(), nil); ok {
		t.Fatal("expected current non-agent process not to be flagged as agent")
	}
}
