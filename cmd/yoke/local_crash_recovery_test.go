//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

var (
	crashTestBinOnce sync.Once
	crashTestYokeBin string
	crashTestCCBin   string
	crashTestBinErr  error
)

func buildCrashTestBinaries(t *testing.T) (yokeBin, fakeClaudeBin string) {
	t.Helper()
	crashTestBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "yoke-sigkill-bins-*")
		if err != nil {
			crashTestBinErr = err
			return
		}
		yb := filepath.Join(dir, "yoke")
		if out, err := exec.Command("go", "build", "-o", yb, ".").CombinedOutput(); err != nil {
			crashTestBinErr = fmt.Errorf("build yoke: %w: %s", err, string(out))
			return
		}
		cb := filepath.Join(dir, "fake-claude")
		if out, err := exec.Command("go", "build", "-o", cb, "../../scripts/fake-claude").CombinedOutput(); err != nil {
			crashTestBinErr = fmt.Errorf("build fake-claude: %w: %s", err, string(out))
			return
		}
		crashTestYokeBin = yb
		crashTestCCBin = cb
	})
	if crashTestBinErr != nil {
		t.Fatalf("%v", crashTestBinErr)
	}
	return crashTestYokeBin, crashTestCCBin
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1:0: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitForDaemonSocket(t *testing.T, cli *api.Client, cmd *exec.Cmd, logs *lockedBuffer, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_, err := cli.Status(ctx)
		cancel()
		if err == nil {
			return
		}
		if cmd.ProcessState != nil {
			t.Fatalf("yoke serve exited early (%v); logs:\n%s", cmd.ProcessState, logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for yoke serve socket; logs:\n%s", logs.String())
}

func TestLocalAgentCrashRecovery_RealSIGKILLMidTurnAndRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real SIGKILL subprocess integration test in -short mode")
	}

	yokeBin, fakeClaudeBin := buildCrashTestBinaries(t)
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	sockDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatalf("mkdir sockDir: %v", err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil {
		t.Fatalf("chmod sockDir: %v", err)
	}
	sockPath := filepath.Join(sockDir, "api.sock")
	ingestSock := filepath.Join(sockDir, "ingest.sock")
	repo := initTestRepo(t)

	cfgPath := filepath.Join(tmp, "config.toml")
	cfgContent := fmt.Sprintf("data_dir = %q\nsocket_path = %q\nlisten_addr = %q\n",
		dataDir, sockPath, freeLoopbackAddr(t))
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}

	startServe := func() (*exec.Cmd, *lockedBuffer) {
		buf := &lockedBuffer{}
		cmd := exec.Command(yokeBin, "serve",
			"--config", cfgPath,
			"--socket", sockPath,
			"--ingest-socket", ingestSock,
			"--listen", freeLoopbackAddr(t),
		)
		cmd.Env = append(os.Environ(),
			"YOKE_CLAUDE_BIN="+fakeClaudeBin,
			// Zone 1 stand-in: the jailed launch needs a broker gateway credential.
			"ANTHROPIC_API_KEY=sk-ant-crash-test-zone1-stub",
			"HOME="+tmp,
		)
		cmd.Stdout = buf
		cmd.Stderr = buf
		if err := cmd.Start(); err != nil {
			t.Fatalf("start yoke serve: %v", err)
		}
		return cmd, buf
	}

	cli := api.NewClient(sockPath)
	ctx := context.Background()

	// --- Daemon 1: start yoke serve, spawn local claude-code managed agent, run Turn 1 writing a file & pausing mid-turn ---
	d1, d1Logs := startServe()
	d1Alive := true
	defer func() {
		if d1Alive && d1.Process != nil {
			_ = d1.Process.Kill()
			_, _ = d1.Process.Wait()
		}
	}()
	waitForDaemonSocket(t, cli, d1, d1Logs, 30*time.Second)

	specRef := "worker"
	if !strings.Contains(d1Logs.String(), "isolation=I2") {
		specRef = "coordinator"
	}
	t.Logf("spawning local managed agent with spec=%q (daemon1 isolation line: %s)", specRef, strings.SplitN(strings.TrimSpace(d1Logs.String()), "\n", 2)[0])

	spawned, err := cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{
		Name:    "sigkill-local",
		SpecRef: specRef,
		Harness: "claude-code",
		WorkDir: repo,
		Prompt:  "WRITE_FILE:turn1_crash.txt INTERRUPT_WAIT",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent: %v\ndaemon1 logs:\n%s", err, d1Logs.String())
	}
	agentID := spawned.Agent.ID
	foundingTaskID := spawned.FoundingTaskID

	// Wait until Turn 1 has written turn1_crash.txt from inside the (bwrap/local) harness AND agent is state=active!
	uncommittedPath := filepath.Join(repo, "turn1_crash.txt")
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, fileErr := os.Stat(uncommittedPath)
		det, derr := cli.GetAgent(ctx, agentID)
		if fileErr == nil && derr == nil && det.Agent.State == store.AgentStateActive {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for active Turn 1 with turn1_crash.txt (fileErr=%v det=%+v derr=%v)\ndaemon1 logs:\n%s",
				fileErr, det, derr, d1Logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Kill Daemon 1 abruptly with REAL SIGKILL (kill -9) mid-turn!
	if err := d1.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL daemon1: %v", err)
	}
	_, _ = d1.Process.Wait()
	d1Alive = false

	// Confirm daemon.db was left with agent in state=active right after SIGKILL!
	checkDS, err := store.OpenDaemonStore(filepath.Join(dataDir, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore after SIGKILL: %v", err)
	}
	wedgedAgt, err := checkDS.GetAgent(agentID)
	_ = checkDS.Close()
	if err != nil || wedgedAgt.State != store.AgentStateActive {
		t.Fatalf("expected agent wedged in active right after SIGKILL, got %+v err=%v", wedgedAgt, err)
	}

	// --- Daemon 2: restart fresh yoke serve against the SAME DataDir / daemon.db / repo ---
	d2, d2Logs := startServe()
	defer func() {
		if d2.Process != nil {
			_ = d2.Process.Signal(syscall.SIGTERM)
			done := make(chan struct{})
			go func() { _, _ = d2.Process.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = d2.Process.Kill()
				<-done
			}
		}
	}()
	waitForDaemonSocket(t, cli, d2, d2Logs, 30*time.Second)

	// Assert 1: Agent reconciles cleanly out of active -> sleeping, Turn 1 marked failed/interrupted, recovery snapshot captured!
	var recDet store.AgentDetail
	recDeadline := time.Now().Add(20 * time.Second)
	for {
		var gerr error
		recDet, gerr = cli.GetAgent(ctx, agentID)
		if gerr == nil && recDet.Agent.State == store.AgentStateSleeping && recDet.Environment != nil && recDet.Environment.LastSnapshotID != "" {
			break
		}
		if time.Now().After(recDeadline) {
			t.Fatalf("timed out waiting for crash recovery on daemon2; last det=%+v err=%v\ndaemon2 logs:\n%s",
				recDet, gerr, d2Logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if recDet.WorkLost {
		t.Fatalf("unexpected work_lost=true on healthy SIGKILL recovery: %q", recDet.WorkLostSummary)
	}
	foundInterruptedT1 := false
	for _, tk := range recDet.Tasks {
		if tk.ID == foundingTaskID && tk.Status == store.TaskStatusFailed && tk.Outcome == "interrupted" && strings.Contains(tk.Report, "daemon_restarted_mid_turn") {
			foundInterruptedT1 = true
			break
		}
	}
	if !foundInterruptedT1 {
		t.Fatalf("expected founding task %q marked failed/interrupted with daemon_restarted_mid_turn, got tasks=%+v", foundingTaskID, recDet.Tasks)
	}

	// Assert 2: `agents diff` IMMEDIATELY after restart (BEFORE running any new turn!) succeeds and shows Turn 1's uncommitted file!
	diffRep, err := cli.DiffAgentWorkspaceWithOptions(ctx, agentID, true)
	if err != nil {
		t.Fatalf("DiffAgentWorkspaceWithOptions immediately after SIGKILL restart: %v\ndaemon2 logs:\n%s", err, d2Logs.String())
	}
	if diffRep.Blocked {
		t.Fatalf("expected unblocked diff after recovery, got %+v", diffRep)
	}
	foundTurn1File := false
	for _, ch := range diffRep.Changes {
		if ch.Path == "turn1_crash.txt" {
			foundTurn1File = true
			break
		}
	}
	if !foundTurn1File || !strings.Contains(diffRep.Patch, "written by fake-claude turn 1") {
		t.Fatalf("expected diff & patch to show turn1_crash.txt, got changes=%+v patch=%q", diffRep.Changes, diffRep.Patch)
	}

	// Assert 3: `agents promote` works against the recovered snapshot!
	promRes, err := cli.PromoteAgentWorkspace(ctx, agentID, api.PromoteAgentRequest{
		TargetRef:     "yoke/sigkill-recovered",
		Format:        workspace.ExportFormatBranch,
		CommitMessage: "promote recovered sigkill turn 1",
	})
	if err != nil || promRes.CommitOID == "" {
		t.Fatalf("PromoteAgentWorkspace after SIGKILL restart: res=%+v err=%v", promRes, err)
	}
	showOut, err := exec.Command("git", "-C", repo, "show", "yoke/sigkill-recovered:turn1_crash.txt").CombinedOutput()
	if err != nil || !strings.Contains(string(showOut), "written by fake-claude turn 1") {
		t.Fatalf("expected promoted branch to contain turn1_crash.txt, got %q err=%v", string(showOut), err)
	}

	// Assert 4: Queued Turn 2 runs and completes cleanly!
	t2Deliv, err := cli.DeliverAgentInbox(ctx, agentID, orchestrator.InboxDeliverRequest{
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "WRITE_FILE:turn2_ok.txt hello turn 2",
		CreateTask: true,
	})
	if err != nil || t2Deliv.TaskID == "" {
		t.Fatalf("DeliverAgentInbox(turn 2): res=%+v err=%v", t2Deliv, err)
	}
	t2Deadline := time.Now().Add(30 * time.Second)
	for {
		det, gerr := cli.GetAgent(ctx, agentID)
		completed := false
		if gerr == nil {
			for _, tk := range det.Tasks {
				if tk.ID == t2Deliv.TaskID && tk.Status == store.TaskStatusCompleted {
					completed = true
					break
				}
			}
		}
		if completed {
			break
		}
		if time.Now().After(t2Deadline) {
			t.Fatalf("timed out waiting for Turn 2 (%s) to complete; det=%+v\ndaemon2 logs:\n%s", t2Deliv.TaskID, det, d2Logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Assert 5: `interrupt` and `wake` work normally on the recovered agent!
	t3Deliv, err := cli.DeliverAgentInbox(ctx, agentID, orchestrator.InboxDeliverRequest{
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "INTERRUPT_WAIT",
		CreateTask: true,
	})
	if err != nil || t3Deliv.TaskID == "" {
		t.Fatalf("DeliverAgentInbox(turn 3): res=%+v err=%v", t3Deliv, err)
	}
	t3ActiveDeadline := time.Now().Add(20 * time.Second)
	for {
		det, gerr := cli.GetAgent(ctx, agentID)
		if gerr == nil && det.Agent.State == store.AgentStateActive {
			break
		}
		if time.Now().After(t3ActiveDeadline) {
			t.Fatalf("timed out waiting for Turn 3 active; det=%+v", det)
		}
		time.Sleep(40 * time.Millisecond)
	}
	if err := cli.InterruptAgent(ctx, agentID, 0); err != nil {
		t.Fatalf("InterruptAgent on recovered agent: %v", err)
	}
	t3DoneDeadline := time.Now().Add(20 * time.Second)
	for {
		det, gerr := cli.GetAgent(ctx, agentID)
		interrupted := false
		if gerr == nil {
			for _, tk := range det.Tasks {
				if tk.ID == t3Deliv.TaskID && tk.Status == store.TaskStatusFailed && tk.Outcome == "interrupted" {
					interrupted = true
					break
				}
			}
		}
		if interrupted {
			break
		}
		if time.Now().After(t3DoneDeadline) {
			t.Fatalf("timed out waiting for Turn 3 interrupted; det=%+v", det)
		}
		time.Sleep(50 * time.Millisecond)
	}

	if _, err := cli.WakeAgent(ctx, agentID, orchestrator.WakeRequest{Body: "wake after interrupt"}); err != nil {
		t.Fatalf("WakeAgent on recovered agent: %v", err)
	}
	wakeDeadline := time.Now().Add(20 * time.Second)
	for {
		det, gerr := cli.GetAgent(ctx, agentID)
		wakeDone := false
		if gerr == nil && det.Agent.State == store.AgentStateIdleWarm {
			for _, tk := range det.Tasks {
				if strings.Contains(tk.Prompt, "wake after interrupt") && tk.Status == store.TaskStatusCompleted {
					wakeDone = true
					break
				}
			}
		}
		if wakeDone {
			break
		}
		if time.Now().After(wakeDeadline) {
			t.Fatalf("timed out waiting for Wake turn to finish; det=%+v\ndaemon2 logs:\n%s", det, d2Logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestLocalAgentCrashRecovery_RealSIGKILL_YokeNativeQueuedTurnAutoRuns reproduces the exact
// live yoke-native crash scenario where the dead daemon held a harness-prefixed headless lease
// ("yoke-native:ses_<id>") while Turn 2 was mid-turn and Turn 3 was already queued.
// After real SIGKILL + restart, the stale daemon-epoch lease MUST be reaped automatically and
// queued Turn 3 MUST run and complete with ZERO manual wake and ZERO blocked(launch_failed).
func TestLocalAgentCrashRecovery_RealSIGKILL_YokeNativeQueuedTurnAutoRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real SIGKILL yoke-native subprocess integration test in -short mode")
	}

	yokeBin, _ := buildCrashTestBinaries(t)
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	sockDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "api.sock")
	ingestSock := filepath.Join(sockDir, "ingest.sock")
	repo := initTestRepo(t)

	// In-test OpenAI-compatible streaming fake model driving yoke-native tool calls.
	var (
		t2BlockingOnce sync.Once
		t2BlockingCh   = make(chan struct{})
		releaseT2      = make(chan struct{})
	)
	defer close(releaseT2)

	writeSSEText := func(w http.ResponseWriter, text string) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		c1, _ := json.Marshal(map[string]any{
			"id": "cmpl-1", "object": "chat.completion.chunk", "model": "proof",
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": text}, "finish_reason": nil}},
		})
		c2, _ := json.Marshal(map[string]any{
			"id": "cmpl-1", "object": "chat.completion.chunk", "model": "proof",
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
			"usage":   map[string]int{"prompt_tokens": 10, "completion_tokens": 5},
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", c1, c2)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	writeSSEWriteTool := func(w http.ResponseWriter, callID, relPath, content string) {
		argsBytes, _ := json.Marshal(map[string]string{"path": relPath, "content": content})
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		c1, _ := json.Marshal(map[string]any{
			"id": "cmpl-tc", "object": "chat.completion.chunk", "model": "proof",
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"index": 0,
						"id":    callID,
						"type":  "function",
						"function": map[string]string{
							"name":      "write",
							"arguments": string(argsBytes),
						},
					}},
				},
				"finish_reason": nil,
			}},
		})
		c2, _ := json.Marshal(map[string]any{
			"id": "cmpl-tc", "object": "chat.completion.chunk", "model": "proof",
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
			"usage":   map[string]int{"prompt_tokens": 10, "completion_tokens": 8},
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", c1, c2)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}

	var (
		modelMu   sync.Mutex
		stepByTag = make(map[string]int)
	)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "list",
			"data":   []map[string]any{{"id": "proof", "object": "model", "context_window": 131072}},
		})
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		body := string(raw)
		tag := "T1"
		switch {
		case strings.Contains(body, "T3_QUEUED_PROMPT"):
			tag = "T3"
		case strings.Contains(body, "T2_CRASH_PROMPT"):
			tag = "T2"
		}
		modelMu.Lock()
		step := stepByTag[tag]
		stepByTag[tag] = step + 1
		modelMu.Unlock()

		switch tag {
		case "T1":
			if step == 0 {
				writeSSEWriteTool(w, "call_t1", "base.txt", "base\n")
			} else {
				writeSSEText(w, "T1 done")
			}
		case "T2":
			if step == 0 {
				writeSSEWriteTool(w, "call_t2", "a.txt", "alpha\n")
			} else {
				// Pause mid-turn after a.txt has been written on disk!
				t2BlockingOnce.Do(func() { close(t2BlockingCh) })
				select {
				case <-r.Context().Done():
				case <-releaseT2:
				}
			}
		case "T3":
			if step == 0 {
				writeSSEWriteTool(w, "call_t3", "c.txt", "gamma\n")
			} else {
				writeSSEText(w, "T3 done")
			}
		}
	})
	modelSrv := httptest.NewServer(mux)
	defer modelSrv.Close()

	// Write a custom spec allowing yoke-native with write tool and default model local/proof.
	specsDir := filepath.Join(dataDir, "specs")
	if err := os.MkdirAll(specsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	specTOML := `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "crashproof-native"
description = "Local yoke-native crash recovery proof worker"

[execution]
harnesses = ["yoke-native"]
default_model = "local/proof"
min_isolation = "I1"
may_spawn = false

[payload]
instructions = "Execute requested file writes."
permission_mode = "acceptEdits"

[payload.tools]
allow = ["read", "write", "edit", "bash", "grep", "glob"]
`
	if err := os.WriteFile(filepath.Join(specsDir, "crashproof-native.toml"), []byte(specTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmp, "config.toml")
	cfgContent := fmt.Sprintf("data_dir = %q\nspecs_dir = %q\nsocket_path = %q\nlisten_addr = %q\nmodel = \"local/proof\"\nlocal_base_url = %q\nallow_untracked_cost = true\n",
		dataDir, specsDir, sockPath, freeLoopbackAddr(t), modelSrv.URL+"/v1")
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatal(err)
	}

	startServe := func() (*exec.Cmd, *lockedBuffer) {
		buf := &lockedBuffer{}
		cmd := exec.Command(yokeBin, "serve",
			"--config", cfgPath,
			"--socket", sockPath,
			"--ingest-socket", ingestSock,
			"--listen", freeLoopbackAddr(t),
		)
		cmd.Env = append(os.Environ(), "HOME="+tmp)
		cmd.Stdout = buf
		cmd.Stderr = buf
		if err := cmd.Start(); err != nil {
			t.Fatalf("start yoke serve: %v", err)
		}
		return cmd, buf
	}

	cli := api.NewClient(sockPath)
	ctx := context.Background()

	// --- Daemon 1: complete Turn 1, start Turn 2 (writes a.txt then blocks), queue Turn 3, SIGKILL ---
	d1, d1Logs := startServe()
	d1Alive := true
	defer func() {
		if d1Alive && d1.Process != nil {
			_ = d1.Process.Kill()
			_, _ = d1.Process.Wait()
		}
	}()
	waitForDaemonSocket(t, cli, d1, d1Logs, 30*time.Second)

	spawned, err := cli.SpawnManagedAgent(ctx, api.CreateAgentRequest{
		Name:    "sigkill-native",
		SpecRef: "crashproof-native",
		Harness: "yoke-native",
		WorkDir: repo,
		Prompt:  "T1_BASE_PROMPT",
	})
	if err != nil {
		t.Fatalf("SpawnManagedAgent(yoke-native): %v\ndaemon1 logs:\n%s", err, d1Logs.String())
	}
	agentID := spawned.Agent.ID
	t1ID := spawned.FoundingTaskID

	// Wait for Turn 1 to complete (base.txt written, state=idle_warm).
	t1Deadline := time.Now().Add(30 * time.Second)
	for {
		det, gerr := cli.GetAgent(ctx, agentID)
		t1Done := false
		if gerr == nil && det.Agent.State == store.AgentStateIdleWarm {
			for _, tk := range det.Tasks {
				if tk.ID == t1ID && tk.Status == store.TaskStatusCompleted {
					t1Done = true
					break
				}
			}
		}
		if t1Done {
			break
		}
		if time.Now().After(t1Deadline) {
			t.Fatalf("timed out waiting for Turn 1 completion; det=%+v\ndaemon1 logs:\n%s", det, d1Logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Start Turn 2 (writes a.txt then blocks on step 2).
	t2Deliv, err := cli.DeliverAgentInbox(ctx, agentID, orchestrator.InboxDeliverRequest{
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "T2_CRASH_PROMPT",
		CreateTask: true,
	})
	if err != nil || t2Deliv.TaskID == "" {
		t.Fatalf("DeliverAgentInbox(T2): res=%+v err=%v", t2Deliv, err)
	}
	select {
	case <-t2BlockingCh:
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for Turn 2 mid-turn block\ndaemon1 logs:\n%s", d1Logs.String())
	}
	if _, err := os.Stat(filepath.Join(repo, "a.txt")); err != nil {
		t.Fatalf("expected a.txt written before SIGKILL: %v", err)
	}

	// Enqueue Turn 3 BEFORE SIGKILL while Turn 2 is active!
	t3Deliv, err := cli.DeliverAgentInbox(ctx, agentID, orchestrator.InboxDeliverRequest{
		Mode:       "follow_up",
		Urgency:    "immediate",
		Body:       "T3_QUEUED_PROMPT",
		CreateTask: true,
	})
	if err != nil || t3Deliv.TaskID == "" {
		t.Fatalf("DeliverAgentInbox(T3): res=%+v err=%v", t3Deliv, err)
	}

	// Kill Daemon 1 with REAL SIGKILL mid-turn!
	if err := d1.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL daemon1: %v", err)
	}
	_, _ = d1.Process.Wait()
	d1Alive = false

	// Prove the exact yoke-native:ses_<id> headless lease IS present in daemon.db right after SIGKILL!
	checkDS, err := store.OpenDaemonStore(filepath.Join(dataDir, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore after SIGKILL: %v", err)
	}
	wedgedAgt, err := checkDS.GetAgent(agentID)
	if err != nil || wedgedAgt.State != store.AgentStateActive {
		_ = checkDS.Close()
		t.Fatalf("expected agent active right after SIGKILL, got %+v err=%v", wedgedAgt, err)
	}
	nativeLeaseKey := "yoke-native:" + wedgedAgt.ActiveSessionID
	staleLease, leaseErr := checkDS.GetSessionLease(nativeLeaseKey)
	_ = checkDS.Close()
	if leaseErr != nil || staleLease.Mode != "headless" || !strings.HasPrefix(staleLease.HolderID, "orchestrator:") {
		t.Fatalf("expected epoch-tagged headless lease %q after SIGKILL, got lease=%+v err=%v", nativeLeaseKey, staleLease, leaseErr)
	}

	// --- Daemon 2: restart against SAME DataDir / daemon.db / repo ---
	d2, d2Logs := startServe()
	defer func() {
		if d2.Process != nil {
			_ = d2.Process.Signal(syscall.SIGTERM)
			done := make(chan struct{})
			go func() { _, _ = d2.Process.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = d2.Process.Kill()
				<-done
			}
		}
	}()
	waitForDaemonSocket(t, cli, d2, d2Logs, 30*time.Second)

	// Assert: queued Turn 3 MUST auto-run and complete with ZERO manual wake and ZERO blocked(launch_failed)!
	t3Deadline := time.Now().Add(20 * time.Second)
	var finalDet store.AgentDetail
	for {
		var gerr error
		finalDet, gerr = cli.GetAgent(ctx, agentID)
		if gerr == nil {
			if finalDet.Agent.Blocked && finalDet.Agent.BlockedKind == "launch_failed" {
				t.Fatalf("BUG: agent hit blocked(launch_failed) after restart instead of reaping stale yoke-native lease: %+v\ndaemon2 logs:\n%s",
					finalDet.Agent, d2Logs.String())
			}
			t3Completed := false
			for _, tk := range finalDet.Tasks {
				if tk.ID == t3Deliv.TaskID && tk.Status == store.TaskStatusCompleted {
					t3Completed = true
					break
				}
			}
			if t3Completed && finalDet.Agent.State == store.AgentStateIdleWarm {
				break
			}
		}
		if time.Now().After(t3Deadline) {
			t.Fatalf("timed out waiting for queued Turn 3 (%s) to auto-complete; last det=%+v\ndaemon2 logs:\n%s",
				t3Deliv.TaskID, finalDet, d2Logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Verify Turn 2 was marked failed/interrupted with daemon_restarted_mid_turn and ZERO launch_failed tasks exist.
	foundT2Interrupted := false
	for _, tk := range finalDet.Tasks {
		if strings.HasPrefix(tk.ID, "launch_") {
			t.Fatalf("unexpected failed launch task %+v after restart\ndaemon2 logs:\n%s", tk, d2Logs.String())
		}
		if tk.ID == t2Deliv.TaskID && tk.Status == store.TaskStatusFailed && tk.Outcome == "interrupted" && strings.Contains(tk.Report, "daemon_restarted_mid_turn") {
			foundT2Interrupted = true
		}
	}
	if !foundT2Interrupted {
		t.Fatalf("expected Turn 2 (%s) failed/interrupted with daemon_restarted_mid_turn, got tasks=%+v", t2Deliv.TaskID, finalDet.Tasks)
	}

	// Verify `agents diff` shows base.txt, a.txt, AND c.txt and `agents promote` succeeds!
	diffRep, err := cli.DiffAgentWorkspaceWithOptions(ctx, agentID, true)
	if err != nil {
		t.Fatalf("DiffAgentWorkspaceWithOptions: %v", err)
	}
	if diffRep.Blocked {
		t.Fatalf("expected unblocked diff, got %+v", diffRep)
	}
	seenPaths := make(map[string]bool)
	for _, ch := range diffRep.Changes {
		seenPaths[ch.Path] = true
	}
	for _, want := range []string{"base.txt", "a.txt", "c.txt"} {
		if !seenPaths[want] {
			t.Fatalf("expected %q in diff changes, got %+v", want, diffRep.Changes)
		}
	}

	promRes, err := cli.PromoteAgentWorkspace(ctx, agentID, api.PromoteAgentRequest{
		TargetRef:     "yoke/native-sigkill-recovered",
		Format:        workspace.ExportFormatBranch,
		CommitMessage: "promote native crash-recovered workspace",
	})
	if err != nil || promRes.CommitOID == "" {
		t.Fatalf("PromoteAgentWorkspace: res=%+v err=%v", promRes, err)
	}
	for _, want := range []string{"base.txt", "a.txt", "c.txt"} {
		if out, gerr := exec.Command("git", "-C", repo, "show", "yoke/native-sigkill-recovered:"+want).CombinedOutput(); gerr != nil || len(out) == 0 {
			t.Fatalf("expected %q in promoted branch, got out=%q err=%v", want, string(out), gerr)
		}
	}
}

func TestAgentsWakeForceRecoverCLIFlag(t *testing.T) {
	var gotWake orchestrator.WakeRequest
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/agents/stalled-worker/wake" {
			_ = json.NewDecoder(r.Body).Decode(&gotWake)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(orchestrator.WakeResult{
				AgentID:  "agt_stalled_1",
				WakeMode: gotWake.WakeMode,
				Status:   "recovery_scheduled",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_CONFIG", cfgPath)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")

	so, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "wake", "--force-recover", "stalled-worker"})
	})
	if err != nil {
		t.Fatalf("agents wake --force-recover: %v", err)
	}
	if !gotWake.ForceRecover || gotWake.SkipSnapshot {
		t.Fatalf("expected ForceRecover=true SkipSnapshot=false in POST /wake payload, got %+v", gotWake)
	}
	if !strings.Contains(so, "recovery_scheduled") {
		t.Fatalf("expected recovery_scheduled output, got %q", so)
	}

	// --skip-snapshot without --force-recover MUST fail client-side.
	if _, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "wake", "--skip-snapshot", "stalled-worker"})
	}); err == nil || !strings.Contains(err.Error(), "--force-recover") {
		t.Fatalf("expected --skip-snapshot without --force-recover error, got %v", err)
	}

	// --force-recover --skip-snapshot sends both flags cleanly.
	gotWake = orchestrator.WakeRequest{}
	so, _, err = captureStdoutStderr(t, func() error {
		return run([]string{"agents", "wake", "--force-recover", "--skip-snapshot", "stalled-worker"})
	})
	if err != nil {
		t.Fatalf("agents wake --force-recover --skip-snapshot: %v", err)
	}
	if !gotWake.ForceRecover || !gotWake.SkipSnapshot {
		t.Fatalf("expected ForceRecover=true SkipSnapshot=true in POST /wake payload, got %+v", gotWake)
	}
	if !strings.Contains(so, "recovery_scheduled") {
		t.Fatalf("expected recovery_scheduled output, got %q", so)
	}
}
