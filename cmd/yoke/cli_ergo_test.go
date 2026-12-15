package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tchoi2/yoke/internal/api"
	"github.com/tchoi2/yoke/internal/orchestrator"
	"github.com/tchoi2/yoke/internal/sessionmanager"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/workspace"
)

func captureStdoutStderr(t *testing.T, fn func() error) (string, string, error) {
	t.Helper()
	origOut, origErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = wOut
	os.Stderr = wErr
	outCh := make(chan string, 1)
	errCh := make(chan string, 1)
	go func() {
		var b bytes.Buffer
		_, _ = io.Copy(&b, rOut)
		outCh <- b.String()
	}()
	go func() {
		var b bytes.Buffer
		_, _ = io.Copy(&b, rErr)
		errCh <- b.String()
	}()
	runErr := fn()
	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout = origOut
	os.Stderr = origErr
	so := <-outCh
	se := <-errCh
	_ = rOut.Close()
	_ = rErr.Close()
	return so, se, runErr
}

func TestCLIAgentErgonomicsVerbsDiffPatchRemoteSpawnAndOpen(t *testing.T) {
	var (
		mu              sync.Mutex
		gotInbox        orchestrator.InboxDeliverRequest
		gotSteer        api.SteerAgentRequest
		gotWake         orchestrator.WakeRequest
		gotSpawn        api.CreateAgentRequest
		gotDiffPatch    string
		gotInterrupted  bool
		gotHoldAcq      orchestrator.AcquireHoldRequest
		gotHoldHB       api.HeartbeatAgentHoldRequest
		gotHoldRel      api.ReleaseAgentHoldRequest
		getByNameCalls  int
		getByCanonCalls int
	)

	workDir := t.TempDir()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents":
			_ = json.NewDecoder(r.Body).Decode(&gotSpawn)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.SpawnManagedAgentResponse{
				AgentDetail: store.AgentDetail{
					Agent: store.Agent{ID: "agt_rem1", Name: gotSpawn.Name, Harness: "yoke-native", State: store.AgentStateSleeping},
					Mount: &store.WorkspaceMount{IsolationLevel: "I3", WorkspaceID: "ws_agt_rem1"},
					Environment: &store.Environment{
						Kind:       store.EnvKindRemoteSandbox,
						DriverName: gotSpawn.Driver,
						RepoRef:    "0123456789abcdef0123456789abcdef01234567",
					},
				},
				DirtyCheckoutNotice: "local checkout has uncommitted changes; only committed HEAD (0123456789ab) goes remote",
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/my-worker":
			getByNameCalls++
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "agt_w1", Name: "my-worker", Harness: "yoke-native", State: store.AgentStateIdleWarm},
				Tasks: []store.Task{{ID: "tsk_old", Status: store.TaskStatusCompleted, Outcome: "completed", CompletedAt: "2026-12-13T01:00:00Z", Report: "old"}},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/agt_w1":
			getByCanonCalls++
			_ = json.NewEncoder(w).Encode(store.AgentDetail{
				Agent: store.Agent{ID: "agt_w1", Name: "my-worker", Harness: "yoke-native", State: store.AgentStateIdleWarm},
				Tasks: []store.Task{
					{ID: "tsk_new", Status: store.TaskStatusCompleted, Outcome: "completed", CompletedAt: "2026-12-13T02:00:00Z", Report: "NEW_TURN_REPORT"},
					{ID: "tsk_old", Status: store.TaskStatusCompleted, Outcome: "completed", CompletedAt: "2026-12-13T01:00:00Z", Report: "old"},
				},
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/my-worker/inbox":
			_ = json.NewDecoder(r.Body).Decode(&gotInbox)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(orchestrator.InboxDeliverResult{AgentID: "agt_w1", InboxItemID: 42, TaskID: "tsk_new", Mode: "follow_up", EffectiveMode: "follow_up"})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/my-worker/steer":
			_ = json.NewDecoder(r.Body).Decode(&gotSteer)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(orchestrator.InboxDeliverResult{InboxItemID: 43, Mode: "steer", EffectiveMode: "steer", DeliveredMidTurn: true})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/my-worker/wake":
			_ = json.NewDecoder(r.Body).Decode(&gotWake)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(orchestrator.WakeResult{InboxItemID: 44, AgentID: "agt_w1", WakeMode: gotWake.WakeMode, Status: "accepted"})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/my-worker/interrupt":
			gotInterrupted = true
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "interrupted", "agent_id": "agt_w1"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/my-worker/logs":
			_ = json.NewEncoder(w).Encode(api.AgentLogsResponse{
				AgentID: "agt_w1", Name: "my-worker", State: store.AgentStateIdleWarm, Harness: "yoke-native",
				Tasks:    []store.Task{{ID: "tsk_new", Prompt: "say hi", Status: store.TaskStatusCompleted, Outcome: "completed", Report: "hello there"}},
				Events:   []store.AgentEvent{{ID: 1, AgentID: "agt_w1", Kind: "hold", Summary: "held by user from T1 to T2", CreatedAt: "2026-12-13T02:00:00Z"}},
				Messages: []api.AgentLogMessage{{ID: 1, Role: "assistant", Text: "hello there", CreatedAt: "2026-12-13T02:00:00Z"}},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/agents/my-worker/diff":
			gotDiffPatch = r.URL.Query().Get("patch")
			_ = json.NewEncoder(w).Encode(workspace.DiffReport{
				WorkspaceID: "ws_w1", BaseSnapshotID: "snap_0", CandidateSnapshotID: "snap_1",
				Changes: []workspace.FileChange{{Action: "modify", Path: "hello.go"}},
				Patch:   "diff --git a/hello.go b/hello.go\n+fmt.Println(\"hi\")\n",
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/cc-agent/hold":
			_ = json.NewDecoder(r.Body).Decode(&gotHoldAcq)
			_ = json.NewEncoder(w).Encode(orchestrator.AcquireHoldResult{
				AgentHold: store.AgentHold{
					AgentID: "agt_cc1", HoldID: "hld_cli_1", WrapperPID: gotHoldAcq.WrapperPID,
					NativeSessionID: "cc_sess_abc", WorkDir: workDir, TTLSeconds: gotHoldAcq.TTLSeconds,
				},
				Resume: true,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_cc1/hold/heartbeat":
			_ = json.NewDecoder(r.Body).Decode(&gotHoldHB)
			_ = json.NewEncoder(w).Encode(store.AgentHold{AgentID: "agt_cc1", HoldID: gotHoldHB.HoldID, ChildPID: gotHoldHB.ChildPID})

		case r.Method == http.MethodDelete && r.URL.Path == "/v1/agents/agt_cc1/hold":
			_ = json.NewDecoder(r.Body).Decode(&gotHoldRel)
			_ = json.NewEncoder(w).Encode(store.AgentHold{AgentID: "agt_cc1", HoldID: gotHoldRel.HoldID})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/status":
			_ = json.NewEncoder(w).Encode(sessionmanager.ManagerStatus{
				ActiveSessions: 1, ModelLimit: 8, APIModelShare: 5, ToolLimit: 16,
				HeldAgents: []sessionmanager.HeldAgentStatus{{
					AgentID: "agt_cc1", AgentName: "cc-agent", State: "held", ChildPID: 9999, HeldAt: "2026-12-13T03:00:00Z",
				}},
			})

		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer ts.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[sandbox]\ndefault_driver = \"staging-drv\"\ndefault_spec = \"remote-worker\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_CONFIG", cfgPath)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")

	// 1. spawn --remote uses [sandbox] default_driver + default_spec + positional prompt + prints dirty notice on stderr.
	so, se, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "spawn", "--remote", "--work-dir", workDir, "implement", "feature", "x"})
	})
	if err != nil {
		t.Fatalf("spawn --remote: %v", err)
	}
	if !gotSpawn.Remote || gotSpawn.Driver != "staging-drv" || gotSpawn.SpecRef != "remote-worker" || gotSpawn.Prompt != "implement feature x" {
		t.Fatalf("unexpected remote spawn req: %+v", gotSpawn)
	}
	if !strings.Contains(se, "uncommitted changes") || !strings.Contains(se, "0123456789ab") {
		t.Fatalf("expected dirty checkout notice on stderr, got stderr=%q stdout=%q", se, so)
	}

	// 2. send --wait resolves target ONCE, requests CreateTask=true, waits specifically for res.TaskID, and prints report.
	so, _, err = captureStdoutStderr(t, func() error {
		return run([]string{"agents", "send", "my-worker", "please", "check", "tests", "--wait", "--timeout", "5s"})
	})
	if err != nil {
		t.Fatalf("send --wait: %v", err)
	}
	if gotInbox.Body != "please check tests" || !gotInbox.CreateTask || !strings.Contains(so, "NEW_TURN_REPORT") {
		t.Fatalf("send --wait mismatch: inbox=%+v stdout=%q", gotInbox, so)
	}
	if getByNameCalls != 0 || getByCanonCalls == 0 {
		t.Fatalf("send --wait should resolve target once via send and poll canonical ID: byName=%d byCanon=%d", getByNameCalls, getByCanonCalls)
	}

	// 3. steer, wake, interrupt, logs, diff --patch.
	if _, _, err := captureStdoutStderr(t, func() error { return run([]string{"agents", "steer", "my-worker", "pivot", "now"}) }); err != nil {
		t.Fatalf("steer: %v", err)
	}
	if gotSteer.Body != "pivot now" {
		t.Fatalf("unexpected steer req: %+v", gotSteer)
	}
	if _, _, err := captureStdoutStderr(t, func() error { return run([]string{"agents", "wake", "my-worker", "--mode", "fresh"}) }); err != nil {
		t.Fatalf("wake: %v", err)
	}
	if gotWake.WakeMode != "fresh" {
		t.Fatalf("unexpected wake req: %+v", gotWake)
	}
	gotWake = orchestrator.WakeRequest{}
	if _, _, err := captureStdoutStderr(t, func() error { return run([]string{"agents", "wake", "my-worker", "--fresh"}) }); err != nil {
		t.Fatalf("wake --fresh: %v", err)
	}
	if gotWake.WakeMode != "fresh" {
		t.Fatalf("unexpected wake --fresh req: %+v", gotWake)
	}
	if _, _, err := captureStdoutStderr(t, func() error { return run([]string{"agents", "interrupt", "my-worker"}) }); err != nil {
		t.Fatalf("interrupt: %v", err)
	}
	if !gotInterrupted {
		t.Fatal("expected interrupt endpoint to be called")
	}
	so, _, err = captureStdoutStderr(t, func() error { return run([]string{"agents", "logs", "my-worker", "--tail", "10"}) })
	if err != nil || !strings.Contains(so, "held by user from T1 to T2") || !strings.Contains(so, "hello there") {
		t.Fatalf("logs output mismatch: err=%v stdout=%q", err, so)
	}
	so, _, err = captureStdoutStderr(t, func() error { return run([]string{"agents", "diff", "my-worker", "--patch"}) })
	if err != nil || gotDiffPatch != "1" || !strings.Contains(so, "+fmt.Println") {
		t.Fatalf("diff --patch mismatch: query=%q err=%v stdout=%q", gotDiffPatch, err, so)
	}

	// 4. status displays held agents cleanly.
	so, _, err = captureStdoutStderr(t, func() error { return run([]string{"status"}) })
	if err != nil || !strings.Contains(so, "Held agents (1):") || !strings.Contains(so, "state=held") {
		t.Fatalf("status output should show held agents, err=%v stdout=%q", err, so)
	}

	// 5. agents open spawns YOKE_CLAUDE_BIN --resume <sid>, heartbeats child_pid, and releases hold on exit!
	stubBin := filepath.Join(tmp, "stub-claude.sh")
	argsFile := filepath.Join(tmp, "claude-args.txt")
	script := "#!/bin/sh\nprintf '%s' \"$*\" > " + argsFile + "\nexit 0\n"
	if err := os.WriteFile(stubBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("YOKE_CLAUDE_BIN", stubBin)
	if err := run([]string{"agents", "open", "cc-agent", "--ttl", "5s"}); err != nil {
		t.Fatalf("agents open: %v", err)
	}
	rawArgs, err := os.ReadFile(argsFile)
	if err != nil || strings.TrimSpace(string(rawArgs)) != "--resume cc_sess_abc" {
		t.Fatalf("expected stub claude called with '--resume cc_sess_abc', got %q err=%v", string(rawArgs), err)
	}
	if gotHoldAcq.WrapperPID <= 0 || gotHoldHB.ChildPID <= 0 || gotHoldRel.HoldID != "hld_cli_1" {
		t.Fatalf("hold lifecycle mismatch: acq=%+v hb=%+v rel=%+v", gotHoldAcq, gotHoldHB, gotHoldRel)
	}
}

func TestCLIAgentsOpenHeartbeatLossAndInitRegistrationFailureStopChild(t *testing.T) {
	tmp := t.TempDir()
	workDir := t.TempDir()

	// Subcase A: initial child_pid registration fails -> kills child and returns non-zero!
	t.Run("init_registration_failure_kills_child", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/cc-a/hold":
				_ = json.NewEncoder(w).Encode(orchestrator.AcquireHoldResult{
					AgentHold: store.AgentHold{AgentID: "agt_cca", HoldID: "hld_a", NativeSessionID: "11111111-2222-3333-4444-555555555555", WorkDir: workDir, TTLSeconds: 2},
					Resume:    true,
				})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_cca/hold/heartbeat":
				http.Error(w, `{"error":"hold lost"}`, http.StatusConflict)
			case r.Method == http.MethodDelete && r.URL.Path == "/v1/agents/agt_cca/hold":
				_ = json.NewEncoder(w).Encode(store.AgentHold{AgentID: "agt_cca"})
			default:
				http.Error(w, "unexpected "+r.URL.Path, http.StatusNotFound)
			}
		}))
		defer ts.Close()

		stubBin := filepath.Join(tmp, "sleep-claude-a.sh")
		if err := os.WriteFile(stubBin, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", tmp)
		t.Setenv("YOKE_HOME", tmp)
		t.Setenv("YOKE_SERVER", ts.URL)
		t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")
		t.Setenv("YOKE_CLAUDE_BIN", stubBin)

		if err := run([]string{"agents", "open", "cc-a", "--ttl", "2s"}); err == nil {
			t.Fatal("expected non-zero error when initial child_pid registration fails")
		}
	})

	// Subcase B: periodic heartbeat gets 404 -> prints loud warning to stderr, stops child, exits non-zero!
	t.Run("periodic_heartbeat_404_warns_and_stops_child", func(t *testing.T) {
		var mu sync.Mutex
		hbCalls := 0
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/cc-b/hold":
				_ = json.NewEncoder(w).Encode(orchestrator.AcquireHoldResult{
					AgentHold: store.AgentHold{AgentID: "agt_ccb", HoldID: "hld_b", NativeSessionID: "11111111-2222-3333-4444-555555555555", WorkDir: workDir, TTLSeconds: 1},
					Resume:    true,
				})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/agt_ccb/hold/heartbeat":
				mu.Lock()
				hbCalls++
				n := hbCalls
				mu.Unlock()
				if n == 1 {
					_ = json.NewEncoder(w).Encode(store.AgentHold{AgentID: "agt_ccb", HoldID: "hld_b"})
					return
				}
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"hold not found"}`))
			default:
				http.Error(w, "unexpected "+r.URL.Path, http.StatusNotFound)
			}
		}))
		defer ts.Close()

		stubBin := filepath.Join(tmp, "sleep-claude-b.sh")
		if err := os.WriteFile(stubBin, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", tmp)
		t.Setenv("YOKE_HOME", tmp)
		t.Setenv("YOKE_SERVER", ts.URL)
		t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")
		t.Setenv("YOKE_CLAUDE_BIN", stubBin)

		_, se, err := captureStdoutStderr(t, func() error {
			return run([]string{"agents", "open", "cc-b", "--ttl", "1s"})
		})
		if err == nil {
			t.Fatal("expected non-zero error when periodic heartbeat returns 404")
		}
		if !strings.Contains(se, "WARNING") || !strings.Contains(se, "lost") {
			t.Fatalf("expected loud warning on stderr when hold lost, got stderr=%q", se)
		}
	})
}

func TestCLITerminalSanitizationForDiffLogsInspectAndJSONRaw(t *testing.T) {
	evilName := "evil\x1b[2Jfile\u009bname.txt"
	evilPatch := "diff --git a/x b/x\n+\x1b[8mHIDDEN_BACKDOOR\x1b[0m\rFAKE_CLEAN_LINE\n+\x1b]52;c;ZWF2aWw=\x07\n"

	// 1. writeAgentDiff escapes C0/C1 control chars (ESC, CR, BEL, 8-bit CSI) while preserving newlines & tabs.
	var diffBuf bytes.Buffer
	writeAgentDiff(&diffBuf, workspace.DiffReport{
		WorkspaceID:         "ws_1",
		BaseSnapshotID:      "snap_0",
		CandidateSnapshotID: "snap_1",
		Changes: []workspace.FileChange{
			{Action: "add", Path: evilName},
		},
		Violations: []workspace.Violation{
			{Policy: "denied_paths", Action: "add", Path: evilName, Detail: "bad \x1b[31mred\x1b[0m"},
		},
		Patch: evilPatch,
	})
	diffOut := diffBuf.String()
	for _, rawCtrl := range []string{"\x1b", "\r", "\x07", "\u009b"} {
		if strings.Contains(diffOut, rawCtrl) {
			t.Fatalf("writeAgentDiff leaked raw control sequence %q in output:\n%q", rawCtrl, diffOut)
		}
	}
	for _, escaped := range []string{`\x1b[8m`, `\r`, `\x1b]52;c;ZWF2aWw=\x07`, `\x1b[2J`, `\x9b`} {
		if !strings.Contains(diffOut, escaped) {
			t.Fatalf("writeAgentDiff missing visible escape %q in output:\n%s", escaped, diffOut)
		}
	}

	// 2. writeAgentLogs escapes ANSI/OSC/CR in task prompts, reports, transcript messages, events, and trajectory payloads.
	var logBuf bytes.Buffer
	writeAgentLogs(&logBuf, api.AgentLogsResponse{
		AgentID: "agt_1",
		Name:    "name\x1b[31m",
		State:   store.AgentStateIdleWarm,
		Harness: "yoke-native",
		Events:  []store.AgentEvent{{ID: 1, Kind: "hold", Summary: "ev \x1b]52;c;abc\x07", CreatedAt: "2026-12-13T00:00:00Z"}},
		Tasks: []store.Task{{
			ID: "tsk_1", Status: store.TaskStatusCompleted, Outcome: "completed", CreatedAt: "2026-12-13T00:00:00Z",
			Prompt: "p\x1b[8m", Report: "rep\r\x1b[2Kclean",
		}},
		Messages:         []api.AgentLogMessage{{ID: 1, Role: "assistant", Text: "msg\x1b[31mred\x07", CreatedAt: "2026-12-13T00:00:00Z"}},
		TrajectoryEvents: []store.TrajectoryEvent{{Seq: 1, Timestamp: "2026-12-13T00:00:00Z", Layer: "harness", Type: "t", PayloadJSON: "{\"x\":\"\x1b[8m\"}"}},
	})
	logOut := logBuf.String()
	for _, rawCtrl := range []string{"\x1b", "\r", "\x07"} {
		if strings.Contains(logOut, rawCtrl) {
			t.Fatalf("writeAgentLogs leaked raw control sequence %q:\n%q", rawCtrl, logOut)
		}
	}
	if !strings.Contains(logOut, `\x1b`) || !strings.Contains(logOut, `\r`) {
		t.Fatalf("writeAgentLogs missing visible escape sequences:\n%s", logOut)
	}

	// 3. writeAgentInspect escapes untrusted fields AND does NOT print HoldID.
	var inspBuf bytes.Buffer
	writeAgentInspect(&inspBuf, store.AgentDetail{
		Agent: store.Agent{
			ID: "agt_1", Name: "bad\x1b[31mname", Charter: "ch\x1b[8m", State: store.AgentStateHeld, Harness: "claude-code",
		},
		Hold:            &store.AgentHold{HoldID: "hld_secret_token", WrapperPID: 100, ChildPID: 200, HeldAt: "T1", HeartbeatAt: "T2", TTLSeconds: 30},
		Environment:     &store.Environment{ID: "env_1", Kind: store.EnvKindRemoteSandbox, State: "error", LastError: "err\x1b[31mboom"},
		WorkLost:        true,
		WorkLostSummary: "lost\x1b]52;c;x\x07",
	})
	inspOut := inspBuf.String()
	if strings.Contains(inspOut, "hld_secret_token") {
		t.Fatalf("writeAgentInspect MUST NOT print HoldID, got:\n%s", inspOut)
	}
	for _, rawCtrl := range []string{"\x1b", "\r", "\x07"} {
		if strings.Contains(inspOut, rawCtrl) {
			t.Fatalf("writeAgentInspect leaked raw control sequence %q:\n%q", rawCtrl, inspOut)
		}
	}

	// 4. --json output preserves raw patch untouched!
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/agents/agt_1/diff" {
			_ = json.NewEncoder(w).Encode(workspace.DiffReport{
				WorkspaceID: "ws_1", BaseSnapshotID: "s0", CandidateSnapshotID: "s1",
				Changes: []workspace.FileChange{{Action: "add", Path: evilName}},
				Patch:   evilPatch,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("YOKE_HOME", tmp)
	t.Setenv("YOKE_SERVER", ts.URL)
	t.Setenv("YOKE_AUTH_TOKEN", "test-cli-token")

	jsonOut, _, err := captureStdoutStderr(t, func() error {
		return run([]string{"agents", "diff", "agt_1", "--patch", "--json"})
	})
	if err != nil {
		t.Fatalf("agents diff --patch --json: %v", err)
	}
	var decoded workspace.DiffReport
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("unmarshal --json output: %v", err)
	}
	if decoded.Patch != evilPatch || len(decoded.Changes) != 1 || decoded.Changes[0].Path != evilName {
		t.Fatalf("--json output must preserve raw fields untouched: got patch=%q changes=%+v", decoded.Patch, decoded.Changes)
	}
}
