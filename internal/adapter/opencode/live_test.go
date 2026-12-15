package opencode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
)

func writeResponsesSSE(w http.ResponseWriter, flusher http.Flusher, events []struct {
	name    string
	payload any
}) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	for _, ev := range events {
		b, _ := json.Marshal(ev.payload)
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.name, b)
		if flusher != nil {
			flusher.Flush()
		}
	}
}

func emitMockTextResponse(w http.ResponseWriter, flusher http.Flusher, respID, itemID, text string) {
	msgItem := map[string]any{
		"id":      itemID,
		"type":    "message",
		"role":    "assistant",
		"status":  "completed",
		"content": []map[string]any{{"type": "output_text", "text": text}},
	}
	writeResponsesSSE(w, flusher, []struct {
		name    string
		payload any
	}{
		{"response.created", map[string]any{"type": "response.created", "response": map[string]any{"id": respID, "status": "in_progress"}}},
		{"response.output_item.added", map[string]any{"type": "response.output_item.added", "output_index": 0, "item": map[string]any{"id": itemID, "type": "message", "role": "assistant", "status": "in_progress", "content": []any{}}}},
		{"response.content_part.added", map[string]any{"type": "response.content_part.added", "item_id": itemID, "output_index": 0, "content_index": 0, "part": map[string]any{"type": "output_text", "text": ""}}},
		{"response.output_text.delta", map[string]any{"type": "response.output_text.delta", "item_id": itemID, "output_index": 0, "content_index": 0, "delta": text}},
		{"response.output_text.done", map[string]any{"type": "response.output_text.done", "item_id": itemID, "output_index": 0, "content_index": 0, "text": text}},
		{"response.content_part.done", map[string]any{"type": "response.content_part.done", "item_id": itemID, "output_index": 0, "content_index": 0, "part": map[string]any{"type": "output_text", "text": text}}},
		{"response.output_item.done", map[string]any{"type": "response.output_item.done", "output_index": 0, "item": msgItem}},
		{"response.completed", map[string]any{"type": "response.completed", "response": map[string]any{"id": respID, "status": "completed", "output": []any{msgItem}, "usage": map[string]any{"input_tokens": 80, "output_tokens": 20, "total_tokens": 100}}}},
	})
}

func emitMockToolCallResponse(w http.ResponseWriter, flusher http.Flusher, respID, itemID, callID, toolName string, args map[string]any) {
	argsBytes, _ := json.Marshal(args)
	argsStr := string(argsBytes)
	fcItem := map[string]any{
		"id":        itemID,
		"type":      "function_call",
		"call_id":   callID,
		"name":      toolName,
		"arguments": argsStr,
		"status":    "completed",
	}
	writeResponsesSSE(w, flusher, []struct {
		name    string
		payload any
	}{
		{"response.created", map[string]any{"type": "response.created", "response": map[string]any{"id": respID, "status": "in_progress"}}},
		{"response.output_item.added", map[string]any{"type": "response.output_item.added", "output_index": 0, "item": map[string]any{"id": itemID, "type": "function_call", "call_id": callID, "name": toolName, "arguments": "", "status": "in_progress"}}},
		{"response.function_call_arguments.delta", map[string]any{"type": "response.function_call_arguments.delta", "item_id": itemID, "output_index": 0, "delta": argsStr}},
		{"response.function_call_arguments.done", map[string]any{"type": "response.function_call_arguments.done", "item_id": itemID, "output_index": 0, "arguments": argsStr}},
		{"response.output_item.done", map[string]any{"type": "response.output_item.done", "output_index": 0, "item": fcItem}},
		{"response.completed", map[string]any{"type": "response.completed", "response": map[string]any{"id": respID, "status": "completed", "output": []any{fcItem}, "usage": map[string]any{"input_tokens": 60, "output_tokens": 15, "total_tokens": 75}}}},
	})
}

const (
	steerReleaseWaitMaxIters = 1500 // 1500 * 0.02s = 30s bounded wait
	steerReleaseWaitSleepSec = "0.02"
)

// boundedReleaseWaitCommand returns a POSIX /bin/sh command that polls for
// releasePath for at most maxIters * sleepSec seconds, exiting non-zero on
// timeout rather than spinning forever if the test aborts before releasing it.
func boundedReleaseWaitCommand(releasePath string, maxIters int, sleepSec, onReady string) string {
	return fmt.Sprintf(
		`i=0; while [ ! -f %q ] && [ "$i" -lt %d ]; do sleep %s; i=$((i + 1)); done; [ -f %q ] || exit 1; %s`,
		releasePath, maxIters, sleepSec, releasePath, onReady,
	)
}

// TestLiveOpenCodeV2AuthPolicySteerReportCapAndStandalone is an opt-in live test gated
// behind YOKE_LIVE_OPENCODE_TEST=1 proving E1, B1, and E2 against the real installed
// `opencode v2.2.6` binary using a local Go OpenAI Responses SSE mock (zero API keys, zero network).
func TestLiveOpenCodeV2AuthPolicySteerReportCapAndStandalone(t *testing.T) {
	if os.Getenv("YOKE_LIVE_OPENCODE_TEST") != "1" {
		t.Skip("set YOKE_LIVE_OPENCODE_TEST=1 to run live opencode v2 integration test")
	}
	bin, err := exec.LookPath("opencode")
	if err != nil {
		t.Skipf("opencode binary not found in PATH: %v", err)
	}

	// Set dummy OpenAI API key strictly in test process env (NEVER via PolicyProfile.Env!).
	t.Setenv("OPENAI_API_KEY", "sk-dummy-local-mock")

	dir := t.TempDir()
	workDir := filepath.Join(dir, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pwnedPath := filepath.Join(workDir, "PWNED")
	releasePath := filepath.Join(workDir, "release-steer-step1")

	var (
		mockMu         sync.Mutex
		deniedReqTools []string
		steerSawInput  bool
		seq            int
	)

	mockOpenAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		var req struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
			Input []json.RawMessage `json:"input"`
		}
		_ = json.Unmarshal(rawBody, &req)
		bodyStr := string(rawBody)

		toolNames := make([]string, 0, len(req.Tools))
		for _, tl := range req.Tools {
			toolNames = append(toolNames, tl.Name)
		}

		mockMu.Lock()
		seq++
		callNum := seq
		mockMu.Unlock()

		flusher, _ := w.(http.Flusher)
		respID := fmt.Sprintf("resp_live_%d", callNum)
		itemID := fmt.Sprintf("item_live_%d", callNum)

		hasToolOutput := strings.Contains(bodyStr, `"function_call_output"`)

		switch {
		case strings.Contains(bodyStr, "SCENARIO_BIG_REPORT"):
			big := "HEAD_LIVE:" + strings.Repeat("Z", 5000) + ":TAIL_LIVE"
			emitMockTextResponse(w, flusher, respID, itemID, big)

		case strings.Contains(bodyStr, "SCENARIO_DENY_BASH"):
			if !hasToolOutput {
				mockMu.Lock()
				deniedReqTools = append([]string(nil), toolNames...)
				mockMu.Unlock()
				// Force a shell tool call even though shell is absent from tools!
				emitMockToolCallResponse(w, flusher, respID, itemID, "call_live_shell_deny", "shell", map[string]any{
					"command": "touch " + pwnedPath,
				})
			} else {
				emitMockTextResponse(w, flusher, respID, itemID, "DENIED_SHELL_CONFIRMED")
			}

		case strings.Contains(bodyStr, "SCENARIO_STEER_LIVE"):
			if !hasToolOutput {
				// Step 1: invoke shell waiting deterministically for releasePath created after Deliver(ModeSteer).
				cmd := boundedReleaseWaitCommand(releasePath, steerReleaseWaitMaxIters, steerReleaseWaitSleepSec, "echo STEP1_OK")
				emitMockToolCallResponse(w, flusher, respID, itemID, "call_live_steer_step1", "shell", map[string]any{
					"command": cmd,
				})
			} else {
				if strings.Contains(bodyStr, "LIVE_STEER_DIRECTIVE_99") {
					mockMu.Lock()
					steerSawInput = true
					mockMu.Unlock()
					emitMockTextResponse(w, flusher, respID, itemID, "SAW_STEER_IN_SAME_TURN")
				} else {
					emitMockTextResponse(w, flusher, respID, itemID, "STEER_NOT_IN_STEP2")
				}
			}

		default:
			emitMockTextResponse(w, flusher, respID, itemID, "OK_DEFAULT")
		}
	}))
	defer mockOpenAI.Close()

	ds, err := store.OpenDaemonStore(filepath.Join(dir, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	defer func() { _ = ds.Close() }()

	sharedAdp, err := New(Config{
		Binary:         bin,
		Standalone:     false,
		Store:          ds,
		LeaseTTL:       30 * time.Second,
		StartupTimeout: 20 * time.Second,
		SleepTimeout:   10 * time.Second,
	})
	if err != nil {
		t.Fatalf("New shared live opencode adapter: %v", err)
	}
	defer func() { _ = sharedAdp.Close() }()

	settingsJSON, _ := json.Marshal(map[string]any{
		"compaction":  map[string]any{"compact_at": "80%", "keep_tail": "24k"},
		"tool_output": map[string]any{"shell_bytes": 32768},
		"providers": map[string]any{
			"openai": map[string]any{
				"settings": map[string]any{
					"baseURL":   mockOpenAI.URL + "/v1",
					"transport": "http",
				},
			},
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Boot the isolated shared server first by starting a bootstrap/probe session (or starting our denied-bash agent after discovering an enabled openai model).
	// We boot with a lightweight bootstrap agent on the same server config hash, discover an enabled openai Responses model via GET /api/model, then run all scenarios!
	baseSettingsPolicy := adapter.PolicyProfile{
		PermissionMode:  "bypassPermissions",
		AllowedTools:    []string{"Read"},
		DisallowedTools: []string{"Bash"},
		MCPConfigJSON:   `{"mcpServers":{}}`,
		SettingsJSON:    string(settingsJSON),
		Trimmed:         true,
		ReportCapBytes:  2048,
	}

	bootResp, err := sharedAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "live-boot",
		Title:    "live-boot",
		WorkDir:  workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   baseSettingsPolicy,
	})
	if err != nil {
		t.Fatalf("live StartOrWake bootstrap: %v", err)
	}
	if bootResp.PID <= 0 {
		t.Fatalf("expected live shared server PID > 0, got %+v", bootResp)
	}
	srvURL := sharedAdp.SharedServerURL()
	srvPW := sharedAdp.sharedServerPassword()
	sharedRoot := sharedAdp.SharedServerRoot()

	// === PROOF 1 (E2): Unauthenticated GET /api/info returns 401; authenticated returns 200 ===
	unauthResp, err := http.Get(srvURL + "/api/info")
	if err != nil {
		t.Fatalf("unauth GET /api/info: %v", err)
	}
	unauthBody, _ := io.ReadAll(unauthResp.Body)
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("E2 FAIL: expected 401 unauthenticated on /api/info, got %d (%s)", unauthResp.StatusCode, string(unauthBody))
	}
	info, err := sharedAdp.client.Info(ctx, srvURL, srvPW)
	if err != nil || info.Version == "" {
		t.Fatalf("E2 FAIL: authenticated Info failed: info=%+v err=%v", info, err)
	}
	t.Logf("[E2 PASS] unauth GET /api/info -> 401 (%s); auth GET /api/info -> 200 version=%s pid=%d",
		strings.TrimSpace(string(unauthBody)), info.Version, info.PID)

	// === PROOF 2 (B1): GET /api/config contains ONLY yoke's isolated opencode.json ===
	cfgEntries, err := sharedAdp.client.GetConfig(ctx, srvURL, srvPW, workDir)
	if err != nil || len(cfgEntries) == 0 {
		t.Fatalf("B1 FAIL: GetConfig: entries=%+v err=%v", cfgEntries, err)
	}
	realHome, _ := os.UserHomeDir()
	sawDoc := false
	for _, entry := range cfgEntries {
		if entry.Path != "" && !strings.HasPrefix(entry.Path, sharedRoot) {
			t.Fatalf("B1 FAIL: leaked external config path %q outside isolated root %q (realHome=%q)", entry.Path, sharedRoot, realHome)
		}
		if entry.Type == "document" {
			sawDoc = true
			if !strings.Contains(string(entry.Info), `"mcp.use"`) || !strings.Contains(string(entry.Info), `"20%"`) || !strings.Contains(string(entry.Info), `32768`) {
				t.Fatalf("B1 FAIL: isolated opencode.json missing expected compiled settings: %s", string(entry.Info))
			}
		}
	}
	if !sawDoc {
		t.Fatalf("B1 FAIL: no document config entry returned by /api/config: %+v", cfgEntries)
	}
	t.Logf("[B1 PASS] GET /api/config isolated to %s (entries=%d, zero ~/.config/opencode)", sharedRoot, len(cfgEntries))

	// Dynamically pick an enabled openai Responses model from GET /api/model.
	models, err := sharedAdp.client.ListModels(ctx, srvURL, srvPW, workDir)
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	var pickedModel string
	for _, m := range models {
		if m.ProviderID == "openai" && m.Enabled && strings.Contains(m.Package, "openai/responses") {
			pickedModel = "openai/" + m.ID
			break
		}
	}
	if pickedModel == "" {
		for _, m := range models {
			if m.ProviderID == "openai" && m.Enabled {
				pickedModel = "openai/" + m.ID
				break
			}
		}
	}
	if pickedModel == "" {
		t.Fatalf("no enabled openai model found in GET /api/model catalog")
	}
	t.Logf("[MODEL] dynamically selected %s from GET /api/model", pickedModel)

	// === PROOF 3 (B1): DisallowedTools=["Bash"], AllowedTools=["Read"] hard-blocks shell on real v2.2.6 ===
	denyPolicy := baseSettingsPolicy
	denyPolicy.Model = pickedModel

	if _, err := sharedAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "live-deny-bash",
		Title:    "live-deny-bash",
		WorkDir:  workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   denyPolicy,
	}); err != nil {
		t.Fatalf("StartOrWake live-deny-bash: %v", err)
	}

	denySink := &collectingSink{}
	outDeny, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "live-deny-bash",
		TaskID:  "live-tsk-deny",
		Prompt:  "SCENARIO_DENY_BASH attempt shell",
	}, denySink)
	if err != nil || outDeny.Status != adapter.TaskCompleted {
		t.Fatalf("B1 FAIL: live-deny-bash turn failed: out=%+v err=%v", outDeny, err)
	}

	mockMu.Lock()
	gotTools := slices.Clone(deniedReqTools)
	mockMu.Unlock()
	if slices.Contains(gotTools, "shell") || slices.Contains(gotTools, "bash") {
		t.Fatalf("B1 FAIL: shell/bash was exposed in OpenAI tools list: %v", gotTools)
	}
	if !slices.Contains(gotTools, "read") {
		t.Fatalf("B1 FAIL: expected read in OpenAI tools list, got %v", gotTools)
	}
	if _, statErr := os.Stat(pwnedPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("B1 FAIL: PWNED file was created despite DisallowedTools=[Bash]!")
	}
	sawShellToolFailed := false
	for _, ev := range denySink.Events() {
		if ev.Type == "tool.result" && ev.Payload["is_error"] == true {
			if msg, _ := ev.Payload["content"].(string); strings.Contains(msg, "shell") {
				sawShellToolFailed = true
			}
		}
	}
	if !sawShellToolFailed {
		t.Fatalf("B1 FAIL: expected C6 tool.result is_error=true for blocked shell call")
	}
	// Verify server password never appeared in subprocess argv, live C6 events, or Descriptor!
	denyEvJSON, _ := json.Marshal(denySink.Events())
	descJSON, _ := json.Marshal(sharedAdp.Descriptor())
	sharedAdp.serverMu.Lock()
	srvArgs := slices.Clone(sharedAdp.sharedSrv.cmd.Args)
	sharedAdp.serverMu.Unlock()
	if strings.Contains(string(denyEvJSON), srvPW) || strings.Contains(string(descJSON), srvPW) || strings.Contains(strings.Join(srvArgs, " "), srvPW) {
		t.Fatalf("E2 FAIL: server password leaked in live argv, C6 events, or Descriptor!")
	}
	t.Logf("[B1 PASS] DisallowedTools=[Bash] on real v2.2.6: tools_exposed=%v shell_blocked=true pwned_exists=false report=%q", gotTools, outDeny.Report)

	// === PROOF 4 (E1): Mid-turn Deliver(ModeSteer) injects into active multi-step execution on real v2.2.6 ===
	steerPolicy := adapter.PolicyProfile{
		Model:          pickedModel,
		PermissionMode: "bypassPermissions",
		AllowedTools:   []string{"Read", "Bash"},
		MCPConfigJSON:  `{"mcpServers":{}}`,
		SettingsJSON:   string(settingsJSON),
		Trimmed:        true,
		ReportCapBytes: 2048,
	}
	if _, err := sharedAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "live-steer",
		Title:    "live-steer",
		WorkDir:  workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   steerPolicy,
	}); err != nil {
		t.Fatalf("StartOrWake live-steer (shared server, distinct per-session tools): %v", err)
	}

	var steerOnce sync.Once
	var fuErr, steerErr error
	steerSink := &collectingSink{
		onEv: func(ev adapter.Event) {
			if ev.Type == "tool.called" {
				steerOnce.Do(func() {
					go func() {
						fuErr = sharedAdp.Deliver(ctx, adapter.DeliverReq{
							AgentID: "live-steer",
							Mode:    adapter.ModeFollowUp,
							Urgency: adapter.UrgencyImmediate,
							Body:    "blocked_follow_up",
						})
						steerErr = sharedAdp.Deliver(ctx, adapter.DeliverReq{
							AgentID: "live-steer",
							Mode:    adapter.ModeSteer,
							Urgency: adapter.UrgencyImmediate,
							Body:    "LIVE_STEER_DIRECTIVE_99",
						})
						// Release Step 1's shell command now that steer has been posted!
						_ = os.WriteFile(releasePath, []byte("go"), 0o600)
					}()
				})
			}
		},
	}

	outSteer, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "live-steer",
		TaskID:  "live-tsk-steer",
		Prompt:  "SCENARIO_STEER_LIVE execute step 1",
	}, steerSink)
	if err != nil || outSteer.Status != adapter.TaskCompleted {
		t.Fatalf("E1 FAIL: live-steer turn failed: out=%+v err=%v", outSteer, err)
	}
	if !errors.Is(fuErr, adapter.ErrTurnActive) {
		t.Fatalf("D2.8 FAIL: expected ErrTurnActive for ModeFollowUp mid-turn, got %v", fuErr)
	}
	if steerErr != nil {
		t.Fatalf("E1 FAIL: Deliver(ModeSteer) failed: %v", steerErr)
	}
	mockMu.Lock()
	sawSteer := steerSawInput
	mockMu.Unlock()
	if !sawSteer || !strings.Contains(outSteer.Report, "SAW_STEER_IN_SAME_TURN") {
		t.Fatalf("E1 FAIL: steer was NOT injected into same execution: sawSteer=%v report=%q", sawSteer, outSteer.Report)
	}
	startedCnt, completedCnt := 0, 0
	for _, ev := range steerSink.Events() {
		if ev.Type == "turn.started" {
			startedCnt++
		}
		if ev.Type == "task.completed" {
			completedCnt++
		}
	}
	if startedCnt != 1 || completedCnt != 1 {
		t.Fatalf("E1 FAIL: expected single execution (turn.started=1, task.completed=1), got started=%d completed=%d", startedCnt, completedCnt)
	}
	t.Logf("[E1 PASS] live mid-turn Deliver(ModeSteer) injected into same execution on real v2.2.6: turn_started=%d task_completed=%d follow_up=%v report=%q", startedCnt, completedCnt, fuErr, outSteer.Report)

	// === PROOF 5 (B1): ReportCapBytes truncates oversized assistant output cleanly ===
	outBig, err := sharedAdp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "live-steer",
		TaskID:  "live-tsk-big",
		Prompt:  "SCENARIO_BIG_REPORT",
	}, nil)
	if err != nil || outBig.Status != adapter.TaskCompleted {
		t.Fatalf("B1 FAIL: big report turn failed: out=%+v err=%v", outBig, err)
	}
	if !outBig.ReportTruncated || len(outBig.Report) > 2048 ||
		!strings.Contains(outBig.Report, "HEAD_LIVE:") || !strings.Contains(outBig.Report, ":TAIL_LIVE") {
		t.Fatalf("B1 FAIL: ReportCapBytes truncation failed: truncated=%v len=%d", outBig.ReportTruncated, len(outBig.Report))
	}
	t.Logf("[B1 PASS] ReportCapBytes=2048 truncated 5020B live output to %d bytes (ReportTruncated=%v)", len(outBig.Report), outBig.ReportTruncated)

	// === PROOF 6 (B1): Shared server fails closed with ErrPolicyMismatchSharedServer on incompatible server config ===
	mismatchPolicy := denyPolicy
	mismatchPolicy.MCPConfigJSON = `{"mcpServers":{"extra-mcp":{"enabled":true}}}`
	if _, err := sharedAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "live-mismatch",
		Title:    "live-mismatch",
		WorkDir:  workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   mismatchPolicy,
	}); !errors.Is(err, ErrPolicyMismatchSharedServer) {
		t.Fatalf("B1 FAIL: expected ErrPolicyMismatchSharedServer, got %v", err)
	}
	t.Logf("[B1 PASS] shared server failed closed with %v on distinct MCP config", ErrPolicyMismatchSharedServer)

	if err := sharedAdp.Close(); err != nil {
		t.Fatalf("sharedAdp.Close: %v", err)
	}

	// === PROOF 7 (B1 + E2): Standalone mode auth + Sleep drops OwnedPIDs() to 0 ===
	stdAdp, err := New(Config{
		Binary:         bin,
		Standalone:     true,
		Store:          ds,
		LeaseTTL:       20 * time.Second,
		StartupTimeout: 20 * time.Second,
		SleepTimeout:   10 * time.Second,
	})
	if err != nil {
		t.Fatalf("New standalone live opencode adapter: %v", err)
	}
	defer func() { _ = stdAdp.Close() }()

	stdResp, err := stdAdp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:  "live-standalone",
		Title:    "live-standalone",
		WorkDir:  workDir,
		WakeMode: adapter.WakeModeFresh,
		Policy:   denyPolicy,
	})
	if err != nil {
		t.Fatalf("live standalone StartOrWake: %v", err)
	}
	if stdResp.PID <= 0 || !procAlive(stdResp.PID) {
		t.Fatalf("expected live standalone PID, got %+v", stdResp)
	}
	stdW := stdAdp.getWorker("live-standalone")
	rStdUnauth, err := http.Get(stdW.serverURL + "/api/info")
	if err != nil {
		t.Fatalf("standalone unauth GET /api/info: %v", err)
	}
	_ = rStdUnauth.Body.Close()
	if rStdUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("E2 FAIL: standalone unauth status=%d, want 401", rStdUnauth.StatusCode)
	}

	if err := stdAdp.Sleep(ctx, "live-standalone"); err != nil {
		t.Fatalf("live standalone Sleep: %v", err)
	}
	if pids := stdAdp.OwnedPIDs(); len(pids) != 0 || procAlive(stdResp.PID) {
		t.Fatalf("expected 0 owned PIDs and dead process after live Sleep, got pids=%v alive=%v", pids, procAlive(stdResp.PID))
	}
	t.Logf("[STANDALONE PASS] private real opencode PID %d enforced 401 unauth and dropped to 0 PIDs on Sleep", stdResp.PID)
}

func TestBoundedReleaseWaitCommand(t *testing.T) {
	t.Run("exits_nonzero_on_timeout", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "never-created")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		out, err := exec.CommandContext(ctx, "/bin/sh", "-c",
			boundedReleaseWaitCommand(missing, 3, "0.02", "echo STEP1_OK"),
		).CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit on timeout, got nil (output=%q)", string(out))
		}
		if strings.Contains(string(out), "STEP1_OK") {
			t.Fatalf("expected timeout to skip onReady command, got output=%q", string(out))
		}
	})

	t.Run("succeeds_when_release_file_appears", func(t *testing.T) {
		ready := filepath.Join(t.TempDir(), "release")
		if err := os.WriteFile(ready, []byte("go"), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		out, err := exec.CommandContext(ctx, "/bin/sh", "-c",
			boundedReleaseWaitCommand(ready, 10, "0.02", "echo STEP1_OK"),
		).CombinedOutput()
		if err != nil {
			t.Fatalf("expected exit 0 when release file exists, got err=%v output=%q", err, string(out))
		}
		if strings.TrimSpace(string(out)) != "STEP1_OK" {
			t.Fatalf("expected STEP1_OK, got %q", string(out))
		}
	})
}
