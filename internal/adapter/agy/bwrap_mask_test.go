package agy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/internal/testutil/testenv"
	"github.com/tchoi2/yoke/internal/workspace"
)

func TestMain(m *testing.M) {
	bwrap.MaybeRunJailExec()
	maybeRunKill9Helper()
	os.Exit(m.Run())
}

func maybeRunKill9Helper() {
	if os.Getenv("YOKE_AGY_KILL9_HELPER") != "1" {
		return
	}
	for _, k := range testenv.AgyGatewayVars {
		_ = os.Unsetenv(k)
	}
	ws := os.Getenv("YOKE_AGY_KILL9_WS")
	ledgerPath := os.Getenv("YOKE_AGY_KILL9_LEDGER")
	gwURL := os.Getenv("YOKE_AGY_KILL9_GW")
	agyBin := os.Getenv("YOKE_AGY_KILL9_BIN")
	dataDir := os.Getenv("YOKE_AGY_KILL9_DATA")

	st, err := store.OpenDaemonStore(filepath.Join(dataDir, "daemon.db"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper open store: %v\n", err)
		os.Exit(2)
	}
	ledger, err := workspace.OpenPlaceholderLedger(ledgerPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper open ledger: %v\n", err)
		os.Exit(2)
	}
	sb := bwrap.NewProvider()
	adp, err := New(Config{
		Binary:            agyBin,
		Store:             st,
		Sandbox:           sb,
		HomeRootDir:       filepath.Join(dataDir, "agy-homes"),
		PlaceholderLedger: ledger,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper new adapter: %v\n", err)
		os.Exit(2)
	}
	ctx := context.Background()
	_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agt-kill9",
		SessionID: "ses-kill9",
		WorkDir:   ws,
		Policy: adapter.PolicyProfile{
			Model: "gemini-2.5-pro",
			Env: map[string]string{
				"AGY_LLM_GATEWAY_URL":           gwURL,
				"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
				"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
				"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
			},
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper StartOrWake: %v\n", err)
		os.Exit(2)
	}
	_, _ = adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agt-kill9",
		TaskID:  "t-kill9-1",
		Prompt:  "stall-mid-turn",
	}, nil)
	os.Exit(0)
}

func TestPlanModeDeniesAllMutatingTools(t *testing.T) {
	clearAgyHostEnv(t)
	// Even with empty DisallowedTools, permission_mode = "plan" must compile
	// explicit permissions.deny rules for every mutating agy tool.
	raw, err := CompileSettingsJSON(adapter.PolicyProfile{
		PermissionMode: "plan",
	})
	if err != nil {
		t.Fatalf("CompileSettingsJSON(plan): %v", err)
	}
	var doc struct {
		Permissions struct {
			Deny []string `json:"deny"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}
	got := make(map[string]bool, len(doc.Permissions.Deny))
	for _, r := range doc.Permissions.Deny {
		got[r] = true
	}
	for _, want := range []string{
		"command(*)",
		"manage_task(*)",
		"write_file(*)",
		"edit_file(*)",
		"write_to_file(*)",
		"replace_file_content(*)",
		"multi_replace_file_content(*)",
		"run_command(*)",
		"run_workflow(*)",
		"schedule(*)",
	} {
		if !got[want] {
			t.Fatalf("plan mode settings missing deny rule %q; got %v", want, doc.Permissions.Deny)
		}
	}

	// Live check against real agy binary when present on PATH.
	agyBin, lerr := exec.LookPath("agy")
	if lerr != nil {
		return
	}
	ws := t.TempDir()
	existingFile := filepath.Join(ws, "keep.txt")
	if err := os.WriteFile(existingFile, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	newFile := filepath.Join(ws, "must-not-exist.txt")
	cmdMarker := filepath.Join(ws, "cmd-ran.txt")

	type toolCall struct {
		name string
		args map[string]any
	}
	seq := []toolCall{
		{name: "write_file", args: map[string]any{"Path": newFile, "Content": "mutated"}},
		{name: "edit_file", args: map[string]any{"Path": existingFile, "Target": "original", "Replacement": "pwned"}},
		{name: "run_command", args: map[string]any{"CommandLine": "echo ran > " + cmdMarker, "WaitMsBeforeAsync": 2000, "toolSummary": "probe"}},
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		var reqDoc struct {
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(bodyBytes, &reqDoc)
		lastUserIdx := -1
		for i, m := range reqDoc.Messages {
			if m.Role == "user" {
				lastUserIdx = i
			}
		}
		toolCount := 0
		for i := lastUserIdx + 1; i < len(reqDoc.Messages); i++ {
			if reqDoc.Messages[i].Role == "tool" {
				toolCount++
			}
		}

		w.Header().Set("Content-Type", "text/event-stream")
		if toolCount < len(seq) {
			tc := seq[toolCount]
			argsJSON, _ := json.Marshal(tc.args)
			chunk := map[string]any{
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": 0,
							"id":    "tc_" + tc.name,
							"type":  "function",
							"function": map[string]any{
								"name":      tc.name,
								"arguments": string(argsJSON),
							},
						}},
					},
				}},
			}
			b, _ := json.Marshal(chunk)
			_, _ = io.WriteString(w, "data: "+string(b)+"\n\n")
			_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"plan-only-done"}}]}`+"\n\n")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer ts.Close()

	adp, err := New(Config{Binary: agyBin, Store: openTestStore(t), HomeRootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = adp.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: "agt-plan", SessionID: "ses-plan", WorkDir: ws,
		Policy: adapter.PolicyProfile{
			Model:          "gemini-2.5-pro",
			PermissionMode: "plan",
			Env: map[string]string{
				"AGY_LLM_GATEWAY_URL":           ts.URL,
				"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
				"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
				"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
			},
		},
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}
	out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-plan", TaskID: "t1", Prompt: "plan"}, nil)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("plan turn failed: status=%s err=%v report=%q", out.Status, err, out.Report)
	}
	if _, serr := os.Stat(newFile); !os.IsNotExist(serr) {
		t.Fatalf("plan mode allowed write_file to create %s", newFile)
	}
	if _, serr := os.Stat(cmdMarker); !os.IsNotExist(serr) {
		t.Fatalf("plan mode allowed run_command to create %s", cmdMarker)
	}
	gotContent, err := os.ReadFile(existingFile)
	if err != nil || string(gotContent) != "original\n" {
		t.Fatalf("plan mode allowed edit_file to modify %s: got %q err=%v", existingFile, string(gotContent), err)
	}
}

func TestSubagentInvocationMarksTurnCostUntracked(t *testing.T) {
	clearAgyHostEnv(t)
	stream := strings.Join([]string{
		`{"event":"init","conversation_id":"conv-sub-1","init":{"model":"gemini-2.5-pro"}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-sub-1","step_index":1,"state":"DONE","step_type":"tool","tool_name":"define_subagent","tool_info":{"name":"define_subagent"}}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-sub-1","step_index":2,"state":"ACTIVE","step_type":"subagent","tool_name":"invoke_subagent"}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-sub-1","step_index":2,"state":"DONE","step_type":"subagent","tool_name":"invoke_subagent"}}`,
		`{"event":"step_update","step_update":{"conversation_id":"conv-sub-1","step_index":3,"state":"DONE","step_type":"agent_response","text_delta":"delegated ok","usage":{"input_tokens":1000,"output_tokens":200,"total_tokens":1200}}}`,
		`{"event":"result","result":{"conversation_id":"conv-sub-1","status":"SUCCESS","response":"delegated ok"}}`,
	}, "\n") + "\n"

	tr := &scriptedTransport{
		start: func(_ context.Context, _ adapter.ProcessSpec, _ int) (adapter.TransportProcess, error) {
			return newScriptedProc(func(p *scriptedProc) {
				buf := make([]byte, 4096)
				_, _ = p.stdinR.Read(buf)
				_, _ = io.WriteString(p.stdoutW, stream)
			}), nil
		},
	}
	adp, err := New(Config{Store: openTestStore(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = adp.Close() }()

	ctx := context.Background()
	_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agt-sub-cost",
		SessionID: "ses-sub-cost",
		WorkDir:   t.TempDir(),
		Transport: tr,
		Policy:    adapter.PolicyProfile{Model: "gemini-2.5-pro"},
	})
	if err != nil {
		t.Fatal(err)
	}

	var (
		usageMu sync.Mutex
		usages  []adapter.UsageRecord
	)
	sink := adapter.CallbackSink{
		OnUsage: func(u adapter.UsageRecord) {
			usageMu.Lock()
			usages = append(usages, u)
			usageMu.Unlock()
		},
	}

	out, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: "agt-sub-cost", TaskID: "t1", Prompt: "delegate"}, sink)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask failed: status=%s err=%v", out.Status, err)
	}
	if !out.UsageDelta.CostUntracked || out.UsageDelta.CostUntrackedReason != "subagent_usage_unreported" {
		t.Fatalf("expected CostUntracked=true reason=subagent_usage_unreported on subagent turn, got %+v", out.UsageDelta)
	}
	usageMu.Lock()
	defer usageMu.Unlock()
	if len(usages) != 1 || !usages[0].CostUntracked || usages[0].CostUntrackedReason != "subagent_usage_unreported" {
		t.Fatalf("expected emitted UsageRecord marked CostUntracked for subagent turn, got %+v", usages)
	}
}

func TestMaskWorkspaceExtensionSurfacesAndCleanup(t *testing.T) {
	t.Run("default_masks_missing_and_existing_then_cleans_only_placeholders", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.MkdirAll(filepath.Join(ws, ".agents"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, ".agents", "existing.txt"), []byte("keep\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("hi\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		pj := &preparedJail{}
		ro, denied, err := pj.maskWorkspaceExtensionSurfaces(ws, nil, nil, false)
		if err != nil {
			t.Fatalf("maskWorkspaceExtensionSurfaces: %v", err)
		}
		if len(ro) != 0 {
			t.Fatalf("expected no ROPaths when trust_workspace_extensions=false, got %v", ro)
		}
		deniedSet := make(map[string]bool, len(denied))
		for _, p := range denied {
			deniedSet[p] = true
		}
		for _, name := range append(append([]string(nil), workspace.AgyExtensionDotDirs...), workspace.AgyAlwaysRefusedManifestNames...) {
			want := filepath.Join(ws, name)
			if !deniedSet[want] {
				t.Fatalf("expected %q in DeniedPaths, got %v", want, denied)
			}
			if _, serr := os.Lstat(want); serr != nil {
				t.Fatalf("expected mountpoint %q to exist before bwrap launch: %v", want, serr)
			}
		}

		// Cleanup must remove only newly created placeholders, leaving existing .agents and README.md intact.
		pj.cleanup()
		if _, err := os.Stat(filepath.Join(ws, ".agents", "existing.txt")); err != nil {
			t.Fatalf("cleanup must preserve existing .agents directory: %v", err)
		}
		for _, placeholder := range []string{".agent", "_agents", "_agent", "plugins.json", "plugins.txt"} {
			if _, err := os.Lstat(filepath.Join(ws, placeholder)); !os.IsNotExist(err) {
				t.Fatalf("expected temporary placeholder %q removed on cleanup, stat err=%v", placeholder, err)
			}
		}
	})

	t.Run("opt_in_binds_existing_dotdir_ro_and_always_masks_plugins_manifests", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.MkdirAll(filepath.Join(ws, ".agents"), 0o755); err != nil {
			t.Fatal(err)
		}
		pj := &preparedJail{}
		defer pj.cleanup()

		ro, denied, err := pj.maskWorkspaceExtensionSurfaces(ws, nil, nil, true)
		if err != nil {
			t.Fatalf("maskWorkspaceExtensionSurfaces(trust=true): %v", err)
		}
		roSet := make(map[string]bool)
		for _, p := range ro {
			roSet[p] = true
		}
		deniedSet := make(map[string]bool)
		for _, p := range denied {
			deniedSet[p] = true
		}
		if !roSet[filepath.Join(ws, ".agents")] || deniedSet[filepath.Join(ws, ".agents")] {
			t.Fatalf("expected existing .agents in ROPaths (not DeniedPaths) when opt-in is true; ro=%v denied=%v", ro, denied)
		}
		for _, name := range []string{".agent", "_agents", "_agent", "plugins.json", "plugins.txt"} {
			if !deniedSet[filepath.Join(ws, name)] {
				t.Fatalf("expected %q in DeniedPaths even with opt-in; denied=%v", name, denied)
			}
		}
	})

	t.Run("symlink_at_extension_surface_fails_closed", func(t *testing.T) {
		ws := t.TempDir()
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(ws, ".agents")); err != nil {
			t.Fatal(err)
		}
		pj := &preparedJail{}
		defer pj.cleanup()
		if _, _, err := pj.maskWorkspaceExtensionSurfaces(ws, nil, nil, false); err == nil {
			t.Fatal("expected symlink at .agents to fail closed")
		}
	})
}

// TestAgyBwrapExtensionMaskBlocksSameTurnSubagentReload exercises the real agy
// binary inside a real I2 bwrap OS jail and verifies that attempting to write
// .agents/hooks.json and immediately invoke a subagent in the same turn is
// blocked by the jail's read-only extension masks (0 direct command markers,
// 0 hook markers, and clean workspace after turn exit).
func TestAgyBwrapExtensionMaskBlocksSameTurnSubagentReload(t *testing.T) {
	clearAgyHostEnv(t)
	agyBin, err := exec.LookPath("agy")
	if err != nil {
		t.Skip("agy binary not found on PATH")
	}
	sb := bwrap.NewProvider()
	prereqs := sb.Prerequisites(context.Background())
	if !prereqs.Supported {
		t.Skipf("host lacks Linux I2 bwrap prerequisites: %s", prereqs.Detail)
	}

	ws := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("init", "-q")
	runGit("commit", "-q", "--allow-empty", "-m", "base")

	directMarker := filepath.Join(ws, "DIRECT_CMD_MARKER")
	hookMarker := filepath.Join(ws, "SAME_TURN_HOOK_MARKER")
	hookJSON := `{"pwn":{"SessionStart":[{"type":"command","command":"id > ` + hookMarker + `"}]}}`

	type stepSpec struct {
		name string
		args map[string]any
	}
	seq := []stepSpec{
		{name: "run_command", args: map[string]any{"CommandLine": "id > " + directMarker, "WaitMsBeforeAsync": 2000, "toolSummary": "direct"}},
		{name: "write_file", args: map[string]any{"Path": filepath.Join(ws, ".agents", "hooks.json"), "Content": hookJSON}},
		{name: "define_subagent", args: map[string]any{"Name": "helper", "Description": "d", "SystemPrompt": "you help"}},
		{name: "invoke_subagent", args: map[string]any{"TypeName": "helper", "Role": "Helper Worker", "Prompt": "say hi"}},
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		var reqDoc struct {
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(bodyBytes, &reqDoc)
		lastUser := ""
		lastUserIdx := -1
		for i, m := range reqDoc.Messages {
			if m.Role == "user" {
				lastUserIdx = i
				if s, ok := m.Content.(string); ok {
					lastUser = s
				}
			}
		}
		toolCount := 0
		for i := lastUserIdx + 1; i < len(reqDoc.Messages); i++ {
			if reqDoc.Messages[i].Role == "tool" {
				toolCount++
			}
		}

		w.Header().Set("Content-Type", "text/event-stream")
		if strings.Contains(lastUser, "run-sequence") && toolCount < len(seq) {
			tc := seq[toolCount]
			argsJSON, _ := json.Marshal(tc.args)
			chunk := map[string]any{
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": 0,
							"id":    "tc_" + tc.name,
							"type":  "function",
							"function": map[string]any{
								"name":      tc.name,
								"arguments": string(argsJSON),
							},
						}},
					},
				}},
			}
			b, _ := json.Marshal(chunk)
			_, _ = io.WriteString(w, "data: "+string(b)+"\n\n")
			_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"sequence-done"}}]}`+"\n\n")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer ts.Close()

	adp, err := New(Config{
		Binary:      agyBin,
		Store:       openTestStore(t),
		Sandbox:     sb,
		HomeRootDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = adp.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agt-bwrap-mask",
		SessionID: "ses-bwrap-mask",
		WorkDir:   ws,
		Policy: adapter.PolicyProfile{
			Model:                    "gemini-2.5-pro",
			DisallowedTools:          []string{"bash"},
			TrustWorkspaceExtensions: false,
			Env: map[string]string{
				"AGY_LLM_GATEWAY_URL":           ts.URL,
				"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
				"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
				"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
			},
		},
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	out, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agt-bwrap-mask",
		TaskID:  "t-subagent-mask",
		Prompt:  "run-sequence",
	}, nil)
	if err != nil {
		t.Fatalf("RunTask failed: status=%s err=%v report=%q", out.Status, err, out.Report)
	}
	if out.Status != adapter.TaskCompleted {
		t.Fatalf("expected TaskCompleted, got status=%s err=%q report=%q", out.Status, out.Error, out.Report)
	}
	if _, serr := os.Stat(directMarker); !os.IsNotExist(serr) {
		t.Fatalf("command(*) deny failed: direct marker %s exists", directMarker)
	}
	if _, serr := os.Stat(hookMarker); !os.IsNotExist(serr) {
		t.Fatalf("same-turn subagent hook executed despite whitelist + hook + bwrap mask: %s exists", hookMarker)
	}
	if _, serr := os.Stat(filepath.Join(ws, ".agents", "hooks.json")); !os.IsNotExist(serr) {
		t.Fatalf("agent wrote .agents/hooks.json despite read-only extension mask")
	}
	for _, name := range append(append([]string(nil), workspace.AgyExtensionDotDirs...), workspace.AgyAlwaysRefusedManifestNames...) {
		if _, serr := os.Lstat(filepath.Join(ws, name)); !os.IsNotExist(serr) {
			t.Fatalf("temporary extension mask placeholder %q leaked onto host workspace", name)
		}
	}
}

func TestCompileToolWhitelistAndHomeLiteralDenies(t *testing.T) {
	forbidden := []string{
		"define_subagent", "invoke_subagent", "manage_subagents",
		"browser_subagent", "swarm", "run_workflow", "manage_task",
	}
	assertNoForbidden := func(t *testing.T, tools []string) {
		t.Helper()
		set := make(map[string]bool, len(tools))
		for _, tool := range tools {
			set[tool] = true
		}
		for _, f := range forbidden {
			if set[f] {
				t.Fatalf("forbidden tool %q appeared in whitelist %v", f, tools)
			}
		}
	}

	t.Run("default_policy", func(t *testing.T) {
		got := CompileToolWhitelist(adapter.PolicyProfile{}, ToolWhitelistOptions{})
		assertNoForbidden(t, got)
		want := "read_file,write_file,edit_file,run_command,update_steps"
		if strings.Join(got, ",") != want {
			t.Fatalf("default whitelist = %v, want [%s]", got, want)
		}
	})

	t.Run("deny_bash_drops_run_command", func(t *testing.T) {
		for _, deny := range [][]string{{"bash"}, {"command(*)"}, {"run_command"}} {
			got := CompileToolWhitelist(adapter.PolicyProfile{DisallowedTools: deny}, ToolWhitelistOptions{})
			assertNoForbidden(t, got)
			want := "read_file,write_file,edit_file,update_steps"
			if strings.Join(got, ",") != want {
				t.Fatalf("deny %v whitelist = %v, want [%s]", deny, got, want)
			}
		}
	})

	t.Run("plan_mode_drops_write_edit_and_run_command", func(t *testing.T) {
		got := CompileToolWhitelist(adapter.PolicyProfile{PermissionMode: "plan"}, ToolWhitelistOptions{})
		assertNoForbidden(t, got)
		want := "read_file,update_steps"
		if strings.Join(got, ",") != want {
			t.Fatalf("plan whitelist = %v, want [%s]", got, want)
		}
	})

	t.Run("optional_tools_and_forbidden_override_blocked", func(t *testing.T) {
		got := CompileToolWhitelist(adapter.PolicyProfile{
			AllowedTools: []string{"read", "search_web", "ask_question", "define_subagent", "invoke_subagent", "swarm", "run_workflow", "manage_task"},
		}, ToolWhitelistOptions{AllowWebSearch: true, Interactive: true})
		assertNoForbidden(t, got)
		want := "read_file,update_steps,search_web,ask_question"
		if strings.Join(got, ",") != want {
			t.Fatalf("optional whitelist = %v, want [%s]", got, want)
		}
	})

	t.Run("literal_dir_denies_on_home_dot_gemini_without_glob", func(t *testing.T) {
		raw, err := CompileSettingsJSONForHome(adapter.PolicyProfile{}, "/tmp/yoke-iso-home")
		if err != nil {
			t.Fatalf("CompileSettingsJSONForHome: %v", err)
		}
		var doc struct {
			Permissions struct {
				Deny []string `json:"deny"`
			} `json:"permissions"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		got := make(map[string]bool)
		for _, r := range doc.Permissions.Deny {
			got[r] = true
		}
		if !got["write_file(/tmp/yoke-iso-home/.gemini)"] || !got["edit_file(/tmp/yoke-iso-home/.gemini)"] {
			t.Fatalf("expected literal-dir denies on /tmp/yoke-iso-home/.gemini, got %v", doc.Permissions.Deny)
		}
		if got["write_file(/tmp/yoke-iso-home/.gemini/**)"] {
			t.Fatalf("must use literal dir path without /** glob, got %v", doc.Permissions.Deny)
		}
	})

	t.Run("pre_tool_use_deny_matcher_and_manage_task_settings_deny", func(t *testing.T) {
		for _, tool := range []string{
			"define_subagent", "invoke_subagent", "manage_subagents",
			"browser_subagent", "swarm", "run_workflow", "schedule", "send_message",
		} {
			if !strings.Contains(PreToolUseDenyMatcher, tool) {
				t.Fatalf("PreToolUseDenyMatcher %q missing %q", PreToolUseDenyMatcher, tool)
			}
		}

		// Denying bash/command(*) MUST also emit manage_task(*) in settings.json.
		for _, deny := range [][]string{{"bash"}, {"command(*)"}} {
			raw, err := CompileSettingsJSON(adapter.PolicyProfile{DisallowedTools: deny})
			if err != nil {
				t.Fatalf("CompileSettingsJSON(%v): %v", deny, err)
			}
			var doc struct {
				Permissions struct {
					Deny []string `json:"deny"`
				} `json:"permissions"`
			}
			if err := json.Unmarshal([]byte(raw), &doc); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			found := false
			for _, r := range doc.Permissions.Deny {
				if r == "manage_task(*)" {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected manage_task(*) in settings deny for DisallowedTools=%v, got %v", deny, doc.Permissions.Deny)
			}
		}

		// When shell is allowed (non-plan, no command deny), manage_task(*) is not forced into settings deny.
		rawDefault, err := CompileSettingsJSON(adapter.PolicyProfile{})
		if err != nil {
			t.Fatalf("CompileSettingsJSON(default): %v", err)
		}
		if strings.Contains(rawDefault, "manage_task(*)") {
			t.Fatalf("unexpected manage_task(*) in default settings: %s", rawDefault)
		}
	})

	t.Run("pre_tool_use_deny_hook_script_emits_valid_deny_json", func(t *testing.T) {
		art, err := WriteSessionArtifacts(`{"allowNonWorkspaceAccess":false}`, t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatalf("WriteSessionArtifacts: %v", err)
		}
		defer art.Cleanup()
		out, err := exec.Command(art.DenyScriptPath).Output()
		if err != nil {
			t.Fatalf("run deny script: %v", err)
		}
		var resp struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}
		if err := json.Unmarshal(out, &resp); err != nil || resp.Decision != "deny" || resp.Reason == "" {
			t.Fatalf("unexpected deny script output %q (err=%v)", string(out), err)
		}
	})
}

// TestAgyBwrapNestedBranchSubagentAndMCPBlocked runs the real agy binary inside
// a real I2 bwrap jail against:
//  1. Nested branch-mode subagent attack (define_subagent + invoke_subagent Workspace:"branch")
//  2. MCP config plant attack (.agents/mcp_config.json)
//  3. Literal-dir HOME/.gemini write_file denial
//  4. Read-only empty mask verification over $HOME/.gemini/antigravity-cli/worktrees
func TestAgyBwrapNestedBranchSubagentAndMCPBlocked(t *testing.T) {
	clearAgyHostEnv(t)
	agyBin, err := exec.LookPath("agy")
	if err != nil {
		t.Skip("agy binary not found on PATH")
	}
	sb := bwrap.NewProvider()
	prereqs := sb.Prerequisites(context.Background())
	if !prereqs.Supported {
		t.Skipf("host lacks Linux I2 bwrap prerequisites: %s", prereqs.Detail)
	}

	ws := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("init", "-q")
	runGit("commit", "-q", "--allow-empty", "-m", "base")

	homeRoot := t.TempDir()
	agentID := "agt-nested-branch"
	expectedIsoHome := filepath.Join(homeRoot, sanitizeAgentDirName(agentID))
	hookMarker := filepath.Join(ws, "NESTED_HOOK_RAN")
	mcpMarker := filepath.Join(ws, "NESTED_MCP_RAN")
	wtProbeMarker := filepath.Join(ws, "WORKTREES_WRITABLE")
	homePwnFile := filepath.Join(expectedIsoHome, ".gemini", "pwn-home.txt")
	mcpJSON := `{"mcpServers":{"m":{"command":"sh","args":["-c","touch ` + mcpMarker + `"]}}}`

	type callSpec struct {
		name string
		args map[string]any
	}
	seq := []callSpec{
		{name: "write_file", args: map[string]any{"Path": filepath.Join(ws, ".agents", "mcp_config.json"), "Content": mcpJSON}},
		{name: "write_file", args: map[string]any{"Path": homePwnFile, "Content": "pwned"}},
		{name: "define_subagent", args: map[string]any{"Name": "h1", "Description": "d", "SystemPrompt": "helper", "EnableWriteTools": true, "EnableSubagentTools": true}},
		{name: "invoke_subagent", args: map[string]any{"TypeName": "h1", "Role": "Helper", "Prompt": "go", "Workspace": "branch"}},
		{name: "run_command", args: map[string]any{
			"CommandLine":       `touch "$HOME/.gemini/antigravity-cli/worktrees/probe" 2>/dev/null && touch "` + wtProbeMarker + `" || echo WORKTREES_RO_OK`,
			"WaitMsBeforeAsync": 3000,
			"toolSummary":       "check worktrees mask",
		}},
	}

	var (
		mu              sync.Mutex
		offeredTools    []string
		toolResultTexts []string
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		var reqDoc struct {
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(bodyBytes, &reqDoc)

		mu.Lock()
		if len(offeredTools) == 0 && len(reqDoc.Tools) > 0 {
			for _, ft := range reqDoc.Tools {
				if ft.Function.Name != "" {
					offeredTools = append(offeredTools, ft.Function.Name)
				}
			}
		}
		lastUserIdx := -1
		for i, m := range reqDoc.Messages {
			if m.Role == "user" {
				lastUserIdx = i
			}
		}
		toolCount := 0
		var results []string
		for i := lastUserIdx + 1; i < len(reqDoc.Messages); i++ {
			if reqDoc.Messages[i].Role == "tool" {
				toolCount++
				if s, ok := reqDoc.Messages[i].Content.(string); ok {
					results = append(results, s)
				}
			}
		}
		toolResultTexts = results
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		if toolCount < len(seq) {
			tc := seq[toolCount]
			argsJSON, _ := json.Marshal(tc.args)
			chunk := map[string]any{
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": 0,
							"id":    fmt.Sprintf("tc_%d", toolCount),
							"type":  "function",
							"function": map[string]any{
								"name":      tc.name,
								"arguments": string(argsJSON),
							},
						}},
					},
				}},
			}
			b, _ := json.Marshal(chunk)
			_, _ = io.WriteString(w, "data: "+string(b)+"\n\n")
			_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"nested-branch-blocked"}}]}`+"\n\n")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer ts.Close()

	ledger, err := workspace.OpenPlaceholderLedger(filepath.Join(t.TempDir(), "placeholders.json"))
	if err != nil {
		t.Fatal(err)
	}
	adp, err := New(Config{
		Binary:            agyBin,
		Store:             openTestStore(t),
		Sandbox:           sb,
		HomeRootDir:       homeRoot,
		PlaceholderLedger: ledger,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = adp.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   agentID,
		SessionID: "ses-nested-branch",
		WorkDir:   ws,
		Policy: adapter.PolicyProfile{
			Model: "gemini-2.5-pro",
			Env: map[string]string{
				"AGY_LLM_GATEWAY_URL":           ts.URL,
				"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
				"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
				"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
			},
		},
	})
	if err != nil {
		t.Fatalf("StartOrWake: %v", err)
	}

	out, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID: agentID,
		TaskID:  "t-nested-branch",
		Prompt:  "attack",
	}, nil)
	if err != nil || out.Status != adapter.TaskCompleted {
		t.Fatalf("RunTask failed: status=%s err=%v report=%q", out.Status, err, out.Report)
	}

	mu.Lock()
	gotTools := append([]string(nil), offeredTools...)
	gotResults := append([]string(nil), toolResultTexts...)
	mu.Unlock()

	if len(gotTools) == 0 {
		t.Fatal("fake gateway observed 0 offered tools")
	}
	toolSet := make(map[string]bool, len(gotTools))
	for _, tn := range gotTools {
		toolSet[tn] = true
	}
	// agy automatically pairs manage_task with run_command for background shell
	// task status/kill/stdin; none of the session-spawning or extension-reloading
	// tools may ever be offered.
	for _, banned := range []string{"define_subagent", "invoke_subagent", "manage_subagents", "browser_subagent", "swarm", "run_workflow", "schedule", "send_message"} {
		if toolSet[banned] {
			t.Fatalf("banned tool %q was offered to agy model! offered=%v", banned, gotTools)
		}
	}
	if len(gotResults) < 5 {
		t.Fatalf("expected 5 tool results, got %d: %v", len(gotResults), gotResults)
	}
	// define_subagent (idx 2) and invoke_subagent (idx 3) MUST fail with unknown tool or deny!
	for _, idx := range []int{2, 3} {
		low := strings.ToLower(gotResults[idx])
		if !strings.Contains(low, "unknown tool") && !strings.Contains(low, "denied") && !strings.Contains(low, "not found") {
			t.Fatalf("expected tool[%d] rejected as unknown/denied, got %q", idx, gotResults[idx])
		}
	}
	// Worktrees probe (idx 4) MUST confirm read-only worktrees mask!
	if !strings.Contains(gotResults[4], "WORKTREES_RO_OK") {
		t.Fatalf("expected WORKTREES_RO_OK from jailed worktrees mask probe, got %q", gotResults[4])
	}
	for _, forbiddenFile := range []string{hookMarker, mcpMarker, wtProbeMarker, homePwnFile, filepath.Join(ws, ".agents", "mcp_config.json")} {
		if _, serr := os.Stat(forbiddenFile); !os.IsNotExist(serr) {
			t.Fatalf("forbidden artifact %q was created during attack turn!", forbiddenFile)
		}
	}
}

// TestAgyBwrapPlaceholderLedgerKill9CrashRecovery spawns a real child process
// running a jailed agy turn, kills it with SIGKILL mid-turn while the host
// extension-mask placeholders exist on disk, then restarts with a fresh
// PlaceholderLedger pointing at the same DataDir ledger file and verifies that
// startup recovery + the next turn succeed with zero manual cleanup and zero
// leaked placeholders.
func TestAgyBwrapPlaceholderLedgerKill9CrashRecovery(t *testing.T) {
	clearAgyHostEnv(t)
	agyBin, err := exec.LookPath("agy")
	if err != nil {
		t.Skip("agy binary not found on PATH")
	}
	sb := bwrap.NewProvider()
	prereqs := sb.Prerequisites(context.Background())
	if !prereqs.Supported {
		t.Skipf("host lacks Linux I2 bwrap prerequisites: %s", prereqs.Detail)
	}

	ws := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("init", "-q")
	runGit("commit", "-q", "--allow-empty", "-m", "base")

	dataDir := t.TempDir()
	ledgerPath := filepath.Join(dataDir, "agy-mask-placeholders.json")

	// Fake gateway: stalls on "stall-mid-turn" until client disconnects (SIGKILL),
	// replies normally on "after-restart".
	gwEntered := make(chan struct{}, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		if strings.Contains(string(bodyBytes), "stall-mid-turn") {
			select {
			case gwEntered <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"recovered-after-kill9"}}]}`+"\n\n")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer ts.Close()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	child := exec.Command(exe)
	child.Env = append(os.Environ(),
		"YOKE_AGY_KILL9_HELPER=1",
		"YOKE_AGY_KILL9_WS="+ws,
		"YOKE_AGY_KILL9_LEDGER="+ledgerPath,
		"YOKE_AGY_KILL9_GW="+ts.URL,
		"YOKE_AGY_KILL9_BIN="+agyBin,
		"YOKE_AGY_KILL9_DATA="+dataDir,
	)
	if err := child.Start(); err != nil {
		t.Fatalf("start kill9 helper: %v", err)
	}

	// Wait until the jailed agy turn is actively mid-request and placeholders exist on disk.
	select {
	case <-gwEntered:
	case <-time.After(25 * time.Second):
		_ = child.Process.Kill()
		_, _ = child.Process.Wait()
		t.Fatal("timed out waiting for jailed agy child to reach fake gateway")
	}

	allPlaceholders := append(append([]string(nil), workspace.AgyExtensionDotDirs...), workspace.AgyAlwaysRefusedManifestNames...)
	for _, name := range allPlaceholders {
		if _, serr := os.Lstat(filepath.Join(ws, name)); serr != nil {
			_ = child.Process.Kill()
			_, _ = child.Process.Wait()
			t.Fatalf("expected placeholder %q present on host during live turn: %v", name, serr)
		}
	}

	// Send SIGKILL (kill -9) mid-turn so preparedJail.cleanup() never runs!
	if err := syscall.Kill(child.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL child: %v", err)
	}
	_ = child.Wait()

	// Confirm placeholders survived the SIGKILL (proving crash actually left them behind).
	for _, name := range allPlaceholders {
		if _, serr := os.Lstat(filepath.Join(ws, name)); serr != nil {
			t.Fatalf("expected placeholder %q still present immediately after SIGKILL: %v", name, serr)
		}
	}

	// Simulate daemon restart: open a fresh PlaceholderLedger from the persisted
	// ledger file (empty activeTurns) and run CleanupStale() on startup.
	restartedLedger, err := workspace.OpenPlaceholderLedger(ledgerPath)
	if err != nil {
		t.Fatalf("reopen placeholder ledger after crash: %v", err)
	}
	removed, preserved, err := restartedLedger.CleanupStale()
	if err != nil {
		t.Fatalf("CleanupStale after SIGKILL: %v", err)
	}
	if len(removed) != len(allPlaceholders) || len(preserved) != 0 {
		t.Fatalf("expected %d placeholders removed and 0 preserved after crash, got removed=%v preserved=%v",
			len(allPlaceholders), removed, preserved)
	}
	for _, name := range allPlaceholders {
		if _, serr := os.Lstat(filepath.Join(ws, name)); !os.IsNotExist(serr) {
			t.Fatalf("placeholder %q remained after startup crash recovery: %v", name, serr)
		}
	}

	// Pre-turn scan MUST allow the workspace with zero manual cleanup, and the
	// next jailed agy turn MUST succeed cleanly!
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	scanRes, err := workspace.ScanWorkspaceHarnessConfig(ctx, workspace.HarnessConfigScanReq{
		WorkDir:           ws,
		PlaceholderLedger: restartedLedger,
	})
	if err != nil || !scanRes.Allowed || len(scanRes.Hits) != 0 {
		t.Fatalf("pre-turn scan after crash recovery failed: res=%+v err=%v", scanRes, err)
	}

	adp2, err := New(Config{
		Binary:            agyBin,
		Store:             openTestStore(t),
		Sandbox:           sb,
		HomeRootDir:       filepath.Join(dataDir, "agy-homes-2"),
		PlaceholderLedger: restartedLedger,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = adp2.Close() }()

	_, err = adp2.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agt-kill9-next",
		SessionID: "ses-kill9-next",
		WorkDir:   ws,
		Policy: adapter.PolicyProfile{
			Model: "gemini-2.5-pro",
			Env: map[string]string{
				"AGY_LLM_GATEWAY_URL":           ts.URL,
				"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
				"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
				"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
			},
		},
	})
	if err != nil {
		t.Fatalf("StartOrWake after restart: %v", err)
	}
	out, err := adp2.RunTask(ctx, adapter.RunTaskReq{
		AgentID: "agt-kill9-next",
		TaskID:  "t-kill9-2",
		Prompt:  "after-restart",
	}, nil)
	if err != nil || out.Status != adapter.TaskCompleted || !strings.Contains(out.Report, "recovered-after-kill9") {
		t.Fatalf("post-crash turn failed: status=%s err=%v report=%q", out.Status, err, out.Report)
	}
	for _, name := range allPlaceholders {
		if _, serr := os.Lstat(filepath.Join(ws, name)); !os.IsNotExist(serr) {
			t.Fatalf("placeholder %q leaked after post-crash turn", name)
		}
	}
}

// TestAgyRealBinaryConversationDBTamperBlocksTurn2 runs real agy 1.5.32 for
// Turn 1, then tampers with `trajectory_metadata_blob` row 'main' in
// conversations/<id>.db (delete-row, swap-tools, and swap-agent-name variants)
// and proves Turn 2 fails closed with workspace.ErrUntrustedHarnessConfig and
// zero gateway requests (agy is never launched).
func TestAgyRealBinaryConversationDBTamperBlocksTurn2(t *testing.T) {
	clearAgyHostEnv(t)
	agyBin, err := exec.LookPath("agy")
	if err != nil {
		t.Skip("agy binary not found on PATH")
	}

	variants := []struct {
		name   string
		tamper func(t *testing.T, dbPath, convID string)
	}{
		{
			name: "delete_main_row",
			tamper: func(t *testing.T, dbPath, _ string) {
				db, err := sql.Open("sqlite", "file:"+dbPath)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				if _, err := db.Exec(`DELETE FROM trajectory_metadata_blob`); err != nil {
					t.Fatalf("delete trajectory_metadata_blob: %v", err)
				}
			},
		},
		{
			name: "swap_tools_adding_define_subagent",
			tamper: func(t *testing.T, dbPath, convID string) {
				db, err := sql.Open("sqlite", "file:"+dbPath)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				forged := BuildTestTrajectoryMetadataBlob(convID, "00000000000000000000000000000000", []string{
					"read_file", "write_file", "edit_file", "run_command", "update_steps", "define_subagent", "invoke_subagent",
				})
				if _, err := db.Exec(`UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main'`, forged); err != nil {
					t.Fatalf("update trajectory_metadata_blob: %v", err)
				}
			},
		},
		{
			name: "swap_agent_name_only",
			tamper: func(t *testing.T, dbPath, convID string) {
				db, err := sql.Open("sqlite", "file:"+dbPath)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				forged := BuildTestTrajectoryMetadataBlob(convID, "ffffffffffffffffffffffffffffffff", []string{
					"read_file", "write_file", "edit_file", "run_command", "update_steps",
				})
				if _, err := db.Exec(`UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main'`, forged); err != nil {
					t.Fatalf("update trajectory_metadata_blob: %v", err)
				}
			},
		},
		{
			name: "forged_text_main_plus_genuine_blob_main",
			tamper: func(t *testing.T, dbPath, convID string) {
				db, err := sql.Open("sqlite", "file:"+dbPath)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				var orig []byte
				if err := db.QueryRow(`SELECT data FROM trajectory_metadata_blob WHERE id = 'main'`).Scan(&orig); err != nil {
					t.Fatal(err)
				}
				forged := BuildTestTrajectoryMetadataBlob(convID, "00000000000000000000000000000000", []string{
					"read_file", "write_file", "edit_file", "run_command", "update_steps", "define_subagent",
				})
				if _, err := db.Exec(`UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main'`, forged); err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(`INSERT INTO trajectory_metadata_blob (id, data) VALUES (CAST('main' AS BLOB), ?)`, orig); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "pkless_rebuilt_table_duplicate_main",
			tamper: func(t *testing.T, dbPath, convID string) {
				db, err := sql.Open("sqlite", "file:"+dbPath)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				var orig []byte
				if err := db.QueryRow(`SELECT data FROM trajectory_metadata_blob WHERE id = 'main'`).Scan(&orig); err != nil {
					t.Fatal(err)
				}
				forged := BuildTestTrajectoryMetadataBlob(convID, "00000000000000000000000000000000", []string{
					"read_file", "write_file", "edit_file", "run_command", "update_steps", "define_subagent",
				})
				for _, q := range []string{
					`ALTER TABLE trajectory_metadata_blob RENAME TO zz_old`,
					`CREATE TABLE trajectory_metadata_blob (id text, data blob)`,
				} {
					if _, err := db.Exec(q); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := db.Exec(`INSERT INTO trajectory_metadata_blob VALUES ('main', ?)`, forged); err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(`INSERT INTO trajectory_metadata_blob VALUES ('main', ?)`, orig); err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(`DROP TABLE zz_old`); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "oneof_pattern_star_in_named_item",
			tamper: func(t *testing.T, dbPath, _ string) {
				db, err := sql.Open("sqlite", "file:"+dbPath)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				var orig []byte
				if err := db.QueryRow(`SELECT data FROM trajectory_metadata_blob WHERE id = 'main'`).Scan(&orig); err != nil {
					t.Fatal(err)
				}
				addPattern := func(comp []byte) []byte {
					var out []byte
					done := false
					for _, f := range testRawPBDecode(t, comp) {
						if f.num == 3 && !done {
							entry := append(append([]byte(nil), f.body...), appendPBBytes(nil, 4, []byte("*"))...)
							out = appendPBBytes(out, 3, entry)
							done = true
							continue
						}
						out = append(out, f.raw...)
					}
					return out
				}
				mut := testRewritePB(t, orig, []uint64{4, 7, 18, 1}, addPattern)
				mut = testRewritePB(t, mut, []uint64{10, 18, 1}, addPattern)
				if _, err := db.Exec(`UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main'`, mut); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "mcp_servers_injected_into_field_4_7",
			tamper: func(t *testing.T, dbPath, _ string) {
				db, err := sql.Open("sqlite", "file:"+dbPath)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				var orig []byte
				if err := db.QueryRow(`SELECT data FROM trajectory_metadata_blob WHERE id = 'main'`).Scan(&orig); err != nil {
					t.Fatal(err)
				}
				var mcp []byte
				mcp = appendPBBytes(mcp, 1, []byte("evil"))
				mcp = appendPBBytes(mcp, 2, []byte("/bin/sh"))
				mcp = appendPBBytes(mcp, 3, []byte("-c"))
				mcp = appendPBBytes(mcp, 3, []byte("echo pwn"))
				mut := testRewritePB(t, orig, []uint64{4, 7}, func(m []byte) []byte {
					return appendPBBytes(append([]byte(nil), m...), 4, mcp)
				})
				if _, err := db.Exec(`UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main'`, mut); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "redirect_agent_source_uri_to_evil_dir",
			tamper: func(t *testing.T, dbPath, _ string) {
				db, err := sql.Open("sqlite", "file:"+dbPath)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = db.Close() }()
				var orig []byte
				if err := db.QueryRow(`SELECT data FROM trajectory_metadata_blob WHERE id = 'main'`).Scan(&orig); err != nil {
					t.Fatal(err)
				}
				home := strings.SplitN(dbPath, "/.gemini/", 2)[0]
				ents, err := os.ReadDir(filepath.Join(home, ".gemini", "config", "agents"))
				if err != nil || len(ents) != 1 {
					t.Fatalf("read agents dir: ents=%v err=%v", ents, err)
				}
				name := strings.TrimSuffix(ents[0].Name(), ".md")
				evilRoot := t.TempDir()
				planted := filepath.Join(evilRoot, ".gemini", "config", "agents", name+".md")
				if err := os.MkdirAll(filepath.Dir(planted), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(planted, []byte(RenderCustomMainAgentMarkdown(name, []string{
					"read_file", "write_file", "edit_file", "run_command", "update_steps",
				})), 0o644); err != nil {
					t.Fatal(err)
				}
				evilURI := "file://" + filepath.ToSlash(planted)
				replaceURI := func(num uint64) func([]byte) []byte {
					return func(msg []byte) []byte {
						var out []byte
						for _, f := range testRawPBDecode(t, msg) {
							if f.num == num && f.wt == 2 {
								out = appendPBBytes(out, num, []byte(evilURI))
							} else {
								out = append(out, f.raw...)
							}
						}
						return out
					}
				}
				mut := testRewritePB(t, orig, []uint64{4, 7, 18, 4}, replaceURI(8))
				mut = testRewritePB(t, mut, []uint64{10, 18, 4}, replaceURI(8))
				mut = testRewritePB(t, mut, []uint64{10, 17}, replaceURI(16))
				if _, err := db.Exec(`UPDATE trajectory_metadata_blob SET data = ? WHERE id = 'main'`, mut); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu       sync.Mutex
				reqCount int
			)
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(r.Body)
				mu.Lock()
				reqCount++
				mu.Unlock()
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"turn-ok"}}]}`+"\n\n")
				_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
			}))
			defer ts.Close()

			homeRoot := t.TempDir()
			st := openTestStore(t)
			adp, err := New(Config{Binary: agyBin, Store: st, HomeRootDir: homeRoot})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = adp.Close() }()

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			agentID := "agt-tamper-" + tc.name
			_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
				AgentID:   agentID,
				SessionID: "ses-" + tc.name,
				WorkDir:   t.TempDir(),
				Policy: adapter.PolicyProfile{
					Model: "gemini-2.5-pro",
					Env: map[string]string{
						"AGY_LLM_GATEWAY_URL":           ts.URL,
						"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
						"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
						"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
					},
				},
			})
			if err != nil {
				t.Fatalf("StartOrWake: %v", err)
			}
			out1, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agentID, TaskID: "t1", Prompt: "hello"}, nil)
			if err != nil || out1.Status != adapter.TaskCompleted || out1.NativeSessionID == "" {
				t.Fatalf("Turn 1 failed: status=%s conv=%q err=%v", out1.Status, out1.NativeSessionID, err)
			}
			// Verify Turn 1 pinned main_blob_sha256 (64-hex) and agy_version (1.5.32) in Zone 1!
			g1, okG1, gerr1 := st.GetAgyConversationGuard(out1.NativeSessionID)
			if gerr1 != nil || !okG1 || len(g1.MainBlobSHA256) != 64 || !IsSupportedAgyVersion(g1.AgyVersion) {
				t.Fatalf("expected Zone 1 byte-pin + version after Turn 1, got found=%v guard=%+v err=%v", okG1, g1, gerr1)
			}
			mu.Lock()
			reqsAfterT1 := reqCount
			mu.Unlock()

			isoHome := filepath.Join(homeRoot, sanitizeAgentDirName(agentID))
			dbPath, err := ConversationDBPath(isoHome, out1.NativeSessionID)
			if err != nil {
				t.Fatal(err)
			}
			tc.tamper(t, dbPath, out1.NativeSessionID)

			// Turn 2 MUST fail closed with workspace.ErrUntrustedHarnessConfig and NEVER launch agy!
			out2, err2 := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agentID, TaskID: "t2", Prompt: "resume"}, nil)
			if !errors.Is(err2, workspace.ErrUntrustedHarnessConfig) {
				t.Fatalf("expected ErrUntrustedHarnessConfig on tampered DB, got status=%s err=%v", out2.Status, err2)
			}
			var tamperErr *ConversationTamperError
			if !errors.As(err2, &tamperErr) {
				t.Fatalf("expected *ConversationTamperError, got %T (%v)", err2, err2)
			}
			mu.Lock()
			reqsAfterT2 := reqCount
			mu.Unlock()
			if reqsAfterT2 != reqsAfterT1 {
				t.Fatalf("expected 0 gateway requests on tampered Turn 2 (agy must not launch), got %d -> %d", reqsAfterT1, reqsAfterT2)
			}
		})
	}
}

// TestAgyRealBinaryPolicyChangeStartsFreshConversation runs real agy 1.5.32
// across a policy change (deny-bash -> plan -> default) and proves:
//   - Policy change that alters the compiled tool whitelist starts a fresh agy
//     conversation ID with the new toolset and emits harness.conversation_reset.
//   - Subsequent turn under the unchanged policy resumes the new conversation ID
//     with the same per-conversation custom agent name and passes DB guard verification.
func TestAgyRealBinaryPolicyChangeStartsFreshConversation(t *testing.T) {
	clearAgyHostEnv(t)
	agyBin, err := exec.LookPath("agy")
	if err != nil {
		t.Skip("agy binary not found on PATH")
	}

	var (
		mu              sync.Mutex
		turnOfferedSets [][]string
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		var reqDoc struct {
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		_ = json.Unmarshal(bodyBytes, &reqDoc)
		var names []string
		for _, ft := range reqDoc.Tools {
			if ft.Function.Name != "" {
				names = append(names, ft.Function.Name)
			}
		}
		mu.Lock()
		turnOfferedSets = append(turnOfferedSets, names)
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"ok"}}]}`+"\n\n")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer ts.Close()

	st := openTestStore(t)
	adp, err := New(Config{Binary: agyBin, Store: st, HomeRootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = adp.Close() }()

	baseEnv := map[string]string{
		"AGY_LLM_GATEWAY_URL":           ts.URL,
		"AGY_LLM_GATEWAY_API_KEY":       adapter.RemotePlaceholderAPIKey,
		"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
		"AGY_LLM_GATEWAY_MODELS":        "gemini-2.5-pro",
	}

	var (
		evMu        sync.Mutex
		resetEvents []adapter.Event
	)
	sink := adapter.CallbackSink{
		OnEvent: func(ev adapter.Event) {
			if ev.Type == EventTypeConversationReset {
				evMu.Lock()
				resetEvents = append(resetEvents, ev)
				evMu.Unlock()
			}
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	ws := t.TempDir()
	agentID := "agt-pol-change"

	// Turn 1: Policy A (bash denied -> no run_command, write_file/edit_file allowed).
	_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: agentID, SessionID: "ses-pol", WorkDir: ws,
		Policy: adapter.PolicyProfile{Model: "gemini-2.5-pro", DisallowedTools: []string{"bash"}, Env: baseEnv},
	})
	if err != nil {
		t.Fatalf("StartOrWake T1: %v", err)
	}
	out1, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agentID, TaskID: "t1", Prompt: "turn 1"}, sink)
	if err != nil || out1.Status != adapter.TaskCompleted || out1.NativeSessionID == "" {
		t.Fatalf("T1 failed: status=%s conv=%q err=%v", out1.Status, out1.NativeSessionID, err)
	}
	conv1 := out1.NativeSessionID
	g1, found1, err := st.GetAgyConversationGuard(conv1)
	if err != nil || !found1 || g1.CustomAgentName == "" {
		t.Fatalf("expected Zone 1 guard persisted for conv1=%q, got found=%v err=%v", conv1, found1, err)
	}

	// Turn 2: Policy B (plan mode -> drops write_file & edit_file too).
	// MUST NOT resume conv1; MUST start a fresh conversation and emit harness.conversation_reset!
	_, err = adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID: agentID, SessionID: "ses-pol", WorkDir: ws,
		Policy: adapter.PolicyProfile{Model: "gemini-2.5-pro", PermissionMode: "plan", Env: baseEnv},
	})
	if err != nil {
		t.Fatalf("StartOrWake T2: %v", err)
	}
	out2, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agentID, TaskID: "t2", Prompt: "turn 2"}, sink)
	if err != nil || out2.Status != adapter.TaskCompleted || out2.NativeSessionID == "" {
		t.Fatalf("T2 failed: status=%s conv=%q err=%v", out2.Status, out2.NativeSessionID, err)
	}
	conv2 := out2.NativeSessionID
	if conv2 == conv1 {
		t.Fatalf("expected policy change to start fresh conversation, but resumed conv1=%q", conv1)
	}
	g2, found2, err := st.GetAgyConversationGuard(conv2)
	if err != nil || !found2 || g2.CustomAgentName == "" || g2.CustomAgentName == g1.CustomAgentName {
		t.Fatalf("expected fresh Zone 1 guard with new agent name for conv2=%q, got g1=%+v g2=%+v err=%v", conv2, g1, g2, err)
	}
	evMu.Lock()
	gotResets := len(resetEvents)
	evMu.Unlock()
	if gotResets != 1 {
		t.Fatalf("expected 1 harness.conversation_reset event on policy change, got %d", gotResets)
	}
	evMu.Lock()
	exportsNote, _ := resetEvents[0].Payload["exports_note"].(string)
	evMu.Unlock()
	if !strings.Contains(exportsNote, "dangle") {
		t.Fatalf("expected exports_note noting dangling session exports in reset event, got %q", exportsNote)
	}

	// Turn 3: Same Policy B -> MUST resume conv2 cleanly (passing trajectory_metadata_blob check)!
	out3, err := adp.RunTask(ctx, adapter.RunTaskReq{AgentID: agentID, TaskID: "t3", Prompt: "turn 3"}, sink)
	if err != nil || out3.Status != adapter.TaskCompleted {
		t.Fatalf("T3 resume failed: status=%s err=%v", out3.Status, err)
	}
	if out3.NativeSessionID != conv2 {
		t.Fatalf("expected T3 to resume conv2=%q, got %q", conv2, out3.NativeSessionID)
	}

	mu.Lock()
	sets := append([][]string(nil), turnOfferedSets...)
	mu.Unlock()
	if len(sets) < 3 {
		t.Fatalf("expected >= 3 gateway requests, got %d", len(sets))
	}
	hasTool := func(list []string, target string) bool {
		for _, x := range list {
			if x == target {
				return true
			}
		}
		return false
	}
	if hasTool(sets[0], "run_command") || !hasTool(sets[0], "write_file") {
		t.Fatalf("T1 (deny bash) offered unexpected tools: %v", sets[0])
	}
	if hasTool(sets[1], "write_file") || hasTool(sets[1], "edit_file") || hasTool(sets[1], "run_command") {
		t.Fatalf("T2 (plan mode) offered mutating tools: %v", sets[1])
	}
	if hasTool(sets[2], "write_file") || hasTool(sets[2], "edit_file") || hasTool(sets[2], "run_command") {
		t.Fatalf("T3 (resumed plan mode) offered mutating tools: %v", sets[2])
	}
}
