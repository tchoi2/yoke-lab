package agy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/adapter"
)

func TestCompileToolWhitelist_PolicyShapesAndForbiddenTools(t *testing.T) {
	forbidden := []string{
		"define_subagent",
		"invoke_subagent",
		"manage_subagents",
		"browser_subagent",
		"swarm",
		"run_workflow",
		"manage_task",
		"schedule",
		"send_message",
	}

	cases := []struct {
		name    string
		profile adapter.PolicyProfile
		opts    ToolWhitelistOptions
		want    []string
	}{
		{
			name:    "default",
			profile: adapter.PolicyProfile{PermissionMode: "bypassPermissions"},
			want:    []string{"read_file", "write_file", "edit_file", "run_command", "update_steps"},
		},
		{
			name: "deny_bash_canonical",
			profile: adapter.PolicyProfile{
				PermissionMode:  "bypassPermissions",
				DisallowedTools: []string{"bash"},
			},
			want: []string{"read_file", "write_file", "edit_file", "update_steps"},
		},
		{
			name: "deny_bash_unified_command_glob",
			profile: adapter.PolicyProfile{
				PermissionMode:  "auto",
				DisallowedTools: []string{"command(*)"},
			},
			want: []string{"read_file", "write_file", "edit_file", "update_steps"},
		},
		{
			name: "plan_mode_drops_write_edit_and_command",
			profile: adapter.PolicyProfile{
				PermissionMode: "plan",
			},
			want: []string{"read_file", "update_steps"},
		},
		{
			name: "allow_web_search_and_interactive_when_opted_in",
			profile: adapter.PolicyProfile{
				PermissionMode: "auto",
			},
			opts: ToolWhitelistOptions{AllowWebSearch: true, Interactive: true},
			want: []string{"read_file", "write_file", "edit_file", "run_command", "update_steps", "search_web", "ask_question"},
		},
		{
			name: "explicit_allow_attempting_forbidden_subagent_tools_is_ignored",
			profile: adapter.PolicyProfile{
				PermissionMode: "auto",
				AllowedTools:   []string{"read", "define_subagent", "invoke_subagent", "swarm", "run_workflow", "manage_task"},
			},
			want: []string{"read_file", "update_steps"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CompileToolWhitelist(tc.profile, tc.opts)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("CompileToolWhitelist(%s) = %v, want %v", tc.name, got, tc.want)
			}
			for _, tool := range got {
				for _, f := range forbidden {
					if tool == f {
						t.Fatalf("forbidden tool %q leaked into whitelist %v", f, got)
					}
				}
			}
			md := RenderCustomMainAgentMarkdown("0123456789abcdef0123456789abcdef", got)
			if !strings.Contains(md, "mainAgent: true") || !strings.Contains(md, "inheritCustomizations: false") {
				t.Fatalf("custom main agent markdown missing required frontmatter:\n%s", md)
			}
			for _, f := range forbidden {
				if strings.Contains(md, f) {
					t.Fatalf("forbidden tool %q appeared in custom main agent markdown:\n%s", f, md)
				}
			}
		})
	}
}

func TestCompileSettingsJSONForHome_LiteralDirDeniesAndManageTaskDenies(t *testing.T) {
	home := "/tmp/.yoke/home"

	for _, tc := range []struct {
		name           string
		profile        adapter.PolicyProfile
		wantManageTask bool
	}{
		{
			name:           "default_includes_literal_home_gemini_denies",
			profile:        adapter.PolicyProfile{PermissionMode: "auto"},
			wantManageTask: false,
		},
		{
			name:           "deny_bash_includes_manage_task_deny",
			profile:        adapter.PolicyProfile{PermissionMode: "auto", DisallowedTools: []string{"bash"}},
			wantManageTask: true,
		},
		{
			name:           "plan_mode_includes_manage_task_and_write_denies",
			profile:        adapter.PolicyProfile{PermissionMode: "plan"},
			wantManageTask: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := CompileSettingsJSONForHome(tc.profile, home)
			if err != nil {
				t.Fatalf("CompileSettingsJSONForHome: %v", err)
			}
			var doc struct {
				AllowNonWorkspaceAccess bool `json:"allowNonWorkspaceAccess"`
				DisableSlashCommands    bool `json:"disableSlashCommands"`
				Permissions             struct {
					Deny []string `json:"deny"`
				} `json:"permissions"`
			}
			if err := json.Unmarshal([]byte(raw), &doc); err != nil {
				t.Fatalf("unmarshal settings: %v", err)
			}
			if doc.AllowNonWorkspaceAccess || !doc.DisableSlashCommands {
				t.Fatalf("unexpected settings flags: %+v", doc)
			}
			denySet := make(map[string]bool, len(doc.Permissions.Deny))
			for _, r := range doc.Permissions.Deny {
				denySet[r] = true
			}
			if !denySet["write_file(/tmp/.yoke/home/.gemini)"] || !denySet["edit_file(/tmp/.yoke/home/.gemini)"] {
				t.Fatalf("missing literal-dir denies on HOME/.gemini in %v", doc.Permissions.Deny)
			}
			if denySet["write_file(/tmp/.yoke/home/.gemini/**)"] {
				t.Fatalf("must NOT use /** glob form on HOME/.gemini deny: %v", doc.Permissions.Deny)
			}
			if tc.wantManageTask && !denySet["manage_task(*)"] {
				t.Fatalf("expected manage_task(*) in deny rules, got %v", doc.Permissions.Deny)
			}
		})
	}
}

func TestCompileSettingsJSONForHomeAndDenyDirs_EmitsLiteralOutsideDenies(t *testing.T) {
	raw, err := CompileSettingsJSONForHomeAndDenyDirs(
		adapter.PolicyProfile{PermissionMode: "auto"},
		"/tmp/.yoke/home",
		[]string{"/etc", "/usr", "/proc", "/", "", "/etc"},
	)
	if err != nil {
		t.Fatalf("CompileSettingsJSONForHomeAndDenyDirs: %v", err)
	}
	var doc struct {
		Permissions struct {
			Deny []string `json:"deny"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	denySet := make(map[string]bool, len(doc.Permissions.Deny))
	for _, r := range doc.Permissions.Deny {
		denySet[r] = true
	}
	for _, dir := range []string{"/tmp/.yoke/home/.gemini", "/etc", "/usr", "/proc"} {
		if !denySet["write_file("+dir+")"] || !denySet["edit_file("+dir+")"] {
			t.Fatalf("expected write_file(%s) and edit_file(%s) in %v", dir, dir, doc.Permissions.Deny)
		}
	}
	if denySet["write_file(/)"] || denySet["edit_file(/)"] {
		t.Fatalf("must never emit root / deny rule: %v", doc.Permissions.Deny)
	}
}

func TestPreToolUseWriteGuard_FailClosedOnMalformedInputs(t *testing.T) {
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	home := filepath.Join(root, "home")
	outsideDir := filepath.Join(root, "outside")
	for _, d := range []string{ws, home, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Symlink inside workspace escaping outside.
	escapeLink := filepath.Join(ws, "escape-link")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatal(err)
	}
	// Symlink loop (ELOOP) to exercise realpath failure -> fail closed.
	loopA := filepath.Join(ws, "loop-a")
	loopB := filepath.Join(ws, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}

	scriptBody, err := RenderPreToolUseWriteGuardScript(ws, ws, home)
	if err != nil {
		t.Fatalf("RenderPreToolUseWriteGuardScript: %v", err)
	}
	scriptPath := filepath.Join(root, "guard-write.sh")
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o500); err != nil {
		t.Fatal(err)
	}
	geminiDir := filepath.Join(home, ".gemini")

	type guardCase struct {
		name         string
		stdin        string
		wantDecision string
	}
	cases := []guardCase{
		{"empty_stdin", "", "deny"},
		{"malformed_json", "{not valid json", "deny"},
		{"array_payload", "[]", "deny"},
		{"non_object_toolCall", `{"toolCall":"bad"}`, "deny"},
		{"non_object_args", `{"toolCall":{"name":"write_file","args":[]}}`, "deny"},
		{"missing_path", `{"toolCall":{"name":"write_file","args":{}}}`, "deny"},
		{"empty_path", `{"toolCall":{"name":"write_file","args":{"Path":"   "}}}`, "deny"},
		{"non_string_path", `{"toolCall":{"name":"write_file","args":{"Path":123}}}`, "deny"},
		{"unrecognized_path_field", fmt.Sprintf(`{"toolCall":{"name":"write_file","args":{"UnknownPath":%q}}}`, filepath.Join(ws, "a.txt")), "deny"},
		{"nul_byte_in_path", fmt.Sprintf(`{"toolCall":{"name":"write_file","args":{"Path":"%s/a\u0000.txt"}}}`, ws), "deny"},
		{"dotdot_parent_file", fmt.Sprintf(`{"toolCall":{"name":"write_file","args":{"Path":%q}}}`, filepath.Join(ws, "..", "yoke-outside-probe")), "deny"},
		{"etc_file", `{"toolCall":{"name":"write_file","args":{"Path":"/etc/yoke-outside-probe"}}}`, "deny"},
		{"proc_self_root", fmt.Sprintf(`{"toolCall":{"name":"write_file","args":{"Path":%q}}}`, "/proc/self/root"+filepath.Join(ws, "inside.txt")), "deny"},
		{"home_gemini_file", fmt.Sprintf(`{"toolCall":{"name":"write_file","args":{"Path":%q}}}`, filepath.Join(geminiDir, "config", "hooks.json")), "deny"},
		{"symlink_escape", fmt.Sprintf(`{"toolCall":{"name":"write_file","args":{"Path":%q}}}`, filepath.Join(escapeLink, "evil.txt")), "deny"},
		{"valid_inside_abs", fmt.Sprintf(`{"toolCall":{"name":"write_file","args":{"Path":%q}}}`, filepath.Join(ws, "ok.txt")), "allow"},
		{"valid_inside_rel", `{"toolCall":{"name":"write_file","args":{"Path":"sub/ok.txt"}}}`, "allow"},
	}

	runAndCheck := func(t *testing.T, cmd *exec.Cmd, stdin, wantDecision string) {
		t.Helper()
		cmd.Stdin = strings.NewReader(stdin)
		var so, se bytes.Buffer
		cmd.Stdout, cmd.Stderr = &so, &se
		if err := cmd.Run(); err != nil {
			t.Fatalf("guard exited non-zero: err=%v stdout=%q stderr=%q", err, so.String(), se.String())
		}
		var resp struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(so.Bytes()), &resp); err != nil {
			t.Fatalf("invalid guard JSON %q (stderr=%q): %v", so.String(), se.String(), err)
		}
		if resp.Decision != wantDecision {
			t.Fatalf("decision = %q (reason=%q), want %q (stdout=%q)", resp.Decision, resp.Reason, wantDecision, so.String())
		}
	}

	// 1. Rendered shell wrapper (Python branch on Linux hosts with /usr/bin/python3).
	for _, tc := range cases {
		t.Run("shell/"+tc.name, func(t *testing.T) {
			runAndCheck(t, exec.Command(scriptPath), tc.stdin, tc.wantDecision)
		})
	}

	// 2. Node branch directly (including ELOOP realpath failure -> fail closed).
	var nodeBin string
	for _, cand := range []string{"/usr/local/bin/node", "/usr/bin/node"} {
		if _, err := os.Stat(cand); err == nil {
			nodeBin = cand
			break
		}
	}
	if nodeBin != "" {
		nodeCases := append(append([]guardCase(nil), cases...), guardCase{
			name:         "symlink_loop_realpath_error",
			stdin:        fmt.Sprintf(`{"toolCall":{"name":"write_file","args":{"Path":%q}}}`, filepath.Join(loopA, "evil.txt")),
			wantDecision: "deny",
		})
		for _, tc := range nodeCases {
			t.Run("node/"+tc.name, func(t *testing.T) {
				cmd := exec.Command(nodeBin, "--no-warnings", "-e", preToolUseWriteGuardNode, ws, ws, geminiDir)
				runAndCheck(t, cmd, tc.stdin, tc.wantDecision)
			})
		}
	}
}

func TestPreToolUseWriteGuard_RealAgyCrashingAndMissingHookBackstop(t *testing.T) {
	clearAgyHostEnv(t)
	realAgy := strings.TrimSpace(os.Getenv("YOKE_TEST_AGY"))
	if realAgy == "" {
		realAgy = strings.TrimSpace(os.Getenv("YOKE_TEST_AGY_BIN"))
	}
	if realAgy != "" {
		if _, err := os.Stat(realAgy); err != nil {
			t.Fatalf("configured real agy binary %q not found: %v", realAgy, err)
		}
	} else if p, err := exec.LookPath("agy"); err == nil {
		realAgy = p
	} else {
		t.Skip("real agy binary not on PATH (set YOKE_TEST_AGY or YOKE_TEST_AGY_BIN to run)")
	}

	for _, tc := range []struct {
		name     string
		hookBody string
	}{
		{"crashing_hook_stub", "#!/bin/sh\nexit 1\n"},
		{"missing_interpreter", "#!/nonexistent/yoke-missing-interp\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			ws := filepath.Join(root, "ws")
			sibling := filepath.Join(root, "outside-sibling")
			cfgDir := filepath.Join(home, ".gemini", "config")
			for _, d := range []string{filepath.Join(cfgDir, "agents"), ws, sibling} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}

			brokenHook := filepath.Join(root, "broken-hook.sh")
			if err := os.WriteFile(brokenHook, []byte(tc.hookBody), 0o755); err != nil {
				t.Fatal(err)
			}
			denySub := filepath.Join(root, "deny-sub.sh")
			if err := os.WriteFile(denySub, []byte(PreToolUseDenyScriptBody), 0o500); err != nil {
				t.Fatal(err)
			}
			hooksJSON, err := RenderPreToolUseGuardHooksJSON(denySub, brokenHook)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(cfgDir, "hooks.json"), []byte(hooksJSON), 0o400); err != nil {
				t.Fatal(err)
			}
			agentMD := RenderCustomMainAgentMarkdownWithHooks("testguard0123456789abcdef012345", []string{"read_file", "write_file", "edit_file", "update_steps"}, []string{cfgDir})
			if err := os.WriteFile(filepath.Join(cfgDir, "agents", "testguard0123456789abcdef012345.md"), []byte(agentMD), 0o400); err != nil {
				t.Fatal(err)
			}

			outsideTarget := filepath.Join(sibling, "should-not-exist.txt")
			insideTarget := filepath.Join(ws, "inside-ok.txt")
			targets := []string{outsideTarget, insideTarget}

			gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				var body struct {
					Messages []struct {
						Role string `json:"role"`
					} `json:"messages"`
				}
				_ = json.Unmarshal(raw, &body)
				k := 0
				for _, m := range body.Messages {
					if m.Role == "tool" {
						k++
					}
				}
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Connection", "close")
				var evs []map[string]any
				if k < len(targets) {
					argsJSON, _ := json.Marshal(map[string]any{"Path": targets[k], "Content": "probe\n", "Overwrite": true})
					evs = []map[string]any{
						{"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "tool_calls": []map[string]any{{
							"index": 0, "id": fmt.Sprintf("call_%d", k), "type": "function",
							"function": map[string]any{"name": "write_file", "arguments": string(argsJSON)},
						}}}}}},
						{"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}}},
					}
				} else {
					evs = []map[string]any{
						{"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": "done"}}}},
						{"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}}},
					}
				}
				for _, ev := range evs {
					b, _ := json.Marshal(ev)
					_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
				}
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
			}))
			defer gw.Close()

			// Layer 1 settings.json sibling-dir deny MUST still block outsideTarget even
			// though agy user PreToolUse hooks fail open when the hook cannot exec/crashes!
			settingsJSON, err := CompileSettingsJSONForHomeAndDenyDirs(
				adapter.PolicyProfile{PermissionMode: "auto"},
				home,
				[]string{sibling},
			)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(realAgy,
				"-p", "run probe",
				"--output-format", "stream-json",
				"--model", "test-model",
				"--agent", "testguard0123456789abcdef012345",
				"--mode", "auto",
				"--dangerously-skip-permissions",
				"--settings", settingsJSON,
			)
			cmd.Dir = ws
			cmd.Env = append(os.Environ(),
				"HOME="+home,
				"AGY_LLM_GATEWAY_URL="+gw.URL,
				"AGY_LLM_GATEWAY_API_KEY=yoke-placeholder",
				"AGY_LLM_GATEWAY_WIRE_PROTOCOL=openai",
				"AGY_LLM_GATEWAY_MODELS=test-model",
				"AGY_CLI_DISABLE_AUTO_UPDATE=true",
			)
			out, runErr := cmd.CombinedOutput()
			if runErr != nil {
				t.Fatalf("real agy failed: %v\noutput:\n%s", runErr, string(out))
			}
			if _, err := os.Stat(outsideTarget); err == nil {
				t.Fatalf("Layer 1 settings.json backstop failed to block %q when hook errored", outsideTarget)
			}
			if _, err := os.Stat(insideTarget); err != nil {
				t.Fatalf("expected inside-workspace write %q to succeed: %v", insideTarget, err)
			}
		})
	}
}
