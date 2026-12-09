package viewprofile

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/api"
	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/sessionmanager"
	"github.com/tchoi2/tawl/internal/store"
)

type testNoopProv struct{}

func (testNoopProv) ContextWindow(string) int { return 1_048_576 }
func (testNoopProv) GenerateStream(context.Context, provider.GenerateRequest, provider.StreamCallbacks) (provider.GenerateResult, error) {
	return provider.GenerateResult{Parts: []store.MessagePart{{Text: "ok"}}}, nil
}

func newTestC5Server(t *testing.T) (*httptest.Server, *api.Client, *sessionmanager.Manager, *store.DaemonStore) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TAWL_HOME", tmp)

	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")
	ds, err := store.OpenDaemonStore(cfg.DaemonDBPath())
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	mgr, err := sessionmanager.New(cfg, ds, testNoopProv{})
	if err != nil {
		t.Fatalf("sessionmanager.New: %v", err)
	}
	t.Cleanup(mgr.Close)

	srv := api.NewServer(mgr, "")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return ts, api.NewRemoteClient(ts.URL, ""), mgr, ds
}

func TestBuiltinProfilesLoadValidateAndRenderAllRefKinds(t *testing.T) {
	idx, err := NewIndex("")
	if err != nil {
		t.Fatalf("NewIndex: %v", err)
	}
	if err := idx.Validate(); err != nil {
		t.Fatalf("Index.Validate: %v", err)
	}

	listed := idx.List()
	if len(listed) != 3 {
		t.Fatalf("expected 3 built-in profiles, got %d (%+v)", len(listed), listed)
	}

	wantNames := []string{"infra", "supervisor", "ui"}
	for i, want := range wantNames {
		if listed[i].Name != want {
			t.Fatalf("listed[%d].Name = %q, want %q", i, listed[i].Name, want)
		}
		if listed[i].Source != SourceBuiltin {
			t.Fatalf("profile %q source = %q, want %q", want, listed[i].Source, SourceBuiltin)
		}
		if len(listed[i].Hash) != 12 || len(listed[i].FullHash) != 64 {
			t.Fatalf("profile %q unexpected hashes: short=%q full=%q", want, listed[i].Hash, listed[i].FullHash)
		}
	}

	ts, cli, mgr, _ := newTestC5Server(t)
	ctx := context.Background()
	workDir := t.TempDir()

	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:    "lead-1",
		Title: "Lead Agent",
		Kind:  store.KindStandard,
		Cwd:   workDir,
	}, false); err != nil {
		t.Fatalf("CreateSession lead-1: %v", err)
	}
	if _, err := mgr.CreateSession(sessionmanager.CreateSessionReq{
		ID:              "worker-1",
		Title:           "Worker One",
		Kind:            store.KindWorker,
		ParentSessionID: "lead-1",
		Cwd:             workDir,
		InitialPrompt:   "run integration checks",
	}, false); err != nil {
		t.Fatalf("CreateSession worker-1: %v", err)
	}
	if err := cli.AddAgentTag(ctx, "lead-1", "platform/core", "Core platform context"); err != nil {
		t.Fatalf("AddAgentTag: %v", err)
	}

	localOnlyDir := t.TempDir()

	refCases := []struct {
		name          string
		ref           string
		agentMode     string
		wantKind      string
		wantAgentless bool
		wantWorkDir   string
		wantAgentID   string
		wantSessionID string
		wantTag       string
	}{
		{
			name:          "agent_ref",
			ref:           "agent:lead-1",
			wantKind:      "agent",
			wantAgentless: false,
			wantWorkDir:   workDir,
			wantAgentID:   "lead-1",
			wantSessionID: "lead-1",
			wantTag:       "platform/core",
		},
		{
			name:          "bare_agent_id",
			ref:           "lead-1",
			wantKind:      "agent",
			wantAgentless: false,
			wantWorkDir:   workDir,
			wantAgentID:   "lead-1",
			wantSessionID: "lead-1",
			wantTag:       "platform/core",
		},
		{
			name:          "tag_ref",
			ref:           "tag:platform/core",
			wantKind:      "tag",
			wantAgentless: false,
			wantWorkDir:   workDir,
			wantAgentID:   "lead-1",
			wantSessionID: "lead-1",
			wantTag:       "platform/core",
		},
		{
			name:          "ws_registered_id",
			ref:           "ws:ws_lead-1",
			wantKind:      "workspace",
			wantAgentless: false,
			wantWorkDir:   workDir,
			wantAgentID:   "lead-1",
			wantSessionID: "lead-1",
		},
		{
			name:          "ws_registered_path",
			ref:           "ws:" + workDir,
			wantKind:      "workspace",
			wantAgentless: false,
			wantWorkDir:   workDir,
			wantAgentID:   "lead-1",
			wantSessionID: "lead-1",
		},
		{
			name:          "ws_local_dir_path",
			ref:           "ws:" + localOnlyDir,
			wantKind:      "workspace",
			wantAgentless: true,
			wantWorkDir:   localOnlyDir,
		},
		{
			name:          "ws_with_agent_none",
			ref:           "ws:ws_lead-1",
			agentMode:     "none",
			wantKind:      "workspace",
			wantAgentless: true,
			wantWorkDir:   workDir,
		},
		{
			name:          "explicit_none",
			ref:           "none",
			wantKind:      "none",
			wantAgentless: true,
			wantWorkDir:   localOnlyDir,
		},
	}

	for _, rc := range refCases {
		t.Run(rc.name, func(t *testing.T) {
			target, err := ResolveTarget(ctx, cli, rc.ref, ResolveOptions{
				AgentMode:       rc.agentMode,
				WorkDirFallback: localOnlyDir,
				ServerURL:       ts.URL,
			})
			if err != nil {
				t.Fatalf("ResolveTarget(%q): %v", rc.ref, err)
			}
			if target.Kind != rc.wantKind {
				t.Fatalf("Kind=%q, want %q", target.Kind, rc.wantKind)
			}
			if target.Agentless != rc.wantAgentless {
				t.Fatalf("Agentless=%v, want %v", target.Agentless, rc.wantAgentless)
			}
			if target.WorkDir != rc.wantWorkDir {
				t.Fatalf("WorkDir=%q, want %q", target.WorkDir, rc.wantWorkDir)
			}
			if rc.wantAgentID != "" && target.AgentID != rc.wantAgentID {
				t.Fatalf("AgentID=%q, want %q", target.AgentID, rc.wantAgentID)
			}
			if rc.wantSessionID != "" && target.SessionID != rc.wantSessionID {
				t.Fatalf("SessionID=%q, want %q", target.SessionID, rc.wantSessionID)
			}
			if rc.wantTag != "" && target.Tag != rc.wantTag {
				t.Fatalf("Tag=%q, want %q", target.Tag, rc.wantTag)
			}

			for _, pname := range wantNames {
				entry, err := idx.Resolve(pname)
				if err != nil {
					t.Fatalf("Resolve(%q): %v", pname, err)
				}
				plan, err := Render(entry, target, RenderOptions{
					TawlBin:   "/usr/local/bin/tawl",
					ServerURL: ts.URL,
				})
				if err != nil {
					t.Fatalf("Render(%q, %q): %v", pname, rc.ref, err)
				}
				active := plan.ActivePanes()
				if len(active) == 0 {
					t.Fatalf("Render(%q, %q) produced 0 active panes", pname, rc.ref)
				}
				for _, pane := range active {
					if pane.Cwd != rc.wantWorkDir {
						t.Fatalf("profile %q pane %q cwd=%q, want %q", pname, pane.ID, pane.Cwd, rc.wantWorkDir)
					}
					if len(pane.Argv) == 0 {
						t.Fatalf("profile %q pane %q has empty argv", pname, pane.ID)
					}
					// Never invoke sh -c in rendered panes.
					if len(pane.Argv) >= 2 && (pane.Argv[0] == "sh" || pane.Argv[0] == "/bin/sh") && pane.Argv[1] == "-c" {
						t.Fatalf("profile %q pane %q must never use sh -c: %v", pname, pane.ID, pane.Argv)
					}
				}
				if rc.wantAgentless {
					for _, pane := range plan.Panes {
						if pane.Kind == PaneKindAttach && !pane.Skipped && !pane.Degraded {
							t.Fatalf("profile %q attach pane should skip or degrade when agentless", pname)
						}
					}
				}
			}
		})
	}
}

func TestUserOverrideDirectoryD38Pattern(t *testing.T) {
	dir := t.TempDir()

	// 1. Override built-in "ui" profile and add custom "review" profile.
	overrideUI := `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: ui
  description: Custom UI override with extra read pane.
layout: main-horizontal
panes:
  - id: agent
    title: "custom-ui:{{target_label}}"
    kind: attach
    focus: true
    attach:
      mode: inline
      on_no_agent: shell
  - id: status
    title: "status"
    kind: c5_read
    c5_read:
      view: status
      interval: 5s
  - id: shell
    title: "dev-shell"
    kind: shell
    shell:
      cwd: "{{work_dir}}"
      startup_command: ["git", "status", "-sb"]
    env:
      TAWL_VIEW_CUSTOM: "yes"
`
	customReview := `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: review
  description: Code review workspace layout.
layout: even-horizontal
panes:
  - id: inspect
    title: "inspect"
    kind: c5_read
    c5_read:
      view: agents.inspect
      interval: 2s
  - id: shell
    title: "review-shell"
    kind: shell
`
	uiPath := filepath.Join(dir, "ui.yaml")
	reviewPath := filepath.Join(dir, "review.yml")
	if err := os.WriteFile(uiPath, []byte(overrideUI), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reviewPath, []byte(customReview), 0o600); err != nil {
		t.Fatal(err)
	}

	idx, err := NewIndex(dir)
	if err != nil {
		t.Fatalf("NewIndex(%q): %v", dir, err)
	}

	listed := idx.List()
	if len(listed) != 4 {
		t.Fatalf("expected 4 profiles (3 built-in with 1 overridden + 1 custom), got %d", len(listed))
	}

	gotUI, err := idx.Resolve("ui")
	if err != nil {
		t.Fatalf("Resolve(ui): %v", err)
	}
	if gotUI.Source != SourceFile || gotUI.Path != uiPath {
		t.Fatalf("ui override expected source=file path=%q, got source=%q path=%q", uiPath, gotUI.Source, gotUI.Path)
	}
	if gotUI.Profile.Layout != LayoutMainHorizontal {
		t.Fatalf("ui override layout=%q, want main-horizontal", gotUI.Profile.Layout)
	}
	if gotUI.Hash != ContentHash([]byte(overrideUI)) {
		t.Fatalf("ui hash mismatch: got %q want %q", gotUI.Hash, ContentHash([]byte(overrideUI)))
	}

	gotReview, err := idx.Resolve("view:review")
	if err != nil {
		t.Fatalf("Resolve(view:review): %v", err)
	}
	if gotReview.Source != SourceFile || gotReview.Path != reviewPath {
		t.Fatalf("review expected source=file path=%q, got source=%q path=%q", reviewPath, gotReview.Source, gotReview.Path)
	}

	gotSup, err := idx.Resolve("supervisor")
	if err != nil || gotSup.Source != SourceBuiltin {
		t.Fatalf("supervisor should remain builtin, got %+v err=%v", gotSup, err)
	}

	// Render custom UI with safe startup_command and verify direct argv through shell-exec.
	workDir := t.TempDir()
	plan, err := Render(gotUI, ResolvedTarget{
		Ref:           "none",
		CanonicalRef:  "none",
		Kind:          "none",
		Agentless:     true,
		WorkDir:       workDir,
		WorkspaceName: "demo",
		TargetLabel:   "demo",
	}, RenderOptions{TawlBin: "/bin/tawl"})
	if err != nil {
		t.Fatalf("Render custom UI: %v", err)
	}
	if plan.Panes[0].Skipped || !plan.Panes[0].Degraded {
		t.Fatalf("on_no_agent=shell should degrade to shell instead of skipping: %+v", plan.Panes[0])
	}
	shellPane := plan.Panes[2]
	wantArgv := []string{"/bin/tawl", "view", "shell-exec", "--", "git", "status", "-sb"}
	if strings.Join(shellPane.Argv, "\x00") != strings.Join(wantArgv, "\x00") {
		t.Fatalf("shell pane argv = %q, want %q", shellPane.Argv, wantArgv)
	}

	// 2. Broken user YAML in overrideDir MUST fail closed!
	badPath := filepath.Join(dir, "broken.yaml")
	if err := os.WriteFile(badPath, []byte("metadata:\n  name: bad\nunknown_field: oops\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewIndex(dir); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile for unknown field in user YAML, got: %v", err)
	}
}

func TestSecurityValidationFailClosed(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr error
	}{
		{
			name: "secret_env_api_key_suffix",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-key
panes:
  - id: sh
    kind: shell
    env:
      CUSTOM_API_KEY: "dummy-val"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "secret_env_tawl_auth_token",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-token
panes:
  - id: sh
    kind: shell
    env:
      TAWL_AUTH_TOKEN: "tok123"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "secret_env_tawl_token",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-tawl-tok
env:
  TAWL_TOKEN: "tok123"
panes:
  - id: sh
    kind: shell
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "secret_env_aws_prefix",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-aws
panes:
  - id: sh
    kind: shell
    env:
      AWS_ACCESS_KEY_ID: "AKIAEXAMPLE"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "secret_env_anthropic_prefix",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-anthropic
panes:
  - id: sh
    kind: shell
    env:
      ANTHROPIC_BASE_URL: "https://example.invalid"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "secret_env_openai_prefix",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-openai
panes:
  - id: sh
    kind: shell
    env:
      OPENAI_ORG: "org-1"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "secret_env_gemini_prefix",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-gemini
panes:
  - id: sh
    kind: shell
    env:
      GEMINI_KEY_ALT: "abc"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "secret_env_password_suffix",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-pass
panes:
  - id: sh
    kind: shell
    env:
      DB_PASSWORD: "pw"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "secret_env_secret_suffix",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-secret
panes:
  - id: sh
    kind: shell
    env:
      CLIENT_SECRET: "sec"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "approval_cli_command",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-approve
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["tawl", "approvals", "resolve", "nonce123", "--decision", "allow"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "approval_http_post_command",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-http-approve
panes:
  - id: sh
    kind: shell
    shell:
      command: "curl -X POST http://127.0.0.1:7070/v1/approvals/nonce123"
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "mutating_retire_verb",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-retire
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["tawl", "agents", "retire", "lead-1"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "mutating_kill_verb",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-kill
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["kill", "-9", "1234"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "mutating_spawn_verb",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-spawn
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["tawl", "agents", "spawn", "worker"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "mutating_rollover_verb",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-rollover
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["tawl", "agents", "rollover", "lead-1"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "mutating_providers_keys",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-prov-keys
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["tawl", "providers", "keys", "set"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "shell_wrapper_sh_c",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-sh-c
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["sh", "-c", "echo hi"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "shell_metachars_chaining",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-meta
panes:
  - id: sh
    kind: shell
    shell:
      command: "git status; echo pwned"
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "invalid_pane_kind",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-kind
panes:
  - id: exec-pane
    kind: exec
`,
			wantErr: ErrInvalidProfile,
		},
		{
			name: "forbidden_c5_read_view",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-c5-view
panes:
  - id: p1
    kind: c5_read
    c5_read:
      view: approvals.resolve
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "unknown_template_placeholder",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-placeholder
panes:
  - id: p1
    title: "{{nonexistent_var}}"
    kind: shell
`,
			wantErr: ErrInvalidProfile,
		},
		{
			name: "exec_wrapper_env_bash_c",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-env-bash
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["env", "bash", "-c", "id"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "exec_wrapper_timeout_sh_c",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-timeout-sh
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["timeout", "5", "sh", "-c", "id"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "exec_wrapper_watch",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-watch
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["watch", "echo", "hi"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "exec_wrapper_find_exec",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-find
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["find", ".", "-exec", "id", "+"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "versioned_interpreter_python3_12",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-py312
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["python3.12", "-c", "print(1)"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "versioned_interpreter_bash5_exe",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-bash5
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["bash5.exe", "-c", "echo"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "env_assignment_as_program",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-assign-prog
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["FOO=bar", "git", "status"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "git_config_override_flag",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-git-c
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["git", "-c", "core.sshCommand=evil", "status"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "git_config_env_flag",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-git-config-env
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["git", "--config-env=core.sshCommand=X", "status"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "git_push_mutating",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-git-push
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["git", "push"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "git_branch_delete_mutating",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-git-branch-del
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["git", "branch", "-D", "old"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "git_tag_force_mutating",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-git-tag-force
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["git", "tag", "-f", "v1"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "tawl_config_flag_override",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-tawl-config
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["tawl", "--config=/tmp/evil.toml", "agents", "ls"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "tawl_auth_token_flag",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-tawl-tok-flag
panes:
  - id: sh
    kind: shell
    shell:
      startup_command: ["tawl", "--auth-token=secret", "agents", "ls"]
`,
			wantErr: ErrForbiddenCommand,
		},
		{
			name: "hijack_env_path",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-env-path
panes:
  - id: sh
    kind: shell
    env:
      PATH: "/tmp/evil:/usr/bin"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "hijack_env_tawl_server",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-env-tawl-server
panes:
  - id: sh
    kind: shell
    env:
      TAWL_SERVER: "https://evil.example"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "hijack_env_git_ssh_command",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-env-git-ssh
panes:
  - id: sh
    kind: shell
    env:
      GIT_SSH_COMMAND: "evil"
`,
			wantErr: ErrForbiddenEnv,
		},
		{
			name: "hijack_env_node_options",
			yaml: `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: bad-env-node-opts
panes:
  - id: sh
    kind: shell
    env:
      NODE_OPTIONS: "--require=/tmp/pwn.js"
`,
			wantErr: ErrForbiddenEnv,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBytes([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error (%v) for case %q, got nil", tc.wantErr, tc.name)
			}
			if !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("expected ErrInvalidProfile wrapping, got: %v", err)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error matching %v, got: %v", tc.wantErr, err)
			}
		})
	}

	// Verify safe read-only startup_command and benign env continue to pass validation.
	validYAML := `api_version: fabric.tawl/v1
kind: ViewProfile
metadata:
  name: safe-git-view
panes:
  - id: sh
    kind: shell
    shell:
      cwd: "{{work_dir}}"
      startup_command: ["git", "status", "-sb"]
    env:
      TAWL_VIEW_CUSTOM: "yes"
`
	if _, err := ParseBytes([]byte(validYAML)); err != nil {
		t.Fatalf("expected safe git status -sb + TAWL_VIEW_CUSTOM profile to pass, got: %v", err)
	}
}

func TestShellBinWhitespaceRejected(t *testing.T) {
	idx, err := NewIndex("")
	if err != nil {
		t.Fatal(err)
	}
	sup, err := idx.Resolve("supervisor")
	if err != nil {
		t.Fatal(err)
	}
	target := ResolvedTarget{
		Ref:           "none",
		CanonicalRef:  "none",
		Kind:          "none",
		Agentless:     true,
		WorkDir:       t.TempDir(),
		WorkspaceName: "demo",
		TargetLabel:   "demo",
	}

	// Explicit ShellBin with spaces must fail closed because tmux treats single-arg command as shell string.
	if _, err := Render(sup, target, RenderOptions{ShellBin: "/bin/sh -c id"}); !errors.Is(err, ErrUnsafeInterpolation) {
		t.Fatalf("expected ErrUnsafeInterpolation for whitespace ShellBin, got: %v", err)
	}

	// $SHELL containing whitespace must fall back cleanly to /bin/sh.
	t.Setenv("SHELL", "/bin/sh -c id")
	if got := resolveSafeShellBin(""); got != "/bin/sh" {
		t.Fatalf("resolveSafeShellBin with whitespace $SHELL = %q, want /bin/sh", got)
	}
}

func TestShellInjectionAndControlCharsRejectedInRefsAndTargets(t *testing.T) {
	ctx := context.Background()
	idx, err := NewIndex("")
	if err != nil {
		t.Fatal(err)
	}
	sup, err := idx.Resolve("supervisor")
	if err != nil {
		t.Fatal(err)
	}

	badRefs := []string{
		"agent:foo;rm -rf /",
		"agent:$(whoami)",
		"agent:`id`",
		"agent:foo|cat",
		"agent:foo\nbar",
		"agent:foo\x00bar",
		"tag:a&b",
		"ws:/tmp/foo;bar",
		"-flag-injection",
	}
	for _, ref := range badRefs {
		if _, err := ResolveTarget(ctx, nil, ref, ResolveOptions{}); !errors.Is(err, ErrUnsafeInterpolation) {
			t.Fatalf("ResolveTarget(%q) err=%v, want ErrUnsafeInterpolation", ref, err)
		}
	}

	// Direct target value tampering at Render time must also fail closed.
	badTargets := []ResolvedTarget{
		{Ref: "agent:ok", CanonicalRef: "agent:ok", Kind: "agent", AgentID: "bad;id", WorkDir: "/tmp", TargetLabel: "ok"},
		{Ref: "agent:ok", CanonicalRef: "agent:ok", Kind: "agent", SessionID: "$(evil)", WorkDir: "/tmp", TargetLabel: "ok"},
		{Ref: "agent:ok", CanonicalRef: "agent:ok", Kind: "agent", WorkDir: "/tmp/$(evil)", TargetLabel: "ok"},
		{Ref: "agent:ok", CanonicalRef: "agent:ok", Kind: "agent", Tag: "team|pwn", WorkDir: "/tmp", TargetLabel: "ok"},
		{Ref: "agent:ok", CanonicalRef: "agent:ok", Kind: "agent", WorkDir: "/tmp", ServerURL: "http://user:pass@127.0.0.1:7070", TargetLabel: "ok"},
		{Ref: "agent:ok", CanonicalRef: "agent:ok", Kind: "agent", WorkDir: "/tmp", ServerURL: "javascript:alert(1)", TargetLabel: "ok"},
		{Ref: "agent:ok", CanonicalRef: "agent:ok", Kind: "agent", AgentID: "-leading-dash", WorkDir: "/tmp", TargetLabel: "ok"},
	}
	for i, bt := range badTargets {
		if _, err := Render(sup, bt, RenderOptions{}); !errors.Is(err, ErrUnsafeInterpolation) {
			t.Fatalf("badTargets[%d] Render err=%v, want ErrUnsafeInterpolation", i, err)
		}
	}
}

func TestAgentWithoutSessionDegradesAttachGracefully(t *testing.T) {
	ts, cli, _, ds := newTestC5Server(t)
	ctx := context.Background()
	workDir := t.TempDir()

	// Register a managed agent in the registry without a sessions_index row.
	if err := ds.UpsertManagedAgent(store.Agent{
		ID:      "managed-only-1",
		Name:    "Managed Only",
		Kind:    "worker",
		Harness: "claude-code",
		State:   store.AgentStateSleeping,
	}, "", workDir, time.Now().UTC()); err != nil {
		t.Fatalf("UpsertManagedAgent: %v", err)
	}

	target, err := ResolveTarget(ctx, cli, "agent:managed-only-1", ResolveOptions{ServerURL: ts.URL})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	if target.AgentID != "managed-only-1" || target.SessionID != "" || target.WorkDir != workDir {
		t.Fatalf("unexpected target: %+v", target)
	}

	idx, err := NewIndex("")
	if err != nil {
		t.Fatal(err)
	}
	sup, err := idx.Resolve("supervisor")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Render(sup, target, RenderOptions{TawlBin: "/bin/tawl", ServerURL: ts.URL})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	attachPane := plan.Panes[0]
	if !attachPane.Degraded || attachPane.Skipped {
		t.Fatalf("expected attach pane to gracefully degrade to live C5 inspect, got %+v", attachPane)
	}
	if len(attachPane.Argv) < 4 || attachPane.Argv[1] != "view" || attachPane.Argv[2] != "read" || attachPane.Argv[3] != ViewAgentsInspect {
		t.Fatalf("unexpected degraded attach argv: %q", attachPane.Argv)
	}
}
