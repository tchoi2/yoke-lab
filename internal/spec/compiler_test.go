package spec

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
)

func TestDefaultDescriptorCatalogAndOverrideLoader(t *testing.T) {
	cat := DefaultDescriptorCatalog()

	native, ok := cat.Get("yoke-native")
	if !ok {
		t.Fatal("missing yoke-native descriptor")
	}
	if native.LoopLocation != adapter.LoopLocationControlPlane {
		t.Fatalf("yoke-native loop_location=%q", native.LoopLocation)
	}
	for slot, lvl := range native.Slots {
		if lvl != adapter.SlotNative {
			t.Fatalf("yoke-native slot %q level=%q, want native", slot, lvl)
		}
	}
	if !native.Capabilities.Steer || !native.Capabilities.Interrupt || !native.Capabilities.PTYAttach ||
		!native.Capabilities.Fork || !native.Capabilities.NativeResume || !native.Capabilities.PermissionSTDIO {
		t.Fatalf("yoke-native expected all capabilities true: %+v", native.Capabilities)
	}

	cc, ok := cat.Get("claude-code")
	if !ok || cc.Slots["compact_at"] != adapter.SlotMeasured || cc.Slots["workspace_policy"] != adapter.SlotMeasured || !cc.Capabilities.PermissionSTDIO {
		t.Fatalf("unexpected claude-code descriptor: ok=%v %+v", ok, cc)
	}

	oc, ok := cat.Get("opencode")
	if !ok {
		t.Fatal("missing opencode descriptor")
	}
	if oc.Slots["compact_at"] != adapter.SlotNative ||
		oc.Slots["tool_allowlist"] != adapter.SlotNative ||
		oc.Slots["output_cap"] != adapter.SlotNative ||
		oc.Slots["model_override"] != adapter.SlotNative ||
		oc.Slots["report_cap"] != adapter.SlotExtension ||
		oc.Slots["workspace_policy"] != adapter.SlotMeasured {
		t.Fatalf("unexpected opencode slots: %+v", oc.Slots)
	}
	if !oc.Capabilities.Steer || !oc.Capabilities.Interrupt || !oc.Capabilities.PTYAttach ||
		!oc.Capabilities.Fork || !oc.Capabilities.NativeResume || oc.Capabilities.PermissionSTDIO {
		t.Fatalf("unexpected opencode capabilities: %+v", oc.Capabilities)
	}

	// Load local override file (Q3.1).
	overridePath := filepath.Join(t.TempDir(), "custom-harness.json")
	overrideJSON := `{
  "harness_id": "opencode",
  "loop_location": "workspace",
  "instruction_file": "AGENTS.md",
  "slots": {
    "compact_at": "native",
    "tool_allowlist": "native",
    "output_cap": "native",
    "model_override": "native",
    "report_cap": "native"
  },
  "capabilities": {
    "steer": true, "interrupt": true, "pty_attach": true, "fork": true, "native_resume": true, "permission_stdio": true
  }
}`
	if err := os.WriteFile(overridePath, []byte(overrideJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := cat.LoadOverrideFile(overridePath)
	if err != nil {
		t.Fatalf("LoadOverrideFile: %v", err)
	}
	if loaded.Slots["report_cap"] != adapter.SlotNative || !loaded.Capabilities.PermissionSTDIO {
		t.Fatalf("override did not apply: %+v", loaded)
	}
	ocAfter, _ := cat.Get("opencode")
	if ocAfter.Slots["report_cap"] != adapter.SlotNative {
		t.Fatalf("catalog did not store override: %+v", ocAfter)
	}
}

func TestCompileAcrossHarnessesAndPolicyGapEvents(t *testing.T) {
	idx, err := NewIndex("")
	if err != nil {
		t.Fatal(err)
	}
	workerSpec, err := idx.Resolve("spec:worker", false)
	if err != nil {
		t.Fatal(err)
	}
	cat := DefaultDescriptorCatalog()
	fixedNow := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	ccDesc, _ := cat.Get("claude-code")
	ccOut, err := Compile(workerSpec, ccDesc, BoundedOverrides{}, CompileOptions{
		StrictSecurity: true,
		AgentID:        "agt-1",
		SessionID:      "ses-1",
		Now:            fixedNow,
	})
	if err != nil {
		t.Fatalf("Compile(worker, claude-code): %v", err)
	}
	if ccOut.SpecRef != workerSpec.Ref || ccOut.HarnessID != "claude-code" {
		t.Fatalf("unexpected compiled header: %+v", ccOut)
	}
	if !ccOut.Profile.Trimmed || ccOut.Profile.ReportCapBytes != 2048 || ccOut.Profile.Model != "sonnet" {
		t.Fatalf("unexpected worker PolicyProfile: %+v", ccOut.Profile)
	}
	if ccOut.Profile.MCPConfigJSON != `{"mcpServers":{}}` {
		t.Fatalf("expected trimmed empty MCPConfigJSON, got %q", ccOut.Profile.MCPConfigJSON)
	}
	if !json.Valid([]byte(ccOut.Profile.SettingsJSON)) {
		t.Fatalf("SettingsJSON is not valid JSON: %q", ccOut.Profile.SettingsJSON)
	}
	if len(ccOut.Gaps) != 1 || ccOut.Gaps[0].Knob != "compact_at" || ccOut.Gaps[0].Level != adapter.SlotMeasured || ccOut.Gaps[0].SecurityRelevant {
		t.Fatalf("expected 1 non-security compact_at measured gap on claude-code, got %+v", ccOut.Gaps)
	}
	if len(ccOut.Events) != 1 {
		t.Fatalf("expected 1 policy.gap event, got %d", len(ccOut.Events))
	}
	ev := ccOut.Events[0]
	if ev.SchemaVersion != adapter.SchemaVersionC6 || ev.Layer != adapter.LayerHarness || ev.Type != "policy.gap" || !ev.Trusted {
		t.Fatalf("invalid C6 policy.gap event envelope: %+v", ev)
	}
	if ev.Harness != "claude-code" || ev.AgentID != "agt-1" || ev.SessionID != "ses-1" || !ev.Timestamp.Equal(fixedNow) {
		t.Fatalf("unexpected C6 event metadata: %+v", ev)
	}

	// opencode & yoke-native enforce compact_at natively -> 0 gaps for I2 worker.
	for _, hid := range []string{"opencode", "yoke-native"} {
		desc, _ := cat.Get(hid)
		out, err := Compile(workerSpec, desc, BoundedOverrides{}, CompileOptions{StrictSecurity: true})
		if err != nil {
			t.Fatalf("Compile(worker, %s): %v", hid, err)
		}
		if len(out.Gaps) != 0 || len(out.Events) != 0 {
			t.Fatalf("expected 0 gaps on %s for I2 worker, got gaps=%+v events=%+v", hid, out.Gaps, out.Events)
		}
	}
}

func TestCompileSecurityRelevantGapFailClosedAndAllowAdvisory(t *testing.T) {
	idx, err := NewIndex("")
	if err != nil {
		t.Fatal(err)
	}
	reviewerSpec, err := idx.Resolve("spec:reviewer", false)
	if err != nil {
		t.Fatal(err)
	}
	cat := DefaultDescriptorCatalog()
	ccDesc, _ := cat.Get("claude-code")

	// StrictSecurity without AllowAdvisory must fail closed on Mode B advisory I0 read-only spec.
	if _, err := Compile(reviewerSpec, ccDesc, BoundedOverrides{}, CompileOptions{
		StrictSecurity: true,
		AllowAdvisory:  false,
	}); !errors.Is(err, ErrSecurityPolicyGap) {
		t.Fatalf("expected ErrSecurityPolicyGap, got %v", err)
	}

	// With AllowAdvisory=true, compile succeeds and emits security-relevant PolicyGap + C6 event.
	out, err := Compile(reviewerSpec, ccDesc, BoundedOverrides{}, CompileOptions{
		StrictSecurity: true,
		AllowAdvisory:  true,
	})
	if err != nil {
		t.Fatalf("Compile with AllowAdvisory=true: %v", err)
	}
	foundSecGap := false
	for _, g := range out.Gaps {
		if g.SecurityRelevant && g.Knob == "workspace_policy" {
			foundSecGap = true
		}
	}
	if !foundSecGap {
		t.Fatalf("expected security-relevant workspace_policy gap, got %+v", out.Gaps)
	}

	// On Mode A yoke-native, strict security succeeds without advisory gap and emits workspace_policy into SettingsJSON.
	nativeDesc, _ := cat.Get("yoke-native")
	nativeOut, err := Compile(reviewerSpec, nativeDesc, BoundedOverrides{}, CompileOptions{
		StrictSecurity: true,
	})
	if err != nil {
		t.Fatalf("Compile(reviewer, yoke-native): %v", err)
	}
	for _, g := range nativeOut.Gaps {
		if g.SecurityRelevant {
			t.Fatalf("unexpected security-relevant gap on yoke-native: %+v", g)
		}
	}
	var nativeSettings struct {
		WorkspacePolicy struct {
			ROPaths     []string `json:"ro_paths"`
			DeniedPaths []string `json:"denied_paths"`
		} `json:"workspace_policy"`
	}
	if err := json.Unmarshal([]byte(nativeOut.Profile.SettingsJSON), &nativeSettings); err != nil {
		t.Fatalf("unmarshal native SettingsJSON: %v (%s)", err, nativeOut.Profile.SettingsJSON)
	}
	if !slices.Contains(nativeSettings.WorkspacePolicy.ROPaths, ".") ||
		!slices.Contains(nativeSettings.WorkspacePolicy.DeniedPaths, ".git/hooks/") {
		t.Fatalf("expected workspace_policy emitted into yoke-native SettingsJSON, got %+v (%s)", nativeSettings.WorkspacePolicy, nativeOut.Profile.SettingsJSON)
	}

	// I1 spec with rw_paths restriction on Mode B must also fail closed under StrictSecurity.
	rwOnlyI1 := IndexedSpec{
		Name: "scoped-editor",
		Hash: "111122223333",
		Spec: AgentSpec{
			Metadata: Metadata{Name: "scoped-editor"},
			Execution: ExecutionContract{
				Harnesses:       []string{"claude-code"},
				MinIsolation:    "I1",
				WorkspacePolicy: WorkspacePolicy{RWPaths: []string{"docs/"}},
			},
		},
	}
	if _, err := Compile(rwOnlyI1, ccDesc, BoundedOverrides{}, CompileOptions{
		StrictSecurity: true,
	}); !errors.Is(err, ErrSecurityPolicyGap) {
		t.Fatalf("expected ErrSecurityPolicyGap for I1 rw_paths on Mode B, got %v", err)
	}
}

func TestCompileBoundedOverridesAndSafetyFloors(t *testing.T) {
	idx, err := NewIndex("")
	if err != nil {
		t.Fatal(err)
	}
	reviewerSpec, err := idx.Resolve("spec:reviewer", false)
	if err != nil {
		t.Fatal(err)
	}
	cat := DefaultDescriptorCatalog()
	ocDesc, _ := cat.Get("opencode")

	// Non-empty overrides rejected when AgentIdle == false.
	_, err = Compile(reviewerSpec, ocDesc, BoundedOverrides{
		AddAllowTools: []string{"view_image"},
	}, CompileOptions{AgentIdle: false})
	if !errors.Is(err, ErrOverrideRequiresIdle) {
		t.Fatalf("expected ErrOverrideRequiresIdle when not idle, got %v", err)
	}

	// Attempting to re-allow a tool denied by the spec ("write") must fail closed!
	_, err = Compile(reviewerSpec, ocDesc, BoundedOverrides{
		AddAllowTools: []string{"write"},
	}, CompileOptions{AgentIdle: true})
	if !errors.Is(err, ErrOverrideWeakensPolicy) {
		t.Fatalf("expected ErrOverrideWeakensPolicy when allowing denied tool, got %v", err)
	}

	// Valid idle overrides: add allowed tool, add denied tool (tightening), add MCP server.
	out, err := Compile(reviewerSpec, ocDesc, BoundedOverrides{
		AddAllowTools: []string{"view_image"},
		AddDenyTools:  []string{"glob"},
		AddMCPServers: []string{"docs-ro"},
	}, CompileOptions{AgentIdle: true})
	if err != nil {
		t.Fatalf("Compile with valid idle overrides: %v", err)
	}
	if !slices.Contains(out.Profile.AllowedTools, "view_image") {
		t.Fatalf("expected view_image in AllowedTools, got %v", out.Profile.AllowedTools)
	}
	if slices.Contains(out.Profile.AllowedTools, "glob") {
		t.Fatalf("expected newly denied tool glob removed from AllowedTools, got %v", out.Profile.AllowedTools)
	}
	if !slices.Contains(out.Profile.DisallowedTools, "glob") || !slices.Contains(out.Profile.DisallowedTools, "write") {
		t.Fatalf("expected glob and write in DisallowedTools, got %v", out.Profile.DisallowedTools)
	}
	var mcpObj map[string]map[string]any
	if err := json.Unmarshal([]byte(out.Profile.MCPConfigJSON), &mcpObj); err != nil {
		t.Fatalf("invalid MCPConfigJSON: %v (%s)", err, out.Profile.MCPConfigJSON)
	}
	if _, ok := mcpObj["mcpServers"]["docs-ro"]; !ok {
		t.Fatalf("expected docs-ro in MCPConfigJSON: %s", out.Profile.MCPConfigJSON)
	}
}

func TestCompileDirtySpecAndHarnessAllowlist(t *testing.T) {
	cat := DefaultDescriptorCatalog()
	ccDesc, _ := cat.Get("claude-code")
	ocDesc, _ := cat.Get("opencode")

	sp := IndexedSpec{
		Ref:   "spec:custom@abcdef123456",
		Name:  "custom",
		Hash:  "abcdef123456",
		Dirty: true,
		Spec: AgentSpec{
			Metadata: Metadata{Name: "custom"},
			Execution: ExecutionContract{
				Harnesses:    []string{"claude-code"},
				MinIsolation: "I2",
			},
		},
	}

	// Harness not in spec.Execution.Harnesses fails.
	if _, err := Compile(sp, ocDesc, BoundedOverrides{}, CompileOptions{}); !errors.Is(err, ErrHarnessNotAllowed) {
		t.Fatalf("expected ErrHarnessNotAllowed, got %v", err)
	}

	// Dirty spec fails for remote placement.
	if _, err := Compile(sp, ccDesc, BoundedOverrides{}, CompileOptions{RemotePlacement: true}); !errors.Is(err, ErrDirtySpecRemote) {
		t.Fatalf("expected ErrDirtySpecRemote, got %v", err)
	}

	// Dirty spec allowed locally with warning.
	out, err := Compile(sp, ccDesc, BoundedOverrides{}, CompileOptions{RemotePlacement: false})
	if err != nil {
		t.Fatalf("expected dirty spec allowed locally, got %v", err)
	}
	if !out.Dirty || len(out.Warnings) == 0 {
		t.Fatalf("expected Dirty=true and warning, got %+v", out)
	}
}

func TestCompileDirtySpecRemoteHintsAllReasons(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	cat := DefaultDescriptorCatalog()
	nativeDesc, _ := cat.Get("yoke-native")
	specPath := filepath.Join(fakeHome, ".config", "yoke", "specs", "role.toml")

	baseSpec := func(path string, reason DirtyReason) IndexedSpec {
		return IndexedSpec{
			Ref:         "spec:custom-role@abcdef123456",
			Name:        "custom-role",
			Hash:        "abcdef123456",
			Path:        path,
			Dirty:       true,
			DirtyReason: reason,
			Spec: AgentSpec{
				Metadata: Metadata{Name: "custom-role"},
				Execution: ExecutionContract{
					Harnesses:    []string{"yoke-native"},
					MinIsolation: "I2",
				},
			},
		}
	}

	cases := []struct {
		name      string
		sp        IndexedSpec
		wantParts []string
	}{
		{
			name: "not_in_git_repo",
			sp:   baseSpec(specPath, DirtyNotInGitRepo),
			wantParts: []string{
				"spec:custom-role@abcdef123456",
				"~/.config/yoke/specs/role.toml",
				"not in a git repository",
				`git -C ~/.config/yoke/specs init && git -C ~/.config/yoke/specs add role.toml && git -C ~/.config/yoke/specs commit -m "track spec"`,
				"--spec worker",
			},
		},
		{
			name: "untracked",
			sp:   baseSpec(specPath, DirtyUntracked),
			wantParts: []string{
				"~/.config/yoke/specs/role.toml",
				"untracked or gitignored",
				`git -C ~/.config/yoke/specs add role.toml && git -C ~/.config/yoke/specs commit -m "add spec"`,
				"--spec worker",
			},
		},
		{
			name: "uncommitted",
			sp:   baseSpec(specPath, DirtyUncommitted),
			wantParts: []string{
				"~/.config/yoke/specs/role.toml",
				"uncommitted changes in git",
				`git -C ~/.config/yoke/specs add role.toml && git -C ~/.config/yoke/specs commit -m "update spec"`,
				`git -C ~/.config/yoke/specs checkout -- role.toml`,
				"--spec worker",
			},
		},
		{
			name: "stored_pin",
			sp:   baseSpec("", DirtyStoredPin),
			wantParts: []string{
				"spec:custom-role@abcdef123456",
				"pinned to a dirty spec snapshot",
				"specs_dir",
				"yoke specs ls",
				"DIRTY=no",
				"--spec worker",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(tc.sp, nativeDesc, BoundedOverrides{}, CompileOptions{RemotePlacement: true})
			if !errors.Is(err, ErrDirtySpecRemote) {
				t.Fatalf("expected ErrDirtySpecRemote, got %v", err)
			}
			msg := err.Error()
			for _, want := range tc.wantParts {
				if !strings.Contains(msg, want) {
					t.Fatalf("%s error missing %q:\n%s", tc.name, want, msg)
				}
			}

			localOut, lerr := Compile(tc.sp, nativeDesc, BoundedOverrides{}, CompileOptions{RemotePlacement: false})
			if lerr != nil {
				t.Fatalf("%s local compile failed: %v", tc.name, lerr)
			}
			if !localOut.Dirty || len(localOut.Warnings) == 0 {
				t.Fatalf("%s local compile expected dirty warning, got %+v", tc.name, localOut)
			}
		})
	}
}

func TestCompileRuntimeIsolationFailClosedAndReasonIsolation(t *testing.T) {
	idx, err := NewIndex("")
	if err != nil {
		t.Fatal(err)
	}
	workerSpec, err := idx.Resolve("spec:worker", false)
	if err != nil {
		t.Fatal(err)
	}
	cat := DefaultDescriptorCatalog()

	// 1. Fail closed when placement isolation (I1) is below spec.min_isolation (I2) — NEVER allow even with AllowAdvisory=true!
	for _, hid := range []string{"yoke-native", "opencode", "claude-code"} {
		desc, _ := cat.Get(hid)
		if _, err := Compile(workerSpec, desc, BoundedOverrides{}, CompileOptions{
			RuntimeIsolation: "I1",
			StrictSecurity:   true,
			AllowAdvisory:    true,
		}); !errors.Is(err, ErrInsufficientIsolation) {
			t.Fatalf("harness %s: expected ErrInsufficientIsolation compiling I2 worker on I1 placement (even with AllowAdvisory=true), got %v", hid, err)
		}
		if _, err := Compile(workerSpec, desc, BoundedOverrides{}, CompileOptions{
			RuntimeIsolation: "I1",
			StrictSecurity:   false,
			AllowAdvisory:    true,
		}); !errors.Is(err, ErrInsufficientIsolation) {
			t.Fatalf("harness %s: expected ErrInsufficientIsolation even when StrictSecurity=false, got %v", hid, err)
		}
	}

	// 2. I1 bash-enabled spec with denied_paths + ro_paths compiled at RuntimeIsolation="I1":
	//    - ALL THREE harnesses emit workspace_policy gap with reason="isolation" (failing closed under StrictSecurity without AllowAdvisory).
	//    - ALL THREE harnesses emit workspace_policy into SettingsJSON.
	//    - claude-code ALSO emits permissions.deny Read/Edit/Write rules.
	i1BashSpec := IndexedSpec{
		Ref:  "spec:i1-worker@abcdef012345",
		Name: "i1-worker",
		Hash: "abcdef012345",
		Spec: AgentSpec{
			Metadata: Metadata{Name: "i1-worker"},
			Execution: ExecutionContract{
				Harnesses:    []string{"yoke-native", "opencode", "claude-code"},
				MinIsolation: "I1",
				WorkspacePolicy: WorkspacePolicy{
					ROPaths:     []string{"readonly/"},
					DeniedPaths: []string{".secrets/", ".env"},
				},
			},
			Payload: OpaquePayload{
				PermissionMode: "bypassPermissions",
				Trimmed:        true,
				Tools: ToolPolicy{
					Allow: []string{"read", "write", "edit", "bash"},
				},
			},
		},
	}

	for _, hid := range []string{"yoke-native", "opencode", "claude-code"} {
		desc, _ := cat.Get(hid)
		if _, err := Compile(i1BashSpec, desc, BoundedOverrides{}, CompileOptions{
			RuntimeIsolation: "I1",
			StrictSecurity:   true,
			AllowAdvisory:    false,
		}); !errors.Is(err, ErrSecurityPolicyGap) {
			t.Fatalf("harness %s: expected ErrSecurityPolicyGap for I1 bash+denied_paths under StrictSecurity, got %v", hid, err)
		}

		out, err := Compile(i1BashSpec, desc, BoundedOverrides{}, CompileOptions{
			RuntimeIsolation: "I1",
			StrictSecurity:   true,
			AllowAdvisory:    true,
		})
		if err != nil {
			t.Fatalf("harness %s: Compile with AllowAdvisory=true: %v", hid, err)
		}

		foundGap := false
		for _, g := range out.Gaps {
			if g.Knob == "workspace_policy" && g.SecurityRelevant && g.Level == adapter.SlotMeasured && g.Reason == "isolation" {
				foundGap = true
			}
		}
		if !foundGap {
			t.Fatalf("harness %s: expected workspace_policy gap with reason=isolation, got %+v", hid, out.Gaps)
		}

		foundEv := false
		for _, ev := range out.Events {
			if ev.Type == "policy.gap" && ev.Trusted && ev.Payload["knob"] == "workspace_policy" && ev.Payload["reason"] == "isolation" {
				foundEv = true
			}
		}
		if !foundEv {
			t.Fatalf("harness %s: expected C6 policy.gap event with reason=isolation, got %+v", hid, out.Events)
		}

		var settings map[string]any
		if err := json.Unmarshal([]byte(out.Profile.SettingsJSON), &settings); err != nil {
			t.Fatalf("harness %s: unmarshal SettingsJSON: %v", hid, err)
		}
		if _, ok := settings["workspace_policy"]; !ok {
			t.Fatalf("harness %s: expected workspace_policy in SettingsJSON: %s", hid, out.Profile.SettingsJSON)
		}
		if hid == "claude-code" {
			perms, ok := settings["permissions"].(map[string]any)
			if !ok {
				t.Fatalf("claude-code: expected permissions in SettingsJSON: %s", out.Profile.SettingsJSON)
			}
			rawDeny, _ := perms["deny"].([]any)
			var denyRules []string
			for _, x := range rawDeny {
				if s, ok := x.(string); ok {
					denyRules = append(denyRules, s)
				}
			}
			for _, want := range []string{
				"Read(.secrets/**)", "Read(**/.secrets/**)",
				"Edit(.secrets/**)", "Write(.secrets/**)",
				"Read(.env)", "Read(**/.env)",
				"Edit(readonly/**)", "Write(readonly/**)",
			} {
				if !slices.Contains(denyRules, want) {
					t.Fatalf("claude-code: missing deny rule %q in %v", want, denyRules)
				}
			}
		}
	}

	// 3. Mode A yoke-native with bash disallowed at I1 enforces workspace_policy natively -> 0 gaps!
	i1NoBashSpec := i1BashSpec
	i1NoBashSpec.Spec = i1BashSpec.Spec.Clone()
	i1NoBashSpec.Spec.Payload.Tools.Allow = []string{"read", "write", "edit"}
	i1NoBashSpec.Spec.Payload.Tools.Deny = []string{"bash"}
	nativeDesc, _ := cat.Get("yoke-native")
	nativeNoBashOut, err := Compile(i1NoBashSpec, nativeDesc, BoundedOverrides{}, CompileOptions{
		RuntimeIsolation: "I1",
		StrictSecurity:   true,
		AllowAdvisory:    false,
	})
	if err != nil {
		t.Fatalf("yoke-native no-bash I1 compile should succeed without advisory gap, got %v", err)
	}
	if len(nativeNoBashOut.Gaps) != 0 {
		t.Fatalf("yoke-native no-bash I1 expected 0 gaps, got %+v", nativeNoBashOut.Gaps)
	}
}

func TestCompileApprovalIntegrityGapAndMinIsolationI2(t *testing.T) {
	cat := DefaultDescriptorCatalog()

	makeSpec := func(minIso, permMode string) IndexedSpec {
		return IndexedSpec{
			Ref:  "spec:approval-test@000000000001",
			Name: "approval-test",
			Hash: "000000000001",
			Spec: AgentSpec{
				Metadata: Metadata{Name: "approval-test"},
				Execution: ExecutionContract{
					Harnesses:    []string{"yoke-native", "claude-code", "opencode"},
					MinIsolation: minIso,
				},
				Payload: OpaquePayload{
					PermissionMode: permMode,
					Trimmed:        true,
					Tools:          ToolPolicy{Allow: []string{"read", "write", "edit", "bash"}},
				},
			},
		}
	}

	// 1. Human-approval permission modes at I0/I1 MUST emit approval_integrity gap (slot+knob, reason=isolation, security_relevant=true)
	//    and fail closed under StrictSecurity=true, AllowAdvisory=false.
	for _, permMode := range []string{"", "default", "ask", "manual", "acceptEdits"} {
		for _, hid := range []string{"yoke-native", "claude-code", "opencode"} {
			desc, ok := cat.Get(hid)
			if !ok {
				t.Fatalf("missing descriptor %s", hid)
			}
			sp := makeSpec("I1", permMode)
			if _, err := Compile(sp, desc, BoundedOverrides{}, CompileOptions{
				RuntimeIsolation: "I1",
				StrictSecurity:   true,
				AllowAdvisory:    false,
			}); !errors.Is(err, ErrSecurityPolicyGap) {
				t.Fatalf("harness=%s mode=%q at I1 strict: want ErrSecurityPolicyGap, got %v", hid, permMode, err)
			}

			out, err := Compile(sp, desc, BoundedOverrides{}, CompileOptions{
				RuntimeIsolation: "I1",
				StrictSecurity:   true,
				AllowAdvisory:    true,
			})
			if err != nil {
				t.Fatalf("harness=%s mode=%q at I1 AllowAdvisory=true: %v", hid, permMode, err)
			}
			foundGap := false
			for _, g := range out.Gaps {
				if g.Knob == "approval_integrity" && g.Slot == "approval_integrity" && g.Reason == "isolation" && g.SecurityRelevant {
					foundGap = true
				}
			}
			if !foundGap {
				t.Fatalf("harness=%s mode=%q at I1: missing approval_integrity gap in %+v", hid, permMode, out.Gaps)
			}
			foundEv := false
			for _, ev := range out.Events {
				if ev.Type == "policy.gap" && ev.Payload["slot"] == "approval_integrity" &&
					ev.Payload["knob"] == "approval_integrity" && ev.Payload["reason"] == "isolation" {
					if sec, _ := ev.Payload["security_relevant"].(bool); sec {
						foundEv = true
					}
				}
			}
			if !foundEv {
				t.Fatalf("harness=%s mode=%q at I1: missing C6 policy.gap event for approval_integrity in %+v", hid, permMode, out.Events)
			}
		}
	}

	// 2. min_isolation=I2 at RuntimeIsolation=I1 MUST fail closed with ErrInsufficientIsolation even when AllowAdvisory=true.
	for _, hid := range []string{"yoke-native", "claude-code", "opencode"} {
		desc, _ := cat.Get(hid)
		if _, err := Compile(makeSpec("I2", "default"), desc, BoundedOverrides{}, CompileOptions{
			RuntimeIsolation: "I1",
			StrictSecurity:   true,
			AllowAdvisory:    true,
		}); !errors.Is(err, ErrInsufficientIsolation) {
			t.Fatalf("harness=%s I2 spec at I1 runtime: want ErrInsufficientIsolation, got %v", hid, err)
		}
	}

	// 3. Approval-free modes (bypassPermissions, dontAsk, plan) at I1 MUST NOT emit approval_integrity gap.
	for _, permMode := range []string{"bypassPermissions", "dontAsk", "plan"} {
		for _, hid := range []string{"yoke-native", "claude-code", "opencode"} {
			desc, _ := cat.Get(hid)
			out, err := Compile(makeSpec("I1", permMode), desc, BoundedOverrides{}, CompileOptions{
				RuntimeIsolation: "I1",
				StrictSecurity:   true,
				AllowAdvisory:    true,
			})
			if err != nil {
				t.Fatalf("harness=%s mode=%q: %v", hid, permMode, err)
			}
			for _, g := range out.Gaps {
				if g.Knob == "approval_integrity" {
					t.Fatalf("harness=%s mode=%q should NOT emit approval_integrity gap, got %+v", hid, permMode, g)
				}
			}
		}
	}
}

func TestCompileAuthModeThreadingAndFailClosed(t *testing.T) {
	cat := DefaultDescriptorCatalog()
	ccDesc, _ := cat.Get(HarnessClaudeCode)
	ocDesc, _ := cat.Get(HarnessOpenCode)
	nativeDesc, _ := cat.Get(HarnessYokeNative)

	makeSpec := func(harnesses []string, authMode string) IndexedSpec {
		return IndexedSpec{
			Name: "auth-mode-test",
			Ref:  "spec:auth-mode-test@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Spec: AgentSpec{
				APIVersion: DefaultAPIVersion,
				Kind:       DefaultKind,
				Metadata:   Metadata{Name: "auth-mode-test"},
				Execution: ExecutionContract{
					Harnesses:    harnesses,
					MinIsolation: "I3",
					AuthMode:     authMode,
				},
				Payload: OpaquePayload{PermissionMode: "bypassPermissions"},
			},
		}
	}

	// Default (empty) auth_mode compiles to "api_key".
	outDefault, err := Compile(makeSpec([]string{HarnessClaudeCode}, ""), ccDesc, BoundedOverrides{}, CompileOptions{
		RemotePlacement:  true,
		RemoteProcSpawn:  true,
		RuntimeIsolation: "I3",
	})
	if err != nil {
		t.Fatalf("Compile(default): %v", err)
	}
	if outDefault.Profile.AuthMode != AuthModeAPIKey {
		t.Fatalf("default Profile.AuthMode = %q, want %q", outDefault.Profile.AuthMode, AuthModeAPIKey)
	}

	// Explicit "oauth" compiles cleanly for claude-code and threads into Profile.AuthMode.
	multiOAuth := makeSpec([]string{HarnessClaudeCode, HarnessOpenCode, HarnessYokeNative}, AuthModeOAuth)
	outOAuth, err := Compile(multiOAuth, ccDesc, BoundedOverrides{}, CompileOptions{
		RemotePlacement:  true,
		RemoteProcSpawn:  true,
		RuntimeIsolation: "I3",
	})
	if err != nil {
		t.Fatalf("Compile(oauth, claude-code): %v", err)
	}
	if outOAuth.Profile.AuthMode != AuthModeOAuth {
		t.Fatalf("oauth Profile.AuthMode = %q, want %q", outOAuth.Profile.AuthMode, AuthModeOAuth)
	}

	// Compiling the same oauth spec for opencode or yoke-native MUST fail closed.
	if _, err := Compile(multiOAuth, ocDesc, BoundedOverrides{}, CompileOptions{
		RemotePlacement:  true,
		RemoteProcSpawn:  true,
		RuntimeIsolation: "I3",
	}); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("Compile(oauth, opencode): want ErrInvalidSpec, got %v", err)
	}
	if _, err := Compile(multiOAuth, nativeDesc, BoundedOverrides{}, CompileOptions{
		RemotePlacement:  true,
		RuntimeIsolation: "I3",
	}); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("Compile(oauth, yoke-native): want ErrInvalidSpec, got %v", err)
	}

	// Unknown auth_mode MUST fail closed.
	if _, err := Compile(makeSpec([]string{HarnessClaudeCode}, "unknown"), ccDesc, BoundedOverrides{}, CompileOptions{
		RuntimeIsolation: "I3",
	}); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("Compile(unknown auth_mode): want ErrInvalidSpec, got %v", err)
	}
}

func TestCompileProviderBaseURLCarriedOnlyForLocalClaudeCode(t *testing.T) {
	cat := DefaultDescriptorCatalog()
	ccDesc, _ := cat.Get(HarnessClaudeCode)
	ocDesc, _ := cat.Get(HarnessOpenCode)

	mk := func(baseURL string) IndexedSpec {
		return IndexedSpec{
			Name: "base-url-test",
			Ref:  "spec:base-url-test@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Spec: AgentSpec{
				APIVersion: DefaultAPIVersion,
				Kind:       DefaultKind,
				Metadata:   Metadata{Name: "base-url-test"},
				Execution: ExecutionContract{
					MinIsolation:    "I2",
					ProviderBaseURL: baseURL,
				},
				Payload: OpaquePayload{PermissionMode: "bypassPermissions"},
			},
		}
	}
	const key = "YOKE_PROVIDER_BASE_URL"

	out, err := Compile(mk(" https://gw.example.test/prefix "), ccDesc, BoundedOverrides{}, CompileOptions{RuntimeIsolation: "I2"})
	if err != nil {
		t.Fatalf("Compile(local claude-code): %v", err)
	}
	if got := out.Profile.Env[key]; got != "https://gw.example.test/prefix" {
		t.Fatalf("local claude-code Env[%s] = %q, want trimmed spec provider_base_url", key, got)
	}

	out, err = Compile(mk(""), ccDesc, BoundedOverrides{}, CompileOptions{RuntimeIsolation: "I2"})
	if err != nil {
		t.Fatalf("Compile(unset): %v", err)
	}
	if _, ok := out.Profile.Env[key]; ok {
		t.Fatalf("Env[%s] must be absent when provider_base_url is unset", key)
	}

	out, err = Compile(mk("https://gw.example.test"), ocDesc, BoundedOverrides{}, CompileOptions{RuntimeIsolation: "I2"})
	if err != nil {
		t.Fatalf("Compile(opencode): %v", err)
	}
	if _, ok := out.Profile.Env[key]; ok {
		t.Fatalf("Env[%s] must not be set for non claude-code harnesses", key)
	}

	out, err = Compile(mk("https://gw.example.test"), ccDesc, BoundedOverrides{}, CompileOptions{RemotePlacement: true, RemoteProcSpawn: true, RuntimeIsolation: "I3"})
	if err != nil {
		t.Fatalf("Compile(remote claude-code): %v", err)
	}
	if _, ok := out.Profile.Env[key]; ok {
		t.Fatalf("Env[%s] must not be set for remote Mode B (unchanged)", key)
	}
}

func TestCompileAgyGatewayEnvCarriedOnlyForLocalAgy(t *testing.T) {
	cat := DefaultDescriptorCatalog()
	agyDesc, _ := cat.Get(HarnessAgy)
	ocDesc, _ := cat.Get(HarnessOpenCode)

	mk := func(baseURL, wp string, models []string, def string) IndexedSpec {
		return IndexedSpec{
			Name: "agy-gw",
			Ref:  "spec:agy-gw@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Spec: AgentSpec{
				APIVersion: DefaultAPIVersion,
				Kind:       DefaultKind,
				Metadata:   Metadata{Name: "agy-gw"},
				Execution: ExecutionContract{
					MinIsolation:    "I2",
					Harnesses:       []string{HarnessAgy},
					ProviderBaseURL: baseURL,
					DefaultModel:    def,
					Agy:             AgyExecutionPolicy{GatewayWireProtocol: wp, GatewayModels: models},
				},
				Payload: OpaquePayload{PermissionMode: "bypassPermissions"},
			},
		}
	}

	out, err := Compile(mk(" https://gw.example.test/pfx ", "GenAI", []string{"a, b", "a"}, "c"), agyDesc, BoundedOverrides{}, CompileOptions{RuntimeIsolation: "I2"})
	if err != nil {
		t.Fatalf("Compile(local agy): %v", err)
	}
	want := map[string]string{
		"YOKE_PROVIDER_BASE_URL":        "https://gw.example.test/pfx",
		"AGY_LLM_GATEWAY_WIRE_PROTOCOL": "genai",
		"AGY_LLM_GATEWAY_MODELS":        "a,b,c",
	}
	for k, v := range want {
		if got := out.Profile.Env[k]; got != v {
			t.Fatalf("local agy Env[%s] = %q, want %q", k, got, v)
		}
	}
	for k := range out.Profile.Env {
		if k == "AGY_LLM_GATEWAY_API_KEY" || k == "AGY_LLM_GATEWAY_URL" {
			t.Fatalf("compiler must never set %s", k)
		}
	}

	// Base URL alone: the default model is the gateway model list (as remote Mode B).
	out, _ = Compile(mk("https://gw.example.test", "", nil, "m1"), agyDesc, BoundedOverrides{}, CompileOptions{RuntimeIsolation: "I2"})
	if out.Profile.Env["AGY_LLM_GATEWAY_MODELS"] != "m1" {
		t.Fatalf("models = %q, want default model", out.Profile.Env["AGY_LLM_GATEWAY_MODELS"])
	}
	if _, ok := out.Profile.Env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"]; ok {
		t.Fatal("unset wire protocol must not be invented by the compiler")
	}

	// Nothing configured: nothing carried (host-env gateways keep working).
	out, _ = Compile(mk("", "", nil, "m1"), agyDesc, BoundedOverrides{}, CompileOptions{RuntimeIsolation: "I2"})
	for _, k := range []string{"YOKE_PROVIDER_BASE_URL", "AGY_LLM_GATEWAY_MODELS", "AGY_LLM_GATEWAY_WIRE_PROTOCOL"} {
		if _, ok := out.Profile.Env[k]; ok {
			t.Fatalf("Env[%s] set without spec gateway settings", k)
		}
	}

	// Remote Mode B agy and other harnesses are unchanged.
	out, err = Compile(mk("https://gw.example.test", "openai", []string{"x"}, "m"), agyDesc, BoundedOverrides{}, CompileOptions{RemotePlacement: true, RemoteProcSpawn: true, RuntimeIsolation: "I3"})
	if err != nil {
		t.Fatalf("Compile(remote agy): %v", err)
	}
	for _, k := range []string{"YOKE_PROVIDER_BASE_URL", "AGY_LLM_GATEWAY_MODELS", "AGY_LLM_GATEWAY_WIRE_PROTOCOL"} {
		if _, ok := out.Profile.Env[k]; ok {
			t.Fatalf("remote agy Env[%s] must not be set (remote path unchanged)", k)
		}
	}
	out, _ = Compile(mk("https://gw.example.test", "openai", []string{"x"}, "m"), ocDesc, BoundedOverrides{}, CompileOptions{RuntimeIsolation: "I2"})
	for _, k := range []string{"YOKE_PROVIDER_BASE_URL", "AGY_LLM_GATEWAY_MODELS", "AGY_LLM_GATEWAY_WIRE_PROTOCOL"} {
		if _, ok := out.Profile.Env[k]; ok {
			t.Fatalf("opencode Env[%s] must not be set", k)
		}
	}
}
