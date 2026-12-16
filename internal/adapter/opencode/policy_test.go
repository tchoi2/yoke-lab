package opencode

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/adapter"
)

func evalTestRules(rules []PermissionRule, tool string) string {
	return evalTestRulesForResource(rules, tool, "*")
}

func evalTestRulesForResource(rules []PermissionRule, tool, resource string) string {
	effect := ""
	lowerTool := strings.ToLower(tool)
	lowerRes := strings.ToLower(resource)
	for _, r := range rules {
		if !testGlobMatch(strings.ToLower(r.Action), lowerTool) {
			continue
		}
		ruleRes := strings.ToLower(r.Resource)
		if ruleRes == "*" || ruleRes == "" {
			effect = r.Effect
			continue
		}
		if lowerRes == "*" || lowerRes == "" {
			continue
		}
		if testGlobMatch(ruleRes, lowerRes) || (strings.HasPrefix(ruleRes, "**/") && testGlobMatch(strings.TrimPrefix(ruleRes, "**/"), lowerRes)) {
			effect = r.Effect
		}
	}
	return effect
}

func testGlobMatch(p, s string) bool {
	px, sx := 0, 0
	starIdx, matchIdx := -1, 0
	for sx < len(s) {
		if px < len(p) && (p[px] == '?' || p[px] == s[sx]) {
			px++
			sx++
		} else if px < len(p) && p[px] == '*' {
			starIdx = px
			matchIdx = sx
			px++
		} else if starIdx != -1 {
			px = starIdx + 1
			matchIdx++
			sx = matchIdx
		} else {
			return false
		}
	}
	for px < len(p) && p[px] == '*' {
		px++
	}
	return px == len(p)
}

func TestMapCanonicalToolNames(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"Bash", []string{"shell", "bash"}},
		{"shell", []string{"shell", "bash"}},
		{"Edit", []string{"patch", "edit", "write"}},
		{"Write", []string{"patch", "edit", "write"}},
		{"patch", []string{"patch", "edit", "write"}},
		{"Read", []string{"read"}},
		{"Glob", []string{"glob"}},
		{"Grep", []string{"grep"}},
		{"WebFetch", []string{"webfetch"}},
		{"WebSearch", []string{"websearch"}},
		{"Agent", []string{"subagent"}},
		{"Task", []string{"subagent"}},
		{"CustomTool", []string{"customtool"}},
		{"   ", nil},
	}
	for _, tc := range cases {
		got := MapCanonicalToolNames(tc.in)
		if !slices.Equal(got, tc.want) {
			t.Errorf("MapCanonicalToolNames(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestCompilePolicyPermissionModesAndPrecedence(t *testing.T) {
	// 1. bypassPermissions with AllowedTools=["Read"] and DisallowedTools=["Bash"]
	cp, err := CompilePolicy(adapter.PolicyProfile{
		PermissionMode:  "bypassPermissions",
		AllowedTools:    []string{"Read"},
		DisallowedTools: []string{"Bash"},
		Trimmed:         true,
	})
	if err != nil {
		t.Fatalf("CompilePolicy bypassPermissions: %v", err)
	}
	if got := evalTestRules(cp.SessionPermissions, "read"); got != "allow" {
		t.Fatalf("read effect = %q, want allow", got)
	}
	for _, denied := range []string{"shell", "bash", "patch", "edit", "write", "mcp_secret_tool", "mcp.foo.bar"} {
		if got := evalTestRules(cp.SessionPermissions, denied); got != "deny" {
			t.Fatalf("%s effect = %q, want deny (rules=%+v)", denied, got, cp.SessionPermissions)
		}
	}

	// 2. Explicit DisallowedTools ALWAYS overrides AllowedTools even in bypassPermissions!
	cpOverride, err := CompilePolicy(adapter.PolicyProfile{
		PermissionMode:  "bypassPermissions",
		AllowedTools:    []string{"Read", "Bash"},
		DisallowedTools: []string{"Bash"},
	})
	if err != nil {
		t.Fatalf("CompilePolicy override: %v", err)
	}
	if got := evalTestRules(cpOverride.SessionPermissions, "shell"); got != "deny" {
		t.Fatalf("shell must be denied when in DisallowedTools, got %q", got)
	}
	if got := evalTestRules(cpOverride.SessionPermissions, "bash"); got != "deny" {
		t.Fatalf("bash must be denied when in DisallowedTools, got %q", got)
	}

	// 3. plan mode ALWAYS denies mutating tools even if listed in AllowedTools.
	cpPlan, err := CompilePolicy(adapter.PolicyProfile{
		PermissionMode: "plan",
		AllowedTools:   []string{"Read", "Grep", "Bash", "Edit"},
	})
	if err != nil {
		t.Fatalf("CompilePolicy plan: %v", err)
	}
	if got := evalTestRules(cpPlan.SessionPermissions, "read"); got != "allow" {
		t.Fatalf("plan read = %q, want allow", got)
	}
	for _, mut := range []string{"shell", "bash", "patch", "edit", "write", "execute"} {
		if got := evalTestRules(cpPlan.SessionPermissions, mut); got != "deny" {
			t.Fatalf("plan mode %s = %q, want deny", mut, got)
		}
	}

	// 4. acceptEdits allows read + edit/write/patch, asks for shell.
	cpAccept, err := CompilePolicy(adapter.PolicyProfile{
		PermissionMode: "acceptEdits",
		AllowedTools:   []string{"Read", "Edit", "Bash"},
	})
	if err != nil {
		t.Fatalf("CompilePolicy acceptEdits: %v", err)
	}
	if evalTestRules(cpAccept.SessionPermissions, "patch") != "allow" ||
		evalTestRules(cpAccept.SessionPermissions, "read") != "allow" ||
		evalTestRules(cpAccept.SessionPermissions, "shell") != "ask" ||
		evalTestRules(cpAccept.SessionPermissions, "webfetch") != "deny" {
		t.Fatalf("unexpected acceptEdits rules: %+v", cpAccept.SessionPermissions)
	}

	// 5. default mode: read allowed, non-read allowed tools ask, unlisted denied.
	cpDefault, err := CompilePolicy(adapter.PolicyProfile{
		PermissionMode: "default",
		AllowedTools:   []string{"Read", "Bash"},
	})
	if err != nil {
		t.Fatalf("CompilePolicy default: %v", err)
	}
	if evalTestRules(cpDefault.SessionPermissions, "read") != "allow" ||
		evalTestRules(cpDefault.SessionPermissions, "shell") != "ask" ||
		evalTestRules(cpDefault.SessionPermissions, "patch") != "deny" {
		t.Fatalf("unexpected default rules: %+v", cpDefault.SessionPermissions)
	}

	// 6. Unknown permission mode fails closed.
	if _, err := CompilePolicy(adapter.PolicyProfile{PermissionMode: "bogusMode"}); err == nil {
		t.Fatalf("expected error for unknown permission_mode")
	}
}

func TestCompilePolicyMCPAndSettingsAndDeterministicHash(t *testing.T) {
	// MCP local + remote + spec-compiler {"enabled": true} + settings compaction/tool_output/providers.
	mcpJSON := `{
		"mcpServers": {
			"docs-ro": {"enabled": true},
			"local-srv": {"command": "npx", "args": ["-y", "mcp-server"], "env": {"FOO": "bar"}, "cwd": "/tmp"},
			"remote-srv": {"url": "https://example.invalid/mcp", "headers": {"X-Test": "1"}},
			"disabled-srv": {"enabled": false, "url": "https://disabled.invalid"}
		}
	}`
	settingsJSON := `{
		"compaction": {"compact_at": "80%", "keep_tail": "24k", "memory_flush": true},
		"tool_output": {"shell_bytes": 32768},
		"providers": {
			"openai": {"settings": {"baseURL": "http://127.0.0.1:9999/v1", "transport": "http"}}
		}
	}`

	cp, err := CompilePolicy(adapter.PolicyProfile{
		Model:          "openai/gpt-5",
		PermissionMode: "bypassPermissions",
		MCPConfigJSON:  mcpJSON,
		SettingsJSON:   settingsJSON,
	})
	if err != nil {
		t.Fatalf("CompilePolicy: %v", err)
	}
	if cp.SessionModel == nil || cp.SessionModel.ProviderID != "openai" || cp.SessionModel.ID != "gpt-5" {
		t.Fatalf("unexpected SessionModel: %+v", cp.SessionModel)
	}

	var doc map[string]any
	if err := json.Unmarshal(cp.ConfigJSON, &doc); err != nil {
		t.Fatalf("unmarshal ConfigJSON: %v", err)
	}
	if doc["update"] != "disable" || doc["share"] != "disabled" {
		t.Fatalf("expected update=disable share=disabled, got %v", doc)
	}
	comp := doc["compaction"].(map[string]any)
	if comp["auto"] != true || comp["buffer"] != "20%" {
		t.Fatalf("unexpected compaction: %+v", comp)
	}
	keep := comp["keep"].(map[string]any)
	if int(keep["tokens"].(float64)) != 24000 {
		t.Fatalf("unexpected keep tokens: %+v", keep)
	}
	to := doc["tool_output"].(map[string]any)
	if int(to["max_bytes"].(float64)) != 32768 {
		t.Fatalf("unexpected tool_output: %+v", to)
	}
	mcpObj := doc["mcp"].(map[string]any)
	servers := mcpObj["servers"].(map[string]any)
	if _, ok := servers["local-srv"]; !ok {
		t.Fatalf("missing local-srv in mcp.servers: %+v", servers)
	}
	if _, ok := servers["remote-srv"]; !ok {
		t.Fatalf("missing remote-srv in mcp.servers: %+v", servers)
	}
	if _, ok := servers["docs-ro"]; ok {
		t.Fatalf("spec-compiler {enabled:true} entry must not synthesize bogus mcp.servers entry: %+v", servers)
	}
	if _, ok := servers["disabled-srv"]; ok {
		t.Fatalf("disabled-srv must not be emitted: %+v", servers)
	}

	// Verify policies start with mcp.use * deny, then allow docs-ro, local-srv, remote-srv (not disabled-srv).
	pols := doc["policies"].([]any)
	if len(pols) != 4 {
		t.Fatalf("expected 4 policy entries, got %d: %+v", len(pols), pols)
	}
	// Verify SessionPermissions allows docs-ro MCP tools and denies unlisted MCP tools!
	if got := evalTestRules(cp.SessionPermissions, "mcp_docs-ro_search"); got != "allow" {
		t.Fatalf("mcp_docs-ro_search = %q, want allow", got)
	}
	if got := evalTestRules(cp.SessionPermissions, "mcp_unlisted_evil"); got != "deny" {
		t.Fatalf("mcp_unlisted_evil = %q, want deny", got)
	}

	// Verify ServerConfigHash invariance across per-session knobs (AllowedTools/DisallowedTools/PermissionMode/Model/ReportCapBytes).
	cpSameServer, err := CompilePolicy(adapter.PolicyProfile{
		Model:           "anthropic/claude",
		PermissionMode:  "plan",
		AllowedTools:    []string{"Read"},
		DisallowedTools: []string{"Bash"},
		ReportCapBytes:  4096,
		MCPConfigJSON:   mcpJSON,
		SettingsJSON:    settingsJSON,
	})
	if err != nil {
		t.Fatalf("CompilePolicy same server: %v", err)
	}
	if cp.ServerConfigHash != cpSameServer.ServerConfigHash {
		t.Fatalf("ServerConfigHash changed on per-session-only knobs: %s != %s", cp.ServerConfigHash, cpSameServer.ServerConfigHash)
	}

	// Verify ServerConfigHash CHANGES when server-level MCP or SettingsJSON differs.
	cpDiffSettings, err := CompilePolicy(adapter.PolicyProfile{
		MCPConfigJSON: mcpJSON,
		SettingsJSON:  `{"compaction": {"compact_at": "400k", "keep_tail": "20k"}}`,
	})
	if err != nil {
		t.Fatalf("CompilePolicy diff settings: %v", err)
	}
	if cp.ServerConfigHash == cpDiffSettings.ServerConfigHash {
		t.Fatalf("expected different ServerConfigHash for distinct settings")
	}

	// Fail closed on malformed JSON.
	if _, err := CompilePolicy(adapter.PolicyProfile{MCPConfigJSON: `{not json`}); err == nil {
		t.Fatalf("expected error on malformed MCPConfigJSON")
	}
	if _, err := CompilePolicy(adapter.PolicyProfile{SettingsJSON: `{not json`}); err == nil {
		t.Fatalf("expected error on malformed SettingsJSON")
	}
	if _, err := CompilePolicy(adapter.PolicyProfile{SettingsJSON: `{"compaction":{"compact_at":"100%"}}`}); err == nil {
		t.Fatalf("expected error on out-of-range compact_at=100%%")
	}
}

func TestCompilePolicyForWorkDirWorkspacePolicyRulesAndStripConfig(t *testing.T) {
	baseSettings := `{"compaction":{"compact_at":"80%","keep_tail":"24k"},"tool_output":{"shell_bytes":32768}}`
	wpSettings := `{"compaction":{"compact_at":"80%","keep_tail":"24k"},"tool_output":{"shell_bytes":32768},"workspace_policy":{"ro_paths":["readonly/"],"denied_paths":[".secrets/"]}}`

	baseCP, err := CompilePolicyForWorkDir(adapter.PolicyProfile{
		PermissionMode: "bypassPermissions",
		AllowedTools:   []string{"Read", "Write", "Edit", "Bash"},
		SettingsJSON:   baseSettings,
	}, "/tmp/demo-work")
	if err != nil {
		t.Fatalf("CompilePolicyForWorkDir base: %v", err)
	}

	wpCP, err := CompilePolicyForWorkDir(adapter.PolicyProfile{
		PermissionMode: "bypassPermissions",
		AllowedTools:   []string{"Read", "Write", "Edit", "Bash"},
		SettingsJSON:   wpSettings,
	}, "/tmp/demo-work")
	if err != nil {
		t.Fatalf("CompilePolicyForWorkDir workspace_policy: %v", err)
	}

	// workspace_policy MUST be stripped from opencode.json and MUST NOT change ServerConfigHash.
	if strings.Contains(string(wpCP.ConfigJSON), "workspace_policy") {
		t.Fatalf("workspace_policy must be stripped from opencode.json: %s", string(wpCP.ConfigJSON))
	}
	if baseCP.ServerConfigHash != wpCP.ServerConfigHash {
		t.Fatalf("workspace_policy changed ServerConfigHash: %s != %s", baseCP.ServerConfigHash, wpCP.ServerConfigHash)
	}

	// Denied paths block read/patch/edit/write/glob/grep for both relative and absolute paths.
	for _, act := range []string{"read", "patch", "edit", "write", "glob", "grep"} {
		for _, path := range []string{".secrets/token.txt", "/tmp/demo-work/.secrets/token.txt"} {
			if got := evalTestRulesForResource(wpCP.SessionPermissions, act, path); got != "deny" {
				t.Fatalf("expected %s on %s to be deny, got %q", act, path, got)
			}
		}
	}
	// RO paths block patch/edit/write but still allow read!
	for _, act := range []string{"patch", "edit", "write"} {
		for _, path := range []string{"readonly/config.txt", "/tmp/demo-work/readonly/config.txt"} {
			if got := evalTestRulesForResource(wpCP.SessionPermissions, act, path); got != "deny" {
				t.Fatalf("expected %s on %s to be deny, got %q", act, path, got)
			}
		}
	}
	if got := evalTestRulesForResource(wpCP.SessionPermissions, "read", "readonly/config.txt"); got != "allow" {
		t.Fatalf("expected read on readonly/config.txt to be allow, got %q", got)
	}
	if got := evalTestRulesForResource(wpCP.SessionPermissions, "write", "src/main.go"); got != "allow" {
		t.Fatalf("expected write on src/main.go to be allow, got %q", got)
	}
	// Malformed workspace_policy fails closed.
	if _, err := CompilePolicyForWorkDir(adapter.PolicyProfile{SettingsJSON: `{"workspace_policy":"bad"}`}, "/tmp/demo-work"); err == nil {
		t.Fatalf("expected error on malformed workspace_policy")
	}
}

func compileRemoteProviders(t *testing.T, model, settingsJSON, providerID, baseURL string) map[string]map[string]any {
	t.Helper()
	cp, err := CompilePolicyForRemoteRun(adapter.PolicyProfile{
		Model:          model,
		PermissionMode: "bypassPermissions",
		SettingsJSON:   settingsJSON,
	}, "/workspace", providerID, baseURL)
	if err != nil {
		t.Fatalf("CompilePolicyForRemoteRun: %v", err)
	}
	var doc struct {
		Providers map[string]map[string]any `json:"providers"`
	}
	if err := json.Unmarshal(cp.ConfigJSON, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return doc.Providers
}

func TestCompilePolicyForRemoteRunRegistersCustomModel(t *testing.T) {
	cases := []struct {
		provider, model, wantID string
	}{
		{"openai", "openai/custom-gateway-model-1", "custom-gateway-model-1"},
		{"anthropic", "anthropic/custom-gateway-model-1", "custom-gateway-model-1"},
		{"google", "google/custom-gateway-model-1", "custom-gateway-model-1"},
		{"openai", "openai/custom-gateway-model-1#high", "custom-gateway-model-1"},
		{"openai", "custom-gateway-model-1", "custom-gateway-model-1"},
		{"openrouter", "openrouter/vendor/custom-gateway-model-1", "vendor/custom-gateway-model-1"},
	}
	for _, tc := range cases {
		t.Run(tc.model, func(t *testing.T) {
			provs := compileRemoteProviders(t, tc.model, "", tc.provider, "https://gateway.example.test")
			models, _ := provs[tc.provider]["models"].(map[string]any)
			if _, ok := models[tc.wantID]; !ok {
				t.Fatalf("model %q not registered under providers.%s.models: %+v", tc.wantID, tc.provider, provs[tc.provider])
			}
			if _, ok := provs[tc.provider]["settings"].(map[string]any); !ok {
				t.Fatalf("settings missing: %+v", provs[tc.provider])
			}
		})
	}
}

func TestCompilePolicyForRemoteRunKeepsExistingModelDefinitions(t *testing.T) {
	settings := `{"providers":{"openai":{"models":{"custom-gateway-model-1":{"name":"Keep Me","limit":{"context":1234}},"other-model":{"name":"Other"}}}}}`
	provs := compileRemoteProviders(t, "openai/custom-gateway-model-1", settings, "openai", "https://gateway.example.test")
	models, _ := provs["openai"]["models"].(map[string]any)
	got, _ := models["custom-gateway-model-1"].(map[string]any)
	if got["name"] != "Keep Me" {
		t.Fatalf("existing model definition was clobbered: %+v", models)
	}
	if _, ok := models["other-model"]; !ok {
		t.Fatalf("sibling model dropped: %+v", models)
	}

	// A different session model is added alongside, leaving existing entries untouched.
	provs = compileRemoteProviders(t, "openai/custom-gateway-model-2", settings, "openai", "https://gateway.example.test")
	models, _ = provs["openai"]["models"].(map[string]any)
	if len(models) != 3 {
		t.Fatalf("expected 3 models, got %+v", models)
	}
	if m, _ := models["custom-gateway-model-1"].(map[string]any); m["name"] != "Keep Me" {
		t.Fatalf("existing model definition changed: %+v", models)
	}
}

func TestCompilePolicyForRemoteRunNoModelRegistrationWithoutBaseURL(t *testing.T) {
	provs := compileRemoteProviders(t, "openai/custom-gateway-model-1", "", "openai", "")
	if _, ok := provs["openai"]; ok {
		t.Fatalf("no provider block expected without provider base URL: %+v", provs)
	}
	provs = compileRemoteProviders(t, "", "", "openai", "https://gateway.example.test")
	if _, ok := provs["openai"]["models"]; ok {
		t.Fatalf("no models expected for an empty model: %+v", provs["openai"])
	}

	// Local (non-remote) compile never registers models.
	cp, err := CompilePolicy(adapter.PolicyProfile{Model: "openai/custom-gateway-model-1", PermissionMode: "bypassPermissions"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cp.ConfigJSON), "custom-gateway-model-1") {
		t.Fatalf("local compile leaked model registration: %s", cp.ConfigJSON)
	}
}
