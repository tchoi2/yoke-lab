package spec

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestParseTOMLAndJSONValidSpec(t *testing.T) {
	tomlDoc := `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "owner"
description = "Durable feature or topic owner"

[execution]
harnesses = ["claude-code", "opencode", "yoke-native"]
default_model = "sonnet"
min_isolation = "I2"
may_spawn = true
max_depth = 4
egress = "github-pr"
capabilities = ["messaging", "artifacts", "skills"]

[execution.max_fanout]
active = 10
total = 30

[execution.budget]
usd_per_task = 15.0
carve_from_parent = true

[execution.lifecycle]
idle_warm_grace = "10m"
sleep_to_hibernate = "24h"
wake_mode = "auto"

[execution.blocked_routing]
input = "parent_then_human"
approval = "human_only"
auth = "credential_broker"

[execution.context_policy]
compact_at = "400k"
keep_tail = "20k"
memory_flush = true
report_cap_bytes = 8192
output_cap_shell_bytes = 32768
cache_ttl = "by_idle_gap"

[execution.workspace_policy]
rw_paths = ["src/", "docs/"]
ro_paths = [".github/workflows/"]
denied_paths = [".git/hooks/"]

[[context_recipe]]
source = "spec.instructions"

[[context_recipe]]
source = "tags"
inherit_paths = true

[payload]
instructions_file = "./owner.md"
permission_mode = "default"
trimmed = false
mcp_servers = ["tracker-ro", "metrics-ro"]
skills = ["pr-description", "code-review"]

[payload.tools]
allow = ["read", "write", "edit", "bash"]
deny = ["rm_rf"]
`

	sp, err := ParseBytes([]byte(tomlDoc), ".toml")
	if err != nil {
		t.Fatalf("ParseBytes(toml): %v", err)
	}
	if sp.Metadata.Name != "owner" || sp.Execution.MinIsolation != "I2" || sp.Execution.MaxDepth != 4 {
		t.Fatalf("unexpected parsed toml spec: %+v", sp)
	}
	if sp.Execution.ContextPolicy.ReportCapBytes != 8192 || sp.Execution.MaxFanout.Active != 10 || sp.Execution.MaxFanout.Total != 30 {
		t.Fatalf("unexpected execution limits: %+v", sp.Execution)
	}
	if len(sp.ContextRecipe) != 2 || !sp.ContextRecipe[1].InheritPaths {
		t.Fatalf("unexpected context recipe: %+v", sp.ContextRecipe)
	}
	if len(sp.Payload.Tools.Allow) != 4 || len(sp.Payload.MCPServers) != 2 {
		t.Fatalf("unexpected payload: %+v", sp.Payload)
	}

	jsonDoc := `{
  "api_version": "fabric.yoke/v1",
  "kind": "AgentSpec",
  "metadata": {"name": "custom-worker", "description": "JSON worker spec"},
  "execution": {
    "harnesses": ["claude-code", "yoke-native"],
    "default_model": "sonnet",
    "min_isolation": "I2",
    "may_spawn": false,
    "max_depth": 0,
    "context_policy": {"compact_at": "900k", "report_cap_bytes": 2048, "output_cap_shell_bytes": 16384},
    "workspace_policy": {"denied_paths": [".git/hooks/"]}
  },
  "context_recipe": [{"source": "spec.instructions"}],
  "payload": {"instructions": "Complete the assigned task.", "trimmed": true, "tools": {"allow": ["read", "edit"]}}
}`
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "custom-worker.json")
	if err := os.WriteFile(jsonPath, []byte(jsonDoc), 0o600); err != nil {
		t.Fatalf("write json spec: %v", err)
	}
	spJSON, raw, err := ParseFile(jsonPath)
	if err != nil {
		t.Fatalf("ParseFile(json): %v", err)
	}
	if len(raw) == 0 || spJSON.Metadata.Name != "custom-worker" || !spJSON.Payload.Trimmed {
		t.Fatalf("unexpected json spec: %+v", spJSON)
	}
}

func TestRejectExtendsInTOMLAndJSON(t *testing.T) {
	tomlExtends := `
extends = "owner"
[metadata]
name = "child-owner"
`
	if _, err := ParseBytes([]byte(tomlExtends), ".toml"); !errors.Is(err, ErrExtendsUnsupported) {
		t.Fatalf("expected ErrExtendsUnsupported for toml extends, got %v", err)
	}

	tomlEmptyExtends := `
extends = ""
[metadata]
name = "child-owner"
`
	if _, err := ParseBytes([]byte(tomlEmptyExtends), ".toml"); !errors.Is(err, ErrExtendsUnsupported) {
		t.Fatalf("expected ErrExtendsUnsupported for empty toml extends key, got %v", err)
	}

	jsonExtends := `{"extends": "owner", "metadata": {"name": "child-owner"}}`
	if _, err := ParseBytes([]byte(jsonExtends), ".json"); !errors.Is(err, ErrExtendsUnsupported) {
		t.Fatalf("expected ErrExtendsUnsupported for json extends, got %v", err)
	}

	jsonUpperExtends := `{"Extends": "owner", "metadata": {"name": "child-owner"}}`
	if _, err := ParseBytes([]byte(jsonUpperExtends), ".json"); !errors.Is(err, ErrExtendsUnsupported) {
		t.Fatalf("expected ErrExtendsUnsupported for case-variant json Extends, got %v", err)
	}

	tomlUpperExtends := "Extends = \"owner\"\n[metadata]\nname = \"child-owner\"\n"
	if _, err := ParseBytes([]byte(tomlUpperExtends), ".toml"); !errors.Is(err, ErrExtendsUnsupported) {
		t.Fatalf("expected ErrExtendsUnsupported for case-variant toml Extends, got %v", err)
	}
}

func TestZone1CeilingValidation(t *testing.T) {
	cases := []struct {
		name string
		spec AgentSpec
	}{
		{
			name: "missing metadata.name",
			spec: AgentSpec{Execution: ExecutionContract{MinIsolation: "I2"}},
		},
		{
			name: "invalid characters in name",
			spec: AgentSpec{Metadata: Metadata{Name: "bad@name"}},
		},
		{
			name: "max_depth exceeds Zone 1 ceiling 4",
			spec: AgentSpec{Metadata: Metadata{Name: "deep"}, Execution: ExecutionContract{MaxDepth: 5}},
		},
		{
			name: "negative max_depth",
			spec: AgentSpec{Metadata: Metadata{Name: "neg"}, Execution: ExecutionContract{MaxDepth: -1}},
		},
		{
			name: "report_cap_bytes below 2048",
			spec: AgentSpec{Metadata: Metadata{Name: "smallcap"}, Execution: ExecutionContract{ContextPolicy: ContextPolicy{ReportCapBytes: 1024}}},
		},
		{
			name: "report_cap_bytes above 8192",
			spec: AgentSpec{Metadata: Metadata{Name: "bigcap"}, Execution: ExecutionContract{ContextPolicy: ContextPolicy{ReportCapBytes: 16384}}},
		},
		{
			name: "invalid min_isolation",
			spec: AgentSpec{Metadata: Metadata{Name: "badiso"}, Execution: ExecutionContract{MinIsolation: "I9"}},
		},
		{
			name: "max_fanout active > total",
			spec: AgentSpec{Metadata: Metadata{Name: "badfanout"}, Execution: ExecutionContract{MaxFanout: FanoutLimits{Active: 20, Total: 10}}},
		},
		{
			name: "negative budget",
			spec: AgentSpec{Metadata: Metadata{Name: "negbudget"}, Execution: ExecutionContract{Budget: BudgetPolicy{USDPerTask: -1}}},
		},
		{
			name: "empty context_recipe source",
			spec: AgentSpec{Metadata: Metadata{Name: "badrecipe"}, ContextRecipe: []ContextSource{{Source: ""}}},
		},
		{
			name: "invalid auth_mode",
			spec: AgentSpec{Metadata: Metadata{Name: "badauth"}, Execution: ExecutionContract{Harnesses: []string{"claude-code"}, AuthMode: "bearer"}},
		},
		{
			name: "oauth auth_mode without claude-code in harnesses",
			spec: AgentSpec{Metadata: Metadata{Name: "oauth-opencode"}, Execution: ExecutionContract{Harnesses: []string{"opencode"}, AuthMode: AuthModeOAuth}},
		},
		{
			name: "oauth auth_mode with empty harnesses",
			spec: AgentSpec{Metadata: Metadata{Name: "oauth-empty"}, Execution: ExecutionContract{AuthMode: AuthModeOAuth}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.spec.Validate()
			if !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("case %q: expected ErrInvalidSpec, got %v", tc.name, err)
			}
		})
	}
}

func TestParseAuthModeValidation(t *testing.T) {
	validTOML := func(harnesses, authLine string) string {
		return "api_version = \"fabric.yoke/v1\"\nkind = \"AgentSpec\"\n[metadata]\nname = \"cc-auth\"\n[execution]\nharnesses = " + harnesses + "\n" + authLine + "\n"
	}

	// Default (omitted) normalizes to api_key.
	spDefault, err := ParseBytes([]byte(validTOML(`["claude-code"]`, "")), ".toml")
	if err != nil {
		t.Fatalf("ParseBytes(default auth_mode): %v", err)
	}
	if mode, merr := NormalizeAuthMode(spDefault.Execution.AuthMode); merr != nil || mode != AuthModeAPIKey {
		t.Fatalf("NormalizeAuthMode(default) = (%q, %v), want (%q, nil)", mode, merr, AuthModeAPIKey)
	}

	// Explicit api_key works for any harness.
	spAPIKey, err := ParseBytes([]byte(validTOML(`["opencode"]`, `auth_mode = "api_key"`)), ".toml")
	if err != nil {
		t.Fatalf("ParseBytes(api_key): %v", err)
	}
	if spAPIKey.Execution.AuthMode != AuthModeAPIKey {
		t.Fatalf("AuthMode = %q, want %q", spAPIKey.Execution.AuthMode, AuthModeAPIKey)
	}

	// Explicit oauth works when claude-code is in harnesses (TOML and JSON).
	spOAuth, err := ParseBytes([]byte(validTOML(`["claude-code"]`, `auth_mode = "oauth"`)), ".toml")
	if err != nil {
		t.Fatalf("ParseBytes(oauth): %v", err)
	}
	if spOAuth.Execution.AuthMode != AuthModeOAuth {
		t.Fatalf("AuthMode = %q, want %q", spOAuth.Execution.AuthMode, AuthModeOAuth)
	}

	jsonOAuth := `{"api_version":"fabric.yoke/v1","kind":"AgentSpec","metadata":{"name":"cc-json"},"execution":{"harnesses":["claude-code"],"auth_mode":"oauth"}}`
	spJSON, err := ParseBytes([]byte(jsonOAuth), ".json")
	if err != nil {
		t.Fatalf("ParseBytes(json oauth): %v", err)
	}
	if spJSON.Execution.AuthMode != AuthModeOAuth {
		t.Fatalf("json AuthMode = %q, want %q", spJSON.Execution.AuthMode, AuthModeOAuth)
	}

	// Invalid auth_mode and unsupported harness fail closed.
	if _, err := ParseBytes([]byte(validTOML(`["claude-code"]`, `auth_mode = "magic"`)), ".toml"); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for unknown auth_mode, got %v", err)
	}
	if _, err := ParseBytes([]byte(validTOML(`["opencode"]`, `auth_mode = "oauth"`)), ".toml"); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for oauth with opencode, got %v", err)
	}
}

func TestParseSleepColdAfterValidationAndPresetsUnset(t *testing.T) {
	validTOML := `api_version = "fabric.yoke/v1"
kind = "AgentSpec"
[metadata]
name = "sleep-override"
[execution.sleep]
cold_after = "45m"
`
	sp, err := ParseBytes([]byte(validTOML), ".toml")
	if err != nil {
		t.Fatalf("ParseBytes(valid execution.sleep.cold_after): %v", err)
	}
	if sp.Execution.Sleep.ColdAfter != "45m" {
		t.Fatalf("ColdAfter = %q, want 45m", sp.Execution.Sleep.ColdAfter)
	}

	jsonSpec := `{"api_version":"fabric.yoke/v1","kind":"AgentSpec","metadata":{"name":"sleep-json"},"execution":{"sleep":{"cold_after":"12m"}}}`
	spJSON, err := ParseBytes([]byte(jsonSpec), ".json")
	if err != nil {
		t.Fatalf("ParseBytes(json execution.sleep.cold_after): %v", err)
	}
	if spJSON.Execution.Sleep.ColdAfter != "12m" {
		t.Fatalf("json ColdAfter = %q, want 12m", spJSON.Execution.Sleep.ColdAfter)
	}

	for _, bad := range []string{"-5m", "soon"} {
		raw := "api_version = \"fabric.yoke/v1\"\nkind = \"AgentSpec\"\n[metadata]\nname = \"bad-sleep\"\n[execution.sleep]\ncold_after = \"" + bad + "\"\n"
		if _, err := ParseBytes([]byte(raw), ".toml"); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("cold_after=%q: expected ErrInvalidSpec, got %v", bad, err)
		}
	}

	// Built-in presets must never set execution.sleep.cold_after, so an operator's
	// global [sandbox.sleep].cold_after applies to preset-pinned agents.
	for _, p := range builtinPresets {
		parsed, err := ParseBytes([]byte(p.toml), ".toml")
		if err != nil {
			t.Fatalf("builtin preset %q failed to parse: %v", p.name, err)
		}
		if parsed.Execution.Sleep.ColdAfter != "" {
			t.Fatalf("builtin preset %q sets execution.sleep.cold_after = %q; presets must leave it unset", p.name, parsed.Execution.Sleep.ColdAfter)
		}
	}
}
