package spec

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

const snapshotSandboxBase = `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "snap"

[execution]
harnesses = ["yoke-native"]
`

func TestSnapshotAndSandboxPolicyParseTOMLAndJSON(t *testing.T) {
	doc := snapshotSandboxBase + `
[execution.snapshot]
ignore = ["target", "build/out"]
retain = 7

[execution.sandbox]
setup_script = "npm ci"
setup_timeout = "90s"
`
	sp, err := ParseBytes([]byte(doc), ".toml")
	if err != nil {
		t.Fatalf("ParseBytes toml: %v", err)
	}
	snap := sp.Execution.Snapshot
	if !reflect.DeepEqual(snap.Ignore, []string{"target", "build/out"}) || snap.Retain != 7 {
		t.Fatalf("snapshot policy = %+v", snap)
	}
	if got := snap.EffectiveIgnore(); !reflect.DeepEqual(got, []string{"node_modules", ".venv", "target", "build/out"}) {
		t.Fatalf("EffectiveIgnore = %v", got)
	}
	if sp.Execution.Sandbox.SetupScript != "npm ci" || sp.Execution.Sandbox.EffectiveSetupTimeout() != 90*time.Second {
		t.Fatalf("sandbox policy = %+v", sp.Execution.Sandbox)
	}

	js := `{"api_version":"fabric.yoke/v1","kind":"AgentSpec","metadata":{"name":"snap"},"execution":{"harnesses":["yoke-native"],"snapshot":{"retain":3,"no_default_ignore":true},"sandbox":{"setup_script":"make deps"}}}`
	sp2, err := ParseBytes([]byte(js), ".json")
	if err != nil {
		t.Fatalf("ParseBytes json: %v", err)
	}
	if got := sp2.Execution.Snapshot.EffectiveIgnore(); len(got) != 0 {
		t.Fatalf("no_default_ignore must drop defaults, got %v", got)
	}
	if sp2.Execution.Snapshot.EffectiveRetain() != 3 || sp2.Execution.Sandbox.EffectiveSetupTimeout() != DefaultSetupTimeout {
		t.Fatalf("unexpected effective values: %+v", sp2.Execution)
	}
}

func TestSnapshotAndSandboxPolicyDefaults(t *testing.T) {
	sp, err := ParseBytes([]byte(snapshotSandboxBase), ".toml")
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if got := sp.Execution.Snapshot.EffectiveIgnore(); !reflect.DeepEqual(got, DefaultSnapshotIgnore) {
		t.Fatalf("default ignore = %v, want %v", got, DefaultSnapshotIgnore)
	}
	if sp.Execution.Snapshot.EffectiveRetain() != DefaultSnapshotRetain {
		t.Fatalf("default retain = %d", sp.Execution.Snapshot.EffectiveRetain())
	}
	if sp.Execution.Sandbox.SetupScript != "" {
		t.Fatalf("setup script must default empty")
	}
	// Defaults must not alias the exported slice.
	got := sp.Execution.Snapshot.EffectiveIgnore()
	got[0] = "mutated"
	if DefaultSnapshotIgnore[0] != "node_modules" {
		t.Fatalf("EffectiveIgnore aliased DefaultSnapshotIgnore")
	}
}

func TestSnapshotAndSandboxPolicyRejectsInvalid(t *testing.T) {
	cases := map[string]string{
		"negative retain":                    "[execution.snapshot]\nretain = -1\n",
		"absolute ignore":                    "[execution.snapshot]\nignore = [\"/etc\"]\n",
		"traversal ignore":                   "[execution.snapshot]\nignore = [\"../x\"]\n",
		"wildcard ignore":                    "[execution.snapshot]\nignore = [\"*.o\"]\n",
		"git ignore":                         "[execution.snapshot]\nignore = [\".git\"]\n",
		"nested git ignore":                  "[execution.snapshot]\nignore = [\".GIT/hooks\"]\n",
		"blank ignore":                       "[execution.snapshot]\nignore = [\"  \"]\n",
		"root policy on native-only harness": "[execution.sandbox]\nroot_policy = \"require_non_root\"\n",
		"bad root policy":                    "[execution.sandbox]\nroot_policy = \"sometimes\"\n",
		"bad setup timeout":                  "[execution.sandbox]\nsetup_timeout = \"soon\"\n",
		"huge setup timeout":                 "[execution.sandbox]\nsetup_timeout = \"48h\"\n",
		"oversized setup":                    "[execution.sandbox]\nsetup_script = \"" + strings.Repeat("a", MaxSetupScriptBytes+1) + "\"\n",
		"negative setup timeout":             "[execution.sandbox]\nsetup_timeout = \"-5s\"\n",
	}
	for name, tail := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseBytes([]byte(snapshotSandboxBase+"\n"+tail), ".toml")
			if !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("want ErrInvalidSpec, got %v", err)
			}
		})
	}
}

func TestSnapshotPolicyCloneDoesNotAlias(t *testing.T) {
	sp := AgentSpec{}
	sp.Execution.Snapshot.Ignore = []string{"a", "b"}
	cl := sp.Clone()
	cl.Execution.Snapshot.Ignore[0] = "z"
	if sp.Execution.Snapshot.Ignore[0] != "a" {
		t.Fatalf("Clone aliased Snapshot.Ignore")
	}
}

func TestSandboxPolicyEffectiveRootPolicy(t *testing.T) {
	for in, want := range map[string]string{"": RootPolicyWarn, " ": RootPolicyWarn, "warn": "warn", "require_non_root": "require_non_root", "allow_root": "allow_root"} {
		if got := (SandboxPolicy{RootPolicy: in}).EffectiveRootPolicy(); got != want {
			t.Errorf("EffectiveRootPolicy(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRootPolicyAcceptedForModeBHarness(t *testing.T) {
	doc := strings.Replace(snapshotSandboxBase, `["yoke-native"]`, `["claude-code"]`, 1) + "\n[execution.sandbox]\nroot_policy = \"require_non_root\"\n"
	sp, err := ParseBytes([]byte(doc), ".toml")
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if got := sp.Execution.Sandbox.EffectiveRootPolicy(); got != RootPolicyRequireNonRoot {
		t.Fatalf("policy = %q", got)
	}
}
