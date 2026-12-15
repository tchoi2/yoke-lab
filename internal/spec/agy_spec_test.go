package spec

import (
	"testing"

	"github.com/tchoi2/yoke/internal/adapter"
)

func TestAgySpecTrustWorkspaceExtensionsAndCatalog(t *testing.T) {
	cat := DefaultDescriptorCatalog()
	desc, ok := cat.Get(HarnessAgy)
	if !ok {
		t.Fatal("missing agy descriptor in DefaultDescriptorCatalog")
	}
	if desc.HarnessID != "agy" || desc.LoopLocation != adapter.LoopLocationWorkspace {
		t.Fatalf("unexpected agy descriptor: %+v", desc)
	}
	if !desc.Capabilities.Interrupt || !desc.Capabilities.NativeResume || desc.Capabilities.Steer || !desc.Capabilities.RemoteProcTransport {
		t.Fatalf("unexpected agy capabilities: %+v", desc.Capabilities)
	}

	// Default is false.
	rawDefault := `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "agy-default"

[execution]
harnesses = ["agy"]
default_model = "gemini-2.5-pro"
min_isolation = "I1"
`
	spDefault, err := ParseBytes([]byte(rawDefault), ".toml")
	if err != nil {
		t.Fatalf("ParseBytes default: %v", err)
	}
	if spDefault.Execution.Agy.TrustWorkspaceExtensions {
		t.Fatal("expected trust_workspace_extensions default false")
	}
	compDefault, err := Compile(IndexedSpec{Spec: spDefault, Name: "agy-default", Hash: "abc123"}, desc, BoundedOverrides{}, CompileOptions{RuntimeIsolation: "I2"})
	if err != nil {
		t.Fatalf("Compile default: %v", err)
	}
	if compDefault.Profile.TrustWorkspaceExtensions {
		t.Fatal("expected compiled TrustWorkspaceExtensions false")
	}

	// Explicit opt-in true (TOML).
	rawOptIn := `
api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "agy-trusted"

[execution]
harnesses = ["agy"]
default_model = "gemini-2.5-pro"
min_isolation = "I2"

[execution.agy]
trust_workspace_extensions = true
`
	spOptIn, err := ParseBytes([]byte(rawOptIn), ".toml")
	if err != nil {
		t.Fatalf("ParseBytes opt-in: %v", err)
	}
	if !spOptIn.Execution.Agy.TrustWorkspaceExtensions {
		t.Fatal("expected trust_workspace_extensions true")
	}
	compOptIn, err := Compile(IndexedSpec{Spec: spOptIn, Name: "agy-trusted", Hash: "def456"}, desc, BoundedOverrides{}, CompileOptions{RuntimeIsolation: "I2"})
	if err != nil {
		t.Fatalf("Compile opt-in: %v", err)
	}
	if !compOptIn.Profile.TrustWorkspaceExtensions {
		t.Fatal("expected compiled TrustWorkspaceExtensions true")
	}

	// Explicit opt-in true (JSON).
	rawJSON := `{"metadata":{"name":"agy-json"},"execution":{"harnesses":["agy"],"agy":{"trust_workspace_extensions":true}}}`
	spJSON, err := ParseBytes([]byte(rawJSON), ".json")
	if err != nil {
		t.Fatalf("ParseBytes json: %v", err)
	}
	if !spJSON.Execution.Agy.TrustWorkspaceExtensions {
		t.Fatal("expected JSON trust_workspace_extensions true")
	}
}
