package main

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRPCNoDrift(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	specPath := filepath.Join(repoRoot, "pkg", "sandboxdriver", "openrpc.json")

	committed, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read committed %s: %v", specPath, err)
	}
	got, err := GenerateOpenRPC(repoRoot)
	if err != nil {
		t.Fatalf("GenerateOpenRPC: %v", err)
	}
	if !bytes.Equal(committed, got) {
		t.Fatalf("pkg/sandboxdriver/openrpc.json has drifted from pkg/sandboxdriver registry/types; regenerate with: %s", regenerateCmdHint)
	}

	// Verify byte-for-byte determinism across repeated generations.
	got2, err := GenerateOpenRPC(repoRoot)
	if err != nil {
		t.Fatalf("GenerateOpenRPC (second run): %v", err)
	}
	if !bytes.Equal(got, got2) {
		t.Fatalf("GenerateOpenRPC output is non-deterministic")
	}
}

func TestOpenRPCCoversAllExportedWireStructsAndPosture(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	got, err := GenerateOpenRPC(repoRoot)
	if err != nil {
		t.Fatalf("GenerateOpenRPC: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Fatalf("unmarshal generated openrpc.json: %v", err)
	}
	components, ok := parsed["components"].(map[string]any)
	if !ok {
		t.Fatal("generated openrpc.json missing components object")
	}
	schemas, ok := components["schemas"].(map[string]any)
	if !ok {
		t.Fatal("generated openrpc.json missing components.schemas object")
	}

	// Runtime framing helpers in codec.go are not wire DTOs.
	excludedStructs := map[string]bool{
		"FrameReader": true,
		"FrameWriter": true,
	}

	fset := token.NewFileSet()
	for _, filename := range []string{"protocol.go", "codec.go"} {
		full := filepath.Join(repoRoot, "pkg", "sandboxdriver", filename)
		file, err := parser.ParseFile(fset, full, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", full, err)
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || !ts.Name.IsExported() {
					continue
				}
				if _, isStruct := ts.Type.(*ast.StructType); !isStruct {
					continue
				}
				if excludedStructs[ts.Name.Name] {
					continue
				}
				if _, present := schemas[ts.Name.Name]; !present {
					t.Errorf("exported wire struct %s (%s) missing from components.schemas", ts.Name.Name, filename)
				}
			}
		}
	}

	// Enforce wire posture invariants across every generated schema:
	// 1. Never emit `"additionalProperties": false` (additive v1 forward compatibility).
	// 2. Never emit raw boolean JSON schemas (e.g. `true` from json.RawMessage / any).
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			if ap, exists := x["additionalProperties"]; exists {
				if b, isBool := ap.(bool); isBool && !b {
					t.Errorf("%s sets additionalProperties=false, violating additive v1 compatibility", path)
				}
			}
			if props, ok := x["properties"].(map[string]any); ok {
				for propName, propVal := range props {
					if _, isBool := propVal.(bool); isBool {
						t.Errorf("%s.properties.%s is a raw boolean schema (%v); expected portable object schema", path, propName, propVal)
					}
					walk(path+".properties."+propName, propVal)
				}
			}
			for k, val := range x {
				if k == "properties" {
					continue
				}
				walk(path+"."+k, val)
			}
		case []any:
			for _, item := range x {
				walk(path+"[]", item)
			}
		}
	}
	walk("components.schemas", schemas)
}
