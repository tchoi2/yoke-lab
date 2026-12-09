package workspace

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression test (F7): ZERO non-test production .go files anywhere under cmd/, internal/,
// or pkg/ may set AllowUnfencedForTesting or AllowEmptyPolicyForTesting.
func TestRedTeam_WorkspaceGuard_MissesExistingNonTestProductionBypassFlags(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	forbidden := map[string]bool{
		"AllowUnfencedForTesting":    true,
		"AllowEmptyPolicyForTesting": true,
	}

	fset := token.NewFileSet()
	var violations []string

	for _, top := range []string{"cmd", "internal", "pkg"} {
		absTop := filepath.Join(repoRoot, top)
		if _, statErr := os.Stat(absTop); os.IsNotExist(statErr) {
			continue
		}
		err := filepath.WalkDir(absTop, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			fileAST, perr := parser.ParseFile(fset, path, nil, 0)
			if perr != nil {
				return perr
			}
			relPath, _ := filepath.Rel(repoRoot, path)
			ast.Inspect(fileAST, func(n ast.Node) bool {
				kv, ok := n.(*ast.KeyValueExpr)
				if !ok {
					return true
				}
				if id, ok := kv.Key.(*ast.Ident); ok && forbidden[id.Name] {
					pos := fset.Position(id.Pos())
					violations = append(violations, relPath+":"+pos.String()+": non-test production code sets "+id.Name)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	if len(violations) > 0 {
		t.Fatalf("non-test production code sets workspace testing-bypass flags:\n  %s",
			strings.Join(violations, "\n  "))
	}
}

// Regression test (F7): auditProductionAST MUST catch unkeyed positional struct literals
// (e.g. GitWorktreeStoreConfig{"/tmp/r", "/tmp/p", nil, true, ...}) AND reject a dead
// NewStoreFenceValidator reference that is not wired into newProductionWorkspaceStore's FenceValidator.
func TestRedTeam_WorkspaceGuard_UnkeyedStructLiteralBypassesASTGuard(t *testing.T) {
	const evilProdSnippet = `package main
import "github.com/tchoi2/tawl/internal/workspace"
func newProductionWorkspaceStore() *workspace.GitWorktreeStore {
	// Positional struct literal sets AllowUnfencedForTesting=true (4th field) without naming it.
	return workspace.NewGitWorktreeStore(workspace.GitWorktreeStoreConfig{"/tmp/r", "/tmp/p", nil, true, nil, nil, nil})
}
func deadRef() { _ = workspace.NewStoreFenceValidator }
`
	fset := token.NewFileSet()
	fileAST, err := parser.ParseFile(fset, "cmd/tawl/main.go", evilProdSnippet, 0)
	if err != nil {
		t.Fatal(err)
	}

	var audit prodGuardAudit
	auditProductionAST(fset, "cmd/tawl/main.go", fileAST, &audit)

	if len(audit.violations) == 0 {
		t.Fatal("auditProductionAST failed to catch unkeyed positional GitWorktreeStoreConfig literal")
	}
	if audit.newProdStoreAssignsFence {
		t.Fatal("auditProductionAST falsely accepted dead NewStoreFenceValidator reference as FenceValidator wiring")
	}
	if audit.cmdServeCallsNewProdStore {
		t.Fatal("auditProductionAST falsely reported cmdServe calls newProductionWorkspaceStore when cmdServe is absent")
	}
}
