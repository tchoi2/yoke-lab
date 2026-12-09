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

var (
	forbiddenTestingBypassFlags = map[string]bool{
		"AllowUnfencedForTesting":    true,
		"AllowEmptyPolicyForTesting": true,
	}

	keyedOnlyWorkspaceStructs = map[string]bool{
		"GitWorktreeStoreConfig": true,
		"GitBundleStoreConfig":   true,
		"MaterializeReq":         true,
	}
)

type prodGuardAudit struct {
	violations                []string
	newProdStoreAssignsFence  bool
	cmdServeCallsNewProdStore bool
}

func compositeLitTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		if t.Sel != nil {
			return t.Sel.Name
		}
	}
	return ""
}

func exprCallsNamedFunc(expr ast.Expr, name string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name == name
	case *ast.SelectorExpr:
		return fn.Sel != nil && fn.Sel.Name == name
	}
	return false
}

// auditProductionAST inspects a single parsed non-test Go file for:
//  1. ANY keyed field or assignment setting AllowUnfencedForTesting or AllowEmptyPolicyForTesting
//     (across ALL packages, including internal/workspace and internal/conformance).
//  2. ANY reference to AllowUnfencedForTesting or AllowEmptyPolicyForTesting outside the
//     canonical struct-field definition & fail-closed checks in internal/workspace.
//  3. ANY unkeyed (positional) composite literal of GitWorktreeStoreConfig, GitBundleStoreConfig,
//     or MaterializeReq (which could set AllowUnfencedForTesting=true without naming the field).
//  4. In cmd/tawl/main.go, structural proof that newProductionWorkspaceStore sets
//     FenceValidator: workspace.NewStoreFenceValidator(...) AND cmdServe invokes it.
func auditProductionAST(fset *token.FileSet, relPath string, fileAST *ast.File, out *prodGuardAudit) {
	normRel := filepath.ToSlash(relPath)
	isWorkspaceDefFile := normRel == "internal/workspace/types.go" ||
		normRel == "internal/workspace/git_worktree_store.go" ||
		normRel == "internal/workspace/git_bundle_store.go"

	ast.Inspect(fileAST, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.KeyValueExpr:
			if id, ok := node.Key.(*ast.Ident); ok && forbiddenTestingBypassFlags[id.Name] {
				pos := fset.Position(id.Pos())
				out.violations = append(out.violations, normRel+":"+pos.String()+": non-test production code sets "+id.Name)
			}

		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel != nil && forbiddenTestingBypassFlags[sel.Sel.Name] {
					pos := fset.Position(sel.Sel.Pos())
					out.violations = append(out.violations, normRel+":"+pos.String()+": non-test production code assigns "+sel.Sel.Name)
				}
			}

		case *ast.CompositeLit:
			typeName := compositeLitTypeName(node.Type)
			if keyedOnlyWorkspaceStructs[typeName] && len(node.Elts) > 0 {
				for _, elt := range node.Elts {
					if _, keyed := elt.(*ast.KeyValueExpr); !keyed {
						pos := fset.Position(node.Pos())
						out.violations = append(out.violations, normRel+":"+pos.String()+": unkeyed positional "+typeName+" literal is forbidden in production code")
						break
					}
				}
			}

		case *ast.Ident:
			if !isWorkspaceDefFile && forbiddenTestingBypassFlags[node.Name] {
				pos := fset.Position(node.Pos())
				out.violations = append(out.violations, normRel+":"+pos.String()+": forbidden production reference to "+node.Name)
			}
		}
		return true
	})

	if normRel == "cmd/tawl/main.go" {
		for _, decl := range fileAST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name == nil || fn.Body == nil {
				continue
			}
			switch fn.Name.Name {
			case "newProductionWorkspaceStore":
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					lit, ok := n.(*ast.CompositeLit)
					if !ok || compositeLitTypeName(lit.Type) != "GitWorktreeStoreConfig" {
						return true
					}
					for _, elt := range lit.Elts {
						kv, ok := elt.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						if keyID, ok := kv.Key.(*ast.Ident); ok && keyID.Name == "FenceValidator" && exprCallsNamedFunc(kv.Value, "NewStoreFenceValidator") {
							out.newProdStoreAssignsFence = true
						}
					}
					return true
				})
			case "cmdServe":
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if expr, ok := n.(ast.Expr); ok && exprCallsNamedFunc(expr, "newProductionWorkspaceStore") {
						out.cmdServeCallsNewProdStore = true
					}
					return true
				})
			}
		}
	}
}

// TestProductionCodeNeverUsesTestingBypassFlags scans EVERY non-test .go file under
// cmd/, internal/, and pkg/ automatically via Go AST inspection and enforces:
//   - ZERO production call sites set AllowUnfencedForTesting or AllowEmptyPolicyForTesting;
//   - ZERO unkeyed positional composite literals of GitWorktreeStoreConfig/GitBundleStoreConfig/MaterializeReq;
//   - cmd/tawl/main.go structurally wires workspace.NewStoreFenceValidator into FenceValidator inside
//     newProductionWorkspaceStore and invokes it from cmdServe.
func TestProductionCodeNeverUsesTestingBypassFlags(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	fset := token.NewFileSet()
	checkedFiles := 0
	var audit prodGuardAudit

	for _, top := range []string{"cmd", "internal", "pkg"} {
		absTop := filepath.Join(repoRoot, top)
		if _, err := os.Stat(absTop); os.IsNotExist(err) {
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
			checkedFiles++
			fileAST, perr := parser.ParseFile(fset, path, nil, 0)
			if perr != nil {
				t.Errorf("parse %s: %v", path, perr)
				return nil
			}
			relPath, _ := filepath.Rel(repoRoot, path)
			auditProductionAST(fset, relPath, fileAST, &audit)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", absTop, err)
		}
	}

	if checkedFiles == 0 {
		t.Fatal("static guard scanned 0 files; check repo root resolution")
	}
	if len(audit.violations) > 0 {
		t.Fatalf("production code must NEVER use workspace test-bypass flags or unkeyed config literals:\n%s", strings.Join(audit.violations, "\n"))
	}
	if !audit.newProdStoreAssignsFence {
		t.Fatal("cmd/tawl/main.go newProductionWorkspaceStore must assign FenceValidator: workspace.NewStoreFenceValidator(...)")
	}
	if !audit.cmdServeCallsNewProdStore {
		t.Fatal("cmd/tawl/main.go cmdServe must call newProductionWorkspaceStore(...)")
	}
}
