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

// Regression test: auditProductionAST MUST flag ANY write (assignment, composite-literal
// key, address-take, or unkeyed positional literal) targeting private allowUnfenced outside
// NewGitWorktreeStore and NewGitBundleStore, while real NewGitWorktreeStore and
// NewGitBundleStore pass cleanly.
func TestRedTeam_WorkspaceGuard_FlagsAllowUnfencedWritesOutsideConstructors(t *testing.T) {
	badSnippets := []struct {
		name    string
		relPath string
		src     string
	}{
		{
			name:    "selector_assign_in_non_constructor",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
func sneakyEnable(s *GitWorktreeStore) {
	s.allowUnfenced = true
}
`,
		},
		{
			name:    "composite_literal_key_in_non_constructor",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
func sneakyLiteral() *GitWorktreeStore {
	return &GitWorktreeStore{allowUnfenced: true}
}
`,
		},
		{
			name:    "package_scope_composite_literal",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
var globalBypass = GitWorktreeStore{allowUnfenced: true}
`,
		},
		{
			name:    "method_masquerading_as_constructor",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
func (s *GitWorktreeStore) NewGitWorktreeStore() {
	s.allowUnfenced = true
}
`,
		},
		{
			name:    "constructor_name_in_wrong_file",
			relPath: "internal/workspace/evil.go",
			src: `package workspace
func NewGitWorktreeStore() *GitWorktreeStore {
	return &GitWorktreeStore{allowUnfenced: true}
}
`,
		},
		{
			name:    "closure_inside_constructor",
			relPath: "internal/workspace/git_bundle_store.go",
			src: `package workspace
func NewGitBundleStore(s *GitWorktreeStore) func() {
	return func() {
		s.allowUnfenced = true
	}
}
`,
		},
		{
			name:    "address_take_escape",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
func sneakyAddr(s *GitWorktreeStore) {
	p := &s.allowUnfenced
	*p = true
}
`,
		},
		{
			name:    "unkeyed_positional_store_literal",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
func sneakyPositional(cfg GitWorktreeStoreConfig) *GitWorktreeStore {
	return &GitWorktreeStore{cfg, true}
}
`,
		},
	}

	for _, tc := range badSnippets {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			fileAST, err := parser.ParseFile(fset, tc.relPath, tc.src, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", tc.name, err)
			}
			var audit prodGuardAudit
			auditProductionAST(fset, tc.relPath, fileAST, &audit)
			if len(audit.violations) == 0 {
				t.Fatalf("auditProductionAST failed to catch %s", tc.name)
			}
		})
	}

	// Verify the REAL NewGitWorktreeStore and NewGitBundleStore source files pass cleanly.
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	for _, rel := range []string{
		"internal/workspace/git_worktree_store.go",
		"internal/workspace/git_bundle_store.go",
	} {
		t.Run("real_"+filepath.Base(rel), func(t *testing.T) {
			fset := token.NewFileSet()
			absPath := filepath.Join(repoRoot, rel)
			fileAST, perr := parser.ParseFile(fset, absPath, nil, 0)
			if perr != nil {
				t.Fatalf("parse %s: %v", rel, perr)
			}
			var audit prodGuardAudit
			auditProductionAST(fset, rel, fileAST, &audit)
			if len(audit.violations) != 0 {
				t.Fatalf("real %s unexpectedly flagged by auditProductionAST:\n%s", rel, strings.Join(audit.violations, "\n"))
			}
		})
	}
}
