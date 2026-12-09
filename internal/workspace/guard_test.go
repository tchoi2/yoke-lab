package workspace

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var (
	forbiddenTestingBypassFlags = map[string]bool{
		"AllowUnfencedForTesting":    true,
		"AllowEmptyPolicyForTesting": true,
	}

	forbiddenDiffMutationFields = map[string]bool{
		"DisableSymlinkCheck":      true,
		"DisableRenameCheck":       true,
		"DisableGitInternalsCheck": true,
		"DisableModeCheck":         true,
		"DisableFailClosed":        true,
		"DisableNoReplaceObjects":  true,
		"DisablePathPolicy":        true,
		"DisableSnapshotPin":       true,
	}

	keyedOnlyWorkspaceStructs = map[string]bool{
		"GitWorktreeStoreConfig": true,
		"GitBundleStoreConfig":   true,
		"MaterializeReq":         true,
		"GitWorktreeStore":       true,
		"GitBundleStore":         true,
		"diffMutations":          true,
		"workspaceRecord":        true,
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

func unwrapSelectorExpr(expr ast.Expr) *ast.SelectorExpr {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.SelectorExpr:
			return e
		default:
			return nil
		}
	}
}

func unwrapIdentExpr(expr ast.Expr) *ast.Ident {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.Ident:
			return e
		default:
			return nil
		}
	}
}

func isConfigBypassSelector(expr ast.Expr, fieldName string) bool {
	sel := unwrapSelectorExpr(expr)
	if sel == nil || sel.Sel == nil || sel.Sel.Name != fieldName {
		return false
	}
	return unwrapIdentExpr(sel.X) != nil
}

func isFalseIdent(expr ast.Expr) bool {
	id := unwrapIdentExpr(expr)
	return id != nil && id.Name == "false"
}

func isNilIdent(expr ast.Expr) bool {
	id := unwrapIdentExpr(expr)
	return id != nil && id.Name == "nil"
}

func isAllowedAllowUnfencedConstructor(normRel string, fn *ast.FuncDecl) bool {
	if fn == nil || fn.Recv != nil || fn.Name == nil {
		return false
	}
	switch fn.Name.Name {
	case "NewGitWorktreeStore":
		return normRel == "internal/workspace/git_worktree_store.go"
	case "NewGitBundleStore":
		return normRel == "internal/workspace/git_bundle_store.go"
	default:
		return false
	}
}

func collectTypeAliases(fileAST *ast.File, dst map[string]ast.Expr) {
	ast.Inspect(fileAST, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if ok && ts.Name != nil && ts.Type != nil {
			dst[ts.Name.Name] = ts.Type
		}
		return true
	})
}

func resolveTypeExpr(expr ast.Expr, aliases map[string]ast.Expr) ast.Expr {
	for hop := 0; hop < 32 && expr != nil; hop++ {
		switch t := expr.(type) {
		case *ast.ParenExpr:
			expr = t.X
		case *ast.StarExpr:
			expr = t.X
		case *ast.Ident:
			if target, ok := aliases[t.Name]; ok && target != nil {
				expr = target
				continue
			}
			return expr
		default:
			return expr
		}
	}
	return expr
}

func guardedStructName(expr ast.Expr, aliases map[string]ast.Expr) string {
	resolved := resolveTypeExpr(expr, aliases)
	if resolved == nil {
		return ""
	}
	name := compositeLitTypeName(resolved)
	if keyedOnlyWorkspaceStructs[name] {
		return name
	}
	return ""
}

type prodASTVisitor struct {
	fset               *token.FileSet
	normRel            string
	isWorkspaceDefFile bool
	isWorktreeStore    bool
	isBundleStore      bool
	inAllowedCtor      bool
	elidedType         ast.Expr
	typeAliases        map[string]ast.Expr
	out                *prodGuardAudit
}

func (v prodASTVisitor) addViolation(pos token.Pos, msg string) {
	p := v.fset.Position(pos)
	v.out.violations = append(v.out.violations, v.normRel+":"+p.String()+": "+msg)
}

func (v prodASTVisitor) checkWriteTarget(lhs ast.Expr, allowCtorAssign bool, rhs ast.Expr) {
	if lhs == nil {
		return
	}
	if sel := unwrapSelectorExpr(lhs); sel != nil && sel.Sel != nil {
		name := sel.Sel.Name
		switch {
		case forbiddenTestingBypassFlags[name]:
			v.addViolation(sel.Sel.Pos(), "non-test production code assigns "+name)
		case forbiddenDiffMutationFields[name] || name == "mut":
			v.addViolation(sel.Sel.Pos(), "non-test production code assigns diff-mutation field "+name)
		case name == "allowEmptyPolicy":
			v.addViolation(sel.Sel.Pos(), "non-test production code assigns allowEmptyPolicy")
		case name == "allowUnfenced":
			if !allowCtorAssign || !isConfigBypassSelector(rhs, "AllowUnfencedForTesting") {
				v.addViolation(sel.Sel.Pos(), "non-test production code assigns allowUnfenced outside canonical constructor forwarding cfg.AllowUnfencedForTesting")
			}
		}
		return
	}
	if id := unwrapIdentExpr(lhs); id != nil {
		name := id.Name
		switch {
		case forbiddenTestingBypassFlags[name]:
			v.addViolation(id.Pos(), "non-test production code assigns "+name)
		case forbiddenDiffMutationFields[name]:
			v.addViolation(id.Pos(), "non-test production code assigns diff-mutation field "+name)
		case name == "allowEmptyPolicy":
			v.addViolation(id.Pos(), "non-test production code assigns allowEmptyPolicy")
		case name == "allowUnfenced":
			v.addViolation(id.Pos(), "non-test production code assigns allowUnfenced outside canonical constructor")
		}
	}
}

func (v prodASTVisitor) Visit(n ast.Node) ast.Visitor {
	if n == nil {
		return nil
	}
	next := v
	next.elidedType = nil

	switch node := n.(type) {
	case *ast.FuncDecl:
		next.inAllowedCtor = isAllowedAllowUnfencedConstructor(v.normRel, node)

	case *ast.FuncLit:
		next.inAllowedCtor = false

	case *ast.KeyValueExpr:
		if id, ok := node.Key.(*ast.Ident); ok {
			name := id.Name
			switch {
			case forbiddenTestingBypassFlags[name]:
				v.addViolation(id.Pos(), "non-test production code sets "+name)
			case forbiddenDiffMutationFields[name] || name == "mut":
				v.addViolation(id.Pos(), "non-test production code sets diff-mutation field "+name)
			case name == "allowUnfenced":
				if !v.inAllowedCtor || !isConfigBypassSelector(node.Value, "AllowUnfencedForTesting") {
					v.addViolation(id.Pos(), "non-test production code sets allowUnfenced outside canonical constructor forwarding cfg.AllowUnfencedForTesting")
				}
			case name == "allowEmptyPolicy":
				if !v.isWorktreeStore || (!isFalseIdent(node.Value) && !isConfigBypassSelector(node.Value, "AllowEmptyPolicyForTesting")) {
					v.addViolation(id.Pos(), "non-test production code sets allowEmptyPolicy outside canonical Materialize/DiffDirectorySnapshots path")
				}
			}
		}

	case *ast.AssignStmt:
		canForwardCtor := v.inAllowedCtor && node.Tok == token.ASSIGN && len(node.Lhs) == 1 && len(node.Rhs) == 1
		var singleRHS ast.Expr
		if canForwardCtor {
			singleRHS = node.Rhs[0]
		}
		for _, lhs := range node.Lhs {
			v.checkWriteTarget(lhs, canForwardCtor, singleRHS)
		}

	case *ast.RangeStmt:
		// Never allow range-loop assignments to write bypass fields, even inside constructors.
		v.checkWriteTarget(node.Key, false, nil)
		v.checkWriteTarget(node.Value, false, nil)

	case *ast.UnaryExpr:
		if node.Op == token.AND {
			if sel := unwrapSelectorExpr(node.X); sel != nil && sel.Sel != nil {
				name := sel.Sel.Name
				switch {
				case forbiddenTestingBypassFlags[name]:
					v.addViolation(sel.Sel.Pos(), "non-test production code takes address of "+name)
				case name == "allowUnfenced":
					v.addViolation(sel.Sel.Pos(), "non-test production code takes address of allowUnfenced")
				case name == "allowEmptyPolicy":
					v.addViolation(sel.Sel.Pos(), "non-test production code takes address of allowEmptyPolicy")
				case forbiddenDiffMutationFields[name] || name == "mut":
					v.addViolation(sel.Sel.Pos(), "non-test production code takes address of diff-mutation field "+name)
				}
			}
		}

	case *ast.CallExpr:
		// Flag same-layout struct pointer/value conversions to guarded workspace types
		// such as (*GitWorktreeStore)(&fake), while still allowing compile-time interface
		// assertions like `var _ WorkspaceStore = (*GitWorktreeStore)(nil)`.
		if gName := guardedStructName(node.Fun, v.typeAliases); gName != "" {
			if !(len(node.Args) == 1 && isNilIdent(node.Args[0])) {
				v.addViolation(node.Pos(), "forbidden type conversion to guarded workspace type "+gName)
			}
		}

	case *ast.CompositeLit:
		effectiveType := node.Type
		if effectiveType == nil {
			effectiveType = v.elidedType
		}
		if gName := guardedStructName(effectiveType, v.typeAliases); gName != "" {
			if gName == "diffMutations" {
				v.addViolation(node.Pos(), "non-test production code constructs diffMutations literal")
			} else if len(node.Elts) > 0 {
				for _, elt := range node.Elts {
					if _, keyed := elt.(*ast.KeyValueExpr); !keyed {
						v.addViolation(node.Pos(), "unkeyed positional "+gName+" literal is forbidden in production code")
						break
					}
				}
			}
		}

		// Propagate element/value types into elided-type composite literals inside
		// slices, arrays, and maps (e.g. []ws.GitWorktreeStoreConfig{{...}}).
		switch container := resolveTypeExpr(effectiveType, v.typeAliases).(type) {
		case *ast.ArrayType:
			if node.Type != nil {
				ast.Walk(next, node.Type)
			}
			elemVisitor := next
			elemVisitor.elidedType = container.Elt
			for _, elt := range node.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					ast.Walk(next, kv.Key)
					ast.Walk(elemVisitor, kv.Value)
				} else {
					ast.Walk(elemVisitor, elt)
				}
			}
			return nil

		case *ast.MapType:
			if node.Type != nil {
				ast.Walk(next, node.Type)
			}
			keyVisitor := next
			keyVisitor.elidedType = container.Key
			valVisitor := next
			valVisitor.elidedType = container.Value
			for _, elt := range node.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					ast.Walk(keyVisitor, kv.Key)
					ast.Walk(valVisitor, kv.Value)
				} else {
					ast.Walk(valVisitor, elt)
				}
			}
			return nil
		}

	case *ast.BasicLit:
		if node.Kind == token.STRING && !v.isWorkspaceDefFile {
			unquoted, err := strconv.Unquote(node.Value)
			if err != nil {
				unquoted = node.Value
			}
			for flag := range forbiddenTestingBypassFlags {
				if strings.Contains(unquoted, flag) {
					v.addViolation(node.Pos(), "forbidden production string literal referencing "+flag)
				}
			}
		}

	case *ast.Ident:
		name := node.Name
		switch {
		case !v.isWorkspaceDefFile && forbiddenTestingBypassFlags[name]:
			v.addViolation(node.Pos(), "forbidden production reference to "+name)
		case !(v.isWorktreeStore || v.isBundleStore) && name == "allowUnfenced":
			v.addViolation(node.Pos(), "forbidden production reference to private allowUnfenced outside store files")
		case !v.isWorktreeStore && name == "allowEmptyPolicy":
			v.addViolation(node.Pos(), "forbidden production reference to private allowEmptyPolicy outside git_worktree_store.go")
		case !(v.isWorktreeStore || v.isBundleStore) && (name == "diffMutations" || forbiddenDiffMutationFields[name]):
			v.addViolation(node.Pos(), "forbidden production reference to diff-mutation symbol "+name)
		}
	}
	return next
}

// auditProductionAST inspects a single parsed non-test Go file for:
//  1. ANY keyed field, assignment, range-loop assignment, or address-take targeting
//     AllowUnfencedForTesting, AllowEmptyPolicyForTesting, allowUnfenced, allowEmptyPolicy,
//     or diffMutations fields (allowing ONLY canonical constructor/Materialize forwarding).
//  2. ANY reference to testing bypass flags or private workspace bypass fields outside
//     their canonical definition files, plus string literals referencing testing bypass flags.
//  3. ANY unkeyed positional composite literal of guarded workspace structs — including
//     elided-type slice/array/map literals and Go type aliases — and any non-nil type
//     conversion to guarded workspace structs.
//  4. ANY use of reflect or unsafe in production files within internal/workspace or
//     importing internal/workspace.
//  5. In cmd/tawl/main.go, structural proof that newProductionWorkspaceStore sets
//     FenceValidator: workspace.NewStoreFenceValidator(...) AND cmdServe invokes it.
func auditProductionAST(fset *token.FileSet, relPath string, fileAST *ast.File, out *prodGuardAudit) {
	auditProductionASTWithAliases(fset, relPath, fileAST, nil, out)
}

func auditProductionASTWithAliases(fset *token.FileSet, relPath string, fileAST *ast.File, pkgAliases map[string]ast.Expr, out *prodGuardAudit) {
	normRel := filepath.ToSlash(relPath)
	isWorktreeStore := normRel == "internal/workspace/git_worktree_store.go"
	isBundleStore := normRel == "internal/workspace/git_bundle_store.go"
	isWorkspaceDefFile := normRel == "internal/workspace/types.go" || isWorktreeStore || isBundleStore

	// Check reflect/unsafe imports in workspace files or files importing internal/workspace.
	var importsReflectOrUnsafe []string
	importsWorkspacePkg := strings.HasPrefix(normRel, "internal/workspace/")
	for _, imp := range fileAST.Imports {
		if imp == nil || imp.Path == nil {
			continue
		}
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		switch impPath {
		case "reflect", "unsafe":
			importsReflectOrUnsafe = append(importsReflectOrUnsafe, impPath)
		case "github.com/tchoi2/tawl/internal/workspace":
			importsWorkspacePkg = true
		}
	}
	if importsWorkspacePkg && len(importsReflectOrUnsafe) > 0 {
		pos := fset.Position(fileAST.Package)
		out.violations = append(out.violations, normRel+":"+pos.String()+": production file touching internal/workspace must not import "+strings.Join(importsReflectOrUnsafe, "/"))
	}

	aliases := make(map[string]ast.Expr, len(pkgAliases)+4)
	for k, v := range pkgAliases {
		aliases[k] = v
	}
	collectTypeAliases(fileAST, aliases)

	ast.Walk(prodASTVisitor{
		fset:               fset,
		normRel:            normRel,
		isWorkspaceDefFile: isWorkspaceDefFile,
		isWorktreeStore:    isWorktreeStore,
		isBundleStore:      isBundleStore,
		typeAliases:        aliases,
		out:                out,
	}, fileAST)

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
					if !ok || guardedStructName(lit.Type, aliases) != "GitWorktreeStoreConfig" {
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
//   - ZERO production call sites set or smuggle AllowUnfencedForTesting, AllowEmptyPolicyForTesting,
//     private allowUnfenced, allowEmptyPolicy, or diffMutations fields;
//   - ZERO unkeyed positional composite literals (including elided-type slice/array/map literals
//     and package-scoped type aliases) or struct conversions of guarded workspace types;
//   - ZERO reflect/unsafe usage in production files referencing internal/workspace;
//   - cmd/tawl/main.go structurally wires workspace.NewStoreFenceValidator into FenceValidator inside
//     newProductionWorkspaceStore and invokes it from cmdServe.
func TestProductionCodeNeverUsesTestingBypassFlags(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	type parsedFile struct {
		relPath string
		dir     string
		fileAST *ast.File
	}

	fset := token.NewFileSet()
	var parsed []parsedFile
	pkgAliasesByDir := make(map[string]map[string]ast.Expr)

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
			fileAST, perr := parser.ParseFile(fset, path, nil, 0)
			if perr != nil {
				t.Errorf("parse %s: %v", path, perr)
				return nil
			}
			relPath, _ := filepath.Rel(repoRoot, path)
			dir := filepath.Dir(path)
			if pkgAliasesByDir[dir] == nil {
				pkgAliasesByDir[dir] = make(map[string]ast.Expr)
			}
			collectTypeAliases(fileAST, pkgAliasesByDir[dir])
			parsed = append(parsed, parsedFile{relPath: relPath, dir: dir, fileAST: fileAST})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", absTop, err)
		}
	}

	if len(parsed) == 0 {
		t.Fatal("static guard scanned 0 files; check repo root resolution")
	}

	var audit prodGuardAudit
	for _, pf := range parsed {
		auditProductionASTWithAliases(fset, pf.relPath, pf.fileAST, pkgAliasesByDir[pf.dir], &audit)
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
