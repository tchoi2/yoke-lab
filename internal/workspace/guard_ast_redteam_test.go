package workspace

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"reflect"
	"sync"
	"testing"
)

func runGuardAuditOnSnippet(t *testing.T, relPath, src string) []string {
	t.Helper()
	fset := token.NewFileSet()
	fileAST, err := parser.ParseFile(fset, relPath, src, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", relPath, err)
	}
	var audit prodGuardAudit
	auditProductionAST(fset, relPath, fileAST, &audit)
	return audit.violations
}

// Regression test (B-1): Elided-type unkeyed composite literals inside slices,
// arrays, or maps MUST be caught by auditProductionAST across all packages.
func TestRedTeam_GuardAST_Bypass_ElidedCompositeLitInSliceArrayMap(t *testing.T) {
	// Verify syntax compiles cleanly in Go and exercises the real struct layouts.
	cfgFromSlice := []GitWorktreeStoreConfig{
		{"", "", nil, true, nil, nil, nil},
	}[0]
	st1 := NewGitWorktreeStore(cfgFromSlice)
	if !st1.allowUnfenced {
		t.Fatalf("sanity check failed: slice elided literal did not set allowUnfenced=true")
	}

	bcfgFromArray := [1]GitBundleStoreConfig{
		{nil, nil, "", "", "", nil, true, nil, nil, 0, 0, 0, nil},
	}[0]
	bst := NewGitBundleStore(bcfgFromArray)
	if !bst.inner.allowUnfenced {
		t.Fatalf("sanity check failed: array elided literal did not set bundle allowUnfenced=true")
	}

	reqFromMap := map[int]MaterializeReq{
		0: {"", "", "", "", "", false, nil, nil, nil, PathPolicy{}, "", true, LeaseFence{}},
	}[0]
	if !reqFromMap.AllowEmptyPolicyForTesting {
		t.Fatalf("sanity check failed: map elided literal did not set AllowEmptyPolicyForTesting=true")
	}

	stDirect := []*GitWorktreeStore{
		{GitWorktreeStoreConfig{}, true, diffMutations{}, sync.RWMutex{}, nil, nil},
	}[0]
	if !stDirect.allowUnfenced {
		t.Fatalf("sanity check failed: pointer-slice elided literal did not set private allowUnfenced=true")
	}

	cases := []struct {
		name    string
		relPath string
		src     string
	}{
		{
			name:    "external_pkg_slice_elided_GitWorktreeStoreConfig",
			relPath: "cmd/yoke/evil_slice.go",
			src: `package main
import ws "github.com/tchoi2/yoke/internal/workspace"
func makeUnfenced() *ws.GitWorktreeStore {
	return ws.NewGitWorktreeStore([]ws.GitWorktreeStoreConfig{
		{"", "", nil, true, nil, nil, nil},
	}[0])
}
`,
		},
		{
			name:    "external_pkg_array_elided_GitBundleStoreConfig",
			relPath: "cmd/yoke/evil_bundle.go",
			src: `package main
import ws "github.com/tchoi2/yoke/internal/workspace"
func makeUnfencedBundle() *ws.GitBundleStore {
	return ws.NewGitBundleStore([1]ws.GitBundleStoreConfig{
		{nil, nil, "", "", "", nil, true, nil, nil, 0, 0, nil},
	}[0])
}
`,
		},
		{
			name:    "external_pkg_map_elided_MaterializeReq",
			relPath: "internal/orchestrator/evil_mat.go",
			src: `package orchestrator
import ws "github.com/tchoi2/yoke/internal/workspace"
func emptyPolicyReq() ws.MaterializeReq {
	return map[int]ws.MaterializeReq{
		0: {"", "", "", "", "", false, nil, nil, ws.PathPolicy{}, "", true, ws.LeaseFence{}},
	}[0]
}
`,
		},
		{
			name:    "workspace_pkg_ptr_slice_elided_GitWorktreeStore_private_allowUnfenced",
			relPath: "internal/workspace/evil_direct.go",
			src: `package workspace
import "sync"
func sneakyDirectStore() *GitWorktreeStore {
	return []*GitWorktreeStore{
		{GitWorktreeStoreConfig{}, true, diffMutations{}, sync.RWMutex{}, nil, nil},
	}[0]
}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			viols := runGuardAuditOnSnippet(t, tc.relPath, tc.src)
			if len(viols) == 0 {
				t.Fatalf("BYPASS CONFIRMED (%s): auditProductionAST returned 0 violations on elided-type unkeyed composite literal!", tc.name)
			}
		})
	}
}

// Regression test (B-2): Go type aliases (`type prodCfg = ws.GitWorktreeStoreConfig`)
// used with positional composite literals MUST be caught by auditProductionAST.
func TestRedTeam_GuardAST_Bypass_TypeAliasPositionalLiteral(t *testing.T) {
	type prodCfg = GitWorktreeStoreConfig
	type matReq = MaterializeReq
	type gwStore = GitWorktreeStore

	st := NewGitWorktreeStore(prodCfg{"", "", nil, true, nil, nil, nil})
	if !st.allowUnfenced {
		t.Fatalf("sanity check failed: type alias GitWorktreeStoreConfig")
	}
	req := matReq{"", "", "", "", "", false, nil, nil, nil, PathPolicy{}, "", true, LeaseFence{}}
	if !req.AllowEmptyPolicyForTesting {
		t.Fatalf("sanity check failed: type alias MaterializeReq")
	}
	st2 := &gwStore{GitWorktreeStoreConfig{}, true, diffMutations{}, sync.RWMutex{}, nil, nil}
	if !st2.allowUnfenced {
		t.Fatalf("sanity check failed: type alias GitWorktreeStore")
	}

	cases := []struct {
		name    string
		relPath string
		src     string
	}{
		{
			name:    "external_pkg_alias_GitWorktreeStoreConfig",
			relPath: "cmd/yoke/evil_alias.go",
			src: `package main
import ws "github.com/tchoi2/yoke/internal/workspace"
type prodCfg = ws.GitWorktreeStoreConfig
func makeUnfenced() *ws.GitWorktreeStore {
	return ws.NewGitWorktreeStore(prodCfg{"", "", nil, true, nil, nil, nil})
}
`,
		},
		{
			name:    "external_pkg_alias_MaterializeReq",
			relPath: "internal/orchestrator/evil_alias_req.go",
			src: `package orchestrator
import ws "github.com/tchoi2/yoke/internal/workspace"
type matReq = ws.MaterializeReq
func sneakyReq() ws.MaterializeReq {
	return matReq{"", "", "", "", "", false, nil, nil, ws.PathPolicy{}, "", true, ws.LeaseFence{}}
}
`,
		},
		{
			name:    "workspace_pkg_alias_GitWorktreeStore",
			relPath: "internal/workspace/evil_alias_store.go",
			src: `package workspace
import "sync"
type gwStore = GitWorktreeStore
func sneakyStore() *GitWorktreeStore {
	return &gwStore{GitWorktreeStoreConfig{}, true, diffMutations{}, sync.RWMutex{}, nil, nil}
}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			viols := runGuardAuditOnSnippet(t, tc.relPath, tc.src)
			if len(viols) == 0 {
				t.Fatalf("BYPASS CONFIRMED (%s): auditProductionAST returned 0 violations on type-aliased positional composite literal!", tc.name)
			}
		})
	}
}

// Regression test (B-3): Both GitWorktreeStoreConfig.AllowUnfencedForTesting and
// GitBundleStoreConfig.AllowUnfencedForTesting carry `json:"-"` tags so JSON
// unmarshaling CANNOT enable allowUnfenced at runtime, AND auditProductionAST flags
// production string literals referencing testing bypass flags statically.
func TestRedTeam_GuardAST_Bypass_JSONUnmarshalAllowUnfenced(t *testing.T) {
	// Runtime proof for GitWorktreeStoreConfig: json:"-" MUST block deserialization!
	var cfg GitWorktreeStoreConfig
	if err := json.Unmarshal([]byte(`{"AllowUnfencedForTesting":true}`), &cfg); err != nil {
		t.Fatalf("json.Unmarshal GitWorktreeStoreConfig: %v", err)
	}
	if cfg.AllowUnfencedForTesting || NewGitWorktreeStore(cfg).allowUnfenced {
		t.Fatalf("BYPASS CONFIRMED: json.Unmarshal enabled AllowUnfencedForTesting on GitWorktreeStoreConfig (missing json:\"-\" tag)!")
	}

	// Runtime proof for GitBundleStoreConfig: json:"-" MUST block deserialization!
	var bcfg GitBundleStoreConfig
	if err := json.Unmarshal([]byte(`{"AllowUnfencedForTesting":true}`), &bcfg); err != nil {
		t.Fatalf("json.Unmarshal GitBundleStoreConfig: %v", err)
	}
	if bcfg.AllowUnfencedForTesting || NewGitBundleStore(bcfg).inner.allowUnfenced {
		t.Fatalf("BYPASS CONFIRMED: json.Unmarshal enabled AllowUnfencedForTesting on GitBundleStoreConfig (missing json:\"-\" tag)!")
	}

	// AST defense-in-depth proof:
	src := `package main
import (
	"encoding/json"
	ws "github.com/tchoi2/yoke/internal/workspace"
)
func makeUnfencedViaJSON() *ws.GitWorktreeStore {
	var cfg ws.GitWorktreeStoreConfig
	_ = json.Unmarshal([]byte(` + "`" + `{"AllowUnfencedForTesting":true}` + "`" + `), &cfg)
	return ws.NewGitWorktreeStore(cfg)
}
`
	if viols := runGuardAuditOnSnippet(t, "cmd/yoke/evil_json.go", src); len(viols) == 0 {
		t.Fatalf("BYPASS CONFIRMED: auditProductionAST returned 0 violations on JSON string referencing AllowUnfencedForTesting!")
	}
}

// Regression test (H-7): *ast.RangeStmt key/value assignments writing allowUnfenced
// or testing bypass flags MUST be caught by auditProductionAST.
func TestRedTeam_GuardAST_Bypass_RangeStmtAssign(t *testing.T) {
	s := NewGitWorktreeStore(GitWorktreeStoreConfig{})
	for _, s.allowUnfenced = range []bool{true} {
	}
	if !s.allowUnfenced {
		t.Fatalf("sanity check failed: range value assignment")
	}
	s2 := NewGitWorktreeStore(GitWorktreeStoreConfig{})
	for s2.allowUnfenced = range map[bool]struct{}{true: {}} {
	}
	if !s2.allowUnfenced {
		t.Fatalf("sanity check failed: range key assignment")
	}

	cases := []struct {
		name    string
		relPath string
		src     string
	}{
		{
			name:    "range_value_assign_allowUnfenced_in_any_workspace_file",
			relPath: "internal/workspace/evil_range.go",
			src: `package workspace
func sneakyRangeVal(s *GitWorktreeStore) {
	for _, s.allowUnfenced = range []bool{true} {
	}
}
`,
		},
		{
			name:    "range_key_assign_allowUnfenced_in_any_workspace_file",
			relPath: "internal/workspace/evil_range_key.go",
			src: `package workspace
func sneakyRangeKey(s *GitWorktreeStore) {
	for s.allowUnfenced = range map[bool]struct{}{true: {}} {
	}
}
`,
		},
		{
			name:    "range_assign_AllowUnfencedForTesting_in_def_file",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
func sneakyRangeCfg(cfg *GitWorktreeStoreConfig) {
	for _, cfg.AllowUnfencedForTesting = range []bool{true} {
	}
}
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if viols := runGuardAuditOnSnippet(t, tc.relPath, tc.src); len(viols) == 0 {
				t.Fatalf("BYPASS CONFIRMED (%s): *ast.RangeStmt assignment bypassed auditProductionAST with 0 violations!", tc.name)
			}
		})
	}
}

// Regression test (H-8): Taking address of exported testing bypass flags
// (&cfg.AllowUnfencedForTesting or &req.AllowEmptyPolicyForTesting) inside workspace
// definition files MUST be caught by auditProductionAST.
func TestRedTeam_GuardAST_Bypass_AddrTakeExportedBypassFlagInDefFile(t *testing.T) {
	var cfg GitWorktreeStoreConfig
	p1 := &cfg.AllowUnfencedForTesting
	*p1 = true
	if !cfg.AllowUnfencedForTesting {
		t.Fatalf("sanity check failed: &cfg.AllowUnfencedForTesting")
	}
	var req MaterializeReq
	p2 := &req.AllowEmptyPolicyForTesting
	*p2 = true
	if !req.AllowEmptyPolicyForTesting {
		t.Fatalf("sanity check failed: &req.AllowEmptyPolicyForTesting")
	}

	cases := []struct {
		name    string
		relPath string
		src     string
	}{
		{
			name:    "addr_take_AllowUnfencedForTesting",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
func sneakyAddrCfg(cfg *GitWorktreeStoreConfig) {
	p := &cfg.AllowUnfencedForTesting
	*p = true
}
`,
		},
		{
			name:    "addr_take_AllowEmptyPolicyForTesting",
			relPath: "internal/workspace/types.go",
			src: `package workspace
func sneakyAddrReq(req *MaterializeReq) {
	p := &req.AllowEmptyPolicyForTesting
	*p = true
}
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if viols := runGuardAuditOnSnippet(t, tc.relPath, tc.src); len(viols) == 0 {
				t.Fatalf("BYPASS CONFIRMED (%s): address-take on exported testing bypass flag inside def file passed auditProductionAST with 0 violations!", tc.name)
			}
		})
	}
}

// Regression test (H-9): Inside NewGitWorktreeStore and NewGitBundleStore,
// hardcoding `allowUnfenced: true` / `inner.allowUnfenced = true` OR leaking
// `&s.allowUnfenced` MUST be caught by auditProductionAST.
func TestRedTeam_GuardAST_Bypass_HardcodedTrueOrAddrLeakInsideAllowedCtor(t *testing.T) {
	cases := []struct {
		name    string
		relPath string
		src     string
	}{
		{
			name:    "hardcoded_true_in_NewGitWorktreeStore",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
func NewGitWorktreeStore(cfg GitWorktreeStoreConfig) *GitWorktreeStore {
	return &GitWorktreeStore{
		cfg:           cfg,
		allowUnfenced: true,
	}
}
`,
		},
		{
			name:    "hardcoded_true_in_NewGitBundleStore",
			relPath: "internal/workspace/git_bundle_store.go",
			src: `package workspace
func NewGitBundleStore(cfg GitBundleStoreConfig) *GitBundleStore {
	inner := NewGitWorktreeStore(GitWorktreeStoreConfig{})
	inner.allowUnfenced = true
	return &GitBundleStore{cfg: cfg, inner: inner}
}
`,
		},
		{
			name:    "leak_pointer_out_of_NewGitWorktreeStore",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
var leakedAllowPtr *bool
func NewGitWorktreeStore(cfg GitWorktreeStoreConfig) *GitWorktreeStore {
	s := &GitWorktreeStore{cfg: cfg, allowUnfenced: cfg.AllowUnfencedForTesting}
	leakedAllowPtr = &s.allowUnfenced
	return s
}
func enableLater() { *leakedAllowPtr = true }
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if viols := runGuardAuditOnSnippet(t, tc.relPath, tc.src); len(viols) == 0 {
				t.Fatalf("BYPASS CONFIRMED (%s): constructor check allowed %s with 0 violations!", tc.name, tc.name)
			}
		})
	}
}

// Regression test (H-10): Same-layout struct pointer conversions `(*GitWorktreeStore)(&fake)`
// AND `reflect` field mutations in production files touching internal/workspace MUST be caught.
func TestRedTeam_GuardAST_Bypass_StructConversionAndReflect(t *testing.T) {
	type fakeStore struct {
		cfg           GitWorktreeStoreConfig
		allowUnfenced bool
		mut           diffMutations
		mu            sync.RWMutex
		workspaces    map[string]*workspaceRecord
		snapshots     map[string]*snapshotRecord
	}
	f := fakeStore{GitWorktreeStoreConfig{}, true, diffMutations{}, sync.RWMutex{}, make(map[string]*workspaceRecord), make(map[string]*snapshotRecord)}
	st := (*GitWorktreeStore)(&f)
	if !st.allowUnfenced {
		t.Fatalf("sanity check failed: same-layout struct conversion")
	}

	var cfg GitWorktreeStoreConfig
	reflect.ValueOf(&cfg).Elem().Field(3).SetBool(true)
	if !cfg.AllowUnfencedForTesting {
		t.Fatalf("sanity check failed: reflect Field(3) on GitWorktreeStoreConfig")
	}
	var req MaterializeReq
	allowEmptyField, ok := reflect.TypeOf(req).FieldByName("AllowEmptyPolicyForTesting")
	if !ok {
		t.Fatalf("MaterializeReq.AllowEmptyPolicyForTesting field missing")
	}
	reflect.ValueOf(&req).Elem().Field(allowEmptyField.Index[0]).SetBool(true)
	if !req.AllowEmptyPolicyForTesting {
		t.Fatalf("sanity check failed: reflect Field(%d) on MaterializeReq", allowEmptyField.Index[0])
	}

	cases := []struct {
		name    string
		relPath string
		src     string
	}{
		{
			name:    "same_layout_struct_pointer_conversion",
			relPath: "internal/workspace/evil_conv.go",
			src: `package workspace
import "sync"
func sneakyConv(cfg GitWorktreeStoreConfig) *GitWorktreeStore {
	type fakeStore struct {
		cfg           GitWorktreeStoreConfig
		allowUnfenced bool
		mut           diffMutations
		mu            sync.RWMutex
		workspaces    map[string]*workspaceRecord
		snapshots     map[string]*snapshotRecord
	}
	f := fakeStore{cfg, true, diffMutations{}, sync.RWMutex{}, make(map[string]*workspaceRecord), make(map[string]*snapshotRecord)}
	return (*GitWorktreeStore)(&f)
}
`,
		},
		{
			name:    "external_pkg_reflect_field_index",
			relPath: "cmd/yoke/evil_reflect.go",
			src: `package main
import (
	"reflect"
	ws "github.com/tchoi2/yoke/internal/workspace"
)
func makeUnfencedReflect() *ws.GitWorktreeStore {
	var cfg ws.GitWorktreeStoreConfig
	reflect.ValueOf(&cfg).Elem().Field(3).SetBool(true)
	return ws.NewGitWorktreeStore(cfg)
}
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if viols := runGuardAuditOnSnippet(t, tc.relPath, tc.src); len(viols) == 0 {
				t.Fatalf("BYPASS CONFIRMED (%s): auditProductionAST returned 0 violations!", tc.name)
			}
		})
	}
}

// Regression test (M-4b): Sibling workspace security bypass fields
// (diffMutations.DisableFailClosed, workspaceRecord.allowEmptyPolicy, and
// unkeyed GitBundleStore literals) MUST be caught by auditProductionAST.
func TestRedTeam_GuardAST_Bypass_UnguardedSiblingBypassFields(t *testing.T) {
	cases := []struct {
		name    string
		relPath string
		src     string
	}{
		{
			name:    "diffMutations_DisableFailClosed",
			relPath: "internal/workspace/evil_mut.go",
			src: `package workspace
func disableAllDiffChecks(s *GitWorktreeStore) {
	s.mut = diffMutations{
		DisableSymlinkCheck:      true,
		DisableRenameCheck:       true,
		DisableGitInternalsCheck: true,
		DisableModeCheck:         true,
		DisableFailClosed:        true,
		DisableNoReplaceObjects:  true,
	}
}
`,
		},
		{
			name:    "workspaceRecord_allowEmptyPolicy",
			relPath: "internal/workspace/evil_empty_pol.go",
			src: `package workspace
func enableEmptyPolicy(ws *workspaceRecord) {
	ws.allowEmptyPolicy = true
}
`,
		},
		{
			name:    "unkeyed_GitBundleStore_literal",
			relPath: "internal/workspace/evil_bundle_lit.go",
			src: `package workspace
import "sync"
func sneakyBundle(cfg GitBundleStoreConfig, inner *GitWorktreeStore) *GitBundleStore {
	return &GitBundleStore{cfg, inner, sync.RWMutex{}, nil}
}
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if viols := runGuardAuditOnSnippet(t, tc.relPath, tc.src); len(viols) == 0 {
				t.Fatalf("BYPASS CONFIRMED (%s): auditProductionAST returned 0 violations on unguarded sibling security bypass!", tc.name)
			}
		})
	}
}

// Verify defeated vectors on Claim 3 (guard_test.go AST audit).
func TestRedTeam_GuardAST_DefeatedVectors(t *testing.T) {
	mustCatch := []struct {
		name    string
		relPath string
		src     string
	}{
		{
			name:    "pointer_deref_assign",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
func f(s *GitWorktreeStore) { (*s).allowUnfenced = true }
`,
		},
		{
			name:    "init_assign",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
var g *GitWorktreeStore
func init() { g.allowUnfenced = true }
`,
		},
		{
			name:    "imported_alias_keyed_bypass_flag",
			relPath: "cmd/yoke/a.go",
			src: `package main
import ws "github.com/tchoi2/yoke/internal/workspace"
func f() { _ = ws.GitWorktreeStoreConfig{AllowUnfencedForTesting: true} }
`,
		},
		{
			name:    "imported_alias_ptr_unkeyed_literal",
			relPath: "cmd/yoke/a.go",
			src: `package main
import ws "github.com/tchoi2/yoke/internal/workspace"
func f() { _ = &ws.GitWorktreeStoreConfig{"", "", nil, true, nil, nil, nil} }
`,
		},
		{
			name:    "wrong_package_NewGitWorktreeStore",
			relPath: "internal/other/git_worktree_store.go",
			src: `package other
type S struct{ allowUnfenced bool }
func NewGitWorktreeStore() *S { return &S{allowUnfenced: true} }
`,
		},
		{
			name:    "parenthesized_addr_take",
			relPath: "internal/workspace/git_worktree_store.go",
			src: `package workspace
func f(s *GitWorktreeStore) { p := &(s.allowUnfenced); *p = true }
`,
		},
	}

	for _, tc := range mustCatch {
		t.Run(tc.name, func(t *testing.T) {
			viols := runGuardAuditOnSnippet(t, tc.relPath, tc.src)
			if len(viols) == 0 {
				t.Fatalf("UNEXPECTED BYPASS on %s (expected auditProductionAST to catch it!)", tc.name)
			}
		})
	}
}
