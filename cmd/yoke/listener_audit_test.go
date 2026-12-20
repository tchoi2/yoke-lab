package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type listenerSiteKey struct {
	File string
	Func string
	Kind string
}

func (k listenerSiteKey) String() string {
	return fmt.Sprintf("%s :: %s :: %s", k.File, k.Func, k.Kind)
}

type detectedListener struct {
	Key  listenerSiteKey
	Line int
}

// auditedProductionListeners catalogs EVERY non-test network listener call site
// and managed local server spawn across cmd/, internal/ (excluding internal/testutil/),
// pkg/, and drivers/ (excluding drivers/arp/internal/testfake/), keyed by exact
// (File, EnclosingFunc, Kind) -> exact call count.
//
// Adding ANY new listener (even a second call inside an already-listed file or
// function, or under drivers/) fails TestProductionListenerInventory until it is
// hardened for shared multi-user Linux hosts, tested against unauthenticated and
// wrong-credential/foreign-UID peers, and documented in docs/security.md.
var auditedProductionListeners = map[listenerSiteKey]int{
	// Daemon HTTP / Web UI + /v1/* TCP listener (outer tcpAuthGuard, Host/Origin, strict Bearer per matched route).
	{File: "internal/web/web.go", Func: "(*Server).Start", Kind: "net.Listen"}:        1,
	{File: "internal/web/web.go", Func: "(*Server).Start", Kind: "http.Server.Serve"}: 1,

	// Control-plane api.sock UDS (0700 dir, pre-bind fchmod 0600, SO_PEERCRED).
	{File: "internal/api/flock_unix.go", Func: "listenUnixPrivate", Kind: "ListenConfig.Listen"}: 1,
	{File: "internal/api/flock_other.go", Func: "listenUnixPrivate", Kind: "net.Listen"}:         1,
	{File: "internal/api/api.go", Func: "(*Server).StartUnixSocket", Kind: "http.Server.Serve"}:  1,

	// Zone 1 C9 ingest.sock UDS (0700 dir, pre-bind fchmod 0600, per-workspace Bearer token).
	{File: "internal/c9ingest/socklock_unix.go", Func: "listenUnixPrivate", Kind: "ListenConfig.Listen"}: 1,
	{File: "internal/c9ingest/socklock_other.go", Func: "listenUnixPrivate", Kind: "net.Listen"}:         1,
	{File: "internal/c9ingest/server.go", Func: "(*Server).StartUnixSocket", Kind: "http.Server.Serve"}:  1,

	// Host egress broker.sock UDS (0700 dir, pre-bind fchmod 0600, SO_PEERCRED same-UID).
	{File: "internal/sandbox/broker/sock_unix.go", Func: "listenUnixPrivate", Kind: "ListenConfig.Listen"}: 1,
	{File: "internal/sandbox/broker/sock_other.go", Func: "listenUnixPrivate", Kind: "net.Listen"}:         1,
	{File: "internal/sandbox/broker/egress.go", Func: "StartEgressBroker", Kind: "http.Server.Serve"}:      1,

	// In-jail __jail-bridge: outbound TCP strictly inside --unshare-net + inbound serve.sock UDS (0600 + SO_PEERCRED same-UID).
	{File: "internal/sandbox/bwrap/bridge_linux.go", Func: "runJailBridge", Kind: "net.Listen"}:                     1,
	{File: "internal/sandbox/bwrap/bridge_linux.go", Func: "listenInboundUnixPrivate", Kind: "ListenConfig.Listen"}: 1,

	// Local wsd hook UDS (0700 dir, pre-bind fchmod 0600, SO_PEERCRED same-UID).
	{File: "internal/wsd/sock_unix.go", Func: "listenUnixPrivate", Kind: "ListenConfig.Listen"}: 1,
	{File: "internal/wsd/sock_other.go", Func: "listenUnixPrivate", Kind: "net.Listen"}:         1,

	// Managed local opencode serve spawns (256-bit OPENCODE_SERVER_PASSWORD via env, unauth-401 gate, kernel socket-inode + PID verification).
	{File: "internal/adapter/opencode/server.go", Func: "spawnAndWaitServerJailed", Kind: "opencode.serve"}: 1,
	{File: "internal/adapter/opencode/server.go", Func: "spawnAndWaitServer", Kind: "opencode.serve"}:       1,

	// Conformance replaymodel loopback TCP server (per-instance 256-bit random token checked with subtle.ConstantTimeCompare).
	{File: "internal/conformance/replaymodel/server.go", Func: "Start", Kind: "net.Listen"}:        1,
	{File: "internal/conformance/replaymodel/server.go", Func: "Start", Kind: "http.Server.Serve"}: 1,

	// Stateless read-only canary echo listeners solely during yoke conformance run --tier jail isolation probes.
	{File: "internal/conformance/jail/probes_net.go", Func: "startUnixEchoServer", Kind: "net.Listen"}:           1,
	{File: "internal/conformance/jail/probes_net.go", Func: "startUnixHTTPServer", Kind: "net.Listen"}:           1,
	{File: "internal/conformance/jail/probes_net.go", Func: "startUnixHTTPServer", Kind: "http.Server.Serve"}:    1,
	{File: "internal/conformance/jail/probes_net.go", Func: "runP06BrokerOnlyEgress", Kind: "net.Listen"}:        2,
	{File: "internal/conformance/jail/probes_net.go", Func: "runP06BrokerOnlyEgress", Kind: "net.ListenPacket"}:  1,
	{File: "internal/conformance/jail/probes_net.go", Func: "runP06BrokerOnlyEgress", Kind: "http.Server.Serve"}: 1,

	// AI-Lab per-user agy-runner UDS (0660, SO_PEERCRED allowlist of owner + lab-tools + yoke-gateway UIDs; tested in internal/agyrunner/server_test.go).
	{File: "cmd/agy-runner/main.go", Func: "main", Kind: "http.Server.Serve"}:                  1,
	{File: "internal/agyrunner/server.go", Func: "(*Server).Serve", Kind: "net.Listen"}:        1,
	{File: "internal/agyrunner/server.go", Func: "(*Server).Serve", Kind: "http.Server.Serve"}: 1,

	// AI-Lab multi-user yoke-gateway loopback listener (127.0.0.1:4001 behind webui-proxy, Argon2id auth, Origin + X-Yoke-CSRF; tested in internal/gateway/gateway_test.go).
	{File: "cmd/yoke-gateway/main.go", Func: "main", Kind: "http.Server.ListenAndServe"}: 1,
}

func scanGoSourceListeners(relSlash, src string) ([]detectedListener, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relSlash, src, 0)
	if err != nil {
		return nil, err
	}
	return scanASTListeners(fset, file, relSlash), nil
}

func scanGoFileListeners(fset *token.FileSet, path, relSlash string) ([]detectedListener, error) {
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, err
	}
	return scanASTListeners(fset, file, relSlash), nil
}

func scanASTListeners(fset *token.FileSet, file *ast.File, relSlash string) []detectedListener {
	pkgAliases := map[string]string{} // local alias -> canonical import path
	for _, imp := range file.Imports {
		impPath := strings.Trim(imp.Path.Value, `"`)
		alias := filepath.Base(impPath)
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		if alias != "_" && alias != "." {
			pkgAliases[alias] = impPath
		}
	}

	var hits []detectedListener
	record := func(funcName, kind string, pos token.Pos) {
		hits = append(hits, detectedListener{
			Key:  listenerSiteKey{File: relSlash, Func: funcName, Kind: kind},
			Line: fset.Position(pos).Line,
		})
	}

	inspectNode := func(funcName string, root ast.Node) {
		if root == nil {
			return
		}
		callForSel := map[*ast.SelectorExpr]*ast.CallExpr{}
		ast.Inspect(root, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				if sel, ok := unwrapParenExpr(node.Fun).(*ast.SelectorExpr); ok {
					callForSel[sel] = node
				}

			case *ast.SelectorExpr:
				call := callForSel[node]
				selName := node.Sel.Name
				if id, isIdent := node.X.(*ast.Ident); isIdent {
					if impPath, isPkg := pkgAliases[id.Name]; isPkg {
						switch impPath {
						case "net":
							switch selName {
							case "Listen", "ListenPacket", "ListenTCP", "ListenUDP", "ListenUnix":
								record(funcName, "net."+selName, node.Pos())
							}
						case "crypto/tls":
							if selName == "Listen" {
								record(funcName, "tls.Listen", node.Pos())
							}
						case "net/http":
							switch selName {
							case "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS":
								record(funcName, "http."+selName, node.Pos())
							}
						case "net/http/httptest":
							switch selName {
							case "NewServer", "NewTLSServer", "NewUnstartedServer":
								record(funcName, "httptest."+selName, node.Pos())
							}
						case "syscall":
							switch selName {
							case "Bind", "Listen":
								record(funcName, "syscall."+selName, node.Pos())
							}
						case "golang.org/x/sys/unix":
							switch selName {
							case "Bind", "Listen":
								record(funcName, "unix."+selName, node.Pos())
							}
						case "os/exec":
							if (selName == "Command" || selName == "CommandContext") && call != nil && argsLookLikeOpenCodeServe(call.Args) {
								record(funcName, "opencode.serve", node.Pos())
							}
						}
						return true
					}
				}

				// Method calls and method-value / method-expression indirection on receivers:
				// catches (*net.ListenConfig).Listen/ListenPacket and (*http.Server).ListenAndServe/ListenAndServeTLS/Serve/ServeTLS
				// whether invoked directly or assigned/passed as a function value.
				switch selName {
				case "Listen":
					record(funcName, "ListenConfig.Listen", node.Pos())
				case "ListenPacket":
					record(funcName, "ListenConfig.ListenPacket", node.Pos())
				case "ListenAndServe":
					record(funcName, "http.Server.ListenAndServe", node.Pos())
				case "ListenAndServeTLS":
					record(funcName, "http.Server.ListenAndServeTLS", node.Pos())
				case "Serve":
					if call == nil || len(call.Args) == 1 || isHTTPServerMethodExpr(node.X, pkgAliases) {
						record(funcName, "http.Server.Serve", node.Pos())
					}
				case "ServeTLS":
					if call == nil || len(call.Args) == 3 || isHTTPServerMethodExpr(node.X, pkgAliases) {
						record(funcName, "http.Server.ServeTLS", node.Pos())
					}
				}

			case *ast.CompositeLit:
				// Detect []string{..., "serve", ..., "--hostname"/"--port", ...} used to spawn opencode serve.
				if isStringSliceType(node.Type) && argsLookLikeOpenCodeServe(node.Elts) {
					record(funcName, "opencode.serve", node.Pos())
				}
			}
			return true
		})
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			inspectNode(formatFuncName(d), d.Body)
		case *ast.GenDecl:
			inspectNode("<package-init>", d)
		}
	}
	return hits
}

func unwrapParenExpr(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

func isHTTPServerMethodExpr(e ast.Expr, pkgAliases map[string]string) bool {
	e = unwrapParenExpr(e)
	if star, ok := e.(*ast.StarExpr); ok {
		e = unwrapParenExpr(star.X)
	}
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Server" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return pkgAliases[id.Name] == "net/http"
}

func formatFuncName(d *ast.FuncDecl) string {
	if d == nil || d.Name == nil {
		return "<anonymous>"
	}
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	return fmt.Sprintf("(%s).%s", formatExprType(d.Recv.List[0].Type), d.Name.Name)
}

func formatExprType(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return "*" + formatExprType(t.X)
	case *ast.IndexExpr:
		return formatExprType(t.X)
	case *ast.IndexListExpr:
		return formatExprType(t.X)
	default:
		return "?"
	}
}

func isStringSliceType(e ast.Expr) bool {
	at, ok := e.(*ast.ArrayType)
	if !ok || at.Len != nil {
		return false
	}
	id, ok := at.Elt.(*ast.Ident)
	return ok && id.Name == "string"
}

func argsLookLikeOpenCodeServe(exprs []ast.Expr) bool {
	hasServe := false
	hasHostOrPort := false
	for _, ex := range exprs {
		lit, ok := ex.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			continue
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			continue
		}
		switch val {
		case "serve":
			hasServe = true
		case "--hostname", "--port":
			hasHostOrPort = true
		}
	}
	return hasServe && hasHostOrPort
}

func auditListenerInventory(found map[listenerSiteKey][]int, allowlist map[listenerSiteKey]int) (unexpected, countMismatches, stale []string) {
	for k, lines := range found {
		want, ok := allowlist[k]
		if !ok {
			unexpected = append(unexpected, fmt.Sprintf("%s (lines %v)", k.String(), lines))
			continue
		}
		if len(lines) != want {
			countMismatches = append(countMismatches, fmt.Sprintf("%s (got %d calls at lines %v, want %d)", k.String(), len(lines), lines, want))
		}
	}
	for k, want := range allowlist {
		if _, ok := found[k]; !ok && want > 0 {
			stale = append(stale, fmt.Sprintf("%s (expected %d)", k.String(), want))
		}
	}
	sort.Strings(unexpected)
	sort.Strings(countMismatches)
	sort.Strings(stale)
	return unexpected, countMismatches, stale
}

func isExcludedTestFixtureDir(relSlash string) bool {
	return relSlash == "internal/testutil" ||
		strings.HasPrefix(relSlash, "internal/testutil/") ||
		relSlash == "drivers/arp/internal/testfake" ||
		strings.HasPrefix(relSlash, "drivers/arp/internal/testfake/")
}

func TestProductionListenerInventory(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	found := make(map[listenerSiteKey][]int)
	fset := token.NewFileSet()

	for _, top := range []string{"cmd", "internal", "pkg", "drivers"} {
		root := filepath.Join(repoRoot, top)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, rerr := filepath.Rel(repoRoot, path)
			if rerr != nil {
				return rerr
			}
			relSlash := filepath.ToSlash(rel)
			if d.IsDir() {
				if isExcludedTestFixtureDir(relSlash) {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			hits, serr := scanGoFileListeners(fset, path, relSlash)
			if serr != nil {
				return serr
			}
			for _, h := range hits {
				found[h.Key] = append(found[h.Key], h.Line)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}

	unexpected, countMismatches, stale := auditListenerInventory(found, auditedProductionListeners)
	if len(unexpected) > 0 {
		t.Fatalf("un-audited production network listener(s) detected — harden for shared multi-user hosts, add auth/peercred tests, and update auditedProductionListeners + docs/security.md:\n  %s",
			strings.Join(unexpected, "\n  "))
	}
	if len(countMismatches) > 0 {
		t.Fatalf("production listener call count mismatch(es) detected — every listener call site must be individually audited:\n  %s",
			strings.Join(countMismatches, "\n  "))
	}
	if len(stale) > 0 {
		t.Fatalf("auditedProductionListeners contains stale entry(s) with no listener calls:\n  %s",
			strings.Join(stale, "\n  "))
	}
}

func TestProductionListenerAuditDetectsAllMissedKinds(t *testing.T) {
	cases := []struct {
		name     string
		relPath  string
		src      string
		wantKind string
		wantFunc string
	}{
		{
			name:    "ListenConfig_var_Listen",
			relPath: "internal/foo/lc.go",
			src: `package foo
import ("context"; "net")
func start() { var lc net.ListenConfig; _, _ = lc.Listen(context.Background(), "tcp", "127.0.0.1:0") }`,
			wantKind: "ListenConfig.Listen",
			wantFunc: "start",
		},
		{
			name:    "ListenConfig_inline_ListenPacket",
			relPath: "internal/foo/lcp.go",
			src: `package foo
import ("context"; "net")
func start() { _, _ = (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0") }`,
			wantKind: "ListenConfig.ListenPacket",
			wantFunc: "start",
		},
		{
			name:    "tls_Listen",
			relPath: "internal/foo/tls.go",
			src: `package foo
import "crypto/tls"
func start() { _, _ = tls.Listen("tcp", "127.0.0.1:0", nil) }`,
			wantKind: "tls.Listen",
			wantFunc: "start",
		},
		{
			name:    "http_Server_ListenAndServe",
			relPath: "internal/foo/httpsrv.go",
			src: `package foo
import "net/http"
func start() { srv := &http.Server{Addr: "127.0.0.1:0"}; _ = srv.ListenAndServe() }`,
			wantKind: "http.Server.ListenAndServe",
			wantFunc: "start",
		},
		{
			name:    "http_Server_ListenAndServeTLS",
			relPath: "internal/foo/httpsrvtls.go",
			src: `package foo
import "net/http"
func start() { _ = (&http.Server{}).ListenAndServeTLS("c", "k") }`,
			wantKind: "http.Server.ListenAndServeTLS",
			wantFunc: "start",
		},
		{
			name:    "syscall_Bind_and_Listen",
			relPath: "internal/foo/rawsock.go",
			src: `package foo
import "syscall"
func start(fd int, sa syscall.Sockaddr) { _ = syscall.Bind(fd, sa); _ = syscall.Listen(fd, 16) }`,
			wantKind: "syscall.Bind",
			wantFunc: "start",
		},
		{
			name:    "unix_Bind_and_Listen",
			relPath: "internal/foo/unixsock.go",
			src: `package foo
import "golang.org/x/sys/unix"
func start(fd int, sa unix.Sockaddr) { _ = unix.Bind(fd, sa); _ = unix.Listen(fd, 16) }`,
			wantKind: "unix.Listen",
			wantFunc: "start",
		},
		{
			name:    "drivers_listener",
			relPath: "drivers/custom/server.go",
			src: `package custom
import "net"
func serve() { _, _ = net.Listen("tcp", "127.0.0.1:0") }`,
			wantKind: "net.Listen",
			wantFunc: "serve",
		},
		{
			name:    "opencode_serve_spawn",
			relPath: "internal/foo/spawn.go",
			src: `package foo
import "os/exec"
func start() { _ = exec.Command("opencode", "serve", "--hostname", "127.0.0.1", "--port", "0") }`,
			wantKind: "opencode.serve",
			wantFunc: "start",
		},
		{
			name:    "func_value_pkg_var_net_Listen",
			relPath: "internal/foo/indirection.go",
			src: `package foo
import "net"
var f = net.Listen`,
			wantKind: "net.Listen",
			wantFunc: "<package-init>",
		},
		{
			name:    "func_value_local_tls_Listen",
			relPath: "internal/foo/tls_indirection.go",
			src: `package foo
import "crypto/tls"
func start() { fn := tls.Listen; _, _ = fn("tcp", "127.0.0.1:0", nil) }`,
			wantKind: "tls.Listen",
			wantFunc: "start",
		},
		{
			name:    "func_value_arg_net_Listen",
			relPath: "internal/foo/arg_indirection.go",
			src: `package foo
import "net"
func invoke(fn func(string, string) (net.Listener, error)) { _, _ = fn("tcp", "127.0.0.1:0") }
func start() { invoke(net.Listen) }`,
			wantKind: "net.Listen",
			wantFunc: "start",
		},
		{
			name:    "method_value_ListenConfig_Listen",
			relPath: "internal/foo/lc_indirection.go",
			src: `package foo
import ("context"; "net")
func start() { lc := &net.ListenConfig{}; fn := lc.Listen; _, _ = fn(context.Background(), "tcp", "127.0.0.1:0") }`,
			wantKind: "ListenConfig.Listen",
			wantFunc: "start",
		},
		{
			name:    "method_expr_ListenConfig_Listen",
			relPath: "internal/foo/lc_mexpr.go",
			src: `package foo
import "net"
var fn = (*net.ListenConfig).Listen`,
			wantKind: "ListenConfig.Listen",
			wantFunc: "<package-init>",
		},
		{
			name:    "http_Serve",
			relPath: "internal/foo/http_serve.go",
			src: `package foo
import ("net"; "net/http")
func start(ln net.Listener, h http.Handler) { _ = http.Serve(ln, h) }`,
			wantKind: "http.Serve",
			wantFunc: "start",
		},
		{
			name:    "http_ServeTLS",
			relPath: "internal/foo/http_servetls.go",
			src: `package foo
import ("net"; "net/http")
func start(ln net.Listener, h http.Handler) { _ = http.ServeTLS(ln, h, "c", "k") }`,
			wantKind: "http.ServeTLS",
			wantFunc: "start",
		},
		{
			name:    "http_Server_Serve",
			relPath: "internal/foo/httpsrv_serve.go",
			src: `package foo
import ("net"; "net/http")
func start(ln net.Listener) { srv := &http.Server{}; _ = srv.Serve(ln) }`,
			wantKind: "http.Server.Serve",
			wantFunc: "start",
		},
		{
			name:    "http_Server_ServeTLS",
			relPath: "internal/foo/httpsrv_servetls.go",
			src: `package foo
import ("net"; "net/http")
func start(ln net.Listener) { _ = (&http.Server{}).ServeTLS(ln, "c", "k") }`,
			wantKind: "http.Server.ServeTLS",
			wantFunc: "start",
		},
		{
			name:    "http_Server_Serve_method_value",
			relPath: "internal/foo/httpsrv_serve_val.go",
			src: `package foo
import ("net"; "net/http")
func start(ln net.Listener) { srv := &http.Server{}; fn := srv.Serve; _ = fn(ln) }`,
			wantKind: "http.Server.Serve",
			wantFunc: "start",
		},
		{
			name:    "http_Server_Serve_method_expr_call",
			relPath: "internal/foo/httpsrv_serve_mexpr.go",
			src: `package foo
import ("net"; "net/http")
func start(srv *http.Server, ln net.Listener) { _ = (*http.Server).Serve(srv, ln) }`,
			wantKind: "http.Server.Serve",
			wantFunc: "start",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits, err := scanGoSourceListeners(tc.relPath, tc.src)
			if err != nil {
				t.Fatalf("scanGoSourceListeners: %v", err)
			}
			found := make(map[listenerSiteKey][]int)
			for _, h := range hits {
				found[h.Key] = append(found[h.Key], h.Line)
			}
			wantKey := listenerSiteKey{File: tc.relPath, Func: tc.wantFunc, Kind: tc.wantKind}
			if len(found[wantKey]) == 0 {
				t.Fatalf("expected detector to find %s, got %+v", wantKey, found)
			}
			unexpected, _, _ := auditListenerInventory(found, auditedProductionListeners)
			if len(unexpected) == 0 {
				t.Fatalf("expected auditListenerInventory to flag %s as unexpected", wantKey)
			}
		})
	}

	// Verify extra listener inside an ALREADY-listed file fails BOTH:
	// (a) when added in a new function of internal/web/web.go, AND
	// (b) when added as a second call inside the ALREADY-listed (*Server).Start function!
	t.Run("extra_listener_in_already_listed_file_and_func", func(t *testing.T) {
		src := `package web
import "net"
type Server struct{}
func (s *Server) Start() {
	_, _ = net.Listen("tcp", "127.0.0.1:0")
	_, _ = net.Listen("tcp", "127.0.0.1:0")
}
func (s *Server) StartDebug() {
	_, _ = net.Listen("tcp", "127.0.0.1:0")
}`
		hits, err := scanGoSourceListeners("internal/web/web.go", src)
		if err != nil {
			t.Fatalf("scanGoSourceListeners: %v", err)
		}
		found := make(map[listenerSiteKey][]int)
		for _, h := range hits {
			found[h.Key] = append(found[h.Key], h.Line)
		}
		unexpected, countMismatches, _ := auditListenerInventory(found, auditedProductionListeners)
		if len(unexpected) != 1 || !strings.Contains(unexpected[0], "(*Server).StartDebug") {
			t.Fatalf("expected StartDebug flagged as unexpected, got %v", unexpected)
		}
		if len(countMismatches) != 1 || !strings.Contains(countMismatches[0], "(*Server).Start") {
			t.Fatalf("expected second net.Listen in (*Server).Start flagged as count mismatch, got %v", countMismatches)
		}
	})

	// Verify non-HTTP multi-argument stdio RPC Serve calls (e.g. srv.Serve(ctx, in, out)) are not falsely flagged.
	t.Run("non_http_stdio_serve_not_flagged", func(t *testing.T) {
		src := `package rpc
import ("context"; "io")
type RPCServer struct{}
func (s *RPCServer) Serve(ctx context.Context, in io.Reader, out io.Writer) error { return nil }
func run(s *RPCServer, in io.Reader, out io.Writer) { _ = s.Serve(context.Background(), in, out) }`
		hits, err := scanGoSourceListeners("internal/foo/rpc.go", src)
		if err != nil {
			t.Fatalf("scanGoSourceListeners: %v", err)
		}
		if len(hits) != 0 {
			t.Fatalf("expected 0 listener hits for multi-arg stdio RPC Serve, got %+v", hits)
		}
	})
}
