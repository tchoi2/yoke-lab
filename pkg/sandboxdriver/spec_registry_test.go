package sandboxdriver_test

import (
	"bufio"
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

func parseProtocolConstants(t *testing.T, path string) (methods map[string]string, notifs map[string]string, errCodes map[string]int) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	methods = make(map[string]string)
	notifs = make(map[string]string)
	errCodes = make(map[string]int)

	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, ident := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				name := ident.Name
				switch {
				case strings.HasPrefix(name, "Method"):
					val, ok := evalStringLit(vs.Values[i])
					if !ok {
						t.Fatalf("constant %s is not a string literal", name)
					}
					methods[name] = val
				case strings.HasPrefix(name, "Notify"):
					val, ok := evalStringLit(vs.Values[i])
					if !ok {
						t.Fatalf("constant %s is not a string literal", name)
					}
					notifs[name] = val
				case strings.HasPrefix(name, "ErrCode"):
					val, ok := evalIntLit(vs.Values[i])
					if !ok {
						t.Fatalf("constant %s is not an integer literal", name)
					}
					errCodes[name] = val
				}
			}
		}
	}
	return methods, notifs, errCodes
}

func evalStringLit(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return s, true
}

func evalIntLit(expr ast.Expr) (int, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.INT {
			return 0, false
		}
		v, err := strconv.Atoi(e.Value)
		return v, err == nil
	case *ast.UnaryExpr:
		v, ok := evalIntLit(e.X)
		if !ok {
			return 0, false
		}
		if e.Op == token.SUB {
			return -v, true
		}
		if e.Op == token.ADD {
			return v, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func capabilityJSONKeys() map[string]bool {
	keys := make(map[string]bool)
	rt := reflect.TypeOf(sandboxdriver.Capabilities{})
	for i := 0; i < rt.NumField(); i++ {
		tag := rt.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if name != "" {
			keys[name] = true
		}
	}
	return keys
}

func isValidDirection(d sandboxdriver.Direction) bool {
	return d == sandboxdriver.DirectionClientToServer || d == sandboxdriver.DirectionServerToClient
}

func TestProtocolRegistryCoversProtocolConstants(t *testing.T) {
	astMethods, astNotifs, astErrCodes := parseProtocolConstants(t, "protocol.go")
	if len(astMethods) == 0 || len(astNotifs) == 0 || len(astErrCodes) == 0 {
		t.Fatalf("unexpected empty constant set from protocol.go: methods=%d notifs=%d errCodes=%d",
			len(astMethods), len(astNotifs), len(astErrCodes))
	}

	capKeys := capabilityJSONKeys()

	// 1. Validate error registry against ErrCode* constants.
	errors := sandboxdriver.ProtocolErrors()
	errByCode := make(map[int]sandboxdriver.ErrorSpec, len(errors))
	errByName := make(map[string]sandboxdriver.ErrorSpec, len(errors))
	for _, e := range errors {
		if e.Name == "" {
			t.Errorf("error spec for code %d has empty Name", e.Code)
		}
		if strings.TrimSpace(e.Summary) == "" {
			t.Errorf("error spec %q (%d) has empty Summary", e.Name, e.Code)
		}
		if prev, dup := errByCode[e.Code]; dup {
			t.Errorf("duplicate error code %d in ProtocolErrors (%q and %q)", e.Code, prev.Name, e.Name)
		}
		if prev, dup := errByName[e.Name]; dup {
			t.Errorf("duplicate error name %q in ProtocolErrors (%d and %d)", e.Name, prev.Code, e.Code)
		}
		errByCode[e.Code] = e
		errByName[e.Name] = e
	}

	astErrCodeSet := make(map[int]string, len(astErrCodes))
	for constName, code := range astErrCodes {
		astErrCodeSet[code] = constName
		if _, ok := errByCode[code]; !ok {
			t.Errorf("protocol.go constant %s (%d) is missing from ProtocolErrors()", constName, code)
		}
	}
	for code, spec := range errByCode {
		if _, ok := astErrCodeSet[code]; !ok {
			t.Errorf("ProtocolErrors() contains stale/unknown code %d (%q) not declared in protocol.go", code, spec.Name)
		}
	}

	// 2. Validate method registry against Method* constants.
	methods := sandboxdriver.ProtocolMethods()
	methodByName := make(map[string]sandboxdriver.MethodSpec, len(methods))
	for _, m := range methods {
		if m.Name == "" {
			t.Errorf("method spec has empty Name")
		}
		if _, dup := methodByName[m.Name]; dup {
			t.Errorf("duplicate method %q in ProtocolMethods()", m.Name)
		}
		methodByName[m.Name] = m

		if !isValidDirection(m.Direction) {
			t.Errorf("method %q has invalid direction %q", m.Name, m.Direction)
		}
		if strings.TrimSpace(m.Summary) == "" {
			t.Errorf("method %q has empty Summary", m.Name)
		}
		if m.ParamsType == nil || reflect.TypeOf(m.ParamsType).Kind() != reflect.Struct {
			t.Errorf("method %q must have non-nil struct ParamsType, got %T", m.Name, m.ParamsType)
		}
		if m.ResultType == nil || reflect.TypeOf(m.ResultType).Kind() != reflect.Struct {
			t.Errorf("method %q must have non-nil struct ResultType, got %T", m.Name, m.ResultType)
		}
		if m.Capability != "" && !capKeys[m.Capability] {
			t.Errorf("method %q references unknown capability %q", m.Name, m.Capability)
		}
		for _, errName := range m.Errors {
			if _, ok := errByName[errName]; !ok {
				t.Errorf("method %q references unknown error name %q", m.Name, errName)
			}
		}
	}

	astMethodValSet := make(map[string]string, len(astMethods))
	for constName, val := range astMethods {
		astMethodValSet[val] = constName
		if _, ok := methodByName[val]; !ok {
			t.Errorf("protocol.go constant %s (%q) is missing from ProtocolMethods()", constName, val)
		}
	}
	for name := range methodByName {
		if _, ok := astMethodValSet[name]; !ok {
			t.Errorf("ProtocolMethods() contains stale/unknown method %q not declared in protocol.go", name)
		}
	}

	// 3. Validate notification registry against Notify* constants.
	notifs := sandboxdriver.ProtocolNotifications()
	notifByName := make(map[string]sandboxdriver.NotificationSpec, len(notifs))
	for _, n := range notifs {
		if n.Name == "" {
			t.Errorf("notification spec has empty Name")
		}
		if _, dup := notifByName[n.Name]; dup {
			t.Errorf("duplicate notification %q in ProtocolNotifications()", n.Name)
		}
		notifByName[n.Name] = n

		if !isValidDirection(n.Direction) {
			t.Errorf("notification %q has invalid direction %q", n.Name, n.Direction)
		}
		if strings.TrimSpace(n.Summary) == "" {
			t.Errorf("notification %q has empty Summary", n.Name)
		}
		if n.PayloadType == nil || reflect.TypeOf(n.PayloadType).Kind() != reflect.Struct {
			t.Errorf("notification %q must have non-nil struct PayloadType, got %T", n.Name, n.PayloadType)
		}
		if n.Capability != "" && !capKeys[n.Capability] {
			t.Errorf("notification %q references unknown capability %q", n.Name, n.Capability)
		}
	}

	astNotifValSet := make(map[string]string, len(astNotifs))
	for constName, val := range astNotifs {
		astNotifValSet[val] = constName
		if _, ok := notifByName[val]; !ok {
			t.Errorf("protocol.go constant %s (%q) is missing from ProtocolNotifications()", constName, val)
		}
	}
	for name := range notifByName {
		if _, ok := astNotifValSet[name]; !ok {
			t.Errorf("ProtocolNotifications() contains stale/unknown notification %q not declared in protocol.go", name)
		}
	}
}

type fullDispatchStubHandler struct {
	mu     sync.Mutex
	called map[string]int
}

func newFullDispatchStubHandler() *fullDispatchStubHandler {
	return &fullDispatchStubHandler{called: make(map[string]int)}
}

func (h *fullDispatchStubHandler) record(method string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.called[method]++
}

func (h *fullDispatchStubHandler) count(method string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.called[method]
}

func (h *fullDispatchStubHandler) Handshake(_ context.Context, _ sandboxdriver.HandshakeReq) (sandboxdriver.HandshakeResp, error) {
	h.record(sandboxdriver.MethodDriverHandshake)
	return sandboxdriver.HandshakeResp{
		ProtocolVersion: sandboxdriver.ProtocolVersion,
		Name:            "dispatch-stub",
		DriverVersion:   "0.1.0",
		IsolationLevels: []string{"I3"},
		Capabilities: sandboxdriver.Capabilities{
			Exec:                      true,
			Upload:                    true,
			Download:                  true,
			Manifest:                  true,
			SandboxList:               true,
			PTY:                       true,
			ProcSpawn:                 true,
			SuspendResume:             true,
			PushState:                 true,
			StreamResume:              true,
			NamedEgressProfiles:       true,
			PathPolicy:                sandboxdriver.PathPolicyEnforced,
			GitWorkspace:              sandboxdriver.BoolPtr(true),
			EgressCredentialInjection: true,
			SleepTiers:                fullSleepCap(),
		},
		KeepaliveIntervalSec: 60,
	}, nil
}

func (h *fullDispatchStubHandler) CreateSandbox(_ context.Context, _ sandboxdriver.CreateSandboxReq, _ sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	h.record(sandboxdriver.MethodSandboxCreate)
	return sandboxdriver.CreateSandboxResp{SandboxID: "sb-1", RealizedIsolation: "I3", State: sandboxdriver.StateRunning}, nil
}

func (h *fullDispatchStubHandler) SandboxStatus(_ context.Context, _ sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
	h.record(sandboxdriver.MethodSandboxStatus)
	return sandboxdriver.StatusSandboxResp{SandboxID: "sb-1", State: sandboxdriver.StateRunning, ObservedAt: time.Now().UTC()}, nil
}

func (h *fullDispatchStubHandler) DestroySandbox(_ context.Context, _ sandboxdriver.DestroySandboxReq) (sandboxdriver.DestroySandboxResp, error) {
	h.record(sandboxdriver.MethodSandboxDestroy)
	return sandboxdriver.DestroySandboxResp{SandboxID: "sb-1", Destroyed: true}, nil
}

func (h *fullDispatchStubHandler) ListSandboxes(_ context.Context, _ sandboxdriver.ListSandboxesReq) (sandboxdriver.ListSandboxesResp, error) {
	h.record(sandboxdriver.MethodSandboxList)
	return sandboxdriver.ListSandboxesResp{}, nil
}

func (h *fullDispatchStubHandler) SuspendSandbox(_ context.Context, _ sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	h.record(sandboxdriver.MethodSandboxSuspend)
	return sandboxdriver.SuspendSandboxResp{SandboxID: "sb-1", State: sandboxdriver.StateSuspended}, nil
}

func (h *fullDispatchStubHandler) ResumeSandbox(_ context.Context, _ sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
	h.record(sandboxdriver.MethodSandboxResume)
	return sandboxdriver.ResumeSandboxResp{SandboxID: "sb-1", State: sandboxdriver.StateRunning}, nil
}

func (h *fullDispatchStubHandler) ExecRun(_ context.Context, _ sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) {
	h.record(sandboxdriver.MethodExecRun)
	return sandboxdriver.ExecRunResp{ExitCode: 0}, nil
}

func (h *fullDispatchStubHandler) FSRead(_ context.Context, _ sandboxdriver.FSReadReq) (sandboxdriver.FSReadResp, error) {
	h.record(sandboxdriver.MethodFSRead)
	return sandboxdriver.FSReadResp{}, nil
}

func (h *fullDispatchStubHandler) FSWrite(_ context.Context, _ sandboxdriver.FSWriteReq) (sandboxdriver.FSWriteResp, error) {
	h.record(sandboxdriver.MethodFSWrite)
	return sandboxdriver.FSWriteResp{}, nil
}

func (h *fullDispatchStubHandler) FSEdit(_ context.Context, _ sandboxdriver.FSEditReq) (sandboxdriver.FSEditResp, error) {
	h.record(sandboxdriver.MethodFSEdit)
	return sandboxdriver.FSEditResp{}, nil
}

func (h *fullDispatchStubHandler) FSUpload(_ context.Context, _ sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error) {
	h.record(sandboxdriver.MethodFSUpload)
	return sandboxdriver.FSUploadResp{}, nil
}

func (h *fullDispatchStubHandler) FSDownload(_ context.Context, _ sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	h.record(sandboxdriver.MethodFSDownload)
	return sandboxdriver.FSDownloadResp{}, nil
}

func (h *fullDispatchStubHandler) FSManifest(_ context.Context, _ sandboxdriver.FSManifestReq) (sandboxdriver.FSManifestResp, error) {
	h.record(sandboxdriver.MethodFSManifest)
	return sandboxdriver.FSManifestResp{}, nil
}

func (h *fullDispatchStubHandler) PTYOpen(_ context.Context, _ sandboxdriver.PTYOpenReq, _ sandboxdriver.Notifier) (sandboxdriver.PTYOpenResp, error) {
	h.record(sandboxdriver.MethodPTYOpen)
	return sandboxdriver.PTYOpenResp{PTYID: "pty-1", StreamID: "stream-1"}, nil
}

func (h *fullDispatchStubHandler) PTYWrite(_ context.Context, _ sandboxdriver.PTYWriteReq) (sandboxdriver.PTYWriteResp, error) {
	h.record(sandboxdriver.MethodPTYWrite)
	return sandboxdriver.PTYWriteResp{}, nil
}

func (h *fullDispatchStubHandler) PTYResize(_ context.Context, _ sandboxdriver.PTYResizeReq) (sandboxdriver.PTYResizeResp, error) {
	h.record(sandboxdriver.MethodPTYResize)
	return sandboxdriver.PTYResizeResp{}, nil
}

func (h *fullDispatchStubHandler) PTYClose(_ context.Context, _ sandboxdriver.PTYCloseReq) (sandboxdriver.PTYCloseResp, error) {
	h.record(sandboxdriver.MethodPTYClose)
	return sandboxdriver.PTYCloseResp{}, nil
}

func (h *fullDispatchStubHandler) ProcSpawn(_ context.Context, _ sandboxdriver.ProcSpawnReq, _ sandboxdriver.ProcNotifier) (sandboxdriver.ProcSpawnResp, error) {
	h.record(sandboxdriver.MethodProcSpawn)
	return sandboxdriver.ProcSpawnResp{ProcID: "proc-1"}, nil
}

func (h *fullDispatchStubHandler) ProcWrite(_ context.Context, _ sandboxdriver.ProcWriteReq) (sandboxdriver.ProcWriteResp, error) {
	h.record(sandboxdriver.MethodProcWrite)
	return sandboxdriver.ProcWriteResp{}, nil
}

func (h *fullDispatchStubHandler) ProcCloseStdin(_ context.Context, _ sandboxdriver.ProcCloseStdinReq) (sandboxdriver.ProcCloseStdinResp, error) {
	h.record(sandboxdriver.MethodProcCloseStdin)
	return sandboxdriver.ProcCloseStdinResp{}, nil
}

func (h *fullDispatchStubHandler) ProcKill(_ context.Context, _ sandboxdriver.ProcKillReq) (sandboxdriver.ProcKillResp, error) {
	h.record(sandboxdriver.MethodProcKill)
	return sandboxdriver.ProcKillResp{}, nil
}

func (h *fullDispatchStubHandler) ProcCredit(_ context.Context, _ sandboxdriver.ProcCreditReq) (sandboxdriver.ProcCreditResp, error) {
	h.record(sandboxdriver.MethodProcCredit)
	return sandboxdriver.ProcCreditResp{}, nil
}

func (h *fullDispatchStubHandler) Keepalive(_ context.Context, req sandboxdriver.KeepaliveReq) (sandboxdriver.KeepaliveResp, error) {
	h.record(sandboxdriver.MethodStreamKeepalive)
	return sandboxdriver.KeepaliveResp{Seq: req.Seq, ReceivedAt: time.Now().UTC()}, nil
}

func (h *fullDispatchStubHandler) StreamAttach(_ context.Context, req sandboxdriver.StreamAttachReq, _ sandboxdriver.Notifier) (sandboxdriver.StreamAttachResp, error) {
	h.record(sandboxdriver.MethodStreamAttach)
	return sandboxdriver.StreamAttachResp{SandboxID: req.SandboxID, StreamID: req.StreamID}, nil
}

func (h *fullDispatchStubHandler) Close() error {
	return nil
}

var (
	_ sandboxdriver.Handler             = (*fullDispatchStubHandler)(nil)
	_ sandboxdriver.StreamResumeHandler = (*fullDispatchStubHandler)(nil)
	_ sandboxdriver.ManifestHandler     = (*fullDispatchStubHandler)(nil)
	_ sandboxdriver.SandboxListHandler  = (*fullDispatchStubHandler)(nil)
	_ sandboxdriver.ProcSpawnHandler    = (*fullDispatchStubHandler)(nil)
)

func TestServerDispatchesAllRegistryClientMethods(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	h := newFullDispatchStubHandler()
	srv := sandboxdriver.NewServer(h)
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), inR, outW)
		_ = outW.Close()
	}()

	fw := sandboxdriver.NewFrameWriter(inW, 0)
	br := bufio.NewReader(outR)

	callOne := func(id int64, method string, params any) sandboxdriver.WireMessage {
		t.Helper()
		if err := fw.WriteRequest(id, method, params); err != nil {
			t.Fatalf("write request %s: %v", method, err)
		}
		line, err := br.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read response %s: %v", method, err)
		}
		var msg sandboxdriver.WireMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			t.Fatalf("unmarshal response %s: %v", method, err)
		}
		return msg
	}

	// Ensure handshake runs first so capability-gated methods (like stream.attach)
	// also execute through to the handler.
	methods := sandboxdriver.ProtocolMethods()
	ordered := make([]sandboxdriver.MethodSpec, 0, len(methods))
	for _, m := range methods {
		if m.Direction != sandboxdriver.DirectionClientToServer {
			continue
		}
		if m.Name == sandboxdriver.MethodDriverHandshake {
			ordered = append([]sandboxdriver.MethodSpec{m}, ordered...)
		} else {
			ordered = append(ordered, m)
		}
	}
	if len(ordered) == 0 {
		t.Fatal("ProtocolMethods() returned no client-to-server methods")
	}

	var reqID int64 = 1
	for _, m := range ordered {
		msg := callOne(reqID, m.Name, m.ParamsType)
		reqID++
		if msg.Error != nil {
			if msg.Error.Code == sandboxdriver.ErrCodeMethodNotFound {
				t.Errorf("server returned ErrCodeMethodNotFound (-32601) for registry method %q", m.Name)
			} else {
				t.Errorf("server returned unexpected RPC error for registry method %q: %+v", m.Name, msg.Error)
			}
		}
		if got := h.count(m.Name); got != 1 {
			t.Errorf("handler call count for %q = %d, want 1", m.Name, got)
		}
	}

	// Sanity check: confirm an unknown method actually hits ErrCodeMethodNotFound.
	unknown := callOne(reqID, "nonexistent.method", map[string]any{})
	if unknown.Error == nil || unknown.Error.Code != sandboxdriver.ErrCodeMethodNotFound {
		t.Errorf("expected ErrCodeMethodNotFound (-32601) for unknown method, got %+v", unknown)
	}

	_ = inW.Close()
	if err := <-srvDone; err != nil {
		t.Fatalf("Server.Serve returned error: %v", err)
	}
}

func TestCommittedOpenRPCSpecMatchesRegistry(t *testing.T) {
	raw, err := os.ReadFile("openrpc.json")
	if err != nil {
		t.Fatalf("read committed openrpc.json: %v", err)
	}
	var doc struct {
		OpenRPC string `json:"openrpc"`
		Info    struct {
			Version string `json:"version"`
		} `json:"info"`
		Methods []struct {
			Name string `json:"name"`
		} `json:"methods"`
		XNotifications []struct {
			Name string `json:"name"`
		} `json:"x-notifications"`
		Components struct {
			Errors map[string]struct {
				Code int `json:"code"`
			} `json:"errors"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal openrpc.json: %v", err)
	}

	if doc.OpenRPC != "1.3.2" {
		t.Errorf("openrpc = %q, want 1.3.2", doc.OpenRPC)
	}
	if doc.Info.Version != sandboxdriver.ProtocolVersion {
		t.Errorf("info.version = %q, want %q", doc.Info.Version, sandboxdriver.ProtocolVersion)
	}

	methodSet := make(map[string]bool, len(doc.Methods))
	for _, m := range doc.Methods {
		methodSet[m.Name] = true
	}
	for _, m := range sandboxdriver.ProtocolMethods() {
		if !methodSet[m.Name] {
			t.Errorf("openrpc.json missing method %q", m.Name)
		}
	}

	notifSet := make(map[string]bool, len(doc.XNotifications))
	for _, n := range doc.XNotifications {
		notifSet[n.Name] = true
	}
	for _, n := range sandboxdriver.ProtocolNotifications() {
		if !notifSet[n.Name] {
			t.Errorf("openrpc.json missing x-notification %q", n.Name)
		}
	}

	errByName := make(map[string]int, len(doc.Components.Errors))
	for name, e := range doc.Components.Errors {
		errByName[name] = e.Code
	}
	for _, e := range sandboxdriver.ProtocolErrors() {
		gotCode, ok := errByName[e.Name]
		if !ok {
			t.Errorf("openrpc.json missing components.errors.%s", e.Name)
		} else if gotCode != e.Code {
			t.Errorf("openrpc.json components.errors.%s code = %d, want %d", e.Name, gotCode, e.Code)
		}
	}
}
