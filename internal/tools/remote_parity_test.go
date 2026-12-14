package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/store"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

type stubFile struct {
	data []byte
	mode uint32
}

type stubWorkspaceExecutor struct {
	mu         sync.Mutex
	files      map[string]stubFile
	readCalls  int
	writeCalls int
	editCalls  int
	execCalls  int
	lastExec   executor.ExecReq
	readErr    error
	execFn     func(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error)
}

func newStubExecutor() *stubWorkspaceExecutor {
	return &stubWorkspaceExecutor{
		files: make(map[string]stubFile),
	}
}

func (s *stubWorkspaceExecutor) totalCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readCalls + s.writeCalls + s.editCalls + s.execCalls
}

func (s *stubWorkspaceExecutor) setFile(path string, data []byte, mode uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mode == 0 {
		mode = 0o644
	}
	s.files[path] = stubFile{data: append([]byte(nil), data...), mode: mode}
}

func (s *stubWorkspaceExecutor) getFile(path string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[path]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), f.data...), true
}

func (s *stubWorkspaceExecutor) Read(_ context.Context, req executor.ReadReq) (executor.ReadResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readCalls++
	if s.readErr != nil {
		return executor.ReadResp{}, s.readErr
	}
	f, ok := s.files[req.Path]
	if !ok {
		return executor.ReadResp{}, fmt.Errorf("%w: %s", sandboxdriver.ErrNotFound, req.Path)
	}
	data := f.data
	truncated := false
	if req.Offset > 0 && req.Offset < int64(len(data)) {
		data = data[req.Offset:]
	} else if req.Offset >= int64(len(data)) {
		data = nil
	}
	if req.Limit > 0 && int64(len(data)) > req.Limit {
		data = data[:req.Limit]
		truncated = true
	}
	return executor.ReadResp{
		Data:      append([]byte(nil), data...),
		Size:      int64(len(f.data)),
		Truncated: truncated,
		Mode:      f.mode,
	}, nil
}

func (s *stubWorkspaceExecutor) Write(_ context.Context, req executor.WriteReq) (executor.WriteResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeCalls++
	mode := req.Mode
	if mode == 0 {
		mode = 0o644
	}
	s.files[req.Path] = stubFile{data: append([]byte(nil), req.Data...), mode: mode}
	sum := sha256.Sum256(req.Data)
	return executor.WriteResp{
		BytesWritten: int64(len(req.Data)),
		SHA256:       hex.EncodeToString(sum[:]),
	}, nil
}

func (s *stubWorkspaceExecutor) Edit(_ context.Context, _ executor.EditReq) (executor.EditResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.editCalls++
	return executor.EditResp{}, errors.New("unused in stub")
}

func (s *stubWorkspaceExecutor) Exec(ctx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
	s.mu.Lock()
	s.execCalls++
	s.lastExec = req
	fn := s.execFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return executor.ExecResp{ExitCode: 0, Stdout: "ok\n"}, nil
}

func (s *stubWorkspaceExecutor) Upload(context.Context, executor.UploadReq) (executor.UploadResp, error) {
	return executor.UploadResp{}, executor.ErrNotSupported
}

func (s *stubWorkspaceExecutor) Download(context.Context, executor.DownloadReq) (executor.DownloadResp, error) {
	return executor.DownloadResp{}, executor.ErrNotSupported
}

func (s *stubWorkspaceExecutor) PTYAttach(context.Context, executor.PTYAttachReq) (executor.PTYStream, error) {
	return nil, executor.ErrNotSupported
}

// panicSandboxProvider verifies that local sandbox/jail launch is NEVER called when r.Executor != nil.
type panicSandboxProvider struct{}

func (panicSandboxProvider) Name() string           { return "panic-jail" }
func (panicSandboxProvider) IsolationLevel() string { return "I2" }
func (panicSandboxProvider) Prerequisites(context.Context) sandbox.PrereqReport {
	return sandbox.PrereqReport{Supported: true}
}
func (panicSandboxProvider) Launch(context.Context, sandbox.LaunchSpec, []string) (sandbox.Handle, error) {
	panic("local Sandbox.Launch must NEVER be called when Registry.Executor != nil")
}

func TestRemotePathNormalizationRejectsBeforeExecutorCall(t *testing.T) {
	stub := newStubExecutor()
	reg := NewRegistry("ses_remote_path", "/nonexistent-remote-cwd", nil)
	reg.Executor = stub
	reg.DeniedPaths = []string{".secrets/", "*.env"}
	reg.ROPaths = []string{"readonly/"}

	badPaths := []string{
		"/etc/passwd",
		"C:/Windows/win.ini",
		"../escape",
		"foo/../../escape",
		"sub/../other",
		"..",
		"~",
		"~/secret",
		"~root/.ssh/id_rsa",
		`a\b`,
		"bad\x00file",
		".",
	}

	ctx := context.Background()
	for _, p := range badPaths {
		rawPath, _ := json.Marshal(p)

		for _, tc := range []struct {
			tool string
			args string
		}{
			{"read", fmt.Sprintf(`{"path":%s}`, rawPath)},
			{"write", fmt.Sprintf(`{"path":%s,"content":"x"}`, rawPath)},
			{"edit", fmt.Sprintf(`{"path":%s,"old_text":"a","new_text":"b"}`, rawPath)},
			{"view_image", fmt.Sprintf(`{"path":%s}`, rawPath)},
		} {
			res := reg.Execute(ctx, "c_bad", tc.tool, json.RawMessage(tc.args))
			if !res.IsError {
				t.Fatalf("tool=%s path=%q: expected error, got %+v", tc.tool, p, res)
			}
		}

		// "." is allowed as bash cwd (workspace root); all other bad paths must fail pre-call.
		if p != "." {
			res := reg.Execute(ctx, "c_bad_bash", "bash", json.RawMessage(fmt.Sprintf(`{"command":"echo hi","cwd":%s}`, rawPath)))
			if !res.IsError {
				t.Fatalf("bash cwd=%q: expected error, got %+v", p, res)
			}
		}
	}

	// Workspace policy checks also reject BEFORE calling Executor (no host EvalSymlinks).
	if res := reg.Execute(ctx, "c_den", "read", json.RawMessage(`{"path":".secrets/key.txt"}`)); !res.IsError || !strings.Contains(res.OutputText, "denied by workspace_policy") {
		t.Fatalf("expected denied path error, got %+v", res)
	}
	if res := reg.Execute(ctx, "c_ro", "write", json.RawMessage(`{"path":"readonly/a.txt","content":"x"}`)); !res.IsError || !strings.Contains(res.OutputText, "read-only by workspace_policy") {
		t.Fatalf("expected read-only path error, got %+v", res)
	}
	if res := reg.Execute(ctx, "c_ro_edit", "edit", json.RawMessage(`{"path":"readonly/a.txt","old_text":"a","new_text":"b"}`)); !res.IsError || !strings.Contains(res.OutputText, "read-only by workspace_policy") {
		t.Fatalf("expected read-only edit error, got %+v", res)
	}
	if res := reg.Execute(ctx, "c_den_bash", "bash", json.RawMessage(`{"command":"ls","cwd":".secrets"}`)); !res.IsError || !strings.Contains(res.OutputText, "denied by workspace_policy") {
		t.Fatalf("expected denied bash cwd error, got %+v", res)
	}

	if got := stub.totalCalls(); got != 0 {
		t.Fatalf("expected 0 Executor calls for rejected paths/policies, got %d", got)
	}

	// Valid bash cwd="." normalizes to "" (workspace root) and executes cleanly.
	res := reg.Execute(ctx, "c_dot_bash", "bash", json.RawMessage(`{"command":"pwd","cwd":"."}`))
	if res.IsError {
		t.Fatalf("expected bash cwd='.' to succeed, got %+v", res)
	}
	if stub.lastExec.Cwd != "" {
		t.Fatalf("expected normalized Cwd=\"\" for '.', got %q", stub.lastExec.Cwd)
	}
}

func TestRemoteWriteAndEditReadHashParity(t *testing.T) {
	stub := newStubExecutor()
	stub.setFile("main.go", []byte("package main\r\n\r\nfunc hi() string {\r\n\treturn \"old\"\r\n}\r\n"), 0o640)

	reg := NewRegistry("ses_remote_hash", "/remote/ws", nil)
	reg.Executor = stub
	ctx := context.Background()

	// 1. Blind overwrite of existing remote file without prior read MUST fail.
	res := reg.Execute(ctx, "c1", "write", json.RawMessage(`{"path":"main.go","content":"clobber"}`))
	if !res.IsError || !strings.Contains(res.OutputText, "has not been read") {
		t.Fatalf("expected blind-write rejection, got %+v", res)
	}
	if stub.writeCalls != 0 {
		t.Fatalf("expected 0 write calls on blind overwrite, got %d", stub.writeCalls)
	}

	// 2. Creating a brand-new remote file succeeds (Read returns ErrNotFound).
	res = reg.Execute(ctx, "c2", "write", json.RawMessage(`{"path":"dir/new.txt","content":"v1"}`))
	if res.IsError {
		t.Fatalf("new file write failed: %+v", res)
	}
	if got, ok := stub.getFile("dir/new.txt"); !ok || string(got) != "v1" {
		t.Fatalf("expected new file content 'v1', got (%q, %v)", string(got), ok)
	}

	// 3. Subsequent overwrite of file we created succeeds (read-hash was updated by write).
	res = reg.Execute(ctx, "c3", "write", json.RawMessage(`{"path":"./dir/new.txt","content":"v2"}`))
	if res.IsError {
		t.Fatalf("second write after own write failed: %+v", res)
	}

	// 4. Read main.go, then simulate concurrent out-of-band remote change -> write & edit MUST reject.
	res = reg.Execute(ctx, "c4", "read", json.RawMessage(`{"path":"./main.go"}`))
	if res.IsError || !strings.Contains(res.OutputText, "func hi()") {
		t.Fatalf("read main.go failed: %+v", res)
	}
	stub.setFile("main.go", []byte("package main\r\n\r\nfunc hi() string {\r\n\treturn \"concurrent\"\r\n}\r\n"), 0o640)

	writesBefore := stub.writeCalls
	res = reg.Execute(ctx, "c5", "write", json.RawMessage(`{"path":"main.go","content":"stale"}`))
	if !res.IsError || !strings.Contains(res.OutputText, "changed on disk") {
		t.Fatalf("expected stale write rejection, got %+v", res)
	}
	res = reg.Execute(ctx, "c6", "edit", json.RawMessage(`{"path":"main.go","old_text":"concurrent","new_text":"edited"}`))
	if !res.IsError || !strings.Contains(res.OutputText, "changed on disk") {
		t.Fatalf("expected stale edit rejection, got %+v", res)
	}
	if stub.writeCalls != writesBefore {
		t.Fatalf("expected no writes on stale hash conflict")
	}

	// 5. Fresh read -> edit with accidental line-number prefix & CRLF preservation succeeds.
	res = reg.Execute(ctx, "c7", "read", json.RawMessage(`{"path":"main.go"}`))
	if res.IsError {
		t.Fatalf("fresh read failed: %+v", res)
	}
	res = reg.Execute(ctx, "c8", "edit", json.RawMessage(`{"path":"main.go","old_text":"   4 | \treturn \"concurrent\"","new_text":"\treturn \"updated\""}`))
	if res.IsError {
		t.Fatalf("edit after fresh read failed: %+v", res)
	}
	updated, _ := stub.getFile("main.go")
	if !strings.Contains(string(updated), "\r\n") || !strings.Contains(string(updated), `"updated"`) {
		t.Fatalf("CRLF or replacement broken: %q", string(updated))
	}

	// 6. Transport failure on pre-write Read fails closed (does not overwrite).
	stub.mu.Lock()
	stub.readErr = executor.ErrDriverLost
	writesBefore = stub.writeCalls
	stub.mu.Unlock()
	res = reg.Execute(ctx, "c9", "write", json.RawMessage(`{"path":"main.go","content":"should-fail"}`))
	if !res.IsError || !strings.Contains(res.OutputText, "lost") {
		t.Fatalf("expected ErrDriverLost failure, got %+v", res)
	}
	if stub.writeCalls != writesBefore {
		t.Fatalf("write must not run when pre-check Read fails with transport error")
	}
}

func TestRemoteBashTimeoutBoundsSpillAndEnvScrub(t *testing.T) {
	// Plant host secrets & daemon authority vars; NONE may leak into Executor.Exec!
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-host-secret")
	t.Setenv("OPENAI_API_KEY", "sk-openai-host-secret")
	t.Setenv("GEMINI_API_KEY", "AIza-host-secret-1234567890abcdef")
	t.Setenv("YOKE_AUTH_TOKEN", "daemon-auth-secret")
	t.Setenv("YOKE_SOCKET", "/run/yoke/api.sock")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")

	spillDir := t.TempDir()
	t.Setenv("TMPDIR", spillDir)

	stub := newStubExecutor()
	reg := NewRegistry("ses_remote_bash", "/remote/ws", nil)
	reg.Executor = stub
	reg.Sandbox = panicSandboxProvider{} // Must be bypassed completely when Executor != nil.

	ctx := context.Background()

	// 1. Env scrubbing + cwd normalization + argv shape.
	res := reg.Execute(ctx, "call_env", "bash", json.RawMessage(`{"command":"echo ok","cwd":"./pkg/sub/"}`))
	if res.IsError {
		t.Fatalf("bash failed: %+v", res)
	}
	if len(stub.lastExec.Argv) != 3 || stub.lastExec.Argv[0] != "bash" || stub.lastExec.Argv[1] != "-c" || stub.lastExec.Argv[2] != "echo ok" {
		t.Fatalf("unexpected Exec Argv: %v", stub.lastExec.Argv)
	}
	if stub.lastExec.Cwd != "pkg/sub" {
		t.Fatalf("unexpected Exec Cwd: %q", stub.lastExec.Cwd)
	}
	for _, forbidden := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "YOKE_AUTH_TOKEN", "YOKE_SOCKET", "AWS_SECRET_ACCESS_KEY", "YOKE_AGENT_TOKEN"} {
		if _, found := stub.lastExec.Env[forbidden]; found {
			t.Fatalf("forbidden env %q leaked into remote ExecReq.Env: %+v", forbidden, stub.lastExec.Env)
		}
	}
	if stub.lastExec.Env["YOKE_AGENT_PROCESS"] != "1" || stub.lastExec.Env["YOKE_SESSION_ID"] != "ses_remote_bash" {
		t.Fatalf("expected non-secret session markers in ExecReq.Env, got %+v", stub.lastExec.Env)
	}

	// 2. Timeout parity (both local deadline and driver RPC deadline error).
	stub.execFn = func(ectx context.Context, req executor.ExecReq) (executor.ExecResp, error) {
		if req.Timeout != 1*time.Second {
			return executor.ExecResp{}, fmt.Errorf("expected 1s timeout, got %v", req.Timeout)
		}
		<-ectx.Done()
		return executor.ExecResp{}, ectx.Err()
	}
	t0 := time.Now()
	res = reg.Execute(ctx, "call_to1", "bash", json.RawMessage(`{"command":"sleep 30","timeout_sec":1}`))
	if !res.IsError || !strings.Contains(res.OutputText, "[TIMEOUT after 1s") {
		t.Fatalf("expected timeout output, got %+v", res)
	}
	if time.Since(t0) > 3*time.Second {
		t.Fatalf("timeout took too long: %v", time.Since(t0))
	}

	// Driver returning typed RPC timeout error (ErrCodeTimeout / ErrTimeout) maps cleanly to timeout parity.
	stub.execFn = func(_ context.Context, _ executor.ExecReq) (executor.ExecResp, error) {
		return executor.ExecResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeTimeout, Message: "command timed out"}
	}
	res = reg.Execute(ctx, "call_to2", "bash", json.RawMessage(`{"command":"sleep 30","timeout_sec":2}`))
	if !res.IsError || !strings.Contains(res.OutputText, "[TIMEOUT after 2s") {
		t.Fatalf("expected typed RPC ErrCodeTimeout parity, got %+v", res)
	}

	// Wrapped sandboxdriver.ErrTimeout also maps cleanly via typed errors.Is check.
	stub.execFn = func(_ context.Context, _ executor.ExecReq) (executor.ExecResp, error) {
		return executor.ExecResp{}, fmt.Errorf("driver exec: %w", sandboxdriver.ErrTimeout)
	}
	res = reg.Execute(ctx, "call_to3", "bash", json.RawMessage(`{"command":"sleep 30","timeout_sec":2}`))
	if !res.IsError || !strings.Contains(res.OutputText, "[TIMEOUT after 2s") {
		t.Fatalf("expected typed ErrTimeout parity, got %+v", res)
	}

	// Unrelated internal RPCError whose message happens to contain "deadline exceeded"
	// MUST NOT be misclassified via string matching as a bash command timeout.
	stub.execFn = func(_ context.Context, _ executor.ExecReq) (executor.ExecResp, error) {
		return executor.ExecResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInternal, Message: "upstream storage deadline exceeded"}
	}
	res = reg.Execute(ctx, "call_to4", "bash", json.RawMessage(`{"command":"echo hi","timeout_sec":2}`))
	if !res.IsError || strings.Contains(res.OutputText, "[TIMEOUT") {
		t.Fatalf("internal RPCError must not be string-matched as bash timeout, got %+v", res)
	}

	// 3. Output byte cap + host spill file with spill pointer.
	huge := strings.Repeat("A", MaxOutputBytes+10000)
	stub.execFn = func(_ context.Context, _ executor.ExecReq) (executor.ExecResp, error) {
		return executor.ExecResp{ExitCode: 0, Stdout: huge}, nil
	}
	res = reg.Execute(ctx, "call_spill_bytes", "bash", json.RawMessage(`{"command":"yes"}`))
	if !res.IsTruncated || len(res.OutputText) > MaxOutputBytes || res.SpillPath == "" {
		t.Fatalf("expected truncated output + spill file, got len=%d trunc=%v spill=%q", len(res.OutputText), res.IsTruncated, res.SpillPath)
	}
	if filepath.Dir(res.SpillPath) != filepath.Clean(spillDir) {
		t.Fatalf("spill path %q not inside host TMPDIR %q", res.SpillPath, spillDir)
	}
	if !strings.Contains(res.OutputText, res.SpillPath) {
		t.Fatalf("expected spill pointer in output text, got %q", res.OutputText)
	}
	rawSpill, err := os.ReadFile(res.SpillPath)
	if err != nil || string(rawSpill) != huge {
		t.Fatalf("host spill file mismatch: err=%v len=%d want=%d", err, len(rawSpill), len(huge))
	}

	// 4. Output line cap (> MaxOutputLines while under MaxOutputBytes) + host spill file.
	var lineBuf strings.Builder
	for i := 0; i < MaxOutputLines+100; i++ {
		lineBuf.WriteString("x\n")
	}
	stub.execFn = func(_ context.Context, _ executor.ExecReq) (executor.ExecResp, error) {
		return executor.ExecResp{ExitCode: 0, Stdout: lineBuf.String()}, nil
	}
	res = reg.Execute(ctx, "call_spill_lines", "bash", json.RawMessage(`{"command":"seq 1 2500"}`))
	if !res.IsTruncated || res.SpillPath == "" {
		t.Fatalf("expected line-cap truncation + spill file, got %+v", res)
	}
	if !strings.Contains(res.OutputText, res.SpillPath) {
		t.Fatalf("expected spill pointer in line-truncated output")
	}

	// 5. Non-zero exit code + stderr combination parity.
	stub.execFn = func(_ context.Context, _ executor.ExecReq) (executor.ExecResp, error) {
		return executor.ExecResp{ExitCode: 7, Stdout: "out-line", Stderr: "err-line"}, nil
	}
	res = reg.Execute(ctx, "call_exit", "bash", json.RawMessage(`{"command":"exit 7"}`))
	if !res.IsError || !strings.Contains(res.OutputText, "[exit code: 7]") || !strings.Contains(res.OutputText, "out-line\nerr-line") {
		t.Fatalf("unexpected non-zero exit output: %+v", res)
	}
}

func TestRemoteReadAndViewImageRoundTrip(t *testing.T) {
	sessDir := t.TempDir()
	st, err := store.OpenSessionStore(filepath.Join(sessDir, "session.db"))
	if err != nil {
		t.Fatalf("OpenSessionStore: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	stub := newStubExecutor()
	stub.setFile("docs/readme.txt", []byte("one\ntwo\nthree\nfour"), 0o644)
	pngBytes := []byte("\x89PNG\r\n\x1a\nfake-png-payload")
	stub.setFile("img/shot.png", pngBytes, 0o644)
	stub.setFile("img/huge.png", make([]byte, 10*1024*1024+5), 0o644)

	reg := NewRegistry("ses_remote_img", "/remote/ws", st)
	reg.Executor = stub
	ctx := context.Background()

	// Slice read
	res := reg.Execute(ctx, "r1", "read", json.RawMessage(`{"path":"docs/readme.txt","start_line":2,"end_line":3}`))
	if res.IsError || !strings.Contains(res.OutputText, "2 | two") || !strings.Contains(res.OutputText, "3 | three") || strings.Contains(res.OutputText, "4 | four") {
		t.Fatalf("unexpected slice read output: %+v", res)
	}

	// Valid image round-trip via Executor.Read -> SessionStore.PutBlob
	res = reg.Execute(ctx, "v1", "view_image", json.RawMessage(`{"path":"img/shot.png"}`))
	if res.IsError || len(res.ExtraParts) != 1 || res.ExtraParts[0].BlobRef == nil {
		t.Fatalf("view_image failed: %+v", res)
	}
	ref := res.ExtraParts[0].BlobRef
	if ref.MimeType != "image/png" {
		t.Fatalf("mime=%q, want image/png", ref.MimeType)
	}
	mime, blobData, err := st.GetBlob(ref.SHA256)
	if err != nil || mime != "image/png" || string(blobData) != string(pngBytes) {
		t.Fatalf("GetBlob mismatch: mime=%q data=%q err=%v", mime, string(blobData), err)
	}

	// Unsupported extension fails BEFORE calling Executor.Read.
	readsBefore := stub.readCalls
	res = reg.Execute(ctx, "v2", "view_image", json.RawMessage(`{"path":"img/doc.bmp"}`))
	if !res.IsError || !strings.Contains(res.OutputText, "unsupported image extension") {
		t.Fatalf("expected unsupported extension error, got %+v", res)
	}
	if stub.readCalls != readsBefore {
		t.Fatalf("expected 0 extra Read calls for unsupported image extension")
	}

	// Oversized (>10MB) image rejected.
	res = reg.Execute(ctx, "v3", "view_image", json.RawMessage(`{"path":"img/huge.png"}`))
	if !res.IsError || !strings.Contains(res.OutputText, "exceeds 10MB cap") {
		t.Fatalf("expected >10MB image rejection, got %+v", res)
	}
}
