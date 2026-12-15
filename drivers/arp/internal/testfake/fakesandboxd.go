package testfake

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"connectrpc.com/connect"

	sandboxv1 "github.com/scaleapi/agent-resource-plane/packages/sandboxd-client-go/gen/sandbox/v1"
	"github.com/scaleapi/agent-resource-plane/packages/sandboxd-client-go/gen/sandbox/v1/sandboxv1connect"
)

const (
	fakePython3PID           uint32 = 9998
	fakeSymlinkCheckPID      uint32 = 9997
	commandNotFoundExitCode  int32  = 127
	symlinkCheckFailExitCode int32  = 44
	symlinkCheckMinArgvLen          = 4
)

type fakeProcEntry struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	mu     sync.Mutex
	closed bool
}

// StartHook overrides ProcessService.Start for scripted streaming tests.
type StartHook func(ctx context.Context, req *connect.Request[sandboxv1.StartRequest], stream *connect.ServerStream[sandboxv1.ProcessEvent]) error

// FakeSandboxd is a hermetic local-backed Connect RPC server implementing
// FileService and ProcessService, plus optional HealthService/Ready and a
// front gateway interceptor for injecting 503/x-arp-failure-cause responses.
type FakeSandboxd struct {
	sandboxv1connect.UnimplementedFileServiceHandler
	sandboxv1connect.UnimplementedProcessServiceHandler

	Server  *httptest.Server
	rootDir string

	rpcCalls      atomic.Int32
	startCalls    atomic.Int32
	resizeCount   atomic.Int32
	lastCols      atomic.Uint32
	lastRows      atomic.Uint32
	downloadCalls atomic.Int32
	uploadChunks  atomic.Int32

	// Optional driver-oriented test toggles.
	FailPython3Exit atomic.Bool
	FailSymlinkExit atomic.Bool
	IgnoreSIGTERM   atomic.Bool

	mu              sync.Mutex
	sandboxEnv      map[string]string
	procs           map[uint32]*fakeProcEntry
	signalsSent     []sandboxv1.Signal
	recordedHeaders []http.Header
	startHook       StartHook
	sendInputErr    error
	closeStdinErr   error
	closeStdinCalls atomic.Int32
	gatewayQueue    []ScriptedResponse
	readyHandler    http.HandlerFunc
}

// NewFakeSandboxd creates an HTTP FakeSandboxd backed by t.TempDir().
func NewFakeSandboxd(t *testing.T) *FakeSandboxd {
	t.Helper()
	return newFakeSandboxd(t, false)
}

// NewFakeSandboxdTLS creates an HTTPS FakeSandboxd and returns it along with
// its PEM-encoded server/CA certificate for testing CA bundle verification.
func NewFakeSandboxdTLS(t *testing.T) (*FakeSandboxd, []byte) {
	t.Helper()
	f := newFakeSandboxd(t, true)
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: f.Server.Certificate().Raw,
	})
	return f, certPEM
}

func newFakeSandboxd(t *testing.T, useTLS bool) *FakeSandboxd {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "tmp"), 0o755); err != nil {
		t.Fatalf("mkdir fake sandboxd tmp: %v", err)
	}
	f := &FakeSandboxd{
		rootDir: root,
		procs:   make(map[uint32]*fakeProcEntry),
	}

	mux := http.NewServeMux()
	fp, fh := sandboxv1connect.NewFileServiceHandler(f)
	pp, ph := sandboxv1connect.NewProcessServiceHandler(f)
	mux.Handle(fp, fh)
	mux.Handle(pp, ph)
	mux.HandleFunc("/sandbox.v1.HealthService/Ready", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		rh := f.readyHandler
		f.mu.Unlock()
		if rh != nil {
			rh(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.rpcCalls.Add(1)
		f.mu.Lock()
		f.recordedHeaders = append(f.recordedHeaders, r.Header.Clone())
		if len(f.gatewayQueue) > 0 {
			sr := f.gatewayQueue[0]
			f.gatewayQueue = f.gatewayQueue[1:]
			f.mu.Unlock()
			writeScripted(w, sr)
			return
		}
		f.mu.Unlock()
		mux.ServeHTTP(w, r)
	})

	if useTLS {
		f.Server = httptest.NewTLSServer(handler)
	} else {
		f.Server = httptest.NewServer(handler)
	}
	t.Cleanup(f.Server.Close)
	return f
}

// URL returns the base URL of the FakeSandboxd server.
func (f *FakeSandboxd) URL() string { return f.Server.URL }

// RootDir returns the host root directory backing the sandbox filesystem.
func (f *FakeSandboxd) RootDir() string { return f.rootDir }

// HostPath translates a sandbox absolute path under RootDir.
func (f *FakeSandboxd) HostPath(p string) string {
	clean := filepath.Clean(p)
	rel := strings.TrimPrefix(clean, "/")
	return filepath.Join(f.rootDir, rel)
}

// RPCCalls returns the total number of HTTP/Connect requests received.
func (f *FakeSandboxd) RPCCalls() int { return int(f.rpcCalls.Load()) }

// StartCalls returns the number of ProcessService.Start calls received.
func (f *FakeSandboxd) StartCalls() int { return int(f.startCalls.Load()) }

// DownloadCalls returns the number of FileService.Download calls received.
func (f *FakeSandboxd) DownloadCalls() int { return int(f.downloadCalls.Load()) }

// UploadChunks returns the number of Upload chunk messages received.
func (f *FakeSandboxd) UploadChunks() int { return int(f.uploadChunks.Load()) }

// ResizeCount returns the number of Resize calls received.
func (f *FakeSandboxd) ResizeCount() int { return int(f.resizeCount.Load()) }

// LastCols returns the last requested PTY column count.
func (f *FakeSandboxd) LastCols() uint32 { return f.lastCols.Load() }

// LastRows returns the last requested PTY row count.
func (f *FakeSandboxd) LastRows() uint32 { return f.lastRows.Load() }

// SetSandboxEnv sets default environment variables for spawned processes.
func (f *FakeSandboxd) SetSandboxEnv(env map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sandboxEnv = env
}

// SetStartHook installs or clears a custom Start handler hook.
func (f *FakeSandboxd) SetStartHook(hook StartHook) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startHook = hook
}

// SetSendInputError injects an error returned by ProcessService.SendInput.
func (f *FakeSandboxd) SetSendInputError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sendInputErr = err
}

// SetCloseStdinError injects an error returned by ProcessService.CloseStdin.
func (f *FakeSandboxd) SetCloseStdinError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closeStdinErr = err
}

// CloseStdinCalls returns the number of CloseStdin calls received.
func (f *FakeSandboxd) CloseStdinCalls() int {
	return int(f.closeStdinCalls.Load())
}

// SetReadyHandler overrides /sandbox.v1.HealthService/Ready behavior.
func (f *FakeSandboxd) SetReadyHandler(fn http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.readyHandler = fn
}

// ScriptGateway queues front-gateway responses injected before reaching handlers.
func (f *FakeSandboxd) ScriptGateway(resps ...ScriptedResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gatewayQueue = append(f.gatewayQueue, resps...)
}

// RecordedHeaders returns a snapshot of all HTTP headers seen by FakeSandboxd.
func (f *FakeSandboxd) RecordedHeaders() []http.Header {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]http.Header, len(f.recordedHeaders))
	copy(out, f.recordedHeaders)
	return out
}

// ResetHeaders clears the recorded headers list.
func (f *FakeSandboxd) ResetHeaders() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordedHeaders = nil
}

// SignalsSent returns a snapshot of all ProcessService.SendSignal calls.
func (f *FakeSandboxd) SignalsSent() []sandboxv1.Signal {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sandboxv1.Signal, len(f.signalsSent))
	copy(out, f.signalsSent)
	return out
}

// ResetSignals clears recorded signals.
func (f *FakeSandboxd) ResetSignals() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signalsSent = nil
}

// ---------------------------------------------------------------------------
// FileServiceHandler
// ---------------------------------------------------------------------------

func (f *FakeSandboxd) Stat(_ context.Context, req *connect.Request[sandboxv1.StatRequest]) (*connect.Response[sandboxv1.StatResponse], error) {
	hp := f.HostPath(req.Msg.Path)
	info, err := os.Stat(hp)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&sandboxv1.StatResponse{
		File: &sandboxv1.FileInfo{
			Path:         req.Msg.Path,
			Name:         info.Name(),
			SizeBytes:    info.Size(),
			IsDir:        info.IsDir(),
			ModifiedUnix: info.ModTime().Unix(),
			Permissions:  uint32(info.Mode().Perm()),
		},
	}), nil
}

func (f *FakeSandboxd) MakeDir(_ context.Context, req *connect.Request[sandboxv1.MakeDirRequest]) (*connect.Response[sandboxv1.MakeDirResponse], error) {
	if err := os.MkdirAll(f.HostPath(req.Msg.Path), 0o755); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&sandboxv1.MakeDirResponse{}), nil
}

func (f *FakeSandboxd) Delete(_ context.Context, req *connect.Request[sandboxv1.DeleteRequest]) (*connect.Response[sandboxv1.DeleteResponse], error) {
	hp := f.HostPath(req.Msg.Path)
	var err error
	if req.Msg.Recursive {
		err = os.RemoveAll(hp)
	} else {
		err = os.Remove(hp)
	}
	if err != nil {
		if os.IsNotExist(err) {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&sandboxv1.DeleteResponse{}), nil
}

func (f *FakeSandboxd) Move(_ context.Context, req *connect.Request[sandboxv1.MoveRequest]) (*connect.Response[sandboxv1.MoveResponse], error) {
	src := f.HostPath(req.Msg.Source)
	dst := f.HostPath(req.Msg.Destination)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if err := os.Rename(src, dst); err != nil {
		if os.IsNotExist(err) {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&sandboxv1.MoveResponse{}), nil
}

func (f *FakeSandboxd) Copy(_ context.Context, req *connect.Request[sandboxv1.CopyRequest]) (*connect.Response[sandboxv1.CopyResponse], error) {
	src := f.HostPath(req.Msg.Source)
	dst := f.HostPath(req.Msg.Destination)
	info, err := os.Stat(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if info.IsDir() {
		if !req.Msg.Recursive {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("recursive required for directory copy"))
		}
		if err := copyDirRecursive(src, dst); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		return connect.NewResponse(&sandboxv1.CopyResponse{}), nil
	}
	if err := copySingleFile(src, dst, info.Mode().Perm()); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&sandboxv1.CopyResponse{}), nil
}

func copySingleFile(src, dst string, perm fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, perm)
}

func copyDirRecursive(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return copySingleFile(p, target, info.Mode().Perm())
	})
}

func (f *FakeSandboxd) ListDir(_ context.Context, req *connect.Request[sandboxv1.ListDirRequest]) (*connect.Response[sandboxv1.ListDirResponse], error) {
	hp := f.HostPath(req.Msg.Path)
	if _, err := os.Stat(hp); err != nil {
		if os.IsNotExist(err) {
			return nil, connect.NewError(connect.CodeNotFound, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	var files []*sandboxv1.FileInfo
	if !req.Msg.Recursive {
		entries, err := os.ReadDir(hp)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		for _, entry := range entries {
			info, ierr := entry.Info()
			if ierr != nil {
				continue
			}
			full := filepath.Join(hp, entry.Name())
			rel, _ := filepath.Rel(f.rootDir, full)
			files = append(files, &sandboxv1.FileInfo{
				Path:         "/" + filepath.ToSlash(rel),
				Name:         info.Name(),
				SizeBytes:    info.Size(),
				IsDir:        info.IsDir(),
				ModifiedUnix: info.ModTime().Unix(),
				Permissions:  uint32(info.Mode().Perm()),
			})
		}
		return connect.NewResponse(&sandboxv1.ListDirResponse{Files: files}), nil
	}

	err := filepath.WalkDir(hp, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || p == hp {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		rel, _ := filepath.Rel(f.rootDir, p)
		files = append(files, &sandboxv1.FileInfo{
			Path:         "/" + filepath.ToSlash(rel),
			Name:         info.Name(),
			SizeBytes:    info.Size(),
			IsDir:        info.IsDir(),
			ModifiedUnix: info.ModTime().Unix(),
			Permissions:  uint32(info.Mode().Perm()),
		})
		return nil
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&sandboxv1.ListDirResponse{Files: files}), nil
}

func (f *FakeSandboxd) Upload(_ context.Context, stream *connect.ClientStream[sandboxv1.UploadRequest]) (*connect.Response[sandboxv1.UploadResponse], error) {
	if !stream.Receive() {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("empty stream"))
	}
	meta := stream.Msg().GetMetadata()
	if meta == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("missing metadata"))
	}
	hp := f.HostPath(meta.Path)
	if !meta.Overwrite {
		if _, err := os.Stat(hp); err == nil {
			return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("file already exists"))
		}
	}
	if err := os.MkdirAll(filepath.Dir(hp), 0o755); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	var buf bytes.Buffer
	for stream.Receive() {
		f.uploadChunks.Add(1)
		buf.Write(stream.Msg().GetChunk())
	}
	if err := stream.Err(); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	perm := fs.FileMode(0o644)
	if meta.Permissions != 0 {
		perm = fs.FileMode(meta.Permissions)
	}
	if err := os.WriteFile(hp, buf.Bytes(), perm); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&sandboxv1.UploadResponse{
		Path:      meta.Path,
		SizeBytes: int64(buf.Len()),
	}), nil
}

func (f *FakeSandboxd) Download(ctx context.Context, req *connect.Request[sandboxv1.DownloadRequest], stream *connect.ServerStream[sandboxv1.DownloadResponse]) error {
	f.downloadCalls.Add(1)
	hp := f.HostPath(req.Msg.Path)
	raw, err := os.ReadFile(hp)
	if err != nil {
		if os.IsNotExist(err) {
			return connect.NewError(connect.CodeNotFound, err)
		}
		return connect.NewError(connect.CodeInternal, err)
	}
	const chunkSz = 16 * 1024
	for off := 0; off < len(raw); off += chunkSz {
		if ctx.Err() != nil {
			return nil
		}
		end := off + chunkSz
		if end > len(raw) {
			end = len(raw)
		}
		if err := stream.Send(&sandboxv1.DownloadResponse{Data: raw[off:end]}); err != nil {
			return nil
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// ProcessServiceHandler
// ---------------------------------------------------------------------------

func (f *FakeSandboxd) List(_ context.Context, _ *connect.Request[sandboxv1.ListRequest]) (*connect.Response[sandboxv1.ListResponse], error) {
	return connect.NewResponse(&sandboxv1.ListResponse{}), nil
}

func (f *FakeSandboxd) Start(ctx context.Context, req *connect.Request[sandboxv1.StartRequest], stream *connect.ServerStream[sandboxv1.ProcessEvent]) error {
	f.startCalls.Add(1)

	f.mu.Lock()
	hook := f.startHook
	sbEnv := f.sandboxEnv
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, req, stream)
	}

	argv := append([]string(nil), req.Msg.Command...)
	if len(argv) == 0 {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("empty command"))
	}

	if f.FailPython3Exit.Load() && (argv[0] == "python3" || (argv[0] == "/bin/sh" && len(argv) >= 4 && argv[3] == "yoke-arp-walk")) {
		_ = stream.Send(&sandboxv1.ProcessEvent{Event: &sandboxv1.ProcessEvent_Start{Start: &sandboxv1.StartEvent{Pid: fakePython3PID}}})
		_ = stream.Send(&sandboxv1.ProcessEvent{Event: &sandboxv1.ProcessEvent_End{End: &sandboxv1.EndEvent{ExitCode: commandNotFoundExitCode, Error: "python3: not found"}}})
		return nil
	}
	if f.FailSymlinkExit.Load() && len(argv) >= symlinkCheckMinArgvLen && argv[0] == "/bin/sh" && argv[1] == "-c" && strings.Contains(argv[2], "exit 44") {
		_ = stream.Send(&sandboxv1.ProcessEvent{Event: &sandboxv1.ProcessEvent_Start{Start: &sandboxv1.StartEvent{Pid: fakeSymlinkCheckPID}}})
		_ = stream.Send(&sandboxv1.ProcessEvent{Event: &sandboxv1.ProcessEvent_End{End: &sandboxv1.EndEvent{ExitCode: symlinkCheckFailExitCode}}})
		return nil
	}

	// Remap /workspace and /tmp/yoke-* args under rootDir for driver compatibility.
	for i, arg := range argv {
		if strings.HasPrefix(arg, "/workspace") || strings.HasPrefix(arg, "/tmp/yoke-") {
			argv[i] = f.HostPath(arg)
		}
	}

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if req.Msg.WorkingDir != "" {
		wd := f.HostPath(req.Msg.WorkingDir)
		_ = os.MkdirAll(wd, 0o755)
		cmd.Dir = wd
	}
	envMap := map[string]string{
		"PATH": os.Getenv("PATH"),
		"HOME": f.rootDir,
	}
	for k, v := range sbEnv {
		envMap[k] = v
	}
	for k, v := range req.Msg.Env {
		envMap[k] = v
	}
	for k, v := range envMap {
		cmd.Env = append(cmd.Env, k+"="+v)
	}

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}

	if err := cmd.Start(); err != nil {
		_ = stream.Send(&sandboxv1.ProcessEvent{
			Event: &sandboxv1.ProcessEvent_End{
				End: &sandboxv1.EndEvent{ExitCode: 127, Error: err.Error()},
			},
		})
		return nil
	}

	pid := uint32(cmd.Process.Pid)
	entry := &fakeProcEntry{cmd: cmd, stdin: stdinPipe}
	f.mu.Lock()
	f.procs[pid] = entry
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		delete(f.procs, pid)
		f.mu.Unlock()
	}()

	var sendMu sync.Mutex
	sendEv := func(ev *sandboxv1.ProcessEvent) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(ev)
	}

	if err := sendEv(&sandboxv1.ProcessEvent{Event: &sandboxv1.ProcessEvent_Start{Start: &sandboxv1.StartEvent{Pid: pid}}}); err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return nil
	}

	var pipeWG sync.WaitGroup
	pipeWG.Add(2)
	drain := func(r io.Reader, src sandboxv1.DataEvent_Source) {
		defer pipeWG.Done()
		buf := make([]byte, 4096)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				_ = sendEv(&sandboxv1.ProcessEvent{
					Event: &sandboxv1.ProcessEvent_Data{
						Data: &sandboxv1.DataEvent{Source: src, Data: chunk},
					},
				})
			}
			if rerr != nil {
				return
			}
		}
	}
	go drain(stdoutPipe, sandboxv1.DataEvent_STDOUT)
	go drain(stderrPipe, sandboxv1.DataEvent_STDERR)

	doneCh := make(chan error, 1)
	go func() {
		pipeWG.Wait()
		doneCh <- cmd.Wait()
	}()

	select {
	case werr := <-doneCh:
		exitCode := int32(0)
		if werr != nil {
			var ee *exec.ExitError
			if errors.As(werr, &ee) {
				exitCode = int32(ee.ExitCode())
			} else {
				exitCode = 1
			}
		}
		_ = sendEv(&sandboxv1.ProcessEvent{
			Event: &sandboxv1.ProcessEvent_End{
				End: &sandboxv1.EndEvent{ExitCode: exitCode},
			},
		})
		return nil
	case <-ctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-doneCh
		return nil
	}
}

func (f *FakeSandboxd) SendInput(_ context.Context, req *connect.Request[sandboxv1.SendInputRequest]) (*connect.Response[sandboxv1.SendInputResponse], error) {
	f.mu.Lock()
	injected := f.sendInputErr
	p, ok := f.procs[req.Msg.Pid]
	f.mu.Unlock()
	if injected != nil {
		return nil, injected
	}
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("pid not found"))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("stdin closed"))
	}
	if _, err := p.stdin.Write(req.Msg.Data); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&sandboxv1.SendInputResponse{}), nil
}

func (f *FakeSandboxd) CloseStdin(_ context.Context, req *connect.Request[sandboxv1.CloseStdinRequest]) (*connect.Response[sandboxv1.CloseStdinResponse], error) {
	f.closeStdinCalls.Add(1)
	f.mu.Lock()
	injected := f.closeStdinErr
	p, ok := f.procs[req.Msg.Pid]
	f.mu.Unlock()
	if injected != nil {
		return nil, injected
	}
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("pid not found"))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		_ = p.stdin.Close()
	}
	return connect.NewResponse(&sandboxv1.CloseStdinResponse{}), nil
}

func (f *FakeSandboxd) SendSignal(_ context.Context, req *connect.Request[sandboxv1.SendSignalRequest]) (*connect.Response[sandboxv1.SendSignalResponse], error) {
	f.mu.Lock()
	p, ok := f.procs[req.Msg.Pid]
	f.signalsSent = append(f.signalsSent, req.Msg.Signal)
	f.mu.Unlock()
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("pid not found"))
	}
	if req.Msg.Signal == sandboxv1.Signal_SIGNAL_SIGTERM && f.IgnoreSIGTERM.Load() {
		return connect.NewResponse(&sandboxv1.SendSignalResponse{}), nil
	}
	sig := syscall.SIGTERM
	switch req.Msg.Signal {
	case sandboxv1.Signal_SIGNAL_SIGKILL:
		sig = syscall.SIGKILL
	case sandboxv1.Signal_SIGNAL_SIGINT:
		sig = syscall.SIGINT
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, sig)
	return connect.NewResponse(&sandboxv1.SendSignalResponse{}), nil
}

func (f *FakeSandboxd) Resize(_ context.Context, req *connect.Request[sandboxv1.ResizeRequest]) (*connect.Response[sandboxv1.ResizeResponse], error) {
	f.resizeCount.Add(1)
	if sz := req.Msg.GetSize(); sz != nil {
		f.lastCols.Store(sz.Cols)
		f.lastRows.Store(sz.Rows)
	}
	return connect.NewResponse(&sandboxv1.ResizeResponse{}), nil
}
