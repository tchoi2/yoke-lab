package sandboxdriver_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

type stubServerHandler struct {
	createFn    func(ctx context.Context, req sandboxdriver.CreateSandboxReq) (sandboxdriver.CreateSandboxResp, error)
	keepaliveFn func(ctx context.Context, req sandboxdriver.KeepaliveReq) (sandboxdriver.KeepaliveResp, error)
	closeFn     func() error
	closed      atomic.Bool
}

func (h *stubServerHandler) Handshake(_ context.Context, _ sandboxdriver.HandshakeReq) (sandboxdriver.HandshakeResp, error) {
	return sandboxdriver.HandshakeResp{
		ProtocolVersion:      sandboxdriver.ProtocolVersion,
		Name:                 "stub",
		DriverVersion:        "0.1.0",
		IsolationLevels:      []string{"I3"},
		Capabilities:         sandboxdriver.Capabilities{Exec: true},
		KeepaliveIntervalSec: 60,
	}, nil
}

func (h *stubServerHandler) CreateSandbox(ctx context.Context, req sandboxdriver.CreateSandboxReq, _ sandboxdriver.Notifier) (sandboxdriver.CreateSandboxResp, error) {
	if h.createFn != nil {
		return h.createFn(ctx, req)
	}
	return sandboxdriver.CreateSandboxResp{SandboxID: "sb-1", RealizedIsolation: "I3", State: sandboxdriver.StateRunning}, nil
}

func (h *stubServerHandler) SandboxStatus(_ context.Context, _ sandboxdriver.StatusSandboxReq) (sandboxdriver.StatusSandboxResp, error) {
	return sandboxdriver.StatusSandboxResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) DestroySandbox(_ context.Context, _ sandboxdriver.DestroySandboxReq) (sandboxdriver.DestroySandboxResp, error) {
	return sandboxdriver.DestroySandboxResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) SuspendSandbox(_ context.Context, _ sandboxdriver.SuspendSandboxReq) (sandboxdriver.SuspendSandboxResp, error) {
	return sandboxdriver.SuspendSandboxResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) ResumeSandbox(_ context.Context, _ sandboxdriver.ResumeSandboxReq) (sandboxdriver.ResumeSandboxResp, error) {
	return sandboxdriver.ResumeSandboxResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) ExecRun(_ context.Context, _ sandboxdriver.ExecRunReq) (sandboxdriver.ExecRunResp, error) {
	return sandboxdriver.ExecRunResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) FSRead(_ context.Context, _ sandboxdriver.FSReadReq) (sandboxdriver.FSReadResp, error) {
	return sandboxdriver.FSReadResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) FSWrite(_ context.Context, _ sandboxdriver.FSWriteReq) (sandboxdriver.FSWriteResp, error) {
	return sandboxdriver.FSWriteResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) FSEdit(_ context.Context, _ sandboxdriver.FSEditReq) (sandboxdriver.FSEditResp, error) {
	return sandboxdriver.FSEditResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) FSUpload(_ context.Context, _ sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error) {
	return sandboxdriver.FSUploadResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) FSDownload(_ context.Context, _ sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	return sandboxdriver.FSDownloadResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) PTYOpen(_ context.Context, _ sandboxdriver.PTYOpenReq, _ sandboxdriver.Notifier) (sandboxdriver.PTYOpenResp, error) {
	return sandboxdriver.PTYOpenResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) PTYWrite(_ context.Context, _ sandboxdriver.PTYWriteReq) (sandboxdriver.PTYWriteResp, error) {
	return sandboxdriver.PTYWriteResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) PTYResize(_ context.Context, _ sandboxdriver.PTYResizeReq) (sandboxdriver.PTYResizeResp, error) {
	return sandboxdriver.PTYResizeResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) PTYClose(_ context.Context, _ sandboxdriver.PTYCloseReq) (sandboxdriver.PTYCloseResp, error) {
	return sandboxdriver.PTYCloseResp{}, sandboxdriver.ErrNotSupported
}

func (h *stubServerHandler) Keepalive(ctx context.Context, req sandboxdriver.KeepaliveReq) (sandboxdriver.KeepaliveResp, error) {
	if h.keepaliveFn != nil {
		return h.keepaliveFn(ctx, req)
	}
	return sandboxdriver.KeepaliveResp{Seq: req.Seq, ReceivedAt: time.Now().UTC()}, nil
}

func (h *stubServerHandler) Close() error {
	h.closed.Store(true)
	if h.closeFn != nil {
		return h.closeFn()
	}
	return nil
}

type writeEntryObserver struct {
	w       io.Writer
	entered chan struct{}
	once    sync.Once
}

func (o *writeEntryObserver) Write(b []byte) (int, error) {
	o.once.Do(func() { close(o.entered) })
	return o.w.Write(b)
}

func TestServerContextCancelUnblocksWhileStdinOpen(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	t.Cleanup(func() {
		_ = inW.Close()
		_ = inR.Close()
		_ = outW.Close()
		_ = outR.Close()
	})

	h := &stubServerHandler{}
	srv := sandboxdriver.NewServer(h)

	ctx, cancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx, inR, outW)
	}()

	// Cancel context while stdin remains open with no data.
	cancel()
	select {
	case err := <-srvDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Serve error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Serve did not unblock on context cancellation while stdin remained open")
	}

	if !h.closed.Load() {
		t.Fatal("Server.Serve did not call Handler.Close() on context cancellation")
	}
}

func TestServerBlockedStdoutStillCallsHandlerClose(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	t.Cleanup(func() {
		_ = outR.Close()
		_ = outW.Close()
		_ = inW.Close()
	})

	obs := &writeEntryObserver{
		w:       outW,
		entered: make(chan struct{}),
	}
	h := &stubServerHandler{}
	srv := sandboxdriver.NewServer(
		h,
		sandboxdriver.WithMaxMessageBytes(4096),
		sandboxdriver.WithShutdownDrainGrace(50*time.Millisecond),
	)

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), inR, obs)
	}()

	// Send keepalive whose response blocks indefinitely on the un-drained outW pipe.
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"stream.keepalive","params":{"seq":1}}`+"\n"); err != nil {
		t.Fatalf("write keepalive: %v", err)
	}
	select {
	case <-obs.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for response write to block on stdout")
	}

	// Close stdin (EOF): Serve must bound waiting on stdout and still call Handler.Close().
	_ = inW.Close()
	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("Serve returned unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Serve deadlocked on blocked stdout instead of bounding drain and calling Handler.Close()")
	}

	if !h.closed.Load() {
		t.Fatal("Handler.Close() was not called under blocked stdout")
	}
}

func TestServerShutdownWaitsForInFlightHandlerCleanupWithBlockedStdout(t *testing.T) {
	const (
		drainGrace  = 30 * time.Millisecond
		cleanupTime = 150 * time.Millisecond
	)

	inFlightStarted := make(chan struct{})
	var cleanupDone atomic.Bool
	var closedAfterCleanup atomic.Bool

	h := &stubServerHandler{
		createFn: func(ctx context.Context, _ sandboxdriver.CreateSandboxReq) (sandboxdriver.CreateSandboxResp, error) {
			defer func() {
				time.Sleep(cleanupTime)
				cleanupDone.Store(true)
			}()
			close(inFlightStarted)
			<-ctx.Done()
			return sandboxdriver.CreateSandboxResp{}, ctx.Err()
		},
		closeFn: func() error {
			closedAfterCleanup.Store(cleanupDone.Load())
			return nil
		},
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	t.Cleanup(func() {
		_ = outR.Close()
		_ = outW.Close()
		_ = inW.Close()
	})

	obs := &writeEntryObserver{
		w:       outW,
		entered: make(chan struct{}),
	}
	srv := sandboxdriver.NewServer(
		h,
		sandboxdriver.WithMaxMessageBytes(4096),
		sandboxdriver.WithShutdownDrainGrace(drainGrace),
	)

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), inR, obs)
	}()

	// 1. Wedge stdout on a keepalive response (held under writeWG only).
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"stream.keepalive","params":{"seq":1}}`+"\n"); err != nil {
		t.Fatalf("write keepalive: %v", err)
	}
	select {
	case <-obs.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for keepalive response to block on stdout")
	}

	// 2. Start an in-flight sandbox.create whose deferred cleanup exceeds drainGrace.
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"sandbox.create","params":{"min_isolation":"I3"}}`+"\n"); err != nil {
		t.Fatalf("write sandbox.create: %v", err)
	}
	select {
	case <-inFlightStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sandbox.create handler to start")
	}

	// 3. Close stdin (EOF): Serve must wait unconditionally for CreateSandbox's
	//    150ms deferred cleanup, bound the blocked stdout drain to 30ms, and
	//    only then invoke Handler.Close().
	shutdownStart := time.Now()
	_ = inW.Close()
	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("Serve returned unexpected error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Server.Serve deadlocked during shutdown with in-flight handler + blocked stdout")
	}
	elapsed := time.Since(shutdownStart)

	if !cleanupDone.Load() {
		t.Fatalf("Serve returned after %v before in-flight handler deferred cleanup finished", elapsed)
	}
	if elapsed < cleanupTime {
		t.Fatalf("Serve returned in %v (< %v deferred cleanup duration)", elapsed, cleanupTime)
	}
	if !h.closed.Load() || !closedAfterCleanup.Load() {
		t.Fatalf("expected Handler.Close() to run strictly after in-flight handler cleanup (closed=%v afterCleanup=%v)", h.closed.Load(), closedAfterCleanup.Load())
	}
}

func TestServerOversizedResponseFallsBackToLimitExceededError(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	h := &stubServerHandler{
		createFn: func(_ context.Context, _ sandboxdriver.CreateSandboxReq) (sandboxdriver.CreateSandboxResp, error) {
			return sandboxdriver.CreateSandboxResp{
				SandboxID:         "sb-big",
				RealizedIsolation: "I3",
				State:             sandboxdriver.StateRunning,
				RemoteRef:         strings.Repeat("x", 1024),
			}, nil
		},
	}
	srv := sandboxdriver.NewServer(h, sandboxdriver.WithMaxMessageBytes(256))
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(context.Background(), inR, outW)
		_ = outW.Close()
	}()

	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":7,"method":"sandbox.create","params":{"min_isolation":"I3"}}`+"\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	_ = inW.Close()

	line, err := bufio.NewReader(outR).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var msg sandboxdriver.WireMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if msg.Error == nil || msg.Error.Code != sandboxdriver.ErrCodeLimitExceeded {
		t.Fatalf("expected ErrCodeLimitExceeded (-32006), got %+v", msg)
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
}
