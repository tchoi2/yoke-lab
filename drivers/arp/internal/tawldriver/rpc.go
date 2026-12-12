package tawldriver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	jsonRPCVer                = "2.0"
	defaultReaderBufBytes     = 64 * 1024
	defaultShutdownDrainGrace = 2 * time.Second
)

// Envelope is a single NDJSON JSON-RPC 2.0 frame on stdio.
type Envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// Notifier sends server-to-client JSON-RPC 2.0 notifications.
type Notifier interface {
	Notify(method string, params any) error
}

// Handler processes all tawl.sandbox.driver/v1 RPC methods.
type Handler interface {
	Handshake(ctx context.Context, req HandshakeReq) (HandshakeResp, error)
	CreateSandbox(ctx context.Context, req CreateSandboxReq) (CreateSandboxResp, error)
	StatusSandbox(ctx context.Context, req StatusSandboxReq) (StatusSandboxResp, error)
	DestroySandbox(ctx context.Context, req DestroySandboxReq) (DestroySandboxResp, error)
	SuspendSandbox(ctx context.Context, req SuspendSandboxReq) (any, error)
	ResumeSandbox(ctx context.Context, req ResumeSandboxReq) (any, error)
	ExecRun(ctx context.Context, req ExecRunReq) (ExecRunResp, error)
	FSRead(ctx context.Context, req FSReadReq) (FSReadResp, error)
	FSWrite(ctx context.Context, req FSWriteReq) (FSWriteResp, error)
	FSEdit(ctx context.Context, req FSEditReq) (FSEditResp, error)
	FSUpload(ctx context.Context, req FSUploadReq) (FSUploadResp, error)
	FSDownload(ctx context.Context, req FSDownloadReq) (FSDownloadResp, error)
	PTYOpen(ctx context.Context, req PTYOpenReq, notify Notifier) (PTYOpenResp, error)
	PTYWrite(ctx context.Context, req PTYWriteReq) (PTYWriteResp, error)
	PTYResize(ctx context.Context, req PTYResizeReq) (PTYResizeResp, error)
	PTYClose(ctx context.Context, req PTYCloseReq) (PTYCloseResp, error)
	Keepalive(ctx context.Context, req KeepaliveReq) (KeepaliveResp, error)
	Close() error
}

// NDJSONWriter serializes bounded NDJSON JSON-RPC 2.0 frames safely across goroutines.
type NDJSONWriter struct {
	mu       sync.Mutex
	out      io.Writer
	maxBytes int
}

// NewNDJSONWriter creates a concurrency-safe NDJSON writer with a per-frame cap.
func NewNDJSONWriter(w io.Writer, maxBytes int) *NDJSONWriter {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFrameBytes
	}
	return &NDJSONWriter{out: w, maxBytes: maxBytes}
}

// Notify writes a JSON-RPC 2.0 notification (no ID).
func (w *NDJSONWriter) Notify(method string, params any) error {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("marshal notification %s: %w", method, err)
		}
		raw = b
	}
	return w.writeEnvelope(Envelope{
		JSONRPC: jsonRPCVer,
		Method:  method,
		Params:  raw,
	})
}

// WriteResponse writes a JSON-RPC 2.0 response carrying either result or error.
func (w *NDJSONWriter) WriteResponse(id json.RawMessage, result any, rpcErr *RPCError) error {
	env := Envelope{
		JSONRPC: jsonRPCVer,
		ID:      id,
		Error:   rpcErr,
	}
	if rpcErr == nil {
		if result == nil {
			env.Result = json.RawMessage(`{}`)
		} else {
			b, err := json.Marshal(result)
			if err != nil {
				env.Error = &RPCError{Code: CodeInternalError, Message: fmt.Sprintf("marshal result: %v", err)}
			} else {
				env.Result = b
			}
		}
	}
	return w.writeEnvelope(env)
}

func (w *NDJSONWriter) writeEnvelope(env Envelope) error {
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if len(b)+1 > w.maxBytes {
		return fmt.Errorf("%w: outgoing frame size %d exceeds max %d", ErrLimitExceeded, len(b)+1, w.maxBytes)
	}
	b = append(b, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.out.Write(b)
	return err
}

// Server serves NDJSON JSON-RPC 2.0 requests from in and writes responses and
// notifications to out. Requests execute concurrently so long-running exec.run
// calls never block stream.keepalive, pty.write, or sandbox.status.
type Server struct {
	handler            Handler
	in                 *bufio.Reader
	out                *NDJSONWriter
	maxBytes           int
	shutdownDrainGrace time.Duration
}

func (s *Server) drainGrace() time.Duration {
	if s.shutdownDrainGrace > 0 {
		return s.shutdownDrainGrace
	}
	return defaultShutdownDrainGrace
}

// NewServer constructs an NDJSON JSON-RPC 2.0 server over stdio streams.
func NewServer(handler Handler, in io.Reader, out io.Writer, maxFrameBytes int) *Server {
	if maxFrameBytes <= 0 {
		maxFrameBytes = DefaultMaxFrameBytes
	}
	return &Server{
		handler:  handler,
		in:       bufio.NewReaderSize(in, defaultReaderBufBytes),
		out:      NewNDJSONWriter(out, maxFrameBytes),
		maxBytes: maxFrameBytes,
	}
}

// Serve reads frames until EOF or ctx cancellation, waits unconditionally for
// in-flight handlers (including deferred sandbox reap on create failure),
// bounds waiting on pending response writes to drainGrace(), and tears down
// all active handler resources via Handler.Close().
func (s *Server) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		handlerWG sync.WaitGroup
		writeWG   sync.WaitGroup
	)
	defer func() {
		cancel()
		// Wait unconditionally for all in-flight RPC handlers so deferred
		// cleanup (e.g., CreateSandbox reaping an orphaned remote sandbox on
		// cancellation) always completes before Serve returns.
		handlerWG.Wait()

		// Bound waiting on stdout response writes so a wedged stdout pipe can
		// never block Handler.Close() teardown.
		writeDone := make(chan struct{})
		go func() {
			writeWG.Wait()
			close(writeDone)
		}()
		drainTimer := time.NewTimer(s.drainGrace())
		select {
		case <-writeDone:
			drainTimer.Stop()
		case <-drainTimer.C:
		}
		_ = s.handler.Close()
	}()

	type readResult struct {
		line []byte
		err  error
	}
	readCh := make(chan readResult, 1)
	go func() {
		defer close(readCh)
		for {
			line, err := s.readBoundedLine()
			select {
			case readCh <- readResult{line: line, err: err}:
			case <-serveCtx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-serveCtx.Done():
			return nil
		case res, ok := <-readCh:
			if !ok {
				return nil
			}
			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					if trimmed := bytes.TrimSpace(res.line); len(trimmed) > 0 {
						s.handleRawLine(serveCtx, trimmed, &handlerWG, &writeWG)
					}
					return nil
				}
				if errors.Is(res.err, ErrLimitExceeded) {
					_ = s.out.WriteResponse(json.RawMessage("null"), nil, ToRPCError(res.err))
					return res.err
				}
				return res.err
			}
			trimmed := bytes.TrimSpace(res.line)
			if len(trimmed) == 0 {
				continue
			}
			s.handleRawLine(serveCtx, trimmed, &handlerWG, &writeWG)
		}
	}
}

func (s *Server) readBoundedLine() ([]byte, error) {
	var buf []byte
	for {
		frag, err := s.in.ReadSlice('\n')
		if len(buf)+len(frag) > s.maxBytes {
			return nil, fmt.Errorf("%w: incoming frame exceeds %d bytes", ErrLimitExceeded, s.maxBytes)
		}
		buf = append(buf, frag...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, err
	}
}

func (s *Server) handleRawLine(ctx context.Context, line []byte, handlerWG, writeWG *sync.WaitGroup) {
	var env Envelope
	if err := json.Unmarshal(line, &env); err != nil {
		_ = s.out.WriteResponse(json.RawMessage("null"), nil, &RPCError{
			Code:    CodeParseError,
			Message: fmt.Sprintf("parse json-rpc frame: %v", err),
		})
		return
	}

	idTrim := bytes.TrimSpace(env.ID)
	hasID := len(idTrim) > 0 && !bytes.Equal(idTrim, []byte("null"))
	if env.JSONRPC != jsonRPCVer || env.Method == "" {
		if hasID {
			_ = s.out.WriteResponse(env.ID, nil, &RPCError{
				Code:    CodeInvalidRequest,
				Message: "invalid json-rpc 2.0 request",
			})
		}
		return
	}

	// Ignore client-to-server notifications (no response required).
	if !hasID {
		return
	}

	handlerWG.Add(1)
	go func(req Envelope) {
		result, rpcErr := s.dispatch(ctx, req.Method, req.Params)
		// Register on writeWG strictly before releasing handlerWG so Serve's
		// unconditional handlerWG.Wait() establishes happens-before with writeWG.Wait().
		writeWG.Add(1)
		handlerWG.Done()

		defer writeWG.Done()
		if werr := s.out.WriteResponse(req.ID, result, rpcErr); werr != nil && rpcErr == nil {
			_ = s.out.WriteResponse(req.ID, nil, ToRPCError(werr))
		}
	}(env)
}

func decodeParams[T any](raw json.RawMessage) (T, *RPCError) {
	var v T
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return v, nil
	}
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return v, &RPCError{
			Code:    CodeInvalidParams,
			Message: fmt.Sprintf("decode params: %v", err),
		}
	}
	return v, nil
}

func (s *Server) dispatch(ctx context.Context, method string, params json.RawMessage) (any, *RPCError) {
	switch method {
	case MethodDriverHandshake:
		req, perr := decodeParams[HandshakeReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.Handshake(ctx, req)
		return resp, ToRPCError(err)

	case MethodSandboxCreate:
		req, perr := decodeParams[CreateSandboxReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.CreateSandbox(ctx, req)
		return resp, ToRPCError(err)

	case MethodSandboxStatus:
		req, perr := decodeParams[StatusSandboxReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.StatusSandbox(ctx, req)
		return resp, ToRPCError(err)

	case MethodSandboxDestroy:
		req, perr := decodeParams[DestroySandboxReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.DestroySandbox(ctx, req)
		return resp, ToRPCError(err)

	case MethodSandboxSuspend:
		req, perr := decodeParams[SuspendSandboxReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.SuspendSandbox(ctx, req)
		return resp, ToRPCError(err)

	case MethodSandboxResume:
		req, perr := decodeParams[ResumeSandboxReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.ResumeSandbox(ctx, req)
		return resp, ToRPCError(err)

	case MethodExecRun:
		req, perr := decodeParams[ExecRunReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.ExecRun(ctx, req)
		return resp, ToRPCError(err)

	case MethodFSRead:
		req, perr := decodeParams[FSReadReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.FSRead(ctx, req)
		return resp, ToRPCError(err)

	case MethodFSWrite:
		req, perr := decodeParams[FSWriteReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.FSWrite(ctx, req)
		return resp, ToRPCError(err)

	case MethodFSEdit:
		req, perr := decodeParams[FSEditReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.FSEdit(ctx, req)
		return resp, ToRPCError(err)

	case MethodFSUpload:
		req, perr := decodeParams[FSUploadReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.FSUpload(ctx, req)
		return resp, ToRPCError(err)

	case MethodFSDownload:
		req, perr := decodeParams[FSDownloadReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.FSDownload(ctx, req)
		return resp, ToRPCError(err)

	case MethodPTYOpen:
		req, perr := decodeParams[PTYOpenReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.PTYOpen(ctx, req, s.out)
		return resp, ToRPCError(err)

	case MethodPTYWrite:
		req, perr := decodeParams[PTYWriteReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.PTYWrite(ctx, req)
		return resp, ToRPCError(err)

	case MethodPTYResize:
		req, perr := decodeParams[PTYResizeReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.PTYResize(ctx, req)
		return resp, ToRPCError(err)

	case MethodPTYClose:
		req, perr := decodeParams[PTYCloseReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.PTYClose(ctx, req)
		return resp, ToRPCError(err)

	case MethodStreamKeepalive:
		req, perr := decodeParams[KeepaliveReq](params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.Keepalive(ctx, req)
		return resp, ToRPCError(err)

	case MethodStreamAttach:
		return nil, ToRPCError(fmt.Errorf("%w: %s is not supported (stream_resume capability not advertised)", ErrNotSupported, MethodStreamAttach))

	default:
		return nil, &RPCError{
			Code:    CodeMethodNotFound,
			Message: fmt.Sprintf("unknown method %q", method),
		}
	}
}
