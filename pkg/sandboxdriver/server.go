package sandboxdriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Notifier emits server-to-client JSON-RPC 2.0 notifications over stdio.
type Notifier interface {
	NotifyPTYOutput(PTYOutputNotif) error
	NotifyPTYExit(PTYExitNotif) error
	NotifySandboxState(SandboxStateNotif) error
	NotifyKeepalive(KeepaliveNotif) error
}

// Handler is the server-side Go interface implemented by out-of-process sandbox drivers.
// Wrapping a Handler in Server handles NDJSON framing, concurrency, error mapping, and
// notification serialization automatically.
type Handler interface {
	Handshake(ctx context.Context, req HandshakeReq) (HandshakeResp, error)
	CreateSandbox(ctx context.Context, req CreateSandboxReq, notify Notifier) (CreateSandboxResp, error)
	SandboxStatus(ctx context.Context, req StatusSandboxReq) (StatusSandboxResp, error)
	DestroySandbox(ctx context.Context, req DestroySandboxReq) (DestroySandboxResp, error)
	SuspendSandbox(ctx context.Context, req SuspendSandboxReq) (SuspendSandboxResp, error)
	ResumeSandbox(ctx context.Context, req ResumeSandboxReq) (ResumeSandboxResp, error)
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

// StreamResumeHandler is an optional extension interface that a Handler may
// implement to support the stream_resume capability (stream.attach).
// Handlers that do not implement StreamResumeHandler automatically return
// ErrNotSupported (-32002) when stream.attach is invoked.
type StreamResumeHandler interface {
	StreamAttach(ctx context.Context, req StreamAttachReq, notify Notifier) (StreamAttachResp, error)
}

// ServerOption configures a Server instance.
type ServerOption func(*Server)

// WithMaxMessageBytes overrides the maximum NDJSON frame size handled by Server.
func WithMaxMessageBytes(n int) ServerOption {
	return func(s *Server) {
		if n > 0 {
			s.maxMessageBytes = n
		}
	}
}

// WithBeforeDispatch installs an optional hook invoked before every RPC method dispatch
// (useful for telemetry or deterministic fault injection in test drivers).
func WithBeforeDispatch(fn func(method string)) ServerOption {
	return func(s *Server) {
		s.beforeDispatch = fn
	}
}

// Server runs an NDJSON JSON-RPC 2.0 loop over an input/output stream pair for a Handler.
type Server struct {
	handler         Handler
	maxMessageBytes int
	beforeDispatch  func(method string)

	capsMu        sync.RWMutex
	handshakeCaps *Capabilities
}

// NewServer wraps handler in an NDJSON JSON-RPC 2.0 stdio server.
func NewServer(handler Handler, opts ...ServerOption) *Server {
	s := &Server{
		handler:         handler,
		maxMessageBytes: DefaultMaxMessageBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

type wireNotifier struct {
	fw *FrameWriter
}

func (n *wireNotifier) NotifyPTYOutput(p PTYOutputNotif) error {
	return n.fw.WriteNotification(NotifyPTYOutput, p)
}

func (n *wireNotifier) NotifyPTYExit(p PTYExitNotif) error {
	return n.fw.WriteNotification(NotifyPTYExit, p)
}

func (n *wireNotifier) NotifySandboxState(p SandboxStateNotif) error {
	return n.fw.WriteNotification(NotifySandboxState, p)
}

func (n *wireNotifier) NotifyKeepalive(p KeepaliveNotif) error {
	return n.fw.WriteNotification(NotifyStreamKeepalive, p)
}

// Serve reads NDJSON JSON-RPC 2.0 requests from in and writes responses and notifications
// to out until in reaches EOF or ctx is cancelled. It always calls handler.Close() before
// returning.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if s.handler == nil {
		return fmt.Errorf("sandboxdriver server requires non-nil handler")
	}
	defer func() {
		_ = s.handler.Close()
	}()

	fr := NewFrameReader(in, s.maxMessageBytes)
	fw := NewFrameWriter(out, s.maxMessageBytes)
	notify := &wireNotifier{fw: fw}

	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	for {
		if err := serveCtx.Err(); err != nil {
			wg.Wait()
			return err
		}
		msg, err := fr.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			// Report parse / size errors and keep serving unless stream failed.
			if errors.Is(err, ErrLimitExceeded) {
				_ = fw.WriteResponse(json.RawMessage("null"), nil, &RPCError{Code: ErrCodeLimitExceeded, Message: err.Error()})
				wg.Wait()
				return err
			}
			var syntaxErr *json.SyntaxError
			if errors.As(err, &syntaxErr) {
				_ = fw.WriteResponse(json.RawMessage("null"), nil, &RPCError{Code: ErrCodeParse, Message: err.Error()})
				continue
			}
			wg.Wait()
			return err
		}

		if !msg.IsRequest() && !msg.IsNotification() {
			if len(msg.ID) > 0 {
				_ = fw.WriteResponse(msg.ID, nil, &RPCError{Code: ErrCodeInvalidRequest, Message: "missing method"})
			}
			continue
		}

		wg.Add(1)
		go func(m WireMessage) {
			defer wg.Done()
			s.dispatch(serveCtx, m, fw, notify)
		}(msg)
	}

	wg.Wait()
	return nil
}

func decodeParams[T any](raw json.RawMessage) (T, *RPCError) {
	var zero T
	if len(raw) == 0 {
		return zero, nil
	}
	if err := json.Unmarshal(raw, &zero); err != nil {
		return zero, &RPCError{Code: ErrCodeInvalidParams, Message: fmt.Sprintf("invalid params: %v", err)}
	}
	return zero, nil
}

func (s *Server) dispatch(ctx context.Context, msg WireMessage, fw *FrameWriter, notify Notifier) {
	if s.beforeDispatch != nil {
		s.beforeDispatch(msg.Method)
	}
	reply := func(res any, err error) {
		if !msg.IsRequest() {
			return
		}
		_ = fw.WriteResponse(msg.ID, res, ErrorToRPC(err))
	}

	switch msg.Method {
	case MethodDriverHandshake:
		req, perr := decodeParams[HandshakeReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.Handshake(ctx, req)
		if err == nil {
			capsCopy := resp.Capabilities
			if resp.Capabilities.GitWorkspace != nil {
				capsCopy.GitWorkspace = BoolPtr(*resp.Capabilities.GitWorkspace)
			}
			s.capsMu.Lock()
			s.handshakeCaps = &capsCopy
			s.capsMu.Unlock()
		}
		reply(resp, err)

	case MethodSandboxCreate:
		req, perr := decodeParams[CreateSandboxReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		if err := ValidateEgressProfile(req.Network.EgressProfile); err != nil {
			reply(nil, err)
			return
		}
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if req.Network.EgressProfile != "" && (caps == nil || !caps.NamedEgressProfiles) {
			reply(nil, fmt.Errorf("%w: driver does not advertise named_egress_profiles capability", ErrNotSupported))
			return
		}
		if req.Network.DelegateEgressCredentials && (caps == nil || !caps.EgressCredentialInjection) {
			reply(nil, fmt.Errorf("%w: driver does not advertise egress_credential_injection capability", ErrNotSupported))
			return
		}
		resp, err := s.handler.CreateSandbox(ctx, req, notify)
		reply(resp, err)

	case MethodSandboxStatus:
		req, perr := decodeParams[StatusSandboxReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.SandboxStatus(ctx, req)
		reply(resp, err)

	case MethodSandboxDestroy:
		req, perr := decodeParams[DestroySandboxReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.DestroySandbox(ctx, req)
		reply(resp, err)

	case MethodSandboxSuspend:
		req, perr := decodeParams[SuspendSandboxReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.SuspendSandbox(ctx, req)
		reply(resp, err)

	case MethodSandboxResume:
		req, perr := decodeParams[ResumeSandboxReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.ResumeSandbox(ctx, req)
		reply(resp, err)

	case MethodExecRun:
		req, perr := decodeParams[ExecRunReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.ExecRun(ctx, req)
		reply(resp, err)

	case MethodFSRead:
		req, perr := decodeParams[FSReadReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.FSRead(ctx, req)
		reply(resp, err)

	case MethodFSWrite:
		req, perr := decodeParams[FSWriteReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.FSWrite(ctx, req)
		reply(resp, err)

	case MethodFSEdit:
		req, perr := decodeParams[FSEditReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.FSEdit(ctx, req)
		reply(resp, err)

	case MethodFSUpload:
		req, perr := decodeParams[FSUploadReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if req.IsBundle && caps != nil && !caps.SupportsGitWorkspace() {
			reply(nil, fmt.Errorf("%w: driver advertises git_workspace=false", ErrNotSupported))
			return
		}
		resp, err := s.handler.FSUpload(ctx, req)
		reply(resp, err)

	case MethodFSDownload:
		req, perr := decodeParams[FSDownloadReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if (req.AsGitBundle || req.IncludeGitInternals) && caps != nil && !caps.SupportsGitWorkspace() {
			reply(nil, fmt.Errorf("%w: driver advertises git_workspace=false", ErrNotSupported))
			return
		}
		resp, err := s.handler.FSDownload(ctx, req)
		reply(resp, err)

	case MethodPTYOpen:
		req, perr := decodeParams[PTYOpenReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.PTYOpen(ctx, req, notify)
		reply(resp, err)

	case MethodPTYWrite:
		req, perr := decodeParams[PTYWriteReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.PTYWrite(ctx, req)
		reply(resp, err)

	case MethodPTYResize:
		req, perr := decodeParams[PTYResizeReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.PTYResize(ctx, req)
		reply(resp, err)

	case MethodPTYClose:
		req, perr := decodeParams[PTYCloseReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.PTYClose(ctx, req)
		reply(resp, err)

	case MethodStreamKeepalive:
		req, perr := decodeParams[KeepaliveReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := s.handler.Keepalive(ctx, req)
		if err == nil && resp.ReceivedAt.IsZero() {
			resp.Seq = req.Seq
			resp.ReceivedAt = time.Now().UTC()
		}
		reply(resp, err)

	case MethodStreamAttach:
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if caps == nil || !caps.StreamResume {
			reply(nil, ErrNotSupported)
			return
		}
		h, ok := s.handler.(StreamResumeHandler)
		if !ok {
			reply(nil, ErrNotSupported)
			return
		}
		req, perr := decodeParams[StreamAttachReq](msg.Params)
		if perr != nil {
			reply(nil, perr)
			return
		}
		resp, err := h.StreamAttach(ctx, req, notify)
		reply(resp, err)

	default:
		if msg.IsRequest() {
			_ = fw.WriteResponse(msg.ID, nil, &RPCError{
				Code:    ErrCodeMethodNotFound,
				Message: "method not found: " + msg.Method,
			})
		}
	}
}
