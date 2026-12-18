package sandboxdriver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// DefaultShutdownDrainGrace is the default maximum duration Server.Serve waits
// for pending stdout response writes to drain during shutdown before calling
// Handler.Close().
const DefaultShutdownDrainGrace = 2 * time.Second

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

// ManifestHandler is an optional extension interface that a Handler may
// implement to support the manifest capability (fs.manifest).
// Handlers that do not implement ManifestHandler automatically return
// ErrNotSupported (-32002) when fs.manifest is invoked.
type ManifestHandler interface {
	FSManifest(ctx context.Context, req FSManifestReq) (FSManifestResp, error)
}

// SandboxListHandler is an optional extension interface that a Handler may
// implement to support the sandbox_list capability (sandbox.list).
// Handlers that do not implement SandboxListHandler automatically return
// ErrNotSupported (-32002) when sandbox.list is invoked.
type SandboxListHandler interface {
	ListSandboxes(ctx context.Context, req ListSandboxesReq) (ListSandboxesResp, error)
}

// ProcNotifier emits server-to-client JSON-RPC 2.0 notifications for proc.spawn
// processes (proc.stdout, proc.stderr, proc.exit).
type ProcNotifier interface {
	NotifyProcStdout(ProcOutputNotif) error
	NotifyProcStderr(ProcOutputNotif) error
	NotifyProcExit(ProcExitNotif) error
}

// ProcSpawnHandler is an optional extension interface that a Handler may
// implement to support the proc_spawn capability (proc.spawn, proc.write,
// proc.close_stdin, proc.kill, proc.credit). Handlers that do not implement
// ProcSpawnHandler automatically return ErrNotSupported (-32002).
type ProcSpawnHandler interface {
	ProcSpawn(ctx context.Context, req ProcSpawnReq, notify ProcNotifier) (ProcSpawnResp, error)
	ProcWrite(ctx context.Context, req ProcWriteReq) (ProcWriteResp, error)
	ProcCloseStdin(ctx context.Context, req ProcCloseStdinReq) (ProcCloseStdinResp, error)
	ProcKill(ctx context.Context, req ProcKillReq) (ProcKillResp, error)
	ProcCredit(ctx context.Context, req ProcCreditReq) (ProcCreditResp, error)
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

// WithShutdownDrainGrace bounds how long Server.Serve waits for pending response
// writes to drain during shutdown before calling Handler.Close(). In-flight
// handler execution is always awaited unconditionally before draining writes.
func WithShutdownDrainGrace(d time.Duration) ServerOption {
	return func(s *Server) {
		if d > 0 {
			s.shutdownDrainGrace = d
		}
	}
}

// Server runs an NDJSON JSON-RPC 2.0 loop over an input/output stream pair for a Handler.
type Server struct {
	handler            Handler
	maxMessageBytes    int
	shutdownDrainGrace time.Duration
	beforeDispatch     func(method string)

	capsMu        sync.RWMutex
	handshakeCaps *Capabilities
}

func (s *Server) drainGrace() time.Duration {
	if s.shutdownDrainGrace > 0 {
		return s.shutdownDrainGrace
	}
	return DefaultShutdownDrainGrace
}

// NewServer wraps handler in an NDJSON JSON-RPC 2.0 stdio server.
func NewServer(handler Handler, opts ...ServerOption) *Server {
	s := &Server{
		handler:            handler,
		maxMessageBytes:    DefaultMaxMessageBytes,
		shutdownDrainGrace: DefaultShutdownDrainGrace,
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

func (n *wireNotifier) NotifyProcStdout(p ProcOutputNotif) error {
	return n.fw.WriteNotification(NotifyProcStdout, p)
}

func (n *wireNotifier) NotifyProcStderr(p ProcOutputNotif) error {
	return n.fw.WriteNotification(NotifyProcStderr, p)
}

func (n *wireNotifier) NotifyProcExit(p ProcExitNotif) error {
	return n.fw.WriteNotification(NotifyProcExit, p)
}

// Serve reads NDJSON JSON-RPC 2.0 requests from in and writes responses and
// notifications to out until in reaches EOF or ctx is cancelled. On shutdown,
// it cancels the dispatch context, waits unconditionally for all in-flight
// handlers (so deferred cleanup such as reaping an unverified sandbox always
// completes), bounds waiting on pending response writes to shutdownDrainGrace
// (so a wedged stdout pipe cannot block teardown), and always calls
// handler.Close() before returning.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if s.handler == nil {
		return fmt.Errorf("sandboxdriver server requires non-nil handler")
	}

	fr := NewFrameReader(in, s.maxMessageBytes)
	fw := NewFrameWriter(out, s.maxMessageBytes)
	notify := &wireNotifier{fw: fw}

	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		handlerWG sync.WaitGroup
		writeWG   sync.WaitGroup
	)
	defer func() {
		cancel()
		// Wait unconditionally for all in-flight RPC handlers so deferred
		// cleanup always finishes before Handler.Close() and Serve return.
		handlerWG.Wait()

		// Bound waiting on response writes so a wedged stdout pipe can never
		// prevent Handler.Close() from tearing down active sandboxes.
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
			line, err := fr.readBoundedLine()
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
			return serveCtx.Err()
		case res, ok := <-readCh:
			if !ok {
				return nil
			}
			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					if trimmed := bytes.TrimSpace(res.line); len(trimmed) > 0 {
						s.handleRawLine(serveCtx, trimmed, fw, notify, &handlerWG, &writeWG)
					}
					return nil
				}
				if errors.Is(res.err, ErrLimitExceeded) {
					writeWG.Add(1)
					go func(errMsg string) {
						defer writeWG.Done()
						_ = fw.WriteResponse(json.RawMessage("null"), nil, &RPCError{Code: ErrCodeLimitExceeded, Message: errMsg})
					}(res.err.Error())
					return res.err
				}
				return res.err
			}

			trimmed := bytes.TrimSpace(res.line)
			if len(trimmed) == 0 {
				continue
			}
			s.handleRawLine(serveCtx, trimmed, fw, notify, &handlerWG, &writeWG)
		}
	}
}

func (s *Server) handleRawLine(
	ctx context.Context,
	line []byte,
	fw *FrameWriter,
	notify Notifier,
	handlerWG, writeWG *sync.WaitGroup,
) {
	var msg WireMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		writeWG.Add(1)
		go func(errMsg string) {
			defer writeWG.Done()
			_ = fw.WriteResponse(json.RawMessage("null"), nil, &RPCError{Code: ErrCodeParse, Message: errMsg})
		}(fmt.Sprintf("decode json-rpc frame: %v", err))
		return
	}

	if !msg.IsRequest() && !msg.IsNotification() {
		if len(bytes.TrimSpace(msg.ID)) > 0 {
			writeWG.Add(1)
			go func(id json.RawMessage) {
				defer writeWG.Done()
				_ = fw.WriteResponse(id, nil, &RPCError{Code: ErrCodeInvalidRequest, Message: "missing method"})
			}(msg.ID)
		}
		return
	}

	handlerWG.Add(1)
	go func(m WireMessage) {
		res, err := s.dispatch(ctx, m, notify)
		if !m.IsRequest() {
			handlerWG.Done()
			return
		}
		// Register on writeWG strictly before releasing handlerWG so Serve's
		// unconditional handlerWG.Wait() establishes happens-before with writeWG.Wait().
		writeWG.Add(1)
		handlerWG.Done()

		defer writeWG.Done()
		rpcErr := ErrorToRPC(err)
		if werr := fw.WriteResponse(m.ID, res, rpcErr); werr != nil && rpcErr == nil {
			_ = fw.WriteResponse(m.ID, nil, ErrorToRPC(werr))
		}
	}(msg)
}

func decodeParams[T any](raw json.RawMessage) (T, *RPCError) {
	var zero T
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return zero, nil
	}
	if err := json.Unmarshal(trimmed, &zero); err != nil {
		return zero, &RPCError{Code: ErrCodeInvalidParams, Message: fmt.Sprintf("invalid params: %v", err)}
	}
	return zero, nil
}

func (s *Server) dispatch(ctx context.Context, msg WireMessage, notify Notifier) (any, error) {
	if s.beforeDispatch != nil {
		s.beforeDispatch(msg.Method)
	}

	switch msg.Method {
	case MethodDriverHandshake:
		req, perr := decodeParams[HandshakeReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.Handshake(ctx, req)
		if err == nil {
			capsCopy := resp.Capabilities
			// Deep-copy so the server never shares mutable state with the handler.
			capsCopy.SleepTiers = cloneSleepTiersCapability(resp.Capabilities.SleepTiers)
			if resp.Capabilities.GitWorkspace != nil {
				capsCopy.GitWorkspace = BoolPtr(*resp.Capabilities.GitWorkspace)
			}
			s.capsMu.Lock()
			s.handshakeCaps = &capsCopy
			s.capsMu.Unlock()
		}
		return resp, err

	case MethodSandboxCreate:
		req, perr := decodeParams[CreateSandboxReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		if err := ValidateEgressProfile(req.Network.EgressProfile); err != nil {
			return nil, err
		}
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if req.Network.EgressProfile != "" && (caps == nil || !caps.NamedEgressProfiles) {
			return nil, fmt.Errorf("%w: driver does not advertise named_egress_profiles capability", ErrNotSupported)
		}
		if req.Network.DelegateEgressCredentials && (caps == nil || !caps.EgressCredentialInjection) {
			return nil, fmt.Errorf("%w: driver does not advertise egress_credential_injection capability", ErrNotSupported)
		}
		return s.handler.CreateSandbox(ctx, req, notify)

	case MethodSandboxStatus:
		req, perr := decodeParams[StatusSandboxReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		if err := ValidateEgressProfile(req.EgressProfile); err != nil {
			return nil, err
		}
		return s.handler.SandboxStatus(ctx, req)

	case MethodSandboxDestroy:
		req, perr := decodeParams[DestroySandboxReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return s.handler.DestroySandbox(ctx, req)

	case MethodSandboxList:
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if caps == nil || !caps.SandboxList {
			return nil, ErrNotSupported
		}
		h, ok := s.handler.(SandboxListHandler)
		if !ok {
			return nil, ErrNotSupported
		}
		req, perr := decodeParams[ListSandboxesReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return h.ListSandboxes(ctx, req)

	case MethodSandboxSuspend:
		req, perr := decodeParams[SuspendSandboxReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		if err := ValidateSuspendReq(req); err != nil {
			return nil, err
		}
		if req.Tier != "" {
			s.capsMu.RLock()
			caps := s.handshakeCaps
			s.capsMu.RUnlock()
			// A tier the driver did not advertise is refused, never substituted.
			if caps == nil || !caps.SleepTiers.Advertises(req.Tier) {
				return nil, fmt.Errorf("%w: sleep tier %q is not advertised", ErrNotSupported, req.Tier)
			}
		}
		return s.handler.SuspendSandbox(ctx, req)

	case MethodSandboxResume:
		req, perr := decodeParams[ResumeSandboxReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		if err := ValidateResumeReq(req); err != nil {
			return nil, err
		}
		return s.handler.ResumeSandbox(ctx, req)

	case MethodExecRun:
		req, perr := decodeParams[ExecRunReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return s.handler.ExecRun(ctx, req)

	case MethodFSRead:
		req, perr := decodeParams[FSReadReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return s.handler.FSRead(ctx, req)

	case MethodFSWrite:
		req, perr := decodeParams[FSWriteReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return s.handler.FSWrite(ctx, req)

	case MethodFSEdit:
		req, perr := decodeParams[FSEditReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return s.handler.FSEdit(ctx, req)

	case MethodFSUpload:
		req, perr := decodeParams[FSUploadReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if req.IsBundle && caps != nil && !caps.SupportsGitWorkspace() {
			return nil, fmt.Errorf("%w: driver advertises git_workspace=false", ErrNotSupported)
		}
		return s.handler.FSUpload(ctx, req)

	case MethodFSDownload:
		req, perr := decodeParams[FSDownloadReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if (req.AsGitBundle || req.IncludeGitInternals) && caps != nil && !caps.SupportsGitWorkspace() {
			return nil, fmt.Errorf("%w: driver advertises git_workspace=false", ErrNotSupported)
		}
		return s.handler.FSDownload(ctx, req)

	case MethodFSManifest:
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if caps == nil || !caps.Manifest {
			return nil, ErrNotSupported
		}
		h, ok := s.handler.(ManifestHandler)
		if !ok {
			return nil, ErrNotSupported
		}
		req, perr := decodeParams[FSManifestReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		if req.IncludeGitInternals && !caps.SupportsGitWorkspace() {
			return nil, fmt.Errorf("%w: driver advertises git_workspace=false", ErrNotSupported)
		}
		return h.FSManifest(ctx, req)

	case MethodPTYOpen:
		req, perr := decodeParams[PTYOpenReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return s.handler.PTYOpen(ctx, req, notify)

	case MethodPTYWrite:
		req, perr := decodeParams[PTYWriteReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return s.handler.PTYWrite(ctx, req)

	case MethodPTYResize:
		req, perr := decodeParams[PTYResizeReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return s.handler.PTYResize(ctx, req)

	case MethodPTYClose:
		req, perr := decodeParams[PTYCloseReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return s.handler.PTYClose(ctx, req)

	case MethodProcSpawn:
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if caps == nil || !caps.ProcSpawn {
			return nil, fmt.Errorf("%w: driver does not advertise proc_spawn capability", ErrNotSupported)
		}
		h, ok := s.handler.(ProcSpawnHandler)
		if !ok {
			return nil, fmt.Errorf("%w: driver does not implement proc_spawn", ErrNotSupported)
		}
		req, perr := decodeParams[ProcSpawnReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		pn, _ := notify.(ProcNotifier)
		return h.ProcSpawn(ctx, req, pn)

	case MethodProcWrite:
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if caps == nil || !caps.ProcSpawn {
			return nil, fmt.Errorf("%w: driver does not advertise proc_spawn capability", ErrNotSupported)
		}
		h, ok := s.handler.(ProcSpawnHandler)
		if !ok {
			return nil, fmt.Errorf("%w: driver does not implement proc_spawn", ErrNotSupported)
		}
		req, perr := decodeParams[ProcWriteReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return h.ProcWrite(ctx, req)

	case MethodProcCloseStdin:
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if caps == nil || !caps.ProcSpawn {
			return nil, fmt.Errorf("%w: driver does not advertise proc_spawn capability", ErrNotSupported)
		}
		h, ok := s.handler.(ProcSpawnHandler)
		if !ok {
			return nil, fmt.Errorf("%w: driver does not implement proc_spawn", ErrNotSupported)
		}
		req, perr := decodeParams[ProcCloseStdinReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return h.ProcCloseStdin(ctx, req)

	case MethodProcKill:
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if caps == nil || !caps.ProcSpawn {
			return nil, fmt.Errorf("%w: driver does not advertise proc_spawn capability", ErrNotSupported)
		}
		h, ok := s.handler.(ProcSpawnHandler)
		if !ok {
			return nil, fmt.Errorf("%w: driver does not implement proc_spawn", ErrNotSupported)
		}
		req, perr := decodeParams[ProcKillReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return h.ProcKill(ctx, req)

	case MethodProcCredit:
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if caps == nil || !caps.ProcSpawn {
			return nil, fmt.Errorf("%w: driver does not advertise proc_spawn capability", ErrNotSupported)
		}
		h, ok := s.handler.(ProcSpawnHandler)
		if !ok {
			return nil, fmt.Errorf("%w: driver does not implement proc_spawn", ErrNotSupported)
		}
		req, perr := decodeParams[ProcCreditReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return h.ProcCredit(ctx, req)

	case MethodStreamKeepalive:
		req, perr := decodeParams[KeepaliveReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		resp, err := s.handler.Keepalive(ctx, req)
		if err == nil && resp.ReceivedAt.IsZero() {
			resp.Seq = req.Seq
			resp.ReceivedAt = time.Now().UTC()
		}
		return resp, err

	case MethodStreamAttach:
		s.capsMu.RLock()
		caps := s.handshakeCaps
		s.capsMu.RUnlock()
		if caps == nil || !caps.StreamResume {
			return nil, ErrNotSupported
		}
		h, ok := s.handler.(StreamResumeHandler)
		if !ok {
			return nil, ErrNotSupported
		}
		req, perr := decodeParams[StreamAttachReq](msg.Params)
		if perr != nil {
			return nil, perr
		}
		return h.StreamAttach(ctx, req, notify)

	default:
		return nil, &RPCError{
			Code:    ErrCodeMethodNotFound,
			Message: "method not found: " + msg.Method,
		}
	}
}
