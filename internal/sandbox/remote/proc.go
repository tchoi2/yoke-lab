package remote

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tchoi2/yoke/internal/redact"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	defaultProcStdinWriteTimeout  = 10 * time.Second
	defaultProcWriteChunkBytes    = 64 * 1024
	defaultProcMinMaxStdoutBytes  = 1024 * 1024 // 1 MiB floor for non-blocking stdout handoff buffer
	boundedChunkCoalesceBytes     = 32 * 1024   // coalesce small writes into 32 KiB blocks
	defaultProcCreditRPCTimeout   = 5 * time.Second
	defaultProcCreditRetryBackoff = 100 * time.Millisecond
	maxConsecutiveProcCreditErrs  = 3
	defaultProcCloseStdinTimeout  = 1 * time.Second
	defaultProcCloseRPCTimeout    = 3 * time.Second
	defaultProcKillGrace          = 300 * time.Millisecond
	defaultProcSignalRPCTimeout   = 5 * time.Second
)

var (
	// ErrProcStdoutOverflow indicates the remote process produced stdout faster
	// than the bounded non-blocking handoff buffer could drain, tearing down only
	// that process asynchronously so the shared driver notification loop never stalls.
	ErrProcStdoutOverflow = errors.New("remote proc stdout buffer overflow")

	// ErrProcCreditGrantFailed indicates repeated proc.credit RPC failures prevented
	// restoring stdout flow-control credits, tearing down the process instead of stalling.
	ErrProcCreditGrantFailed = errors.New("remote proc credit grant failed")
)

// Unexported test-only mutant knob (always false in production). When true,
// onStdout intentionally blocks the shared sandboxdriver.Client notifLoop on
// a full stdout buffer so cross-sandbox isolation tests can verify mutant detection.
var unsafeBlockingProcStdoutMutant atomic.Bool

// unsafeBlockingProcStdoutMutantEngaged counts how many times the mutant path has
// actually parked the notifLoop on a full stdout buffer. It is a test-only
// synchronization signal (never read in production) that lets a test wait for the
// blocking to really be in effect instead of guessing with a sleep.
var unsafeBlockingProcStdoutMutantEngaged atomic.Int64

// ProcStreamOptions configures optional tuning for OpenProcWithOptions and OpenProcStream.
type ProcStreamOptions struct {
	// StdinWriteTimeout bounds each Stdin().Write call's proc.write RPC(s).
	// Defaults to 10s when <= 0.
	StdinWriteTimeout time.Duration
	// MaxStdoutBufferBytes bounds the per-proc non-blocking stdout handoff queue.
	// Defaults to max(2*InitialCredits, 1 MiB) when <= 0.
	MaxStdoutBufferBytes int
	// MaxStdoutBufferChunks optionally bounds the number of coalesced stdout chunks.
	// Defaults to 0 (no separate chunk-count kill; MaxStdoutBufferBytes is authoritative
	// and small writes are coalesced into 32 KiB blocks).
	MaxStdoutBufferChunks int
	// MaxStderrBufferBytes bounds the per-proc non-blocking stderr handoff queue.
	// Defaults to sandboxdriver.MaxProcStderrBytes (64 KiB) when <= 0.
	MaxStderrBufferBytes int
	// CreditRetryBackoff overrides the backoff between transient proc.credit retries.
	// Defaults to 100ms when <= 0.
	CreditRetryBackoff time.Duration
	// ProcCreditHook optionally intercepts proc.credit RPCs (used by tests to inject
	// transient or persistent credit grant failures).
	ProcCreditHook func(ctx context.Context, req sandboxdriver.ProcCreditReq) error
	// beforeRPC is an internal pre-flight RPC guard set by Provider.OpenProcWithOptions
	// to enforce the suspended-sandbox RPC allowlist (proposal 6.2).
	beforeRPC func(method string) error
}

// OpenProc spawns a long-lived, binary-safe, non-PTY process inside sandboxID
// via proc.spawn and returns a hardened ProcStream handle.
func (p *Provider) OpenProc(ctx context.Context, sandboxID string, req sandboxdriver.ProcSpawnReq) (*ProcStream, error) {
	return p.OpenProcWithOptions(ctx, sandboxID, req, ProcStreamOptions{})
}

// OpenProcWithOptions spawns a process inside sandboxID with custom ProcStreamOptions.
func (p *Provider) OpenProcWithOptions(ctx context.Context, sandboxID string, req sandboxdriver.ProcSpawnReq, opts ProcStreamOptions) (*ProcStream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return nil, fmt.Errorf("%w: sandbox_id is required", sandboxdriver.ErrInvalidParams)
	}
	if err := p.checkHealthy(); err != nil {
		return nil, err
	}
	if err := p.checkSuspendedRPCAllowed(sandboxID, sandboxdriver.MethodProcSpawn, "", false); err != nil {
		return nil, err
	}
	p.mu.RLock()
	cli := p.client
	hs := p.handshake
	ts, exists := p.sandboxes[sandboxID]
	suspended := exists && ts != nil && ts.suspended
	p.mu.RUnlock()

	if !exists || ts == nil {
		return nil, fmt.Errorf("%w: sandbox %q", ErrSandboxNotFound, sandboxID)
	}
	if suspended {
		return nil, fmt.Errorf("%w: RPC %q is forbidden while sandbox %q is suspended",
			ErrSandboxSuspended, sandboxdriver.MethodProcSpawn, sandboxID)
	}
	if hs == nil || !hs.Capabilities.ProcSpawn {
		return nil, fmt.Errorf("remote driver does not advertise proc_spawn capability: %w", sandboxdriver.ErrNotSupported)
	}
	if cli == nil || !cli.Alive() {
		return nil, p.driverLostErr()
	}
	req.SandboxID = sandboxID
	opts.beforeRPC = func(method string) error {
		return p.checkSuspendedRPCAllowed(sandboxID, method, "", false)
	}
	return OpenProcStream(ctx, cli, req, opts)
}

// OpenProcStream spawns a process directly on client and wraps it in a hardened ProcStream.
func OpenProcStream(ctx context.Context, client *sandboxdriver.Client, req sandboxdriver.ProcSpawnReq, opts ProcStreamOptions) (*ProcStream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if client == nil {
		return nil, errors.New("remote proc stream requires non-nil sandboxdriver.Client")
	}
	if hs, ok := client.HandshakeInfo(); ok && !hs.Capabilities.ProcSpawn {
		return nil, fmt.Errorf("driver %q does not advertise proc_spawn capability: %w", hs.Name, sandboxdriver.ErrNotSupported)
	}
	sbID := strings.TrimSpace(req.SandboxID)
	if sbID == "" {
		return nil, fmt.Errorf("%w: sandbox_id is required", sandboxdriver.ErrInvalidParams)
	}
	req.SandboxID = sbID

	initCredits := req.InitialCredits
	if initCredits == 0 {
		initCredits = sandboxdriver.DefaultProcInitialCredits
	}
	if initCredits < 0 {
		return nil, fmt.Errorf("%w: initial_credits must be non-negative", sandboxdriver.ErrInvalidParams)
	}
	if initCredits > sandboxdriver.MaxProcCreditWindowBytes {
		return nil, fmt.Errorf("%w: initial_credits %d exceeds max %d",
			sandboxdriver.ErrLimitExceeded, initCredits, sandboxdriver.MaxProcCreditWindowBytes)
	}
	req.InitialCredits = initCredits

	stdinTimeout := opts.StdinWriteTimeout
	if stdinTimeout <= 0 {
		stdinTimeout = defaultProcStdinWriteTimeout
	}
	maxStdoutBytes := opts.MaxStdoutBufferBytes
	if maxStdoutBytes <= 0 {
		maxStdoutBytes = initCredits * 2
		if maxStdoutBytes < defaultProcMinMaxStdoutBytes {
			maxStdoutBytes = defaultProcMinMaxStdoutBytes
		}
	}
	if maxStdoutBytes > sandboxdriver.MaxProcCreditWindowBytes {
		maxStdoutBytes = sandboxdriver.MaxProcCreditWindowBytes
	}
	maxStdoutChunks := opts.MaxStdoutBufferChunks
	if maxStdoutChunks < 0 {
		maxStdoutChunks = 0
	}
	maxStderrBytes := opts.MaxStderrBufferBytes
	if maxStderrBytes <= 0 {
		maxStderrBytes = sandboxdriver.MaxProcStderrBytes
	}
	creditBackoff := opts.CreditRetryBackoff
	if creditBackoff <= 0 {
		creditBackoff = defaultProcCreditRetryBackoff
	}

	spawnResp, err := client.ProcSpawn(ctx, req)
	if err != nil {
		return nil, err
	}
	procID := strings.TrimSpace(spawnResp.ProcID)
	if procID == "" {
		return nil, errors.New("driver returned empty proc_id from proc.spawn")
	}

	procCtx, procCancel := context.WithCancel(context.Background())

	s := &ProcStream{
		client:            client,
		sandboxID:         sbID,
		procID:            procID,
		beforeRPC:         opts.beforeRPC,
		ctx:               procCtx,
		cancel:            procCancel,
		stdinWriteTimeout: stdinTimeout,
		creditNotifyCh:    make(chan struct{}, 1),
		creditDone:        make(chan struct{}),
		exitCh:            make(chan struct{}),
		exitCode:          -1,
	}
	s.alive.Store(true)

	creditThreshold := initCredits / 2
	if creditThreshold < 1 {
		creditThreshold = 1
	}

	grantCredit := func(cCtx context.Context, cReq sandboxdriver.ProcCreditReq) error {
		if s.beforeRPC != nil {
			if err := s.beforeRPC(sandboxdriver.MethodProcCredit); err != nil {
				return err
			}
		}
		if opts.ProcCreditHook != nil {
			return opts.ProcCreditHook(cCtx, cReq)
		}
		_, cerr := client.ProcCredit(cCtx, cReq)
		return cerr
	}

	s.stdoutBuf = newBoundedByteBuffer(maxStdoutBytes, maxStdoutChunks, func(n int) {
		if n <= 0 {
			return
		}
		if s.uncredited.Add(int64(n)) >= int64(creditThreshold) {
			select {
			case s.creditNotifyCh <- struct{}{}:
			default:
			}
		}
	})
	s.stderrBuf = newBoundedByteBuffer(maxStderrBytes, 0, nil)
	s.stdin = &procStreamStdin{stream: s}
	s.stdout = &procStreamReader{buf: s.stdoutBuf}
	s.stderr = &procStreamReader{buf: s.stderrBuf}

	// Credit-on-consume pump: credits are granted strictly after Stdout().Read
	// consumes bytes. On transient ProcCredit failure, uncredited bytes are
	// restored and retried with backoff; persistent failures tear down ONLY
	// this proc asynchronously so it never stalls silently.
	go func() {
		defer close(s.creditDone)
		consecutiveErrs := 0
		for {
			select {
			case <-s.creditNotifyCh:
				for {
					if s.exited.Load() || procCtx.Err() != nil {
						return
					}
					cur := s.uncredited.Load()
					if cur < int64(creditThreshold) {
						break
					}
					if !s.uncredited.CompareAndSwap(cur, 0) {
						continue
					}
					cCtx, cCancel := context.WithTimeout(procCtx, defaultProcCreditRPCTimeout)
					cerr := grantCredit(cCtx, sandboxdriver.ProcCreditReq{
						SandboxID: sbID,
						ProcID:    procID,
						Bytes:     int(cur),
					})
					cCancel()
					if cerr != nil {
						if procCtx.Err() != nil || s.exited.Load() || errors.Is(cerr, sandboxdriver.ErrNotFound) || errors.Is(cerr, ErrSandboxSuspended) {
							// Process already exited on the driver side (or sandbox suspended); leave any unread
							// stdout tail intact so Readers drain cleanly to EOF.
							return
						}
						// Restore ungranted credits so they are never silently lost.
						s.uncredited.Add(cur)
						consecutiveErrs++
						if consecutiveErrs >= maxConsecutiveProcCreditErrs {
							s.triggerAsyncTeardown(fmt.Errorf("%w: %v", ErrProcCreditGrantFailed, cerr))
							return
						}
						retryTimer := time.NewTimer(creditBackoff)
						select {
						case <-retryTimer.C:
						case <-procCtx.Done():
							retryTimer.Stop()
							return
						}
						select {
						case s.creditNotifyCh <- struct{}{}:
						default:
						}
						break
					}
					consecutiveErrs = 0
					break
				}
			case <-procCtx.Done():
				return
			}
		}
	}()

	unsubFn := client.SubscribeProc(
		procID,
		func(n sandboxdriver.ProcOutputNotif) {
			if n.SandboxID != sbID {
				return
			}
			raw, derr := base64.StdEncoding.DecodeString(n.DataB64)
			if derr != nil || len(raw) == 0 {
				return
			}
			if unsafeBlockingProcStdoutMutant.Load() {
				// Test-only mutant: intentionally blocks shared notifLoop when full.
				s.stdoutBuf.pushBlockingForTest(procCtx, raw)
				return
			}
			// NEVER block the shared sandboxdriver.Client notifLoop.
			if !s.stdoutBuf.PushNonBlocking(raw) {
				s.triggerAsyncTeardown(ErrProcStdoutOverflow)
			}
		},
		func(n sandboxdriver.ProcOutputNotif) {
			if n.SandboxID != sbID {
				return
			}
			raw, derr := base64.StdEncoding.DecodeString(n.DataB64)
			if derr != nil || len(raw) == 0 {
				return
			}
			// Non-blocking stderr push: drop excess beyond cap instead of blocking notifLoop.
			_ = s.stderrBuf.PushNonBlocking(raw)
		},
		func(n sandboxdriver.ProcExitNotif) {
			if n.SandboxID != sbID {
				return
			}
			var exitErr error
			if strings.TrimSpace(n.Error) != "" {
				exitErr = errors.New(redact.ScrubLogSecrets(n.Error))
			}
			s.finishExit(n.ExitCode, exitErr, false, true)
		},
		func(lerr error) {
			if lerr == nil {
				lerr = ErrDriverLost
			}
			s.finishExit(-1, lerr, true, false)
		},
	)
	s.setUnsub(unsubFn)

	return s, nil
}

// ProcStream is a hardened, race-free handle to a remote proc.spawn process.
// Notification callbacks never block the shared driver client notification loop;
// stdout credits are granted strictly on Read consume with restore/retry on
// transient failures; stdin writes enforce a bounded per-write RPC deadline.
type ProcStream struct {
	client            *sandboxdriver.Client
	sandboxID         string
	procID            string
	beforeRPC         func(method string) error
	ctx               context.Context
	cancel            context.CancelFunc
	stdinWriteTimeout time.Duration

	stdoutBuf *boundedByteBuffer
	stderrBuf *boundedByteBuffer
	stdin     *procStreamStdin
	stdout    *procStreamReader
	stderr    *procStreamReader

	uncredited     atomic.Int64
	creditNotifyCh chan struct{}
	creditDone     chan struct{}

	unsubMu     sync.Mutex
	unsub       func()
	unsubWanted bool

	alive       atomic.Bool
	exited      atomic.Bool
	stdinClosed atomic.Bool

	stdinCloseOnce sync.Once
	stdinCloseErr  error

	abortOnce sync.Once
	abortMu   sync.Mutex
	abortErr  error

	exitOnce sync.Once
	exitCh   chan struct{}
	exitCode int
	exitErr  error

	closeOnce sync.Once
	closeErr  error
}

// ProcID returns the driver-assigned process identifier.
func (s *ProcStream) ProcID() string {
	if s == nil {
		return ""
	}
	return s.procID
}

// SandboxID returns the sandbox identifier owning this process.
func (s *ProcStream) SandboxID() string {
	if s == nil {
		return ""
	}
	return s.sandboxID
}

// Alive reports whether the process has not yet exited or been torn down.
func (s *ProcStream) Alive() bool {
	if s == nil {
		return false
	}
	return s.alive.Load()
}

// Stdin returns the binary-safe stdin writer with a bounded per-Write deadline.
// Closing Stdin calls CloseStdin.
func (s *ProcStream) Stdin() io.WriteCloser {
	return s.stdin
}

// Stdout returns the binary-safe stdout reader backed by a bounded non-blocking
// handoff buffer and credit-on-consume flow control.
func (s *ProcStream) Stdout() io.ReadCloser {
	return s.stdout
}

// Stderr returns the bounded stderr reader (capped at 64 KiB by default).
func (s *ProcStream) Stderr() io.ReadCloser {
	return s.stderr
}

// Signal delivers a normalized signal ("SIGTERM", "SIGKILL", or "SIGINT") to
// the remote process via proc.kill.
func (s *ProcStream) Signal(sig string) error {
	if s == nil {
		return nil
	}
	norm, err := sandboxdriver.NormalizeProcSignal(sig)
	if err != nil {
		return err
	}
	if s.beforeRPC != nil {
		if err := s.beforeRPC(sandboxdriver.MethodProcKill); err != nil {
			return err
		}
	}
	if s.exited.Load() {
		return nil
	}
	if s.client == nil || !s.client.Alive() {
		return ErrDriverLost
	}
	kCtx, cancel := context.WithTimeout(context.Background(), defaultProcSignalRPCTimeout)
	defer cancel()
	_, err = s.client.ProcKill(kCtx, sandboxdriver.ProcKillReq{
		SandboxID: s.sandboxID,
		ProcID:    s.procID,
		Signal:    norm,
	})
	if errors.Is(err, sandboxdriver.ErrNotFound) && s.exited.Load() {
		return nil
	}
	return err
}

// Kill immediately sends SIGKILL to the remote process.
func (s *ProcStream) Kill() error {
	return s.Signal("SIGKILL")
}

// CloseStdin idempotently closes the remote process's stdin pipe via proc.close_stdin.
func (s *ProcStream) CloseStdin() error {
	if s == nil {
		return nil
	}
	if s.beforeRPC != nil {
		if err := s.beforeRPC(sandboxdriver.MethodProcCloseStdin); err != nil {
			return err
		}
	}
	s.stdinCloseOnce.Do(func() {
		s.stdinClosed.Store(true)
		if s.exited.Load() {
			return
		}
		if s.client == nil || !s.client.Alive() {
			s.stdinCloseErr = ErrDriverLost
			return
		}
		cCtx, cancel := context.WithTimeout(context.Background(), s.stdinWriteTimeout)
		defer cancel()
		_, err := s.client.ProcCloseStdin(cCtx, sandboxdriver.ProcCloseStdinReq{
			SandboxID: s.sandboxID,
			ProcID:    s.procID,
		})
		if errors.Is(err, sandboxdriver.ErrNotFound) && s.exited.Load() {
			return
		}
		s.stdinCloseErr = err
	})
	return s.stdinCloseErr
}

// Wait blocks until the remote process exits (or is torn down due to overflow,
// persistent credit grant failure, driver loss, or Close) and returns the exit
// code and terminal error.
func (s *ProcStream) Wait() (int, error) {
	if s == nil {
		return -1, errors.New("nil ProcStream")
	}
	<-s.exitCh
	return s.exitCode, s.exitErr
}

// Close idempotently tears down the remote process (best-effort close_stdin,
// then SIGTERM -> grace -> SIGKILL each with its own fresh timeout context),
// unsubscribes callbacks, and stops the credit pump without leaking goroutines.
// Returns a non-nil error if process termination could not be confirmed.
func (s *ProcStream) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.alive.Store(false)
		s.cancel()

		s.abortMu.Lock()
		cause := s.abortErr
		s.abortMu.Unlock()

		if cause != nil {
			s.stdoutBuf.Abort(cause)
			s.stderrBuf.Abort(cause)
		} else if !s.exited.Load() {
			s.stdoutBuf.Abort(io.EOF)
			s.stderrBuf.Abort(io.EOF)
		}

		confirmed := s.exited.Load()
		var killFailErr error

		if !confirmed {
			if s.client == nil || !s.client.Alive() {
				killFailErr = ErrDriverLost
			} else if s.beforeRPC != nil && s.beforeRPC(sandboxdriver.MethodProcKill) != nil {
				// Sandbox is suspended; driver has already terminated spawned processes on suspend
				// and proc.* RPCs are forbidden while suspended (proposal 6.2).
				confirmed = true
			} else {
				// Best-effort close_stdin with its own short timeout so a stalled
				// stdin write can never starve SIGTERM / SIGKILL delivery.
				csCtx, csCancel := context.WithTimeout(context.Background(), defaultProcCloseStdinTimeout)
				_, _ = s.client.ProcCloseStdin(csCtx, sandboxdriver.ProcCloseStdinReq{
					SandboxID: s.sandboxID,
					ProcID:    s.procID,
				})
				csCancel()

				// Fresh timeout context for SIGTERM.
				termCtx, termCancel := context.WithTimeout(context.Background(), defaultProcCloseRPCTimeout)
				_, termErr := s.client.ProcKill(termCtx, sandboxdriver.ProcKillReq{
					SandboxID: s.sandboxID,
					ProcID:    s.procID,
					Signal:    "SIGTERM",
				})
				termCancel()
				if errors.Is(termErr, sandboxdriver.ErrNotFound) {
					confirmed = true
				}

				if !confirmed {
					grace := time.NewTimer(defaultProcKillGrace)
					select {
					case <-s.exitCh:
						grace.Stop()
						confirmed = s.exited.Load()
					case <-grace.C:
					}
				}

				// ALWAYS attempt SIGKILL with its own fresh context if still not confirmed exited.
				if !confirmed {
					killCtx, killCancel := context.WithTimeout(context.Background(), defaultProcCloseRPCTimeout)
					_, kerr := s.client.ProcKill(killCtx, sandboxdriver.ProcKillReq{
						SandboxID: s.sandboxID,
						ProcID:    s.procID,
						Signal:    "SIGKILL",
					})
					killCancel()
					if kerr == nil || errors.Is(kerr, sandboxdriver.ErrNotFound) {
						confirmed = true
						killWait := time.NewTimer(defaultProcKillGrace)
						select {
						case <-s.exitCh:
							killWait.Stop()
						case <-killWait.C:
						}
					} else {
						killFailErr = fmt.Errorf("proc.kill SIGKILL failed: %w", kerr)
					}
				}
			}
		}

		s.runUnsub()
		<-s.creditDone

		if killFailErr != nil && !s.exited.Load() {
			s.closeErr = killFailErr
			if cause != nil {
				s.finishExit(-1, cause, true, false)
			} else {
				s.finishExit(-1, killFailErr, true, false)
			}
			return
		}
		if cause != nil {
			s.finishExit(-1, cause, true, confirmed)
		} else {
			s.finishExit(-1, context.Canceled, true, confirmed)
		}
	})
	return s.closeErr
}

func (s *ProcStream) setUnsub(fn func()) {
	s.unsubMu.Lock()
	if s.unsubWanted {
		s.unsubMu.Unlock()
		if fn != nil {
			fn()
		}
		return
	}
	s.unsub = fn
	s.unsubMu.Unlock()
}

func (s *ProcStream) runUnsub() {
	s.unsubMu.Lock()
	s.unsubWanted = true
	fn := s.unsub
	s.unsub = nil
	s.unsubMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *ProcStream) triggerAsyncTeardown(cause error) {
	s.abortOnce.Do(func() {
		s.abortMu.Lock()
		s.abortErr = cause
		s.abortMu.Unlock()
		s.alive.Store(false)
		s.stdoutBuf.Abort(cause)
		s.stderrBuf.Abort(cause)
		go func() {
			_ = s.Close()
		}()
	})
}

func (s *ProcStream) finishExit(code int, err error, abortBuffers bool, confirmedExited bool) {
	if confirmedExited {
		s.exited.Store(true)
	}
	s.alive.Store(false)
	s.exitOnce.Do(func() {
		s.abortMu.Lock()
		cause := s.abortErr
		s.abortMu.Unlock()
		if cause != nil {
			s.exitCode = -1
			s.exitErr = cause
			s.stdoutBuf.Abort(cause)
			s.stderrBuf.Abort(cause)
		} else {
			s.exitCode = code
			s.exitErr = err
			if abortBuffers {
				bufErr := err
				if bufErr == nil {
					bufErr = io.EOF
				}
				s.stdoutBuf.Abort(bufErr)
				s.stderrBuf.Abort(bufErr)
			} else {
				// Normal proc.exit: allow Readers to drain all already-queued
				// stdout/stderr bytes before observing io.EOF.
				s.stdoutBuf.FinishEOF()
				s.stderrBuf.FinishEOF()
			}
		}
		s.runUnsub()
		s.cancel()
		close(s.exitCh)
	})
}

type procStreamStdin struct {
	stream *ProcStream
}

func (w *procStreamStdin) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s := w.stream
	if s.beforeRPC != nil {
		if err := s.beforeRPC(sandboxdriver.MethodProcWrite); err != nil {
			return 0, err
		}
	}
	if s.stdinClosed.Load() {
		return 0, io.ErrClosedPipe
	}
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	wCtx, cancel := context.WithTimeout(s.ctx, s.stdinWriteTimeout)
	defer cancel()

	written := 0
	for written < len(p) {
		if s.beforeRPC != nil {
			if err := s.beforeRPC(sandboxdriver.MethodProcWrite); err != nil {
				return written, err
			}
		}
		end := written + defaultProcWriteChunkBytes
		if end > len(p) {
			end = len(p)
		}
		chunk := p[written:end]
		resp, err := s.client.ProcWrite(wCtx, sandboxdriver.ProcWriteReq{
			SandboxID: s.sandboxID,
			ProcID:    s.procID,
			DataB64:   base64.StdEncoding.EncodeToString(chunk),
		})
		if err != nil {
			return written, err
		}
		if resp.BytesWritten <= 0 || resp.BytesWritten > len(chunk) {
			return written, fmt.Errorf("proc.write returned invalid bytes_written=%d for chunk len=%d", resp.BytesWritten, len(chunk))
		}
		written += resp.BytesWritten
	}
	return written, nil
}

func (w *procStreamStdin) Close() error {
	return w.stream.CloseStdin()
}

type procStreamReader struct {
	buf *boundedByteBuffer
}

func (r *procStreamReader) Read(p []byte) (int, error) {
	return r.buf.Read(p)
}

func (r *procStreamReader) Close() error {
	r.buf.Abort(io.ErrClosedPipe)
	return nil
}

// boundedByteBuffer is a bounded, non-blocking-push byte queue bridging
// proc.stdout / proc.stderr notifications to io.Reader without ever blocking
// the driver client's shared notification loop.
type boundedByteBuffer struct {
	mu         sync.Mutex
	cond       *sync.Cond
	chunks     [][]byte
	headOff    int
	queued     int
	maxBytes   int
	maxChunks  int
	closed     bool
	aborted    bool
	closeErr   error
	onConsumed func(int)
}

func newBoundedByteBuffer(maxBytes, maxChunks int, onConsumed func(int)) *boundedByteBuffer {
	b := &boundedByteBuffer{
		maxBytes:   maxBytes,
		maxChunks:  maxChunks,
		onConsumed: onConsumed,
	}
	b.cond = sync.NewCond(&b.mu)
	return b
}

// PushNonBlocking enqueues data without blocking, coalescing small consecutive
// writes into bounded 32 KiB tail blocks so honest line-by-line output stays
// compact and never trips an artificial chunk cap inside its byte budget.
// Returns false if the buffer is closed/aborted or would exceed its byte limit
// (or optional explicit coalesced chunk limit).
func (b *boundedByteBuffer) PushNonBlocking(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	b.mu.Lock()
	if b.closed || b.aborted || b.queued+len(data) > b.maxBytes {
		b.mu.Unlock()
		return false
	}
	if !b.appendCoalescedLocked(data) {
		b.mu.Unlock()
		return false
	}
	b.cond.Signal()
	b.mu.Unlock()
	return true
}

func (b *boundedByteBuffer) appendCoalescedLocked(data []byte) bool {
	if n := len(b.chunks); n > 0 {
		tail := b.chunks[n-1]
		if len(tail)+len(data) <= boundedChunkCoalesceBytes {
			b.chunks[n-1] = append(tail, data...)
			b.queued += len(data)
			return true
		}
	}
	if b.maxChunks > 0 && len(b.chunks) >= b.maxChunks {
		return false
	}
	initCap := len(data)
	if initCap < boundedChunkCoalesceBytes && b.maxBytes >= boundedChunkCoalesceBytes {
		initCap = boundedChunkCoalesceBytes
	}
	cp := make([]byte, len(data), initCap)
	copy(cp, data)
	b.chunks = append(b.chunks, cp)
	b.queued += len(cp)
	return true
}

// pushBlockingForTest is used ONLY when unsafeBlockingProcStdoutMutant is set.
func (b *boundedByteBuffer) pushBlockingForTest(ctx context.Context, data []byte) {
	if len(data) == 0 {
		return
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			b.mu.Lock()
			b.cond.Broadcast()
			b.mu.Unlock()
		case <-done:
		}
	}()
	defer close(done)

	b.mu.Lock()
	for !b.closed && !b.aborted && ctx.Err() == nil && (b.queued+len(data) > b.maxBytes || (b.maxChunks > 0 && len(b.chunks) >= b.maxChunks)) {
		// Signalled under b.mu immediately before cond.Wait releases it, so an
		// observer that sees the count rise knows this goroutine is parked.
		unsafeBlockingProcStdoutMutantEngaged.Add(1)
		b.cond.Wait()
	}
	if b.closed || b.aborted || ctx.Err() != nil {
		b.mu.Unlock()
		return
	}
	_ = b.appendCoalescedLocked(data)
	b.cond.Signal()
	b.mu.Unlock()
}

// FinishEOF marks the end of stream while preserving all already-queued bytes
// so Readers drain completely before receiving io.EOF.
func (b *boundedByteBuffer) FinishEOF() {
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		b.closeErr = io.EOF
	}
	b.cond.Broadcast()
	b.mu.Unlock()
}

// Abort immediately terminates the buffer with err, discarding unread bytes and
// waking all blocked Readers.
func (b *boundedByteBuffer) Abort(err error) {
	if err == nil {
		err = io.EOF
	}
	b.mu.Lock()
	if !b.aborted {
		b.aborted = true
		b.closed = true
		b.closeErr = err
		b.chunks = nil
		b.headOff = 0
		b.queued = 0
	}
	b.cond.Broadcast()
	b.mu.Unlock()
}

// Read returns buffered bytes, blocking until data arrives, EOF, or Abort.
// Calls onConsumed strictly after consuming bytes out of the buffer.
func (b *boundedByteBuffer) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b.mu.Lock()
	for len(b.chunks) == 0 && !b.closed && !b.aborted {
		b.cond.Wait()
	}
	if b.aborted {
		err := b.closeErr
		b.mu.Unlock()
		return 0, err
	}
	if len(b.chunks) == 0 {
		err := b.closeErr
		if err == nil {
			err = io.EOF
		}
		b.mu.Unlock()
		return 0, err
	}
	head := b.chunks[0]
	n := copy(p, head[b.headOff:])
	b.headOff += n
	b.queued -= n
	if b.headOff >= len(head) {
		b.chunks[0] = nil
		b.chunks = b.chunks[1:]
		b.headOff = 0
	}
	b.cond.Broadcast()
	b.mu.Unlock()

	if n > 0 && b.onConsumed != nil {
		b.onConsumed(n)
	}
	return n, nil
}
