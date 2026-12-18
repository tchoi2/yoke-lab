package sandboxdriver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxCapturedStderrBytes = 64 * 1024
	maxEarlyPTYGlobalBytes = 4 * 1024 * 1024
	maxEarlyPTYIDs         = 32
	maxEarlyPTYItemsPerID  = 1024
	maxNotifQueueLen       = 4096

	// DefaultMaxMissedKeepalives is the default number of consecutive keepalive
	// failures/timeouts before a stalled driver is marked lost and terminated.
	DefaultMaxMissedKeepalives = 2
)

// ClientConfig configures an out-of-process or stream-backed sandbox driver client.
type ClientConfig struct {
	// Command is the driver executable path (required for StartClient).
	Command string
	// Args are optional CLI arguments passed to the driver executable.
	Args []string
	// Dir optionally sets the working directory of the driver process.
	Dir string
	// Env optionally provides explicit environment variables for the driver subprocess,
	// merged on top of a minimal safe parent runtime allowlist (PATH, HOME, TMPDIR,
	// LANG, LC_*). Control-plane authority vars (YOKE_AUTH_TOKEN, YOKE_TOKEN,
	// YOKE_SOCKET, etc.) are always stripped even if listed here. Backend/provider
	// credentials for the driver belong strictly here on the driver host process
	// ONLY; they are NEVER forwarded inside sandbox.create, exec.run, or pty.open.
	Env []string

	// KeepaliveInterval sets the periodic stream.keepalive cadence.
	// Defaults to DefaultKeepaliveInterval (60s) and must be within [60s, 120s]
	// unless AllowShortKeepaliveForTesting is explicitly true.
	KeepaliveInterval time.Duration
	// AllowShortKeepaliveForTesting permits sub-60s keepalive intervals in tests only.
	AllowShortKeepaliveForTesting bool
	// DisableKeepalive disables the background periodic keepalive ticker.
	DisableKeepalive bool
	// KeepaliveTimeout bounds each individual stream.keepalive RPC.
	KeepaliveTimeout time.Duration
	// MaxMissedKeepalives sets how many consecutive keepalive timeouts/errors
	// mark the driver lost and terminate the subprocess (default 2).
	MaxMissedKeepalives int

	// MaxMessageBytes bounds single NDJSON frame sizes (default 64 MiB).
	MaxMessageBytes int
	// RejectSecretEnv fails closed with ErrSecretRejected instead of silently
	// stripping forbidden credential keys from sandbox.create/exec.run/pty.open env.
	RejectSecretEnv bool

	// ClientName and ClientVersion identify the control plane during driver.handshake.
	ClientName    string
	ClientVersion string

	// Optional callbacks invoked on asynchronous driver notifications and diagnostics.
	OnNotification func(method string, params json.RawMessage)
	OnPTYOutput    func(PTYOutputNotif)
	OnPTYExit      func(PTYExitNotif)
	OnProcStdout   func(ProcOutputNotif)
	OnProcStderr   func(ProcOutputNotif)
	OnProcExit     func(ProcExitNotif)
	OnSandboxState func(SandboxStateNotif)
	OnKeepalive    func(KeepaliveResp, error)
	// OnStderr receives diagnostic lines from the driver's stderr (never parsed as RPC).
	OnStderr func(line string)
}

type rpcResult struct {
	raw json.RawMessage
	err error
}

type pendingCall struct {
	ch            chan rpcResult
	attachBarrier *streamAttachBarrier
}

type queuedNotif struct {
	method  string
	params  json.RawMessage
	enqID   uint64
	barrier *streamAttachBarrier
}

type streamAttachBarrier struct {
	streamID  string
	sandboxID string
	afterSeq  uint64

	buffered      []earlyPTYItem
	bufferedBytes int
	resp          *StreamAttachResp
	finished      bool
	done          chan struct{}
	closeOnce     sync.Once
}

func (b *streamAttachBarrier) signalDone() {
	b.closeOnce.Do(func() {
		close(b.done)
	})
}

type earlyPTYItem struct {
	output *PTYOutputNotif
	exit   *PTYExitNotif
}

func (it earlyPTYItem) seq() uint64 {
	if it.output != nil {
		return it.output.Seq
	}
	if it.exit != nil {
		return it.exit.Seq
	}
	return 0
}

func (it earlyPTYItem) dataBytes() int {
	if it.output != nil {
		return len(it.output.DataB64)
	}
	return 0
}

type earlyPTYBuf struct {
	items   []earlyPTYItem
	bytes   int
	hasExit bool
}

type ptySubscriber struct {
	mu       sync.Mutex
	onOut    func(PTYOutputNotif)
	onExit   func(PTYExitNotif)
	onLost   func(error)
	minEnqID uint64
	closed   atomic.Bool
}

type earlyProcItem struct {
	stdout *ProcOutputNotif
	stderr *ProcOutputNotif
	exit   *ProcExitNotif
}

type earlyProcBuf struct {
	items     []earlyProcItem
	bytes     int
	hasExit   bool
	createdAt time.Time
}

type procSubscriber struct {
	mu       sync.Mutex
	onStdout func(ProcOutputNotif)
	onStderr func(ProcOutputNotif)
	onExit   func(ProcExitNotif)
	onLost   func(error)
	closed   atomic.Bool
}

type stateSubscriber struct {
	id uint64
	fn func(SandboxStateNotif)
}

type lostSubscriber struct {
	id uint64
	fn func(error)
}

// Client manages a single out-of-process sandbox driver speaking yoke.sandbox.driver/v1
// over NDJSON JSON-RPC 2.0 on stdio. It multiplexes concurrent RPCs safely under -race,
// enforces zero-secret env scrubbing, emits periodic application keepalives, and fails
// closed on all in-flight and subsequent calls if the driver subprocess dies.
type Client struct {
	cfg    ClientConfig
	fw     *FrameWriter
	fr     *FrameReader
	closer io.Closer // stdin writer (closed on shutdown)
	readR  io.Closer // stdout reader (closed when process dies)
	errR   io.Closer // stderr reader (optional)
	cmd    *exec.Cmd

	nextID        atomic.Int64
	keepaliveSeq  atomic.Uint64
	keepaliveHits atomic.Int64
	enqSeq        atomic.Uint64

	mu      sync.Mutex
	pending map[int64]pendingCall
	lost    bool
	lostErr error
	lostCh  chan struct{}
	closed  bool

	handshakeMu sync.RWMutex
	handshake   *HandshakeResp

	notifMu   sync.Mutex
	notifCond *sync.Cond
	notifQ    []queuedNotif
	notifStop bool

	ptyMu           sync.Mutex
	ptyLost         bool
	ptyLostErr      error
	ptySubs         map[string]*ptySubscriber
	streamSubs      map[string]*ptySubscriber
	earlyPTY        map[string]*earlyPTYBuf
	earlyStreamKey  map[string]string
	earlyPTYBytes   int
	detachedKeys    map[string]struct{}
	attachedStreams map[string]struct{}
	streamToPTY     map[string]string
	streamSandbox   map[string]string
	attaching       map[string]*streamAttachBarrier
	streamCursor    map[string]uint64

	procMu         sync.Mutex
	procLost       bool
	procLostErr    error
	procSubs       map[string]*procSubscriber
	earlyProc      map[string]*earlyProcBuf
	earlyProcBytes int
	detachedProcs  map[string]struct{}

	subMu      sync.Mutex
	nextSubID  uint64
	stateSubs  map[uint64]stateSubscriber
	lostSubs   map[uint64]lostSubscriber
	stderrMu   sync.Mutex
	stderrBuf  bytes.Buffer
	kaOnce     sync.Once
	kaCancel   context.CancelFunc
	kaDone     chan struct{}
	waitDone   chan struct{}
	readDone   chan struct{}
	stderrDone chan struct{}
	notifDone  chan struct{}
	closeOnce  sync.Once
}

// StartClient spawns the configured driver subprocess and initializes the RPC transport.
func StartClient(ctx context.Context, cfg ClientConfig) (*Client, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(cfg.Command) == "" {
		return nil, fmt.Errorf("sandbox driver command is required")
	}
	normCfg, err := normalizeClientConfig(cfg)
	if err != nil {
		return nil, err
	}

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create driver stdin pipe: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return nil, fmt.Errorf("create driver stdout pipe: %w", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("create driver stderr pipe: %w", err)
	}

	var cmd *exec.Cmd
	env := BuildDriverSubprocessEnv(os.Environ(), normCfg.Env)
	err = RetryStartOnETXTBSY(ctx, func() error {
		c := exec.Command(normCfg.Command, normCfg.Args...)
		if normCfg.Dir != "" {
			c.Dir = normCfg.Dir
		}
		c.Env = env
		c.Stdin = stdinR
		c.Stdout = stdoutW
		c.Stderr = stderrW
		configureSubprocessAttr(c)
		if serr := c.Start(); serr != nil {
			return serr
		}
		cmd = c
		return nil
	})
	if err != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		return nil, fmt.Errorf("start sandbox driver %q: %w", normCfg.Command, err)
	}

	// Close child-owned pipe ends in the parent so EOF propagates cleanly on exit.
	_ = stdinR.Close()
	_ = stdoutW.Close()
	_ = stderrW.Close()

	c := newClientCore(stdoutR, stdinW, normCfg)
	c.cmd = cmd
	c.readR = stdoutR
	c.errR = stderrR
	c.stderrDone = make(chan struct{})
	c.waitDone = make(chan struct{})

	go c.stderrLoop(stderrR)
	go c.waitLoop()
	return c, nil
}

// RetryStartOnETXTBSY retries exec.Cmd.Start on transient Linux ETXTBSY errors,
// which occur when another goroutine forks between a newly written script/binary's
// open(O_WRONLY) and close() and the child has not yet completed execve().
func RetryStartOnETXTBSY(ctx context.Context, start func() error) error {
	const maxAttempts = 20
	delay := 5 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := start()
		if err == nil || !isETXTBSY(err) {
			return err
		}
		lastErr = err
		if attempt == maxAttempts-1 {
			break
		}
		timer := time.NewTimer(delay)
		if ctx != nil {
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		} else {
			<-timer.C
		}
		if delay < 50*time.Millisecond {
			delay *= 2
			if delay > 50*time.Millisecond {
				delay = 50 * time.Millisecond
			}
		}
	}
	return lastErr
}

// NewClientFromStreams wraps an existing bidirectional stdio/pipe pair (for in-process
// tests or custom transports) in a full sandboxdriver.Client.
func NewClientFromStreams(r io.Reader, w io.WriteCloser, cfg ClientConfig) (*Client, error) {
	if r == nil || w == nil {
		return nil, fmt.Errorf("reader and writer are required")
	}
	normCfg, err := normalizeClientConfig(cfg)
	if err != nil {
		return nil, err
	}
	c := newClientCore(r, w, normCfg)
	if rc, ok := r.(io.Closer); ok {
		c.readR = rc
	}
	return c, nil
}

func normalizeClientConfig(cfg ClientConfig) (ClientConfig, error) {
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if cfg.ClientName == "" {
		cfg.ClientName = "yoke"
	}
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = "1.0.0"
	}
	if !cfg.DisableKeepalive {
		if cfg.KeepaliveInterval == 0 {
			cfg.KeepaliveInterval = DefaultKeepaliveInterval
		}
		if cfg.KeepaliveInterval < 0 {
			return cfg, fmt.Errorf("%w: negative duration %s", ErrInvalidKeepaliveInterval, cfg.KeepaliveInterval)
		}
		if !cfg.AllowShortKeepaliveForTesting {
			if err := ValidateKeepaliveInterval(cfg.KeepaliveInterval); err != nil {
				return cfg, err
			}
		}
	}
	if cfg.KeepaliveTimeout <= 0 {
		if cfg.KeepaliveInterval > 0 && cfg.KeepaliveInterval < 15*time.Second {
			cfg.KeepaliveTimeout = 5 * time.Second
		} else {
			cfg.KeepaliveTimeout = 15 * time.Second
		}
	}
	if cfg.MaxMissedKeepalives <= 0 {
		cfg.MaxMissedKeepalives = DefaultMaxMissedKeepalives
	}
	return cfg, nil
}

func newClientCore(r io.Reader, w io.WriteCloser, cfg ClientConfig) *Client {
	c := &Client{
		cfg:             cfg,
		fw:              NewFrameWriter(w, cfg.MaxMessageBytes),
		fr:              NewFrameReader(r, cfg.MaxMessageBytes),
		closer:          w,
		pending:         make(map[int64]pendingCall),
		lostCh:          make(chan struct{}),
		ptySubs:         make(map[string]*ptySubscriber),
		streamSubs:      make(map[string]*ptySubscriber),
		earlyPTY:        make(map[string]*earlyPTYBuf),
		earlyStreamKey:  make(map[string]string),
		detachedKeys:    make(map[string]struct{}),
		attachedStreams: make(map[string]struct{}),
		streamToPTY:     make(map[string]string),
		streamSandbox:   make(map[string]string),
		attaching:       make(map[string]*streamAttachBarrier),
		streamCursor:    make(map[string]uint64),
		procSubs:        make(map[string]*procSubscriber),
		earlyProc:       make(map[string]*earlyProcBuf),
		detachedProcs:   make(map[string]struct{}),
		stateSubs:       make(map[uint64]stateSubscriber),
		lostSubs:        make(map[uint64]lostSubscriber),
		readDone:        make(chan struct{}),
		notifDone:       make(chan struct{}),
	}
	c.notifCond = sync.NewCond(&c.notifMu)
	go c.notifLoop()
	go c.readLoop()
	return c
}

// PID returns the driver subprocess PID, or 0 for stream-backed clients.
func (c *Client) PID() int {
	if c.cmd == nil || c.cmd.Process == nil {
		return 0
	}
	return c.cmd.Process.Pid
}

// Alive reports whether the driver transport is still healthy.
func (c *Client) Alive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.lost && !c.closed
}

// Err returns the terminal ErrDriverLost error once the driver disconnects, or nil while healthy.
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lostErr
}

// Lost returns a channel closed when the driver transport is lost or closed.
func (c *Client) Lost() <-chan struct{} {
	return c.lostCh
}

// KeepaliveCount returns the number of successful stream.keepalive round-trips completed.
func (c *Client) KeepaliveCount() int64 {
	return c.keepaliveHits.Load()
}

func cloneHandshakeResp(h HandshakeResp) HandshakeResp {
	cp := h
	cp.IsolationLevels = append([]string(nil), h.IsolationLevels...)
	cp.Capabilities.SleepTiers = cloneSleepTiersCapability(h.Capabilities.SleepTiers)
	if h.Capabilities.GitWorkspace != nil {
		cp.Capabilities.GitWorkspace = BoolPtr(*h.Capabilities.GitWorkspace)
	}
	return cp
}

// HandshakeInfo returns the cached driver.handshake response if Handshake has completed.
func (c *Client) HandshakeInfo() (HandshakeResp, bool) {
	c.handshakeMu.RLock()
	defer c.handshakeMu.RUnlock()
	if c.handshake == nil {
		return HandshakeResp{}, false
	}
	return cloneHandshakeResp(*c.handshake), true
}

// Stderr returns the bounded diagnostic stderr captured from the driver subprocess.
func (c *Client) Stderr() string {
	c.stderrMu.Lock()
	defer c.stderrMu.Unlock()
	return c.stderrBuf.String()
}

// SubscribeState registers a callback invoked on every sandbox.state notification.
func (c *Client) SubscribeState(fn func(SandboxStateNotif)) (unsub func()) {
	if fn == nil {
		return func() {}
	}
	c.subMu.Lock()
	c.nextSubID++
	id := c.nextSubID
	c.stateSubs[id] = stateSubscriber{id: id, fn: fn}
	c.subMu.Unlock()
	return func() {
		c.subMu.Lock()
		delete(c.stateSubs, id)
		c.subMu.Unlock()
	}
}

// SubscribeLost registers a callback invoked once if/when the driver transport dies.
// If the driver is already lost, fn is invoked immediately in a separate goroutine.
func (c *Client) SubscribeLost(fn func(error)) (unsub func()) {
	if fn == nil {
		return func() {}
	}
	c.mu.Lock()
	if c.lost {
		lerr := c.lostErr
		c.mu.Unlock()
		go fn(lerr)
		return func() {}
	}
	c.subMu.Lock()
	c.nextSubID++
	id := c.nextSubID
	c.lostSubs[id] = lostSubscriber{id: id, fn: fn}
	c.subMu.Unlock()
	c.mu.Unlock()
	return func() {
		c.subMu.Lock()
		delete(c.lostSubs, id)
		c.subMu.Unlock()
	}
}

// SubscribePTY attaches ordered output, exit, and driver-loss callbacks for ptyID,
// replaying any early notifications received before SubscribePTY was called.
func (c *Client) SubscribePTY(
	ptyID string,
	onOut func(PTYOutputNotif),
	onExit func(PTYExitNotif),
	onLost func(error),
) (unsub func()) {
	sub := &ptySubscriber{
		onOut:  onOut,
		onExit: onExit,
		onLost: onLost,
	}

	c.ptyMu.Lock()
	alreadyLost := c.ptyLost
	lerr := c.ptyLostErr
	wasDetached := c.clearDetachedForPTYLocked(ptyID)
	if wasDetached {
		sub.minEnqID = c.enqSeq.Load() + 1
	}
	early := c.earlyPTY[ptyID]
	if early != nil {
		c.earlyPTYBytes -= early.bytes
		if c.earlyPTYBytes < 0 {
			c.earlyPTYBytes = 0
		}
		delete(c.earlyPTY, ptyID)
		c.removeEarlyStreamKeyByPTYLocked(ptyID)
	}
	sub.mu.Lock()
	if !alreadyLost {
		c.ptySubs[ptyID] = sub
	}
	c.ptyMu.Unlock()

	if early != nil {
		for _, item := range early.items {
			if sub.closed.Load() {
				break
			}
			if item.output != nil && sub.onOut != nil {
				sub.onOut(*item.output)
			}
			if item.exit != nil && sub.onExit != nil && !sub.closed.Load() {
				sub.onExit(*item.exit)
			}
		}
	}
	if alreadyLost && sub.onLost != nil && !sub.closed.Load() {
		sub.onLost(lerr)
	}
	sub.mu.Unlock()

	return func() {
		sub.closed.Store(true)
		c.ptyMu.Lock()
		if cur, ok := c.ptySubs[ptyID]; ok && cur == sub {
			delete(c.ptySubs, ptyID)
			c.markDetachedKeyLocked(ptyID)
		}
		if eb, ok := c.earlyPTY[ptyID]; ok {
			c.earlyPTYBytes -= eb.bytes
			if c.earlyPTYBytes < 0 {
				c.earlyPTYBytes = 0
			}
			delete(c.earlyPTY, ptyID)
			c.removeEarlyStreamKeyByPTYLocked(ptyID)
		}
		c.ptyMu.Unlock()
	}
}

// SubscribeStream attaches ordered output, exit, and driver-loss callbacks for
// a resumable PTY stream_id, replaying any early notifications received before
// SubscribeStream was called.
func (c *Client) SubscribeStream(
	streamID string,
	onOut func(PTYOutputNotif),
	onExit func(PTYExitNotif),
	onLost func(error),
) (unsub func()) {
	sub := &ptySubscriber{
		onOut:  onOut,
		onExit: onExit,
		onLost: onLost,
	}

	c.ptyMu.Lock()
	alreadyLost := c.ptyLost
	lerr := c.ptyLostErr
	wasDetached := c.clearDetachedForStreamLocked(streamID)
	if wasDetached {
		sub.minEnqID = c.enqSeq.Load() + 1
	}
	c.markAttachedStreamLocked(streamID)
	var early *earlyPTYBuf
	if key, ok := c.earlyStreamKey[streamID]; ok {
		early = c.earlyPTY[key]
		if early != nil {
			c.earlyPTYBytes -= early.bytes
			if c.earlyPTYBytes < 0 {
				c.earlyPTYBytes = 0
			}
			delete(c.earlyPTY, key)
		}
		delete(c.earlyStreamKey, streamID)
	} else if eb, ok := c.earlyPTY["stream:"+streamID]; ok {
		early = eb
		c.earlyPTYBytes -= eb.bytes
		if c.earlyPTYBytes < 0 {
			c.earlyPTYBytes = 0
		}
		delete(c.earlyPTY, "stream:"+streamID)
	}
	sub.mu.Lock()
	if !alreadyLost {
		c.streamSubs[streamID] = sub
	}
	c.ptyMu.Unlock()

	if early != nil {
		for _, item := range early.items {
			if sub.closed.Load() {
				break
			}
			if item.output != nil && sub.onOut != nil {
				sub.onOut(*item.output)
			}
			if item.exit != nil && sub.onExit != nil && !sub.closed.Load() {
				sub.onExit(*item.exit)
			}
		}
	}
	if alreadyLost && sub.onLost != nil && !sub.closed.Load() {
		sub.onLost(lerr)
	}
	sub.mu.Unlock()

	return func() {
		sub.closed.Store(true)
		c.ptyMu.Lock()
		if cur, ok := c.streamSubs[streamID]; ok && cur == sub {
			delete(c.streamSubs, streamID)
			delete(c.attachedStreams, streamID)
			c.markDetachedKeyLocked("stream:" + streamID)
		}
		c.clearEarlyForStreamLocked(streamID)
		c.ptyMu.Unlock()
	}
}

// SubscribeProc attaches ordered stdout, stderr, exit, and driver-loss callbacks
// for procID, replaying any early notifications received before SubscribeProc was called.
func (c *Client) SubscribeProc(
	procID string,
	onStdout func(ProcOutputNotif),
	onStderr func(ProcOutputNotif),
	onExit func(ProcExitNotif),
	onLost func(error),
) (unsub func()) {
	sub := &procSubscriber{
		onStdout: onStdout,
		onStderr: onStderr,
		onExit:   onExit,
		onLost:   onLost,
	}

	c.procMu.Lock()
	alreadyLost := c.procLost
	lerr := c.procLostErr
	delete(c.detachedProcs, procID)
	early := c.earlyProc[procID]
	if early != nil {
		c.earlyProcBytes -= early.bytes
		if c.earlyProcBytes < 0 {
			c.earlyProcBytes = 0
		}
		delete(c.earlyProc, procID)
	}
	sub.mu.Lock()
	if !alreadyLost {
		c.procSubs[procID] = sub
	}
	c.procMu.Unlock()

	if early != nil {
		for _, item := range early.items {
			if sub.closed.Load() {
				break
			}
			if item.stdout != nil && sub.onStdout != nil {
				sub.onStdout(*item.stdout)
			}
			if item.stderr != nil && sub.onStderr != nil && !sub.closed.Load() {
				sub.onStderr(*item.stderr)
			}
			if item.exit != nil && sub.onExit != nil && !sub.closed.Load() {
				sub.onExit(*item.exit)
			}
		}
	}
	if alreadyLost && sub.onLost != nil && !sub.closed.Load() {
		sub.onLost(lerr)
	}
	sub.mu.Unlock()

	return func() {
		sub.closed.Store(true)
		c.procMu.Lock()
		if cur, ok := c.procSubs[procID]; ok && cur == sub {
			delete(c.procSubs, procID)
			if len(c.detachedProcs) >= 1024 {
				clear(c.detachedProcs)
			}
			c.detachedProcs[procID] = struct{}{}
		}
		if eb, ok := c.earlyProc[procID]; ok {
			c.earlyProcBytes -= eb.bytes
			if c.earlyProcBytes < 0 {
				c.earlyProcBytes = 0
			}
			delete(c.earlyProc, procID)
		}
		c.procMu.Unlock()
	}
}

const earlyProcStaleTTL = 30 * time.Second

// ensureEarlyProcSlotLocked frees stale/exited earlyProc buffers (e.g. from timed-out
// spawns whose proc_id was never subscribed) so earlyProc slots cannot be exhausted.
func (c *Client) ensureEarlyProcSlotLocked() bool {
	now := time.Now()
	for id, eb := range c.earlyProc {
		if now.Sub(eb.createdAt) >= earlyProcStaleTTL {
			c.earlyProcBytes -= eb.bytes
			delete(c.earlyProc, id)
		}
	}
	if c.earlyProcBytes < 0 {
		c.earlyProcBytes = 0
	}
	if len(c.earlyProc) < maxEarlyPTYIDs {
		return true
	}
	// Evict the oldest exited entry first, then the oldest entry overall.
	var (
		victimID string
		victimTS time.Time
		victimEx bool
		haveVict bool
	)
	for id, eb := range c.earlyProc {
		if !haveVict || (eb.hasExit && !victimEx) || (eb.hasExit == victimEx && eb.createdAt.Before(victimTS)) {
			victimID = id
			victimTS = eb.createdAt
			victimEx = eb.hasExit
			haveVict = true
		}
	}
	if haveVict {
		c.earlyProcBytes -= c.earlyProc[victimID].bytes
		if c.earlyProcBytes < 0 {
			c.earlyProcBytes = 0
		}
		delete(c.earlyProc, victimID)
	}
	return len(c.earlyProc) < maxEarlyPTYIDs
}

func (c *Client) markDetachedKeyLocked(key string) {
	if key == "" {
		return
	}
	if len(c.detachedKeys) >= 1024 {
		c.detachedKeys = make(map[string]struct{})
	}
	c.detachedKeys[key] = struct{}{}
}

func (c *Client) markAttachedStreamLocked(streamID string) {
	if streamID == "" {
		return
	}
	if len(c.attachedStreams) >= 1024 {
		c.attachedStreams = make(map[string]struct{})
	}
	c.attachedStreams[streamID] = struct{}{}
}

func (c *Client) isDetachedLocked(ptyID, streamID string) bool {
	if streamID != "" {
		if _, active := c.attachedStreams[streamID]; active {
			return false
		}
	}
	if ptyID != "" {
		if _, ok := c.detachedKeys[ptyID]; ok {
			return true
		}
	}
	if streamID != "" {
		if _, ok := c.detachedKeys["stream:"+streamID]; ok {
			return true
		}
	}
	return false
}

func (c *Client) clearDetachedForPTYLocked(ptyID string) bool {
	was := false
	if _, ok := c.detachedKeys[ptyID]; ok {
		was = true
		delete(c.detachedKeys, ptyID)
	}
	for sid, pid := range c.streamToPTY {
		if pid == ptyID {
			if _, ok := c.detachedKeys["stream:"+sid]; ok {
				was = true
				delete(c.detachedKeys, "stream:"+sid)
			}
		}
	}
	return was
}

func (c *Client) clearDetachedForStreamLocked(streamID string) bool {
	was := false
	if _, ok := c.detachedKeys["stream:"+streamID]; ok {
		was = true
		delete(c.detachedKeys, "stream:"+streamID)
	}
	if pid, ok := c.streamToPTY[streamID]; ok {
		if _, ok := c.detachedKeys[pid]; ok {
			was = true
			delete(c.detachedKeys, pid)
		}
	}
	return was
}

func (c *Client) clearEarlyForStreamLocked(streamID string) {
	if key, ok := c.earlyStreamKey[streamID]; ok {
		if eb, exists := c.earlyPTY[key]; exists {
			c.earlyPTYBytes -= eb.bytes
			if c.earlyPTYBytes < 0 {
				c.earlyPTYBytes = 0
			}
			delete(c.earlyPTY, key)
		}
		delete(c.earlyStreamKey, streamID)
	}
	if eb, exists := c.earlyPTY["stream:"+streamID]; exists {
		c.earlyPTYBytes -= eb.bytes
		if c.earlyPTYBytes < 0 {
			c.earlyPTYBytes = 0
		}
		delete(c.earlyPTY, "stream:"+streamID)
	}
}

func (c *Client) recordStreamPTYMappingLocked(streamID, ptyID string) {
	if streamID == "" || ptyID == "" {
		return
	}
	if len(c.streamToPTY) >= 1024 {
		c.streamToPTY = make(map[string]string)
	}
	c.streamToPTY[streamID] = ptyID
}

func (c *Client) removeEarlyStreamKeyByPTYLocked(ptyKey string) {
	for sid, k := range c.earlyStreamKey {
		if k == ptyKey {
			delete(c.earlyStreamKey, sid)
		}
	}
}

// Close shuts down the driver cleanly, terminating the subprocess if still alive
// and waiting for all background reader/supervisor goroutines to finish.
func (c *Client) Close() error {
	var retErr error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		kaCancel := c.kaCancel
		kaDone := c.kaDone
		c.mu.Unlock()

		// Cancel keepalive loop, close stdin, and reap/kill subprocess BEFORE
		// waiting on <-kaDone so a keepalive blocked writing to a stalled driver's
		// full stdin pipe is unblocked immediately.
		if kaCancel != nil {
			kaCancel()
		}
		if c.closer != nil {
			_ = c.closer.Close()
		}

		if c.cmd != nil && c.waitDone != nil {
			select {
			case <-c.waitDone:
			case <-time.After(2 * time.Second):
				killSubprocessTree(c.cmd)
				<-c.waitDone
			}
		}

		if c.readR != nil {
			_ = c.readR.Close()
		}
		if c.errR != nil {
			_ = c.errR.Close()
		}

		c.markLost(errors.New("client closed"))

		if kaDone != nil {
			<-kaDone
		}
		<-c.readDone
		if c.stderrDone != nil {
			<-c.stderrDone
		}

		c.notifMu.Lock()
		c.notifStop = true
		c.notifCond.Broadcast()
		c.notifMu.Unlock()
		<-c.notifDone
	})
	return retErr
}

func (c *Client) markLost(cause error) {
	c.mu.Lock()
	if c.lost {
		c.mu.Unlock()
		return
	}
	if cause == nil {
		cause = io.EOF
	}
	if errors.Is(cause, ErrDriverLost) {
		c.lostErr = cause
	} else {
		c.lostErr = fmt.Errorf("%w: %w", ErrDriverLost, cause)
	}
	lerr := c.lostErr
	c.lost = true
	pending := c.pending
	c.pending = make(map[int64]pendingCall)
	c.mu.Unlock()

	for _, pc := range pending {
		select {
		case pc.ch <- rpcResult{err: lerr}:
		default:
		}
	}

	c.ptyMu.Lock()
	c.ptyLost = true
	c.ptyLostErr = lerr
	seenSubs := make(map[*ptySubscriber]struct{}, len(c.ptySubs)+len(c.streamSubs))
	subs := make([]*ptySubscriber, 0, len(c.ptySubs)+len(c.streamSubs))
	for _, s := range c.ptySubs {
		if _, ok := seenSubs[s]; !ok {
			seenSubs[s] = struct{}{}
			subs = append(subs, s)
		}
	}
	for _, s := range c.streamSubs {
		if _, ok := seenSubs[s]; !ok {
			seenSubs[s] = struct{}{}
			subs = append(subs, s)
		}
	}
	for _, b := range c.attaching {
		b.finished = true
		b.signalDone()
	}
	c.ptySubs = make(map[string]*ptySubscriber)
	c.streamSubs = make(map[string]*ptySubscriber)
	c.earlyPTY = make(map[string]*earlyPTYBuf)
	c.earlyStreamKey = make(map[string]string)
	c.detachedKeys = make(map[string]struct{})
	c.attachedStreams = make(map[string]struct{})
	c.streamToPTY = make(map[string]string)
	c.attaching = make(map[string]*streamAttachBarrier)
	c.streamCursor = make(map[string]uint64)
	c.earlyPTYBytes = 0
	c.ptyMu.Unlock()

	c.procMu.Lock()
	c.procLost = true
	c.procLostErr = lerr
	procSubs := make([]*procSubscriber, 0, len(c.procSubs))
	for _, s := range c.procSubs {
		procSubs = append(procSubs, s)
	}
	c.procSubs = make(map[string]*procSubscriber)
	c.earlyProc = make(map[string]*earlyProcBuf)
	c.detachedProcs = make(map[string]struct{})
	c.earlyProcBytes = 0
	c.procMu.Unlock()

	c.subMu.Lock()
	lostCallbacks := make([]func(error), 0, len(c.lostSubs))
	for _, ls := range c.lostSubs {
		lostCallbacks = append(lostCallbacks, ls.fn)
	}
	c.lostSubs = make(map[uint64]lostSubscriber)
	c.subMu.Unlock()

	close(c.lostCh)

	// Dispatch user callbacks asynchronously so a callback calling Client.Close()
	// never self-deadlocks waiting on readLoop's readDone channel.
	if len(subs) > 0 {
		go func() {
			for _, s := range subs {
				s.mu.Lock()
				if !s.closed.Load() && s.onLost != nil {
					s.onLost(lerr)
				}
				s.mu.Unlock()
			}
		}()
	}
	if len(procSubs) > 0 {
		go func() {
			for _, s := range procSubs {
				s.mu.Lock()
				if !s.closed.Load() && s.onLost != nil {
					s.onLost(lerr)
				}
				s.mu.Unlock()
			}
		}()
	}
	for _, fn := range lostCallbacks {
		go fn(lerr)
	}
}

func (c *Client) waitLoop() {
	defer close(c.waitDone)
	err := c.cmd.Wait()
	cause := errors.New("driver process exited")
	if err != nil {
		cause = fmt.Errorf("driver process exited: %w", err)
	}
	c.markLost(cause)
	// The driver process is gone (e.g. SIGKILL): release the stdin write end now rather
	// than holding it until a later Close/Reconnect. Closing twice is harmless.
	if c.closer != nil {
		_ = c.closer.Close()
	}
	if c.readR != nil {
		_ = c.readR.Close()
	}
	if c.errR != nil {
		_ = c.errR.Close()
	}
}

func (c *Client) stderrLoop(r io.Reader) {
	defer close(c.stderrDone)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 8*1024), 256*1024)
	for sc.Scan() {
		line := sc.Text()
		c.stderrMu.Lock()
		if c.stderrBuf.Len()+len(line)+1 > maxCapturedStderrBytes {
			// Keep the most recent tail within cap.
			cur := c.stderrBuf.Bytes()
			if len(cur) > maxCapturedStderrBytes/2 {
				keep := append([]byte(nil), cur[len(cur)-maxCapturedStderrBytes/2:]...)
				c.stderrBuf.Reset()
				_, _ = c.stderrBuf.Write(keep)
			} else {
				c.stderrBuf.Reset()
			}
		}
		c.stderrBuf.WriteString(line)
		c.stderrBuf.WriteByte('\n')
		c.stderrMu.Unlock()
		if c.cfg.OnStderr != nil {
			c.cfg.OnStderr(line)
		}
	}
}

func (c *Client) readLoop() {
	defer close(c.readDone)
	for {
		msg, err := c.fr.ReadMessage()
		if err != nil {
			c.markLost(err)
			return
		}
		if msg.IsResponse() {
			var id int64
			if uerr := json.Unmarshal(msg.ID, &id); uerr != nil {
				continue
			}
			c.mu.Lock()
			pc, ok := c.pending[id]
			if ok {
				delete(c.pending, id)
			}
			c.mu.Unlock()
			if ok {
				var rerr error
				if msg.Error != nil {
					rerr = msg.Error
				}
				if pc.attachBarrier != nil {
					if rerr == nil {
						trimmed := bytes.TrimSpace(msg.Result)
						if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
							var aresp StreamAttachResp
							if uerr := json.Unmarshal(trimmed, &aresp); uerr == nil {
								if validateStreamAttachResp(pc.attachBarrier.sandboxID, pc.attachBarrier.streamID, aresp) == nil {
									c.ptyMu.Lock()
									pc.attachBarrier.resp = &aresp
									c.ptyMu.Unlock()
								}
							}
						}
					}
					c.enqueueNotif(queuedNotif{barrier: pc.attachBarrier})
				}
				pc.ch <- rpcResult{raw: msg.Result, err: rerr}
			}
			continue
		}
		if msg.IsNotification() {
			c.enqueueNotif(queuedNotif{
				method: msg.Method,
				params: msg.Params,
				enqID:  c.enqSeq.Add(1),
			})
		}
	}
}

func (c *Client) enqueueNotif(item queuedNotif) {
	c.notifMu.Lock()
	if item.barrier == nil && len(c.notifQ) >= maxNotifQueueLen {
		dropped := false
		for i := range c.notifQ {
			if c.notifQ[i].barrier == nil && c.notifQ[i].method == NotifyPTYOutput {
				copy(c.notifQ[i:], c.notifQ[i+1:])
				c.notifQ[len(c.notifQ)-1] = queuedNotif{}
				c.notifQ = c.notifQ[:len(c.notifQ)-1]
				dropped = true
				break
			}
		}
		if !dropped {
			for i := range c.notifQ {
				if c.notifQ[i].barrier == nil && c.notifQ[i].method != NotifyProcStdout && c.notifQ[i].method != NotifyProcExit {
					copy(c.notifQ[i:], c.notifQ[i+1:])
					c.notifQ[len(c.notifQ)-1] = queuedNotif{}
					c.notifQ = c.notifQ[:len(c.notifQ)-1]
					dropped = true
					break
				}
			}
		}
		if !dropped {
			for i := range c.notifQ {
				if c.notifQ[i].barrier == nil {
					copy(c.notifQ[i:], c.notifQ[i+1:])
					c.notifQ[len(c.notifQ)-1] = queuedNotif{}
					c.notifQ = c.notifQ[:len(c.notifQ)-1]
					break
				}
			}
		}
	}
	c.notifQ = append(c.notifQ, item)
	c.notifCond.Signal()
	c.notifMu.Unlock()
}

func (c *Client) notifLoop() {
	defer close(c.notifDone)
	for {
		c.notifMu.Lock()
		for len(c.notifQ) == 0 && !c.notifStop {
			c.notifCond.Wait()
		}
		if len(c.notifQ) == 0 && c.notifStop {
			c.notifMu.Unlock()
			return
		}
		ev := c.notifQ[0]
		c.notifQ[0] = queuedNotif{}
		c.notifQ = c.notifQ[1:]
		if len(c.notifQ) == 0 {
			c.notifQ = nil
		}
		c.notifMu.Unlock()

		if ev.barrier != nil {
			c.processAttachBarrier(ev.barrier)
			continue
		}
		c.dispatchNotification(ev.method, ev.params, ev.enqID)
	}
}

func (c *Client) processAttachBarrier(b *streamAttachBarrier) {
	c.ptyMu.Lock()
	if b.finished {
		c.ptyMu.Unlock()
		return
	}
	if cur, ok := c.attaching[b.streamID]; ok && cur == b {
		delete(c.attaching, b.streamID)
	}
	resp := b.resp
	rawItems := b.buffered
	b.buffered = nil
	b.bufferedBytes = 0
	if resp == nil || c.ptyLost {
		b.finished = true
		c.ptyMu.Unlock()
		b.signalDone()
		return
	}

	if resp.PTYID != "" {
		c.recordStreamPTYMappingLocked(resp.StreamID, resp.PTYID)
		c.clearDetachedForPTYLocked(resp.PTYID)
	}
	c.clearDetachedForStreamLocked(resp.StreamID)
	c.markAttachedStreamLocked(resp.StreamID)

	// Filter strictly to seq > afterSeq, deduplicate by seq, and sort ascending.
	seenSeq := make(map[uint64]struct{}, len(rawItems))
	ordered := make([]earlyPTYItem, 0, len(rawItems))
	for _, it := range rawItems {
		s := it.seq()
		if s == 0 || s <= b.afterSeq {
			continue
		}
		if _, dup := seenSeq[s]; dup {
			continue
		}
		seenSeq[s] = struct{}{}
		ordered = append(ordered, it)
	}
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].seq() < ordered[j].seq()
	})

	highSeq := b.afterSeq
	if len(ordered) > 0 && ordered[len(ordered)-1].seq() > highSeq {
		highSeq = ordered[len(ordered)-1].seq()
	}
	if len(c.streamCursor) >= 1024 {
		c.streamCursor = make(map[string]uint64)
	}
	c.streamCursor[b.streamID] = highSeq
	if b.sandboxID != "" {
		if len(c.streamSandbox) >= 1024 {
			clear(c.streamSandbox)
		}
		c.streamSandbox[b.streamID] = b.sandboxID
	}

	var ptySub, strSub *ptySubscriber
	if resp.PTYID != "" {
		ptySub = c.ptySubs[resp.PTYID]
	}
	strSub = c.streamSubs[b.streamID]

	if ptySub == nil && strSub == nil {
		if len(ordered) > 0 {
			key := resp.PTYID
			if key == "" {
				key = "stream:" + b.streamID
			}
			eb := c.earlyPTY[key]
			if eb == nil && len(c.earlyPTY) < maxEarlyPTYIDs {
				eb = &earlyPTYBuf{}
				c.earlyPTY[key] = eb
			}
			if eb != nil {
				c.earlyStreamKey[b.streamID] = key
				for _, it := range ordered {
					if it.output != nil {
						if len(eb.items) < maxEarlyPTYItemsPerID && c.earlyPTYBytes+len(it.output.DataB64) <= maxEarlyPTYGlobalBytes {
							eb.items = append(eb.items, it)
							eb.bytes += len(it.output.DataB64)
							c.earlyPTYBytes += len(it.output.DataB64)
						}
					} else if it.exit != nil {
						if !eb.hasExit && len(eb.items) < maxEarlyPTYItemsPerID {
							eb.items = append(eb.items, it)
							eb.hasExit = true
						}
					}
				}
			}
		}
		b.finished = true
		c.ptyMu.Unlock()
		b.signalDone()
		return
	}
	c.ptyMu.Unlock()

	// Deliver sorted, deduplicated replay frames directly to active subscriber(s).
	for _, it := range ordered {
		if it.output != nil {
			deliverOutput := func(sub *ptySubscriber) {
				if sub == nil {
					return
				}
				sub.mu.Lock()
				if !sub.closed.Load() && sub.onOut != nil {
					sub.onOut(*it.output)
				}
				sub.mu.Unlock()
			}
			deliverOutput(ptySub)
			if strSub != ptySub {
				deliverOutput(strSub)
			}
		} else if it.exit != nil {
			deliverExit := func(sub *ptySubscriber) {
				if sub == nil {
					return
				}
				sub.mu.Lock()
				if !sub.closed.Load() && sub.onExit != nil {
					sub.onExit(*it.exit)
				}
				sub.mu.Unlock()
			}
			deliverExit(ptySub)
			if strSub != ptySub {
				deliverExit(strSub)
			}
		}
	}

	c.ptyMu.Lock()
	b.finished = true
	c.ptyMu.Unlock()
	b.signalDone()
}

func (c *Client) abortAttachBarrier(b *streamAttachBarrier) {
	if b == nil {
		return
	}
	c.ptyMu.Lock()
	if cur, ok := c.attaching[b.streamID]; ok && cur == b {
		delete(c.attaching, b.streamID)
	}
	b.finished = true
	c.ptyMu.Unlock()
	b.signalDone()
}

func (c *Client) dispatchNotification(method string, params json.RawMessage, enqID uint64) {
	if c.cfg.OnNotification != nil {
		c.cfg.OnNotification(method, params)
	}
	switch method {
	case NotifyPTYOutput:
		var n PTYOutputNotif
		if err := json.Unmarshal(params, &n); err != nil {
			return
		}
		if c.cfg.OnPTYOutput != nil {
			c.cfg.OnPTYOutput(n)
		}
		c.ptyMu.Lock()
		if c.ptyLost {
			c.ptyMu.Unlock()
			return
		}
		c.recordStreamPTYMappingLocked(n.StreamID, n.PTYID)
		if n.StreamID != "" {
			if b := c.attaching[n.StreamID]; b != nil {
				if (b.sandboxID == "" || n.SandboxID == "" || n.SandboxID == b.sandboxID) &&
					b.bufferedBytes+len(n.DataB64) <= maxEarlyPTYGlobalBytes {
					cp := n
					b.buffered = append(b.buffered, earlyPTYItem{output: &cp})
					b.bufferedBytes += len(n.DataB64)
				}
				c.ptyMu.Unlock()
				return
			}
			if cursor, hasCursor := c.streamCursor[n.StreamID]; hasCursor && n.Seq > 0 {
				if wantSB := c.streamSandbox[n.StreamID]; wantSB == "" || n.SandboxID == "" || n.SandboxID == wantSB {
					if n.Seq <= cursor {
						c.ptyMu.Unlock()
						return
					}
					c.streamCursor[n.StreamID] = n.Seq
				}
			}
		}
		var ptySub, strSub *ptySubscriber
		if n.PTYID != "" {
			ptySub = c.ptySubs[n.PTYID]
		}
		if n.StreamID != "" {
			strSub = c.streamSubs[n.StreamID]
		}
		if ptySub == nil && strSub == nil {
			if c.isDetachedLocked(n.PTYID, n.StreamID) {
				c.ptyMu.Unlock()
				return
			}
			key := n.PTYID
			if key == "" && n.StreamID != "" {
				key = "stream:" + n.StreamID
			}
			eb := c.earlyPTY[key]
			if eb == nil {
				if len(c.earlyPTY) >= maxEarlyPTYIDs {
					c.ptyMu.Unlock()
					return
				}
				eb = &earlyPTYBuf{}
				c.earlyPTY[key] = eb
			}
			if n.StreamID != "" {
				c.earlyStreamKey[n.StreamID] = key
			}
			if len(eb.items) < maxEarlyPTYItemsPerID && c.earlyPTYBytes+len(n.DataB64) <= maxEarlyPTYGlobalBytes {
				cp := n
				eb.items = append(eb.items, earlyPTYItem{output: &cp})
				eb.bytes += len(n.DataB64)
				c.earlyPTYBytes += len(n.DataB64)
			}
			c.ptyMu.Unlock()
			return
		}
		c.ptyMu.Unlock()
		if ptySub != nil && (ptySub.minEnqID == 0 || enqID >= ptySub.minEnqID) {
			ptySub.mu.Lock()
			if !ptySub.closed.Load() && ptySub.onOut != nil {
				ptySub.onOut(n)
			}
			ptySub.mu.Unlock()
		}
		if strSub != nil && strSub != ptySub && (strSub.minEnqID == 0 || enqID >= strSub.minEnqID) {
			strSub.mu.Lock()
			if !strSub.closed.Load() && strSub.onOut != nil {
				strSub.onOut(n)
			}
			strSub.mu.Unlock()
		}

	case NotifyPTYExit:
		var n PTYExitNotif
		if err := json.Unmarshal(params, &n); err != nil {
			return
		}
		if c.cfg.OnPTYExit != nil {
			c.cfg.OnPTYExit(n)
		}
		c.ptyMu.Lock()
		if c.ptyLost {
			c.ptyMu.Unlock()
			return
		}
		c.recordStreamPTYMappingLocked(n.StreamID, n.PTYID)
		if n.StreamID != "" {
			if b := c.attaching[n.StreamID]; b != nil {
				if b.sandboxID == "" || n.SandboxID == "" || n.SandboxID == b.sandboxID {
					cp := n
					b.buffered = append(b.buffered, earlyPTYItem{exit: &cp})
				}
				c.ptyMu.Unlock()
				return
			}
			if cursor, hasCursor := c.streamCursor[n.StreamID]; hasCursor && n.Seq > 0 {
				if wantSB := c.streamSandbox[n.StreamID]; wantSB == "" || n.SandboxID == "" || n.SandboxID == wantSB {
					if n.Seq <= cursor {
						c.ptyMu.Unlock()
						return
					}
					c.streamCursor[n.StreamID] = n.Seq
				}
			}
		}
		var ptySub, strSub *ptySubscriber
		if n.PTYID != "" {
			ptySub = c.ptySubs[n.PTYID]
		}
		if n.StreamID != "" {
			strSub = c.streamSubs[n.StreamID]
		}
		if ptySub == nil && strSub == nil {
			if c.isDetachedLocked(n.PTYID, n.StreamID) {
				c.ptyMu.Unlock()
				return
			}
			key := n.PTYID
			if key == "" && n.StreamID != "" {
				key = "stream:" + n.StreamID
			}
			eb := c.earlyPTY[key]
			if eb == nil {
				if len(c.earlyPTY) >= maxEarlyPTYIDs {
					c.ptyMu.Unlock()
					return
				}
				eb = &earlyPTYBuf{}
				c.earlyPTY[key] = eb
			}
			if n.StreamID != "" {
				c.earlyStreamKey[n.StreamID] = key
			}
			if !eb.hasExit && len(eb.items) < maxEarlyPTYItemsPerID {
				cp := n
				eb.items = append(eb.items, earlyPTYItem{exit: &cp})
				eb.hasExit = true
			}
			c.ptyMu.Unlock()
			return
		}
		c.ptyMu.Unlock()
		if ptySub != nil && (ptySub.minEnqID == 0 || enqID >= ptySub.minEnqID) {
			ptySub.mu.Lock()
			if !ptySub.closed.Load() && ptySub.onExit != nil {
				ptySub.onExit(n)
			}
			ptySub.mu.Unlock()
		}
		if strSub != nil && strSub != ptySub && (strSub.minEnqID == 0 || enqID >= strSub.minEnqID) {
			strSub.mu.Lock()
			if !strSub.closed.Load() && strSub.onExit != nil {
				strSub.onExit(n)
			}
			strSub.mu.Unlock()
		}

	case NotifyProcStdout:
		var n ProcOutputNotif
		if err := json.Unmarshal(params, &n); err != nil {
			return
		}
		if c.cfg.OnProcStdout != nil {
			c.cfg.OnProcStdout(n)
		}
		c.procMu.Lock()
		if c.procLost {
			c.procMu.Unlock()
			return
		}
		sub := c.procSubs[n.ProcID]
		if sub == nil {
			if _, detached := c.detachedProcs[n.ProcID]; detached {
				c.procMu.Unlock()
				return
			}
			eb := c.earlyProc[n.ProcID]
			if eb == nil {
				if !c.ensureEarlyProcSlotLocked() {
					c.procMu.Unlock()
					return
				}
				eb = &earlyProcBuf{createdAt: time.Now()}
				c.earlyProc[n.ProcID] = eb
			}
			if len(eb.items) < maxEarlyPTYItemsPerID && c.earlyProcBytes+len(n.DataB64) <= maxEarlyPTYGlobalBytes {
				cp := n
				eb.items = append(eb.items, earlyProcItem{stdout: &cp})
				eb.bytes += len(n.DataB64)
				c.earlyProcBytes += len(n.DataB64)
			}
			c.procMu.Unlock()
			return
		}
		c.procMu.Unlock()
		sub.mu.Lock()
		if !sub.closed.Load() && sub.onStdout != nil {
			sub.onStdout(n)
		}
		sub.mu.Unlock()

	case NotifyProcStderr:
		var n ProcOutputNotif
		if err := json.Unmarshal(params, &n); err != nil {
			return
		}
		if c.cfg.OnProcStderr != nil {
			c.cfg.OnProcStderr(n)
		}
		c.procMu.Lock()
		if c.procLost {
			c.procMu.Unlock()
			return
		}
		sub := c.procSubs[n.ProcID]
		if sub == nil {
			if _, detached := c.detachedProcs[n.ProcID]; detached {
				c.procMu.Unlock()
				return
			}
			eb := c.earlyProc[n.ProcID]
			if eb == nil {
				if !c.ensureEarlyProcSlotLocked() {
					c.procMu.Unlock()
					return
				}
				eb = &earlyProcBuf{createdAt: time.Now()}
				c.earlyProc[n.ProcID] = eb
			}
			if len(eb.items) < maxEarlyPTYItemsPerID && c.earlyProcBytes+len(n.DataB64) <= maxEarlyPTYGlobalBytes {
				cp := n
				eb.items = append(eb.items, earlyProcItem{stderr: &cp})
				eb.bytes += len(n.DataB64)
				c.earlyProcBytes += len(n.DataB64)
			}
			c.procMu.Unlock()
			return
		}
		c.procMu.Unlock()
		sub.mu.Lock()
		if !sub.closed.Load() && sub.onStderr != nil {
			sub.onStderr(n)
		}
		sub.mu.Unlock()

	case NotifyProcExit:
		var n ProcExitNotif
		if err := json.Unmarshal(params, &n); err != nil {
			return
		}
		if c.cfg.OnProcExit != nil {
			c.cfg.OnProcExit(n)
		}
		c.procMu.Lock()
		if c.procLost {
			c.procMu.Unlock()
			return
		}
		sub := c.procSubs[n.ProcID]
		if sub == nil {
			if _, detached := c.detachedProcs[n.ProcID]; detached {
				c.procMu.Unlock()
				return
			}
			eb := c.earlyProc[n.ProcID]
			if eb == nil {
				if !c.ensureEarlyProcSlotLocked() {
					c.procMu.Unlock()
					return
				}
				eb = &earlyProcBuf{createdAt: time.Now()}
				c.earlyProc[n.ProcID] = eb
			}
			if !eb.hasExit && len(eb.items) < maxEarlyPTYItemsPerID {
				cp := n
				eb.items = append(eb.items, earlyProcItem{exit: &cp})
				eb.hasExit = true
			}
			c.procMu.Unlock()
			return
		}
		// Remove procSubs entry on terminal proc.exit so exited procs never leak map slots.
		delete(c.procSubs, n.ProcID)
		c.procMu.Unlock()
		sub.mu.Lock()
		if !sub.closed.Load() && sub.onExit != nil {
			sub.onExit(n)
		}
		sub.mu.Unlock()

	case NotifySandboxState:
		var n SandboxStateNotif
		if err := json.Unmarshal(params, &n); err != nil {
			return
		}
		// Malformed optional sleep-tier fields are dropped, not the state
		// transition itself: the state change stays authoritative.
		if err := ValidateSandboxStateNotif(n); err != nil {
			n = stripSleepFields(n)
		}
		if c.cfg.OnSandboxState != nil {
			c.cfg.OnSandboxState(n)
		}
		c.subMu.Lock()
		subs := make([]func(SandboxStateNotif), 0, len(c.stateSubs))
		for _, s := range c.stateSubs {
			subs = append(subs, s.fn)
		}
		c.subMu.Unlock()
		for _, fn := range subs {
			fn(n)
		}
	}
}

// Call executes an arbitrary JSON-RPC 2.0 method on the driver.
func (c *Client) Call(ctx context.Context, method string, params any, out any) error {
	return c.callWithBarrier(ctx, method, params, out, nil)
}

func (c *Client) callWithBarrier(ctx context.Context, method string, params any, out any, barrier *streamAttachBarrier) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	id := c.nextID.Add(1)
	resCh := make(chan rpcResult, 1)

	c.mu.Lock()
	if c.lost {
		lerr := c.lostErr
		c.mu.Unlock()
		return lerr
	}
	if c.closed {
		c.mu.Unlock()
		return fmt.Errorf("%w: client closed", ErrDriverLost)
	}
	c.pending[id] = pendingCall{ch: resCh, attachBarrier: barrier}
	c.mu.Unlock()

	if err := c.fw.WriteRequest(id, method, params); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		if !errors.Is(err, ErrLimitExceeded) {
			c.markLost(err)
			return fmt.Errorf("%w: %v", ErrDriverLost, err)
		}
		return err
	}

	select {
	case res := <-resCh:
		if res.err != nil {
			return res.err
		}
		if out != nil {
			trimmed := bytes.TrimSpace(res.raw)
			if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
				return fmt.Errorf("malformed %s response: missing or null result", method)
			}
			if err := json.Unmarshal(trimmed, out); err != nil {
				return fmt.Errorf("decode %s response: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return ctx.Err()
	}
}

func (c *Client) prepareSandboxEnv(env map[string]string) (map[string]string, error) {
	if len(env) == 0 {
		return nil, nil
	}
	if c.cfg.RejectSecretEnv {
		if err := ValidateSandboxEnv(env); err != nil {
			return nil, err
		}
	}
	clean, _ := SanitizeSandboxEnv(env)
	return clean, nil
}

func (c *Client) startKeepaliveLoop() {
	if c.cfg.DisableKeepalive || c.cfg.KeepaliveInterval <= 0 {
		return
	}
	c.kaOnce.Do(func() {
		c.mu.Lock()
		if c.closed || c.lost {
			c.mu.Unlock()
			return
		}
		kaCtx, cancel := context.WithCancel(context.Background())
		kaDone := make(chan struct{})
		c.kaCancel = cancel
		c.kaDone = kaDone
		c.mu.Unlock()

		interval := c.cfg.KeepaliveInterval
		timeout := c.cfg.KeepaliveTimeout
		maxMissed := c.cfg.MaxMissedKeepalives
		if maxMissed <= 0 {
			maxMissed = DefaultMaxMissedKeepalives
		}
		go func() {
			defer close(kaDone)
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			consecutiveMisses := 0
			for {
				select {
				case <-kaCtx.Done():
					return
				case <-c.lostCh:
					return
				case <-ticker.C:
					reqCtx, reqCancel := context.WithTimeout(kaCtx, timeout)
					resp, err := c.Keepalive(reqCtx)
					reqCancel()
					if c.cfg.OnKeepalive != nil {
						c.cfg.OnKeepalive(resp, err)
					}
					if err == nil {
						consecutiveMisses = 0
						continue
					}
					if errors.Is(err, ErrDriverLost) || kaCtx.Err() != nil {
						return
					}
					consecutiveMisses++
					if consecutiveMisses >= maxMissed {
						c.markLost(fmt.Errorf("keepalive failed %d consecutive times: %w", consecutiveMisses, err))
						if c.cmd != nil {
							killSubprocessTree(c.cmd)
						}
						if c.readR != nil {
							_ = c.readR.Close()
						}
						return
					}
				}
			}
		}()
	})
}

// Handshake negotiates protocol compatibility with the driver and starts the
// background application keepalive loop on success.
func (c *Client) Handshake(ctx context.Context) (HandshakeResp, error) {
	return c.HandshakeVersion(ctx, ProtocolVersion)
}

// HandshakeVersion sends driver.handshake with an explicit protocolVersion
// (used by conformance tests to verify mismatched-version rejection).
func (c *Client) HandshakeVersion(ctx context.Context, protocolVersion string) (HandshakeResp, error) {
	var resp HandshakeResp
	err := c.Call(ctx, MethodDriverHandshake, HandshakeReq{
		ProtocolVersion: protocolVersion,
		ClientName:      c.cfg.ClientName,
		ClientVersion:   c.cfg.ClientVersion,
	}, &resp)
	if err != nil {
		return HandshakeResp{}, err
	}
	if strings.TrimSpace(resp.ProtocolVersion) != ProtocolVersion {
		return resp, fmt.Errorf("%w: driver reported %q, want %q", ErrUnsupportedVersion, resp.ProtocolVersion, ProtocolVersion)
	}
	if !IsValidPathPolicy(resp.Capabilities.PathPolicy) {
		return resp, fmt.Errorf("malformed driver.handshake capabilities.path_policy %q", resp.Capabilities.PathPolicy)
	}
	if err := ValidateSleepTiersCapability(resp.Capabilities.SleepTiers); err != nil {
		return resp, fmt.Errorf("malformed driver.handshake capabilities.sleep_tiers: %w", err)
	}
	c.handshakeMu.Lock()
	cp := cloneHandshakeResp(resp)
	c.handshake = &cp
	c.handshakeMu.Unlock()

	c.startKeepaliveLoop()
	return resp, nil
}

func validateAttestation(att *Attestation, method string) error {
	if att == nil {
		return nil
	}
	if !IsValidAttestationSource(att.Source) {
		return fmt.Errorf("malformed %s attestation source %q", method, att.Source)
	}
	if att.Tier != "" && !IsValidIsolationLevel(att.Tier) {
		return fmt.Errorf("malformed %s attestation tier %q", method, att.Tier)
	}
	return nil
}

// CreateSandbox provisions a remote sandbox after enforcing zero-secret env scrubbing,
// egress_profile validation, and negotiated capability gating.
func (c *Client) CreateSandbox(ctx context.Context, req CreateSandboxReq) (CreateSandboxResp, error) {
	if err := ValidateEgressProfile(req.Network.EgressProfile); err != nil {
		return CreateSandboxResp{}, err
	}
	if hs, ok := c.HandshakeInfo(); ok {
		if req.Network.EgressProfile != "" && !hs.Capabilities.NamedEgressProfiles {
			return CreateSandboxResp{}, fmt.Errorf("driver %q does not advertise named_egress_profiles capability: %w", hs.Name, ErrNotSupported)
		}
		if req.Network.DelegateEgressCredentials && !hs.Capabilities.EgressCredentialInjection {
			return CreateSandboxResp{}, fmt.Errorf("driver %q does not advertise egress_credential_injection capability: %w", hs.Name, ErrNotSupported)
		}
	}
	cleanEnv, err := c.prepareSandboxEnv(req.Env)
	if err != nil {
		return CreateSandboxResp{}, err
	}
	req.Env = cleanEnv
	var resp CreateSandboxResp
	if err := c.Call(ctx, MethodSandboxCreate, req, &resp); err != nil {
		return CreateSandboxResp{}, err
	}
	if err := validateAttestation(resp.Attestation, MethodSandboxCreate); err != nil {
		return resp, err
	}
	return resp, nil
}

// SandboxStatus queries authoritative sandbox state.
func (c *Client) SandboxStatus(ctx context.Context, sandboxID string) (StatusSandboxResp, error) {
	return c.SandboxStatusWithRef(ctx, sandboxID, "")
}

// SandboxStatusWithRef queries authoritative sandbox state, optionally supplying a persisted
// RemoteRef so a freshly restarted driver process can re-attach to a surviving sandbox.
func (c *Client) SandboxStatusWithRef(ctx context.Context, sandboxID, remoteRef string) (StatusSandboxResp, error) {
	return c.SandboxStatusWithProfile(ctx, sandboxID, remoteRef, "")
}

// SandboxStatusWithProfile queries authoritative sandbox state, optionally supplying a persisted
// RemoteRef and expected EgressProfile so reattach can verify live egress policy readback.
func (c *Client) SandboxStatusWithProfile(ctx context.Context, sandboxID, remoteRef, egressProfile string) (StatusSandboxResp, error) {
	egressProfile = strings.TrimSpace(egressProfile)
	if err := ValidateEgressProfile(egressProfile); err != nil {
		return StatusSandboxResp{}, err
	}
	var resp StatusSandboxResp
	if err := c.Call(ctx, MethodSandboxStatus, StatusSandboxReq{
		SandboxID:     sandboxID,
		RemoteRef:     strings.TrimSpace(remoteRef),
		EgressProfile: egressProfile,
	}, &resp); err != nil {
		return StatusSandboxResp{}, err
	}
	if err := validateAttestation(resp.Attestation, MethodSandboxStatus); err != nil {
		return resp, err
	}
	if err := ValidateStatusSandboxResp(resp); err != nil {
		return StatusSandboxResp{}, err
	}
	return resp, nil
}

// DestroySandbox tears down a remote sandbox idempotently.
func (c *Client) DestroySandbox(ctx context.Context, sandboxID string) (DestroySandboxResp, error) {
	return c.DestroySandboxWithRef(ctx, sandboxID, "")
}

// DestroySandboxWithRef tears down a remote sandbox idempotently, optionally supplying a
// persisted RemoteRef so a freshly restarted driver process can delete a remote sandbox.
func (c *Client) DestroySandboxWithRef(ctx context.Context, sandboxID, remoteRef string) (DestroySandboxResp, error) {
	var resp DestroySandboxResp
	if err := c.Call(ctx, MethodSandboxDestroy, DestroySandboxReq{
		SandboxID: sandboxID,
		RemoteRef: strings.TrimSpace(remoteRef),
	}, &resp); err != nil {
		return DestroySandboxResp{}, err
	}
	return resp, nil
}

// ListSandboxes lists driver-managed remote sandboxes in the driver's configured scope
// (capability-gated by Capabilities.SandboxList).
func (c *Client) ListSandboxes(ctx context.Context, req ListSandboxesReq) (ListSandboxesResp, error) {
	if hs, ok := c.HandshakeInfo(); ok && !hs.Capabilities.SandboxList {
		return ListSandboxesResp{}, fmt.Errorf("driver %q does not support sandbox_list capability: %w", hs.Name, ErrNotSupported)
	}
	var resp ListSandboxesResp
	if err := c.Call(ctx, MethodSandboxList, req, &resp); err != nil {
		return ListSandboxesResp{}, err
	}
	// One malformed entry must not blind the orphan scan: drop only that entry's
	// optional sleep fields and keep its identity, status and labels.
	for i, l := range resp.Sandboxes {
		if err := ValidateListedSandbox(l); err != nil {
			resp.Sandboxes[i] = stripListedSleepFields(l)
		}
	}
	return resp, nil
}

// SuspendSandbox suspends a remote sandbox with the driver's default tier
// (returns ErrNotSupported if unsupported).
func (c *Client) SuspendSandbox(ctx context.Context, sandboxID string) (SuspendSandboxResp, error) {
	return c.SuspendSandboxWith(ctx, SuspendSandboxReq{SandboxID: sandboxID})
}

// SuspendSandboxWith suspends (or, on an already suspended sandbox, demotes) a
// remote sandbox into the requested sleep tier. The request tier is validated
// before anything is sent, a tier the handshake did not advertise is refused with
// ErrNotSupported (never substituted), and the response is validated against the
// request.
func (c *Client) SuspendSandboxWith(ctx context.Context, req SuspendSandboxReq) (SuspendSandboxResp, error) {
	if err := ValidateSuspendReq(req); err != nil {
		return SuspendSandboxResp{}, err
	}
	if err := c.checkTierAdvertised(req.Tier); err != nil {
		return SuspendSandboxResp{}, err
	}
	var resp SuspendSandboxResp
	if err := c.Call(ctx, MethodSandboxSuspend, req, &resp); err != nil {
		return SuspendSandboxResp{}, err
	}
	if err := ValidateSuspendResp(req, resp); err != nil {
		return SuspendSandboxResp{}, err
	}
	return resp, nil
}

// ResumeSandbox resumes a suspended remote sandbox (returns ErrNotSupported if unsupported).
func (c *Client) ResumeSandbox(ctx context.Context, sandboxID string) (ResumeSandboxResp, error) {
	return c.ResumeSandboxWith(ctx, ResumeSandboxReq{SandboxID: sandboxID})
}

// ResumeSandboxWith resumes a suspended remote sandbox, optionally pinning the
// expected filesystem generation and opting in to an unclean-shutdown repair. The
// response is validated against the request: a repair the request did not allow
// is rejected.
func (c *Client) ResumeSandboxWith(ctx context.Context, req ResumeSandboxReq) (ResumeSandboxResp, error) {
	if err := ValidateResumeReq(req); err != nil {
		return ResumeSandboxResp{}, err
	}
	var resp ResumeSandboxResp
	if err := c.Call(ctx, MethodSandboxResume, req, &resp); err != nil {
		return ResumeSandboxResp{}, err
	}
	if err := ValidateResumeResp(req, resp); err != nil {
		return ResumeSandboxResp{}, err
	}
	return resp, nil
}

// checkTierAdvertised refuses a non-empty tier that a completed handshake did not
// advertise. Without a cached handshake the driver itself decides.
func (c *Client) checkTierAdvertised(tier string) error {
	if tier == "" {
		return nil
	}
	hs, ok := c.HandshakeInfo()
	if !ok {
		return nil
	}
	if !hs.Capabilities.SleepTiers.Advertises(tier) {
		return fmt.Errorf("driver %q does not advertise sleep tier %q: %w", hs.Name, tier, ErrNotSupported)
	}
	return nil
}

// ExecRun runs a bounded command inside a remote sandbox after enforcing zero-secret env scrubbing.
func (c *Client) ExecRun(ctx context.Context, req ExecRunReq) (ExecRunResp, error) {
	cleanEnv, err := c.prepareSandboxEnv(req.Env)
	if err != nil {
		return ExecRunResp{}, err
	}
	req.Env = cleanEnv
	var resp ExecRunResp
	if err := c.Call(ctx, MethodExecRun, req, &resp); err != nil {
		return ExecRunResp{}, err
	}
	return resp, nil
}

// FSRead reads a bounded file slice inside a remote sandbox.
func (c *Client) FSRead(ctx context.Context, req FSReadReq) (FSReadResp, error) {
	var resp FSReadResp
	if err := c.Call(ctx, MethodFSRead, req, &resp); err != nil {
		return FSReadResp{}, err
	}
	return resp, nil
}

// FSWrite creates or overwrites a file inside a remote sandbox.
func (c *Client) FSWrite(ctx context.Context, req FSWriteReq) (FSWriteResp, error) {
	var resp FSWriteResp
	if err := c.Call(ctx, MethodFSWrite, req, &resp); err != nil {
		return FSWriteResp{}, err
	}
	return resp, nil
}

// FSEdit applies targeted text edits to a file inside a remote sandbox.
func (c *Client) FSEdit(ctx context.Context, req FSEditReq) (FSEditResp, error) {
	var resp FSEditResp
	if err := c.Call(ctx, MethodFSEdit, req, &resp); err != nil {
		return FSEditResp{}, err
	}
	return resp, nil
}

// FSUpload transfers a bounded file or git bundle into a remote sandbox.
func (c *Client) FSUpload(ctx context.Context, req FSUploadReq) (FSUploadResp, error) {
	if req.IsBundle {
		if hs, ok := c.HandshakeInfo(); ok && !hs.Capabilities.SupportsGitWorkspace() {
			return FSUploadResp{}, fmt.Errorf("driver %q does not support git_workspace capability: %w", hs.Name, ErrNotSupported)
		}
	}
	var resp FSUploadResp
	if err := c.Call(ctx, MethodFSUpload, req, &resp); err != nil {
		return FSUploadResp{}, err
	}
	return resp, nil
}

// FSDownload transfers files, workspace entries, or a git bundle from a remote sandbox.
func (c *Client) FSDownload(ctx context.Context, req FSDownloadReq) (FSDownloadResp, error) {
	if req.AsGitBundle || req.IncludeGitInternals {
		if hs, ok := c.HandshakeInfo(); ok && !hs.Capabilities.SupportsGitWorkspace() {
			return FSDownloadResp{}, fmt.Errorf("driver %q does not support git_workspace capability: %w", hs.Name, ErrNotSupported)
		}
	}
	var resp FSDownloadResp
	if err := c.Call(ctx, MethodFSDownload, req, &resp); err != nil {
		return FSDownloadResp{}, err
	}
	return resp, nil
}

// FSManifest walks a remote workspace without following symlinks and returns metadata
// and SHA-256 digests with no file payload bytes (capability-gated by Capabilities.Manifest).
func (c *Client) FSManifest(ctx context.Context, req FSManifestReq) (FSManifestResp, error) {
	if hs, ok := c.HandshakeInfo(); ok {
		if !hs.Capabilities.Manifest {
			return FSManifestResp{}, fmt.Errorf("driver %q does not support manifest capability: %w", hs.Name, ErrNotSupported)
		}
		if req.IncludeGitInternals && !hs.Capabilities.SupportsGitWorkspace() {
			return FSManifestResp{}, fmt.Errorf("driver %q does not support git_workspace capability: %w", hs.Name, ErrNotSupported)
		}
	}
	var resp FSManifestResp
	if err := c.Call(ctx, MethodFSManifest, req, &resp); err != nil {
		return FSManifestResp{}, err
	}
	return resp, nil
}

// PTYOpen opens an interactive PTY stream over the driver RPC transport after scrubbing env.
func (c *Client) PTYOpen(ctx context.Context, req PTYOpenReq) (PTYOpenResp, error) {
	cleanEnv, err := c.prepareSandboxEnv(req.Env)
	if err != nil {
		return PTYOpenResp{}, err
	}
	req.Env = cleanEnv
	var resp PTYOpenResp
	if err := c.Call(ctx, MethodPTYOpen, req, &resp); err != nil {
		return PTYOpenResp{}, err
	}
	if resp.StreamID != "" && resp.PTYID != "" {
		c.ptyMu.Lock()
		c.recordStreamPTYMappingLocked(resp.StreamID, resp.PTYID)
		if req.SandboxID != "" {
			if len(c.streamSandbox) >= 1024 {
				clear(c.streamSandbox)
			}
			c.streamSandbox[resp.StreamID] = req.SandboxID
		}
		c.ptyMu.Unlock()
	}
	return resp, nil
}

// PTYWrite writes base64-encoded bytes to an open PTY stream.
func (c *Client) PTYWrite(ctx context.Context, req PTYWriteReq) (PTYWriteResp, error) {
	var resp PTYWriteResp
	if err := c.Call(ctx, MethodPTYWrite, req, &resp); err != nil {
		return PTYWriteResp{}, err
	}
	return resp, nil
}

// PTYResize updates window dimensions on an open PTY stream.
func (c *Client) PTYResize(ctx context.Context, req PTYResizeReq) (PTYResizeResp, error) {
	var resp PTYResizeResp
	if err := c.Call(ctx, MethodPTYResize, req, &resp); err != nil {
		return PTYResizeResp{}, err
	}
	return resp, nil
}

// PTYClose closes an open PTY stream.
func (c *Client) PTYClose(ctx context.Context, req PTYCloseReq) (PTYCloseResp, error) {
	var resp PTYCloseResp
	if err := c.Call(ctx, MethodPTYClose, req, &resp); err != nil {
		return PTYCloseResp{}, err
	}
	return resp, nil
}

// ProcSpawn spawns a long-lived, binary-safe, bidirectional stdio process inside a
// sandbox (capability-gated by Capabilities.ProcSpawn) after enforcing zero-secret env scrubbing.
func (c *Client) ProcSpawn(ctx context.Context, req ProcSpawnReq) (ProcSpawnResp, error) {
	if hs, ok := c.HandshakeInfo(); ok && !hs.Capabilities.ProcSpawn {
		return ProcSpawnResp{}, fmt.Errorf("driver %q does not advertise proc_spawn capability: %w", hs.Name, ErrNotSupported)
	}
	cleanEnv, err := c.prepareSandboxEnv(req.Env)
	if err != nil {
		return ProcSpawnResp{}, err
	}
	req.Env = cleanEnv
	var resp ProcSpawnResp
	if err := c.Call(ctx, MethodProcSpawn, req, &resp); err != nil {
		return ProcSpawnResp{}, err
	}
	return resp, nil
}

// ProcWrite writes base64-encoded binary bytes to a spawned process's stdin.
func (c *Client) ProcWrite(ctx context.Context, req ProcWriteReq) (ProcWriteResp, error) {
	if hs, ok := c.HandshakeInfo(); ok && !hs.Capabilities.ProcSpawn {
		return ProcWriteResp{}, fmt.Errorf("driver %q does not advertise proc_spawn capability: %w", hs.Name, ErrNotSupported)
	}
	var resp ProcWriteResp
	if err := c.Call(ctx, MethodProcWrite, req, &resp); err != nil {
		return ProcWriteResp{}, err
	}
	return resp, nil
}

// ProcCloseStdin closes stdin on a spawned process.
func (c *Client) ProcCloseStdin(ctx context.Context, req ProcCloseStdinReq) (ProcCloseStdinResp, error) {
	if hs, ok := c.HandshakeInfo(); ok && !hs.Capabilities.ProcSpawn {
		return ProcCloseStdinResp{}, fmt.Errorf("driver %q does not advertise proc_spawn capability: %w", hs.Name, ErrNotSupported)
	}
	var resp ProcCloseStdinResp
	if err := c.Call(ctx, MethodProcCloseStdin, req, &resp); err != nil {
		return ProcCloseStdinResp{}, err
	}
	return resp, nil
}

// ProcKill sends a signal to a spawned process.
func (c *Client) ProcKill(ctx context.Context, req ProcKillReq) (ProcKillResp, error) {
	if hs, ok := c.HandshakeInfo(); ok && !hs.Capabilities.ProcSpawn {
		return ProcKillResp{}, fmt.Errorf("driver %q does not advertise proc_spawn capability: %w", hs.Name, ErrNotSupported)
	}
	var resp ProcKillResp
	if err := c.Call(ctx, MethodProcKill, req, &resp); err != nil {
		return ProcKillResp{}, err
	}
	return resp, nil
}

// ProcCredit grants additional stdout flow-control credit bytes to a spawned process.
func (c *Client) ProcCredit(ctx context.Context, req ProcCreditReq) (ProcCreditResp, error) {
	if hs, ok := c.HandshakeInfo(); ok && !hs.Capabilities.ProcSpawn {
		return ProcCreditResp{}, fmt.Errorf("driver %q does not advertise proc_spawn capability: %w", hs.Name, ErrNotSupported)
	}
	var resp ProcCreditResp
	if err := c.Call(ctx, MethodProcCredit, req, &resp); err != nil {
		return ProcCreditResp{}, err
	}
	return resp, nil
}

func validateStreamAttachResp(wantSandboxID, wantStreamID string, resp StreamAttachResp) error {
	if strings.TrimSpace(resp.SandboxID) == "" || resp.SandboxID != wantSandboxID {
		return fmt.Errorf("malformed stream.attach response: sandbox_id=%q, want %q", resp.SandboxID, wantSandboxID)
	}
	if strings.TrimSpace(resp.StreamID) == "" || resp.StreamID != wantStreamID {
		return fmt.Errorf("malformed stream.attach response: stream_id=%q, want %q", resp.StreamID, wantStreamID)
	}
	if resp.Truncated && resp.EarliestSeq == 0 {
		return errors.New("malformed stream.attach response: truncated=true without earliest_seq")
	}
	if resp.EarliestSeq > 0 && resp.NextSeq > 0 && resp.EarliestSeq > resp.NextSeq {
		return fmt.Errorf("malformed stream.attach response: earliest_seq=%d > next_seq=%d", resp.EarliestSeq, resp.NextSeq)
	}
	return nil
}

// StreamAttach attaches or resumes an ordered PTY notification stream from after_seq
// (returns ErrNotSupported if the driver does not support stream_resume).
// An ordered notification barrier ensures concurrent live notifications and
// server-replayed frames are filtered strictly to seq > after_seq, deduplicated,
// and delivered in ascending monotonic order regardless of SubscribeStream call order.
func (c *Client) StreamAttach(ctx context.Context, req StreamAttachReq) (StreamAttachResp, error) {
	return c.streamAttachWithSub(ctx, req, nil)
}

// AttachStream atomically registers callbacks for req.StreamID under the attach
// barrier and invokes stream.attach, eliminating any window between subscription
// and replay attachment on an actively emitting stream.
func (c *Client) AttachStream(
	ctx context.Context,
	req StreamAttachReq,
	onOut func(PTYOutputNotif),
	onExit func(PTYExitNotif),
	onLost func(error),
) (StreamAttachResp, func(), error) {
	sub := &ptySubscriber{
		onOut:  onOut,
		onExit: onExit,
		onLost: onLost,
	}
	resp, err := c.streamAttachWithSub(ctx, req, sub)
	if err != nil {
		sub.closed.Store(true)
		return StreamAttachResp{}, nil, err
	}
	streamID := req.StreamID
	unsub := func() {
		sub.closed.Store(true)
		c.ptyMu.Lock()
		if cur, ok := c.streamSubs[streamID]; ok && cur == sub {
			delete(c.streamSubs, streamID)
			delete(c.attachedStreams, streamID)
			c.markDetachedKeyLocked("stream:" + streamID)
		}
		c.clearEarlyForStreamLocked(streamID)
		c.ptyMu.Unlock()
	}
	return resp, unsub, nil
}

func (c *Client) streamAttachWithSub(ctx context.Context, req StreamAttachReq, attachSub *ptySubscriber) (StreamAttachResp, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(req.SandboxID) == "" {
		return StreamAttachResp{}, fmt.Errorf("%w: stream.attach requires non-empty sandbox_id", ErrInvalidParams)
	}
	if strings.TrimSpace(req.StreamID) == "" {
		return StreamAttachResp{}, fmt.Errorf("%w: stream.attach requires non-empty stream_id", ErrInvalidParams)
	}
	if hs, ok := c.HandshakeInfo(); ok && !hs.Capabilities.StreamResume {
		return StreamAttachResp{}, fmt.Errorf("driver %q does not advertise stream_resume capability: %w", hs.Name, ErrNotSupported)
	}

	barrier := &streamAttachBarrier{
		streamID:  req.StreamID,
		sandboxID: req.SandboxID,
		afterSeq:  req.AfterSeq,
		done:      make(chan struct{}),
	}

	// Install the attach barrier before writing stream.attach on the wire,
	// serializing concurrent StreamAttach calls targeting the same stream_id.
	for {
		c.ptyMu.Lock()
		if c.ptyLost {
			lerr := c.ptyLostErr
			c.ptyMu.Unlock()
			return StreamAttachResp{}, lerr
		}
		existing := c.attaching[req.StreamID]
		if existing == nil {
			c.attaching[req.StreamID] = barrier
			c.clearDetachedForStreamLocked(req.StreamID)
			c.markAttachedStreamLocked(req.StreamID)
			c.clearEarlyForStreamLocked(req.StreamID)
			if attachSub != nil {
				c.streamSubs[req.StreamID] = attachSub
			}
			c.ptyMu.Unlock()
			break
		}
		waitDone := existing.done
		c.ptyMu.Unlock()

		select {
		case <-waitDone:
		case <-ctx.Done():
			return StreamAttachResp{}, ctx.Err()
		case <-c.lostCh:
			if err := c.Err(); err != nil {
				return StreamAttachResp{}, err
			}
			return StreamAttachResp{}, ErrDriverLost
		}
	}

	cleanupOnErr := func() {
		if attachSub != nil {
			attachSub.closed.Store(true)
			c.ptyMu.Lock()
			if cur, ok := c.streamSubs[req.StreamID]; ok && cur == attachSub {
				delete(c.streamSubs, req.StreamID)
				delete(c.attachedStreams, req.StreamID)
			}
			c.ptyMu.Unlock()
		}
		c.abortAttachBarrier(barrier)
	}

	var resp StreamAttachResp
	if err := c.callWithBarrier(ctx, MethodStreamAttach, req, &resp, barrier); err != nil {
		cleanupOnErr()
		return StreamAttachResp{}, err
	}
	if err := validateStreamAttachResp(req.SandboxID, req.StreamID, resp); err != nil {
		cleanupOnErr()
		return StreamAttachResp{}, err
	}

	select {
	case <-barrier.done:
		return resp, nil
	case <-ctx.Done():
		cleanupOnErr()
		return StreamAttachResp{}, ctx.Err()
	case <-c.lostCh:
		cleanupOnErr()
		if err := c.Err(); err != nil {
			return StreamAttachResp{}, err
		}
		return StreamAttachResp{}, ErrDriverLost
	}
}

// Keepalive sends an explicit application-level stream.keepalive heartbeat.
func (c *Client) Keepalive(ctx context.Context) (KeepaliveResp, error) {
	seq := c.keepaliveSeq.Add(1)
	var resp KeepaliveResp
	err := c.Call(ctx, MethodStreamKeepalive, KeepaliveReq{
		Seq:    seq,
		SentAt: time.Now().UTC(),
	}, &resp)
	if err != nil {
		return KeepaliveResp{}, err
	}
	c.keepaliveHits.Add(1)
	return resp, nil
}
