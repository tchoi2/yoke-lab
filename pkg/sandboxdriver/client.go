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
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxCapturedStderrBytes = 64 * 1024
	maxEarlyPTYGlobalBytes = 4 * 1024 * 1024
	maxEarlyPTYIDs         = 32
	maxEarlyPTYItemsPerID  = 256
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
	// LANG, LC_*). Control-plane authority vars (TAWL_AUTH_TOKEN, TAWL_TOKEN,
	// TAWL_SOCKET, etc.) are always stripped even if listed here. Backend/provider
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
	OnSandboxState func(SandboxStateNotif)
	OnKeepalive    func(KeepaliveResp, error)
	// OnStderr receives diagnostic lines from the driver's stderr (never parsed as RPC).
	OnStderr func(line string)
}

type rpcResult struct {
	raw json.RawMessage
	err error
}

type queuedNotif struct {
	method string
	params json.RawMessage
}

type earlyPTYItem struct {
	output *PTYOutputNotif
	exit   *PTYExitNotif
}

type earlyPTYBuf struct {
	items   []earlyPTYItem
	bytes   int
	hasExit bool
}

type ptySubscriber struct {
	mu     sync.Mutex
	onOut  func(PTYOutputNotif)
	onExit func(PTYExitNotif)
	onLost func(error)
	closed bool
}

type stateSubscriber struct {
	id uint64
	fn func(SandboxStateNotif)
}

type lostSubscriber struct {
	id uint64
	fn func(error)
}

// Client manages a single out-of-process sandbox driver speaking tawl.sandbox.driver/v1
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

	mu      sync.Mutex
	pending map[int64]chan rpcResult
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

	ptyMu         sync.Mutex
	ptyLost       bool
	ptyLostErr    error
	ptySubs       map[string]*ptySubscriber
	earlyPTY      map[string]*earlyPTYBuf
	earlyPTYBytes int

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

	cmd := exec.Command(normCfg.Command, normCfg.Args...)
	if normCfg.Dir != "" {
		cmd.Dir = normCfg.Dir
	}
	cmd.Env = BuildDriverSubprocessEnv(os.Environ(), normCfg.Env)
	cmd.Stdin = stdinR
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	configureSubprocessAttr(cmd)

	if err := cmd.Start(); err != nil {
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
		cfg.ClientName = "tawl"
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
		cfg:       cfg,
		fw:        NewFrameWriter(w, cfg.MaxMessageBytes),
		fr:        NewFrameReader(r, cfg.MaxMessageBytes),
		closer:    w,
		pending:   make(map[int64]chan rpcResult),
		lostCh:    make(chan struct{}),
		ptySubs:   make(map[string]*ptySubscriber),
		earlyPTY:  make(map[string]*earlyPTYBuf),
		stateSubs: make(map[uint64]stateSubscriber),
		lostSubs:  make(map[uint64]lostSubscriber),
		readDone:  make(chan struct{}),
		notifDone: make(chan struct{}),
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

// HandshakeInfo returns the cached driver.handshake response if Handshake has completed.
func (c *Client) HandshakeInfo() (HandshakeResp, bool) {
	c.handshakeMu.RLock()
	defer c.handshakeMu.RUnlock()
	if c.handshake == nil {
		return HandshakeResp{}, false
	}
	cp := *c.handshake
	cp.IsolationLevels = append([]string(nil), c.handshake.IsolationLevels...)
	return cp, true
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
	early := c.earlyPTY[ptyID]
	if early != nil {
		c.earlyPTYBytes -= early.bytes
		if c.earlyPTYBytes < 0 {
			c.earlyPTYBytes = 0
		}
		delete(c.earlyPTY, ptyID)
	}
	sub.mu.Lock()
	if !alreadyLost {
		c.ptySubs[ptyID] = sub
	}
	c.ptyMu.Unlock()

	if early != nil {
		for _, item := range early.items {
			if item.output != nil && sub.onOut != nil {
				sub.onOut(*item.output)
			}
			if item.exit != nil && sub.onExit != nil {
				sub.onExit(*item.exit)
			}
		}
	}
	if alreadyLost && sub.onLost != nil {
		sub.onLost(lerr)
	}
	sub.mu.Unlock()

	return func() {
		c.ptyMu.Lock()
		if cur, ok := c.ptySubs[ptyID]; ok && cur == sub {
			delete(c.ptySubs, ptyID)
		}
		if eb, ok := c.earlyPTY[ptyID]; ok {
			c.earlyPTYBytes -= eb.bytes
			if c.earlyPTYBytes < 0 {
				c.earlyPTYBytes = 0
			}
			delete(c.earlyPTY, ptyID)
		}
		c.ptyMu.Unlock()
		sub.mu.Lock()
		sub.closed = true
		sub.mu.Unlock()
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
	c.pending = make(map[int64]chan rpcResult)
	c.mu.Unlock()

	for _, ch := range pending {
		select {
		case ch <- rpcResult{err: lerr}:
		default:
		}
	}

	c.ptyMu.Lock()
	c.ptyLost = true
	c.ptyLostErr = lerr
	subs := make([]*ptySubscriber, 0, len(c.ptySubs))
	for _, s := range c.ptySubs {
		subs = append(subs, s)
	}
	c.ptySubs = make(map[string]*ptySubscriber)
	c.earlyPTY = make(map[string]*earlyPTYBuf)
	c.earlyPTYBytes = 0
	c.ptyMu.Unlock()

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
				if !s.closed && s.onLost != nil {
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
			ch, ok := c.pending[id]
			if ok {
				delete(c.pending, id)
			}
			c.mu.Unlock()
			if ok {
				var rerr error
				if msg.Error != nil {
					rerr = msg.Error
				}
				ch <- rpcResult{raw: msg.Result, err: rerr}
			}
			continue
		}
		if msg.IsNotification() {
			c.notifMu.Lock()
			if len(c.notifQ) >= maxNotifQueueLen {
				dropped := false
				for i := range c.notifQ {
					if c.notifQ[i].method == NotifyPTYOutput {
						copy(c.notifQ[i:], c.notifQ[i+1:])
						c.notifQ[len(c.notifQ)-1] = queuedNotif{}
						c.notifQ = c.notifQ[:len(c.notifQ)-1]
						dropped = true
						break
					}
				}
				if !dropped {
					c.notifQ[0] = queuedNotif{}
					c.notifQ = c.notifQ[1:]
				}
			}
			c.notifQ = append(c.notifQ, queuedNotif{method: msg.Method, params: msg.Params})
			c.notifCond.Signal()
			c.notifMu.Unlock()
		}
	}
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

		c.dispatchNotification(ev.method, ev.params)
	}
}

func (c *Client) dispatchNotification(method string, params json.RawMessage) {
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
		sub, ok := c.ptySubs[n.PTYID]
		if !ok {
			eb := c.earlyPTY[n.PTYID]
			if eb == nil {
				if len(c.earlyPTY) >= maxEarlyPTYIDs {
					c.ptyMu.Unlock()
					return
				}
				eb = &earlyPTYBuf{}
				c.earlyPTY[n.PTYID] = eb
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
		sub.mu.Lock()
		if !sub.closed && sub.onOut != nil {
			sub.onOut(n)
		}
		sub.mu.Unlock()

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
		sub, ok := c.ptySubs[n.PTYID]
		if !ok {
			eb := c.earlyPTY[n.PTYID]
			if eb == nil {
				if len(c.earlyPTY) >= maxEarlyPTYIDs {
					c.ptyMu.Unlock()
					return
				}
				eb = &earlyPTYBuf{}
				c.earlyPTY[n.PTYID] = eb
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
		sub.mu.Lock()
		if !sub.closed && sub.onExit != nil {
			sub.onExit(n)
		}
		sub.mu.Unlock()

	case NotifySandboxState:
		var n SandboxStateNotif
		if err := json.Unmarshal(params, &n); err != nil {
			return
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
	c.pending[id] = resCh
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
	c.handshakeMu.Lock()
	cp := resp
	cp.IsolationLevels = append([]string(nil), resp.IsolationLevels...)
	c.handshake = &cp
	c.handshakeMu.Unlock()

	c.startKeepaliveLoop()
	return resp, nil
}

// CreateSandbox provisions a remote sandbox after enforcing zero-secret env scrubbing.
func (c *Client) CreateSandbox(ctx context.Context, req CreateSandboxReq) (CreateSandboxResp, error) {
	cleanEnv, err := c.prepareSandboxEnv(req.Env)
	if err != nil {
		return CreateSandboxResp{}, err
	}
	req.Env = cleanEnv
	var resp CreateSandboxResp
	if err := c.Call(ctx, MethodSandboxCreate, req, &resp); err != nil {
		return CreateSandboxResp{}, err
	}
	return resp, nil
}

// SandboxStatus queries authoritative sandbox state.
func (c *Client) SandboxStatus(ctx context.Context, sandboxID string) (StatusSandboxResp, error) {
	var resp StatusSandboxResp
	if err := c.Call(ctx, MethodSandboxStatus, StatusSandboxReq{SandboxID: sandboxID}, &resp); err != nil {
		return StatusSandboxResp{}, err
	}
	return resp, nil
}

// DestroySandbox tears down a remote sandbox idempotently.
func (c *Client) DestroySandbox(ctx context.Context, sandboxID string) (DestroySandboxResp, error) {
	var resp DestroySandboxResp
	if err := c.Call(ctx, MethodSandboxDestroy, DestroySandboxReq{SandboxID: sandboxID}, &resp); err != nil {
		return DestroySandboxResp{}, err
	}
	return resp, nil
}

// SuspendSandbox suspends a remote sandbox (returns ErrNotSupported if unsupported).
func (c *Client) SuspendSandbox(ctx context.Context, sandboxID string) (SuspendSandboxResp, error) {
	var resp SuspendSandboxResp
	if err := c.Call(ctx, MethodSandboxSuspend, SuspendSandboxReq{SandboxID: sandboxID}, &resp); err != nil {
		return SuspendSandboxResp{}, err
	}
	return resp, nil
}

// ResumeSandbox resumes a suspended remote sandbox (returns ErrNotSupported if unsupported).
func (c *Client) ResumeSandbox(ctx context.Context, sandboxID string) (ResumeSandboxResp, error) {
	var resp ResumeSandboxResp
	if err := c.Call(ctx, MethodSandboxResume, ResumeSandboxReq{SandboxID: sandboxID}, &resp); err != nil {
		return ResumeSandboxResp{}, err
	}
	return resp, nil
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
	var resp FSUploadResp
	if err := c.Call(ctx, MethodFSUpload, req, &resp); err != nil {
		return FSUploadResp{}, err
	}
	return resp, nil
}

// FSDownload transfers files, workspace entries, or a git bundle from a remote sandbox.
func (c *Client) FSDownload(ctx context.Context, req FSDownloadReq) (FSDownloadResp, error) {
	var resp FSDownloadResp
	if err := c.Call(ctx, MethodFSDownload, req, &resp); err != nil {
		return FSDownloadResp{}, err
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
