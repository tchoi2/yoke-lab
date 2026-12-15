package wsd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tchoi2/yoke/internal/c9ingest"
)

const (
	// Subcommand is the hidden internal subcommand (`yoke __wsd ...`) used inside
	// bwrap jails via `/run/yoke/jail-exec __wsd ...` with zero extra host binaries.
	Subcommand = "__wsd"

	// EnvIngestSocket specifies the Zone 3 ingest-only UDS path (in-jail default: /run/yoke/ingest.sock).
	EnvIngestSocket = "YOKE_WSD_INGEST_SOCKET"

	// EnvToken specifies the per-workspace Zone 3 ingest-only bearer token.
	EnvToken = "YOKE_WSD_TOKEN"

	// EnvSessionID specifies the target session ID for C9 ingest paths.
	EnvSessionID = "YOKE_WSD_SESSION_ID"

	// EnvHookSocket specifies an optional local in-jail UDS path where hooks emit NDJSON events.
	EnvHookSocket = "YOKE_WSD_HOOK_SOCKET"

	// EnvHookFIFO specifies an optional local in-jail FIFO path where hooks write NDJSON events.
	EnvHookFIFO = "YOKE_WSD_HOOK_FIFO"

	// EnvOutboxPath specifies an optional bounded local disk outbox file path.
	EnvOutboxPath = "YOKE_WSD_OUTBOX_PATH"

	// EnvKeepalive specifies the C9 application keepalive interval (default 60s).
	EnvKeepalive = "YOKE_WSD_KEEPALIVE"

	// DefaultInJailIngestSocket is the standard bind-mount path of the C9 ingest UDS inside a jail.
	DefaultInJailIngestSocket = "/run/yoke/ingest.sock"

	// DefaultKeepaliveInterval is the default C9 keepalive interval (60-120s range).
	DefaultKeepaliveInterval = c9ingest.DefaultKeepaliveInterval

	// DefaultFlushInterval is how often the relay wakes to flush buffered events if idle.
	DefaultFlushInterval = 250 * time.Millisecond

	// DefaultRetryBaseDelay is the initial retry backoff when Zone 1 ingest is unreachable.
	DefaultRetryBaseDelay = 100 * time.Millisecond

	// DefaultRetryMaxDelay caps exponential retry backoff.
	DefaultRetryMaxDelay = 2 * time.Second

	maxInputLineBytes = 64 * 1024
)

func init() {
	// Keep Go runtime thread count minimal when launched inside cgroup-bounded jails
	// via `/run/yoke/jail-exec __wsd ...`.
	if len(os.Args) > 1 && os.Args[1] == Subcommand {
		runtime.GOMAXPROCS(1)
	}
}

// Config configures a Zone 3 wsd relay instance.
type Config struct {
	IngestSocket      string
	Token             string
	SessionID         string
	RelaySessionID    string
	HookSocket        string
	HookFIFO          string
	Stdin             io.Reader
	OutboxPath        string
	MaxOutboxEntries  int
	MaxOutboxBytes    int
	MaxEntryBytes     int
	MaxBatchEvents    int
	MaxBatchBytes     int
	FlushInterval     time.Duration
	KeepaliveInterval time.Duration
	RetryBaseDelay    time.Duration
	RetryMaxDelay     time.Duration
	RequestTimeout    time.Duration
	ReadyFile         string
	Stderr            io.Writer

	// Package-internal test hook (nil in production).
	verifyPeerUID func(net.Conn) error
}

// RelayStats reports local Zone 3 relay counters.
type RelayStats struct {
	Outbox                OutboxStats `json:"outbox"`
	EventsIngestedLocal   int64       `json:"events_ingested_local"`
	LocalMalformedDropped int64       `json:"local_malformed_dropped"`
	BatchesFlushed        int64       `json:"batches_flushed"`
	FlushErrors           int64       `json:"flush_errors"`
	KeepalivesSent        int64       `json:"keepalives_sent"`
	KeepaliveErrors       int64       `json:"keepalive_errors"`
}

// Relay is the Zone 3 wsd relay daemon (Component 14, Contract C9).
// It buffers local harness hook/event NDJSON inputs in a bounded at-least-once outbox
// and flushes batched C9 events + periodic keepalives outbound over the ingest-only UDS.
type Relay struct {
	cfg     Config
	outbox  *Outbox
	client  *http.Client
	flushCh chan struct{}

	eventsIngestedLocal   atomic.Int64
	localMalformedDropped atomic.Int64
	batchesFlushed        atomic.Int64
	flushErrors           atomic.Int64
	keepalivesSent        atomic.Int64
	keepaliveErrors       atomic.Int64
}

// NewRelay validates Config and constructs a Zone 3 wsd Relay.
func NewRelay(cfg Config) (*Relay, error) {
	cfg.IngestSocket = strings.TrimSpace(cfg.IngestSocket)
	if cfg.IngestSocket == "" {
		cfg.IngestSocket = DefaultInJailIngestSocket
	}
	cfg.Token = strings.TrimSpace(cfg.Token)
	if cfg.Token == "" {
		return nil, fmt.Errorf("wsd: ingest token is required")
	}
	cfg.SessionID = strings.TrimSpace(cfg.SessionID)
	if cfg.SessionID == "" {
		return nil, fmt.Errorf("wsd: session_id is required")
	}
	if cfg.MaxBatchEvents <= 0 || cfg.MaxBatchEvents > c9ingest.DefaultMaxBatchEvents {
		cfg.MaxBatchEvents = 16
	}
	if cfg.MaxBatchBytes <= 0 || cfg.MaxBatchBytes > c9ingest.DefaultMaxRequestBytes-2048 {
		cfg.MaxBatchBytes = 48 * 1024
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = DefaultFlushInterval
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = DefaultKeepaliveInterval
	}
	if cfg.RetryBaseDelay <= 0 {
		cfg.RetryBaseDelay = DefaultRetryBaseDelay
	}
	if cfg.RetryMaxDelay <= 0 {
		cfg.RetryMaxDelay = DefaultRetryMaxDelay
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 5 * time.Second
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}

	ob, err := NewOutbox(OutboxConfig{
		Path:           cfg.OutboxPath,
		RelaySessionID: cfg.RelaySessionID,
		MaxEntries:     cfg.MaxOutboxEntries,
		MaxTotalBytes:  cfg.MaxOutboxBytes,
		MaxEntryBytes:  cfg.MaxEntryBytes,
	})
	if err != nil {
		return nil, err
	}

	return &Relay{
		cfg:     cfg,
		outbox:  ob,
		client:  newUnixHTTPClient(cfg.IngestSocket, cfg.RequestTimeout),
		flushCh: make(chan struct{}, 1),
	}, nil
}

// newUnixHTTPClient constructs a dedicated HTTP-over-UDS client with Proxy explicitly
// disabled so in-jail HTTP_PROXY/HTTPS_PROXY settings never intercept C9 ingest traffic.
func newUnixHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

// Outbox returns the relay's bounded local outbox.
func (r *Relay) Outbox() *Outbox {
	return r.outbox
}

// Stats returns a snapshot of Zone 3 relay counters.
func (r *Relay) Stats() RelayStats {
	return RelayStats{
		Outbox:                r.outbox.Stats(),
		EventsIngestedLocal:   r.eventsIngestedLocal.Load(),
		LocalMalformedDropped: r.localMalformedDropped.Load(),
		BatchesFlushed:        r.batchesFlushed.Load(),
		FlushErrors:           r.flushErrors.Load(),
		KeepalivesSent:        r.keepalivesSent.Load(),
		KeepaliveErrors:       r.keepaliveErrors.Load(),
	}
}

// Enqueue buffers one local event in the bounded outbox and signals the flush loop.
func (r *Relay) Enqueue(ev c9ingest.WireEvent) (int64, error) {
	seq, err := r.outbox.Append(ev)
	if err != nil {
		return 0, err
	}
	r.eventsIngestedLocal.Add(1)
	r.triggerFlush()
	return seq, nil
}

// EnqueueLine parses one NDJSON event line into the bounded outbox.
// Malformed lines are dropped and counted locally without erroring or crashing.
func (r *Relay) EnqueueLine(line []byte) (int64, bool) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return 0, false
	}
	var ev c9ingest.WireEvent
	if err := json.Unmarshal(trimmed, &ev); err != nil {
		r.localMalformedDropped.Add(1)
		return 0, false
	}
	if strings.TrimSpace(ev.Type) == "" {
		r.localMalformedDropped.Add(1)
		return 0, false
	}
	seq, err := r.Enqueue(ev)
	if err != nil {
		r.localMalformedDropped.Add(1)
		return 0, false
	}
	return seq, true
}

func (r *Relay) triggerFlush() {
	select {
	case r.flushCh <- struct{}{}:
	default:
	}
}

// Run starts local input listeners (HookSocket, HookFIFO, Stdin), the outbound C9
// flush loop, and the periodic C9 keepalive loop until ctx is canceled. On shutdown,
// it performs a bounded best-effort final flush without signaling sibling processes.
func (r *Relay) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	var (
		hookLn net.Listener
		wg     sync.WaitGroup
	)

	if sock := strings.TrimSpace(r.cfg.HookSocket); sock != "" {
		ln, err := listenLocalUnixSocket(sock)
		if err != nil {
			return err
		}
		hookLn = ln
		defer func() {
			_ = ln.Close()
			if fi, lerr := os.Lstat(sock); lerr == nil && fi.Mode()&os.ModeSocket != 0 {
				_ = os.Remove(sock)
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			r.serveHookSocket(ctx, ln)
		}()
	}

	if fifoPath := strings.TrimSpace(r.cfg.HookFIFO); fifoPath != "" {
		absFIFO, err := validateHookFIFOPath(fifoPath)
		if err != nil {
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.serveHookFIFO(ctx, absFIFO)
		}()
	}

	if r.cfg.Stdin != nil {
		go r.readNDJSONStreamCtx(ctx, r.cfg.Stdin)
	}

	if rf := strings.TrimSpace(r.cfg.ReadyFile); rf != "" {
		_ = os.MkdirAll(filepath.Dir(rf), 0o700)
		_ = os.WriteFile(rf, []byte(fmt.Sprintf("pid=%d\n", os.Getpid())), 0o600)
	}

	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		r.flushLoop(ctx)
	}()

	keepaliveDone := make(chan struct{})
	go func() {
		defer close(keepaliveDone)
		r.keepaliveLoop(ctx)
	}()

	<-ctx.Done()

	if hookLn != nil {
		_ = hookLn.Close()
	}
	<-flushDone
	<-keepaliveDone

	// Best-effort bounded final flush before exiting cleanly.
	finalCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	_ = r.FlushOnce(finalCtx)
	cancel()

	if tr, ok := r.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	wg.Wait()
	return nil
}

func listenLocalUnixSocket(sockPath string) (net.Listener, error) {
	absSock, err := filepath.Abs(sockPath)
	if err != nil {
		return nil, fmt.Errorf("wsd resolve hook socket %q: %w", sockPath, err)
	}
	sockPath = filepath.Clean(absSock)
	if err := ensurePrivateHookSocketDir(filepath.Dir(sockPath)); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("wsd refusing symlink hook socket path %q", sockPath)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("wsd refusing to overwrite non-socket hook path %q", sockPath)
		}
		_ = os.Remove(sockPath)
	}
	ln, err := listenUnixPrivate(sockPath)
	if err != nil {
		return nil, fmt.Errorf("wsd listen hook socket %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("wsd chmod hook socket %s: %w", sockPath, err)
	}
	return ln, nil
}

func (r *Relay) serveHookSocket(ctx context.Context, ln net.Listener) {
	var (
		connWG sync.WaitGroup
		connMu sync.Mutex
		conns  = make(map[net.Conn]struct{})
	)
	doneWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			connMu.Lock()
			for c := range conns {
				_ = c.Close()
			}
			connMu.Unlock()
		case <-doneWatch:
		}
	}()
	defer func() {
		close(doneWatch)
		connWG.Wait()
	}()

	verifyPeer := r.cfg.verifyPeerUID
	if verifyPeer == nil {
		verifyPeer = verifyUnixPeerSameUID
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		if verr := verifyPeer(conn); verr != nil {
			_ = conn.Close()
			continue
		}
		connMu.Lock()
		if ctx.Err() != nil {
			connMu.Unlock()
			_ = conn.Close()
			return
		}
		conns[conn] = struct{}{}
		connMu.Unlock()

		connWG.Add(1)
		go func(c net.Conn) {
			defer connWG.Done()
			defer func() {
				connMu.Lock()
				delete(conns, c)
				connMu.Unlock()
				_ = c.Close()
			}()
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			r.readNDJSONStreamCtx(ctx, c)
		}(conn)
	}
}

func (r *Relay) serveHookFIFO(ctx context.Context, fifoPath string) {
	for ctx.Err() == nil {
		f, err := openValidatedHookFIFO(fifoPath)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		r.readNDJSONStreamCtx(ctx, f)
		_ = f.Close()
		select {
		case <-ctx.Done():
			return
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (r *Relay) readNDJSONStream(rd io.Reader) {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 4096), maxInputLineBytes)
	for sc.Scan() {
		r.EnqueueLine(sc.Bytes())
	}
}

func (r *Relay) readNDJSONStreamCtx(ctx context.Context, rd io.Reader) {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 4096), maxInputLineBytes)
	for sc.Scan() {
		if ctx.Err() != nil {
			return
		}
		r.EnqueueLine(sc.Bytes())
	}
}

func (r *Relay) flushLoop(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.FlushInterval)
	defer ticker.Stop()

	backoff := r.cfg.RetryBaseDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.flushCh:
		case <-ticker.C:
		}

		for ctx.Err() == nil {
			pending := r.outbox.Stats().Pending
			if pending == 0 {
				backoff = r.cfg.RetryBaseDelay
				break
			}
			err := r.FlushOnce(ctx)
			if err == nil {
				backoff = r.cfg.RetryBaseDelay
				if r.outbox.Stats().Pending == 0 {
					break
				}
				continue
			}
			if ctx.Err() != nil {
				return
			}
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > r.cfg.RetryMaxDelay {
				backoff = r.cfg.RetryMaxDelay
			}
			break
		}
	}
}

func (r *Relay) keepaliveLoop(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.KeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.SendKeepalive(ctx); err != nil && ctx.Err() == nil {
				r.keepaliveErrors.Add(1)
			}
		}
	}
}

// FlushOnce attempts to deliver one pending batch to Zone 1 over the ingest UDS and
// advances the local outbox upon receiving Zone 1's explicit ack_seq. On permanent
// 400/413 batch rejection with >1 events, it probes the head item individually so
// malformed entries are dropped cleanly without head-of-line deadlocking valid events.
func (r *Relay) FlushOnce(ctx context.Context) error {
	batch := r.outbox.PeekBatch(r.cfg.MaxBatchEvents, r.cfg.MaxBatchBytes)
	if len(batch) == 0 {
		return nil
	}

	status, ack, err := r.sendBatch(ctx, batch)
	if err != nil {
		r.flushErrors.Add(1)
		return err
	}

	switch status {
	case http.StatusOK:
		if ack.AckSeq > 0 {
			_ = r.outbox.Ack(ack.AckSeq)
		} else if len(batch) > 0 {
			_ = r.outbox.Ack(batch[len(batch)-1].Seq)
		}
		r.batchesFlushed.Add(1)
		return nil

	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		if len(batch) == 1 {
			r.outbox.DropFront()
			r.flushErrors.Add(1)
			return fmt.Errorf("wsd ingest HTTP %d: %s", status, strings.TrimSpace(ack.Error))
		}
		// Isolate the head item on multi-event permanent rejection so a poisoned front
		// batch can never head-of-line deadlock subsequent valid events.
		singleStatus, singleAck, singleErr := r.sendBatch(ctx, batch[:1])
		if singleErr == nil && singleStatus == http.StatusOK {
			if singleAck.AckSeq > 0 {
				_ = r.outbox.Ack(singleAck.AckSeq)
			} else {
				_ = r.outbox.Ack(batch[0].Seq)
			}
			r.batchesFlushed.Add(1)
			return nil
		}
		if singleErr == nil && (singleStatus == http.StatusBadRequest || singleStatus == http.StatusRequestEntityTooLarge) {
			r.outbox.DropFront()
		}
		r.flushErrors.Add(1)
		return fmt.Errorf("wsd ingest HTTP %d: %s", status, strings.TrimSpace(ack.Error))

	default:
		r.flushErrors.Add(1)
		return fmt.Errorf("wsd ingest HTTP %d: %s", status, strings.TrimSpace(ack.Error))
	}
}

func (r *Relay) sendBatch(ctx context.Context, batch []c9ingest.WireEvent) (int, c9ingest.IngestBatchResponse, error) {
	rawItems := make([]json.RawMessage, 0, len(batch))
	for _, ev := range batch {
		b, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		rawItems = append(rawItems, b)
	}
	payload, err := json.Marshal(c9ingest.IngestBatchRequest{
		RelaySessionID: r.outbox.RelaySessionID(),
		Events:         rawItems,
	})
	if err != nil {
		return 0, c9ingest.IngestBatchResponse{}, err
	}

	endpoint := fmt.Sprintf("http://c9.local/v1/c9/sessions/%s/events", url.PathEscape(r.cfg.SessionID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, c9ingest.IngestBatchResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.client.Do(req)
	if err != nil {
		return 0, c9ingest.IngestBatchResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	var ack c9ingest.IngestBatchResponse
	_ = json.Unmarshal(respBody, &ack)
	return resp.StatusCode, ack, nil
}

// SendKeepalive sends one C9 application keepalive frame over the ingest-only UDS.
func (r *Relay) SendKeepalive(ctx context.Context) error {
	st := r.outbox.Stats()
	body, err := json.Marshal(c9ingest.KeepaliveRequest{
		RelaySessionID: st.RelaySessionID,
		AckSeq:         st.AckedSeq,
		Pending:        st.Pending,
	})
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("http://c9.local/v1/c9/sessions/%s/keepalive", url.PathEscape(r.cfg.SessionID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("wsd keepalive HTTP %d", resp.StatusCode)
	}
	r.keepalivesSent.Add(1)
	return nil
}

// EmitToHookSocket writes one NDJSON event line to a running local wsd hook UDS.
func EmitToHookSocket(hookSock string, ev c9ingest.WireEvent) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	b = append(b, '\n')

	conn, err := net.DialTimeout("unix", hookSock, 2*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(b)
	return err
}

// EmitDirect sends a single C9 event directly over the bound ingest-only UDS using
// a stable relay session bucket so repeated CLI invocations do not churn relay IDs.
func EmitDirect(ctx context.Context, ingestSock, token, sessionID string, ev c9ingest.WireEvent) (c9ingest.IngestBatchResponse, error) {
	if ev.Seq <= 0 || ev.Seq >= math.MaxInt64 {
		ev.Seq = time.Now().UTC().UnixNano()
	}
	rawEv, err := json.Marshal(ev)
	if err != nil {
		return c9ingest.IngestBatchResponse{}, err
	}
	body, err := json.Marshal(c9ingest.IngestBatchRequest{
		RelaySessionID: "emit-direct",
		Events:         []json.RawMessage{rawEv},
	})
	if err != nil {
		return c9ingest.IngestBatchResponse{}, err
	}

	client := newUnixHTTPClient(ingestSock, 5*time.Second)
	endpoint := fmt.Sprintf("http://c9.local/v1/c9/sessions/%s/events", url.PathEscape(sessionID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return c9ingest.IngestBatchResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return c9ingest.IngestBatchResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	var ack c9ingest.IngestBatchResponse
	_ = json.Unmarshal(respBody, &ack)
	if resp.StatusCode != http.StatusOK {
		return ack, fmt.Errorf("c9 ingest HTTP %d: %s", resp.StatusCode, strings.TrimSpace(ack.Error))
	}
	return ack, nil
}
