package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox/broker"
)

const (
	// BenchGatewayPlaceholder is the non-secret placeholder token placed inside the sandbox.
	BenchGatewayPlaceholder = "yoke-bench-placeholder-token"

	// BenchGatewayCredPrefix identifies the Zone 1 credential for leak verification.
	BenchGatewayCredPrefix = "bench-zone1-cred-"

	defaultStreamChunkBytes = 4096
)

var fixtureRE = regexp.MustCompile(`^stream-(\d+)([kmg]?)-(\d+)(ms|s)$`)

// StreamFixture describes a deterministic streaming model response fixture (PH9).
type StreamFixture struct {
	Name           string
	TotalBytes     int
	TargetDuration time.Duration
	ChunkSize      int
}

// ParseStreamFixture parses names like "stream-64k-200ms" or "stream-1m-1s".
func ParseStreamFixture(name string) (StreamFixture, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	m := fixtureRE.FindStringSubmatch(norm)
	if m == nil {
		return StreamFixture{}, fmt.Errorf("invalid stream fixture %q (want stream-<size>[k|m|g]-<dur>(ms|s))", name)
	}
	sizeNum, err := strconv.Atoi(m[1])
	if err != nil || sizeNum <= 0 {
		return StreamFixture{}, fmt.Errorf("invalid fixture size in %q", name)
	}
	mult := 1
	switch m[2] {
	case "":
		mult = 1
	case "k":
		mult = 1024
	case "m":
		mult = 1024 * 1024
	case "g":
		mult = 1024 * 1024 * 1024
	default:
		return StreamFixture{}, fmt.Errorf("unsupported size unit %q in %q", m[2], name)
	}
	totalBytes := sizeNum * mult
	if totalBytes <= 0 || totalBytes > 64*1024*1024 {
		return StreamFixture{}, fmt.Errorf("fixture size %d out of bounds (1B..64MiB)", totalBytes)
	}

	durNum, err := strconv.Atoi(m[3])
	if err != nil || durNum < 0 {
		return StreamFixture{}, fmt.Errorf("invalid fixture duration in %q", name)
	}
	var dur time.Duration
	if m[4] == "s" {
		dur = time.Duration(durNum) * time.Second
	} else {
		dur = time.Duration(durNum) * time.Millisecond
	}

	chunkSize := defaultStreamChunkBytes
	if chunkSize > totalBytes {
		chunkSize = totalBytes
	}
	return StreamFixture{
		Name:           norm,
		TotalBytes:     totalBytes,
		TargetDuration: dur,
		ChunkSize:      chunkSize,
	}, nil
}

// FakeModelServer is a loopback deterministic streaming model server used by PH9.
// It verifies that yoke's EgressBroker swapped the sandbox placeholder for the real
// Zone 1 credential before streaming fixed-size SSE chunks at deterministic pacing.
type FakeModelServer struct {
	ln          net.Listener
	srv         *http.Server
	url         string
	placeholder string
	credential  string

	authOK   atomic.Int64
	authFail atomic.Int64
}

// StartFakeModelServer starts a loopback streaming fake model server with a freshly
// generated 256-bit Zone 1 credential.
func StartFakeModelServer() (*FakeModelServer, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("generate fake model credential: %w", err)
	}
	cred := BenchGatewayCredPrefix + hex.EncodeToString(raw[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen fake model server: %w", err)
	}
	s := &FakeModelServer{
		ln:          ln,
		url:         "http://" + ln.Addr().String(),
		placeholder: BenchGatewayPlaceholder,
		credential:  cred,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/messages", s.handleMessages)
	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = s.srv.Serve(ln)
	}()
	return s, nil
}

// URL returns the loopback origin URL ("http://127.0.0.1:<port>").
func (s *FakeModelServer) URL() string { return s.url }

// Placeholder returns the non-secret token given to the sandbox.
func (s *FakeModelServer) Placeholder() string { return s.placeholder }

// Credential returns the Zone 1 credential expected from the EgressBroker gateway.
func (s *FakeModelServer) Credential() string { return s.credential }

// AuthOKCount returns the number of requests that presented the verified Zone 1 credential.
func (s *FakeModelServer) AuthOKCount() int64 { return s.authOK.Load() }

// AuthFailCount returns the number of requests rejected with 401.
func (s *FakeModelServer) AuthFailCount() int64 { return s.authFail.Load() }

// Close shuts down the fake model server cleanly.
func (s *FakeModelServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

type fakeModelReq struct {
	Fixture string `json:"fixture"`
}

func (s *FakeModelServer) handleMessages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	gotKey := r.Header.Get("X-Api-Key")
	if subtle.ConstantTimeCompare([]byte(gotKey), []byte(s.credential)) != 1 {
		s.authFail.Add(1)
		http.Error(w, "unauthorized: gateway credential swap missing or invalid", http.StatusUnauthorized)
		return
	}
	s.authOK.Add(1)

	var body fakeModelReq
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body)
	}
	if strings.TrimSpace(body.Fixture) == "" {
		body.Fixture = "stream-64k-200ms"
	}
	fx, err := ParseStreamFixture(body.Fixture)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Bench-Fixture", fx.Name)
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	chunks := (fx.TotalBytes + fx.ChunkSize - 1) / fx.ChunkSize
	if chunks < 1 {
		chunks = 1
	}
	var gap time.Duration
	if chunks > 1 && fx.TargetDuration > 0 {
		gap = fx.TargetDuration / time.Duration(chunks-1)
	}

	remaining := fx.TotalBytes
	for i := 0; i < chunks && remaining > 0; i++ {
		if i > 0 && gap > 0 {
			timer := time.NewTimer(gap)
			select {
			case <-r.Context().Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		n := fx.ChunkSize
		if n > remaining {
			n = remaining
		}
		frame := buildSSEFrame(i, n)
		if _, err := w.Write(frame); err != nil {
			return
		}
		flusher.Flush()
		remaining -= len(frame)
	}
}

// buildSSEFrame returns an exact n-byte pure-ASCII SSE data line.
func buildSSEFrame(seq, n int) []byte {
	const prefixFmt = "data: {\"seq\":%04d,\"pad\":\""
	const suffix = "\"}\n\n"
	prefix := fmt.Sprintf(prefixFmt, seq)
	if n <= len(prefix)+len(suffix) {
		out := make([]byte, n)
		for i := range out {
			out[i] = 'x'
		}
		if n > 0 {
			out[n-1] = '\n'
		}
		return out
	}
	padLen := n - len(prefix) - len(suffix)
	buf := make([]byte, 0, n)
	buf = append(buf, prefix...)
	for i := 0; i < padLen; i++ {
		buf = append(buf, byte('a'+(i%26)))
	}
	buf = append(buf, suffix...)
	return buf
}

// StartGatewayBroker launches yoke's real local EgressBroker in credential-swapping
// gateway mode pointing at the loopback FakeModelServer.
func StartGatewayBroker(socketPath string, fm *FakeModelServer) (*broker.EgressBroker, error) {
	up, err := url.Parse(fm.URL())
	if err != nil {
		return nil, fmt.Errorf("parse fake model URL: %w", err)
	}
	eb, err := broker.StartEgressBroker(broker.Config{
		SocketPath:  socketPath,
		VirtualHost: broker.DefaultVirtualHost,
		Gateway: &broker.GatewayConfig{
			Upstream:                 up,
			Placeholder:              fm.Placeholder(),
			Credential:               fm.Credential(),
			AllowLoopbackUpstream:    true,
			AllowInsecureCredential:  true,
			AcceptLoopbackBridgeHost: true,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("start gateway egress broker: %w", err)
	}
	return eb, nil
}

// ModelProbeResult is the JSON object emitted by the in-sandbox PH9 streaming probe.
type ModelProbeResult struct {
	Status           int       `json:"status"`
	Bytes            int64     `json:"bytes"`
	Chunks           int       `json:"chunks"`
	TTFBMS           float64   `json:"ttfb_ms"`
	TotalMS          float64   `json:"total_ms"`
	InterChunkP50MS  float64   `json:"inter_chunk_p50_ms"`
	InterChunkP95MS  float64   `json:"inter_chunk_p95_ms"`
	ThroughputBPS    float64   `json:"throughput_bps"`
	LeakedCredential bool      `json:"leaked_credential"`
	InterChunkGapsMS []float64 `json:"-"`
}

// modelProbePythonScript runs inside the sandbox (using only Python 3 stdlib) to send
// a streaming POST /v1/messages request through yoke's local broker gateway, measure
// TTFB, inter-chunk arrival gaps, and throughput, and assert zero credential reflection.
const modelProbePythonScript = `import http.client
import json
import math
import socket
import sys
import time
import urllib.parse

class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path, host, timeout=60):
        super().__init__(host, timeout=timeout)
        self._sock_path = sock_path
    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._sock_path)
        self.sock = s

def pct(vals, q):
    if not vals:
        return 0.0
    sv = sorted(vals)
    idx = max(0, min(len(sv) - 1, math.ceil(q * len(sv)) - 1))
    return sv[idx]

mode = sys.argv[1]
target = sys.argv[2]
host_hdr = sys.argv[3]
path = sys.argv[4]
placeholder = sys.argv[5]
fixture = sys.argv[6]
cred_prefix = sys.argv[7]

body = json.dumps({"fixture": fixture}).encode("ascii")
headers = {
    "Host": host_hdr,
    "Content-Type": "application/json",
    "X-Api-Key": placeholder,
}

t0 = time.monotonic()
if mode == "unix":
    conn = UnixHTTPConnection(target, host_hdr, timeout=60)
else:
    u = urllib.parse.urlparse(target)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=60)
    path = u.path or "/v1/messages"

conn.request("POST", path, body=body, headers=headers)
resp = conn.getresponse()

leaked = False
for k, v in resp.getheaders():
    if cred_prefix in k or cred_prefix in v:
        leaked = True

total_bytes = 0
chunks = 0
ttfb_ms = 0.0
prev_t = None
gaps = []
while True:
    chunk = resp.read1(4096)
    if not chunk:
        break
    now = time.monotonic()
    if chunks == 0:
        ttfb_ms = (now - t0) * 1000.0
    elif prev_t is not None:
        gaps.append((now - prev_t) * 1000.0)
    prev_t = now
    chunks += 1
    total_bytes += len(chunk)
    if cred_prefix.encode("ascii") in chunk:
        leaked = True

total_ms = (time.monotonic() - t0) * 1000.0
conn.close()

bps = 0.0
if total_ms > 0:
    bps = total_bytes / (total_ms / 1000.0)

out = {
    "status": resp.status,
    "bytes": total_bytes,
    "chunks": chunks,
    "ttfb_ms": round(ttfb_ms, 3),
    "total_ms": round(total_ms, 3),
    "inter_chunk_p50_ms": round(pct(gaps, 0.50), 3),
    "inter_chunk_p95_ms": round(pct(gaps, 0.95), 3),
    "throughput_bps": round(bps, 1),
    "leaked_credential": leaked,
}
print(json.dumps(out))
`

// BuildModelProbeArgv builds the python3 command line to invoke the PH9 streaming probe.
// mode must be "http" (for bwrap -> broker.yoke.internal:18080) or "unix" (for fake-driver -> broker UDS).
func BuildModelProbeArgv(mode, target, hostHeader, placeholder, fixture string) []string {
	return []string{
		"python3",
		"-c",
		modelProbePythonScript,
		mode,
		target,
		hostHeader,
		"/v1/messages",
		placeholder,
		fixture,
		BenchGatewayCredPrefix,
	}
}
