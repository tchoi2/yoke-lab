//go:build linux

package broker_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter/opencode"
	"github.com/tchoi2/yoke/internal/conformance/replaymodel"
	"github.com/tchoi2/yoke/internal/provider"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
	"github.com/tchoi2/yoke/internal/sandbox/bwrap"
	"github.com/tchoi2/yoke/internal/store"
)

const (
	probePolicySubcmd = "__broker-test-policy"
	probeNativeSubcmd = "__broker-test-native"
)

func TestMain(m *testing.M) {
	bwrap.MaybeRunJailExec()
	maybeRunBrokerTestProbe()
	os.Exit(m.Run())
}

// maybeRunBrokerTestProbe executes in-jail Go probe subcommands using the test
// binary itself (already bind-mounted read-only at /run/yoke/jail-exec) so Go
// stdlib http.ProxyFromEnvironment and provider.NewOpenAIProvider are tested
// natively inside the real bwrap jail with zero build latency.
func maybeRunBrokerTestProbe() {
	if len(os.Args) < 2 {
		return
	}
	switch os.Args[1] {
	case probePolicySubcmd:
		os.Exit(runPolicyProbe(os.Args[2:]))
	case probeNativeSubcmd:
		os.Exit(runNativeProviderProbe(os.Args[2:]))
	}
}

type policyProbeResult struct {
	DirectHostErr     string `json:"direct_host_err"`
	DirectHostBlocked bool   `json:"direct_host_blocked"`
	ConnectIMDSStatus string `json:"connect_imds_status"`
	ConnectIMDS403    bool   `json:"connect_imds_403"`
	GetIMDSStatus     int    `json:"get_imds_status"`
	ReplayStatus      int    `json:"replay_status"`
	ReplayHasSSE      bool   `json:"replay_has_sse"`
	HostsContent      string `json:"hosts_content"`
	Error             string `json:"error,omitempty"`
}

func runPolicyProbe(args []string) int {
	if len(args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: __broker-test-policy <host_tcp_addr> <broker_host_port> <replay_virtual_url>")
		return 2
	}
	hostTCPAddr, brokerHP, replayVirtualURL := args[0], args[1], args[2]
	var out policyProbeResult

	if rawHosts, err := os.ReadFile("/etc/hosts"); err == nil {
		out.HostsContent = strings.TrimSpace(string(rawHosts))
	}

	// 1. Direct TCP connect to host loopback service MUST fail (ECONNREFUSED).
	if c, err := net.DialTimeout("tcp", hostTCPAddr, 2*time.Second); err != nil {
		out.DirectHostBlocked = true
		out.DirectHostErr = err.Error()
	} else {
		_ = c.Close()
		out.DirectHostBlocked = false
		out.DirectHostErr = "unexpectedly connected"
	}

	// 2. CONNECT 169.254.169.254:80 through broker.yoke.internal:18080 MUST return 403.
	if c, err := net.DialTimeout("tcp", brokerHP, 3*time.Second); err != nil {
		out.Error = "dial broker for CONNECT: " + err.Error()
		emitJSON(out)
		return 1
	} else {
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		_, _ = io.WriteString(c, "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
		br := bufio.NewReader(c)
		line, rerr := br.ReadString('\n')
		_ = c.Close()
		if rerr != nil {
			out.Error = "read CONNECT status: " + rerr.Error()
			emitJSON(out)
			return 1
		}
		out.ConnectIMDSStatus = strings.TrimSpace(line)
		out.ConnectIMDS403 = strings.Contains(out.ConnectIMDSStatus, "403")
	}

	// 3. Go stdlib http.Client with http.ProxyFromEnvironment:
	//    (a) GET http://169.254.169.254/latest/meta-data/ -> 403 Forbidden.
	//    (b) POST http://replay.yoke.internal/v1/chat/completions -> 200 OK via broker.
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
		},
		Timeout: 10 * time.Second,
	}

	imdsResp, err := client.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		out.Error = "GET IMDS via HTTP_PROXY: " + err.Error()
		emitJSON(out)
		return 1
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(imdsResp.Body, 4096))
	_ = imdsResp.Body.Close()
	out.GetIMDSStatus = imdsResp.StatusCode

	body := `{"model":"replay-gpt-5","stream":true,"messages":[{"role":"user","content":"PING_PROBE"}]}`
	replayResp, err := client.Post(replayVirtualURL, "application/json", strings.NewReader(body))
	if err != nil {
		out.Error = "POST replay virtual route via HTTP_PROXY: " + err.Error()
		emitJSON(out)
		return 1
	}
	rawReplay, _ := io.ReadAll(io.LimitReader(replayResp.Body, 1<<20))
	_ = replayResp.Body.Close()
	out.ReplayStatus = replayResp.StatusCode
	out.ReplayHasSSE = strings.Contains(string(rawReplay), "chat.completion.chunk") && strings.Contains(string(rawReplay), "[DONE]")

	emitJSON(out)
	if !out.DirectHostBlocked || !out.ConnectIMDS403 || out.GetIMDSStatus != http.StatusForbidden || out.ReplayStatus != http.StatusOK || !out.ReplayHasSSE {
		return 1
	}
	return 0
}

type nativeProbeResult struct {
	DiscoveredModels []string `json:"discovered_models"`
	StreamedText     string   `json:"streamed_text"`
	ResultText       string   `json:"result_text"`
	Stage            string   `json:"stage,omitempty"`
	ElapsedMS        int64    `json:"elapsed_ms,omitempty"`
	ContextErr       string   `json:"context_err,omitempty"`
	Error            string   `json:"error,omitempty"`
}

func runNativeProviderProbe(args []string) int {
	if len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: __broker-test-native <base_url> <model_id>")
		return 2
	}
	baseURL, modelID := args[0], args[1]
	startedAt := time.Now()
	var out nativeProbeResult

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	recordMeta := func(stage string) {
		out.Stage = stage
		out.ElapsedMS = time.Since(startedAt).Milliseconds()
		if cerr := ctx.Err(); cerr != nil {
			out.ContextErr = cerr.Error()
		}
	}

	p := provider.NewOpenAIProvider("replay", baseURL, func() string { return "sk-replay-local-dummy" }, false)
	models, err := p.DiscoverModels(ctx)
	if err != nil {
		recordMeta("discover_models")
		out.Error = "DiscoverModels: " + err.Error()
		emitJSON(out)
		return 1
	}
	for _, m := range models {
		out.DiscoveredModels = append(out.DiscoveredModels, m.ID)
	}

	var streamed strings.Builder
	res, err := p.GenerateStream(ctx, provider.GenerateRequest{
		Model: "replay/" + modelID,
		Messages: []store.Message{
			{
				Role:  "user",
				Parts: []store.MessagePart{{Text: "PING_PROBE"}},
			},
		},
	}, provider.StreamCallbacks{
		OnTextDelta: func(delta string) {
			streamed.WriteString(delta)
		},
	})
	if err != nil {
		recordMeta("generate_stream")
		out.StreamedText = streamed.String()
		out.Error = "GenerateStream: " + err.Error()
		emitJSON(out)
		return 1
	}
	out.StreamedText = streamed.String()
	for _, part := range res.Parts {
		out.ResultText += part.Text
	}
	recordMeta("done")
	emitJSON(out)
	if strings.TrimSpace(out.ResultText) == "" {
		return 1
	}
	return 0
}

func emitJSON(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func requireBwrapPrereqs(t *testing.T, ctx context.Context) *bwrap.Provider {
	t.Helper()
	prov := bwrap.NewProvider()
	prereqs := prov.Prerequisites(ctx)
	if !prereqs.Supported {
		msg := "host lacks Linux I2 prerequisites: " + prereqs.Detail
		if os.Getenv("YOKE_REQUIRE_JAIL_TESTS") == "1" {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}
	return prov
}

func assertCgroupDrained(t *testing.T, cgPath string) {
	t.Helper()
	if strings.TrimSpace(cgPath) == "" {
		return
	}
	procsFile := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(cgPath, "/"), "cgroup.procs")
	deadline := time.Now().Add(3 * time.Second)
	for {
		raw, err := os.ReadFile(procsFile)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err == nil && strings.TrimSpace(string(raw)) == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("cgroup %s still has live processes after exit/terminate: %q (err=%v)", cgPath, strings.TrimSpace(string(raw)), err)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

func allocateUnusedHostLoopbackPort(t *testing.T, avoid int) int {
	t.Helper()
	for i := 0; i < 16; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen ephemeral loopback port: %v", err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		if port != avoid {
			return port
		}
	}
	t.Fatalf("could not allocate free loopback port != %d", avoid)
	return 0
}

func mergeEnv(base map[string]string, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func resolveToolchainPaths(binPath string) []string {
	out := []string{binPath}
	if realP, err := filepath.EvalSymlinks(binPath); err == nil && realP != "" && realP != binPath {
		out = append(out, realP)
	}
	return out
}

func randomHexToken(t *testing.T, nBytes int) string {
	t.Helper()
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// Test 1: Egress broker policy, SSRF blocking, and non-loopback Go proxy
// ---------------------------------------------------------------------------

func TestBwrapEgressBrokerPolicyAndIsolationRealKernel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	prov := requireBwrapPrereqs(t, ctx)

	// Host-private TCP listener that MUST be unreachable directly from the jail.
	hostLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen host loopback canary: %v", err)
	}
	defer func() { _ = hostLn.Close() }()
	go func() {
		for {
			c, aerr := hostLn.Accept()
			if aerr != nil {
				return
			}
			_, _ = io.WriteString(c, "HOST_CANARY_BREACH")
			_ = c.Close()
		}
	}()

	replaySrv, err := replaymodel.Start(replaymodel.Config{
		Mode:    replaymodel.ModeReplay,
		ModelID: "replay-gpt-5",
	})
	if err != nil {
		t.Fatalf("replaymodel.Start: %v", err)
	}
	defer func() { _ = replaySrv.Close() }()

	replayURL, err := url.Parse(replaySrv.RootURL())
	if err != nil {
		t.Fatalf("parse replay RootURL: %v", err)
	}

	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	isoHome := filepath.Join(root, "home")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(isoHome, 0o700); err != nil {
		t.Fatal(err)
	}

	brokerSock := filepath.Join(root, "sock", "broker.sock")
	b, err := broker.StartEgressBroker(broker.Config{
		SocketPath: brokerSock,
		VirtualRoutes: map[string]*url.URL{
			"replay.yoke.internal": replayURL,
		},
	})
	if err != nil {
		t.Fatalf("StartEgressBroker: %v", err)
	}
	defer func() { _ = b.Close() }()

	proxyEnv, err := broker.ProxyEnv(broker.DefaultVirtualHost, broker.DefaultBridgePort)
	if err != nil {
		t.Fatalf("ProxyEnv: %v", err)
	}

	spec := sandbox.LaunchSpec{
		WorkDir:    ws,
		HomeDir:    isoHome,
		PrivateTmp: true,
		Env: mergeEnv(map[string]string{
			"PATH":   "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME":   isoHome,
			"TMPDIR": "/tmp",
			"LANG":   "C.UTF-8",
		}, proxyEnv),
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			BrokerSocket:      brokerSock,
			BrokerHost:        broker.DefaultVirtualHost,
			BrokerPort:        broker.DefaultBridgePort,
			VirtualHosts:      []string{"replay.yoke.internal"},
		},
		Seccomp: sandbox.SeccompSpec{
			Enabled:             true,
			ExpectedFilterCount: 1,
		},
	}

	h, err := prov.Launch(ctx, spec, []string{
		bwrap.InJailExecPath,
		probePolicySubcmd,
		hostLn.Addr().String(),
		net.JoinHostPort(broker.DefaultVirtualHost, strconv.Itoa(broker.DefaultBridgePort)),
		"http://replay.yoke.internal/v1/chat/completions",
	})
	if err != nil {
		t.Fatalf("bwrap.Launch: %v", err)
	}
	rb, _ := h.InspectProc()

	res, err := h.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait: %v (stdout=%q stderr=%q)", err, res.Stdout, res.Stderr)
	}
	if res.ExitCode != 0 {
		t.Fatalf("policy probe exited %d (stdout=%q stderr=%q)", res.ExitCode, res.Stdout, res.Stderr)
	}

	lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
	var parsed policyProbeResult
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &parsed); err != nil {
		t.Fatalf("parse policy probe JSON: %v (stdout=%q)", err, res.Stdout)
	}
	t.Logf("policy probe result: %+v", parsed)

	if !parsed.DirectHostBlocked {
		t.Fatalf("direct host loopback %s was NOT blocked: %+v", hostLn.Addr(), parsed)
	}
	if !parsed.ConnectIMDS403 {
		t.Fatalf("CONNECT 169.254.169.254:80 did not return 403: %q", parsed.ConnectIMDSStatus)
	}
	if parsed.GetIMDSStatus != http.StatusForbidden {
		t.Fatalf("GET IMDS via HTTP_PROXY status = %d, want 403", parsed.GetIMDSStatus)
	}
	if parsed.ReplayStatus != http.StatusOK || !parsed.ReplayHasSSE {
		t.Fatalf("Go http.ProxyFromEnvironment to replay.yoke.internal failed: status=%d hasSSE=%v", parsed.ReplayStatus, parsed.ReplayHasSSE)
	}
	if !strings.Contains(parsed.HostsContent, broker.DefaultVirtualHost) || !strings.Contains(parsed.HostsContent, "replay.yoke.internal") {
		t.Fatalf("synthetic /etc/hosts missing virtual hostnames: %q", parsed.HostsContent)
	}

	if b.AllowedCount() < 1 {
		t.Fatalf("broker AllowedCount = %d, want >= 1", b.AllowedCount())
	}
	if b.DeniedCount() < 2 {
		t.Fatalf("broker DeniedCount = %d, want >= 2", b.DeniedCount())
	}
	if len(replaySrv.RecordedRequests()) < 1 {
		t.Fatalf("replaymodel recorded %d requests, want >= 1", len(replaySrv.RecordedRequests()))
	}

	// Verify __jail-bridge and cgroup scope drained cleanly after target exited.
	assertCgroupDrained(t, rb.Cgroup.Path)
}

// ---------------------------------------------------------------------------
// Test 2: Symmetric inbound UDS bridge (host -> jailed HTTP server, zero TCP)
// ---------------------------------------------------------------------------

func TestBwrapInboundUDSBridgeRealKernel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	prov := requireBwrapPrereqs(t, ctx)

	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3 not found on PATH: %v", err)
	}

	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	isoHome := filepath.Join(root, "home")
	inboundDir := filepath.Join(root, "inbound")
	for _, d := range []string{ws, isoHome, inboundDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	targetPort := allocateUnusedHostLoopbackPort(t, broker.DefaultBridgePort)
	hostInboundSock := filepath.Join(inboundDir, "serve.sock")

	pyServer := `
import http.server, json, sys

port = int(sys.argv[1])

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        body = json.dumps({"ok": True, "method": "GET", "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Jail-Bridge", "inbound-ok")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n).decode("utf-8", "replace")
        body = json.dumps({"ok": True, "method": "POST", "path": self.path, "echo": raw}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Jail-Bridge", "inbound-ok")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
srv.serve_forever()
`

	spec := sandbox.LaunchSpec{
		WorkDir:     ws,
		HomeDir:     isoHome,
		ToolchainRO: resolveToolchainPaths(pyBin),
		PrivateTmp:  true,
		Env: map[string]string{
			"PATH":   "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME":   isoHome,
			"TMPDIR": "/tmp",
			"LANG":   "C.UTF-8",
		},
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			InboundSocketDir:  inboundDir,
			InboundSocketName: "serve.sock",
			InboundTargetPort: targetPort,
		},
		Seccomp: sandbox.SeccompSpec{
			Enabled:             true,
			ExpectedFilterCount: 1,
		},
	}

	h, err := prov.Launch(ctx, spec, []string{pyBin, "-c", pyServer, strconv.Itoa(targetPort)})
	if err != nil {
		t.Fatalf("bwrap.Launch inbound server: %v", err)
	}
	rb, _ := h.InspectProc()
	defer func() {
		_ = h.Terminate(context.Background())
	}()

	readyCtx, readyCancel := context.WithTimeout(ctx, 15*time.Second)
	defer readyCancel()
	if err := broker.WaitInboundReady(readyCtx, hostInboundSock, "http://inbound.yoke.internal/health"); err != nil {
		t.Fatalf("WaitInboundReady: %v", err)
	}

	// Verify direct host TCP connect to 127.0.0.1:<targetPort> gets ECONNREFUSED (zero host TCP exposure).
	if c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 1*time.Second); derr == nil {
		_ = c.Close()
		t.Fatalf("host TCP 127.0.0.1:%d unexpectedly succeeded; jailed server must NOT expose host TCP", targetPort)
	} else if !errors.Is(derr, syscall.ECONNREFUSED) {
		t.Logf("direct host TCP refused as expected with: %v", derr)
	}

	// Host HTTP requests over the inbound UDS bridge MUST succeed.
	cli := broker.NewUnixHTTPClient(hostInboundSock, 5*time.Second)
	resp, err := cli.Get("http://inbound.yoke.internal/hello")
	if err != nil {
		t.Fatalf("GET over inbound UDS: %v", err)
	}
	rawGet, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Jail-Bridge") != "inbound-ok" || !strings.Contains(string(rawGet), `"/hello"`) {
		t.Fatalf("unexpected GET response: status=%d hdr=%q body=%q", resp.StatusCode, resp.Header.Get("X-Jail-Bridge"), string(rawGet))
	}

	postResp, err := cli.Post("http://inbound.yoke.internal/echo", "text/plain", strings.NewReader("bridge-body-123"))
	if err != nil {
		t.Fatalf("POST over inbound UDS: %v", err)
	}
	rawPost, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK || !strings.Contains(string(rawPost), "bridge-body-123") {
		t.Fatalf("unexpected POST response: status=%d body=%q", postResp.StatusCode, string(rawPost))
	}

	if err := h.Terminate(ctx); err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	assertCgroupDrained(t, rb.Cgroup.Path)
}

// ---------------------------------------------------------------------------
// Test 3: Brokered replaymodel across all 3 harnesses (yoke-native, claude, opencode)
// ---------------------------------------------------------------------------

func TestBwrapBrokeredReplayModelThreeHarnessesRealKernel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	prov := requireBwrapPrereqs(t, ctx)

	// Subtest 1: yoke-native OpenAI provider (ALWAYS runs on real-kernel Linux CI).
	t.Run("yoke-native", func(t *testing.T) {
		replaySrv, err := replaymodel.Start(replaymodel.Config{
			Mode:    replaymodel.ModeReplay,
			ModelID: "replay-gpt-5",
		})
		if err != nil {
			t.Fatalf("replaymodel.Start: %v", err)
		}
		defer func() { _ = replaySrv.Close() }()
		replayURL, _ := url.Parse(replaySrv.RootURL())

		root := t.TempDir()
		ws := filepath.Join(root, "ws")
		isoHome := filepath.Join(root, "home")
		_ = os.MkdirAll(ws, 0o700)
		_ = os.MkdirAll(isoHome, 0o700)

		brokerSock := filepath.Join(root, "sock", "broker.sock")
		b, err := broker.StartEgressBroker(broker.Config{
			SocketPath:      brokerSock,
			DefaultUpstream: replayURL,
			VirtualRoutes: map[string]*url.URL{
				"replay.yoke.internal": replayURL,
			},
		})
		if err != nil {
			t.Fatalf("StartEgressBroker: %v", err)
		}
		defer func() { _ = b.Close() }()

		proxyEnv, err := broker.ProxyEnv(broker.DefaultVirtualHost, broker.DefaultBridgePort)
		if err != nil {
			t.Fatalf("ProxyEnv: %v", err)
		}

		spec := sandbox.LaunchSpec{
			WorkDir:    ws,
			HomeDir:    isoHome,
			PrivateTmp: true,
			Env: mergeEnv(map[string]string{
				"PATH":   "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
				"HOME":   isoHome,
				"TMPDIR": "/tmp",
				"LANG":   "C.UTF-8",
			}, proxyEnv),
			Network: sandbox.NetworkSpec{
				BlockDirectEgress: true,
				BlockHostLoopback: true,
				BrokerSocket:      brokerSock,
				BrokerHost:        broker.DefaultVirtualHost,
				BrokerPort:        broker.DefaultBridgePort,
				VirtualHosts:      []string{"replay.yoke.internal"},
			},
			Seccomp: sandbox.SeccompSpec{
				Enabled:             true,
				ExpectedFilterCount: 1,
			},
		}

		h, err := prov.Launch(ctx, spec, []string{
			bwrap.InJailExecPath,
			probeNativeSubcmd,
			"http://replay.yoke.internal/v1",
			"replay-gpt-5",
		})
		if err != nil {
			t.Fatalf("bwrap.Launch yoke-native probe: %v", err)
		}
		rb, _ := h.InspectProc()

		res, err := h.Wait(ctx)
		if err != nil || res.ExitCode != 0 {
			t.Fatalf(
				"yoke-native probe failed: rc=%d err=%v stdout=%q stderr=%q broker_allowed=%d broker_denied=%d broker_audit=%+v replay_reqs=%d",
				res.ExitCode, err, res.Stdout, res.Stderr,
				b.AllowedCount(), b.DeniedCount(), b.AuditLog(), len(replaySrv.RecordedRequests()),
			)
		}

		lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
		var parsed nativeProbeResult
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &parsed); err != nil {
			t.Fatalf("parse yoke-native output: %v (stdout=%q)", err, res.Stdout)
		}
		t.Logf("yoke-native result: models=%v text=%q broker_allowed=%d replay_reqs=%d",
			parsed.DiscoveredModels, parsed.ResultText, b.AllowedCount(), len(replaySrv.RecordedRequests()))

		if strings.TrimSpace(parsed.ResultText) == "" {
			t.Fatalf("expected non-empty completion text from yoke-native")
		}
		if b.AllowedCount() < 1 {
			t.Fatalf("broker AllowedCount = %d, want >= 1", b.AllowedCount())
		}
		if len(replaySrv.RecordedRequests()) < 1 {
			t.Fatalf("replaymodel RecordedRequests = %d, want >= 1", len(replaySrv.RecordedRequests()))
		}
		assertCgroupDrained(t, rb.Cgroup.Path)
	})

	// Subtest 2: real Claude Code CLI inside bwrap talking through EgressBroker + replaymodel.
	t.Run("claude", func(t *testing.T) {
		claudeBin, err := exec.LookPath("claude")
		if err != nil {
			t.Skipf("claude binary not found on PATH: %v", err)
		}

		replaySrv, err := replaymodel.Start(replaymodel.Config{
			Mode:    replaymodel.ModeReplay,
			ModelID: "claude-sonnet-4-6",
		})
		if err != nil {
			t.Fatalf("replaymodel.Start: %v", err)
		}
		defer func() { _ = replaySrv.Close() }()
		replayURL, _ := url.Parse(replaySrv.RootURL())

		root := t.TempDir()
		ws := filepath.Join(root, "ws")
		isoHome := filepath.Join(root, "home")
		for _, d := range []string{
			ws,
			filepath.Join(isoHome, ".config"),
			filepath.Join(isoHome, ".local", "share"),
			filepath.Join(isoHome, ".claude"),
		} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		brokerSock := filepath.Join(root, "sock", "broker.sock")
		b, err := broker.StartEgressBroker(broker.Config{
			SocketPath:      brokerSock,
			DefaultUpstream: replayURL,
			VirtualRoutes: map[string]*url.URL{
				"replay.yoke.internal": replayURL,
			},
		})
		if err != nil {
			t.Fatalf("StartEgressBroker: %v", err)
		}
		defer func() { _ = b.Close() }()

		proxyEnv, err := broker.ProxyEnv(broker.DefaultVirtualHost, broker.DefaultBridgePort)
		if err != nil {
			t.Fatalf("ProxyEnv: %v", err)
		}
		brokerURL, _ := broker.ProxyURL(broker.DefaultVirtualHost, broker.DefaultBridgePort)

		spec := sandbox.LaunchSpec{
			WorkDir:     ws,
			HomeDir:     isoHome,
			ToolchainRO: resolveToolchainPaths(claudeBin),
			PrivateTmp:  true,
			Limits: sandbox.ResourceLimits{
				MaxMemoryBytes: 2 << 30,
			},
			Env: mergeEnv(map[string]string{
				"PATH":                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:" + filepath.Dir(claudeBin),
				"HOME":                isoHome,
				"TMPDIR":              "/tmp",
				"LANG":                "C.UTF-8",
				"XDG_CONFIG_HOME":     filepath.Join(isoHome, ".config"),
				"XDG_DATA_HOME":       filepath.Join(isoHome, ".local", "share"),
				"CLAUDE_CONFIG_DIR":   filepath.Join(isoHome, ".claude"),
				"ANTHROPIC_BASE_URL":  brokerURL,
				"ANTHROPIC_API_KEY":   "sk-ant-replay-local-dummy",
				"DISABLE_AUTOUPDATER": "1",
				"DISABLE_TELEMETRY":   "1",
				"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
			}, proxyEnv),
			Network: sandbox.NetworkSpec{
				BlockDirectEgress: true,
				BlockHostLoopback: true,
				BrokerSocket:      brokerSock,
				BrokerHost:        broker.DefaultVirtualHost,
				BrokerPort:        broker.DefaultBridgePort,
				VirtualHosts:      []string{"replay.yoke.internal"},
			},
			Seccomp: sandbox.SeccompSpec{
				Enabled:             true,
				ExpectedFilterCount: 1,
			},
		}

		cctx, ccancel := context.WithTimeout(ctx, 45*time.Second)
		defer ccancel()

		h, err := prov.Launch(cctx, spec, []string{
			claudeBin,
			"-p", "PING_PROBE",
			"--output-format", "json",
			"--model", "claude-sonnet-4-6",
			"--permission-mode", "bypassPermissions",
			"--strict-mcp-config",
			"--mcp-config", `{"mcpServers":{}}`,
			"--setting-sources", "",
			"--settings", `{}`,
		})
		if err != nil {
			t.Fatalf("bwrap.Launch claude: %v", err)
		}
		rb, _ := h.InspectProc()

		res, err := h.Wait(cctx)
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("claude turn failed: rc=%d err=%v stdout=%q stderr=%q", res.ExitCode, err, res.Stdout, res.Stderr)
		}
		var ccResp struct {
			Result  string `json:"result"`
			IsError bool   `json:"is_error"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &ccResp); err != nil {
			t.Fatalf("parse claude JSON output: %v (stdout=%q)", err, res.Stdout)
		}
		if ccResp.IsError || strings.TrimSpace(ccResp.Result) == "" {
			t.Fatalf("unexpected claude JSON result: %+v", ccResp)
		}
		if b.AllowedCount() < 1 {
			t.Fatalf("claude broker AllowedCount = %d, want >= 1", b.AllowedCount())
		}
		if len(replaySrv.RecordedRequests()) < 1 {
			t.Fatalf("claude replaymodel RecordedRequests = %d, want >= 1", len(replaySrv.RecordedRequests()))
		}
		t.Logf("claude result: exit=0 result=%q broker_allowed=%d broker_denied=%d replay_reqs=%d",
			ccResp.Result, b.AllowedCount(), b.DeniedCount(), len(replaySrv.RecordedRequests()))
		assertCgroupDrained(t, rb.Cgroup.Path)
	})

	// Subtest 3: real `opencode serve` inside bwrap with BOTH outbound EgressBroker
	// AND symmetric Inbound UDS Bridge (/run/yoke/inbound/serve.sock).
	t.Run("opencode", func(t *testing.T) {
		ocBin, err := exec.LookPath("opencode")
		if err != nil {
			t.Skipf("opencode binary not found on PATH: %v", err)
		}
		verOut, _ := exec.Command(ocBin, "--version").CombinedOutput()
		verStr := strings.TrimSpace(string(verOut))
		isV2 := strings.Contains(verStr, "v2.") || strings.HasPrefix(verStr, "2.") || strings.Contains(verStr, " 2.")

		replaySrv, err := replaymodel.Start(replaymodel.Config{
			Mode:    replaymodel.ModeReplay,
			ModelID: "gpt-5-codex",
		})
		if err != nil {
			t.Fatalf("replaymodel.Start: %v", err)
		}
		defer func() { _ = replaySrv.Close() }()
		replayURL, _ := url.Parse(replaySrv.RootURL())

		root := t.TempDir()
		ws := filepath.Join(root, "ws")
		isoHome := filepath.Join(root, "home")
		xdgCfg := filepath.Join(isoHome, ".config")
		xdgData := filepath.Join(isoHome, ".local", "share")
		xdgState := filepath.Join(isoHome, ".local", "state")
		xdgCache := filepath.Join(isoHome, ".cache")
		inboundDir := filepath.Join(root, "inbound")
		for _, d := range []string{ws, filepath.Join(xdgCfg, "opencode"), xdgData, xdgState, xdgCache, inboundDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		brokerSock := filepath.Join(root, "sock", "broker.sock")
		b, err := broker.StartEgressBroker(broker.Config{
			SocketPath:      brokerSock,
			DefaultUpstream: replayURL,
			VirtualRoutes: map[string]*url.URL{
				"replay.yoke.internal": replayURL,
			},
		})
		if err != nil {
			t.Fatalf("StartEgressBroker: %v", err)
		}
		defer func() { _ = b.Close() }()

		brokerURL, _ := broker.ProxyURL(broker.DefaultVirtualHost, broker.DefaultBridgePort)
		proxyEnv, err := broker.ProxyEnv(broker.DefaultVirtualHost, broker.DefaultBridgePort)
		if err != nil {
			t.Fatalf("ProxyEnv: %v", err)
		}

		var ocCfgBytes []byte
		if isV2 {
			ocCfgBytes, _ = json.Marshal(map[string]any{
				"update": "disable",
				"share":  "disabled",
				"mcp":    map[string]any{"servers": map[string]any{}},
				"providers": map[string]any{
					"openai": map[string]any{
						"settings": map[string]any{
							"baseURL":   brokerURL + "/v1",
							"transport": "http",
						},
					},
				},
			})
		} else {
			ocCfgBytes, _ = json.Marshal(map[string]any{
				"autoupdate": false,
				"share":      "disabled",
				"permission": "allow",
				"provider": map[string]any{
					"openai": map[string]any{
						"options": map[string]any{
							"baseURL": brokerURL + "/v1",
							"apiKey":  "sk-replay-local-dummy",
						},
						"models": map[string]any{
							"gpt-5-codex": map[string]any{"name": "gpt-5-codex"},
						},
					},
				},
			})
		}
		if err := os.WriteFile(filepath.Join(xdgCfg, "opencode", "opencode.json"), ocCfgBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		inboundPort := allocateUnusedHostLoopbackPort(t, broker.DefaultBridgePort)
		hostInboundSock := filepath.Join(inboundDir, "serve.sock")
		serverPassword := randomHexToken(t, 16)

		ocEnv := mergeEnv(map[string]string{
			"PATH":                            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:" + filepath.Dir(ocBin),
			"HOME":                            isoHome,
			"TMPDIR":                          "/tmp",
			"LANG":                            "C.UTF-8",
			"XDG_CONFIG_HOME":                 xdgCfg,
			"XDG_DATA_HOME":                   xdgData,
			"XDG_STATE_HOME":                  xdgState,
			"XDG_CACHE_HOME":                  xdgCache,
			"OPENAI_API_KEY":                  "sk-replay-local-dummy",
			"OPENCODE_DISABLE_PROJECT_CONFIG": "true",
			"OPENCODE_DISABLE_AUTOUPDATE":     "true",
			"OPENCODE_DISABLE_MODELS_FETCH":   "true",
		}, proxyEnv)
		if isV2 {
			ocEnv["OPENCODE_SERVER_PASSWORD"] = serverPassword
		} else {
			ocEnv["OPENCODE_CONFIG_CONTENT"] = string(ocCfgBytes)
		}

		spec := sandbox.LaunchSpec{
			WorkDir:     ws,
			HomeDir:     isoHome,
			ToolchainRO: resolveToolchainPaths(ocBin),
			PrivateTmp:  true,
			Limits: sandbox.ResourceLimits{
				MaxMemoryBytes: 2 << 30,
			},
			Env: ocEnv,
			Network: sandbox.NetworkSpec{
				BlockDirectEgress: true,
				BlockHostLoopback: true,
				BrokerSocket:      brokerSock,
				BrokerHost:        broker.DefaultVirtualHost,
				BrokerPort:        broker.DefaultBridgePort,
				VirtualHosts:      []string{"replay.yoke.internal"},
				InboundSocketDir:  inboundDir,
				InboundSocketName: "serve.sock",
				InboundTargetPort: inboundPort,
			},
			Seccomp: sandbox.SeccompSpec{
				Enabled:             true,
				ExpectedFilterCount: 1,
			},
		}

		octx, ocancel := context.WithTimeout(ctx, 60*time.Second)
		defer ocancel()

		h, err := prov.Launch(octx, spec, []string{
			ocBin, "serve",
			"--hostname", "127.0.0.1",
			"--port", strconv.Itoa(inboundPort),
		})
		if err != nil {
			t.Fatalf("bwrap.Launch opencode serve (%s): %v", verStr, err)
		}
		rb, _ := h.InspectProc()
		defer func() {
			_ = h.Terminate(context.Background())
		}()

		// Confirm host TCP 127.0.0.1:<inboundPort> is NOT exposed.
		if c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", inboundPort), 500*time.Millisecond); derr == nil {
			_ = c.Close()
			t.Fatalf("opencode serve unexpectedly reachable on host TCP 127.0.0.1:%d", inboundPort)
		}

		unixHTTP := broker.NewUnixHTTPClient(hostInboundSock, 30*time.Second)
		const inboundBase = "http://inbound.yoke.internal"

		if isV2 {
			ocClient := opencode.NewClient(unixHTTP)

			// Wait for opencode v2 GET /api/info over the inbound UDS bridge.
			var info opencode.ServerInfo
			readyDeadline := time.Now().Add(20 * time.Second)
			var lastErr error
			for time.Now().Before(readyDeadline) {
				ictx, icancel := context.WithTimeout(octx, 1*time.Second)
				info, lastErr = ocClient.Info(ictx, inboundBase, serverPassword)
				icancel()
				if lastErr == nil && info.Version != "" {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if lastErr != nil || info.Version == "" {
				t.Fatalf("opencode serve v2 not healthy over inbound UDS: info=%+v err=%v", info, lastErr)
			}

			models, err := ocClient.ListModels(octx, inboundBase, serverPassword, ws)
			if err != nil {
				t.Fatalf("opencode ListModels over inbound UDS: %v", err)
			}
			var modelID string
			for _, m := range models {
				if m.ProviderID == "openai" && m.Enabled && strings.Contains(m.Package, "openai/responses") {
					modelID = m.ID
					break
				}
			}
			if modelID == "" {
				for _, m := range models {
					if m.ProviderID == "openai" && m.Enabled {
						modelID = m.ID
						break
					}
				}
			}
			if modelID == "" {
				t.Fatalf("no enabled openai model found in opencode catalog (%d entries)", len(models))
			}

			evStream, err := ocClient.SubscribeEvents(octx, inboundBase, serverPassword)
			if err != nil {
				t.Fatalf("opencode SubscribeEvents over inbound UDS: %v", err)
			}
			defer func() { _ = evStream.Close() }()

			sess, err := ocClient.CreateSession(octx, inboundBase, serverPassword, opencode.CreateSessionReq{
				Title:    "broker-uds-test",
				Model:    &opencode.ModelRef{ProviderID: "openai", ID: modelID},
				Location: &opencode.LocationRef{Directory: ws},
			})
			if err != nil {
				t.Fatalf("opencode CreateSession over inbound UDS: %v", err)
			}

			turnDone := make(chan error, 1)
			go func() {
				for {
					sseEv, serr := evStream.NextEvent()
					if serr != nil {
						turnDone <- serr
						return
					}
					we, derr := opencode.DecodeWireEvent(sseEv.Data)
					if derr != nil {
						continue
					}
					if we.Type == "session.execution.succeeded" || we.Type == "session.idle" {
						if len(replaySrv.RecordedRequests()) > 0 {
							turnDone <- nil
							return
						}
					}
					if we.Type == "session.execution.failed" {
						turnDone <- fmt.Errorf("opencode execution failed: %s", string(we.Data))
						return
					}
				}
			}()

			if _, err := ocClient.PostPrompt(octx, inboundBase, serverPassword, sess.ID, opencode.PostPromptReq{
				Text: "PING_PROBE",
			}); err != nil {
				t.Fatalf("opencode PostPrompt over inbound UDS: %v", err)
			}

			select {
			case err := <-turnDone:
				if err != nil {
					t.Fatalf("opencode turn failed: %v", err)
				}
			case <-time.After(30 * time.Second):
				t.Fatalf("timed out waiting for opencode prompt completion (broker_allowed=%d replay_reqs=%d)",
					b.AllowedCount(), len(replaySrv.RecordedRequests()))
			}

			if b.AllowedCount() < 1 {
				t.Fatalf("opencode broker AllowedCount = %d, want >= 1", b.AllowedCount())
			}
			if len(replaySrv.RecordedRequests()) < 1 {
				t.Fatalf("opencode replaymodel RecordedRequests = %d, want >= 1", len(replaySrv.RecordedRequests()))
			}
			t.Logf("opencode (%s) result: version=%s model=openai/%s session=%s broker_allowed=%d broker_denied=%d replay_reqs=%d",
				verStr, info.Version, modelID, sess.ID, b.AllowedCount(), b.DeniedCount(), len(replaySrv.RecordedRequests()))
		} else {
			readyCtx, readyCancel := context.WithTimeout(octx, 20*time.Second)
			defer readyCancel()
			if err := broker.WaitInboundReady(readyCtx, hostInboundSock, inboundBase+"/global/health"); err != nil {
				t.Fatalf("opencode v1 /global/health over inbound UDS: %v", err)
			}
			t.Logf("opencode (%s) healthy via /global/health over inbound UDS", verStr)
		}

		if err := h.Terminate(context.Background()); err != nil {
			t.Fatalf("Terminate opencode: %v", err)
		}
		assertCgroupDrained(t, rb.Cgroup.Path)
	})
}
