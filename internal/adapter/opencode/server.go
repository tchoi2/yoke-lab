package opencode

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	maxStderrBytes        = 64 * 1024
	serverBindRetries     = 3
	healthPollInterval    = 25 * time.Millisecond
	defaultServerStopWait = 2 * time.Second
	// jailedOpencodePort is bound strictly inside bwrap's private --unshare-net
	// network namespace (distinct from broker.DefaultBridgePort = 18080) and is
	// never exposed on host loopback.
	jailedOpencodePort = broker.DefaultBridgePort + 1
)

// ErrServerAuthNotEnforced is returned when a managed opencode serve process
// accepts an unauthenticated GET /api/info request instead of returning HTTP 401.
var ErrServerAuthNotEnforced = errors.New("opencode server did not enforce OPENCODE_SERVER_PASSWORD authentication")

type cappedBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	origLen := len(p)
	if c.buf.Len() < c.max {
		rem := c.max - c.buf.Len()
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = c.buf.Write(p)
	}
	return origLen, nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.TrimSpace(c.buf.String())
}

func generateServerPassword() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate opencode server password: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// prepareIsolatedXDGEnv creates the sealed directory layout under root and returns
// the environment variables pinning HOME, all XDG_* dirs, and OPENCODE_DISABLE_PROJECT_CONFIG=true.
func prepareIsolatedXDGEnv(root string) (map[string]string, string, error) {
	if strings.TrimSpace(root) == "" {
		return nil, "", fmt.Errorf("isolated opencode root directory is required")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, "", fmt.Errorf("resolve isolated root %q: %w", root, err)
	}
	dirs := map[string]string{
		"HOME":            filepath.Join(absRoot, "home"),
		"XDG_CONFIG_HOME": filepath.Join(absRoot, "config"),
		"XDG_DATA_HOME":   filepath.Join(absRoot, "data"),
		"XDG_STATE_HOME":  filepath.Join(absRoot, "state"),
		"XDG_CACHE_HOME":  filepath.Join(absRoot, "cache"),
		"TMPDIR":          filepath.Join(absRoot, "tmp"),
	}
	srvDir := filepath.Join(absRoot, "srv")
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, "", fmt.Errorf("create isolated opencode dir %q: %w", d, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dirs["XDG_CONFIG_HOME"], "opencode"), 0o700); err != nil {
		return nil, "", fmt.Errorf("create isolated opencode config dir: %w", err)
	}
	if err := os.MkdirAll(srvDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("create isolated opencode srv dir: %w", err)
	}
	dirs["OPENCODE_DISABLE_PROJECT_CONFIG"] = "true"
	return dirs, srvDir, nil
}

// writeIsolatedConfig atomically writes opencode.json (0600) into <root>/config/opencode/opencode.json.
func writeIsolatedConfig(root string, configJSON []byte) (string, error) {
	envMap, _, err := prepareIsolatedXDGEnv(root)
	if err != nil {
		return "", err
	}
	cfgDir := filepath.Join(envMap["XDG_CONFIG_HOME"], "opencode")
	cfgPath := filepath.Join(cfgDir, "opencode.json")
	if len(configJSON) == 0 {
		configJSON = []byte(`{"update":"disable","share":"disabled","mcp":{"servers":{}},"policies":[{"action":"mcp.use","resource":"*","effect":"deny"}]}`)
	}
	tmpPath := cfgPath + ".tmp"
	if err := os.WriteFile(tmpPath, configJSON, 0o600); err != nil {
		return "", fmt.Errorf("write opencode config temp file: %w", err)
	}
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("commit opencode config file: %w", err)
	}
	return cfgPath, nil
}

// buildHeadlessEnv strips TMUX, TMUX_PANE, CLAUDECODE, OPENCODE_SERVER_PASSWORD,
// OPENCODE_SERVER_USERNAME, configured [[providers]].api_key_env variables, and all
// daemon API discovery/credential env vars from headless subprocess env, injects agent
// process markers, seals HOME/XDG_* + OPENCODE_DISABLE_PROJECT_CONFIG=true inside
// isolatedRoot, and injects OPENCODE_SERVER_PASSWORD strictly via subprocess env
// (never CLI args).
//
// When jailed is true the child env is built from the strict host allowlist
// (agentproc.JailHarnessEnv) instead of the whole daemon environment; the only host
// secrets still forwarded are the documented jailedOpencodeProviderKeyEnv names.
func buildHeadlessEnv(extra map[string]string, extraBlocked []string, isolatedRoot, serverPassword, agentID, agentToken string, jailed bool) ([]string, string, error) {
	blocked := append([]string{"OPENCODE_SERVER_PASSWORD", "OPENCODE_SERVER_USERNAME"}, extraBlocked...)
	isoEnv, srvDir, err := prepareIsolatedXDGEnv(isolatedRoot)
	if err != nil {
		return nil, "", err
	}
	if jailed {
		// Sealed XDG/HOME/disable-project-config come after Policy.Env so it cannot escape isolation.
		sealed := make(map[string]string, len(isoEnv)+1)
		for k, v := range isoEnv {
			sealed[k] = v
		}
		if serverPassword != "" {
			sealed["OPENCODE_SERVER_PASSWORD"] = serverPassword
		}
		return agentproc.JailHarnessEnv(agentproc.JailEnvSpec{
			HostEnv:         os.Environ(),
			HostPassthrough: jailedOpencodeProviderKeyEnv,
			PolicyEnv:       extra,
			SealedEnv:       sealed,
			ExtraBlocked:    blocked,
			AgentID:         agentID,
			AgentToken:      agentToken,
		}), srvDir, nil
	}
	baseSanitized := agentproc.SanitizeHarnessEnv(os.Environ(), extra, blocked, agentID, agentToken)
	merged := make(map[string]string, len(baseSanitized)+8)
	for _, kv := range baseSanitized {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		merged[k] = v
	}
	// Apply sealed XDG/HOME/disable-project-config AFTER extra so Policy.Env cannot escape isolation.
	for k, v := range isoEnv {
		merged[k] = v
	}
	if serverPassword != "" {
		merged["OPENCODE_SERVER_PASSWORD"] = serverPassword
	}
	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out, srvDir, nil
}

// buildInteractiveEnv prepares env for interactive PTY attach, preserving sealed XDG
// isolation and passing OPENCODE_SERVER_PASSWORD via env when talking to a managed server.
func buildInteractiveEnv(extra map[string]string, isolatedRoot, serverPassword string) ([]string, error) {
	merged := make(map[string]string)
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if k == "OPENCODE_SERVER_PASSWORD" || k == "OPENCODE_SERVER_USERNAME" {
			continue
		}
		merged[k] = v
	}
	for k, v := range extra {
		if k == "OPENCODE_SERVER_PASSWORD" || k == "OPENCODE_SERVER_USERNAME" {
			continue
		}
		merged[k] = v
	}
	if isolatedRoot != "" {
		isoEnv, _, err := prepareIsolatedXDGEnv(isolatedRoot)
		if err != nil {
			return nil, err
		}
		for k, v := range isoEnv {
			merged[k] = v
		}
	}
	if serverPassword != "" {
		merged["OPENCODE_SERVER_PASSWORD"] = serverPassword
	}
	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out, nil
}

func sanitizeDirSegment(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "agent"
	}
	return b.String()
}

// parseLoopbackListenURL extracts an http://127.0.0.1:<port> URL strictly from
// an `opencode serve --hostname 127.0.0.1 --port 0` "server listening on ..."
// stdout announcement line (ignoring any earlier log lines that merely mention
// a loopback URL).
func parseLoopbackListenURL(line string) (string, bool) {
	const marker = "server listening on "
	low := strings.ToLower(line)
	mIdx := strings.Index(low, marker)
	if mIdx < 0 {
		return "", false
	}
	after := strings.TrimSpace(line[mIdx+len(marker):])
	if !strings.HasPrefix(after, "http://127.0.0.1:") {
		return "", false
	}
	fields := strings.Fields(after)
	if len(fields) == 0 {
		return "", false
	}
	raw := strings.TrimRight(fields[0], ".,;)\"'")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
		return "", false
	}
	portNum, err := strconv.Atoi(u.Port())
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", false
	}
	return fmt.Sprintf("http://127.0.0.1:%d", portNum), true
}

func configureCmdProcessGroupCancel(cmd *exec.Cmd) {
	configureCmdProcAttr(cmd)
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return signalProcessGroup(cmd.Process.Pid, syscall.SIGTERM)
	}
	cmd.WaitDelay = 500 * time.Millisecond
}

type serverSpawnSpec struct {
	Binary         string
	AgentID        string // optional agent/server key for agentproc PID/token tracking
	ExtraEnv       map[string]string
	BlockedEnv     []string
	IsolatedRoot   string // REQUIRED for BOTH shared and standalone managed servers
	ConfigJSON     []byte // yoke-owned opencode.json written into IsolatedRoot before start
	WorkDir        string
	ROPaths        []string
	DeniedPaths    []string
	Sandbox        sandbox.Provider
	AllowDomains   []string
	StartupTimeout time.Duration
	Client         *Client
}

type managedServer struct {
	url          string
	password     string
	isolatedRoot string
	workDir      string
	agentID      string
	agentToken   string
	client       *Client
	cmd          *exec.Cmd
	handle       sandbox.Handle
	egressBroker *broker.EgressBroker
	socketDir    string
	pid          int
	stderr       *cappedBuffer
	exitedCh     chan struct{}

	sigMu   sync.Mutex
	reaped  bool
	exitErr error

	stopOnce    sync.Once
	cleanupOnce sync.Once
}

func (m *managedServer) cleanupJailResources() {
	if m == nil {
		return
	}
	m.cleanupOnce.Do(func() {
		if m.client != nil {
			m.client.CloseIdleConnections()
		}
		if m.egressBroker != nil {
			_ = m.egressBroker.Close()
		}
		if m.socketDir != "" {
			_ = os.RemoveAll(m.socketDir)
		}
	})
}

func startManagedServer(ctx context.Context, spec serverSpawnSpec) (*managedServer, error) {
	if spec.Binary == "" {
		return nil, fmt.Errorf("start opencode server: empty binary")
	}
	if strings.TrimSpace(spec.IsolatedRoot) == "" {
		return nil, fmt.Errorf("start opencode server: isolated root is required")
	}
	if spec.Client == nil {
		spec.Client = NewClient(nil)
	}
	if spec.StartupTimeout <= 0 {
		spec.StartupTimeout = 15 * time.Second
	}

	jailed := hasJailedSandbox(spec.Sandbox)
	cfgJSON := spec.ConfigJSON
	extraEnv := spec.ExtraEnv
	var brokerCfg broker.Config
	if jailed {
		var rerr error
		cfgJSON, extraEnv, brokerCfg, rerr = rewriteOpencodeForBroker(spec.ConfigJSON, spec.ExtraEnv, spec.AllowDomains)
		if rerr != nil {
			return nil, fmt.Errorf("prepare opencode broker config: %w", rerr)
		}
	}

	if _, err := writeIsolatedConfig(spec.IsolatedRoot, cfgJSON); err != nil {
		return nil, err
	}

	serverKey := strings.TrimSpace(spec.AgentID)
	if serverKey == "" {
		serverKey = "opencode:" + filepath.Base(spec.IsolatedRoot)
	}

	var lastErr error
	for attempt := 0; attempt < serverBindRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		password, err := generateServerPassword()
		if err != nil {
			return nil, err
		}
		agentToken := agentproc.GenerateToken()
		env, srvDir, err := buildHeadlessEnv(extraEnv, spec.BlockedEnv, spec.IsolatedRoot, password, serverKey, agentToken, jailed)
		if err != nil {
			return nil, err
		}
		var srv *managedServer
		if jailed {
			srv, err = spawnAndWaitServerJailed(ctx, spec, env, srvDir, password, serverKey, agentToken, jailedOpencodePort, brokerCfg)
		} else {
			srv, err = spawnAndWaitServer(ctx, spec, env, srvDir, password, serverKey, agentToken)
		}
		if err == nil {
			return srv, nil
		}
		lastErr = err
		if ctx.Err() != nil || errors.Is(err, sandbox.ErrInsufficientIsolation) || errors.Is(err, ErrServerAuthNotEnforced) {
			return nil, err
		}
	}
	return nil, lastErr
}

func spawnAndWaitServerJailed(
	ctx context.Context,
	spec serverSpawnSpec,
	env []string,
	srvDir, password, serverKey, agentToken string,
	port int,
	brokerCfg broker.Config,
) (*managedServer, error) {
	absBin, toolchainRO, extraPathDirs, err := resolveBinaryAndToolchain(spec.Binary)
	if err != nil {
		return nil, fmt.Errorf("resolve opencode binary %q: %w", spec.Binary, err)
	}

	absIsoRoot := cleanAbsPath(spec.IsolatedRoot)
	workDir := cleanAbsPath(spec.WorkDir)
	if workDir == "" {
		workDir = cleanAbsPath(srvDir)
	}
	roPaths := anchorSandboxPaths(workDir, spec.ROPaths)
	deniedPaths := anchorSandboxPaths(workDir, spec.DeniedPaths)

	socketDir, err := os.MkdirTemp("", "yoke-oc-jail-*")
	if err != nil {
		return nil, fmt.Errorf("create opencode jail socket dir: %w", err)
	}
	_ = os.Chmod(socketDir, 0o700)
	inboundDir := filepath.Join(socketDir, "inbound")
	if err := os.MkdirAll(inboundDir, 0o700); err != nil {
		_ = os.RemoveAll(socketDir)
		return nil, fmt.Errorf("create opencode inbound socket dir: %w", err)
	}

	brokerSock := filepath.Join(socketDir, "broker.sock")
	brokerCfg.SocketPath = brokerSock
	eb, err := broker.StartEgressBroker(brokerCfg)
	if err != nil {
		_ = os.RemoveAll(socketDir)
		return nil, fmt.Errorf("start opencode egress broker: %w", err)
	}

	proxyEnv, err := broker.ProxyEnv(broker.DefaultVirtualHost, broker.DefaultBridgePort)
	if err != nil {
		_ = eb.Close()
		_ = os.RemoveAll(socketDir)
		return nil, fmt.Errorf("build opencode broker proxy env: %w", err)
	}

	envMap := make(map[string]string, len(env)+16)
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	for _, hostLeak := range []string{
		"XDG_RUNTIME_DIR",
		"DBUS_SESSION_BUS_ADDRESS",
		"SSH_AUTH_SOCK",
		"SSH_AGENT_PID",
		"GPG_AGENT_INFO",
		"DISPLAY",
		"WAYLAND_DISPLAY",
	} {
		delete(envMap, hostLeak)
	}
	envMap["TMPDIR"] = "/tmp"
	envMap["LANG"] = "C.UTF-8"
	envMap["PATH"] = buildJailedPath(extraPathDirs)
	if envMap["OPENCODE_DISABLE_AUTOUPDATE"] == "" {
		envMap["OPENCODE_DISABLE_AUTOUPDATE"] = "true"
	}
	if envMap["OPENCODE_DISABLE_MODELS_FETCH"] == "" {
		envMap["OPENCODE_DISABLE_MODELS_FETCH"] = "true"
	}
	for k, v := range proxyEnv {
		envMap[k] = v
	}

	// Fail closed BEFORE spawning if any daemon secret would reach the jail in an
	// env var other than a documented provider-key passthrough (a remaining Zone 1 gap).
	if err := agentproc.VerifyZeroSecretEnv("opencode", envMap, agentproc.CurrentDaemonSecrets().Values, jailedOpencodeKeyExemptions(os.Environ())); err != nil {
		_ = eb.Close()
		_ = os.RemoveAll(socketDir)
		return nil, err
	}

	stderrBuf := &cappedBuffer{max: maxStderrBytes}
	stdoutBuf := &cappedBuffer{max: 8 * 1024}

	launchSpec := sandbox.LaunchSpec{
		WorkDir:     workDir,
		HomeDir:     absIsoRoot,
		ROPaths:     roPaths,
		DeniedPaths: deniedPaths,
		ToolchainRO: toolchainRO,
		PrivateTmp:  true,
		Limits: sandbox.ResourceLimits{
			MaxMemoryBytes: 2 << 30,
		},
		Env: envMap,
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			BrokerSocket:      brokerSock,
			BrokerHost:        broker.DefaultVirtualHost,
			BrokerPort:        broker.DefaultBridgePort,
			VirtualHosts:      []string{"replay.yoke.internal"},
			InboundSocketDir:  inboundDir,
			InboundSocketName: "serve.sock",
			InboundTargetPort: port,
		},
		Seccomp: sandbox.SeccompSpec{
			Enabled:             true,
			ExpectedFilterCount: 1,
		},
		MinIsolation: spec.Sandbox.IsolationLevel(),
		Stdout:       stdoutBuf,
		Stderr:       stderrBuf,
	}

	args := []string{absBin, "serve", "--hostname", "127.0.0.1", "--port", strconv.Itoa(port)}
	h, err := spec.Sandbox.Launch(ctx, launchSpec, args)
	if err != nil {
		_ = eb.Close()
		_ = os.RemoveAll(socketDir)
		return nil, fmt.Errorf("launch jailed opencode serve: %w", err)
	}

	pid := h.PID()
	agentproc.RegisterPID(pid, serverKey)
	agentproc.RegisterToken(agentToken, serverKey)

	hostInboundSock := filepath.Join(inboundDir, "serve.sock")
	unixClient := NewClient(broker.NewUnixHTTPClient(hostInboundSock, 0))

	ms := &managedServer{
		url:          "http://inbound.yoke.internal",
		password:     password,
		isolatedRoot: spec.IsolatedRoot,
		workDir:      workDir,
		agentID:      serverKey,
		agentToken:   agentToken,
		client:       unixClient,
		handle:       h,
		egressBroker: eb,
		socketDir:    socketDir,
		pid:          pid,
		stderr:       stderrBuf,
		exitedCh:     make(chan struct{}),
	}

	go func() {
		_, waitErr := h.Wait(context.Background())
		agentproc.UnregisterPID(ms.pid)
		agentproc.UnregisterToken(ms.agentToken)
		ms.sigMu.Lock()
		ms.reaped = true
		ms.exitErr = waitErr
		ms.sigMu.Unlock()
		ms.cleanupJailResources()
		close(ms.exitedCh)
	}()

	readyCtx, cancel := context.WithTimeout(ctx, spec.StartupTimeout)
	defer cancel()

	if err := waitAndVerifyManagedServer(readyCtx, ctx, ms, false, "jailed opencode serve", spec.StartupTimeout); err != nil {
		return nil, err
	}
	return ms, nil
}

func spawnAndWaitServer(ctx context.Context, spec serverSpawnSpec, env []string, srvDir, password, serverKey, agentToken string) (*managedServer, error) {
	// Password is NEVER passed on CLI args (strictly env OPENCODE_SERVER_PASSWORD).
	// Use --port 0 so the OS assigns an ephemeral port atomically to opencode serve
	// with zero port-squatting TOCTOU window on shared multi-user Linux hosts.
	args := []string{"serve", "--hostname", "127.0.0.1", "--port", "0"}
	stderrBuf := &cappedBuffer{max: maxStderrBytes}
	stdoutBuf := &cappedBuffer{max: 8 * 1024}

	var (
		cmd        *exec.Cmd
		stdoutPipe io.ReadCloser
		pipeErr    error
	)
	if err := sandboxdriver.RetryStartOnETXTBSY(ctx, func() error {
		c := exec.Command(spec.Binary, args...)
		c.Dir = srvDir
		c.Env = env
		configureCmdProcAttr(c)

		sp, perr := c.StdoutPipe()
		if perr != nil {
			pipeErr = fmt.Errorf("create opencode serve stdout pipe: %w", perr)
			return pipeErr
		}
		c.Stderr = stderrBuf
		if serr := c.Start(); serr != nil {
			_ = sp.Close()
			return serr
		}
		cmd = c
		stdoutPipe = sp
		return nil
	}); err != nil {
		if pipeErr != nil {
			return nil, pipeErr
		}
		return nil, fmt.Errorf("spawn opencode serve: %w", err)
	}
	agentproc.RegisterPID(cmd.Process.Pid, serverKey)
	agentproc.RegisterToken(agentToken, serverKey)

	ms := &managedServer{
		password:     password,
		isolatedRoot: spec.IsolatedRoot,
		workDir:      cleanAbsPath(spec.WorkDir),
		agentID:      serverKey,
		agentToken:   agentToken,
		client:       spec.Client,
		cmd:          cmd,
		pid:          cmd.Process.Pid,
		stderr:       stderrBuf,
		exitedCh:     make(chan struct{}),
	}

	listenURLCh := make(chan string, 1)
	stdoutDone := make(chan struct{})
	go func() {
		defer close(stdoutDone)
		sc := bufio.NewScanner(stdoutPipe)
		sc.Buffer(make([]byte, 4096), 64*1024)
		sentURL := false
		for sc.Scan() {
			line := sc.Text()
			_, _ = stdoutBuf.Write([]byte(line + "\n"))
			if !sentURL {
				if u, ok := parseLoopbackListenURL(line); ok {
					listenURLCh <- u
					sentURL = true
				}
			}
		}
		_, _ = io.Copy(io.Discard, stdoutPipe)
	}()

	go func() {
		<-stdoutDone
		waitErr := cmd.Wait()
		agentproc.UnregisterPID(ms.pid)
		agentproc.UnregisterToken(ms.agentToken)
		ms.sigMu.Lock()
		ms.reaped = true
		ms.exitErr = waitErr
		ms.sigMu.Unlock()
		close(ms.exitedCh)
	}()

	readyCtx, cancel := context.WithTimeout(ctx, spec.StartupTimeout)
	defer cancel()

	select {
	case boundURL := <-listenURLCh:
		ms.url = boundURL
	case <-ms.exitedCh:
		ms.sigMu.Lock()
		werr := ms.exitErr
		ms.sigMu.Unlock()
		return nil, fmt.Errorf("opencode serve exited before listening: %v (stderr: %s)", werr, sanitizeSecret(ms.stderr.String(), ms.password))
	case <-readyCtx.Done():
		ms.Stop(defaultServerStopWait)
		safeStderr := sanitizeSecret(ms.stderr.String(), ms.password)
		if ctx.Err() != nil {
			return nil, fmt.Errorf("opencode serve canceled before listening: %w (stderr: %s)", ctx.Err(), safeStderr)
		}
		return nil, fmt.Errorf("opencode serve did not report listen address within %s (stderr: %s)", spec.StartupTimeout, safeStderr)
	}

	if err := waitAndVerifyManagedServer(readyCtx, ctx, ms, true, "opencode serve", spec.StartupTimeout); err != nil {
		return nil, err
	}
	return ms, nil
}

// waitAndVerifyManagedServer waits until ms is serving GET /api/info and enforces
// three fail-closed security invariants before returning:
//  1. An UNAUTHENTICATED GET /api/info MUST be rejected with HTTP 401 (proving
//     OPENCODE_SERVER_PASSWORD is active before credentials are ever transmitted).
//  2. When verifyPID is true (unjailed host loopback), Linux /proc/net/tcp +
//     /proc/<pid>/fd/* MUST confirm that ms.pid (or a descendant) actually owns
//     the TCP_LISTEN socket on 127.0.0.1:<port> BEFORE transmitting ms.password.
//  3. An authenticated GET /api/info MUST succeed and, when verifyPID is true,
//     report a positive PID matching or descending from ms.pid (failing closed
//     on missing/zero PID).
func waitAndVerifyManagedServer(
	readyCtx context.Context,
	outerCtx context.Context,
	ms *managedServer,
	verifyPID bool,
	label string,
	timeout time.Duration,
) error {
	ticker := time.NewTicker(healthPollInterval)
	defer ticker.Stop()

	var expectedPort int
	if verifyPID {
		u, err := url.Parse(ms.url)
		if err != nil {
			ms.Stop(defaultServerStopWait)
			return fmt.Errorf("%s: invalid listen URL %q: %w", label, ms.url, err)
		}
		p, err := strconv.Atoi(u.Port())
		if err != nil || p < 1 || p > 65535 {
			ms.Stop(defaultServerStopWait)
			return fmt.Errorf("%s: invalid listen port in %q", label, ms.url)
		}
		expectedPort = p
	}

	authEnforced := false
	socketVerified := !verifyPID
	var lastErr error

	for {
		if !authEnforced {
			hctx, hcancel := context.WithTimeout(readyCtx, 500*time.Millisecond)
			_, uerr := ms.client.Info(hctx, ms.url, "")
			hcancel()
			if uerr == nil {
				ms.Stop(defaultServerStopWait)
				return fmt.Errorf("%s: %w", label, ErrServerAuthNotEnforced)
			}
			if errors.Is(uerr, ErrUnauthorized) {
				authEnforced = true
			} else {
				lastErr = uerr
			}
		}

		if authEnforced && !socketVerified {
			if serr := verifyLoopbackSocketOwner(expectedPort, ms.pid); serr != nil {
				ms.Stop(defaultServerStopWait)
				return fmt.Errorf("%s: loopback socket ownership check failed on %s: %w", label, ms.url, serr)
			}
			socketVerified = true
		}

		if authEnforced && socketVerified {
			hctx, hcancel := context.WithTimeout(readyCtx, 500*time.Millisecond)
			info, herr := ms.client.Info(hctx, ms.url, ms.password)
			hcancel()
			if herr == nil {
				if verifyPID && (info.PID <= 0 || !isSameOrDescendantPID(info.PID, ms.pid)) {
					ms.Stop(defaultServerStopWait)
					return fmt.Errorf("%s: PID mismatch on %s (reported pid=%d, spawned pid=%d)", label, ms.url, info.PID, ms.pid)
				}
				return nil
			}
			lastErr = herr
		}

		select {
		case <-ms.exitedCh:
			ms.sigMu.Lock()
			werr := ms.exitErr
			ms.sigMu.Unlock()
			return fmt.Errorf("%s exited before ready: %v (stderr: %s)", label, werr, sanitizeSecret(ms.stderr.String(), ms.password))
		case <-readyCtx.Done():
			ms.Stop(defaultServerStopWait)
			safeStderr := sanitizeSecret(ms.stderr.String(), ms.password)
			if outerCtx.Err() != nil {
				return fmt.Errorf("%s canceled before ready: %w (stderr: %s)", label, outerCtx.Err(), safeStderr)
			}
			return fmt.Errorf("%s did not become healthy within %s: %v (stderr: %s)", label, timeout, lastErr, safeStderr)
		case <-ticker.C:
		}
	}
}

func (m *managedServer) URL() string {
	if m == nil {
		return ""
	}
	return m.url
}

func (m *managedServer) PID() int {
	if m == nil {
		return 0
	}
	return m.pid
}

func (m *managedServer) Exited() bool {
	if m == nil {
		return true
	}
	select {
	case <-m.exitedCh:
		return true
	default:
		return false
	}
}

func (m *managedServer) ExitedCh() <-chan struct{} {
	if m == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return m.exitedCh
}

func (m *managedServer) signalGroup(sig syscall.Signal) error {
	m.sigMu.Lock()
	defer m.sigMu.Unlock()
	if m.reaped {
		return nil
	}
	return signalProcessGroup(m.pid, sig)
}

// Stop terminates the server's entire process group (or jailed systemd scope) cleanly
// and waits for reap + jail resource cleanup.
func (m *managedServer) Stop(timeout time.Duration) {
	if m == nil {
		return
	}
	if timeout <= 0 {
		timeout = defaultServerStopWait
	}
	m.stopOnce.Do(func() {
		if m.handle != nil {
			if !m.Exited() {
				tctx, cancel := context.WithTimeout(context.Background(), timeout)
				_ = m.handle.Terminate(tctx)
				cancel()
			}
			<-m.exitedCh
			m.cleanupJailResources()
			return
		}
		if m.Exited() {
			return
		}
		_ = m.signalGroup(syscall.SIGTERM)
		t := time.NewTimer(timeout)
		defer t.Stop()
		select {
		case <-m.exitedCh:
			return
		case <-t.C:
			_ = m.signalGroup(syscall.SIGKILL)
			<-m.exitedCh
		}
	})
	<-m.exitedCh
	m.cleanupJailResources()
}
