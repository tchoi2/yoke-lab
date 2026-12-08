package opencode

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tchoi2/tawl/internal/agentproc"
	"github.com/tchoi2/tawl/internal/sandbox"
	"github.com/tchoi2/tawl/internal/sandbox/broker"
)

const (
	maxStderrBytes        = 64 * 1024
	serverBindRetries     = 3
	healthPollInterval    = 25 * time.Millisecond
	defaultServerStopWait = 2 * time.Second
)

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

// buildHeadlessEnv strips TMUX, TMUX_PANE, CLAUDECODE, OPENCODE_SERVER_PASSWORD, and all daemon
// API discovery/credential env vars from headless subprocess env, injects agent process markers,
// seals HOME/XDG_* + OPENCODE_DISABLE_PROJECT_CONFIG=true inside isolatedRoot,
// and injects OPENCODE_SERVER_PASSWORD strictly via subprocess env (never CLI args).
func buildHeadlessEnv(extra map[string]string, extraBlocked []string, isolatedRoot, serverPassword, agentID, agentToken string) ([]string, string, error) {
	blocked := append([]string{"OPENCODE_SERVER_PASSWORD"}, extraBlocked...)
	baseSanitized := agentproc.SanitizeHarnessEnv(os.Environ(), extra, blocked, agentID, agentToken)
	merged := make(map[string]string, len(baseSanitized)+8)
	for _, kv := range baseSanitized {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		merged[k] = v
	}
	isoEnv, srvDir, err := prepareIsolatedXDGEnv(isolatedRoot)
	if err != nil {
		return nil, "", err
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
		merged[k] = v
	}
	for k, v := range extra {
		if k == "OPENCODE_SERVER_PASSWORD" {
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

func allocateFreeLoopbackPort() (int, error) {
	return allocateFreeLoopbackPortAvoiding(0)
}

func allocateFreeLoopbackPortAvoiding(avoid int) (int, error) {
	for i := 0; i < 16; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, fmt.Errorf("allocate free loopback port: %w", err)
		}
		addr := ln.Addr().(*net.TCPAddr)
		port := addr.Port
		_ = ln.Close()
		if avoid == 0 || port != avoid {
			return port, nil
		}
	}
	return 0, fmt.Errorf("allocate free loopback port avoiding %d: exhausted attempts", avoid)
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
	ConfigJSON     []byte // tawl-owned opencode.json written into IsolatedRoot before start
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

	password, err := generateServerPassword()
	if err != nil {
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
		var port int
		if jailed {
			port, err = allocateFreeLoopbackPortAvoiding(broker.DefaultBridgePort)
		} else {
			port, err = allocateFreeLoopbackPort()
		}
		if err != nil {
			return nil, err
		}
		agentToken := agentproc.GenerateToken()
		env, srvDir, err := buildHeadlessEnv(extraEnv, spec.BlockedEnv, spec.IsolatedRoot, password, serverKey, agentToken)
		if err != nil {
			return nil, err
		}
		var srv *managedServer
		if jailed {
			srv, err = spawnAndWaitServerJailed(ctx, spec, env, srvDir, password, serverKey, agentToken, port, brokerCfg)
		} else {
			srv, err = spawnAndWaitServer(ctx, spec, env, srvDir, password, serverKey, agentToken, port)
		}
		if err == nil {
			return srv, nil
		}
		lastErr = err
		if ctx.Err() != nil || errors.Is(err, sandbox.ErrInsufficientIsolation) {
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

	socketDir, err := os.MkdirTemp("", "tawl-oc-jail-*")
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
			VirtualHosts:      []string{"replay.tawl.internal"},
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
		url:          "http://inbound.tawl.internal",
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

	ticker := time.NewTicker(healthPollInterval)
	defer ticker.Stop()

	for {
		hctx, hcancel := context.WithTimeout(readyCtx, 500*time.Millisecond)
		herr := ms.client.Health(hctx, ms.url, ms.password)
		hcancel()
		if herr == nil {
			return ms, nil
		}

		select {
		case <-ms.exitedCh:
			ms.sigMu.Lock()
			werr := ms.exitErr
			ms.sigMu.Unlock()
			return nil, fmt.Errorf("jailed opencode serve exited before ready: %v (stderr: %s)", werr, sanitizeSecret(ms.stderr.String(), ms.password))
		case <-readyCtx.Done():
			ms.Stop(defaultServerStopWait)
			safeStderr := sanitizeSecret(ms.stderr.String(), ms.password)
			if ctx.Err() != nil {
				return nil, fmt.Errorf("jailed opencode serve canceled before ready: %w (stderr: %s)", ctx.Err(), safeStderr)
			}
			return nil, fmt.Errorf("jailed opencode serve did not become healthy within %s: %v (stderr: %s)", spec.StartupTimeout, herr, safeStderr)
		case <-ticker.C:
		}
	}
}

func spawnAndWaitServer(ctx context.Context, spec serverSpawnSpec, env []string, srvDir, password, serverKey, agentToken string, port int) (*managedServer, error) {
	// Password is NEVER passed on CLI args (strictly env OPENCODE_SERVER_PASSWORD).
	args := []string{"serve", "--hostname", "127.0.0.1", "--port", strconv.Itoa(port)}
	cmd := exec.Command(spec.Binary, args...)
	cmd.Dir = srvDir
	cmd.Env = env
	configureCmdProcAttr(cmd)

	stderrBuf := &cappedBuffer{max: maxStderrBytes}
	cmd.Stdout = &cappedBuffer{max: 8 * 1024}
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("spawn opencode serve: %w", err)
	}
	agentproc.RegisterPID(cmd.Process.Pid, serverKey)
	agentproc.RegisterToken(agentToken, serverKey)

	ms := &managedServer{
		url:          fmt.Sprintf("http://127.0.0.1:%d", port),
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

	go func() {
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

	ticker := time.NewTicker(healthPollInterval)
	defer ticker.Stop()

	for {
		hctx, hcancel := context.WithTimeout(readyCtx, 500*time.Millisecond)
		herr := spec.Client.Health(hctx, ms.url, ms.password)
		hcancel()
		if herr == nil {
			return ms, nil
		}

		select {
		case <-ms.exitedCh:
			ms.sigMu.Lock()
			werr := ms.exitErr
			ms.sigMu.Unlock()
			return nil, fmt.Errorf("opencode serve exited before ready: %v (stderr: %s)", werr, sanitizeSecret(ms.stderr.String(), ms.password))
		case <-readyCtx.Done():
			ms.Stop(defaultServerStopWait)
			safeStderr := sanitizeSecret(ms.stderr.String(), ms.password)
			if ctx.Err() != nil {
				return nil, fmt.Errorf("opencode serve canceled before ready: %w (stderr: %s)", ctx.Err(), safeStderr)
			}
			return nil, fmt.Errorf("opencode serve did not become healthy within %s: %v (stderr: %s)", spec.StartupTimeout, herr, safeStderr)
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
