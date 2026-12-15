package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"sync"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	// RemoteHarnessHomeDir is the default isolated HOME inside a remote sandbox
	// when TMPDIR is unset or /tmp. Never seeded from the host's home directory.
	RemoteHarnessHomeDir = "/tmp/.yoke/home"

	// RemotePlaceholderAPIKey is the non-secret placeholder passed into remote
	// Mode B harness processes. The egress gateway overwrites the auth header
	// with the real credential on egress; yoke never places real keys in Zone 3.
	RemotePlaceholderAPIKey = "yoke-placeholder"
)

// ProcessSpec configures launching a harness worker process over a HarnessTransport.
type ProcessSpec struct {
	Argv                     []string
	Env                      map[string]string
	WorkDir                  string
	AgentID                  string
	AgentToken               string
	BlockedEnv               []string
	SettingsJSON             string
	TrustWorkspaceExtensions bool
	// InitialCredits optionally configures proc.spawn initial stdout credits for remote transports.
	InitialCredits int
}

// TransportProcess represents a running harness process started through a HarnessTransport.
type TransportProcess interface {
	// PID returns the local OS PID for local processes, or 0 for remote processes.
	PID() int
	Stdin() io.WriteCloser
	Stdout() io.ReadCloser
	Stderr() io.ReadCloser
	// Signal delivers a POSIX signal name (e.g. "INT", "TERM", "KILL", "SIGINT").
	Signal(sig string) error
	// Kill forcefully terminates the process (SIGKILL / hard terminate).
	Kill() error
	// Wait blocks until the process exits and returns its exit code and any transport error.
	Wait() (int, error)
	// Close releases all transport resources associated with this process (idempotent).
	Close() error
}

// HarnessTransport abstracts launching a harness process either locally (jailed or direct)
// or remotely inside a sandbox (via proc.spawn) so adapters never fork per placement.
type HarnessTransport interface {
	// IsRemote reports whether this transport launches processes inside a remote sandbox.
	IsRemote() bool
	// Start launches a harness process according to spec.
	Start(ctx context.Context, spec ProcessSpec) (TransportProcess, error)
}

// RemoteProcStream is the narrow stream interface satisfied by W8a's *remote.ProcStream.
type RemoteProcStream interface {
	Stdin() io.WriteCloser
	Stdout() io.ReadCloser
	Stderr() io.ReadCloser
	Signal(sig string) error
	Kill() error
	CloseStdin() error
	Wait() (int, error)
	Close() error
}

// RemoteProcSpawnSpec describes a remote proc.spawn invocation passed to RemoteProcOpener.
type RemoteProcSpawnSpec struct {
	SandboxID      string
	Argv           []string
	Env            map[string]string
	WorkDir        string
	InitialCredits int
}

// RemoteProcOpener opens a long-lived remote process inside a sandbox (backed by remote.Provider.OpenProc).
type RemoteProcOpener interface {
	OpenProc(ctx context.Context, req RemoteProcSpawnSpec) (RemoteProcStream, error)
}

// RemoteProcOpenerFunc adapts a plain function to RemoteProcOpener.
type RemoteProcOpenerFunc func(ctx context.Context, req RemoteProcSpawnSpec) (RemoteProcStream, error)

func (f RemoteProcOpenerFunc) OpenProc(ctx context.Context, req RemoteProcSpawnSpec) (RemoteProcStream, error) {
	return f(ctx, req)
}

// RemoteProcTransport launches harness processes inside a remote sandbox via proc.spawn.
// It NEVER reads host os.Environ() and strips all real API keys and control-plane secrets
// before overlaying BaseEnv.
type RemoteProcTransport struct {
	SandboxID string
	Opener    RemoteProcOpener
	// Binary optionally overrides argv[0] inside the remote sandbox so host-local
	// binary paths never leak into remote sandboxes.
	Binary string
	// WorkDir optionally overrides ProcessSpec.WorkDir inside the remote sandbox (default ".").
	WorkDir string
	// BaseEnv holds transport-enforced remote env vars (HOME, ANTHROPIC_BASE_URL,
	// ANTHROPIC_API_KEY/CLAUDE_CODE_OAUTH_TOKEN=yoke-placeholder, telemetry/auto-update disable vars).
	// BaseEnv always overrides colliding keys from ProcessSpec.Env.
	BaseEnv map[string]string
	// BeforeStart optionally runs inside the sandbox immediately before
	// Opener.OpenProc on every Start() call (e.g., scrubbing untrusted harness-home
	// config/extension files, creating a per-turn isolated config directory,
	// scrubbing harness DB state, and verifying binary integrity). Any returned env
	// entries are merged into the process environment (overriding BaseEnv) and
	// re-validated before spawning. A non-nil error aborts Start fail-closed.
	BeforeStart func(ctx context.Context) (map[string]string, error)
}

var _ HarnessTransport = (*RemoteProcTransport)(nil)

// IsRemote reports true for RemoteProcTransport.
func (t *RemoteProcTransport) IsRemote() bool { return true }

// forbiddenRemoteEnvKeys are stripped from ProcessSpec.Env before launching inside a remote
// sandbox so real host credentials and control-plane authority vars never cross into Zone 3.
var forbiddenRemoteEnvKeys = map[string]bool{
	"ANTHROPIC_API_KEY":            true,
	"ANTHROPIC_AUTH_TOKEN":         true,
	"CLAUDE_CODE_OAUTH_TOKEN":      true,
	"OPENAI_API_KEY":               true,
	"GEMINI_API_KEY":               true,
	"GOOGLE_API_KEY":               true,
	"GOOGLE_GENERATIVE_AI_API_KEY": true,
	"OPENROUTER_API_KEY":           true,
	"GROQ_API_KEY":                 true,
	"MISTRAL_API_KEY":              true,
	"XAI_API_KEY":                  true,
	"DEEPSEEK_API_KEY":             true,
	"TOGETHER_API_KEY":             true,
	"FIREWORKS_API_KEY":            true,
	"LOCAL_API_KEY":                true,
	"AGY_LLM_GATEWAY_API_KEY":      true,
	"OPENCODE_SERVER_PASSWORD":     true,
	"OPENCODE_CONFIG":              true,
	"OPENCODE_CONFIG_DIR":          true,
	"OPENCODE_CONFIG_CONTENT":      true,
	"AWS_ACCESS_KEY_ID":            true,
	"AWS_SECRET_ACCESS_KEY":        true,
	"AWS_SESSION_TOKEN":            true,
	"GH_TOKEN":                     true,
	"GITHUB_TOKEN":                 true,
	"NPM_TOKEN":                    true,
	"YOKE_AUTH_TOKEN":              true,
	"YOKE_AUTH_TOKEN_FILE":         true,
	"YOKE_SOCKET":                  true,
	"YOKE_INGEST_SOCKET":           true,
	"YOKE_SERVER":                  true,
	"YOKE_CONFIG":                  true,
	"YOKE_HOME":                    true,
	"YOKE_AGENT_TOKEN":             true,
	"TMUX":                         true,
	"TMUX_PANE":                    true,
	"CLAUDECODE":                   true,
	"XDG_RUNTIME_DIR":              true,
	"DBUS_SESSION_BUS_ADDRESS":     true,
	"SSH_AUTH_SOCK":                true,
	"SSH_AGENT_PID":                true,
	"GPG_AGENT_INFO":               true,
	"DISPLAY":                      true,
	"WAYLAND_DISPLAY":              true,
}

func isForbiddenRemoteEnvKey(k string) bool {
	u := strings.ToUpper(strings.TrimSpace(k))
	if u == "" {
		return true
	}
	if forbiddenRemoteEnvKeys[u] {
		return true
	}
	if strings.HasPrefix(u, "YOKE_ARP_") || strings.HasPrefix(u, "YOKE_AGENT_") {
		return true
	}
	return false
}

// Start spawns the harness process inside the remote sandbox via Opener.OpenProc.
func (t *RemoteProcTransport) Start(ctx context.Context, spec ProcessSpec) (TransportProcess, error) {
	if t == nil || t.Opener == nil {
		return nil, errors.New("remote proc transport: opener is required")
	}
	sbID := strings.TrimSpace(t.SandboxID)
	if sbID == "" {
		return nil, errors.New("remote proc transport: sandbox_id is required")
	}
	if len(spec.Argv) == 0 || strings.TrimSpace(spec.Argv[0]) == "" {
		return nil, errors.New("remote proc transport: argv is required")
	}

	argv := append([]string(nil), spec.Argv...)
	if bin := strings.TrimSpace(t.Binary); bin != "" {
		argv[0] = bin
	}

	workDir := strings.TrimSpace(t.WorkDir)
	if workDir == "" {
		workDir = strings.TrimSpace(spec.WorkDir)
	}
	if workDir == "" {
		workDir = "."
	}

	// Build remote env strictly from scratch (NEVER inherit host os.Environ()).
	env := make(map[string]string, len(spec.Env)+len(t.BaseEnv))
	for k, v := range spec.Env {
		if isForbiddenRemoteEnvKey(k) {
			continue
		}
		// Never let spec.Env point HOME, PWD, or config/XDG dirs at a host path or disable config isolation.
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "HOME", "PWD", "NODE_PATH", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME",
			"CLAUDE_CONFIG_DIR", "OPENCODE_DISABLE_PROJECT_CONFIG",
			"AGY_LLM_GATEWAY_URL", "AGY_LLM_GATEWAY_WIRE_PROTOCOL", "AGY_LLM_GATEWAY_MODELS", "AGY_LLM_GATEWAY_CA_CERT":
			continue
		}
		env[k] = v
	}
	maps.Copy(env, t.BaseEnv)
	if err := sandboxdriver.ValidateSandboxEnv(env); err != nil {
		return nil, fmt.Errorf("remote proc transport env rejected for sandbox %q: %w", sbID, err)
	}
	if t.BeforeStart != nil {
		extraEnv, err := t.BeforeStart(ctx)
		if err != nil {
			return nil, fmt.Errorf("remote proc transport pre-start hook for sandbox %q: %w", sbID, err)
		}
		if len(extraEnv) > 0 {
			maps.Copy(env, extraEnv)
			if err := sandboxdriver.ValidateSandboxEnv(env); err != nil {
				return nil, fmt.Errorf("remote proc transport pre-start env rejected for sandbox %q: %w", sbID, err)
			}
		}
	}

	stream, err := t.Opener.OpenProc(ctx, RemoteProcSpawnSpec{
		SandboxID:      sbID,
		Argv:           argv,
		Env:            env,
		WorkDir:        workDir,
		InitialCredits: spec.InitialCredits,
	})
	if err != nil {
		return nil, fmt.Errorf("remote proc transport open proc in sandbox %q: %w", sbID, err)
	}
	return newRemoteTransportProcess(stream), nil
}

type remoteTransportProcess struct {
	stream RemoteProcStream
	stdin  io.WriteCloser

	closeOnce sync.Once
	closeErr  error
}

type remoteStdinCloser struct {
	w      io.WriteCloser
	stream RemoteProcStream
	once   sync.Once
}

func (r *remoteStdinCloser) Write(p []byte) (int, error) {
	if r.w == nil {
		return 0, io.ErrClosedPipe
	}
	return r.w.Write(p)
}

func (r *remoteStdinCloser) Close() error {
	var err error
	r.once.Do(func() {
		if r.stream != nil {
			err = r.stream.CloseStdin()
		}
		if r.w != nil {
			if cerr := r.w.Close(); err == nil {
				err = cerr
			}
		}
	})
	return err
}

func newRemoteTransportProcess(stream RemoteProcStream) *remoteTransportProcess {
	return &remoteTransportProcess{
		stream: stream,
		stdin: &remoteStdinCloser{
			w:      stream.Stdin(),
			stream: stream,
		},
	}
}

func (p *remoteTransportProcess) PID() int                { return 0 }
func (p *remoteTransportProcess) Stdin() io.WriteCloser   { return p.stdin }
func (p *remoteTransportProcess) Stdout() io.ReadCloser   { return p.stream.Stdout() }
func (p *remoteTransportProcess) Stderr() io.ReadCloser   { return p.stream.Stderr() }
func (p *remoteTransportProcess) Signal(sig string) error { return p.stream.Signal(sig) }
func (p *remoteTransportProcess) Kill() error             { return p.stream.Kill() }
func (p *remoteTransportProcess) Wait() (int, error)      { return p.stream.Wait() }

func (p *remoteTransportProcess) Close() error {
	p.closeOnce.Do(func() {
		_ = p.stdin.Close()
		p.closeErr = p.stream.Close()
	})
	return p.closeErr
}

// NormalizeSignalName converts signal names like "SIGINT", "INT", "sigterm" into
// canonical short uppercase names ("INT", "TERM", "KILL") accepted by proc.kill.
func NormalizeSignalName(sig string) string {
	s := strings.ToUpper(strings.TrimSpace(sig))
	s = strings.TrimPrefix(s, "SIG")
	if s == "" {
		return "TERM"
	}
	return s
}
