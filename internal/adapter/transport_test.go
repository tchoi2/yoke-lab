package adapter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

type stubRemoteStream struct {
	stdinR *io.PipeReader
	stdinW *io.PipeWriter
	stdout io.ReadCloser
	stderr io.ReadCloser

	mu          sync.Mutex
	signals     []string
	killed      bool
	stdinClosed bool
	closed      bool
	exitCode    int
	waitErr     error
}

func newStubRemoteStream(stdout, stderr string, exitCode int) *stubRemoteStream {
	sr, sw := io.Pipe()
	return &stubRemoteStream{
		stdinR:   sr,
		stdinW:   sw,
		stdout:   io.NopCloser(strings.NewReader(stdout)),
		stderr:   io.NopCloser(strings.NewReader(stderr)),
		exitCode: exitCode,
	}
}

func (s *stubRemoteStream) Stdin() io.WriteCloser { return s.stdinW }
func (s *stubRemoteStream) Stdout() io.ReadCloser { return s.stdout }
func (s *stubRemoteStream) Stderr() io.ReadCloser { return s.stderr }
func (s *stubRemoteStream) Signal(sig string) error {
	s.mu.Lock()
	s.signals = append(s.signals, sig)
	s.mu.Unlock()
	return nil
}
func (s *stubRemoteStream) Kill() error {
	s.mu.Lock()
	s.killed = true
	s.mu.Unlock()
	return nil
}
func (s *stubRemoteStream) CloseStdin() error {
	s.mu.Lock()
	s.stdinClosed = true
	s.mu.Unlock()
	return s.stdinW.Close()
}
func (s *stubRemoteStream) Wait() (int, error) { return s.exitCode, s.waitErr }
func (s *stubRemoteStream) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	_ = s.stdinW.Close()
	_ = s.stdinR.Close()
	return nil
}

func TestRemoteProcTransportSanitizesEnvAndDelegatesStream(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-host-sentinel-never-leak")
	t.Setenv("OPENAI_API_KEY", "sk-openai-host-sentinel")
	t.Setenv("YOKE_AUTH_TOKEN", "yoke-secret-token")

	var gotReq RemoteProcSpawnSpec
	stream := newStubRemoteStream("hello-out\n", "hello-err\n", 0)
	tr := &RemoteProcTransport{
		SandboxID: "sb_123",
		Binary:    "/tmp/.yoke/npm-global/bin/claude",
		WorkDir:   ".",
		BaseEnv: map[string]string{
			"HOME":                                     RemoteHarnessHomeDir,
			"ANTHROPIC_API_KEY":                        RemotePlaceholderAPIKey,
			"ANTHROPIC_BASE_URL":                       "https://api.anthropic.com",
			"DISABLE_AUTOUPDATER":                      "1",
			"DISABLE_TELEMETRY":                        "1",
			"DISABLE_ERROR_REPORTING":                  "1",
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
		},
		Opener: RemoteProcOpenerFunc(func(_ context.Context, req RemoteProcSpawnSpec) (RemoteProcStream, error) {
			gotReq = req
			return stream, nil
		}),
	}

	if !tr.IsRemote() {
		t.Fatalf("expected IsRemote() == true")
	}

	proc, err := tr.Start(context.Background(), ProcessSpec{
		Argv:    []string{"/host/bin/claude", "-p", "--output-format", "stream-json"},
		WorkDir: "/host/work/dir",
		Env: map[string]string{
			"ANTHROPIC_API_KEY": "sk-ant-spec-sentinel",
			"OPENAI_API_KEY":    "sk-openai-spec-sentinel",
			"YOKE_AUTH_TOKEN":   "tok-spec-sentinel",
			"YOKE_ARP_API_KEY":  "arp-secret",
			"HOME":              "/home/hostuser",
			"CLAUDE_CONFIG_DIR": "/home/hostuser/.claude",
			"SAFE_CUSTOM_VAR":   "allowed-val",
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	if proc.PID() != 0 {
		t.Fatalf("remote PID = %d, want 0", proc.PID())
	}
	if gotReq.SandboxID != "sb_123" {
		t.Fatalf("SandboxID = %q, want sb_123", gotReq.SandboxID)
	}
	if gotReq.Argv[0] != "/tmp/.yoke/npm-global/bin/claude" {
		t.Fatalf("argv[0] = %q, want remote binary override", gotReq.Argv[0])
	}
	if gotReq.WorkDir != "." {
		t.Fatalf("WorkDir = %q, want '.'", gotReq.WorkDir)
	}
	if gotReq.Env["ANTHROPIC_API_KEY"] != RemotePlaceholderAPIKey {
		t.Fatalf("ANTHROPIC_API_KEY = %q, want %q", gotReq.Env["ANTHROPIC_API_KEY"], RemotePlaceholderAPIKey)
	}
	if gotReq.Env["HOME"] != RemoteHarnessHomeDir {
		t.Fatalf("HOME = %q, want %q", gotReq.Env["HOME"], RemoteHarnessHomeDir)
	}
	if gotReq.Env["SAFE_CUSTOM_VAR"] != "allowed-val" {
		t.Fatalf("SAFE_CUSTOM_VAR = %q, want allowed-val", gotReq.Env["SAFE_CUSTOM_VAR"])
	}
	for _, forbidden := range []string{"OPENAI_API_KEY", "YOKE_AUTH_TOKEN", "YOKE_ARP_API_KEY", "CLAUDE_CONFIG_DIR"} {
		if v, exists := gotReq.Env[forbidden]; exists {
			t.Fatalf("forbidden env key %s leaked into remote proc: %q", forbidden, v)
		}
	}
	for k, v := range gotReq.Env {
		if strings.Contains(v, "sentinel") {
			t.Fatalf("sentinel value leaked via env %s=%q", k, v)
		}
	}

	// Verify stdio + signal + kill + close_stdin + wait + close delegation.
	go func() {
		_, _ = proc.Stdin().Write([]byte("ping\n"))
		_ = proc.Stdin().Close()
	}()
	inData, err := io.ReadAll(stream.stdinR)
	if err != nil || string(inData) != "ping\n" {
		t.Fatalf("stdin read = %q err=%v", string(inData), err)
	}
	var outBuf, errBuf bytes.Buffer
	_, _ = io.Copy(&outBuf, proc.Stdout())
	_, _ = io.Copy(&errBuf, proc.Stderr())
	if outBuf.String() != "hello-out\n" || errBuf.String() != "hello-err\n" {
		t.Fatalf("stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}
	if err := proc.Signal("INT"); err != nil {
		t.Fatalf("Signal: %v", err)
	}
	if err := proc.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	code, err := proc.Wait()
	if err != nil || code != 0 {
		t.Fatalf("Wait = (%d, %v), want (0, nil)", code, err)
	}
	if err := proc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	stream.mu.Lock()
	defer stream.mu.Unlock()
	if !stream.stdinClosed || !stream.killed || !stream.closed || len(stream.signals) != 1 || stream.signals[0] != "INT" {
		t.Fatalf("unexpected stream state: stdinClosed=%v killed=%v closed=%v signals=%v",
			stream.stdinClosed, stream.killed, stream.closed, stream.signals)
	}
}

func TestRemoteProcTransportBeforeStartHookOrderingAndFailClosed(t *testing.T) {
	var order []string
	var gotEnv map[string]string
	stream := newStubRemoteStream("", "", 0)
	tr := &RemoteProcTransport{
		SandboxID: "sb_hook",
		BaseEnv:   map[string]string{"XDG_CONFIG_HOME": "/tmp/.yoke/old-cfg"},
		BeforeStart: func(_ context.Context) (map[string]string, error) {
			order = append(order, "before_start")
			return map[string]string{"XDG_CONFIG_HOME": "/tmp/.yoke/opencode-cfg-rand"}, nil
		},
		Opener: RemoteProcOpenerFunc(func(_ context.Context, spec RemoteProcSpawnSpec) (RemoteProcStream, error) {
			order = append(order, "open_proc")
			gotEnv = spec.Env
			return stream, nil
		}),
	}
	proc, err := tr.Start(context.Background(), ProcessSpec{Argv: []string{"claude"}})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	_ = proc.Close()
	if len(order) != 2 || order[0] != "before_start" || order[1] != "open_proc" {
		t.Fatalf("unexpected execution order: %v", order)
	}
	if gotEnv["XDG_CONFIG_HOME"] != "/tmp/.yoke/opencode-cfg-rand" {
		t.Fatalf("expected BeforeStart extraEnv to override BaseEnv XDG_CONFIG_HOME, got %q", gotEnv["XDG_CONFIG_HOME"])
	}

	openCalled := false
	wantErr := errors.New("scrub failed")
	trFail := &RemoteProcTransport{
		SandboxID: "sb_hook_fail",
		BeforeStart: func(_ context.Context) (map[string]string, error) {
			return nil, wantErr
		},
		Opener: RemoteProcOpenerFunc(func(_ context.Context, _ RemoteProcSpawnSpec) (RemoteProcStream, error) {
			openCalled = true
			return stream, nil
		}),
	}
	if _, err := trFail.Start(context.Background(), ProcessSpec{Argv: []string{"claude"}}); !errors.Is(err, wantErr) {
		t.Fatalf("expected BeforeStart error %v, got %v", wantErr, err)
	}
	if openCalled {
		t.Fatalf("OpenProc must not be called when BeforeStart fails")
	}
}

func TestRemoteProcTransportOAuthModeOmitsAnthropicAPIKey(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-host-api-key-sentinel")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-"+"ant-"+"oat01-host-oauth-sentinel")

	var gotReq RemoteProcSpawnSpec
	stream := newStubRemoteStream("", "", 0)
	tr := &RemoteProcTransport{
		SandboxID: "sb_oauth",
		Binary:    "claude",
		WorkDir:   ".",
		BaseEnv: map[string]string{
			"HOME":                    RemoteHarnessHomeDir,
			"ANTHROPIC_BASE_URL":      "https://api.anthropic.com",
			"CLAUDE_CODE_OAUTH_TOKEN": RemotePlaceholderAPIKey,
		},
		Opener: RemoteProcOpenerFunc(func(_ context.Context, req RemoteProcSpawnSpec) (RemoteProcStream, error) {
			gotReq = req
			return stream, nil
		}),
	}
	proc, err := tr.Start(context.Background(), ProcessSpec{
		Argv: []string{"claude", "-p"},
		Env: map[string]string{
			"ANTHROPIC_API_KEY":       "sk-ant-spec-must-be-stripped",
			"CLAUDE_CODE_OAUTH_TOKEN": "sk-" + "ant-" + "oat01-spec-must-be-stripped",
		},
	})
	if err != nil {
		t.Fatalf("Start(oauth): %v", err)
	}
	_ = proc.Close()

	if gotReq.Env["CLAUDE_CODE_OAUTH_TOKEN"] != RemotePlaceholderAPIKey {
		t.Fatalf("CLAUDE_CODE_OAUTH_TOKEN = %q, want %q", gotReq.Env["CLAUDE_CODE_OAUTH_TOKEN"], RemotePlaceholderAPIKey)
	}
	if v, exists := gotReq.Env["ANTHROPIC_API_KEY"]; exists {
		t.Fatalf("ANTHROPIC_API_KEY must be omitted in oauth mode, got %q", v)
	}

	// Real-looking CLAUDE_CODE_OAUTH_TOKEN in BaseEnv MUST fail closed.
	trBad := &RemoteProcTransport{
		SandboxID: "sb_oauth_bad",
		Binary:    "claude",
		BaseEnv: map[string]string{
			"CLAUDE_CODE_OAUTH_TOKEN": "sk-" + "ant-" + "oat01-real-secret-token-1234567890",
		},
		Opener: RemoteProcOpenerFunc(func(_ context.Context, _ RemoteProcSpawnSpec) (RemoteProcStream, error) {
			t.Fatal("OpenProc must not be called for real CLAUDE_CODE_OAUTH_TOKEN")
			return stream, nil
		}),
	}
	if _, err := trBad.Start(context.Background(), ProcessSpec{Argv: []string{"claude"}}); err == nil {
		t.Fatal("expected real CLAUDE_CODE_OAUTH_TOKEN in BaseEnv to fail closed")
	}
}
