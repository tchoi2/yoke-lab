package claudecode

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/store"
)

type localCmdRemoteStream struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr io.ReadCloser

	waitOnce sync.Once
	exitCode int
	waitErr  error
}

func (s *localCmdRemoteStream) Stdin() io.WriteCloser { return s.stdin }
func (s *localCmdRemoteStream) Stdout() io.ReadCloser { return s.stdout }
func (s *localCmdRemoteStream) Stderr() io.ReadCloser { return s.stderr }
func (s *localCmdRemoteStream) CloseStdin() error     { return s.stdin.Close() }
func (s *localCmdRemoteStream) Signal(sig string) error {
	if s.cmd == nil || s.cmd.Process == nil {
		return nil
	}
	switch adapter.NormalizeSignalName(sig) {
	case "INT":
		return s.cmd.Process.Signal(syscall.SIGINT)
	case "KILL":
		return s.cmd.Process.Kill()
	default:
		return s.cmd.Process.Signal(syscall.SIGTERM)
	}
}
func (s *localCmdRemoteStream) Kill() error {
	if s.cmd == nil || s.cmd.Process == nil {
		return nil
	}
	return s.cmd.Process.Kill()
}
func (s *localCmdRemoteStream) Wait() (int, error) {
	s.waitOnce.Do(func() {
		err := s.cmd.Wait()
		if err == nil {
			s.exitCode = 0
			return
		}
		var ee *exec.ExitError
		if err != nil {
			if ok := errorAsExit(err, &ee); ok {
				s.exitCode = ee.ExitCode()
				return
			}
			s.exitCode = -1
			s.waitErr = err
		}
	})
	return s.exitCode, s.waitErr
}
func (s *localCmdRemoteStream) Close() error {
	_ = s.stdin.Close()
	_ = s.stdout.Close()
	_ = s.stderr.Close()
	return nil
}

func errorAsExit(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

// TestRealClaudeBinaryOAuthModeFakeGateway exercises the real `claude` binary
// through claudecode.Adapter + adapter.RemoteProcTransport against a local
// httptest.Server fake gateway in Remote Mode B oauth mode.
//
// It proves that real Claude Code:
//  1. Accepts CLAUDE_CODE_OAUTH_TOKEN=yoke-placeholder without format rejection.
//  2. Sends exact "Authorization: Bearer yoke-placeholder".
//  3. Sends Claude Code's OAuth anthropic-beta header (containing "oauth").
//  4. Sends NO x-api-key header (even when the host process has ANTHROPIC_API_KEY set).
//  5. Completes a canned Anthropic SSE turn cleanly end-to-end.
//
// Skips gracefully ONLY when `claude` is not installed on PATH (for example in CI runners).
func TestRealClaudeBinaryOAuthModeFakeGateway(t *testing.T) {
	claudeBin, err := exec.LookPath("claude")
	if err != nil {
		t.Skip("claude binary not on PATH; skipping real-binary OAuth fake-gateway test")
	}

	// Plant host credentials to verify RemoteProcTransport never leaks them and
	// ANTHROPIC_API_KEY never overrides OAuth mode.
	t.Setenv("ANTHROPIC_API_KEY", "sk-"+"ant-"+"host-sentinel-must-not-override-oauth")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-"+"ant-"+"oat01-host-sentinel-must-not-leak")

	type capturedReq struct {
		Method  string
		Path    string
		Headers http.Header
	}
	var (
		mu       sync.Mutex
		captured []capturedReq
	)

	const wantReply = "hello from oauth fake gateway"

	writeSSE := func(w http.ResponseWriter, event string, payload any) {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Errorf("marshal SSE %s: %v", event, err)
			return
		}
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()

		mu.Lock()
		captured = append(captured, capturedReq{
			Method:  r.Method,
			Path:    r.URL.Path,
			Headers: r.Header.Clone(),
		})
		mu.Unlock()

		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/messages") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			writeSSE(w, "message_start", map[string]any{
				"type": "message_start",
				"message": map[string]any{
					"id":            "msg_fake_oauth_01",
					"type":          "message",
					"role":          "assistant",
					"content":       []any{},
					"model":         "claude-sonnet-4-6",
					"stop_reason":   nil,
					"stop_sequence": nil,
					"usage":         map[string]any{"input_tokens": 12, "output_tokens": 1},
				},
			})
			writeSSE(w, "content_block_start", map[string]any{
				"type":          "content_block_start",
				"index":         0,
				"content_block": map[string]any{"type": "text", "text": ""},
			})
			writeSSE(w, "content_block_delta", map[string]any{
				"type":  "content_block_delta",
				"index": 0,
				"delta": map[string]any{"type": "text_delta", "text": wantReply},
			})
			writeSSE(w, "content_block_stop", map[string]any{
				"type":  "content_block_stop",
				"index": 0,
			})
			writeSSE(w, "message_delta", map[string]any{
				"type":  "message_delta",
				"delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil},
				"usage": map[string]any{"output_tokens": 6},
			})
			writeSSE(w, "message_stop", map[string]any{"type": "message_stop"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}

	ds, err := store.OpenDaemonStore(filepath.Join(tmp, "daemon.db"))
	if err != nil {
		t.Fatalf("OpenDaemonStore: %v", err)
	}
	t.Cleanup(func() { _ = ds.Close() })

	adp, err := New(Config{
		Binary:                 claudeBin,
		Store:                  ds,
		LeaseTTL:               10 * time.Second,
		InterruptEscalateAfter: 2 * time.Second,
		SleepTimeout:           5 * time.Second,
	})
	if err != nil {
		t.Fatalf("claudecode.New: %v", err)
	}

	hostPath := os.Getenv("PATH")
	var spawnedEnv map[string]string
	opener := adapter.RemoteProcOpenerFunc(func(_ context.Context, req adapter.RemoteProcSpawnSpec) (adapter.RemoteProcStream, error) {
		spawnedEnv = make(map[string]string, len(req.Env))
		envList := make([]string, 0, len(req.Env)+1)
		envList = append(envList, "PATH="+hostPath)
		for k, v := range req.Env {
			spawnedEnv[k] = v
			envList = append(envList, k+"="+v)
		}
		cmd := exec.Command(req.Argv[0], req.Argv[1:]...)
		cmd.Dir = workDir
		cmd.Env = envList
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		stderr, err := cmd.StderrPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return &localCmdRemoteStream{
			cmd:    cmd,
			stdin:  stdin,
			stdout: stdout,
			stderr: stderr,
		}, nil
	})

	// Mirror Remote Mode B claude-code oauth environment exactly:
	// CLAUDE_CODE_OAUTH_TOKEN=yoke-placeholder, NO ANTHROPIC_API_KEY, isolated HOME,
	// ANTHROPIC_BASE_URL pointed at the local fake gateway.
	tr := &adapter.RemoteProcTransport{
		SandboxID: "sb_real_claude_oauth",
		Opener:    opener,
		Binary:    claudeBin,
		WorkDir:   ".",
		BaseEnv: map[string]string{
			"HOME":                    homeDir,
			"XDG_CONFIG_HOME":         filepath.Join(homeDir, ".config"),
			"XDG_DATA_HOME":           filepath.Join(homeDir, ".local", "share"),
			"CLAUDE_CONFIG_DIR":       filepath.Join(homeDir, ".claude"),
			"ANTHROPIC_BASE_URL":      srv.URL,
			"CLAUDE_CODE_OAUTH_TOKEN": adapter.RemotePlaceholderAPIKey,
			"IS_SANDBOX":              "1",
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
			"DISABLE_AUTOUPDATER":                      "1",
			"DISABLE_TELEMETRY":                        "1",
			"DISABLE_ERROR_REPORTING":                  "1",
			"LANG":                                     "C.UTF-8",
			"LC_ALL":                                   "C.UTF-8",
			"GIT_TERMINAL_PROMPT":                      "0",
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	if _, err := adp.StartOrWake(ctx, adapter.StartOrWakeReq{
		AgentID:   "agt_real_oauth",
		SessionID: "ses_real_oauth",
		WorkDir:   workDir,
		WakeMode:  adapter.WakeModeFresh,
		Transport: tr,
		Policy: adapter.PolicyProfile{
			Model:          "claude-sonnet-4-6",
			AuthMode:       "oauth",
			PermissionMode: "bypassPermissions",
			ReportCapBytes: 4096,
		},
	}); err != nil {
		t.Fatalf("StartOrWake(real claude oauth): %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		_ = adp.Sleep(cleanCtx, "agt_real_oauth")
	})

	outcome, err := adp.RunTask(ctx, adapter.RunTaskReq{
		AgentID:   "agt_real_oauth",
		TaskID:    "tsk_real_oauth_1",
		SessionID: "ses_real_oauth",
		Prompt:    "Reply with a short greeting.",
	}, adapter.CallbackSink{})
	if err != nil {
		t.Fatalf("RunTask(real claude oauth): %v", err)
	}
	if outcome.Status != adapter.TaskCompleted {
		t.Fatalf("outcome.Status = %q (err=%q report=%q), want %q", outcome.Status, outcome.Error, outcome.Report, adapter.TaskCompleted)
	}
	if !strings.Contains(outcome.Report, wantReply) {
		t.Fatalf("outcome.Report = %q, want substring %q", outcome.Report, wantReply)
	}

	// Verify spawned env passed through RemoteProcTransport validation cleanly.
	if spawnedEnv["CLAUDE_CODE_OAUTH_TOKEN"] != adapter.RemotePlaceholderAPIKey {
		t.Fatalf("spawned CLAUDE_CODE_OAUTH_TOKEN = %q, want %q", spawnedEnv["CLAUDE_CODE_OAUTH_TOKEN"], adapter.RemotePlaceholderAPIKey)
	}
	if v, ok := spawnedEnv["ANTHROPIC_API_KEY"]; ok {
		t.Fatalf("spawned env MUST NOT contain ANTHROPIC_API_KEY in oauth mode, got %q", v)
	}

	// Verify HTTP headers received by the fake gateway on POST /v1/messages.
	mu.Lock()
	defer mu.Unlock()
	var msgReq *capturedReq
	for i := range captured {
		if captured[i].Method == http.MethodPost && strings.HasPrefix(captured[i].Path, "/v1/messages") {
			msgReq = &captured[i]
			break
		}
	}
	if msgReq == nil {
		t.Fatalf("fake gateway received no POST /v1/messages request (captured %d requests: %+v)", len(captured), captured)
	}

	wantAuth := "Bearer " + adapter.RemotePlaceholderAPIKey
	if gotAuth := msgReq.Headers.Get("Authorization"); gotAuth != wantAuth {
		t.Fatalf("fake gateway Authorization header = %q, want exact %q", gotAuth, wantAuth)
	}
	gotBeta := msgReq.Headers.Get("anthropic-beta")
	if !strings.Contains(strings.ToLower(gotBeta), "oauth") {
		t.Fatalf("fake gateway anthropic-beta header = %q, want it to contain \"oauth\"", gotBeta)
	}
	if vals := msgReq.Headers.Values("x-api-key"); len(vals) > 0 {
		t.Fatalf("fake gateway MUST NOT receive x-api-key header in oauth mode, got %v", vals)
	}
}
