package yokedriver

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	sandboxv1 "github.com/scaleapi/agent-resource-plane/packages/sandboxd-client-go/gen/sandbox/v1"
	"github.com/tchoi2/yoke/drivers/arp/internal/testfake"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

type recordProcNotifier struct {
	mu       sync.Mutex
	stdout   []sandboxdriver.ProcOutputNotif
	stderr   []sandboxdriver.ProcOutputNotif
	exits    []sandboxdriver.ProcExitNotif
	exitCh   chan sandboxdriver.ProcExitNotif
	stdoutCh chan struct{}
}

func newRecordProcNotifier() *recordProcNotifier {
	return &recordProcNotifier{
		exitCh:   make(chan sandboxdriver.ProcExitNotif, 16),
		stdoutCh: make(chan struct{}, 64),
	}
}

func (n *recordProcNotifier) NotifyProcStdout(p sandboxdriver.ProcOutputNotif) error {
	n.mu.Lock()
	n.stdout = append(n.stdout, p)
	n.mu.Unlock()
	select {
	case n.stdoutCh <- struct{}{}:
	default:
	}
	return nil
}

func (n *recordProcNotifier) NotifyProcStderr(p sandboxdriver.ProcOutputNotif) error {
	n.mu.Lock()
	n.stderr = append(n.stderr, p)
	n.mu.Unlock()
	return nil
}

func (n *recordProcNotifier) NotifyProcExit(p sandboxdriver.ProcExitNotif) error {
	n.mu.Lock()
	n.exits = append(n.exits, p)
	n.mu.Unlock()
	select {
	case n.exitCh <- p:
	default:
	}
	return nil
}

func (n *recordProcNotifier) stdoutBytes() []byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	var buf bytes.Buffer
	for _, p := range n.stdout {
		if raw, err := base64.StdEncoding.DecodeString(p.DataB64); err == nil {
			buf.Write(raw)
		}
	}
	return buf.Bytes()
}

func (n *recordProcNotifier) stderrBytes() []byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	var buf bytes.Buffer
	for _, p := range n.stderr {
		if raw, err := base64.StdEncoding.DecodeString(p.DataB64); err == nil {
			buf.Write(raw)
		}
	}
	return buf.Bytes()
}

func TestARPDriverProcSpawnBinaryCreditsAndCleanup(t *testing.T) {
	dp := testfake.NewFakeSandboxd(t)
	cp := testfake.NewFakeCP(t, dp.URL())
	drv := newTestDriver(t, cp, nil)

	ctx := context.Background()
	hs, err := drv.Handshake(ctx, sandboxdriver.HandshakeReq{ProtocolVersion: sandboxdriver.ProtocolVersion})
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if !hs.Capabilities.ProcSpawn {
		t.Fatal("expected ARPDriver to advertise capabilities.proc_spawn=true")
	}

	created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	sbID := created.SandboxID

	t.Run("binary_stdio_close_stdin_and_exit", func(t *testing.T) {
		nfy := newRecordProcNotifier()
		spawned, err := drv.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sbID,
			Argv:      []string{"/bin/sh", "-c", "cat"},
		}, nfy)
		if err != nil {
			t.Fatalf("ProcSpawn: %v", err)
		}
		payload := []byte{0x00, 0x01, 0x02, 0x7f, 0x80, 0xfe, 0xff, '\r', '\n', 'Z', 0x00}
		if resp, err := drv.ProcWrite(ctx, sandboxdriver.ProcWriteReq{
			SandboxID: sbID,
			ProcID:    spawned.ProcID,
			DataB64:   base64.StdEncoding.EncodeToString(payload),
		}); err != nil || resp.BytesWritten != len(payload) {
			t.Fatalf("ProcWrite: resp=%+v err=%v", resp, err)
		}
		if _, err := drv.ProcCloseStdin(ctx, sandboxdriver.ProcCloseStdinReq{
			SandboxID: sbID,
			ProcID:    spawned.ProcID,
		}); err != nil {
			t.Fatalf("ProcCloseStdin: %v", err)
		}
		select {
		case ex := <-nfy.exitCh:
			if ex.ExitCode != 0 {
				t.Fatalf("exit_code=%d, want 0 (err=%q)", ex.ExitCode, ex.Error)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for proc.exit")
		}
		got := nfy.stdoutBytes()
		if !bytes.Equal(got, payload) {
			t.Fatalf("stdout binary mismatch: got %x, want %x", got, payload)
		}
	})

	t.Run("stderr_separation_and_cap", func(t *testing.T) {
		nfy := newRecordProcNotifier()
		_, err := drv.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sbID,
			Argv:      []string{"/bin/sh", "-c", fmt.Sprintf("printf 'hello'; head -c %d /dev/zero | tr '\\0' 'E' >&2; exit 7", sandboxdriver.MaxProcStderrBytes+4096)},
		}, nfy)
		if err != nil {
			t.Fatalf("ProcSpawn: %v", err)
		}
		select {
		case ex := <-nfy.exitCh:
			if ex.ExitCode != 7 {
				t.Fatalf("exit_code=%d, want 7", ex.ExitCode)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for proc.exit")
		}
		if got := string(nfy.stdoutBytes()); got != "hello" {
			t.Fatalf("stdout=%q, want hello", got)
		}
		if gotErr := len(nfy.stderrBytes()); gotErr != sandboxdriver.MaxProcStderrBytes {
			t.Fatalf("stderr len=%d, want cap %d", gotErr, sandboxdriver.MaxProcStderrBytes)
		}
	})

	t.Run("env_scrubbing_and_git_terminal_prompt", func(t *testing.T) {
		nfy := newRecordProcNotifier()
		_, err := drv.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sbID,
			Argv:      []string{"/bin/sh", "-c", "env"},
			Env: map[string]string{
				"SAFE_PROC_VAR":     "present",
				"ANTHROPIC_API_KEY": "sk-ant-secret-999",
				"SANDBOX_BASE_URL":  "https://forbidden.invalid",
			},
		}, nfy)
		if err != nil {
			t.Fatalf("ProcSpawn env: %v", err)
		}
		select {
		case ex := <-nfy.exitCh:
			if ex.ExitCode != 0 {
				t.Fatalf("exit_code=%d, want 0", ex.ExitCode)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for env proc.exit")
		}
		envText := string(nfy.stdoutBytes())
		if !strings.Contains(envText, "SAFE_PROC_VAR=present") {
			t.Fatalf("expected SAFE_PROC_VAR=present in env, got %q", envText)
		}
		if !strings.Contains(envText, "GIT_TERMINAL_PROMPT=0") {
			t.Fatalf("expected GIT_TERMINAL_PROMPT=0 in env, got %q", envText)
		}
		for _, forbidden := range []string{"ANTHROPIC_API_KEY", "sk-ant-secret", "SANDBOX_BASE_URL", "forbidden.invalid"} {
			if strings.Contains(envText, forbidden) {
				t.Fatalf("forbidden secret/host key %q leaked into proc.spawn env", forbidden)
			}
		}
	})

	t.Run("credit_window_backpressure", func(t *testing.T) {
		const totalBytes = 4096
		const initCredits = 512
		nfy := newRecordProcNotifier()
		spawned, err := drv.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID:      sbID,
			Argv:           []string{"/bin/sh", "-c", fmt.Sprintf("head -c %d /dev/zero | tr '\\0' 'A'", totalBytes)},
			InitialCredits: initCredits,
		}, nfy)
		if err != nil {
			t.Fatalf("ProcSpawn: %v", err)
		}
		time.Sleep(150 * time.Millisecond)
		if got := len(nfy.stdoutBytes()); got != initCredits {
			t.Fatalf("before credit grant: stdout=%d bytes, want exact initial_credits=%d", got, initCredits)
		}
		select {
		case ex := <-nfy.exitCh:
			t.Fatalf("proc exited prematurely while credit-paused: %+v", ex)
		default:
		}
		if _, err := drv.ProcCredit(ctx, sandboxdriver.ProcCreditReq{
			SandboxID: sbID,
			ProcID:    spawned.ProcID,
			Bytes:     totalBytes * 2,
		}); err != nil {
			t.Fatalf("ProcCredit: %v", err)
		}
		select {
		case ex := <-nfy.exitCh:
			if ex.ExitCode != 0 {
				t.Fatalf("exit_code=%d, want 0", ex.ExitCode)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for credit proc.exit")
		}
		if got := len(nfy.stdoutBytes()); got != totalBytes {
			t.Fatalf("after credit grant: stdout=%d bytes, want %d", got, totalBytes)
		}
	})

	t.Run("sigint_preserves_stdout_forwarding", func(t *testing.T) {
		nfy := newRecordProcNotifier()
		spawned, err := drv.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sbID,
			Argv:      []string{"/bin/sh", "-c", "trap 'echo GOT_INT' INT; echo READY; while :; do if IFS= read -r l; then echo ECHO:$l; [ \"$l\" = done ] && exit 0; fi; done"},
		}, nfy)
		if err != nil {
			t.Fatalf("ProcSpawn sigint: %v", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(string(nfy.stdoutBytes()), "READY") && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if _, err := drv.ProcKill(ctx, sandboxdriver.ProcKillReq{
			SandboxID: sbID,
			ProcID:    spawned.ProcID,
			Signal:    "SIGINT",
		}); err != nil {
			t.Fatalf("ProcKill SIGINT: %v", err)
		}
		time.Sleep(150 * time.Millisecond)
		if _, err := drv.ProcWrite(ctx, sandboxdriver.ProcWriteReq{
			SandboxID: sbID,
			ProcID:    spawned.ProcID,
			DataB64:   base64.StdEncoding.EncodeToString([]byte("done\n")),
		}); err != nil {
			t.Fatalf("ProcWrite after SIGINT: %v", err)
		}
		select {
		case ex := <-nfy.exitCh:
			if ex.ExitCode != 0 {
				t.Fatalf("exit_code=%d, want 0", ex.ExitCode)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for proc after SIGINT; stdout=%q", string(nfy.stdoutBytes()))
		}
		out := string(nfy.stdoutBytes())
		if !strings.Contains(out, "ECHO:done") {
			t.Fatalf("stdout after SIGINT was dropped: got %q", out)
		}
	})

	t.Run("write_immediate_exit_never_reports_canceled", func(t *testing.T) {
		nfy := newRecordProcNotifier()
		spawned, err := drv.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sbID,
			Argv:      []string{"/bin/sh", "-c", "IFS= read -r l; printf '%s\\n' \"$l\"; exit 0"},
		}, nfy)
		if err != nil {
			t.Fatalf("ProcSpawn immediate-exit: %v", err)
		}
		wResp, err := drv.ProcWrite(ctx, sandboxdriver.ProcWriteReq{
			SandboxID: sbID,
			ProcID:    spawned.ProcID,
			DataB64:   base64.StdEncoding.EncodeToString([]byte("final-line\n")),
		})
		if err != nil {
			t.Fatalf("ProcWrite before immediate exit failed (R2-B1): %v", err)
		}
		if wResp.BytesWritten != len("final-line\n") {
			t.Fatalf("BytesWritten=%d, want %d", wResp.BytesWritten, len("final-line\n"))
		}
		select {
		case ex := <-nfy.exitCh:
			if ex.ExitCode != 0 {
				t.Fatalf("exit_code=%d, want 0", ex.ExitCode)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for immediate-exit proc.exit")
		}
		if got := strings.TrimSpace(string(nfy.stdoutBytes())); got != "final-line" {
			t.Fatalf("stdout=%q, want final-line", got)
		}
	})

	t.Run("proc_kill_signal_terminates_process", func(t *testing.T) {
		nfy := newRecordProcNotifier()
		spawned, err := drv.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sbID,
			Argv:      []string{"/bin/sh", "-c", "sleep 30"},
		}, nfy)
		if err != nil {
			t.Fatalf("ProcSpawn sleep: %v", err)
		}
		if _, err := drv.ProcKill(ctx, sandboxdriver.ProcKillReq{
			SandboxID: sbID,
			ProcID:    spawned.ProcID,
			Signal:    "SIGKILL",
		}); err != nil {
			t.Fatalf("ProcKill: %v", err)
		}
		select {
		case <-nfy.exitCh:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for killed proc.exit")
		}
	})

	t.Run("destroy_kills_active_procs", func(t *testing.T) {
		nfy := newRecordProcNotifier()
		_, err := drv.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sbID,
			Argv:      []string{"/bin/sh", "-c", "sleep 30"},
		}, nfy)
		if err != nil {
			t.Fatalf("ProcSpawn sleep: %v", err)
		}
		if _, err := drv.DestroySandbox(ctx, sandboxdriver.DestroySandboxReq{SandboxID: sbID}); err != nil {
			t.Fatalf("DestroySandbox: %v", err)
		}
		select {
		case <-nfy.exitCh:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for active proc to exit on sandbox destroy")
		}
	})
}

func TestARPDriverProcSpawnPreStartBufferCapAndStartTimeout(t *testing.T) {
	ctx := context.Background()

	t.Run("pre_start_output_capped_fail_closed", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		// Inject hostile sandboxd flooding DataEvents BEFORE StartEvent.
		dp.SetStartHook(func(_ context.Context, _ *connect.Request[sandboxv1.StartRequest], stream *connect.ServerStream[sandboxv1.ProcessEvent]) error {
			chunk := bytes.Repeat([]byte("A"), 32*1024)
			for i := 0; i < 64; i++ {
				if err := stream.Send(&sandboxv1.ProcessEvent{
					Event: &sandboxv1.ProcessEvent_Data{
						Data: &sandboxv1.DataEvent{Source: sandboxv1.DataEvent_STDOUT, Data: chunk},
					},
				}); err != nil {
					return err
				}
			}
			return nil
		})

		_, err = drv.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID:      created.SandboxID,
			Argv:           []string{"/bin/true"},
			InitialCredits: 4096,
		}, newRecordProcNotifier())
		if !errors.Is(err, sandboxdriver.ErrLimitExceeded) {
			t.Fatalf("expected ErrLimitExceeded on unbounded pre-start output, got %v", err)
		}
	})

	t.Run("hung_start_event_times_out_cleanly", func(t *testing.T) {
		dp := testfake.NewFakeSandboxd(t)
		cp := testfake.NewFakeCP(t, dp.URL())
		drv := newTestDriver(t, cp, nil)

		created, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		dp.SetStartHook(func(sCtx context.Context, _ *connect.Request[sandboxv1.StartRequest], _ *connect.ServerStream[sandboxv1.ProcessEvent]) error {
			<-sCtx.Done()
			return sCtx.Err()
		})

		testProcStartTimeoutOverride.Store(int64(200 * time.Millisecond))
		t.Cleanup(func() { testProcStartTimeoutOverride.Store(0) })

		start := time.Now()
		_, err = drv.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: created.SandboxID,
			Argv:      []string{"/bin/true"},
		}, newRecordProcNotifier())
		if !errors.Is(err, sandboxdriver.ErrTimeout) {
			t.Fatalf("expected ErrTimeout on hung StartEvent, got %v", err)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("hung StartEvent took too long to time out: %v", elapsed)
		}
	})
}
