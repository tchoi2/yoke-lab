package fakedriver_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func startInProcessFakeClient(t *testing.T, cfg fakedriver.Config) (*sandboxdriver.Client, *fakedriver.Driver) {
	t.Helper()
	drv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	srv := drv.NewServer()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(context.Background(), c2sR, s2cW)
		_ = s2cW.Close()
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	t.Cleanup(func() {
		_ = cli.Close()
		<-srvDone
		_ = drv.Close()
	})
	return cli, drv
}

func TestFakeDriverProcSpawnSuspendDestroyAndCapabilityRefusal(t *testing.T) {
	ctx := context.Background()

	t.Run("capability_disabled_refuses_cleanly", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.DisableProcSpawn = true
		cli, _ := startInProcessFakeClient(t, cfg)

		hs, err := cli.Handshake(ctx)
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if hs.Capabilities.ProcSpawn {
			t.Fatal("expected ProcSpawn=false when DisableProcSpawn=true")
		}
		if _, err := cli.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: "sb-1",
			Argv:      []string{"/bin/true"},
		}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("ProcSpawn without capability: want ErrNotSupported, got %v", err)
		}
		// Raw wire call must also be rejected server-side with ErrNotSupported.
		var rawResp sandboxdriver.ProcSpawnResp
		if err := cli.Call(ctx, sandboxdriver.MethodProcSpawn, sandboxdriver.ProcSpawnReq{
			SandboxID: "sb-1",
			Argv:      []string{"/bin/true"},
		}, &rawResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("raw proc.spawn without capability: want ErrNotSupported, got %v", err)
		}
	})

	t.Run("credit_backpressure_stderr_cap_and_secret_scrub", func(t *testing.T) {
		cli, _ := startInProcessFakeClient(t, fakedriver.DefaultConfig())
		if _, err := cli.Handshake(ctx); err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		// Verify secret env vars are scrubbed from proc.spawn env.
		envProc, err := cli.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sb.SandboxID,
			Argv:      []string{"/bin/sh", "-c", "env"},
			Env: map[string]string{
				"SAFE_VAR":          "ok",
				"GITHUB_TOKEN":      "ghp_secret1234567890abcdef",
				"ANTHROPIC_API_KEY": "sk-ant-secret-999999",
			},
		})
		if err != nil {
			t.Fatalf("ProcSpawn env: %v", err)
		}
		var envBuf bytes.Buffer
		var envMu sync.Mutex
		envDone := make(chan sandboxdriver.ProcExitNotif, 1)
		unsub := cli.SubscribeProc(envProc.ProcID, func(n sandboxdriver.ProcOutputNotif) {
			if raw, derr := base64.StdEncoding.DecodeString(n.DataB64); derr == nil {
				envMu.Lock()
				envBuf.Write(raw)
				envMu.Unlock()
			}
		}, nil, func(n sandboxdriver.ProcExitNotif) { envDone <- n }, nil)
		<-envDone
		unsub()
		envText := envBuf.String()
		if !strings.Contains(envText, "SAFE_VAR=ok") {
			t.Fatalf("missing SAFE_VAR=ok in proc env: %q", envText)
		}
		for _, bad := range []string{"GITHUB_TOKEN", "ghp_secret", "ANTHROPIC_API_KEY", "sk-ant-secret"} {
			if strings.Contains(envText, bad) {
				t.Fatalf("secret %q leaked into proc.spawn env", bad)
			}
		}

		// Verify stderr cap at MaxProcStderrBytes.
		errProc, err := cli.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sb.SandboxID,
			Argv:      []string{"/bin/sh", "-c", fmt.Sprintf("head -c %d /dev/zero | tr '\\0' 'E' >&2", sandboxdriver.MaxProcStderrBytes+8192)},
		})
		if err != nil {
			t.Fatalf("ProcSpawn stderr: %v", err)
		}
		var errLen int
		var errMu sync.Mutex
		errDone := make(chan sandboxdriver.ProcExitNotif, 1)
		unsubErr := cli.SubscribeProc(errProc.ProcID, nil, func(n sandboxdriver.ProcOutputNotif) {
			if raw, derr := base64.StdEncoding.DecodeString(n.DataB64); derr == nil {
				errMu.Lock()
				errLen += len(raw)
				errMu.Unlock()
			}
		}, func(n sandboxdriver.ProcExitNotif) { errDone <- n }, nil)
		<-errDone
		unsubErr()
		if errLen != sandboxdriver.MaxProcStderrBytes {
			t.Fatalf("stderr bytes=%d, want cap %d", errLen, sandboxdriver.MaxProcStderrBytes)
		}
	})

	t.Run("suspend_and_destroy_kill_active_procs", func(t *testing.T) {
		cli, _ := startInProcessFakeClient(t, fakedriver.DefaultConfig())
		if _, err := cli.Handshake(ctx); err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}

		// Spawn proc, then suspend -> proc MUST exit cleanly.
		p1, err := cli.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sb.SandboxID,
			Argv:      []string{"/bin/sh", "-c", "sleep 30"},
		})
		if err != nil {
			t.Fatalf("ProcSpawn 1: %v", err)
		}
		p1Exit := make(chan sandboxdriver.ProcExitNotif, 1)
		unsub1 := cli.SubscribeProc(p1.ProcID, nil, nil, func(n sandboxdriver.ProcExitNotif) { p1Exit <- n }, nil)
		defer unsub1()

		if _, err := cli.SuspendSandbox(ctx, sb.SandboxID); err != nil {
			t.Fatalf("SuspendSandbox: %v", err)
		}
		select {
		case <-p1Exit:
		case <-time.After(5 * time.Second):
			t.Fatal("active proc was not killed on sandbox.suspend")
		}

		if _, err := cli.ResumeSandbox(ctx, sb.SandboxID); err != nil {
			t.Fatalf("ResumeSandbox: %v", err)
		}

		// Spawn proc after resume, then destroy -> proc MUST exit cleanly.
		p2, err := cli.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sb.SandboxID,
			Argv:      []string{"/bin/sh", "-c", "sleep 30"},
		})
		if err != nil {
			t.Fatalf("ProcSpawn 2: %v", err)
		}
		p2Exit := make(chan sandboxdriver.ProcExitNotif, 1)
		unsub2 := cli.SubscribeProc(p2.ProcID, nil, nil, func(n sandboxdriver.ProcExitNotif) { p2Exit <- n }, nil)
		defer unsub2()

		if _, err := cli.DestroySandbox(ctx, sb.SandboxID); err != nil {
			t.Fatalf("DestroySandbox: %v", err)
		}
		select {
		case <-p2Exit:
		case <-time.After(5 * time.Second):
			t.Fatal("active proc was not killed on sandbox.destroy")
		}
	})

	t.Run("write_immediate_exit_never_reports_canceled", func(t *testing.T) {
		cli, _ := startInProcessFakeClient(t, fakedriver.DefaultConfig())
		if _, err := cli.Handshake(ctx); err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		p, err := cli.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
			SandboxID: sb.SandboxID,
			Argv:      []string{"/bin/sh", "-c", "IFS= read -r l; printf '%s\\n' \"$l\"; exit 0"},
		})
		if err != nil {
			t.Fatalf("ProcSpawn: %v", err)
		}
		var outBuf bytes.Buffer
		var outMu sync.Mutex
		exitCh := make(chan sandboxdriver.ProcExitNotif, 1)
		unsub := cli.SubscribeProc(p.ProcID, func(n sandboxdriver.ProcOutputNotif) {
			if raw, derr := base64.StdEncoding.DecodeString(n.DataB64); derr == nil {
				outMu.Lock()
				outBuf.Write(raw)
				outMu.Unlock()
			}
		}, nil, func(n sandboxdriver.ProcExitNotif) { exitCh <- n }, nil)
		defer unsub()

		wResp, err := cli.ProcWrite(ctx, sandboxdriver.ProcWriteReq{
			SandboxID: sb.SandboxID,
			ProcID:    p.ProcID,
			DataB64:   base64.StdEncoding.EncodeToString([]byte("final-line\n")),
		})
		if err != nil || wResp.BytesWritten != len("final-line\n") {
			t.Fatalf("ProcWrite before immediate exit: resp=%+v err=%v", wResp, err)
		}
		select {
		case ex := <-exitCh:
			if ex.ExitCode != 0 {
				t.Fatalf("exit_code=%d, want 0", ex.ExitCode)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for proc.exit")
		}
		outMu.Lock()
		got := strings.TrimSpace(outBuf.String())
		outMu.Unlock()
		if got != "final-line" {
			t.Fatalf("stdout=%q, want final-line", got)
		}
	})
}
