package executor_test

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tchoi2/tawl/internal/executor"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

func buildFakeDriverBin(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "tawl-fake-sandbox-driver")
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/tawl-fake-sandbox-driver")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver binary: %v\n%s", err, string(out))
	}
	return bin
}

func TestRemoteExecutorFullC2SurfaceAndHeadTailCapping(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	bin := buildFakeDriverBin(t)
	cli, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
		Command:                       bin,
		KeepaliveInterval:             80 * time.Millisecond,
		AllowShortKeepaliveForTesting: true,
	})
	if err != nil {
		t.Fatalf("StartClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() { _, _ = cli.DestroySandbox(context.Background(), sb.SandboxID) })

	ex, err := executor.NewRemoteExecutor(cli, sb.SandboxID)
	if err != nil {
		t.Fatalf("NewRemoteExecutor: %v", err)
	}

	// Write -> Read -> Edit
	if _, err := ex.Write(ctx, executor.WriteReq{
		Path:       "src/hello.txt",
		Data:       []byte("line1\nline2\nline3\n"),
		Mode:       0o644,
		CreateDirs: true,
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	rr, err := ex.Read(ctx, executor.ReadReq{Path: "src/hello.txt", Offset: 6, Limit: 5})
	if err != nil || string(rr.Data) != "line2" || !rr.Truncated {
		t.Fatalf("Read slice: resp=%+v err=%v", rr, err)
	}
	er, err := ex.Edit(ctx, executor.EditReq{
		Path:  "src/hello.txt",
		Edits: []executor.EditOp{{OldText: "line2", NewText: "LINE_TWO"}},
	})
	if err != nil || er.Replacements != 1 {
		t.Fatalf("Edit: resp=%+v err=%v", er, err)
	}

	// Exec with 25% head / 75% tail output capping and spill file
	bigCmd := `printf 'HEAD_MARKER_START_'; head -c 4096 /dev/zero | tr '\0' 'X'; printf '_TAIL_MARKER_END'`
	execResp, err := ex.Exec(ctx, executor.ExecReq{
		Argv:           []string{"/bin/sh", "-c", bigCmd},
		MaxOutputBytes: 512,
		SpillID:        "remote-exec-test-" + sb.SandboxID,
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if execResp.SpillPath != "" {
		t.Cleanup(func() { _ = os.Remove(execResp.SpillPath) })
	}
	if !execResp.Truncated || len(execResp.Stdout) > 512 {
		t.Fatalf("expected 512-byte bounded output, truncated=%v len=%d", execResp.Truncated, len(execResp.Stdout))
	}
	if !strings.HasPrefix(execResp.Stdout, "HEAD_MARKER_START_") {
		t.Fatalf("25%% head missing from bounded stdout: %q", execResp.Stdout)
	}
	if !strings.HasSuffix(execResp.Stdout, "_TAIL_MARKER_END") {
		t.Fatalf("75%% tail missing from bounded stdout: %q", execResp.Stdout)
	}

	// Upload -> Download
	upPayload := []byte("remote-upload-bytes")
	upResp, err := ex.Upload(ctx, executor.UploadReq{
		DestPath: "assets/file.bin",
		Data:     upPayload,
		Mode:     0o644,
	})
	if err != nil || upResp.BytesWritten != int64(len(upPayload)) {
		t.Fatalf("Upload: resp=%+v err=%v", upResp, err)
	}
	dlResp, err := ex.Download(ctx, executor.DownloadReq{Paths: []string{"assets/file.bin"}})
	if err != nil || len(dlResp.Entries) != 1 || string(dlResp.Entries[0].Data) != string(upPayload) {
		t.Fatalf("Download: resp=%+v err=%v", dlResp, err)
	}

	// PTYAttach with keepalives firing across an active PTY stream
	kaBefore := cli.KeepaliveCount()
	ptyStream, err := ex.PTYAttach(ctx, executor.PTYAttachReq{
		Argv: []string{"/bin/sh"},
		Cols: 90,
		Rows: 30,
	})
	if err != nil {
		t.Fatalf("PTYAttach: %v", err)
	}
	defer func() { _ = ptyStream.Close() }()

	if err := ptyStream.Resize(ctx, 120, 40); err != nil {
		t.Fatalf("PTY Resize: %v", err)
	}
	if _, err := ptyStream.Write([]byte("sleep 0.3 && echo REMOTE_PTY_ALIVE && exit 0\n")); err != nil {
		t.Fatalf("PTY Write: %v", err)
	}
	outBytes, err := io.ReadAll(ptyStream)
	if err != nil {
		t.Fatalf("PTY ReadAll: %v", err)
	}
	if !strings.Contains(string(outBytes), "REMOTE_PTY_ALIVE") {
		t.Fatalf("PTY output missing marker: %q", string(outBytes))
	}
	code, err := ptyStream.Wait(ctx)
	if err != nil || code != 0 {
		t.Fatalf("PTY Wait: code=%d err=%v", code, err)
	}
	if kaAfter := cli.KeepaliveCount(); kaAfter <= kaBefore {
		t.Fatalf("expected keepalives to fire during active PTY stream (before=%d after=%d)", kaBefore, kaAfter)
	}
}

func TestRemoteExecutorSIGKILLDriverFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	bin := buildFakeDriverBin(t)
	cli, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
		Command:          bin,
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("StartClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	ex, err := executor.NewRemoteExecutor(cli, sb.SandboxID)
	if err != nil {
		t.Fatalf("NewRemoteExecutor: %v", err)
	}

	ptyStream, err := ex.PTYAttach(ctx, executor.PTYAttachReq{Argv: []string{"/bin/sh"}})
	if err != nil {
		t.Fatalf("PTYAttach: %v", err)
	}
	defer func() { _ = ptyStream.Close() }()

	// Kill driver subprocess abruptly via SIGKILL.
	pid := cli.PID()
	if pid <= 0 {
		t.Fatalf("expected positive driver PID")
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL driver pid %d: %v", pid, err)
	}

	// Active PTY Wait/Read MUST fail closed with ErrDriverLost.
	if _, err := ptyStream.Wait(ctx); !errors.Is(err, executor.ErrDriverLost) {
		t.Fatalf("PTY Wait after SIGKILL: want ErrDriverLost, got %v", err)
	}
	buf := make([]byte, 64)
	if _, err := ptyStream.Read(buf); !errors.Is(err, executor.ErrDriverLost) {
		t.Fatalf("PTY Read after SIGKILL: want ErrDriverLost, got %v", err)
	}

	// Subsequent C2 calls MUST fail closed with ErrDriverLost.
	if _, err := ex.Exec(ctx, executor.ExecReq{Argv: []string{"/bin/sh", "-c", "echo hi"}}); !errors.Is(err, executor.ErrDriverLost) {
		t.Fatalf("Exec after SIGKILL: want ErrDriverLost, got %v", err)
	}
	if _, err := ex.Read(ctx, executor.ReadReq{Path: "any"}); !errors.Is(err, executor.ErrDriverLost) {
		t.Fatalf("Read after SIGKILL: want ErrDriverLost, got %v", err)
	}
}

func TestRemoteExecutorSetsGitTerminalPromptZero(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	bin := buildFakeDriverBin(t)
	cli, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
		Command:          bin,
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("StartClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	ex, err := executor.NewRemoteExecutor(cli, sb.SandboxID)
	if err != nil {
		t.Fatalf("NewRemoteExecutor: %v", err)
	}

	callerEnv := map[string]string{"TAWL_BENIGN": "1"}
	execResp, err := ex.Exec(ctx, executor.ExecReq{
		Argv: []string{"/bin/sh", "-c", "env"},
		Env:  callerEnv,
	})
	if err != nil || execResp.ExitCode != 0 {
		t.Fatalf("Exec env: resp=%+v err=%v", execResp, err)
	}
	if _, mutated := callerEnv["GIT_TERMINAL_PROMPT"]; mutated {
		t.Fatalf("Exec must not mutate caller Env map: %v", callerEnv)
	}
	if !strings.Contains(execResp.Stdout, "GIT_TERMINAL_PROMPT=0") {
		t.Fatalf("expected GIT_TERMINAL_PROMPT=0 in RemoteExecutor.Exec env, got:\n%s", execResp.Stdout)
	}
	if strings.Contains(execResp.Stdout, "credential.helper") {
		t.Fatalf("must not set any git credential helper in sandbox env, got:\n%s", execResp.Stdout)
	}

	ptyStream, err := ex.PTYAttach(ctx, executor.PTYAttachReq{
		Argv: []string{"/bin/sh", "-c", "echo GTP=$GIT_TERMINAL_PROMPT; exit 0"},
		Env:  callerEnv,
	})
	if err != nil {
		t.Fatalf("PTYAttach: %v", err)
	}
	defer func() { _ = ptyStream.Close() }()
	outBytes, _ := io.ReadAll(ptyStream)
	if !strings.Contains(string(outBytes), "GTP=0") {
		t.Fatalf("expected GIT_TERMINAL_PROMPT=0 in RemoteExecutor.PTYAttach env, got %q", string(outBytes))
	}
}

func TestRemoteExecutor_WithGatewayCAPathInjectsGitSSLCAInfo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	bin := buildFakeDriverBin(t)
	cli, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
		Command:          bin,
		Args:             []string{"--isolation", "I3"},
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatalf("StartClient: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	const caPath = "/run/tawl-test/gateway-ca-bundle.crt"

	t.Run("injects_when_gateway_ca_path_set", func(t *testing.T) {
		ex, err := executor.NewRemoteExecutor(cli, sb.SandboxID, executor.WithGatewayCAPath(caPath))
		if err != nil {
			t.Fatalf("NewRemoteExecutor: %v", err)
		}
		callerEnv := map[string]string{"TAWL_BENIGN": "1"}
		execResp, err := ex.Exec(ctx, executor.ExecReq{
			Argv: []string{"/bin/sh", "-c", "printf 'CA=%s\n' \"$GIT_SSL_CAINFO\""},
			Env:  callerEnv,
		})
		if err != nil || execResp.ExitCode != 0 {
			t.Fatalf("Exec: resp=%+v err=%v", execResp, err)
		}
		if _, mutated := callerEnv["GIT_SSL_CAINFO"]; mutated {
			t.Fatalf("Exec must not mutate caller Env map: %v", callerEnv)
		}
		if strings.TrimSpace(execResp.Stdout) != "CA="+caPath {
			t.Fatalf("expected GIT_SSL_CAINFO=%q in RemoteExecutor.Exec, got %q", caPath, execResp.Stdout)
		}

		// Caller-supplied GIT_SSL_CAINFO takes precedence over default.
		const overrideCA = "/run/tawl-test/caller-override-ca.pem"
		ovResp, err := ex.Exec(ctx, executor.ExecReq{
			Argv: []string{"/bin/sh", "-c", "printf 'CA=%s\n' \"$GIT_SSL_CAINFO\""},
			Env:  map[string]string{"GIT_SSL_CAINFO": overrideCA},
		})
		if err != nil || ovResp.ExitCode != 0 {
			t.Fatalf("Exec override: resp=%+v err=%v", ovResp, err)
		}
		if strings.TrimSpace(ovResp.Stdout) != "CA="+overrideCA {
			t.Fatalf("expected caller override GIT_SSL_CAINFO=%q, got %q", overrideCA, ovResp.Stdout)
		}

		ptyStream, err := ex.PTYAttach(ctx, executor.PTYAttachReq{
			Argv: []string{"/bin/sh", "-c", "echo PTY_CA=$GIT_SSL_CAINFO; exit 0"},
			Env:  callerEnv,
		})
		if err != nil {
			t.Fatalf("PTYAttach: %v", err)
		}
		defer func() { _ = ptyStream.Close() }()
		outBytes, _ := io.ReadAll(ptyStream)
		if !strings.Contains(string(outBytes), "PTY_CA="+caPath) {
			t.Fatalf("expected GIT_SSL_CAINFO=%q in RemoteExecutor.PTYAttach, got %q", caPath, string(outBytes))
		}
	})

	t.Run("omits_when_gateway_ca_path_empty", func(t *testing.T) {
		ex, err := executor.NewRemoteExecutor(cli, sb.SandboxID, executor.WithGatewayCAPath(""))
		if err != nil {
			t.Fatalf("NewRemoteExecutor: %v", err)
		}
		execResp, err := ex.Exec(ctx, executor.ExecReq{
			Argv: []string{"/bin/sh", "-c", "printf 'CA=%s\n' \"$GIT_SSL_CAINFO\""},
		})
		if err != nil || execResp.ExitCode != 0 {
			t.Fatalf("Exec: resp=%+v err=%v", execResp, err)
		}
		if strings.TrimSpace(execResp.Stdout) != "CA=" {
			t.Fatalf("expected empty GIT_SSL_CAINFO when GatewayCAPath is empty, got %q", execResp.Stdout)
		}
		ptyStream, err := ex.PTYAttach(ctx, executor.PTYAttachReq{
			Argv: []string{"/bin/sh", "-c", "echo PTY_CA=$GIT_SSL_CAINFO; exit 0"},
		})
		if err != nil {
			t.Fatalf("PTYAttach: %v", err)
		}
		defer func() { _ = ptyStream.Close() }()
		outBytes, _ := io.ReadAll(ptyStream)
		if strings.Contains(string(outBytes), caPath) || !strings.Contains(string(outBytes), "PTY_CA=") {
			t.Fatalf("expected empty GIT_SSL_CAINFO in PTYAttach when GatewayCAPath is empty, got %q", string(outBytes))
		}
	})
}
