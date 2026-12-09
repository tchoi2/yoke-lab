package fakedriver_test

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/tawl/pkg/sandboxdriver"
	"github.com/tchoi2/tawl/pkg/sandboxdriver/fakedriver"
)

func startInProcessFake(t *testing.T, cfg fakedriver.Config) *sandboxdriver.Client {
	t.Helper()
	drv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	srv := drv.NewServer()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, c2sR, s2cW)
		_ = s2cW.Close()
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		cancel()
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cli.Close()
		<-done
	})
	return cli
}

func TestFakeDriverSymlinkEscapeAndUnsupportedSuspendAndGitBundleDownload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg := fakedriver.DefaultConfig()
	cfg.SupportSuspendResume = false
	cli := startInProcessFake(t, cfg)

	hs, err := cli.Handshake(ctx)
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if hs.Capabilities.SuspendResume {
		t.Fatalf("expected SuspendResume=false")
	}

	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	if _, err := cli.SuspendSandbox(ctx, sb.SandboxID); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("SuspendSandbox: want ErrNotSupported, got %v", err)
	}
	if _, err := cli.ResumeSandbox(ctx, sb.SandboxID); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("ResumeSandbox: want ErrNotSupported, got %v", err)
	}

	// Create an escaping symlink via exec.run, then verify fs.read/fs.write/fs.upload refuse it.
	if resp, err := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"/bin/sh", "-c", "ln -s /etc/passwd escape_link"},
	}); err != nil || resp.ExitCode != 0 {
		t.Fatalf("create symlink: resp=%+v err=%v", resp, err)
	}

	if _, err := cli.FSRead(ctx, sandboxdriver.FSReadReq{SandboxID: sb.SandboxID, Path: "escape_link"}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("FSRead through escaping symlink: want ErrPathViolation, got %v", err)
	}
	if _, err := cli.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID: sb.SandboxID,
		Path:      "escape_link",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("nope")),
	}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("FSWrite through symlink: want ErrPathViolation, got %v", err)
	}
	if _, err := cli.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: sb.SandboxID,
		DestPath:  "escape_link",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("nope")),
	}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("FSUpload through symlink: want ErrPathViolation, got %v", err)
	}

	// Initialize a small git repo inside the sandbox and verify AsGitBundle download.
	initCmd := `rm -f escape_link && git init -q && printf 'hello\n' > hello.txt && git add hello.txt && git -c user.name=test -c user.email=test@example.com commit -q -m init`
	if resp, err := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"/bin/sh", "-c", initCmd},
	}); err != nil || resp.ExitCode != 0 {
		t.Fatalf("git init in sandbox: resp=%+v err=%v", resp, err)
	}

	dl, err := cli.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:   sb.SandboxID,
		AsGitBundle: true,
		BaseRef:     "HEAD",
	})
	if err != nil {
		t.Fatalf("FSDownload(AsGitBundle): %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(dl.DataB64)
	if err != nil || !strings.HasPrefix(string(raw), "# v2 git bundle") && !strings.HasPrefix(string(raw), "# v3 git bundle") {
		t.Fatalf("unexpected git bundle header: err=%v prefix=%q", err, string(raw[:min(32, len(raw))]))
	}
	if dl.SHA256 == "" {
		t.Fatalf("expected non-empty SHA256 on git bundle download")
	}
}
