package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
)

type stubSandboxProvider struct{}

func (stubSandboxProvider) Name() string           { return "stub" }
func (stubSandboxProvider) IsolationLevel() string { return "I2" }
func (stubSandboxProvider) Prerequisites(context.Context) sandbox.PrereqReport {
	return sandbox.PrereqReport{Supported: true}
}
func (stubSandboxProvider) Launch(context.Context, sandbox.LaunchSpec, []string) (sandbox.Handle, error) {
	return nil, errors.New("not implemented in stub")
}

func TestBwrapExecutorFileOpsAndConfinement(t *testing.T) {
	root := t.TempDir()
	workDir := filepath.Join(root, "work")
	outsideFile := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	ex, err := NewBwrapExecutor(BwrapExecutorConfig{
		Provider: stubSandboxProvider{},
		WorkDir:  workDir,
		HomeDir:  filepath.Join(root, "home"),
	})
	if err != nil {
		t.Fatalf("NewBwrapExecutor: %v", err)
	}

	ctx := context.Background()

	// Write + Read + Edit round-trip.
	if _, err := ex.Write(ctx, executor.WriteReq{
		Path:       "repo/hello.txt",
		Data:       []byte("hello world\n"),
		CreateDirs: true,
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}

	rd, err := ex.Read(ctx, executor.ReadReq{Path: "repo/hello.txt", Limit: 5})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(rd.Data) != "hello" || !rd.Truncated || rd.Size != 12 {
		t.Fatalf("unexpected ReadResp: %+v", rd)
	}

	ed, err := ex.Edit(ctx, executor.EditReq{
		Path:  "repo/hello.txt",
		Edits: []executor.EditOp{{OldText: "world", NewText: "yoke"}},
	})
	if err != nil || ed.Replacements != 1 {
		t.Fatalf("Edit: resp=%+v err=%v", ed, err)
	}

	rd2, err := ex.Read(ctx, executor.ReadReq{Path: "repo/hello.txt"})
	if err != nil || string(rd2.Data) != "hello yoke\n" {
		t.Fatalf("post-edit Read: data=%q err=%v", string(rd2.Data), err)
	}

	// Upload + Download.
	if _, err := ex.Upload(ctx, executor.UploadReq{
		DestPath: ".bench-lock.txt",
		Data:     []byte("pytest==7.4.0\n"),
	}); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	dl, err := ex.Download(ctx, executor.DownloadReq{Paths: []string{"repo"}})
	if err != nil || len(dl.Entries) == 0 {
		t.Fatalf("Download: entries=%d err=%v", len(dl.Entries), err)
	}

	// PTYAttach must fail closed with ErrNotSupported.
	if _, err := ex.PTYAttach(ctx, executor.PTYAttachReq{}); !errors.Is(err, executor.ErrNotSupported) {
		t.Fatalf("PTYAttach err = %v, want ErrNotSupported", err)
	}

	// Path traversal and absolute path must return ErrPathViolation.
	for _, bad := range []string{"/etc/passwd", "../secret.txt", "repo/../../secret.txt"} {
		if _, err := ex.Read(ctx, executor.ReadReq{Path: bad}); !errors.Is(err, executor.ErrPathViolation) {
			t.Fatalf("Read(%q) err = %v, want ErrPathViolation", bad, err)
		}
	}

	// Symlink escape inside workspace must return ErrPathViolation.
	linkPath := filepath.Join(workDir, "escape-link")
	if err := os.Symlink(outsideFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ex.Read(ctx, executor.ReadReq{Path: "escape-link"}); !errors.Is(err, executor.ErrPathViolation) {
		t.Fatalf("Read(symlink escape) err = %v, want ErrPathViolation", err)
	}
}

func TestFakeModelServerThroughGatewayBroker(t *testing.T) {
	fm, err := StartFakeModelServer()
	if err != nil {
		t.Fatalf("StartFakeModelServer: %v", err)
	}
	defer func() { _ = fm.Close() }()

	// Direct call to FakeModelServer with placeholder (bypassing gateway) MUST get 401.
	req, _ := http.NewRequest(http.MethodPost, fm.URL()+"/v1/messages", strings.NewReader(`{"fixture":"stream-8k-20ms"}`))
	req.Header.Set("X-Api-Key", fm.Placeholder())
	directResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("direct request: %v", err)
	}
	_ = directResp.Body.Close()
	if directResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("direct request with placeholder status = %d, want 401", directResp.StatusCode)
	}
	if fm.AuthFailCount() != 1 {
		t.Fatalf("AuthFailCount = %d, want 1", fm.AuthFailCount())
	}

	// Route through real EgressBroker gateway using the in-sandbox Python probe over UDS.
	sockDir := filepath.Join(t.TempDir(), "gw")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "gateway.sock")
	gw, err := StartGatewayBroker(sockPath, fm)
	if err != nil {
		t.Fatalf("StartGatewayBroker: %v", err)
	}
	defer func() { _ = gw.Close() }()

	argv := BuildModelProbeArgv(
		"unix",
		gw.SocketPath(),
		fmt.Sprintf("%s:%d", broker.DefaultVirtualHost, broker.DefaultBridgePort),
		fm.Placeholder(),
		"stream-16k-40ms",
	)
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("python probe failed: %v\noutput: %s", err, string(out))
	}

	var pr ModelProbeResult
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &pr); err != nil {
		t.Fatalf("unmarshal probe JSON %q: %v", string(out), err)
	}
	if pr.Status != http.StatusOK {
		t.Fatalf("probe status = %d, want 200", pr.Status)
	}
	if pr.Bytes != 16*1024 {
		t.Fatalf("probe bytes = %d, want %d", pr.Bytes, 16*1024)
	}
	if pr.LeakedCredential {
		t.Fatalf("credential reflection detected in gateway response")
	}
	if fm.AuthOKCount() != 1 {
		t.Fatalf("AuthOKCount = %d, want 1 (gateway must have swapped placeholder for real Zone 1 credential)", fm.AuthOKCount())
	}
	if gw.BytesIn() < 16*1024 || gw.BytesOut() <= 0 {
		t.Fatalf("broker byte counters too low: in=%d out=%d", gw.BytesIn(), gw.BytesOut())
	}
}

func TestGeneratePEP503Index(t *testing.T) {
	root := t.TempDir()
	wheels := filepath.Join(root, "wheels")
	simple := filepath.Join(root, "simple")
	if err := os.MkdirAll(wheels, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wheels, "Pytest_Demo-1.0.0-py3-none-any.whl"), []byte("wheel-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := GeneratePEP503Index(wheels, simple); err != nil {
		t.Fatalf("GeneratePEP503Index: %v", err)
	}
	rootHTML, err := os.ReadFile(filepath.Join(simple, "index.html"))
	if err != nil || !strings.Contains(string(rootHTML), `href="pytest-demo/"`) {
		t.Fatalf("unexpected root index.html: %q err=%v", string(rootHTML), err)
	}
	pkgHTML, err := os.ReadFile(filepath.Join(simple, "pytest-demo", "index.html"))
	if err != nil || !strings.Contains(string(pkgHTML), `../../wheels/Pytest_Demo-1.0.0-py3-none-any.whl#sha256=`) {
		t.Fatalf("unexpected pkg index.html: %q err=%v", string(pkgHTML), err)
	}
}
