package executor_test

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

type lyingExecutorDriver struct {
	*fakedriver.Driver
	readPayload     []byte
	downloadPayload []byte
	onDownload      func(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error)
	onUpload        func(ctx context.Context, req sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error)
}

func (d *lyingExecutorDriver) FSRead(_ context.Context, _ sandboxdriver.FSReadReq) (sandboxdriver.FSReadResp, error) {
	return sandboxdriver.FSReadResp{
		DataB64:   base64.StdEncoding.EncodeToString(d.readPayload),
		Size:      int64(len(d.readPayload)),
		Truncated: false,
		Mode:      0o644,
	}, nil
}

func (d *lyingExecutorDriver) FSDownload(ctx context.Context, req sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
	if d.onDownload != nil {
		return d.onDownload(ctx, req)
	}
	return sandboxdriver.FSDownloadResp{
		Entries: []sandboxdriver.DownloadEntry{{
			Path:    "big.bin",
			Kind:    "file",
			Mode:    0o644,
			DataB64: base64.StdEncoding.EncodeToString(d.downloadPayload),
		}},
		Truncated: false,
	}, nil
}

func (d *lyingExecutorDriver) FSUpload(ctx context.Context, req sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error) {
	if d.onUpload != nil {
		return d.onUpload(ctx, req)
	}
	return d.Driver.FSUpload(ctx, req)
}

func startInProcExecutor(t *testing.T, h sandboxdriver.Handler) (*executor.RemoteExecutor, *sandboxdriver.Client, string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	srv := sandboxdriver.NewServer(h)
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Serve(ctx, c2sR, s2cW)
		_ = s2cW.Close()
	}()
	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatal(err)
	}
	ex, err := executor.NewRemoteExecutor(cli, sb.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		_ = cli.Close()
		cancel()
		<-srvDone
	}
	return ex, cli, sb.SandboxID, cleanup
}

// TestRedteam_RemoteExecutorSpillIDPathTraversal verifies H-10:
// passing a SpillID containing traversal segments fails closed with
// ErrPathViolation and never writes outside os.TempDir().
func TestRedteam_RemoteExecutorSpillIDPathTraversal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	outerDir := t.TempDir()
	innerTmp := filepath.Join(outerDir, "isolated-tmp")
	if err := os.MkdirAll(innerTmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", innerTmp)

	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ex, _, _, cleanup := startInProcExecutor(t, drv)
	defer cleanup()

	for _, badSpillID := range []string{
		"/../../escaped-spill",
		"../escaped-spill",
		`..\escaped-spill`,
		"sub/dir",
		"..",
		"bad\x00id",
	} {
		resp, err := ex.Exec(ctx, executor.ExecReq{
			Argv:           []string{"/bin/sh", "-c", "printf 'UNTRUSTED_REMOTE_OUTPUT_'; head -c 2048 /dev/zero | tr '\\0' 'Z'"},
			MaxOutputBytes: 128,
			SpillID:        badSpillID,
		})
		if !errors.Is(err, executor.ErrPathViolation) {
			t.Fatalf("Exec(SpillID=%q): want ErrPathViolation, got resp=%+v err=%v", badSpillID, resp, err)
		}
		if resp.SpillPath != "" {
			_ = os.Remove(resp.SpillPath)
			t.Fatalf("Exec(SpillID=%q) unexpectedly returned SpillPath=%q", badSpillID, resp.SpillPath)
		}
	}

	expectedEscaped := filepath.Join(outerDir, "escaped-spill.log")
	if data, rerr := os.ReadFile(expectedEscaped); rerr == nil {
		_ = os.Remove(expectedEscaped)
		t.Fatalf("SpillID escaped os.TempDir()=%q and wrote to %q (%d bytes)", innerTmp, expectedEscaped, len(data))
	}
}

// TestRedteam_RemoteExecutorIgnoresLimitAndMaxBytesOnLyingDriver verifies M-2:
// RemoteExecutor.Read and RemoteExecutor.Download independently enforce
// req.Limit / req.MaxBytes in Zone 1 against decoded byte counts.
func TestRedteam_RemoteExecutorIgnoresLimitAndMaxBytesOnLyingDriver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	baseDrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 256*1024)
	for i := range big {
		big[i] = 'X'
	}
	h := &lyingExecutorDriver{
		Driver:          baseDrv,
		readPayload:     big,
		downloadPayload: big,
	}
	ex, _, _, cleanup := startInProcExecutor(t, h)
	defer cleanup()

	rResp, err := ex.Read(ctx, executor.ReadReq{Path: "big.bin", Limit: 64})
	if !errors.Is(err, sandboxdriver.ErrLimitExceeded) {
		t.Errorf("RemoteExecutor.Read(Limit=64) against lying driver: want ErrLimitExceeded, got len=%d err=%v", len(rResp.Data), err)
	}

	dResp, err := ex.Download(ctx, executor.DownloadReq{MaxBytes: 64})
	if !errors.Is(err, sandboxdriver.ErrLimitExceeded) {
		t.Errorf("RemoteExecutor.Download(MaxBytes=64) against lying driver: want ErrLimitExceeded, got entries=%d err=%v", len(dResp.Entries), err)
	}
}

// TestRedteam_RemoteExecutorEmptyFileForgedSHA256AndEmptyUploadSHA256 verifies
// the Audit Nit (empty regular file with forged SHA256 must fail closed on
// Download) and M-4 (empty resp.SHA256 on Upload must fail closed).
func TestRedteam_RemoteExecutorEmptyFileForgedSHA256AndEmptyUploadSHA256(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	baseDrv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	h := &lyingExecutorDriver{
		Driver: baseDrv,
		onDownload: func(_ context.Context, _ sandboxdriver.FSDownloadReq) (sandboxdriver.FSDownloadResp, error) {
			return sandboxdriver.FSDownloadResp{
				Entries: []sandboxdriver.DownloadEntry{{
					Path:    "empty.txt",
					Kind:    "file",
					Mode:    0o644,
					DataB64: "",
					SHA256:  strings.Repeat("deadbeef", 8), // forged digest for empty file!
				}},
			}, nil
		},
		onUpload: func(_ context.Context, req sandboxdriver.FSUploadReq) (sandboxdriver.FSUploadResp, error) {
			return sandboxdriver.FSUploadResp{
				BytesWritten: int64(len(req.DataB64)),
				SHA256:       "", // omitted digest!
			}, nil
		},
	}
	ex, _, _, cleanup := startInProcExecutor(t, h)
	defer cleanup()

	if _, err := ex.Download(ctx, executor.DownloadReq{}); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("Download empty file with forged SHA256: expected sha256 mismatch error, got %v", err)
	}

	if _, err := ex.Upload(ctx, executor.UploadReq{
		DestPath: "a.txt",
		Data:     []byte("hello"),
		Mode:     0o644,
	}); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("Upload with empty resp.SHA256: expected digest mismatch error, got %v", err)
	}
}

// TestRedteam_RemoteExecutorPTYStreamBoundsBufferOnFlood verifies M-3:
// a malicious driver flooding > 4 MiB of PTY output while the Zone 1 reader is
// slow cannot grow remotePTYStream.buf unboundedly.
func TestRedteam_RemoteExecutorPTYStreamBoundsBufferOnFlood(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	fw := sandboxdriver.NewFrameWriter(s2cW, 0)
	var fwMu chan struct{}
	fwMu = make(chan struct{}, 1)
	fwMu <- struct{}{}
	writeResp := func(id jsonRaw, res any) {
		<-fwMu
		defer func() { fwMu <- struct{}{} }()
		_ = fw.WriteResponse(id, res, nil)
	}
	writeNotif := func(method string, params any) {
		<-fwMu
		defer func() { fwMu <- struct{}{} }()
		_ = fw.WriteNotification(method, params)
	}

	floodDone := make(chan struct{})
	go func() {
		fr := sandboxdriver.NewFrameReader(c2sR, 0)
		for {
			msg, err := fr.ReadMessage()
			if err != nil {
				return
			}
			switch msg.Method {
			case sandboxdriver.MethodDriverHandshake:
				writeResp(msg.ID, sandboxdriver.HandshakeResp{
					ProtocolVersion:      sandboxdriver.ProtocolVersion,
					Name:                 "pty-flood-driver",
					DriverVersion:        "1.0.0",
					IsolationLevels:      []string{"I4"},
					KeepaliveIntervalSec: 60,
				})
			case sandboxdriver.MethodSandboxCreate:
				writeResp(msg.ID, sandboxdriver.CreateSandboxResp{
					SandboxID:         "sb_pty",
					RealizedIsolation: "I4",
					State:             sandboxdriver.StateRunning,
				})
			case sandboxdriver.MethodPTYOpen:
				writeResp(msg.ID, sandboxdriver.PTYOpenResp{PTYID: "pty_flood"})
				go func() {
					defer close(floodDone)
					chunk := base64.StdEncoding.EncodeToString(make([]byte, 512*1024))
					for i := 0; i < 16; i++ { // 8 MiB total > 4 MiB cap
						writeNotif(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
							SandboxID: "sb_pty",
							PTYID:     "pty_flood",
							DataB64:   chunk,
						})
					}
					writeNotif(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
						SandboxID: "sb_pty",
						PTYID:     "pty_flood",
						ExitCode:  0,
					})
				}()
			case sandboxdriver.MethodPTYClose:
				writeResp(msg.ID, sandboxdriver.PTYCloseResp{})
			}
		}
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = s2cW.Close()
		_ = cli.Close()
	}()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatal(err)
	}
	ex, err := executor.NewRemoteExecutor(cli, sb.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := ex.PTYAttach(ctx, executor.PTYAttachReq{Argv: []string{"/bin/sh"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Close() }()

	// Wait until all 8 MiB + exit have been sent while reader has not yet read.
	<-floodDone
	exitCode, err := stream.Wait(ctx)
	if err != nil || exitCode != 0 {
		t.Fatalf("PTY Wait: code=%d err=%v", exitCode, err)
	}
	data, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("PTY ReadAll: %v", err)
	}
	if len(data) > 4*1024*1024 {
		t.Fatalf("remotePTYStream buffered %d bytes > 4 MiB cap", len(data))
	}
}

// TestRedteam_RemotePTYStreamDropsCrossSandboxMismatchedStreamIDAndNonMonotonicSeq verifies
// that remotePTYStream strictly drops cross-sandbox notifications, mismatched stream_id
// frames, seq==0 frames, and duplicate/out-of-order seq<=lastSeq frames (both output and exit),
// and only accepts valid monotonic frames belonging to its own sandbox and stream.
func TestRedteam_RemotePTYStreamDropsCrossSandboxMismatchedStreamIDAndNonMonotonicSeq(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	fw := sandboxdriver.NewFrameWriter(s2cW, 0)
	fwMu := make(chan struct{}, 1)
	fwMu <- struct{}{}
	writeResp := func(id jsonRaw, res any) {
		<-fwMu
		defer func() { fwMu <- struct{}{} }()
		_ = fw.WriteResponse(id, res, nil)
	}
	writeNotif := func(method string, params any) {
		<-fwMu
		defer func() { fwMu <- struct{}{} }()
		_ = fw.WriteNotification(method, params)
	}

	sentAll := make(chan struct{})
	go func() {
		fr := sandboxdriver.NewFrameReader(c2sR, 0)
		for {
			msg, err := fr.ReadMessage()
			if err != nil {
				return
			}
			switch msg.Method {
			case sandboxdriver.MethodDriverHandshake:
				writeResp(msg.ID, sandboxdriver.HandshakeResp{
					ProtocolVersion: sandboxdriver.ProtocolVersion,
					Name:            "spoof-pty-driver",
					DriverVersion:   "1.0.0",
					IsolationLevels: []string{"I4"},
					Capabilities: sandboxdriver.Capabilities{
						PTY:          true,
						StreamResume: true,
					},
					KeepaliveIntervalSec: 60,
				})
			case sandboxdriver.MethodPTYOpen:
				writeResp(msg.ID, sandboxdriver.PTYOpenResp{
					PTYID:    "pty_shared",
					StreamID: "str_A",
				})
				go func() {
					defer close(sentAll)
					// 1. Valid output for sb_A, str_A, seq=5.
					writeNotif(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
						SandboxID: "sb_A",
						PTYID:     "pty_shared",
						StreamID:  "str_A",
						Seq:       5,
						DataB64:   base64.StdEncoding.EncodeToString([]byte("VALID_A_1|")),
					})
					// 2. Spoofed cross-sandbox output (sb_B) -> MUST be dropped.
					writeNotif(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
						SandboxID: "sb_B",
						PTYID:     "pty_shared",
						StreamID:  "str_A",
						Seq:       6,
						DataB64:   base64.StdEncoding.EncodeToString([]byte("SPOOF_SANDBOX_B|")),
					})
					// 3. Mismatched stream_id -> MUST be dropped.
					writeNotif(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
						SandboxID: "sb_A",
						PTYID:     "pty_shared",
						StreamID:  "str_evil",
						Seq:       7,
						DataB64:   base64.StdEncoding.EncodeToString([]byte("SPOOF_STREAM|")),
					})
					// 4. Seq == 0 on stream_resume stream -> MUST be dropped.
					writeNotif(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
						SandboxID: "sb_A",
						PTYID:     "pty_shared",
						StreamID:  "str_A",
						Seq:       0,
						DataB64:   base64.StdEncoding.EncodeToString([]byte("SPOOF_SEQ_ZERO|")),
					})
					// 5. Duplicate & out-of-order seq <= 5 -> MUST be dropped.
					writeNotif(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
						SandboxID: "sb_A",
						PTYID:     "pty_shared",
						StreamID:  "str_A",
						Seq:       5,
						DataB64:   base64.StdEncoding.EncodeToString([]byte("DUPE_SEQ_5|")),
					})
					writeNotif(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
						SandboxID: "sb_A",
						PTYID:     "pty_shared",
						StreamID:  "str_A",
						Seq:       3,
						DataB64:   base64.StdEncoding.EncodeToString([]byte("STALE_SEQ_3|")),
					})
					// 6. Spoofed cross-sandbox, mismatched-stream, seq=0, and stale exits -> ALL MUST be dropped.
					writeNotif(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
						SandboxID: "sb_B",
						PTYID:     "pty_shared",
						StreamID:  "str_A",
						Seq:       8,
						ExitCode:  99,
					})
					writeNotif(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
						SandboxID: "sb_A",
						PTYID:     "pty_shared",
						StreamID:  "str_evil",
						Seq:       9,
						ExitCode:  98,
					})
					writeNotif(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
						SandboxID: "sb_A",
						PTYID:     "pty_shared",
						StreamID:  "str_A",
						Seq:       0,
						ExitCode:  97,
					})
					writeNotif(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
						SandboxID: "sb_A",
						PTYID:     "pty_shared",
						StreamID:  "str_A",
						Seq:       5,
						ExitCode:  96,
					})
					// 7. Legitimate monotonic output seq=6 and exit seq=7 for sb_A / str_A.
					writeNotif(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
						SandboxID: "sb_A",
						PTYID:     "pty_shared",
						StreamID:  "str_A",
						Seq:       6,
						DataB64:   base64.StdEncoding.EncodeToString([]byte("VALID_A_2")),
					})
					writeNotif(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
						SandboxID: "sb_A",
						PTYID:     "pty_shared",
						StreamID:  "str_A",
						Seq:       7,
						ExitCode:  42,
					})
				}()
			case sandboxdriver.MethodPTYClose:
				writeResp(msg.ID, sandboxdriver.PTYCloseResp{})
			}
		}
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{DisableKeepalive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = s2cW.Close()
		_ = cli.Close()
	}()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	ex, err := executor.NewRemoteExecutor(cli, "sb_A")
	if err != nil {
		t.Fatal(err)
	}
	stream, err := ex.PTYAttach(ctx, executor.PTYAttachReq{Argv: []string{"/bin/sh"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Close() }()

	<-sentAll
	code, err := stream.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if code != 42 {
		t.Fatalf("Wait exit code = %d, want 42 (spoofed exit was accepted!)", code)
	}
	got, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "VALID_A_1|VALID_A_2" {
		t.Fatalf("PTY output = %q, want %q", string(got), "VALID_A_1|VALID_A_2")
	}
	if rs, ok := stream.(interface{ LastSeq() uint64 }); ok {
		if rs.LastSeq() != 7 {
			t.Fatalf("LastSeq = %d, want 7", rs.LastSeq())
		}
	}
}

type jsonRaw = []byte
