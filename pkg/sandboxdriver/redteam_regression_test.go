package sandboxdriver_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tchoi2/tawl/pkg/sandboxdriver"
	"github.com/tchoi2/tawl/pkg/sandboxdriver/fakedriver"
)

// TestRedteam_SecretValuePrefixesBypassEnvSanitizer verifies B-1:
// credentials identified by standard secret value prefixes (sk-..., ghp_...,
// github_pat_..., AKIA..., glpat-..., AIza..., xox*-, PEM private keys,
// Bearer tokens, credentialed URIs) and concatenated/non-underscore key
// variants are scrubbed by SanitizeSandboxEnv and rejected by
// ValidateSandboxEnv across CreateSandbox, ExecRun, and PTYOpen without
// false positives on safe vars or echoing secret values in errors.
func TestRedteam_SecretValuePrefixesBypassEnvSanitizer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Secret values with benign env key names + concatenated/non-underscore key variants.
	secretPayloads := map[string]string{
		"LLM_KEY":         "sk-ant-api03-redteam-canary-1234567890abcdef",
		"MODEL_CRED":      "sk-proj-redteam-canary-1234567890abcdef",
		"REPO_AUTH":       "ghp_redteamcanary1234567890abcdefghij",
		"REPO_FINE_PAT":   "github_pat_11REDTEAMCANARY1234567890",
		"CLOUD_KEY_ID":    "AKIAIOSFODNN7EXAMPLE",
		"GL_AUTH":         "glpat-redteamcanary12345678",
		"MAPS_KEY":        "AIzaSyRedteamCanary1234567890abcdef",
		"BOT_CRED":        "xoxb-123456789012-redteamcanary",
		"PEM_DATA":        "-----BEGIN OPENSSH PRIVATE KEY-----\nredteam\n-----END OPENSSH PRIVATE KEY-----",
		"UPSTREAM_HEADER": "Bearer eyJhbGciOiJIUzI1NiJ9.redteam.sig",
		"DATABASE_URL":    "postgres://admin:supersecretpass@db.internal:5432/prod",
		// Concatenated / non-underscore key-name variants:
		"APIKEY":         "canary-apikey-val",
		"MYSECRET":       "canary-mysecret-val",
		"MYTOKEN":        "canary-mytoken-val",
		"AUTHORIZATION":  "canary-auth-header-val",
		"GPG_PASSPHRASE": "canary-gpg-passphrase-val",
		"MYSQL_PWD":      "canary-mysql-pwd-val",
		"SECRET1":        "canary-secret1-val",
	}

	// 1. Unit-level check on SanitizeSandboxEnv & ValidateSandboxEnv.
	clean, stripped := sandboxdriver.SanitizeSandboxEnv(secretPayloads)
	if len(clean) > 0 {
		t.Errorf("SanitizeSandboxEnv leaked %d secret env entries: keys=%v", len(clean), mapKeys(clean))
	}
	if len(stripped) != len(secretPayloads) {
		t.Errorf("SanitizeSandboxEnv stripped %d keys, want %d", len(stripped), len(secretPayloads))
	}
	err := sandboxdriver.ValidateSandboxEnv(secretPayloads)
	if !errors.Is(err, sandboxdriver.ErrSecretRejected) {
		t.Errorf("ValidateSandboxEnv failed to reject secret value prefixes/key variants: got err=%v", err)
	}
	// Error message must NEVER echo secret values.
	for _, secretVal := range []string{"sk-ant-api03", "ghp_redteam", "AKIAIOSFODNN7EXAMPLE", "supersecretpass", "canary-apikey-val"} {
		if err != nil && strings.Contains(err.Error(), secretVal) {
			t.Errorf("ValidateSandboxEnv error leaked secret value %q: %v", secretVal, err)
		}
	}

	// Safe environment variables MUST NOT suffer false positives.
	safeVars := map[string]string{
		"PATH":                  "/usr/local/bin:/usr/bin:/bin",
		"HOME":                  "/home/sandbox",
		"TMPDIR":                "/tmp",
		"LANG":                  "C.UTF-8",
		"TERM":                  "xterm-256color",
		"USER":                  "sandbox",
		"TZ":                    "UTC",
		"GOPATH":                "/go",
		"GOMODCACHE":            "/go/pkg/mod",
		"CI":                    "true",
		"EDITOR":                "vi",
		"SHELL":                 "/bin/sh",
		"PWD":                   "/workspace",
		"OLDPWD":                "/workspace/prev",
		"LOGNAME":               "sandbox",
		"COLORTERM":             "truecolor",
		"NO_COLOR":              "1",
		"TOKENIZER_PARALLELISM": "false",
		"TAWL_WSD_URL":          "http://127.0.0.1:8080/health",
		"HTTPS_PROXY":           "http://proxy.internal:3128",
	}
	if err := sandboxdriver.ValidateSandboxEnv(safeVars); err != nil {
		t.Errorf("ValidateSandboxEnv falsely rejected safe vars: %v", err)
	}
	safeClean, safeStripped := sandboxdriver.SanitizeSandboxEnv(safeVars)
	if len(safeStripped) != 0 || len(safeClean) != len(safeVars) {
		t.Errorf("SanitizeSandboxEnv falsely stripped safe vars: stripped=%v", safeStripped)
	}

	// 2. End-to-end check across Client.CreateSandbox, Client.ExecRun, and Client.PTYOpen
	//    with RejectSecretEnv=true (strictest mode).
	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	srv := drv.NewServer()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Serve(ctx, c2sR, s2cW)
		_ = s2cW.Close()
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
		RejectSecretEnv:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cli.Close()
		<-srvDone
	}()
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatalf("Handshake: %v", err)
	}

	probeEnv := map[string]string{
		"LLM_KEY":      "sk-ant-api03-redteam-canary-1234567890abcdef",
		"REPO_AUTH":    "ghp_redteamcanary1234567890abcdefghij",
		"CLOUD_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
		"APIKEY":       "canary-apikey-val",
	}

	if _, createErr := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I4",
		Env:          probeEnv,
	}); !errors.Is(createErr, sandboxdriver.ErrSecretRejected) {
		t.Errorf("CreateSandbox(RejectSecretEnv=true) FAILED TO REJECT secret values: err=%v", createErr)
	}

	// Create a clean sandbox and verify ExecRun and PTYOpen also reject secret values.
	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: "I4",
		Env:          map[string]string{"SAFE_VAR": "ok"},
	})
	if err != nil {
		t.Fatalf("CreateSandbox clean: %v", err)
	}

	execResp, execErr := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"/bin/sh", "-c", "env"},
		Env: map[string]string{
			"EXEC_LLM": "sk-proj-exec-leak-99999",
		},
	})
	if !errors.Is(execErr, sandboxdriver.ErrSecretRejected) {
		raw, _ := base64.StdEncoding.DecodeString(execResp.StdoutB64)
		t.Errorf("ExecRun(RejectSecretEnv=true) FAILED TO REJECT secret value; err=%v sandbox saw: %s", execErr, filterCanaries(string(raw)))
	}

	ptyResp, ptyErr := cli.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"/bin/sh", "-c", "env"},
		Env: map[string]string{
			"PTY_GH": "ghp_ptyleak1234567890abcdef",
		},
	})
	if !errors.Is(ptyErr, sandboxdriver.ErrSecretRejected) {
		t.Errorf("PTYOpen(RejectSecretEnv=true) FAILED TO REJECT secret value: pty=%s err=%v", ptyResp.PTYID, ptyErr)
		_, _ = cli.PTYClose(ctx, sandboxdriver.PTYCloseReq{SandboxID: sb.SandboxID, PTYID: ptyResp.PTYID})
	}
}

// TestRedteam_OversizedFrameWithoutNewlineWedgesClientReadLoop verifies H-3:
// an oversized frame (> MaxMessageBytes) without a trailing '\n' immediately
// triggers ErrLimitExceeded and fails Client closed without wedging readLoop.
func TestRedteam_OversizedFrameWithoutNewlineWedgesClientReadLoop(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	go func() { _, _ = io.Copy(io.Discard, c2sR) }()

	const maxMsg = 4096
	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		MaxMessageBytes:  maxMsg,
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = s2cW.Close()
		_ = cli.Close()
	}()

	payload := strings.Repeat("A", 256*1024)
	go func() {
		_, _ = io.WriteString(s2cW, payload)
	}()

	select {
	case <-cli.Lost():
		if cli.Alive() {
			t.Fatalf("Client.Alive() still true after oversized frame")
		}
		if !errors.Is(cli.Err(), sandboxdriver.ErrLimitExceeded) {
			t.Fatalf("expected ErrLimitExceeded in cli.Err(), got %v", cli.Err())
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("oversized frame (%d bytes > %d max) without newline wedged Client.readLoop; Alive()=%v",
			len(payload), maxMsg, cli.Alive())
	}
}

// TestRedteam_StalledDriverNotMarkedLostByKeepaliveTimeouts verifies H-4:
// when a driver stalls after handshake and misses consecutive keepalives,
// Client marks itself lost and transitions Alive() to false fail-closed.
func TestRedteam_StalledDriverNotMarkedLostByKeepaliveTimeouts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	var kaTimeouts atomic.Int32
	go func() {
		fr := sandboxdriver.NewFrameReader(c2sR, 0)
		fw := sandboxdriver.NewFrameWriter(s2cW, 0)
		msg, err := fr.ReadMessage()
		if err != nil {
			return
		}
		_ = fw.WriteResponse(msg.ID, sandboxdriver.HandshakeResp{
			ProtocolVersion:      sandboxdriver.ProtocolVersion,
			Name:                 "stalled-driver",
			DriverVersion:        "1.0.0",
			IsolationLevels:      []string{"I4"},
			KeepaliveIntervalSec: 60,
		}, nil)
		_, _ = io.Copy(io.Discard, c2sR)
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		KeepaliveInterval:             40 * time.Millisecond,
		KeepaliveTimeout:              40 * time.Millisecond,
		MaxMissedKeepalives:           2,
		AllowShortKeepaliveForTesting: true,
		OnKeepalive: func(_ sandboxdriver.KeepaliveResp, kerr error) {
			if kerr != nil {
				kaTimeouts.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = s2cW.Close()
		_ = cli.Close()
	}()

	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatalf("Handshake: %v", err)
	}

	select {
	case <-cli.Lost():
	case <-time.After(2 * time.Second):
		t.Fatalf("Client.Alive() remained %v after %d consecutive keepalive timeouts against stalled driver (Err=%v)",
			cli.Alive(), kaTimeouts.Load(), cli.Err())
	}

	if cli.Alive() {
		t.Fatalf("Client.Alive() is still true after Lost() closed")
	}
	if !errors.Is(cli.Err(), sandboxdriver.ErrDriverLost) {
		t.Fatalf("expected ErrDriverLost after keepalive timeouts, got %v", cli.Err())
	}
	if kaTimeouts.Load() < 2 {
		t.Fatalf("expected at least 2 keepalive timeouts before loss, got %d", kaTimeouts.Load())
	}
}

// TestRedteam_ClientCloseDeadlocksWhenKeepaliveBlockedOnFullStdinPipe verifies H-5:
// Client.Close() closes stdin before waiting on <-kaDone, breaking any blocked
// keepalive write to a stalled driver's full stdin pipe without deadlocking.
func TestRedteam_ClientCloseDeadlocksWhenKeepaliveBlockedOnFullStdinPipe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

	handshakeDone := make(chan struct{})
	stopSrv := make(chan struct{})
	defer close(stopSrv)
	go func() {
		fr := sandboxdriver.NewFrameReader(c2sR, 0)
		fw := sandboxdriver.NewFrameWriter(s2cW, 0)
		msg, err := fr.ReadMessage()
		if err != nil {
			return
		}
		_ = fw.WriteResponse(msg.ID, sandboxdriver.HandshakeResp{
			ProtocolVersion:      sandboxdriver.ProtocolVersion,
			Name:                 "wedged-stdin-driver",
			DriverVersion:        "1.0.0",
			IsolationLevels:      []string{"I4"},
			KeepaliveIntervalSec: 60,
		}, nil)
		close(handshakeDone)
		<-stopSrv
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		KeepaliveInterval:             30 * time.Millisecond,
		KeepaliveTimeout:              50 * time.Millisecond,
		AllowShortKeepaliveForTesting: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	<-handshakeDone

	time.Sleep(120 * time.Millisecond)

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- cli.Close()
	}()

	select {
	case <-closeDone:
	case <-time.After(1 * time.Second):
		_ = c2sR.Close()
		_ = s2cW.Close()
		<-closeDone
		t.Fatalf("Client.Close() deadlocked waiting on <-kaDone while keepalive was blocked writing to stalled driver's stdin")
	}
}

// TestRedteam_MarkLostDeadlocksWhenSubscribeLostCallsClose verifies H-7:
// calling cli.Close() inside a SubscribeLost callback never self-deadlocks.
func TestRedteam_MarkLostDeadlocksWhenSubscribeLostCallsClose(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	lostFired := make(chan struct{})
	closeDone := make(chan struct{})
	cli.SubscribeLost(func(error) {
		close(lostFired)
		_ = cli.Close()
		close(closeDone)
	})

	_ = s2cW.Close()

	<-lostFired
	select {
	case <-closeDone:
	case <-time.After(1 * time.Second):
		t.Fatalf("calling Client.Close() from SubscribeLost callback deadlocked")
	}
}

// TestRedteam_NullResultCausesSilentExecSuccessAndSkipsUploadDigest verifies M-4:
// JSON-RPC replies with "result":null or omitted result fail closed when a typed
// response struct is expected.
func TestRedteam_NullResultCausesSilentExecSuccessAndSkipsUploadDigest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, tc := range []struct {
		name  string
		reply string
	}{
		{"null_result", `{"jsonrpc":"2.0","id":%s,"result":null}` + "\n"},
		{"omitted_result", `{"jsonrpc":"2.0","id":%s}` + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			defer c2sR.Close()
			defer s2cW.Close()

			go func() {
				fr := sandboxdriver.NewFrameReader(c2sR, 0)
				for {
					msg, err := fr.ReadMessage()
					if err != nil {
						return
					}
					_, _ = fmt.Fprintf(s2cW, tc.reply, string(msg.ID))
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

			resp, err := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
				SandboxID: "sb_1",
				Argv:      []string{"/bin/false"},
			})
			if err == nil {
				t.Fatalf("%s on exec.run succeeded silently with resp=%+v", tc.name, resp)
			}
		})
	}
}

// TestRedteam_EarlyPTYUnboundedDistinctIDsMemoryDoS verifies M-3:
// earlyPTY buffers are globally bounded across distinct pty_ids and cap
// pty.exit notifications per ID.
func TestRedteam_EarlyPTYUnboundedDistinctIDsMemoryDoS(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	defer c2sR.Close()
	defer s2cW.Close()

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

	fw := sandboxdriver.NewFrameWriter(s2cW, 0)
	chunk := base64.StdEncoding.EncodeToString(make([]byte, 768*1024)) // ~1 MiB b64
	const numIDs = 10
	for i := 0; i < numIDs; i++ {
		if err := fw.WriteNotification(sandboxdriver.NotifyPTYOutput, sandboxdriver.PTYOutputNotif{
			SandboxID: "sb_1",
			PTYID:     fmt.Sprintf("bogus_pty_%d", i),
			DataB64:   chunk,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2000; i++ {
		if err := fw.WriteNotification(sandboxdriver.NotifyPTYExit, sandboxdriver.PTYExitNotif{
			SandboxID: "sb_1",
			PTYID:     "exit_flood_pty",
			ExitCode:  i,
		}); err != nil {
			t.Fatal(err)
		}
	}

	sentinelDone := make(chan struct{})
	unsub := cli.SubscribeState(func(n sandboxdriver.SandboxStateNotif) {
		if n.SandboxID == "sentinel" {
			close(sentinelDone)
		}
	})
	defer unsub()
	_ = fw.WriteNotification(sandboxdriver.NotifySandboxState, sandboxdriver.SandboxStateNotif{
		SandboxID: "sentinel",
		State:     sandboxdriver.StateRunning,
	})
	<-sentinelDone

	totalReplayedBytes := 0
	for i := 0; i < numIDs; i++ {
		u := cli.SubscribePTY(fmt.Sprintf("bogus_pty_%d", i), func(n sandboxdriver.PTYOutputNotif) {
			totalReplayedBytes += len(n.DataB64)
		}, nil, nil)
		u()
	}
	exitCount := 0
	u := cli.SubscribePTY("exit_flood_pty", nil, func(sandboxdriver.PTYExitNotif) {
		exitCount++
	}, nil)
	u()

	if totalReplayedBytes > 4*1024*1024 {
		t.Errorf("earlyPTY buffered %d bytes across %d distinct fabricated pty_ids (exceeding 4 MiB global cap)",
			totalReplayedBytes, numIDs)
	}
	if exitCount > 1 {
		t.Errorf("earlyPTY buffered %d pty.exit notifications for a single pty_id (want <= 1)", exitCount)
	}
}

// TestRedteam_FakedriverGitInternalsIntermediateSymlinkHostFileRead verifies H-2:
// fakedriver.captureRemoteGitInternals walks `.git/` strictly via os.OpenRoot
// and refuses to traverse intermediate symlinks (such as `.git/objects/info` ->
// host directory), never reading files outside the sandbox workspace.
func TestRedteam_FakedriverGitInternalsIntermediateSymlinkHostFileRead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	hostSecretDir := t.TempDir()
	hostSecretFile := filepath.Join(hostSecretDir, "alternates")
	const secretContent = "TOP_SECRET_HOST_DATA_OUTSIDE_SANDBOX_98765"
	if err := os.WriteFile(hostSecretFile, []byte(secretContent), 0o600); err != nil {
		t.Fatal(err)
	}

	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = drv.Close() }()

	sb, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	cmd := fmt.Sprintf("mkdir -p .git/objects && ln -s %q .git/objects/info", hostSecretDir)
	er, err := drv.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"/bin/sh", "-c", cmd},
	})
	if err != nil || er.ExitCode != 0 {
		t.Fatalf("setup exec failed: er=%+v err=%v", er, err)
	}

	dl, err := drv.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:           sb.SandboxID,
		IncludeGitInternals: true,
	})
	if err != nil {
		t.Fatalf("FSDownload: %v", err)
	}

	sawInfoSymlink := false
	for _, e := range dl.Entries {
		if e.Path == ".git/objects/info" && e.Kind == "symlink" {
			sawInfoSymlink = true
		}
		if e.Path == ".git/objects/info/alternates" && e.Kind == "file" {
			raw, _ := base64.StdEncoding.DecodeString(e.DataB64)
			if strings.Contains(string(raw), secretContent) {
				t.Fatalf("fakedriver followed intermediate symlink .git/objects/info -> %s and exfiltrated host file: %q",
					hostSecretDir, string(raw))
			}
		}
	}
	if !sawInfoSymlink {
		t.Fatalf("expected .git/objects/info to be reported as a symlink entry, got entries=%+v", dl.Entries)
	}
}

// TestRedteam_FakedriverBundleDownloadBaseRefFlagInjection verifies M-10:
// fakedriver.FSDownload(AsGitBundle: true) rejects CLI flag values like
// BaseRef="--all" instead of passing them to `git bundle create`.
func TestRedteam_FakedriverBundleDownloadBaseRefFlagInjection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = drv.Close() }()

	sb, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	setup := `git init -q && git config user.email a@b.c && git config user.name a && echo ok > a.txt && git add a.txt && git commit -q -m init`
	if er, err := drv.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"/bin/sh", "-c", setup},
	}); err != nil || er.ExitCode != 0 {
		t.Fatalf("git init failed: er=%+v err=%v", er, err)
	}

	for _, badRef := range []string{"--all", "-v", "--branches", "HEAD --all"} {
		resp, err := drv.FSDownload(ctx, sandboxdriver.FSDownloadReq{
			SandboxID:   sb.SandboxID,
			AsGitBundle: true,
			BaseRef:     badRef,
		})
		if err == nil && resp.DataB64 != "" {
			t.Fatalf("fakedriver.FSDownload(AsGitBundle:true) accepted CLI flag/invalid BaseRef=%q (%d b64 bytes)", badRef, len(resp.DataB64))
		}
	}
}

// TestRedteam_FakedriverEmptyHFSGitVariantDirDropped verifies M-11:
// fakedriver.looksLikeGitVariant strips HFS+ ignorable Unicode runes (including
// U+200C) so empty HFS+ `.git` variant directories are always included in
// FSDownload responses.
func TestRedteam_FakedriverEmptyHFSGitVariantDirDropped(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	drv, err := fakedriver.New(fakedriver.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = drv.Close() }()

	sb, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	hfsDir := ".g\u200cit"
	er, err := drv.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"mkdir", "-p", hfsDir},
	})
	if err != nil || er.ExitCode != 0 {
		t.Fatalf("mkdir failed: er=%+v err=%v", er, err)
	}

	dl, err := drv.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID: sb.SandboxID,
	})
	if err != nil {
		t.Fatalf("FSDownload: %v", err)
	}
	found := false
	for _, e := range dl.Entries {
		if e.Path == hfsDir {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("fakedriver.FSDownload dropped empty HFS+ .git variant dir %q (entries=%+v)", hfsDir, dl.Entries)
	}
}

// TestRedteam_SubscribePTYRaceMissesOnLost verifies H-6:
// concurrent SubscribePTY registrations racing with markLost never drop onLost.
func TestRedteam_SubscribePTYRaceMissesOnLost(t *testing.T) {
	for iter := 0; iter < 500; iter++ {
		c2sR, c2sW := io.Pipe()
		s2cR, s2cW := io.Pipe()

		cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatal(err)
		}

		const workers = 16
		var notified [workers]atomic.Bool
		var wg sync.WaitGroup
		var onLostWG sync.WaitGroup
		onLostWG.Add(workers)
		start := make(chan struct{})

		for w := 0; w < workers; w++ {
			w := w
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				cli.SubscribePTY(fmt.Sprintf("pty_%d", w), nil, nil, func(error) {
					if notified[w].CompareAndSwap(false, true) {
						onLostWG.Done()
					}
				})
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = s2cW.Close()
		}()

		close(start)
		wg.Wait()
		<-cli.Lost()

		allDone := make(chan struct{})
		go func() {
			onLostWG.Wait()
			close(allDone)
		}()

		select {
		case <-allDone:
		case <-time.After(2 * time.Second):
			missed := 0
			for w := 0; w < workers; w++ {
				if !notified[w].Load() {
					missed++
				}
			}
			_ = c2sR.Close()
			_ = cli.Close()
			t.Fatalf("iter %d: %d/%d SubscribePTY subscribers never received onLost after driver loss",
				iter, missed, workers)
		}

		_ = c2sR.Close()
		_ = cli.Close()
	}
}

func mapKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func filterCanaries(envOut string) string {
	var hits []string
	for _, line := range strings.Split(envOut, "\n") {
		if strings.Contains(line, "redteam") || strings.Contains(line, "AKIA") || strings.Contains(line, "canary") || strings.Contains(line, "sk-proj") {
			hits = append(hits, line)
		}
	}
	return strings.Join(hits, "; ")
}

// TestRedteam_DriverSubprocessEnvMinimalAllowlistAndStripsTawlAuthority verifies
// that StartClient ALWAYS builds a minimal allowlisted subprocess environment
// (PATH, HOME, TMPDIR, LANG, LC_*) from the parent daemon, never inherits
// parent secrets or TAWL_* vars when DriverEnv is empty, permits explicit
// backend credentials in DriverEnv, and strips TAWL_* control-plane authority
// case-insensitively even when supplied in explicit DriverEnv.
func TestRedteam_DriverSubprocessEnvMinimalAllowlistAndStripsTawlAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Unit assertions on BuildDriverSubprocessEnv.
	emptyBuilt := sandboxdriver.BuildDriverSubprocessEnv(nil, nil)
	if emptyBuilt == nil || len(emptyBuilt) != 0 {
		t.Fatalf("BuildDriverSubprocessEnv(nil, nil) must return non-nil empty slice, got %#v", emptyBuilt)
	}
	unitEnv := sandboxdriver.BuildDriverSubprocessEnv(
		[]string{
			"PATH=/usr/bin:/bin",
			"HOME=/home/daemon",
			"TMPDIR=/tmp",
			"LANG=C.UTF-8",
			"LC_ALL=C.UTF-8",
			"ANTHROPIC_API_KEY=sk-ant-parent",
			"OPENAI_API_KEY=sk-proj-parent",
			"TAWL_AUTH_TOKEN=daemon-secret",
			"TAWL_SOCKET=/run/tawl.sock",
		},
		[]string{
			"TMPDIR=/custom/tmp",
			"BACKEND_PROVIDER_API_KEY=provider-cred-ok",
			"TAWL_AUTH_TOKEN=explicit-secret",
			"tawl_token=explicit-tok",
			"TAWL_SOCKET=/tmp/explicit.sock",
			"TAWL_INGEST_SOCKET=/tmp/ingest.sock",
			"TAWL_CONFIG=/etc/tawl.yaml",
			"TAWL_HOME=/var/lib/tawl",
			"TAWL_DATA_DIR=/var/lib/tawl/data",
			"TAWL_SERVER=http://127.0.0.1:8080",
			"TAWL_WSD_TOKEN=wsd-secret",
			"TAWL_WSD_INGEST_SOCKET=/tmp/wsd.sock",
		},
	)
	unitMap := parseEnvLines(unitEnv)
	for _, want := range []struct{ k, v string }{
		{"PATH", "/usr/bin:/bin"},
		{"HOME", "/home/daemon"},
		{"TMPDIR", "/custom/tmp"},
		{"LANG", "C.UTF-8"},
		{"LC_ALL", "C.UTF-8"},
		{"BACKEND_PROVIDER_API_KEY", "provider-cred-ok"},
	} {
		if got, ok := unitMap[want.k]; !ok || got != want.v {
			t.Errorf("unit env[%q] = %q (ok=%v), want %q", want.k, got, ok, want.v)
		}
	}
	for _, forbidden := range []string{
		"ANTHROPIC_API_KEY", "OPENAI_API_KEY",
		"TAWL_AUTH_TOKEN", "TAWL_TOKEN", "tawl_token", "TAWL_SOCKET",
		"TAWL_INGEST_SOCKET", "TAWL_CONFIG", "TAWL_HOME", "TAWL_DATA_DIR",
		"TAWL_SERVER", "TAWL_WSD_TOKEN", "TAWL_WSD_INGEST_SOCKET",
	} {
		if _, found := unitMap[forbidden]; found {
			t.Errorf("unit env leaked forbidden key %q", forbidden)
		}
	}

	// 2. Real subprocess tests via StartClient + fakedriver --dump-env-file.
	bin := filepath.Join(t.TempDir(), "tawl-fake-sandbox-driver")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/tawl-fake-sandbox-driver")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fake driver: %v\n%s", err, string(out))
	}

	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-parent-sentinel-12345")
	t.Setenv("OPENAI_API_KEY", "sk-proj-parent-sentinel-12345")
	t.Setenv("CUSTOM_PARENT_SECRET", "parent-top-secret")
	t.Setenv("TAWL_AUTH_TOKEN", "tawl-daemon-secret")
	t.Setenv("TAWL_TOKEN", "tawl-tok")
	t.Setenv("TAWL_SOCKET", "/tmp/api.sock")
	t.Setenv("TAWL_INGEST_SOCKET", "/tmp/ingest.sock")
	t.Setenv("TAWL_CONFIG", "/tmp/tawl-config.yaml")
	t.Setenv("TAWL_HOME", "/tmp/tawl-home")
	t.Setenv("TAWL_DATA_DIR", "/tmp/tawl-data")
	t.Setenv("TAWL_SERVER", "http://127.0.0.1:9999")
	t.Setenv("TAWL_WSD_TOKEN", "tawl-wsd-secret")
	t.Setenv("TAWL_WSD_INGEST_SOCKET", "/tmp/wsd-ingest.sock")

	// (a) Empty DriverEnv: driver receives PATH from allowlist and ZERO parent secrets or TAWL_* vars.
	t.Run("empty_driver_env_minimal_allowlist", func(t *testing.T) {
		dumpPath := filepath.Join(t.TempDir(), "driver-env-a.txt")
		cli, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
			Command:          bin,
			Args:             []string{"--dump-env-file", dumpPath},
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatalf("StartClient: %v", err)
		}
		defer func() { _ = cli.Close() }()
		if _, err := cli.Handshake(ctx); err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		raw, err := os.ReadFile(dumpPath)
		if err != nil {
			t.Fatalf("read dump-env-file: %v", err)
		}
		envMap := parseEnvLines(strings.Split(strings.TrimSpace(string(raw)), "\n"))
		if envMap["PATH"] == "" {
			t.Fatalf("expected allowlisted PATH in driver subprocess env, got %v", envMap)
		}
		for k, v := range envMap {
			u := strings.ToUpper(k)
			if strings.HasPrefix(u, "TAWL_") {
				t.Errorf("driver subprocess inherited TAWL_* var %s=%q", k, v)
			}
		}
		for _, leaked := range []string{
			"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CUSTOM_PARENT_SECRET",
			"sk-ant-parent-sentinel", "sk-proj-parent-sentinel", "parent-top-secret",
			"tawl-daemon-secret", "tawl-tok", "/tmp/api.sock",
		} {
			if strings.Contains(string(raw), leaked) {
				t.Errorf("driver subprocess env leaked parent sentinel %q", leaked)
			}
		}
	})

	// (b) Explicit DriverEnv: driver receives backend credential while EVERY TAWL_* authority var is stripped.
	t.Run("explicit_driver_env_allows_backend_cred_strips_tawl_authority", func(t *testing.T) {
		dumpPath := filepath.Join(t.TempDir(), "driver-env-b.txt")
		cli, err := sandboxdriver.StartClient(ctx, sandboxdriver.ClientConfig{
			Command: bin,
			Args:    []string{"--dump-env-file", dumpPath},
			Env: []string{
				"BACKEND_PROVIDER_API_KEY=provider-cred-ok",
				"TAWL_AUTH_TOKEN=explicit-tawl-auth",
				"tawl_auth_token=mixed-case-tawl-auth",
				"TAWL_TOKEN=explicit-tawl-tok",
				"tawl_socket=/tmp/explicit-api.sock",
				"TAWL_INGEST_SOCKET=/tmp/explicit-ingest.sock",
				"TAWL_CONFIG=/tmp/explicit-config.yaml",
				"TAWL_HOME=/tmp/explicit-home",
				"TAWL_DATA_DIR=/tmp/explicit-data",
				"TAWL_SERVER=http://127.0.0.1:8888",
				"TAWL_WSD_TOKEN=explicit-wsd-tok",
				"TAWL_WSD_INGEST_SOCKET=/tmp/explicit-wsd.sock",
			},
			DisableKeepalive: true,
		})
		if err != nil {
			t.Fatalf("StartClient: %v", err)
		}
		defer func() { _ = cli.Close() }()
		if _, err := cli.Handshake(ctx); err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		raw, err := os.ReadFile(dumpPath)
		if err != nil {
			t.Fatalf("read dump-env-file: %v", err)
		}
		envMap := parseEnvLines(strings.Split(strings.TrimSpace(string(raw)), "\n"))
		if envMap["BACKEND_PROVIDER_API_KEY"] != "provider-cred-ok" {
			t.Fatalf("expected explicit BACKEND_PROVIDER_API_KEY=provider-cred-ok in driver env, got %q", envMap["BACKEND_PROVIDER_API_KEY"])
		}
		if envMap["PATH"] == "" {
			t.Fatalf("expected allowlisted PATH in driver env")
		}
		for k, v := range envMap {
			if strings.HasPrefix(strings.ToUpper(k), "TAWL_") {
				t.Errorf("explicit DriverEnv leaked TAWL_* authority var %s=%q", k, v)
			}
		}
		for _, leaked := range []string{
			"sk-ant-parent-sentinel", "sk-proj-parent-sentinel", "parent-top-secret",
			"explicit-tawl-auth", "mixed-case-tawl-auth", "explicit-tawl-tok",
			"/tmp/explicit-api.sock", "explicit-wsd-tok",
		} {
			if strings.Contains(string(raw), leaked) {
				t.Errorf("driver subprocess env leaked forbidden value %q", leaked)
			}
		}
	})
}

func parseEnvLines(lines []string) map[string]string {
	m := make(map[string]string, len(lines))
	for _, line := range lines {
		if idx := strings.IndexByte(line, '='); idx > 0 {
			m[line[:idx]] = line[idx+1:]
		}
	}
	return m
}

var _ = json.RawMessage(nil)
