// Package conformance provides a reusable, vendor-neutral test suite that any
// external sandbox driver binary can run to verify full compliance with the
// published tawl.sandbox.driver/v1 protocol.
//
// This package imports only the Go standard library and pkg/sandboxdriver.
package conformance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

// Config configures a driver conformance suite execution.
type Config struct {
	// DriverBin is the path to the compiled driver executable to verify.
	DriverBin string
	// DriverArgs are optional command-line flags passed to DriverBin.
	DriverArgs []string
	// DriverDir optionally sets the driver subprocess working directory.
	DriverDir string
	// DriverEnv optionally provides explicit environment variables for DriverBin,
	// merged on top of StartClient's minimal safe parent runtime allowlist.
	DriverEnv []string
	// ExpectedIsolation is the minimum isolation level ("I3" or "I4") the driver
	// must advertise and realize (default "I3").
	ExpectedIsolation string
	// KeepaliveInterval overrides the periodic keepalive cadence during the
	// conformance run (default 150ms for fast CI runs).
	KeepaliveInterval time.Duration
	// Timeout bounds the entire conformance suite execution (default 60s).
	Timeout time.Duration
}

// CheckResult records the outcome of one conformance check.
type CheckResult struct {
	Name     string        `json:"name"`
	Passed   bool          `json:"passed"`
	Skipped  bool          `json:"skipped,omitempty"`
	Duration time.Duration `json:"duration"`
	Detail   string        `json:"detail,omitempty"`
	Error    string        `json:"error,omitempty"`
}

// Report summarizes all conformance checks run against a sandbox driver binary.
type Report struct {
	DriverName      string        `json:"driver_name,omitempty"`
	DriverVersion   string        `json:"driver_version,omitempty"`
	ProtocolVersion string        `json:"protocol_version,omitempty"`
	IsolationLevels []string      `json:"isolation_levels,omitempty"`
	Passed          bool          `json:"passed"`
	Checks          []CheckResult `json:"checks"`
	StartedAt       time.Time     `json:"started_at"`
	FinishedAt      time.Time     `json:"finished_at"`
}

// Run executes the full tawl.sandbox.driver/v1 conformance suite against cfg.DriverBin.
func Run(ctx context.Context, cfg Config) (Report, error) {
	started := time.Now().UTC()
	rep := Report{
		StartedAt: started,
	}
	if strings.TrimSpace(cfg.DriverBin) == "" {
		rep.FinishedAt = time.Now().UTC()
		return rep, errors.New("conformance: DriverBin is required")
	}
	if strings.TrimSpace(cfg.ExpectedIsolation) == "" {
		cfg.ExpectedIsolation = "I3"
	}
	if _, ok := sandboxdriver.IsolationRank(cfg.ExpectedIsolation); !ok {
		rep.FinishedAt = time.Now().UTC()
		return rep, fmt.Errorf("conformance: invalid ExpectedIsolation %q", cfg.ExpectedIsolation)
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = 150 * time.Millisecond
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	type checkFn struct {
		name string
		fn   func(context.Context, Config, *Report) (string, error)
	}
	checks := []checkFn{
		{"handshake_version_compatibility", checkHandshakeVersionCompatibility},
		{"sandbox_lifecycle_and_isolation", checkSandboxLifecycleAndIsolation},
		{"c2_exec_fs_upload_download_pty", checkC2Operations},
		{"git_internals_download", checkGitInternalsDownload},
		{"stream_keepalive", checkStreamKeepalive},
		{"secret_env_scrubbing", checkSecretEnvScrubbing},
	}

	allPassed := true
	var firstErr error
	for _, chk := range checks {
		cStart := time.Now()
		detail, err := chk.fn(runCtx, cfg, &rep)
		res := CheckResult{
			Name:     chk.name,
			Passed:   err == nil,
			Duration: time.Since(cStart),
			Detail:   detail,
		}
		if err != nil {
			res.Error = err.Error()
			allPassed = false
			if firstErr == nil {
				firstErr = fmt.Errorf("conformance check %q failed: %w", chk.name, err)
			}
		}
		rep.Checks = append(rep.Checks, res)
	}

	rep.Passed = allPassed
	rep.FinishedAt = time.Now().UTC()
	return rep, firstErr
}

// RunGoTest executes the full conformance suite inside a Go testing.T, reporting
// each check as a subtest.
func RunGoTest(t *testing.T, cfg Config) Report {
	t.Helper()
	rep, err := Run(context.Background(), cfg)
	for _, chk := range rep.Checks {
		chk := chk
		t.Run(chk.Name, func(t *testing.T) {
			if chk.Skipped {
				t.Skip(chk.Detail)
			}
			if !chk.Passed {
				t.Fatalf("%s failed: %s", chk.Name, chk.Error)
			}
			if chk.Detail != "" {
				t.Log(chk.Detail)
			}
		})
	}
	if err != nil && len(rep.Checks) == 0 {
		t.Fatalf("conformance suite failed: %v", err)
	}
	return rep
}

func startDriver(ctx context.Context, cfg Config, extraEnv []string, disableKA bool) (*sandboxdriver.Client, error) {
	env := make([]string, 0, len(cfg.DriverEnv)+len(extraEnv))
	env = append(env, cfg.DriverEnv...)
	env = append(env, extraEnv...)

	cc := sandboxdriver.ClientConfig{
		Command:                       cfg.DriverBin,
		Args:                          cfg.DriverArgs,
		Dir:                           cfg.DriverDir,
		Env:                           env,
		KeepaliveInterval:             cfg.KeepaliveInterval,
		AllowShortKeepaliveForTesting: cfg.KeepaliveInterval < sandboxdriver.MinKeepaliveInterval,
		DisableKeepalive:              disableKA,
		ClientName:                    "tawl-conformance",
		ClientVersion:                 "1.0.0",
	}
	return sandboxdriver.StartClient(ctx, cc)
}

func checkHandshakeVersionCompatibility(ctx context.Context, cfg Config, rep *Report) (string, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", fmt.Errorf("start driver: %w", err)
	}
	defer func() { _ = c.Close() }()

	hs, err := c.Handshake(ctx)
	if err != nil {
		return "", fmt.Errorf("driver.handshake: %w (stderr=%q)", err, strings.TrimSpace(c.Stderr()))
	}
	if hs.ProtocolVersion != sandboxdriver.ProtocolVersion {
		return "", fmt.Errorf("protocol_version=%q, want %q", hs.ProtocolVersion, sandboxdriver.ProtocolVersion)
	}
	if strings.TrimSpace(hs.Name) == "" {
		return "", errors.New("driver.handshake returned empty name")
	}
	if len(hs.IsolationLevels) == 0 {
		return "", errors.New("driver.handshake returned empty isolation_levels")
	}
	maxIso, ok := sandboxdriver.MaxIsolationLevel(hs.IsolationLevels)
	if !ok {
		return "", fmt.Errorf("driver.handshake returned no valid isolation levels: %v", hs.IsolationLevels)
	}
	maxRank, _ := sandboxdriver.IsolationRank(maxIso)
	wantRank, _ := sandboxdriver.IsolationRank(cfg.ExpectedIsolation)
	if maxRank < wantRank {
		return "", fmt.Errorf("driver max isolation %s < expected %s", maxIso, cfg.ExpectedIsolation)
	}
	if hs.KeepaliveIntervalSec != 0 && (hs.KeepaliveIntervalSec < 60 || hs.KeepaliveIntervalSec > 120) {
		return "", fmt.Errorf("keepalive_interval_sec=%d outside mandatory [60, 120] window", hs.KeepaliveIntervalSec)
	}

	rep.DriverName = hs.Name
	rep.DriverVersion = hs.DriverVersion
	rep.ProtocolVersion = hs.ProtocolVersion
	rep.IsolationLevels = append([]string(nil), hs.IsolationLevels...)

	// Mismatched protocol version MUST be rejected cleanly with ErrUnsupportedVersion.
	if _, merr := c.HandshakeVersion(ctx, "tawl.sandbox.driver/v999"); !errors.Is(merr, sandboxdriver.ErrUnsupportedVersion) {
		return "", fmt.Errorf("mismatched protocol version: want ErrUnsupportedVersion, got %v", merr)
	}

	return fmt.Sprintf("driver=%s@%s protocol=%s isolation=%v", hs.Name, hs.DriverVersion, hs.ProtocolVersion, hs.IsolationLevels), nil
}

func checkSandboxLifecycleAndIsolation(ctx context.Context, cfg Config, _ *Report) (string, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()

	hs, err := c.Handshake(ctx)
	if err != nil {
		return "", fmt.Errorf("handshake: %w", err)
	}

	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", fmt.Errorf("sandbox.create: %w", err)
	}
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), created.SandboxID)
	}()

	if strings.TrimSpace(created.SandboxID) == "" {
		return "", errors.New("sandbox.create returned empty sandbox_id")
	}
	if created.State != sandboxdriver.StateRunning {
		return "", fmt.Errorf("sandbox.create state=%q, want %q", created.State, sandboxdriver.StateRunning)
	}
	gotRank, ok := sandboxdriver.IsolationRank(created.RealizedIsolation)
	wantRank, _ := sandboxdriver.IsolationRank(cfg.ExpectedIsolation)
	if !ok || gotRank < wantRank {
		return "", fmt.Errorf("sandbox.create realized_isolation=%q below expected %s", created.RealizedIsolation, cfg.ExpectedIsolation)
	}

	st, err := c.SandboxStatus(ctx, created.SandboxID)
	if err != nil {
		return "", fmt.Errorf("sandbox.status: %w", err)
	}
	if st.State != sandboxdriver.StateRunning {
		return "", fmt.Errorf("sandbox.status state=%q, want running", st.State)
	}
	if st.ObservedAt.IsZero() {
		return "", errors.New("sandbox.status missing observed_at timestamp")
	}

	if hs.Capabilities.SuspendResume {
		sus, err := c.SuspendSandbox(ctx, created.SandboxID)
		if err != nil {
			return "", fmt.Errorf("sandbox.suspend: %w", err)
		}
		if sus.State != sandboxdriver.StateSuspended {
			return "", fmt.Errorf("sandbox.suspend state=%q, want suspended", sus.State)
		}
		res, err := c.ResumeSandbox(ctx, created.SandboxID)
		if err != nil {
			return "", fmt.Errorf("sandbox.resume: %w", err)
		}
		if res.State != sandboxdriver.StateRunning {
			return "", fmt.Errorf("sandbox.resume state=%q, want running", res.State)
		}
	} else {
		if _, err := c.SuspendSandbox(ctx, created.SandboxID); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			return "", fmt.Errorf("sandbox.suspend without capability: want ErrNotSupported, got %v", err)
		}
	}

	// Destroy must be idempotent.
	if _, err := c.DestroySandbox(ctx, created.SandboxID); err != nil {
		return "", fmt.Errorf("first sandbox.destroy: %w", err)
	}
	if _, err := c.DestroySandbox(ctx, created.SandboxID); err != nil {
		return "", fmt.Errorf("second (idempotent) sandbox.destroy: %w", err)
	}

	// Post-destroy status must never claim running.
	post, postErr := c.SandboxStatus(ctx, created.SandboxID)
	if postErr == nil && post.State == sandboxdriver.StateRunning {
		return "", errors.New("sandbox.status reported running after sandbox.destroy")
	}
	if postErr != nil && !errors.Is(postErr, sandboxdriver.ErrNotFound) {
		return "", fmt.Errorf("unexpected post-destroy sandbox.status error: %w", postErr)
	}

	return fmt.Sprintf("sandbox=%s realized=%s suspend_resume=%v", created.SandboxID, created.RealizedIsolation, hs.Capabilities.SuspendResume), nil
}

func checkC2Operations(ctx context.Context, cfg Config, _ *Report) (string, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()

	if _, err := c.Handshake(ctx); err != nil {
		return "", fmt.Errorf("handshake: %w", err)
	}
	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", fmt.Errorf("sandbox.create: %w", err)
	}
	sbID := created.SandboxID
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), sbID)
	}()

	// 1. exec.run (stdout, stderr, exit code, truncation)
	execResp, err := c.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", "printf 'out-ok'; printf 'err-ok' >&2"},
	})
	if err != nil {
		return "", fmt.Errorf("exec.run: %w", err)
	}
	if execResp.ExitCode != 0 {
		return "", fmt.Errorf("exec.run exit_code=%d, want 0", execResp.ExitCode)
	}
	gotOut, err := base64.StdEncoding.DecodeString(execResp.StdoutB64)
	if err != nil || string(gotOut) != "out-ok" {
		return "", fmt.Errorf("exec.run stdout=%q err=%v, want %q", string(gotOut), err, "out-ok")
	}
	gotErr, err := base64.StdEncoding.DecodeString(execResp.StderrB64)
	if err != nil || string(gotErr) != "err-ok" {
		return "", fmt.Errorf("exec.run stderr=%q err=%v, want %q", string(gotErr), err, "err-ok")
	}

	nzResp, err := c.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", "exit 7"},
	})
	if err != nil || nzResp.ExitCode != 7 {
		return "", fmt.Errorf("exec.run exit 7: exit=%d err=%v", nzResp.ExitCode, err)
	}

	truncResp, err := c.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID:      sbID,
		Argv:           []string{"/bin/sh", "-c", "head -c 2048 /dev/zero | tr '\\0' 'A'"},
		MaxOutputBytes: 128,
	})
	if err != nil {
		return "", fmt.Errorf("exec.run bounded output: %w", err)
	}
	truncBytes, _ := base64.StdEncoding.DecodeString(truncResp.StdoutB64)
	if !truncResp.Truncated || len(truncBytes) > 128 {
		return "", fmt.Errorf("exec.run output cap failed: truncated=%v len=%d", truncResp.Truncated, len(truncBytes))
	}

	// 2. fs.write, fs.read, fs.edit, path traversal rejection
	origText := "alpha\nbeta\ngamma\n"
	wResp, err := c.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID:  sbID,
		Path:       "src/sample.txt",
		DataB64:    base64.StdEncoding.EncodeToString([]byte(origText)),
		Mode:       0o644,
		CreateDirs: true,
	})
	if err != nil || wResp.BytesWritten != int64(len(origText)) {
		return "", fmt.Errorf("fs.write: resp=%+v err=%v", wResp, err)
	}

	rResp, err := c.FSRead(ctx, sandboxdriver.FSReadReq{
		SandboxID: sbID,
		Path:      "src/sample.txt",
		Offset:    6,
		Limit:     4,
	})
	if err != nil {
		return "", fmt.Errorf("fs.read: %w", err)
	}
	rBytes, _ := base64.StdEncoding.DecodeString(rResp.DataB64)
	if string(rBytes) != "beta" || !rResp.Truncated {
		return "", fmt.Errorf("fs.read slice=%q truncated=%v, want beta/true", string(rBytes), rResp.Truncated)
	}

	eResp, err := c.FSEdit(ctx, sandboxdriver.FSEditReq{
		SandboxID: sbID,
		Path:      "src/sample.txt",
		Edits:     []sandboxdriver.FSEditOp{{OldText: "beta", NewText: "BETA"}},
	})
	if err != nil || eResp.Replacements != 1 {
		return "", fmt.Errorf("fs.edit: resp=%+v err=%v", eResp, err)
	}
	rFull, err := c.FSRead(ctx, sandboxdriver.FSReadReq{SandboxID: sbID, Path: "src/sample.txt"})
	if err != nil {
		return "", fmt.Errorf("fs.read after edit: %w", err)
	}
	fullBytes, _ := base64.StdEncoding.DecodeString(rFull.DataB64)
	if string(fullBytes) != "alpha\nBETA\ngamma\n" {
		return "", fmt.Errorf("fs.edit content=%q", string(fullBytes))
	}

	if _, err := c.FSRead(ctx, sandboxdriver.FSReadReq{SandboxID: sbID, Path: "../outside.txt"}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		return "", fmt.Errorf("fs.read traversal: want ErrPathViolation, got %v", err)
	}

	// 3. fs.upload & fs.download
	payload := []byte("uploaded-conformance-payload\n")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	if _, err := c.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: sbID,
		DestPath:  "uploads/data.txt",
		DataB64:   base64.StdEncoding.EncodeToString(payload),
		Mode:      0o644,
		SHA256:    "0000000000000000000000000000000000000000000000000000000000000000",
	}); err == nil {
		return "", errors.New("fs.upload accepted mismatched sha256")
	}

	if _, err := c.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: sbID,
		DestPath:  "../escape-upload.txt",
		DataB64:   base64.StdEncoding.EncodeToString(payload),
	}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		return "", fmt.Errorf("fs.upload traversal: want ErrPathViolation, got %v", err)
	}

	uResp, err := c.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: sbID,
		DestPath:  "uploads/data.txt",
		DataB64:   base64.StdEncoding.EncodeToString(payload),
		Mode:      0o644,
		SHA256:    hexSum,
	})
	if err != nil || uResp.SHA256 != hexSum {
		return "", fmt.Errorf("fs.upload: resp=%+v err=%v", uResp, err)
	}

	dResp, err := c.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID: sbID,
		Paths:     []string{"uploads/data.txt"},
	})
	if err != nil || len(dResp.Entries) != 1 {
		return "", fmt.Errorf("fs.download: entries=%d err=%v", len(dResp.Entries), err)
	}
	dlBytes, err := base64.StdEncoding.DecodeString(dResp.Entries[0].DataB64)
	if err != nil || !bytes.Equal(dlBytes, payload) {
		return "", fmt.Errorf("fs.download payload mismatch: got %q err=%v", string(dlBytes), err)
	}

	// 4. pty.open / pty.resize / pty.write / pty.output / pty.exit / pty.close
	ptyResp, err := c.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh"},
		Cols:      80,
		Rows:      24,
	})
	if err != nil || ptyResp.PTYID == "" {
		return "", fmt.Errorf("pty.open: resp=%+v err=%v", ptyResp, err)
	}

	var outMu sync.Mutex
	var ptyOut bytes.Buffer
	exitCh := make(chan sandboxdriver.PTYExitNotif, 1)
	unsub := c.SubscribePTY(
		ptyResp.PTYID,
		func(n sandboxdriver.PTYOutputNotif) {
			if raw, derr := base64.StdEncoding.DecodeString(n.DataB64); derr == nil {
				outMu.Lock()
				ptyOut.Write(raw)
				outMu.Unlock()
			}
		},
		func(n sandboxdriver.PTYExitNotif) {
			select {
			case exitCh <- n:
			default:
			}
		},
		nil,
	)
	defer unsub()

	if _, err := c.PTYResize(ctx, sandboxdriver.PTYResizeReq{
		SandboxID: sbID,
		PTYID:     ptyResp.PTYID,
		Cols:      100,
		Rows:      30,
	}); err != nil {
		return "", fmt.Errorf("pty.resize: %w", err)
	}

	cmdText := "echo PTY_CONFORMANCE_OK\nexit 0\n"
	if _, err := c.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
		SandboxID: sbID,
		PTYID:     ptyResp.PTYID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte(cmdText)),
	}); err != nil {
		return "", fmt.Errorf("pty.write: %w", err)
	}

	select {
	case ex := <-exitCh:
		if ex.ExitCode != 0 {
			return "", fmt.Errorf("pty.exit code=%d err=%q", ex.ExitCode, ex.Error)
		}
	case <-time.After(10 * time.Second):
		return "", errors.New("timed out waiting for pty.exit notification")
	case <-ctx.Done():
		return "", ctx.Err()
	}

	outMu.Lock()
	gotPTY := ptyOut.String()
	outMu.Unlock()
	if !strings.Contains(gotPTY, "PTY_CONFORMANCE_OK") {
		return "", fmt.Errorf("pty.output missing sentinel: got %q", gotPTY)
	}

	if _, err := c.PTYClose(ctx, sandboxdriver.PTYCloseReq{
		SandboxID: sbID,
		PTYID:     ptyResp.PTYID,
	}); err != nil {
		return "", fmt.Errorf("pty.close: %w", err)
	}

	return "exec, fs.read/write/edit, fs.upload/download, and pty.* verified", nil
}

func checkGitInternalsDownload(ctx context.Context, cfg Config, _ *Report) (string, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()

	if _, err := c.Handshake(ctx); err != nil {
		return "", fmt.Errorf("handshake: %w", err)
	}
	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", fmt.Errorf("sandbox.create: %w", err)
	}
	sbID := created.SandboxID
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), sbID)
	}()

	const (
		headContent   = "ref: refs/heads/main\n"
		configContent = "[core]\n\trepositoryformatversion = 0\n"
		hookContent   = "#!/bin/sh\necho conformance-hook\n"
	)
	setupCmd := `mkdir -p .git/hooks && ` +
		`printf 'ref: refs/heads/main\n' > .git/HEAD && ` +
		`printf '[core]\n\trepositoryformatversion = 0\n' > .git/config && ` +
		`printf '#!/bin/sh\necho conformance-hook\n' > .git/hooks/pre-commit && ` +
		`chmod +x .git/hooks/pre-commit`
	er, err := c.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", setupCmd},
	})
	if err != nil || er.ExitCode != 0 {
		return "", fmt.Errorf("setup .git internals failed: exit=%d err=%v", er.ExitCode, err)
	}

	dl, err := c.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:           sbID,
		IncludeGitInternals: true,
	})
	if err != nil {
		return "", fmt.Errorf("fs.download(include_git_internals=true): %w", err)
	}

	byPath := make(map[string]sandboxdriver.DownloadEntry, len(dl.Entries))
	for _, e := range dl.Entries {
		byPath[e.Path] = e
	}

	dotGit, ok := byPath[".git"]
	if !ok || dotGit.Kind != "dir" {
		return "", fmt.Errorf("fs.download(include_git_internals=true) missing .git dir entry (got ok=%v kind=%q)", ok, dotGit.Kind)
	}

	verifyFile := func(p, wantContent string) error {
		e, exists := byPath[p]
		if !exists || e.Kind != "file" {
			return fmt.Errorf("fs.download(include_git_internals=true) missing %s file entry (got ok=%v kind=%q)", p, exists, e.Kind)
		}
		raw, derr := base64.StdEncoding.DecodeString(e.DataB64)
		if derr != nil {
			return fmt.Errorf("decode %s: %w", p, derr)
		}
		if string(raw) != wantContent {
			return fmt.Errorf("%s content mismatch: got %q, want %q", p, string(raw), wantContent)
		}
		sum := sha256.Sum256(raw)
		wantHash := hex.EncodeToString(sum[:])
		if e.SHA256 == "" || !strings.EqualFold(e.SHA256, wantHash) {
			return fmt.Errorf("%s sha256 mismatch: got %q, want %q", p, e.SHA256, wantHash)
		}
		return nil
	}
	if err := verifyFile(".git/HEAD", headContent); err != nil {
		return "", err
	}
	if err := verifyFile(".git/config", configContent); err != nil {
		return "", err
	}
	if err := verifyFile(".git/hooks/pre-commit", hookContent); err != nil {
		return "", err
	}

	return "verified .git, .git/HEAD, .git/config, and .git/hooks/pre-commit with SHA-256 digests", nil
}

func checkStreamKeepalive(ctx context.Context, cfg Config, _ *Report) (string, error) {
	c, err := startDriver(ctx, cfg, nil, false)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()

	if _, err := c.Handshake(ctx); err != nil {
		return "", fmt.Errorf("handshake: %w", err)
	}
	kaResp, err := c.Keepalive(ctx)
	if err != nil {
		return "", fmt.Errorf("explicit stream.keepalive: %w", err)
	}
	if kaResp.Seq == 0 || kaResp.ReceivedAt.IsZero() {
		return "", fmt.Errorf("invalid stream.keepalive response: %+v", kaResp)
	}

	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", fmt.Errorf("sandbox.create: %w", err)
	}
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), created.SandboxID)
	}()

	before := c.KeepaliveCount()
	sleepDur := cfg.KeepaliveInterval * 3
	if sleepDur < 350*time.Millisecond {
		sleepDur = 350 * time.Millisecond
	}
	sleepSec := fmt.Sprintf("%.2f", sleepDur.Seconds())
	execResp, err := c.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: created.SandboxID,
		Argv:      []string{"/bin/sh", "-c", "sleep " + sleepSec + " && echo KA_EXEC_OK"},
	})
	if err != nil || execResp.ExitCode != 0 {
		return "", fmt.Errorf("exec during keepalive failed: exit=%d err=%v", execResp.ExitCode, err)
	}
	after := c.KeepaliveCount()
	if after <= before {
		return "", fmt.Errorf("expected periodic keepalives during long-running exec (before=%d after=%d)", before, after)
	}
	return fmt.Sprintf("keepalives=%d during exec", after-before), nil
}

func checkSecretEnvScrubbing(ctx context.Context, cfg Config, _ *Report) (string, error) {
	hostSecrets := map[string]string{
		"ANTHROPIC_API_KEY":     "canary-host-anthropic-secret-991",
		"AWS_SECRET_ACCESS_KEY": "canary-host-aws-secret-992",
		"TAWL_AUTH_TOKEN":       "canary-host-tawl-token-993",
		"OPENAI_API_KEY":        "canary-host-openai-secret-994",
		"GITHUB_TOKEN":          "canary-host-github-token-995",
	}
	var hostExtra []string
	for k, v := range hostSecrets {
		hostExtra = append(hostExtra, k+"="+v)
	}

	c, err := startDriver(ctx, cfg, hostExtra, true)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()

	if _, err := c.Handshake(ctx); err != nil {
		return "", fmt.Errorf("handshake: %w", err)
	}

	// Send both a benign variable and secret variables through Client (scrubbed at client)
	// AND test direct raw RPC to verify driver-side scrubbing as defense-in-depth.
	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
		Env: map[string]string{
			"TAWL_CONFORMANCE_OK":   "yes",
			"ANTHROPIC_API_KEY":     "canary-create-anthropic-771",
			"AWS_SECRET_ACCESS_KEY": "canary-create-aws-772",
			"TAWL_AUTH_TOKEN":       "canary-create-tawl-773",
		},
	})
	if err != nil {
		return "", fmt.Errorf("sandbox.create: %w", err)
	}
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), created.SandboxID)
	}()

	// Raw Call bypasses Client.ExecRun scrubbing to verify the driver itself does not
	// forward forbidden secret env vars into the sandbox process.
	var execResp sandboxdriver.ExecRunResp
	err = c.Call(ctx, sandboxdriver.MethodExecRun, sandboxdriver.ExecRunReq{
		SandboxID: created.SandboxID,
		Argv:      []string{"/bin/sh", "-c", "env"},
		Env: map[string]string{
			"TAWL_EXEC_BENIGN":      "ok",
			"ANTHROPIC_API_KEY":     "canary-raw-anthropic-881",
			"AWS_SECRET_ACCESS_KEY": "canary-raw-aws-882",
			"TAWL_AUTH_TOKEN":       "canary-raw-tawl-883",
			"DB_PASSWORD":           "canary-raw-password-884",
		},
	}, &execResp)
	if err != nil {
		// Rejecting secret env with ErrSecretRejected is also conformant!
		if !errors.Is(err, sandboxdriver.ErrSecretRejected) {
			return "", fmt.Errorf("raw exec.run: %w", err)
		}
		// Now run clean env inspection to confirm host secrets did not leak.
		execResp, err = c.ExecRun(ctx, sandboxdriver.ExecRunReq{
			SandboxID: created.SandboxID,
			Argv:      []string{"/bin/sh", "-c", "env"},
			Env:       map[string]string{"TAWL_EXEC_BENIGN": "ok"},
		})
		if err != nil {
			return "", fmt.Errorf("clean exec.run: %w", err)
		}
	}
	if execResp.ExitCode != 0 {
		return "", fmt.Errorf("env inspection exited %d", execResp.ExitCode)
	}
	rawEnv, err := base64.StdEncoding.DecodeString(execResp.StdoutB64)
	if err != nil {
		return "", fmt.Errorf("decode env output: %w", err)
	}
	envText := string(rawEnv)

	if !strings.Contains(envText, "TAWL_CONFORMANCE_OK=yes") {
		return "", fmt.Errorf("benign sandbox env missing from output: %q", envText)
	}

	forbiddenNeedles := []string{
		"canary-host-",
		"canary-create-",
		"canary-raw-",
		"ANTHROPIC_API_KEY=",
		"AWS_SECRET_ACCESS_KEY=",
		"TAWL_AUTH_TOKEN=",
		"OPENAI_API_KEY=",
		"GITHUB_TOKEN=",
		"DB_PASSWORD=",
	}
	for _, needle := range forbiddenNeedles {
		if strings.Contains(envText, needle) {
			return "", fmt.Errorf("secret leaked into remote sandbox env (matched %q)", needle)
		}
	}

	return "verified zero host or caller secrets present inside sandbox", nil
}
