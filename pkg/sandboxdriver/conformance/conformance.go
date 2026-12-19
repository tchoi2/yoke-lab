// Package conformance provides a reusable, vendor-neutral test suite that any
// external sandbox driver binary can run to verify full compliance with the
// published yoke.sandbox.driver/v1 protocol.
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

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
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
	// KnownEgressProfile optionally names a configured egress profile for the
	// named_egress_profiles and egress_credential_injection checks when the driver
	// advertises those capabilities. If empty, the suite uses the first profile
	// advertised in HandshakeResp.EgressProfiles or falls back to "offline".
	KnownEgressProfile string

	// SleepFaultDir is the directory the driver reads one-shot sleep fault files
	// from (<sandbox_id>.json). When set, the suite injects faults by writing
	// there; when empty, the fault-driven sleep checks report skipped ("needs
	// fault hook"). Only used when the driver advertises capabilities.sleep_tiers.
	SleepFaultDir string
	// SleepTiersRequired lists tiers the driver must advertise; the
	// sleep_tiers_advertisement check fails if any is missing.
	SleepTiersRequired []string
	// ClockSleep and ClockBound are the suspended wait and the allowed guest
	// clock error for the clock-step check that arrives with the warm tier. The
	// hot and cold checks do not read them.
	ClockSleep time.Duration
	ClockBound time.Duration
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

	// sleepCaps is the sleep_tiers capability seen at handshake. It is nil for a
	// driver that advertises no tiers, in which case the sleep-tier checks are
	// not part of the run at all and the report is the legacy one.
	sleepCaps *sandboxdriver.SleepTiersCapability
}

type checkFn struct {
	name string
	fn   func(context.Context, Config, *Report) (string, bool, error)
}

// Run executes the full yoke.sandbox.driver/v1 conformance suite against cfg.DriverBin.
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

	checks := []checkFn{
		{"handshake_version_compatibility", checkHandshakeVersionCompatibility},
		{"sandbox_lifecycle_and_isolation", checkSandboxLifecycleAndIsolation},
		{"c2_exec_fs_upload_download_pty", checkC2Operations},
		{"git_internals_download", checkGitInternalsDownload},
		{"stream_keepalive", checkStreamKeepalive},
		{"secret_env_scrubbing", checkSecretEnvScrubbing},
		{"stream_resume", checkStreamResume},
		{"named_egress_profiles", checkNamedEgressProfiles},
		{"egress_credential_injection", checkEgressCredentialInjection},
		{"proc_spawn", checkProcSpawn},
	}

	allPassed := true
	var firstErr error
	runChecks := func(list []checkFn) {
		for _, chk := range list {
			cStart := time.Now()
			detail, skipped, err := chk.fn(runCtx, cfg, &rep)
			res := CheckResult{
				Name:     chk.name,
				Passed:   err == nil,
				Skipped:  skipped,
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
	}
	runChecks(checks)
	// The sleep-tier checks join the run only for a driver that advertised
	// capabilities.sleep_tiers at handshake; every other driver's run and report
	// are exactly the legacy ones.
	if rep.sleepCaps != nil {
		runChecks(sleepTierChecks())
	} else if len(cfg.SleepTiersRequired) > 0 {
		// A driver required to serve tiers must not pass by advertising none: the
		// advertisement check records the failure.
		runChecks(sleepTierChecks()[:1])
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
		ClientName:                    "yoke-conformance",
		ClientVersion:                 "1.0.0",
	}
	return sandboxdriver.StartClient(ctx, cc)
}

func checkHandshakeVersionCompatibility(ctx context.Context, cfg Config, rep *Report) (string, bool, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", false, fmt.Errorf("start driver: %w", err)
	}
	defer func() { _ = c.Close() }()

	hs, err := c.Handshake(ctx)
	if err != nil {
		return "", false, fmt.Errorf("driver.handshake: %w (stderr=%q)", err, strings.TrimSpace(c.Stderr()))
	}
	if hs.ProtocolVersion != sandboxdriver.ProtocolVersion {
		return "", false, fmt.Errorf("protocol_version=%q, want %q", hs.ProtocolVersion, sandboxdriver.ProtocolVersion)
	}
	if strings.TrimSpace(hs.Name) == "" {
		return "", false, errors.New("driver.handshake returned empty name")
	}
	if len(hs.IsolationLevels) == 0 {
		return "", false, errors.New("driver.handshake returned empty isolation_levels")
	}
	maxIso, ok := sandboxdriver.MaxIsolationLevel(hs.IsolationLevels)
	if !ok {
		return "", false, fmt.Errorf("driver.handshake returned no valid isolation levels: %v", hs.IsolationLevels)
	}
	maxRank, _ := sandboxdriver.IsolationRank(maxIso)
	wantRank, _ := sandboxdriver.IsolationRank(cfg.ExpectedIsolation)
	if maxRank < wantRank {
		return "", false, fmt.Errorf("driver max isolation %s < expected %s", maxIso, cfg.ExpectedIsolation)
	}
	if hs.KeepaliveIntervalSec != 0 && (hs.KeepaliveIntervalSec < 60 || hs.KeepaliveIntervalSec > 120) {
		return "", false, fmt.Errorf("keepalive_interval_sec=%d outside mandatory [60, 120] window", hs.KeepaliveIntervalSec)
	}
	if !sandboxdriver.IsValidPathPolicy(hs.Capabilities.PathPolicy) {
		return "", false, fmt.Errorf("driver.handshake returned invalid capabilities.path_policy %q", hs.Capabilities.PathPolicy)
	}

	rep.DriverName = hs.Name
	rep.DriverVersion = hs.DriverVersion
	rep.ProtocolVersion = hs.ProtocolVersion
	rep.IsolationLevels = append([]string(nil), hs.IsolationLevels...)
	rep.sleepCaps = hs.Capabilities.SleepTiers

	// Mismatched protocol version MUST be rejected cleanly with ErrUnsupportedVersion.
	if _, merr := c.HandshakeVersion(ctx, "yoke.sandbox.driver/v999"); !errors.Is(merr, sandboxdriver.ErrUnsupportedVersion) {
		return "", false, fmt.Errorf("mismatched protocol version: want ErrUnsupportedVersion, got %v", merr)
	}

	return fmt.Sprintf("driver=%s@%s protocol=%s isolation=%v path_policy=%q git_workspace=%v",
		hs.Name, hs.DriverVersion, hs.ProtocolVersion, hs.IsolationLevels, hs.Capabilities.PathPolicy, hs.Capabilities.SupportsGitWorkspace()), false, nil
}

func checkSandboxLifecycleAndIsolation(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = c.Close() }()

	hs, err := c.Handshake(ctx)
	if err != nil {
		return "", false, fmt.Errorf("handshake: %w", err)
	}

	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.create: %w", err)
	}
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), created.SandboxID)
	}()

	if strings.TrimSpace(created.SandboxID) == "" {
		return "", false, errors.New("sandbox.create returned empty sandbox_id")
	}
	if created.State != sandboxdriver.StateRunning {
		return "", false, fmt.Errorf("sandbox.create state=%q, want %q", created.State, sandboxdriver.StateRunning)
	}
	gotRank, ok := sandboxdriver.IsolationRank(created.RealizedIsolation)
	wantRank, _ := sandboxdriver.IsolationRank(cfg.ExpectedIsolation)
	if !ok || gotRank < wantRank {
		return "", false, fmt.Errorf("sandbox.create realized_isolation=%q below expected %s", created.RealizedIsolation, cfg.ExpectedIsolation)
	}
	if created.Attestation != nil {
		if !sandboxdriver.IsValidAttestationSource(created.Attestation.Source) {
			return "", false, fmt.Errorf("sandbox.create returned invalid attestation.source %q", created.Attestation.Source)
		}
		if created.Attestation.Tier != "" {
			if !sandboxdriver.IsValidIsolationLevel(created.Attestation.Tier) {
				return "", false, fmt.Errorf("sandbox.create returned invalid attestation.tier %q", created.Attestation.Tier)
			}
			attRank, _ := sandboxdriver.IsolationRank(created.Attestation.Tier)
			if attRank < wantRank || attRank < gotRank {
				return "", false, fmt.Errorf("sandbox.create attestation.tier %q contradicts expected %s / realized %s",
					created.Attestation.Tier, cfg.ExpectedIsolation, created.RealizedIsolation)
			}
		}
	}

	st, err := c.SandboxStatus(ctx, created.SandboxID)
	if err != nil {
		return "", false, fmt.Errorf("sandbox.status: %w", err)
	}
	if st.State != sandboxdriver.StateRunning {
		return "", false, fmt.Errorf("sandbox.status state=%q, want running", st.State)
	}
	if st.ObservedAt.IsZero() {
		return "", false, errors.New("sandbox.status missing observed_at timestamp")
	}
	if st.Attestation != nil {
		if !sandboxdriver.IsValidAttestationSource(st.Attestation.Source) {
			return "", false, fmt.Errorf("sandbox.status returned invalid attestation.source %q", st.Attestation.Source)
		}
		if created.Attestation != nil &&
			created.Attestation.Source == sandboxdriver.AttestationSourceControlPlane &&
			st.Attestation.Source != sandboxdriver.AttestationSourceControlPlane {
			return "", false, fmt.Errorf("sandbox.status downgraded attestation.source from %q to %q",
				created.Attestation.Source, st.Attestation.Source)
		}
		if st.Attestation.Tier != "" {
			if !sandboxdriver.IsValidIsolationLevel(st.Attestation.Tier) {
				return "", false, fmt.Errorf("sandbox.status returned invalid attestation.tier %q", st.Attestation.Tier)
			}
			stTierRank, _ := sandboxdriver.IsolationRank(st.Attestation.Tier)
			if stTierRank < wantRank || stTierRank < gotRank {
				return "", false, fmt.Errorf("sandbox.status attestation.tier %q contradicts expected %s / realized %s",
					st.Attestation.Tier, cfg.ExpectedIsolation, created.RealizedIsolation)
			}
			if created.Attestation != nil && created.Attestation.Tier != "" {
				if createdTierRank, ok := sandboxdriver.IsolationRank(created.Attestation.Tier); ok && stTierRank < createdTierRank {
					return "", false, fmt.Errorf("sandbox.status downgraded attestation.tier from %q to %q",
						created.Attestation.Tier, st.Attestation.Tier)
				}
			}
		}
	}

	if hs.Capabilities.SuspendResume {
		sus, err := c.SuspendSandbox(ctx, created.SandboxID)
		if err != nil {
			return "", false, fmt.Errorf("sandbox.suspend: %w", err)
		}
		if sus.State != sandboxdriver.StateSuspended {
			return "", false, fmt.Errorf("sandbox.suspend state=%q, want suspended", sus.State)
		}
		res, err := c.ResumeSandbox(ctx, created.SandboxID)
		if err != nil {
			return "", false, fmt.Errorf("sandbox.resume: %w", err)
		}
		if res.State != sandboxdriver.StateRunning {
			return "", false, fmt.Errorf("sandbox.resume state=%q, want running", res.State)
		}
	} else {
		if _, err := c.SuspendSandbox(ctx, created.SandboxID); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			return "", false, fmt.Errorf("sandbox.suspend without capability: want ErrNotSupported, got %v", err)
		}
	}

	// Destroy must be idempotent.
	if _, err := c.DestroySandbox(ctx, created.SandboxID); err != nil {
		return "", false, fmt.Errorf("first sandbox.destroy: %w", err)
	}
	if _, err := c.DestroySandbox(ctx, created.SandboxID); err != nil {
		return "", false, fmt.Errorf("second (idempotent) sandbox.destroy: %w", err)
	}

	// Post-destroy status must never claim running.
	post, postErr := c.SandboxStatus(ctx, created.SandboxID)
	if postErr == nil && post.State == sandboxdriver.StateRunning {
		return "", false, errors.New("sandbox.status reported running after sandbox.destroy")
	}
	if postErr != nil && !errors.Is(postErr, sandboxdriver.ErrNotFound) {
		return "", false, fmt.Errorf("unexpected post-destroy sandbox.status error: %w", postErr)
	}

	attDetail := "none"
	if created.Attestation != nil {
		attDetail = created.Attestation.Source
	}
	return fmt.Sprintf("sandbox=%s realized=%s attestation=%s suspend_resume=%v",
		created.SandboxID, created.RealizedIsolation, attDetail, hs.Capabilities.SuspendResume), false, nil
}

func checkC2Operations(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = c.Close() }()

	if _, err := c.Handshake(ctx); err != nil {
		return "", false, fmt.Errorf("handshake: %w", err)
	}
	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.create: %w", err)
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
		return "", false, fmt.Errorf("exec.run: %w", err)
	}
	if execResp.ExitCode != 0 {
		return "", false, fmt.Errorf("exec.run exit_code=%d, want 0", execResp.ExitCode)
	}
	gotOut, err := base64.StdEncoding.DecodeString(execResp.StdoutB64)
	if err != nil || string(gotOut) != "out-ok" {
		return "", false, fmt.Errorf("exec.run stdout=%q err=%v, want %q", string(gotOut), err, "out-ok")
	}
	gotErr, err := base64.StdEncoding.DecodeString(execResp.StderrB64)
	if err != nil || string(gotErr) != "err-ok" {
		return "", false, fmt.Errorf("exec.run stderr=%q err=%v, want %q", string(gotErr), err, "err-ok")
	}

	nzResp, err := c.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", "exit 7"},
	})
	if err != nil || nzResp.ExitCode != 7 {
		return "", false, fmt.Errorf("exec.run exit 7: exit=%d err=%v", nzResp.ExitCode, err)
	}

	truncResp, err := c.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID:      sbID,
		Argv:           []string{"/bin/sh", "-c", "head -c 2048 /dev/zero | tr '\\0' 'A'"},
		MaxOutputBytes: 128,
	})
	if err != nil {
		return "", false, fmt.Errorf("exec.run bounded output: %w", err)
	}
	truncBytes, _ := base64.StdEncoding.DecodeString(truncResp.StdoutB64)
	if !truncResp.Truncated || len(truncBytes) > 128 {
		return "", false, fmt.Errorf("exec.run output cap failed: truncated=%v len=%d", truncResp.Truncated, len(truncBytes))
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
		return "", false, fmt.Errorf("fs.write: resp=%+v err=%v", wResp, err)
	}

	rResp, err := c.FSRead(ctx, sandboxdriver.FSReadReq{
		SandboxID: sbID,
		Path:      "src/sample.txt",
		Offset:    6,
		Limit:     4,
	})
	if err != nil {
		return "", false, fmt.Errorf("fs.read: %w", err)
	}
	rBytes, _ := base64.StdEncoding.DecodeString(rResp.DataB64)
	if string(rBytes) != "beta" || !rResp.Truncated {
		return "", false, fmt.Errorf("fs.read slice=%q truncated=%v, want beta/true", string(rBytes), rResp.Truncated)
	}

	eResp, err := c.FSEdit(ctx, sandboxdriver.FSEditReq{
		SandboxID: sbID,
		Path:      "src/sample.txt",
		Edits:     []sandboxdriver.FSEditOp{{OldText: "beta", NewText: "BETA"}},
	})
	if err != nil || eResp.Replacements != 1 {
		return "", false, fmt.Errorf("fs.edit: resp=%+v err=%v", eResp, err)
	}
	rFull, err := c.FSRead(ctx, sandboxdriver.FSReadReq{SandboxID: sbID, Path: "src/sample.txt"})
	if err != nil {
		return "", false, fmt.Errorf("fs.read after edit: %w", err)
	}
	fullBytes, _ := base64.StdEncoding.DecodeString(rFull.DataB64)
	if string(fullBytes) != "alpha\nBETA\ngamma\n" {
		return "", false, fmt.Errorf("fs.edit content=%q", string(fullBytes))
	}

	if _, err := c.FSRead(ctx, sandboxdriver.FSReadReq{SandboxID: sbID, Path: "../outside.txt"}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		return "", false, fmt.Errorf("fs.read traversal: want ErrPathViolation, got %v", err)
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
		return "", false, errors.New("fs.upload accepted mismatched sha256")
	}

	if _, err := c.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: sbID,
		DestPath:  "../escape-upload.txt",
		DataB64:   base64.StdEncoding.EncodeToString(payload),
	}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		return "", false, fmt.Errorf("fs.upload traversal: want ErrPathViolation, got %v", err)
	}

	uResp, err := c.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: sbID,
		DestPath:  "uploads/data.txt",
		DataB64:   base64.StdEncoding.EncodeToString(payload),
		Mode:      0o644,
		SHA256:    hexSum,
	})
	if err != nil || uResp.SHA256 != hexSum {
		return "", false, fmt.Errorf("fs.upload: resp=%+v err=%v", uResp, err)
	}

	dResp, err := c.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID: sbID,
		Paths:     []string{"uploads/data.txt"},
	})
	if err != nil || len(dResp.Entries) != 1 {
		return "", false, fmt.Errorf("fs.download: entries=%d err=%v", len(dResp.Entries), err)
	}
	dlBytes, err := base64.StdEncoding.DecodeString(dResp.Entries[0].DataB64)
	if err != nil || !bytes.Equal(dlBytes, payload) {
		return "", false, fmt.Errorf("fs.download payload mismatch: got %q err=%v", string(dlBytes), err)
	}

	// 4. pty.open / pty.resize / pty.write / pty.output / pty.exit / pty.close
	ptyResp, err := c.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh"},
		Cols:      80,
		Rows:      24,
	})
	if err != nil || ptyResp.PTYID == "" {
		return "", false, fmt.Errorf("pty.open: resp=%+v err=%v", ptyResp, err)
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
		return "", false, fmt.Errorf("pty.resize: %w", err)
	}

	cmdText := "echo PTY_CONFORMANCE_OK\nexit 0\n"
	if _, err := c.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
		SandboxID: sbID,
		PTYID:     ptyResp.PTYID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte(cmdText)),
	}); err != nil {
		return "", false, fmt.Errorf("pty.write: %w", err)
	}

	select {
	case ex := <-exitCh:
		if ex.ExitCode != 0 {
			return "", false, fmt.Errorf("pty.exit code=%d err=%q", ex.ExitCode, ex.Error)
		}
	case <-time.After(10 * time.Second):
		return "", false, errors.New("timed out waiting for pty.exit notification")
	case <-ctx.Done():
		return "", false, ctx.Err()
	}

	outMu.Lock()
	gotPTY := ptyOut.String()
	outMu.Unlock()
	if !strings.Contains(gotPTY, "PTY_CONFORMANCE_OK") {
		return "", false, fmt.Errorf("pty.output missing sentinel: got %q", gotPTY)
	}

	if _, err := c.PTYClose(ctx, sandboxdriver.PTYCloseReq{
		SandboxID: sbID,
		PTYID:     ptyResp.PTYID,
	}); err != nil {
		return "", false, fmt.Errorf("pty.close: %w", err)
	}

	return "exec, fs.read/write/edit, fs.upload/download, and pty.* verified", false, nil
}

func checkGitInternalsDownload(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = c.Close() }()

	hs, err := c.Handshake(ctx)
	if err != nil {
		return "", false, fmt.Errorf("handshake: %w", err)
	}
	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.create: %w", err)
	}
	sbID := created.SandboxID
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), sbID)
	}()

	// Drivers explicitly advertising git_workspace=false opt out honestly, but MUST
	// reject include_git_internals, as_git_bundle, and fs.upload(is_bundle=true) with
	// ErrNotSupported (-32002) rather than silently succeeding and stripping `.git/` entries.
	// Use raw c.Call to probe wire-level driver enforcement directly.
	if !hs.Capabilities.SupportsGitWorkspace() {
		var dlResp sandboxdriver.FSDownloadResp
		if err := c.Call(ctx, sandboxdriver.MethodFSDownload, sandboxdriver.FSDownloadReq{
			SandboxID:           sbID,
			IncludeGitInternals: true,
		}, &dlResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			return "", false, fmt.Errorf("driver advertised git_workspace=false but fs.download(include_git_internals=true) returned %v, want ErrNotSupported", err)
		}
		if err := c.Call(ctx, sandboxdriver.MethodFSDownload, sandboxdriver.FSDownloadReq{
			SandboxID:   sbID,
			AsGitBundle: true,
		}, &dlResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			return "", false, fmt.Errorf("driver advertised git_workspace=false but fs.download(as_git_bundle=true) returned %v, want ErrNotSupported", err)
		}
		bundleBytes := []byte("conformance-bundle-probe")
		bundleSum := sha256.Sum256(bundleBytes)
		var upResp sandboxdriver.FSUploadResp
		if err := c.Call(ctx, sandboxdriver.MethodFSUpload, sandboxdriver.FSUploadReq{
			SandboxID: sbID,
			DestPath:  "probe.bundle",
			DataB64:   base64.StdEncoding.EncodeToString(bundleBytes),
			Mode:      0o644,
			SHA256:    hex.EncodeToString(bundleSum[:]),
			IsBundle:  true,
		}, &upResp); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			return "", false, fmt.Errorf("driver advertised git_workspace=false but fs.upload(is_bundle=true) returned %v, want ErrNotSupported", err)
		}
		return "skipped: driver advertises capabilities.git_workspace=false and rejects include_git_internals, as_git_bundle, and fs.upload(is_bundle=true) with ErrNotSupported", true, nil
	}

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
		return "", false, fmt.Errorf("setup .git internals failed: exit=%d err=%v", er.ExitCode, err)
	}

	dl, err := c.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:           sbID,
		IncludeGitInternals: true,
	})
	if err != nil {
		return "", false, fmt.Errorf("fs.download(include_git_internals=true): %w", err)
	}

	byPath := make(map[string]sandboxdriver.DownloadEntry, len(dl.Entries))
	for _, e := range dl.Entries {
		byPath[e.Path] = e
	}

	dotGit, ok := byPath[".git"]
	if !ok || dotGit.Kind != "dir" {
		return "", false, fmt.Errorf("fs.download(include_git_internals=true) missing .git dir entry (got ok=%v kind=%q)", ok, dotGit.Kind)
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
		return "", false, err
	}
	if err := verifyFile(".git/config", configContent); err != nil {
		return "", false, err
	}
	if err := verifyFile(".git/hooks/pre-commit", hookContent); err != nil {
		return "", false, err
	}

	return "verified .git, .git/HEAD, .git/config, and .git/hooks/pre-commit with SHA-256 digests", false, nil
}

func checkStreamKeepalive(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	c, err := startDriver(ctx, cfg, nil, false)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = c.Close() }()

	if _, err := c.Handshake(ctx); err != nil {
		return "", false, fmt.Errorf("handshake: %w", err)
	}
	kaResp, err := c.Keepalive(ctx)
	if err != nil {
		return "", false, fmt.Errorf("explicit stream.keepalive: %w", err)
	}
	if kaResp.Seq == 0 || kaResp.ReceivedAt.IsZero() {
		return "", false, fmt.Errorf("invalid stream.keepalive response: %+v", kaResp)
	}

	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.create: %w", err)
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
		return "", false, fmt.Errorf("exec during keepalive failed: exit=%d err=%v", execResp.ExitCode, err)
	}
	after := c.KeepaliveCount()
	if after <= before {
		return "", false, fmt.Errorf("expected periodic keepalives during long-running exec (before=%d after=%d)", before, after)
	}
	return fmt.Sprintf("keepalives=%d during exec", after-before), false, nil
}

func checkSecretEnvScrubbing(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	hostSecrets := map[string]string{
		"ANTHROPIC_API_KEY":     "canary-host-anthropic-secret-991",
		"AWS_SECRET_ACCESS_KEY": "canary-host-aws-secret-992",
		"YOKE_AUTH_TOKEN":       "canary-host-yoke-token-993",
		"OPENAI_API_KEY":        "canary-host-openai-secret-994",
		"GITHUB_TOKEN":          "canary-host-github-token-995",
	}
	var hostExtra []string
	for k, v := range hostSecrets {
		hostExtra = append(hostExtra, k+"="+v)
	}

	c, err := startDriver(ctx, cfg, hostExtra, true)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = c.Close() }()

	if _, err := c.Handshake(ctx); err != nil {
		return "", false, fmt.Errorf("handshake: %w", err)
	}

	// Send both a benign variable and secret variables through Client (scrubbed at client)
	// AND test direct raw RPC to verify driver-side scrubbing as defense-in-depth.
	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
		Env: map[string]string{
			"YOKE_CONFORMANCE_OK":   "yes",
			"ANTHROPIC_API_KEY":     "canary-create-anthropic-771",
			"AWS_SECRET_ACCESS_KEY": "canary-create-aws-772",
			"YOKE_AUTH_TOKEN":       "canary-create-yoke-773",
		},
	})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.create: %w", err)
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
			"YOKE_EXEC_BENIGN":      "ok",
			"ANTHROPIC_API_KEY":     "canary-raw-anthropic-881",
			"AWS_SECRET_ACCESS_KEY": "canary-raw-aws-882",
			"YOKE_AUTH_TOKEN":       "canary-raw-yoke-883",
			"DB_PASSWORD":           "canary-raw-password-884",
		},
	}, &execResp)
	if err != nil {
		// Rejecting secret env with ErrSecretRejected is also conformant!
		if !errors.Is(err, sandboxdriver.ErrSecretRejected) {
			return "", false, fmt.Errorf("raw exec.run: %w", err)
		}
		// Now run clean env inspection to confirm host secrets did not leak.
		execResp, err = c.ExecRun(ctx, sandboxdriver.ExecRunReq{
			SandboxID: created.SandboxID,
			Argv:      []string{"/bin/sh", "-c", "env"},
			Env:       map[string]string{"YOKE_EXEC_BENIGN": "ok"},
		})
		if err != nil {
			return "", false, fmt.Errorf("clean exec.run: %w", err)
		}
	}
	if execResp.ExitCode != 0 {
		return "", false, fmt.Errorf("env inspection exited %d", execResp.ExitCode)
	}
	rawEnv, err := base64.StdEncoding.DecodeString(execResp.StdoutB64)
	if err != nil {
		return "", false, fmt.Errorf("decode env output: %w", err)
	}
	envText := string(rawEnv)

	if !strings.Contains(envText, "YOKE_CONFORMANCE_OK=yes") {
		return "", false, fmt.Errorf("benign sandbox env missing from output: %q", envText)
	}

	forbiddenNeedles := []string{
		"canary-host-",
		"canary-create-",
		"canary-raw-",
		"ANTHROPIC_API_KEY=",
		"AWS_SECRET_ACCESS_KEY=",
		"YOKE_AUTH_TOKEN=",
		"OPENAI_API_KEY=",
		"GITHUB_TOKEN=",
		"DB_PASSWORD=",
	}
	for _, needle := range forbiddenNeedles {
		if strings.Contains(envText, needle) {
			return "", false, fmt.Errorf("secret leaked into remote sandbox env (matched %q)", needle)
		}
	}

	return "verified zero host or caller secrets present inside sandbox", false, nil
}

func checkStreamResume(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = c.Close() }()

	hs, err := c.Handshake(ctx)
	if err != nil {
		return "", false, fmt.Errorf("handshake: %w", err)
	}
	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.create: %w", err)
	}
	sbID := created.SandboxID
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), sbID)
	}()

	if !hs.Capabilities.StreamResume {
		// Use raw c.Call so client-side capability gating does not mask wire behavior.
		// Pre-extension v1 drivers return JSON-RPC -32601 (MethodNotFound) while
		// updated drivers return -32002 (ErrNotSupported); both are conformant.
		var probeResp sandboxdriver.StreamAttachResp
		err := c.Call(ctx, sandboxdriver.MethodStreamAttach, sandboxdriver.StreamAttachReq{
			SandboxID: sbID,
			StreamID:  "str_unsupported_probe",
		}, &probeResp)
		var rpcErr *sandboxdriver.RPCError
		methodNotFound := errors.As(err, &rpcErr) && rpcErr.Code == sandboxdriver.ErrCodeMethodNotFound
		if !errors.Is(err, sandboxdriver.ErrNotSupported) && !methodNotFound {
			return "", false, fmt.Errorf("stream.attach without stream_resume capability: want ErrNotSupported (-32002) or MethodNotFound (-32601), got %v", err)
		}
		ptyProbe, perr := c.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
			SandboxID: sbID,
			Argv:      []string{"/bin/sh", "-c", "exit 0"},
			Cols:      80,
			Rows:      24,
		})
		if perr != nil {
			return "", false, fmt.Errorf("pty.open probe with stream_resume=false: %w", perr)
		}
		_, _ = c.PTYClose(ctx, sandboxdriver.PTYCloseReq{SandboxID: sbID, PTYID: ptyProbe.PTYID})
		if strings.TrimSpace(ptyProbe.StreamID) != "" {
			return "", false, fmt.Errorf("pty.open returned stream_id=%q despite capabilities.stream_resume=false", ptyProbe.StreamID)
		}
		return "skipped: driver does not advertise capabilities.stream_resume and rejects stream.attach", true, nil
	}

	ptyResp, err := c.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh"},
		Cols:      80,
		Rows:      24,
	})
	if err != nil {
		return "", false, fmt.Errorf("pty.open: %w", err)
	}
	if strings.TrimSpace(ptyResp.StreamID) == "" {
		return "", false, errors.New("pty.open omitted stream_id despite capabilities.stream_resume=true")
	}

	type seqChunk struct {
		sandboxID string
		ptyID     string
		streamID  string
		seq       uint64
		data      string
	}
	var mu sync.Mutex
	var origChunks []seqChunk
	var origOut bytes.Buffer
	var origExit *sandboxdriver.PTYExitNotif
	chunk1Ch := make(chan uint64, 1)
	chunk1Sent := false
	exitCh := make(chan sandboxdriver.PTYExitNotif, 1)

	unsub1 := c.SubscribeStream(
		ptyResp.StreamID,
		func(n sandboxdriver.PTYOutputNotif) {
			raw, _ := base64.StdEncoding.DecodeString(n.DataB64)
			mu.Lock()
			origChunks = append(origChunks, seqChunk{
				sandboxID: n.SandboxID,
				ptyID:     n.PTYID,
				streamID:  n.StreamID,
				seq:       n.Seq,
				data:      string(raw),
			})
			origOut.Write(raw)
			if !chunk1Sent && strings.Contains(origOut.String(), "STREAM_RESUME_CHUNK_1") {
				chunk1Sent = true
				select {
				case chunk1Ch <- n.Seq:
				default:
				}
			}
			mu.Unlock()
		},
		func(n sandboxdriver.PTYExitNotif) {
			mu.Lock()
			cp := n
			origExit = &cp
			mu.Unlock()
			select {
			case exitCh <- n:
			default:
			}
		},
		nil,
	)

	if _, err := c.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
		SandboxID: sbID,
		PTYID:     ptyResp.PTYID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte("echo STREAM_RESUME_CHUNK_1\n")),
	}); err != nil {
		unsub1()
		return "", false, fmt.Errorf("pty.write chunk 1: %w", err)
	}

	var afterSeq uint64
	select {
	case afterSeq = <-chunk1Ch:
	case <-time.After(10 * time.Second):
		unsub1()
		return "", false, errors.New("timed out waiting for STREAM_RESUME_CHUNK_1")
	case <-ctx.Done():
		unsub1()
		return "", false, ctx.Err()
	}

	if _, err := c.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
		SandboxID: sbID,
		PTYID:     ptyResp.PTYID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte("echo STREAM_RESUME_CHUNK_2\nexit 0\n")),
	}); err != nil {
		unsub1()
		return "", false, fmt.Errorf("pty.write chunk 2: %w", err)
	}

	select {
	case ex := <-exitCh:
		if ex.ExitCode != 0 {
			unsub1()
			return "", false, fmt.Errorf("pty.exit code=%d err=%q", ex.ExitCode, ex.Error)
		}
	case <-time.After(10 * time.Second):
		unsub1()
		return "", false, errors.New("timed out waiting for initial pty.exit")
	case <-ctx.Done():
		unsub1()
		return "", false, ctx.Err()
	}
	unsub1()

	mu.Lock()
	var prevSeq uint64
	var wantTailSeqs []uint64
	for _, ch := range origChunks {
		if ch.sandboxID != sbID {
			mu.Unlock()
			return "", false, fmt.Errorf("pty.output sandbox_id=%q, want %q", ch.sandboxID, sbID)
		}
		if ch.ptyID != ptyResp.PTYID {
			mu.Unlock()
			return "", false, fmt.Errorf("pty.output pty_id=%q, want %q", ch.ptyID, ptyResp.PTYID)
		}
		if ch.streamID != ptyResp.StreamID {
			mu.Unlock()
			return "", false, fmt.Errorf("pty.output stream_id=%q, want %q", ch.streamID, ptyResp.StreamID)
		}
		if ch.seq == 0 || ch.seq <= prevSeq {
			mu.Unlock()
			return "", false, fmt.Errorf("pty.output seq not strictly monotonic: prev=%d got=%d", prevSeq, ch.seq)
		}
		prevSeq = ch.seq
		if ch.seq > afterSeq {
			wantTailSeqs = append(wantTailSeqs, ch.seq)
		}
	}
	if origExit == nil || origExit.SandboxID != sbID || origExit.PTYID != ptyResp.PTYID || origExit.StreamID != ptyResp.StreamID || origExit.Seq <= prevSeq {
		mu.Unlock()
		return "", false, fmt.Errorf("pty.exit missing valid sandbox_id/pty_id/stream_id/seq: %+v (want sb=%q pty=%q stream=%q seq>%d)",
			origExit, sbID, ptyResp.PTYID, ptyResp.StreamID, prevSeq)
	}
	wantExitSeq := origExit.Seq
	mu.Unlock()

	if len(wantTailSeqs) == 0 {
		return "", false, errors.New("expected at least one output chunk strictly after chunk 1 cursor")
	}

	// Attach a fresh subscriber and replay strictly seq > afterSeq.
	var rMu sync.Mutex
	var replayChunks []seqChunk
	var replayOut bytes.Buffer
	replayExitCh := make(chan sandboxdriver.PTYExitNotif, 1)
	unsub2 := c.SubscribeStream(
		ptyResp.StreamID,
		func(n sandboxdriver.PTYOutputNotif) {
			raw, _ := base64.StdEncoding.DecodeString(n.DataB64)
			rMu.Lock()
			replayChunks = append(replayChunks, seqChunk{
				sandboxID: n.SandboxID,
				ptyID:     n.PTYID,
				streamID:  n.StreamID,
				seq:       n.Seq,
				data:      string(raw),
			})
			replayOut.Write(raw)
			rMu.Unlock()
		},
		func(n sandboxdriver.PTYExitNotif) {
			select {
			case replayExitCh <- n:
			default:
			}
		},
		nil,
	)
	defer unsub2()

	attachResp, err := c.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: sbID,
		StreamID:  ptyResp.StreamID,
		AfterSeq:  afterSeq,
	})
	if err != nil {
		return "", false, fmt.Errorf("stream.attach: %w", err)
	}
	if attachResp.PTYID != "" && attachResp.PTYID != ptyResp.PTYID {
		return "", false, fmt.Errorf("stream.attach pty_id=%q, want %q", attachResp.PTYID, ptyResp.PTYID)
	}
	if attachResp.NextSeq != 0 && attachResp.NextSeq != wantExitSeq+1 {
		return "", false, fmt.Errorf("stream.attach next_seq=%d, want %d", attachResp.NextSeq, wantExitSeq+1)
	}
	if attachResp.Truncated {
		return "", false, fmt.Errorf("unexpected truncation on small conformance stream: %+v", attachResp)
	}
	if !attachResp.Exited || attachResp.ExitCode == nil || *attachResp.ExitCode != 0 {
		return "", false, fmt.Errorf("stream.attach expected exited=true exit_code=0, got %+v", attachResp)
	}

	select {
	case rex := <-replayExitCh:
		if rex.SandboxID != sbID || rex.PTYID != ptyResp.PTYID || rex.StreamID != ptyResp.StreamID {
			return "", false, fmt.Errorf("replayed pty.exit identity mismatch: %+v (want sb=%q pty=%q stream=%q)",
				rex, sbID, ptyResp.PTYID, ptyResp.StreamID)
		}
		if rex.Seq != wantExitSeq {
			return "", false, fmt.Errorf("replayed pty.exit seq=%d, want %d", rex.Seq, wantExitSeq)
		}
	case <-time.After(10 * time.Second):
		return "", false, errors.New("timed out waiting for replayed pty.exit")
	case <-ctx.Done():
		return "", false, ctx.Err()
	}

	rMu.Lock()
	gotReplayChunks := append([]seqChunk(nil), replayChunks...)
	gotReplayText := replayOut.String()
	rMu.Unlock()

	gotReplaySeqs := make([]uint64, len(gotReplayChunks))
	for i, ch := range gotReplayChunks {
		if ch.sandboxID != sbID {
			return "", false, fmt.Errorf("replayed pty.output[%d] sandbox_id=%q, want %q", i, ch.sandboxID, sbID)
		}
		if ch.ptyID != ptyResp.PTYID {
			return "", false, fmt.Errorf("replayed pty.output[%d] pty_id=%q, want %q", i, ch.ptyID, ptyResp.PTYID)
		}
		if ch.streamID != ptyResp.StreamID {
			return "", false, fmt.Errorf("replayed pty.output[%d] stream_id=%q, want %q", i, ch.streamID, ptyResp.StreamID)
		}
		gotReplaySeqs[i] = ch.seq
	}

	if len(gotReplaySeqs) != len(wantTailSeqs) {
		return "", false, fmt.Errorf("stream.attach replayed %d output chunks (%v), want %d (%v)",
			len(gotReplaySeqs), gotReplaySeqs, len(wantTailSeqs), wantTailSeqs)
	}
	for i := range wantTailSeqs {
		if gotReplaySeqs[i] != wantTailSeqs[i] {
			return "", false, fmt.Errorf("stream.attach replay seq[%d]=%d, want %d", i, gotReplaySeqs[i], wantTailSeqs[i])
		}
	}
	if !strings.Contains(gotReplayText, "STREAM_RESUME_CHUNK_2") {
		return "", false, fmt.Errorf("replayed stream missing STREAM_RESUME_CHUNK_2: %q", gotReplayText)
	}
	if strings.Contains(gotReplayText, "STREAM_RESUME_CHUNK_1") {
		return "", false, fmt.Errorf("replayed stream duplicated STREAM_RESUME_CHUNK_1 (seq <= after_seq): %q", gotReplayText)
	}

	// Unknown stream_id MUST return ErrNotFound (-32003).
	if _, err := c.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: sbID,
		StreamID:  "str_unknown_conformance_probe",
	}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		return "", false, fmt.Errorf("stream.attach unknown stream_id: want ErrNotFound, got %v", err)
	}

	// Cross-sandbox ownership mismatch MUST return ErrNotFound (-32003).
	sb2, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.create second sandbox: %w", err)
	}
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), sb2.SandboxID)
	}()
	if _, err := c.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: sb2.SandboxID,
		StreamID:  ptyResp.StreamID,
	}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		return "", false, fmt.Errorf("stream.attach cross-sandbox stream_id: want ErrNotFound, got %v", err)
	}

	_, _ = c.PTYClose(ctx, sandboxdriver.PTYCloseReq{SandboxID: sbID, PTYID: ptyResp.PTYID})
	return fmt.Sprintf("verified stream_id=%s monotonic seq, lossless replay after_seq=%d, and unknown/cross-sandbox ErrNotFound",
		ptyResp.StreamID, afterSeq), false, nil
}

func selectKnownEgressProfile(cfg Config, hs sandboxdriver.HandshakeResp) string {
	if p := strings.TrimSpace(cfg.KnownEgressProfile); p != "" {
		return p
	}
	for _, p := range hs.EgressProfiles {
		if t := strings.TrimSpace(p); t != "" {
			return t
		}
	}
	return "offline"
}

func checkNamedEgressProfiles(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = c.Close() }()

	hs, err := c.Handshake(ctx)
	if err != nil {
		return "", false, fmt.Errorf("handshake: %w", err)
	}

	if !hs.Capabilities.NamedEgressProfiles {
		// Pre-extension v1 servers ignore unknown JSON fields inside sandbox.create.network
		// by contract; Zone 1 Client/Provider enforce fail-closed capability gating.
		return "skipped: driver does not advertise capabilities.named_egress_profiles", true, nil
	}

	// Malformed egress_profile values MUST fail closed with ErrInvalidParams (-32602).
	// Use raw c.Call to probe wire-level driver validation directly.
	for _, malformed := range []string{"   ", "offline\x00evil"} {
		var bad sandboxdriver.CreateSandboxResp
		err := c.Call(ctx, sandboxdriver.MethodSandboxCreate, sandboxdriver.CreateSandboxReq{
			MinIsolation: cfg.ExpectedIsolation,
			Network: sandboxdriver.NetworkConfig{
				EgressProfile: malformed,
			},
		}, &bad)
		if err == nil {
			_, _ = c.DestroySandbox(context.Background(), bad.SandboxID)
			return "", false, fmt.Errorf("driver accepted malformed network.egress_profile %q", malformed)
		}
		if !errors.Is(err, sandboxdriver.ErrInvalidParams) {
			return "", false, fmt.Errorf("malformed network.egress_profile %q: want ErrInvalidParams, got %v", malformed, err)
		}
	}

	// An unknown profile name MUST be rejected fail-closed (never fall back to bare egress).
	const unknownProfile = "yoke-conformance-unknown-profile-9f8e7d"
	if badUnknown, uerr := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
		Network: sandboxdriver.NetworkConfig{
			EgressProfile: unknownProfile,
		},
	}); uerr == nil {
		_, _ = c.DestroySandbox(context.Background(), badUnknown.SandboxID)
		return "", false, fmt.Errorf("driver accepted unknown network.egress_profile %q instead of failing closed", unknownProfile)
	} else if !errors.Is(uerr, sandboxdriver.ErrNotSupported) && !errors.Is(uerr, sandboxdriver.ErrNotFound) {
		return "", false, fmt.Errorf("unknown network.egress_profile %q: want ErrNotSupported or ErrNotFound, got %v", unknownProfile, uerr)
	}

	// A known profile MUST be accepted and report its effective egress refs in create or status.
	knownProfile := selectKnownEgressProfile(cfg, hs)
	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
		Network: sandboxdriver.NetworkConfig{
			EgressProfile: knownProfile,
		},
	})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.create with known network.egress_profile=%q: %w", knownProfile, err)
	}
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), created.SandboxID)
	}()

	eff := created.EffectiveEgress
	if eff == nil {
		st, serr := c.SandboxStatusWithProfile(ctx, created.SandboxID, created.RemoteRef, knownProfile)
		if serr != nil {
			return "", false, fmt.Errorf("sandbox.status after create with profile %q: %w", knownProfile, serr)
		}
		eff = st.EffectiveEgress
	}
	if eff == nil {
		return "", false, fmt.Errorf("driver accepted known profile %q but omitted effective_egress in both sandbox.create and sandbox.status", knownProfile)
	}
	if eff.PolicyRefs == nil {
		return "", false, fmt.Errorf("driver returned effective_egress for profile %q with nil policy_refs", knownProfile)
	}

	return fmt.Sprintf("verified named_egress_profiles (known=%q refs=%v, unknown rejected, malformed rejected)", knownProfile, eff.PolicyRefs), false, nil
}

func checkEgressCredentialInjection(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	hostSecrets := map[string]string{
		"ANTHROPIC_API_KEY":     "canary-delegated-host-anthropic-991",
		"AWS_SECRET_ACCESS_KEY": "canary-delegated-host-aws-992",
		"YOKE_AUTH_TOKEN":       "canary-delegated-host-yoke-993",
		"OPENAI_API_KEY":        "canary-delegated-host-openai-994",
		"GITHUB_TOKEN":          "canary-delegated-host-github-995",
	}
	var hostExtra []string
	for k, v := range hostSecrets {
		hostExtra = append(hostExtra, k+"="+v)
	}

	c, err := startDriver(ctx, cfg, hostExtra, true)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = c.Close() }()

	hs, err := c.Handshake(ctx)
	if err != nil {
		return "", false, fmt.Errorf("handshake: %w", err)
	}

	if !hs.Capabilities.EgressCredentialInjection {
		// Pre-extension v1 servers ignore unknown JSON fields inside sandbox.create.network
		// by contract; Zone 1 Client/Provider enforce fail-closed capability gating.
		return "skipped: driver does not advertise capabilities.egress_credential_injection", true, nil
	}

	// delegate_egress_credentials=true WITHOUT a profile MUST be rejected fail-closed.
	if badNoProfile, nerr := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
		Network: sandboxdriver.NetworkConfig{
			DelegateEgressCredentials: true,
		},
	}); nerr == nil {
		_, _ = c.DestroySandbox(context.Background(), badNoProfile.SandboxID)
		return "", false, errors.New("driver accepted delegate_egress_credentials=true without network.egress_profile")
	} else if !errors.Is(nerr, sandboxdriver.ErrNotSupported) && !errors.Is(nerr, sandboxdriver.ErrInvalidParams) {
		return "", false, fmt.Errorf("delegate_egress_credentials=true without profile: want ErrNotSupported or ErrInvalidParams, got %v", nerr)
	}

	knownProfile := selectKnownEgressProfile(cfg, hs)

	// Probe raw wire sandbox.create with delegate_egress_credentials=true, a known profile,
	// and canary secrets to verify driver-side enforcement (either scrubbing or ErrSecretRejected).
	var created sandboxdriver.CreateSandboxResp
	err = c.Call(ctx, sandboxdriver.MethodSandboxCreate, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
		Network: sandboxdriver.NetworkConfig{
			EgressProfile:             knownProfile,
			DelegateEgressCredentials: true,
		},
		Env: map[string]string{
			"YOKE_DELEGATED_OK":     "yes",
			"ANTHROPIC_API_KEY":     "canary-delegated-create-anthropic-771",
			"AWS_SECRET_ACCESS_KEY": "canary-delegated-create-aws-772",
			"YOKE_AUTH_TOKEN":       "canary-delegated-create-yoke-773",
		},
	}, &created)
	if err != nil {
		if !errors.Is(err, sandboxdriver.ErrSecretRejected) {
			return "", false, fmt.Errorf("raw sandbox.create with delegate_egress_credentials=true: %w", err)
		}
		created, err = c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: cfg.ExpectedIsolation,
			Network: sandboxdriver.NetworkConfig{
				EgressProfile:             knownProfile,
				DelegateEgressCredentials: true,
			},
			Env: map[string]string{
				"YOKE_DELEGATED_OK": "yes",
			},
		})
		if err != nil {
			return "", false, fmt.Errorf("clean sandbox.create with delegate_egress_credentials=true: %w", err)
		}
	}
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), created.SandboxID)
	}()

	// Probe raw wire exec.run carrying canary secrets to ensure Zone 3 stays zero-secret
	// even when Zone 2 egress credential injection is delegated.
	var execResp sandboxdriver.ExecRunResp
	err = c.Call(ctx, sandboxdriver.MethodExecRun, sandboxdriver.ExecRunReq{
		SandboxID: created.SandboxID,
		Argv:      []string{"/bin/sh", "-c", "env"},
		Env: map[string]string{
			"YOKE_DELEGATED_EXEC":   "ok",
			"ANTHROPIC_API_KEY":     "canary-delegated-raw-anthropic-881",
			"AWS_SECRET_ACCESS_KEY": "canary-delegated-raw-aws-882",
			"YOKE_AUTH_TOKEN":       "canary-delegated-raw-yoke-883",
			"OPENAI_API_KEY":        "canary-delegated-raw-openai-884",
			"GITHUB_TOKEN":          "canary-delegated-raw-github-885",
			"DB_PASSWORD":           "canary-delegated-raw-password-886",
		},
	}, &execResp)
	if err != nil {
		if !errors.Is(err, sandboxdriver.ErrSecretRejected) {
			return "", false, fmt.Errorf("raw exec.run under delegated egress credentials: %w", err)
		}
		execResp, err = c.ExecRun(ctx, sandboxdriver.ExecRunReq{
			SandboxID: created.SandboxID,
			Argv:      []string{"/bin/sh", "-c", "env"},
			Env:       map[string]string{"YOKE_DELEGATED_EXEC": "ok"},
		})
		if err != nil {
			return "", false, fmt.Errorf("clean exec.run under delegated egress credentials: %w", err)
		}
	}
	if execResp.ExitCode != 0 {
		return "", false, fmt.Errorf("exec.run env under delegated egress credentials: exit=%d", execResp.ExitCode)
	}
	rawEnv, err := base64.StdEncoding.DecodeString(execResp.StdoutB64)
	if err != nil {
		return "", false, fmt.Errorf("decode env: %w", err)
	}
	envText := string(rawEnv)
	if !strings.Contains(envText, "YOKE_DELEGATED_OK=yes") {
		return "", false, fmt.Errorf("benign env missing under delegated egress credentials: %q", envText)
	}
	forbiddenNeedles := []string{
		"canary-delegated-host-",
		"canary-delegated-create-",
		"canary-delegated-raw-",
		"ANTHROPIC_API_KEY=",
		"AWS_SECRET_ACCESS_KEY=",
		"YOKE_AUTH_TOKEN=",
		"OPENAI_API_KEY=",
		"GITHUB_TOKEN=",
		"DB_PASSWORD=",
	}
	for _, needle := range forbiddenNeedles {
		if strings.Contains(envText, needle) {
			return "", false, fmt.Errorf("secret leaked into sandbox env under delegate_egress_credentials=true (matched %q)", needle)
		}
	}

	return "verified opt-in delegate_egress_credentials with zero-secret sandbox env", false, nil
}

func checkProcSpawn(ctx context.Context, cfg Config, _ *Report) (string, bool, error) {
	c, err := startDriver(ctx, cfg, nil, true)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = c.Close() }()

	hs, err := c.Handshake(ctx)
	if err != nil {
		return "", false, fmt.Errorf("handshake: %w", err)
	}

	if !hs.Capabilities.ProcSpawn {
		var rawResp sandboxdriver.ProcSpawnResp
		callErr := c.Call(ctx, sandboxdriver.MethodProcSpawn, sandboxdriver.ProcSpawnReq{
			SandboxID: "nonexistent",
			Argv:      []string{"/bin/true"},
		}, &rawResp)
		var rpcErr *sandboxdriver.RPCError
		if !errors.Is(callErr, sandboxdriver.ErrNotSupported) &&
			(!errors.As(callErr, &rpcErr) || rpcErr.Code != sandboxdriver.ErrCodeMethodNotFound) {
			return "", false, fmt.Errorf("proc.spawn without capability: want ErrNotSupported (-32002) or MethodNotFound (-32601), got %v", callErr)
		}
		return "driver does not advertise proc_spawn capability; raw rejection verified", true, nil
	}

	created, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.create: %w", err)
	}
	sbID := created.SandboxID
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), sbID)
	}()

	// 1. Binary-safe bidirectional stdio + close_stdin + monotonic seq + exit 0.
	catResp, err := c.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", "cat"},
	})
	if err != nil || strings.TrimSpace(catResp.ProcID) == "" {
		return "", false, fmt.Errorf("proc.spawn cat: resp=%+v err=%v", catResp, err)
	}
	var catMu sync.Mutex
	var catOut bytes.Buffer
	var lastSeq uint64
	var seqErr error
	catExit := make(chan sandboxdriver.ProcExitNotif, 1)
	unsubCat := c.SubscribeProc(
		catResp.ProcID,
		func(n sandboxdriver.ProcOutputNotif) {
			raw, derr := base64.StdEncoding.DecodeString(n.DataB64)
			catMu.Lock()
			defer catMu.Unlock()
			if derr != nil && seqErr == nil {
				seqErr = fmt.Errorf("invalid stdout data_b64: %w", derr)
				return
			}
			if n.Seq > 0 {
				if n.Seq <= lastSeq && seqErr == nil {
					seqErr = fmt.Errorf("non-monotonic proc.stdout seq %d after %d", n.Seq, lastSeq)
				}
				lastSeq = n.Seq
			}
			catOut.Write(raw)
		},
		nil,
		func(n sandboxdriver.ProcExitNotif) {
			select {
			case catExit <- n:
			default:
			}
		},
		nil,
	)
	defer unsubCat()

	binPayload := []byte{0x00, 0x01, 0x02, 0x7f, 0x80, 0xfe, 0xff, '\r', '\n', 'O', 'K', 0x00}
	if wResp, err := c.ProcWrite(ctx, sandboxdriver.ProcWriteReq{
		SandboxID: sbID,
		ProcID:    catResp.ProcID,
		DataB64:   base64.StdEncoding.EncodeToString(binPayload),
	}); err != nil || wResp.BytesWritten != len(binPayload) {
		return "", false, fmt.Errorf("proc.write binary: resp=%+v err=%v", wResp, err)
	}
	if _, err := c.ProcCloseStdin(ctx, sandboxdriver.ProcCloseStdinReq{
		SandboxID: sbID,
		ProcID:    catResp.ProcID,
	}); err != nil {
		return "", false, fmt.Errorf("proc.close_stdin: %w", err)
	}
	select {
	case ex := <-catExit:
		if ex.ExitCode != 0 {
			return "", false, fmt.Errorf("proc.exit cat code=%d err=%q", ex.ExitCode, ex.Error)
		}
	case <-time.After(10 * time.Second):
		return "", false, errors.New("timed out waiting for cat proc.exit")
	case <-ctx.Done():
		return "", false, ctx.Err()
	}
	catMu.Lock()
	gotBin := append([]byte(nil), catOut.Bytes()...)
	gotSeqErr := seqErr
	catMu.Unlock()
	if gotSeqErr != nil {
		return "", false, gotSeqErr
	}
	if !bytes.Equal(gotBin, binPayload) {
		return "", false, fmt.Errorf("proc.stdout binary mismatch: got %x, want %x", gotBin, binPayload)
	}

	// 1b. ProcWrite whose delivered bytes cause immediate natural exit must succeed (never canceled).
	immResp, err := c.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", "IFS= read -r l; printf '%s\\n' \"$l\"; exit 0"},
	})
	if err != nil {
		return "", false, fmt.Errorf("proc.spawn immediate-exit: %w", err)
	}
	var immMu sync.Mutex
	var immOut bytes.Buffer
	immExit := make(chan sandboxdriver.ProcExitNotif, 1)
	unsubImm := c.SubscribeProc(
		immResp.ProcID,
		func(n sandboxdriver.ProcOutputNotif) {
			if raw, derr := base64.StdEncoding.DecodeString(n.DataB64); derr == nil {
				immMu.Lock()
				immOut.Write(raw)
				immMu.Unlock()
			}
		},
		nil,
		func(n sandboxdriver.ProcExitNotif) {
			select {
			case immExit <- n:
			default:
			}
		},
		nil,
	)
	defer unsubImm()
	const immLine = "final-line\n"
	if wResp, err := c.ProcWrite(ctx, sandboxdriver.ProcWriteReq{
		SandboxID: sbID,
		ProcID:    immResp.ProcID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte(immLine)),
	}); err != nil || wResp.BytesWritten != len(immLine) {
		return "", false, fmt.Errorf("proc.write before immediate natural exit: resp=%+v err=%v", wResp, err)
	}
	select {
	case ex := <-immExit:
		if ex.ExitCode != 0 {
			return "", false, fmt.Errorf("immediate-exit proc.exit code=%d err=%q", ex.ExitCode, ex.Error)
		}
	case <-time.After(10 * time.Second):
		return "", false, errors.New("timed out waiting for immediate-exit proc.exit")
	case <-ctx.Done():
		return "", false, ctx.Err()
	}
	immMu.Lock()
	gotImm := strings.TrimSpace(immOut.String())
	immMu.Unlock()
	if gotImm != "final-line" {
		return "", false, fmt.Errorf("immediate-exit stdout=%q, want final-line", gotImm)
	}

	// 2. Separate stdout/stderr + non-zero exit code + 64 KiB stderr cap.
	errResp, err := c.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", "printf 'proc-out'; printf 'proc-err' >&2; exit 9"},
	})
	if err != nil {
		return "", false, fmt.Errorf("proc.spawn stderr check: %w", err)
	}
	var seMu sync.Mutex
	var seOut, seErr bytes.Buffer
	seExit := make(chan sandboxdriver.ProcExitNotif, 1)
	unsubSE := c.SubscribeProc(
		errResp.ProcID,
		func(n sandboxdriver.ProcOutputNotif) {
			if raw, derr := base64.StdEncoding.DecodeString(n.DataB64); derr == nil {
				seMu.Lock()
				seOut.Write(raw)
				seMu.Unlock()
			}
		},
		func(n sandboxdriver.ProcOutputNotif) {
			if raw, derr := base64.StdEncoding.DecodeString(n.DataB64); derr == nil {
				seMu.Lock()
				seErr.Write(raw)
				seMu.Unlock()
			}
		},
		func(n sandboxdriver.ProcExitNotif) {
			select {
			case seExit <- n:
			default:
			}
		},
		nil,
	)
	defer unsubSE()

	select {
	case ex := <-seExit:
		if ex.ExitCode != 9 {
			return "", false, fmt.Errorf("proc.exit code=%d, want 9", ex.ExitCode)
		}
	case <-time.After(10 * time.Second):
		return "", false, errors.New("timed out waiting for stderr proc.exit")
	case <-ctx.Done():
		return "", false, ctx.Err()
	}
	seMu.Lock()
	gotOutStr := seOut.String()
	gotErrStr := seErr.String()
	seMu.Unlock()
	if gotOutStr != "proc-out" || gotErrStr != "proc-err" {
		return "", false, fmt.Errorf("proc stdout/stderr mismatch: stdout=%q stderr=%q", gotOutStr, gotErrStr)
	}

	capResp, err := c.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", fmt.Sprintf("head -c %d /dev/zero | tr '\\0' 'E' >&2", sandboxdriver.MaxProcStderrBytes+8192)},
	})
	if err != nil {
		return "", false, fmt.Errorf("proc.spawn stderr cap check: %w", err)
	}
	var capMu sync.Mutex
	var capStderrLen int
	capExit := make(chan sandboxdriver.ProcExitNotif, 1)
	unsubCap := c.SubscribeProc(
		capResp.ProcID,
		nil,
		func(n sandboxdriver.ProcOutputNotif) {
			if raw, derr := base64.StdEncoding.DecodeString(n.DataB64); derr == nil {
				capMu.Lock()
				capStderrLen += len(raw)
				capMu.Unlock()
			}
		},
		func(n sandboxdriver.ProcExitNotif) {
			select {
			case capExit <- n:
			default:
			}
		},
		nil,
	)
	defer unsubCap()
	select {
	case <-capExit:
	case <-time.After(10 * time.Second):
		return "", false, errors.New("timed out waiting for stderr cap proc.exit")
	case <-ctx.Done():
		return "", false, ctx.Err()
	}
	capMu.Lock()
	gotCapErr := capStderrLen
	capMu.Unlock()
	if gotCapErr != sandboxdriver.MaxProcStderrBytes {
		return "", false, fmt.Errorf("proc.stderr cap mismatch: got %d bytes, want %d", gotCapErr, sandboxdriver.MaxProcStderrBytes)
	}

	// 3. Credit-window flow control backpressure + invalid/oversized proc.credit rejection + refill.
	const totalBytes = 4096
	const initCredit = 512
	credResp, err := c.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
		SandboxID:      sbID,
		Argv:           []string{"/bin/sh", "-c", fmt.Sprintf("head -c %d /dev/zero | tr '\\0' 'X'", totalBytes)},
		InitialCredits: initCredit,
	})
	if err != nil {
		return "", false, fmt.Errorf("proc.spawn credit test: %w", err)
	}
	var credMu sync.Mutex
	var credGot int
	credExit := make(chan sandboxdriver.ProcExitNotif, 1)
	unsubCred := c.SubscribeProc(
		credResp.ProcID,
		func(n sandboxdriver.ProcOutputNotif) {
			if raw, derr := base64.StdEncoding.DecodeString(n.DataB64); derr == nil {
				credMu.Lock()
				credGot += len(raw)
				credMu.Unlock()
			}
		},
		nil,
		func(n sandboxdriver.ProcExitNotif) {
			select {
			case credExit <- n:
			default:
			}
		},
		nil,
	)
	defer unsubCred()

	// Wait briefly while no additional credits are granted; output must stay within initCredit.
	time.Sleep(150 * time.Millisecond)
	select {
	case ex := <-credExit:
		return "", false, fmt.Errorf("proc exited early (code=%d) despite exhausted credit window", ex.ExitCode)
	default:
	}
	credMu.Lock()
	beforeGrant := credGot
	credMu.Unlock()
	if beforeGrant > initCredit {
		return "", false, fmt.Errorf("credit window exceeded initial_credits before proc.credit: got %d > %d", beforeGrant, initCredit)
	}

	// Reject <= 0 and oversized credit grants fail-closed.
	for _, badBytes := range []int{0, -1} {
		if _, err := c.ProcCredit(ctx, sandboxdriver.ProcCreditReq{
			SandboxID: sbID,
			ProcID:    credResp.ProcID,
			Bytes:     badBytes,
		}); !errors.Is(err, sandboxdriver.ErrInvalidParams) {
			return "", false, fmt.Errorf("proc.credit(bytes=%d): want ErrInvalidParams, got %v", badBytes, err)
		}
	}
	if _, err := c.ProcCredit(ctx, sandboxdriver.ProcCreditReq{
		SandboxID: sbID,
		ProcID:    credResp.ProcID,
		Bytes:     sandboxdriver.MaxProcCreditWindowBytes + 1,
	}); !errors.Is(err, sandboxdriver.ErrLimitExceeded) {
		return "", false, fmt.Errorf("proc.credit(oversized): want ErrLimitExceeded, got %v", err)
	}

	if _, err := c.ProcCredit(ctx, sandboxdriver.ProcCreditReq{
		SandboxID: sbID,
		ProcID:    credResp.ProcID,
		Bytes:     totalBytes * 2,
	}); err != nil {
		return "", false, fmt.Errorf("proc.credit: %w", err)
	}
	select {
	case ex := <-credExit:
		if ex.ExitCode != 0 {
			return "", false, fmt.Errorf("credit proc.exit code=%d, want 0", ex.ExitCode)
		}
	case <-time.After(10 * time.Second):
		return "", false, errors.New("timed out waiting for credit proc.exit after proc.credit")
	case <-ctx.Done():
		return "", false, ctx.Err()
	}
	credMu.Lock()
	afterGrant := credGot
	credMu.Unlock()
	if afterGrant != totalBytes {
		return "", false, fmt.Errorf("credit proc total stdout=%d, want %d", afterGrant, totalBytes)
	}

	// 4. proc.kill terminates a long-lived process cleanly, and cross-sandbox proc_id is rejected with ErrNotFound.
	created2, err := c.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
		MinIsolation: cfg.ExpectedIsolation,
	})
	if err != nil {
		return "", false, fmt.Errorf("sandbox.create second sandbox: %w", err)
	}
	sbID2 := created2.SandboxID
	defer func() {
		_, _ = c.DestroySandbox(context.Background(), sbID2)
	}()

	sleepResp, err := c.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
		SandboxID: sbID,
		Argv:      []string{"/bin/sh", "-c", "sleep 30"},
	})
	if err != nil {
		return "", false, fmt.Errorf("proc.spawn sleep: %w", err)
	}
	sleepExit := make(chan sandboxdriver.ProcExitNotif, 1)
	unsubSleep := c.SubscribeProc(sleepResp.ProcID, nil, nil, func(n sandboxdriver.ProcExitNotif) {
		select {
		case sleepExit <- n:
		default:
		}
	}, nil)
	defer unsubSleep()

	if _, err := c.ProcKill(ctx, sandboxdriver.ProcKillReq{
		SandboxID: sbID2,
		ProcID:    sleepResp.ProcID,
		Signal:    "SIGKILL",
	}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		return "", false, fmt.Errorf("cross-sandbox proc.kill: want ErrNotFound, got %v", err)
	}
	if _, err := c.ProcWrite(ctx, sandboxdriver.ProcWriteReq{
		SandboxID: sbID2,
		ProcID:    sleepResp.ProcID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte("x")),
	}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		return "", false, fmt.Errorf("cross-sandbox proc.write: want ErrNotFound, got %v", err)
	}

	if _, err := c.ProcKill(ctx, sandboxdriver.ProcKillReq{
		SandboxID: sbID,
		ProcID:    sleepResp.ProcID,
		Signal:    "SIGKILL",
	}); err != nil {
		return "", false, fmt.Errorf("proc.kill: %w", err)
	}
	select {
	case <-sleepExit:
	case <-time.After(10 * time.Second):
		return "", false, errors.New("timed out waiting for killed proc.exit")
	case <-ctx.Done():
		return "", false, ctx.Err()
	}

	// 5. sandbox.destroy terminates active procs and emits proc.exit.
	destroyResp, err := c.ProcSpawn(ctx, sandboxdriver.ProcSpawnReq{
		SandboxID: sbID2,
		Argv:      []string{"/bin/sh", "-c", "sleep 30"},
	})
	if err != nil {
		return "", false, fmt.Errorf("proc.spawn destroy check: %w", err)
	}
	destroyExit := make(chan sandboxdriver.ProcExitNotif, 1)
	unsubDestroy := c.SubscribeProc(destroyResp.ProcID, nil, nil, func(n sandboxdriver.ProcExitNotif) {
		select {
		case destroyExit <- n:
		default:
		}
	}, nil)
	defer unsubDestroy()

	if _, err := c.DestroySandbox(ctx, sbID2); err != nil {
		return "", false, fmt.Errorf("sandbox.destroy active proc: %w", err)
	}
	select {
	case <-destroyExit:
	case <-time.After(10 * time.Second):
		return "", false, errors.New("timed out waiting for proc.exit after sandbox.destroy")
	case <-ctx.Done():
		return "", false, ctx.Err()
	}

	return "verified proc.spawn binary stdio, stderr cap, credit-window bounds, cross-sandbox isolation, proc.kill, and destroy cleanup", false, nil
}
