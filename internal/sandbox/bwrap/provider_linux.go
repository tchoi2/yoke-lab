//go:build linux

package bwrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

const maxDiagStderrBytes = 16 * 1024

// cappedDiagBuffer captures a bounded prefix of child stderr safely across
// goroutines so pre-exec handshake errors include stderr with zero -race hazard.
type cappedDiagBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func (c *cappedDiagBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.buf.Len() < c.max {
		rem := c.max - c.buf.Len()
		if len(p) > rem {
			_, _ = c.buf.Write(p[:rem])
		} else {
			_, _ = c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *cappedDiagBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

// launchStdio describes the streams configured on an exec.Cmd by configureLaunchStdio.
type launchStdio struct {
	stdoutBuf, stderrBuf *bytes.Buffer
	// readDiagStderr returns the bounded stderr captured from the launcher and jail.
	readDiagStderr func() string
	// sinkFailure reports, in words, a caller-supplied stdout/stderr sink that
	// stopped accepting bytes; it is empty while every sink is healthy.
	sinkFailure func() string
}

func configureLaunchStdio(cmd *exec.Cmd, spec sandbox.LaunchSpec) launchStdio {
	var ls launchStdio
	var outSink, errSink *sinkWriter
	if spec.Stdin != nil {
		cmd.Stdin = spec.Stdin
	}
	switch f := spec.Stdout.(type) {
	case nil:
		ls.stdoutBuf = &bytes.Buffer{}
		cmd.Stdout = ls.stdoutBuf
	case *os.File:
		cmd.Stdout = f
	default:
		outSink = newSinkWriter("stdout", spec.Stdout, nil)
		cmd.Stdout = outSink
	}
	if spec.Stderr != nil {
		diag := &cappedDiagBuffer{max: maxDiagStderrBytes}
		errSink = newSinkWriter("stderr", spec.Stderr, diag)
		cmd.Stderr = errSink
		ls.readDiagStderr = func() string { return strings.TrimSpace(diag.String()) }
	} else {
		ls.stderrBuf = &bytes.Buffer{}
		cmd.Stderr = ls.stderrBuf
		ls.readDiagStderr = func() string { return strings.TrimSpace(ls.stderrBuf.String()) }
	}
	ls.sinkFailure = func() string {
		var parts []string
		for _, s := range []*sinkWriter{outSink, errSink} {
			if s == nil {
				continue
			}
			if err := s.sinkErr(); err != nil {
				parts = append(parts, fmt.Sprintf("%s sink failed: %v", s.name, err))
			}
		}
		return strings.Join(parts, "; ")
	}
	return ls
}

func waitTimeoutForCtx(ctx context.Context, fallback time.Duration) time.Duration {
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem > 0 && rem < fallback {
				return rem
			}
		}
	}
	return fallback
}

func (p *Provider) resolveExecPath() (string, error) {
	if p.execPath != "" {
		return cleanAbsPath(p.execPath), nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve yoke executable path: %w", err)
	}
	return cleanAbsPath(self), nil
}

func (p *Provider) resolveBwrap(ctx context.Context, resolved string, ver BwrapVersion) (string, BwrapVersion, error) {
	if resolved != "" && (ver.Major > 0 || ver.Minor > 0 || ver.Patch > 0) {
		return resolved, ver, nil
	}
	bin := resolved
	if bin == "" {
		bin = strings.TrimSpace(p.bwrapPath)
	}
	if bin == "" {
		lp, err := exec.LookPath("bwrap")
		if err != nil {
			return "", BwrapVersion{}, fmt.Errorf("locate bwrap: %w", err)
		}
		bin = lp
	}
	vCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	detected, err := DetectBwrapVersion(vCtx, bin)
	if err != nil {
		return "", BwrapVersion{}, err
	}
	return bin, detected, nil
}

func (p *Provider) launchPlatform(
	ctx context.Context,
	spec sandbox.LaunchSpec,
	argv []string,
	prereqs sandbox.PrereqReport,
	resolvedBwrap string,
	bwrapVer BwrapVersion,
) (sandbox.Handle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	execPath, err := p.resolveExecPath()
	if err != nil {
		return nil, err
	}

	host := prereqs.Host
	if host.OS == "" {
		host = sandbox.CollectHostFingerprint()
	}
	if spec.Host != nil {
		host = *spec.Host
	}
	daemonNS, _ := sandbox.InspectSelfNS()

	// Condition 4: fill zero/unset resource bounds from harness defaults while
	// never clobbering explicit smaller limits (e.g. P8 tight conformance bounds).
	effectiveLimits := ApplyHarnessDefaults(spec.Limits, runtime.NumCPU())
	effectiveSpec := spec
	effectiveSpec.Limits = effectiveLimits

	dp := strings.ToUpper(strings.TrimSpace(spec.Fault.DisableProperty))
	mm := strings.ToLower(strings.TrimSpace(spec.Fault.InjectReadbackMismatch))
	disableP8 := dp == "P8" || dp == "P08"
	disableP9 := dp == "P9" || dp == "P09"

	// P13 fault injection for mnt_ns mismatch: bubblewrap unconditionally creates
	// a mount namespace, so to genuinely exercise pre-exec /proc mount-ns mismatch
	// detection we launch `__jail-exec` directly in the transient systemd scope.
	if mm == "mnt_ns" {
		return p.launchNoMntNSFault(ctx, effectiveSpec, argv, execPath, host, daemonNS)
	}

	bwrapBin, ver, err := p.resolveBwrap(ctx, resolvedBwrap, bwrapVer)
	if err != nil {
		return nil, err
	}

	mut := controlMutationForProperty(dp)
	if mm == "seccomp" {
		mut.DisableSeccomp = true
	}

	plan, err := buildPlan(effectiveSpec, argv, BuildOptions{
		ExecPath:         execPath,
		BwrapVersion:     ver,
		ForbiddenSockets: p.forbiddenSockets,
	}, mut)
	if err != nil {
		return nil, err
	}

	sp, err := newSyncPair()
	if err != nil {
		return nil, err
	}
	defer sp.closeChild()

	cfgFD, err := createMemFD("yoke-jail-cfg", plan.ExecConfigBytes)
	if err != nil {
		sp.closeHost()
		return nil, err
	}
	defer func() { _ = cfgFD.Close() }()

	extraFiles := []*os.File{sp.childF, cfgFD}

	var bpfFD *os.File
	if plan.SeccompEnabled {
		bpfFD, err = createMemFD("yoke-seccomp-bpf", plan.SeccompBPF)
		if err != nil {
			sp.closeHost()
			return nil, err
		}
		defer func() { _ = bpfFD.Close() }()
		extraFiles = append(extraFiles, bpfFD)
	}

	var hostsFD *os.File
	if len(plan.SyntheticHostsBytes) > 0 {
		if wantFD := 3 + len(extraFiles); wantFD != plan.HostsFD {
			sp.closeHost()
			return nil, fmt.Errorf("internal synthetic /etc/hosts FD mismatch: slot=%d plan.HostsFD=%d", wantFD, plan.HostsFD)
		}
		hostsFD, err = createMemFD("yoke-etc-hosts", plan.SyntheticHostsBytes)
		if err != nil {
			sp.closeHost()
			return nil, err
		}
		defer func() { _ = hostsFD.Close() }()
		extraFiles = append(extraFiles, hostsFD)
	}

	// Pass ALL bubblewrap options (mounts, --setenv, --seccomp) via a sealed
	// NUL-separated memfd (`bwrap --args <fd>`) and target argv via sealed
	// ExecConfig memfd (fd 4) so ZERO user strings, env values, or `$` / `${...}`
	// tokens ever appear on `systemd-run`'s command line (preventing systemd
	// >= 258 environment expansion from corrupting argv or leaking host env).
	var bwrapArgsBuf bytes.Buffer
	for _, a := range plan.BwrapOptionArgs {
		if strings.ContainsRune(a, 0) {
			sp.closeHost()
			return nil, fmt.Errorf("bwrap option contains NUL byte")
		}
		bwrapArgsBuf.WriteString(a)
		bwrapArgsBuf.WriteByte(0)
	}
	argsFDNum := 3 + len(extraFiles)
	argsFD, err := createMemFD("yoke-bwrap-args", bwrapArgsBuf.Bytes())
	if err != nil {
		sp.closeHost()
		return nil, err
	}
	defer func() { _ = argsFD.Close() }()
	extraFiles = append(extraFiles, argsFD)

	safeBwrapCmdArgs := []string{
		"--args", strconv.Itoa(argsFDNum),
		"--", plan.InJailExec, JailExecSubcommand,
		strconv.Itoa(plan.CfgFD), strconv.Itoa(plan.SyncFD), "--",
	}

	var (
		unitName string
		cmdBin   string
		cmdArgs  []string
	)
	if !disableP9 {
		unitName = newScopeUnitName()
		prefix := buildSystemdScopePrefix(unitName, effectiveLimits, host, !disableP8)
		cmdBin = prefix[0]
		cmdArgs = append(prefix[1:], bwrapBin)
		cmdArgs = append(cmdArgs, safeBwrapCmdArgs...)
	} else {
		cmdBin = bwrapBin
		cmdArgs = safeBwrapCmdArgs
	}

	cmd := exec.Command(cmdBin, cmdArgs...)
	cmd.Env = minimalLauncherEnv(os.Environ())
	if mut.Mount.OmitClearEnv {
		// P7 control mutant only: reproduce the weakness the ambient-credential probe
		// must detect (bwrap without --clearenv inheriting the daemon environment).
		// Never reachable outside the conformance control run.
		cmd.Env = os.Environ()
	}
	cmd.WaitDelay = 300 * time.Millisecond
	cmd.ExtraFiles = extraFiles
	ls := configureLaunchStdio(cmd, effectiveSpec)
	readDiagStderr := ls.readDiagStderr

	startedAt := time.Now()
	if err := startCmdSingleCPU(cmd); err != nil {
		sp.closeHost()
		return nil, fmt.Errorf("bwrap start: %w", err)
	}
	sp.closeChild()
	_ = cfgFD.Close()
	if bpfFD != nil {
		_ = bpfFD.Close()
	}
	if hostsFD != nil {
		_ = hostsFD.Close()
	}
	_ = argsFD.Close()

	abortLaunch := func(childPID int, cgPath string) {
		sp.closeHost()
		if unitName != "" {
			_ = stopSystemdScope(unitName, cgPath)
		}
		if childPID > 0 {
			_ = syscall.Kill(childPID, syscall.SIGKILL)
		}
		if cmd.Process != nil {
			_ = syscall.Kill(cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
	}

	childPID, err := sp.waitChildPID(waitTimeoutForCtx(ctx, 10*time.Second))
	if err != nil {
		abortLaunch(0, "")
		return nil, fmt.Errorf("bwrap pre-exec handshake failed: %w (stderr=%q)", err, readDiagStderr())
	}

	// Capture live /proc/<childPID> BEFORE releasing target execve (P13).
	rb, rbErr := sandbox.InspectPID(childPID)
	if rbErr != nil {
		abortLaunch(childPID, "")
		return nil, fmt.Errorf("bwrap pre-exec /proc/%d read-back failed: %w", childPID, rbErr)
	}
	if plan.SeccompEnabled && rb.SeccompMode == 2 {
		rb.SeccompFilterSHA256 = plan.SeccompFilterSHA256
	}
	if plan.LandlockEnabled {
		rb.LandlockActive = true
		rb.LandlockRulesetHash = plan.LandlockHash
	}

	verifySpec := effectiveSpec
	if dp == "" {
		verifySpec.Seccomp.Enabled = true
		if verifySpec.Seccomp.ExpectedFilterCount <= 0 {
			verifySpec.Seccomp.ExpectedFilterCount = 1
		}
	}
	if err := verifyBeforeRelease(verifySpec, host, daemonNS, rb); err != nil {
		abortLaunch(childPID, rb.Cgroup.Path)
		return nil, err
	}

	if err := sp.release(); err != nil {
		abortLaunch(childPID, rb.Cgroup.Path)
		return nil, fmt.Errorf("bwrap release target: %w", err)
	}

	return &bwrapHandle{
		cmd:          cmd,
		childPID:     childPID,
		unitName:     unitName,
		cgPath:       rb.Cgroup.Path,
		disableP9:    disableP9,
		startedAt:    startedAt,
		stdout:       ls.stdoutBuf,
		stderr:       ls.stderrBuf,
		sinkFailure:  ls.sinkFailure,
		diagStderr:   readDiagStderr,
		seccompHash:  rb.SeccompFilterSHA256,
		landlockOn:   plan.LandlockEnabled,
		landlockHash: plan.LandlockHash,
		cachedRB:     &rb,
		done:         make(chan struct{}),
	}, nil
}

// launchNoMntNSFault launches `__jail-exec` directly in a transient systemd
// user scope (sharing the daemon mount namespace) for P13 InjectReadbackMismatch="mnt_ns"
// testing, then enforces verifyBeforeRelease BEFORE releasing target execve.
func (p *Provider) launchNoMntNSFault(
	ctx context.Context,
	spec sandbox.LaunchSpec,
	argv []string,
	execPath string,
	host sandbox.HostFingerprint,
	daemonNS sandbox.NamespaceSet,
) (sandbox.Handle, error) {
	execCfg := ExecConfig{
		EnableLandlock:  false,
		NoNewPrivs:      false,
		Chdir:           cleanAbsPath(spec.WorkDir),
		RestoreAffinity: currentAffinityHex(),
		Argv:            append([]string(nil), argv...),
	}
	cfgBytes, err := execCfg.Encode()
	if err != nil {
		return nil, fmt.Errorf("encode no-mntns exec config: %w", err)
	}

	sp, err := newSyncPair()
	if err != nil {
		return nil, err
	}
	defer sp.closeChild()

	cfgFD, err := createMemFD("yoke-jail-cfg-nomnt", cfgBytes)
	if err != nil {
		sp.closeHost()
		return nil, err
	}
	defer func() { _ = cfgFD.Close() }()

	unitName := newScopeUnitName()
	prefix := buildSystemdScopePrefix(unitName, spec.Limits, host, true)
	cmdArgs := append(prefix[1:], execPath, JailExecSubcommand, strconv.Itoa(DefaultCfgFD), strconv.Itoa(DefaultSyncFD), "--")

	cmd := exec.Command(prefix[0], cmdArgs...)
	cmd.Env = minimalLauncherEnv(os.Environ())
	cmd.WaitDelay = 300 * time.Millisecond
	cmd.ExtraFiles = []*os.File{sp.childF, cfgFD}
	ls := configureLaunchStdio(cmd, spec)
	readDiagStderr := ls.readDiagStderr

	startedAt := time.Now()
	if err := startCmdSingleCPU(cmd); err != nil {
		sp.closeHost()
		return nil, fmt.Errorf("start no-mntns fault process: %w", err)
	}
	sp.closeChild()
	_ = cfgFD.Close()

	abortLaunch := func(childPID int, cgPath string) {
		sp.closeHost()
		_ = stopSystemdScope(unitName, cgPath)
		if childPID > 0 {
			_ = syscall.Kill(childPID, syscall.SIGKILL)
		}
		if cmd.Process != nil {
			_ = syscall.Kill(cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
	}

	childPID, err := sp.waitChildPID(waitTimeoutForCtx(ctx, 10*time.Second))
	if err != nil {
		abortLaunch(0, "")
		return nil, fmt.Errorf("no-mntns pre-exec handshake failed: %w (stderr=%q)", err, readDiagStderr())
	}

	rb, rbErr := sandbox.InspectPID(childPID)
	if rbErr != nil {
		abortLaunch(childPID, "")
		return nil, fmt.Errorf("no-mntns pre-exec /proc/%d read-back failed: %w", childPID, rbErr)
	}

	if err := verifyBeforeRelease(spec, host, daemonNS, rb); err != nil {
		abortLaunch(childPID, rb.Cgroup.Path)
		return nil, err
	}

	if err := sp.release(); err != nil {
		abortLaunch(childPID, rb.Cgroup.Path)
		return nil, fmt.Errorf("no-mntns release target: %w", err)
	}

	return &bwrapHandle{
		cmd:         cmd,
		childPID:    childPID,
		unitName:    unitName,
		cgPath:      rb.Cgroup.Path,
		startedAt:   startedAt,
		stdout:      ls.stdoutBuf,
		stderr:      ls.stderrBuf,
		sinkFailure: ls.sinkFailure,
		diagStderr:  readDiagStderr,
		cachedRB:    &rb,
		done:        make(chan struct{}),
	}, nil
}

type bwrapHandle struct {
	cmd          *exec.Cmd
	childPID     int
	unitName     string
	cgPath       string
	disableP9    bool
	startedAt    time.Time
	stdout       *bytes.Buffer
	stderr       *bytes.Buffer
	seccompHash  string
	landlockOn   bool
	landlockHash string

	// sinkFailure and diagStderr keep stream diagnostics reachable when a
	// caller-supplied sink stops accepting bytes (see sinkWriter).
	sinkFailure func() string
	diagStderr  func() string

	mu       sync.Mutex
	cachedRB *sandbox.ProcReadback
	waitOnce sync.Once
	done     chan struct{}
	result   sandbox.ExecResult
	waitErr  error
}

func (h *bwrapHandle) PID() int { return h.childPID }

func (h *bwrapHandle) enrichRB(rb *sandbox.ProcReadback) {
	if h.seccompHash != "" && rb.SeccompMode == 2 {
		rb.SeccompFilterSHA256 = h.seccompHash
	}
	if h.landlockOn {
		rb.LandlockActive = true
		rb.LandlockRulesetHash = h.landlockHash
	}
}

func (h *bwrapHandle) InspectProc() (sandbox.ProcReadback, error) {
	h.mu.Lock()
	cached := h.cachedRB
	h.mu.Unlock()

	if h.childPID > 0 {
		if rb, err := sandbox.InspectPID(h.childPID); err == nil {
			// Preserve the authoritative pre-exec snapshot when the child has
			// exited or entered zombie state (whose mm_struct is torn down,
			// leaving ns/*, mountinfo, or environ empty).
			liveComplete := rb.Namespaces.Mnt != 0 && len(rb.Mounts) > 0 &&
				(len(rb.Env) > 0 || cached == nil || len(cached.Env) == 0) &&
				(rb.Cgroup.Path != "" || cached == nil || cached.Cgroup.Path == "")
			if liveComplete {
				h.enrichRB(&rb)
				h.mu.Lock()
				h.cachedRB = &rb
				h.mu.Unlock()
				return rb, nil
			}
		}
	}
	if cached != nil {
		return *cached, nil
	}
	return sandbox.ProcReadback{}, fmt.Errorf("process %d exited without cached readback", h.childPID)
}

func (h *bwrapHandle) startWait() {
	h.waitOnce.Do(func() {
		go func() {
			err := h.cmd.Wait()
			dur := time.Since(h.startedAt)
			if h.unitName != "" && !h.disableP9 {
				_ = stopSystemdScope(h.unitName, h.cgPath)
			}
			res := sandbox.ExecResult{
				Duration: dur,
			}
			if h.stdout != nil {
				res.Stdout = h.stdout.String()
			}
			if h.stderr != nil {
				res.Stderr = h.stderr.String()
			}
			if h.sinkFailure != nil && res.Stderr == "" {
				if msg := h.sinkFailure(); msg != "" {
					res.Stderr = "yoke: " + msg + "; captured stderr: " + h.diagStderr()
				}
			}
			var retErr error
			if err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
						res.Signaled = true
						res.Signal = ws.Signal().String()
						res.ExitCode = 128 + int(ws.Signal())
					} else {
						res.ExitCode = exitErr.ExitCode()
					}
				} else if !errors.Is(err, exec.ErrWaitDelay) {
					retErr = err
				}
			}
			h.mu.Lock()
			h.result = res
			h.waitErr = retErr
			h.mu.Unlock()
			close(h.done)
		}()
	})
}

func (h *bwrapHandle) Wait(ctx context.Context) (sandbox.ExecResult, error) {
	h.startWait()
	select {
	case <-h.done:
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.result, h.waitErr
	case <-ctx.Done():
		_ = h.Terminate(context.Background())
		return sandbox.ExecResult{Duration: time.Since(h.startedAt)}, ctx.Err()
	}
}

func (h *bwrapHandle) Sleep(ctx context.Context) error {
	if h.disableP9 {
		// P9 mutation control: kill ONLY direct PID without cgroup drain so
		// P9's probe confirms it detects detached survivors.
		if h.childPID > 0 {
			_ = syscall.Kill(h.childPID, syscall.SIGKILL)
		}
		if h.cmd != nil && h.cmd.Process != nil && h.cmd.Process.Pid != h.childPID {
			_ = syscall.Kill(h.cmd.Process.Pid, syscall.SIGKILL)
		}
		h.startWait()
		select {
		case <-h.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	if h.unitName != "" {
		_ = stopSystemdScope(h.unitName, h.cgPath)
	}
	if h.childPID > 0 {
		_ = syscall.Kill(h.childPID, syscall.SIGKILL)
	}
	if h.cmd != nil && h.cmd.Process != nil {
		_ = syscall.Kill(h.cmd.Process.Pid, syscall.SIGKILL)
	}
	h.startWait()
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *bwrapHandle) Terminate(ctx context.Context) error {
	// Always perform full scope drain on Terminate so zero orphans ever leak.
	if h.unitName != "" {
		_ = stopSystemdScope(h.unitName, h.cgPath)
	}
	if h.childPID > 0 {
		_ = syscall.Kill(h.childPID, syscall.SIGKILL)
	}
	if h.cmd != nil && h.cmd.Process != nil {
		_ = syscall.Kill(h.cmd.Process.Pid, syscall.SIGKILL)
	}
	h.startWait()
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
