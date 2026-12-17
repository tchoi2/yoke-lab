package sessionmanager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/agentproc"
	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/store"
)

// RemoteCheckCmdRunner executes a schedule check_cmd inside a remote agent's sandbox placement.
type RemoteCheckCmdRunner func(ctx context.Context, agentID, checkCmd string) (stdout string, exitCode int, err error)

// SetSandbox configures the local OS sandbox provider (e.g. I2 bwrap) used to jail
// scheduler check_cmd invocations for I2+ local sessions.
func (m *Manager) SetSandbox(p sandbox.Provider) {
	m.mu.Lock()
	m.sandbox = p
	m.mu.Unlock()
}

// SetIsolationStatusFunc registers the live local runtime isolation status source
// surfaced in Status() (GET /v1/status, `yoke status`, Web UI).
func (m *Manager) SetIsolationStatusFunc(fn func() sandbox.IsolationStatus) {
	m.mu.Lock()
	m.isolationStatus = fn
	m.mu.Unlock()
}

// SetRemoteCheckCmdRunner configures the remote placement runner used for scheduler check_cmd
// on remote-sandbox-backed sessions.
func (m *Manager) SetRemoteCheckCmdRunner(fn RemoteCheckCmdRunner) {
	m.mu.Lock()
	m.remoteCheckRunner = fn
	m.mu.Unlock()
}

func scheduleIsoRank(level string) int {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "I0":
		return 0
	case "I1":
		return 1
	case "I2":
		return 2
	case "I3":
		return 3
	case "I4":
		return 4
	default:
		return 1
	}
}

func parseMountPathsJSON(cwd, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return nil
	}
	var items []string
	if err := json.Unmarshal([]byte(trimmed), &items); err != nil || len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, p := range items {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !filepath.IsAbs(p) && cwd != "" {
			p = filepath.Join(cwd, p)
		}
		out = append(out, filepath.Clean(p))
	}
	return out
}

// runScheduleCheckCmd executes sc.CheckCmd strictly under the owning session's placement:
//   - Remote placement: via the remote sandbox runner (never host bash -c).
//   - Local I2+ placement: inside the local OS jail (bwrap) with the session's mount policy.
//   - Local I1/I0 placement: via local bash -c in parentIdx.Cwd so existing human I1 schedules keep working.
//
// When a placement cannot execute check_cmd (e.g. missing jail prerequisites or unavailable
// remote runner), refused is returned true with a human-readable refuseReason so the caller
// records the refusal on the schedule instead of falling back to unjailed host execution.
func (m *Manager) runScheduleCheckCmd(ctx context.Context, sc store.Schedule, parentIdx store.SessionIndexRow) (stdout string, refused bool, refuseReason string, cmdErr error) {
	scOwner := strings.TrimSpace(sc.OwnerPrincipal)
	sessOwner := strings.TrimSpace(parentIdx.OwnerPrincipal)
	if scOwner != "" && sessOwner != "" && scOwner != sessOwner {
		return "", true, fmt.Sprintf("schedule owner %s does not match session owner %s", scOwner, sessOwner), nil
	}

	var (
		envKind    string
		isoLevel   = "I1"
		roPaths    []string
		deniedPath []string
	)
	det, err := m.daemon.GetAgentDetail(sc.SessionID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return "", true, fmt.Sprintf("cannot verify session placement: %v", err), nil
		}
	} else {
		if det.Environment != nil {
			envKind = strings.TrimSpace(det.Environment.Kind)
		}
		if det.Mount != nil {
			if lvl := strings.TrimSpace(det.Mount.IsolationLevel); lvl != "" {
				isoLevel = lvl
			}
			roPaths = parseMountPathsJSON(parentIdx.Cwd, det.Mount.ROPathsJSON)
			deniedPath = parseMountPathsJSON(parentIdx.Cwd, det.Mount.DeniedPathsJSON)
		}
	}

	// Remote placement: must run inside the remote sandbox; never fall back to host bash -c.
	if envKind == store.EnvKindRemoteSandbox {
		m.mu.Lock()
		runner := m.remoteCheckRunner
		m.mu.Unlock()
		if runner == nil {
			return "", true, "remote placement check_cmd runner is not configured", nil
		}
		out, exitCode, err := runner(ctx, sc.SessionID, sc.CheckCmd)
		if err != nil {
			return "", true, fmt.Sprintf("remote placement cannot run check_cmd: %v", err), nil
		}
		if exitCode != 0 {
			return strings.TrimSpace(out), false, "", fmt.Errorf("exit status %d", exitCode)
		}
		return strings.TrimSpace(out), false, "", nil
	}

	// Local I2+ placement: must run inside the I2 OS jail; never fall back to host bash -c.
	if scheduleIsoRank(isoLevel) >= 2 {
		m.mu.Lock()
		sb := m.sandbox
		m.mu.Unlock()
		if sb == nil {
			return "", true, fmt.Sprintf("placement requires %s jail but local sandbox provider is not configured", isoLevel), nil
		}
		prereqs := sb.Prerequisites(ctx)
		if !prereqs.Supported {
			detail := strings.Join(prereqs.Missing, ", ")
			if detail == "" {
				detail = prereqs.Detail
			}
			return "", true, fmt.Sprintf("placement requires %s jail but prerequisites are unavailable (%s)", isoLevel, detail), nil
		}
		return runCheckCmdJailed(ctx, sb, sc.SessionID, parentIdx.Cwd, sc.CheckCmd, isoLevel, roPaths, deniedPath)
	}

	// Local I1/I0 placement: only allowed for local human owners (local:*), with sanitized env
	// that strips daemon auth tokens and provider API keys and tags the subprocess as an agent.
	effectiveOwner := scOwner
	if effectiveOwner == "" {
		effectiveOwner = sessOwner
	}
	if !strings.HasPrefix(effectiveOwner, "local:") {
		return "", true, fmt.Sprintf("local host check_cmd requires local human owner (got %q)", effectiveOwner), nil
	}

	agentKey := strings.TrimSpace(sc.SessionID)
	agentToken := agentproc.GenerateToken()
	cmd := exec.CommandContext(ctx, "bash", "-c", sc.CheckCmd)
	cmd.Dir = parentIdx.Cwd
	cmd.Env = agentproc.SanitizeHarnessEnv(os.Environ(), nil, agentproc.CrossHarnessCredEnvVars, agentKey, agentToken)
	var outBuf strings.Builder
	var outMu sync.Mutex
	pr, pw, perr := os.Pipe()
	if perr != nil {
		return "", true, fmt.Sprintf("prepare check_cmd pipe: %v", perr), nil
	}
	cmd.Stdout = pw
	cmd.Stderr = pw
	agentproc.RegisterToken(agentToken, agentKey)
	defer agentproc.UnregisterToken(agentToken)
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return "", false, "", err
	}
	_ = pw.Close()
	if cmd.Process != nil {
		agentproc.RegisterPID(cmd.Process.Pid, agentKey)
		defer agentproc.UnregisterPID(cmd.Process.Pid)
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		tmp := make([]byte, 4096)
		for {
			n, rerr := pr.Read(tmp)
			if n > 0 {
				outMu.Lock()
				if outBuf.Len() < 256*1024 {
					outBuf.Write(tmp[:n])
				}
				outMu.Unlock()
			}
			if rerr != nil {
				return
			}
		}
	}()
	waitErr := cmd.Wait()
	select {
	case <-readDone:
	case <-time.After(200 * time.Millisecond):
		_ = pr.Close()
		<-readDone
	}
	_ = pr.Close()
	outMu.Lock()
	outStr := strings.TrimSpace(outBuf.String())
	outMu.Unlock()
	return outStr, false, "", waitErr
}

func runCheckCmdJailed(
	ctx context.Context,
	sb sandbox.Provider,
	sessionID, cwd, command, minIso string,
	roPaths, deniedPaths []string,
) (stdout string, refused bool, refuseReason string, cmdErr error) {
	isoHome, err := os.MkdirTemp("", "yoke-sched-jail-*")
	if err != nil {
		return "", true, fmt.Sprintf("prepare jailed home: %v", err), nil
	}
	defer func() { _ = os.RemoveAll(isoHome) }()

	pr, pw, err := os.Pipe()
	if err != nil {
		return "", true, fmt.Sprintf("create jail output pipe: %v", err), nil
	}

	agentToken := agentproc.GenerateToken()
	agentKey := strings.TrimSpace(sessionID)
	if agentKey == "" {
		agentKey = "schedule-check"
	}
	baseEnv := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + isoHome,
		"TMPDIR=/tmp",
		"LANG=C.UTF-8",
	}
	sanitized := agentproc.SanitizeHarnessEnv(baseEnv, nil, agentproc.CrossHarnessCredEnvVars, agentKey, agentToken)
	envMap := make(map[string]string, len(sanitized)+3)
	for _, kv := range sanitized {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	envMap["HOME"] = isoHome
	envMap["TMPDIR"] = "/tmp"
	envMap["LANG"] = "C.UTF-8"

	launchSpec := sandbox.LaunchSpec{
		WorkDir:     cwd,
		HomeDir:     isoHome,
		ROPaths:     roPaths,
		DeniedPaths: deniedPaths,
		PrivateTmp:  true,
		Env:         envMap,
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
		},
		Seccomp: sandbox.SeccompSpec{
			Enabled:             true,
			ExpectedFilterCount: 1,
		},
		MinIsolation: minIso,
		Stdout:       pw,
		Stderr:       pw,
	}

	h, err := sb.Launch(ctx, launchSpec, []string{"bash", "-c", command})
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		if errors.Is(err, sandbox.ErrInsufficientIsolation) {
			return "", true, fmt.Sprintf("jail launch refused: %v", err), nil
		}
		return "", true, fmt.Sprintf("jail launch failed: %v", err), nil
	}

	pid := h.PID()
	agentproc.RegisterPID(pid, agentKey)
	agentproc.RegisterToken(agentToken, agentKey)
	defer func() {
		agentproc.UnregisterPID(pid)
		agentproc.UnregisterToken(agentToken)
	}()

	var buf strings.Builder
	var bufMu sync.Mutex
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		tmp := make([]byte, 4096)
		for {
			n, rerr := pr.Read(tmp)
			if n > 0 {
				bufMu.Lock()
				if buf.Len() < 256*1024 {
					buf.Write(tmp[:n])
				}
				bufMu.Unlock()
			}
			if rerr != nil {
				return
			}
		}
	}()

	res, werr := h.Wait(ctx)
	if ctx.Err() != nil {
		_ = h.Terminate(context.Background())
	}
	_ = pw.Close()

	select {
	case <-readDone:
	case <-time.After(200 * time.Millisecond):
		_ = pr.Close()
		<-readDone
	}
	_ = pr.Close()

	bufMu.Lock()
	outStr := strings.TrimSpace(buf.String())
	bufMu.Unlock()

	if ctx.Err() != nil {
		return outStr, false, "", ctx.Err()
	}
	if res.ExitCode != 0 {
		return outStr, false, "", fmt.Errorf("exit status %d", res.ExitCode)
	}
	if werr != nil {
		return outStr, false, "", werr
	}
	return outStr, false, "", nil
}
