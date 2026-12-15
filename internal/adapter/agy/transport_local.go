package agy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/tchoi2/yoke/internal/adapter"
	"github.com/tchoi2/yoke/internal/sandbox"
)

// LocalTransport launches agy processes locally, using the configured jailed
// OS sandbox (bwrap + egress broker) when IsolationLevel >= I2 or direct
// process-group isolated exec.Cmd otherwise.
type LocalTransport struct {
	adapter *Adapter
}

var _ adapter.HarnessTransport = (*LocalTransport)(nil)

// NewLocalTransport returns a HarnessTransport backed by this adapter's local launcher.
func (a *Adapter) NewLocalTransport() *LocalTransport {
	return &LocalTransport{adapter: a}
}

func (t *LocalTransport) IsRemote() bool { return false }

func (t *LocalTransport) Start(ctx context.Context, spec adapter.ProcessSpec) (adapter.TransportProcess, error) {
	if t == nil || t.adapter == nil {
		return nil, errors.New("agy local transport: adapter is nil")
	}
	if len(spec.Argv) == 0 || spec.Argv[0] == "" {
		return nil, errors.New("agy local transport: argv is required")
	}
	a := t.adapter
	args := spec.Argv[1:]

	if a.hasJailedSandbox() {
		pj, jerr := a.prepareJailedLaunch(spec.WorkDir, spec.SettingsJSON, args, spec.Env, spec.BlockedEnv, spec.AgentID, spec.AgentToken, spec.TrustWorkspaceExtensions)
		if jerr != nil {
			return nil, fmt.Errorf("prepare agy jail: %w", jerr)
		}
		stdinR, stdinW, perr := os.Pipe()
		if perr != nil {
			pj.cleanup()
			return nil, fmt.Errorf("stdin pipe: %w", perr)
		}
		stdoutR, stdoutW, perr := os.Pipe()
		if perr != nil {
			_ = stdinR.Close()
			_ = stdinW.Close()
			pj.cleanup()
			return nil, fmt.Errorf("stdout pipe: %w", perr)
		}
		stderrR, stderrW, perr := os.Pipe()
		if perr != nil {
			_ = stdinR.Close()
			_ = stdinW.Close()
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			pj.cleanup()
			return nil, fmt.Errorf("stderr pipe: %w", perr)
		}
		pj.spec.Stdin = stdinR
		pj.spec.Stdout = stdoutW
		pj.spec.Stderr = stderrW

		h, lerr := a.cfg.Sandbox.Launch(ctx, pj.spec, append([]string{pj.absBin}, args...))
		if lerr != nil {
			_ = stdinR.Close()
			_ = stdinW.Close()
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			_ = stderrR.Close()
			_ = stderrW.Close()
			pj.cleanup()
			return nil, fmt.Errorf("spawn jailed agy worker: %w", lerr)
		}
		_ = stdinR.Close()
		_ = stdoutW.Close()
		_ = stderrW.Close()

		return &localTransportProcess{
			handle: h,
			pj:     pj,
			pid:    h.PID(),
			stdin:  stdinW,
			stdout: stdoutR,
			stderr: stderrR,
		}, nil
	}

	stdinR, stdinW, perr := os.Pipe()
	if perr != nil {
		return nil, fmt.Errorf("stdin pipe: %w", perr)
	}
	stdoutR, stdoutW, perr := os.Pipe()
	if perr != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		return nil, fmt.Errorf("stdout pipe: %w", perr)
	}
	stderrR, stderrW, perr := os.Pipe()
	if perr != nil {
		_ = stdinR.Close()
		_ = stdinW.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("stderr pipe: %w", perr)
	}

	var cmd *exec.Cmd
	env := buildHeadlessEnv(spec.Env, spec.BlockedEnv, spec.AgentID, spec.AgentToken)
	const maxETXTBSYAttempts = 20
	delay := 5 * time.Millisecond
	for attempt := 0; attempt < maxETXTBSYAttempts; attempt++ {
		c := exec.Command(spec.Argv[0], args...)
		if spec.WorkDir != "" {
			c.Dir = spec.WorkDir
		}
		c.Env = env
		configureCmdProcAttr(c)
		c.Stdin = stdinR
		c.Stdout = stdoutW
		c.Stderr = stderrW

		serr := c.Start()
		if serr == nil {
			cmd = c
			break
		}
		if !errors.Is(serr, syscall.ETXTBSY) || attempt == maxETXTBSYAttempts-1 {
			_ = stdinR.Close()
			_ = stdinW.Close()
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			_ = stderrR.Close()
			_ = stderrW.Close()
			return nil, fmt.Errorf("spawn agy worker: %w", serr)
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			_ = stdinR.Close()
			_ = stdinW.Close()
			_ = stdoutR.Close()
			_ = stdoutW.Close()
			_ = stderrR.Close()
			_ = stderrW.Close()
			return nil, fmt.Errorf("spawn agy worker: %w", ctx.Err())
		}
		if delay < 50*time.Millisecond {
			delay *= 2
			if delay > 50*time.Millisecond {
				delay = 50 * time.Millisecond
			}
		}
	}
	_ = stdinR.Close()
	_ = stdoutW.Close()
	_ = stderrW.Close()

	return &localTransportProcess{
		cmd:    cmd,
		pid:    cmd.Process.Pid,
		stdin:  stdinW,
		stdout: stdoutR,
		stderr: stderrR,
	}, nil
}

type localTransportProcess struct {
	cmd    *exec.Cmd
	handle sandbox.Handle
	pj     *preparedJail
	pid    int
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr io.ReadCloser

	sigMu  sync.Mutex
	reaped bool

	waitOnce sync.Once
	exitCode int
	waitErr  error

	closeOnce sync.Once
}

func (p *localTransportProcess) PID() int              { return p.pid }
func (p *localTransportProcess) Stdin() io.WriteCloser { return p.stdin }
func (p *localTransportProcess) Stdout() io.ReadCloser { return p.stdout }
func (p *localTransportProcess) Stderr() io.ReadCloser { return p.stderr }
func (p *localTransportProcess) isJailed() bool        { return p.handle != nil }

func parseLocalSignal(sig string) syscall.Signal {
	switch adapter.NormalizeSignalName(sig) {
	case "INT":
		return syscall.SIGINT
	case "KILL":
		return syscall.SIGKILL
	case "HUP":
		return syscall.SIGHUP
	case "QUIT":
		return syscall.SIGQUIT
	default:
		return syscall.SIGTERM
	}
}

func (p *localTransportProcess) Signal(sig string) error {
	syssig := parseLocalSignal(sig)
	p.sigMu.Lock()
	if p.reaped {
		p.sigMu.Unlock()
		return nil
	}
	h := p.handle
	pid := p.pid
	if h == nil {
		err := signalProcessGroup(pid, syssig)
		p.sigMu.Unlock()
		return err
	}
	if syssig == syscall.SIGKILL {
		p.sigMu.Unlock()
		return h.Terminate(context.Background())
	}
	var err error
	if pid > 0 {
		err = syscall.Kill(pid, syssig)
		if errors.Is(err, syscall.ESRCH) {
			err = nil
		}
	}
	p.sigMu.Unlock()
	return err
}

func (p *localTransportProcess) Kill() error {
	p.sigMu.Lock()
	if p.reaped {
		p.sigMu.Unlock()
		return nil
	}
	h := p.handle
	pid := p.pid
	if h != nil {
		p.sigMu.Unlock()
		return h.Terminate(context.Background())
	}
	err := signalProcessGroup(pid, syscall.SIGKILL)
	p.sigMu.Unlock()
	return err
}

func (p *localTransportProcess) Wait() (int, error) {
	p.waitOnce.Do(func() {
		if p.handle != nil {
			res, werr := p.handle.Wait(context.Background())
			_ = p.handle.Terminate(context.Background())
			p.sigMu.Lock()
			p.reaped = true
			p.sigMu.Unlock()
			p.exitCode = res.ExitCode
			p.waitErr = werr
			return
		}
		err := p.cmd.Wait()
		p.sigMu.Lock()
		p.reaped = true
		p.sigMu.Unlock()
		if err == nil {
			p.exitCode = 0
			p.waitErr = nil
			return
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			p.exitCode = ee.ExitCode()
			p.waitErr = nil
			return
		}
		p.exitCode = -1
		p.waitErr = err
	})
	return p.exitCode, p.waitErr
}

func (p *localTransportProcess) Close() error {
	p.closeOnce.Do(func() {
		if p.stdin != nil {
			_ = p.stdin.Close()
		}
		if p.stdout != nil {
			_ = p.stdout.Close()
		}
		if p.stderr != nil {
			_ = p.stderr.Close()
		}
		if p.handle != nil {
			p.sigMu.Lock()
			reaped := p.reaped
			p.sigMu.Unlock()
			if !reaped {
				_ = p.handle.Terminate(context.Background())
				_, _ = p.Wait()
			}
		}
		if p.pj != nil {
			p.pj.cleanup()
			p.pj = nil
		}
	})
	return nil
}
