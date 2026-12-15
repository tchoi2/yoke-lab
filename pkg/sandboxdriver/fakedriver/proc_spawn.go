package fakedriver

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const (
	procReadChunkBytes = 32 * 1024
	procWriteTimeout   = 10 * time.Second
)

type fakeProc struct {
	id        string
	sandboxID string
	cmd       *exec.Cmd

	stdinMu        sync.Mutex
	stdin          io.WriteCloser
	stdinClosed    atomic.Bool
	stdinCloseOnce sync.Once

	credMu   sync.Mutex
	credCond *sync.Cond
	credits  int
	stopRead bool

	closeMu sync.Mutex
	closed  bool
	done    chan struct{}
}

func (p *fakeProc) closeStdinOutOfBand() {
	p.stdinClosed.Store(true)
	p.stdinCloseOnce.Do(func() {
		_ = p.stdin.Close()
	})
}

// ProcSpawn spawns a long-lived, binary-safe, non-PTY process with bidirectional stdio
// and credit-window stdout flow control.
func (d *Driver) ProcSpawn(_ context.Context, req sandboxdriver.ProcSpawnReq, notify sandboxdriver.ProcNotifier) (sandboxdriver.ProcSpawnResp, error) {
	if d.cfg.DisableProcSpawn {
		return sandboxdriver.ProcSpawnResp{}, fmt.Errorf("%w: proc_spawn capability is disabled", sandboxdriver.ErrNotSupported)
	}
	sb, wasDestroyed, err := d.getSandbox(req.SandboxID)
	if err != nil {
		return sandboxdriver.ProcSpawnResp{}, err
	}
	if wasDestroyed {
		return sandboxdriver.ProcSpawnResp{}, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, req.SandboxID)
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return sandboxdriver.ProcSpawnResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "argv is required"}
	}
	if req.InitialCredits < 0 {
		return sandboxdriver.ProcSpawnResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "initial_credits must be non-negative"}
	}
	initialCredits := req.InitialCredits
	if initialCredits == 0 {
		initialCredits = sandboxdriver.DefaultProcInitialCredits
	}
	if initialCredits > sandboxdriver.MaxProcCreditWindowBytes {
		return sandboxdriver.ProcSpawnResp{}, fmt.Errorf("%w: initial_credits %d exceeds max %d", sandboxdriver.ErrLimitExceeded, initialCredits, sandboxdriver.MaxProcCreditWindowBytes)
	}

	runDir := sb.workDir
	if strings.TrimSpace(req.WorkDir) != "" && strings.TrimSpace(req.WorkDir) != "." {
		resolved, rerr := resolveWithinWorkspace(sb.workDir, req.WorkDir, false)
		if rerr != nil {
			return sandboxdriver.ProcSpawnResp{}, rerr
		}
		runDir = resolved
	}

	var (
		cmd        *exec.Cmd
		stdinPipe  io.WriteCloser
		stdoutPipe io.ReadCloser
		stderrPipe io.ReadCloser
	)
	env := d.buildCleanSandboxEnv(sb, req.Env)
	if err := retryStartOnETXTBSY(context.Background(), func() error {
		c := exec.Command(req.Argv[0], req.Argv[1:]...)
		c.Dir = runDir
		c.Env = env
		setProcGroup(c)

		inP, perr := c.StdinPipe()
		if perr != nil {
			return perr
		}
		outP, perr := c.StdoutPipe()
		if perr != nil {
			_ = inP.Close()
			return perr
		}
		errP, perr := c.StderrPipe()
		if perr != nil {
			_ = inP.Close()
			_ = outP.Close()
			return perr
		}
		if serr := c.Start(); serr != nil {
			_ = inP.Close()
			_ = outP.Close()
			_ = errP.Close()
			return serr
		}
		cmd = c
		stdinPipe = inP
		stdoutPipe = outP
		stderrPipe = errP
		return nil
	}); err != nil {
		return sandboxdriver.ProcSpawnResp{}, fmt.Errorf("proc start %q: %w", req.Argv[0], err)
	}

	procID := "proc_" + randomHex(8)
	p := &fakeProc{
		id:        procID,
		sandboxID: sb.id,
		cmd:       cmd,
		stdin:     stdinPipe,
		credits:   initialCredits,
		done:      make(chan struct{}),
	}
	p.credCond = sync.NewCond(&p.credMu)

	sb.mu.Lock()
	if sb.procs == nil {
		sb.procs = make(map[string]*fakeProc)
	}
	sb.procs[procID] = p
	sb.mu.Unlock()

	var ioWG sync.WaitGroup
	ioWG.Add(2)

	// Stdout reader with credit-window backpressure.
	go func() {
		defer ioWG.Done()
		buf := make([]byte, procReadChunkBytes)
		var seq uint64
		for {
			p.credMu.Lock()
			for p.credits <= 0 && !p.stopRead {
				p.credCond.Wait()
			}
			stopping := p.stopRead
			avail := p.credits
			p.credMu.Unlock()

			if stopping {
				_, _ = io.Copy(io.Discard, stdoutPipe)
				return
			}
			readLen := procReadChunkBytes
			if avail < readLen {
				readLen = avail
			}
			n, rerr := stdoutPipe.Read(buf[:readLen])
			if n > 0 {
				p.credMu.Lock()
				p.credits -= n
				if p.credits < 0 {
					p.credits = 0
				}
				stopNow := p.stopRead
				p.credMu.Unlock()
				if !stopNow && notify != nil {
					seq++
					_ = notify.NotifyProcStdout(sandboxdriver.ProcOutputNotif{
						SandboxID: sb.id,
						ProcID:    procID,
						Seq:       seq,
						DataB64:   base64.StdEncoding.EncodeToString(buf[:n]),
					})
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Stderr reader with total cap so noisy stderr cannot flood RPC transport.
	go func() {
		defer ioWG.Done()
		buf := make([]byte, 8*1024)
		var seq uint64
		emitted := 0
		for {
			n, rerr := stderrPipe.Read(buf)
			if n > 0 && emitted < sandboxdriver.MaxProcStderrBytes {
				rem := sandboxdriver.MaxProcStderrBytes - emitted
				chunk := buf[:n]
				if len(chunk) > rem {
					chunk = chunk[:rem]
				}
				emitted += len(chunk)
				if notify != nil {
					seq++
					_ = notify.NotifyProcStderr(sandboxdriver.ProcOutputNotif{
						SandboxID: sb.id,
						ProcID:    procID,
						Seq:       seq,
						DataB64:   base64.StdEncoding.EncodeToString(chunk),
					})
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Wait for pipes to drain, reap process, and emit proc.exit once.
	go func() {
		defer close(p.done)
		ioWG.Wait()
		waitErr := cmd.Wait()
		exitCode := 0
		errMsg := ""
		if waitErr != nil {
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = 1
				errMsg = waitErr.Error()
			}
		}
		sb.mu.Lock()
		if sb.procs[procID] == p {
			delete(sb.procs, procID)
		}
		sb.mu.Unlock()
		if notify != nil {
			_ = notify.NotifyProcExit(sandboxdriver.ProcExitNotif{
				SandboxID: sb.id,
				ProcID:    procID,
				ExitCode:  exitCode,
				Error:     errMsg,
			})
		}
	}()

	return sandboxdriver.ProcSpawnResp{ProcID: procID}, nil
}

// ProcWrite writes decoded binary bytes to an active proc's stdin with a bounded
// driver-side deadline so a non-reading child cannot wedge the RPC indefinitely.
func (d *Driver) ProcWrite(ctx context.Context, req sandboxdriver.ProcWriteReq) (sandboxdriver.ProcWriteResp, error) {
	if d.cfg.DisableProcSpawn {
		return sandboxdriver.ProcWriteResp{}, fmt.Errorf("%w: proc_spawn capability is disabled", sandboxdriver.ErrNotSupported)
	}
	p, err := d.getProc(req.SandboxID, req.ProcID)
	if err != nil {
		return sandboxdriver.ProcWriteResp{}, err
	}
	data, derr := base64.StdEncoding.DecodeString(req.DataB64)
	if derr != nil {
		return sandboxdriver.ProcWriteResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "invalid data_b64"}
	}
	if p.stdinClosed.Load() {
		return sandboxdriver.ProcWriteResp{}, fmt.Errorf("%w: stdin already closed for proc %q", sandboxdriver.ErrInvalidParams, req.ProcID)
	}
	p.stdinMu.Lock()
	defer p.stdinMu.Unlock()
	if p.stdinClosed.Load() {
		return sandboxdriver.ProcWriteResp{}, fmt.Errorf("%w: stdin already closed for proc %q", sandboxdriver.ErrInvalidParams, req.ProcID)
	}
	deadline := time.Now().Add(procWriteTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
		deadline = ctxDL
	}
	if dlSetter, ok := p.stdin.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = dlSetter.SetWriteDeadline(deadline)
		defer func() { _ = dlSetter.SetWriteDeadline(time.Time{}) }()
	}
	n, werr := p.stdin.Write(data)
	if werr != nil {
		if errors.Is(werr, os.ErrDeadlineExceeded) {
			return sandboxdriver.ProcWriteResp{}, fmt.Errorf("%w: proc.write timed out", sandboxdriver.ErrTimeout)
		}
		return sandboxdriver.ProcWriteResp{}, werr
	}
	return sandboxdriver.ProcWriteResp{BytesWritten: n}, nil
}

// ProcCloseStdin closes stdin on an active proc idempotently without blocking
// behind any stalled ProcWrite.
func (d *Driver) ProcCloseStdin(_ context.Context, req sandboxdriver.ProcCloseStdinReq) (sandboxdriver.ProcCloseStdinResp, error) {
	if d.cfg.DisableProcSpawn {
		return sandboxdriver.ProcCloseStdinResp{}, fmt.Errorf("%w: proc_spawn capability is disabled", sandboxdriver.ErrNotSupported)
	}
	p, err := d.getProc(req.SandboxID, req.ProcID)
	if err != nil {
		return sandboxdriver.ProcCloseStdinResp{}, err
	}
	p.closeStdinOutOfBand()
	return sandboxdriver.ProcCloseStdinResp{}, nil
}

// ProcKill sends a signal to an active proc. SIGINT and SIGTERM preserve stdout
// forwarding so processes that trap SIGINT or flush final output on SIGTERM
// keep streaming until exit; SIGKILL stops stdout forwarding immediately.
func (d *Driver) ProcKill(_ context.Context, req sandboxdriver.ProcKillReq) (sandboxdriver.ProcKillResp, error) {
	if d.cfg.DisableProcSpawn {
		return sandboxdriver.ProcKillResp{}, fmt.Errorf("%w: proc_spawn capability is disabled", sandboxdriver.ErrNotSupported)
	}
	sigName, serr := sandboxdriver.NormalizeProcSignal(req.Signal)
	if serr != nil {
		return sandboxdriver.ProcKillResp{}, serr
	}
	p, err := d.getProc(req.SandboxID, req.ProcID)
	if err != nil {
		return sandboxdriver.ProcKillResp{}, err
	}
	if sigName == "SIGKILL" {
		p.credMu.Lock()
		p.stopRead = true
		p.credCond.Broadcast()
		p.credMu.Unlock()
		p.closeStdinOutOfBand()
	}
	signalProcGroup(p.cmd, sigName)
	return sandboxdriver.ProcKillResp{}, nil
}

// ProcCredit grants additional stdout flow-control credit bytes to an active proc.
func (d *Driver) ProcCredit(_ context.Context, req sandboxdriver.ProcCreditReq) (sandboxdriver.ProcCreditResp, error) {
	if d.cfg.DisableProcSpawn {
		return sandboxdriver.ProcCreditResp{}, fmt.Errorf("%w: proc_spawn capability is disabled", sandboxdriver.ErrNotSupported)
	}
	if req.Bytes <= 0 {
		return sandboxdriver.ProcCreditResp{}, &sandboxdriver.RPCError{Code: sandboxdriver.ErrCodeInvalidParams, Message: "bytes must be positive"}
	}
	p, err := d.getProc(req.SandboxID, req.ProcID)
	if err != nil {
		return sandboxdriver.ProcCreditResp{}, err
	}
	p.credMu.Lock()
	if p.credits > sandboxdriver.MaxProcCreditWindowBytes-req.Bytes {
		p.credMu.Unlock()
		return sandboxdriver.ProcCreditResp{}, fmt.Errorf("%w: credit window exceeds max %d bytes", sandboxdriver.ErrLimitExceeded, sandboxdriver.MaxProcCreditWindowBytes)
	}
	p.credits += req.Bytes
	window := p.credits
	p.credCond.Broadcast()
	p.credMu.Unlock()
	return sandboxdriver.ProcCreditResp{WindowBytes: window}, nil
}

func (d *Driver) getProc(sandboxID, procID string) (*fakeProc, error) {
	sb, wasDestroyed, err := d.getSandbox(sandboxID)
	if err != nil {
		return nil, err
	}
	if wasDestroyed {
		return nil, fmt.Errorf("%w: sandbox %q destroyed", sandboxdriver.ErrNotFound, sandboxID)
	}
	sb.mu.Lock()
	p, ok := sb.procs[procID]
	sb.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: proc %q", sandboxdriver.ErrNotFound, procID)
	}
	return p, nil
}

func closeFakeProc(p *fakeProc) {
	p.closeMu.Lock()
	if p.closed {
		p.closeMu.Unlock()
		return
	}
	p.closed = true
	p.closeMu.Unlock()

	p.credMu.Lock()
	p.stopRead = true
	p.credCond.Broadcast()
	p.credMu.Unlock()
	p.closeStdinOutOfBand()

	signalProcGroup(p.cmd, "SIGTERM")
	select {
	case <-p.done:
	case <-time.After(250 * time.Millisecond):
		killProcGroup(p.cmd)
		<-p.done
	}
}

func retryStartOnETXTBSY(ctx context.Context, start func() error) error {
	const maxAttempts = 20
	delay := 5 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := start()
		if err == nil || !isETXTBSY(err) {
			return err
		}
		lastErr = err
		if attempt == maxAttempts-1 {
			break
		}
		timer := time.NewTimer(delay)
		if ctx != nil {
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		} else {
			<-timer.C
		}
		if delay < 50*time.Millisecond {
			delay *= 2
			if delay > 50*time.Millisecond {
				delay = 50 * time.Millisecond
			}
		}
	}
	return lastErr
}
